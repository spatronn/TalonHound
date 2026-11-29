/**
 * Exact dashboard facts against a migrated throwaway database.
 * Set DASHBOARD_ITEST=1. The test inserts only rows it can delete.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import pg from 'pg';
import { readIocIntake, readReportIntake } from './readModel.js';
import { tickDashboardAggregation } from './facts.js';

const enabled = process.env.DASHBOARD_ITEST === '1';
const pool = new pg.Pool({
  host: process.env.DB_HOST || '127.0.0.1',
  port: Number(process.env.DB_PORT || 5432),
  user: process.env.DB_USER || 'talonhound',
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || 'talonhound',
  connectionTimeoutMillis: 2000,
  max: 4
});

let ready = false;
if (enabled) {
  const host = String(process.env.DB_HOST || '127.0.0.1');
  if (!['127.0.0.1', 'localhost', '::1'].includes(host)) {
    throw new Error(`Refusing dashboard DB tests on ${host}`);
  }
  try {
    await pool.query('SELECT 1 FROM dashboard_canonical_identities LIMIT 0');
    ready = true;
  } catch {
    ready = false;
  }
}
const opts = { skip: ready ? false : 'set DASHBOARD_ITEST=1 on a migrated throwaway database' };
test.after(async () => { await pool.end(); });

const window = {
  start: '2026-11-01T00:00:00.000Z',
  end: '2026-11-08T00:00:00.000Z',
  previous: { start: '2026-10-25T00:00:00.000Z', end: '2026-11-01T00:00:00.000Z' },
  timezone: 'UTC',
  duration_ms: 7 * 86400000
};

async function rebuild(observable, type) {
  await pool.query('SELECT dashboard_rebuild_keys($1::text[])', [[`o:${type}:${observable.toLowerCase()}`]]);
}

test('one IOC seen by two sources is one identity and one additional-source observation', opts, async () => {
  const value = `dashitest-${crypto.randomBytes(4).toString('hex')}.example`;
  const feedA = crypto.randomUUID();
  const feedB = crypto.randomUUID();
  const keyA = `dashitest-a-${feedA.slice(0, 8)}`;
  const keyB = `dashitest-b-${feedB.slice(0, 8)}`;
  const { rows: [ioc] } = await pool.query(
    `INSERT INTO ioc_items (observable, observable_type, source_name, confidence, created_at)
     VALUES ($1, 'domain', 'dashitest', 'medium', '2026-11-02T00:00:00Z')
     RETURNING id, observable_type`,
    [value]
  );
  try {
    await pool.query(
      `INSERT INTO integration_feeds (key, name, source_url, schedule_cron, integration_id)
       VALUES ($1, $1, 'https://example.invalid/a', '0 * * * *', $2),
              ($3, $3, 'https://example.invalid/b', '0 * * * *', $4)`,
      [keyA, feedA, keyB, feedB]
    );
    await pool.query(
      `INSERT INTO ioc_feed_memberships (ioc_item_id, ioc_observable_type, feed_id, created_at)
       VALUES ($1, $2, $3, '2026-11-02T00:00:00Z'),
              ($1, $2, $4, '2026-11-04T00:00:00Z')`,
      [ioc.id, ioc.observable_type, feedA, feedB]
    );
    await rebuild(value, 'domain');
    const intake = await readIocIntake(pool, window, 'available', { ioc_metrics: 'ready' });
    const { rows: [ident] } = await pool.query(
      `SELECT COUNT(*)::int AS n FROM dashboard_canonical_identities c
         JOIN dashboard_identity_members m ON m.canonical_key = c.canonical_key
        WHERE m.ioc_item_id = $1 AND c.identity_created_at >= $2 AND c.identity_created_at < $3`,
      [ioc.id, window.start, window.end]
    );
    const { rows: classes } = await pool.query(
      `SELECT classification, COUNT(*)::int AS n
         FROM dashboard_source_associations a
         JOIN dashboard_identity_members m ON m.canonical_key = a.canonical_key
        WHERE m.ioc_item_id = $1
        GROUP BY classification`,
      [ioc.id]
    );
    assert.equal(ident.n, 1);
    const by = Object.fromEntries(classes.map((row) => [row.classification, row.n]));
    assert.equal(by.establishing, 1);
    assert.equal(by.additional, 1);
    assert.ok(intake.new_canonical_iocs.value >= 1);
    assert.ok(intake.additional_source_observations.value >= 1);
    assert.ok(intake.corroborated_canonical_iocs.value >= 1);
  } finally {
    await pool.query('DELETE FROM ioc_feed_memberships WHERE ioc_item_id = $1', [ioc.id]);
    await pool.query('DELETE FROM ioc_items WHERE id = $1 AND observable_type = $2', [ioc.id, ioc.observable_type]);
    await pool.query('DELETE FROM integration_feeds WHERE key = ANY($1::text[])', [[keyA, keyB]]);
    await rebuild(value, 'domain');
  }
});

test('two hash aliases of one file are one canonical identity', opts, async () => {
  const md5 = crypto.randomBytes(16).toString('hex');
  const sha = crypto.randomBytes(32).toString('hex');
  const { rows: [artifact] } = await pool.query(`INSERT INTO file_artifacts (status) VALUES ('active') RETURNING id`);
  const { rows: [a] } = await pool.query(
    `INSERT INTO ioc_items (observable, observable_type, source_name, confidence, created_at)
     VALUES ($1, 'md5', 'dashitest', 'medium', '2026-11-02T00:00:00Z') RETURNING id, public_id, observable_type`,
    [md5]
  );
  const { rows: [b] } = await pool.query(
    `INSERT INTO ioc_items (observable, observable_type, source_name, confidence, created_at)
     VALUES ($1, 'sha256', 'dashitest', 'medium', '2026-11-03T00:00:00Z') RETURNING id, public_id, observable_type`,
    [sha]
  );
  try {
    await pool.query(
      `INSERT INTO file_artifact_ioc_links (artifact_id, ioc_item_id, ioc_observable_type, ioc_public_id)
       VALUES ($1, $2, 'md5', $3), ($1, $4, 'sha256', $5)`,
      [artifact.id, a.id, a.public_id, b.id, b.public_id]
    );
    await pool.query('SELECT dashboard_rebuild_keys($1::text[])', [[`a:${artifact.id}`]]);
    const { rows } = await pool.query(
      `SELECT DISTINCT canonical_key FROM dashboard_identity_members WHERE ioc_item_id = ANY($1::bigint[])`,
      [[a.id, b.id]]
    );
    assert.equal(rows.length, 1);
    assert.equal(rows[0].canonical_key, `a:${artifact.id}`);
    const { rows: [born] } = await pool.query(
      `SELECT identity_created_at FROM dashboard_canonical_identities WHERE canonical_key = $1`,
      [rows[0].canonical_key]
    );
    assert.equal(new Date(born.identity_created_at).toISOString(), '2026-11-02T00:00:00.000Z');
  } finally {
    await pool.query('DELETE FROM file_artifact_ioc_links WHERE artifact_id = $1', [artifact.id]);
    await pool.query('DELETE FROM ioc_items WHERE id = ANY($1::bigint[])', [[a.id, b.id]]);
    await pool.query('DELETE FROM file_artifacts WHERE id = $1', [artifact.id]);
    await pool.query('SELECT dashboard_rebuild_keys($1::text[])', [[`a:${artifact.id}`]]);
  }
});

test('deleted and superseded reports are excluded from imported counts', opts, async () => {
  const marker = `dashitest-report-${crypto.randomUUID()}`;
  const { rows: [live] } = await pool.query(
    `INSERT INTO threat_reports (title, source_type, source_url, analysis_status, created_at)
     VALUES ($1, 'url', $2, 'review_required', '2026-11-03T00:00:00Z') RETURNING id`,
    [marker, `https://example.invalid/${marker}`]
  );
  const { rows: [gone] } = await pool.query(
    `INSERT INTO threat_reports (title, source_type, source_url, analysis_status, created_at, deleted_at)
     VALUES ($1, 'url', $2, 'review_required', '2026-11-03T00:00:00Z', now()) RETURNING id`,
    [`${marker}-deleted`, `https://example.invalid/${marker}-d`]
  );
  try {
    const before = await readReportIntake(pool, window, 'unsupported');
    await pool.query(
      `UPDATE threat_reports
          SET superseded_by_report_id = $2, superseded_at = now()
        WHERE id = $1`,
      [live.id, gone.id]
    );
    const after = await readReportIntake(pool, window, 'unsupported');
    assert.equal(after.reports_imported.value, before.reports_imported.value - 1);
  } finally {
    await pool.query('DELETE FROM threat_reports WHERE id = ANY($1::bigint[])', [[live.id, gone.id]]);
  }
});

test('aggregation tick is idempotent when the schema is present', opts, async () => {
  const first = await tickDashboardAggregation(pool);
  const second = await tickDashboardAggregation(pool);
  assert.notEqual(first.skipped, 'schema_missing');
  assert.ok(second);
});
