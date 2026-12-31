/**
 * Real-Postgres metadata corrections of a stored report: link-asserted-cves and
 * set-publication-date add what the source states, are audited in the same
 * transaction, and leave candidates, decisions, relationships, summary and
 * lifecycle alone. The analysis pipeline persists the same CVE entities.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import pg from 'pg';
import { createCanonicalDocument, createTableBlock } from './canonicalDocument.js';
import { createThreatReport, getReportById, linkReportEntity, upsertEntity } from './store.js';
import { linkAssertedCves, setPublicationDate } from '../../scripts/threat-library-report-maintenance.js';

const pool = new pg.Pool({
  host: process.env.DB_HOST || 'localhost',
  port: Number(process.env.DB_PORT || 5432),
  user: process.env.DB_USER || 'talonhound',
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || 'talonhound',
  connectionTimeoutMillis: 2000,
  max: 3
});
let hasDb = false;
if (process.env.ALLOW_THREAT_LIBRARY_DB_TESTS === '1') {
  try {
    await pool.query('SELECT published_at_raw FROM threat_reports LIMIT 0');
    hasDb = true;
  } catch {
    hasDb = false;
  }
}
const opts = { skip: hasDb ? false : 'set ALLOW_THREAT_LIBRARY_DB_TESTS=1 with a migrated throwaway database to run' };
const created = [];
test.after(async () => {
  if (created.length) await pool.query('DELETE FROM threat_reports WHERE id = ANY($1)', [created]);
  await pool.end();
});

const N = 100000 + crypto.randomInt(800000);
const CVE = (i) => `CVE-2099-${N + i}`;
const REASON = 'Source names these ids; the model returned none';

async function finalizedReport() {
  const document = createCanonicalDocument({
    title: 'Security bulletin',
    blocks: [
      { id: 'h1', type: 'heading', level: 2, text: 'Security issues addressed' },
      createTableBlock({ id: 't1', headers: ['CVE', 'Notes'], rows: [[`${CVE(1)} Remote Code Execution`, 'Patched'], [`${CVE(2)} Privilege escalation`, 'Patched']] }),
      { id: 'p1', type: 'paragraph', text: `Attackers exploited ${CVE(3)} before the release.` }
    ],
    meta: { source_url: 'https://vendor.example/bulletin/' }
  });
  const report = await createThreatReport(pool, { title: `itest-meta-${crypto.randomUUID()}`, source_type: 'url', source_url: `https://vendor.example/${crypto.randomUUID()}/` });
  created.push(report.id);
  await pool.query(
    `UPDATE threat_reports SET canonical_document = $2::jsonb, import_status = 'ready', analysis_status = 'ready', finalized_at = NOW(), summary = 'Stored summary' WHERE id = $1`,
    [report.id, JSON.stringify(document)]
  );
  await pool.query(
    `INSERT INTO threat_report_candidates (report_id, candidate_type, original_value, normalized_value, assessment, review_status, is_ioc)
     VALUES ($1,'domain','kept.example','kept.example','context_only','context_only',true)`,
    [report.id]
  );
  const known = await upsertEntity(pool, { entity_type: 'vulnerability', name: CVE(3) });
  await linkReportEntity(pool, report.id, known.id, { evidence_text: 'model evidence' });
  return getReportById(pool, report.id);
}
const snapshot = async (id) => (await pool.query(
  `SELECT r.import_status, r.analysis_status, r.finalized_at, r.summary,
          (SELECT json_agg(c ORDER BY c.id) FROM threat_report_candidates c WHERE c.report_id = r.id) AS candidates,
          (SELECT COUNT(*)::int FROM threat_relationships x WHERE x.report_id = r.id) AS relationships
   FROM threat_reports r WHERE r.id = $1`, [id])).rows[0];
const entities = async (id) => (await pool.query(
  `SELECT e.name, e.entity_type, l.evidence_text FROM threat_report_entities l JOIN threat_entities e ON e.id = l.entity_id WHERE l.report_id = $1 ORDER BY e.name`, [id])).rows;
const audits = async (publicId, action) => (await pool.query(`SELECT metadata, after_data FROM audit_logs WHERE action = $1 AND metadata::text LIKE '%' || $2 || '%'`, [action, publicId]).catch(async () =>
  pool.query(`SELECT metadata FROM audit_logs WHERE action = $1 AND entity_id = $2`, [action, publicId]))).rows;

test('link-asserted-cves links only the missing ids, audited, and is idempotent', opts, async () => {
  const report = await finalizedReport();
  const before = await snapshot(report.id);
  const dry = await linkAssertedCves(pool, { report: report.public_id });
  assert.deepEqual([dry.action, dry.entities.map((e) => e.name)], ['would_link', [CVE(1), CVE(2)]]);
  assert.equal((await linkAssertedCves(pool, { report: report.public_id, apply: true })).code, 'reason_required');
  assert.equal((await entities(report.id)).length, 1);

  const { rows: [job] } = await pool.query(`INSERT INTO threat_library_jobs (report_id, job_type, status) VALUES ($1,'analyze','running') RETURNING id`, [report.id]);
  assert.equal((await linkAssertedCves(pool, { report: report.public_id, apply: true, explicitReason: REASON })).code, 'analysis_already_running');
  await pool.query('DELETE FROM threat_library_jobs WHERE id = $1', [job.id]);

  const done = await linkAssertedCves(pool, { report: report.public_id, apply: true, explicitReason: REASON });
  assert.deepEqual([done.action, done.metadata.links_added], ['applied', 2]);
  const after = await entities(report.id);
  assert.deepEqual(after.map((e) => [e.name, e.entity_type]), [1, 2, 3].map((i) => [CVE(i), 'vulnerability']));
  assert.match(after[1].evidence_text, /Privilege escalation \| Patched/);
  assert.equal(after[2].evidence_text, 'model evidence');
  assert.deepEqual(await snapshot(report.id), before);
  assert.equal((await linkAssertedCves(pool, { report: report.public_id, apply: true, explicitReason: REASON })).action, 'noop');
  assert.equal((await audits(report.public_id, 'threat_library.entity_links.added')).length, 1);
});

test('a failed audit write rolls the correction back', opts, async () => {
  const report = await finalizedReport();
  const auditService = { auditLogInTransaction: async () => { throw new Error('audit unavailable'); } };
  await assert.rejects(linkAssertedCves(pool, { report: report.public_id, apply: true, explicitReason: REASON }, { auditService }), /audit unavailable/);
  assert.equal((await entities(report.id)).length, 1);
});

test('set-publication-date fills a missing date from the retained source and never replaces one', opts, async () => {
  const report = await finalizedReport();
  const before = await snapshot(report.id);
  const loadHtml = async () => `<html><head><title>Security bulletin</title></head><body><main><h1>Security bulletin</h1><table><tr><td>Date</td><td>Update/action</td></tr>
    <tr><td>29 December, 2026 10:00am (AEDT)</td><td>Published the security bulletin</td></tr></table></main></body></html>`;
  assert.equal((await setPublicationDate(pool, { report: report.public_id }, { loadHtml })).action, 'would_set');
  assert.equal((await getReportById(pool, report.id)).published_at, null);
  const done = await setPublicationDate(pool, { report: report.public_id, apply: true, explicitReason: REASON }, { loadHtml });
  assert.equal(done.action, 'applied');
  const row = await getReportById(pool, report.id);
  assert.deepEqual([new Date(row.published_at).toISOString(), row.published_at_source, row.published_at_precision], ['2026-12-29T00:00:00.000Z', 'visible_date', 'date']);
  assert.deepEqual(await snapshot(report.id), before);
  const again = await setPublicationDate(pool, { report: report.public_id, apply: true, explicitReason: REASON }, { loadHtml: async () => { throw new Error('not read'); } });
  assert.deepEqual([again.action, again.reason], ['noop', 'already_populated']);
  assert.equal((await audits(report.public_id, 'threat_library.publication_date.set')).length, 1);
});
