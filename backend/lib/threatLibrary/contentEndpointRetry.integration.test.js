/**
 * Retry of a report whose first import found only a JavaScript shell (real
 * Postgres, real pipeline, loopback publisher): the same report row is
 * recovered, and nothing an analyst or the import recorded on it is lost.
 *
 * ALLOW_THREAT_LIBRARY_DB_TESTS=1 with a migrated throwaway database.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';
import { createJob, createThreatReport } from './store.js';
import { runAnalysisPipeline } from './pipeline.js';
import { ingestUrlToCanonicalDocument } from './urlIngest.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const ARTICLE = JSON.parse(fs.readFileSync(path.join(here, 'extract', 'fixtures', 'content-endpoint-article.json'), 'utf8'));
const SHELL = `<!doctype html><html><head><title>CERT-UA</title></head><body><app-root></app-root>${'<script src="/a.js"></script>'.repeat(9)}</body></html>`;

const pool = new pg.Pool({
  host: process.env.DB_HOST || 'localhost',
  port: Number(process.env.DB_PORT || 5432),
  user: process.env.DB_USER || 'talonhound',
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || 'talonhound',
  connectionTimeoutMillis: 5000
});
let hasDb = false;
if (process.env.ALLOW_THREAT_LIBRARY_DB_TESTS === '1') {
  hasDb = await pool.query('SELECT failure_details FROM threat_reports LIMIT 0').then(() => true, () => false);
}
const opts = { skip: hasDb ? false : 'set ALLOW_THREAT_LIBRARY_DB_TESTS=1 with a migrated throwaway database to run' };

const previousStorage = process.env.THREAT_LIBRARY_STORAGE_DIR;
const storage = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-content-endpoint-'));
process.env.THREAT_LIBRARY_STORAGE_DIR = storage;
test.after(async () => {
  if (previousStorage === undefined) delete process.env.THREAT_LIBRARY_STORAGE_DIR;
  else process.env.THREAT_LIBRARY_STORAGE_DIR = previousStorage;
  fs.rmSync(storage, { recursive: true, force: true });
  await pool.end();
});

test('a failed JavaScript-shell import is recovered in place by Retry', opts, async () => {
  const articleId = String(crypto.randomInt(1_000_000, 9_999_999));
  let served = { ...ARTICLE, id: 1 };
  const server = http.createServer((req, res) => {
    const api = req.url.startsWith('/api/');
    res.writeHead(200, { 'Content-Type': api ? 'application/json' : 'text/html' });
    res.end(api ? JSON.stringify(served) : SHELL);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://cert.gov.ua:${server.address().port}/article/${articleId}`;
  const deps = {
    ingestUrl: (u) => ingestUrlToCanonicalDocument(u, {
      timeoutMs: 5000,
      fetchDeps: { lookup: async () => [{ address: '127.0.0.1', family: 4 }], isForbiddenAddress: () => false },
      contentEndpoint: { sleep: async () => {} }
    }),
    analyzeThreatDocument: async () => { throw Object.assign(new Error('schema'), { code: 'ai_output_schema_error' }); }
  };
  const load = async (id) => (await pool.query('SELECT * FROM threat_reports WHERE id = $1', [id])).rows[0];

  const created = await createThreatReport(pool, { title: url, source_type: 'url', source_url: url, source_url_canonical: url, tlp: 'amber', tlp_source: 'analyst' });
  try {
    const before = await load(created.id);
    const first = await createJob(pool, { reportId: created.id, jobType: 'analyze' });
    const failed = await runAnalysisPipeline(pool, { reportId: created.id, jobId: first.id, jobType: 'analyze' }, deps);
    assert.equal(failed.ok, false);
    const afterFailure = await load(created.id);
    assert.equal(afterFailure.import_status, 'failed');
    assert.equal(afterFailure.failure_stage, 'fetching');
    assert.equal(afterFailure.failure_code, 'content_endpoint_mismatch');
    assert.equal(afterFailure.failure_details.extraction.fallback.outcome, 'different_article_returned');
    assert.equal(afterFailure.canonical_document, null, 'the other article is never stored');

    served = { ...ARTICLE, id: Number(articleId) };
    const second = await createJob(pool, { reportId: created.id, jobType: 'retry' });
    const retried = await runAnalysisPipeline(pool, { reportId: created.id, jobId: second.id, jobType: 'retry', resumeAnalysis: true }, deps);
    assert.equal(retried.ok, true, JSON.stringify(retried));

    const after = await load(created.id);
    for (const column of ['id', 'public_id', 'portable_id', 'source_url', 'source_url_canonical', 'tlp', 'tlp_source']) {
      assert.deepEqual(after[column], before[column], column);
    }
    assert.equal(new Date(after.created_at).getTime(), new Date(before.created_at).getTime());
    assert.equal(after.title, ARTICLE.title);
    assert.equal(after.analysis_status, 'review_required');
    assert.equal(after.finalized_at, null);
    assert.equal(after.failure_code, null);

    const { rows: artifacts } = await pool.query(
      `SELECT storage_key, source_metadata FROM threat_report_artifacts WHERE report_id = $1 AND artifact_type = 'url_fetch' ORDER BY id`,
      [created.id]
    );
    assert.equal(artifacts.length, 2, 'the failed fetch stays in the history');
    assert.equal(artifacts[0].source_metadata.failure_code, 'content_endpoint_mismatch');
    assert.ok(artifacts[1].storage_key, 'the article is retained');
    assert.equal(artifacts[1].source_metadata.extraction.fallback.article_id, articleId);

    const { rows: candidates } = await pool.query('SELECT normalized_value, review_status FROM threat_report_candidates WHERE report_id = $1', [created.id]);
    assert.ok(candidates.some((c) => c.normalized_value === 'evil-portal.top'));
    assert.ok(candidates.every((c) => c.review_status === 'pending'), 'nothing is decided for the analyst');
    const { rows: [{ n }] } = await pool.query('SELECT COUNT(*)::int AS n FROM threat_reports WHERE source_url = $1', [url]);
    assert.equal(n, 1, 'no second report');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    for (const table of ['threat_report_ioc_sources', 'threat_report_candidates', 'threat_library_analysis_chunks', 'threat_library_jobs', 'threat_report_entities', 'threat_relationships', 'threat_report_artifacts']) {
      await pool.query(`DELETE FROM ${table} WHERE report_id = $1`, [created.id]);
    }
    await pool.query('DELETE FROM threat_reports WHERE id = $1', [created.id]);
  }
});
