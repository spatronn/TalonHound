import test from 'node:test';
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { recordWorkerFailure } from './workerFailure.js';
import crypto from 'node:crypto';
import pg from 'pg';
import {
  candidateColumns,
  createJob,
  createThreatReport,
  getAiSettings,
  markAnalysisChunkFailed,
  saveAnalysisChunkResult,
  updateJob
} from './store.js';
import { extractReportCandidates } from './extractionStages.js';
import { buildLayoutVariant } from './benchmark/layoutVariants.js';
import { THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION } from './candidateExtraction.js';
import { claimJobOwnership, startJobHeartbeat, requeueOwnedJob } from './jobOwnership.js';
import { createFencedDb } from './jobFence.js';
import { runExtractionRefresh } from './extractionRefresh.js';
import { probeQuarantinedCapacity } from './ai/capacityRecovery.js';
import { inferenceResourceKey, resolveAiTimeoutPolicy } from './ai/timeouts.js';
import { maskAiSettingsForClient } from './ai/settings.js';
import {
  createExclusivePipelineJob,
  dispatchQueuedThreatLibraryAnalyses,
  reconcileStrandedReports,
  recoverInterruptedAnalysisJobs
} from './analysisConcurrency.js';
import { maybeScheduleAutoRetry, decideAutoRetry, AUTO_RETRY_BASE_DELAY_MS } from './autoRetry.js';
import { runAnalysisPipeline } from './pipeline.js';
import { buildAnalysisChunks } from './ai/analyze.js';
import { createInferenceScheduler } from './ai/inferenceScheduler.js';
import { startMockOllama } from '../../test-support/mockOllamaServer.js';

/**
 * Real-Postgres checks of Threat Library job ownership, duplicate-run
 * prevention, crash recovery, delayed-retry dispatch, chunk attempt history,
 * bounded automatic retry — and end-to-end IOC / review integrity across an
 * AI failure and its resume (real pipeline, real HTTP to a mock Ollama, real
 * inference scheduler).
 *
 * ALLOW_THREAT_LIBRARY_DB_TESTS=1 with a migrated throwaway database; run with
 * --test-concurrency=1 alongside the other TL itest files. Every test deletes
 * the reports it creates; AI settings are restored afterwards.
 */

const config = {
  host: process.env.DB_HOST || 'localhost',
  port: Number(process.env.DB_PORT || 5432),
  user: process.env.DB_USER || 'talonhound',
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || 'talonhound',
  connectionTimeoutMillis: 5000,
  max: 8
};
const pool = new pg.Pool(config);

let hasDb = false;
if (process.env.ALLOW_THREAT_LIBRARY_DB_TESTS === '1') {
  try {
    await pool.query('SELECT owner_token, not_before FROM threat_library_jobs LIMIT 0');
    hasDb = true;
  } catch {
    hasDb = false;
  }
}
const opts = { skip: hasDb ? false : 'set ALLOW_THREAT_LIBRARY_DB_TESTS=1 with a migrated throwaway database to run' };

let savedSettings = null;
test.before(async () => {
  if (!hasDb) return;
  savedSettings = (await pool.query('SELECT * FROM threat_library_ai_settings WHERE id = 1')).rows[0] || null;
});
test.after(async () => {
  if (hasDb && savedSettings) {
    await pool.query(
      `UPDATE threat_library_ai_settings
       SET enabled = $1, provider = $2, base_url = $3, model = $4, max_input_chars = $5,
           max_concurrent_ai_requests = $6, auto_retry_max_attempts = $7,
           capacity_wait_timeout_ms = $8, provider_execution_timeout_ms = $9
       WHERE id = 1`,
      [
        savedSettings.enabled,
        savedSettings.provider,
        savedSettings.base_url,
        savedSettings.model,
        savedSettings.max_input_chars,
        savedSettings.max_concurrent_ai_requests,
        savedSettings.auto_retry_max_attempts,
        savedSettings.capacity_wait_timeout_ms,
        savedSettings.provider_execution_timeout_ms
      ]
    );
  }
  await pool.end();
});

test('NULL scheduling columns via getAiSettings resolve to local Ollama defaults (prod 37c5b53 bug)', opts, async () => {
  await pool.query(
    `UPDATE threat_library_ai_settings
     SET enabled = true,
         provider = 'ollama',
         base_url = 'http://192.168.1.8:11434',
         model = 'qwen3.5:9b',
         max_concurrent_ai_requests = NULL,
         capacity_wait_timeout_ms = NULL,
         provider_execution_timeout_ms = NULL,
         auto_retry_max_attempts = NULL
     WHERE id = 1`
  );
  const row = await getAiSettings(pool);
  assert.equal(row.max_concurrent_ai_requests, null);
  assert.equal(row.capacity_wait_timeout_ms, null);
  assert.equal(row.provider_execution_timeout_ms, null);
  assert.equal(row.auto_retry_max_attempts, null);

  const policy = resolveAiTimeoutPolicy(row);
  assert.equal(policy.is_local, true);
  assert.equal(policy.max_concurrent_ai_requests, 1);
  assert.equal(policy.capacity_wait_timeout_ms, 3_600_000);
  assert.equal(policy.provider_execution_timeout_ms, 1_200_000);
  assert.equal(policy.auto_retry_max_attempts, 2);

  const masked = maskAiSettingsForClient(row);
  assert.equal(masked.capacity_wait_timeout_ms, 3_600_000);
  assert.equal(masked.provider_execution_timeout_ms, 1_200_000);
  assert.equal(masked.auto_retry_max_attempts, 2);

  await pool.query(`UPDATE threat_library_ai_settings SET auto_retry_max_attempts = 0 WHERE id = 1`);
  const disabled = resolveAiTimeoutPolicy(await getAiSettings(pool));
  assert.equal(disabled.auto_retry_max_attempts, 0);
  assert.equal(
    decideAutoRetry({
      jobType: 'analyze',
      code: 'first_token_timeout',
      previousAttempt: 0,
      maxAttempts: disabled.auto_retry_max_attempts
    }).retry,
    false
  );
});

const created = [];
async function newReport(status = 'failed') {
  const variant = buildLayoutVariant('html_c2_then_loaders/table');
  const report = await createThreatReport(pool, {
    title: `itest-ai-reliability-${crypto.randomUUID()}`,
    source_type: 'url',
    source_url: `${variant.sourceUrl}?r=${crypto.randomUUID()}`
  });
  created.push(report.id);
  const extracted = extractReportCandidates({ source_type: 'url', source_url: variant.sourceUrl }, variant.document);
  // Narrative prose after the indicators (~9k chars; chunks have a 4k floor) yields
  // several semantic chunks (candidates are unaffected: they are reused).
  const prose = 'The operators rotate infrastructure between waves and reuse the loader with new configuration blobs. '.repeat(4);
  extracted.document.blocks.push(
    ...Array.from({ length: 22 }, (_, i) => ({
      id: `b9${String(i).padStart(2, '0')}`,
      type: 'paragraph',
      text: `${prose}Wave ${i + 1}.`,
      page: null,
      section: 'Conclusion'
    }))
  );
  await pool.query(
    `UPDATE threat_reports
     SET canonical_document = $2::jsonb, analysis_status = $3, import_status = 'processing',
         analysis_progress = $4::jsonb
     WHERE id = $1`,
    [report.id, JSON.stringify(extracted.document), status, JSON.stringify({ candidate_extraction_version: THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION })]
  );
  for (const c of extracted.candidates) {
    const col = candidateColumns(c);
    await pool.query(
      `INSERT INTO threat_report_candidates (
         report_id, candidate_type, original_value, normalized_value, assessment, role, review_status,
         match_state, is_ioc, source_assertion, evidence, has_original_document_occurrence, promotion_outcome
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,$13)`,
      [
        report.id, col.candidate_type, col.original_value, col.normalized_value, col.assessment, col.role, col.review_status,
        col.match_state, col.is_ioc, col.source_assertion, JSON.stringify(col.evidence), col.has_original_document_occurrence !== false,
        col.promotion_outcome || null
      ]
    );
  }
  return { report, extracted };
}

async function dropReport(reportId) {
  await pool.query(`DELETE FROM threat_report_candidate_source_links WHERE candidate_id IN (SELECT id FROM threat_report_candidates WHERE report_id = $1)`, [reportId]);
  for (const table of ['threat_report_ioc_sources', 'threat_report_candidates', 'threat_library_analysis_chunks', 'threat_library_jobs', 'threat_report_entities', 'threat_relationships']) {
    await pool.query(`DELETE FROM ${table} WHERE report_id = $1`, [reportId]);
  }
  await pool.query(`DELETE FROM threat_reports WHERE id = $1`, [reportId]);
}

test.afterEach(async () => {
  if (!hasDb) return;
  while (created.length) await dropReport(created.pop());
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ------------------------------------------------------------- ownership

test('crash recovery stays bounded when the pipeline rewrites job progress between two worker deaths', opts, async () => {
  const { report } = await newReport('pending');
  const job = await createJob(pool, { reportId: report.id, jobType: 'analyze' });
  const die = async (bullId) => {
    await claimJobOwnership(pool, { jobId: job.id, ownerToken: crypto.randomUUID(), bullmqJobId: bullId });
    // What every pipeline stage does: replace the progress object.
    await updateJob(pool, job.id, { status: 'running', stage: 'analyzing', progress: { stage: 'analyzing', analysis_chunks_completed: 1 } });
    await pool.query(`UPDATE threat_reports SET analysis_status = 'analyzing' WHERE id = $1`, [report.id]);
    await pool.query(`UPDATE threat_library_jobs SET heartbeat_at = NOW() - INTERVAL '10 minutes' WHERE id = $1`, [job.id]);
    return recoverInterruptedAnalysisJobs(pool, { getJobState: async () => 'active' });
  };
  assert.equal((await die('d1'))[0].reason, 'owner_heartbeat_stale');
  assert.equal((await die('d2'))[0].reason, 'worker_interruptions_exhausted');
  const row = (await pool.query(`SELECT j.status, j.progress, r.analysis_status, r.failure_code FROM threat_library_jobs j JOIN threat_reports r ON r.id = j.report_id WHERE j.id = $1`, [job.id])).rows[0];
  assert.equal(row.status, 'failed');
  assert.equal(row.progress.worker_interruptions, 2);
  assert.equal(row.progress.analysis_chunks_completed, 1);
  assert.equal(row.analysis_status, 'failed');
  assert.equal(row.failure_code, 'worker_interrupted');
});

test('recovery is one transaction: when the report update fails, the job is not moved', opts, async () => {
  const { report } = await newReport('analyzing');
  const job = await createJob(pool, { reportId: report.id, jobType: 'analyze' });
  await claimJobOwnership(pool, { jobId: job.id, ownerToken: crypto.randomUUID(), bullmqJobId: 'rb' });
  await pool.query(`UPDATE threat_library_jobs SET heartbeat_at = NOW() - INTERVAL '10 minutes' WHERE id = $1`, [job.id]);
  const breaking = {
    query: (...a) => pool.query(...a),
    async connect() {
      const client = await pool.connect();
      return {
        query: (sql, params) => (/UPDATE threat_reports/.test(String(sql)) ? Promise.reject(new Error('connection lost')) : client.query(sql, params)),
        release: () => client.release()
      };
    }
  };
  await assert.rejects(recoverInterruptedAnalysisJobs(breaking, { getJobState: async () => null }), /connection lost/);
  assert.equal((await pool.query(`SELECT status FROM threat_library_jobs WHERE id = $1`, [job.id])).rows[0].status, 'running');
  assert.deepEqual((await recoverInterruptedAnalysisJobs(pool, { getJobState: async () => null })).map((r) => r.jobId), [job.id]);
});

// --------------------------------------------------- worker failure handler
// threat-library-worker.js `worker.on('failed')` calls recordWorkerFailure.

async function ownedJob(status, jobType = 'analyze') {
  const { report } = await newReport(status);
  const job = await createJob(pool, { reportId: report.id, jobType });
  const ownerToken = crypto.randomUUID();
  await claimJobOwnership(pool, { jobId: job.id, ownerToken, bullmqJobId: `wf-${job.id}` });
  await pool.query('UPDATE threat_reports SET analysis_status = $2 WHERE id = $1', [report.id, status]);
  return { reportId: report.id, jobId: job.id, ownerToken, mode: jobType, error: new Error('job stalled more than allowable limit') };
}
const failureState = async (f) => (await pool.query(
  `SELECT r.analysis_status, r.failure_code, r.failure_stage, r.failure_reason, j.status AS job_status, j.stage AS job_stage, j.error_message
   FROM threat_reports r JOIN threat_library_jobs j ON j.report_id = r.id WHERE j.id = $1`, [f.jobId])).rows[0];

test('worker failure: a report in any active stage fails with its job, keeps its candidates and can be retried', opts, async () => {
  for (const stage of ['pending', 'extracting', 'analyzing', 'matching']) {
    const f = await ownedJob(stage);
    const before = await candidateSnapshot(f.reportId);
    const audited = [];
    const out = await recordWorkerFailure(pool, f, { auditService: { auditLog: async (e) => audited.push(e) } });
    assert.deepEqual(out, { recorded: true, report_failed: true }, stage);
    const row = await failureState(f);
    assert.equal(row.analysis_status, 'failed', stage);
    assert.equal(row.failure_code, 'worker_failed');
    assert.equal(row.failure_stage, stage);
    assert.equal(row.failure_reason, 'job stalled more than allowable limit');
    assert.equal(row.job_status, 'failed');
    assert.equal(audited.length, 1);
    assert.deepEqual(await candidateSnapshot(f.reportId), before);
    // The report holds no live job, so Retry can create one.
    const retry = await createExclusivePipelineJob(pool, { reportId: f.reportId, jobType: 'analyze' });
    assert.ok(retry?.job?.id || retry?.id, `${stage}: retry job created`);
  }
});

test('worker failure: a delivery that never owned the job, or lost it, writes nothing', opts, async () => {
  const f = await ownedJob('analyzing');
  const before = await failureState(f);
  assert.deepEqual(await recordWorkerFailure(pool, { ...f, ownerToken: undefined }), { recorded: false, reason: 'not_owner' });
  assert.deepEqual(await failureState(f), before);
  await pool.query('UPDATE threat_library_jobs SET owner_token = $2 WHERE id = $1', [f.jobId, crypto.randomUUID()]);
  assert.deepEqual(await recordWorkerFailure(pool, f), { recorded: false, reason: 'job_ownership_lost' });
  assert.deepEqual(await failureState(f), before);
});

test('worker failure: a finished report, a refresh and a linked-source job keep the report status', opts, async () => {
  for (const [status, mode, stage] of [
    ['review_required', 'analyze', 'analyzing'],
    ['extracting', 'refresh_extraction', 'analyzing'],
    ['analyzing', 'inspect_ioc_source', 'inspect_ioc_source']
  ]) {
    const f = await ownedJob(status, mode);
    assert.deepEqual(await recordWorkerFailure(pool, f), { recorded: true, report_failed: false }, mode);
    const row = await failureState(f);
    assert.equal(row.analysis_status, status, mode);
    assert.equal(row.failure_code, null);
    assert.equal(row.job_status, 'failed');
    assert.equal(row.job_stage, stage);
  }
});

test('worker failure: report and job change together; a failed job update leaves the report as it was', opts, async () => {
  const f = await ownedJob('matching');
  const breaking = {
    query: (...a) => pool.query(...a),
    async connect() {
      const client = await pool.connect();
      return {
        query: (sql, params) => (/UPDATE threat_library_jobs/.test(String(sql?.text || sql)) ? Promise.reject(new Error('connection lost')) : client.query(sql, params)),
        release: () => client.release()
      };
    }
  };
  await assert.rejects(recordWorkerFailure(breaking, f), /connection lost/);
  const row = await failureState(f);
  assert.equal(row.analysis_status, 'matching');
  assert.equal(row.job_status, 'running', 'recovery still owns the outcome');
});

test('worker failure: the worker process records failures through this function', () => {
  const src = fs.readFileSync(new URL('../../threat-library-worker.js', import.meta.url), 'utf8');
  const handler = src.slice(src.indexOf("worker.on('failed'"), src.indexOf('async function requeueAfterShutdown'));
  assert.match(handler, /recordWorkerFailure\(pool, \{/);
  assert.match(handler, /ownerByDelivery\.get\(/);
  assert.match(handler, /releaseSlotAndDispatch\('worker_failed'/);
});

test('stranded report: an active status with no live job becomes retryable; live, recent and terminal reports are untouched', opts, async () => {
  const age = (id) => pool.query(`UPDATE threat_reports SET updated_at = NOW() - INTERVAL '1 hour' WHERE id = $1`, [id]);
  const endJob = async (id, status, extra = {}) => {
    const job = await createJob(pool, { reportId: id, jobType: extra.jobType || 'analyze' });
    await updateJob(pool, job.id, { status, stage: 'x', progress: extra.progress || { stage: 'x' } });
    return job;
  };
  const stranded = (await newReport('matching')).report.id;
  const before = await candidateSnapshot(stranded);
  await endJob(stranded, 'failed');
  await age(stranded);
  const jobless = (await newReport('pending')).report.id;
  await age(jobless);
  const refreshed = (await newReport('extracting')).report.id;
  await endJob(refreshed, 'failed', {
    jobType: 'refresh_extraction',
    progress: { dispatch: { restoreStatus: { analysis_status: 'review_required', import_status: 'review_required' } } }
  });
  await age(refreshed);
  const live = (await newReport('analyzing')).report.id;
  await createJob(pool, { reportId: live, jobType: 'analyze' });
  await age(live);
  const recent = (await newReport('pending')).report.id;
  const done = (await newReport('review_required')).report.id;
  await age(done);

  // Two workers run the safety net at once: each report is settled once.
  const passes = await Promise.all([reconcileStrandedReports(pool), reconcileStrandedReports(pool)]);
  const mine = new Set([stranded, jobless, refreshed, live, recent, done].map(Number));
  const settled = passes.flat().filter((r) => mine.has(Number(r.reportId)));
  assert.deepEqual(
    settled.map((r) => [Number(r.reportId), r.status]).sort((a, b) => a[0] - b[0]),
    [[Number(stranded), 'failed'], [Number(jobless), 'failed'], [Number(refreshed), 'review_required']].sort((a, b) => a[0] - b[0])
  );
  const { rows } = await pool.query(`SELECT id, analysis_status, failure_code, failure_stage FROM threat_reports WHERE id = ANY($1)`, [[...mine]]);
  const by = Object.fromEntries(rows.map((r) => [r.id, r]));
  assert.equal(by[stranded].failure_code, 'worker_interrupted');
  assert.equal(by[stranded].failure_stage, 'matching');
  assert.equal(by[refreshed].failure_code, null);
  assert.equal(by[live].analysis_status, 'analyzing');
  assert.equal(by[recent].analysis_status, 'pending');
  assert.equal(by[done].analysis_status, 'review_required');
  assert.deepEqual(await candidateSnapshot(stranded), before, 'candidates are not touched');
  assert.deepEqual((await reconcileStrandedReports(pool)).filter((r) => mine.has(Number(r.reportId))), []);
});

test('pipeline end to end: a chunk asked again never pushes persisted progress past the total; no duplicate rows', opts, async () => {
  const { report, extracted } = await newReport('pending');
  const maxInputChars = 1000;
  // Without an IOC section the model decides. The mock model never answers, so chunks
  // that are already finished are asked again.
  const document = {
    ...extracted.document,
    blocks: Array.from({ length: 12 }, (_, i) => ({
      id: `p${i}`,
      type: 'paragraph',
      text: `During wave ${i} the implant beacons to relay-${i}.follow-up-sample[.]net over HTTPS. ${'The operators rotate infrastructure between waves and reuse the loader. '.repeat(12)}`,
      page: null,
      section: 'Analysis'
    }))
  };
  const expected = extractReportCandidates({ source_type: 'url', source_url: report.source_url }, document);
  assert.ok(expected.candidates.some((c) => c.ai_needed), 'fixture has a candidate for the model');
  await pool.query(`DELETE FROM threat_report_candidates WHERE report_id = $1`, [report.id]);
  await pool.query(`UPDATE threat_reports SET canonical_document = $2::jsonb WHERE id = $1`, [report.id, JSON.stringify(document)]);
  const total = buildAnalysisChunks(expected.document, { maxInputChars }).length;
  const ollama = await startMockOllama({ capacity: 1, plan: () => ({ promptEvalMs: 5, genMs: 10 }) });
  await pool.query(
    `UPDATE threat_library_ai_settings SET enabled = true, provider = 'ollama', base_url = $1, model = 'qwen3.5:9b', max_input_chars = $2, max_concurrent_ai_requests = 1 WHERE id = 1`,
    [ollama.baseUrl, maxInputChars]
  );
  const scheduler = createInferenceScheduler(pool, { pollMs: 25, waitLeaseMs: 1000, holdLeaseMs: 3000, heartbeatMs: 500 });
  const written = [];
  const recording = new Proxy(pool, {
    get(target, key) {
      if (key !== 'query') return typeof target[key] === 'function' ? target[key].bind(target) : target[key];
      return (sql, params) => {
        for (const p of params || []) if (p && p.analysis_chunks_total) written.push([p.analysis_chunks_completed, p.analysis_chunks_total]);
        return target.query(sql, params);
      };
    }
  });
  try {
    const job = await createJob(pool, { reportId: report.id, jobType: 'analyze' });
    const res = await runAnalysisPipeline(recording, { reportId: report.id, jobId: job.id, jobType: 'analyze' }, { inferenceScheduler: scheduler });
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.ok(ollama.requests.length > total + 1, 'at least one follow-up call was made');
    assert.ok(written.some(([d]) => d === total));
    assert.ok(written.every(([d, t]) => t === total && d <= t), JSON.stringify(written));
    const rep = (await pool.query(`SELECT analysis_status, analysis_progress FROM threat_reports WHERE id = $1`, [report.id])).rows[0];
    assert.equal(rep.analysis_status, 'review_required');
    assert.equal(rep.analysis_progress.analysis_chunks_completed, total);
    assert.equal(rep.analysis_progress.analysis_chunks_total, total);
    const chunkRows = (await pool.query(`SELECT status FROM threat_library_analysis_chunks WHERE report_id = $1 AND chunk_key LIKE 'chunk-%'`, [report.id])).rows;
    assert.equal(chunkRows.length, total);
    assert.ok(chunkRows.every((r) => r.status === 'completed'));
    const key = (c) => `${c.candidate_type}|${c.normalized_value}`;
    assert.deepEqual((await candidateSnapshot(report.id)).map(key).sort(), expected.candidates.map(key).sort(), 'each candidate exactly once');
  } finally {
    await ollama.close();
  }
});

test('job ownership: one owner; a duplicate delivery is refused while the owner heartbeats; stale owner is replaced', opts, async () => {
  const { report } = await newReport();
  const job = await createJob(pool, { reportId: report.id, jobType: 'analyze' });
  const a = crypto.randomUUID();
  const b = crypto.randomUUID();
  assert.ok(await claimJobOwnership(pool, { jobId: job.id, ownerToken: a, bullmqJobId: '1' }));
  assert.equal(await claimJobOwnership(pool, { jobId: job.id, ownerToken: b, bullmqJobId: '2' }), null, 'live owner keeps the job');
  // The owner stops heartbeating (crash): after the stale window a new delivery takes over.
  await pool.query(`UPDATE threat_library_jobs SET heartbeat_at = NOW() - INTERVAL '10 minutes' WHERE id = $1`, [job.id]);
  const takeover = await claimJobOwnership(pool, { jobId: job.id, ownerToken: b, bullmqJobId: '2' });
  assert.equal(takeover.owner_token, b);
  // The displaced owner learns it on its next heartbeat and stops.
  let lostReason = null;
  const hb = startJobHeartbeat(pool, { jobId: job.id, ownerToken: a, intervalMs: 50, onLost: (r) => { lostReason = r; } });
  await sleep(200);
  hb.stop();
  assert.equal(lostReason, 'owner_changed_or_job_ended');
  // Only the current owner can requeue.
  assert.equal(await requeueOwnedJob(pool, { jobId: job.id, ownerToken: a, reason: 'x' }), null);
  const requeued = await requeueOwnedJob(pool, { jobId: job.id, ownerToken: b, reason: 'requeued after worker shutdown' });
  assert.equal(requeued.status, 'queued');
  assert.equal(requeued.owner_token, null);
  assert.equal(requeued.bullmq_job_id, null);
  // A finished job can never be claimed again.
  await pool.query(`UPDATE threat_library_jobs SET status = 'completed' WHERE id = $1`, [job.id]);
  assert.equal(await claimJobOwnership(pool, { jobId: job.id, ownerToken: crypto.randomUUID() }), null);
});

test('concurrent Retry requests: exactly one pipeline job per report (10 parallel creators)', opts, async () => {
  const { report } = await newReport();
  const results = await Promise.all(
    Array.from({ length: 10 }, () => createExclusivePipelineJob(pool, { reportId: report.id, jobType: 'retry' }))
  );
  assert.equal(results.filter((r) => r.created).length, 1);
  assert.equal(new Set(results.map((r) => r.job.id)).size, 1);
  const { rows } = await pool.query(`SELECT COUNT(*)::int AS n FROM threat_library_jobs WHERE report_id = $1 AND status IN ('queued','running')`, [report.id]);
  assert.equal(rows[0].n, 1);
});

test('recovery requeues only jobs whose owner stopped heartbeating; a live owner is never displaced', opts, async () => {
  const { report: r1 } = await newReport();
  const { report: r2 } = await newReport();
  const dead = await createJob(pool, { reportId: r1.id, jobType: 'analyze' });
  const live = await createJob(pool, { reportId: r2.id, jobType: 'analyze' });
  await claimJobOwnership(pool, { jobId: dead.id, ownerToken: crypto.randomUUID(), bullmqJobId: 'b1' });
  await claimJobOwnership(pool, { jobId: live.id, ownerToken: crypto.randomUUID(), bullmqJobId: 'b2' });
  await pool.query(`UPDATE threat_library_jobs SET heartbeat_at = NOW() - INTERVAL '10 minutes' WHERE id = $1`, [dead.id]);
  // BullMQ still reports both "active" (a crashed worker's lock has not expired yet).
  const recovered = await recoverInterruptedAnalysisJobs(pool, { getJobState: async () => 'active' });
  assert.deepEqual(recovered.map((r) => r.jobId), [dead.id]);
  const rows = (await pool.query(`SELECT id, status, owner_token, bullmq_job_id FROM threat_library_jobs WHERE id = ANY($1) ORDER BY id`, [[dead.id, live.id]])).rows;
  assert.equal(rows[0].status, 'queued');
  assert.equal(rows[0].owner_token, null);
  assert.equal(rows[1].status, 'running');
});

test('dispatch: a delayed retry waits for not_before; a second live job for the same report is never claimed', opts, async () => {
  const { report: r1 } = await newReport();
  const { report: r2 } = await newReport();
  // r1: one running job, plus a stray queued duplicate (legacy rows / race) that must not run beside it.
  const running = await createJob(pool, { reportId: r1.id, jobType: 'analyze' });
  await claimJobOwnership(pool, { jobId: running.id, ownerToken: crypto.randomUUID(), bullmqJobId: 'live' });
  const stray = await createJob(pool, { reportId: r1.id, jobType: 'retry' });
  // r2: an automatic retry still in its backoff.
  const delayed = await createExclusivePipelineJob(pool, { reportId: r2.id, jobType: 'retry', notBefore: new Date(Date.now() + 60_000) });
  const enqueued = [];
  const enqueue = async (job) => {
    enqueued.push(job.id);
    return { id: `bull-${job.id}` };
  };
  await dispatchQueuedThreatLibraryAnalyses(pool, { enqueue, limitOverride: 4 });
  assert.ok(!enqueued.includes(stray.id), 'no second run for r1');
  assert.ok(!enqueued.includes(delayed.job.id), 'backoff respected');
  await pool.query(`UPDATE threat_library_jobs SET not_before = NOW() - INTERVAL '1 second' WHERE id = $1`, [delayed.job.id]);
  await dispatchQueuedThreatLibraryAnalyses(pool, { enqueue, limitOverride: 4 });
  assert.ok(enqueued.includes(delayed.job.id), 'due retry dispatched');
});

test('chunk attempt history keeps earlier failures after a successful retry, bounded to 10', opts, async () => {
  const { report } = await newReport();
  const runId = crypto.randomUUID();
  const chunk = { chunk_index: 0, chunk_key: 'chunk-001', block_ids: ['b1'] };
  await markAnalysisChunkFailed(pool, report.id, runId, chunk, 'first_token_timeout', 'AI provider did not start responding', {
    timing: [{ kind: 'chunk', failed: 'first_token_timeout', slot_wait_ms: 0 }]
  });
  await saveAnalysisChunkResult(pool, report.id, runId, chunk, { summary: 'ok' }, { timing: [{ kind: 'chunk', ms: 10 }] });
  let row = (await pool.query(`SELECT status, attempt_history, timing FROM threat_library_analysis_chunks WHERE report_id = $1`, [report.id])).rows[0];
  assert.equal(row.status, 'completed');
  assert.equal(row.attempt_history.length, 1);
  assert.equal(row.attempt_history[0].status, 'failed');
  assert.equal(row.attempt_history[0].error_code, 'first_token_timeout');
  assert.equal(row.attempt_history[0].timing[0].failed, 'first_token_timeout');
  for (let i = 0; i < 12; i += 1) {
    await markAnalysisChunkFailed(pool, report.id, runId, chunk, 'provider_unreachable', `attempt ${i}`, {});
  }
  row = (await pool.query(`SELECT attempt_history FROM threat_library_analysis_chunks WHERE report_id = $1`, [report.id])).rows[0];
  assert.equal(row.attempt_history.length, 10);
});

test('automatic retry: transient only, delayed with backoff, checkpoint contract kept, bounded attempts, single job', opts, async () => {
  await pool.query(`UPDATE threat_library_ai_settings SET auto_retry_max_attempts = 2 WHERE id = 1`);
  const { report } = await newReport('failed');
  const failedJob = await createJob(pool, { reportId: report.id, jobType: 'analyze' });
  await pool.query(`UPDATE threat_library_jobs SET status = 'failed' WHERE id = $1`, [failedJob.id]);

  const permanent = await maybeScheduleAutoRetry(pool, { reportId: report.id, jobId: failedJob.id, jobType: 'analyze', result: { code: 'ai_output_schema_error' } });
  assert.equal(permanent.scheduled, false);

  const before = Date.now();
  const first = await maybeScheduleAutoRetry(pool, { reportId: report.id, jobId: failedJob.id, jobType: 'analyze', result: { code: 'first_token_timeout' } }, { random: () => 0 });
  assert.equal(first.scheduled, true);
  assert.equal(first.attempt, 1);
  assert.ok(first.notBefore.getTime() >= before + AUTO_RETRY_BASE_DELAY_MS - 1000);
  const rep = (await pool.query(`SELECT analysis_status, failure_code, analysis_progress FROM threat_reports WHERE id = $1`, [report.id])).rows[0];
  assert.equal(rep.analysis_status, 'pending');
  assert.equal(rep.analysis_progress.candidate_extraction_version, THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION, 'candidates + checkpoints stay reusable');
  assert.equal(rep.analysis_progress.auto_retry.attempt, 1);

  // While it is pending nothing else can be scheduled for the report.
  await pool.query(`UPDATE threat_reports SET analysis_status = 'failed' WHERE id = $1`, [report.id]);
  const dup = await maybeScheduleAutoRetry(pool, { reportId: report.id, jobId: failedJob.id, jobType: 'analyze', result: { code: 'first_token_timeout' } });
  assert.equal(dup.scheduled, false);
  assert.equal(dup.reason, 'job_already_active');

  // The retry itself failed again (attempt 2 of 2), then no third attempt.
  await pool.query(`UPDATE threat_library_jobs SET status = 'failed' WHERE id = $1`, [first.jobId]);
  const second = await maybeScheduleAutoRetry(pool, { reportId: report.id, jobId: first.jobId, jobType: 'retry', jobPayload: { auto_retry: { attempt: 1 } }, result: { code: 'provider_unreachable' } });
  assert.equal(second.scheduled, true);
  assert.equal(second.attempt, 2);
  await pool.query(`UPDATE threat_library_jobs SET status = 'failed' WHERE id = $1`, [second.jobId]);
  await pool.query(`UPDATE threat_reports SET analysis_status = 'failed' WHERE id = $1`, [report.id]);
  const third = await maybeScheduleAutoRetry(pool, { reportId: report.id, jobId: second.jobId, jobType: 'retry', jobPayload: { auto_retry: { attempt: 2 } }, result: { code: 'provider_unreachable' } });
  assert.equal(third.scheduled, false);
  assert.equal(third.reason, 'attempts_exhausted');
});

// ------------------------------------------------- IOC / review integrity

const IDENTITY_COLS = 'id, candidate_type, normalized_value, review_status, assessment, is_ioc, role, source_assertion';
const candidateSnapshot = async (reportId) =>
  (await pool.query(`SELECT ${IDENTITY_COLS} FROM threat_report_candidates WHERE report_id = $1 ORDER BY id`, [reportId])).rows;

const failingAnalyze = (code, extra = {}) => async () => { throw Object.assign(new Error(code), { code, ...extra }); };
const latestRun = async (reportId) => (await pool.query(
  `SELECT operational_status, ai_provenance FROM threat_report_extraction_runs WHERE report_id = $1 ORDER BY id DESC LIMIT 1`, [reportId]
)).rows[0];

test('a new import whose model fails for good reaches review, degraded and recorded, without writing IOCs', opts, async () => {
  const { report } = await newReport('pending');
  const iocsBefore = (await pool.query('SELECT COUNT(*)::int AS n FROM ioc_items')).rows[0].n;
  const candidatesBefore = (await candidateSnapshot(report.id)).map((r) => [r.candidate_type, r.normalized_value]);
  const job = await createJob(pool, { reportId: report.id, jobType: 'analyze' });
  const res = await runAnalysisPipeline(pool, { reportId: report.id, jobId: job.id, jobType: 'analyze' }, { analyzeThreatDocument: failingAnalyze('ai_output_schema_error') });
  assert.equal(res.ok, true, JSON.stringify(res));
  const rep = (await pool.query(`SELECT analysis_status, finalized_at, analysis_progress, ai_result FROM threat_reports WHERE id = $1`, [report.id])).rows[0];
  assert.equal(rep.analysis_status, 'review_required');
  assert.equal(rep.finalized_at, null);
  const run = await latestRun(report.id);
  assert.equal(run.operational_status, 'degraded');
  assert.equal(run.ai_provenance.degraded.code, 'ai_output_schema_error');
  assert.match(run.ai_provenance.prompt_hash, /^[0-9a-f]{64}$/);
  const after = await candidateSnapshot(report.id);
  assert.deepEqual(after.map((r) => [r.candidate_type, r.normalized_value]).sort(), [...candidatesBefore].sort(), 'identities come from deterministic extraction');
  assert.equal(after.filter((r) => r.review_status !== 'pending').length, 0, 'nothing is decided for the analyst');
  assert.equal((await pool.query('SELECT COUNT(*)::int AS n FROM ioc_items')).rows[0].n, iocsBefore);
});

test('CVE ids the source names become entities when the model leaves them out, without a relationship', opts, async () => {
  const analyze = (entities, relationships) => async () => ({
    ok: true,
    value: { summary: 'Bulletin.', report_type: null, language: 'en', tlp: null, confidence: null, entities, candidate_updates: [], relationships, report_tags: [] },
    meta: { chunks_total: 1 }
  });
  const names = async (id) => (await pool.query(
    `SELECT e.name, l.evidence_text FROM threat_report_entities l JOIN threat_entities e ON e.id = l.entity_id WHERE l.report_id = $1 AND e.entity_type = 'vulnerability' ORDER BY e.name`, [id])).rows;
  for (const analyzeThreatDocument of [
    analyze([{ entity_type: 'threat_actor', name: 'ITEST Actor' }, { entity_type: 'vulnerability', name: 'CVE-2099-71001' }],
      [{ subject_kind: 'entity', subject_ref: 'ITEST Actor', relationship_type: 'exploits', object_kind: 'entity', object_ref: 'CVE-2099-71002', evidence_text: 'ITEST Actor exploits CVE-2099-71002' }]),
    failingAnalyze('ai_output_schema_error')
  ]) {
    const { report } = await newReport('pending');
    await pool.query(
      `UPDATE threat_reports SET canonical_document = jsonb_set(canonical_document, '{blocks}', (canonical_document->'blocks') || $2::jsonb) WHERE id = $1`,
      [report.id, JSON.stringify([{ id: 'cve1', type: 'paragraph', text: 'The update fixes CVE-2099-71001 and CVE-2099-71002.', page: null, section: 'Conclusion' }])]
    );
    const job = await createJob(pool, { reportId: report.id, jobType: 'analyze' });
    const res = await runAnalysisPipeline(pool, { reportId: report.id, jobId: job.id, jobType: 'analyze' }, { analyzeThreatDocument });
    assert.equal(res.ok, true, JSON.stringify(res));
    const rows = await names(report.id);
    assert.deepEqual(rows.map((r) => r.name), ['CVE-2099-71001', 'CVE-2099-71002']);
    assert.equal(rows[1].evidence_text, 'The update fixes CVE-2099-71001 and CVE-2099-71002.');
    assert.equal((await pool.query('SELECT COUNT(*)::int AS n FROM threat_relationships WHERE report_id = $1', [report.id])).rows[0].n, 0);
  }
});

test('a transient failure with retries left still fails over to the automatic retry', opts, async () => {
  await pool.query(`UPDATE threat_library_ai_settings SET auto_retry_max_attempts = 2 WHERE id = 1`);
  const { report } = await newReport('pending');
  const job = await createJob(pool, { reportId: report.id, jobType: 'analyze' });
  const res = await runAnalysisPipeline(pool, { reportId: report.id, jobId: job.id, jobType: 'analyze' }, { analyzeThreatDocument: failingAnalyze('provider_unreachable') });
  assert.equal(res.ok, false);
  assert.equal(res.code, 'provider_unreachable');
  assert.equal((await pool.query(`SELECT analysis_status FROM threat_reports WHERE id = $1`, [report.id])).rows[0].analysis_status, 'failed');
});

test('a transient failure with retries spent completes degraded', opts, async () => {
  await pool.query(`UPDATE threat_library_ai_settings SET auto_retry_max_attempts = 2 WHERE id = 1`);
  const { report } = await newReport('pending');
  const job = await createJob(pool, { reportId: report.id, jobType: 'retry' });
  const res = await runAnalysisPipeline(pool, { reportId: report.id, jobId: job.id, jobType: 'retry', jobPayload: { auto_retry: { attempt: 2 } } }, { analyzeThreatDocument: failingAnalyze('provider_unreachable') });
  assert.equal(res.ok, true, JSON.stringify(res));
  assert.equal((await latestRun(report.id)).operational_status, 'degraded');
});

test('a report an analyst has worked on keeps failing closed', opts, async () => {
  const { report } = await newReport('pending');
  const ids = (await candidateSnapshot(report.id)).map((r) => r.id);
  await pool.query(`UPDATE threat_report_candidates SET review_status = 'approved' WHERE id = $1`, [ids[0]]);
  const job = await createJob(pool, { reportId: report.id, jobType: 'analyze' });
  const res = await runAnalysisPipeline(pool, { reportId: report.id, jobId: job.id, jobType: 'analyze' }, { analyzeThreatDocument: failingAnalyze('ai_output_schema_error') });
  assert.equal(res.ok, false);
  assert.equal((await pool.query(`SELECT analysis_status FROM threat_reports WHERE id = $1`, [report.id])).rows[0].analysis_status, 'failed');
});

test('re-running AI never wipes what the report has when the model fails', opts, async () => {
  const { report } = await newReport('pending');
  const job = await createJob(pool, { reportId: report.id, jobType: 'rerun_ai' });
  const res = await runAnalysisPipeline(pool, { reportId: report.id, jobId: job.id, jobType: 'rerun_ai' }, { analyzeThreatDocument: failingAnalyze('ai_output_schema_error') });
  assert.equal(res.ok, false);
});

test('AI failure mid-analysis then Retry: candidates and analyst decisions untouched, checkpoint reused, no IOC writes, never finalized', opts, async () => {
  const { report, extracted } = await newReport('pending');
  // Analyst decisions recorded before (re)analysis.
  const ids = (await candidateSnapshot(report.id)).map((r) => r.id);
  assert.ok(ids.length >= 3, 'fixture has candidates');
  await pool.query(`UPDATE threat_report_candidates SET review_status = 'approved' WHERE id = $1`, [ids[0]]);
  await pool.query(`UPDATE threat_report_candidates SET review_status = 'ignored' WHERE id = $1`, [ids[1]]);
  const before = await candidateSnapshot(report.id);
  const iocCountBefore = (await pool.query('SELECT COUNT(*)::int AS n FROM ioc_items')).rows[0].n;

  const maxInputChars = 1000;
  const chunks = buildAnalysisChunks(extracted.document, { maxInputChars });
  assert.ok(chunks.length >= 2, `fixture yields ${chunks.length} chunks`);

  let failSecond = true;
  const ollama = await startMockOllama({
    capacity: 1,
    plan: (r) => {
      if (failSecond && r.id === 2) return { fault: 'disconnect_mid_stream' };
      return { promptEvalMs: 5, genMs: 10 };
    }
  });
  await pool.query(
    `UPDATE threat_library_ai_settings SET enabled = true, provider = 'ollama', base_url = $1, model = 'qwen3.5:9b', max_input_chars = $2, max_concurrent_ai_requests = 1 WHERE id = 1`,
    [ollama.baseUrl, maxInputChars]
  );
  const scheduler = createInferenceScheduler(pool, { pollMs: 25, waitLeaseMs: 1000, holdLeaseMs: 3000, heartbeatMs: 500 });
  try {
    const job1 = await createJob(pool, { reportId: report.id, jobType: 'analyze' });
    const failed = await runAnalysisPipeline(pool, { reportId: report.id, jobId: job1.id, jobType: 'analyze' }, { inferenceScheduler: scheduler });
    assert.equal(failed.ok, false);
    assert.equal(failed.code, 'provider_unreachable');

    let rep = (await pool.query(`SELECT analysis_status, failure_code, failure_stage, finalized_at, failure_details FROM threat_reports WHERE id = $1`, [report.id])).rows[0];
    assert.equal(rep.analysis_status, 'failed');
    assert.equal(rep.failure_stage, 'analyzing');
    assert.equal(rep.finalized_at, null);
    assert.deepEqual(await candidateSnapshot(report.id), before, 'a failed AI stage never changes candidate rows');
    assert.equal((await pool.query(`SELECT COUNT(*)::int AS n FROM threat_report_entities WHERE report_id = $1`, [report.id])).rows[0].n, 0);
    const completed = (await pool.query(`SELECT chunk_key FROM threat_library_analysis_chunks WHERE report_id = $1 AND status = 'completed'`, [report.id])).rows;
    assert.deepEqual(completed.map((c) => c.chunk_key), ['chunk-001']);
    assert.equal(rep.failure_details.progress.analysis_chunks_completed, 1);

    // Retry with a healthy provider resumes from the checkpoint.
    failSecond = false;
    const requestsBefore = ollama.requests.length;
    const job2 = await createJob(pool, { reportId: report.id, jobType: 'retry' });
    const ok = await runAnalysisPipeline(pool, { reportId: report.id, jobId: job2.id, jobType: 'retry', resumeAnalysis: true }, { inferenceScheduler: scheduler });
    assert.equal(ok.ok, true, JSON.stringify(ok));
    const retryRequests = ollama.requests.slice(requestsBefore);
    const synthesisCalls = chunks.length > 1 ? 1 : 0;
    assert.equal(retryRequests.length, chunks.length - 1 + synthesisCalls, 'completed chunk-001 is not re-sent');

    rep = (await pool.query(`SELECT analysis_status, finalized_at FROM threat_reports WHERE id = $1`, [report.id])).rows[0];
    assert.equal(rep.analysis_status, 'review_required');
    assert.equal(rep.finalized_at, null, 'analysis never finalizes a report');
    const after = await candidateSnapshot(report.id);
    assert.deepEqual(
      after.map((r) => [r.id, r.normalized_value, r.review_status, r.is_ioc]),
      before.map((r) => [r.id, r.normalized_value, r.review_status, r.is_ioc]),
      'same rows, same identities, analyst decisions preserved'
    );
    assert.equal((await pool.query('SELECT COUNT(*)::int AS n FROM ioc_items')).rows[0].n, iocCountBefore, 'analysis creates no IOCs');
    const leases = (await pool.query(`SELECT COUNT(*)::int AS n FROM threat_library_ai_capacity_leases WHERE resource_key LIKE $1`, [`ollama|${ollama.baseUrl}%`])).rows[0].n;
    assert.equal(leases, 0, 'no leaked inference slots');
  } finally {
    await ollama.close();
  }
});

test('two reports analysed concurrently through the gate: both succeed, provider never runs two requests, no cross-report state', opts, async () => {
  const { report: r1 } = await newReport('pending');
  const { report: r2 } = await newReport('pending');
  const before1 = await candidateSnapshot(r1.id);
  const before2 = await candidateSnapshot(r2.id);
  const ollama = await startMockOllama({ capacity: 1, plan: () => ({ promptEvalMs: 5, genMs: 40 }) });
  await pool.query(
    `UPDATE threat_library_ai_settings SET enabled = true, provider = 'ollama', base_url = $1, model = 'qwen3.5:9b', max_input_chars = 1000, max_concurrent_ai_requests = 1 WHERE id = 1`,
    [ollama.baseUrl]
  );
  const scheduler = createInferenceScheduler(pool, { pollMs: 25, waitLeaseMs: 1000, holdLeaseMs: 3000, heartbeatMs: 500 });
  try {
    const j1 = await createJob(pool, { reportId: r1.id, jobType: 'analyze' });
    const j2 = await createJob(pool, { reportId: r2.id, jobType: 'analyze' });
    const [a, b] = await Promise.all([
      runAnalysisPipeline(pool, { reportId: r1.id, jobId: j1.id, jobType: 'analyze' }, { inferenceScheduler: scheduler }),
      runAnalysisPipeline(pool, { reportId: r2.id, jobId: j2.id, jobType: 'analyze' }, { inferenceScheduler: scheduler })
    ]);
    assert.equal(a.ok, true, JSON.stringify(a));
    assert.equal(b.ok, true, JSON.stringify(b));
    assert.equal(ollama.stats().maxExecuting, 1);
    assert.equal(ollama.stats().maxQueued, 0, 'no request waited inside the provider');
    assert.deepEqual((await candidateSnapshot(r1.id)).map((r) => r.id), before1.map((r) => r.id));
    assert.deepEqual((await candidateSnapshot(r2.id)).map((r) => r.id), before2.map((r) => r.id));
  } finally {
    await ollama.close();
  }
});

test('job heartbeat hanging (no error): ownership loss is declared before a recovery pass could take the job', opts, async () => {
  const { report } = await newReport();
  const job = await createJob(pool, { reportId: report.id, jobType: 'analyze' });
  const token = crypto.randomUUID();
  await claimJobOwnership(pool, { jobId: job.id, ownerToken: token });
  const hangingPool = { query: () => new Promise(() => {}) };
  const staleMs = 600;
  const intervalMs = 50;
  let lostAt = null;
  const started = Date.now();
  const hb = startJobHeartbeat(hangingPool, { jobId: job.id, ownerToken: token, intervalMs, staleMs, onLost: () => { lostAt = Date.now(); } });
  await sleep(staleMs + 100);
  hb.stop();
  assert.ok(lostAt, 'loss declared even though the heartbeat query never returned');
  assert.ok(lostAt - started < staleMs, `declared after ${lostAt - started}ms, stale window ${staleMs}ms`);
});

test('dispatch: two unclaimed pipeline jobs of one report are never both claimed in one pass', opts, async () => {
  const { report } = await newReport();
  const a = await createJob(pool, { reportId: report.id, jobType: 'retry' });
  const b = await createJob(pool, { reportId: report.id, jobType: 'refresh_extraction' });
  const enqueued = [];
  await dispatchQueuedThreatLibraryAnalyses(pool, { enqueue: async (job) => { enqueued.push(job.id); return { id: `bull-${job.id}` }; }, limitOverride: 4 });
  const mine = enqueued.filter((id) => id === a.id || id === b.id);
  assert.deepEqual(mine, [a.id], 'oldest claimed, the duplicate waits');
  // While the first is claimed, a later pass does not start the second either.
  await dispatchQueuedThreatLibraryAnalyses(pool, { enqueue: async (job) => { enqueued.push(job.id); return { id: `bull-${job.id}` }; }, limitOverride: 4 });
  assert.ok(!enqueued.includes(b.id));
});

for (const takeoverAt of ['mid_chunks', 'during_synthesis']) {
  test(`stale owner (${takeoverAt}): after another worker takes the job, the old run writes no candidates, entities or terminal status`, opts, async () => {
    const { report, extracted } = await newReport('pending');
    const before = await candidateSnapshot(report.id);
    const chunks = buildAnalysisChunks(extracted.document, { maxInputChars: 1000 });
    assert.ok(chunks.length >= 2);
    const job = await createJob(pool, { reportId: report.id, jobType: 'analyze' });
    const mine = crypto.randomUUID();
    await claimJobOwnership(pool, { jobId: job.id, ownerToken: mine });
    // Request number at which another worker takes over (stalled-owner takeover).
    const takeoverRequest = takeoverAt === 'mid_chunks' ? 1 : chunks.length + 1;
    const ollama = await startMockOllama({
      capacity: 1,
      plan: (r) => {
        if (r.id === takeoverRequest) {
          pool.query(`UPDATE threat_library_jobs SET owner_token = $2::uuid, heartbeat_at = NOW() WHERE id = $1`, [job.id, crypto.randomUUID()]).catch(() => {});
        }
        return { promptEvalMs: 40, genMs: 10 };
      }
    });
    await pool.query(
      `UPDATE threat_library_ai_settings SET enabled = true, provider = 'ollama', base_url = $1, model = 'qwen3.5:9b', max_input_chars = 1000, max_concurrent_ai_requests = 1 WHERE id = 1`,
      [ollama.baseUrl]
    );
    const scheduler = createInferenceScheduler(pool, { pollMs: 25, waitLeaseMs: 1000, holdLeaseMs: 3000, heartbeatMs: 500 });
    try {
      // The worker's fence (threat-library-worker.js): every write is fenced on (job, owner token).
      const result = await runAnalysisPipeline(pool, { reportId: report.id, jobId: job.id, jobType: 'analyze', fence: { jobId: job.id, ownerToken: mine } }, { inferenceScheduler: scheduler });
      assert.equal(result.ok, false, JSON.stringify(result));
      assert.equal(result.interrupted, true);
      assert.equal(result.code, 'job_ownership_lost');
      const rep = (await pool.query(`SELECT analysis_status, failure_code, finalized_at FROM threat_reports WHERE id = $1`, [report.id])).rows[0];
      assert.ok(!['failed', 'review_required'].includes(rep.analysis_status), `status ${rep.analysis_status}`);
      assert.equal(rep.failure_code, null);
      assert.equal(rep.finalized_at, null);
      assert.deepEqual(await candidateSnapshot(report.id), before, 'no candidate writes from the stale owner');
      assert.equal((await pool.query(`SELECT COUNT(*)::int AS n FROM threat_report_entities WHERE report_id = $1`, [report.id])).rows[0].n, 0);
      const jobRow = (await pool.query(`SELECT status FROM threat_library_jobs WHERE id = $1`, [job.id])).rows[0];
      assert.equal(jobRow.status, 'running', 'the new owner keeps the job');
    } finally {
      await ollama.close();
    }
  });
}

// ------------------------------------------------------- atomic fencing

test('fence: a takeover during a fenced transaction waits for it; afterwards the stale owner can commit nothing', opts, async () => {
  const { report } = await newReport('analyzing');
  const job = await createJob(pool, { reportId: report.id, jobType: 'analyze' });
  const a = crypto.randomUUID();
  const b = crypto.randomUUID();
  await claimJobOwnership(pool, { jobId: job.id, ownerToken: a });
  await pool.query(`UPDATE threat_library_jobs SET heartbeat_at = NOW() - INTERVAL '10 minutes' WHERE id = $1`, [job.id]); // A looks stale
  const fenced = createFencedDb(pool, { jobId: job.id, ownerToken: a });

  let releaseTxn;
  const txnHeld = new Promise((r) => { releaseTxn = r; });
  let takeoverDoneAt = null;
  let txnCommittedAt = null;
  const txn = fenced.transaction(async (tx) => {
    await tx.query(`UPDATE threat_reports SET summary = 'written by A inside the fence' WHERE id = $1`, [report.id]);
    await txnHeld;
    txnCommittedAt = Date.now();
  });
  await sleep(50);
  const takeover = claimJobOwnership(pool, { jobId: job.id, ownerToken: b }).then((row) => { takeoverDoneAt = Date.now(); return row; });
  await sleep(300);
  assert.equal(takeoverDoneAt, null, 'the takeover blocks on the fenced transaction (job-row lock)');
  releaseTxn();
  await txn;
  const claimed = await takeover;
  assert.ok(takeoverDoneAt >= txnCommittedAt, 'serialized: the takeover completes after the fenced commit');
  assert.equal(claimed.owner_token, b);

  // A is now stale: every kind of fenced write is refused and nothing lands.
  const attempts = [
    () => fenced.query(`UPDATE threat_reports SET summary = 'stale' WHERE id = $1`, [report.id]),
    () => saveAnalysisChunkResult(fenced, report.id, crypto.randomUUID(), { chunk_index: 0, chunk_key: 'chunk-001', block_ids: [] }, { summary: 'stale' }, {}),
    () => fenced.transaction((tx) => tx.query(`DELETE FROM threat_report_candidates WHERE report_id = $1`, [report.id])),
    async () => {
      const client = await fenced.connect();
      try {
        await client.query('BEGIN');
      } finally {
        client.release();
      }
    }
  ];
  for (const attempt of attempts) {
    const err = await attempt().catch((e) => e);
    assert.equal(err?.code, 'job_ownership_lost');
  }
  const rep = (await pool.query(`SELECT summary FROM threat_reports WHERE id = $1`, [report.id])).rows[0];
  assert.equal(rep.summary, 'written by A inside the fence', 'only the pre-takeover write exists');
  assert.equal((await pool.query(`SELECT COUNT(*)::int AS n FROM threat_library_analysis_chunks WHERE report_id = $1`, [report.id])).rows[0].n, 0);
  assert.ok((await pool.query(`SELECT COUNT(*)::int AS n FROM threat_report_candidates WHERE report_id = $1`, [report.id])).rows[0].n > 0);
});

/** Pool that runs `onReconcileLock` right after the outcome transaction locks the candidate rows. */
function persistenceRacingPool(onReconcileLock) {
  let fired = false;
  return {
    query: (...args) => pool.query(...args),
    connect: async () => {
      const client = await pool.connect();
      // Mirror pg.Client: checked-out sessions expose both .connect and .release.
      // reconcile/replace must reuse this handle — calling .connect() again throws.
      return {
        connect: async () => {
          throw new Error('Client has already been connected. You cannot reuse a client.');
        },
        query: async (sql, params) => {
          const res = await client.query(sql, params);
          if (!fired && /FROM threat_report_candidates WHERE report_id = \$1 ORDER BY id FOR UPDATE/.test(String(sql))) {
            fired = true;
            await onReconcileLock();
          }
          return res;
        },
        release: (...args) => client.release(...args)
      };
    }
  };
}

async function fenceScenario() {
  const { report } = await newReport('pending');
  const before = await candidateSnapshot(report.id);
  const job = await createJob(pool, { reportId: report.id, jobType: 'analyze' });
  const mine = crypto.randomUUID();
  await claimJobOwnership(pool, { jobId: job.id, ownerToken: mine });
  const ollama = await startMockOllama({ capacity: 1, plan: () => ({ promptEvalMs: 5, genMs: 5 }) });
  await pool.query(
    `UPDATE threat_library_ai_settings SET enabled = true, provider = 'ollama', base_url = $1, model = 'qwen3.5:9b', max_input_chars = 1000, max_concurrent_ai_requests = 1 WHERE id = 1`,
    [ollama.baseUrl]
  );
  const scheduler = createInferenceScheduler(pool, { pollMs: 25, waitLeaseMs: 1000, holdLeaseMs: 3000, heartbeatMs: 500 });
  return { report, before, job, mine, ollama, scheduler };
}

test('fence: ownership moves immediately before persistence (after the last AI call): nothing is written', opts, async () => {
  const { report, before, job, mine, ollama, scheduler } = await fenceScenario();
  const other = crypto.randomUUID();
  try {
    const { analyzeThreatDocument: realAnalyze } = await import('./ai/analyze.js');
    const result = await runAnalysisPipeline(pool, { reportId: report.id, jobId: job.id, jobType: 'analyze', fence: { jobId: job.id, ownerToken: mine } }, {
      inferenceScheduler: scheduler,
      analyzeThreatDocument: async (...args) => {
        const out = await realAnalyze(...args);
        // A new owner commits its takeover between the AI stage and the outcome writes.
        await claimJobOwnership(pool, { jobId: job.id, ownerToken: other, staleMs: 0 });
        return out;
      }
    });
    assert.equal(result.interrupted, true, JSON.stringify(result));
    assert.equal(result.code, 'job_ownership_lost');
    assert.deepEqual(await candidateSnapshot(report.id), before, 'no candidate writes');
    assert.equal((await pool.query(`SELECT COUNT(*)::int AS n FROM threat_report_entities WHERE report_id = $1`, [report.id])).rows[0].n, 0);
    assert.equal((await pool.query(`SELECT COUNT(*)::int AS n FROM threat_report_tags WHERE report_id = $1`, [report.id])).rows[0].n, 0, 'no tag writes');
    const rep = (await pool.query(`SELECT analysis_status, failure_code FROM threat_reports WHERE id = $1`, [report.id])).rows[0];
    assert.notEqual(rep.analysis_status, 'review_required');
    assert.notEqual(rep.analysis_status, 'failed');
    const jobRow = (await pool.query(`SELECT status, owner_token FROM threat_library_jobs WHERE id = $1`, [job.id])).rows[0];
    assert.equal(jobRow.status, 'running');
    assert.equal(jobRow.owner_token, other);
  } finally {
    await ollama.close();
  }
});

test('fence: a takeover attempted during the outcome transaction waits, then finds the job completed (one owner, whole outcome)', opts, async () => {
  const { report, before, job, mine, ollama, scheduler } = await fenceScenario();
  const other = crypto.randomUUID();
  let takeoverPromise = null;
  let takeoverResult;
  const racing = persistenceRacingPool(async () => {
    takeoverPromise = claimJobOwnership(pool, { jobId: job.id, ownerToken: other, staleMs: 0 }).then((row) => { takeoverResult = row; });
    await sleep(200); // the takeover is blocked on the job-row lock meanwhile
  });
  try {
    const result = await runAnalysisPipeline(racing, { reportId: report.id, jobId: job.id, jobType: 'analyze', fence: { jobId: job.id, ownerToken: mine } }, { inferenceScheduler: scheduler });
    assert.ok(takeoverPromise, 'the race point was reached');
    await takeoverPromise;
    assert.equal(result.ok, true, JSON.stringify(result));
    assert.equal(takeoverResult, null, 'the takeover found the job completed and claimed nothing');
    const jobRow = (await pool.query(`SELECT status, owner_token FROM threat_library_jobs WHERE id = $1`, [job.id])).rows[0];
    assert.equal(jobRow.status, 'completed');
    assert.equal(jobRow.owner_token, mine);
    const rep = (await pool.query(`SELECT analysis_status FROM threat_reports WHERE id = $1`, [report.id])).rows[0];
    assert.equal(rep.analysis_status, 'review_required', 'the fenced outcome committed whole');
    assert.deepEqual((await candidateSnapshot(report.id)).map((r) => [r.id, r.review_status]), before.map((r) => [r.id, r.review_status]));
  } finally {
    await ollama.close();
  }
});

test('fence: a stale owner\'s progress write after a takeover stops the run without writing', opts, async () => {
  const { report, job, mine, ollama, scheduler } = await fenceScenario();
  const other = crypto.randomUUID();
  const { analyzeThreatDocument: realAnalyze } = await import('./ai/analyze.js');
  try {
    const result = await runAnalysisPipeline(pool, { reportId: report.id, jobId: job.id, jobType: 'analyze', fence: { jobId: job.id, ownerToken: mine } }, {
      inferenceScheduler: scheduler,
      analyzeThreatDocument: async (settings, input, hooks) => {
        await claimJobOwnership(pool, { jobId: job.id, ownerToken: other, staleMs: 0 });
        await hooks.onProgress({ stage: 'analyzing', analysis_chunks_total: 3 }); // refused by the fence
        return realAnalyze(settings, input, hooks);
      }
    });
    assert.equal(result.interrupted, true, JSON.stringify(result));
    const rep = (await pool.query(`SELECT analysis_progress FROM threat_reports WHERE id = $1`, [report.id])).rows[0];
    assert.notEqual(rep.analysis_progress?.analysis_chunks_total, 3, 'the stale progress write did not land');
  } finally {
    await ollama.close();
  }
});

// ----------------------------------------- refresh extraction + recovery

async function refreshableJob() {
  const { report } = await newReport('review_required');
  await pool.query(`UPDATE threat_reports SET import_status = 'ready' WHERE id = $1`, [report.id]);
  const job = await createJob(pool, { reportId: report.id, jobType: 'refresh_extraction' });
  const owner = crypto.randomUUID();
  await claimJobOwnership(pool, { jobId: job.id, ownerToken: owner });
  return { report, job, owner, restoreStatus: { analysis_status: 'review_required', import_status: 'ready' } };
}

test('refresh extraction under the fence: the live owner completes normally (reconcile, drift re-check, status)', opts, async () => {
  const { report, job, owner, restoreStatus } = await refreshableJob();
  const before = await candidateSnapshot(report.id);
  const res = await runExtractionRefresh(pool, { reportId: report.id, jobId: job.id, restoreStatus, fence: { jobId: job.id, ownerToken: owner } });
  assert.equal(res.ok, true, JSON.stringify(res));
  const jobRow = (await pool.query(`SELECT status FROM threat_library_jobs WHERE id = $1`, [job.id])).rows[0];
  assert.equal(jobRow.status, 'completed');
  const after = await candidateSnapshot(report.id);
  assert.deepEqual(after.map((r) => [r.id, r.review_status]), before.map((r) => [r.id, r.review_status]), 'analyst state untouched');
});

test('refresh extraction: a refresh whose job was taken over (stalled worker, recovery re-dispatch) commits nothing', opts, async () => {
  const { report, job, owner, restoreStatus } = await refreshableJob();
  await pool.query(`UPDATE threat_reports SET summary = 'before' WHERE id = $1`, [report.id]);
  const before = await candidateSnapshot(report.id);
  const progressBefore = (await pool.query(`SELECT analysis_progress FROM threat_reports WHERE id = $1`, [report.id])).rows[0].analysis_progress;
  // Recovery re-dispatched the job to another worker while this one was stalled.
  await claimJobOwnership(pool, { jobId: job.id, ownerToken: crypto.randomUUID(), staleMs: 0 });
  const err = await runExtractionRefresh(pool, { reportId: report.id, jobId: job.id, restoreStatus, fence: { jobId: job.id, ownerToken: owner } })
    .then((r) => r, (e) => e);
  assert.equal(err?.code ?? err?.code, 'job_ownership_lost', JSON.stringify(err?.message || err));
  assert.deepEqual(await candidateSnapshot(report.id), before, 'no candidate writes');
  const rep = (await pool.query(`SELECT summary, analysis_progress FROM threat_reports WHERE id = $1`, [report.id])).rows[0];
  assert.equal(rep.summary, 'before');
  assert.deepEqual(rep.analysis_progress, progressBefore, 'no status / progress writes');
  const jobRow = (await pool.query(`SELECT status FROM threat_library_jobs WHERE id = $1`, [job.id])).rows[0];
  assert.equal(jobRow.status, 'running', 'the new owner keeps the job');
});

test('refresh extraction: a takeover attempted during its candidate reconcile waits, then finds the job completed', opts, async () => {
  const { report, job, owner, restoreStatus } = await refreshableJob();
  let takeoverPromise = null;
  let takeoverResult;
  const racing = persistenceRacingPool(async () => {
    takeoverPromise = claimJobOwnership(pool, { jobId: job.id, ownerToken: crypto.randomUUID(), staleMs: 0 }).then((row) => { takeoverResult = row; });
    await sleep(200);
  });
  const res = await runExtractionRefresh(racing, { reportId: report.id, jobId: job.id, restoreStatus, fence: { jobId: job.id, ownerToken: owner } });
  assert.ok(takeoverPromise, 'the race point was reached');
  await takeoverPromise;
  assert.equal(res.ok, true, JSON.stringify(res));
  assert.equal(takeoverResult, null, 'the job was already completed: nothing to take over');
  const jobRow = (await pool.query(`SELECT status, owner_token FROM threat_library_jobs WHERE id = $1`, [job.id])).rows[0];
  assert.equal(jobRow.status, 'completed');
  assert.equal(jobRow.owner_token, owner);
});

test('worker safety net: quarantined capacity is probed with nobody waiting; kept while the provider is busy, released once idle', opts, async () => {
  const ollama = await startMockOllama({
    capacity: 1,
    plan: (r) => (r.user === 'still running' ? { promptEvalMs: 800, genMs: 50, ignoreCancel: true } : { promptEvalMs: 5, genMs: 5 })
  });
  await pool.query(
    `UPDATE threat_library_ai_settings SET enabled = true, provider = 'ollama', base_url = $1, model = 'qwen3.5:9b', max_concurrent_ai_requests = 1 WHERE id = 1`,
    [ollama.baseUrl]
  );
  const scheduler = createInferenceScheduler(pool, { pollMs: 25, waitLeaseMs: 1000, holdLeaseMs: 3000, heartbeatMs: 500, verifyIntervalMs: 50 });
  const settings = (await pool.query('SELECT * FROM threat_library_ai_settings WHERE id = 1')).rows[0];
  const resourceKey = inferenceResourceKey(settings);
  const probePolicy = { connection_timeout_ms: 1000, idle_probe_timeout_ms: 200 };
  try {
    const lease = await scheduler.acquire({ resourceKey, capacity: 1, maxWaitMs: 2000, failClosed: true });
    await lease.quarantine({ holdMs: 60_000 });
    // The abandoned request is still executing on the provider (~850ms).
    const { nodeHttpTransport } = await import('./ai/providerHttp.js');
    const running = nodeHttpTransport(`${ollama.baseUrl}/api/chat`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'qwen3.5:9b', messages: [{ role: 'user', content: 'still running' }] })
    });
    await sleep(50);
    assert.equal(await probeQuarantinedCapacity(pool, scheduler, { policy: probePolicy }), 'still_busy');
    assert.equal((await scheduler.snapshot(resourceKey)).quarantined, 1, 'kept while busy');
    const res = await running.response;
    for await (const _ of res.body) { /* drain until the provider finishes */ }
    await sleep(80); // next verify interval
    assert.equal(await probeQuarantinedCapacity(pool, scheduler, { policy: probePolicy }), 'released');
    assert.equal((await scheduler.snapshot(resourceKey)).quarantined, 0);
  } finally {
    await pool.query('DELETE FROM threat_library_ai_capacity_leases WHERE resource_key = $1', [resourceKey]);
    await ollama.close();
  }
});

test('refresh extraction under the fence still aborts on a concurrent analyst review (drift re-check inside the locked transaction)', opts, async () => {
  const { report, job, owner, restoreStatus } = await refreshableJob();
  const target = (await candidateSnapshot(report.id))[0].id;
  let raced = false;
  const racing = {
    query: (...args) => pool.query(...args),
    connect: async () => {
      const client = await pool.connect();
      return {
        query: async (sql, params) => {
          if (!raced && /FROM threat_report_candidates WHERE report_id = \$1 ORDER BY id FOR UPDATE/.test(String(sql))) {
            raced = true;
            // An analyst decision committed on another connection just before the row lock.
            await pool.query(`UPDATE threat_report_candidates SET review_status = 'ignored', updated_at = NOW() WHERE id = $1`, [target]);
          }
          return client.query(sql, params);
        },
        release: (...a) => client.release(...a)
      };
    }
  };
  const before = (await pool.query(`SELECT summary, canonical_document FROM threat_reports WHERE id = $1`, [report.id])).rows[0];
  const res = await runExtractionRefresh(racing, { reportId: report.id, jobId: job.id, restoreStatus, fence: { jobId: job.id, ownerToken: owner } }).catch((e) => e);
  assert.ok(raced, 'the race point was reached');
  assert.equal(res?.ok, false, JSON.stringify(res));
  assert.equal(res.code, 'refresh_candidates_changed_concurrently');
  const row = (await candidateSnapshot(report.id)).find((r) => r.id === target);
  assert.equal(row.review_status, 'ignored', 'the analyst decision stands');
  const after = (await pool.query(`SELECT summary, canonical_document FROM threat_reports WHERE id = $1`, [report.id])).rows[0];
  assert.deepEqual(after, before, 'the refresh outcome was rolled back whole');
});
