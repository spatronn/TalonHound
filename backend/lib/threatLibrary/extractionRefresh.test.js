/**
 * Refresh extraction (deterministic, AI-free) at the worker / service boundary.
 *
 * A stateful fake database stands in for Postgres: candidates, entities,
 * relationships (with the real ON DELETE CASCADE on candidate endpoints),
 * report tags, analysis chunks, the IOC catalog, reports and jobs. Every SQL
 * statement is recorded, and an unknown statement fails the test, so a new
 * write path cannot slip in unnoticed.
 *
 * The model seam is a spy (`deps.analyzeThreatDocument`) and `globalThis.fetch`
 * is replaced by a throwing spy: a refresh must reach neither.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';
import { extractCanonicalDocumentFromHtml } from './extract/extractHtml.js';
import { THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION } from './candidateExtraction.js';
import { extractReportCandidates, mergeAiCandidateUpdates, matchCandidateSet } from './extractionStages.js';
import { replaceCandidates } from './store.js';
import { runThreatLibraryJob } from './jobRunner.js';
import { runAnalysisPipeline } from './pipeline.js';
import { aiReplayUpdatesFromRows, applyAnalystState, resolveRefreshOutcomeStatus, resolveRefreshRestoreStatus } from './extractionRefresh.js';
import { requiresReviewAfterExtractionRefresh } from './candidateAnalystState.js';
import { parseJobMode, jobModeInvokesAi, evaluateMaintenanceAction, UnknownJobModeError } from './jobModes.js';
import { isActionableReviewIndicator } from './promotion.js';
import { isPendingReviewActionableIndicator } from './indicatorMembership.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SOURCE = 'https://research.example/blog/refresh-extraction/';
const SHA_A = crypto.createHash('sha256').update('refresh-extraction-sample-a').digest('hex');
const AI_DOMAIN = 'beacon-relay-hub.org';
const BODY_DOMAIN = 'docs-mirror-cache.example';

function fixtureHtml({ withSecondNetworkIoc = true } = {}) {
  return `<!doctype html><html lang="en"><head><title>Refresh fixture</title></head><body><article>
<h1>Synthetic intrusion campaign</h1>
${Array.from({ length: 4 }, (_, i) => `<p>Background paragraph ${i + 1} describes initial access, tooling and operator tradecraft across several victims.</p>`).join('\n')}
<p>The loader was also configured with subdomains of 'beacon-relay-hub[.]org' as a C&amp;C, blending in with update traffic.</p>
<p>Researchers compared the lure with documentation hosted at docs-mirror-cache[.]example during the analysis.</p>
<h2>Indicators of Compromise</h2>
<h3>File indicators</h3>
<p>${SHA_A}</p>
<h3>Network IOCs</h3>
<p>relay-voxmail[.]com</p>
${withSecondNetworkIoc ? '<p>inbox-notice-hub[.]net</p>' : ''}
</article></body></html>`;
}

function buildDocument(opts) {
  const r = extractCanonicalDocumentFromHtml(fixtureHtml(opts), { url: SOURCE, finalUrl: SOURCE, httpStatus: 200 });
  assert.equal(r.ok, true);
  return r.document;
}

const key = (c) => `${c.candidate_type}|${c.normalized_value}`;
const clone = (v) => JSON.parse(JSON.stringify(v));

/** Stateful fake Postgres for the Threat Library tables a refresh can touch. */
function createFakeDb({ report, iocCatalog = [] }) {
  const db = {
    report: { deleted_at: null, cancel_requested_at: null, failure_code: null, ...report },
    candidates: [],
    entities: [],
    relationships: [],
    reportTags: [],
    chunks: [],
    sourceLinks: [],
    // users.public_id → { role, status } (acceptor role lookup of an explicit acceptance)
    users: new Map([
      ['11111111-2222-4333-8444-555555555555', { role: 'admin', status: 'active' }],
      ['22222222-2222-4333-8444-555555555555', { role: 'analyst', status: 'active' }],
      ['33333333-2222-4333-8444-555555555555', { role: 'admin', status: 'disabled' }],
      ['44444444-2222-4333-8444-555555555555', { role: 'readonly', status: 'active' }]
    ]),
    jobs: [{ id: 41, report_id: report.id, job_type: 'refresh_extraction', status: 'running', progress: {} }],
    sql: [],
    calls: [],
    nextCandidateId: 1000
  };
  const iocByKey = new Map(iocCatalog.map((i) => [`${i.observable_type}\0${i.observable}`, i]));
  const exec = async (text, params = []) => {
    const s = String(text);
    db.sql.push(s);
    db.calls.push({ sql: s, params });
    const t = s.trim();
    if (/^(BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE SAVEPOINT)/.test(t)) return { rows: [] };
    if (/FROM threat_reports WHERE id = \$1 AND deleted_at IS NULL/.test(s)) return { rows: [clone(db.report)] };
    // Report lifecycle lock + finalization obligations (tl-report-lifecycle-lock-v1).
    if (/FROM threat_reports WHERE id = \$1 FOR (?:KEY SHARE|UPDATE)/.test(s)) return { rows: [clone(db.report)] };
    if (/AND COALESCE\(c\.review_status, 'pending'\) = 'pending'/.test(s)) {
      return {
        rows: db.candidates
          .filter((c) => isPendingReviewActionableIndicator({ ...c, has_linked_source_occurrence: db.sourceLinks.includes(c.id) }))
          .map((c) => ({ id: c.id }))
      };
    }
    if (/FROM threat_report_ioc_sources\s+WHERE report_id = \$1 AND lifecycle_status = ANY/.test(s)) {
      const open = new Set(params[1]);
      return { rows: [{ n: (db.sources || []).filter((x) => open.has(x.lifecycle_status)).length }] };
    }
    if (/^UPDATE threat_reports SET\s+title = COALESCE\(\$2, title\)/.test(t)) {
      const p = params;
      const r = db.report;
      if (p[7] != null) r.import_status = p[7];
      if (p[8] != null) r.analysis_status = p[8];
      if (p[11] != null) r.candidate_summary = clone(p[11]);
      if (p[12] != null) r.canonical_document = clone(p[12]);
      if (p[13] != null) r.ai_result = clone(p[13]);
      if (p[17] != null) r.analysis_progress = clone(p[17]);
      if (p[19] != null) r.analysis_run_id = p[19];
      if (p[21] === true) r.failure_code = null;
      for (const [i, col] of [[1, 'title'], [3, 'tlp'], [4, 'confidence'], [5, 'report_type'], [6, 'summary']]) {
        if (p[i] != null) r[col] = p[i];
      }
      return { rows: [clone(r)] };
    }
    if (/^UPDATE threat_reports\s+SET analysis_status = \$2,\s+import_status = \$3/.test(t)) {
      Object.assign(db.report, { analysis_status: params[1], import_status: params[2], analysis_progress: JSON.parse(params[3]) });
      return { rows: [clone(db.report)] };
    }
    if (/^UPDATE threat_reports SET\s+published_at = \$2/.test(t)) {
      db.report.published_at = params[1];
      return { rows: [clone(db.report)] };
    }
    if (/^UPDATE threat_reports SET analysis_run_id = \$2::uuid/.test(t)) {
      db.report.analysis_run_id = params[1];
      return { rows: [], rowCount: 1 };
    }
    if (/SELECT cancel_requested_at FROM threat_reports/.test(s)) return { rows: [{ cancel_requested_at: null }] };
    if (/SELECT role, status FROM users WHERE public_id = \$1::uuid/.test(s)) {
      const u = db.users.get(String(params[0]));
      return { rows: u ? [{ ...u }] : [] };
    }
    if (/FROM threat_report_artifacts/.test(s)) return { rows: [] };
    // Linked IOC Source provenance (db.sourceLinks = candidate ids); empty by default.
    if (/SELECT DISTINCT candidate_id FROM threat_report_candidate_source_links/.test(s)) {
      const ids = new Set(params[0].map(String));
      return { rows: [...new Set(db.sourceLinks)].filter((id) => ids.has(String(id))).map((id) => ({ candidate_id: id })) };
    }
    if (/FROM threat_report_candidate_source_links/.test(s)) {
      return { rows: db.sourceLinks.includes(params[0]) ? [{ '?column?': 1 }] : [] };
    }
    if (/^UPDATE threat_report_candidates\s+SET has_original_document_occurrence = false/.test(t)) {
      const row = db.candidates.find((c) => c.id === params[0]);
      row.has_original_document_occurrence = false;
      return { rows: [clone(row)] };
    }
    if (/^UPDATE threat_library_jobs SET/.test(t)) {
      const job = db.jobs.find((j) => j.id === params[0]);
      if (job) {
        if (params[1] != null) job.status = params[1];
        if (params[2] != null) job.stage = params[2];
        if (params[3] != null) job.progress = clone(params[3]);
        job.error_message = params[4];
      }
      return { rows: job ? [clone(job)] : [] };
    }
    if (/SELECT \* FROM threat_report_candidates WHERE report_id = \$1 ORDER BY id/.test(s)) {
      return { rows: clone(db.candidates.filter((c) => c.report_id === params[0])) };
    }
    if (/COUNT\(\*\)::int AS n FROM threat_report_candidates/.test(s)) {
      return { rows: [{ n: db.candidates.filter((c) => c.report_id === params[0]).length }] };
    }
    if (/^SELECT candidate_type, original_value, normalized_value/.test(t)) {
      return { rows: clone(db.candidates.filter((c) => c.report_id === params[0])) };
    }
    if (/^INSERT INTO threat_report_candidates/.test(t)) {
      const [report_id, portable_id, candidate_type, original_value, normalized_value, assessment, role, confidence,
        evidence_text, section, block_id, page_number, review_status, match_state, matched_ioc_id,
        matched_ioc_observable_type, is_ioc, source_assertion, evidence] = params;
      const row = {
        id: db.nextCandidateId++, public_id: crypto.randomUUID(), report_id, portable_id, candidate_type, original_value,
        normalized_value, assessment, role, confidence: confidence == null ? null : Number(confidence).toFixed(3),
        evidence_text, section, block_id, page_number, review_status, match_state, matched_ioc_id,
        matched_ioc_observable_type, is_ioc, source_assertion, evidence: JSON.parse(evidence),
        promotion_outcome: null, promotion_detail: null, promoted_at: null
      };
      db.candidates.push(row);
      return { rows: [clone(row)] };
    }
    if (/^UPDATE threat_report_candidates SET\s+original_value = \$2/.test(t)) {
      const row = db.candidates.find((c) => c.id === params[0]);
      const cols = ['original_value', 'assessment', 'role', 'confidence', 'evidence_text', 'section', 'block_id', 'page_number',
        'review_status', 'match_state', 'matched_ioc_id', 'matched_ioc_observable_type', 'is_ioc', 'source_assertion', 'evidence'];
      cols.forEach((col, i) => {
        const v = params[i + 1];
        row[col] = col === 'evidence' ? JSON.parse(v) : col === 'confidence' && v != null ? Number(v).toFixed(3) : v;
      });
      row.updated = true;
      return { rows: [clone(row)] };
    }
    if (/^DELETE FROM threat_report_candidates WHERE report_id = \$1 AND id = ANY/.test(t)) {
      const ids = new Set(params[1].map(Number));
      db.candidates = db.candidates.filter((c) => !ids.has(c.id));
      // ON DELETE CASCADE (subject/object_candidate_id)
      db.relationships = db.relationships.filter((r) => !ids.has(r.subject_candidate_id) && !ids.has(r.object_candidate_id));
      return { rows: [], rowCount: ids.size };
    }
    if (/^DELETE FROM threat_report_candidates WHERE report_id = \$1$/.test(t)) {
      const gone = new Set(db.candidates.filter((c) => c.report_id === params[0]).map((c) => c.id));
      db.candidates = db.candidates.filter((c) => c.report_id !== params[0]);
      db.relationships = db.relationships.filter((r) => !gone.has(r.subject_candidate_id) && !gone.has(r.object_candidate_id));
      return { rows: [] };
    }
    if (/FROM threat_report_entities re\s+JOIN threat_entities e/.test(s)) {
      return { rows: db.entities.filter((e) => e.report_id === params[0]).map((e) => ({ entity_id: e.entity_id, entity_type: e.entity_type || 'malware', name: e.name })) };
    }
    if (/^DELETE FROM threat_relationships\s+WHERE report_id = \$1\s+AND \(subject_entity_id = ANY/.test(t)) {
      const ids = new Set(params[1].map(Number));
      const before = db.relationships.length;
      db.relationships = db.relationships.filter((r) => r.report_id !== params[0] || !(ids.has(r.subject_entity_id) || ids.has(r.object_entity_id)));
      return { rows: [], rowCount: before - db.relationships.length };
    }
    if (/^DELETE FROM threat_report_entities WHERE report_id = \$1 AND entity_id = ANY/.test(t)) {
      const ids = new Set(params[1].map(Number));
      const before = db.entities.length;
      db.entities = db.entities.filter((e) => e.report_id !== params[0] || !ids.has(Number(e.entity_id)));
      return { rows: [], rowCount: before - db.entities.length };
    }
    if (/^DELETE FROM threat_report_entities WHERE report_id = \$1/.test(t)) {
      db.entities = db.entities.filter((e) => e.report_id !== params[0]);
      return { rows: [] };
    }
    if (/^DELETE FROM threat_relationships WHERE report_id = \$1/.test(t)) {
      db.relationships = db.relationships.filter((r) => r.report_id !== params[0]);
      return { rows: [] };
    }
    if (/^INSERT INTO threat_relationships /.test(t)) {
      const row = {
        id: 4000 + db.relationships.length,
        report_id: params[1],
        subject_candidate_id: params[4],
        object_candidate_id: params[10],
        relationship_type: params[7]
      };
      db.relationships.push(row);
      return { rows: [clone(row)] };
    }
    if (/FROM ioc_items/.test(s) && /unnest/.test(s)) {
      const [types, values] = params;
      const rows = [];
      types.forEach((type, i) => {
        const hit = iocByKey.get(`${type}\0${values[i]}`);
        if (hit) rows.push({ ...hit, status: 'active' });
      });
      return { rows };
    }
    if (/FROM threat_library_ai_settings/.test(s)) {
      return { rows: [{ id: 1, enabled: true, provider: 'ollama', model: 'test-model', base_url: 'http://model.invalid', max_input_chars: 120000 }] };
    }
    // Extraction run ledger (append-only; asserted in extractionLedger.integration.test.js).
    if (/INTO threat_report_(extraction_run|observable_dispositions|dropped_regions)|FROM threat_report_extraction_runs/.test(t)) return { rows: /INSERT INTO threat_report_extraction_runs/.test(t) ? [{ id: 1 }] : [], rowCount: 1 };
    throw new Error(`fake db: unexpected SQL: ${t.slice(0, 120)}`);
  };
  return { db, pool: { query: exec, connect: async () => ({ query: exec, release() {} }) } };
}

const IOC_CATALOG = [{ id: 501, public_id: 'ioc-501', observable: 'relay-voxmail.com', observable_type: 'domain' }];

/**
 * A report as the full pipeline left it: deterministic candidates, one AI
 * decision on an ai_needed body domain, matching, entities, a relationship,
 * report tags and analysis chunks. `previousContract` simulates an older
 * extractor; `mutate(candidates)` edits the persisted set before analyst state.
 */
async function seedAnalyzedReport({ status = 'review_required', previousContract = THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION, html, mutate } = {}) {
  const document = buildDocument(html);
  const report = {
    id: 77,
    public_id: '77777777-2222-4333-8444-555555555555',
    source_type: 'url',
    source_url: SOURCE,
    title: 'Refresh fixture',
    analysis_status: status,
    import_status: status,
    tlp: 'clear',
    tlp_source: 'default',
    confidence: '0.800',
    report_type: 'campaign',
    summary: 'AI summary of the campaign.',
    ai_result: { entity_count: 2, relationship_count: 1, ai_calls: 3 },
    analysis_run_id: '00000000-0000-4000-8000-000000000001',
    finalized_at: status === 'ready' ? '2026-10-01T00:00:00.000Z' : null,
    analysis_progress: {
      stage: status,
      completed: true,
      candidate_extraction_version: previousContract,
      schema_version: 'threat-library-semantic-v9',
      ai_calls: 3
    }
  };
  const { db, pool } = createFakeDb({ report, iocCatalog: IOC_CATALOG });
  const extracted = extractReportCandidates(report, document);
  db.report.canonical_document = extracted.document;
  const merged = mergeAiCandidateUpdates(extracted.candidates, {
    candidate_updates: [{
      candidate_type: 'domain', normalized_value: AI_DOMAIN, assessment: 'malicious',
      role: 'command_and_control', confidence: 0.95, evidence_text: 'configured with subdomains of beacon-relay-hub[.]org as a C&C'
    }]
  }, { document: extracted.document });
  const matched = await matchCandidateSet(pool, merged);
  await replaceCandidates(pool, report.id, mutate ? mutate(matched.candidates) : matched.candidates);
  // A finalized fixture is one the finalize guard could have produced: its
  // actionable Indicators were reviewed (approved) before finalization.
  if (status === 'ready') {
    for (const c of db.candidates) if (isPendingReviewActionableIndicator(c)) c.review_status = 'approved';
  }
  const byKey = (k) => db.candidates.find((c) => key(c) === k);

  db.entities = [
    { report_id: 77, entity_id: 9001, name: 'SyntheticLoader', confidence: '0.900' },
    { report_id: 77, entity_id: 9002, name: 'Operator Group X', confidence: '0.700' }
  ];
  const aiRow = byKey(`domain|${AI_DOMAIN}`);
  db.relationships = aiRow
    ? [{ id: 3001, report_id: 77, subject_kind: 'entity', subject_entity_id: 9001, relationship_type: 'communicates_with', object_kind: 'candidate', object_candidate_id: aiRow.id }]
    : [];
  db.reportTags = [{ report_id: 77, tag_id: 11 }, { report_id: 77, tag_id: 12 }];
  db.chunks = [{ report_id: 77, analysis_run_id: report.analysis_run_id, chunk_key: 'c0', status: 'completed' }];
  db.sql.length = 0;
  db.calls.length = 0;
  return { db, pool, document: extracted.document, byKey };
}

function noAiSpies(t) {
  const calls = { analyze: 0, fetch: 0 };
  const analyzeThreatDocument = async () => {
    calls.analyze += 1;
    throw new Error('model must not be invoked');
  };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    calls.fetch += 1;
    throw new Error('network must not be used');
  };
  t.after(() => { globalThis.fetch = originalFetch; });
  return { calls, deps: { analyzeThreatDocument } };
}

const AI_OWNED_TABLES = /threat_library_analysis_chunks|threat_report_entities|threat_relationships|threat_report_tags|threat_entities|threat_library_ai_settings/i;
// updateReportStatus params owned by AI analysis: title, tlp, confidence,
// report_type, summary, ai_result, analysis_run_id, tlp_source.
const AI_OWNED_REPORT_PARAMS = [1, 3, 4, 5, 6, 13, 19, 23];

/**
 * Every write a refresh issued to AI-owned tables or report columns. Reads are
 * allowed: the vulnerability grounding gate reads the report's entity links
 * (it writes only when a stored CVE is ungrounded — covered separately).
 */
function aiOwnedWrites(db) {
  const out = [];
  for (const { sql, params } of db.calls) {
    if (/^\s*SELECT/i.test(sql)) continue;
    if (AI_OWNED_TABLES.test(sql) || /SET analysis_run_id/.test(sql)) out.push(sql.trim().slice(0, 80));
    if (/^\s*UPDATE threat_reports SET\s+title = COALESCE/.test(sql)) {
      for (const i of AI_OWNED_REPORT_PARAMS) if (params[i] != null) out.push(`updateReportStatus param ${i + 1}`);
    }
  }
  return out;
}

async function refresh(pool, deps, restoreStatus = { analysis_status: 'review_required' }, membershipPolicy = undefined) {
  return runThreatLibraryJob(pool, { reportId: 77, jobId: 41, jobType: 'refresh_extraction', restoreStatus, membershipPolicy }, deps);
}

/**
 * Explicit acceptance of the previewed membership changes. Removing a
 * publisher-asserted Indicator or a reviewed row is a material loss that the
 * membership guard blocks by default (refreshMembershipGuard.test.js). The
 * acceptance names the fingerprint of the preview it was given for.
 */
const ACCEPT_CHANGES = Object.freeze({
  mode: 'accept',
  reason: 'Reviewed refresh preview: the parser fix removes these rows on purpose.',
  requested_by: '11111111-2222-4333-8444-555555555555'
});

/** Acceptance bound to a fresh read-only preview of the seeded report. */
async function acceptPreview(db, pool) {
  const { previewExtractionRefresh: preview } = await import('./extractionRefresh.js');
  const p = await preview(pool, clone(db.report));
  db.calls.length = 0;
  db.sql.length = 0;
  return { ...ACCEPT_CHANGES, preview_fingerprint: p.membership_diff.material_fingerprint };
}

test('job modes: explicit enum, unknown values rejected, only refresh is AI-free', () => {
  assert.equal(parseJobMode('refresh_extraction'), 'refresh_extraction');
  assert.equal(parseJobMode('rerun_ai'), 'rerun_ai');
  for (const bad of ['', 'refresh', 'skipAi', null, undefined, 42, 'RETRY']) {
    assert.throws(() => parseJobMode(bad), UnknownJobModeError);
  }
  assert.equal(jobModeInvokesAi('refresh_extraction'), false);
  for (const m of ['analyze', 'retry', 'rerun_ai']) assert.equal(jobModeInvokesAi(m), true);
});

test('state guards: refresh on review_required / finalized, rerun AI on review_required, retry on failed', () => {
  const g = (status, mode, source_type = 'url') => evaluateMaintenanceAction({ analysis_status: status, source_type }, mode);
  assert.equal(g('review_required', 'refresh_extraction').ok, true);
  assert.equal(g('ready', 'refresh_extraction').ok, true);
  for (const s of ['failed', 'cancelled', 'pending', 'analyzing', 'extracting', 'skipped']) {
    assert.equal(g(s, 'refresh_extraction').code, 'refresh_extraction_not_allowed', s);
  }
  assert.equal(g('review_required', 'rerun_ai').ok, true);
  for (const s of ['ready', 'failed', 'pending']) assert.equal(g(s, 'rerun_ai').code, 'rerun_ai_not_allowed', s);
  assert.equal(g('failed', 'retry').ok, true);
  assert.equal(g('cancelled', 'retry').ok, true);
  for (const s of ['review_required', 'ready']) assert.equal(g(s, 'retry').code, 'retry_not_applicable', s);
  assert.equal(g('review_required', 'refresh_extraction', 'thib').status, 400);
});

test('static guarantee: no model client is reachable from the refresh code path', () => {
  const seen = new Set();
  const visit = (file) => {
    if (seen.has(file)) return;
    seen.add(file);
    const src = fs.readFileSync(file, 'utf8');
    for (const m of src.matchAll(/(?:import|export)\s[^'"]*?from\s+'(\.{1,2}\/[^']+)'|import\(\s*'(\.{1,2}\/[^']+)'\s*\)/g)) {
      const spec = m[1] || m[2];
      visit(path.resolve(path.dirname(file), spec));
    }
  };
  visit(path.join(HERE, 'extractionRefresh.js'));
  const reached = [...seen].map((f) => path.relative(HERE, f).replace(/\\/g, '/'));
  assert.ok(reached.includes('extractionStages.js') && reached.includes('store.js'), 'graph walked');
  assert.deepEqual(reached.filter((f) => /(^|\/)ai\//.test(f) || /pipeline\.js$/.test(f)), [], 'refresh never imports ./ai/* or pipeline.js');
});

test('the AI pipeline refuses a refresh_extraction job (defence in depth)', async () => {
  const { pool } = createFakeDb({ report: { id: 77 } });
  await assert.rejects(runAnalysisPipeline(pool, { reportId: 77, jobId: 41, jobType: 'refresh_extraction' }), { code: 'invalid_job_mode' });
});

test('1. refresh with an ai_needed candidate: extractor + matching run, zero model / network calls, no AI-owned SQL', async (t) => {
  const { calls, deps } = noAiSpies(t);
  // Older contract + the AI never decided the second body domain → it is ai_needed.
  const { db, pool } = await seedAnalyzedReport({ previousContract: 'tl-candidates-v13' });
  assert.equal(db.candidates.find((c) => c.normalized_value === BODY_DOMAIN).evidence.ai_needed, true);

  const result = await refresh(pool, deps);

  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(calls.analyze, 0, 'no model call');
  assert.equal(calls.fetch, 0, 'no provider / network request');
  assert.equal(result.summary.ai_invoked, false);
  assert.equal(result.summary.extraction_contract, THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION);
  assert.deepEqual(aiOwnedWrites(db), [], 'no chunk / entity / relationship / tag SQL, no AI-owned report column written');
  assert.ok(db.sql.some((q) => /FROM ioc_items/.test(q)), 'IOC matching ran');
  // ai_needed stays ai_needed: no classification is fabricated.
  const body = db.candidates.find((c) => c.normalized_value === BODY_DOMAIN);
  assert.equal(body.evidence.ai_needed, true);
  assert.equal(body.evidence.decision_source, 'pending');
  assert.equal(body.assessment, 'unknown');
  // Status + provenance
  assert.equal(db.report.analysis_status, 'review_required');
  assert.equal(db.report.import_status, 'review_required');
  assert.equal(db.report.analysis_progress.candidate_extraction_version, THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION);
  assert.equal(db.report.analysis_progress.last_refresh.ai_invoked, false);
  assert.equal(db.report.analysis_progress.ai_calls, 3, 'previous AI run stats are kept, not rewritten');
  assert.equal(db.jobs[0].status, 'completed');
  assert.equal(db.jobs[0].progress.mode, 'refresh_extraction');
  assert.equal(db.jobs[0].progress.refresh.ai_invoked, false);
});

test('2. AI-derived report state is preserved exactly (tags, entities, relationships, chunks, summary, run id)', async (t) => {
  const { calls, deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport();
  const before = clone({
    entities: db.entities, relationships: db.relationships, tags: db.reportTags, chunks: db.chunks,
    summary: db.report.summary, confidence: db.report.confidence, report_type: db.report.report_type,
    tlp: [db.report.tlp, db.report.tlp_source], ai_result: db.report.ai_result, run: db.report.analysis_run_id
  });
  const result = await refresh(pool, deps);
  assert.equal(result.ok, true);
  assert.equal(calls.analyze, 0);
  assert.deepEqual(clone({
    entities: db.entities, relationships: db.relationships, tags: db.reportTags, chunks: db.chunks,
    summary: db.report.summary, confidence: db.report.confidence, report_type: db.report.report_type,
    tlp: [db.report.tlp, db.report.tlp_source], ai_result: db.report.ai_result, run: db.report.analysis_run_id
  }), before);
  // The AI decision on the surviving identity is replayed, not lost or re-asked.
  const ai = db.candidates.find((c) => c.normalized_value === AI_DOMAIN);
  assert.equal(ai.assessment, 'malicious');
  assert.equal(ai.evidence.decision_source, 'ai');
  assert.equal(ai.evidence.ai_needed, false);
});

test('unchanged report: refresh is a no-op on every row (ids, public ids, values) — no UPDATE / INSERT / DELETE', async (t) => {
  const { calls, deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport();
  const before = clone(db.candidates);
  const result = await refresh(pool, deps);
  assert.equal(result.ok, true);
  assert.equal(calls.analyze, 0);
  assert.deepEqual(clone(db.candidates), before);
  assert.equal(result.summary.added, 0);
  assert.equal(result.summary.removed, 0);
  assert.equal(result.summary.updated, 0);
  assert.equal(result.summary.unchanged, before.length);
  assert.equal(db.sql.some((q) => /^\s*(UPDATE|INSERT INTO|DELETE FROM) threat_report_candidates/.test(q)), false);
  // A second refresh is idempotent as well.
  const again = await refresh(pool, deps);
  assert.equal(again.summary.updated + again.summary.added + again.summary.removed, 0);
});

test('3. surviving identities keep analyst state: review decisions, Context only, promotion override + outcome, row ids', async (t) => {
  const { calls, deps } = noAiSpies(t);
  const { db, pool, byKey } = await seedAnalyzedReport({ previousContract: 'tl-candidates-v13' });
  // Analyst work, exactly as reviewService persists it.
  const sha = byKey(`sha256|${SHA_A}`);
  Object.assign(sha, { review_status: 'approved', promotion_outcome: 'created', promotion_detail: 'IOC created', promoted_at: '2026-10-02T10:00:00.000Z' });
  const inbox = byKey('domain|inbox-notice-hub.net');
  Object.assign(inbox, { review_status: 'context_only', assessment: 'context_only', match_state: 'context_only' });
  const relay = byKey('domain|relay-voxmail.com');
  relay.review_status = 'ignored';
  const body = byKey(`domain|${BODY_DOMAIN}`);
  // promote_to_ioc on a row the pipeline had left context-only
  Object.assign(body, {
    review_status: 'approved', assessment: 'suspicious', role: 'unknown', is_ioc: true, match_state: 'new',
    evidence: { ...body.evidence, decision_source: 'analyst', policy_decision: 'analyst_promoted_from_context_only',
      promoted_from: { assessment: 'context_only', role: 'reference', match_state: 'context_only', review_status: 'pending', is_ioc: true, policy_decision: 'pass', decision_source: 'deterministic', promoted_at: '2026-10-02T10:00:00.000Z', promoted_by: 'analyst@example', corroboration: 'Named as the payload host in the narrative.', basis: 'operational_evidence' } }
  });
  // Make the promoted row context-only under the refreshed reading as it was when promoted.
  const ids = new Map(db.candidates.map((c) => [key(c), { id: c.id, public_id: c.public_id, portable_id: c.portable_id }]));

  const result = await refresh(pool, deps);
  assert.equal(result.ok, true);
  assert.equal(calls.analyze, 0);
  for (const c of db.candidates) {
    assert.deepEqual({ id: c.id, public_id: c.public_id, portable_id: c.portable_id }, ids.get(key(c)), `${key(c)} keeps its row identity`);
  }
  const after = (k) => db.candidates.find((c) => key(c) === k);
  assert.equal(after(`sha256|${SHA_A}`).review_status, 'approved');
  assert.equal(after(`sha256|${SHA_A}`).promotion_outcome, 'created');
  assert.equal(after(`sha256|${SHA_A}`).promoted_at, '2026-10-02T10:00:00.000Z');
  assert.equal(after('domain|inbox-notice-hub.net').review_status, 'context_only');
  assert.equal(after('domain|inbox-notice-hub.net').assessment, 'context_only');
  assert.equal(after('domain|inbox-notice-hub.net').match_state, 'context_only');
  assert.equal(after('domain|relay-voxmail.com').review_status, 'ignored');
  assert.equal(after('domain|relay-voxmail.com').matched_ioc_id, 501, 'matching recomputed');
  const promoted = after(`domain|${BODY_DOMAIN}`);
  assert.equal(promoted.review_status, 'approved');
  assert.equal(promoted.evidence.promoted_from.promoted_by, 'analyst@example', 'promotion provenance kept');
  assert.equal(promoted.evidence.promoted_from.corroboration, 'Named as the payload host in the narrative.', 'promotion corroboration kept');
  assert.equal(promoted.review_status, 'approved');
  // Relationship rows attached to surviving candidates stay attached.
  assert.equal(db.relationships.length, 1);
  assert.equal(db.relationships[0].object_candidate_id, after(`domain|${AI_DOMAIN}`).id);
});

test('promotion override is re-applied when the refreshed reading is context-only again', () => {
  const candidate = { candidate_type: 'domain', normalized_value: 'cdn.example', assessment: 'context_only', match_state: 'context_only', role: 'reference', is_ioc: true, matched_ioc_id: null };
  const prior = {
    review_status: 'approved',
    evidence: { decision_source: 'analyst', promoted_from: { assessment: 'context_only', decision_source: 'deterministic' } }
  };
  applyAnalystState(candidate, prior);
  assert.equal(candidate.assessment, 'suspicious');
  assert.equal(candidate.role, 'unknown');
  assert.equal(candidate.match_state, 'new');
  assert.equal(candidate.decision_source, 'analyst');
  assert.equal(candidate.policy_decision, 'analyst_promoted_from_context_only');
  assert.equal(candidate.review_status, 'approved');
  // A new identity always starts pending.
  assert.equal(applyAnalystState({ candidate_type: 'ip', normalized_value: '203.0.113.9' }, null).review_status, 'pending');
});

test('AI replay: only rows the model decided are replayed, keyed by identity; block pointers dropped when the document was rebuilt', () => {
  const rows = [
    { candidate_type: 'domain', normalized_value: 'a.example', assessment: 'malicious', role: 'command_and_control', confidence: '0.950', evidence_text: 'x', section: 'report_body', block_id: 'b3', evidence: { decision_source: 'ai' } },
    { candidate_type: 'domain', normalized_value: 'b.example', assessment: 'malicious', role: 'malicious_infrastructure', confidence: '0.900', evidence: { decision_source: 'deterministic', ai_role_suggestion: 'command_and_control' } },
    { candidate_type: 'domain', normalized_value: 'c.example', assessment: 'unknown', role: 'unknown', confidence: null, evidence: { decision_source: 'pending', ai_needed: true } },
    { candidate_type: 'domain', normalized_value: 'd.example', assessment: 'suspicious', role: 'unknown', confidence: '0.600', evidence: { decision_source: 'analyst', promoted_from: { decision_source: 'ai', assessment: 'context_only', role: 'reference' } } },
    { candidate_type: 'domain', normalized_value: 'e.example', assessment: 'malicious', role: 'command_and_control', confidence: '0.910', evidence_text: 'quoted', section: 'ioc', block_id: 'b9', evidence: { decision_source: 'deterministic', ai_classification: { assessment: 'malicious', role: 'command_and_control', applied: true, supported: true } } },
    { candidate_type: 'domain', normalized_value: 'f.example', assessment: 'malicious', role: 'unknown', confidence: '0.400', evidence_text: 'refused', evidence: { decision_source: 'deterministic', ai_classification: { assessment: 'malicious', applied: false, supported: false } } }
  ];
  const same = aiReplayUpdatesFromRows(rows, { documentRebuilt: false });
  assert.deepEqual(same.map((u) => u.normalized_value), ['a.example', 'b.example', 'd.example', 'e.example']);
  assert.equal(same[3].replay, true);
  assert.equal(same[3].assessment, 'malicious');
  assert.equal(same[3].evidence_text, 'quoted');
  assert.deepEqual(same[0], { candidate_type: 'domain', normalized_value: 'a.example', assessment: 'malicious', role: 'command_and_control', confidence: 0.95, evidence_text: 'x', section: 'report_body', evidence_block_ids: ['b3'] });
  assert.deepEqual(same[1], { candidate_type: 'domain', normalized_value: 'b.example', role: 'command_and_control', confidence: 0.9 });
  assert.equal(same[2].assessment, 'context_only', 'the model decision recorded before the analyst promotion');
  const rebuilt = aiReplayUpdatesFromRows(rows, { documentRebuilt: true });
  assert.equal('evidence_block_ids' in rebuilt[0], false);
  assert.equal('section' in rebuilt[0], false);
});

test('4. new deterministic IOC: created by refresh, joins Indicators, no AI', async (t) => {
  const { calls, deps } = noAiSpies(t);
  // The stored set (older contract) lacks inbox-notice-hub.net.
  const { db, pool } = await seedAnalyzedReport({
    previousContract: 'tl-candidates-v13',
    mutate: (cands) => cands.filter((c) => c.normalized_value !== 'inbox-notice-hub.net')
  });
  const membersBefore = db.candidates.filter((c) => isActionableReviewIndicator(c)).length;
  const result = await refresh(pool, deps);
  assert.equal(result.ok, true);
  assert.equal(calls.analyze, 0);
  assert.equal(result.summary.added, 1);
  assert.equal(result.summary.reopened_for_review, false);
  assert.equal(db.report.analysis_status, 'review_required');
  const added = db.candidates.find((c) => c.normalized_value === 'inbox-notice-hub.net');
  assert.ok(added, 'candidate created');
  assert.equal(added.source_assertion, 'explicit_ioc');
  assert.equal(added.review_status, 'pending');
  assert.equal(db.candidates.filter((c) => isActionableReviewIndicator(c)).length, membersBefore + 1, 'Indicators membership corrected');
  assert.deepEqual(db.report.analysis_progress.last_refresh.added_identities, [{ candidate_type: 'domain', normalized_value: 'inbox-notice-hub.net' }]);
});

test('5. removed deterministic candidate: no longer a report candidate; its relationship rows cascade', async (t) => {
  const { calls, deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport({
    previousContract: 'tl-candidates-v13',
    mutate: (cands) => [...cands, {
      ...cands.find((c) => c.normalized_value === 'relay-voxmail.com'),
      candidate_type: 'domain', normalized_value: 'cs.append', original_value: 'cs.append', matched_ioc_id: null, portable_id: null
    }]
  });
  const stale = db.candidates.find((c) => c.normalized_value === 'cs.append');
  stale.review_status = 'approved';
  db.relationships.push({ id: 3002, report_id: 77, subject_kind: 'entity', subject_entity_id: 9002, relationship_type: 'uses', object_kind: 'candidate', object_candidate_id: stale.id });
  const result = await refresh(pool, deps, undefined, await acceptPreview(db, pool));
  assert.equal(result.ok, true);
  assert.equal(result.summary.membership_guard.decision, 'apply_accepted');
  assert.equal(calls.analyze, 0);
  assert.equal(result.summary.removed, 1);
  assert.equal(db.candidates.some((c) => c.normalized_value === 'cs.append'), false);
  assert.deepEqual(db.relationships.map((r) => r.id), [3001], 'only the relationship of the removed identity is gone');
  assert.deepEqual(db.report.analysis_progress.last_refresh.removed_identities, [
    { candidate_type: 'domain', normalized_value: 'cs.append', review_status: 'approved', promotion_outcome: null }
  ]);
});

test('6. identity correction (technical_artifact → domain): corrected identity, no state migration, no AI', async (t) => {
  const { calls, deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport({
    previousContract: 'tl-candidates-v13',
    mutate: (cands) => cands.map((c) => (c.normalized_value === 'relay-voxmail.com'
      ? { ...c, candidate_type: 'technical_artifact', normalized_value: 'rElay-voxMail.COM', original_value: 'rElay-voxMail.COM', assessment: 'context_only', match_state: 'context_only', is_ioc: false, matched_ioc_id: null, matched_ioc_observable_type: null }
      : c))
  });
  const artifact = db.candidates.find((c) => c.candidate_type === 'technical_artifact');
  artifact.review_status = 'ignored';
  const result = await refresh(pool, deps, undefined, await acceptPreview(db, pool));
  assert.equal(result.ok, true);
  assert.equal(calls.analyze, 0);
  assert.equal(db.candidates.some((c) => c.candidate_type === 'technical_artifact'), false, 'old identity removed');
  const domain = db.candidates.find((c) => key(c) === 'domain|relay-voxmail.com');
  assert.ok(domain, 'corrected identity present');
  assert.equal(domain.review_status, 'pending', 'analyst state is not guessed across identities');
  assert.equal(domain.source_assertion, 'explicit_ioc');
  assert.equal(domain.matched_ioc_id, 501);
  assert.equal(isActionableReviewIndicator(domain), true);
});

test('finalized + no semantic change stays finalized, and no model is called', async (t) => {
  const { calls, deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport({ status: 'ready', previousContract: 'tl-candidates-v13' });
  const result = await refresh(pool, deps, resolveRefreshRestoreStatus({ analysis_status: 'ready' }));
  assert.equal(result.ok, true);
  assert.equal(calls.analyze, 0);
  assert.equal(result.summary.review_relevant, false);
  assert.equal(result.summary.reopened_for_review, false);
  assert.equal(result.summary.restored_status, 'ready');
  assert.equal(db.report.analysis_status, 'ready');
  assert.equal(db.report.import_status, 'ready');
  assert.equal(db.report.finalized_at, '2026-10-01T00:00:00.000Z');
  assert.equal(db.jobs[0].stage, 'ready');
  assert.equal(db.jobs[0].progress.refresh.reopened_for_review, false);
});

test('restore status: only a committed review set or finalized report is restorable; nothing else is finalized implicitly', () => {
  assert.deepEqual(resolveRefreshRestoreStatus({ analysis_status: 'ready' }), { analysis_status: 'ready', import_status: 'ready' });
  assert.deepEqual(resolveRefreshRestoreStatus({ analysis_status: 'review_required' }), { analysis_status: 'review_required', import_status: 'review_required' });
  for (const bad of [null, {}, { analysis_status: 'failed' }, { analysis_status: 'pending' }]) {
    assert.deepEqual(resolveRefreshRestoreStatus(bad), { analysis_status: 'review_required', import_status: 'review_required' });
  }
});

test('refresh failure: report returns to its prior status (not failed), job records the failure, still no AI', async (t) => {
  const { calls, deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport({ status: 'ready' });
  // Stored document predates the current extractor and there is no retained source.
  db.report.canonical_document = { ...db.report.canonical_document, meta: { ...db.report.canonical_document.meta, extractor: 'threat_library_html_v1' } };
  const before = clone(db.candidates);
  const result = await refresh(pool, deps, { analysis_status: 'ready' });
  assert.equal(result.ok, false);
  assert.equal(result.code, 'refresh_source_unavailable');
  assert.equal(calls.analyze, 0);
  assert.equal(calls.fetch, 0, 'a refresh never re-fetches the source');
  assert.equal(db.report.analysis_status, 'ready');
  assert.equal(db.report.import_status, 'ready');
  assert.equal(db.report.analysis_progress.last_refresh.error_code, 'refresh_source_unavailable');
  assert.deepEqual(clone(db.candidates), before);
  assert.equal(db.jobs[0].status, 'failed');
  assert.equal(db.jobs[0].progress.dispatch.restoreStatus.analysis_status, 'ready', 'mode + restore target survive on the job');
});

test('9. rerun_ai routes to the AI pipeline: the model is invoked on a NEW analysis run (cached chunks are not replayed)', async () => {
  const { db, pool } = await seedAnalyzedReport();
  db.jobs[0].job_type = 'rerun_ai';
  const seen = [];
  const analyzeThreatDocument = async (_settings, input, hooks) => {
    seen.push({ candidates: input.candidates.length, aiNeeded: input.candidates.filter((c) => c.ai_needed).length });
    assert.equal(typeof hooks.loadCompletedChunk, 'function');
    return { ok: false, error: 'stub model stops here' };
  };
  const result = await runThreatLibraryJob(pool, {
    reportId: 77, jobId: 41, jobType: 'rerun_ai', resumeAnalysis: true, newAnalysisRun: true
  }, { analyzeThreatDocument });
  assert.equal(seen.length, 1, 'the model path ran exactly once');
  assert.ok(seen[0].aiNeeded >= 1, 'ai_needed candidates are offered to the model');
  assert.notEqual(db.report.analysis_run_id, '00000000-0000-4000-8000-000000000001', 'new analysis run id');
  assert.equal(result.ok, false);
});

test('unknown job mode is rejected before any stage runs', async () => {
  const { db, pool } = createFakeDb({ report: { id: 77 } });
  db.sql.length = 0;
  await assert.rejects(runThreatLibraryJob(pool, { reportId: 77, jobId: 41, jobType: 'refresh_and_ai' }), UnknownJobModeError);
  assert.deepEqual(db.sql, []);
});

test('review-relevant refresh diff: identities and semantic columns, not occurrence metadata', () => {
  assert.equal(requiresReviewAfterExtractionRefresh(null), false);
  assert.equal(requiresReviewAfterExtractionRefresh({ added: [], removed: [], updated: [] }), false);
  assert.equal(requiresReviewAfterExtractionRefresh({ added: [{ candidate_type: 'domain', normalized_value: 'a.example' }] }), true);
  assert.equal(requiresReviewAfterExtractionRefresh({ removed: [{ candidate_type: 'domain', normalized_value: 'a.example' }] }), true);
  for (const column of ['assessment', 'role', 'review_status', 'match_state', 'matched_ioc_id', 'matched_ioc_observable_type', 'is_ioc', 'source_assertion']) {
    assert.equal(
      requiresReviewAfterExtractionRefresh({ updated: [{ columns: [column] }] }),
      true,
      column
    );
  }
  assert.equal(
    requiresReviewAfterExtractionRefresh({
      updated: [{ columns: ['evidence', 'evidence_text', 'section', 'block_id', 'page_number', 'original_value', 'confidence'] }]
    }),
    false
  );
  assert.deepEqual(resolveRefreshOutcomeStatus({ analysis_status: 'review_required' }, { added: [{}] }), {
    analysis_status: 'review_required',
    import_status: 'review_required',
    review_relevant: true,
    reopened_for_review: false,
    prior_status: 'review_required'
  });
  assert.equal(resolveRefreshOutcomeStatus({ analysis_status: 'ready' }, { updated: [{ columns: ['evidence'] }] }).analysis_status, 'ready');
  assert.equal(resolveRefreshOutcomeStatus({ analysis_status: 'ready' }, { added: [{}] }).reopened_for_review, true);
});

test('finalized + new Indicator returns to review_required', async (t) => {
  const { calls, deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport({
    status: 'ready',
    mutate: (cands) => cands.filter((c) => c.normalized_value !== 'inbox-notice-hub.net')
  });
  const result = await refresh(pool, deps, { analysis_status: 'ready' });
  assert.equal(result.ok, true);
  assert.equal(calls.analyze, 0);
  assert.equal(result.summary.reopened_for_review, true);
  assert.equal(result.summary.restored_status, 'review_required');
  assert.equal(db.report.analysis_status, 'review_required');
  assert.equal(db.report.import_status, 'review_required');
  assert.equal(db.report.finalized_at, '2026-10-01T00:00:00.000Z');
  const added = db.candidates.find((c) => c.normalized_value === 'inbox-notice-hub.net');
  assert.equal(added?.source_assertion, 'explicit_ioc');
  assert.equal(added?.review_status, 'pending');
  assert.equal(db.jobs[0].progress.refresh.reopened_for_review, true);
});

test('finalized + removed Indicator returns to review_required', async (t) => {
  const { calls, deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport({
    status: 'ready',
    mutate: (cands) => [...cands, {
      ...cands.find((c) => c.normalized_value === 'relay-voxmail.com'),
      candidate_type: 'domain', normalized_value: 'removed-indicator.example', original_value: 'removed-indicator.example', matched_ioc_id: null, portable_id: null
    }]
  });
  const result = await refresh(pool, deps, { analysis_status: 'ready' }, await acceptPreview(db, pool));
  assert.equal(result.ok, true);
  assert.equal(calls.analyze, 0);
  assert.equal(result.summary.removed, 1);
  assert.equal(db.report.analysis_status, 'review_required');
  assert.equal(db.candidates.some((c) => c.normalized_value === 'removed-indicator.example'), false);
});

test('finalized + identity correction returns to review_required and does not move analyst state', async (t) => {
  const { calls, deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport({
    status: 'ready',
    mutate: (cands) => cands.map((c) => (c.normalized_value === 'relay-voxmail.com'
      ? { ...c, candidate_type: 'technical_artifact', normalized_value: 'rElay-voxMail.COM', original_value: 'rElay-voxMail.COM', assessment: 'context_only', match_state: 'context_only', is_ioc: false, matched_ioc_id: null }
      : c))
  });
  const artifact = db.candidates.find((c) => c.candidate_type === 'technical_artifact');
  artifact.review_status = 'ignored';
  artifact.promotion_outcome = 'created';
  const result = await refresh(pool, deps, { analysis_status: 'ready' }, await acceptPreview(db, pool));
  assert.equal(result.ok, true);
  assert.equal(calls.analyze, 0);
  assert.equal(db.report.analysis_status, 'review_required');
  assert.equal(db.candidates.some((c) => c.candidate_type === 'technical_artifact'), false);
  const domain = db.candidates.find((c) => key(c) === 'domain|relay-voxmail.com');
  assert.equal(domain.review_status, 'pending');
  assert.equal(domain.promotion_outcome, null);
});

test('finalized + occurrence-only metadata stays finalized', async (t) => {
  const { calls, deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport({ status: 'ready' });
  const row = db.candidates.find((c) => Array.isArray(c.evidence?.occurrences) && c.evidence.occurrences.length);
  assert.ok(row, 'fixture has an occurrence to refresh');
  row.evidence = {
    ...row.evidence,
    occurrences: row.evidence.occurrences.map((o, i) => (i === 0 ? { ...o, surrounding_text: 'metadata-only refresh marker' } : o))
  };
  const result = await refresh(pool, deps, { analysis_status: 'ready' });
  assert.equal(result.ok, true);
  assert.equal(calls.analyze, 0);
  assert.equal(result.summary.review_relevant, false, JSON.stringify(result.summary));
  assert.equal(result.summary.reopened_for_review, false);
  assert.ok(result.summary.updated >= 1, 'occurrence metadata was rewritten');
  assert.equal(result.summary.added, 0);
  assert.equal(result.summary.removed, 0);
  assert.equal(db.report.analysis_status, 'ready');
  assert.equal(db.report.import_status, 'ready');
  assert.equal(db.report.finalized_at, '2026-10-01T00:00:00.000Z');
});

test('delete-all candidate rebuild drops row identity (the path Retry and Re-run AI must not use)', async () => {
  const { db, pool } = await seedAnalyzedReport();
  const before = db.candidates.map((c) => c.id);
  db.sql.length = 0;
  await replaceCandidates(pool, 77, db.candidates);
  assert.ok(db.sql.some((q) => /^DELETE FROM threat_report_candidates WHERE report_id = \$1$/.test(q.trim())));
  assert.notDeepEqual(db.candidates.map((c) => c.id), before);
});

function stampAnalystWork(db) {
  const by = (k) => db.candidates.find((c) => key(c) === k);
  const sha = by(`sha256|${SHA_A}`);
  const shaId = sha.id;
  // Absent from the stored set, so a rebuild must insert it with no analyst state.
  db.candidates = db.candidates.filter((c) => c.id !== shaId);
  const relay = by('domain|relay-voxmail.com');
  Object.assign(relay, {
    review_status: 'approved',
    promotion_outcome: 'created',
    promotion_detail: 'IOC created',
    promoted_at: '2026-10-02T10:00:00.000Z'
  });
  const inbox = by('domain|inbox-notice-hub.net');
  Object.assign(inbox, { review_status: 'context_only', assessment: 'context_only', match_state: 'context_only' });
  const body = by(`domain|${BODY_DOMAIN}`);
  Object.assign(body, {
    review_status: 'approved',
    assessment: 'suspicious',
    role: 'unknown',
    is_ioc: true,
    match_state: 'new',
    evidence: {
      ...body.evidence,
      decision_source: 'analyst',
      policy_decision: 'analyst_promoted_from_context_only',
      promoted_from: {
        assessment: 'context_only', role: 'reference', match_state: 'context_only', review_status: 'pending',
        is_ioc: true, policy_decision: 'pass', decision_source: 'deterministic', promoted_by: 'analyst@example'
      }
    }
  });
  const legacy = {
    ...relay,
    id: 4242,
    public_id: 'legacy-row',
    portable_id: 'indicator--legacy',
    candidate_type: 'domain',
    normalized_value: 'legacy-only.example',
    original_value: 'legacy-only.example',
    review_status: 'approved',
    promotion_outcome: 'created',
    promotion_detail: 'must not move',
    promoted_at: '2026-10-02T10:00:00.000Z',
    matched_ioc_id: 900
  };
  db.candidates.push(legacy);
  db.relationships.push({
    id: 3002, report_id: 77, subject_kind: 'entity', subject_entity_id: 9002,
    relationship_type: 'uses', object_kind: 'candidate', object_candidate_id: relay.id
  });
  return { shaId, relayId: relay.id, inboxId: inbox.id, bodyId: body.id, legacyId: legacy.id };
}

function aiRerunValue() {
  return {
    candidate_updates: [
      { candidate_type: 'domain', normalized_value: 'relay-voxmail.com', assessment: 'malicious', role: 'command_and_control', confidence: 0.99 },
      { candidate_type: 'domain', normalized_value: 'inbox-notice-hub.net', assessment: 'malicious', role: 'command_and_control', confidence: 0.91 },
      { candidate_type: 'domain', normalized_value: BODY_DOMAIN, assessment: 'context_only', role: 'reference', confidence: 0.2 },
      { candidate_type: 'sha256', normalized_value: SHA_A, assessment: 'context_only', role: 'reference', confidence: 0.2 }
    ],
    entities: [],
    relationships: [],
    report_tags: [],
    summary: 'Rerun summary',
    report_type: 'campaign',
    confidence: 0.4,
    language: 'en',
    tlp: null
  };
}

async function runAiJob(pool, jobType) {
  let calls = 0;
  const analyzeThreatDocument = async () => {
    calls += 1;
    return { ok: true, value: aiRerunValue(), meta: { ai_calls: 1, chunks_total: 1, chunks_from_cache: 0, elapsed_ms: 4, timing: [] } };
  };
  const result = await runThreatLibraryJob(pool, {
    reportId: 77,
    jobId: 41,
    jobType,
    resumeAnalysis: true,
    newAnalysisRun: jobType === 'rerun_ai'
  }, { analyzeThreatDocument });
  return { result, calls };
}

for (const jobType of ['retry', 'rerun_ai']) {
  test(`${jobType}: surviving identities keep analyst state, Create-IOC linkage and row ids; removed state does not move`, async () => {
    const { db, pool } = await seedAnalyzedReport({ previousContract: 'tl-candidates-v13' });
    const ids = stampAnalystWork(db);
    db.jobs[0].job_type = jobType;
    db.sql.length = 0;
    const { result, calls } = await runAiJob(pool, jobType);
    assert.equal(result.ok, true, JSON.stringify(result));
    assert.equal(calls, 1, 'the model path ran');
    assert.equal(db.sql.some((q) => /^DELETE FROM threat_report_candidates WHERE report_id = \$1$/.test(q.trim())), false, 'no delete-all rebuild');
    assert.equal(db.sql.some((q) => /INSERT INTO ioc_items/i.test(q)), false, 'no duplicate IOC');

    const after = (k) => db.candidates.find((c) => key(c) === k);
    const sha = after(`sha256|${SHA_A}`);
    assert.ok(sha, 'new identity is extracted');
    assert.notEqual(sha.id, ids.shaId);
    assert.equal(sha.review_status, 'pending');
    assert.equal(sha.promotion_outcome, null);
    assert.equal(sha.evidence?.promoted_from, undefined);

    const relay = after('domain|relay-voxmail.com');
    assert.equal(relay.id, ids.relayId);
    assert.equal(relay.review_status, 'approved');
    assert.equal(relay.promotion_outcome, 'created');
    assert.equal(relay.promoted_at, '2026-10-02T10:00:00.000Z');
    assert.equal(relay.matched_ioc_id, 501);
    assert.equal(relay.role, 'command_and_control', 'AI-owned role can change');

    const inbox = after('domain|inbox-notice-hub.net');
    assert.equal(inbox.id, ids.inboxId);
    assert.equal(inbox.review_status, 'context_only');
    assert.equal(inbox.assessment, 'context_only');
    assert.equal(inbox.match_state, 'context_only');

    const body = after(`domain|${BODY_DOMAIN}`);
    assert.equal(body.id, ids.bodyId);
    assert.equal(body.review_status, 'approved');
    assert.equal(body.assessment, 'suspicious');
    assert.equal(body.is_ioc, true);
    assert.equal(body.evidence.promoted_from.promoted_by, 'analyst@example');
    assert.equal(body.evidence.decision_source, 'analyst');

    assert.equal(db.candidates.some((c) => c.normalized_value === 'legacy-only.example'), false);
    assert.equal(db.candidates.some((c) => c.promotion_detail === 'must not move'), false);
    assert.equal(db.candidates.some((c) => c.id === ids.legacyId), false);
    assert.equal(db.candidates.filter((c) => c.promotion_detail === 'IOC created').length, 1);
    assert.equal(db.candidates.find((c) => c.promotion_detail === 'IOC created').id, ids.relayId);

    const liveIds = new Set(db.candidates.map((c) => c.id));
    for (const rel of db.relationships) {
      if (rel.subject_candidate_id != null) assert.ok(liveIds.has(rel.subject_candidate_id));
      if (rel.object_candidate_id != null) assert.ok(liveIds.has(rel.object_candidate_id));
    }
    assert.equal(db.report.analysis_status, 'review_required');
  });
}

test('refresh re-applies vulnerability grounding to stored AI output: subtractive only, analyst state untouched, no AI', async (t) => {
  const { calls, deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport();
  // Stored model output carrying a CVE the source never mentions, paired with a product.
  db.report.summary = 'Operator Group X targets Microsoft Exchange (CVE-2019-0708) with SyntheticLoader.';
  db.entities.push({ report_id: 77, entity_id: 9003, entity_type: 'vulnerability', name: 'CVE-2019-0708', confidence: null });
  db.relationships.push({ id: 3002, report_id: 77, subject_kind: 'entity', subject_entity_id: 9002, relationship_type: 'exploits', object_kind: 'entity', object_entity_id: 9003 });
  const candidatesBefore = clone(db.candidates.map((c) => [c.id, c.review_status, c.assessment, c.role, c.match_state, c.matched_ioc_id]));
  const result = await refresh(pool, deps);
  assert.equal(result.ok, true);
  assert.equal(calls.analyze, 0);
  assert.equal(calls.fetch, 0);
  assert.equal(db.report.summary, 'Operator Group X targets Microsoft Exchange with SyntheticLoader.');
  assert.deepEqual(db.entities.map((e) => e.entity_id), [9001, 9002], 'only the ungrounded CVE entity link is removed');
  assert.deepEqual(db.relationships.map((r) => r.id), [3001], 'only the relationship that used it is removed');
  assert.deepEqual(db.reportTags, [{ report_id: 77, tag_id: 11 }, { report_id: 77, tag_id: 12 }]);
  assert.deepEqual(clone(db.candidates.map((c) => [c.id, c.review_status, c.assessment, c.role, c.match_state, c.matched_ioc_id])), candidatesBefore);
  const grounding = db.report.analysis_progress.last_refresh.vulnerability_grounding;
  assert.equal(grounding.summary_changed, true);
  assert.deepEqual(grounding.summary_removed_cves, ['CVE-2019-0708']);
  assert.equal(grounding.entity_links_removed, 1);
  assert.equal(grounding.relationships_removed, 1);
});

test('a later analyst Context Only / Ignore of a created IOC identity survives refresh (not reset to suspicious)', () => {
  // Prod report 13: IOCs created 2026-09-15, analyst marked api.telegram.org /
  // backblazeb2.com Context Only on 2026-09-17; a refresh turned them back into
  // suspicious / existing IOC candidates.
  const fresh = () => ({ candidate_type: 'domain', normalized_value: 'api.telegram.org', assessment: 'suspicious', role: 'malicious_infrastructure', match_state: 'existing', is_ioc: true, matched_ioc_id: 3445485 });
  const ctx = applyAnalystState(fresh(), { review_status: 'context_only', promotion_outcome: 'created', evidence: {} });
  assert.equal(ctx.review_status, 'context_only');
  assert.equal(ctx.assessment, 'context_only');
  assert.equal(ctx.match_state, 'context_only');
  for (const review of ['ignored', 'rejected']) {
    const c = applyAnalystState({ ...fresh(), assessment: 'context_only', match_state: 'context_only' }, { review_status: review, promotion_outcome: 'already_existing', evidence: {} });
    assert.equal(c.review_status, review);
    assert.equal(c.assessment, 'context_only', `${review}: extraction reading kept, not forced back to suspicious`);
  }
  // P1 hotfix: a Create-IOC outcome is review history, not publisher membership.
  // An approved created identity the current extraction reads as context stays
  // context (the refresh guard protects the loss); the decision is kept.
  const demoted = applyAnalystState({ ...fresh(), assessment: 'context_only', match_state: 'context_only', role: 'reference' }, { review_status: 'approved', promotion_outcome: 'created', evidence: {} });
  assert.equal(demoted.assessment, 'context_only');
  assert.equal(demoted.match_state, 'context_only');
  assert.equal(demoted.role, 'reference');
  assert.equal(demoted.review_status, 'approved');
  assert.equal(demoted.matched_ioc_id, 3445485, 'the global IOC link is not touched');
});

/** A publisher IOC-pack pointer selective discovery records as a `discovered` row. */
function withIocPackLink(db) {
  const doc = db.report.canonical_document;
  db.report.canonical_document = {
    ...doc,
    blocks: [...doc.blocks, { id: 'b-pack', type: 'paragraph', section: 'Indicators', text: 'Full IOC list: https://github.com/vendor/ioc/tree/main/pack and https://www.github.com/vendor' }]
  };
}

// Selective discovery (PR #25) may INSERT a `discovered` row for a publisher
// IOC pack; nothing else: an existing source row is never rewritten (insert-
// only, ON CONFLICT DO NOTHING), and no job ever attaches / inspects /
// extracts / updates / deletes a source (manualOnly.test.js).
const sourceWrites = (db) => db.sql.filter((q) => /threat_report_ioc_sources/.test(q) && !/^\s*SELECT/i.test(q));
const assertDiscoveryInsertOnly = (db, label) => {
  for (const q of sourceWrites(db)) {
    assert.match(q, /INSERT INTO threat_report_ioc_sources/, `${label}: only discovery inserts`);
    assert.match(q, /ON CONFLICT \(report_id, canonical_url\) DO NOTHING/, `${label}: an existing source row is never rewritten`);
  }
  assert.equal(db.sql.some((q) => /(UPDATE|DELETE FROM)\s+threat_report_ioc_sources/i.test(q)), false, `${label}: no source update / delete`);
};

test('IOC Sources: retry, re-run AI and refresh only insert discovered rows — never update, inspect, attach or extract', async (t) => {
  for (const jobType of ['retry', 'rerun_ai']) {
    const { db, pool } = await seedAnalyzedReport({ previousContract: 'tl-candidates-v13' });
    withIocPackLink(db);
    db.jobs[0].job_type = jobType;
    const { result } = await runAiJob(pool, jobType);
    assert.equal(result.ok, true, `${jobType}: ${JSON.stringify(result)}`);
    assertDiscoveryInsertOnly(db, jobType);
  }
  const { deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport();
  withIocPackLink(db);
  assert.equal((await refresh(pool, deps)).ok, true);
  assertDiscoveryInsertOnly(db, 'refresh');
});

test('refresh re-applies publisher-entity grounding: the publisher promoted to a campaign is unlinked, others kept, no AI', async (t) => {
  const { calls, deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport();
  // SOURCE is research.example: its publisher identity is "research".
  db.report.summary = "The report details SyntheticLoader, associated with the 'Research' campaign. It beacons over HTTPS.";
  db.entities.push({ report_id: 77, entity_id: 9004, entity_type: 'campaign', name: 'Research', confidence: null });
  db.entities.push({ report_id: 77, entity_id: 9005, entity_type: 'campaign', name: 'Operation Lantern', confidence: null });
  db.relationships.push({ id: 3003, report_id: 77, subject_kind: 'entity', subject_entity_id: 9001, relationship_type: 'attributed_to', object_kind: 'entity', object_entity_id: 9004 });
  const candidatesBefore = clone(db.candidates.map((c) => [c.id, c.review_status, c.assessment, c.role, c.match_state, c.matched_ioc_id]));
  const result = await refresh(pool, deps);
  assert.equal(result.ok, true);
  assert.equal(calls.analyze, 0);
  assert.equal(db.report.summary, 'The report details SyntheticLoader. It beacons over HTTPS.');
  assert.deepEqual(db.entities.map((e) => e.entity_id), [9001, 9002, 9005], 'only the publisher-named campaign link is removed');
  assert.deepEqual(db.relationships.map((r) => r.id), [3001], 'only the relationship that used it is removed');
  assert.deepEqual(clone(db.candidates.map((c) => [c.id, c.review_status, c.assessment, c.role, c.match_state, c.matched_ioc_id])), candidatesBefore);
  const grounding = db.report.analysis_progress.last_refresh.publisher_entity_grounding;
  assert.equal(grounding.entity_links_removed, 1);
  assert.equal(grounding.relationships_removed, 1);
  assert.equal(grounding.summary_changed, true);
  assert.deepEqual(grounding.entities_removed.map((e) => e.name), ['Research']);
  assert.equal(db.sql.some((q) => /DELETE FROM threat_entities/i.test(q)), false, 'the shared entity row is never deleted');

  // Idempotent: a second refresh changes nothing further.
  const again = await refresh(pool, deps);
  assert.equal(again.ok, true);
  assert.equal(db.report.analysis_progress.last_refresh.publisher_entity_grounding.entity_links_removed, 0);
  assert.equal(db.report.summary, 'The report details SyntheticLoader. It beacons over HTTPS.');
});

// --- Membership guard (tl-refresh-guard-v1) at the worker boundary ---------

const candidateWrites = (db) =>
  db.calls.filter(({ sql }) => /^\s*(INSERT INTO|UPDATE|DELETE FROM) threat_report_candidates/i.test(sql)).map(({ sql }) => sql.trim().slice(0, 60));

async function seedWithApprovedStaleIndicator(status = 'review_required') {
  const seeded = await seedAnalyzedReport({
    status,
    previousContract: 'tl-candidates-v13',
    mutate: (cands) => [...cands, {
      ...cands.find((c) => c.normalized_value === 'relay-voxmail.com'),
      candidate_type: 'domain', normalized_value: 'cs.append', original_value: 'cs.append', matched_ioc_id: null, portable_id: null
    }]
  });
  seeded.db.candidates.find((c) => c.normalized_value === 'cs.append').review_status = 'approved';
  return seeded;
}

test('guard: a material Indicator loss is blocked by default — nothing is written, the report keeps its status', async (t) => {
  const { calls, deps } = noAiSpies(t);
  const { db, pool } = await seedWithApprovedStaleIndicator();
  const before = clone(db.candidates);
  const result = await refresh(pool, deps);
  assert.equal(result.ok, false);
  assert.equal(result.code, 'refresh_membership_loss_blocked');
  assert.equal(calls.analyze, 0);
  assert.deepEqual(candidateWrites(db), [], 'no candidate INSERT / UPDATE / DELETE');
  assert.equal(db.calls.some(({ sql }) => /SET\s+published_at/.test(sql)), false, 'no publication-date write');
  assert.deepEqual(db.candidates, before, 'stored review set (incl. the approved row) unchanged');
  assert.equal(db.report.analysis_status, 'review_required');
  const last = db.report.analysis_progress.last_refresh;
  assert.equal(last.blocked, true);
  assert.equal(last.error_code, 'refresh_membership_loss_blocked');
  assert.deepEqual(
    last.membership_guard.reasons.filter((r) => r.material).map((r) => r.code).sort(),
    ['publisher_assertion_lost', 'reviewed_candidate_deleted', 'reviewed_indicator_removed']
  );
  assert.deepEqual(last.membership_diff.removed_indicators.map((x) => [x.identity, x.reason_code, x.reviewed]), [
    ['domain:cs.append', 'identity_left_document', true]
  ]);
  assert.equal(db.jobs[0].status, 'failed');
  assert.equal(db.jobs[0].stage, 'membership_guard');
  assert.equal(db.jobs[0].progress.failure_code, 'refresh_membership_loss_blocked');
  assert.match(db.jobs[0].error_message, /Refresh blocked/);
  assert.equal(result.summary.membership_guard.decision, 'block');
});

test('guard: a blocked refresh of a finalized report leaves it finalized', async (t) => {
  const { deps } = noAiSpies(t);
  const { db, pool } = await seedWithApprovedStaleIndicator('ready');
  const result = await refresh(pool, deps, { analysis_status: 'ready' });
  assert.equal(result.ok, false);
  assert.equal(db.report.analysis_status, 'ready');
  assert.equal(db.report.import_status, 'ready');
  assert.deepEqual(candidateWrites(db), []);
});

test('guard: explicit acceptance applies the refresh and records the decision for audit', async (t) => {
  const { deps } = noAiSpies(t);
  const { db, pool } = await seedWithApprovedStaleIndicator();
  const accept = await acceptPreview(db, pool);
  const result = await refresh(pool, deps, undefined, accept);
  assert.equal(result.ok, true);
  assert.equal(db.candidates.some((c) => c.normalized_value === 'cs.append'), false);
  const g = db.report.analysis_progress.last_refresh.membership_guard;
  assert.equal(g.decision, 'apply_accepted');
  assert.equal(g.accepted_reason, ACCEPT_CHANGES.reason);
  assert.equal(g.accepted_by, ACCEPT_CHANGES.requested_by);
  assert.equal(g.accepted_preview_fingerprint, accept.preview_fingerprint);
  assert.equal(db.jobs[0].progress.dispatch.membershipPolicy.mode, 'accept', 'policy survives a re-queue');
  const { buildAnalysisAuditEvent } = await import('./audit.js');
  const event = buildAnalysisAuditEvent({ report: db.report, job: { public_id: 'j', job_type: 'refresh_extraction' }, ok: true, summary: result.summary });
  assert.equal(event.metadata.membership_guard.decision, 'apply_accepted');
  assert.equal(event.metadata.membership_guard.accepted_reason, ACCEPT_CHANGES.reason);
});

test('guard: non-material changes (a new Indicator) apply without acceptance and the diff is recorded', async (t) => {
  const { deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport({ html: { withSecondNetworkIoc: false } });
  db.report.canonical_document = buildDocument({ withSecondNetworkIoc: true });
  db.report.canonical_document.meta = { ...db.report.canonical_document.meta };
  const result = await refresh(pool, deps);
  assert.equal(result.ok, true);
  assert.equal(result.summary.membership_guard.decision, 'apply');
  const diff = db.report.analysis_progress.last_refresh.membership_diff;
  assert.ok(diff.added_indicators.includes('domain:inbox-notice-hub.net'), JSON.stringify(diff.added_indicators));
  assert.equal(diff.counts.removed_indicators, 0);
});

test('guard preview: read-only verdict on the same diff the worker would apply', async (t) => {
  noAiSpies(t);
  const { db, pool } = await seedWithApprovedStaleIndicator();
  const { previewExtractionRefresh } = await import('./extractionRefresh.js');
  const preview = await previewExtractionRefresh(pool, clone(db.report));
  assert.equal(preview.preview, true);
  assert.equal(preview.ai_invoked, false);
  assert.equal(preview.guard.decision, 'block');
  assert.ok(preview.membership_diff.removed_indicators.some((x) => x.identity === 'domain:cs.append'));
  assert.match(String(preview.quality?.version), /^tl-quality-v\d+$/);
  const writes = db.calls.filter(({ sql }) => !/^\s*(SELECT|BEGIN|COMMIT|ROLLBACK)/i.test(sql));
  assert.deepEqual(writes.map((w) => w.sql.trim().slice(0, 60)), [], 'preview never writes');
});

test('guard policy rides the dispatch: job progress → BullMQ payload → worker ctx', async () => {
  const { dispatchExtraFromJob, enqueueClaimedThreatLibraryJob } = await import('./analysisConcurrency.js');
  const policy = { mode: 'accept', reason: 'Reviewed preview, intended', requested_by: 'u' };
  const job = { id: 5, report_id: 77, job_type: 'refresh_extraction', progress: { dispatch: { jobType: 'refresh_extraction', restoreStatus: { analysis_status: 'ready' }, membershipPolicy: policy } } };
  assert.deepEqual(dispatchExtraFromJob(job).membershipPolicy, policy);
  const added = [];
  await enqueueClaimedThreatLibraryJob({ add: async (name, data) => { added.push({ name, data }); return { id: 1 }; } }, job);
  assert.deepEqual(added[0].data.membershipPolicy, policy);
  const plain = { ...job, progress: { dispatch: { jobType: 'refresh_extraction' } } };
  assert.equal('membershipPolicy' in dispatchExtraFromJob(plain), false);
});

test('guard at execution time: a preview accepted before the report changed cannot authorize the new losses', async (t) => {
  const { deps } = noAiSpies(t);
  const { db, pool } = await seedWithApprovedStaleIndicator();
  const accepted = await acceptPreview(db, pool);
  // After the preview, an analyst approves another row that the refresh will also drop.
  const extra = clone(db.candidates.find((c) => c.normalized_value === 'cs.append'));
  db.candidates.push({ ...extra, id: 9999, public_id: crypto.randomUUID(), normalized_value: 'cs.prepend', original_value: 'cs.prepend', review_status: 'approved' });
  const before = clone(db.candidates);
  const result = await refresh(pool, deps, undefined, accepted);
  assert.equal(result.ok, false);
  assert.equal(result.code, 'refresh_membership_loss_blocked');
  assert.ok(result.summary.membership_guard.reasons.some((r) => r.code === 'preview_stale'));
  assert.deepEqual(candidateWrites(db), [], 'nothing applied');
  assert.deepEqual(db.candidates, before);
});

function seedWithReviewedNarrativeRow() {
  return seedAnalyzedReport({
    mutate: (cands) => [...cands, {
      ...cands.find((c) => c.normalized_value === AI_DOMAIN),
      normalized_value: 'linked-only-now.example', original_value: 'linked-only-now.example', matched_ioc_id: null, portable_id: null
    }]
  });
}

test('linked-source preservation end-to-end: a reviewed row that leaves the document but has IOC Source provenance is kept, not deleted', async (t) => {
  const { deps } = noAiSpies(t);
  const { db, pool } = await seedWithReviewedNarrativeRow();
  const row = db.candidates.find((c) => c.normalized_value === 'linked-only-now.example');
  row.review_status = 'approved';
  db.sourceLinks.push(row.id);
  const result = await refresh(pool, deps);
  assert.equal(result.ok, true, JSON.stringify(result.summary?.membership_guard));
  const kept = db.candidates.find((c) => c.id === row.id);
  assert.ok(kept, 'row kept (original-document flag cleared, not deleted)');
  assert.equal(kept.has_original_document_occurrence, false);
  assert.equal(kept.review_status, 'approved', 'analyst decision kept');
  assert.equal(db.report.analysis_progress.last_refresh.membership_diff.counts.reviewed_candidates_deleted, 0);
});

/** An approved row only the extracted IOC pack provides: never in the document, linked to the source. */
async function seedWithLinkedPackRow() {
  const seeded = await seedWithReviewedNarrativeRow();
  const row = seeded.db.candidates.find((c) => c.normalized_value === 'linked-only-now.example');
  Object.assign(row, { review_status: 'approved', promotion_outcome: 'created', has_original_document_occurrence: false });
  seeded.db.sourceLinks.push(row.id);
  return { ...seeded, row: clone(row) };
}

test('linked-pack rows: the refresh leaves them untouched and preview / CLI dry-run report them kept, not removed', async (t) => {
  const { deps } = noAiSpies(t);
  const { db, pool, row } = await seedWithLinkedPackRow();
  const { previewExtractionRefresh } = await import('./extractionRefresh.js');
  const { planRefresh } = await import('../../scripts/threat-library-report-maintenance.js');
  const identity = `${row.candidate_type}:${row.normalized_value}`;

  const preview = await previewExtractionRefresh(pool, clone(db.report));
  const plan = await planRefresh(pool, clone(db.report));
  assert.equal(preview.guard.decision, 'apply');
  assert.equal(preview.candidates.kept_by_linked_source, 1);
  assert.equal(plan.candidates.kept_by_linked_source.length, 1);
  assert.ok(!JSON.stringify(plan.candidates.removed).includes(row.normalized_value), identity);
  const reviewed = plan.analyst_reviewed_rows.filter((r) => JSON.stringify(r.identity).includes(row.normalized_value));
  assert.deepEqual(reviewed.map((r) => r.kept), [true]);

  const result = await refresh(pool, deps);
  assert.equal(result.ok, true, JSON.stringify(result.summary?.membership_guard));
  assert.deepEqual(db.candidates.find((c) => c.id === row.id), row, 'row, analyst decision and promotion unchanged');
  // Both dry-run reports describe the inventory the refresh really left.
  assert.equal(preview.candidates.after, db.candidates.length);
  assert.equal(plan.candidates.after, db.candidates.length);
  assert.equal(preview.candidates.removed, result.summary.removed);
  assert.equal(plan.candidates.removed.length, result.summary.removed);
});

test('a reviewed document row that loses its only provenance is listed as removed and blocked, even next to a kept pack row', async (t) => {
  const { deps } = noAiSpies(t);
  const { db, pool, row } = await seedWithLinkedPackRow();
  const { planRefresh } = await import('../../scripts/threat-library-report-maintenance.js');
  db.candidates.push({
    ...clone(row), id: 9998, public_id: crypto.randomUUID(), normalized_value: 'unlinked-gone.example',
    original_value: 'unlinked-gone.example', has_original_document_occurrence: true
  });
  const before = clone(db.candidates);
  const plan = await planRefresh(pool, clone(db.report));
  assert.equal(plan.candidates.removed.length, 1);
  assert.ok(JSON.stringify(plan.candidates.removed).includes('unlinked-gone.example'));
  assert.equal(plan.membership_guard.decision, 'block');
  assert.ok(plan.membership_guard.reasons.some((r) => r.code === 'reviewed_candidate_deleted' && r.material));
  const result = await refresh(pool, deps);
  assert.equal(result.ok, false);
  assert.deepEqual(db.candidates, before, 'nothing written');
});

test('the same reviewed row without IOC Source provenance is a real deletion and is blocked', async (t) => {
  const { deps } = noAiSpies(t);
  const { db, pool } = await seedWithReviewedNarrativeRow();
  db.candidates.find((c) => c.normalized_value === 'linked-only-now.example').review_status = 'approved';
  const result = await refresh(pool, deps);
  assert.equal(result.ok, false);
  assert.ok(result.summary.membership_guard.reasons.some((r) => r.code === 'reviewed_candidate_deleted'));
  assert.ok(db.candidates.some((c) => c.normalized_value === 'linked-only-now.example'), 'not deleted');
});

test('candidateSnapshotDrift: any added, removed or changed protected row state is drift; identical snapshots are not', async () => {
  const { candidateSnapshotDrift } = await import('./extractionRefresh.js');
  const t = new Date('2026-10-15T10:00:00.000Z');
  const row = (id, patch = {}) => ({
    id, candidate_type: 'domain', normalized_value: `v${id}.example`, review_status: 'pending', assessment: 'malicious',
    role: 'c2', is_ioc: true, source_assertion: 'explicit_ioc', match_state: 'new', matched_ioc_id: null,
    promotion_outcome: null, has_original_document_occurrence: true, updated_at: t, evidence: { x: 1 }, ...patch
  });
  const snap = [row(1), row(2)];
  assert.deepEqual(candidateSnapshotDrift(snap, [row(1), row(2, { evidence: { y: 2 } })]), [], 'non-protected columns are not drift');
  assert.deepEqual(candidateSnapshotDrift(snap, [row(1), row(2, { review_status: 'approved' })]), ['2']);
  assert.deepEqual(candidateSnapshotDrift(snap, [row(1), row(2, { updated_at: new Date(t.getTime() + 1) })]), ['2']);
  assert.deepEqual(candidateSnapshotDrift(snap, [row(1)]), ['2'], 'deleted row');
  assert.deepEqual(candidateSnapshotDrift(snap, [row(1), row(2), row(3)]), ['3'], 'added row');
  assert.deepEqual(candidateSnapshotDrift(snap, [row(1), row(2, { matched_ioc_id: '42', promotion_outcome: 'created' })]), ['2'], 'Create IOCs');
});

// ---------------------------------------------------------------- RBAC (worker)

test('RBAC (worker): an admin-only acceptance from a non-admin principal is refused at execution; nothing is written', async (t) => {
  const cases = [
    ['analyst', '22222222-2222-4333-8444-555555555555', {}, 'acceptance_requires_admin'],
    ['disabled admin', '33333333-2222-4333-8444-555555555555', {}, 'acceptance_not_authorized'],
    ['readonly', '44444444-2222-4333-8444-555555555555', {}, 'acceptance_not_authorized'],
    ['unknown user', '99999999-2222-4333-8444-555555555555', {}, 'acceptance_not_authorized'],
    ['non-uuid requester', 'admin', {}, 'acceptance_not_authorized'],
    // Privilege escalation: role claims riding the dispatch payload are ignored.
    ['forged role fields', '22222222-2222-4333-8444-555555555555', { requested_by_role: 'admin', acceptor_role: 'admin', role: 'admin' }, 'acceptance_requires_admin']
  ];
  for (const [label, requestedBy, forged, code] of cases) {
    const { deps } = noAiSpies(t);
    const { db, pool } = await seedWithApprovedStaleIndicator();
    const accept = await acceptPreview(db, pool);
    const before = JSON.stringify(db.candidates);
    const result = await refresh(pool, deps, undefined, { ...accept, ...forged, requested_by: requestedBy });
    assert.equal(result.ok, false, label);
    assert.equal(result.code, 'refresh_membership_loss_blocked', label);
    const g = result.summary.membership_guard;
    assert.ok(g.reasons.some((r) => r.code === code), `${label}: ${JSON.stringify(g.reasons)}`);
    assert.equal(g.authorization.required_role, 'admin', label);
    assert.equal(JSON.stringify(db.candidates), before, `${label}: no candidate written`);
    assert.equal(db.candidates.some((c) => c.normalized_value === 'cs.append'), true, `${label}: reviewed row kept`);
  }
});

test('RBAC (worker): the same acceptance from an active admin or the maintenance CLI applies and records the role', async (t) => {
  const { MAINTENANCE_CLI_ACTOR } = await import('./extractionRefresh.js');
  for (const [requestedBy, role] of [['11111111-2222-4333-8444-555555555555', 'admin'], [MAINTENANCE_CLI_ACTOR, 'system']]) {
    const { deps } = noAiSpies(t);
    const { db, pool } = await seedWithApprovedStaleIndicator();
    const accept = await acceptPreview(db, pool);
    const result = await refresh(pool, deps, undefined, { ...accept, requested_by: requestedBy });
    assert.equal(result.ok, true, role);
    const g = db.report.analysis_progress.last_refresh.membership_guard;
    assert.equal(g.decision, 'apply_accepted');
    assert.equal(g.accepted_by_role, role);
    assert.equal(g.authorization.required_role, 'admin');
  }
});

test('RBAC (worker): the role is read when the job runs — an admin demoted after queueing no longer authorizes', async (t) => {
  const { deps } = noAiSpies(t);
  const { db, pool } = await seedWithApprovedStaleIndicator();
  const accept = await acceptPreview(db, pool);
  db.users.set(accept.requested_by, { role: 'analyst', status: 'active' });
  const result = await refresh(pool, deps, undefined, accept);
  assert.equal(result.ok, false);
  assert.ok(result.summary.membership_guard.reasons.some((r) => r.code === 'acceptance_requires_admin'));
});

test('RBAC (worker): a protected refresh (no acceptance) is unchanged for every role — no role lookup', async (t) => {
  const { deps } = noAiSpies(t);
  const { db, pool } = await seedAnalyzedReport({ html: { withSecondNetworkIoc: false } });
  db.report.canonical_document = buildDocument({ withSecondNetworkIoc: true });
  db.report.canonical_document.meta = { ...db.report.canonical_document.meta };
  const result = await refresh(pool, deps);
  assert.equal(result.ok, true);
  assert.equal(result.summary.membership_guard.decision, 'apply');
  assert.equal(db.sql.some((q) => /FROM users/.test(q)), false);
});

test('the CLI actor constant matches the maintenance script operator', async () => {
  const { MAINTENANCE_CLI_ACTOR } = await import('./extractionRefresh.js');
  const fs = await import('node:fs');
  const src = fs.readFileSync(new URL('../../scripts/threat-library-report-maintenance.js', import.meta.url), 'utf8');
  assert.ok(src.includes(`actorUsername: '${MAINTENANCE_CLI_ACTOR}'`));
});

for (const code of ['worker_shutdown', 'job_ownership_lost']) {
  test(`${code} during the AI stage: the run stops without writing report or job failure state`, async () => {
    const { db, pool } = await seedAnalyzedReport({ status: 'failed' });
    db.jobs[0].job_type = 'retry';
    const before = { status: db.report.analysis_status, failure_code: db.report.failure_code };
    const candidatesBefore = JSON.stringify(db.candidates);
    const analyzeThreatDocument = async () => {
      throw Object.assign(new Error(code), { code });
    };
    const result = await runThreatLibraryJob(pool, { reportId: 77, jobId: 41, jobType: 'retry', resumeAnalysis: true }, { analyzeThreatDocument });
    assert.equal(result.ok, false);
    assert.equal(result.interrupted, true);
    assert.equal(result.code, code);
    assert.notEqual(db.report.analysis_status, 'failed', 'no terminal failure written (the worker requeues / the new owner reports)');
    assert.equal(db.report.failure_code, before.failure_code);
    assert.notEqual(db.jobs[0].status, 'failed');
    assert.equal(JSON.stringify(db.candidates), candidatesBefore, 'candidate rows untouched');
    assert.equal(db.sql.some((q) => /INSERT INTO ioc_items/i.test(q)), false);
  });
}
