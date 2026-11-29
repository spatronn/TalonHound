/**
 * Threat Library route permission / response contract smoke tests (no live DB).
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { maskAiSettingsForClient } from '../lib/threatLibrary/ai/providers.js';

const routeSrc = readFileSync(
  path.join(path.dirname(fileURLToPath(import.meta.url)), 'threatLibrary.js'),
  'utf8'
);
// URL import operation shared by the route and the MCP tool threat_library_import_url.
const urlImportSrc = readFileSync(
  path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'lib', 'threatLibrary', 'urlImportService.js'),
  'utf8'
);

test('AI settings routes are admin-gated', () => {
  assert.match(routeSrc, /\/api\/threat-library\/ai-settings[\s\S]*?requireRole\(ROLES\.ADMIN\)/);
  assert.match(routeSrc, /\/api\/threat-library\/ai-settings\/api-key[\s\S]*?requireRole\(ROLES\.ADMIN\)/);
});

test('import routes require analyst or admin', () => {
  assert.match(routeSrc, /import\/url[\s\S]*?requireRole\(ROLES\.ADMIN, ROLES\.ANALYST\)/);
  assert.match(routeSrc, /import\/pdf[\s\S]*?requireRole\(ROLES\.ADMIN, ROLES\.ANALYST\)/);
  assert.match(routeSrc, /import\/thib[\s\S]*?requireRole\(ROLES\.ADMIN, ROLES\.ANALYST\)/);
});

test('delete is admin-only', () => {
  assert.match(routeSrc, /reports\/:publicId'[\s\S]*?requireRole\(ROLES\.ADMIN\)/);
});

test('THIB import path does not call AI analyze', () => {
  assert.equal(routeSrc.includes('analyzeThreatDocument'), false);
  assert.equal(routeSrc.includes('runAnalysisPipeline'), false);
  assert.match(routeSrc, /importThibBundle/);
  assert.match(routeSrc, /previewThibImport/);
});

test('masked settings never include api_key field', () => {
  const m = maskAiSettingsForClient({ api_key: 'super-secret-key-value', provider: 'openai', enabled: true });
  assert.equal('api_key' in m, false);
  assert.ok(!JSON.stringify(m).includes('super-secret-key-value'));
});

test('retry resumes analysis without resetting checkpoints by default', () => {
  assert.match(routeSrc, /resumeAnalysis:\s*true/);
  assert.match(routeSrc, /newAnalysisRun:\s*req\.body\?\.reset_checkpoints\s*===\s*true/);
});

test('retry commits active analysis_status and clears failure before 202', () => {
  assert.match(routeSrc, /updateReportStatus/);
  assert.match(routeSrc, /clear_failure:\s*true/);
  assert.match(routeSrc, /resolveRetryStartStatus/);
  assert.match(routeSrc, /analysis_already_running/);
  assert.match(routeSrc, /already_running:\s*true/);
  assert.match(routeSrc, /resumed:\s*true/);
});

test('retry recovers an orphaned active status instead of answering already_running', () => {
  assert.match(routeSrc, /isOrphanedActiveAnalysis/);
  assert.match(routeSrc, /recovered_orphaned_status:\s*recoveredOrphanedStatus/);
});

test('report detail loads tags only; MITRE is neither read, exposed nor editable', () => {
  assert.match(routeSrc, /return \{ \.\.\.counted, tags: await loadReportTags\(pool, row\.id\), ioc_source_summary, identity_summary \};/);
  assert.doesNotMatch(routeSrc, /mitre|technique/i);
  assert.match(routeSrc, /'\/api\/threat-library\/reports\/:publicId\/tags'/);
});

test('cancel analysis endpoint exists and is analyst-gated', () => {
  assert.match(routeSrc, /\/api\/threat-library\/reports\/:publicId\/cancel[\s\S]*?requireRole\(ROLES\.ADMIN, ROLES\.ANALYST\)/);
  assert.match(routeSrc, /requestAnalysisCancel/);
});

test('AI settings accept multi-timeout fields and concurrency limit', () => {
  assert.match(routeSrc, /first_token_timeout_ms/);
  assert.match(routeSrc, /inactivity_timeout_ms/);
  assert.match(routeSrc, /total_analysis_timeout_ms/);
  assert.match(routeSrc, /defaultTimeoutsForProvider/);
  assert.match(routeSrc, /max_concurrent_report_analyses/);
  assert.match(routeSrc, /AnalysisConcurrencySettingError/);
  assert.match(routeSrc, /dispatchQueuedAnalyses\(\)/);
});

test('PDF import returns structured failure codes and multer size mapping', () => {
  assert.match(routeSrc, /pdf_too_large/);
  assert.match(routeSrc, /pdf_upload_failed/);
  assert.match(routeSrc, /isAcceptablePdfUploadMeta/);
  assert.match(routeSrc, /LIMIT_FILE_SIZE/);
});

test('source URL patch is analyst-gated, validates http(s), and does not reanalyze', () => {
  assert.match(routeSrc, /app\.patch\(\s*'\/api\/threat-library\/reports\/:publicId',\s*requireRole\(ROLES\.ADMIN, ROLES\.ANALYST\)/);
  assert.match(routeSrc, /validateReportSourceUrl/);
  assert.match(routeSrc, /updateReportSourceUrl/);
  assert.match(routeSrc, /buildSourceUrlAuditEvent/);
  const patchBlock = routeSrc.slice(routeSrc.indexOf("app.patch("), routeSrc.indexOf("app.delete("));
  assert.doesNotMatch(patchBlock, /enqueueAnalyze|runAnalysisPipeline|analyzeThreatDocument/);
});

test('create IOCs passes confirm and returns structured promotion results', () => {
  assert.match(routeSrc, /confirm: req\.body\?\.confirm === true/);
  assert.match(routeSrc, /summary: result\.summary \|\| undefined/);
  assert.match(routeSrc, /pending_count: result\.pending_count/);
});

// --- Audit trail contract -------------------------------------------------

test('every Threat Library audit call carries the request (actor, IP, request id, source)', () => {
  // `actor: req.user` was silently ignored by auditLogService and produced Actor = "—".
  assert.equal(routeSrc.includes('actor: req.user'), false);
  const auditCalls = routeSrc.match(/audit\.auditSuccess\(\{[\s\S]*?\}\);/g) || [];
  for (const call of auditCalls) {
    assert.match(call, /\{\s*req,/, `audit call must pass req: ${call}`);
  }
  assert.match(routeSrc, /async function writeAudit\(req, event\)[\s\S]*?audit\.auditLog\(\{ req, \.\.\.event \}\)/);
});

test('import, delete, source URL, THIB export and finalize use the audit builders', () => {
  assert.match(routeSrc, /importThreatLibraryUrl\(\s*\{ pool, queue, writeAudit: \(event\) => writeAudit\(req, event\), resolveActor: \(\) => actorOf\(req\) \}/);
  assert.match(urlImportSrc, /buildImportAuditEvent\(\{\s*sourceType: 'url'/);
  assert.match(urlImportSrc, /buildImportFailedAuditEvent\(\{\s*sourceType: 'url'/);
  assert.match(routeSrc, /buildImportAuditEvent\(\{\s*sourceType: 'pdf'/);
  assert.match(routeSrc, /buildImportAuditEvent\(\{\s*sourceType: 'thib'/);
  assert.match(routeSrc, /buildImportFailedAuditEvent/);
  assert.match(routeSrc, /buildDeleteAuditEvent\(\{ report, user: req\.user \}\)/);
  assert.match(routeSrc, /buildThibExportAuditEvent/);
  assert.match(routeSrc, /finalizeReport\(pool, report\.id, \{ user: await actorOf\(req\), audit, req, sourceOverride, obligationException \}\)/);
});

test('review actions receive the resolved actor, audit service and request', () => {
  const block = routeSrc.slice(routeSrc.indexOf('applyCandidateReviewActions(pool, report.id, {'));
  assert.match(block.slice(0, 400), /user: await actorOf\(req\)/);
  assert.match(block.slice(0, 400), /audit,\s*req\s*\}/);
});

test('a thrown Create IOCs error is audited as failed with a safe error category', () => {
  const block = routeSrc.slice(routeSrc.indexOf("'Review action failed'") - 1500, routeSrc.indexOf("'Review action failed'"));
  assert.match(block, /AUDIT_ACTION\.THREAT_LIBRARY_IOCS_CREATED/);
  assert.match(block, /status: AUDIT_STATUS\.FAILED/);
  assert.match(block, /error_code: safeErrorCategory\(err\)/);
  assert.doesNotMatch(block, /err\.message|err\.stack/);
});

test('created_by / requested_by are stamped from the resolved actor public id, not req.user.publicId', () => {
  assert.equal(routeSrc.includes('req.user?.publicId'), false);
  assert.match(routeSrc, /created_by: actor\?\.publicId/);
  assert.match(routeSrc, /requestedBy: actor\?\.publicId/);
});

test('report PATCH accepts tlp for analyst/admin only and validates against the canonical set', () => {
  assert.match(routeSrc, /app\.patch\(\s*'\/api\/threat-library\/reports\/:publicId',\s*requireRole\(ROLES\.ADMIN, ROLES\.ANALYST\)/);
  assert.match(routeSrc, /const hasTlp = Object\.prototype\.hasOwnProperty\.call\(body, 'tlp'\)/);
  assert.match(routeSrc, /if \(!isValidTlp\(candidate\)\)[\s\S]*?code: 'invalid_tlp'/);
  assert.match(routeSrc, /updated = await updateReportTlp\(pool, report\.id, nextTlp\)/);
  assert.match(routeSrc, /buildTlpAuditEvent\(\{\s*report,\s*oldTlp: previousTlp,\s*oldSource: previousSource,\s*newTlp: nextTlp,\s*user: req\.user/);
  assert.match(routeSrc, /message: 'source_url or tlp is required'/);
});

test('THIB export uses the effective TLP and carries its provenance', () => {
  const codecSrc = readFileSync(
    path.join(path.dirname(fileURLToPath(import.meta.url)), '../lib/threatLibrary/thib/codec.js'),
    'utf8'
  );
  assert.match(codecSrc, /tlp: normalizeTlp\(report\.tlp\),\s*tlp_source: \['explicit', 'default', 'manual'\]\.includes\(report\.tlp_source\)/);
  const importSrc = readFileSync(
    path.join(path.dirname(fileURLToPath(import.meta.url)), '../lib/threatLibrary/thibImport.js'),
    'utf8'
  );
  assert.match(importSrc, /tlp_source: \['explicit', 'manual'\]\.includes\(b\.report\.tlp_source\) \? b\.report\.tlp_source : 'explicit'/);
});

// --- Report-list search contract -----------------------------------------

test('report list passes ?search= and the list filters to the store and keeps the { items, total } response shape', () => {
  const block = routeSrc.slice(routeSrc.indexOf("app.get('/api/threat-library/reports',"), routeSrc.indexOf("app.get('/api/threat-library/reports/:publicId'"));
  // limit is restricted to the UI page sizes (25 / 50) before it reaches the store.
  assert.match(block, /listThreatReports\(pool, \{[\s\S]*?limit: parseReportListPageSize\(req\.query\.limit\),\s*offset: req\.query\.offset,[\s\S]*?search: req\.query\.search,\s*sort: req\.query\.sort,\s*order: req\.query\.order,[\s\S]*?status: req\.query\.status,\s*tlp: req\.query\.tlp,\s*source: req\.query\.source,\s*imported: req\.query\.imported,[\s\S]*?tag: req\.query\.tag,[\s\S]*?finalized_to: req\.query\.finalized_to\s*\}\)/);
  // Report tags are batch-loaded once per page (no per-report query).
  assert.match(block, /const tagsByReport = await loadReportTagsByReportIds\(pool, result\.items\.map\(\(r\) => r\.id\)\);/);
  assert.match(block, /items: result\.items\.map\(\(r\) => publicReport\(\{ \.\.\.r, tags: tagsByReport\.get\(Number\(r\.id\)\) \|\| \[\] \}\)\),\s*total: result\.total/);
  // Additive: status-tab counts + the filters the server actually applied.
  assert.match(block, /phase_counts: result\.phase_counts,\s*filters: result\.filters,\s*limit: result\.limit,\s*offset: result\.offset/);
  // No string-built SQL and no provider / AI involvement on the list path.
  assert.doesNotMatch(block, /pool\.query|ILIKE|LIKE/);
  assert.doesNotMatch(block, /analyzeThreatDocument|runAnalysisPipeline|fetch\(/);
});

test('public candidate evidence carries publisher IOC scope for Indicators membership', async () => {
  assert.match(routeSrc, /document_has_authoritative_scope: evidence\.document_has_authoritative_scope === true/);
  assert.match(routeSrc, /document_has_authoritative_scope: c\.document_has_authoritative_scope === true/);
  assert.match(routeSrc, /promote_eligibility: publicPromoteEligibility\(c\)/);
  const { publicCandidateEvidence } = await import('./threatLibrary.js');
  const ev = publicCandidateEvidence({
    source_assertion: 'body_mention',
    document_has_authoritative_scope: true,
    policy_decision: 'ai_needed_prose_sample_hash',
    occurrences: []
  });
  assert.equal(ev.document_has_authoritative_scope, true);
  assert.equal(ev.source_assertion, 'body_mention');
  assert.equal(publicCandidateEvidence({ source_assertion: 'explicit_ioc' }).document_has_authoritative_scope, false);
});

test('publicReport keeps published_at and report_type in the API contract (list Published reuses this serializer)', () => {
  const block = routeSrc.slice(routeSrc.indexOf('function publicReport(row)'), routeSrc.indexOf('\n}\n', routeSrc.indexOf('function publicReport(row)')));
  // published_at / published_date / precision / source come from the shared serializer.
  assert.match(block, /\.\.\.serializePublicationDate\(row\),/);
  assert.match(block, /report_type: row\.report_type,/);
  assert.match(block, /created_at: row\.created_at/);
  assert.match(block, /finalized_at: row\.finalized_at/, 'finalized_at stays in the API even though the Overview no longer shows it');
  assert.match(block, /confidence: row\.confidence,/, 'report-level confidence stays in the API even though the Overview no longer shows it');
});

test('list and detail share publicReport so Published is the canonical publication date, not Imported', async () => {
  const { serializePublicationDate } = await import('../lib/threatLibrary/publicationDate.js');
  const row = {
    public_id: '11111111-2222-4333-8444-555555555555',
    title: 'Vendor report',
    source_type: 'url',
    published_at: new Date('2026-09-15T00:00:00Z'),
    published_at_precision: 'date',
    published_at_source: 'json_ld',
    published_at_raw: '15 September 2026',
    created_at: new Date('2026-09-16T00:30:21Z'),
    tlp: 'clear',
    analysis_status: 'ready',
    import_status: 'ready'
  };
  const published = serializePublicationDate(row);
  assert.equal(published.published_date, '2026-09-15');
  assert.equal(published.published_at_precision, 'date');
  assert.notEqual(String(published.published_at), String(row.created_at));
  const missing = serializePublicationDate({ ...row, published_at: null, published_at_precision: null, published_at_source: null, published_at_raw: null });
  assert.equal(missing.published_at, null);
  assert.equal(missing.published_date, null);
  assert.ok(row.created_at, 'Imported remains present when Published is unknown');
  const listBlock = routeSrc.slice(routeSrc.indexOf("app.get('/api/threat-library/reports',"), routeSrc.indexOf("app.get('/api/threat-library/reports/:publicId'"));
  assert.match(listBlock, /publicReport\(/);
  assert.match(routeSrc, /\.\.\.serializePublicationDate\(row\),/);
});

test('imports schedule through the shared concurrency dispatcher rather than starting AI immediately', () => {
  assert.match(routeSrc, /async function scheduleAnalysis\(/);
  assert.match(routeSrc, /return scheduleThreatLibraryAnalysis\(pool, queue, jobRow, extra, progress\)/);
  assert.match(routeSrc, /dispatchQueuedThreatLibraryAnalyses/);
  assert.match(urlImportSrc, /export async function scheduleThreatLibraryAnalysis\([\s\S]*?dispatchQueuedThreatLibraryAnalyses/);
  assert.match(urlImportSrc, /await scheduleThreatLibraryAnalysis\(pool, queue, jobRow, \{ sourceUrl: policy\.url, jobType: 'analyze' \}\)/);
  assert.match(routeSrc, /await scheduleAnalysis\(report\.id, jobRow, \{ jobType: 'analyze' \}\)/);
  assert.match(routeSrc, /max_concurrent_report_analyses/);
});
