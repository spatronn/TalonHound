/**
 * Threat Library persistence helpers.
 */

import crypto from 'node:crypto';
import { normalizeTlp, normalizeEntityName, IOC_SOURCE_NAME } from './constants.js';
import { isValidTlpSource } from './tlpPolicy.js';
import { isValidPublicationDateSource, isValidPublicationDatePrecision } from './publicationDate.js';
import { deleteReportArtifacts } from './artifactStore.js';
import { THREAT_LIBRARY_ARTIFACT_LOCK } from '../backup/threatLibraryComponent.js';
import { buildCandidateEvidenceRecord, enforceRoleTypeCompatibility } from './evidencePolicy.js';
import {
  reportIndicatorMembershipSql,
  unionReportIndicatorMembershipSql,
  linkedOnlyIndicatorMembershipSql,
  isContextOnlySql
} from './indicatorMembership.js';
import {
  buildReportListCountSql,
  buildReportListOrderBy,
  buildReportListWhere,
  parseReportListQuery,
  reportListPhaseCounts,
  reportListStatusSql
} from './reportListQuery.js';
import {
  parseMaxConcurrentReportAnalyses,
  resolveMaxConcurrentReportAnalyses,
  parseAiSchedulingSetting,
  AI_SCHEDULING_SETTING_BOUNDS
} from './analysisConcurrency.js';
import { linkedAssertionOverridesDeferral, overlayEvidence } from './iocSources/linkedOverlay.js';
import { loadReportReviewProgress } from './reviewProgress.js';
import {
  ReportFinalizedError,
  finalizationObligations,
  inReportTransaction,
  isFinalizedReport,
  isFinalizedStatus,
  lockReportForFinalize,
  lockReportForMutation,
  pendingObligationIds
} from './reportLifecycleLock.js';

export async function getAiSettings(pool) {
  const { rows } = await pool.query(`SELECT * FROM threat_library_ai_settings WHERE id = 1`);
  return rows[0] || null;
}

export async function updateAiSettings(pool, patch, userPublicId) {
  const current = await getAiSettings(pool);
  const enabled = patch.enabled != null ? Boolean(patch.enabled) : current?.enabled === true;
  const provider = patch.provider != null ? String(patch.provider) : current?.provider || 'openai_compatible';
  const baseUrl = patch.base_url !== undefined ? (patch.base_url ? String(patch.base_url).trim() : null) : current?.base_url;
  const model = patch.model !== undefined ? (patch.model ? String(patch.model).trim() : null) : current?.model;
  const maxInput = patch.max_input_chars != null ? Number(patch.max_input_chars) : current?.max_input_chars || 120000;
  const privacyAck = patch.privacy_ack === true;
  const hasKeyPatch = Object.prototype.hasOwnProperty.call(patch, 'api_key');
  const nextKey = hasKeyPatch
    ? (patch.api_key === '' || patch.api_key == null ? null : String(patch.api_key))
    : null;

  // Prefer explicit multi-timeout fields; legacy timeout_ms updates inactivity.
  const connectionTimeoutMs =
    patch.connection_timeout_ms != null ? Number(patch.connection_timeout_ms) : current?.connection_timeout_ms;
  const firstTokenTimeoutMs =
    patch.first_token_timeout_ms != null ? Number(patch.first_token_timeout_ms) : current?.first_token_timeout_ms;
  let inactivityTimeoutMs =
    patch.inactivity_timeout_ms != null ? Number(patch.inactivity_timeout_ms) : current?.inactivity_timeout_ms;
  const totalTimeoutMs =
    patch.total_analysis_timeout_ms != null
      ? Number(patch.total_analysis_timeout_ms)
      : current?.total_analysis_timeout_ms;
  if (patch.timeout_ms != null && patch.inactivity_timeout_ms == null) {
    inactivityTimeoutMs = Number(patch.timeout_ms);
  }
  const legacyTimeoutMs = inactivityTimeoutMs ?? current?.timeout_ms ?? 60000;
  const hasConcurrencyPatch = Object.prototype.hasOwnProperty.call(patch, 'max_concurrent_report_analyses');
  const nextConcurrency = hasConcurrencyPatch
    ? parseMaxConcurrentReportAnalyses(patch.max_concurrent_report_analyses)
    : resolveMaxConcurrentReportAnalyses(current?.max_concurrent_report_analyses);
  // Scheduler settings: a present key (even null) replaces, an absent key keeps.
  const scheduling = {};
  for (const name of Object.keys(AI_SCHEDULING_SETTING_BOUNDS)) {
    scheduling[name] = Object.prototype.hasOwnProperty.call(patch, name)
      ? parseAiSchedulingSetting(name, patch[name])
      : (current?.[name] ?? null);
  }

  const { rows } = await pool.query(
    `UPDATE threat_library_ai_settings SET
       enabled = $1,
       provider = $2,
       base_url = $3,
       model = $4,
       timeout_ms = $5,
       max_input_chars = $6,
       api_key = CASE WHEN $7 THEN $8 ELSE api_key END,
       privacy_ack_at = CASE WHEN $9 THEN NOW() ELSE privacy_ack_at END,
       privacy_ack_by = CASE WHEN $9 THEN $10::uuid ELSE privacy_ack_by END,
       connection_timeout_ms = COALESCE($11, connection_timeout_ms),
       first_token_timeout_ms = COALESCE($12, first_token_timeout_ms),
       inactivity_timeout_ms = COALESCE($13, inactivity_timeout_ms),
       total_analysis_timeout_ms = COALESCE($14, total_analysis_timeout_ms),
       max_concurrent_report_analyses = $15,
       max_concurrent_ai_requests = $16,
       capacity_wait_timeout_ms = $17,
       provider_execution_timeout_ms = $18,
       auto_retry_max_attempts = $19,
       updated_at = NOW(),
       updated_by = $10::uuid
     WHERE id = 1
     RETURNING *`,
    [
      enabled,
      provider,
      baseUrl,
      model,
      legacyTimeoutMs,
      maxInput,
      hasKeyPatch,
      nextKey,
      privacyAck,
      userPublicId || null,
      Number.isFinite(connectionTimeoutMs) ? connectionTimeoutMs : null,
      Number.isFinite(firstTokenTimeoutMs) ? firstTokenTimeoutMs : null,
      Number.isFinite(inactivityTimeoutMs) ? inactivityTimeoutMs : null,
      Number.isFinite(totalTimeoutMs) ? totalTimeoutMs : null,
      nextConcurrency,
      scheduling.max_concurrent_ai_requests,
      scheduling.capacity_wait_timeout_ms,
      scheduling.provider_execution_timeout_ms,
      scheduling.auto_retry_max_attempts
    ]
  );
  return rows[0];
}

export async function clearAiApiKey(pool, userPublicId) {
  const { rows } = await pool.query(
    `UPDATE threat_library_ai_settings SET api_key = NULL, updated_at = NOW(), updated_by = $1::uuid
     WHERE id = 1 RETURNING *`,
    [userPublicId || null]
  );
  return rows[0];
}

/**
 * @param {import('pg').Pool} pool
 * @param {object} fields
 */
export async function createThreatReport(pool, fields) {
  const { rows } = await pool.query(
    `INSERT INTO threat_reports (
       title, source_type, source_name, source_url, source_file_name, source_sha256,
       published_at, language, tlp, confidence, report_type, summary,
       import_status, analysis_status, portable_id, bundle_id, created_by, tlp_source,
       published_at_source, published_at_precision, published_at_raw, source_url_canonical
     ) VALUES (
       $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17::uuid,$18,$19,$20,$21,$22
     ) RETURNING *`,
    [
      fields.title || 'Untitled report',
      fields.source_type,
      fields.source_name || null,
      fields.source_url || null,
      fields.source_file_name || null,
      fields.source_sha256 || null,
      fields.published_at || null,
      fields.language || null,
      normalizeTlp(fields.tlp || 'clear'),
      fields.confidence ?? null,
      fields.report_type || null,
      fields.summary || null,
      fields.import_status || 'processing',
      fields.analysis_status || 'pending',
      fields.portable_id || `report--${crypto.randomUUID()}`,
      fields.bundle_id || null,
      fields.created_by || null,
      isValidTlpSource(fields.tlp_source) ? String(fields.tlp_source).toLowerCase() : 'default',
      // Provenance travels with the value: a bare published_at without a
      // source is treated as unknown provenance (kept, never upgraded).
      fields.published_at && isValidPublicationDateSource(fields.published_at_source) ? String(fields.published_at_source).toLowerCase() : null,
      fields.published_at && isValidPublicationDatePrecision(fields.published_at_precision) ? String(fields.published_at_precision).toLowerCase() : null,
      fields.published_at && fields.published_at_raw ? String(fields.published_at_raw).slice(0, 80) : null,
      // URL import identity (importIdentity.canonicalizeReportUrl); URL imports only.
      fields.source_type === 'url' && fields.source_url_canonical ? String(fields.source_url_canonical) : null
    ]
  );
  return rows[0];
}

/**
 * Publication date only — never touches lifecycle / status columns. The
 * caller decides via publicationDate.resolvePublicationDateUpdate whether
 * the write is allowed; this just persists the four columns together.
 * @param {import('pg').Pool} pool
 * @param {number} reportId
 * @param {{ published_at: string, published_at_source: string, published_at_precision: string, published_at_raw?: string|null }} fields
 */
export async function updateReportPublicationDate(pool, reportId, fields) {
  if (!fields?.published_at || !isValidPublicationDateSource(fields.published_at_source) || !isValidPublicationDatePrecision(fields.published_at_precision)) {
    throw Object.assign(new Error('Invalid publication date fields'), { code: 'invalid_publication_date' });
  }
  const { rows } = await pool.query(
    `UPDATE threat_reports SET
       published_at = $2,
       published_at_source = $3,
       published_at_precision = $4,
       published_at_raw = $5,
       updated_at = NOW()
     WHERE id = $1
     RETURNING *`,
    [
      reportId,
      fields.published_at,
      String(fields.published_at_source).toLowerCase(),
      String(fields.published_at_precision).toLowerCase(),
      fields.published_at_raw ? String(fields.published_at_raw).slice(0, 80) : null
    ]
  );
  return rows[0];
}

export async function getReportByPublicId(pool, publicId) {
  const { rows } = await pool.query(
    `SELECT * FROM threat_reports WHERE public_id = $1::uuid AND deleted_at IS NULL`,
    [publicId]
  );
  return rows[0] || null;
}

export async function getReportById(pool, id) {
  const { rows } = await pool.query(
    `SELECT * FROM threat_reports WHERE id = $1 AND deleted_at IS NULL`,
    [id]
  );
  return rows[0] || null;
}

/**
 * Analyst review / Indicators membership SQL — generated from the canonical
 * indicatorMembership contract (same semantics as isReportIndicatorMember /
 * frontend isReviewIndicator). Raw row count and review count are different
 * numbers and are labelled as such on the API.
 */
const REVIEW_CANDIDATE_WHERE = reportIndicatorMembershipSql('c');

const UNION_INDICATOR_WHERE = unionReportIndicatorMembershipSql('c');
const LINKED_ONLY_WHERE = linkedOnlyIndicatorMembershipSql('c');

/**
 * Report list/detail count contract (live correlated subselects — not snapshots):
 *   indicator_count              = all candidate rows (historical alias)
 *   review_candidate_count       = Original Indicators (publisher-document set)
 *   total_unique_indicator_count = Original ∪ linked-source Indicators
 *   linked_only_indicator_count  = union − original
 *   matched_count                = union Indicators with matched_ioc_id
 *                                  (never exceeds total_unique; excludes narrative/
 *                                  context-only matches outside Indicator membership)
 */
const REPORT_COUNT_COLUMNS = `
  (SELECT COUNT(*)::int FROM threat_report_candidates c WHERE c.report_id = r.id) AS indicator_count,
  (SELECT COUNT(*)::int FROM threat_report_candidates c WHERE c.report_id = r.id AND ${REVIEW_CANDIDATE_WHERE}) AS review_candidate_count,
  (SELECT COUNT(*)::int FROM threat_report_candidates c WHERE c.report_id = r.id AND ${UNION_INDICATOR_WHERE}) AS total_unique_indicator_count,
  (SELECT COUNT(*)::int FROM threat_report_candidates c WHERE c.report_id = r.id AND ${LINKED_ONLY_WHERE}) AS linked_only_indicator_count,
  (SELECT COUNT(*)::int FROM threat_report_candidates c WHERE c.report_id = r.id AND ${isContextOnlySql('c')}) AS context_only_count,
  (SELECT COUNT(*)::int FROM threat_report_candidates c WHERE c.report_id = r.id AND c.matched_ioc_id IS NOT NULL AND (${UNION_INDICATOR_WHERE})) AS matched_count,
  (SELECT COUNT(*)::int FROM threat_report_entities e WHERE e.report_id = r.id) AS entity_count`;

/**
 * Attach raw / review / matched / entity counts to a report row (detail,
 * status polling, retry and finalize responses all use the same numbers).
 *
 * `review_progress` is the canonical effective Indicator review progress
 * (reviewProgress.js, tl-review-progress-v1): scoped to the same Original ∪
 * linked-source union as total_unique_indicator_count, one identity once.
 * Detail-only — the report list does not carry it.
 * @param {import('pg').Pool} pool
 * @param {object|null} report
 */
export async function attachReportCounts(pool, report) {
  if (!report?.id) return report;
  const { rows } = await pool.query(
    `SELECT ${REPORT_COUNT_COLUMNS} FROM threat_reports r WHERE r.id = $1`,
    [report.id]
  );
  const review_progress = await loadReportReviewProgress(pool, report.id);
  return { ...report, ...(rows[0] || {}), review_progress };
}

/**
 * Page of reports plus the total for the same filter. `search` and the
 * whitelisted filters are applied before LIMIT/OFFSET so `total` always
 * describes the filtered set. `phase_counts` (status tabs) come from the same
 * count statement over the filtered set without the status filter.
 */
export async function listThreatReports(pool, query = {}) {
  const opts = parseReportListQuery(query);
  const where = buildReportListWhere(opts, 1);
  const statusSql = reportListStatusSql(opts.status);
  const pageWhere = statusSql ? `${where.sql} AND ${statusSql}` : where.sql;
  const orderBy = buildReportListOrderBy(opts);
  const { rows } = await pool.query(
    `SELECT r.*, ${REPORT_COUNT_COLUMNS}
     FROM threat_reports r
     ${pageWhere}
     ${orderBy.sql}
     LIMIT $${where.nextParamIndex} OFFSET $${where.nextParamIndex + 1}`,
    [...where.params, opts.limit, opts.offset]
  );
  const { rows: countRows } = await pool.query(buildReportListCountSql(where.sql, opts.status), where.params);
  return {
    items: rows,
    total: countRows[0]?.total || 0,
    phase_counts: reportListPhaseCounts(countRows[0]),
    search: opts.search,
    filters: { status: opts.status, tlp: opts.tlp, source: opts.source, imported: opts.imported },
    limit: opts.limit,
    offset: opts.offset
  };
}

export async function updateReportStatus(pool, reportId, patch) {
  // Finalization is guarded (finalizeGuard.js): only reviewService.finalizeReport's
  // conditional UPDATE may set finalized_at; a status update never can.
  if (patch?.finalize) {
    throw new Error('updateReportStatus cannot finalize a report; use reviewService.finalizeReport');
  }
  const { rows } = await pool.query(
    `UPDATE threat_reports SET
       title = COALESCE($2, title),
       language = COALESCE($3, language),
       tlp = COALESCE($4, tlp),
       tlp_source = COALESCE($24, tlp_source),
       confidence = COALESCE($5, confidence),
       report_type = COALESCE($6, report_type),
       summary = COALESCE($7, summary),
       import_status = COALESCE($8, import_status),
       analysis_status = COALESCE($9, analysis_status),
       failure_stage = CASE WHEN $22 THEN NULL ELSE COALESCE($10, failure_stage) END,
       failure_reason = CASE WHEN $22 THEN NULL ELSE COALESCE($11, failure_reason) END,
       candidate_summary = COALESCE($12, candidate_summary),
       canonical_document = COALESCE($13, canonical_document),
       ai_result = COALESCE($14, ai_result),
       published_at = COALESCE($15, published_at),
       source_name = COALESCE($16, source_name),
       analysis_progress = COALESCE($18, analysis_progress),
       failure_code = CASE WHEN $22 THEN NULL ELSE COALESCE($19, failure_code) END,
       analysis_run_id = COALESCE($20::uuid, analysis_run_id),
       cancel_requested_at = CASE
         WHEN $21 = true THEN NOW()
         WHEN $21 = false THEN NULL
         ELSE cancel_requested_at
       END,
       failure_details = CASE
         WHEN $22 THEN '{}'::jsonb
         WHEN $23::jsonb IS NOT NULL THEN $23::jsonb
         ELSE failure_details
       END,
       updated_at = NOW(),
       finalized_at = CASE WHEN $17 THEN NOW() ELSE finalized_at END
     WHERE id = $1
     RETURNING *`,
    [
      reportId,
      patch.title ?? null,
      patch.language ?? null,
      patch.tlp ? normalizeTlp(patch.tlp) : null,
      patch.confidence ?? null,
      patch.report_type ?? null,
      patch.summary ?? null,
      patch.import_status ?? null,
      patch.analysis_status ?? null,
      patch.failure_stage ?? null,
      patch.failure_reason ?? null,
      patch.candidate_summary ?? null,
      patch.canonical_document ?? null,
      patch.ai_result ?? null,
      patch.published_at ?? null,
      patch.source_name ?? null,
      false, // $17 finalize: never set here (see above)
      patch.analysis_progress ?? null,
      patch.failure_code ?? null,
      patch.analysis_run_id ?? null,
      patch.clear_cancel === true ? false : patch.request_cancel === true ? true : null,
      patch.clear_failure === true,
      patch.failure_details != null ? JSON.stringify(patch.failure_details) : null,
      isValidTlpSource(patch.tlp_source) ? String(patch.tlp_source).toLowerCase() : null
    ]
  );
  return rows[0];
}

/**
 * Manual TLP override from an authorised user. Marks the row `manual` so the
 * analysis pipeline keeps this value across retries / re-extraction.
 */
export async function updateReportTlp(pool, reportId, tlp) {
  const { rows } = await pool.query(
    `UPDATE threat_reports
     SET tlp = $2, tlp_source = 'manual', updated_at = NOW()
     WHERE id = $1 AND deleted_at IS NULL
     RETURNING *`,
    [reportId, normalizeTlp(tlp)]
  );
  return rows[0] || null;
}

export async function requestAnalysisCancel(pool, reportId) {
  const { rows } = await pool.query(
    `UPDATE threat_reports
     SET cancel_requested_at = NOW(), updated_at = NOW()
     WHERE id = $1 AND deleted_at IS NULL
     RETURNING *`,
    [reportId]
  );
  return rows[0] || null;
}

/**
 * Provenance-only source URL update. Does not change analysis status or enqueue work.
 * Allowed after finalize — this is metadata, not intelligence content.
 */
export async function updateReportSourceUrl(pool, reportId, sourceUrl) {
  const { rows } = await pool.query(
    `UPDATE threat_reports
     SET source_url = $2, updated_at = NOW()
     WHERE id = $1 AND deleted_at IS NULL
     RETURNING *`,
    [reportId, sourceUrl]
  );
  return rows[0] || null;
}

export async function isAnalysisCancelRequested(pool, reportId) {
  const { rows } = await pool.query(
    `SELECT cancel_requested_at FROM threat_reports WHERE id = $1`,
    [reportId]
  );
  return Boolean(rows[0]?.cancel_requested_at);
}

export async function ensureAnalysisRun(pool, reportId, { forceNew = false } = {}) {
  const report = await getReportById(pool, reportId);
  if (!report) return null;
  if (!forceNew && report.analysis_run_id) return report.analysis_run_id;
  const runId = crypto.randomUUID();
  await pool.query(
    `UPDATE threat_reports SET analysis_run_id = $2::uuid, cancel_requested_at = NULL, updated_at = NOW() WHERE id = $1`,
    [reportId, runId]
  );
  return runId;
}

export async function loadCompletedChunkResult(pool, reportId, analysisRunId, chunkKey) {
  const { rows } = await pool.query(
    `SELECT result, schema_version, block_ids FROM threat_library_analysis_chunks
     WHERE report_id = $1 AND analysis_run_id = $2::uuid AND chunk_key = $3 AND status = 'completed'
     LIMIT 1`,
    [reportId, analysisRunId, chunkKey]
  );
  const row = rows[0];
  if (!row?.result) return null;
  return {
    ok: true,
    value: row.result,
    schema_version: row.schema_version || null,
    block_ids: Array.isArray(row.block_ids) ? row.block_ids : null
  };
}

export async function saveAnalysisChunkResult(pool, reportId, analysisRunId, chunk, result, meta = {}) {
  await pool.query(
    `INSERT INTO threat_library_analysis_chunks (
       report_id, analysis_run_id, chunk_index, chunk_key, status, block_ids, result,
       schema_version, rejected_items, timing, attempt_count, started_at, completed_at, updated_at
     ) VALUES (
       $1, $2::uuid, $3, $4, 'completed', $5::jsonb, $6::jsonb,
       $7, $8::jsonb, $9::jsonb, 1, NOW(), NOW(), NOW()
     )
     ON CONFLICT (report_id, analysis_run_id, chunk_key) DO UPDATE SET
       -- Keep the previous attempt (bounded to 10) instead of losing its diagnostics.
       attempt_history = (CASE WHEN jsonb_array_length(threat_library_analysis_chunks.attempt_history) >= 10
                              THEN threat_library_analysis_chunks.attempt_history - 0
                              ELSE threat_library_analysis_chunks.attempt_history END)
         || jsonb_build_array(jsonb_build_object(
              'attempt', threat_library_analysis_chunks.attempt_count,
              'status', threat_library_analysis_chunks.status,
              'error_code', threat_library_analysis_chunks.error_code,
              'error_message', left(threat_library_analysis_chunks.error_message, 300),
              'timing', threat_library_analysis_chunks.timing,
              'at', threat_library_analysis_chunks.updated_at
            )),
       status = 'completed',
       result = EXCLUDED.result,
       block_ids = EXCLUDED.block_ids,
       schema_version = EXCLUDED.schema_version,
       rejected_items = EXCLUDED.rejected_items,
       timing = EXCLUDED.timing,
       validation_details = '[]'::jsonb,
       raw_output_sample = NULL,
       error_code = NULL,
       error_message = NULL,
       attempt_count = threat_library_analysis_chunks.attempt_count + 1,
       completed_at = NOW(),
       updated_at = NOW()`,
    [
      reportId,
      analysisRunId,
      chunk.chunk_index,
      chunk.chunk_key,
      JSON.stringify(chunk.block_ids || []),
      JSON.stringify(result),
      meta.schema_version || null,
      JSON.stringify(meta.rejected_items || []),
      JSON.stringify(meta.timing || [])
    ]
  );
}

export async function markAnalysisChunkFailed(pool, reportId, analysisRunId, chunk, code, message, meta = {}) {
  await pool.query(
    `INSERT INTO threat_library_analysis_chunks (
       report_id, analysis_run_id, chunk_index, chunk_key, status, block_ids,
       error_code, error_message, schema_version, validation_details, raw_output_sample, rejected_items,
       timing, attempt_count, started_at, updated_at
     ) VALUES (
       $1, $2::uuid, $3, $4, 'failed', $5::jsonb, $6, $7, $8, $9::jsonb, $10, $11::jsonb, $12::jsonb, 1, NOW(), NOW()
     )
     ON CONFLICT (report_id, analysis_run_id, chunk_key) DO UPDATE SET
       -- Keep the previous attempt (bounded to 10) instead of losing its diagnostics.
       attempt_history = (CASE WHEN jsonb_array_length(threat_library_analysis_chunks.attempt_history) >= 10
                              THEN threat_library_analysis_chunks.attempt_history - 0
                              ELSE threat_library_analysis_chunks.attempt_history END)
         || jsonb_build_array(jsonb_build_object(
              'attempt', threat_library_analysis_chunks.attempt_count,
              'status', threat_library_analysis_chunks.status,
              'error_code', threat_library_analysis_chunks.error_code,
              'error_message', left(threat_library_analysis_chunks.error_message, 300),
              'timing', threat_library_analysis_chunks.timing,
              'at', threat_library_analysis_chunks.updated_at
            )),
       status = 'failed',
       error_code = EXCLUDED.error_code,
       error_message = EXCLUDED.error_message,
       schema_version = EXCLUDED.schema_version,
       validation_details = EXCLUDED.validation_details,
       raw_output_sample = EXCLUDED.raw_output_sample,
       rejected_items = EXCLUDED.rejected_items,
       timing = EXCLUDED.timing,
       attempt_count = threat_library_analysis_chunks.attempt_count + 1,
       updated_at = NOW()`,
    [
      reportId,
      analysisRunId,
      chunk.chunk_index,
      chunk.chunk_key,
      JSON.stringify(chunk.block_ids || []),
      code || null,
      message || null,
      meta.schema_version || null,
      JSON.stringify(meta.validation_details || []),
      meta.raw_output_sample || null,
      JSON.stringify(meta.rejected_items || []),
      JSON.stringify(meta.timing || [])
    ]
  );
}

export async function countReportCandidates(pool, reportId) {
  const { rows } = await pool.query(
    `SELECT COUNT(*)::int AS n FROM threat_report_candidates WHERE report_id = $1`,
    [reportId]
  );
  return rows[0]?.n || 0;
}

export async function insertArtifact(pool, reportId, artifact) {
  const { rows } = await pool.query(
    `INSERT INTO threat_report_artifacts (
       report_id, artifact_type, file_name, mime_type, size_bytes, sha256,
       storage_key, source_metadata, text_excerpt, requires_ocr, fetched_at
     ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11)
     RETURNING id, public_id, artifact_type, file_name, mime_type, size_bytes, sha256, requires_ocr, fetched_at, created_at`,
    [
      reportId,
      artifact.artifact_type,
      artifact.file_name || null,
      artifact.mime_type || null,
      artifact.size_bytes ?? null,
      artifact.sha256 || null,
      artifact.storage_key || null,
      JSON.stringify(artifact.source_metadata || {}),
      artifact.text_excerpt || null,
      artifact.requires_ocr === true,
      artifact.fetched_at || null
    ]
  );
  return rows[0];
}

const INSERT_CANDIDATE_SQL = `INSERT INTO threat_report_candidates (
           report_id, portable_id, candidate_type, original_value, normalized_value,
           assessment, role, confidence, evidence_text, section, block_id, page_number,
           review_status, match_state, matched_ioc_id, matched_ioc_observable_type,
           is_ioc, source_assertion, evidence, has_original_document_occurrence
         ) VALUES (
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19::jsonb,$20
         )
         ON CONFLICT (report_id, candidate_type, normalized_value) DO UPDATE SET
           assessment = EXCLUDED.assessment,
           role = EXCLUDED.role,
           confidence = EXCLUDED.confidence,
           evidence_text = COALESCE(EXCLUDED.evidence_text, threat_report_candidates.evidence_text),
           match_state = EXCLUDED.match_state,
           matched_ioc_id = EXCLUDED.matched_ioc_id,
           matched_ioc_observable_type = EXCLUDED.matched_ioc_observable_type,
           is_ioc = EXCLUDED.is_ioc,
           source_assertion = EXCLUDED.source_assertion,
           evidence = EXCLUDED.evidence,
           has_original_document_occurrence = threat_report_candidates.has_original_document_occurrence
             OR EXCLUDED.has_original_document_occurrence,
           updated_at = NOW()
         RETURNING *`;

/**
 * Persistable column values of one candidate. Last gate before persistence:
 * every path (pipeline, refresh, THIB import) gets the same IOC type ↔ role
 * invariant and the same compact evidence record.
 * @param {object} input
 */
export function candidateColumns(input) {
  const c = enforceRoleTypeCompatibility({ ...input });
  return {
    portable_id: c.portable_id || null,
    candidate_type: c.candidate_type,
    original_value: c.original_value,
    normalized_value: c.normalized_value,
    assessment: c.assessment || 'unknown',
    role: c.role || 'unknown',
    confidence: c.confidence ?? null,
    evidence_text: c.evidence_text || null,
    section: c.section || null,
    block_id: c.block_id || null,
    page_number: c.page_number ?? null,
    review_status: c.review_status || 'pending',
    match_state: c.match_state || 'new',
    matched_ioc_id: c.matched_ioc_id ?? null,
    matched_ioc_observable_type: c.matched_ioc_observable_type || null,
    is_ioc: c.is_ioc !== false,
    source_assertion: c.source_assertion || null,
    evidence: buildCandidateEvidenceRecord(c),
    has_original_document_occurrence: c.has_original_document_occurrence !== false
  };
}

function insertCandidateParams(reportId, col) {
  return [
    reportId,
    col.portable_id || `indicator--${crypto.randomUUID()}`,
    col.candidate_type,
    col.original_value,
    col.normalized_value,
    col.assessment,
    col.role,
    col.confidence,
    col.evidence_text,
    col.section,
    col.block_id,
    col.page_number,
    col.review_status,
    col.match_state,
    col.matched_ioc_id,
    col.matched_ioc_observable_type,
    col.is_ioc,
    col.source_assertion,
    JSON.stringify(col.evidence),
    col.has_original_document_occurrence !== false
  ];
}

/**
 * Insert one candidate only when the report has no row for its identity.
 * An existing row, and any decision on it, is never touched.
 * @returns {Promise<object|null>} the new row, or null when one exists
 */
export async function insertMissingCandidate(client, reportId, candidate) {
  const sql = INSERT_CANDIDATE_SQL.replace(/DO UPDATE SET[\s\S]*?RETURNING \*$/, 'DO NOTHING RETURNING *');
  const { rows } = await client.query(sql, insertCandidateParams(reportId, candidateColumns(candidate)));
  return rows[0] || null;
}

/**
 * Checkout a session for a self-managed BEGIN/COMMIT, or reuse an already
 * checked-out client (pg.Client and fenced wrapClient expose `.release`).
 *
 * pg.Client also has `.connect()` — never treat "has connect" alone as a Pool.
 * That mistake throws "Client has already been connected" when the AI pipeline
 * passes the raw client from `createFencedDb().transaction()` into reconcile.
 *
 * @param {import('pg').Pool|import('pg').PoolClient|{connect?: Function, release?: Function, query: Function}} db
 * @returns {Promise<{ client: object, owned: boolean }>}
 */
export async function acquireDbSession(db) {
  const isCheckedOut = typeof db?.release === 'function';
  if (!isCheckedOut && typeof db?.connect === 'function') {
    return { client: await db.connect(), owned: true };
  }
  return { client: db, owned: false };
}

/**
 * Replace candidates for a report (idempotent retry).
 * Runs as one transaction so a failed rebuild never leaves the report with a
 * half-swapped (or empty) pending review set.
 */
export async function replaceCandidates(pool, reportId, candidates) {
  const { client, owned } = await acquireDbSession(pool);
  try {
    if (owned) await client.query('BEGIN');
    await client.query(`DELETE FROM threat_report_candidates WHERE report_id = $1`, [reportId]);
    const inserted = [];
    for (const input of candidates) {
      const { rows } = await client.query(INSERT_CANDIDATE_SQL, insertCandidateParams(reportId, candidateColumns(input)));
      inserted.push(rows[0]);
    }
    if (owned) await client.query('COMMIT');
    return inserted;
  } catch (err) {
    if (owned) {
      try {
        await client.query('ROLLBACK');
      } catch {
        /* ignore */
      }
    }
    throw err;
  } finally {
    if (owned) client.release();
  }
}

/** Key order-independent JSON (jsonb does not preserve key order). */
function stableJson(value) {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${stableJson(value[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

const RECONCILED_COLUMNS = Object.freeze([
  'original_value', 'assessment', 'role', 'confidence', 'evidence_text', 'section', 'block_id', 'page_number',
  'review_status', 'match_state', 'matched_ioc_id', 'matched_ioc_observable_type', 'is_ioc', 'source_assertion',
  'evidence'
]);

function comparableColumn(name, value) {
  if (name === 'evidence') return stableJson(value && typeof value === 'object' ? value : {});
  if (name === 'confidence') {
    // numeric(4,3): compare at the stored precision.
    return value == null || value === '' ? null : Math.round(Number(value) * 1000) / 1000;
  }
  if (name === 'matched_ioc_id' || name === 'page_number') {
    return value == null || value === '' ? null : Number(value);
  }
  if (name === 'is_ioc') return value !== false;
  return value == null ? null : String(value);
}

/**
 * Columns of a persisted row the recomputed values would change.
 * @param {object} row persisted threat_report_candidates row
 * @param {object} next candidateColumns() output
 */
export function changedCandidateColumns(row, next) {
  return RECONCILED_COLUMNS.filter(
    (name) => comparableColumn(name, row[name]) !== comparableColumn(name, JSON.parse(JSON.stringify(next[name] ?? null)))
  );
}

/**
 * Shared candidate persistence for Refresh extraction, Retry, Re-run AI, and
 * linked IOC source extraction: reconcile by canonical identity in ONE transaction.
 *
 * Scope:
 *  - `'original'` (default): primary document extract. Never deletes linked-only
 *    identities. Identities that leave the original document but still have
 *    linked-source provenance clear `has_original_document_occurrence` instead.
 *  - `{ sourceId, sourceFileId? }`: linked-source extract. Upserts identities,
 *    replaces that source's link rows, and deletes a candidate only when it has
 *    no original occurrence and no remaining source links. Never overwrites
 *    original-document assertion/evidence on overlapping identities.
 *
 * @param {import('pg').Pool} pool
 * @param {number} reportId
 * @param {object[]} candidates resolved (matched) candidates carrying review_status
 * @param {{ scope?: 'original'|{ sourceId: number, sourceFileId?: number|null } }} [options]
 * @returns {Promise<{ rows: object[], added: object[], updated: object[], unchanged: number, removed: object[] }>}
 */
/**
 * Ids of the given candidate rows that have linked IOC Source provenance
 * (reconcile keeps such a row when its identity leaves the original document).
 * @param {import('pg').Pool} pool
 * @param {Array<number|string>} candidateIds
 * @returns {Promise<Set<string>>}
 */
export async function loadSourceLinkedCandidateIds(pool, candidateIds) {
  const ids = [...new Set((candidateIds || []).filter((id) => id != null).map(String))];
  if (!ids.length) return new Set();
  const { rows } = await pool.query(
    `SELECT DISTINCT candidate_id FROM threat_report_candidate_source_links WHERE candidate_id = ANY($1::bigint[])`,
    [ids]
  );
  return new Set(rows.map((r) => String(r.candidate_id)));
}

/**
 * Ids of a report's candidates that carry linked IOC Source provenance
 * (`threat_report_candidate_source_links`). One query. The JS membership
 * predicates read this as `has_linked_source_occurrence`, matching
 * `linkedSourceIndicatorMembershipSql` (link row exists).
 * @param {import('pg').Pool} pool
 * @param {number} reportId
 * @returns {Promise<Set<string>>}
 */
export async function loadReportLinkedSourceCandidateIds(pool, reportId) {
  const { rows } = await pool.query(
    `SELECT DISTINCT l.candidate_id
     FROM threat_report_candidate_source_links l
     JOIN threat_report_candidates c ON c.id = l.candidate_id
     WHERE c.report_id = $1`,
    [reportId]
  );
  return new Set(rows.map((r) => String(r.candidate_id)));
}

export async function reconcileReportCandidates(pool, reportId, candidates, options = {}) {
  const scope = options.scope == null || options.scope === 'original' ? 'original' : options.scope;
  const sourceId = scope && typeof scope === 'object' ? Number(scope.sourceId) : null;
  const sourceFileId = scope && typeof scope === 'object' ? (scope.sourceFileId ?? null) : null;
  const isSourceScope = Number.isFinite(sourceId) && sourceId > 0;

  const { client, owned } = await acquireDbSession(pool);
  try {
    if (owned) await client.query('BEGIN');
    // Lifecycle lock first (report → candidates, tl-report-lifecycle-lock-v1):
    // serializes with finalize in either order. On a finalized report the
    // write may not introduce a pending actionable Indicator.
    // `reopensFinalized`: Refresh extraction, the explicit role-gated reopen
    // path — it returns the report to review in this same transaction and
    // records `reopened_for_review` on its job row.
    const parent = await lockReportForMutation(client, reportId);
    const finalizedObligations = parent && isFinalizedReport(parent) && options.reopensFinalized !== true
      ? await pendingObligationIds(client, reportId)
      : null;
    const { rows: existing } = await client.query(
      `SELECT * FROM threat_report_candidates WHERE report_id = $1 ORDER BY id FOR UPDATE`,
      [reportId]
    );
    // Revalidation against the LOCKED rows (Refresh extraction membership
    // guard): a throw here rolls the transaction back before any write.
    if (typeof options.beforeWrite === 'function') await options.beforeWrite(existing, client);
    const byKey = new Map(existing.map((r) => [`${r.candidate_type}\0${r.normalized_value}`, r]));
    const nextByKey = new Map();
    for (const input of candidates || []) {
      const col = candidateColumns({
        ...input,
        has_original_document_occurrence: isSourceScope
          ? input.has_original_document_occurrence === true
          : input.has_original_document_occurrence !== false
      });
      nextByKey.set(`${col.candidate_type}\0${col.normalized_value}`, col);
    }

    const rows = [];
    const added = [];
    const updated = [];
    let unchanged = 0;
    const persistedByKey = new Map();

    for (const [key, col] of nextByKey) {
      const prior = byKey.get(key);
      if (!prior) {
        const { rows: ins } = await client.query(INSERT_CANDIDATE_SQL, insertCandidateParams(reportId, col));
        rows.push(ins[0]);
        persistedByKey.set(key, ins[0]);
        added.push({ candidate_type: col.candidate_type, normalized_value: col.normalized_value });
        continue;
      }

      if (isSourceScope && prior.has_original_document_occurrence !== false && linkedAssertionOverridesDeferral(prior, col)) {
        // The body deferred this value to the pack the report links; the pack
        // asserts it, so the overlap row takes the linked assertion
        // (tl-linked-overlay-v1). Body evidence and provenance are kept.
        const { rows: upd } = await client.query(
          `UPDATE threat_report_candidates SET
             assessment = $2,
             role = $3,
             match_state = $4,
             matched_ioc_id = $5,
             matched_ioc_observable_type = $6,
             is_ioc = TRUE,
             evidence = $7::jsonb,
             updated_at = NOW()
           WHERE id = $1
           RETURNING *`,
          [
            prior.id,
            col.assessment,
            col.role,
            col.match_state === 'context_only' ? 'new' : col.match_state,
            col.matched_ioc_id,
            col.matched_ioc_observable_type,
            JSON.stringify(overlayEvidence(prior, { sourceId }))
          ]
        );
        rows.push(upd[0]);
        persistedByKey.set(key, upd[0]);
        updated.push({
          candidate_type: col.candidate_type,
          normalized_value: col.normalized_value,
          columns: ['assessment', 'role', 'match_state', 'evidence']
        });
        continue;
      }

      if (isSourceScope && prior.has_original_document_occurrence !== false) {
        // Overlap with original document: keep original assertion/evidence; refresh match only.
        const matchChanged =
          comparableColumn('match_state', prior.match_state) !== comparableColumn('match_state', col.match_state)
          || comparableColumn('matched_ioc_id', prior.matched_ioc_id) !== comparableColumn('matched_ioc_id', col.matched_ioc_id)
          || comparableColumn('matched_ioc_observable_type', prior.matched_ioc_observable_type)
            !== comparableColumn('matched_ioc_observable_type', col.matched_ioc_observable_type);
        if (!matchChanged) {
          rows.push(prior);
          persistedByKey.set(key, prior);
          unchanged += 1;
          continue;
        }
        const { rows: upd } = await client.query(
          `UPDATE threat_report_candidates SET
             match_state = $2,
             matched_ioc_id = $3,
             matched_ioc_observable_type = $4,
             updated_at = NOW()
           WHERE id = $1
           RETURNING *`,
          [prior.id, col.match_state, col.matched_ioc_id, col.matched_ioc_observable_type]
        );
        rows.push(upd[0]);
        persistedByKey.set(key, upd[0]);
        updated.push({
          candidate_type: col.candidate_type,
          normalized_value: col.normalized_value,
          columns: ['match_state', 'matched_ioc_id', 'matched_ioc_observable_type']
        });
        continue;
      }

      const changed = changedCandidateColumns(prior, col);
      if (!changed.length) {
        rows.push(prior);
        persistedByKey.set(key, prior);
        unchanged += 1;
        continue;
      }
      const { rows: upd } = await client.query(
        `UPDATE threat_report_candidates SET
           original_value = $2,
           assessment = $3,
           role = $4,
           confidence = $5,
           evidence_text = $6,
           section = $7,
           block_id = $8,
           page_number = $9,
           review_status = $10,
           match_state = $11,
           matched_ioc_id = $12,
           matched_ioc_observable_type = $13,
           is_ioc = $14,
           source_assertion = $15,
           evidence = $16::jsonb,
           has_original_document_occurrence = $17,
           updated_at = NOW()
         WHERE id = $1
         RETURNING *`,
        [
          prior.id,
          col.original_value,
          col.assessment,
          col.role,
          col.confidence,
          col.evidence_text,
          col.section,
          col.block_id,
          col.page_number,
          col.review_status,
          col.match_state,
          col.matched_ioc_id,
          col.matched_ioc_observable_type,
          col.is_ioc,
          col.source_assertion,
          JSON.stringify(col.evidence),
          isSourceScope
            ? prior.has_original_document_occurrence !== false
            : col.has_original_document_occurrence !== false
        ]
      );
      rows.push(upd[0]);
      persistedByKey.set(key, upd[0]);
      updated.push({ candidate_type: col.candidate_type, normalized_value: col.normalized_value, columns: changed });
    }

    const removed = [];

    if (isSourceScope) {
      // Replace this source's provenance links with the current extract set.
      await client.query(`DELETE FROM threat_report_candidate_source_links WHERE source_id = $1`, [sourceId]);
      for (const [key, col] of nextByKey) {
        const row = persistedByKey.get(key);
        if (!row) continue;
        await client.query(
          `INSERT INTO threat_report_candidate_source_links (
             candidate_id, source_id, source_file_id, source_assertion, evidence
           ) VALUES ($1,$2,$3,$4,$5::jsonb)
           ON CONFLICT (candidate_id, source_id) DO UPDATE SET
             source_file_id = EXCLUDED.source_file_id,
             source_assertion = EXCLUDED.source_assertion,
             evidence = EXCLUDED.evidence,
             updated_at = NOW()`,
          [
            row.id,
            sourceId,
            sourceFileId,
            col.source_assertion || 'linked_source_ioc',
            JSON.stringify(col.evidence || {})
          ]
        );
      }

      // Drop linked-only identities that no longer have any source links.
      const { rows: orphans } = await client.query(
        `SELECT c.*
         FROM threat_report_candidates c
         WHERE c.report_id = $1
           AND c.has_original_document_occurrence = false
           AND NOT EXISTS (
             SELECT 1 FROM threat_report_candidate_source_links l WHERE l.candidate_id = c.id
           )
         FOR UPDATE`,
        [reportId]
      );
      if (orphans.length) {
        await client.query(
          `DELETE FROM threat_report_candidates WHERE id = ANY($1::bigint[])`,
          [orphans.map((r) => r.id)]
        );
        for (const r of orphans) {
          removed.push({
            candidate_type: r.candidate_type,
            normalized_value: r.normalized_value,
            review_status: r.review_status,
            promotion_outcome: r.promotion_outcome || null
          });
        }
      }
    } else {
      // Original document scope: never delete linked-only rows.
      const missing = existing.filter((r) => !nextByKey.has(`${r.candidate_type}\0${r.normalized_value}`));
      const toDelete = [];
      for (const r of missing) {
        if (r.has_original_document_occurrence === false) {
          // Linked-only — leave untouched.
          rows.push(r);
          continue;
        }
        const { rows: linkRows } = await client.query(
          `SELECT 1 FROM threat_report_candidate_source_links WHERE candidate_id = $1 LIMIT 1`,
          [r.id]
        );
        if (linkRows.length) {
          const { rows: cleared } = await client.query(
            `UPDATE threat_report_candidates
             SET has_original_document_occurrence = false, updated_at = NOW()
             WHERE id = $1
             RETURNING *`,
            [r.id]
          );
          rows.push(cleared[0]);
          updated.push({
            candidate_type: r.candidate_type,
            normalized_value: r.normalized_value,
            columns: ['has_original_document_occurrence']
          });
          continue;
        }
        toDelete.push(r);
      }
      if (toDelete.length) {
        await client.query(
          `DELETE FROM threat_report_candidates WHERE report_id = $1 AND id = ANY($2::bigint[])`,
          [reportId, toDelete.map((r) => r.id)]
        );
        for (const r of toDelete) {
          removed.push({
            candidate_type: r.candidate_type,
            normalized_value: r.normalized_value,
            review_status: r.review_status,
            promotion_outcome: r.promotion_outcome || null
          });
        }
      }
    }

    if (finalizedObligations) {
      const after = await pendingObligationIds(client, reportId);
      const introduced = [...after].filter((id) => !finalizedObligations.has(id));
      if (introduced.length) {
        throw new ReportFinalizedError(
          `The report is finalized: this change would add ${introduced.length} indicator(s) awaiting review. Reopen the report for review first.`
        );
      }
    }
    if (owned) await client.query('COMMIT');
    return { rows, added, updated, unchanged, removed };
  } catch (err) {
    if (owned) {
      try {
        await client.query('ROLLBACK');
      } catch {
        /* ignore */
      }
    }
    throw err;
  } finally {
    if (owned) client.release();
  }
}

/**
 * Persisted candidate rows of a report (refresh baseline: analyst + AI state).
 * @param {import('pg').Pool} pool
 * @param {number} reportId
 */
export async function loadReportCandidateRows(pool, reportId) {
  const { rows } = await pool.query(
    `SELECT * FROM threat_report_candidates WHERE report_id = $1 ORDER BY id`,
    [reportId]
  );
  return rows;
}

/**
 * Atomically move a report from an allowed terminal status into the queued
 * state for a maintenance job. The status predicate and the "no queued /
 * running job" predicate are evaluated in the same UPDATE, so two concurrent
 * requests cannot both claim the report — the loser gets null.
 * @param {import('pg').Pool} pool
 * @param {number} reportId
 * @param {{ allowedStatuses: string[], analysisProgress: object }} opts
 * @returns {Promise<object|null>} the claimed report row, or null when not claimable
 */
export async function claimReportForMaintenance(pool, reportId, { allowedStatuses, analysisProgress }) {
  const { rows } = await pool.query(
    `UPDATE threat_reports
     SET analysis_status = 'pending',
         import_status = 'processing',
         -- merge: completed-analysis provenance (contract, AI call stats) is kept
         analysis_progress = COALESCE(analysis_progress, '{}'::jsonb) || $3::jsonb,
         cancel_requested_at = NULL,
         updated_at = NOW()
     WHERE id = $1
       AND deleted_at IS NULL
       AND analysis_status = ANY($2::text[])
       AND NOT EXISTS (
         SELECT 1 FROM threat_library_jobs j
         WHERE j.report_id = $1 AND j.status = ANY(ARRAY['queued','running'])
       )
     RETURNING *`,
    [reportId, allowedStatuses, JSON.stringify(analysisProgress || {})]
  );
  return rows[0] || null;
}

/**
 * Put a report back into the terminal status it had before a maintenance job
 * (deterministic refresh completion / failure, or a job that could not be
 * queued). Never touches AI-derived columns.
 * @param {import('pg').Pool} pool
 * @param {number} reportId
 * @param {{ analysis_status: string, import_status: string }} restore
 * @param {object} analysisProgress
 */
export async function restoreReportStatus(pool, reportId, restore, analysisProgress) {
  // Restoring a finalized status is a re-finalization (tl-report-lifecycle-lock-v1):
  // under the finalize lock, a report that gained pending Indicators or open
  // linked IOC Sources while it was out of the finalized phase returns to
  // review instead, and the reason is recorded on analysis_progress.
  return inReportTransaction(pool, async (client) => {
    let target = restore;
    let progress = analysisProgress || {};
    if (isFinalizedStatus(restore?.analysis_status)) {
      await lockReportForFinalize(client, reportId);
      const obligations = await finalizationObligations(client, reportId);
      if (obligations.total) {
        target = { analysis_status: 'review_required', import_status: 'review_required' };
        progress = {
          ...progress,
          stage: 'review_required',
          restore_guard: { requested_status: restore.analysis_status, reopened_for_review: true, ...obligations }
        };
      }
    }
    const { rows } = await client.query(
      `UPDATE threat_reports
       SET analysis_status = $2,
           import_status = $3,
           analysis_progress = $4::jsonb,
           cancel_requested_at = NULL,
           updated_at = NOW()
       WHERE id = $1
       RETURNING *`,
      [reportId, target.analysis_status, target.import_status, JSON.stringify(progress)]
    );
    return rows[0] || null;
  });
}

/**
 * Rehydrate persisted candidates (with evidence/occurrences) for a retry that
 * reuses the deterministic candidate set.
 * @param {import('pg').Pool} pool
 * @param {number} reportId
 */
export async function loadReportCandidatesForAnalysis(pool, reportId) {
  const { rows } = await pool.query(
    `SELECT candidate_type, original_value, normalized_value, assessment, role, confidence,
            evidence_text, section, block_id, page_number, match_state, matched_ioc_id,
            matched_ioc_observable_type, review_status, is_ioc, source_assertion, evidence
     FROM threat_report_candidates WHERE report_id = $1 ORDER BY id`,
    [reportId]
  );
  return rows.map((r) => {
    const ev = r.evidence && typeof r.evidence === 'object' ? r.evidence : {};
    return {
      ...r,
      confidence: r.confidence == null ? null : Number(r.confidence),
      is_ioc: r.is_ioc !== false && !['cve', 'attack_technique'].includes(String(r.candidate_type)),
      zone: r.section || null,
      occurrences: Array.isArray(ev.occurrences) ? ev.occurrences : [],
      table_rows: Array.isArray(ev.table_rows) ? ev.table_rows : [],
      parsed: ev.parsed || {},
      source_assertion: r.source_assertion || ev.source_assertion || null,
      evidence_strength: ev.evidence_strength || null,
      evidence_tier: ev.evidence_tier || null,
      policy_decision: ev.policy_decision || null,
      decision_source: ev.decision_source || null,
      ai_needed: ev.ai_needed === true,
      resolved_type: ev.resolved_type || r.candidate_type,
      typing_reason: ev.typing_reason || null,
      occurrence_count: ev.occurrence_count || 0,
      is_direct_source_observable: ev.is_direct_source_observable !== false,
      is_parser_derived_metadata: ev.is_parser_derived_metadata === true,
      derived_from: ev.derived_from || null,
      source_relation: ev.source_relation || null,
      document_has_authoritative_scope: ev.document_has_authoritative_scope === true,
      // Persisted provenance carried as stored (never re-derived or invented):
      // a rewrite of a reused row keeps the reading it was extracted under.
      artifact_kind: ev.artifact_kind || null,
      digest_kind: ev.digest_kind || undefined,
      digest_shape: ev.digest_shape || undefined,
      publisher_evidence: ev.publisher_evidence || undefined,
      ai_classification: ev.ai_classification || undefined,
      ai_decision_status: ev.ai_decision_status || undefined,
      ai_evidence_rejected: ev.ai_evidence_rejected || undefined,
      ai_role_suggestion: ev.ai_role_suggestion || null,
      canonical_rejection: ev.canonical_rejection || null,
      type_resolution: ev.type_resolution || null,
      scope_engine: ev.scope_engine || null,
      scope_engine_version: ev.scope_engine_version || null,
      section_tree_version: ev.section_tree_version || null,
      incomplete_url_prefix: ev.incomplete_url_prefix === true || undefined,
      reserved_address: ev.reserved_address === true || undefined,
      rfc_example: ev.rfc_example === true || undefined,
      non_actionable_local: ev.non_actionable_local === true || undefined,
      evidence: ev
    };
  });
}

export async function upsertEntity(pool, entity) {
  const normalized = normalizeEntityName(entity.name);
  const { rows } = await pool.query(
    `INSERT INTO threat_entities (portable_id, entity_type, name, normalized_name, description)
     VALUES ($1,$2,$3,$4,$5)
     ON CONFLICT (entity_type, normalized_name) DO UPDATE SET
       description = COALESCE(EXCLUDED.description, threat_entities.description),
       updated_at = NOW()
     RETURNING *`,
    [
      entity.portable_id || `entity--${crypto.randomUUID()}`,
      entity.entity_type,
      entity.name,
      normalized,
      entity.description || null
    ]
  );
  const row = rows[0];
  for (const alias of entity.aliases || []) {
    const na = normalizeEntityName(alias);
    if (!na) continue;
    await pool.query(
      `INSERT INTO threat_entity_aliases (entity_id, alias, normalized_alias)
       VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`,
      [row.id, alias, na]
    );
  }
  return row;
}

export async function linkReportEntity(pool, reportId, entityId, meta = {}) {
  await pool.query(
    `INSERT INTO threat_report_entities (report_id, entity_id, confidence, evidence_text, block_id, section, page_number)
     VALUES ($1,$2,$3,$4,$5,$6,$7)
     ON CONFLICT (report_id, entity_id) DO UPDATE SET
       confidence = COALESCE(EXCLUDED.confidence, threat_report_entities.confidence),
       evidence_text = COALESCE(EXCLUDED.evidence_text, threat_report_entities.evidence_text)`,
    [
      reportId,
      entityId,
      meta.confidence ?? null,
      meta.evidence_text || null,
      meta.block_id || null,
      meta.section || null,
      meta.page_number ?? null
    ]
  );
}

/** Entity links of one report with the entity name (grounding / refresh). */
export async function loadReportEntityLinks(pool, reportId) {
  const { rows } = await pool.query(
    `SELECT re.entity_id, e.entity_type, e.name
     FROM threat_report_entities re
     JOIN threat_entities e ON e.id = re.entity_id
     WHERE re.report_id = $1
     ORDER BY re.entity_id`,
    [reportId]
  );
  return rows;
}

/**
 * Unlink entities from ONE report, with that report's relationships that use
 * them. The global threat_entities rows (shared across reports) stay.
 * @returns {Promise<{ links_removed: number, relationships_removed: number }>}
 */
export async function removeReportEntityLinks(pool, reportId, entityIds) {
  const ids = (entityIds || []).map(Number).filter((n) => Number.isFinite(n) && n > 0);
  if (!ids.length) return { links_removed: 0, relationships_removed: 0 };
  const rel = await pool.query(
    `DELETE FROM threat_relationships
     WHERE report_id = $1
       AND (subject_entity_id = ANY($2::bigint[]) OR object_entity_id = ANY($2::bigint[]))`,
    [reportId, ids]
  );
  const links = await pool.query(
    `DELETE FROM threat_report_entities WHERE report_id = $1 AND entity_id = ANY($2::bigint[])`,
    [reportId, ids]
  );
  return { links_removed: links.rowCount || 0, relationships_removed: rel.rowCount || 0 };
}

export async function replaceRelationships(pool, reportId, relationships) {
  await pool.query(`DELETE FROM threat_relationships WHERE report_id = $1`, [reportId]);
  for (const r of relationships) {
    await pool.query(
      `INSERT INTO threat_relationships (
         portable_id, report_id, subject_kind, subject_entity_id, subject_candidate_id, subject_ioc_id, subject_portable_ref,
         relationship_type, object_kind, object_entity_id, object_candidate_id, object_ioc_id, object_portable_ref,
         role, confidence, evidence_text, section, page_number, block_id
       ) VALUES (
         $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19
       )`,
      [
        r.portable_id || `relationship--${crypto.randomUUID()}`,
        reportId,
        r.subject_kind,
        r.subject_entity_id ?? null,
        r.subject_candidate_id ?? null,
        r.subject_ioc_id ?? null,
        r.subject_portable_ref || null,
        r.relationship_type,
        r.object_kind,
        r.object_entity_id ?? null,
        r.object_candidate_id ?? null,
        r.object_ioc_id ?? null,
        r.object_portable_ref || null,
        r.role || null,
        r.confidence ?? null,
        r.evidence_text || null,
        r.section || null,
        r.page_number ?? null,
        r.block_id || null
      ]
    );
  }
}

export async function createJob(pool, { reportId, jobType, requestedBy, bullmqJobId, jobPayload }) {
  const { rows } = await pool.query(
    `INSERT INTO threat_library_jobs (report_id, job_type, status, stage, requested_by, bullmq_job_id, job_payload)
     VALUES ($1,$2,'queued','queued',$3::uuid,$4,COALESCE($5::jsonb, '{}'::jsonb))
     RETURNING *`,
    [
      reportId,
      jobType || 'analyze',
      requestedBy || null,
      bullmqJobId || null,
      jobPayload != null ? JSON.stringify(jobPayload) : null
    ]
  );
  return rows[0];
}

export async function updateJob(pool, jobId, patch) {
  const { rows } = await pool.query(
    `UPDATE threat_library_jobs SET
       status = COALESCE($2, status),
       stage = COALESCE($3, stage),
       -- The interruption count bounds crash recovery: a stage write must not reset it.
       progress = CASE WHEN $4::jsonb IS NULL THEN progress
         ELSE $4::jsonb || jsonb_strip_nulls(jsonb_build_object('worker_interruptions', progress->'worker_interruptions'))
       END,
       error_message = $5,
       bullmq_job_id = COALESCE($6, bullmq_job_id),
       started_at = CASE WHEN $2 = 'running' AND started_at IS NULL THEN NOW() ELSE started_at END,
       finished_at = CASE WHEN $2 IN ('completed','failed','cancelled') THEN NOW() ELSE finished_at END
     WHERE id = $1
     RETURNING *`,
    [
      jobId,
      patch.status ?? null,
      patch.stage ?? null,
      patch.progress ?? null,
      patch.error_message ?? null,
      patch.bullmq_job_id ?? null
    ]
  );
  return rows[0];
}

export async function loadReportSnapshot(pool, reportId) {
  const report = await getReportById(pool, reportId);
  if (!report) return null;
  const { rows: candidates } = await pool.query(
    `SELECT * FROM threat_report_candidates WHERE report_id = $1 ORDER BY id`,
    [reportId]
  );
  const { rows: entityLinks } = await pool.query(
    `SELECT e.*, re.confidence AS link_confidence, re.evidence_text AS link_evidence
     FROM threat_report_entities re
     JOIN threat_entities e ON e.id = re.entity_id
     WHERE re.report_id = $1
     ORDER BY e.entity_type, e.name`,
    [reportId]
  );
  const { rows: relationships } = await pool.query(
    `SELECT * FROM threat_relationships WHERE report_id = $1 ORDER BY id`,
    [reportId]
  );
  const { rows: artifacts } = await pool.query(
    `SELECT id, public_id, artifact_type, file_name, mime_type, size_bytes, sha256, requires_ocr, fetched_at, created_at, source_metadata
     FROM threat_report_artifacts WHERE report_id = $1 ORDER BY id`,
    [reportId]
  );
  const { rows: jobs } = await pool.query(
    `SELECT id, public_id, job_type, status, stage, progress, error_message, created_at, started_at, finished_at
     FROM threat_library_jobs WHERE report_id = $1 ORDER BY id DESC LIMIT 5`,
    [reportId]
  );
  return { report, candidates, entities: entityLinks, relationships, artifacts, jobs };
}

function matchedIocKey(observableType, id) {
  return `${String(observableType || '').toLowerCase()}\0${Number(id)}`;
}

/**
 * Public ids of the IOC records candidates are linked to (`matched_ioc_id`),
 * resolved by exact primary key (observable_type, id) — never by value — so a
 * UI link always points at the linked record. One query, no N+1. A candidate
 * whose record no longer exists simply resolves to null.
 * @returns {Promise<(candidate: object) => string|null>}
 */
export async function loadMatchedIocPublicIds(pool, candidates) {
  const refs = new Map();
  for (const c of Array.isArray(candidates) ? candidates : []) {
    if (c?.matched_ioc_id == null) continue;
    const type = String(c.matched_ioc_observable_type || c.candidate_type || '').toLowerCase();
    const id = Number(c.matched_ioc_id);
    if (!type || !Number.isSafeInteger(id)) continue;
    refs.set(matchedIocKey(type, id), { type, id });
  }
  const byKey = new Map();
  if (refs.size) {
    const list = [...refs.values()];
    const { rows } = await pool.query(
      `SELECT i.observable_type, i.id, i.public_id
         FROM ioc_items i
         JOIN unnest($1::text[], $2::bigint[]) AS m(observable_type, ioc_id)
           ON i.observable_type = m.observable_type AND i.id = m.ioc_id`,
      [list.map((r) => r.type), list.map((r) => r.id)]
    );
    for (const r of rows) byKey.set(matchedIocKey(r.observable_type, r.id), r.public_id || null);
  }
  return (c) => {
    if (c?.matched_ioc_id == null) return null;
    const type = c.matched_ioc_observable_type || c.candidate_type;
    return byKey.get(matchedIocKey(type, c.matched_ioc_id)) ?? null;
  };
}

/**
 * Soft-delete report + hard-delete owned TL rows via CASCADE; never deletes ioc_items.
 */
export async function deleteThreatReport(pool, reportId) {
  // Shared artifact lock: a backup holds it exclusively between the snapshot
  // that references this report's files and copying them, so files are never
  // removed out from under it. Files go only after the rows are committed.
  const client = typeof pool.connect === 'function' ? await pool.connect() : null;
  const db = client || pool;
  let locked = false;
  try {
    if (client) {
      await client.query('SELECT pg_advisory_lock_shared(hashtext($1)::bigint)', [THREAT_LIBRARY_ARTIFACT_LOCK]);
      locked = true;
      await client.query('BEGIN');
    }
    await db.query(
      `UPDATE threat_reports SET deleted_at = NOW(), updated_at = NOW() WHERE id = $1`,
      [reportId]
    );
    // Hard-delete children to free unique constraints; IOCs remain
    await db.query(`DELETE FROM threat_relationships WHERE report_id = $1`, [reportId]);
    await db.query(`DELETE FROM threat_report_entities WHERE report_id = $1`, [reportId]);
    await db.query(`DELETE FROM threat_report_candidates WHERE report_id = $1`, [reportId]);
    await db.query(`DELETE FROM threat_report_artifacts WHERE report_id = $1`, [reportId]);
    await db.query(`DELETE FROM threat_library_jobs WHERE report_id = $1`, [reportId]);
    // A deleted report gives up its source identity: the same article can be imported again.
    await db.query(`DELETE FROM threat_report_identity_keys WHERE report_id = $1`, [reportId]);
    if (client) await client.query('COMMIT');
    await deleteReportArtifacts(reportId);
  } catch (err) {
    if (client) await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    if (client) {
      if (locked) {
        await client
          .query('SELECT pg_advisory_unlock_shared(hashtext($1)::bigint)', [THREAT_LIBRARY_ARTIFACT_LOCK])
          .catch(() => {});
      }
      client.release();
    }
  }
}

export async function getThreatLibraryIocSourceId(pool) {
  const { rows } = await pool.query(
    `SELECT id FROM ioc_sources WHERE name = $1 AND archived_at IS NULL LIMIT 1`,
    [IOC_SOURCE_NAME]
  );
  return rows[0]?.id ? Number(rows[0].id) : null;
}

/**
 * IOC Threat Context for IOC detail page.
 *
 * `iocIds` may be a single id or an array. For file artifacts, callers pass every
 * proven exact-hash alias ioc_items id (md5/sha1/sha256 of the same artifact) so
 * Threat Library matches created against any alias remain visible from the
 * surviving canonical IOC. Claims are deduplicated by report_id (one claim per
 * report). Relationships are unioned across the identity set without inventing
 * cross-artifact links.
 *
 * @param {import('pg').Pool|import('pg').PoolClient} pool
 * @param {number|string|Array<number|string>} iocIds
 */
export async function getIocThreatContext(pool, iocIds) {
  const ids = [...new Set(
    (Array.isArray(iocIds) ? iocIds : [iocIds])
      .map((n) => Number(n))
      .filter((n) => Number.isFinite(n) && n > 0)
  )];
  if (!ids.length) {
    return { claims: [], relationships: [], entities: [] };
  }

  // Prefer a claim whose matched_ioc_id is the first requested id (usually the
  // canonical IOC the UI is viewing), then stronger hash types, then lower id.
  const { rows: candidates } = await pool.query(
    `SELECT DISTINCT ON (c.report_id)
            c.*, r.public_id AS report_public_id, r.title AS report_title,
            r.published_at, r.published_at_precision, r.published_at_source, r.published_at_raw,
            r.created_at AS report_created_at,
            r.tlp, r.source_name, r.source_url, r.source_type,
            r.summary AS report_summary
     FROM threat_report_candidates c
     JOIN threat_reports r ON r.id = c.report_id
     WHERE c.matched_ioc_id = ANY($1::bigint[]) AND r.deleted_at IS NULL
       AND r.superseded_by_report_id IS NULL
       AND r.import_status IN ('ready','imported','review_required')
     ORDER BY c.report_id,
              CASE WHEN c.matched_ioc_id = $2::bigint THEN 0 ELSE 1 END,
              CASE lower(c.candidate_type)
                WHEN 'sha256' THEN 0
                WHEN 'sha1' THEN 1
                WHEN 'md5' THEN 2
                ELSE 9
              END,
              c.id ASC`,
    [ids, ids[0]]
  );

  // Stable analyst ordering: newest publication first, then import date
  // (same as pre-alias path / publication-date provenance work).
  candidates.sort((a, b) => {
    const ap = a.published_at ? Date.parse(a.published_at) : NaN;
    const bp = b.published_at ? Date.parse(b.published_at) : NaN;
    const aOk = Number.isFinite(ap);
    const bOk = Number.isFinite(bp);
    if (aOk && bOk && ap !== bp) return bp - ap;
    if (aOk !== bOk) return aOk ? -1 : 1;
    const ac = a.report_created_at ? Date.parse(a.report_created_at) : NaN;
    const bc = b.report_created_at ? Date.parse(b.report_created_at) : NaN;
    const acOk = Number.isFinite(ac);
    const bcOk = Number.isFinite(bc);
    if (acOk && bcOk && ac !== bc) return bc - ac;
    if (acOk !== bcOk) return acOk ? -1 : 1;
    return Number(a.id) - Number(b.id);
  });

  const { rows: rels } = await pool.query(
    `SELECT tr.*, r.public_id AS report_public_id, r.title AS report_title, r.tlp,
            se.name AS subject_entity_name, se.entity_type AS subject_entity_type,
            oe.name AS object_entity_name, oe.entity_type AS object_entity_type
     FROM threat_relationships tr
     JOIN threat_reports r ON r.id = tr.report_id
     LEFT JOIN threat_entities se ON se.id = tr.subject_entity_id
     LEFT JOIN threat_entities oe ON oe.id = tr.object_entity_id
     WHERE r.deleted_at IS NULL AND r.superseded_by_report_id IS NULL
       AND (tr.subject_ioc_id = ANY($1::bigint[]) OR tr.object_ioc_id = ANY($1::bigint[])
            OR tr.subject_candidate_id IN (SELECT id FROM threat_report_candidates WHERE matched_ioc_id = ANY($1::bigint[]))
            OR tr.object_candidate_id IN (SELECT id FROM threat_report_candidates WHERE matched_ioc_id = ANY($1::bigint[])))
     ORDER BY tr.created_at DESC
     LIMIT 100`,
    [ids]
  );

  // Report-level entities for every report that carries a claim: ONE batched
  // read keyed by report id (same join/order as loadReportSnapshot), skipped
  // when there are no claims. These are co-mentions in the report, not IOC
  // relationships — the serializer keeps them under the report, never under
  // relationships.
  const reportIds = [...new Set(candidates.map((c) => Number(c.report_id)).filter(Number.isFinite))];
  let entityRows = [];
  if (reportIds.length > 0) {
    const { rows } = await pool.query(
      `SELECT re.report_id, e.public_id, e.entity_type, e.name, e.description,
              re.confidence AS link_confidence
       FROM threat_report_entities re
       JOIN threat_entities e ON e.id = re.entity_id
       WHERE re.report_id = ANY($1::bigint[])
       ORDER BY re.report_id, e.entity_type, e.name`,
      [reportIds]
    );
    entityRows = rows;
  }

  return { claims: candidates, relationships: rels, entities: entityRows };
}
