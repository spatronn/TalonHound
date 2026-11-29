/**
 * Threat Library HTTP routes.
 */

import { loadLinkedIocSourceSummary, withLinkedSourceQuality } from '../lib/threatLibrary/iocSources/linkedSourceStatus.js';
import { loadSourceDiscoveryLedger } from '../lib/threatLibrary/iocSources/discoveryLedger.js';
import { loadObligationSnapshot, reportStatusAxes } from '../lib/threatLibrary/reportQualityStatus.js';
import multer from 'multer';
import { isAdminRole, requireRole, ROLES } from '../lib/rbac.js';
import { compareReferenceRunToCurrent, listExtractionRuns } from '../lib/threatLibrary/extractionRuns.js';
import { AUDIT_ACTION, AUDIT_ENTITY, AUDIT_SEVERITY, AUDIT_STATUS } from '../lib/auditConstants.js';
import {
  buildDeleteAuditEvent,
  buildImportAuditEvent,
  buildImportFailedAuditEvent,
  buildSourceUrlAuditEvent,
  buildTlpAuditEvent,
  buildReportTagAuditEvent,
  buildThibExportAuditEvent,
  reportAuditEntity,
  reportAuditSnapshot,
  initiatedBy,
  safeErrorCategory
} from '../lib/threatLibrary/audit.js';
import { registerRouteModule } from '../lib/routeRegistry.js';
import { PDF_MAX_BYTES, THIB_MAX_BYTES, normalizeTlp, TLP_DISPLAY, TLP_VALUES } from '../lib/threatLibrary/constants.js';
import { isValidTlp } from '../lib/threatLibrary/tlpPolicy.js';
import { serializePublicationDate } from '../lib/threatLibrary/publicationDate.js';
import { storedExtractionQuality } from '../lib/threatLibrary/extractionQuality.js';
import {
  URL_IMPORT_OUTCOMES,
  importThreatLibraryUrl,
  scheduleThreatLibraryAnalysis
} from '../lib/threatLibrary/urlImportService.js';
import { validatePdfBuffer, isAcceptablePdfUploadMeta } from '../lib/threatLibrary/pdfIngest.js';
import { maskAiSettingsForClient } from '../lib/threatLibrary/ai/providers.js';
import { exportThibBundle, validateThibBundle, previewThibImport } from '../lib/threatLibrary/thib/codec.js';
import { importThibBundle } from '../lib/threatLibrary/thibImport.js';
import { applyCandidateReviewActions, finalizeReport, reopenReport } from '../lib/threatLibrary/reviewService.js';
import { publicPromoteEligibility } from '../lib/threatLibrary/promotion.js';
import { REPORT_FINALIZED_CODE, isFinalizedReport } from '../lib/threatLibrary/reportLifecycleLock.js';

/** Source-action errors that are state conflicts, not server faults. */
const SOURCE_CONFLICT_CODES = new Set(['invalid_source_transition', 'source_dismissed', REPORT_FINALIZED_CODE]);

/** A resolved (extracted / dismissed) source would reopen on a finalized report. */
function reopensResolvedSource(report, source) {
  return isFinalizedReport(report) && ['extracted', 'dismissed'].includes(String(source?.lifecycle_status || ''));
}

function finalizedReportConflict(res) {
  return res.status(409).json({
    message: 'The report is finalized. Reopen it for review before inspecting or extracting its IOC Sources again.',
    code: REPORT_FINALIZED_CODE
  });
}
import { storeArtifactBuffer } from '../lib/threatLibrary/artifactStore.js';
import {
  AnalysisConcurrencySettingError,
  cancelUnclaimedAnalysisJobs,
  dispatchQueuedThreatLibraryAnalyses,
  enqueueClaimedThreatLibraryJob,
  queueThreatLibraryAnalysis,
  restoreStatusForCancelledJobs
} from '../lib/threatLibrary/analysisConcurrency.js';
import { createExclusivePipelineJob, expediteDelayedJob } from '../lib/threatLibrary/analysisConcurrency.js';
import {
  createManualIocSource,
  getIocSourceByPublicId,
  listIocSourcesForReport,
  listSourceFiles,
  loadCandidateSourceLinks,
  publicIocSource,
  setSelectedSourceFiles,
  summarizeIocSources,
  transitionSource
} from '../lib/threatLibrary/iocSources/store.js';
import {
  approveLinkedIocSource,
  dismissLinkedIocSource
} from '../lib/threatLibrary/iocSources/analystActions.js';
import { validateIocSourceUrl } from '../lib/threatLibrary/iocSources/fetchSafe.js';
import { assessIocSourceDestination } from '../lib/threatLibrary/iocSources/destinationIntel.js';
import { IOC_SOURCE_JOB_MODES } from '../lib/threatLibrary/iocSources/constants.js';
import {
  getAiSettings,
  updateAiSettings,
  clearAiApiKey,
  createThreatReport,
  listThreatReports,
  getReportByPublicId,
  loadReportSnapshot,
  loadMatchedIocPublicIds,
  deleteThreatReport,
  createJob,
  updateJob,
  insertArtifact,
  requestAnalysisCancel,
  updateReportStatus,
  countReportCandidates,
  attachReportCounts,
  updateReportSourceUrl,
  updateReportTlp,
  claimReportForMaintenance,
  restoreReportStatus
} from '../lib/threatLibrary/store.js';
import { loadReportIdentitySummary, supersededReportConflict } from '../lib/threatLibrary/reportSupersession.js';
import {
  THREAT_LIBRARY_JOB_MODES,
  MAINTENANCE_ALLOWED_STATUSES,
  evaluateMaintenanceAction
} from '../lib/threatLibrary/jobModes.js';
import { previewExtractionRefresh } from '../lib/threatLibrary/extractionRefresh.js';
import {
  REFRESH_GUARD_THRESHOLDS,
  REFRESH_MEMBERSHIP_POLICIES
} from '../lib/threatLibrary/refreshMembershipGuard.js';
import { parseRequiredReason } from '../lib/reasonValidation.js';
import { loadIocThreatContext } from '../lib/threatLibrary/iocThreatContext.js';
import {
  loadReportTags,
  loadReportTagsByReportIds,
  findEnabledTag,
  addReportTag,
  removeReportTag,
  countReportTagInheritingIocs
} from '../lib/threatLibrary/reportTags.js';
import {
  reportTagInheritanceEligibleSql,
  loadInheritedReportTagRows,
  groupInheritedTagsBySeed
} from '../lib/threatLibrary/reportTagInheritance.js';
import { resolveArtifactScopedIocIds } from '../lib/fileArtifacts/read.js';
import { validateReportSourceUrl } from '../lib/threatLibrary/sourceUrl.js';
import { parseReportListPageSize } from '../lib/threatLibrary/reportListQuery.js';
import {
  IMPORT_DUPLICATE_MESSAGES,
  claimReportImport
} from '../lib/threatLibrary/importIdentity.js';
import { resolveReportPhase, resolveCandidateState } from '../lib/threatLibrary/reportPhase.js';
import { defaultTimeoutsForProvider } from '../lib/threatLibrary/ai/timeouts.js';
import {
  isActiveAnalysisStatus,
  isOrphanedActiveAnalysis,
  resolveRetryStartStatus,
  buildRetryProgress
} from '../lib/threatLibrary/retryState.js';

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: Math.max(PDF_MAX_BYTES, THIB_MAX_BYTES), files: 1 }
});

/**
 * Compact provenance for the review UI (occurrence list capped; no raw DB ids).
 * @param {object|null} evidence
 */
export function publicCandidateEvidence(evidence) {
  if (!evidence || typeof evidence !== 'object') return null;
  const occurrences = Array.isArray(evidence.occurrences) ? evidence.occurrences.slice(0, 12) : [];
  return {
    source_assertion: evidence.source_assertion || null,
    evidence_strength: evidence.evidence_strength || null,
    evidence_tier: evidence.evidence_tier || null,
    policy_decision: evidence.policy_decision || null,
    decision_source: evidence.decision_source || null,
    membership_outcome: evidence.membership_outcome || null,
    membership_decision: evidence.membership_decision || null,
    source_relation: evidence.source_relation || null,
    ai_needed: evidence.ai_needed === true,
    is_direct_source_observable: evidence.is_direct_source_observable !== false,
    is_parser_derived_metadata: evidence.is_parser_derived_metadata === true,
    document_has_authoritative_scope: evidence.document_has_authoritative_scope === true,
    derived_from: evidence.derived_from || null,
    occurrence_count: evidence.occurrence_count ?? occurrences.length,
    zones: Array.isArray(evidence.zones) ? evidence.zones : [],
    parsed: evidence.parsed && typeof evidence.parsed === 'object' ? evidence.parsed : {},
    table_rows: (Array.isArray(evidence.table_rows) ? evidence.table_rows : []).slice(0, 6).map((r) => ({
      table_id: r.table_id || null,
      page: r.page ?? null,
      row_index: r.row_index ?? null,
      declared_type: r.declared_type || null,
      type_cell: r.type_cell || null,
      raw_value: r.raw_value || null,
      description: r.description || null,
      explicit: r.explicit === true,
      related_values: Array.isArray(r.related_values) ? r.related_values : []
    })),
    occurrences: occurrences.map((o) => ({
      block_id: o.block_id || null,
      page: o.page ?? null,
      zone: o.zone || null,
      section_heading: o.section_heading || null,
      form: o.form || null,
      port: o.port ?? null,
      table_row: o.table_row ?? null,
      surrounding_text: o.surrounding_text || null,
      // Indicators membership reads the occurrence's assertion, not its zone.
      occurrence_kind: o.occurrence_kind || null,
      asserted: o.asserted === true,
      source_relation: o.source_relation || null,
      relation_marker: o.relation_marker || null
    }))
  };
}

/**
 * Refresh extraction membership policy from a request body. The default is
 * `protect` (material Indicator losses block the refresh). `accept` is an
 * explicit, reasoned acceptance carried in the job dispatch and recorded in
 * the refresh audit event.
 * @param {object} body
 * @param {string|null} requestedBy actor public id
 * @returns {{ ok: true, policy: object|null } | { ok: false, message: string }}
 */
export function parseRefreshMembershipPolicy(body, requestedBy) {
  const raw = body?.membership_changes;
  if (raw == null || raw === '' || raw === REFRESH_MEMBERSHIP_POLICIES.PROTECT) return { ok: true, policy: null };
  if (raw !== REFRESH_MEMBERSHIP_POLICIES.ACCEPT) {
    return { ok: false, message: "membership_changes must be 'protect' or 'accept'" };
  }
  const reason = parseRequiredReason(body?.reason, {
    field: 'reason',
    minLength: REFRESH_GUARD_THRESHOLDS.acceptanceReasonMinChars,
    maxLength: 2000
  });
  if (!reason.ok) return { ok: false, message: reason.message };
  // The acceptance is bound to the preview the analyst reviewed; the worker
  // re-evaluates the guard and refuses it when the losses no longer match.
  const fingerprint = String(body?.preview_fingerprint || '');
  if (!/^[a-f0-9]{64}$/.test(fingerprint)) {
    return { ok: false, message: 'preview_fingerprint (from GET …/refresh-extraction/preview) is required to accept membership changes' };
  }
  return {
    ok: true,
    policy: {
      mode: REFRESH_MEMBERSHIP_POLICIES.ACCEPT,
      reason: reason.reason,
      preview_fingerprint: fingerprint,
      requested_by: requestedBy || null,
      requested_at: new Date().toISOString()
    }
  };
}

function publicReport(row) {
  if (!row) return null;
  return {
    id: row.public_id,
    title: row.title,
    source_type: row.source_type,
    source_name: row.source_name,
    source_url: row.source_url,
    source_file_name: row.source_file_name,
    source_sha256: row.source_sha256,
    // published_at = original publication instant (or 00:00 UTC of the stated
    // day when precision is 'date'); published_date = calendar day as the
    // source stated it. created_at (Imported) is a separate concept.
    ...serializePublicationDate(row),
    language: row.language,
    tlp: row.tlp,
    tlp_display: TLP_DISPLAY[row.tlp] || `TLP:${String(row.tlp || '').toUpperCase()}`,
    // Provenance of the effective TLP: explicit (document marking) / default / manual.
    tlp_source: row.tlp_source || 'default',
    confidence: row.confidence,
    report_type: row.report_type,
    summary: row.summary,
    import_status: row.import_status,
    analysis_status: row.analysis_status,
    failure_stage: row.failure_stage,
    failure_reason: row.failure_reason,
    failure_code: row.failure_code || null,
    failure_details: row.failure_details || {},
    analysis_progress: row.analysis_progress || {},
    // Read-only extraction quality warnings (extractionQuality.js); null until
    // the report is imported or refreshed under tl-quality-v1.
    extraction_quality: storedExtractionQuality(row),
    candidate_summary: row.candidate_summary || {},
    // Presentation phase derived from analysis_status (single source of truth).
    review_phase: resolveReportPhase(row),
    candidate_state: resolveCandidateState(row),
    indicator_count: row.indicator_count,
    // Raw persisted rows (All) vs. original Indicators membership vs. Context Only.
    raw_candidate_count: row.indicator_count ?? null,
    review_candidate_count: row.review_candidate_count ?? null,
    // Alias: original-document Indicators (MODE A/B publisher set). MCP counts.indicators.
    original_indicator_count: row.review_candidate_count ?? null,
    // Canonical inventory for UI list/tab badges (original ∪ linked-source Indicators).
    total_unique_indicator_count: row.total_unique_indicator_count ?? row.review_candidate_count ?? null,
    linked_only_indicator_count: row.linked_only_indicator_count ?? 0,
    context_only_count: row.context_only_count ?? null,
    // Union Indicators with a matched global IOC (never exceeds total_unique).
    matched_count: row.matched_count,
    // Effective Indicator review progress over the same union (tl-review-progress-v1):
    // per-IOC analyst decision, linked-only rows additionally need an accepted source.
    review_progress: row.review_progress ?? null,
    entity_count: row.entity_count,
    ioc_source_summary: row.ioc_source_summary || undefined,
    created_at: row.created_at,
    updated_at: row.updated_at,
    finalized_at: row.finalized_at,
    // Analyst-managed report tags (campaign/threat context), present when loaded.
    ...(Array.isArray(row.tags) ? { tags: row.tags } : {}),
    // Logical article identity: a superseded duplicate names its primary; a
    // primary lists the URL variants (superseded reports) it groups.
    superseded_by: row.identity_summary?.superseded_by ?? null,
    source_variants: row.identity_summary?.source_variants ?? []
  };
}

/**
 * @param {import('express').Express} app
 * @param {import('pg').Pool} pool
 * @param {{ auditLog: Function, auditSuccess: Function, auditFailure?: Function, resolveActor?: Function }} audit
 * @param {{ threatLibraryQueue?: import('bullmq').Queue }} deps
 */
export function registerThreatLibraryRoutes(app, pool, audit, deps = {}) {
  registerRouteModule('threat_library');

  const queue = deps.threatLibraryQueue || null;

  // A superseded report (duplicate of another report of the same article) is
  // read-only: every analyst write targets its primary. Reads stay available
  // so existing links and provenance keep resolving.
  app.use('/api/threat-library/reports/:publicId', async (req, res, next) => {
    if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(req.params.publicId || ''))) return next();
    try {
      const report = await getReportByPublicId(pool, req.params.publicId);
      const conflict = report ? await supersededReportConflict(pool, report) : null;
      if (!conflict) return next();
      return res.status(409).json({ message: conflict.message, code: conflict.code, primary_report_id: conflict.primary_report_id });
    } catch (err) {
      return next(err);
    }
  });

  /**
   * Session principal with its persisted public id. Interactive sessions only
   * carry the numeric user id, so this is what stamps created_by /
   * requested_by and what the service layer receives as the initiating user.
   */
  async function actorOf(req) {
    if (typeof audit?.resolveActor === 'function') {
      const actor = await audit.resolveActor(req);
      if (actor) return actor;
    }
    return req.user || null;
  }

  /**
   * Persisted users.public_id of the initiating principal. resolveActor()
   * returns it as `publicId`; reading `public_id` left IOC Source
   * approved_by / dismissed_by / requested_by NULL even though the audit row
   * named the analyst.
   */
  function actorPublicId(actor) {
    return actor?.publicId || actor?.public_id || null;
  }

  async function writeAudit(req, event) {
    if (typeof audit?.auditLog !== 'function') return;
    await audit.auditLog({ req, ...event });
  }

  /** Counts + analyst report tags for report responses (one extra small query). */
  async function reportWithDetail(row) {
    if (!row) return row;
    const counted = await attachReportCounts(pool, row);
    let ioc_source_summary;
    try {
      ioc_source_summary = await summarizeIocSources(pool, row.id);
    } catch {
      ioc_source_summary = { total: 0, discovered_pending: 0, attached: 0, extracted: 0, failed: 0 };
    }
    let identity_summary = null;
    try {
      identity_summary = await loadReportIdentitySummary(pool, row);
    } catch {
      identity_summary = null; // informational
    }
    return { ...counted, tags: await loadReportTags(pool, row.id), ioc_source_summary, identity_summary };
  }

  async function queueIocSourceJob(report, source, jobType, actor, dispatchExtra = {}) {
    return queueThreatLibraryAnalysis(pool, queue, {
      reportId: report.id,
      jobType,
      requestedBy: actorPublicId(actor),
      jobPayload: { source_public_id: source.public_id },
      createJob,
      dispatch: {
        jobType,
        jobPayload: { source_public_id: source.public_id },
        ...dispatchExtra
      }
    });
  }

  /**
   * Persist the job as queued, then claim up to the configured AI concurrency
   * slots. Import HTTP returns without waiting for a slot.
   */
  async function scheduleAnalysis(reportId, jobRow, extra = {}, progress = null) {
    return scheduleThreatLibraryAnalysis(pool, queue, jobRow, extra, progress);
  }

  async function dispatchQueuedAnalyses() {
    if (!queue) return { claimed: [], occupied: 0, limit: 0, available: 0 };
    return dispatchQueuedThreatLibraryAnalyses(pool, {
      enqueue: (job) => enqueueClaimedThreatLibraryJob(queue, job)
    });
  }

  /**
   * Duplicate URL / PDF import: an expected no-op (200), not a failure. The
   * existing report is returned so the client can link to it; nothing was
   * created, fetched, extracted or queued.
   * @param {object} existing threat_reports row
   * @param {'url'|'sha256'} reason
   */
  async function duplicateImportBody(existing, reason) {
    return {
      already_imported: true,
      duplicate_reason: reason,
      message: IMPORT_DUPLICATE_MESSAGES[reason],
      report: publicReport(await reportWithDetail(existing))
    };
  }

  // --- AI settings (admin) ---
  app.get('/api/threat-library/ai-settings', requireRole(ROLES.ADMIN), async (_req, res) => {
    try {
      const settings = await getAiSettings(pool);
      let inferenceCapacity = null;
      try {
        const { describeInferenceCapacity } = await import('../lib/threatLibrary/ai/capacityRecovery.js');
        const { getInferenceScheduler } = await import('../lib/threatLibrary/ai/inferenceScheduler.js');
        inferenceCapacity = await describeInferenceCapacity(settings, deps.inferenceScheduler || getInferenceScheduler(pool));
      } catch {
        inferenceCapacity = null; // status is informational
      }
      return res.json({ settings: maskAiSettingsForClient(settings), inference_capacity: inferenceCapacity });
    } catch (err) {
      return res.status(500).json({ message: 'Failed to load AI settings', detail: err.message });
    }
  });

  app.put('/api/threat-library/ai-settings', requireRole(ROLES.ADMIN), async (req, res) => {
    try {
      const body = req.body || {};
      if (body.enabled === true && body.privacy_ack !== true) {
        const current = await getAiSettings(pool);
        if (!current?.privacy_ack_at && ['openai', 'anthropic', 'openai_compatible'].includes(body.provider || current?.provider)) {
          if ((body.provider || current?.provider) !== 'ollama') {
            return res.status(400).json({
              message:
                'Acknowledge that report content may be sent to the configured external AI provider before enabling.'
            });
          }
        }
      }
      // When switching provider without explicit timeouts, apply provider-appropriate defaults.
      if (body.provider && body.inactivity_timeout_ms == null && body.first_token_timeout_ms == null) {
        const defaults = defaultTimeoutsForProvider(body.provider);
        body.connection_timeout_ms = body.connection_timeout_ms ?? defaults.connection_timeout_ms;
        body.first_token_timeout_ms = body.first_token_timeout_ms ?? defaults.first_token_timeout_ms;
        body.inactivity_timeout_ms = body.inactivity_timeout_ms ?? defaults.inactivity_timeout_ms;
        body.total_analysis_timeout_ms = body.total_analysis_timeout_ms ?? defaults.total_analysis_timeout_ms;
        body.timeout_ms = body.timeout_ms ?? defaults.inactivity_timeout_ms;
      }
      const actor = await actorOf(req);
      const updated = await updateAiSettings(pool, body, actor?.publicId);
      await audit.auditSuccess({
        req,
        action: AUDIT_ACTION.THREAT_LIBRARY_AI_SETTINGS_UPDATED,
        entityType: AUDIT_ENTITY.SYSTEM,
        entityDisplay: 'Threat Library AI settings',
        severity: AUDIT_SEVERITY.WARNING,
        after: {
          enabled: updated.enabled,
          provider: updated.provider,
          model: updated.model,
          api_key_updated: Boolean(body.api_key),
          inactivity_timeout_ms: updated.inactivity_timeout_ms,
          total_analysis_timeout_ms: updated.total_analysis_timeout_ms,
          max_concurrent_report_analyses: updated.max_concurrent_report_analyses,
          max_concurrent_ai_requests: updated.max_concurrent_ai_requests,
          capacity_wait_timeout_ms: updated.capacity_wait_timeout_ms,
          provider_execution_timeout_ms: updated.provider_execution_timeout_ms,
          auto_retry_max_attempts: updated.auto_retry_max_attempts
        }
      });
      // Increasing the limit must start queued reports without a restart.
      // Decreasing never cancels in-flight analyses; dispatch simply claims 0.
      try {
        await dispatchQueuedAnalyses();
      } catch (dispatchErr) {
        // Settings are already persisted; the worker safety net will claim next.
      }
      return res.json({ settings: maskAiSettingsForClient(updated) });
    } catch (err) {
      if (err instanceof AnalysisConcurrencySettingError || String(err.code || '').startsWith('invalid_')) {
        return res.status(400).json({ message: err.message, code: err.code });
      }
      return res.status(500).json({ message: 'Failed to update AI settings', detail: err.message });
    }
  });

  app.delete('/api/threat-library/ai-settings/api-key', requireRole(ROLES.ADMIN), async (req, res) => {
    try {
      const actor = await actorOf(req);
      const updated = await clearAiApiKey(pool, actor?.publicId);
      return res.json({ settings: maskAiSettingsForClient(updated) });
    } catch (err) {
      return res.status(500).json({ message: 'Failed to clear API key', detail: err.message });
    }
  });

  // Operator recovery for quarantined AI capacity: a slot whose cancelled
  // request was never confirmed finished on the provider is held (fail-closed)
  // until a probe succeeds. An admin who has verified the provider is idle
  // (e.g. restarted Ollama) can release it explicitly; audited.
  app.post('/api/threat-library/ai-settings/release-quarantined-capacity', requireRole(ROLES.ADMIN), async (req, res) => {
    try {
      if (req.body?.confirm !== true) {
        return res.status(400).json({
          message: 'Confirm that the AI provider is idle (no request still running) before releasing quarantined capacity.',
          code: 'confirmation_required'
        });
      }
      const settings = await getAiSettings(pool);
      const { releaseQuarantinedCapacity } = await import('../lib/threatLibrary/ai/capacityRecovery.js');
      const { getInferenceScheduler } = await import('../lib/threatLibrary/ai/inferenceScheduler.js');
      const result = await releaseQuarantinedCapacity(settings, deps.inferenceScheduler || getInferenceScheduler(pool));
      await audit.auditSuccess({
        req,
        action: AUDIT_ACTION.THREAT_LIBRARY_AI_CAPACITY_RELEASED,
        entityType: AUDIT_ENTITY.SYSTEM,
        entityDisplay: 'Threat Library AI capacity',
        severity: AUDIT_SEVERITY.WARNING,
        after: { released: result.released, resource: result.resource_key }
      });
      try {
        await dispatchQueuedAnalyses();
      } catch {
        // the worker safety net dispatches next
      }
      return res.json({ released: result.released });
    } catch (err) {
      return res.status(500).json({ message: 'Failed to release quarantined AI capacity', detail: err.message });
    }
  });

  app.post('/api/threat-library/ai-settings/probe', requireRole(ROLES.ADMIN), async (req, res) => {
    try {
      const settings = await getAiSettings(pool);
      const { probeAiProvider } = await import('../lib/threatLibrary/ai/probe.js');
      const { getInferenceScheduler } = await import('../lib/threatLibrary/ai/inferenceScheduler.js');
      const result = await probeAiProvider(settings, { scheduler: deps.inferenceScheduler || getInferenceScheduler(pool) });
      await pool.query(
        `UPDATE threat_library_ai_settings
         SET last_probe_at = NOW(), last_probe_ok = $2, last_probe_detail = $3::jsonb, updated_at = NOW()
         WHERE id = 1`,
        [result.ok === true, JSON.stringify({
          ok: result.ok,
          elapsed_ms: result.elapsed_ms,
          error: result.error,
          details: result.details,
          schema_version: result.schema_version
        })]
      );
      return res.json({ probe: result });
    } catch (err) {
      return res.status(400).json({
        message: err.message || 'Provider probe failed',
        code: err.code || 'probe_failed'
      });
    }
  });

  // --- List / detail ---
  app.get('/api/threat-library/reports', async (req, res) => {
    try {
      const result = await listThreatReports(pool, {
        // Only the UI page sizes (25 / 50) are served; anything else -> 25.
        limit: parseReportListPageSize(req.query.limit),
        offset: req.query.offset,
        // Library navigation search over stored report metadata only.
        search: req.query.search,
        sort: req.query.sort,
        order: req.query.order,
        // Whitelisted filters (status = report phase, tlp, source type, imported window).
        status: req.query.status,
        tlp: req.query.tlp,
        source: req.query.source,
        imported: req.query.imported,
        tag: req.query.tag,
        publisher: req.query.publisher,
        entity: req.query.entity,
        entity_type: req.query.entity_type,
        imported_from: req.query.imported_from,
        imported_to: req.query.imported_to,
        published_from: req.query.published_from,
        published_to: req.query.published_to,
        finalized_from: req.query.finalized_from,
        finalized_to: req.query.finalized_to
      });
      const tagsByReport = await loadReportTagsByReportIds(pool, result.items.map((r) => r.id));
      return res.json({
        items: result.items.map((r) => publicReport({ ...r, tags: tagsByReport.get(Number(r.id)) || [] })),
        total: result.total,
        // Status-tab counts over the filtered set without the status filter.
        phase_counts: result.phase_counts,
        filters: result.filters,
        limit: result.limit,
        offset: result.offset
      });
    } catch (err) {
      return res.status(500).json({ message: 'Failed to list reports', detail: err.message });
    }
  });

  app.get('/api/threat-library/reports/:publicId', async (req, res) => {
    try {
      const report = await getReportByPublicId(pool, req.params.publicId);
      if (!report) return res.status(404).json({ message: 'Report not found' });
      const snap = await loadReportSnapshot(pool, report.id);
      const matchedIocPublicId = await loadMatchedIocPublicIds(pool, snap.candidates);
      let sourceLinksByCandidate = new Map();
      try {
        sourceLinksByCandidate = await loadCandidateSourceLinks(pool, report.id);
      } catch {
        sourceLinksByCandidate = new Map();
      }
      const reportBody = publicReport(await reportWithDetail(snap.report));
      try {
        // Publisher-declared IOC packs not yet extracted leave Linked / Union
        // incomplete: overlay the gap on the stored quality record (read-only).
        const linkedSources = await loadLinkedIocSourceSummary(pool, report.id);
        reportBody.linked_ioc_sources = linkedSources;
        reportBody.extraction_quality = withLinkedSourceQuality(reportBody.extraction_quality, linkedSources);
        reportBody.package_coverage = linkedSources.package_coverage || null;
        reportBody.status_axes = reportStatusAxes(await loadObligationSnapshot(pool, snap.report, { candidates: snap.candidates }));
      } catch {
        /* non-fatal: detail still renders without the overlay */
      }
      return res.json({
        report: reportBody,
        candidates: snap.candidates.map((c) => ({
          id: c.id,
          public_id: c.public_id,
          candidate_type: c.candidate_type,
          original_value: c.original_value,
          normalized_value: c.normalized_value,
          assessment: c.assessment,
          role: c.role,
          confidence: c.confidence,
          evidence_text: c.evidence_text,
          section: c.section,
          block_id: c.block_id,
          page_number: c.page_number,
          review_status: c.review_status === 'created_ioc' ? 'approved' : c.review_status,
          match_state: c.match_state,
          matched_ioc_id: c.matched_ioc_id,
          matched_ioc_observable_type: c.matched_ioc_observable_type,
          // Linked IOC record's public id (exact PK lookup); null when unknown.
          matched_ioc_public_id: matchedIocPublicId(c),
          promotion_outcome: c.promotion_outcome || (c.review_status === 'created_ioc' ? 'created' : null),
          promotion_detail: c.promotion_detail || null,
          promoted_at: c.promoted_at || null,
          is_ioc: c.is_ioc !== false,
          source_assertion: c.source_assertion || c.evidence?.source_assertion || null,
          has_original_document_occurrence: c.has_original_document_occurrence !== false,
          sources: sourceLinksByCandidate.get(c.id) || [],
          document_has_authoritative_scope: c.document_has_authoritative_scope === true
            || c.evidence?.document_has_authoritative_scope === true,
          // Backend promotion decision. The review UI enables Promote only when
          // promotable is true; it does not re-derive the gate.
          promote_eligibility: publicPromoteEligibility(c),
          evidence: publicCandidateEvidence(c.evidence)
        })),
        entities: snap.entities.map((e) => ({
          id: e.public_id,
          entity_type: e.entity_type,
          name: e.name,
          description: e.description,
          confidence: e.link_confidence,
          evidence_text: e.link_evidence
        })),
        relationships: snap.relationships,
        artifacts: snap.artifacts,
        jobs: snap.jobs,
        // Omit full canonical_document by default size; include block count
        document_meta: snap.report.canonical_document
          ? {
              title: snap.report.canonical_document.title,
              language: snap.report.canonical_document.language,
              block_count: (snap.report.canonical_document.blocks || []).length
            }
          : null
      });
    } catch (err) {
      return res.status(500).json({ message: 'Failed to load report', detail: err.message });
    }
  });

  app.get('/api/threat-library/reports/:publicId/status', async (req, res) => {
    try {
      const report = await getReportByPublicId(pool, req.params.publicId);
      if (!report) return res.status(404).json({ message: 'Report not found' });
      const { rows: jobs } = await pool.query(
        `SELECT public_id, job_type, status, stage, progress, error_message, created_at, finished_at
         FROM threat_library_jobs WHERE report_id = $1 ORDER BY id DESC LIMIT 1`,
        [report.id]
      );
      return res.json({
        report: publicReport(await reportWithDetail(report)),
        job: jobs[0] || null
      });
    } catch (err) {
      return res.status(500).json({ message: 'Failed to load status', detail: err.message });
    }
  });

  // Immutable extraction history (read-only).
  app.get('/api/threat-library/reports/:publicId/extraction-runs', async (req, res) => {
    try {
      const report = await getReportByPublicId(pool, req.params.publicId);
      if (!report) return res.status(404).json({ message: 'Report not found' });
      const runs = await listExtractionRuns(pool, report.id);
      return res.json({ runs, comparison: await compareReferenceRunToCurrent(pool, report.id) });
    } catch (err) {
      return res.status(500).json({ message: 'Failed to load extraction runs', detail: err.message });
    }
  });

  // --- URL import ---
  app.post('/api/threat-library/import/url', requireRole(ROLES.ADMIN, ROLES.ANALYST), async (req, res) => {
    try {
      // Shared with the MCP tool threat_library_import_url (same policy,
      // duplicate identity, report/job rows, dispatch and audit events).
      const result = await importThreatLibraryUrl(
        { pool, queue, writeAudit: (event) => writeAudit(req, event), resolveActor: () => actorOf(req) },
        { url: req.body?.url, tlp: req.body?.tlp, principal: req.user }
      );
      if (result.outcome === URL_IMPORT_OUTCOMES.INVALID_URL) return res.status(400).json({ message: result.message });
      if (result.outcome === URL_IMPORT_OUTCOMES.ALREADY_IMPORTED) {
        return res.status(200).json(await duplicateImportBody(result.report, result.duplicateReason));
      }
      return res.status(202).json({ already_imported: false, report: publicReport(result.report), job_id: result.job.public_id });
    } catch (err) {
      return res.status(500).json({ message: 'URL import failed', detail: err.message });
    }
  });

  // --- PDF import ---
  app.post(
    '/api/threat-library/import/pdf',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    (req, res, next) => {
      upload.single('file')(req, res, (err) => {
        if (!err) return next();
        if (err instanceof multer.MulterError) {
          if (err.code === 'LIMIT_FILE_SIZE') {
            return res.status(413).json({
              message: `PDF exceeds maximum size (${PDF_MAX_BYTES} bytes)`,
              code: 'pdf_too_large'
            });
          }
          return res.status(400).json({
            message: 'PDF upload failed',
            code: 'pdf_upload_failed',
            detail: err.code
          });
        }
        return res.status(400).json({
          message: 'PDF upload failed',
          code: 'pdf_upload_failed'
        });
      });
    },
    async (req, res) => {
      try {
        const file = req.file;
        if (!file?.buffer) {
          return res.status(400).json({
            message: 'PDF file is required. Ensure the upload uses multipart field name "file".',
            code: 'pdf_upload_failed'
          });
        }
        if (!isAcceptablePdfUploadMeta(file.mimetype, file.originalname)) {
          return res.status(400).json({
            message: 'Only PDF uploads are allowed',
            code: 'pdf_invalid'
          });
        }
        const validation = validatePdfBuffer(file.buffer, {
          fileName: file.originalname,
          mimeType: file.mimetype
        });
        if (!validation.ok) {
          return res.status(400).json({
            message: validation.error,
            code: validation.code || 'pdf_invalid'
          });
        }

        const actor = await actorOf(req);
        // validation.sha256 = SHA-256 of the original uploaded bytes. Checked
        // BEFORE the file is stored, extracted or queued: identical bytes
        // under any filename are the same report.
        const claim = await claimReportImport(pool, { kind: 'sha256', key: validation.sha256 }, (db) => createThreatReport(db, {
          title: validation.fileName.replace(/\.pdf$/i, ''),
          source_type: 'pdf',
          source_file_name: validation.fileName,
          source_sha256: validation.sha256,
          source_name: validation.fileName,
          tlp: normalizeTlp(req.body?.tlp || 'clear'),
          tlp_source: req.body?.tlp ? 'manual' : 'default',
          created_by: actor?.publicId
        }));
        if (claim.duplicate) {
          await writeAudit(req, buildImportAuditEvent({
            sourceType: 'pdf',
            report: claim.report,
            user: actor,
            details: {
              file_name: validation.fileName,
              sha256: validation.sha256,
              size_bytes: validation.sizeBytes,
              already_imported: true,
              duplicate_reason: 'sha256'
            }
          }));
          return res.status(200).json(await duplicateImportBody(claim.report, 'sha256'));
        }
        const report = claim.report;

        let stored;
        try {
          stored = await storeArtifactBuffer(report.id, file.buffer, {
            fileName: validation.fileName,
            ext: '.pdf'
          });
        } catch (storeErr) {
          // No PDF was kept, so the report can never be analysed: retire it
          // rather than leave a hash identity that blocks re-uploading the file.
          await deleteThreatReport(pool, report.id).catch(() => {});
          return res.status(500).json({
            message: 'Failed to store the uploaded PDF',
            code: 'pdf_storage_failed',
            detail: storeErr.message
          });
        }
        await insertArtifact(pool, report.id, {
          artifact_type: 'pdf_upload',
          file_name: validation.fileName,
          mime_type: 'application/pdf',
          size_bytes: stored.sizeBytes,
          sha256: stored.sha256,
          storage_key: stored.storageKey
        });

        const jobRow = await createJob(pool, {
          reportId: report.id,
          jobType: 'analyze',
          requestedBy: actor?.publicId
        });
        await scheduleAnalysis(report.id, jobRow, { jobType: 'analyze' });

        await writeAudit(req, buildImportAuditEvent({
          sourceType: 'pdf',
          report,
          user: actor,
          jobPublicId: jobRow.public_id,
          details: {
            file_name: validation.fileName,
            sha256: validation.sha256,
            size_bytes: validation.sizeBytes
          }
        }));

        return res.status(202).json({ already_imported: false, report: publicReport(report), job_id: jobRow.public_id });
      } catch (err) {
        await writeAudit(req, buildImportFailedAuditEvent({
          sourceType: 'pdf',
          user: req.user,
          code: safeErrorCategory(err),
          details: { file_name: req.file?.originalname ? String(req.file.originalname).slice(0, 255) : null }
        })).catch(() => {});
        return res.status(500).json({
          message: 'PDF import failed',
          code: err.code || 'pdf_upload_failed',
          detail: err.message
        });
      }
    }
  );

  // --- THIB validate / import (no AI) ---
  app.post(
    '/api/threat-library/import/thib/validate',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    upload.single('file'),
    async (req, res) => {
      try {
        let raw = req.body?.bundle;
        if (req.file?.buffer) {
          raw = JSON.parse(req.file.buffer.toString('utf8'));
        } else if (typeof raw === 'string') {
          raw = JSON.parse(raw);
        }
        if (!raw || typeof raw !== 'object') {
          return res.status(400).json({ message: 'THIB JSON is required' });
        }
        const preview = await previewThibImport(pool, raw);
        if (!preview.ok) return res.status(400).json(preview);
        return res.json({
          ok: true,
          already_imported: preview.already_imported === true,
          summary: preview.summary,
          report_preview: preview.bundle?.report || preview.report,
          message: preview.already_imported ? 'Already imported' : undefined
        });
      } catch (err) {
        return res.status(400).json({ message: 'Invalid THIB JSON', detail: err.message });
      }
    }
  );

  app.post(
    '/api/threat-library/import/thib',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    upload.single('file'),
    async (req, res) => {
      try {
        let raw = req.body?.bundle;
        if (req.file?.buffer) {
          raw = JSON.parse(req.file.buffer.toString('utf8'));
        } else if (typeof raw === 'string') {
          raw = JSON.parse(raw);
        }
        const actor = await actorOf(req);
        const result = await importThibBundle(pool, raw, {
          createdBy: actor?.publicId,
          conflictMode: req.body?.conflict_mode || 'keep_both'
        });
        if (!result.ok) return res.status(400).json(result);
        await writeAudit(req, buildImportAuditEvent({
          sourceType: 'thib',
          report: result.report,
          user: actor,
          details: {
            file_name: req.file?.originalname ? String(req.file.originalname).slice(0, 255) : null,
            already_imported: result.already_imported === true,
            conflict_mode: req.body?.conflict_mode || 'keep_both',
            // Counts only — the THIB payload itself is never stored in audit.
            summary: result.summary && typeof result.summary === 'object'
              ? Object.fromEntries(Object.entries(result.summary).filter(([, v]) => typeof v === 'number' || typeof v === 'boolean'))
              : null
          }
        }));
        return res.status(result.already_imported ? 200 : 201).json({
          already_imported: result.already_imported === true,
          message: result.message,
          report: publicReport(result.report),
          summary: result.summary
        });
      } catch (err) {
        return res.status(500).json({ message: 'THIB import failed', detail: err.message });
      }
    }
  );

  // --- Review actions ---
  app.post(
    '/api/threat-library/reports/:publicId/review',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        const report = await getReportByPublicId(pool, req.params.publicId);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        const result = await applyCandidateReviewActions(pool, report.id, {
          action: req.body?.action,
          candidateIds: req.body?.candidate_ids,
          selection: req.body?.selection,
          confirm: req.body?.confirm === true,
          preview: req.body?.preview === true,
          corroboration: req.body?.corroboration,
          user: await actorOf(req),
          audit,
          req
        });
        if (!result.ok) {
          return res.status(result.status || 400).json({
            message: result.error,
            code: result.code || null,
            phase: result.phase || null,
            summary: result.summary || undefined,
            results: result.results || undefined,
            pending_count: result.pending_count,
            matching: result.matching,
            eligible: result.eligible,
            ineligible: result.ineligible,
            excluded: result.excluded,
            scope_token: result.scope_token,
            report: result.code ? publicReport(await reportWithDetail(report)) : undefined
          });
        }
        return res.json(result);
      } catch (err) {
        // The operation aborted before its summary event could be written:
        // record the failure itself (safe category only) so it is never silent.
        if (req.body?.action === 'create_iocs' && req.body?.confirm === true) {
          const report = await getReportByPublicId(pool, req.params.publicId).catch(() => null);
          await writeAudit(req, {
            action: AUDIT_ACTION.THREAT_LIBRARY_IOCS_CREATED,
            ...reportAuditEntity(report || { public_id: req.params.publicId, title: null }),
            severity: AUDIT_SEVERITY.WARNING,
            status: AUDIT_STATUS.FAILED,
            metadata: {
              ...reportAuditSnapshot(report),
              initiated_by: initiatedBy(req.user),
              selected: Array.isArray(req.body?.candidate_ids) ? req.body.candidate_ids.length : 0,
              selection_mode: req.body?.selection?.mode === 'all_matching' ? 'all_matching' : 'explicit',
              excluded: Array.isArray(req.body?.selection?.excluded_candidate_ids)
                ? req.body.selection.excluded_candidate_ids.length
                : 0,
              created: 0,
              already_existing: 0,
              failed: 0,
              result: 'operation_failed',
              error_code: safeErrorCategory(err)
            }
          }).catch(() => {});
        }
        return res.status(500).json({ message: 'Review action failed', detail: err.message });
      }
    }
  );

  app.post(
    '/api/threat-library/reports/:publicId/finalize',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        const report = await getReportByPublicId(pool, req.params.publicId);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        // Administrator-only, reasoned override of the linked-IOC-Source rule
        // (validated and audited by finalizeReport / finalizeGuard).
        const sourceOverride = req.body?.linked_source_override && typeof req.body.linked_source_override === 'object'
          ? { reason: String(req.body.linked_source_override.reason || '') }
          : null;
        const obligationException = req.body?.obligation_exception && typeof req.body.obligation_exception === 'object'
          ? { reason: String(req.body.obligation_exception.reason || '') }
          : null;
        const result = await finalizeReport(pool, report.id, { user: await actorOf(req), audit, req, sourceOverride, obligationException });
        if (!result.ok) {
          return res.status(result.status || 400).json({
            message: result.error,
            code: result.code || null,
            phase: result.phase || null,
            pending_count: result.pending_count,
            blockers: result.blockers || undefined,
            linked_sources: result.linked_sources || undefined,
            report: publicReport(await reportWithDetail(report))
          });
        }
        const updated = await getReportByPublicId(pool, req.params.publicId);
        return res.json({ report: publicReport(await reportWithDetail(updated)) });
      } catch (err) {
        return res.status(500).json({ message: 'Finalize failed', detail: err.message });
      }
    }
  );

  // Explicit, reasoned return of a finalized report to review
  // (tl-report-lifecycle-lock-v1); its audit row commits with it.
  app.post(
    '/api/threat-library/reports/:publicId/reopen',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        const report = await getReportByPublicId(pool, req.params.publicId);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        const result = await reopenReport(pool, report.id, { user: await actorOf(req), audit, req, reason: req.body?.reason });
        if (!result.ok) return res.status(result.status || 400).json({ message: result.error, code: result.code || null });
        const updated = await getReportByPublicId(pool, req.params.publicId);
        return res.json({ report: publicReport(await reportWithDetail(updated)) });
      } catch (err) {
        return res.status(500).json({ message: 'Reopen failed', detail: err.message });
      }
    }
  );

  // --- Export THIB ---
  app.get(
    '/api/threat-library/reports/:publicId/export/thib',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        const report = await getReportByPublicId(pool, req.params.publicId);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        if (report.tlp === 'red' && req.user?.role !== ROLES.ADMIN) {
          return res.status(403).json({ message: 'TLP:RED export requires admin' });
        }
        if (report.tlp === 'red' && req.query.confirm_red !== '1') {
          return res.status(400).json({
            message: 'TLP:RED export blocked. Pass confirm_red=1 as admin to proceed deliberately.',
            code: 'tlp_red_export_blocked'
          });
        }
        const snap = await loadReportSnapshot(pool, report.id);
        let bundle;
        try {
          // Temporarily allow red for admin confirm
          if (report.tlp === 'red') {
            const { attachThibIntegrity } = await import('../lib/threatLibrary/thib/integrity.js');
            // Use export with patched tlp amber_strict for structure then restore — cleaner: call export after override
            const patched = { ...snap, report: { ...snap.report, tlp: 'amber_strict' } };
            bundle = exportThibBundle(patched);
            bundle.report.tlp = 'red';
            bundle = attachThibIntegrity(bundle);
          } else {
            bundle = exportThibBundle(snap);
          }
        } catch (err) {
          if (err.code === 'tlp_red_export_blocked') {
            return res.status(400).json({ message: err.message, code: err.code });
          }
          throw err;
        }
        await writeAudit(req, buildThibExportAuditEvent({
          report,
          bundle,
          user: req.user,
          confirmRed: req.query.confirm_red === '1'
        }));
        const name = `${String(report.title || 'report').replace(/[^\w.\-]+/g, '_').slice(0, 80)}.thib.json`;
        res.setHeader('content-type', 'application/json');
        res.setHeader('content-disposition', `attachment; filename="${name}"`);
        return res.send(JSON.stringify(bundle, null, 2));
      } catch (err) {
        return res.status(500).json({ message: 'Export failed', detail: err.message });
      }
    }
  );

  // --- Retry failed analysis ---
  app.post(
    '/api/threat-library/reports/:publicId/retry',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        const report = await getReportByPublicId(pool, req.params.publicId);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        if (report.source_type === 'thib') {
          return res.status(400).json({ message: 'THIB imports do not use the AI analysis pipeline' });
        }

        // Idempotent: do not enqueue a second concurrent analysis for the same report.
        let recoveredOrphanedStatus = false;
        if (isActiveAnalysisStatus(report.analysis_status)) {
          const { rows: activeJobs } = await pool.query(
            `SELECT id, public_id, status, stage, progress, error_message, created_at, bullmq_job_id, not_before
             FROM threat_library_jobs
             WHERE report_id = $1 AND status = ANY(ARRAY['queued','running'])
             ORDER BY id DESC LIMIT 1`,
            [report.id]
          );
          if (!activeJobs[0]) {
            const { rows: latestJobs } = await pool.query(
              `SELECT status FROM threat_library_jobs WHERE report_id = $1 ORDER BY id DESC LIMIT 1`,
              [report.id]
            );
            // Active status left behind by an ended job (still carrying its failure):
            // start a fresh retry below instead of reporting a phantom running analysis.
            recoveredOrphanedStatus = isOrphanedActiveAnalysis({ report, activeJob: null, latestJob: latestJobs[0] || null });
          }
          if (!recoveredOrphanedStatus) {
            // An automatic retry waiting for its backoff: the analyst's Retry
            // makes it due now instead of creating a second job.
            if (activeJobs[0]?.not_before && !activeJobs[0].bullmq_job_id) {
              if (await expediteDelayedJob(pool, activeJobs[0].id)) {
                try { await dispatchQueuedAnalyses(); } catch { /* worker safety net claims it */ }
              }
            }
            return res.status(202).json({
              report: publicReport(report),
              job_id: activeJobs[0]?.public_id || null,
              job: activeJobs[0] || null,
              already_running: true,
              code: 'analysis_already_running',
              resumed: true
            });
          }
        }

        // Retry is failure recovery: a completed report (review required /
        // finalized) is refreshed with Refresh extraction or re-analysed with
        // Re-run AI analysis, never silently re-run through Retry.
        const retryGate = evaluateMaintenanceAction(report, THREAT_LIBRARY_JOB_MODES.RETRY);
        if (!recoveredOrphanedStatus && !retryGate.ok) {
          return res.status(retryGate.status).json({
            message: retryGate.message,
            code: retryGate.code,
            analysis_status: report.analysis_status || null
          });
        }

        const { rows: activeJobs } = await pool.query(
          `SELECT public_id, status, bullmq_job_id FROM threat_library_jobs
           WHERE report_id = $1 AND status = ANY(ARRAY['queued','running'])
           ORDER BY id DESC LIMIT 1`,
          [report.id]
        );
        if (activeJobs[0]) {
          // Job queued/running but report still terminal (race) — leave failed.
          // Only show an in-progress stage when a worker has already claimed it.
          const claimed = activeJobs[0].status === 'running' || Boolean(activeJobs[0].bullmq_job_id);
          const candidateCount = await countReportCandidates(pool, report.id);
          const hasDocument = Boolean(report.canonical_document?.blocks?.length);
          const startStatus = resolveRetryStartStatus({ hasDocument, candidateCount });
          const progress = buildRetryProgress(startStatus, {
            candidate_extraction_version: report.analysis_progress?.candidate_extraction_version || null
          });
          const updated = await updateReportStatus(pool, report.id, {
            analysis_status: claimed ? startStatus : 'pending',
            import_status: 'processing',
            analysis_progress: progress,
            clear_failure: true,
            clear_cancel: true
          });
          return res.status(202).json({
            report: publicReport(await reportWithDetail(updated)),
            job_id: activeJobs[0].public_id,
            already_running: true,
            code: 'analysis_already_running',
            resumed: true
          });
        }

        const candidateCount = await countReportCandidates(pool, report.id);
        const hasDocument = Boolean(report.canonical_document?.blocks?.length);
        const startStatus = resolveRetryStartStatus({ hasDocument, candidateCount });
        const progress = buildRetryProgress(startStatus, {
          candidate_extraction_version: report.analysis_progress?.candidate_extraction_version || null
        });

        // Atomic per report: a concurrent Retry (double click, UI + MCP, an
        // automatic retry) finds this job instead of creating a second one.
        const exclusive = await createExclusivePipelineJob(pool, {
          reportId: report.id,
          jobType: 'retry',
          requestedBy: (await actorOf(req))?.publicId
        });
        if (!exclusive.created) {
          return res.status(202).json({
            report: publicReport(await reportWithDetail(await getReportByPublicId(pool, req.params.publicId))),
            job_id: exclusive.job.public_id,
            already_running: true,
            code: 'analysis_already_running',
            resumed: true
          });
        }
        const jobRow = exclusive.job;

        // Leave failed immediately (pending = Queued) without looking like
        // Analyzing while waiting for a concurrency slot. The worker updates
        // the stage once the job is claimed.
        const updated = await updateReportStatus(pool, report.id, {
          analysis_status: 'pending',
          import_status: 'processing',
          analysis_progress: progress,
          clear_failure: true,
          clear_cancel: true
        });
        await scheduleAnalysis(report.id, jobRow, {
          sourceUrl: report.source_url || undefined,
          resumeAnalysis: true,
          jobType: 'retry',
          newAnalysisRun: req.body?.reset_checkpoints === true
        }, progress);
        return res.status(202).json({
          report: publicReport(await reportWithDetail(updated)),
          job_id: jobRow.public_id,
          job: {
            public_id: jobRow.public_id,
            status: 'queued',
            stage: 'queued',
            progress: {
              ...progress,
              dispatch: {
                sourceUrl: report.source_url || undefined,
                resumeAnalysis: true,
                jobType: 'retry',
                newAnalysisRun: req.body?.reset_checkpoints === true
              }
            }
          },
          resumed: true,
          already_running: false,
          recovered_orphaned_status: recoveredOrphanedStatus
        });
      } catch (err) {
        return res.status(500).json({ message: 'Retry failed', detail: err.message });
      }
    }
  );

  /**
   * Queue a maintenance job (refresh_extraction / rerun_ai) for a completed
   * report. The report is claimed atomically (status predicate + no active
   * job, in one UPDATE) so concurrent requests cannot create competing jobs;
   * the status it had is carried in the job dispatch and restored by the
   * refresh (or by a cancel before a worker claims the job).
   */
  async function acceptMaintenanceJob(req, res, mode) {
    const report = await getReportByPublicId(pool, req.params.publicId);
    if (!report) return res.status(404).json({ message: 'Report not found' });

    const alreadyRunning = async (row) => {
      const { rows: activeJobs } = await pool.query(
        `SELECT public_id, job_type, status, stage FROM threat_library_jobs
         WHERE report_id = $1 AND status = ANY(ARRAY['queued','running'])
         ORDER BY id DESC LIMIT 1`,
        [report.id]
      );
      return res.status(409).json({
        message: 'An analysis job is already queued or running for this report.',
        code: 'analysis_already_running',
        job: activeJobs[0] || null,
        report: publicReport(await reportWithDetail(row || report))
      });
    };
    if (report.source_type !== 'thib' && isActiveAnalysisStatus(report.analysis_status)) {
      return alreadyRunning(report);
    }
    const gate = evaluateMaintenanceAction(report, mode);
    if (!gate.ok) {
      return res.status(gate.status).json({
        message: gate.message,
        code: gate.code,
        analysis_status: report.analysis_status || null
      });
    }

    let membershipPolicy = null;
    if (mode === THREAT_LIBRARY_JOB_MODES.REFRESH_EXTRACTION) {
      const parsed = parseRefreshMembershipPolicy(req.body || {}, actorPublicId(await actorOf(req)));
      if (!parsed.ok) return res.status(400).json({ message: parsed.message, code: 'invalid_membership_policy' });
      membershipPolicy = parsed.policy;
      // Admin-only losses (reviewed / publisher-asserted / IOC-linked) are
      // refused for a non-admin before anything is claimed or queued. The
      // worker enforces the same rule again from the requester's current role.
      if (membershipPolicy && !isAdminRole(req.user?.role)) {
        let preview = null;
        try {
          preview = await (deps.previewExtractionRefresh || previewExtractionRefresh)(pool, report);
        } catch {
          preview = null; // nothing to refresh from: the worker reports it; it still enforces the role
        }
        const authorization = preview?.guard?.authorization || null;
        if (authorization?.required_role === 'admin') {
          await writeAudit(req, {
            action: AUDIT_ACTION.THREAT_LIBRARY_REFRESH_ACCEPTANCE_REQUESTED,
            ...reportAuditEntity(report),
            severity: AUDIT_SEVERITY.WARNING,
            status: AUDIT_STATUS.FAILED,
            metadata: {
              ...reportAuditSnapshot(report),
              result: 'denied_requires_admin',
              requester_role: req.user?.role || null,
              authorization,
              preview_fingerprint: membershipPolicy.preview_fingerprint,
              initiated_by: initiatedBy(await actorOf(req))
            }
          }).catch(() => {});
          return res.status(403).json({
            message: 'Accepting these Indicator losses requires an admin. A protected refresh (without acceptance) is still available.',
            code: 'refresh_acceptance_requires_admin',
            authorization
          });
        }
      }
    }

    const restoreStatus = { analysis_status: report.analysis_status, import_status: report.import_status };
    const progress = { stage: 'pending', mode, requested_at: new Date().toISOString() };
    const claimed = await claimReportForMaintenance(pool, report.id, {
      allowedStatuses: MAINTENANCE_ALLOWED_STATUSES[mode],
      analysisProgress: progress
    });
    if (!claimed) {
      // Lost the race to a concurrent request / job (or the status moved).
      return alreadyRunning(await getReportByPublicId(pool, req.params.publicId));
    }

    const dispatch = mode === THREAT_LIBRARY_JOB_MODES.RERUN_AI
      ? { jobType: mode, restoreStatus, sourceUrl: report.source_url || undefined, resumeAnalysis: true, newAnalysisRun: true }
      : { jobType: mode, restoreStatus, ...(membershipPolicy ? { membershipPolicy } : {}) };
    let jobRow = null;
    try {
      // Same per-report serialization as Retry: never a second live pipeline job.
      const exclusive = await createExclusivePipelineJob(pool, {
        reportId: report.id,
        jobType: mode,
        requestedBy: (await actorOf(req))?.publicId
      });
      if (!exclusive.created) {
        // A concurrent request created the job first; it owns the report status.
        return alreadyRunning(await getReportByPublicId(pool, req.params.publicId));
      }
      jobRow = exclusive.job;
      await scheduleAnalysis(report.id, jobRow, dispatch, progress);
    } catch (err) {
      // Nothing ran: the committed report state is untouched, hand it back.
      if (jobRow) {
        await updateJob(pool, jobRow.id, { status: 'failed', stage: 'queued', error_message: safeErrorCategory(err) }).catch(() => {});
      }
      await restoreReportStatus(pool, report.id, restoreStatus, report.analysis_progress || {}).catch(() => {});
      throw err;
    }
    if (membershipPolicy) {
      // The explicit acceptance is recorded when it is requested, not only
      // when the worker applies or refuses it (the outcome event follows).
      await writeAudit(req, {
        action: AUDIT_ACTION.THREAT_LIBRARY_REFRESH_ACCEPTANCE_REQUESTED,
        ...reportAuditEntity(report),
        severity: AUDIT_SEVERITY.WARNING,
        status: AUDIT_STATUS.SUCCESS,
        metadata: {
          ...reportAuditSnapshot(report),
          job_public_id: jobRow.public_id,
          membership_changes: membershipPolicy.mode,
          requester_role: req.user?.role || null,
          acceptance_reason: membershipPolicy.reason,
          preview_fingerprint: membershipPolicy.preview_fingerprint,
          initiated_by: initiatedBy(await actorOf(req))
        }
      }).catch(() => {});
    }
    return res.status(202).json({
      report: publicReport(await reportWithDetail(claimed)),
      job_id: jobRow.public_id,
      job: {
        public_id: jobRow.public_id,
        job_type: mode,
        status: 'queued',
        stage: 'queued',
        progress: { ...progress, dispatch }
      },
      mode,
      ai_analysis: mode === THREAT_LIBRARY_JOB_MODES.RERUN_AI,
      already_running: false
    });
  }

  // --- Refresh extraction: deterministic re-extraction + IOC matching, no AI ---
  app.post(
    '/api/threat-library/reports/:publicId/refresh-extraction',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        return await acceptMaintenanceJob(req, res, THREAT_LIBRARY_JOB_MODES.REFRESH_EXTRACTION);
      } catch (err) {
        return res.status(500).json({ message: 'Refresh extraction failed to start', detail: err.message });
      }
    }
  );

  // --- Refresh extraction preview: read-only membership diff + guard decision ---
  app.get(
    '/api/threat-library/reports/:publicId/refresh-extraction/preview',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        const report = await getReportByPublicId(pool, req.params.publicId);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        const gate = evaluateMaintenanceAction(report, THREAT_LIBRARY_JOB_MODES.REFRESH_EXTRACTION);
        if (!gate.ok) return res.status(gate.status).json({ message: gate.message, code: gate.code });
        const preview = await previewExtractionRefresh(pool, report);
        return res.json({ report_id: report.public_id, ...preview });
      } catch (err) {
        if (err?.code === 'refresh_document_missing' || err?.code === 'refresh_source_unavailable') {
          return res.status(409).json({ message: err.message, code: err.code });
        }
        return res.status(500).json({ message: 'Refresh extraction preview failed', detail: err.message });
      }
    }
  );

  // --- Re-run AI analysis: explicit model re-analysis of a report in review ---
  app.post(
    '/api/threat-library/reports/:publicId/rerun-ai',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        return await acceptMaintenanceJob(req, res, THREAT_LIBRARY_JOB_MODES.RERUN_AI);
      } catch (err) {
        return res.status(500).json({ message: 'Re-run AI analysis failed to start', detail: err.message });
      }
    }
  );

  app.post(
    '/api/threat-library/reports/:publicId/cancel',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        const report = await getReportByPublicId(pool, req.params.publicId);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        const cancelledQueued = await cancelUnclaimedAnalysisJobs(pool, report.id);
        let updated = await requestAnalysisCancel(pool, report.id);
        // A maintenance job cancelled before any worker claimed it never
        // touched the report: return it to the status it was requested from.
        const restore = restoreStatusForCancelledJobs(cancelledQueued);
        if (restore) {
          const { mode: _mode, ...progress } = report.analysis_progress || {};
          updated = await restoreReportStatus(pool, report.id, restore, { ...progress, stage: restore.analysis_status });
        }
        if (cancelledQueued.length) {
          await dispatchQueuedAnalyses().catch(() => {});
        }
        return res.json({
          ok: true,
          report: publicReport(await reportWithDetail(updated)),
          message: cancelledQueued.length
            ? 'Queued analysis cancelled before a worker claimed it.'
            : 'Cancel requested. The worker will stop at the next safe checkpoint.'
        });
      } catch (err) {
        return res.status(500).json({ message: 'Cancel failed', detail: err.message });
      }
    }
  );

  // --- Provenance: source URL (does not reanalyze) ---
  app.patch(
    '/api/threat-library/reports/:publicId',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        const report = await getReportByPublicId(pool, req.params.publicId);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        const body = req.body || {};
        const hasSourceUrl = Object.prototype.hasOwnProperty.call(body, 'source_url');
        const hasTlp = Object.prototype.hasOwnProperty.call(body, 'tlp');
        if (!hasSourceUrl && !hasTlp) {
          return res.status(400).json({ message: 'source_url or tlp is required' });
        }
        let parsed = null;
        if (hasSourceUrl) {
          parsed = validateReportSourceUrl(body.source_url);
          if (!parsed.ok) {
            return res.status(400).json({ message: parsed.message, code: parsed.error });
          }
        }
        let nextTlp = null;
        if (hasTlp) {
          const raw = String(body.tlp || '').trim().toLowerCase().replace(/^tlp:/, '').replace(/\+/g, '_').replace(/-/g, '_');
          const candidate = raw === 'white' ? 'clear' : raw;
          if (!isValidTlp(candidate)) {
            return res.status(400).json({
              message: `tlp must be one of: ${TLP_VALUES.join(', ')}`,
              code: 'invalid_tlp'
            });
          }
          nextTlp = candidate;
        }
        let updated = report;
        if (parsed) {
          updated = await updateReportSourceUrl(pool, report.id, parsed.value);
          if (!updated) return res.status(404).json({ message: 'Report not found' });
          await writeAudit(req, buildSourceUrlAuditEvent({
            report,
            oldUrl: report.source_url || null,
            newUrl: parsed.value,
            user: req.user
          }));
        }
        if (nextTlp) {
          const previousTlp = normalizeTlp(report.tlp);
          const previousSource = report.tlp_source || 'default';
          updated = await updateReportTlp(pool, report.id, nextTlp);
          if (!updated) return res.status(404).json({ message: 'Report not found' });
          await writeAudit(req, buildTlpAuditEvent({
            report,
            oldTlp: previousTlp,
            oldSource: previousSource,
            newTlp: nextTlp,
            user: req.user
          }));
        }
        return res.json({
          report: publicReport(await reportWithDetail(updated))
        });
      } catch (err) {
        return res.status(500).json({ message: 'Failed to update report', detail: err.message });
      }
    }
  );

  // --- Report tags (campaign / threat context, inherited by linked IOCs at read time) ---
  async function reportTagMutation(req, res, { added }) {
    const report = await getReportByPublicId(pool, req.params.publicId);
    if (!report) return res.status(404).json({ message: 'Report not found' });
    const tagId = added ? req.body?.tag_id : req.params.tagId;
    const tag = await findEnabledTag(pool, tagId);
    if (!tag) {
      if (added) return res.status(404).json({ message: 'Tag not found or disabled', code: 'tag_not_found' });
      // Removing a tag that is not (or no longer) assigned is a no-op.
      return res.json({ changed: false, tags: await loadReportTags(pool, report.id) });
    }
    const changed = added
      ? await addReportTag(pool, report.id, tag.id)
      : await removeReportTag(pool, report.id, tag.id);
    if (changed) {
      const inheritingIocCount = await countReportTagInheritingIocs(
        pool,
        report.id,
        reportTagInheritanceEligibleSql('c', 'r')
      );
      await writeAudit(req, buildReportTagAuditEvent({ report, tag, added, inheritingIocCount, user: req.user }));
    }
    return res.json({ changed, tags: await loadReportTags(pool, report.id) });
  }

  app.post(
    '/api/threat-library/reports/:publicId/tags',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        return await reportTagMutation(req, res, { added: true });
      } catch (err) {
        return res.status(500).json({ message: 'Failed to add report tag', detail: err.message });
      }
    }
  );

  app.delete(
    '/api/threat-library/reports/:publicId/tags/:tagId',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        return await reportTagMutation(req, res, { added: false });
      } catch (err) {
        return res.status(500).json({ message: 'Failed to remove report tag', detail: err.message });
      }
    }
  );

  // --- IOC: tags inherited from Threat Library reports (IOC Details "Threat Context" tags) ---
  // Same artifact scope and eligibility as effective tags in search / MCP / REST.
  app.get('/api/ioc/:id/tags/threat-library', async (req, res) => {
    try {
      const iocId = Number(req.params.id);
      if (!Number.isInteger(iocId) || iocId <= 0) {
        return res.status(400).json({ message: 'Invalid IOC id' });
      }
      const scope = await resolveArtifactScopedIocIds(pool, iocId);
      const rows = await loadInheritedReportTagRows(pool, scope.length ? scope : [iocId]);
      const grouped = groupInheritedTagsBySeed(rows, new Map([[iocId, scope.length ? scope : [iocId]]]));
      return res.json({ items: grouped.get(iocId) || [] });
    } catch (err) {
      return res.status(500).json({ message: 'Failed to load Threat Library tags', detail: err.message });
    }
  });

  // --- Additional IOC Sources ---
  // Source-discovery ledger: everything discovery examined and how each source resolved.
  app.get('/api/threat-library/reports/:publicId/source-discovery', async (req, res) => {
    try {
      const report = await getReportByPublicId(pool, req.params.publicId);
      if (!report) return res.status(404).json({ message: 'Report not found' });
      return res.json(await loadSourceDiscoveryLedger(pool, report.id));
    } catch (err) {
      return res.status(500).json({ message: err.message });
    }
  });

  app.get('/api/threat-library/reports/:publicId/ioc-sources', async (req, res) => {
    try {
      const report = await getReportByPublicId(pool, req.params.publicId);
      if (!report) return res.status(404).json({ message: 'Report not found' });
      const rows = await listIocSourcesForReport(pool, report.id);
      const items = [];
      for (const row of rows) {
        const files = await listSourceFiles(pool, row.id);
        items.push(publicIocSource(row, files));
      }
      return res.json({
        report_id: report.public_id,
        summary: await summarizeIocSources(pool, report.id),
        items
      });
    } catch (err) {
      return res.status(500).json({ message: 'Failed to list IOC sources', detail: err.message });
    }
  });

  app.post(
    '/api/threat-library/reports/:publicId/ioc-sources',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        const report = await getReportByPublicId(pool, req.params.publicId);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        const url = String(req.body?.url || '').trim();
        // Known malicious infrastructure is checked first (it is the most
        // specific reason) and is recorded, never contacted.
        const intel = url ? await assessIocSourceDestination(pool, { url, reportId: report.id }) : { ok: true };
        const policy = validateIocSourceUrl(url);
        if (intel.ok && !policy.ok) {
          return res.status(400).json({ message: policy.error || 'Invalid URL', code: 'blocked_url' });
        }
        const actor = await actorOf(req);
        let row;
        try {
          row = await createManualIocSource(pool, report.id, {
            url,
            requestedBy: actorPublicId(actor)
          });
        } catch (err) {
          if (err?.code === REPORT_FINALIZED_CODE) return res.status(409).json({ message: err.message, code: err.code });
          if (intel.ok || err?.code !== 'invalid_url') throw err;
          row = null; // refused below without a stored row
        }
        if (!intel.ok) {
          const blocked = row
            ? await transitionSource(pool, row, 'block', { error_code: intel.code, error_detail: intel.reason })
            : null;
          await writeAudit(req, {
            action: AUDIT_ACTION.THREAT_LIBRARY_IOC_SOURCE_BLOCKED,
            ...reportAuditEntity(report),
            severity: AUDIT_SEVERITY.WARNING,
            status: AUDIT_STATUS.FAILED,
            metadata: {
              ...reportAuditSnapshot(report),
              source_public_id: row?.public_id || null,
              canonical_url: row?.canonical_url || null,
              submitted_url: url.slice(0, 2048),
              discovery_method: row?.discovery_method || 'manual',
              block_code: intel.code,
              block_reason: intel.reason,
              intel_matches: intel.matches,
              initiated_by: initiatedBy(actor)
            }
          });
          return res.status(422).json({
            message: intel.reason,
            code: intel.code,
            source: row ? publicIocSource(blocked || row) : null
          });
        }
        await writeAudit(req, {
          action: AUDIT_ACTION.THREAT_LIBRARY_IOC_SOURCE_ADDED,
          ...reportAuditEntity(report),
          severity: AUDIT_SEVERITY.INFO,
          status: AUDIT_STATUS.SUCCESS,
          metadata: {
            ...reportAuditSnapshot(report),
            source_public_id: row.public_id,
            canonical_url: row.canonical_url,
            discovery_method: 'manual',
            initiated_by: initiatedBy(actor)
          }
        });
        const { jobRow } = await queueIocSourceJob(report, row, IOC_SOURCE_JOB_MODES.INSPECT, actor);
        await writeAudit(req, {
          action: AUDIT_ACTION.THREAT_LIBRARY_IOC_SOURCE_INSPECT_QUEUED,
          ...reportAuditEntity(report),
          severity: AUDIT_SEVERITY.INFO,
          status: AUDIT_STATUS.SUCCESS,
          metadata: {
            ...reportAuditSnapshot(report),
            source_public_id: row.public_id,
            job_id: jobRow.public_id
          }
        });
        return res.status(202).json({
          source: publicIocSource(row),
          job_id: jobRow.public_id
        });
      } catch (err) {
        return res.status(500).json({ message: 'Failed to add IOC source', detail: err.message });
      }
    }
  );

  app.get('/api/threat-library/reports/:publicId/ioc-sources/:sourceId', async (req, res) => {
    try {
      const report = await getReportByPublicId(pool, req.params.publicId);
      if (!report) return res.status(404).json({ message: 'Report not found' });
      const source = await getIocSourceByPublicId(pool, req.params.sourceId);
      if (!source || Number(source.report_id) !== Number(report.id)) {
        return res.status(404).json({ message: 'IOC source not found' });
      }
      const files = await listSourceFiles(pool, source.id);
      return res.json({ source: publicIocSource(source, files) });
    } catch (err) {
      return res.status(500).json({ message: 'Failed to load IOC source', detail: err.message });
    }
  });

  app.post(
    '/api/threat-library/ioc-sources/:sourceId/inspect',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        const source = await getIocSourceByPublicId(pool, req.params.sourceId);
        if (!source) return res.status(404).json({ message: 'IOC source not found' });
        const report = await getReportByPublicId(pool, source.report_public_id);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        if (reopensResolvedSource(report, source)) return finalizedReportConflict(res);
        const actor = await actorOf(req);
        const { jobRow } = await queueIocSourceJob(report, source, IOC_SOURCE_JOB_MODES.INSPECT, actor);
        await writeAudit(req, {
          action: AUDIT_ACTION.THREAT_LIBRARY_IOC_SOURCE_INSPECT_QUEUED,
          ...reportAuditEntity(report),
          severity: AUDIT_SEVERITY.INFO,
          status: AUDIT_STATUS.SUCCESS,
          metadata: {
            ...reportAuditSnapshot(report),
            source_public_id: source.public_id,
            job_id: jobRow.public_id
          }
        });
        return res.status(202).json({ source: publicIocSource(source), job_id: jobRow.public_id });
      } catch (err) {
        const status = SOURCE_CONFLICT_CODES.has(err.code) ? 409 : 500;
        return res.status(status).json({ message: err.message, code: err.code || null });
      }
    }
  );

  app.post(
    '/api/threat-library/ioc-sources/:sourceId/approve',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        const source = await getIocSourceByPublicId(pool, req.params.sourceId);
        if (!source) return res.status(404).json({ message: 'IOC source not found' });
        const report = await getReportByPublicId(pool, source.report_public_id);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        const result = await approveLinkedIocSource(pool, queue, {
          sourcePublicId: req.params.sourceId,
          report,
          actor: await actorOf(req),
          selectedPaths: Array.isArray(req.body?.selected_paths) ? req.body.selected_paths : null,
          audit,
          req
        });
        if (!result.ok) {
          return res.status(result.status || 400).json({ message: result.error, code: result.code || null });
        }
        return res.status(result.status || 202).json({
          source: result.source,
          job_id: result.job_id
        });
      } catch (err) {
        const status = SOURCE_CONFLICT_CODES.has(err.code) ? 409 : 500;
        return res.status(status).json({ message: err.message, code: err.code || null });
      }
    }
  );

  app.post(
    '/api/threat-library/ioc-sources/:sourceId/dismiss',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        const source = await getIocSourceByPublicId(pool, req.params.sourceId);
        if (!source) return res.status(404).json({ message: 'IOC source not found' });
        const report = await getReportByPublicId(pool, source.report_public_id);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        const result = await dismissLinkedIocSource(pool, {
          sourcePublicId: req.params.sourceId,
          report,
          actor: await actorOf(req),
          reason: req.body?.reason,
          audit,
          req
        });
        if (!result.ok) {
          return res.status(result.status || 400).json({ message: result.error, code: result.code || null });
        }
        return res.json({ source: result.source });
      } catch (err) {
        const status = SOURCE_CONFLICT_CODES.has(err.code) ? 409 : 500;
        return res.status(status).json({ message: err.message, code: err.code || null });
      }
    }
  );

  app.post(
    '/api/threat-library/ioc-sources/:sourceId/retry-inspect',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      req.url = `/api/threat-library/ioc-sources/${req.params.sourceId}/inspect`;
      // Fall through by invoking the same queue path
      try {
        const source = await getIocSourceByPublicId(pool, req.params.sourceId);
        if (!source) return res.status(404).json({ message: 'IOC source not found' });
        const report = await getReportByPublicId(pool, source.report_public_id);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        if (reopensResolvedSource(report, source)) return finalizedReportConflict(res);
        const actor = await actorOf(req);
        const { jobRow } = await queueIocSourceJob(report, source, IOC_SOURCE_JOB_MODES.INSPECT, actor);
        return res.status(202).json({ source: publicIocSource(source), job_id: jobRow.public_id });
      } catch (err) {
        return res.status(500).json({ message: err.message, code: err.code || null });
      }
    }
  );

  app.post(
    '/api/threat-library/ioc-sources/:sourceId/retry-extract',
    requireRole(ROLES.ADMIN, ROLES.ANALYST),
    async (req, res) => {
      try {
        const source = await getIocSourceByPublicId(pool, req.params.sourceId);
        if (!source) return res.status(404).json({ message: 'IOC source not found' });
        const report = await getReportByPublicId(pool, source.report_public_id);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        if (reopensResolvedSource(report, source)) return finalizedReportConflict(res);
        const actor = await actorOf(req);
        if (source.lifecycle_status !== 'attached' && source.lifecycle_status !== 'extracted' && source.lifecycle_status !== 'failed' && source.lifecycle_status !== 'stale') {
          return res.status(409).json({ message: 'Source must be attached before extraction', code: 'invalid_source_transition' });
        }
        const { jobRow } = await queueIocSourceJob(report, source, IOC_SOURCE_JOB_MODES.EXTRACT, actor);
        return res.status(202).json({ source: publicIocSource(source), job_id: jobRow.public_id });
      } catch (err) {
        return res.status(500).json({ message: err.message, code: err.code || null });
      }
    }
  );

  // --- Delete ---
  app.delete(
    '/api/threat-library/reports/:publicId',
    requireRole(ROLES.ADMIN),
    async (req, res) => {
      try {
        const report = await getReportByPublicId(pool, req.params.publicId);
        if (!report) return res.status(404).json({ message: 'Report not found' });
        await deleteThreatReport(pool, report.id);
        // Snapshot the report identity: the row is gone, the audit must stand alone.
        await writeAudit(req, buildDeleteAuditEvent({ report, user: req.user }));
        return res.json({ ok: true });
      } catch (err) {
        return res.status(500).json({ message: 'Delete failed', detail: err.message });
      }
    }
  );

  // --- IOC Threat Context ---
  app.get('/api/ioc/:id/threat-context', async (req, res) => {
    try {
      const iocId = Number(req.params.id);
      if (!Number.isFinite(iocId) || iocId <= 0) {
        return res.status(400).json({ message: 'Invalid IOC id' });
      }
      // Same serializer as MCP get_ioc_context.threat_context — one canonical shape.
      return res.json(await loadIocThreatContext(pool, iocId));
    } catch (err) {
      return res.status(500).json({ message: 'Failed to load threat context', detail: err.message });
    }
  });
}
