#!/usr/bin/env node
/**
 * Targeted Threat Library maintenance for ONE report, through the same
 * lifecycle code the UI actions use. Dry-run by default (read-only database
 * session); pass --apply to write. Idempotent.
 *
 *   dismiss-source      Dismiss one IOC Source of the report (UI "Dismiss").
 *                       Refused unless the source is still pending review and
 *                       has produced nothing: no files, no extracted
 *                       candidates. Writes the standard dismissed audit event.
 *
 *   refresh-extraction  Queue a Refresh extraction exactly like the UI action
 *                       (claim the report, create the job, dispatch to the
 *                       Threat Library worker) and wait for its result. The
 *                       dry-run prints what the refresh would change: title,
 *                       candidate identities, Indicators, entity links,
 *                       summary. Analyst state is kept by the refresh itself.
 *
 *   rerun-ai            Queue a Re-run AI analysis exactly like the UI action
 *                       (new analysis run; analyst decisions are kept) and wait
 *                       for its result. The report must be in review: a
 *                       finalized one is refused unless --reopen --reason is
 *                       given, which reopens it first through the audited
 *                       reopen transition. It is never finalized again here.
 *
 *   retry               Recover a failed or cancelled analysis exactly like the
 *                       UI Retry: the same analysis run continues, so completed
 *                       AI chunks are reused, and the run gets a fresh time
 *                       ceiling. Any other report state is refused.
 *
 *   unlink-placeholder-cves
 *                       Unlink entities named by a CVE placeholder
 *                       ("CVE-2026-XXXXX") from the report, and nothing else:
 *                       no document rebuild, no candidate, summary or
 *                       lifecycle change (a refresh of an older report may do
 *                       all of these). The shared entity row stays. Audited in
 *                       the same transaction.
 *
 *   link-asserted-cves  Link the CVE ids the stored document itself names
 *                       (assertedVulnerabilities.js) that the report's
 *                       entities lack, each with the sentence or table row
 *                       naming it. Adds links only: no relationship, no
 *                       candidate, summary or lifecycle change. Audited in the
 *                       same transaction.
 *
 *   set-publication-date
 *                       Fill a missing published_at from the retained source
 *                       copy with the pipeline's own extractor. A stored date
 *                       is never replaced and nothing is fetched. Audited in
 *                       the same transaction.
 *                       With --date and --evidence, store the date the
 *                       publisher states elsewhere (its feed, its blog index)
 *                       as a manual value, replacing an extracted one. A
 *                       manual or THIB date is never replaced.
 *
 *   node scripts/threat-library-report-maintenance.js dismiss-source --report <uuid> --source <uuid> [--apply] [--reason "..."]
 *   node scripts/threat-library-report-maintenance.js refresh-extraction --report <uuid> [--apply]
 *       [--accept-membership-changes --reason "..." [--preview-fingerprint <sha256 from a dry-run>]]
 *
 *   node scripts/threat-library-report-maintenance.js rerun-ai --report <uuid> [--apply]
 *       [--reopen --reason "..."] [--timeout-ms <n>]
 *   node scripts/threat-library-report-maintenance.js retry --report <uuid> [--apply] [--timeout-ms <n>]
 *   node scripts/threat-library-report-maintenance.js unlink-placeholder-cves --report <uuid> [--apply --reason "..."]
 *
 *   node scripts/threat-library-report-maintenance.js link-asserted-cves --report <uuid> [--apply --reason "..."]
 *   node scripts/threat-library-report-maintenance.js set-publication-date --report <uuid> [--date <YYYY-MM-DD> --evidence "<where the publisher states it>"] [--apply --reason "..."]
 *
 *   add-candidates      Add the named values the current extractor finds in the
 *                       STORED document and the report has no row for. Existing
 *                       rows, decisions, entities and relationships are not
 *                       touched; a value the extractor does not produce is
 *                       refused. A finalized report that would gain a pending
 *                       indicator needs --reopen.
 *
 *   node scripts/threat-library-report-maintenance.js add-candidates --report <uuid> --values <v1,v2> [--apply --reason "..." [--reopen]]
 *
 *                       The dry-run includes the membership guard verdict
 *                       (refreshMembershipGuard.js). A refresh whose diff is a
 *                       material Indicator loss is blocked by the worker unless
 *                       --accept-membership-changes is given with a reason
 *                       (recorded in the job dispatch and the audit event).
 */

import '../lib/ensure-db-password.js';
import pg from 'pg';
import { AUDIT_ACTION, AUDIT_SEVERITY, AUDIT_STATUS } from '../lib/auditConstants.js';
import { createAuditLogService } from '../lib/auditLogService.js';
import { reportAuditEntity, reportAuditSnapshot } from '../lib/threatLibrary/audit.js';
import {
  claimReportForMaintenance,
  createJob,
  getReportByPublicId,
  insertMissingCandidate,
  linkReportEntity,
  loadReportCandidateRows,
  loadReportEntityLinks,
  removeReportEntityLinks,
  restoreReportStatus,
  updateJob,
  upsertEntity
} from '../lib/threatLibrary/store.js';
import { collectAssertedCves, missingAssertedCves } from '../lib/threatLibrary/assertedVulnerabilities.js';
import { detectReportPublicationDate, normalizeSuppliedPublicationDate, resolvePublicationDateUpdate } from '../lib/threatLibrary/publicationDate.js';
import { readArtifactBuffer } from '../lib/threatLibrary/artifactStore.js';
import { getIocSourceByPublicId, transitionSource } from '../lib/threatLibrary/iocSources/store.js';
import { reopenReport } from '../lib/threatLibrary/reviewService.js';
import { isFinalizedReport } from '../lib/threatLibrary/reportLifecycleLock.js';
import { OVERRIDE_REASON_MIN_LENGTH } from '../lib/threatLibrary/finalizeGuard.js';
import { canDismiss } from '../lib/threatLibrary/iocSources/sourceState.js';
import {
  evaluateMaintenanceAction,
  MAINTENANCE_ALLOWED_STATUSES,
  THREAT_LIBRARY_JOB_MODES
} from '../lib/threatLibrary/jobModes.js';
import {
  computeExtractionRefresh,
  guardExtractionRefresh,
  linkedRowsLeavingDocument,
  membershipGuardSummary
} from '../lib/threatLibrary/extractionRefresh.js';

/** Fingerprint of the plan's material losses (the acceptance binds to it). */
function buildPlanFingerprint(report, previousRows, refreshed, linkedCandidateIds) {
  return guardExtractionRefresh(report, previousRows, refreshed, null, { linkedCandidateIds }).diff.material_fingerprint;
}
import {
  REFRESH_GUARD_THRESHOLDS,
  REFRESH_MEMBERSHIP_POLICIES,
  compactRefreshMembershipDiff,
  projectRefreshInventory
} from '../lib/threatLibrary/refreshMembershipGuard.js';
import {
  hasUsableDocument,
  isDocumentContractCurrent,
  rebuildDocumentFromRetainedSource,
  reselectReportTitle
} from '../lib/threatLibrary/extractionStages.js';
import { groundStoredPublisherEntities } from '../lib/threatLibrary/publisherEntityGrounding.js';
import { groundStoredVulnerabilities, isCvePlaceholderName } from '../lib/threatLibrary/vulnerabilityGrounding.js';
import { isReportIndicatorMember } from '../lib/threatLibrary/indicatorMembership.js';
import { isPendingActionableCandidate } from '../lib/threatLibrary/promotion.js';

const MAINTENANCE_ACTOR = Object.freeze({
  actorUsername: 'system:threat-library-maintenance',
  actorEmail: null,
  actorRole: 'system'
});

export function parseArgs(argv) {
  const [command, ...rest] = argv;
  const opt = (name) => {
    const i = rest.indexOf(`--${name}`);
    return i >= 0 ? rest[i + 1] : null;
  };
  return {
    command,
    apply: rest.includes('--apply'),
    report: opt('report'),
    source: opt('source'),
    reason: opt('reason') || 'Not an IOC dataset: ordinary site link (automatic IOC Source discovery retired)',
    explicitReason: opt('reason'),
    previewFingerprint: opt('preview-fingerprint'),
    values: (opt('values') || '').split(',').map((v) => v.trim()).filter(Boolean),
    date: opt('date'),
    evidence: opt('evidence'),
    reopen: rest.includes('--reopen'),
    acceptMembershipChanges: rest.includes('--accept-membership-changes'),
    timeoutMs: Number(opt('timeout-ms') || 600_000)
  };
}

function connectionConfig(readOnly) {
  return {
    host: process.env.DB_HOST || 'db',
    port: Number(process.env.DB_PORT || 5432),
    user: process.env.DB_USER || 'talonhound',
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME || 'talonhound',
    max: 3,
    ...(readOnly ? { options: '-c default_transaction_read_only=on' } : {})
  };
}

/**
 * Preconditions for dismissing a source without touching anything it produced.
 * Pure. Returns the list of violated preconditions (empty = safe).
 */
export function dismissPreconditions({ source, reportId, fileCount, linkCount }) {
  const problems = [];
  if (!source) return ['source_not_found'];
  if (Number(source.report_id) !== Number(reportId)) problems.push('source_belongs_to_another_report');
  if (String(source.lifecycle_status) === 'dismissed') return ['already_dismissed'];
  if (!canDismiss(source.lifecycle_status)) problems.push(`lifecycle_${source.lifecycle_status}_not_dismissable`);
  if (['running', 'succeeded'].includes(String(source.extraction_status))) problems.push(`extraction_${source.extraction_status}`);
  if (fileCount > 0) problems.push(`has_${fileCount}_source_files`);
  if (linkCount > 0) problems.push(`has_${linkCount}_extracted_candidate_links`);
  return problems;
}

async function dismissSource(pool, args) {
  const report = await getReportByPublicId(pool, args.report);
  if (!report) throw new Error(`report ${args.report} not found`);
  const source = await getIocSourceByPublicId(pool, args.source);
  const counts = source
    ? (await pool.query(
      `SELECT
         (SELECT COUNT(*)::int FROM threat_report_ioc_source_files WHERE source_id = $1) AS files,
         (SELECT COUNT(*)::int FROM threat_report_candidate_source_links WHERE source_id = $1) AS links`,
      [source.id]
    )).rows[0]
    : { files: 0, links: 0 };
  const problems = dismissPreconditions({ source, reportId: report.id, fileCount: counts.files, linkCount: counts.links });
  const snapshot = source && {
    source_public_id: source.public_id,
    canonical_url: source.canonical_url,
    discovery_method: source.discovery_method,
    lifecycle_status: source.lifecycle_status,
    inspection_status: source.inspection_status,
    extraction_status: source.extraction_status,
    files: counts.files,
    extracted_candidate_links: counts.links
  };
  if (problems.includes('already_dismissed')) return { action: 'noop', reason: 'already_dismissed', source: snapshot };
  if (problems.length) return { action: 'refused', problems, source: snapshot };
  if (!args.apply) return { action: 'would_dismiss', source: snapshot };

  const updated = await transitionSource(pool, source, 'dismiss', { dismissed_by: null });
  await createAuditLogService(pool).auditLog({
    ...MAINTENANCE_ACTOR,
    action: AUDIT_ACTION.THREAT_LIBRARY_IOC_SOURCE_DISMISSED,
    ...reportAuditEntity(report),
    severity: AUDIT_SEVERITY.INFO,
    status: AUDIT_STATUS.SUCCESS,
    source: 'maintenance_script',
    before: { lifecycle_status: source.lifecycle_status },
    after: { lifecycle_status: updated?.lifecycle_status || 'dismissed' },
    metadata: {
      ...reportAuditSnapshot(report),
      ...snapshot,
      reason: args.reason,
      initiated_by: MAINTENANCE_ACTOR.actorUsername
    }
  });
  return { action: 'dismissed', source: { ...snapshot, lifecycle_status: updated?.lifecycle_status } };
}

const key = (c) => `${c.candidate_type}\u0000${c.normalized_value}`;
const show = (k) => k.replace('\u0000', ':');

/**
 * Membership policy for a refresh run from CLI flags (protect unless the
 * operator explicitly accepts with a reason).
 */
export function refreshMembershipPolicyFromArgs(args) {
  if (!args.acceptMembershipChanges) return { ok: true, policy: null };
  const reason = String(args.explicitReason || '').trim();
  if (reason.length < REFRESH_GUARD_THRESHOLDS.acceptanceReasonMinChars) {
    return { ok: false, code: 'acceptance_reason_missing' };
  }
  return {
    ok: true,
    policy: {
      mode: REFRESH_MEMBERSHIP_POLICIES.ACCEPT,
      reason,
      // Pinned to a reviewed dry-run when given; else bound to the plan computed
      // right before dispatch (the worker re-checks it either way).
      preview_fingerprint: args.previewFingerprint || null,
      // Must equal extractionRefresh.MAINTENANCE_CLI_ACTOR (the worker resolves it to `system`).
      requested_by: MAINTENANCE_ACTOR.actorUsername,
      requested_at: new Date().toISOString()
    }
  };
}

/**
 * What a Refresh extraction would change (reads only).
 * `candidates.removed` lists only rows the refresh would delete; rows an IOC
 * Source provides are listed in `candidates.kept_by_linked_source`.
 */
export async function planRefresh(pool, report, membershipPolicy = null) {
  let document = report.canonical_document;
  let documentRebuilt = false;
  if (!hasUsableDocument(document)) return { refusable: 'refresh_document_missing' };
  if (!isDocumentContractCurrent(report, document)) {
    const rebuilt = await rebuildDocumentFromRetainedSource(pool, report);
    if (!rebuilt) return { refusable: 'refresh_source_unavailable' };
    document = rebuilt.document;
    documentRebuilt = true;
  }
  const title = await reselectReportTitle(pool, report, { document });
  document = title.document;
  const previousRows = await loadReportCandidateRows(pool, report.id);
  const refreshed = await computeExtractionRefresh(pool, { report, document, previousRows, documentRebuilt });
  const linkedCandidateIds = await linkedRowsLeavingDocument(pool, previousRows, refreshed.candidates);
  const inventory = projectRefreshInventory({ previousRows, nextCandidates: refreshed.candidates, linkedCandidateIds });
  const deleted = new Set(inventory.removed);
  const indicators = (rows) => rows.filter((r) => isReportIndicatorMember(r)).map(key).sort();
  const beforeIndicators = indicators(previousRows);
  const afterIndicators = indicators(refreshed.candidates);
  const entities = await loadReportEntityLinks(pool, report.id);
  const vuln = groundStoredVulnerabilities({ summary: report.summary ?? null, entities }, refreshed.document);
  const publisher = groundStoredPublisherEntities(
    { summary: vuln.summary_changed ? vuln.summary : report.summary ?? null, entities },
    { report, document: refreshed.document }
  );
  const analystRows = previousRows.filter((r) => r.review_status && r.review_status !== 'pending');
  const policy = membershipPolicy && !membershipPolicy.preview_fingerprint
    ? { ...membershipPolicy, preview_fingerprint: buildPlanFingerprint(report, previousRows, refreshed, linkedCandidateIds) }
    : membershipPolicy;
  // The CLI operator (server shell) accepts as `system`, exactly as the worker resolves it.
  const { diff, guard } = guardExtractionRefresh(report, previousRows, refreshed, policy, { linkedCandidateIds, acceptorRole: policy ? 'system' : null });
  const compactDiff = compactRefreshMembershipDiff(diff);
  return {
    document_rebuilt: documentRebuilt,
    membership_guard: membershipGuardSummary(guard, compactDiff),
    membership_diff: compactDiff,
    title: { current: report.title, next: title.changed ? title.title : report.title, changed: title.changed, source: title.source || null },
    candidates: {
      before: inventory.before,
      after: inventory.after,
      added: inventory.added.map(show),
      removed: inventory.removed.map(show),
      kept_by_linked_source: inventory.kept_by_linked_source.map(show)
    },
    indicators: {
      before: beforeIndicators.length,
      after: afterIndicators.length,
      unchanged: JSON.stringify(beforeIndicators) === JSON.stringify(afterIndicators)
    },
    analyst_reviewed_rows: analystRows.map((r) => ({ identity: show(key(r)), review_status: r.review_status, kept: !deleted.has(key(r)) })),
    entity_links_to_unlink: [...vuln.entity_ids_removed, ...publisher.entity_ids_removed],
    publisher_entities_removed: publisher.entities_removed,
    summary: {
      changed: vuln.summary_changed || publisher.summary_changed,
      next: publisher.summary_changed ? publisher.summary : vuln.summary_changed ? vuln.summary : report.summary
    }
  };
}

async function waitForJob(pool, jobId, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const { rows } = await pool.query(`SELECT status, stage, error_message, progress FROM threat_library_jobs WHERE id = $1`, [jobId]);
    const job = rows[0];
    if (job && ['completed', 'failed', 'cancelled'].includes(job.status)) return job;
    if (Date.now() > deadline) return { ...job, status: 'timeout' };
    await new Promise((r) => setTimeout(r, 1000));
  }
}

async function refreshExtraction(pool, args) {
  const report = await getReportByPublicId(pool, args.report);
  if (!report) throw new Error(`report ${args.report} not found`);
  const mode = THREAT_LIBRARY_JOB_MODES.REFRESH_EXTRACTION;
  const gate = evaluateMaintenanceAction(report, mode);
  if (!gate.ok) return { action: 'refused', code: gate.code, message: gate.message };
  const { rows: active } = await pool.query(
    `SELECT id FROM threat_library_jobs WHERE report_id = $1 AND status = ANY(ARRAY['queued','running']) LIMIT 1`,
    [report.id]
  );
  if (active[0]) return { action: 'refused', code: 'analysis_already_running' };
  const policy = refreshMembershipPolicyFromArgs(args);
  if (!policy.ok) return { action: 'refused', code: policy.code };
  const plan = await planRefresh(pool, report, policy.policy);
  if (plan.refusable) return { action: 'refused', code: plan.refusable };
  if (policy.policy && args.previewFingerprint && args.previewFingerprint !== plan.membership_diff?.material_fingerprint) {
    return { action: 'refused', code: 'preview_stale', plan };
  }
  const dispatchPolicy = policy.policy
    ? { ...policy.policy, preview_fingerprint: args.previewFingerprint || plan.membership_diff?.material_fingerprint || null }
    : null;
  if (!args.apply) return { action: 'would_refresh', plan };

  const dispatch = { jobType: mode, ...(dispatchPolicy ? { membershipPolicy: dispatchPolicy } : {}) };
  const run = await runMaintenanceJob(pool, report, mode, dispatch, args.timeoutMs);
  if (run.refused) return { action: 'refused', code: run.refused };
  const { jobRow, job } = run;
  return { action: 'refreshed', job_id: jobRow.public_id, status: job.status, refresh: job.progress?.refresh || null, error: job.error_message || null, plan };
}

/**
 * Claim the report, queue one job, dispatch it to the Threat Library worker and
 * wait: the sequence of the UI maintenance routes (acceptMaintenanceJob).
 */
async function runMaintenanceJob(pool, report, mode, dispatch, timeoutMs) {
  await import('../lib/ensure-redis-password.js');
  const { default: IORedis } = await import('ioredis');
  const { Queue } = await import('bullmq');
  const { getRedisUrl } = await import('../lib/redis-url.js');
  const { getThreatLibraryQueueName } = await import('../lib/threatLibrary/queueConfig.js');
  const { createExclusivePipelineJob, dispatchQueuedThreatLibraryAnalyses, enqueueClaimedThreatLibraryJob } = await import('../lib/threatLibrary/analysisConcurrency.js');
  const redis = new IORedis(getRedisUrl(), { maxRetriesPerRequest: null });
  const queue = new Queue(getThreatLibraryQueueName(), { connection: redis });
  const restoreStatus = { analysis_status: report.analysis_status, import_status: report.import_status };
  const progress = { stage: 'pending', mode, requested_at: new Date().toISOString() };
  try {
    const claimed = await claimReportForMaintenance(pool, report.id, {
      allowedStatuses: MAINTENANCE_ALLOWED_STATUSES[mode],
      analysisProgress: progress
    });
    if (!claimed) return { refused: 'analysis_already_running' };
    let jobRow = null;
    try {
      if (mode !== THREAT_LIBRARY_JOB_MODES.REFRESH_EXTRACTION) {
        const exclusive = await createExclusivePipelineJob(pool, { reportId: report.id, jobType: mode, requestedBy: null });
        // A concurrent request created the job first; it owns the report status.
        if (!exclusive.created) return { refused: 'analysis_already_running' };
        jobRow = exclusive.job;
      } else {
        jobRow = await createJob(pool, { reportId: report.id, jobType: mode, requestedBy: null });
      }
      await updateJob(pool, jobRow.id, { status: 'queued', stage: 'queued', progress: { ...progress, dispatch: { ...dispatch, restoreStatus } } });
      await dispatchQueuedThreatLibraryAnalyses(pool, { enqueue: (job) => enqueueClaimedThreatLibraryJob(queue, job) });
    } catch (err) {
      if (jobRow) await updateJob(pool, jobRow.id, { status: 'failed', stage: 'queued', error_message: 'dispatch_failed' }).catch(() => {});
      await restoreReportStatus(pool, report.id, restoreStatus, report.analysis_progress || {}).catch(() => {});
      throw err;
    }
    return { jobRow, job: await waitForJob(pool, jobRow.id, timeoutMs) };
  } finally {
    await queue.close().catch(() => {});
    redis.disconnect();
  }
}

/**
 * What a rerun-ai request may do with this report. Pure.
 * @param {object} report threat_reports row
 * @param {{ reopen?: boolean, explicitReason?: string|null }} args
 * @returns {{ ok: true, reopen: boolean } | { ok: false, code: string, message?: string }}
 */
export function planRerunAi(report, args) {
  if (report.superseded_by_report_id) return { ok: false, code: 'report_superseded' };
  if (isFinalizedReport(report) && report.source_type !== 'thib' && args.reopen) {
    return String(args.explicitReason || '').trim().length >= OVERRIDE_REASON_MIN_LENGTH
      ? { ok: true, reopen: true }
      : { ok: false, code: 'reopen_reason_required' };
  }
  const gate = evaluateMaintenanceAction(report, THREAT_LIBRARY_JOB_MODES.RERUN_AI);
  return gate.ok ? { ok: true, reopen: false } : { ok: false, code: gate.code, message: gate.message };
}

async function rerunAi(pool, args) {
  let report = await getReportByPublicId(pool, args.report);
  if (!report) throw new Error(`report ${args.report} not found`);
  const plan = planRerunAi(report, args);
  if (!plan.ok) return { action: 'refused', code: plan.code, message: plan.message };
  if (!args.apply) return { action: 'would_rerun_ai', reopen: plan.reopen, analysis_status: report.analysis_status };
  if (plan.reopen) {
    const service = createAuditLogService(pool);
    const reopened = await reopenReport(pool, report.id, {
      reason: args.explicitReason,
      audit: {
        auditLogInTransaction: (client, event) =>
          service.auditLogInTransaction(client, { ...event, ...MAINTENANCE_ACTOR, source: 'maintenance_script' })
      }
    });
    if (!reopened.ok) return { action: 'refused', code: reopened.code, message: reopened.error };
    report = await getReportByPublicId(pool, args.report);
  }
  const mode = THREAT_LIBRARY_JOB_MODES.RERUN_AI;
  const run = await runMaintenanceJob(pool, report, mode, {
    jobType: mode, sourceUrl: report.source_url || undefined, resumeAnalysis: true, newAnalysisRun: true
  }, args.timeoutMs);
  if (run.refused) return { action: 'refused', code: run.refused, reopened: plan.reopen };
  const after = await getReportByPublicId(pool, args.report);
  return {
    action: 'ai_rerun',
    reopened: plan.reopen,
    job_id: run.jobRow.public_id,
    status: run.job.status,
    error: run.job.error_message || null,
    analysis_status: after.analysis_status
  };
}

/**
 * What a retry request may do with this report. Pure.
 * @param {object} report threat_reports row
 * @returns {{ ok: true } | { ok: false, code: string, message?: string }}
 */
export function planRetry(report) {
  if (report.superseded_by_report_id) return { ok: false, code: 'report_superseded' };
  const gate = evaluateMaintenanceAction(report, THREAT_LIBRARY_JOB_MODES.RETRY);
  return gate.ok ? { ok: true } : { ok: false, code: gate.code, message: gate.message };
}

async function retryAnalysis(pool, args) {
  const report = await getReportByPublicId(pool, args.report);
  if (!report) throw new Error(`report ${args.report} not found`);
  const plan = planRetry(report);
  if (!plan.ok) return { action: 'refused', code: plan.code, message: plan.message };
  if (!args.apply) {
    return { action: 'would_retry', analysis_status: report.analysis_status, failure_code: report.failure_code || null };
  }
  const mode = THREAT_LIBRARY_JOB_MODES.RETRY;
  const run = await runMaintenanceJob(pool, report, mode, {
    jobType: mode, sourceUrl: report.source_url || undefined, resumeAnalysis: true, newAnalysisRun: false
  }, args.timeoutMs);
  if (run.refused) return { action: 'refused', code: run.refused };
  const after = await getReportByPublicId(pool, args.report);
  return {
    action: 'retried',
    job_id: run.jobRow.public_id,
    status: run.job.status,
    error: run.job.error_message || null,
    analysis_status: after.analysis_status
  };
}

/**
 * Unlink CVE-placeholder entities from one report (see the header).
 * @param {import('pg').Pool} pool
 * @param {{ report: string, apply?: boolean, explicitReason?: string|null }} args
 */
export async function unlinkPlaceholderCves(pool, args, { auditService = createAuditLogService(pool) } = {}) {
  const report = await getReportByPublicId(pool, args.report);
  if (!report) throw new Error(`report ${args.report} not found`);
  const placeholders = async (db) => (await loadReportEntityLinks(db, report.id)).filter((e) => isCvePlaceholderName(e.name));
  const found = await placeholders(pool);
  if (!found.length) return { action: 'noop', entities: [] };
  if (!args.apply) return { action: 'would_unlink', entities: found };
  const reason = String(args.explicitReason || '').trim();
  if (!reason) return { action: 'refused', code: 'reason_required' };
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Same row the maintenance jobs claim, so a running analysis is not raced.
    const { rows } = await client.query(`SELECT analysis_status FROM threat_reports WHERE id = $1 FOR UPDATE`, [report.id]);
    const { rows: active } = await client.query(
      `SELECT id FROM threat_library_jobs WHERE report_id = $1 AND status = ANY(ARRAY['queued','running']) LIMIT 1`,
      [report.id]
    );
    if (!rows[0] || active[0]) {
      await client.query('ROLLBACK');
      return { action: 'refused', code: 'analysis_already_running' };
    }
    const entities = await placeholders(client);
    const removed = await removeReportEntityLinks(client, report.id, entities.map((e) => e.entity_id));
    await auditService.auditLogInTransaction(client, {
      ...MAINTENANCE_ACTOR,
      action: AUDIT_ACTION.THREAT_LIBRARY_ENTITY_LINKS_REMOVED,
      ...reportAuditEntity(report),
      severity: AUDIT_SEVERITY.INFO,
      status: AUDIT_STATUS.SUCCESS,
      source: 'maintenance_script',
      metadata: { ...reportAuditSnapshot(report), entities, ...removed, reason, initiated_by: MAINTENANCE_ACTOR.actorUsername }
    });
    await client.query('COMMIT');
    return { action: 'unlinked', entities, ...removed };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

/**
 * One audited metadata correction of a report: the row is locked (the same row
 * the maintenance jobs claim), a live job refuses it, and the audit event
 * commits with the change. `write` returns the audit fields, or null when there
 * is nothing left to do under the lock.
 */
async function correctReportMetadata(pool, report, { action, reason, auditService, write }) {
  if (report.superseded_by_report_id || report.deleted_at) return { action: 'refused', code: 'report_not_active' };
  if (String(reason || '').trim().length < OVERRIDE_REASON_MIN_LENGTH) return { action: 'refused', code: 'reason_required' };
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(`SELECT * FROM threat_reports WHERE id = $1 FOR UPDATE`, [report.id]);
    const { rows: active } = await client.query(
      `SELECT id FROM threat_library_jobs WHERE report_id = $1 AND status = ANY(ARRAY['queued','running']) LIMIT 1`,
      [report.id]
    );
    if (!rows[0] || active[0]) {
      await client.query('ROLLBACK');
      return { action: 'refused', code: 'analysis_already_running' };
    }
    const change = await write(client, rows[0]);
    if (!change) {
      await client.query('ROLLBACK');
      return { action: 'noop' };
    }
    const { metadata, ...states } = change;
    await auditService.auditLogInTransaction(client, {
      ...MAINTENANCE_ACTOR,
      action,
      ...reportAuditEntity(report),
      severity: AUDIT_SEVERITY.INFO,
      status: AUDIT_STATUS.SUCCESS,
      source: 'maintenance_script',
      ...states,
      metadata: { ...reportAuditSnapshot(report), ...metadata, reason: String(reason).trim(), initiated_by: MAINTENANCE_ACTOR.actorUsername }
    });
    await client.query('COMMIT');
    return { action: 'applied', ...change };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Link the CVE ids the stored document names and the report's entities lack.
 * @param {import('pg').Pool} pool
 * @param {{ report: string, apply?: boolean, explicitReason?: string|null }} args
 */
export async function linkAssertedCves(pool, args, { auditService = createAuditLogService(pool) } = {}) {
  const report = await getReportByPublicId(pool, args.report);
  if (!report) throw new Error(`report ${args.report} not found`);
  const asserted = collectAssertedCves(report.canonical_document, { sourceUrl: report.source_url });
  const missing = missingAssertedCves(asserted, await loadReportEntityLinks(pool, report.id));
  if (!missing.length) return { action: 'noop', named: asserted.length, entities: [] };
  if (!args.apply) return { action: 'would_link', named: asserted.length, entities: missing };
  return correctReportMetadata(pool, report, {
    action: AUDIT_ACTION.THREAT_LIBRARY_ENTITY_LINKS_ADDED,
    reason: args.explicitReason,
    auditService,
    write: async (client) => {
      const entities = missingAssertedCves(asserted, await loadReportEntityLinks(client, report.id));
      if (!entities.length) return null;
      for (const cve of entities) {
        const row = await upsertEntity(client, { entity_type: 'vulnerability', name: cve.name });
        await linkReportEntity(client, report.id, row.id, { evidence_text: cve.evidence_text, block_id: cve.block_id, section: cve.zone });
      }
      return { metadata: { links_added: entities.length, entities: entities.map(({ name, block_id, zone }) => ({ name, block_id, zone })) } };
    }
  });
}

async function readRetainedHtml(pool, reportId) {
  const { rows } = await pool.query(
    `SELECT storage_key FROM threat_report_artifacts
     WHERE report_id = $1 AND artifact_type = 'url_fetch' AND storage_key IS NOT NULL
     ORDER BY id DESC LIMIT 1`,
    [reportId]
  );
  return rows[0] ? (await readArtifactBuffer(rows[0].storage_key)).toString('utf8') : null;
}

const PUBLICATION_DATE_FIELDS = ['published_at', 'published_at_source', 'published_at_precision', 'published_at_raw'];

/** Replace an extracted (or missing) date by one the publisher states outside the stored copy. */
async function correctPublicationDate(pool, report, args, auditService) {
  const evidence = String(args.evidence || '').trim();
  if (!evidence) return { action: 'refused', code: 'evidence_required' };
  const fields = /^\d{4}-\d{2}-\d{2}$/.test(args.date) ? normalizeSuppliedPublicationDate(args.date, 'manual') : null;
  if (!fields) return { action: 'refused', code: 'invalid_date' };
  const stored = (row) => Object.fromEntries(PUBLICATION_DATE_FIELDS.map((f) => [f, row[f] ?? null]));
  const isSupplied = (row) => Boolean(row.published_at) && ['manual', 'thib'].includes(row.published_at_source);
  if (isSupplied(report)) return { action: 'noop', reason: `existing_${report.published_at_source}`, published_at: report.published_at };
  if (!args.apply) return { action: 'would_correct', before: stored(report), fields, evidence };
  return correctReportMetadata(pool, report, {
    action: AUDIT_ACTION.THREAT_LIBRARY_PUBLICATION_DATE_SET,
    reason: args.explicitReason,
    auditService,
    write: async (client, locked) => {
      if (isSupplied(locked)) return null;
      await client.query(
        `UPDATE threat_reports
         SET published_at = $2, published_at_source = $3, published_at_precision = $4, published_at_raw = $5, updated_at = NOW()
         WHERE id = $1`,
        [report.id, ...PUBLICATION_DATE_FIELDS.map((f) => fields[f])]
      );
      return { before: stored(locked), after: fields, metadata: { evidence } };
    }
  });
}

/**
 * Fill a missing publication date from the retained source, or correct it with
 * an operator-supplied date and its evidence.
 * @param {import('pg').Pool} pool
 * @param {{ report: string, date?: string|null, evidence?: string|null, apply?: boolean, explicitReason?: string|null }} args
 */
export async function setPublicationDate(pool, args, { auditService = createAuditLogService(pool), loadHtml = readRetainedHtml } = {}) {
  const report = await getReportByPublicId(pool, args.report);
  if (!report) throw new Error(`report ${args.report} not found`);
  if (args.date || args.evidence) return correctPublicationDate(pool, report, args, auditService);
  if (report.published_at) return { action: 'noop', reason: 'already_populated', published_at: report.published_at };
  const detection = detectReportPublicationDate({
    sourceType: report.source_type,
    sourceUrl: report.source_url,
    html: report.source_type === 'url' ? await loadHtml(pool, report.id) : null,
    document: report.canonical_document
  });
  const update = resolvePublicationDateUpdate(report, detection);
  if (update.action !== 'write') return { action: 'noop', reason: detection.reason || update.reason };
  const { fields } = update;
  if (!args.apply) return { action: 'would_set', fields, evidence: detection.evidence };
  return correctReportMetadata(pool, report, {
    action: AUDIT_ACTION.THREAT_LIBRARY_PUBLICATION_DATE_SET,
    reason: args.explicitReason,
    auditService,
    write: async (client) => {
      const { rowCount } = await client.query(
        `UPDATE threat_reports
         SET published_at = $2, published_at_source = $3, published_at_precision = $4, published_at_raw = $5, updated_at = NOW()
         WHERE id = $1 AND published_at IS NULL`,
        [report.id, fields.published_at, fields.published_at_source, fields.published_at_precision, fields.published_at_raw]
      );
      if (!rowCount) return null;
      return { before: { published_at: null }, after: fields, metadata: { extractor: detection.extractor, evidence: detection.evidence } };
    }
  });
}

/**
 * Add named values the extractor finds in the stored document (additive only).
 * @param {import('pg').Pool} pool
 * @param {{ report: string, values: string[], apply?: boolean, reopen?: boolean, explicitReason?: string|null }} args
 */
export async function addCandidates(pool, args, { auditService = createAuditLogService(pool) } = {}) {
  const report = await getReportByPublicId(pool, args.report);
  if (!report) throw new Error(`report ${args.report} not found`);
  if (!args.values?.length) return { action: 'refused', code: 'values_required' };
  if (!hasUsableDocument(report.canonical_document)) return { action: 'refused', code: 'document_missing' };
  const previousRows = await loadReportCandidateRows(pool, report.id);
  const { candidates } = await computeExtractionRefresh(pool, { report, document: report.canonical_document, previousRows });
  const wanted = candidates.filter((c) => args.values.includes(c.normalized_value));
  const unknown = args.values.filter((v) => !wanted.some((c) => c.normalized_value === v));
  if (unknown.length) return { action: 'refused', code: 'not_extracted', values: unknown };
  const existing = new Set(previousRows.map(key));
  const missing = wanted.filter((c) => !existing.has(key(c)));
  const show = (c) => ({
    candidate_type: c.candidate_type, normalized_value: c.normalized_value, assessment: c.assessment, role: c.role,
    source_assertion: c.source_assertion, block_id: c.block_id, pending_indicator: isPendingActionableCandidate({ review_status: 'pending', ...c })
  });
  const planned = missing.map(show);
  if (!missing.length) return { action: 'noop', candidates: [] };
  const needsReopen = isFinalizedReport(report) && planned.some((c) => c.pending_indicator);
  if (!args.apply) return { action: 'would_add', needs_reopen: needsReopen, candidates: planned };
  if (needsReopen && !args.reopen) return { action: 'refused', code: 'reopen_required', candidates: planned };
  return correctReportMetadata(pool, report, {
    action: AUDIT_ACTION.THREAT_LIBRARY_CANDIDATES_ADDED,
    reason: args.explicitReason,
    auditService,
    write: async (client, locked) => {
      const added = [];
      for (const c of missing) if (await insertMissingCandidate(client, report.id, c)) added.push(show(c));
      if (!added.length) return null;
      if (isFinalizedReport(locked) && added.some((c) => c.pending_indicator)) {
        // Same transaction: the report is never finalized with a pending indicator.
        const reopened = args.reopen
          ? await reopenReport(client, report.id, {
              reason: args.explicitReason,
              audit: { auditLogInTransaction: (tx, event) => auditService.auditLogInTransaction(tx, { ...event, ...MAINTENANCE_ACTOR, source: 'maintenance_script' }) }
            })
          : { ok: false, code: 'reopen_required' };
        if (!reopened.ok) throw Object.assign(new Error(`reopen refused: ${reopened.code}`), { code: reopened.code });
      }
      return { metadata: { candidates_added: added.length, candidates: added } };
    }
  });
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const commands = { 'dismiss-source': dismissSource, 'refresh-extraction': refreshExtraction, 'rerun-ai': rerunAi, retry: retryAnalysis, 'unlink-placeholder-cves': unlinkPlaceholderCves, 'link-asserted-cves': linkAssertedCves, 'set-publication-date': setPublicationDate, 'add-candidates': addCandidates };
  if (!args.report || !commands[args.command]) {
    console.error('usage: threat-library-report-maintenance.js <dismiss-source|refresh-extraction|rerun-ai|retry|unlink-placeholder-cves|link-asserted-cves|set-publication-date|add-candidates> --report <uuid> [--source <uuid>] [--apply]');
    process.exit(2);
  }
  const pool = new pg.Pool(connectionConfig(!args.apply));
  try {
    const result = await commands[args.command](pool, args);
    console.log(JSON.stringify({ mode: args.apply ? 'apply' : 'dry-run', command: args.command, report: args.report, ...result }, null, 2));
  } finally {
    await pool.end();
  }
}

const invokedDirectly = process.argv[1] && /threat-library-report-maintenance\.js$/.test(process.argv[1]);
if (invokedDirectly) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
