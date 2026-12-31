/**
 * What the Threat Library worker records when a job delivery fails.
 *
 * The report and its job change in one fenced transaction, so a crash between
 * the two can never leave a report in an active stage with a finished job, and
 * a delivery that lost its job to another worker writes nothing.
 */
import { AI_FAILURE_CODES } from './ai/timeouts.js';
import { auditAnalysisOutcome } from './audit.js';
import { createFencedDb } from './jobFence.js';
import { isIocSourceJobMode, THREAT_LIBRARY_JOB_MODES } from './jobModes.js';
import { isActiveAnalysisStatus } from './retryState.js';
import { getReportById, updateJob, updateReportStatus } from './store.js';

/**
 * @param {import('pg').Pool} pool
 * @param {{ reportId: number, jobId: number, ownerToken: string|null|undefined, mode: string, error?: Error|null }} failure
 *   `ownerToken` is empty when the delivery failed before it owned the job
 *   (e.g. the claim itself failed): the job is not ours to mark, recovery
 *   re-queues a stale claim.
 * @param {{ auditService?: object }} [deps]
 * @returns {Promise<{ recorded: boolean, reason?: string, report_failed?: boolean }>}
 */
export async function recordWorkerFailure(pool, failure, deps = {}) {
  const { reportId, jobId, ownerToken, error } = failure;
  if (!ownerToken) return { recorded: false, reason: 'not_owner' };
  const mode = String(failure.mode || '');
  const sourceJob = isIocSourceJobMode(mode);
  let reportFailed = false;
  try {
    await createFencedDb(pool, { jobId, ownerToken }).transaction(async (client) => {
      const report = await getReportById(client, reportId);
      // Any active stage: a report left in extracting / matching has no job to finish it.
      // A refresh keeps its report's prior status, which reconcileStrandedReports restores.
      if (!sourceJob && mode !== THREAT_LIBRARY_JOB_MODES.REFRESH_EXTRACTION && report && isActiveAnalysisStatus(report.analysis_status)) {
        await updateReportStatus(client, reportId, {
          analysis_status: 'failed',
          import_status: 'failed',
          failure_stage: report.analysis_status,
          failure_code: 'worker_failed',
          failure_reason: error?.message || 'Threat Library worker failed'
        });
        reportFailed = true;
      }
      await updateJob(client, jobId, {
        status: 'failed',
        stage: sourceJob ? mode : 'analyzing',
        error_message: error?.message || 'worker failed'
      });
    });
  } catch (err) {
    if (err?.code === AI_FAILURE_CODES.JOB_OWNERSHIP_LOST) return { recorded: false, reason: err.code };
    throw err;
  }
  if (!sourceJob && deps.auditService) {
    await auditAnalysisOutcome(pool, deps.auditService, { reportId, jobId, ok: false, code: 'worker_failed', summary: null });
  }
  return { recorded: true, report_failed: reportFailed };
}
