import test from 'node:test';
import assert from 'node:assert/strict';
import { dismissPreconditions, parseArgs, planRerunAi, planRetry, refreshMembershipPolicyFromArgs } from '../../scripts/threat-library-report-maintenance.js';

const pending = {
  report_id: 18651,
  lifecycle_status: 'discovered',
  inspection_status: 'pending',
  extraction_status: 'pending',
  discovery_method: 'auto'
};

test('dismiss preconditions: a pending source that produced nothing may be dismissed', () => {
  assert.deepEqual(dismissPreconditions({ source: pending, reportId: 18651, fileCount: 0, linkCount: 0 }), []);
});

test('dismiss preconditions: anything that already produced data, or another report, is refused', () => {
  assert.deepEqual(dismissPreconditions({ source: null, reportId: 1, fileCount: 0, linkCount: 0 }), ['source_not_found']);
  assert.deepEqual(dismissPreconditions({ source: pending, reportId: 1, fileCount: 0, linkCount: 0 }), ['source_belongs_to_another_report']);
  assert.deepEqual(dismissPreconditions({ source: pending, reportId: 18651, fileCount: 2, linkCount: 5 }), ['has_2_source_files', 'has_5_extracted_candidate_links']);
  assert.deepEqual(
    dismissPreconditions({ source: { ...pending, lifecycle_status: 'extracted', extraction_status: 'succeeded' }, reportId: 18651, fileCount: 0, linkCount: 0 }),
    ['lifecycle_extracted_not_dismissable', 'extraction_succeeded']
  );
  assert.deepEqual(dismissPreconditions({ source: { ...pending, lifecycle_status: 'dismissed' }, reportId: 18651, fileCount: 0, linkCount: 0 }), ['already_dismissed']);
});

test('arguments: dry-run unless --apply', () => {
  const a = parseArgs(['dismiss-source', '--report', 'r', '--source', 's']);
  assert.equal(a.apply, false);
  assert.equal(a.source, 's');
  assert.equal(parseArgs(['refresh-extraction', '--report', 'r', '--apply']).apply, true);
});

test('refresh membership policy: protect unless --accept-membership-changes with an explicit reason', () => {
  assert.deepEqual(refreshMembershipPolicyFromArgs(parseArgs(['refresh-extraction', '--report', 'r', '--apply'])), { ok: true, policy: null });
  assert.deepEqual(
    refreshMembershipPolicyFromArgs(parseArgs(['refresh-extraction', '--report', 'r', '--apply', '--accept-membership-changes'])),
    { ok: false, code: 'acceptance_reason_missing' },
    'the dismiss default reason never counts as an acceptance reason'
  );
  const accepted = refreshMembershipPolicyFromArgs(parseArgs([
    'refresh-extraction', '--report', 'r', '--apply', '--accept-membership-changes', '--reason', 'Parser fix reviewed in preview'
  ]));
  assert.equal(accepted.ok, true);
  assert.equal(accepted.policy.mode, 'accept');
  assert.equal(accepted.policy.reason, 'Parser fix reviewed in preview');
  assert.equal(accepted.policy.requested_by, 'system:threat-library-maintenance');
});

test('rerun-ai: a finalized report needs --reopen with a reason; a superseded one is refused', () => {
  const args = (...extra) => parseArgs(['rerun-ai', '--report', 'r', ...extra]);
  const finalized = { analysis_status: 'ready', import_status: 'ready', source_type: 'url' };
  const inReview = { analysis_status: 'review_required', import_status: 'review_required', source_type: 'url' };
  const reason = ['--reason', 'AI provider was offline at import'];
  assert.deepEqual(planRerunAi(inReview, args()), { ok: true, reopen: false });
  assert.equal(planRerunAi(finalized, args(...reason)).code, 'rerun_ai_not_allowed');
  assert.equal(planRerunAi(finalized, args('--reopen')).code, 'reopen_reason_required');
  assert.equal(planRerunAi(finalized, args('--reopen', '--reason', 'short')).code, 'reopen_reason_required');
  assert.deepEqual(planRerunAi(finalized, args('--reopen', ...reason)), { ok: true, reopen: true });
  assert.equal(planRerunAi({ ...inReview, superseded_by_report_id: 5 }, args()).code, 'report_superseded');
  assert.equal(planRerunAi({ ...inReview, analysis_status: 'failed' }, args('--reopen', ...reason)).code, 'rerun_ai_not_allowed');
});

test('retry: only a failed or cancelled, live report is recovered', () => {
  const report = (analysis_status, extra = {}) => ({ analysis_status, source_type: 'url', ...extra });
  assert.deepEqual(planRetry(report('failed')), { ok: true });
  assert.deepEqual(planRetry(report('cancelled')), { ok: true });
  for (const status of ['ready', 'review_required', 'analyzing', 'pending']) {
    assert.equal(planRetry(report(status)).code, 'retry_not_applicable', status);
  }
  assert.equal(planRetry(report('failed', { superseded_by_report_id: 5 })).code, 'report_superseded');
  assert.equal(planRetry(report('failed', { source_type: 'thib' })).code, 'thib_not_reanalyzable');
});
