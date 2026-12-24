/**
 * Review-table helpers: evidence-filtered indicator set, provenance labels,
 * checkpoint-aware failure detail.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_REVIEW_FILTER,
  DEFAULT_SOURCE_FILTER,
  DEFAULT_MATCH_FILTER,
  PRIMARY_REVIEW_VIEWS,
  SOURCE_FILTERS,
  MATCH_FILTERS,
  REVIEW_FILTERS,
  describeAnalysisFailureDetail,
  describeSourceFailure,
  describeCandidateProvenance,
  isPublisherAuthoritativeReportIocMember,
  isReviewIndicator,
  matchReviewFilter,
  matchReviewDimensions,
  normalizeReviewFilterState,
  describeIndicatorInventorySummary,
  reviewFiltersAreDefault,
  withInferredPublisherIocScope,
  DEFAULT_PAGE_SIZE,
  PAGE_SIZES,
  filterReviewCandidates,
  paginateRows,
  parseReviewTableUrlState,
  serializeReviewTableUrlState,
  iocResultLabel,
  applyPromotionResults,
  formatCreateIocSummary,
  describeReviewFeedback,
  describeCreateIocFeedback,
  describePromoteBlocker,
  describePromoteFeedback,
  formatPromoteConfirmDetail,
  isNeedsAttentionCandidate,
  describeReviewToolbar,
  isContextOnlyCandidate,
  selectionForAction,
  toggleExplicitSelection,
  togglePageExplicit,
  toggleExcludedId,
  togglePageExcluded,
  headerCheckState,
  describeSelectionBanner,
  buildAllMatchingReviewBody,
  describeBulkActionConfirm,
  describeAcrossPagesOutcome,
  reviewFiltersEqual,
  selectionScopeLabel,
  isReviewActionableIndicator,
  isUnionReviewIndicator,
  isLinkedOnlyReviewIndicator,
  classifyCreateOutcome,
  describeCreateIocOperationPanel,
  isCreateIocAmbiguousFailure,
  formatElapsedMs,
  writeCreateIocSession,
  readCreateIocSession,
  clearCreateIocSession,
  CREATE_IOC_SESSION_KEY
} from './candidateReview.js';

const explicitUrl = {
  candidate_type: 'url',
  normalized_value: 'http://217.60.36.94/unicorn/mort.php',
  assessment: 'malicious',
  match_state: 'new',
  review_status: 'pending',
  is_ioc: true,
  source_assertion: 'explicit_c2',
  evidence: {
    source_assertion: 'explicit_c2',
    decision_source: 'deterministic',
    occurrence_count: 2,
    zones: ['report_body', 'c2_section'],
    parsed: { host: '217.60.36.94', host_kind: 'ip' },
    occurrences: [
      { page: 7, zone: 'report_body', section_heading: '2.载荷投递分析' },
      { page: 17, zone: 'c2_section', section_heading: 'C&C:' }
    ]
  }
};
const referenceUrl = {
  candidate_type: 'url',
  normalized_value: 'https://www.fortinet.com/fr/blog/threat-research/x',
  assessment: 'context_only',
  match_state: 'context_only',
  review_status: 'pending',
  is_ioc: true,
  source_assertion: 'reference_only',
  evidence: { source_assertion: 'reference_only', occurrence_count: 1, occurrences: [{ page: 17, zone: 'reference_section' }] }
};
const cve = { candidate_type: 'cve', normalized_value: 'CVE-2026-0001', assessment: 'context_only', match_state: 'context_only', is_ioc: false };
const derived = { candidate_type: 'ip', normalized_value: '217.60.36.94', assessment: 'unknown', match_state: 'needs_review', review_status: 'pending', evidence: { is_parser_derived_metadata: true } };
const bodyIp = {
  candidate_type: 'ip',
  normalized_value: '107.172.249.140',
  assessment: 'malicious',
  match_state: 'new',
  review_status: 'pending',
  source_assertion: 'explicit_c2',
  evidence: { decision_source: 'deterministic', occurrence_count: 2, parsed: { ports: [443] }, occurrences: [{ page: 11, zone: 'report_body' }, { page: 17, zone: 'c2_section', section_heading: 'C&C:' }] }
};

test('loopback / reserved evidence never enters the Indicators review set', () => {
  const loopback = {
    candidate_type: 'ip',
    normalized_value: '127.0.0.1',
    assessment: 'malicious',
    match_state: 'new',
    review_status: 'pending',
    source_assertion: 'explicit_c2',
    reserved_address: true,
    non_actionable_local: true,
    evidence: {
      reserved_address: true,
      non_actionable_local: true,
      document_has_authoritative_scope: true,
      occurrences: [{ zone: 'c2_section', asserted: true }]
    }
  };
  assert.equal(isReviewIndicator(loopback), false);
  assert.equal(matchReviewFilter(loopback, 'indicators'), false);
});

test('default review filter is All Indicators (total unique), not All Candidates', () => {
  assert.equal(DEFAULT_REVIEW_FILTER, 'total_unique');
  assert.equal(DEFAULT_SOURCE_FILTER, 'all');
  assert.equal(DEFAULT_MATCH_FILTER, 'all');
  assert.deepEqual(PRIMARY_REVIEW_VIEWS.map((v) => v.id), [
    'total_unique', 'needs_review', 'needs_attention', 'context_only', 'all'
  ]);
  assert.equal(isReviewIndicator(explicitUrl), true);
  assert.equal(isReviewIndicator(bodyIp), true);
  assert.equal(isReviewIndicator(referenceUrl), false, 'bibliography stays out of the indicator table');
  assert.equal(isReviewIndicator(cve), false);
  assert.equal(isReviewIndicator(derived), false, 'parser-derived host never reaches review');
  const all = [explicitUrl, referenceUrl, cve, derived, bodyIp];
  assert.deepEqual(all.filter((c) => matchReviewFilter(c, 'indicators')).map((c) => c.normalized_value), [
    'http://217.60.36.94/unicorn/mort.php',
    '107.172.249.140'
  ]);
  assert.deepEqual(
    filterReviewCandidates(all, { tab: DEFAULT_REVIEW_FILTER }).map((c) => c.normalized_value),
    ['http://217.60.36.94/unicorn/mort.php', '107.172.249.140']
  );
  assert.deepEqual(all.filter((c) => matchReviewFilter(c, 'context_only')).map((c) => c.normalized_value), [
    'https://www.fortinet.com/fr/blog/threat-research/x',
    'CVE-2026-0001'
  ]);
  assert.equal(all.filter((c) => matchReviewFilter(c, 'all')).length, 5);
  assert.equal(all.filter((c) => matchReviewFilter(c, 'needs_review')).some((c) => c === derived), false);
  assert.notEqual(
    filterReviewCandidates(all, { tab: 'total_unique' }).length,
    filterReviewCandidates(all, { tab: 'all' }).length,
    'All Candidates must remain broader than Total Unique'
  );
});

test('MODE A Indicators list is the publisher-declared set only', () => {
  const explicit = {
    candidate_type: 'domain',
    normalized_value: 'relay-voxmail.com',
    assessment: 'malicious',
    match_state: 'new',
    review_status: 'pending',
    is_ioc: true,
    source_assertion: 'explicit_ioc',
    evidence: { source_assertion: 'explicit_ioc', document_has_authoritative_scope: true }
  };
  const narrativeHash = {
    candidate_type: 'md5',
    normalized_value: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    assessment: 'malicious',
    match_state: 'new',
    review_status: 'pending',
    is_ioc: true,
    source_assertion: 'body_mention',
    evidence: { source_assertion: 'body_mention', document_has_authoritative_scope: true }
  };
  const globalButNarrative = {
    ...narrativeHash,
    normalized_value: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    match_state: 'existing',
    matched_ioc_id: 99
  };
  assert.equal(isPublisherAuthoritativeReportIocMember(explicit), true);
  assert.equal(isReviewIndicator(explicit), true);
  assert.equal(isReviewIndicator(narrativeHash), false);
  assert.equal(isReviewIndicator(globalButNarrative), false);
  assert.equal(matchReviewFilter(narrativeHash, 'new'), false);
  assert.equal(matchReviewFilter(globalButNarrative, 'existing'), false);
  assert.equal(matchReviewFilter(narrativeHash, 'all'), true);
  assert.deepEqual([explicit, narrativeHash, globalButNarrative].filter((c) => matchReviewFilter(c, 'indicators')).map((c) => c.normalized_value), [
    'relay-voxmail.com'
  ]);
});

test('API-shaped MODE A payload without scope flag still hides narrative-only hash', () => {
  const explicit = {
    candidate_type: 'domain',
    normalized_value: 'relay-voxmail.com',
    assessment: 'malicious',
    match_state: 'new',
    review_status: 'pending',
    is_ioc: true,
    source_assertion: 'explicit_ioc',
    evidence: { source_assertion: 'explicit_ioc' }
  };
  const narrativeHash = {
    candidate_type: 'md5',
    normalized_value: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    assessment: 'malicious',
    match_state: 'new',
    review_status: 'pending',
    is_ioc: true,
    source_assertion: 'body_mention',
    evidence: { source_assertion: 'body_mention' }
  };
  assert.equal(isReviewIndicator(narrativeHash), true, 'a lone row without scope stays MODE B');
  const inferred = withInferredPublisherIocScope([explicit, narrativeHash]);
  assert.equal(isReviewIndicator(inferred[1]), false);
  assert.deepEqual(filterReviewCandidates([explicit, narrativeHash], { tab: 'indicators' }).map((c) => c.normalized_value), [
    'relay-voxmail.com'
  ]);
});

test('IOC-heading value lines stored as body_mention still appear under Indicators', () => {
  const appendixDomain = {
    candidate_type: 'domain',
    normalized_value: 'briccorp.com',
    assessment: 'malicious',
    match_state: 'existing',
    review_status: 'approved',
    is_ioc: true,
    source_assertion: 'body_mention',
    evidence: {
      source_assertion: 'body_mention',
      document_has_authoritative_scope: true,
      occurrences: [{ zone: 'explicit_ioc_section', surrounding_text: 'briccorp[.]com' }]
    }
  };
  const narrativeHash = {
    candidate_type: 'md5',
    normalized_value: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    assessment: 'malicious',
    match_state: 'new',
    review_status: 'pending',
    is_ioc: true,
    source_assertion: 'body_mention',
    evidence: {
      source_assertion: 'body_mention',
      document_has_authoritative_scope: true,
      occurrences: [{ zone: 'report_body', section_heading: 'HTML attachment analysis' }]
    }
  };
  assert.equal(isPublisherAuthoritativeReportIocMember(appendixDomain), true);
  assert.equal(isReviewIndicator(appendixDomain), true);
  assert.equal(isReviewIndicator(narrativeHash), false);
  assert.deepEqual(
    filterReviewCandidates([appendixDomain, narrativeHash], { tab: 'indicators' }).map((c) => c.normalized_value),
    ['briccorp.com']
  );
  assert.equal(filterReviewCandidates([appendixDomain, narrativeHash], { tab: 'all' }).length, 2);
});

test('a prose mention inside the IOC section zone is not an Indicator (zone is not membership)', () => {
  const inSection = (value, occ) => ({
    candidate_type: 'domain',
    normalized_value: value,
    assessment: 'malicious',
    match_state: 'new',
    review_status: 'pending',
    is_ioc: true,
    source_assertion: 'body_mention',
    evidence: {
      source_assertion: 'body_mention',
      document_has_authoritative_scope: true,
      occurrences: [{ zone: 'explicit_ioc_section', form: 'standalone', ...occ }]
    }
  });
  const vendorLink = inSection('vendor-site.com', { occurrence_kind: 'narrative_mention', asserted: false });
  const providerInC2 = { ...inSection('graph.example-cloud.com', { occurrence_kind: 'narrative_context', asserted: false }) };
  providerInC2.evidence.occurrences[0].zone = 'c2_section';
  const listedRow = inSection('relay-voxmail.com', { occurrence_kind: 'standalone_indicator_row', asserted: true });
  assert.equal(isReviewIndicator(vendorLink), false);
  assert.equal(isReviewIndicator(providerInC2), false);
  assert.equal(isReviewIndicator(listedRow), true);
  assert.deepEqual(
    filterReviewCandidates([vendorLink, providerInC2, listedRow], { tab: 'indicators' }).map((c) => c.normalized_value),
    ['relay-voxmail.com']
  );
  assert.equal(filterReviewCandidates([vendorLink, providerInC2, listedRow], { tab: 'all' }).length, 3);
});

test('MODE B narrative malicious remains an Indicator', () => {
  const narrative = {
    candidate_type: 'md5',
    normalized_value: 'cccccccccccccccccccccccccccccccc',
    assessment: 'malicious',
    match_state: 'new',
    review_status: 'pending',
    is_ioc: true,
    source_assertion: 'body_mention',
    evidence: { source_assertion: 'body_mention', document_has_authoritative_scope: false }
  };
  assert.equal(isReviewIndicator(narrative), true);
  assert.equal(matchReviewFilter(narrative, 'indicators'), true);
});

test('provenance summary explains why a candidate exists', () => {
  const p = describeCandidateProvenance(explicitUrl);
  assert.equal(p.assertion, 'Explicit C2');
  assert.equal(p.section, '2.载荷投递分析');
  assert.equal(p.pages, 'p7, p17');
  assert.equal(p.occurrences, 2);
  assert.equal(p.direct, true);
  assert.equal(p.decision, 'Report evidence');
  assert.equal(p.urlHost, '217.60.36.94');

  const ep = describeCandidateProvenance(bodyIp);
  assert.equal(ep.ports, '443');
  assert.equal(ep.urlHost, null);

  const d = describeCandidateProvenance(derived);
  assert.equal(d.direct, false);
  assert.equal(describeCandidateProvenance(referenceUrl).assertion, 'Reference');
  assert.equal(describeCandidateProvenance({ candidate_type: 'ip' }).assertion, 'Ambiguous');
});

test('deadline failure shows checkpoint progress and resume hint', () => {
  const lines = describeAnalysisFailureDetail({
    failure_code: 'total_analysis_deadline_exceeded',
    failure_details: {
      progress: { analysis_chunks_total: 10, analysis_chunks_completed: 8, analysis_chunks_remaining: 2, ai_calls: 9, elapsed_ms: 1_800_400, total_analysis_timeout_ms: 1_800_000, resumable: true }
    }
  });
  assert.deepEqual(lines, [
    'Completed semantic chunks: 8 / 10',
    'Remaining chunks: 2',
    'AI calls made: 9',
    'Elapsed 30 min of 30 min ceiling',
    'Retry Analysis will resume from completed checkpoints.'
  ]);
  assert.deepEqual(describeAnalysisFailureDetail({ failure_code: 'total_analysis_deadline_exceeded', failure_details: {} }), [
    'Retry Analysis reuses the stored document and resumes compatible checkpoints.'
  ]);
  assert.deepEqual(describeAnalysisFailureDetail({ failure_code: 'ai_validation', failure_details: {} }), []);
  assert.deepEqual(describeAnalysisFailureDetail(null), []);
});

test('source failure shows the fallback outcome, whether to retry and the alternative import', () => {
  const failed = (failure_code, fallback) => ({ failure_code, failure_details: fallback ? { extraction: { fallback } } : {} });
  const alternative = 'Retrying the same URL is unlikely to help. Import a PDF export or a THIB bundle of the report instead.';
  const retry = 'Retry is appropriate: this kind of failure is usually temporary.';

  assert.deepEqual(
    describeSourceFailure(failed('content_endpoint_mismatch', { attempted: true, attempts: 4, outcome: 'different_article_returned', retryable: true, url: 'https://x.example/api?id=1' })),
    ["Fallback: the publisher's own article source was tried 4 times and returned a different article, which was not imported.", retry]
  );
  assert.deepEqual(
    describeSourceFailure(failed('article_not_found', { attempted: false, outcome: 'no_supported_content_endpoint', retryable: false })),
    ['Fallback: none is available for this site.', alternative]
  );
  assert.deepEqual(
    describeSourceFailure(failed('content_endpoint_failed', { attempted: true, attempts: 1, outcome: 'http_403', retryable: false })),
    ["Fallback: the publisher's own article source was tried once and could not be read.", alternative]
  );
  assert.deepEqual(describeSourceFailure(failed('source_verification_required')), [alternative]);
  assert.deepEqual(describeSourceFailure(failed('ETIMEDOUT')), [retry]);
  assert.deepEqual(describeSourceFailure(failed('provider_unreachable')), []);
  assert.deepEqual(describeSourceFailure(null), []);
});

test('table-row provenance: description, declared type and row position are surfaced; explicit rows are source-asserted, not a percentage', async () => {
  const { confidenceLabel, isSourceAsserted } = await import('./candidateReview.js');
  const tableHash = {
    candidate_type: 'sha256',
    normalized_value: '005e6014fb8fd47249691756f5af3b3d53bfae82df88a71277e53e13fe94cb9f',
    assessment: 'malicious',
    confidence: 0.9,
    source_assertion: 'explicit_ioc',
    evidence: {
      source_assertion: 'explicit_ioc',
      decision_source: 'deterministic',
      occurrence_count: 1,
      zones: ['explicit_ioc_section'],
      parsed: {},
      table_rows: [{ table_id: 'p46-b317', page: 46, row_index: 5, declared_type: 'sha256', type_cell: 'SHA256', raw_value: '005e6014fb8fd47249691756f5af3b3d53bfae82df88a71277e53e13fe94cb9f', description: 'PivotC2 client (encoded) on 46.151.29[.]58:8443', explicit: true, related_values: ['46.151.29.58:8443'] }],
      occurrences: [{ page: 46, zone: 'explicit_ioc_section', section_heading: 'Host Indicators', form: 'table_row', table_row: 5 }]
    }
  };
  const p = describeCandidateProvenance(tableHash);
  assert.equal(p.assertion, 'Explicit IOC');
  assert.equal(p.description, 'PivotC2 client (encoded) on 46.151.29[.]58:8443');
  assert.equal(p.declaredType, 'SHA256');
  assert.equal(p.tableRow, 'table p46-b317 row 6');
  assert.equal(p.section, 'Host Indicators');
  assert.equal(p.sourceAsserted, true);
  assert.equal(confidenceLabel(tableHash), 'Source asserted');
  assert.equal(isSourceAsserted(explicitUrl), true);
  // AI-classified body mention keeps its percentage; missing confidence shows a dash
  assert.equal(confidenceLabel({ confidence: 0.85, source_assertion: 'body_mention', evidence: { decision_source: 'ai' } }), '85%');
  assert.equal(confidenceLabel({ confidence: null, source_assertion: 'body_mention', evidence: {} }), '—');
  // A reviewer / AI decision on an explicit row still shows the number it produced
  assert.equal(confidenceLabel({ confidence: 0.95, source_assertion: 'explicit_ioc', evidence: { decision_source: 'ai' } }), '95%');
});

test('CIDR appendix rows stay in the review set; provider-service domains do not', () => {
  const cidr = {
    candidate_type: 'cidr',
    normalized_value: '36.35.56.0/24',
    assessment: 'malicious',
    match_state: 'new',
    review_status: 'pending',
    is_ioc: true,
    source_assertion: 'explicit_operational_infrastructure',
    evidence: {
      source_assertion: 'explicit_operational_infrastructure',
      decision_source: 'deterministic',
      occurrence_count: 1,
      zones: ['operational_infrastructure']
    }
  };
  const provider = {
    candidate_type: 'domain',
    normalized_value: 'residentialvps.example',
    assessment: 'context_only',
    match_state: 'context_only',
    review_status: 'pending',
    is_ioc: true,
    source_assertion: 'provider_service',
    evidence: { source_assertion: 'provider_service', decision_source: 'deterministic' }
  };
  assert.equal(isReviewIndicator(cidr), true);
  assert.equal(isReviewIndicator(provider), false);
  assert.equal(describeCandidateProvenance(cidr).assertion, 'Operational infrastructure');
  assert.equal(describeCandidateProvenance(provider).assertion, 'Provider/service');
});

test('search, type filter, pagination, and URL state', () => {
  const rows = [
    { id: 1, candidate_type: 'ip', normalized_value: '38.92.47.91', original_value: '38.92.47.91', match_state: 'new', review_status: 'pending', is_ioc: true, assessment: 'malicious' },
    { id: 2, candidate_type: 'domain', normalized_value: 'recordedfuture.com', original_value: 'RecordedFuture.com', match_state: 'new', review_status: 'approved', is_ioc: true, assessment: 'malicious' },
    { id: 3, candidate_type: 'sha256', normalized_value: 'bb167fc8aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', original_value: 'BB167FC8aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', match_state: 'new', review_status: 'pending', is_ioc: true, assessment: 'malicious' },
    { id: 4, candidate_type: 'cidr', normalized_value: '36.35.56.0/24', original_value: '36.35.56.0/24', match_state: 'new', review_status: 'approved', is_ioc: true, assessment: 'malicious' },
    { id: 5, candidate_type: 'url', normalized_value: 'https://example.com/x', match_state: 'context_only', review_status: 'context_only', assessment: 'context_only', is_ioc: true }
  ];
  assert.equal(DEFAULT_PAGE_SIZE, 50);
  assert.deepEqual(PAGE_SIZES, [25, 50, 100]);
  assert.equal(filterReviewCandidates(rows, { tab: 'indicators', q: '38.92.47.91' }).map((c) => c.id).join(), '1');
  assert.equal(filterReviewCandidates(rows, { tab: 'indicators', q: 'recordedfuture' }).map((c) => c.id).join(), '2');
  assert.equal(filterReviewCandidates(rows, { tab: 'indicators', q: 'bb167fc8' }).map((c) => c.id).join(), '3');
  assert.equal(filterReviewCandidates(rows, { tab: 'indicators', q: '/24' }).map((c) => c.id).join(), '4');
  assert.equal(filterReviewCandidates(rows, { tab: 'indicators', type: 'cidr' }).map((c) => c.id).join(), '4');
  assert.equal(filterReviewCandidates(rows, { tab: 'indicators', type: 'hash' }).map((c) => c.id).join(), '3');
  assert.equal(filterReviewCandidates(rows, { tab: 'indicators', q: 'no-such-value' }).length, 0);

  const paged = paginateRows(Array.from({ length: 120 }, (_, i) => ({ id: i })), 3, 50);
  assert.equal(paged.page, 3);
  assert.equal(paged.total, 120);
  assert.equal(paged.totalPages, 3);
  assert.equal(paged.rows.length, 20);
  assert.equal(paged.rows[0].id, 100);

  const parsed = parseReviewTableUrlState('page=3&pageSize=50&type=ip&q=38.92&tab=needs_review');
  assert.equal(parsed.page, 3);
  assert.equal(parsed.pageSize, 50);
  assert.equal(parsed.type, 'ip');
  assert.equal(parsed.q, '38.92');
  assert.equal(parsed.tab, 'needs_review');
  const serial = serializeReviewTableUrlState(parsed);
  assert.equal(serial.get('page'), '3');
  assert.equal(serial.get('q'), '38.92');
  assert.equal(serial.get('type'), 'ip');
});

test('IOC Result labels stay separate from review and match', () => {
  assert.equal(iocResultLabel({ promotion_outcome: null, review_status: 'pending', match_state: 'new' }), '—');
  assert.equal(iocResultLabel({ promotion_outcome: 'created', review_status: 'approved', match_state: 'existing' }), 'Created');
  assert.equal(iocResultLabel({ promotion_outcome: 'already_existing' }), 'Already exists');
  assert.equal(iocResultLabel({ promotion_outcome: 'unsupported', promotion_detail: 'CIDR' }), 'Not supported');
  const merged = applyPromotionResults(
    [{ id: 9, match_state: 'new', promotion_outcome: null }],
    [{ candidate_id: 9, outcome: 'created', ioc_id: 123 }]
  );
  assert.equal(merged[0].promotion_outcome, 'created');
  assert.equal(merged[0].matched_ioc_id, 123);
  assert.equal(merged[0].match_state, 'existing');
  const text = formatCreateIocSummary({
    selected: 40,
    eligible: 12,
    already_existing: 20,
    not_approved: 6,
    unsupported: 2
  });
  assert.match(text, /Selected: 40/);
  assert.match(text, /Approved \+ new \+ supported: 12/);
  assert.match(text, /Only the 12 eligible approved indicators will be created/);
});

test('non-IOC artifacts are excluded from the review set and explain their resolution', () => {
  const mutex = {
    id: 90,
    candidate_type: 'technical_artifact',
    normalized_value: 'LocalFoo.Client.SingleInstance',
    assessment: 'context_only',
    match_state: 'context_only',
    review_status: 'pending',
    is_ioc: false,
    source_assertion: 'non_ioc',
    evidence: {
      resolved_type: 'technical_artifact',
      artifact_kind: 'mutex',
      typing_reason: 'mutex_label',
      type_resolution: { syntax_guess: 'domain', resolved_type: 'technical_artifact', reason: 'mutex_label', promotion: 'excluded' },
      table_rows: [{ table_id: 'b142', row_index: 0, type_cell: 'Mutex' }],
      occurrences: [{ zone: 'report_body', section_heading: 'Host and Network Artifacts' }]
    }
  };
  const path = {
    id: 91,
    candidate_type: 'relative_path',
    normalized_value: '/clickfix/abc/file',
    assessment: 'context_only',
    match_state: 'context_only',
    review_status: 'pending',
    is_ioc: false,
    evidence: {
      resolved_type: 'relative_path',
      type_resolution: { syntax_guess: 'url', resolved_type: 'relative_path', reason: 'relative_path_without_scheme_or_host', promotion: 'excluded', normalized_path: '/clickfix/abc/file', port: 8081 }
    }
  };
  const ioc = { id: 92, candidate_type: 'domain', normalized_value: 'c2.evil-example.com', assessment: 'malicious', match_state: 'new', review_status: 'pending', is_ioc: true, evidence: { resolved_type: 'domain' } };
  assert.equal(isReviewIndicator(mutex), false);
  assert.equal(isReviewIndicator(path), false);
  assert.equal(isReviewIndicator(ioc), true);
  assert.deepEqual(filterReviewCandidates([mutex, path, ioc], { tab: 'indicators' }).map((c) => c.id), [92]);
  assert.deepEqual(filterReviewCandidates([mutex, path, ioc], { tab: 'context_only' }).map((c) => c.id), [90, 91]);
  const m = describeCandidateProvenance(mutex);
  assert.equal(m.assertion, 'Not an IOC');
  assert.equal(m.resolution.label, 'Not a network IOC · Mutex / single-instance name · mutex label');
  assert.equal(m.resolution.syntaxGuess, 'domain');
  const p = describeCandidateProvenance(path);
  assert.equal(p.resolution.label, 'Relative path (no scheme / host) · relative path without scheme or host');
  assert.equal(p.resolution.detail, 'port 8081');
  assert.equal(describeCandidateProvenance(ioc).resolution, null);
});

test('review feedback is action-specific and count-aware', () => {
  assert.equal(describeReviewFeedback('approve', { count: 1 }), 'Indicator approved.');
  assert.equal(describeReviewFeedback('approve', { count: 4 }), '4 indicators approved.');
  assert.equal(describeReviewFeedback('context_only', { count: 1 }), 'Indicator marked as Context Only.');
  assert.equal(describeReviewFeedback('context_only', { count: 3 }), '3 indicators marked as Context Only.');
  assert.equal(describeReviewFeedback('ignore', { count: 1 }), 'Indicator ignored.');
  assert.equal(describeReviewFeedback('ignore', { count: 2 }), '2 indicators ignored.');
  assert.equal(describeReviewFeedback('approve_high_confidence_malicious', { count: 1 }), '1 high-confidence malicious indicator approved.');
  assert.equal(describeReviewFeedback('approve_high_confidence_malicious', { count: 7 }), '7 high-confidence malicious indicators approved.');
  assert.equal(describeReviewFeedback('approve_high_confidence_malicious', { count: null }), 'High-confidence malicious indicators approved.');
  assert.equal(describeReviewFeedback('approve', { count: 0 }), '0 indicators approved.');
});

test('review feedback never claims success when the backend reported errors', () => {
  assert.equal(describeReviewFeedback('approve', { count: 4, errors: 1 }), 'Completed with 1 error.');
  assert.equal(describeReviewFeedback('ignore', { count: 2, errors: 3 }), 'Completed with 3 errors.');
  assert.equal(describeReviewFeedback('unknown_action', { count: 1 }), 'Review action applied.');
});

test('create IOC feedback names what happened', () => {
  assert.equal(describeCreateIocFeedback({ created: 1, existing: 0 }), 'IOC created.');
  assert.equal(describeCreateIocFeedback({ created: 3, existing: 2 }), '3 IOCs created. 2 already existed.');
  assert.equal(describeCreateIocFeedback({ created: 0, existing: 1 }), '0 IOCs created. 1 already existed.');
  assert.equal(describeCreateIocFeedback({ created: 2, existing: 0, errors: 1 }), '2 IOCs created. 1 error.');
  assert.equal(describeCreateIocFeedback({}), '0 IOCs created.');
});

// --- Context Only != IOC candidate -----------------------------------------

const blockedProvider = {
  promotable: false,
  ok: false,
  detail: 'The publisher describes this value as provider or service infrastructure. Promotion needs evidence this exact observable was abused, not the provider name alone.',
  blocked_class: 'provider_infrastructure',
  observable_role: 'legitimate_service',
  publisher_evidence: 'Publisher assertion: body_mention\nRelation: provider_service',
  reason: 'The publisher describes this value as provider or service infrastructure. Promotion needs evidence this exact observable was abused, not the provider name alone.'
};
const narrativeC2Decision = {
  promotable: true,
  ok: false,
  requires_corroboration: true,
  corroboration_min_length: 12,
  basis: 'operational_evidence',
  observable_role: 'command_and_control',
  publisher_evidence: 'Section: Infrastructure overlap\nEvidence: beacons to c2-relay.example as its command and control server.',
  reason: 'The narrative describes operational use of this exact observable (command and control, payload, phishing, or attacker infrastructure).'
};
const ctxAmazon = { id: 101, candidate_type: 'domain', normalized_value: 'amazon.com', assessment: 'context_only', match_state: 'context_only', review_status: 'pending', role: 'legitimate_service', is_ioc: true, promote_eligibility: blockedProvider };
const ctxTrustpilot = { id: 102, candidate_type: 'domain', normalized_value: 'trustpilot.com', assessment: 'context_only', match_state: 'context_only', review_status: 'pending', role: 'reference', is_ioc: true, promote_eligibility: { promotable: false, detail: 'A narrative mention is not enough to promote this value. Promotion needs publisher evidence that this exact observable is infrastructure, or operational evidence of attacker use.' } };
const ctxTechnique = { id: 103, candidate_type: 'attack_technique', normalized_value: 'T1059', assessment: 'context_only', match_state: 'context_only', review_status: 'pending', is_ioc: false };
const ctxCidr = { id: 104, candidate_type: 'cidr', normalized_value: '10.0.0.0/8', assessment: 'context_only', match_state: 'context_only', review_status: 'pending', is_ioc: true, promote_eligibility: { promotable: true, requires_corroboration: true, observable_role: 'command_and_control', publisher_evidence: 'Evidence: C2 network 10.0.0.0/8', reason: 'The narrative describes operational use of this exact observable (command and control, payload, phishing, or attacker infrastructure).' } };
const ctxC2 = { id: 105, candidate_type: 'domain', normalized_value: 'c2-relay.example', assessment: 'malicious', match_state: 'new', review_status: 'pending', role: 'command_and_control', is_ioc: true, document_has_authoritative_scope: true, source_assertion: 'body_mention', promote_eligibility: narrativeC2Decision };
const iocA = { id: 201, candidate_type: 'domain', normalized_value: 'evil.example', assessment: 'malicious', match_state: 'new', review_status: 'pending', is_ioc: true };
const iocB = { id: 202, candidate_type: 'ip', normalized_value: '1.2.3.4', assessment: 'malicious', match_state: 'new', review_status: 'approved', is_ioc: true };
const ids = (t) => t.actions.map((a) => a.id);
const enabled = (t) => t.actions.filter((a) => a.enabled).map((a) => a.id);

test('isContextOnlyCandidate mirrors the backend rule and matches the Context Only filter', () => {
  for (const c of [ctxAmazon, ctxTrustpilot, ctxTechnique, ctxCidr]) {
    assert.equal(isContextOnlyCandidate(c), true, c.normalized_value);
    assert.equal(matchReviewFilter(c, 'context_only'), true);
  }
  assert.equal(isContextOnlyCandidate({ ...iocA, review_status: 'context_only' }), true);
  assert.equal(isContextOnlyCandidate({ ...iocA, match_state: 'context_only' }), true);
  assert.equal(isContextOnlyCandidate(iocA), false);
  assert.equal(isContextOnlyCandidate(iocB), false);
});

test('Context Only view: no Create IOCs / Approve high-confidence malicious / Approve / redundant Context only', () => {
  const none = describeReviewToolbar({ filter: 'context_only', selectedRows: [] });
  assert.deepEqual(ids(none), ['promote_to_ioc', 'ignore']);
  assert.deepEqual(enabled(none), []);
  assert.equal(none.actions[0].hint, 'Select one Context Only indicator to promote it.');
  const one = describeReviewToolbar({ filter: 'context_only', selectedRows: [ctxC2] });
  assert.deepEqual(enabled(one), ['promote_to_ioc', 'ignore']);
  assert.equal(one.actions[0].label, 'Promote to IOC…');
  const blocked = describeReviewToolbar({ filter: 'context_only', selectedRows: [ctxAmazon] });
  assert.deepEqual(enabled(blocked), ['ignore']);
  assert.match(blocked.actions[0].hint, /provider or service infrastructure/);
  const many = describeReviewToolbar({ filter: 'context_only', selectedRows: [ctxAmazon, ctxTrustpilot] });
  assert.deepEqual(enabled(many), ['ignore'], 'promotion is never bulk');
  assert.match(many.actions[0].hint, /single-row/);
  const busy = describeReviewToolbar({ filter: 'context_only', selectedRows: [ctxAmazon], busy: true });
  assert.deepEqual(enabled(busy), []);
  for (const t of [none, one, many]) {
    for (const forbidden of ['create_iocs', 'approve_high_confidence_malicious', 'approve', 'context_only']) {
      assert.equal(ids(t).includes(forbidden), false, `${forbidden} is not rendered in the Context Only view`);
    }
  }
});

test('promotion blockers: unsupported types and non-context rows cannot be promoted', () => {
  assert.match(describePromoteBlocker([ctxAmazon]), /provider or service infrastructure/);
  assert.match(describePromoteBlocker([ctxTechnique]), /cannot be stored as an IOC record/);
  // A CIDR is stored as an ip / ipv6 network IOC: its type does not block promotion.
  assert.equal(describePromoteBlocker([ctxCidr]), null);
  assert.equal(describePromoteBlocker([ctxC2]), null);
  assert.match(describePromoteBlocker([iocA]), /Only Context Only indicators/);
  assert.match(describePromoteBlocker([]), /Select one/);
  assert.equal(isNeedsAttentionCandidate(ctxC2), true);
  assert.match(formatPromoteConfirmDetail(ctxC2), /Observable role: command_and_control/);
  assert.match(formatPromoteConfirmDetail(ctxC2), /Promotion reason:/);
  assert.match(formatPromoteConfirmDetail(ctxC2), /beacons to c2-relay\.example/);
});

test('IOC candidate views keep the full action set and enable it from the selection', () => {
  for (const filter of ['indicators', 'new', 'needs_review', 'existing', 'all']) {
    const t = describeReviewToolbar({ filter, selectedRows: [iocA, iocB] });
    assert.deepEqual(ids(t), ['approve', 'context_only', 'ignore', 'create_iocs', 'approve_high_confidence_malicious'], filter);
    assert.deepEqual(enabled(t), ['approve', 'context_only', 'ignore', 'create_iocs', 'approve_high_confidence_malicious'], filter);
    assert.equal(t.actions.find((a) => a.id === 'create_iocs').primary, true);
    assert.equal(ids(t).includes('promote_to_ioc'), false);
  }
  const empty = describeReviewToolbar({ filter: 'indicators', selectedRows: [] });
  assert.deepEqual(enabled(empty), ['approve_high_confidence_malicious'], 'report-wide action needs no selection');
});

test('All view with only Context Only rows selected: unsafe IOC actions stay disabled', () => {
  const t = describeReviewToolbar({ filter: 'all', selectedRows: [ctxAmazon, ctxTrustpilot] });
  assert.deepEqual(enabled(t), ['ignore', 'approve_high_confidence_malicious']);
  assert.equal(t.contextOnlySelected, 2);
  assert.equal(t.iocSelected, 0);
  for (const id of ['approve', 'context_only', 'create_iocs']) {
    const a = t.actions.find((x) => x.id === id);
    assert.equal(a.enabled, false, id);
    assert.equal(a.hint, 'Context Only rows are not IOC candidates.');
  }
});

test('mixed selection: Context Only rows never enter Approve / Context only / Create IOCs payloads', () => {
  const rows = [iocA, ctxAmazon, iocB, ctxTrustpilot];
  const t = describeReviewToolbar({ filter: 'all', selectedRows: rows });
  assert.deepEqual(enabled(t), ['approve', 'context_only', 'ignore', 'create_iocs', 'approve_high_confidence_malicious']);
  assert.equal(t.iocSelected, 2);
  assert.equal(t.contextOnlySelected, 2);
  for (const action of ['approve', 'context_only', 'create_iocs']) {
    assert.deepEqual(selectionForAction(action, rows), { ids: [201, 202], excluded: 2 }, action);
  }
  assert.deepEqual(selectionForAction('ignore', rows), { ids: [201, 101, 202, 102], excluded: 0 });
  assert.deepEqual(selectionForAction('promote_to_ioc', [ctxAmazon]), { ids: [101], excluded: 0 });
  assert.deepEqual(selectionForAction('create_iocs', [ctxAmazon, ctxTrustpilot]), { ids: [], excluded: 2 });
});

test('feedback reports rows that were left out and the promotion outcome', () => {
  assert.equal(describeReviewFeedback('approve', { count: 2, excluded: 1 }), '2 indicators approved. 1 Context Only row was not included.');
  assert.equal(describeReviewFeedback('approve', { count: 1, excluded: 2 }), 'Indicator approved. 2 Context Only rows were not included.');
  assert.equal(describeReviewFeedback('approve', { count: 3 }), '3 indicators approved.');
  assert.equal(describePromoteFeedback({ summary: { created: 1 } }, 'amazon.com'), 'amazon.com promoted to IOC. IOC created.');
  assert.equal(describePromoteFeedback({ summary: { already_existing: 1 } }, 'amazon.com'), 'amazon.com promoted to IOC. An IOC record already existed and was linked.');
  assert.match(describePromoteFeedback({ summary: { failed: 1 } }, 'amazon.com'), /creation failed; the row is now an approved IOC candidate/);
});

test('select current page, keep it across pages, then promote to all matching', () => {
  const page1 = [1, 2, 3];
  const page2 = [4, 5, 6];
  let selected = togglePageExplicit(new Set(), page1);
  assert.equal(headerCheckState({ mode: 'explicit', selectedIds: selected, pageIds: page1 }), 'checked');
  assert.equal(headerCheckState({ mode: 'explicit', selectedIds: selected, pageIds: page2 }), 'unchecked');
  selected = togglePageExplicit(selected, page2);
  assert.equal(selected.size, 6, 'pagination does not drop the previous page');
  selected = togglePageExplicit(selected, page1);
  assert.deepEqual([...selected].sort(), [4, 5, 6], 'header clears only the current page');
  const banner = describeSelectionBanner({
    mode: 'explicit',
    selectedCount: 3,
    pageIds: page2,
    pageSelectedCount: 3,
    matchingCount: 796,
    scopeLabel: 'Needs Review'
  });
  assert.equal(banner.message, '3 indicators on this page selected.');
  assert.equal(banner.action.label, 'Select all 796 indicators in Needs Review');
  assert.equal(banner.action.id, 'all_matching');
});

test('all-matching selection excludes and reincludes by candidate id, not page index', () => {
  let excluded = new Set();
  excluded = toggleExcludedId(excluded, 41);
  excluded = toggleExcludedId(excluded, 42);
  assert.equal(headerCheckState({ mode: 'all_matching', excludedIds: excluded, pageIds: [41, 42, 43] }), 'indeterminate');
  const banner = describeSelectionBanner({
    mode: 'all_matching',
    matchingCount: 796,
    excludedCount: excluded.size,
    scopeLabel: 'Needs Review'
  });
  assert.equal(banner.message, '794 indicators in Needs Review are selected across all pages.');
  assert.equal(banner.action.label, 'Clear selection');
  excluded = toggleExcludedId(excluded, 41);
  assert.equal(excluded.has(41), false);
  assert.equal(excluded.has(42), true);
  excluded = togglePageExcluded(excluded, [42, 43]);
  assert.equal(excluded.has(42), false, 'rechecking the page restores those rows');
  assert.equal(headerCheckState({ mode: 'all_matching', excludedIds: excluded, pageIds: [42, 43] }), 'checked');
});

test('filter identity changes are detectable; page size is not part of the selection scope', () => {
  const base = { tab: 'needs_review', source: 'all', match: 'all', type: 'all', result: 'all', search: '' };
  assert.equal(reviewFiltersEqual(base, { ...base }), true);
  assert.equal(reviewFiltersEqual(base, { ...base, tab: 'all' }), false);
  assert.equal(reviewFiltersEqual(base, { ...base, source: 'original' }), false);
  assert.equal(reviewFiltersEqual(base, { ...base, match: 'new' }), false);
  assert.equal(reviewFiltersEqual(base, { ...base, search: 'evil' }), false);
  assert.equal(reviewFiltersEqual(base, { ...base, type: 'ip' }), false);
  assert.equal(reviewFiltersEqual(base, { ...base, result: 'created' }), false);
  assert.equal(selectionScopeLabel(base), 'Needs Review');
  assert.match(selectionScopeLabel({ ...base, type: 'ip', search: '203.0' }), /Needs Review/);
  assert.match(selectionScopeLabel({ ...base, type: 'ip', search: '203.0' }), /IP/);
  assert.match(selectionScopeLabel({ ...base, source: 'linked', match: 'existing' }), /Linked sources/);
  assert.match(selectionScopeLabel({ ...base, source: 'linked', match: 'existing' }), /Existing IOC/);
});

test('all-matching request carries filters and exclusions, not the matching id list', () => {
  const ids = Array.from({ length: 1200 }, (_, i) => i + 1);
  const body = buildAllMatchingReviewBody({
    action: 'approve',
    filters: { tab: 'needs_review', type: 'all', result: 'all', search: '' },
    excludedIds: [ids[0], ids[1]],
    preview: true
  });
  assert.equal(body.selection.mode, 'all_matching');
  assert.equal(body.preview, true);
  assert.equal(body.candidate_ids, undefined);
  assert.deepEqual(body.selection.excluded_candidate_ids, [1, 2]);
  assert.equal(body.selection.filters.source, 'all');
  assert.equal(body.selection.filters.match, 'all');
  assert.equal(JSON.stringify(body).includes('"candidate_ids"'), false);
  assert.ok(JSON.stringify(body).length < 1000, 'payload stays small for 1200 matches');
  const commit = buildAllMatchingReviewBody({
    action: 'approve',
    filters: body.selection.filters,
    excludedIds: body.selection.excluded_candidate_ids,
    scopeToken: 'a'.repeat(64)
  });
  assert.equal(commit.selection.scope_token, 'a'.repeat(64));
  assert.equal(commit.preview, undefined);
});

test('confirmation names eligible and matching counts, including a partial set', () => {
  const full = describeBulkActionConfirm({
    action: 'approve',
    eligible: 796,
    matching: 796,
    tabLabel: 'Needs Review',
    acrossPages: true
  });
  assert.equal(full.title, 'Approve 796 indicators?');
  assert.match(full.description, /approve 796 eligible indicators matching the current Needs Review filters across all pages/);
  assert.equal(full.confirmLabel, 'Approve 796');
  assert.equal(full.cancelLabel, 'Cancel');
  const partial = describeBulkActionConfirm({
    action: 'approve',
    eligible: 780,
    matching: 796,
    tabLabel: 'Needs Review',
    acrossPages: true,
    excluded: 2
  });
  assert.equal(partial.title, 'Approve 780 indicators?');
  assert.match(partial.description, /16 selected indicators are not eligible/);
  assert.match(partial.description, /2 unchecked indicators were excluded/);
});

test('across-pages feedback reports partial failure instead of a clean success', () => {
  assert.equal(
    describeAcrossPagesOutcome('approve', { updated: 4, ineligible: 2 }),
    '4 indicators approved. 2 not eligible and left unchanged.'
  );
  assert.equal(
    describeAcrossPagesOutcome('create_iocs', { summary: { created: 2, already_existing: 1, failed: 1 }, errors: [{ candidate_id: 3 }] }),
    '2 IOCs created. 1 already existed. 1 error.'
  );
  assert.equal(describeAcrossPagesOutcome('ignore', { updated: 0, errors: [{ candidate_id: 1 }] }), 'Completed with 1 error.');
});

test('report filter counts are unchanged by the toolbar rules', () => {
  const all = [iocA, iocB, ctxAmazon, ctxTrustpilot, ctxTechnique, ctxCidr];
  const count = (tab) => filterReviewCandidates(all, { tab }).length;
  assert.equal(count('indicators'), 2);
  assert.equal(count('new'), 2);
  assert.equal(count('needs_review'), 1);
  assert.equal(count('existing'), 0);
  assert.equal(count('context_only'), 4);
  assert.equal(count('all'), 6);
});

const linkedPending = {
  id: 7001,
  candidate_type: 'md5',
  normalized_value: 'c5ed005bed369b4cb1aa07280fc13f7f',
  assessment: 'malicious',
  match_state: 'new',
  review_status: 'pending',
  is_ioc: true,
  confidence: 0.9,
  has_original_document_occurrence: false,
  source_assertion: 'linked_source_ioc',
  sources: [{
    id: 's-warden',
    source_type: 'github_dir',
    canonical_url: 'https://github.com/gendigitalinc/ioc/tree/master/WardenStealer',
    lifecycle_status: 'extracted',
    repo_revision: '08c0b6e89c41be2dfaee90788610f5dab7ddb22c',
    file_path: 'md5.txt'
  }],
  evidence: {
    document_has_authoritative_scope: false,
    source_assertion: 'linked_source_ioc',
    is_direct_source_observable: true,
    occurrence_count: 0,
    occurrences: [],
    zones: ['report_body']
  }
};

test('linked-only pending enables Approve; Create IOCs after approve', () => {
  assert.equal(isReviewIndicator(linkedPending), false);
  assert.equal(isUnionReviewIndicator(linkedPending), true);
  assert.equal(isReviewActionableIndicator(linkedPending), true);

  const pendingToolbar = describeReviewToolbar({ filter: 'linked_only', selectedRows: [linkedPending] });
  assert.ok(pendingToolbar.actions.find((a) => a.id === 'approve').enabled);
  assert.equal(pendingToolbar.actions.find((a) => a.id === 'create_iocs').enabled, false);
  assert.deepEqual(selectionForAction('approve', [linkedPending]).ids, [7001]);

  assert.equal(classifyCreateOutcome(linkedPending), 'not_approved');
  const approved = { ...linkedPending, review_status: 'approved' };
  assert.equal(classifyCreateOutcome(approved), 'will_create');
  const createToolbar = describeReviewToolbar({ filter: 'linked_only', selectedRows: [approved] });
  assert.ok(createToolbar.actions.find((a) => a.id === 'create_iocs').enabled);

  const modeANarrative = {
    id: 88,
    candidate_type: 'ip',
    normalized_value: '198.51.100.9',
    assessment: 'malicious',
    match_state: 'new',
    review_status: 'pending',
    is_ioc: true,
    has_original_document_occurrence: true,
    source_assertion: 'body_mention',
    document_has_authoritative_scope: true,
    evidence: {
      document_has_authoritative_scope: true,
      source_assertion: 'body_mention',
      is_direct_source_observable: true,
      occurrences: [{ zone: 'report_body', asserted: false, occurrence_kind: 'narrative_mention' }]
    }
  };
  const mixed = describeReviewToolbar({ filter: 'all', selectedRows: [linkedPending, modeANarrative] });
  assert.ok(mixed.actions.find((a) => a.id === 'approve').enabled);
  assert.deepEqual(selectionForAction('approve', [linkedPending, modeANarrative]).ids, [7001]);
});

test('linked-only survives MODE A scope inference next to publisher Indicators', () => {
  const publisher = {
    ...iocA,
    source_assertion: 'explicit_ioc',
    document_has_authoritative_scope: true,
    has_original_document_occurrence: true,
    evidence: {
      document_has_authoritative_scope: true,
      source_assertion: 'explicit_ioc',
      is_direct_source_observable: true,
      occurrences: [{ zone: 'explicit_ioc_section', asserted: true }]
    }
  };
  const [pub, linked] = withInferredPublisherIocScope([publisher, linkedPending]);
  assert.equal(pub.document_has_authoritative_scope, true);
  assert.equal(linked.has_original_document_occurrence, false);
  assert.equal(linked.evidence.document_has_authoritative_scope, false);
  assert.equal(isReviewActionableIndicator(linked), true);
});

test('Create IOCs processing panel is indeterminate and shows eligible count', () => {
  const panel = describeCreateIocOperationPanel({
    phase: 'processing',
    eligible: 3148,
    selected: 3148,
    elapsedMs: 45000
  });
  assert.equal(panel.phase, 'processing');
  assert.equal(panel.title, 'Creating IOCs');
  assert.match(panel.body, /3,148/);
  assert.match(panel.body, /Please wait/);
  assert.equal(panel.indeterminate, true);
  assert.equal(panel.dismissible, false);
  assert.equal(panel.elapsedLabel, '45s');
  assert.doesNotMatch(panel.body, /%/);
});

test('Create IOCs completed panel uses server summary counts, not selected as created', () => {
  const panel = describeCreateIocOperationPanel({
    phase: 'completed',
    eligible: 3148,
    selected: 3148,
    summary: { created: 3140, already_existing: 8, failed: 0, not_approved: 0 },
    elapsedMs: 61000
  });
  assert.equal(panel.phase, 'completed');
  assert.match(panel.body, /3,140 IOCs created/);
  assert.match(panel.body, /8 already existed/);
  assert.equal(panel.counts.created, 3140);
  assert.equal(panel.counts.existing, 8);
  assert.equal(panel.dismissible, true);
  assert.equal(formatElapsedMs(61000), '1m 1s');
  assert.equal(
    describeCreateIocFeedback({ created: 3140, existing: 8, errors: 0 }),
    '3140 IOCs created. 8 already existed.'
  );
});

test('ambiguous Create IOCs failure never claims zero creations', () => {
  assert.equal(isCreateIocAmbiguousFailure({ message: 'timeout of 60000ms exceeded' }), true);
  assert.equal(isCreateIocAmbiguousFailure({ response: { status: 504 } }), true);
  assert.equal(isCreateIocAmbiguousFailure({ response: { status: 500 } }), true);
  assert.equal(isCreateIocAmbiguousFailure({ response: { status: 409, data: { code: 'create_iocs_in_progress' } } }), false);
  assert.equal(isCreateIocAmbiguousFailure({ response: { status: 409, data: { code: 'create_iocs_none_eligible' } } }), false);
  const amb = describeCreateIocOperationPanel({ phase: 'ambiguous', eligible: 100, elapsedMs: 12000 });
  assert.match(amb.body, /may already have been created/i);
  assert.doesNotMatch(amb.body, /0 IOCs created/);
});

test('Create IOCs session marker is report-scoped and clearable', () => {
  const store = new Map();
  const prev = globalThis.sessionStorage;
  globalThis.sessionStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => { store.set(k, String(v)); },
    removeItem: (k) => { store.delete(k); }
  };
  try {
    clearCreateIocSession();
    writeCreateIocSession({ reportId: 'abc', startedAt: 1000, eligible: 12, selected: 12 });
    assert.equal(readCreateIocSession('other'), null);
    const sess = readCreateIocSession('abc');
    assert.equal(sess.eligible, 12);
    assert.equal(sess.reportId, 'abc');
    clearCreateIocSession();
    assert.equal(readCreateIocSession('abc'), null);
    assert.equal(CREATE_IOC_SESSION_KEY.startsWith('talonhound.'), true);
  } finally {
    if (prev === undefined) delete globalThis.sessionStorage;
    else globalThis.sessionStorage = prev;
  }
});

test('legacy exclusive tabs migrate into scope + source + match dimensions', () => {
  assert.deepEqual(normalizeReviewFilterState({ tab: 'indicators' }), {
    tab: 'total_unique', source: 'original', match: 'all'
  });
  assert.deepEqual(normalizeReviewFilterState({ tab: 'linked_only' }), {
    tab: 'total_unique', source: 'linked_only', match: 'all'
  });
  assert.deepEqual(normalizeReviewFilterState({ tab: 'existing' }), {
    tab: 'total_unique', source: 'all', match: 'existing'
  });
  assert.deepEqual(normalizeReviewFilterState({ tab: 'new' }), {
    tab: 'total_unique', source: 'all', match: 'new'
  });
  assert.deepEqual(normalizeReviewFilterState({ tab: 'needs_review', source: 'linked' }), {
    tab: 'needs_review', source: 'linked', match: 'all'
  });
});

test('URL deep links migrate old tabs and round-trip new dimensions', () => {
  const legacy = parseReviewTableUrlState('tab=indicators&type=ip');
  assert.equal(legacy.tab, 'total_unique');
  assert.equal(legacy.source, 'original');
  assert.equal(legacy.type, 'ip');
  const existing = parseReviewTableUrlState('tab=existing');
  assert.equal(existing.tab, 'total_unique');
  assert.equal(existing.match, 'existing');
  const combined = parseReviewTableUrlState('tab=needs_review&source=linked&match=new&result=not_created');
  assert.deepEqual(
    { tab: combined.tab, source: combined.source, match: combined.match, result: combined.result },
    { tab: 'needs_review', source: 'linked', match: 'new', result: 'not_created' }
  );
  const serialized = serializeReviewTableUrlState({
    tab: 'needs_review',
    source: 'linked_only',
    match: 'existing',
    q: 'evil',
    type: 'domain',
    result: 'all',
    page: 2,
    pageSize: 50
  });
  assert.equal(serialized.get('tab'), 'needs_review');
  assert.equal(serialized.get('source'), 'linked_only');
  assert.equal(serialized.get('match'), 'existing');
  assert.equal(serialized.get('q'), 'evil');
  assert.equal(serialized.get('type'), 'domain');
  assert.equal(serialized.get('page'), '2');
  assert.equal(serialized.get('result'), null);
  const defaults = serializeReviewTableUrlState({
    tab: DEFAULT_REVIEW_FILTER,
    source: DEFAULT_SOURCE_FILTER,
    match: DEFAULT_MATCH_FILTER,
    page: 1,
    pageSize: DEFAULT_PAGE_SIZE
  });
  assert.equal(defaults.toString(), '');
  assert.equal(reviewFiltersAreDefault({
    tab: DEFAULT_REVIEW_FILTER,
    source: DEFAULT_SOURCE_FILTER,
    match: DEFAULT_MATCH_FILTER
  }), true);
});

test('combined source and match filters stay independent of review scope', () => {
  const originalPending = {
    id: 1,
    candidate_type: 'ip',
    normalized_value: '203.0.113.10',
    assessment: 'malicious',
    match_state: 'new',
    review_status: 'pending',
    is_ioc: true,
    has_original_document_occurrence: true,
    source_assertion: 'explicit_ioc',
    evidence: { source_assertion: 'explicit_ioc', document_has_authoritative_scope: true }
  };
  const linkedPendingExisting = {
    id: 2,
    candidate_type: 'domain',
    normalized_value: 'linked.evil',
    assessment: 'malicious',
    match_state: 'existing',
    matched_ioc_id: 55,
    review_status: 'pending',
    is_ioc: true,
    has_original_document_occurrence: false,
    source_assertion: 'linked_source_ioc',
    sources: [{ id: 'src-1', name: 'Pack' }],
    evidence: { source_assertion: 'linked_source_ioc' }
  };
  const linkedOnlyNew = {
    id: 3,
    candidate_type: 'ip',
    normalized_value: '198.51.100.9',
    assessment: 'malicious',
    match_state: 'new',
    review_status: 'approved',
    is_ioc: true,
    has_original_document_occurrence: false,
    source_assertion: 'linked_source_ioc',
    sources: [{ id: 'src-1', name: 'Pack' }],
    evidence: { source_assertion: 'linked_source_ioc' }
  };
  const overlapLinked = {
    id: 4,
    candidate_type: 'url',
    normalized_value: 'http://overlap.example/a',
    assessment: 'malicious',
    match_state: 'new',
    review_status: 'approved',
    is_ioc: true,
    has_original_document_occurrence: true,
    source_assertion: 'linked_source_ioc',
    sources: [{ id: 'src-1', name: 'Pack' }],
    evidence: {
      source_assertion: 'linked_source_ioc',
      document_has_authoritative_scope: true,
      occurrences: [{ zone: 'explicit_ioc_section', asserted: true }]
    }
  };
  const contextRow = {
    id: 5,
    candidate_type: 'domain',
    normalized_value: 'context.example',
    assessment: 'context_only',
    match_state: 'context_only',
    review_status: 'context_only',
    is_ioc: false,
    has_original_document_occurrence: true
  };
  const rows = [originalPending, linkedPendingExisting, linkedOnlyNew, overlapLinked, contextRow];

  assert.equal(isLinkedOnlyReviewIndicator(linkedOnlyNew), true);
  assert.equal(isLinkedOnlyReviewIndicator(overlapLinked), false);
  assert.equal(matchReviewDimensions(overlapLinked, { tab: 'total_unique', source: 'linked' }), true);
  assert.equal(matchReviewDimensions(overlapLinked, { tab: 'total_unique', source: 'linked_only' }), false);

  const linkedExisting = filterReviewCandidates(rows, {
    tab: 'total_unique', source: 'linked', match: 'existing'
  }).map((c) => c.id);
  assert.deepEqual(linkedExisting, [2]);

  const needsOriginal = filterReviewCandidates(rows, {
    tab: 'needs_review', source: 'original'
  }).map((c) => c.id);
  assert.deepEqual(needsOriginal, [1]);

  const needsLinkedNew = filterReviewCandidates(rows, {
    tab: 'needs_review', source: 'linked', match: 'new'
  }).map((c) => c.id);
  assert.deepEqual(needsLinkedNew, []);

  const needsLinkedExisting = filterReviewCandidates(rows, {
    tab: 'needs_review', source: 'linked', match: 'existing'
  }).map((c) => c.id);
  assert.deepEqual(needsLinkedExisting, [2]);

  const allCandidatesOriginal = filterReviewCandidates(rows, {
    tab: 'all', source: 'original'
  }).map((c) => c.id);
  assert.ok(allCandidatesOriginal.includes(5), 'All Candidates keeps context rows');
  assert.ok(allCandidatesOriginal.includes(1));
  assert.equal(allCandidatesOriginal.includes(3), false, 'linked-only excluded from original source');

  assert.equal(filterReviewCandidates(rows, {
    tab: 'needs_review', source: 'linked_only', match: 'new', type: 'hash'
  }).length, 0);

  const inventory = describeIndicatorInventorySummary({
    original: 70,
    totalUnique: 3218,
    linkedOnly: 3148,
    needsReview: 0
  });
  assert.equal(inventory.headline, '3,218 Unique Indicators');
  assert.match(inventory.detail, /70 Original/);
  assert.match(inventory.detail, /3,148 Linked Only/);
  assert.match(inventory.detail, /0 Needs Review/);
  assert.ok(SOURCE_FILTERS.some((s) => s.id === 'linked_only'));
  assert.ok(MATCH_FILTERS.some((m) => m.id === 'existing'));
  assert.ok(REVIEW_FILTERS.some((f) => f.id === 'linked_only'));
});

test('Needs Review tab = union Indicator awaiting an analyst decision (review_status pending only)', () => {
  const base = {
    candidate_type: 'domain',
    is_ioc: true,
    assessment: 'unknown',
    source_assertion: 'explicit_ioc',
    has_original_document_occurrence: true,
    evidence: { source_assertion: 'explicit_ioc', is_direct_source_observable: true }
  };
  const decidedLowConfidence = { ...base, normalized_value: 'a.example', review_status: 'approved', match_state: 'needs_review' };
  const pendingLowConfidence = { ...base, normalized_value: 'b.example', review_status: 'pending', match_state: 'needs_review' };
  const linkedPending = {
    ...base,
    normalized_value: 'c.example',
    review_status: 'pending',
    match_state: 'existing',
    matched_ioc_id: 9,
    source_assertion: 'linked_source_ioc',
    has_original_document_occurrence: false,
    sources: [{ id: 's1' }]
  };
  const contextPending = { ...base, normalized_value: 'd.example', review_status: 'pending', assessment: 'context_only', match_state: 'context_only' };
  assert.equal(matchReviewFilter(decidedLowConfidence, 'needs_review'), false, 'a decided row is not awaiting review');
  assert.equal(matchReviewFilter(pendingLowConfidence, 'needs_review'), true);
  assert.equal(matchReviewFilter(linkedPending, 'needs_review'), true, 'matched_ioc_id is not a decision');
  assert.equal(matchReviewFilter(contextPending, 'needs_review'), false);
});
