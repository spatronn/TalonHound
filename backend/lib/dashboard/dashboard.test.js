import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyAssociations } from './classify.js';
import { metricDelta } from './deltas.js';
import { buildHighlights } from './highlights.js';
import { assessEntityMention } from './entityNoise.js';
import { resolveDashboardWindow, zonedMidnightUtc, comparisonAgainstFloor } from './window.js';
import { parseDashboardEvidenceToken, dashboardEvidenceToken } from './evidencePredicate.js';
import { DASHBOARD_CONTRACT_VERSION, METRICS } from './contract.js';

test('source class is a property of the association, not the later dashboard window', () => {
  const rows = classifyAssociations('2026-11-01T00:00:00.000Z', [
    { source_key: 'feed:a', first_observed_at: '2026-11-01T00:00:00.000Z' },
    { source_key: 'feed:b', first_observed_at: '2026-11-03T00:00:00.000Z' }
  ]);
  assert.equal(rows.find((row) => row.source_key === 'feed:a').classification, 'establishing');
  assert.equal(rows.find((row) => row.source_key === 'feed:b').classification, 'additional');
  const again = classifyAssociations('2026-11-01T00:00:00.000Z', [
    { source_key: 'feed:b', first_observed_at: '2026-11-03T00:00:00.000Z' },
    { source_key: 'feed:a', first_observed_at: '2026-11-01T00:00:00.000Z' }
  ]);
  assert.deepEqual(again.map((row) => row.classification), ['establishing', 'additional']);
});

test('simultaneous first sources are ambiguous, not establishing or corroboration', () => {
  const rows = classifyAssociations('2026-11-01T00:00:00.000Z', [
    { source_key: 'feed:a', first_observed_at: '2026-11-02T00:00:00.000Z' },
    { source_key: 'feed:b', first_observed_at: '2026-11-02T00:00:00.000Z' }
  ]);
  assert.deepEqual(rows.map((row) => row.classification), ['ambiguous', 'ambiguous']);
});

test('a later source that is not after identity creation stays ambiguous', () => {
  const rows = classifyAssociations('2026-11-05T00:00:00.000Z', [
    { source_key: 'feed:a', first_observed_at: '2026-11-01T00:00:00.000Z' },
    { source_key: 'feed:b', first_observed_at: '2026-11-04T00:00:00.000Z' }
  ]);
  assert.equal(rows[1].classification, 'ambiguous');
});

test('zero baseline is New, not a percentage', () => {
  assert.equal(metricDelta(4, 0).label, 'new');
  assert.equal(metricDelta(4, 0).percent, null);
  assert.equal(metricDelta(8, 2).label, 'small_baseline');
  assert.equal(metricDelta(15, 10).percent, 50);
});

test('windows are half-open and previous period matches the duration', () => {
  const resolved = resolveDashboardWindow({
    preset: 'custom',
    start: '2026-11-01T00:00:00.000Z',
    end: '2026-11-08T00:00:00.000Z',
    timezone: 'UTC'
  });
  assert.equal(resolved.ok, true);
  assert.equal(resolved.window.start, '2026-11-01T00:00:00.000Z');
  assert.equal(resolved.window.end, '2026-11-08T00:00:00.000Z');
  assert.equal(resolved.window.previous.end, resolved.window.start);
  assert.equal(Date.parse(resolved.window.start) - Date.parse(resolved.window.previous.start), 7 * 86400000);
});

test('custom calendar dates use the requested timezone and exclude the end date', () => {
  const resolved = resolveDashboardWindow({
    preset: 'custom',
    from: '2026-03-29',
    to: '2026-03-29',
    timezone: 'Europe/Istanbul'
  });
  assert.equal(resolved.ok, true);
  const start = zonedMidnightUtc('2026-03-29', 'Europe/Istanbul');
  assert.equal(resolved.window.start, start.toISOString());
  assert.equal(Date.parse(resolved.window.end) - Date.parse(resolved.window.start), 24 * 3600 * 1000);
});

test('America/New_York spring-forward midnight is a real instant', () => {
  const instant = zonedMidnightUtc('2026-03-08', 'America/New_York');
  assert.ok(instant instanceof Date);
  assert.equal(instant.toISOString().endsWith('Z'), true);
});

test('a previous period that crosses the history floor is unsupported', () => {
  const window = {
    start: '2026-09-15T00:00:00.000Z',
    end: '2026-09-22T00:00:00.000Z',
    previous: { start: '2026-09-08T00:00:00.000Z', end: '2026-09-15T00:00:00.000Z' }
  };
  assert.equal(comparisonAgainstFloor(window, '2026-09-12T00:00:00.000Z'), 'unsupported');
  assert.equal(comparisonAgainstFloor(window, '2026-09-01T00:00:00.000Z'), 'available');
});

test('future and oversized windows are rejected', () => {
  const future = resolveDashboardWindow({
    preset: 'since_checkpoint',
    start: '2999-01-01T00:00:00.000Z',
    timezone: 'UTC'
  }, { now: new Date('2026-11-29T00:00:00.000Z') });
  assert.equal(future.ok, false);
  const huge = resolveDashboardWindow({
    preset: 'custom',
    start: '2020-01-01T00:00:00.000Z',
    end: '2026-01-01T00:00:00.000Z',
    timezone: 'UTC'
  });
  assert.equal(huge.ok, false);
});

test('evidence tokens round-trip and reject a relative or inverted window', () => {
  const token = dashboardEvidenceToken({
    metric: 'ioc_tag_first',
    tag: 'artex',
    start: '2026-11-01T00:00:00.000Z',
    end: '2026-11-08T00:00:00.000Z'
  });
  const parsed = parseDashboardEvidenceToken(token);
  assert.equal(parsed.metric, 'ioc_tag_first');
  assert.equal(parsed.tag, 'artex');
  assert.equal(parseDashboardEvidenceToken('new_canonical_iocs|yesterday|today'), null);
  assert.equal(parseDashboardEvidenceToken('tag|artex|2026-11-08T00:00:00.000Z|2026-11-01T00:00:00.000Z'), null);
});

test('highlights stay quiet below the sample floor and never call a model', () => {
  assert.deepEqual(buildHighlights({
    attention: { reports_awaiting_review: 1, oldest_review_age_hours: 1, failed_imports: 0, failing_feeds: 0 },
    intake: { additional_source_observations: { value: 2, previous: 1 } },
    comparison: 'available'
  }), []);
  const rows = buildHighlights({
    attention: { reports_awaiting_review: 8, oldest_review_age_hours: 96, failed_imports: 4, failing_feeds: 1 },
    comparison: 'available',
    window: { start: 'a', end: 'b' },
    intake: { additional_source_observations: { value: 30, previous: 10, href: '/overview/evidence' } },
    new_multi_source_tag: { name: 'artex', iocs: 12, sources: 3, source_dominated: false, href: '/ioc' },
    rising_ioc_tag: null,
    rising_report_tag: { name: 'finance', reports: 4, publishers: 2, absolute: 3, href: '/threat-intelligence/threat-library' },
    mention: { name: 'ExampleLoader', kind_label: 'Malware mention', reports: 4, publishers: 2, href: '/threat-intelligence/threat-library' }
  });
  assert.ok(rows.length <= 5);
  assert.ok(rows.every((row) => row.href && row.detail && row.numbers.length));
});

test('entity noise hides placeholders and filenames without merging real names', () => {
  assert.equal(assessEntityMention({ name: 'Unknown', entity_type: 'threat_actor' }).include, false);
  assert.equal(assessEntityMention({ name: 'payload.exe', entity_type: 'malware' }).include, false);
  assert.equal(assessEntityMention({ name: 'ExampleLoader', entity_type: 'malware' }).include, true);
  assert.equal(assessEntityMention({ name: 'Example Loader', entity_type: 'malware' }).include, true);
});

test('shipped contracts name a counting unit', () => {
  assert.equal(DASHBOARD_CONTRACT_VERSION, 'dashboard-v1');
  for (const [name, metric] of Object.entries(METRICS)) {
    assert.ok(metric.unit, name);
    assert.ok(metric.summary, name);
  }
});
