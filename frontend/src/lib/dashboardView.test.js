import test from 'node:test';
import assert from 'node:assert/strict';
import { barChartLayout, formatCount, formatDelta, overviewSearchParams, parseOverviewUrl } from './dashboardView.js';

test('overview URL keeps the selected window and does not reset the default', () => {
  const params = new URLSearchParams('preset=30d&tz=Europe/Istanbul&clock=published&itag=rising');
  const state = parseOverviewUrl(params);
  assert.equal(state.preset, '30d');
  assert.equal(state.timezone, 'Europe/Istanbul');
  assert.equal(state.clock, 'published');
  assert.equal(state.iocView, 'rising');
  const back = overviewSearchParams(state);
  assert.equal(back.get('preset'), '30d');
  assert.equal(back.get('clock'), 'published');
  assert.equal(parseOverviewUrl(new URLSearchParams()).preset, '7d');
});

test('missing numbers stay blank and a zero baseline is New', () => {
  assert.equal(formatCount(null), '—');
  assert.equal(formatCount(undefined), '—');
  assert.equal(formatDelta({ absolute: null, percent: null, label: 'new' }), 'New');
  assert.equal(formatDelta({ absolute: 4, percent: null, label: 'small_baseline' }), '+4');
});

test('charts omit missing points and keep exact values', () => {
  const layout = barChartLayout([
    { label: 'a', value: 2 },
    { label: 'b', value: null },
    { label: 'c', value: 4 }
  ]);
  assert.equal(layout.bars.length, 2);
  assert.equal(layout.bars[1].value, 4);
  assert.ok(layout.bars[1].h > layout.bars[0].h);
});

test('window range is human readable in the requested zone', async () => {
  const { formatInstant, formatWindowRange } = await import('./dashboardView.js');
  assert.equal(formatInstant('2026-11-22T23:21:00.000Z', 'Europe/Istanbul'), '23 Nov 2026, 02:21');
  assert.equal(formatInstant('not a date', 'UTC'), '');
  assert.equal(formatInstant('2026-11-22T23:21:00.000Z', 'Not/AZone'), '22 Nov 2026, 23:21');
  assert.equal(
    formatWindowRange({ start: '2026-11-22T23:21:00.000Z', end: '2026-11-29T23:21:00.000Z', timezone: 'Europe/Istanbul' }),
    '23 Nov, 02:21 – 30 Nov 2026, 02:21'
  );
});

test('aligned series fills empty buckets with zero but never before the history floor', async () => {
  const { alignSeries } = await import('./dashboardView.js');
  const labels = ['2026-11-23', '2026-11-24', '2026-11-25', '2026-11-26'];
  const rows = alignSeries(
    [{ bucket: '2026-11-24', imported: 22, finalized: 26 }, { bucket: '2026-11-27', imported: 1, finalized: 0 }],
    labels,
    ['imported', 'finalized'],
    { floorLabel: '2026-11-24' }
  );
  assert.deepEqual(rows.map((r) => r.bucket), ['2026-11-23', '2026-11-24', '2026-11-25', '2026-11-26', '2026-11-27']);
  assert.equal(rows[0].imported, null, 'before the floor is unknown, not zero');
  assert.equal(rows[1].imported, 22);
  assert.equal(rows[2].imported, 0, 'an empty bucket inside history is a real zero');
  assert.equal(rows[4].imported, 1, 'a returned bucket outside the label list is kept');
});

test('grouped bars share one zero-based linear scale and draw nothing for unknown values', async () => {
  const { groupedBarLayout } = await import('./dashboardView.js');
  const layout = groupedBarLayout([{ bucket: 'a', x: 10, y: 5 }, { bucket: 'b', x: null, y: 0 }], ['x', 'y']);
  assert.equal(layout.max, 10);
  const [first, second] = layout.groups;
  assert.ok(Math.abs(first.bars[0].h / first.bars[1].h - 2) < 1e-9);
  assert.equal(second.bars[0].value, null);
  assert.equal(second.bars[0].h, 0);
});

test('operational alerts are not repeated as intelligence highlights', async () => {
  const { intelligenceHighlights } = await import('./dashboardView.js');
  const rows = intelligenceHighlights([
    { id: 'failed_imports' }, { id: 'review_backlog' }, { id: 'failing_feeds' }, { id: 'additional_sources' }, { id: 'repeated_mention' }
  ]);
  assert.deepEqual(rows.map((r) => r.id), ['additional_sources', 'repeated_mention']);
});

test('axis labels, ages and plurals are short and stable', async () => {
  const { bucketAxisLabel, formatAgo, bucketLabelOf, plural } = await import('./dashboardView.js');
  assert.equal(bucketAxisLabel('2026-11-24', 'day'), '24 Nov');
  assert.equal(bucketAxisLabel('2026-11-29 05:00', 'hour'), '05:00');
  const now = Date.parse('2026-11-30T00:00:00Z');
  assert.equal(formatAgo('2026-11-29T23:30:00Z', now), '30 min ago');
  assert.equal(formatAgo('2026-11-29T21:00:00Z', now), '3 h ago');
  assert.equal(formatAgo('2026-12-01T00:00:00Z', now), '');
  assert.equal(bucketLabelOf('2026-09-12T15:12:04Z', 'Europe/Istanbul', 'day'), '2026-09-12');
  assert.equal(plural(1, 'publisher'), '1 publisher');
  assert.equal(plural(3, 'publisher'), '3 publishers');
});
