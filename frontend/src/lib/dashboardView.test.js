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
