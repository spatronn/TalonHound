/** URL state and display helpers for Overview. Pure, so the page and tests share them. */

export const OVERVIEW_PRESETS = Object.freeze([
  { id: '24h', label: 'Last 24 hours' },
  { id: '7d', label: 'Last 7 days' },
  { id: '30d', label: 'Last 30 days' },
  { id: '90d', label: 'Last 90 days' },
  { id: 'custom', label: 'Custom' },
  { id: 'since_checkpoint', label: 'Since I marked caught up' }
]);

export function browserTimeZone() {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  } catch {
    return 'UTC';
  }
}

export function parseOverviewUrl(params) {
  const preset = params.get('preset') || '7d';
  return {
    preset: OVERVIEW_PRESETS.some((row) => row.id === preset) ? preset : '7d',
    from: params.get('from') || '',
    to: params.get('to') || '',
    timezone: params.get('tz') || browserTimeZone(),
    clock: params.get('clock') === 'published' ? 'published' : 'imported',
    reportView: ['top', 'new', 'rising', 'declining'].includes(params.get('rtag')) ? params.get('rtag') : 'top',
    iocView: ['top', 'new', 'rising', 'declining'].includes(params.get('itag')) ? params.get('itag') : 'top',
    threat: ['malware', 'threat_actor', 'campaign'].includes(params.get('threat')) ? params.get('threat') : 'malware'
  };
}

export function overviewSearchParams(state) {
  const params = new URLSearchParams();
  if (state.preset && state.preset !== '7d') params.set('preset', state.preset);
  if (state.preset === 'custom') {
    if (state.from) params.set('from', state.from);
    if (state.to) params.set('to', state.to);
  }
  if (state.timezone) params.set('tz', state.timezone);
  if (state.clock === 'published') params.set('clock', 'published');
  if (state.reportView && state.reportView !== 'top') params.set('rtag', state.reportView);
  if (state.iocView && state.iocView !== 'top') params.set('itag', state.iocView);
  if (state.threat && state.threat !== 'malware') params.set('threat', state.threat);
  return params;
}

export function formatDelta(delta) {
  if (!delta || delta.absolute == null) {
    if (delta?.label === 'new') return 'New';
    if (delta?.label === 'small_baseline') return 'Small baseline';
    if (delta?.label && delta.label !== 'available') return 'Comparison unavailable';
    return '';
  }
  const sign = delta.absolute > 0 ? '+' : '';
  const pct = delta.percent == null ? '' : ` (${delta.percent}%)`;
  return `${sign}${delta.absolute}${pct}`;
}

export function formatCount(value) {
  if (value == null || Number.isNaN(Number(value))) return '—';
  return Number(value).toLocaleString('en-US');
}

/** SVG bar geometry. Missing values are omitted, not drawn as zero. */
export function barChartLayout(points, { width = 640, height = 140, pad = 8 } = {}) {
  const usable = points.filter((row) => row && row.value != null && Number.isFinite(Number(row.value)));
  const max = usable.reduce((m, row) => Math.max(m, Number(row.value)), 0);
  const span = Math.max(usable.length, 1);
  const innerW = width - pad * 2;
  const innerH = height - pad * 2 - 16;
  const gap = 4;
  const barW = Math.max(2, (innerW - gap * (span - 1)) / span);
  return {
    width,
    height,
    max,
    bars: usable.map((row, index) => {
      const h = max <= 0 ? 0 : (Number(row.value) / max) * innerH;
      return {
        label: row.label,
        value: Number(row.value),
        x: pad + index * (barW + gap),
        y: pad + (innerH - h),
        w: barW,
        h
      };
    })
  };
}
