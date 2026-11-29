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

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function zonedParts(ms, timeZone) {
  const fmt = new Intl.DateTimeFormat('en-GB', {
    timeZone, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
  });
  const parts = fmt.formatToParts(new Date(ms));
  const get = (type) => parts.find((p) => p.type === type)?.value || '';
  return { year: get('year'), month: get('month'), day: get('day'), hour: get('hour'), minute: get('minute') };
}

function safeZonedParts(ms, timeZone) {
  try {
    return zonedParts(ms, timeZone || 'UTC');
  } catch {
    return zonedParts(ms, 'UTC');
  }
}

/** "23 Nov 2026, 02:21" in the given IANA zone. Returns '' for missing or invalid input. */
export function formatInstant(iso, timeZone = 'UTC', { withYear = true } = {}) {
  const ms = Date.parse(iso || '');
  if (!Number.isFinite(ms)) return '';
  const p = safeZonedParts(ms, timeZone);
  const month = MONTHS[Number(p.month) - 1] || p.month;
  return `${Number(p.day)} ${month}${withYear ? ` ${p.year}` : ''}, ${p.hour}:${p.minute}`;
}

/** Human window range; the year is printed once when both ends share it. */
export function formatWindowRange(window) {
  if (!window?.start || !window?.end) return '';
  const tz = window.timezone || 'UTC';
  const a = Date.parse(window.start);
  const b = Date.parse(window.end);
  if (!Number.isFinite(a) || !Number.isFinite(b)) return '';
  const sameYear = safeZonedParts(a, tz).year === safeZonedParts(b, tz).year;
  return `${formatInstant(window.start, tz, { withYear: !sameYear })} – ${formatInstant(window.end, tz)}`;
}

/** "12 min ago", "3 h ago", "2 d ago". Future or invalid values return ''. */
export function formatAgo(iso, now = Date.now()) {
  const ms = Date.parse(iso || '');
  if (!Number.isFinite(ms) || ms > now + 60000) return '';
  const minutes = Math.max(0, Math.round((now - ms) / 60000));
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} h ago`;
  return `${Math.round(hours / 24)} d ago`;
}

export function plural(count, one, many = `${one}s`) {
  return `${formatCount(count)} ${Number(count) === 1 ? one : many}`;
}

/** Short axis label for a server bucket label ("YYYY-MM-DD" or "YYYY-MM-DD HH:00"). */
export function bucketAxisLabel(label, unit) {
  const m = /^(\d{4})-(\d{2})-(\d{2})(?: (\d{2}):00)?$/.exec(String(label || ''));
  if (!m) return String(label || '');
  if (unit === 'hour' && m[4] != null) return `${m[4]}:00`;
  return `${Number(m[3])} ${MONTHS[Number(m[2]) - 1]}`;
}

/** Bucket label of an instant in the server's bucket format, for comparing against a history floor. */
export function bucketLabelOf(iso, timeZone = 'UTC', unit = 'day') {
  const ms = Date.parse(iso || '');
  if (!Number.isFinite(ms)) return null;
  const p = safeZonedParts(ms, timeZone);
  const day = `${p.year}-${p.month}-${p.day}`;
  return unit === 'hour' ? `${day} ${p.hour}:00` : day;
}

/**
 * Align a sparse series to every bucket of the window. A bucket the query
 * returned no row for is a real zero only when it is not before the history
 * floor; earlier buckets stay null ("no history"), never zero. Buckets the
 * server returned outside `labels` (a partial last day) are kept.
 */
export function alignSeries(series, labels, keys, { floorLabel = null } = {}) {
  const byBucket = new Map((series || []).map((row) => [row.bucket, row]));
  const all = [...new Set([...(labels || []), ...byBucket.keys()])].sort();
  return all.map((bucket) => {
    const row = byBucket.get(bucket);
    const beforeFloor = floorLabel != null && bucket < floorLabel;
    const values = {};
    for (const key of keys) {
      const raw = row?.[key];
      if (raw != null && Number.isFinite(Number(raw))) values[key] = Number(raw);
      else values[key] = beforeFloor ? null : 0;
    }
    return { bucket, ...values };
  });
}

/**
 * Grouped bar geometry on one linear scale that starts at zero.
 * A null value draws no bar (unknown history); zero draws no height.
 */
export function groupedBarLayout(rows, keys, { width = 640, height = 170, padLeft = 44, padRight = 8, padTop = 10, padBottom = 22 } = {}) {
  const finite = rows.flatMap((row) => keys.map((key) => row[key])).filter((v) => v != null && Number.isFinite(Number(v)));
  const max = finite.reduce((m, v) => Math.max(m, Number(v)), 0);
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;
  const slot = rows.length ? innerW / rows.length : innerW;
  const groupGap = Math.min(8, slot * 0.25);
  const barW = Math.max(1.5, (slot - groupGap) / Math.max(keys.length, 1));
  const baseline = padTop + innerH;
  return {
    width,
    height,
    max,
    baseline,
    padLeft,
    padTop,
    innerW,
    groups: rows.map((row, index) => ({
      bucket: row.bucket,
      x: padLeft + index * slot,
      w: slot,
      bars: keys.map((key, k) => {
        const value = row[key] == null ? null : Number(row[key]);
        const h = value == null || max <= 0 ? 0 : (value / max) * innerH;
        return { key, value, x: padLeft + index * slot + groupGap / 2 + k * barW, y: baseline - h, w: barW, h };
      })
    }))
  };
}

/** Highlight ids that restate operational state already shown in Needs attention. */
export const OPERATIONAL_HIGHLIGHT_IDS = Object.freeze(['review_backlog', 'failed_imports', 'failing_feeds']);

export function intelligenceHighlights(highlights) {
  return (highlights || []).filter((row) => row && !OPERATIONAL_HIGHLIGHT_IDS.includes(row.id));
}
