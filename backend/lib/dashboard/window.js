/**
 * Half-open dashboard windows [start, end). Presets are rolling durations from
 * the request instant. Custom calendar dates are interpreted in the requested
 * IANA timezone. Previous period is the immediately preceding interval of the
 * same length.
 */

import { DASHBOARD_MAX_WINDOW_MS } from './contract.js';

export const WINDOW_PRESETS = Object.freeze({
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
  '30d': 30 * 24 * 60 * 60 * 1000,
  '90d': 90 * 24 * 60 * 60 * 1000
});

const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/;
const YMD = /^(\d{4})-(\d{2})-(\d{2})$/;

export function isValidTimeZone(timeZone) {
  const tz = String(timeZone || '').trim();
  if (!tz || tz.length > 80) return false;
  try {
    Intl.DateTimeFormat('en-US', { timeZone: tz }).format(new Date());
    return true;
  } catch {
    return false;
  }
}

/**
 * UTC instant of a civil date at local midnight in timeZone.
 * @param {string} ymd
 * @param {string} timeZone
 * @param {number} [addDays]
 */
export function zonedMidnightUtc(ymd, timeZone, addDays = 0) {
  const match = YMD.exec(String(ymd || ''));
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  // Probe the UTC instant whose wall clock in timeZone is that civil date.
  const guess = Date.UTC(year, month - 1, day + addDays, 0, 0, 0);
  const offset = zoneOffsetMs(new Date(guess), timeZone);
  const instant = guess - offset;
  const check = wallClock(new Date(instant), timeZone);
  if (!check) return null;
  const want = addDays === 0
    ? { year, month, day }
    : wallClock(new Date(Date.UTC(year, month - 1, day + addDays)), 'UTC');
  if (check.year !== want.year || check.month !== want.month || check.day !== want.day || check.hour !== 0) {
    // DST gap/overlap: step until the wall date matches, bounded.
    for (let delta = -36; delta <= 36; delta += 1) {
      const candidate = instant + delta * 60 * 60 * 1000;
      const wall = wallClock(new Date(candidate), timeZone);
      if (wall && wall.year === want.year && wall.month === want.month && wall.day === want.day && wall.hour === 0 && wall.minute === 0) {
        return new Date(candidate);
      }
    }
  }
  return new Date(instant);
}

function wallClock(date, timeZone) {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone,
    hourCycle: 'h23',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  }).formatToParts(date);
  const get = (type) => Number(parts.find((p) => p.type === type)?.value);
  const year = get('year');
  const month = get('month');
  const day = get('day');
  const hour = get('hour');
  const minute = get('minute');
  if (![year, month, day, hour, minute].every(Number.isFinite)) return null;
  return { year, month, day, hour, minute };
}

function zoneOffsetMs(date, timeZone) {
  const wall = wallClock(date, timeZone);
  if (!wall) return 0;
  const asUtc = Date.UTC(wall.year, wall.month - 1, wall.day, wall.hour, wall.minute, 0);
  return asUtc - date.getTime();
}

function parseInstant(value) {
  const raw = String(value || '').trim();
  if (!ISO_INSTANT.test(raw)) return null;
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) return null;
  return new Date(ms);
}

/**
 * @param {Record<string, unknown>} query
 * @param {{ now?: Date }} [opts]
 */
export function resolveDashboardWindow(query = {}, opts = {}) {
  const now = opts.now instanceof Date ? opts.now : new Date();
  const timeZone = String(query.timezone || query.tz || 'UTC').trim() || 'UTC';
  if (!isValidTimeZone(timeZone)) {
    return { ok: false, status: 400, message: 'Unknown timezone' };
  }
  const preset = String(query.preset || query.window || '7d').trim().toLowerCase();
  let start;
  let end;
  let kind = preset;

  if (preset === 'custom') {
    const fromYmd = String(query.from || '').trim();
    const toYmd = String(query.to || '').trim();
    if (YMD.test(fromYmd) && YMD.test(toYmd)) {
      start = zonedMidnightUtc(fromYmd, timeZone, 0);
      end = zonedMidnightUtc(toYmd, timeZone, 1);
    } else {
      start = parseInstant(query.start || query.from);
      end = parseInstant(query.end || query.to);
    }
    if (!start || !end) {
      return { ok: false, status: 400, message: 'Custom range requires from/to dates or absolute start/end instants' };
    }
  } else if (preset === 'since_checkpoint') {
    start = parseInstant(query.checkpoint || query.start);
    end = parseInstant(query.end) || now;
    if (!start) {
      return { ok: false, status: 400, message: 'Since caught-up requires a checkpoint instant' };
    }
    if (start.getTime() > now.getTime() + 5 * 60 * 1000) {
      return { ok: false, status: 400, message: 'Checkpoint is in the future' };
    }
  } else if (Object.prototype.hasOwnProperty.call(WINDOW_PRESETS, preset)) {
    // Presets share a one-minute boundary so a refresh burst reuses one cache
    // entry. Custom ranges and catch-up checkpoints stay exact.
    const endMs = Math.floor(now.getTime() / 60000) * 60000;
    end = new Date(endMs);
    start = new Date(endMs - WINDOW_PRESETS[preset]);
  } else {
    return { ok: false, status: 400, message: 'Unsupported window preset' };
  }

  if (!(start instanceof Date) || !(end instanceof Date) || !Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime())) {
    return { ok: false, status: 400, message: 'Invalid window' };
  }
  if (end.getTime() <= start.getTime()) {
    return { ok: false, status: 400, message: 'Window end must be after start' };
  }
  if (end.getTime() - start.getTime() > DASHBOARD_MAX_WINDOW_MS) {
    return { ok: false, status: 400, message: 'Window exceeds 365 days' };
  }

  const duration = end.getTime() - start.getTime();
  const previous = {
    start: new Date(start.getTime() - duration).toISOString(),
    end: start.toISOString(),
    comparison: 'available'
  };

  return {
    ok: true,
    window: {
      preset: kind,
      timezone: timeZone,
      start: start.toISOString(),
      end: end.toISOString(),
      duration_ms: duration,
      bounds: 'half_open',
      previous
    }
  };
}

/**
 * @param {{ start: string, end: string }} window
 * @param {string|null} historyFloorIso
 */
export function comparisonAgainstFloor(window, historyFloorIso) {
  if (!historyFloorIso) return 'available';
  const floor = Date.parse(historyFloorIso);
  const prevStart = Date.parse(window.previous.start);
  if (!Number.isFinite(floor) || !Number.isFinite(prevStart)) return 'unavailable';
  if (prevStart < floor) return 'unsupported';
  return 'available';
}

/**
 * Bucket the window into local days, or hours when it is at most 48 hours.
 * @param {{ start: string, end: string, timezone: string, duration_ms: number }} window
 */
export function windowBuckets(window) {
  const hourly = window.duration_ms <= 48 * 60 * 60 * 1000;
  const unit = hourly ? 'hour' : 'day';
  const step = hourly ? 60 * 60 * 1000 : 24 * 60 * 60 * 1000;
  const startMs = Date.parse(window.start);
  const endMs = Date.parse(window.end);
  const buckets = [];
  // Align to local boundaries by walking UTC and labelling in the timezone.
  const labelFmt = new Intl.DateTimeFormat('en-CA', {
    timeZone: window.timezone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: hourly ? '2-digit' : undefined,
    hourCycle: 'h23'
  });
  const seen = new Set();
  for (let t = startMs; t < endMs; t += step) {
    const parts = labelFmt.formatToParts(new Date(t));
    const get = (type) => parts.find((p) => p.type === type)?.value || '';
    const label = hourly
      ? `${get('year')}-${get('month')}-${get('day')} ${get('hour')}:00`
      : `${get('year')}-${get('month')}-${get('day')}`;
    if (seen.has(label)) continue;
    seen.add(label);
    buckets.push(label);
  }
  return { unit, labels: buckets };
}
