/**
 * Absolute change is always reported when both sides are known.
 * A percentage is omitted for a zero baseline (labelled New) and for a
 * baseline below the sample floor.
 */

export function metricDelta(current, previous, { minBaseline = 5 } = {}) {
  if (current == null || previous == null || !Number.isFinite(Number(current)) || !Number.isFinite(Number(previous))) {
    return { absolute: null, percent: null, label: 'unavailable' };
  }
  const cur = Number(current);
  const prev = Number(previous);
  const absolute = cur - prev;
  if (prev === 0 && cur === 0) return { absolute: 0, percent: null, label: 'unchanged' };
  if (prev === 0 && cur > 0) return { absolute, percent: null, label: 'new' };
  if (prev < minBaseline) return { absolute, percent: null, label: 'small_baseline' };
  const percent = Math.round((absolute / prev) * 1000) / 10;
  let label = 'unchanged';
  if (absolute > 0) label = 'up';
  else if (absolute < 0) label = 'down';
  return { absolute, percent, label };
}
