/** Browser-local catch-up checkpoint. Scoped to this origin and the signed-in user. */

const FUTURE_SLACK_MS = 5 * 60 * 1000;

export function catchupStorageKey(origin, userId) {
  return `talonhound:catchup:${origin}:${userId}`;
}

export function readCatchup(storage, key, now = Date.now()) {
  if (!storage || typeof storage.getItem !== 'function') return { status: 'unavailable', at: null };
  let raw;
  try {
    raw = storage.getItem(key);
  } catch {
    return { status: 'unavailable', at: null };
  }
  if (!raw) return { status: 'absent', at: null };
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) return { status: 'invalid', at: null };
  if (ms > now + FUTURE_SLACK_MS) return { status: 'future', at: null };
  return { status: 'ok', at: new Date(ms).toISOString() };
}

export function writeCatchup(storage, key, boundaryIso) {
  if (!storage || typeof storage.setItem !== 'function') return { ok: false, status: 'unavailable' };
  const ms = Date.parse(boundaryIso);
  if (!Number.isFinite(ms)) return { ok: false, status: 'invalid' };
  try {
    storage.setItem(key, new Date(ms).toISOString());
    return { ok: true, at: new Date(ms).toISOString() };
  } catch {
    return { ok: false, status: 'unavailable' };
  }
}
