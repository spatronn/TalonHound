/** Short-lived single-flight cache. Keys must already be exact windows, not "now". */

const stored = new Map();
const inflight = new Map();

export function dashboardCacheKey(parts) {
  return JSON.stringify(parts);
}

export function cachedDashboardRead(key, ttlMs, fn) {
  const hit = stored.get(key);
  if (hit && hit.expires > Date.now()) return Promise.resolve(hit.value);
  if (inflight.has(key)) return inflight.get(key);
  const pending = Promise.resolve()
    .then(fn)
    .then((value) => {
      stored.set(key, { value, expires: Date.now() + ttlMs });
      inflight.delete(key);
      if (stored.size > 200) {
        const oldest = stored.keys().next().value;
        stored.delete(oldest);
      }
      return value;
    })
    .catch((err) => {
      inflight.delete(key);
      throw err;
    });
  inflight.set(key, pending);
  return pending;
}

export function clearDashboardCache() {
  stored.clear();
  inflight.clear();
}
