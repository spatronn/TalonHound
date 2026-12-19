/**
 * Proof that a publisher moved one article to another address.
 *
 * Source identity (sourceIdentity.js) reads what was retained when a report was
 * fetched. A publisher that moves its blog later (ESET: welivesecurity.com →
 * eset.com/blog) leaves the older report without any key of the new address,
 * so the new address imports as a second live report of the same article.
 *
 * The proof is the publisher's own HTTP redirect: the older report's address,
 * requested now, delivers exactly the other report's address. An equal URL slug
 * only selects which stored addresses are worth asking; it is never identity
 * evidence, and neither are titles, dates or IOC sets.
 */

import { fetchIocSourceUrl } from './iocSources/fetchSafe.js';
import { urlIdentityKey } from './sourceIdentity.js';

/** Evidence kind recorded on the key of the address that redirects here. */
export const MOVED_FROM_EVIDENCE = 'moved_from';
const MIN_SLUG_LENGTH = 20;
const MAX_PROBES = 3;
const PROBE_TIMEOUT_MS = 15_000;

/**
 * Long, multi-word last path segment ("webworm-new-burrowing-techniques"), or
 * null: short or generic segments ("research", "122281") select nothing.
 * @param {unknown} rawUrl
 */
export function distinctiveArticleSlug(rawUrl) {
  try {
    const slug = new URL(String(rawUrl)).pathname.toLowerCase().split('/').filter(Boolean).pop() || '';
    return slug.length >= MIN_SLUG_LENGTH && /^[a-z0-9]+(?:-[a-z0-9]+){2,}$/.test(slug) ? slug : null;
  } catch {
    return null;
  }
}

function hostOf(rawUrl) {
  try {
    return new URL(String(rawUrl)).hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return '';
  }
}

async function finalUrlOf(url, deps) {
  const fetchUrl = deps.fetchUrl || fetchIocSourceUrl;
  return (await fetchUrl(url, { timeoutMs: PROBE_TIMEOUT_MS }))?.finalUrl || null;
}

/**
 * True when `fromUrl` is on another host and redirects to one of `targetKeys`.
 * @param {string} fromUrl
 * @param {string[]} targetKeys `url:` identity keys of the other report
 * @param {{ fetchUrl?: Function }} [deps]
 * @returns {Promise<null|{ key: string, evidence: string[], values: string[] }>} identity key of `fromUrl`
 */
export async function proveMovedFrom(fromUrl, targetKeys, deps = {}) {
  const key = urlIdentityKey(fromUrl);
  if (!key || targetKeys.includes(key)) return null;
  const finalUrl = await finalUrlOf(fromUrl, deps);
  const finalKey = urlIdentityKey(finalUrl);
  if (!finalKey || hostOf(finalUrl) === hostOf(fromUrl) || !distinctiveArticleSlug(finalUrl)) return null;
  return targetKeys.includes(finalKey)
    ? { key, evidence: [MOVED_FROM_EVIDENCE], values: [String(fromUrl), String(finalUrl)] }
    : null;
}

/**
 * Keys of stored reports whose address now redirects to the fetched report.
 * Bounded; a probe that fails proves nothing and is skipped.
 * @param {{ query: Function }} db
 * @param {{ reportId: number, url: string, keys: { key: string }[] }} input
 * @param {{ fetchUrl?: Function }} [deps]
 */
export async function findMovedArticleKeys(db, { reportId, url, keys }, deps = {}) {
  const slug = distinctiveArticleSlug(url);
  if (!slug) return [];
  const { rows } = await db.query(
    `SELECT id, source_url FROM threat_reports
      WHERE source_type = 'url' AND deleted_at IS NULL AND superseded_by_report_id IS NULL
        AND import_status <> 'failed' AND id <> $1
        AND lower(source_url) LIKE '%/' || $2 || '%'
      ORDER BY id LIMIT 20`,
    [reportId, slug]
  );
  const targets = (keys || []).map((k) => k.key).filter(Boolean);
  const candidates = (rows || [])
    .filter((r) => distinctiveArticleSlug(r?.source_url) === slug && hostOf(r.source_url) !== hostOf(url))
    .slice(0, MAX_PROBES);
  const out = [];
  for (const r of candidates) {
    try {
      const proof = await proveMovedFrom(r.source_url, targets, deps);
      if (proof) out.push(proof);
    } catch {
      // Unreachable or blocked address: no proof.
    }
  }
  return out;
}

/**
 * Add the redirect proof between two stored reports to whichever identity the
 * other one's address now delivers. Returns the identities unchanged when they
 * already share a key or neither address redirects to the other.
 * @param {object|null} a source identity
 * @param {object|null} b source identity
 * @param {{ fetchUrl?: Function }} [deps]
 */
export async function withMovedArticleProof(a, b, deps = {}) {
  if (!a || !b) return [a, b];
  const keysOf = (i) => (i.keys || []).map((k) => k.key);
  if (keysOf(a).some((k) => keysOf(b).includes(k))) return [a, b];
  const aMoved = await proveMovedFrom(a.submitted_url, keysOf(b), deps);
  if (aMoved) return [a, { ...b, keys: [...b.keys, aMoved] }];
  const bMoved = await proveMovedFrom(b.submitted_url, keysOf(a), deps);
  if (bMoved) return [{ ...a, keys: [...a.keys, bMoved] }, b];
  return [a, b];
}
