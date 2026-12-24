/**
 * Publisher content endpoints: the article behind a JavaScript application page.
 *
 * Some publishers answer an article URL with an empty application shell; the
 * page's own script then reads the article from a public same-origin endpoint.
 * For a publisher listed here, URL import reads that same endpoint — no
 * browser, no script execution, no credentials — and hands the article to the
 * normal HTML extractor as a plain HTML document.
 *
 * Rules every profile obeys:
 *   - used only after the page itself yielded no article (urlIngest.js);
 *   - same origin as the delivered page, one fixed path, no redirects, through
 *     the SSRF-hardened fetcher;
 *   - the response must name the requested article. cert.gov.ua's CDN collapses
 *     concurrent requests without looking at the query string, so asking for
 *     article A while anyone reads article B returns B with HTTP 200. A
 *     mismatch is retried a bounded number of times, then fails: another
 *     article is never imported under this URL;
 *   - requests to one origin run one at a time, so our own parallel imports
 *     never trigger that collapse.
 */

import crypto from 'node:crypto';
import { escapeHtmlText } from './htmlEscape.js';

export const CONTENT_ENDPOINT_MAX_BYTES = Math.max(
  Number(process.env.THREAT_LIBRARY_CONTENT_ENDPOINT_MAX_BYTES || 33_554_432),
  1024
);
export const CONTENT_ENDPOINT_MAX_ATTEMPTS = 4;
export const CONTENT_ENDPOINT_RETRY_DELAYS_MS = Object.freeze([2_000, 5_000, 10_000]);

/** "15.07.2026" (day first, stated by the profile) → "2026-07-15". */
function dayFirstDate(value) {
  const m = /^(\d{2})\.(\d{2})\.(\d{4})$/.exec(String(value || '').trim());
  return m ? `${m[3]}-${m[2]}-${m[1]}` : null;
}

function cyrillicLanguage(text) {
  const t = String(text || '');
  if (/[іїєґ]/i.test(t)) return 'uk';
  return /[а-я]/i.test(t) ? null : 'en';
}

/**
 * @typedef {{
 *   id: string,
 *   hosts: string[],
 *   path: RegExp,                       group 1 = article id
 *   endpoint: (id: string) => string,   path + query on the page's own origin
 *   isMissing: (payload: any) => boolean,
 *   read: (payload: any) => { id: string, title: string, bodyHtml: string, published: string|null, publishedRaw: string|null, language: string|null, siteName: string|null }
 * }} ContentEndpointProfile
 */

/** @type {readonly ContentEndpointProfile[]} */
export const CONTENT_ENDPOINT_PROFILES = Object.freeze([
  {
    id: 'cert_gov_ua_article_v1',
    hosts: ['cert.gov.ua'],
    path: /^\/article\/(\d{1,12})\/?$/,
    endpoint: (id) => `/api/articles/byId?id=${id}`,
    isMissing: (p) => Boolean(p?.status) && p?.id == null && /not found/i.test(String(p.status.message || '')),
    read: (p) => ({
      id: String(p?.id ?? ''),
      title: String(p?.title || '').trim(),
      bodyHtml: String(p?.text || ''),
      published: dayFirstDate(p?.date),
      publishedRaw: p?.date ? String(p.date).slice(0, 40) : null,
      language: cyrillicLanguage(p?.title),
      siteName: 'CERT-UA'
    })
  }
]);

/**
 * @param {string} pageUrl delivered article URL
 * @param {readonly ContentEndpointProfile[]} [profiles]
 * @returns {{ profile: ContentEndpointProfile, articleId: string, url: string }|null}
 */
export function resolveContentEndpoint(pageUrl, profiles = CONTENT_ENDPOINT_PROFILES) {
  let u;
  try {
    u = new URL(String(pageUrl || ''));
  } catch {
    return null;
  }
  for (const profile of profiles) {
    if (!profile.hosts.includes(u.hostname.toLowerCase())) continue;
    const m = profile.path.exec(u.pathname);
    if (!m) continue;
    const url = new URL(profile.endpoint(m[1]), u.origin);
    if (url.origin !== u.origin) return null;
    return { profile, articleId: m[1], url: url.href };
  }
  return null;
}

const INLINE_IMAGE_SRC_RE = /\bsrc\s*=\s*(?:"data:[^"]*"|'data:[^']*')/gi;
const SCRIPT_RE = /<script\b[^>]*>[\s\S]*?<\/script\s*>/gi;

/**
 * The article as a plain HTML document for the normal extractor. The body is
 * the publisher's markup, unchanged except that inline (data:) image bytes and
 * scripts are left out: neither carries text the extractor reads.
 * @param {{ title: string, bodyHtml: string, published: string|null, language: string|null, siteName: string|null }} article
 * @param {string} profileId
 */
export function buildArticleHtml(article, profileId) {
  let inlineImages = 0;
  const body = article.bodyHtml
    .replace(INLINE_IMAGE_SRC_RE, () => {
      inlineImages += 1;
      return 'data-inline-image="omitted"';
    })
    .replace(SCRIPT_RE, ' ');
  const title = escapeHtmlText(article.title);
  const html = [
    '<!doctype html>',
    `<html${article.language ? ` lang="${escapeHtmlText(article.language)}"` : ''}>`,
    '<head><meta charset="utf-8">',
    `<meta name="talonhound-representation" content="content_endpoint:${escapeHtmlText(profileId)}">`,
    article.siteName ? `<meta property="og:site_name" content="${escapeHtmlText(article.siteName)}">` : '',
    article.published ? `<meta name="publish_date" content="${escapeHtmlText(article.published)}">` : '',
    `<title>${title}</title></head>`,
    `<body><article><h1>${title}</h1>`,
    body,
    '</article></body></html>'
  ].filter(Boolean).join('\n');
  return { html, inlineImages };
}

const originQueues = new Map();

/** Run `task` after every earlier task of the same origin settled. */
async function serializeByOrigin(origin, task) {
  const previous = originQueues.get(origin) || Promise.resolve();
  const run = previous.then(task, task);
  const tail = run.catch(() => {});
  originQueues.set(origin, tail);
  try {
    return await run;
  } finally {
    if (originQueues.get(origin) === tail) originQueues.delete(origin);
  }
}

function failure(code, message, fallback) {
  const err = new Error(message);
  err.code = code;
  err.fallback = fallback;
  return err;
}

const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Read the article from its publisher's content endpoint.
 * @param {{ profile: ContentEndpointProfile, articleId: string, url: string }} target
 * @param {{ fetchUrl: (url: string, opts: object) => Promise<object>, timeoutMs: number, maxBytes?: number, sleep?: (ms: number) => Promise<void> }} deps
 * @returns {Promise<{ html: string, article: object, fallback: object, fetchedBytes: number }>}
 */
export function fetchContentEndpointArticle(target, deps) {
  return serializeByOrigin(new URL(target.url).origin, () => readArticle(target, deps));
}

async function readArticle({ profile, articleId, url }, deps) {
  const sleep = deps.sleep || defaultSleep;
  const trail = { type: 'content_endpoint', attempted: true, profile: profile.id, url, attempts: 0, outcome: null, retryable: false };
  let lastError = null;

  for (let attempt = 1; attempt <= CONTENT_ENDPOINT_MAX_ATTEMPTS; attempt += 1) {
    if (attempt > 1) await sleep(CONTENT_ENDPOINT_RETRY_DELAYS_MS[attempt - 2]);
    trail.attempts = attempt;

    let result;
    try {
      result = await deps.fetchUrl(url, {
        timeoutMs: deps.timeoutMs,
        maxBytes: deps.maxBytes || CONTENT_ENDPOINT_MAX_BYTES,
        maxRedirects: 0,
        accept: 'application/json'
      });
    } catch (err) {
      const final = err?.code === 'response_too_large' || /^(?:redirect_|destination_|invalid_url)/.test(String(err?.code || ''));
      lastError = failure(
        'content_endpoint_failed',
        `The page is a JavaScript application and its article endpoint could not be read (${err?.code || 'network error'}).`,
        { ...trail, outcome: String(err?.code || 'network_error'), retryable: !final }
      );
      if (final) throw lastError;
      continue;
    }

    trail.http_status = result.httpStatus ?? null;
    if (result.ok === false) {
      const transient = result.httpStatus === 429 || result.httpStatus >= 500;
      lastError = failure(
        'content_endpoint_failed',
        `The page is a JavaScript application and its article endpoint returned HTTP ${result.httpStatus}.`,
        { ...trail, outcome: `http_${result.httpStatus}`, retryable: transient }
      );
      if (transient) continue;
      throw lastError;
    }

    let payload;
    try {
      payload = JSON.parse(result.bodyText);
    } catch {
      throw failure('content_endpoint_failed', 'The publisher article endpoint no longer returns the expected format.', {
        ...trail,
        outcome: 'unexpected_format'
      });
    }
    if (profile.isMissing(payload)) {
      throw failure('article_not_found', 'The publisher reports that this article does not exist.', { ...trail, outcome: 'article_missing' });
    }
    const article = profile.read(payload);
    if (!article.id || !article.title || !article.bodyHtml) {
      throw failure('content_endpoint_failed', 'The publisher article endpoint no longer returns the expected format.', {
        ...trail,
        outcome: 'unexpected_format'
      });
    }
    if (article.id !== articleId) {
      lastError = failure(
        'content_endpoint_mismatch',
        'The publisher returned a different article than the one requested, so nothing was imported. This is usually temporary: retry the import.',
        { ...trail, outcome: 'different_article_returned', returned_article_id: article.id.slice(0, 40), retryable: true }
      );
      continue;
    }

    const { html, inlineImages } = buildArticleHtml(article, profile.id);
    return {
      html,
      article,
      fetchedBytes: result.fetchedBytes ?? 0,
      fallback: {
        ...trail,
        outcome: 'article_extracted',
        article_id: article.id,
        response_sha256: crypto.createHash('sha256').update(result.bodyBuffer || result.bodyText).digest('hex'),
        response_bytes: result.fetchedBytes ?? null,
        published_raw: article.publishedRaw,
        inline_images_omitted: inlineImages
      }
    };
  }
  throw lastError;
}
