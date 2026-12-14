/**
 * Layered HTML → canonical document extraction for Threat Library.
 *
 * Flow:
 *   classify page
 *   → Weixin adapter (when host matches)
 *   → generic article/main/body extractor (DOM)
 *   → structured content-root fallback (DOM)
 *   → quality gate
 */

import { createCanonicalDocument, blockId } from '../canonicalDocument.js';
import {
  classifyFetchedHtmlPage,
  hostnameOf,
  isWeixinHost
} from './classifySourcePage.js';
import { assessDocumentQuality, meaningfulCharCount } from './quality.js';
import {
  compactDroppedRegions,
  extractBlocksFromNode,
  extractHtmlLanguage,
  findElement,
  findElements,
  HTML_BLOCKS_VERSION,
  parseHtml,
  summarizeObservableShapes,
  accountingTextOf
} from './htmlBlocks.js';
import { refangTextForExtraction } from '../defang.js';
import { extractWeixinDocument, WEIXIN_EXTRACTOR_VERSION } from './adapters/weixin.js';
import { selectHtmlTitle } from './titleSelection.js';

/**
 * Document-level HTML extractor contract. Bumped independently of
 * htmlBlocks.HTML_BLOCKS_VERSION when content-root selection / layered
 * fallback policy changes so Refresh rebuilds retained URL HTML under the
 * new rules.
 * v6: score article/main roots; prefer denser main over thin card articles;
 * always compare structured content-root fallback against thin incumbents.
 */
// v7: structured block.links from htmlBlocks v7 (destination-only href anchors).
// v8: tables nested behind inline wrappers inside <p> stay table blocks (htmlBlocks v8).
// v9: tables nested behind inline wrappers inside a heading stay table blocks (htmlBlocks v9).
// v10: a <noscript> holding a <pre> / <table> (static fallback of a script-rendered
// code viewer) is content, not noise (htmlBlocks v10).
// v11: script / style nested in a dropped text region never makes it a significant
// unaccounted source region (htmlBlocks v11); blocks are unchanged.
// v12: React streaming SSR segments (`$RS` / `$RC`) are put back at their
// placeholders before blocks are read (htmlBlocks v12).
// v13: a <template> holding the article (Vue slot content) is read as content (htmlBlocks v13).
// v14: source accounting separates the page text at every block boundary and
// compares refanged values without trailing sentence punctuation, so a value
// the document kept is never reported as an unaccounted region (35944);
// blocks are unchanged.
// v16: rowspan cells are carried into the rows they span (htmlBlocks v16).
// v17: adjacent <code> URL values ending in "/" stay separate values (htmlBlocks v17).
export const THREAT_LIBRARY_HTML_EXTRACTOR_VERSION = 'threat_library_html_v17';
// Structured fallback v5: the fallback reads blocks with htmlBlocks too, but its
// id stayed at v4 through htmlBlocks v7–v12, so fallback documents never went
// stale and Refresh never re-read them (35888: React streaming SSR rows). From
// v5 a fallback document also records the htmlBlocks version it was read with
// (meta.html_blocks) and is current only while that matches HTML_BLOCKS_VERSION
// (extractionStages.isDocumentContractCurrent).
export const THREAT_LIBRARY_HTML_FALLBACK_EXTRACTOR_VERSION = 'threat_library_html_fallback_v5';

/** Every extractor id a stored URL-sourced canonical document may carry and still be current. */
export const CURRENT_HTML_EXTRACTOR_VERSIONS = Object.freeze([
  THREAT_LIBRARY_HTML_EXTRACTOR_VERSION,
  THREAT_LIBRARY_HTML_FALLBACK_EXTRACTOR_VERSION,
  WEIXIN_EXTRACTOR_VERSION,
  'threat_library_text_v2'
]);

const tagOf = (el) => String(el?.name || '').toLowerCase();

/**
 * Non-whitespace character mass of extracted blocks — used to pick among
 * competing article/main/content-root candidates.
 * @param {import('../canonicalDocument.js').CanonicalBlock[]} blocks
 */
function blockCharMass(blocks) {
  return (blocks || [])
    .map((b) => String(b.text || '').replace(/\s+/g, ''))
    .join('').length;
}

/**
 * Prefer a denser content root when the first `<article>` is a thin card /
 * teaser (common on modern blog themes that reuse `<article>` for related
 * posts) while the real body lives under `<main>` or an entry-content div.
 *
 * Use main / denser sibling when it is at least 2× the thin candidate and at
 * least `minDelta` characters larger — enough to reject chrome-only cards
 * without displacing a real article that happens to sit inside a slightly
 * larger main wrapper.
 */
const THIN_ROOT_MIN_RATIO = 2;
const THIN_ROOT_MIN_DELTA = 200;

/**
 * @param {{ score: number, blocks: object[], kind: string }[]} scored
 * @returns {{ score: number, blocks: object[], kind: string }|null}
 */
export function pickBestContentRoot(scored) {
  if (!scored?.length) return null;
  const ranked = [...scored].sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    // Tie-break: prefer semantic article → main → other
    const rank = { article: 0, main: 1, content_hint: 2, body: 3 };
    return (rank[a.kind] ?? 9) - (rank[b.kind] ?? 9);
  });
  const best = ranked[0];
  const mainAlt = ranked.find((c) => c.kind === 'main');
  const articleAlt = ranked.find((c) => c.kind === 'article');

  // Thin card/teaser <article> under a much denser <main>: use main.
  if (
    best.kind === 'article'
    && mainAlt
    && mainAlt.score >= best.score * THIN_ROOT_MIN_RATIO
    && mainAlt.score >= best.score + THIN_ROOT_MIN_DELTA
  ) {
    return mainAlt;
  }

  // Dense <main> that only slightly outscores a real <article>: keep article
  // to avoid sidebar/TOC chrome that rides along with <main>.
  if (
    best.kind === 'main'
    && articleAlt
    && !(
      best.score >= articleAlt.score * THIN_ROOT_MIN_RATIO
      && best.score >= articleAlt.score + THIN_ROOT_MIN_DELTA
    )
  ) {
    return articleAlt;
  }

  return best;
}

/**
 * Whether a competing extraction is substantially denser than the current one
 * (thin chrome / card vs real article body).
 * @param {number} challengerChars
 * @param {number} incumbentChars
 */
export function isSubstantiallyDenser(challengerChars, incumbentChars) {
  const c = Number(challengerChars) || 0;
  const i = Number(incumbentChars) || 0;
  return c >= i * THIN_ROOT_MIN_RATIO && c >= i + THIN_ROOT_MIN_DELTA;
}

/**
 * Provenance of the selected title, recorded only when it carries information
 * (a declared site name, or a rejected site-wide brand title).
 * @param {ReturnType<typeof selectHtmlTitle>} selection
 */
export function titleMeta(selection) {
  const out = {};
  if (selection.site_names?.length) out.site_names = selection.site_names.slice(0, 5);
  if (selection.rejected?.length) {
    out.title_selection = {
      version: selection.version,
      source: selection.source,
      rejected: selection.rejected.slice(0, 4)
    };
  }
  return out;
}

/**
 * Primary generic extractor (article → main → body).
 * Scores every `<article>` and `<main>` and picks the densest root so thin
 * card/teaser `<article>` elements (related posts, hero cards) do not eclipse
 * the real post body under `<main>`.
 * @param {string} html
 * @param {{ url?: string, titleHint?: string }} [meta]
 */
export function extractGenericArticleDocument(html, meta = {}) {
  const raw = String(html || '');
  const selection = selectHtmlTitle(raw, { url: meta.url, hint: meta.titleHint });
  const title = selection.title;
  const dom = parseHtml(raw);

  /** @type {{ score: number, blocks: object[], kind: string, dropped: object[] }[]} */
  const scored = [];
  const scoreRoot = (el, kind) => {
    const dropped = [];
    const blocks = extractBlocksFromNode(el, { blockId }, { baseUrl: meta.url || null, droppedLog: dropped });
    scored.push({ score: blockCharMass(blocks), blocks, kind, dropped });
  };
  for (const el of findElements(dom, (n) => tagOf(n) === 'article')) scoreRoot(el, 'article');
  for (const el of findElements(dom, (n) => tagOf(n) === 'main')) scoreRoot(el, 'main');

  let chosen = pickBestContentRoot(scored);
  let skipTags;
  if (!chosen || chosen.score < 40) {
    const body = findElement(dom, (el) => tagOf(el) === 'body') || dom;
    // Strip site chrome headers when falling back to full body
    skipTags = new Set(['header']);
    const dropped = [];
    const blocks = extractBlocksFromNode(body, { blockId }, { baseUrl: meta.url || null, skipTags, droppedLog: dropped });
    chosen = { score: blockCharMass(blocks), blocks, kind: 'body', dropped };
  }

  return createCanonicalDocument({
    title: title || 'Untitled',
    language: extractHtmlLanguage(raw),
    blocks: chosen.blocks,
    meta: {
      source_url: meta.url || null,
      extractor: THREAT_LIBRARY_HTML_EXTRACTOR_VERSION,
      adapter: 'generic_html',
      content_root: chosen.kind,
      source_accounting: buildSourceAccounting(dom, chosen),
      ...titleMeta(selection)
    }
  });
}

/**
 * What this document left out of the page: discarded elements inside the chosen
 * root, and observable-shaped text in the page outside it (a sidebar, or an IOC
 * listing the root selection missed). Counts and tokens only, never markup.
 * @param {object} dom
 * @param {{ blocks: object[], dropped?: object[], kind: string }} chosen
 */
function buildSourceAccounting(dom, chosen) {
  const regions = [...(chosen.dropped || [])];
  const body = findElement(dom, (el) => tagOf(el) === 'body') || dom;
  const kept = new Set();
  const keptText = accountingKey((chosen.blocks || []).map((b) => String(b.text || '')).join('\n'));
  const outside = summarizeObservableShapes(accountingTextOf(body));
  for (const sample of outside.samples) {
    const key = accountingKey(sample).replace(ACCOUNTING_TRAILING_PUNCT_RE, '');
    if (key && !keptText.includes(key)) kept.add(sample);
  }
  if (kept.size) {
    regions.push({
      region_kind: 'outside_content_root',
      reason: `not_in_selected_root:${chosen.kind}`,
      locator: chosen.kind,
      text_chars: 0,
      observable_count: kept.size,
      observable_types: {},
      sample_observables: [...kept],
      significant: true
    });
  }
  return { version: 1, dropped_regions: compactDroppedRegions(regions) };
}

/** Sentence punctuation the page wrote after a value ("… mycartpanda[.]com."). */
const ACCOUNTING_TRAILING_PUNCT_RE = /[.,;:!?'"’”)]+$/;

/**
 * Comparison form for source accounting: one spelling for a value however the
 * page fanged it, so "reviewerpressus.mycartpanda[.]com" kept in a block
 * accounts for the page token "mycartpanda[.]com." (35944).
 * @param {string} text
 */
function accountingKey(text) {
  return refangTextForExtraction(String(text || '')).toLowerCase();
}

const CONTENT_ROOT_HINT_RE = /(article-body|post-content|entry-content|article_content|content-body|story-body|main-content|wp-block-post-content)/i;

/**
 * Structured DOM fallback: content-like containers when article/main empty.
 * @param {string} html
 * @param {{ url?: string, titleHint?: string }} [meta]
 */
export function extractStructuredFallbackDocument(html, meta = {}) {
  const raw = String(html || '');
  const selection = selectHtmlTitle(raw, { url: meta.url, hint: meta.titleHint });
  const title = selection.title;
  const dom = parseHtml(raw);

  const candidates = findElements(dom, (el) => {
    const tag = tagOf(el);
    if (tag !== 'div' && tag !== 'section') return false;
    const a = el.attribs || {};
    return (
      CONTENT_ROOT_HINT_RE.test(String(a.id || '')) ||
      CONTENT_ROOT_HINT_RE.test(String(a.class || '')) ||
      String(a.itemprop || '').toLowerCase() === 'articlebody' ||
      String(a.role || '').toLowerCase() === 'main'
    );
  });

  let bestBlocks = [];
  let bestDropped = [];
  let bestScore = 0;
  for (const el of candidates) {
    const dropped = [];
    const blocks = extractBlocksFromNode(el, { blockId }, { baseUrl: meta.url || null, droppedLog: dropped });
    const score = blocks.map((b) => (b.text || '').replace(/\s+/g, '').length).reduce((a, b) => a + b, 0);
    if (score > bestScore) {
      bestScore = score;
      bestBlocks = blocks;
      bestDropped = dropped;
    }
  }

  // Last resort: cleaned body text density — only if substantial
  if (bestBlocks.length === 0) {
    const body = findElement(dom, (el) => tagOf(el) === 'body') || dom;
    bestBlocks = extractBlocksFromNode(body, { blockId }, { baseUrl: meta.url || null, skipTags: new Set(['header', 'aside']), droppedLog: bestDropped });
  }

  return createCanonicalDocument({
    title: title || 'Untitled',
    language: extractHtmlLanguage(raw),
    blocks: bestBlocks,
    meta: {
      source_url: meta.url || null,
      extractor: THREAT_LIBRARY_HTML_FALLBACK_EXTRACTOR_VERSION,
      html_blocks: HTML_BLOCKS_VERSION,
      adapter: 'structured_fallback',
      source_accounting: buildSourceAccounting(dom, { blocks: bestBlocks, dropped: bestDropped, kind: 'structured_fallback' }),
      ...titleMeta(selection)
    }
  });
}

/**
 * Full layered extraction after a safe fetch.
 *
 * @param {string} html
 * @param {{
 *   url?: string,
 *   finalUrl?: string,
 *   httpStatus?: number,
 *   titleHint?: string
 * }} [ctx]
 * @returns {{
 *   ok: boolean,
 *   document?: import('../canonicalDocument.js').CanonicalDocument,
 *   code?: string,
 *   message?: string,
 *   classification?: object,
 *   path?: string[],
 *   quality?: object
 * }}
 */
export function extractCanonicalDocumentFromHtml(html, ctx = {}) {
  const path = [];
  const classification = classifyFetchedHtmlPage({
    finalUrl: ctx.finalUrl || ctx.url,
    bodyText: html,
    httpStatus: ctx.httpStatus
  });

  if (classification.kind === 'verification_required'
    || classification.kind === 'access_denied'
    || classification.kind === 'blocked') {
    return {
      ok: false,
      code: classification.code,
      message: classification.message,
      classification,
      path: ['classify']
    };
  }

  const host = hostnameOf(ctx.finalUrl || ctx.url);
  let document = null;

  if (isWeixinHost(host) || /mp\.weixin\.qq\.com/i.test(String(ctx.finalUrl || ctx.url || ''))) {
    path.push('weixin_adapter');
    const wx = extractWeixinDocument(html, { url: ctx.url || ctx.finalUrl });
    if (wx.ok) {
      document = wx.document;
      path.push('weixin_ok');
    } else {
      path.push(`weixin_${wx.reason || 'miss'}`);
    }
  }

  if (!document || meaningfulCharCount(document) < 40) {
    path.push('generic_html');
    const generic = extractGenericArticleDocument(html, {
      url: ctx.url || ctx.finalUrl,
      titleHint: ctx.titleHint
    });
    if (!document || meaningfulCharCount(generic) > meaningfulCharCount(document)) {
      document = generic;
    }
  }

  // Always score structured content-root fallback against the incumbent.
  // Thin card/teaser `<article>` nodes often clear the 40-char gate while the
  // real body lives in entry-content / post-content containers — without this
  // comparison those pages silently succeed with chrome-only documents.
  {
    path.push('structured_fallback');
    const fallback = extractStructuredFallbackDocument(html, {
      url: ctx.url || ctx.finalUrl,
      titleHint: ctx.titleHint
    });
    const incumbentChars = meaningfulCharCount(document);
    const fallbackChars = meaningfulCharCount(fallback);
    const preferFallback =
      !document
      || incumbentChars < 40
      || isSubstantiallyDenser(fallbackChars, incumbentChars);
    if (preferFallback && fallbackChars > incumbentChars) {
      document = fallback;
      path.push('structured_fallback_preferred');
    }
  }

  // JS shell after failed extraction
  if (classification.kind === 'js_shell' && meaningfulCharCount(document) < 40) {
    return {
      ok: false,
      code: classification.code,
      message: classification.message,
      classification,
      path,
      document
    };
  }

  const quality = assessDocumentQuality(document);
  path.push(quality.ok ? 'quality_ok' : `quality_${quality.code}`);

  if (!quality.ok) {
    // Prefer more precise empty vs quality codes; keep legacy alias for callers
    return {
      ok: false,
      code: quality.code,
      message: quality.message,
      classification,
      path,
      quality,
      document
    };
  }

  return {
    ok: true,
    document,
    classification,
    path,
    quality
  };
}

// Back-compat export used by existing tests/call sites
export { extractGenericArticleDocument as htmlToCanonicalDocumentLegacy };
