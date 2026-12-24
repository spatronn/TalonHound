/**
 * Section-tree annotation over canonical document blocks.
 *
 * Each content block receives:
 *   - section_path: heading texts from root → nearest ancestor
 *   - authoritative_ancestor_id / authoritative_zone: nearest strong IOC ancestor
 *   - tree_zone: structural zone for this block (authoritative or report_body / negative)
 *
 * Does not mutate the caller's blocks. Does not decide Indicator membership.
 */

import {
  classifyHeadingText,
  confirmedQualifiedIocHeading,
  sectionHasIndicatorStructure,
  DELEGATED_IOC_ZONE,
  STRONG_IOC_ZONES,
  NEGATIVE_ZONES,
  detectRepeatedHeaderFooterBlockIds
} from '../documentZones.js';
import {
  classifyIndicatorHeading,
  classifySectionRole,
  INDICATOR_HEADING_FORMS,
  zoneForSectionRole,
  isIndicatorValueLine as isIndicatorValueLineUncached,
  isObservableListLine as isObservableListLineUncached,
  isAnnotatedIndicatorRowLine as isAnnotatedIndicatorRowLineUncached,
  isAnnotatedHashList as isAnnotatedHashListUncached,
  isInventoryRowLine as isInventoryRowLineUncached,
  OBSERVABLE_IN_TEXT_RE,
  observableAnnexHeading,
  textAssertsAnnexIndicators,
  SECTION_ROLES
} from '../indicatorScope.js';
import { collapseLetterSpacing as collapseLetterSpacingUncached } from '../pdfLayout.js';
import { refangTextForExtraction as refangTextForExtractionUncached } from '../defang.js';
import { isSlavicGroupLabel } from '../slavicVocabulary.js';
import { interpretIocTable } from '../tableSemantics.js';
import {
  EXTERNAL_IOC_POINTER_RE,
  blockIsExternalIocReference
} from '../iocSources/externalIocReference.js';
import { SECTION_TREE_VERSION } from './version.js';


/**
 * Text predicates are pure functions of one string. The look-ahead helpers
 * below re-test the same following blocks from every preceding block, so a
 * long run of short labels re-ran refang and the row tests about a dozen times
 * per block (85k GreyNoise-style labels: ~90 s). Results are memoized per
 * string for the duration of one annotateSectionTree call only, then dropped.
 * @type {Map<Function, Map<string, unknown>>|null}
 */
let textMemo = null;

function memoizeText(fn) {
  return (text) => {
    if (!textMemo || typeof text !== 'string') return fn(text);
    let cache = textMemo.get(fn);
    if (!cache) {
      cache = new Map();
      textMemo.set(fn, cache);
    }
    if (cache.has(text)) return cache.get(text);
    const value = fn(text);
    cache.set(text, value);
    return value;
  };
}

const collapseLetterSpacing = memoizeText(collapseLetterSpacingUncached);
const refangTextForExtraction = memoizeText(refangTextForExtractionUncached);
const isInventoryRowLine = memoizeText(isInventoryRowLineUncached);
const isIndicatorValueLine = memoizeText(isIndicatorValueLineUncached);
const isObservableListLine = memoizeText(isObservableListLineUncached);
const isAnnotatedIndicatorRowLine = memoizeText(isAnnotatedIndicatorRowLineUncached);
const isAnnotatedHashList = memoizeText(isAnnotatedHashListUncached);

/** Intent vocabulary for synthetic subgroup labels (not publisher names). */
const GROUP_LABEL_RE =
  /\b(?:domains?|ips?|ip\s+addresses?|addresses?|urls?|hash(?:es)?|hosts?|hostnames?|servers?|c2|indicators?|iocs?|samples?|files?|infrastructure|payloads?|droppers?|loaders?|malware|phishing|md5|sha-?\d*)\b/i;

const OBSERVABLE_RE = OBSERVABLE_IN_TEXT_RE;

const IPV6_LEADING_RE = /^\[?[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,}\b/i;

/** "Description: Per-victim rule delivery": a field of a record, not a section label. */
const KEY_VALUE_RECORD_LINE_RE = /^[A-Za-z][\w /-]{0,30}:\s+\S/;
// The inventory's own count line ("136 indicators · 10 types", "4 IOCs",
// "+63 more in the full PDF report"): a caption of the open IOC section, not a
// topic label, so it never ends the authority of the groups after it
// (tl-section-tree-v24).
const INVENTORY_COUNT_LINE_RE =
  /^(?:\d[\d,.]*\s+(?:indicators?|iocs?|observables?|artifacts?|entries|items|values)(?:\s*[·•|,;/–—-]\s*\d[\d,.]*\s+(?:types?|categories|kinds|groups))?|\+\s*\d[\d,.]*\s+more(?:\s+[\w-]+){0,6})\.?$/i;

const LABELLED_DIGEST_ROW_RE = /^(?:sha-?(?:1|256|512)|md-?5)\b[\s:|-]+[a-f0-9]{32,128}\b/i;

const MAX_TRACE = 80;

function textOf(b) {
  return collapseLetterSpacing(String(b?.text || '').trim());
}

function isChrome(b, chromeIds) {
  return !b || b.layout === 'page_edge' || (b.id && chromeIds.has(b.id));
}

function documentUsesInferredLevels(doc) {
  return String(doc?.meta?.adapter || doc?.meta?.extractor || '').includes('pdf');
}

/** Signature rule or author-footer label. Closes an open indicator appendix. */
const AUTHOR_FOOTER_BOUNDARY_RE =
  /^(?:-{2,}|—{2,}|–{2,}|_{3,}|\*{3,}|keywords?\s*:?|\d+\s+comments?(?:\s*\(s\))?)\s*$/i;

function looksHeadingLike(b) {
  if (!b) return false;
  if (b.type === 'heading') return true;
  if (b.type !== 'paragraph' && b.type !== 'caption') return false;
  const t = textOf(b);
  if (!t || t.length > 90 || /[.!?。]$/.test(t)) return false;
  // The tail of a label cut by a page break ("replaced 0528))") closes
  // parentheses it never opened: a continuation, not a heading.
  if ((t.match(/\)/g) || []).length > (t.match(/\(/g) || []).length) return false;
  // Observable inventory / annotated IOC rows are content, never synthetic headings
  // (e.g. "8.218.50[.]207 - Staging server …" must not open a C2 scope from "C2").
  if (isInventoryRowLine(t)) return false;
  // An IPv6 address leading the line ("2607:5500::2 (since 2024-08-28)") is a row.
  if (IPV6_LEADING_RE.test(t)) return false;
  const refanged = refangTextForExtraction(t);
  if (OBSERVABLE_RE.test(refanged) && t.length < 48) return false;
  // Observable-led annotation lines ("host - role", "ip | note") stay content.
  if (
    OBSERVABLE_RE.test(refanged) &&
    /^(?:https?:\/\/|\d{1,3}(?:\.\d{1,3}){3}|[a-f0-9]{32,64}\b|[a-z0-9][a-z0-9.-]+\.[a-z]{2,})/i.test(
      refanged.replace(/\[\.\]/g, '.')
    )
  ) {
    return false;
  }
  return true;
}

function isInventoryish(b) {
  if (!b || b.type === 'heading') return false;
  const t = textOf(b);
  if (!t) return false;
  if (b.layout === 'observable_row') return true;
  if (isInventoryRowLine(t)) return true;
  if (
    (b.type === 'list' || b.type === 'list_item' || b.type === 'paragraph') &&
    OBSERVABLE_RE.test(refangTextForExtraction(t)) &&
    t.length <= 200
  ) {
    return true;
  }
  // Filename / archive inventory lead-in (hash often on the next line).
  if (/\.(?:exe|dll|zip|rar|7z|js|vbs|ps1|csproj|conf|apk|msi|scr|bat|cmd)\b/i.test(t) && t.length <= 160) {
    return true;
  }
  if (b.type === 'table') return true;
  return false;
}

/** A sentence that points at an externally published indicator file. */
export const EXTERNAL_POINTER_RE = EXTERNAL_IOC_POINTER_RE;

const OBSERVABLE_GLOBAL_RE = new RegExp(OBSERVABLE_RE.source, 'gi');

/**
 * A sentence that names observables only to say they are legitimate or cannot
 * be blocked ("Blocking docs.google.com or googleapis.com is not viable",
 * "… are legitimate Google services"). Those names describe the environment,
 * not an inventory the publisher curated.
 */
const NON_INVENTORY_STANCE_RE =
  /\b(?:block(?:ing|ed)?|deny(?:ing)?|blacklist(?:ing)?|blocklist(?:ing)?|filter(?:ing)?)\b[^.;]{0,160}?\b(?:is|are|would\s+be|isn['’]t|aren['’]t)\s+(?:not\s+)?(?:viable|feasible|practical|possible|realistic|recommended|an\s+option)\b|\b(?:legitimate|benign|trusted|well-known)\s+(?:[\w-]+\s+){0,3}?(?:services?|platforms?|providers?|domains?|infrastructure|apis?|endpoints?|cdns?)\b/i;

/**
 * Content that lists at least one observable (an inventory), as opposed to a
 * pointer sentence such as "These indicators are also available for download
 * here." or "IOCs are listed in our GitHub repository: <url>", or a prose
 * sentence that names services only to call them legitimate / unblockable.
 * @param {object} b annotated content block
 */
function hasObservableInventory(b) {
  if (!b || b.type === 'heading') return false;
  const t = textOf(b);
  if (!t) return false;
  const refanged = refangTextForExtraction(t);
  // A URL is one observable (not its scheme + host + path pieces).
  const urls = refanged.match(/\bhttps?:\/\/\S+/gi) || [];
  const rest = refanged.replace(/\bhttps?:\/\/\S+/gi, ' ');
  const hits = urls.length + (rest.match(OBSERVABLE_GLOBAL_RE) || []).length;
  if (!hits) return false;
  if (b.type !== 'table' && hits <= 1 && EXTERNAL_POINTER_RE.test(t)) return false;
  if (
    b.type !== 'table' &&
    !isIndicatorValueLine(t) &&
    !isObservableListLine(t) &&
    !isAnnotatedIndicatorRowLine(t) &&
    NON_INVENTORY_STANCE_RE.test(refanged)
  ) {
    return false;
  }
  return true;
}

/**
 * A table that is a publisher indicator inventory: it has an indicator column
 * whose cells parse as observables. A descriptive table under a C2 heading
 * ("Endpoint | Method | Description", "Channel | Authentication | Poll") is
 * technical content and never opens C2 authority. A table block without a
 * parsed grid falls back to "carries an observable".
 * @param {object} b
 */
function isInventoryTable(b) {
  if (b.table && Array.isArray(b.table.rows) && b.table.rows.length) {
    return interpretIocTable(b, { inAuthoritativeScope: true }).kind === 'ioc_table';
  }
  return OBSERVABLE_RE.test(refangTextForExtraction(textOf(b)));
}

function lookAheadInventory(blocks, i, chromeIds, depth = 4) {
  let seen = 0;
  for (let j = i + 1; j < blocks.length && seen < depth; j += 1) {
    const b = blocks[j];
    if (isChrome(b, chromeIds)) continue;
    if (b.type === 'heading') return false;
    seen += 1;
    if (isInventoryish(b)) return true;
  }
  return false;
}

/** Like lookAheadInventory, but a prose sentence that mentions a value does not count. */
function lookAheadRowInventory(blocks, i, chromeIds, depth = 6) {
  let seen = 0;
  for (let j = i + 1; j < blocks.length && seen < depth; j += 1) {
    const b = blocks[j];
    if (isChrome(b, chromeIds)) continue;
    if (b.type === 'heading') return false;
    seen += 1;
    const text = textOf(b);
    // A labelled row ("SHA256 <digest> first stage.") can end like a sentence and is still a row.
    const row = isInventoryRowLine(text) || LABELLED_DIGEST_ROW_RE.test(text);
    const sentence = !row && b.type === 'paragraph' && b.layout !== 'observable_row' && /\s/.test(text) && /[.!?。]$/.test(text);
    if (sentence) continue;
    if (isInventoryish(b)) return true;
    // A long run of values is still rows, whatever its length.
    const values = refangTextForExtraction(text).match(OBSERVABLE_GLOBAL_RE) || [];
    if (values.length >= 3) return true;
  }
  return false;
}

/** A heading under an open appendix that names an indicator group or holds rows of its own. */
function isInventoryGroupHeading(t, groupLabel, blocks, i, chromeIds) {
  if (NON_INVENTORY_TOPIC_RE.test(t)) return false;
  if (lookAheadRowInventory(blocks, i, chromeIds)) return true;
  // A family heading whose groups are deeper headings: "Family A" › "C2" › rows.
  const level = blocks[i]?.level;
  if (Number.isInteger(level) && lookAheadGroupedInventory(blocks, i, chromeIds, level)) return true;
  // A group word on a real heading whose rows sit past the look-ahead still names a
  // group. On a label line, a group word alone ("Malware Analysis") names nothing.
  return groupLabel && blocks[i]?.type === 'heading';
}

/** A label whose whole text is a formal IOC-section title. */
const FORMAL_IOC_TITLE_LABEL_RE =
  /^(?:indicators?\s+of\s+compromise|iocs?|indicators?)(?:\s*\((?:iocs?|ioc's)\))?\s*[:：]?$/i;

/**
 * Strong inventory look-ahead for C2 / operational openings: IOC tables, list
 * rows, and annotated value lines — not prose that merely mentions an
 * observable, and not a descriptive technical table.
 */
function lookAheadStrongInventory(blocks, i, chromeIds, depth = 6) {
  let seen = 0;
  for (let j = i + 1; j < blocks.length && seen < depth; j += 1) {
    const b = blocks[j];
    if (isChrome(b, chromeIds)) continue;
    if (b.type === 'heading') return false;
    seen += 1;
    if (b.layout === 'observable_row') return true;
    if (b.type === 'table') {
      if (isInventoryTable(b)) return true;
      continue;
    }
    const t = textOf(b);
    if (!t) continue;
    // HTTP/API examples are technical prose, not publisher IOC inventory.
    if (/^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|curl)\b/i.test(t.trim())) continue;
    if (/^(?:\d+\s+){2,}\|\s*(?:GET|POST|\{)/i.test(t.trim())) continue;
    if (isInventoryRowLine(t) || isAnnotatedHashList(t)) return true;
    if (
      (b.type === 'list' || b.type === 'list_item') &&
      OBSERVABLE_RE.test(refangTextForExtraction(t)) &&
      t.length <= 140 &&
      !/[.!?。]/.test(t) &&
      !/\b(?:microsoft\.com|microsoftonline\.com|googleapis\.com)\b/i.test(t)
    ) {
      return true;
    }
  }
  return false;
}

function headingLevel(b, stack) {
  if (Number.isInteger(b.level)) return b.level;
  if (stack.length) return stack[stack.length - 1].level + 1;
  return 2;
}

/**
 * A header-less table whose cells are observables ("us01web-zoom[.]us
 * us03web-zoom[.]us …"): at least two values, and values make up most of its
 * tokens. A descriptive table that mentions a value does not qualify.
 */
function isValueOnlyTable(text) {
  const tokens = refangTextForExtraction(String(text || '')).split(/[\s|¶]+/).filter(Boolean);
  if (tokens.length < 2) return false;
  const values = tokens.filter((tok) => OBSERVABLE_IN_TEXT_RE.test(tok) && !/[a-z]{4,}\.(?:exe|dll|js|ps1|sh|bat|txt)$/i.test(tok));
  return values.length >= 2 && values.length >= tokens.length * 0.8;
}

/** A block that reads as one inventory row (value line, annotated row, short value list item, IOC table). */
function isInventoryRowBlock(b) {
  const t = textOf(b);
  if (!t) return false;
  if (b.type === 'table') return isInventoryTable(b) || isValueOnlyTable(t);
  if (isInventoryRowLine(t) || isIndicatorValueLine(t) || isObservableListLine(t) || isAnnotatedIndicatorRowLine(t) || isAnnotatedHashList(t)) return true;
  return (b.type === 'list' || b.type === 'list_item' || b.type === 'code') && t.length <= 160 &&
    OBSERVABLE_IN_TEXT_RE.test(refangTextForExtraction(t)) && !/[.!?。]\s*$/.test(t);
}

/**
 * The section opened by the heading at `i` (up to the next heading) is an
 * inventory: at least `minRows` row blocks, and prose sentences never
 * outnumber them. A narrative section that quotes a few values is not.
 */
function sectionIsInventoryDominant(blocks, i, chromeIds, minRows = 3) {
  let rows = 0;
  let prose = 0;
  for (let j = i + 1; j < blocks.length; j += 1) {
    const b = blocks[j];
    if (isChrome(b, chromeIds)) continue;
    if (b.type === 'heading') break;
    if (isInventoryRowBlock(b)) rows += 1;
    else if (/[.!?。]\s*$/.test(textOf(b)) && textOf(b).length > 60) prose += 1;
  }
  return rows >= minRows && prose <= rows;
}

/**
 * "Annex 2 - RMM tool filename IPv4 address" opens an IOC scope only when its
 * body is value rows (no prose majority) and a publisher sentence outside it
 * calls that appendix indicators / C2 ("… additional C2 were uncovered, with a
 * complete list … provided in Annex 2. These indicators should be used for
 * hunting …") (tl-section-tree-v19).
 */
function confirmedObservableAnnex(text, blocks, i, chromeIds) {
  const annex = observableAnnexHeading(text);
  if (!annex) return null;
  let rows = 0;
  let content = 0;
  let end = blocks.length;
  for (let j = i + 1; j < blocks.length; j += 1) {
    const b = blocks[j];
    if (isChrome(b, chromeIds)) continue;
    if (b.type === 'heading') { end = j; break; }
    content += 1;
    if (isInventoryRowBlock(b)) rows += 1;
  }
  if (rows < OBSERVABLE_ANNEX_MIN_ROWS || rows < content * 0.8) return null;
  for (let j = 0; j < blocks.length; j += 1) {
    if (j >= i && j < end) continue;
    const b = blocks[j];
    if (!b || b.type === 'heading' || isChrome(b, chromeIds)) continue;
    if (textAssertsAnnexIndicators(textOf(b), annex.label)) {
      return { zone: 'explicit_ioc_section', role: SECTION_ROLES.IOC_APPENDIX, confirmed_by: b.id };
    }
  }
  return null;
}

const OBSERVABLE_ANNEX_MIN_ROWS = 3;

function zoneForHeading(text, isRealHeading, blocks, i, chromeIds) {
  // "Indicators: <a descriptive title>" is an appendix only when the section it
  // opens holds indicator structure; otherwise it is a narrative title.
  if (classifyIndicatorHeading(text)?.form === INDICATOR_HEADING_FORMS.DESCRIPTIVE_SUFFIX && !sectionHasIndicatorStructure(blocks, i, chromeIds)) {
    return { zone: null, role: null };
  }
  const role = classifySectionRole(text, { allowPrefixedIoc: isRealHeading });
  const fromRole = zoneForSectionRole(role);
  if (fromRole) return { zone: fromRole, role };
  const z = classifyHeadingText(text, { isHeading: isRealHeading });
  if (!z) {
    // "Observations" opens an IOC scope only when a declared-type IOC table follows.
    const qualified = confirmedQualifiedIocHeading(text, blocks, i, chromeIds);
    if (qualified) return qualified;
    const annex = confirmedObservableAnnex(text, blocks, i, chromeIds);
    if (annex) return annex;
  }
  return { zone: z, role: role || null };
}

/**
 * The section's own lead-in says it is an indicator section: "the following
 * section adds new indicators …", "this appendix lists the IOCs …". A pointer
 * at indicators elsewhere ("the indicators listed below") does not qualify.
 */
const DECLARED_INDICATOR_SECTION_RE =
  /\b(?:this|the\s+following|the\s+below)\s+(?:section|appendix|table|list)\b[^.]{0,60}?\b(?:adds?|lists?|contains?|provides?|includes?|presents?)\b[^.]{0,30}?\b(?:indicators?|iocs?)\b/i;

/**
 * A table caption that attributes a hash inventory to the threat actor: "Files
 * Used by <X> Ransomware Actors (SHA-256)", "MD5 Hashes Associated with <X>
 * Activity" (tl-section-tree-v8). A caption that calls the files legitimate /
 * dual-use, or names no actor, does not declare indicators.
 */
const ACTOR_FILE_INVENTORY_CAPTION_RE =
  /\b(?:files?|hash(?:es)?|samples?|binaries|executables|payloads?|malware)\b[^.]{0,40}?\b(?:used|leveraged|deployed|dropped|observed|employed|associated)\s+(?:by|with)\b[^.]{0,60}?\b(?:actors?|operators?|affiliates?|ransomware|threat\s+actors?|groups?|apt\s?\d*|campaigns?|activity)\b/i;
const HASH_INVENTORY_WORD_RE = /\b(?:sha-?(?:1|256|384|512)|md-?5|hash(?:es)?)\b/i;
const NON_ACTOR_FILE_STANCE_RE = /\b(?:legitimate|benign|clean|signed|dual[\s-]?use|commercial|open[\s-]?source|publicly\s+available)\b/i;

function declaresActorHashInventory(b, next) {
  const caption = b.type === 'caption' ? textOf(b) : b.type === 'table' ? String(b.table?.caption || '') : '';
  if (!caption || caption.length > 200) return false;
  if (!ACTOR_FILE_INVENTORY_CAPTION_RE.test(caption) || NON_ACTOR_FILE_STANCE_RE.test(caption)) return false;
  const table = b.type === 'table' ? b : next?.type === 'table' ? next : null;
  if (!table) return false;
  const headers = (Array.isArray(table.table?.headers) ? table.table.headers : []).join(' ');
  return HASH_INVENTORY_WORD_RE.test(caption) || HASH_INVENTORY_WORD_RE.test(headers);
}

/**
 * One of the first two content blocks after heading `i` is a declaring
 * paragraph, or one of the first four is the caption of an actor-attributed
 * hash inventory table (the publisher's file IOCs outside an "Indicators"
 * heading).
 */
function declaresIndicatorSection(blocks, i, chromeIds) {
  let seen = 0;
  for (let j = i + 1; j < blocks.length && seen < 4; j += 1) {
    const b = blocks[j];
    if (isChrome(b, chromeIds)) continue;
    if (b.type === 'heading') return false;
    seen += 1;
    if (seen <= 2 && b.type === 'paragraph' && DECLARED_INDICATOR_SECTION_RE.test(textOf(b))) return true;
    if (declaresActorHashInventory(b, blocks[j + 1])) return true;
  }
  return false;
}

/**
 * Short heading that names an indicator class ("Network", "Network
 * indicators", "Host and file-system artifacts", "File hashes (SHA-256)",
 * "Domains"): the label of one group of a publisher IOC inventory.
 */
const INDICATOR_CLASS_LABEL_RE =
  /^(?:(?:observed|representative|additional|known|associated|related|malicious|other|selected|campaign)\s+){0,2}(?:network|hosts?|files?|e-?mail|registry|endpoint|infrastructure|domains?|ips?|ip\s+addresses|urls?|hash(?:es)?|samples?|c2|servers?)\b/i;

/**
 * Short heading that ends with an indicator class ("Hirudo infrastructure",
 * "Campaign domains", "Loader C2 servers"): one more group of an inventory
 * when written as a sibling of the open IOC heading. The class may carry a
 * short scope qualifier and a trailing colon ("Loader hashes for one 24-hour
 * period:"), and a URL list may be titled "URI Locations:" (tl-section-tree-v17).
 */
const INVENTORY_TAIL_LABEL_RE =
  /^(?:[A-Za-z0-9][\w.'’-]*(?:\s+[\w.'’-]+){0,3}\s+(?:infrastructure|indicators|iocs|domains|ip\s+addresses|ips|urls|uris|hashes|c2\s+servers)|(?:[A-Za-z0-9][\w.'’-]*\s+){0,2}ur[il]\s+locations)(?:\s+(?:for|from|during|over|in)\s+[\w'’-]+(?:\s+[\w'’-]+){0,4})?\s*[:：]?$/i;

function isIndicatorClassLabel(t) {
  const s = String(t || '').trim();
  return s.length > 0 && s.length <= 60 && (INDICATOR_CLASS_LABEL_RE.test(s) || isSlavicGroupLabel(s)) && !/[.!?。]$/.test(s);
}

/**
 * The IOC heading at `i` holds only lead-in prose ("Network indicators and file
 * hashes are provided below.") — no observable inventory — and the next real
 * heading, at the same level, is an indicator-class label. The publisher's
 * groups were written as sibling headings of the IOC heading, not children
 * (tl-section-tree-v9).
 */
/**
 * A same-level sibling of a lead-in-only IOC heading that is not an
 * indicator-class label ("Fake Google Meet pages and associated infection
 * chain") still carries that inventory when its own section is inventory
 * dominant. A conclusion / reference / legitimate topic, or a narrative
 * section, never does (tl-section-tree-v19).
 */
function inventorySiblingSection(t, blocks, i, chromeIds) {
  return !NON_INVENTORY_TOPIC_RE.test(t) && !classifyHeadingText(t, { isHeading: true }) &&
    sectionIsInventoryDominant(blocks, i, chromeIds);
}

/**
 * One short sentence that points at the publisher's IOC list elsewhere. A
 * dotted vendor name ("Sekoia.io") is not a sentence end (tl-section-tree-v19).
 */
function isIocPointerSentence(b) {
  const t = textOf(b);
  if (!t || t.length > 200 || b.type === 'table') return false;
  const undotted = t.replace(/(\w)\.(?=\w)/g, '$1');
  return /\b(?:iocs?|indicators?)\b/i.test(t) && EXTERNAL_POINTER_RE.test(undotted) &&
    (undotted.match(/[.!?](?:\s|$)/g) || []).length <= 1;
}

function leadInWithSiblingGroups(blocks, i, chromeIds, level) {
  let prose = 0;
  for (let j = i + 1; j < blocks.length; j += 1) {
    const b = blocks[j];
    if (isChrome(b, chromeIds)) continue;
    if (b.type === 'heading') {
      return prose <= 3 && Number.isInteger(b.level) && b.level === level &&
        ((isIndicatorClassLabel(textOf(b)) && lookAheadInventory(blocks, j, chromeIds)) ||
          inventorySiblingSection(textOf(b), blocks, j, chromeIds));
    }
    // "The list of IoCs is available on Sekoia.io GitHub repository.": a
    // pointer at the publisher's external list is lead-in, not inventory.
    if (isIocPointerSentence(b)) { prose += 1; continue; }
    if (hasObservableInventory(b) || b.type === 'table' || b.type === 'list' || b.type === 'list_item') return false;
    prose += 1;
  }
  return false;
}

/**
 * The heading at `i` (level `level`) groups its inventory under deeper
 * headings ("### Representative observed domains" › "#### Wave 1 domains" ›
 * table): an inventory block follows within its own subtree before any heading
 * at `level` or above (tl-section-tree-v11).
 */
function lookAheadGroupedInventory(blocks, i, chromeIds, level, depth = 6) {
  let seen = 0;
  for (let j = i + 1; j < blocks.length && seen < depth; j += 1) {
    const b = blocks[j];
    if (isChrome(b, chromeIds)) continue;
    if (b.type === 'heading') {
      if (!Number.isInteger(b.level) || b.level <= level) return false;
      continue;
    }
    seen += 1;
    if (isInventoryish(b)) return true;
  }
  return false;
}

/** The explicit IOC heading that opened the authoritative appendix on the stack (not an inherited subgroup). */
function appendixRoot(stack) {
  for (const s of stack) {
    if (s.authoritative && s.opened && s.zone === 'explicit_ioc_section') return s;
  }
  return null;
}

function nearestAuthoritative(stack) {
  for (let i = stack.length - 1; i >= 0; i -= 1) {
    // A nested reference heading: labels inside it never re-open the IOC
    // heading above it (tl-section-tree-v22).
    if (stack[i].referenceBarrier) return null;
    if (stack[i].authoritative && STRONG_IOC_ZONES.has(stack[i].zone)) return stack[i];
  }
  return null;
}

/**
 * The authority that applies to content here: a nested heading or label that is
 * not an inventory group ends it for its own content, without closing the appendix
 * for a later sibling group.
 */
function effectiveAuthority(stack) {
  for (let i = stack.length - 1; i >= 0; i -= 1) {
    if (stack[i].blocksAuthority) return null;
    if (stack[i].authoritative && STRONG_IOC_ZONES.has(stack[i].zone)) return stack[i];
  }
  return null;
}

/**
 * Headings that name page furniture or advice rather than a group of indicators.
 * They never inherit an open appendix, whatever follows them.
 */
const NON_INVENTORY_TOPIC_RE =
  /^(?:about\s+(?:the\s+)?(?:authors?|us|[A-Z][\w-]*)|authors?(?:\s+bio)?|acknowledge?ments?|conclusions?|summary|recommendations?|mitigations?|remediation|next\s+steps|disclaimer|contact(?:\s+us)?|related\s+(?:posts?|articles?|reading|content)|further\s+reading|share\s+this|subscribe|get\s+in\s+touch|how\s+to\s+protect|protect(?:ing)?\s+yourself|legitimate\b|benign\b|non-?malicious\b)/i;

function nearestNegative(stack) {
  for (let i = stack.length - 1; i >= 0; i -= 1) {
    if (stack[i].zone && NEGATIVE_ZONES.has(stack[i].zone) && !stack[i].authoritative) {
      return stack[i];
    }
  }
  return null;
}

function annotateContentFields(b, stack) {
  const auth = effectiveAuthority(stack);
  const neg = auth ? null : nearestNegative(stack);
  // Stable structural provenance: path texts for display + heading block ids
  // for identity (heading wording changes must not orphan ancestry joins).
  b.section_path = stack.map((s) => s.text);
  b.section_path_ids = stack.map((s) => s.id);
  b.authoritative_ancestor_id = auth?.id || null;
  b.authoritative_zone = auth?.zone || null;
  // Content of a section the publisher declared to be indicators.
  b.declared_indicator_section = auth?.declared === true;
  if (auth?.zone) {
    b.tree_zone = auth.zone;
    b.negative_scope = false;
  } else if (neg?.zone) {
    b.tree_zone = neg.zone;
    b.negative_scope = true;
  } else {
    b.tree_zone = 'report_body';
    b.negative_scope = false;
  }
}

function popAuthoritativeAppendix(stack) {
  while (stack.length && stack[stack.length - 1].authoritative) {
    stack.pop();
  }
}

/**
 * @param {{ blocks?: object[], meta?: object }} doc
 * @param {{ inferredLevels?: boolean }} [opts]
 */
export function annotateSectionTree(doc, opts = {}) {
  const outer = textMemo;
  // opts.memoizeText === false runs the uncached predicates (equivalence tests).
  textMemo = opts.memoizeText === false ? null : outer || new Map();
  try {
    return annotateSectionTreeWithMemo(doc, opts);
  } finally {
    textMemo = outer;
  }
}

function annotateSectionTreeWithMemo(doc, opts) {
  const sourceBlocks = Array.isArray(doc?.blocks) ? doc.blocks : [];
  const chromeIds = detectRepeatedHeaderFooterBlockIds(sourceBlocks);
  const inferredLevels = opts.inferredLevels === true || documentUsesInferredLevels(doc);
  const blocks = sourceBlocks.map((b) => ({ ...b }));
  /** @type {{ id: string, text: string, level: number, zone: string|null, role: string|null, authoritative: boolean, synthetic: boolean }[]} */
  const stack = [];
  let authoritativeOpenings = 0;
  let realAuthoritativeOpenings = 0;
  /** @type {string[]} */
  const realOpeningIds = [];
  const trace = [];

  const pushTrace = (entry) => {
    if (trace.length < MAX_TRACE) trace.push(entry);
  };

  for (let i = 0; i < blocks.length; i += 1) {
    const b = blocks[i];
    if (isChrome(b, chromeIds)) {
      b.tree_zone = 'header_footer';
      b.section_path = [];
      b.section_path_ids = [];
      b.authoritative_ancestor_id = null;
      b.authoritative_zone = null;
      continue;
    }

    const t = textOf(b);
    const isRealHeading = b.type === 'heading';
    if (!(looksHeadingLike(b) && t)) {
      annotateContentFields(b, stack);
      continue;
    }

    // A signature rule or author-footer label closes an open indicator
    // appendix. The byline after "--" / "Keywords:" / "2 comment(s)" is not
    // indicator content (tl-section-tree-v21).
    if (AUTHOR_FOOTER_BOUNDARY_RE.test(t)) {
      if (nearestAuthoritative(stack)) {
        popAuthoritativeAppendix(stack);
        pushTrace({ block_id: b.id, decision: 'close_appendix_on_author_footer' });
      }
      b.tree_zone = 'header_footer';
      b.section_path = [];
      b.section_path_ids = [];
      b.authoritative_ancestor_id = null;
      b.authoritative_zone = null;
      b.negative_scope = true;
      continue;
    }

    let { zone, role } = zoneForHeading(t, isRealHeading, blocks, i, chromeIds);
    if (
      isRealHeading &&
      !(zone && (STRONG_IOC_ZONES.has(zone) || NEGATIVE_ZONES.has(zone))) &&
      declaresIndicatorSection(blocks, i, chromeIds)
    ) {
      zone = DELEGATED_IOC_ZONE;
      role = 'declared_indicator_section';
      pushTrace({ block_id: b.id, decision: 'open_declared_indicator_section', zone, reason: 'lead_in_declares_indicators' });
    }
    const level = headingLevel(b, stack);
    let parentAuth = nearestAuthoritative(stack);
    const groupLabel = GROUP_LABEL_RE.test(t) || isSlavicGroupLabel(t);
    const inventoryNext = lookAheadInventory(blocks, i, chromeIds);

    // Subgroup continuation under an open appendix: group-label vocabulary
    // and/or inventory look-ahead. Real same-level HTML siblings that name a
    // new topic (no group label, no inventory) close scope below.
    // Reference / negative headings never inherit appendix authority — even when
    // the following blocks look like URL "inventory" (citation lists).
    let treatAsSubgroup = false;
    const isNegativeHeading = Boolean(zone && NEGATIVE_ZONES.has(zone));
    // Same-level indicator-class siblings of a lead-in-only IOC heading
    // continue its inventory; the first other heading closes it.
    // The lead-in IOC heading (or its last sibling group) at this heading's own
    // level, past any deeper labels opened inside the previous group
    // ("AMOS Stealer distribution infrastructure:" under "Fake Google Meet …")
    // (tl-section-tree-v19).
    const siblingAuth = isRealHeading && Number.isInteger(b.level)
      ? [...stack].reverse().find((e) => e.authoritative && !e.synthetic && e.level === b.level) || null
      : null;
    const siblingGroup =
      Boolean(siblingAuth?.siblingGroups) && !isNegativeHeading && isRealHeading && !inferredLevels &&
      ((isIndicatorClassLabel(t) && inventoryNext) || inventorySiblingSection(t, blocks, i, chromeIds));
    if (siblingGroup) {
      while (stack.length && stack[stack.length - 1] !== siblingAuth) stack.pop();
      parentAuth = siblingAuth;
    }
    // An IOC heading already grouped into indicator-class children ("## IoCs" ›
    // "### Files") whose next group was written at the IOC heading's own level
    // ("## Network" over its inventory table) keeps the inventory open
    // (tl-section-tree-v10).
    const root = appendixRoot(stack);
    const classSibling =
      !siblingGroup && Boolean(root?.classGroups) && !isNegativeHeading && isRealHeading && !inferredLevels &&
      !(zone && STRONG_IOC_ZONES.has(zone)) && Number.isInteger(b.level) && b.level === root.level &&
      isIndicatorClassLabel(t) && (inventoryNext || lookAheadGroupedInventory(blocks, i, chromeIds, b.level));
    // A same-level sibling of an open IOC heading that names one more class of
    // the same inventory ("Indicators of Compromise" then "<Family>
    // infrastructure" over an Indicator | Description table) continues it
    // (tl-section-tree-v15). Its rows may sit under deeper sub-headings
    // ("<Family> hashes …:" › "Installers" › rows, tl-section-tree-v17).
    const inventoryTailSibling =
      !siblingGroup && !classSibling && Boolean(parentAuth) && !isNegativeHeading && isRealHeading && !inferredLevels &&
      !(zone && STRONG_IOC_ZONES.has(zone)) && Number.isInteger(b.level) && b.level === parentAuth.level &&
      INVENTORY_TAIL_LABEL_RE.test(t) && (inventoryNext || lookAheadGroupedInventory(blocks, i, chromeIds, b.level));
    if (classSibling) {
      while (stack.length && stack[stack.length - 1] !== root) stack.pop();
      treatAsSubgroup = true;
      pushTrace({ block_id: b.id, decision: 'continue_indicator_class_sibling', zone: root.zone, opened_by: root.id });
    } else if (inventoryTailSibling) {
      treatAsSubgroup = true;
      pushTrace({ block_id: b.id, decision: 'continue_inventory_tail_sibling', zone: parentAuth.zone, opened_by: parentAuth.id });
    } else if (siblingGroup) {
      treatAsSubgroup = true;
      pushTrace({ block_id: b.id, decision: 'continue_lead_in_sibling_group', zone: parentAuth.zone, opened_by: parentAuth.id });
    } else if (parentAuth && !isNegativeHeading) {
      const deeper =
        Number.isInteger(b.level) &&
        Number.isInteger(parentAuth.level) &&
        b.level > parentAuth.level;
      const sameLevelInferred =
        inferredLevels &&
        Number.isInteger(b.level) &&
        Number.isInteger(parentAuth.level) &&
        b.level === parentAuth.level;
      // PDF same-level real headings are sibling topics, not nested subgroups —
      // even when inventory-ish content follows (that content belongs to the
      // new topic, not the prior appendix).
      if (
        sameLevelInferred &&
        isRealHeading &&
        !groupLabel &&
        !(zone && STRONG_IOC_ZONES.has(zone))
      ) {
        treatAsSubgroup = false;
      } else {
        const levelUnknown =
          !Number.isInteger(b.level) ||
          !Number.isInteger(parentAuth.level) ||
          sameLevelInferred;
        if (deeper || levelUnknown || !isRealHeading) {
          // A subgroup names an indicator group or holds rows of its own. A sentence
          // that happens to carry a value is not an inventory, and advice or page
          // furniture never inherits the appendix.
          treatAsSubgroup = Boolean(zone && STRONG_IOC_ZONES.has(zone)) || isInventoryGroupHeading(t, groupLabel, blocks, i, chromeIds);
        }
      }
    }
    // PDF inferred levels can invert an appendix ("INDICATORS OF COMPROMISE"
    // read as level 4, its "Domains" / "Hashes" children as level 3). Inside
    // an open appendix, an indicator-class label — or, once one was seen, a
    // short family label ("Laplas", "PickleShell") — whose own content is a
    // strong inventory continues the appendix whatever the inferred level
    // (tl-section-tree-v13).
    if (
      !treatAsSubgroup && inferredLevels && isRealHeading && parentAuth && !isNegativeHeading &&
      !(zone && STRONG_IOC_ZONES.has(zone))
    ) {
      const classLabel = isIndicatorClassLabel(t);
      const familyLabel =
        stack.some((e) => e.authoritative && e.classLabelSeen) && t.length <= 40 && t.split(/\s+/).length <= 4 && !/[.!?:：]$/.test(t);
      if ((classLabel || familyLabel) && lookAheadStrongInventory(blocks, i, chromeIds)) {
        treatAsSubgroup = true;
        if (classLabel) parentAuth.classLabelSeen = true;
        pushTrace({
          block_id: b.id,
          decision: 'continue_inferred_level_inventory_group',
          zone: parentAuth.zone,
          opened_by: parentAuth.id,
          via: classLabel ? 'indicator_class_label' : 'family_label'
        });
      }
    }

    if (isNegativeHeading) {
      // Bibliography / references terminate authoritative IOC scope.
      popAuthoritativeAppendix(stack);
      pushTrace({
        block_id: b.id,
        decision: 'close_appendix_on_negative_heading',
        zone,
        level,
        reason: 'reference_or_negative_terminates_authority'
      });
    }

    if (isRealHeading && Number.isInteger(b.level) && !inferredLevels) {
      // DOM hierarchy: pop to parent of this heading.
      while (stack.length && stack[stack.length - 1].level >= level) {
        // Keep appendix parent when this heading is a nested subgroup.
        if (treatAsSubgroup && stack[stack.length - 1].authoritative) break;
        stack.pop();
      }
    } else if (isRealHeading && (inferredLevels || !Number.isInteger(b.level))) {
      if (zone && NEGATIVE_ZONES.has(zone)) {
        while (stack.length) stack.pop();
      } else if (zone && STRONG_IOC_ZONES.has(zone) && !treatAsSubgroup) {
        while (stack.length && !STRONG_IOC_ZONES.has(stack[stack.length - 1].zone)) stack.pop();
        while (stack.length && stack[stack.length - 1].level >= level && !stack[stack.length - 1].authoritative) {
          stack.pop();
        }
      } else if (
        !treatAsSubgroup &&
        parentAuth &&
        !(zone && STRONG_IOC_ZONES.has(zone)) &&
        !(zone && NEGATIVE_ZONES.has(zone))
      ) {
        // Non-IOC real heading (including unzoned topic titles) under an open
        // appendix. Under PDF inferred levels — or when the zone is unknown —
        // leaving the appendix open leaks authority across topic siblings
        // (Conclusion, Analysis, …). Close authoritative scope.
        if (inferredLevels || !zone) {
          popAuthoritativeAppendix(stack);
          pushTrace({
            block_id: b.id,
            decision: 'close_appendix_on_topic_heading',
            zone,
            level,
            reason: inferredLevels ? 'pdf_inferred_non_ioc_sibling' : 'unzoned_topic_sibling'
          });
        }
        annotateContentFields(b, stack);
        b.tree_is_heading = true;
        b.tree_heading_zone = zone;
        if (!(inferredLevels || !zone)) {
          pushTrace({
            block_id: b.id,
            decision: 'skip_non_ioc_heading',
            zone,
            level,
            reason: 'unknown_hierarchy_non_authoritative'
          });
        }
        continue;
      }
    } else if (!isRealHeading) {
      // Synthetic / bold label.
      if (zone && NEGATIVE_ZONES.has(zone)) {
        while (stack.length) stack.pop();
      } else if (parentAuth && treatAsSubgroup) {
        // nest under appendix — do not clear
      } else if (parentAuth && zone && !STRONG_IOC_ZONES.has(zone) && !treatAsSubgroup) {
        pushTrace({
          block_id: b.id,
          decision: 'synthetic_narrative_under_appendix',
          zone,
          opened_by: parentAuth.id
        });
      }
    }

    // C2 / operational topic headings open MODE A authority only when the
    // following blocks look like a publisher inventory (not narrative prose
    // that happens to discuss C2 technique). Long descriptive titles
    // ("Outlook calendar events as a C2 channel") never open authority.
    const isC2orOps = zone === 'c2_section' || zone === 'operational_infrastructure';
    const narrativeC2Topic =
      isC2orOps &&
      (t.length > 64 ||
        /\bas a\b|\bchannel\b|\bmodule\b|\babuses?\b|\busing\b|\bvia\b|\bdetails?\b|\bfigure\b/i.test(t));
    const strongInventory = isC2orOps && !narrativeC2Topic ? lookAheadStrongInventory(blocks, i, chromeIds) : false;
    // groupLabel is for nested appendix subgroups only — a heading that merely
    // contains the word "C2" must not open MODE A without inventory evidence.
    const opensAuthoritativeZone =
      Boolean(zone && STRONG_IOC_ZONES.has(zone)) && (!isC2orOps || strongInventory);

    const inheritAuth = Boolean(parentAuth && treatAsSubgroup);
    const authoritative = opensAuthoritativeZone || inheritAuth;
    const effectiveZone = authoritative
      ? opensAuthoritativeZone && zone && STRONG_IOC_ZONES.has(zone)
        ? zone
        : parentAuth?.zone || (opensAuthoritativeZone ? zone : null)
      : zone && NEGATIVE_ZONES.has(zone)
        ? zone
        : null;

    const node = {
      id: b.id,
      text: t.slice(0, 160),
      level,
      zone: effectiveZone || null,
      role: role || null,
      authoritative: Boolean(effectiveZone && STRONG_IOC_ZONES.has(effectiveZone)),
      synthetic: !isRealHeading,
      // Subgroups nested in a declared indicator section keep its reading.
      declared: role === 'declared_indicator_section' || (inheritAuth && parentAuth?.declared === true),
      // Lead-in-only IOC heading whose groups follow as same-level siblings.
      siblingGroups: siblingGroup
        ? true
        : opensAuthoritativeZone && isRealHeading && !inferredLevels && zone === 'explicit_ioc_section' &&
          leadInWithSiblingGroups(blocks, i, chromeIds, level),
      opened: opensAuthoritativeZone,
      // A nested heading or label that is no inventory group: its content is not
      // asserted by the appendix above it (tl-section-tree-v16).
      // Judged against what is still open now that siblings have been popped: "Files"
      // after "Hosts" is a child of the appendix, whatever was on top before.
      // A reference / bibliography heading nested deeper than an open IOC
      // heading ("Technical Indicators and Reference Data" › "Appendix D —
      // References") ends that authority for its own subtree: popping the
      // stack cannot reach an ancestor at a shallower level
      // (tl-section-tree-v22).
      referenceBarrier: isNegativeHeading && Boolean(nearestAuthoritative(stack)),
      blocksAuthority: (isNegativeHeading && Boolean(nearestAuthoritative(stack))) ||
        !authoritative && !isNegativeHeading && Boolean(nearestAuthoritative(stack)) &&
        // A short line holding a field or a value is a row of the group, not a label.
        !(!isRealHeading && (KEY_VALUE_RECORD_LINE_RE.test(t) || INVENTORY_COUNT_LINE_RE.test(t) || OBSERVABLE_RE.test(refangTextForExtraction(t)))) &&
        !isInventoryGroupHeading(t, groupLabel, blocks, i, chromeIds)
    };
    if (node.blocksAuthority) {
      pushTrace({ block_id: b.id, decision: 'end_authority_for_non_group_section', opened_by: nearestAuthoritative(stack)?.id || null, synthetic: node.synthetic });
    }
    // A paragraph that merely looks like a label has no DOM level.
    // headingLevel() would nest it under the previous label (parent level + 1).
    // On a page of thousands of short labels, section_path is then copied onto
    // every later block and the tree retains O(n²) path arrays (GreyNoise
    // live-event pages: 24,311 blocks → ~0.5 GiB, 83,839 blocks → ~1.4 GiB,
    // text under 4 MB). A label that is not an appendix subgroup replaces the
    // previous synthetic label. A subgroup stays under its real ancestor and
    // replaces sibling labels rather than nesting inside them.
    if (!isRealHeading) {
      if (treatAsSubgroup && parentAuth && stack.includes(parentAuth)) {
        while (stack.length && stack[stack.length - 1] !== parentAuth) stack.pop();
      } else if (!treatAsSubgroup) {
        while (stack.length && stack[stack.length - 1].synthetic) stack.pop();
      }
      const parentLevel = stack.length ? stack[stack.length - 1].level : null;
      node.level = Number.isInteger(parentLevel) ? parentLevel + 1 : 2;
    }
    // A deeper indicator-class subgroup of the appendix root marks the root as
    // grouped by indicator class (see classSibling).
    const groupRoot = appendixRoot(stack);
    if (inheritAuth && groupRoot && isRealHeading && Number.isInteger(level) && level > groupRoot.level &&
        isIndicatorClassLabel(t)) {
      groupRoot.classGroups = true;
    }
    stack.push(node);
    if (node.authoritative) {
      authoritativeOpenings += 1;
      // Count independently of the bounded trace buffer — late appendix headings
      // must still establish MODE A on long documents.
      // A paragraph label that IS a formal IOC-section title ("Indicators of
      // Compromise (IoCs)") on a template without heading elements, followed
      // by a real inventory, is the publisher's IOC appendix (tl-section-tree-v6):
      // it establishes MODE A like a heading. Any other synthetic label never
      // invents MODE A.
      const formalLabelAppendix =
        node.synthetic && node.zone === 'explicit_ioc_section' && FORMAL_IOC_TITLE_LABEL_RE.test(t.trim()) &&
        lookAheadStrongInventory(blocks, i, chromeIds, 8);
      if ((!node.synthetic || formalLabelAppendix) && node.zone && STRONG_IOC_ZONES.has(node.zone)) {
        realAuthoritativeOpenings += 1;
        realOpeningIds.push(node.id);
      }
    }
    pushTrace({
      block_id: b.id,
      decision: 'push',
      zone: node.zone,
      level: node.level,
      synthetic: node.synthetic,
      subgroup: treatAsSubgroup,
      inventory_next: inventoryNext
    });

    b.tree_is_heading = true;
    b.tree_heading_zone = node.zone;
    annotateContentFields(b, stack);
    if (node.authoritative) {
      b.authoritative_ancestor_id = node.id;
      b.authoritative_zone = node.zone;
      b.tree_zone = node.zone;
    }
  }

  // Empty formal IOC sections: when every real authoritative opening holds no
  // observable inventory (only "available for download here"), the publisher
  // released its indicators elsewhere. MODE A stays (assertion required), but
  // authority is delegated to the publisher's own body assertions instead of
  // silently suppressing all of them — unless the empty section explicitly
  // points at an external IOC dataset. In that case body technical narrative
  // must not inherit Indicator authority; linked IOC Source discovery owns
  // the publisher pack. Reference / chrome / code blocks and headings never
  // join the delegated scope.
  let inventoryInScope = 0;
  let externalPointerInScope = false;
  /** @type {{ id: string, text: string }|null} */
  let externalPointerAnchor = null;
  for (const b of blocks) {
    if (b.tree_is_heading || !b.authoritative_ancestor_id || b.tree_zone === 'header_footer') continue;
    if (hasObservableInventory(b)) inventoryInScope += 1;
    // Shared scorer with discovery: visible URL and/or structured block.links
    // (destination-only "can be found here" anchors). Vague "download here"
    // without a concrete destination still allows delegated body authority.
    const headingText =
      (Array.isArray(b.section_path) && b.section_path.length
        ? b.section_path[b.section_path.length - 1]
        : null) || null;
    if (
      blockIsExternalIocReference(b, {
        headingText,
        reportUrl: doc?.meta?.source_url || null
      })
    ) {
      externalPointerInScope = true;
      if (!externalPointerAnchor) {
        externalPointerAnchor = { id: b.id, text: String(b.text || '').slice(0, 160) };
      }
    }
  }
  const delegatedScope =
    realAuthoritativeOpenings > 0 && inventoryInScope === 0 && !externalPointerInScope;
  let delegatedBlocks = 0;
  if (delegatedScope) {
    const anchor = realOpeningIds[0];
    for (const b of blocks) {
      if (b.tree_is_heading || b.tree_zone === 'header_footer' || b.negative_scope === true) continue;
      if (b.authoritative_ancestor_id) continue;
      if (b.type === 'code' || b.layout === 'page_edge') continue;
      b.authoritative_ancestor_id = anchor;
      b.authoritative_zone = DELEGATED_IOC_ZONE;
      b.tree_zone = DELEGATED_IOC_ZONE;
      b.delegated_scope = true;
      delegatedBlocks += 1;
    }
    pushTrace({ block_id: anchor, decision: 'delegate_empty_authoritative_scope', zone: DELEGATED_IOC_ZONE, blocks: delegatedBlocks });
  }

  // MODE A requires a real (non-synthetic) publisher IOC/C2/sample heading.
  // Synthetic subgroup nesting under that heading is allowed, but synthetic-only
  // openings must not invent MODE A on a narrative (MODE B) document.
  // realAuthoritativeOpenings is counted during the walk (not from the bounded
  // trace) so late appendix headings on long reports still establish MODE A.

  return {
    version: SECTION_TREE_VERSION,
    blocks,
    meta: {
      authoritative_openings: authoritativeOpenings,
      real_authoritative_openings: realAuthoritativeOpenings,
      // Publisher-authoritative IOC inventory governs the document (MODE A).
      has_authoritative_scope: realAuthoritativeOpenings > 0,
      // Every formal IOC section empty → body assertions carry authority,
      // unless an explicit external IOC pointer owns the pack instead.
      delegated_scope: delegatedScope,
      external_ioc_pointer: externalPointerInScope,
      external_ioc_pointer_block_id: externalPointerAnchor?.id || null,
      empty_authoritative_openings: delegatedScope ? realOpeningIds.slice(0, 8) : [],
      delegated_blocks: delegatedBlocks,
      inferred_levels: inferredLevels,
      trace
    }
  };
}
