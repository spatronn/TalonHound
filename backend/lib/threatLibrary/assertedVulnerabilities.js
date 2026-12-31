/**
 * Vulnerabilities the source itself names by CVE id.
 *
 * Report entities came from the model alone. A model that summarises a bulletin
 * may leave out ids the bulletin prints in its own table (36384: seven CVEs,
 * none returned), although a CVE id is an exact, checkable string. This pass
 * reads the ids from the canonical document so the entity list never depends
 * on the model for them.
 *
 * It states one fact: the report's own content names this CVE. The evidence is
 * the sentence or table row that names it, kept verbatim, so whether the
 * source calls it exploited, patched or merely related stays readable. No
 * relationship is ever derived here.
 *
 * Not collected: ids that occur only in navigation, headers / footers, vendor
 * boilerplate, source metadata or a reference list (another advisory's title),
 * ids inside a URL, and placeholders ("CVE-2026-XXXXX").
 */

import { annotateDocumentZones, NEGATIVE_ZONES } from './documentZones.js';
import { hostnameFromUrl } from './candidateTyping.js';
import { blockUnits, canonicalCveId, cveIdsIn } from './vulnerabilityGrounding.js';

export const ASSERTED_VULNERABILITIES_VERSION = 'tl-asserted-cves-v1';

const EVIDENCE_MAX_CHARS = 400;
const URL_RE = /\b(?:https?|hxxps?):\/\/[^\s|<>"')\]]+/gi;

function evidenceAround(unit, id) {
  const text = unit.replace(/\s+/g, ' ').trim();
  if (text.length <= EVIDENCE_MAX_CHARS) return text;
  const digits = id.slice(id.lastIndexOf('-') + 1);
  const at = Math.max(0, text.indexOf(digits));
  // A long table row keeps its label: "Vulnerabilities exploited" is what the
  // source says about every id in the list.
  const bar = text.indexOf(' | ');
  const label = bar > 0 && bar <= 80 ? `${text.slice(0, bar)} | … ` : '';
  const width = EVIDENCE_MAX_CHARS - label.length;
  const start = Math.max(0, Math.min(at - Math.floor(width / 2), text.length - width));
  return start === 0 ? text.slice(0, EVIDENCE_MAX_CHARS).trim() : `${label}${text.slice(start, start + width)}`.trim();
}

/**
 * @param {object|null|undefined} document canonical document
 * @param {{ sourceUrl?: string|null }} [opts]
 * @returns {{ name: string, block_id: string|null, zone: string, evidence_text: string }[]} document order
 */
export function collectAssertedCves(document, opts = {}) {
  if (!Array.isArray(document?.blocks) || !document.blocks.length) return [];
  const sourceUrl = opts.sourceUrl || document.meta?.source_url || null;
  let sourceHost = null;
  try {
    sourceHost = sourceUrl ? hostnameFromUrl(sourceUrl) : null;
  } catch {
    sourceHost = null;
  }
  const found = new Map();
  const add = (unit, block) => {
    for (const id of cveIdsIn(unit.replace(URL_RE, ' '))) {
      if (found.has(id)) continue;
      found.set(id, { name: id, block_id: block?.id || null, zone: block?.zone || 'title', evidence_text: evidenceAround(unit, id) });
    }
  };
  for (const block of annotateDocumentZones(document, { sourceUrl, sourceHost }).blocks || []) {
    if (NEGATIVE_ZONES.has(block.zone)) continue;
    for (const unit of blockUnits(block)) add(unit, block);
  }
  if (document.title) add(String(document.title), null);
  return [...found.values()];
}

/**
 * The asserted CVEs no existing entity already names (by name or alias).
 * @param {ReturnType<typeof collectAssertedCves>} asserted
 * @param {{ name?: string, aliases?: string[] }[]} entities
 */
export function missingAssertedCves(asserted, entities) {
  const named = new Set();
  for (const e of entities || []) {
    for (const name of [e?.name, ...(Array.isArray(e?.aliases) ? e.aliases : [])]) {
      const id = canonicalCveId(name);
      if (id) named.add(id);
    }
  }
  return asserted.filter((a) => !named.has(a.name));
}
