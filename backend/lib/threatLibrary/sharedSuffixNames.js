/**
 * Hostnames a publisher lists as bare names under one stated shared suffix
 * (tl-candidates-v83):
 *
 *   table cell   "kit-a, kit-b, kit-c (all [.]surge[.]sh)"
 *   list lead-in "All 33 sites that hosted skills (add [.]surge[.]sh to each
 *                 name):" followed by one bare name per block / line
 *
 * The publisher states the full hostname in two parts; joining them restores
 * the published value, it derives nothing. Both the names and the suffix must
 * be spelled in full, the wording must say the suffix applies to every name,
 * and the suffix must end in a delegated TLD.
 */

import { hasDelegatedDnsSuffix } from './observableTypeResolver.js';

const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const SUFFIX = `(?:${LABEL}\\.)+[a-z]{2,63}`;
const NAME_LIST_CELL_RE = new RegExp(`^(${LABEL}(?:\\s*,\\s*(?:and\\s+)?${LABEL})+)\\s*\\(\\s*all\\s+(?:on\\s+|under\\s+|at\\s+)?\\*?\\.(${SUFFIX})\\s*\\)$`, 'i');
const EACH_NAME_LEAD_IN_RE = new RegExp(`\\b(?:add|append)\\s+\\.(${SUFFIX})\\s+to\\s+(?:each|every)\\s+(?:name|entry|line|label|one)\\b[^.\\n]{0,20}:?\\s*$`, 'i');
const BARE_LABEL_RE = new RegExp(`^${LABEL}$`, 'i');

// Only the bracketed dots are opened here: the general refang reads "all [.]x"
// as a spaced defang of "all.x" and would glue the wording onto the suffix.
const openDots = (text) => String(text || '').replace(/\[\.\]|\(\.\)|\{\.\}/g, '.');
const defangSuffix = (suffix) => suffix.replace(/\./g, '[.]');

/**
 * @param {string} cell publisher cell text
 * @returns {Array<{ host: string, spelling: string }>|null}
 */
export function expandSharedSuffixCell(cell) {
  const m = NAME_LIST_CELL_RE.exec(openDots(cell).replace(/\s+/g, ' ').trim());
  if (!m || !hasDelegatedDnsSuffix(m[2])) return null;
  return m[1].split(/\s*,\s*(?:and\s+)?/i).filter(Boolean)
    .map((name) => ({ host: `${name}.${m[2]}`.toLowerCase(), spelling: `${name}[.]${defangSuffix(m[2])}` }));
}

/**
 * Names listed below an "add <suffix> to each name:" lead-in, per block. The
 * run ends at the first block that is not made only of bare names.
 * @param {Array<{ id?: string, type?: string, text?: string }>} blocks
 * @returns {Map<string, { lead_in: string, names: Array<{ name: string, host: string, spelling: string }> }>}
 */
export function sharedSuffixLists(blocks) {
  const out = new Map();
  let open = null;
  for (const block of blocks || []) {
    const text = String(block?.text || '').trim();
    if (!text) continue;
    if (open && block.type !== 'heading' && block.type !== 'table') {
      const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      if (lines.length && lines.every((l) => BARE_LABEL_RE.test(l))) {
        out.set(block.id, {
          lead_in: open.lead_in,
          names: lines.map((name) => ({ name, host: `${name}.${open.suffix}`.toLowerCase(), spelling: `${name}[.]${defangSuffix(open.suffix)}` }))
        });
        continue;
      }
    }
    const m = block.type === 'table' || block.type === 'code' ? null : EACH_NAME_LEAD_IN_RE.exec(openDots(text));
    open = m && hasDelegatedDnsSuffix(m[1]) ? { suffix: m[1], lead_in: text.slice(-300) } : null;
  }
  return out;
}
