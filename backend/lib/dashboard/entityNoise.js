/**
 * Conservative display filters for AI-extracted names. They hide obvious
 * placeholders and filename-shaped malware labels. They do not merge spellings
 * and they do not invent aliases.
 */

const GENERIC = new Set([
  'unknown', 'unk', 'n/a', 'na', 'none', 'null', 'nil', 'undefined',
  'threat actor', 'threat-actor', 'attacker', 'attackers', 'adversary', 'adversaries',
  'apt', 'apt group', 'unidentified', 'unidentified threat actor', 'unknown actor',
  'cybercriminal', 'cybercriminals', 'hacker', 'hackers', 'threat group',
  'malware', 'unknown malware', 'generic malware', 'trojan', 'backdoor', 'ransomware',
  'rat', 'loader', 'dropper', 'worm', 'virus', 'spyware', 'adware', 'generic',
  'campaign', 'operation', 'attack campaign', 'ongoing campaign', 'the campaign',
  'unknown campaign', 'malware campaign'
]);

const FILENAME = /\.(exe|dll|scr|bat|cmd|ps1|vbs|js|jar|msi|lnk|hta)$/i;

export function normalizeMentionName(name) {
  return String(name || '').trim().replace(/\s+/g, ' ');
}

/**
 * @param {{ name: string, entity_type: string }} row
 * @returns {{ include: boolean, reason: string|null }}
 */
export function assessEntityMention(row) {
  const name = normalizeMentionName(row?.name);
  const folded = name.toLowerCase();
  if (!name) return { include: false, reason: 'empty' };
  if (folded.length < 3) return { include: false, reason: 'too_short' };
  if (GENERIC.has(folded)) return { include: false, reason: 'generic' };
  if (row?.entity_type === 'malware' && FILENAME.test(name)) return { include: false, reason: 'filename' };
  if (/^(malware|actor|campaign)\s*#?\d*$/i.test(name)) return { include: false, reason: 'placeholder' };
  return { include: true, reason: null };
}
