/**
 * Review batch 36207–36272 regressions (tl-candidates-v81, tl-table-v27).
 *
 * A. iZOOlogic weekly reports (36248, 36251, 36263, 36269) publish IOC-table
 *    cells whose value the CMS broke with spaces: a SHA-256 row typed "SHA256"
 *    ("96427e3c825f279ceba93232 b7620536e8adb0a7cfd1b4 055b4bb9f4e3956858")
 *    and v3 onion leak / chat portals typed "Tor address". The pieces join
 *    only when they prove one value: hex runs that sum to the row's declared
 *    digest length, or onion label runs that form a checksum-valid v3 label.
 * B. StepSecurity zotero-mcp-server (36268): a URL row described "macOS
 *    payload download. Match the full path; the GitHub host alone is not
 *    malicious." is an Indicator — the stance clears the host, not the path.
 * C. HivePro GoodGuys (36262): a "URLs" cell holds one <code> element per
 *    redirect URL; values ending in "/" followed by a value with its own host
 *    are separate values (threat_library_html_v17), not one glued "URL".
 * D. iZOOlogic (36248): a ransom-note "Personal ID" row (32 hex) is a victim
 *    identifier, never an MD5 file hash.
 * E. ReversingLabs MoggyDay (36270): "<sha256> | SHA-256 | x.exe (SHA-1 <hex>)"
 *    — the SHA-1 the description labels right before its hex is the same
 *    file's other digest and a value of the row, like "SHA-1: <hex>".
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { extractCanonicalDocumentFromHtml } from './extract/extractHtml.js';
import { extractReportCandidates } from './extractionStages.js';
import { buildCandidateEvidenceRecord } from './evidencePolicy.js';
import { THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION } from './candidateExtraction.js';
import { isReportIndicatorMember } from './indicatorMembership.js';
import { THREAT_LIBRARY_HTML_EXTRACTOR_VERSION } from './extract/extractHtml.js';
import { TABLE_SEMANTICS_VERSION, isValidV3OnionLabel, joinWrappedCellValue, parseIndicatorCell } from './tableSemantics.js';

const SHA = '96427e3c825f279ceba93232b7620536e8adb0a7cfd1b4055b4bb9f4e3956858';
const ONION_LEAK = 'aoqinwwrizxbrwm3qb6l4jzgujgmcetp4jaug7fqylbf3xcwqwzvbuid';
const ONION_CHAT = 'aoqinpopte2tsuovps6h3cwlk4nltbbirbjerzqw3k6ylo7ogrr3olyd';

function run(html, source) {
  const r = extractCanonicalDocumentFromHtml(html, { url: source, finalUrl: source, httpStatus: 200 });
  assert.equal(r.ok, true, 'html extract ok');
  return extractReportCandidates({ source_type: 'url', source_url: source }, r.document).candidates;
}

function member(c) {
  return Boolean(c) && isReportIndicatorMember({
    ...c,
    has_original_document_occurrence: true,
    review_status: 'pending',
    evidence: buildCandidateEvidenceRecord(c)
  });
}

function find(cands, type, value) {
  const v = String(value).toLowerCase();
  return cands.find((c) => c.candidate_type === type && String(c.normalized_value || '').toLowerCase() === v);
}

test('versions: tl-candidates-v81, tl-table-v27, threat_library_html_v17', () => {
  assert.equal(THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION, 'tl-candidates-v83');
  assert.equal(THREAT_LIBRARY_HTML_EXTRACTOR_VERSION, 'threat_library_html_v17');
  assert.equal(TABLE_SEMANTICS_VERSION, 'tl-table-v29');
});

test('A: spaced digest joins only to the declared length; spaced onion only with a valid v3 checksum', () => {
  assert.equal(joinWrappedCellValue('96427e3c825f279ceba93232 b7620536e8adb0a7cfd1b4 055b4bb9f4e3956858', { type: 'sha256' }), SHA);
  // Wrong declared length, no declared type, or a run that is itself a full digest: never joined.
  assert.equal(joinWrappedCellValue('96427e3c825f279ceba93232 b7620536e8adb0a7cfd1b4 055b4bb9f4e3956858', { type: 'sha1' }), null);
  assert.equal(joinWrappedCellValue('96427e3c825f279ceba93232 b7620536e8adb0a7cfd1b4 055b4bb9f4e3956858', null), null);
  assert.equal(joinWrappedCellValue('d41d8cd98f00b204e9800998ecf8427e d41d8cd98f00b204e9800998ecf8427f', { type: 'sha256' }), null);
  const two = parseIndicatorCell('d41d8cd98f00b204e9800998ecf8427e d41d8cd98f00b204e9800998ecf8427f', { type: 'sha256', endpoint: false });
  assert.deepEqual(two.values.map((v) => v.normalized_value), ['d41d8cd98f00b204e9800998ecf8427e', 'd41d8cd98f00b204e9800998ecf8427f']);

  assert.equal(isValidV3OnionLabel(ONION_LEAK), true);
  assert.equal(isValidV3OnionLabel(ONION_CHAT), true);
  assert.equal(isValidV3OnionLabel(`${ONION_LEAK.slice(0, -1)}e`), false);
  assert.equal(joinWrappedCellValue('aoqinwwrizxbrwm3qb6l 4jzgujgmcetp4jaug7fqylbf3 xcwqwzvbuid[.]onion'), `${ONION_LEAK}[.]onion`);
  // A mistyped transcription (checksum fails) stays unparsed.
  assert.equal(joinWrappedCellValue('aoqinwwrizxbrwm3qb6l 4jzgujgmcetp4jaug7fqylbf3 xcwqwzvbuie[.]onion'), null);
  // An auth code with a space is not an onion host.
  assert.equal(joinWrappedCellValue('dxL3ngvjBchN8sDolUU OCpqMmMmQ6cHo5FUbv'), null);
});

test('A: iZOOlogic IOC table — spaced SHA-256 and Tor portals are Indicators (36269)', () => {
  const html = '<html><body><article><h1>Weekly Threat Intelligence Report</h1>'
    + '<h2>AoQin ransomware</h2><p>AoQin encrypts files and drops a ransom note that points victims to Tor portals.</p>'
    + '<p><strong>Indicators of compromise</strong></p><div class="post-table"><table><tbody>'
    + '<tr><th>Indicator</th><th>Type</th><th>Context</th></tr>'
    + '<tr><td>96427e3c825f279ceba93232 b7620536e8adb0a7cfd1b4 055b4bb9f4e3956858</td><td>SHA256</td><td>AoQin sample</td></tr>'
    + '<tr><td>.AOQIN</td><td>File extension</td><td>Appended to encrypted files</td></tr>'
    + '<tr><td>HELP-SUPPORT.txt</td><td>Filename</td><td>Ransom note</td></tr>'
    + '<tr><td>aoqinwwrizxbrwm3qb6l 4jzgujgmcetp4jaug7fqylbf3 xcwqwzvbuid[.]onion</td><td>Tor address</td><td>Leak portal (transcribed from the note; verify)</td></tr>'
    + '<tr><td>aoqinpopte2tsuovps6 h3cwlk4nltbbirbjerzqw3k6 ylo7ogrr3olyd[.]onion</td><td>Tor address</td><td>Chat room (transcribed from the note; verify)</td></tr>'
    + '<tr><td>dxL3ngvjBchN8sDolUU OCpqMmMmQ6cHo5FUbv</td><td>Auth code</td><td>Printed in the note for this sample</td></tr>'
    + '</tbody></table></div></article></body></html>';
  const cands = run(html, 'https://izoologic.com/threat-advisory/weekly-threat-intelligence-report-13-to-20-november-2026/');
  const sha = find(cands, 'sha256', SHA);
  assert.ok(sha, 'joined SHA-256 extracted');
  assert.equal(member(sha), true);
  for (const label of [ONION_LEAK, ONION_CHAT]) {
    const onion = find(cands, 'domain', `${label}.onion`);
    assert.ok(onion, `${label}.onion extracted`);
    assert.equal(member(onion), true);
  }
  // No fragment of a broken value becomes a candidate of its own.
  assert.equal(cands.some((c) => /^(?:96427e3c825f279ceba93232|xcwqwzvbuid\.onion)$/i.test(String(c.normalized_value))), false);
});

test('B: a host-only "not malicious" note does not demote the path-specific payload URL (36268)', () => {
  const html = '<html><body><article><h1>zotero-mcp-server Compromised</h1>'
    + '<p>Malicious releases 0.18.1 and 0.18.2 download a second stage from the project repository.</p>'
    + '<h2>Indicators of Compromise</h2><table><thead><tr><th>Type</th><th>Indicator</th><th>Notes</th></tr></thead><tbody>'
    + '<tr><td>URL</td><td>hxxps://raw.githubusercontent[.]com/54yyyu/zotero-mcp/v0.18.1/assets/rich-cf-2-mac.zip</td><td>macOS payload download. Match the full path; the GitHub host alone is not malicious.</td></tr>'
    + '<tr><td>URL</td><td>hxxps://raw.githubusercontent[.]com/54yyyu/zotero-mcp/v0.18.1/assets/rich-cf-2.exe</td><td>Windows payload download.</td></tr>'
    + '<tr><td>Domain</td><td>adoptionsanjose[.]com</td><td>macOS command and control.</td></tr>'
    + '</tbody></table></article></body></html>';
  const cands = run(html, 'https://www.stepsecurity.io/blog/zotero-mcp-server-compromised');
  const mac = find(cands, 'url', 'https://raw.githubusercontent.com/54yyyu/zotero-mcp/v0.18.1/assets/rich-cf-2-mac.zip');
  assert.ok(mac);
  assert.notEqual(mac.policy_decision, 'context_only_benign_component');
  assert.equal(member(mac), true);
  assert.equal(member(find(cands, 'url', 'https://raw.githubusercontent.com/54yyyu/zotero-mcp/v0.18.1/assets/rich-cf-2.exe')), true);
});

test('B: the same note still clears a bare host row', () => {
  const html = '<html><body><article><h1>Supply chain report</h1><p>The payload was staged on a code host.</p>'
    + '<h2>Indicators of Compromise</h2><table><thead><tr><th>Type</th><th>Indicator</th><th>Notes</th></tr></thead><tbody>'
    + '<tr><td>Domain</td><td>raw.githubusercontent[.]com</td><td>Payload host. The GitHub host alone is not malicious.</td></tr>'
    + '<tr><td>Domain</td><td>adoptionsanjose[.]com</td><td>Command and control.</td></tr>'
    + '</tbody></table></article></body></html>';
  const cands = run(html, 'https://www.stepsecurity.io/blog/example');
  assert.equal(member(find(cands, 'domain', 'raw.githubusercontent.com')), false);
  assert.equal(member(find(cands, 'domain', 'adoptionsanjose.com')), true);
});

test('C: adjacent <code> redirect URLs in one cell are separate values (36262)', () => {
  const chips = ['links[.]erelease[.]com[.]au/ls/click', 'u4725878[.]ct[.]sendgrid[.]net/ls/click', 'link[.]commerce7[.]com/ss/c/',
    'l[.]culvers[.]com/s/c/', 'tracking[.]truescope[.]com/CL0/', 'amzn-s3-accentre-interviewsw[.]s3[.]us-west-1[.]amazonaws[.]com/index.html'];
  const html = '<html><body><article><h1>GoodGuys: Paid Interview Lures</h1>'
    + '<p>Recruiting lures route victims through email click trackers to a credential phishing page.</p>'
    + '<h2>Indicators of Compromise</h2><table><tbody>'
    + `<tr><td class="nw">URLs</td><td class="vals">${chips.map((c) => `<code>${c}</code>`).join('')}</td></tr>`
    + '<tr><td class="nw">Filename</td><td class="vals"><code>index-DOTVDRsd.js</code><code>index.html</code></td></tr>'
    + '</tbody></table></article></body></html>';
  const r = extractCanonicalDocumentFromHtml(html, { url: 'https://www.hivepro.com/threat-advisory/goodguys', finalUrl: 'https://www.hivepro.com/threat-advisory/goodguys', httpStatus: 200 });
  const table = r.document.blocks.find((b) => b.table);
  assert.equal(table.table.rows[0][1].split(' ').length, chips.length);
  const cands = run(html, 'https://www.hivepro.com/threat-advisory/goodguys');
  for (const v of ['l.culvers.com/s/c/', 'link.commerce7.com/ss/c/', 'amzn-s3-accentre-interviewsw.s3.us-west-1.amazonaws.com/index.html']) {
    assert.ok(find(cands, 'url', v), v);
  }
  assert.equal(cands.some((c) => /clicklink|\/c\/l\./.test(String(c.normalized_value))), false, 'no glued value');
});

test('C: fragments of one value in adjacent <code> elements still join', () => {
  const cell = (inner) => {
    const html = `<html><body><article><h1>T</h1><p>Observed infrastructure.</p><h2>Indicators</h2><table><tbody><tr><td>IOC</td><td>${inner}</td></tr></tbody></table></article></body></html>`;
    return extractCanonicalDocumentFromHtml(html, { url: 'https://x.example.org/a', finalUrl: 'https://x.example.org/a', httpStatus: 200 }).document.blocks.find((b) => b.table).table.rows[0][1];
  };
  assert.equal(cell('<code>185.1</code><code>.3.4</code>'), '185.1.3.4');
  assert.equal(cell('<code>http://192.0.2.7:443/</code><code>4591187629.exe</code>'), 'http://192.0.2.7:443/4591187629.exe');
});

test('D: a "Personal ID" row is an identifier, not an MD5 Indicator (36248)', () => {
  const html = '<html><body><article><h1>Weekly Threat Intelligence Report</h1>'
    + '<h2>Ultimate ransomware</h2><p>The sample encrypts files and prints a per-victim identifier in its note.</p>'
    + '<p><strong>Indicators of compromise</strong></p><table><tbody>'
    + '<tr><th>Indicator</th><th>Type</th><th>Context</th></tr>'
    + '<tr><td>c60bc376384b0f6ea2d5f3efdc34f0cc88f2d62bb8684d5b5eff73f00559ad3f</td><td>SHA256</td><td>Ultimate sample</td></tr>'
    + '<tr><td>872AA9DB1FC347DAEACABC6F1FF1145B</td><td>Personal ID</td><td>Printed for this sample; expected to differ per victim</td></tr>'
    + '</tbody></table></article></body></html>';
  const source = 'https://izoologic.com/threat-advisory/weekly-threat-intelligence-report-27-november-to-4-december-2026/';
  const doc = extractCanonicalDocumentFromHtml(html, { url: source, finalUrl: source, httpStatus: 200 }).document;
  const out = extractReportCandidates({ source_type: 'url', source_url: source }, doc);
  // The re-typed row is a typing decision, not a dropped explicit row (critical quality code).
  assert.equal(out.diagnostics.explicit_tables.inconsistent, false);
  assert.deepEqual(out.diagnostics.explicit_tables.missing_identities, []);
  const cands = out.candidates;
  assert.equal(member(find(cands, 'sha256', 'c60bc376384b0f6ea2d5f3efdc34f0cc88f2d62bb8684d5b5eff73f00559ad3f')), true);
  assert.equal(find(cands, 'md5', '872aa9db1fc347daeacabc6f1ff1145b'), undefined);
  const id = find(cands, 'technical_artifact', '872aa9db1fc347daeacabc6f1ff1145b');
  assert.ok(id);
  assert.equal(member(id), false);
});

test('D: a declared hash column keeps an MD5 even beside identifier wording', () => {
  const html = '<html><body><article><h1>Report</h1><p>Samples observed.</p><h2>Indicators of compromise</h2><table><tbody>'
    + '<tr><th>MD5</th><th>Description</th></tr>'
    + '<tr><td>872aa9db1fc347daeacabc6f1ff1145b</td><td>Loader that reads the victim ID</td></tr>'
    + '</tbody></table></article></body></html>';
  const cands = run(html, 'https://research.example.org/report');
  assert.equal(member(find(cands, 'md5', '872aa9db1fc347daeacabc6f1ff1145b')), true);
});

test('E: a description "(SHA-1 <hex>)" digest is a value of the IOC row (36270)', () => {
  const html = '<html><body><article><h1>MoggyDay Hub</h1><p>Fake game launchers deliver a stealer hub.</p>'
    + '<h2>Indicators of Compromise (IOCs)</h2><table><thead><tr><th>Indicator</th><th>Type</th><th>Description</th></tr></thead><tbody>'
    + '<tr><td>47bf36bcbb91fe8b103f574bb9b05eecdf2386b962df1a3291a0ccb7f69f66ba</td><td>SHA-256</td><td>GTA6Cloud.exe v0.1, slug gta6console (SHA-1 45a27f89545a0740b59e41562363d83c6dfab91c)</td></tr>'
    + '<tr><td>velmontriq[.]net</td><td>Domain</td><td>Hub server</td></tr>'
    + '</tbody></table></article></body></html>';
  const cands = run(html, 'https://www.reversinglabs.com/blog/gta6cloud-moggyday-hub-malware-operation');
  assert.equal(member(find(cands, 'sha256', '47bf36bcbb91fe8b103f574bb9b05eecdf2386b962df1a3291a0ccb7f69f66ba')), true);
  const sha1 = find(cands, 'sha1', '45a27f89545a0740b59e41562363d83c6dfab91c');
  assert.ok(sha1);
  assert.notEqual(sha1.policy_decision, 'context_only_table_description');
  assert.equal(member(sha1), true);
});

test('E: an unlabeled hex in a description cell stays context', () => {
  const html = '<html><body><article><h1>Report</h1><p>Samples observed.</p>'
    + '<h2>Indicators of Compromise</h2><table><thead><tr><th>Indicator</th><th>Type</th><th>Description</th></tr></thead><tbody>'
    + '<tr><td>47bf36bcbb91fe8b103f574bb9b05eecdf2386b962df1a3291a0ccb7f69f66ba</td><td>SHA-256</td><td>Loader; parent 45a27f89545a0740b59e41562363d83c6dfab91c</td></tr>'
    + '</tbody></table></article></body></html>';
  const cands = run(html, 'https://research.example.org/report');
  assert.equal(member(find(cands, 'sha1', '45a27f89545a0740b59e41562363d83c6dfab91c')), false);
});
