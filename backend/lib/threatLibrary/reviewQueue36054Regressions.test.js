/**
 * Review queue 36054-36124 (tl-candidates-v77): defects found auditing the 38
 * Need Review reports against their publisher pages.
 *
 * A. 36096 (ASEC SoftwareOK supply chain): the table "Product and Version |
 *    Legitimate Hash (SHA-256) | Malicious Hash (SHA-256)" uses rowspan for
 *    the product and legitimate-hash cells. The HTML extractor dropped the
 *    spanned cells, so every continuation row's malicious hash shifted into
 *    the first column (threat_library_html_v16).
 * B. 36096: the "Legitimate Hash" column — the clean installers' digests the
 *    publisher prints for comparison — became five malicious SHA-256
 *    Indicators (tl-table-v25).
 * C. 36096: "Q-Dir 12.85.0.0" under "Product and Version" became four IPv4
 *    Indicators; the prose list "versions 12.85.0.0, 12.84.0.0, and 12.83.0.0"
 *    lost its version reading at the serial comma.
 * D. 36057 (HivePro CVE-2026-59310): "Hostname | kali[.]kali" in the IoC table
 *    became a domain Indicator; .kali is no DNS suffix — it is the actor's
 *    workstation name (tl-type-resolver-v32).
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { extractReportCandidates } from './extractionStages.js';
import { isReportIndicatorMember } from './indicatorMembership.js';
import { THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION } from './candidateExtraction.js';
import { extractCanonicalDocumentFromHtml, THREAT_LIBRARY_HTML_EXTRACTOR_VERSION } from './extract/extractHtml.js';
import { isLegitimateDigestColumnLabel, isVersionColumnLabel, TABLE_SEMANTICS_VERSION } from './tableSemantics.js';
import { ipv4VersionContext } from './ipv4VersionContext.js';
import { classifyPromoteEligibility } from './promotion.js';
import { OBSERVABLE_TYPE_RESOLVER_VERSION } from './observableTypeResolver.js';

test('review queue 36054 contracts', () => {
  assert.equal(THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION, 'tl-candidates-v80');
  assert.equal(THREAT_LIBRARY_HTML_EXTRACTOR_VERSION, 'threat_library_html_v16');
  assert.equal(TABLE_SEMANTICS_VERSION, 'tl-table-v26');
  assert.equal(OBSERVABLE_TYPE_RESOLVER_VERSION, 'tl-type-resolver-v32');
});

const URL = 'https://publisher.example/advisory';
function extractHtml(body) {
  const html = `<!doctype html><html lang="en"><head><title>Review queue 36054 fixture</title></head><body><article>
<h1>Synthetic supply chain analysis</h1>
<p>Background paragraph describing how the official installers were replaced and what the dropped tool does on a host.</p>
${body}
</article></body></html>`;
  const x = extractCanonicalDocumentFromHtml(html, { sourceUrl: URL, url: URL, finalUrl: URL, httpStatus: 200 });
  return { doc: x.document || x, result: extractReportCandidates({ source_type: 'url', source_url: URL }, x.document || x) };
}
const find = (r, type, value) => r.candidates.find((c) => c.candidate_type === type && c.normalized_value === value) || null;
const member = (r, type, value) => {
  const c = find(r, type, value);
  return Boolean(c && isReportIndicatorMember(c));
};

const LEGIT_A = 'f6ed37559bca28eff3379e4a87c36383e0b0913c058bf124a8b20d5ea975706d';
const LEGIT_B = '68360f3a515f024a990b17ba96066b27333fe360a0e3e32b88ded9e4c23e5dd7';
const MAL = [
  '434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8',
  '8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48',
  '8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04',
  '5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a'
];
const TAMPER_TABLE = `
<h2>Tampering with Installation Files</h2>
<p>Versions confirmed to have been replaced include Q-Dir versions 12.85.0.0, 12.84.0.0, and 12.83.0.0.</p>
<p>The SHA-256 hashes of the verified legitimate and malicious installation files are as follows.</p>
<h3>Installer SHA-256 hashes</h3>
<table>
<thead><tr><th>Product and Version</th><th>Legitimate Hash (SHA-256)</th><th>Malicious Hash (SHA-256)</th></tr></thead>
<tbody>
<tr><td rowspan="2">Q-Dir 12.85.0.0</td><td rowspan="2">F6ed37559bca28eff3379e4a87c36383e0b0913c058bf124a8b20d5ea975706d</td><td>434B67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8</td></tr>
<tr><td>8Ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48</td></tr>
<tr><td rowspan="2">DesktopOK 12.82.0.0</td><td rowspan="2">68360F3a515f024a990b17ba96066b27333fe360a0e3e32b88ded9e4c23e5dd7</td><td>8C172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04</td></tr>
<tr><td>5B43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a</td></tr>
</tbody>
</table>`;

test('A: rowspan cells are carried into the rows they span', () => {
  const { doc } = extractHtml(TAMPER_TABLE);
  const t = doc.blocks.find((b) => b.type === 'table');
  assert.deepEqual(t.table.headers, ['Product and Version', 'Legitimate Hash (SHA-256)', 'Malicious Hash (SHA-256)']);
  assert.equal(t.table.rows.length, 4);
  for (const row of t.table.rows) assert.equal(row.length, 3, JSON.stringify(row));
  assert.deepEqual(t.table.rows[1], ['Q-Dir 12.85.0.0', 'F6ed37559bca28eff3379e4a87c36383e0b0913c058bf124a8b20d5ea975706d', '8Ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48']);
  assert.equal(t.table.rows[3][0], 'DesktopOK 12.82.0.0');
});

test('A: a table without rowspan is read exactly as before', () => {
  const { doc } = extractHtml('<h2>IOCs</h2><table><tr><th>Type</th><th>Value</th></tr><tr><td>IP</td><td>203.0.113[.]5</td></tr><tr><td colspan="2">note</td></tr></table>');
  const t = doc.blocks.find((b) => b.type === 'table');
  assert.deepEqual(t.table.rows, [['IP', '203.0.113[.]5'], ['note', '']]);
});

test('B: legitimate-hash column values are Context Only and never promotable; malicious column stays Indicators', () => {
  const { result: r } = extractHtml(TAMPER_TABLE);
  for (const h of MAL) assert.equal(member(r, 'sha256', h), true, h);
  for (const h of [LEGIT_A, LEGIT_B]) {
    const c = find(r, 'sha256', h);
    assert.ok(c, `${h} kept visible`);
    assert.equal(isReportIndicatorMember(c), false, h);
    assert.equal(c.assessment, 'context_only');
    assert.equal(classifyPromoteEligibility(c).promotable, false, h);
  }
});

test('B: legitimate-digest labels are anchored', () => {
  for (const l of ['Legitimate Hash (SHA-256)', 'Clean Hash', 'Original SHA256', 'Legitimate file hash', 'Official checksum', 'Known-good MD5']) {
    assert.equal(isLegitimateDigestColumnLabel(l), true, l);
  }
  for (const l of ['Malicious Hash (SHA-256)', 'SHA256', 'Hash', 'File Hash', 'Legitimate', 'Original Filename', 'Hash of legitimate loader DLL']) {
    assert.equal(isLegitimateDigestColumnLabel(l), false, l);
  }
});

test('C: "Product and Version" is a version column; product releases are never addresses', () => {
  for (const l of ['Product and Version', 'Software & Version', 'Name and Version']) assert.equal(isVersionColumnLabel(l), true, l);
  for (const l of ['Product', 'IP and Port', 'Product and Hash']) assert.equal(isVersionColumnLabel(l), false, l);
  const { result: r } = extractHtml(TAMPER_TABLE);
  for (const v of ['12.85.0.0', '12.84.0.0', '12.83.0.0', '12.82.0.0']) {
    assert.equal(find(r, 'ip', v), null, v);
  }
});

test('C: a serial-comma version list keeps its last member a version', () => {
  const s = 'Affected builds are Q-Dir versions 12.85.0.0, 12.84.0.0, and 12.83.0.0 only.';
  const at = s.indexOf('12.83.0.0');
  assert.equal(ipv4VersionContext(s, at, at + '12.83.0.0'.length)?.kind, 'version');
  // A network relation still wins.
  const n = 'The C2 servers were 198.51.100.7, 198.51.100.8, and 198.51.100.9 during the campaign.';
  const at2 = n.indexOf('198.51.100.9');
  assert.equal(ipv4VersionContext(n, at2, at2 + '198.51.100.9'.length), null);
});

test('D: a Hostname row with no delegated DNS suffix is a workstation name, not a domain', () => {
  const { result: r } = extractHtml(`
<h2>Indicators of Compromise</h2>
<table>
<tr><td>IPv4</td><td>5[.]34[.]176[.]100</td></tr>
<tr><td>Domains</td><td>intel[.]se9ly9upbhay[.]shop</td></tr>
<tr><td>Hostname</td><td>kali[.]kali</td></tr>
<tr><td>Hostname</td><td>panel[.]evil-update[.]com</td></tr>
</table>`);
  assert.equal(find(r, 'domain', 'kali.kali'), null);
  assert.ok(find(r, 'technical_artifact', 'kali.kali'));
  assert.equal(member(r, 'ip', '5.34.176.100'), true);
  assert.equal(member(r, 'domain', 'intel.se9ly9upbhay.shop'), true);
  // A Hostname row over a real DNS name keeps the domain reading.
  assert.equal(member(r, 'domain', 'panel.evil-update.com'), true);
});
