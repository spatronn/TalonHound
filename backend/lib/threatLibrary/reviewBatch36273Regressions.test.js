/**
 * Review batch 36273–36312 regressions (tl-candidates-v82, tl-type-resolver-v33,
 * tl-table-v28, tl-section-tree-v24).
 *
 * A. ESET MythicRatatoskr (36278): the malware configuration names its C&C as
 *    "https://[201:b479:…:63b0[:]2838]" — a URL whose authority is an IPv6
 *    literal. URL_RE stopped at "]", reserved the cut span as a URL and then
 *    dropped it, so neither the URL nor its address became a candidate.
 * B. Securelist ValleyRAT (36282): "HKEY_CURRENT_USER\Console\0\<32 hex>"
 *    under "Registry keys" — the hex is the registry key name, not an MD5.
 * C. iZOOlogic (36288): a ransom-note "Case ID" row (32 hex) is an identifier.
 * D. Huntress Lorem Ipsum (36291) / ThreatDown Barracuda (36302): the clean
 *    binary that carries a side-loaded DLL ("Clean, signed vendor binary
 *    (loader host)", "Legitimate software abused through DLL side-loading")
 *    is not asserted; the trojanized / patched DLL rows still are.
 * E. ThreatDown Barracuda (36302): "Filename | MD5 | Description" table rows
 *    that list defanged C2 / leak-site hosts ("databox9714[.]com | – |
 *    ClickFix C2") were typed as file names by the column header.
 * F. iZOOlogic (36307): a SHA256 row broken into two 32-hex halves read as two
 *    MD5 Indicators; the halves join only when the page's other digest cells
 *    prove the layout breaks digests.
 * G. HivePro (36295 Vite, 36308 Booba): the IOC widget's count line ("136
 *    indicators · 10 types") was read as a topic label and ended the IOC
 *    section's authority for every group after the first ("IPv483",
 *    "Domains2", "Email1").
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { extractCanonicalDocumentFromHtml } from './extract/extractHtml.js';
import { extractReportCandidates } from './extractionStages.js';
import { buildCandidateEvidenceRecord } from './evidencePolicy.js';
import { THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION } from './candidateExtraction.js';
import { isReportIndicatorMember } from './indicatorMembership.js';
import { OBSERVABLE_TYPE_RESOLVER_VERSION, trimUrlBoundary } from './observableTypeResolver.js';
import { TABLE_SEMANTICS_VERSION, joinWrappedCellValue } from './tableSemantics.js';
import { SECTION_TREE_VERSION } from './sectionTree/version.js';
import { normalizeCandidateValue } from './candidateValue.js';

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

const page = (body) => `<html><body><article><h1>Research report</h1>${body}</article></body></html>`;

test('versions: tl-candidates-v82, tl-type-resolver-v33, tl-table-v28, tl-section-tree-v24', () => {
  assert.equal(THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION, 'tl-candidates-v82');
  assert.equal(OBSERVABLE_TYPE_RESOLVER_VERSION, 'tl-type-resolver-v33');
  assert.equal(TABLE_SEMANTICS_VERSION, 'tl-table-v28');
  assert.equal(SECTION_TREE_VERSION, 'tl-section-tree-v24');
});

test('A: a URL with an IPv6 literal authority is one URL value', () => {
  assert.equal(trimUrlBoundary('https://[2a01:4f8:c17:1234::2].'), 'https://[2a01:4f8:c17:1234::2]');
  assert.equal(trimUrlBoundary('https://[2a01:4f8:c17:1234::2]:8443'), 'https://[2a01:4f8:c17:1234::2]:8443');
  const n = normalizeCandidateValue('https://[201:b479:2771:8df4:b5eb:d007:63b0:2838]', 'url');
  assert.equal(n.ok, true);
  assert.equal(n.candidateType, 'url');
  assert.equal(n.parsed.host, '201:b479:2771:8df4:b5eb:d007:63b0:2838');
  // A stray "]" after a DNS host is still trimmed.
  assert.equal(trimUrlBoundary('https://evil.example/x]'), 'https://evil.example/x');
});

test('A: MythicRatatoskr config C&C URL with a defanged IPv6 literal host is extracted (36278)', () => {
  const html = page('<h2>Configuration</h2><p>MythicRatatoskr reads its main configuration at start-up.</p>'
    + '<table><thead><tr><th>Field name</th><th>Default value</th><th>Description</th></tr></thead><tbody>'
    + '<tr><td>url</td><td>https://[201:b479:2771:8d<wbr>f4:b5eb:d007:63b0[:]2838]</td><td>C&amp;C server address in the Yggdrasil network.</td></tr>'
    + '<tr><td>sleep</td><td>5m</td><td>Delay between check-in attempts.</td></tr>'
    + '</tbody></table>'
    + '<p>The backdoor also beacons to hxxps://[2a01:4f8:c17:1234::2]:8443/gate.php for tasking.</p>');
  const cands = run(html, 'https://www.eset.com/blog/en/research/mythicratatoskr-example/');
  assert.ok(find(cands, 'url', 'https://[201:b479:2771:8df4:b5eb:d007:63b0:2838]/'), 'config C&C URL extracted');
  assert.ok(find(cands, 'url', 'https://[2a01:4f8:c17:1234::2]:8443/gate.php'), 'narrative IPv6-literal URL extracted');
});

test('B: a hex registry key name is a technical artifact, not an MD5 Indicator (36282)', () => {
  const html = page('<h2>Indicators of compromise</h2><h3>File hashes</h3><p>c49e92f2c497df4d60e9c20077a0124a</p>'
    + '<h3>Registry keys</h3><p>HKEY_CURRENT_USER\\Console\\0\\</p>'
    + '<p>HKEY_CURRENT_USER\\Console\\0\\d33f351a4aeea5e608853d1a56661059</p>'
    + '<p>HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\9a8b7c6d5e4f30211203f4e5d6c7b8a9</p>');
  const cands = run(html, 'https://securelist.com/valleyrat-example/1/');
  assert.equal(find(cands, 'md5', 'd33f351a4aeea5e608853d1a56661059'), undefined);
  const key = find(cands, 'technical_artifact', 'd33f351a4aeea5e608853d1a56661059');
  assert.ok(key, 'registry key name kept as context');
  assert.equal(member(key), false);
  assert.equal(find(cands, 'md5', '9a8b7c6d5e4f30211203f4e5d6c7b8a9'), undefined, 'key name under a path with spaces');
  // The file hash in the same IOC section stays an Indicator.
  assert.equal(member(find(cands, 'md5', 'c49e92f2c497df4d60e9c20077a0124a')), true);
});

test('B: a hash written as registry value DATA is still a digest', () => {
  const html = page('<h2>Indicators of compromise</h2><table><thead><tr><th>Indicator</th><th>Type</th><th>Context</th></tr></thead><tbody>'
    + '<tr><td>HKCU\\Software\\Loader</td><td>Registry key</td><td>Persistence</td></tr>'
    + '<tr><td>b5da29b2c80fe13de471fc928b101831</td><td>MD5</td><td>Loader sample stored under the key</td></tr>'
    + '</tbody></table>');
  const cands = run(html, 'https://securelist.com/example/2/');
  assert.equal(member(find(cands, 'md5', 'b5da29b2c80fe13de471fc928b101831')), true);
});

test('C: a ransom-note "Case ID" row is an identifier, not an MD5 (36288)', () => {
  const html = page('<h2>Indicators of compromise</h2><table><tbody>'
    + '<tr><th>Indicator</th><th>Type</th><th>Context</th></tr>'
    + '<tr><td>9f77af05e8b3112eb13777853c7397442d8467549c3bce01f2639305f98e96ed</td><td>SHA256</td><td>Calipso ransomware sample</td></tr>'
    + '<tr><td>34222397a137a82bc6b3ae41f326aacb</td><td>Case ID</td><td>Identical in two independent analyses</td></tr>'
    + '<tr><td>ec84d6cb2ae7974767aedac246b50a3e</td><td>MD5</td><td>Loader</td></tr>'
    + '</tbody></table>');
  const cands = run(html, 'https://izoologic.com/threat-advisory/example/');
  assert.equal(find(cands, 'md5', '34222397a137a82bc6b3ae41f326aacb'), undefined);
  assert.equal(member(find(cands, 'md5', 'ec84d6cb2ae7974767aedac246b50a3e')), true);
  assert.equal(member(find(cands, 'sha256', '9f77af05e8b3112eb13777853c7397442d8467549c3bce01f2639305f98e96ed')), true);
});

test('D: clean side-load carrier binaries are not asserted; the malicious DLL rows are (36291, 36302)', () => {
  const html = page('<h2>Indicators of Compromise</h2><table><thead><tr><th>Filename</th><th>MD5</th><th>Description</th></tr></thead><tbody>'
    + '<tr><td>SyncoveryService.exe</td><td>6cac5b3f62501a9bdbc77537f1c9c19d</td><td>Legitimate software abused through DLL side-loading</td></tr>'
    + '<tr><td>libcrypto-3-x64.dll</td><td>774ad51f1bde5af1e56487db6b04bd64</td><td>DLL hijacked by SyncoveryService.exe; contains the ransomware payload</td></tr>'
    + '<tr><td>bin.exe</td><td>2e9bc1f375a9ef303c034cb02b3c0365</td><td>Clean, signed vendor binary (loader host); hunt on path/context, never hash alone</td></tr>'
    + '<tr><td>Qt5Core.dll</td><td>eed4258fb9f41f8abf052de6363e8d26</td><td>Modified DLL used for payload decryption through DLL side-loading</td></tr>'
    + '<tr><td>helper.exe</td><td>0a1b2c3d4e5f60718293a4b5c6d7e8f9</td><td>Trojanized legitimate binary abused through DLL side-loading</td></tr>'
    + '</tbody></table>');
  const cands = run(html, 'https://www.threatdown.com/blog/example/');
  assert.equal(member(find(cands, 'md5', '6cac5b3f62501a9bdbc77537f1c9c19d')), false);
  assert.equal(member(find(cands, 'md5', '2e9bc1f375a9ef303c034cb02b3c0365')), false);
  assert.equal(member(find(cands, 'md5', '774ad51f1bde5af1e56487db6b04bd64')), true);
  assert.equal(member(find(cands, 'md5', 'eed4258fb9f41f8abf052de6363e8d26')), true, 'modified DLL stays asserted');
  assert.equal(member(find(cands, 'md5', '0a1b2c3d4e5f60718293a4b5c6d7e8f9')), true, 'trojanized binary stays asserted');
});

test('E: defanged hosts in a Filename column are domains; file names stay artifacts (36302)', () => {
  const html = page('<h2>Indicators of Compromise</h2><table><thead><tr><th>Filename</th><th>MD5</th><th>Description</th></tr></thead><tbody>'
    + '<tr><td>LegacyCollapse.exe</td><td>61e83224211f23ea1cc51d7387088ab7</td><td>Compiled ransomware payload</td></tr>'
    + '<tr><td>client.py</td><td>23445404d8332a80b949ea21d1800780</td><td>Python reverse tunnel</td></tr>'
    + '<tr><td>z.cmd</td><td>33c4368a313efcc43b544e700aac7064</td><td>Script file downloaded via ClickFix.</td></tr>'
    + '<tr><td>databox9714[.]com</td><td>–</td><td>ClickFix C2</td></tr>'
    + '<tr><td>sin[.]centralus[.]cloudapp[.]azure[.]com:443</td><td>–</td><td>C2 server from which the Python reverse tunnel is downloaded</td></tr>'
    + '<tr><td>barracuda[.]name</td><td>–</td><td>Data leak site</td></tr>'
    + '</tbody></table>');
  const cands = run(html, 'https://www.threatdown.com/blog/example-2/');
  for (const host of ['databox9714.com', 'sin.centralus.cloudapp.azure.com', 'barracuda.name']) {
    assert.equal(member(find(cands, 'domain', host)), true, `${host} is a domain Indicator`);
  }
  // Undefanged file names in the same column keep their file reading.
  assert.equal(find(cands, 'domain', 'z.cmd'), undefined);
  assert.equal(find(cands, 'domain', 'client.py'), undefined);
});

test('F: two 32-hex halves of a SHA256 row join only when the page proves the layout break (36307)', () => {
  const halves = '76cb320d016982292e613460a3758565 10a1d6efd9449f4e1581f54dc7b8e8a4';
  assert.equal(joinWrappedCellValue(halves, { type: 'sha256' }), null);
  assert.equal(joinWrappedCellValue(halves, { type: 'sha256' }, { layoutBreakProven: true }), halves.replace(' ', ''));
  // A run of the row's own length still means several values.
  assert.equal(joinWrappedCellValue(`${halves.replace(' ', '')} ab`, { type: 'sha256' }, { layoutBreakProven: true }), null);

  const sol = '<p>SOL ransomware appends .SOL10 to encrypted files.</p><p><strong>Indicators of compromise</strong></p><table><tbody>'
    + '<tr><th>Indicator</th><th>Type</th><th>Context</th></tr>'
    + `<tr><td>${halves}</td><td>SHA256</td><td>SOL sample</td></tr>`
    + '<tr><td>RANSOM_NOTE.html</td><td>Filename</td><td>Ransom note</td></tr></tbody></table>';
  const broken = '<h2>OpsAgent</h2><p>The collector was delivered as a DLL.</p><p><strong>Indicators of compromise</strong></p><table><tbody>'
    + '<tr><th>Indicator</th><th>Type</th><th>Context</th></tr>'
    + '<tr><td>0e178997831f78d6765ca7b4605e5902e 7ffd5a23acae315513f52595eaa1470</td><td>SHA256</td><td>zzd64.dll</td></tr>'
    + '<tr><td>C:\\ProgramData\\zz9911probe</td><td>Folder</td><td>Staging folder</td></tr></tbody></table>';
  const proven = run(page(`<h2>SOL ransomware</h2>${sol}${broken}`), 'https://izoologic.com/threat-advisory/example-3/');
  assert.equal(member(find(proven, 'sha256', halves.replace(' ', ''))), true, 'joined SHA256 is an Indicator');
  assert.equal(find(proven, 'md5', '76cb320d016982292e613460a3758565'), undefined, 'no false MD5 half');
  assert.equal(member(find(proven, 'sha256', '0e178997831f78d6765ca7b4605e5902e7ffd5a23acae315513f52595eaa1470')), true);

  // Without that proof the cell keeps the conservative two-value reading.
  const alone = run(page(`<h2>SOL ransomware</h2>${sol}`), 'https://izoologic.com/threat-advisory/example-4/');
  assert.equal(find(alone, 'sha256', halves.replace(' ', '')), undefined);
});

test('G: an IOC widget count line does not end the IOC section for later groups (36295, 36308)', () => {
  const html = page('<p>The actor exploited the flaw and deployed an implant.</p>'
    + '<h3>Indicators of Compromise (IOCs) from the campaign</h3><p>136 indicators · 10 types</p>'
    + '<h5>SHA25633</h5><p>cdcb891ba42497a2b95d221e031e2c57fb0e8f1f67889e8239b6024bc8a445db</p><p>+13 more in the full PDF report</p>'
    + '<h5>IPv483</h5><p>185[.]189[.]160[.]75 87[.]106[.]146[.]58</p><p>+63 more in the full PDF report</p>'
    + '<h5>Domains2</h5><p>verify[.]windows-upgrade[.]app nextjs-dev[.]pro</p>'
    + '<h5>Email1</h5><p>boobaproject[@]proton[.]me</p>'
    + '<h3>References</h3><p>https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7</p>');
  const cands = run(html, 'https://www.hivepro.com/threat-advisory/example/');
  for (const [type, v] of [['ip', '185.189.160.75'], ['ip', '87.106.146.58'], ['domain', 'verify.windows-upgrade.app'], ['domain', 'nextjs-dev.pro']]) {
    assert.equal(member(find(cands, type, v)), true, `${v} stays in IOC scope`);
  }
  const email = find(cands, 'email', 'boobaproject@proton.me');
  assert.ok(email, 'operator contact email extracted');
  assert.equal(email.assessment === 'context_only' || email.match_state === 'context_only', false, 'email is not silently Context Only');
  // The reference section after the inventory still closes it.
  assert.equal(member(find(cands, 'url', 'https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7')), false);
});

test('G: a narrative sentence with a count is still a topic label boundary', () => {
  const html = page('<h3>Indicators of Compromise</h3><h5>Domains</h5><p>evil-c2[.]example</p>'
    + '<p>Analysis of 12 indicators shows the operators reused hosting across campaigns, as described below.</p>'
    + '<h2>Conclusion</h2><p>The operators also visited legit-news[.]example during testing.</p>');
  const cands = run(html, 'https://www.hivepro.com/threat-advisory/example-2/');
  assert.equal(member(find(cands, 'domain', 'evil-c2.example')), true);
  assert.equal(member(find(cands, 'domain', 'legit-news.example')), false);
});

test('H: a repository-root pack is corroborated by a README citing the article on the publisher\'s former host (36299)', async () => {
  const { resolveGitHubCampaignFolder, IOC_SOURCE_SCOPE_VERSION } = await import('./iocSources/campaignScope.js');
  assert.equal(IOC_SOURCE_SCOPE_VERSION, 'tl-ioc-source-scope-v11');
  const readme = (title, url) => `== ${title} – Indicators of Compromise\n\nThe blog post on ${title} is available\non WeLiveSecurity at\n${url}\n`;
  const io = (body) => ({
    listDir: async (p) => (p === '' ? [{ name: 'UAC-0099', type: 'dir', path: 'UAC-0099' }, { name: 'gamaredon', type: 'dir', path: 'gamaredon' }]
      : p === 'UAC-0099' ? [{ name: 'MATCHBOIL', type: 'dir', path: 'UAC-0099/MATCHBOIL' }]
        : p === 'UAC-0099/MATCHBOIL' ? [{ name: 'README.adoc', type: 'file', path: 'UAC-0099/MATCHBOIL/README.adoc' }, { name: 'samples.sha1', type: 'file', path: 'UAC-0099/MATCHBOIL/samples.sha1' }] : []),
    readFile: async () => body
  });
  const report = {
    reportUrl: 'https://www.eset.com/blog/en/research/matchboil-new-tricks-same-old-evil-intentions/',
    reportTitle: 'MATCHBOIL: New tricks, same old evil intentions',
    headings: ['UAC-0099 profile']
  };
  const gh = { owner: 'eset', repo: 'malware-ioc', ref: 'master', path: '' };
  const ok = await resolveGitHubCampaignFolder(gh, report,
    io(readme(report.reportTitle, 'https://www.welivesecurity.com/en/eset-research/matchboil-new-tricks-same-old-evil-intentions/')), { maxDepth: 3 });
  assert.equal(ok.ok, true);
  assert.equal(ok.path, 'UAC-0099/MATCHBOIL');
  // Same slug under a different title, or the title with another article's slug: not corroborated.
  const otherTitle = await resolveGitHubCampaignFolder(gh, report,
    io(readme('MATCHBOIL loader updates', 'https://www.welivesecurity.com/en/eset-research/matchboil-new-tricks-same-old-evil-intentions/')), { maxDepth: 3 });
  assert.equal(otherTitle.ok, false);
  const otherSlug = await resolveGitHubCampaignFolder(gh, report,
    io(readme(report.reportTitle, 'https://www.welivesecurity.com/en/eset-research/uac-0099-targets-ukraine/')), { maxDepth: 3 });
  assert.equal(otherSlug.ok, false);
});

test('I: a dropped form field holding the publisher\'s own URL is not an unaccounted region (36294)', async () => {
  const { isPublisherFormFieldRegion, unaccountedRegions } = await import('./reportQualityStatus.js');
  const source = 'https://izoologic.com/threat-advisory/weekly-threat-intelligence-report-25-september-2026/';
  const form = { region_kind: 'input', locator: 'input', observable_count: 1, sample_observables: ['https://izoologic.com/thank-you'], significant: true };
  assert.equal(isPublisherFormFieldRegion(form, source), true);
  // Another host in a form field, a non-form region with the publisher URL, or an unsampled value still count.
  const foreign = { ...form, sample_observables: ['https://evil-c2.example/gate'] };
  const div = { ...form, region_kind: 'div' };
  assert.equal(isPublisherFormFieldRegion({ ...form, region_kind: 'button' }, source), false, 'a copy button may carry any page');
  const unsampled = { ...form, observable_count: 3 };
  assert.equal(isPublisherFormFieldRegion(foreign, source), false);
  assert.equal(isPublisherFormFieldRegion(div, source), false);
  assert.equal(isPublisherFormFieldRegion(unsampled, source), false);
  const report = { source_url: source, canonical_document: { blocks: [{ text: 'Weekly report body' }] } };
  assert.deepEqual(unaccountedRegions({ report, significantRegions: [form, foreign, div] }).map((r) => r.region_kind + ':' + r.sample_observables[0]),
    ['input:https://evil-c2.example/gate', 'div:https://izoologic.com/thank-you']);
});
