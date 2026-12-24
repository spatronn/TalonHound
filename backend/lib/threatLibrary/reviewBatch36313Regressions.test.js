/**
 * Review batch 36313–36360 regressions (tl-candidates-v83, tl-type-resolver-v34,
 * tl-table-v29, tl-digest-v12, tl-defang-v11).
 *
 * A. Huntress QuickBooks scam (36335): one table lists "gmeltd[.]com" and, two
 *    rows later, "test@gmeltd[.]com" — the email row overwrote the domain row.
 * B. Huntress (36335): "<sha1> | Certificate thumbprint: CN=…" in an
 *    "Item | Description" table was asserted as a malware SHA-1.
 * C. Huntress (36334): "qurl[.]sh | Exfiltration endpoint" read as a script file.
 * D. StepSecurity (36343): 33 sites published as bare names under one suffix.
 * E. Check Point Cav3rn (36323): URLs written in a sentence-filled "Type" column
 *    left no candidate at all.
 * F. Elastic SUOMIRAT (36315): "(echo.url https://h/x)|%WINDIR%\…" ran on into
 *    the pipe and was dropped as a template.
 * G. Unit 42 (36321): "redirect_uri=hxxps%3A%2F%2F…" stayed defanged.
 * H. StepSecurity (36353): "the plain string evil.space" typed as an artifact.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { extractCanonicalDocumentFromHtml } from './extract/extractHtml.js';
import { extractReportCandidates } from './extractionStages.js';
import { buildCandidateEvidenceRecord } from './evidencePolicy.js';
import { isReportIndicatorMember } from './indicatorMembership.js';
import { trimUrlBoundary } from './observableTypeResolver.js';
import { refangTextForExtraction } from './defang.js';
import { expandSharedSuffixCell, sharedSuffixLists } from './sharedSuffixNames.js';

const SHA1 = 'c1f9fd413909ff7c3760d57deb20465eed8819e1';
const SHA256 = '45c2031993c80d83727c8f9f2b4387e354adda84b94ae3c4d80e3ddc1b1065ab';

function run(html) {
  const source = 'https://research.vendor.example/blog/report';
  const r = extractCanonicalDocumentFromHtml(html, { url: source, finalUrl: source, httpStatus: 200 });
  assert.equal(r.ok, true, 'html extract ok');
  return extractReportCandidates({ source_type: 'url', source_url: source }, r.document).candidates;
}
const member = (c) => Boolean(c) && isReportIndicatorMember({
  ...c, has_original_document_occurrence: true, review_status: 'pending', evidence: buildCandidateEvidenceRecord(c)
});
const find = (cands, type, value) => cands.find((c) => c.candidate_type === type && String(c.normalized_value).toLowerCase() === value);
const page = (body) => `<html><body><article><h1>Research report</h1><p>The operator ran a long campaign against small firms.</p>${body}</article></body></html>`;
const table = (head, rows) => `<table><tr>${head.map((h) => `<th>${h}</th>`).join('')}</tr>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('')}</table>`;

const itemTable = (rows) => page(`<h2>Indicators of compromise (IOCs)</h2>${table(['Item', 'Description'], [
  [`Support Manager.exe SHA256: ${SHA256}`, "Malicious executable in the attacker's toolkit"], ...rows
])}`);

test('A. a domain row survives an email address on the same domain, in either order', () => {
  const rows = [['operator-site[.]com', 'Domain: Operator domain'], ['tech@operator-site[.]com', 'Email: Publisher contact']];
  for (const order of [rows, [...rows].reverse()]) {
    assert.equal(member(find(run(itemTable(order)), 'domain', 'operator-site.com')), true);
  }
});

test('A negative. a domain seen only inside an address, or in prose about a mail provider, is not asserted', () => {
  const only = run(itemTable([['tech@mail-host[.]com', 'Email: Publisher contact']]));
  assert.equal(member(find(only, 'domain', 'mail-host.com')), false);
  const prose = run(page('<p>The disposable email "jo@throwaway[.]com", used to register the site, is tied to several lookalikes. The pattern was observed under several other throwaway[.]com personas as well.</p>'));
  const c = find(prose, 'domain', 'throwaway.com');
  assert.ok(c);
  assert.ok(c.occurrences.every((o) => o.form === 'email_domain'));
});

test('B. a certificate thumbprint row is no file hash; a described sample hash still is', () => {
  const cands = run(itemTable([[SHA1.toUpperCase(), 'Certificate thumbprint: CN=Example Person, C=CA, issued by Example CA']]));
  assert.equal(find(cands, 'sha1', SHA1), undefined);
  assert.equal(find(cands, 'technical_artifact', SHA1).digest_kind, 'certificate_fingerprint');
  const sample = run(itemTable([[SHA1, 'Backdoor: decrypts its configuration with an RC4 key']]));
  assert.equal(member(find(sample, 'sha1', SHA1)), true);
});

test('C. a defanged .sh host in its own row is a domain; fanged script names stay files', () => {
  const cands = run(page(`<h2>Indicators of Compromise</h2><h3>Network / Infrastructure</h3>${table(['Item', 'Description'], [
    ['redirect-host[.]online', 'Delivery panel.'], ['forest-host[.]com', 'Second C2 channel.'], ['qdrop[.]sh', 'Exfiltration endpoint.'], ['install.sh', 'Dropper script']
  ])}`));
  assert.equal(member(find(cands, 'domain', 'qdrop.sh')), true);
  assert.equal(find(cands, 'domain', 'install.sh'), undefined);
});

test('D. bare names under one stated suffix are full hostnames', () => {
  assert.deepEqual(expandSharedSuffixCell('kit-a, kit-b, next-sdk (all [.]surge[.]sh)').map((x) => x.host), ['kit-a.surge.sh', 'kit-b.surge.sh', 'next-sdk.surge.sh']);
  const cands = run(page(`<h2>Indicators of compromise</h2>${table(['Type', 'Indicator', 'Note'], [
    ['Domain', 'relay-one[.]surge[.]sh', 'Relay list'], ['Domain', 'kit-a, kit-b (all [.]surge[.]sh)', 'Malware download'], ['SHA-256', SHA256, 'Hidden helper']
  ])}<p>All 3 surge.sh sites that hosted skills (add [.]surge[.]sh to each name):</p><pre>kit-c</pre><pre>kit-d</pre><p>Search your logs for these names.</p>`));
  for (const h of ['kit-a', 'kit-b', 'kit-c', 'kit-d']) assert.equal(member(find(cands, 'domain', `${h}.surge.sh`)), true, h);
  assert.equal(find(cands, 'domain', 'all.surge.sh'), undefined);
});

test('D negative. names without a stated suffix for every name are never completed', () => {
  assert.equal(expandSharedSuffixCell('kit-a, kit-b (hosted on surge[.]sh)'), null);
  assert.equal(expandSharedSuffixCell('kit-a, kit-b (all [.]internal-zone)'), null);
  assert.equal(expandSharedSuffixCell('kit-a, kit b (all [.]surge[.]sh)'), null);
  const lists = sharedSuffixLists([
    { id: '1', type: 'paragraph', text: 'Sites (add [.]surge[.]sh to each name):' }, { id: '2', type: 'code', text: 'kit-a' },
    { id: '3', type: 'paragraph', text: 'Block them all.' }, { id: '4', type: 'code', text: 'npm' }
  ]);
  assert.deepEqual([...lists.keys()], ['2']);
});

test('E. a URL in a sentence-filled Type column is kept as row context, not lost', () => {
  const cands = run(page(`<h2>Indicators of Compromise</h2><h3>Network</h3>${table(['Indicator', 'Type'], [
    ['adsvc-host[.]com', 'C2 domain invoked by the older HTTP module at https://adsvc-host[.]com/cac.aspx; part of the older agent config'],
    ['hygiene-host[.]com', 'C2 domain invoked by the older HTTP module'], ['198.51.100.7', 'IP address']
  ])}`));
  assert.equal(member(find(cands, 'domain', 'adsvc-host.com')), true);
  assert.ok(find(cands, 'url', 'https://adsvc-host.com/cac.aspx'));
});

test('F. a URL ends at the parenthesis that closes a shell group', () => {
  assert.equal(trimUrlBoundary('https://h.example/ue/c/Vp8)|%WINDIR%\\System32\\curl.exe'), 'https://h.example/ue/c/Vp8');
  assert.equal(trimUrlBoundary('https://h.example/x)&&run'), 'https://h.example/x');
  assert.equal(trimUrlBoundary('https://h.example/report_(final).pdf'), 'https://h.example/report_(final).pdf');
  assert.equal(trimUrlBoundary('https://h.example/a?b=(1)&c=2'), 'https://h.example/a?b=(1)&c=2');
});

test('G. a percent-encoded defanged scheme is restored, other text is not', () => {
  assert.equal(refangTextForExtraction('https://a.example/r?u=hxxps%3A%2F%2Fb.example%2Fx'), 'https://a.example/r?u=https%3A%2F%2Fb.example%2Fx');
  assert.equal(refangTextForExtraction('the hxxps%20scheme'), 'the hxxps%20scheme');
});

test('H. a quoted detection string that is a hostname stays a host; a mutex string does not', () => {
  const cands = run(page('<p>A rule that keys on base.carrier or the plain string failrelay.com misses most repos.</p><p>It creates the mutex string Loader.Program.Main at startup.</p>'));
  assert.ok(find(cands, 'domain', 'failrelay.com'));
  assert.equal(find(cands, 'domain', 'loader.program.main'), undefined);
});
