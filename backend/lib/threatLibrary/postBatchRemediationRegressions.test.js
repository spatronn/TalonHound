/**
 * Post-batch remediation regressions (tl-candidates-v86, tl-table-v31,
 * tl-published-at-v9, tl-asserted-cves-v1). Values are synthetic; the shapes
 * are the publishers' own.
 *
 * A. 36177: an implant's configured server, visible only in a command cell
 *    ("grep -q '^server=<ip>$' …"), was lost once the table had other rows.
 * B. 35921: email indicators on defanged code lines under an IOC heading.
 * C. 36384 / 36364 / 36362 / 36368: CVE ids the report names, absent from the
 *    model's answer, were absent from the report's entities.
 * D. 36381 / 36384: the publication date is stated only by a dateline that the
 *    page's `dateCreated` confirms, or by the update log.
 * E. 36182: "Released 21 Nov 2026 by <vendor>" dates a product, not the report.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { extractCanonicalDocumentFromHtml } from './extract/extractHtml.js';
import { extractReportCandidates } from './extractionStages.js';
import { endpointAssignmentValue } from './tableSemantics.js';
import { collectAssertedCves, missingAssertedCves } from './assertedVulnerabilities.js';
import { extractHtmlPublicationDate } from './publicationDate.js';

const SRC = 'https://publisher.example/research/campaign/';
const page = (body, head = '') => `<!doctype html><html><head><title>Campaign analysis of the loader</title>${head}</head><body><main><h1>Campaign analysis of the loader</h1><p>The campaign delivered a loader to several organisations during December.</p>${body}</main></body></html>`;
function documentOf(body) {
  const r = extractCanonicalDocumentFromHtml(page(body), { url: SRC, finalUrl: SRC, httpStatus: 200 });
  assert.equal(r.ok, true);
  return r.document;
}
const candidates = (body) => extractReportCandidates({ source_type: 'url', source_url: SRC }, documentOf(body)).candidates;
const table = (headers, rows) => `<table><thead><tr>${headers.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>`;

test('A: the server a command reads from an implant config is extracted, never asserted malicious', () => {
  const cands = candidates(`<h2>Intrusion</h2>${table(['Type', 'Value', 'Role'], [
    ['Attacker IP', '45.61.137.9', 'Sent the exploit'],
    ['Command', "sh -c P=$(cat /var/tmp/.x/.pid); grep -q '^server=91.215.85.142$' /var/tmp/.x/.conf && echo ALIVE || echo NEED", 'Run by the spawned shell'],
    ['Command', 'uname -a; echo version=10.20.30.40', 'Run by the spawned shell']
  ])}`);
  const hit = cands.find((c) => c.normalized_value === '91.215.85.142');
  assert.equal(hit?.candidate_type, 'ip');
  assert.notEqual(hit.assessment, 'malicious');
  assert.ok(!/^explicit/.test(String(hit.source_assertion)));
  assert.equal(cands.some((c) => c.normalized_value === '10.20.30.40'), false);
});

test('A: only endpoint keys with an address value are assignments', () => {
  for (const [t, v] of [["'^server=192.0.2.7$'", '192.0.2.7'], ['--c2_host=192.0.2.7:443', '192.0.2.7:443'], ['LHOST=192.0.2.7;', '192.0.2.7'], ['remote.addr="192.0.2.7"', '192.0.2.7']]) {
    assert.equal(endpointAssignmentValue(t), v, t);
  }
  for (const t of ['version=1.2.3.4', 'build=10.0.1.2', 'rhost=192.0.2.7', 'dns=192.0.2.7', 'observer=192.0.2.7', 'server=evil.example', 'server=1.2.3', 'x==192.0.2.7', '192.0.2.7']) {
    assert.equal(endpointAssignmentValue(t), null, t);
  }
});

test('B: defanged emails on code lines under an IOC heading are explicit indicators', () => {
  const cands = candidates('<h2>Indicators of compromise</h2><pre><code>lure-domain[.]com\nanna.sender@lure-domain[.]net\nevents@fake-embassy[.]int</code></pre>');
  for (const v of ['anna.sender@lure-domain.net', 'events@fake-embassy.int']) {
    const c = cands.find((x) => x.normalized_value === v);
    assert.deepEqual([c?.candidate_type, c?.source_assertion], ['email', 'explicit_ioc'], v);
  }
});

const CVE_BODY = `<h2>Security issues addressed</h2>${table(['CVE', 'Notes'], [['CVE-2026-160001 Product: Remote Code Execution', 'Patched in 26.0.8'], ['CVE-2026-160002 Product: Privilege escalation', 'Patched in 26.0.8']])}
<p>Attackers exploited CVE-2026-150003 in the wild. Details: https://nvd.example/vuln/CVE-2026-150009</p><p>A further issue is tracked as CVE-2026-XXXXX.</p>
<h2>References</h2><ul><li>Older advisory for CVE-2019-11111</li></ul>`;

test('C: every CVE the report names is collected once with its own sentence; references, URLs and placeholders are not', () => {
  const doc = documentOf(CVE_BODY);
  const found = collectAssertedCves(doc, { sourceUrl: SRC });
  assert.deepEqual(found.map((c) => c.name).sort(), ['CVE-2026-150003', 'CVE-2026-160001', 'CVE-2026-160002']);
  const by = Object.fromEntries(found.map((c) => [c.name, c]));
  assert.match(by['CVE-2026-160002'].evidence_text, /Privilege escalation \| Patched/);
  assert.equal(by['CVE-2026-160002'].evidence_text.includes('160001'), false);
  assert.match(by['CVE-2026-150003'].evidence_text, /exploited CVE-2026-150003 in the wild/);
  assert.ok(found.every((c) => c.block_id));
  assert.deepEqual(collectAssertedCves(null), []);
});

test('C: a long list row keeps its label with each id', () => {
  const ids = Array.from({ length: 60 }, (_, i) => `CVE-2026-${20000 + i}`);
  const found = collectAssertedCves(documentOf(table(['Category', 'Items'], [['Vulnerabilities exploited', ids.join(', ')], ['Other', 'none']])));
  assert.equal(found.length, 60);
  for (const c of found) assert.ok(c.evidence_text.startsWith('Vulnerabilities exploited |') && c.evidence_text.includes(c.name) && c.evidence_text.length <= 400, c.name);
});

test('C: an entity that already names the CVE, by name or alias, is not duplicated', () => {
  const asserted = ['CVE-2026-1001', 'CVE-2026-1002', 'CVE-2026-1003'].map((name) => ({ name }));
  assert.deepEqual(missingAssertedCves(asserted, [{ name: 'cve-2026-1001' }, { name: 'NemesisBug', aliases: ['CVE-2026-1002'] }]).map((c) => c.name), ['CVE-2026-1003']);
});

const ld = (o) => `<script type="application/ld+json">${JSON.stringify({ '@context': 'https://schema.org', '@type': 'BlogPosting', ...o })}</script>`;
const dateline = (d) => `<div class="blog-date-author"><p class="blog-date">${d} by</p><div>Threat Labs</div></div>`;

test('D: dateCreated counts only when the visible dateline states the same day', () => {
  const agreed = extractHtmlPublicationDate(page(dateline('December 29 2026'), ld({ dateCreated: '2026-12-29T08:00:00-06:00' })));
  assert.deepEqual([agreed.published_date, agreed.source, agreed.precision], ['2026-12-29', 'visible_date', 'date']);
  for (const [body, head] of [
    [dateline('December 28 2026'), ld({ dateCreated: '2026-12-29T08:00:00-06:00' })],
    ['', ld({ dateCreated: '2026-12-29T08:00:00-06:00' })],
    [dateline('December 29 2026'), ''],
    ['<p>The certificate became valid on December 29 2026, before the loader appeared.</p>', ld({ dateCreated: '2026-12-29T08:00:00-06:00' })]
  ]) assert.equal(extractHtmlPublicationDate(page(body, head)).published_at, null, body);
});

test('D: the update log row that states the publication dates the bulletin, not its revisions', () => {
  const log = (rows) => `<h2>Updates</h2><table><tbody><tr><td>Date</td><td>Update/action</td></tr>${rows.map(([d, a]) => `<tr><td><p>${d}</p></td><td><p>${a}</p></td></tr>`).join('')}</tbody></table>`;
  const revisions = [['30 December, 2026 5:10pm (AEDT)', 'Added a status section'], ['31 December, 2026 1:05pm (AEDT)', 'Added FAQs']];
  const d = extractHtmlPublicationDate(page(`<p>Last updated December 31, 2026</p>${log([['29 December, 2026 10:00am (AEDT)', 'Published the security bulletin'], ...revisions])}`));
  assert.deepEqual([d.published_date, d.precision, d.evidence.signal], ['2026-12-29', 'date', 'update_log']);
  assert.equal(extractHtmlPublicationDate(page(log(revisions))).published_at, null);
  assert.equal(extractHtmlPublicationDate(page(log([['1 December, 2026', 'Published part one'], ['9 December, 2026', 'Published part two']]))).published_at, null);
});

test('E: a product release line is not the publication date; a stand-alone release label is', () => {
  assert.equal(extractHtmlPublicationDate(page('<div class="card"><div>Available Patch Level</div><div>Product 2026.4 HF4</div><div>Released 21 Nov 2026 by Vendor.</div></div>')).published_at, null);
  assert.equal(extractHtmlPublicationDate(page('<div>Product 2026.4 released on 21 Nov 2026</div>')).published_at, null);
  assert.equal(extractHtmlPublicationDate(page('<p>Released on March 24, 2026</p>')).published_date, '2026-03-24');
});
