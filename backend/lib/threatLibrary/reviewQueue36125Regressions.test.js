/**
 * Review queue 36125-36140 (tl-candidates-v78): defects found auditing the 15
 * Need Review reports against their publisher pages.
 *
 * A. 36138 (ReversingLabs "Inception" SSO vishing): the IOC section's
 *    "Listed Victim Domains" list holds the actor's lure domains grouped by the
 *    victim they impersonate ("a victim-mapping subset intentionally
 *    overlapping" the confirmed domains). The tl-table-v24 victim-heading rule
 *    made all ten rows Context Only, so seven lure domains listed nowhere else
 *    (legal-cigna[.]com, legal-paychex[.]com, …) were lost and could not be
 *    promoted (publisher_negative) (tl-table-v26).
 * B. 36138: "legal-paychex[.]com and legal-pepsico[.]com were registered
 *    through NameSilo" / "the Spaceship registration of henryschein-legal[.]com"
 *    made the registered domain a provider_service, blocking promotion as
 *    provider infrastructure. The registered object is never the registrar.
 * C. 36129 (FortiGuard Flutter gambling app): the IOC row
 *    "hxxps://zc.nationbj[.]com]/device/register" carries a stray "]" after the
 *    host; the URL was cut to "https://zc.nationbj.com/" and the path lost
 *    (tl-defang-v9).
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { extractReportCandidates } from './extractionStages.js';
import { isReportIndicatorMember } from './indicatorMembership.js';
import { THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION } from './candidateExtraction.js';
import { extractCanonicalDocumentFromHtml } from './extract/extractHtml.js';
import { TABLE_SEMANTICS_VERSION } from './tableSemantics.js';
import { refangObservable, refangTextForExtraction } from './defang.js';

test('review queue 36125 contracts', () => {
  assert.equal(THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION, 'tl-candidates-v79');
  assert.equal(TABLE_SEMANTICS_VERSION, 'tl-table-v26');
});

const URL = 'https://publisher.example/research';
function extractHtml(body) {
  const html = `<!doctype html><html lang="en"><head><title>Review queue 36125 fixture</title></head><body><article>
<h1>Synthetic campaign analysis</h1>
<p>Background paragraph describing how the operators staged lure infrastructure against several organizations.</p>
${body}
</article></body></html>`;
  const x = extractCanonicalDocumentFromHtml(html, { sourceUrl: URL, url: URL, finalUrl: URL, httpStatus: 200 });
  return extractReportCandidates({ source_type: 'url', source_url: URL }, x.document || x);
}
const find = (r, type, value) => r.candidates.find((c) => c.candidate_type === type && c.normalized_value === value) || null;
const member = (r, type, value) => {
  const c = find(r, type, value);
  return Boolean(c && isReportIndicatorMember(c));
};
const list = (values) => `<ul>${values.map((v) => `<li>${v}</li>`).join('')}</ul>`;

const LURE_IOCS = `
<h2>Infrastructure Patterns</h2>
<p>Two victim-related domains, legal-paychex[.]com and legal-pepsico[.]com, were registered through NameSilo using a registrant profile located in Arizona.</p>
<p>The victim listed domain legal-henryschein[.]com was registered at 19:28 UTC, followed thirteen minutes later by the Spaceship registration of henryschein-legal[.]com.</p>
<h2>IOCs</h2>
<h3>Confirmed Domains</h3>
${list(['legal-duolingo[.]com', 'legal-pepsico[.]com', 'legal-amd[.]com'])}
<h4>Listed Victim Domains</h4>
<p>NOTE: this cluster is a victim-mapping subset intentionally overlapping with confidence tiers</p>
${list(['legal-cigna[.]com', 'legal-paychex[.]com', 'legal-henryschein[.]com', 'henryschein-legal[.]com', 'legal-amd[.]com', 'legal-pepsico[.]com'])}
<h3>High Confidence Domains</h3>
${list(['legal-starbucks[.]com', 'legal-tesla[.]com'])}`;

test('A: a victim-heading list that repeats the section\'s indicators maps lure domains to victims', () => {
  const r = extractHtml(LURE_IOCS);
  for (const d of ['legal-cigna.com', 'legal-paychex.com', 'legal-henryschein.com', 'henryschein-legal.com']) {
    assert.equal(member(r, 'domain', d), true, `${d} is a publisher-listed lure domain`);
  }
  for (const d of ['legal-duolingo.com', 'legal-pepsico.com', 'legal-amd.com', 'legal-starbucks.com', 'legal-tesla.com']) {
    assert.equal(member(r, 'domain', d), true, d);
  }
});

test('A (control): a breached-organization list under a victim heading stays Context Only', () => {
  const r = extractHtml(`
<h2>IOCs</h2>
<h3>Domains</h3>
${list(['evil-c2[.]com', 'payload-drop[.]net'])}
<h3>Recent Breaches</h3>
${list(['www.victim-hospital.example.org', 'shop.victim-retail.com'])}`);
  assert.equal(member(r, 'domain', 'evil-c2.com'), true);
  assert.equal(member(r, 'domain', 'payload-drop.net'), true);
  assert.equal(member(r, 'domain', 'shop.victim-retail.com'), false, 'a victim\'s own site is never an Indicator');
});

test('B: the registered domain is not the registrar (no provider_service)', () => {
  const r = extractHtml(`
<h2>Registration</h2>
<p>The lure domains legal-acme[.]com and legal-globex[.]com were registered through NameSilo shortly before the calls began.</p>
<p>A day later the Spaceship registration of acme-legal[.]com followed.</p>`);
  for (const d of ['legal-acme.com', 'legal-globex.com', 'acme-legal.com']) {
    const c = find(r, 'domain', d);
    assert.ok(c, d);
    assert.notEqual(c.source_assertion, 'provider_service', `${d} is the registered object, not a provider`);
    assert.notEqual(c.policy_decision, 'context_only_provider_service', d);
  }
});

test('B (control): a service the operators bought through stays a provider', () => {
  const r = extractHtml(`
<h2>Hosting</h2>
<p>The operators rented servers through vps-host[.]example and purchased domains via namecheap[.]com.</p>`);
  const c = find(r, 'domain', 'namecheap.com');
  assert.ok(c);
  assert.equal(isReportIndicatorMember(c), false);
});

test('C: a stray "]" between a URL host and its path is a defang typo', () => {
  assert.equal(refangObservable('hxxps://zc.nationbj[.]com]/device/register'), 'https://zc.nationbj.com/device/register');
  assert.equal(refangTextForExtraction('see hxxps://zc.nationbj[.]com]/device/register now'), 'see https://zc.nationbj.com/device/register now');
  assert.equal(refangTextForExtraction('(https://a.example.com]/x'), '(https://a.example.com/x');
  const r = extractHtml(`
<h2>IOCs</h2>
<h3>URLs</h3>
<p>hxxps://zc.nationbj[.]com]/device/register<br/>hxxps://reg.gitshreg611[.]xyz/device/register</p>`);
  assert.equal(member(r, 'url', 'https://zc.nationbj.com/device/register'), true);
  assert.equal(find(r, 'url', 'https://zc.nationbj.com/'), null, 'the path is not lost');
  assert.equal(member(r, 'url', 'https://reg.gitshreg611.xyz/device/register'), true);
});

test('C (control): IPv6 literals and bracketed prose keep their brackets', () => {
  assert.equal(refangObservable('http://[2001:db8::1]/x'), 'http://[2001:db8::1]/x');
  assert.equal(refangTextForExtraction('[see https://a.example.com] /next'), '[see https://a.example.com] /next');
  assert.equal(refangTextForExtraction('[link](https://a.example.com/x)'), '[link](https://a.example.com/x)');
});
