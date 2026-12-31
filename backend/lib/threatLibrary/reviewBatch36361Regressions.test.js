/**
 * Review batch 36361–36391 regressions (tl-candidates-v85, tl-type-resolver-v35,
 * tl-table-v30, tl-ioc-source-structured-v4). Values are synthetic; the shapes
 * are the publishers' own.
 *
 * A. 36361: "SHA-256 (Continuous hash, wrapped for display)" — every digest is
 *    shown on two lines. Each half read as an MD5: 14 false Indicators, and the
 *    seven real SHA-256 missing.
 * B. 36363: a label / digest record table whose first record was marked up as
 *    the header row. Its SHA-256 was read as a column name and lost.
 * C. 36381: macOS application bundles ("System Services.app",
 *    "NotesHelper.app/Contents/MacOS/x") read as .app domains and a URL.
 * D. 36388: "crates.io: flate2 1.1.11" in a source list became an Indicator.
 * E. 36390 / 36362: IOC pack CSVs. "name|digest" cells, onion / Tor and email
 *    rows were dropped, prose in a host cell became domains, and `to_ids` =
 *    False rows were asserted.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { extractCanonicalDocumentFromHtml } from './extract/extractHtml.js';
import { extractReportCandidates } from './extractionStages.js';
import { buildCandidateEvidenceRecord } from './evidencePolicy.js';
import { isReportIndicatorMember } from './indicatorMembership.js';
import { parseIocSourceContent } from './iocSources/parseContent.js';
import { headerRowIsRecord, restoreRecordHeaderRows } from './tableSemantics.js';

const SRC = 'https://publisher.example/research/campaign/';
const page = (body) => `<!doctype html><html><head><title>Campaign analysis</title></head><body><article><h1>Campaign analysis</h1><p>The campaign delivered a loader to several organisations during December.</p>${body}</article></body></html>`;
function run(body) {
  const r = extractCanonicalDocumentFromHtml(page(body), { url: SRC, finalUrl: SRC, httpStatus: 200 });
  assert.equal(r.ok, true);
  return extractReportCandidates({ source_type: 'url', source_url: SRC }, r.document).candidates;
}
const member = (c) => Boolean(c) && isReportIndicatorMember({
  ...c, has_original_document_occurrence: true, review_status: 'pending', evidence: buildCandidateEvidenceRecord(c)
});
const members = (cands) => cands.filter(member).map((c) => `${c.candidate_type}:${c.normalized_value}`).sort();

const A = '5f0c1f2be7a94d3088e1c6b2a7d49e10';
const B = '9ab34c77d01e42f6b85d3ea9c2f71604';
const SHA256 = `${B}${A}`;
const SHA1 = '7c1e09ab42d3f8856b0ce917aa3d5f2264b8e013';
const MD5 = 'c81d7e05f2a94b63907fe1d62ab35c48';

test('A: a digest column the publisher says is wrapped for display holds one SHA-256 per cell', () => {
  const table = (header) => `<h2>Indicators of Compromise</h2><table><thead><tr><th>Artifact</th><th>${header}</th></tr></thead><tbody>`
    + `<tr><td>stage.vbs</td><td>${A}<br>${B}</td></tr><tr><td>loader.dll</td><td>${B}<br>${A}</td></tr></tbody></table>`;
  assert.deepEqual(members(run(table('SHA-256 (Continuous hash, wrapped for display)'))), [`sha256:${A}${B}`, `sha256:${B}${A}`].sort());
  // Two MD5s in one cell stay two values when nothing says otherwise.
  const plain = members(run(table('MD5')));
  assert.ok(plain.includes(`md5:${A}`) && plain.includes(`md5:${B}`));
});

test('B: a digest record used as the table header keeps its value', () => {
  const html = '<h2>Indicators of compromise</h2><h3>Dropper (packed)</h3><table>'
    + `<thead><tr><th>SHA-256 Hash</th><th>${SHA256}</th></tr></thead><tbody>`
    + `<tr><td>SHA-1 Hash</td><td>${SHA1}</td></tr><tr><td>MD5 Hash</td><td>${MD5}</td></tr></tbody></table>`;
  assert.deepEqual(members(run(html)), [`md5:${MD5}`, `sha1:${SHA1}`, `sha256:${SHA256}`]);
});

test('B: only a real digest record is restored, and the stored document is not changed', () => {
  assert.equal(headerRowIsRecord({ headers: ['SHA-256', 'File name'], rows: [[SHA256, 'a.dll']] }), false);
  assert.equal(headerRowIsRecord({ headers: ['SHA-256 Hash', SHA256], rows: [['Size', '4096']] }), false);
  assert.equal(headerRowIsRecord({ headers: ['MD5 Hash', SHA256], rows: [['SHA-1 Hash', SHA1]] }), false, 'label and length must agree');
  const block = { type: 'table', table: { headers: ['SHA-256 Hash', SHA256], rows: [['SHA-1 Hash', SHA1]] } };
  const before = structuredClone(block);
  const [out] = restoreRecordHeaderRows([block]);
  assert.equal(out.table.headers, null);
  assert.equal(out.table.rows.length, 2);
  assert.deepEqual(block, before);
});

test('C: a macOS application bundle is a file; a .app host stays a host', () => {
  const html = '<h2>Indicators of compromise</h2>'
    + '<p>Filename: NotesHelper.app/Contents/MacOS/Chrome.Updater</p>'
    + '<p>Filepath: ~/Library/Application Support/Chrome.Updater/Chrome.Updater.app</p>'
    + '<p>Filepath: ~/Library/Application Support/com.vendor.launcher/System Services.app</p>'
    + '<p>Domain: login-portal[.]app</p><p>Domain: verify.windows-refresh.app</p>'
    + '<p>https://download.toolkit.app/payload.bin</p>';
  const cands = run(html);
  const network = cands.filter((c) => ['domain', 'url'].includes(c.candidate_type)).map((c) => c.normalized_value);
  for (const v of network) assert.doesNotMatch(v, /services\.app|updater|noteshelper/i);
  const got = members(cands);
  assert.ok(got.includes('domain:login-portal.app'));
  assert.ok(got.includes('domain:verify.windows-refresh.app'));
  assert.ok(got.includes('url:https://download.toolkit.app/payload.bin'));
});

test('D: a package registry naming a package release is a reference, other rows keep their reading', () => {
  const cands = run('<h2>Indicators of compromise</h2><p>C2: panel-sync[.]io</p><p>crates.io: flate2 1.1.11</p>');
  assert.equal(cands.filter(member).some((c) => c.normalized_value === 'crates.io'), false);
  assert.ok(members(cands).includes('domain:panel-sync.io'));
  // Only the registry + release shape: a declared or defanged registry host is unchanged.
  assert.ok(members(run('<h2>Indicators of compromise</h2><p>Domain: crates[.]io</p>')).includes('domain:crates.io'));
});

const pack = (lines, path = 'public-iocs.csv') => parseIocSourceContent({
  body: lines.join('\n'), contentType: 'text/csv', url: `https://publisher.example/${path}`, path
});
const packValues = (r) => r.candidates.map((c) => `${c.candidate_type}:${c.normalized_value}`).sort();
const ONION = 'e5hdifgit6ua7k4ggmltume7kbyryksdnlrkc55we33fnshgxfeqgsyd.onion';

test('E: pack rows give name|digest hashes, onion hosts and emails, and honour to_ids', async () => {
  const r = await pack([
    'type,value,context,to_ids',
    'ipv4:port,45.77.10.20|9090,Panel,True',
    `sha256,loader.exe|${SHA256},Loader,True`,
    `filename|sha1,stage two.dll|${SHA1},Stage,True`,
    `onion,${ONION},Leak site,True`,
    'email,support-desk@proton.me,Ransom-note contact,True',
    'hostname,s3.provider-storage.com,"Shared provider, do not block blindly",False',
    'host,"cmd.txt and an out folder on an internal share",Polling loop,True'
  ]);
  assert.equal(r.ok, true);
  assert.deepEqual(packValues(r), [
    `domain:${ONION}`, 'email:support-desk@proton.me', 'ip:45.77.10.20', `sha1:${SHA1}`, `sha256:${SHA256}`
  ].sort());
  assert.equal(r.structured.not_for_detection_rows, 1);
  assert.equal(r.structured.rejected_values, 1);
});

test('E: an artifact column beside a digest column names the file; alone it is the indicator', async () => {
  const named = await pack(['artifact,size_bytes,sha256', `run.sh,731,${SHA256}`]);
  assert.deepEqual(packValues(named), [`sha256:${SHA256}`]);
  const alone = await pack(['artifact,notes', 'panel-sync[.]io,C2']);
  assert.deepEqual(packValues(alone), ['domain:panel-sync.io']);
});
