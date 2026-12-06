/**
 * An explicit IOC-table row must survive the per-candidate table-row cap.
 * A timeline grid of the same address fills the cap with non-explicit rows;
 * the later publisher IOC row is the assertion the completeness check requires
 * (tl-candidates-v80).
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { extractCandidatesWithDiagnostics, THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION } from '../candidateExtraction.js';
import { extractCanonicalDocumentFromHtml } from '../extract/extractHtml.js';
import { MAX_TABLE_ROWS_PER_CANDIDATE } from '../candidateHelpers.js';

const SOURCE = 'https://publisher.example/timeline-then-ioc';

const IP = '45.83.140.77';

function document(body) {
  const html = `<!doctype html><html lang="en"><head><title>Timeline then IOC table</title></head><body><article>
<h1>Campaign timeline</h1>
<p>Operators scanned exposed services for several days before a confirmed intrusion.</p>
${body}
</article></body></html>`;
  const extracted = extractCanonicalDocumentFromHtml(html, { sourceUrl: SOURCE, url: SOURCE, finalUrl: SOURCE, httpStatus: 200 });
  if (!extracted.document) throw new Error(`html extraction failed: ${extracted.code || 'no document'}`);
  return extracted.document;
}

function timelineRows(count) {
  const rows = [];
  for (let i = 0; i < count; i += 1) {
    const minute = String(i).padStart(2, '0');
    rows.push(`<tr><td>${IP}</td><td>2026-11-12 04:${minute}:00</td></tr>`);
  }
  return `<h2>Attack timeline</h2>
<table>
<tr><th>Attacker IP</th><th>Observed</th></tr>
${rows.join('\n')}
</table>`;
}

const iocTable = `<h2>Indicators of Compromise</h2>
<table>
<tr><th>Type</th><th>Indicator</th><th>Description</th></tr>
<tr><td>IP Address</td><td>${IP}</td><td>Sent the exploit</td></tr>
</table>`;

test('candidate extraction keeps an explicit row inside the table-row cap', () => {
  assert.equal(THREAT_LIBRARY_CANDIDATE_EXTRACTION_VERSION, 'tl-candidates-v80');
  const extracted = extractCandidatesWithDiagnostics(
    document(`${timelineRows(MAX_TABLE_ROWS_PER_CANDIDATE + 1)}${iocTable}`),
    { sourceUrl: SOURCE }
  );
  const candidate = extracted.candidates.find((c) => c.candidate_type === 'ip' && c.normalized_value === IP);
  assert.ok(candidate, 'the address is a candidate');
  assert.ok(candidate.table_rows.length <= MAX_TABLE_ROWS_PER_CANDIDATE);
  assert.equal(candidate.table_rows.length, MAX_TABLE_ROWS_PER_CANDIDATE);
  assert.ok(candidate.table_rows.some((row) => row.explicit === true && /Sent the exploit/.test(String(row.description || ''))));
  const missing = extracted.diagnostics.explicit_tables.missing_identities || [];
  assert.equal(missing.includes(`ip:${IP}`), false);
  assert.equal(extracted.diagnostics.explicit_tables.inconsistent, false);
});
