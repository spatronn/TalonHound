import test from 'node:test';
import assert from 'node:assert/strict';
import { parseCsvIocSource } from './structuredSources.js';

const values = (r) => r.candidates.map((c) => `${c.candidate_type}:${c.normalized_value}`).sort();

test('"Indicator (defanged)" is the indicator column; usernames and filenames are skipped, not fatal', () => {
  const r = parseCsvIocSource(
    '\uFEFFReport,Type,Indicator (defanged)\n' +
      'TA1,IPv4,198[.]51[.]100[.]7\nTA1,IPv4,45[.]76[.]69[.]213\n' +
      'TA1,Username,wafadmin\nTA1,Username,sys_admin\nTA1,Username,test_admin\nTA1,Filename,shell.aspx\n'
  );
  assert.equal(r.ok, true);
  assert.deepEqual(r.warnings, []);
  assert.ok(values(r).includes('ip:45.76.69.213'));
  assert.ok(!values(r).some((v) => /admin|shell/.test(v)));
  assert.deepEqual(r.structured.skipped_row_types, { username: 3, filename: 1 });
});

test('defanged IPv4:Port endpoints keep the address and defanged URLs keep port and path', () => {
  const r = parseCsvIocSource(
    'Report,Type,Indicator (defanged)\nTA2,IPv4:Port,59[.]110[.]20[.]28[:]443\n' +
      'TA2,URL,hxxp[:]//34[.]24[.]224[.]181[:]8080/cf\nTA2,Filename,x217.sh\n'
  );
  assert.deepEqual(values(r), ['ip:59.110.20.28', 'url:http://34.24.224.181:8080/cf']);
});

test('a column with another qualifier is not an indicator column', () => {
  const r = parseCsvIocSource('Name,Indicator (count)\nalpha,12\nbeta,7\n');
  assert.equal(r.ok, false);
  assert.equal(r.code, 'unsupported_csv_schema');
});
