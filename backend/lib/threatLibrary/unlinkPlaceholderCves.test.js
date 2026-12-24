import test from 'node:test';
import assert from 'node:assert/strict';
import { unlinkPlaceholderCves } from '../../scripts/threat-library-report-maintenance.js';
import { isCvePlaceholderName } from './vulnerabilityGrounding.js';

test('only CVE placeholders are recognised', () => {
  for (const n of ['CVE-2026-XXXXX', 'CVE-2023-XXXXXX', 'CVE-2026-XXXXX (Power BI)', 'CVE-YYYY-NNNN']) assert.equal(isCvePlaceholderName(n), true, n);
  for (const n of ['CVE-2026-1234', 'CVE-2024-3094 (XZ)', 'XXXX Stealer', '', null]) assert.equal(isCvePlaceholderName(n), false, String(n));
});

function fakePool({ active = [] } = {}) {
  const sql = [];
  const query = async (text, params) => {
    sql.push({ text, params });
    if (/FROM threat_report_entities re/.test(text)) {
      return { rows: [
        { entity_id: 5, entity_type: 'vulnerability', name: 'CVE-2026-XXXXX' },
        { entity_id: 6, entity_type: 'vulnerability', name: 'CVE-2026-1234' }
      ] };
    }
    if (/FROM threat_library_jobs/.test(text)) return { rows: active };
    if (/^\s*DELETE/.test(text)) return { rows: [], rowCount: /threat_report_entities/.test(text) ? 1 : 0 };
    if (/threat_reports/.test(text)) return { rows: [{ id: 9, public_id: 'r', title: 'T' }] };
    return { rows: [] };
  };
  return { sql, query, connect: async () => ({ query, release() {} }) };
}
const events = [];
const auditService = { auditLogInTransaction: async (_c, e) => { events.push(e); } };
const writes = (pool) => pool.sql.filter((q) => /^\s*(DELETE|UPDATE|INSERT)/.test(q.text));

test('dry run and missing reason write nothing', async () => {
  const pool = fakePool();
  const dry = await unlinkPlaceholderCves(pool, { report: 'r' }, { auditService });
  assert.deepEqual([dry.action, dry.entities.map((e) => e.entity_id)], ['would_unlink', [5]]);
  assert.equal((await unlinkPlaceholderCves(pool, { report: 'r', apply: true }, { auditService })).code, 'reason_required');
  assert.equal(writes(pool).length, 0);
});

test('apply unlinks only the placeholder, audited; a running job refuses', async () => {
  const busy = fakePool({ active: [{ id: 1 }] });
  assert.equal((await unlinkPlaceholderCves(busy, { report: 'r', apply: true, explicitReason: 'x' }, { auditService })).code, 'analysis_already_running');
  assert.equal(writes(busy).length, 0);
  assert.equal(events.length, 0);

  const pool = fakePool();
  const done = await unlinkPlaceholderCves(pool, { report: 'r', apply: true, explicitReason: 'placeholder' }, { auditService });
  assert.deepEqual([done.action, done.links_removed], ['unlinked', 1]);
  assert.ok(writes(pool).every((q) => /DELETE FROM threat_(report_entities|relationships)/.test(q.text)));
  assert.ok(writes(pool).every((q) => assert.deepEqual(q.params, [9, [5]]) === undefined));
  assert.equal(events[0].action, 'threat_library.entity_links.removed');
  assert.equal(events[0].metadata.reason, 'placeholder');
});
