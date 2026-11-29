import test from 'node:test';
import assert from 'node:assert/strict';
import { addReportTag, removeReportTag, removeReportTagAssertion, loadReportTags } from './reportTags.js';

function fakeDb() {
  const tags = new Set();
  const assertions = new Set();
  return {
    tags,
    assertions,
    async query(sql, params) {
      const s = String(sql);
      if (s.includes('INSERT INTO threat_report_tags')) {
        const key = `${params[0]}:${params[1]}`;
        if (tags.has(key)) return { rowCount: 0, rows: [] };
        tags.add(key);
        return { rowCount: 1, rows: [] };
      }
      if (s.includes('INSERT INTO threat_report_tag_assertions')) {
        assertions.add(`${params[0]}:${params[1]}:${params[2]}`);
        return { rowCount: 1, rows: [] };
      }
      if (s.includes('DELETE FROM threat_report_tag_assertions') && s.includes('provenance')) {
        assertions.delete(`${params[0]}:${params[1]}:${params[2]}`);
        return { rowCount: 1, rows: [] };
      }
      if (s.includes('DELETE FROM threat_report_tag_assertions')) {
        for (const key of [...assertions]) {
          if (key.startsWith(`${params[0]}:${params[1]}:`)) assertions.delete(key);
        }
        return { rowCount: 1, rows: [] };
      }
      if (s.includes('DELETE FROM threat_report_tags')) {
        tags.delete(`${params[0]}:${params[1]}`);
        return { rowCount: 1, rows: [] };
      }
      if (s.includes('FROM threat_report_tag_assertions') && s.includes('SELECT provenance')) {
        const rows = [...assertions]
          .filter((key) => key.startsWith(`${params[0]}:${params[1]}:`))
          .map((key) => ({ provenance: key.split(':')[2] }));
        return { rowCount: rows.length, rows };
      }
      if (s.includes('FROM threat_report_tags rt')) {
        return { rowCount: 0, rows: [] };
      }
      if (s.includes('FROM threat_report_tag_assertions')) {
        return { rowCount: 0, rows: [] };
      }
      return { rowCount: 0, rows: [] };
    }
  };
}

test('AI and analyst assertions of the same tag both survive, and the effective row stays unique', async () => {
  const db = fakeDb();
  assert.equal(await addReportTag(db, 1, 9, 'ai'), true);
  assert.equal(await addReportTag(db, 1, 9, 'analyst'), false);
  assert.equal(db.tags.size, 1);
  assert.ok(db.assertions.has('1:9:ai'));
  assert.ok(db.assertions.has('1:9:analyst'));
});

test('removing one assertion keeps the effective tag while another assertion remains', async () => {
  const db = fakeDb();
  await addReportTag(db, 1, 9, 'ai');
  await addReportTag(db, 1, 9, 'analyst');
  const result = await removeReportTagAssertion(db, 1, 9, 'ai');
  assert.equal(result.effective, true);
  assert.ok(db.tags.has('1:9'));
  assert.equal(db.assertions.has('1:9:ai'), false);
  assert.ok(db.assertions.has('1:9:analyst'));
});

test('removing the last assertion removes the effective tag', async () => {
  const db = fakeDb();
  await addReportTag(db, 1, 9, 'analyst');
  const result = await removeReportTagAssertion(db, 1, 9, 'analyst');
  assert.equal(result.effective, false);
  assert.equal(db.tags.has('1:9'), false);
});

test('removing the tag removes every assertion', async () => {
  const db = fakeDb();
  await addReportTag(db, 1, 9, 'ai');
  await addReportTag(db, 1, 9, 'analyst');
  assert.equal(await removeReportTag(db, 1, 9), true);
  assert.equal(db.tags.size, 0);
  assert.equal(db.assertions.size, 0);
});

test('AI refresh does not delete an analyst assertion', async () => {
  const db = fakeDb();
  await addReportTag(db, 1, 9, 'analyst');
  await addReportTag(db, 1, 9, 'ai');
  assert.ok(db.assertions.has('1:9:analyst'));
  assert.ok(db.assertions.has('1:9:ai'));
});

test('loadReportTags tolerates a database without the assertion table', async () => {
  const db = {
    async query(sql) {
      if (String(sql).includes('FROM threat_report_tags rt')) {
        return { rows: [{ report_id: 1, id: 9, name: 'legacy', type: null }] };
      }
      const err = new Error('missing');
      err.code = '42P01';
      throw err;
    }
  };
  const tags = await loadReportTags(db, 1);
  assert.equal(tags[0].name, 'legacy');
});
