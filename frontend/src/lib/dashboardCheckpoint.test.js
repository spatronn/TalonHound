import test from 'node:test';
import assert from 'node:assert/strict';
import { catchupStorageKey, readCatchup, writeCatchup } from './dashboardCheckpoint.js';

function memoryStorage(initial = {}) {
  const data = { ...initial };
  return {
    getItem: (key) => (Object.prototype.hasOwnProperty.call(data, key) ? data[key] : null),
    setItem: (key, value) => { data[key] = String(value); }
  };
}

test('catch-up keys do not collide across users or origins', () => {
  const a = catchupStorageKey('https://th.example', 1);
  const b = catchupStorageKey('https://th.example', 2);
  const c = catchupStorageKey('https://other.example', 1);
  assert.notEqual(a, b);
  assert.notEqual(a, c);
});

test('first visit, invalid, and future checkpoints are not treated as reviewed', () => {
  const key = catchupStorageKey('https://th.example', 7);
  const now = Date.parse('2026-11-29T12:00:00.000Z');
  assert.equal(readCatchup(memoryStorage(), key, now).status, 'absent');
  assert.equal(readCatchup(memoryStorage({ [key]: 'not-a-date' }), key, now).status, 'invalid');
  assert.equal(readCatchup(memoryStorage({ [key]: '2999-01-01T00:00:00.000Z' }), key, now).status, 'future');
  assert.equal(readCatchup(null, key, now).status, 'unavailable');
});

test('mark caught up stores the supplied data boundary and does not move on read', () => {
  const key = catchupStorageKey('https://th.example', 7);
  const storage = memoryStorage();
  const boundary = '2026-11-29T12:00:00.000Z';
  assert.equal(writeCatchup(storage, key, boundary).ok, true);
  assert.equal(readCatchup(storage, key, Date.parse('2026-11-29T13:00:00.000Z')).at, boundary);
  assert.equal(readCatchup(storage, key, Date.parse('2026-11-29T18:00:00.000Z')).at, boundary);
});
