import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import express from 'express';
import {
  REDACTED, clearRegisteredSecrets, installConsoleRedaction, isSensitiveKey, redactForLog, redactKnownSecrets,
  redactLogText, redactSecretText, registerEnvironmentSecrets, registerSecret, registerSecretsFrom,
  registerStoredSecrets, secretResponseGuard
} from './secretRedaction.js';
import { redactSensitive } from './auditRedaction.js';
import { logStructured } from './appLogger.js';

// Synthetic, generated per run. A provider key has the shape of a SHA-256.
const KEY = crypto.randomBytes(32).toString('hex');
const PASSWORD = `p4ss-${crypto.randomBytes(8).toString('hex')}`;
test.beforeEach(() => clearRegisteredSecrets());
const clean = (value, ...secrets) => {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  for (const s of secrets) assert.equal(text.includes(s), false, 'secret left in output');
  return text;
};

test('secret key names are recognised in every spelling; look-alikes are not', () => {
  for (const k of ['auth_key', 'authKey', 'X-OTX-API-KEY', 'client_secret', 'clientSecret', 'access_token', 'Authorization',
    'proxy-authorization', 'DB_PASSWORD', 'credentials', 'header_value', 'password_hash', 'DATABASE_URL', 'Set-Cookie', 'apiKey']) {
    assert.equal(isSensitiveKey(k), true, k);
  }
  for (const k of ['feed_key', 'key', 'api_key_id', 'api_key_configured', 'max_tokens', 'token_count', 'first_token_timeout_ms',
    'next_page_token', 'credential_type', 'integration_key', 'author', 'secretary', 'auth_type']) {
    assert.equal(isSensitiveKey(k), false, k);
  }
});

test('a whole provider row serialised under an unrelated name still loses its key', async () => {
  const row = { key: 'alienvault-otx', credentials: { auth_key: KEY } };
  await registerStoredSecrets({ query: async (sql) => ({ rows: /integration_feeds/.test(sql) ? [row] : [] }) });
  clean(redactKnownSecrets(JSON.stringify({ preview: JSON.stringify(row) })), KEY);
  // The same shape of value that is not a secret (an indicator) stays.
  const sha256 = crypto.createHash('sha256').update('sample').digest('hex');
  assert.equal(redactKnownSecrets(sha256), sha256);
  assert.equal(redactLogText(`matched ${sha256}`), `matched ${sha256}`);
});

test('a missing table does not stop the other credentials from being registered', async () => {
  await registerStoredSecrets({ query: async (sql) => {
    if (/integration_feeds/.test(sql)) throw Object.assign(new Error('relation does not exist'), { code: '42P01' });
    return { rows: [{ api_key: KEY, config: { nested: { client_secret: PASSWORD } } }] };
  } });
  clean(redactKnownSecrets(`${KEY} ${PASSWORD}`), KEY, PASSWORD);
});

test('environment and basic-auth secrets are known values; ordinary words are refused', () => {
  registerEnvironmentSecrets({ DB_PASSWORD: PASSWORD, REDIS_URL: `redis://:${KEY}@redis:6379`, DB_USER: 'talonhound', LOG_LEVEL: 'information1' });
  registerSecretsFrom({ auth_type: 'basic_auth', username: 'svc', password: PASSWORD });
  clean(redactKnownSecrets(`${PASSWORD} ${KEY} ${Buffer.from(`svc:${PASSWORD}`).toString('base64')}`), PASSWORD, KEY, Buffer.from(`svc:${PASSWORD}`).toString('base64'));
  assert.equal(redactKnownSecrets('talonhound information1'), 'talonhound information1');
  for (const weak of ['malware', 'indicator', '12345678', 'a1', '', null, 42]) assert.equal(registerSecret(weak), false);
});

test('log text: headers, assignments, query parameters, connection strings and tokens without registration', () => {
  for (const line of [
    `Authorization: Bearer ${KEY}`, `{"authorization":"Basic ${KEY}"}`, `curl -H 'X-OTX-API-KEY: ${KEY}' https://api.example`,
    `{\\"auth_key\\":\\"${KEY}\\"}`, `GET https://feed.example/v1?limit=5&apikey=${KEY}&page=2 failed`, `password=${PASSWORD} host=db`,
    `postgres://talonhound:${PASSWORD}@db:5432/talonhound`, `https://user:${PASSWORD}@feed.example/list.txt`,
    `client_secret: ${KEY}`, `-----BEGIN PRIVATE KEY-----\n${KEY}\n-----END PRIVATE KEY-----`
  ]) assert.ok(clean(redactLogText(line), KEY, PASSWORD).includes(REDACTED), line.replace(KEY, 'K').replace(PASSWORD, 'P'));
  assert.ok(redactLogText(`GET https://feed.example/v1?limit=5&apikey=${KEY}&page=2`).includes('limit=5'));
  for (const plain of ['AlienVault OTX API key is missing.', 'token: missing', 'chunk 4/9 done, tokens=1200', 'https://evil.example/a?id=5',
    'basic authentication required', 'Unexpected token: }']) assert.equal(redactLogText(plain), plain);
});

test('audit text keeps indicator URLs but not credentials', () => {
  const ioc = 'http://evil.example/gate.php?token=abc123&key=77';
  assert.equal(redactSecretText(ioc), ioc);
  clean(redactSecretText(`failed: Authorization: Bearer ${KEY}`), KEY);
});

test('nested objects, errors with request headers, buffers and cycles', () => {
  const err = Object.assign(new Error(`401 for https://api.example/?api_key=${KEY}`), {
    code: 'E401', config: { headers: { 'X-OTX-API-KEY': KEY, Accept: 'json' }, auth: { username: 'svc', password: PASSWORD } },
    request: { _header: `GET / HTTP/1.1\r\nAuthorization: Bearer ${KEY}\r\n` }
  });
  err.self = err;
  err.cause = new Error(`password=${PASSWORD}`);
  const out = redactForLog({ err, raw: Buffer.from(KEY), auth_key: true, retries: 3, at: new Date(0) });
  clean(out, KEY, PASSWORD);
  assert.deepEqual([out.err.code, out.err.config.headers.Accept, out.err.self, out.auth_key, out.retries], ['E401', 'json', '[Circular]', true, 3]);
  assert.equal(JSON.parse(JSON.stringify(out)).at, '1970-01-01T00:00:00.000Z');
});

test('structured logger and console emit no secret', () => {
  registerSecret(KEY);
  const lines = [];
  const original = console.error;
  console.error = (l) => lines.push(l);
  try {
    logStructured('itest', 'error', `failed with ${KEY}`, { feed: { credentials: { auth_key: KEY } }, detail: `k ${KEY}`, code: 'X' });
  } finally {
    console.error = original;
  }
  const sink = {};
  for (const m of ['debug', 'log', 'info', 'warn', 'error', 'trace']) sink[m] = (...a) => lines.push(a.map((x) => (typeof x === 'string' ? x : JSON.stringify(x))).join(' '));
  installConsoleRedaction(sink);
  installConsoleRedaction(sink);
  sink.error('[scheduler] sync failed', Object.assign(new Error(`bad ${KEY}`), { headers: { authorization: KEY } }));
  sink.log('row', { credentials: { auth_key: KEY } }, 5);
  assert.equal(lines.length, 3);
  clean(lines.join('\n'), KEY);
  assert.equal(JSON.parse(lines[0]).code, 'X');
  assert.match(lines[1], /^\[scheduler\] sync failed Error: bad \[REDACTED\]\n\s+at /);
});

test('audit objects: widened key names, flags kept, a secret inside a string value removed', () => {
  registerSecret(KEY);
  const out = redactSensitive({ auth_key: 'v-1', clientSecret: 'v-2', auth_key_configured: true, access_token: false, note: `was ${KEY}`,
    long: `${'x'.repeat(3990)}${KEY}` });
  assert.deepEqual([out.auth_key, out.clientSecret, out.auth_key_configured, out.access_token, out.note], [REDACTED, REDACTED, true, false, `was ${REDACTED}`]);
  clean(out, KEY, KEY.slice(0, 10));
});

test('HTTP responses: a registered secret is removed from json, text and error bodies; the request still used it', async () => {
  registerSecret(KEY);
  const app = express();
  app.use(secretResponseGuard);
  const used = [];
  app.get('/feed', (_q, res) => { used.push(KEY); res.json({ row: { credentials: { auth_key: KEY } }, pad: 'x'.repeat(2000), hash: 'a'.repeat(64) }); });
  app.get('/fail', (_q, res) => res.status(500).json({ detail: `invalid header ${KEY}` }));
  app.get('/text', (_q, res) => res.send(`k=${KEY}`));
  const server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
  try {
    for (const path of ['/feed', '/fail', '/text']) {
      const res = await fetch(`http://127.0.0.1:${server.address().port}${path}`);
      const body = await res.text();
      assert.ok(clean(body, KEY).includes(REDACTED), path);
      assert.equal(Number(res.headers.get('content-length')), Buffer.byteLength(body));
      if (path === '/feed') assert.equal(JSON.parse(body).hash, 'a'.repeat(64));
    }
  } finally {
    await new Promise((r) => { server.close(r); });
  }
  assert.deepEqual(used, [KEY]);
});
