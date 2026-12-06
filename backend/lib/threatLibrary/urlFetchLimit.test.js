import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { fetchFeedUrl } from '../customThreatFeedFetch.js';
import { URL_FETCH_DEFAULT_MAX_BYTES, URL_FETCH_MAX_BYTES } from './constants.js';

/** Previous production cap that rejected the GreyNoise event pages. */
const PREVIOUS_URL_FETCH_MAX_BYTES = 8_388_608;
/** Bytes observed for the live PHP2SHELL and N-able event pages. */
const GREYNOISE_PHP2SHELL_BYTES = 13_215_119;
const GREYNOISE_NABLE_BYTES = 13_866_928;

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function close(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

test('Threat Library URL default covers GreyNoise event pages and stays bounded', () => {
  assert.equal(URL_FETCH_DEFAULT_MAX_BYTES, 20_971_520);
  assert.ok(URL_FETCH_DEFAULT_MAX_BYTES > PREVIOUS_URL_FETCH_MAX_BYTES);
  assert.ok(URL_FETCH_DEFAULT_MAX_BYTES >= GREYNOISE_PHP2SHELL_BYTES);
  assert.ok(URL_FETCH_DEFAULT_MAX_BYTES >= GREYNOISE_NABLE_BYTES);
  assert.ok(URL_FETCH_DEFAULT_MAX_BYTES <= 25_165_824);
  if (!process.env.THREAT_LIBRARY_URL_MAX_BYTES) {
    assert.equal(URL_FETCH_MAX_BYTES, URL_FETCH_DEFAULT_MAX_BYTES);
  }
});

test('fetchFeedUrl keeps a body larger than the old 8 MiB cap', async () => {
  const size = PREVIOUS_URL_FETCH_MAX_BYTES + 1;
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html', 'Content-Length': String(size) });
    res.end(Buffer.alloc(size, 0x61));
  });
  const port = await listen(server);
  try {
    const result = await fetchFeedUrl(`http://ti.example.com:${port}/event`, {
      lookup: async () => [{ address: '127.0.0.1', family: 4 }],
      isForbiddenAddress: () => false,
      maxBytes: URL_FETCH_DEFAULT_MAX_BYTES,
      timeoutMs: 15000
    });
    assert.equal(result.fetchedBytes, size);
    assert.equal(result.httpStatus, 200);
  } finally {
    await close(server);
  }
});

test('fetchFeedUrl still rejects a body above the Threat Library URL cap', async () => {
  const size = URL_FETCH_DEFAULT_MAX_BYTES + 1;
  const chunk = Buffer.alloc(1024 * 1024, 0x62);
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    let sent = 0;
    const write = () => {
      while (sent < size) {
        const remaining = size - sent;
        const piece = remaining >= chunk.length ? chunk : chunk.subarray(0, remaining);
        sent += piece.length;
        if (!res.write(piece)) {
          res.once('drain', write);
          return;
        }
      }
      res.end();
    };
    write();
  });
  const port = await listen(server);
  try {
    await assert.rejects(
      () => fetchFeedUrl(`http://ti.example.com:${port}/too-big`, {
        lookup: async () => [{ address: '127.0.0.1', family: 4 }],
        isForbiddenAddress: () => false,
        maxBytes: URL_FETCH_DEFAULT_MAX_BYTES,
        timeoutMs: 20000
      }),
      (err) => err.code === 'response_too_large'
    );
  } finally {
    await close(server);
  }
});
