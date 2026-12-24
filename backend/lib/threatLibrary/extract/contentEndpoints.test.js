/**
 * Articles behind a JavaScript application page (cert.gov.ua reports
 * 36211-36216, 36244, 36245 failed with `article_not_found`): the article is
 * read from the publisher's own public endpoint, and only the requested one.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { fetchFeedUrl } from '../../customThreatFeedFetch.js';
import { extractReportCandidates } from '../extractionStages.js';
import { isReportIndicatorMember } from '../indicatorMembership.js';
import { resolvePipelineFailureStage } from '../pipeline.js';
import { ingestUrlToCanonicalDocument, reextractStoredHtmlDocument } from '../urlIngest.js';
import { CONTENT_ENDPOINT_MAX_ATTEMPTS, buildArticleHtml, fetchContentEndpointArticle, resolveContentEndpoint } from './contentEndpoints.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const ARTICLE = JSON.parse(fs.readFileSync(path.join(here, 'fixtures', 'content-endpoint-article.json'), 'utf8'));
const SHELL =
  '<!doctype html><html lang="uk"><head><meta charset="utf-8"><title>CERT-UA</title><base href="/"></head><body><app-root></app-root>' +
  Array.from({ length: 9 }, (_, i) => `<script src="/chunk-${i}.js" type="module"></script>`).join('') +
  '</body></html>';
const STATIC_PAGE =
  '<!doctype html><html lang="en"><head><title>Static report</title></head><body><article><h1>Static report</h1>' +
  '<p>The operators deliver a loader through phishing messages and keep access with a scheduled task on every host.</p>'.repeat(8) +
  '<h2>Indicators of Compromise</h2><ul><li>static-evil[.]top</li></ul></article></body></html>';

const loopback = { lookup: async () => [{ address: '127.0.0.1', family: 4 }], isForbiddenAddress: () => false };
const noSleep = { sleep: async () => {} };
const json = (res, body, status = 200) => {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(typeof body === 'string' ? body : JSON.stringify(body));
};

/** Loopback publisher: shell on every page, `api` answers the endpoint. */
async function withSite({ page = SHELL, pageStatus = 200, pageHeaders = {}, api = (_q, res) => json(res, ARTICLE) }, run) {
  const calls = [];
  const server = http.createServer((req, res) => {
    if (req.url.startsWith('/api/')) {
      calls.push({ url: req.url, accept: req.headers.accept });
      return api(req, res, calls.length);
    }
    res.writeHead(pageStatus, { 'Content-Type': 'text/html', ...pageHeaders });
    return res.end(page);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    return await run({ calls, url: (p = '/article/6310001', host = 'cert.gov.ua') => `http://${host}:${port}${p}` });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}
const ingest = (url, extra = {}) =>
  ingestUrlToCanonicalDocument(url, { timeoutMs: 5000, fetchDeps: loopback, contentEndpoint: noSleep, ...extra });
const rejection = async (promise) => {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  throw new assert.AssertionError({ message: 'expected a rejection' });
};

test('a JavaScript shell is read through the publisher endpoint: title, date, publisher, sections and evidence', async () => {
  await withSite({}, async ({ url, calls }) => {
    const r = await ingest(url());
    assert.equal(calls.length, 1);
    assert.deepEqual(calls[0], { url: '/api/articles/byId?id=6310001', accept: 'application/json' });
    assert.equal(r.document.title, ARTICLE.title);
    assert.match(r.bodyText, /<meta name="publish_date" content="2026-07-15">/);
    assert.match(r.bodyText, /og:site_name" content="CERT-UA"/);
    assert.doesNotMatch(r.bodyText, /base64|evil-script-only/);

    const { fallback } = r.extraction;
    assert.equal(fallback.outcome, 'article_extracted');
    assert.equal(fallback.article_id, '6310001');
    assert.equal(fallback.inline_images_omitted, 1);
    assert.match(fallback.response_sha256, /^[0-9a-f]{64}$/);

    const report = { source_type: 'url', source_url: url(), title: ARTICLE.title, published_at: '2026-07-15' };
    const { candidates } = extractReportCandidates(report, r.document);
    const members = candidates.filter(isReportIndicatorMember).map((c) => `${c.candidate_type} ${c.normalized_value}`);
    for (const expected of [
      'md5 0cc175b9c0f1b6a831c399e269772661',
      'sha256 2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae',
      'md5 92eb5ffee6ae2fec3ad71c777531578f',
      'sha256 fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9',
      'ip 203.0.113.61',
      'domain update.evil-portal.top',
      'domain evil-portal.top',
      'url https://update.evil-portal.top/files/update.exe',
      'url ws://203.0.113.61:8080/api/v1/remote'
    ]) assert.ok(members.includes(expected), `missing ${expected}: ${members.join(', ')}`);
    assert.equal(members.some((m) => /storage-service|registrar-service/.test(m)), false, 'legitimate resource / registrar');
  });
});

test('the retained article HTML re-extracts to the same document without a network fetch', async () => {
  await withSite({}, async ({ url }) => {
    const r = await ingest(url());
    const again = reextractStoredHtmlDocument(r.bodyText, { url: url(), finalUrl: url() });
    assert.deepEqual(again.document.blocks.map((b) => b.text), r.document.blocks.map((b) => b.text));
  });
});

test('another article returned with HTTP 200 is retried and never imported', async () => {
  const other = { ...ARTICLE, id: 6310002, title: 'Інша стаття' };
  await withSite({ api: (_q, res, n) => json(res, n < 3 ? other : ARTICLE) }, async ({ url, calls }) => {
    const r = await ingest(url());
    assert.equal(r.document.title, ARTICLE.title);
    assert.equal(r.extraction.fallback.attempts, 3);
    assert.equal(calls.length, 3);
  });
  await withSite({ api: (_q, res) => json(res, other) }, async ({ url, calls }) => {
    const err = await rejection(ingest(url()));
    assert.equal(err.code, 'content_endpoint_mismatch');
    assert.equal(err.extraction.fallback.outcome, 'different_article_returned');
    assert.equal(err.extraction.fallback.retryable, true);
    assert.equal(calls.length, CONTENT_ENDPOINT_MAX_ATTEMPTS);
    assert.equal(resolvePipelineFailureStage(err), 'fetching');
  });
});

test('parallel imports of one publisher never overlap at the endpoint', async () => {
  let active = 0;
  let peak = 0;
  const api = (req, res) => {
    active += 1;
    peak = Math.max(peak, active);
    setTimeout(() => {
      active -= 1;
      json(res, { ...ARTICLE, id: Number(new URL(req.url, 'http://x').searchParams.get('id')) });
    }, 25);
  };
  await withSite({ api }, async ({ url }) => {
    const ids = ['6310001', '6310002', '6310003'];
    const results = await Promise.all(ids.map((id) => ingest(url(`/article/${id}`))));
    assert.deepEqual(results.map((r) => r.extraction.fallback.article_id), ids);
  });
  assert.equal(peak, 1);
});

test('endpoint failures are typed: missing article, refusal, server error, changed format', async () => {
  const cases = [
    [(_q, res) => json(res, { status: { code: 409, message: 'Article not found' } }), 'article_not_found', 'article_missing', false, 1],
    [(_q, res) => json(res, {}, 403), 'content_endpoint_failed', 'http_403', false, 1],
    [(_q, res) => json(res, {}, 503), 'content_endpoint_failed', 'http_503', true, CONTENT_ENDPOINT_MAX_ATTEMPTS],
    [(_q, res) => json(res, '<xml/>'), 'content_endpoint_failed', 'unexpected_format', false, 1],
    [(_q, res) => json(res, { id: 6310001, title: 'x' }), 'content_endpoint_failed', 'unexpected_format', false, 1]
  ];
  for (const [api, code, outcome, retryable, attempts] of cases) {
    await withSite({ api }, async ({ url, calls }) => {
      const err = await rejection(ingest(url()));
      assert.equal(err.code, code, outcome);
      assert.equal(err.extraction.fallback.outcome, outcome);
      assert.equal(err.extraction.fallback.retryable, retryable, outcome);
      assert.equal(calls.length, attempts, outcome);
    });
  }
});

test('the endpoint is reached only inside the SSRF policy: no redirect is followed, a private address is refused', async () => {
  await withSite(
    { api: (_q, res) => { res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data' }); res.end(); } },
    async ({ url, calls }) => {
      const err = await rejection(ingest(url()));
      assert.equal(err.code, 'content_endpoint_failed');
      assert.match(err.extraction.fallback.outcome, /^redirect_/);
      assert.equal(calls.length, 1);
    }
  );
  await withSite({}, async ({ url, calls }) => {
    let lookups = 0;
    const rebinding = {
      lookup: async () => [{ address: (lookups += 1) === 1 ? '127.0.0.1' : '10.0.0.5', family: 4 }],
      isForbiddenAddress: (address) => address.startsWith('10.')
    };
    const err = await rejection(ingest(url(), { fetchDeps: rebinding }));
    assert.equal(err.code, 'content_endpoint_failed');
    assert.equal(calls.length, 0, 'no request left for the private address');
  });
});

test('a response over the size cap is refused once, not retried', async () => {
  await withSite({}, async ({ url, calls }) => {
    const err = await rejection(fetchContentEndpointArticle(resolveContentEndpoint(url()), {
      timeoutMs: 5000, maxBytes: 200, ...noSleep, fetchUrl: (u, o) => fetchFeedUrl(u, { ...o, ...loopback })
    }));
    assert.equal(err.code, 'content_endpoint_failed');
    assert.equal(err.fallback.outcome, 'response_too_large');
    assert.equal(calls.length, 1);
  });
});

test('only a listed host and article path resolves to an endpoint', () => {
  assert.equal(resolveContentEndpoint('https://cert.gov.ua/article/6318437').url, 'https://cert.gov.ua/api/articles/byId?id=6318437');
  assert.equal(resolveContentEndpoint('https://cert.gov.ua/article/6318437/?utm=1').articleId, '6318437');
  for (const url of [
    'https://cert.gov.ua/articles',
    'https://cert.gov.ua/article/6318437x',
    'https://cert.gov.ua/article/1/../../api',
    'https://cert.gov.ua.evil.example/article/6318437',
    'https://evil.example/article/6318437',
    'not a url'
  ]) assert.equal(resolveContentEndpoint(url), null, url);
});

test('a shell of an unsupported site fails clearly and records that no fallback applied', async () => {
  await withSite({}, async ({ url, calls }) => {
    const err = await rejection(ingest(url('/article/6310001', 'spa.example.com')));
    assert.equal(err.code, 'article_not_found');
    assert.match(err.message, /JavaScript application/);
    assert.deepEqual(err.extraction.fallback, {
      type: 'content_endpoint', attempted: false, outcome: 'no_supported_content_endpoint', retryable: false
    });
    assert.equal(calls.length, 0);
    assert.equal(resolvePipelineFailureStage(err), 'extracting');
  });
});

test('a static article never calls the endpoint, even on a listed host', async () => {
  await withSite({ page: STATIC_PAGE }, async ({ url, calls }) => {
    const r = await ingest(url());
    assert.equal(r.document.title, 'Static report');
    assert.equal(r.extraction.fallback, undefined);
    assert.equal(r.bodyText, STATIC_PAGE);
    assert.equal(calls.length, 0);
  });
});

test('an HTTP error page never triggers the endpoint', async () => {
  await withSite({ pageStatus: 404 }, async ({ url, calls }) => {
    await rejection(ingest(url()));
    assert.equal(calls.length, 0);
  });
});

test('a bodyless bot challenge is an access restriction, not an empty document', async () => {
  await withSite({ page: '', pageStatus: 202, pageHeaders: { 'x-amzn-waf-action': 'challenge' } }, async ({ url, calls }) => {
    const err = await rejection(ingest(url('/blog/report', 'blog.example.com')));
    assert.equal(err.code, 'source_verification_required');
    assert.equal(err.fetchMeta.challenge, 'challenge');
    assert.equal(calls.length, 0);
  });
});

test('a connection failure of the source belongs to the fetching stage', async () => {
  const server = http.createServer((req) => req.socket.destroy());
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const err = await rejection(ingest(`http://down.example.com:${server.address().port}/report`));
    assert.equal(resolvePipelineFailureStage(err), 'fetching');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('the default Accept header of other fetches is unchanged', async () => {
  let accept = null;
  const server = http.createServer((req, res) => { accept = req.headers.accept; res.end('ok'); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const r = await fetchFeedUrl(`http://x.example.com:${server.address().port}/`, { ...loopback, timeoutMs: 5000 });
    assert.notEqual(accept, 'application/json');
    assert.equal(r.challenge, null);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('publisher text in the built document head is escaped', () => {
  const { html } = buildArticleHtml(
    { title: '</title><script>x</script>"', bodyHtml: '<p>b</p>', published: null, language: null, siteName: 'A"B' },
    'p'
  );
  assert.doesNotMatch(html, /<script>/);
  assert.match(html, /content="A&(?:quot|#34);B"/);
});
