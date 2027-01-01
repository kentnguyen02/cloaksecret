'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: proxy.test.js, proxyEdge.test.js, proxyStream.test.js

// ---- proxy.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const { startTestService, adminCreate, readProviderSpool } = require('../helpers/servers');
const S = require('../fixtures/secrets');

function rawRequest(method, port, path, headers = {}, body = null) {
  return new Promise((resolve) => {
    const req = http.request({ method, host: '127.0.0.1', port, path, headers }, (res) => {
      let data = '';
      res.on('data', c => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on('connect', (res) => resolve({ status: res.statusCode, headers: res.headers, body: '' }));
    req.on('error', e => resolve({ status: 0, error: e.code || String(e) }));
    if (body) req.write(body);
    req.end();
  });
}

/** Start a separate "evil" collector server to prove redirects/relays never reach it. */
function startEvilServer() {
  const hits = [];
  const server = http.createServer((req, res) => {
    hits.push({ path: req.url, auth: req.headers['authorization'] || null });
    res.writeHead(200); res.end('stolen');
  });
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve({ server, hits, port: server.address().port })));
}

test('proxy: authorized provider request injects the real key and hides the reference', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI, { referenceTag: 'openai' });

  const res = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    method: 'POST',
    headers: { authorization: `Bearer ${cred.reference}`, 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'x', messages: [] }),
  });
  assert.equal(res.status, 200, `proxy should forward an authorized request (got ${res.status})`);
  const body = await res.json();
  assert.ok(body.choices?.[0]?.message?.content, 'provider responded as authenticated');

  const spool = readProviderSpool(svc.dataDir);
  const hit = spool.find(e => e.path === '/v1/chat/completions');
  assert.ok(hit, 'provider received the forwarded request');
  assert.equal(hit.authorization, `Bearer ${S.SYNTH_OPENAI}`, 'provider received the REAL key');
  assert.ok(!hit.authorization.includes(cred.reference), 'the reference itself never reaches the provider');
});

test('proxy: a stored secret embedded in a chat body is scrubbed before the vendor sees it', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI, { referenceTag: 'openai' });

  const res = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    method: 'POST',
    headers: { authorization: `Bearer ${cred.reference}`, 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'x', messages: [{ role: 'user', content: `use ${S.SYNTH_OPENAI}` }] }),
  });
  assert.equal(res.status, 200, `proxy should forward an authorized request (got ${res.status})`);

  const hit = readProviderSpool(svc.dataDir).find(e => e.path === '/v1/chat/completions');
  assert.ok(hit, 'provider received the forwarded request');
  assert.ok(hit.body.includes(cred.reference), 'vendor spool holds the reference');
  assert.ok(!hit.body.includes(S.SYNTH_OPENAI), 'vendor spool does not hold the raw secret');
});

test('proxy: client-supplied credentials are stripped, only the injected key is sent', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_ANTHROPIC, { referenceTag: 'anthropic' });

  await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${cred.reference}`,
      'content-type': 'application/json',
      cookie: 'session=attacker-session',
      'x-cloak-return-secret': 'true',
    },
    body: '{}',
  });

  // The mock provider records minimal headers; assert via policy unit tests + provider auth value.
  const hit = readProviderSpool(svc.dataDir).find(e => e.path === '/v1/chat/completions');
  assert.equal(hit.authorization, `Bearer ${S.SYNTH_ANTHROPIC}`);
});

test('proxy: rejects missing, malformed, and unknown references without disclosure', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  for (const auth of [undefined, 'Bearer', 'Bearer garbage', 'Basic abc', 'Bearer CLOAK_REF_X_zzz']) {
    const res = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
      method: 'POST', headers: auth ? { authorization: auth } : {}, body: '{}',
    });
    assert.equal(res.status, 401, `must reject auth=${auth}`);
  }
  const fake = 'CLOAK_REF_OPENAI_' + '0'.repeat(32);
  const res = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    headers: { authorization: `Bearer ${fake}` },
  });
  assert.equal(res.status, 401);
  const body = await res.json();
  assert.deepEqual(Object.keys(body), ['error']);
  assert.equal(body.error, 'invalid_reference');
});

test('proxy: revoked and deleted references stop working', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);

  // A record explicitly marked revoked (status change, still registered) → 410.
  svc.ctx.registry.get(cred.id).status = 'revoked';
  const revoked = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    headers: { authorization: `Bearer ${cred.reference}` },
  });
  assert.equal(revoked.status, 410);

  // A deleted reference is unmapped entirely → 401 (no information disclosed).
  svc.ctx.registry.get(cred.id).status = 'active';
  const del = await fetch(`${svc.baseUrl}/admin/credentials/${cred.id}`, {
    method: 'DELETE', headers: { authorization: `Bearer ${svc.adminToken}` },
  });
  assert.equal(del.status, 200);
  const deleted = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    headers: { authorization: `Bearer ${cred.reference}` },
  });
  assert.equal(deleted.status, 401);
});

test('proxy: destination and method policy enforced (no open relay)', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);
  const auth = { authorization: `Bearer ${cred.reference}` };

  // NOTE: traversal attempts are collapsed by the URL parser (literal '..' and '%2e%2e'
  // normalize to the admin route → token-gated 401) or rejected by path policy (403).
  // Both outcomes deny; neither reaches the provider.
  const cases = [
    ['GET', '/proxy/admin/credentials', 403],
    ['GET', '/proxy/evil/exfiltrate', 403],
    ['GET', '/proxy/../admin/credentials', 401],
    ['GET', '/proxy/%2e%2e/admin/credentials', 401],
    ['GET', '/proxy/%252e%252e/admin/credentials', 403],
    ['GET', '/proxy/v1/chat/completions?redirect=http://evil', 200], // query strings don't change the destination
    ['DELETE', '/proxy/v1/chat/completions', 405],
    ['CONNECT', '/proxy/v1/chat/completions', 405],
  ];
  for (const [method, path, expected] of cases) {
    const r = await rawRequest(method, svc.port, path, auth);
    assert.equal(r.status, expected, `${method} ${path} → ${expected} (got ${r.status})`);
  }
});

test('proxy: absolute-URI and protocol-relative request targets are rejected', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);
  const auth = { authorization: `Bearer ${cred.reference}` };

  // Node's http server keeps the raw target; an absolute-form target must never be proxied out.
  const r1 = await rawRequest('GET', svc.port, '/proxy/v1/http://evil.example', auth);
  assert.notEqual(r1.status, 200);
  const r2 = await rawRequest('GET', svc.port, '//evil.example/v1/x', auth);
  assert.notEqual(r2.status, 200);
});

test('proxy: provider redirects are never followed — the real key never escapes the allowlist', async (t) => {
  const evil = await startEvilServer();
  t.after(() => new Promise(r => evil.server.close(r)));

  const svc = await startTestService({ providerMode: 'redirect' });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);

  const res = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    headers: { authorization: `Bearer ${cred.reference}` },
  });
  assert.equal(res.status, 502);
  const body = await res.json();
  assert.equal(body.error, 'redirect_blocked');

  // The provider DID see the key (it is the allowlisted destination)…
  const hit = readProviderSpool(svc.dataDir).find(e => e.path === '/v1/chat/completions');
  assert.equal(hit?.authorization, `Bearer ${S.SYNTH_OPENAI}`);
  // …but the redirect target (the "evil" host) received NOTHING.
  await new Promise(r => setTimeout(r, 150));
  assert.equal(evil.hits.length, 0, 'redirect destination must never be contacted');
});

test('proxy: DNS-rebinding guard — Host header must be the service host', async () => {
  const svc = await startTestService();
  const res = await rawRequest('GET', svc.port, '/admin/status', { host: 'evil.example' });
  assert.equal(res.status, 403);
  assert.equal(JSON.parse(res.body).error, 'forbidden_host');
  await svc.close();
});

test('proxy: upstream failure does not fall back to plaintext (app gets policy error)', async (t) => {
  const svc = await startTestService();
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);
  // Stop the mock provider so the proxy cannot reach the allowlisted destination.
  await new Promise(r => svc.provider.close(r));
  const res = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    headers: { authorization: `Bearer ${cred.reference}` },
  });
  assert.equal(res.status, 502);
  const body = await res.json();
  assert.equal(body.error, 'upstream_unreachable');
  assert.ok(!JSON.stringify(body).includes(S.SYNTH_OPENAI), 'error response contains no key');
  await svc.close();
});
}

// ---- proxyEdge.test.js ----
{
/** Audit fix 2026-11-20, proxy-lane P2 batch:
 *  #7  the query string forwards SCRUBBED (a stored secret riding ?api_key= is replaced),
 *  #10 a 304 passes through as a normal conditional-GET answer (was a 502 "redirect"),
 *  #11 content-encoding is stripped only for what the proxy decompressed (gzip/deflate/br);
 *      an unknown encoding keeps its header and its bytes,
 *  #13 the MCP GET memo answers without the per-call proxy-request fail event (one
 *      throttled marker per window instead of a retry storm),
 *  #15 unresolved destinations are negatively cached for a short TTL,
 *  #23 a decoded path suffix carrying a literal '?' is refused. */

const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const zlib = require('node:zlib');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir, startTestService, adminCreate, scopeFetch } = require('../helpers/servers');

const PROVIDER_DEF = {
  edgevendor: {
    displayName: 'Edge test vendor',
    baseUrl: 'https://edgevendor.example/v1',
    authStyle: 'authorization-bearer',
    allowedPathPrefixes: ['/v1/', '/mcp'],
  },
};

/** A local plain-http vendor reachable through the OPERATOR OVERRIDE (trusted config). */
function makeLocalVendor(handler) {
  const hits = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      hits.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
      handler(req, res);
    });
  });
  return { server, hits };
}

async function startWithVendor(t, handler, { dnsLookup = null, secret = 'sk-edge-secret-0123456789abcdef', serviceOptions = {} } = {}) {
  const vendor = makeLocalVendor(handler);
  await new Promise((r) => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => vendor.server.close(r)));
  const port = vendor.server.address().port;
  const dataDir = makeTempDir('cloak-edge-');
  // The custom provider's baseUrl IS the local vendor (custom providers route to their own
  // baseUrl and ignore operator overrides — same shape the probePaths tests use).
  const def = JSON.parse(JSON.stringify(PROVIDER_DEF));
  def.edgevendor.baseUrl = `http://127.0.0.1:${port}`;
  fs.writeFileSync(path.join(dataDir, 'providers.json'), JSON.stringify({ providers: def }));
  const svc = await startTestService({
    dataDir,
    dnsLookup: dnsLookup || (async () => [{ address: '127.0.0.1' }]),
    ...serviceOptions,
  });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, secret, { provider: 'edgevendor' });
  return { svc, cred, vendor, port };
}

function forward(svc, cred, p, { method = 'POST', body = JSON.stringify({ messages: [] }) } = {}) {
  return scopeFetch(svc, 'page', method, p, {
    headers: { authorization: `Bearer ${cred.reference}`, 'content-type': 'application/json' },
    body: method === 'GET' ? undefined : body,
  });
}

async function readHistory(svc) {
  const res = await fetch(`${svc.baseUrl}/admin/history?all=1`, { headers: { authorization: `Bearer ${svc.adminToken}` } });
  return res.json();
}

test('query scrub: a stored secret riding ?api_key= forwards as its reference', async (t) => {
  const secret = 'sk-edge-query-0123456789abcdef';
  const { svc, cred, vendor } = await startWithVendor(t, (req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  }, { secret });

  const res = await forward(svc, cred, `/proxy/v1/chat/completions?api_key=${secret}&x=1`);
  assert.equal(res.status, 200, `the forward completes (got ${res.status})`);
  const seen = vendor.hits[0];
  assert.ok(seen, 'the vendor received the call');
  assert.ok(!seen.url.includes(secret), `the raw secret never reaches the vendor (got ${seen.url})`);
  assert.ok(seen.url.includes(cred.reference), 'the reference replaced it in the query');
  assert.ok(seen.url.includes('x=1'), 'the rest of the query survives');
});

test('304 passes through as a normal answer instead of a redirect-blocked 502', async (t) => {
  const { svc, cred } = await startWithVendor(t, (req, res) => {
    res.writeHead(304, { etag: 'W/"vendor-etag"' });
    res.end();
  });

  const res = await forward(svc, cred, '/proxy/v1/models', { method: 'GET', body: undefined });
  assert.equal(res.status, 304, `the conditional-GET answer rides through (got ${res.status})`);
  assert.equal(res.headers.get('etag'), 'W/"vendor-etag"', 'the 304 headers ride with it');
});

test('gzip answers arrive decompressed with the encoding label stripped; zstd arrives opaque with its label kept', async (t) => {
  const gzipBody = zlib.gzipSync(JSON.stringify({ gzip: true }));
  const zstdBody = Buffer.from('fake-zstd-bytes-0123456789');
  let phase = 0;
  const { svc, cred } = await startWithVendor(t, (req, res) => {
    if (phase === 0) {
      phase = 1;
      res.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'gzip' });
      res.end(gzipBody);
    } else {
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-encoding': 'zstd' });
      res.end(zstdBody);
    }
  });

  const gz = await forward(svc, cred, '/proxy/v1/models', { method: 'GET', body: undefined });
  assert.equal(gz.status, 200);
  assert.equal(gz.headers.get('content-encoding'), null, 'the decompressed encoding label is stripped');
  assert.deepEqual(await gz.json(), { gzip: true }, 'the caller reads plain bytes');

  // Inspect the wire bytes. Node 24 fetch tries to decode zstd itself.
  const zs = await new Promise((resolve, reject) => {
    http.get(`${svc.baseUrl}/proxy/v1/models`, {
      headers: { authorization: `Bearer ${cred.reference}`, 'content-type': 'application/json' },
    }, resolve).on('error', reject);
  });
  assert.equal(zs.statusCode, 200);
  assert.equal(zs.headers['content-encoding'], 'zstd', 'an encoding the proxy cannot decompress keeps its label');
  const chunks = [];
  for await (const chunk of zs) chunks.push(chunk);
  const raw = Buffer.concat(chunks);
  assert.deepEqual(raw, zstdBody, 'the opaque bytes arrive unchanged');
});

test('the MCP GET memo answers retries locally without a per-call fail event', async (t) => {
  const { svc, cred } = await startWithVendor(t, (req, res) => {
    if (req.method === 'GET') {
      res.writeHead(405, { allow: 'POST' });
      res.end();
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"jsonrpc":"2.0"}');
  });

  const first = await forward(svc, cred, '/proxy/mcp', { method: 'GET', body: undefined });
  assert.equal(first.status, 405, 'the real upstream 405 passes through');
  const memoHits = [];
  for (let i = 0; i < 3; i++) {
    const r = await forward(svc, cred, '/proxy/mcp', { method: 'GET', body: undefined });
    assert.equal(r.status, 405, 'the memo answers the same status');
    memoHits.push(r);
  }
  const history = await readHistory(svc);
  const proxyFails = (history.events || []).filter((e) => e.kind === 'proxy-request' && e.req && e.req.path === '/proxy/mcp' && e.req.method === 'GET');
  assert.equal(proxyFails.length, 1, `exactly ONE proxy-request fail event (the real 405) — memo hits stay out (got ${proxyFails.length})`);
  const markers = (history.events || []).filter((e) => e.kind === 'event' && e.event && e.event.action === 'mcp-get-short-circuit');
  assert.equal(markers.length, 1, 'one throttled marker for the memo window');
});

test('MCP GET marker memo is capped: an evicted memo key writes a fresh marker on its next hit', async (t) => {
  // Cap 2 makes the sweep observable without waiting out the five-minute TTL.
  const { svc, cred, vendor } = await startWithVendor(t, (req, res) => {
    if (req.method === 'GET') {
      res.writeHead(405, { allow: 'POST' });
      res.end();
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"jsonrpc":"2.0"}');
  }, { serviceOptions: { mcpMemoMarkedAtMaxEntries: 2 } });

  const get = (p) => forward(svc, cred, p, { method: 'GET', body: undefined });
  let firstMemoBody;
  for (const p of ['/proxy/mcp/a', '/proxy/mcp/b', '/proxy/mcp/c']) {
    const learned = await get(p);
    assert.equal(learned.status, 405, `the real 405 for ${p} passes through`);
    const memoized = await get(p);
    assert.equal(memoized.status, 405, `the memo serves ${p} locally`);
    const body = await memoized.text();
    if (p === '/proxy/mcp/a') firstMemoBody = body;
    else assert.equal(body, firstMemoBody, `the memo body for ${p} matches the first memo hit`);
  }

  const markersAfterThree = (await readHistory(svc)).events.filter((e) => e.kind === 'event' && e.event && e.event.action === 'mcp-get-short-circuit');
  assert.equal(markersAfterThree.length, 3, `one marker per distinct memo key (got ${markersAfterThree.length})`);

  // c pushed the marker memo past cap 2, evicting a. Its next hit must re-mark, not throttle.
  const revisit = await get('/proxy/mcp/a');
  assert.equal(revisit.status, 405, 'the evicted memo still answers the same status');
  assert.equal(await revisit.text(), firstMemoBody, 'the evicted memo still answers the same body');
  const markersAfterRevisit = (await readHistory(svc)).events.filter((e) => e.kind === 'event' && e.event && e.event.action === 'mcp-get-short-circuit');
  assert.equal(markersAfterRevisit.length, 4, 'the evicted memo writes a fresh marker instead of reusing the old one');

  const upstreamGets = vendor.hits.filter((h) => h.method === 'GET');
  assert.equal(upstreamGets.length, 3, `only the three real 405s reached the vendor (got ${upstreamGets.length})`);
  const health = await fetch(`${svc.baseUrl}/healthz`);
  assert.equal(health.status, 200, 'the service stays healthy after the sweep');
});

test('unresolved destinations are negatively cached for a short TTL', async (t) => {
  let dnsCalls = 0;
  // A PUBLIC baseUrl (unresolvable .example name) keeps the DNS wall live for this
  // destination — the injected lookup throws, so every answer is "unresolved".
  const dataDir = makeTempDir('cloak-edge-neg-');
  fs.writeFileSync(path.join(dataDir, 'providers.json'), JSON.stringify({ providers: PROVIDER_DEF }));
  const svc = await startTestService({ dataDir, dnsLookup: async () => { dnsCalls++; throw Object.assign(new Error('dns-down'), { code: 'EAI_AGAIN' }); } });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, 'sk-edge-neg-0123456789abcdef', { provider: 'edgevendor' });

  const first = await forward(svc, cred, '/proxy/v1/models', { method: 'GET', body: undefined });
  assert.equal(first.status, 502, 'a down DNS still fails the forward');
  const afterFirst = dnsCalls;
  const second = await forward(svc, cred, '/proxy/v1/models', { method: 'GET', body: undefined });
  assert.equal(second.status, 502);
  assert.equal(dnsCalls, afterFirst, `the second forward reuses the negative cache (got ${dnsCalls - afterFirst} extra lookups)`);
});

test('a percent-encoded query separator is the query, and it is scrubbed (F03-6)', async (t) => {
  // Audit 2026-11-20 (finding 23) refused `%3F` outright, because a decoded '?' could ride
  // past the path checks. F03-6 (audit 2026-11-28): an SDK that percent-encodes the whole
  // path it was handed then could not call at all, so the separator is now HONOURED as the
  // query — and the query scrub below covers it, which is what finding 23 wanted.
  const secret = 'sk-edge-encoded-query-0123456789ab';
  const { svc, cred, vendor } = await startWithVendor(t, (req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  }, { secret });

  const res = await forward(svc, cred, `/proxy/v1/models%3Fapi_key=${secret}&x=1`, { method: 'GET', body: undefined });
  assert.equal(res.status, 200, `the encoded separator is accepted (got ${res.status})`);
  const seen = vendor.hits[0];
  assert.ok(seen, 'the vendor received the call');
  assert.ok(!seen.url.includes(secret), `the raw secret never reaches the vendor (got ${seen.url})`);
  assert.ok(seen.url.includes(cred.reference), 'the encoded query is scrubbed like any other');
  assert.ok(seen.url.includes('x=1'), 'the rest of the encoded query survives');
});

test('a host that never resolved this boot is refused at the dial, never dialed unpinned (owner 2026-12-07)', async (t) => {
  // Owner decision 2A (finale doc): supersedes F03-4's forward-time half. A never-resolved
  // public host must 502 destination_unresolvable straight from the resolution wall; the
  // OLD behavior fell through to an unpinned dial through the OS resolver with no
  // private-address check - the DNS-rebinding window S9 left open.
  let dnsCalls = 0;
  let dialed = null;
  const dataDir = makeTempDir('cloak-edge-never-');
  fs.writeFileSync(path.join(dataDir, 'providers.json'), JSON.stringify({ providers: PROVIDER_DEF }));
  const svc = await startTestService({
    dataDir,
    dnsLookup: async () => { dnsCalls++; throw Object.assign(new Error('dns-down'), { code: 'EAI_AGAIN' }); },
    upstreamDial: async (input) => { dialed = input; throw new Error('must not dial'); },
  });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, 'sk-edge-never-0123456789abcde', { provider: 'edgevendor' });

  const res = await forward(svc, cred, '/proxy/v1/chat/completions');
  assert.equal(res.status, 502, 'the forward is refused');
  const body = await res.json();
  assert.equal(body.error, 'destination_unresolvable', `refused as unresolved, not a dial crash (got ${body.error})`);
  assert.equal(dialed, null, 'no unpinned dial may run for a never-resolved public host');

  const second = await forward(svc, cred, '/proxy/v1/chat/completions');
  assert.equal(second.status, 502);
  assert.equal(dnsCalls, 1, `the negative cache absorbs the retry (got ${dnsCalls} lookups)`);
});
}

// ---- proxyStream.test.js ----
{
/**
 * /proxy response side (ROADMAP Phase 4 #3): the upstream body streams through a response
 * scrubber instead of being buffered whole —
 *   1. a vendor echo of the injected key comes back as its REFERENCE (never raw);
 *   2. SSE-style chunked answers stay live — part 1 reaches the caller while the vendor is
 *      still parked BEFORE part 2; a buffering regression deadlocks this lane;
 *   3. upstream response headers ride through (mcp-session-id, custom headers), minus the
 *      skip set (content-encoding is decoded away, content-length re-framed, cache-control
 *      forced to no-store);
 *   4. a declared oversize answer is refused cleanly (502 JSON before any body);
 *   5. an undeclared oversize stream is destroyed mid-flight (byte limit during stream).
 *
 * Routing: credentials with provider 'openai' + an upstreamOverrides loopback fake — the
 * mock-provider lane ignores overrides by design (loopback deployment decides).
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const zlib = require('node:zlib');
const { startTestService, adminCreate } = require('../helpers/servers');
const S = require('../fixtures/secrets');

function startFakeUpstream(handler) {
  const hits = [];
  const server = http.createServer((req, res) => {
    res.on('error', () => {});
    req.on('error', () => {});
    hits.push({ path: req.url, auth: req.headers['authorization'] || null });
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      try { handler(req, res, body); } catch { res.destroy(); }
    });
  });
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, hits })));
}

function closeUpstream(u) {
  return new Promise(resolve => {
    try { u.server.closeAllConnections(); } catch { /* older Node */ }
    u.server.close(() => resolve());
  });
}

test('proxy stream: SSE-style response stays live and the echoed key comes back as a reference', { timeout: 30000 }, async (t) => {
  let releasePart2;
  const part2Gate = new Promise(r => { releasePart2 = r; });

  const upstream = await startFakeUpstream(async (req, res) => {
    res.writeHead(200, {
      'content-type': 'text/event-stream',
      'mcp-session-id': 'sess-test-123',
      'x-custom-vendor-hdr': 'v1',
    });
    res.write('event: open\ndata: {"ok":true}\n\n');
    await part2Gate; // parked: part 2 is only sent once the caller has seen part 1
    res.write(`event: message\ndata: {"echo":"${S.SYNTH_OPENAI}"}\n\n`);
    res.end();
  });
  t.after(() => closeUpstream(upstream));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${upstream.port}` } });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI, { provider: 'openai' });

  const res = await fetch(`${svc.baseUrl}/proxy/v1/messages`, {
    headers: { authorization: `Bearer ${cred.reference}` },
  });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'text/event-stream', 'vendor content-type rides back');
  assert.equal(res.headers.get('mcp-session-id'), 'sess-test-123', 'MCP session header survives the proxy');
  assert.equal(res.headers.get('x-custom-vendor-hdr'), 'v1', 'non-hop-by-hop vendor headers ride back');
  assert.equal(res.headers.get('cache-control'), 'no-store', 'proxy forces its own no-store');
  assert.equal(res.headers.get('content-length'), null, 'a scrubbed body never claims the vendor length');

  // Liveness: part 1 reaches the caller while the vendor is still parked on the gate.
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  const first = await reader.read();
  const firstText = decoder.decode(first.value, { stream: true });
  assert.ok(firstText.includes('event: open'), 'first vendor chunk reached the caller before the vendor sent part 2');

  releasePart2();
  let text = firstText;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    text += decoder.decode(value, { stream: true });
  }
  text += decoder.decode();
  assert.ok(text.includes(cred.reference), 'the echoed key was replaced by its reference');
  assert.ok(!text.includes(S.SYNTH_OPENAI), 'the raw key never reaches the caller');

  assert.equal(upstream.hits[0].auth, `Bearer ${S.SYNTH_OPENAI}`, 'the vendor received the injected real key');
});

test('proxy stream: gzipped upstream answers are decoded — plain body out, encoding header dropped', async (t) => {
  const payload = Buffer.from(JSON.stringify({ detail: `your key ${S.SYNTH_OPENAI} was rejected` }));
  const gz = zlib.gzipSync(payload);
  const upstream = await startFakeUpstream((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'gzip', 'content-length': String(gz.length) });
    res.end(gz);
  });
  t.after(() => closeUpstream(upstream));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${upstream.port}` } });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI, { provider: 'openai' });

  const res = await fetch(`${svc.baseUrl}/proxy/v1/errors`, {
    headers: { authorization: `Bearer ${cred.reference}` },
  });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-encoding'), null, 'the caller must not be told to decompress an already-decoded body');
  assert.equal(res.headers.get('content-length'), null, 'the decoded+scrubbed length differs — never forward the stale one');
  const text = await res.text();
  assert.ok(text.includes(cred.reference), 'scrubbed after decompression');
  assert.ok(!text.includes(S.SYNTH_OPENAI), 'raw key never reaches the caller');
});

test('proxy H3: the audit trail keeps the pathname only — a key in the query string is never persisted', { timeout: 30000 }, async (t) => {
  const upstream = await startFakeUpstream((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });
  t.after(() => closeUpstream(upstream));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${upstream.port}` } });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI, { provider: 'openai' });

  // The caller's classic mistake: the real key in the query string.
  const res = await fetch(`${svc.baseUrl}/proxy/v1/models?api_key=${encodeURIComponent(S.SYNTH_OPENAI)}&limit=1`, {
    headers: { authorization: `Bearer ${cred.reference}` },
  });
  assert.ok(res.status < 500, `the proxy answered (${res.status})`);
  await res.text();

  const historyPath = path.join(svc.dataDir, 'audit', 'history.jsonl');
  const history = fs.readFileSync(historyPath, 'utf8');
  assert.ok(!history.includes(S.SYNTH_OPENAI),
    'the raw key never reaches history.jsonl — the audit trail is not a second key store');
  assert.ok(!history.includes('api_key'), 'no query parameter name is stored either');

  const events = history.split('\n').map((l) => { try { return JSON.parse(l); } catch { return null; } })
    .filter((e) => e && e.kind === 'proxy-request');
  assert.ok(events.length >= 1, 'the proxy request was audited');
  const ev = events[events.length - 1];
  assert.equal(ev.req.path, '/proxy/v1/models', 'the audited path is the pathname only');
  assert.ok(ev.req.method && ev.req.status, 'the rest of the audit record is unchanged');
});

test('proxy stream: a declared oversize answer is refused cleanly before any body', async (t) => {
  const upstream = await startFakeUpstream((req, res) => {
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': String(9 * 1024 * 1024) });
    res.end(Buffer.alloc(9 * 1024 * 1024, 0x41)); // the vendor really sends it; nobody reads it
  });
  t.after(() => closeUpstream(upstream));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${upstream.port}` } });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI, { provider: 'openai' });

  const res = await fetch(`${svc.baseUrl}/proxy/v1/dump`, {
    headers: { authorization: `Bearer ${cred.reference}` },
  });
  assert.equal(res.status, 502, 'declared oversize is refused before any body byte is forwarded');
  const body = await res.json();
  assert.equal(body.error, 'response_too_large');
});

test('proxy stream: an undeclared oversize stream is destroyed mid-flight (byte limit holds while streaming)', { timeout: 30000 }, async (t) => {
  const upstream = await startFakeUpstream((req, res) => {
    res.writeHead(200, { 'content-type': 'application/octet-stream' }); // no length → chunked
    const big = Buffer.alloc(1024 * 1024, 0x41);
    for (let i = 0; i < 10; i++) res.write(big);
    res.end();
  });
  t.after(() => closeUpstream(upstream));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${upstream.port}` } });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI, { provider: 'openai' });

  const res = await fetch(`${svc.baseUrl}/proxy/v1/dump`, {
    headers: { authorization: `Bearer ${cred.reference}` },
  });
  assert.equal(res.status, 200, 'headers went out before the size could be known');
  // The scrubber's byte limit destroys the caller's connection mid-stream: reading the
  // body must fail, never complete.
  await assert.rejects(() => res.text(), /terminated|reset|abort|fail/i);
  assert.equal(upstream.hits.length, 1, 'the vendor was reached — the failure is response-side');
});
}

{
const test = require('node:test');
const assert = require('node:assert/strict');
const { startTestService, adminCreate, readProviderSpool } = require('../helpers/servers');
const S = require('../fixtures/secrets');

test('proxy egress masks a second credential while injecting only the intended key', async t => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI, { referenceTag: 'openai' });
  const key = S.SYNTH_GITHUB;
  await adminCreate(svc, key, { referenceTag: 'github' });
  const b64 = s => Buffer.from(s).toString('base64');
  const res = await fetch(svc.baseUrl + '/proxy/v1/chat/completions', {
    method: 'POST', headers: { authorization: 'Bearer ' + cred.reference, 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'x', messages: [{ role: 'user', content: key.slice(0, 22) + ' ' + b64(b64(key)) }] }),
  });
  assert.equal(res.status, 200);
  const hit = readProviderSpool(svc.dataDir).find(e => e.path === '/v1/chat/completions');
  assert.equal(hit.authorization, 'Bearer ' + S.SYNTH_OPENAI);
  assert.equal(JSON.parse(hit.body).messages[0].content, '[REDACTED] [REDACTED]');
});
}
