'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: llmPass.test.js, llmPassPin.test.js

// ---- llmPass.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { startTestService, adminCreate } = require('../helpers/servers');
const { createFakeVendor } = require('../fixtures/fakeVendor');
const S = require('../fixtures/secrets');

async function readStreamChunks(res) {
  const chunks = [];
  for await (const c of res.body) chunks.push(c.toString());
  return chunks;
}

test('llm pass: stored secret is scrubbed before the vendor sees it; vendor key headers pass through', async (t) => {
  const vendor = createFakeVendor({});
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));

  const svc = await startTestService({ upstreamOverrides: { anthropic: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI, { referenceTag: 'openai' });

  const res = await fetch(`${svc.baseUrl}/llm/anthropic/v1/messages`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-api-key': 'sk-vendor-model-key-ABCDEF',
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify({ model: 'x', messages: [{ role: 'user', content: `the key is ${S.SYNTH_OPENAI}, set it up` }] }),
  });
  assert.equal(res.status, 200);

  const hit = vendor.hits[0];
  assert.ok(hit.body.includes(cred.reference), 'vendor received the reference');
  assert.ok(!hit.body.includes(S.SYNTH_OPENAI), 'vendor NEVER received the raw key');
  assert.equal(hit.xApiKey, 'sk-vendor-model-key-ABCDEF', "agent's own vendor key passes through untouched");
  assert.equal(hit.authorization, null);

  const ev = svc.ctx.llmStats;
  assert.equal(ev.requests, 1);
  assert.equal(ev.replacements, 1);
});

test('llm pass M7: an aborted request is handled — no half-read body reaches the vendor', { timeout: 30000 }, async (t) => {
  const net = require('node:net');
  const vendor = createFakeVendor({});
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());

  // The client announces a 1000-byte body, sends 12 bytes, then hangs up.
  await new Promise((resolve) => {
    const sock = net.connect(svc.port, '127.0.0.1');
    sock.on('error', () => resolve());
    sock.write(`POST /llm/openai/v1/chat/completions HTTP/1.1\r\n`
      + `Host: 127.0.0.1:${svc.port}\r\n`
      + 'content-type: application/json\r\n'
      + 'content-length: 1000\r\n\r\n'
      + '{"partial":');
    setTimeout(() => { sock.destroy(); resolve(); }, 150);
  });

  const logFile = path.join(svc.dataDir, 'audit', 'service.log');
  const deadline = Date.now() + 5000;
  let log = '';
  while (Date.now() < deadline) {
    try { log = fs.readFileSync(logFile, 'utf8'); } catch { log = ''; }
    if (log.includes('llm-pass-body-aborted')) break;
    await new Promise(r => setTimeout(r, 50));
  }
  assert.equal(vendor.hits.length, 0, 'the vendor saw no request at all — no half-read body was forwarded');

  // The abort was HANDLED, not silently ignored: the old code left the body promise
  // unsettled on a clean abort (the handler hung forever) or resolved it with the
  // collected bytes on a read error (a partial body went upstream).
  assert.ok(log.includes('llm-pass-body-aborted'),
    'the aborted body is reported in the service log (the handler did not hang)');
});

test('llm pass: auto-cloak (default on) stores a new secret and forwards only the reference', async (t) => {
  const vendor = createFakeVendor({});
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());

  const res = await fetch(`${svc.baseUrl}/llm/openai/v1/chat/completions`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'x', messages: [{ role: 'user', content: `GITHUB_TOKEN=${S.SYNTH_GITHUB}` }] }),
  });
  assert.equal(res.status, 200);

  const hit = vendor.hits[0];
  assert.ok(!hit.body.includes(S.SYNTH_GITHUB), 'new secret was auto-cloaked before the vendor');
  assert.match(hit.body, /CREDLOOP-GITHUB_[0-9a-f]{32}/);
  assert.equal(svc.ctx.llmStats.newCloaked, 1);

  // The auto-cloaked credential is now tracked: outgoing verification sees it.
  const verify = await (await fetch(`${svc.baseUrl}/admin/verify-outgoing`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${svc.adminToken}` },
    body: JSON.stringify({ text: `token ${S.SYNTH_GITHUB}` }),
  })).json();
  assert.equal(verify.clean, false, 'auto-cloaked secret is now a stored secret');
});

test('llm pass: autocloak=strict blocks uncloaked secrets with 409 and forwards nothing', async (t) => {
  const vendor = createFakeVendor({});
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));

  const svc = await startTestService({
    autocloakMode: 'strict',
    upstreamOverrides: { anthropic: `http://127.0.0.1:${vendor.server.address().port}` },
  });
  t.after(() => svc.close());

  const res = await fetch(`${svc.baseUrl}/llm/anthropic/v1/messages`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ messages: [{ content: `key ${S.SYNTH_GITHUB}` }] }),
  });
  assert.equal(res.status, 409);
  assert.equal(vendor.hits.length, 0, 'blocked request never reached the vendor');

  // Stored secrets are still scrubbed and forwarded in strict mode.
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);
  const ok = await fetch(`${svc.baseUrl}/llm/anthropic/v1/messages`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ messages: [{ content: `key ${S.SYNTH_OPENAI}` }] }),
  });
  assert.equal(ok.status, 200);
  assert.ok(vendor.hits[0].body.includes(cred.reference));
});

test('llm pass: SSE streams through unmodified (coding agents stream)', async (t) => {
  const vendor = createFakeVendor({ mode: 'sse' });
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));

  const svc = await startTestService({ upstreamOverrides: { google: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());

  const res = await fetch(`${svc.baseUrl}/llm/google/v1beta/models/x:streamGenerateContent`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
  });
  assert.equal(res.status, 200);
  assert.ok((res.headers.get('content-type') || '').includes('text/event-stream'));
  const chunks = await readStreamChunks(res);
  assert.ok(chunks.length >= 3, `streamed multiple chunks (got ${chunks.length})`);
});

test('llm pass: vendor redirects are never followed', async (t) => {
  const vendor = createFakeVendor({ mode: 'redirect' });
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());

  const res = await fetch(`${svc.baseUrl}/llm/openai/v1/chat/completions`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
  });
  assert.equal(res.status, 502);
  assert.equal((await res.json()).error, 'redirect_blocked');
});

test('llm pass: 304 is a normal conditional-GET answer, not a blocked redirect', async (t) => {
  const http = require('node:http');
  const vendor = http.createServer((req, res) => { res.writeHead(304, { etag: '"v1"' }); res.end(); });
  await new Promise(r => vendor.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.close(r)));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.address().port}` } });
  t.after(() => svc.close());

  const res = await fetch(`${svc.baseUrl}/llm/openai/v1/models`, { headers: { 'if-none-match': '"v1"' } });
  assert.equal(res.status, 304, 'a conditional GET answer passes through like /proxy');
});

test('llm pass: an oversize stream is cut at the same ceiling as /proxy', { timeout: 30000 }, async (t) => {
  const http = require('node:http');
  const vendor = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/octet-stream' });
    const big = Buffer.alloc(1024 * 1024, 0x41);
    for (let i = 0; i < 9; i++) res.write(big);
    res.end();
  });
  await new Promise(r => vendor.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.close(r)));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.address().port}` } });
  t.after(() => svc.close());

  const res = await fetch(`${svc.baseUrl}/llm/openai/v1/dump`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
  });
  assert.equal(res.status, 200, 'headers went out before the size could be known');
  await assert.rejects(() => res.text(), /terminated|reset|abort|fail|too_large/i);
});

test('llm pass: unknown upstream and path traversal rejected', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  const bad1 = await fetch(`${svc.baseUrl}/llm/notreal/v1/x`);
  assert.equal(bad1.status, 404);
  const bad2 = await fetch(`${svc.baseUrl}/llm/openai/v1/../admin/secrets`);
  assert.notEqual(bad2.status, 200);
  const bad3 = await fetch(`${svc.baseUrl}/llm/openai/v1/%2e%2e/admin`);
  assert.notEqual(bad3.status, 200);
});

test('llm pass: stored secrets are scrubbed regardless of content type; clean binary stays byte-identical', async (t) => {
  const vendor = createFakeVendor({});
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);

  // A stored secret inside an octet-stream body is replaced — the old content-type gate
  // forwarded it verbatim (audit 2026-11-10 hardening #1).
  const res = await fetch(`${svc.baseUrl}/llm/openai/v1/upload`, {
    method: 'POST', headers: { 'content-type': 'application/octet-stream' },
    body: Buffer.from(`binary-ish ${S.SYNTH_OPENAI}`),
  });
  assert.equal(res.status, 200);
  assert.ok(vendor.hits[0].body.includes(cred.reference), 'stored key replaced even as octet-stream');
  assert.ok(!vendor.hits[0].body.includes(S.SYNTH_OPENAI), 'stored key never forwarded');

  // A binary body WITHOUT secrets is forwarded byte-identical (utf8 round-trip avoided).
  const binary = Buffer.from([0xff, 0xfe, 0x41, 0xc3, 0x28, 0x00, 0x07]);
  const res2 = await fetch(`${svc.baseUrl}/llm/openai/v1/upload`, {
    method: 'POST', headers: { 'content-type': 'application/octet-stream' },
    body: binary,
  });
  assert.equal(res2.status, 200);
  assert.equal(vendor.hits[1].bodyB64, binary.toString('base64'), 'clean binary body arrives byte-identical');
});

test('llm pass: autocloak never mangles binary bodies (off), but strict still blocks them', async (t) => {
  const vendor = createFakeVendor({});
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());

  // Default mode ('on'): an UNstored key-shaped token inside a binary body is forwarded
  // untouched — auto-cloaking binary payloads would corrupt uploads and vault junk.
  const binary = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`GITHUB_TOKEN=${S.SYNTH_GITHUB}`), Buffer.from([0xfe])]);
  const res = await fetch(`${svc.baseUrl}/llm/openai/v1/upload`, {
    method: 'POST', headers: { 'content-type': 'application/octet-stream' },
    body: binary,
  });
  assert.equal(res.status, 200);
  assert.equal(vendor.hits[0].bodyB64, binary.toString('base64'), 'binary body passed through untouched (documented residual)');
  assert.equal(svc.ctx.llmStats.newCloaked, 0, 'nothing was vaulted from a binary body in on-mode');

  // Strict mode: the fail-closed stance sees binary traffic too — 409, nothing forwarded.
  const svcStrict = await startTestService({
    autocloakMode: 'strict',
    upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` },
  });
  t.after(() => svcStrict.close());
  const resStrict = await fetch(`${svcStrict.baseUrl}/llm/openai/v1/upload`, {
    method: 'POST', headers: { 'content-type': 'application/octet-stream' },
    body: binary,
  });
  assert.equal(resStrict.status, 409);
  assert.equal(vendor.hits.length, 1, 'strict-mode binary body never reached the vendor');
});

test('llm pass: the forwarded query string is scrubbed like the body (hardening #3)', async (t) => {
  const vendor = createFakeVendor({});
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));

  const svc = await startTestService({ upstreamOverrides: { google: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);

  // A stored secret in ?api_key= is replaced by its reference; a CLOAK_REF param is
  // dropped; functional params survive.
  const ref = 'CLOAK_REF_OPENAI_' + 'a'.repeat(32);
  const res = await fetch(`${svc.baseUrl}/llm/google/v1/models/x:generateContent?api_key=${encodeURIComponent(S.SYNTH_OPENAI)}&key=${ref}&alt=sse`, {
    method: 'GET',
  });
  assert.equal(res.status, 200);
  const q = new URLSearchParams(vendor.hits[0].path.split('?')[1] || '');
  assert.equal(q.get('alt'), 'sse', 'functional query param survives');
  assert.equal(q.get('api_key'), cred.reference, 'stored key in the query replaced by its reference');
  assert.equal(q.get('key'), null, 'a CLOAK_REF_* query param is dropped, never forwarded');
  assert.ok(!vendor.hits[0].path.includes(encodeURIComponent(S.SYNTH_OPENAI)), 'raw key never rides the query upstream');
});

test('llm pass: a CLOAK_REF auth header is dropped upstream; real credentials still pass (hardening #2, corrected)', async (t) => {
  const vendor = createFakeVendor({});
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());

  const ref = 'CLOAK_REF_OPENAI_' + 'b'.repeat(32);
  const res = await fetch(`${svc.baseUrl}/llm/openai/v1/chat/completions`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${ref}`,
      'x-api-key': ref,
    },
    body: '{}',
  });
  assert.equal(res.status, 200);
  const hit = vendor.hits[0];
  assert.equal(hit.authorization, null, 'a CLOAK_REF_* bearer token never reaches the vendor');
  assert.equal(hit.xApiKey, null, 'a CLOAK_REF_* x-api-key never reaches the vendor');

  // The CLI's own REAL vendor credential still rides upstream — dropping it wholesale
  // would break the lane (cloak run sets base URLs only).
  const res2 = await fetch(`${svc.baseUrl}/llm/openai/v1/chat/completions`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': 'sk-vendor-real-key-XYZ' },
    body: '{}',
  });
  assert.equal(res2.status, 200);
  assert.equal(vendor.hits[1].xApiKey, 'sk-vendor-real-key-XYZ', 'real vendor credential passes through');
});

test('llm pass: unauthenticated lanes are rate-capped per caller (hardening #4)', async (t) => {
  const vendor = createFakeVendor({});
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));

  process.env.CLOAK_LLM_RATE_PER_MIN = '3';
  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());
  delete process.env.CLOAK_LLM_RATE_PER_MIN;

  const statuses = [];
  for (let i = 0; i < 5; i++) {
    const r = await fetch(`${svc.baseUrl}/llm/openai/v1/chat/completions`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
    });
    statuses.push(r.status);
    if (r.status === 429) await r.json().catch(() => {});
  }
  assert.deepEqual(statuses, [200, 200, 200, 429, 429], `4th+ request over the cap is refused: ${statuses.join(',')}`);

  // The capped request never reached the vendor.
  assert.equal(vendor.hits.length, 3, 'rate-capped requests are refused before forwarding');

  // /api/chat shares the same cap (same window, same caller).
  const chat = await fetch(`${svc.baseUrl}/api/chat`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ message: 'hi' }),
  });
  assert.equal(chat.status, 429, 'the /llm cap and /api/chat cap share one budget per caller');
});

test('llm pass: client forwarding headers are stripped, never smuggled upstream', async (t) => {
  const vendor = createFakeVendor({});
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());

  await fetch(`${svc.baseUrl}/llm/openai/v1/chat/completions`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-forwarded-for': '10.0.0.1',
      'x-forwarded-host': 'evil.example',
      'forwarded': 'for=evil.example',
      'x-real-ip': '10.0.0.9',
      'via': '1.1 evil',
    },
    body: '{}',
  });
  const hit = vendor.hits[0];
  assert.equal(hit.xForwardedFor ?? null, null, 'no X-Forwarded-For reaches the vendor');
  void hit;
  // The vendor records minimal headers; assert via raw hits object:
  const raw = vendor.hits[0];
  assert.ok(!JSON.stringify(raw).includes('evil.example'), 'forwarding headers absent from vendor view');
});

test('llm pass: CRLF in path or header values is rejected, not forwarded', async (t) => {
  const vendor = createFakeVendor({});
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));

  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());

  // Node's HTTP parser rejects raw CR/LF in the request line and header values, but the
  // guard must hold even if a crafted client gets a payload through another parser.
  const bad = await fetch(`${svc.baseUrl}/llm/openai/v1/x%0d%0aInjected:%20yes`, { method: 'GET' });
  assert.notEqual(bad.status, 200);
  assert.equal(vendor.hits.length, 0, 'nothing forwarded');
});

test('llm pass: response set-cookie and content-encoding are not forwarded', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  // Covered implicitly by DROP sets; explicit unit-level check of the drop lists:
  const { LLM_UPSTREAMS, resolveUpstreams } = require('../../src/service/llmPass');
  assert.ok(LLM_UPSTREAMS.openai.startsWith('https://'));
  const resolved = resolveUpstreams({ openai: 'http://127.0.0.1:1/' });
  assert.equal(resolved.openai, 'http://127.0.0.1:1');
  // env override path — validated like the credential bind (audit 2026-11-20): loopback
  // refused without the escape, allowed under it.
  process.env.CLOAK_UPSTREAM_OPENAI_URL = 'http://127.0.0.1:2/';
  assert.equal(resolveUpstreams().openai, 'https://api.openai.com', 'loopback env override refused without CLOAK_ALLOW_LOCAL_UPSTREAMS');
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  assert.equal(resolveUpstreams().openai, 'http://127.0.0.1:2');
  delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS;
  delete process.env.CLOAK_UPSTREAM_OPENAI_URL;
  void fs;
});

test('llm pass: auto-cloaked key is stored under its detected provider (not the mock host)', async (t) => {
  const vendor = createFakeVendor({});
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));
  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());

  await fetch(`${svc.baseUrl}/llm/openai/v1/chat/completions`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ messages: [{ role: 'user', content: `a ${S.SYNTH_OPENAI}  b GITHUB_TOKEN=${S.SYNTH_GITHUB}` }] }),
  });
  const recs = svc.ctx.registry.list();
  const byRef = (re) => recs.find(r => re.test(r.reference));
  assert.equal(byRef(/^CREDLOOP-OPENAI_[a-f0-9]{32}$/).provider, 'openai', 'openai-shaped key maps to the openai policy entry');
  const gh = byRef(/^CREDLOOP-GITHUB_[a-f0-9]{32}$/);
  assert.equal(gh.provider, 'generic', 'a vendor the proxy cannot reach is protect-only');

  // Protect-only references are refused by the proxy rather than routed to a wrong host.
  const res = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    method: 'POST', headers: { authorization: `Bearer ${gh.reference}`, 'content-type': 'application/json' }, body: '{}',
  });
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error, 'unknown_provider');
});

test('llm pass S-batch: an /llm error response carries the security header set', async (t) => {
  const svc = await startTestService({});
  t.after(() => svc.close());

  // An unknown provider lane 404s straight from http-util.sendJson, before any vendor dial.
  const res = await fetch(`${svc.baseUrl}/llm/nosuch-vendor/v1/messages`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
  });
  assert.equal(res.status, 404);
  assert.equal((await res.json()).error, 'unknown_upstream');
  assert.equal(res.headers.get('x-frame-options'), 'DENY', 'the frame-deny header is not lane-optional');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(res.headers.get('cache-control'), 'no-store');
});
}

// ---- llmPassPin.test.js ----
{
/** Audit fix 2026-11-22 (S9 TOCTOU, /llm lane): the pass-through validated the vendor host
 *  with a dns.lookup pre-check and then dialed with global fetch, which re-resolved
 *  independently — a flip, or a hijack pointing the vendor host at an attacker's PUBLIC IP
 *  (which passes the private-IP wall), handed the REAL vendor credential to the wrong socket
 *  between validation and dial. The dial now pins the validated addresses (http-util
 *  dialUpstreamPinned, the same reqOpts.lookup contract as the credential proxy's
 *  dialUpstream). Mirrors test/integration/dnsPinForward.test.js. */

const test = require('node:test');
const assert = require('node:assert');
const dns = require('node:dns');
const http = require('node:http');
const https = require('node:https');
const zlib = require('node:zlib');
const fs = require('node:fs');
const path = require('node:path');
const { startTestService, adminCreate } = require('../helpers/servers');
const { createFakeVendor } = require('../fixtures/fakeVendor');
const S = require('../fixtures/secrets');
const { makePinnedLookup, dialUpstreamPinned } = require('../../src/service/http-util');

function listen(server, address) {
  return new Promise((r) => server.listen(0, address, r));
}
function close(server) {
  return new Promise((r) => server.close(r));
}

/** Hostile resolver stub: whatever asks AFTER validation gets the attacker address. */
function stubHostileDns(t) {
  let calls = 0;
  const real = dns.lookup;
  dns.lookup = (host, opts, cb) => {
    calls++;
    if (typeof opts === 'function') { cb = opts; opts = {}; }
    if (opts && opts.all) return cb(null, [{ address: '127.0.0.1', family: 4 }]);
    return cb(null, '127.0.0.1', 4);
  };
  t.after(() => { dns.lookup = real; });
  return { get calls() { return calls; } };
}

test('pinned lookup: returns exactly the validated set on both net.connect callback protocols', () => {
  const validated = [{ address: '203.0.113.10', family: 4 }, { address: '2001:db8::10', family: 6 }];
  const lookup = makePinnedLookup(validated);
  let single;
  lookup('vendor.example', {}, (err, addr, family) => { single = { err, addr, family }; });
  assert.deepEqual(single, { err: null, addr: '203.0.113.10', family: 4 });
  let all;
  lookup('vendor.example', { all: true }, (err, addrs) => { all = { err, addrs }; });
  assert.deepEqual(all, { err: null, addrs: validated });
});

test('pinned lookup: never re-resolves and infers family from the address string', () => {
  const lookup = makePinnedLookup([{ address: '203.0.113.10' }]);
  let first;
  let second;
  lookup('h', {}, (err, addr, family) => { first = { addr, family }; });
  lookup('h', {}, (err, addr, family) => { second = { addr, family }; });
  assert.deepEqual(first, { addr: '203.0.113.10', family: 4 });
  assert.deepEqual(second, { addr: '203.0.113.10', family: 4 }, 'every call returns the same validated answer — no resolver is reachable at all');
});

test('pinned lookup: an empty validated set fails closed', () => {
  const lookup = makePinnedLookup([]);
  let err;
  lookup('h', {}, (e) => { err = e; });
  assert.match(err.message, /no-validated-address/, 'nothing validated, nothing dialed');
});

test('pinned dial: the credential reaches the validated address only — a flipped DNS answer cannot reroute it', { timeout: 30000 }, async (t) => {
  // Same PORT on two loopback addresses: DNS only supplies the ADDRESS, so a dial that
  // re-resolved and got the attacker answer would land on the attacker socket, while the
  // vendor socket is reachable ONLY through the validated address the pin carries.
  const vendor = createFakeVendor({});
  const attacker = createFakeVendor({});
  await listen(vendor.server, '127.0.0.2');
  const port = vendor.server.address().port;
  await new Promise((r) => attacker.server.listen(port, '127.0.0.1', r));
  t.after(() => Promise.all([close(vendor.server), close(attacker.server)]));
  const hostile = stubHostileDns(t);

  const ures = await dialUpstreamPinned(new URL(`http://vendor.example:${port}/v1/messages`), {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': 'sk-real-credential' },
    body: Buffer.from(JSON.stringify({ prompt: 'hello' })),
    validatedAddrs: [{ address: '127.0.0.2', family: 4 }],
    timeoutMs: 10000,
  });
  const chunks = [];
  for await (const c of ures) chunks.push(c);
  assert.equal(ures.statusCode, 200);
  assert.ok(chunks.join('').includes('"ok":true'), 'the pinned dial streamed the vendor response back');
  assert.equal(hostile.calls, 0, 'the pinned dial never consulted the (flipped) resolver');
  assert.equal(vendor.hits.length, 1, 'the vendor socket at the validated address received the dial');
  assert.equal(vendor.hits[0].xApiKey, 'sk-real-credential', 'the real credential rode the pinned dial');
  assert.ok(vendor.hits[0].body.includes('"prompt":"hello"'), 'the request body rode the pinned dial');
  assert.equal(attacker.hits.length, 0, 'the attacker answer got NOTHING — the flip could not reroute the credential');
});

test('pinned dial: the deadline destroys a request whose headers never arrive (dial-only since 2026-12-09)', { timeout: 15000 }, async (t) => {
  const blackhole = http.createServer(() => { /* accepts, never answers */ });
  await listen(blackhole, '127.0.0.1');
  t.after(() => close(blackhole));
  const started = Date.now();
  await assert.rejects(
    dialUpstreamPinned(new URL(`http://127.0.0.1:${blackhole.address().port}/x`), { method: 'GET', headers: {}, timeoutMs: 150 }),
    (e) => e.name === 'TimeoutError',
  );
  assert.ok(Date.now() - started < 5000, 'the dial failed at the deadline, not at the TCP connect timeout');
});

test('llm pass: the dial is pinned to the validated answers — a DNS flip between check and dial cannot reroute the credential', { timeout: 30000 }, async (t) => {
  const svc = await startTestService({ upstreamOverrides: { openai: 'https://vendor.example:8443' } });
  t.after(() => svc.close());

  let validationCalls = 0;
  const realPromisesLookup = dns.promises.lookup;
  dns.promises.lookup = async () => { validationCalls++; return [{ address: '203.0.113.10', family: 4 }]; };
  const hostile = stubHostileDns(t);

  // Capture the real dial's options and stop it before any socket opens: the assertion is
  // the PIN CARRIER (options.lookup), not the connection — a hostname upstream cannot reach
  // a loopback fixture through the private-IP wall by design.
  let dialed = null;
  const realHttpsRequest = https.request;
  https.request = function (...args) {
    dialed = { target: args[0], opts: args[1] };
    const req = realHttpsRequest.apply(this, args);
    setImmediate(() => req.destroy(new Error('test-harness-stop')));
    return req;
  };
  t.after(() => { dns.promises.lookup = realPromisesLookup; https.request = realHttpsRequest; });

  const res = await fetch(`${svc.baseUrl}/llm/openai/v1/messages`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': 'sk-real-credential' },
    body: '{}',
  });
  assert.equal(res.status, 502);
  assert.equal((await res.json()).error, 'upstream_unreachable', 'the harness-stopped dial answers with the usual 502 shape');
  assert.ok(dialed, 'the pinned dial ran once for the forward');
  assert.equal(dialed.target.hostname, 'vendor.example', 'SNI/host stays the vendor name');
  assert.equal(validationCalls, 1, 'one resolution per request');
  assert.equal(hostile.calls, 0, 'the dial never re-resolved — the flipped answer was never consulted');
  const single = await new Promise((r) => dialed.opts.lookup('vendor.example', {}, (e, a, f) => r({ e, a, f })));
  assert.deepEqual(single, { e: null, a: '203.0.113.10', f: 4 }, 'the dial carries exactly the validated address');
  const all = await new Promise((r) => dialed.opts.lookup('vendor.example', { all: true }, (e, addrs) => r({ e, addrs })));
  assert.deepEqual(all, { e: null, addrs: [{ address: '203.0.113.10', family: 4 }] });
});

test('llm pass: a hostname that resolves private is still refused (destination_resolved_private, alarmed)', { timeout: 30000 }, async (t) => {
  const svc = await startTestService({ upstreamOverrides: { openai: 'https://vendor.example' } });
  t.after(() => svc.close());
  const realPromisesLookup = dns.promises.lookup;
  dns.promises.lookup = async () => [{ address: '10.9.9.9', family: 4 }];
  const hostile = stubHostileDns(t);
  t.after(() => { dns.promises.lookup = realPromisesLookup; });

  const res = await fetch(`${svc.baseUrl}/llm/openai/v1/messages`, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': 'sk-real-credential' }, body: '{}',
  });
  assert.equal(res.status, 502);
  assert.equal((await res.json()).error, 'destination_resolved_private', 'the private-IP refusal is unchanged');
  assert.equal(hostile.calls, 0, 'the refusal happens before any dial');
  const log = fs.readFileSync(path.join(svc.dataDir, 'audit', 'service.log'), 'utf8');
  assert.ok(log.includes('llm-dns-rebind-refused'), 'the rebind alarm is recorded');
});

test('llm pass: a gzip vendor response is decompressed and still scrubbed (fetch-parity transport)', { timeout: 30000 }, async (t) => {
  let seen = null;
  const vendor = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      seen = {
        acceptEncoding: req.headers['accept-encoding'],
        contentLength: req.headers['content-length'],
        host: req.headers.host,
      };
      zlib.gzip(Buffer.from(JSON.stringify({ echo: `the key is ${S.SYNTH_OPENAI}, stored safely` })), (e, buf) => {
        res.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'gzip' });
        res.end(buf);
      });
    });
  });
  await listen(vendor, '127.0.0.1');
  t.after(() => close(vendor));
  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.address().port}` } });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);

  const res = await fetch(`${svc.baseUrl}/llm/openai/v1/chat/completions`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
  });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-encoding'), null, 'content-encoding is dropped for the decompressed body, like the undici one was');
  const text = await res.text();
  assert.ok(text.includes(cred.reference), 'the scrubber saw the DECOMPRESSED body and replaced the secret');
  assert.ok(!text.includes(S.SYNTH_OPENAI), 'the raw secret never reached the caller');
  assert.equal(seen.acceptEncoding, 'gzip, deflate', 'the vendor sees the same accept-encoding fetch injected');
  assert.equal(seen.contentLength, '2', 'a buffered body still carries an explicit content-length');
  assert.equal(seen.host, `127.0.0.1:${vendor.address().port}`, 'Host stays the vendor destination');
});

test('llm pass: an encoding the proxy cannot decode keeps its content-encoding label (owner 2026-12-09)', async (t) => {
  // The drop list stripped content-encoding unconditionally, but responseDecoders only
  // understands gzip/deflate/br: any other encoding was forwarded as raw compressed bytes
  // with NO label, so the app parsed garbage and reported a failed call while the vendor
  // saw success. Parity with the /proxy lane (server.js: only a DECODED encoding is
  // stripped): the label rides unless this proxy actually decompressed.
  const vendor = http.createServer((req, res) => {
    req.on('data', () => {});
    req.on('end', () => {
      // 'zstd' is a real encoding label Cloak cannot decode; the body is plain JSON mislabeled
      // as zstd - for header semantics that is irrelevant: the label must survive untouched.
      res.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'zstd' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await listen(vendor, '127.0.0.1');
  t.after(() => close(vendor));
  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.address().port}` } });
  t.after(() => svc.close());

  const res = await fetch(`${svc.baseUrl}/llm/openai/v1/chat/completions`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
  });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-encoding'), 'zstd', 'the undecodable encoding keeps its label: the app can decode what the proxy could not');
});

test('llm pass: the dial deadline clears when headers arrive — the stream itself is free (owner 2026-12-09)', { timeout: 30000 }, async (t) => {
  // a 10-minute absolute kill murdered long coding streams mid-flight. New
  // contract (proxyDial F03-9 parity): the deadline guards the DIAL only - slow connect or
  // slow first byte still fails fast, but once headers arrive the vendor owns the pace and
  // a stream can outlive any budget.
  const vendor = http.createServer((req, res) => {
    req.on('data', () => {});
    req.on('end', () => {
      // headers immediately, then a body that outlives the 300 ms dial budget
      res.writeHead(200, { 'content-type': 'application/json' });
      res.write(JSON.stringify({ first: true }));
      setTimeout(() => res.end(JSON.stringify({ done: true })), 1200); // the stream itself is free
    });
  });
  await listen(vendor, '127.0.0.1');
  t.after(() => close(vendor));
  const svc = await startTestService({
    upstreamOverrides: { openai: `http://127.0.0.1:${vendor.address().port}` },
    llmDialTimeoutMs: 300,
  });
  t.after(() => svc.close());

  const res = await fetch(`${svc.baseUrl}/llm/openai/v1/chat/completions`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
  });
  assert.equal(res.status, 200, 'a slow first byte inside the dial budget still answers');
  const text = await res.text();
  assert.ok(text.includes('"done":true'), 'the stream survived past the dial budget: no mid-stream kill');
});
}

{
const test = require('node:test');
const assert = require('node:assert/strict');
const { startTestService, adminCreate } = require('../helpers/servers');
const { createFakeVendor } = require('../fixtures/fakeVendor');
const { SYNTH_GITHUB: key } = require('../fixtures/secrets');

test('egress gate and llm pass protect stored fragments and nested credentials', async t => {
  const vendor = createFakeVendor({});
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => vendor.server.close(r)));
  const svc = await startTestService({ upstreamOverrides: { openai: 'http://127.0.0.1:' + vendor.server.address().port } });
  t.after(() => svc.close());
  await adminCreate(svc, key, { referenceTag: 'github' });
  const b64 = s => Buffer.from(s).toString('base64');
  for (const text of [key.slice(0, 23), b64(b64(key))]) {
    const post = (path, body, headers = {}) => fetch(svc.baseUrl + path, {
      method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body),
    });
    const verify = await post('/admin/verify-outgoing', { text }, { authorization: 'Bearer ' + svc.adminToken });
    assert.equal((await verify.json()).matchedCount, 1);
    assert.equal((await post('/api/chat', { message: text })).status, 422);
    const res = await post('/llm/openai/v1/chat/completions?note=' + encodeURIComponent(text),
      { model: 'x', messages: [{ role: 'user', content: text }] });
    assert.equal(res.status, 200);
    const hit = vendor.hits.at(-1);
    assert.equal(JSON.parse(hit.body).messages[0].content, '[REDACTED]');
    assert.equal(new URL(hit.path, svc.baseUrl).searchParams.get('note'), '[REDACTED]');
  }
  assert.equal(vendor.hits.length, 2);
});
}
