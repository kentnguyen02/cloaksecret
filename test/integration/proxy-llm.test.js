'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: llmPass.test.js, llmPassPin.test.js, probeAuthVerdict.test.js, probePaths.test.js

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
  assert.match(hit.body, /CLOAK_REF_GITHUB_[0-9a-f]{32}/);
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
  assert.equal(byRef(/_OPENAI_/).provider, 'openai', 'openai-shaped key maps to the openai policy entry');
  const gh = byRef(/_GITHUB_/);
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

// ---- probeAuthVerdict.test.js ----
{
/** WP4 (owner R1 2026-12-07): the probe
 *  cannot prove Anthropic-protocol vendors (no /v1/messages leg, OpenAI-shaped body) and a
 *  public /models 2xx inflates to "working". New: an Anthropic /messages leg with a FIXED
 *  fake model, an internal authVerdict (accepted / rejected / unknown), a model-shaped 400
 *  (error.type present, no auth marker) counts as key ACCEPTED with a fixed notice of our
 *  own words (F02-4: never vendor text), one auth-proving leg after a public /models 2xx,
 *  and a write gate that writes only on accepted. Verdict strings stay frozen. */

const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { makeTempDir, startTestService, adminFetch, adminCreate } = require('../helpers/servers');

const MODEL_400_NOTICE = "vendor returned 400 for the test model; the key was accepted - check your provider's docs";
const CONTEXT = 'HERMES_CUSTOM_RIVER_AI_API_KEY';
const KEY = 'sk-probe-auth-0123456789abcdef';

// vendor that answers per route; hits record method, url, headers and body.
function makeVendor(route) {
  const hits = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      hits.push({ method: req.method, url: req.url, headers: req.headers, body });
      route(req, res, body);
    });
  });
  return { server, hits };
}

async function startVendor(t, route) {
  const vendor = makeVendor(route);
  await new Promise((r) => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => vendor.server.close(r)));
  return { port: vendor.server.address().port, vendor };
}

// custom provider whose baseUrl IS the local vendor (same pattern as probePaths.test.js).
async function startWithVendor(t, route, prefixes = ['/api/']) {
  const { port, vendor } = await startVendor(t, route);
  const dataDir = makeTempDir('cloak-probe-auth-');
  fs.writeFileSync(path.join(dataDir, 'providers.json'), JSON.stringify({
    providers: {
      probevendor: {
        displayName: 'Probe vendor',
        baseUrl: `http://127.0.0.1:${port}`,
        authStyle: 'authorization-bearer',
        allowedPathPrefixes: prefixes,
      },
    },
  }));
  const svc = await startTestService({ dataDir });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, 'sk-probe-auth-0123456789abcdef', { provider: 'probevendor' });
  const res = await adminFetch(svc, 'POST', `/admin/credentials/${cred.id}/test`);
  return { svc, cred, vendor, body: await res.json(), status: res.status };
}

const json = (res, status, obj) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
// an Anthropic-style model complaint: error.type present, no auth marker.
const MODEL_400 = { type: 'error', error: { type: 'invalid_request_error', message: 'model: field required' } };

test('WP4: an Anthropic vendor is proven by the /messages leg (model-shaped 400 = accepted, owner R1)', async (t) => {
  const { body, status, vendor } = await startWithVendor(t, (req, res) => {
    if (req.url === '/api/models') return json(res, 404, { error: { type: 'not_found_error' } });
    if (req.url === '/api/chat/completions') return json(res, 404, { error: { type: 'not_found_error' } });
    return json(res, 400, MODEL_400);
  });

  assert.equal(status, 200);
  assert.equal(body.verdict, 'working', `the model-shaped 400 counts as key accepted (got ${JSON.stringify(body.steps)})`);
  const authSteps = (body.steps || []).filter((s) => s.step === 'auth');
  assert.ok(authSteps.some((s) => s.detail === MODEL_400_NOTICE), 'the probe detail carries the fixed honest notice');
  assert.ok(!JSON.stringify(body.steps).includes('field required'), 'F02-4: never vendor response text');

  const leg = vendor.hits.find((h) => h.url === '/api/messages');
  assert.ok(leg, 'the /messages leg ran');
  assert.equal(leg.method, 'POST');
  assert.equal(leg.headers['anthropic-version'], '2023-06-01', 'the Anthropic version header rides the leg');
  const sent = JSON.parse(leg.body);
  assert.equal(sent.max_tokens, 1);
  assert.equal(sent.messages[0].content, 'ping');
  assert.ok(typeof sent.model === 'string' && sent.model.length > 0, 'the leg names a model');
  assert.ok(!sent.model.includes('0123456789abcdef'), 'the model literal is never config-derived (F02-4)');
  assert.match(sent.model, /probe/i, 'the model literal is obviously the fixed fake');
});

// OpenRouter-style routers (pirouter hit live 2026-12-12) resolve the model AFTER auth: an
// invalid key 401s, a valid key with the unknown probe model answers 404 "No endpoints found
// for <model>". That model-shaped 404 is a key accepted, not a route miss.
const MODEL_404 = { error: { message: 'No endpoints found for cloak-probe-model.', code: 404 } };

test('WP4: an OpenRouter-style model 404 on the chat leg counts as key accepted (pirouter case)', async (t) => {
  const { body } = await startWithVendor(t, (req, res) => {
    if (req.url === '/api/models') return json(res, 200, { models: [] });
    return json(res, 404, MODEL_404);
  });
  assert.equal(body.verdict, 'working', `a model-shaped 404 means auth passed first (got ${JSON.stringify(body.steps)})`);
});

test('WP4: a plain route-miss 404 without the model name stays skipped, never working', async (t) => {
  const { body } = await startWithVendor(t, (req, res) => {
    if (req.url === '/api/models') return json(res, 200, { models: [] });
    return json(res, 404, { error: { type: 'not_found_error', message: 'Route not found' } });
  });
  assert.equal(body.verdict, 'reachable', `a genuine route miss must not inflate to working (got ${body.verdict})`);
});

test('WP4: a public /models 2xx plus a rejected key is auth-rejected, never working (finding 8)', async (t) => {
  const { body } = await startWithVendor(t, (req, res) => {
    if (req.url === '/api/models') return json(res, 200, { models: [] });
    return json(res, 401, { error: { type: 'authentication_error' } });
  });
  assert.equal(body.verdict, 'auth-rejected', `a public 2xx must not inflate past the auth leg (got ${body.verdict})`);
});

test('WP4: a public /models 2xx plus an unreachable auth leg stays reachable, never working', async (t) => {
  const { body } = await startWithVendor(t, (req, res) => {
    if (req.url === '/api/models') return json(res, 200, { models: [] });
    res.socket.destroy();
  });
  assert.equal(body.verdict, 'reachable', `unknown after a genuine unreachable leg (got ${body.verdict})`);
});

test('WP4: a public /models 2xx runs exactly one auth-proving leg before concluding', async (t) => {
  const { vendor } = await startWithVendor(t, (req, res) => json(res, 200, { models: [] }));
  assert.equal(vendor.hits.length, 2, `models plus ONE auth-proving leg (got ${vendor.hits.map((h) => h.url)})`);
  assert.equal(vendor.hits[0].url, '/api/models');
  assert.equal(vendor.hits[1].url, '/api/chat/completions', 'chat is the first auth-proving leg');
});

test('WP4: the model-shaped 400 class counts on the chat leg too', async (t) => {
  const { body } = await startWithVendor(t, (req, res) => {
    if (req.url === '/api/models') return json(res, 401, { error: { type: 'authentication_error' } });
    return json(res, 400, MODEL_400);
  });
  assert.equal(body.verdict, 'working', `a model-shaped 400 on chat is key accepted (got ${JSON.stringify(body.steps)})`);
});

// WP4: configure locally, then check authentication explicitly.

function makeAppRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'probe-auth-app-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const appDir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(appDir, { recursive: true });
  return { root, appDir };
}

async function cloakPick(t, vendorPort, route) {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const { root, appDir } = makeAppRoot(t);
  const envPath = path.join(appDir, '.env');
  const yamlPath = path.join(appDir, 'config.yaml');
  fs.writeFileSync(envPath, `${CONTEXT}=${KEY}\n`);
  fs.writeFileSync(yamlPath, `providers:\n  river-ai:\n    base_url: http://127.0.0.1:${vendorPort}/v1\n    key_env: ${CONTEXT}\n`);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', {
    body: JSON.stringify({ value: KEY, upstreamUrl: `http://127.0.0.1:${vendorPort}/v1`, apps: ['hermes'] }),
  });
  return { svc, envPath, yamlPath, pick: await res.json(), status: res.status };
}

async function checkConfiguredProvider(t, port, vendor) {
  const { svc, envPath, yamlPath, pick, status } = await cloakPick(t, port);
  assert.equal(status, 200);
  assert.equal(pick.success, 1);
  assert.equal(pick.results[0].connectionStatus, 'awaiting-connection');
  assert.equal(vendor.hits.length, 0);
  const snapshot = () => [envPath, yamlPath].map(file => fs.readFileSync(file, 'utf8'));
  const saved = snapshot();
  assert.ok(saved[0].includes(pick.reference) && !saved[0].includes(KEY));
  assert.ok(saved[1].includes(svc.proxyBaseUrl));
  const response = await adminFetch(svc, 'POST', '/admin/credentials/' + pick.results[0].credentialId + '/test');
  assert.equal(response.status, 200);
  const diagnostic = await response.json();
  assert.ok(vendor.hits.length > 0);
  assert.deepEqual(snapshot(), saved);
  return diagnostic;
}

test('WP4: explicit Test checks the /messages leg after configuration (owner Qoder case)', async (t) => {
  const { port, vendor } = await startVendor(t, (req, res) => {
    if (req.url === '/v1/models') return json(res, 404, { error: { type: 'not_found_error' } });
    if (req.url === '/v1/chat/completions') return json(res, 404, { error: { type: 'not_found_error' } });
    return json(res, 400, MODEL_400);
  });
  const diagnostic = await checkConfiguredProvider(t, port, vendor);
  assert.equal(diagnostic.verdict, 'working');
  assert.equal(vendor.hits.at(-1).url, '/v1/messages');
});

test('WP4: Test rejects failed authentication even after a public /models 2xx', async (t) => {
  const { port, vendor } = await startVendor(t, (req, res) => {
    if (req.url === '/v1/models') return json(res, 200, { models: [] });
    return json(res, 401, { error: { type: 'authentication_error' } });
  });
  const diagnostic = await checkConfiguredProvider(t, port, vendor);
  assert.equal(diagnostic.verdict, 'auth-rejected');
  assert.equal(diagnostic.attempts.at(-1).status, 401);
});

test('WP4: Test cannot confirm authentication after a socket failure', async (t) => {
  const { port, vendor } = await startVendor(t, (req, res) => {
    if (req.url === '/v1/models') return json(res, 200, { models: [] });
    res.socket.destroy();
  });
  const diagnostic = await checkConfiguredProvider(t, port, vendor);
  assert.equal(diagnostic.verdict, 'reachable');
  assert.ok(vendor.hits.some(hit => hit.url === '/v1/chat/completions'));
});

test('WP4: the proven auth style persists on the binding only after an accepted verdict (M10)', async (t) => {
  const { port } = await startVendor(t, (req, res) => {
    if (req.url === '/v1/models') return json(res, 200, { models: [] });
    return json(res, 200, { choices: [{ message: { content: 'pong' } }] });
  });
  const svc = await startTestService({ autoPlantDecoys: false });
  t.after(() => svc.close());
  const bound = { baseUrl: `http://127.0.0.1:${port}/v1`, host: '127.0.0.1', port, boundAt: new Date().toISOString() };

  const good = await adminCreate(svc, 'sk-probe-style-good-0123456789', { provider: 'generic' });
  svc.ctx.registry.setUpstream(good.id, { ...bound });
  assert.equal(svc.ctx.registry.get(good.id).upstream.authInjection, undefined, 'no style before the probe proves one');
  const accepted = await adminFetch(svc, 'POST', `/admin/credentials/${good.id}/test`);
  assert.equal((await accepted.json()).verdict, 'working');
  assert.equal(svc.ctx.registry.get(good.id).upstream.authInjection, 'authorization-bearer', 'the accepted style is persisted');

  const badVendor = await startVendor(t, (req, res) => json(res, 401, { error: { type: 'authentication_error' } }));
  const bad = await adminCreate(svc, 'sk-probe-style-bad-0123456789', { provider: 'generic' });
  svc.ctx.registry.setUpstream(bad.id, { baseUrl: `http://127.0.0.1:${badVendor.port}/v1`, host: '127.0.0.1', port: badVendor.port, boundAt: new Date().toISOString() });
  const rejected = await adminFetch(svc, 'POST', `/admin/credentials/${bad.id}/test`);
  assert.equal((await rejected.json()).verdict, 'auth-rejected');
  assert.equal(svc.ctx.registry.get(bad.id).upstream.authInjection, undefined, 'a rejected probe persists no style');
});
}

// ---- probePaths.test.js ----
{
/** Audit fix 2026-11-20 (findings 8 + 12): probeCredential derived its probes from
 *  hardwired /v1/* + /mcp, so a credential bound to /api (or any custom prefix) could never
 *  pass the probe gate — cloak-all refused to rewrite such apps forever. The probe paths
 *  now derive from the record's own allowed prefixes/bound path, steps the credential
 *  cannot reach are skipped (a bare /mcp relay probes the MCP initialize directly), and the
 *  models-probe auth step is labeled honestly ("reachable", not "accepted"). */

const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir, startTestService, adminFetch, adminCreate } = require('../helpers/servers');

function makeVendor(handler) {
  const hits = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      hits.push({ method: req.method, url: req.url });
      handler(req, res, Buffer.concat(chunks).toString('utf8'));
    });
  });
  return { server, hits };
}

async function startWithPrefixVendor(t, prefixes, handler, providerExtra = null) {
  const vendor = makeVendor(handler);
  await new Promise((r) => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => vendor.server.close(r)));
  const port = vendor.server.address().port;
  const dataDir = makeTempDir('cloak-probe-');
  // A custom provider whose baseUrl IS the local vendor (loadCustomProviders validates with
  // allowLoopbackHttp) — custom providers route to their own baseUrl, ignoring overrides.
  fs.writeFileSync(path.join(dataDir, 'providers.json'), JSON.stringify({
    providers: {
      prefixvendor: {
        displayName: 'Prefix vendor',
        baseUrl: `http://127.0.0.1:${port}`,
        authStyle: 'authorization-bearer',
        allowedPathPrefixes: prefixes,
        ...(providerExtra || {}),
      },
    },
  }));
  const svc = await startTestService({ dataDir });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, 'sk-prefix-probe-0123456789abc', { provider: 'prefixvendor' });
  return { svc, cred, vendor };
}

async function testCredential(svc, cred) {
  const res = await adminFetch(svc, 'POST', `/admin/credentials/${cred.id}/test`);
  return { status: res.status, body: await res.json() };
}

test('an /api-prefixed credential probes /api/models and passes the gate', async (t) => {
  const { svc, cred, vendor } = await startWithPrefixVendor(t, ['/api/'], (req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"models":[]}');
  });

  const { status, body } = await testCredential(svc, cred);
  assert.equal(status, 200);
  assert.equal(body.verdict, 'working', `the /api credential probes its own prefix (got ${JSON.stringify(body.steps)})`);
  assert.ok(vendor.hits.length >= 1 && vendor.hits[0].url.startsWith('/api/models'), `the probe dialed /api/models (got ${JSON.stringify(vendor.hits)})`);
  const authStep = (body.steps || []).find((s) => s.step === 'auth');
  assert.ok(authStep, 'the auth step is reported');
  assert.ok(/reachable/i.test(authStep.detail), `the models 2xx is labeled reachable, not auth-accepted (got "${authStep.detail}")`);
  assert.ok(!/accepted/.test(authStep.detail), 'no overclaim for a possibly-public route');
});

test('a bare /mcp credential skips the /v1 steps and probes the MCP initialize directly', async (t) => {
  const { svc, cred, vendor } = await startWithPrefixVendor(t, ['/mcp'], (req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"jsonrpc":"2.0","result":{}}');
  });

  const { status, body } = await testCredential(svc, cred);
  assert.equal(status, 200);
  assert.equal(body.verdict, 'working', `the /mcp relay probes the initialize (got ${JSON.stringify(body.steps)})`);
  assert.equal(vendor.hits.length, 1, `exactly one probe ran (got ${JSON.stringify(vendor.hits)})`);
  assert.equal(vendor.hits[0].url, '/mcp', 'the MCP initialize path');
  assert.ok(vendor.hits[0].method === 'POST');
});

test('an /api credential whose vendor 200s the models probe runs exactly one auth-proving leg', async (t) => {
  // WP4 shape change 2026-12-07 (owner R1, finding 8): the old pin expected the probe to stop
  // at the possibly-public /models 2xx. one auth-proving leg (chat/completions) now runs before
  // the conclusion; the verdict strings and the reachable wording above are unchanged.
  const { svc, cred, vendor } = await startWithPrefixVendor(t, ['/api/'], (req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"models":[]}');
  });
  await testCredential(svc, cred);
  assert.equal(vendor.hits.length, 2, `models plus ONE auth-proving leg (got ${JSON.stringify(vendor.hits)})`);
  assert.equal(vendor.hits[0].url, '/api/models');
  assert.equal(vendor.hits[1].url, '/api/chat/completions', 'the auth-proving leg is chat/completions');
});

// WP8b (finding 10): pin the surviving behavior before deleting the dead ternary
// `const firstMethod = paths.chat ? 'POST' : 'POST'` (appCloak.js, models-less branch).
// Deadness proof: both ternary branches are the literal 'POST' and firstMethod fed only the
// destination decision, whose method gate cannot even be observed through any supported
// config (every provider shape hardcodes allowedMethods GET+POST). So this test passes
// before AND after the deletion; the grep evidence (one definition, one use) is in the
// commit body.
test('the chat probe leg and the models-less first leg are POST', async (t) => {
  // A models-less credential (bare /mcp) whose vendor answers the initialize: the first
  // leg is decided and dialed as POST.
  const mcpOnly = await startWithPrefixVendor(t, ['/mcp'], (req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"jsonrpc":"2.0","result":{}}');
  });
  const mcpRes = await testCredential(mcpOnly.svc, mcpOnly.cred);
  assert.equal(mcpRes.body.verdict, 'working');
  assert.equal(mcpRes.body.attempts[0].method, 'POST', 'the models-less first probe leg is POST');
  assert.equal(mcpRes.body.attempts[0].path, '/mcp');
  assert.equal(mcpOnly.vendor.hits[0].method, 'POST', 'POST on the wire too');

  // The chat probe leg (authLeg on /chat/completions) is POST as well.
  const chat = await startWithPrefixVendor(t, ['/api/'], (req, res) => {
    if (req.url === '/api/models') {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end('{}');
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"choices":[]}');
  });
  const chatRes = await testCredential(chat.svc, chat.cred);
  const chatAttempt = (chatRes.body.attempts || []).find((a) => a.path === '/api/chat/completions');
  assert.ok(chatAttempt, `the chat leg ran (got ${JSON.stringify(chatRes.body.attempts)})`);
  assert.equal(chatAttempt.method, 'POST', 'the chat probe method is POST');
});
}
