'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: swapThrottleCap.test.js, usageTruth.test.js, caps.test.js, mintKernelPeer.test.js

// ---- swapThrottleCap.test.js ----
{
/** Audit fix 2026-11-20 (finding 3): /admin/swap was an unthrottled vault-membership oracle
 *  ("is this value one of my keys?" — created:false on a hit) with unbounded credential
 *  growth. It is now throttled like the M3 scrub route, and the credential count is capped
 *  on the create and swap paths (an already-stored value still resolves idempotently at the
 *  cap). */

const test = require('node:test');
const assert = require('node:assert');
const { makeTempDir, startTestService, adminFetch, adminCreate } = require('../helpers/servers');

function swap(svc, value, extra = {}) {
  return fetch(`${svc.baseUrl}/admin/swap`, {
    method: 'POST',
    headers: { authorization: `Bearer ${svc.shieldToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ value, ...extra }),
  });
}

test('swap: the membership oracle is rate-limited', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  // 60 distinct values pass (none stored — every answer says created:false, which is
  // exactly the oracle the limiter bounds); the 61st inside the window is refused 429.
  let last = null;
  for (let i = 0; i < 60; i++) {
    last = await swap(svc, `sk-never-stored-${String(i).padStart(3, '0')}-0123456789abcdef`);
    assert.notEqual(last.status, 429, `probe ${i + 1} of 60 fits the window`);
  }
  const flooded = await swap(svc, 'sk-never-stored-061-0123456789abcdef');
  assert.equal(flooded.status, 429, `the 61st probe is refused (got ${flooded.status})`);
  const body = await flooded.json();
  assert.equal(body.error, 'rate_limited');
  assert.ok(body.retryAfterMs > 0, 'the refusal carries a retry hint');
});

test('swap and create: the credential count is capped', async (t) => {
  const dataDir = makeTempDir('cloak-cap-');
  const svc = await startTestService({ dataDir, maxCredentials: 3 });
  t.after(() => svc.close());

  for (let i = 0; i < 3; i++) {
    const r = await swap(svc, `sk-cap-fill-${i}-0123456789abcdef`);
    assert.equal(r.status, 200, `swap ${i + 1} of 3 creates`);
  }
  const overSwap = await swap(svc, 'sk-cap-over-0123456789abcdef');
  assert.equal(overSwap.status, 409, 'a swap past the cap is refused');
  assert.equal((await overSwap.json()).error, 'credential_cap_reached');

  const overCreate = await adminFetch(svc, 'POST', '/admin/credentials', { body: JSON.stringify({ value: 'sk-cap-create-0123456789abcdef', provider: 'mock-provider' }) });
  assert.equal(overCreate.status, 409, 'a create past the cap is refused');

  // Idempotence survives the cap: an ALREADY-STORED value still resolves to its reference.
  const first = await swap(svc, 'sk-cap-fill-0-0123456789abcdef');
  assert.equal(first.status, 200, 'an already-stored value resolves at the cap');
  assert.equal((await first.json()).created, false, 'the answer is the existing reference, not a new record');
});

test('create: the cap counts from the whole registry', async (t) => {
  const svc = await startTestService({ maxCredentials: 2 });
  t.after(() => svc.close());
  await adminCreate(svc, 'sk-count-1-0123456789abcdef');
  await adminCreate(svc, 'sk-count-2-0123456789abcdef');
  const third = await adminFetch(svc, 'POST', '/admin/credentials', { body: JSON.stringify({ value: 'sk-count-3-0123456789abcdef', provider: 'mock-provider' }) });
  assert.equal(third.status, 409, 'create is capped against the whole registry, not per route');
  assert.equal((await third.json()).error, 'credential_cap_reached');
});
}

// ---- usageTruth.test.js ----
{
/** Usage truth + provider names (owner spec 2026-11-14).
 *
 *  USAGE: a use is a call the vendor actually received. Transport failures and the
 *  service's own probes (x-cloak-probe) are refunded; the stored counters were reset
 *  once at boot (marker-gated) so the inflated 401-retry history is gone.
 *  PROVIDER NAMES: consumer apps' built-in providers surface their name from the
 *  config's provider block even when the config carries no base url (OpenCode ->
 *  OpenRouter with just an api key).
 */

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminFetch } = require('../helpers/servers');

async function usageOf(svc, id) {
  const res = await adminFetch(svc, 'GET', '/admin/credentials');
  const body = await res.json();
  const rec = (body.credentials || []).find(c => c.id === id);
  return rec ? ((rec.usage && rec.usage.count) || 0) : null;
}

test('usage truth: a forwarded call counts; probes and dead transports do not', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const svc = await startTestService();
  t.after(() => svc.close());
  const vendor = `http://127.0.0.1:${svc.providerPort}/v1`;

  const live = await adminFetch(svc, 'POST', '/admin/swap', {
    body: JSON.stringify({ value: 'sk-usage-live-key-0123456789abcdef', provider: 'generic', upstreamUrl: vendor }),
  });
  const liveBody = await live.json();
  assert.equal(liveBody.routing, 'proxy', 'the live credential routes via its binding');

  const call = await fetch(`${svc.proxyBaseUrl}/v1/chat/completions`, {
    method: 'POST',
    headers: { authorization: `Bearer ${liveBody.reference}`, 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'x', messages: [] }),
  });
  assert.equal(call.status, 200, `the forwarded call reaches the vendor (got ${call.status})`);
  assert.equal(await usageOf(svc, liveBody.id), 1, 'a forwarded call the vendor received counts once');

  const probe = await fetch(`${svc.proxyBaseUrl}/v1/models`, {
    headers: { authorization: `Bearer ${liveBody.reference}`, 'x-cloak-probe': svc.ctx.probeToken },
  });
  assert.ok(probe.status < 500, `the service's own probe reaches the vendor (got ${probe.status})`);
  assert.equal(await usageOf(svc, liveBody.id), 1, "the service's own probe is not usage");
  const forged = await fetch(`${svc.proxyBaseUrl}/v1/models`, {
    headers: { authorization: `Bearer ${liveBody.reference}`, 'x-cloak-probe': '1' },
  });
  assert.ok(forged.status < 500, 'a client header alone still reaches the vendor');
  assert.equal(await usageOf(svc, liveBody.id), 2, 'a client-supplied probe header does NOT refund usage');

  const dead = await adminFetch(svc, 'POST', '/admin/swap', {
    body: JSON.stringify({ value: 'sk-usage-dead-key-0123456789abcdef', provider: 'generic', upstreamUrl: 'http://127.0.0.1:9/v1' }),
  });
  const deadBody = await dead.json();
  const refused = await fetch(`${svc.proxyBaseUrl}/v1/models`, {
    headers: { authorization: `Bearer ${deadBody.reference}` },
  });
  assert.equal(refused.status, 502, 'the dead transport refuses');
  assert.equal(await usageOf(svc, deadBody.id), 0, 'a call the vendor never received does not count');
});

test('provider names: an OpenCode built-in provider (api key only, no base url) lists its name', async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'provname-app-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const ocDir = path.join(root, '.config', 'opencode');
  fs.mkdirSync(ocDir, { recursive: true });
  fs.writeFileSync(path.join(ocDir, 'opencode.json'), JSON.stringify({
    $schema: 'https://opencode.ai/config.json',
    provider: {
      openrouter: {
        npm: '@ai-sdk/openrouter',
        options: { apiKey: 'sk-or-usage-test-key-0123456789' },
      },
    },
  }, null, 2));

  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const res = await adminFetch(svc, 'GET', '/admin/apps/scan');
  assert.equal(res.status, 200);
  const body = await res.json();
  const keys = [];
  for (const app of body.apps || []) {
    for (const cfg of app.configs || []) {
      for (const k of cfg.keys || []) keys.push({ app: app.id, ...k });
    }
  }
  const row = keys.find(k => (k.context || '').includes('apiKey'));
  assert.ok(row, 'the OpenCode key is scanned');
  assert.equal(row.app, 'opencode');
  assert.equal(row.providerName, 'openrouter', 'the provider block name surfaces');
  assert.equal(row.baseUrl, null, 'a built-in provider with no base url pairs none');
});
}

// ---- caps.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminCreate } = require('../helpers/servers');
const S = require('../fixtures/secrets');

test('spend cap: proxy refuses after maxRequests and reports 429 (gap G3)', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI, { maxRequests: 2 });
  const call = () => fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    method: 'POST', headers: { authorization: `Bearer ${cred.reference}`, 'content-type': 'application/json' }, body: '{}',
  });

  assert.equal((await call()).status, 200);
  assert.equal((await call()).status, 200);
  const third = await call();
  assert.equal(third.status, 429);
  assert.equal((await third.json()).error, 'spend_cap_reached');

  // The cap is persisted in metadata; the secret is not involved.
  const list = await (await fetch(`${svc.baseUrl}/admin/credentials`, {
    headers: { authorization: `Bearer ${svc.adminToken}` },
  })).json();
  const rec = list.credentials.find(c => c.id === cred.id);
  assert.equal(rec.caps.maxRequests, 2);
  assert.equal(rec.usage.count, 2);
});

test('rate limit: burst beyond count/windowMs is 429 with retryAfterMs, then recovers', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  // The window must outlast the burst: each call is a real proxy round-trip, and under
  // parallel test load a 400 ms window could roll before the third call and let it pass.
  const WINDOW = 2000;
  const cred = await adminCreate(svc, S.SYNTH_OPENAI, { rateLimit: { count: 2, windowMs: WINDOW } });
  const call = () => fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    method: 'POST', headers: { authorization: `Bearer ${cred.reference}`, 'content-type': 'application/json' }, body: '{}',
  });

  assert.equal((await call()).status, 200);
  assert.equal((await call()).status, 200);
  const limited = await call();
  assert.equal(limited.status, 429);
  const body = await limited.json();
  assert.equal(body.error, 'rate_limited');
  assert.ok(body.retryAfterMs >= 1 && body.retryAfterMs <= WINDOW, `retryAfterMs is the remaining window (${body.retryAfterMs})`);

  await new Promise(r => setTimeout(r, WINDOW + 150));
  assert.equal((await call()).status, 200, 'recovers after the window');
});

test('caps validation: invalid values are rejected, uncapped references work freely', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  const bad = await fetch(`${svc.baseUrl}/admin/credentials`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${svc.adminToken}` },
    body: JSON.stringify({ value: 'x', provider: 'mock-provider', maxRequests: -5 }),
  });
  assert.equal(bad.status, 400);

  const badRl = await fetch(`${svc.baseUrl}/admin/credentials`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${svc.adminToken}` },
    body: JSON.stringify({ value: 'x', provider: 'mock-provider', rateLimit: { count: 2, windowMs: 5 } }),
  });
  assert.equal(badRl.status, 400);

  const cred = await adminCreate(svc, S.SYNTH_OPENAI); // no caps
  for (let i = 0; i < 4; i++) {
    const res = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
      method: 'POST', headers: { authorization: `Bearer ${cred.reference}`, 'content-type': 'application/json' }, body: '{}',
    });
    assert.equal(res.status, 200, 'uncapped reference works');
  }
});

test('hardening: security headers present and error paths never leak stack traces', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  const page = await fetch(`${svc.baseUrl}/`);
  assert.equal(page.headers.get('content-security-policy')?.includes("default-src 'self'"), true, 'CSP on composer page');
  assert.equal(page.headers.get('x-frame-options'), 'DENY');
  assert.equal(page.headers.get('x-content-type-options'), 'nosniff');
  // F05-3 (audit 2026-11-28): form-action is not inherited from default-src.
  assert.match(page.headers.get('content-security-policy') || '', /form-action 'self'/);

  // Error-path fuzz: malformed inputs must yield clean JSON errors, no stack traces.
  const probes = [
    ['POST', '/api/chat', 'not-json'],
    ['POST', '/api/chat', '{"message":'] ,           // broken JSON
    ['POST', '/admin/credentials', 'garbage'],        // requires token anyway
    ['GET', '/proxy/v1/%zz', null],                   // malformed encoding
  ];
  for (const [method, path, rawBody] of probes) {
    const res = await fetch(`${svc.baseUrl}${path}`, {
      method,
      headers: { 'content-type': 'application/json' },
      body: rawBody ?? undefined,
    });
    const text = await res.text();
    assert.ok(!text.includes('node_modules') && !text.includes('\n    at '), `no stack trace for ${method} ${path}`);
    try { JSON.parse(text); } catch { assert.fail(`error response not JSON for ${path}: ${text.slice(0, 80)}`); }
  }
});

test('per-vendor auth injection: proxy sends the header style the real provider requires', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  // The mock provider is the allowlisted destination for the mock provider key; for real
  // providers the destination is https and the header differs. Verify the mapping end-to-end
  // through the registry + policy layer without touching the network:
  const { evaluateProxyRequest, buildAuthHeaders } = require('../../src/cloak-core/policy');
  const d = evaluateProxyRequest({ id: 'x', provider: 'anthropic', policy: { allowedPathPrefixes: ['/v1/'] } },
    { method: 'POST', pathSuffix: '/v1/messages' });
  const headers = { ...buildAuthHeaders(d.authInjection, 'sk-ant-real') };
  assert.ok(!headers.authorization, 'anthropic keys do NOT go in Authorization');
  assert.equal(headers['x-api-key'], 'sk-ant-real');
  void svc;
});
}

// ---- mintKernelPeer.test.js ----
{
/** Item 2 (2026-11-22): the reveal-grant mint is gated by a SERVICE-ISSUED one-time
 *  attestation, not by port ownership or argv. The old rule trusted the kernel TCP table
 *  to name the PID that owns port 8788 and its `cloak.js shield` command line. A same-user
 *  process can stop the Shield, bind that port, spawn with that argv, and read the shield
 *  token — all three "kernel facts" are forgeable in this threat model. The attestation is
 *  a nonce held in server memory, created only after the Shield reports its completed
 *  keyboard-verified card, bound to a credential, short-lived and consumed once. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const { makeTempDir, startTestService, scopeFetch } = require('../helpers/servers');

const SHIELD_CALLER = 4242;
const SHIELD_ROLE = {
  image: 'C:\\ProgramData\\Cloak\\node.exe',
  cmdline: '"D:\\sample workspace\\cloak-api\\bin\\cloak.js" shield',
};
const GRANT = 'aabbccddeeff00112233445566778899';
const CRED = 'cred_000000000000000000000000';

function netstatFor(callerPid, brokerPid = callerPid) {
  return (ra, rp, la, lp) =>
    (callerPid ? `  TCP    ${ra}:${rp}         ${la}:${lp}        ESTABLISHED     ${callerPid}\r\n` : '') +
    (brokerPid ? `  TCP    127.0.0.1:8788     0.0.0.0:0              LISTENING       ${brokerPid}\r\n` : '');
}
function processRoleFor(pid, role) {
  return (asked) => (asked === pid ? role : null);
}
function ownerSid() {
  return require('node:child_process').execSync(
    'powershell -NoProfile -Command "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"',
    { encoding: 'utf8' }).trim();
}
function mint(svc, credId = CRED, grant = GRANT) {
  return fetch(`${svc.baseUrl}/admin/reveal/grant`, {
    method: 'POST',
    headers: { authorization: `Bearer ${svc.shieldToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ grant, credId }),
  });
}
async function dialogAck(svc, credId, granted = true, proofOverride = null) {
  const ch = await scopeFetch(svc, 'shield', 'POST', '/admin/reveal/dialog/challenge', {
    body: JSON.stringify({ credId }),
  });
  const { challenge } = await ch.json();
  return scopeFetch(svc, 'shield', 'POST', '/admin/reveal/dialog/ack', {
    body: JSON.stringify({ credId, granted, proof: proofOverride || challenge }),
  });
}
async function readHistory(svc) {
  const res = await fetch(`${svc.baseUrl}/admin/history?all=1`, { headers: { authorization: `Bearer ${svc.adminToken}` } });
  return res.json();
}
async function waitForPipe(svc) {
  for (let i = 0; i < 40; i++) {
    if (svc.ctx && svc.ctx.pipeLane) return svc.ctx.pipeLane.pipeName;
    await new Promise((r) => setTimeout(r, 250));
  }
  return null;
}

test('mint: port 8788 ownership plus forged argv is NOT an attestation', async (t) => {
  const svc = await startTestService({
    dataDir: makeTempDir('cloak-mint-'),
    pipeLane: 'on', pipeOwnerSid: ownerSid(),
    identityNetstat: netstatFor(SHIELD_CALLER),
    identityProcessRole: processRoleFor(SHIELD_CALLER, SHIELD_ROLE),
    // No dialog ack. The attacker owns the port and forges the argv.
  });
  t.after(() => svc.close());
  assert.ok(await waitForPipe(svc), 'the secret pipe lane is up');

  const res = await mint(svc);
  assert.equal(res.status, 403, 'forgeable facts cannot mint');
  assert.equal((await res.json()).error, 'mint_requires_dialog');
});

test('mint: the real Shield path mints after its keyboard-verified dialog', async (t) => {
  const svc = await startTestService({
    dataDir: makeTempDir('cloak-mint-'),
    identityNetstat: netstatFor(SHIELD_CALLER),
    identityProcessRole: processRoleFor(SHIELD_CALLER, SHIELD_ROLE),
  });
  t.after(() => svc.close());

  assert.equal((await dialogAck(svc, CRED)).status, 200);
  const res = await mint(svc);
  assert.equal(res.status, 200, `the Shield path mints (got ${res.status}: ${JSON.stringify(await res.json().catch(() => ({})))})`);
});

test('mint: a denial of the card leaves no approval — a later granted:true report is required', async (t) => {
  const svc = await startTestService({
    dataDir: makeTempDir('cloak-mint-'),
    identityNetstat: netstatFor(SHIELD_CALLER),
    identityProcessRole: processRoleFor(SHIELD_CALLER, SHIELD_ROLE),
  });
  t.after(() => svc.close());

  assert.equal((await dialogAck(svc, CRED, false)).status, 200);
  const denied = await mint(svc);
  assert.equal(denied.status, 403, 'a denied card issues nothing');
  assert.equal((await denied.json()).error, 'mint_requires_dialog');
});

test('mint: a fabricated card proof is refused — only a service-issued challenge counts', async (t) => {
  const svc = await startTestService({
    dataDir: makeTempDir('cloak-mint-proof-'),
    identityNetstat: netstatFor(SHIELD_CALLER),
    identityProcessRole: processRoleFor(SHIELD_CALLER, SHIELD_ROLE),
  });
  t.after(() => svc.close());

  const forged = await dialogAck(svc, CRED, true, 'deadbeefdeadbeefdeadbeefdeadbeef');
  assert.equal(forged.status, 403, 'a made-up proof cannot stand in for the card');
  assert.equal((await forged.json()).error, 'dialog_proof_invalid');
  const res = await mint(svc);
  assert.equal(res.status, 403, 'no approval was recorded');
});

test('mint: a card proof is single-use — replay is refused', async (t) => {
  const svc = await startTestService({
    dataDir: makeTempDir('cloak-mint-replay-'),
    identityNetstat: netstatFor(SHIELD_CALLER),
    identityProcessRole: processRoleFor(SHIELD_CALLER, SHIELD_ROLE),
  });
  t.after(() => svc.close());

  const ch = await scopeFetch(svc, 'shield', 'POST', '/admin/reveal/dialog/challenge', {
    body: JSON.stringify({ credId: CRED }),
  });
  const { challenge } = await ch.json();
  const body = JSON.stringify({ credId: CRED, granted: true, proof: challenge });
  const first = await scopeFetch(svc, 'shield', 'POST', '/admin/reveal/dialog/ack', { body });
  assert.equal(first.status, 200);
  const replay = await scopeFetch(svc, 'shield', 'POST', '/admin/reveal/dialog/ack', { body });
  assert.equal(replay.status, 403, 'the same proof cannot approve twice');
});

test('mint: one attestation per approval — the nonce is server-issued, not caller-chosen', async (t) => {
  const svc = await startTestService({
    dataDir: makeTempDir('cloak-mint-'),
    identityNetstat: netstatFor(SHIELD_CALLER),
    identityProcessRole: processRoleFor(SHIELD_CALLER, SHIELD_ROLE),
  });
  t.after(() => svc.close());

  await dialogAck(svc, CRED);
  const res = await mint(svc, CRED, '11112222333344445555666677778888');
  assert.equal(res.status, 200);
  const { attestation } = await res.json();
  assert.match(attestation, /^[0-9a-f]{32}$/);
  assert.notEqual(attestation, '11112222333344445555666677778888', 'the nonce did not come from the caller');
  const again = await mint(svc);
  assert.equal(again.status, 403, 'one approval mints once');
});

test('mint: an attestation expires after its short TTL', async (t) => {
  const svc = await startTestService({
    dataDir: makeTempDir('cloak-mint-ttl-'),
    attestationTtlMs: 25,
    identityNetstat: netstatFor(SHIELD_CALLER),
    identityProcessRole: processRoleFor(SHIELD_CALLER, SHIELD_ROLE),
  });
  t.after(() => svc.close());

  await dialogAck(svc, CRED);
  await new Promise((r) => setTimeout(r, 60));
  const res = await mint(svc);
  assert.equal(res.status, 403, 'an expired approval issues nothing');
  assert.equal((await res.json()).error, 'mint_requires_dialog');
});

test('mint: the pipe lane itself still cannot mint (channel is not identity)', async (t) => {
  const stateDir = makeTempDir('cloak-mint-');
  const svc = await startTestService({
    dataDir: stateDir,
    pipeLane: 'on', pipeOwnerSid: ownerSid(),
    identityNetstat: netstatFor(SHIELD_CALLER),
    identityProcessRole: processRoleFor(SHIELD_CALLER, SHIELD_ROLE),
  });
  t.after(() => svc.close());
  assert.ok(await waitForPipe(svc), 'the secret pipe lane is up');

  const pipe = svc.ctx.pipeLane.pipeName;
  const answer = await new Promise((resolve, reject) => {
    const sock = net.connect(pipe, () => {
      sock.write(JSON.stringify({ hello: { token: svc.shieldToken, pid: SHIELD_CALLER, port: 55555 } }) + '\n');
      sock.write(JSON.stringify({ id: 1, method: 'POST', url: '/admin/reveal/grant', body: JSON.stringify({ grant: GRANT, credId: CRED }) }) + '\n');
    });
    let buf = '';
    const giveUp = setTimeout(() => reject(new Error('pipe-timeout')), 10000);
    sock.on('data', (d) => {
      buf += String(d);
      if (buf.split('\n').filter(Boolean).length >= 2) { sock.end(); clearTimeout(giveUp); resolve(buf); }
    });
    sock.on('error', (e) => { clearTimeout(giveUp); reject(e); });
  });
  const mintLine = answer.split('\n').map((l) => { try { return JSON.parse(l); } catch { return null; } }).find((o) => o && o.id === 1);
  assert.ok(mintLine, 'the pipe answered the mint call');
  assert.equal(mintLine.result.status, 403, 'the pipe mint stays retired');
  assert.equal(mintLine.result.body.error, 'mint_requires_verified_process');
});

// ---- Isolated mode: the card is a SYSTEM process, not a Shield-token HTTP flow ----------
const GRANT_ISO = '11223344556677889900aabbccddeeff';

async function waitFor(predicate, ms = 6000) {
  const start = Date.now();
  while (Date.now() - start < ms) {
    if (predicate()) return true;
    await new Promise((r) => setTimeout(r, 50));
  }
  return false;
}

async function isolatedSvc(t) {
  const dir = makeTempDir('cloak-iso-mint-');
  fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ mode: 'isolated', vaultDir: dir }));
  const launched = [];
  const svc = await startTestService({
    dataDir: dir, demo: true, vaultMode: 'isolated', autoPlantDecoys: false,
    pipeLane: 'on', pipeOwnerSid: ownerSid(),
    // F06-1: the pipe proves the process, so pin this test process as the Shield.
    identityNetstat: netstatFor(SHIELD_CALLER),
    systemCardLauncher: async (args) => { launched.push(args); return { launched: true }; },
  });
  t.after(() => svc.close());
  assert.ok(await waitForPipe(svc), 'the secret pipe lane is up');
  assert.ok(await waitFor(() => !!svc.ctx.attestLane), 'the SYSTEM attest lane is up');
  assert.equal(svc.ctx.attestLane.verified, true, 'the attest lane DACL verified');
  return { svc, launched };
}

function pipeIso(svc, msg) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(svc.ctx.pipeLane.pipeName);
    let buf = '';
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('pipe-timeout')); }, 10000);
    const send = (o) => sock.write(JSON.stringify(o) + '\n');
    sock.on('connect', () => send({ hello: { token: svc.shieldToken, pid: SHIELD_CALLER, port: 55555 } }));
    sock.on('data', (d) => {
      buf += String(d);
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 1);
        let msg2;
        try { msg2 = JSON.parse(line); } catch { continue; }
        if (msg2.ready !== undefined) { send(msg); continue; }
        clearTimeout(timer);
        sock.end();
        resolve(msg2);
        return;
      }
    });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

test('isolated: a shield-token card requester cannot approve without the SYSTEM secret', async (t) => {
  const { svc, launched } = await isolatedSvc(t);
  const started = pipeIso(svc, {
    id: 1, method: 'POST', url: '/admin/reveal/confirm/start',
    body: JSON.stringify({ credId: CRED, grant: GRANT_ISO }),
  });
  assert.ok(await waitFor(() => launched.length === 1), 'the service launched a SYSTEM card');
  const secret = launched[0].secret;
  assert.match(secret, /^[0-9a-f]{32}$/);

  // The attacker has the readable Shield token but not the card's one-time secret.
  const guessed = '0'.repeat(32);
  assert.equal(svc.ctx.attestAuth(guessed), false, 'a guessed secret is not an attest peer');
  const forged = await svc.ctx.attestOnCall({ secret: guessed, credId: CRED, granted: true });
  assert.equal(forged.ok, false, 'a forged approval is refused');
  assert.equal(forged.error, 'invalid_secret');

  // No attestation exists: a reveal with the caller-chosen grant is denied.
  const stolen = await pipeIso(svc, {
    id: 2, method: 'POST', url: `/admin/credentials/${CRED}/reveal`, body: JSON.stringify({ grant: GRANT_ISO }),
  });
  assert.equal(stolen.result.status, 403, 'the shield-token path cannot reveal a real key');
  assert.equal(stolen.result.body.error, 'reveal_needs_broker');

  // Let the card answer "denied" so the blocking start call resolves for cleanup.
  const denied = await svc.ctx.attestOnCall({ secret, credId: CRED, granted: false });
  assert.equal(denied.approved, false);
  const answer = await started;
  assert.equal(answer.result.body.approved, false, 'the requester learns only that the card was denied');
});

test('isolated: expired card reports timeout and cannot be replayed', async t => {
  const { svc, launched } = await isolatedSvc(t);
  const started = pipeIso(svc, {
    id: 1, method: 'POST', url: '/admin/reveal/confirm/start',
    body: JSON.stringify({ credId: CRED, grant: GRANT_ISO }),
  });
  assert.ok(await waitFor(() => launched.length === 1));
  const secret = launched[0].secret;
  await svc.ctx.attestOnCall({ secret, credId: CRED, granted: false, expired: true });
  const answer = (await started).result.body;
  assert.equal(answer.approved, false);
  assert.equal(answer.outcome, 'expired');
  assert.equal((await svc.ctx.attestOnCall({ secret, credId: CRED, granted: true })).ok, false);
});

test('isolated: the three HTTP dialog/mint routes are unreachable', async (t) => {
  const { svc } = await isolatedSvc(t);
  for (const route of ['/admin/reveal/dialog/challenge', '/admin/reveal/dialog/ack', '/admin/reveal/grant']) {
    const res = await scopeFetch(svc, 'shield', 'POST', route, { body: JSON.stringify({ credId: CRED, grant: GRANT_ISO }) });
    assert.equal(res.status, 404, `${route} is retired in isolated mode`);
    assert.equal((await res.json()).error, 'route_retired');
  }
  const page = await scopeFetch(svc, 'page', 'POST', '/admin/reveal/grant', { body: JSON.stringify({}) });
  assert.equal(page.status, 404, 'even an admin-scope caller cannot reach the retired route');
});

test('identity: an ack from a peer that does not own the broker port is refused, and the mint hop still strikes the stun board', async (t) => {
  const OTHER_PEER = 9999;
  const svc = await startTestService({
    dataDir: makeTempDir('cloak-mint-'),
    identityNetstat: netstatFor(SHIELD_CALLER, OTHER_PEER),
    identityProcessRole: processRoleFor(SHIELD_CALLER, SHIELD_ROLE),
  });
  t.after(() => svc.close());

  // A1 rule: the ack is gated on the kernel identity. The caller here is not the process
  // owning the broker's listening socket, so identity.resolve classes it 'unknown' and the
  // ack is refused — a correct nonce from a non-Shield process buys nothing.
  const ack = await dialogAck(svc, CRED);
  assert.equal(ack.status, 403, 'a peer that does not own the broker port cannot ack the dialog');
  assert.equal((await ack.json()).error, 'ack_peer_not_shield', 'the refusal is the identity class, not the proof');

  // No ack, so no approval exists: the mint is refused for want of the approval the gate
  // withheld. This is the gate's consequence, asserted rather than assumed.
  const res = await mint(svc);
  assert.equal(res.status, 403, 'the mint is refused because the ack that issues an approval was refused');
  assert.equal((await res.json()).error, 'mint_requires_dialog');

  // On the mint hop identity stays advisory: the same kernel-true mismatch is recorded as
  // an offense instead of gating the call.
  const history = await readHistory(svc);
  assert.ok(JSON.stringify(history).includes('"action":"stun"'), 'the kernel-true mismatch still feeds the stun board');
});

// ---- 4.5: the confirm/ack gate needs the pinned Shield PID, not just the shield token ----
function shieldPost(svc, p, body) {
  return fetch(`${svc.baseUrl}${p}`, {
    method: 'POST',
    headers: { authorization: `Bearer ${svc.shieldToken}`, 'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
}
/** Queue a tray confirm from the page and return the reqId the Shield would ack. */
async function pendingConfirmReqId(svc) {
  const ask = await scopeFetch(svc, 'page', 'POST', '/admin/reveal/mode', { body: JSON.stringify({ mode: 'tray' }) });
  if (ask.status !== 202) return null;
  const poll = await fetch(`${svc.baseUrl}/admin/shield/command`, { headers: { authorization: `Bearer ${svc.shieldToken}` } });
  const cmd = (await poll.json()).command;
  return cmd && cmd.reqId ? cmd.reqId : null;
}

test('4.5 confirm ack: a shield-token holder that is NOT the pinned Shield cannot grant a confirm', async (t) => {
  // The pipe shim restamps every pipe call as shield scope and shield-token.json is readable
  // by any same-user process, so scope alone said "holds a readable file". The kernel PID is
  // the identity: here the caller (424242) is not the process that owns the broker port.
  const OUTSIDER = 424242;
  const svc = await startTestService({
    dataDir: makeTempDir('cloak-ack-id-'),
    identityNetstat: netstatFor(OUTSIDER, SHIELD_CALLER),
    identityProcessRole: processRoleFor(OUTSIDER, null),
  });
  t.after(() => svc.close());

  const reqId = await pendingConfirmReqId(svc);
  assert.ok(reqId, 'a tray confirm is pending for the owner');
  const refused = await shieldPost(svc, '/admin/confirm/ack', { granted: true, reqId });
  assert.equal(refused.status, 403, 'a non-pinned token holder cannot ack');
  assert.equal((await refused.json()).error, 'ack_peer_not_pinned');
  const state = await (await scopeFetch(svc, 'page', 'GET', '/admin/confirm/state')).json();
  assert.equal(state.grantKind, null, 'no grant was minted by the refusal');
});

test('4.5 confirm ack: the process pinned as the Shield still acks — the gate is identity, not a blanket refusal', async (t) => {
  const svc = await startTestService({
    dataDir: makeTempDir('cloak-ack-id-'),
    // The caller IS the broker owner, and the boot pin reads that same PID.
    identityNetstat: netstatFor(SHIELD_CALLER),
    identityProcessRole: processRoleFor(SHIELD_CALLER, SHIELD_ROLE),
  });
  t.after(() => svc.close());

  const reqId = await pendingConfirmReqId(svc);
  assert.ok(reqId, 'a tray confirm is pending for the owner');
  const ack = await shieldPost(svc, '/admin/confirm/ack', { granted: true, reqId });
  assert.equal(ack.status, 200, 'the pinned Shield acks as before');
  const state = await (await scopeFetch(svc, 'page', 'GET', '/admin/confirm/state')).json();
  assert.ok(state.grantKind, 'the acknowledged confirm produced the grant');
});
}
