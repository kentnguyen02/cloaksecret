'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: dnsPin.test.js, dnsPinForward.test.js, phase4Exfil.test.js

// ---- dnsPin.test.js ----
{
/** S9 (security-v2, owner-ordered 2026-11-19): the forward-time DNS re-check. The bind-time
 *  guard (assertPublicDestination) validates the destination ONCE; this wall re-checks the
 *  resolution on every forward — a hostname that drifts into a private/loopback range after
 *  the bind gets its proxied calls REFUSED + alarmed, because forwarding would hand the real
 *  key to a local listener. Normal agent traffic (stable public DNS) is byte-for-byte
 *  unchanged; operator overrides and the local-vendor escape skip the check. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir, startTestService, adminCreate, scopeFetch } = require('../helpers/servers');

const PROVIDER_DEF = {
  s9vendor: {
    displayName: 'S9 test vendor',
    baseUrl: 'https://vendor.example/v1',
    authStyle: 'authorization-bearer',
    allowedPathPrefixes: ['/v1/'],
  },
};

async function startWithCustomProvider(t, { dnsLookup, overrides = null, upstreamDial } = {}) {
  const dataDir = makeTempDir('cloak-s9-');
  fs.writeFileSync(path.join(dataDir, 'providers.json'), JSON.stringify({ providers: PROVIDER_DEF }));
  const svc = await startTestService({ dataDir, dnsLookup, upstreamOverrides: overrides, upstreamDial });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, 'sk-s9-probe-0123456789abcdef', { provider: 's9vendor' });
  return { svc, cred };
}

function forward(svc, cred) {
  return scopeFetch(svc, 'page', 'POST', '/proxy/v1/chat/completions', {
    headers: { authorization: `Bearer ${cred.reference}`, 'content-type': 'application/json' },
    body: JSON.stringify({ messages: [{ role: 'user', content: 'hello' }] }),
  });
}

async function readHistory(svc) {
  const res = await fetch(`${svc.baseUrl}/admin/history`, { headers: { authorization: `Bearer ${svc.adminToken}` } });
  return res.json();
}

test('S9: a destination that DNS-resolves private gets its forward refused + alarmed', async (t) => {
  const { svc, cred } = await startWithCustomProvider(t, {
    dnsLookup: async () => [{ address: '127.0.0.1' }],
  });

  const res = await forward(svc, cred);
  assert.equal(res.status, 502, 'the private resolution is refused before forwarding');
  const body = await res.json();
  assert.equal(body.error, 'destination_resolved_private');

  const history = await readHistory(svc);
  assert.ok(JSON.stringify(history).includes('dns-rebind'), 'the dns-rebind alarm is recorded');
});

test('S9: the local-vendor escape keeps local upstreams working', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const { svc, cred } = await startWithCustomProvider(t, {
    dnsLookup: async () => [{ address: '127.0.0.1' }], // would be refused without the escape
  });

  // With the escape set, the DNS re-check is skipped entirely: the forward proceeds to the
  // (unresolvable) vendor name and fails at the CONNECTION, not at the DNS wall — the
  // refusal error never fires.
  const res = await forward(svc, cred);
  const body = await res.json().catch(() => ({}));
  assert.notEqual(body.error, 'destination_resolved_private', 'the refusal never fires under the escape');
  assert.equal(body.error, 'upstream_unreachable', 'the forward proceeded past the DNS wall');
});

test('S9: an operator upstream override skips the DNS check (trusted config)', async (t) => {
  const { createFakeVendor } = require('../fixtures/fakeVendor');
  const vendor = createFakeVendor({});
  await new Promise((r) => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => vendor.server.close(r)));
  const port = vendor.server.address().port;
  const dataDir = makeTempDir('cloak-s9-override-');
  const svc = await startTestService({
    dataDir,
    dnsLookup: async () => [{ address: '127.0.0.1' }], // the override destination resolves private
    upstreamOverrides: { openai: `http://127.0.0.1:${port}` },
  });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, 'sk-s9-override-0123456789abcdef', { provider: 'openai' });

  const res = await forward(svc, cred);
  const body = await res.json().catch(() => ({}));
  assert.equal(res.status, 200, `the operator override forwards without the DNS check (got ${res.status}: ${JSON.stringify(body)})`);
});

test('S9: public-IP drift (CDN rotation) alarms once but never blocks', async (t) => {
  const dialed = [];
  const { svc, cred } = await startWithCustomProvider(t, {
    dnsLookup: async () => [{ address: dialed.length ? '203.0.113.11' : '203.0.113.10', family: 4 }],
    // Exercise the real DNS check without waiting for TEST-NET connection timeouts.
    upstreamDial: async ({ validatedAddrs }) => {
      dialed.push(validatedAddrs[0].address);
      const response = require('node:stream').Readable.from([Buffer.from('{}')]);
      response.statusCode = 200;
      response.headers = { 'content-type': 'application/json' };
      return response;
    },
  });
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const first = await forward(svc, cred);
  assert.equal(first.status, 200);
  await first.json();
  now += 5100;
  const second = await forward(svc, cred);
  assert.equal(second.status, 200);
  await second.json();
  assert.deepEqual(dialed, ['203.0.113.10', '203.0.113.11']);
  const history = await readHistory(svc);
  assert.equal((JSON.stringify(history).match(/"dns-drift"/g) || []).length, 1);
});
}

// ---- dnsPinForward.test.js ----
{
/** Audit fix 2026-11-20 (finding 2, S9 TOCTOU): assertForwardResolution validates a
 *  resolution, but the forward used to re-resolve independently and DIAL whatever it got —
 *  a rebinding between validation and dial handed the real key to a hijacked host. The
 *  dial now pins the validated addresses (custom net lookup, SNI/cert stay hostname-based).
 *  The pinned lookup is asserted directly (it never re-resolves), and the proxy hands the
 *  dial exactly the validated addresses via the options.upstreamDial seam. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir, startTestService, adminCreate, scopeFetch } = require('../helpers/servers');
const { makePinnedLookup } = require('../../src/service/http-util');

const PROVIDER_DEF = {
  s9vendor: {
    displayName: 'S9 dial vendor',
    baseUrl: 'https://vendor.example/v1',
    authStyle: 'authorization-bearer',
    allowedPathPrefixes: ['/v1/'],
  },
};

test('pinned lookup: returns exactly the validated set on both net.connect callback protocols', async () => {
  const validated = [{ address: '203.0.113.10', family: 4 }, { address: '2001:db8::10', family: 6 }];
  const lookup = makePinnedLookup(validated);
  const single = await new Promise((r) => lookup('vendor.example', {}, (err, addr, family) => r({ err, addr, family })));
  assert.deepEqual(single, { err: null, addr: '203.0.113.10', family: 4 });
  const all = await new Promise((r) => lookup('vendor.example', { all: true }, (err, addrs) => r({ err, addrs })));
  assert.deepEqual(all, {
    err: null,
    addrs: [{ address: '203.0.113.10', family: 4 }, { address: '2001:db8::10', family: 6 }],
  });
});

test('pinned lookup: NEVER re-resolves — a later DNS answer cannot change the dial', () => {
  const lookup = makePinnedLookup([{ address: '203.0.113.10', family: 4 }]);
  // No resolver is reachable from this function at all: whatever DNS says later, the dial
  // gets the validated address. A lookup that threw or consulted the network would fail
  // this shape (it returns synchronously, closed over the validated set).
  const first = lookup('h', {}, (err, addr) => addr);
  const second = lookup('h', {}, (err, addr) => addr);
  assert.equal(first, '203.0.113.10');
  assert.equal(second, '203.0.113.10');
});

test('proxy: the dial receives exactly the addresses assertForwardResolution validated', async (t) => {
  const validated = [{ address: '203.0.113.10', family: 4 }];
  let dnsCalls = 0;
  let dialed = null;
  const { Readable } = require('node:stream');
  const stateDir = makeTempDir('cloak-s9-dial-');
  fs.writeFileSync(path.join(stateDir, 'providers.json'), JSON.stringify({ providers: PROVIDER_DEF }));
  const svc = await startTestService({
    dataDir: stateDir,
    dnsLookup: async () => { dnsCalls++; return validated; },
    upstreamDial: async (input) => {
      dialed = input;
      const body = Buffer.from(JSON.stringify({ ok: true, dialed: true }));
      const fake = new Readable({ read() {} });
      fake.statusCode = 200;
      fake.headers = { 'content-type': 'application/json', 'content-length': String(body.length) };
      fake.push(body);
      fake.push(null);
      return fake;
    },
  });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, 'sk-s9-dial-0123456789abcdef', { provider: 's9vendor' });

  const res = await scopeFetch(svc, 'page', 'POST', '/proxy/v1/chat/completions', {
    headers: { authorization: `Bearer ${cred.reference}`, 'content-type': 'application/json' },
    body: JSON.stringify({ messages: [{ role: 'user', content: 'hello' }] }),
  });
  assert.equal(res.status, 200, `the pinned forward completes (got ${res.status})`);
  assert.ok(dialed, 'the dial ran once for the forward');
  assert.deepEqual(dialed.validatedAddrs, validated, 'the dial is pinned to the VALIDATED addresses');
  assert.equal(dialed.target.hostname, 'vendor.example', 'SNI/host stays the vendor name');
  assert.equal(dnsCalls, 1, 'one resolution per forward window — the dial does not re-resolve');
});
}

// ---- phase4Exfil.test.js ----
{
/**
 * Phase 4 (audit 2026-11-23): the two ways the REAL key could leave without ever touching
 * the reveal path.
 *
 * 1. Operator env overrides. CLOAK_UPSTREAM_<vendor>_URL plus CLOAK_ALLOW_LOCAL_UPSTREAMS=1
 *    points a proxy lane at a local listener; the key then rides out in a plain
 *    Authorization header, with no card and no reveal. In an isolated run the process
 *    environment is writable by the process Cloak defends against, so the env is filtered
 *    and the SYSTEM-side marker is the authority.
 * 2. Forward-time DNS. The re-check used to fail OPEN on a resolution error. A host that
 *    resolved publicly earlier in the boot and now resolves to NOTHING is refused instead.
 */

const test = require('node:test');
const assert = require('node:assert');
const { resolveUpstreams, llmUpstreamOverrideError, setLlmEnvGate } = require('../../src/service/llmPass');
const { createForwardResolution } = require('../../src/service/proxyDial');

const quiet = { event() {}, security() {}, append() {} };

test('llm: a loopback override is refused when the env gate filters the escape away', (t) => {
  const saved = process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS;
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  process.env.CLOAK_UPSTREAM_OPENAI_URL = 'http://127.0.0.1:9999';
  t.after(() => {
    setLlmEnvGate(null);
    if (saved === undefined) delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; else process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = saved;
    delete process.env.CLOAK_UPSTREAM_OPENAI_URL;
  });

  // Inline / dev: the env is the documented seam and still works.
  setLlmEnvGate(null);
  assert.equal(llmUpstreamOverrideError('http://127.0.0.1:9999'), null);
  assert.equal(resolveUpstreams({}).openai, 'http://127.0.0.1:9999');

  // Isolated: the service installs a filtered view — both keys are gone, so the loopback
  // escape does not apply and the built-in vendor default stays.
  setLlmEnvGate(() => Object.fromEntries(Object.entries(process.env)
    .filter(([k]) => !/^CLOAK_(UPSTREAM_[A-Z]+_URL|ALLOW_LOCAL_UPSTREAMS)$/i.test(k))));
  assert.match(llmUpstreamOverrideError('http://127.0.0.1:9999') || '', /loopback upstream requires/);
  assert.equal(resolveUpstreams({}).openai, 'https://api.openai.com', 'the real vendor default survives');
});

test('dns: a host that resolved publicly and then stops resolving is REFUSED (was fail-open)', async (t) => {
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  let answer = [{ address: '93.184.216.34', family: 4 }];
  const assertResolution = createForwardResolution({
    dnsLookup: async () => { if (answer === null) throw new Error('ENOTFOUND'); return answer; },
    logger: quiet, historyStore: quiet,
  });

  const first = await assertResolution('vendor.example');
  assert.equal(first.ok, true);
  assert.equal(first.addrs[0].address, '93.184.216.34');

  // Let the 5 s resolution cache expire, then make the name vanish.
  now += 5100;
  answer = null;
  const second = await assertResolution('vendor.example');
  assert.equal(second.ok, false, 'resolution lost after a public answer is refused, not waved through');
  assert.equal(second.lost, true);
});

test('dns: a host that has NEVER resolved this boot keeps the offline precedent', async () => {
  const assertResolution = createForwardResolution({
    dnsLookup: async () => { throw new Error('offline'); },
    logger: quiet, historyStore: quiet,
  });
  const r = await assertResolution('never-seen.example');
  assert.equal(r.ok, true, 'starting offline must not break normal use');
  assert.equal(r.unresolved, true);
});

// ---- Phase 5: the pipe name a component is told to dial ------------------------------
test('vaultClient: a LOCAL pipe name is accepted, a remote/UNC one is refused', () => {
  const { VaultClient } = require('../../src/cloak-core/vaultClient');
  const client = new VaultClient({ serviceUrl: 'http://127.0.0.1:1', token: 'tok', kind: 'shield' });
  const B = String.fromCharCode(92);
  const local = B + B + "." + B + "pipe" + B + "cloak-secret-8787";
  assert.equal(client.setPipe(local), true);
  assert.equal(client.pipeName, local);
  // A UNC pipe is a REMOTE SMB pipe: dialing it would send the shield token off-machine.
  assert.equal(client.setPipe(B + B + "evil-host" + B + "pipe" + B + "x"), false);
  assert.equal(client.pipeName, local, "the previous (local) pipe stays");
  assert.equal(client.setPipe(B + B + "." + B + "pipe" + B + ".." + B + ".." + B + "x"), false);
});
}
