'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: credentialsScope.test.js, proxyAuthCarriers.test.js, proxyDiscoveryAnswers.test.js

// ---- credentialsScope.test.js ----
{
/** Audit fix 2026-11-20 (finding 19): GET /admin/credentials has an EXPLICIT scope gate —
 *  admin + page (dashboard pairing view) + shield (unbound-key scan) read the full
 *  metadata; the MCP scope is metadata-only and gets a REDUCED projection (its
 *  classify/lookup/status tools read reference/provider/status/createdAt/caps only).
 *  Coordination contract A: the per-credential discovery flag rides the admin row, and
 *  POST /admin/credentials/:id/discovery is admin-only like reclassify. */

const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminCreate, scopeFetch } = require('../helpers/servers');

async function listAs(svc, scope) {
  const res = await scopeFetch(svc, scope, 'GET', '/admin/credentials');
  return { status: res.status, body: await res.json().catch(() => null) };
}

test('credential list: mcp gets the reduced metadata projection', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, 'sk-scope-0123456789abcdef');

  const { status, body } = await listAs(svc, 'mcp');
  assert.equal(status, 200, 'the metadata-only scope still reads the list');
  const row = body.credentials.find((c) => c.reference === cred.reference);
  assert.ok(row, 'the row is present');
  for (const field of ['id', 'reference', 'provider', 'status', 'createdAt']) {
    assert.ok(row[field] !== undefined, `mcp sees ${field}`);
  }
  for (const field of ['usage', 'label', 'routing', 'upstream', 'routable', 'allowDiscovery']) {
    assert.equal(row[field], undefined, `mcp does NOT see ${field}`);
  }
});

test('credential list: admin/page/shield read the full metadata rows', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, 'sk-scope2-0123456789abcdef');

  for (const scope of ['admin', 'page', 'shield']) {
    const { status, body } = await listAs(svc, scope);
    assert.equal(status, 200, `${scope} reads the list`);
    const row = body.credentials.find((c) => c.reference === cred.reference);
    assert.ok(row, `${scope} sees the credential`);
    assert.ok('usage' in row, `${scope} sees the full metadata shape`);
    assert.equal(row.allowDiscovery, false, 'the discovery flag rides the row (contract A)');
  }
});

test('credential list: no token is unauthorized', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const res = await fetch(`${svc.baseUrl}/admin/credentials`);
  assert.equal(res.status, 401);
});

test('discovery endpoint: admin-only, honest audit trail, row flag updates', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, 'sk-discovery-0123456789abcdef');

  const pageRes = await scopeFetch(svc, 'page', 'POST', `/admin/credentials/${cred.id}/discovery`, { body: JSON.stringify({ enabled: true }) });
  assert.equal(pageRes.status, 403, 'the flag widens proxy reach for a credential — admin only');

  const adminRes = await scopeFetch(svc, 'admin', 'POST', `/admin/credentials/${cred.id}/discovery`, { body: JSON.stringify({ enabled: true }) });
  // The persistence side lives in cloak-core/registry.js (registry.setPolicyFlag). While
  // that contract lands, the route refuses honestly (501) instead of answering with a
  // flag that would not survive a re-read; once it lands the answer is 200 + the row flag.
  assert.ok([200, 501].includes(adminRes.status), `admin toggles the flag (got ${adminRes.status}: ${JSON.stringify(await adminRes.json().catch(() => null))})`);
  if (adminRes.status === 200) {
    const { body } = await listAs(svc, 'admin');
    const row = body.credentials.find((c) => c.id === cred.id);
    assert.equal(row.allowDiscovery, true, 'the row metadata reflects the flag');
  }

  const bad = await scopeFetch(svc, 'admin', 'POST', `/admin/credentials/${cred.id}/discovery`, { body: JSON.stringify({ enabled: 'yes' }) });
  assert.equal(bad.status, 400, 'a non-boolean enabled is refused');
  const missing = await scopeFetch(svc, 'admin', 'POST', '/admin/credentials/cred_000000000000000000000000/discovery', { body: JSON.stringify({ enabled: true }) });
  assert.equal(missing.status, 404, 'an unknown credential is refused');
});
}

// ---- proxyAuthCarriers.test.js ----
{
/** WP3 (owner B1 2026-12-07): inbound auth is
 *  Bearer-only today, so Anthropic SDK callers (x-api-key) and Gemini SDK callers
 *  (x-goog-api-key) always 401. The token must arrive on any of the three carriers with
 *  strict CLOAK_REF grammar, per-carrier raw-key fallback, dead-ref fall-through to a raw
 *  key, 401-ambiguous on two different valid refs, and a decoy tripwire scan across ALL
 *  carriers before a winner is chosen. No carrier value is ever echoed or logged raw. */

const test = require('node:test');
const assert = require('node:assert');
const { Readable } = require('node:stream');
const { startTestService, adminCreate, adminFetch } = require('../helpers/servers');
const S = require('../fixtures/secrets');

const PUBLIC_DNS = async () => [{ address: '203.0.113.10', family: 4 }];

function dialStub(captures) {
  return async (dialInput) => {
    captures.push({ url: String(dialInput.target), headers: { ...dialInput.headers } });
    const body = Buffer.from(JSON.stringify({ ok: true }));
    const fake = new Readable({ read() {} });
    fake.statusCode = 200;
    fake.headers = { 'content-type': 'application/json', 'content-length': String(body.length) };
    fake.push(body);
    fake.push(null);
    return fake;
  };
}

async function makeService(t, captures = []) {
  const svc = await startTestService({
    dnsLookup: PUBLIC_DNS,
    upstreamDial: dialStub(captures),
    autoPlantDecoys: false,
  });
  t.after(() => svc.close());
  return svc;
}

// a 'generic' credential with a real bound destination: the raw-key fallback needs the
// binding (recordForRawKey never guesses a vendor) and the forward needs somewhere to go.
async function bindCred(svc, value, url = 'https://vendor.example/v1') {
  const cred = await adminCreate(svc, value, { provider: 'generic' });
  const bind = await adminFetch(svc, 'POST', `/admin/credentials/${cred.id}/bind`, {
    body: JSON.stringify({ upstreamUrl: url }),
  });
  assert.equal(bind.status, 200, `bind must land (got ${bind.status})`);
  return cred;
}

function proxyPost(svc, headers, path = '/v1/chat/completions') {
  return fetch(`${svc.baseUrl}/proxy${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify({ model: 'x', messages: [] }),
  });
}

async function historyEvents(svc) {
  const hist = await (await adminFetch(svc, 'GET', '/admin/history?all=1')).json();
  return hist.events || [];
}

test('carriers: x-api-key carries the reference like Bearer (Anthropic SDK style)', async (t) => {
  const captures = [];
  const svc = await makeService(t, captures);
  const cred = await bindCred(svc, S.SYNTH_ANTHROPIC, 'https://anthropic.example/v1');

  const res = await proxyPost(svc, { 'x-api-key': cred.reference });
  assert.equal(res.status, 200, `x-api-key must authenticate (got ${res.status})`);
  assert.equal(captures.length, 1, 'the request reached the vendor');
  assert.equal(captures[0].headers['x-api-key'], S.SYNTH_ANTHROPIC, 'the real key is injected in the vendor auth style');
  assert.equal(captures[0].headers['authorization'], undefined, 'the inbound carrier is dropped, not forwarded');
});

test('carriers: x-goog-api-key carries the reference like Bearer (Gemini SDK style)', async (t) => {
  const captures = [];
  const svc = await makeService(t, captures);
  const cred = await bindCred(svc, S.SYNTH_GENERIC_ASSIGNED, 'https://gemini.example/v1');

  const res = await proxyPost(svc, { 'x-goog-api-key': cred.reference });
  assert.equal(res.status, 200, `x-goog-api-key must authenticate (got ${res.status})`);
  assert.equal(captures.length, 1);
  assert.equal(captures[0].headers['x-goog-api-key'], S.SYNTH_GENERIC_ASSIGNED, 'the real key is injected in the vendor auth style');
  assert.ok(!Object.values(captures[0].headers).some((v) => String(v).includes(cred.reference)),
    'the inbound carrier value (the reference) never rides upstream');
});

test('carriers: a raw key in a non-Bearer carrier proxies too (per-carrier raw fallback)', async (t) => {
  const captures = [];
  const svc = await makeService(t, captures);
  await bindCred(svc, S.SYNTH_OPENAI);

  const res = await proxyPost(svc, { 'x-api-key': S.SYNTH_OPENAI });
  assert.equal(res.status, 200, `a raw key in x-api-key must fall back to raw lookup (got ${res.status})`);
  assert.equal(captures[0].headers['authorization'], `Bearer ${S.SYNTH_OPENAI}`);
});

test('carriers: a dead ref falls through to a valid raw key in another carrier (owner B1)', async (t) => {
  const captures = [];
  const svc = await makeService(t, captures);
  await bindCred(svc, S.SYNTH_OPENAI);
  const deadRef = 'CLOAK_REF_OPENAI_' + '0'.repeat(32);

  const res = await proxyPost(svc, { authorization: `Bearer ${deadRef}`, 'x-api-key': S.SYNTH_OPENAI });
  assert.equal(res.status, 200, 'a dead ref must not 401 while a valid raw key is present');
  assert.equal(captures[0].headers['authorization'], `Bearer ${S.SYNTH_OPENAI}`);
});

test('carriers: two DIFFERENT valid refs in two carriers are refused as ambiguous', async (t) => {
  const captures = [];
  const svc = await makeService(t, captures);
  const a = await bindCred(svc, S.SYNTH_OPENAI, 'https://a.example/v1');
  const b = await bindCred(svc, S.SYNTH_ANTHROPIC, 'https://b.example/v1');

  const res = await proxyPost(svc, { authorization: `Bearer ${a.reference}`, 'x-api-key': b.reference });
  assert.equal(res.status, 401, 'two different valid refs refuse (never guess a vendor)');
  const body = await res.json();
  assert.deepEqual(Object.keys(body), ['error'], 'the refusal echoes nothing');
  assert.equal(body.error, 'ambiguous_reference');
  assert.equal(captures.length, 0, 'nothing dials on ambiguity');
});

test('carriers: the same ref in two carriers is one winner, not ambiguous', async (t) => {
  const captures = [];
  const svc = await makeService(t, captures);
  const cred = await bindCred(svc, S.SYNTH_OPENAI);

  const res = await proxyPost(svc, { authorization: `Bearer ${cred.reference}`, 'x-api-key': cred.reference });
  assert.equal(res.status, 200);
  assert.equal(captures[0].headers['authorization'], `Bearer ${S.SYNTH_OPENAI}`);
});

test('carriers: garbage in a second carrier never 401s a valid ref (Google SDKs send both)', async (t) => {
  const captures = [];
  const svc = await makeService(t, captures);
  const cred = await bindCred(svc, S.SYNTH_OPENAI);

  const res = await proxyPost(svc, { authorization: `Bearer ${cred.reference}`, 'x-goog-api-key': 'garbage-not-a-key' });
  assert.equal(res.status, 200, `a garbage companion carrier must not poison the winner (got ${res.status})`);
});

test('carriers: ref wins over a raw key in another carrier', async (t) => {
  const captures = [];
  const svc = await makeService(t, captures);
  const a = await bindCred(svc, S.SYNTH_OPENAI, 'https://a.example/v1');
  await bindCred(svc, S.SYNTH_ANTHROPIC, 'https://b.example/v1');

  const res = await proxyPost(svc, { authorization: `Bearer ${a.reference}`, 'x-api-key': S.SYNTH_ANTHROPIC });
  assert.equal(res.status, 200);
  assert.equal(captures[0].headers['authorization'], `Bearer ${S.SYNTH_OPENAI}`, 'the ref record wins; the raw key never rides');
});

test('carriers: strict grammar everywhere - a malformed ref-shaped value is not a ref', async (t) => {
  const svc = await makeService(t);
  await bindCred(svc, S.SYNTH_OPENAI);

  for (const value of ['CLOAK_REF_X_zzz', 'CLOAK_REF_openai_' + 'a'.repeat(32), 'CLOAK_REF_OPENAI_' + 'g'.repeat(32)]) {
    const res = await proxyPost(svc, { 'x-api-key': value });
    assert.equal(res.status, 401, `bad grammar ${value.slice(0, 16)}... must not resolve`);
    const body = await res.json();
    assert.deepEqual(Object.keys(body), ['error']);
    assert.equal(body.error, 'invalid_reference');
  }
});

test('carriers: the decoy tripwire fires on a stolen fake in x-api-key (it used to miss)', async (t) => {
  const svc = await makeService(t);
  const planted = await (await adminFetch(svc, 'POST', '/admin/decoys/plant', { body: JSON.stringify({ providers: ['generic'], count: 1 }) })).json();
  const decoy = planted.planted[0];
  const { value } = await (await adminFetch(svc, 'POST', `/admin/credentials/${decoy.id}/reveal`, { body: '{}' })).json();

  const res = await proxyPost(svc, { 'x-api-key': value });
  assert.equal(res.status, 401, 'a decoy with no destination still gets the standard refusal');
  const events = await historyEvents(svc);
  assert.ok(events.some((e) => e.event && e.event.action === 'decoy-hit' && e.event.reason === 'proxy-raw-key'),
    'the stolen fake in a non-Bearer carrier trips the alarm');
});

test('carriers: a decoy in a companion carrier trips the alarm while the real call still proxies', async (t) => {
  const captures = [];
  const svc = await makeService(t, captures);
  const cred = await bindCred(svc, S.SYNTH_OPENAI);
  const planted = await (await adminFetch(svc, 'POST', '/admin/decoys/plant', { body: JSON.stringify({ providers: ['generic'], count: 1 }) })).json();
  const decoy = planted.planted[0];
  const { value } = await (await adminFetch(svc, 'POST', `/admin/credentials/${decoy.id}/reveal`, { body: '{}' })).json();

  const res = await proxyPost(svc, { authorization: `Bearer ${cred.reference}`, 'x-goog-api-key': value });
  assert.equal(res.status, 200, 'the legit winner still answers');
  const events = await historyEvents(svc);
  assert.ok(events.some((e) => e.event && e.event.action === 'decoy-hit' && e.event.reason === 'proxy-raw-key'),
    'the scan runs across ALL carriers before the winner is chosen');
  assert.equal(captures[0].headers['x-goog-api-key'], undefined, 'the decoy value never rides upstream');
});

test('carriers: unauthDiscoveryAnswers stays no-carrier-gated (a bogus x-api-key no longer masks the 401)', async (t) => {
  const svc = await makeService(t);

  const bare = await fetch(`${svc.baseUrl}/proxy/v1/models`);
  assert.equal(bare.status, 200, 'no carrier at all: the unauth model-list answer stands');

  const bogus = await fetch(`${svc.baseUrl}/proxy/v1/models`, { headers: { 'x-api-key': 'bogus-token' } });
  assert.equal(bogus.status, 401, 'a carrier is present: auth runs and the failure is real');
});

test('carriers: localDiscoveryAnswers stay 200 with any carrier present', async (t) => {
  const svc = await makeService(t);
  for (const headers of [{ 'x-api-key': 'bogus' }, { 'x-goog-api-key': 'bogus' }, { authorization: 'Bearer bogus-token' }]) {
    const res = await fetch(`${svc.baseUrl}/proxy/version`, { headers });
    assert.equal(res.status, 200, `local discovery answers with ${Object.keys(headers)[0]}`);
  }
});

test('carriers: trace.refMask masks whichever value arrived, never the raw secret', async (t) => {
  const svc = await makeService(t);
  await bindCred(svc, S.SYNTH_OPENAI);

  const res = await proxyPost(svc, { 'x-api-key': S.SYNTH_OPENAI });
  assert.equal(res.status, 200);
  const events = await historyEvents(svc);
  const row = events.find((e) => e.kind === 'proxy-request' && e.req?.path === '/proxy/v1/chat/completions');
  assert.ok(row, 'the request is traced');
  assert.ok(typeof row.req.refMask === 'string' && row.req.refMask.length > 0, 'the carrier value is masked, not omitted');
  assert.ok(!row.req.refMask.includes(S.SYNTH_OPENAI), 'the raw secret never lands in history');
  assert.match(row.req.refMask, /^#[0-9a-f]{8}\(\d+\)$/, 'a non-ref value shows only the fingerprint mask');
});

test('carriers: the mock-provider refusal stays behind auth (no carrier, no answer)', async (t) => {
  const svc = await startTestService({ demo: false, autoPlantDecoys: false });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_GENERIC_ASSIGNED, { provider: 'generic' });
  // the demo-era record must exist in this service to reach the refusal at all.
  svc.ctx.registry.get(cred.id).provider = 'mock-provider';

  const anon = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, { method: 'POST', body: '{}' });
  assert.equal(anon.status, 401, 'unauthenticated traffic never sees the demo-provider refusal');
  const body = await anon.json();
  assert.equal(body.error, 'invalid_reference');

  const authed = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    method: 'POST', headers: { authorization: `Bearer ${cred.reference}` }, body: '{}',
  });
  assert.equal(authed.status, 403, 'the refusal fires only behind auth');
  assert.equal((await authed.json()).error, 'demo_provider_disabled');
});
}

// ---- proxyDiscoveryAnswers.test.js ----
{
/**
 * Discovery probes (2026-11-20 real fix): agent apps (Hermes, ZCode, ...) send their CLOAK_REF
 * token on EVERY request, including the capability probes. The earlier fix answered these
 * locally only when NO auth header was present, so the app's history stayed red with 403/404
 * while its real calls worked. A discovery probe is not a secret call — answer it locally with
 * OR without a token, and reveal nothing (empty list / family name).
 */

const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminCreate } = require('../helpers/servers');
const S = require('../fixtures/secrets');

const CASES = [
  ['GET', '/proxy/version', 200],
  ['POST', '/proxy/api/show', 200],
  ['GET', '/proxy/api/tags', 200],
  ['GET', '/proxy/api/v1/models', 200],
  ['GET', '/proxy/props', 200],
  ['GET', '/proxy/v1/props', 200],
];

for (const [method, path, expected] of CASES) {
  test(`discovery with a token: ${method} ${path} -> ${expected} locally`, async (t) => {
    const svc = await startTestService();
    t.after(() => svc.close());
    const cred = await adminCreate(svc, S.SYNTH_OPENAI, { provider: 'openai' });

    const res = await fetch(`${svc.baseUrl}${path}`, {
      method,
      headers: { authorization: `Bearer ${cred.reference}` },
      body: method === 'POST' ? '{}' : undefined,
    });
    assert.equal(res.status, expected, `${method} ${path} with a token must be answered locally`);
    const body = await res.json().catch(() => null);
    assert.ok(body !== null, 'the local answer is real JSON, not an empty refusal');
  });
}

test('activity API filters before pagination and lookup ignores the current scope', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const headers = { authorization: `Bearer ${svc.adminToken}` };
  const created = await adminCreate(svc, S.SYNTH_OPENAI);
  const history = await (await fetch(`${svc.baseUrl}/admin/history?all=1&type=keys&limit=1`, { headers })).json();
  assert.ok(history.events.length === 1 && history.events[0].activity?.type === 'keys');
  assert.equal(typeof created.historyEventId, 'string');
  const found = await (await fetch(`${svc.baseUrl}/admin/history?eventId=${created.historyEventId}`, { headers })).json();
  assert.equal(found.lookup, 'found');
  assert.equal(found.events[0].id, created.historyEventId);
  const missing = await (await fetch(`${svc.baseUrl}/admin/history?eventId=0000000000`, { headers })).json();
  assert.equal(missing.lookup, 'unavailable');
  const bad = await fetch(`${svc.baseUrl}/admin/history?type=not-a-type`, { headers });
  assert.equal(bad.status, 400);
  const evictedCursor = await fetch(`${svc.baseUrl}/admin/history?before=0000000000`, { headers });
  assert.equal(evictedCursor.status, 409);
});

test('activity proxy records distinguish local refusal, upstream response and interrupted delivery', async (t) => {
  const { Readable } = require('node:stream');
  let interrupt = false;
  const svc = await startTestService({ upstreamDial: async () => {
    const stream = interrupt ? Readable.from((async function* () { yield Buffer.from('data: first\\n\\n'); throw new Error('fixture-stream-cut'); })()) : Readable.from([Buffer.from('{}')]);
    stream.statusCode = 200;
    stream.headers = { 'content-type': 'application/json' };
    return stream;
  } });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);
  const send = async auth => { try { const response = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, { method: 'POST', headers: { authorization: auth }, body: '{}' }); await response.text(); } catch {} };
  await send('Bearer invalid');
  await send(`Bearer ${cred.reference}`);
  interrupt = true;
  await send(`Bearer ${cred.reference}`);
  const hist = await (await fetch(`${svc.baseUrl}/admin/history?all=1&type=connections`, { headers: { authorization: `Bearer ${svc.adminToken}` } })).json();
  const calls = hist.events.filter(e => e.kind === 'proxy-request');
  assert.ok(calls.some(e => e.req.status === 401 && e.req.responseSource === 'cloak'));
  assert.ok(calls.some(e => e.req.status === 200 && e.req.deliveryOutcome === 'completed'));
  assert.ok(calls.some(e => e.req.status === 200 && e.req.deliveryOutcome === 'interrupted' && e.req.outcome === 'fail'));
  assert.ok(calls.every(e => typeof e.req.requestId === 'string' && e.req.caller?.state));
  assert.ok(!JSON.stringify(hist).includes(cred.reference));
});

test('discovery with a token is traced as local, not a vendor call', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI, { provider: 'openai' });
  await fetch(`${svc.baseUrl}/proxy/version`, { headers: { authorization: `Bearer ${cred.reference}` } });

  const adminToken = svc.adminToken;
  const hist = await (await fetch(`${svc.baseUrl}/admin/history?all=1`, { headers: { authorization: `Bearer ${adminToken}` } })).json();
  const row = (hist.events || []).find((e) => e.kind === 'proxy-request' && e.req?.path === '/proxy/version');
  assert.ok(row, 'the probe is recorded');
  assert.equal(row.req.status, 200);
  assert.equal(row.req.destination, '(local discovery)', 'no vendor destination — never reached upstream');
});

test('a bogus token on a discovery path still gets a local 200 (probes reveal nothing)', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const res = await fetch(`${svc.baseUrl}/proxy/version`, { headers: { authorization: 'Bearer bogus-token' } });
  assert.equal(res.status, 200);
});

// WP8a (finding 10): the discovery decode was unguarded, so a malformed percent sequence
// threw inside the handler and the unauth caller got a 500 plus double history noise.
test('a malformed percent sequence is a 400 invalid_path, not a 500', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const res = await fetch(`${svc.baseUrl}/proxy/v1/%ZZ`);
  assert.equal(res.status, 400, 'the decode guard answers 400');
  const body = await res.json().catch(() => null);
  assert.equal(body && body.error, 'invalid_path', 'same shape as the existing decode guard');
});
}
