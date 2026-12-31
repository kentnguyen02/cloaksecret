'use strict';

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
