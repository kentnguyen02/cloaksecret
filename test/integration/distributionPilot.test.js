'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { Readable } = require('node:stream');
const test = require('node:test');
const { adminFetch, makeTempDir, startTestService } = require('../helpers/servers');
const { createCallerAttribution } = require('../../src/service/callerAttribution');

const initial = 'sk-or-v1-' + 'a'.repeat(64);
const replacement = 'sk-or-v1-' + 'b'.repeat(64);
const appReplacement = 'sk-or-v1-' + 'c'.repeat(64);
const endpoint = 'https://openrouter.ai/api/v1';
const model = 'pilot/model';

function layouts(root, selectedModel = model, upstream = endpoint, mode = '') {
  const hermes = path.join(root, 'AppData', 'Local', 'hermes');
  const custom = path.join(root, '.config', 'opencode', 'opencode.json');
  const env = path.join(hermes, '.env');
  const yaml = path.join(hermes, 'config.yaml');
  const catalogue = path.join(hermes, 'models_dev_cache.json');
  const installHermes = () => {
    fs.mkdirSync(hermes, { recursive: true });
    fs.writeFileSync(env, 'OPENROUTER_API_KEY=\n');
    fs.writeFileSync(yaml, 'providers:\n  openrouter:\n    key_env: OPENROUTER_API_KEY\n' + mode + 'model: ' + model + '\n');
    fs.writeFileSync(catalogue, JSON.stringify({ openrouter: { id: 'openrouter', api: upstream, models: {} } }));
  };
  installHermes();
  fs.mkdirSync(path.dirname(custom), { recursive: true });
  fs.writeFileSync(custom, JSON.stringify({ provider: {}, model: selectedModel }));
  return { hermes, custom, env, yaml, catalogue, installHermes, upstream };
}

const read = file => fs.readFileSync(file, 'utf8');

function installed(files, baseUrl, selectedModel, protocol) {
  const yaml = read(files.yaml);
  assert.ok(yaml.includes('key_env: OPENROUTER_API_KEY') && yaml.includes('model: ' + model));
  assert.equal(JSON.parse(read(files.catalogue)).openrouter.api, files.upstream);
  const hermes = {
    reference: read(files.env).match(/^OPENROUTER_API_KEY=([^\s]+)$/m)?.[1],
    url: yaml.match(/^\s*base_url:\s*(\S+)/m)?.[1],
  };
  const doc = JSON.parse(read(files.custom));
  assert.equal(doc.model, selectedModel);
  if (protocol === 'openai') assert.equal(doc.provider.openrouter.npm, '@ai-sdk/openai-compatible');
  if (protocol === 'anthropic') {
    assert.equal(doc.provider.openrouter.npm, '@ai-sdk/anthropic');
    assert.match(yaml, /api_mode: anthropic_messages/);
  }
  assert.equal(Object.keys(doc.provider).length, 1);
  const { apiKey, baseURL } = Object.values(doc.provider)[0].options;
  const opencode = { reference: apiKey, url: baseURL };
  for (const target of [hermes, opencode]) {
    assert.ok(target.reference?.startsWith('CLOAK_REF_'));
    assert.equal(target.url, baseUrl + '/api/v1');
  }
  assert.notEqual(hermes.reference, opencode.reference);
  for (const file of [files.env, files.yaml, files.custom]) {
    assert.ok(!read(file).includes(initial) && !read(file).includes(replacement));
  }
  return { hermes, opencode };
}

function messagesStream() {
  const events = [
    { type: 'message_start', message: { id: 'msg_pilot', type: 'message', role: 'assistant', model,
      content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 1, output_tokens: 0 } } },
    { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
    { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'pilot reply' } },
    { type: 'content_block_stop', index: 0 },
    { type: 'message_delta', delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: { output_tokens: 2 } },
    { type: 'message_stop' },
  ];
  return events.map(event => 'event: ' + event.type + '\ndata: ' + JSON.stringify(event) + '\n\n');
}

function simulatedVendor(anthropic) {
  let accepted = initial;
  const calls = [];
  return {
    calls,
    rotate(value = replacement) { accepted = value; },
    async dial({ target, headers, body }) {
      const authorized = anthropic ? headers['x-api-key'] === accepted : headers.authorization === 'Bearer ' + accepted;
      const request = body?.length && JSON.parse(body);
      const streaming = request?.stream;
      const chunk = (delta, finish_reason) => 'data: ' + JSON.stringify({
        id: 'chatcmpl-pilot', object: 'chat.completion.chunk', created: 1, model,
        choices: [{ index: 0, delta, finish_reason }],
      }) + '\n\n';
      const reply = streaming ? anthropic ? messagesStream() : [
        chunk({ role: 'assistant', content: 'pilot reply' }, null),
        chunk({}, 'stop'), 'data: [DONE]\n\n',
      ] : ['{"object":"list","data":[]}'];
      if (streaming) assert.equal(request.model, model);
      if (streaming && anthropic) {
        assert.equal(headers['anthropic-version'], '2023-06-01');
        assert.equal(headers.authorization, undefined);
        assert.equal(request.max_tokens, 32);
      }
      if (streaming) calls.push({ path: target.pathname, host: target.hostname, authorized });
      const response = Readable.from(reply.map(text => Buffer.from(text)));
      response.statusCode = authorized ? 200 : 401;
      response.headers = { 'content-type': streaming ? 'text/event-stream' : 'application/json' };
      return response;
    },
  };
}

test('the beta API cannot install from a credential ID', async t => {
  const root = makeTempDir('private-credential-');
  const files = layouts(root);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  assert.equal(svc.ctx.installFromVault, undefined);
  const { id } = await (await adminFetch(svc, 'POST', '/admin/swap', {
    body: JSON.stringify({ value: initial, provider: 'generic' }),
  })).json();
  assert.ok(id);
  for (const action of ['install-from-vault', 'cloak-pick']) {
    const res = await adminFetch(svc, 'POST', '/admin/apps/' + action, {
      body: JSON.stringify({ credentialId: id, apps: ['hermes', 'opencode'] }),
    });
    assert.ok([400, 403, 404].includes(res.status));
  }
  assert.equal(read(files.env), 'OPENROUTER_API_KEY=\n');
  assert.deepEqual(JSON.parse(read(files.custom)).provider, {});
});

test('one Vault key drives a built-in and custom consumer through rotation, restart and re-enrollment', t => distributionPilot(t));
test('selected OpenAI protocol survives the Hermes and OpenCode distribution pilot', t => distributionPilot(t, 'openai'));
test('selected Anthropic protocol survives the Hermes and OpenCode distribution pilot', t => distributionPilot(t, 'anthropic'));

async function distributionPilot(t, protocol) {
  const root = makeTempDir('distribution-profile-');
  const selectedModel = protocol ? 'openrouter/' + model : model;
  const anthropic = protocol === 'anthropic';
  const upstreamUrl = anthropic ? 'https://openrouter.example/api/v1' : endpoint;
  const files = layouts(root, selectedModel, upstreamUrl, anthropic ? '    api_mode: anthropic_messages\n' : '');
  const vendor = simulatedVendor(anthropic);
  let processName;
  const options = {
    testDistribution: true,
    appScanRoots: [root],
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    upstreamDial: vendor.dial,
    testCaptureCaller: createCallerAttribution({
      readOwner: async () => processName === 'hermes' ? 123 : 456,
      readProcess: async () => ({ startedAt: 1, image: path.join(root, '.local', 'bin', processName + '.exe') }),
    }),
  };
  let svc = await startTestService(options);
  t.after(() => svc.close());
  async function restart() {
    const { port, dataDir } = svc;
    await svc.close();
    svc = await startTestService({ ...options, port, dataDir });
  }
  // Avoid reusing idle sockets across restarts on the same port.
  const headers = { connection: 'close' };
  const scan = async () => (await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1', { headers })).json()).apps;
  const created = await adminFetch(svc, 'POST', '/admin/swap', {
    headers,
    body: JSON.stringify({ value: initial, provider: 'generic', upstreamUrl }),
  });
  assert.equal(created.status, 200);
  const credential = await created.json();
  assert.equal(credential.routing, 'proxy');
  assert.ok(credential.id && credential.reference);
  const encrypted = read(svc.ctx.store.storePath);
  assert.ok(!encrypted.includes(initial));
  const { credentials } = JSON.parse(encrypted);
  assert.deepEqual(Object.keys(credentials), [credential.id]);
  assert.ok(credentials[credential.id].ct && credentials[credential.id].tag);
  await restart();
  assert.equal(svc.ctx.registry.get(credential.id)?.reference, credential.reference);
  assert.equal(typeof svc.ctx.installFromVault, 'function');
  const install = appIds => svc.ctx.installFromVault({ credentialId: credential.id, appIds, protocol });
  const plan = await install(['hermes', 'opencode']);
  assert.equal(plan.results.length, 2);
  for (const result of plan.results) assert.ok(['inserted', 'cloaked'].includes(result.status), result.error);
  const inspect = () => installed(files, svc.proxyBaseUrl, selectedModel, protocol);
  const { hermes, opencode } = inspect();
  const record = target => svc.ctx.registry.getByReference(target.reference);
  const a = record(hermes);
  const b = record(opencode);
  assert.equal(a.id, credential.id);
  assert.equal(b.id, credential.id);
  assert.ok(a.bindingId && b.bindingId && a.bindingId !== b.bindingId);
  const repeat = await install(['hermes', 'opencode']);
  assert.deepEqual(repeat.results.map(r => r.status), ['already-cloaked', 'already-cloaked']);
  assert.deepEqual(inspect(), { hermes, opencode });
  await scan();

  async function chat(app, config, revoked = false) {
    processName = app;
    const n = vendor.calls.length;
    const route = anthropic ? '/messages' : '/chat/completions';
    const auth = anthropic ? { 'x-api-key': config.reference, 'anthropic-version': '2023-06-01' }
      : { authorization: 'Bearer ' + config.reference };
    const res = await fetch(config.url + route, {
      method: 'POST',
      headers: { ...headers, ...auth, 'content-type': 'application/json' },
      body: JSON.stringify({ model, messages: [{ role: 'user', content: 'hello' }], stream: true, max_tokens: 32 }),
    });
    const result = await res.text();
    if (revoked) {
      assert.ok([401, 410].includes(res.status));
      assert.equal(vendor.calls.length, n);
      return;
    }
    assert.equal(res.status, 200);
    assert.match(result, /pilot reply/);
    assert.deepEqual(vendor.calls.slice(n), [{ path: '/api/v1' + route, host: new URL(upstreamUrl).hostname, authorized: true }]);
    if (anthropic) {
      assert.equal(result, messagesStream().join(''));
      return;
    }
    assert.match(result, /data: \[DONE\]/);
    const events = result.trim().split(/\r?\n\r?\n/);
    assert.equal(events.pop(), 'data: [DONE]');
    const chunks = events.map(event => JSON.parse(event.slice('data: '.length)));
    assert.ok(chunks.every(c => c.object === 'chat.completion.chunk' && c.model === model));
    assert.deepEqual(chunks.map(c => c.choices[0]), [
      { index: 0, delta: { role: 'assistant', content: 'pilot reply' }, finish_reason: null },
      { index: 0, delta: {}, finish_reason: 'stop' },
    ]);
  }

  await chat('hermes', hermes);
  await chat('opencode', opencode);
  await chat('hermes', hermes);
  await chat('node', opencode);
  const probe = await adminFetch(svc, 'POST', '/admin/credentials/' + credential.id + '/test', { headers });
  assert.equal((await probe.json()).verdict, 'working');
  const history = await (await adminFetch(svc, 'GET', '/admin/history?all=1&type=connections', { headers })).json();
  const requests = history.events.filter(e => e.kind === 'proxy-request').map(e => e.req).reverse();
  const keys = await (await adminFetch(svc, 'GET', '/admin/history?all=1&type=keys', { headers })).json();
  const probes = keys.events.flatMap(e => [e, ...(e.related || [])]).filter(e => e.kind === 'proxy-request' && e.req.probe);
  assert.ok(probes.length > 0);
  assert.ok(probes.every(e => e.req.caller.state === 'unknown'));
  assert.deepEqual(requests.map(r => r.caller.appId), ['hermes', 'opencode', 'hermes', undefined]);
  assert.equal(requests.at(-1).caller.state, 'unknown');
  assert.deepEqual(requests.map(r => r.bindingId), [a.bindingId, b.bindingId, a.bindingId, b.bindingId]);
  assert.ok(requests.every(r => !r.probe && r.deliveryOutcome === 'completed' && r.outcome === 'success'));
  assert.ok(![initial, hermes.reference, opencode.reference].some(value => JSON.stringify(history).includes(value)));

  const rotate = value => adminFetch(svc, 'POST', '/admin/credentials/' + credential.id + '/refresh', {
    headers,
    body: JSON.stringify({ value }),
  });
  const rejected = await rotate(replacement);
  assert.equal(rejected.status, 409);
  assert.equal((await rejected.json()).error, 'shared-or-changed-key');
  await chat('hermes', hermes);
  assert.deepEqual(inspect(), { hermes, opencode });
  await chat('hermes', hermes);
  await chat('opencode', opencode);

  await restart();
  const { bindings } = svc.ctx.registry.get(credential.id);
  assert.equal(bindings.length, 2);
  assert.ok(![initial, replacement].some(value => JSON.stringify(bindings).includes(value)));
  for (const [id, appId, context] of [
    [a.bindingId, 'hermes', 'OPENROUTER_API_KEY'],
    [b.bindingId, 'opencode', 'provider.openrouter.options.apiKey'],
  ]) {
    const binding = bindings.find(row => row.id === id);
    assert.equal(binding?.appId, appId);
    assert.ok(typeof binding.configurationId === 'string' && binding.configurationId.length > 0);
    assert.equal(binding.providerId, 'openrouter');
    if (protocol) assert.equal(binding.protocol, protocol);
    assert.equal(binding.context, context);
    assert.ok(Number.isFinite(Date.parse(binding.verifiedAt)));
  }
  assert.notEqual(bindings[0].configurationId, bindings[1].configurationId);

  const originalRead = fs.readFileSync;
  let denied = false;
  const block = t.mock.method(fs, 'readFileSync', (file, ...args) => {
    if (file === files.env) {
      denied = true;
      throw Object.assign(new Error('fixture denied'), { code: 'EACCES' });
    }
    return originalRead(file, ...args);
  });
  const inaccessible = await scan();
  block.mock.restore();
  assert.ok(denied);
  assert.ok(inaccessible.some(app => app.id === 'hermes' && !app.missing));
  const removed = makeTempDir('distribution-uninstalled-');
  assert.equal(path.relative(root, files.hermes), path.join('AppData', 'Local', 'hermes'));
  fs.renameSync(files.hermes, path.join(removed, 'hermes'));
  assert.ok(!(await scan()).some(app => app.id === 'hermes' && !app.missing));
  await chat('opencode', opencode);
  assert.equal(svc.ctx.registry.revokeBinding(credential.id, a.bindingId, hermes.reference), true);
  await restart();
  await chat('hermes', hermes, true);
  await chat('opencode', opencode);
  files.installHermes();
  await scan();
  const restored = await install(['hermes']);
  assert.ok(['inserted', 'cloaked'].includes(restored.results[0]?.status));
  const next = inspect();
  assert.notEqual(next.hermes.reference, hermes.reference);
  assert.deepEqual(next.opencode, opencode);
  assert.equal(record(next.hermes).id, credential.id);
  assert.equal(svc.ctx.registry.list().filter(r => !r.decoy).length, 1);
  await chat('hermes', next.hermes);
  await chat('hermes', hermes, true);
  await chat('opencode', next.opencode);

  // Synthetic revocation in the opposite direction after Hermes re-enrollment.
  assert.equal(svc.ctx.registry.revokeBinding(credential.id, b.bindingId, next.opencode.reference), true);
  await restart();
  await chat('opencode', next.opencode, true);
  await chat('hermes', next.hermes);
}

const cases = ['openai', 'anthropic'].flatMap(protocol => ['zcode', 'hermes'].map(removed => ({ protocol, removed })));
for (const { protocol, removed } of cases) {
  test('public ' + protocol + ' Install, rotation, removal and reinstall across Hermes and ZCode: remove ' + removed, async t => {
    const root = makeTempDir('consumer-cycle-');
    const hermes = path.join(root, 'AppData', 'Local', 'hermes');
    const zcode = path.join(root, '.zcode', 'v2');
    const env = path.join(hermes, '.env');
    const yaml = path.join(hermes, 'config.yaml');
    const config = path.join(zcode, 'provider_config.json');
    fs.mkdirSync(hermes, { recursive: true });
    fs.mkdirSync(zcode, { recursive: true });
    fs.writeFileSync(env, '# placeholder\n');
    fs.writeFileSync(yaml, 'providers:\n');
    const empty = JSON.stringify({ schemaVersion: 1, config: { providerOrder: [], providerConfigRules: { providerRules: [] } } });
    fs.writeFileSync(config, empty);
    const anthropic = protocol === 'anthropic';
    const vendor = simulatedVendor(anthropic);
    const options = { appScanRoots: [root], upstreamDial: vendor.dial,
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }] };
    let svc = await startTestService(options);
    t.after(() => svc.close());
    const request = async (route, data) => {
      const res = await adminFetch(svc, data ? 'POST' : 'GET', '/admin/' + route,
        { headers: { connection: 'close' }, body: JSON.stringify(data) });
      const result = await res.json();
      assert.equal(res.status, 200, route + ' ' + result.error);
      assert.ok(![initial, replacement].some(secret => JSON.stringify(result).includes(secret)));
      return result;
    };
    const install = value => request('apps/cloak-pick', { apps: ['hermes', 'zcode'], value,
      name: 'river', upstreamUrl: 'https://river.example/v1', protocol, modelId: model });
    const first = await install(initial);
    assert.deepEqual(first.results.map(r => r.connectionStatus), ['awaiting-connection', 'awaiting-connection']);
    const [a, b] = first.results.map(r => r.reference);
    assert.notEqual(a, b);
    assert.ok(read(env).includes(a));
    assert.ok(read(yaml).includes('default_model: "' + model + '"'));
    if (anthropic) assert.match(read(yaml), /api_mode: anthropic_messages/);
    const rule = JSON.parse(read(config)).config.providerConfigRules.providerRules[0].config;
    assert.equal(rule.access.apiKey, b);
    assert.equal(rule.api.type, anthropic ? 'anthropic-messages' : 'openai-chat-completions');
    const before = [env, yaml, config].map(read);
    assert.deepEqual((await install(initial)).results.map(r => r.status), ['already-cloaked', 'already-cloaked']);
    assert.deepEqual([env, yaml, config].map(read), before);
    const chat = async (reference, revoked = false) => {
      const headers = anthropic ? { 'x-api-key': reference, 'anthropic-version': '2023-06-01' } : { authorization: 'Bearer ' + reference };
      const count = vendor.calls.length;
      const res = await fetch(svc.proxyBaseUrl + (anthropic ? '/v1/messages' : '/v1/chat/completions'), {
        method: 'POST', headers: { ...headers, 'content-type': 'application/json', connection: 'close' },
        body: JSON.stringify({ model, stream: true, messages: [{ role: 'user', content: 'hi' }], max_tokens: 32 }),
      });
      const body = await res.text();
      if (revoked) {
        assert.equal(res.status, 401);
        const history = await request('history?all=1&type=connections');
        const failure = history.events.find(e => e.kind === 'proxy-request')?.req;
        assert.equal(failure?.outcome, 'fail');
        assert.equal(failure.reason, 'invalid_reference');
        assert.equal(vendor.calls.length, count);
        return;
      }
      assert.equal(res.status, 200);
      assert.match(body, /pilot reply/);
      assert.equal(vendor.calls.at(-1).authorized, true);
    };
    await chat(a);
    await chat(b);
    const events = (await request('history?all=1')).events;
    assert.deepEqual(new Set(events.filter(e => e.req?.deliveryOutcome === 'completed').map(e => e.req.bindingAppId)), new Set(['hermes', 'zcode']));
    const delivered = events.filter(e => e.req?.deliveryOutcome === 'completed').map(e => e.req);
    for (const result of first.results) {
      const call = delivered.find(req => req.bindingAppId === result.app);
      assert.ok(call?.bindingId);
      assert.equal(call.caller.state, 'unknown');
      assert.equal(call.outcome, 'success');
    }
    assert.equal(new Set(delivered.map(req => req.bindingId)).size, 2);
    const connected = (await request('apps/scan')).connectedBindings;
    const rejected = await adminFetch(svc, 'POST', '/admin/credentials/' + first.credentialId + '/refresh', {
      body: JSON.stringify({ value: replacement }),
    });
    assert.equal(rejected.status, 409);
    assert.equal((await rejected.json()).error, 'shared-or-changed-key');
    assert.deepEqual((await request('apps/scan')).connectedBindings, connected);
    await chat(a);
    await chat(b);
    assert.deepEqual([env, yaml, config].map(read), before);
    const removeHermes = removed === 'hermes';
    const [kept, revoked] = removeHermes ? [b, a] : [a, b];
    const dir = removeHermes ? hermes : zcode;
    fs.renameSync(dir, path.join(root, 'removed'));
    assert.ok((await request('apps/scan?force=1')).apps.some(app => app.id === removed && app.missing));
    const forgotten = await request('apps/forget', { app: removed });
    assert.equal(forgotten.deleted, 0);
    await chat(revoked, true);
    await chat(kept);
    const remaining = (await request('apps/scan')).apps.find(app => app.id === (removeHermes ? 'zcode' : 'hermes'));
    const target = remaining.configs.flatMap(cfg => cfg.keys).find(key => key.reference === kept);
    assert.ok(target?.canEditCredential && target.targetId);
    const refresh = () => adminFetch(svc, 'POST', '/admin/credentials/' + first.credentialId + '/refresh', {
      body: JSON.stringify({ value: replacement, targetId: target.targetId }),
    });
    const fault = t.mock.method(svc.ctx.store, 'put', () => { throw new Error('fake storage failure'); });
    try {
      const failed = await refresh();
      assert.equal(failed.status, 500);
      assert.equal((await failed.json()).error, 'store_unavailable');
    } finally {
      fault.mock.restore();
    }
    await chat(kept);
    const rotated = await refresh();
    assert.equal(rotated.status, 200);
    assert.match((await rotated.json()).note, /test each app.*revoke the old/i);
    vendor.rotate();
    await chat(kept);
    fs.mkdirSync(dir, { recursive: true });
    if (removeHermes) {
      fs.writeFileSync(env, '# placeholder\n');
      fs.writeFileSync(yaml, 'providers:\n');
    } else fs.writeFileSync(config, empty);
    const again = await install(replacement);
    const [left, right] = removeHermes ? [...again.results].reverse() : again.results;
    assert.equal(again.credentialId, first.credentialId);
    assert.equal(left.reference, kept);
    assert.equal(right.status, 'inserted');
    assert.notEqual(right.reference, revoked);
    assert.equal(svc.ctx.registry.list().filter(r => !r.decoy).length, 1);
    assert.equal(Object.keys(again.scan.connectedBindings).length, 1, 'new reference cannot inherit an old call');
    const { dataDir, port } = svc;
    await svc.close();
    svc = await startTestService({ ...options, dataDir, port });
    await chat(revoked, true);
    await chat(kept);
    await chat(right.reference);
    const removedApp = (await request('apps/scan')).apps.find(app => app.id === removed);
    const selected = removedApp.configs.flatMap(cfg => cfg.keys).find(key => key.reference === right.reference);
    const filesBefore = [env, yaml, config].map(read);
    const beforeSplit = (await request('apps/scan')).connectedBindings;
    const savedBefore = svc.ctx.store.ids().sort();
    const refreshSelected = () => adminFetch(svc, 'POST', '/admin/credentials/' + first.credentialId + '/refresh', {
      body: JSON.stringify({ value: appReplacement, targetId: selected.targetId }),
    });
    assert.ok(selected?.canRotateBinding, JSON.stringify({ app: removed, status: selected?.status, slot: selected?.slotId,
      binding: selected?.bindingId, context: selected?.context, stored: svc.ctx.registry.getByReference(right.reference)?.bindings
        ?.map(({ appId, id, context }) => ({ appId, id, context })) }));
    const failedPublish = t.mock.method(svc.ctx.registry, '_writeEncrypted', () => { throw Error('fixture publish failure'); });
    try {
      assert.equal((await refreshSelected()).status, 500);
    } finally {
      failedPublish.mock.restore();
    }
    assert.equal(svc.ctx.registry.list().filter(r => !r.decoy).length, 1);
    assert.deepEqual(svc.ctx.store.ids().sort(), savedBefore, 'failed publication removes the staged secret');
    assert.equal(svc.ctx.registry.getByReference(right.reference).id, first.credentialId);
    assert.deepEqual([env, yaml, config].map(read), filesBefore);
    assert.deepEqual((await request('apps/scan')).connectedBindings, beforeSplit);
    await chat(kept);
    await chat(right.reference);

    const split = await refreshSelected();
    assert.equal(split.status, 200);
    const moved = await split.json();
    assert.equal(moved.reference, right.reference);
    assert.notEqual(moved.credentialId, first.credentialId);
    assert.equal(svc.ctx.registry.getByReference(kept).id, first.credentialId);
    assert.equal(svc.ctx.registry.getByReference(right.reference).id, moved.credentialId);
    assert.deepEqual([env, yaml, config].map(read), filesBefore);
    const afterSplit = (await request('apps/scan')).connectedBindings;
    assert.ok(afterSplit[svc.ctx.registry.getByReference(kept).bindingId]);
    assert.equal(afterSplit[selected.bindingId], undefined);
    assert.equal((await refreshSelected()).status, 409, 'a stale target cannot rotate another binding');
    await chat(kept);
    vendor.rotate(appReplacement);
    await chat(right.reference);
    vendor.rotate();
    await svc.close();
    svc = await startTestService({ ...options, dataDir, port });
    await chat(kept);
    vendor.rotate(appReplacement);
    await chat(right.reference);
  });
}
