'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { Readable } = require('node:stream');
const { makeTempDir, startTestService, adminFetch } = require('../helpers/servers');

const value = 'sk-or-v1-' + '8'.repeat(64);
const upstreamUrl = 'https://openrouter.ai/api/v1';
const read = file => fs.readFileSync(file, 'utf8');

async function modelCall(svc, reference) {
  const response = await fetch(svc.proxyBaseUrl + '/api/v1/chat/completions', {
    method: 'POST',
    headers: { authorization: 'Bearer ' + reference, 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'fixture', messages: [] }),
  });
  await response.text();
  return response.status;
}

async function setup(t, models = [], onDial = () => {}) {
  const root = makeTempDir('cloak-binding-pilot-');
  const hermes = path.join(root, 'AppData', 'Local', 'hermes');
  const zcode = path.join(root, '.zcode', 'v2');
  fs.mkdirSync(hermes, { recursive: true });
  fs.mkdirSync(zcode, { recursive: true });
  const env = path.join(hermes, '.env');
  const yaml = path.join(hermes, 'config.yaml');
  const custom = path.join(zcode, 'provider_config.json');
  const envText = 'OPENROUTER_API_KEY=' + value + '\n';
  const yamlText = 'providers:\n  openrouter:\n    key_env: OPENROUTER_API_KEY\n';
  fs.writeFileSync(env, envText);
  fs.writeFileSync(yaml, yamlText);
  fs.writeFileSync(path.join(hermes, 'models_dev_cache.json'), JSON.stringify({
    openrouter: { id: 'openrouter', api: upstreamUrl, models: {} },
  }));
  fs.writeFileSync(custom, JSON.stringify({
    providers: { river: { name: 'river', baseUrl: upstreamUrl, apiKey: value, model: 'keep-model' } },
  }));
  const svc = await startTestService({
    appScanRoots: [root],
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    upstreamDial: async input => {
      const status = await onDial(input);
      const payload = typeof status === 'object' && status ? status : input.method === 'POST'
        ? { choices: [{ message: { role: 'assistant', content: 'ok' }, finish_reason: 'stop' }] }
        : { object: 'list', data: models };
      const response = Readable.from([Buffer.from(JSON.stringify(payload))]);
      response.statusCode = Number.isInteger(status) && status >= 400 ? status : 200;
      response.headers = { 'content-type': 'application/json' };
      return response;
    },
  });
  t.after(() => svc.close());
  async function post(action, data) {
    const res = await adminFetch(svc, 'POST', '/admin/apps/' + action, { body: JSON.stringify(data) });
    assert.equal(res.status, 200, action);
    return res.json();
  }
  const pick = apps => post('cloak-pick', { value, upstreamUrl, apps });
  async function key(app) {
    const res = await adminFetch(svc, 'GET', '/admin/apps/scan?force=1');
    const scan = await res.json();
    assert.ok(!JSON.stringify(scan).includes(value), 'scan must not expose the supplied secret');
    const keys = scan.apps.find(a => a.id === app).configs.flatMap(c => c.keys);
    assert.equal(keys.length, 1);
    return keys[0];
  }
  return { svc, post, pick, key, env, yaml, custom, envText, yamlText };
}

test('Disconnect restores only the selected nested rule when proxy URLs repeat', async t => {
  const { custom, post, key, pick } = await setup(t);
  const config = { group: 'standard-personal', access: { type: 'api-key', apiKey: value },
    api: { type: 'openai-chat-completions', baseUrl: upstreamUrl }, personalModelIds: ['lab/model'] };
  fs.writeFileSync(custom, JSON.stringify({ schemaVersion: 1, config: {
    providerOrder: ['river'], providerConfigRules: { providerRules: [{ providerId: 'river', config }] },
  } }));
  assert.equal((await pick(['zcode'])).success, 1);
  const row = await key('zcode');
  const doc = JSON.parse(read(custom));
  const rules = doc.config.providerConfigRules.providerRules;
  const other = { providerId: 'second', config: { api: rules[0].config.api } };
  rules.push(other);
  fs.writeFileSync(custom, JSON.stringify(doc));
  await post('uncloak', { app: 'zcode', keyId: row.keyId, file: row.file,
    context: row.context, targetId: row.targetId });
  const restored = JSON.parse(read(custom)).config.providerConfigRules.providerRules;
  assert.deepEqual(restored[0].config, config);
  assert.deepEqual(restored[1], other);
});

test('Remove uses exact provider, leaves shared credential and rejects stale targets', async t => {
  const { svc, key, post, custom, env, envText } = await setup(t);
  const row = { name: 'river', baseUrl: upstreamUrl, apiKey: value };
  fs.writeFileSync(custom, JSON.stringify({ providers: { river: row } }));
  const { file, context, keyId, targetId, baseUrl, removalToken } = await key('zcode');
  const target = { app:'zcode', file, context, keyId, targetId, baseUrl, removalToken };
  fs.appendFileSync(custom, '\n');
  const changed = await adminFetch(svc, 'POST', '/admin/apps/remove-provider', { body: JSON.stringify(target) });
  assert.equal(changed.status, 409);
  target.removalToken = (await key('zcode')).removalToken;
  const stale = await adminFetch(svc, 'POST', '/admin/apps/remove-provider', { body: JSON.stringify({...target, context:'unknown'}) });
  assert.equal(stale.status, 409);
  assert.deepEqual(JSON.parse(read(custom)).providers.river,row);
  assert.equal((await post('remove-provider',target)).status,'removed');
  assert.deepEqual(JSON.parse(read(custom)).providers,{});
  assert.equal(read(env),envText);
});

test('Remove clears just the requested standalone variable', async t => {
  const { key, post, env, yaml, custom } = await setup(t);
  fs.writeFileSync(yaml,'providers: {}\n');
  fs.writeFileSync(env,'CUSTOM_API_KEY='+value+'\n# keep\n');
  const before = read(custom);
  const { file, context, keyId, targetId, baseUrl, removalToken } = await key('hermes');
  await post('remove-provider',{app:'hermes',file,context,keyId,targetId,baseUrl,removalToken});
  assert.equal(read(env),'# keep\n');
  assert.equal(read(custom),before);
});

test('implicit catalogue env slot keeps its identity through Fix and Uncloak', async t => {
  const { post, key, env, yaml, envText } = await setup(t);
  fs.writeFileSync(path.join(path.dirname(env), 'models_dev_cache.json'), JSON.stringify({
    openrouter: { id: 'openrouter', name: 'OpenRouter', env: ['OPENROUTER_API_KEY'], api: upstreamUrl },
  }));
  fs.writeFileSync(yaml, 'model: keep\n');
  const row = await key('hermes');
  assert.equal(row.builtinId, 'openrouter');
  assert.equal(row.overrideSupported, true);
  const fixed = await post('fix', { app: 'hermes', file: row.file, context: row.context,
    keyId: row.keyId, targetId: row.targetId });
  assert.equal(fixed.status, 'cloaked', fixed.reason);
  assert.equal(read(yaml), 'model: keep\n');
  assert.match(read(env), /^OPENROUTER_BASE_URL=http:\/\/127\.0\.0\.1:/m);
  const current = await key('hermes');
  assert.equal(current.builtinId, 'openrouter');
  await post('uncloak', { app: 'hermes', keyId: current.keyId, file: current.file,
    context: current.context, targetId: current.targetId });
  assert.equal(read(yaml), 'model: keep\n');
  assert.equal(read(env), envText);
});

for (const action of ['fix', 'install', 'new', '429']) test('template identity survives ' + action + ' and scan', async t => {
  const paths = [];
  const { post, key, custom, svc } = await setup(t, [], ({ target }) => {
    paths.push(target.pathname || target.path);
    if (action === '429') return 429;
  });
  const catalogue = path.resolve(custom, '../../../resources/config/provider/zcode-builtin.json');
  fs.mkdirSync(path.dirname(catalogue), { recursive: true });
  const api = { type: 'anthropic-messages', baseUrl: 'https://openrouter.ai/api' };
  const template = { templateId: 'openrouter', templateNameMap: { en: 'OpenRouter' }, config: { api, access: { type: 'api-key' } } };
  fs.writeFileSync(catalogue, JSON.stringify({ config: { providerConfigRules: { templateRules: [template] } } }));
  const rule = { providerId: 'openrouter', templateId: 'openrouter', providerName: 'OpenRouter',
    config: { group: 'standard-personal', access: { type: 'api-key', apiKey: value }, personalModelIds: ['keep'] } };
  const original = JSON.stringify({ schemaVersion: 1, config: { providerOrder: action === 'new' ? [] : ['openrouter'],
    providerConfigRules: { providerRules: action === 'new' ? [] : [rule] } } });
  fs.writeFileSync(custom, original);
  if (action !== 'new') {
    const row = await key('zcode');
    assert.equal(row.builtinId, 'openrouter');
    assert.equal(row.apiProtocol, 'anthropic');
    assert.equal(row.baseUrl, api.baseUrl);
    assert.equal(read(custom), original);
    if (action === 'fix' || action === '429') {
      const fixed = await post('fix', { app: 'zcode', file: row.file, context: row.context,
        keyId: row.keyId, targetId: row.targetId });
      assert.deepEqual(paths, []);
      assert.equal(fixed.status, 'cloaked', fixed.reason);
      assert.equal(fixed.connectionStatus, 'awaiting-connection');
      const savedConfig = read(custom);
      const testResponse = await adminFetch(svc, 'POST', '/admin/credentials/' + fixed.credentialId + '/test');
      const diagnostic = await testResponse.json();
      assert.deepEqual(paths, ['/api/v1/messages']);
      assert.equal(diagnostic.attempts.at(-1).status, action === '429' ? 429 : 200);
      assert.equal(diagnostic.verdict === 'working', action !== '429');
      assert.equal(read(custom), savedConfig);
    }
  }
  if (action !== 'fix' && action !== '429') {
    const out = await post('cloak-pick', { apps: ['zcode'], name: 'draft', value, upstreamUrl: api.baseUrl, protocol: 'anthropic' });
    assert.equal(out.success, 1, out.results[0].error);
  }
  const current = await key('zcode');
  assert.equal(current.builtinId, 'openrouter');
  assert.equal(current.status, 'cloaked');
  const [saved] = JSON.parse(read(custom)).config.providerConfigRules.providerRules;
  assert.equal(saved.providerName, 'OpenRouter');
  assert.equal(saved.config.api.baseUrl, svc.proxyBaseUrl + '/api');
  if (action !== 'new') {
    await post('uncloak', { app: 'zcode', keyId: current.keyId, file: current.file,
      context: current.context, targetId: current.targetId });
    assert.deepEqual(JSON.parse(read(custom)), JSON.parse(original));
  }
});

test('implicit catalogue Install creates a native env pair without changing the selected model', async t => {
  const { post, key, env, yaml } = await setup(t);
  fs.writeFileSync(path.join(path.dirname(env), 'models_dev_cache.json'), JSON.stringify({
    openrouter: { id: 'openrouter', name: 'OpenRouter', env: ['OPENROUTER_API_KEY'], api: upstreamUrl },
  }));
  fs.writeFileSync(yaml, 'model: keep\n');
  fs.writeFileSync(env, '# unchanged\n');
  const out = await post('cloak-pick', { value, upstreamUrl, name: 'user draft', protocol: 'auto', apps: ['hermes'] });
  assert.equal(out.success, 1, out.results[0].error);
  assert.equal(read(yaml), 'model: keep\n');
  assert.match(read(env), /^OPENROUTER_BASE_URL=http:\/\/127\.0\.0\.1:/m);
  assert.equal((await key('hermes')).builtinId, 'openrouter');
});


test('HTTP 200 with an error or a model list never connects a binding', async t => {
  let payload = { error: { message: 'quota' } };
  const { svc, post, key } = await setup(t, [], () => payload);
  const row = await key('hermes');
  const result = await post('fix', { app: 'hermes', file: row.file, context: row.context,
    keyId: row.keyId, targetId: row.targetId });
  const connected = async () => (await (await adminFetch(svc, 'GET', '/admin/apps/scan')).json()).connectedBindings;
  assert.equal(await modelCall(svc, result.reference), 200);
  assert.deepEqual(await connected(), {});
  payload = { object: 'list', data: [] };
  assert.equal(await modelCall(svc, result.reference), 200);
  assert.deepEqual(await connected(), {});
  const history = await (await adminFetch(svc, 'GET', '/admin/history?all=1&type=connections')).json();
  const calls = history.events.filter(e => e.req?.bindingId).map(e => e.req);
  assert.ok(calls.some(call => call.modelResult === 'error' && call.outcome === 'fail'));
  assert.ok(calls.some(call => call.modelResult === 'unconfirmed'));
  assert.ok(calls.every(call => !JSON.stringify(call).includes('quota')));
});

test('Fix protects existing keys without probe and waits for a real connection across consumers', async t => {
  let calls = 0;
  const { svc, post, key } = await setup(t, [], () => { calls++; return 429; });
  for (const app of ['hermes', 'zcode']) {
    const before = await key(app);
    const fixed = await post('fix', { app, file: before.file, context: before.context,
      keyId: before.keyId, targetId: before.targetId });
    assert.equal(fixed.status, 'cloaked', app + ': ' + fixed.error);
    assert.equal(fixed.connectionStatus, 'awaiting-connection');
    const after = await key(app);
    assert.equal(after.status, 'cloaked');
    assert.ok(after.bindingId);
  }
  assert.equal(calls, 0);
  for (const app of ['hermes', 'zcode']) {
    const row = await key(app);
    assert.equal(await modelCall(svc, row.reference), 429);
    const scan = await (await adminFetch(svc, 'GET', '/admin/apps/scan')).json();
    assert.deepEqual(scan.connectedBindings, {});
    assert.equal((await key(app)).reference, row.reference);
  }
  assert.equal(calls, 2);
});

test('Vault Cloak protects each consumer independently before any model request', async t => {
  let calls = 0;
  const { post, key, env, envText } = await setup(t, [], () => { calls++; return 400; });
  fs.writeFileSync(env, envText.replace(value, 'sk-or-v1-' + '9'.repeat(64)));
  assert.notEqual((await key('hermes')).keyId, (await key('zcode')).keyId);
  for (const app of ['zcode', 'hermes']) {
    const before = await key(app);
    const run = await post('cloak-all', { keyIds: [before.keyId] });
    assert.equal(run.results.length, 1);
    assert.equal(run.results[0].status, 'cloaked', run.results[0].error);
    assert.equal(run.results[0].connectionStatus, 'awaiting-connection');
    assert.equal((await key(app)).status, 'cloaked');
    if (app === 'zcode') assert.equal((await key('hermes')).status, 'raw');
  }
  assert.equal(calls, 0);
});

test('in-flight request blocks only its own binding until delivery', { timeout: 30000 }, async t => {
  const started = Promise.withResolvers();
  const release = Promise.withResolvers();
  const { svc, pick, key, post, env } = await setup(t, [], async () => {
    started.resolve();
    await release.promise;
  });
  await pick(['hermes', 'zcode']);
  const a = await key('hermes');
  const b = await key('zcode');
  assert.equal(a.credentialId, b.credentialId);
  const original = read(env);
  const pending = modelCall(svc, a.reference);
  try {
    await started.promise;
    const res = await adminFetch(svc, 'POST', '/admin/apps/uncloak', { body: JSON.stringify({
      app: 'hermes', keyId: a.keyId, file: a.file, context: a.context, targetId: a.targetId,
    }) });
    assert.equal(res.status, 409);
    assert.equal((await res.json()).error, 'request-active');
    assert.equal(read(env), original);
    await post('uncloak', { app: 'zcode', keyId: b.keyId, file: b.file,
      context: b.context, targetId: b.targetId });
    assert.equal((await key('zcode')).kind, 'raw');
  } finally {
    release.resolve();
    assert.equal(await pending, 200);
  }
  await post('uncloak', { app: 'hermes', keyId: a.keyId, file: a.file,
    context: a.context, targetId: a.targetId });
  assert.equal((await key('hermes')).kind, 'raw');
});

test('Vault row actions isolate matching keys, repair drift and remember a consumer disconnect', async t => {
  const { post, key, custom, env, yaml, envText, yamlText } = await setup(t);
  const target = k => ({ app: 'hermes', keyId: k.keyId, file: k.file, context: k.context, targetId: k.targetId });
  const original = read(custom);
  const raw = await key('hermes');
  assert.ok(raw.targetId);
  assert.notEqual(raw.targetId, (await key('zcode')).targetId);
  await post('cloak-all', { targets: [raw.targetId] });
  const protectedKey = await key('hermes');
  assert.equal(protectedKey.status, 'cloaked');
  assert.equal(read(custom), original);
  assert.equal((await key('zcode')).action, 'cloak');
  assert.deepEqual((await post('fix-all', {})).results, []);
  for (const drift of [yamlText, read(yaml).replace('/api/v1', '/wrong')]) {
    fs.writeFileSync(yaml, drift);
    const broken = await key('hermes');
    assert.equal(broken.action, 'repair');
    const result = await post('fix-all', { targets: [broken.targetId] });
    assert.equal(result.summary.success, 1);
    assert.equal(result.results.length, 1);
    assert.equal((await key('hermes')).reference, protectedKey.reference);
    assert.match(read(yaml), /proxy\/api\/v1/);
  }
  await post('uncloak', { ...target(await key('hermes')), disconnect: true });
  assert.equal(read(env), envText);
  assert.equal(read(yaml), yamlText);
  const paused = await key('hermes');
  assert.equal(paused.disconnected, true);
  assert.equal((await post('fix-all', {})).results.length, 0);
  await post('reconnect', target(paused));
  assert.equal((await key('hermes')).status, 'cloaked');
  assert.equal(read(custom), original);
  await post('remove-provider', { ...target(await key('hermes')), deleteKey: true });
  assert.ok(!read(env).includes(value) && !read(env).includes('CLOAK_REF_'));
  assert.equal(read(yaml), yamlText);
  assert.equal(read(custom), original);
});

test('Repair bulk excludes missing references and respects only selected targets', async t => {
  const { post, key, env, envText, custom } = await setup(t);
  const before = read(custom);
  const k = await key('hermes');
  await post('fix', { app: 'hermes', file: k.file, context: k.context,
    keyId: k.keyId, targetId: k.targetId });
  const stale = 'OTHER_API_KEY=CLOAK_REF_GENERIC_' + '1'.repeat(32) + '\n';
  fs.writeFileSync(env, envText + stale);
  assert.equal((await post('fix-all', { targets: [] })).results.length, 0);
  assert.equal(read(env), envText + stale);
  const res = await post('fix-all', {});
  assert.equal(res.results.length, 1);
  assert.equal(res.summary.success, 1);
  assert.ok(read(env).includes(stale));
  assert.equal(read(custom), before);
});

test('setup removal retries only the interrupted binding across both origins', async t => {
  const { svc, post, pick, key, env, yaml, envText, yamlText, custom } = await setup(t);
  const { prepareRemoval } = require('../../bin/cloak-setup');
  const { serviceCall } = require('../../bin/cloak-surface');
  const url = svc.proxyBaseUrl.replace(/\/proxy$/, '');
  fs.writeFileSync(custom, JSON.stringify({ providers: {} }));
  await post('cloak-all', { targets: [(await key('hermes')).targetId] });
  assert.equal((await pick(['zcode'])).success, 1);
  const before = { hermes: await key('hermes'), zcode: await key('zcode') };
  const writes = [];
  const run = () => prepareRemoval(url, {
    confirm: () => true, out: line => assert.ok(!line.includes(value)),
    call(method, route, body) {
      if (method === 'POST' && writes.push(body.app) === 2) throw Error('interrupted');
      return serviceCall(url, method, route, body, fetch);
    },
  });
  assert.equal(await run(), false);
  assert.equal(writes.length, 2);
  assert.equal((await key(writes[0])).kind, 'raw');
  assert.equal((await key(writes[1])).reference, before[writes[1]].reference);
  assert.equal(await modelCall(svc, before[writes[1]].reference), 200);
  assert.equal(await run(), true);
  assert.deepEqual(writes, [writes[0], writes[1], writes[1]]);
  assert.equal(read(env), envText);
  assert.equal(read(yaml), yamlText);
  assert.equal((await key('zcode')).context, before.zcode.context);
  assert.equal((await key('zcode')).baseUrl, upstreamUrl);
  assert.ok(read(custom).includes(value) && !read(custom).includes(svc.proxyBaseUrl));
  assert.equal(await run(), true);
  assert.equal(writes.length, 3);
});

test('Windows guest acceptance fixture uses both origins and verifies without rewriting', async t => {
  const { svc, custom, env, yaml } = await setup(t);
  fs.writeFileSync(custom, JSON.stringify({ providers: {} }));
  const exercise = require('../../installer/windows/fixture.cjs');
  const url = svc.proxyBaseUrl.replace(/\/proxy$/, '');
  await exercise('seed', url);
  const before = [env, yaml, custom].map(read);
  await exercise('verify', url);
  assert.deepEqual([env, yaml, custom].map(read), before);
  const { prepareRemoval } = require('../../bin/cloak-setup');
  assert.equal(await prepareRemoval(url, { confirm: () => true, out() {} }), true);
  const slots = Object.values(JSON.parse(read(custom)).providers);
  assert.equal(slots.length, 1);
  assert.ok(slots[0].options.apiKey === value && slots[0].options.baseURL === upstreamUrl);
});

test('dashboard restore returns both original connections and keeps Vault for later uninstall', async t => {
  const { svc, custom, env, yaml, envText, yamlText } = await setup(t);
  fs.writeFileSync(custom, JSON.stringify({ providers: {} }));
  await require('../../installer/windows/fixture.cjs')('seed', svc.proxyBaseUrl.replace(/\/proxy$/, ''));
  const route = '/admin/apps/restore-connections';
  const action = { body: '{}' };
  const denied = await adminFetch(svc, 'POST', route, { ...action, headers: { authorization: 'Bearer ' + svc.mcpToken } });
  assert.equal(denied.status, 403);
  const restored = await adminFetch(svc, 'POST', route, { ...action, headers: { authorization: 'Bearer ' + svc.pageToken } });
  assert.equal(restored.status, 200);
  assert.ok(!(await restored.text()).includes(value));
  assert.equal(read(env), envText);
  assert.equal(read(yaml), yamlText);
  const slots = Object.values(JSON.parse(read(custom)).providers);
  assert.equal(slots.length, 1);
  assert.equal(slots[0].options.apiKey, value);
  assert.equal(slots[0].options.baseURL, upstreamUrl);
  const { prepareRemoval } = require('../../bin/cloak-setup');
  assert.equal(await prepareRemoval(svc.proxyBaseUrl.replace(/\/proxy$/, ''), {
    confirm: () => { assert.fail('Later uninstall should have no connections to restore'); }, out() {},
  }), true);
});

test('install undo restores both files once and preserves another app', async t => {
  const { pick, key, post, env, yaml, custom, envText, yamlText, svc } = await setup(t);
  const result = await pick(['hermes', 'zcode']);
  const other = read(custom);
  const undo = result.results.find(r => r.app === 'hermes').undo;
  assert.ok(undo?.id);
  assert.equal(undo.files, 2);
  assert.equal((await post('undo', { id: undo.id })).ok, true);
  assert.equal(read(env), envText);
  assert.equal(read(yaml), yamlText);
  assert.equal(read(custom), other);
  assert.equal((await key('zcode')).status, 'cloaked');
  assert.equal((await adminFetch(svc, 'POST', '/admin/apps/undo', { body: JSON.stringify(undo) })).status, 409);
});

test('cloak undo refuses an edited file before touching its sibling', async t => {
  const { key, post, env, yaml, svc } = await setup(t);
  const { results } = await post('cloak-all', { targets: [(await key('hermes')).targetId] });
  assert.ok(results[0].undo?.id);
  const before = read(env);
  fs.appendFileSync(yaml, '# owner edit\n');
  const res = await adminFetch(svc, 'POST', '/admin/apps/undo', { body: JSON.stringify(results[0].undo) });
  assert.equal(res.status, 409);
  assert.equal(read(env), before);
  assert.ok(read(yaml).includes('# owner edit'));
});

test('verified group rotation checks the candidate, keeps references and rolls back once', async t => {
  const candidate = value + 'new';
  let reject = true;
  const calls = [];
  const { svc, pick, key } = await setup(t, [], input => {
    const next = Object.values(input.headers).some(h => String(h).includes(candidate));
    calls.push(next);
    return next && reject ? 401 : 200;
  });
  await pick(['hermes', 'zcode']);
  const a = await key('hermes'), b = await key('zcode');
  const change = data => adminFetch(svc, 'POST', '/admin/credentials/' + a.credentialId + '/refresh', { body: JSON.stringify(data) });
  const body = { value: candidate, targetId: a.targetId, targets: [a.targetId, b.targetId], verify: true };
  assert.equal((await change(body)).status, 422);
  assert.ok(calls.includes(true));
  await modelCall(svc, a.reference);
  assert.equal(calls.at(-1), false);
  reject = false;
  assert.equal((await change({ ...body, targets: [a.targetId] })).status, 409);
  const changed = await change(body);
  assert.equal(changed.status, 200);
  const { rollback } = await changed.json();
  assert.ok(rollback);
  for (const k of [a, b]) {
    await modelCall(svc, k.reference);
    assert.equal(calls.at(-1), true);
  }
  assert.equal((await change({ rollback })).status, 200);
  assert.equal((await change({ rollback })).status, 409);
  for (const k of [a, b]) {
    await modelCall(svc, k.reference);
    assert.equal(calls.at(-1), false);
  }
});

test('selective restore validates the selection and leaves other apps connected', async t => {
  const { svc, key, pick, custom, env, envText } = await setup(t);
  await pick(['hermes', 'zcode']);
  const before = read(custom);
  const row = await key('hermes');
  const restore = apps => adminFetch(svc, 'POST', '/admin/apps/restore-connections', { body: JSON.stringify({ apps }) });
  for (const apps of [[], [{ id: 'hermes', targets: ['stale'] }]]) {
    assert.equal((await restore(apps)).status, 409);
    assert.notEqual(read(env), envText);
  }
  const res = await restore([{ id: 'hermes', targets: [row.targetId] }]);
  assert.equal(res.status, 200);
  const partial = await res.json();
  assert.deepEqual(partial.results.map(r => [r.app, r.ok]), [['hermes', true]]);
  assert.equal(partial.remaining, true);
  assert.equal(read(env), envText);
  assert.equal(read(custom), before);
  assert.equal((await key('zcode')).status, 'cloaked');
  const last = await restore([{ id: 'zcode', targets: [(await key('zcode')).targetId] }]);
  assert.equal(last.status, 200);
  assert.equal((await last.json()).remaining, false);
});

test('restore rejects scalar JSON without touching connections', async t => {
  const { svc, pick, env, custom } = await setup(t);
  await pick(['hermes', 'zcode']);
  const before = [read(env), read(custom)];
  for (const body of ['0', 'false', '""', 'null', '1', '"x"', '[]']) {
    const res = await adminFetch(svc, 'POST', '/admin/apps/restore-connections', { body });
    assert.equal(res.status, 400, body);
    assert.deepEqual([read(env), read(custom)], before, body);
  }
});

test('single verified rotation rolls back a split without changing its sibling', async t => {
  const { svc, key, pick } = await setup(t);
  await pick(['hermes', 'zcode']);
  const a = await key('hermes'), b = await key('zcode');
  const change = (id, body) => adminFetch(svc, 'POST', '/admin/credentials/' + id + '/refresh', { body: JSON.stringify(body) });
  const response = await change(a.credentialId, { value: value + 'new', targetId: a.targetId, verify: true });
  assert.equal(response.status, 200);
  const { credentialId, rollback } = await response.json();
  assert.notEqual(credentialId, b.credentialId);
  assert.equal((await key('zcode')).credentialId, b.credentialId);
  assert.equal((await change(credentialId, { rollback })).status, 200);
  assert.equal((await key('hermes')).credentialId, a.credentialId);
  assert.equal((await key('zcode')).reference, b.reference);
});
