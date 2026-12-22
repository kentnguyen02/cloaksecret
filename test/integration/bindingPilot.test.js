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

test('setup removal restores consumer keys only after consent and verifies both apps', async t => {
  const { svc, post, env, yaml, custom, envText, yamlText, key } = await setup(t);
  const original = read(custom);
  await post('cloak-all', { targets: [(await key('hermes')).targetId, (await key('zcode')).targetId] });
  const { prepareRemoval } = require('../../bin/cloak-setup');
  const url = svc.proxyBaseUrl.replace(/\/proxy$/, '');
  const out = line => assert.ok(!line.includes(value));
  assert.equal(await prepareRemoval(url, { out, confirm: () => false }), false);
  assert.equal((await key('hermes')).status, 'cloaked');
  assert.equal((await key('zcode')).status, 'cloaked');
  assert.equal(await prepareRemoval(url, { out, confirm: () => true }), true);
  assert.equal(read(env), envText);
  assert.equal(read(yaml), yamlText);
  assert.deepEqual(JSON.parse(read(custom)), JSON.parse(original));
});

test('setup removal restores an installed provider in its existing slot and retains the secret', async t => {
  const { svc, pick, key, custom } = await setup(t);
  fs.writeFileSync(custom, JSON.stringify({ providers: {} }));
  assert.equal((await pick(['zcode'])).success, 1);
  const installed = await key('zcode');
  assert.notEqual(installed.origin, 'consumer');
  const { prepareRemoval } = require('../../bin/cloak-setup');
  const run = confirm => prepareRemoval(svc.proxyBaseUrl.replace(/\/proxy$/, ''), { out() {}, confirm: () => confirm });
  const before = read(custom);
  assert.equal(await run(false), false);
  assert.equal(read(custom), before);
  assert.equal(await run(true), true);
  const restored = await key('zcode');
  assert.equal(restored.context, installed.context);
  assert.equal(restored.kind, 'raw');
  assert.equal(restored.baseUrl, upstreamUrl);
  assert.ok(read(custom).includes(value));
  assert.ok(!read(custom).includes(svc.proxyBaseUrl));
  const vault = await (await adminFetch(svc, 'GET', '/admin/credentials')).json();
  assert.ok(vault.credentials.some(row => row.id === installed.credentialId));
  assert.equal(await run(true), true);
});

test('setup removal refuses a registered binding missing from the new scan', async t => {
  const { svc, post, custom, key } = await setup(t);
  await post('cloak-all', { targets: [(await key('zcode')).targetId] });
  assert.equal((await key('zcode')).status, 'cloaked');
  fs.renameSync(custom, custom + '.moved');
  const { prepareRemoval } = require('../../bin/cloak-setup');
  assert.equal(await prepareRemoval(svc.proxyBaseUrl.replace(/\/proxy$/, ''), {
    out: () => {}, confirm: () => true,
  }), false);
});

test('Install retains the built-in Hermes override plan and restores both files', async t => {
  const { svc, pick, post, key, env, yaml, envText, yamlText } = await setup(t);
  assert.equal((await key('hermes')).overrideSupported, true);
  const installed = await pick(['hermes']);
  assert.equal(installed.success, 1, JSON.stringify(installed.results));
  assert.ok(read(yaml).includes(svc.proxyBaseUrl + '/api/v1'));
  const current = await key('hermes');
  assert.equal(current.status, 'cloaked');
  assert.ok(read(env).includes(current.reference));
  await post('uncloak', { app: 'hermes', keyId: current.keyId, file: current.file,
    context: current.context, targetId: current.targetId });
  assert.equal(read(env), envText);
  assert.equal(read(yaml), yamlText);
});

test('repeating Install on a custom provider reuses its reference without rewriting the file', async t => {
  const { pick, key, custom } = await setup(t);
  const installed = await pick(['zcode']);
  assert.equal(installed.success, 1, JSON.stringify(installed.results));
  const first = await key('zcode');
  const original = read(custom);
  const files = fs.readdirSync(path.dirname(custom)).sort();
  const again = await pick(['zcode']);
  assert.equal(again.results.length, 1);
  assert.equal(again.results[0].status, 'already-cloaked');
  assert.equal((await key('zcode')).reference, first.reference);
  assert.equal(read(custom), original);
  assert.deepEqual(fs.readdirSync(path.dirname(custom)).sort(), files);
});

test('Fix and Install isolate two approved bindings of the same key across uncloak', async t => {
  const { svc, post, pick, key, custom, env, yaml, envText, yamlText } = await setup(t);
  const raw = await key('hermes');
  const fixed = await post('fix', { app: 'hermes', file: raw.file, context: raw.context,
    keyId: raw.keyId, targetId: raw.targetId });
  assert.equal(fixed.status, 'cloaked', fixed.reason);
  const installed = await pick(['zcode']);
  assert.equal(installed.success, 1, JSON.stringify(installed.results));
  const a = await key('hermes');
  const b = await key('zcode');
  assert.equal(a.status, 'cloaked');
  assert.equal(b.status, 'cloaked');
  assert.ok(a.reference && b.reference);
  assert.notEqual(a.reference, b.reference);
  assert.equal(await modelCall(svc, a.reference), 200);
  assert.equal(await modelCall(svc, b.reference), 200);
  const before = read(custom);
  assert.equal(JSON.parse(before).providers.river.model, 'keep-model');
  const restored = await post('uncloak', { app: 'hermes', keyId: a.keyId, file: a.file,
    context: a.context, targetId: a.targetId });
  assert.equal(restored.credentialKept, true);
  assert.equal(read(env), envText);
  assert.equal(read(yaml), yamlText);
  assert.equal(read(custom), before);
  assert.equal((await key('zcode')).status, 'cloaked');
  assert.ok([401, 410].includes(await modelCall(svc, a.reference)));
  assert.equal(await modelCall(svc, b.reference), 200);
});

test('Hermes endpoint write failure restores the key file and leaves ZCode usable', async t => {
  const { pick, key, yaml, env, envText, yamlText } = await setup(t);
  const rename = fs.renameSync;
  let injected = false;
  t.mock.method(fs, 'renameSync', (source, destination) => {
    if (destination === yaml && !injected) {
      injected = true;
      throw new Error('fixture-reject-endpoint-write');
    }
    return rename(source, destination);
  });
  const batch = await pick(['hermes', 'zcode']);
  assert.ok(injected, 'the endpoint write must have been attempted');
  assert.equal(batch.results.find(r => r.app === 'hermes').rolledBack, true);
  assert.deepEqual(fs.readFileSync(env), Buffer.from(envText));
  assert.equal(read(yaml), yamlText);
  const hermes = await key('hermes');
  const zcode = await key('zcode');
  assert.equal(hermes.status, 'raw copy');
  assert.equal(zcode.status, 'cloaked');
  assert.ok(zcode.credentialId);
  assert.equal(hermes.credentialId, zcode.credentialId);
  const retry = await pick(['hermes']);
  assert.equal(retry.success, 1, JSON.stringify(retry.results));
});

function occupiedHermes(env, yaml) {
  const original = 'OPENROUTER_API_KEY=sk-or-v1-' + '9'.repeat(64) + '\n# preserve comment\n';
  const settings = 'providers:\n  openrouter:\n    key_env: OPENROUTER_API_KEY\n    model: fixture-model\n';
  fs.writeFileSync(env, original);
  fs.writeFileSync(yaml, settings);
  return { original, settings };
}

test('Install asks before replacing a built-in slot and preserves its provider and model', async t => {
  const { pick, post, custom, env, yaml, key, svc } = await setup(t);
  const { original, settings } = occupiedHermes(env, yaml);
  const otherBefore = read(custom);
  const request = await pick(['hermes']);
  const prompt = request.results[0];
  assert.equal(prompt.status, 'skipped');
  assert.equal(prompt.error, 'confirmation-required');
  assert.equal(prompt.providerId, 'openrouter');
  assert.ok(prompt.confirmationToken);
  assert.equal(read(env), original);
  assert.equal(read(yaml), settings);
  const result = await post('cloak-pick', {
    value, upstreamUrl, apps: ['hermes'],
    confirmReplacement: { app: 'hermes', providerId: prompt.providerId, token: prompt.confirmationToken },
  });
  assert.equal(result.success, 1, JSON.stringify(result.results));
  const installed = await key('hermes');
  assert.equal(installed.status, 'cloaked');
  assert.equal(read(env), 'OPENROUTER_API_KEY=' + installed.reference + '\n# preserve comment\n');
  assert.ok(read(yaml).includes('  openrouter:\n'));
  assert.ok(read(yaml).includes('    model: fixture-model\n'));
  assert.ok(read(yaml).includes(svc.proxyBaseUrl + '/api/v1'));
  assert.equal(read(custom), otherBefore);
});

test('confirmation cannot replace a built-in slot after its companion file changes', async t => {
  const { pick, env, yaml, svc } = await setup(t);
  const { original, settings } = occupiedHermes(env, yaml);
  const prompt = (await pick(['hermes'])).results[0];
  assert.equal(prompt.error, 'confirmation-required');
  assert.ok(prompt.confirmationToken);
  const edited = settings.replace('fixture-model', 'updated-model');
  fs.writeFileSync(yaml, edited);
  const reply = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', { body: JSON.stringify({
    value, upstreamUrl, apps: ['hermes'],
    confirmReplacement: { app: 'hermes', providerId: prompt.providerId, token: prompt.confirmationToken },
  }) });
  if (reply.status === 200) {
    const result = await reply.json();
    assert.equal(result.success, 0);
    assert.equal(result.results[0].status, 'skipped');
  } else assert.equal(reply.status, 409);
  assert.equal(read(env), original);
  assert.equal(read(yaml), edited);
});

for (const state of ['empty', 'occupied']) {
  test(`Install refuses two ${state} built-in slots at one endpoint without adding a custom provider`, async t => {
    const { env, yaml, custom, post } = await setup(t);
    const dir = path.dirname(env);
    const catalogue = path.join(dir, 'models_dev_cache.json');
    const first = state === 'occupied' ? 'sk-or-v1-' + '1'.repeat(64) : '';
    const second = state === 'occupied' ? 'sk-or-v1-' + '2'.repeat(64) : '';
    fs.writeFileSync(env, `FIRST_API_KEY=${first}\nSECOND_API_KEY=${second}\n`);
    fs.writeFileSync(yaml, 'providers:\n  first:\n    key_env: FIRST_API_KEY\n  second:\n    key_env: SECOND_API_KEY\n');
    fs.writeFileSync(catalogue, JSON.stringify({
      first: { id: 'first', api: upstreamUrl, models: {} },
      second: { id: 'second', api: upstreamUrl, models: {} },
    }));
    const files = fs.readdirSync(dir).sort();
    const before = [env, yaml, catalogue, custom].map(file => [file, fs.readFileSync(file)]);
    const result = await post('cloak-pick', { value, upstreamUrl, apps: ['hermes'], name: 'Spare' });
    assert.equal(result.success, 0, JSON.stringify(result.results));
    assert.equal(result.results.length, 1);
    assert.equal(result.results[0].status, 'skipped');
    assert.equal(result.results[0].error, 'ambiguous-endpoint');
    assert.equal(result.results[0].confirmationToken, undefined);
    for (const [file, bytes] of before) assert.deepEqual(fs.readFileSync(file), bytes);
    assert.deepEqual(fs.readdirSync(dir).sort(), files);
  });
}

for (const action of ['Install', 'Uncloak']) {
  test(`${action} refuses a ZCode reference moved to a different provider at the same URL`, async t => {
    const { svc, pick, key, custom, env, yaml } = await setup(t);
    const installed = await pick(['hermes', 'zcode']);
    assert.equal(installed.success, 2, JSON.stringify(installed.results));
    const hermes = await key('hermes');
    const zcode = await key('zcode');
    const doc = JSON.parse(read(custom));
    doc.providers.other = doc.providers.river;
    delete doc.providers.river;
    fs.writeFileSync(custom, JSON.stringify(doc));
    const moved = await key('zcode');
    assert.notEqual(moved.context, zcode.context);
    assert.equal(moved.reference, zcode.reference);
    assert.equal(moved.baseUrl, zcode.baseUrl);
    const before = [env, yaml, custom].map(file => [file, fs.readFileSync(file)]);
    if (action === 'Install') {
      const retry = await pick(['zcode']);
      assert.equal(retry.results.length, 1);
      assert.equal(retry.results[0].status, 'skipped');
      assert.equal(retry.results[0].error, 'binding-changed');
      assert.equal(retry.success, 0);
    } else {
      const reply = await adminFetch(svc, 'POST', '/admin/apps/uncloak', {
        body: JSON.stringify({ app: 'zcode', keyId: moved.keyId, file: moved.file,
          context: moved.context, targetId: moved.targetId }),
      });
      assert.equal(reply.status, 409);
      assert.equal((await reply.json()).credentialKept, true);
    }
    for (const [file, bytes] of before) assert.deepEqual(fs.readFileSync(file), bytes);
    for (const { reference } of [hermes, zcode]) {
      assert.equal(svc.ctx.registry.getByReference(reference)?.id, installed.credentialId);
      assert.equal(await modelCall(svc, reference), 200);
    }
  });
}

test('Hermes registry failure after both writes restores both files and keeps ZCode usable', async t => {
  const { svc, pick, key, custom, env, yaml, envText, yamlText } = await setup(t);
  assert.equal((await pick(['zcode'])).success, 1);
  const zcode = await key('zcode');
  const before = fs.readFileSync(custom);
  const { registry } = svc.ctx;
  let observed;
  t.mock.method(registry, 'ensureBinding', (id, bindingId, { reference }) => {
    observed = { reference, env: read(env), yaml: read(yaml) };
    throw new Error('fixture-registry-failure');
  });
  const install = await pick(['hermes']);
  assert.ok(observed);
  assert.equal(observed.env, 'OPENROUTER_API_KEY=' + observed.reference + '\n');
  assert.ok(observed.yaml.includes(svc.proxyBaseUrl + '/api/v1'));
  assert.equal(install.success, 0);
  assert.equal(install.results[0].rolledBack, true);
  assert.deepEqual(fs.readFileSync(env), Buffer.from(envText));
  assert.deepEqual(fs.readFileSync(yaml), Buffer.from(yamlText));
  assert.equal(registry.getByReference(observed.reference), null);
  assert.deepEqual(fs.readFileSync(custom), before);
  assert.equal((await key('zcode')).reference, zcode.reference);
  assert.equal(await modelCall(svc, zcode.reference), 200);
});

test('Install refuses a shared ZCode endpoint and preserves the entire file byte for byte', async t => {
  const { pick, custom } = await setup(t);
  const { river } = JSON.parse(read(custom)).providers;
  const other = { name: 'other', baseUrl: upstreamUrl, apiKey: 'sk-or-v1-' + '3'.repeat(64), model: 'other-model' };
  const before = Buffer.from(JSON.stringify({ providers: { other, river } }, null, 2) + '\n');
  fs.writeFileSync(custom, before);
  const install = await pick(['zcode']);
  assert.ok(fs.readFileSync(custom).equals(before), 'a shared endpoint must leave both providers untouched');
  assert.equal(install.success, 0);
  assert.equal(install.results.length, 1);
  const [result] = install.results;
  assert.ok(['skipped', 'failed'].includes(result.status));
  assert.match(result.error, /ambiguous|not-unique/);
});

test('custom install round trips model and separate references across two layouts', async t => {
  const { post, custom, yaml, key } = await setup(t);
  const doc = { schemaVersion: 1, config: { providerOrder: ['old'], providerConfigRules: {
    providerRules: [{ providerId: 'old', config: { group: 'standard-personal' } }] }, modelConfigRules: {} } };
  fs.writeFileSync(custom, JSON.stringify(doc));
  const input = { apps: ['hermes', 'zcode'], value: 'sk-' + 'b'.repeat(48), name: 'river',
    upstreamUrl: 'https://api.river.dev/v1', protocol: 'openai', modelId: 'lab/model:free' };
  const result = await post('cloak-pick', input);
  assert.equal(result.success, 2, JSON.stringify(result.results.map(r => r.error)));
  assert.match(read(yaml), /default_model: "lab\/model:free"/);
  const cfg = JSON.parse(read(custom)).config;
  assert.deepEqual(cfg.providerOrder, ['old', 'river']);
  const [old, row] = cfg.providerConfigRules.providerRules;
  assert.deepEqual(old, doc.config.providerConfigRules.providerRules[0]);
  assert.deepEqual(row.config.personalModelIds, [input.modelId]);
  assert.equal(row.config.api.type, 'openai-chat-completions');
  assert.equal(row.config.access.apiKey, (await key('zcode')).reference);
  assert.notEqual(result.results[0].reference, row.config.access.apiKey);
  const before = read(custom);
  await post('cloak-pick', input);
  assert.equal(read(custom), before);
});

test('Delete targets one consumer and leaves a shared reference working', async t => {
  const { svc, post, pick, key, env, custom } = await setup(t);
  await pick(['hermes', 'zcode']);
  const other = await key('hermes');
  const sibling = read(env);
  const row = await key('zcode');
  assert.equal(row.credentialId, other.credentialId);
  assert.ok(!row.canEditCredential);
  for (const [action, data] of [['refresh', { value: value + 'new' }], ['discovery', { enabled: true, targetId: row.targetId }]]) {
    const blocked = await adminFetch(svc, 'POST', '/admin/credentials/' + row.credentialId + '/' + action,
      { body: JSON.stringify(data) });
    assert.equal(blocked.status, 409);
    assert.equal((await blocked.json()).error, 'shared-or-changed-key');
  }
  const target = { app: 'zcode', file: row.file, context: row.context, keyId: row.keyId, targetId: row.targetId, deleteKey: true };
  const stale = await adminFetch(svc, 'POST', '/admin/apps/remove-provider', { body: JSON.stringify({ ...target, targetId: other.targetId }) });
  assert.equal(stale.status, 409);
  assert.ok(read(custom).includes(row.reference));
  await post('remove-provider', target);
  const provider = JSON.parse(read(custom)).providers.river;
  assert.ok(!provider.apiKey);
  assert.equal(provider.model, 'keep-model');
  assert.equal(read(env), sibling);
  assert.equal(await modelCall(svc, other.reference), 200);
  const scan = await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json();
  const keys = scan.apps.find(a => a.id === 'zcode').configs.flatMap(c => c.keys);
  assert.equal(keys.filter(k => k.mask && k.mask !== 'none').length, 0);
});

test('Delete leaves the last saved key and endpoint in Vault', async t => {
  const { svc, post, pick, key, env, custom } = await setup(t);
  fs.writeFileSync(env, '');
  await pick(['zcode']);
  const row = await key('zcode');
  const result = await post('remove-provider', { app: 'zcode', file: row.file, context: row.context,
    keyId: row.keyId, targetId: row.targetId, deleteKey: true });
  assert.equal(result.credentialKept, true);
  const saved = svc.ctx.registry.get(row.credentialId);
  assert.equal(saved.upstream.baseUrl, upstreamUrl);
  assert.ok(!saved.bindings?.length);
  assert.ok(!JSON.parse(read(custom)).providers.river.apiKey);
  assert.ok(!read(custom).includes(value));
});

test('A saved raw copy at the proxy needs Repair and a raw key without an endpoint can be deleted locally', async t => {
  const { env, post, key, custom, svc } = await setup(t);
  await post('cloak-all', { targets: [(await key('hermes')).targetId] });
  const doc = JSON.parse(read(custom));
  doc.providers.river.baseUrl = svc.proxyBaseUrl + '/api/v1';
  fs.writeFileSync(custom, JSON.stringify(doc));
  const copy = await key('zcode');
  assert.equal(copy.action, 'repair');
  const result = await post('fix-all', { targets: [copy.targetId] });
  assert.equal(result.summary.success, 1);
  const saved = read(custom);
  const missing = JSON.parse(saved);
  delete missing.providers.river.baseUrl;
  fs.writeFileSync(custom, JSON.stringify(missing));
  const incomplete = await key('zcode');
  assert.equal(incomplete.status, 'mismatch-ref-url');
  assert.equal(incomplete.action, 'repair');
  const endpointRepair = await post('fix-all', { targets: [incomplete.targetId] });
  assert.equal(endpointRepair.summary.success, 1, JSON.stringify(endpointRepair.results));
  assert.ok(read(custom).includes(svc.proxyBaseUrl + '/api/v1'));
  fs.writeFileSync(custom, JSON.stringify(missing));
  const single = await key('zcode');
  assert.equal(single.overridePlan, undefined);
  const repaired = await post('fix', { app: 'zcode', file: single.file, context: single.context,
    keyId: single.keyId, targetId: single.targetId });
  assert.equal(repaired.status, 'cloaked', repaired.reason);
  assert.equal(JSON.parse(read(custom)).providers.river.baseUrl, svc.proxyBaseUrl + '/api/v1');
  assert.equal((await key('zcode')).reference, single.reference);
  fs.writeFileSync(custom, saved);
  fs.writeFileSync(env, 'OTHER_API_KEY=' + 'sk-' + 'c'.repeat(40) + '\nUNRELATED=keep\n');
  const raw = await key('hermes');
  assert.equal(raw.action, 'endpoint');
  await post('remove-provider', { app: 'hermes', file: raw.file, context: raw.context,
    keyId: raw.keyId, targetId: raw.targetId, deleteKey: true });
  assert.equal(read(env), 'OTHER_API_KEY=\nUNRELATED=keep\n');
  assert.equal(read(custom), saved);
});

test('explicit model discovery accepts only model IDs and writes no consumer files', async t => {
  const { post, yaml, yamlText, custom } = await setup(t, [{ id: 'lab/model:free' }, { id: value }, { id: 'bad id' }]);
  const before = read(custom);
  const res = await post('models', { value, upstreamUrl, protocol: 'openai' });
  assert.deepEqual(res, { models: ['lab/model:free'] });
  assert.equal(read(yaml), yamlText);
  assert.equal(read(custom), before);
});

test('mixed containers stay untouched and Anthropic uses personal rules', async t => {
  const { custom, post } = await setup(t);
  const input = { apps: ['zcode'], value: 'sk-' + 'b'.repeat(48), name: 'river',
    upstreamUrl: 'https://api.river.dev', protocol: 'anthropic', modelId: 'lab/model' };
  const config = { providerOrder: [], providerConfigRules: { providerRules: [] }, modelConfigRules: {} };
  const mixed = JSON.stringify({ schemaVersion: 1, config, providers: {} });
  fs.writeFileSync(custom, mixed);
  await post('cloak-pick', { ...input, protocol: 'openai' });
  assert.equal(read(custom), mixed);
  fs.writeFileSync(custom, JSON.stringify({ schemaVersion: 1, config }));
  const result = await post('cloak-pick', input);
  assert.equal(result.success, 1, result.results[0].error);
  const row = JSON.parse(read(custom)).config.providerConfigRules.providerRules[0];
  assert.equal(row.config.api.type, 'anthropic-messages');
});

test('new installs await a real connection without dialing upstream', async t => {
  let calls = 0;
  const { post, custom } = await setup(t, [], () => calls++);
  fs.writeFileSync(custom, JSON.stringify({ schemaVersion: 1, config: {
    providerOrder: [], providerConfigRules: { providerRules: [] },
  } }));
  const result = await post('cloak-pick', { apps: ['hermes', 'zcode'], value: 'sk-' + 'b'.repeat(48),
    name: 'river', upstreamUrl: 'https://api.river.dev/v1', protocol: 'openai', modelId: 'lab/model' });
  assert.equal(calls, 0);
  assert.equal(result.success, 2);
  assert.deepEqual(result.results.map(r => r.connectionStatus), ['awaiting-connection', 'awaiting-connection']);
});

test('new provider disconnect pauses only its reference and reconnect restores access', async t => {
  const { svc, custom, post, key } = await setup(t);
  fs.writeFileSync(custom, JSON.stringify({ schemaVersion: 1, config: {
    providerOrder: [], providerConfigRules: { providerRules: [] },
  } }));
  const install = await post('cloak-pick', { apps: ['hermes', 'zcode'], value, upstreamUrl, name: 'river', protocol: 'openai' });
  assert.equal(install.success, 2);
  const sibling = await key('hermes');
  const before = read(custom);
  const row = await key('zcode');
  const target = { app: 'zcode', keyId: row.keyId, file: row.file,
    context: row.context, targetId: row.targetId };
  const result = await post('uncloak', target);
  assert.equal(result.status, 'disconnected');
  assert.equal(read(custom), before);
  const paused = await key('zcode');
  assert.equal(paused.disconnected, true);
  assert.equal(paused.cloakEligibility.ready, false);
  assert.equal(await modelCall(svc, row.reference), 410);
  assert.equal(row.credentialId, sibling.credentialId);
  assert.equal(await modelCall(svc, sibling.reference), 200);
  const connected = async () => (await (await adminFetch(svc, 'GET', '/admin/apps/scan')).json()).connectedBindings;
  assert.deepEqual(Object.keys(await connected()), [sibling.bindingId]);
  const reconnectTarget = { app: 'zcode', keyId: paused.keyId, file: paused.file,
    context: paused.context, targetId: paused.targetId };
  assert.equal((await post('reconnect', reconnectTarget)).status, 'awaiting-connection');
  assert.deepEqual(Object.keys(await connected()), [sibling.bindingId]);
  assert.equal(await modelCall(svc, row.reference), 200);
  const feed = await (await adminFetch(svc, 'GET', '/admin/history?all=1')).json();
  const timing = feed.events.find(e => e.req?.bindingAppId === 'zcode' && e.req.status === 200).req;
  assert.ok((await connected())[row.bindingId]);
  const times = [timing.upstreamStartMs, timing.upstreamHeadersMs, timing.upstreamFirstByteMs, timing.firstForwardedByteMs, timing.totalMs];
  assert.ok(times.every(Number.isFinite));
  assert.ok(timing.vaultReadMs >= 0 && timing.scrubberSetupMs >= 0);
  assert.ok(timing.concurrentAtStart >= 1);
  assert.deepEqual(times, [...times].sort((a, b) => a - b));
  const reconnected = await key('zcode');
  const connectedBeforeRefresh = await connected();
  assert.notEqual(paused.targetId, reconnected.targetId);
  const rotated = await adminFetch(svc, 'POST', '/admin/credentials/' + row.credentialId + '/refresh', {
    body: JSON.stringify({ value: value + 'new', targetId: paused.targetId }),
  });
  assert.equal(rotated.status, 409);
  assert.equal((await rotated.json()).error, 'shared-or-changed-key');
  assert.deepEqual(await connected(), connectedBeforeRefresh);
  assert.equal(await modelCall(svc, row.reference), 200);
  const receipt = feed.events.find(e => e.activity.action === 'install');
  assert.deepEqual(receipt.event.targets.map(target => target.bindingId), [sibling.bindingId, row.bindingId]);
  for (const action of ['disconnect', 'reconnect']) {
    assert.ok(feed.events.some(e => e.activity.action === action && e.activity.bindingId === row.bindingId));
  }
  assert.ok(feed.events.some(e => e.req?.bindingAppId === 'zcode' && e.req.status === 200 && !e.req.probe));
});

test('import restores one JSON provider with shared proxy URL and Fix uses its saved destination', async t => {
  const { svc, custom, post, key, pick } = await setup(t);
  await pick(['hermes', 'zcode']);
  const row = await key('zcode');
  const doc = JSON.parse(read(custom));
  doc.providers.other = { name: 'other', baseUrl: doc.providers.river.baseUrl };
  fs.writeFileSync(custom, JSON.stringify(doc));
  await post('uncloak', { app: 'zcode', keyId: row.keyId, file: row.file,
    context: row.context, targetId: row.targetId });
  const after = JSON.parse(read(custom));
  assert.equal(after.providers.river.apiKey, value);
  assert.equal(after.providers.river.baseUrl, upstreamUrl);
  assert.deepEqual(after.providers.other, doc.providers.other);
  after.providers.river.baseUrl = svc.proxyBaseUrl + '/api/v1';
  fs.writeFileSync(custom, JSON.stringify(after));
  const raw = await key('zcode');
  await post('fix', { app: 'zcode', file: raw.file, context: raw.context,
    keyId: raw.keyId, targetId: raw.targetId });
  assert.equal((await key('zcode')).status, 'cloaked');
});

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
