'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Readable } = require('node:stream');
const { startTestService, adminFetch } = require('../helpers/servers');

test('Hermes catalogue endpoint can be cloaked and restored', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-hermes-catalogue-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(dir, { recursive: true });
  const env = path.join(dir, '.env');
  const yaml = path.join(dir, 'config.yaml');
  const originalEnv = 'OPENROUTER_API_KEY=sk-or-v1-' + 'a'.repeat(64) + '\n';
  const originalYaml = 'providers:\n  openrouter:\n    key_env: OPENROUTER_API_KEY\n';
  fs.writeFileSync(env, originalEnv);
  fs.writeFileSync(yaml, originalYaml);
  fs.writeFileSync(path.join(dir, 'models_dev_cache.json'), JSON.stringify({ openrouter: { id: 'openrouter', api: 'https://openrouter.ai/api/v1', models: {} } }));
  const svc = await startTestService({ appScanRoots: [root], dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }], upstreamDial: async () => {
    const response = Readable.from([Buffer.from('{"object":"list","data":[]}')]);
    response.statusCode = 200;
    response.headers = { 'content-type': 'application/json' };
    return response;
  } });
  t.after(() => svc.close());
  const scan = async () => (await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json()).apps.flatMap(a => a.configs).flatMap(c => c.keys);
  const key = (await scan()).find(k => k.context === 'OPENROUTER_API_KEY');
  assert.ok(key);
  assert.equal(key.overrideSupported, true);
  const fixed = await (await adminFetch(svc, 'POST', '/admin/apps/fix', { body: JSON.stringify({
    app: 'hermes', file: key.file, context: key.context, keyId: key.keyId, targetId: key.targetId,
  }) })).json();
  assert.equal(fixed.status, 'cloaked', fixed.reason);
  assert.ok(fs.readFileSync(yaml, 'utf8').includes(svc.proxyBaseUrl));
  const cloaked = (await scan()).find(k => k.context === 'OPENROUTER_API_KEY');
  assert.equal(cloaked.status, 'cloaked');
  const restored = await adminFetch(svc, 'POST', '/admin/apps/uncloak', { body: JSON.stringify({
    app: 'hermes', keyId: cloaked.keyId, file: cloaked.file, context: cloaked.context, targetId: cloaked.targetId,
  }) });
  assert.equal(restored.status, 200);
  assert.equal(fs.readFileSync(env, 'utf8'), originalEnv);
  assert.equal(fs.readFileSync(yaml, 'utf8'), originalYaml);
});

test('ZCode catalogue endpoint can be cloaked and restored', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-zcode-catalogue-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const config = path.join(root, '.zcode', 'v2', 'config.json');
  const catalogue = path.join(root, 'resources', 'config', 'provider', 'zcode-builtin.json');
  fs.mkdirSync(path.dirname(config), { recursive: true });
  fs.mkdirSync(path.dirname(catalogue), { recursive: true });
  const original = JSON.stringify({ provider: { 'builtin:river': { options: { apiKey: 'sk-zcode-test-0123456789abcdef' } } } });
  fs.writeFileSync(config, original);
  fs.writeFileSync(catalogue, JSON.stringify({ config: { providerConfigRules: { templateRules: [{ templateId: 'river', config: { api: { type: 'openai-chat-completions', baseUrl: 'https://example.org/v1' }, access: { type: 'api-key' } } }], providerRules: [] } } }));
  const svc = await startTestService({ appScanRoots: [root], dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }], upstreamDial: async () => {
    const response = Readable.from([Buffer.from('{"object":"list","data":[]}')]);
    response.statusCode = 200;
    response.headers = { 'content-type': 'application/json' };
    return response;
  } });
  t.after(() => svc.close());
  const scan = async () => (await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json()).apps.flatMap(a => a.configs).flatMap(c => c.keys);
  const key = (await scan()).find(k => k.context === 'provider.builtin:river.options.apiKey');
  assert.ok(key);
  assert.equal(key.overrideSupported, true);
  const fixed = await (await adminFetch(svc, 'POST', '/admin/apps/fix', { body: JSON.stringify({
    app: 'zcode', file: key.file, context: key.context, keyId: key.keyId, targetId: key.targetId,
  }) })).json();
  assert.equal(fixed.status, 'cloaked', fixed.reason);
  assert.ok(fs.readFileSync(config, 'utf8').includes(svc.proxyBaseUrl));
  const cloaked = (await scan()).find(k => k.context === key.context);
  assert.equal(cloaked.status, 'cloaked');
  const restored = await adminFetch(svc, 'POST', '/admin/apps/uncloak', { body: JSON.stringify({
    app: 'zcode', keyId: cloaked.keyId, file: cloaked.file, context: cloaked.context, targetId: cloaked.targetId,
  }) });
  assert.equal(restored.status, 200);
  assert.equal(fs.readFileSync(config, 'utf8'), original);
});

test('manually added consumer with an approved catalogue layout cloaks and restores', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-owner-layout-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const env = path.join(root, '.env');
  const yaml = path.join(root, 'config.yaml');
  const originalEnv = 'OPENROUTER_API_KEY=sk-or-v1-' + 'a'.repeat(64) + '\n';
  const originalYaml = 'providers:\n  openrouter:\n    key_env: OPENROUTER_API_KEY\n';
  fs.writeFileSync(env, originalEnv);
  fs.writeFileSync(yaml, originalYaml);
  fs.writeFileSync(path.join(root, 'models.json'), JSON.stringify({ openrouter: { id: 'openrouter', api: 'https://openrouter.ai/api/v1', models: {} } }));
  const svc = await startTestService({ appScanRoots: [root], dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }], upstreamDial: async () => {
    const response = Readable.from([Buffer.from('{"object":"list","data":[]}')]);
    response.statusCode = 200;
    response.headers = { 'content-type': 'application/json' };
    return response;
  } });
  t.after(() => svc.close());
  const added = await (await adminFetch(svc, 'POST', '/admin/apps/add', { body: JSON.stringify({ dir: root, name: 'Fixture consumer', overrideLayout: { kind: 'env-yaml', catalogue: 'models.json', keyFile: '.env', endpointFile: 'config.yaml' } }) })).json();
  assert.equal(added.ok, true);
  const scan = async () => (await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json()).apps.find(a => a.id === added.app.id).configs.flatMap(c => c.keys);
  const key = (await scan()).find(k => k.context === 'OPENROUTER_API_KEY');
  assert.ok(key);
  assert.equal(key.overrideSupported, true);
  const fixed = await (await adminFetch(svc, 'POST', '/admin/apps/fix', { body: JSON.stringify({
    app: added.app.id, file: key.file, context: key.context, keyId: key.keyId, targetId: key.targetId,
  }) })).json();
  assert.equal(fixed.status, 'cloaked', fixed.reason);
  assert.ok(fs.readFileSync(yaml, 'utf8').includes(svc.proxyBaseUrl));
  const cloaked = (await scan()).find(k => k.context === key.context);
  const restored = await adminFetch(svc, 'POST', '/admin/apps/uncloak', { body: JSON.stringify({
    app: added.app.id, keyId: cloaked.keyId, file: cloaked.file, context: cloaked.context, targetId: cloaked.targetId,
  }) });
  assert.equal(restored.status, 200);
  assert.equal(fs.readFileSync(env, 'utf8'), originalEnv);
  assert.equal(fs.readFileSync(yaml, 'utf8'), originalYaml);
});

test('Hermes refuses a key moved to another context during destination validation', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-hermes-race-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(dir, { recursive: true });
  const env = path.join(dir, '.env');
  const yaml = path.join(dir, 'config.yaml');
  const keyValue = 'sk-or-v1-' + 'b'.repeat(64);
  const moved = 'OTHER_API_KEY=' + keyValue + '\n';
  const originalYaml = 'providers:\n  openrouter:\n    key_env: OPENROUTER_API_KEY\n';
  fs.writeFileSync(env, 'OPENROUTER_API_KEY=' + keyValue + '\n');
  fs.writeFileSync(yaml, originalYaml);
  fs.writeFileSync(path.join(dir, 'models_dev_cache.json'), JSON.stringify({ openrouter: { id: 'openrouter', api: 'https://openrouter.ai/api/v1', models: {} } }));
  let changed = false;
  const svc = await startTestService({ appScanRoots: [root], dnsLookup: async () => {
    if (!changed) fs.writeFileSync(env, moved);
    changed = true;
    return [{ address: '93.184.216.34', family: 4 }];
  }, upstreamDial: async () => { throw new Error('unexpected upstream request'); } });
  t.after(() => svc.close());
  const scan = await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json();
  const key = scan.apps.flatMap(a => a.configs).flatMap(c => c.keys).find(k => k.context === 'OPENROUTER_API_KEY');
  assert.ok(key);
  const result = await (await adminFetch(svc, 'POST', '/admin/apps/fix', { body: JSON.stringify({
    app: 'hermes', file: key.file, context: key.context, keyId: key.keyId, targetId: key.targetId,
  }) })).json();
  assert.equal(changed, true);
  assert.equal(result.reason, 'config-changed');
  assert.notEqual(result.status, 'cloaked');
  assert.equal(fs.readFileSync(env, 'utf8'), moved);
  assert.equal(fs.readFileSync(yaml, 'utf8'), originalYaml);
});

test('Hermes refuses catalogue override when another candidate binds the same key', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-hermes-ambiguous-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, 'AppData', 'Local', 'hermes');
  const other = path.join(root, 'extra', 'hermes');
  fs.mkdirSync(dir, { recursive: true });
  fs.mkdirSync(other, { recursive: true });
  const env = path.join(dir, '.env');
  const yaml = path.join(dir, 'config.yaml');
  const otherYaml = path.join(other, 'config.yaml');
  const originalEnv = 'OPENROUTER_API_KEY=sk-or-v1-' + 'c'.repeat(64) + '\n';
  const originalYaml = 'providers:\n  openrouter:\n    key_env: OPENROUTER_API_KEY\n';
  const otherText = 'providers:\n  second:\n    key_env: OPENROUTER_API_KEY\n';
  fs.writeFileSync(env, originalEnv);
  fs.writeFileSync(yaml, originalYaml);
  fs.writeFileSync(otherYaml, otherText);
  fs.writeFileSync(path.join(dir, 'models_dev_cache.json'), JSON.stringify({ openrouter: { id: 'openrouter', api: 'https://openrouter.ai/api/v1', models: {} } }));
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const enrolled = await adminFetch(svc, 'POST', '/admin/surface/enroll', { body: JSON.stringify({ app: 'hermes', from: 'fixture', entries: [{ app: 'hermes', path: 'extra/hermes' }] }) });
  assert.equal(enrolled.status, 200);
  const scan = await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json();
  const key = scan.apps.find(a => a.id === 'hermes').configs.flatMap(c => c.keys).find(k => k.context === 'OPENROUTER_API_KEY');
  assert.ok(key);
  assert.notEqual(key.overrideSupported, true);
  assert.equal(key.overrideReason, 'ambiguous-endpoint');
  const result = await (await adminFetch(svc, 'POST', '/admin/apps/fix', { body: JSON.stringify({
    app: 'hermes', file: key.file, context: key.context, keyId: key.keyId, targetId: key.targetId,
  }) })).json();
  assert.notEqual(result.status, 'cloaked');
  assert.equal(fs.readFileSync(env, 'utf8'), originalEnv);
  assert.equal(fs.readFileSync(yaml, 'utf8'), originalYaml);
  assert.equal(fs.readFileSync(otherYaml, 'utf8'), otherText);
});

test('manually added inline JSON catalogue layout cloaks and restores', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-owner-json-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const config = path.join(root, 'config.json');
  const original = JSON.stringify({ provider: { 'builtin:river': { options: { apiKey: 'sk-zcode-test-0123456789abcdef' } } } });
  fs.writeFileSync(config, original);
  fs.writeFileSync(path.join(root, 'models.json'), JSON.stringify({ 'builtin:river': { id: 'builtin:river', api: 'https://example.org/v1', models: {} } }));
  const svc = await startTestService({ appScanRoots: [root], dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }], upstreamDial: async () => {
    const response = Readable.from([Buffer.from('{"object":"list","data":[]}')]);
    response.statusCode = 200;
    response.headers = { 'content-type': 'application/json' };
    return response;
  } });
  t.after(() => svc.close());
  const added = await (await adminFetch(svc, 'POST', '/admin/apps/add', { body: JSON.stringify({ dir: root, overrideLayout: { kind: 'inline-json', catalogue: 'models.json', keyFile: 'config.json', endpointFile: 'config.json' } }) })).json();
  assert.equal(added.ok, true);
  const scan = async () => (await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json()).apps.find(a => a.id === added.app.id).configs.flatMap(c => c.keys);
  const key = (await scan()).find(k => k.context === 'provider.builtin:river.options.apiKey');
  assert.ok(key);
  assert.equal(key.overrideSupported, true);
  const fixed = await (await adminFetch(svc, 'POST', '/admin/apps/fix', { body: JSON.stringify({
    app: added.app.id, file: key.file, context: key.context, keyId: key.keyId, targetId: key.targetId,
  }) })).json();
  assert.equal(fixed.status, 'cloaked', fixed.reason);
  assert.equal(JSON.parse(fs.readFileSync(config, 'utf8')).provider['builtin:river'].options.baseURL, svc.proxyBaseUrl + '/v1');
  const cloaked = (await scan()).find(k => k.context === key.context);
  assert.equal((await adminFetch(svc, 'POST', '/admin/apps/uncloak', { body: JSON.stringify({
    app: added.app.id, keyId: cloaked.keyId, file: cloaked.file, context: cloaked.context, targetId: cloaked.targetId,
  }) })).status, 200);
  assert.equal(fs.readFileSync(config, 'utf8'), original);
});

test('manual consumer enrollment rejects unsafe override layouts', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-owner-invalid-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const valid = { kind: 'env-yaml', catalogue: 'models.json', keyFile: '.env', endpointFile: 'config.yaml' };
  for (const overrideLayout of [
    { ...valid, catalogue: '../models.json' },
    { ...valid, keyFile: '../.env' },
    { ...valid, endpointFile: 'nested/config.yaml' },
    { ...valid, kind: 'unknown' },
    { kind: 'inline-json', catalogue: 'models.json', keyFile: 'config.json', endpointFile: 'other.json' },
  ]) {
    const response = await adminFetch(svc, 'POST', '/admin/apps/add', { body: JSON.stringify({ dir: root, overrideLayout }) });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, 'invalid_override_layout');
  }
});

test('manually added split JSON catalogue layout cloaks and restores', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-owner-split-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const auth = path.join(root, 'auth.json');
  const config = path.join(root, 'config.json');
  const originalAuth = JSON.stringify({ openrouter: { type: 'api', key: 'sk-or-v1-' + 'd'.repeat(64) } });
  const originalConfig = JSON.stringify({ provider: { openrouter: { options: {} } } });
  fs.writeFileSync(auth, originalAuth);
  fs.writeFileSync(config, originalConfig);
  fs.writeFileSync(path.join(root, 'models.json'), JSON.stringify({ openrouter: { id: 'openrouter', api: 'https://openrouter.ai/api/v1', npm: '@ai-sdk/openai-compatible', models: {} } }));
  const svc = await startTestService({ appScanRoots: [root], dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }], upstreamDial: async () => {
    const response = Readable.from([Buffer.from('{"object":"list","data":[]}')]);
    response.statusCode = 200;
    response.headers = { 'content-type': 'application/json' };
    return response;
  } });
  t.after(() => svc.close());
  const added = await (await adminFetch(svc, 'POST', '/admin/apps/add', { body: JSON.stringify({ dir: root, overrideLayout: { kind: 'split-json', catalogue: 'models.json', keyFile: 'auth.json', endpointFile: 'config.json' } }) })).json();
  assert.equal(added.ok, true);
  const scan = async () => (await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json()).apps.find(a => a.id === added.app.id).configs.flatMap(c => c.keys);
  const key = (await scan()).find(k => k.context === 'openrouter.key');
  assert.ok(key);
  assert.equal(key.overrideSupported, true);
  const fixed = await (await adminFetch(svc, 'POST', '/admin/apps/fix', { body: JSON.stringify({
    app: added.app.id, file: key.file, context: key.context, keyId: key.keyId, targetId: key.targetId,
  }) })).json();
  assert.equal(fixed.status, 'cloaked', fixed.reason);
  assert.equal(JSON.parse(fs.readFileSync(config, 'utf8')).provider.openrouter.options.baseURL, svc.proxyBaseUrl + '/api/v1');
  const cloaked = (await scan()).find(k => k.context === key.context);
  assert.equal((await adminFetch(svc, 'POST', '/admin/apps/uncloak', { body: JSON.stringify({
    app: added.app.id, keyId: cloaked.keyId, file: cloaked.file, context: cloaked.context, targetId: cloaked.targetId,
  }) })).status, 200);
  assert.equal(fs.readFileSync(auth, 'utf8'), originalAuth);
  assert.equal(fs.readFileSync(config, 'utf8'), originalConfig);
});

test('Hermes preserves an endpoint file changed during destination validation', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-hermes-endpoint-race-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(dir, { recursive: true });
  const env = path.join(dir, '.env');
  const yaml = path.join(dir, 'config.yaml');
  const originalEnv = 'OPENROUTER_API_KEY=sk-or-v1-' + 'e'.repeat(64) + '\n';
  const originalYaml = 'providers:\n  openrouter:\n    key_env: OPENROUTER_API_KEY\n';
  const changedYaml = originalYaml + '    base_url: https://changed.example/v1\n';
  fs.writeFileSync(env, originalEnv);
  fs.writeFileSync(yaml, originalYaml);
  fs.writeFileSync(path.join(dir, 'models_dev_cache.json'), JSON.stringify({ openrouter: { id: 'openrouter', api: 'https://openrouter.ai/api/v1', models: {} } }));
  let changed = false;
  const svc = await startTestService({ appScanRoots: [root], dnsLookup: async () => {
    if (!changed) fs.writeFileSync(yaml, changedYaml);
    changed = true;
    return [{ address: '93.184.216.34', family: 4 }];
  }, upstreamDial: async () => { throw new Error('unexpected upstream request'); } });
  t.after(() => svc.close());
  const scan = await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json();
  const key = scan.apps.flatMap(a => a.configs).flatMap(c => c.keys).find(k => k.context === 'OPENROUTER_API_KEY');
  assert.ok(key);
  const result = await (await adminFetch(svc, 'POST', '/admin/apps/fix', { body: JSON.stringify({
    app: 'hermes', file: key.file, context: key.context, keyId: key.keyId, targetId: key.targetId,
  }) })).json();
  assert.equal(changed, true);
  assert.equal(result.reason, 'config-changed');
  assert.notEqual(result.status, 'cloaked');
  assert.equal(fs.readFileSync(env, 'utf8'), originalEnv);
  assert.equal(fs.readFileSync(yaml, 'utf8'), changedYaml);
});
