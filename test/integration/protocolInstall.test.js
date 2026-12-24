'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { Readable } = require('node:stream');
const test = require('node:test');
const { adminFetch, makeTempDir, startTestService } = require('../helpers/servers');

const value = 'sk-' + '123456789abcdef'.repeat(4);
const upstreamUrl = 'https://vendor.example/v1';
const model = 'vendor/fixture';

async function fixture(t, config, vendor, selectedModel = model, beforeLookup) {
  const root = makeTempDir('protocol-install-');
  const file = path.join(root, '.config', 'opencode', 'opencode.json');
  const original = JSON.stringify({ ...config, ...(selectedModel ? { model: selectedModel } : {}) }, null, 2) + '\n';
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, original);
  const read = () => fs.readFileSync(file, 'utf8');
  const calls = [];
  const svc = await startTestService({
    appScanRoots: [root],
    dnsLookup: async () => {
      beforeLookup?.();
      return [{ address: '93.184.216.34', family: 4 }];
    },
    upstreamDial: async ({ target, headers, body }) => {
      if (vendor) return vendor({ target, headers, body }, calls);
      calls.push({ path: target.pathname, host: target.hostname, model: body?.length ? JSON.parse(body).model : undefined,
        bearer: headers.authorization === 'Bearer ' + value, apiKey: headers['x-api-key'] === value });
      const response = Readable.from([Buffer.from('{"object":"list","data":[]}')]);
      response.statusCode = 200;
      response.headers = { 'content-type': 'application/json' };
      return response;
    },
  });
  t.after(() => svc.close());
  async function install(protocol, apps = ['opencode'], extra = {}) {
    const response = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', {
      body: JSON.stringify({ value, upstreamUrl, protocol, apps, ...extra }),
    });
    assert.equal(response.status, 200);
    const result = await response.json();
    assert.ok(!JSON.stringify(result).includes(value));
    return result;
  }
  return { root, svc, calls, read, original, install };
}

for (const [protocol, sdk, route] of [
  ['anthropic', '@ai-sdk/anthropic', '/messages'],
  ['openai', '@ai-sdk/openai-compatible', '/chat/completions'],
]) {
  test('Install uses the selected ' + protocol + ' SDK, binding and request format on a neutral host', async t => {
    const { svc, calls, read, install } = await fixture(t, { provider: {} });
    const result = await install(protocol);
    assert.equal(result.success, 1, result.results[0]?.error);
    const doc = JSON.parse(read());
    assert.equal(doc.model, model);
    assert.deepEqual(Object.keys(doc.provider), ['vendor']);
    assert.equal(doc.provider.vendor.npm, sdk);
    assert.equal(doc.provider.vendor.models.fixture.name, 'fixture');
    const { baseURL, apiKey } = doc.provider.vendor.options;
    assert.equal(baseURL, svc.proxyBaseUrl + '/v1');
    assert.ok(apiKey.startsWith('CLOAK_REF_') && !read().includes(value));
    const binding = svc.ctx.registry.get(result.credentialId).bindings.find(b => b.reference === apiKey);
    assert.equal(binding.protocol, protocol);
    const headers = protocol === 'anthropic'
      ? { 'x-api-key': apiKey, 'anthropic-version': '2023-06-01' }
      : { authorization: 'Bearer ' + apiKey };
    const before = calls.length;
    const res = await fetch(baseURL + route, {
      method: 'POST', headers: { ...headers, 'content-type': 'application/json' },
      body: JSON.stringify({ model, messages: [{ role: 'user', content: 'fixture' }], max_tokens: 1 }),
    });
    await res.text();
    assert.equal(res.status, 200);
    assert.deepEqual(calls.slice(before), [{ path: '/v1' + route, host: 'vendor.example', model,
      bearer: protocol === 'openai', apiKey: protocol === 'anthropic' }]);
    const written = read();
    assert.equal((await install(protocol)).results[0].status, 'already-cloaked');
    assert.equal(read(), written);
  });
}

for (const [protocol, sdk, api, route, header] of [
  ['openai', '@ai-sdk/openai-compatible', upstreamUrl, '/v1/chat/completions', 'authorization'],
  ['anthropic', '@ai-sdk/anthropic', upstreamUrl, '/v1/messages', 'x-api-key'],
]) {
  test('Approved OpenCode ' + protocol + ' import waits for explicit Test on the matching API and restores the original settings', async t => {
    const { svc, read, original, calls } = await fixture(t, { provider: { vendor: {
      npm: sdk, options: { baseURL: api, apiKey: value }, models: { fixture: { name: 'Existing model' } },
    } } }, ({ target, headers, body }, seen) => {
      const accepted = target.pathname === route && headers[header] === (header === 'authorization' ? 'Bearer ' + value : value);
      const payload = JSON.parse(body);
      seen.push({ path: target.pathname, accepted, nativeBody: !!payload.messages });
      const response = Readable.from([Buffer.from('{}')]);
      response.statusCode = accepted ? 200 : 401;
      response.headers = { 'content-type': 'application/json' };
      return response;
    });
    const scan = async () => (await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json())
      .apps.find(app => app.id === 'opencode').configs.flatMap(cfg => cfg.keys);
    const [key] = await scan();
    assert.equal(key.apiProtocol, protocol);
    const response = await adminFetch(svc, 'POST', '/admin/apps/cloak-all', { body: JSON.stringify({ keyIds: [key.keyId] }) });
    assert.equal(response.status, 200);
    const { results } = await response.json();
    assert.equal(results[0].status, 'cloaked', results[0].error);
    assert.deepEqual(calls, []);
    const check = await adminFetch(svc, 'POST', '/admin/credentials/' + results[0].credentialId + '/test');
    assert.equal(check.status, 200);
    assert.deepEqual(calls, [{ path: route, accepted: true, nativeBody: true }]);
    const written = JSON.parse(read());
    const provider = written.provider.vendor;
    assert.equal(written.model, model);
    assert.equal(provider.npm, sdk);
    assert.equal(provider.models.fixture.name, 'Existing model');
    assert.equal(provider.options.baseURL, svc.proxyBaseUrl + new URL(api).pathname);
    const reference = provider.options.apiKey;
    assert.ok(reference.startsWith('CLOAK_REF_'));
    assert.equal(svc.ctx.registry.getByReference(reference).protocol, protocol);
    const [cloaked] = await scan();
    const undo = await adminFetch(svc, 'POST', '/admin/apps/uncloak', { body: JSON.stringify({ app: 'opencode', keyId: cloaked.keyId,
      file: cloaked.file, context: cloaked.context, targetId: cloaked.targetId }) });
    assert.equal(undo.status, 200);
    await undo.json();
    assert.equal(read(), original);
    assert.equal(svc.ctx.registry.getByReference(reference), null);
  });
}

for (const [label, config] of [
  ['conflicting declared SDK', { provider: { vendor: {
    npm: '@ai-sdk/anthropic', options: { baseURL: upstreamUrl, apiKey: value },
  } } }],
  ['unverified providers.settings layout', { providers: { vendor: { settings: { baseURL: upstreamUrl } } } }],
]) {
  test('Install leaves OpenCode unchanged for ' + label, async t => {
    const { read, original, install } = await fixture(t, config);
    const result = await install('openai');
    assert.equal(result.success, 0);
    assert.equal(result.results[0].status, 'skipped');
    assert.ok(result.results[0].error);
    assert.ok(read() === original, 'consumer configuration changed');
  });
}


test('Install refuses a model-level endpoint override instead of configuring the wrong route', async t => {
  const { read, original, install } = await fixture(t, { provider: { vendor: {
    npm: '@ai-sdk/openai-compatible', options: { baseURL: upstreamUrl, apiKey: value },
    models: { fixture: { options: { baseURL: 'https://another.example/v1' } } },
  } } });
  const result = await install('openai');
  assert.equal(result.success, 0);
  assert.equal(result.results[0].status, 'skipped');
  assert.ok(result.results[0].error);
  assert.ok(read() === original, 'model-specific routing must be preserved');
});

test('Discovery and import refuse an OpenCode model override without blocking an unrelated provider', async t => {
  const alternate = 'sk-' + 'abcd0123456789'.repeat(4);
  const { svc, calls, read, original } = await fixture(t, { provider: {
    vendor: { npm: '@ai-sdk/openai-compatible', options: { baseURL: upstreamUrl, apiKey: value },
      models: { fixture: { provider: { api: 'https://another.example/v1' } } } },
    alternate: { npm: '@ai-sdk/anthropic', options: { baseURL: 'https://alternate.example/v1', apiKey: alternate } },
  } });
  const scan = await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json();
  const app = scan.apps.find(a => a.id === 'opencode');
  const keys = app.configs.flatMap(c => c.keys);
  const target = keys.find(k => k.context === 'provider.vendor.options.apiKey');
  assert.equal(target.cloakEligibility.reason, 'provider-override');
  const other = keys.find(k => k.context === 'provider.alternate.options.apiKey');
  assert.equal(other.cloakEligibility.ready, true);
  assert.equal(other.apiProtocol, 'anthropic');
  assert.ok(!JSON.stringify(scan).includes(alternate));
  const response = await adminFetch(svc, 'POST', '/admin/apps/cloak-all', { body: JSON.stringify({ keyIds: [target.keyId] }) });
  assert.equal(response.status, 200);
  const { results } = await response.json();
  assert.equal(results[0].error, 'provider-override');
  assert.equal(calls.length, 0);
  assert.equal(read(), original);
});

test('Install refuses OpenCode when its higher-priority JSONC sibling could be active', async t => {
  const { root, original, read, calls, install } = await fixture(t, { provider: {} });
  const file = path.join(root, '.config', 'opencode', 'opencode.jsonc');
  const jsonc = '// This may override opencode.json\n{"providers":{"vendor":{"settings":{"baseURL":"https://other.example/v1"}}}}\n';
  fs.writeFileSync(file, jsonc);
  const result = await install('openai');
  assert.equal(result.success, 0);
  assert.equal(result.results[0].error, 'provider-override');
  assert.equal(calls.length, 0);
  assert.equal(read(), original);
  assert.equal(fs.readFileSync(file, 'utf8'), jsonc);
});

test('Install refuses OpenCode when the known home-root project file could override its provider', async t => {
  const { root, original, read, calls, install } = await fixture(t, { provider: {} });
  const file = path.join(root, 'opencode.json');
  const project = JSON.stringify({ model: 'other/selected' });
  fs.writeFileSync(file, project);
  const opened = [];
  const readFileSync = fs.readFileSync;
  const monitor = t.mock.method(fs, 'readFileSync', (fileName, ...args) => {
    if (fileName === file) opened.push(fileName);
    return readFileSync(fileName, ...args);
  });
  const result = await install('openai');
  monitor.mock.restore();
  assert.equal(result.results[0].error, 'provider-override');
  assert.equal(opened.length, 0);
  assert.equal(calls.length, 0);
  assert.equal(read(), original);
  assert.equal(fs.readFileSync(file, 'utf8'), project);
});

test('OpenCode custom Install refuses to leave the selected model on another provider', async t => {
  const { original, read, calls, install } = await fixture(t, { provider: {} });
  const result = await install('openai', ['opencode'], { name: 'another provider' });
  assert.equal(result.success, 0);
  assert.equal(result.results[0].error, 'model-provider-mismatch');
  assert.equal(calls.length, 0);
  assert.equal(read(), original);
});

test('OpenCode does not fall back to legacy writes when a Desktop service registration exists', async t => {
  const { root, svc, original, read, calls, install } = await fixture(t, { provider: {} });
  const dir = path.join(root, '.local', 'state', 'opencode');
  fs.mkdirSync(dir, { recursive: true });
  const registration = path.join(dir, 'service.json');
  const bytes = JSON.stringify({ version: '2.5.1', password: 'fixture-only-registration-secret' });
  fs.writeFileSync(registration, bytes);
  const readSync = fs.readFileSync;
  const opened = [];
  const monitor = t.mock.method(fs, 'readFileSync', function(file, ...args) {
    if (file === registration) opened.push(file);
    return readSync.call(this, file, ...args);
  });
  const scan = await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json();
  const result = await install('openai');
  monitor.mock.restore();
  assert.equal(result.results[0].error, 'unsupported-layout');
  assert.equal(scan.apps.filter(app => app.id === 'opencode').length, 1);
  assert.equal(scan.apps.find(app => app.id === 'opencode').cloakEligibility.installable, false);
  assert.equal(opened.length, 0);
  assert.equal(calls.length, 0);
  assert.equal(read(), original);
  assert.equal(fs.readFileSync(registration, 'utf8'), bytes);
});

test('Install keeps the approved legacy path unchanged when no model is selected for a new OpenCode provider', async t => {
  const { read, original, calls, install } = await fixture(t, { provider: {} }, undefined, null);
  const result = await install('openai');
  assert.equal(result.results[0].error, 'model-required');
  assert.equal(calls.length, 0);
  assert.equal(read(), original);
});

test('Install normalizes an action URL when importing an existing provider', async t => {
  const action = upstreamUrl + '/messages';
  const { svc, read, calls, install } = await fixture(t, { provider: { vendor: {
    npm: '@ai-sdk/anthropic', options: { baseURL: action, apiKey: value },
  } } });
  const result = await install('auto', ['opencode'], { upstreamUrl: action });
  assert.equal(result.success, 1, result.results[0]?.error);
  assert.equal(JSON.parse(read()).provider.vendor.options.baseURL, svc.proxyBaseUrl + '/v1');
  assert.deepEqual(calls, []);
  const check = await adminFetch(svc, 'POST', '/admin/credentials/' + result.credentialId + '/test');
  assert.equal(check.status, 200);
  assert.equal(calls[0].path, '/v1/messages');
});

test('A catalogue change during route validation blocks the dependent OpenCode binding', async t => {
  let catalogue;
  const { root, svc, read, install, original } = await fixture(t, { provider: { vendor: {
    npm: '@ai-sdk/anthropic', options: { baseURL: upstreamUrl, apiKey: value },
  } } }, null, model, () => fs.appendFileSync(catalogue, '\n'));
  catalogue = path.join(root, '.cache', 'opencode', 'models.json');
  fs.mkdirSync(path.dirname(catalogue), { recursive: true });
  fs.writeFileSync(catalogue, JSON.stringify({ vendor: { id: 'vendor', api: upstreamUrl, npm: '@ai-sdk/anthropic' } }));
  const result = await install('auto');
  assert.equal(result.results[0].error, 'config-changed');
  assert.equal(read(), original);
  assert.equal(svc.ctx.registry.get(result.credentialId).bindings?.length || 0, 0);
});

test('Custom OpenCode Install rechecks a catalogue that ruled out a built-in slot', async t => {
  const { root, svc, calls, read, install, original } = await fixture(t, { provider: {} });
  const catalogue = path.join(root, '.cache', 'opencode', 'models.json');
  fs.mkdirSync(path.dirname(catalogue), { recursive: true });
  fs.writeFileSync(catalogue, JSON.stringify({ other: { api: 'https://other.example/v1' } }));
  // Simulate a catalogue refresh after planning, while the config is locked.
  const { readFileSync } = fs;
  const config = path.join(root, '.config', 'opencode', 'opencode.json');
  let changed = false;
  t.mock.method(fs, 'readFileSync', function (file, ...args) {
    if (file === config && !changed && fs.existsSync(config + '.cloak-lock')) {
      changed = true;
      fs.writeFileSync(catalogue, JSON.stringify({ vendor: { api: upstreamUrl, npm: '@ai-sdk/openai-compatible' } }));
    }
    return readFileSync.call(this, file, ...args);
  });
  const result = await install('openai');
  assert.equal(changed, true);
  assert.deepEqual(calls, []);
  assert.equal(result.results[0].error, 'config-changed');
  assert.equal(read(), original);
  assert.equal(svc.ctx.registry.get(result.credentialId).bindings?.length || 0, 0);
});

test('Install will not guess an OpenCode provider layout when the caller omits the protocol', async t => {
  const { read, original, calls, install } = await fixture(t, { theme: 'keep' });
  const result = await install(undefined);
  assert.equal(result.results[0].error, 'unsupported-layout');
  assert.equal(calls.length, 0);
  assert.equal(read(), original);
});

test('Install refuses a request URL with a query instead of binding it as a base', async t => {
  const { svc, read, original, calls } = await fixture(t, { provider: {} });
  const response = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', { body: JSON.stringify({
    value, upstreamUrl: upstreamUrl + '?view=fixture', protocol: 'openai', apps: ['opencode'],
  }) });
  assert.equal(response.status, 400);
  assert.equal((await response.json()).error, 'invalid_url');
  assert.equal(calls.length, 0);
  assert.equal(read(), original);
});

test('Install auto requires a protocol when the URL and config are both inconclusive', async t => {
  const { read, original, install } = await fixture(t, { provider: {} });
  const result = await install('auto');
  assert.equal(result.success, 0);
  assert.equal(result.results[0].error, 'protocol-required');
  assert.ok(read() === original, 'no default SDK should be inserted');
});

test('Credential Test checks every active binding when one credential serves multiple protocols', async t => {
  const { root, svc, install, calls } = await fixture(t, { provider: { vendor: {
    npm: '@ai-sdk/anthropic', options: { baseURL: upstreamUrl, apiKey: value },
  } } }, ({ target, headers, body }, seen) => {
    const input = body?.length ? JSON.parse(body) : {};
    const accepted = (target.pathname === '/v1/messages' && headers['x-api-key'] === value && input.messages)
      || (target.pathname === '/v1/chat/completions' && headers.authorization === 'Bearer ' + value && input.messages);
    seen.push({ path: target.pathname, protocol: headers['x-api-key'] === value ? 'anthropic' : 'openai', accepted: !!accepted });
    const response = Readable.from([Buffer.from('{}')]);
    response.statusCode = accepted ? 200 : 401;
    response.headers = { 'content-type': 'application/json' };
    return response;
  });
  const hermes = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(hermes, { recursive: true });
  fs.writeFileSync(path.join(hermes, '.env'), `RIVER_API_KEY=${value}\n`);
  fs.writeFileSync(path.join(hermes, 'config.yaml'), `model:\n  default: fixture\n  api_mode: chat_completions\n  base_url: ${upstreamUrl}\n  key_env: RIVER_API_KEY\n`);
  const installed = await install('auto', ['hermes', 'opencode']);
  assert.equal(installed.success, 2, JSON.stringify(installed.results));
  const record = svc.ctx.registry.get(installed.credentialId);
  assert.deepEqual(record.bindings.map(binding => binding.protocol).sort(), ['anthropic', 'openai']);
  calls.length = 0;
  const response = await adminFetch(svc, 'POST', '/admin/credentials/' + installed.credentialId + '/test');
  assert.equal(response.status, 200);
  const outcome = await response.json();
  assert.equal(outcome.verdict, 'working');
  assert.deepEqual(calls.map(call => [call.path, call.protocol]).sort(), [
    ['/v1/chat/completions', 'openai'], ['/v1/messages', 'anthropic'],
  ]);
});

for (const [protocol, route, header] of [
  ['anthropic', '/v1/messages', 'x-api-key'],
]) {
  test('Credential Test reuses the installed ' + protocol + ' binding on a neutral endpoint', async t => {
    const { svc, install, calls } = await fixture(t, { provider: {} }, ({ target, headers }, seen) => {
      const accepted = target.pathname === route && headers[header] === value;
      seen.push({ path: target.pathname, accepted });
      const response = Readable.from([Buffer.from('{}')]);
      response.statusCode = accepted ? 200 : 401;
      response.headers = { 'content-type': 'application/json' };
      return response;
    });
    const result = await install(protocol);
    assert.equal(result.success, 1, result.results[0]?.error);
    calls.length = 0;
    const response = await adminFetch(svc, 'POST', '/admin/credentials/' + result.credentialId + '/test');
    assert.equal(response.status, 200);
    assert.equal((await response.json()).verdict, 'working');
    assert.deepEqual(calls, [{ path: route, accepted: true }]);
  });
}

test('Install preserves a used legacy binding with a canonically equivalent destination', async t => {
  const originalUrl = 'https://Vendor.Example:443/v1';
  const { svc, install, read } = await fixture(t, { provider: { vendor: {
    npm: '@ai-sdk/openai-compatible', options: { baseURL: originalUrl, apiKey: value },
  } } });
  const stored = await adminFetch(svc, 'POST', '/admin/swap', { body: JSON.stringify({ value, upstreamUrl: originalUrl }) });
  assert.equal(stored.status, 200);
  const credential = await stored.json();
  const request = await fetch(svc.proxyBaseUrl + '/v1/chat/completions', {
    method: 'POST', headers: { authorization: 'Bearer ' + credential.reference, 'content-type': 'application/json' },
    body: JSON.stringify({ model, messages: [] }),
  });
  await request.text();
  assert.equal(request.status, 200);
  const result = await install('openai', ['opencode'], { upstreamUrl: 'https://vendor.example/v1' });
  assert.equal(result.success, 1, result.results[0]?.error);
  const configured = read();
  assert.equal((await install('openai', ['opencode'], { upstreamUrl: 'https://vendor.example/v1' })).results[0].status, 'already-cloaked');
  assert.equal(read(), configured);
  assert.equal(svc.ctx.registry.get(credential.id).upstream.baseUrl, originalUrl);
});

test('Install auto honors the declared SDK on the existing provider despite a neutral URL', async t => {
  const { read, svc, install } = await fixture(t, { provider: { vendor: {
    npm: '@ai-sdk/anthropic', options: { baseURL: upstreamUrl, apiKey: value },
  } } });
  const result = await install('auto');
  assert.equal(result.success, 1, result.results[0]?.error);
  const doc = JSON.parse(read());
  const { options, npm } = doc.provider.vendor;
  assert.equal(doc.model, model);
  assert.equal(npm, '@ai-sdk/anthropic');
  assert.equal(options.baseURL, svc.proxyBaseUrl + '/v1');
  assert.ok(options.apiKey.startsWith('CLOAK_REF_') && !read().includes(value));
  const binding = svc.ctx.registry.get(result.credentialId).bindings.find(b => b.reference === options.apiKey);
  assert.equal(binding.protocol, 'anthropic');
});

test('Anthropic Install skips an unproven Hermes custom layout while configuring OpenCode', async t => {
  const { root, read, install } = await fixture(t, { provider: {} });
  const hermes = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(hermes, { recursive: true });
  const env = path.join(hermes, '.env');
  const yaml = path.join(hermes, 'config.yaml');
  const envBefore = '# placeholder\n';
  const yamlBefore = 'providers: []\n';
  fs.writeFileSync(env, envBefore);
  fs.writeFileSync(yaml, yamlBefore);
  const result = await install('anthropic', ['hermes', 'opencode']);
  assert.equal(result.results.length, 2);
  assert.equal(result.results.find(r => r.app === 'opencode').status, 'inserted');
  assert.equal(JSON.parse(read()).provider.vendor.npm, '@ai-sdk/anthropic');
  const skipped = result.results.find(r => r.app === 'hermes');
  assert.equal(skipped.status, 'skipped');
  assert.equal(skipped.error, 'insert-shape-unknown');
  assert.equal(result.success, 1);
  assert.equal(fs.readFileSync(env, 'utf8'), envBefore);
  assert.equal(fs.readFileSync(yaml, 'utf8'), yamlBefore);
});

for (const [slot, current] of [['empty', ''], ['populated', value]]) {
  test('Hermes builtin chat_completions rejects Anthropic for the ' + slot + ' slot', async t => {
    const { root, install } = await fixture(t, { provider: {} });
    const dir = path.join(root, 'AppData', 'Local', 'hermes');
    fs.mkdirSync(dir, { recursive: true });
    const files = {
      '.env': 'RIVER_API_KEY=' + current + '\n',
      'config.yaml': 'providers:\n  river:\n    api_mode: chat_completions\n    key_env: RIVER_API_KEY\n',
      'models_dev_cache.json': JSON.stringify({ river: { id: 'river', api: upstreamUrl, models: {} } }),
    };
    for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), content);
    const result = await install('anthropic', ['hermes']);
    const [row] = result.results;
    assert.deepEqual([row.app, row.status, row.error], ['hermes', 'skipped', 'protocol-conflict']);
    assert.equal(result.success, 0);
    for (const [name, content] of Object.entries(files)) {
      assert.equal(fs.readFileSync(path.join(dir, name), 'utf8'), content, name);
    }
  });
}

test('An explicit protocol cannot change the API used by an existing Hermes model', async t => {
  const { root, svc, calls, install } = await fixture(t, { provider: {} });
  const dir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(dir, { recursive: true });
  const env = path.join(dir, '.env');
  const yaml = path.join(dir, 'config.yaml');
  const envBefore = `RIVER_API_KEY=${value}\n`;
  const yamlBefore = `model:\n  default: fixture\n  api_mode: chat_completions\n  base_url: ${upstreamUrl}\n  key_env: RIVER_API_KEY\n`;
  fs.writeFileSync(env, envBefore);
  fs.writeFileSync(yaml, yamlBefore);

  const scan = await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json();
  const [row] = scan.apps.find(app => app.id === 'hermes').configs.flatMap(cfg => cfg.keys);
  const result = await install('anthropic', ['hermes', 'opencode']);
  assert.equal(result.results.find(item => item.app === 'hermes').error, 'protocol-conflict');
  assert.match(result.results.find(item => item.app === 'hermes').detail, /OpenAI-compatible/);
  const installed = result.results.find(item => item.app === 'opencode');
  assert.equal(installed.status, 'inserted');
  assert.equal(installed.connectionStatus, 'awaiting-connection');
  assert.deepEqual(calls, []);
  const response = await fetch(svc.proxyBaseUrl + '/v1/messages', {
    method: 'POST', headers: { 'x-api-key': installed.reference, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
    body: JSON.stringify({ model, messages: [{ role: 'user', content: 'fixture' }], max_tokens: 1 }),
  });
  await response.text();
  assert.equal(response.status, 200);
  assert.deepEqual(calls.map(call => call.path), ['/v1/messages']);
  assert.equal(calls[0].apiKey, true);
  assert.equal(row.apiProtocol, 'openai');
  assert.equal(fs.readFileSync(env, 'utf8'), envBefore);
  assert.equal(fs.readFileSync(yaml, 'utf8'), yamlBefore);
});

test('A repeated Install with incompatible protocol cannot reuse a binding', async t => {
  const { svc, read, install } = await fixture(t, { provider: {} });
  const created = await install('anthropic');
  assert.equal(created.success, 1);
  const before = read();
  const reference = JSON.parse(before).provider.vendor.options.apiKey;
  const next = await install('openai');
  assert.equal(next.success, 0);
  assert.equal(next.results[0].status, 'skipped');
  assert.equal(next.results[0].error, 'protocol-conflict');
  assert.ok(read() === before);
  const { bindings } = svc.ctx.registry.get(created.credentialId);
  assert.equal(bindings.length, 1);
  assert.ok(bindings[0].reference === reference);
  assert.equal(bindings[0].protocol, 'anthropic');
});

function occupiedOpenCode(root) {
  const auth = path.join(root, '.local', 'share', 'opencode', 'auth.json');
  const catalog = path.join(root, '.cache', 'opencode', 'models.json');
  const existing = 'sk-' + 'f'.repeat(48);
  const authBefore = JSON.stringify({ vendor: { type: 'api', key: existing } });
  const catalogBefore = JSON.stringify({
    vendor: { id: 'vendor', api: upstreamUrl, npm: '@ai-sdk/openai-compatible', models: {} },
  });
  for (const file of [auth, catalog]) fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(auth, authBefore);
  fs.writeFileSync(catalog, catalogBefore);
  return { auth, catalog, existing, authBefore, catalogBefore };
}

test('OpenCode does not install a shadow provider or read an unapproved auth file', async t => {
  const { root, read, original, install, calls } = await fixture(t, { provider: {} });
  const { auth, authBefore } = occupiedOpenCode(root);
  const readSync = fs.readFileSync;
  let opened = false;
  const monitor = t.mock.method(fs, 'readFileSync', function (file, ...args) {
    if (file === auth) opened = true;
    return readSync.call(this, file, ...args);
  });
  const result = await install('openai');
  monitor.mock.restore();
  assert.equal(result.success, 0);
  assert.equal(result.results[0].error, 'source-not-approved');
  assert.equal(opened, false);
  assert.equal(calls.length, 0);
  assert.ok(fs.readFileSync(auth, 'utf8') === authBefore);
  assert.equal(read(), original);
});

test('An occupied OpenCode built-in only changes after confirmation; repeating Install is a no-op', async t => {
  const { root, svc, read, original, install } = await fixture(t, { provider: {} });
  const { auth, catalog, existing, authBefore, catalogBefore } = occupiedOpenCode(root);
  const enrolled = await adminFetch(svc, 'POST', '/admin/surface/enroll', { body: JSON.stringify({
    app: 'opencode', from: 'fixture', entries: [{ app: 'opencode', path: '.local/share/opencode' }],
  }) });
  assert.equal(enrolled.status, 200);
  const result = await install('openai');
  assert.ok(!JSON.stringify(result).includes(existing));
  assert.equal(result.success, 0);
  assert.equal(result.results[0].error, 'confirmation-required');
  assert.equal(result.results[0].providerId, 'vendor');
  assert.ok(result.results[0].confirmationToken);
  assert.ok(fs.readFileSync(auth, 'utf8') === authBefore);
  assert.equal(fs.readFileSync(catalog, 'utf8'), catalogBefore);
  assert.equal(read(), original);

  const confirmed = await install('openai', ['opencode'], { displayName: 'Attempted built-in rename', confirmReplacement: {
    app: 'opencode', providerId: result.results[0].providerId, token: result.results[0].confirmationToken,
  } });
  assert.equal(confirmed.success, 1, confirmed.results[0].error);
  const doc = JSON.parse(read());
  const key = JSON.parse(fs.readFileSync(auth, 'utf8')).vendor.key;
  assert.equal(doc.model, model);
  assert.deepEqual(Object.keys(doc.provider), ['vendor']);
  assert.ok(!read().includes('Attempted built-in rename'));
  assert.equal(doc.provider.vendor.options.baseURL, svc.proxyBaseUrl + '/v1');
  assert.ok(key.startsWith('CLOAK_REF_'));
  assert.equal(svc.ctx.registry.getByReference(key).protocol, 'openai');
  assert.equal(fs.readFileSync(catalog, 'utf8'), catalogBefore);
  const configured = read();
  assert.equal((await install('auto')).results[0].status, 'already-cloaked');
  assert.equal(read(), configured);
});

for (const [protocol, endpoint] of [
  ['gemini', upstreamUrl],
  ['auto', 'https://generativelanguage.googleapis.com/v1beta'],
]) {
  test('Install rejects Gemini Native before probing or writing with protocol ' + protocol, async t => {
    const { svc, read, original, calls } = await fixture(t, { provider: {} });
    const before = svc.ctx.registry.list().length;
    const response = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', { body: JSON.stringify({
      value, upstreamUrl: endpoint, protocol, apps: ['opencode'],
    }) });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, 'unsupported-protocol');
    assert.equal(calls.length, 0);
    assert.equal(read(), original);
    assert.equal(svc.ctx.registry.list().length, before);
  });
}

for (const protocol of ['openai', 'anthropic']) {
  test('verified Desktop installs a separate inline reference for ' + protocol, async t => {
    const { root, svc, install, read, original, calls } = await fixture(t, { provider: { old: { name: 'Keep' } } }, null, null);
    const dir = path.join(root, '.local/state/opencode');
    fs.mkdirSync(dir, { recursive: true });
    const file = path.join(dir, 'service.json');
    fs.writeFileSync(file, '{}');
    const missing = protocol === 'anthropic';
    if (missing) fs.unlinkSync(path.join(root, '.config/opencode/opencode.json'));
    const config = () => missing && !fs.existsSync(path.join(root, '.config/opencode/opencode.json')) ? null : read();
    const view = { providers: 1, credentials: 'verified', slots: [], routes: [],
      providerDetails: [{ id: 'old', integration: 'old' }], skippedRows: 0 };
    let current = view, reloadPending = true, active = 0;
    t.mock.method(require('../../src/service/serviceDiscovery'), 'scanRegistration', async (_item, _identity, _signal, options) => {
      if (options?.activityOnly) return 'clear';
      const entry = JSON.parse(config())?.providers?.vendor;
      if (!entry) return current;
      if (reloadPending) { reloadPending = false; return view; }
      const auth = { key: { active }, oauth: { active: 0 }, external: { active: 0 } };
      const provider = { id: 'vendor', integration: 'vendor', auth };
      const route = { provider: 'vendor', integration: 'vendor', model, protocol,
        baseUrl: entry.settings.baseURL, support: 'supported' };
      return { ...view, providerDetails: [provider], routes: [route] };
    });
    const get = async route => (await adminFetch(svc, 'GET', route)).json();
    const scan = async () => (await get('/admin/apps/scan?force=1')).apps.find(a => a.id === 'opencode');
    assert.equal((await scan()).pickable, false);
    async function deepScan() {
      const start = await adminFetch(svc, 'POST', '/admin/apps/deep-scan', {
        body: JSON.stringify({ appId: 'opencode', approveService: true }),
      });
      assert.equal(start.status, 202);
      for (let i = 0; i < 100; i++) {
        const [job] = (await get('/admin/apps/deep-scan')).jobs;
        if (job.status !== 'running') return assert.equal(job.status, 'completed');
        await new Promise(resolve => setTimeout(resolve, 10));
      }
      assert.fail('Deep Scan timed out');
    }
    await deepScan();
    assert.equal((await scan()).pickable, true);
    const run = extra => install(protocol, ['opencode'], extra);
    assert.equal((await run({})).results[0].error, 'model-required');
    assert.equal(config(), missing ? null : original);
    current = { ...view, providerDetails: [...view.providerDetails, { id: 'vendor', integration: 'vendor' }] };
    assert.equal((await run({ modelId: model })).results[0].error, 'provider-id-exists');
    assert.equal(config(), missing ? null : original);
    current = view;
    const result = await run({ modelId: model });
    assert.equal(result.success, 1, result.results[0]?.error);
    const doc = JSON.parse(read());
    if (!missing) assert.deepEqual(doc.provider, { old: { name: 'Keep' } });
    const entry = doc.providers.vendor;
    assert.equal(entry.models[model].modelID, model);
    assert.equal(entry.package, '@opencode/ai/providers/' + (protocol === 'openai' ? 'openai-compatible' : 'anthropic'));
    assert.equal(entry.settings.baseURL, svc.proxyBaseUrl + '/v1');
    assert.match(entry.settings.apiKey, /^CLOAK_REF_/);
    assert.ok(!read().includes(value));
    assert.equal(calls.length, 0);
    assert.equal(svc.ctx.registry.get(result.credentialId).bindings[0].context, 'providers.vendor.settings.apiKey');
    const target = async disconnected => {
      const row = (await scan()).configs.flatMap(c => c.keys).find(k => k.reference === entry.settings.apiKey);
      assert.equal(!!row.disconnected, disconnected);
      if (disconnected) assert.equal(row.action, 'reconnect');
      else assert.equal(row.cloakEligibility.ready, true);
      return JSON.stringify({ app: 'opencode', keyId: row.keyId, file: row.file, context: row.context, targetId: row.targetId });
    };
    for (const action of ['uncloak', 'reconnect']) {
      const r = await adminFetch(svc, 'POST', '/admin/apps/' + action, {
        body: await target(action === 'reconnect'),
      });
      assert.equal(r.status, 200);
      if (action === 'uncloak') {
        active = 1;
        const blocked = await adminFetch(svc, 'POST', '/admin/apps/reconnect', {
          body: await target(true),
        });
        assert.equal(blocked.status, 409);
        active = 0;
        await deepScan();
      }
    }
    fs.writeFileSync(file, '{"changed":true}');
    assert.equal((await scan()).pickable, false);
  });
}
