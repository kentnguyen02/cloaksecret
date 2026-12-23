'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { discoverService } = require('../../src/service/serviceDiscovery');
const registration = { pid: 4123, version: '2.5.1', url: 'http://127.0.0.1:32000', password: 'fixture-only' };
const identity = { localListener: async () => 'opencode-cli.exe' };

test('unmatched active accounts are counted but never attributed to a provider', async () => {
  const data = serviceFixture('2.6.5');
  data.credential.data.push({ ...data.credential.data[0], id: 'private-id', integrationID: 'private-integration' });
  const read = async url => Response.json(data[url.pathname.split('/').pop()]);
  const view = await discoverService(registration, identity, undefined, read, { approveCredentials: true });
  assert.equal(view.unmatchedKeys, 1);
  assert.equal(view.activeKeys, 1);
  assert.doesNotMatch(JSON.stringify(view), /private-id|private-integration|synthetic-active-key/);
});

test('Install refuses an existing service destination before attempting a custom insert', async () => {
  const { createInstaller } = require('../../src/service/consumerInstall');
  const app = { id: 'sample', configs: [], serviceKeys: [{ integration: 'demo',
    readOnly: true, routes: [{ baseUrl: 'https://example.org/v1' }] }] };
  const install = createInstaller({ scan: () => ({ apps: [app] }) });
  const result = await install({ appIds: [app.id], rec: {}, supplied: 'https://example.org/v1/' });
  assert.equal(result.results[0].error, 'service-read-only');
  assert.deepEqual(result.changes, []);
});

test('Install does not write through a legacy duplicate of an active service key', async () => {
  const { createInstaller } = require('../../src/service/consumerInstall');
  const app = { id: 'another', configs: [{ keys: [{ kind: 'raw', value: 'fixture', serviceDuplicate: true }] }] };
  const install = createInstaller({ scan: () => ({ apps: [app] }) });
  const result = await install({ appIds: [app.id], rec: {}, value: 'fixture', supplied: 'https://example.org/v1' });
  assert.equal(result.results[0].error, 'service-read-only');
  assert.deepEqual(result.changes, []);
});

test('an approved provider key remains visible without enabled models or a usable route', async () => {
  const data = serviceFixture('2.6.5');
  data.provider.data[0].activation = 'disabled';
  data.model.data = [];
  data.credential.data.push({ ...data.credential.data[0], id: 'duplicate-account', active: false });
  const read = async url => Response.json(data[url.pathname.split('/').pop()]);
  const view = await discoverService(registration, identity, undefined, read, { approveCredentials: true });
  assert.equal(view.activeKeys, 1);
  assert.equal(view.slots.length, 1);
  assert.deepEqual(view.slots[0].routes, []);
  assert.equal(view.providerDetails[0].auth.key.inactive, 1);
  assert.doesNotMatch(JSON.stringify(view), /synthetic-active-key/);
});

function serviceFixture(version) {
  const model = (id, providerID, pkg, baseURL) => ({
    id, modelID: id, providerID, name: id,
    package: version === '2.5.1' && pkg.endsWith('/responses') ? pkg.slice(0, -'/responses'.length) : pkg,
    settings: { baseURL },
    capabilities: { tools: false, input: [], output: [] }, variants: [],
    time: { released: 0 }, cost: [], status: 'active', enabled: true,
    limit: { context: 1, output: 1 },
    ...(version === '2.6.4' ? { experimental: { defaultVariant: 'fixture' } } : {}),
  });
  const credential = (id, integrationID, active, value) => ({ id, integrationID, label: 'fixture', active, value });
  return {
    info: { version, pid: 4123, urls: ['http://127.0.0.1:32000'], paths: { tmp: 'fixture' } },
    integration: { location: { directory: 'fixture' }, data: [
      { id: 'demo', name: 'Demo', methods: [], connections: [] },
      { id: 'anthropic', name: 'Anthropic', methods: [], connections: [] },
    ] },
    provider: { location: { directory: 'fixture' }, data: [
      { id: 'demo', integrationID: 'demo', name: 'Demo', activation: 'enabled', package: '@opencode/ai/providers/openai-compatible', settings: { baseURL: 'https://one.example/v1' } },
      { id: 'anthropic', integrationID: 'anthropic', name: 'Anthropic', activation: 'enabled', package: '@opencode/ai/providers/anthropic', settings: { baseURL: 'https://api.anthropic.com/v1' } },
    ] },
    model: { location: { directory: 'fixture' }, data: [
      model('chat-model', 'demo', '@opencode/ai/providers/openai-compatible', 'https://one.example/v1'),
      model('responses-model', 'demo', '@opencode/ai/providers/openai-compatible/responses', 'https://two.example/v1'),
      model('anthropic-model', 'anthropic', '@opencode/ai/providers/anthropic', 'https://api.anthropic.com/v1'),
    ] },
    credential: { data: version === '2.6.4' ? [
      credential('cred-inactive', 'demo', false, { type: 'key', key: 'synthetic-inactive-key' }),
      credential('cred-oauth', 'demo', true, { type: 'oauth', methodID: 'synthetic-oauth', access: 'synthetic-access', refresh: 'synthetic-refresh', expires: 1 }),
      credential('cred-external', 'anthropic', true, { type: 'external', methodID: 'synthetic-external' }),
    ] : [
      credential('cred-active', 'demo', true, { type: 'key', key: 'synthetic-active-key' }),
    ] },
  };
}

test('service discovery projects only safe LLM metadata and resolves model overrides', async () => {
  const calls = [];
  const snapshots = serviceFixture('2.5.1');
  const read = async url => {
    calls.push(url.pathname);
    return Response.json(snapshots[url.pathname.split('/').pop()]);
  };
  const view = await discoverService(registration, identity, undefined, read, { approveCredentials: true });
  assert.equal(view.routes.length, 3);
  assert.equal(view.routes[1].host, 'two.example');
  assert.equal(view.routes[1].baseUrl, 'https://two.example/v1');
  assert.equal(view.activeKeys, 1);
  assert.equal(view.slots[0].routes.length, 2);
  assert.equal(view.slots[0].routes[0].model, 'chat-model');
  assert.equal(view.slots[0].routes[0].protocol, 'openai');
  assert.doesNotMatch(JSON.stringify(view), /synthetic-active-key|fixture-only/);
  assert.equal(calls.at(-1), '/api/credential');
});

test('2.6.4 schema projects provider auth states without returning credential values', async () => {
  const snapshots = serviceFixture('2.6.4');
  const calls = [];
  const read = async url => {
    calls.push(url.pathname);
    return Response.json(snapshots[url.pathname.split('/').pop()]);
  };
  const view = await discoverService({ ...registration, version: '2.6.4' }, identity, undefined, read, { approveCredentials: true });
  assert.equal(view.serviceVersion, '2.6.4');
  assert.equal(view.providers, 2);
  assert.equal(view.activeKeys, 0, 'inactive API keys and active OAuth are not active API keys');
  assert.deepEqual(view.providerDetails.map(provider => provider.auth), [
    { integration: 'demo', key: { active: 0, inactive: 1 }, oauth: { active: 1, inactive: 0 }, external: { active: 0, inactive: 0 } },
    { integration: 'anthropic', key: { active: 0, inactive: 0 }, oauth: { active: 0, inactive: 0 }, external: { active: 1, inactive: 0 } },
  ]);
  assert.deepEqual(view.routes.map(route => [route.model, route.protocol, route.apiMode]), [
    ['chat-model', 'openai', 'chat-completions'],
    ['responses-model', 'openai', 'responses'],
    ['anthropic-model', 'anthropic', 'messages'],
  ]);
  assert.ok(view.providerDetails.every(provider => provider.origin === 'unverified'));
  assert.equal(calls.at(-1), '/api/credential');
  assert.doesNotMatch(JSON.stringify(view), /synthetic-inactive-key|synthetic-access|synthetic-refresh|synthetic-external|synthetic-oauth/);
});

test('unknown service versions expose validated metadata only and never read credentials', async () => {
  const version = '9.8.7';
  const snapshots = serviceFixture(version);
  const calls = [];
  let ownerChecks = 0;
  const read = async (url, options) => {
    calls.push(url.pathname);
    assert.equal(options.headers.authorization, 'Basic ' + Buffer.from('opencode:fixture-only').toString('base64'));
    return Response.json(snapshots[url.pathname.split('/').pop()]);
  };
  const view = await discoverService({ ...registration, version }, {
    localListener: async port => { ownerChecks++; assert.equal(port, 32000); return 'opencode.exe'; },
  }, undefined, read);
  assert.equal(ownerChecks, 1);
  assert.deepEqual(calls, ['/api/info', '/api/integration', '/api/provider', '/api/model']);
  assert.equal(view.credentials, 'unverified');
  assert.ok(view.providerDetails.every(provider => provider.auth === null));
  assert.equal(view.activeKeys, 0);
  assert.ok(view.routes.length > 0, 'metadata routes remain useful for an unknown version');
  assert.doesNotMatch(JSON.stringify(view), /synthetic-inactive-key|synthetic-access|synthetic-refresh/);
});

test('metadata envelopes require the pinned location shape before provider reads', async () => {
  const snapshots = serviceFixture('2.5.1');
  snapshots.integration = { data: snapshots.integration.data };
  const calls = [];
  const read = async url => {
    calls.push(url.pathname);
    return Response.json(snapshots[url.pathname.split('/').pop()]);
  };
  await assert.rejects(discoverService(registration, identity, undefined, read, { approveCredentials: true }), /^Error: service-api$/);
  assert.deepEqual(calls, ['/api/info', '/api/integration']);
});

test('model schemas reject missing provider identities before credential reads', async () => {
  for (const version of ['2.5.1', '2.6.4']) {
    const snapshots = serviceFixture(version);
    for (const row of snapshots.model.data) delete row.providerID;
    const calls = [];
    const read = async url => {
      calls.push(url.pathname);
      return Response.json(snapshots[url.pathname.split('/').pop()]);
    };
    await assert.rejects(discoverService({ ...registration, version }, identity, undefined, read, { approveCredentials: true }), /^Error: service-api$/);
    assert.equal(calls.includes('/api/credential'), false, version + ' malformed model schema');
  }
});

test('service schema validation rejects malformed provider rows before sensitive reads', async () => {
  const snapshots = serviceFixture('2.6.4');
  snapshots.provider = { data: [{ id: 'demo' }] };
  const calls = [];
  const read = async url => {
    calls.push(url.pathname);
    return Response.json(snapshots[url.pathname.split('/').pop()]);
  };
  await assert.rejects(discoverService({ ...registration, version: '2.6.4' }, identity, undefined, read, { approveCredentials: true }), /^Error: service-api$/);
  assert.equal(calls.includes('/api/credential'), false);
});

test('authenticated metadata PID mismatch stops before credential access', async () => {
  const snapshots = serviceFixture('2.6.4');
  snapshots.info.pid++;
  const calls = [];
  const read = async url => {
    calls.push(url.pathname);
    return Response.json(snapshots[url.pathname.split('/').pop()]);
  };
  await assert.rejects(discoverService({ ...registration, version: '2.6.4' }, identity, undefined, read, { approveCredentials: true }), /^Error: service-changed$/);
  assert.deepEqual(calls, ['/api/info']);
});

test('registration mismatch stops before service access', async () => {
  for (const changes of [{ url: 'https://foreign.invalid' }, {}]) {
    let called = false;
    await assert.rejects(discoverService({ ...registration, ...changes }, { localListener: async () => null }, undefined, () => { called = true; }));
    assert.equal(called, false);
  }
});

test('Deep Scan publishes only sanitized provider and route metadata', async t => {
  const snapshots = serviceFixture('2.6.4');
  snapshots.provider.data[1].integrationID = 'demo';
  const read = async url => Response.json(snapshots[url.pathname.split('/').pop()]);
  const discovery = await discoverService({ ...registration, version: '2.6.4' }, identity, undefined, read, { approveCredentials: true });
  const source = { file: 'virtual-registration', stamp: 'stamp-1', size: 100 };
  const { createDeepScan } = require('../../src/service/deepScan');
  const { promise, resolve } = Promise.withResolvers();
  const scan = createDeepScan({
    inspectService: async () => discovery, inspect: () => ({ parseOk: true }),
    onUpdate: job => { if (job.status !== 'running') resolve(job); }, onComplete() {}, scopeRevision: () => 1,
  });
  t.after(() => scan.close());
  scan.start('desktop', [], 1, source);
  const job = await promise;
  assert.equal(job.status, 'completed');
  assert.equal(job.service.providerDetails[0].integration, 'demo');
  assert.equal(job.service.providerDetails[0].routes[0].endpointSource, 'model');
  assert.equal(job.service.providerDetails[0].routes[0].support, 'supported');
  assert.equal(job.service.providerDetails[0].routes[1].apiMode, 'responses');
  assert.equal(job.service.providerDetails[0].routes[1].model, 'responses-model');
  assert.equal(job.service.providerDetails[1].routes[0].protocol, 'anthropic');
  assert.equal(job.service.providerDetails[0].auth.oauth.active, 1);
  assert.equal(job.service.providerDetails[1].authShared, true);
  assert.equal(job.service.providerDetails[1].auth, null);
  assert.doesNotMatch(JSON.stringify(job), /synthetic-inactive-key|synthetic-access|synthetic-refresh|synthetic-external|synthetic-oauth/);
});

test('route metadata reports the effective endpoint source and fail-closed support state', async () => {
  const snapshots = serviceFixture('2.6.4');
  snapshots.model.data[0].settings.baseURL = 'https://model.example/v1';
  snapshots.model.data[1].settings = {};
  snapshots.model.data[2].package = '@custom/provider/openai';
  snapshots.model.data[2].settings.baseURL = 'https://unknown.example/private-route';
  const read = async url => Response.json(snapshots[url.pathname.split('/').pop()]);
  const view = await discoverService({ ...registration, version: '2.6.4' }, identity, undefined, read, { approveCredentials: true });
  assert.equal(view.routes[0].baseUrl, 'https://model.example/v1');
  assert.equal(view.routes[0].endpointSource, 'model');
  assert.equal(view.routes[0].support, 'supported');
  assert.equal(view.routes[1].baseUrl, 'https://one.example/v1');
  assert.equal(view.routes[1].endpointSource, 'provider');
  assert.equal(view.routes[2].protocol, null);
  assert.equal(view.routes[2].support, 'unsupported');
});

test('Deep Scan keeps route metadata bound to its approved registration and scope', async () => {
  const { createDeepScan } = require('../../src/service/deepScan');
  const { promise, resolve } = Promise.withResolvers();
  const source = { file: 'virtual', stamp: 'one' };
  const discovery = { providers: 1, activeKeys: 1, routes: [{ provider: 'demo', integration: 'demo', model: 'safe-model', host: 'private.example', baseUrl: 'https://private.example/v1/synthetic-inactive-key', protocol: 'openai', apiMode: 'chat-completions' }],
    providerDetails: [{ id: 'demo', name: 'Demo', integration: 'demo', origin: 'unverified', auth: { integration: 'demo', key: { active: 1, inactive: 0 }, oauth: { active: 0, inactive: 0 }, external: { active: 0, inactive: 0 } } }] };
  const scan = createDeepScan({
    inspectService: async () => discovery,
    inspect: async () => ({ parseOk: true }),
    onUpdate() {}, onComplete: resolve, scopeRevision: () => 1,
  });
  scan.start('desktop', [], 1, source);
  await promise;
  const listed = scan.list()[0];
  assert.equal(listed.service.providerDetails[0].routes[0].host, 'private.example');
  assert.equal(listed.service.providerDetails[0].routes[0].endpoint, 'https://private.example/[custom-path]');
  assert.doesNotMatch(JSON.stringify(listed), /synthetic-inactive-key/);
  assert.equal(scan.discoveryFor('desktop', source, 1).routes.length, 1);
  assert.equal(scan.discoveryFor('desktop', { ...source, stamp: 'two' }, 1), null);
  assert.equal(scan.discoveryFor('desktop', source, 2), null);
  scan.invalidate('desktop', null, { keepService: true });
  assert.equal(scan.discoveryFor('desktop', source, 1), discovery);
  scan.invalidate('desktop', source.file);
  assert.equal(scan.discoveryFor('desktop', source, 1), null);
  scan.close();
});

test('approved compatible service survives upgrades and unrelated malformed rows', async () => {
  const data = serviceFixture('2.6.5');
  delete data.model.data[0].capabilities;
  delete data.model.data[0].cost;
  data.model.data.push({ id: 'bad' });
  const read = async url => Response.json(data[url.pathname.split('/').pop()]);
  const view = await discoverService(registration, identity, undefined, read, { approveCredentials: true });
  assert.equal(view.activeKeys, 1);
  assert.equal(view.slots[0].routes.length, 2);
  assert.equal(view.skippedRows, 1);
  assert.doesNotMatch(JSON.stringify(view), /synthetic-active-key/);
});

test('an incompatible model only blocks its own integration unless its owner is unknown', async () => {
  const { serviceBlocked } = require('../../src/cloak-core/structureMatch');
  const data = serviceFixture('2.6.5');
  const read = async url => Response.json(data[url.pathname.split('/').pop()]);
  const inspect = () => discoverService(registration, identity, undefined, read, { approveCredentials: true });
  data.model.data.push({ providerID: 'anthropic' });
  const scoped = await inspect();
  assert.equal(serviceBlocked(scoped, 'demo'), false);
  assert.equal(serviceBlocked(scoped, 'anthropic'), true);
  data.model.data.push({});
  assert.equal(serviceBlocked(await inspect(), 'demo'), true);
});

test('no matching provider/model chain means no credential request', async () => {
  const data = serviceFixture('2.6.5');
  for (const row of data.model.data) row.providerID = 'absent';
  const calls = [];
  const read = async url => {
    calls.push(url.pathname);
    return Response.json(data[url.pathname.split('/').pop()]);
  };
  const view = await discoverService(registration, identity, undefined, read, { approveCredentials: true });
  assert.equal(calls.includes('/api/credential'), false);
  assert.equal(view.credentials, 'unverified');
});

test('display fields and OAuth internals cannot block an unrelated API slot', async () => {
  const data = serviceFixture('2.6.5');
  delete data.provider.data[0].name;
  delete data.credential.data[0].label;
  data.credential.data.push({ id: 'other', active: true, integrationID: 'anthropic', value: { type: 'oauth' } });
  const read = async url => Response.json(data[url.pathname.split('/').pop()]);
  const view = await discoverService(registration, identity, undefined, read, { approveCredentials: true });
  assert.equal(view.activeKeys, 1);
  assert.equal(view.providerDetails[1].auth.oauth.active, 1);
  assert.equal(view.providerDetails[0].name, 'demo');
});

test('different service locations stop the scan before credential access', async () => {
  const data = serviceFixture('2.6.5');
  data.provider.location.directory = 'other';
  const calls = [];
  const read = async url => {
    calls.push(url.pathname);
    return Response.json(data[url.pathname.split('/').pop()]);
  };
  await assert.rejects(discoverService(registration, identity, undefined, read, { approveCredentials: true }), /service-changed/);
  assert.equal(calls.includes('/api/credential'), false);
});

test('metadata-only scans distinguish missing integration, foreign models and absent approval', async () => {
  for (const reason of ['integration-mismatch', 'model-mismatch', 'approval-required']) {
    const data = serviceFixture('2.6.5');
    if (reason === 'integration-mismatch') data.integration.data = [];
    if (reason === 'model-mismatch') for (const model of data.model.data) model.providerID = 'foreign';
    const read = async url => {
      assert.notEqual(url.pathname, '/api/credential');
      return Response.json(data[url.pathname.split('/').pop()]);
    };
    const view = await discoverService(registration, identity, undefined, read, { approveCredentials: reason !== 'approval-required' });
    assert.equal(view.credentialBlock, reason);
    assert.equal(view.slots.length, 0);
  }
});

test('active selection follows the key, including in-place replacements, without exposing either secret', async () => {
  const data = serviceFixture('2.6.5');
  const a = data.credential.data[0];
  const b = { ...a, active: false, id: 'second', value: { type: 'key', key: 'second-fixture-private' } };
  data.credential.data.push(b);
  const scan = () => discoverService(registration, identity, undefined,
    async url => Response.json(data[url.pathname.split('/').pop()]),
    { approveCredentials: true, keyIdSecret: Buffer.alloc(32, 1) });
  const first = await scan();
  assert.equal(first.slots.length, 1);
  assert.match(first.slots[0].mask, /^sy•+$/);
  a.active = false;
  b.active = true;
  const next = await scan();
  assert.deepEqual(next.slots.map(k => k.id), ['second']);
  assert.notEqual(next.slots[0].valueId, first.slots[0].valueId);
  b.value.key = 'second-fixture-rotated';
  const rotated = await scan();
  assert.notEqual(rotated.slots[0].valueId, next.slots[0].valueId);
  assert.doesNotMatch(JSON.stringify([first, next, rotated]), /second-fixture|synthetic-active-key/);
  a.active = true;
  await assert.rejects(scan(), /service-changed/);
});

test('rescan refreshes approved active slots only and drops stale results on failure', async t => {
  const source = { file: 'virtual-registration', stamp: 'same', size: 100 };
  let calls = 0;
  const { promise, resolve } = Promise.withResolvers();
  const scan = require('../../src/service/deepScan').createDeepScan({
    inspectService: async () => {
      calls++;
      if (calls === 3) throw Error('service-unavailable');
      return { credentials: 'verified', routes: [], slots: [{ id: String(calls), routes: [] }] };
    },
    onUpdate: job => { if (job.status !== 'running') resolve(); }, onComplete() {}, scopeRevision: () => 1,
  });
  t.after(() => scan.close());
  await scan.refreshApproved();
  assert.equal(calls, 0);
  scan.start('sample', [], 1, source);
  await promise;
  await scan.refreshApproved();
  assert.equal(scan.discoveryFor('sample', source, 1).slots[0].id, '2');
  await scan.refreshApproved();
  assert.equal(scan.discoveryFor('sample', source, 1), null);
  assert.equal(scan.list()[0].service, undefined);
});

test('local activity is checked independently of credential access and missing evidence stays unknown', async () => {
  for (const [data, expected] of [[{ ses_fixture: { type: 'running' } }, 'busy'], [{}, 'clear'], [null, 'unknown'], [{ ses_fixture: {} }, 'unknown']]) {
    const calls = [];
    const read = async url => {
      calls.push(url.pathname);
      return Response.json(url.pathname === '/api/info' ? { pid: registration.pid } : { data });
    };
    const result = await discoverService(registration, identity, undefined, read, { activityOnly: true });
    assert.equal(result, expected);
    assert.deepEqual(calls, ['/api/info', '/api/session/active']);
  }
});

test('service preflight waits briefly for running work and preserves unknown status', async () => {
  const { checkActivity } = require('../../src/service/serviceDiscovery');
  for (const [values, expected, attempts] of [
    [['busy', 'clear'], 'clear', 2], [['busy', 'busy'], 'busy', 2],
    [['unknown'], 'unknown', 1], [['busy', 'unknown'], 'unknown', 2], [['clear'], 'clear', 1],
  ]) {
    let count = 0;
    assert.equal(await checkActivity(async () => values[count++]), expected);
    assert.equal(count, attempts);
  }
});

test('missing Windows listener differs from wrong process and neither sends credentials', {skip: process.platform !== 'win32'}, async () => {
  const { createIdentity } = require('../../src/service/identity');
  let requests = 0;
  for (const [table, reason] of [['', 'service-unavailable'], ['TCP 127.0.0.1:32000 0.0.0.0:0 LISTENING 999', 'service-owner']]) {
    const check = createIdentity({ netstat: async () => table });
    await assert.rejects(discoverService(registration, check, undefined, () => { requests++; }), { message: reason });
    assert.equal(requests, 0);
  }
});
