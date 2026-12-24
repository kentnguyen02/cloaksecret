'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { startTestService, scopeFetch } = require('../helpers/servers');

for (const legacy of [false, true]) test('isolated Shield uses the same endpoint through Hermes install and proxy (legacy: ' + legacy + ')', async t => {
  const fs = require('node:fs');
  const path = require('node:path');
  const { Readable } = require('node:stream');
  const { makeTempDir } = require('../helpers/servers');
  const { FakeHelper } = require('../helpers/fakeHelper');
  const { Shield } = require('../../src/shield/shield');
  const { ShieldVault } = require('../../src/shield/vault');
  const root = makeTempDir();
  const hermes = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(hermes, { recursive: true });
  const envFile = path.join(hermes, '.env');
  fs.writeFileSync(envFile, '');
  fs.writeFileSync(path.join(hermes, 'config.yaml'), 'model: {}\n');
  const zcode = path.join(root, '.zcode', 'v2');
  fs.mkdirSync(zcode, { recursive: true });
  const zcodeFile = path.join(zcode, 'provider_config.json');
  const zcodeOriginal = JSON.stringify({ schemaVersion: 1, config: {
    providerOrder: [], providerConfigRules: { providerRules: [] }, modelConfigRules: {},
  } });
  fs.writeFileSync(zcodeFile, zcodeOriginal);
  const requests = [];
  const svc = await startTestService({
    appScanRoots: [root],
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    upstreamDial: async ({ target, headers }) => {
      requests.push({ url: target.href, authorization: headers.authorization,
        apiKey: headers['x-api-key'], anthropicVersion: headers['anthropic-version'] });
      const payload = target.pathname.endsWith('/models') ? { data: [{ id: 'fixture' }] } : {
        choices: [{ message: { content: 'fixture response' } }],
      };
      const message = target.pathname.endsWith('/messages')
        ? { id: 'fixture', type: 'message', role: 'assistant', content: [{ type: 'text', text: 'fixture response' }] }
        : payload;
      return Object.assign(Readable.from([Buffer.from(JSON.stringify(message))]), {
        statusCode: 200, headers: { 'content-type': 'application/json' },
      });
    },
  });
  t.after(() => svc.close());
  const origin = 'https://api.fixture.example';
  const value = 'AbcdefGHIjklMNOpqrSTUvwxYZ0123456789abcd';
  const post = (role, route, body) => scopeFetch(svc, role, 'POST', route, { body: JSON.stringify(body) });
  if (legacy) {
    const seeded = await post('shield', '/admin/swap', { value, upstreamUrl: origin });
    assert.equal(seeded.status, 200);
  }
  const dataDir = makeTempDir();
  fs.writeFileSync(path.join(dataDir, 'mode.json'), JSON.stringify({ mode: 'isolated', serviceUrl: svc.baseUrl }));
  fs.copyFileSync(path.join(svc.dataDir, 'gates', 'shield-token.json'), path.join(dataDir, 'shield-token.json'));
  const helper = new FakeHelper();
  const events = [];
  const shield = new Shield({ helper, vault: new ShieldVault(dataDir), dataDir,
    logger: { event: name => events.push(name), security() {} },
    options: { brokerPort: 0, commandPollMs: 3600000 } });
  shield.start();
  t.after(() => shield.stop());
  const waitFor = async event => {
    for (let i = 0; i < 200 && !events.includes(event); i++) await new Promise(resolve => setTimeout(resolve, 10));
    assert.ok(events.includes(event), event);
  };
  const status = async () => (await (await scopeFetch(svc, 'page', 'GET', '/admin/status')).json()).shieldCapture;
  helper.copy(value);
  await waitFor('shield-swapped');
  await shield.captureReport;
  const { captureId } = await status();
  helper.copy(origin + '/v1');
  if (!legacy) await waitFor('shield-paired-key-first');
  const payload = { captureId, upstreamUrl: helper.clipboard, protocol: 'openai' };
  assert.equal((await status()).captureId, captureId);
  for (const upstreamUrl of [origin + '/other/v1', 'https://other.example/v1']) {
    assert.equal((await post('page', '/admin/apps/models', { ...payload, upstreamUrl })).status, 409);
  }
  assert.deepEqual(requests, []);
  const models = await post('page', '/admin/apps/models', payload);
  assert.equal(models.status, 200);
  assert.deepEqual((await models.json()).models, ['fixture']);
  const installed = await post('page', '/admin/apps/cloak-pick', {
    ...payload, displayName: 'Renamed provider', modelId: 'fixture', apps: ['hermes'],
  });
  assert.equal(installed.status, 200);
  assert.equal((await installed.json()).results[0].status, 'inserted');
  const reference = fs.readFileSync(envFile, 'utf8').match(/^FIXTURE_API_KEY=(CLOAK_REF_[A-Z]+_[a-f0-9]+)/m)?.[1];
  assert.ok(reference, 'display name does not change the consumer provider ID');
  assert.match(fs.readFileSync(path.join(hermes, 'config.yaml'), 'utf8'), /name: "Renamed provider"/);
  const response = await fetch(svc.proxyBaseUrl + '/v1/chat/completions', {
    method: 'POST', headers: { authorization: 'Bearer ' + reference, 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'fixture', messages: [] }),
  });
  assert.equal(response.status, 200);
  assert.equal((await response.json()).choices[0].message.content, 'fixture response');
  assert.deepEqual(requests.map(request => request.url), [origin + '/v1/models', origin + '/v1/chat/completions']);
  assert.ok(requests.every(request => request.authorization === 'Bearer ' + value));

  const anthropic = { value, upstreamUrl: origin + '/v1', protocol: 'anthropic' };
  const anthropicModels = await post('page', '/admin/apps/models', anthropic);
  assert.equal(anthropicModels.status, 200);
  assert.deepEqual((await anthropicModels.json()).models, ['fixture']);
  assert.equal(requests.at(-1).url, origin + '/v1/models');
  assert.equal(requests.at(-1).apiKey, value);
  assert.equal(requests.at(-1).authorization, undefined);
  const zcodeInstall = { ...anthropic, modelId: 'fixture', apps: ['zcode'] };
  const registry = svc.ctx.registry;
  let writtenBeforeFailure = null;
  const mock = t.mock.method(registry, 'ensureBinding', () => {
    writtenBeforeFailure = fs.readFileSync(zcodeFile, 'utf8');
    throw new Error('fixture-registry-write-failure');
  });
  const hermesBefore = fs.readFileSync(envFile, 'utf8');
  const sibling = svc.ctx.registry.getByReference(reference);
  try {
    const failed = await post('page', '/admin/apps/cloak-pick', zcodeInstall);
    const result = (await failed.json()).results[0];
    assert.match(writtenBeforeFailure || '', /CLOAK_REF_/);
    assert.equal(result.error, 'integration-write-failed');
    assert.equal(result.status, 'skipped');
  } finally {
    mock.mock.restore();
  }
  assert.equal(fs.readFileSync(zcodeFile, 'utf8'), zcodeOriginal);
  assert.equal(fs.readFileSync(envFile, 'utf8'), hermesBefore);
  assert.deepEqual(svc.ctx.registry.getByReference(reference).bindings, sibling.bindings);
  const postModel = (route, headers) => fetch(svc.proxyBaseUrl + route, {
    method: 'POST', headers: { ...headers, 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'fixture', messages: [], max_tokens: 32 }),
  });
  const afterRollback = await postModel('/v1/chat/completions', { authorization: 'Bearer ' + reference });
  assert.equal(afterRollback.status, 200);
  assert.equal((await afterRollback.json()).choices[0].message.content, 'fixture response');
  const retried = await post('page', '/admin/apps/cloak-pick', zcodeInstall);
  const zcodeResult = (await retried.json()).results[0];
  assert.equal(zcodeResult.status, 'inserted');
  const zcodeReference = zcodeResult.reference;
  assert.notEqual(zcodeReference, reference);
  assert.equal(svc.ctx.registry.getByReference(zcodeReference).id, sibling.id);
  const messages = await postModel('/v1/messages', { 'x-api-key': zcodeReference, 'anthropic-version': '2023-06-01' });
  assert.equal(messages.status, 200);
  assert.equal((await messages.json()).content[0].text, 'fixture response');
  assert.equal(requests.at(-1).url, origin + '/v1/messages');
  assert.equal(requests.at(-1).apiKey, value);
  assert.equal(requests.at(-1).anthropicVersion, '2023-06-01');
});

test('only Shield publishes the latest copy and only that capture can configure a destination', async t => {
  const svc = await startTestService({ dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }] });
  t.after(() => svc.close());
  const post = (role, path, body) => scopeFetch(svc, role, 'POST', path, { body: JSON.stringify(body) });
  const raw = 'sk-synthetic-secret-A1234567890123456789';
  const key = await (await post('shield', '/admin/swap', { value: raw, provider: 'generic' })).json();
  const proof = require('node:crypto').createHmac('sha256', raw).update(key.reference).digest('hex');
  const report = role => post(role, '/admin/shield/state', { capturedReference: key.reference, proof });
  assert.equal((await report('page')).status, 403);
  assert.equal((await report('shield')).status, 200);
  const status = async () => (await scopeFetch(svc, 'page', 'GET', '/admin/status')).json();
  const capture = (await status()).shieldCapture;
  assert.equal(capture.reference, key.reference);
  assert.ok(capture.captureId);
  assert.ok(!JSON.stringify(capture).includes(raw));
  await report('shield');
  const next = (await status()).shieldCapture;
  const bind = captureId => post('page', '/admin/swap', { captureId, upstreamUrl: 'https://river.example/v1' });
  assert.equal((await bind(capture.captureId)).status, 409);
  const result = await (await bind(next.captureId)).json();
  assert.equal(result.id, key.id);
  assert.ok(result.saveProof);
  assert.equal((await post('page', '/admin/apps/models', {
    captureId: next.captureId, upstreamUrl: 'https://other.example/v1', protocol: 'openai',
  })).status, 409);
  const badProof = await post('shield', '/admin/shield/state', { capturedReference: key.reference, proof: 'wrong' });
  assert.equal(badProof.status, 409);
  const newer = await (await post('shield', '/admin/swap', { value: raw + 'B', provider: 'generic' })).json();
  await post('shield', '/admin/shield/state', { capturedReference: newer.reference,
    proof: require('node:crypto').createHmac('sha256', raw + 'B').update(newer.reference).digest('hex') });
  assert.equal((await status()).shieldCapture.id, newer.id);
  assert.equal((await bind(next.captureId)).status, 409);
  const { credentials } = await (await scopeFetch(svc, 'page', 'GET', '/admin/credentials')).json();
  assert.ok(credentials.find(c => c.id === newer.id).copyOrder > credentials.find(c => c.id === key.id).copyOrder);
  assert.ok(!JSON.stringify(result).includes(raw));
});

for (const mode of ['inline', 'isolated']) test(mode + ' Shield publishes a fresh and repeated OpenRouter copy to the dashboard', async t => {
  const { FakeHelper } = require('../helpers/fakeHelper');
  const { Shield } = require('../../src/shield/shield');
  const { ShieldVault } = require('../../src/shield/vault');
  const svc = await startTestService();
  t.after(() => svc.close());
  const helper = new FakeHelper();
  const fs = require('node:fs');
  const path = require('node:path');
  const dataDir = mode === 'isolated' ? require('../helpers/servers').makeTempDir() : svc.dataDir;
  fs.writeFileSync(path.join(dataDir, 'mode.json'), JSON.stringify({ mode, serviceUrl: svc.baseUrl }));
  if (mode === 'isolated') {
    const gates = path.join(svc.dataDir, 'gates', 'shield-token.json');
    fs.copyFileSync(gates, path.join(dataDir, 'shield-token.json'));
  }
  const vault = new ShieldVault(dataDir);
  assert.equal(vault.mode, mode);
  const events = [];
  const shield = new Shield({ helper, vault, dataDir,
    logger: { event: name => events.push(name), security() {} },
    options: { brokerPort: 0, commandPollMs: 3600000 } });
  shield.start();
  t.after(() => shield.stop());
  let previous;
  for (let i = 0; i < 2; i++) {
    helper.copy('sk-or-v1-' + 'b'.repeat(64));
    for (let n = 0; n < 200 && events.filter(e => e === 'shield-swapped').length <= i; n++)
      await new Promise(resolve => setTimeout(resolve, 10));
    await shield.captureReport;
    const status = await (await scopeFetch(svc, 'page', 'GET', '/admin/status')).json();
    assert.ok(status.shieldCapture, events.join(','));
    assert.equal(status.shieldCapture.reference, helper.clipboard);
    assert.notEqual(status.shieldCapture.captureId, previous);
    previous = status.shieldCapture.captureId;
  }
});
