'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { startTestService, scopeFetch } = require('../helpers/servers');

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
