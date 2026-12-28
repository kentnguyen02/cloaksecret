'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { Readable } = require('node:stream');
const { makeTempDir, startTestService, adminFetch } = require('../helpers/servers');

test('first call labels expire independently for agents sharing the same secret', async t => {
  const root = makeTempDir('first-call-');
  const hermes = path.join(root, 'AppData', 'Local', 'hermes');
  const zcode = path.join(root, '.zcode', 'v2');
  for (const dir of [hermes, zcode]) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(hermes, '.env'), '');
  fs.writeFileSync(path.join(hermes, 'config.yaml'), 'model: keep\n');
  fs.writeFileSync(path.join(zcode, 'provider_config.json'), JSON.stringify({
    schemaVersion: 1, config: { providerOrder: [], providerConfigRules: { providerRules: [] } },
  }));
  let fail = true;
  const svc = await startTestService({
    appScanRoots: [root],
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    upstreamDial: async () => {
      const body = fail ? { error: { message: 'quota' } } : { choices: [{ message: { content: 'ok' } }] };
      const res = Readable.from([Buffer.from(JSON.stringify(body))]);
      res.statusCode = 200;
      res.headers = { 'content-type': 'application/json' };
      return res;
    },
  });
  t.after(() => svc.close());
  const install = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', { body: JSON.stringify({
    apps: ['hermes', 'zcode'], name: 'river', protocol: 'openai',
    value: 'sk-or-v1-' + '8'.repeat(64), upstreamUrl: 'https://openrouter.ai/api/v1',
  }) });
  assert.equal((await install.json()).success, 2);
  const scan = async () => (await adminFetch(svc, 'GET', '/admin/apps/scan')).json();
  const start = await scan();
  assert.deepEqual(start.firstCalls, {});
  const [a, b] = ['hermes', 'zcode'].map(id => start.apps.find(app => app.id === id).configs.flatMap(c => c.keys)[0]);
  assert.equal(a.credentialId, b.credentialId);
  async function call(key) {
    const res = await fetch(svc.proxyBaseUrl + '/api/v1/chat/completions', {
      method: 'POST', headers: { authorization: 'Bearer ' + key.reference, 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'fixture', messages: [] }),
    });
    await res.text();
    assert.equal(res.status, 200);
    return scan();
  }
  const first = await call(a);
  assert.deepEqual(first.firstCalls, { [a.bindingId]: 'failed' });
  assert.deepEqual(first.connectedBindings, {});
  fail = false;
  const second = await call(b);
  assert.deepEqual(second.firstCalls, { [a.bindingId]: 'failed', [b.bindingId]: 'succeeded' });
  assert.deepEqual(Object.keys(second.connectedBindings), [b.bindingId]);
  const retried = await call(a);
  assert.equal(retried.firstCalls[a.bindingId], 'done');
  assert.ok(retried.connectedBindings[a.bindingId]);
  fail = true;
  const last = await call(b);
  assert.equal(last.firstCalls[b.bindingId], 'done');
  assert.deepEqual(last.connectedBindings, retried.connectedBindings);
});