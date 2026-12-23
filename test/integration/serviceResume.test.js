'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { startTestService, makeTempDir, adminFetch } = require('../helpers/servers');

test('Deep Scan resumes the approved profile after restart and registration changes, never a different profile', async t => {
  const root = makeTempDir(), dataDir = makeTempDir();
  const registration = profile => {
    const file = path.join(profile, '.local/state/opencode/service.json');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, '{}');
    fs.mkdirSync(path.join(profile, '.config/opencode'), { recursive: true });
    fs.writeFileSync(path.join(profile, '.config/opencode/opencode.json'), '{}');
    return file;
  };
  const file = registration(root);
  let svc, calls = 0, mode = 'live';
  const start = async profile => {
    if (svc) await svc.close();
    svc = await startTestService({ dataDir, appScanRoots: [profile] });
  };
  t.after(() => svc?.close());
  const secret = 'sk-' + 'x'.repeat(40);
  t.mock.method(require('../../src/service/serviceDiscovery'), 'scanRegistration', async (item, _, signal, options) => {
    calls++;
    assert.equal(item.file, file);
    if (mode === 'offline') throw Error('service-unavailable');
    const integration = 'example';
    const routes = [{ provider: integration, integration, protocol: 'openai', baseUrl: 'https://vendor.example/v1', host: 'vendor.example' }];
    const auth = { key: { active: 1 }, oauth: { active: 0 }, external: { active: 0 } };
    return { credentials: 'verified', providers: 1, providerDetails: [{ id: integration, integration, auth }],
      routes, slots: mode === 'removed' ? [] : [{ id: 'private-id', integration, routes,
        ...require('../../src/cloak-core/appInventory').serviceKeyMetadata(secret, options.keyIdSecret) }] };
  });
  const scan = async (force = true) => {
    const result = await (await adminFetch(svc, 'GET', '/admin/apps/scan' + (force ? '?force=1' : ''))).json();
    assert.ok(!JSON.stringify(result).includes(secret));
    return result.apps.find(a => a.id === 'opencode').serviceKeys || [];
  };
  await start(root);
  assert.deepEqual(await scan(), []);
  assert.equal(calls, 0);
  const res = await adminFetch(svc, 'POST', '/admin/apps/deep-scan', { body: JSON.stringify({
    appId: 'opencode', approveService: true, rememberService: true,
  }) });
  assert.equal(res.status, 202);
  for (let i = 0; i < 50 && !(await scan()).length; i++) await new Promise(resolve => setTimeout(resolve, 30));
  const [first] = await scan();
  assert.equal(first?.action, 'cloak');
  const memory = fs.readFileSync(path.join(dataDir, 'service-sources.enc'), 'utf8');
  for (const field of [secret, root, 'private-id', first.targetId]) assert.ok(!memory.includes(field));
  await start(root);
  const [restored] = await scan(false);
  assert.equal(restored?.action, 'cloak');
  assert.notEqual(restored.targetId, first.targetId);
  fs.writeFileSync(file, '{"updated":true}');
  assert.equal((await scan())[0]?.action, 'cloak');
  mode = 'offline';
  const [saved] = await scan();
  assert.equal(saved?.status, 'raw');
  assert.equal(saved.action, 'cloak');
  assert.equal(saved.baseUrl, first.baseUrl);
  assert.equal(saved.slotId, first.slotId);
  assert.ok(saved.targetId && saved.targetId !== restored.targetId);
  assert.ok(!JSON.stringify(saved).includes(secret));
  assert.equal((await adminFetch(svc, 'POST', '/admin/apps/cloak-all', {
    body: JSON.stringify({ targets: [saved.targetId] }),
  })).status, 409);
  assert.equal(saved.capabilities.write, false);
  await start(root);
  assert.equal((await scan()).length, 1);
  mode = 'live';
  assert.equal((await scan())[0]?.action, 'cloak');
  mode = 'removed';
  assert.deepEqual(await scan(), []);
  mode = 'offline';
  assert.deepEqual(await scan(), []);
  const other = makeTempDir();
  registration(other);
  const before = calls;
  await start(other);
  assert.deepEqual(await scan(), []);
  assert.equal(calls, before);
});
