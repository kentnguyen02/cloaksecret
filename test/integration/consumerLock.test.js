'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { startTestService, adminCreate, scopeFetch, readProviderSpool } = require('../helpers/servers');
const key = require('../fixtures/secrets').SYNTH_OPENAI;

test('consumer lock persists and isolates bindings, late approvals and new profiles', async t => {
  let svc = await startTestService({ appScanRoots: [] });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, key, { referenceTag: 'openai' });
  const bind = (appId, digit) => svc.ctx.registry.ensureBinding(cred.id, 'binding_' + digit.repeat(32), { metadata: { appId } });
  const a = bind('hermes', '1'), b = bind('opencode', '2');
  const post = (action, scope = 'page') => scopeFetch(svc, scope, 'POST', '/admin/consumer-locks/hermes/' + action);
  const status = async () => (await (await scopeFetch(svc, 'page', 'GET', '/admin/consumer-locks')).json()).locked;
  const dial = (ref, extra = {}) => fetch(svc.baseUrl + '/proxy/v1/chat/completions', {
    method: 'POST', headers: { authorization: 'Bearer ' + ref, 'content-type': 'application/json', ...extra },
    body: JSON.stringify({ model: 'x', messages: [] }),
  }).then(r => r.status);
  const command = async () => (await (await scopeFetch(svc,'shield','GET','/admin/shield/command')).json()).command;
  const ack = (cmd, granted, scope = 'shield') => scopeFetch(svc, scope, 'POST', '/admin/confirm/ack',
    { body: JSON.stringify({ reqId: cmd.reqId, granted }) });
  assert.equal(await dial(a), 200);
  assert.equal((await post('lock', 'mcp')).status, 403);
  assert.equal((await post('lock')).status, 200);
  assert.deepEqual(await status(), ['hermes']);
  assert.deepEqual((await (await scopeFetch(svc, 'page', 'GET', '/admin/apps/scan')).json()).lockedConsumers, ['hermes']);
  assert.equal((await scopeFetch(svc, 'page', 'POST', '/admin/credentials/' + cred.id + '/reveal', { body: '{}' })).status, 423);
  const raw = 'sk-test-only-local-fixture-01ABC123456789';
  const rawCred = await adminCreate(svc, raw);
  svc.ctx.registry.setUpstream(rawCred.id, { baseUrl: 'https://fixture.invalid', host: 'fixture.invalid' });
  svc.ctx.registry.ensureBinding(rawCred.id, 'binding_' + '4'.repeat(32), { metadata: { appId: 'hermes' } });
  const before = readProviderSpool(svc.dataDir).length;
  for (const ref of [a, bind('hermes','3'), raw, cred.reference]) assert.equal(await dial(ref), 423);
  assert.equal(await dial(b, { 'x-api-key': a }), 423);
  assert.equal(readProviderSpool(svc.dataDir).length, before);
  assert.equal(await dial(b), 200);
  const dataDir = svc.dataDir;
  await svc.close();
  svc = await startTestService({ dataDir });
  assert.equal(await dial(a), 423);
  assert.equal(await dial(b), 200);
  await command();
  assert.equal((await post('unlock')).status, 202);
  const first = await command();
  const other = action => scopeFetch(svc, 'page', 'POST', '/admin/consumer-locks/opencode/' + action);
  assert.equal((await other('lock')).status, 200);
  assert.equal((await other('unlock')).status, 202);
  assert.match(first.label, /hermes/i);
  assert.equal((await ack(first, true, 'page')).status, 403);
  await post('lock');
  await ack(first, true);
  const second = await command();
  assert.match(second.label, /opencode/i);
  await ack(second, true);
  assert.equal(await dial(b), 200);
  assert.equal(await dial(a), 423);
  await post('unlock');
  await ack(await command(), false);
  assert.equal(await dial(a), 423);
  await post('unlock');
  await ack(await command(), true);
  assert.deepEqual(await status(), []);
  assert.equal(await dial(a), 200);
  assert.equal(await dial(b), 200);
});

test('locking leaves an already dispatched call alone', { timeout: 10000 }, async t => {
  const entered = Promise.withResolvers(), release = Promise.withResolvers();
  const svc = await startTestService({ upstreamDial: async () => {
    entered.resolve();
    await release.promise;
    const stream = require('node:stream').Readable.from([Buffer.from('{}')]);
    return Object.assign(stream, { statusCode: 200, headers: { 'content-type': 'application/json' } });
  } });
  t.after(() => { release.resolve(); return svc.close(); });
  const cred = await adminCreate(svc, key);
  const ref = svc.ctx.registry.ensureBinding(cred.id, 'binding_' + '5'.repeat(32), { metadata: { appId: 'hermes' } });
  const send = () => fetch(svc.baseUrl + '/proxy/v1/chat/completions', {
    method: 'POST', headers: { authorization: 'Bearer ' + ref, 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'x', messages: [] }),
  });
  const running = send();
  await entered.promise;
  assert.equal((await scopeFetch(svc, 'page', 'POST', '/admin/consumer-locks/hermes/lock')).status, 200);
  release.resolve();
  assert.equal((await running).status, 200);
  assert.equal((await send()).status, 423);
});

test('two lock stores preserve and observe each other’s writes', () => {
  const dir = require('../helpers/servers').makeTempDir();
  const { consumerLock } = require('../../src/cloak-core/consumerLock');
  const a = consumerLock(dir), b = consumerLock(dir);
  a.set('hermes', true);
  b.set('opencode', true);
  assert.deepEqual(consumerLock(dir).list().sort(), ['hermes', 'opencode']);
  assert.equal(a.has('opencode'), true);
  a.set('hermes', false);
  assert.deepEqual(b.list(), ['opencode']);
});

test('failed unlock persistence keeps the same pending confirmation retryable', () => {
  const c = require('../../src/service/shield/approvals').createApprovals(() => {}, () => {});
  const id = c.issue('consumer-unlock', { appId: 'hermes' }, 'test', 'page', 'hermes');
  assert.throws(() => c.answer(id, true, null, () => { throw Error('disk'); }), /disk/);
  assert.ok(c.isPending('hermes', 'consumer-unlock'));
  let saved = 0;
  const save = () => saved++;
  assert.equal(c.answer(id, true, null, save), 'consumer-unlock');
  assert.equal(c.answer(id, true, null, save), null);
  assert.equal(saved, 1);
});
