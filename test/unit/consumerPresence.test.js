'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { scanApps } = require('../../src/cloak-core/appInventory');

test('consumer presence: desktop residue, portable executable and configured CLI', t => {
  const root = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'consumer-presence-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const scan = () => scanApps({ referenceToRecord: new Map(), valuesToReference: new Map() }, { roots: [root], keyIdSecret: Buffer.alloc(32, 1) }).apps;
  const dir = path.join(root, '.gemini', 'antigravity');
  fs.mkdirSync(dir, { recursive: true });
  fs.mkdirSync(path.join(root, '.zcode'));
  fs.mkdirSync(path.join(root, '.codex'));
  assert.equal(scan().some(a => ['zcode', 'codex'].includes(a.id)), false);
  fs.mkdirSync(path.join(root, '.local', 'bin'), { recursive: true });
  fs.writeFileSync(path.join(root, '.local', 'bin', 'codex'), '');
  assert.ok(scan().some(a => a.id === 'codex'));
  fs.mkdirSync(path.join(root, '.config', 'opencode'), { recursive: true });
  fs.writeFileSync(path.join(root, '.config', 'opencode', 'opencode.json'), '{"provider":{"local":{"options":{"baseURL":"https://example.org/v1","apiKey":""}}}}');
  assert.equal(scan().some(a => a.id === 'antigravity'), false);
  fs.writeFileSync(path.join(dir, 'Antigravity.exe'), '');
  const apps = scan();
  assert.equal(apps.find(a => a.id === 'antigravity').accountOnly, true);
  assert.equal(apps.find(a => a.id === 'opencode').capabilities.custom, true);
  fs.unlinkSync(path.join(dir, 'Antigravity.exe'));
  assert.equal(scan().some(a => a.id === 'antigravity'), false);
});

test('override plan preserves other providers, rejects conflicting fields and detects edits', () => {
  const { plan } = require('../../src/cloak-core/openCodeOverride');
  const proxy = 'http://localhost/proxy/api/v1';
  for (const text of ['{}', '{ "provider": {} }', '{"provider":{"openrouter":{"name":"Router"}}}',
    '{"provider":{"openrouter":{"options":{"headers":{}}},"other":{}}}']) {
    const edit = plan(text, 'openrouter', proxy);
    assert.equal(plan(edit.next, 'openrouter', proxy, edit).next, text);
    assert.throws(() => plan(edit.next.replace('localhost', 'changed'), 'openrouter', proxy, edit));
  }
  assert.throws(() => plan('{"provider":{"openrouter":{"options":{"baseURL":"https://example.org"}}}}', 'openrouter', proxy));
  assert.throws(() => plan('{"provider":{},"provider":{}}', 'openrouter', proxy));
});

test('caller attribution: only an exact unique executable and process incarnation identify an app', () => {
  const { attributeConsumer } = require('../../src/service/callerAttribution');
  const apps = [
    { id: 'opencode', name: 'OpenCode', root: 'C:/Users/Test', bins: ['opencode'] },
    { id: 'hermes', name: 'Hermes', root: 'C:/Users/Test', bins: ['hermes'] },
  ];
  const fact = { pid: 23, socketPid: 23, image: 'C:/Users/Test/.local/bin/opencode.exe', startedAt: 100, observedAt: 200 };
  assert.deepEqual(attributeConsumer(fact, apps), { state: 'verified', appId: 'opencode', appName: 'OpenCode', evidence: 'direct-socket-executable' });
  assert.equal(attributeConsumer({ ...fact, image: 'C:/Elsewhere/opencode.exe' }, apps).state, 'unknown');
  assert.equal(attributeConsumer({ ...fact, image: 'C:/Users/Test/.local/bin/node.exe' }, apps).reason, 'shared-runtime');
  assert.equal(attributeConsumer({ ...fact, socketPid: 24 }, apps).reason, 'socket-owner-changed');
  assert.equal(attributeConsumer({ ...fact, startedAt: 201 }, apps).reason, 'process-changed');
  assert.equal(attributeConsumer(fact, []).state, 'unknown');
  assert.equal(attributeConsumer(fact, [...apps, { ...apps[0], id: 'another-app' }]).reason, 'ambiguous-executable');
});

test('caller attribution: late reads stay tied to the captured socket and reject PID reuse', async () => {
  const { createCallerAttribution } = require('../../src/service/callerAttribution');
  const socket = { remoteAddress: '127.0.0.1', remotePort: 30001, localAddress: '127.0.0.1', localPort: 30002 };
  const apps = [{ id: 'opencode', name: 'OpenCode', root: 'C:/Users/Test', bins: ['opencode'] }];
  let calls = 0;
  const capture = createCallerAttribution({ now: () => 200,
    readOwner: async tuple => { assert.equal(tuple.remotePort, 30001); return ++calls === 1 ? 23 : 24; },
    readProcess: async () => ({ image: 'C:/Users/Test/.local/bin/opencode.exe', startedAt: 100 }),
  });
  assert.equal((await capture(socket, apps)).reason, 'socket-owner-changed');
  const reused = createCallerAttribution({ now: () => 200, readOwner: async () => 23,
    readProcess: async () => ({ image: 'C:/Users/Test/.local/bin/opencode.exe', startedAt: 250 }),
  });
  assert.equal((await reused(socket, apps)).reason, 'process-changed');
});

test('Windows CLI in the app bin directory is recognized only for the exact executable', () => {
  const { attributeConsumer } = require('../../src/service/callerAttribution');
  const apps = [{ id:'hermes', name:'Hermes', root:'C:/Users/Test', bins:['hermes'] }];
  const fact = {pid:21, socketPid:21, startedAt:1, observedAt:2, image:'C:/Users/Test/AppData/Local/hermes/bin/hermes.exe'};
  assert.equal(attributeConsumer(fact, apps).appId, 'hermes');
  assert.equal(attributeConsumer({...fact, image:fact.image.replace('hermes.exe','node.exe')}, apps).reason,'shared-runtime');
  assert.equal(attributeConsumer({...fact, image:fact.image.replace('/bin/', '/other/')}, apps).state,'unknown');
});
