'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const keySetup = fs.readFileSync('src/composer/features/connections/keySetup.js', 'utf8');
const { planProviderRemoval } = require('../../src/cloak-core/appInventory');
test('remove a single standalone env slot, reject drift and duplicates', () => {
  const target = { format:'env', context:'TEST_API_KEY', value:'fixture', status:'raw' };
  const text = 'TEST_API_KEY=fixture\r\nOTHER_KEY=fixture\r\n';
  assert.equal(planProviderRemoval(text,target),'OTHER_KEY=fixture\r\n');
  for (const bad of [text+text,text.replace('fixture','changed')]) assert.throws(()=>planProviderRemoval(bad,target));
  assert.throws(()=>planProviderRemoval(text,{...target,boundFile:'config.yaml'}));
});
test('unassigned pages clamp after filtering', () => {
  const unassigned = fs.readFileSync('src/composer/features/unassigned/index.js', 'utf8');
  const part = unassigned.match(/function keyPage\([\s\S]*?\n  }/);
  assert.ok(part);
  const page = Function('return '+part[0])();
  assert.deepEqual(page(98,10,11),{index:9,start:90,end:98});
  assert.deepEqual(page(0,50,4),{index:0,start:0,end:0});
});
test('missing endpoint editor remains owned through refresh and confirms in a modal', () => {
  const actions = fs.readFileSync('src/composer/features/vault/actions.js', 'utf8');
  assert.ok(actions.includes("beginActionEditor(row, td, 'fix')"));
  assert.ok(keySetup.includes('dlg.showModal()'));
});
test('OpenCode permission failures have a distinct safe reason', async () => {
  const { discoverService } = require('../../src/service/serviceDiscovery');
  await assert.rejects(discoverService({pid:42,version:'2.5.1',url:'http://127.0.0.1:32101',password:'fake'},
    {localListener:async ()=>'opencode.exe'}, null,async()=>new Response('private',{status:403})),/^Error: service-permission$/);
});

test('service errors preserve safe diagnostics and readable file results', async t => {
  const { createDeepScan } = require('../../src/service/deepScan');
  const { approvedDeepFile } = require('../../src/cloak-core/agentDiscovery');
  const path = require('node:path');
  const root = fs.mkdtempSync(path.join(require('node:os').tmpdir(),'scan-'));
  const file = path.join(root,'fixture.json');
  fs.writeFileSync(file,'{}');
  t.after(() => { fs.unlinkSync(file); fs.rmdirSync(root); });
  const {promise, resolve} = Promise.withResolvers();
  const scan = createDeepScan({
    inspectService: async () => { throw new Error('service-owner'); },
    inspect: () => ({parseOk:true}), scopeRevision:()=>1,
    onUpdate: job => { if (job.status !== 'running') resolve(job); }, onComplete() {},
  });
  t.after(()=>scan.close());
  scan.start('desktop',[{...approvedDeepFile(file,root,true),file,scope:root,reason:'missing-endpoint',format:'json'}],1,{});
  const job = await promise;
  assert.equal(job.error,'service-owner');
  assert.equal(job.errorReason, 'Open Desktop under your account, then rescan to confirm its local process.');
  assert.equal(job.status,'completed');
  assert.ok(scan.currentApprovals(1).get('desktop').has(file));
});

test('Deep Scan rejects a changed scope and a replaced source without dropping another app', async t => {
  const { createDeepScan } = require('../../src/service/deepScan');
  const { approvedDeepFile } = require('../../src/cloak-core/agentDiscovery');
  const path = require('node:path');
  const root = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'scope-'));
  const files = ['hermes', 'zcode'].map(name => path.join(root, name + '.json'));
  for (const file of files) fs.writeFileSync(file, '{}');
  t.after(() => { for (const file of files) fs.unlinkSync(file); fs.rmdirSync(root); });
  let scope = 1, finish;
  const scan = createDeepScan({
    inspect: () => ({ parseOk: true }), scopeRevision: () => scope,
    onUpdate(job) { if (job.status !== 'running') finish(job); }, onComplete() {},
  });
  t.after(() => scan.close());
  function run(app, file) {
    const item = { ...approvedDeepFile(file, root, true), file, scope: root, reason: 'missing-endpoint', format: 'json' };
    return new Promise(resolve => { finish = resolve; scan.start(app, [item], scope); });
  }
  assert.equal((await run('hermes', files[0])).status, 'completed');
  const replaced = run('zcode', files[1]);
  fs.writeFileSync(files[1], '{"schemaVersion":2}');
  assert.equal((await replaced).error, 'config-changed');
  assert.ok(scan.approvals.get('hermes').has(files[0]));
  assert.equal(scan.approvals.has('zcode'), false);
  const revoked = run('zcode', files[1]);
  scope++;
  assert.equal((await revoked).error, 'scope-changed');
  assert.equal(scan.approvals.size, 0);
});
