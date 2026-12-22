'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { runServicePlan } = require('../../src/cloak-core/integrationPlan');

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'service-plan-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'settings.json');
  fs.writeFileSync(file, '{"other":1}');
  const ctx = { dir, store: { deriveKey: () => Buffer.alloc(32) } };
  let value = 'original';
  const plan = { files: [file], bindingId: 'binding_' + 'a'.repeat(32), credentialId: 'fixture' };
  const adapter = {
    prepare: () => ({ paused: 'paused', final: 'proxy' }),
    wait: async () => {},
    replace: async () => { value = 'reference'; },
    restore: async () => { value = 'original'; },
    commit: () => {},
  };
  return { ctx, plan, adapter, state: () => [value, fs.readFileSync(file,'utf8')] };
}

test('service and endpoint commit together and rollback on failed verification', async t => {
  for (const fail of [false, true]) {
    const f = fixture(t);
    const before = f.state();
    if (fail) f.adapter.wait = async state => { if (state === 'final') throw Error('reload'); };
    const result = await runServicePlan(f.ctx, f.plan, f.adapter);
    assert.equal(result.ok, !fail);
    assert.deepEqual(f.state(), fail ? before : ['reference', 'proxy']);
    assert.deepEqual(fs.readdirSync(f.ctx.dir), ['settings.json']);
  }
});
test('concurrent file changes survive a failed service transaction', async t => {
  const f = fixture(t);
  f.adapter.replace = async () => fs.writeFileSync(f.plan.files[0], 'changed');
  const result = await runServicePlan(f.ctx, f.plan, f.adapter);
  assert.equal(result.ok, false);
  assert.equal(f.state()[1], 'changed');
});
