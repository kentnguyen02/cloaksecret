'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const originalKey = '# keep\r\nRIVER_API_KEY=synthetic-key\r\n';
const originalConfig = 'providers:\n  river:\n    key_env: RIVER_API_KEY\n    base_url: https://river.example/v1\n';
const changedKey = 'RIVER_API_KEY=synthetic-reference\r\n';
const changedConfig = originalConfig.replace('https://river.example/v1', 'http://localhost/proxy/v1');

function group(root, scopeRevision) {
  const api = require('../../src/cloak-core/integrationPlan');
  const file = path.join(root, '.hermes', '.env');
  const boundFile = path.join(root, '.hermes', 'config.yaml');
  const ctx = {
    dir: path.join(root, 'state'),
    store: { deriveKey: () => Buffer.alloc(32, 4) },
    registry: { getByReference: () => null },
  };
  const plan = api.integrationPlan({ id: 'hermes', root },
    { file, context: 'RIVER_API_KEY', format: 'env', boundFile, scopeRevision }, 'cred_test', 'https://river.example/v1');
  return { ...api, ctx, plan, file, boundFile };
}

function setup(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-group-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 3 }));
  fs.mkdirSync(path.join(root, 'state'));
  fs.mkdirSync(path.join(root, '.hermes'));
  fs.writeFileSync(path.join(root, '.hermes', '.env'), originalKey);
  fs.writeFileSync(path.join(root, '.hermes', 'config.yaml'), originalConfig);
  return root;
}

function publish(g, file, text) {
  const bytes = Buffer.from(text);
  fs.writeFileSync(file + '.tmp', bytes);
  g.beforePublish(file, bytes);
  fs.renameSync(file + '.tmp', file);
}

function fakeOperation(t, owned = true) {
  return {
    id: 'mock',
    apply: t.mock.fn(() => true),
    verify: t.mock.fn(() => false),
    restore: t.mock.fn(() => true),
    owned: t.mock.fn(() => owned),
  };
}

if (process.argv[2] === '--exit-in-external') {
  const g = group(process.argv[3]);
  g.plan.external = {
    id: 'mock', apply: () => process.exit(74), verify: () => true,
    restore: () => true, owned: () => true,
  };
  g.runGroup(g.ctx, g.plan, () => ({ ok: true }));
  process.exit(75);
}

test('external operation without restore is refused before any mutation', t => {
  const g = group(setup(t));
  const ext = fakeOperation(t);
  delete ext.restore;
  g.plan.external = ext;
  const write = t.mock.fn(() => ({ ok: true }));
  const result = g.runGroup(g.ctx, g.plan, write);
  assert.equal(result.ok, false);
  assert.equal(write.mock.callCount(), 0);
  assert.equal(ext.apply.mock.callCount(), 0);
});

for (const owned of [true, false]) {
  test('external operation verification failure ' + (owned ? 'restores owned changes' : 'preserves foreign changes'), t => {
    const g = group(setup(t));
    const ext = fakeOperation(t, owned);
    g.plan.external = ext;
    const result = g.runGroup(g.ctx, g.plan, () => {
      publish(g, g.file, changedKey);
      return { ok: true };
    });
    assert.equal(result.ok, false);
    assert.equal(ext.apply.mock.callCount(), 1);
    assert.equal(ext.verify.mock.callCount(), 1);
    assert.equal(ext.restore.mock.callCount(), owned ? 1 : 0);
    assert.equal(fs.readFileSync(g.file, 'utf8'), originalKey);
    assert.equal(g.recoverPending(g.ctx), owned ? 0 : 1);
  });
}

test('external operation crash keeps recovery pending when the adapter is absent', t => {
  const root = setup(t);
  const g = group(root);
  const child = spawnSync(process.execPath, [__filename, '--exit-in-external', root],
    { encoding: 'utf8', timeout: 15000 });
  assert.ifError(child.error);
  assert.equal(child.status, 74, child.stderr);
  const pending = () => fs.readdirSync(g.ctx.dir).filter(name => name.endsWith('.pending.enc'));
  assert.equal(pending().length, 1);
  assert.equal(g.recoverPending(g.ctx), 1);
  assert.equal(pending().length, 1);
});

if (process.argv[2] === '--exit-after-rename') {
  const g = group(process.argv[3]);
  g.runGroup(g.ctx, g.plan, () => {
    publish(g, g.file, changedKey);
    process.exit(73);
  });
  return;
}

test('integration plan: scope revoked after scan refuses the group before locking or applying', t => {
  const g = group(setup(t), 'approved');
  g.ctx.scopeRevision = () => 'revoked';
  const open = t.mock.method(fs, 'openSync');
  const apply = t.mock.fn(() => ({ ok: true }));
  const result = g.runGroup(g.ctx, g.plan, apply);
  assert.equal(result.ok, false);
  assert.equal(result.error, 'scope-changed');
  assert.equal(apply.mock.callCount(), 0);
  assert.ok(!open.mock.calls.some(call => String(call.arguments[0]).endsWith('.cloak-lock')));
});

test('integration plan: scope revoked during apply stops publication before rename', t => {
  const g = group(setup(t), 'approved');
  let revision = 'approved';
  g.ctx.scopeRevision = () => revision;
  const rename = t.mock.method(fs, 'renameSync');
  const result = g.runGroup(g.ctx, g.plan, () => {
    revision = 'revoked';
    publish(g, g.file, changedKey);
    return { ok: true };
  });
  assert.equal(revision, 'revoked', 'the initial scope allowed apply to start');
  assert.equal(result.ok, false);
  assert.equal(result.error, 'scope-changed');
  assert.ok(!rename.mock.calls.some(call => call.arguments[1] === g.file));
  assert.equal(fs.readFileSync(g.file, 'utf8'), originalKey);
  assert.equal(fs.readFileSync(g.boundFile, 'utf8'), originalConfig);
});

test('integration plan: a failed group restores both files byte for byte', t => {
  const g = group(setup(t));
  const result = g.runGroup(g.ctx, g.plan, () => {
    publish(g, g.file, changedKey);
    publish(g, g.boundFile, changedConfig);
    return { ok: false, error: 'simulated failure' };
  });
  assert.equal(result.ok, false);
  assert.deepEqual(fs.readFileSync(g.file), Buffer.from(originalKey));
  assert.deepEqual(fs.readFileSync(g.boundFile), Buffer.from(originalConfig));
});

test('integration plan: rollback and recovery preserve an external edit', t => {
  const g = group(setup(t));
  const external = changedKey + '# external edit\r\n';
  const result = g.runGroup(g.ctx, g.plan, () => {
    publish(g, g.file, changedKey);
    publish(g, g.boundFile, changedConfig);
    fs.writeFileSync(g.file, external);
    return { ok: false, error: 'simulated failure' };
  });
  assert.equal(result.ok, false);
  assert.equal(fs.readFileSync(g.file, 'utf8'), external);
  g.recoverPending(g.ctx);
  assert.equal(fs.readFileSync(g.file, 'utf8'), external);
  assert.equal(fs.readFileSync(g.boundFile, 'utf8'), originalConfig);
});

test('integration plan: recovery repairs a process exit between the two renames', t => {
  const root = setup(t);
  const g = group(root);
  const child = spawnSync(process.execPath, [__filename, '--exit-after-rename', root],
    { encoding: 'utf8', timeout: 15000 });
  assert.ifError(child.error);
  assert.equal(child.status, 73, child.stderr);
  assert.equal(fs.readFileSync(g.file, 'utf8'), changedKey);
  assert.equal(fs.readFileSync(g.boundFile, 'utf8'), originalConfig);
  g.recoverPending(g.ctx);
  assert.equal(fs.readFileSync(g.file, 'utf8'), originalKey);
  assert.equal(fs.readFileSync(g.boundFile, 'utf8'), originalConfig);
  fs.writeFileSync(g.file, '# after recovery\n');
  g.recoverPending(g.ctx);
  assert.equal(fs.readFileSync(g.file, 'utf8'), '# after recovery\n');
});

test('integration plan: recovery leaves a committed group intact', t => {
  const g = group(setup(t));
  const result = g.runGroup(g.ctx, g.plan, () => {
    publish(g, g.file, changedKey);
    publish(g, g.boundFile, changedConfig);
    return { ok: true };
  });
  assert.equal(result.ok, true);
  g.recoverPending(g.ctx);
  assert.equal(fs.readFileSync(g.file, 'utf8'), changedKey);
  assert.equal(fs.readFileSync(g.boundFile, 'utf8'), changedConfig);
});

test('integration plan checks the actual binding before writing or restoring any file', t => {
  const g = group(setup(t));
  g.ctx.requestActive = (id, credential) => id === g.plan.bindingId && credential === 'cred_test';
  for (const action of ['install', 'remove']) {
    const result = g.runGroup(g.ctx, { ...g.plan, action }, () => assert.fail('busy slot was written'));
    assert.equal(result.error, 'request-active');
    assert.equal(fs.readFileSync(g.file, 'utf8'), originalKey);
    assert.deepEqual(fs.readdirSync(g.ctx.dir), []);
  }
});
