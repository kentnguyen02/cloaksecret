'use strict';

// Desktop 2.5.1 offline model from docs/opencode-compatibility-audit.md sections 2 and 3.
// Only the transaction coordinator is production code. No Desktop or filesystem access.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const locks = require('../../src/cloak-core/filelock');

const upstream = 'https://upstream.invalid/v1';
const proxy = 'https://proxy.invalid/v1';
const document = baseURL => ({ providers: { fixture: { settings: { baseURL } } } });
const endpoint = doc => doc.providers?.fixture?.settings?.baseURL;

test('OpenCode Desktop 2.5.1 offline provider and credential transaction', t => {
  const root = path.resolve('virtual-desktop');
  const file = path.join(root, 'opencode.json');
  const original = JSON.stringify({ ...document(upstream), theme: 'keep' }, null, 2);
  const files = new Map([[file, Buffer.from(original)]]);
  t.mock.method(locks, 'withFileLock', (_, run) => run());
  t.mock.method(locks, 'atomicWriteFileSync', (name, bytes) => files.set(name, Buffer.from(bytes)));
  const { integrationPlan, runGroup, beforePublish } = require('../../src/cloak-core/integrationPlan');
  t.mock.method(fs, 'existsSync', name => files.has(name));
  t.mock.method(fs, 'lstatSync', name => ({ isFile: () => files.has(name) }));
  t.mock.method(fs, 'realpathSync', name => name);
  t.mock.method(fs, 'readFileSync', name => files.get(name));
  t.mock.method(fs, 'unlinkSync', name => files.delete(name));

  const previous = { id: 'cred_previous', integrationID: 'fixture', active: true };
  const entries = [previous];
  const calls = [];
  const registry = { get: () => ({ status: 'active', provider: 'fixture' }), ensureBinding: t.mock.fn() };
  const ctx = { dir: root, registry, store: { deriveKey: () => Buffer.alloc(32, 5) } };
  const plan = integrationPlan({ id: 'opencode', root }, {
    file, format: 'json', providerId: 'fixture', context: 'providers.fixture.settings.baseURL',
  }, 'cred_synthetic', upstream);
  plan.action = 'install';
  plan.external = {
    id: 'fixture',
    apply(reference) {
      calls.push('create');
      const payload = { integrationID: 'fixture', value: { type: 'key', key: reference }, activate: false };
      const created = { id: 'cred_new', integrationID: payload.integrationID, value: payload.value, active: payload.activate };
      entries.push(created);
      calls.push('activate');
      previous.active = false;
      created.active = true;
      return true;
    },
    verify(reference) {
      const current = entries.find(row => row.active);
      if (current?.value?.type !== 'key' || current.value.key !== reference) return false;
      if (endpoint(JSON.parse(files.get(file))) !== proxy) return false;
      calls.push('verify');
      return false; // Simulate a failed reload check after both changes.
    },
    owned(reference) {
      const current = entries.find(row => row.active);
      return current?.id === 'cred_new' && current.value.key === reference;
    },
    restore() {
      calls.push('reactivate');
      previous.active = true;
      entries[1].active = false;
      calls.push('delete');
      entries.pop();
      return true;
    },
  };

  function install(overlay) {
    const proposed = JSON.parse(files.get(file));
    proposed.providers.fixture.settings.baseURL = proxy;
    const effective = [proposed, overlay].map(endpoint).filter(Boolean).at(-1);
    if (effective !== proxy) return { ok: false, error: 'endpoint-shadowed' };
    return runGroup(ctx, plan, () => {
      calls.push('write');
      const bytes = Buffer.from(JSON.stringify(proposed));
      beforePublish(file, bytes);
      files.set(file, bytes);
      return { ok: true };
    });
  }

  assert.equal(install(document('https://project.invalid/v1')).error, 'endpoint-shadowed');
  assert.deepEqual(calls, []);
  assert.equal(files.get(file).toString(), original);
  const result = install({ theme: 'project' });
  assert.equal(result.ok, false);
  assert.equal(result.rolledBack, true);
  assert.deepEqual(calls, ['write', 'create', 'activate', 'verify', 'reactivate', 'delete']);
  assert.deepEqual(entries, [{ id: 'cred_previous', integrationID: 'fixture', active: true }]);
  assert.deepEqual(files, new Map([[file, Buffer.from(original)]]));
  assert.equal(registry.ensureBinding.mock.callCount(), 0);
});
