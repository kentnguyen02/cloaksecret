'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const source = fs.readFileSync(path.join(__dirname, '../../src/composer/features/vault/actions.js'), 'utf8');
const history = fs.readFileSync(path.join(__dirname, '../../src/composer/features/history/index.js'), 'utf8');

function loadAction(name, next, dependencies) {
  const start = source.indexOf(`  async function ${name}(`);
  const end = source.indexOf(next, start);
  assert.ok(start >= 0 && end > start);
  const historyAction = history.slice(history.indexOf('  function toastHistoryAction('), history.indexOf('  async function openHistoryReceipt('));
  return new Function(...Object.keys(dependencies), historyAction + source.slice(start, end) + `\nreturn ${name};`)(
    ...Object.values(dependencies));
}

function fixture(body) {
  const calls = [];
  let release;
  const pending = new Promise(resolve => { release = resolve; });
  const refresh = () => { calls.push('refresh'); return pending; };
  return {
    calls,
    release,
    dependencies: {
      api: async () => ({ status: 200, body }),
      authHeaders: headers => headers,
      state: { conn: new Map(), fixMsg: new Map() },
      currentAppScan: scan => scan,
      loadCreds: refresh,
      loadMatrix: refresh,
      refreshVaultActionScan: refresh,
      renderMatrix() {},
      renderAppConnect() {},
      updateWarnStrip() {},
      toast: (_message, kind) => calls.push(kind),
    },
  };
}

test('Cloak skips confirmation only for a single app key already in Vault', async () => {
  const calls = [];
  const key = { status: 'raw copy', credentialId: 'fixture', targetId: 'target' };
  const run = loadAction('runCloakAll', '  async function refreshVaultActionScan(', {
    state: { scan: { apps: [{ name: 'ZCode', keys: [key] }] } },
    acFacts: app => app,
    actionTargets: () => ['target'],
    askConfirm: (_text, _accept, cancel) => { calls.push('confirm'); cancel(); },
    runCloakAllRequest: async targets => calls.push(targets),
    toast: () => assert.fail('unexpected error'),
  });
  await run(['target']);
  await run();
  key.status = 'raw';
  await run(['target']);
  assert.deepEqual(calls, [['target'], 'confirm', 'confirm']);
});

test('Vault Cloak shows its result while follow-up refresh is pending', async () => {
  const { calls, release, dependencies } = fixture({ scan: {}, results: [{ status: 'cloaked' }] });
  const run = loadAction('runCloakAllRequest', '  // Global head button:', dependencies);
  const done = run(['test-key']);
  try {
    await Promise.resolve();
    assert.deepEqual([...calls], ['ok', 'refresh']);
  } finally {
    release();
    await done;
  }
});

test('Vault Fix shows its result while follow-up refresh is pending', async () => {
  const { calls, release, dependencies } = fixture({ scan: {}, status: 'cloaked' });
  const run = loadAction('runFix', '  // Global REPAIR (owner-ratified', dependencies);
  const done = run({ file: 'test.json', context: 'provider.test', mask: 'sk-…', keyId: 'test-key' },
    { dataset: { app: 'test' } }, null);
  try {
    await Promise.resolve();
    assert.deepEqual([...calls], ['ok', 'refresh']);
  } finally {
    release();
    await done;
  }
});

test('Vault refresh renders the scan even when credentials could not reload', async () => {
  const existing = [{ id: 'still-known' }];
  const state = { creds: existing };
  const scan = { apps: [{ id: 'test' }] };
  let renders = 0;
  const refresh = loadAction('refreshVaultActionScan', '  async function runCloakAllRequest(', {
    state,
    currentAppScan: value => value,
    loadCreds: async () => false,
    markScanViewsDirty: () => { renders++; },
  });
  await refresh(scan);
  assert.equal(state.scan, scan);
  assert.equal(state.creds, existing);
  assert.equal(renders, 1);
});
