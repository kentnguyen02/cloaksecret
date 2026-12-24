'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const inventory = require('../../src/cloak-core/appInventory');

const LEGACY_EXPORTS = [
  'takeBackup', 'planProviderRemoval', 'removeProvider', 'fillEmptySlot', 'insertProviderEntry',
  'fileHoldsReference', 'scanApps', 'stripValues', 'rewriteValueToFile', 'rewriteYamlBlocks',
  'rollbackFile', 'sweepRollbackTmps', 'wrapBackup', 'unwrapBackup', 'setBackupKeyProvider',
  'isKeyShaped', 'isProxyUrl', 'scanAppsCooperatively', 'profileRoots', 'ownerProfileRoots',
  'extractEnv', 'sameUrlTarget', 'extractYamlBindings', 'REF_PATTERN', 'readLocalStateKey',
  'resolveEncKey', 'encHomeOf', 'encChromiumDecrypt', 'encChromiumEncrypt', 'encExtract',
  'encWriteProviders', 'encCloakWrite', 'encRollbackFile', 'encKeyCachePath',
  'countBuiltinCatalogue', 'writeProof', 'serviceKeyMetadata', 'writeOpenCodeOverride',
  'writeConsumerOverride', 'configUrlConflict',
];

const VAULT = {
  referenceToRecord: new Map(),
  valuesToReference: new Map(),
  upstreamByReference: new Map(),
};

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-inventory-contract-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const codex = path.join(root, '.codex', 'config.toml');
  fs.mkdirSync(path.dirname(codex), { recursive: true });
  fs.writeFileSync(codex, [
    '[model_providers.synthetic]',
    'name = "Synthetic"',
    'base_url = "https://provider.example/v1"',
    'api_key = "sk-synthetic-contract-key-123456789"',
    '',
  ].join('\n'));
  return root;
}

test('inventory legacy public API retains all 40 exports', () => {
  assert.equal(LEGACY_EXPORTS.length, 40);
  assert.deepEqual(Object.keys(inventory).sort(), [...LEGACY_EXPORTS].sort());
  for (const name of LEGACY_EXPORTS) {
    assert.ok(inventory[name] !== undefined, `${name} remains exported`);
    if (name === 'REF_PATTERN') assert.ok(inventory[name] instanceof RegExp);
    else assert.equal(typeof inventory[name], 'function', `${name} remains callable`);
  }
});

test('inventory synchronous and cooperative scans return the same synthetic findings', async t => {
  const root = fixture(t);
  const options = { roots: [root], keyIdSecret: Buffer.alloc(32, 7) };
  const sync = inventory.scanApps(VAULT, options);
  const cooperative = await inventory.scanAppsCooperatively(VAULT, options, () => true);
  delete sync.generatedAt;
  delete cooperative.generatedAt;
  assert.deepEqual(cooperative, sync);
  assert.ok(sync.apps.some(app => app.id === 'codex'), 'synthetic Codex config is discovered');
  const config = sync.apps.find(app => app.id === 'codex').configs[0];
  assert.equal(config.rel, '.codex/config.toml');
  assert.equal(config.keys[0].context, 'model_providers.synthetic.api_key');
  assert.equal(config.keys[0].kind, 'raw');
});
