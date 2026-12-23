'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { discoverApps } = require('../../src/cloak-core/agentDiscovery');
const { writeProof } = require('../../src/cloak-core/appInventory');

test('discovery does not read an unapproved consumer config', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-unapproved-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, '.unknown-agent');
  const config = path.join(dir, 'config.json');
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(dir, 'unknown-agent.exe'), '');
  fs.writeFileSync(config, JSON.stringify({ provider: { options: { apiKey: 'sk-test-12345678901234567890', baseURL: 'https://example.com/v1' } } }));
  const original = fs.readFileSync;
  let reads = 0;
  fs.readFileSync = function (file, ...args) {
    if (String(file) === config) reads++;
    return original.call(this, file, ...args);
  };
  const unrelated = path.join(root, '.pictures');
  fs.mkdirSync(unrelated);
  fs.writeFileSync(path.join(unrelated, 'config.json'), '{"theme":"dark"}');
  let rows;
  try {
    rows = discoverApps([root], { writeProof });
  } finally {
    fs.readFileSync = original;
  }
  assert.equal(reads, 0, 'unapproved config content must not be read');
  const found = rows.find(row => row.dir === dir);
  assert.ok(found, 'a recognizable consumer is discovered');
  assert.equal(found.record.state, 'detected');
  assert.equal(found.needsApproval, true);
  assert.deepEqual(found.configs, []);
  assert.equal(found.pickable, false);
  assert.ok(!rows.some(row => row.dir === unrelated), 'ordinary folders are not consumers');
});

test('scanApps exposes metadata-only discovered consumer', t => {
  const { scanApps } = require('../../src/cloak-core/appInventory');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-pending-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, '.acmecode');
  const config = path.join(dir, 'settings.json');
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(dir, 'acmecode.exe'), '');
  fs.writeFileSync(config, '{"provider":{"apiKey":"sk-test-12345678901234567890","baseUrl":"https://example.com/v1"}}');
  const original = fs.readFileSync;
  let reads = 0;
  fs.readFileSync = function (file, ...args) {
    if (String(file) === config) reads++;
    return original.call(this, file, ...args);
  };
  let result;
  try {
    result = scanApps({ referenceToRecord: new Map(), valuesToReference: new Map() },
      { roots: [root], keyIdSecret: Buffer.alloc(32, 1) });
  } finally {
    fs.readFileSync = original;
  }
  const app = result.apps.find(item => item.id === 'ext-acmecode');
  assert.ok(app);
  assert.equal(reads, 0);
  assert.equal(app.needsApproval, true);
  assert.equal(app.state, 'detected');
  assert.equal(app.pickable, false);
  assert.deepEqual(app.configs, []);
});

test('approved consumer config remains readable', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-approved-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, '.approved-agent');
  const config = path.join(dir, 'config.json');
  fs.mkdirSync(dir);
  fs.writeFileSync(config, JSON.stringify({ provider: { options: { apiKey: 'sk-test-12345678901234567890', baseURL: 'https://example.com/v1' } } }));
  const rows = discoverApps([root], { writeProof, extraEntries: [{
    id: 'approved-agent', name: 'Approved agent', dir, provenance: 'owner',
    write: 'supported', pickable: true, multiProvider: true,
    overrideLayout: { kind: 'inline-json', keyFile: 'config.json', endpointFile: 'config.json', catalogue: 'models.json' },
  }] });
  assert.ok(rows.some(row => row.id === 'approved-agent'));
});

test('known consumer reads declared config and reports an undeclared sibling without opening it', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-catalog-scope-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, '.codex');
  fs.mkdirSync(dir);
  const config = path.join(dir, 'config.toml');
  const sibling = path.join(dir, 'other.json');
  fs.writeFileSync(config, 'model_provider = "river"\n[model_providers.river]\nbase_url = "https://api.river.example/v1"\napi_key = "sk-test-12345678901234567890"\n');
  fs.writeFileSync(sibling, '{"private":"unrelated data"}');
  const opened = new Set();
  const originalRead = fs.readFileSync;
  t.mock.method(fs, 'readFileSync', function (file, ...args) {
    opened.add(String(file));
    return originalRead.call(this, file, ...args);
  });
  const sink = { skipped: [] };
  const rows = discoverApps([root], { writeProof, sink });
  assert.ok(rows.some(row => row.id === 'codex'));
  assert.ok(opened.has(config), 'the declared file supplies discovery evidence');
  assert.ok(!opened.has(sibling), 'an undeclared sibling must never be opened for evidence');
  assert.ok(sink.skipped.some(item => item.path === sibling && item.reason === 'not-declared-sibling'));
});
