'use strict';

// D8 stage 5 (owner plan 2026-12-11): the OpenCode end-to-end fixture. The manifest reaches
// .local/share/opencode, the 12-key auth map parses, P2 joins each key to its endpoint
// (opencode.json by shared name, models.json as the catalogue fallback), the big db is named
// and never read, and the provider map reports the actual pairing.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { scanApps } = require('../../src/cloak-core/appInventory');
const { SURFACE_FILENAME, sealEntries } = require('../../src/cloak-core/surfaceManifest');
const S = require('../fixtures/secrets');

const VAULT = { referenceToRecord: new Map(), valuesToReference: new Map(), upstreamByReference: new Map() };
const SECRET = Buffer.alloc(32, 5);
const SEAL_KEY = Buffer.alloc(32, 7);
const STALE_REF = 'CLOAK_REF_OPENAI_0123456789abcdef0123456789abcdef';
const OPENROUTER = 'https://openrouter.ai/api/v1';
const ENDPOINTS = {
  mixrouter: 'https://api.mixrouter.example/v1',
  experiential: 'https://api.experiential.example/v1',
  apiz: 'https://api.apiz.example/v1',
  'intern-ai': 'https://api.intern-ai.example/v1',
};
// 12 providers, 12 distinct synthetic secrets, every key under the field name `key`.
const AUTH = {
  mixrouter: S.SYNTH_OPENAI,
  experiential: S.SYNTH_ANTHROPIC,
  apiz: S.SYNTH_OPENAI.slice(0, -3) + 'GIT',
  'intern-ai': S.SYNTH_JWT,
  openrouter: S.SYNTH_OPENROUTER,
  deepseek: S.SYNTH_OPENAI.slice(0, -3) + 'STR',
  groq: S.SYNTH_OPENAI.slice(0, -3) + 'AWS',
  mistral: S.SYNTH_GENERIC_MSY,
  together: S.SYNTH_GENERIC_LRSK,
  cohere: S.SYNTH_GENERIC_RV,
  xai: S.SYNTH_GENERIC_XPL,
  perplexity: S.SYNTH_GENERIC_FM,
};

function tmp(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function write(root, files) {
  for (const [rel, content] of Object.entries(files)) {
    const p = path.join(root, ...rel.split('/'));
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
  }
}

// The real OpenCode layout, reproduced with synthetic values only: auth.json under the
// manifest dir, opencode.json under the catalog-declared home, the shipped catalogue under
// .cache, and a db over the 512 KB gate.
function fixture(t) {
  const root = tmp(t, 'opencode-surface-root-');
  const dataDir = tmp(t, 'opencode-surface-data-');
  const auth = {};
  for (const [name, key] of Object.entries(AUTH)) auth[name] = { type: 'api', key };
  const provider = {};
  for (const [name, url] of Object.entries(ENDPOINTS)) provider[name] = { options: { baseURL: url } };
  provider.mixrouter.options.apiKey = STALE_REF;
  write(root, {
    '.local/share/opencode/auth.json': JSON.stringify(auth, null, 2),
    '.config/opencode/opencode.json': JSON.stringify({ $schema: 'https://opencode.ai/config.json', provider }, null, 2),
    '.cache/opencode/models.json': JSON.stringify({
      openrouter: { id: 'openrouter', name: 'OpenRouter', api: OPENROUTER, models: {} },
      unused: { id: 'unused', api: 'https://api.unused.example/v1', models: {} },
    }, null, 2),
    '.local/share/opencode/opencode.db': Buffer.alloc(640 * 1024, 0x20),
  });
  const entries = [{ app: 'opencode', path: '.local/share/opencode' }];
  fs.writeFileSync(path.join(dataDir, SURFACE_FILENAME),
    JSON.stringify({ version: 1, entries, seal: sealEntries(entries, SEAL_KEY) }));
  return { root, dataDir };
}

function scanFixture(fix, extra = {}) {
  return scanApps(VAULT, {
    roots: [fix.root], keyIdSecret: SECRET, surfaceManifestDir: fix.dataDir, surfaceSealKey: SEAL_KEY,
    providerMapDir: fix.dataDir, ...extra,
  });
}

function keyRows(scan) {
  return scan.apps.flatMap(a => a.configs).flatMap(c => c.keys || []);
}

function authKeyRows(scan) {
  return keyRows(scan).filter(k => String(k.file).endsWith('auth.json'));
}

function readMap(dataDir) {
  return JSON.parse(fs.readFileSync(path.join(dataDir, 'provider-map.json'), 'utf8'));
}

test('opencode: the flat 12-key auth map is listed', (t) => {
  const scan = scanFixture(fixture(t));
  const rows = authKeyRows(scan);
  assert.equal(rows.length, 12, 'every {name:{type:api,key}} entry is a key row');
  assert.deepEqual(rows.map(r => r.context).sort(), Object.keys(AUTH).map(n => `${n}.key`).sort());
});

test('opencode: an api auth block exposes a vendor key with no recognizable token shape', (t) => {
  const fix = fixture(t);
  const authFile = path.join(fix.root, '.local', 'share', 'opencode', 'auth.json');
  const auth = JSON.parse(fs.readFileSync(authFile, 'utf8'));
  auth.plainvendor = { type: 'api', key: 'plain-token-issued-by-vendor' };
  auth.signedin = { type: 'oauth', access: 'plain-token-issued-by-account', refresh: 'refresh-value' };
  fs.writeFileSync(authFile, JSON.stringify(auth));
  const rows = authKeyRows(scanFixture(fix));
  assert.ok(rows.some(k => k.context === 'plainvendor.key'), 'the auth type proves this is an API key');
  assert.equal(rows.some(k => k.context.startsWith('signedin.')), false, 'account tokens stay excluded');
});

test('opencode: type api outside its auth map does not add an unrelated key', (t) => {
  const fix = fixture(t);
  const configFile = path.join(fix.root, '.config', 'opencode', 'opencode.json');
  const config = JSON.parse(fs.readFileSync(configFile, 'utf8'));
  config.unrelated = { type: 'api', key: 'plain-token-issued-by-vendor' };
  fs.writeFileSync(configFile, JSON.stringify(config));
  assert.equal(keyRows(scanFixture(fix)).some(k => k.context === 'unrelated.key'), false);
});

test('opencode: one app is one row, config dir and enrolled dir merged', (t) => {
  const scan = scanFixture(fixture(t));
  const rows = scan.apps.filter(a => a.id === 'opencode' || a.id.startsWith('opencode-'));
  assert.equal(rows.length, 1, `one opencode row, got ${rows.map(r => r.id).join(', ')}`);
  const keys = rows[0].configs.flatMap(c => c.keys || []);
  assert.ok(keys.some(k => String(k.file).endsWith('auth.json')), 'the auth store keys stay');
  assert.ok(keys.some(k => String(k.file).endsWith('opencode.json')), 'the config keys stay');
});

test('opencode: each config-declared provider key joins its opencode.json endpoint', (t) => {
  const scan = scanFixture(fixture(t));
  const rows = authKeyRows(scan);
  for (const [name, url] of Object.entries(ENDPOINTS)) {
    const r = rows.find(x => x.context === `${name}.key`);
    assert.ok(r, `${name} key row exists`);
    assert.equal(r.baseUrl, url, `${name} carries the config endpoint`);
    assert.equal(r.pairing, 'id-linkage', `${name} is joined by name`);
    assert.ok(r.sources.includes('.local/share/opencode/auth.json'), `${name} names the key file`);
    assert.ok(r.sources.includes('.config/opencode/opencode.json'), `${name} names the endpoint file`);
  }
});

test('opencode: openrouter joins through the models.json catalogue fallback', (t) => {
  const scan = scanFixture(fixture(t));
  const r = authKeyRows(scan).find(x => x.context === 'openrouter.key');
  assert.ok(r);
  assert.equal(r.baseUrl, OPENROUTER, 'the shipped catalogue answers the undeclared provider');
  assert.equal(r.pairing, 'id-linkage');
  assert.deepEqual(r.sources, ['.local/share/opencode/auth.json'], 'no endpoint file, the key file only');
  assert.equal(r.status, 'raw');
});

test('opencode: catalogue endpoint index is reused and refreshed when the file changes', (t) => {
  const fix = fixture(t);
  const file = path.join(fix.root, '.cache', 'opencode', 'models.json');
  const originalEntries = Object.entries;
  let indexes = 0;
  Object.entries = function (value) {
    if (value && value.openrouter && value.unused) indexes++;
    return originalEntries(value);
  };
  t.after(() => { Object.entries = originalEntries; });
  const endpoint = () => authKeyRows(scanFixture(fix)).find(r => r.context === 'openrouter.key').baseUrl;
  assert.equal(endpoint(), OPENROUTER);
  assert.equal(indexes, 1);
  assert.equal(endpoint(), OPENROUTER);
  assert.equal(indexes, 1, 'unchanged catalogue is indexed once');
  const updated = 'https://new.openrouter.example/v1';
  fs.writeFileSync(file, JSON.stringify({ openrouter: { api: updated }, unused: {} }));
  assert.equal(endpoint(), updated);
  assert.equal(indexes, 2, 'changed catalogue is reindexed');
});

test('opencode: rejected catalogue URLs supply neither a destination nor an SDK', t => {
  const fix = fixture(t);
  const npm = '@ai-sdk/anthropic';
  write(fix.root, { '.cache/opencode/models.json': JSON.stringify({
    experiential: { api: 'https://vendor.example/v1?mode=test', npm },
    apiz: { api: 'https://user:pass@vendor.example/v1', npm },
    'intern-ai': { api: 'https://vendor.example/v1#fragment', npm },
    openrouter: { api: 'https://vendor.example/v1?mode=test', npm },
    unused: { api: 'https://unused.example/v1' },
  }) });
  const rows = authKeyRows(scanFixture(fix, { values: true }));
  for (const id of ['experiential', 'apiz', 'intern-ai', 'openrouter']) {
    const row = rows.find(r => r.context === id + '.key');
    assert.strictEqual(row.baseUrl, ENDPOINTS[id] ?? null, id);
    assert.strictEqual(row.catalogueSdk, undefined, id);
    assert.strictEqual(row.apiProtocol, undefined, id);
  }
});

test('opencode: wrapped catalogue SDK follows the provider id', t => {
  const fix = fixture(t);
  const npm = '@ai-sdk/anthropic';
  write(fix.root, { '.cache/opencode/models.json': JSON.stringify({
    providers: { experiential: { api: ENDPOINTS.experiential, npm } },
  }) });
  const row = authKeyRows(scanFixture(fix, { values: true })).find(r => r.context === 'experiential.key');
  assert.strictEqual(row.catalogueSdk, npm);
  assert.strictEqual(row.apiProtocol, 'anthropic');
});

test('opencode: conflicting catalogue SDKs for one provider cannot select a protocol', t => {
  const fix = fixture(t);
  const entry = { id: 'experiential', api: ENDPOINTS.experiential };
  write(fix.root, { '.cache/opencode/models.json': JSON.stringify([
    { ...entry, npm: '@ai-sdk/anthropic' }, { ...entry, npm: '@ai-sdk/openai-compatible' },
  ]) });
  const row = authKeyRows(scanFixture(fix, { values: true })).find(r => r.context === 'experiential.key');
  assert.strictEqual(row.baseUrl, entry.api);
  assert.strictEqual(row.apiProtocol, undefined);
});

test('opencode: same-size catalogue edits refresh protocol and provider count together', t => {
  const fix = fixture(t);
  const file = path.join(fix.root, '.cache', 'opencode', 'models.json');
  function state(doc, time) {
    fs.writeFileSync(file, JSON.stringify(doc).padEnd(256));
    fs.utimesSync(file, time, time);
    const scan = scanFixture(fix, { values: true });
    const row = authKeyRows(scan).find(r => r.context === 'experiential.key');
    return [fs.statSync(file).size, row.apiProtocol, scan.apps.find(a => a.id === 'opencode').builtinProviders];
  }
  const api = ENDPOINTS.experiential;
  assert.deepEqual(state({ experiential: { api, npm: '@ai-sdk/anthropic' } }, 1700000000), [256, 'anthropic', 1]);
  assert.deepEqual(state({ experiential: { api, npm: '@ai-sdk/openai-compatible' },
    unused: { api: 'https://unused.example/v1' } }, 1700000010), [256, 'openai', 2]);
});

test('opencode: malformed catalogue drops derived routing facts and rebuilds without changing approval', t => {
  const fix = fixture(t);
  const catalogue = path.join(fix.root, '.cache', 'opencode', 'models.json');
  const manifest = path.join(fix.dataDir, SURFACE_FILENAME);
  const approved = fs.readFileSync(manifest, 'utf8');
  const state = () => {
    const scan = scanFixture(fix);
    const rows = authKeyRows(scan);
    return { builtin: scan.apps.find(a => a.id === 'opencode').builtinProviders,
      inherited: rows.find(row => row.context === 'openrouter.key').baseUrl,
      explicit: rows.find(row => row.context === 'experiential.key').baseUrl };
  };
  assert.deepEqual(state(), { builtin: 2, inherited: OPENROUTER, explicit: ENDPOINTS.experiential });
  fs.writeFileSync(catalogue, '{ broken');
  assert.deepEqual(state(), { builtin: null, inherited: null, explicit: ENDPOINTS.experiential });
  const endpoint = 'https://new.openrouter.example/v1';
  fs.writeFileSync(catalogue, JSON.stringify({ openrouter: { api: endpoint } }));
  assert.deepEqual(state(), { builtin: 1, inherited: endpoint, explicit: ENDPOINTS.experiential });
  assert.equal(fs.readFileSync(manifest, 'utf8'), approved);
});

test('opencode: cross-file endpoints carry their writable source into the cloak plan', (t) => {
  const fix = fixture(t);
  const rows = authKeyRows(scanFixture(fix, { values: true }));
  for (const name of Object.keys(ENDPOINTS)) {
    const row = rows.find(k => k.context === `${name}.key`);
    assert.equal(row.boundFile, path.join(fix.root, '.config', 'opencode', 'opencode.json'),
      `${name}: the endpoint must be rewritten in its config file, not auth.json`);
    assert.equal(row.provider, name, `${name}: the provider follows the joined endpoint`);
  }
  assert.equal(rows.find(k => k.context === 'openrouter.key').boundFile, undefined,
    'a shipped catalogue is not a writable endpoint config');
});

test('opencode: the 558 MB-class db is named data-file and never read', (t) => {
  const fix = fixture(t);
  const realRead = fs.readFileSync;
  const reads = [];
  fs.readFileSync = function patched(p, ...rest) { reads.push(String(p)); return realRead.call(fs, p, ...rest); };
  let scan;
  try { scan = scanFixture(fix); } finally { fs.readFileSync = realRead; }

  assert.equal(reads.some(p => p.endsWith('opencode.db')), false, 'the db was never opened');
  const row = scan.apps.find(a => a.configs.some(c => String(c.path).endsWith('auth.json')));
  assert.ok(row);
  assert.ok(row.excluded.some(e => String(e.rel).endsWith('opencode.db') && e.reason === 'data-file'),
    JSON.stringify(row.excluded));
});

test('opencode: the stale CLOAK_REF row stays its own row', (t) => {
  const scan = scanFixture(fixture(t));
  const rows = keyRows(scan);
  const refRows = rows.filter(r => r.mask === STALE_REF);
  assert.equal(refRows.length, 1, 'one row for the stale reference');
  assert.equal(refRows[0].status, 'stale ref');
  assert.equal(refRows[0].context, 'provider.mixrouter.options.apiKey');
  assert.ok(String(refRows[0].file).endsWith('opencode.json'));
  assert.equal(rows.filter(r => r.context === 'mixrouter.key').length, 1, 'the auth key row is not merged with it');
});

test('opencode: provider-map parity, each entry matches its scan row endpoint and pairing', (t) => {
  const fix = fixture(t);
  const scan = scanFixture(fix);
  const map = readMap(fix.dataDir);

  assert.deepEqual(map.apps.map(a => a.id).sort(), scan.apps.map(a => a.id).sort(), 'one map app per scan app');
  for (const appMap of map.apps) {
    const appRow = scan.apps.find(a => a.id === appMap.id);
    const rows = appRow.configs.flatMap(c => c.keys || []);
    assert.equal(appMap.providers.length, rows.length, `every ${appMap.id} key row is in the map`);
    rows.forEach((r, i) => {
      const p = appMap.providers[i];
      assert.equal(p.endpoint, r.baseUrl || null, `${appMap.id}[${i}] endpoint`);
      if (r.pairing) assert.equal(p.pairing, r.pairing, `${appMap.id}[${i}] pairing is the actual join`);
      if (r.sources) assert.deepEqual(p.sources, r.sources, `${appMap.id}[${i}] sources`);
    });
  }
  const openrouterEntry = map.apps.flatMap(a => a.providers).find(p => p.endpoint === OPENROUTER);
  assert.ok(openrouterEntry, 'the catalogue-joined endpoint reached the map');
  assert.equal(openrouterEntry.pairing, 'id-linkage');
});

test('non-LLM secrets remain excluded even in a provider auth map', t => {
  const fix = fixture(t);
  write(fix.root, { '.local/share/opencode/auth.json': JSON.stringify({
    github: { type: 'api', key: S.SYNTH_GITHUB },
    billing: { type: 'api', key: S.SYNTH_STRIPE },
    storage: { type: 'api', key: S.SYNTH_AWS },
  }) });
  assert.equal(authKeyRows(scanFixture(fix)).length, 0);
});

test('active service key collapses only an identical file copy in the same provider and profile', t => {
  const fix = fixture(t);
  const key = AUTH.openrouter;
  const secret = SECRET;
  write(fix.root, { '.local/state/opencode/service.json': '{}' });
  const slot = { integration: 'openrouter', id: 'account-a', routes: [] };
  const view = { credentials: 'verified', slots: [slot], providers: 1 };
  const read = value => {
    Object.assign(slot, require('../../src/cloak-core/appInventory').serviceKeyMetadata(value, secret));
    const result = scanFixture(fix, { discoveryFor: () => view });
    assert.ok(!JSON.stringify(result).includes(value) || value.startsWith('CLOAK_REF_'));
    return result.apps.find(app => app.id === 'opencode');
  };
  const a = read(key);
  assert.equal(a.serviceKeys[0].status, 'raw');
  assert.equal(a.serviceKeys[0].mask, 'sk••••••');
  assert.deepEqual(a.configs.flatMap(c => c.keys.filter(k => k.serviceDuplicate).map(k => k.context)), ['openrouter.key']);
  const b = read('second-private-key');
  assert.equal(b.serviceKeys[0].status, 'raw');
  assert.equal(b.serviceKeys[0].keyId, a.serviceKeys[0].keyId);
  assert.equal(b.configs.some(c => c.keys.some(k => k.serviceDuplicate)), false);
  assert.equal(read('CLOAK_REF_TEST_' + 'a'.repeat(32)).serviceKeys[0].status, 'stale ref');
});

test('service key switches never inherit protection and switching back rechecks the route', t => {
  const fix = fixture(t);
  write(fix.root, { '.local/state/opencode/service.json': '{}' });
  const proxyUrl = 'http://127.0.0.1:32111/proxy';
  const integration = 'openrouter';
  const reference = 'CLOAK_REF_TEST_' + 'f'.repeat(32);
  const vault = { ...VAULT, referenceToRecord: new Map([[reference, { id: 'fixture-id', reference }]]),
    upstreamByReference: new Map([[reference, { baseUrl: OPENROUTER }]]) };
  const read = (value, baseUrl) => {
    const slot = { integration, ...require('../../src/cloak-core/appInventory').serviceKeyMetadata(value, SECRET),
      routes: [{ integration, baseUrl, host: new URL(baseUrl).host }] };
    const view = { credentials: 'verified', providers: 1, providerDetails: [{ id: integration, integration }], slots: [slot] };
    const result = scanApps(vault, { roots: [fix.root], keyIdSecret: SECRET, proxyUrl,
      surfaceManifestDir: fix.dataDir, surfaceSealKey: SEAL_KEY, discoveryFor: () => view });
    return result.apps.find(a => a.id === 'opencode').serviceKeys[0];
  };
  const routed = proxyUrl + new URL(OPENROUTER).pathname;
  const a = read(reference, routed);
  assert.equal(a.status, 'cloaked');
  assert.equal(a.capabilities.reveal, true);
  const b = read('private-key-b', routed);
  assert.equal(b.status, 'mismatch-raw-proxy');
  assert.equal(b.capabilities.reveal, false);
  assert.equal(b.credentialId, undefined);
  assert.equal(read('private-key-c', OPENROUTER).builtinId, integration);
  assert.equal(read(reference, OPENROUTER).status, 'mismatch-ref-url');
  assert.equal(read(reference, routed).status, 'cloaked');
  vault.referenceToRecord.get(reference).disconnected = true;
  assert.equal(read(reference, routed).disconnected, true);
});
