'use strict';

// D8 stage 2 (owner plan 2026-12-11): provider-map.json is a stored VIEW of the scan.
// It is regenerated on every scan, never read back, and carries no raw value, no key
// prefix, no key length and no keyId. The scan array stays the source of truth.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { scanApps } = require('../../src/cloak-core/appInventory');
const { SURFACE_FILENAME, sealEntries } = require('../../src/cloak-core/surfaceManifest');

const VAULT = { referenceToRecord: new Map(), valuesToReference: new Map(), upstreamByReference: new Map() };
const SECRET = Buffer.alloc(32, 9);
const SEAL_KEY = Buffer.alloc(32, 7);
const FIXED_MASK = '\u2022\u2022\u2022\u2022\u2022\u2022';

// two synthetic credentials of different value, prefix and length.
const HERMES_KEY = 'Tt9xQ2vLmZ8kR4wP7jN3bF6hC1sD5gY0';
const QODER_KEY = 'sk-ant-api03-SYNTHETIC-mapprobe-0123456789abcdef';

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

// hermes: key in .env, endpoint in config.yaml through key_env (id-linkage).
// qoder: key and baseUrl in the same provider block (co-location).
function fixtureRoot(t) {
  const root = tmp(t, 'provider-map-root-');
  write(root, {
    'AppData/Local/hermes/.env': `HERMES_CUSTOM_RIVER_AI_API_KEY=${HERMES_KEY}\n`,
    'AppData/Local/hermes/config.yaml': 'providers:\n  river-ai:\n    base_url: https://api.riverai.com/v1\n    key_env: HERMES_CUSTOM_RIVER_AI_API_KEY\n',
    '.qoder/settings.json': JSON.stringify({ providers: { 'qoder-custom-abc': { apiKey: QODER_KEY, baseUrl: 'https://api.qoder.example/v1' } } }),
  });
  return root;
}

function scanFixture(root, dataDir) {
  return scanApps(VAULT, { roots: [root], keyIdSecret: SECRET, providerMapDir: dataDir });
}

function mapPath(dataDir) {
  return path.join(dataDir, 'provider-map.json');
}

function readMap(dataDir) {
  return JSON.parse(fs.readFileSync(mapPath(dataDir), 'utf8'));
}

test('schema: version, timestamp and per-app provider rows with the exact field set', (t) => {
  const root = fixtureRoot(t);
  const dataDir = tmp(t, 'provider-map-data-');
  scanFixture(root, dataDir);

  const map = readMap(dataDir);
  assert.deepEqual(Object.keys(map).sort(), ['apps', 'generatedAt', 'schemaVersion']);
  assert.equal(map.schemaVersion, 1);
  assert.ok(!Number.isNaN(Date.parse(map.generatedAt)), 'generatedAt is an ISO timestamp');
  assert.ok(map.apps.length > 0);
  for (const app of map.apps) {
    assert.deepEqual(Object.keys(app).sort(), ['id', 'origin', 'providers', 'tier']);
    assert.equal(typeof app.id, 'string');
    assert.ok(app.origin === 'catalog' || app.origin === 'sweep' || app.origin === 'manifest');
    assert.ok(app.tier === 'builtin' || app.tier === 'custom' || app.tier === 'uncloak');
    assert.ok(Array.isArray(app.providers));
    for (const p of app.providers) {
      assert.deepEqual(Object.keys(p).sort(), ['endpoint', 'mask', 'pairing', 'sources', 'status']);
      assert.equal(p.mask, FIXED_MASK, 'one fixed constant, never derived from the value');
      assert.equal(typeof p.status, 'string');
      assert.ok(p.endpoint === null || /^https?:\/\//.test(p.endpoint));
      assert.ok(p.pairing === null || p.pairing === 'co-location' || p.pairing === 'id-linkage');
      assert.ok(Array.isArray(p.sources) && p.sources.every(s => typeof s === 'string'));
    }
  }
});

test('regeneration: a second scan overwrites the file, it never merges', (t) => {
  const root = fixtureRoot(t);
  const dataDir = tmp(t, 'provider-map-data-');
  scanFixture(root, dataDir);
  const first = readMap(dataDir);
  assert.ok(first.apps.some(a => a.id === 'hermes'), 'the first scan is on disk');

  const empty = tmp(t, 'provider-map-empty-');
  scanFixture(empty, dataDir);
  const second = readMap(dataDir);
  assert.deepEqual(second.apps, [], 'the second scan replaced the first, no hermes row survived');
  assert.equal(second.schemaVersion, 1);
});

test('never read back: a scan does zero readFileSync of provider-map.json', (t) => {
  const root = fixtureRoot(t);
  const dataDir = tmp(t, 'provider-map-data-');
  const realRead = fs.readFileSync;
  const reads = [];
  fs.readFileSync = function patched(p, ...rest) {
    reads.push(String(p));
    return realRead.call(fs, p, ...rest);
  };
  t.after(() => { fs.readFileSync = realRead; });

  scanFixture(root, dataDir);
  scanFixture(root, dataDir);
  assert.ok(fs.existsSync(mapPath(dataDir)), 'sanity: a map was written');
  assert.equal(reads.filter(p => p.endsWith('provider-map.json')).length, 0, 'the map is write-only to the scan');
  assert.ok(reads.some(p => p.endsWith('.env')), 'sanity: the scan did read fixture files through this patch');
});

test('no raw value, no key prefix, no key length and no keyId anywhere in the output', (t) => {
  const root = fixtureRoot(t);
  const dataDir = tmp(t, 'provider-map-data-');
  const scan = scanFixture(root, dataDir);
  const text = fs.readFileSync(mapPath(dataDir), 'utf8');

  for (const secret of [HERMES_KEY, QODER_KEY]) {
    assert.ok(!text.includes(secret), 'no raw value');
    assert.ok(!text.includes(secret.slice(0, 8)), 'no key prefix');
  }
  const keyIds = scan.apps.flatMap(a => a.configs.flatMap(c => c.keys || [])).map(k => k.keyId);
  assert.ok(keyIds.length > 0, 'sanity: the scan produced key rows');
  for (const id of keyIds) assert.ok(!text.includes(id), `no keyId ${id}`);

  // no numeric field can smuggle a key length: every provider leaf is a string, array or null.
  const lengths = [...new Set([HERMES_KEY.length, QODER_KEY.length])];
  const walk = (v) => {
    if (Array.isArray(v)) return v.forEach(walk);
    if (v && typeof v === 'object') return Object.values(v).forEach(walk);
    assert.notEqual(typeof v, 'number', 'a provider entry carries no numbers');
    assert.ok(!lengths.includes(v), 'no value is a key length');
  };
  for (const app of readMap(dataDir).apps) for (const p of app.providers) walk(p);
});

test('parity: every map provider row matches a scan-array key row, and every app matches', (t) => {
  const root = fixtureRoot(t);
  const dataDir = tmp(t, 'provider-map-data-');
  const scan = scanFixture(root, dataDir);
  const map = readMap(dataDir);

  assert.deepEqual(map.apps.map(a => a.id).sort(), scan.apps.map(a => a.id).sort(), 'one map app per scan app');
  for (const appMap of map.apps) {
    const appRow = scan.apps.find(a => a.id === appMap.id);
    const rows = appRow.configs.flatMap(c => c.keys || []);
    assert.equal(appMap.providers.length, rows.length, `every ${appMap.id} key row is in the map`);
    rows.forEach((r, i) => {
      assert.equal(appMap.providers[i].status, r.status);
      assert.equal(appMap.providers[i].endpoint, r.baseUrl || null);
    });
  }
});

test('a failed write leaves the previous file intact and the scan green, named in coverage', (t) => {
  const root = fixtureRoot(t);
  const dataDir = tmp(t, 'provider-map-data-');
  scanFixture(root, dataDir);
  const before = fs.readFileSync(mapPath(dataDir), 'utf8');

  const realWrite = fs.writeFileSync;
  fs.writeFileSync = function patched(p, ...rest) {
    if (String(p).includes('provider-map')) throw new Error('disk full');
    return realWrite.call(fs, p, ...rest);
  };
  t.after(() => { fs.writeFileSync = realWrite; });

  let scan = null;
  assert.doesNotThrow(() => { scan = scanFixture(root, dataDir); }, 'the scan never breaks on a map failure');
  assert.ok(scan.apps.length > 0, 'the scan result is still complete');
  assert.equal(fs.readFileSync(mapPath(dataDir), 'utf8'), before, 'the previous map is byte-for-byte intact');
  assert.ok(scan.coverage.unattributed.some(e => e.reason === 'provider-map-write-failed'),
    'the failed view write is named in coverage, never silent');
});

test('origin: catalog, sweep and manifest rows carry their origin into the map', (t) => {
  const root = tmp(t, 'provider-map-origin-root-');
  write(root, {
    'AppData/Local/hermes/.env': `HERMES_CUSTOM_RIVER_AI_API_KEY=${HERMES_KEY}\n`,
    'AppData/Local/hermes/config.yaml': 'providers:\n  river-ai:\n    base_url: https://api.riverai.com/v1\n    key_env: HERMES_CUSTOM_RIVER_AI_API_KEY\n',
    '.mystery-agent/agent.json': JSON.stringify({ api_key: 'sk-mystery-map-0123456789abcdef', base_url: 'https://api.openai.com/v1' }),
    '.local/share/opencode/auth.json': JSON.stringify({ openai: { type: 'api', key: 'sk-opencode-map-0123456789abcdef' } }),
  });
  const dataDir = tmp(t, 'provider-map-origin-data-');
  const entries = [{ app: 'opencode', path: '.local/share/opencode' }];
  fs.writeFileSync(path.join(dataDir, SURFACE_FILENAME),
    JSON.stringify({ version: 1, entries, seal: sealEntries(entries, SEAL_KEY) }));

  scanApps(VAULT, {
    roots: [root], keyIdSecret: SECRET, providerMapDir: dataDir,
    surfaceManifestDir: dataDir, surfaceSealKey: SEAL_KEY,
  });
  const map = readMap(dataDir);
  assert.equal(map.apps.find(a => a.id === 'hermes').origin, 'catalog');
  assert.equal(map.apps.find(a => a.id === 'ext-mystery-agent').origin, 'sweep');
  assert.equal(map.apps.find(a => a.id === 'opencode').origin, 'manifest');
});

test('hook: the service scan wrapper passes the map directory, so every service scan regenerates it', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'service', 'discovery', 'scanning.js'), 'utf8');
  const options = src.match(/const scanOptions = \{([\s\S]*?)\n    \};/);
  assert.ok(options, 'the scan wrapper defines shared options');
  assert.match(src, /scanAppsCore\(vaultView, scanOptions\)/, 'the synchronous scanner receives shared options');
  assert.match(src, /scanAppsCooperatively\(vaultView, scanOptions/, 'the cooperative scanner receives shared options');
  assert.match(options[1], /providerMapDir:\s*opts\.providerMapDir !== undefined \? opts\.providerMapDir : dir/,
    'service scans pass the map directory to the core scanner');
});
