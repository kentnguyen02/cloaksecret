'use strict';

// D8 stage 4 (owner plan 2026-12-11): bounded reach integration. A manifest entry adds
// candidate FILES under the exact enrolled dir only; every content filter still runs
// afterwards (format gate, size gate, probe cap, candidate cap, F4 junction guard,
// InstantForget gate, detector grammar, coverage sink). SKIP_DIRS is unchanged.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { scanApps } = require('../../src/cloak-core/appInventory');
const { discoverApps } = require('../../src/cloak-core/agentDiscovery');
const { SURFACE_FILENAME, sealEntries, enrollSurface, revokeSurface } = require('../../src/cloak-core/surfaceManifest');
const { createHistoryStore } = require('../../src/cloak-core/history');

const VAULT = { referenceToRecord: new Map(), valuesToReference: new Map(), upstreamByReference: new Map() };
const SECRET = Buffer.alloc(32, 3);
const KEY = Buffer.alloc(32, 7);

const AUTH_KEY = 'sk-openai-reach-0123456789abcdef';
const HERMES_KEY = 'sk-hermes-reach-0123456789abcdef';
const MYSTERY_KEY = 'sk-mystery-reach-0123456789abcdef';

function tmp(t, prefix = 'surface-reach-') {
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

function writeManifest(dir, entries, { seal } = {}) {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, SURFACE_FILENAME),
    JSON.stringify({ version: 1, entries, seal: seal !== undefined ? seal : sealEntries(entries, KEY) }));
}

function scan(root, dataDir, extra = {}) {
  return scanApps(VAULT, { roots: [root], keyIdSecret: SECRET, surfaceManifestDir: dataDir, surfaceSealKey: KEY, ...extra });
}

function authFixture(root) {
  write(root, { '.local/share/opencode/auth.json': JSON.stringify({ openai: { type: 'api', key: AUTH_KEY } }) });
}

function hermesFixture(root) {
  write(root, {
    'AppData/Local/hermes/.env': `HERMES_CUSTOM_RIVER_AI_API_KEY=${HERMES_KEY}\n`,
    'AppData/Local/hermes/config.yaml': 'providers:\n  river-ai:\n    base_url: https://api.river.ai/v1\n    key_env: HERMES_CUSTOM_RIVER_AI_API_KEY\n',
  });
}

function reasons(out) {
  return (out.coverage.unattributed || []).map(e => e.reason);
}

// ---- the exact enrolled dir is the single reach exception --------------------------------

test('reach: the exact enrolled dir adds a row; an unenrolled .local dir stays skipped', (t) => {
  const root = tmp(t);
  const dataDir = tmp(t);
  authFixture(root);
  write(root, { '.local/share/other/config.json': JSON.stringify({ api_key: MYSTERY_KEY, base_url: 'https://api.openai.com/v1' }) });
  writeManifest(dataDir, [{ app: 'opencode', path: '.local/share/opencode' }]);

  const out = scan(root, dataDir);
  const row = out.apps.find(a => a.id === 'opencode');
  assert.ok(row, 'the manifest-named dir is reached');
  assert.equal(row.origin, 'manifest');
  const auth = row.configs.find(c => c.path.endsWith('auth.json'));
  assert.ok(auth && auth.keys.length === 1, 'its file was parsed by the normal detector');
  assert.equal(auth.keys[0].context, 'openai.key');
  assert.equal(out.apps.some(a => a.id === 'ext-other'), false, '.local/share/other was never opened');
});

test('reach: without the manifest the same .local file is invisible', (t) => {
  const root = tmp(t);
  const dataDir = tmp(t);
  authFixture(root);
  const out = scan(root, dataDir);
  assert.equal(out.apps.some(a => a.id === 'opencode'), false, 'SKIP_DIRS still hides .local');
  assert.deepEqual(reasons(out), []);
});

test('reach: only depth-1 files below the declared dir are probed', (t) => {
  const root = tmp(t);
  const dataDir = tmp(t);
  write(root, { '.local/share/opencode/nested/auth.json': JSON.stringify({ openai: { type: 'api', key: AUTH_KEY } }) });
  writeManifest(dataDir, [{ app: 'opencode', path: '.local/share/opencode' }]);
  const out = scan(root, dataDir);
  const row = out.apps.find(a => a.id === 'opencode');
  assert.ok(row, 'the enrolled dir is still a candidate');
  assert.equal(row.configs.flatMap(c => c.keys || []).length, 0, 'a file below a subdir is never read');
});

// ---- every content filter still runs -----------------------------------------------------

test('reach: the 24-probe-file cap is named for a manifest candidate', (t) => {
  const root = tmp(t);
  const dataDir = tmp(t);
  authFixture(root);
  for (let i = 0; i < 30; i++) {
    write(root, { [`.local/share/opencode/state-${i}.json`]: '{}' });
  }
  writeManifest(dataDir, [{ app: 'opencode', path: '.local/share/opencode' }]);
  const out = scan(root, dataDir);
  assert.equal(out.coverage.caps.probeFiles, true);
  assert.ok(out.apps.some(a => a.id === 'opencode'));
});

test('reach: the 512 KB size gate still applies to manifest candidates', (t) => {
  const root = tmp(t);
  const dataDir = tmp(t);
  write(root, { '.local/share/opencode/big-auth.json': Buffer.alloc(600 * 1024, 0x20) });
  writeManifest(dataDir, [{ app: 'opencode', path: '.local/share/opencode' }]);
  const out = scan(root, dataDir);
  const row = out.apps.find(a => a.id === 'opencode');
  assert.ok(row);
  assert.ok(row.excluded.some(e => e.rel.endsWith('big-auth.json') && e.reason === 'size-cap'), JSON.stringify(row.excluded));
  assert.equal(row.configs.flatMap(c => c.keys || []).length, 0);
});

test('reach: an extension outside formatOf is never parsed', (t) => {
  const root = tmp(t);
  const dataDir = tmp(t);
  write(root, { '.local/share/opencode/auth.enc': JSON.stringify({ openai: { key: AUTH_KEY } }) });
  writeManifest(dataDir, [{ app: 'opencode', path: '.local/share/opencode' }]);
  const out = scan(root, dataDir);
  const row = out.apps.find(a => a.id === 'opencode');
  assert.ok(row);
  assert.equal(row.configs.flatMap(c => c.keys || []).length, 0, '.enc is not a known format');
});

test('reach: the InstantForget gate still suppresses manifest keys', (t) => {
  const root = tmp(t);
  const dataDir = tmp(t);
  authFixture(root);
  writeManifest(dataDir, [{ app: 'opencode', path: '.local/share/opencode' }]);
  const seen = [];
  const out = scan(root, dataDir, { dropKey: (ident) => { seen.push(ident); return true; } });
  assert.equal(out.apps.flatMap(a => a.configs).flatMap(c => c.keys || []).length, 0);
  assert.ok(seen.some(d => String(d.file).endsWith('auth.json')), 'the manifest file reached the central gate');
});

// ---- F4: the junction guard --------------------------------------------------------------

test('reach: a junction escaping the profile root is refused and never read', (t) => {
  const root = tmp(t);
  const dataDir = tmp(t);
  const outside = tmp(t, 'surface-reach-outside-');
  write(outside, { 'auth.json': JSON.stringify({ openai: { type: 'api', key: AUTH_KEY } }) });
  fs.mkdirSync(path.join(root, '.local', 'share'), { recursive: true });
  const link = path.join(root, '.local', 'share', 'opencode');
  fs.symlinkSync(outside, link, process.platform === 'win32' ? 'junction' : 'dir');
  writeManifest(dataDir, [{ app: 'opencode', path: '.local/share/opencode' }]);

  const realRead = fs.readFileSync;
  const reads = [];
  fs.readFileSync = function patched(p, ...rest) { reads.push(String(p)); return realRead.call(fs, p, ...rest); };
  let out;
  try { out = scan(root, dataDir); } finally { fs.readFileSync = realRead; }

  assert.equal(out.apps.some(a => a.id === 'opencode'), false, 'no row from a junction out of scope');
  assert.ok(reasons(out).includes('outside-root'), reasons(out));
  assert.equal(reads.some(p => path.resolve(p) === path.resolve(path.join(outside, 'auth.json'))), false,
    'the outside file was never read');
});

// ---- dedup: one decision per real path ---------------------------------------------------

test('reach: a manifest path already covered by the catalog yields ONE row with origin manifest', (t) => {
  const root = tmp(t);
  const dataDir = tmp(t);
  write(root, { '.config/opencode/opencode.json': JSON.stringify({ providers: { openai: { options: { apiKey: AUTH_KEY, baseURL: 'https://api.openai.com/v1' } } } }) });
  writeManifest(dataDir, [{ app: 'opencode', path: '.config/opencode' }]);

  const out = scan(root, dataDir);
  const rows = out.apps.filter(a => a.id === 'opencode');
  assert.equal(rows.length, 1, 'no second row for the same real path');
  assert.equal(rows[0].origin, 'manifest', 'the manifest named it, so it owns the origin');
});

// ---- lifecycle: removal ------------------------------------------------------------------

test('reach: removal drops the row on the next scan and history records manifest-entry-removed', (t) => {
  const root = tmp(t);
  const dataDir = tmp(t);
  authFixture(root);
  const manifestPath = path.join(dataDir, SURFACE_FILENAME);
  enrollSurface({ manifestPath, app: 'opencode', from: 'vendor.json', entries: [{ app: 'opencode', path: '.local/share/opencode' }], key: KEY });

  assert.ok(scan(root, dataDir).apps.some(a => a.id === 'opencode'), 'enrolled: the row is listed');

  const auditDir = path.join(dataDir, 'audit');
  fs.mkdirSync(auditDir, { recursive: true });
  const history = createHistoryStore(auditDir);
  revokeSurface({ manifestPath, app: 'opencode', key: KEY, history });
  assert.equal(scan(root, dataDir).apps.some(a => a.id === 'opencode'), false, 'revoked: the next scan drops it');

  const events = fs.readFileSync(path.join(auditDir, 'history.jsonl'), 'utf8').trim().split('\n').map(JSON.parse);
  assert.ok(events.some(e => e.event && e.event.action === 'manifest-entry-removed' && e.event.subject === 'opencode'));
});

// ---- refusals stay refusals ---------------------------------------------------------------

test('reach: malformed JSON refuses all entries and today\'s reach still scans', (t) => {
  const root = tmp(t);
  const dataDir = tmp(t);
  authFixture(root);
  hermesFixture(root);
  fs.writeFileSync(path.join(dataDir, SURFACE_FILENAME), '{ not json');
  const out = scan(root, dataDir);
  assert.ok(reasons(out).includes('manifest-entry-invalid'), reasons(out));
  assert.equal(out.apps.some(a => a.id === 'opencode'), false);
  assert.ok(out.apps.some(a => a.id === 'hermes'), 'the existing reach is unaffected');
});

test('reach: whole-home and absolute entries are refused with manifest-scope-refused', (t) => {
  const root = tmp(t);
  const dataDir = tmp(t);
  authFixture(root);
  for (const bad of ['.', path.join(root, '.local', 'share', 'opencode')]) {
    writeManifest(dataDir, [{ app: 'opencode', path: bad }]);
    const out = scan(root, dataDir);
    assert.ok(reasons(out).includes('manifest-scope-refused'), `${bad}: ${reasons(out)}`);
    assert.equal(out.apps.some(a => a.id === 'opencode'), false);
  }
});

test('reach: a manifest inside the enrolled dir is never read', (t) => {
  const root = tmp(t);
  const dataDir = tmp(t);
  const dir = path.join(root, '.local', 'share', 'opencode');
  authFixture(root);
  writeManifest(dir, [{ app: 'opencode', path: '.local/share/opencode' }]);
  const out = scan(root, dataDir);
  assert.equal(out.apps.some(a => a.id === 'opencode'), false, 'only the operative data dir is read');
  assert.deepEqual(reasons(out), []);
});

// ---- per-row origin ----------------------------------------------------------------------

test('reach: the scan row origin is catalog, sweep or manifest', (t) => {
  const root = tmp(t);
  const dataDir = tmp(t);
  write(root, { '.mystery-agent/agent.json': JSON.stringify({ api_key: MYSTERY_KEY, base_url: 'https://api.openai.com/v1' }) });
  authFixture(root);
  writeManifest(dataDir, [{ app: 'opencode', path: '.local/share/opencode' }]);

  const out = scan(root, dataDir);
  assert.equal(out.apps.find(a => a.id === 'opencode').origin, 'manifest');
  assert.equal(out.apps.find(a => a.id === 'ext-mystery-agent').origin, 'sweep');

  // catalog-only root: no manifest entry for it
  const root2 = tmp(t);
  write(root2, { '.config/opencode/opencode.json': '{}' });
  const out2 = scan(root2, tmp(t));
  assert.equal(out2.apps.find(a => a.id === 'opencode').origin, 'catalog');
});

// ---- sink projection and the candidate cap ----------------------------------------------

function noProof() {
  return { pair: false, pairSample: null, envKeys: [], binds: [], slots: { key: false, url: false }, provKeys: [], provUrls: [], parseOk: true };
}

function manifestRow(dir) {
  return {
    dir, id: 'opencode', origin: 'manifest', manifestPath: '.local/share/opencode',
    name: 'OpenCode', provenance: 'trusted', write: 'supported',
    pickable: true, multiProvider: true,
  };
}

test('reach: a positive manifest action lands in sink.manifest, not skipped or caps', (t) => {
  const root = tmp(t);
  authFixture(root);
  const dir = path.join(root, '.local', 'share', 'opencode');
  const sink = { skipped: [], caps: {}, manifest: { path: 'x', seal: 'ok', entries: [{ app: 'opencode', path: '.local/share/opencode' }] } };
  const rows = discoverApps([root], { writeProof: noProof, sink, extraEntries: [manifestRow(dir)] });
  assert.ok(rows.some(r => r.id === 'opencode'));
  assert.ok((sink.manifest.actions || []).some(a => a.app === 'opencode' && a.action === 'candidate'), JSON.stringify(sink.manifest.actions));
  assert.equal(sink.skipped.length, 0);
  assert.deepEqual(sink.caps, {});
});

test('reach: the 256 candidate cap bounds manifest additions', (t) => {
  const root = tmp(t);
  for (let i = 0; i < 256; i++) fs.mkdirSync(path.join(root, `.d${String(i).padStart(3, '0')}`));
  const dir = path.join(root, '.local', 'share', 'opencode');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'auth.json'), JSON.stringify({ openai: { type: 'api', key: AUTH_KEY } }));
  const sink = { skipped: [], caps: {}, manifest: { path: 'x', seal: 'ok', entries: [{ app: 'opencode', path: '.local/share/opencode' }] } };
  const rows = discoverApps([root], { writeProof: noProof, sink, extraEntries: [manifestRow(dir)] });
  assert.equal(rows.some(r => r.id === 'opencode'), false);
  assert.ok((sink.manifest.actions || []).some(a => a.action === 'candidate-cap'), JSON.stringify(sink.manifest.actions));
});
