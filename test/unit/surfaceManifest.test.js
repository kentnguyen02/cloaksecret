'use strict';

// D8 stage 3 (owner plan 2026-12-11): surface manifest reader, validator, seal and enrollment.
// Red-first record: every block below failed before surfaceManifest.js existed; the
// manifest-outside-data-dir doctor check failed before doctor.js grew one.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  SURFACE_FILENAME, MAX_SEGMENTS, PROBE_DEPTH,
  validateEntry, sealEntries, readSurfaceManifest, enrollSurface, revokeSurface, parseVendorDeclaration,
} = require('../../src/cloak-core/surfaceManifest');
const { createHistoryStore } = require('../../src/cloak-core/history');
const { resolveSurfacePath, CANONICAL_VAULT_DIR } = require('../../bin/cloak-args');
const { runSurfaceCommand } = require('../../bin/cloak-surface');
const { runDoctor } = require('../../src/service/doctor');

const KEY = Buffer.alloc(32, 9);

function tmp(t, prefix = 'surface-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeManifest(dir, entries, { key = KEY, seal } = {}) {
  fs.mkdirSync(dir, { recursive: true });
  const doc = { version: 1, entries, seal: seal !== undefined ? seal : sealEntries(entries, key) };
  fs.writeFileSync(path.join(dir, SURFACE_FILENAME), JSON.stringify(doc, null, 2));
  return doc;
}

// ---- validator: one shared rule set for scanner and enrollment ----
test('validator: the opencode example is accepted and normalized to forward slashes', () => {
  const v = validateEntry({ app: 'opencode', path: '.local\\share\\opencode' });
  assert.equal(v.ok, true);
  assert.equal(v.path, '.local/share/opencode');
});

test('validator: a bin name matches when the basename is a bin, case-insensitive', () => {
  assert.equal(validateEntry({ app: 'continue', path: '.config/CN' }).ok, true);
  assert.equal(validateEntry({ app: 'opencode', path: '.local/share/OpenCode' }).ok, true);
});

test('validator: an app id outside the catalog is entry-invalid', () => {
  const v = validateEntry({ app: 'no-such-agent', path: '.config/no-such-agent' });
  assert.equal(v.ok, false);
  assert.equal(v.reason, 'manifest-entry-invalid');
});

test('validator: a basename that is neither the app id nor a bin is entry-invalid', () => {
  const v = validateEntry({ app: 'opencode', path: '.local/share/somethingelse' });
  assert.equal(v.ok, false);
  assert.equal(v.reason, 'manifest-entry-invalid');
});

test('validator: more than 4 segments from the profile root is entry-invalid', () => {
  assert.equal(validateEntry({ app: 'opencode', path: 'a/b/c/opencode' }).ok, true, '4 segments pass');
  const v = validateEntry({ app: 'opencode', path: 'a/b/c/d/opencode' });
  assert.equal(v.ok, false);
  assert.equal(v.reason, 'manifest-entry-invalid');
  assert.equal(MAX_SEGMENTS, 4);
});

test('validator: whole-home and every escaping shape is scope-refused', () => {
  const bad = [
    '.', '', '   ', '..', '../opencode',
    '~/.config/opencode', '/home/x/.config/opencode',
    'C:\\Users\\x\\.config\\opencode', 'C:opencode',
    '\\\\server\\share\\opencode', '//server/share/opencode',
    'a/../../opencode', 'a/./opencode',
  ];
  for (const p of bad) {
    const v = validateEntry({ app: 'opencode', path: p });
    assert.equal(v.ok, false, p);
    assert.equal(v.reason, 'manifest-scope-refused', p);
  }
});

// ---- seal: integrity detection over declared paths only ----
test('seal: deterministic over app+path, blind to stamps and metadata', () => {
  const entries = [{ app: 'opencode', path: '.local/share/opencode' }];
  const stamped = [{ ...entries[0], enrolledFrom: 'x', enrolledAt: '2026-12-11T00:00:00.000Z' }];
  assert.equal(sealEntries(entries, KEY), sealEntries(stamped, KEY));
  assert.notEqual(sealEntries(entries, KEY), sealEntries([{ app: 'opencode', path: '.config/opencode' }], KEY));
  assert.notEqual(sealEntries(entries, KEY), sealEntries(entries, Buffer.alloc(32, 8)));
});

test('reader: a sealed manifest returns its entries', (t) => {
  const dir = tmp(t);
  writeManifest(dir, [{ app: 'opencode', path: '.local/share/opencode' }]);
  const out = readSurfaceManifest({ manifestPath: path.join(dir, SURFACE_FILENAME), key: KEY });
  assert.equal(out.present, true);
  assert.equal(out.seal, 'ok');
  assert.equal(out.entries.length, 1);
  assert.equal(out.refusals.length, 0);
});

test('reader: a missing manifest is not a refusal, reach stays today\'s', (t) => {
  const dir = tmp(t);
  const out = readSurfaceManifest({ manifestPath: path.join(dir, SURFACE_FILENAME), key: KEY });
  assert.equal(out.present, false);
  assert.deepEqual(out.entries, []);
  assert.deepEqual(out.refusals, []);
});

test('reader: malformed JSON refuses all entries', (t) => {
  const dir = tmp(t);
  fs.writeFileSync(path.join(dir, SURFACE_FILENAME), '{ not json');
  const out = readSurfaceManifest({ manifestPath: path.join(dir, SURFACE_FILENAME), key: KEY });
  assert.deepEqual(out.entries, []);
  assert.equal(out.refusals.length, 1);
  assert.equal(out.refusals[0].reason, 'manifest-entry-invalid');
});

test('reader: a wrong version refuses all entries', (t) => {
  const dir = tmp(t);
  fs.writeFileSync(path.join(dir, SURFACE_FILENAME), JSON.stringify({ version: 2, entries: [] }));
  const out = readSurfaceManifest({ manifestPath: path.join(dir, SURFACE_FILENAME), key: KEY });
  assert.deepEqual(out.entries, []);
  assert.equal(out.refusals[0].reason, 'manifest-entry-invalid');
});

test('reader: a seal mismatch refuses all in-scope entries', (t) => {
  const dir = tmp(t);
  writeManifest(dir, [{ app: 'opencode', path: '.local/share/opencode' }], { seal: 'deadbeef' });
  const out = readSurfaceManifest({ manifestPath: path.join(dir, SURFACE_FILENAME), key: KEY });
  assert.deepEqual(out.entries, []);
  assert.equal(out.seal, 'invalid');
  assert.deepEqual(out.refusals.map(r => r.reason), ['manifest-seal-invalid']);
});

test('reader: reason precedence is scope, then seal, then validity', (t) => {
  const dir = tmp(t);
  writeManifest(dir, [
    { app: 'opencode', path: 'C:\\Users\\x' },              // scope wins over the bad seal
    { app: 'no-such-agent', path: '.config/no-such-agent' }, // seal wins over validity
  ], { seal: 'deadbeef' });
  const out = readSurfaceManifest({ manifestPath: path.join(dir, SURFACE_FILENAME), key: KEY });
  const byPath = Object.fromEntries(out.refusals.map(r => [r.path, r.reason]));
  assert.equal(byPath['C:\\Users\\x'], 'manifest-scope-refused');
  assert.equal(byPath['.config/no-such-agent'], 'manifest-seal-invalid');
});

test('reader: one invalid entry refuses that entry only', (t) => {
  const dir = tmp(t);
  writeManifest(dir, [
    { app: 'opencode', path: '.local/share/opencode' },
    { app: 'opencode', path: 'C:\\Users\\x' },
  ]);
  const out = readSurfaceManifest({ manifestPath: path.join(dir, SURFACE_FILENAME), key: KEY });
  assert.equal(out.entries.length, 1);
  assert.equal(out.refusals.length, 1);
  assert.equal(out.refusals[0].reason, 'manifest-scope-refused');
});

test('reader: no key means the seal cannot be verified, so entries are refused', (t) => {
  const dir = tmp(t);
  writeManifest(dir, [{ app: 'opencode', path: '.local/share/opencode' }]);
  const out = readSurfaceManifest({ manifestPath: path.join(dir, SURFACE_FILENAME), key: null });
  assert.deepEqual(out.entries, []);
  assert.equal(out.seal, 'unavailable');
  assert.deepEqual(out.refusals.map(r => r.reason), ['manifest-seal-invalid']);
});

// ---- enrollment ----
test('vendor declaration: entries/paths/bare array shapes all parse', () => {
  const one = [{ app: 'opencode', path: '.local/share/opencode' }];
  assert.deepEqual(parseVendorDeclaration(JSON.stringify({ entries: one }), 'opencode'), one);
  assert.deepEqual(parseVendorDeclaration(JSON.stringify({ paths: ['.local/share/opencode'] }), 'opencode'), one);
  assert.deepEqual(parseVendorDeclaration(JSON.stringify(['.local/share/opencode']), 'opencode'), one);
  assert.deepEqual(parseVendorDeclaration(JSON.stringify({ path: '.local/share/opencode' }), 'opencode'), one);
});

test('enroll: writes a sealed manifest stamped with source and timestamp', (t) => {
  const dir = tmp(t);
  const manifestPath = path.join(dir, SURFACE_FILENAME);
  enrollSurface({
    manifestPath, app: 'opencode', from: 'C:\\vendor\\opencode.json',
    entries: [{ app: 'opencode', path: '.local/share/opencode' }],
    key: KEY, now: '2026-12-11T00:00:00.000Z',
  });
  const doc = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  assert.equal(doc.version, 1);
  assert.equal(doc.entries[0].app, 'opencode');
  assert.equal(doc.entries[0].path, '.local/share/opencode');
  assert.equal(doc.entries[0].enrolledFrom, 'C:\\vendor\\opencode.json');
  assert.equal(doc.entries[0].enrolledAt, '2026-12-11T00:00:00.000Z');
  assert.equal(readSurfaceManifest({ manifestPath, key: KEY }).seal, 'ok');
});

test('enroll: a second app keeps the first entry', (t) => {
  const dir = tmp(t);
  const manifestPath = path.join(dir, SURFACE_FILENAME);
  enrollSurface({ manifestPath, app: 'opencode', from: 'v.json', entries: [{ app: 'opencode', path: '.local/share/opencode' }], key: KEY });
  enrollSurface({ manifestPath, app: 'goose', from: 'v.json', entries: [{ app: 'goose', path: 'AppData/goose' }], key: KEY });
  const out = readSurfaceManifest({ manifestPath, key: KEY });
  assert.equal(out.seal, 'ok');
  assert.deepEqual(out.entries.map(e => e.app).sort(), ['goose', 'opencode']);
});

test('enroll: an invalid entry refuses the whole command with its reason', (t) => {
  const dir = tmp(t);
  const manifestPath = path.join(dir, SURFACE_FILENAME);
  assert.throws(() => enrollSurface({
    manifestPath, app: 'opencode', from: 'v.json',
    entries: [{ app: 'opencode', path: 'C:\\Users\\x' }], key: KEY,
  }), /manifest-scope-refused/);
  assert.equal(fs.existsSync(manifestPath), false, 'nothing was written');
});

test('enroll: no seal key refuses instead of writing an unsealed manifest', (t) => {
  const dir = tmp(t);
  const manifestPath = path.join(dir, SURFACE_FILENAME);
  assert.throws(() => enrollSurface({
    manifestPath, app: 'opencode', from: 'v.json',
    entries: [{ app: 'opencode', path: '.local/share/opencode' }], key: null,
  }), /surface-seal-key-unavailable/);
  assert.equal(fs.existsSync(manifestPath), false);
});

test('enroll: a tampered manifest is replaced by the requested entries, not re-sealed', (t) => {
  const dir = tmp(t);
  writeManifest(dir, [{ app: 'opencode', path: '.local/share/opencode' }], { seal: 'deadbeef' });
  const manifestPath = path.join(dir, SURFACE_FILENAME);
  const out = enrollSurface({
    manifestPath, app: 'goose', from: 'v.json', entries: [{ app: 'goose', path: 'AppData/goose' }], key: KEY,
  });
  assert.equal(out.replacedInvalid, true);
  const back = readSurfaceManifest({ manifestPath, key: KEY });
  assert.equal(back.seal, 'ok');
  assert.deepEqual(back.entries.map(e => e.app), ['goose'], 'the unverifiable entry was dropped');
});

test('revoke: removes the app, reseals, and appends manifest-entry-removed to history', (t) => {
  const dir = tmp(t);
  const manifestPath = path.join(dir, SURFACE_FILENAME);
  enrollSurface({ manifestPath, app: 'opencode', from: 'v.json', entries: [{ app: 'opencode', path: '.local/share/opencode' }], key: KEY });
  enrollSurface({ manifestPath, app: 'goose', from: 'v.json', entries: [{ app: 'goose', path: 'AppData/goose' }], key: KEY });
  const auditDir = path.join(dir, 'audit');
  fs.mkdirSync(auditDir, { recursive: true });
  const history = createHistoryStore(auditDir);
  const out = revokeSurface({ manifestPath, app: 'opencode', key: KEY, history });
  assert.equal(out.removed, 1);
  const back = readSurfaceManifest({ manifestPath, key: KEY });
  assert.equal(back.seal, 'ok');
  assert.deepEqual(back.entries.map(e => e.app), ['goose']);
  const events = fs.readFileSync(path.join(auditDir, 'history.jsonl'), 'utf8').trim().split('\n').map(JSON.parse);
  assert.ok(events.some(e => e.event && e.event.action === 'manifest-entry-removed' && e.event.subject === 'opencode'));
});

test('revoke: an unverifiable manifest is refused, the fix is re-enrollment', (t) => {
  const dir = tmp(t);
  writeManifest(dir, [{ app: 'opencode', path: '.local/share/opencode' }], { seal: 'deadbeef' });
  assert.throws(() => revokeSurface({ manifestPath: path.join(dir, SURFACE_FILENAME), app: 'opencode', key: KEY }), /manifest-seal-invalid/);
});

// ---- CLI: operative path resolution (resolveProvidersPath pattern) ----
test('cli: inline resolves to the data dir manifest', (t) => {
  const dir = tmp(t);
  const r = resolveSurfacePath(dir);
  assert.equal(r.mode, 'inline');
  assert.equal(r.path, path.join(dir, SURFACE_FILENAME));
});

test('cli: isolated resolves to the marker vault and its service URL', (t) => {
  const dir = tmp(t);
  const vaultDir = path.join(CANONICAL_VAULT_DIR, 'surface-unit-vault');
  fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ mode: 'isolated', vaultDir, serviceUrl: 'http://127.0.0.1:8787' }));
  const r = resolveSurfacePath(dir);
  assert.equal(r.mode, 'isolated');
  assert.equal(r.path, path.join(vaultDir, SURFACE_FILENAME));
  assert.equal(r.serviceUrl, 'http://127.0.0.1:8787');
});

test('cli: an invalid vaultDir or a non-loopback service URL is refused', (t) => {
  const dir = tmp(t);
  const outside = tmp(t, 'surface-outside-');
  fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ mode: 'isolated', vaultDir: outside }));
  assert.ok(resolveSurfacePath(dir).error);
  const vaultDir = path.join(CANONICAL_VAULT_DIR, 'surface-unit-vault');
  fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ mode: 'isolated', vaultDir, serviceUrl: 'http://10.0.0.5:8787' }));
  assert.equal(resolveSurfacePath(dir).serviceUrl, null);
});

// ---- CLI: commands, confirmation and the new service transport ----
function scriptedFetch(responses) {
  const calls = [];
  const impl = async (url, init = {}) => {
    calls.push({ url: String(url), method: init.method || 'GET', headers: init.headers || {}, body: init.body });
    const next = responses.shift();
    if (!next) throw new Error('unexpected fetch ' + url);
    return { ok: next.status < 300, status: next.status, json: async () => next.body, text: async () => JSON.stringify(next.body) };
  };
  return { calls, impl };
}

test('cli enroll inline: prints parsed entries, target, write path, caps; writes on --yes', async (t) => {
  const dir = tmp(t);
  const from = path.join(dir, 'vendor.json');
  fs.writeFileSync(from, JSON.stringify({ entries: [{ app: 'opencode', path: '.local/share/opencode' }] }));
  const lines = [];
  const code = await runSurfaceCommand(['surface', 'enroll', 'opencode', '--from', from, '--yes'], {
    dataDir: dir, stdout: l => lines.push(l), stderr: l => lines.push(l), sealKey: KEY,
  });
  assert.equal(code, 0, lines.join('\n'));
  const text = lines.join('\n');
  assert.match(text, /\.local\/share\/opencode/);
  assert.match(text, /4 path segments/);
  assert.match(text, /depth 1/);
  assert.ok(text.includes(path.join(dir, SURFACE_FILENAME)), 'the write path is printed');
  const doc = JSON.parse(fs.readFileSync(path.join(dir, SURFACE_FILENAME), 'utf8'));
  assert.equal(doc.entries.length, 1);
  assert.equal(readSurfaceManifest({ manifestPath: path.join(dir, SURFACE_FILENAME), key: KEY }).seal, 'ok');
});

test('cli enroll inline: without --yes a declined confirmation writes nothing', async (t) => {
  const dir = tmp(t);
  const from = path.join(dir, 'vendor.json');
  fs.writeFileSync(from, JSON.stringify({ entries: [{ app: 'opencode', path: '.local/share/opencode' }] }));
  const lines = [];
  const code = await runSurfaceCommand(['surface', 'enroll', 'opencode', '--from', from], {
    dataDir: dir, stdout: l => lines.push(l), stderr: l => lines.push(l), sealKey: KEY, confirm: async () => false,
  });
  assert.equal(code, 1);
  assert.equal(fs.existsSync(path.join(dir, SURFACE_FILENAME)), false);
  assert.match(lines.join('\n'), /nothing enrolled/i);
});

test('cli enroll inline: an invalid entry is refused with its reason', async (t) => {
  const dir = tmp(t);
  const from = path.join(dir, 'vendor.json');
  fs.writeFileSync(from, JSON.stringify({ entries: [{ app: 'opencode', path: 'C:\\Users\\x' }] }));
  const lines = [];
  const code = await runSurfaceCommand(['surface', 'enroll', 'opencode', '--from', from, '--yes'], {
    dataDir: dir, stdout: l => lines.push(l), stderr: l => lines.push(l), sealKey: KEY,
  });
  assert.equal(code, 2);
  assert.match(lines.join('\n'), /manifest-scope-refused/);
  assert.equal(fs.existsSync(path.join(dir, SURFACE_FILENAME)), false);
});

test('cli isolated enroll: uses the service, page token first, and never touches the vault', async (t) => {
  const dir = tmp(t);
  const vaultDir = path.join(CANONICAL_VAULT_DIR, 'surface-unit-vault');
  fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ mode: 'isolated', vaultDir, serviceUrl: 'http://127.0.0.1:8799' }));
  const from = path.join(dir, 'vendor.json');
  fs.writeFileSync(from, JSON.stringify({ entries: [{ app: 'opencode', path: '.local/share/opencode' }] }));
  const { calls, impl } = scriptedFetch([
    { status: 200, body: { pageToken: 'a'.repeat(64) } },
    { status: 200, body: { ok: true, entries: [{ app: 'opencode', path: '.local/share/opencode' }] } },
  ]);
  const code = await runSurfaceCommand(['surface', 'enroll', 'opencode', '--from', from, '--yes'], {
    dataDir: dir, stdout: () => {}, stderr: () => {}, fetchImpl: impl,
  });
  assert.equal(code, 0);
  assert.equal(calls[0].url, 'http://127.0.0.1:8799/session/page-token');
  assert.equal(calls[1].url, 'http://127.0.0.1:8799/admin/surface/enroll');
  assert.equal(calls[1].headers.authorization, 'Bearer ' + 'a'.repeat(64));
  assert.equal(JSON.parse(calls[1].body).app, 'opencode');
  assert.equal(fs.existsSync(vaultDir), false, 'the CLI never reads or writes the vault');
});

test('cli isolated list and revoke ride the same gate', async (t) => {
  const dir = tmp(t);
  const vaultDir = path.join(CANONICAL_VAULT_DIR, 'surface-unit-vault');
  fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ mode: 'isolated', vaultDir, serviceUrl: 'http://127.0.0.1:8799' }));
  {
    const { calls, impl } = scriptedFetch([
      { status: 200, body: { pageToken: 'b'.repeat(64) } },
      { status: 200, body: { entries: [{ app: 'opencode', path: '.local/share/opencode' }] } },
    ]);
    const lines = [];
    const code = await runSurfaceCommand(['surface', 'list'], { dataDir: dir, stdout: l => lines.push(l), stderr: l => lines.push(l), fetchImpl: impl });
    assert.equal(code, 0);
    assert.equal(calls[1].url, 'http://127.0.0.1:8799/admin/surface');
    assert.equal(calls[1].method, 'GET');
    assert.match(lines.join('\n'), /opencode/);
  }
  {
    const { calls, impl } = scriptedFetch([
      { status: 200, body: { pageToken: 'c'.repeat(64) } },
      { status: 200, body: { ok: true, removed: 1 } },
    ]);
    const code = await runSurfaceCommand(['surface', 'revoke', 'opencode'], { dataDir: dir, stdout: () => {}, stderr: () => {}, fetchImpl: impl });
    assert.equal(code, 0);
    assert.equal(calls[1].url, 'http://127.0.0.1:8799/admin/surface/revoke');
    assert.equal(JSON.parse(calls[1].body).app, 'opencode');
  }
});

test('cli isolated: a missing service URL refuses before any call', async (t) => {
  const dir = tmp(t);
  const vaultDir = path.join(CANONICAL_VAULT_DIR, 'surface-unit-vault');
  fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ mode: 'isolated', vaultDir }));
  const { calls, impl } = scriptedFetch([]);
  const lines = [];
  const code = await runSurfaceCommand(['surface', 'list'], { dataDir: dir, stdout: l => lines.push(l), stderr: l => lines.push(l), fetchImpl: impl });
  assert.equal(code, 2);
  assert.equal(calls.length, 0);
  assert.match(lines.join('\n'), /serviceUrl/);
});

// ---- doctor: a manifest outside the data dir is named and ignored ----
function knownHome(home, rel) {
  return path.join(home, ...rel.split('/'));
}

test('doctor: a manifest in an app home is a warning with path and reason, plus the count', async (t) => {
  const home = tmp(t, 'surface-home-');
  const dataDir = tmp(t, 'surface-data-');
  const planted = path.join(knownHome(home, '.config/opencode'), SURFACE_FILENAME);
  fs.mkdirSync(path.dirname(planted), { recursive: true });
  fs.writeFileSync(planted, JSON.stringify({ version: 1, entries: [{ app: 'opencode', path: '.local/share/opencode' }] }));
  const report = await runDoctor({
    dataDir, home, env: {}, platform: 'win32', live: false,
    findOnPath: () => null, detectWsl: () => false, mcpExposure: [],
  });
  const c = report.checks.find(x => x.id === 'surface-manifest');
  assert.ok(c, 'the surface-manifest check is present');
  assert.equal(c.status, 'warn');
  assert.ok(c.summary.includes(planted), c.summary);
  assert.match(c.summary, /manifest-outside-data-dir/);
  assert.match(c.summary, /1 manifest-looking file/);
});

test('doctor: no manifest-looking file means no check', async (t) => {
  const home = tmp(t, 'surface-home-');
  const dataDir = tmp(t, 'surface-data-');
  const report = await runDoctor({
    dataDir, home, env: {}, platform: 'win32', live: false,
    findOnPath: () => null, detectWsl: () => false, mcpExposure: [],
  });
  assert.equal(report.checks.some(x => x.id === 'surface-manifest'), false);
});

test('doctor isolated: app-home manifests warn, the operative vault manifest is never read', async (t) => {
  const home = tmp(t, 'surface-home-');
  const dataDir = tmp(t, 'surface-data-');
  const vaultDir = tmp(t, 'surface-vault-');
  fs.writeFileSync(path.join(dataDir, 'mode.json'), JSON.stringify({ mode: 'isolated', vaultDir, serviceUrl: 'http://127.0.0.1:1' }));
  const operative = path.join(vaultDir, SURFACE_FILENAME);
  fs.writeFileSync(operative, '{ not json: the doctor must never read this }');
  const planted = path.join(knownHome(home, '.config/opencode'), SURFACE_FILENAME);
  fs.mkdirSync(path.dirname(planted), { recursive: true });
  fs.writeFileSync(planted, '{}');
  const realRead = fs.readFileSync;
  const reads = [];
  fs.readFileSync = function (p, ...rest) { reads.push(String(p)); return realRead.call(this, p, ...rest); };
  let report;
  try {
    report = await runDoctor({
      dataDir, home, env: {}, platform: 'win32', live: false, isElevated: false,
      findOnPath: () => null, detectWsl: () => false, mcpExposure: [],
    });
  } finally { fs.readFileSync = realRead; }
  const c = report.checks.find(x => x.id === 'surface-manifest');
  assert.ok(c && c.status === 'warn');
  assert.ok(c.summary.includes(planted));
  assert.equal(reads.some(p => path.resolve(p) === path.resolve(operative)), false, 'the operative manifest was not read');
  assert.equal(reads.filter(p => p.includes(SURFACE_FILENAME)).length, 0);
});
