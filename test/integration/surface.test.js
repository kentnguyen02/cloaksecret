'use strict';

// D8 stage 3 (owner plan 2026-12-11): manifest refusals reach the scan coverage sink, the
// admin surface routes honor the owner gate, and revocation is visible in history while the
// vault credential keeps working through the proxy.
// Deferred to Stage 4 (reach integration): a manifest entry adding rows, removal dropping
// rows, and dedup against a catalog-covered path. This file never fakes them.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { Readable } = require('node:stream');

const { startTestService, scopeFetch, adminCreate, readProviderSpool } = require('../helpers/servers');
const { scanApps } = require('../../src/cloak-core/appInventory');
const { SURFACE_FILENAME, sealEntries } = require('../../src/cloak-core/surfaceManifest');
const S = require('../fixtures/secrets');

const VAULT = { referenceToRecord: new Map(), valuesToReference: new Map() };
const SECRET = Buffer.alloc(32, 1);
const KEY = Buffer.alloc(32, 7);

function tmp(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

// a pair-proven catalog app, so "scan continues at today's reach" has a row to check.
function homeFixture(t) {
  const root = tmp(t, 'surface-scan-home-');
  const dir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, '.env'), 'HERMES_CUSTOM_RIVER_AI_API_KEY=sk-surface-test-0123456789abcdef\n');
  fs.writeFileSync(path.join(dir, 'config.yaml'), 'providers:\n  river-ai:\n    base_url: https://api.river.ai/v1\n    key_env: HERMES_CUSTOM_RIVER_AI_API_KEY\n');
  return root;
}

function writeManifest(dir, entries, { seal } = {}) {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, SURFACE_FILENAME),
    JSON.stringify({ version: 1, entries, seal: seal !== undefined ? seal : sealEntries(entries, KEY) }));
}

function scan(root, dataDir) {
  return scanApps(VAULT, { roots: [root], keyIdSecret: SECRET, surfaceManifestDir: dataDir, surfaceSealKey: KEY });
}

function reasons(out) {
  return (out.coverage.unattributed || []).map(e => e.reason);
}

test('scan: a manifest outside the data dir is never parsed and adds zero rows', (t) => {
  const home = homeFixture(t);
  const dataDir = tmp(t, 'surface-scan-data-');
  // the app dir exists before the baseline, so writing the manifest changes no reach
  const opencodeHome = path.join(home, '.config', 'opencode');
  fs.mkdirSync(opencodeHome, { recursive: true });
  // a VALID entry would add this file if anything read the outside manifest
  fs.mkdirSync(path.join(home, '.local', 'share', 'opencode'), { recursive: true });
  fs.writeFileSync(path.join(home, '.local', 'share', 'opencode', 'auth.json'),
    JSON.stringify({ openai: { type: 'api', key: 'sk-outside-manifest-0123456789abcdef' } }));
  const before = scan(home, dataDir);
  writeManifest(opencodeHome, [{ app: 'opencode', path: '.local/share/opencode' }]);
  const after = scan(home, dataDir);
  assert.deepEqual(after.apps.map(a => a.id), before.apps.map(a => a.id), 'zero new rows');
  assert.equal(after.apps.flatMap(a => a.configs).some(c => String(c.path).includes(`${path.sep}.local${path.sep}`)), false,
    'the .local file was never opened');
  assert.deepEqual(reasons(after), [], 'never read, so never refused');
});

test('scan: a whole-home or absolute entry is scope-refused and adds zero rows', (t) => {
  const home = homeFixture(t);
  const dataDir = tmp(t, 'surface-scan-data-');
  for (const bad of ['.', process.env.USERPROFILE || 'C:\\Users\\x']) {
    writeManifest(dataDir, [{ app: 'opencode', path: bad }]);
    const out = scan(home, dataDir);
    assert.ok(reasons(out).includes('manifest-scope-refused'), `reason for ${bad}: ${reasons(out)}`);
    assert.equal(out.apps.some(a => a.id === 'opencode'), false);
    assert.equal(out.apps.some(a => a.id === 'hermes'), true);
  }
});

test('scan: malformed JSON refuses all entries and the scan continues at today\'s reach', (t) => {
  const home = homeFixture(t);
  const dataDir = tmp(t, 'surface-scan-data-');
  fs.writeFileSync(path.join(dataDir, SURFACE_FILENAME), '{ this is not json');
  const out = scan(home, dataDir);
  assert.ok(reasons(out).includes('manifest-entry-invalid'), reasons(out));
  assert.equal(out.apps.some(a => a.id === 'hermes'), true, 'the existing reach still produced its row');
  assert.equal(out.apps.some(a => a.id === 'opencode'), false);
});

test('scan: a seal mismatch refuses entries with manifest-seal-invalid', (t) => {
  const home = homeFixture(t);
  const dataDir = tmp(t, 'surface-scan-data-');
  writeManifest(dataDir, [{ app: 'opencode', path: '.local/share/opencode' }], { seal: 'deadbeef' });
  const out = scan(home, dataDir);
  assert.ok(reasons(out).includes('manifest-seal-invalid'), reasons(out));
  assert.equal(out.apps.some(a => a.id === 'opencode'), false);
});

test('scan: scope is named before seal for a hand-edited entry', (t) => {
  const home = homeFixture(t);
  const dataDir = tmp(t, 'surface-scan-data-');
  writeManifest(dataDir, [
    { app: 'opencode', path: 'C:\\Users\\x' },
    { app: 'opencode', path: '.local/share/opencode' },
  ], { seal: 'deadbeef' });
  const out = scan(home, dataDir);
  const got = reasons(out);
  assert.ok(got.includes('manifest-scope-refused'), got);
  assert.ok(got.includes('manifest-seal-invalid'), got);
});

// ---- CLI dispatch ----
test('cli: surface list dispatches through bin/cloak.js without booting the service', (t) => {
  const dir = tmp(t, 'surface-cli-');
  const root = path.resolve(__dirname, '..', '..');
  const r = spawnSync(process.execPath, [path.join(root, 'bin', 'cloak.js'), 'surface', 'list', '--data-dir', dir], {
    encoding: 'utf8', timeout: 30000,
  });
  assert.equal(r.status, 0, r.stderr || r.stdout);
  assert.match(r.stdout, /Manifest:/);
  assert.match(r.stdout, /Seal:/);
  assert.doesNotMatch(r.stdout, /Cloak service started/, 'the default service boot was not reached');
});

// ---- service routes ----
test('service: surface routes are admin/page gated, enroll and list work, revoke is in history', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const body = JSON.stringify({
    app: 'opencode', from: 'C:\\vendor\\opencode.json',
    entries: [{ app: 'opencode', path: '.local/share/opencode' }],
  });

  for (const scope of ['shield', 'mcp']) {
    const res = await scopeFetch(svc, scope, 'POST', '/admin/surface/enroll', { body });
    assert.equal(res.status, 403, `${scope} cannot enroll`);
  }
  const noToken = await fetch(`${svc.baseUrl}/admin/surface/enroll`, { method: 'POST', body });
  assert.equal(noToken.status, 401);

  const enrolled = await scopeFetch(svc, 'page', 'POST', '/admin/surface/enroll', { body });
  assert.equal(enrolled.status, 200, await enrolled.clone().text());
  const enrolledBody = await enrolled.json();
  assert.equal(enrolledBody.entries.length, 1);

  const listed = await scopeFetch(svc, 'page', 'GET', '/admin/surface');
  assert.equal(listed.status, 200);
  const listedBody = await listed.json();
  assert.equal(listedBody.seal, 'ok');
  assert.equal(listedBody.entries[0].path, '.local/share/opencode');

  const revoked = await scopeFetch(svc, 'page', 'POST', '/admin/surface/revoke', { body: JSON.stringify({ app: 'opencode' }) });
  assert.equal(revoked.status, 200);
  assert.equal((await revoked.json()).removed, 1);

  const history = await scopeFetch(svc, 'page', 'GET', '/admin/history?all=1&limit=1000');
  assert.equal(history.status, 200);
  const events = (await history.json()).events;
  assert.ok(events.some(e => e.event && e.event.action === 'manifest-entry-removed' && e.event.subject === 'opencode'),
    'the revoke is visible in history');
});

test('service: revoking a manifest entry leaves the vault credential active through the proxy', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI, { referenceTag: 'openai' });
  const body = JSON.stringify({
    app: 'opencode', from: 'vendor.json',
    entries: [{ app: 'opencode', path: '.local/share/opencode' }],
  });
  assert.equal((await scopeFetch(svc, 'admin', 'POST', '/admin/surface/enroll', { body })).status, 200);
  assert.equal((await scopeFetch(svc, 'admin', 'POST', '/admin/surface/revoke', { body: JSON.stringify({ app: 'opencode' }) })).status, 200);

  const res = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    method: 'POST',
    headers: { authorization: `Bearer ${cred.reference}`, 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'x', messages: [] }),
  });
  assert.equal(res.status, 200, 'the vault reference still resolves after the manifest entry is gone');
  const hit = readProviderSpool(svc.dataDir).find(e => e.path === '/v1/chat/completions');
  assert.equal(hit.authorization, `Bearer ${S.SYNTH_OPENAI}`, 'the real key still reaches the provider');
});

test('service: an enrolled manifest adds the opencode row; revoke drops it while the credential still proxies', async (t) => {
  const root = tmp(t, 'surface-reach-home-');
  const dir = path.join(root, '.local', 'share', 'opencode');
  fs.mkdirSync(dir, { recursive: true });
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI, { referenceTag: 'openai' });
  fs.writeFileSync(path.join(dir, 'auth.json'), JSON.stringify({ openai: { type: 'api', key: cred.reference } }));

  const body = JSON.stringify({
    app: 'opencode', from: 'vendor.json',
    entries: [{ app: 'opencode', path: '.local/share/opencode' }],
  });
  assert.equal((await scopeFetch(svc, 'admin', 'POST', '/admin/surface/enroll', { body })).status, 200);

  let scan = await (await scopeFetch(svc, 'admin', 'GET', '/admin/apps/scan?force=1')).json();
  let row = scan.apps.find(a => a.id === 'opencode' && !a.missing);
  assert.ok(row, 'the enrolled dir is reached through the one scan wrapper');
  assert.equal(row.origin, 'manifest');
  const auth = row.configs.find(c => String(c.path).endsWith('auth.json'));
  assert.ok(auth && auth.keys.length === 1, 'the normal detector read the file');
  assert.equal(auth.keys[0].status, 'cloaked');

  assert.equal((await scopeFetch(svc, 'admin', 'POST', '/admin/surface/revoke', { body: JSON.stringify({ app: 'opencode' }) })).status, 200);
  scan = await (await scopeFetch(svc, 'admin', 'GET', '/admin/apps/scan?force=1')).json();
  row = scan.apps.find(a => a.id === 'opencode' && !a.missing);
  assert.equal(row, undefined, 'the next scan drops the active row (the ledger may keep it as missing)');

  const res = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    method: 'POST',
    headers: { authorization: `Bearer ${cred.reference}`, 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'x', messages: [] }),
  });
  assert.equal(res.status, 200, 'the vault reference stays active without a scan row');
  const hit = readProviderSpool(svc.dataDir).find(e => e.path === '/v1/chat/completions');
  assert.equal(hit.authorization, `Bearer ${S.SYNTH_OPENAI}`);
});

test('service: an enrolled manifest is re-read by the scan and a hand edit is named in coverage', async (t) => {
  const root = tmp(t, 'surface-svc-home-');
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const body = JSON.stringify({
    app: 'opencode', from: 'vendor.json',
    entries: [{ app: 'opencode', path: '.local/share/opencode' }],
  });
  assert.equal((await scopeFetch(svc, 'admin', 'POST', '/admin/surface/enroll', { body })).status, 200);

  const clean = await (await scopeFetch(svc, 'admin', 'GET', '/admin/apps/scan?force=1')).json();
  assert.equal((clean.coverage.unattributed || []).some(e => String(e.reason).startsWith('manifest-')), false);

  // hand edit: the seal no longer covers the file, the out-of-scope entry is still named by scope first.
  const manifestPath = path.join(svc.dataDir, SURFACE_FILENAME);
  const doc = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  doc.entries.push({ app: 'opencode', path: 'C:\\Users\\x' });
  fs.writeFileSync(manifestPath, JSON.stringify(doc));
  const dirty = await (await scopeFetch(svc, 'admin', 'GET', '/admin/apps/scan?force=1')).json();
  const got = (dirty.coverage.unattributed || []).map(e => e.reason);
  assert.ok(got.includes('manifest-scope-refused'), got);
  assert.ok(got.includes('manifest-seal-invalid'), got);
});

test('opencode: cloak an enrolled auth key and repoint its separate provider config', async (t) => {
  const root = tmp(t, 'opencode-cloak-home-');
  const authFile = path.join(root, '.local', 'share', 'opencode', 'auth.json');
  const configFile = path.join(root, '.config', 'opencode', 'opencode.json');
  fs.mkdirSync(path.dirname(authFile), { recursive: true });
  fs.mkdirSync(path.dirname(configFile), { recursive: true });
  fs.writeFileSync(authFile, JSON.stringify({ river: { type: 'api', key: S.SYNTH_OPENAI },
    openrouter: { type: 'api', key: 'sk-or-v1-' + 'a'.repeat(64) },
    catalogueonly: { type: 'api', key: S.SYNTH_ANTHROPIC },
    rollbackvendor: { type: 'api', key: S.SYNTH_OPENROUTER },
    duplicate: { type: 'api', key: S.SYNTH_GENERIC_MSY } }));
  const catalogueFile = path.join(root, '.cache', 'opencode', 'models.json');
  fs.mkdirSync(path.dirname(catalogueFile), { recursive: true });
  fs.writeFileSync(catalogueFile, JSON.stringify({
    openrouter: { id: 'openrouter', api: 'https://openrouter.ai/api/v1', models: {} },
    catalogueonly: { id: 'catalogueonly', api: 'https://api.catalogue.example/v1', models: {} } }));
  fs.writeFileSync(configFile, JSON.stringify({
    provider: { river: { options: { baseURL: 'https://api.river.example/v1' } },
      rollbackvendor: { options: { baseURL: 'https://api.rollback.example/v1' } },
      duplicate: { options: { baseURL: 'https://api.duplicate.example/v1' } },
      other: { options: { baseURL: 'https://api.duplicate.example/v1' } } },
  }));
  const calls = [];
  let removeEndpoint = false;
  const svc = await startTestService({
    appScanRoots: [root],
    dnsLookup: async () => {
      if (removeEndpoint) {
        removeEndpoint = false;
        const config = JSON.parse(fs.readFileSync(configFile, 'utf8'));
        delete config.provider.rollbackvendor.options.baseURL;
        fs.writeFileSync(configFile, JSON.stringify(config));
      }
      return [{ address: '93.184.216.34', family: 4 }];
    },
    upstreamDial: async input => {
      calls.push(input);
      const response = Readable.from([Buffer.from('{"object":"list","data":[]}')]);
      response.statusCode = input.target.hostname === 'openrouter.ai' && input.method === 'GET' ? 404 : 200;
      response.headers = { 'content-type': 'application/json' };
      return response;
    },
  });
  t.after(() => svc.close());
  const enrolled = await scopeFetch(svc, 'page', 'POST', '/admin/surface/enroll', {
    body: JSON.stringify({ app: 'opencode', from: 'fixture', entries: [
      { app: 'opencode', path: '.local/share/opencode' },
    ] }),
  });
  assert.equal(enrolled.status, 200);
  const scan = await (await scopeFetch(svc, 'page', 'GET', '/admin/apps/scan?force=1')).json();
  const row = scan.apps.flatMap(a => a.configs).flatMap(c => c.keys).find(k => k.context === 'river.key');
  assert.ok(row, 'the auth-store key is visible');
  const result = await (await scopeFetch(svc, 'page', 'POST', '/admin/apps/cloak-all', {
    body: JSON.stringify({ keyIds: [row.keyId] }),
  })).json();
  assert.equal(result.total, 1);
  assert.equal(result.results[0].status, 'cloaked', result.results[0].error);
  const reference = result.results[0].reference;
  assert.equal(JSON.parse(fs.readFileSync(authFile, 'utf8')).river.key, reference);
  assert.equal(JSON.parse(fs.readFileSync(configFile, 'utf8')).provider.river.options.baseURL,
    svc.proxyBaseUrl + '/v1');
  assert.equal(calls.length, 0);
  await scopeFetch(svc, 'page', 'POST', '/admin/credentials/' + result.results[0].credentialId + '/test');
  assert.ok(calls.length > 0);
  assert.equal(calls[0].headers.authorization, `Bearer ${S.SYNTH_OPENAI}`);
  const catalogueRow = scan.apps.flatMap(a => a.configs).flatMap(c => c.keys).find(k => k.context === 'catalogueonly.key');
  const router = scan.apps.flatMap(a => a.configs).flatMap(c => c.keys).find(k => k.context === 'openrouter.key');
  assert.equal(router.overrideSupported, true);
  const original = fs.readFileSync(configFile, 'utf8');
  const originalAuth = fs.readFileSync(authFile, 'utf8');
  const callsBeforeRouter = calls.length;
  const installed = await (await scopeFetch(svc, 'page', 'POST', '/admin/apps/fix', {
    body: JSON.stringify({ app: 'opencode', file: router.file, context: router.context,
      keyId: router.keyId, targetId: router.targetId }),
  })).json();
  assert.equal(installed.status, 'cloaked', installed.reason);
  assert.equal(installed.connectionStatus, 'awaiting-connection');
  assert.equal(calls.length, callsBeforeRouter);
  const diagnostic = await scopeFetch(svc, 'page', 'POST', '/admin/credentials/' + installed.credentialId + '/test');
  assert.equal((await diagnostic.json()).verdict, 'working');
  const routerCalls = calls.slice(callsBeforeRouter);
  const chatCalls = routerCalls.filter(call => call.method === 'POST' && call.target.hostname === 'openrouter.ai'
    && call.target.pathname === '/api/v1/chat/completions');
  assert.equal(chatCalls.length, 1, 'Test performs one authenticated chat probe');
  const [chat] = chatCalls;
  assert.equal(chat.headers.authorization, `Bearer ${'sk-or-v1-' + 'a'.repeat(64)}`);
  const routerReference = JSON.parse(fs.readFileSync(authFile, 'utf8')).openrouter.key;
  assert.notEqual(chat.headers.authorization, `Bearer ${routerReference}`);
  assert.equal(JSON.parse(fs.readFileSync(configFile)).provider.openrouter.options.baseURL, svc.proxyBaseUrl + '/api/v1');
  const fresh = await (await scopeFetch(svc, 'page', 'GET', '/admin/apps/scan?force=1')).json();
  const ref = fresh.apps.flatMap(a => a.configs).flatMap(c => c.keys).find(k => k.context === 'openrouter.key');
  assert.equal(ref.status, 'cloaked');
  assert.equal(ref.baseUrl, svc.proxyBaseUrl + '/api/v1');
  const restored = await scopeFetch(svc, 'page', 'POST', '/admin/apps/uncloak', {
    body: JSON.stringify({ app: 'opencode', keyId: ref.keyId,
      file: ref.file, context: ref.context, targetId: ref.targetId }),
  });
  assert.equal(restored.status, 200, (await restored.json()).error);
  assert.equal(fs.readFileSync(configFile, 'utf8'), original);
  assert.equal(fs.readFileSync(authFile, 'utf8'), originalAuth);
  assert.ok(catalogueRow);
  const before = fs.readFileSync(authFile, 'utf8');
  const catalogueResult = await (await scopeFetch(svc, 'page', 'POST', '/admin/apps/cloak-all', {
    body: JSON.stringify({ keyIds: [catalogueRow.keyId] }),
  })).json();
  assert.equal(catalogueResult.results[0].status, 'skipped');
  assert.equal(catalogueResult.results[0].error, 'no-writable-endpoint-config');
  assert.equal(fs.readFileSync(authFile, 'utf8'), before);
  const rollbackRow = scan.apps.flatMap(a => a.configs).flatMap(c => c.keys).find(k => k.context === 'rollbackvendor.key');
  assert.ok(rollbackRow);
  const backupsBefore = fs.readdirSync(path.dirname(authFile)).filter(name => name.includes('.cloakbak'));
  removeEndpoint = true;
  const rollbackResult = await (await scopeFetch(svc, 'page', 'POST', '/admin/apps/cloak-all', {
    body: JSON.stringify({ keyIds: [rollbackRow.keyId] }),
  })).json();
  assert.equal(rollbackResult.results[0].status, 'skipped', JSON.stringify(rollbackResult.results[0]));
  assert.equal(rollbackResult.results[0].error, 'config-changed');
  assert.equal(fs.readFileSync(authFile, 'utf8'), before);
  assert.deepEqual(fs.readdirSync(path.dirname(authFile)).filter(name => name.includes('.cloakbak')), backupsBefore);
  removeEndpoint = false;
  const duplicateRow = scan.apps.flatMap(a => a.configs).flatMap(c => c.keys).find(k => k.context === 'duplicate.key');
  assert.ok(duplicateRow);
  const duplicateResult = await (await scopeFetch(svc, 'page', 'POST', '/admin/apps/cloak-all', {
    body: JSON.stringify({ keyIds: [duplicateRow.keyId] }),
  })).json();
  assert.equal(duplicateResult.results[0].rolledBack, true, JSON.stringify(duplicateResult.results[0]));
  assert.equal(fs.readFileSync(authFile, 'utf8'), before);
});
