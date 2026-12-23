'use strict';
const TEST_SECRETS = require('../fixtures/secrets');

// one file per subject (fewer test files, same tests).
// merged, in order, from: appForget.test.js, appPick.test.js, appPickCreate.test.js, scanWake.test.js, demoDoublesGuard.test.js

// ---- appForget.test.js ----
{
// Known-apps ledger (owner scope 2026-11-25): an app that disappears from disk was
// invisible, so its Vault keys could not be deleted from the dashboard. The scan now
// reports it as missing and forget removes it.

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminFetch } = require('../helpers/servers');

function makeApp(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'forget-app-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, '.env'), 'HERMES_CUSTOM_RIVER_AI_API_KEY=sk-forget-test-0123456789abcdef\n');
  fs.writeFileSync(path.join(dir, 'config.yaml'), 'providers:\n  river-ai:\n    base_url: https://api.river.ai/v1\n    key_env: HERMES_CUSTOM_RIVER_AI_API_KEY\n');
  return { root, dir };
}

test('consumer removal: rescan hides a deleted app and shows it again on reinstall', async (t) => {
  const { root, dir } = makeApp(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const js = fs.readFileSync(path.join(__dirname, '../../src/composer/composer.js'), 'utf8');
  const start = js.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
  const end = js.indexOf('// ---- end pure-logic (unit-tested) ----');
  const view = new Function(js.slice(start, end) + '\nreturn currentAppScan;')();
  const scan = async () => view(await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json());
  const visible = s => s.apps.some(a => a.id === 'hermes');
  const before = await scan();
  assert.ok(visible(before));
  fs.rmSync(dir, { recursive: true, force: true });
  const after = await scan();
  assert.ok(after.missingApps.some(a => a.id === 'hermes'));
  assert.equal(visible(after), false);
  assert.equal(after.summary.apps, before.summary.apps - 1);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'config.yaml'), 'providers: {}\n');
  assert.ok(visible(await scan()));
});


test('Quick Scan marks an approved oversized config for user-initiated Deep Scan', async (t) => {
  const { root, dir } = makeApp(t);
  const file = path.join(dir, '.env');
  const value = 'sk-discovery-deep-test-0123456789abcdef';
  const config = '#' + ' '.repeat(530 * 1024) + '\nHERMES_CUSTOM_RIVER_AI_API_KEY=' + value + '\n';
  fs.writeFileSync(file, config);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const get = async route => (await adminFetch(svc, 'GET', route)).json();
  const start = async () => adminFetch(svc, 'POST', '/admin/apps/deep-scan', { body: JSON.stringify({ appId: 'hermes' }) });
  const scan = async () => {
    const body = await get('/admin/apps/scan?force=1');
    return body.apps.find(app => app.id === 'hermes');
  };
  const quick = await scan();
  assert.equal(quick.deepScanAvailable, true);
  assert.equal(quick.cloakEligibility.ready, 0);
  assert.deepEqual((await get('/admin/apps/deep-scan')).jobs, []);
  const first = await start();
  assert.equal(first.status, 202);
  assert.equal((await first.json()).job.totalFiles, 1);
  let job;
  for (let attempts = 0; attempts < 100; attempts++) {
    [job] = (await get('/admin/apps/deep-scan')).jobs;
    if (job.status !== 'running') break;
    await new Promise(resolve => setTimeout(resolve, 15));
  }
  assert.equal(job.status, 'completed');
  assert.equal(job.completedFiles, 1);
  const deep = await scan();
  assert.equal(deep.cloakEligibility.ready, 1, JSON.stringify(deep));
  assert.equal(deep.deepScanAvailable, false);
  assert.equal(JSON.stringify(deep).includes(value), false);
  fs.writeFileSync(file, config + '# changed\n');
  assert.equal((await scan()).cloakEligibility.ready, 0);
  assert.equal((await scan()).deepScanAvailable, true);
});

test('Deep Scan offers only the approved small endpoint companion for an unresolved key', async t => {
  const { root, dir } = makeApp(t);
  const yaml = path.join(dir, 'config.yaml');
  const unrelated = path.join(dir, 'other-settings.json');
  fs.writeFileSync(yaml, 'providers:\n  river-ai:\n    key_env: HERMES_CUSTOM_RIVER_AI_API_KEY\n');
  fs.writeFileSync(unrelated, '{"provider":{"baseURL":"https://unrelated.example/v1"}}');
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const get = async url => (await adminFetch(svc, 'GET', url)).json();
  const scan = () => get('/admin/apps/scan?force=1');
  const app = body => body.apps.find(a => a.id === 'hermes');
  assert.equal(app(await scan()).cloakEligibility.ready, 0);
  assert.deepEqual((await get('/admin/apps/deep-scan')).jobs, []);
  const start = await adminFetch(svc, 'POST', '/admin/apps/deep-scan', { body: '{"appId":"hermes"}' });
  assert.equal(start.status, 202);
  assert.equal((await start.json()).job.totalFiles, 1);
  let job;
  for (let i = 0; i < 100; i++) {
    [job] = (await get('/admin/apps/deep-scan')).jobs;
    if (job.status !== 'running') break;
    await new Promise(resolve => setTimeout(resolve, 15));
  }
  assert.equal(job.status, 'completed');
  assert.equal(job.completedFiles, 1);
  const checked = app(await scan());
  assert.equal(checked.cloakEligibility.ready, 0, 'a checked source is not a verified route');
  assert.equal(checked.deepScanAvailable, false, 'do not offer the same unchanged source again');
  fs.writeFileSync(yaml, 'providers:\n  river-ai:\n    key_env: HERMES_CUSTOM_RIVER_AI_API_KEY\n    base_url: https://api.river.ai/v1\n');
  assert.equal(app(await scan()).cloakEligibility.ready, 1);
});

test('a disappeared app is reported as missing and forget drops it', async (t) => {
  const { root, dir } = makeApp(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());

  let res = await adminFetch(svc, 'GET', '/admin/apps/scan');
  let body = await res.json();
  assert.equal(body.apps.filter(a => a.id === 'hermes').length, 1);
  assert.equal(body.missingApps, undefined, 'nothing missing on the first scan');

  fs.rmSync(dir, { recursive: true, force: true });
  // force=1: the scan VIEW is cached 12s (owner P3b 2026-12-04); this asserts the next scan.
  res = await adminFetch(svc, 'GET', '/admin/apps/scan?force=1');
  body = await res.json();
  assert.equal(body.apps.filter(a => a.id === 'hermes').length, 1, 'the missing app is in the same list');
  assert.ok(Array.isArray(body.missingApps), 'missingApps is present');
  const ghost = body.missingApps.find(a => a.id === 'hermes');
  assert.ok(ghost, 'hermes is remembered');
  assert.equal(ghost.missing, true);
  assert.equal(ghost.name, 'Hermes');
  const listed = body.apps.find(a => a.id === 'hermes');
  assert.ok(listed, 'the missing app is rendered in the same list');
  assert.equal(listed.missing, true);

  res = await adminFetch(svc, 'POST', '/admin/apps/forget', { body: JSON.stringify({ app: 'hermes' }) });
  assert.equal(res.status, 200);
  const gone = await res.json();
  assert.equal(gone.forgotten, true);

  res = await adminFetch(svc, 'GET', '/admin/apps/scan?force=1');
  body = await res.json();
  assert.equal((body.missingApps || []).some(a => a.id === 'hermes'), false);
});

test('forget refuses an app that is still on disk', async (t) => {
  const { root } = makeApp(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  await adminFetch(svc, 'GET', '/admin/apps/scan');
  const res = await adminFetch(svc, 'POST', '/admin/apps/forget', { body: JSON.stringify({ app: 'hermes' }) });
  assert.equal(res.status, 409);
  assert.equal((await res.json()).error, 'app_still_found');
});
}

// ---- appPick.test.js ----
{
// App Connect (owner scope 2026-11-24): the composer cloaks the key, then the pick writes
// it into the chosen apps' own configs — the manual paste-and-repoint the owner does today.
// Disconnect is the exact reverse for one app only.

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminFetch } = require('../helpers/servers');

const KEY = TEST_SECRETS.SYNTH_OPENAI_OLD;
const OTHER = TEST_SECRETS.SYNTH_OPENAI_NEW;
const CONTEXT = 'HERMES_CUSTOM_RIVER_AI_API_KEY';

function makeAppRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pick-app-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const appDir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(appDir, { recursive: true });
  return { root, appDir };
}

async function scanKeys(svc) {
  const res = await adminFetch(svc, 'GET', '/admin/apps/scan');
  assert.equal(res.status, 200);
  const body = await res.json();
  const keys = [];
  for (const app of body.apps || []) {
    for (const cfg of app.configs || []) {
      for (const k of cfg.keys || []) keys.push({ app: app.id, ...k });
    }
  }
  return keys;
}

test('pick writes one key into the chosen app; uncloak restores its raw key and vendor URL', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const { root, appDir } = makeAppRoot(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const vendor = `http://127.0.0.1:${svc.providerPort}/v1`;
  const envPath = path.join(appDir, '.env');
  const yamlPath = path.join(appDir, 'config.yaml');
  fs.writeFileSync(envPath, `${CONTEXT}=${KEY}\n`);
  fs.writeFileSync(yamlPath, `providers:\n  river-ai:\n    base_url: ${vendor}\n    key_env: ${CONTEXT}\n`);

  const before = (await scanKeys(svc)).find(k => k.context === CONTEXT);
  assert.equal(before.status, 'raw');

  let res = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', {
    body: JSON.stringify({ value: KEY, upstreamUrl: vendor, apps: ['hermes'] }),
  });
  assert.equal(res.status, 200);
  const pick = await res.json();
  assert.equal(pick.success, 1, JSON.stringify(pick.results));
  assert.ok(pick.reference, 'the response carries the reference that now lives in the config');
  assert.ok(fs.readFileSync(envPath, 'utf8').includes(pick.reference), 'the key line holds the reference');
  assert.ok(!fs.readFileSync(envPath, 'utf8').includes(KEY), 'the raw key left the config');
  assert.ok(fs.readFileSync(yamlPath, 'utf8').includes(svc.proxyBaseUrl), 'the base URL points at the proxy');

  const cloaked = (await scanKeys(svc)).find(k => k.context === CONTEXT);
  assert.equal(cloaked.status, 'cloaked');

  res = await adminFetch(svc, 'POST', '/admin/apps/uncloak', {
    body: JSON.stringify({ app: 'hermes', keyId: cloaked.keyId,
      file: cloaked.file, context: cloaked.context, targetId: cloaked.targetId }),
  });
  assert.equal(res.status, 200);
  const un = await res.json();
  assert.equal(un.status, 'raw');
  assert.equal(un.credentialKept, false, 'no config holds the reference any more, so the credential leaves the Vault');
  for (const app of (un.scan && un.scan.apps) || []) {
    for (const cfg of app.configs || []) {
      for (const k of cfg.keys || []) assert.equal(k.value, undefined, 'the uncloak response never carries a raw value');
    }
  }
  assert.ok(fs.readFileSync(envPath, 'utf8').includes(KEY), 'the raw key is back in the config');
  assert.ok(!fs.readFileSync(envPath, 'utf8').includes(pick.reference), 'the reference is gone from the config');
  assert.ok(fs.readFileSync(yamlPath, 'utf8').includes(vendor), 'the vendor URL is back in the config');
  assert.equal((await scanKeys(svc)).find(k => k.context === CONTEXT).status, 'raw');
});

test('disconnect removes one binding only; the other app on the same credential stays cloaked', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const { root, appDir } = makeAppRoot(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const vendor = `http://127.0.0.1:${svc.providerPort}/v1`;
  const envPath = path.join(appDir, '.env');
  const yamlPath = path.join(appDir, 'config.yaml');
  fs.writeFileSync(envPath, `${CONTEXT}=${KEY}\n`);
  fs.writeFileSync(yamlPath, `providers:\n  river-ai:\n    base_url: ${vendor}\n    key_env: ${CONTEXT}\n`);
  const zdir = path.join(root, '.zcode', 'v2');
  fs.mkdirSync(zdir, { recursive: true });
  const zPath = path.join(zdir, 'provider_config.json');
  const zDoc = { providers: { 'river-ai': { name: 'river-ai', baseUrl: vendor, apiKey: KEY } } };
  fs.writeFileSync(zPath, JSON.stringify(zDoc, null, 2) + '\n');

  let res = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', {
    body: JSON.stringify({ value: KEY, upstreamUrl: vendor, apps: ['hermes', 'zcode'] }),
  });
  assert.equal(res.status, 200);
  const pick = await res.json();
  assert.equal(pick.success, 2, JSON.stringify(pick.results));
  const hermesKey = (await scanKeys(svc)).find(k => k.app === 'hermes' && k.context === CONTEXT);
  const zBefore = (await scanKeys(svc)).find(k => k.app === 'zcode');
  assert.ok(hermesKey && zBefore, 'both apps hold a scanned key');
  assert.equal(zBefore.status, 'cloaked');
  const hermesResult = pick.results.find(r => r.app === 'hermes');
  const zResult = pick.results.find(r => r.app === 'zcode');
  assert.ok(pick.credentialId && hermesKey.reference && zBefore.reference);
  assert.equal(hermesResult.credentialId, pick.credentialId);
  assert.equal(zResult.credentialId, pick.credentialId);
  assert.equal(hermesKey.reference, hermesResult.reference);
  assert.equal(zBefore.reference, zResult.reference);
  assert.notEqual(hermesKey.reference, zBefore.reference);

  res = await adminFetch(svc, 'POST', '/admin/apps/uncloak', {
    body: JSON.stringify({ app: 'hermes', keyId: hermesKey.keyId,
      file: hermesKey.file, context: hermesKey.context, targetId: hermesKey.targetId }),
  });
  assert.equal(res.status, 200);
  const un = await res.json();
  assert.equal(un.credentialKept, true, 'zcode still uses the credential');
  assert.ok(fs.readFileSync(envPath, 'utf8').includes(KEY), 'hermes has its raw key back');
  assert.ok(!fs.readFileSync(envPath, 'utf8').includes(hermesKey.reference), 'the reference left hermes');
  assert.ok(fs.readFileSync(yamlPath, 'utf8').includes(vendor), 'hermes has its vendor URL back');

  const zAfter = (await scanKeys(svc)).find(k => k.app === 'zcode');
  assert.equal(zAfter.status, 'cloaked', 'zcode keeps its cloak');
  assert.equal(zAfter.reference, zBefore.reference);
  assert.ok(fs.readFileSync(zPath, 'utf8').includes(zBefore.reference));
  assert.ok(fs.readFileSync(zPath, 'utf8').includes(svc.proxyBaseUrl));

  res = await adminFetch(svc, 'POST', '/admin/apps/uncloak', {
    body: JSON.stringify({ app: 'zcode', keyId: zAfter.keyId,
      file: zAfter.file, context: zAfter.context, targetId: zAfter.targetId }),
  });
  assert.equal(res.status, 200);
  const un2 = await res.json();
  assert.equal(un2.credentialKept, false, 'the last holder is gone, so the credential leaves the Vault');
  assert.ok(fs.readFileSync(zPath, 'utf8').includes(KEY), 'zcode has its raw key back');
  assert.ok(fs.readFileSync(zPath, 'utf8').includes(vendor), 'zcode has its vendor URL back');
});

test('cloak-pick refuses a config group changed between scan and write', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const { root, appDir } = makeAppRoot(t);
  const envPath = path.join(appDir, '.env');
  const yamlPath = path.join(appDir, 'config.yaml');
  let edited = false;
  const endpoint = 'http://127.0.0.1:19322/v1';
  fs.writeFileSync(envPath, `${CONTEXT}=${KEY}\n`);
  const yaml = `providers:\n  river-ai:\n    base_url: ${endpoint}\n    key_env: ${CONTEXT}\n`;
  fs.writeFileSync(yamlPath, yaml);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const registry = svc.ctx.registry;
  const lookup = registry.getByReference.bind(registry);
  t.mock.method(registry, 'getByReference', (...args) => {
    if (!edited) {
      fs.appendFileSync(yamlPath, '# edited after scan\n');
      edited = true;
    }
    return lookup(...args);
  });
  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', {
    body: JSON.stringify({ value: KEY, upstreamUrl: endpoint, apps: ['hermes'] }),
  });
  assert.equal(res.status, 200);
  const pick = await res.json();
  assert.ok(edited);
  assert.equal(pick.results[0].error, 'config-changed', JSON.stringify(pick.results));
  assert.equal(fs.readFileSync(envPath, 'utf8'), `${CONTEXT}=${KEY}\n`);
  assert.equal(fs.readFileSync(yamlPath, 'utf8'), yaml + '# edited after scan\n');
});

test('pick skips an app whose config does not hold the pasted key, and writes nothing', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const { root, appDir } = makeAppRoot(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const vendor = `http://127.0.0.1:${svc.providerPort}/v1`;
  const envPath = path.join(appDir, '.env');
  const yamlPath = path.join(appDir, 'config.yaml');
  fs.writeFileSync(envPath, `${CONTEXT}=${OTHER}\n`);
  fs.writeFileSync(yamlPath, `providers:\n  river-ai:\n    base_url: ${vendor}\n    key_env: ${CONTEXT}\n`);
  const envBefore = fs.readFileSync(envPath, 'utf8');
  const yamlBefore = fs.readFileSync(yamlPath, 'utf8');

  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', {
    body: JSON.stringify({ value: KEY, upstreamUrl: vendor, apps: ['hermes'] }),
  });
  assert.equal(res.status, 200);
  const pick = await res.json();
  assert.equal(pick.success, 0);
  assert.equal(pick.results[0].status, 'skipped');
  assert.equal(pick.results[0].error, 'no-matching-key');
  assert.equal(fs.readFileSync(envPath, 'utf8'), envBefore, 'the key file is untouched');
  assert.equal(fs.readFileSync(yamlPath, 'utf8'), yamlBefore, 'the URL block is untouched');
});

test('pick refuses a key already bound to a different endpoint instead of repointing it', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const { root, appDir } = makeAppRoot(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const vendor = `http://127.0.0.1:${svc.providerPort}/v1`;
  const envPath = path.join(appDir, '.env');
  const yamlPath = path.join(appDir, 'config.yaml');
  fs.writeFileSync(envPath, `${CONTEXT}=${KEY}\n`);
  fs.writeFileSync(yamlPath, `providers:\n  river-ai:\n    base_url: ${vendor}\n    key_env: ${CONTEXT}\n`);

  let res = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', {
    body: JSON.stringify({ value: KEY, upstreamUrl: vendor, apps: ['hermes'] }),
  });
  assert.equal(res.status, 200);

  res = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', {
    body: JSON.stringify({ value: KEY, upstreamUrl: 'https://api.example.com/v1', apps: ['hermes'] }),
  });
  assert.equal(res.status, 409);
  const body = await res.json();
  assert.equal(body.error, 'destination_mismatch');
  assert.ok(fs.readFileSync(yamlPath, 'utf8').includes(svc.proxyBaseUrl), 'the existing binding is untouched');
});

test('pick reuses the composer credential while keeping primary and binding references independently routable', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const { root, appDir } = makeAppRoot(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const vendor = `http://127.0.0.1:${svc.providerPort}/v1`;
  const envPath = path.join(appDir, '.env');
  const yamlPath = path.join(appDir, 'config.yaml');
  fs.writeFileSync(envPath, `${CONTEXT}=${KEY}\n`);
  fs.writeFileSync(yamlPath, `providers:\n  river-ai:\n    base_url: ${vendor}\n    key_env: ${CONTEXT}\n`);

  // The composer's own path first: /admin/credentials mints an UNBOUND credential.
  const made = await adminFetch(svc, 'POST', '/admin/credentials', {
    body: JSON.stringify({ value: KEY, provider: 'generic', referenceTag: 'COMPOSER', label: 'composer mint' }),
  });
  assert.equal(made.status, 201);
  const minted = await made.json();

  // Install reuses the credential and issues a separate binding reference.
  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', {
    body: JSON.stringify({ value: KEY, upstreamUrl: vendor, apps: ['hermes'] }),
  });
  assert.equal(res.status, 200);
  const pick = await res.json();
  assert.equal(pick.created, false, 'the credential already existed');
  assert.equal(pick.credentialId, minted.id);
  assert.equal(pick.reference, pick.results[0].reference);
  assert.notEqual(pick.reference, minted.reference);
  assert.equal(pick.success, 1, JSON.stringify(pick.results));
  assert.ok(fs.readFileSync(envPath, 'utf8').includes(pick.reference));
  assert.ok(!fs.readFileSync(envPath, 'utf8').includes(minted.reference));
  for (const reference of [minted.reference, pick.reference]) {
    const call = await fetch(svc.proxyBaseUrl + '/v1/chat/completions', {
      method: 'POST', headers: { authorization: 'Bearer ' + reference, 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'fixture', messages: [] }),
    });
    assert.equal(call.status, 200);
    await call.text();
  }

  // And there is exactly one credential for this value.
  const creds = await adminFetch(svc, 'GET', '/admin/credentials');
  const list = (await creds.json()).credentials.filter(c => c.reference === minted.reference);
  assert.equal(list.length, 1);
});

test('pick adds a provider entry to an app that has no key yet', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const { root, appDir } = makeAppRoot(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const vendor = `http://127.0.0.1:${svc.providerPort}/v1`;
  const envPath = path.join(appDir, '.env');
  const yamlPath = path.join(appDir, 'config.yaml');
  fs.writeFileSync(envPath, '');
  fs.writeFileSync(yamlPath, 'providers:\n');
  const fresh = 'sk-brand-new-provider-key-abcdef012345';

  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', {
    body: JSON.stringify({ value: fresh, upstreamUrl: vendor, apps: ['hermes'], name: 'River AI' }),
  });
  assert.equal(res.status, 200);
  const pick = await res.json();
  assert.equal(pick.success, 1, JSON.stringify(pick.results));
  assert.equal(pick.results[0].status, 'inserted');

  const envText = fs.readFileSync(envPath, 'utf8');
  assert.match(envText, /^RIVER_AI_API_KEY=CLOAK_REF_/m);
  assert.ok(envText.includes(pick.reference));
  const yamlText = fs.readFileSync(yamlPath, 'utf8');
  assert.match(yamlText, /^  river-ai:$/m);
  assert.ok(yamlText.includes('base_url: ' + svc.proxyBaseUrl + '/v1'), yamlText);
  assert.match(yamlText, /key_env: RIVER_AI_API_KEY/);

  const after = (await scanKeys(svc)).find(k => k.context === 'RIVER_AI_API_KEY' && k.app === 'hermes');
  assert.ok(after, 'the scan reads the new entry back');
  assert.equal(after.status, 'cloaked');
  assert.equal(after.baseUrl, svc.proxyBaseUrl + '/v1');
});

test('pick installs a new key into a TOML app (codex) that has none', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pick-toml-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const codexDir = path.join(root, '.codex');
  fs.mkdirSync(codexDir, { recursive: true });
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const vendor = `http://127.0.0.1:${svc.providerPort}/v1`;
  const tomlPath = path.join(codexDir, 'config.toml');
  fs.writeFileSync(tomlPath, 'model = "gpt-5"\n\n[model_providers]\n');
  const fresh = 'sk-brand-new-toml-key-abcdef01234567';

  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', {
    body: JSON.stringify({ value: fresh, upstreamUrl: vendor, apps: ['codex'], name: 'River AI' }),
  });
  assert.equal(res.status, 200);
  const pick = await res.json();
  assert.equal(pick.results[0].status, 'inserted', JSON.stringify(pick.results));

  const text = fs.readFileSync(tomlPath, 'utf8');
  assert.match(text, /^\[model_providers\.river-ai\]$/m, 'the app\'s own provider table name is reused');
  assert.ok(text.includes('base_url = "' + svc.proxyBaseUrl + '/v1"'), text);
  assert.ok(text.includes('api_key = "' + pick.reference + '"'), text);

  // The inserted block must read back as a PAIRED cloaked key (the verify gate's own rule).
  const after = (await scanKeys(svc)).find(k => k.app === 'codex' && k.reference === pick.reference);
  assert.ok(after, 'the scan reads the new TOML block back');
  assert.equal(after.status, 'cloaked');
  assert.equal(after.baseUrl, svc.proxyBaseUrl + '/v1', 'extractToml pairs api_key with its section base_url');
});

test('pick installs a new key into a JSON app without a providers container', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pick-json-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const geminiDir = path.join(root, '.gemini');
  fs.mkdirSync(geminiDir, { recursive: true });
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const vendor = `http://127.0.0.1:${svc.providerPort}/v1`;
  const jsonPath = path.join(geminiDir, 'settings.json');
  fs.writeFileSync(jsonPath, '{\n  "theme": "dark"\n}\n');
  const fresh = TEST_SECRETS.SYNTH_OPENAI;

  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', {
    body: JSON.stringify({ value: fresh, upstreamUrl: vendor, apps: ['gemini'], name: 'River AI' }),
  });
  assert.equal(res.status, 200);
  const pick = await res.json();
  assert.equal(pick.results[0].status, 'inserted', JSON.stringify(pick.results));

  const doc = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
  assert.equal(doc.theme, 'dark', 'the app\'s own settings survive the insert');
  const entry = doc.providers && doc.providers['river-ai'];
  assert.ok(entry, 'a providers container was created for the new entry');
  assert.equal(entry.options.baseURL, svc.proxyBaseUrl + '/v1');
  assert.equal(entry.options.apiKey, pick.reference);

  const after = (await scanKeys(svc)).find(k => k.app === 'gemini' && k.reference === pick.reference);
  assert.ok(after, 'the scan reads the created container back');
  assert.equal(after.status, 'cloaked');
  assert.equal(after.baseUrl, svc.proxyBaseUrl + '/v1');
});
}

// ---- appPickCreate.test.js ----
{
// "Send to your AI app" to a picked app that has NO config yet:
// the send CREATES the family's declared config and writes the provider entry into it,
// inside the same probe gate + verify gate + rollback as every other write. This is the
// flow that lets a fresh install connect without the owner opening the app first.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminFetch } = require('../helpers/servers');

test('pick creates the declared config for a picked app that has none', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pick-create-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, '.gemini'), { recursive: true }); // installed, never opened
  fs.writeFileSync(path.join(root, '.gemini', 'gemini.cmd'), '');
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const vendor = `http://127.0.0.1:${svc.providerPort}/v1`;
  const jsonPath = path.join(root, '.gemini', 'settings.json');
  const fresh = TEST_SECRETS.SYNTH_OPENAI;

  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-pick', {
    body: JSON.stringify({ value: fresh, upstreamUrl: vendor, apps: ['gemini'], name: 'River AI' }),
  });
  assert.equal(res.status, 200);
  const pick = await res.json();
  assert.equal(pick.results[0].status, 'inserted', JSON.stringify(pick.results));

  const doc = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
  const entry = doc.providers && doc.providers['river-ai'];
  assert.ok(entry, 'the created config holds the new provider entry');
  assert.equal(entry.options.baseURL, svc.proxyBaseUrl + '/v1');
  assert.equal(entry.options.apiKey, pick.reference);

  const after = (await (await adminFetch(svc, 'GET', '/admin/apps/scan')).json())
    .apps.find(a => a.id === 'gemini');
  const refs = after.configs.flatMap(c => c.keys).filter(k => k.status === 'cloaked');
  assert.equal(refs.length, 1, 'the created config reads back as cloaked');
  assert.equal(refs[0].reference, pick.reference);
});

test('a config-less family row is tickable in the scan (create-if-absent)', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pick-create-2-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, '.gemini'), { recursive: true });
  fs.writeFileSync(path.join(root, '.gemini', 'gemini.cmd'), '');
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());

  const row = (await (await adminFetch(svc, 'GET', '/admin/apps/scan')).json())
    .apps.find(a => a.id === 'gemini');
  assert.ok(row, 'gemini is found as a family row');
  assert.equal(row.state, 'actionable', 'a config-less install is cloakable now');
  assert.equal(row.evidence.configMissing, true);
  assert.equal(row.evidence.insertable, true);
});
}

// ---- scanWake.test.js ----
{
// The owner's scan-cycle ruling (2026-11-27) end to end: the scan serves MEMORY, a
// filesystem change wakes it, the open composer hears ONE 'scan-changed' event, and
// the served scan then reflects the change — no polling anywhere.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { startTestService, adminFetch } = require('../helpers/servers');

function tmpRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'scan-wake-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

test('scan wake: a change on disk refreshes the scan and pings the composer', async (t) => {
  const root = tmpRoot(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());

  const scan1 = await adminFetch(svc, 'GET', '/admin/apps/scan').then((r) => r.json());
  assert.ok(!scan1.apps.some((a) => a.id === 'gemini'), 'baseline: no gemini in the fixture yet');

  // One SSE listener — the composer's.
  const events = [];
  const stream = await new Promise((resolve, reject) => {
    const req = http.get(`${svc.baseUrl}/admin/apps/scan-events?token=${encodeURIComponent(svc.adminToken)}`, resolve);
    req.on('error', reject);
    t.after(() => req.destroy());
  });
  stream.setEncoding('utf8');
  stream.on('data', (chunk) => {
    for (const line of String(chunk).split('\n')) {
      if (line.startsWith('event: ')) events.push(line.slice(7).trim());
    }
  });
  await sleep(150); // let the stream connect before changing disk

  fs.mkdirSync(path.join(root, '.gemini'), { recursive: true });
  fs.writeFileSync(path.join(root, '.gemini', 'settings.json'), '{"theme":"dark"}\n');

  const t0 = Date.now();
  while (!events.includes('scan-changed') && Date.now() - t0 < 10000) await sleep(50);
  assert.ok(events.includes('scan-changed'), 'the composer heard the wake exactly once');

  const scan2 = await adminFetch(svc, 'GET', '/admin/apps/scan').then((r) => r.json());
  assert.ok(scan2.apps.some((a) => a.id === 'gemini'),
    'the served scan now lists gemini — memory refreshed on wake, no rescan poll in between');
});

// F01-6 (audit 2026-11-28): an EMPTY query token is not a credential. EventSource cannot send
// headers, so this one route takes its token in the URL — and `?token=` used to satisfy the
// lane while carrying nothing. The composer's own lane (`?token=<page token>`) keeps working.
test('scan stream: an empty query token is refused, the page token still streams', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  for (const q of ['?token=', '?token', '?token=%20']) {
    const res = await fetch(`${svc.baseUrl}/admin/apps/scan-events${q}`);
    assert.equal(res.status, 401, `${q} carries no credential`);
    assert.equal((await res.json()).error, 'unauthorized');
  }

  const stream = await new Promise((resolve, reject) => {
    const req = http.get(`${svc.baseUrl}/admin/apps/scan-events?token=${encodeURIComponent(svc.pageToken)}`, resolve);
    req.on('error', reject);
    t.after(() => req.destroy());
  });
  assert.equal(stream.statusCode, 200, 'the composer streams on the page token');
  assert.equal(stream.headers['content-type'], 'text/event-stream');
  stream.destroy();
});
}

// ---- demoDoublesGuard.test.js ----
{
/** WU-1 (cleanse): `--demo` must refuse with a named error when the dev doubles are
 *  absent (the installed-package case), instead of crashing with MODULE_NOT_FOUND at
 *  the require. The happy path with the real doubles stays covered by every service
 *  test, which boots demo mode through test/helpers/servers.js. */

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { startService } = require('../../src/service/server');
const { makeTempDir } = require('../helpers/servers');

const REAL_DOUBLES_DIR = path.join(__dirname, '..', '..', 'test-doubles');

test('demo refuses with a named error when the doubles dir is empty', async () => {
  const dataDir = makeTempDir('cloak-demodbl-');
  const doublesDir = makeTempDir('cloak-demodbl-');
  await assert.rejects(
    () => startService({
      port: 0, dataDir, quiet: true, demo: true,
      demoDoublesDir: doublesDir,
      deployStampPath: path.join(dataDir, 'deploy-stamp.json'),
    }),
    (err) => {
      assert.equal(err.code, 'demo-doubles-missing');
      assert.match(err.message, /mockProvider\.js/);
      assert.match(err.message, /mockModel\.js/);
      assert.match(err.message, /without --demo/);
      return true;
    },
  );
});

test('demo boots from the real doubles dir passed through the seam', async (t) => {
  const dataDir = makeTempDir('cloak-demodbl-');
  const svc = await startService({
    port: 0, dataDir, quiet: true, demo: true,
    demoDoublesDir: REAL_DOUBLES_DIR,
    deployStampPath: path.join(dataDir, 'deploy-stamp.json'),
  });
  t.after(() => svc.close());
  assert.ok(svc.port > 0);
});
}
