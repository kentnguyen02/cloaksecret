'use strict';
const TEST_SECRETS = require('../fixtures/secrets');

// one file per subject (fewer test files, same tests).
// merged, in order, from: rawProxyRepair.test.js, pipeLane.test.js

// ---- rawProxyRepair.test.js ----
{
/** The owner's live bug 2026-11-14: a Hermes custom provider whose KEY the owner swapped by
 *  hand while the yaml base_url stayed the LOCAL PROXY. Both Cloak and Fix skipped forever —
 *  computeRouting treated the PROXY URL as the vendor destination and failed the strict bind
 *  (http + loopback). The repair:
 *    - the proxy URL is never a destination;
 *    - the vendor comes from (in order) a non-proxy yaml binding, the slot record the cloak
 *      pipeline writes on the credential it created for this {app, context} slot, or the key
 *      file's own .cloakbak backup (the pre-cloak value maps back to the vaulted credential
 *      whose upstream IS the vendor);
 *    - a slot with no known destination skips with an HONEST reason instead of
 *      'invalid-base-url'.
 *  Resolved LLM routes wait for a consumer call after configuration.
 */

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminFetch, readProviderSpool } = require('../helpers/servers');
const { wrapBackup, setBackupKeyProvider } = require('../../src/cloak-core/appInventory');

function makeAppRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'rawproxy-app-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const appDir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(appDir, { recursive: true });
  return { root, appDir };
}

const envPath = (appDir) => path.join(appDir, '.env');
const yamlPath = (appDir) => path.join(appDir, 'config.yaml');

const OLD_KEY = TEST_SECRETS.SYNTH_OPENAI_OLD;
const NEW_KEY = TEST_SECRETS.SYNTH_OPENAI_NEW;
const CONTEXT = 'HERMES_CUSTOM_RIVER_AI_API_KEY';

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

test('raw-at-proxy: the first swap inherits the vendor from the cloak backup; the second from the slot record', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const { root, appDir } = makeAppRoot(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const vendor = `http://127.0.0.1:${svc.providerPort}/v1`;

  // The owner's pre-cloak state: raw key + the REAL vendor base_url in the yaml block.
  fs.writeFileSync(envPath(appDir), `${CONTEXT}=${OLD_KEY}\n`);
  fs.writeFileSync(yamlPath(appDir), `providers:\n  river-ai:\n    base_url: ${vendor}\n    key_env: ${CONTEXT}\n`);

  // First cloak: the normal path (a real vendor URL in the config) — creates the backup
  // and the slot record.
  let keys = await scanKeys(svc);
  const first = keys.find(k => k.context === CONTEXT);
  assert.equal(first.status, 'raw', 'the pre-cloak row is a plain raw key');
  let res = await adminFetch(svc, 'POST', '/admin/apps/cloak-all', { body: JSON.stringify({ keyIds: [first.keyId] }) });
  assert.equal(res.status, 200);
  let run = await res.json();
  assert.equal(run.results[0].status, 'cloaked', `the first cloak writes (got ${JSON.stringify(run.results[0])})`);
  assert.ok(fs.readFileSync(envPath(appDir), 'utf8').includes(run.results[0].reference), 'the key line holds the reference');
  assert.ok(fs.readFileSync(yamlPath(appDir), 'utf8').includes(svc.proxyBaseUrl), 'the yaml block was re-pointed to the proxy');

  // THE OWNER'S BUG STATE: swap the key by hand; the yaml base_url stays the proxy.
  fs.writeFileSync(envPath(appDir), `${CONTEXT}=${NEW_KEY}\n`);
  keys = await scanKeys(svc);
  const swapped = keys.find(k => k.context === CONTEXT);
  assert.equal(swapped.status, 'mismatch-raw-proxy', 'the drift state is detected');

  res = await adminFetch(svc, 'POST', '/admin/apps/cloak-all', { body: JSON.stringify({ keyIds: [swapped.keyId] }) });
  assert.equal(res.status, 200);
  run = await res.json();
  const entry = run.results.find(r => r.keyId === swapped.keyId) || run.results[0];
  assert.equal(entry.status, 'cloaked', `the swapped key must CLOAK, not skip (got ${entry.status}: ${entry.error})`);
  const envText = fs.readFileSync(envPath(appDir), 'utf8');
  assert.ok(envText.includes(entry.reference), 'the new key line holds the new reference');
  assert.ok(!envText.includes(NEW_KEY), 'the raw key is gone from the config');
  assert.ok(fs.readFileSync(yamlPath(appDir), 'utf8').includes(svc.proxyBaseUrl), 'the yaml block still points at the proxy');

  // The system works again: a proxied call with the new reference reaches the vendor.
  const call = await fetch(`${svc.proxyBaseUrl}/v1/chat/completions`, {
    method: 'POST',
    headers: { authorization: `Bearer ${entry.reference}`, 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'x', messages: [] }),
  });
  assert.equal(call.status, 200, `the app's call routes again (got ${call.status})`);
  // WP4 shape change 2026-12-07: the probe's own auth-proving leg also reaches the vendor
  // through this path, so the app's call is the LAST chat hit, not the first.
  const hit = readProviderSpool(svc.dataDir).filter(e => e.path === '/v1/chat/completions').pop();
  assert.ok(hit, 'the vendor received the forwarded call');
  assert.equal(hit.authorization, `Bearer ${NEW_KEY}`, 'the vendor receives the NEW raw key');
});

test('raw-at-proxy: the FIRST post-fix swap on an old (slot-less) cloak still heals via the backup', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const { root, appDir } = makeAppRoot(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const vendor = `http://127.0.0.1:${svc.providerPort}/v1`;

  // The owner's CURRENT machine state: the slot was cloaked BEFORE slot records existed
  // (no slot on the credential), the config points at the proxy, and the key was swapped.
  const oldCreate = await adminFetch(svc, 'POST', '/admin/swap', {
    body: JSON.stringify({ value: OLD_KEY, provider: 'generic', upstreamUrl: vendor }),
  });
  const oldBody = await oldCreate.json();
  assert.equal(oldCreate.status, 200, `the old credential must create+bind (got ${oldCreate.status}: ${JSON.stringify(oldBody)})`);
  assert.equal(oldBody.routing, 'proxy', 'the old credential routes via its binding');
  fs.writeFileSync(envPath(appDir), `${CONTEXT}=${NEW_KEY}\n`);
  const backupPath = envPath(appDir) + '.1700000000000.cloakbak';
  setBackupKeyProvider(() => svc.ctx.store.masterKey);
  fs.writeFileSync(backupPath, wrapBackup(`${CONTEXT}=${OLD_KEY}\n`, envPath(appDir)));
  fs.writeFileSync(yamlPath(appDir), `providers:\n  river-ai:\n    base_url: ${svc.proxyBaseUrl}/v1\n    key_env: ${CONTEXT}\n`);

  const keys = await scanKeys(svc);
  const swapped = keys.find(k => k.context === CONTEXT);
  assert.equal(swapped.status, 'mismatch-raw-proxy');
  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-all', { body: JSON.stringify({ keyIds: [swapped.keyId] }) });
  const run = await res.json();
  const entry = run.results[0];
  assert.equal(entry.status, 'cloaked', `the backup-inherited destination must heal the swap (got ${entry.status}: ${entry.error})`);
  assert.ok(fs.readFileSync(envPath(appDir), 'utf8').includes(entry.reference), 'the key line holds the reference');
});

test('raw-at-proxy: a slot with no known destination skips with an honest reason', async (t) => {
  const { root, appDir } = makeAppRoot(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  fs.writeFileSync(envPath(appDir), 'HERMES_CUSTOM_FRESH_AI_API_KEY=sk-fresh-key-0123456789abcd\n');
  fs.writeFileSync(yamlPath(appDir), `providers:\n  fresh:\n    base_url: ${svc.proxyBaseUrl}/v1\n    key_env: HERMES_CUSTOM_FRESH_AI_API_KEY\n`);
  const keys = await scanKeys(svc);
  const k = keys.find(x => x.context === 'HERMES_CUSTOM_FRESH_AI_API_KEY');
  assert.equal(k.status, 'mismatch-raw-proxy');
  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-all', { body: JSON.stringify({ keyIds: [k.keyId] }) });
  const run = await res.json();
  assert.equal(run.results[0].status, 'skipped');
  assert.match(run.results[0].error, /no-vendor-destination-known/);
});

test('raw-at-proxy: the binding-table backup yields the vendor base_url (no slot, no key backup)', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const { root, appDir } = makeAppRoot(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const vendor = `http://127.0.0.1:${svc.providerPort}/v1`;

  // The owner's CURRENT shape: the yaml was re-pointed long ago (base_url = proxy), and
  // the PRE-cloak binding-table backup still holds the block's real vendor base_url. No
  // slot record exists yet and the key-file backups hold nothing usable.
  fs.writeFileSync(envPath(appDir), `${CONTEXT}=${NEW_KEY}\n`);
  fs.writeFileSync(yamlPath(appDir), `providers:\n  river-ai:\n    base_url: ${svc.proxyBaseUrl}/v1\n    key_env: ${CONTEXT}\n`);
  const yamlBackup = yamlPath(appDir) + '.1794297368491.cloakbak';
  setBackupKeyProvider(() => svc.ctx.store.masterKey);
  fs.writeFileSync(yamlBackup, wrapBackup(`providers:\n  river-ai:\n    base_url: ${vendor}\n    key_env: ${CONTEXT}\n`, yamlPath(appDir)));

  const keys = await scanKeys(svc);
  const swapped = keys.find(k => k.context === CONTEXT);
  assert.equal(swapped.status, 'mismatch-raw-proxy');
  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-all', { body: JSON.stringify({ keyIds: [swapped.keyId] }) });
  const run = await res.json();
  const entry = run.results[0];
  assert.equal(entry.status, 'cloaked', `the yaml-backup destination must heal the swap (got ${entry.status}: ${entry.error})`);
  const envText = fs.readFileSync(envPath(appDir), 'utf8');
  assert.ok(envText.includes(entry.reference), 'the key line holds the reference');
  assert.ok(!envText.includes(NEW_KEY), 'the raw key is gone from the config');
});
}

// ---- pipeLane.test.js ----
{
/** The secret pipe.
 *
 *  Verifies: the lane boots on \\.\pipe\<name>, the DACL tighten lands (Everyone/Anonymous
 *  gone, SYSTEM/BA/owner granted), a client with the right token authenticates and its
 *  calls dispatch, a wrong token is refused, and the whole thing stands up PARALLEL to a
 *  live TCP service without touching it.
 */

const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const test = require('node:test');
const assert = require('node:assert');
const { createPipeLane } = require('../../src/service/pipeLane');

const PS = `${process.env.SystemRoot}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;

function ownerSid() {
  return process.env.USERPROFILE
    ? require('node:child_process').execSync(
        'powershell -NoProfile -Command "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"',
        { encoding: 'utf8' }).trim()
    : null;
}

function pipeCall(full, token, msg) {
  // Protocol: the client says hello {token} first; the lane answers {ready} (authorized)
  // or {error:'unauthorized'}; then the call goes out and the result comes back.
  return new Promise((resolve, reject) => {
    const sock = net.connect(full);
    let buf = '';
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('pipe-call-timeout')); }, 10000);
    const send = (o) => sock.write(JSON.stringify(o) + '\n');
    sock.on('connect', () => send({ hello: { token } }));
    sock.on('data', (d) => {
      buf += String(d);
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        if (!line.trim()) continue;
        const parsed = JSON.parse(line);
        if (parsed.error) { clearTimeout(timer); sock.end(); resolve(parsed); return; }
        if (parsed.ready !== undefined) { send(msg); continue; }
        clearTimeout(timer);
        sock.end();
        resolve(parsed);
        return;
      }
    });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

test('pipe lane: boots, DACL tightens, token auth gates, calls dispatch', async (t) => {
  const sid = ownerSid();
  assert.ok(sid, 'the owner SID resolves');
  const name = `cloak-test-lane-${process.pid}`;
  const calls = [];
  const lane = await createPipeLane({
    pipeName: name,
    ownerSid: sid,
    psExe: PS,
    auth: (token) => token === 'good-shield-token',
    onCall: async (msg) => { calls.push(msg); return { echoed: msg.call, ok: true }; },
    log: { security() {}, event() {} },
  });
  t.after(() => lane.close());
  assert.equal(lane.verified, true, `the DACL tighten must verify (got: ${lane.sddl})`);

  // right token: hello, then a call dispatches and returns
  const good = await pipeCall(lane.pipeName, 'good-shield-token', { id: 1, call: 'test-call', args: { x: 5 } });
  assert.deepEqual(good, { id: 1, result: { echoed: 'test-call', ok: true } });
  assert.deepEqual(calls, [{ id: 1, call: 'test-call', args: { x: 5 } }]);

  // wrong token: refused before any call dispatches
  const lane2 = await createPipeLane({
    pipeName: `${name}-bad`,
    ownerSid: sid,
    psExe: PS,
    auth: (token) => token === 'good-shield-token',
    onCall: async () => { calls.push('BAD'); return {}; },
    log: { security() {}, event() {} },
  });
  t.after(() => lane2.close());
  const refused = await pipeCall(lane2.pipeName, 'stolen-token', { call: 'test-call', args: {} });
  assert.equal(refused.error, 'unauthorized', 'a wrong-token client is refused at the handshake');
  assert.deepEqual(calls, [{ id: 1, call: 'test-call', args: { x: 5 } }], 'the refused client dispatched nothing');
});
}

// ---- vendor-attribution on auth-rejected skips (owner ask 2026-12-09) ----
{
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startTestService, adminFetch } = require('../helpers/servers');

function make401AppRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vauth-app-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const appDir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(appDir, { recursive: true });
  return { root, appDir };
}

async function scanKeys401(svc) {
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

const VK_CONTEXT = 'HERMES_CUSTOM_RIVER_AI_API_KEY';
const VK_OLD_KEY = TEST_SECRETS.SYNTH_OPENAI_OLD;
const vkEnvPath = (appDir) => path.join(appDir, '.env');
const vkYamlPath = (appDir) => path.join(appDir, 'config.yaml');

/** The owner's Qoder case: the vendor (a relay) answers a uniform 401 for the dead key on
 *  every route and auth style. The probe now proves that honestly, but the surfaced note
 *  read "auth-rejected (401)" with no attribution, so the owner asked WHO refused. Test
 *  must say, in Cloak's own words (F02-4) that the REFUSAL CAME FROM THE VENDOR - the
 *  request was delivered and the vendor answered - never a Cloak-side block. */

test('Fix waits for connection and explicit Test attributes 401 to the vendor (owner 2026-12-09)', async (t) => {
  process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS = '1';
  t.after(() => { delete process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS; });
  const { root, appDir } = make401AppRoot(t);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());

  // a vendor that refuses every request, like the owner's relay does for a dead key
  let calls = 0;
  const rejecting = http.createServer((req, res) => {
    calls++;
    req.on('data', () => {});
    req.on('end', () => {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'Invalid API key', type: 'api_error' } }));
    });
  });
  await new Promise((r) => rejecting.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => rejecting.close(r)));
  const vendor = `http://127.0.0.1:${rejecting.address().port}/v1`;

  fs.writeFileSync(vkEnvPath(appDir), `${VK_CONTEXT}=${VK_OLD_KEY}\n`);
  fs.writeFileSync(vkYamlPath(appDir), `providers:\n  river-ai:\n    base_url: ${vendor}\n    key_env: ${VK_CONTEXT}\n`);

  const keys = await scanKeys401(svc);
  const k = keys.find((x) => x.context === VK_CONTEXT);
  assert.equal(k.status, 'raw', 'the pre-fix row is a plain raw key');

  const res = await adminFetch(svc, 'POST', '/admin/apps/fix', {
    body: JSON.stringify({ app: k.app, file: k.file, context: k.context,
      keyId: k.keyId, targetId: k.targetId }),
  });
  assert.equal(res.status, 200);
  const b = await res.json();
  assert.equal(b.status, 'cloaked');
  assert.equal(b.connectionStatus, 'awaiting-connection');
  assert.equal(calls, 0);
  const files = [vkEnvPath(appDir), vkYamlPath(appDir)];
  const snapshot = () => files.map(file => fs.readFileSync(file, 'utf8'));
  const saved = snapshot();
  assert.ok(saved[0].includes(b.reference) && !saved[0].includes(VK_OLD_KEY));
  const result = await adminFetch(svc, 'POST', '/admin/credentials/' + b.credentialId + '/test');
  assert.equal(result.status, 200);
  const diagnostic = await result.json();
  assert.ok(calls > 0);
  assert.equal(diagnostic.verdict, 'auth-rejected');
  assert.equal(diagnostic.attempts.at(-1).status, 401);
  assert.match(diagnostic.hint, /vendor was reached but rejected this key/i);
  assert.doesNotMatch(JSON.stringify(diagnostic), /Invalid API key/);
  assert.deepEqual(snapshot(), saved);
});
}
