'use strict';

// Opt-in characterization of the consumer, independent of the live Cloak service.
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFile, spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');

const path = require('node:path');
const { randomUUID } = require('node:crypto');

test('single active service credential: write, verify route and restore', {
  skip: !process.env.CLOAK_TEST_OPENCODE_EXE, timeout: 90000,
}, async t => {
  const exe = path.resolve(process.env.CLOAK_TEST_OPENCODE_EXE);
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'cloak-single-'));
  let child;
  t.after(async () => {
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      const done = once(child, 'exit');
      child.kill();
      await done;
    }

    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 4 });
  });
  const { SYSTEMROOT, WINDIR, COMSPEC, PATHEXT } = process.env;
  const env = {
    SYSTEMROOT, WINDIR, COMSPEC, PATHEXT, PATH: path.join(SYSTEMROOT, 'System32'),
    OPENCODE_DB: path.join(dir, 'sandbox.db'), OPENCODE_SERVER_PASSWORD: randomUUID(),
    HTTP_PROXY: 'http://127.0.0.1:1', HTTPS_PROXY: 'http://127.0.0.1:1', NO_PROXY: 'localhost,127.0.0.1',
    OPENCODE_MODELS_URL: 'http://127.0.0.1:1',
  };
  for (const name of ['HOME', 'USERPROFILE', 'OPENCODE_TEST_HOME', 'APPDATA', 'LOCALAPPDATA',
    'TEMP', 'TMP', 'XDG_DATA_HOME', 'XDG_STATE_HOME', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME']) {
    env[name] = path.join(dir, ['HOME', 'USERPROFILE', 'OPENCODE_TEST_HOME'].includes(name) ? 'home' : name);
    fs.mkdirSync(env[name], { recursive: true });
  }
  for (const flag of ['AUTOUPDATE', 'MODELS_FETCH', 'DEFAULT_PLUGINS', 'LSP_DOWNLOAD', 'EXTERNAL_SKILLS', 'AUTO_INSTALL']) {
    env['OPENCODE_DISABLE_' + flag] = '1';
  }
  env.XDG_CONFIG_HOME = path.join(dir, '.config');
  const opts = { env, cwd: dir, windowsHide: true };
  const cli = require('node:util').promisify(execFile);
  const run = (...args) => {
    const result = cli(exe, args, { ...opts, timeout: 20000 });
    result.child.stdin.end();
    return result;
  };
  const paths = (await run('debug', 'paths')).stdout.trim();
  assert.ok(paths && paths.split(/\r?\n/).every(line => line.includes(dir + path.sep)));
  const file = path.join(env.XDG_CONFIG_HOME, 'opencode', 'opencode.json');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const upstreamUrl = 'https://integrate.api.nvidia.com/v1';
  const keys = { A: 'sk-' + 'a'.repeat(40) };
  fs.writeFileSync(file, '{}');
  const before = fs.readFileSync(file);
  const sock = require('node:net').createServer().listen(0, '127.0.0.1');
  await once(sock, 'listening');
  const port = sock.address().port;
  await new Promise(resolve => sock.close(resolve));
  child = spawn(exe, ['serve', '--hostname', '127.0.0.1', '--port', String(port)], { ...opts, stdio: 'ignore' });
  async function api(resource, method = 'GET', body) {
    const res = await fetch('http://127.0.0.1:' + port + '/api/' + resource, {
      method, body: JSON.stringify(body), signal: AbortSignal.timeout(5000), redirect: 'error',
      headers: { authorization: 'Basic ' + Buffer.from('opencode:' + env.OPENCODE_SERVER_PASSWORD).toString('base64'),
        'content-type': 'application/json' },
    });
    assert.ok(res.ok, resource + ' ' + res.status);
    return res.status === 204 ? null : res.json();
  }
  for (let attempt = 0; attempt < 40; attempt++) {
    if (await api('info').catch(() => null)) break;
    await new Promise(resolve => setTimeout(resolve, 150));
  }
  assert.equal((await api('info')).pid, child.pid);
  const rows = async () => (await api('credential')).data;
  assert.equal((await rows()).length, 0);
  const ids = {};
  async function add(label) {
    await api('credential', 'POST', { integrationID: 'nvidia', label, activate: false, value: { type: 'key', key: keys[label] } });
    ids[label] = (await rows()).find(r => r.label === label).id;
  }
  for (let i = 0; i < 20; i++) {
    const list = (await api('integration')).data;
    if (list.some(r => r.id === 'nvidia')) break;
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  await add('A');
  const reg = path.join(dir, '.local/state/opencode/service.json');
  fs.mkdirSync(path.dirname(reg), { recursive: true });
  fs.writeFileSync(reg, JSON.stringify({ url: 'http://127.0.0.1:' + port, pid: child.pid, password: env.OPENCODE_SERVER_PASSWORD }));
  const { startTestService, adminFetch } = require('../helpers/servers');
  const calls = [];
  const options = { appScanRoots: [dir], dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    upstreamDial: async ({ target, headers }) => {
      calls.push([target.hostname, (headers.authorization || headers.Authorization) === 'Bearer ' + keys.A]);
      const chunks = [{ role: 'assistant', content: 'LAB_OK' }, {}].map((delta, i) => 'data: ' + JSON.stringify({
        id: 'chatcmpl-test', object: 'chat.completion.chunk', created: 1234, model: 'moonshotai/kimi-k3.1-pro',
        choices: [{ index: 0, delta, finish_reason: i ? 'stop' : null }],
      }) + '\n\n');
      const response = require('node:stream').Readable.from([Buffer.from(chunks.join('') + 'data: [DONE]\n\n')]);
      response.statusCode = 200;
      response.headers = { 'content-type': 'text/event-stream' };
      return response;
    } };
  let svc = await startTestService(options);
  const restart = async () => {
    const { dataDir, port } = svc;
    await svc.close();
    // Let the HTTP client retire pooled sockets before the same port is reused.
    await new Promise(resolve => setTimeout(resolve, 100));
    svc = await startTestService({ ...options, dataDir, port });
  };
  t.after(() => svc.close());
  const post = async (action, data) => {
    const res = await adminFetch(svc, 'POST', '/admin/apps/' + action, { body: JSON.stringify(data) });
    const result = await res.json();
    assert.ok(res.ok, action + ' ' + result.error);
    return result;
  };
  const scan = async () => {
    const res = await adminFetch(svc, 'GET', '/admin/apps/scan?force=1');
    const data = await res.json();
    assert.ok(!JSON.stringify(data).includes(keys.A));
    const app = data.apps.find(a => a.id === 'opencode');
    const row = app?.serviceKeys?.[0];
    if (row?.capabilities.write && row.kind === 'raw') {
      assert.equal(app.state, 'actionable');
      assert.ok(app.configEditable !== false && app.pickable !== false && app.cloakEligibility.ready > 0);
    }
    return row;
  };
  await scan();
  await post('deep-scan', { appId: 'opencode', approveService: true });
  let k;
  for (let i = 0; i < 15 && !k; i++) {
    await new Promise(resolve => setTimeout(resolve, 200));
    k = await scan();
  }
  assert.ok(k?.capabilities.write, JSON.stringify(k));
  const originalFetch = global.fetch;
  let fault = true;
  const interception = t.mock.method(global, 'fetch', (url, options) => {
    if (fault && url.port === String(port) && url.pathname === '/api/credential' && options?.method === 'POST') {
      fault = false;
      return Promise.resolve(new Response(null, { status: 503 }));
    }
    return originalFetch(url, options);
  });
  const failed = await post('cloak-all', { keyIds: [k.keyId] });
  interception.mock.restore();
  assert.equal(fault, false);
  assert.equal(failed.results[0].rolledBack, true);
  assert.ok((await rows())[0].value.key === keys.A);
  assert.deepEqual(fs.readFileSync(file), before);
  const result = await post('cloak-all', { keyIds: [k.keyId] });
  assert.equal(result.results[0]?.status, 'cloaked', result.results[0]?.error);
  k = await scan();
  assert.ok(k.capabilities.restore, JSON.stringify(k));
  assert.equal(k.status, 'cloaked');
  assert.ok((await rows())[0].value.key === k.reference);
  assert.equal(result.results[0].connectionStatus, 'awaiting-connection');
  assert.equal(calls.length, 0);
  assert.equal(JSON.parse(fs.readFileSync(file)).providers.nvidia.settings.baseURL, svc.proxyBaseUrl + '/v1');
  const chat = await run('run', '-m', 'nvidia/moonshotai/kimi-k3.1-pro', 'hi');
  assert.ok((chat.stdout + chat.stderr).includes('LAB_OK'));
  assert.ok(calls.length && calls.every(([host, valid]) => host === 'integrate.api.nvidia.com' && valid));
  const connected = await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json();
  assert.ok(connected.connectedBindings[k.bindingId]);
  const originalRef = k.reference;
  await restart();
  const legacy = await scan();
  assert.equal(legacy?.reference, originalRef);
  assert.equal(legacy.status, 'cloaked');
  assert.equal(legacy.action, 'protected');
  assert.equal(legacy.bindingId, k.bindingId);
  assert.equal(legacy.canEditCredential, true);
  assert.ok(legacy.targetId && legacy.targetId !== k.targetId);
  assert.equal(legacy.capabilities.write, false);
  assert.equal((await adminFetch(svc, 'POST', '/admin/apps/uncloak', {
    body: JSON.stringify({ app: 'opencode', keyId: legacy.keyId, file: legacy.file,
      context: legacy.context, targetId: legacy.targetId }),
  })).status, 409);
  await post('deep-scan', { appId: 'opencode', approveService: true, rememberService: true });
  for (let i = 0; i < 25 && !(await scan())?.capabilities.write; i++) await new Promise(resolve => setTimeout(resolve, 200));
  assert.equal((await scan()).action, 'protected');
  await restart();
  fs.appendFileSync(reg, '\n');
  k = await scan();
  assert.equal(k?.reference, originalRef);
  assert.equal(k.action, 'protected');
  assert.equal(k.capabilities.restore, true);
  fs.writeFileSync(file, before);
  let drift;
  for (let attempt = 0; attempt < 15; attempt++) {
    await new Promise(resolve => setTimeout(resolve, 250));
    drift = await scan();
    if (drift?.status === 'mismatch-ref-url') break;
  }
  assert.equal(drift?.action, 'repair', JSON.stringify([drift?.status, drift?.managementReason, drift?.readOnly]));
  const repair = await post('fix-all', { targets: [drift.targetId] });
  assert.equal(repair.summary.success, 1, repair.results[0]?.reason);
  k = await scan();
  assert.equal(k.reference, originalRef);
  assert.equal(k.status, 'cloaked');
  assert.equal((await rows())[0].id, ids.A);
  assert.equal(JSON.parse(fs.readFileSync(file)).providers.nvidia.settings.baseURL, svc.proxyBaseUrl + '/v1');
  const afterRepair = await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json();
  assert.ok(!afterRepair.connectedBindings[k.bindingId]);
  await api('credential/' + ids.A, 'DELETE');
  await api('credential', 'POST', { id: ids.A, integrationID: 'nvidia', label: 'A',
    activate: true, value: { type: 'key', key: keys.A } });
  const overwritten = await scan();
  assert.equal(overwritten?.action, 'repair');
  const repairedKey = await post('fix', { app: 'opencode', keyId: overwritten.keyId,
    targetId: overwritten.targetId, file: overwritten.file, context: overwritten.context });
  assert.equal(repairedKey.status, 'cloaked', repairedKey.reason);
  k = await scan();
  assert.equal(k.reference, originalRef);
  await post('uncloak', { app: 'opencode', keyId: k.keyId, file: k.file,
    context: k.context, targetId: k.targetId });
  k = await scan();
  const fixed = await post('fix', { app: 'opencode', keyId: k.keyId, file: k.file,
    context: k.context, targetId: k.targetId });
  assert.equal(fixed.status, 'cloaked', fixed.reason);
  const restored = await scan();
  await post('uncloak', { app: 'opencode', keyId: restored.keyId, file: restored.file,
    context: restored.context, targetId: restored.targetId });
  assert.deepEqual(JSON.parse(fs.readFileSync(file)), JSON.parse(before));
  const credentials = await rows();
  assert.equal(credentials.length, 1);
  assert.ok(credentials[0].active && credentials[0].id === ids.A && credentials[0].value.key === keys.A);
  fs.unlinkSync(file);
  k = await scan();
  assert.ok(k?.capabilities.write);
  const installed = await post('cloak-pick', { value: keys.A, upstreamUrl, apps: ['opencode'], protocol: 'openai' });
  assert.equal(installed.results[0]?.status, 'cloaked', installed.results[0]?.error);
  k = await scan();
  assert.equal(k.origin, 'cloak');
  const again = await post('cloak-pick', { value: keys.A, upstreamUrl, apps: ['opencode'], protocol: 'openai' });
  assert.equal(again.results[0]?.status, 'already-cloaked', again.results[0]?.error);
  await post('uncloak', { app: 'opencode', keyId: k.keyId, file: k.file,
    context: k.context, targetId: k.targetId });
  const staleReconnect = await adminFetch(svc, 'POST', '/admin/apps/reconnect', {
    body: JSON.stringify({ app: 'opencode', keyId: k.keyId, file: k.file, context: k.context, targetId: k.targetId }),
  });
  assert.equal(staleReconnect.status, 409);
  assert.equal((await staleReconnect.json()).error, 'target-changed');
  k = await scan();
  assert.equal(k.disconnected, true);
  await post('reconnect', { app: 'opencode', keyId: k.keyId, file: k.file,
    context: k.context, targetId: k.targetId });
  assert.ok(!(await scan()).disconnected);
  const target = row => ({ app: 'opencode', file: row.file, context: row.context, keyId: row.keyId, targetId: row.targetId });
  await post('remove-provider', { ...target(await scan()), deleteKey: true });
  assert.equal((await rows()).length, 0);
  assert.ok(!fs.existsSync(file));
  await add('A');
  await scan();
  await post('deep-scan', { appId: 'opencode', approveService: true });
  for (let i = 0; i < 25 && !(await scan())?.capabilities.write; i++) await new Promise(resolve => setTimeout(resolve, 200));
  await post('fix', target(await scan()));
  await post('uncloak', { ...target(await scan()), disconnect: true });
  assert.equal((await scan()).disconnected, true);
  assert.ok((await rows())[0].value.key === keys.A);
  await post('reconnect', target(await scan()));
  k = await scan();
  assert.equal(k.status, 'cloaked');
  keys.B = 'sk-' + 'b'.repeat(40);
  await add('B');
  assert.equal((await scan()).readOnly, true);
  const stale = await adminFetch(svc, 'POST', '/admin/apps/uncloak', {
    body: JSON.stringify({ app: 'opencode', keyId: k.keyId, file: k.file,
      context: k.context, targetId: k.targetId }),
  });
  assert.ok(!stale.ok);
  assert.equal((await rows()).length, 2);
});
