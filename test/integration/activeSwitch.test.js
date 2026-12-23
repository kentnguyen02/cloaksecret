'use strict';

// Opt-in characterization of the consumer, independent of the live Cloak service.
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFile, spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { randomUUID } = require('node:crypto');

test('shared endpoint during an immediate active key switch', {
  skip: !process.env.CLOAK_TEST_OPENCODE_EXE, timeout: 90000,
}, async t => {
  const exe = path.resolve(process.env.CLOAK_TEST_OPENCODE_EXE);
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'cloak-switch-'));
  let child, mock;
  t.after(async () => {
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      const done = once(child, 'exit');
      child.kill();
      await done;
    }
    mock?.close();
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
  const opts = { env, cwd: dir, windowsHide: true };
  const cli = require('node:util').promisify(execFile);
  const run = (...args) => {
    const result = cli(exe, args, { ...opts, timeout: 20000 });
    result.child.stdin.end();
    return result;
  };
  const paths = (await run('debug', 'paths')).stdout.trim();
  assert.ok(paths && paths.split(/\r?\n/).every(line => line.includes(dir + path.sep)));
  const model = 'moonshotai/kimi-k3.1-pro';
  const keys = { A: 'dummy-test-A', B: 'dummy-test-B', R: 'CLOAK_REF_GENERIC_0123456789abcdef0123456789abcdef' };
  const hits = [];
  mock = http.createServer((req, res) => {
    req.resume();
    const key = Object.keys(keys).find(k => req.headers.authorization === 'Bearer ' + keys[k]);
    hits.push([key, req.url.split('/')[1]]);
    res.writeHead(200, { 'Content-Type': 'text/event-stream' });
    for (const [delta, finish] of [[{ role: 'assistant', content: 'LAB_OK' }, null], [{}, 'stop']]) {
      const chunk = { id: 'chatcmpl-test', object: 'chat.completion.chunk', created: 1234, model,
        choices: [{ index: 0, delta, finish_reason: finish }] };
      res.write('data: ' + JSON.stringify(chunk) + '\n\n');
    }
    res.end('data: [DONE]\n\n');
  });
  mock.listen(0, '127.0.0.1');
  await once(mock, 'listening');
  const file = path.join(env.XDG_CONFIG_HOME, 'opencode', 'opencode.json');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  function route(name) {
    const baseURL = 'http://127.0.0.1:' + mock.address().port + '/' + name + '/v1';
    fs.writeFileSync(file, JSON.stringify({ providers: { nvidia: { settings: { baseURL, transport: 'http', encoding: 'none' } } } }));
  }
  route('original');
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
  const activate = label => api('credential/' + ids[label] + '/activate', 'POST');
  async function call(label, endpoint) {
    hits.length = 0;
    const result = await run('run', '-m', 'nvidia/' + model, 'hi');
    assert.ok((result.stdout + result.stderr).includes('LAB_OK'));
    assert.ok(hits.length);
    for (const hit of hits) assert.deepEqual(hit, [label, endpoint]);
    t.diagnostic(label + ' -> ' + endpoint);
  }
  await add('A');
  await add('B');
  await call('A', 'original');
  await add('R');
  await activate('R');
  route('proxy');
  await call('R', 'proxy');
  // Observe the stale destination before any watcher can repair the file.
  await activate('B');
  await call('B', 'proxy');
  route('original');
  await call('B', 'original');
  await activate('R');
  await call('R', 'original');
  route('proxy');
  await call('R', 'proxy');
  await activate('A');
  await api('credential/' + ids.R, 'DELETE');
  route('original');
  await call('A', 'original');
  assert.deepEqual(fs.readFileSync(file), before);
  const restored = await rows();
  assert.equal(restored.length, 2);
  for (const label of ['A', 'B']) {
    const row = restored.find(r => r.id === ids[label]);
    assert.equal(row.active, label === 'A');
    assert.ok(row.value.key === keys[label]);
  }
});
