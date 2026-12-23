'use strict';

// the frozen ONE-UAC update pipeline, pinned node by node so a change to
// any step fails loudly: commit -> indicator -> pill click -> queued command -> Shield run ->
// one elevation -> install/restart/health/rollback -> tray hands over to the new build.
// Production code is only read and driven here, never changed.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { EventEmitter } = require('node:events');

// Node 5 uses the REAL launcher, which destructures child_process.spawn when shield.js loads.
// Bind a recording fake for that one require, then put the real spawn back so the rest of
// this process (service boot, helpers) behaves normally.
const cp = require('node:child_process');
const realSpawn = cp.spawn;
const spawnCalls = [];
cp.spawn = (cmd, args, opts) => {
  spawnCalls.push({ cmd, args, opts });
  const child = new EventEmitter();
  child.stdout = new EventEmitter();
  child.stderr = new EventEmitter();
  child.stdout.setEncoding = () => {};
  child.stderr.setEncoding = () => {};
  child.kill = () => {};
  setImmediate(() => child.emit('close', 0));
  return child;
};
const { Shield } = require('../../src/shield/shield');
cp.spawn = realSpawn;

const { makeTempDir, startTestService, scopeFetch } = require('../helpers/servers');
const { FakeHelper } = require('../helpers/fakeHelper');
const { ShieldVault } = require('../../src/shield/vault');
const { probeUpdate, readDeployInfo } = require('../../src/cloak-core/updateStatus');
const { VaultClient } = require('../../src/cloak-core/vaultClient');

const root = path.resolve(__dirname, '..', '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const quietLogger = () => ({ events: [], event() {}, security() {} });

function fakeRepo(commit) {
  const dir = makeTempDir('cloak-pipe-repo-');
  fs.mkdirSync(path.join(dir, '.git', 'refs', 'heads'), { recursive: true });
  fs.writeFileSync(path.join(dir, '.git', 'HEAD'), 'ref: refs/heads/main\n');
  fs.writeFileSync(path.join(dir, '.git', 'refs', 'heads', 'main'), commit + '\n');
  return dir;
}

function stampFile(commit) {
  const p = path.join(makeTempDir('cloak-pipe-stamp-'), 'deploy-stamp.json');
  fs.writeFileSync(p, JSON.stringify({ commit, version: '0.1.0' }));
  return p;
}

test('update: replacing both stamps cannot change the running process commit', async (t) => {
  const old = 'a'.repeat(40);
  const next = 'b'.repeat(40);
  const selfStampPath = stampFile(old);
  const deployStampPath = stampFile(old);
  const repoRoot = fakeRepo(next);
  fs.writeFileSync(path.join(repoRoot, 'package.json'), JSON.stringify({ version: '0.1.0' }));
  const options = { selfStampPath, deployStampPath, repoRoot };
  const svc = await startTestService(options);
  t.after(() => svc.close());
  for (const file of [selfStampPath, deployStampPath]) {
    fs.writeFileSync(file, JSON.stringify({ commit: next, version: '0.1.0' }));
  }
  const version = async (s) => (await scopeFetch(s, 'page', 'GET', '/admin/version?fresh=1')).json();
  const before = await version(svc);
  const health = async (s) => (await fetch(s.baseUrl + '/healthz', {
    headers: { 'x-cloak-expected-commit': next },
  })).json();
  assert.equal((await health(svc)).buildMatches, false);
  assert.equal(before.running.commit, old);
  assert.equal(before.updateAvailable, true);
  const restarted = await startTestService(options);
  t.after(() => restarted.close());
  const after = await version(restarted);
  assert.equal((await health(restarted)).buildMatches, true);
  assert.equal(after.buildVerified, true);
  assert.equal(after.running.commit, next);
  assert.equal(after.updateAvailable, false);
  fs.unlinkSync(deployStampPath);
  assert.equal((await version(restarted)).buildVerified, false);
});

test('update: a bootstrap staging failure reports exit 1 without waiting for the launcher timeout', {
  skip: process.platform !== 'win32',
}, () => {
  const bootstrap = read('scripts/restart-shield.ps1').split("$bootstrap = @'")[1].split("\n'@")[0];
  const harness = `
function Join-Path { 'stub' }
function Get-Content { throw 'missing pin' }
function New-Item { throw 'staging failed' }
function Set-Content { param($LiteralPath, $Value, $Encoding); Write-Output "$LiteralPath=$Value" }
function Add-Content { process {} }
function powershell.exe { throw 'unexpected child' }
${bootstrap}
`;
  const result = cp.spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(harness, 'utf16le').toString('base64')], { encoding: 'utf8', timeout: 10000 });
  assert.match(result.stdout, /__EXITFILE__=1/);
});

test('update: the launcher rejects missing stamps and stale listeners even on exit zero', {
  skip: process.platform !== 'win32',
}, () => {
  const script = read('scripts/restart-shield.ps1');
  const start = script.indexOf('  # a same-user process can forge');
  const end = script.indexOf('  # The button updates', start);
  assert.ok(start > 0 && end > start);
  const harness = `
function Get-RepoCommit { 'a' * 40 }
function Get-Content { @{commit=$script:stamp} | ConvertTo-Json }
function Test-ServiceUp { $true }
function Invoke-RestMethod { @{ ok=$true; buildMatches=$script:matchesBuild } }
function Write-Host {}
function Show-Notice {}
function Check-Result {
${script.slice(start, end)}
  return $true
}
$script:matchesBuild = $true
$script:stamp = $null
Check-Result
$script:stamp = 'a' * 40
$script:matchesBuild = $false
Check-Result
$script:matchesBuild = $true
Check-Result
`;
  const result = cp.spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(harness, 'utf16le').toString('base64')], { encoding: 'utf8', timeout: 10000 });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.stdout.trim().split(/\s+/), ['False', 'False', 'True']);
});

test('update: rollback is armed before the installer can partially overwrite the app', () => {
  const inner = read('scripts/restart-shield.ps1').split('$inner = @"')[1].replace(/`/g, '');
  const install = inner.indexOf('& $staged -Repo');
  assert.match(inner.slice(0, install), /\$installLanded = \$true/);
  assert.match(inner.slice(install), /\$h\.ok -and \$h\.buildMatches/);
});

test('update: a partial install invokes restore and exits with failure', {
  skip: process.platform !== 'win32',
}, () => {
  const source = read('scripts/restart-shield.ps1').replace(/\r\n/g, '\n');
  const start = source.indexOf('  Save-PreviousBuild | Out-Null');
  const stop = source.indexOf('  `$deploy = Get-Content', start);
  const failure = source.indexOf('} catch {\n  `$_.Exception.Message', stop);
  const end = source.indexOf('\n"@', failure);
  assert.ok(start > 0 && stop > start && failure > stop && end > failure);
  const harness = `
$ErrorActionPreference = 'Stop'
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$staged = { [Console]::WriteLine('PARTIAL'); throw 'simulated copy failure' }
$installLanded = $false
function Save-PreviousBuild { Write-Host 'SAVED' }
function Restore-PreviousBuild { Write-Host 'RESTORED' }
function Test-Path { $true }
function Add-Content { process {} }
try {
${source.slice(start, stop).replace(/`/g, '')}
${source.slice(failure, end).replace(/`/g, '')}
`;
  const result = cp.spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(harness, 'utf16le').toString('base64')], { encoding: 'utf8', timeout: 10000 });
  assert.equal(result.status, 1);
  assert.match(result.stdout, /SAVED[\s\S]*PARTIAL[\s\S]*RESTORED[\s\S]*UPDATE FAILED/);
});

function updateShield({ staged, launcher } = {}) {
  const dataDir = makeTempDir('cloak-pipe-shield-');
  const helper = new FakeHelper();
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const calls = [];
  const shield = new Shield({
    helper, vault, logger: quietLogger(), dataDir,
    options: {
      brokerPort: 0, commandPoll: false,
      updateProbe: () => ({ staged, known: true, repo: 'a', deployed: 'b', version: '0.1.0' }),
      updateLauncher: (rootArg) => { calls.push(rootArg); return launcher ? launcher() : Promise.resolve({ ok: true, code: 0 }); },
    },
  });
  return { shield, helper, calls };
}

// ---- node 1: probeUpdate lights the indicator after a commit ---------------------------

test('update pipeline 1: a commit ahead of the deploy stamp is staged, and the tray frame carries it', async (t) => {
  const repo = fakeRepo('a'.repeat(40));
  const stamp = stampFile('b'.repeat(40));
  const drifted = probeUpdate({ repoRoot: repo, stampPath: stamp });
  assert.equal(drifted.known, true, 'both inputs are readable');
  assert.equal(drifted.staged, true, 'repo HEAD differs from the deploy stamp, so a build is staged');
  assert.equal(readDeployInfo(stamp).version, '0.1.0', 'the deployed version rides with the status');

  const same = probeUpdate({ repoRoot: repo, stampPath: stampFile('a'.repeat(40)) });
  assert.equal(same.staged, false, 'a deployed stamp equal to HEAD is not staged');

  const none = probeUpdate({ repoRoot: repo, stampPath: path.join(makeTempDir('cloak-pipe-nostamp-'), 'none.json') });
  assert.equal(none.known, false, 'a missing stamp is unknown');
  assert.equal(none.staged, false, 'unknown is never reported as staged');

  // the indicator itself: the Shield publishes updateStaged from the real probe.
  let now = 1000;
  const helper = new FakeHelper();
  const dataDir = makeTempDir('cloak-pipe-ind-');
  const shield = new Shield({
    helper, vault: new ShieldVault(dataDir, { storeOptions: { preferWeak: true } }), logger: quietLogger(), dataDir,
    options: {
      brokerPort: 0, commandPoll: false, now: () => now, repoRoot: repo,
      updateProbe: (opts) => probeUpdate({ repoRoot: opts.repoRoot, stampPath: stamp }),
    },
  });
  t.after(() => shield.stop());
  shield.start();
  assert.equal(helper.menu.updateStaged, true, 'the tray shows an installable build');
  assert.equal(helper.menu.updateKnown, true);
  assert.equal(helper.menu.updateVersion, '0.1.0');

  fs.writeFileSync(stamp, JSON.stringify({ commit: 'a'.repeat(40), version: '0.1.0' }));
  now += 16000; // past the probe TTL, the next publish sees the deployed commit
  shield._publish();
  assert.equal(helper.menu.updateStaged, false, 'once the build is deployed the indicator clears');
});

// ---- node 2: the pill click asks the Shield, never the closed lane --------------------

test('update pipeline 2: the version pill click posts /admin/shield/update and never /admin/update/run', () => {
  const js = read('src/composer/features/settings/updates.js');
  const clickAt = js.indexOf("pill.addEventListener('click'");
  assert.ok(clickAt !== -1, 'the version pill owns a click handler');
  const click = js.slice(clickAt, js.indexOf('setInterval(loadVersion, 60000)', clickAt));

  assert.equal((click.match(/admin\/shield\/update/g) || []).length, 1,
    'the click posts the shield update request exactly once');
  assert.match(click, /api\('\/admin\/shield\/update', \{[\s\S]{0,120}method: 'POST'/, 'that request is a POST');
  assert.doesNotMatch(click, /admin\/update\/run/, 'the closed silent lane is never called');
  // a refusal must be surfaced, not treated as an install.
  assert.match(click, /if \(status !== 200 \|\| !body \|\| !body\.id\)/, 'a non-200 or an answer without an id is a refusal');
  assert.match(click, /updateRefusalText\(status, body\)/, 'the refusal text names the real cause');
});

// ---- node 3: the old silent route is closed -------------------------------------------

test('update pipeline 3: POST /admin/update/run answers 410 update_lane_closed and queues nothing', async (t) => {
  const dataDir = makeTempDir('cloak-pipe-lane-');
  const svc = await startTestService({ dataDir });
  t.after(() => svc.close());

  for (const scope of ['page', 'admin']) {
    const res = await scopeFetch(svc, scope, 'POST', '/admin/update/run', { body: '{}' });
    assert.equal(res.status, 410, `${scope} scope gets the closed lane`);
    const body = await res.json();
    assert.equal(body.error, 'update_lane_closed');
    assert.match(body.hint, /Cloak Shield tray/, 'the answer points at the one-UAC tray path');
  }
  assert.equal(fs.existsSync(path.join(dataDir, 'shield-cmd.json')), false,
    'the closed lane does not silently queue a shield command');
});

// ---- node 4: the page queues, the Shield runs it on its own token ---------------------

test('update: dashboard click through inline Shield, restart, reauthentication and verified build', async (t) => {
  const key = Buffer.alloc(32, 8);
  const svc = await startTestService({ updateChannelKey: key });
  t.after(() => svc.close());
  const poll = require('../../src/cloak-core/updateChannel').updateClient(key, svc.baseUrl);
  await poll();
  const src = read('src/composer/features/settings/updates.js').replace(/\r\n/g, '\n');
  const start = src.indexOf('  const UPDATE_POLL_MS =');
  const end = src.indexOf("\n  {\n", src.indexOf("throw new Error('install-timeout')", start));
  const click = src.indexOf("pill.addEventListener('click'", start);
  const stop = src.indexOf('setInterval(loadVersion, 60000)', click);
  const states = [];
  let handler, launched = 0, refreshed = 0, signedIn = false;
  const pill = { classList: { contains: () => true, remove() {} }, addEventListener(_, fn) { handler = fn; } };
  const api = async (url, opts) => {
    if (launched) return signedIn
      ? { status: 200, body: { buildVerified: true, updateAvailable: false, deployedVersion: '1.0.0' } }
      : { status: 401 };
    const res = await scopeFetch(svc, 'page', opts.method || 'GET', url);
    const body = await res.json();
    if (opts.method === 'POST') {
      const { id } = await poll();
      assert.equal(id, body.id);
      await poll('installing', id);
    } else if (body.updateRequest?.state === 'installing') {
      launched++;
    }
    return { status: res.status, body };
  };
  const pollSource = src.slice(start, end);
  new Function('pill', 'api', 'authHeaders', 'setUpdateState', 'setTimeout', 'loadClientToken', 'window',
    'let versionRequestInFlight = false;\n' + pollSource + src.slice(click, stop))(
    pill, api, () => ({}), (_, state) => states.push(state), cb => cb(),
    async () => { signedIn = true; }, { location: { reload() { states.push('reload'); refreshed++; } } });
  await Promise.all([handler(), handler()]);
  assert.deepEqual(states, ['requesting', 'installing', 'done', 'reload']);
  assert.equal(launched, 1);
  assert.equal(refreshed, 1);
  assert.equal(signedIn, true);
});

test('update: dashboard waits for acknowledgement and exits on a matching cancellation', async () => {
  const src = read('src/composer/features/settings/updates.js');
  const start = src.indexOf('  const UPDATE_POLL_MS =');
  const end = src.indexOf('\n  }', src.indexOf("throw new Error('install-timeout')", start)) + 4;
  const steps = ['queued', 'installing', 'cancelled'];
  let clock = 0;
  const seen = [];
  const wait = new Function('api', 'authHeaders', 'Date', 'setTimeout', src.slice(start, end) + '\nreturn waitForInstall;')(
    async () => ({ status: 200, body: { updateRequest: { id: 'click', state: steps.shift() } } }),
    () => ({}), { now: () => clock }, cb => { clock += 700; cb(); });
  await assert.rejects(wait('click', () => seen.push(clock)), /install-cancelled/);
  assert.deepEqual(seen, [1400]);
  assert.equal(clock, 2100);
  clock = 0;
  await assert.rejects(wait('missing', () => assert.fail('no acknowledgement')), /install-unanswered/);
  assert.ok(clock >= 15000 && clock < 16000);
  clock = 0;
  steps.push('installing', 'failed');
  await assert.rejects(wait('click', () => {}), /install-failed/);
});

test('update: Windows pairing survives the PowerShell to Shield round trip', { skip: process.platform !== 'win32' }, () => {
  const src = read('scripts/restart-shield.ps1').replace(/\r\n/g, '\n');
  const start = src.indexOf('  # Pair the update-only channel');
  const end = src.indexOf('  "STEP identity-mode', start);
  assert.ok(start >= 0 && end > start);
  const dir = makeTempDir('cloak-pair-');
  const harness = `
$ErrorActionPreference = 'Stop'
$appDirPath = '${dir.replace(/'/g, "''")}'
$stampPath = Join-Path $appDirPath 'deploy-stamp.json'
$deploy = [pscustomobject]@{commit='test'}
${src.slice(start, end).replace(/`/g, '')}
`;
  const result = cp.spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(harness, 'utf16le').toString('base64')], { encoding: 'utf8', timeout: 15000 });
  assert.equal(result.status, 0, result.stderr);
  const stamp = JSON.parse(fs.readFileSync(path.join(dir, 'deploy-stamp.json'), 'utf8').replace(/^\uFEFF/, ''));
  assert.equal(stamp.commit, 'test');
  const key = fs.readFileSync(path.join(dir, 'update-pair.bin'));
  assert.equal(key.length, 32);
  assert.ok(key.equals(require('../../src/cloak-core/store').dpapiUnwrap(Buffer.from(stamp.updatePair, 'base64'))));
});

test('update: inline Shield without vault credentials accepts one signed update and reports cancellation', async (t) => {
  const key = Buffer.alloc(32, 42);
  const svc = await startTestService({ updateChannelKey: key });
  t.after(() => svc.close());
  const post = () => scopeFetch(svc, 'page', 'POST', '/admin/shield/update', { body: '{}' });
  const version = async () => (await scopeFetch(svc, 'page', 'GET', '/admin/version')).json();
  const url = '/admin/shield/update-channel';
  assert.equal((await scopeFetch(svc, 'page', 'GET', url)).status, 403);
  assert.equal((await post()).status, 409);
  const { updateClient } = require('../../src/cloak-core/updateChannel');
  await assert.rejects(updateClient(Buffer.alloc(32, 7), svc.baseUrl)());
  assert.equal((await post()).status, 409);
  const poll = updateClient(key, svc.baseUrl);
  await poll();
  const first = await post();
  assert.equal(first.status, 200);
  const { id } = await first.json();
  assert.equal((await (await post()).json()).id, id);
  assert.deepEqual((await version()).updateRequest, { id, state: 'queued' });
  let calls = 0;
  let finish;
  const wait = new Promise(resolve => { finish = resolve; });
  const dataDir = makeTempDir('cloak-channel-');
  const shield = new Shield({ helper: new FakeHelper(), dataDir, logger: quietLogger(),
    vault: new ShieldVault(dataDir, { storeOptions: { preferWeak: true } }),
    options: { brokerPort: 0, commandPollMs: 25, updateChannel: poll,
      updateProbe: () => ({ staged: true, known: true }),
      updateLauncher: () => { calls++; return wait; } } });
  t.after(() => shield.stop());
  shield.start();
  for (let i = 0; i < 100 && !calls; i++) await sleep(25);
  assert.equal(calls, 1);
  assert.deepEqual((await version()).updateRequest, { id, state: 'installing' });
  assert.equal((await post()).status, 409);
  finish({ ok: false, code: 1, output: 'Service update cancelled' });
  for (let i = 0; i < 100 && (await version()).updateRequest.state !== 'cancelled'; i++) await sleep(25);
  assert.deepEqual((await version()).updateRequest, { id, state: 'cancelled' });
  assert.equal(calls, 1);
  assert.equal((await poll()).id, null);
});

test('update pipeline 4a: no Shield heartbeat means the page is refused at once, not queued into silence', async (t) => {
  const dataDir = makeTempDir('cloak-pipe-offline-');
  const svc = await startTestService({ dataDir });
  t.after(() => svc.close());

  const res = await scopeFetch(svc, 'page', 'POST', '/admin/shield/update', { body: '{}' });
  assert.equal(res.status, 409, 'a request the Shield cannot hear is refused, not accepted');
  const body = await res.json();
  assert.equal(body.error, 'shield_not_connected');
  assert.match(body.hint, /tray/i, 'the refusal points at the lane that works without a token');
  assert.equal(fs.existsSync(path.join(dataDir, 'shield-cmd.json')), false,
    'nothing is queued for a listener that is not there');
});

test('update pipeline 4: a page POST queues the update, and only the Shield token can read, ack and run it', async (t) => {
  const dataDir = makeTempDir('cloak-pipe-queue-');
  const svc = await startTestService({ dataDir });
  const cmdPath = path.join(dataDir, 'shield-cmd.json');
  t.after(() => svc.close());

  // the Shield heartbeat: one authenticated poll, exactly what a live Shield sends.
  const beat = await fetch(`${svc.baseUrl}/admin/shield/command`, {
    headers: { authorization: `Bearer ${svc.shieldToken}` },
  });
  assert.equal(beat.status, 200, 'the Shield poll succeeds');

  const queuedRes = await scopeFetch(svc, 'page', 'POST', '/admin/shield/update', { body: '{}' });
  assert.equal(queuedRes.status, 200, 'the page may request an update');
  const { id } = await queuedRes.json();
  assert.match(id, /^[0-9a-f]{16}$/, 'the service issues the command id');
  const queued = JSON.parse(fs.readFileSync(cmdPath, 'utf8'));
  assert.equal(queued[0].action, 'update', 'the update waits in the shield command queue');

  // the page can neither poll the channel nor consume the command: running it needs the
  // Shield's own token.
  assert.equal((await scopeFetch(svc, 'page', 'GET', '/admin/shield/command')).status, 403, 'the page cannot poll');
  assert.equal((await scopeFetch(svc, 'page', 'POST', '/admin/shield/command/ack', {
    body: JSON.stringify({ id, armed: true }),
  })).status, 403, 'the page cannot ack it away');

  const client = new VaultClient({ serviceUrl: svc.baseUrl, token: svc.shieldToken, kind: 'shield' });
  const launched = [];
  const shield = new Shield({
    helper: new FakeHelper(),
    vault: new ShieldVault(makeTempDir('cloak-pipe-queue-vault-'), { storeOptions: { preferWeak: true } }),
    logger: quietLogger(),
    dataDir: makeTempDir('cloak-pipe-queue-shield-'),
    options: {
      brokerPort: 0, commandPollMs: 20, commandClient: client,
      updateProbe: () => ({ staged: true, known: true, repo: 'a', deployed: 'b', version: '0.1.0' }),
      updateLauncher: async (rootArg) => { launched.push(rootArg); return { ok: true, code: 0 }; },
    },
  });
  t.after(() => { try { shield.stop(); } catch { /* already stopped */ } });
  shield.start();

  for (let i = 0; i < 150 && launched.length === 0; i += 1) await sleep(20);
  assert.deepEqual(launched, [root], 'the Shield replayed the queued request into the launcher');

  for (let i = 0; i < 100 && fs.existsSync(cmdPath); i += 1) await sleep(20);
  assert.equal(fs.existsSync(cmdPath), false, 'the Shield acked the command and the queue is empty');
  const poll = await fetch(`${svc.baseUrl}/admin/shield/command`, {
    headers: { authorization: `Bearer ${svc.shieldToken}` },
  });
  assert.equal((await poll.json()).command, null, 'the consumed command cannot run twice');
});

// ---- node 5: the launcher argv and the staged gate ------------------------------------

test('update pipeline 5: the real launcher runs scripts/restart-shield.ps1 -UpdateService, only when staged', async () => {
  spawnCalls.length = 0;

  // gate closed: an up-to-date probe never reaches the launcher.
  const closed = updateShield({ staged: false });
  assert.equal(await closed.shield._runServiceUpdate(), false, 'an up-to-date click refuses');
  assert.equal(spawnCalls.length, 0, 'no elevation is started when nothing is staged');

  // staged: the default launcher, driven for real against the recorded spawn.
  const dataDir = makeTempDir('cloak-pipe-launch-');
  const shield = new Shield({
    helper: new FakeHelper(),
    vault: new ShieldVault(dataDir, { storeOptions: { preferWeak: true } }),
    logger: quietLogger(), dataDir,
    options: {
      brokerPort: 0, commandPoll: false, repoRoot: root,
      updateProbe: () => ({ staged: true, known: true, repo: 'a', deployed: 'b', version: '0.1.0' }),
    },
  });
  assert.equal(await shield._runServiceUpdate(), true, 'the staged build installs');
  assert.equal(spawnCalls.length, 1, 'exactly one elevation is started');
  const call = spawnCalls[0];
  assert.equal(call.args[4], path.join(root, 'scripts', 'restart-shield.ps1'),
    'the launcher targets the repo restart-shield.ps1');
  assert.deepEqual(call.args, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
    path.join(root, 'scripts', 'restart-shield.ps1'), '-UpdateService'],
  'the frozen argv selects the one-UAC service update');
  assert.equal(call.opts.windowsHide, true, 'the launcher itself stays windowless');
});

// ---- node 6: one UAC, then the elevated install/restart/health/rollback ---------------

test('update pipeline 6a: -UpdateService asks for elevation exactly once, through ShellExecute runas', () => {
  const script = read('scripts/restart-shield.ps1');
  assert.match(script, /if \(\$UpdateService\) \{[\s\S]{0,120}if \(Invoke-ServiceUpdate\)/,
    'the update switch is what reaches the elevation function');

  const elevates = script.match(/shell\.ShellExecute/g) || [];
  assert.equal(elevates.length, 1, 'exactly one elevation call exists in the launcher');
  const at = script.indexOf('shell.ShellExecute "powershell.exe"');
  assert.ok(at !== -1, 'the elevated step runs through ShellExecute');
  assert.match(script.slice(at, at + 240), /"runas", 0/,
    'runas = one UAC dialog, 0 = no window');
  assert.doesNotMatch(script, /Start-Process -Verb RunAs/,
    'the console-inheriting start is never re-introduced');
  assert.match(script, /\$exitCodePath = '__EXITFILE__'/, 'the elevated child reports its exit code back');
  assert.match(script, /Replace\('__EXITFILE__'/, 'the launcher fills the exit-code path');
  assert.match(script, /Set-Content -LiteralPath \$exitCodePath -Value \$code/,
    'the bootstrap writes the real child exit code');
});

test('update pipeline 6b: the elevated runner installs the SYSTEM copy, restarts, health-checks and rolls back', () => {
  const source = read('scripts/restart-shield.ps1');
  const start = source.indexOf('$inner = @"');
  const end = source.indexOf('\n"@', start);
  assert.ok(start !== -1 && end > start, 'the elevated update here-string exists');
  // the here-string is expanded by the parent, so the escaped $ markers become plain.
  const inner = source.slice(source.indexOf('\n', start) + 1, end).replace(/`/g, '');

  const save = inner.indexOf('Save-PreviousBuild | Out-Null');
  const install = inner.indexOf("& $staged -Repo '$repoRoot' -AppDir '$appDir' -Force");
  const stop = inner.indexOf("& schtasks.exe /End /TN 'CloakService'", install);
  const run = inner.indexOf("& schtasks.exe /Run /TN 'CloakService'", stop);
  const health = inner.indexOf("Invoke-RestMethod 'http://127.0.0.1:8787/healthz'", run);
  const unhealthy = inner.indexOf('did not come back healthy', health);
  const catchAt = inner.indexOf('} catch {', install);
  const restore = inner.indexOf('if ($installLanded) { Restore-PreviousBuild | Out-Null }', catchAt);

  assert.ok(install !== -1, 'the staged payload installs the SYSTEM app copy');
  assert.match(inner, /\$staged = '\$UPDATE_PAYLOAD'/, 'the elevated step runs the staged payload, not repo code');
  assert.match(inner, /\$pin\.sha256 -ne \$stagedHash/, 'the payload must match its pinned SHA-256');
  assert.ok(save !== -1 && save < install, 'the previous build is saved before the install');
  assert.match(inner, /app2\.rollback/, 'the previous app copy is kept');
  assert.match(inner, /deploy-stamp\.rollback\.json/, 'the deploy stamp travels with it');
  assert.ok(stop !== -1 && stop > install, 'the service is stopped after the install landed');
  assert.ok(run !== -1 && run > stop, 'and started again');
  assert.ok(health !== -1 && health > run, 'then the health check runs');
  assert.ok(unhealthy !== -1 && unhealthy > health, 'a service that never turns healthy throws');
  assert.ok(catchAt !== -1 && restore > catchAt, 'the failure path restores the previous build');
  assert.match(inner, /ROLLBACK-OK/, 'a successful restore is reported');
  assert.match(inner, /ROLLBACK FAILED/, 'a failed restore is reported, never silent');

  // the launcher hands the elevated step the locked runner and the repo it ships from.
  assert.match(source, /\$runner = Join-Path \$upd 'restart-shield\.ps1'/,
    'the elevated step runs the locked runner copy');
  assert.match(source, /& powershell\.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \$runner -UpdateService -Repo \$repo/,
    'the runner runs as a child with -UpdateService and the repo');
});

// ---- node 7: the installed build restarts the tray itself -----------------------------

test('update: a listener that never stops cannot be reported as a successful restart', {
  skip: process.platform !== 'win32',
}, () => {
  const source = read('scripts/restart-shield.ps1');
  const start = source.indexOf('"STEP restart after');
  const end = source.indexOf('"STEP healthz after', start);
  assert.ok(start !== -1 && end > start, 'the restart step is bounded');
  const step = source.slice(start, end).replace(/`/g, '');
  const harness = `
$ErrorActionPreference = 'Stop'
$script:clock = [datetime]'2026-01-01'
$script:starts = 0
$script:stops = 0
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$log = 'unused'
function Get-Date { $script:clock = $script:clock.AddSeconds(6); return $script:clock }
function Add-Content { param($LiteralPath); process {} }
function Test-UpdateServiceUp { return $true }
function schtasks.exe {
  if ($args -contains '/Run') { $script:starts++ }
  if ($args -contains '/End') { $script:stops++ }
  $global:LASTEXITCODE = 0
}
$failed = $false
$reason = ''
try {
${step}
} catch { $failed = $true; $reason = $_.Exception.Message }
@{ failed = $failed; reason = $reason; starts = $script:starts; stops = $script:stops } | ConvertTo-Json -Compress
`;
  const result = cp.spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(harness, 'utf16le').toString('base64')], {
    encoding: 'utf8', windowsHide: true, timeout: 10000,
  });
  assert.equal(result.status, 0, result.stderr);
  const actual = JSON.parse(result.stdout.trim());
  assert.equal(actual.stops, 1, 'the old task is asked to stop');
  assert.equal(actual.failed, true, 'an old listener still answering must fail the update');
  assert.equal(actual.starts, 0, 'do not start or health-check against the old listener');
  assert.match(actual.reason, /did not stop/i);
});

test('update pipeline 7: a successful install hands the tray over to a fresh hidden Shield, a failure leaves it running', async () => {
  const staged = () => ({ staged: true, known: true, repo: 'a', deployed: 'b', version: '0.1.0' });
  const spawned = [];
  const ok = await require('../../src/shield/run').startShield({
    dataDir: makeTempDir('cloak-pipe-handover-'),
    quiet: true,
    helperFactory: () => new FakeHelper(),
    options: {
      brokerPort: 0,
      updateProbe: staged,
      updateLauncher: async () => ({ ok: true, code: 0 }),
      spawnRestart: (cmd, args, opts) => { spawned.push({ cmd, args, opts }); return { pid: 4242, unref() {} }; },
    },
  });
  assert.equal(await ok.shield._runServiceUpdate(), true, 'the install succeeded');
  assert.equal(spawned.length, 1, 'the tray restarts itself exactly once');
  assert.equal(spawned[0].cmd, process.execPath, 'it re-runs the same node binary');
  assert.deepEqual(spawned[0].args, process.argv.slice(1), 'with the same script and arguments');
  assert.equal(spawned[0].opts.detached, true, 'detached, so it outlives the old process');
  assert.equal(spawned[0].opts.windowsHide, true, 'without a console window');
  assert.equal(await ok.done, 0, 'the old process hands over and exits cleanly');

  // a failed install must not leave the owner with a dead tray.
  const failed = [];
  const bad = await require('../../src/shield/run').startShield({
    dataDir: makeTempDir('cloak-pipe-nohandover-'),
    quiet: true,
    helperFactory: () => new FakeHelper(),
    options: {
      brokerPort: 0,
      updateProbe: staged,
      updateLauncher: async () => ({ ok: false, code: 1 }),
      spawnRestart: (cmd, args, opts) => { failed.push({ cmd, args, opts }); return { pid: 4343, unref() {} }; },
    },
  });
  assert.equal(await bad.shield._runServiceUpdate(), false, 'the install failed');
  assert.equal(failed.length, 0, 'no handover on a failed install: the running tray stays');
  bad.stop(0);
  assert.equal(await bad.done, 0);
});
