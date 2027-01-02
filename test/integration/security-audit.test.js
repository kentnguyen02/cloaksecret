'use strict';
const TEST_SECRETS = require('../fixtures/secrets');

// one file per subject (fewer test files, same tests).
// merged, in order, from: auditSecurityGaps.test.js, securityFix.test.js, securityPass.test.js

// ---- auditSecurityGaps.test.js ----
{
/** Regression tests for the two security gaps confirmed live on 2026-11-21.
 *  Both were proven against the real server in an isolated vault during the audit;
 *  these pin the fixes so they cannot silently return. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir, startTestService, adminCreate, adminFetch, scopeFetch } = require('../helpers/servers');

const SECRET = TEST_SECRETS.SYNTH_OPENAI;
const ISOLATION_COMMAND = 'powershell -ExecutionPolicy Bypass -File scripts\\setup-isolation.ps1';

// Finding 1: a missing registry record must never turn into a free reveal.
test('orphan ciphertext (no registry record) still needs a reveal grant', async (t) => {
  const svc = await startTestService({ dataDir: makeTempDir('audit-orphan-') });
  t.after(() => svc.close());

  // the grant gate is the TRAY-mode story (decoy mode's own
  // contract: "no passphrase and no tray"). Assert the orphan finding in the mode that
  // keeps the gate; the registered-key decoy path is the owner's own click.
  assert.equal((await adminFetch(svc, 'POST', '/admin/reveal/mode', { body: JSON.stringify({ mode: 'tray' }) })).status, 200, 'the mode switch is accepted');

  const { id } = await adminCreate(svc, SECRET);

  const present = await scopeFetch(svc, 'page', 'POST', `/admin/credentials/${id}/reveal`, {
    body: JSON.stringify({}),
  });
  assert.equal(present.status, 403, 'with the record present the gate holds');

  // Delete only the record; leave the ciphertext behind.
  assert.equal(svc.ctx.registry.remove(id), true, 'record removed');
  assert.equal(svc.ctx.store.has(id), true, 'ciphertext still present');

  const orphan = await scopeFetch(svc, 'page', 'POST', `/admin/credentials/${id}/reveal`, {
    body: JSON.stringify({}),
  });
  assert.equal(orphan.status, 403, 'the missing record must NOT bypass the grant gate');
  const body = await orphan.json();
  assert.equal(body.error, 'reveal_needs_broker', 'the denial is the broker gate, not a 404');
});

// Finding 2 (closed 2026-11-22): port ownership and argv are forgeable. The mint now
// requires a service-issued one-time attestation that exists only after the Shield
// reports a completed keyboard-verified card for the credential.
const net = require('node:net');
function netstatFor(callerPid, brokerPid) {
  return (ra, rp, la, lp) =>
    `  TCP    ${ra}:${rp}         ${la}:${lp}        ESTABLISHED     ${callerPid}\r\n` +
    `  TCP    127.0.0.1:8788     0.0.0.0:0              LISTENING       ${brokerPid}\r\n`;
}
const SHIELD_ROLE = {
  image: 'C:\\ProgramData\\Cloak\\node.exe',
  cmdline: '"C:\\ProgramData\\Cloak\\bin\\cloak.js" shield',
};
const GRANT = 'aabbccddeeff00112233445566778899';
function mint(svc, credId) {
  return fetch(`${svc.baseUrl}/admin/reveal/grant`, {
    method: 'POST',
    headers: { authorization: `Bearer ${svc.shieldToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ grant: GRANT, credId }),
  });
}
async function approveDialog(svc, credId) {
  const ch = await scopeFetch(svc, 'shield', 'POST', '/admin/reveal/dialog/challenge', {
    body: JSON.stringify({ credId }),
  });
  const { challenge } = await ch.json();
  return scopeFetch(svc, 'shield', 'POST', '/admin/reveal/dialog/ack', {
    body: JSON.stringify({ credId, granted: true, proof: challenge }),
  });
}
function pipeCall(full, token, msg, pid = 31337) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(full);
    let buf = '';
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('pipe-call-timeout')); }, 10000);
    const send = (o) => sock.write(JSON.stringify(o) + '\n');
    sock.on('connect', () => send({ hello: { token, pid, port: 55555 } }));
    sock.on('data', (d) => {
      buf += String(d);
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        if (!line.trim()) continue;
        const parsed = JSON.parse(line);
        if (parsed.ready !== undefined) { send(msg); continue; }
        if (parsed.result) { clearTimeout(timer); sock.end(); resolve(parsed.result); return; }
        if (parsed.error) { clearTimeout(timer); sock.end(); resolve(parsed); return; }
      }
    });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}
async function waitForPipe(svc) {
  for (let i = 0; i < 40; i++) {
    if (svc.ctx && svc.ctx.pipeLane) return svc.ctx.pipeLane.pipeName;
    await new Promise((r) => setTimeout(r, 250));
  }
  return null;
}
function ownerSid() {
  return require('node:child_process').execSync(
    'powershell -NoProfile -Command "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"',
    { encoding: 'utf8' }).trim();
}

test('the attacker owns port 8788 and forges argv but has no attestation: mint and reveal are denied', async (t) => {
  const svc = await startTestService({
    dataDir: makeTempDir('audit-mint-'),
    pipeLane: 'on', pipeOwnerSid: ownerSid(),
    // The attacker IS the kernel-true broker owner and its argv is the Shield's. Both old
    // facts are present; neither issues a server-memory attestation.
    identityNetstat: netstatFor(31337, 31337),
    identityProcessRole: () => SHIELD_ROLE,
  });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, SECRET);
  const pipe = await waitForPipe(svc);
  assert.ok(pipe, 'the secret pipe lane is up');

  const res = await mint(svc, cred.id);
  assert.equal(res.status, 403, 'forgeable facts cannot mint');
  assert.equal((await res.json()).error, 'mint_requires_dialog');

  const stolen = await pipeCall(pipe, svc.shieldToken, {
    id: 1, method: 'POST', url: `/admin/credentials/${cred.id}/reveal`, body: JSON.stringify({ grant: GRANT }),
  });
  assert.equal(stolen.status, 403, 'a readable shield token plus a self-chosen grant cannot reveal');
  assert.equal(stolen.body.error, 'reveal_needs_broker');
});

test('the real Shield path mints after its dialog: one attestation, bound to one credential, one reveal', async (t) => {
  const svc = await startTestService({
    dataDir: makeTempDir('audit-mint-ok-'),
    pipeLane: 'on', pipeOwnerSid: ownerSid(),
    identityNetstat: netstatFor(4242, 4242),
    identityProcessRole: () => SHIELD_ROLE,
  });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, SECRET);
  const pipe = await waitForPipe(svc);
  assert.ok(pipe, 'the secret pipe lane is up');

  // The Shield reports its keyboard-verified card through its own token, carrying the
  // per-request challenge the card returned only after physical input.
  const ack = await approveDialog(svc, cred.id);
  assert.equal(ack.status, 200, 'the post-dialog proof is accepted');
  const res = await mint(svc, cred.id);
  assert.equal(res.status, 200, 'the genuine Shield path mints after the dialog');
  const issued = await res.json();
  assert.match(issued.attestation, /^[0-9a-f]{32}$/, 'the attestation is a server-issued nonce');

  const revealed = await pipeCall(pipe, svc.shieldToken, {
    id: 1, method: 'POST', url: `/admin/credentials/${cred.id}/reveal`, body: JSON.stringify({ grant: GRANT }),
  }, 4242);
  assert.equal(revealed.status, 200, 'the attested reveal succeeds over the pipe');
  assert.equal(revealed.body.value, SECRET);
  const replay = await pipeCall(pipe, svc.shieldToken, {
    id: 2, method: 'POST', url: `/admin/credentials/${cred.id}/reveal`, body: JSON.stringify({ grant: GRANT }),
  }, 4242);
  assert.equal(replay.status, 403, 'the attestation is consumed once');

  const second = await mint(svc, cred.id);
  assert.equal(second.status, 403, 'a second mint needs a fresh dialog report');
  assert.equal((await second.json()).error, 'mint_requires_dialog');
});

test('a page token can neither report a dialog nor mint an attestation', async (t) => {
  const svc = await startTestService({
    dataDir: makeTempDir('audit-mint-page-'),
    identityNetstat: netstatFor(4242, 4242),
    identityProcessRole: () => SHIELD_ROLE,
  });
  t.after(() => svc.close());
  const ack = await scopeFetch(svc, 'page', 'POST', '/admin/reveal/dialog/ack', {
    body: JSON.stringify({ credId: 'cred_000000000000000000000000', granted: true }),
  });
  assert.equal(ack.status, 403, 'the page cannot report a dialog');
  const res = await fetch(`${svc.baseUrl}/admin/reveal/grant`, {
    method: 'POST',
    headers: { authorization: `Bearer ${svc.pageToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ grant: GRANT, credId: 'cred_000000000000000000000000' }),
  });
  assert.equal(res.status, 403, 'the page cannot mint');
  assert.equal((await res.json()).error, 'shield_only');
});

test('a dialog approval bound to one credential cannot be spent on another', async (t) => {
  const svc = await startTestService({
    dataDir: makeTempDir('audit-mint-bind-'),
    identityNetstat: netstatFor(4242, 4242),
    identityProcessRole: () => SHIELD_ROLE,
  });
  t.after(() => svc.close());
  const approved = 'cred_111111111111111111111111';
  await approveDialog(svc, approved);
  const res = await mint(svc, 'cred_222222222222222222222222');
  assert.equal(res.status, 403, 'approval for one id cannot mint for another');
  assert.equal((await res.json()).error, 'mint_requires_dialog');
});

// Item 6 (2026-11-22): keep the one-click inline default, but warn loudly at boot and
// expose the mode so the UI can surface it. The warning is absent in isolated mode.
function bootLog(svc) {
  return fs.readFileSync(path.join(svc.dataDir, 'audit', 'service.log'), 'utf8');
}

test('inline default logs a loud boot warning naming the exact isolation command', async (t) => {
  const svc = await startTestService({ dataDir: makeTempDir('audit-inline-'), demo: false, autoPlantDecoys: false });
  t.after(() => svc.close());

  const log = bootLog(svc);
  const warning = log.split('\n').map((l) => { try { return JSON.parse(l); } catch { return null; } })
    .find((o) => o && o.event === 'security:inline-vault-warning');
  assert.ok(warning, 'the warning is logged');
  assert.equal(warning.command, ISOLATION_COMMAND, 'the log names the exact elevated setup command');
  assert.match(warning.message, /same-user process can read the vault/, 'the reason is stated plainly');

  const status = await scopeFetch(svc, 'page', 'GET', '/admin/status');
  assert.equal(status.status, 200);
  assert.equal((await status.json()).vaultMode, 'inline', 'status exposes the actual mode');
});

test('isolated mode logs no inline warning and status reports isolated', async (t) => {
  const dir = makeTempDir('audit-isolated-');
  fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ mode: 'isolated', vaultDir: dir }));
  const svc = await startTestService({ dataDir: dir, demo: false, vaultMode: 'isolated', autoPlantDecoys: false });
  t.after(() => svc.close());

  assert.doesNotMatch(bootLog(svc), /inline-vault-warning/, 'an isolated boot needs no warning');
  const status = await scopeFetch(svc, 'page', 'GET', '/admin/status');
  assert.equal(status.status, 200);
  assert.equal((await status.json()).vaultMode, 'isolated');
});

// ---- The verifier's attack, replayed against the isolated SYSTEM-card boundary ----------
// The verifier proved the old claim false with GOT_REAL_SECRET=true. These two tests pin
// both halves of the fix: the same-user path cannot reach the key, and the SYSTEM card's
// own pipe approval still gives the owner their key exactly as designed.
const ISO_GRANT = '5566778899aabbccddeeff0011223344';

async function isolatedBoundary(t) {
  const dir = makeTempDir('cloak-boundary-');
  fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ mode: 'isolated', vaultDir: dir }));
  const launched = [];
  const svc = await startTestService({
    dataDir: dir, demo: true, vaultMode: 'isolated', autoPlantDecoys: false,
    pipeLane: 'on', pipeOwnerSid: ownerSid(),
    // The pipe now proves the process (F06-1): pin this test process as the Shield.
    identityNetstat: netstatFor(31337, 31337),
    systemCardLauncher: async (args) => { launched.push(args); return { launched: true }; },
  });
  t.after(() => svc.close());
  assert.ok(await waitForPipe(svc), 'the secret pipe lane is up');
  for (let i = 0; i < 120 && !svc.ctx.attestLane; i++) await new Promise((r) => setTimeout(r, 50));
  assert.ok(svc.ctx.attestLane && svc.ctx.attestLane.verified, 'the SYSTEM attest lane verified');
  return { svc, launched };
}

test('the verifier attack in isolated mode: GOT_REAL_SECRET must stay false', async (t) => {
  const { svc, launched } = await isolatedBoundary(t);
  const cred = await adminCreate(svc, SECRET);
  const pipe = await waitForPipe(svc);
  let GOT_REAL_SECRET = false;

  // Step 1: the agent, running as the owner, uses its readable Shield token to start a
  // card. Starting a visible card is allowed; approving it is not.
  const started = new Promise((resolve, reject) => {
    const sock = net.connect(pipe);
    let buf = '';
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('start-timeout')); }, 10000);
    sock.on('connect', () => {
      sock.write(JSON.stringify({ hello: { token: svc.shieldToken, pid: 31337, port: 55555 } }) + '\n');
      sock.write(JSON.stringify({ id: 1, method: 'POST', url: '/admin/reveal/confirm/start',
        body: JSON.stringify({ credId: cred.id, grant: ISO_GRANT }) }) + '\n');
    });
    sock.on('data', (d) => {
      buf += String(d);
      if (buf.includes('\n') && buf.split('\n').filter(Boolean).length >= 2) {
        clearTimeout(timer); sock.end(); resolve(buf);
      }
    });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
  for (let i = 0; i < 120 && !launched.length; i++) await new Promise((r) => setTimeout(r, 50));
  assert.equal(launched.length, 1, 'a card was launched, but as SYSTEM');

  // Step 2: the agent tries every owner-reachable approval path.
  await svc.ctx.attestOnCall({ secret: 'deadbeef'.repeat(4), credId: cred.id, granted: true });
  for (const route of ['/admin/reveal/dialog/challenge', '/admin/reveal/dialog/ack', '/admin/reveal/grant']) {
    await scopeFetch(svc, 'shield', 'POST', route, { body: JSON.stringify({ credId: cred.id, grant: ISO_GRANT }) });
  }
  const stolen = await pipeCall(pipe, svc.shieldToken, {
    id: 2, method: 'POST', url: `/admin/credentials/${cred.id}/reveal`, body: JSON.stringify({ grant: ISO_GRANT }),
  }, 31337);
  if (stolen.status === 200 && stolen.body.value === SECRET) GOT_REAL_SECRET = true;

  // Finish the pending card so start-confirm does not time out.
  await svc.ctx.attestOnCall({ secret: launched[0].secret, credId: cred.id, granted: false });
  await started;

  assert.equal(GOT_REAL_SECRET, false, 'the readable Shield token cannot produce a real key');
  assert.equal(stolen.status, 403);
});

test('the legit SYSTEM-pipe approval still reveals: GOT_REAL_SECRET is true', async (t) => {
  const { svc, launched } = await isolatedBoundary(t);
  const cred = await adminCreate(svc, SECRET);
  const pipe = await waitForPipe(svc);
  let GOT_REAL_SECRET = false;

  const started = new Promise((resolve, reject) => {
    const sock = net.connect(pipe);
    let buf = '';
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('start-timeout')); }, 10000);
    sock.on('connect', () => {
      sock.write(JSON.stringify({ hello: { token: svc.shieldToken, pid: 31337, port: 55555 } }) + '\n');
      sock.write(JSON.stringify({ id: 1, method: 'POST', url: '/admin/reveal/confirm/start',
        body: JSON.stringify({ credId: cred.id, grant: ISO_GRANT }) }) + '\n');
    });
    sock.on('data', (d) => {
      buf += String(d);
      if (buf.split('\n').filter(Boolean).length >= 2) { clearTimeout(timer); sock.end(); resolve(buf); }
    });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
  for (let i = 0; i < 120 && !launched.length; i++) await new Promise((r) => setTimeout(r, 50));

  // The SYSTEM card's verdict over the SYSTEM-only lane. The secret is minted by the
  // service and handed only to the card; no owner process can supply it.
  const approved = await svc.ctx.attestOnCall({ secret: launched[0].secret, credId: cred.id, granted: true });
  assert.equal(approved.approved, true);
  assert.match(await started, /"approved":true/);

  const revealed = await pipeCall(pipe, svc.shieldToken, {
    id: 3, method: 'POST', url: `/admin/credentials/${cred.id}/reveal`, body: JSON.stringify({ grant: ISO_GRANT }),
  }, 31337);
  if (revealed.status === 200 && revealed.body.value === SECRET) GOT_REAL_SECRET = true;
  assert.equal(GOT_REAL_SECRET, true, 'the owner still sees their real key after a physical Confirm');
});

// Verify sweep 2026-12-05 (SECURITY#14): the connect-denied log was the one place printing
// a RAW req.url. The page token rides in the EventSource query string (composer.js), so no
// audit line may ever carry a query string — only a path.
test('connect-denied log carries no query string: a token-shaped marker never reaches service.log', async (t) => {
  const svc = await startTestService({ dataDir: makeTempDir('audit-conn-'), demo: false, autoPlantDecoys: false });
  t.after(() => svc.close());

  const marker = 'LEAKMARKER000000000000000000000000000000000000000000000000000000';
  await new Promise((resolve) => {
    const sock = net.connect(svc.port, '127.0.0.1', () => {
      sock.write(`CONNECT /admin/apps/scan-events?token=${marker} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n`);
    });
    sock.on('data', () => { sock.destroy(); resolve(); });
    sock.on('close', () => resolve());
    sock.on('error', () => resolve());
    // the identity gate can hold a stunned socket without ever closing it: never hang
    setTimeout(() => { sock.destroy(); resolve(); }, 2000);
  });

  // the audit log appends asynchronously: poll briefly for the denied-connect line
  let log = '';
  for (let i = 0; i < 40 && !log.includes('proxy-connect-denied'); i += 1) {
    await new Promise((r) => setTimeout(r, 50));
    try { log = bootLog(svc); } catch { /* not written yet */ }
  }
  assert.match(log, /proxy-connect-denied/, 'the denied CONNECT is logged');
  assert.doesNotMatch(log, /LEAKMARKER/, 'the log never carries the query string — path only');
});
}

// ---- securityFix.test.js ----
{
/**
 * Locks for the security fixes: the install path, the admin-token strip, the probe
 * secret, the reveal grant, the pipe cap and the cross-path consistency rules. The
 * update checks expand the generated script through PowerShell and drive the client
 * poll, so they observe the artifact a user actually runs rather than only its source.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const root = path.resolve(__dirname, '..', '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');

test('SYSTEM task executes the SYSTEM-only app copy, never the writable repo', () => {
  const setup = read('scripts/setup-isolation.ps1');
  const repair = read('scripts/register-service-task.ps1');
  const paths = read('scripts/cloak-paths.ps1');
  assert.match(paths, /'C:\\ProgramData\\CloakRuntime'/);
  assert.match(paths, /'C:\\ProgramData\\Cloak\\vault'/);
  assert.match(setup, /\$runtimeDir = Get-CloakRuntimeDir/);
  assert.match(repair, /\$runtimeDir = Get-CloakRuntimeDir/);
  assert.match(setup, /\$serviceJs = Join-Path \$appDir 'bin\\cloak\.js'/);
  assert.match(setup, /\$serviceWorkDir = \$Repo/);
  assert.match(setup, /-WorkingDirectory \$serviceWorkDir/);
  assert.match(setup, /install-app-code\.ps1/);
  assert.match(repair, /\[switch\]\$RefreshApp/);
  assert.match(repair, /\$runtimeJs = Join-Path \$appDir 'bin\\cloak\.js'/);
  // Fail-closed deploy (audit 2026-11-20): an install failure refuses the repo fallback by
  // default; the fallback exists only behind the explicit switch and leaves a marker that
  // restart-shield.ps1 surfaces on every run.
  assert.match(repair, /\[switch\]\$AllowRepoFallback/);
  assert.match(repair, /repo fallback is REFUSED/);
  assert.match(repair, /RUNNING-FROM-REPO\.txt/);
  assert.doesNotMatch(repair, /using repo code so the app keeps running/);
  assert.match(read('scripts/restart-shield.ps1'), /RUNNING-FROM-REPO\.txt/);
  assert.match(read('scripts/restart-shield.ps1'), /\/Run \/TN \$serviceTask/);
});

test('version bumps at commit time, not at deploy time', () => {
  const script = read('scripts/restart-shield.ps1');
  assert.doesNotMatch(script, /bump-version\.js/, 'the deploy no longer bumps the version');
  assert.match(script, /bumped at COMMIT time by the pre-commit hook/, 'the deploy states where the bump lives');
  const hook = read('.githooks/pre-commit');
  const gateAt = hook.indexOf('check-architecture.js" --staged || exit 1');
  assert.ok(gateAt >= 0 && gateAt < hook.indexOf('bump-version.js" --hook'), 'reject staged violations before the version bump');
  assert.match(hook, /^\s*node\s+.*bump-version\.js.*--hook/m, 'the commit hook runs the version bump');
  const bump = read('scripts/bump-version.js');
  assert.match(bump, /HEAD:package\.json/, 'the hook bases the bump on the committed version');
  assert.match(bump, /git.*add/, 'the hook stages the bump into the pending commit');
});

test('one update click leaves the tray Shield running: the Shield hands itself over', () => {
  const script = read('scripts/restart-shield.ps1');
  const update = script.indexOf('function Invoke-ServiceUpdate');
  const serviceRestart = script.indexOf("/Run /TN 'CloakService'", update);
  assert.ok(serviceRestart !== -1, 'the update restarts CloakService');
  // the restart has ONE owner - the Shield. The script used to stop
  // the Shield and ask the scheduled task to start it again, racing the dying process, so
  // about half the time nothing came back at all. It now defers to the Shield's own handover.
  const afterService = script.slice(serviceRestart);
  assert.ok(afterService.includes('hands over to the new build itself'), 'the script defers to the Shield');
  assert.equal(afterService.includes('Start-ShieldTask $TaskName'), false,
    'and no longer competes with it for the start');
  assert.match(read('src/shield/shield.js'), /onUpdateInstalled/, 'the Shield restarts itself after a successful install');
  assert.match(read('src/shield/run.js'), /shield-restart-after-update/, 'the handover is logged');
});

test('the ONE-UAC update pops only the UAC dialog: no console window is ever born visible (owner 2026-12-09)', () => {
  const script = read('scripts/restart-shield.ps1');
  // Start-Process -Verb RunAs inherits the caller's console even with WindowStyle Hidden,
  // which is what flashed two PowerShell windows. ShellExecute runas from a wscript launcher
  // is the windowless spelling. The bootstrap must also carry the exit code the launcher waits on.
  assert.doesNotMatch(script, /Start-Process -Verb RunAs/,
    'never re-introduce the console-inheriting launcher');
  const launch = script.indexOf('shell.ShellExecute "powershell.exe"');
  assert.ok(launch !== -1, 'the elevated step is launched via ShellExecute runas');
  assert.match(script.slice(launch, launch + 220), /"runas", 0/,
    'runas = one UAC dialog; 0 = no window');
  assert.match(script, /exitCodePath = '__EXITFILE__'/, 'the bootstrap writes the exit code');
  // restart-shield.ps1 ends in `exit 0`/`exit 1` in many places. Run in the same process,
  // that terminates the bootstrap before it can write the exit file, so the launcher waits
  // its full timeout and reports a successful install as failed. The runner is a child.
  assert.match(script, /powershell\.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \$runner/,
    'the update runner runs as a child so its exit cannot kill the handshake');
  assert.match(script, /if \(\$LASTEXITCODE -ne \$null\) \{ \$code = \$LASTEXITCODE \}/,
    'and its real exit code is what the launcher receives');
  assert.match(script, /Replace\('__EXITFILE__'/, 'the launcher passes the exit-code path');
  assert.match(script, /WScript\.Quit CInt\(code\)/, 'and the launcher propagates it');
  // wscript shows a modal "Windows Script Host" dialog for its own errors: a second
  // visible window, and the click hangs on OK. A missing script file proved it on
  // 2026-12-09 (the owner got that dialog); a declined UAC would raise the same way. The
  // launcher must swallow its errors and report a failed elevation as a non-zero code.
  const vbsStart = script.indexOf('Option Explicit');
  const vbsEnd = script.indexOf('"@', vbsStart);
  assert.ok(vbsStart !== -1 && vbsEnd > vbsStart, 'the launcher body exists');
  const vbs = script.slice(vbsStart, vbsEnd);
  assert.match(vbs, /On Error Resume Next/, 'no VBS error may ever reach a modal dialog');
  assert.match(vbs, /If Err\.Number <> 0 Then/, 'a declined UAC is an exit code, not a raised error');
  // wscript is a GUI-subsystem app: "& wscript" returns at once and leaves $LASTEXITCODE
  // empty, so success looked like failure. The parent must wait and read the real code.
  assert.match(script, /\$wscript = Join-Path \$env:SystemRoot 'System32\\wscript\.exe'/,
    'the launcher is invoked through an explicit wscript path');
  assert.match(script, /Start-Process -FilePath \$wscript[\s\S]{0,80}-Wait -PassThru/,
    'the parent waits on wscript and reads its real exit code');
  assert.doesNotMatch(script, /& \(Join-Path \$env:SystemRoot 'System32\\wscript\.exe'\)/,
    'never fire-and-forget the launcher');
});

test('the update log keeps history across runs: the elevated step appends and rotates', () => {
  const inner = generatedUpdateScript();
  assert.doesNotMatch(inner, /Set-Content -LiteralPath \$log/,
    'a new run must not truncate the previous run\'s evidence');
  assert.match(inner, /Add-Content -LiteralPath \$log/, 'the run header appends');
  assert.match(inner, /update-retry\.log\.1/, 'the log rotates instead of growing forever');
});

// Expand the inner update script the way restart-shield.ps1 builds it. The expanded text is
// what the elevated process runs, so an unescaped $(Get-Date) shows up here as a frozen stamp.
function generatedUpdateScript() {
  const source = read('scripts/restart-shield.ps1');
  const start = source.indexOf('$inner = @"');
  const end = source.indexOf('\n"@', start);
  assert.ok(start !== -1 && end > start, 'the inner update here-string exists');
  const literal = source.slice(start + '$inner = @"\n'.length, end);
  const harness = [
    "$ErrorActionPreference = 'Stop'",
    "$updateLog = 'C:\\CLOAK-UPDATE-TEST\\update-retry.log'",
    "$UPDATE_PAYLOAD = 'C:\\CLOAK-UPDATE-TEST\\updater\\install-app-code.ps1'",
    "$UPDATE_PIN = 'C:\\CLOAK-UPDATE-TEST\\update-payload-pin.json'",
    "$repoRoot = 'C:\\CLOAK-UPDATE-TEST\\repo'",
    "$appDir = 'C:\\CLOAK-UPDATE-TEST\\app2'",
    '$inner = @"',
    literal,
    '"@',
    '[Console]::Out.Write($inner)',
  ].join('\n');
  const res = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(harness, 'utf16le').toString('base64')], { encoding: 'utf8', windowsHide: true, timeout: 30000 });
  assert.equal(res.status, 0, res.stderr || res.error);
  return res.stdout;
}

test('tray update verifies the staged MCP helper before replacing the app',
  { skip: process.platform !== 'win32' && 'Windows-only' }, () => {
    const inner = generatedUpdateScript();
    const start = inner.indexOf('$repair = Join-Path');
    const end = inner.indexOf('Save-PreviousBuild | Out-Null', start);
    assert.ok(start >= 0 && end > start && end < inner.indexOf('& $staged -Repo'));
    const harness = [
      "$ErrorActionPreference = 'Stop'",
      '$env:PSModulePath = "$PSHOME\\Modules"',
      "$root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())",
      "New-Item -ItemType Directory -Path $root | Out-Null",
      "$staged = Join-Path $root 'install-app-code.ps1'",
      "$file = Join-Path $root 'repair-shield-pairing.ps1'",
      "Set-Content $file 'param([switch]$McpOnly) if (!$McpOnly) { throw 1 }; $global:count++'",
      "$pin = @{repairSha256=(Get-FileHash $file).Hash}",
      "$global:count = 0",
      "function Run-Repair {", inner.slice(start, end), "}",
      "Run-Repair",
      "Add-Content $file '# changed'",
      "try { Run-Repair; exit 2 } catch { if ($_.Exception.Message -notmatch 'REFUSED') { throw } }",
      "if ($global:count -ne 1) { exit 3 }",
      "Remove-Item -LiteralPath $file",
      "Remove-Item -LiteralPath $root",
    ].join('\n');
    const res = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
      Buffer.from(harness, 'utf16le').toString('base64')], { encoding: 'utf8', windowsHide: true, timeout: 30000 });
    assert.equal(res.status, 0, res.stderr || res.error);
  });

test('update log timestamps are evaluated by the elevated process, not by the parent',
  { skip: process.platform !== 'win32' && 'Windows-only' }, () => {
    const inner = generatedUpdateScript();
    assert.doesNotMatch(inner, /\b20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/,
      'no ISO timestamp is frozen into the generated script');
    assert.match(inner, /\$\(Get-Date -Format o\)/, 'the generated script calls Get-Date at runtime');
    assert.match(inner, /\$sw = \[System\.Diagnostics\.Stopwatch\]::StartNew\(\)/,
      'the generated script starts its own stopwatch');
  });

test('update log STEP lines record real per-step elapsed time',
  { skip: process.platform !== 'win32' && 'Windows-only' }, () => {
    const inner = generatedUpdateScript();
    const steps = inner.split('\n').filter((line) => /"STEP /.test(line));
    assert.equal(steps.length, 6, 'every install phase writes a STEP line');
    const elapsed = /\$\(\$sw\.Elapsed\.TotalSeconds\.ToString\('0\.0'\)\)s \$\(Get-Date -Format o\)/;
    for (const step of steps) {
      assert.match(step, elapsed, step.trim());
    }
    assert.match(inner, /"UPDATE-OK after \$\(\$sw\.Elapsed\.TotalSeconds\.ToString\('0\.0'\)\)s \$\(Get-Date -Format o\)"/,
      'the final line also carries elapsed time');
  });

test('update waits for port 8787 to close before restarting CloakService',
  { skip: process.platform !== 'win32' && 'Windows-only' }, () => {
    const inner = generatedUpdateScript();
    assert.doesNotMatch(inner, /Start-Sleep -Seconds 2/, 'the blind two-second nap is gone');
    assert.match(inner, /BeginConnect\('127\.0\.0\.1', 8787/, 'the probe targets the service port');
    assert.match(inner, /\$downDeadline = \(Get-Date\)\.AddSeconds\(5\)/, 'the wait is bounded at 5 s');
    assert.match(inner, /while \(\(Get-Date\) -lt \$downDeadline -and \(Test-UpdateServiceUp\)\)/,
      'the restart waits while 8787 is still answering');
    assert.match(inner, /Start-Sleep -Milliseconds 100/, 'the poll uses a short sleep');
    assert.match(inner, /schtasks\.exe \/Run \/TN 'CloakService'[\s\S]{0,160}\$LASTEXITCODE -ne 0/,
      'a failed /Run still throws');
  });

test('a failed health check restores the previous build (owner 2026-12-12)',
  { skip: process.platform !== 'win32' && 'Windows-only' }, () => {
    const inner = generatedUpdateScript();
    const backup = inner.indexOf('app2.rollback');
    const install = inner.indexOf('& $staged');
    assert.ok(backup !== -1 && install !== -1, 'the backup and the install both exist');
    assert.ok(backup < install, 'the previous build is saved before the installer overwrites the app copy');
    assert.match(inner, /function Restore-PreviousBuild/, 'one restore routine');
    assert.match(inner, /deploy-stamp\.rollback\.json/, 'the deploy stamp is restored with the build');
    assert.match(inner, /ROLLBACK-OK/, 'a successful restore is reported');
    assert.match(inner, /ROLLBACK FAILED/, 'a failed restore is reported, never silent');
    // the restore runs from the failure path, after the install landed
    const catchAt = inner.indexOf('} catch {', inner.indexOf('& $staged'));
    const restoreAt = inner.indexOf('Restore-PreviousBuild | Out-Null', catchAt);
    assert.ok(restoreAt > catchAt, 'the catch block restores the previous build');
  });

test('one shared app-copy implementation; no production diagnostic logger', () => {
  const shared = read('scripts/install-app-code.ps1');
  assert.match(shared, /Copy-Item -LiteralPath \(Join-Path \$Repo \$name\)/);
  // the app copy carries its own installer: the zero-UAC service lane executes
  // <appRoot>\scripts\install-app-code.ps1 and refuses when it is missing.
  assert.match(shared, /@\('bin', 'src', 'scripts', 'test-doubles'\)/, 'scripts lands in the app copy');
  // the launcher re-stages when ANY staged script differs from the repo: comparing only the
  // runner kept an old installer in place, so a changed installer never shipped
  // (the pill kept answering no-installer).
  const launcher = read('scripts/restart-shield.ps1');
  assert.match(launcher, /foreach \(\$name in @\('restart-shield\.ps1', 'install-app-code\.ps1', 'cloak-paths\.ps1', 'repair-shield-pairing\.ps1'\)\)/,
    'staging compares every staged script');
  assert.match(launcher, /Clone|\$same = \$false/, 'one mismatched hash forces a re-stage');
  assert.match(shared, /foreach \(\$name in @\('bin', 'src', 'scripts', 'test-doubles'\)\) \{/, 'every copied dir is hash-verified');
  // ACL + verify invariants (audit 2026-11-20): 5.1-safe native calls, SID-form grants,
  // content verification before any stamp, and the drift stamps the service/icon read.
  assert.match(shared, /Invoke-Native/);
  assert.match(shared, /\*S-1-5-32-544/);
  assert.match(shared, /copy verification FAILED/);
  assert.match(shared, /deploy-stamp\.json/);
  assert.match(read('bin/cloak.js'), /install-app-code\.ps1/);
  assert.doesNotMatch(read('bin/cloak.js'), /selfInstallTrace|self-install\.log/);
  assert.doesNotMatch(read('scripts/register-service-task.ps1'), /ShieldTaskName/);
});

test('admin URL token is stripped before scripts load and never persisted', () => {
  const html = read('src/composer/index.html');
  const composer = read('src/composer/composer.js');
  const client = read('src/composer/api/client.js');
  const strip = html.indexOf('window.__cloakAdminToken');
  const core = html.indexOf('<script src="/core.js">');
  assert.ok(strip > 0 && core > strip, 'the inline strip precedes /core.js');
  assert.match(client, /delete window\.__cloakAdminToken/);
  assert.doesNotMatch(composer + client, /sessionStorage\.setItem\('cloak-page-token', fromUrl\)/);
  assert.match(read('src/service/composerStatic.js'), /sha256-HAvP6J2eZfJdpnDD8ZjsKrngogJSZNGzWccLAqI11Ik=/);
});

test('Composer loads its History view script from the static allowlist', async t => {
  const { startTestService } = require('../helpers/servers');
  const svc = await startTestService();
  t.after(() => svc.close());
  const dashboard = await fetch(svc.baseUrl + '/');
  const html = await dashboard.text();
  const historyScript = html.indexOf('<script src="/historyView.js">');
  const rowsScript = html.indexOf('<script src="/historyRows.js">');
  const composerScript = html.indexOf('<script src="/composer.js">');
  assert.ok(historyScript > 0 && historyScript < rowsScript && rowsScript < composerScript);

  const url = svc.baseUrl + '/historyView.js';
  const response = await fetch(url);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('content-type'), 'text/javascript; charset=utf-8');
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(response.headers.get('content-security-policy'), dashboard.headers.get('content-security-policy'));
  const source = await response.text();
  assert.equal(source, read('src/composer/historyView.js'));
  const { runInNewContext } = require('node:vm');
  assert.equal(runInNewContext(`${source}\ncloakHistoryView.historyAttention([])`), 0);

  const rowsResponse = await fetch(svc.baseUrl + '/historyRows.js');
  assert.equal(rowsResponse.status, 200);
  assert.equal(rowsResponse.headers.get('content-type'), 'text/javascript; charset=utf-8');
  assert.equal(rowsResponse.headers.get('content-security-policy'), dashboard.headers.get('content-security-policy'));
  const rowsSource = await rowsResponse.text();
  assert.equal(rowsSource, read('src/composer/historyRows.js'));
  assert.equal(runInNewContext(rowsSource + '\ntypeof createHistoryRows'), 'function');

  const head = await fetch(url, { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(head.headers.get('content-length'), response.headers.get('content-length'));
  assert.equal(await head.text(), '');
  const post = await fetch(url, { method: 'POST' });
  assert.equal(post.status, 404);
  const unlisted = await fetch(svc.baseUrl + '/src/composer/historyView.js');
  assert.equal(unlisted.status, 404);
});

test('Composer serves the concatenated stylesheet on GET and HEAD without exposing fragments', async t => {
  const { startTestService } = require('../helpers/servers');
  const svc = await startTestService();
  t.after(() => svc.close());
  const { STYLE_FILES, readComposerStyles } = require('../../src/service/composerStyles');
  const get = await fetch(svc.baseUrl + '/style.css');
  assert.equal(get.status, 200);
  assert.equal(get.headers.get('content-type'), 'text/css; charset=utf-8');
  assert.equal(await get.text(), readComposerStyles().toString('utf8'));

  const head = await fetch(svc.baseUrl + '/style.css', { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(head.headers.get('content-length'), get.headers.get('content-length'));
  assert.equal(await head.text(), '');

  for (const file of STYLE_FILES) {
    const route = '/' + file;
    if (route === '/style.css') continue;
    assert.equal((await fetch(svc.baseUrl + route)).status, 404, `${route} is not a static route`);
  }
});

test('backup inheritance requires an authenticated backup marker', () => {
  // Split contract Unit 3: inheritFromBackup lives in ./appCloak — the guard follows the code.
  const appCloak = read('src/service/appCloak.js');
  assert.match(appCloak, /CLOAKBAK\[12\]:/);
  assert.match(appCloak, /A planted plaintext file with a \*.cloakbak\* name must never inherit/);
});

test('SYSTEM task self-installs locked code; only a SYSTEM process can do it', () => {
  const cli = read('bin/cloak.js');
  assert.match(cli, /function selfInstallSystemCode\(\)/);
  assert.match(cli, /resolveCloakPaths\(\)/);
  assert.match(cli, /install-app-code\.ps1/);
  assert.match(cli, /os\.userInfo\(\)\.username/);
  assert.match(cli, /selfInstallSystemCode\(\);/);
});

test('elevated CLI has no mutable temp wrapper and scrubs upstream env', () => {
  const cli = read('bin/cloak.js');
  assert.doesNotMatch(cli, /cloak-admin-link/);
  assert.match(cli, /CLOAK_\(UPSTREAM_\|MIGRATE_KEY\|DATA_DIR\|ALLOW_LOCAL_UPSTREAMS\|MODEL_BACKEND_URL\|AUTOCLOAK\)/i);
  assert.match(cli, /isValidVaultDir\(marker\.vaultDir\)/);
});

test('service fixes: per-boot probe secret, one-time reveal grant, timing-safe raw key, atomic migrate', () => {
  const grants = read('src/service/shield/grants.js');
  const credentials = read('src/service/credentials/operations.js');
  const proxy = read('src/service/proxy/handler.js');
  const reveal = read('src/service/shield/reveal.js');
  const router = read('src/service/http/router.js');
  assert.match(grants, /const probeToken = crypto\.randomBytes\(32\)\.toString\('hex'\)/);
  assert.match(proxy, /timingSafeEqualStr\(String\(req\.headers\['x-cloak-probe'\] \|\| ''\), probeToken\)/);
  assert.match(reveal, /url\.pathname === '\/admin\/reveal\/grant'/);
  assert.match(reveal, /consumeRevealGrant\(payload\.grant, id\)/);
  assert.match(reveal, /consumeAttestation\(id\) && consumeRevealGrant\(payload\.grant, id\)/);
  assert.match(reveal, /url\.pathname === '\/admin\/reveal\/dialog\/ack'/);
  assert.match(credentials, /if \(!timingSafeEqualStr\(secret, value\)\) continue;/);
  assert.match(router, /fs\.rmSync\(path\.join\(dir, 'migrate\.key'\), \{ force: true \}\)/);
  assert.match(read('src/shield/vault.js'), /crypto\.randomBytes\(16\)\.toString\('hex'\)/);
});

test('pipe buffer is capped and rewind delete is atomic', () => {
  assert.match(read('src/service/pipeLane.js'), /MAX_PIPE_LINE_BYTES = 1024 \* 1024/);
  assert.match(read('src/cloak-core/registry.js'), /removeIfUnused\(id\)/);
  assert.match(read('src/service/credentials/bindings.js'), /registry\.removeIfUnused\(id\)/);
});

test('cross-path consistency: variant scrub, reference-only detector skip, tempered PEM scan', () => {
  assert.match(read('src/cloak-core/scrubber.js'), /secretVariants\(value\)\]\.map/);
  assert.match(read('src/cloak-core/detector.js'), /if \(isReference\(token\)\) continue;/);
  assert.ok(read('src/cloak-core/detector.js').includes('(?!-----BEGIN)'), 'PEM lazy windows are tempered');
});

test('Docs serve the dashboard logo and five walkthroughs on the isolated service', async t => {
  const { startTestService } = require('../helpers/servers');
  const svc = await startTestService();
  t.after(() => svc.close());
  const logo = read('src/composer/index.html').match(/<h1 class="brand-word"[^>]*>([\s\S]*?)<\/h1>/)[1];
  for (const page of ['index', 'start', 'agents', 'how-it-works', 'reference', 'security', 'playground']) {
    const response = await fetch(svc.baseUrl + '/docs/' + page + '.html');
    const body = await response.text();
    assert.equal(response.status, 200);
    assert.ok(body.includes('/icon.png?v=2') && body.includes(logo), page);
    assert.ok(!body.includes('brand-mark'));
    if (page === 'playground') assert.equal(body.match(/<details class="walkthrough">/g).length, 5);
  }
});

test('dashboard header: ONE update control — the pill morphs, no separate button (owner 2026-12-04)', () => {
  const html = read('src/composer/index.html');
  const css = require('../../src/service/composerStyles').readComposerStyles().toString('utf8');
  const composer = read('src/composer/composer.js');
  const updates = read('src/composer/features/settings/updates.js');
  const server = read('src/service/system/updates.js');

  assert.match(html, /<button id="version-pill" class="version-pill" type="button" title="Running version" aria-live="polite" data-state="current">/);
  assert.doesNotMatch(html, /id="version-pill"[^>]*\shidden/, 'the pill is always visible');
  assert.doesNotMatch(html, /btn-update-available|update-available/, 'no separate update button element anywhere');
  assert.doesNotMatch(html, /id="version-pop"|id="update-card"|id="update-line"/);
  assert.doesNotMatch(css, /\.version-pop|\.update-card|\.update-available/);
  assert.match(css, /--update-bg:/, 'the clay controls own a high-contrast theme token');
  assert.match(css, /#version-pill \{[\s\S]{0,900}var\(--update-face\)/, 'the control face is the Dark roast / CLOAK composite token');
  assert.match(updates, /update-staged/);
  // the pill click queues the Shield's one-UAC install again; the silent
  // service lane is closed and only answers 410.
  assert.match(updates, /api\('\/admin\/shield\/update', \{[\s\S]*?method: 'POST'/);
  assert.doesNotMatch(composer + updates, /powershell|-UpdateService|\bspawn\(/, 'the page never launches a process');
  assert.doesNotMatch(composer + updates, /admin\/update\/run/, 'the page no longer calls the silent service lane');
  assert.match(updates, /setInterval\(loadVersion, 60000\)/, 'the pill refreshes without a shield toggle');
  assert.match(updates, /await waitForInstall\(body\.id,[^;]+;[^{}]*setUpdateState\(pill, 'done'\);\s*await new Promise\([^;]+;\s*window\.location\.reload\(\);/, 'verified install paints success before reloading assets');
  assert.match(updates, /catch \(error\) \{\s*setUpdateState\(pill, 'error'\);[^{}]*setUpdateState\(pill, 'staged'\)/, 'a refused update stays actionable');
  assert.match(updates, /setUpdateState\(pill, 'current'\)/, 'the label returns after the install');
  assert.match(server, /url\.pathname === '\/admin\/update\/run'[\s\S]{0,900}update_lane_closed/, 'the closed lane answers 410 pointing at the tray');
});

test('header control: the pill label and button visibility come from the version view', () => {
  const src = read('src/composer/composer.js');
  const start = src.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
  const end = src.indexOf('// ---- end pure-logic (unit-tested) ----');
  assert.ok(start !== -1 && end > start, 'the pure-logic block exists');
  const { versionUi } = new Function(`${src.slice(start, end)}\nreturn { versionUi };`)();

  assert.deepEqual(versionUi({ deployedVersion: '0.1.0', updateAvailable: false }), { label: 'v0.1.0', showUpdate: false });
  assert.deepEqual(versionUi({ deployedVersion: '0.1.0', updateAvailable: true }), { label: 'v0.1.0', showUpdate: true });
  assert.deepEqual(versionUi({ running: { version: '0.1.0' }, updateAvailable: true }), { label: 'v0.1.0', showUpdate: true }, 'falls back to the running stamp');
  assert.deepEqual(versionUi({ deployedVersion: '0.2.0', updateAvailable: false }), { label: 'v0.2.0', showUpdate: false }, 'the new version reaches the pill after install');
  assert.equal(versionUi({}).label, null, 'no version is guessed when the stamp is unreadable');
});

test('the update button settles within one short poll of the deploy stamp', async () => {
  const src = read('src/composer/features/settings/updates.js');
  const constStart = src.indexOf('  const UPDATE_POLL_MS =');
  const fnStart = src.indexOf('  async function waitForInstall()');
  const throwAt = src.indexOf("throw new Error('install-timeout')", fnStart);
  const fnEnd = src.indexOf('}', throwAt) + 1; // the brace that closes waitForInstall
  assert.ok(constStart !== -1 && fnStart > constStart && fnEnd > fnStart, 'the update poll declarations exist');
  const consts = src.slice(constStart, fnStart);
  const fn = src.slice(fnStart, fnEnd);
  const { UPDATE_POLL_MS, UPDATE_WAIT_MS } = new Function(`${consts}\nreturn { UPDATE_POLL_MS, UPDATE_WAIT_MS };`)();
  assert.equal(UPDATE_POLL_MS, 700, 'the client polls shortly after the stamp flips');
  assert.equal(UPDATE_WAIT_MS, 180000, 'the safety deadline is unchanged');

  const delays = [];
  const makeWait = new Function('api', 'authHeaders', 'loadClientToken', 'setTimeout', 'Date',
    'UPDATE_POLL_MS', 'UPDATE_WAIT_MS', `${fn}\nreturn waitForInstall;`);
  const done = makeWait(
    async () => ({ status: 200, body: { updateAvailable: false, deployedVersion: '9.9.9', buildVerified: true } }),
    () => ({}), async () => {},
    (cb, ms) => { delays.push(ms); cb(); },
    { now: () => 0 }, UPDATE_POLL_MS, UPDATE_WAIT_MS);
  await done();
  assert.deepEqual(delays, [700], 'the first poll fires after 700 ms');

  let clock = 0;
  const unverified = makeWait(
    async () => ({ status: 200, body: { updateAvailable: false, deployedVersion: '9.9.9' } }),
    () => ({}), async () => {}, (cb) => cb(),
    { now: () => (clock += 700) }, UPDATE_POLL_MS, UPDATE_WAIT_MS);
  await assert.rejects(unverified(), /install-timeout/);
  const never = makeWait(
    async () => ({ status: 503 }),
    () => ({}), async () => {},
    (cb) => cb(),
    { now: () => (clock += 700) }, UPDATE_POLL_MS, UPDATE_WAIT_MS);
  await assert.rejects(never(), /install-timeout/, 'the 180 s deadline still ends the wait');
});

// Browser E2E (audit H1): drive the REAL composer page in a headless browser and assert
// behavior only a DOM can show. No new dependency: Node 22 has a global WebSocket and the
// machine ships Microsoft Edge, so we speak CDP directly. Skipped when either is absent.
test('browser E2E: the composer page loads and the tab click switches the visible pane',
  { timeout: 45000 }, async (t) => {
    const os = require('node:os');
    const { spawn } = require('node:child_process');
    const { startTestService, makeTempDir } = require('../helpers/servers');

    const edgeCandidates = [
      'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
      'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    ];
    const edge = edgeCandidates.find((p) => fs.existsSync(p));
    if (!edge || typeof WebSocket === 'undefined') {
      t.skip('headless Edge or global WebSocket unavailable');
      return;
    }

    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const svc = await startTestService({ appScanRoots: [makeTempDir()] });
    const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-e2e-'));
    let browser = null;
    let ws = null;
    t.after(async () => {
      try { if (ws) ws.close(); } catch { /* already closed */ }
      if (browser) {
        try { browser.kill(); } catch { /* already gone */ }
        // Edge holds file locks on --user-data-dir briefly after the kill, so wait for the
        // process to exit and retry the delete instead of leaking the profile into %TEMP%.
        await new Promise((res) => { const cap = setTimeout(res, 3000); browser.once('exit', () => { clearTimeout(cap); res(); }); });
      }
      for (let i = 0; i < 20; i += 1) {
        try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); break; }
        catch { if (i === 19) break; await new Promise((res) => setTimeout(res, 200)); }
      }
      try { await svc.close(); } catch { /* already closed */ }
    });

    browser = spawn(edge, [
      '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
      '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank',
    ], { stdio: 'ignore', windowsHide: true });

    const portFile = path.join(profile, 'DevToolsActivePort');
    let port = null;
    for (let i = 0; i < 100 && port === null; i++) {
      if (fs.existsSync(portFile)) port = Number(fs.readFileSync(portFile, 'utf8').split('\n')[0]);
      else await sleep(100);
    }
    assert.ok(port, 'Edge opened a CDP port');

    // Attach before navigation so a completed startup page cannot satisfy readiness.
    let page;
    for (let i = 0; i < 100 && !page; i++) {
      try {
        const tabs = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
        page = tabs.find((x) => x.type === 'page' && x.url === 'about:blank');
      } catch { /* DevTools is still starting */ }
      if (!page) await sleep(100);
    }
    assert.ok(page, 'Edge opened the blank test tab');

    ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
    let msgId = 0;
    const cdp = (method, params) => new Promise((resolve, reject) => {
      const n = ++msgId;
      const onMsg = (ev) => {
        const m = JSON.parse(ev.data);
        if (m.id !== n) return;
        ws.removeEventListener('message', onMsg);
        if (m.error) reject(new Error(m.error.message));
        else resolve(m.result);
      };
      ws.addEventListener('message', onMsg);
      ws.send(JSON.stringify({ id: n, method, params }));
    });
    const evaluate = async (expression) => {
      const r = await cdp('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
      if (r.exceptionDetails) {
        const { text, exception, lineNumber } = r.exceptionDetails;
        throw new Error(`${text} ${exception?.className || 'Error'} at line ${lineNumber}`);
      }
      return r.result.value;
    };
    await cdp('Runtime.enable');

    const nav = await cdp('Page.navigate', { url: `${svc.baseUrl}/` });
    assert.ok(!nav.errorText, nav.errorText);
    let state;
    for (let i = 0; i < 100; i++) {
      state = await evaluate(`({
        expectedPage: location.href === ${JSON.stringify(svc.baseUrl + '/')},
        complete: document.readyState === 'complete',
        home: !!document.getElementById('tab-home'),
        composer: document.title === 'CredLoop'
      })`);
      if (state.expectedPage && state.complete && state.home) break;
      await sleep(100);
    }
    assert.deepEqual(state, { expectedPage: true, complete: true, home: true, composer: true });

    const shell = await evaluate(`({
      title: document.title,
      composer: !!document.getElementById('ac-key'),
      shield: !!document.getElementById('btn-shield'),
      vaultTab: !!document.getElementById('tab-btn-vault'),
      homeVisible: !document.getElementById('tab-home').classList.contains('hidden')
    })`);
    assert.equal(shell.title, 'CredLoop', 'the browser rendered the real document');
    assert.ok(shell.composer && shell.shield && shell.vaultTab, 'the real DOM carries the core controls');
    assert.ok(shell.homeVisible, 'Home is the visible pane on load');

    const restoreUi = await evaluate("(() => { const d = document.querySelector('.connection-settings'); d.querySelector('summary').click(); const s = document.getElementById('restore-connections'); s.click(); const opened = document.getElementById('ac-dialog').open; const label = document.getElementById('btn-ac-confirm').textContent; document.getElementById('btn-ac-cancel').click(); return [d.open, opened, label, s.getAttribute('aria-checked')]; })()");
    assert.deepEqual(restoreUi, [true, true, 'Restore', 'false']);

    for (const width of [360, 1600]) {
      await cdp('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false });
      for (const theme of ['light', 'dark']) {
        assert.equal(await evaluate("(() => { document.documentElement.dataset.theme = '" + theme + "'; const panel = document.querySelector('.connection-settings-panel').getBoundingClientRect(); return panel.width > 0 && panel.left >= 0 && panel.right <= innerWidth; })()"), true);
      }
    }
    await cdp('Emulation.clearDeviceMetricsOverride');

    await evaluate("document.getElementById('restore-connections').click(); document.getElementById('btn-ac-confirm').click();");
    let restored = false;
    for (let i = 0; i < 40 && !restored; i++) {
      restored = await evaluate("document.getElementById('restore-connections').getAttribute('aria-checked') === 'true'");
      if (!restored) await sleep(100);
    }
    assert.ok(restored, await evaluate("document.getElementById('restore-result').textContent"));
    assert.ok(await evaluate("document.getElementById('restore-connections').disabled"));

    const switched = await evaluate(`(() => {
      document.getElementById('tab-btn-vault').click();
      return {
        vaultVisible: !document.getElementById('tab-vault').classList.contains('hidden'),
        homeHidden: document.getElementById('tab-home').classList.contains('hidden')
      };
    })()`);
    assert.ok(switched.vaultVisible && switched.homeHidden,
      'clicking the Vault tab swaps the visible pane in a real browser');

    const typed = await evaluate(`(() => {
      const el = document.getElementById('ac-key');
      el.focus();
      el.value = 'deploy with CLOAK_REF_test';
      el.dispatchEvent(new Event('input', { bubbles: true }));
      return el.value;
    })()`);
    assert.equal(typed, 'deploy with CLOAK_REF_test', 'the composer accepts text in a real browser');
  });
}

// ---- securityPass.test.js ----
{
/**
 * Security pass 2026-11-07 — boot-guard and scan-boundary tests:
 *   - S13: production boot FAILS CLOSED when mode.json exists but is unreadable/corrupt
 *     (it used to fail open with "inline is legitimate"); --allow-inline-fallback is the
 *     explicit dev escape hatch. A MISSING marker stays legitimate (plain inline machine).
 *   - A1: `cloak scan` refuses to run against an ISOLATED vault (it used to mint a stray
 *     inline store and report every real reference STALE). --fix likewise.
 *   - S3: ownerProfileRoots pins the scan to the owner profile.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { startTestService, makeTempDir, scopeFetch } = require('../helpers/servers');
const { startService } = require('../../src/service/server');
const { runScan } = require('../../src/service/scan');
const { ownerProfileRoots } = require('../../src/cloak-core/appInventory');

// ---- S13: boot guard fail-closed --------------------------------------------------------

test('S13: production boot with a CORRUPT mode.json refuses to serve (fail closed)', async () => {
  const dir = makeTempDir('s13-corrupt-');
  fs.writeFileSync(path.join(dir, 'mode.json'), '{corrupt!! not json');
  await assert.rejects(
    () => startService({ port: 0, dataDir: dir, demo: false, quiet: true }),
    /ISOLATED-VAULT GUARD.*unreadable\/corrupt/s,
    'corrupt marker must refuse, not fall back to inline',
  );
});

test('S13: corrupt mode.json + explicit --allow-inline-fallback boots (dev escape hatch)', async (t) => {
  const dir = makeTempDir('s13-escape-');
  fs.writeFileSync(path.join(dir, 'mode.json'), '{corrupt!! not json');
  const svc = await startService({ port: 0, dataDir: dir, demo: false, quiet: true, allowInlineFallback: true });
  t.after(() => svc.close());
  assert.ok(svc.port > 0, 'explicit fallback boots');
});

test('S13: explicitly passing allowInlineFallback:false refuses the corrupt-marker boot', async () => {
  const dir = makeTempDir('s13-demo-');
  fs.writeFileSync(path.join(dir, 'mode.json'), '{corrupt!! not json');
  await assert.rejects(
    () => startService({ port: 0, dataDir: dir, demo: false, quiet: true, allowInlineFallback: false }),
    /ISOLATED-VAULT GUARD/,
  );
});

test('S13: a MISSING mode.json is still a legitimate inline boot (no refusal)', async (t) => {
  const dir = makeTempDir('s13-absent-');
  const svc = await startService({ port: 0, dataDir: dir, demo: false, quiet: true });
  t.after(() => svc.close());
  assert.ok(svc.port > 0, 'no marker: inline is legitimate');
});

// ---- A1: cloak scan honors the vault mode ----------------------------------------------

test('A1: runScan refuses on an isolated machine (mode.json marker) and mints NO inline vault', async (t) => {
  const dir = makeTempDir('a1-scan-marker-');
  fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ mode: 'isolated', vaultDir: 'C:\\ProgramData\\Cloak\\vault' }));
  const out = [];
  await assert.rejects(
    () => runScan({ paths: [dir], fix: false, yes: false, dataDir: dir, stdout: (s) => out.push(String(s)), sessions: false }),
    /scan-isolated-vault.*ISOLATED/s,
    'scan must refuse with honest guidance instead of opening an inline vault',
  );
  assert.ok(!fs.existsSync(path.join(dir, 'secrets.enc')), 'no stray inline store minted');
  assert.ok(!fs.existsSync(path.join(dir, 'master.key.weak-fallback')) && !fs.existsSync(path.join(dir, 'master.key.dpapi')), 'no key material minted');
});

test('A1: runScan refuses with CLOAK_VAULT_MODE=isolated even without a marker', async (t) => {
  const dir = makeTempDir('a1-scan-env-');
  process.env.CLOAK_VAULT_MODE = 'isolated';
  t.after(() => { delete process.env.CLOAK_VAULT_MODE; });
  await assert.rejects(
    () => runScan({ paths: [dir], fix: true, yes: true, dataDir: dir, stdout: () => {}, sessions: false }),
    /scan-isolated-vault/,
    '--fix is refused by the same gate',
  );
  assert.ok(!fs.existsSync(path.join(dir, 'secrets.enc')));
});

test('A1: a stale CLOAK_VAULT_MODE=inline cannot open the inline vault an isolated marker refuses', async (t) => {
  const dir = makeTempDir('a1-scan-stale-env-');
  fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ mode: 'isolated' }));
  process.env.CLOAK_VAULT_MODE = 'inline';
  t.after(() => { delete process.env.CLOAK_VAULT_MODE; });
  await assert.rejects(
    () => runScan({ paths: [dir], fix: false, yes: false, dataDir: dir, stdout: () => {}, sessions: false }),
    /scan-isolated-vault/,
    'the marker wins over the env, same as detectVaultMode',
  );
  assert.ok(!fs.existsSync(path.join(dir, 'secrets.enc')), 'no stray inline store minted');
});

test('A1: runScan still works on an inline machine (no marker, no env)', async (t) => {
  const dir = makeTempDir('a1-scan-inline-');
  const out = [];
  await runScan({ paths: [dir], fix: false, yes: false, dataDir: dir, stdout: (s) => out.push(String(s)), sessions: false });
  assert.ok(out.join('\n').includes('Nothing was changed'), 'inline scan completes');
});

// ---- S3: owner profile pinning -----------------------------------------------------------

test('S3: ownerProfileRoots pins to the recorded owner profile; falls back to the current home', () => {
  const home = os.tmpdir(); // an existing directory for the fallback assertion
  const owner = makeTempDir('s3-owner-');
  const roots = ownerProfileRoots(home, { ownerProfile: owner });
  assert.deepEqual(roots, [path.resolve(owner)], 'a valid recorded owner profile wins');
  const fallback = ownerProfileRoots(home, {});
  assert.deepEqual(fallback, [path.resolve(home)], 'without a record: current user profile only (never the all-profiles sweep)');
  // A recorded owner profile that no longer exists falls back (never scans a bogus path).
  const missing = ownerProfileRoots(home, { ownerProfile: path.join(home, 'does-not-exist-xyz') });
  assert.deepEqual(missing, [path.resolve(home)]);
});

test('S3: the scan endpoint stays inside the roots it is given — the suite never scans the real profile', async (t) => {
  // Audit 2026-11-10 (test and delivery #4): this test used to boot with appScanRoots:null,
  // which falls back to the CURRENT user's home — every CI/dev run swept the real profile.
  // Pin a seeded temp root instead; containment is then provable from the response itself.
  const root = makeTempDir('s3-scan-');
  fs.mkdirSync(path.join(root, 'AppData', 'Local', 'hermes'), { recursive: true });
  const modelKey = 'sk-or-v1-' + '0'.repeat(64);
  // Owner rule 2026-11-27: the scan lists apps that take an api key + base url, so the
  // seed carries the pair (the env stem join is what makes the app scannable at all).
  fs.writeFileSync(path.join(root, 'AppData', 'Local', 'hermes', '.env'),
    'OPENROUTER_API_KEY=' + modelKey + '\nOPENROUTER_BASE_URL=https://openrouter.ai/api/v1\n');
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const res = await scopeFetch(svc, 'page', 'GET', '/admin/apps/scan');
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.ok(body.summary && typeof body.summary.apps === 'number');
  assert.ok(body.summary.apps >= 1, 'the seeded temp root is actually scanned');
  const files = (body.apps || []).flatMap(a => (a.configs || []).flatMap(c => (c.keys || []).map(k => k.file)));
  assert.ok(files.length > 0, 'the scan reports the seeded config file');
  const rootResolved = path.resolve(root);
  for (const f of files) {
    assert.ok(path.resolve(f).startsWith(rootResolved), `scan reached outside the pinned root: ${f}`);
  }
});
}

// ---- setup-isolation: a dry run never touches the machine ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

test('setup-isolation: -WhatIfOnly exits before any side effect (owner finding 2026-12-10)', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', '..', 'scripts', 'setup-isolation.ps1'), 'utf8');
  const code = src.split(/\r?\n/).filter(l => !/^\s*#/.test(l));
  const branchAt = code.findIndex(l => /\$WhatIfOnly/.test(l));
  assert.ok(branchAt !== -1, 'the dry-run branch exists');
  const exitAt = code.findIndex((l, i) => i >= branchAt && /\bexit\b/.test(l));
  assert.ok(exitAt !== -1, 'the dry-run exit exists');
  const firstSideEffect = code.findIndex(l => /(Unregister-ScheduledTask|Stop-ScheduledTask|Stop-Process|Remove-Item|Copy-Item|Set-Content|New-Item|\bicacls\b|\bnet user\b|\btakeown\b)/.test(l));
  assert.ok(firstSideEffect !== -1, 'the script has side effects');
  assert.ok(exitAt < firstSideEffect, `WhatIfOnly exits at code line ${exitAt}, before the first side effect at ${firstSideEffect}`);
});
}

// ---- card witness binding (helper.ps1) ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

test('card witness is bound to the card window, never to input elsewhere', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'shield', 'helper.ps1'), 'utf8');
  assert.match(src, /if \(WindowFromPoint\(new Point\(mx, my\)\) == dialogHwnd\)\s*\r?\n\s*\{\s*\r?\n\s*dialogSawCleanMouse = true;/,
    'a clean click witnesses only when it lands on the card');
  assert.match(src, /if \(dialogHwnd != IntPtr\.Zero && GetForegroundWindow\(\) == dialogHwnd\) \{\s*\r?\n\s*dialogSawCleanKey = true;/,
    'a clean key witnesses only while the card is foreground');
});
}

// ---- tray menu rebuild key (helper.ps1) ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

test('tray menu rebuilds on pause and vendor changes', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'shield', 'helper.ps1'), 'utf8');
  assert.match(src, /Bool\(cmd, "paused"\)\.ToString\(\), VendorSig\(cmd\)/,
    'pause and vendor changes are part of the rebuild key');
});
}

// ---- install-app-code: every copied dir is hash-verified ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

test('install-app-code verifies every directory it copies', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', '..', 'scripts', 'install-app-code.ps1'), 'utf8');
  const copy = /foreach \(\$name in @\(([^)]*)\)\) \{\s*\r?\n\s*\$target = Join-Path \$AppDir \$name/.exec(src);
  const verify = /foreach \(\$name in @\(([^)]*)\)\) \{\s*\r?\n\s*\$srcHashes/.exec(src);
  assert.ok(copy, 'the copy loop exists');
  assert.ok(verify, 'the verify loop exists');
  const names = (m) => (m[1].match(/'([^']+)'/g) || []).map(x => x.replace(/'/g, ''));
  assert.deepEqual(names(verify), names(copy), 'every copied dir is hash-verified before promotion');
});
}

// ---- update verdict: the temp exit file is never the sole authority ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

test('restart-shield: exit 0 is cross-checked against the deployed stamp', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', '..', 'scripts', 'restart-shield.ps1'), 'utf8');
  const failAt = src.lastIndexOf('if ($proc.ExitCode -ne 0)');
  const healthAt = src.indexOf('if (Test-ServiceUp $DASHBOARD_URL)', failAt);
  assert.ok(failAt !== -1 && healthAt > failAt, 'the verdict sequence exists');
  const verdict = src.slice(failAt, healthAt);
  assert.match(verdict, /\$DEPLOY_STAMP/, 'a forged exit file cannot claim success: the deployed build is checked');
});
}
