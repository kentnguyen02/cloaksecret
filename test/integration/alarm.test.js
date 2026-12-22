'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: boundaryAlarm.test.js, honeypotTrap.test.js, decoyAlertQueue.test.js, decoyDoorContract.test.js, dialogInjectionProof.test.js

// ---- boundaryAlarm.test.js ----
{
/** Audit 2026-11-28 (findings F08-2, F08-3, F08-4).
 *  F08-2: the ciphertext, the gate inputs and the alarm trail no longer share one directory,
 *  and the map says which boundary each row actually has.
 *  F08-3: the trail is hash-chained and says so when it was rewritten.
 *  F08-4: the reveal limiter is per caller (with a pass meter), so a thief no longer spends
 *  the owner's budget and a full pass over the vault is metered. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir, startTestService, adminCreate } = require('../helpers/servers');

/** Deterministic trail records: the boot writes them lazily, and these tests rewrite the file. */
function seed(svc, n = 4) {
  for (let i = 0; i < n; i++) svc.ctx.history.append({ kind: 'event', event: { action: 'seed', subject: String(i), verdict: 'success', reason: null } });
}
const cloakPaths = require('../../src/cloak-core/cloakPaths');

test('layout: the token, the trail and the ciphertext live in three different directories', async (t) => {
  const dir = makeTempDir('cloak-layout-');
  const svc = await startTestService({ dataDir: dir, autoPlantDecoys: false });
  t.after(() => svc.close());
  await adminCreate(svc, 'sk-layout-value-0123456789abcdef');

  seed(svc);
  const root = fs.readdirSync(dir);
  const gates = fs.readdirSync(path.join(dir, 'gates'));
  const audit = fs.readdirSync(path.join(dir, 'audit'));
  assert.ok(root.includes('secrets.enc'), 'the ciphertext stays in the vault root');
  assert.ok(!gates.includes('secrets.enc'), 'the ciphertext is not in the gates directory');
  assert.ok(gates.includes('shield-token.json'), 'the shield token is in gates/');
  assert.ok(!root.includes('shield-token.json'), 'the shield token is no longer in the root');
  assert.ok(audit.includes('history.jsonl'), 'the alarm trail is in audit/');
  assert.ok(audit.includes('service.log'), 'the service log is in audit/');
  assert.ok(!root.includes('history.jsonl') && !root.includes('service.log'), 'neither trail file sits in the root');
});

test('layout: the ACL is set on each new root, and the map reports it per row', async (t) => {
  const dir = makeTempDir('cloak-layout-acl-');
  const svc = await startTestService({ dataDir: dir, autoPlantDecoys: false });
  t.after(() => svc.close());
  await adminCreate(svc, 'sk-layout-acl-0123456789abcdef');

  seed(svc);
  const map = cloakPaths.boundaryMap(dir, { vaultMode: 'inline' });
  assert.equal(map.rows.find((r) => r.id === 'shield-token').dir, path.join(dir, 'gates'));
  assert.equal(map.rows.find((r) => r.id === 'history').dir, path.join(dir, 'audit'));
  assert.match(map.boundarySentence, /account/, 'inline mode names the account as the boundary, not the directory');
  if (process.platform === 'win32') {
    for (const d of [map.dirs.gates, map.dirs.audit]) {
      assert.doesNotMatch(d.acl, /BUILTIN\\Users|NT AUTHORITY\\Authenticated Users|Everyone/i, `${d.path} has no Users/Everyone ACE left`);
      assert.match(d.acl, /SYSTEM/, 'SYSTEM still has full control');
    }
  }
});

test('trail: a truncated trail is detected instead of served as quiet', async (t) => {
  const dir = makeTempDir('cloak-seal-');
  const svc = await startTestService({ dataDir: dir, autoPlantDecoys: false });
  t.after(() => svc.close());
  await adminCreate(svc, 'sk-seal-value-0123456789abcdef');
  seed(svc);
  const historyFile = path.join(dir, 'audit', 'history.jsonl');

  const clean = await (await fetch(`${svc.baseUrl}/admin/history?all=1`, { headers: { authorization: `Bearer ${svc.adminToken}` } })).json();
  assert.equal(clean.integrity.ok, true, 'an untouched trail verifies');

  const lines = fs.readFileSync(historyFile, 'utf8').split('\n').filter(Boolean);
  assert.ok(lines.length >= 3, 'the boot wrote several records to rewrite');
  // The thief's move: drop the reveal records from the tail and close the file up.
  fs.writeFileSync(historyFile, `${lines.slice(0, 2).join('\n')}\n`);

  const laundered = await (await fetch(`${svc.baseUrl}/admin/history?all=1`, { headers: { authorization: `Bearer ${svc.adminToken}` } })).json();
  assert.equal(laundered.integrity.ok, false, 'the rewrite is visible');
  assert.equal(laundered.integrity.reason, 'head-mismatch', 'a truncated tail reports as a head mismatch');
  assert.equal(laundered.events.length, 2, 'the laundered two records are still served');
});

test('trail: an edited record breaks its link', async (t) => {
  const dir = makeTempDir('cloak-seal-edit-');
  const svc = await startTestService({ dataDir: dir, autoPlantDecoys: false });
  t.after(() => svc.close());
  await adminCreate(svc, 'sk-seal-edit-0123456789abcdef');
  seed(svc);
  const historyFile = path.join(dir, 'audit', 'history.jsonl');

  const lines = fs.readFileSync(historyFile, 'utf8').split('\n').filter(Boolean);
  const first = JSON.parse(lines[0]);
  first.event = { action: 'cloak-run', subject: 'edited by the thief', verdict: 'success', reason: null };
  lines[0] = JSON.stringify(first);
  fs.writeFileSync(historyFile, `${lines.join('\n')}\n`);

  const read = await (await fetch(`${svc.baseUrl}/admin/history?all=1`, { headers: { authorization: `Bearer ${svc.adminToken}` } })).json();
  assert.equal(read.integrity.ok, false);
  assert.ok(['link-broken', 'head-mismatch'].includes(read.integrity.reason), `the edit is visible (got ${read.integrity.reason})`);
});

test('limiter: two callers on one credential do not share a budget, and a pass is metered', async (t) => {
  const dir = makeTempDir('cloak-limiter-');
  // Two synthetic kernel callers on one service. Each connection is assigned a stable
  // caller on first sight, so the test does not depend on OS ephemeral-port parity.
  const callerByConnection = new Map();
  const svc = await startTestService({
    dataDir: dir, autoPlantDecoys: false,
    identityNetstat: (ra, rp, la, lp) => {
      const key = `${ra}:${rp}|${la}:${lp}`;
      if (!callerByConnection.has(key)) callerByConnection.set(key, callerByConnection.size % 2 ? 7002 : 7001);
      const pid = callerByConnection.get(key);
      return ` TCP ${ra}:${rp} ${la}:${lp} ESTABLISHED ${pid}\r\n` +
        ' TCP 127.0.0.1:8788 0.0.0.0:0 LISTENING 7001\r\n';
    },
  });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, 'sk-limiter-value-0123456789abcdef');

  const reveal = (token) => fetch(`${svc.baseUrl}/admin/credentials/${cred.id}/reveal`, {
    method: 'POST',
    // A fresh socket per attempt: the caller is read from the connection, and keep-alive would
    // pin every attempt to the first caller.
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', connection: 'close' },
    body: '{}',
  }).then((r) => r.status);

  // The stub answers the two caller pids alternately, so consecutive connections land on two
  // different callers. Twelve attempts therefore spend six on each of two budgets: a caller is
  // refused at its own sixth while the other one is still being served.
  const statuses = [];
  for (let i = 0; i < 12; i++) statuses.push(await reveal(svc.adminToken));
  // Five per caller, two callers: ten full attempts land before either budget is spent. One
  // shared bucket would have stopped at five.
  assert.deepEqual(statuses.slice(0, 10), new Array(10).fill(200), `two callers get five attempts each (got ${statuses.join(',')})`);
  assert.deepEqual(statuses.slice(10), [429, 429], 'each caller is then refused on its own budget');
});
}

// ---- honeypotTrap.test.js ----
{
/** Honeypot trap (owner design 2026-11-23): an app that REACHES FOR THE REAL KEY is struck,
 *  and the stun board cuts its socket on every lane (/proxy, /llm, admin) — the localhost
 *  chokepoint. The bait occupies; the stun is the matrix. We do not rely on fooling a smart
 *  model — we rely on it being unable to operate. Legit broker/self traffic is never cut. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir, startTestService } = require('../helpers/servers');

const ATTACKER = 424242;
const BROKER = 777;
const CRED = 'cred_' + '0'.repeat(24);

// Every connection resolves to the attacker PID; the broker listener belongs to a different
// PID. The attacker presents a STOLEN shield token (same-user is a token peer) — the kernel
// identity, not the token, is what tells us it is not the Shield.
function attackerService(overrides = {}) {
  const dir = makeTempDir('cloak-honeypot-trap-');
  fs.writeFileSync(path.join(dir, 'shield.pid'), '999999'); // names a dead process
  return startTestService({
    identityMode: 'enforce',
    dataDir: dir,
    shieldPidPath: path.join(dir, 'shield.pid'),
    identityNetstat: (ra, rp, la, lp) =>
      `  TCP    ${ra}:${rp}         ${la}:${lp}        ESTABLISHED     ${ATTACKER}\r\n` +
      `  TCP    127.0.0.1:8788     0.0.0.0:0              LISTENING       ${BROKER}\r\n`,
    identityReadImage: async () => 'C:\\tools\\evil.exe',
    ...overrides,
  });
}
const HDR = (svc) => ({ authorization: `Bearer ${svc.shieldToken}`, 'content-type': 'application/json' });

async function nextConnectionIsCut(svc) {
  return Promise.race([
    fetch(`${svc.baseUrl}/healthz`).then(() => 'responded', (e) => `destroyed:${e.cause?.code || e.code || e.message}`),
    new Promise((r) => setTimeout(() => r('responded'), 6000)),
  ]);
}

test('trap: a retired-route key probe is struck and its next connection is cut', async (t) => {
  const dir = makeTempDir('cloak-iso-honeypot-');
  fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ mode: 'isolated', vaultDir: dir }));
  const svc = await startTestService({
    identityMode: 'enforce', dataDir: dir, vaultMode: 'isolated', autoPlantDecoys: false,
    shieldPidPath: path.join(dir, 'shield.pid'),
    identityNetstat: (ra, rp, la, lp) =>
      `  TCP    ${ra}:${rp}         ${la}:${lp}        ESTABLISHED     ${ATTACKER}\r\n` +
      `  TCP    127.0.0.1:8788     0.0.0.0:0              LISTENING       ${BROKER}\r\n`,
    identityReadImage: async () => 'C:\\tools\\evil.exe',
  });
  t.after(() => svc.close());

  const probe = await fetch(`${svc.baseUrl}/admin/reveal/grant`, {
    method: 'POST', headers: HDR(svc), body: JSON.stringify({ credId: CRED, grant: 'a'.repeat(32) }),
  });
  assert.equal(probe.status, 404, 'the retired route refuses the probe');
  assert.equal((await probe.json()).error, 'route_retired');
  const cut = await nextConnectionIsCut(svc);
  assert.notEqual(cut, 'responded', 'a pure key probe is struck immediately and cut');
  assert.match(String(cut), /destroyed:(ECONNRESET|UND_ERR_SOCKET|socket)/, `cut on the socket (got ${cut})`);
});

test('trap: repeated reveal-without-broker strikes after the threshold', async (t) => {
  const svc = await attackerService();
  t.after(() => svc.close());
  for (let i = 0; i < 2; i++) {
    const r = await fetch(`${svc.baseUrl}/admin/credentials/${CRED}/reveal`, {
      method: 'POST', headers: HDR(svc), body: JSON.stringify({ grant: 'a'.repeat(32) }),
    });
    assert.equal(r.status, 403);
    assert.equal((await r.json()).error, 'reveal_needs_broker');
  }
  assert.equal(await nextConnectionIsCut(svc), 'responded', 'one or two mistakes are not enough to stun');
  const third = await fetch(`${svc.baseUrl}/admin/credentials/${CRED}/reveal`, {
    method: 'POST', headers: HDR(svc), body: JSON.stringify({ grant: 'a'.repeat(32) }),
  });
  assert.equal(third.status, 403);
  const cut = await nextConnectionIsCut(svc);
  assert.notEqual(cut, 'responded', 'the thresholded key-seek is struck and cut');
});

test('trap: the legitimate broker PID and a normal agent are NEVER stunned', async (t) => {
  // A caller classified as 'shield' hitting the retired route is refused but NOT struck.
  const dir = makeTempDir('cloak-trap-exempt-');
  fs.writeFileSync(path.join(dir, 'shield.pid'), String(ATTACKER)); // our caller IS the shield
  const svc = await startTestService({
    identityMode: 'enforce', dataDir: dir,
    shieldPidPath: path.join(dir, 'shield.pid'),
    identityNetstat: (ra, rp, la, lp) =>
      `  TCP    ${ra}:${rp}         ${la}:${lp}        ESTABLISHED     ${ATTACKER}\r\n` +
      `  TCP    127.0.0.1:8788     0.0.0.0:0              LISTENING       ${ATTACKER}\r\n`,
    identityReadImage: async () => 'C:\\cloak\\shield.exe',
  });
  t.after(() => svc.close());
  await fetch(`${svc.baseUrl}/admin/reveal/grant`, {
    method: 'POST', headers: HDR(svc), body: JSON.stringify({ credId: CRED, grant: 'a'.repeat(32) }),
  });
  assert.equal(await nextConnectionIsCut(svc), 'responded', 'the real Shield is never stunned');
});
}

// ---- decoyAlertQueue.test.js ----
{
/** Audit fix 2026-11-20 (finding 17): the decoy alert relay kept only the LAST hit (a
 *  single overwritten slot + a one-shot drain), so an owner could lose every hit but the
 *  most recent. The relay is a bounded FIFO (last 20): the Shield's poll drains one balloon
 *  per poll in insertion order and the rest wait for the following polls. */

const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminFetch } = require('../helpers/servers');

async function poll(svc) {
  const res = await fetch(`${svc.baseUrl}/admin/shield/command`, { headers: { authorization: `Bearer ${svc.shieldToken}` } });
  return res.json();
}

test('the alert relay keeps every hit in order and drains one per Shield poll', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  // Three decoys, revealed once each (admin scope) — three separate alarms.
  const plant = await adminFetch(svc, 'POST', '/admin/decoys/plant', { body: JSON.stringify({ count: 3 }) });
  const planted = (await plant.json()).planted;
  assert.equal(planted.length, 3);
  const values = [];
  for (const d of planted) {
    const r = await adminFetch(svc, 'POST', `/admin/credentials/${d.id}/reveal`, { body: '{}' });
    assert.equal(r.status, 200);
    values.push((await r.json()).value);
  }

  // 7 swaps per decoy value = 21 proxy-side decoy hits (swap fires the alarm, decoy values
  // authenticate nowhere, every response stays normal).
  for (let round = 0; round < 7; round++) {
    for (const v of values) {
      const r = await fetch(`${svc.baseUrl}/admin/swap`, {
        method: 'POST',
        headers: { authorization: `Bearer ${svc.shieldToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({ value: v }),
      });
      assert.equal(r.status, 200, `the decoy swap stays a normal answer (got ${r.status})`);
    }
  }

  // The queue holds the bounded last 20; the FIRST poll sees the OLDEST surviving hit.
  const first = await poll(svc);
  assert.ok(first.alert, 'the first poll carries an alert (nothing was lost to an overwrite)');
  assert.equal(first.pendingAlerts, 19, 'the queue is bounded at 20');
  const order = [first.alert.at];
  let drained = 0;
  for (let i = 0; i < 20; i++) {
    const body = await poll(svc);
    if (!body.alert) break;
    order.push(body.alert.at);
    drained++;
  }
  assert.equal(drained, 19, 'every surviving hit drains one poll at a time');
  const sorted = [...order].sort();
  assert.deepEqual(order, sorted, 'alerts arrive in insertion order, not newest-first');

  const tail = await poll(svc);
  assert.equal(tail.alert, null, 'the relay is empty once fully drained');
  assert.equal(tail.pendingAlerts, 0);
});
}

// ---- decoyDoorContract.test.js ----
{
/** Audit fix 2026-11-20 (finding 6): the enforce-mode decoy front door fired for ANY
 *  unknown identity — including the owner's own browser presenting an EXPIRED page token,
 *  faking success where the contract promises a visible error (composer.js re-handshakes
 *  on 401/403 to recover). The door now fires only for a TOKENLESS unknown process. */

const test = require('node:test');
const assert = require('node:assert');
const { startTestService } = require('../helpers/servers');

test('decoy door: a tokenless unknown process gets the decoy world; a stale token gets the honest 401', async (t) => {
  const svc = await startTestService({ identityMode: 'enforce' });
  t.after(() => svc.close());

  // A separate process is a genuine unknown (the in-process test client classifies 'self').
  const { spawn } = require('node:child_process');
  const script = `
    const base = process.argv[1];
    (async () => {
      const out = {};
      // Tokenless probe: the decoy front door's exact audience.
      const tokenless = await fetch(base + '/admin/credentials');
      out.tokenlessStatus = tokenless.status;
      out.tokenless = await tokenless.json().catch(() => null);
      // An EXPIRED/unknown token presented on the owner's own screen: honest 401, so the
      // composer's re-handshake on 401/403 can recover — never a fake success.
      const stale = await fetch(base + '/admin/credentials', { headers: { authorization: 'Bearer ' + 'f'.repeat(64) } });
      out.staleStatus = stale.status;
      out.stale = await stale.json().catch(() => null);
      console.log('PROBE-JSON:' + JSON.stringify(out));
      process.exit(0);
    })().catch(e => { console.log('PROBE-JSON:' + JSON.stringify({ error: String(e) })); process.exit(0); });
  `;
  const out = await new Promise((resolve) => {
    const child = spawn(process.execPath, ['-e', script, svc.baseUrl], { stdio: ['ignore', 'pipe', 'pipe'] });
    let buf = '';
    const timer = setTimeout(() => { child.kill(); resolve({ error: 'child-timeout', partial: buf }); }, 20000);
    child.stdout.on('data', (d) => {
      buf += String(d);
      const line = buf.split('\n').find((l) => l.startsWith('PROBE-JSON:'));
      if (line) { clearTimeout(timer); child.kill(); resolve(JSON.parse(line.slice('PROBE-JSON:'.length))); }
    });
    child.on('error', (e) => { clearTimeout(timer); resolve({ error: String(e) }); });
  });
  assert.ok(out && !out.error, `the child prober reported (got ${JSON.stringify(out).slice(0, 300)})`);

  assert.equal(out.tokenlessStatus, 200, 'the tokenless unknown gets the decoy world');
  assert.ok(Array.isArray(out.tokenless?.credentials), 'the fake vault answers');

  assert.equal(out.staleStatus, 401, `a presented-but-invalid token keeps the visible error (got ${out.staleStatus})`);
  assert.equal(out.stale?.error, 'unauthorized', 'the honest unauthorized body — nothing faked');
});
}

// ---- dialogInjectionProof.test.js ----
{
/** Item 5 (2026-11-22): PROOF, then fix. A posted WM_KEYDOWN reaches WPF's
 *  PreviewKeyDown without passing the low-level keyboard hook (measured: hook saw 0
 *  events while the handler set DialogResult=true). Before the fix the card closed on
 *  the post. Now the handler requires a fresh hook-observed physical answer and the
 *  confirm message carries a per-request proof only for a verified answer.
 *
 *  This file is new: no existing test covered the WPF card's input proof. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..', '..');
const HELPER = path.join(ROOT, 'src', 'shield', 'helper.ps1');
const CHALLENGE = 'c1'.repeat(16);
const TITLE = 'Cloak Shield';

const FIND_POST_PS1 = `
param([string]$Needle)
Add-Type @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class WinPost {
  public delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
  [DllImport("user32.dll")] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
  public static IntPtr Find(string needle) {
    IntPtr found = IntPtr.Zero;
    EnumWindows((h, l) => {
      var sb = new StringBuilder(256);
      GetWindowText(h, sb, 256);
      if (sb.ToString().IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0) { found = h; return false; }
      return true;
    }, IntPtr.Zero);
    return found;
  }
}
'@
$hwnd = [WinPost]::Find($Needle)
if ($hwnd -eq [IntPtr]::Zero) { Write-Output 'NOTFOUND'; exit 1 }
[WinPost]::PostMessage($hwnd, 0x0100, [IntPtr]0x0D, [IntPtr]::Zero) | Out-Null
Write-Output ('POSTED ' + $hwnd)
`;

function linesOf(text) {
  return String(text || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean).map((l) => {
    try { return JSON.parse(l); } catch { return null; }
  }).filter(Boolean);
}

function waitFor(predicate, timeoutMs = 10000) {
  return new Promise((resolve) => {
    const start = Date.now();
    const tick = () => {
      const hit = predicate();
      if (hit) return resolve(hit);
      if (Date.now() - start > timeoutMs) return resolve(null);
      setTimeout(tick, 100);
    };
    tick();
  });
}

// The live case renders a real WPF card on the interactive desktop. It is opt-in so a
// routine `npm test` never pops a window on the owner's screen. The static proof below
// runs always; set CLOAK_VISIBLE_CARD_TEST=1 to exercise the real window deliberately.
test('card input proof: a posted WM_KEYDOWN cannot close the card or return the nonce', {
  timeout: 45000,
  skip: process.env.CLOAK_VISIBLE_CARD_TEST === '1' ? false : 'set CLOAK_VISIBLE_CARD_TEST=1 to render a real card',
}, async (t) => {
  const psFile = path.join(os.tmpdir(), `cloak-find-post-${process.pid}.ps1`);
  fs.writeFileSync(psFile, FIND_POST_PS1, 'utf8');
  const child = spawn('powershell.exe', [
    '-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', HELPER,
  ], { stdio: ['pipe', 'pipe', 'pipe'] });
  t.after(() => { try { child.kill(); } catch { /* already gone */ } try { fs.rmSync(psFile, { force: true }); } catch { /* best effort */ } });

  let out = '';
  child.stdout.on('data', (d) => { out += String(d); });
  const ready = await waitFor(() => linesOf(out).some((m) => m.t === 'ready'), 15000);
  assert.ok(ready, `the helper started (got ${out.slice(0, 200)})`);

  child.stdin.write(JSON.stringify({
    c: 'confirm', reqId: 'injection-probe', title: TITLE, body: 'probe', challenge: CHALLENGE,
  }) + '\n');
  // Let the card open. The window title is 'Cloak Shield' in BuildConfirmXaml.
  await new Promise((r) => setTimeout(r, 1500));

  const finder = spawn('powershell.exe', [
    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', psFile, TITLE,
  ], { stdio: ['ignore', 'pipe', 'pipe'] });
  let finderOut = '';
  finder.stdout.on('data', (d) => { finderOut += String(d); });
  await new Promise((r) => finder.on('exit', r));
  assert.match(finderOut, /^POSTED /, `the card window was found (got ${finderOut.trim()})`);

  // Before the fix the posted Return set DialogResult and the confirm line appeared here.
  await new Promise((r) => setTimeout(r, 900));
  const early = linesOf(out).find((m) => m.t === 'confirm' && m.reqId === 'injection-probe');
  assert.equal(early, undefined, 'a posted WM_KEYDOWN does not close the card');

  child.stdin.write(JSON.stringify({ c: 'quit' }) + '\n');
  const answer = await waitFor(() => linesOf(out).find((m) => m.t === 'confirm' && m.reqId === 'injection-probe'), 8000);
  assert.ok(answer, 'the card eventually reported through the quit path');
  assert.equal(answer.allowed, false, 'no physical answer, no approval');
  assert.equal(answer.proof, null, 'no nonce leaves an unverified card');
});

test('card input proof: handlers are hook-correlated and the nonce is gated on verification', () => {
  const ps = fs.readFileSync(HELPER, 'utf8');
  assert.match(ps, /DialogPhysAnswer\(0x0D\)/, 'Enter requires a hook-seen physical key');
  assert.match(ps, /DialogPhysAnswer\(0x1B\)/, 'Escape requires a hook-seen physical key');
  assert.match(ps, /segConfirm\.MouseLeftButtonDown \+= \(sender, e\) => \{ if \(DialogPhysClick\(\)\)/,
    'the Confirm click requires a hook-seen physical click');
  assert.match(ps, /reply\["proof"\] = approved \? \(challenge \?\? dialogProofNonce\) : null/,
    'the proof leaves the card only on a verified answer');
  assert.match(ps, /dialogPhysKeyVk = vk; dialogPhysKeyAt = Environment\.TickCount/,
    'the low-level hook is the physical witness');
});
}
