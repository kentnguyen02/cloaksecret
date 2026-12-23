'use strict';

/**
 * Owner happy-path proof for the SYSTEM confirm card (opt-in, interactive).
 *
 * The automated suite proves the ATTACK boundary with a mocked card launcher; it never
 * exercised the owner's real physical press through the cross-session card - which is the
 * path that regressed and blocked the owner. This harness renders the REAL helper.ps1 card
 * in -SystemCard mode and waits for a human click, then records whether the approval reports
 * over the attest pipe. It is the "your click works" half of the acceptance gate.
 *
 * Run:  node scripts/reveal-card-proof.js
 * A "Confirm key reveal" card appears on the interactive desktop. Click Confirm (or press
 * Enter). The harness prints PASS when the card reports granted:true with the matching
 * one-time secret, FAIL if the card closes without an approval (input starved again).
 *
 * Scope note: this exercises the card's INPUT HANDLING (the regression) in the current
 * session. The SYSTEM-integrity + SYSTEM-only pipe DACL boundary is proven separately by the
 * automated attack tests (mintKernelPeer / dialogInjectionProof) and holds in the real SYSTEM
 * deployment. A physical press cannot be automated - UIPI blocks synthetic input by design.
 */

const net = require('node:net');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { resolvePowerShell } = require('../src/cloak-core/psRuntime');

const ROOT = path.join(__dirname, '..');
const HELPER = path.join(ROOT, 'src', 'shield', 'helper.ps1');
const SECRET = crypto.randomBytes(16).toString('hex');
const CRED = 'cred_' + crypto.randomBytes(12).toString('hex');
const PIPE = '\\\\.\\pipe\\cloak-proof-' + crypto.randomBytes(6).toString('hex');
const WAIT_MS = 120000;

function main() {
  const { exe } = resolvePowerShell();
  let verdict = null;
  let cardOut = '';
  let settled = false;

  const server = net.createServer((sock) => {
    let buf = '';
    sock.on('data', (d) => {
      buf += String(d);
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        let msg; try { msg = JSON.parse(line); } catch { continue; }
        if (msg && msg.secret === SECRET && typeof msg.granted === 'boolean') verdict = msg;
      }
    });
    sock.on('error', () => {});
  });

  const finish = (code, label, detail) => {
    if (settled) return; settled = true;
    clearTimeout(timer);
    try { server.close(); } catch {}
    try { child.kill(); } catch {}
    console.log('\n================ SYSTEM CARD PROOF ================');
    console.log(label);
    if (detail) console.log(detail);
    console.log('===================================================');
    process.exit(code);
  };

  server.on('error', (e) => finish(1, 'FAIL: attest pipe listener error', String(e && e.message || e)));
  server.listen(PIPE, () => {
    console.log('Rendering the SYSTEM-mode confirm card on your desktop...');
    console.log('>>> Click CONFIRM on the card (or press Enter). You have 120 seconds. <<<');
  });

  const child = spawn(exe, [
    '-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', HELPER,
    '-SystemCard', '-CardSecret', SECRET, '-CardCredId', CRED,
    '-AttestPipe', PIPE, '-CardTheme', 'dark',
  ], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: false });
  child.stdout.on('data', (d) => { cardOut += String(d); });
  child.stderr.on('data', (d) => { cardOut += String(d); });
  child.on('error', (e) => finish(1, 'FAIL: could not spawn the card helper', String(e && e.message || e)));
  child.on('exit', () => {
    // Give the pipe write a moment to land after the card process exits.
    setTimeout(() => {
      if (verdict && verdict.granted === true) {
        finish(0, 'PASS: a physical press was accepted and reported over the attest pipe',
          `credId=${CRED}\nsecret matched=true\ngranted=true\nThe card input path works.`);
      } else {
        finish(1, 'FAIL: the card closed WITHOUT reporting an approval',
          `verdict=${JSON.stringify(verdict)}\nhelper output:\n${cardOut.slice(-1500)}`);
      }
    }, 400);
  });

  const timer = setTimeout(() => {
    if (verdict && verdict.granted === true) {
      finish(0, 'PASS: a physical press was accepted and reported over the attest pipe',
        `credId=${CRED}\nsecret matched=true\ngranted=true`);
    } else {
      finish(1, 'FAIL: timed out waiting for a physical approval',
        `verdict=${JSON.stringify(verdict)}\nhelper output:\n${cardOut.slice(-1500)}`);
    }
  }, WAIT_MS);
}

main();
