'use strict';

const path = require('node:path');
const { EventEmitter } = require('node:events');
const { spawn } = require('node:child_process');
const { resolveTrayRuntime } = require('../cloak-core/psRuntime');

const HELPER_PATH = path.join(__dirname, 'helper.ps1');

// P2 audit: stderr used to grow for the helper's whole lifetime. exit diagnostics only need
// the tail, so keep the last cap bytes.
function makeStderrRing(cap = 64 * 1024) {
  let buf = '';
  return {
    push(d) { buf = (buf + d).slice(-cap); },
    tail(n) { return buf.slice(-n); },
    get length() { return buf.length; },
  };
}

class HelperProcess extends EventEmitter {
  constructor({ maxChars, blockKeyCards = false } = {}) {
    super();
    // isolated mode: the owner helper must never get a card carrying a challenge.
    this.blockKeyCards = !!blockKeyCards;
    const args = ['-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', HELPER_PATH];
    if (maxChars) args.push('-MaxChars', String(maxChars));
    // pwsh 7+ when the compile probe passes, else the inboxed 5.1.
    const { exe, version, probed } = resolveTrayRuntime();
    this.psRuntime = version;
    if (probed) console.error(`[psRuntime] tray helper runtime: ${exe} (${version}${version === 'winps' ? ' — this pwsh cannot compile the WinForms tray stack' : ''})`);
    this.child = spawn(exe, args, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    this.alive = true;
    let buf = '';
    this.child.stdout.setEncoding('utf8');
    this.child.stdout.on('data', (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).trim();
        buf = buf.slice(i + 1);
        if (!line) continue;
        try { this.emit('message', JSON.parse(line)); } catch { /* ignore a malformed line */ }
      }
    });
    const err = makeStderrRing();
    this.child.stderr.on('data', (d) => { err.push(d); });
    this.child.stdin.on('error', () => { /* helper exited; 'exit' reports it */ });
    this.child.on('error', (e) => { this.alive = false; this.emit('exit', { code: null, error: e.message }); });
    this.child.on('exit', (code) => { this.alive = false; this.emit('exit', { code, stderr: err.tail(400) }); });
  }

  send(obj) {
    if (this.blockKeyCards && obj && obj.c === 'confirm' && typeof obj.challenge === 'string') return false;
    if (!this.alive) return false;
    try { this.child.stdin.write(JSON.stringify(obj) + '\n'); return true; } catch { return false; }
  }

  kill() {
    this.alive = false;
    try { this.child.kill(); } catch { /* already gone */ }
  }
}

module.exports = { HelperProcess, makeStderrRing };
