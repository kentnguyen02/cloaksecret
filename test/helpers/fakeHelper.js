'use strict';

/**
 * In-memory stand-in for the Windows helper, speaking the same protocol. It models the parts of
 * the real clipboard the controller depends on: a sequence number, an "excluded from history"
 * flag, a history list (what Win+V would capture), and the stale-write check.
 */

const { EventEmitter } = require('node:events');

class FakeHelper extends EventEmitter {
  constructor() {
    super();
    this.seq = 0;
    this.clipboard = '';
    this.excluded = false;
    this.history = [];   // texts Win+V would have recorded
    this.sent = [];      // every command received from the controller
    this.toasts = [];
    this.state = null;
    this.menu = null;
    this.failSets = false;
    this.failPasteLock = false;  // simulate WH_KEYBOARD_LL install failure
    this.pasteLock = 'off';      // 'off' | 'on'
    this.installedLocks = 0;
    this.alive = true;
  }

  /**
   * The user (or any app) copies text. Emits the same event the real helper would.
   * `physCopyMs` mimics the real helper's physical-Ctrl+C stamp (ms since the last proven-
   * physical copy; default -1 = no fresh stamp, so a rewind cannot fire).
   */
  copy(text, { big = false, physCopyMs = -1 } = {}) {
    this.seq++;
    this.clipboard = text;
    this.excluded = false;
    this.history.push(text);
    this.emit('message', { t: 'clip', seq: this.seq, text: big ? '' : text, ...(big ? { big: text.length } : {}), pc: physCopyMs });
    return this.seq;
  }

  /** The user presses Ctrl+V (PHYSICAL). Design b: it passes even while the lock is on. */
  pasteAttempt() {
    return true;
  }

  /** A machine presses Ctrl+V (INJECTED keystroke). Always swallowed while the lock is on. */
  injectedPasteAttempt() {
    return this.pasteLock === 'off';
  }

  /** Simulate the helper being unable to open the clipboard. */
  copyUnreadable() { this.seq++; this.emit('message', { t: 'clipfail' }); }

  send(cmd) {
    this.sent.push(cmd);
    switch (cmd.c) {
      case 'set': {
        if (this.failSets) { setImmediate(() => this.emit('message', { t: 'set', reqId: cmd.reqId, ok: false, reason: 'ClipboardBusy' })); return true; }
        if (cmd.ifSeq !== null && cmd.ifSeq !== undefined && cmd.ifSeq >= 0 && cmd.ifSeq !== this.seq) {
          setImmediate(() => this.emit('message', { t: 'set', reqId: cmd.reqId, ok: false, reason: 'stale' }));
          return true;
        }
        this.seq++;
        this.clipboard = cmd.text;
        this.excluded = !!cmd.exclude;
        if (!cmd.exclude) this.history.push(cmd.text); // history records anything not opted out
        const seq = this.seq;
        setImmediate(() => this.emit('message', { t: 'set', reqId: cmd.reqId, ok: true, seq }));
        return true;
      }
      case 'pasteLock': {
        if (cmd.mode === 'on') {
          if (this.failPasteLock) { setImmediate(() => this.emit('message', { t: 'pasteLock', ok: false, reason: 'hook-install-failed' })); return true; }
          this.pasteLock = 'on'; this.installedLocks++;
          setImmediate(() => this.emit('message', { t: 'pasteLock', ok: true, mode: 'on' })); return true;
        }
        this.pasteLock = 'off';
        setImmediate(() => this.emit('message', { t: 'pasteLock', ok: true, mode: 'off' }));
        return true;
      }
      case 'clear': {
        // Mirror helper.ps1's audited clear: refuse a missing/negative seq, and ALWAYS
        // reply with the outcome — the controller verifies the clear through this reply
        // (a silent fake would leave _sendClear waiting out its unref'd timeout).
        const reqId = Number(cmd.reqId || 0);
        const only = Number(cmd.onlyIfSeq ?? -1);
        if (!(only >= 0)) {
          setImmediate(() => this.emit('message', { t: 'clear', reqId, ok: false, reason: 'needs-onlyIfSeq' }));
          return true;
        }
        if (only !== this.seq) {
          setImmediate(() => this.emit('message', { t: 'clear', reqId, ok: false, reason: 'stale' }));
          return true;
        }
        this.seq++; this.clipboard = '';
        setImmediate(() => this.emit('message', { t: 'clear', reqId, ok: true, seq: this.seq }));
        return true;
      }
      case 'toast': this.toasts.push(cmd); return true;
      case 'state': this.state = cmd; return true;
      case 'menu': this.menu = cmd; return true;
      default: return true;
    }
  }

  /** User picks a tray menu item. */
  pick(item, arg) { this.emit('message', { t: 'menu', item, ...(arg !== undefined ? { arg } : {}) }); }

  die(code = 1) { this.alive = false; this.emit('exit', { code }); }
  kill() { this.alive = false; }

  /** Wait until pending async work (setImmediate replies, promises) has drained. */
  async settle() { for (let i = 0; i < 5; i++) await new Promise(r => setImmediate(r)); }
}

module.exports = { FakeHelper };
