'use strict';

// redacting logger. registered values, key-shaped tokens and authorization headers never reach the
// file; credential-bearing json keys are dropped whole, and a locked log file never stops a write.
// the logger is the only place log lines are produced, so tests assert on its output.

const { maskKeyShapes } = require('./detector');

const LOG_MAX_BYTES = 256 * 1024;      // F07-7: one rollover generation for the Shield's log
const SECRET_NAME_KEYS = new Set(['value', 'secret', 'key', 'apikey', 'api_key', 'password', 'token', 'authorization', 'credential']);

class Redactor {
  // F02-3 (audit 2026-11-28): ON by default, because registration lands after the store write, so a
  // redactor that only knew registered values logged the first sight of a key in full.
  constructor({ maskKeyShapes = true } = {}) {
    this.secrets = new Map(); // value -> credentialId (for markers)
    this.maskKeyShapes = maskKeyShapes;
  }

  register(value, credentialId) {
    if (typeof value === 'string' && value.length > 0) this.secrets.set(value, credentialId || 'unknown');
  }

  unregister(value) {
    this.secrets.delete(value);
  }

  // F02-5: a JS string cannot be overwritten, so this releases the references and nothing more.
  // store.zeroize is the part that actually wipes bytes.
  clear() {
    this.secrets.clear();
  }

  redactString(s) {
    let out = String(s);
    for (const [value, id] of this.secrets) {
      if (out.includes(value)) {
        out = out.split(value).join(`[REDACTED:credential:${String(id).slice(0, 8)}]`);
      }
    }
    if (this.maskKeyShapes) out = maskKeyShapes(out);
    out = out.replace(/([Bb]earer\s+)[A-Za-z0-9._~+/=-]{8,}/g, '$1[REDACTED:bearer]');
    out = out.replace(/([Aa]uthorization["']?\s*[:=]\s*["']?)[^\s"',}]{8,}/g, '$1[REDACTED:auth]');
    return out;
  }

  redactValue(v, depth = 0) {
    if (depth > 6) return '[depth-limit]';
    if (typeof v === 'string') return this.redactString(v);
    if (v === null || typeof v !== 'object') return v;
    if (Array.isArray(v)) return v.map(x => this.redactValue(x, depth + 1));
    const out = {};
    for (const [k, val] of Object.entries(v)) {
      if (SECRET_NAME_KEYS.has(String(k).toLowerCase())) { out[k] = '[REDACTED]'; continue; }
      out[k] = this.redactValue(val, depth + 1);
    }
    return out;
  }
}

class SafeLogger {
  constructor(redactor, { filePath, console: echo = true } = {}) {
    this.redactor = redactor;
    this.filePath = filePath || null;
    this.echo = echo;
    this.fs = require('node:fs');
    this.path = require('node:path');
    if (filePath) {
      this.fs.mkdirSync(this.path.dirname(filePath), { recursive: true });
      this.writeLine({ t: new Date().toISOString(), event: 'session-start' });
    }
  }

  writeLine(obj) {
    const line = JSON.stringify(this.redactor.redactValue(obj));
    if (this.filePath) {
      try {
        // F07-7 (audit 2026-11-28): one rollover generation, a stat per write and a rename past the cap.
        if (this._logBytes === undefined) {
          try { this._logBytes = this.fs.statSync(this.filePath).size; } catch { this._logBytes = 0; }
        }
        if (this._logBytes > LOG_MAX_BYTES) {
          try {
            this.fs.renameSync(this.filePath, `${this.filePath}.old`);
          } catch { /* a locked file keeps growing; the next write retries */ }
          this._logBytes = 0;
        }
        this.fs.appendFileSync(this.filePath, line + '\n');
        this._logBytes += Buffer.byteLength(line) + 1;
      } catch { /* never crash on log failure */ }
    }
    if (this.echo) console.log(line);
  }

  event(event, fields = {}) {
    this.writeLine({ t: new Date().toISOString(), event, ...fields });
  }

  security(event, fields = {}) {
    this.writeLine({ t: new Date().toISOString(), event: `security:${event}`, ...fields });
  }
}

module.exports = { Redactor, SafeLogger };
