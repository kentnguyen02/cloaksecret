'use strict';

// http client for user-session components (Shield, MCP) when the vault is isolated: same surface as the
// direct-vault classes so callers switch transparently. each component authenticates with its OWN token
// (shield-token.json / mcp-token.json, DPAPI-wrapped in its data dir). tokens never travel through harness configs or task XML.

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const net = require('node:net');
const { resolvePowerShell } = require('./psRuntime');

const TOKEN_FILES = { shield: 'shield-token.json', mcp: 'mcp-token.json' };

// the only service URLs a token-bearing client may dial: loopback http(s).
function validLoopbackServiceUrl(u) {
  let parsed;
  try { parsed = new URL(String(u)); } catch { return null; }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return (host === '127.0.0.1' || host === 'localhost') ? parsed : null;
}

// component tokens come from the DPAPI-wrapped file ONLY. env overrides are gone: the environment
// survives into child processes, crash dumps and `set` listings. tests inject via the constructor.
function loadComponentToken(dataDir, kind) {
  const file = TOKEN_FILES[kind];
  if (!file) return null;
  // F08-2 (audit 2026-11-28): tokens live in <dataDir>/gates, older installs kept them in the root.
  // read the newest location first so nothing has to be migrated by hand.
  const baseDir = dataDir || path.join(os.homedir(), '.cloak-mvp');
  const candidates = [path.join(baseDir, 'gates', file), path.join(baseDir, file)];
  const p = candidates.find((c) => { try { return fs.existsSync(c); } catch { return false; } });
  if (!p) return null;
  const stored = JSON.parse(fs.readFileSync(p, 'utf8'));
  if (stored.format === 'dpapi-v1') {
    const { execFileSync } = require('node:child_process');
    const script = `
$input_b64 = [Console]::In.ReadToEnd().Trim()
$bytes = [Convert]::FromBase64String($input_b64)
Add-Type -AssemblyName System.Security | Out-Null
$u = [System.Text.Encoding]::UTF8.GetString([System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser))
[Console]::Out.Write($u)`;
    const out = execFileSync(resolvePowerShell().exe, ['-NoProfile', '-NonInteractive', '-EncodedCommand',
      Buffer.from(script, 'utf16le').toString('base64')], { input: stored.payload, encoding: 'utf8', timeout: 20000, windowsHide: true });
    return out.trim();
  }
  if (stored.format === 'plain-fallback') return stored.token;
  return null;
}

class VaultClient {
  constructor({ serviceUrl = null, token = null, kind = 'shield', dataDir = null } = {}) {
    let url = serviceUrl;
    if (!url) {
      const marker = dataDir
        ? path.join(dataDir, 'mode.json')
        : path.join(os.homedir(), '.cloak-mvp', 'mode.json');
      if (fs.existsSync(marker)) {
        url = JSON.parse(fs.readFileSync(marker, 'utf8')).serviceUrl;
      }
    }
    if (!url) url = 'http://127.0.0.1:8787';
    // the URL is a loopback deployment property, never an arbitrary destination: this client carries the
    // component token, so a non-loopback host would hand it (and every reveal answer) to its owner (audit 2026-11-20).
    const parsed = validLoopbackServiceUrl(url);
    if (!parsed) throw new Error(`invalid-service-url: ${String(url).slice(0, 120)} (http/https to 127.0.0.1 or localhost only)`);
    this.serviceUrl = url.replace(/\/+$/, '');
    this.kind = kind;
    this.token = token || loadComponentToken(dataDir, kind);
    if (!this.token) throw new Error(`${kind}-token-unavailable`);
    this.dataDir = dataDir || path.join(os.homedir(), '.cloak-mvp');
    // pipe transport: calls ride the DACL-gated pipe, so the token
    // never crosses in a TCP header. HTTP stays the fallback.
    this.pipeName = null;
    this._pipeSock = null;
    this._pipeConnecting = null;
    this._pipeSeq = 0;
    this._pipePending = new Map();
    this._probeSock = null;
    this._probePort = null;
    this._probeReady = null;
  }

  // F06-1 (audit 2026-11-28): the pipe must prove the PROCESS, not the account. the client holds one idle
  // loopback connection and names its local port in the hello; the service asks the kernel which pid owns
  // that port. the socket is unref'd and must stay open while the lane is in use.
  pipePeerProof(fresh = true) {
    const live = !fresh && !!(this._probeReady && this._probeSock && !this._probeSock.destroyed
      && (this._probeSock.readyState === 'open' || this._probeSock.readyState === 'opening'));
    if (live) return this._probeReady;
    if (this._probeSock) { try { this._probeSock.destroy(); } catch {} }
    this._probeSock = null;
    this._probeReady = null;
    this._probePort = null;
    if (process.platform !== 'win32') { this._probeReady = Promise.resolve(null); return this._probeReady; }
    let url = null;
    try { url = validLoopbackServiceUrl(this.serviceUrl); } catch { url = null; }
    if (!url) { this._probeReady = Promise.resolve(null); return this._probeReady; }
    const sock = net.connect({ host: url.hostname, port: Number(url.port) || 80 });
    this._probeSock = sock;
    sock.unref?.();
    const forget = () => {
      if (this._probeSock !== sock) return;
      this._probeSock = null;
      this._probeReady = null;
      this._probePort = null;
    };
    this._probeReady = new Promise((resolve) => {
      let settled = false;
      const done = (v) => {
        if (settled) return;
        settled = true;
        clearTimeout(deadline);
        this._probePort = v ? sock.localPort : null;
        if (!v) {
          forget();
          try { sock.destroy(); } catch {}
        }
        resolve(v ? { pid: process.pid, port: sock.localPort } : null);
      };
      const deadline = setTimeout(() => done(null), 2000);
      deadline.unref?.();
      sock.once('connect', () => done(true));
      sock.once('error', () => done(null));
      sock.once('close', forget);
      sock.once('end', forget);
    });
    return this._probeReady;
  }

  /** Protection core step 3: switch this client's calls to the secret pipe. */
  setPipe(pipeName) {
    // local-only (audit 2026-11-23): the hello carries the component token, and a UNC pipe path is a
    // REMOTE SMB pipe. anything but a plain local pipe name is refused, the HTTP lane stays.
    if (typeof pipeName !== 'string' || !/^\\\\\.\\pipe\\[A-Za-z0-9._-]{1,120}$/.test(pipeName)) {
      return false;
    }
    if (this.pipeName === pipeName) return true;
    this.pipeName = pipeName;
    this._closePipe();
    // start the process proof now: the hello must carry it.
    this.pipePeerProof();
    return true;
  }

  _closePipe() {
    if (this._pipeSock) { try { this._pipeSock.end(); } catch {} this._pipeSock = null; }
    for (const pending of this._pipePending.values()) pending.reject(new Error('pipe-closed'));
    this._pipePending.clear();
  }

  // one dial at a time (audit 2026-11-20): concurrent callers share one in-flight connect, otherwise
  // the second socket overwrites _pipeSock and the first is orphaned forever.
  _ensurePipe() {
    if (this._pipeConnecting) return this._pipeConnecting;
    if (this._pipeSock) return Promise.resolve(this._pipeSock);
    this._pipeConnecting = new Promise((resolve, reject) => {
      const target = this.pipeName.startsWith('\\\\')
        ? this.pipeName
        : `\\\\.\\pipe\\${this.pipeName}`;
      const sock = net.connect(target);
      let buf = '';
      let settled = false;
      let helloTimer = null;
      const settle = (ok, v) => {
        if (settled) return;
        settled = true;
        if (helloTimer) clearTimeout(helloTimer);
        this._pipeConnecting = null;
        if (ok) resolve(v); else reject(v);
      };
      const killPending = (why) => {
        for (const pending of this._pipePending.values()) pending.reject(why);
        this._pipePending.clear();
      };
      sock.on('connect', () => {
        this._pipeSock = sock;
        const send = (proof) => {
          try {
            const hello = { token: this.token };
            if (proof) { hello.pid = proof.pid; hello.port = proof.port; }
            sock.write(JSON.stringify({ hello }) + '\n');
          } catch (e) {
            this._pipeSock = null;
            settle(false, e);
            return;
          }
          // do NOT resolve on write: the service answers ready:true only after it accepts the hello.
        };
        helloTimer = setTimeout(() => {
          settle(false, new Error('pipe-hello-timeout'));
          this._closePipe();
        }, 5000);
        helloTimer.unref?.();
        // the proof must describe THIS hello, so it is spelled out: a dropped socket still reads 'open' and
        // the kernel answers "no owner" (TIME_WAIT, pid 0). retry the dial once, then send with no proof.
        const proveThenSend = async (attemptsLeft) => {
          const proof = await Promise.resolve(this.pipePeerProof(true)).catch(() => null);
          if (proof || attemptsLeft <= 1) { send(proof); return; }
          await proveThenSend(attemptsLeft - 1);
        };
        proveThenSend(2);
      });
      sock.on('data', (d) => {
        buf += String(d);
        let idx;
        while ((idx = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, idx);
          buf = buf.slice(idx + 1);
          if (!line.trim()) continue;
          let parsed;
          try { parsed = JSON.parse(line); } catch { continue; }
          if (parsed.ready === true) { settle(true, sock); continue; }
          if (parsed.error && parsed.id === undefined) {
            // hello refusal: every pending call and the connect promise fail with the same reason, so the log
            // can tell a bad token from a kernel pid mismatch.
            const reason = typeof parsed.reason === 'string' && parsed.reason ? `:${parsed.reason}` : '';
            const refusal = new Error(`pipe-${String(parsed.error)}${reason}`);
            refusal.body = parsed;
            killPending(refusal);
            settle(false, refusal);
            this._closePipe();
            return;
          }
          const pending = this._pipePending.get(parsed.id);
          if (!pending) continue;
          clearTimeout(pending.timer);
          this._pipePending.delete(parsed.id);
          if (parsed.error) {
            const e2 = new Error(`${parsed.error}:${pending.p}`);
            e2.body = parsed;
            pending.reject(e2);
          } else {
            // same convention as the TCP path: a non-2xx answer REJECTS, never resolves an error body.
            const status = parsed.result.status || 200;
            if (status >= 400) {
              const e2 = new Error(`vault-api-${status}:${parsed.result.body?.error || 'unknown'}`);
              e2.status = status;
              e2.body = parsed.result.body;
              pending.reject(e2);
            } else {
              pending.resolve(parsed.result.body);
            }
          }
        }
      });
      sock.on('error', (e) => {
        if (this._pipeSock === sock) {
          this._pipeSock = null;
          killPending(new Error(`pipe-error:${e.code || e.message}`));
        }
        settle(false, e);
      });
      sock.on('close', () => {
        if (this._pipeSock === sock) {
          this._pipeSock = null;
          killPending(new Error('pipe-closed'));
        }
        settle(false, new Error('pipe-closed'));
      });
    });
    this._pipeConnecting.catch(() => {});
    return this._pipeConnecting;
  }

  _pipeRequest(method, p, body = null) {
    return this._ensurePipe().then((sock) => new Promise((resolve, reject) => {
      const id = ++this._pipeSeq;
      const entry = { resolve, reject, p };
      entry.timer = setTimeout(() => { if (this._pipePending.delete(id)) entry.reject(new Error(`pipe-timeout:${p}`)); }, 15000);
      this._pipePending.set(id, entry);
      sock.write(JSON.stringify({ id, method, url: p, body: body ? JSON.stringify(body) : null }) + '\n');
    }));
  }

  async request(method, p, body = null, opts = null) {
    // security-v2: viaTcp forces HTTP for one call so the service can
    // kernel-verify the minting process (a pipe connection exposes no client pid). no key material rides it.
    if (this.pipeName && !(opts && opts.viaTcp)) return this._pipeRequest(method, p, body);
    const res = await fetch(`${this.serviceUrl}${p}`, {
      method,
      headers: {
        authorization: `Bearer ${this.token}`,
        ...(body ? { 'content-type': 'application/json' } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(15000),
    });
    const data = await res.json().catch(() => null);
    if (!res.ok) {
      const err = new Error(`vault-api-${res.status}:${data?.error || 'unknown'}`);
      err.status = res.status;
      err.body = data;
      throw err;
    }
    return data;
  }

  async swap(value, provider) {
    const r = await this.swapFull(value, provider);
    return r.reference;
  }

  // full swap response: {reference, created, id, provider, routing, upstreamHost?, note?}. upstreamUrl is
  // the owner's clipboard-derived vendor base URL, bound to the credential at cloak time.
  async swapFull(value, provider, upstreamUrl = null) {
    return this.request('POST', '/admin/swap', { value, provider, upstreamUrl });
  }

  async scrub(text) {
    const r = await this.request('POST', '/admin/scrub', { text });
    return { text: r.text, replacements: r.replacements };
  }

  async recent(limit = 12) {
    const r = await this.request('GET', '/admin/credentials');
    return (r.credentials || [])
      .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
      .slice(0, limit);
  }
}

module.exports = { VaultClient, loadComponentToken };
