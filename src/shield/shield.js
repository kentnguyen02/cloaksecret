'use strict';

// shield controller: the decisions. the windows helper only watches and writes the clipboard.
// helper -> ctl: ready, clip{seq,text}, clipfail, set{reqId,ok,seq,reason}, menu{item,arg}, err{msg}
// ctl -> helper: set{reqId,text,exclude,ifSeq}, clear{onlyIfSeq}, state, menu, toast, quit
// fail closed: a key that cannot be vaulted blocks the clipboard, never stays raw. no secret
// leaves here, the only plaintext exit is the owner's undo (history and cloud sync excluded).

const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { analyzeClipboard, applySwaps } = require('./analyze');
const { isReference } = require('../cloak-core/reference');
const { scrubText } = require('../cloak-core/scrubber');
const { extractVendorEndpoint, pickRecentEndpoint } = require('./wireFlow');
const { loadArmState, saveArmState, loadPauseState, savePauseState } = require('./armState');
const { probeUpdate } = require('../cloak-core/updateStatus');

const UPDATE_CHECK_TTL_MS = 15000;

function updateKeyOf(u) {
  return `${!!u.staged}|${u.version || ''}`;
}

/* Queue and verify the update through Shield. */
function launchServiceUpdate(repoRoot) {
  const script = path.join(repoRoot, 'scripts', 'restart-shield.ps1');
  const exe = process.env.SystemRoot
    ? path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
    : 'powershell.exe';
  const failureLog = path.join(process.env.USERPROFILE || os.homedir(), '.cloak-mvp', 'update-launcher.log');
  const persistFailure = (result) => {
    try {
      fs.appendFileSync(failureLog,
        `\n[${new Date().toISOString()}] exit=${result.code} error=${result.error || ''}\n${result.output || ''}\n`);
    } catch { /* best effort */ }
  };
  return new Promise((resolve) => {
    let out = '';
    const keep = (d) => { out = (out + String(d)).slice(-8000); };
    const child = spawn(exe, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', script, '-UpdateService'],
      { windowsHide: true });
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', keep);
    child.stderr.on('data', keep);
    child.on('error', (e) => { const r = { ok: false, code: null, error: String(e.message || e), output: out }; persistFailure(r); resolve(r); });
    child.on('close', (code) => { const r = { ok: code === 0, code, output: out }; if (!r.ok) persistFailure(r); resolve(r); });
  });
}

const BLOCK_NOTICE = '[CredLoop Shield could not store this API key, so it removed it from the clipboard. The key itself was not deleted. Fix the CredLoop connection, then copy it again.]';

// T3 rewind proof (owner design 2026-11-15): a pass-through needs a proven-physical re-copy,
// the helper stamps only a real Ctrl+C. otherwise a script could rewind and read the raw.
const PHYS_COPY_WINDOW_MS = 2000;

class Shield {
  constructor({ helper, vault, logger, options = {}, dataDir = null }) {
    this.helper = helper;
    this.vault = vault;
    this.logger = logger;
    // isolated mode: the owner helper never gets a key-granting card, whoever calls it.
    if (helper && vault && vault.mode === 'isolated') helper.blockKeyCards = true;
    this.dataDir = dataDir;
    // T3 (owner plan 2026-11-15): 10 min, the misfire shows at the paste, not the copy.
    this.undoTtlMs = options.undoTtlMs ?? 10 * 60 * 1000;
    this.rawClearMs = options.rawClearMs ?? 15000;
    this.maxScan = options.maxScan;
    this.now = options.now || Date.now;
    this.mode = 'on'; // 'on' | 'on'; an honest icon state, not a second switch (2026-11-30)
    // tray pause: a lower switch than the dashboard's `armed`. it stops
    // clipboard work only, so the dashboard stays on while paused. persisted, so a pause cannot
    // silently flip back to protecting on the next boot.
    this.paused = false;
    this._reportedPaused = false; // last pause value told to the service (its own default: not paused)
    this.undo = null; // { text, expiresAt }
    this.pending = new Map(); // reqId -> callback
    this.nextReq = 1;
    this.timers = new Set();
    this._confirmWaiters = new Map();
    // P2 audit (toast spam): identical balloons collapse for 30 s, like _onUnreadable's guard.
    this._toastStamps = new Map();
    this.toastDebounceMs = options.toastDebounceMs ?? 30000;
    // P2 audit (junk mints): distinct mints get a rolling 60 s budget, then the copy is blocked.
    this.mintStamps = [];
    this.maxMintsPerMin = options.maxMintsPerMin ?? 10;
    this.pendingClears = new Map(); // reqId -> callback
    // P1 audit (binding): one bind dialog at a time; a denied host never re-asks this session.
    this._bindDialogBusy = false;
    this._deniedBindHosts = new Set();
    this.brokerDown = false;
    // A9 (audit 2026-11-28): the port the service bound, learned from the poll, not a literal 8787.
    this.dashPort = null;
    // per-credential in-flight set (audit 2026-11-23): one card per credential, not one per process.
    this._brokerConfirmInFlight = new Set();
    this.brokerBodyCap = options.brokerBodyCapBytes ?? 1024 * 1024;
    // M18 (audit 2026-11-10): one timer slot each, a newer swap cancels and re-arms the slot.
    this._undoTimer = null;
    this._clearTimer = null;
    this._lockTicker = null; // 1 s repaint of the tray countdown while a raw value is exposed
    this._clipChain = null; // clipboard events serialize through this promise chain
    this.stats = { swapped: 0, keys: 0, warned: 0, blocked: 0, ignored: 0, unreadable: 0 };
    this.lastWarnAt = 0;
    // exposure lock: while a raw value sits on the clipboard, ctrl+v is swallowed for 15 s.
    this.lockActive = false;
    this.lockSeq = null;
    this.lockStartedAt = 0;
    this.recentEndpoints = [];
    // key-first pairing: the just-swapped raw value in memory only, ttl-bounded, never logged.
    this.pendingPair = null;
    this.pairTtlMs = options.pairTtlMs ?? 10 * 60 * 1000;
    // owner arm switch: armed = key-swap active, disarmed = pass every copy through untouched,
    // shield keeps running. persisted in shield-arm.json, default armed, options.armed wins.
    this.dataDirArm = dataDir;
    this.options = options; // kept for _startCommandPoll's injectable command client
    this.armed = options.armed !== undefined
      ? !!options.armed
      : (dataDir ? loadArmState(dataDir) : true);
    this.paused = options.paused !== undefined
      ? !!options.paused
      : (dataDir ? loadPauseState(dataDir) : false);
    // arm command channel (build contract §4): poll GET /admin/shield/command every 750 ms,
    // apply through setArmed(), ack. never touches the clipboard. commandPoll === false off.
    this.commandPollMs = options.commandPollMs ?? 750;
    this.commandPollEnabled = options.commandPoll !== false;
    this.commandClient = null;
    if (options.commandClient) this.commandClient = options.commandClient;
    this.revealMode = 'decoy';
    this.updateProbe = options.updateProbe || probeUpdate;
    this.updateLauncher = options.updateLauncher || launchServiceUpdate;
    this.repoRoot = options.repoRoot || path.join(__dirname, '..', '..');
    this.updateStatus = { staged: false, known: false, repo: null, deployed: null };
    this.updateCheckedAt = 0;
    this._publishedUpdateKey = null;
    this.updating = false;
  }

  setArmed(armed) {
    const next = !!armed;
    if (next === this.armed) { this._publish(); return this.armed; }
    this.armed = next;
    if (next && this.paused) {
      this.paused = false;
      if (this.dataDirArm) {
        try { savePauseState(this.dataDirArm, false); } catch { /* persisted best effort */ }
      }
    }
    if (this.dataDirArm) {
      try { saveArmState(this.dataDirArm, next); } catch (e) {
        this.logger.security('shield-arm-persist-failed', { message: String(e?.message || e).slice(0, 80) });
      }
    }
    // one log line per toggle (owner spec 2026-11-07): armed/disarmed vs paused/resumed.
    this.logger.event(next ? 'clipboard cloak active' : 'clipboard cloak disarmed by owner', {});
    this._toast('CredLoop Shield',
      next
        ? 'Clipboard Shield active. Detected keys are swapped to references again.'
        : 'Clipboard Shield disarmed. Your copies are left untouched until you arm it again.',
      next ? 'info' : 'warn');
    this._publish();
    return this.armed;
  }

  start() {
    this.helper.on('message', (m) => this._onMessage(m));
    if (this.vault.mode === 'isolated') this.vault.refreshRecent().catch(() => {});
    this._startCommandPoll();
    this._startBroker();
    this._publish();
  }

  // A9 (audit 2026-11-28): origins follow the port the service bound; 8787 stays as the default.
  _dashOrigins() {
    const ports = new Set([8787]);
    const add = (p) => { if (Number.isInteger(p) && p > 0) ports.add(p); };
    add(this.dashPort);
    for (const url of [this.options && this.options.serviceUrl, this.commandClient && this.commandClient.serviceUrl]) {
      try { add(parseInt(new URL(String(url)).port, 10)); } catch { /* unset or unparsable */ }
    }
    const origins = new Set();
    for (const p of ports) { origins.add(`http://127.0.0.1:${p}`); origins.add(`http://localhost:${p}`); }
    return origins;
  }

  // broker front door: the only surface that
  // hands a real key to the dashboard, after the keyboard-verified dialog. that dialog is the gate.
  _startBroker() {
    if (!this.dataDir) return; // no data dir -> no token -> the pipe calls would fail
    const port = this.options.brokerPort ?? 8788;
    const http = require('node:http');
    this._brokerRevealAllowed = false;
    this._brokerRevealStamps = [];
    const server = http.createServer((req, res) => {
      // CORS pinned to dashboard origins, never reflected: a reflected origin made this readable by any site.
      const DASH_ORIGINS = this._dashOrigins();
      const cors = () => {
        const origin = String(req.headers?.origin || '');
        if (DASH_ORIGINS.has(origin)) res.setHeader('access-control-allow-origin', origin);
        res.setHeader('access-control-allow-methods', 'GET, POST, OPTIONS');
        res.setHeader('access-control-allow-headers', 'content-type, x-cloak-broker-ticket');
      };
      cors();
      const json = (code, obj) => {
        cors();
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(obj));
      };
      if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }
      let url;
      try { url = new URL(req.url, 'http://127.0.0.1:8788'); } catch { return json(400, { error: 'bad_request' }); }
      if (req.method === 'GET' && url.pathname === '/broker/state') {
        return json(200, { ok: true, broker: true, revealAllowed: this._brokerRevealAllowed === true });
      }
      const m = /^\/broker\/reveal\/(cred_[0-9a-f]{24})$/.exec(url.pathname);
      if (req.method === 'POST' && m) {
        // P3 audit: loopback host and loopback origin required, dns rebinding dials the port under a foreign host.
        if (!/^(127\.0\.0\.1|\[::1\]|localhost)(:\d+)?$/.test(String(req.headers?.host || ''))) {
          return json(403, { error: 'bad_host' });
        }
        const origin = String(req.headers?.origin || '');
        if (origin) {
          let originHost = null;
          try { originHost = new URL(origin).hostname; } catch { originHost = null; }
          if (!/^(127\.0\.0\.1|\[::1\]|localhost)$/.test(originHost || '')) return json(403, { error: 'bad_origin' });
        }
        // P2 audit (body cap): 1 MB, over it the body is drained and refused (413).
        const isolatedMode = !!(this.vault && this.vault.mode === 'isolated');
        const brokerTicket = String(req.headers?.['x-cloak-broker-ticket'] || '');
        const contentLength = Number(req.headers?.['content-length'] || 0);
        if (contentLength > this.brokerBodyCap) return json(413, { error: 'body_too_large' });
        void (async () => {
          try {
            // ticket gate (audit 2026-11-23): the one route with no auth, so isolated mode wants a page ticket first.
            if (isolatedMode && this.commandClient) {
              if (!brokerTicket) {
                this.logger.security('broker-ticket-required', {});
                return json(403, { error: 'ticket_required', hint: 'Reload the CredLoop dashboard and reveal again.' });
              }
              let verdict = null;
              try {
                verdict = await this.commandClient.request('POST', '/admin/broker/verify', { ticket: brokerTicket });
              } catch (e) {
                // report the real reason, a blanket attest_unavailable dead-ended reveals.
                const msg = String((e && e.message) || e);
                if (/pipe_shield_only|unauthorized|token/i.test(msg)) {
                  this.logger.security('broker-ticket-refused', { detail: msg.slice(0, 60) });
                  return json(503, { error: 'vault_unavailable', hint: 'The Shield could not prove itself to the CredLoop service. Toggle the Shield off and on once.' });
                }
                if (/vault-api-/.test(msg)) {
                  this.logger.security('broker-ticket-refused', { detail: msg.slice(0, 60) });
                  return json(403, { error: 'ticket_invalid', hint: 'Your dashboard session was refreshed (the service restarted) - reveal again; it re-handshakes automatically.' });
                }
                await new Promise((r) => setTimeout(r, 250));
                try {
                  verdict = await this.commandClient.request('POST', '/admin/broker/verify', { ticket: brokerTicket });
                } catch {
                  return json(503, { error: 'vault_unavailable', hint: 'The Shield could not reach the CredLoop service - click reveal again in a moment.' });
                }
              }
              if (!verdict || verdict.ok !== true) {
                this.logger.security('broker-ticket-invalid', {});
                return json(403, { error: 'ticket_invalid', hint: 'Reload the CredLoop dashboard and reveal again.' });
              }
            }
            // theme is cosmetic: a tampered value can mis-skin the card but never weaken the gate.
            let theme = null;
            let bodyBytes = 0;
            const chunks = [];
            for await (const c of req) {
              bodyBytes += c.length;
              if (bodyBytes <= this.brokerBodyCap) chunks.push(c); // over the cap: drain, discard
            }
            if (bodyBytes > this.brokerBodyCap) return json(413, { error: 'body_too_large' });
            try {
              const p = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
              if (p.theme === 'dark' || p.theme === 'light') theme = p.theme;
            } catch { /* no/!json body: the card follows the OS app theme */ }
            if (!this.commandClient) return json(503, { error: 'vault_unavailable', hint: 'The Shield has no connection to the CredLoop service - start the service, then reveal again.' });
            // isolated mode: the card is a SYSTEM process in the owner's session, one blocking startSystemConfirm.
            let isolated = !!(this.vault && this.vault.mode === 'isolated');
            const grant = crypto.randomBytes(16).toString('hex');
            let challenge = null;
            if (!isolated) {
              try {
                // viaTcp (A1, audit 2026-11-28): the service binds dialog hops to the kernel pid. no key material.
                const ch = await this.commandClient.request('POST', '/admin/reveal/dialog/challenge', { credId: m[1] }, { viaTcp: true });
                challenge = ch && ch.challenge;
                if (typeof challenge !== 'string' || !/^[0-9a-f]{32}$/.test(challenge)) throw new Error('bad-challenge');
              } catch (e) {
                const msg = String((e && e.message) || e);
                if (/route_retired/.test(msg) && this.vault && typeof this.vault.startSystemConfirm === 'function') {
                  isolated = true;
                } else {
                  return json(503, { error: 'vault_unavailable', hint: 'The CredLoop service did not answer the confirm challenge - click reveal again in a moment.' });
                }
              }
            }
            // P2 audit (dialog stack): one card at a time, the rate stamp is consumed only when it resolves.
            if (this._brokerConfirmInFlight.has(m[1])) return json(503, { error: 'confirm_busy' });
            this._brokerConfirmInFlight.add(m[1]);
            let allowed = false;
            const result = {};
            try {
              if (isolated) {
                if (typeof this.vault.startSystemConfirm !== 'function') return json(503, { error: 'vault_unavailable', hint: 'This install cannot run the confirm card - reinstall CredLoop, then reveal again.' });
                const r = await this.vault.startSystemConfirm(m[1], grant, theme);
                allowed = !!(r && r.approved === true);
                result.outcome = r?.outcome;
              } else {
                allowed = await this._confirmDialog(
                  'Click Confirm to see the key.',
                  'Shield | App unverified | ID ' + m[1].slice(-6) + '\nShow for 15 seconds. Never copied.',
                  theme,
                  challenge, undefined, result,
                );
              }
            } finally { this._brokerConfirmInFlight.delete(m[1]); }
            if (res.destroyed) return;
            if (!allowed && result.outcome === 'expired') return json(403, { error: 'confirm_expired' });
            if (!allowed && ['cancelled', 'invalidated'].includes(result.outcome)) return json(403, { error: 'confirm_cancelled' });
            if (!allowed) return json(403, { error: 'denied_at_tray' });
            // only an ALLOWED reveal spends the budget, and the limit is checked before the
            // stamp: a denial can never throttle the next legitimate reveal.
            const now = Date.now();
            this._brokerRevealStamps = this._brokerRevealStamps.filter((t) => now - t <= 60000);
            if (this._brokerRevealStamps.length >= 25) return json(429, { error: 'broker_rate_limited' });
            this._brokerRevealStamps.push(now);
            this._brokerRevealAllowed = true;
            this.logger.security('broker-reveal-session-allowed', {});
            if (!isolated) {
              const proof = this._lastConfirmProof;
              if (!proof) return json(403, { error: 'dialog_proof_missing' });
              const ackBody = { credId: m[1], granted: true, proof };
              try {
                await this.commandClient.request('POST', '/admin/reveal/dialog/ack', ackBody, { viaTcp: true });
              } catch {
                try {
                  await this.commandClient.request('POST', '/admin/reveal/dialog/ack', ackBody, { viaTcp: true });
                } catch {
                  return json(503, { error: 'vault_unavailable', hint: 'The confirm answer did not reach the service - click reveal again.' });
                }
              }
            }
            const full = await this.vault.reveal(m[1], grant);
            return json(200, full);
          } catch (e) {
            try {
              const msg = String(e && e.message || e).slice(0, 160);
              if (msg === 'confirm-pipe-timeout') return json(403, { error: 'confirm_expired' });
              if (msg === 'confirm-pipe-confirm_busy') return json(503, { error: 'confirm_busy' });
              if (/pipe-/.test(msg)) return json(503, { error: 'vault_unavailable', hint: 'The Shield lost its service channel - toggle the Shield off and on once.' });
              if (/vault-api-/.test(msg)) return json(503, { error: 'vault_unavailable', hint: 'The CredLoop service refused the broker call - click reveal again in a moment.' });
              return json(502, { error: msg });
            } catch { return; }
          }
        })();
        return;
      }
      json(404, { error: 'not_found' });
    });
    this._brokerServer = server;
    this._brokerServer.unref?.();
    // P2 audit (port taken): listen errors are async, surface the degraded state instead of dying.
    server.on('error', (e) => {
      this.brokerDown = true;
      this.logger.security('broker-error', { error: String(e && e.code || e && e.message || e).slice(0, 120) });
      this._toast('CredLoop Shield', 'The reveal front door (broker) is DOWN - reveals are unavailable until the Shield restarts. Clipboard protection itself is unaffected.', 'error');
      this._publish();
    });
    try { server.listen(port, '127.0.0.1'); this.logger.event('broker-started', { port }); }
    catch (e) { this.logger.security('broker-start-failed', { error: String(e && e.message || e).slice(0, 120) }); }
  }

  // remote arm poll (build contract §4): fetch a pending arm/disarm every commandPollMs, apply
  // through setArmed(), ack. also the service heartbeat. no token or service: quiet no-op.
  _startUpdatePoll() {
    let poll = this.options.updateChannel;
    if (!poll && this.options.installedUpdateChannel) {
      try { poll = require('../cloak-core/updateChannel').installedClient(); }
      catch { this.logger.event('update-channel-unpaired', {}); }
    }
    if (!poll) return;
    let busy = false;
    const tick = async () => {
      if (busy || this.updating || this._handedOver) return;
      busy = true;
      try {
        const { id } = await poll();
        if (!id || !this.timers.has(timer)) return;
        await poll('installing', id);
        if (!this.timers.has(timer)) return;
        await this._runPageUpdate(state => poll(state, id));
      } catch { /* service restarts during install */ }
      finally { busy = false; }
    };
    const timer = setInterval(tick, this.commandPollMs);
    timer.unref?.();
    this.timers.add(timer);
    void tick();
  }

  async _runPageUpdate(report) {
    this.updateCancelled = false;
    if (!await this._runServiceUpdate()) {
      try { await report(this.updateCancelled ? 'cancelled' : 'failed'); } catch { /* service restarted */ }
    }
  }

  _startCommandPoll() {
    if (!this.commandPollEnabled || !this.dataDir) return;
    if (this.options && this.options.commandClient) {
      this.commandClient = this.options.commandClient;
    } else {
      try {
        const { VaultClient } = require('../cloak-core/vaultClient');
        this.commandClient = new VaultClient({ dataDir: this.dataDir, kind: 'shield' });
      } catch { return this._startUpdatePoll(); }
    }
    // inline vault builds no client of its own, but its broker reveal and pipe upgrade need one.
    if (this.vault && !this.vault.client) this.vault.client = this.commandClient;
    const tick = async () => {
      const client = this.commandClient;
      if (!client) return;
      try {
        const r = await client.request('GET', '/admin/shield/command');
        const cmd = r && r.command;
        if (updateKeyOf(this._checkUpdate()) !== this._publishedUpdateKey) this._publish();
        if (r && r.revealMode && r.revealMode !== this.revealMode) {
          this.revealMode = r.revealMode;
          this._publish();
        }
        // arm-state reconciliation (audit 2026-11-23): isolated mode trusts the service, not its own file.
        if (!cmd && r && typeof r.armed === 'boolean' && r.armed !== this.armed) {
          this.setArmed(r.armed);
        }
        if (r && typeof r.paused === 'boolean' && r.paused !== this.paused) {
          this._reportedPaused = null;
          this._reportPaused();
        }
        if (cmd && (cmd.action === 'arm' || cmd.action === 'disarm')) {
          this.setArmed(cmd.action === 'arm');
          await client.request('POST', '/admin/shield/command/ack', { id: cmd.id, armed: this.armed, paused: this.paused });
        } else if (cmd && cmd.action === 'quit') {
          if (cmd.disarm) this.setArmed(false);
          await client.request('POST', '/admin/shield/command/ack', { id: cmd.id, armed: this.armed, paused: this.paused });
          this.logger.event('shield-quit', { by: 'service-toggle' });
          this.helper.emit?.('quit');
        } else if (cmd && cmd.action === 'enc-seed') {
          // owner plan 2026-12-01: DPAPI only unwraps in this session, so hand the key back once.
          // work first, ack after.
          let seedErr = null;
          try {
            const { readLocalStateKey } = require('../cloak-core/appInventory');
            const key = readLocalStateKey(String(cmd.home || ''));
            if (key) {
              await client.request('POST', '/admin/shield/enc-seed', { home: cmd.home, keyB64: key.toString('base64') });
              this.logger.event('enc-seed-done', { ok: true });
            } else {
              seedErr = 'dpapi-no-key';
              this.logger.event('enc-seed-done', { ok: false, reason: 'dpapi-no-key' });
            }
          } catch (e) {
            seedErr = String((e && e.message) || e).slice(0, 60);
            this.logger.event('enc-seed-done', { ok: false, reason: seedErr });
          }
          await client.request('POST', '/admin/shield/command/ack', { id: cmd.id, armed: this.armed, paused: this.paused });
        } else if (cmd && cmd.action === 'update') {
          // the one-UAC install is the tray's again. ack first, then
          // replay the queued request into the elevating launcher (idempotent on its side).
          await client.request('POST', '/admin/shield/command/ack', { id: cmd.id, armed: this.armed, paused: this.paused });
          void this._runPageUpdate(updateState => client.request('POST', '/admin/shield/state', { updateId: cmd.id, updateState }));
        }
        if (r && r.alert && r.alert.kind === 'decoy') {
          this.logger.security('decoy-hit-alert', {});
          this.helper.send({ c: 'toast', title: 'CredLoop honeypot tripped', body: 'A fake token was just used. Something tried your honeypots - check History for what and when.', level: 'warn' });
        }
        // protection core step 3: calls upgrade to the DACL-gated pipe,
        // the token never crosses tcp.
        if (r && r.pipe && typeof this.commandClient?.setPipe === 'function' && this.commandClient.pipeName !== r.pipe) {
          this.commandClient.setPipe(r.pipe);
          if (this.vault && typeof this.vault.setPipe === 'function') this.vault.setPipe(r.pipe);
          this.logger.event('shield-pipe-upgraded', {});
        }
        if (r && Number.isInteger(r.port) && r.port > 0) {
          this.dashPort = r.port;
          const bound = `http://127.0.0.1:${r.port}`;
          for (const c of [this.commandClient, this.vault && this.vault.client]) {
            if (c && typeof c.serviceUrl === 'string' && c.serviceUrl !== bound) c.serviceUrl = bound;
          }
        }
        // confirm gate: page actions arrive as
        // one confirm command acked on the shield token. a page token can request, not grant.
        if (cmd && cmd.action === 'action-confirm') {
          const label = String(cmd.label || 'Confirm this action?');
          const serviceReqId = String(cmd.reqId || '');
          // one dialog per pending confirm (owner hit the stack 2026-11-14): the poll repeats until acked.
          if (!serviceReqId || this._confirmInFlight || serviceReqId === this._shownConfirmReqId) {
            return; // the dialog is already on screen (or just answered), wait quietly
          }
          this._shownConfirmReqId = serviceReqId;
          this._confirmInFlight = true;
          const source = cmd.source === 'page' ? 'Page token' : cmd.source === 'admin' ? 'Admin token' : 'Unknown source';
          const result = {};
          const allowed = await this._confirmDialog(label, source + ' | App unverified.\nConfirm only if you requested this action.', undefined, undefined, undefined, result)
            .finally(() => { this._confirmInFlight = false; });
          this._shownConfirmReqId = null; // a NEW confirm for the same action must re-ask
          try {
            if (serviceReqId) await client.request('POST', '/admin/confirm/ack', { granted: allowed, reqId: serviceReqId, outcome: result.outcome });
          } catch { /* honest: the action re-asks */ }
        }
      } catch { /* service briefly down: keep polling quietly */ }
    };
    const t = setInterval(() => { void tick(); }, this.commandPollMs);
    t.unref?.();
    this.timers.add(t); // stop() clears the registry, the interval dies with the Shield
  }

  // keyboard-verified tray confirm (owner design 2026-11-13): physical input only, so a script
  // cannot replay or fake it. 90 s timeout denies. the challenge nonce needs a verified answer.
  _confirmDialog(title, body, theme, challenge, dismissLabel, result = {}) {
    // isolated mode: a challenge-bearing card grants a key, so the owner helper never shows one.
    if (this.vault && this.vault.mode === 'isolated' && typeof challenge === 'string') {
      this.logger.security('shield-challenge-card-blocked', {});
      return Promise.resolve(false);
    }
    this._lastConfirmProof = null;
    return new Promise((resolve) => {
      const reqId = `cfm_${Date.now().toString(36)}_${Math.floor(Math.random() * 1e9).toString(36)}`;
      const timeout = setTimeout(() => {
        this.timers.delete(timeout);
        this._confirmWaiters.delete(reqId);
        result.outcome = 'expired';
        resolve(false);
      }, 90000);
      // unref'd so an unanswered confirm never holds the process; tracked so stop() clears it.
      timeout.unref?.();
      this.timers.add(timeout);
      this._confirmWaiters.set(reqId, (allowed, proof, outcome) => {
        result.outcome = allowed ? 'approved' : outcome || 'denied';
        clearTimeout(timeout);
        this.timers.delete(timeout);
        this._lastConfirmProof = allowed === true && typeof proof === 'string' ? proof : null;
        resolve(allowed === true);
      });
      const msg = { c: 'confirm', reqId, title, body };
      if (dismissLabel) msg.dismissLabel = dismissLabel;
      if (theme === 'dark' || theme === 'light') msg.theme = theme;
      if (typeof challenge === 'string') msg.challenge = challenge;
      this.helper.send(msg);
    });
  }

  async _completePendingPair(ep) {
    const pending = this.pendingPair;
    if (!pending || this.now() - pending.at > this.pairTtlMs) { this.pendingPair = null; return; }
    try {
      const full = await this.vault.swapFull(pending.value, pending.provider, ep.baseUrl);
      if (full.upstreamHost) {
        this.pendingPair = null;
        this.logger.event('shield-paired-key-first', { host: full.upstreamHost });
        this._toast('CredLoop Shield: paired',
          `Paired with ${full.upstreamHost}. App base URL: http://127.0.0.1:8787/proxy/v1 — API key: your Vault reference`);
        this.vault.refreshRecent().catch(() => {});
      }
      this.pendingPair = null;
    } catch (e) {
      this.logger.security('shield-pair-failed', { message: String(e?.message || e).slice(0, 120) });
      this.pendingPair = null;
    }
  }

  /** P2 audit (junk mints): rolling 60 s budget for distinct new credentials (default 10). */
  _mintAllowed() {
    const t = this.now();
    this.mintStamps = this.mintStamps.filter((x) => t - x <= 60000);
    if (this.mintStamps.length >= this.maxMintsPerMin) {
      this.logger.security('shield-mint-rate-limited', { limit: this.maxMintsPerMin });
      return false;
    }
    this.mintStamps.push(t);
    return true;
  }

  // P1 audit (binding): a new unbound credential, no url in this event. a history url is only a
  // candidate behind the tray confirm. allow: bind through the value-proven swap api.
  _maybeStageHistoryBinding(unboundCreated, clipEndpoint) {
    if (!unboundCreated || clipEndpoint || this._bindDialogBusy) return;
    const candidate = pickRecentEndpoint(this.recentEndpoints, this.now());
    if (!candidate || this._deniedBindHosts.has(candidate.host)) return;
    const pending = unboundCreated;
    const host = candidate.host;
    this._bindDialogBusy = true;
    this._confirmDialog(
      `Use ${host} for this key?`,
      'You copied this endpoint earlier.',
      undefined, undefined, 'Not now',
    ).then((allowed) => {
      if (!allowed) { this._deniedBindHosts.add(host); return null; }
      if (!this.pendingPair || this.pendingPair.value !== pending.value) return null; // paired or gone meanwhile
      return this.vault.swapFull(pending.value, pending.provider, candidate.baseUrl).then((again) => {
        if (again && again.upstreamHost) {
          this.pendingPair = null;
          this.logger.event('shield-paired-history-url', { host: again.upstreamHost });
          this._toast('CredLoop Shield: paired', `Paired with ${again.upstreamHost}. App base URL: http://127.0.0.1:8787/proxy/v1 — API key: your Vault reference`);
        }
        return null;
      });
    }).catch(() => { /* the swap API refusing is the honest outcome: the key stays unbound */ }).finally(() => { this._bindDialogBusy = false; });
  }

  _maybePairHint(ep) {
    if (this.vault.mode !== 'isolated') return;
    if (!this._pairHintShown) this._pairHintShown = new Set();
    if (this._pairHintShown.has(ep.host)) return;
    const unbound = this.vault.recent(20).filter(r => r.status === 'active' && r.provider === 'generic' && !r.upstream);
    if (unbound.length !== 1) return;
    this._pairHintShown.add(ep.host);
    this._toast('CredLoop Shield',
      `Saved ${ep.host}. Copy your secret next. They'll pair automatically. (Ignore if your next copy isn't a secret.)`);
    this.logger.event('shield-pair-hint', { host: ep.host });
  }

  stop() {
    for (const t of this.timers) { clearTimeout(t); clearInterval(t); }
    this.timers.clear();
    // a quitting shield denies pending confirms: the 90 s card timeout must not outlive stop().
    for (const waiter of this._confirmWaiters.values()) waiter(false, null, 'cancelled');
    this._confirmWaiters.clear();
    this._undoTimer = null;
    this._clearTimer = null;
    this._lockTicker = null;
    if (this._brokerServer) { try { this._brokerServer.close(); } catch {} this._brokerServer = null; }
    // M17 (audit 2026-11-10): quitting must not cancel the exposure clear, so clear a shield-written raw first.
    if (this.lockActive && this.lockSeq != null) {
      this.helper.send({ c: 'clear', onlyIfSeq: this.lockSeq });
      this._disengageLock();
    }
    this.undo = null;
    this.pendingPair = null; // the raw pairing value never outlives the Shield
    this.helper.send({ c: 'quit' });
  }

  // ---- helper messages -------------------------------------------------------------------

  _onMessage(m) {
    if (!m || typeof m !== 'object') return;
    switch (m.t) {
      case 'ready': this._publish(); break;
      case 'clip': this._onClip(m); break;
      case 'clipfail': this._onUnreadable(); break;
      case 'set': this._onSetReply(m); break;
      case 'clear': {
        const cb = this.pendingClears.get(Number(m.reqId));
        if (cb) { this.pendingClears.delete(Number(m.reqId)); cb(m); }
        break;
      }
      case 'pasteLock':
        if (m.ok === false) {
          const seq = this.lockSeq;
          this._disengageLock();
          if (seq) this._block(seq, `paste-lock-failed:${m.reason || 'unknown'}`);
          else this._toast('CredLoop Shield', 'Paste blocking could not be armed; the key will auto-clear instead.', 'error');
        }
        break;
      case 'menu': this._onMenu(m).catch(e => this.logger.security('shield-menu-error', { item: String(m.item), error: e.message })); break;
      case 'confirm': {
        const waiter = this._confirmWaiters.get(String(m.reqId));
        if (waiter) { this._confirmWaiters.delete(String(m.reqId)); waiter(m.allowed === true, m.proof, m.expired === true ? 'expired' : 'denied'); }
        break;
      }
      case 'physPaste':
        // design b: a physical ctrl+v passes the lock, injected pastes are swallowed.
        this.logger.event('shield-phys-paste', {});
        break;
      case 'err': this.logger.security('shield-helper-error', { msg: String(m.msg).slice(0, 120) }); break;
      default: break;
    }
  }

  /** arm the exposure lock after an owner path put a raw value on the clipboard. ttlMs defaults
   *  to the undo/reveal window. */
  _engageLock(seq, ttlMs = this.rawClearMs) {
    this.lockActive = true;
    this.lockSeq = seq ?? null;
    this.lockStartedAt = this.now();
    this.lockTtlMs = ttlMs;
    this.helper.send({ c: 'pasteLock', mode: 'on' });
    this.logger.event('shield-paste-lock-engaged', { seq });
    this._startLockTicker();
    this._publish();
  }

  _disengageLock() {
    if (!this.lockActive) return;
    this.lockActive = false;
    this.lockSeq = null;
    if (this._lockTicker) { clearTimeout(this._lockTicker); this._lockTicker = null; }
    this.helper.send({ c: 'pasteLock', mode: 'off' });
    this.logger.event('shield-paste-lock-retired', {});
    this._publish();
  }

  _lockSecondsLeft() {
    if (!this.lockActive) return 0;
    const ttl = this.lockTtlMs ?? this.rawClearMs;
    const left = Math.ceil((this.lockStartedAt + ttl - this.now()) / 1000);
    return Math.max(0, left);
  }

  _startLockTicker() {
    if (this._lockTicker) clearTimeout(this._lockTicker);
    this._lockTicker = this._later(1000, () => {
      this._lockTicker = null;
      if (!this.lockActive) return;
      this._sendState();
      if (this.lockActive) this._startLockTicker();
    });
  }

  _onSetReply(m) {
    const cb = this.pending.get(m.reqId);
    if (cb) { this.pending.delete(m.reqId); cb(m); }
  }

  _setClipboard(text, { exclude = false, ifSeq = null } = {}) {
    const reqId = this.nextReq++;
    return new Promise((resolve) => {
      const timer = setTimeout(() => { this.pending.delete(reqId); resolve({ ok: false, reason: 'timeout' }); }, 5000);
      timer.unref?.();
      this.pending.set(reqId, (reply) => { clearTimeout(timer); resolve(reply); });
      this.helper.send({ c: 'set', reqId, text, exclude, ifSeq });
    });
  }

  _later(ms, fn) {
    const t = setTimeout(() => { this.timers.delete(t); fn(); }, ms);
    t.unref?.();
    this.timers.add(t);
    return t;
  }

  _sendClear(onlyIfSeq) {
    const reqId = this.nextReq++;
    return new Promise((resolve) => {
      const timer = setTimeout(() => { this.pendingClears.delete(reqId); resolve({ ok: false, reason: 'timeout' }); }, 1500);
      timer.unref?.();
      this.pendingClears.set(reqId, (reply) => { clearTimeout(timer); resolve(reply); });
      this.helper.send({ c: 'clear', reqId, onlyIfSeq });
    });
  }

  _toast(title, body, level = 'info') {
    this.helper.send({ c: 'toast', title, body, level });
  }

  /** P2 audit (toast spam): at most one balloon per kind per window. */
  _toastDeduped(kind, title, body, level = 'info') {
    if (this.now() - (this._toastStamps.get(kind) || 0) < this.toastDebounceMs) return;
    this._toastStamps.set(kind, this.now());
    this._toast(title, body, level);
  }

  // ---- clipboard events ------------------------------------------------------------------

  // events run strictly one at a time (M18): a slow isolated swap must not race the undo/lock slots.
  _onClip(m) {
    const prev = this._clipChain || Promise.resolve();
    this._clipChain = prev.catch(() => {}).then(() => this._onClipInner(m)); // a failed event must not poison the next
    this._clipChain.catch((e) => {
      this.logger.security('shield-handler-error', { name: e?.name || 'Error', message: String(e?.message || '').slice(0, 120) });
    });
  }

  async _onClipInner({ seq, text, big, pc }) {
    const startedAt = process.hrtime.bigint();
    if (this.mode !== 'on') return; // helper gone: nothing to protect
    // off means off: disarmed ignores everything, no rewind, no grace.
    if (!this.armed) return; // disarmed (composer Shield switch): plain copies pass through
    if (this.paused) return; // paused from the tray: the master is still ON, the work is off
    // rewind + grace (T3, owner design 2026-11-15): copy the same text again, proven-physical only.
    // delete what the swap created, drop the pairing, mark the slot as grace until the window ends.
    const pcAge = Number(pc ?? -1);
    const physCopy = pcAge >= 0 && pcAge <= PHYS_COPY_WINDOW_MS;
    if (this.undo && this.undo.expiresAt > this.now() && physCopy
        && text.trim() === this.undo.text.trim()) {
      if (this.undo.grace) {
        // grace re-copy: the owner's own hand put the raw back, keep it guarded and let it through.
        const remaining = Math.max(1000, this.undo.expiresAt - this.now());
        this.logger.event('shield-grace-passthrough', {});
        this._engageLock(seq, remaining);
        this._scheduleClear(seq, remaining);
        return;
      }
      if (this.undo.rewindable) return this._rewind(seq);
    }
    if (big) {
      this._toastDeduped('too-large', 'CredLoop Shield', 'That copy is too large to scan, so it was left as is.', 'warn');
      this.logger.security('shield-too-large', { length: big });
      return;
    }

    const a = analyzeClipboard(text, { maxScan: this.maxScan });
    let stored = null;
    let l1 = null;
    const clipEndpoint = extractVendorEndpoint(text);
    if (clipEndpoint) {
      this.recentEndpoints.push({ baseUrl: clipEndpoint.baseUrl, host: clipEndpoint.host, at: this.now() });
      if (this.recentEndpoints.length > 20) this.recentEndpoints.shift(); // metadata only, kept for the pairing view
    }
    try {
      // exact matches of stored values are swapped with no pattern match. isolated scrubs server-side.
      if (this.vault.mode === 'isolated') {
        l1 = await this.vault.scrub(text);
      } else {
        stored = this.vault.storedMap();
        l1 = scrubText(text, { stored, autocloak: 'off' });
      }
    } catch (e) {
      // the vault is unreadable: we can still tell whether a key is on the clipboard.
      if (a.action === 'swap') return this._block(seq, `vault-unreadable:${e.message}`);
    }

    if (a.action === 'too_large') {
      this._toastDeduped('too-large', 'CredLoop Shield', 'That copy is too large to scan, so it was left as is.', 'warn');
      this.logger.security('shield-too-large', { length: a.length });
      return;
    }

    if (a.action === 'ignore' && !(l1 && l1.replacements > 0)) {
      this.stats.ignored++;
      if (clipEndpoint) {
        if (this.pendingPair) await this._completePendingPair(clipEndpoint);
        else this._maybePairHint(clipEndpoint);
      }
      return;
    }
    if (a.action === 'warn' && !(l1 && l1.replacements > 0)) {
      this.stats.warned++;
      const provs = [...new Set(a.warn.map(f => f.provider))].join(', ');
      this._toast('CredLoop Shield: possible token', `This copy looks like a token (${provs}). It was not changed. Use the composer to cloak it if it is a secret.`, 'warn');
      this.logger.event('shield-warn', { kinds: a.warn.map(f => f.kind) });
      return;
    }

    let out = l1 ? l1.text : text;
    const swapped = [];
    const boundHosts = new Set(); // destinations bound at cloak time (universal routing)
    // T3 bookkeeping: which credentials this swap created, and whether every finding is
    // the ambiguous class.
    const createdIds = [];
    let rewindable = false;
    // P1 audit (binding): a newly created unbound credential stages its history candidate.
    let unboundCreated = null;
    try {
      const again = analyzeClipboard(out, { maxScan: this.maxScan });
      if (again.action === 'swap') {
        rewindable = again.swap.length > 0
          && again.swap.every(f => f.kind === 'unknown-secret' && f.provider === 'generic');
        const refs = new Map();
        for (const f of again.swap) {
          if (!refs.has(f.value)) {
            const existing = stored ? stored.get(f.value) : undefined;
            let ref;
            if (existing !== undefined) { ref = existing; }
            else if (this.vault.hasTamperedEntries && this.vault.hasTamperedEntries()) {
              // M21 (audit 2026-11-12): an unreadable stored record means fail closed, a duplicate would be unrevokable.
              throw new Error('vault-tampered');
            }
            else if (!this._mintAllowed()) {
              // P2 audit (junk mints): budget spent, fail closed. identical values already dedupe in the vault.
              throw new Error('mint-rate-limited');
            }
            else if (this.vault.mode === 'isolated') {
              // P1 audit: the binding url must arrive in the SAME clipboard event as the key.
              const bindUrl = clipEndpoint ? clipEndpoint.baseUrl : null;
              const full = await this.vault.swapFull(f.value, f.provider, bindUrl);
              ref = full.reference;
              if (full.created && full.id) createdIds.push(full.id); // rewindable: minted by THIS swap
              if (full.upstreamHost) boundHosts.add(full.upstreamHost);
              else if (full.routing === 'protect-only' && full.reference && !this.pendingPair) {
                // key-first: keep the value in memory only, ttl-bounded, so the url copy completes the pairing.
                this.pendingPair = { value: f.value, provider: f.provider, at: this.now() };
                this._later(this.pairTtlMs, () => { if (this.pendingPair && this.pendingPair.value === f.value) this.pendingPair = null; });
                if (!clipEndpoint) unboundCreated = { value: f.value, provider: f.provider };
              }
            } else {
              ref = await this.vault.storeNew(f.value, f.provider);
            }
            refs.set(f.value, ref);
            swapped.push(f.provider);
          }
        }
        out = applySwaps(out, again.swap, (f) => refs.get(f.value));
      }
    } catch (e) {
      return this._block(seq, `store-failed:${e.message}`);
    }
    // a stored-value replacement predates this copy, so it is not rewindable.
    if (l1 && l1.replacements > 0) rewindable = false;

    const count = swapped.length + (l1 ? l1.replacements : 0);
    if (out === text) return;
    // C (owner hit 2026-11-18): a re-swap of the same text mints nothing and would orphan
    // the first swap's ids. carry the previous slot's ids forward.
    const prevSlot = this.undo;
    const carriedIds = (createdIds.length === 0 && prevSlot && !prevSlot.grace
        && prevSlot.text.trim() === text.trim()) ? (prevSlot.createdIds || []) : createdIds;
    this.undo = { text, expiresAt: this.now() + this.undoTtlMs, rewindable, createdIds: carriedIds, grace: false, seq: null };
    // M18: one undo window, a newer swap cancels the older wipe timer and re-arms the slot.
    if (this._undoTimer) clearTimeout(this._undoTimer);
    this._undoTimer = this._later(this.undoTtlMs, () => { this._undoTimer = null; this._wipeUndo(); this._publish(); });
    const slot = this.undo; // this event's slot (a newer swap may replace it before the reply)
    this._setClipboard(out, { ifSeq: seq }).then((reply) => {
      if (!reply.ok && reply.reason === 'stale') {
        // phantom slot (P2 audit): the swap never landed, undoLast would clobber the newer copy.
        if (this.undo === slot) { this._wipeUndo(); this._publish(); }
        this.logger.event('shield-stale', {});
        return;
      }
      if (!reply.ok) return this._block(seq, `set-failed:${reply.reason}`);
      if (this.undo === slot) slot.seq = reply.seq; // undoLast is conditional on this (P2 audit)
      if (this.undo === slot && this.commandClient && count === 1 && isReference(out.trim())) {
        const capturedReference = out.trim();
        const proof = crypto.createHmac('sha256', text.trim()).update(capturedReference).digest('hex');
        this.captureReport = Promise.resolve(this.captureReport).then(() =>
          this.commandClient.request('POST', '/admin/shield/state', { capturedReference, proof })
        ).catch(() => this.logger.event('shield-capture-unavailable', {}));
      }
      this.stats.swapped++;
      this.stats.keys += count;
      const provs = [...new Set(swapped)];
      const ms = Math.round(Number(process.hrtime.bigint() - startedAt) / 1e5) / 10;
      this.lastSwapMs = ms;
      this.logger.event('shield-swapped', { keys: count, providers: provs, ms });
      const boundNote = boundHosts.size ? ' In use via the proxy.' : '';
      const pairNote = this.pendingPair ? ' Copy the vendor URL next to pair it.' : '';
      const undoWin = this.undoTtlMs >= 60000
        ? `${Math.round(this.undoTtlMs / 60000)} mins`
        : `${Math.round(this.undoTtlMs / 1000)} s`;
      const undoNote = rewindable
        ? ` Not a secret key? Copy it again to undo (${undoWin}).`
        : ` Undo with the tray (${undoWin}).`;
      if (!this.commandClient && this.commandPollEnabled && this.dataDir && count === 1 && isReference(out.trim())) {
        this.logger.event('shield-capture-unavailable', { reason: 'unpaired' });
        this._toastDeduped('unpaired', 'CredLoop Shield', 'Key saved locally. Dashboard is not paired. Repair Shield pairing before using this reference.' + undoNote, 'warn');
      } else this._toastDeduped('swapped', 'CredLoop Shield', `Swapped ${count} key${count === 1 ? '' : 's'}${provs.length ? ` (${provs.join(', ')})` : ''} → safe reference.${boundNote}${pairNote}${undoNote}`);
      this._maybeStageHistoryBinding(unboundCreated, clipEndpoint);
      this._publish();
    });
  }

  /** fail closed: a key was found and could not be vaulted, so the raw must not stay put. the block
   *  carries the event seq (M19, audit 2026-11-10) so a newer copy is never clobbered. */
  async _block(seq, why) {
    this.stats.blocked++;
    this.logger.security('shield-blocked', { why: String(why).slice(0, 80) });
    const reply = await this._setClipboard(BLOCK_NOTICE, { ifSeq: seq ?? null });
    if (reply.ok) {
      this._toastDeduped('blocked-ok', 'CredLoop Shield blocked a key', 'A likely API key was on your clipboard and could not be stored in CredLoop, so CredLoop removed it from the clipboard. The key was not deleted - fix the CredLoop connection and copy it again.', 'error');
      return;
    }
    if (reply.reason === 'stale') {
      this._toastDeduped('blocked-stale', 'CredLoop Shield blocked a key', 'A likely API key was on your clipboard and could not be stored in CredLoop. Your newer copy has replaced it; the key itself was not deleted.', 'error');
      return;
    }
    this.logger.security('shield-block-write-failed', { reason: String(reply.reason || 'unknown').slice(0, 80) });
    this._toastDeduped('blocked-failed', 'CredLoop Shield blocked a key', 'A likely API key was on your clipboard and could not be stored in CredLoop - and the block FAILED, so the raw key is STILL on the clipboard. Clear it by hand now.', 'error');
  }

  _onUnreadable() {
    this.stats.unreadable++;
    if (this.now() - this.lastWarnAt > 30000) {
      this.lastWarnAt = this.now();
      this._toast('CredLoop Shield', 'Could not read the clipboard (another app is holding it). That copy was not checked.', 'warn');
    }
    this.logger.security('shield-unreadable', {});
  }

  // ---- tray menu actions -----------------------------------------------------------------

  async _onMenu({ item, arg }) {
    switch (item) {
      case 'undo': return this.undoLast();
      case 'toggleProtection': return this.togglePause();
      case 'togglePause': return this.togglePause();
      // reveal mode + decoy rotation run on the shield token: the menu click is the human act.
      case 'revealMode': return this._setRevealMode(String(arg || ''));
      case 'rotateDecoys': return this._rotateDecoys();
      case 'openDashboard':
        this.helper.send({ c: 'openUrl', url: `http://127.0.0.1:${this.dashPort || 8787}` });
        return true;
      case 'clearNow': return this._clearNow();
      case 'update': return this._runServiceUpdate();
      case 'quit': this.logger.event('shield-quit', {}); return this.helper.emit?.('quit');
      default: return undefined;
    }
  }

  // P2 audit: a clear never runs without a real seq, the old `lockSeq ?? -1` meant unconditional.
  async _clearNow() {
    if (this.lockSeq == null) {
      this._toast('CredLoop Shield', 'Nothing to clear - no raw value is on the clipboard right now.');
      return false;
    }
    const seq = this.lockSeq;
    const reply = await this._sendClear(seq);
    if (reply.ok) {
      this._disengageLock();
      this._toast('CredLoop Shield', 'Clipboard cleared. The raw key is off it.', 'warn');
      return true;
    }
    if (reply.reason === 'stale') {
      this._disengageLock();
      this._toast('CredLoop Shield', 'Your newer copy already replaced the raw value - nothing needed clearing.', 'warn');
      return true;
    }
    if (reply.reason === 'timeout') {
      this.logger.security('shield-clear-unverified', { reason: 'timeout' });
      this._disengageLock();
      return false;
    }
    this.logger.security('shield-clear-failed', { reason: String(reply.reason || 'unknown').slice(0, 80) });
    this._toast('CredLoop Shield', 'The clear FAILED - the raw key is still on the clipboard and paste blocking stays armed. Clear it by hand.', 'error');
    return false;
  }

  // the menu click is the human act, so the switch runs on the shield token.
  async _setRevealMode(mode) {
    if (mode !== 'decoy' && mode !== 'tray') return false;
    if (!this.commandClient) {
      this._toast('CredLoop Shield', 'The Shield is not connected to the service - the mode was not changed.', 'error');
      return false;
    }
    try {
      const r = await this.commandClient.request('POST', '/admin/reveal/mode', { mode });
      this.revealMode = (r && r.mode) || mode;
      this._toast('CredLoop Shield', this.revealMode === 'tray'
        ? 'Reveal protection: the tray asks once per session before reveals work.'
        : 'Reveal protection: honeypot - fake tokens catch thieves; reveals need no asking.', 'ok');
      this._publish();
      return true;
    } catch (e) {
      this._toast('CredLoop Shield', `Could not switch the reveal protection (${e && e.body && e.body.error ? e.body.error : 'the service did not answer'}).`, 'error');
      return false;
    }
  }

  // rotate decoys from the tray, retired fakes stay tripwires this boot.
  async _rotateDecoys() {
    if (!this.commandClient) {
      this._toast('CredLoop Shield', 'The Shield is not connected to the service - the decoys were not rotated.', 'error');
      return false;
    }
    try {
      const r = await this.commandClient.request('POST', '/admin/decoys/rotate');
      const retired = r && r.retired ? r.retired : 0;
      const planted = r && r.planted ? r.planted : 0;
      this._toast('CredLoop Shield', `Decoy tokens rotated - ${planted} fresh ones planted, the ${retired} old ones stay tripwires.`, 'ok');
      return true;
    } catch (e) {
      this._toast('CredLoop Shield', `Could not rotate the decoys (${e && e.body && e.body.error ? e.body.error : 'the service did not answer'}).`, 'error');
      return false;
    }
  }

  _wipeUndo() {
    this.undo = null;
  }

  // T3 rewind (owner design 2026-11-15): delete what the swap created, drop the pairing, mark grace.
  async _rewind(seq) {
    const slot = this.undo;
    const remaining = Math.max(1000, slot.expiresAt - this.now());
    this.undo = { text: slot.text, expiresAt: slot.expiresAt, rewindable: false, createdIds: [], grace: true };
    const { removed, kept } = await this._rewindDelete(slot.createdIds);
    if (this.pendingPair && slot.text.includes(this.pendingPair.value)) this.pendingPair = null;
    this.logger.event('shield-rewind', { removed, kept });
    // their physical copy put the raw back: guard it like an undo, machine pastes stay blocked.
    this._engageLock(seq, remaining);
    this._scheduleClear(seq, remaining);
    this._toast('CredLoop Shield', removed > 0
      ? 'Original back on the clipboard — the fake key entry was deleted. Paste it with Ctrl+V; machine pastes stay blocked.'
      : 'Original back on the clipboard. Paste it with Ctrl+V; machine pastes stay blocked.', 'warn');
    this._publish();
  }

  /** the service enforces never-used only, so a stale call cannot delete a live credential. */
  async _rewindDelete(ids) {
    const out = { removed: 0, kept: 0 };
    for (const id of ids || []) {
      try {
        const r = await this.commandClient.request('DELETE', `/admin/shield/rewind/${encodeURIComponent(id)}`);
        if (r && r.deleted) out.removed++; else out.kept++;
      } catch { out.kept++; }
    }
    return out;
  }

  /** Put the raw text of the last swap back on the clipboard, briefly, outside history. */
  async undoLast() {
    if (!this.undo || this.undo.grace || this.undo.expiresAt < this.now()) {
      this._wipeUndo();
      this._toast('CredLoop Shield', 'Nothing to undo. The undo window has passed.');
      this._publish();
      return false;
    }
    const { text, createdIds, seq } = this.undo;
    // P2 audit (phantom undo): no seq means the swap reply never landed, so the clipboard
    // may already hold something newer. refuse instead of restoring blind; the slot stays
    // until its window or the reply arrives.
    if (seq == null) {
      this._toast('CredLoop Shield', 'Nothing to undo yet. The swap is still in flight.', 'warn');
      this._publish();
      return false;
    }
    this._wipeUndo();
    // P2 audit (phantom undo): restore only if the clipboard still holds this swap's reference.
    const reply = await this._setClipboard(text, { exclude: true, ifSeq: seq });
    if (!reply.ok) { this._toast('CredLoop Shield', 'Could not restore the clipboard.', 'error'); return false; }
    const { removed } = await this._rewindDelete(createdIds);
    if (this.pendingPair && text.includes(this.pendingPair.value)) this.pendingPair = null;
    this.logger.event('shield-undo', { removed });
    this._toast('CredLoop Shield', `Original text restored for ${Math.round(this.rawClearMs / 1000)} seconds.${removed ? ' The fake key entry was deleted.' : ''} Machine pastes are blocked — your own Ctrl+V goes through.`, 'warn');
    this._engageLock(reply.seq);
    this._scheduleClear(reply.seq);
    this._publish();
    return true;
  }

  // tray hello-gated reveal is gone: reveal lives in the composer.

  /** Rotation-reminder at the moment a raw value is wiped from the clipboard. */
  _rotationNotice(seconds) {
    this._toast('CredLoop Shield', `A raw key was exposed ${seconds}s ago. If it went anywhere unintended, rotate it now.`, 'warn');
  }

  _scheduleClear(seq, ttl = this.rawClearMs) {
    const startedAt = this.now();
    // M18: one clear timer per slot, a timer may only retire the lock it armed.
    if (this._clearTimer) clearTimeout(this._clearTimer);
    this._clearTimer = this._later(ttl, () => {
      this._clearTimer = null;
      this.helper.send({ c: 'clear', onlyIfSeq: seq });
      if (this.lockSeq === seq) this._disengageLock();
      this._rotationNotice(Math.round((this.now() - startedAt) / 1000));
      this._publish();
    });
  }

  /** tray pause: the dashboard toggle stays on, only clipboard work stops. */
  togglePause() {
    this.paused = !this.paused;
    if (this.dataDirArm) {
      try { savePauseState(this.dataDirArm, this.paused); } catch (e) {
        this.logger.security('shield-pause-persist-failed', { message: String(e?.message || e).slice(0, 80) });
      }
    }
    this.logger.event(this.paused ? 'clipboard cloak paused by owner' : 'clipboard cloak resumed by owner', {});
    this._toast('CredLoop Shield', this.paused
      ? 'Paused. New copies are left untouched until you resume.'
      : 'Protecting again. New keys are swapped.', this.paused ? 'warn' : 'info');
    this._publish();
    return this.paused;
  }

  /** The one name the tray and the tests use; the master lives in the dashboard. */
  toggleProtection() { return this.togglePause(); }
  // ---- tray state ------------------------------------------------------------------------

  /** tray tooltip: windows caps it at 63 chars and the setter throws past that. */
  _sendState() {
    const left = this._lockSecondsLeft();
    // P2 audit (broker down): degraded state shows in the tip, still under 63 chars.
    const degrade = this.brokerDown ? ' - broker down' : '';
    const tips = {
      on: this.lockActive
        ? `CredLoop Shield: protecting - paste-blocked - ${left}s${degrade}`.slice(0, 63)
        : `CredLoop Shield: protecting${degrade}`,
    };
    // precedence: master off > tray pause > exposure countdown > protecting.
    let tip;
    if (!this.armed) tip = 'CredLoop Shield: copies NOT swapped - re-arm from the dashboard';
    else if (this.paused) tip = `CredLoop Shield: PAUSED - copies left untouched${degrade}`.slice(0, 63);
    else tip = tips.on;
    // green only while copies are actually swapped, never a green lie.
    this.helper.send({ c: 'state', mode: this.armed && !this.paused ? 'on' : 'down', tip });
    return left;
  }

  /** TTL-bound staged probe. failures report unknown, never current. */
  _checkUpdate(force = false) {
    const t = this.now();
    if (!force && this.updateCheckedAt && t - this.updateCheckedAt < UPDATE_CHECK_TTL_MS) return this.updateStatus;
    let next;
    try { next = this.updateProbe({ repoRoot: this.repoRoot }); } catch { next = { staged: false, known: false, repo: null, deployed: null }; }
    this.updateStatus = next && typeof next === 'object' ? next : { staged: false, known: false };
    this.updateCheckedAt = t;
    return this.updateStatus;
  }

  /** tray "cloak update": the click is the human act, one UAC prompt, no service route. */
  /* Queue and verify the update through Shield. */
  async _runServiceUpdate() {
    if (this.updating || this._handedOver) return false;
    const status = this._checkUpdate(true);
    if (!status.staged) {
      this._toast('CredLoop update', status.known ? 'Already up to date.' : 'Could not read the build stamp - update unavailable.', status.known ? 'info' : 'warn');
      return false;
    }
    this.updating = true;
    this._publish(); // refresh the tray status line while the install runs
    this._toast('CredLoop update', 'Windows will ask permission once to install the new build and restart CloakService.');
    this.logger.event('cloak-update-started', {});
    try {
      const result = await this.updateLauncher(this.repoRoot);
      const ok = !!(result && result.ok);
      if (ok) {
        this._toast('CredLoop update', 'New build installed. CloakService restarted and passed its health check.', 'ok');
        this.logger.event('cloak-update-ok', {});
      } else {
        // say what happened in words: a declined UAC is not a failure to report as one (2026-11-29).
        const out = String((result && result.output) || '');
        const verdict = /(?:CredLoop|Cloak) update did not install:[^\r\n]*/.exec(out);
        const cancelled = /update cancelled/i.test(out);
        this.updateCancelled = cancelled;
        const detail = result && result.code !== null && result.code !== undefined ? ` (exit ${result.code})` : '';
        const text = cancelled
          ? 'Update cancelled - the previous build is still running.'
          : verdict
            ? verdict[0]
            : `Update failed${detail} - the previous build is still running.`;
        this._toast('CredLoop update', text, cancelled ? 'warn' : 'error');
        this.logger.security('cloak-update-failed', { code: result ? result.code : null });
      }
      this._checkUpdate(true); // the stamp changed on success; refresh the menu label
      this.updating = false;
      this._publish();
      // come back by ourselves with the new build.
      if (ok && typeof this.options.onUpdateInstalled === 'function') {
        this._toast('CredLoop Shield', 'New build installed. The Shield is restarting itself.', 'info');
        this._handedOver = true; // this process is handing over; no second install from here
        this.options.onUpdateInstalled();
      }
      return ok;
    } catch (e) {
      this.updating = false;
      this._toast('CredLoop update', `Update could not start: ${String(e && e.message || e).slice(0, 120)}`, 'error');
      this.logger.security('cloak-update-error', { message: String(e && e.message || e).slice(0, 120) });
      this._publish();
      return false;
    }
  }

  _publish() {
    const lockLeft = this._sendState();
    const undoLeft = this.undo ? Math.max(0, Math.ceil((this.undo.expiresAt - this.now()) / 1000)) : 0;
    const update = this._checkUpdate();
    this._publishedUpdateKey = updateKeyOf(update);
    this.helper.send({
      c: 'menu',
      undo: undoLeft > 0,
      off: !this.armed,
      armed: this.armed,
      paused: this.paused,
      // the tray owns the pause: the service stores what this frame reports, never commands it.
      pasteLock: this.lockActive,
      pasteLockSeconds: lockLeft,
      revealMode: this.revealMode || 'decoy',
      // keys overview (owner ask 2026-11-30): reference short form plus host, never the key or url path.
      vendors: this.vault && typeof this.vault.recent === 'function'
        ? this.vault.recent(10).map((r) => ({
            label: `${String(r.reference || '').replace(/^(?:CLOAK_REF_|CREDLOOP-)/, '').slice(0, 10)}...  ${r.upstream && r.upstream.host ? '-> ' + r.upstream.host : '(not paired - copy its URL, then re-copy the key)'}`,
          }))
        : [],
      updateStaged: !!update.staged,
      updateKnown: !!update.known,
      updateVersion: update.version || '',
    });
    this._reportPaused();
  }

  /** report the tray pause (shield scope). never awaited, the poll carries it back. */
  _reportPaused() {
    const client = this.commandClient;
    if (!client || typeof client.request !== 'function') return;
    if (this._reportedPaused === this.paused) return;
    this._reportedPaused = this.paused;
    Promise.resolve(client.request('POST', '/admin/shield/state', { paused: this.paused }))
      .catch(() => { this._reportedPaused = null; });
  }
}

module.exports = { Shield, BLOCK_NOTICE };
