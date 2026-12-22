'use strict';

// shield's view of the vault. inline: the same files as the service, under the cross-process lock.
// isolated (CLOAK_VAULT_MODE=isolated): the vault belongs to the service user and is unreadable
// here, so everything goes through the token-gated service api. boundary tests: no network here.

const { SecretStore } = require('../cloak-core/store');
const { Registry } = require('../cloak-core/registry');
const { storeDetectedSecret } = require('../cloak-core/vault');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const net = require('node:net');

/** 5 s: bound how long a built plaintext map may sit in shield memory (M15 residency). */
const STORED_MAP_TTL_MS = 5000;

// mode.json wins over CLOAK_VAULT_MODE (P2 audit). the env decides only when no marker exists.
function detectVaultMode(dataDir) {
  try {
    const marker = JSON.parse(fs.readFileSync(path.join(dataDir, 'mode.json'), 'utf8'));
    if (marker.mode === 'isolated') return 'isolated';
    if (marker.mode === 'inline') return 'inline';
  } catch { /* no/unreadable marker: the env decides */ }
  if (process.env.CLOAK_VAULT_MODE === 'isolated') return 'isolated';
  return 'inline';
}

class ShieldVault {
  setPipe(pipeName) {
    if (this.client && typeof this.client.setPipe === 'function') this.client.setPipe(pipeName);
  }

  constructor(dataDir, { storeOptions = {}, storedMapTtlMs = null } = {}) {
    if (detectVaultMode(dataDir) === 'isolated') {
      const { VaultClient } = require('../cloak-core/vaultClient');
      this.mode = 'isolated';
      this.client = new VaultClient({ dataDir, kind: 'shield' });
      this.store = null;
      this.registry = null;
      this._recentCache = [];
      return;
    }
    this.mode = 'inline';
    this.store = new SecretStore(dataDir, storeOptions);
    this.registry = new Registry(dataDir, { masterKeyProvider: () => this.store.masterKey });
    this.storedMapTtlMs = storedMapTtlMs ?? STORED_MAP_TTL_MS;
    this._storedCache = null; // { sig, map, at, evict }, see storedMap()
  }

  // value -> reference for stored credentials. empty in isolated mode: values never cross.
  // M15 (audit 2026-11-10): cached under a vault signature, any write to secrets.enc or the
  // registry forces one rebuild. callers treat the map as read-only.
  storedMap() {
    if (this.mode === 'isolated') return new Map();
    const sig = this._storedSignature();
    const hit = this._storedCache;
    if (hit && hit.sig === sig && Date.now() - hit.at < this.storedMapTtlMs) {
      hit.at = Date.now(); // sliding window: residency is bounded from the LAST use
      this._armEviction(hit);
      return hit.map;
    }
    this.registry.refresh();
    const map = new Map();
    let tampered = 0;
    for (const rec of this.registry.list()) {
      if (!this.store.has(rec.id)) continue;
      try { map.set(this.store.get(rec.id), rec.reference); }
      catch { tampered++; } // M21: a record we cannot read is NOT silently skipped
    }
    const entry = { sig, map, at: Date.now(), evict: null, tampered };
    this._storedCache = entry;
    this._armEviction(entry);
    return map;
  }

  // true when a stored record cannot be read. M21 (audit 2026-11-12): the vault cannot prove
  // "not stored", so vaulting a new copy could duplicate an unrevokable credential.
  hasTamperedEntries() {
    return !!(this._storedCache && this._storedCache.tampered > 0);
  }

  /** drop the cached plaintext map after storedMapTtlMs idle: raw keys must not sit in memory. */
  _armEviction(entry) {
    if (entry.evict) clearTimeout(entry.evict);
    entry.evict = setTimeout(() => {
      if (this._storedCache === entry) this._storedCache = null;
    }, this.storedMapTtlMs);
    entry.evict.unref?.();
  }

  /** Anything that rewrites the vault or the registry must change this signature. */
  _storedSignature() {
    const parts = [];
    for (const p of [this.store.storePath, this.registry.encPath || this.registry.path]) {
      try { const st = fs.statSync(p); parts.push(`${st.mtimeMs}:${st.size}`); }
      catch { parts.push('absent'); } // file not created yet
    }
    return parts.join('|');
  }

  // isolated-mode confirm: one blocking call over the existing secret pipe, 95 s because a human
  // has to read the card. raw pipe client on purpose, the generic 15 s pending timer is too short.
  startSystemConfirm(credId, grant, theme) {
    if (!this.client || !this.client.pipeName) throw new Error('confirm-needs-pipe: the secret pipe is not connected');
    const pipe = this.client.pipeName.startsWith('\\\\')
      ? this.client.pipeName
      : `\\\\.\\pipe\\${this.client.pipeName}`;
    const token = this.client.token;
    return new Promise((resolve, reject) => {
      const sock = net.connect(pipe);
      let buf = '';
      let authed = false;
      let settled = false;
      const finish = (fn, value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { sock.end(); } catch {}
        fn(value);
      };
      const timer = setTimeout(() => finish(reject, new Error('confirm-pipe-timeout')), 95000);
      timer.unref?.();
      sock.on('connect', () => {
        // F06-1: the hello carries the process proof (pid + a held local port). a service booted
        // with a pinned shield refuses a hello without it.
        Promise.resolve(this.client.pipePeerProof ? this.client.pipePeerProof() : null).then((proof) => {
          const hello = { token };
          if (proof) { hello.pid = proof.pid; hello.port = proof.port; }
          try { sock.write(JSON.stringify({ hello }) + '\n'); } catch { /* settled by the error handler */ }
        });
      });
      sock.on('data', (d) => {
        buf += String(d);
        let i;
        while ((i = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, i);
          buf = buf.slice(i + 1);
          let msg;
          try { msg = JSON.parse(line); } catch { continue; }
          if (!authed) {
            if (msg.ready) {
              authed = true;
              const body = JSON.stringify({ credId, grant, theme });
              sock.write(JSON.stringify({ id: 1, method: 'POST', url: '/admin/reveal/confirm/start', body }) + '\n');
            } else {
              finish(reject, new Error('confirm-pipe-unauthorized'));
            }
            continue;
          }
          if (msg.id === 1) {
            if (msg.error) return finish(reject, new Error('confirm-pipe-' + msg.error));
            const r = msg.result || {};
            if (typeof r.status === 'number' && r.status !== 200) {
              return finish(reject, new Error('confirm-pipe-' + ((r.body && r.body.error) || r.status)));
            }
            return finish(resolve, r.body || r);
          }
        }
      });
      sock.on('error', (e) => finish(reject, e));
      sock.on('close', () => { if (!settled) finish(reject, new Error('confirm-pipe-closed')); });
    });
  }

  // protection core step 4: whole-key reveal over the secret pipe,
  // only after the keyboard-verified card. the pipe runs the real reveal route.
  async reveal(id, grant) {
    if (!this.client || !this.client.pipeName) throw new Error('reveal-needs-pipe: the secret pipe is not connected');
    if (this.mode === 'isolated') {
      // the SYSTEM card already minted the attestation. no /grant call here, a readable token
      // could self-mint.
      if (typeof grant !== 'string' || !/^[0-9a-f]{32}$/.test(grant)) throw new Error('reveal-needs-confirm-grant');
      return this.client.request('POST', `/admin/credentials/${id}/reveal`, { grant });
    }
    // inline dev mints over TCP. the pipe mint path stays retired, its DACL admits the whole user.
    const g = typeof grant === 'string' && /^[0-9a-f]{32}$/.test(grant)
      ? grant : crypto.randomBytes(16).toString('hex');
    await this.client.request('POST', '/admin/reveal/grant', { grant: g, credId: id }, { viaTcp: true });
    return this.client.request('POST', `/admin/credentials/${id}/reveal`, { grant: g });
  }

  async scrub(text) {
    if (this.mode !== 'isolated') throw new Error('scrub-is-isolated-only');
    const r = await this.client.scrub(text);
    return { text: r.text, replacements: r.replacements };
  }

  storeNew(value, provider) {
    if (this.mode === 'isolated') return this.swap(value, provider);
    this.storedMap();
    if (this.hasTamperedEntries()) throw new Error('vault-tampered');
    return storeDetectedSecret({
      registry: this.registry, store: this.store, value, provider, label: 'swapped from clipboard',
    }).reference;
  }

  async swap(value, provider) {
    const ref = await this.client.swap(value, provider);
    this.refreshRecent().catch(() => {});
    return ref;
  }

  async swapFull(value, provider, upstreamUrl = null) {
    const full = await this.client.swapFull(value, provider, upstreamUrl);
    this.refreshRecent().catch(() => {});
    return full;
  }

  recent(limit = 12) {
    if (this.mode === 'isolated') {
      return (this._recentCache || []).slice(0, limit);
    }
    this.registry.refresh();
    return this.registry.list()
      .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
      .slice(0, limit);
  }

  async refreshRecent(limit = 500) {
    if (this.mode !== 'isolated') return this.recent(limit);
    this._recentCache = await this.client.recent(limit);
    return this._recentCache;
  }
}

module.exports = { ShieldVault, detectVaultMode };
