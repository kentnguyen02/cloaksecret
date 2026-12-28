'use strict';

// encrypted local secret store. each value is its own AES-256-GCM ciphertext in secrets.enc; the 32-byte
// master key is DPAPI-wrapped (CurrentUser), so a copied vault does not open on another machine. the
// weak-fallback key file beside the ciphertext makes that vault PORTABLE: the copy travels with its key.
// protects at-rest disclosure only, never same-user processes.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { withFileLock, atomicWriteFileSync } = require('./filelock');
const { auditDecrypt } = require('./decryptAudit');
const { emitHistoryEvent } = require('./history');
const { resolvePowerShell } = require('./psRuntime');

// one fact an owner needs from the mode: whether a copy of the directory opens elsewhere (A5).
function storageModeLabel(mode) {
  if (mode === 'dpapi') return 'machine bound (the key is DPAPI-wrapped for this machine and this Windows user)';
  if (mode === 'weak-fallback') return 'portable (the master key is a plain file beside the ciphertext, so a copy of the vault directory opens on any machine)';
  return String(mode);
}

// replace an inherited DACL with owner+SYSTEM. inheritable has to be set on the data dir, or new children
// inherit an EMPTY DACL. failure is logged and never breaks vault creation: an unlockable vault is worse.
function applyPrivateAcl(target, inheritable) {
  if (process.platform !== 'win32') return;
  const scope = inheritable ? '(OI)(CI)F' : 'F';
  const owner = process.env.USERDOMAIN && process.env.USERNAME
    ? `${process.env.USERDOMAIN}\\${process.env.USERNAME}`
    : (process.env.USERNAME || '');
  const grants = [owner ? `${owner}:${scope}` : null, `SYSTEM:${scope}`].filter(Boolean);
  let res = null;
  try {
    res = spawnSync('icacls.exe', [target, '/inheritance:r', '/grant:r', ...grants], { encoding: 'utf8', windowsHide: true, timeout: 15000 });
  } catch (e) {
    res = { error: e };
  }
  if (res && !res.error && res.status === 0) return;
  const why = String((res && ((res.error && res.error.message) || res.stderr || res.stdout)) || 'icacls failed').trim().slice(0, 300);
  try { emitHistoryEvent('vault-acl', target, 'failed', why); } catch { /* the trail never breaks creation */ }
  try { console.warn(`cloak: could not set the private vault ACL on ${target} (${why})`); } catch { /* no console: history carried it */ }
}

const STORE_VERSION = 1;
// M10 (audit 2026-11-12): covers the 16000-char PEM the detector finds, so anything found can be vaulted.
const MAX_SECRET_CHARS = 16384;

// Only Vault startup may retry a cold PowerShell timeout. Never reuse partial output.
function runDpapi(operation, script, bytes, { retryTimeout = false } = {}) {
  const { exe } = resolvePowerShell();
  const args = ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')];
  const options = { input: bytes.toString('base64'), encoding: 'utf8', timeout: 20000, windowsHide: true };
  let res = spawnSync(exe, args, options);
  if (retryTimeout && res.error?.code === 'ETIMEDOUT') res = spawnSync(exe, args, options);
  if (res.error || res.status !== 0 || !res.stdout || !/^[A-Za-z0-9+/=]+$/.test(res.stdout.trim())) {
    const reason = res.error ? (res.error.code === 'ETIMEDOUT' ? 'timeout' : 'spawn') : (res.status || 'no-output');
    throw new Error('dpapi-' + operation + '-failed:' + reason);
  }
  return Buffer.from(res.stdout.trim(), 'base64');
}

function dpapiWrap(bytes, options) {
  const script = `
$input_b64 = [Console]::In.ReadToEnd().Trim()
$bytes = [Convert]::FromBase64String($input_b64)
Add-Type -AssemblyName System.Security | Out-Null
$p = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Out.Write([Convert]::ToBase64String($p))`;
  return runDpapi('wrap', script, bytes, options);
}

function dpapiUnwrap(wrapped, options) {
  const script = `
$input_b64 = [Console]::In.ReadToEnd().Trim()
$bytes = [Convert]::FromBase64String($input_b64)
Add-Type -AssemblyName System.Security | Out-Null
$u = [System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Out.Write([Convert]::ToBase64String($u))`;
  return runDpapi('unwrap', script, wrapped, options);
}

// F02-5 (audit 2026-11-28): buffers this code owns are wiped. values leaving the module are V8 strings and
// cannot be zeroed; the counters let a probe prove the wipes.
const zeroStats = { plaintextBuffers: 0, masterKeys: 0 };

function zeroBuffer(buf) {
  if (Buffer.isBuffer(buf)) {
    buf.fill(0);
    zeroStats.plaintextBuffers += 1;
  }
  return buf;
}

const liveStores = new Set();
let exitHookInstalled = false;

function installExitHook() {
  if (exitHookInstalled) return;
  exitHookInstalled = true;
  process.once('exit', () => {
    for (const store of liveStores) {
      try { store.zeroize(); } catch { /* never throw from an exit handler */ }
    }
    liveStores.clear();
  });
}

function encryptValue(masterKey, plaintext, aad = null) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', masterKey, iv);
  if (aad !== null && aad !== undefined) cipher.setAAD(Buffer.from(String(aad), 'utf8'));
  const pt = Buffer.from(plaintext, 'utf8');
  let ct;
  try {
    ct = Buffer.concat([cipher.update(pt), cipher.final()]);
  } finally {
    zeroBuffer(pt);
  }
  const tag = cipher.getAuthTag();
  const rec = { iv: iv.toString('base64'), ct: ct.toString('base64'), tag: tag.toString('base64') };
  // the marker says this record was sealed WITH an AAD, so a reader must present the same one.
  if (aad !== null && aad !== undefined) rec.aad = 1;
  return rec;
}

function decryptValue(masterKey, rec, aad = null) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', masterKey, Buffer.from(rec.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(rec.tag, 'base64'));
  if (aad !== null && aad !== undefined) decipher.setAAD(Buffer.from(String(aad), 'utf8'));
  let pt = null;
  try {
    pt = Buffer.concat([decipher.update(Buffer.from(rec.ct, 'base64')), decipher.final()]);
    return pt.toString('utf8');
  } finally {
    zeroBuffer(pt);
  }
}

class SecretStore {
  // preferWeak forces the documented fallback (tests, hosts without OS-backed storage). dpapiWrapFn is the
  // wrap seam; tests inject a failure to prove there is no silent downgrade (M24).
  constructor(dataDir, options = {}) {
    this.dataDir = dataDir;
    this.preferWeak = options.preferWeak === true;
    this.dpapiWrapFn = typeof options.dpapiWrapFn === 'function' ? options.dpapiWrapFn : dpapiWrap;
    this.storePath = path.join(dataDir, 'secrets.enc');
    this.lockPath = path.join(dataDir, 'secrets.enc.lock');
    this.dpapiPath = path.join(dataDir, 'master.key.dpapi');
    this.weakKeyPath = path.join(dataDir, 'master.key.weak-fallback');
    this.masterKey = null;
    this.storageMode = 'uninitialized'; // 'dpapi' | 'weak-fallback'
    this.ciphertexts = new Map(); // credentialId -> {iv,ct,tag}
    this.loadedMtime = 0;
    liveStores.add(this);
    installExitHook();
    this._loadOrCreate();
  }

  // wipe the master key and stop serving (F02-5). call on shutdown; idempotent, and a later read or write
  // throws instead of failing inside the cipher.
  zeroize() {
    if (Buffer.isBuffer(this.masterKey)) {
      this.masterKey.fill(0);
      zeroStats.masterKeys += 1;
    }
    this.masterKey = null;
    liveStores.delete(this);
    return true;
  }

  _requireKey() {
    if (!Buffer.isBuffer(this.masterKey)) throw new Error('store-zeroized');
    return this.masterKey;
  }

  // domain-separated subkey (owner bug 2026-12-02): stable across restarts, unlike per-boot secrets. features
  // that need a persistent HMAC key (InstantForget) use this, never the master key itself.
  deriveKey(label) {
    if (typeof label !== 'string' || !/^[a-z0-9-]{1,64}$/i.test(label)) throw new Error('derive-key-label');
    return crypto.createHmac('sha256', this._requireKey()).update('cloak-subkey:' + label).digest();
  }

  _loadOrCreate() {
    // 4.3 (OWASP re-grade, 2026-11-29): the ACL is applied on EVERY open. icacls is idempotent and
    // applyPrivateAcl never throws, so a read-only dir still opens.
    fs.mkdirSync(this.dataDir, { recursive: true });
    applyPrivateAcl(this.dataDir, true);
    // re-init refusal (audit 2026-11-06): an existing secrets.enc without its key used to get a fresh key
    // silently, orphaning every credential. refuse, never mint over existing data.
    if (fs.existsSync(this.storePath) && !fs.existsSync(this.dpapiPath) && !fs.existsSync(this.weakKeyPath)) {
      throw new Error('vault-reinit-refused: ' + this.storePath + ' exists but its master key file '
        + '(master.key.dpapi / master.key.weak-fallback) is missing. CredLoop will NOT mint a new key '
        + 'silently — that would orphan every stored credential. Restore the key file from backup, '
        + 'run `credloop doctor` to diagnose, or delete the vault ONLY if you accept losing the stored secrets.');
    }
    if (!this.preferWeak && fs.existsSync(this.dpapiPath)) {
      this.masterKey = dpapiUnwrap(fs.readFileSync(this.dpapiPath), { retryTimeout: true });
      this.storageMode = 'dpapi';
    } else if (fs.existsSync(this.weakKeyPath)) {
      this.masterKey = Buffer.from(fs.readFileSync(this.weakKeyPath, 'utf8').trim(), 'hex');
      this.storageMode = 'weak-fallback';
    } else if (!this.preferWeak) {
      this.masterKey = crypto.randomBytes(32);
      try {
        fs.writeFileSync(this.dpapiPath, this.dpapiWrapFn(this.masterKey, { retryTimeout: true }));
        applyPrivateAcl(this.dpapiPath, false);
        this.storageMode = 'dpapi';
      } catch (e) {
        // M24 (audit 2026-11-12): no silent downgrade to a plaintext key, preferWeak has to ask for it.
        throw new Error('master-key-wrap-failed: the vault master key could not be wrapped with '
          + 'DPAPI (CurrentUser) on this machine — ' + (e?.message || e) + '. CredLoop will NOT fall '
          + 'back to a plaintext master key file unless that is explicitly requested.');
      }
    } else {
      this.masterKey = crypto.randomBytes(32);
      fs.writeFileSync(this.weakKeyPath, this.masterKey.toString('hex'), { mode: 0o600 });
      applyPrivateAcl(this.weakKeyPath, false);
      this.storageMode = 'weak-fallback';
    }
    if (fs.existsSync(this.storePath)) {
      this.ciphertexts = this._readDisk();
    } else {
      this._mutate(() => {});
    }
  }

  _readDisk() {
    const out = new Map();
    if (!fs.existsSync(this.storePath)) return out;
    const parsed = JSON.parse(fs.readFileSync(this.storePath, 'utf8'));
    if (parsed.version !== STORE_VERSION) throw new Error('store-version-unsupported');
    for (const [id, rec] of Object.entries(parsed.credentials || {})) out.set(id, rec);
    this.loadedMtime = fs.statSync(this.storePath).mtimeMs;
    return out;
  }

  _mutate(apply) {
    withFileLock(this.lockPath, () => {
      const disk = this._readDisk();
      apply(disk);
      const payload = { version: STORE_VERSION, credentials: Object.fromEntries(disk) };
      atomicWriteFileSync(this.storePath, JSON.stringify(payload, null, 2), { mode: 0o600 });
      this.loadedMtime = fs.statSync(this.storePath).mtimeMs;
      this.ciphertexts = disk;
    });
  }

  _refreshIfChanged() {
    try {
      if (fs.statSync(this.storePath).mtimeMs !== this.loadedMtime) this.ciphertexts = this._readDisk();
    } catch { /* keep what we have */ }
  }

  get storageModeName() { return this.storageMode; }

  get storageModeLabel() { return storageModeLabel(this.storageMode); }

  put(id, plaintext) {
    if (typeof plaintext !== 'string' || plaintext.length === 0) throw new Error('empty-secret');
    if (plaintext.length > MAX_SECRET_CHARS) throw new Error('secret-too-long');
    // M23 (audit 2026-11-12): the id is the AAD, so a ciphertext copied into another slot fails GCM.
    const rec = encryptValue(this._requireKey(), plaintext, id);
    this._mutate((disk) => { disk.set(id, rec); });
  }

  remove(id) {
    this._mutate((disk) => { disk.delete(id); });
  }

  // M26 (audit 2026-11-12): a missing id is a broken vault, not an empty value, so it throws like a tampered
  // record. legacy records read once without the AAD and then re-seal with it unless { readOnly: true }
  // is passed, because an inspector must not rewrite the vault.
  get(id, options = {}) {
    let rec = this.ciphertexts.get(id);
    if (!rec) { this._refreshIfChanged(); rec = this.ciphertexts.get(id); }
    if (!rec) throw new Error('secret-not-found');
    let value;
    if (rec.aad === 1) {
      value = decryptValue(this._requireKey(), rec, id);
    } else {
      value = decryptValue(this._requireKey(), rec);
      if (options.readOnly !== true) this._resealWithAad(id, value);
    }
    auditDecrypt({ id });
    return value;
  }

  _resealWithAad(id, value) {
    try {
      const rec = encryptValue(this._requireKey(), value, id);
      this._mutate((disk) => { if (disk.has(id)) disk.set(id, rec); });
    } catch { /* best effort: the next read migrates it again */ }
  }

  has(id) {
    if (!this.ciphertexts.has(id)) this._refreshIfChanged();
    return this.ciphertexts.has(id);
  }

  ids() { return [...this.ciphertexts.keys()]; }
}

module.exports = { SecretStore, encryptValue, decryptValue, dpapiWrap, dpapiUnwrap, storageModeLabel, MAX_SECRET_CHARS };
