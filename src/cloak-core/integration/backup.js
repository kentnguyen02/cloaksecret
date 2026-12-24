'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { dpapiUnwrap, encryptValue, decryptValue } = require('../store');

// ---- encrypted backups (a real key lives in the vault, the composer memory and the proxy
// process, never as plaintext on disk) ------------------------------------------------------
// every rewrite writes the exact original bytes to .cloakbak-<ts>, wrapped, never a readable copy.
// CLOAKBAK2: AES-256-GCM under the vault master key, config path as AAD. CLOAKBAK1: DPAPI, legacy.
const CLOAKBAK_MARKER = 'CLOAKBAK1:';
const CLOAKBAK2_MARKER = 'CLOAKBAK2:';
let backupKeyProvider = null;
function setBackupKeyProvider(fn) {
  backupKeyProvider = typeof fn === 'function' ? fn : null;
}
function backupKey() {
  let key = null;
  try { key = backupKeyProvider ? backupKeyProvider() : null; } catch { key = null; }
  return key && key.length === 32 ? key : null; // aes-256 key material only
}
function wrapBackup(original, filePath) {
  const key = backupKey();
  if (!key) throw new Error('backup-key-unavailable'); // fail closed: refuse the rewrite
  const rec = encryptValue(key, original, filePath || null);
  return CLOAKBAK2_MARKER + Buffer.from(JSON.stringify(rec), 'utf8').toString('base64');
}
function unwrapBackup(content, filePath) {
  if (typeof content !== 'string') return content;
  if (content.startsWith(CLOAKBAK2_MARKER)) {
    const key = backupKey();
    if (!key) throw new Error('backup-key-unavailable');
    const rec = JSON.parse(Buffer.from(content.slice(CLOAKBAK2_MARKER.length), 'base64').toString('utf8'));
    return decryptValue(key, rec, filePath || null);
  }
  if (content.startsWith(CLOAKBAK_MARKER)) {
    return dpapiUnwrap(Buffer.from(content.slice(CLOAKBAK_MARKER.length), 'base64')).toString('utf8');
  }
  // legacy plaintext backup (pre-2026-11-07), readable for rollback only.
  return content;
}

// ---- write durability, backup retention, write scope (audit 2026-11-28 F04-1/3/4) ----

// backups kept per config (F04-4): the newest few plus the OLDEST, which is the config as it was
// before any cloak touched it. the middle generations are what gets dropped (pruneBackups).
const KEEP_BACKUPS = 5;

// write and FLUSH (F04-3): writeFileSync alone leaves the bytes in the page cache, so a power cut
// before the rename can leave a truncated config the app then opens.
function writeDurableSync(file, data) {
  const fd = fs.openSync(file, 'w', 0o600);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function fsyncDir(dir) {
  let fd;
  try {
    fd = fs.openSync(dir, 'r');
    fs.fsyncSync(fd);
  } catch { /* best effort */ } finally {
    try { fs.closeSync(fd); } catch { /* never opened */ }
  }
}

function backupsOf(file) {
  const dir = path.dirname(file);
  const base = path.basename(file);
  try {
    return fs.readdirSync(dir)
      .filter(f => f.startsWith(base + '.cloakbak-'))
      .map(f => ({ p: path.join(dir, f), t: fs.statSync(path.join(dir, f)).mtimeMs }))
      .sort((a, b) => b.t - a.t)
      .map(b => b.p);
  } catch { return []; }
}

// keep the newest KEEP_BACKUPS-1, the one just made, and the OLDEST backup; prune the middle (F04-4).
// a plain newest-five cap ages out the pre-cloak baseline on exactly the configs that need it.
function pruneBackups(file, keepPath) {
  try {
    const all = backupsOf(file); // newest first
    if (all.length <= KEEP_BACKUPS) return;
    const keep = all.slice(0, KEEP_BACKUPS - 1);
    keep.push(all[all.length - 1]); // the baseline: the oldest generation on disk
    if (keepPath && !keep.includes(keepPath)) keep.push(keepPath);
    for (const p of all) {
      if (keep.includes(p)) continue;
      try { fs.unlinkSync(p); } catch { /* already gone */ }
    }
  } catch { /* retention is best effort */ }
}

// encrypted pre-write backup beside the file. null (not a failure) when no backup key is wired.
function takeBackup(file, text) {
  try {
    const bak = `${file}.cloakbak-${Date.now()}-${require('node:crypto').randomUUID()}`;
    fs.writeFileSync(bak, wrapBackup(text, file), { flag: 'wx', mode: 0o600, flush: true });
    return bak;
  } catch { return null; }
}

module.exports = { setBackupKeyProvider, wrapBackup, unwrapBackup, writeDurableSync, fsyncDir, pruneBackups, takeBackup };
