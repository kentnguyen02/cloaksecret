'use strict';

// InstantForget (delete means the scan must never list it again).
// deleting a credential removes vault records only, so the next rescan re-listed the plaintext as a
// new raw row. identities are HMACs under a key derived from the vault key (store.deriveKey), so they
// survive restarts. raw values are never written here.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const FILE_VERSION = 1;
const MAX_ENTRIES = 10000; // (was 5000); a future paid plan may raise it
const MAX_AGE_MS = 180 * 24 * 60 * 60 * 1000; // 180 days, like the config backups

function hmacId(key, kind, parts) {
  return crypto.createHmac('sha256', key).update(kind + '\x00' + parts.join('\x00')).digest('hex');
}

function createInstantForget({ file, key, now = () => Date.now(), maxEntries = MAX_ENTRIES, maxAgeMs = MAX_AGE_MS }) {
  if (!file || !Buffer.isBuffer(key)) throw new Error('instant-forget-config-invalid');
  let byPathId = new Map(); // pathId -> { p, v, ts }
  let valueIds = new Set();

  function load() {
    byPathId = new Map();
    valueIds = new Set();
    let doc;
    try {
      doc = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch {
      return; // missing or corrupted: start empty, never crash the scan
    }
    // the on-disk field keeps its old name readable: renaming it would orphan existing entries
    const entries = doc && (doc.entries || doc.tombstones);
    if (!doc || doc.version !== FILE_VERSION || typeof entries !== 'object' || !entries) return;
    const cutoff = now() - maxAgeMs;
    for (const entry of Object.values(entries)) {
      if (!entry || typeof entry.p !== 'string') continue;
      const ts = Number(entry.ts) || 0;
      if (ts && ts < cutoff) continue; // aged out like the config backups
      byPathId.set(entry.p, entry);
      if (typeof entry.v === 'string') valueIds.add(entry.v);
    }
    prune(); // the owner cap and age rule hold at load too, not only on the next write
  }

  // WP8g (finding 10): one eviction rule for memory and disk, oldest by ts first.
  function prune() {
    const cutoff = now() - maxAgeMs;
    for (const entry of [...byPathId.values()]) {
      if (entry.ts && entry.ts < cutoff) byPathId.delete(entry.p); // aged out like the config backups
    }
    if (byPathId.size > maxEntries) {
      const rows = [...byPathId.values()].sort((a, b) => (a.ts || 0) - (b.ts || 0));
      for (let i = 0; i < rows.length - maxEntries; i++) byPathId.delete(rows[i].p);
    }
    valueIds = new Set();
    for (const entry of byPathId.values()) if (typeof entry.v === 'string') valueIds.add(entry.v);
  }

  function persist() {
    prune();
    const doc = { version: FILE_VERSION, entries: {} };
    for (const entry of byPathId.values()) doc.entries[entry.p] = entry;
    const tmp = file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(doc));
    fs.renameSync(tmp, file);
  }

  function remember({ rows, value }) {
    const ts = now();
    const valueId = typeof value === 'string' && value ? hmacId(key, 'v', [value]) : null;
    const beforePaths = new Map([...byPathId].map(([p, e]) => [p, { ...e }]));
    const beforeValues = new Set(valueIds);
    let added = false;
    for (const row of rows || []) {
      if (!row || typeof row.file !== 'string' || !row.file || typeof row.context !== 'string') continue;
      const p = hmacId(key, 'p', [row.file, row.context]);
      if (byPathId.has(p)) {
        if (valueId && !byPathId.get(p).v) { byPathId.get(p).v = valueId; added = true; }
        continue;
      }
      byPathId.set(p, { p, v: valueId, ts });
      if (valueId) valueIds.add(valueId);
      added = true;
    }
    if (added) {
      try {
        persist();
      } catch (e) {
        // an InstantForget entry that is not on disk is not one: roll memory back and say so,
        // or the deleted key re-lists after the next restart.
        byPathId = beforePaths;
        valueIds = beforeValues;
        throw new Error('instant-forget-persist-failed', { cause: e });
      }
    }
    return added;
  }

  /** Scan-time enforcement: rows vaulted to a LIVING credential are never dropped, InstantForget
   *  exists to hide the deleted key's plaintext, not another app's drift. A known value suppresses
   *  that plaintext anywhere; a bare location suppresses its slot only when no value was recorded
   *  at delete time, so a genuinely NEW value at that slot still lists. */
  function matchRow(ident) {
    if (!ident || ident.credentialId) return false;
    if (typeof ident.file === 'string' && typeof ident.context === 'string') {
      const entry = byPathId.get(hmacId(key, 'p', [ident.file, ident.context]));
      if (entry && entry.v == null) return true;
    }
    if (typeof ident.value === 'string' && ident.value) {
      return valueIds.has(hmacId(key, 'v', [ident.value]));
    }
    return false;
  }

  /** Deliberate re-cloak clears: the owner vaulted this key again on purpose, so its path slot
   *  and value identity go away. */
  function forget({ file, context, value }) {
    let removed = false;
    if (typeof file === 'string' && typeof context === 'string') {
      const p = hmacId(key, 'p', [file, context]);
      if (byPathId.delete(p)) removed = true;
    }
    if (typeof value === 'string' && value) {
      const v = hmacId(key, 'v', [value]);
      if (valueIds.has(v)) {
        valueIds.delete(v);
        // never null another slot's v: null means "suppress this location whatever it holds",
        // which would hide a genuinely NEW key there (the documented contract keeps it listed).
        removed = true;
      }
    }
    if (removed) {
      try { persist(); } catch { /* best effort */ }
    }
    return removed;
  }

  function size() { return byPathId.size; }

  load();
  return { remember, matchRow, forget, size };
}

module.exports = { createInstantForget };
