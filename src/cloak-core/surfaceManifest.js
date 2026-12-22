'use strict';

// D8 stage 3 (owner plan 2026-12-11): the surface manifest. A vendor declaration stays inert
// until enrolled here; the manifest carries PATHS only, format is content-derived at scan time
// (formatOf). One validator serves the scanner and enrollment so the two can never disagree.
// The HMAC seal is integrity DETECTION over declared paths, never a security boundary: the
// inline manifest is same-user writable, the reach it can buy is bounded by stage 4's filters.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { AGENT_CATALOG } = require('./agentCatalog');
const { atomicWriteFileSync } = require('./filelock');

const SURFACE_FILENAME = 'cloak-surface.json';
const SURFACE_VERSION = 1;
const MAX_SEGMENTS = 4;       // path segments from the profile root
const PROBE_DEPTH = 1;        // files are probed only at depth 1 below the declared dir (stage 4)
const MAX_MANIFEST_BYTES = 64 * 1024;
const SEAL_LABEL = 'surface-manifest'; // caller derives the key: store.deriveKey(SEAL_LABEL)

const REASON = {
  scope: 'manifest-scope-refused',
  seal: 'manifest-seal-invalid',
  invalid: 'manifest-entry-invalid',
};

// ---- validation -------------------------------------------------------------------------

// one app id -> its catalog row; unknown ids never enroll.
function catalogRow(app, catalog) {
  return (catalog || AGENT_CATALOG).find(e => e.id === app) || null;
}

// Relative path only: no absolute, no ~, no drive root, no .., no UNC, no whole home.
// Returns the normalized parts so every later check sees one spelling.
function scopePath(raw) {
  if (typeof raw !== 'string') return { ok: false };
  const p = raw.trim();
  if (!p) return { ok: false };
  if (p.startsWith('~')) return { ok: false };
  if (/^[a-zA-Z]:/.test(p)) return { ok: false };            // drive root or drive-relative
  if (/^[\\/]/.test(p)) return { ok: false };                // absolute, and // is UNC
  if (/[\0\r\n]/.test(p)) return { ok: false };
  const parts = p.split(/[\\/]+/).filter(Boolean);
  if (!parts.length) return { ok: false };                   // whole home
  if (parts.some(s => s === '..' || s === '.')) return { ok: false };
  return { ok: true, parts, path: parts.join('/') };
}

// The shared rule set. Precedence when the caller also checks the seal is documented in
// readSurfaceManifest: scope, then seal, then validity. This function owns scope and validity.
function validateEntry(entry, opts = {}) {
  const app = entry && typeof entry.app === 'string' ? entry.app : '';
  const rawPath = entry && typeof entry.path === 'string' ? entry.path : '';
  const scope = scopePath(rawPath);
  if (!scope.ok) return { ok: false, app, path: rawPath, reason: REASON.scope };
  const row = catalogRow(app, opts.catalog);
  if (!row) return { ok: false, app, path: rawPath, reason: REASON.invalid };
  const base = scope.parts[scope.parts.length - 1].toLowerCase();
  const names = [row.id, ...(row.bins || [])].map(n => String(n).toLowerCase());
  if (!names.includes(base)) return { ok: false, app, path: rawPath, reason: REASON.invalid };
  if (scope.parts.length > MAX_SEGMENTS) return { ok: false, app, path: rawPath, reason: REASON.invalid };
  return { ok: true, app, path: scope.path };
}

// ---- seal -------------------------------------------------------------------------------

// Canonical bytes: app+path pairs in file order. Stamps, timestamps and every other field are
// deliberately outside the seal, and no value-derived byte ever enters it.
function canonicalPaths(entries) {
  return JSON.stringify((entries || []).map(e => [String(e && e.app || ''), String(e && e.path || '')]));
}

function sealEntries(entries, key) {
  if (!Buffer.isBuffer(key) || key.length === 0) return null;
  return crypto.createHmac('sha256', key).update(canonicalPaths(entries), 'utf8').digest('hex');
}

// ---- reader -----------------------------------------------------------------------------

function fileRefusal(manifestPath, reason) {
  return {
    present: true, path: manifestPath, seal: 'invalid', declared: [],
    entries: [], refusals: [{ app: 'manifest-surface', path: manifestPath, reason }],
  };
}

// Reads the operative manifest. Fail closed: an unreadable/invalid file or a bad seal refuses
// every entry; one bad entry refuses only itself. Scope is named before seal, seal before
// validity (owner-accepted precedence, plan 2026-12-11).
function readSurfaceManifest({ manifestPath, key = null, catalog = AGENT_CATALOG } = {}) {
  const file = manifestPath;
  let raw;
  try {
    const st = fs.statSync(file);
    if (!st.isFile() || st.size > MAX_MANIFEST_BYTES) return fileRefusal(file, REASON.invalid);
    raw = fs.readFileSync(file, 'utf8');
  } catch (e) {
    if (e && e.code === 'ENOENT') return { present: false, path: file, seal: 'missing', declared: [], entries: [], refusals: [] };
    return fileRefusal(file, REASON.invalid);
  }
  let doc;
  try { doc = JSON.parse(raw); } catch { return fileRefusal(file, REASON.invalid); }
  if (!doc || typeof doc !== 'object' || doc.version !== SURFACE_VERSION || !Array.isArray(doc.entries)) {
    return fileRefusal(file, REASON.invalid);
  }
  const declared = doc.entries.map(e => ({ app: e && typeof e.app === 'string' ? e.app : '', path: e && typeof e.path === 'string' ? e.path : '' }));
  const refusals = [];
  const scoped = [];
  for (let i = 0; i < doc.entries.length; i++) {
    if (scopePath(declared[i].path).ok) scoped.push(i);
    else refusals.push({ ...declared[i], reason: REASON.scope });
  }
  const expected = sealEntries(doc.entries, key);
  const sealOk = !!(expected && typeof doc.seal === 'string' && doc.seal === expected);
  const seal = !key ? 'unavailable' : (sealOk ? 'ok' : 'invalid');
  if (!sealOk) {
    for (const i of scoped) refusals.push({ ...declared[i], reason: REASON.seal });
    return { present: true, path: file, seal, declared, entries: [], refusals };
  }
  const entries = [];
  for (const i of scoped) {
    const v = validateEntry(doc.entries[i], { catalog });
    if (v.ok) entries.push({ ...doc.entries[i], app: v.app, path: v.path });
    else refusals.push({ app: v.app, path: v.path, reason: v.reason });
  }
  return { present: true, path: file, seal, declared, entries, refusals };
}

// ---- writer and enrollment --------------------------------------------------------------

function normalizeEntries(entries) {
  const byId = new Map();
  for (const e of entries || []) {
    const scope = scopePath(e && e.path);
    if (!scope.ok) continue;
    const row = {
      app: String(e.app),
      path: scope.path,
      ...(typeof e.enrolledFrom === 'string' ? { enrolledFrom: e.enrolledFrom } : {}),
      ...(typeof e.enrolledAt === 'string' ? { enrolledAt: e.enrolledAt } : {}),
    };
    byId.set(row.app + '\0' + row.path, row);
  }
  return [...byId.values()].sort((a, b) => (a.app === b.app ? a.path.localeCompare(b.path) : a.app.localeCompare(b.app)));
}

function writeSurfaceManifest({ manifestPath, entries, key }) {
  const normalized = normalizeEntries(entries);
  const seal = sealEntries(normalized, key);
  if (!seal) throw new Error('surface-seal-key-unavailable: the vault master key is required to seal the manifest');
  fs.mkdirSync(path.dirname(manifestPath), { recursive: true });
  atomicWriteFileSync(manifestPath, JSON.stringify({ version: SURFACE_VERSION, entries: normalized, seal }, null, 2) + '\n');
  return { version: SURFACE_VERSION, entries: normalized, seal };
}

// The vendor file is never trusted as a manifest: it only supplies paths, the app comes from
// the catalog. Accepted shapes: entries[] / paths[] / path, bare array; items are strings or
// { app?, path }.
function parseVendorDeclaration(text, app) {
  let doc;
  try { doc = JSON.parse(String(text || '')); } catch { throw new Error('vendor-declaration-invalid-json'); }
  const items = Array.isArray(doc) ? doc
    : (doc && Array.isArray(doc.entries) ? doc.entries
      : (doc && Array.isArray(doc.paths) ? doc.paths
        : (doc && typeof doc.path === 'string' ? [doc.path] : null)));
  if (!items) throw new Error('vendor-declaration-invalid: expected entries[], paths[] or path');
  const out = [];
  for (const item of items) {
    if (typeof item === 'string') out.push({ app, path: item });
    else if (item && typeof item === 'object' && typeof item.path === 'string') {
      out.push({ app: typeof item.app === 'string' && item.app ? item.app : app, path: item.path });
    }
  }
  if (!out.length) throw new Error('vendor-declaration-invalid: no entries');
  return out;
}

// Enroll one app. An existing valid manifest keeps its other apps; an unverifiable one is
// dropped (it was never honored) so enrollment is the named fix for a seal mismatch.
function enrollSurface({ manifestPath, app, from, entries, key, now = new Date().toISOString() }) {
  if (!catalogRow(app)) throw new Error(`${REASON.invalid}: unknown app ${JSON.stringify(app)}`);
  if (!Array.isArray(entries) || !entries.length) throw new Error(`${REASON.invalid}: no entries`);
  const stamped = [];
  for (const e of entries) {
    const entry = { app: e && e.app ? e.app : app, path: e && e.path };
    if (entry.app !== app) throw new Error(`${REASON.invalid}: an entry for ${entry.app} cannot be enrolled under ${app}`);
    const v = validateEntry(entry);
    if (!v.ok) throw new Error(`${v.reason}: ${entry.app} ${JSON.stringify(entry.path)}`);
    stamped.push({ app: v.app, path: v.path, enrolledFrom: from, enrolledAt: now });
  }
  const existing = readSurfaceManifest({ manifestPath, key });
  const keep = existing.present && existing.seal === 'ok' ? existing.entries : [];
  const replacedInvalid = existing.present && existing.seal !== 'ok';
  const merged = normalizeEntries([...keep.filter(e => e.app !== app), ...stamped]);
  const doc = writeSurfaceManifest({ manifestPath, entries: merged, key });
  return { path: manifestPath, entries: doc.entries, seal: 'ok', replacedInvalid };
}

// Removing an entry is a safe direction, but an unverifiable file cannot say what it removes:
// refuse and let re-enrollment replace it.
function revokeSurface({ manifestPath, app, key, history = null }) {
  const existing = readSurfaceManifest({ manifestPath, key });
  if (!existing.present) return { removed: 0, entries: [] };
  if (existing.seal !== 'ok') throw new Error(`${REASON.seal}: re-enroll instead of hand-editing ${manifestPath}`);
  const remaining = existing.entries.filter(e => e.app !== app);
  const removed = existing.entries.length - remaining.length;
  if (removed > 0) {
    writeSurfaceManifest({ manifestPath, entries: remaining, key });
    if (history && typeof history.append === 'function') {
      history.append({
        kind: 'event',
        event: { action: 'manifest-entry-removed', subject: app, verdict: 'success', reason: `${removed} entr${removed === 1 ? 'y' : 'ies'} removed` },
      });
    }
  }
  return { removed, entries: remaining };
}

module.exports = {
  SURFACE_FILENAME, SURFACE_VERSION, MAX_SEGMENTS, PROBE_DEPTH, SEAL_LABEL, REASON,
  validateEntry, sealEntries, readSurfaceManifest, writeSurfaceManifest,
  enrollSurface, revokeSurface, parseVendorDeclaration,
};
