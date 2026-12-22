'use strict';

// Owner directory declarations and approved file scopes live in owner-apps.json.
const fs = require('node:fs');
const path = require('node:path');
const { slugOf, titleOf } = require('../cloak-core/naming');

const FILE = 'owner-apps.json';
const MAX_APPS = 64;
// same id grammar as the ledger: an id that fails it means the wipe signal never arms.
const ID_RE = /^[a-z0-9-]{1,64}$/;

function isOverrideConfigFilename(name) {
  return typeof name === 'string' && /^\.?[a-z0-9][a-z0-9._-]{0,79}$/i.test(name)
    && /\.(?:json|ya?ml|env)$/i.test(name)
    && !/(?:^|[._-])(?:backups?|bak|old|orig|save|lock|cloakbak|history|sessions?|conversations?|chats?|logs?)(?:[._-]|$)/i.test(name)
    && !/^\.?(?:mcp(?:[_-]?config)?|con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(name);
}

function normalizeOverrideLayout(value) {
  if (!value || !['env-yaml', 'inline-json', 'split-json'].includes(value.kind)) return null;
  const { kind, catalogue, keyFile, endpointFile } = value;
  if (![catalogue, keyFile, endpointFile].every(isOverrideConfigFilename) || !/\.json$/i.test(catalogue)
    || [keyFile, endpointFile].some(file => file.toLowerCase() === catalogue.toLowerCase())) return null;
  if (kind === 'env-yaml') {
    if (!/\.env$/i.test(keyFile) || !/\.ya?ml$/i.test(endpointFile)) return null;
  } else {
    if (![keyFile, endpointFile].every(file => /\.json$/i.test(file))
      || (keyFile.toLowerCase() === endpointFile.toLowerCase()) !== (kind === 'inline-json')) return null;
  }
  return { kind, catalogue, keyFile, endpointFile };
}

function ownerAppsPath(dataDir) { return path.join(dataDir, FILE); }

/** One row in the pinned schema, or null when the shape is unusable. */
function normalizeRow(v) {
  if (!v || typeof v !== 'object') return null;
  const dir = typeof v.dir === 'string' && v.dir.trim() ? String(v.dir.trim()) : null;
  const id = typeof v.id === 'string' && ID_RE.test(v.id) ? v.id : null;
  if (!dir || !id) return null;
  const name = typeof v.name === 'string' && v.name.trim() ? v.name.trim().slice(0, 80) : id;
  const overrideLayout = normalizeOverrideLayout(v.overrideLayout);
  return { id, name, dir, provenance: 'owner', write: 'supported', pickable: true, multiProvider: true,
    ...(overrideLayout && { overrideLayout }), ...(overrideLayout && v.linked === true && { linked: true }) };
}

function readDoc(dataDir) {
  const empty = { version: 1, apps: [] };
  if (!dataDir) return empty;
  let doc;
  try { doc = JSON.parse(fs.readFileSync(ownerAppsPath(dataDir), 'utf8')); } catch { return empty; }
  if (!doc || typeof doc !== 'object' || !Array.isArray(doc.apps)) return empty;
  const apps = [];
  const seenDir = new Set();
  const seenId = new Set();
  for (const v of doc.apps) {
    const row = normalizeRow(v);
    if (!row || seenId.has(row.id) || seenDir.has(row.dir)) continue;
    seenId.add(row.id);
    seenDir.add(row.dir);
    apps.push(row);
    if (apps.length >= MAX_APPS) break;
  }
  return { version: 1, apps };
}

function writeDoc(dataDir, doc) {
  const file = ownerAppsPath(dataDir);
  const tmp = file + '.tmp-' + process.pid;
  try {
    fs.writeFileSync(tmp, JSON.stringify(doc, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, file);
    return true;
  } catch {
    try { fs.unlinkSync(tmp); } catch { /* never created */ }
    return false;
  }
}

function loadOwnerApps(dataDir) {
  return readDoc(dataDir);
}

function addOwnerApp(dataDir, { dir, name, overrideLayout, appId } = {}) {
  if (!dataDir) return { ok: false, error: 'no_data_dir' };
  const layout = normalizeOverrideLayout(overrideLayout);
  if (overrideLayout !== undefined && !layout) return { ok: false, error: 'invalid_override_layout' };
  const resolved = typeof dir === 'string' && dir.trim() ? path.resolve(dir.trim()) : null;
  if (!resolved) return { ok: false, error: 'invalid_dir' };
  const doc = readDoc(dataDir);
  const requestedId = layout && typeof appId === 'string' && ID_RE.test(appId) ? appId : null;
  if (appId !== undefined && !requestedId) return { ok: false, error: 'unknown_app' };
  const byDir = doc.apps.find(a => a.dir === resolved);
  const byId = requestedId && doc.apps.find(a => a.id === requestedId);
  if ((byDir && byId && byDir !== byId) || (requestedId && byDir?.linked && byDir.id !== requestedId)) {
    return { ok: false, error: 'scope_app_mismatch' };
  }
  const existing = byId || byDir;
  const wanted = typeof name === 'string' && name.trim() ? name.trim().slice(0, 80) : titleOf(path.basename(resolved));
  if (existing) {
    const relink = requestedId && (!existing.linked || existing.id !== requestedId || existing.dir !== resolved);
    if (existing.name !== wanted || relink || (layout && JSON.stringify(existing.overrideLayout) !== JSON.stringify(layout))) {
      existing.name = wanted;
      if (layout) existing.overrideLayout = layout;
      if (relink) Object.assign(existing, { id: requestedId, dir: resolved, linked: true });
      if (!writeDoc(dataDir, doc)) return { ok: false, error: 'write_failed' };
    }
    return { ok: true, app: existing };
  }
  if (doc.apps.length >= MAX_APPS) return { ok: false, error: 'cap_reached' };
  // Room for the collision suffix inside the 64-char ledger id grammar.
  const base = (slugOf(path.basename(resolved)) || 'app').slice(0, 60);
  const taken = new Set(doc.apps.map(a => a.id));
  let id = requestedId || base;
  for (let n = 2; taken.has(id) && n <= MAX_APPS + 1; n++) id = `${base}-${n}`;
  if (!ID_RE.test(id)) return { ok: false, error: 'invalid_id' };
  const row = { id, name: wanted, dir: resolved, provenance: 'owner', write: 'supported', pickable: true, multiProvider: true,
    ...(layout && { overrideLayout: layout }), ...(requestedId && { linked: true }) };
  doc.apps.push(row);
  return writeDoc(dataDir, doc) ? { ok: true, app: row } : { ok: false, error: 'write_failed' };
}

module.exports = { loadOwnerApps, addOwnerApp, isOverrideConfigFilename, normalizeOverrideLayout };
