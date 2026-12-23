'use strict';

// known-apps ledger (owner scope 2026-11-25): the scan only returns apps it can find right now, so an
// app whose config was deleted vanished with its vault keys. this remembers ids for the missing report.
const fs = require('node:fs');
const path = require('node:path');

// app id shape (letters, digits, dash), shared by the write and the new-apps alert so junk ids never enter.
const LEDGER_ID = /^[a-z0-9-]{1,64}$/;

const FILE = 'known-apps.json';
// (WP8f): read the whole file, cap at 128 on write, oldest rows first.
const MAX_APPS = 128;

function ledgerPath(dataDir) { return path.join(dataDir, FILE); }

function readLedger(dataDir) {
  const empty = { version: 1, apps: {} };
  if (!dataDir) return empty;
  let doc;
  try { doc = JSON.parse(fs.readFileSync(ledgerPath(dataDir), 'utf8')); } catch { return empty; }
  if (!doc || typeof doc !== 'object' || !doc.apps || typeof doc.apps !== 'object' || Array.isArray(doc.apps)) return empty;
  const apps = {};
  for (const [id, v] of Object.entries(doc.apps)) {
    if (!/^[a-z0-9-]{1,64}$/.test(id) || !v || typeof v !== 'object') continue;
    const refs = Array.isArray(v.references) ? v.references.filter(r => typeof r === 'string' && /^CLOAK_REF_[A-Z0-9]{1,24}_[0-9a-f]{32}$/.test(r)).slice(0, 64) : [];
    apps[id] = { name: typeof v.name === 'string' ? v.name.slice(0, 80) : id, lastSeen: typeof v.lastSeen === 'string' ? v.lastSeen : null, references: refs };
  }
  return { version: 1, apps };
}

// cap on write: mutates the doc so file, memory and the next read agree.
function capLedger(doc) {
  const ids = Object.keys(doc.apps);
  if (ids.length <= MAX_APPS) return;
  for (const id of ids.slice(0, ids.length - MAX_APPS)) delete doc.apps[id];
}

function writeLedger(dataDir, doc) {
  capLedger(doc);
  const file = ledgerPath(dataDir);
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

function rememberApps(dataDir, apps) {
  const doc = readLedger(dataDir);
  let changed = false;
  const now = new Date().toISOString();
  for (const a of apps || []) {
    if (!a || !a.id || a.missing) continue;
    if (!LEDGER_ID.test(a.id)) continue;
    const refs = [...new Set((a.configs || []).flatMap(c => (c.keys || []).filter(k => k && k.status === 'cloaked' && k.reference).map(k => k.reference)))];
    const prev = doc.apps[a.id];
    // wipe-signal preservation (owner add-and-reload 2026-12-01): an app found with ZERO keys whose
    // ledger entry still holds references had its config wiped outside Cloak, so those references
    // survive. partial removal and a deliberate uncloak replace the list normally.
    const totalKeys = (a.configs || []).reduce((n, c) => n + ((c.keys || []).length), 0);
    const preserved = refs.length === 0 && totalKeys === 0 && prev && (prev.references || []).length > 0;
    const nextRefs = preserved ? prev.references : refs;
    if (!prev || prev.name !== a.name || JSON.stringify(prev.references || []) !== JSON.stringify(nextRefs)) {
      delete doc.apps[a.id]; // last write order: a rewritten row moves to the newest position
      doc.apps[a.id] = { name: a.name || a.id, lastSeen: now, references: nextRefs };
      changed = true;
    }
  }
  if (changed && dataDir) writeLedger(dataDir, doc);
  return doc;
}

// wipe rule (owner add-and-reload): a live app is wiped when the ledger holds >=1 cloaked reference
// and the scan shows zero keys. partial removal is not wiped. call BEFORE rememberApps.
function wipedApps(dataDir, apps) {
  const doc = readLedger(dataDir);
  const out = new Set();
  for (const a of apps || []) {
    if (!a || !a.id || a.missing) continue;
    const entry = doc.apps[a.id];
    if (!entry || !(entry.references || []).length) continue;
    const totalKeys = (a.configs || []).reduce((n, c) => n + ((c.keys || []).length), 0);
    if (totalKeys === 0) out.add(a.id);
  }
  return out;
}

function stampWiped(rows, wipeSet) {
  return (rows || []).map((a) => {
    if (!a) return a;
    const wiped = a.missing === true || (wipeSet && wipeSet.has(a.id));
    return wiped && a.wiped !== true ? { ...a, wiped: true } : a;
  });
}

function missingApps(dataDir, apps) {
  const doc = readLedger(dataDir);
  const now = new Set((apps || []).map(a => a && a.id).filter(Boolean));
  return Object.entries(doc.apps)
    .filter(([id]) => !now.has(id))
    .map(([id, v]) => ({ id, name: v.name, missing: true, lastSeen: v.lastSeen, references: v.references || [], configs: [] }));
}

// new apps since last scan (owner add 2026-11-27). the first run is a baseline, so an empty ledger reports none.
function newApps(dataDir, apps) {
  const doc = readLedger(dataDir);
  const known = Object.keys(doc.apps || {});
  if (!known.length) return [];
  const seen = new Set(known);
  return (apps || [])
    .filter(a => a && a.id && !a.missing && LEDGER_ID.test(a.id) && !seen.has(a.id))
    .map(a => ({ id: a.id, name: a.name || a.id }));
}

function forgetApp(dataDir, appId) {
  if (!dataDir || !/^[a-z0-9-]{1,64}$/.test(String(appId))) return null;
  const doc = readLedger(dataDir);
  const entry = doc.apps[appId];
  if (!entry) return null;
  delete doc.apps[appId];
  return writeLedger(dataDir, doc) ? entry : null;
}

module.exports = { readLedger, rememberApps, missingApps, newApps, forgetApp, wipedApps, stampWiped };
