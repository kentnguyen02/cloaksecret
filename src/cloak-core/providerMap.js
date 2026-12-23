'use strict';

// D8 stage 2 (owner plan 2026-12-11): <dataDir>/provider-map.json is a stored VIEW of the
// scan, never the source of truth. It is regenerated on every scan and never read back.
// It holds no raw value, no key prefix, no key length and no keyId: a persisted keyId
// would be an offline confirmation oracle under the per-boot HMAC secret (M2).
const fs = require('node:fs');
const path = require('node:path');

const SCHEMA_VERSION = 1;
const MAP_FILENAME = 'provider-map.json';
// one fixed constant for every entry, never derived from the value (no prefix, no length).
const MASK = '\u2022\u2022\u2022\u2022\u2022\u2022';

function providerMapPath(dataDir) {
  return path.join(dataDir, MAP_FILENAME);
}

function relOf(root, p) {
  if (!root || !p) return null;
  const rel = path.relative(root, p).split(path.sep).join('/');
  return rel || path.basename(p);
}

// the row's own join evidence: an endpoint read from another file or through a
// provider id / env binding is id-linkage, an endpoint in the key's own block is co-location.
// D8 stage 5: a structural join already decided the pairing, so the heuristic only fills gaps.
function pairingOf(k) {
  if (k.pairing === 'co-location' || k.pairing === 'id-linkage') return k.pairing;
  if (!k.baseUrl && !k.urlPresent) return null;
  if (k.boundFile && k.file && path.resolve(k.boundFile) !== path.resolve(k.file)) return 'id-linkage';
  if (k.yamlBlockUrl) return 'id-linkage';
  if (k.providerBlock && !k.envFileUrl) return 'id-linkage';
  return 'co-location';
}

// the files that contributed to the row: the structural join names them exactly, otherwise
// the key file plus the binding / bridge file when the join crossed files.
function sourcesOf(k) {
  if (Array.isArray(k.sources) && k.sources.length) return k.sources.slice();
  const out = [];
  const add = (p) => { if (p && !out.includes(p)) out.push(p); };
  add(k.rel);
  if (k.boundFile) add(relOf(k.root, k.boundFile));
  return out;
}

function buildProviderMap(apps, { generatedAt } = {}) {
  return {
    schemaVersion: SCHEMA_VERSION,
    generatedAt: generatedAt || new Date().toISOString(),
    apps: (apps || []).filter(a => a && a.id).map(a => ({
      id: a.id,
      tier: a.tier || null,
      origin: a.origin || null,
      providers: (a.configs || []).flatMap(c => c.keys || []).map(k => ({
        mask: MASK,
        status: k.status,
        endpoint: k.baseUrl || null,
        pairing: pairingOf(k),
        sources: sourcesOf(k),
      })),
    })),
  };
}

// atomic tmp+rename: a failed write leaves the previous file intact. never throws, so a
// scan or a cloak response never breaks on the view. the failure is named by the caller.
function writeProviderMap(dataDir, apps, { logger = null, generatedAt = null, fsImpl = fs } = {}) {
  const target = providerMapPath(dataDir);
  const tmp = `${target}.tmp-${process.pid}`;
  try {
    const map = buildProviderMap(apps, { generatedAt });
    fsImpl.writeFileSync(tmp, JSON.stringify(map, null, 2) + '\n', { mode: 0o600 });
    fsImpl.renameSync(tmp, target);
    return { ok: true, path: target };
  } catch (e) {
    try { fsImpl.rmSync(tmp, { force: true }); } catch { /* best effort */ }
    const error = String((e && e.message) || e).slice(0, 200);
    try { if (logger && typeof logger.event === 'function') logger.event('provider-map-write-failed', { error }); } catch { /* logging is best effort */ }
    return { ok: false, error, path: target };
  }
}

module.exports = {
  SCHEMA_VERSION, MAP_FILENAME, MASK, providerMapPath, buildProviderMap, writeProviderMap,
};
