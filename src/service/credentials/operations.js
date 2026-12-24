'use strict';

const path = require('node:path');
const fs = require('node:fs');
const { loadCustomProviders } = require('../../cloak-core/upstreamTable');

function createCredentialsOperations({
  registry, refreshScan, instantForget, store, secretsById, redactor, discovery, keyIdSecret,
  timingSafeEqualStr, dir, logger,
}) {
  // shared deletion steps: registry record, secret, redaction entry, id map. opts.instantForget
  //: owner delete = InstantForget, uncloak/rewind = instantForget:false
  // (a restored key must stay visible).
  function deleteCredentialRecord(id, alreadyRemoved = false, opts = {}) {
    // a second delete of an unknown id is idempotent: no record, no value, no InstantForget entry.
    const existing = alreadyRemoved ? null : registry.get(id);
    if (opts.instantForget !== false && existing) {
      let snap = null;
      try {
        // debug finding #4 (2026-12-04): the scan VIEW cache can hold a pre-op snapshot (and
        // consecutive deletes left scanCache null → rows: []) — InstantForget must record
        // where the value REALLY lives right now, so walk fresh. Deletes are human-gated and
        // rare; the 1.1-1.7s walk is the honest cost of a complete record.
        snap = refreshScan();
      } catch { /* the value identity below still suppresses the plaintext */ }
      const rows = [];
      for (const app of ((snap && snap.apps) || [])) {
        for (const cfg of (app.configs || [])) {
          for (const k of (cfg.keys || [])) {
            if (k.credentialId === id && k.file) rows.push({ file: k.file, context: k.context || '' });
          }
        }
      }
      // throws instant-forget-persist-failed: the caller must refuse the delete, never lose the record
      instantForget.remember({ rows, value: store.get(id) });
    }
    const removed = alreadyRemoved || registry.remove(id);
    store.remove(id);
    const value = secretsById.get(id);
    if (value !== undefined) redactor.unregister(value);
    secretsById.delete(id);
    discovery.scanCache = null;
    return removed;
  }

  // custom providers: providers.json in the vault dir, mtime cache. the client token can never add destinations.
  const providers = { customCache: { mtime: 0, byName: new Map(), errors: [] } };
  const connectionState = { cloakAllBusy: false };

  function buildVaultView() {
    const referenceToRecord = new Map();
    const valuesToReference = new Map();
    const upstreamByReference = new Map();
    for (const summary of registry.list()) {
      const rec = registry.get(summary.id);
      if (!rec || rec.status !== 'active') continue;
      for (const binding of [{ reference: rec.reference }, ...(rec.bindings || [])]) {
        referenceToRecord.set(binding.reference, { id: rec.id, reference: binding.reference, bindingId: binding.id,
          origin: binding.origin, disconnected: binding.disconnected, protocol: binding.protocol, templateApi: binding.templateApi,
          bindings: binding.id ? [binding] : rec.bindings || [], pausedSlots: rec.pausedSlots });
        upstreamByReference.set(binding.reference, rec.upstream ? { baseUrl: rec.upstream.baseUrl, host: rec.upstream.host } : null);
      }
    }
    for (const [id, value] of secretsById) {
      const rec = registry.get(id);
      if (rec) valuesToReference.set(value, rec.reference);
    }
    const byValueId = new Map();
    for (const [value, ref] of valuesToReference) {
      const { valueId } = require('../../cloak-core/appInventory').serviceKeyMetadata(value, keyIdSecret);
      byValueId.set(valueId, referenceToRecord.get(ref));
    }
    return { referenceToRecord, valuesToReference, upstreamByReference, byValueId };
  }
  // raw value -> credential only when every live match routes to the SAME destination.
  // never guess a vendor.
  function recordForRawKey(value) {
    const matches = [];
    for (const [id, secret] of secretsById) {
      if (!timingSafeEqualStr(secret, value)) continue;
      const rec = registry.get(id);
      if (rec && rec.status === 'active' && rec.upstream) matches.push(rec);
    }
    if (!matches.length) return null;
    return new Set(matches.map(r => r.upstream.baseUrl)).size === 1 ? matches[0] : null;
  }

  function customProviders() {
    const f = path.join(dir, 'providers.json');
    let m = 0;
    try { m = fs.statSync(f).mtimeMs; } catch { m = 0; }
    if (m !== providers.customCache.mtime || !providers.customCache.byName) {
      let loaded = { byName: new Map(), errors: [] };
      try {
        loaded = loadCustomProviders(dir);
      } catch (e) {
        loaded = { byName: new Map(), errors: [String(e?.message || e).slice(0, 80)] };
      }
      providers.customCache = { mtime: m, byName: loaded.byName, errors: loaded.errors };
      if (loaded.errors.length) logger.security('custom-providers-invalid', { errors: loaded.errors.slice(0, 5) });
    }
    return providers.customCache.byName;
  }
  return {
    customProviders, buildVaultView, recordForRawKey, connectionState, deleteCredentialRecord, providers,
  };
}

module.exports = { createCredentialsOperations };
