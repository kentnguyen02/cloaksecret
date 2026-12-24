'use strict';

const { withSource } = require('../../cloak-core/decryptAudit');

function createCredentialsSync({
  registry, secretsById, store, redactor, logger, vaultDamagedIds, historyStore,
}) {
  // other Cloak processes write the same vault; sync their writes/deletes so the exact-match gate covers the whole vault.
  function syncSecrets() {
    const changed = registry.refresh();
    const live = new Set();
    let synced = 0;
    withSource({ bulk: true, source: 'vault-sync' }, () => {
      for (const rec of registry.list()) {
        live.add(rec.id);
        if (secretsById.has(rec.id) || !store.has(rec.id)) continue;
        try {
          const value = store.get(rec.id);
          secretsById.set(rec.id, value);
          redactor.register(value, rec.id);
          synced++;
        } catch {
          logger.security('store-decrypt-failed', { id: rec.id.slice(0, 12), reason: 'auth-or-missing' });
          vaultDamagedIds.add(rec.id);
        }
      }
    });
    if (synced > 0) {
      historyStore.append({ kind: 'event', event: { action: 'vault-sync', subject: `${synced} credentials decrypted`, verdict: 'success', reason: synced === 1 ? 'one credential' : `${synced} credentials` } });
    }
    if (changed) {
      for (const [id, value] of secretsById) {
        if (!live.has(id)) { redactor.unregister(value); secretsById.delete(id); }
      }
    }
  }
  return {
    syncSecrets,
  };
}

module.exports = { createCredentialsSync };
