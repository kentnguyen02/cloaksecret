'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { atomicWriteFileSync } = require('../cloak-core/filelock');
const { encryptValue, decryptValue } = require('../cloak-core/store');

// Keep display hints separate from live slots. No secret, value hash, or write target survives a restart.
function serviceMemory(dir, store, logger) {
  const file = path.join(dir, 'service-sources.enc');
  const key = () => store.deriveKey('service-sources-v1');
  let entries = new Map();
  if (fs.existsSync(file)) {
    try {
      const data = JSON.parse(fs.readFileSync(file, 'utf8'));
      entries = new Map(JSON.parse(decryptValue(key(), data, file).toString('utf8')));
    } catch { logger.security('service-sources-unreadable', {}); }
  }

  function set(id, entry) {
    if (JSON.stringify(entries.get(id)) === JSON.stringify(entry)) return;
    if (entry) entries.set(id, entry);
    else entries.delete(id);
    try {
      const data = encryptValue(key(), Buffer.from(JSON.stringify([...entries])), file);
      atomicWriteFileSync(file, JSON.stringify(data), { mode: 0o600 });
    } catch { logger.security('service-sources-save-failed', {}); }
  }

  function lookup(id, source, scope) {
    const entry = entries.get(id);
    const reg = source.registrations?.[0];
    if (entry && reg && source.registrations.length === 1 && entry.root === reg.root &&
        entry.file === reg.file && entry.scope === scope) return entry;
  }

  function remember(app, source, scope) {
    if (source.discovery?.credentials !== 'verified' || !source.discovery.rememberService ||
        source.registrations?.length !== 1 || app.needsApproval || app.accountOnly) return;
    const { root, file } = source.registrations[0];
    const rows = (app.serviceKeys || []).filter(k => !k.readOnly && k.slotId).map(k => ({
      integration: k.integration, name: k.providerName, slot: k.slotId, kind: k.kind,
      baseUrl: k.baseUrl, builtinId: k.builtinId, disconnected: k.disconnected,
    }));
    if (rows.length || !source.discovery.skippedRows) set(app.id, { root, file, scope, rows });
  }

  function rows(id, source, scope) {
    const entry = entries.get(id);
    if (!entry) return;
    if (entry.root !== source.serviceConfig.root || entry.scope !== scope) return [];
    if (source.registrations?.length && !lookup(id, source, scope)) return [];
    return entry.rows;
  }

  return { lookup, remember, rows, forget: id => set(id, undefined) };
}

module.exports = { serviceMemory };
