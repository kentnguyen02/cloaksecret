'use strict';

// Keep the service available until consumer configurations are independent of it.
async function prepareRemoval(url, { out = console.log, confirm, call, selection } = {}) {
  const { serviceCall } = require('./serviceCall');
  const { isProxyUrl } = require('../appInventory');
  const localFetch = (path, init) => fetch(path, { ...init, redirect: 'error', signal: AbortSignal.timeout(60000) });
  call ||= (method, route, data) => serviceCall(url, method, route, data, localFetch);
  const label = s => String(s).replace(/[^a-zA-Z0-9_. -]/g, '?').slice(0, 80);
  async function inventory(expected = []) {
    const unverified = new Set(expected);
    const scan = await call('GET', '/admin/apps/scan?force=1&uninstall=1');
    if (!Array.isArray(scan.apps) || !scan.proxyUrl || !Array.isArray(scan.unresolvedApps)) throw new Error('scan');
    const rows = scan.unresolvedApps.map(app => ({ app, k: { context: 'binding missing from scan' } }));
    for (const app of scan.apps) {
      const keys = [...(app.configs || []).flatMap(c => c.keys || []), ...(app.serviceKeys || [])];
      for (const k of keys) {
        if (k.serviceDuplicate) continue;
        if (k.kind === 'ref' || k.status === 'cloaked' || isProxyUrl(k.baseUrl, scan.proxyUrl)) {
          rows.push({ app: app.id, k });
        } else if (k.kind === 'raw') {
          for (const row of unverified) {
            if (row.app === app.id && row.k.file === k.file && row.k.context === k.context) unverified.delete(row);
          }
        }
      }
    }
    const pending = rows.concat([...unverified]);
    return selection ? pending.filter(row => row.app === selection.id) : pending;
  }
  try {
    const rows = await inventory();
    if (selection && (!rows.length || rows.length !== selection.targets.length ||
        new Set(rows.map(row => row.k.targetId)).size !== rows.length ||
        rows.some(row => !selection.targets.includes(row.k.targetId)))) {
      out('App settings changed. Rescan before restoring.');
      return false;
    }
    if (!rows.length) return true;
    let blocked = false;
    for (const { app, k } of rows) {
      const restore = (k.origin === 'consumer' || k.bindingId) && k.kind === 'ref' && k.status === 'cloaked' &&
        k.keyId && k.targetId && k.file && k.context;
      if (!restore) blocked = true;
      out(label(app) + ' / ' + label(k.providerName || k.provider || k.context) +
        (restore ? ' - restore original key and endpoint' : ' - review in Vault before uninstalling'));
    }
    if (blocked) {
      out('Review unresolved references and endpoints before retrying.');
      return false;
    }
    if (!confirm) confirm = async () => {
      if (!process.stdin.isTTY) return false;
      const rl = require('node:readline/promises').createInterface({ input: process.stdin, output: process.stdout });
      try { return (await rl.question('Restore all listed keys to consumer storage, possibly as plaintext? Vault is retained. [y/N] ')).trim().toLowerCase() === 'y'; }
      finally { rl.close(); }
    };
    if (!await confirm()) return false;
    for (const { app, k } of rows) {
      out('Restoring ' + label(app));
      const result = await call('POST', '/admin/apps/uncloak', {
        app, keyId: k.keyId, file: k.file, context: k.context, targetId: k.targetId, restoreForRemoval: true,
      });
      if (result.status !== 'disconnected' || !result.credentialKept) throw new Error('restore');
    }
    const remaining = await inventory(rows);
    for (const row of remaining) out('Still needs review: ' + label(row.app));
    return !remaining.length;
  } catch {
    out('Setup retained. Check the running Cloak service and rescan Vault. Earlier restores may have completed.');
    return false;
  }
}

module.exports = { prepareRemoval };
