'use strict';

const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const { matchesBinding } = require('../../cloak-core/integrationPlan');
const { stripValues } = require('../../cloak-core/appInventory');
const NEXT = require('../http/next');

function createConnectionsDisconnect({
  logger, sendJson, connectionState, syncSecrets, mutationScan, scanResultCache, keyRows, deleteAppKey,
  modelCalls, refreshScan, registry, cloakOneKey, computeRouting, ctx, historyStore, secretsById,
  uncloakOneKey, scanApps, buildVaultView, keyIdSecret, scanRootsFor, deleteCredentialRecord,
  withKnownApps,
}) {
  return async function route(req, res, url, scope) {
    const remove = url.pathname === '/admin/apps/remove-provider';
    const reconnect = url.pathname === '/admin/apps/reconnect';
    if (req.method === 'POST' && (remove || reconnect || url.pathname === '/admin/apps/uncloak')) {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-uncloak-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Disconnecting an app is a dashboard action.' });
      }
      if (connectionState.cloakAllBusy) return sendJson(res, 429, { error: 'cloak_all_in_progress' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const appId = payload && payload.app;
      const keyId = payload && payload.keyId;
      const targetId = payload && payload.targetId;
      const file = payload && payload.file;
      const context = payload && payload.context;
      const restoreForRemoval = url.pathname === '/admin/apps/uncloak' && payload?.restoreForRemoval === true;
      if (typeof appId !== 'string' || !appId || appId.length > 128 || typeof keyId !== 'string' || !keyId || keyId.length > 128 ||
          typeof targetId !== 'string' || !targetId || targetId.length > 128 ||
          typeof file !== 'string' || !file || file.length > 1024 || typeof context !== 'string' || !context || context.length > 512) {
        return sendJson(res, 400, { error: 'invalid_target', detail: 'app, file, context, keyId and targetId are required strings.' });
      }
      connectionState.cloakAllBusy = true;
      try {
        syncSecrets();
        const scan = mutationScan([appId]);
        if (remove && !payload.deleteKey) {
          const app = scan.apps.find(a => a.id === appId);
          const hits = app?.configs.flatMap(c => c.keys).filter(key => key.keyId === keyId &&
            key.file === payload.file && key.context === payload.context && key.baseUrl === payload.baseUrl);
          if (hits?.length !== 1 || !payload.removalToken || hits[0].removalToken !== payload.removalToken || app.needsApproval || app.accountOnly || app.providerLayout?.error)
            return sendJson(res, 409, { error: 'target-changed' });
          const result = require('../../cloak-core/appInventory').removeProvider(hits[0]);
          if (!result.verified || result.error) return sendJson(res, 409, { error: 'remove-unverified' });
          scanResultCache.invalidate();
          return sendJson(res, 200, { status: 'removed' });
        }
        const matches = keyRows(scan).filter(({ app, k }) => app.id === appId && k.keyId === keyId &&
          k.targetId === targetId && k.file === file && k.context === context);
        if (matches.length !== 1) return sendJson(res, 409, { error: 'target-changed' });
        const { app: hitApp, k } = matches[0] || {};
        if (!k) return sendJson(res, 404, { error: 'key-not-found', detail: 'Rescan and retry.' });
        if (hitApp.needsApproval || hitApp.accountOnly || hitApp.providerLayout?.error) return sendJson(res, 409, { error: 'unsafe-target' });
        if (remove) {
          const result = await deleteAppKey(hitApp, k);
          if (!result.ok) return sendJson(res, 409, { error: result.error || 'remove-unverified' });
          if (k.bindingId) modelCalls.delete(k.bindingId);
          scanResultCache.invalidate();
          refreshScan();
          return sendJson(res, 200, { status: 'removed', credentialKept: !!k.credentialId && !!registry.get(k.credentialId) });
        }
        if (reconnect && k.disconnected && k.kind === 'raw' && k.origin === 'consumer') {
          const result = await cloakOneKey({ app: hitApp, k, routing: computeRouting(hitApp, k), changes: [] });
          if (result.status !== 'cloaked') return sendJson(res, 409, { error: result.error || 'reconnect-failed' });
          scanResultCache.invalidate();
          return sendJson(res, 200, { status: 'awaiting-connection', credentialKept: true });
        }
        if (k.status !== 'cloaked') {
          return sendJson(res, 409, { error: 'not-cloaked', status: k.status, detail: 'This key is already raw or broken; there is no cloak connection to remove.' });
        }
        if (req._historyOperation) Object.assign(req._historyOperation, {
          credentialId: k.credentialId, bindingId: k.bindingId, appName: hitApp.name,
        });
        if (k.source === 'service') {
          try { await ctx.serviceWriter.read(hitApp, k); }
          catch { return sendJson(res, 409, { error: 'service-changed' }); }
        }
        const check = k.source !== 'service' && hitApp.serviceDiscovery && (restoreForRemoval || reconnect || k.origin === 'consumer' || !k.bindingId)
          ? k.overrideReason || await ctx.checkDesktop(hitApp, k.providerId, k) : null;
        if (check === 'request-active' || ctx.requestActive(k.bindingId, k.credentialId)) {
          return sendJson(res, 409, { error: 'request-active', detail: 'Wait for the current request to finish, then retry.' });
        }
        if (check === 'activity-unknown') {
          return sendJson(res, 409, { error: check, detail: 'Could not verify session activity. Check the running app and retry.' });
        }
        if (check) return sendJson(res, 409, { error: 'service-changed', detail: 'Run Deep Scan before changing this connection.' });
        if (reconnect || (!restoreForRemoval && k.bindingId && k.origin !== 'consumer')) {
          const rec = registry.getByReference(k.reference);
          if (!rec?.bindingId || hitApp.missing || hitApp.needsApproval || !matchesBinding(hitApp, k, rec) ||
              k.baseUrl !== k.refUrl || reconnect !== !!k.disconnected || k.origin === 'consumer') {
            return sendJson(res, 409, { error: 'binding-changed', detail: 'Rescan this app before trying again.' });
          }
          if (!registry.setDisconnected(rec.id, rec.bindingId, k.reference, !reconnect)) {
            return sendJson(res, 409, { error: 'binding-changed' });
          }
          scanResultCache.invalidate();
          modelCalls.delete(k.bindingId);
          const status = reconnect ? 'awaiting-connection' : 'disconnected';
          historyStore.append({ kind: 'event', event: { action: reconnect ? 'reconnect' : 'disconnect', subject: appId, verdict: 'success', reason: status } });
          return sendJson(res, 200, { status, credentialKept: true, app: appId, keyId });
        }
        const rawValue = k.credentialId ? secretsById.get(k.credentialId) : undefined;
        if (rawValue === undefined) {
          return sendJson(res, 409, { error: 'secret-unreadable', detail: 'The vault holds no value for this reference, so the real key cannot be restored from it.' });
        }
        const entry = await uncloakOneKey({ app: hitApp, k, rawValue, changes: [], pause: payload.disconnect === true });
        if (entry.status !== 'raw') {
          historyStore.append({ kind: 'event', event: { action: 'uncloak', subject: entry.reference, verdict: 'blocked', reason: entry.error } });
          return sendJson(res, entry.status === 'skipped' ? 409 : 500, { status: entry.status, error: entry.error, credentialKept: true, keyId: k.keyId, app: appId });
        }
        if (k.source !== 'service' && hitApp.providerLayout?.desktop) await ctx.refreshDesktop(hitApp, k.providerId, registry.get(k.credentialId)?.upstream?.baseUrl);
        if (restoreForRemoval || payload.disconnect === true) {
          modelCalls.delete(k.bindingId);
          scanResultCache.invalidate();
          historyStore.append({ kind: 'event', event: { action: 'disconnect', subject: appId, verdict: 'success', reason: 'restored-to-app' } });
          return sendJson(res, 200, { status: 'disconnected', credentialKept: true });
        }
        const after = scanApps(buildVaultView(), { keyIdSecret, values: true, ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl });
        modelCalls.delete(k.bindingId);
        let still = false;
        for (const a of after.apps) {
          if (a.serviceKeys?.some(s => s.credentialId === k.credentialId)) still = true;
          for (const cfg of a.configs) {
            for (const kk of cfg.keys) {
              if ((kk.status === 'cloaked' || kk.status === 'mismatch-ref-url') && kk.credentialId === k.credentialId) still = true;
            }
          }
        }
        const retained = registry.get(k.credentialId);
        still ||= !!(retained?.bindings?.length || retained?.pausedSlots?.length);
        // Keep credentials that are still used by another slot.
        if (!still) deleteCredentialRecord(k.credentialId, false, { instantForget: false });
        scanResultCache.invalidate();
        historyStore.append({ kind: 'event', event: { action: 'uncloak', subject: entry.reference, verdict: 'success', reason: appId } });
        logger.event('apps-uncloak', { app: appId, credentialKept: still });
        return sendJson(res, 200, { status: 'raw', verified: entry.verified, credentialKept: still, keyId: k.keyId, app: appId, scan: stripValues(withKnownApps(after)) });
      } finally {
        connectionState.cloakAllBusy = false;
      }
    }
    return NEXT;
  };
}

module.exports = { createConnectionsDisconnect };
