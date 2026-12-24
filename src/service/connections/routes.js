'use strict';

const crypto = require('node:crypto');
const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const { MAX_SECRET_CHARS } = require('../../cloak-core/store');
const { CLOAK_PROTOCOLS, resolveProtocol, sameEndpoint } = require('../../cloak-core/endpointProtocol');
const { dialUpstream } = require('../proxyDial');
const { storeDetectedSecret } = require('../../cloak-core/vault');
const { readLedger, forgetApp } = require('../appLedger');
const NEXT = require('../http/next');

function createConnectionsRoutes({
  logger, sendJson, connectionState, composerValue, repairCapturedEndpoint, resolveUpstreamBinding, syncSecrets, secretsById,
  registry, assertPublicDestination, options, isUnresolvedOnly, store, redactor, installApps,
  historyStore, clipboard, scanResultCache, withKnownApps, refreshScan, scanWithConnections, ctx,
  dataDir, scanApps, buildVaultView, keyIdSecret, scanRootsFor, modelCalls, deleteCredentialRecord,
  serviceMemory,
}) {
  return async function route(req, res, url, scope) {
// ---- App Connect (owner scope 2026-11-24): write ONE key the composer already cloaked -------------
    // into approved configs. A different occupied built-in slot requires explicit confirmation.
    const listModels = url.pathname === '/admin/apps/models';
    if (req.method === 'POST' && (listModels || url.pathname === '/admin/apps/cloak-pick')) {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-pick-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Cloaking into app configs is a dashboard action.' });
      }
      if (connectionState.cloakAllBusy) return sendJson(res, 429, { error: 'cloak_all_in_progress' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      await repairCapturedEndpoint(payload, scope);
      const value = composerValue(payload, scope);
      if (payload?.captureId && !value) return sendJson(res, 409, { error: 'capture-or-destination-changed' });
      const appIds = Array.isArray(payload && payload.apps) ? payload.apps.map(String) : [];
      if (typeof value !== 'string' || !value.length || value.length > MAX_SECRET_CHARS) {
        return sendJson(res, 400, { error: 'invalid_value' });
      }
      if (!listModels && (!appIds.length || appIds.some(a => !a || a.length > 128))) {
        return sendJson(res, 400, { error: 'invalid_apps' });
      }
      const validModel = id => typeof id === 'string' && /^[a-zA-Z0-9_][a-zA-Z0-9_./:@+-]{0,255}$/.test(id) && !id.includes(value);
      if (payload.modelId !== undefined && !validModel(payload.modelId)) {
        return sendJson(res, 400, { error: 'invalid_model', hint: 'Enter a model ID without spaces or leave it blank.' });
      }
      let supplied = typeof (payload && payload.upstreamUrl) === 'string' && payload.upstreamUrl.trim()
        ? payload.upstreamUrl.trim() : undefined;
      let protocol = payload.protocol;
      if (protocol !== undefined && protocol !== 'auto' && !CLOAK_PROTOCOLS.has(protocol)) {
        return sendJson(res, 400, { error: 'unsupported-protocol' });
      }
      if (supplied) {
        const resolved = resolveProtocol({
          url: supplied, selected: protocol === 'auto' ? undefined : protocol,
        });
        if (resolved.protocol && !CLOAK_PROTOCOLS.has(resolved.protocol)) {
          return sendJson(res, 400, { error: 'unsupported-protocol', hint: 'Choose an OpenAI-compatible or Anthropic Messages endpoint.' });
        }
        if (resolved.error === 'invalid-url') return sendJson(res, 400, { error: 'invalid_url', detail: 'Enter a base URL without credentials, a query or a fragment.' });
        if (resolved.error === 'protocol-conflict') {
          return sendJson(res, 200, { success: 0, results: appIds.map(app => ({
            app, status: 'skipped', error: resolved.error, detail: 'The selected API conflicts with this endpoint.',
          })) });
        }
        if (resolved.protocol) {
          supplied = resolved.baseUrl;
          protocol = resolved.protocol;
        }
      }
      if (listModels && (!supplied || !CLOAK_PROTOCOLS.has(protocol))) return sendJson(res, 400, { error: 'protocol-required' });
      const legacyName = payload.displayName === undefined && typeof payload.name === 'string' ? payload.name.trim() : '';
      const wantedName = (typeof payload.displayName === 'string' ? payload.displayName.trim() : legacyName).slice(0, 80);
      let bind = null;
      if (supplied !== undefined) {
        bind = resolveUpstreamBinding(supplied);
        if (!bind.ok) return sendJson(res, 400, { error: 'invalid_url', detail: bind.error });
        syncSecrets();
        const boundElsewhere = [...secretsById].some(([id, v]) => {
          if (v !== value) return false;
          const rec0 = registry.get(id);
          return !!(rec0 && rec0.upstream && !sameEndpoint(rec0.upstream.baseUrl, bind.upstream.baseUrl));
        });
        if (listModels) {
          if (boundElsewhere) return sendJson(res, 409, { error: 'dest-mismatch' });
          const target = new URL(bind.upstream.baseUrl);
          if (target.protocol !== 'https:') return sendJson(res, 400, { error: 'https-required' });
          const dest = await assertPublicDestination(target.href);
          if (!dest.ok || !dest.addrs?.length) return sendJson(res, 400, { error: 'invalid_destination' });
          const anthropic = protocol === 'anthropic';
          const base = target.pathname.replace(/\/$/, '');
          target.pathname = base + (anthropic && !base.endsWith('/v1') ? '/v1/models' : '/models');
          const headers = anthropic ? { 'x-api-key': value, 'anthropic-version': '2023-06-01' } : { authorization: 'Bearer ' + value };
          try {
            const response = await (options.upstreamDial || dialUpstream)({ target, method: 'GET', headers,
              validatedAddrs: dest.addrs, signal: AbortSignal.timeout(8000), timeoutMs: 8000 });
            if (response.statusCode !== 200) {
              response.destroy();
              return sendJson(res, 502, { error: 'model-list-unavailable', status: response.statusCode });
            }
            const chunks = [];
            let size = 0;
            for await (const chunk of response) {
              if ((size += chunk.length) > 2 * 1024 * 1024) throw new Error('model-list-too-large');
              chunks.push(chunk);
            }
            const data = JSON.parse(Buffer.concat(chunks).toString('utf8')).data;
            const models = [...new Set(data.map(m => m?.id).filter(validModel))].slice(0, 1000);
            return sendJson(res, 200, { models });
          } catch {
            return sendJson(res, 502, { error: 'model-list-unavailable' });
          }
        }
        if (!boundElsewhere) {
          const dest = await assertPublicDestination(bind.upstream.baseUrl);
          if (!dest.ok) {
            if (!isUnresolvedOnly(dest)) return sendJson(res, 400, { error: 'invalid_url', hint: dest.error });
            bind.upstream = { ...bind.upstream, verified: false, verifyError: dest.error };
          }
        }
      }
      if (payload.captureId && composerValue(payload, scope) !== value) return sendJson(res, 409, { error: 'capture-unavailable' });
      connectionState.cloakAllBusy = true;
      try {
        syncSecrets();
        let credId = null;
        for (const [id, v] of secretsById) if (v === value) { credId = id; break; }
        let created = false;
        let bound = false;
        if (!credId) {
          const rec0 = storeDetectedSecret({
            registry, store, value,
            provider: 'generic',
            label: 'cloaked from composer',
            upstream: bind ? bind.upstream : null,
          });
          secretsById.set(rec0.id, value);
          redactor.register(value, rec0.id);
          credId = rec0.id;
          created = true;
        } else if (bind) {
          const rec0 = registry.get(credId);
          if (rec0 && !rec0.upstream) {
            const r = registry.setUpstream(credId, bind.upstream);
            if (!r || !r.ok) return sendJson(res, 409, { error: 'bind_failed' });
            bound = true;
          } else if (rec0 && rec0.upstream && !sameEndpoint(rec0.upstream.baseUrl, bind.upstream.baseUrl)) {
            logger.security('apps-pick-destination-mismatch', { host: rec0.upstream.host });
            return sendJson(res, 409, {
              error: 'destination_mismatch',
              hint: 'This key is already bound to ' + rec0.upstream.host + '. Delete that credential first, or paste the key for this endpoint.',
            });
          }
        }
        const rec = registry.get(credId);
        if (!rec || rec.status !== 'active') return sendJson(res, 409, { error: 'credential_unavailable' });
        const { results, changes } = await installApps({
          rec, value, appIds, supplied, wantedName, legacyName, protocol, modelId: payload.modelId, confirmReplacement: payload.confirmReplacement,
        });
        const runTs = new Date().toISOString();
        historyStore.append({
          kind: 'cloak-run',
          ts: runTs,
          run: {
            cloakId: crypto.createHash('sha256').update(runTs + value.slice(0, 8)).digest('hex').slice(0, 12),
            actor: 'pick',
            apps: new Set(results.map(r => r.app)).size,
            success: results.filter(r => r.status === 'cloaked' || r.status === 'inserted').length,
            failed: results.filter(r => r.status === 'failed').length,
            skipped: results.filter(r => r.status === 'skipped' || r.status === 'already-cloaked').length,
            perKey: results.map(r => ({ app: r.app, file: r.file, keyMask: r.mask, verdict: r.status, reason: r.error })),
            changes,
          },
        });
        logger.event('apps-cloak-pick', { apps: appIds.length, written: results.filter(r => r.status === 'cloaked').length });
        if (payload.captureId && clipboard.latestCopy?.captureId === payload.captureId &&
            results.length && results.every(r => ['cloaked', 'inserted', 'already-cloaked'].includes(r.status))) clipboard.latestCopy = null;
        const changed = created || bound || changes.length || results.some(r =>
          !['skipped', 'already-cloaked'].includes(r.status) || r.error === 'config-changed');
        if (changed) scanResultCache.invalidate();
        const refreshed = scanResultCache.get('owner', false, () => withKnownApps(refreshScan())).value;
        return sendJson(res, 200, {
          credentialId: credId, created, reference: results.find(r => r.verified && r.reference)?.reference || rec.reference,
          upstreamHost: rec.upstream ? rec.upstream.host : null,
          results,
          success: results.filter(r => r.status === 'cloaked' || r.status === 'inserted').length,
          scan: scanWithConnections(refreshed),
          proxyUrl: ctx.proxyBaseUrl,
        });
      } finally {
        connectionState.cloakAllBusy = false;
      }
    }
    if (req.method === 'POST' && url.pathname === '/admin/apps/forget') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-forget-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Forgetting an app is a dashboard action.' });
      }
      if (connectionState.cloakAllBusy) return sendJson(res, 429, { error: 'cloak_all_in_progress' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const appId = payload && payload.app;
      if (typeof appId !== 'string' || !/^[a-z0-9-]{1,64}$/.test(appId)) {
        return sendJson(res, 400, { error: 'invalid_target', detail: 'app is required.' });
      }
      if (!dataDir) return sendJson(res, 409, { error: 'no_data_dir' });
      const entry = readLedger(dataDir).apps[appId];
      if (!entry) return sendJson(res, 404, { error: 'not_known', detail: 'The ledger has not seen this app.' });
      connectionState.cloakAllBusy = true;
      try {
        syncSecrets();
        const scan = scanApps(buildVaultView(), { keyIdSecret, values: true, ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl });
        if (scan.apps.some(a => a.id === appId)) {
          return sendJson(res, 409, { error: 'app_still_found', detail: 'This app is still on disk; disconnect it instead.' });
        }
        let deleted = 0;
        let kept = 0;
        for (const ref of entry.references || []) {
          const usedElsewhere = scan.apps.some(a => a.id !== appId && a.configs.some(c => c.keys.some(k => k.status === 'cloaked' && k.reference === ref)));
          if (usedElsewhere) { kept++; continue; }
          const rec = registry.getByReference(ref);
          if (rec?.bindingId) {
            registry.revokeBinding(rec.id, rec.bindingId, ref);
            modelCalls.delete(rec.bindingId);
            kept++;
          }
          else if (rec?.bindings?.length) kept++;
          else if (rec) { deleteCredentialRecord(rec.id); deleted++; }
        }
        forgetApp(dataDir, appId);
        serviceMemory.forget(appId);
        historyStore.append({ kind: 'event', event: { action: 'forget', subject: appId, verdict: 'success', reason: null } });
        logger.event('apps-forget', { app: appId, deleted, kept });
        const refreshed = withKnownApps(refreshScan());
        return sendJson(res, 200, { forgotten: true, app: appId, deleted, kept, scan: scanWithConnections(refreshed) });
      } finally {
        connectionState.cloakAllBusy = false;
      }
    }
    return NEXT;
  };
}

module.exports = { createConnectionsRoutes };
