'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const NEXT = require('../http/next');

function createConnectionsRepair({
  logger, sendJson, connectionState, scanApps, buildVaultView, keyIdSecret, scanRootsFor, ctx,
  selectTargets, keyRows, cloakOneKey, computeRouting, historyStore, scanResultCache, refreshScan,
  scanWithConnections, syncSecrets, mutationScan, repointUrlPairing, modelCalls, withKnownApps,
}) {
  return async function route(req, res, url, scope) {
// ---- P3 App Matrix: cloak-all / repair (page or admin token; writes app configs) -------------
    if ((req.method === 'POST' && (url.pathname === '/admin/apps/cloak-all' || url.pathname === '/admin/apps/fix' || url.pathname === '/admin/apps/fix-all'))
      || (req.method === 'GET' && url.pathname === '/admin/apps/scan')) {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-matrix-denied', { scope, path: url.pathname });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The App Matrix is a dashboard surface.' });
      }
    }
    if (req.method === 'POST' && url.pathname === '/admin/apps/cloak-all') {
      if (!scope) {
        logger.security('apps-cloak-all-denied', { scope });
        return sendJson(res, 401, { error: 'unauthorized' });
      }
      if (connectionState.cloakAllBusy) return sendJson(res, 429, { error: 'cloak_all_in_progress' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      // M9 (audit 2026-11-10): a rejected body never reaches the write path.
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload = {};
      try { payload = rb.ok && rb.buffer.length ? JSON.parse(rb.buffer.toString('utf8')) : {}; } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const wanted = Array.isArray(payload.keyIds) ? new Set(payload.keyIds.map(String)) : null;
      const wantAllProfiles = payload?.profiles === 'all';
      if (wantAllProfiles && scope !== 'admin') {
        logger.security('apps-cloak-all-profiles-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The all-profiles sweep is admin-only; the client token cloaks the owner profile.' });
      }
      connectionState.cloakAllBusy = true;
      try {
        const scan = scanApps(buildVaultView(), { keyIdSecret,
          values: true,
          ...scanRootsFor(wantAllProfiles ? 'all' : 'owner'),
          proxyUrl: ctx.proxyBaseUrl,
        });
        const results = [];
        const changes = [];
        const runKeyIds = new Set();
        let rows;
        if (payload.targets !== undefined) {
          rows = selectTargets(scan, payload.targets, 'cloak');
        } else {
          rows = keyRows(scan).filter(({ k }) => !k.disconnected && (k.source === 'service'
            ? wanted?.has(k.keyId) && k.capabilities.write && k.kind === 'raw'
            : (!wanted || wanted.has(k.keyId)) && ['raw', 'mismatch-raw-proxy'].includes(k.status) && k.value));
          if (wanted && new Set(rows.map(({ k }) => k.keyId)).size !== rows.length) rows = null;
        }
        if (!rows) return sendJson(res, 409, { error: 'target-changed' });
        for (const { app, k } of rows) {
          runKeyIds.add(k.keyId);
          results.push(await cloakOneKey({ app, k, routing: computeRouting(app, k), changes }));
        }
        const failures = results.filter(r => r.status === 'failed').length;
        const skips = results.filter(r => r.status === 'skipped').length;
        const runTs = new Date().toISOString();
        const cloakId = crypto.createHash('sha256').update(runTs + [...runKeyIds].sort().join(',')).digest('hex').slice(0, 12);
        historyStore.append({
          kind: 'cloak-run',
          ts: runTs,
          run: {
            cloakId,
            actor: 'cloak-all',
            apps: new Set(results.map(r => r.app)).size,
            success: results.filter(r => r.status === 'cloaked' || r.status === 'inserted').length,
            failed: failures,
            skipped: skips,
            perKey: results.map(r => ({ app: r.app, file: r.file, keyMask: r.mask, verdict: r.status, reason: r.error })),
            changes,
          },
        });
        logger.event('apps-cloak-all', { total: results.length, failures, skipped: skips });
        scanResultCache.invalidate(); // the op changed rows — the cached scan VIEW is stale now
        const refreshed = wantAllProfiles
          ? scanApps(buildVaultView(), { keyIdSecret, proxyUrl: ctx.proxyBaseUrl, ...scanRootsFor('all') })
          : refreshScan();
        return sendJson(res, 200, { results, failures, skipped: skips, total: results.length, scan: scanWithConnections(refreshed), proxyUrl: ctx.proxyBaseUrl });
      } finally {
        connectionState.cloakAllBusy = false;
      }
    }
    if (req.method === 'POST' && url.pathname === '/admin/apps/fix') {
      if (!scope) {
        logger.security('apps-fix-denied', { scope });
        return sendJson(res, 401, { error: 'unauthorized' });
      }
      if (connectionState.cloakAllBusy) return sendJson(res, 429, { error: 'cloak_all_in_progress' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const { app, file, context, keyId, targetId } = payload || {};
      if (typeof app !== 'string' || !app || typeof file !== 'string' || !file || typeof context !== 'string' || !context ||
          typeof keyId !== 'string' || !keyId || typeof targetId !== 'string' || !targetId ||
          app.length > 128 || file.length > 1024 || context.length > 512 || keyId.length > 128 || targetId.length > 128) {
        return sendJson(res, 400, { error: 'invalid_target', detail: 'app, file, context, keyId and targetId are required strings.' });
      }
      const suppliedUrl = typeof payload?.baseUrl === 'string' && payload.baseUrl.trim() ? payload.baseUrl.trim() : undefined;
      if (suppliedUrl !== undefined && scope !== 'admin') {
        logger.security('apps-fix-url-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Supplying a destination URL requires the admin token; the client token can only repair with the URL the config already declares.' });
      }
      connectionState.cloakAllBusy = true;
      try {
        syncSecrets();
        const scan = mutationScan([app]);
        const hits = keyRows(scan).filter(({ app: a, k }) => a.id === app && k.file === file && k.context === context &&
          k.keyId === keyId && k.targetId === targetId);
        if (hits.length > 1) return sendJson(res, 409, { error: 'ambiguous-target' });
        const { k, app: hitApp } = hits[0] || {};
        if (!k) {
          return sendJson(res, 404, { error: 'key-not-found', detail: 'No scanned key matches app+file+context — rescan and retry.' });
        }
        if (k.disconnected || (payload.targetId !== undefined && payload.targetId !== k.targetId) ||
            (payload.keyId && k.keyId !== payload.keyId)) return sendJson(res, 409, { error: 'target-changed', detail: 'The key changed. Rescan and retry.' });
        if (k.status === 'cloaked') {
          return sendJson(res, 200, {
            status: 'already-cloaked', verdict: 'skip', reason: null, steps: [], test: null,
            keyId: k.keyId, credentialId: k.credentialId || null, reference: k.reference || null, proxyUrl: ctx.proxyBaseUrl,
          });
        }
        if (k.status === 'stale ref') {
          const reason = 'missing reference: the vault no longer knows this key — no auto-fix exists; restore the real key by hand or re-add it';
          historyStore.append({ kind: 'event', event: { action: 'fix', subject: `${app}/${path.basename(file)} ${k.mask}`, verdict: 'fail', reason: 'missing-reference' } });
          return sendJson(res, 200, {
            status: 'failed', verdict: 'fail', reason,
            fixHint: 'The config holds a CLOAK_REF the vault no longer knows. Add the real key again (it gets vaulted fresh) or delete that line from the config.',
            steps: [], test: null, keyId: k.keyId, proxyUrl: ctx.proxyBaseUrl,
          });
        }
        if (k.status !== 'mismatch-ref-url' && !k.value && k.source !== 'service') {
          return sendJson(res, 409, { error: 'value-unavailable', detail: 'The key value could not be read for this entry.' });
        }
        let routing;
        try {
          routing = computeRouting(hitApp, k, suppliedUrl);
        } catch (e) {
          routing = { ok: false, reason: String(e?.message || e).slice(0, 80), refUrl: null };
        }
        if (!routing.ok) {
          historyStore.append({ kind: 'event', event: { action: 'fix', subject: `${app}/${path.basename(file)} ${k.mask}`, verdict: 'skip', reason: routing.reason } });
          return sendJson(res, 200, {
            status: 'failed', verdict: 'fail', reason: routing.reason,
            fixHint: routing.reason === 'no-base-url-in-config' || routing.reason === 'app-not-routable'
              ? 'Supply the vendor base URL (https://api.vendor.io) in the request body as baseUrl, or add it to the app config next to the key.'
              : null,
            steps: [{ step: 'destination', ok: false, detail: routing.reason }],
            test: null, keyId: k.keyId, proxyUrl: ctx.proxyBaseUrl,
          });
        }
        const changes = [];
        const entry = (k.status === 'mismatch-ref-url')
          ? await repointUrlPairing({ app: hitApp, k, changes })
          : await cloakOneKey({ app: hitApp, k, routing, changes });
        if (entry.status === 'cloaked') modelCalls.delete(k.slotId);
        const test = entry.status === 'cloaked' ? entry.acceptedProbe || null : null;
        const verdict = entry.status === 'cloaked' ? 'success' : (entry.status === 'failed' ? 'fail' : 'skip');
        historyStore.append({
          kind: 'event',
          event: { action: 'fix', subject: `${app}/${path.basename(file)} ${k.mask}`, verdict, reason: entry.error || (test ? `probe: ${test.verdict}` : null) },
        });
        if (entry.status === 'cloaked') {
          const runTs = new Date().toISOString();
          historyStore.append({
            kind: 'cloak-run',
            ts: runTs,
            run: {
              cloakId: crypto.createHash('sha256').update(runTs + k.keyId).digest('hex').slice(0, 12),
              actor: 'fix',
              apps: 1,
              success: 1, failed: 0, skipped: 0,
              perKey: [{ app, file: k.file, keyMask: k.mask, verdict: 'cloaked', reason: null }],
              changes,
            },
          });
        }
        scanResultCache.invalidate();
        const refreshed = scanResultCache.get('owner', false, () => withKnownApps(refreshScan())).value;
        return sendJson(res, 200, {
          status: entry.status,
          verdict,
          reason: entry.error || null,
          fixHint: entry.status === 'cloaked' && !k.baseUrl && !k.overridePlan
            ? 'Set the endpoint in ' + hitApp.name + ' to ' + routing.refUrl + ', then rescan.'
            : (entry.fixHint || null), // owner ask 2026-12-09: a skip can carry its own hint (vendor refusal)
          steps: entry.steps,
          test,
          connectionStatus: entry.status === 'cloaked' && !test ? 'awaiting-connection' : undefined,
          keyId: k.keyId,
          credentialId: entry.credentialId || k.credentialId || null,
          reference: entry.reference,
          refUrl: entry.refUrl,
          backupPath: entry.backupPath,
          scan: scanWithConnections(refreshed),
          proxyUrl: ctx.proxyBaseUrl,
        });
      } finally {
        connectionState.cloakAllBusy = false;
      }
    }
// ---- Global FIX ALL (owner-ratified 2026-11-07): one click heals every candidate key ----------
    // Home and Vault submit the same repairable slots. Recheck them before writing.
    if (req.method === 'POST' && url.pathname === '/admin/apps/fix-all') {
      if (!scope) {
        logger.security('apps-fix-all-denied', { scope });
        return sendJson(res, 401, { error: 'unauthorized' });
      }
      if (connectionState.cloakAllBusy) return sendJson(res, 429, { error: 'cloak_all_in_progress' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      connectionState.cloakAllBusy = true;
      try {
        syncSecrets();
        const scan = scanApps(buildVaultView(), { keyIdSecret,
          values: true,
          ...scanRootsFor('owner'),
          proxyUrl: ctx.proxyBaseUrl,
        });
        const results = [];
        const changes = [];
        const runKeyIds = new Set();
        let payload;
        try { payload = JSON.parse(rb.buffer.toString('utf8') || '{}'); }
        catch { return sendJson(res, 400, { error: 'invalid_json' }); }
        if (!payload || Array.isArray(payload) || typeof payload !== 'object') return sendJson(res, 400, { error: 'invalid_target' });
        const rows = selectTargets(scan, payload.targets, 'repair');
        if (!rows) return sendJson(res, 409, { error: 'target-changed' });
        for (const { app, k } of rows) {
          runKeyIds.add(k.keyId);
          const entry = k.status === 'mismatch-ref-url'
            ? await repointUrlPairing({ app, k, changes })
            : await cloakOneKey({ app, k, routing: computeRouting(app, k), changes });
          if (entry.status === 'cloaked') modelCalls.delete(k.slotId);
          results.push({
            app: app.id, file: k.file, keyMask: k.mask, status: entry.status,
            verdict: entry.status === 'cloaked' ? 'success' : entry.status === 'failed' ? 'fail' : 'skip',
            reason: entry.error || null,
          });
        }
        const summary = {
          success: results.filter(r => r.status === 'cloaked' || r.status === 'inserted').length,
          failed: results.filter(r => r.status === 'failed').length,
          skipped: results.filter(r => r.status === 'skipped').length,
          needsUrl: results.filter(r => r.reason === 'no-base-url-in-config').length,
        };
        const runTs = new Date().toISOString();
        const cloakId = crypto.createHash('sha256').update(runTs + [...runKeyIds].sort().join(',')).digest('hex').slice(0, 12);
        historyStore.append({
          kind: 'cloak-run',
          ts: runTs,
          run: {
            cloakId,
            actor: 'fix-all',
            apps: new Set(results.map(r => r.app)).size,
            success: summary.success,
            failed: summary.failed,
            skipped: summary.skipped,
            perKey: results.map(r => ({ app: r.app, file: r.file, keyMask: r.keyMask, verdict: r.status, reason: r.reason })),
            changes,
          },
        });
        logger.event('apps-fix-all', { total: results.length, ...summary });
        scanResultCache.invalidate(); // the op changed rows — the cached scan VIEW is stale now
        const refreshed = refreshScan();
        return sendJson(res, 200, { results, summary, scan: scanWithConnections(refreshed), proxyUrl: ctx.proxyBaseUrl });
      } finally {
        connectionState.cloakAllBusy = false;
      }
    }
    return NEXT;
  };
}

module.exports = { createConnectionsRepair };
