'use strict';

const path = require('node:path');
const { SURFACE_FILENAME, SEAL_LABEL, readSurfaceManifest, enrollSurface, revokeSurface } = require('../../cloak-core/surfaceManifest');
const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const NEXT = require('../http/next');

function createSystemSurface({
  logger, sendJson, dir, store, options, scanResultCache, historyStore,
}) {
  return async function route(req, res, url, scope) {
    // ---- D8 stage 3: surface manifest enrollment (owner gate admin/page) ----------------
    if ((req.method === 'GET' && url.pathname === '/admin/surface')
      || (req.method === 'POST' && (url.pathname === '/admin/surface/enroll' || url.pathname === '/admin/surface/revoke'))) {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('surface-manifest-denied', { scope, path: url.pathname });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Surface enrollment is an owner action.' });
      }
      const manifestPath = path.join(dir, SURFACE_FILENAME);
      const sealKey = store.deriveKey(SEAL_LABEL);
      if (req.method === 'GET') {
        const view = readSurfaceManifest({ manifestPath, key: sealKey });
        logger.event('surface-manifest-read', { entries: view.entries.length, refusals: view.refusals.length, seal: view.seal });
        return sendJson(res, 200, { ok: true, mode: options.vaultMode || process.env.CLOAK_VAULT_MODE || 'inline', path: manifestPath, ...view });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const app = payload && typeof payload.app === 'string' ? payload.app : '';
      if (url.pathname === '/admin/surface/enroll') {
        const from = payload && typeof payload.from === 'string' ? payload.from : '';
        const entries = payload && Array.isArray(payload.entries) ? payload.entries : [];
        if (!from) return sendJson(res, 400, { error: 'invalid_source' });
        try {
          const out = enrollSurface({ manifestPath, app, from, entries, key: sealKey });
          logger.event('surface-manifest-enroll', { app, entries: out.entries.length, replacedInvalid: out.replacedInvalid });
          scanResultCache.invalidate();
          return sendJson(res, 200, { ok: true, ...out });
        } catch (e) {
          const reason = String(e && e.message || e);
          return sendJson(res, 400, { error: reason.split(':')[0], reason });
        }
      }
      try {
        const out = revokeSurface({ manifestPath, app, key: sealKey, history: historyStore });
        logger.event('surface-manifest-revoke', { app, removed: out.removed });
        if (out.removed > 0) scanResultCache.invalidate();
        return sendJson(res, 200, { ok: true, ...out });
      } catch (e) {
        const reason = String(e && e.message || e);
        return sendJson(res, reason.startsWith('manifest-seal-invalid') ? 409 : 400, { error: reason.split(':')[0], reason });
      }
    }
    return NEXT;
  };
}

module.exports = { createSystemSurface };
