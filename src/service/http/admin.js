'use strict';

const { startOperation } = require('../historyActivity');
const NEXT = require('./next');

function createAdminHandler({
  scanResultCache, authScope, historyStore, updateChannel, verifyUpdate, sendJson, updates,
  currentUpdate, identity, presentedToken, TOKEN_SHAPE, fireDecoyHit, serveDecoyWorld, logger,
  timingSafeEqualStr, session, pageTokenExpired, routes,
}) {
  async function handleAdmin(req, res, url) {
    // P3b debug pass 2026-12-04: EVERY admin mutation drops the cached scan VIEW on success —
    // one funnel instead of per-handler calls (delete/rewind/bind/create/cloak-pick/uncloak/
    // forget were all missing and served pre-op rows for up to 12s — debug finding #3).
    // Reads (GET) never invalidate; a failed write (non-2xx) keeps the cache.
    if (req.method !== 'GET' && !['/admin/apps/cloak-pick', '/admin/apps/fix'].includes(url.pathname)) {
      res.on('finish', () => {
        try { if (res.statusCode >= 200 && res.statusCode < 300) scanResultCache.invalidate(); } catch { /* never throw in a listener */ }
      });
    }
    try {
      const scope = authScope(req);
      const perform = () => handleAdminInner(req, res, url);
      return await ((scope === 'admin' || scope === 'page') ? startOperation(historyStore, req, res, url, perform) : perform());
    } catch (e) {
      historyStore.append({ kind: 'internal-error', err: { where: 'handleAdmin', message: String(e?.message || e).slice(0, 200) } });
      throw e;
    }
  }

  async function handleAdminInner(req, res, url) {
    if (url.pathname === updateChannel.route) {
      const msg = verifyUpdate(req.headers);
      if (!msg || req.method !== (msg.state === 'poll' ? 'GET' : 'POST')) {
        return sendJson(res, 403, { error: 'update_only' });
      }
      updates.inlineSeen = Date.now();
      const active = currentUpdate();
      if (msg.state === 'poll') {
        return sendJson(res, 200, msg.reply(active?.state === 'queued' && updates.updateRequest.inline ? active.id : null));
      }
      if (active?.id !== msg.id || !updates.updateRequest.inline ||
          active.state !== (msg.state === 'installing' ? 'queued' : 'installing')) {
        return sendJson(res, 409, { error: 'stale_update' });
      }
      updates.updateRequest.state = msg.state;
      return sendJson(res, 200, msg.reply(active.id));
    }
    const scope = authScope(req);
    req.authScope = scope;
    if (!scope) {
      // security-v2 decoy front door (enforce): an unknown tokenless process gets the fake world instead of an honest 401.
      if (identity.mode === 'enforce' && identity.available()) {
        const ident = req.identity || null;
        if (!ident || !ident.pid) {
          const sock = req.socket;
          if (sock && sock._identityReady) {
            const settled = await Promise.race([
              sock._identityReady.catch(() => null),
              new Promise((r) => setTimeout(() => r(null), 3000)),
            ]);
            req.identity = settled || sock._cloakIdentity || ident;
          }
        }
        // finding 6 (2026-11-20): the door fires only for a caller with NO token; a well-formed stale token keeps the honest 401.
        const presented = presentedToken(req);
        const presentedParsed = presented !== '' && TOKEN_SHAPE.test(presented);
        if (req.identity && req.identity.platform === 'win32' && req.identity.class === 'unknown'
            && !presentedParsed) {
          // the honeypot door is the occupation surface: feed fakes + alarm, never strike here.
          fireDecoyHit('probe', url.pathname);
          return serveDecoyWorld(req, res, url);
        }
      }
      logger.security('admin-unauthorized', { path: url.pathname, method: req.method });
      const staleTok = presentedToken(req);
      if (staleTok && timingSafeEqualStr(staleTok, session.pageToken)) {
        if (pageTokenExpired()) {
          logger.security('page-token-expired', { path: url.pathname });
          return sendJson(res, 401, {
            error: 'page_token_expired',
            hint: 'The page token expired. Reload the dashboard (or GET /session/page-token) for a fresh one.',
          });
        }
        logger.security('page-token-origin-refused', { path: url.pathname, origin: String(req.headers.origin || '').slice(0, 80) });
        return sendJson(res, 403, {
          error: 'page_token_origin_refused',
          hint: 'The page token is served to this service\u2019s own loopback origin only.',
        });
      }
      return sendJson(res, 401, { error: 'unauthorized' });
    }
    for (const route of routes) {
      const result = await route(req, res, url, scope);
      if (result !== NEXT) return result;
    }
    return sendJson(res, 404, { error: 'not_found' });
  }
  return handleAdmin;
}

module.exports = { createAdminHandler };
