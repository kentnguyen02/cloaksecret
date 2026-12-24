'use strict';

const crypto = require('node:crypto');

function createHttpAuth({
  timingSafeEqualStr, adminToken, session, shieldToken, mcpToken, PAGE_TOKEN_TTL_MS, logger, ctx,
  identity,
}) {
  // A6 (audit 2026-11-28): every minted token is 32 random hex bytes. that grammar
  // separates a real token from a placeholder, which is what the decoy door keys on.
  const TOKEN_SHAPE = /^[0-9a-f]{64}$/;

  function presentedToken(req) {
    const h = req.headers['authorization'] || '';
    const tok = (/^Bearer\s+(.+)$/.exec(h) || [])[1] || '';
    if (tok) return tok;
    // EventSource can't send headers: /admin/scan-events takes the token as a query param, GET only (F01-6).
    if (req.method === 'GET') {
      try {
        const u = new URL(req.url || '', 'http://x');
        if (u.pathname === '/admin/apps/scan-events') return u.searchParams.get('token') || '';
      } catch {  }
    }
    return '';
  }

  function scopeOfToken(tok) {
    if (!tok) return null;
    if (timingSafeEqualStr(tok, adminToken)) return 'admin';
    if (timingSafeEqualStr(tok, session.pageToken)) return 'page';
    if (timingSafeEqualStr(tok, shieldToken)) return 'shield';
    if (timingSafeEqualStr(tok, mcpToken)) return 'mcp';
    return null;
  }

  function pageTokenExpired() {
    return (Date.now() - session.pageTokenMintedAt) > PAGE_TOKEN_TTL_MS;
  }

  function remintPageTokenIfExpired() {
    if (!pageTokenExpired()) return false;
    session.pageToken = crypto.randomBytes(32).toString('hex');
    session.pageTokenMintedAt = Date.now();
    logger.event('page-token-remint', { ttlHours: PAGE_TOKEN_TTL_MS / 3600000 });
    return true;
  }

  // 4.1: page origin: an absent Origin passes (browser same-origin), a present one must be our loopback.
  function pageOriginOk(req) {
    const origin = req && req.headers ? req.headers.origin : undefined;
    if (origin === undefined || origin === null || origin === '') return true;
    return origin === `http://127.0.0.1:${ctx.boundPort}` || origin === `http://localhost:${ctx.boundPort}`;
  }

  function authScope(req) {
    const tok = presentedToken(req);
    if (tok && timingSafeEqualStr(tok, session.pageToken) && (pageTokenExpired() || !pageOriginOk(req))) return null;
    return scopeOfToken(tok);
  }

  // A8 (audit 2026-11-28): limiters key on the kernel peer pid (identity.js), not
  // remoteAddress (one loopback constant = one shared bucket). the key is frozen on the
  // socket; address is the fallback where the kernel does not answer.
  const CALLER_KEY_WAIT_MS = 400;
  async function callerKey(req) {
    const sock = req && req.socket;
    if (!sock) return 'unknown';
    if (sock._rateKey) return sock._rateKey;
    let ident = (req.identity && req.identity.pid) || (sock._cloakIdentity && sock._cloakIdentity.pid) || null;
    if (!ident && sock._identityReady) {
      const settled = await Promise.race([
        sock._identityReady.catch(() => null),
        new Promise((r) => setTimeout(() => r(null), CALLER_KEY_WAIT_MS)),
      ]);
      ident = (settled && settled.pid) || (sock._cloakIdentity && sock._cloakIdentity.pid) || null;
    }
    if (!ident && identity.available() && sock.remotePort) {
      const again = await identity.resolve(sock.remoteAddress, sock.remotePort, sock.localAddress, sock.localPort, { fresh: true }).catch(() => null);
      ident = (again && again.pid) || null;
    }
    const key = ident ? `pid:${ident}` : `addr:${sock.remoteAddress || 'unknown'}`;
    try { sock._rateKey = key; } catch {  }
    return key;
  }
  return {
    callerKey, pageTokenExpired, pageOriginOk, authScope, presentedToken, TOKEN_SHAPE,
    remintPageTokenIfExpired,
  };
}

module.exports = { createHttpAuth };
