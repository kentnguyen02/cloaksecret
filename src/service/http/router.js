'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { enterForPath } = require('../../cloak-core/decryptAudit');
const { readBody } = require('../requestBody');
const { getProvider } = require('../../cloak-core/policy');
const { storeDetectedSecret } = require('../../cloak-core/vault');
const { handleComposerStatic } = require('../composerStatic');

function createRouter({
  identity, sendJson, ctx, selfStamp, logger, remintPageTokenIfExpired, session,
  PAGE_TOKEN_TTL_MS, mintBrokerTicket, options, demo, proxyBaseUrl, migrateKey, migrated, dir,
  syncSecrets, secretsById, customProviders, registry, store, redactor, coreBundle, handleAdmin,
  callerKey, unauthLimiter, handleLlmPass, handleChat, proxyLimiter, handleProxy,
}) {
  function hostOk(req) {
    const host = req.headers.host;
    if (!host) return false;
    const p = String(ctx.boundPort);
    // F03-7 (audit 2026-11-28): one loopback host, many spellings. normalize before comparing.
    let name = String(host).toLowerCase();
    if (name.endsWith(`:${p}`)) name = name.slice(0, -(p.length + 1));
    if (name.endsWith('.')) name = name.slice(0, -1);
    const isV4Loopback = /^\d{1,3}(\.\d{1,3}){3}$/.test(name)
      && name.split('.').map(Number).join('.') === '127.0.0.1';
    return isV4Loopback || name === 'localhost' || name === '::1' || name === '[::1]' || name === p;
  }

  // ---- Open-lane posture: CORS, preflight, body type (audit A8, 2026-11-28) --------------
  // The posture written down, because the code had none and one accident hid another. The
  // service answers CORS on exactly three lanes, /llm/*, /api/chat, /proxy/*, and only
  // for a LOOPBACK Origin, reflected one at a time (never `*`). Those are the lanes local
  // tools drive (README: "the local pass-through"), so a page served from another local
  // port may use them; a page from anywhere else gets no allow-origin, its preflight fails,
  // and it never reaches the operator's model budget. /admin/* stays exactly as it was: no
  // CORS headers and no preflight answer, so a foreign page still cannot drive it.
  function isOpenLane(pathname) {
    return pathname === '/api/chat' || pathname === '/llm' || pathname.startsWith('/llm/')
      || pathname === '/proxy' || pathname.startsWith('/proxy/');
  }
  const LOOPBACK_ORIGIN = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$/;
  function applyOpenLaneCors(req, res) {
    const origin = String(req.headers.origin || '');
    if (!LOOPBACK_ORIGIN.test(origin)) return false;
    res.setHeader('access-control-allow-origin', origin);
    res.setHeader('vary', 'origin');
    return true;
  }
  function answerPreflight(req, res, corsAllowed) {
    if (corsAllowed) {
      // the requested header list is echoed; safe with a pinned origin set.
      res.setHeader('access-control-allow-methods', 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS');
      res.setHeader('access-control-allow-headers', String(req.headers['access-control-request-headers'] || 'authorization, content-type'));
      res.setHeader('access-control-max-age', '600');
    }
    res.writeHead(204, { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    res.end();
  }
  // A8 + F01-2 (audit 2026-11-28): open lanes take only non-simple body types. a foreign
  // page could post JSON as text/plain in no-cors mode, no preflight, and spend the model
  // budget. application/json and application/octet-stream are the two non-simple ones.
  const OPEN_LANE_SIMPLE_TYPES = new Set(['text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data']);
  const OPEN_LANE_BODY_TYPES = new Set(['application/json', 'application/octet-stream']);
  function openLaneBodyTypeOk(req) {
    if (req.method !== 'POST' && req.method !== 'PUT' && req.method !== 'PATCH') return true;
    if (req.headers['content-type'] === undefined) return req.headers.origin === undefined;
    const type = String(req.headers['content-type']).split(';')[0].trim().toLowerCase();
    if (OPEN_LANE_BODY_TYPES.has(type)) return true;
    if (!OPEN_LANE_SIMPLE_TYPES.has(type)) return true;
    return req.headers.origin === undefined;
  }

  // protection core: one handler, two transports. the pipe
  // dispatches through the exact same code paths. /proxy, /llm and static stay TCP by policy.
  async function handleTcpRequest(req, res) {
    // security-v2: kernel identity resolves at connection time and rides the request. hot
    // lanes never wait for it; lanes that need it handle the pending case themselves.
    const connSock = req.socket;
    req.identity = (connSock && connSock._cloakIdentity) || null;
    // request-level stun cut too: the parser can beat the socket gate's destroy.
    if (identity.mode === 'enforce' && req.identity
        && identity.isStunned(req.identity.pid, req.identity.image).stunned) {
      connSock.destroy();
      return;
    }
    if (!hostOk(req)) {
      return sendJson(res, 403, { error: 'forbidden_host' });
    }
    // F01-4 (audit 2026-11-28): fold a leading // on the RAW target BEFORE the URL parse
    // (folding after the parse is dead code), and only when the first segment is a local
    // route. /proxy/v1/http://evil.example keeps its :// for the absolute-URI rejection.
    let rawTarget = String(req.url || '/');
    if (rawTarget.startsWith('//')) {
      const folded = '/' + rawTarget.replace(/^\/+/, '');
      const first = folded.split(/[?#]/)[0].split('/')[1] || '';
      if (LOCAL_FIRST_SEGMENTS.has(first)) rawTarget = folded;
    }
    if (rawTarget.length > 1024) rawTarget = rawTarget.slice(0, 1024);
    let url;
    try { url = new URL(rawTarget, `http://127.0.0.1:${ctx.boundPort}`); } catch {
      return sendJson(res, 400, { error: 'bad_request' });
    }
    // One trailing slash is not a different route: `/healthz/` missed the exact switch.
    if (url.pathname.length > 1 && url.pathname.endsWith('/')) url.pathname = url.pathname.replace(/\/+$/, '') || '/';
    // decrypt-audit: every SecretStore.get() in this request is attributed to its route bucket.
    enterForPath(url.pathname);
    try {
      if (url.pathname === '/healthz') {
        const expected = req.headers['x-cloak-expected-commit'];
        return sendJson(res, 200, expected
          ? { ok: true, buildMatches: expected === selfStamp?.commit }
          : { ok: true });
      }
      // page-token handoff (Security architecture 2.0): CAP IS DELETED; the token is minted
      // per boot. an Origin, when present, must be this service's own loopback origin.
      if (url.pathname === '/session/page-token' && req.method === 'GET') {
        const origin = req.headers.origin;
        const originOk = origin === undefined || origin === null || origin === ''
          || origin === `http://127.0.0.1:${ctx.boundPort}` || origin === `http://localhost:${ctx.boundPort}`;
        if (!originOk) {
          logger.security('page-token-handout-denied', { reason: 'origin-refused' });
          return sendJson(res, 403, { error: 'origin-refused' });
        }
        // 4.1: an expired token is re-minted by the handout, so a reload always gets a usable one.
        remintPageTokenIfExpired();
        return sendJson(res, 200, {
          pageToken: session.pageToken,
          expiresAt: session.pageTokenMintedAt + PAGE_TOKEN_TTL_MS,
          // broker ticket (audit 2026-11-23): the reveal front door on 8788 is the ONLY plaintext
          // route. the ticket is minted here, memory-only, expires; the broker validates it over
          // the secret pipe before any card is shown.
          brokerTicket: mintBrokerTicket(),
          vaultMode: options.vaultMode || process.env.CLOAK_VAULT_MODE || 'inline',
          mode: demo ? 'demo' : 'production',
          proxyBaseUrl,
        });
      }
      // One-shot vault migration (Stage 2 activation via scripts/setup-isolation.ps1).
      if (url.pathname === '/migrate' && req.method === 'POST') {
        if (!migrateKey || migrated.used) return sendJson(res, 410, { error: 'migration_closed' });
        const suppliedMigrateKey = req.headers['x-migrate-key'];
        let migrateOk = false;
        try {
          const a = Buffer.from(String(suppliedMigrateKey || ''), 'utf8');
          const b = Buffer.from(String(migrateKey || ''), 'utf8');
          migrateOk = a.length === b.length && crypto.timingSafeEqual(a, b);
        } catch { migrateOk = false; }
        if (!migrateOk) {
          logger.security('migrate-denied', {});
          return sendJson(res, 403, { error: 'invalid_migrate_key' });
        }
        // claim the one-shot SYNCHRONOUSLY before the body await, so concurrent requests cannot both pass.
        migrated.used = true;
        migrateKey = null;
        try { fs.rmSync(path.join(dir, 'migrate.key'), { force: true }); } catch {}
        const rb = await readBody(req, 8 * 1024 * 1024);
        if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
        let payload;
        try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
        const items = Array.isArray(payload?.credentials) ? payload.credentials : [];
        let n = 0;
        syncSecrets();
        const known = new Set(secretsById.values());
        for (const item of items.slice(0, 1000)) {
          if (typeof item?.value !== 'string' || item.value.length === 0) continue;
          if (known.has(item.value)) continue;
          // customByName (2026-11-20): migrated custom-provider keys land under their provider entry.
          const real = getProvider(item.provider, customProviders());
          const created = storeDetectedSecret({
            registry, store, value: item.value,
            provider: real ? item.provider : 'generic',
            customByName: customProviders(),
            referenceTag: item.referenceTag,
            label: typeof item.label === 'string' ? item.label : 'migrated from pre-isolation vault',
            reference: typeof item.reference === 'string' ? item.reference : undefined,
          });
          secretsById.set(created.id, item.value);
          redactor.register(item.value, created.id);
          n++;
        }
        logger.security('migrate-completed', { count: n });
        return sendJson(res, 200, { migrated: n });
      }
      if (url.pathname === '/core.js') {
        res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
        return res.end(coreBundle);
      }
      if (url.pathname.startsWith('/admin/')) return await handleAdmin(req, res, url);
      // unauth lanes are open to local callers by design but rate-capped per caller.
      const openLane = isOpenLane(url.pathname);
      const corsAllowed = openLane ? applyOpenLaneCors(req, res) : false;
      if (openLane && req.method === 'OPTIONS') return answerPreflight(req, res, corsAllowed);
      if (openLane && !openLaneBodyTypeOk(req)) {
        logger.security('open-lane-content-type-refused', {
          path: url.pathname.slice(0, 64), method: req.method,
          type: String(req.headers['content-type'] || '').slice(0, 48),
        });
        return sendJson(res, 415, {
          error: 'unsupported_media_type',
          detail: 'These lanes take application/json (or application/octet-stream for binary bodies). A CORS-simple body type needs no preflight, so a foreign page could spend this lane with no handshake.',
          supported: [...OPEN_LANE_BODY_TYPES],
        });
      }
      if (url.pathname === '/llm' || url.pathname.startsWith('/llm/')) {
        const caller = await callerKey(req);
        const gate = unauthLimiter(caller);
        if (!gate.allowed) {
          logger.security('llm-rate-limited', { caller, count: gate.count });
          return sendJson(res, 429, { error: 'rate_limited', retryAfterMs: gate.retryAfterMs });
        }
        return await handleLlmPass(req, res, url);
      }
      if (url.pathname === '/api/chat') {
        if (req.method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' });
        const caller = await callerKey(req);
        const gate = unauthLimiter(caller);
        if (!gate.allowed) {
          logger.security('chat-rate-limited', { caller, count: gate.count });
          return sendJson(res, 429, { error: 'rate_limited', retryAfterMs: gate.retryAfterMs });
        }
        return await handleChat(req, res);
      }
      if (url.pathname === '/proxy' || url.pathname.startsWith('/proxy/')) {
        // A8: the lane that records usage against a reference had no limiter at all.
        const caller = await callerKey(req);
        const gate = proxyLimiter(caller);
        if (!gate.allowed) {
          logger.security('proxy-rate-limited', { caller, count: gate.count });
          return sendJson(res, 429, { error: 'rate_limited', retryAfterMs: gate.retryAfterMs });
        }
        return await handleProxy(req, res, url);
      }
      return handleComposerStatic(req, res, url, sendJson);
    } catch (e) {
      logger.security('internal-error', { name: e?.name || 'Error', message: String(e?.message || '').slice(0, 200), stack: String(e?.stack || '').slice(0, 400) });
      if (!res.headersSent) sendJson(res, 500, { error: 'internal_error' });
      else res.destroy();
    }
  }

  // local first segments, for the leading-// fold only.
  const LOCAL_FIRST_SEGMENTS = new Set(['healthz', 'admin', 'session', 'api', 'llm', 'proxy', 'core.js', 'docs', 'index.html']);
  return handleTcpRequest;
}

module.exports = { createRouter };
