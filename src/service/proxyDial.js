'use strict';

// proxy transport seam: the pinned dial, the decompressors, the forward-time DNS re-check and the
// local discovery tables. no server-scope state; makePinnedLookup comes from ./http-util.

const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const zlib = require('node:zlib');

const { isPrivateAddress } = require('../cloak-core/policy');
const { makePinnedLookup } = require('./http-util');

const PROXY_TIMEOUT_MS = 600000;

// decompressor chain (finding 11): only gzip/deflate/br produce transforms, any other entry makes
// the stack undecodable. F03-8 (audit 2026-11-28): the last codec applied is undone first.
function responseDecoders(encoding) {
  const list = String(encoding || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  const out = [];
  for (const enc of list.reverse()) {
    if (enc === 'gzip' || enc === 'x-gzip') out.push(zlib.createGunzip());
    else if (enc === 'deflate') out.push(zlib.createInflate());
    else if (enc === 'br') out.push(zlib.createBrotliDecompress());
    else return [];
  }
  return out;
}

// the real upstream dial: node http/https, validated addresses pinned into the lookup.
// F03-9 (audit 2026-11-28): the deadline guards the dial, cleared when headers arrive. the stream's
// length after that is the vendor's to decide; setTimeout(0) keeps a reused socket timer-free.
async function dialUpstream({ target, method, headers, body, validatedAddrs, timeoutMs, signal }) {
  const mod = target.protocol === 'https:' ? https : http;
  const budget = timeoutMs || PROXY_TIMEOUT_MS;
  return new Promise((resolve, reject) => {
    const reqOpts = { method, headers, signal };
    if (validatedAddrs) reqOpts.lookup = makePinnedLookup(validatedAddrs);
    let dialTimer = null;
    const timeoutErr = new Error('upstream_timeout');
    const ureq = mod.request(target, reqOpts, (ures) => {
      if (dialTimer) { clearTimeout(dialTimer); dialTimer = null; }
      const release = () => { try { ureq.setTimeout(0); } catch { /* socket gone */ } };
      ures.once('end', release);
      ures.once('close', release);
      ures.once('error', release);
      resolve(ures);
    });
    dialTimer = setTimeout(() => ureq.destroy(timeoutErr), budget);
    dialTimer.unref?.();
    ureq.on('error', (e) => {
      if (dialTimer) { clearTimeout(dialTimer); dialTimer = null; }
      reject(e === timeoutErr ? e : new Error('upstream dial failed', { cause: e }));
    });
    if (body && body.length > 0) ureq.end(body); else ureq.end();
  });
}

// S9 forward-time DNS re-check: public at bind, but DNS can flip after it and the proxy would hand
// the real key to a local listener. cached 5 s; public-IP drift alarms once per host per boot.
// (WP1): the drift memo lives in a per-boot side map; TTLs are injectable.
function createForwardResolution({ dnsLookup, logger, historyStore, resolutionTtlMs = 5000, negativeTtlMs = 3000, maxEntries = 500, negativeRefreshAfterMs = Math.min(1000, negativeTtlMs) }) {
  const resolutionCache = new Map(); // host -> { at, addrs|null, unresolved }
  const driftState = new Map(); // host -> { firstSeen: addrs, driftLogged } - lives for the whole boot
  const refreshing = new Set(); // hosts with a background relookup in flight
  const lookup = dnsLookup || (async (h) => require('node:dns').promises.lookup(h, { all: true }));

  async function resolveNow(host, t, refreshed = false) {
    let addrs = null;
    let unresolved = false;
    try {
      addrs = await lookup(host);
    } catch { unresolved = true; } // offline: the bind precedent proceeds
    if (!unresolved && (!addrs || addrs.length === 0)) unresolved = true;
    // refreshed: this entry already used its one relookup, so a dead vendor is not re-queried
    // per request for the rest of the negative TTL.
    resolutionCache.set(host, { at: t, addrs: unresolved ? null : addrs, unresolved, refreshDone: refreshed });
    if (!unresolved && !driftState.has(host)) driftState.set(host, { firstSeen: addrs, driftLogged: false });
    if (resolutionCache.size > maxEntries) {
      for (const [k, v] of resolutionCache) {
        if (resolutionCache.size <= maxEntries) break;
        if (t - v.at >= (v.unresolved ? negativeTtlMs : resolutionTtlMs)) resolutionCache.delete(k);
      }
      for (const k of resolutionCache.keys()) {
        if (resolutionCache.size <= maxEntries) break;
        resolutionCache.delete(k);
      }
    }
    return { addrs, unresolved };
  }

  // (R2-B): a cached failure is a guess, not an answer. after a short grace
  // the next request still refuses but starts ONE background lookup for the host, so a vendor
  // dns blip heals in about a second instead of holding the whole negative ttl. the lookup is
  // never awaited by the request, and the refreshed answer passes the same private-address
  // check and the pinned dial on the next call. one relookup per cache entry, so a dead vendor
  // is never re-queried per request.
  function refreshInBackground(host) {
    if (refreshing.has(host)) return;
    refreshing.add(host);
    Promise.resolve()
      .then(() => resolveNow(host, Date.now(), true))
      .catch(() => {})
      .finally(() => refreshing.delete(host));
  }

  async function assertForwardResolution(host) {
    const t = Date.now();
    const c = resolutionCache.get(host);
    let addrs = null;
    let unresolved = false;
    if (c && t - c.at < (c.unresolved ? negativeTtlMs : resolutionTtlMs)) {
      addrs = c.addrs;
      unresolved = !!c.unresolved;
      if (unresolved && !c.refreshDone && t - c.at >= negativeRefreshAfterMs) {
        c.refreshDone = true;
        refreshInBackground(host);
      }
    } else {
      ({ addrs, unresolved } = await resolveNow(host, t));
    }
    if (unresolved) {
      // audit 2026-11-23 (fail-closed): a host that already resolved publicly this boot and now
      // never-resolved keeps the bind precedent here; the dial refuses it.
      const d = driftState.get(host);
      if (d && Array.isArray(d.firstSeen) && d.firstSeen.length > 0) {
        logger.security('proxy-dns-resolution-lost', { host });
        return { ok: false, address: null, lost: true };
      }
      return { ok: true, unresolved: true };
    }
    const hit = (addrs || []).find((a) => isPrivateAddress(a.address));
    if (hit) return { ok: false, address: hit.address };
    const d = driftState.get(host);
    if (d) {
      const sig = (addrs || []).map((a) => a.address).sort().join(',');
      const seen = (d.firstSeen || []).map((a) => a.address).sort().join(',');
      if (sig !== seen && !d.driftLogged) {
        d.driftLogged = true;
        logger.event('dns-drift', { host, from: seen, to: sig });
        historyStore.append({ kind: 'event', event: { action: 'dns-drift', subject: host, verdict: 'detected', reason: `${seen} → ${sig}` } });
      }
    }
    return { ok: true, addrs };
  }
  return assertForwardResolution;
}

// local discovery answers (2026-11-20): the app probes the local proxy unauthenticated, so answer
// with real empty responses instead of 401. /v1/models is NOT here, with a token it forwards.
const localDiscoveryAnswers = {
  'GET /api/v1/models': { object: 'list', data: [] },
  'GET /api/tags': { models: [] },
  'GET /api/show': { details: { family: 'cloak' } },
  'POST /api/show': { details: { family: 'cloak' } },
  'GET /version': 'cloak',
  'GET /props': { object: 'list', data: [] },
  'GET /v1/props': { object: 'list', data: [] },
};
function localDiscoveryAnswer(method, suffix) {
  return localDiscoveryAnswers[method + ' ' + suffix];
}
const unauthDiscoveryAnswers = {
  'GET /v1/models': { object: 'list', data: [] },
  'POST /v1/models': { object: 'list', data: [] },
};

module.exports = {
  responseDecoders,
  dialUpstream,
  PROXY_TIMEOUT_MS,
  createForwardResolution,
  localDiscoveryAnswer,
  unauthDiscoveryAnswers,
};
