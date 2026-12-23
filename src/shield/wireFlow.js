'use strict';

// vendor endpoint detection at cloak time: the url arrives in the same clipboard event as the
// key, the shield passes it to the swap api and the service binds it. a url from history alone
// never binds, it waits behind the keyboard-verified tray confirm.

const RESERVED_NAMES = new Set(['generic', 'openai', 'anthropic', 'google', 'mock-provider', '__proto__', 'constructor', 'prototype']);
// the proxy re-adds /v1/... from the app path, so a bound baseUrl must not carry it.
const STRIP_SUFFIXES = ['/chat/completions', '/completions', '/messages', '/embeddings', '/models', '/v1beta', '/v1', '/mcp'];

function extractVendorEndpoint(text) {
  if (typeof text !== 'string' || text.length > 65536) return null;
  for (const m of text.matchAll(/https?:\/\/[A-Za-z0-9._-]+(?::\d+)?(?:\/[^\s"'<>\\)]*)?/g)) {
    let url;
    try { url = new URL(m[0]); } catch { continue; }
    const host = url.hostname.toLowerCase();
    if (url.protocol !== 'https:') continue;
    if (/^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|localhost$|\[::1\])/.test(host)) continue;
    if (!host.includes('.')) continue; // single-label
    let p = url.pathname.replace(/\/+$/, '');
    let stripped = true;
    while (stripped && p) {
      stripped = false;
      for (const suf of STRIP_SUFFIXES) {
        if (p.toLowerCase().endsWith(suf)) { p = p.slice(0, -suf.length); p = p.replace(/\/+$/, ''); stripped = true; break; }
      }
    }
    const baseUrl = `https://${host}${url.port ? ':' + url.port : ''}${p}`;
    const name = deriveProviderName(host);
    return { baseUrl, host, name };
  }
  return null;
}

function deriveProviderName(host) {
  if (typeof host !== 'string') return null;
  const labels = host.toLowerCase().replace(/:\d+$/, '').split('.').filter(Boolean);
  if (labels.length < 2) return null;
  const skip = new Set(['api', 'platform', 'www', 'app', 'developer']);
  if (labels.length > 2 && skip.has(labels[0])) labels.shift();
  const name = labels[0].replace(/[^a-z0-9_-]/g, '');
  if (!/^[a-z0-9][a-z0-9_-]{0,30}$/.test(name) || RESERVED_NAMES.has(name)) return null;
  return name;
}

const RECENT_ENDPOINT_WINDOW_MS = 15 * 60 * 1000;

module.exports = { extractVendorEndpoint, pickRecentEndpoint, RECENT_ENDPOINT_WINDOW_MS };

function pickRecentEndpoint(recent, now, windowMs = RECENT_ENDPOINT_WINDOW_MS) {
  if (!Array.isArray(recent) || recent.length === 0) return null;
  const fresh = recent.filter(e => e && typeof e.baseUrl === 'string' && now - e.at <= windowMs);
  if (fresh.length === 0) return null;
  const latest = fresh[fresh.length - 1];
  const distinct = new Set(fresh.map(e => e.baseUrl));
  if (distinct.size > 1) return null; // ambiguous: owner copied several vendors recently
  return latest;
}
