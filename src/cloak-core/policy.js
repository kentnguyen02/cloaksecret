'use strict';

const net = require('node:net');

// policy engine: provider allowlist + request policy.
// SSRF control: destination comes from this table, never the caller. redirects never followed.

const PROVIDERS = {
  'openai': {
    displayName: 'OpenAI',
    scheme: 'https',
    host: 'api.openai.com',
    port: null,
    authInjection: 'authorization-bearer',
    allowedPathPrefixes: ['/v1/'],
    allowedMethods: ['GET', 'POST'],
  },
  'anthropic': {
    displayName: 'Anthropic',
    scheme: 'https',
    host: 'api.anthropic.com',
    port: null,
    authInjection: 'x-api-key',
    allowedPathPrefixes: ['/v1/'],
    allowedMethods: ['GET', 'POST'],
  },
  'google': {
    displayName: 'Google Gemini API',
    scheme: 'https',
    host: 'generativelanguage.googleapis.com',
    port: null,
    authInjection: 'x-goog-api-key',
    allowedPathPrefixes: ['/v1/', '/v1beta/'],
    allowedMethods: ['GET', 'POST'],
  },
  'mock-provider': {
    displayName: 'Mock Provider (demo)',
    scheme: 'http',
    host: '127.0.0.1',
    port: null, // resolved from the running demo provider
    authInjection: 'authorization-bearer',
    allowedPathPrefixes: ['/v1/'],
    allowedMethods: ['GET', 'POST'],
  },
};

// auth style for a destination with no table entry, from the vendor's own shape (audit A4,
// 2026-11-28): without this an anthropic/gemini gateway 401'd every call. unknown shape -> null.
function inferAuthStyle(baseUrl) {
  let parsed;
  try { parsed = new URL(baseUrl); } catch { return null; }
  const host = parsed.hostname.toLowerCase();
  const path = parsed.pathname.toLowerCase();
  const shape = `${host}${path}`;
  const names = (word) => new RegExp(`(^|[^a-z])${word}([^a-z]|$)`).test(shape);
  if (names('anthropic') || names('claude')) return 'x-api-key';
  if (names('gemini') || names('generativelanguage') || host.endsWith('.googleapis.com')) return 'x-goog-api-key';
  if (path.startsWith('/v1beta')) return 'x-goog-api-key';
  if (path.includes('/messages')) return 'x-api-key';
  return null;
}

function buildAuthHeaders(authInjection, key) {
  switch (authInjection) {
    case 'x-api-key': return { 'x-api-key': key };
    case 'x-goog-api-key': return { 'x-goog-api-key': key };
    case 'authorization-bearer':
    default: return { 'authorization': `Bearer ${key}` };
  }
}

function decodeLayers(s, max = 3) {
  let cur = s;
  for (let i = 0; i < max; i++) {
    let next;
    try { next = decodeURIComponent(cur); } catch { return cur; }
    if (next === cur) break;
    cur = next;
  }
  return cur;
}

function normalizePathSuffix(p) {
  if (typeof p !== 'string') return null;
  if (!p.startsWith('/')) return null;
  if (p.includes('\0')) return null;
  const qIndex = p.indexOf('?');
  const pathPart = qIndex === -1 ? p : p.slice(0, qIndex);
  const queryPart = qIndex === -1 ? '' : p.slice(qIndex);
  if (queryPart.includes('\0') || queryPart.length > 4096) return null;
  // every decode layer: '..' must not survive anywhere in the path.
  const decoded = decodeLayers(pathPart);
  for (const form of [pathPart, decoded]) {
    if (form.includes('..') || form.includes('\\')) return null;
    if (form.startsWith('//')) return null;
    if (form.includes('@')) return null;   // no userinfo tricks in the derived destination path
    if (form.includes('://')) return null; // no absolute-URI smuggling
  }
  // F03-6 (audit 2026-11-28): an encoded separator is not an escape, so an SDK that
  // percent-encodes its path is admitted. an encoded dot stays refused: it only hides a '..'.
  if (/%2e/i.test(decoded)) return null;
  return p;
}

function providerBasePath(baseUrl) {
  try {
    const p = new URL(baseUrl);
    return p.pathname && p.pathname !== '/' ? p.pathname.replace(/\/+$/, '') : null;
  } catch { return null; }
}

// strip the part of suffix that repeats basePath's tail: a gateway at /compatible-mode/v1 got
// .../v1/v1/... and 404'd (audit 2026-11-20). a literal mismatch stays untouched.
function stripOverlappingBasePath(basePath, suffix) {
  const baseSegs = basePath.split('/').filter(Boolean);
  const sufSegs = suffix.split('/').filter(Boolean);
  const maxK = Math.min(baseSegs.length, sufSegs.length);
  for (let k = maxK; k > 0; k--) {
    let same = true;
    for (let i = 0; i < k; i++) {
      if (baseSegs[baseSegs.length - k + i] !== sufSegs[i]) { same = false; break; }
    }
    if (same) return '/' + sufSegs.slice(k).join('/');
  }
  return suffix;
}

// prototype-safe lookup: '__proto__' and 'constructor' must never resolve.
function getProvider(name, customByName = null) {
  if (typeof name !== 'string') return null;
  const lower = name.toLowerCase();
  if (Object.prototype.hasOwnProperty.call(PROVIDERS, lower) && PROVIDERS[lower]) return PROVIDERS[lower];
  if (customByName && customByName.has(lower)) {
    const c = customByName.get(lower);
    return { displayName: c.displayName || name, baseUrl: c.baseUrl, authInjection: c.authStyle, allowedPathPrefixes: c.allowedPathPrefixes, allowedMethods: c.allowedMethods || ['GET', 'POST'], custom: true };
  }
  return null;
}

// mock-provider exists only in demo mode, never in a production build.
function providerNames(demo = false, customByName = null) {
  const names = Object.keys(PROVIDERS).filter(k => demo || k !== 'mock-provider');
  if (customByName) for (const k of customByName.keys()) if (!names.includes(k)) names.push(k);
  return names;
}

const DISCOVERY_PATHS = ['/api/tags', '/api/show', '/api/v1/models', '/version'];

function upstreamUrlError(u, { allowIpLiteral = false } = {}) {
  let parsed;
  try { parsed = new URL(u); } catch { return 'invalid URL'; }
  const hostKey = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const isLoopback = hostKey === '127.0.0.1' || hostKey === 'localhost' || hostKey === '::1';
  if (parsed.protocol !== 'https:' && !isLoopback) return 'https-only (loopback http allowed for tests/local runtimes)';
  if (parsed.username || parsed.password) return 'no credentials in URL';
  const host = hostKey;
  // F03-5 (audit 2026-11-28): an ip literal or .internal name is a destination the operator may
  // legitimately be given, so the bind-time resolver decides. .local and single labels stay refused.
  if (host === 'localhost' || host.endsWith('.local')) return 'private/local hostnames not allowed';
  // the model override lane must be a name: its pinning and SNI assume one. allowIpLiteral is bind-path only.
  if (!allowIpLiteral && net.isIP(host)) return 'ip-literal not allowed for this lane';
  if (!host.includes('.') && !net.isIP(host)) return 'single-label hostname not allowed';
  return null;
}

function resolveUpstreamOverride(providerKey, defaultScheme, defaultHost, overrides) {
  const key = String(providerKey || '').toUpperCase();
  const fromEnv = process.env[`CLOAK_UPSTREAM_${key}_URL`];
  // per-instance overrides win over ambient env, so a global CLOAK_UPSTREAM_*_URL never hijacks an explicit run.
  const candidates = [overrides && overrides[providerKey], fromEnv];
  for (const c of candidates) {
    if (!c) continue;
    const u = String(c).trim().replace(/\/+$/, '');
    let parsedUp;
    try { parsedUp = new URL(u); } catch { return null; }
    const host = parsedUp.hostname.toLowerCase().replace(/^\[|\]$/g, ''); // IPv6 literal without brackets
    if (host === '127.0.0.1' || host === 'localhost' || host === '::1') return u;
    const urlErr = upstreamUrlError(u);
    if (urlErr) return null;
    return u;
  }
  return `${defaultScheme}://${defaultHost}`;
}

function evaluateProxyRequest(record, { method, pathSuffix, runtimePort = null, upstreamOverrides = null, customByName = null }) {
  const provider = getProvider(record?.provider, customByName);
  const bound = record?.upstream || null; // cloak-time bound destination (universal routing)
  if (!provider && !bound) return { ok: false, reason: 'unknown_provider', status: 403 };
  const suffix = normalizePathSuffix(pathSuffix);
  if (suffix === null) return { ok: false, reason: 'invalid_path', status: 403 };
  const upper = String(method || '').toUpperCase();
  const allowedMethods = provider ? provider.allowedMethods : ['GET', 'POST'];
  if (!allowedMethods.includes(upper)) return { ok: false, reason: 'method_not_allowed', status: 405 };
  // bound destinations carry their own path prefix (/v1 from the vendor's base url) and apps keep
  // it, so strip that one duplication. incident 2026-11-06: base + suffix gave /v1/v1, all 404.
  let boundPath = null;
  if (!provider && bound) {
    try {
      const p = new URL(bound.baseUrl);
      boundPath = p.pathname && p.pathname !== '/' ? p.pathname.replace(/\/+$/, '') : null;
    } catch { boundPath = null; }
  } else if (provider && provider.custom) {
    boundPath = providerBasePath(provider.baseUrl);
  }
  const storedPrefixes = record.policy && record.policy.allowedPathPrefixes;
  const prefixBase = (storedPrefixes && storedPrefixes.length) ? storedPrefixes
    : (provider ? provider.allowedPathPrefixes : (boundPath ? [`${boundPath}/`] : ['/v1/', '/v1beta/', '/mcp/', '/mcp']));
  // copy before pushing (WP2 2026-12-07): the source array is stored/shared state; the discovery
  // push below must never mutate the record's array or the live PROVIDERS table.
  const prefixes = [...prefixBase];
  // discovery contract (P3, audit 2026-11-20): allowDiscovery admits exactly DISCOVERY_PATHS.
  if (record?.policy?.allowDiscovery === true) prefixes.push(...DISCOVERY_PATHS);
  const exactBoundPath = !storedPrefixes && boundPath && suffix === boundPath;
  // exact-or-prefix (2026-11-08): '/mcp' admits /mcp and /mcp/... but never /mcpX.
  const prefixAllows = (pre, s) => pre.endsWith('/')
    ? s.startsWith(pre)
    : (s === pre || s.startsWith(`${pre}/`));
  const rootApiAction = !provider && !boundPath && !storedPrefixes && upper === 'POST' &&
    (record.protocol === 'anthropic' ? suffix === '/messages'
      : record.protocol === 'openai' && (suffix === '/chat/completions' || suffix === '/responses'));
  if (!prefixes.some(pre => prefixAllows(pre, suffix)) && !exactBoundPath && !rootApiAction) {
    return { ok: false, reason: 'destination_not_allowed', status: 403 };
  }
  // destination is a property of the deployment, never of the caller. the loopback port belongs to
  // the mock provider; real vendors answer on their own port and runtimePort breaks TLS.
  let base;
  let authInjection;
  if (provider) {
    const port = provider.port || (provider.host === '127.0.0.1' ? runtimePort : null);
    const defaultBase = `${provider.scheme}://${provider.host}${port ? `:${port}` : ''}`;
    if (provider.custom) {
      // custom provider: baseUrl was validated at registration.
      base = provider.baseUrl;
    } else if (provider.host === '127.0.0.1') {
      // mock loopback: the deployment decides, env override ignored so tests stay deterministic.
      base = defaultBase;
    } else {
      base = resolveUpstreamOverride(record.provider, provider.scheme, provider.host, upstreamOverrides);
      if (!base) return { ok: false, reason: 'invalid_upstream_override', status: 403 };
    }
    authInjection = provider.authInjection;
  } else {
    // no table entry: route to the credential's own bound destination, validated at bind time.
    base = bound.baseUrl.replace(/\/+$/, '');
    // style order (ROADMAP A4): table > credential > inference > bearer. the blanket bind-time
    // bearer says nothing, so it yields to inference.
    const storedStyle = bound.authInjection && bound.authInjection !== 'authorization-bearer'
      ? bound.authInjection : null;
    const nativeStyle = record.protocol === 'anthropic' ? 'x-api-key' : record.protocol === 'openai' ? 'authorization-bearer' : null;
    authInjection = storedStyle || inferAuthStyle(base) || nativeStyle || 'authorization-bearer';
  }
  let forwardPath = suffix;
  if (!provider && boundPath) {
    if (forwardPath === boundPath) forwardPath = '/';
    else if (forwardPath.startsWith(`${boundPath}/`)) forwardPath = forwardPath.slice(boundPath.length);
  } else if (provider && provider.custom && boundPath) {
    if (forwardPath === boundPath) forwardPath = '/';
    else if (forwardPath.startsWith(`${boundPath}/`)) forwardPath = forwardPath.slice(boundPath.length);
    else forwardPath = stripOverlappingBasePath(boundPath, forwardPath);
  }
  const target = new URL(base + forwardPath);
  return { ok: true, target, authInjection };
}

const FORWARD_HEADERS = new Set([
  'accept', 'accept-encoding', 'content-type', 'content-length', 'user-agent', 'x-request-id',
  'content-encoding',
  'anthropic-version', // required by the Anthropic API on every call
  // mcp session headers (2026-11-08): without these a stateful MCP server never holds a session.
  'mcp-session-id',
  'mcp-protocol-version',
]);

function sanitizeForwardHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    const name = k.toLowerCase();
    if (FORWARD_HEADERS.has(name)) out[name] = Array.isArray(v) ? v[0] : String(v);
  }
  return out;
}

// private / loopback / link-local / CGNAT / multicast ranges, v4 and v6. M7 + S9 (audit
// 2026-11-12): a destination that resolves here must never carry a key, metadata included.
function isPrivateAddress(ip) {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip || ''));
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 0 || a === 10 || a === 127) return true;                 // this network, loopback
    if (a === 169 && b === 254) return true;                            // link-local (cloud metadata)
    if (a === 172 && b >= 16 && b <= 31) return true;                   // private
    if (a === 192 && b === 168) return true;                            // private
    if (a === 100 && b >= 64 && b <= 127) return true;                  // CGNAT
    if (a === 198 && (b === 18 || b === 19)) return true;              // benchmark
    if (a >= 224) return true;                                         // multicast + reserved
    return false;
  }
  const v6 = String(ip || '').toLowerCase();
  if (v6 === '::' || v6 === '::1') return true;
  if (/^fe[89ab]/.test(v6)) return true;                                // link-local
  if (/^f[cd]/.test(v6)) return true;                                  // unique local
  if (v6.startsWith('ff')) return true;                                // multicast
  const mapped = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(v6);
  if (mapped) return isPrivateAddress(mapped[1]);
  return false;
}

module.exports = { PROVIDERS, getProvider, providerNames, DISCOVERY_PATHS, evaluateProxyRequest, normalizePathSuffix, sanitizeForwardHeaders, buildAuthHeaders, inferAuthStyle, upstreamUrlError, isPrivateAddress };
