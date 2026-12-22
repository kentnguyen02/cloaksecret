'use strict';

// owner-configured provider upstreams (P2, agent-blind tier). the table is providers.json inside
// the isolated vault dir (SYSTEM-only), so only an elevated owner or the service can change it.
// the metadata-scoped client token can never add destinations (closes the vault-drain S1).
// validation runs at `cloak add-provider` and leniently again here: bad entries are skipped with reasons.

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');

const PROVIDERS_FILE = 'providers.json';
const AUTH_STYLES = ['authorization-bearer', 'x-api-key', 'x-goog-api-key'];
const RESERVED_NAMES = new Set(['generic', 'mock-provider', 'openai', 'anthropic', 'google', '__proto__', 'constructor', 'prototype']);

function validName(name) {
  if (typeof name !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,30}$/i.test(name)) return 'invalid name (letters, digits, - _ ; 1-31 chars)';
  const lower = name.toLowerCase();
  if (RESERVED_NAMES.has(lower)) return 'reserved name';
  return null;
}

function validBaseUrl(u, { allowLoopback = false } = {}) {
  let parsed;
  try { parsed = new URL(u); } catch { return 'invalid URL'; }
  const host = parsed.hostname.toLowerCase();
  const hostKey = host.replace(/^\[|\]$/g, '');
  const isLoopback = hostKey === '127.0.0.1' || hostKey === 'localhost' || hostKey === '::1';
  if (parsed.protocol !== 'https:') {
    // loopback is local, so http is allowed for it under the explicit escape. M5 (audit 2026-11-12):
    // the host decides now, not the reason string.
    if (!(allowLoopback && isLoopback && parsed.protocol === 'http:')) return 'https-only';
  }
  if (parsed.username || parsed.password) return 'no credentials in URL';
  if (isLoopback) {
    if (allowLoopback) return null;
    return net.isIP(host) ? 'IP-literal hosts not allowed (use a domain)' : 'private/local hostnames not allowed';
  }
  if (net.isIP(host)) return 'IP-literal hosts not allowed (use a domain)';
  if (host.endsWith('.local') || host.endsWith('.internal')) return 'private/local hostnames not allowed';
  if (!host.includes('.')) return 'single-label hostname not allowed';
  return null;
}

// opts.allowLoopbackHttp: the vault-dir loader permits http://127.0.0.1 for tests and local runtimes;
// the CLI keeps https-only for production entries.
function validateCustomProvider(name, def, opts = {}) {
  const nameErr = validName(name);
  if (nameErr) return { error: nameErr };
  if (typeof def !== 'object' || def === null) return { error: 'missing definition' };
  const urlErr = validBaseUrl(def.baseUrl, { allowLoopback: !!opts.allowLoopbackHttp });
  if (urlErr) return { error: urlErr };
  if (!AUTH_STYLES.includes(def.authStyle)) return { error: 'authStyle must be one of: ' + AUTH_STYLES.join(', ') };
  let prefixes = def.allowedPathPrefixes;
  if (!Array.isArray(prefixes) || prefixes.length === 0 || prefixes.length > 8) prefixes = ['/v1/'];
  for (const pre of prefixes) {
    if (typeof pre !== 'string' || !pre.startsWith('/') || pre.includes('..')) return { error: 'invalid allowedPathPrefixes' };
  }
  const u = new URL(def.baseUrl);
  return {
    name: name.toLowerCase(),
    def: {
      displayName: String(def.displayName || name).slice(0, 60),
      scheme: u.protocol === 'https:' ? 'https' : 'http',
      host: u.hostname,
      port: u.port ? Number(u.port) : null,
      baseUrl: def.baseUrl.replace(/\/+$/, ''),
      authStyle: def.authStyle,
      allowedPathPrefixes: prefixes,
      allowedMethods: ['GET', 'POST'],
      addedAt: new Date().toISOString(),
    },
  };
}

// lenient: a corrupt file or a bad entry must never take the proxy down.
function loadCustomProviders(vaultDir) {
  const file = path.join(vaultDir, PROVIDERS_FILE);
  const byName = new Map();
  const errors = [];
  if (!fs.existsSync(file)) return { byName, errors, file };
  let parsed;
  try { parsed = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) {
    errors.push('parse: ' + e.message);
    return { byName, errors, file };
  }
  for (const [name, def] of Object.entries(parsed.providers || {})) {
    const v = validateCustomProvider(name, def, { allowLoopbackHttp: true });
    if (v.error) { errors.push(`${name}: ${v.error}`); continue; }
    byName.set(v.name, v.def);
  }
  return { byName, errors, file };
}

module.exports = { validateCustomProvider, loadCustomProviders };
