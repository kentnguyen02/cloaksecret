'use strict';

/**
 * Pure CLI helpers for bin/cloak.js: subcommand scanning, port validation, vault
 * boundary checks and data-dir resolution. Kept free of side effects (resolveProvidersPath
 * only reads mode.json) so node --test can exercise the exact parsing the boot path uses.
 */

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

// Every value-taking flag this CLI accepts. The subcommand scanner must skip its value or
// `--vault-mode isolated shield` parses 'isolated' as the subcommand (audit 2026-11-20).
// Exact tokens only: `--flag=value` is not a supported form, so it is correctly NOT in
// this list and is treated as an unknown flag, never as a value-eater.
const VALUE_FLAGS = ['--data-dir', '--port', '--vault-mode', '--migrate-key', '--autocloak', '--from'];

function scanSubcommand(argv) {
  for (let i = 0; i < argv.length; i++) {
    if (VALUE_FLAGS.includes(argv[i])) { i++; continue; }
    if (!argv[i].startsWith('--')) return argv[i];
  }
  return null;
}

function isFlagPresent(argv, flag) {
  // Exact token match that still skips value-flag arguments, so the flag can never be
  // confused with a value another flag carried.
  for (let i = 0; i < argv.length; i++) {
    if (VALUE_FLAGS.includes(argv[i])) { i++; continue; }
    if (argv[i] === flag) return true;
  }
  return false;
}

function flagValue(argv, flag) {
  const i = argv.indexOf(flag);
  if (i === -1) return null;
  const v = argv[i + 1];
  return v && !v.startsWith('--') ? v : null;
}

function parsePort(value) {
  // Same rule as the admin-link gate: integer 1024-65535 only, no garbage.
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isInteger(n) || n < 1024 || n > 65535) return null;
  return n;
}

/** Exact bytes of a Windows .cmd launcher shim. Shared so `cloak install` and `cloak setup`
 *  write byte-identical shims — shipped shims must not change when the helper moves. */
function cmdShimBody(runJs, cli) {
  return `@echo off\r\nnode "${runJs}" -- ${cli} %*\r\n`;
}

// The two absolute Windows deployment paths. Defaults are the exact shipped strings; an env
// override lets an install live off C: without changing the isolation boundary or ACL rules.
const DEFAULT_RUNTIME_DIR = 'C:\\ProgramData\\CloakRuntime';
const DEFAULT_VAULT_DIR = 'C:\\ProgramData\\Cloak\\vault';

/** The single JS resolver for the deployment paths. Empty env values keep the default. */
function resolveCloakPaths(env = process.env) {
  return {
    runtimeDir: env.CLOAK_RUNTIME_DIR || DEFAULT_RUNTIME_DIR,
    vaultDir: env.CLOAK_VAULT_DIR || DEFAULT_VAULT_DIR,
  };
}

// Single source of truth for the isolated vault path: both the elevated admin-link and
// add-provider must refuse a user-writable mode.json that points somewhere else. Derived from
// the same resolver so an override moves the accepted root with the actual vault.
const CANONICAL_VAULT_ROOT = path.dirname(resolveCloakPaths().vaultDir).toLowerCase();
const CANONICAL_VAULT_DIR = resolveCloakPaths().vaultDir.toLowerCase();

function isValidVaultDir(value) {
  if (typeof value !== 'string' || !value) return false;
  const resolved = path.resolve(value);
  return path.isAbsolute(resolved)
    && !resolved.startsWith('\\\\')
    && resolved.toLowerCase().startsWith(CANONICAL_VAULT_ROOT + path.sep)
    && !/[<>"|\r\n\0]/.test(resolved)
    && !resolved.split(path.sep).some((seg) => seg === '..');
}

function resolveDemoDataDir(explicitDataDir) {
  if (explicitDataDir) return path.resolve(explicitDataDir);
  if (process.env.CLOAK_DATA_DIR) return path.resolve(process.env.CLOAK_DATA_DIR);
  // Demo gets its OWN data dir: the default inline dir can carry the isolation marker on
  // an isolated machine, and demo must never boot inside the real vault neighborhood.
  return path.join(os.homedir(), '.cloak-demo');
}

/** Returns a human refusal reason when the dir is the isolated vault (or an isolated-mode
 * marker dir), null when --demo may boot against it. */
function demoDirRejection(dataDir) {
  const resolved = path.resolve(dataDir);
  if (resolved.toLowerCase() === CANONICAL_VAULT_DIR) {
    return 'the isolated vault itself (' + resolved + ')';
  }
  try {
    const marker = JSON.parse(fs.readFileSync(path.join(resolved, 'mode.json'), 'utf8'));
    if (marker && marker.mode === 'isolated') {
      return 'an isolated-mode data dir (its ' + path.join(resolved, 'mode.json') + ' says isolated)';
    }
  } catch { /* no readable marker: not an isolated dir */ }
  return null;
}

/**
 * providers.json lives in the isolated vault on isolated machines (mode.json points there);
 * list-providers and add-provider must resolve the SAME file. Returns { path } or
 * { error } when the marker's vaultDir is outside the canonical vault root.
 */
function resolveProvidersPath(dataDir) {
  let target = path.join(dataDir, 'providers.json');
  try {
    const marker = JSON.parse(fs.readFileSync(path.join(dataDir, 'mode.json'), 'utf8'));
    if (marker.mode === 'isolated' && marker.vaultDir) {
      if (!isValidVaultDir(marker.vaultDir)) {
        return { error: 'mode.json vaultDir is outside the canonical vault root' };
      }
      target = path.join(marker.vaultDir, 'providers.json');
    }
  } catch { /* no marker: inline mode, use the default data dir */ }
  return { path: target };
}

/** Only the loopback service is ever acceptable: mode.json is user-writable. */
function loopbackServiceUrl(value) {
  if (typeof value !== 'string' || !value) return null;
  let u;
  try { u = new URL(value); } catch { return null; }
  if (u.protocol !== 'http:') return null;
  if (!['127.0.0.1', 'localhost', '[::1]', '::1'].includes(u.hostname)) return null;
  if (u.username || u.password) return null;
  const port = Number(u.port || 80);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) return null;
  return u.origin;
}

/**
 * The surface manifest follows the providers.json rule (D8 stage 3): inline it is a file in
 * the data dir; isolated it is the marker's vault file and the CLI must go through the
 * service instead. The CLI never reads the vault: this is path computation only.
 */
function resolveSurfacePath(dataDir) {
  try {
    const marker = JSON.parse(fs.readFileSync(path.join(dataDir, 'mode.json'), 'utf8'));
    if (marker.mode === 'isolated' && marker.vaultDir) {
      if (!isValidVaultDir(marker.vaultDir)) {
        return { error: 'mode.json vaultDir is outside the canonical vault root' };
      }
      return {
        mode: 'isolated',
        path: path.join(marker.vaultDir, 'cloak-surface.json'),
        serviceUrl: loopbackServiceUrl(marker.serviceUrl),
      };
    }
  } catch { /* no marker: inline mode, use the default data dir */ }
  return { mode: 'inline', path: path.join(dataDir, 'cloak-surface.json') };
}

module.exports = {
  VALUE_FLAGS,
  scanSubcommand,
  isFlagPresent,
  flagValue,
  parsePort,
  cmdShimBody,
  resolveCloakPaths,
  CANONICAL_VAULT_ROOT,
  CANONICAL_VAULT_DIR,
  isValidVaultDir,
  resolveDemoDataDir,
  demoDirRejection,
  resolveProvidersPath,
  resolveSurfacePath,
  loopbackServiceUrl,
};
