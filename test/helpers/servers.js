'use strict';

/** Shared test helpers: service lifecycle on ephemeral ports with isolated temp data dirs. */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startService } = require('../../src/service/server');

/** Every temp dir this process created, swept when the test file ends (hygiene: the
 *  suite used to leak ~30 mkdtemp dirs per run into %TEMP% — 7000+ over a week). */
const tempDirs = new Set();

function makeTempDir(prefix = 'cloak-test-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.add(dir);
  return dir;
}

const { after } = require('node:test');
after(async () => {
  // WU-7: background icon extraction writes into service data dirs — drain the queue
  // before sweeping, or a finishing job recreates a deleted dir (temp leak). The keeper
  // interval holds the loop while draining: the extractor's child is deliberately
  // unref'd, and without this the process can exit before the sweep runs.
  const keeper = setInterval(() => {}, 50);
  try { await require('../../src/service/appIcons').iconQueueIdle(); } catch { /* no queue */ }
  clearInterval(keeper);
  for (const dir of tempDirs) {
    try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 }); } catch { /* best effort */ }
  }
  tempDirs.clear();
});

async function startTestService(overrides = {}) {
  const dataDir = makeTempDir();
  const svc = await startService({
    port: 0,
    dataDir,
    quiet: true,
    demo: true,
    // Tests must not read the host's real deploy stamp (a local install would make drift
    // depend on whichever commit happened to be deployed on the test machine).
    deployStampPath: path.join(dataDir, 'deploy-stamp.json'),
    ...overrides,
  });
  // An override that replaces the dataDir (the identity tests write shield.pid into
  // their own dir) must win over the generated one — svc.dataDir is the source of truth.
  svc.dataDir = overrides.dataDir || dataDir;
  svc.baseUrl = `http://127.0.0.1:${svc.port}`;
  return svc;
}

function adminFetch(svc, method, p, { headers = {}, body = null } = {}) {
  return fetch(`${svc.baseUrl}${p}`, {
    method,
    headers: { authorization: `Bearer ${svc.adminToken}`, ...(body ? { 'content-type': 'application/json' } : {}), ...headers },
    body,
  });
}

/** Fetch as a specific component scope: 'page' | 'shield' | 'mcp' (authz-matrix tests). */
const SCOPE_TOKENS = { admin: 'adminToken', page: 'pageToken', shield: 'shieldToken', mcp: 'mcpToken' };
function scopeFetch(svc, scope, method, p, { headers = {}, body = null } = {}) {
  const token = svc[SCOPE_TOKENS[scope]];
  return fetch(`${svc.baseUrl}${p}`, {
    method,
    headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}), ...headers },
    body,
  });
}

async function adminCreate(svc, value, extra = {}) {
  const res = await adminFetch(svc, 'POST', '/admin/credentials', {
    body: JSON.stringify({ value, provider: 'mock-provider', ...extra }),
  });
  if (res.status !== 201) throw new Error(`adminCreate failed: ${res.status} ${await res.text()}`);
  return res.json();
}

/** Read the mock provider spool: every request the provider received (includes Authorization). */
function readProviderSpool(dataDir) {
  const p = path.join(dataDir, 'provider-spool', 'provider-requests.jsonl');
  if (!fs.existsSync(p)) return [];
  return fs.readFileSync(p, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
}

module.exports = { makeTempDir, startTestService, adminFetch, adminCreate, scopeFetch, readProviderSpool };
