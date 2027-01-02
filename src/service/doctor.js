'use strict';

// cloak doctor: is this machine ready, and is Cloak actually protecting me? read-only against the real
// vault, never prints secret material, findings name the place and never the value.
// the live self-test runs the real chain with no network: throwaway service in a temp data dir, child in
// the exact `cloak run` env, a synthetic key, local stand-in vendor.

const fs = require('node:fs');
const os = require('node:os');
const net = require('node:net');
const http = require('node:http');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');

const { SecretStore, dpapiWrap, dpapiUnwrap, storageModeLabel } = require('../cloak-core/store');
const { AGENT_CATALOG } = require('../cloak-core/agentCatalog');
const { Registry } = require('../cloak-core/registry');
const { detectSecrets } = require('../cloak-core/detector');
const { isReference, REF_IN_TEXT_SOURCE } = require('../cloak-core/reference');
const { resolveDataDir } = require('./datadir');
const { BASE_URL_VARS, buildSessionEnv } = require('./sessionEnv');
const { SURFACE_FILENAME } = require('../cloak-core/surfaceManifest');

// probe names derive from the agent catalog bins, the same table discovery uses (docs section 9).
const AI_CLIS = [...new Set(AGENT_CATALOG.flatMap(a => a.bins))];
const DEFAULT_PORT = 8787;

function check(id, status, summary, hint = null) {
  return { id, status, summary, ...(hint ? { hint } : {}) };
}

// true when this process runs with an elevated Windows token (or root on unix).
// `net.exe session` succeeds only for elevated tokens: cheap, no new dependencies.
function isElevated() {
  if (process.platform !== 'win32') {
    return typeof process.getuid === 'function' && process.getuid() === 0;
  }
  try {
    const r = spawnSync('net.exe', ['session'], { stdio: 'ignore' });
    return r.status === 0;
  } catch {
    return false;
  }
}

function isInside(child, parent) {
  const rel = path.relative(path.resolve(parent), path.resolve(child));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function checkNode() {
  const major = parseInt(process.versions.node.split('.')[0], 10);
  return major >= 20
    ? check('node', 'ok', `Node ${process.versions.node}`)
    : check('node', 'fail', `Node ${process.versions.node} is too old`, 'Install Node 20 or newer.');
}

function checkPlatform(platform) {
  return platform === 'win32'
    ? check('platform', 'ok', 'Windows (supported platform)')
    : check('platform', 'warn', `${platform} is not supported yet`, 'CredLoop is Windows-first; storage falls back to a weaker key file here.');
}

function checkDataDirLocation(dataDir, cwd) {
  if (isInside(dataDir, cwd)) {
    return check('data-dir', 'warn', `Data dir ${dataDir} is inside the current workspace`,
      'Agents can read the workspace. Use the default (%USERPROFILE%\\.cloak-mvp) or set CLOAK_DATA_DIR outside it.');
  }
  return check('data-dir', 'ok', `Data dir ${dataDir} (outside the workspace)`);
}

function checkOsKeystore(platform) {
  if (platform !== 'win32') return check('os-keystore', 'warn', 'No OS key store integration on this platform');
  try {
    const probe = crypto.randomBytes(32);
    const back = dpapiUnwrap(dpapiWrap(probe));
    if (!crypto.timingSafeEqual(probe, back)) throw new Error('mismatch');
    return check('os-keystore', 'ok', 'Windows DPAPI round-trip works');
  } catch (e) {
    return check('os-keystore', 'fail', `Windows DPAPI round-trip failed (${e.message})`,
      'New vaults would fall back to a plain key file. Check that powershell.exe runs for this user.');
  }
}

// inspect an existing vault without creating or rewriting anything: no key is minted, nothing is written.
function checkVault(dataDir) {
  const has = (f) => fs.existsSync(path.join(dataDir, f));
  if (!has('secrets.enc') && !has('registry.json')) {
    return [check('vault', 'info', 'No vault yet (created on first start)')];
  }
  const out = [];
  const dpapi = has('master.key.dpapi');
  const weak = has('master.key.weak-fallback');
  if (dpapi) out.push(check('vault-key', 'ok', `Vault storage: ${storageModeLabel('dpapi')}`));
  else if (weak) out.push(check('vault-key', 'warn', `Vault storage: ${storageModeLabel('weak-fallback')}`,
    'Anyone who can read the data dir can decrypt the vault, and the directory still decrypts if it is copied to another machine.'));
  else return [...out, check('vault-key', 'fail', 'Vault exists but its master key is missing', 'The stored credentials cannot be decrypted.')];

  if (!has('secrets.enc') || !(has('registry.enc') || has('registry.json'))) {
    return [...out, check('vault', 'fail', 'Vault is incomplete (secrets.enc or registry missing)')];
  }
  try {
    const store = new SecretStore(dataDir, { preferWeak: !dpapi });
    const registry = new Registry(dataDir, { masterKeyProvider: () => store.masterKey });
    let good = 0;
    let bad = 0;
    for (const rec of registry.list()) {
      try { store.get(rec.id, { readOnly: true }); good++; } catch { bad++; }
    }
    store.zeroize(); // audit F02-5: wipe the 32-byte key, not just the reference
    out.push(bad === 0
      ? check('vault', 'ok', `Vault opens; ${good} credential(s) decrypt cleanly`)
      : check('vault', 'fail', `${bad} of ${good + bad} credential(s) fail to decrypt or are missing`,
        'Tampered or partially deleted store; delete and re-add those credentials.'));
  } catch (e) {
    out.push(check('vault', 'fail', `Vault cannot be opened (${e.message})`));
  }
  return out;
}

/** Is a Shield running for this data dir? (info, not a failure: the Shield is optional) */
function checkShieldRunning(dataDir) {
  const pidFile = path.join(dataDir, 'shield.pid');
  if (!fs.existsSync(pidFile)) {
    return check('shield', 'info', 'Clipboard Shield is not running', 'Start it with: node bin/cloak.js shield');
  }
  const pid = parseInt(fs.readFileSync(pidFile, 'utf8'), 10);
  let alive = false;
  try { process.kill(pid, 0); alive = true; } catch (e) { alive = e.code === 'EPERM'; }
  return alive
    ? check('shield', 'ok', `Clipboard Shield is running (pid ${pid})`)
    : check('shield', 'warn', 'A Shield was started here but is no longer running', 'Your clipboard is NOT protected. Start it again: node bin/cloak.js shield');
}

function checkPort(port) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once('error', (e) => resolve(check('port', 'warn', `Port ${port} is in use (${e.code})`,
      'The default service will not start there; `credloop run` picks a free port and is unaffected.')));
    srv.listen(port, '127.0.0.1', () => srv.close(() => resolve(check('port', 'ok', `Port ${port} is free on 127.0.0.1`))));
  });
}

/** Plaintext keys already in the environment: the one place no Cloak layer can reach, because
 *  every process the owner starts inherits them. */
// MCP DISTINCTION: MCP server env keys never become app
// API-key rows (the server process reads its env directly; a cloak reference would 401). The
// doctor's mcp-keys check is their honest visibility surface: real plaintext exposure is named,
// vault references inside MCP blocks are deliberate pointers and are not exposure.
function hasMcpRegistration(home, appData) {
  const files = [path.join(home, '.claude.json'), path.join(home, '.cursor', 'mcp.json'),
    path.join(appData || path.join(home, 'AppData', 'Roaming'), 'Claude', 'claude_desktop_config.json'),
    path.join(home, '.codex', 'config.toml')];
  let unknown = false;
  for (const file of files) {
    try {
      const stat = fs.lstatSync(file);
      if (!stat.isFile() || stat.size > 8388608) { unknown = true; continue; }
      const text = fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '');
      if (file.endsWith('.toml')) {
        if (/^\s*\[\s*mcp_servers\s*\.\s*["']?(?:cloak|credloop)["']?\s*[.\]]/m.test(text)) return true;
      } else {
        const servers = JSON.parse(text).mcpServers;
        if (servers?.cloak || servers?.credloop) return true;
      }
    } catch (e) { if (e.code !== 'ENOENT') unknown = true; }
  }
  return unknown ? null : false;
}

function checkMcpKeys(opts = {}) {
  let exposure = opts.mcpExposure;
  if (!Array.isArray(exposure)) {
    if (!opts.mcpScan) return []; // the CLI opts in; tests inject mcpExposure
    try {
      const { scanApps } = require('../cloak-core/appInventory');
      exposure = (scanApps({ referenceToRecord: new Map(), valuesToReference: new Map(), upstreamByReference: new Map() },
        { roots: [os.homedir()], keyIdSecret: Buffer.alloc(32, 1) })).mcpExposure || [];
    } catch { return []; } // a peripheral check never fails the doctor on its own hiccup
  }
  const raw = exposure.filter(e => e.kind !== 'ref');
  if (!raw.length) return [check('mcp-keys', 'ok', 'No plaintext keys inside MCP server blocks')];
  const files = [...new Set(raw.map(e => e.rel))].join(', ');
  return [check('mcp-keys', 'warn', `${raw.length} plaintext key(s) inside MCP server blocks (${files})`,
    'MCP servers read their env values directly, so they cannot be substituted by the app cloak flow. Leave as-is or revoke the key at its provider.')];
}

function checkEnvSecrets(env) {
  const raw = [];
  const cloaked = [];
  for (const [name, value] of Object.entries(env)) {
    if (!value || name.startsWith('CLOAK_') || name === 'Path' || name === 'PATH') continue;
    if (isReference(value)) { cloaked.push(name); continue; }
    const findings = detectSecrets(`${name}=${value}`)
      .filter(f => (f.confidence === 'high' || f.confidence === 'medium') && !isReference(f.value));
    if (findings.length > 0) raw.push(name);
  }
  const out = [];
  if (raw.length > 0) {
    out.push(check('env-secrets', 'warn', `Plaintext key(s) in the environment: ${raw.sort().join(', ')}`,
      'Every process you start, including AI agents, inherits these. Store them in CredLoop and use the reference instead.'));
  } else {
    out.push(check('env-secrets', 'ok', 'No plaintext keys found in the environment'));
  }
  if (cloaked.length > 0) out.push(check('env-references', 'info', `CredLoop references in the environment: ${cloaked.sort().join(', ')}`));
  return out;
}

function checkBaseUrlOverrides(env) {
  const set = Object.keys(BASE_URL_VARS).filter(n => env[n]);
  return set.length === 0
    ? check('base-urls', 'ok', 'No model base-URL variables set; `credloop run` can take over cleanly')
    : check('base-urls', 'warn', `Already set: ${set.join(', ')}`,
      '`credloop run` overrides these for its child, so a gateway they point at is bypassed. To keep it, set CLOAK_UPSTREAM_<OPENAI|ANTHROPIC|GOOGLE>_URL to that gateway.');
}

function findOnPath(name, platform) {
  const res = spawnSync(platform === 'win32' ? 'where' : 'which', [name], { encoding: 'utf8', windowsHide: true, timeout: 10000 });
  if (res.status !== 0 || !res.stdout) return null;
  return res.stdout.split(/\r?\n/).find(Boolean) || null;
}

function checkAiClis(platform, find = findOnPath) {
  const found = AI_CLIS.map(n => [n, find(n, platform)]).filter(([, p]) => p);
  return found.length > 0
    ? check('ai-clis', 'ok', `AI CLIs on PATH: ${found.map(([n]) => n).join(', ')}`)
    : check('ai-clis', 'info', `None of ${AI_CLIS.join(', ')} found on PATH`, 'Install one to use `credloop run -- <cli>`.');
}

function checkLaunchers(dataDir, env) {
  const binDir = path.join(dataDir, 'bin');
  const launchers = fs.existsSync(binDir) ? fs.readdirSync(binDir).filter(f => /^cloak-.+\.cmd$/i.test(f)) : [];
  if (launchers.length === 0) return check('launchers', 'info', 'No launchers installed', 'Optional: `credloop install <cli>`.');
  const pathVar = env.Path || env.PATH || '';
  const onPath = pathVar.split(path.delimiter).some(p => p && path.resolve(p).toLowerCase() === binDir.toLowerCase());
  const names = launchers.map(f => f.replace(/\.cmd$/i, '')).join(', ');
  return onPath
    ? check('launchers', 'ok', `Launchers on PATH: ${names}`)
    : check('launchers', 'warn', `Launchers installed but ${binDir} is not on PATH: ${names}`, `Add it: set PATH=%PATH%;${binDir}`);
}

// D8 stage 3: a manifest-looking file in a known app home is never parsed. stat the exact
// filename only, report path and count. isolated mode never reads the operative manifest either.
function checkSurfaceManifest(dataDir, home, platform, vaultDir = null) {
  const tag = { win32: 'win', darwin: 'mac', linux: 'lin' }[platform] || null;
  const operative = path.join(vaultDir || dataDir, SURFACE_FILENAME);
  const found = new Set();
  for (const entry of AGENT_CATALOG) {
    for (const h of entry.homes || []) {
      if (h.os && h.os !== tag) continue;
      const p = path.join(home, ...String(h.rel).split('/'), SURFACE_FILENAME);
      if (isInside(p, dataDir)) continue;
      if (path.resolve(p).toLowerCase() === path.resolve(operative).toLowerCase()) continue;
      try { if (fs.statSync(p).isFile()) found.add(p); } catch { /* absent */ }
    }
  }
  if (!found.size) return [];
  const paths = [...found];
  return [check('surface-manifest', 'warn',
    `${paths.length} manifest-looking file(s) outside the data dir (ignored): ${paths.join(', ')} (manifest-outside-data-dir)`,
    'The scanner reads only the operative manifest inside the data dir. A vendor declaration inside an app install stays inert until enrolled with `credloop surface enroll`.')];
}

// a WSL distro registered for this user: the HKCU Lxss key exists. legacy WSL1 distros register here
// too, so the hint can show where localhost would actually reach the service.
function detectWslDistro() {
  if (process.platform !== 'win32') return false;
  try {
    const r = spawnSync('reg.exe', ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss'], { stdio: 'ignore', windowsHide: true });
    return r.status === 0;
  } catch {
    return false;
  }
}

const WSL2_HINT = [
  'AI CLIs inside WSL2 have their own loopback, so 127.0.0.1:8787 inside WSL does not reach the Windows service.',
  'The service binds 127.0.0.1 on Windows only, so a NAT-mode host IP will not work either.',
  'The working remedy: enable mirrored networking — Win11 22H2+, add `networkingMode=mirrored` to %USERPROFILE%\\.wslconfig, then `wsl --shutdown` and restart WSL.',
].join('\n');

// info, not warn: nothing is broken on this machine, the hint only closes a reachability gap between
// WSL2's own loopback and the Windows service.
function checkWsl2(platform, detect = detectWslDistro) {
  if (platform !== 'win32' || !detect()) return [];
  return [check('wsl2', 'info', 'WSL2 detected on this machine (a WSL distro is registered for this user)', WSL2_HINT)];
}

// the probe value arrives as argv[1], never in the environment (F02-6, audit 2026-11-28): doctor is the
// thing that warns about env-borne keys, so its own synthetic key must not be one.
const PROBE_CHILD = `
const names = ${JSON.stringify(Object.keys(BASE_URL_VARS))};
const seen = Object.fromEntries(names.map(n => [n, process.env[n] || null]));
const probe = process.argv[1] || '';
// The child is the only thing that can see its own environment, so it reports whether the
// probe it was asked to send also showed up there. True means the key leaked back into the
// env it was moved out of.
const probeInEnv = probe !== '' && Object.values(process.env).some(v => typeof v === 'string' && v.includes(probe));
(async () => {
  let status = null;
  try {
    const r = await fetch(process.env.OPENAI_BASE_URL + '/v1/chat/completions', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ messages: [{ role: 'user', content: 'doctor probe ' + probe }] }),
    });
    status = r.status;
  } catch (e) { status = 'error:' + (e.cause && e.cause.code || e.name); }
  process.stdout.write(JSON.stringify({ seen, status, probeInEnv }));
})();
`;

function runChild(env, timeoutMs, probe) {
  return new Promise((resolve) => {
    const argv = ['-e', PROBE_CHILD];
    if (probe) argv.push(probe);
    const child = spawn(process.execPath, argv, { env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    let stdout = '';
    const timer = setTimeout(() => child.kill(), timeoutMs);
    child.stdout.on('data', c => { stdout += c; });
    child.on('error', () => { clearTimeout(timer); resolve(null); });
    child.on('exit', () => {
      clearTimeout(timer);
      try { resolve(JSON.parse(stdout)); } catch { resolve(null); }
    });
  });
}

async function liveSelfTest({ timeoutMs = 60000, startService } = {}) {
  // the caller passes startService in: requiring ./server here is a cycle (cleanse WU-8).
  if (typeof startService !== 'function') throw new Error('liveSelfTest requires a startService parameter');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-doctor-'));
  const received = [];
  const vendor = http.createServer((req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      received.push(body);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  let svc = null;
  try {
    await new Promise(r => vendor.listen(0, '127.0.0.1', r));
    const vendorUrl = `http://127.0.0.1:${vendor.address().port}`;
    svc = await startService({
      port: 0, dataDir: tmp, quiet: true, autocloakMode: 'on',
      upstreamOverrides: { openai: vendorUrl, anthropic: vendorUrl, google: vendorUrl },
    });
    const base = `http://127.0.0.1:${svc.port}`;
    // synthetic, generated per run, travels as argv not env (F02-6).
    const probe = `sk-proj-${crypto.randomBytes(24).toString('hex')}`;
    const env = buildSessionEnv(base, process.env);
    const result = await runChild(env, timeoutMs, probe);

    if (!result) return check('self-test', 'fail', 'Probe child did not run', 'Could not launch a Node child process.');
    if (result.probeInEnv) {
      return check('self-test', 'fail', 'The synthetic probe key is visible in the child\u2019s environment',
        'The doctor is the thing that warns about env-borne keys, so its own probe must travel outside the environment.');
    }
    const wrong = Object.entries(BASE_URL_VARS).filter(([n, route]) => result.seen[n] !== `${base}/llm/${route}`).map(([n]) => n);
    if (wrong.length > 0) return check('self-test', 'fail', `Child did not receive the CredLoop base URLs: ${wrong.join(', ')}`);
    if (result.status !== 200) return check('self-test', 'fail', `Probe through /llm/openai failed (status ${result.status})`);
    const body = received.join('\n');
    if (body.includes(probe)) {
      return check('self-test', 'fail', 'The synthetic key reached the vendor unscrubbed',
        'Model traffic is NOT being protected. Do not use `credloop run` until this passes.');
    }
    if (![...body.matchAll(new RegExp(REF_IN_TEXT_SOURCE, 'g'))].some(match => match[1] === 'OPENAI')) return check('self-test', 'fail', 'Vendor did not receive a CredLoop reference in place of the key');
    return check('self-test', 'ok', 'Live chain works: child got the base URLs, synthetic key was replaced before the vendor');
  } catch (e) {
    return check('self-test', 'fail', `Self-test could not run (${e.message})`);
  } finally {
    if (svc) await svc.close().catch(() => {});
    await new Promise(r => vendor.close(() => r()));
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* temp cleanup is best effort */ }
  }
}

// opts: dataDir, cwd, port, env, platform, live, findOnPath and detectWsl (both injectable for tests).
async function runDoctor(opts = {}) {
  const env = opts.env || process.env;
  const platform = opts.platform || process.platform;
  const dataDir = resolveDataDir(opts.dataDir || null);

  // isolated mode (Stage 2 Option A): the vault belongs to the service user and must be unreadable from this
  // account, so the direct-vault checks would be wrong here. doctor verifies the isolation boundary itself.
  const modeMarker = path.join(dataDir, 'mode.json');
  if (fs.existsSync(modeMarker)) {
    let marker = {};
    try { marker = JSON.parse(fs.readFileSync(modeMarker, 'utf8')); } catch { /* corrupt marker: fall through */ }
    if (marker.mode === 'isolated') {
      const checks = [
        checkNode(),
        checkPlatform(platform),
        check('vault-mode', 'ok', `Vault ISOLATED (service user owns it; service at ${marker.serviceUrl})`),
      ];
      // the boundary probe only means something from a NON-elevated prompt: setup-isolation grants
      // Administrators full control by design, so an elevated FAIL is the ACL working, not a hole.
      // say so instead of failing.
      const vaultDir = marker.vaultDir || null;
      if (vaultDir) {
        const elevated = opts.isElevated !== undefined ? opts.isElevated : isElevated();
        if (elevated) {
          checks.push(check('isolation', 'warn', 'Isolation probe skipped: this prompt is ELEVATED (Administrators hold vault access by design)',
            'Run doctor from a NON-elevated prompt to test the real boundary — the FAIL you would otherwise see is not a leak.'));
        } else {
          let readable = 'unknown';
          try { fs.readdirSync(vaultDir); readable = 'READABLE — the ACL is wrong!'; } catch (e) {
            readable = e.code === 'EACCES' || e.code === 'EPERM' ? 'denied' : `error:${e.code}`;
          }
          checks.push(readable === 'denied'
            ? check('isolation', 'ok', 'Isolation boundary holds: this account cannot read the vault')
            : check('isolation', 'fail', `Isolation boundary NOT holding (vault dir probe: ${readable})`,
                'Re-run scripts/setup-isolation.ps1 or fix the ACL on the vault directory.'));
        }
      }
      // component tokens (Security architecture 2.0): the Shield and MCP each authenticate with their OWN
      // DPAPI-wrapped file; the page token is per-boot and memory-only. the files live under gates/
      // (cloakPaths.js:44-49), with the old root path still accepted for pre-gates installs.
      const tokenAt = (names) => names.find((n) => fs.existsSync(path.join(dataDir, ...n.split('/')))) || null;
      const shieldTok = tokenAt(['gates/shield-token.json', 'shield-token.json']);
      checks.push(check('shield-token', shieldTok ? 'ok' : 'fail',
        `Shield component token (${shieldTok || 'gates/shield-token.json'})`));
      const mcpTok = tokenAt(['gates/mcp-token.json', 'mcp-token.json']);
      if (mcpTok) {
        checks.push(check('mcp-token', 'ok', 'MCP component token (' + mcpTok + ')'));
      } else {
        const expected = marker.mcpPaired === true || hasMcpRegistration(opts.home || os.homedir(),
          opts.home ? null : (opts.env || process.env).APPDATA);
        checks.push(check('mcp-token', expected ? 'fail' : expected === null ? 'warn' : 'info',
          expected ? 'MCP component token missing for configured pairing' :
            expected === null ? 'MCP token missing, registration could not be verified' :
              'Optional MCP token absent, no CredLoop registration detected in supported configs',
          'If using MCP, run scripts/repair-shield-pairing.ps1 -McpOnly as the original Windows owner (administrator).'));
      }
      checks.push(...checkMcpKeys(opts));
      checks.push(...checkSurfaceManifest(dataDir, opts.home || os.homedir(), platform, marker.vaultDir || null));
      checks.push(...checkWsl2(platform, opts.detectWsl));
      try {
        const health = await fetch(`${marker.serviceUrl}/healthz`, { signal: AbortSignal.timeout(3000) });
        checks.push(check('service', health.ok ? 'ok' : 'fail', `Isolated service at ${marker.serviceUrl} ${health.ok ? 'healthy' : 'unhealthy'}`));
      } catch (e) {
        checks.push(check('service', 'fail', `Isolated service unreachable at ${marker.serviceUrl}`,
          'The scheduled task (CloakService) may be stopped: Start-ScheduledTask CloakService (elevated).'));
      }
      if (opts.live !== false) checks.push(await liveSelfTest({ startService: opts.startService }));
      const counts = { ok: 0, info: 0, warn: 0, fail: 0 };
      for (const c of checks) counts[c.status]++;
      return { dataDir, checks, counts, healthy: counts.fail === 0 };
    }
  }

  const checks = [
    checkNode(),
    checkPlatform(platform),
    checkDataDirLocation(dataDir, opts.cwd || process.cwd()),
    checkOsKeystore(platform),
    ...checkVault(dataDir),
    checkShieldRunning(dataDir),
    await checkPort(opts.port || DEFAULT_PORT),
    ...checkEnvSecrets(env),
    ...checkMcpKeys(opts),
    checkBaseUrlOverrides(env),
    checkAiClis(platform, opts.findOnPath),
    checkLaunchers(dataDir, env),
    ...checkSurfaceManifest(dataDir, opts.home || os.homedir(), platform),
    ...checkWsl2(platform, opts.detectWsl),
  ];
  if (opts.live !== false) {
    // windows hello check removed: reveal is decoy-protected by default.
    checks.push(await liveSelfTest({ startService: opts.startService }));
  }
  const counts = { ok: 0, info: 0, warn: 0, fail: 0 };
  for (const c of checks) counts[c.status]++;
  return { dataDir, checks, counts, healthy: counts.fail === 0 };
}

function formatReport(report) {
  const tag = { ok: '[ ok ]', info: '[info]', warn: '[warn]', fail: '[FAIL]' };
  const lines = ['CredLoop doctor', ''];
  for (const c of report.checks) {
    lines.push(`${tag[c.status]} ${c.summary}`);
    if (c.hint && c.status !== 'ok') lines.push(`       -> ${c.hint}`.split('\n').join('\n          '));
  }
  const { ok, info, warn, fail } = report.counts;
  lines.push('', `${ok} ok, ${warn} warning(s), ${fail} failure(s), ${info} info.`);
  lines.push(report.healthy ? 'Result: ready.' : 'Result: NOT ready — fix the failures above.');
  return lines.join('\n');
}

module.exports = { checkShieldRunning, runDoctor, formatReport, checkVault, liveSelfTest };
