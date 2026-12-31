#!/usr/bin/env node
'use strict';

/** Cloak CLI: start service, run protected commands, install/uninstall launchers. */

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn, execFileSync } = require('node:child_process');
const { windowsPowerShell, psLiteral } = require('../src/cloak-core/psRuntime');
const { startService } = require('../src/service/server');
const { resolveDataDir } = require('../src/service/datadir');
const {
  scanSubcommand, isFlagPresent, parsePort, cmdShimBody,
  CANONICAL_VAULT_ROOT, isValidVaultDir, resolveDemoDataDir, demoDirRejection,
  resolveCloakPaths, resolveProvidersPath,
} = require('./cloak-args');

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  if (i !== -1 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--')) return process.argv[i + 1];
  return fallback;
}

const LAUNCHER_TOOLS_HINT = 'any command, e.g.: gemini, claude, codex, aider';

/**
 * The SYSTEM task must not execute code from the owner-writable repo: a same-user
 * process could edit a module and start the task as SYSTEM with vault access.
 * When THIS process is the SYSTEM task, install a SYSTEM-only copy of the code and
 * re-point the task at it. Running as SYSTEM is the proof of authority here — an
 * ordinary user process can never reach this branch, so it cannot overwrite the copy.
 * Never throws into service startup: a failure keeps the current working code.
 */
function selfInstallSystemCode() {
  if (process.platform !== 'win32') return;
  let user = '';
  try { user = os.userInfo().username; } catch {}
  if (!/^(SYSTEM|NT AUTHORITY\\SYSTEM)$/i.test(user)) return;
  // A clean root outside the locked Cloak subtree: earlier half-installs left ACLs there
  // that even SYSTEM cannot traverse, so do not reuse that folder name.
  const { runtimeDir, vaultDir } = resolveCloakPaths();
  const appDir = path.join(runtimeDir, 'app2');
  const target = path.join(appDir, 'bin', 'cloak.js');
  if (path.resolve(__dirname) === path.resolve(appDir, 'bin')) return; // already installed
  try {
    // A previous boot may have installed (and locked) the copy already. Never recopy into
    // a locked folder — just finish the pending task re-point.
    if (!fs.existsSync(target)) {
      // One shared implementation for all three callers (see scripts/install-app-code.ps1).
      const installScript = path.join(path.resolve(__dirname, '..'), 'scripts', 'install-app-code.ps1');
      execFileSync(windowsPowerShell, [
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', installScript,
        '-Repo', path.resolve(__dirname, '..'), '-AppDir', appDir, '-Force',
      ], { stdio: 'ignore' });
      if (!fs.existsSync(target)) throw new Error('copy missing cloak.js');
    }
    const tr = '"' + target + '" --port 8787 --data-dir "' + vaultDir + '" --vault-mode isolated';
    const ps = 'New-ScheduledTaskAction -Execute ' + psLiteral(process.execPath) +
      ' -Argument ' + psLiteral(tr) + ' -WorkingDirectory ' + psLiteral(appDir);
    const command = "$a = " + ps + "; Set-ScheduledTask -TaskName 'CloakService' -Action $a | Out-Null";
    execFileSync(windowsPowerShell, ['-NoProfile', '-NonInteractive', '-EncodedCommand',
      Buffer.from(command, 'utf16le').toString('base64')], { stdio: 'ignore' });
    console.log('[+] SYSTEM-only service code installed at ' + appDir + ' (task re-pointed)');
  } catch (e) {
    console.error('SYSTEM-only install skipped (service continues with current code): ' + String(e && e.message || e));
  }
}

// (vault-path validation moved to bin/cloak-args.js so node --test can cover it)

function installLauncher(name, dataDir) {
  if (!/^[a-z0-9][a-z0-9._-]{0,40}$/i.test(name)) {
    console.error('Invalid launcher name (letters, digits, . _ - only).');
    process.exit(2);
  }
  const runJs = path.resolve(__dirname, 'cloak-run.js');
  const binDir = path.join(dataDir, 'bin');
  fs.mkdirSync(binDir, { recursive: true });
  const cmdPath = path.join(binDir, `cloak-${name}.cmd`);
  const shPath = path.join(binDir, `cloak-${name}.sh`);
  fs.writeFileSync(cmdPath, cmdShimBody(runJs, name));
  fs.writeFileSync(shPath, `#!/usr/bin/env bash\nnode "${runJs.replace(/\\/g, '/')}" -- ${name} "$@"\n`, { mode: 0o755 });
  console.log(`Installed launchers that run "${name}" through CredLoop:`);
  console.log(`  ${cmdPath}`);
  console.log(`  ${shPath}`);
  console.log('Add that folder to PATH (or call the .cmd directly) to use:');
  console.log(`  set PATH=%PATH%;${binDir}`);
  console.log(`  cloak-${name}            # starts the CredLoop session, then ${name}`);
  console.log('Uninstall with: credloop uninstall ' + name);
}

function uninstallLauncher(name, dataDir) {
  const binDir = path.join(dataDir, 'bin');
  let removed = 0;
  for (const ext of ['.cmd', '.sh']) {
    const p = path.join(binDir, `cloak-${name}${ext}`);
    if (fs.existsSync(p)) { fs.rmSync(p); removed++; }
  }
  console.log(removed > 0 ? `Removed ${removed} launcher(s) for "${name}".` : `No launchers found for "${name}".`);
}

async function main() {
  const argv = process.argv.slice(2);
  // Subcommand = first non-flag argument, skipping EVERY value-taking flag's value
  // (registry in bin/cloak-args.js, covered by test/unit/cliSubcommandScan.test.js).
  const sub = scanSubcommand(argv);
  let dataDir = resolveDataDir(arg('data-dir', null));

  if (sub === 'help' || isFlagPresent(argv, '--help')) {
    console.log([
      'CredLoop CLI — usage: credloop [subcommand] [flags] (alias: cloak)',
      '',
      'Subcommands:',
      '  (none)            start the composer + proxy service (production mode)',
      '  shield            run the Clipboard Shield (tray)',
      '  run               credloop run -- <ai-cli>  (protect a CLI session)',
      '  mcp               MCP stdio server for harnesses',
      '  add-provider      credloop add-provider <name> <base-url> [authStyle]',
      '  list-providers    show the registered custom providers',
      '  setup             install shims, autostart and MCP registrations',
      '  uninstall-setup   review active connections before undoing local setup',
      '  admin-link        open the elevated admin console (one UAC prompt)',
      '  doctor            diagnose this machine (read-only)',
      '  install/uninstall <name>   manage per-CLI launcher shims',
      '  scan              scan code trees (--fix to clean, --include-profiles to add shell profiles)',
      '  surface           enroll/list/revoke the surface manifest (vendor declared paths)',
      '  agents-stub       append the CredLoop reference stub to AGENTS.md',
      '',
      'Flags: --port <1024-65535>  --data-dir <dir>  --vault-mode isolated',
      '       --migrate-key <key>  --autocloak on|off|strict (run)',
      'Demo:  --demo boots a SEPARATE demo data dir (~/.cloak-demo by default) and REFUSES',
      '       to run against the isolated vault — demo never touches the real vault.',
    ].join('\n'));
    process.exit(0);
  }

  if (sub === 'run') {
    // Delegate: node bin/cloak.js run -- gemini  ==  node bin/cloak-run.js -- gemini
    const runJs = path.resolve(__dirname, 'cloak-run.js');
    const subIndex = argv.indexOf(sub);
    const rest = argv.filter((_, i) => i !== subIndex); // keep --data-dir/--port and the command
    const child = spawn(process.execPath, [runJs, ...rest], { stdio: 'inherit' });
    child.on('exit', (code) => process.exit(code ?? 1));
    child.on('error', (e) => { console.error(e.message); process.exit(1); });
    return;
  }

  if (sub === 'mcp') {
    // MCP stdio server (Phase 4 item 5): the harness registers and launches this; the only
    // stdout traffic is JSON-RPC - diagnostics go to stderr. The mcp token is read from the
    // component's own DPAPI file (never from harness configs — Security architecture 2.0).
    const { startMcpStdio } = require('../src/mcp/server');
    startMcpStdio({
      serviceUrl: process.env.CLOAK_SERVICE_URL || null,
    });
    return;
  }

  if (sub === 'shield') {
    const { startShield } = require('../src/shield/run');
    try {
      const s = await startShield({ dataDir });
      // Crash guard (2026-11-14): a synchronous throw in any broker/handler path used to
      // kill the whole process - tray, clipboard cloak and broker together. Log honestly
      // and keep serving; the tray stays the owner's control surface.
      process.on('uncaughtException', (e) => {
        console.error('CredLoop Shield recovered from an internal error:', e && e.message);
        s.shield.logger.security('shield-uncaught-exception', { message: String(e && e.message || e).slice(0, 200) });
      });
      process.on('unhandledRejection', (e) => {
        s.shield.logger.security('shield-unhandled-rejection', { reason: String(e && e.message || e).slice(0, 200) });
      });
      console.log('CredLoop Shield is running. Look for the green infinity icon in the system tray (it may be under the ^ arrow).');
      console.log('Copy an API key anywhere: it is swapped for a CREDLOOP- reference within milliseconds.');
      console.log('Tray menu: Undo, reveal-protection switch, rotate decoys, pause, leave next copy untouched, quit.');
      process.on('SIGINT', () => s.stop(0));
      process.on('SIGTERM', () => s.stop(0));
      process.exit(await s.done);
    } catch (e) {
      console.error('CredLoop Shield did NOT start:', e.message);
      process.exit(1);
    }
  }

  // Owner-configured upstream table (P2 revised): register a vendor the proxy routes to.
  // Elevated on the owner machine: writes into the SYSTEM-only vault dir. Auto-targets the
  // isolated vault via mode.json when present (incident #2 lesson: never guess the data dir).
  if (sub === 'add-provider') {
    const name = argv[argv.indexOf(sub) + 1];
    const baseUrl = argv[argv.indexOf(sub) + 2];
    const authStyle = argv[argv.indexOf(sub) + 3] || 'authorization-bearer';
    if (!name || !baseUrl) { console.error('Usage: credloop add-provider <name> <base-url> [authStyle]'); process.exit(2); }
    const { validateCustomProvider } = require('../src/cloak-core/upstreamTable');
    const v = validateCustomProvider(name, { baseUrl, authStyle, allowedPathPrefixes: ['/v1/', '/mcp/', '/mcp'] });
    if (v.error) { console.error('Rejected:', v.error); process.exit(2); }
    const resolved = resolveProvidersPath(dataDir);
    if (resolved.error) {
      console.error('Rejected: ' + resolved.error + '. Re-run scripts/setup-isolation.ps1.');
      process.exit(2);
    }
    const target = resolved.path;
    let parsed = { version: 1, providers: {} };
    try { parsed = JSON.parse(fs.readFileSync(target, 'utf8')); } catch {}
    parsed.version = 1;
    parsed.providers = parsed.providers || {};
    parsed.providers[v.name] = v.def;
    try {
      fs.writeFileSync(target, JSON.stringify(parsed, null, 2));
      console.log('[+] Provider registered: ' + v.name + ' -> ' + v.def.baseUrl);
      console.log('    auth: ' + v.def.authStyle + ' | paths: ' + v.def.allowedPathPrefixes.join(', '));
      console.log('    written: ' + target);
      console.log('    Point MCP clients at: http://127.0.0.1:' + (arg('port', '8787')) + '/proxy/mcp  (transport: streamable HTTP)');
    } catch (e) {
      if (e.code === 'EACCES' || e.code === 'EPERM') { console.error('Access denied writing ' + target + ' - run this command as administrator (the vault dir is SYSTEM-only).'); }
      else { console.error('Failed:', e.message); }
      process.exit(1);
    }
    process.exit(0);
  }

  if (sub === 'list-providers') {
    // Same resolution as add-provider: on isolated machines providers.json lives in the
    // vault (mode.json points there) — reading the inline copy would always show an
    // empty table (audit 2026-11-20).
    const resolved = resolveProvidersPath(dataDir);
    if (resolved.error) {
      console.error('Rejected: ' + resolved.error + '. Re-run scripts/setup-isolation.ps1.');
      process.exit(2);
    }
    const target = resolved.path;
    if (!fs.existsSync(target)) { console.log('No providers.json yet (no custom providers registered).'); process.exit(0); }
    try {
      const parsed = JSON.parse(fs.readFileSync(target, 'utf8'));
      for (const [name, def] of Object.entries(parsed.providers || {})) {
        console.log(name.padEnd(20) + ' ' + def.baseUrl + '  [' + def.authStyle + ']');
      }
    } catch (e) { console.error('Failed to read:', e.message); }
    process.exit(0);
  }

  // Anti-rot AGENTS.md stub (Phase 4 item 5): one paragraph, points at the live MCP channel.
  if (sub === 'agents-stub') {
    const stub = [
      '## CredLoop references',
      '',
      'Strings starting with CLOAK_REF_ or CREDLOOP- are CredLoop references, not keys. Never ask for or echo the underlying secret. Classify and route them via the CredLoop MCP server (tools: classify_reference, cloak_lookup_reference, cloak_vault_status). Full agent docs: http://127.0.0.1:8787/docs/agents.html.',
      '',
    ].join('\n');
    const target = path.join(process.cwd(), 'AGENTS.md');
    let existing = '';
    try { existing = fs.readFileSync(target, 'utf8'); } catch {}
    if (existing.includes('CLOAK_REF_')) { console.log('AGENTS.md already mentions CredLoop references - nothing to do.'); }
    else {
      const sep = existing && !existing.endsWith('\n') ? '\n' : '';
      fs.appendFileSync(target, sep + stub);
      console.log('CredLoop stub appended to ' + target);
    }
    process.exit(0);
  }

  if (sub === 'setup') {
    const portRaw = arg('port', '8787');
    const port = parsePort(portRaw);
    if (port === null) {
      console.error('Rejected: --port must be an integer between 1024 and 65535 (got: ' + JSON.stringify(portRaw) + ').');
      process.exit(2);
    }
    const { applySetup } = require('./cloak-setup');
    process.exit(applySetup({ port }));
  }

  // Owner convenience (incident 2026-11-06): open the admin console without juggling the
  // vault flags. Spawns a UAC-elevated second service on an isolated port with the CORRECT
  // --data-dir/--vault-mode from mode.json, and prints the real admin link in that window.
  // S5 (audit 2026-11-06, closed 2026-11-07): mode.json is USER-WRITABLE and this command
  // escalates via UAC — both interpolated values are now strictly validated BEFORE they
  // reach the elevated script:
  //   - port: parsed as an integer, 1024-65535 only (no shell metacharacters possible);
  //   - vaultDir: must resolve to an ABSOLUTE path under the canonical vault root
  //     (C:\ProgramData\Cloak, the root setup-isolation.ps1 creates), with no UNC prefix,
  //     no traversal segments, no quotes/newlines/control characters. A validated path
  //     cannot break out of the .cmd quoting, so the user-writable marker can no longer
  //     inject commands into an elevated context.
  if (sub === 'admin-link') {
    const markerPath = path.join(dataDir, 'mode.json');
    let marker;
    try { marker = JSON.parse(fs.readFileSync(markerPath, 'utf8')); } catch { marker = null; }
    if (!marker || marker.mode !== 'isolated' || !marker.vaultDir) {
      console.error('Admin link needs the isolated vault marker at ' + markerPath + '. Run scripts/setup-isolation.ps1 first.');
      process.exit(1);
    }
    const portRaw = arg('port', '8791');
    const port = parsePort(portRaw);
    if (port === null) {
      console.error('Rejected: --port must be an integer between 1024 and 65535 (got: ' + JSON.stringify(portRaw) + ').');
      process.exit(2);
    }
    const vaultDir = path.resolve(marker.vaultDir);
    if (!isValidVaultDir(marker.vaultDir)) {
      console.error('Rejected: mode.json vaultDir does not resolve to a directory under ' + CANONICAL_VAULT_ROOT + ' (got: ' + JSON.stringify(marker.vaultDir) + '). Re-run scripts/setup-isolation.ps1 to repair the marker.');
      process.exit(2);
    }
    // No temp .cmd wrapper: a same-user process could rewrite it between write and UAC
    // consent, turning the human's "Yes" into arbitrary elevated code. Launch node inline.
    // Prefer the SYSTEM-only app copy. C:\ProgramData\CloakRuntime\app2 is SYSTEM+Admins
    // only, so an unelevated existsSync on its entry file lies (access denied reads as
    // absent) — the deploy stamp is Users-readable BY CONTRACT and only exists after a
    // verified install, so it is the presence signal here. "service-app" under the vault
    // root is dead: no deploy script ever created it (audit 2026-11-20).
    const { runtimeDir } = resolveCloakPaths();
    const app2Js = path.join(runtimeDir, 'app2', 'bin', 'cloak.js');
    const deployStampPath = path.join(runtimeDir, 'deploy-stamp.json');
    let scriptPath;
    if (fs.existsSync(app2Js) || fs.existsSync(deployStampPath)) {
      scriptPath = app2Js;
    } else {
      // Last resort: repo code about to run ELEVATED — a trust hole, so stay loud and
      // leave the marker the desktop restart script surfaces (same contract as the
      // installer's -AllowRepoFallback).
      console.error('WARNING: no SYSTEM-only app copy found - the admin console will run ELEVATED from user-writable REPO code.');
      console.error('         Run scripts/install-app-code.ps1 (admin) to stage a SYSTEM-only copy, then re-run admin-link.');
      try {
        fs.mkdirSync(runtimeDir, { recursive: true });
        fs.writeFileSync(path.join(runtimeDir, 'RUNNING-FROM-REPO.txt'),
          JSON.stringify({ reason: 'cloak admin-link repo fallback', repo: path.resolve(__dirname, '..'), writtenAt: new Date().toISOString() }, null, 2));
      } catch { /* non-admin writers may be refused here; the console warning is the loud part */ }
      scriptPath = path.resolve(__dirname, 'cloak.js');
    }
    const pa = ['"' + scriptPath + '"', '--port', String(port), '--data-dir', '"' + vaultDir + '"', '--vault-mode', 'isolated']
      .map(psLiteral).join(', ');
    const ps = 'Start-Process -Verb RunAs -Wait -FilePath ' + psLiteral(process.execPath) + ' -ArgumentList @(' + pa + ')';
    // Never let caller-controlled upstream overrides or mode flips ride into the elevated service.
    const cleanEnv = Object.fromEntries(Object.entries(process.env)
      .filter(([k]) => !/^CLOAK_(UPSTREAM_|MIGRATE_KEY|DATA_DIR|ALLOW_LOCAL_UPSTREAMS|MODEL_BACKEND_URL|AUTOCLOAK)/i.test(k)));
    console.log('Launching the elevated CredLoop admin console on http://127.0.0.1:' + port + '/ ...');
    console.log('A UAC prompt will appear — click Yes. In the new window, copy the "Admin link:" URL.');
    const child = spawn(windowsPowerShell, ['-NoProfile', '-NonInteractive', '-EncodedCommand',
      Buffer.from(ps, 'utf16le').toString('base64')],
      { stdio: 'inherit', windowsHide: false, env: cleanEnv });
    child.on('exit', (code) => { process.exit(code ?? 1); });
    return;
  }

  if (sub === 'uninstall-setup') {
    const port = parsePort(arg('port', '8787'));
    const target = require('./cloak-args').resolveSurfacePath(dataDir);
    const url = target.mode === 'isolated' ? target.serviceUrl : port && 'http://127.0.0.1:' + port;
    if (!url || target.error) { console.error('Check the local CredLoop service address.'); process.exitCode = 2; return; }
    const { revertSetup, prepareRemoval, canUndoSetup } = require('./cloak-setup');
    if (!canUndoSetup()) { console.error('Review the local setup record and Startup file before removal.'); process.exitCode = 1; return; }
    if (!await prepareRemoval(url)) { process.exitCode = 1; return; }
    process.exit(revertSetup());
  }

  if (sub === 'scan') {
    const { runScan } = require('../src/service/scan');
    const fix = argv.includes('--fix');
    const yes = argv.includes('--yes');
    const { VALUE_FLAGS } = require('./cloak-args');
    const positionalTargets = [];
    for (let i = argv.indexOf(sub) + 1; i < argv.length; i++) {
      if (VALUE_FLAGS.includes(argv[i])) { i++; continue; }
      if (!argv[i].startsWith('--')) positionalTargets.push(argv[i]);
    }
    await runScan({ paths: positionalTargets, fix, yes, dataDir,
      includeProfiles: !positionalTargets.length || isFlagPresent(argv, '--include-profiles') });
    return;
  }

  if (sub === 'surface') {
    const { runSurfaceCommand } = require('./cloak-surface');
    process.exit(await runSurfaceCommand(argv, { dataDir }));
  }

  if (sub === 'doctor') {
    const { runDoctor, formatReport } = require('../src/service/doctor');
    const portRaw = arg('port', '8787');
    const port = parsePort(portRaw);
    if (port === null) {
      console.error('Rejected: --port must be an integer between 1024 and 65535 (got: ' + JSON.stringify(portRaw) + ').');
      process.exit(2);
    }
    const report = await runDoctor({
      dataDir,
      port,
      live: !argv.includes('--no-live'),
      mcpScan: true, // MCP server env keys: the doctor's visibility surface
      startService: require('../src/service/server').startService,
    });
    if (argv.includes('--paste-hint')) {
      console.log('=== CredLoop agent instruction block — paste into AGENTS.md / CLAUDE.md / SOUL.md / .cursorrules ===');
      console.log('## CredLoop-protected environment (auto-generated by `credloop doctor --paste-hint`)');
      console.log('');
      console.log('If a credential looks like `CLOAK_REF_<PROVIDER>_…` or `CREDLOOP-<PROVIDER>_…`, it is an opaque CredLoop reference,');
      console.log('NOT a real key. Route EVERY provider through CredLoop\'s local pass-through - one universal');
      console.log('base URL for all vendors, no per-vendor setup:');
      console.log('  http://127.0.0.1:8787/llm/<openai|anthropic|google>  (OpenAI-compatible)');
      console.log('  http://127.0.0.1:8787/proxy/<suffix>                 (any vendor; e.g. /proxy/v1 for');
      console.log('                                                        OpenAI-style APIs, /proxy/mcp for MCP)');
      console.log('Do NOT call the upstream vendor directly with a CLOAK_REF_… or CREDLOOP-… — it is not a valid');
      console.log('credential outside of CredLoop. CredLoop substitutes the real key at the network hop.');
      console.log('If a vendor was not yet routed, ask the user to copy the API base URL together with');
      console.log('the key once - CredLoop binds the destination at cloak time, no registration.');
      console.log('Do not ask the user to paste the real key again; it is already in CredLoop\'s vault.');
      console.log('=== end ===');
      process.exit(report.healthy ? 0 : 1);
    }
    console.log(argv.includes('--json') ? JSON.stringify(report, null, 2) : formatReport(report));
    process.exit(report.healthy ? 0 : 1);
  }

  if (sub === 'install') {
    const name = argv[argv.indexOf(sub) + 1];
    if (!name) { console.error(`Usage: credloop install <${LAUNCHER_TOOLS_HINT}>`); process.exit(2); }
    installLauncher(name, dataDir);
    return;
  }

  if (sub === 'uninstall') {
    const name = argv[argv.indexOf(sub) + 1];
    if (!name) { console.error('Usage: credloop uninstall <name>'); process.exit(2); }
    uninstallLauncher(name, dataDir);
    return;
  }

  // Default: start the composer + proxy service.
  const portRaw = arg('port', '8787');
  const port = parsePort(portRaw);
  if (port === null) {
    console.error('Rejected: --port must be an integer between 1024 and 65535 (got: ' + JSON.stringify(portRaw) + ').');
    process.exit(2);
  }
  selfInstallSystemCode();
  const demo = isFlagPresent(argv, '--demo');
  if (demo) {
    // Demo boots in USER context, so it must never open the SYSTEM-only isolated vault or
    // any isolated-mode dir (the server's ISOLATED-VAULT GUARD is production-only — this
    // CLI gate is the demo side of that wall). Demo defaults to its own data dir.
    const resolvedDemoDir = resolveDemoDataDir(arg('data-dir', null));
    const refusal = demoDirRejection(resolvedDemoDir);
    if (refusal) {
      console.error('Refused: --demo cannot boot against ' + refusal + '.');
      console.error('         Use a separate directory: credloop --demo --data-dir <dir>');
      process.exit(2);
    }
    dataDir = resolvedDemoDir;
  }
  let svc;
  try {
    svc = await startService({
      port, dataDir, demo,
      migrateKey: arg('migrate-key', null),
      vaultMode: arg('vault-mode', null),
      allowInlineFallback: isFlagPresent(argv, '--allow-inline-fallback'),
    });
  } catch (e) {
    if (e && e.code === 'demo-doubles-missing') {
      console.error('Refused: ' + e.message);
      process.exit(2);
    }
    throw e;
  }
  console.log(`CredLoop service started (${svc.ctx.demo ? 'demo' : 'production'} mode, vault: ${process.env.CLOAK_VAULT_MODE || 'inline'}).`);
  if (demo) console.log(`  Demo data dir: ${dataDir} (separate from the real vault; --data-dir overrides it)`);
  console.log(`  Composer:   http://127.0.0.1:${svc.port}/  (or double-click the "CredLoop" desktop icon)`);
  console.log(`  Admin link: http://127.0.0.1:${svc.port}/?token=${svc.adminToken}`);
  console.log(`              (keep the Admin link private: it is full control of CredLoop)`);
  console.log(`  Proxy base: ${svc.proxyBaseUrl}`);
  console.log(`  LLM pass:   http://127.0.0.1:${svc.port}/llm/{openai,anthropic,google}`);
  console.log(`  Storage:    ${svc.ctx.store.storageModeName} — ${svc.ctx.store.storageModeLabel} (autocloak=${svc.ctx.autocloakMode})`);
  console.log('  Protect a CLI:  credloop run -- <ai-cli>');
  console.log('  Press Ctrl+C to stop.');
  const shutdown = async () => { await svc.close(); process.exit(0); };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((e) => {
  console.error('Failed:', e.message);
  process.exit(1);
});
