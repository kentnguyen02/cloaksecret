'use strict';

/**
 * cloak setup — one command after `npm i -g cloak`.
 *
 * What it does (on demand only, never silently):
 *   1. Detects AI CLIs already on PATH (gemini / claude / codex / aider) and writes
 *      transparent .cmd shims into ~/.cloak/bin (name preserved: a plain `gemini` call
 *      still works, and it runs through Cloak instead of raw).
 *   2. Prepends ~/.cloak/bin to the user's PATH (unless already there).
 *   3. Registers the cloak service + shield to auto-start at login (Startup folder .vbs).
 *   4. Records the change markers so `cloak uninstall-setup` reverses everything cleanly.
 *
 * Windows-only for now; prints an unsupported message elsewhere.
 * Setup changes require an explicit CLI command — nothing happens at install.
 */

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawnSync } = require('node:child_process');
const { atomicWriteFileSync, withFileLock } = require('../src/cloak-core/filelock');
const { parsePort, cmdShimBody } = require('./cloak-args');
const { SHIELD_TASK_NAME, shieldTaskRegistrationArgs } = require('../src/service/shieldTask');

const AI_CLIS = ['gemini', 'claude', 'codex', 'aider', 'opencode'];
const SHIM_DIR = path.join(os.homedir(), '.cloak', 'bin');
const STARTUP_VBS = path.join(os.homedir(), 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup', 'CloakService.vbs');
const SETUP_MARK = path.join(os.homedir(), '.cloak', '.setup-mark');

function cloakRunJs() { return path.resolve(__dirname, 'cloak-run.js'); }

function which(name) {
  const r = spawnSync('where.exe', [name], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  if (r.status !== 0) return null;
  const first = r.stdout.split(/\r?\n/).find(l => l.trim()) || '';
  return first.trim() || null;
}

function plan() {
  if (process.platform !== 'win32') return [];
  const found = [];
  for (const cli of AI_CLIS) { const p = which(cli); if (p) found.push({ cli, path: p }); }
  return found;
}

function writeShims(found) {
  if (fs.existsSync(SHIM_DIR) && !fs.lstatSync(SHIM_DIR).isDirectory()) throw new Error('Unexpected shim directory');
  if (!fs.existsSync(SHIM_DIR)) fs.mkdirSync(SHIM_DIR, { recursive: true });
  const written = [];
  for (const item of found) {
    const shim = path.join(SHIM_DIR, `${item.cli}.cmd`);
    const body = cmdShimBody(cloakRunJs(), item.cli);
    if (fs.existsSync(shim) && (!fs.lstatSync(shim).isFile() || fs.readFileSync(shim, 'utf8') !== body)) {
      throw new Error('Review existing shim before setup: ' + item.cli);
    }
    atomicWriteFileSync(shim, body);
    written.push(shim);
  }
  return written;
}

function undoShims(mark) {
  if (!fs.existsSync(SHIM_DIR)) return true;
  if (!fs.lstatSync(SHIM_DIR).isDirectory()) return false;
  for (const cli of AI_CLIS) {
    const name = cli + '.cmd';
    const file = path.join(SHIM_DIR, name);
    if (!mark?.shims?.includes(name) || !fs.existsSync(file)) continue;
    if (!fs.lstatSync(file).isFile() || fs.readFileSync(file, 'utf8') !== cmdShimBody(cloakRunJs(), cli)) return false;
    fs.unlinkSync(file);
  }
  if (!fs.readdirSync(SHIM_DIR).length) fs.rmdirSync(SHIM_DIR);
  return true;
}

const PATH_SEP = ';';

function userPath() {
  const r = spawnSync('powershell.exe', ['-NoProfile', '-Command', '[Environment]::GetEnvironmentVariable("Path", "User")'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  // a failed read is not an empty PATH: writing back would blank the user's PATH.
  if (r.error || r.status !== 0) return null;
  return (r.stdout || '').trim();
}

function setUserPath(newPath) {
  const esc = newPath.replace(/'/g, "''");
  const r = spawnSync('powershell.exe', ['-NoProfile', '-Command', `[Environment]::SetEnvironmentVariable("Path", '${esc}', 'User')`], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  return r.status === 0;
}

function addToUserPath() {
  const current = userPath();
  if (current === null) return 'failed';
  if (current.toLowerCase().split(PATH_SEP).includes(SHIM_DIR.toLowerCase())) return 'already';
  return setUserPath(current ? `${current};${SHIM_DIR}` : SHIM_DIR) ? 'added' : 'failed';
}

function removeFromUserPath() {
  const current = userPath();
  if (current === null) return false;
  const parts = current.split(PATH_SEP).filter(p => p.toLowerCase() !== SHIM_DIR.toLowerCase());
  return setUserPath(parts.join(PATH_SEP));
}

function writeStartupVbs(port = 8787) {
  // Pattern (matches the existing CloakService.vbs used in practice):
  // args with quotes get doubled inside VBS "strings"; outer quote pair wraps it.
  const line = (args) => `sh.Run "${args.replace(/"/g, '""')}", 0, False`;
  const cmd = `"${process.execPath}" "${path.join(__dirname, 'cloak.js')}" --port ${port}`;
  const shd = `"${process.execPath}" "${path.join(__dirname, 'cloak.js')}" shield`;
  const vbs = `Set sh = CreateObject("WScript.Shell")\r\n${line(cmd)}\r\n${line(shd)}\r\n`;
  fs.mkdirSync(path.dirname(STARTUP_VBS), { recursive: true });
  if (fs.existsSync(STARTUP_VBS) && (!canUndoSetup() || !readSetupMark()?.startupWritten)) {
    throw new Error('Review existing CloakService.vbs before setup');
  }
  atomicWriteFileSync(STARTUP_VBS, vbs);
  return STARTUP_VBS;
}

function removeStartupVbs() {
  try { fs.unlinkSync(STARTUP_VBS); return true; } catch { return false; }
}

// ---- Per-user Shield task ----------------------------------------
// The dashboard Shield toggle is the Shield's MASTER switch: ON runs the per-user
// `CloakShield` scheduled task (ONLOGON trigger, interactive token, limited run level) to
// spawn the Shield WINDOWLESS in the owner's interactive session; OFF quits it gracefully
// via the command channel (the tray icon disposes — no ghost icon). cloak-setup registers
// the task too — best-effort and non-fatal: it writes the same windowless launcher the
// service toggle writes, /TR is that single-token .vbs path, and the service re-creates
// the task lazily when the toggle finds it missing. Tests inject `run` — schtasks never
// runs from the suite.

// Windowless launcher (BUGFIX 2026-11-08 — same fix as the service toggle): the old /TR
// embedded a nested-quoted node+script command line, which breaks schtasks /TR parsing AND
// spawns visible consoles. The launcher .vbs (Run windowStyle 0, detached) is written into
// the Shield data dir first, and /TR points at that single token path. Tests inject `run` —
// schtasks never runs from the suite.

const { shieldWrapperFileContent } = require('../src/service/shieldLauncher');

function shieldDataDir(dataDir) {
  return dataDir || path.join(os.homedir(), '.cloak-mvp');
}

/** Write shield-launch.vbs into the Shield data dir; returns its absolute path. */
function ensureShieldLauncher({ node = process.execPath, cloakJs = path.join(__dirname, 'cloak.js'), dataDir = null } = {}) {
  const dir = shieldDataDir(dataDir);
  fs.mkdirSync(dir, { recursive: true });
  const vbsPath = path.join(dir, 'shield-launch.vbs');
  // UTF-16LE + BOM — wscript reads that natively and unicode home paths survive.
  fs.writeFileSync(vbsPath, Buffer.from('\uFEFF' + shieldWrapperFileContent(node, cloakJs), 'utf16le'));
  return vbsPath;
}

function registerShieldTask({ node = process.execPath, cloakJs = path.join(__dirname, 'cloak.js'), dataDir = null, run = null } = {}) {
  let vbsPath;
  try { vbsPath = ensureShieldLauncher({ node, cloakJs, dataDir }); }
  catch (e) { return `failed: launcher write (${e.message})`; }
  const args = shieldTaskRegistrationArgs(vbsPath);
  if (typeof run === 'function') return run(args);
  const r = spawnSync('schtasks', args, { encoding: 'utf8', windowsHide: true, timeout: 15000 });
  return r.status === 0 ? 'registered' : `failed: ${String(r.stderr || r.stdout || '').trim().slice(0, 200)}`;
}

function unregisterShieldTask() {
  const r = spawnSync('schtasks', ['/Delete', '/TN', SHIELD_TASK_NAME, '/F'], { encoding: 'utf8', windowsHide: true, timeout: 15000 });
  return r.status === 0;
}

// ---- Desktop restart shortcut ---------------------------------------------------------------
// One double-click restarts the Shield on the latest code and opens the dashboard - the
// common way to reload the app without a terminal. The PowerShell script owns the shortcut
// itself (it knows its own path and the runtime it runs under); this side only calls it.
// Best-effort and non-fatal: the dashboard's Shield switch still works without the icon.
const RESTART_SCRIPT = path.resolve(__dirname, '..', 'scripts', 'restart-shield.ps1');

function shieldShortcutArgs(mode) {
  return ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', RESTART_SCRIPT, mode];
}

function installShieldShortcut({ run = null } = {}) {
  const args = shieldShortcutArgs('-InstallShortcut');
  if (typeof run === 'function') return run(args);
  if (process.platform !== 'win32') return 'skipped';
  const r = spawnSync('powershell.exe', args, { encoding: 'utf8', windowsHide: true, timeout: 30000 });
  return r.status === 0 ? 'created' : `failed: ${String(r.stderr || r.stdout || '').trim().slice(0, 200)}`;
}

function removeShieldShortcut({ run = null } = {}) {
  const args = shieldShortcutArgs('-RemoveShortcut');
  if (typeof run === 'function') return run(args);
  if (process.platform !== 'win32') return 'skipped';
  const r = spawnSync('powershell.exe', args, { encoding: 'utf8', windowsHide: true, timeout: 30000 });
  return r.status === 0 ? 'removed' : 'absent';
}

function markSetup(found, pathState, startupWritten, mcpResults = [], skillRun = null) {
  fs.mkdirSync(path.dirname(SETUP_MARK), { recursive: true });
  const prev = readSetupMark();
  const skillResults = (skillRun && skillRun.results) || [];
  // The flat `skills` list is every path we ever installed: a re-run overwrites our own copy
  // in place, while content we did not write gets a backup on first contact only.
  const known = new Set((prev && prev.skills) || []);
  for (const r of skillResults) {
    if (r.result === 'installed' && Array.isArray(r.files)) {
      for (const entry of r.files) known.add(entry.path);
    }
  }
  atomicWriteFileSync(SETUP_MARK, JSON.stringify({
    createdAt: new Date().toISOString(),
    clis: found.map(f => f.cli),
    shims: [...new Set([...(prev?.shims || []), ...found.map(f => f.cli + '.cmd')])],
    pathState: prev?.pathState === 'added' ? 'added' : pathState,
    startupWritten,
    startupHash: startupWritten && fs.existsSync(STARTUP_VBS) ? fingerprint(STARTUP_VBS) : null,
    mcp: (prev && prev.mcp) || [],
    mcpLastRun: mcpResults.map(r => ({ config: r.config, result: r.result })),
    // Runs ACCUMULATE like skillsRuns: a later run holds no backup for a file an earlier
    // run backed up, so undo must still see the earlier entries.
    mcpRuns: [...((prev && prev.mcpRuns) || []), ...mcpResults.map(r => ({ config: r.config, result: r.result }))],
    skills: [...known],
    skillsDir: (skillRun && skillRun.skillsDir) || (prev && prev.skillsDir) || null,
    createdSkillsDir: (prev && prev.createdSkillsDir) || (skillRun && skillRun.createdSkillsDir) || false,
    // Runs ACCUMULATE (newest last): a later run holds no backup for a file an earlier run
    // backed up, so the mark must keep the earlier entries for undo to restore them.
    skillsRuns: [...((prev && prev.skillsRuns) || []), ...skillResults],
  }, null, 2));
}

function readSetupMark() {
  try { return JSON.parse(fs.readFileSync(SETUP_MARK, 'utf8')); } catch { return null; }
}

function eraseSetupMark() { try { fs.rmSync(SETUP_MARK); } catch { } }

// ---- MCP auto-registration (Phase 4 item 5, Layer 2) --------------------------------------
// Each supported harness gets the cloak MCP server registered in its own config format, with
// a backup taken first. The entry passes the COMMAND ONLY — never a secret (Security
// architecture 2.0, ): the MCP process reads its own DPAPI-wrapped
// mcp-token.json from the data dir, so harness configs hold no token at all and the
// plaintext-copy leak found by the 2026-11-13 pentest cannot recur.

function mcpServerEntry(port = 8787) {
  return {
    command: process.execPath,
    args: [path.resolve(__dirname, 'cloak.js'), 'mcp'],
    // Audit 2026-11-06 (L-family): the service URL now uses the threaded --port instead of
    // a hardcoded 8787.
    env: { CLOAK_SERVICE_URL: `http://127.0.0.1:${port}` },
  };
}

function backupFile(file) {
  const bak = `${file}.cloak-backup-${Date.now()}`;
  const original = fingerprint(file);
  fs.copyFileSync(file, bak, fs.constants.COPYFILE_EXCL);
  if (fingerprint(bak) !== original) throw new Error('Backup verification failed');
  return bak;
}

function registerMcpInJsonConfig(file, key = 'mcpServers', port = 8787) {
  let parsed = {};
  if (fs.existsSync(file)) {
    try { parsed = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return 'unparseable'; }
  }
  parsed[key] = parsed[key] || {};
  // Registration drift: an existing entry in the STALE shape (it carries
  // the retired shared client token as env — the pentest's plaintext finding) is OVERWRITTEN
  // with the command-only form, with a backup; only the current shape short-circuits.
  const stale = parsed[key].cloak && parsed[key].cloak.env && parsed[key].cloak.env.CLOAK_CLIENT_TOKEN;
  if (parsed[key].cloak && !stale) return 'already';
  const entry = mcpServerEntry(port);
  const bak = fs.existsSync(file) ? backupFile(file) : null;
  parsed[key].cloak = entry;
  atomicWriteFileSync(file, JSON.stringify(parsed, null, 2));
  return { written: file, backup: bak, backupHash: bak && fingerprint(bak), entry };
}

function registerMcpInCursorJson(file, port = 8787) {
  // Cursor uses the same mcpServers shape as Claude Desktop.
  return registerMcpInJsonConfig(file, 'mcpServers', port);
}

function registerMcpInCodexToml(file, port = 8787) {
  const entry = mcpServerEntry(port);
  let content = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
  // Registration drift: a stale cloak table carrying the retired
  // CLOAK_CLIENT_TOKEN is stripped and replaced with the command-only form.
  if (content.includes('[mcp_servers.cloak]')) {
    if (!/\[mcp_servers\.cloak(?:\.env)?\][^[]*CLOAK_CLIENT_TOKEN/.test(content)) return 'already';
    const lines = content.split('\n');
    const out = [];
    let skipping = false;
    for (const line of lines) {
      if (/^\s*\[mcp_servers\.cloak(\.|\])/.test(line.trim())) { skipping = true; continue; }
      // Stop skipping at the NEXT non-cloak table (the cloak env sub-table belongs to us).
      if (skipping && /^\s*\[/.test(line)) skipping = false;
      if (!skipping) out.push(line);
    }
    content = out.join('\n');
  }
  // Appending a table at EOF is valid TOML: no earlier table can own these keys afterwards.
  const block = [
    '',
    '[mcp_servers.cloak]',
    `command = ${JSON.stringify(entry.command)}`,
    `args = [${entry.args.map(a => JSON.stringify(a)).join(', ')}]`,
    '[mcp_servers.cloak.env]',
    `CLOAK_SERVICE_URL = ${JSON.stringify(entry.env.CLOAK_SERVICE_URL)}`,
    '',
  ].join('\n');
  const bak = fs.existsSync(file) ? backupFile(file) : null;
  atomicWriteFileSync(file, content + block);
  return { written: file, backup: bak, backupHash: bak && fingerprint(bak), block };
}

function buildMcpTargets({ home = os.homedir(), appdata = process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming') } = {}) {
  return [
    { name: 'Claude Desktop', file: () => path.join(appdata, 'Claude', 'claude_desktop_config.json'), register: (f, port) => registerMcpInJsonConfig(f, 'mcpServers', port) },
    { name: 'Claude Code', file: () => path.join(home, '.claude.json'), register: (f, port) => registerMcpInJsonConfig(f, 'mcpServers', port) },
    { name: 'Cursor', file: () => path.join(home, '.cursor', 'mcp.json'), register: registerMcpInCursorJson },
    { name: 'Codex CLI', file: () => path.join(home, '.codex', 'config.toml'), register: registerMcpInCodexToml },
  ];
}

function registerMcpEverywhere({ home = null, appdata = null, port = 8787 } = {}) {
  const targets = buildMcpTargets({ home: home || os.homedir(), appdata: appdata || (process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming')) });
  const results = [];
  for (const t of targets) {
    let file;
    try { file = t.file(); } catch { continue; }
    const exists = fs.existsSync(file);
    // Create configs for installed harnesses AND for ones with an existing config file;
    // harness dirs that have never been touched are left alone (nothing to register into).
    const dirExists = fs.existsSync(path.dirname(file));
    if (!exists && !dirExists) { results.push({ config: t.name, result: 'not-installed' }); continue; }
    let result;
    try { result = t.register(file, port); } catch (e) { result = `error:${e.message}`; }
    results.push({ config: t.name, result });
  }
  if (results.length === 0) results.push({ config: 'none', result: 'no harness configs found' });
  return results;
}

function undoMcpFile({ written: file, backup, backupHash, block, entry }) {
  if (!fs.lstatSync(file).isFile()) throw new Error('Unexpected MCP file type');
  const current = fs.readFileSync(file, 'utf8');
  if (backupHash && !fs.existsSync(backup) && fingerprint(file) === backupHash) return;
  if (backupHash && fingerprint(backup) !== backupHash) throw new Error('Damaged MCP backup');
  const original = backup && fs.existsSync(backup) ? fs.readFileSync(backup, 'utf8') : '';
  let next;
  if (block || file.endsWith('.toml')) {
    if (!/^\s*\[mcp_servers\.cloak[.\]]/m.test(current)) return;
    if (!block || current.split(block).length !== 2) throw new Error('Review changed Cloak TOML registration');
    next = current.replace(block, '');
    if (/^\s*\[mcp_servers\.cloak[.\]]/m.test(next)) throw new Error('Extra Cloak table');
  } else {
    const json = JSON.parse(current);
    const installed = json.mcpServers?.cloak;
    if (!installed) return;
    const expected = entry || mcpServerEntry();
    if (!require('node:util').isDeepStrictEqual(installed, expected)) throw new Error('Review changed Cloak MCP entry');
    delete json.mcpServers.cloak;
    const prior = JSON.parse(original || '{}');
    if (!prior.mcpServers && !Object.keys(json.mcpServers).length) delete json.mcpServers;
    next = require('node:util').isDeepStrictEqual(json, prior) ? original : JSON.stringify(json, null, 2);
  }
  if (fs.readFileSync(file, 'utf8') !== current) throw new Error('MCP config changed');
  if (!backup && next === '') fs.unlinkSync(file);
  else if (next !== current) atomicWriteFileSync(file, next);
  if (backup && fs.readFileSync(file, 'utf8') !== next) throw new Error('MCP restore verification failed');
  if (backup && original === next && fs.existsSync(backup)) fs.rmSync(backup);
}

function undoMcpRegistration() {
  const mark = readSetupMark();
  let ok = true;
  // newest run first: the oldest backup is restored LAST, so an earlier run's original
  // bytes win over a later run's backup of our own entry.
  const runs = (mark && (Array.isArray(mark.mcpRuns) ? mark.mcpRuns : mark.mcpLastRun)) || [];
  for (const r of [...runs].reverse()) {
    if (typeof r.result !== 'object' || !r.result.written) continue;
    const file = r.result.written;
    if (!fs.existsSync(file)) continue;
    try {
      withFileLock(file + '.cloak-lock', () => undoMcpFile(r.result));
      console.log(`MCP registration removed: ${file}`);
    } catch { ok = false; console.log(`Review MCP configuration before retrying: ${file}`); }
  }
  return ok;
}

// ---- Agent skill auto-load ----------------------------------------
// Claude Code loads ~/.claude/skills/<name>/SKILL.md automatically, so the paste-time rules
// reach the agent without the AGENTS.md stub. Same pattern as the MCP registrations: a
// backup before the first overwrite, idempotent re-runs (overwrite = update-in-place), and
// every installed path recorded in the setup mark so uninstall-setup removes it or restores
// the backup. A write never lands through a symlink: a symlinked destination file is
// replaced, and a symlinked destination directory is skipped instead of being followed out
// of the user profile.

const SKILLS_SRC = path.resolve(__dirname, '..', 'skills');
const SKILL_INSTALLS = [
  { src: 'cloak-agent', dest: 'cloak' },
  { src: 'cloak-setup', dest: 'cloak-setup' },
];

function claudeSkillsDir(home = os.homedir()) {
  return path.join(home, '.claude', 'skills');
}

function listSkillFiles(dir, base = dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue; // never follow a symlink out of the skill tree
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) listSkillFiles(full, base, acc);
    else if (entry.isFile()) acc.push(path.relative(base, full));
  }
  return acc;
}

/** Copy one skill into the Claude Code skills dir; returns a row the setup mark records. */
function fingerprint(file) {
  if (!fs.lstatSync(file).isFile()) throw new Error('Unexpected file type');
  return require('node:crypto').createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function installSkill({ src, dest: destName, skillsDir, knownPaths, previous }) {
  const srcDir = path.join(SKILLS_SRC, src);
  if (!fs.existsSync(srcDir)) return { skill: src, result: 'missing-source' };
  const dest = path.join(skillsDir, destName);
  // A symlinked destination directory would carry every write outside the user profile.
  let st = null;
  try { st = fs.lstatSync(dest); } catch { /* absent: fresh install */ }
  if (st && st.isSymbolicLink()) return { skill: src, result: 'skipped-symlink' };
  if (st && !st.isDirectory()) return { skill: src, result: 'conflict' };
  fs.mkdirSync(dest, { recursive: true });
  const files = [];
  for (const rel of listSkillFiles(srcDir)) {
    const target = path.join(dest, rel);
    if (fs.existsSync(target) && knownPaths.has(target) &&
        fingerprint(target) !== (previous.get(target) || fingerprint(path.join(srcDir, rel)))) {
      return { skill: src, result: 'modified' };
    }
    if (fs.existsSync(target) && !fs.lstatSync(target).isFile()) throw new Error('Unexpected skill file');
    // First contact with content we did not write gets a backup; a re-run overwrites our
    // own copy in place without stacking a backup on a backup.
    let backup = null;
    if (!knownPaths.has(target) && fs.existsSync(target)) backup = backupFile(target);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    atomicWriteFileSync(target, fs.readFileSync(path.join(srcDir, rel)));
    files.push({ path: target, backup, installedHash: fingerprint(target), backupHash: backup && fingerprint(backup) });
  }
  return { skill: src, dest, result: 'installed', files };
}

function installSkillsEverywhere({ home = os.homedir() } = {}) {
  const skillsDir = claudeSkillsDir(home);
  // Same installed-harness rule as the MCP registrations: a harness that has never been
  // touched is left alone; a present one gets the skills (creating the skills dir is fine).
  if (!fs.existsSync(path.dirname(skillsDir))) {
    return { skillsDir, createdSkillsDir: false, results: [{ skill: 'all', result: 'not-installed' }] };
  }
  // The skills dir ITSELF must be real: a junction or symlink here would carry every write
  // outside the user profile (same rule as the per-skill destination check below).
  let skillsDirStat = null;
  try { skillsDirStat = fs.lstatSync(skillsDir); } catch { /* absent: fresh install */ }
  if (skillsDirStat && skillsDirStat.isSymbolicLink()) {
    return { skillsDir, createdSkillsDir: false, results: [{ skill: 'all', result: 'skipped-symlink' }] };
  }
  const createdSkillsDir = !fs.existsSync(skillsDir);
  const mark = readSetupMark();
  const knownPaths = new Set((mark && mark.skills) || []);
  const previous = new Map((mark?.skillsRuns || []).flatMap(r => r.files || []).map(e => [e.path, e.installedHash]));
  const results = SKILL_INSTALLS.map((s) => {
    try { return installSkill({ ...s, skillsDir, knownPaths, previous }); }
    catch (e) { return { skill: s.src, result: `error:${e.message}` }; }
  });
  return { skillsDir, createdSkillsDir, results };
}

function undoSkillInstall() {
  const mark = readSetupMark();
  const runs = ((mark && mark.skillsRuns) || []).filter(r => r && r.result === 'installed' && Array.isArray(r.files));
  const files = new Map();
  for (const run of runs) {
    for (const entry of run.files) {
      const old = files.get(entry.path);
      files.set(entry.path, { ...entry, skill: run.skill, backup: old?.backup || entry.backup,
        backupHash: old?.backupHash || entry.backupHash });
    }
  }
  try {
    for (const { path: file, backup, backupHash, installedHash, skill } of files.values()) {
      if (fs.existsSync(file) && fs.realpathSync(file) !== path.resolve(file)) return false;
      const current = fs.existsSync(file) ? fingerprint(file) : null;
      if (backup && !fs.existsSync(backup)) {
        if (backupHash && current === backupHash) continue;
        return false;
      }
      if (current && current !== (installedHash || fingerprint(path.join(SKILLS_SRC, skill, path.basename(file))))) return false;
      if (backup) {
        const expected = backupHash || fingerprint(backup);
        if (fingerprint(backup) !== expected) return false;
        atomicWriteFileSync(file, fs.readFileSync(backup));
        if (fingerprint(file) !== expected) return false;
        fs.unlinkSync(backup);
      } else if (current) fs.unlinkSync(file);
    }
  } catch { return false; }
  // Directory cleanup runs AFTER every file is handled, so a restore can never land in a
  // directory this loop just removed. Empty dirs only.
  const dests = [...new Set(runs.map(r => r.dest).filter(Boolean))];
  for (const dest of dests) {
    try { if (fs.existsSync(dest)) fs.rmdirSync(dest); } catch { /* not empty */ }
  }
  // A skills dir the setup itself created goes away with the install (empty dirs only).
  if (mark && mark.createdSkillsDir && mark.skillsDir) {
    try { if (fs.existsSync(mark.skillsDir)) fs.rmdirSync(mark.skillsDir); } catch { /* not empty */ }
  }
  return true;
}

function applySetup({ port = 8787, out = console.log } = {}) {
  if (process.platform !== 'win32') { out('cloak setup is Windows-only for now.'); return 1; }
  // The port is interpolated into the startup VBS command line: validate at this boundary
  // too (cloak.js validates first, but applySetup is exported and called directly).
  if (parsePort(port) === null) {
    out('Rejected: --port must be an integer between 1024 and 65535 (got: ' + JSON.stringify(port) + ').');
    return 2;
  }
  const found = plan();
  const written = writeShims(found);
  const pathState = addToUserPath();
  const startup = writeStartupVbs(port);
  // Per-user Shield task: best-effort, non-fatal — the Shield
  // toggle re-creates it lazily and the VBS autostart remains the fallback.
  let shieldTask = 'skipped';
  try { shieldTask = registerShieldTask(); } catch (e) { shieldTask = `failed: ${e.message}`; }
  // Desktop shortcut: double-click = restart the Shield on the latest code + open the
  // dashboard. Best-effort, non-fatal (the dashboard switch works without it).
  let shortcut = 'skipped';
  try { shortcut = installShieldShortcut(); } catch (e) { shortcut = `failed: ${e.message}`; }
  // MCP auto-registration: the agent-discovery channel (Phase 4 item 5). Reads the client
  // token written by setup-isolation; without it, harness registration reports degraded.
  const mcpResults = registerMcpEverywhere();
  // Agent skill auto-load: Claude Code loads the paste-time rules
  // from its skills dir; harnesses without a skills dir keep the AGENTS.md stub channel.
  const skillRun = installSkillsEverywhere();
  markSetup(found, pathState, startup, mcpResults, skillRun);
  if (found.length === 0) out('No AI CLIs found on PATH — nothing to shim (cloak still protects anything you run through `cloak run -- ...`).');
  for (const s of written) out(`Shim installed: ${s}`);
  out(`PATH ${pathState === 'already' ? 'already contains' : (pathState === 'added' ? 'now contains' : 'could NOT be updated — manual step required')}: ${SHIM_DIR}`);
  out(`Startup registration written: ${startup}`);
  out(`Shield task [${SHIELD_TASK_NAME}]: ${shieldTask}`);
  out(`Desktop shortcut (restart the Shield + open the dashboard): ${shortcut}`);
  for (const m of mcpResults) {
    const res = typeof m.result === 'object' ? m.result.written : m.result;
    out(`MCP registration [${m.config}]: ${typeof res === 'string' ? res : res || 'skipped'}`);
  }
  for (const r of (skillRun.results || [])) {
    if (r.result === 'installed') out(`Agent skill [${r.skill}] installed at ${r.dest} (re-running setup updates it in place)`);
    else if (r.result === 'not-installed') continue;
    else out(`Agent skill [${r.skill}]: ${r.result}`);
  }
  if ((skillRun.results || []).some(r => r.result === 'not-installed')) {
    out('Agent skills not installed: no Claude Code directory found. Harnesses without a skills dir keep the AGENTS.md stub channel (`cloak agents-stub`).');
  }
  out('Restart the terminal so PATH takes effect, and restart MCP harnesses so they pick up the cloak server. `cloak uninstall-setup` reverses everything.');
  return 0;
}

// Keep the service available until consumer configurations are independent of it.
async function prepareRemoval(url, { out = console.log, confirm, call } = {}) {
  const { serviceCall } = require('./cloak-surface');
  const { isProxyUrl } = require('../src/cloak-core/appInventory');
  const localFetch = (path, init) => fetch(path, { ...init, redirect: 'error', signal: AbortSignal.timeout(60000) });
  call ||= (method, route, data) => serviceCall(url, method, route, data, localFetch);
  const label = s => String(s).replace(/[^a-zA-Z0-9_. -]/g, '?').slice(0, 80);
  async function inventory(expected = []) {
    const unverified = new Set(expected);
    const scan = await call('GET', '/admin/apps/scan?force=1&uninstall=1');
    if (!Array.isArray(scan.apps) || !scan.proxyUrl || !Array.isArray(scan.unresolvedApps)) throw new Error('scan');
    const rows = scan.unresolvedApps.map(app => ({ app, k: { context: 'binding missing from scan' } }));
    for (const app of scan.apps) {
      const keys = [...(app.configs || []).flatMap(c => c.keys || []), ...(app.serviceKeys || [])];
      for (const k of keys) {
        if (k.serviceDuplicate) continue;
        if (k.kind === 'ref' || k.status === 'cloaked' || isProxyUrl(k.baseUrl, scan.proxyUrl)) {
          rows.push({ app: app.id, k });
        } else if (k.kind === 'raw') {
          for (const row of unverified) {
            if (row.app === app.id && row.k.file === k.file && row.k.context === k.context) unverified.delete(row);
          }
        }
      }
    }
    return rows.concat([...unverified]);
  }
  try {
    const rows = await inventory();
    if (!rows.length) return true;
    let blocked = false;
    for (const { app, k } of rows) {
      const restore = (k.origin === 'consumer' || k.bindingId) && k.kind === 'ref' && k.status === 'cloaked' &&
        k.keyId && k.targetId && k.file && k.context;
      if (!restore) blocked = true;
      out(label(app) + ' / ' + label(k.providerName || k.provider || k.context) +
        (restore ? ' - restore original key and endpoint' : ' - review in Vault before uninstalling'));
    }
    if (blocked) {
      out('Review unresolved references and endpoints before retrying.');
      return false;
    }
    if (!confirm) confirm = async () => {
      if (!process.stdin.isTTY) return false;
      const rl = require('node:readline/promises').createInterface({ input: process.stdin, output: process.stdout });
      try { return (await rl.question('Restore all listed keys to consumer storage, possibly as plaintext? Vault is retained. [y/N] ')).trim().toLowerCase() === 'y'; }
      finally { rl.close(); }
    };
    if (!await confirm()) return false;
    for (const { app, k } of rows) {
      out('Restoring ' + label(app));
      const result = await call('POST', '/admin/apps/uncloak', {
        app, keyId: k.keyId, file: k.file, context: k.context, targetId: k.targetId, restoreForRemoval: true,
      });
      if (result.status !== 'disconnected' || !result.credentialKept) throw new Error('restore');
    }
    const remaining = await inventory(rows);
    for (const row of remaining) out('Still needs review: ' + label(row.app));
    return !remaining.length;
  } catch {
    out('Setup retained. Check the running Cloak service and rescan Vault. Earlier restores may have completed.');
    return false;
  }
}

function canUndoSetup() {
  const mark = readSetupMark();
  if (!mark || !Array.isArray(mark.shims)) return false;
  if (!mark.startupWritten || !fs.existsSync(STARTUP_VBS)) return true;
  try {
    if (!fs.lstatSync(STARTUP_VBS).isFile()) return false;
    if (mark.startupHash) return fingerprint(STARTUP_VBS) === mark.startupHash;
    return fs.readFileSync(STARTUP_VBS, 'utf8').includes(path.join(__dirname, 'cloak.js'));
  } catch { return false; }
}

function revertSetup({ out = console.log } = {}) {
  if (process.platform !== 'win32') { out('cloak uninstall-setup is Windows-only for now.'); return 1; }
  const mark = readSetupMark();
  if (!canUndoSetup() || !undoMcpRegistration() || !undoSkillInstall() || !undoShims(mark)) {
    out('Setup record missing or files changed. Keep backups and review setup before retrying.');
    return 1;
  }
  if ((mark.startupWritten && fs.existsSync(STARTUP_VBS) && !removeStartupVbs()) ||
      (mark.pathState === 'added' && !removeFromUserPath())) {
    out('Review Startup and PATH permissions before retrying. Setup record retained.');
    return 1;
  }
  // Best effort: remove the per-user Shield task too (the toggle may have re-created it).
  try { if (unregisterShieldTask()) out(`Removed scheduled task ${SHIELD_TASK_NAME}`); } catch { /* absent or refused */ }
  // Best effort: remove the desktop restart shortcut.
  try { removeShieldShortcut(); } catch { /* absent or refused */ }
  eraseSetupMark();
  out('Removed managed setup entries. Check any retained backups, Shield task and shortcut.');
  out('The service must be stopped separately (tray → Quit, or close its process). Stored credentials are untouched.');
  return 0;
}

// Skill-install wiring exports (verifier regression suite): installSkillsEverywhere and
// undoSkillInstall are the two skill functions; markSetup is the mark writer the wiring
// test drives. All three touch state files only — none of applySetup's PATH/schtasks side.
module.exports = { canUndoSetup, writeShims, undoShims, applySetup, revertSetup, prepareRemoval, plan, shimBody: cmdShimBody, shieldTaskRegistrationArgs, installShieldShortcut, removeShieldShortcut, shieldShortcutArgs, RESTART_SCRIPT, SHIELD_TASK_NAME, installSkillsEverywhere, markSetup, undoSkillInstall, addToUserPath, removeFromUserPath, registerMcpEverywhere, undoMcpRegistration };
