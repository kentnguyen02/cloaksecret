'use strict';

// cloak scan: find existing plaintext keys on disk and offer to cloak them. reads .env-like files under cwd
// plus shell profiles, read-only unless --fix. values are never printed, only file, line, provider,
// length and vault status.
// --fix is atomic (tmp + rename) and keeps a .cloakbak-<ts> next to the file: CLOAKBAK2 under the vault key with the path as AAD.

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const readline = require('node:readline');
const { detectSecrets } = require('../cloak-core/detector');
const { REF_PATTERN } = require('../cloak-core/reference');
const { setBackupKeyProvider, takeBackup } = require('../cloak-core/appInventory');
const { MAX_FILE_BYTES } = require('../cloak-core/agentDiscovery'); // the scan's size gate, one copy for every reader
const { SecretStore } = require('../cloak-core/store');
const { Registry } = require('../cloak-core/registry');
const { storeDetectedSecret } = require('../cloak-core/vault');
const { detectVaultMode } = require('../cloak-core/vault/mode');

// canonical grammar lives in reference.js; the anchors are stripped so the same shape matches inside a
// file body. scan.js must never diverge from it.
const REF_IN_TEXT = new RegExp(REF_PATTERN.source.replace(/^\^/, '').replace(/\$$/, ''), 'g');

const SCAN_EXTENSIONS = new Set(['env', '.env', '.env.local', '.env.development', '.env.production', '.env.test']);
const PROFILE_FILES = ['.bashrc', '.zshrc', '.bash_profile', '.profile', '.npmrc', '.pypirc', '.gitconfig'];
const CONFIDENCE_FOR_FIX = new Set(['high', 'medium']);

function isEnvLike(fileName) {
  const b = fileName.toLowerCase();
  if (SCAN_EXTENSIONS.has(b)) return true;
  if (b.startsWith('.env')) return true;
  if (/\.(env|conf|config)(\.local|\.dev|\.prod|\.backup|\.save)?$/.test(b)) return true;
  return false;
}

function isTextFile(buf) {
  for (let i = 0; i < Math.min(buf.length, 1024); i++) { const b = buf[i]; if (b === 0) return false; }
  return true;
}

function* walk(dir, depth, maxDepth, limit) {
  if (depth > maxDepth || limit.count >= limit.max) return;
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (limit.count >= limit.max) return;
    if (e.name === 'node_modules' || e.name === '.git' || e.name === 'dist' || e.name === 'build') continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) { yield* walk(full, depth + 1, maxDepth, limit); continue; }
    if (!e.isFile()) continue;
    if (!isEnvLike(e.name)) continue;
    try {
      const st = fs.statSync(full);
      if (st.size <= MAX_FILE_BYTES) { limit.count++; yield full; }
    } catch { /* unreadable */ }
  }
}

// agent session stores (incident 2026-11-03): a key persisted in a harness transcript is burned even if
// the vault is perfect. bounded, read-only, values never printed.
const SESSION_STORE_ROOTS = [
  ['Hermes', () => path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'hermes')],
  ['Hermes', () => path.join(os.homedir(), '.hermes')],
  ['Claude Code', () => path.join(os.homedir(), '.claude', 'projects')],
  ['OpenCode', () => path.join(os.homedir(), '.opencode')],
  ['Codex CLI', () => path.join(os.homedir(), '.codex')],
];

function sessionStorePaths() {
  const out = [];
  for (const [tool, rootFn] of SESSION_STORE_ROOTS) {
    let root;
    try { root = rootFn(); } catch { continue; }
    if (!fs.existsSync(root)) continue;
    for (const f of walk(root, 0, 8, { count: 0, max: 20000 })) {
      const ext = path.extname(f).toLowerCase();
      if (['.json', '.jsonl', '.db', '.sqlite', '.log', '.txt', '.ndjson'].includes(ext) || !ext) out.push({ file: f, tool });
    }
  }
  return out;
}

const ROTATION_LINKS = {
  openai: 'https://platform.openai.com/api-keys',
  anthropic: 'https://console.anthropic.com/settings/keys',
  google: 'https://aistudio.google.com/apikey',
  github: 'https://github.com/settings/tokens',
  stripe: 'https://dashboard.stripe.com/apikeys',
  aws: 'https://console.aws.amazon.com/iam/home#/security_credentials',
  slack: 'https://api.slack.com/apps',
  huggingface: 'https://huggingface.co/settings/tokens',
  npm: 'https://www.npmjs.com/settings/tokens',
  telegram: 'https://t.me/BotFather',
  generic: '(rotate in the provider console for this key vendor)',
};

function rotationLink(provider) {
  return ROTATION_LINKS[provider] || ROTATION_LINKS.generic;
}

function profilePaths(home = os.homedir()) {
  const base = [];
  for (const f of PROFILE_FILES) base.push(path.join(home, f));
  const psDir = path.join(home, 'Documents', 'WindowsPowerShell');
  for (const f of ['Microsoft.PowerShell_profile.ps1', 'profile.ps1']) base.push(path.join(psDir, f));
  return base.filter(p => { try { fs.accessSync(p, fs.constants.R_OK); return true; } catch { return false; } });
}

function lineFindings(text) {
  const results = [];
  const lines = text.split('\n');
  let offset = 0;
  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i];
    const findings = detectSecrets(lineText);
    for (const f of findings) {
      if (!CONFIDENCE_FOR_FIX.has(f.confidence)) continue;
      if (f.kind === 'high-entropy' && f.confidence === 'medium') continue; // keep noisy entropy out of auto-fix unless assigned
      results.push({ line: i + 1, start: offset + f.start, end: offset + f.end, value: f.value, provider: f.provider, kind: f.kind, confidence: f.confidence });
    }
    offset += lineText.length + 1;
  }
  return results;
}

async function prompt(userLine, stdout) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try { return await new Promise(resolve => rl.question(userLine, a => resolve(a.trim().toLowerCase()))); }
  finally { rl.close(); }
}

async function runScan({ paths = [], fix = false, yes = false, dataDir = null, stdout = console.log, sessions = null, includeProfiles = paths.length === 0, home = os.homedir() }) {
  // session stores only on a user-scope scan: an explicit --paths run must not sweep the owner's transcripts.
  const scanSessions = sessions === null ? paths.length === 0 : sessions;
  const dir = dataDir || process.env.CLOAK_DATA_DIR || path.join(os.homedir(), '.cloak-mvp');
  // A1 (audit 2026-11-06): honor the vault mode. a SecretStore here would MINT a stray inline vault and
  // report every real reference stale. mode.json wins over CLOAK_VAULT_MODE.
  const vaultMode = detectVaultMode(dir);
  if (vaultMode === 'isolated') {
    throw new Error('scan-isolated-vault: the vault on this machine is ISOLATED (SYSTEM-owned; '
      + path.join(dir, 'mode.json') + ' marks isolation) — cloak scan must not open or create an inline vault. '
      + 'Run the scan through the service instead: open the composer and use "Scan now" (App Matrix), '
      + 'or run `node bin/cloak.js doctor`. Nothing was scanned and nothing was changed.');
  }
  const store = new SecretStore(dir);
  const registry = new Registry(dir, { masterKeyProvider: () => store.masterKey });
  // Backups use the vault master key with the path as AAD. without a key
  // wrapBackup refuses, so --fix never rewrites without a backup.
  setBackupKeyProvider(() => store.masterKey);

  const storedMap = new Map();
  const knownRefs = new Set();
  registry.refresh();
  for (const rec of registry.list()) {
    knownRefs.add(rec.reference);
    if (!store.has(rec.id)) continue;
    try { storedMap.set(store.get(rec.id), rec.reference); } catch { /* doctor reports tampering */ }
  }
  const fileSets = new Set();
  const roots = paths.length ? paths : [process.cwd()];
  for (const root of roots) {
    if (!fs.existsSync(root)) continue;
    const st = fs.statSync(root);
    if (st.isDirectory()) {
      for (const f of walk(root, 0, 12, { count: 0, max: 50000 })) fileSets.add(f);
    } else if (st.isFile()) {
      fileSets.add(root);
    }
  }
  if (includeProfiles) for (const p of profilePaths(home)) fileSets.add(p);

  const sessionStoreFiles = scanSessions ? sessionStorePaths() : [];

  for (const file of [...fileSets].sort()) {
    let buf;
    try { buf = fs.readFileSync(file); } catch { continue; }
    if (!isTextFile(buf)) continue;
    if (fix && !require('node:buffer').isUtf8(buf)) { stdout('    skipped non-UTF-8 file: ' + file); continue; }
    const text = buf.toString('utf8');
    // stale refs (incident #2): the credential is gone, so the app using this config will fail.
    const staleHere = [];
    for (const m of text.matchAll(REF_IN_TEXT)) {
      if (!knownRefs.has(m[0])) staleHere.push(m[0]);
    }
    const findings = lineFindings(text);
    if (findings.length === 0 && staleHere.length === 0) continue;
    stdout(`  ${file}`);
    for (const stale of staleHere) {
      stdout(`    MISSING REFERENCE  ${stale.slice(0, 34)}...  the vault no longer knows this key - the app using this config will fail; re-cloak it or put the real key back`);
    }
    for (const f of findings) {
      const ref = storedMap.get(f.value);
      stdout(`    line ${String(f.line).padStart(3)}  ${f.kind.padEnd(15)} ${f.provider.padEnd(9)} ${String(f.value.length).padStart(3)} chars  ${ref ? 'in vault' : (f.kind === 'assigned-secret' || f.provider !== 'generic' || f.confidence === 'high' ? 'not in vault' : 'likely not key — unknown shape')}`);
    }
    if (fix) {
      const actionable = findings.filter(f => {
        if (storedMap.get(f.value)) return true;  // cloak even if we add it later
        return f.confidence === 'high' && (f.kind === 'api-key' || f.kind === 'assigned-secret' || f.kind === 'unknown-secret' || (f.kind === 'high-entropy' && f.provider !== 'generic'));
      });
      if (actionable.length === 0) { stdout('    (nothing confident enough to auto-cloak)'); continue; }
      const ok = yes || (await prompt(`    Cloak ${actionable.length} finding(s) here? [y/N] `, stdout)) === 'y';
      if (!ok) { stdout('    skipped'); continue; }
      let unchanged = false;
      try { unchanged = fs.readFileSync(file).equals(buf); } catch { /* moved or deleted */ }
      if (!unchanged) { stdout('    file changed, rescan before fixing'); continue; }
      // store new secrets first, then rewrite.
      const replacements = [];
      for (const f of actionable) {
        let ref = storedMap.get(f.value);
        if (!ref) {
          try { ref = storeDetectedSecret({ registry, store, value: f.value, provider: f.provider, label: 'cloaked by cloak scan' }).reference; storedMap.set(f.value, ref); }
          catch (e) { stdout(`    ! could not vault line ${f.line} (${e.message}) — left in place`); continue; }
        }
        replacements.push({ start: f.start, end: f.end, reference: ref });
      }
      if (replacements.length === 0) continue;
      let updated = text;
      for (const r of [...replacements].sort((a, b) => b.start - a.start)) {
        updated = updated.slice(0, r.start) + r.reference + updated.slice(r.end);
      }
      // same .cloakbak-<ts> convention as the service: CLOAKBAK2 under the vault key with the path as AAD, so
      // the backup is never a second readable copy.
      const backupPath = takeBackup(file, text);
      const tmp = `${file}.cloak-tmp-${process.pid}`;
      try {
        if (!backupPath) throw new Error('backup unavailable');
        fs.writeFileSync(tmp, updated);
        if (!fs.readFileSync(file).equals(buf)) throw new Error('file changed, rescan before fixing');
        fs.renameSync(tmp, file);
        stdout(`    cloaked ${replacements.length} finding(s) — verify your app still works (backup: ${path.basename(backupPath)})`);
      } catch (e) {
        try { fs.rmSync(tmp, { force: true }); } catch { }
        // the rename is atomic: on failure the file is unchanged and the backup is a stray duplicate.
        if (backupPath) try { fs.rmSync(backupPath, { force: true }); } catch { }
        stdout(`    ! could not write ${file} (${e.message}) — left unchanged`);
      }
    }
  }

  // session-store report (incident F4, read-only): burned keys must be rotated, Cloak cannot unpersist them.
  const sessionFiles = new Map();
  for (const { file, tool } of sessionStoreFiles) sessionFiles.set(file, tool);
  let burned = 0;
  for (const file of [...sessionFiles.keys()].sort()) {
    let buf;
    try { buf = fs.readFileSync(file); } catch { continue; }
    if (!isTextFile(buf)) continue;
    const findings = lineFindings(buf.toString('utf8'));
    if (findings.length === 0) continue;
    burned += findings.length;
    stdout(`  [session store: ${sessionFiles.get(file)}] ${file}`);
    for (const f of findings.slice(0, 20)) {
      stdout(`    line ${String(f.line).padStart(3)}  ${f.provider.padEnd(9)} ${String(f.value.length).padStart(3)} chars  BURNED if real -> rotate: ${rotationLink(f.provider)}`);
    }
  }
  if (burned > 0) {
    stdout(`  ${burned} key occurrence(s) inside agent session stores — rotate them and purge the store (Cloak cannot unpersist transcripts).`);
  }

  stdout('');
  stdout('Use --fix with --yes to cloak without prompting. Nothing was changed without your confirmation.');
}

module.exports = { runScan };
