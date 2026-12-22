'use strict';

// capability discovery: read-only walker over the profile roots.
// one pure scorer decides a row: pairProven (the app's own configs join a key to an AI provider) or
// insertable (the family tree says it takes custom providers). no signal counting, no info rows.
// require chain (R1): reference + agentCatalog <- agentDiscovery <- appInventory. no exec, no writes, no network.
const fs = require('node:fs');
const path = require('node:path');
const { REF_PATTERN } = require('./reference');
const { AGENT_CATALOG, LLM_VENDOR_HOSTS } = require('./agentCatalog');
const { slugOf, titleOf } = require('./naming');

const MAX_FILE_BYTES = 512 * 1024;
const MAX_DEEP_FILE_BYTES = 2 * 1024 * 1024;
const MAX_PROBE_FILES = 24;
const MAX_CANDIDATES = 256;

// SKIP_DIRS (ai-agents-hub, MIT, (c) 2026 ashwani983): infra dirs a home scan must never treat as an
// agent, plus temp and cache trees, the exact junk false positive the owner forbids.
const SKIP_DIRS = new Set([
  '.cache', '.local', '.config', '.ssh', '.npm', '.bun', '.git', '.docker', '.vscode',
  '.ollama', '.Trash', '.svn', '.hg', 'node_modules', 'Temp', 'tmp', 'temp', 'Microsoft',
]);

// owner's list (contract section 9): profile-root dot-dirs plus children of these containers, shallow only.
const CONTAINERS = ['.config', 'AppData/Local', 'AppData/Roaming'];
const PLATFORM_TAG = { win32: 'win', darwin: 'mac', linux: 'lin' };

// ---- the emission scorer: ONE pure function -------------------------------------------

// scoreCandidate(dir, evidence): only the evidence decides, a folder name never. catalog is 'trusted' |
// 'provisional' | false. null means the cloak cannot connect it, so the app is not listed.
function scoreCandidate(dir, evidence) {
  const ev = evidence || {};
  const catalog = ev.catalog === 'trusted' ? 'trusted' : ev.catalog === 'provisional' ? 'provisional' : false;
  const pairProven = !!ev.pairProven;
  const insertable = !!ev.insertable;
  const slotProven = !!ev.slotProven;
  const installed = !!ev.installed;
  if (!pairProven && !insertable && !slotProven && !installed) return null;
  // FOUND vs ACTIONABLE: an installed app that takes a custom provider is
  // listed; only a row the cloak can write into is actionable. the rest carry a found chip.
  const actionable = pairProven || insertable;
  return {
    evidence: {
    catalog: catalog || false,
    pairProven,
    insertable,
    slotProven,
    accountToken: !!ev.accountToken,
    configMissing: !!ev.configMissing,
    },
    confidence: catalog ? 100 : 'high',
    state: actionable ? 'actionable' : (slotProven ? 'no-key' : 'detected'),
  };
}

// ---- read-only probes ------------------------------------------------------------------

function isDir(p) { try { return fs.statSync(p).isDirectory(); } catch { return false; } }
function isFile(p) { try { return fs.statSync(p).isFile(); } catch { return false; } }
function sourceMayExist(p) {
  try { fs.lstatSync(p); return true; }
  catch (e) { return e.code !== 'ENOENT' && e.code !== 'ENOTDIR'; }
}
function readdirSafe(p) { try { return fs.readdirSync(p); } catch { return []; } }

function fileStamp(st) {
  return [st.dev, st.ino, st.size, st.mtimeMs, st.ctimeMs].join(':');
}

function approvedDeepFile(file, scope, small = false) {
  const real = realOf(file);
  const named = path.resolve(file);
  if (!real || real !== (process.platform === 'win32' ? named.toLowerCase() : named)
    || !realWithin(path.dirname(real), realOf(scope))) return null;
  if (/(?:^|[\\/])(?:backups?|logs?|history|sessions?|conversations?|chats?)(?:[\\/._-]|$)|\.(?:lock|bak|old|orig|save)(?:\.|$)/i.test(path.relative(scope, file))) return null;
  try {
    const st = fs.statSync(file);
    return st.isFile() && st.size > (small ? 0 : MAX_FILE_BYTES) && st.size <= MAX_DEEP_FILE_BYTES
      ? { file, stamp: fileStamp(st), size: st.size } : null;
  } catch { return null; }
}

function readApprovedDeepFile(file, stamp) {
  let fd;
  try {
    fd = fs.openSync(file, 'r');
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > MAX_DEEP_FILE_BYTES || fileStamp(st) !== stamp) return null;
    const bytes = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < bytes.length) {
      const length = fs.readSync(fd, bytes, offset, bytes.length - offset);
      if (!length) return null;
      offset += length;
    }
    return fileStamp(fs.fstatSync(fd)) === stamp ? bytes.toString('utf8') : null;
  } catch { return null; }
  finally { if (fd !== undefined) fs.closeSync(fd); }
}

function readBounded(p, deepFiles) {
  try {
    const st = fs.statSync(p);
    if (!st.isFile()) return null;
    if (st.size > MAX_FILE_BYTES) {
      const stamp = deepFiles?.get(p);
      return stamp === fileStamp(st) ? readApprovedDeepFile(p, stamp) : null;
    }
    return fs.readFileSync(p, 'utf8');
  } catch { return null; }
}

// Coverage (plan 2026-12-01, docs/scan-reliability.md): a file the scan drops is NAMED
// in the result (path + reason, never content) so a miss can never masquerade as
// 'nothing there'. The sink is a plain object { skipped: [], caps: {} } created by
// scanApps. Attribution happens HERE (the architect's must-do): candidates that the
// verdict swallows whole never become rows, so joining later would dangle their
// evidence. The app id is computed exactly as project() computes it.
function note(sink, cand, p, reason) {
  if (!sink) return;
  (sink.skipped || (sink.skipped = [])).push({
    app: cand.entry ? cand.entry.id : 'ext-' + slugOf(path.basename(cand.dir)),
    root: cand.root || cand.dir, dir: cand.dir, path: p, reason,
  });
}

// ONE definition of 'config-shaped' (P6): used by the scan's naming pass AND by
// scripts/scan-coverage-audit.js, so the audit's read/missed numbers and the scan's
// coverage list can never disagree about what counts as a file worth naming.
const CONFIG_NAME_RE = /(config|settings|state|auth|credential|secret|token|provider|models|preferences|\.env)/i;
const BACKUP_RE = /(bak|\.bak$|\.old$|\.orig$|\.save$)/i;
const CONFIG_EXTS = new Set(['.json', '.jsonc', '.toml', '.yaml', '.yml', '.env', '.ini', '.cfg', '.conf']);
// D8 stage 5: database-ish files are named data-file, never parsed and never read.
const DATA_FILE_EXTS = new Set(['.db', '.sqlite', '.sqlite3']);
function isConfigShapedName(name) {
  const lower = String(name).toLowerCase();
  return CONFIG_EXTS.has(path.extname(lower)) || CONFIG_NAME_RE.test(lower) || BACKUP_RE.test(lower);
}

function formatOf(name) {
  const lower = name.toLowerCase();
  if (lower === '.env' || lower.endsWith('.env')) return 'env';
  const ext = path.extname(lower);
  if (ext === '.json' || ext === '.jsonc') return 'json';
  if (ext === '.toml') return 'toml';
  if (ext === '.yaml' || ext === '.yml') return 'yaml';
  return null;
}

function probeConfigFiles(dir, sink) {
  const out = [];
  const seen = new Set();
  for (const name of readdirSafe(dir)) {
    if (out.length >= MAX_PROBE_FILES) {
      if (sink) (sink.caps || (sink.caps = {})).probeFiles = true;
      break;
    }
    const p = path.join(dir, name);
    const format = formatOf(name);
    if (!format || seen.has(p) || !isFile(p)) continue;
    seen.add(p);
    out.push({ rel: name, format, path: p });
  }
  return out;
}

// ---- AI-provider proof (the pair must identify an AI app, not a SaaS config) ------------

// vendor tokens come from the catalog's curated LLM host list (one source of truth), plus the product
// aliases the host labels miss (claude, gemini, grok, qwen, glm, kimi) and the sk-ant-/sk-or- prefixes.
const VENDOR_TOKENS = [...new Set(LLM_VENDOR_HOSTS.map(h => h.split('.')[0].toLowerCase()))]
  .filter(t => t.length >= 3 && t !== 'www' && t !== 'api' && t !== 'platform'
    && t !== 'app' && t !== 'developer' && t !== 'gateway' && t !== 'generativelanguage')
  .concat(['claude', 'gemini', 'grok', 'gpt', 'qwen', 'glm', 'kimi', 'sk-ant', 'sk-or']);

function vendorishKey(name, value) {
  const n = String(name || '').toLowerCase();
  const v = String(value || '').toLowerCase();
  return VENDOR_TOKENS.some(t => n.includes(t) || v.includes(t));
}

// mcp.json configures servers, not providers: never proof, never an insert shape.
const MCP_CONFIG_RE = /^\.?mcp([_-]?config)?\.jsonc?$/i;
function isProviderConfig(p) {
  return !MCP_CONFIG_RE.test(path.basename(String(p)).toLowerCase());
}

const URL_IN_TEXT_RE = /https?:\/\/[^\s"'<>\\)\]},]+/g;
function vendorHostUrlIn(text) {
const urls = String(text || '').match(URL_IN_TEXT_RE) || [];
return urls.some(u => vendorHostUrl(u));
}

// sign-in token stores (owner goal 2026-12-02): .claude/.credentials.json, .codex/auth.json,
// .gemini/oauth_creds.json. counts only when oauth-shaped and no api-key field carries a value.
const TOKEN_STORE_NAMES = ['.credentials.json', 'credentials.json', 'auth.json', '.auth.json',
'oauth_creds.json', 'oauth.json', 'tokens.json', 'token.json'];
const API_KEY_NAME_RE = /api[-_]?key/i;
const OAUTH_NAME_RE = /^(access[_-]?token|refresh[_-]?token|id[_-]?token|claudeAiOauth|oauth|tokens|expiry[a-z_]*)$/i;

function signInTokenStore(dir) {
for (const name of TOKEN_STORE_NAMES) {
const text = readBounded(path.join(dir, name));
if (text === null) continue;
let doc = null;
try { doc = JSON.parse(text); } catch { continue; }
let oauth = false;
let apiKey = false;
const walk = (node) => {
if (!node || typeof node !== 'object') return;
for (const [k, v] of Object.entries(node)) {
if (typeof v === 'string') {
if (!v.trim()) continue;
if (API_KEY_NAME_RE.test(k)) apiKey = true;
if (OAUTH_NAME_RE.test(k)) oauth = true;
} else if (v && typeof v === 'object') {
if (OAUTH_NAME_RE.test(k)) oauth = true;
walk(v);
}
}
};
walk(doc);
if (oauth && !apiKey) return { rel: name };
}
return null;
}

function vendorHostUrl(url) {
  try {
    const host = new URL(String(url)).hostname.toLowerCase();
    return LLM_VENDOR_HOSTS.some(h => host === h || host.endsWith('.' + h));
  } catch { return false; }
}

// F4 (external scan audit 2026-12-04, read-side scope): a junction under the scanned root
// must never widen the scan — a candidate whose REAL path leaves the root is dropped, the
// read-side twin of the write-side escapesScope guard (F04-1). unreadable -> fail closed.
function realOf(p) {
  try { return process.platform === 'win32' ? fs.realpathSync(p).toLowerCase() : fs.realpathSync(p); }
  catch { return null; }
}

function realWithin(dir, rootReal) {
  if (!rootReal) return false;
  try {
    const d = process.platform === 'win32' ? fs.realpathSync(dir).toLowerCase() : fs.realpathSync(dir);
    return d === rootReal || d.startsWith(rootReal + path.sep);
  } catch { return false; }
}

function exactConfigFile(dir, name) {
  if (typeof name !== 'string' || /[\\/]/.test(name)) return null;
  const file = path.resolve(dir, name);
  const named = process.platform === 'win32' ? file.toLowerCase() : file;
  if (realOf(file) !== named || path.dirname(file) !== path.resolve(dir)) return null;
  try { return fs.lstatSync(file).isFile() ? file : null; } catch { return null; }
}

function collectEvidence(cand, writeProof, sink) {
  const selected = cand.entry?.provenance === 'owner' && cand.entry?.overrideLayout;
  const listing = selected ? [] : readdirSafe(cand.dir);
  const pool = new Map();
  for (const c of cand.configs) pool.set(c.path, { format: c.format, name: path.basename(c.path) });
  for (const name of listing) {
    if (pool.size >= MAX_PROBE_FILES) {
      if (sink) (sink.caps || (sink.caps = {})).probeFiles = true;
      break;
    }
    const p = path.join(cand.dir, name);
    const format = formatOf(name);
    if (format && isFile(p) && !pool.has(p)) pool.set(p, { format, name });
  }
  // Names the extension whitelist rejects are still NAMED when they look config-shaped
  // (coverage: 'format-unknown') — unless a catalog row already declares the file. This
  // pass is UNCAPPED on purpose: naming costs no reads, and the pool cap above only
  // bounds parsing. The per-app sample cap in scanApps bounds what the owner sees.
  for (const name of listing) {
    const p = path.join(cand.dir, name);
    if (pool.has(p) || formatOf(name) || !isFile(p)) continue;
    if (DATA_FILE_EXTS.has(path.extname(name).toLowerCase())) { note(sink, cand, p, 'data-file'); continue; }
    if (isConfigShapedName(name)) note(sink, cand, p, 'format-unknown');
  }
  const declared = new Set(cand.configs.map(c => c.path));
  const envNames = new Set();
  const bindUrls = new Map();
  const fileState = new Map();
  const provKeyIds = [];
  const provUrlIds = [];
  let pairProven = false;
  let slotProven = false; // a key slot + a vendor endpoint, key still empty
  let slotKeySeen = false; // the app exposes a key slot at all
  const sizeCapped = p => { try { return fs.statSync(p).size > MAX_FILE_BYTES; } catch { return false; } };
  for (const [p, meta] of pool) {
    if (!declared.has(p)) {
      note(sink, cand, p, sizeCapped(p) ? 'size-cap' : 'not-declared-sibling');
      continue;
    }
    if (meta.format === 'enc-chromium') continue;
    const text = readBounded(p, cand.deepFiles);
    if (text === null) {
      note(sink, cand, p, sizeCapped(p) ? 'size-cap' : 'read-failed');
      continue;
    }
    const seen = writeProof(meta.format, text);
    fileState.set(p, seen.parseOk && isProviderConfig(p) ? 'ok' : 'bad');
    const s = seen.pairSample;
    // the env stem join (FOO_API_KEY + FOO_BASE_URL) is structural proof; json/toml pairs must name an AI vendor.
    const structural = meta.format === 'env';
    if (seen.pair && s && (structural || REF_PATTERN.test(String(s.value)) || vendorishKey(s.name, s.value) || vendorHostUrl(s.url))) {
      pairProven = true;
    }
      // slot evidence (owner goal 2026-12-02): the file has a key slot and a destination slot and names a
      // curated vendor host. proves what a fresh install takes, never makes the row actionable.
      if (seen.slots && seen.slots.key) slotKeySeen = true;
      if (!slotProven && !pairProven && meta.format !== 'yaml' && seen.slots && seen.slots.key && seen.slots.url
      && vendorHostUrlIn(text)) slotProven = true;
    for (const n of seen.envKeys || []) envNames.add(n);
    for (const pk of seen.provKeys || []) if (pk && pk.id) provKeyIds.push(pk);
    for (const pu of seen.provUrls || []) if (pu && pu.id && pu.url) provUrlIds.push(pu);
    for (const b of seen.binds || []) {
      if (!b || !b.baseUrl) continue;
      const set = bindUrls.get(b.envName) || new Set();
      set.add(b.baseUrl);
      bindUrls.set(b.envName, set);
    }
  }
  if (!pairProven) {
    for (const [name, set] of bindUrls) {
      if (set.size === 1 && envNames.has(name)) { pairProven = true; break; }
    }
  }
  // cross-file provider-id bridge (StepCode 2026-12-03): the same provider id in a different json file,
  // with AI markers. exact id required, a SaaS endpoint never bridges.
  if (!pairProven) {
    outer: for (const kf of provKeyIds) {
      for (const uf of provUrlIds) {
        if (uf.id === kf.id && uf.ai) { pairProven = true; break outer; }
      }
    }
  }
  const entry = cand.entry;
  // insert shapes: env+yaml together, json or toml. an ABSENT declared config is creatable (design decision
  // 2026-11-27: write the file instead of asking the owner to open the app). unreadable is not insertable.
  const byRel = new Map(cand.configs.map(c => [c.rel, c.path]));
  const dCfgs = (entry ? (entry.configs || []) : []).map(c => ({
    ...c,
    path: byRel.get(c.rel) || path.join(cand.root, ...String(c.rel).split('/')),
  }));
  const usable = (fmt) => dCfgs.some(c => {
    if (c.format !== fmt || !isProviderConfig(c.path)) return false;
    const st = fileState.get(c.path) || (isFile(c.path) ? 'bad' : 'missing');
    return st === 'ok' || st === 'missing';
  });
  // account-token hard wall (owner goal 2026-12-02): a sign-in token and no key slot means the account
  // owns its auth, so a missing config is not proof of a write the app would use. found, never promised.
  const accountToken = selected || pairProven || slotKeySeen ? null : signInTokenStore(cand.dir);
  const insertable = !accountToken && !!entry && entry.write === 'supported'
    && ((usable('env') && usable('yaml')) || usable('json') || usable('toml'));
  return {
    catalog: entry ? entry.provenance : false,
    pairProven,
    insertable,
    installed: !!entry,
    slotProven,
    accountToken: !!accountToken,
    configMissing: !!entry && !cand.configs.length,
  };
}

// ---- candidate enumeration --------------------------------------------------------------

function* sweepDirs(root) {
  const out = [];
  const seen = new Set();
  const push = (rel) => {
    const dir = path.join(root, ...rel.split('/'));
    if (seen.has(dir) || !isDir(dir)) return;
    seen.add(dir);
    out.push(dir);
  };
  for (const name of readdirSafe(root)) {
    if (!name.startsWith('.') || SKIP_DIRS.has(name)) continue;
    yield;
    push(name);
  }
  for (const container of CONTAINERS) {
    for (const name of readdirSafe(path.join(root, ...container.split('/')))) {
      if (SKIP_DIRS.has(name)) continue;
      yield;
      push(`${container}/${name}`);
    }
  }
  out.sort();
  return out.slice(0, MAX_CANDIDATES);
}

// Do not run binaries or walk the disk. Check only known install locations and launchers.
function hasLauncher(root, entry, homes) {
  const names = new Set([entry.id, entry.name, ...(entry.bins || [])]);
  if (entry.id === 'claude-desktop') names.add('Claude');
  const dirs = [...homes, path.join(root, '.local', 'bin'), path.join(root, 'AppData', 'Roaming', 'npm'),
    path.join(root, '.bun', 'bin'), path.join(root, 'scoop', 'shims')];
  for (const name of names) {
    dirs.push(path.join(root, 'AppData', 'Local', 'Programs', name), path.join(root, 'AppData', 'Local', name));
    if (process.env.ProgramFiles && path.basename(path.dirname(root)).toLowerCase() === 'users') {
      dirs.push(path.join(process.env.ProgramFiles, name));
    }
  }
  const launchers = new Set([...names].flatMap(name => ['.exe', '.cmd', ''].map(ext => (name + ext).toLowerCase())));
  return dirs.some(dir => readdirSafe(dir).some(file => launchers.has(file.toLowerCase()) && isFile(path.join(dir, file))));
}

function* catalogCandidates(root, seen) {
  const out = [];
  for (const entry of AGENT_CATALOG) {
    yield;
    const homePaths = entry.homes
      .filter(h => !h.os || h.os === PLATFORM_TAG[process.platform])
      .map(h => path.join(root, ...h.rel.split('/')));
    const configs = entry.configs.flatMap((c) => {
      const parts = String(c.rel).split('/');
      const star = parts.indexOf('*');
      if (star === -1) {
        const p = path.join(root, ...parts);
        return isFile(p) ? [{ rel: c.rel, format: c.format, path: p }] : [];
      }
      const base = path.join(root, ...parts.slice(0, star));
      return readdirSafe(base).map((name) => {
        const rel = parts.map((x) => (x === '*' ? name : x)).join('/');
        return { rel, format: c.format, path: path.join(root, ...rel.split('/')) };
      }).filter((cc) => isFile(cc.path));
    });
    const registrations = (entry.serviceFiles || []).map(rel => path.join(root, rel)).filter(isFile);
    if (!registrations.length && entry.provenance === 'trusted' && entry.savedCredentials) {
      const saved = path.join(root, entry.savedCredentials);
      if (isFile(saved)) registrations.push(saved);
    }
    const existingHome = homePaths.find(isDir) || (registrations.length ? path.dirname(registrations[0]) : null);
    if (!existingHome && !configs.length) continue;
    // MCP settings and leftover desktop folders alone cannot prove an installation.
    const accountStore = !configs.length && existingHome && TOKEN_STORE_NAMES.some(n => isFile(path.join(existingHome, n)));
    if ((entry.accountOnly || (!configs.length && !accountStore && !registrations.length)) && !hasLauncher(root, entry, homePaths)) {
      // The generic sweep must not re-add this catalogue home under an ext- id.
      for (const home of homePaths) seen.add(path.resolve(home));
      continue;
    }
    out.push({ dir: existingHome || path.dirname(configs[0].path), entry, configs, root, registrations });
  }
  return out;
}

function hasQuickHint(cand) {
  if (cand.entry || cand.configs.length) return true;
  return readdirSafe(cand.dir).some(n => !!formatOf(n) && isFile(path.join(cand.dir, n)));
}

function project(root, cand, record) {
  const entry = cand.entry;
  return {
    root,
    dir: cand.dir,
    id: entry ? entry.id : 'ext-' + slugOf(path.basename(cand.dir)),
    name: entry ? entry.name : titleOf(path.basename(cand.dir)),
    entry,
    configs: cand.configs,
    deepFiles: cand.deepFiles, registrations: cand.registrations,
    record,
    origin: cand.origin || 'sweep',
    baseId: cand.baseId || null,
    icon: entry ? entry.icon : null,
    pickable: entry ? entry.pickable : true,
    multiProvider: entry ? entry.multiProvider : false,
    resolvable: entry ? entry.resolvable : record.state === 'actionable',
    bins: entry ? (entry.bins || []) : [],
  };
}

// D8 stage 4 (owner plan 2026-12-11): a manifest entry names a catalog app and one relative
// dir. It only supplies candidates; the normal filters decide what becomes a row.
function manifestCandidate(entry, root) {
  const app = entry && typeof entry.app === 'string' ? entry.app : '';
  const rel = entry && typeof entry.path === 'string' ? entry.path : '';
  const cat = AGENT_CATALOG.find(e => e.id === app) || null;
  if (!cat || !rel) return null;
  return {
    dir: path.join(root, ...rel.split('/')),
    id: cat.id,
    app: cat.id,
    name: cat.name,
    provenance: cat.provenance,
    write: cat.write,
    pickable: cat.pickable,
    multiProvider: cat.multiProvider,
    resolvable: cat.resolvable,
    icon: cat.icon,
    bins: cat.bins || [],
    origin: 'manifest',
    manifestPath: rel,
  };
}

function realKey(p) {
  return realOf(p) || path.resolve(p);
}

// Positive manifest outcomes are a separate projection (owner plan 2026-12-11), never a
// skipped/caps entry. Refusals still go to the coverage sink with their own reason.
function noteManifest(sink, row, dir, action) {
  const m = sink && sink.manifest;
  if (!m || typeof m !== 'object') return;
  (m.actions || (m.actions = [])).push({ app: row.app || row.id || null, path: row.manifestPath || null, dir, action });
}

function discoverApps(roots, opts) {
  const work = discoverAppsSteps(roots, opts);
  let step;
  do { step = work.next(); } while (!step.done);
  return step.value;
}

function* discoverAppsSteps(roots, opts = {}) {
  const rows = [];
  const enrolledDirs = new Set((opts.extraEntries || []).filter(row => typeof row?.dir === 'string')
    .map(row => realKey(row.dir)));
  const scopedDirs = new Set((opts.scopedEntries || opts.extraEntries || [])
    .filter(row => row?.overrideLayout && typeof row.dir === 'string').map(row => realKey(row.dir)));
  const evaluatedDirs = [];
  const evaluatedPerRoot = [];
  for (const root of roots) {
    const seen = new Set();
    const cands = [];
    for (const cand of (yield* catalogCandidates(root, seen))) {
      seen.add(path.resolve(cand.dir));
      if (scopedDirs.size && scopedDirs.has(realKey(cand.dir))) continue;
      const configs = scopedDirs.size ? cand.configs.filter(c => !scopedDirs.has(realKey(path.dirname(c.path)))) : cand.configs;
      cands.push({ ...cand, configs, origin: 'catalog' });
    }
    const swept = yield* sweepDirs(root);
    if (swept.length >= MAX_CANDIDATES && opts.sink) (opts.sink.caps || (opts.sink.caps = {})).candidates = true;
    for (const dir of swept) {
      yield;
      const key = path.resolve(dir);
      if (seen.has(key)) continue;
      seen.add(key);
      if (scopedDirs.size && scopedDirs.has(realKey(dir))) continue;
      if (enrolledDirs.size && enrolledDirs.has(realKey(dir))) continue;
      cands.push({ dir, entry: null, configs: probeConfigFiles(dir, opts.sink), root: dir, origin: 'sweep' });
    }
    // F4: junctions never widen the scan (read-side scope, see realWithin). the guard runs
    // AFTER the cheap hint check and reuses one realpath for the root — realpathSync is
    // expensive on Windows and the guard must not slow every scan by seconds.
    const rootReal = realOf(root);
    let evaluated = 0;
    for (const cand of cands.slice(0, MAX_CANDIDATES)) {
      yield;
      evaluatedDirs.push(path.resolve(cand.dir));
      evaluated++;
      // P1b: a candidate the scan never formed an opinion about is named too, so 'found nothing'
      // and 'never looked' stop looking identical.
      if (!hasQuickHint(cand)) { note(opts.sink, cand, cand.dir, 'no-config-hint'); continue; }
      if (!realWithin(cand.dir, rootReal)) { note(opts.sink, cand, cand.dir, 'outside-root'); continue; }
      if (!cand.entry) {
        // Names can suggest setup. Only an approved directory can prove capability.
        const name = path.basename(cand.dir).replace(/^\./, '');
        const hint = /(?:^|[._-])(?:agents?|llm|chatbot|copilot)(?:$|[._-])/i.test(name)
          || cand.configs.some(c => /^(?:agents?|providers?|model_providers|llm)[._-]/i.test(c.rel))
          || (/code$/i.test(name) && isFile(path.join(cand.dir, name + '.exe')));
        if (hint && cand.configs.length) {
          const record = { ...scoreCandidate(cand.dir, { installed: true }), confidence: 'unverified' };
          rows.push({ ...project(root, cand, record), configs: [], pickable: false, needsApproval: true });
        } else {
          note(opts.sink, cand, cand.dir, 'verdict-drop');
          for (const name of readdirSafe(cand.dir)) {
            if (!formatOf(name) && isConfigShapedName(name)) note(opts.sink, cand, path.join(cand.dir, name), 'format-unknown');
          }
        }
        continue;
      }
      cand.deepFiles = cand.entry ? opts.deepFiles?.get(cand.entry.id) : null;
      const record = scoreCandidate(cand.dir, collectEvidence(cand, opts.writeProof, opts.sink));
      if (record) rows.push(project(root, cand, record));
      else note(opts.sink, cand, cand.dir, 'verdict-drop');
    }
    evaluatedPerRoot.push(evaluated);
  }
  // extra rows ride one door: owner-apps.json rows (origin stays 'sweep') and the manifest's validated
  // candidates (origin 'manifest'). an existing dir becomes a candidate whose configs come from the
  // probe, installed:true because the owner said so. G1 still decides actionable, so a wrong dir is a
  // detected row with nothing to tick.
  const rowDirs = new Set(rows.map(r => path.resolve(r.dir)));
  const takenIds = new Set(AGENT_CATALOG.map(e => e.id));
  const manifestRows = (opts.extraEntries || []).filter(r => r && r.origin === 'manifest');
  // The real-path union is computed only when a manifest entry exists. The generic sweep keeps
  // its cheap resolved-path dedup, so an ordinary scan pays nothing for this feature.
  const realRows = manifestRows.length ? new Map(rows.map(r => [realKey(r.dir), r])) : null;
  const realCandidates = manifestRows.length ? new Set(evaluatedDirs.map(realKey)) : null;
  const rootReal = roots.length ? realOf(roots[0]) : null;
  // The manifest rides the first root (the owner profile), so its additions spend that root's
  // remaining candidate budget, not a fresh one.
  let budget = Math.max(0, MAX_CANDIDATES - Math.min(evaluatedPerRoot[0] || 0, MAX_CANDIDATES));
  for (const row of opts.extraEntries || []) {
    yield;
    if (!row || typeof row.dir !== 'string' || typeof row.id !== 'string') continue;
    const dir = path.resolve(row.dir);
    const isManifest = row.origin === 'manifest';
    if (!isDir(dir)) {
      if (isManifest) noteManifest(opts.sink, row, dir, 'missing');
      continue;
    }
    const key = isManifest ? realKey(dir) : path.resolve(dir);
    if (isManifest) {
      const existing = realRows.get(key);
      // The manifest named an already covered path: one row, and the manifest owns its origin.
      if (existing) { existing.origin = 'manifest'; noteManifest(opts.sink, row, dir, 'deduped'); continue; }
      if (realCandidates.has(key)) { noteManifest(opts.sink, row, dir, 'deduped'); continue; }
      if (!realWithin(dir, rootReal)) {
        note(opts.sink, { entry: { id: row.id }, dir, root: dir }, dir, 'outside-root');
        noteManifest(opts.sink, row, dir, 'outside-root');
        continue;
      }
      if (budget <= 0) {
        if (opts.sink) (opts.sink.caps || (opts.sink.caps = {})).candidates = true;
        noteManifest(opts.sink, row, dir, 'candidate-cap');
        continue;
      }
      budget--;
    } else if (rowDirs.has(dir)) {
      continue;
    } else {
      rowDirs.add(dir);
    }
    // Deterministic id uniqueness for owner-declared rows. A manifest entry keeps the catalog
    // identity: the scan merges same-id rows into one app.
    let id = row.id;
    if (!isManifest && !row.linked) {
      for (let n = 2; takenIds.has(id) && n <= 65; n++) id = `${row.id}-${n}`;
      takenIds.add(id);
    }
    if (!/^[a-z0-9-]{1,64}$/.test(id)) continue;
    const selected = row.origin !== 'manifest' && row.overrideLayout;
    const candidates = selected ? [...new Set([selected.keyFile, selected.endpointFile])].flatMap(name => {
      const file = exactConfigFile(dir, name);
      return file ? [{ rel: name, format: formatOf(name), path: file }] : [];
    }) : probeConfigFiles(dir, opts.sink);
    const probed = candidates.map(c => ({
      rel: path.relative(dir, c.path).split(path.sep).join('/') || c.rel,
      format: c.format,
      path: c.path,
    }));
    const { origin, manifestPath, ...fields } = row;
    const entry = { ...fields, id, configs: probed.map(c => ({ rel: c.rel, format: c.format })) };
    const cand = { dir, entry, configs: probed, root: dir, origin: origin || 'sweep', baseId: isManifest ? row.id : null,
      deepFiles: opts.deepFiles?.get(id) };
    const record = scoreCandidate(dir, collectEvidence(cand, opts.writeProof, opts.sink));
    if (record) {
      const projected = project(dir, cand, record);
      rows.push(projected);
      rowDirs.add(dir);
      if (realRows) realRows.set(key, projected);
      if (isManifest) noteManifest(opts.sink, row, dir, 'candidate');
    } else if (isManifest) {
      noteManifest(opts.sink, row, dir, 'dropped');
    }
  }
  return rows;
}

module.exports = { scoreCandidate, discoverApps, discoverAppsSteps, manifestCandidate, isProviderConfig, isConfigShapedName, collectEvidence, probeConfigFiles, approvedDeepFile, readApprovedDeepFile, exactConfigFile, sourceMayExist, fileStamp, MAX_FILE_BYTES };
