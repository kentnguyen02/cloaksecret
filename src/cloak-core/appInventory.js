'use strict';

// AI tool inventory (P3, owner spec 2026-11-05/06): scan installed AI tools, find the keys in
// their configs, report per app. public output carries masks and hashes, never a value or a
// full reference; raw values exist only for the admin cloak-all flow.
// scan targets are the machine's own user profiles, never a caller-supplied path.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { emitHistoryEvent } = require('./history');
const { dpapiUnwrap, encryptValue, decryptValue } = require('./store');
const { REF_PATTERN } = require('./reference');
const { classOf } = require('./classify');
const { isKeyShaped, providerFromUrl } = require('./keyShape');
const { discoverAppsSteps, manifestCandidate, approvedDeepFile, readApprovedDeepFile, exactConfigFile, sourceMayExist, fileStamp, MAX_FILE_BYTES } = require('./agentDiscovery');
const { withConfigLock, beforePublish, managing } = require('./integrationPlan');
const { writeProviderMap, MAP_FILENAME } = require('./providerMap');
const { SURFACE_FILENAME, readSurfaceManifest } = require('./surfaceManifest');
const { matchStructure, serviceBlocked } = require('./structureMatch');
const { consumerProtocol, hermesProtocol, CLOAK_PROTOCOLS } = require('./endpointProtocol');
const { endpointsFromCatalogue } = require('./builtinEndpoints');
const { AGENT_CATALOG } = require('./agentCatalog');

// ---- encrypted backups (a real key lives in the vault, the composer memory and the proxy
// process, never as plaintext on disk) ------------------------------------------------------
// every rewrite writes the exact original bytes to .cloakbak-<ts>, wrapped, never a readable copy.
// CLOAKBAK2: AES-256-GCM under the vault master key, config path as AAD. CLOAKBAK1: DPAPI, legacy.
const CLOAKBAK_MARKER = 'CLOAKBAK1:';
const CLOAKBAK2_MARKER = 'CLOAKBAK2:';
let backupKeyProvider = null;
function setBackupKeyProvider(fn) {
  backupKeyProvider = typeof fn === 'function' ? fn : null;
}
function backupKey() {
  let key = null;
  try { key = backupKeyProvider ? backupKeyProvider() : null; } catch { key = null; }
  return key && key.length === 32 ? key : null; // aes-256 key material only
}
function wrapBackup(original, filePath) {
  const key = backupKey();
  if (!key) throw new Error('backup-key-unavailable'); // fail closed: refuse the rewrite
  const rec = encryptValue(key, original, filePath || null);
  return CLOAKBAK2_MARKER + Buffer.from(JSON.stringify(rec), 'utf8').toString('base64');
}
function unwrapBackup(content, filePath) {
  if (typeof content !== 'string') return content;
  if (content.startsWith(CLOAKBAK2_MARKER)) {
    const key = backupKey();
    if (!key) throw new Error('backup-key-unavailable');
    const rec = JSON.parse(Buffer.from(content.slice(CLOAKBAK2_MARKER.length), 'base64').toString('utf8'));
    return decryptValue(key, rec, filePath || null);
  }
  if (content.startsWith(CLOAKBAK_MARKER)) {
    return dpapiUnwrap(Buffer.from(content.slice(CLOAKBAK_MARKER.length), 'base64')).toString('utf8');
  }
  // legacy plaintext backup (pre-2026-11-07), readable for rollback only.
  return content;
}

// size gate comes from agentDiscovery, one constant for both readers (P4).
// account-token field names: access/refresh/id tokens are account session
// material, never swappable keys. mirrors agentDiscovery's OAUTH_NAME_RE, keep the two in agreement.
const OAUTH_FIELD_RE = /^(access|refresh|id)[_-]?token$|^(access|refresh|id)token$|^(claudeAiOauth|oauth|tokens|session[_-]?token|expiry[a-z_]*)$/i;
const MAX_PROFILES = 10;
const MAX_DEPTH = 8;

function sameUrlTarget(a, b) {
  try {
    const ua = new URL(a);
    const ub = new URL(b);
    if (ua.host.toLowerCase() !== ub.host.toLowerCase()) return false;
    const pa = ua.pathname.replace(/\/+$/, '');
    const pb = ub.pathname.replace(/\/+$/, '');
    return pa === pb;
  } catch { return false; }
}

// Rejoin saved source hints to the same profile's Vault bindings. An empty live scan supersedes older bindings.
function savedServiceSlots(app, source, vault, rows) {
  const { integrationPlan } = require('./integrationPlan');
  if (rows?.length === 0) return [];
  const bindings = new Map();
  for (const rec of vault.referenceToRecord.values()) {
    const b = rec.bindingId && rec.bindings[0];
    if (b && b.appId === app.id && b.context === 'service:' + b.providerId) bindings.set(b.id, rec);
  }
  const slots = [];
  for (const hint of rows ?? [...bindings].map(([slot, rec]) => ({
    slot, integration: rec.bindings[0].providerId, kind: 'ref',
  }))) {
    const config = { ...source.serviceConfig, format: 'service', context: 'service:' + hint.integration };
    if (integrationPlan(app, config).bindingId !== hint.slot) continue;
    const record = bindings.get(hint.slot);
    if (hint.kind === 'ref' && !record) continue;
    slots.push({ integration: hint.integration, mask: hint.kind === 'ref' ? record.reference : MASK_BULLETS,
      routes: [], hint, config });
  }
  return slots;
}

function serviceKeyRows(view, secret, app, source, vault, proxyUrl) {
  const { maskKeyShapes } = require('./detector');
  return view.slots.map(slot => {
    const providers = (view.providerDetails || []).filter(p => p.integration === slot.integration);
    const routes = slot.routes.filter(route => route.integration === slot.integration);
    const integration = maskKeyShapes(slot.integration).slice(0, 160);
    const row = {
      keyId: keyIdOf(JSON.stringify(['service', app.id, slot.integration]), secret), integration,
      source: 'service', mask: slot.mask || MASK_BULLETS, provenance: 'Local service · Active key',
      providerName: providers.length === 1 && providers[0].name
        ? maskKeyShapes(providers[0].name).slice(0, 160) : integration,
      routeCount: routes.length,
      hosts: [...new Set(routes.map(r => r.host).filter(Boolean))].slice(0, 3).map(host => maskKeyShapes(host).slice(0, 160)),
    };
    const ref = REF_PATTERN.test(slot.mask) ? slot.mask : null;
    const record = ref && vault.referenceToRecord.get(ref);
    const saved = record || vault.byValueId?.get(slot.valueId);
    const paired = saved && vault.upstreamByReference?.get(saved.reference);
    const urls = new Set(routes.map(r => r.baseUrl).filter(Boolean));
    if (slot.hint?.baseUrl) urls.add(slot.hint.baseUrl);
    const proxied = [...urls].some(url => isProxyUrl(url, proxyUrl));
    const expected = paired?.baseUrl && URL.canParse(paired.baseUrl) && proxyUrl
      ? proxyUrl + new URL(paired.baseUrl).pathname : null;
    if (slot.hint && !urls.size && expected) urls.add(expected);
    row.kind = ref ? 'ref' : 'raw';
    row.status = !ref ? (proxied ? 'mismatch-raw-proxy' : 'raw')
      : !record ? 'stale ref' : expected && urls.size === 1 && urls.has(expected) ? 'cloaked' : 'mismatch-ref-url';
    if (ref) row.reference = ref;
    if (record) row.credentialId = record.id;
    if (record?.disconnected) row.disconnected = true;
    row.capabilities = { reveal: !!record, copyReference: !!record, write: false, restore: false };
    if (slot.hint) {
      const { name, builtinId, disconnected } = slot.hint;
      Object.assign(row, slot.config, { providerId: integration, providerName: name || integration,
        builtinId, baseUrl: [...urls][0],
        refUrl: expected, bindingId: record?.bindingId, origin: record?.origin });
      if (disconnected) row.disconnected = true;
      row.keyId = keyIdOf(JSON.stringify([row.keyId, row.file, row.mask]), secret);
      return row;
    }
    row.readOnly = !row.capabilities.write;
    const provider = providers.length === 1 && providers[0];
    if (provider && provider.id === slot.integration && urls.size === 1 &&
        urls.has(source.serviceCatalogue?.get(provider.id))) row.builtinId = integration;
    for (const cfg of app.configs) for (const key of cfg.keys) {
      if (key.root !== source.registrations[0].root || key.context !== slot.integration + '.key' ||
          key.file !== source.serviceAuthFile) continue;
      key.serviceDuplicate = !!slot.valueId && key.keyId === slot.valueId && key.kind === row.kind;
      if (key.serviceDuplicate) {
        key.overrideReason = 'service-read-only';
        row.provenance += ' · Also in ' + key.rel;
      }
      else key.provenance += ' · Separate file credential';
    }
    const layout = app.providerLayout;
    const auth = provider?.auth;
    const oneKey = auth?.key?.active === 1 && !auth.key.inactive &&
      !auth.oauth.active && !auth.oauth.inactive && !auth.external.active && !auth.external.inactive;
    const singleRoute = urls.size === 1 && routes.length && routes.every(r =>
      r.provider === slot.integration && r.protocol === routes[0].protocol) &&
      view.routes?.filter(r => r.integration === slot.integration).length === routes.length;
    const conflict = app.configs.some(c => c.keys.some(k => k.serviceDuplicate && k.context === slot.integration + '.key'));
    const limit = serviceBlocked(view, slot.integration) ? 'Incomplete provider data'
      : !provider ? 'Shared provider integration'
      : !oneKey ? 'Multiple credentials or sign-in methods'
      : conflict ? 'The same key also exists in a configuration file'
      : !routes.length ? 'No supported model endpoint'
      : !singleRoute ? 'Conflicting model routes'
      : !layout?.desktop || layout.error ? 'Configuration layout could not be verified'
      : app.needsApproval || app.accountOnly ? 'Configuration access unavailable' : null;
    if (!limit && slot.valueId &&
        provider.id === slot.integration && !provider.canonical && /^[a-z0-9][a-z0-9_-]*$/i.test(provider.id) &&
        !['constructor','prototype'].includes(provider.id) && !layout.providers.has(provider.id) &&
        (row.status === 'raw' && routes[0].baseUrl.startsWith('https://') ||
         (record?.bindingId && expected) || (proxied && !ref && expected && saved?.bindings?.length))) {
      Object.assign(row, { file: layout.file, root: layout.registration.root, context: 'service:' + provider.id,
        format: 'service', providerId: provider.id, declaredProtocol: routes[0].protocol, apiProtocol: routes[0].protocol,
        baseUrl: routes[0].baseUrl, refUrl: expected, bindingId: record?.bindingId, origin: record?.origin });
      Object.defineProperty(row, 'slot', { value: slot });
      const { integrationPlan, matchesBinding } = require('./integrationPlan');
      const slotId = integrationPlan(app, row, saved?.id, row.baseUrl).bindingId;
      const existing = saved?.bindings?.find(b => b.id === slotId);
      if (ref ? matchesBinding(app, row, record) : !proxied || (existing && !existing.disconnected)) {
        row.readOnly = false;
        row.capabilities.write = true;
        row.capabilities.restore = !!ref && row.origin === 'consumer';
        row.cloakEligibility = { ready: !ref };
        row.keyId = keyIdOf(JSON.stringify([row.keyId, row.file, slot.id, slot.valueId, row.baseUrl]), secret);
      }
    }
    if (row.readOnly) row.managementReason = limit || 'Cannot verify the provider slot or restore path';
    Object.defineProperty(row, 'routes', { value: routes });
    return row;
  });
}

function keyIdOf(value, secret = null) {
  // M2 (audit 2026-11-12): HMAC under a per-boot secret, not a plain sha256 of the value. a bare hash
  // was an offline confirmation oracle for anyone with the scan output.
  if (secret) {
    return crypto.createHmac('sha256', secret).update(String(value), 'utf8').digest('hex').slice(0, 12);
  }
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 12);
}

// exact-origin compare: a vendor URL never matches by accident, a stale proxy port still does (drift).
function isProxyUrl(candidate, proxyUrl) {
  if (!proxyUrl || typeof candidate !== 'string' || !candidate) return false;
  const c = candidate.replace(/\/+$/, '');
  return c === proxyUrl || c.startsWith(proxyUrl + '/');
}

const MASK_BULLETS = '\u2022\u2022\u2022\u2022\u2022\u2022';

// A09 / 4.4 (OWASP re-grade 2026-11-29): two leading chars and a constant bullet run. the old
// first-4 plus exact length let a reader tell two keys of one vendor apart.
function maskOf(value) {
  const v = String(value === undefined || value === null ? '' : value);
  // a CLOAK_REF is a pointer, show it exactly as written in the app's config,
  // never masked or restyled. raw values keep the two-character mask (4.4).
  if (v.startsWith('CLOAK_REF_')) return v;
  return v.length <= 6 ? MASK_BULLETS : `${v.slice(0, 2)}${MASK_BULLETS}`;
}

// ---- write durability, backup retention, write scope (audit 2026-11-28 F04-1/3/4) ----

// backups kept per config (F04-4): the newest few plus the OLDEST, which is the config as it was
// before any cloak touched it. the middle generations are what gets dropped (pruneBackups).
const KEEP_BACKUPS = 5;

// write and FLUSH (F04-3): writeFileSync alone leaves the bytes in the page cache, so a power cut
// before the rename can leave a truncated config the app then opens.
function writeDurableSync(file, data) {
  const fd = fs.openSync(file, 'w', 0o600);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function fsyncDir(dir) {
  let fd;
  try {
    fd = fs.openSync(dir, 'r');
    fs.fsyncSync(fd);
  } catch { /* best effort */ } finally {
    try { fs.closeSync(fd); } catch { /* never opened */ }
  }
}

function backupsOf(file) {
  const dir = path.dirname(file);
  const base = path.basename(file);
  try {
    return fs.readdirSync(dir)
      .filter(f => f.startsWith(base + '.cloakbak-'))
      .map(f => ({ p: path.join(dir, f), t: fs.statSync(path.join(dir, f)).mtimeMs }))
      .sort((a, b) => b.t - a.t)
      .map(b => b.p);
  } catch { return []; }
}

// keep the newest KEEP_BACKUPS-1, the one just made, and the OLDEST backup; prune the middle (F04-4).
// a plain newest-five cap ages out the pre-cloak baseline on exactly the configs that need it.
function pruneBackups(file, keepPath) {
  try {
    const all = backupsOf(file); // newest first
    if (all.length <= KEEP_BACKUPS) return;
    const keep = all.slice(0, KEEP_BACKUPS - 1);
    keep.push(all[all.length - 1]); // the baseline: the oldest generation on disk
    if (keepPath && !keep.includes(keepPath)) keep.push(keepPath);
    for (const p of all) {
      if (keep.includes(p)) continue;
      try { fs.unlinkSync(p); } catch { /* already gone */ }
    }
  } catch { /* retention is best effort */ }
}

// encrypted pre-write backup beside the file. null (not a failure) when no backup key is wired.
function takeBackup(file, text) {
  try {
    const bak = `${file}.cloakbak-${Date.now()}-${require('node:crypto').randomUUID()}`;
    fs.writeFileSync(bak, wrapBackup(text, file), { flag: 'wx', mode: 0o600, flush: true });
    return bak;
  } catch { return null; }
}

function realOrNull(p) {
  try {
    return (typeof fs.realpathSync.native === 'function' ? fs.realpathSync.native : fs.realpathSync)(p);
  } catch { return null; }
}

function withinRoot(realTarget, root) {
  const realRoot = realOrNull(root);
  if (!realRoot) return false;
  const norm = (s) => (process.platform === 'win32' ? s.toLowerCase() : s);
  const target = norm(realTarget);
  const base = norm(realRoot).replace(/[\\/]+$/, '');
  return target === base || target.startsWith(base + path.sep);
}

let defaultScopeRoots = null;
// allowed write scopes: the caller's own scan root, else every root this process may scan plus tmpdir.
function scopeRootsOf(opts) {
  if (opts && typeof opts.scopeRoot === 'string' && opts.scopeRoot) return [opts.scopeRoot];
  if (!defaultScopeRoots) defaultScopeRoots = [...profileRoots(), os.tmpdir()];
  return defaultScopeRoots;
}

// true when the REAL target of a write sits outside every allowed scope (F04-1). a junction or symlink
// under a scanned root redirects read, backup and rename elsewhere. a hop above the root cancels out,
// any hop below it is a refusal. an unresolvable target uses its parent's real path.
function escapesScope(file, opts) {
  const parentReal = realOrNull(file) || (() => {
    const dir = realOrNull(path.dirname(file));
    return dir ? path.join(dir, path.basename(file)) : null;
  })();
  if (!parentReal) return false;
  return !scopeRootsOf(opts).some(root => withinRoot(parentReal, root));
}

// candidate roots: every C:\Users\<name> (bounded) plus the current home. never derive the users dir
// from os.homedir() on windows: the service runs as SYSTEM, whose home is systemprofile.
function profileRoots(homedir = os.homedir(), opts = {}) {
  const roots = new Set();
  if (process.platform === 'win32') {
    const usersDir = opts.usersDir || path.join(process.env.SystemDrive || 'C:', 'Users');
    try {
      for (const name of fs.readdirSync(usersDir)) {
        if (['Public', 'Default', 'Default User', 'All Users'].includes(name)) continue;
        // F6 (external scan audit 2026-12-04): TEMP junk profiles (this box: six
        // "TEMP.Font Driver Host.00*" dirs) spent scan-root slots in readdir order, so a
        // real profile past the cap was skipped. they are never real users.
        if (/^temp([.\-_ ]|$)/i.test(name)) continue;
        const full = path.join(usersDir, name);
        try { if (fs.statSync(full).isDirectory()) roots.add(full); } catch { /* unreadable */ }
        if (roots.size >= MAX_PROFILES) break;
      }
    } catch { /* users dir unreadable: home-only fallback */ }
  }
  if (!roots.size) roots.add(path.resolve(homedir));
  return [...roots];
}

// owner profile roots (S3, audit 2026-11-06): the default scan target is the OWNER's profile only. the old
// sweep disclosed other users' key metadata and let SYSTEM rewrite their configs. opts.ownerProfile wins
// when it is an existing dir, else the current home (systemprofile for SYSTEM: fewer, never more).
function ownerProfileRoots(homedir = os.homedir(), opts = {}) {
  if (opts.ownerProfile) {
    const p = path.resolve(opts.ownerProfile);
    try { if (fs.statSync(p).isDirectory()) return [p]; } catch { /* fall through to home */ }
  }
  return [path.resolve(homedir)];
}

function classifyValue(value, vaultView) {
  if (REF_PATTERN.test(value)) {
    const rec = vaultView.referenceToRecord.get(value);
    return { kind: 'ref', status: rec ? 'cloaked' : 'stale ref', reference: rec ? rec.reference : value, credentialId: rec ? rec.id : null };
  }
  // credentialId is the CREDENTIAL id in both branches (bug fix 2026-11-07): the raw branch used to
  // carry the reference, so the cloak-all reuse lookup always missed and re-vaulted duplicates.
  const ref = vaultView.valuesToReference.get(value) || null;
  const rec = ref ? vaultView.referenceToRecord.get(ref) : null;
  return { kind: 'raw', status: ref ? 'raw copy' : 'raw', credentialId: rec ? rec.id : null, reference: ref };
}

// ---- format extractors: return [{ value, context, provenance, baseUrl? }] -------------

function extractEnv(text) {
  const out = [];
  const urlVars = [];      // ACTIVE URL overrides: { name, val, line, weak: false }
  const weakUrlVars = [];  // COMMENTED-OUT URL overrides, still document the real vendor URL
  const keyVars = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, idx) => {
    const m = /^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(.*?)[ \t]*$/.exec(line);
    if (m) {
      // An inline comment is not part of the value (F04-5, audit 2026-11-28): vaulted with the key it
      // made the probe send `Bearer sk-... # note`, take a 401, and skip the key forever.
      let val = m[2].trim();
      if (/^["'].*["']$/.test(val)) val = val.slice(1, -1);
      else val = val.replace(/\s+#.*$/, '').replace(/^["']|["']$/g, '');
      if (val) {
        if (/^https?:\/\//.test(val) && /(_?BASE)?_?URL$/i.test(m[1])) { urlVars.push({ name: m[1], val, line: idx + 1, weak: false }); return; }
        if (!isKeyShaped(val, m[1])) return;
        keyVars.push({ name: m[1], val, line: idx + 1 });
        return;
      }
    }
    // owner evidence 2026-11-14: commented template overrides ("# NOVITA_BASE_URL=...") pair a key with
    // its vendor for display and as a cloak destination. an active override wins, except when it is
    // only the proxy url (WP6, narrowed by debug F1 2026-12-07).
    const c = /^[ \t]*#[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(\S+)[ \t]*$/.exec(line);
    if (c && /^https?:\/\//.test(c[2]) && /(_?BASE)?_?URL$/i.test(c[1])) {
      weakUrlVars.push({ name: c[1], val: c[2], line: idx + 1, weak: true, lineText: line.trim() });
    }
  });
  const stemOfUrl = (name) => name.replace(/(_?BASE)?_?URL$/i, '').replace(/(_?API)$/i, '');
  const stemOfKey = (name) => name.replace(/(_?API)?_?KEY$/i, '').replace(/(_?API)$/i, '');
  for (const kv of keyVars) {
    const stem = stemOfKey(kv.name);
    const active = urlVars.filter(u => stemOfUrl(u.name) === stem);
    const weak = weakUrlVars.filter(u => stemOfUrl(u.name) === stem);
    const cands = active.length ? active : weak;
    const pick = cands.length === 1 ? cands[0] : null;

    const alt = active.length === 1 && weak.length === 1 ? weak[0] : null;
    out.push({
      value: kv.val, context: kv.name, provenance: `line ${kv.line}`,
      baseUrl: pick ? pick.val : null,
      baseUrlWeak: pick ? pick.weak === true : false,
      baseUrlLine: pick && pick.weak ? pick.lineText : null, // the exact commented line, for the cloak re-point
      altWeakUrl: alt ? alt.val : null,
      altWeakLine: alt ? alt.line : null,
    });
  }
  return out;
}

// JSON keys<->URLs pairing, fail closed: every array element (and an object root) is an isolated
// pairing scope, so a block never inherits a neighbour's endpoint. a key pairs with the closest
// shared-prefix URL (/base_?url/ wins ties), or nothing when that bucket holds two distinct URLs.
function extractJson(text, opts = {}) {
  const out = [];
  // an empty config holds no keys; content that fails to parse throws, so the scan reports 'parse-failed'.
  if (!String(text).trim()) return out;
  const doc = JSON.parse(text);
  opts.onDocument?.(doc);
  const SEG = p => String(p).split('.').flatMap(s => s.split(/\[|\]/).filter(Boolean));

  // OAuth BLOCK SHAPE: a block that declares itself OAuth — an
  // oauth-valued auth_method, a type:'oauth', or access/refresh token siblings — is ACCOUNT MATERIAL.
  // The vendor issues and rotates those tokens; no app row may exist for one, and cloaking one would
  // corrupt the app's own session store. A field holding a vault REF stays visible (deliberate pointer).
  const isOauthBlock = (n) => !!n && typeof n === 'object' && !Array.isArray(n) && (
    (typeof n.auth_method === 'string' && /oauth/i.test(n.auth_method)) ||
    (typeof n.type === 'string' && /oauth/i.test(n.type)) ||
    'access_token' in n || 'refresh_token' in n || 'accessToken' in n || 'refreshToken' in n);

  function collect(node, prefix, depth, acc, out, block, ownerId, pendingContainer, mcpCtx) {
    if (depth > MAX_DEPTH || node === null || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      node.forEach((v, i) => scope(v, `${prefix}[${i}]`, depth + 1, out));
      return;
    }
    const oauthBlock = isOauthBlock(node);
    const selfName = (node && typeof node.name === 'string' && node.name.trim())
      ? node.name.trim()
      : null;
    // the block's own credential TYPE (StepCode shape 2026-12-03): { type: "api_key", key: "..." } makes
    // its key field a credential BY STRUCTURE, even with no known prefix and no entropy.
    const nodeType = node && typeof node.type === 'string' ? node.type : null;
    const currentBlock = selfName || block || null;
    for (const [k, v] of Object.entries(node)) {
      if (/^secret[_-]?fingerprint$/i.test(k)) continue;
      const p = prefix ? `${prefix}.${k}` : k;
      if (typeof v === 'string') {
        if (/^https?:\/\//.test(v) && !isKeyShaped(v, k)) acc.urls.push({ key: k, val: v, path: p });
        else if ((isKeyShaped(v, k) || REF_PATTERN.test(v)) && !/base_?url/i.test(k)) {
          if (REF_PATTERN.test(v) || (!oauthBlock && !OAUTH_FIELD_RE.test(k))) {
            acc.keys.push({ value: v, key: k, path: p, block: currentBlock, owner: ownerId, mcp: mcpCtx });
          }
        } else if (!oauthBlock && nodeType && (/^api[-_]?key$/i.test(nodeType) ||
          (opts.opencodeAuth && /^api$/i.test(nodeType) && depth === 1 && k === 'key')) && !/oauth/i.test(nodeType)
          && /key|credential/i.test(k) && !/access|refresh|token|oauth/i.test(k)
          && v.length >= 20 && !/\s/.test(v)) {
          acc.keys.push({ value: v, key: k, path: p, block: currentBlock, owner: ownerId, mcp: mcpCtx });
        }
      } else if (typeof v === 'object') {
        // provider-id threading: the id is the REAL object key, never re-split on its dots.
        if (pendingContainer) collect(v, p, depth + 1, acc, out, currentBlock, k, false, mcpCtx);
        else if (/^(providers?|custom_?providers?)$/i.test(k)) collect(v, p, depth + 1, acc, out, currentBlock, ownerId, true, mcpCtx);
        else collect(v, p, depth + 1, acc, out, currentBlock, ownerId == null && prefix === '' ? k : ownerId, false, mcpCtx || MCP_KEY_RE.test(k));
      }
    }
  }

  function pickBase(key, urls) {
    if (!urls.length) return null;
    const ks = SEG(key.path).slice(0, -1);
    let best = 0, winners = [];
    for (const u of urls) {
      const us = SEG(u.path).slice(0, -1);
      let i = 0;
      while (i < ks.length && i < us.length && ks[i] === us[i]) i++;
      let score = i;
      if (/base_?url/i.test(u.key)) score += 100;
      if (score > best) { best = score; winners = [u]; }
      else if (score === best) winners.push(u);
    }
    const distinct = [...new Set(winners.map(w => w.val))];
    return best > 0 && distinct.length === 1 ? distinct[0] : null;
  }

  function providerNameFromPath(pathStr) {
    const segs = SEG(pathStr).filter(s => !/^\d+$/.test(s));
    for (let i = 0; i < segs.length - 1; i++) {
      if (/^(providers?|custom_?providers?|mcp_?servers?)$/i.test(segs[i])) {
        const nxt = segs[i + 1];
        if (nxt && !/^(options|settings|models?|npm|config|auth|env)$/i.test(nxt) && !/url$/i.test(nxt)) return nxt;
      }
    }
    const parent = segs[segs.length - 2];
    if (parent && !/^(options|settings|auth|config|env|headers|credentials)$/i.test(parent) && !/url$/i.test(parent)) return parent;
    return null;
  }

  function scope(node, prefix, depth, out) {
    if (depth > MAX_DEPTH || node === null || typeof node !== 'object') return;
    const acc = { urls: [], keys: [] };
    const templateId = /^config\.providerConfigRules\.providerRules\[\d+\]$/.test(prefix) && /^[\w-]+$/.test(node.templateId || '') ? node.templateId : null;
    const rule = node.config?.access?.type === 'api-key' && (node.config.api?.baseUrl || templateId) && typeof node.providerId === 'string';
    collect(node, prefix, depth, acc, out, rule ? node.providerName || node.providerId : null, rule ? node.providerId : null, false);
    for (const k of acc.keys) {
      const baseUrl = pickBase(k, acc.urls);
      const modelId = rule ? node.config.personalModelIds?.[0] :
        k.owner && doc.model?.startsWith?.(k.owner + '/') ? doc.model.slice(k.owner.length + 1) : undefined;
      out.push({ value: k.value, context: k.path, provenance: k.path, baseUrl, modelId, templateId: rule ? templateId : null, apiType: rule ? node.config.api?.type : undefined, providerName: k.block || k.owner || providerNameFromPath(k.path) || null, providerId: k.owner || providerNameFromPath(k.path), mcp: k.mcp });
    }
  }
  scope(doc, '', 0, out);
  return out;
}

// AI-provider endpoint blocks for the cross-file bridge (StepCode shape 2026-12-03): the id's baseUrl
// in one json file, its key in another. AI-eligible only with an openai-compatible api or a model list.
function jsonProviderUrls(text) {
  const out = [];
  let doc;
  try { doc = JSON.parse(text); } catch { return out; }
  const walk = (node, p, ownerId, pending, depth, name) => {
    if (!node || typeof node !== 'object' || depth > MAX_DEPTH) return;
    const self = (node && typeof node.name === 'string' && node.name.trim()) ? node.name.trim() : (name || null);
    for (const [k, v] of Object.entries(node)) {
      const cp = p ? `${p}.${k}` : k;
      if (typeof v === 'string') {
        if (/^https?:\/\//.test(v) && /base_?url/i.test(k) && ownerId) {
          out.push({
            id: ownerId,
            url: v,
            name: self || ownerId,
            ai: /openai|anthropic|google|completions|responses|embedding|chat/i.test(String(node.api || ''))
              || (Array.isArray(node.models) && node.models.length > 0),
          });
        }
      } else if (v && typeof v === 'object') {
        if (pending) walk(v, cp, k, false, depth + 1, self);
        else if (/^(providers?|custom_?providers?)$/i.test(k)) walk(v, cp, ownerId, true, depth + 1, self);
        else walk(v, cp, ownerId == null && p === '' ? k : ownerId, false, depth + 1, self);
      }
    }
  };
  walk(doc, '', null, false, 0, null);
  return out;
}

// TOML: a key-shaped value pairs with the base_url of its OWN section (same scope rule as extractJson);
// two different base_urls in one section pair with nothing. an inserted [providers.<id>] block pairs.
function extractToml(text) {
  const rows = [];
  const urls = new Map(); // section -> Set of base_url values
  let section = '';
  let mcpSection = false;
  for (const line of text.split('\n')) {
    const sec = /^\s*\[([^\]]+)\]\s*$/.exec(line);
    if (sec) {
      section = sec[1].trim();
      // MCP DISTINCTION: [mcp_servers.*] sections configure
      // SERVERS, not the app's providers. The rows stay extractable (the doctor reports them)
      // but the scan tags them so they never become app API-key rows.
      mcpSection = MCP_KEY_RE.test(section.split('.')[0].trim());
      continue;
    }
    const kv = /^\s*([\w."-]+)\s*=\s*"([^"]*)"/.exec(line);
    if (!kv) continue;
    const val = kv[2];
    if (val && /^https?:\/\//.test(val) && /base_?url/i.test(kv[1])) {
      const set = urls.get(section) || new Set();
      set.add(val);
      urls.set(section, set);
      continue;
    }
    if (!val || !isKeyShaped(val, kv[1])) continue;
    rows.push({ value: val, name: kv[1], section, mcp: mcpSection });
  }
  return rows.map(r => {
    const set = urls.get(r.section);
    const distinct = set ? [...set] : [];
    return {
      value: r.value,
      context: r.section ? `${r.section}.${r.name}` : r.name,
      provenance: r.section ? `[${r.section}] ${r.name}` : r.name,
      baseUrl: distinct.length === 1 ? distinct[0] : null,
      mcp: !!r.mcp,
    };
  });
}

// YAML in the hermes shape (incident 2026-11-06 follow-up): providers live in blocks with base_url and
// key_env, and the key itself sits in .env. so a hermes config.yaml is a KEY<->VENDOR-URL BINDING TABLE,
// not a key file: this returns [{ envName, baseUrl, block, provenance }] for the scan to join.
function extractYamlBindings(text) {
  const out = [];
  const stack = []; // open blocks: { indent, name, baseUrl, envName, line }
  const flush = (block) => {
    if (block.envName && block.baseUrl) {
      out.push({ envName: block.envName, baseUrl: block.baseUrl, block: block.name, display: block.displayName || null,
        ...(block.modelId ? { modelId: block.modelId } : {}), apiMode: block.apiMode, provenance: `line ${block.line}` });
    }
  };
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const line = raw.replace(/\s+$/, '');
    const trim = line.trim();
    if (!trim || trim.startsWith('#')) continue;
    const m = /^(\s*)([A-Za-z0-9_.-]+):\s*(.*)$/.exec(line);
    if (!m) continue; // array items, multiline scalars, etc. - not bindings
    const indent = m[1].length;
    const name = m[2];
    let value = (m[3] ?? '').trim();
    while (stack.length && stack[stack.length - 1].indent >= indent) flush(stack.pop());
    if (value === '') {
      stack.push({ indent, name, displayName: null, baseUrl: null, envName: null, line: i + 1 });
      continue;
    }
    value = value.replace(/\s+#.*$/, '').replace(/^['"]|['"]$/g, '').trim();
    const cur = stack[stack.length - 1] || null;
    if (!cur) continue; // top-level scalar - nothing binds here
    if (/^name$/i.test(name)) {
      if (value && !cur.displayName) cur.displayName = value;
      continue;
    }
    if (/^base_url$/i.test(name)) {
      if (/^https?:\/\//.test(value) && !cur.baseUrl) cur.baseUrl = value;
      continue;
    }
    if (name === 'default_model') cur.modelId = value;
    if (name === 'api_mode') cur.apiMode = cur.apiMode === undefined ? value : 'unsupported';
    if (/^key_env$/i.test(name)) {
      const env = value.replace(/^\$/, '').replace(/^\{|\}$/g, '');
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(env) && !cur.envName) cur.envName = env;
    }
  }
  while (stack.length) flush(stack.pop());
  return out;
}

const ROLLBACK_TMP_STALE_MS = 10 * 60 * 1000;

// a crash between the tmp write and the rename leaves the plaintext
// rollback beside the config. Sweep stale siblings whenever the file is scanned or
// rolled back. The age gate keeps an in-flight rollback (milliseconds) safe.
function sweepRollbackTmps(liveFile, now = Date.now()) {
  const dir = path.dirname(liveFile);
  const prefix = path.basename(liveFile) + '.rollback-tmp-';
  let names;
  try { names = fs.readdirSync(dir); } catch { return 0; }
  let removed = 0;
  for (const name of names) {
    if (!name.startsWith(prefix)) continue;
    const full = path.join(dir, name);
    try {
      if (now - fs.statSync(full).mtimeMs >= ROLLBACK_TMP_STALE_MS) { fs.unlinkSync(full); removed++; }
    } catch { /* another process may have moved it; best effort */ }
  }
  return removed;
}

// restore a file from a rewriteValueToFile backup. true only when the live file holds the backup bytes and
// every needle is back. a partial re-point is undone, so the app never calls the vendor with a reference.
function rollbackFile(backupPath, liveFile, needles) {
  sweepRollbackTmps(liveFile);
  let ok = false;
  try {
    const backup = unwrapBackup(fs.readFileSync(backupPath, 'utf8'), liveFile);
    if (typeof backup !== 'string' && backup !== null) throw new Error('unauthenticated-backup');
    const tmp = `${liveFile}.rollback-tmp-${process.pid}`;
    try {
      // plaintext lives in this tmp between write and rename. 0o600 limits it on POSIX; on windows the
      // mode is advisory, so same-user processes get a brief window.
      writeDurableSync(tmp, backup);
      fs.renameSync(tmp, liveFile);
      fsyncDir(path.dirname(liveFile));
    } finally {
      try { fs.unlinkSync(tmp); } catch { /* rename already moved it, or the write never landed */ }
    }
    const reread = fs.readFileSync(liveFile, 'utf8');
    ok = reread === backup && (needles || []).every(n => reread.includes(n));
  } catch {
    ok = false;
  }
  emitHistoryEvent('rollback', liveFile, ok ? 'success' : 'fail', ok ? null : 'restore-failed');
  return ok;
}

// ---- slot shape ------------------------------------------
// what the config lets the owner PUT IN: a key slot and/or an endpoint slot, counted even when empty
// (`providers: {}` is a provider map). MCP blocks and *mcp*.json files name servers, not providers.
const MCP_FILE_RE = /^\.?mcp([_-]?config)?\.jsonc?$/i;
const MCP_KEY_RE = /^mcp([_-]?servers?)?([._-]|$)/i; // json keys / toml sections (mcpServers, mcp_servers.cloak.env)
const SLOT_KEY_RE = /(^|[_-])(api[_-]?keys?|apikey|credentials?|credential[_-]?refs?|key[_-]?envs?|keys?|tokens?|secrets?)$/i;
const SLOT_URL_RE = /(^|[_-])(base[_-]?urls?|baseurl|endpoints?|urls?)$/i;
const PROVIDER_MAP_RE = /^(providers?|model[_-]?providers?|custom[_-]?providers?)$/i;

// ---- enc-chromium (AutoClaw-family encrypted store, owner plan 2026-12-01) ----------------
// envelope: "v10" | 12-byte GCM nonce | ciphertext | 16-byte tag, key DPAPI-unwrapped from the app's own
// "Local State" (CurrentUser, never SYSTEM). key material lives for one call frame, never stored or logged.
const ENC_MAGIC = 'v10';

function readLocalStateKey(appHome) {
  try {
    const st = JSON.parse(fs.readFileSync(path.join(appHome, 'Local State'), 'utf8'));
    const wrapped = st && st.os_crypt && st.os_crypt.encrypted_key;
    if (!wrapped) return null;
    const blob = Buffer.from(String(wrapped), 'base64');
    if (blob.length < 6 || blob.slice(0, 5).toString('latin1') !== 'DPAPI') return null;
    const key = dpapiUnwrap(blob.slice(5));
    return key && key.length === 32 ? key : null;
  } catch { return null; }
}

function encChromiumDecrypt(buf, key) {
  if (!Buffer.isBuffer(buf) || !key || key.length !== 32) return null;
  if (buf.length < 3 + 12 + 16 || buf.slice(0, 3).toString('latin1') !== ENC_MAGIC) return null;
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', key, buf.slice(3, 15));
    d.setAuthTag(buf.slice(buf.length - 16));
    return JSON.parse(Buffer.concat([d.update(buf.slice(15, buf.length - 16)), d.final()]).toString('utf8'));
  } catch { return null; }
}

function encChromiumEncrypt(payload, key) {
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const ct = Buffer.concat([c.update(Buffer.from(JSON.stringify(payload), 'utf8')), c.final()]);
  return Buffer.concat([Buffer.from(ENC_MAGIC, 'latin1'), nonce, ct, c.getAuthTag()]);
}

function providerUrls(p) {
  return [...new Set([p.baseUrl, ...(Array.isArray(p.endpoints) ? p.endpoints.map(e => e?.baseUrl) : [])]
    .filter(url => typeof url === 'string' && url.trim()))];
}

function encExtract(payload) {
  const rows = [];
  const slot = { key: false, url: false };
  const providers = (payload && Array.isArray(payload.providers)) ? payload.providers : [];
  for (const p of providers) {
    if (!p || typeof p !== 'object') continue;
    if ('credential' in p) slot.key = true;
    const urls = providerUrls(p);
    if (urls.length) slot.url = true;
    const cred = typeof p.credential === 'string' ? p.credential : '';
    if (cred) rows.push({
      name: p.name || p.providerId || null,
      value: cred,
      context: p.providerId || p.name || null,
      baseUrl: urls.length === 1 ? urls[0] : null,
      overrideReason: urls.length > 1 ? 'ambiguous-endpoint' : urls.length ? null : 'missing-endpoint',
      providerName: p.name || null,
      provenance: 'providers',
    });
  }
  return { rows, slot };
}

function encWriteProviders(file, key, mutate) {
  const original = fs.readFileSync(file);
  const payload = encChromiumDecrypt(original, key);
  if (!payload) return { ok: false, error: 'decrypt-failed' };
  if (typeof payload.version === 'number' && payload.version > 1) return { ok: false, error: 'version-unsupported' };
  if (payload.version !== undefined && typeof payload.version !== 'number') return { ok: false, error: 'version-unsupported' };
  const next = mutate(payload);
  if (!next || typeof next !== 'object') return { ok: false, error: 'mutate-refused' };
  const bytes = encChromiumEncrypt(next, key);
  const verify = encChromiumDecrypt(bytes, key);
  if (!verify || JSON.stringify(verify) !== JSON.stringify(next)) return { ok: false, error: 'round-trip-failed' };
  const backupPath = takeBackup(file, original.toString('base64'));
  if (!backupPath) return { ok: false, error: 'backup-failed' };
  const tmp = `${file}.cloaktmp-${Date.now()}`;
  try {
    // F04-3 (WP8e): flush the tmp before the rename and the dir after it, same idiom as the config writes.
    writeDurableSync(tmp, bytes);
    beforePublish(file, bytes);
    fs.renameSync(tmp, file);
    fsyncDir(path.dirname(file));
    const after = encChromiumDecrypt(fs.readFileSync(file), key);
    if (!after || JSON.stringify(after) !== JSON.stringify(next)) {
      if (managing(file)) return { ok: false, error: 'verify-failed', backupPath };
      writeDurableSync(file, original); // roll back from the in-memory original
      fsyncDir(path.dirname(file));
      return { ok: false, error: 'verify-failed', backupPath, rolledBack: true };
    }
    return { ok: true, backupPath, payload: after };
  } catch (e) {
    if (managing(file)) {
      try { fs.unlinkSync(tmp); } catch { /* already published */ }
      return { ok: false, error: 'encrypted-write-failed', backupPath };
    }
    try { writeDurableSync(file, original); fsyncDir(path.dirname(file)); } catch { /* rollback best effort */ }
    return { ok: false, error: `write-failed:${e.message}`, backupPath, rolledBack: true };
  }
}

// key resolution with the wrapped-key cache (verify remedy 2026-12-01): the DPAPI unwrap works only in the
// owner session, the service runs as SYSTEM. the owner session writes the app key wrapped under the VAULT
// key (CLOAKBAK2, cache path as AAD) to <home>/.cloak-enc-key. never unwrapped on disk.
function encKeyCachePath(appHome) { return path.join(appHome, '.cloak-enc-key'); }

function encHomeOf(file) {
  const parts = path.normalize(String(file)).split(path.sep);
  const idx = parts.lastIndexOf('accounts');
  return idx > 0 ? parts.slice(0, idx).join(path.sep) : path.dirname(String(file));
}

function resolveEncKey(appHome, opts = {}) {
  let cached = null;
  try {
    const p = encKeyCachePath(appHome);
    const k = Buffer.from(unwrapBackup(fs.readFileSync(p, 'utf8'), p), 'base64');
    if (k.length === 32) cached = k;
  } catch { cached = null; }
  const dpapi = typeof opts.dpapiKey === 'function' ? opts.dpapiKey : readLocalStateKey;
  let live = null;
  try { live = dpapi(appHome); } catch { live = null; }
  const key = live || cached;
  if (live && (!cached || !cached.equals(live))) {
    // WP8i: temp then rename, so a crash never leaves the cache torn.
    const p = encKeyCachePath(appHome);
    const tmp = `${p}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    try {
      writeDurableSync(tmp, wrapBackup(live.toString('base64'), p));
      fs.renameSync(tmp, p);
      fsyncDir(appHome);
    } catch {
      try { fs.rmSync(tmp, { force: true }); } catch { /* never created */ }
    }
  }
  return key;
}

function encCloakWrite(opts) {
  const { file, key, reference, refUrl, matchValue, providerId, providerName, isAppRunning, appProcessName } = opts || {};
  if (!file || !key || !reference || !/^https?:\/\//.test(String(refUrl))) return { ok: false, error: 'insert-arguments-missing' };
  let running = null;
  try { running = typeof isAppRunning === 'function' ? isAppRunning() : appProcessRunning(appProcessName); } catch { running = null; }
  // Fail CLOSED (verify r4): a dead/throwing probe must refuse, never clear the way.
  if (running === null) return { ok: false, error: 'app-running-check-failed', detail: 'could not determine whether the app is running' };
  if (running) return { ok: false, error: 'app-running', detail: 'close the app first — it rewrites this store itself' };
  let appended = false;
  let res;
  try {
    res = encWriteProviders(file, key, (payload) => {
    const providers = Array.isArray(payload.providers) ? payload.providers : (payload.providers = []);
    const hit = matchValue ? providers.find(p => p && p.credential === matchValue) : null;
    if (matchValue && !hit) {
      // a rewrite that finds nothing must FAIL (verify r4), never turn into an append. the mutate runs
      // before any encrypt/backup/write, so throwing here leaves the store byte-identical.
      const e = new Error('rewrite-target-missing');
      e.code = 'rewrite-target-missing';
      throw e;
    }
    if (hit) {
      const urls = providerUrls(hit);
      if (urls.length > 1 || providers.filter(p => p?.credential === matchValue).length !== 1) {
        throw new Error('ambiguous-endpoint');
      }
      if (opts.expectedUrl && (urls[0] !== opts.expectedUrl || (hit.providerId || hit.name) !== opts.expectedId)) {
        throw new Error('endpoint-changed');
      }
      hit.credential = reference;
      if (hit.baseUrl || !urls.length) hit.baseUrl = String(refUrl);
      if (Array.isArray(hit.endpoints) && hit.endpoints.length) {
        hit.endpoints = hit.endpoints.map(e => e?.baseUrl ? { ...e, baseUrl: String(refUrl) } : e);
      }
      return payload;
    }
    appended = true;
    const proto = (providers.find(p => p && p.protocol) || {}).protocol || 'openai-responses';
    providers.push({
      id: crypto.randomUUID(),
      providerId: String(providerId || 'custom').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'custom',
      name: providerName || providerId || 'Custom',
      baseUrl: String(refUrl),
      protocol: proto,
      endpoints: [{ baseUrl: String(refUrl), protocol: proto }],
      credential: reference,
      models: [],
    });
    return payload;
    });
  } catch (e) {
    if (['ambiguous-endpoint', 'endpoint-changed'].includes(e?.message)) return { ok: false, error: e.message };
    if (e && e.code === 'rewrite-target-missing') {
      return { ok: false, error: 'rewrite-target-missing', detail: 'no entry holds that credential; the store is unchanged' };
    }
    throw e;
  }
  if (!res.ok) return res;
  return { ok: res.ok, backupPath: res.backupPath, appended };
}

function encRollbackFile(backupPath, file) {
  try {
    const b64 = unwrapBackup(fs.readFileSync(backupPath, 'utf8'), file);
    // F04-3 (WP8e): the restore is a write like any other, flush it and the dir before claiming true.
    writeDurableSync(file, Buffer.from(String(b64), 'base64'));
    fsyncDir(path.dirname(file));
    return true;
  } catch { return false; }
}

function appProcessRunning(nameHint) {
  const safe = String(nameHint || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40);
  if (!safe) return false;
  const { exe } = require('./psRuntime').resolvePowerShell();
  const script = `if (Get-Process -Name "*${safe}*" -ErrorAction SilentlyContinue) { 'yes' } else { 'no' }`;
  const res = spawnSync(exe, ['-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(script, 'utf16le').toString('base64')], { encoding: 'utf8', timeout: 15000, windowsHide: true });
  // Verify r5 S1: a dead probe is UNKNOWN (fail closed upstream), never "not running".
  if (res && res.error) return null;
  const out = String((res && res.stdout) || '').trim();
  if (out === 'yes') return true;
  if (out === 'no') return false;
  return null;
}

function slotShape(format, text) {
  const out = { key: false, url: false };
  const noteName = (name, isObject) => {
    const n = String(name).trim();
    if (isObject && PROVIDER_MAP_RE.test(n)) { out.key = true; out.url = true; return; }
    if (SLOT_KEY_RE.test(n)) out.key = true;
    if (SLOT_URL_RE.test(n)) out.url = true;
  };
  const noteValue = (val) => { if (typeof val === 'string' && /api[_-]?key/i.test(val)) out.key = true; };
  try {
    if (format === 'json' || format === 'jsonc') {
      const walk = (node, skip, depth) => {
        if (depth > 8 || !node || typeof node !== 'object') return;
        for (const [k, v] of Object.entries(node)) {
          const sub = skip || MCP_KEY_RE.test(k);
          const obj = v && typeof v === 'object';
          if (!sub) { noteName(k, obj); if (!obj) noteValue(v); }
          if (Array.isArray(v)) { for (const it of v) walk(it, sub, depth + 1); }
          else if (obj) walk(v, sub, depth + 1);
        }
      };
      walk(JSON.parse(text), false, 0);
      return out;
    }
    if (format === 'toml') {
      let skip = false;
      for (const raw of String(text).split(/\r?\n/)) {
        const line = raw.trim();
        const sec = line.match(/^\[([^\]]+)\]/);
        if (sec) {
          const first = sec[1].split('.')[0].trim();
          skip = MCP_KEY_RE.test(first);
          if (!skip) noteName(first, true);
          continue;
        }
        if (skip || !line || line[0] === '#') continue;
        const m = line.match(/^([A-Za-z0-9_-]+)\s*=/);
        if (m) { noteName(m[1], false); noteValue(line.slice(m[0].length).trim()); }
      }
      return out;
    }
    if (format === 'yaml' || format === 'yml') {
      let topSkip = false;
      for (const raw of String(text).split(/\r?\n/)) {
        if (!raw.trim() || /^\s*#/.test(raw)) continue;
        const indent = raw.match(/^\s*/)[0].length;
        const m = raw.trim().match(/^([A-Za-z0-9_.-]+)\s*:/);
        if (!m) continue;
        const rest = raw.trim().slice(m[0].length).trim();
        if (indent === 0) {
          topSkip = MCP_KEY_RE.test(m[1]);
          if (!topSkip) noteName(m[1], rest === '' || rest[0] === '{' || rest[0] === '[');
          continue;
        }
        if (topSkip) continue;
        noteName(m[1], rest === '' || rest[0] === '{' || rest[0] === '[');
        noteValue(rest);
      }
      return out;
    }
    if (format === 'env') {
      for (const raw of String(text).split(/\r?\n/)) {
        const m = raw.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/);
        if (m) { noteName(m[1], false); noteValue(raw.slice(m[0].length).trim()); }
      }
      return out;
    }
  } catch { /* unparseable: nothing visible, and the config is unreadable (blocked) */ out.parseOk = false; }
  return out; // unknown format (enc, ...): nothing visible
}

const EXTRACTORS = { env: extractEnv, json: extractJson, toml: extractToml };

function writeProof(format, text) {
  try {
    if (format === 'yaml') {
      return {
        pair: false,
        pairSample: null,
        envKeys: [],
        binds: extractYamlBindings(text).filter(b => !!b.baseUrl)
          .map(b => ({ envName: b.envName, baseUrl: b.baseUrl })),
        slots: slotShape('yaml', text),
        provKeys: [],
        provUrls: [],
        parseOk: true,
      };
    }
    const rows = (EXTRACTORS[format] || (() => []))(text);
    const hit = rows.find(r => !!r.value && !!r.baseUrl) || null;
    const isJson = format === 'json';
    return {
      pair: !!hit,
      pairSample: hit ? { name: hit.name || hit.context || null, value: hit.value, url: hit.baseUrl } : null,
      envKeys: format === 'env' ? rows.map(r => r.context) : [],
      slots: slotShape(format, text),
      binds: [],
      provKeys: isJson ? rows.filter(r => !!r.value).map(r => ({ id: r.providerId || r.providerName || null, ref: REF_PATTERN.test(String(r.value)) })) : [],
      provUrls: isJson ? jsonProviderUrls(text) : [],
      parseOk: true,
    };
  } catch {
    return { pair: false, pairSample: null, envKeys: [], binds: [], provKeys: [], provUrls: [], slots: { key: false, url: false }, parseOk: false };
  }
}

// tier gate (owner check 2026-11-30): "config editable?" first. no -> tier 3 'uncloak' even when slots look
// writable (Freebuff). yes + endpoint -> 'custom', key only -> 'builtin'. from config evidence, no flags.
function applyTierGate(appEntry, cand, slot, unknownFormat, parseErrors) {
  const evidence = (cand.record && cand.record.evidence) || {};
  // config editable = a proven pair, a supported insert shape, or a proven enc round-trip. slots alone
  // never decide: Freebuff's keys sit behind credentialRef pointers.
  const accountOnly = cand.entry?.accountOnly === true && !evidence.pairProven && !slot.key && !slot.url;
  const hasOverride = appEntry.configs.some(c => c.keys.some(k => k.overrideSupported && !k.overrideReason));
  const editable = !accountOnly && (hasOverride || !!evidence.pairProven || !!evidence.insertable || !!evidence.encEditable);
  appEntry.accountOnly = accountOnly;
  const anyUrlKey = appEntry.configs.some(c => c.keys.some(k => k.urlPresent && k.endpointSource !== 'catalogue'));
  appEntry.configEditable = editable;
  appEntry.tier = !editable ? 'uncloak' : (slot.url || anyUrlKey ? 'custom' : 'builtin');
  if (!editable) {
    const blocked = slot.key || slot.url || unknownFormat || parseErrors > 0;
    // the reason names the actual wall: a sign-in token store, an EMPTY key slot, then a blocked config.
    const slotEmpty = appEntry.state === 'no-key' && !evidence.encBlocked;
    if (evidence.accountToken) {
      appEntry.tierReason = 'signs in with an account token — no API key to swap';
      appEntry.state = 'no-slot';
    } else if (slotEmpty) {
      appEntry.tierReason = 'key slot is empty — add a key in the app, then rescan';
    } else if (evidence.encBlocked || blocked) {
      appEntry.tierReason = evidence.encBlocked || 'config blocked — keys are encrypted or the format is not learned yet';
      appEntry.state = 'blocked';
    } else {
      appEntry.tierReason = accountOnly ? 'Account sign-in only. No BYOK settings.'
        : 'no key or endpoint slot detected in the available config';
      appEntry.state = 'no-slot';
    }
  } else if (evidence.encEditable && appEntry.state !== 'actionable') {
    // the enc layer proved decrypt + re-encrypt, so the config is editable now even with no plaintext pair.
    appEntry.state = 'actionable';
  }
}

function configUrlConflict(k, proxyUrl) {
  return !!(k.envFileUrl && k.yamlBlockUrl && !sameUrlTarget(k.envFileUrl, k.yamlBlockUrl)
    && !isProxyUrl(k.envFileUrl, proxyUrl));
}

function cloakEligibility(app, k, proxyUrl) {
  let reason = null;
  if (k.disconnected) reason = 'disconnected';
  else if (app.providerLayout?.error) reason = app.providerLayout.error;
  else if (app.accountOnly) reason = 'account-only';
  else if (k.overrideReason) reason = k.overrideReason;
  else if (app.tier === 'uncloak') reason = 'config-not-editable';
  else if (app.resolvable === false) reason = 'app-not-routable';
  else if (k.endpointSource === 'catalogue' && !k.overrideSupported) reason = 'no-writable-endpoint-config';
  else if (!k.baseUrl) reason = 'no-base-url-in-config';
  else if (configUrlConflict(k, proxyUrl)) reason = 'url-conflict';
  return { ready: reason === null, reason };
}

// ---- scan ---------------------------------------------------------------------------

// built-in endpoint providers: counted verbatim from the app's own catalogue,
// never guessed. no catalogue file reports null ('none'). datasets get their own 32MB cap.
const CATALOGUE_MAX_BYTES = 32 * 1024 * 1024;
const CATALOGUE_MEMO = new Map();
const CATALOGUE_SDKS = new Set(CLOAK_PROTOCOLS.values());

// %VAR% and $VAR expansion for the data-only install candidates a catalog row carries.
function expandVars(s) {
  return String(s).replace(/%([^%]+)%/g, (m, v) => process.env[v] || m).replace(/\$([A-Za-z_][A-Za-z0-9_]*)/g, (m, v) => process.env[v] || m);
}

function catalogueFacts(doc, kind, file, stamp) {
  let count;
  if (kind === 'builtin-prefix') {
    count = Object.keys(doc.provider || {}).filter(k => k.startsWith('builtin:')).length;
  } else if (kind === 'template-rules') {
    const rules = doc.config?.providerConfigRules;
    if (rules && typeof rules === 'object') {
      count = (Array.isArray(rules.templateRules) ? rules.templateRules.length : 0)
        + (Array.isArray(rules.providerRules) ? rules.providerRules.length : 0);
    }
  } else count = Array.isArray(doc) ? doc.length : Object.keys(doc).length;
  const targets = new Map();
  const sdks = new Map();
  const endpoints = endpointsFromCatalogue(doc, (id, entry) => {
    if (/^[\w-]+$/.test(id) && (entry?.templateId || Array.isArray(entry?.env))) {
      const name = entry.templateNameMap?.['en-US'] || entry.templateNameMap?.en || entry.name;
      const apiType = entry.templateId ? entry.config?.api?.type : undefined;
      const env = Array.isArray(entry.env) && entry.env.length === 1 && /^[A-Z_][A-Z0-9_]*_API_KEY$/.test(entry.env[0]) ? entry.env[0] : undefined;
      targets.set(id, targets.has(id) ? null : {
        id, name: typeof name === 'string' && name.length <= 80 && !isKeyShaped(name, 'name') ? name : id,
        env, apiType, protocol: apiType === 'anthropic-messages' ? 'anthropic' : apiType ? 'openai' : undefined,
      });
    }
    const npm = entry?.npm;
    if (typeof npm !== 'string' || !npm) return;
    const conflict = sdks.has(id) && sdks.get(id) !== npm;
    sdks.set(id, !conflict && CATALOGUE_SDKS.has(npm) ? npm : 'unsupported');
  });
  for (const [id, endpoint] of endpoints) {
    if (!endpoint) {
      sdks.delete(id);
      continue;
    }
    try {
      const url = new URL(endpoint);
      if (!url.username && !url.password && !url.search && !url.hash) continue;
    } catch { /* Ignore unusable catalogue entries. */ }
    endpoints.delete(id);
    sdks.delete(id);
  }
  const builtinTargets = [];
  for (const [id, target] of targets) {
    const url = endpoints.get(id);
    if (target && url && (target.apiType || target.env)) builtinTargets.push({ ...target, url });
  }
  return { count, endpoints, sdks, builtinTargets, version: { file, stamp } };
}

// Cache derived facts, not the input document. Search home, override, then install roots.
function* readCatalogueFacts(entry, root) {
  const cat = entry && entry.builtinCatalogue;
  if (!cat || !cat.rel) return;
  const bases = [root];
  if (!cat.localOnly && process.env.CLOAK_CATALOGUE_ROOT) bases.push(process.env.CLOAK_CATALOGUE_ROOT);
  for (const b of cat.tryRoots || []) bases.push(expandVars(b));
  for (const base of bases) {
    const full = path.resolve(base, ...String(cat.rel).split('/'));
    const cacheKey = `${cat.kind || ''}\0${full}`;
    try {
      const st = fs.statSync(full);
      if (!st.isFile() || st.size > CATALOGUE_MAX_BYTES) continue;
      const stamp = fileStamp(st);
      const cached = CATALOGUE_MEMO.get(cacheKey);
      CATALOGUE_MEMO.delete(cacheKey);
      if (cached?.version.stamp === stamp) {
        CATALOGUE_MEMO.set(cacheKey, cached);
        yield cached;
        continue;
      }
      const doc = JSON.parse(fs.readFileSync(full, 'utf8'));
      if (!doc || typeof doc !== 'object') continue;
      if (fileStamp(fs.statSync(full)) !== stamp) continue;
      const facts = catalogueFacts(doc, cat.kind, full, stamp);
      if (CATALOGUE_MEMO.size >= 32) CATALOGUE_MEMO.delete(CATALOGUE_MEMO.keys().next().value);
      CATALOGUE_MEMO.set(cacheKey, facts);
      yield facts;
    } catch { continue; }
  }
}

// counted verbatim from the app's own catalogue, never guessed. absent everywhere reports null ('none').
function countBuiltinCatalogue(entry, root) {
  for (const { count } of readCatalogueFacts(entry, root)) if (count !== undefined) return count;
  return null;
}

// D8 stage 5: provider id -> endpoint from the app's shipped catalogue, the P2 fallback.
// A reachable config file's URL always wins over this in the join.
function catalogueFor(entry, root, onSource) {
  for (const facts of readCatalogueFacts(entry, root)) {
    if (facts.endpoints.size) {
      if (onSource) onSource(facts.version);
      return facts;
    }
  }
  return null;
}

function overrideCatalogue(cand, root) {
  if (cand.entry?.builtinCatalogue) return { entry: cand.entry, root };
  const rel = cand.entry?.overrideLayout?.catalogue;
  if (cand.entry?.provenance !== 'owner' || !rel) return { entry: null, root };
  if (!exactConfigFile(cand.dir, rel)) return { entry: null, root };
  return { entry: { builtinCatalogue: { rel, localOnly: true } }, root: cand.dir };
}

function providerBlocks(file) {
  if (!file.blocks) file.blocks = require('./consumerOverride').hermesBindings(file.text);
  return file.blocks;
}

function matchingOverride(layout, files, keyFile, format, context, root) {
  if (!layout) return [];
  if (layout.keyFile && keyFile !== path.resolve(root, layout.keyFile)) return [];
  if (layout.kind === 'env-yaml' && format === 'env') {
    return files.filter(f => f.format === 'yaml' && path.dirname(f.path) === path.dirname(keyFile)
      && (!layout.endpointFile || f.path === path.resolve(root, layout.endpointFile)))
      .flatMap(f => providerBlocks(f)
        .filter(block => block.envs.includes(context))
        .map(block => ({ target: f, apiMode: block.apiMode, descriptor: { kind: 'env-yaml', id: block.id, env: context } })));
  }
  if (layout.kind === 'inline-json' && format === 'json'
    && (!layout.keyFiles || layout.keyFiles.some(file => keyFile === path.resolve(root, file)))) {
    const id = /^provider\.(builtin:[\w-]+)\.options\.apiKey$/.exec(context)?.[1];
    if (!id) return [];
    return files.filter(f => f.format === 'json'
      && (f.path === keyFile || layout.keyFiles?.some(file => f.path === path.resolve(root, file)))
      && (() => {
        try { return extractJson(f.text).some(k => k.context === context); } catch { return false; }
      })())
      .map(target => ({ target, descriptor: { kind: 'inline-json', id } }));
  }
  return [];
}

// Only already-approved files participate. Keep empty slots out of the key inventory.
function builtinSlots(files, layout, root, catalogue, versions, sources) {
  if (layout?.kind !== 'env-yaml' || !catalogue?.size) return [];
  const slots = [];
  for (const yaml of files.filter(f => f.format === 'yaml')) {
    for (const block of providerBlocks(yaml)) {
      const url = catalogue.get(block.id.toLowerCase());
      if (!url || block.urls.length) continue;
      for (const env of files.filter(f => f.format === 'env' && path.dirname(f.path) === path.dirname(yaml.path))) {
        const context = block.envs[0];
        if (!/^[A-Za-z_]\w*$/.test(context || '')) continue;
        const matches = matchingOverride(layout, files, env.path, 'env', context, root);
        if (!matches.some(m => m.target === yaml)) continue;
        const slot = { context, file: env.path, format: 'env', baseUrl: url, endpointSource: 'catalogue',
          provider: block.id, emptySlot: true, value: '', configVersions: [...new Set([env.path, yaml.path, ...sources])]
            .map(file => versions.get(file)).filter(Boolean) };
        if (block.apiMode) slot.declaredProtocol = hermesProtocol(block.apiMode);
        slots.push(slot);
        if (matches.length !== 1) continue;
        try {
          const { descriptor } = matches[0];
          require('./consumerOverride').plan(yaml.text, descriptor, 'http://localhost');
          emptyEnvValue(env.text, context, '');
          setOverride(slot, yaml, descriptor);
          slot.overrideSupported = true;
        } catch { /* An occupied or unsupported slot must not fall through to custom creation. */ }
      }
    }
  }
  return slots;
}

function envAssignmentRegex(name, flags = '') {
  if (typeof name !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
    throw new Error('invalid-env-slot');
  }
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp('^[ \\t]*(?:export[ \\t]+)?' + escaped + '[ \\t]*=', flags);
}

function emptyEnvValue(text, context, reference) {
  if (!/^[A-Za-z_]\w*$/.test(context)) throw new Error('invalid-env-slot');
  const lines = text.split('\n');
  const marker = envAssignmentRegex(context);
  const hits = lines.filter(line => marker.test(line));
  if (hits.length > 1 || (hits.length && hits[0].replace(marker, '').trim())) throw new Error('slot-occupied');
  if (hits.length) return lines.map(line => marker.test(line) ? line.replace('=', '=' + reference) : line).join('\n');
  const nl = text.includes('\r\n') ? '\r\n' : '\n';
  return text + (text && !text.endsWith('\n') ? nl : '') + context + '=' + reference + nl;
}

function planProviderRemoval(text, key) {
  const reject = () => { throw new Error('unsafe-provider-removal'); };
  if (!key.value || !['raw', 'raw copy'].includes(key.status) || key.bindingId || key.boundFile ||
      key.overrideFile || key.providerBlock || key.overrideReason === 'ambiguous-endpoint') reject();
  if (key.format === 'env' && /^[A-Za-z_]\w*$/.test(key.context)) {
    const lines = text.split('\n');
    const marker = envAssignmentRegex(key.context);
    const hits = lines.filter(line => marker.test(line));
    if (hits.length !== 1 || hits[0].replace(marker, '').trim() !== key.value) reject();
    return lines.filter(line => !marker.test(line)).join('\n');
  }
  if (key.format !== 'json') reject();
  const doc = JSON.parse(text);
  const shape = customJsonShape(doc);
  const id = key.providerId;
  if (!id || id.startsWith('builtin:')) reject();
  if (shape === 'provider-rules') {
    const rules = doc.config.providerConfigRules.providerRules;
    const i = rules.findIndex(r => r.providerId === id);
    if (key.context !== `config.providerConfigRules.providerRules[${i}].config.access.apiKey`) reject();
    const config = rules[i]?.config;
    if (config?.group !== 'standard-personal' || config.access?.apiKey !== key.value ||
        config.access.type !== 'api-key' || config.api?.baseUrl !== key.baseUrl) reject();
    rules.splice(i, 1);
    doc.config.providerOrder = doc.config.providerOrder.filter(item => item !== id);
  } else if (shape === 'flat-json' || shape === 'options-json') {
    if (key.context !== 'providers.' + id + (shape === 'options-json' ? '.options.apiKey' : '.apiKey')) reject();
    const row = doc.providers[id];
    const data = row?.options || row;
    if (data?.apiKey !== key.value || (data.baseURL || data.baseUrl) !== key.baseUrl) reject();
    delete doc.providers[id];
  } else reject();
  return JSON.stringify(doc, null, 2) + '\n';
}

function removeProvider(key) {
  return writeWithBackupAndVerify(key.file, '', '', [], {
    scopeRoot: key.root, transform: text => {
      if (configStamp(text) !== key.removalStamp) throw new Error('config-changed');
      return planProviderRemoval(text, key);
    },
  });
}

function fillEmptySlot(slot, reference) {
  const result = writeWithBackupAndVerify(slot.file, '', '', [], {
    scopeRoot: path.dirname(slot.file), transform: text => emptyEnvValue(text, slot.context, reference),
  });
  return { ...result, ok: result.verified && !result.error, replacements: 1 };
}

function setOverride(rec, target, descriptor) {
  Object.defineProperties(rec, {
    overrideFile: { value: target.path },
    overridePlan: { value: descriptor },
    overrideStamp: { value: configStamp(target.text) },
  });
}

function configStamp(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

function openCodeLayoutGuard(root, file, registration) {
  const service = ['service.json', 'service-local.json'].map(name => path.join(root, '.local', 'state', 'opencode', name));
  if (!registration && service.some(sourceMayExist)) return { file, error: 'unsupported-layout' };
  const local = [root, path.join(root, '.opencode')].flatMap(dir => ['opencode.json', 'opencode.jsonc'].map(name => path.join(dir, name)));
  const competing = [...service.filter(p => p !== registration?.file), file + 'c', path.join(path.dirname(file), 'config'), ...local].filter(p => p !== file);
  if (competing.some(sourceMayExist)) return { file, error: 'provider-override' };
  return { file, competing, registration };
}

function providerLayout(files, layout, root, facts, guard, discovery) {
  if (guard?.error) return guard;
  const config = files.find(f => f.path === path.resolve(root, layout.endpointFile));
  if (!config && !guard?.registration) return guard;
  if (!config && sourceMayExist(guard.file)) return { file: guard.file, error: 'unsupported-layout' };
  if (guard?.registration && !config) return require('./openCodeOverride').desktopLayout({}, discovery, guard);
  const authFile = path.resolve(root, layout.keyFile);
  let doc;
  try { doc = JSON.parse(config.text); } catch { return { file: config.path, error: 'unsupported-layout' }; }
  if (guard?.registration) return require('./openCodeOverride').desktopLayout(doc, discovery, guard);
  const object = value => value && typeof value === 'object' && !Array.isArray(value);
  if (!object(doc) || 'providers' in doc || ('provider' in doc && !object(doc.provider))) {
    return { file: config.path, error: 'unsupported-layout' };
  }
  const providers = new Map();
  const hasOverride = obj => Array.isArray(obj) ? obj.some(hasOverride) : object(obj) && Object.keys(obj).some(key =>
    /^(api|base_?url|endpoint|apiKey|npm)$/i.test(key) || hasOverride(obj[key]));
  for (const [id, entry] of Object.entries(doc.provider || {})) {
    const error = !object(entry) || 'settings' in entry || ('options' in entry && !object(entry.options))
      ? 'unsupported-layout' : hasOverride(entry.models) || hasOverride(entry.variants)
        ? 'provider-override' : undefined;
    providers.set(id, { declared: entry?.npm, endpoint: entry?.options?.baseURL, error });
  }
  const model = typeof doc.model === 'string' && /^[-\w]+\/[\w./:@-]+$/.test(doc.model) ? doc.model : null;
  return { ...guard, file: config.path, authFile, catalogue: facts?.endpoints, catalogueFacts: facts, providers, custom: !!doc.provider, model,
    enabled: doc.enabled_providers, disabled: doc.disabled_providers,
    error: hasOverride(doc.project) || hasOverride(doc.models) ? 'provider-override' : undefined };
}

function splitJsonOverride(layout, files, root, facts) {
  if (layout?.kind !== 'split-json') return null;
  const config = files.find(f => f.format === 'json' && f.path === path.resolve(root, layout.endpointFile));
  if (!config) return null;
  let doc;
  try { doc = JSON.parse(config.text); } catch { return null; }

  const keyFile = path.resolve(root, layout.keyFile);
  const authFile = files.find(f => f.path === keyFile);
  let auth;
  try { auth = authFile && JSON.parse(authFile.text); } catch { auth = null; }
  return (rec, includeValues, proxyUrl) => {
    if (rec.file !== keyFile || !/^[a-z0-9][a-z0-9_-]*\.key$/.test(rec.context)) return;
    const id = rec.context.slice(0, -4);
    const explicit = doc?.provider?.[id]?.options?.baseURL;
    const sdk = facts?.sdks.get(id);
    if (includeValues && auth?.[id]?.type === 'api' && facts?.endpoints.has(id)) {
      Object.defineProperty(rec, 'catalogueSlot', { value: id });
    }
    if (rec.reference && (!rec.baseUrl || rec.endpointSource === 'catalogue')
      && typeof explicit === 'string' && isProxyUrl(explicit, proxyUrl)) {
      rec.baseUrl = explicit;
      rec.boundFile = config.path;
      rec.endpointSource = 'config';
      rec.urlPresent = true;
    }
    if (rec.endpointSource !== 'catalogue') return;
    const compatible = CATALOGUE_SDKS.has(sdk)
      || (id === 'openrouter' && rec.baseUrl === 'https://openrouter.ai/api/v1');
    if (compatible && require('./openCodeOverride').canOverride(doc, id)) {
      rec.overrideSupported = true;
      if (includeValues) setOverride(rec, config, { kind: 'split-json', id });
    }
  };
}

// D8 stage 5: the structural join enriches extractor rows, it never adds one. Rows match on
// the two identifiers a key row already carries: its file and its context path.
function structureJoin(files, catalogue) {
  const byContext = new Map();
  if (!files || !files.length) return byContext;
  for (const r of matchStructure({ files, catalogue })) {
    const key = r.keyFile + '\u0000' + r.context;
    if (!byContext.has(key)) byContext.set(key, r);
  }
  return byContext;
}

function attachStructureJoin(rec, join, root) {
  if (!rec || !join) return;
  rec.pairing = join.pairing;
  const sources = [];
  const add = (p) => {
    if (!p) return;
    const rel = relOf(root, p);
    if (rel && !sources.includes(rel)) sources.push(rel);
  };
  add(join.keyFile);
  add(join.endpointFile);
  if (sources.length) rec.sources = sources;
  // a real reachable endpoint fills a gap; the extractor's own URL is never overridden.
  if (!rec.baseUrl && join.endpoint) {
    rec.baseUrl = join.endpoint;
    rec.endpointSource = join.endpointSource;
    if (!rec.provider) rec.provider = providerFromUrl(join.endpoint);
    if (join.endpointFile && path.resolve(join.endpointFile) !== path.resolve(rec.file)) {
      rec.boundFile = join.endpointFile;
    }
  }
}

function scanApps(vaultView, opts) {
  const work = scanAppsSteps(vaultView, opts);
  let step;
  do { step = work.next(); } while (!step.done);
  return step.value;
}

const SCAN_SLICE_MS = 2;

async function scanAppsCooperatively(vaultView, opts, isCurrent) {
  const work = scanAppsSteps(vaultView, opts);
  let deadline = performance.now() + SCAN_SLICE_MS;
  let step;
  for (step = work.next(); !step.done; step = work.next()) {
    if (performance.now() >= deadline) {
      await new Promise(resolve => setImmediate(resolve));
      if (!isCurrent()) return null;
      deadline = performance.now() + SCAN_SLICE_MS;
    }
  }
  return step.value;
}

function* scanAppsSteps(vaultView, opts = {}) {
  // Key IDs are HMAC under a per-boot
  // secret. the old silent fallback to plain sha256 reintroduced the offline confirmation
  // oracle for any caller that forgot the secret — fail closed instead.
  if (!opts.keyIdSecret) throw new Error('key-id-secret-required: key ids are HMAC under the per-boot secret (M2) — pass keyIdSecret');
  const roots = opts.roots || profileRoots(opts.homedir, opts);
  const includeValues = opts.values === true;
  const proxyUrl = typeof opts.proxyUrl === 'string' && opts.proxyUrl.startsWith('http')
    ? opts.proxyUrl.replace(/\/+$/, '')
    : null;
  const apps = [];
  const scanSources = new Map();
  const fileVersions = new Map();
  const byKeyId = new Map(); // keyId -> { value, occurrences: [appIds] } for sharedWith
  const mcpExposure = []; // MCP server env keys: the doctor's visibility surface
  // coverage sink (docs/scan-reliability.md): every silent drop records instead of vanishing.
  const sink = { skipped: [], caps: {} };
  // D8 stage 3/4 (owner plan 2026-12-11): read the operative manifest, name every refusal,
  // and turn validated entries into extra candidates under the exact enrolled dir. The
  // manifest never adds a key itself: the normal filters and the detector still decide.
  const manifestRows = [];
  if (opts.surfaceManifestDir) {
    const manifestPath = path.join(opts.surfaceManifestDir, SURFACE_FILENAME);
    const manifest = readSurfaceManifest({ manifestPath, key: opts.surfaceSealKey || null });
    sink.manifest = manifest;
    const profileRoot = roots[0] || opts.surfaceManifestDir;
    for (const entry of manifest.entries) {
      const row = manifestCandidate(entry, profileRoot);
      if (row) manifestRows.push(row);
    }
    for (const refusal of manifest.refusals) {
      const absolute = !!refusal.path && path.isAbsolute(refusal.path);
      sink.skipped.push({
        app: refusal.app || 'manifest-surface',
        root: absolute ? path.parse(refusal.path).root : profileRoot,
        dir: opts.surfaceManifestDir,
        path: absolute ? refusal.path : path.join(profileRoot, ...String(refusal.path || '.').split('/')),
        reason: refusal.reason,
      });
    }
  }
  // D8 stage 5: a manifest app's surface spans its catalog config dir and the enrolled dir,
  // which are separate candidates. Keep their files for one cross-file join after the sweep.
  const manifestAppIds = new Set(manifestRows.map(r => r.id));
  const surfaceGroups = new Map(); // app id -> { root, files, records }
  for (const root of roots) {
    const extraEntries = root === roots[0] ? [...(opts.extraEntries || []), ...manifestRows] : undefined;
    const discoveryRoots = opts.onlyScopedExtraEntries ? [] : [root];
    for (const cand of (yield* discoverAppsSteps(discoveryRoots, { writeProof, sink, extraEntries, deepFiles: opts.deepFiles,
      scopedEntries: opts.extraEntries }))) {
      yield;
      if (opts.targetApps && !opts.targetApps.has(cand.id)) continue;
      const appId = cand.baseId || cand.id; // the catalog identity, even when the row id is suffixed
      const appEntry = {
        id: cand.id, name: cand.name, multiProvider: cand.multiProvider,
        resolvable: cand.resolvable, root, origin: cand.origin || 'sweep', configs: [],
        builtinProviders: countBuiltinCatalogue(cand.entry, root),
        icon: cand.icon, pickable: cand.pickable, bins: cand.bins || [],
        evidence: cand.record.evidence, confidence: cand.record.confidence, state: cand.record.state,
        excluded: [],
      };
      if (includeValues) Object.defineProperty(appEntry, 'installSlots', { value: [] });
      apps.push(appEntry);
      let source = scanSources.get(appEntry.id);
      if (!source) {
        source = { dirs: new Set(), catalogueFiles: new Set(), deepFiles: new Map(), endpointCompanions: [] };
        scanSources.set(appEntry.id, source);
      }
      source.dirs.add(cand.dir);
      if (cand.registrations?.length) {
        for (const file of cand.registrations) source.dirs.add(path.dirname(file));
        appEntry.serviceDiscovery = true;
        appEntry.pickable = false;
        source.registrations = [...(source.registrations || []), ...cand.registrations.map(file => {
          if (cand.entry.savedCredentials && file === path.join(root, cand.entry.savedCredentials)) {
            return { file, root, savedOnly: true, stamp: 'saved-selection' };
          }
          return { file, root, ...approvedDeepFile(file, root, true) };
        })];
      }
      if (cand.needsApproval) {
        Object.assign(appEntry, { needsApproval: true, setupDir: cand.dir, confidence: 'unverified',
          configEditable: false, tier: 'uncloak', tierReason: 'Approve the configuration folder to check this app.' });
        continue;
      }
      const nativeEntry = cand.baseId && AGENT_CATALOG.find(e => e.id === cand.baseId);
      const layout = (nativeEntry || cand.entry)?.overrideLayout;
      const layoutRoot = cand.entry?.provenance === 'owner' ? cand.dir : root;
      if (layout?.kind === 'split-json' && layout.endpointFile && cand.entry?.provenance !== 'owner') {
        source.serviceConfig = { root, file: path.resolve(layoutRoot, layout.endpointFile) };
      }
      const registration = source.registrations?.length === 1 && source.registrations[0].root === root
        ? source.registrations[0] : null;
      const discovery = registration && opts.discoveryFor?.(appId, registration);
      if (discovery) source.discovery = discovery;
      const verified = discovery?.credentials === 'verified' && discovery.providerDetails &&
        (!discovery.skippedRows || Array.isArray(discovery.blockedIntegrations));
      const guard = appId === 'opencode' && layout?.kind === 'split-json' && cand.entry?.provenance !== 'owner'
        ? openCodeLayoutGuard(root, path.resolve(layoutRoot, layout.endpointFile), verified ? registration : null) : null;
      Object.defineProperty(appEntry, 'providerLayout', { value: guard, writable: true });
      // claim this candidate's discovery-time drops for the row; the count survives the sample cap.
      const COVERAGE_SAMPLE = 50;
      appEntry.excludedTotal = 0;
      for (const e of sink.skipped) {
        if (e.claimed || e.app !== appEntry.id || e.dir !== cand.dir) continue;
        e.claimed = true;
        appEntry.excludedTotal++;
        if (appEntry.excluded.length < COVERAGE_SAMPLE) {
          appEntry.excluded.push({ rel: relOf(root, e.path), reason: e.reason });
        }
      }
      const drop = (rel, reason) => {
        appEntry.excludedTotal++;
        if (appEntry.excluded.length < COVERAGE_SAMPLE) appEntry.excluded.push({ rel, reason });
      };
      const texts = [];
      const slot = { key: false, url: false };
      let unknownFormat = false;
      let parseErrors = 0;
      for (const cfg of cand.configs) {
        yield;
        source.dirs.add(path.dirname(cfg.path));
        let text = null;
        let encBuf = null;
        try {
          const st = fs.statSync(cfg.path);
          if (!st.isFile()) { drop(cfg.rel, 'read-failed'); continue; }
          if (opts.values) sweepRollbackTmps(cfg.path);
          if (st.size > MAX_FILE_BYTES && cand.deepFiles?.get(cfg.path) !== fileStamp(st)) {
            const approved = cfg.format !== 'enc-chromium' && cand.entry
              && (cand.origin === 'catalog' || cand.origin === 'manifest' || cand.entry.overrideLayout)
              && approvedDeepFile(cfg.path, cand.root);
            if (approved) source.deepFiles.set(cfg.path, { ...approved, scope: cand.root, format: cfg.format });
            drop(cfg.rel, 'size-cap');
            continue;
          }
          if (cfg.format === 'enc-chromium') encBuf = fs.readFileSync(cfg.path);
          else text = st.size > MAX_FILE_BYTES ? readApprovedDeepFile(cfg.path, fileStamp(st)) : fs.readFileSync(cfg.path, 'utf8');
          if (cfg.format !== 'enc-chromium' && text === null) { drop(cfg.rel, 'read-failed'); continue; }
          if (includeValues) fileVersions.set(cfg.path, { file: cfg.path, stamp: fileStamp(st) });
        } catch { drop(cfg.rel, 'read-failed'); continue; }
        texts.push({ full: cfg.path, text, cfg, encBuf });
        if (cfg.format === 'enc-chromium') continue; // rows + slots come from the decrypted payload below
        if (!MCP_FILE_RE.test(path.basename(String(cfg.rel || cfg.path)))) {
          const s = slotShape(cfg.format, text);
          slot.key = slot.key || s.key; slot.url = slot.url || s.url;
          if (s.parseOk === false) parseErrors++;
        }
        if (cfg.format !== 'yaml' && !EXTRACTORS[cfg.format]) {
          unknownFormat = true;
          drop(cfg.rel, 'format-unknown');
        }
      }
      for (const t of texts) {
        if (t.cfg.format !== 'enc-chromium') continue;
        const keyOf = typeof opts.encKeyProvider === 'function' ? opts.encKeyProvider : (h) => resolveEncKey(h, opts);
        let key = null;
        try { key = keyOf(cand.dir); } catch { key = null; }
        const payload = key ? encChromiumDecrypt(t.encBuf, key) : null;
        if (key && !payload) {
          try { fs.rmSync(encKeyCachePath(cand.dir), { force: true }); } catch { /* best effort */ }
        }
        if (!payload) {
          cand.record.evidence.encBlocked = 'owner session required — cannot read the encrypted store here (DPAPI key missing outside the owner session)';
          drop(t.cfg.rel, 'undecryptable');
          continue;
        }
        const { rows, slot: encSlot } = encExtract(payload);
        slot.key = slot.key || encSlot.key; slot.url = slot.url || encSlot.url;
        const rt = encChromiumDecrypt(encChromiumEncrypt(payload, key), key);
        if (rt && JSON.stringify(rt) === JSON.stringify(payload)) cand.record.evidence.encEditable = true;
        else cand.record.evidence.encBlocked = 're-encrypt round-trip failed — refusing to edit';
        t.encRows = rows;
      }
      if (!texts.length && !guard?.registration) { applyTierGate(appEntry, cand, slot, unknownFormat, parseErrors); continue; }
      // D8 stage 5: the structural join over this candidate's parsed files. Rows stay the
      // extractor's; the join only adds endpoint, pairing and sources to them.
      const structureFiles = [];
      for (const t of texts) {
        if (t.cfg.format === 'enc-chromium' || typeof t.text !== 'string') continue;
        const f = { path: t.full, format: t.cfg.format, text: t.text };
        if (t.cfg.format === 'yaml') f.bindings = extractYamlBindings(t.text);
        structureFiles.push(f);
      }
      const approvedCatalogue = overrideCatalogue(nativeEntry ? { ...cand, entry: nativeEntry } : cand, root);
      const facts = catalogueFor(approvedCatalogue.entry, approvedCatalogue.root, version => {
        source.catalogueFiles.add(version.file);
        source.dirs.add(path.dirname(version.file));
        if (includeValues) fileVersions.set(version.file, { ...version });
      });
      if (layout?.kind === 'env-yaml') {
        for (const file of structureFiles.filter(f => f.format === 'yaml')) {
          if (layout.endpointFile && file.path !== path.resolve(layoutRoot, layout.endpointFile)) continue;
          const env = structureFiles.find(f => f.format === 'env' && path.dirname(f.path) === path.dirname(file.path)
            && (!layout.keyFile || f.path === path.resolve(layoutRoot, layout.keyFile)));
          if (!env) continue;
          const contexts = providerBlocks(file).flatMap(block => block.envs);
          source.endpointCompanions.push({ profile: root, scope: cand.root, file: file.path, keyFile: env.path, contexts, format: 'yaml' });
        }
      }
      const catalogue = facts?.endpoints;
      if (discovery && layout?.kind === 'split-json') {
        source.serviceAuthFile = path.resolve(layoutRoot, layout.keyFile);
        source.serviceCatalogue = catalogue;
      }
      const targets = (facts?.builtinTargets || [])
        .filter(t => layout?.kind === 'env-yaml' ? t.env : layout?.kind === 'inline-json' && t.apiType)
        .map(t => t.env ? { ...t, ...layout.nativeEnv?.[t.env] } : t);
      if (targets.length) {
        appEntry.builtinTargets = targets;
        Object.defineProperty(appEntry, 'builtinVersion', { value: facts.version });
      }
      const structureByContext = structureJoin(structureFiles, catalogue);
      if (layout?.kind === 'split-json') appEntry.providerLayout = providerLayout(structureFiles, layout, layoutRoot, facts, guard, discovery);
      if (includeValues) appEntry.installSlots.push(...builtinSlots(structureFiles, layout, layoutRoot, catalogue, fileVersions, source.catalogueFiles));
      const applySplit = !manifestAppIds.has(appId) && splitJsonOverride(layout, structureFiles, layoutRoot, facts);
      let surfaceGroup = null;
      if (manifestAppIds.has(appId)) {
        surfaceGroup = surfaceGroups.get(appId);
        if (!surfaceGroup) { surfaceGroup = { root, files: [], records: [] }; surfaceGroups.set(appId, surfaceGroup); }
        for (const f of structureFiles) if (!surfaceGroup.files.some(x => x.path === f.path)) surfaceGroup.files.push(f);
      }
      const provUrlFor = new Map(); // providerId -> { url, file, name } | null (ambiguous)
      for (const t of texts) {
        if (t.cfg.format !== 'json') continue;
        for (const pu of jsonProviderUrls(t.text)) {
          if (!pu.id || !pu.url || countOccurrences(t.text, pu.url) !== 1) continue;
          if (provUrlFor.has(pu.id)) provUrlFor.set(pu.id, null); // two files claim the id
          else provUrlFor.set(pu.id, { url: pu.url, file: t.full, name: pu.name || null });
        }
      }
      const bindingFor = new Map(); // envName -> { baseUrl, boundFile } (exactly one distinct destination)
      const ambiguousBindings = new Set();
      {
        const byEnv = new Map();
        for (const t of texts) {
          if (t.cfg.format !== 'yaml') continue;
          for (const b of extractYamlBindings(t.text)) {
            const list = byEnv.get(b.envName) || [];
            list.push({ ...b, boundFile: t.full });
            byEnv.set(b.envName, list);
          }
        }
        for (const [envName, list] of byEnv) {
          const distinct = [...new Set(list.map(b => b.baseUrl))];
          if (distinct.length === 1 && new Set(list.map(b => b.boundFile)).size === 1) {
            // chip name (owner report 2026-12-03): several blocks may bind the same env to the
            // same url; the first (often a nameless default block like the top `model:`) must not
            // bury a later block's owner-typed `name:`. Prefer a carrier, fall back to the first.
            const winner = list.find(b => b.baseUrl === distinct[0] && b.display) || list.find(b => b.baseUrl === distinct[0]) || {};
            const modes = new Set(layout?.kind === 'env-yaml' ? list.filter(b => b.apiMode !== undefined).map(b => hermesProtocol(b.apiMode)) : []);
            bindingFor.set(envName, { baseUrl: distinct[0], boundFile: list[0].boundFile, block: winner.block || null,
              modelId: winner.modelId, display: winner.display || null, protocol: modes.size === 1 ? modes.values().next().value : undefined,
              protocolConflict: modes.size > 1 });
          } else {
            ambiguousBindings.add(envName);
          }
        }
      }
      for (const t of texts) {
        const { full, text, cfg } = t;
        let removalToken, removalStamp;
        let configEntry = appEntry.configs.find(c => c.path === full);
        if (!configEntry) {
          configEntry = { path: full, format: cfg.format, resolvable: cfg.resolvable, rel: cfg.rel, keys: [] };
          appEntry.configs.push(configEntry);
        }
        let found = [];
        try {
          const custom = layout?.customFile && full === path.resolve(layoutRoot, layout.customFile);
          found = t.encRows || (EXTRACTORS[cfg.format] || (() => []))(text, {
            onDocument: custom ? doc => { configEntry.customShape = customJsonShape(doc); } : undefined,
            opencodeAuth: layout?.kind === 'split-json' && full === path.resolve(layoutRoot, layout.keyFile),
          });
        } catch {
          configEntry.error = 'parse-failed';
          drop(cfg.rel, 'parse-failed');
          continue;
        }
        for (const k of found) {
          const cls = classifyValue(k.value, vaultView);
          // MCP DISTINCTION: mcp-server env keys are a distinct class —
          // never app API-key rows, never cloakable by the app flow (the server process reads its env
          // directly; a reference would 401). They leave the matrix as a recorded drop; the doctor's
          // mcp-keys check is their honest visibility surface.
          if (k.mcp) {
            mcpExposure.push({ app: appEntry.id, root, rel: cfg.rel, context: k.context, kind: cls.kind });
            drop(cfg.rel, 'mcp-server-env');
            continue;
          }
          // InstantForget enforcement: the CALLER may suppress rows for keys it
          // knows were deleted on purpose. storage-agnostic: the predicate decides, this file knows nothing.
          if (opts.dropKey && opts.dropKey({ file: full, rel: cfg.rel, format: cfg.format, context: k.context, value: k.value, credentialId: cls.credentialId })) continue;
          // dual URL sources (2026-11-07): declared in the key's own file (.env var or json sibling) and
          // in a yaml binding table. both are reported so the cloak can prove they agree before re-pointing
          // either (url-conflict otherwise). a proxy URL never identifies the vendor.
          const isProxy = (u) => u && isProxyUrl(u, opts.proxyUrl);
          const activeEnvUrl = (k.baseUrl && !k.baseUrlWeak) ? k.baseUrl : null;
          const weakEnvUrl = k.baseUrlWeak ? k.baseUrl : null;
          // WP6 (finding 9, narrowed by debug F1): promotion fires only from a proxy active url.
          const isLoopback = (u) => { try { return ['localhost', '127.0.0.1', '::1'].includes(new URL(u).hostname.toLowerCase().replace(/^\[|\]$/g, '')); } catch { return false; } };
          const promoted = !!activeEnvUrl && isProxy(activeEnvUrl)
            && !!k.altWeakUrl && !isProxy(k.altWeakUrl) && !isLoopback(k.altWeakUrl);
          let yamlBlockUrl = null;
          let boundFile = null;
          let providerName = k.providerName || null; // the extractor's own provider-block name (json paths / yaml blocks)
          let providerBlock = null; // the config's own provider id (the yaml block key)
          let declaredProtocol = k.apiType ? ({ 'openai-chat-completions': 'openai', 'anthropic-messages': 'anthropic' })[k.apiType] : undefined;
          let protocolConflict;
          if (cfg.format === 'env') {
            const binding = bindingFor.get(k.context);
            if (binding) {
              yamlBlockUrl = binding.baseUrl;
              k.modelId = binding.modelId;
              boundFile = binding.boundFile;
              providerBlock = binding.block || null;
              providerName = providerName || binding.display || binding.block || null;
              declaredProtocol = binding.protocol;
              protocolConflict = binding.protocolConflict;
            }
          }
          let bridgeUrl = null;
          let bridgeFile = null;
          if (cfg.format === 'json' && k.baseUrl == null && k.providerId) {
            const e = provUrlFor.get(k.providerId);
            if (e && e.url) { bridgeUrl = e.url; bridgeFile = e.file; boundFile = bridgeFile; if (!providerBlock) providerBlock = k.providerId; }
          }
          const envFileUrl = activeEnvUrl;
          const vendorUrl = [activeEnvUrl, yamlBlockUrl, bridgeUrl, weakEnvUrl].find(u => u && !isProxy(u)) || null;
          // drift chips classify on the active line, never on the promoted comment.
          const vaultRec = cls.reference ? vaultView.referenceToRecord.get(cls.reference) : null;
          const purpose = classOf(k.value);
          const toolSlot = /^(?:meshy(?:_?3d)?|brave_search|tavily|serper|firecrawl|exa|browserbase|elevenlabs|fal)_(?:api_?)?(?:key|token)$/i.test(k.context)
            || /^(?:tools|plugins|extensions|skills)(?:\.|\[)/i.test(k.context);
          if (!yamlBlockUrl && !bridgeUrl && !declaredProtocol && !vaultRec?.bindingId &&
              (toolSlot || (purpose.class === 'svc' && ['stripe', 'slack', 'github', 'supabase', 'aws'].includes(purpose.provider)))) {
            drop(cfg.rel, 'non-llm-service');
            continue;
          }
          const declaredUrl = activeEnvUrl || yamlBlockUrl || bridgeUrl || weakEnvUrl || null;
          const commentLine = k.altWeakLine ? String(text || '').split('\n')[k.altWeakLine - 1] : null;
          const baseUrl = promoted ? k.altWeakUrl : declaredUrl;
          const baseUrlWeak = promoted ? true : (!activeEnvUrl && !yamlBlockUrl && !!weakEnvUrl);
          const baseUrlLine = promoted
            ? (commentLine ? commentLine.trim() : null)
            : (baseUrlWeak ? (k.baseUrlLine || null) : null);
          // drift (build contract §5): classifyValue judges the value only, this site also knows the bound
          // URL. mismatch-ref-url: a vaulted ref pointing at a real vendor URL (401 at the vendor).
          // mismatch-raw-proxy: a raw key whose URL already points at the local proxy.
          let status = cls.status;
          let mismatch = null;
          if (status === 'cloaked' && declaredUrl && !isProxyUrl(declaredUrl, proxyUrl)) {
            status = 'mismatch-ref-url';
            mismatch = 'ref-url';
          } else if ((status === 'raw' || status === 'raw copy') && declaredUrl && isProxyUrl(declaredUrl, proxyUrl)) {
            status = 'mismatch-raw-proxy';
            mismatch = 'raw-proxy';
          }
          const keyId = keyIdOf(k.value, opts.keyIdSecret);
          // app-facing ref URL: the proxy base plus the bound destination's path, only when vaulted and paired.
          let refUrl = null;
          let upstreamHost = null;
          const upstream = (vaultRec && vaultView.upstreamByReference && vaultView.upstreamByReference.get)
            ? (vaultView.upstreamByReference.get(cls.reference) || null)
            : null;
          if (vaultRec && upstream) {
            upstreamHost = upstream.host;
            let destPath = '';
            try { destPath = new URL(upstream.baseUrl).pathname || ''; } catch { destPath = ''; }
            refUrl = proxyUrl ? `${proxyUrl}${destPath}` : null;
          }
          const rec = {
            keyId,
            mask: maskOf(k.value),
            kind: cls.kind,
            status,
            provider: vendorUrl ? providerFromUrl(vendorUrl) : (upstream ? upstreamHost : null),
            providerName, // the app's display name for this provider, null for bare env keys
            providerBlock, // the config's own provider id (yaml block key), the toggle target when no url derives one
            baseUrl,
            baseUrlWeak,
            baseUrlLine,
            refUrl: cls.kind === 'ref' ? refUrl : null,
            urlPresent: !!vendorUrl,
            context: k.context,
            provenance: `${cfg.rel} (${k.provenance})`,
            credentialId: cls.credentialId,
            reference: cls.reference,
            root,
            file: full,
            rel: cfg.rel,
            format: cfg.format,
          };
          if (k.modelId) Object.defineProperty(rec, 'observedModel', { value: k.modelId });
          if (k.templateId) Object.defineProperty(rec, 'templateId', { value: k.templateId });
          if (k.providerId) Object.defineProperty(rec, 'providerId', { value: k.providerId });
          if (declaredProtocol) Object.defineProperty(rec, 'declaredProtocol', { value: declaredProtocol });
          if (vaultRec?.bindingId && cls.kind === 'ref') {
            rec.bindingId = vaultRec.bindingId;
            rec.origin = vaultRec.origin;
            if (vaultRec.protocol) Object.defineProperty(rec, 'savedProtocol', { value: vaultRec.protocol });
            if (vaultRec.templateApi) Object.defineProperty(rec, 'savedTemplateApi', { value: vaultRec.templateApi });
            if (vaultRec.disconnected) rec.disconnected = true;
          }
          if (mismatch) rec.mismatch = mismatch; // 'ref-url' | 'raw-proxy', UI chip for the drift
          if (boundFile) rec.boundFile = boundFile; // internal only - cloak-all needs the binding file path (cross-file rewrite + rollback); stripped from public output
          if (envFileUrl) rec.envFileUrl = envFileUrl;   // destination declared in the key's own file (.env URL var / json sibling)
          if (yamlBlockUrl) rec.yamlBlockUrl = yamlBlockUrl; // destination declared in a yaml binding table block
          if (includeValues) rec.value = k.value;
          if (opts.keyIdSecret && ['raw', 'raw copy'].includes(status) && typeof text === 'string' &&
              ['env', 'json'].includes(cfg.format) && !boundFile && !providerBlock && !t.encRows) {
            removalToken ||= crypto.createHmac('sha256', opts.keyIdSecret).update(full).update('\0').update(text).digest('hex');
            rec.removalToken = removalToken;
            if (includeValues) Object.defineProperty(rec, 'removalStamp', { value: removalStamp ||= configStamp(text) });
          }
          const template = k.templateId && targets.find(t => t.id === k.templateId);
          const builtin = template || (cfg.format === 'env' && targets.find(t => t.env === k.context &&
            (!providerBlock || providerBlock === t.id) && (!declaredUrl || isProxy(declaredUrl) || sameUrlTarget(declaredUrl, t.url))));
          if (builtin) {
            rec.builtinId = builtin.id;
            rec.providerName = builtin.name;
            if (!declaredProtocol && builtin.protocol) {
              declaredProtocol = builtin.protocol;
              Object.defineProperty(rec, 'declaredProtocol', { value: declaredProtocol });
            }
          }
          if (k.templateId && !template && !declaredUrl) rec.overrideReason = 'missing-endpoint';
          const join = structureByContext.get(full + '\u0000' + k.context);
          if (join) attachStructureJoin(rec, join, root);
          if (k.overrideReason) rec.overrideReason = k.overrideReason;
          if (protocolConflict) rec.overrideReason = 'protocol-conflict';
          if (cfg.format === 'env' && ambiguousBindings.has(k.context)) rec.overrideReason = 'ambiguous-endpoint';
          if (cfg.format === 'enc-chromium' && rec.baseUrl && !k.overrideReason) {
            rec.endpointSource = 'config';
            rec.overrideSupported = true;
          }
          if (applySplit) applySplit(rec, includeValues, proxyUrl);
          if (layout && !declaredUrl && !rec.overrideReason) {
            const matches = matchingOverride(layout, structureFiles, full, cfg.format, k.context, layoutRoot);
            if (template && full === path.resolve(layoutRoot, layout.customFile || '') && k.context.endsWith('.config.access.apiKey')) {
              matches.push({ target: structureFiles.find(f => f.path === full),
                descriptor: { kind: 'inline-json', id: template.id, providerId: k.providerId, apiType: template.apiType } });
            }
            const endpointEnv = builtin?.endpointEnv;
            if (endpointEnv && !matches.length && targets.filter(t => t.env === k.context).length === 1) {
              matches.push({ target: { path: full, text }, descriptor: { kind: 'env-pair', id: builtin.id, env: k.context, endpointEnv } });
            }
            if (matches.length > 1) rec.overrideReason = 'ambiguous-endpoint';
            if (matches.length === 1) {
              const { descriptor, target, apiMode } = matches[0];
              if (apiMode && !declaredProtocol) Object.defineProperty(rec, 'declaredProtocol', { value: hermesProtocol(apiMode) });
              const url = catalogue?.get(descriptor.id.toLowerCase());
              if ((descriptor.kind === 'inline-json' && target.path !== full)
                || url === null || (rec.baseUrl && url && !sameUrlTarget(rec.baseUrl, url))) {
                rec.overrideReason = 'ambiguous-endpoint';
              } else if (!url) {
                rec.overrideReason = 'missing-endpoint';
              } else {
                rec.builtinId = descriptor.id.replace(/^builtin:/, '');
                rec.baseUrl = url;
                rec.endpointSource = 'catalogue';
                rec.urlPresent = true;
                if (!rec.provider) rec.provider = providerFromUrl(url);
                try {
                  if (descriptor.kind === 'env-pair') envEndpoint(target.text, descriptor.endpointEnv, 'http://localhost');
                  else require('./consumerOverride').plan(target.text, descriptor, 'http://localhost');
                  rec.overrideSupported = true;
                  if (includeValues) setOverride(rec, target, descriptor);
                } catch { rec.overrideReason = 'unsupported-format'; }
              }
            }
          }
          if (!declaredUrl && cls.kind === 'ref' && rec.refUrl && layout?.kind === 'inline-json' &&
              layout.customFile && full === path.resolve(layoutRoot, layout.customFile) && k.providerId &&
              !String(k.providerId).startsWith('builtin:') && !rec.overrideReason) {
            const savedApiType = rec.savedTemplateApi || (rec.savedProtocol === 'anthropic' ? 'anthropic-messages' :
              rec.savedProtocol === 'openai' ? 'openai-chat-completions' : undefined);
            const descriptor = rec.templateId
              ? { kind: 'inline-json', id: rec.templateId, providerId: k.providerId, apiType: k.apiType || savedApiType }
              : { kind: 'provider-map-json', id: k.providerId, context: k.context, reference: cls.reference };
            try {
              require('./consumerOverride').plan(text, descriptor, rec.refUrl);
              setOverride(rec, { path: full, text }, descriptor);
              rec.overrideSupported = true;
            } catch { rec.overrideReason = 'unsupported-layout'; }
          }
          configEntry.keys.push(rec);
          if (surfaceGroup) surfaceGroup.records.push(rec);
          const agg = byKeyId.get(keyId) || { keyId, value: includeValues ? k.value : null, mask: rec.mask, kind: cls.kind, occurrences: [] };
          if (includeValues && !agg.value) agg.value = k.value;
          agg.occurrences.push({ app: appEntry.id, root, file: full, rel: cfg.rel, context: k.context, format: cfg.format, status, credentialId: cls.credentialId });
          byKeyId.set(keyId, agg);
        }
      }
      applyTierGate(appEntry, cand, slot, unknownFormat, parseErrors);
    }
  }
  // F1 (external scan audit 2026-12-04): the all-profiles sweep can list the same catalog
  // app under two homes (a sandbox profile and the owner's); rememberApps is keyed by id,
  // so two rows with one id overwrite each other in the ledger. One id = one row: the
  // owner profile's row wins when known, else the first root's row (deterministic).
  const ownerRoot = opts.ownerProfile ? path.resolve(String(opts.ownerProfile)) : null;
  // one app is one row no matter which of its dirs a candidate came
  // from. Same-root rows sharing an id are MERGED (configs, keys, drops, strongest verdict);
  // only across roots does F1's owner-profile precedence still pick one row.
  const mergeAppRow = (into, from) => {
    if (from.providerLayout) {
      const prior = into.providerLayout;
      const chosen = prior && prior.file !== from.providerLayout.file ? { error: 'ambiguous-endpoint' }
        : prior?.error || prior?.providers ? prior : from.providerLayout;
      Object.defineProperty(into, 'providerLayout', { value: chosen, writable: true });
    }
    if (from.builtinTargets && !into.builtinTargets) {
      into.builtinTargets = from.builtinTargets;
      Object.defineProperty(into, 'builtinVersion', { value: from.builtinVersion });
    }
    if (includeValues) into.installSlots.push(...from.installSlots);
    const cfgSeen = new Set(into.configs.map(c => c.path));
    for (const cfg of from.configs) {
      if (cfgSeen.has(cfg.path)) continue;
      cfgSeen.add(cfg.path);
      into.configs.push(cfg);
    }
    const exSeen = new Set(into.excluded.map(e => e.rel + '\0' + e.reason));
    for (const e of from.excluded) {
      const k = e.rel + '\0' + e.reason;
      if (exSeen.has(k)) continue;
      exSeen.add(k);
      into.excluded.push(e);
    }
    into.excludedTotal = (into.excludedTotal || 0) + (from.excludedTotal || 0);
    if (from.origin === 'manifest') into.origin = 'manifest';
    if (into.builtinProviders == null) into.builtinProviders = from.builtinProviders;
    const ev = { ...(into.evidence || {}) };
    for (const [k, v] of Object.entries(from.evidence || {})) {
      if (typeof v === 'boolean') ev[k] = ev[k] === true || v === true;
      else if (ev[k] == null) ev[k] = v;
    }
    into.evidence = ev;
    into.state = (ev.pairProven || ev.insertable) ? 'actionable' : (ev.slotProven ? 'no-key' : 'detected');
    if (from.confidence === 100) into.confidence = 100;
    for (const agg of byKeyId.values()) {
      for (const o of agg.occurrences) if (o.app === from.id) o.app = into.id;
    }
  };
  {
    const byId = new Map();
    for (const app of apps) {
      if (!byId.has(app.id)) { byId.set(app.id, app); continue; }
      const cur = byId.get(app.id);
      if (path.resolve(String(app.root || '')) === path.resolve(String(cur.root || ''))) {
        mergeAppRow(cur, app);
        continue;
      }
      if (ownerRoot && path.resolve(String(app.root || '')) === ownerRoot
        && path.resolve(String(cur.root || '')) !== ownerRoot) byId.set(app.id, app);
    }
    apps.length = 0;
    apps.push(...byId.values());
  }
  for (const app of apps) {
    for (const cfg of app.configs) {
      for (const k of cfg.keys) {
        const agg = byKeyId.get(k.keyId);
        const others = [...new Set((agg ? agg.occurrences : []).map(o => o.app).filter(a => a !== app.id))];
        if (others.length) k.sharedWith = others;
      }
    }
  }
  // D8 stage 5: finish the cross-file join for each manifest app over the union of its files
  // (the enrolled dir and the catalog-declared config dir are separate candidates).
  for (const [appId, group] of surfaceGroups) {
    const entry = AGENT_CATALOG.find(e => e.id === appId);
    const layout = entry?.overrideLayout;
    const facts = catalogueFor(entry, group.root, version => {
      const source = scanSources.get(appId);
      source.catalogueFiles.add(version.file);
      source.dirs.add(path.dirname(version.file));
      if (includeValues) fileVersions.set(version.file, { ...version });
    });
    const applySplit = splitJsonOverride(layout, group.files, group.root, facts);
    const byContext = structureJoin(group.files, facts?.endpoints);
    const envTargets = new Map();
    if (layout?.kind === 'env-yaml') {
      for (const f of group.files) {
        if (f.format !== 'yaml') continue;
        const envs = new Set([...providerBlocks(f).flatMap(b => b.envs),
          ...f.bindings.map(b => b.envName)]);
        for (const env of envs) envTargets.set(env, (envTargets.get(env) || 0) + 1);
      }
    }
    for (const rec of group.records) {
      const join = byContext.get(rec.file + '\u0000' + rec.context);
      if (join) attachStructureJoin(rec, join, rec.root);
      if (rec.format === 'env' && envTargets.get(rec.context) > 1) {
        rec.overrideReason = 'ambiguous-endpoint';
        rec.overrideSupported = false;
        continue;
      }
      if (applySplit) applySplit(rec, includeValues, proxyUrl);
    }
  }
  for (const app of apps) {
    const source = scanSources.get(app.id);
    const view = source.registrations?.length === 1 && source.discovery;
    if (view) {
      if (app.providerLayout?.desktop) app.pickable = true;
      if (!view.offline) app.availableProviders = view.providers;
    }
    // Only a live selection can supply a write target or an installation template.
    let selection = view?.credentials === 'verified' ? view : null;
    if (!selection && !includeValues && opts.savedServiceRows && source.serviceConfig &&
        !app.needsApproval && !app.accountOnly) {
      const slots = savedServiceSlots(app, source, vaultView, opts.savedServiceRows(app.id, source));
      if (slots.length) selection = { slots };
    }
    if (selection) {
      app.serviceKeys = serviceKeyRows(selection, opts.keyIdSecret, app, source, vaultView, proxyUrl)
        .filter(k => !k.file || !opts.dropKey?.(k));
      app.resolvedServiceKeys = app.serviceKeys.filter(k => k.routeCount).length;
      for (const k of app.serviceKeys) {
        if (!k.builtinId || !k.capabilities.write || k.kind !== 'raw') continue;
        app.builtinTargets ||= [];
        if (!app.builtinTargets.some(t => t.id === k.builtinId)) app.builtinTargets.push({
          id: k.builtinId, name: k.providerName, url: k.baseUrl, protocol: k.declaredProtocol,
        });
      }
    }
    const unresolved = new Map();
    if (source.endpointCompanions.length) {
      for (const cfg of app.configs) for (const key of cfg.keys) {
        if (key.baseUrl || key.kind !== 'raw') continue;
        if (!unresolved.has(key.file)) unresolved.set(key.file, new Set());
        unresolved.get(key.file).add(key.context);
      }
    }
    for (const companion of source.endpointCompanions) {
      const pending = unresolved.get(companion.keyFile);
      if (companion.profile !== app.root || !pending || !companion.contexts.some(context => pending.has(context))) continue;
      const { file, scope, format } = companion;
      const check = approvedDeepFile(file, scope, true);
      if (check && opts.deepFiles?.get(app.id)?.get(file) !== check.stamp) {
        source.deepFiles.set(file, { ...check, scope, format, reason: 'missing-endpoint' });
      }
    }
    app.deepScanAvailable = !app.accountOnly && (source.deepFiles.size > 0 || !!source.registrations);
    const absent = (app.providerLayout?.competing || []).map(file => ({ file, absent: true }));
    let ready = app.serviceKeys?.filter(key => key.capabilities.write).length || 0;
    let total = app.serviceKeys?.length || 0;
    for (const cfg of app.configs) for (const k of cfg.keys) {
      if (k.serviceDuplicate) continue;
      // A companion config may supply the proxy path only after the cross-file join.
      if (k.status === 'cloaked' && k.refUrl && (k.baseUrl
          ? k.baseUrl.replace(/\/+$/, '') !== k.refUrl.replace(/\/+$/, '')
          : k.bindingId)) {
        k.status = 'mismatch-ref-url';
        k.mismatch = 'ref-url';
        const occurrence = byKeyId.get(k.keyId)?.occurrences.find(o => o.file === k.file && o.context === k.context);
        if (occurrence) occurrence.status = k.status;
      }
      const desktop = app.providerLayout?.desktop;
      if (desktop && (k.file !== app.providerLayout.file || !app.providerLayout.providers.has(k.providerId) ||
          k.context !== "providers." + k.providerId + ".settings.apiKey")) k.overrideReason = 'unsupported-layout';
      const facts = app.providerLayout?.catalogueFacts;
      const sdk = facts?.sdks.get(k.providerId || k.overridePlan?.id || k.providerBlock);
      if (sdk) Object.defineProperty(k, 'catalogueSdk', { value: sdk });
      const vendor = isProxyUrl(k.baseUrl, proxyUrl) ? vaultView.upstreamByReference?.get(k.reference)?.baseUrl : k.baseUrl;
      const protocol = consumerProtocol(app, k, vendor);
      if (protocol.error && protocol.error !== 'invalid-url' &&
          !(k.kind === 'ref' && k.status === 'cloaked')) k.overrideReason ||= protocol.error;
      if (protocol.protocol) k.apiProtocol = protocol.protocol;
      k.cloakEligibility = cloakEligibility(app, k, proxyUrl);
      total++;
      if (k.cloakEligibility.ready) ready++;
      if (includeValues) {
        const catalogues = sdk ? [facts.version.file] : k.endpointSource === 'catalogue' ? [...source.catalogueFiles] : [];
        k.configVersions = [...new Set([k.file, k.overrideFile || k.boundFile, ...catalogues])]
          .map(file => fileVersions.get(file)).filter(Boolean).concat(absent);
        if (desktop) k.configVersions.push(app.providerLayout.registration);
      }
    }
    const layout = AGENT_CATALOG.find(entry => entry.id === app.id)?.overrideLayout;
    const editable = !app.needsApproval && !app.providerLayout?.error && !app.accountOnly
      && app.pickable !== false && app.tier !== 'uncloak';
    const customFile = editable && layout?.customFile && path.resolve(app.root, layout.customFile);
    const custom = customFile && app.configs.find(c => c.path === customFile);
    const shape = customFile ? (custom?.customShape === 'empty-json' && total ? null : custom?.customShape)
      : app.providerLayout?.desktop ? 'inline-json' : app.providerLayout?.custom ? 'split-json' : layout?.kind === 'env-yaml' ? 'env-yaml'
      : app.evidence?.encEditable ? 'enc-chromium' : null;
    const canInsert = app.evidence?.insertable === true &&
      (!customFile || !!shape || (!total && !custom && !sourceMayExist(customFile)));
    app.cloakEligibility = {
      ready, total,
      createShape: editable && shape || null,
      installable: editable && (app.evidence?.encEditable === true || canInsert),
    };
    for (const k of [...app.configs.flatMap(c => c.keys), ...(app.serviceKeys || [])]) {
      if (!k.file || !k.root || k.serviceDuplicate || k.readOnly) continue;
      const { integrationPlan, matchesBinding } = require('./integrationPlan');
      const slot = integrationPlan(app, k, k.credentialId, k.baseUrl).bindingId;
      const record = k.kind === 'raw' ? vaultView.byValueId?.get(k.slot?.valueId || k.keyId)
        : vaultView.referenceToRecord.get(k.reference);
      const previous = record?.bindings?.find(b => b.id === slot);
      const saved = record && vaultView.upstreamByReference?.get(record.reference)?.baseUrl;
      if (record && k.kind === 'raw') {
        k.credentialId = record.id;
        if (previous) k.origin = previous.origin;
        if (k.source === 'service') k.capabilities.reveal = true;
        if (saved && record.pausedSlots?.includes(slot) && (!k.baseUrl || sameUrlTarget(saved, k.baseUrl))) {
          k.disconnected = true;
          k.origin = 'consumer';
          k.baseUrl ||= saved;
        }
      }
      k.slotId = slot;
      if (k.kind === 'ref' && record?.bindingId && k.status === 'cloaked' && !k.disconnected) {
        k.canRotateBinding = matchesBinding(app, k, record);
      }
      k.targetId = keyIdOf(JSON.stringify([slot, k.keyId, k.baseUrl, k.status, !!k.disconnected, k.providerId]), opts.keyIdSecret);
      const reason = k.cloakEligibility?.reason;
      const blocked = app.needsApproval || (reason && reason !== 'no-base-url-in-config');
      if (k.disconnected) k.action = 'reconnect';
      else if (k.status === 'cloaked') k.action = 'protected';
      else if (k.status === 'mismatch-ref-url' && k.kind === 'ref' && !k.baseUrl && k.refUrl &&
          k.overrideSupported === true && k.overrideFile && k.overridePlan) k.action = 'repair';
      else if (k.status === 'stale ref' || blocked || (k.kind === 'ref' && !k.baseUrl)) k.action = 'manual';
      else if (!k.baseUrl) k.action = 'endpoint';
      else if (k.status === 'mismatch-ref-url' || k.status === 'mismatch-raw-proxy' || previous) k.action = 'repair';
      else k.action = 'cloak';
    }
    app.capabilities = {
      custom: !app.accountOnly && app.tier === 'custom',
      builtin: !app.accountOnly && (app.tier === 'builtin' || app.builtinProviders > 0
        || app.configs.some(c => c.keys.some(k => k.endpointSource === 'catalogue' && k.overrideSupported))),
    };
  }
  yield;
  const publicApps = includeValues ? apps : stripValues(apps);
  // Coverage block: drops no app row could claim — candidates the discovery verdict
  // swallowed whole (P1b: no-config-hint / verdict-drop) plus their named files. Sample
  // bounded like the per-app lists; the count survives the cap.
  const unattributed = [];
  let unattributedTotal = 0;
  for (const e of sink.skipped) {
    if (e.claimed) continue;
    unattributedTotal++;
    if (unattributed.length < 500) {
      unattributed.push({
        app: e.app,
        rel: relOf(e.root, e.path),
        reason: e.reason,
      });
    }
  }
  // D8 stage 2 (owner plan 2026-12-11): the provider map is a VIEW, regenerated on every
  // scan and never read back. a failed write leaves the previous file intact and is
  // named in coverage; it never fails the scan.
  if (opts.providerMapDir && !opts.targetApps) {
    const mapWrite = writeProviderMap(opts.providerMapDir, apps, { logger: opts.logger });
    if (!mapWrite.ok) {
      unattributedTotal++;
      if (unattributed.length < 500) unattributed.push({ app: 'provider-map', rel: MAP_FILENAME, reason: 'provider-map-write-failed' });
    }
  }
  const summary = { raw: 0, cloaked: 0, stale: 0, mismatch: 0, apps: apps.length };
  for (const app of apps) for (const k of [...app.configs.flatMap(cfg => cfg.keys), ...(app.serviceKeys || [])]) {
    if (k.serviceDuplicate || k.readOnly) continue;
    if (k.disconnected || k.mismatch || k.status?.startsWith('mismatch-')) summary.mismatch++; // drift states get their own honest bucket
    else if (k.status === 'raw' || k.status === 'raw copy') summary.raw++;
    else if (k.status === 'cloaked') summary.cloaked++;
    else if (k.status === 'stale ref') summary.stale++;
  }
  const out = { apps: publicApps, byKeyId, summary, generatedAt: new Date().toISOString(), profiles: roots.length, mcpExposure, coverage: { caps: sink.caps, unattributed, unattributedTotal } };
  Object.defineProperty(out, 'callerApps', { value: apps.filter(a => !a.needsApproval)
    .map(({ id, name, bins, root }) => ({ id, name, bins, root })) });
  Object.defineProperty(out, 'scanSources', { value: scanSources });
  return out;
}

function stripValues(apps) {
  return JSON.parse(JSON.stringify(apps, (k, v) => (k === 'value' || k === 'root' || k === 'boundFile' || k === 'configVersions' ? undefined : v)));
}

// coverage paths stay relative to their root; a candidate dropped at its own dir (swept, no row)
// would otherwise render as an empty string and lose the only name it has.
function relOf(root, p) {
  const rel = path.relative(root, p).split(path.sep).join('/');
  return rel || path.basename(p);
}

function countOccurrences(text, needle) {
  return needle ? text.split(needle).length - 1 : 0;
}

// shared write discipline: encrypted backup first (never plaintext), atomic tmp+rename, byte-for-byte
// verify on re-read, roll back the moment verify fails. never throws. no backup key means REFUSED.
// A10 (audit 2026-11-28, F04-2): the sequence runs under withFileLock and the transform is re-applied to
// the bytes re-read inside it, so a concurrent edit survives. the lock binds only lock-takers, so the file
// is compared once more before the rename (CONFIG_WRITE_ATTEMPTS), then the last writer wins.
const CONFIG_WRITE_ATTEMPTS = 3;
function writeWithBackupAndVerify(file, original, updated, rollbackNeedles, opts) {
  const created = !!(opts && opts.created);
  const transform = opts && typeof opts.transform === 'function' ? opts.transform : null;
  const out = { verified: false, backupPath: null, error: null, rolledBack: false };
  const readNow = () => {
    try {
      return fs.readFileSync(file, 'utf8');
    } catch {
      // a file this write was told it would CREATE may still be absent; anything else that vanishes under
      // the lock must not be resurrected from the caller's older copy.
      if (!created) throw new Error('file-vanished-under-lock');
      return '';
    }
  };
  try {
    // scope first, outside the lock: a target outside the scanned tree is not the file the caller was told about.
    if (escapesScope(file, opts)) {
      out.error = 'target-outside-scope';
      return out;
    }
    return withConfigLock(file, () => {
      for (let attempt = 1; ; attempt++) {
        const current = readNow();
        const next = transform ? transform(current) : updated;
        if (next === current) {
          out.verified = true;
          out.backupPath = takeBackup(file, current);
          pruneBackups(file, out.backupPath);
          return out;
        }
        const tmp = `${file}.cloak-tmp-${process.pid}`;
        let backupPath;
        try {
          writeDurableSync(tmp, next);
          let movedUnder = null;
          if (attempt < CONFIG_WRITE_ATTEMPTS) {
            try { const seen = fs.readFileSync(file, 'utf8'); if (seen !== current) movedUnder = seen; } catch { /* vanished: the rename recreates it */ }
          }
          if (movedUnder !== null) {
            continue;
          }
          backupPath = takeBackup(file, current);
          // Fail closed, as before: a rewrite never runs without a backup to roll back to.
          if (!backupPath) throw new Error('backup-key-unavailable');
          out.backupPath = backupPath;
          beforePublish(file, next);
          fs.renameSync(tmp, file);
          fsyncDir(path.dirname(file));
        } finally {
          try { fs.unlinkSync(tmp); } catch { /* rename already moved it, or the write never landed */ }
        }
        // verify-after-write: the live file must equal exactly the content this write produced.
        const reread = fs.readFileSync(file, 'utf8');
        out.verified = reread === next;
        if (!out.verified) {
          out.error = 'verify-after-write-failed';

          out.rolledBack = undoWrite(file, backupPath, created, rollbackNeedles);
          if (!out.rolledBack) out.error = 'verify-after-write-failed; rollback-failed (restore backup manually)';
          return out;
        }
        pruneBackups(file, backupPath);
        return out;
      }
    });
  } catch (e) {
    out.error = String(e?.message || e).slice(0, 120);
    return out;
  }
}

// rewrite exact strings in one file, per-pair counting, backup and verify-after-write (incident fix
// 2026-11-07: summed counts let a present URL pair "pay" for a missing key pair and the write landed
// half-done). a missing pair refuses before the first byte, a failed verify rolls back. never throws.
function replaceEnvKey(text, envContext, pair) {
  const lines = text.split('\n');
  const indexes = [];
  for (let i = 0; i < lines.length; i++) {
    if (/^\s*([A-Za-z_]\w*)\s*=/.exec(lines[i])?.[1] === envContext) indexes.push(i);
  }
  const row = extractEnv(text).find(k => k.context === envContext);
  if (indexes.length !== 1 || row?.value !== pair.from) throw new Error('override-key-changed');
  const i = indexes[0];
  const split = lines[i].indexOf('=') + 1;
  lines[i] = lines[i].slice(0, split) + lines[i].slice(split).replace(pair.from, () => pair.to);
  return lines.join('\n');
}

function envEndpoint(text, name, url, remove = false) {
  if (!/^[A-Z_][A-Z0-9_]+$/.test(name)) throw new Error('invalid-env-slot');
  const hits = text.match(new RegExp('^[ \\t]*(?:export[ \\t]+)?' + name + '[ \\t]*=.*$', 'gm')) || [];
  const line = name + '=' + url + (text.includes('\r\n') ? '\r\n' : '\n');
  if (remove && hits.length === 1 && text.startsWith(line)) return text.slice(line.length);
  if (remove || hits.length) throw new Error('override-target-changed');
  return line + text;
}

function writeConsumerOverride(file, descriptor, url, remove, pair, remember, expectedStamp) {
  const result = writeWithBackupAndVerify(file, '', '', remove ? [url] : [], {
    scopeRoot: path.dirname(file),
    transform(text) {
      if (expectedStamp && configStamp(text) !== expectedStamp) throw new Error('override-target-changed');
      if (descriptor.kind === 'split-json') {
        const edit = require('./openCodeOverride').plan(text, descriptor.id, url, remove ? descriptor : null);
        if (remember && !remember({ ...descriptor, depth: edit.depth })) throw new Error('override-metadata-unavailable');
        return edit.next;
      }
      if (descriptor.kind === 'env-pair') {
        const next = envEndpoint(pair ? replaceEnvKey(text, descriptor.env, pair) : text, descriptor.endpointEnv, url, remove);
        if (remember && !remember(descriptor)) throw new Error('override-metadata-unavailable');
        return next;
      }
      let next = require('./consumerOverride').plan(text, descriptor, url, remove);
      if (pair) {
        const doc = JSON.parse(next);
        const before = descriptor.providerId
          ? doc.config.providerConfigRules.providerRules.find(r => r.providerId === descriptor.providerId)?.config.access.apiKey
          : doc.provider?.[descriptor.id]?.options?.apiKey;
        const needle = JSON.stringify(pair.from);
        if (before !== pair.from || countOccurrences(next, needle) !== 1) throw new Error('override-key-changed');
        next = next.replace(needle, () => JSON.stringify(pair.to));
      }
      if (remember && !remember(descriptor)) throw new Error('override-metadata-unavailable');
      return next;
    },
  });
  return { ...result, ok: result.verified && !result.error, replacements: 1 };
}

function writeOpenCodeOverride(file, id, url, remove, remember) {
  const result = writeWithBackupAndVerify(file, '', '', [url], {
    scopeRoot: path.dirname(file),
    transform(text) {
      const edit = require('./openCodeOverride').plan(text, id, url, remove);
      if (remember && !remember(edit.depth)) throw new Error('override-metadata-unavailable');
      return edit.next;
    },
  });
  return { ...result, ok: result.verified && !result.error, replacements: 1 };
}

function rewriteValueToFile(file, valueOrPairs, maybeReference, opts) {
  const pairs = Array.isArray(valueOrPairs)
    ? valueOrPairs
    : (maybeReference !== undefined ? [{ from: valueOrPairs, to: maybeReference }] : null);
  const result = { ok: false, verified: false, backupPath: null, replacements: 0, error: null, counts: null, rolledBack: false };
  if (!pairs || !pairs.length || pairs.some(p => !p || typeof p.from !== 'string' || typeof p.to !== 'string')) {
    result.error = 'invalid-replacements';
    return result;
  }
  try {
    const original = fs.readFileSync(file, 'utf8');
    const envContext = opts?.binding?.format === 'env' ? opts.binding.context : null;
    const counts = pairs.map((pair, index) => index === 0 && envContext
      ? extractEnv(original).filter(row => row.context === envContext && row.value === pair.from).length
      : countOccurrences(original, pair.from));
    result.counts = counts;
    if (envContext && counts[0] !== 1) {
      result.error = 'override-key-changed';
      return result;
    }
    if (opts?.jsonContext && pairs.length === 2 && counts[0] === 1 && counts[1] > 1) {
      const [key, url] = pairs;
      const transform = text => {
        if (text !== original) throw new Error('config-changed');
        const doc = JSON.parse(text);
        const context = opts.jsonContext;
        const rule = /^config\.providerConfigRules\.providerRules\[(\d+)\]\.config\.access\.apiKey$/.exec(context);
        const map = /^providers\.(.+?)\.(options\.)?apiKey$/.exec(context);
        const config = rule && doc.config.providerConfigRules.providerRules[rule[1]].config;
        const row = map && Object.hasOwn(doc.providers, map[1]) && doc.providers[map[1]];
        const slot = map?.[2] ? row?.options : row;
        const auth = config ? config.access : slot;
        const api = config ? config.api : slot;
        const field = map?.[2] ? 'baseURL' : 'baseUrl';
        if (auth?.apiKey !== key.from || api?.[field] !== url.from) throw new Error('endpoint-not-unique-in-file');
        auth.apiKey = key.to;
        api[field] = url.to;
        return JSON.stringify(doc, null, 2) + '\n';
      };
      const w = writeWithBackupAndVerify(file, original, transform(original), [key.from, url.from], { transform, scopeRoot: opts.scopeRoot });
      return { ...w, ok: w.verified, replacements: w.verified ? 2 : 0 };
    }
    if (opts && opts.requireUnique && counts.some(c => c !== 1)) {
      result.error = 'endpoint-not-unique-in-file';
      return result;
    }
    // F04-6 (audit 2026-11-28): a duplicated key line makes this row's needle legitimately absent, the
    // first row already replaced every copy. missing needle + replacement present is the wanted end state.
    if (pairs.some((pair, i) => counts[i] === 0 && !original.includes(pair.to))) {
      result.error = 'value-not-found-in-file';
      return result;
    }
    if (counts.every(c => c === 0)) {
      result.ok = true;
      result.verified = true;
      result.error = null;
      result.replacements = 0;
      result.alreadyApplied = true;
      // nothing written, but the cross-file flow rolls back from backupPath when a later leg fails.
      result.backupPath = takeBackup(file, original);
      if (result.backupPath) pruneBackups(file, result.backupPath);
      return result;
    }
    if (counts.some(c => c === 0)) result.alreadyApplied = true;
    const applyPairs = (text) => {
      if (envContext) {
        if (pairs.slice(1).some(p => countOccurrences(text, p.from) !== 1)) throw new Error('override-key-changed');
        const updated = replaceEnvKey(text, envContext, pairs[0]);
        return pairs.slice(1).reduce((acc, pair) => acc.split(pair.from).join(pair.to), updated);
      }
      if (opts?.binding) {
        const { format, context, opencodeAuth } = opts.binding;
        const matches = EXTRACTORS[format]?.(text, { opencodeAuth }).filter(k => k.context === context);
        if (matches?.length !== 1 || matches[0].value !== pairs[0].from
          || pairs.some(p => countOccurrences(text, p.from) !== 1)) throw new Error('override-key-changed');
      }
      return pairs.reduce((acc, pair) => acc.split(pair.from).join(pair.to), text);
    };
    const updated = applyPairs(original);
    if (updated === original) { result.error = 'replacement-is-noop'; return result; }
    const wv = writeWithBackupAndVerify(file, original, updated, pairs.map(p => p.from), { transform: applyPairs, scopeRoot: opts && opts.scopeRoot });
    result.backupPath = wv.backupPath;
    result.verified = wv.verified;
    result.rolledBack = wv.rolledBack;
    if (!wv.verified) { result.error = wv.error || 'write-failed'; return result; }
    result.replacements = counts.reduce((a, b) => a + b, 0);
    result.ok = true;
    return result;
  } catch (e) {
    result.error = String(e?.message || e).slice(0, 120);
    return result;
  }
}

function planYamlBlocks(text, list) {
  const blocks = [];
  const lines = text.split('\n');
  const stack = [];
  const candidates = []; // { lineIdx, envName, fromUrl, block }
  const drain = () => {
    while (stack.length) {
      const done = stack.pop();
      if (done.envName && done.baseUrlLine !== undefined) {
        candidates.push({ lineIdx: done.baseUrlLine, envName: done.envName, fromUrl: done.baseUrlVal, block: done.name });
      }
    }
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/\s+$/, '');
    const trim = line.trim();
    if (!trim || trim.startsWith('#')) continue;
    const m = /^(\s*)([A-Za-z0-9_.-]+):\s*(.*)$/.exec(line);
    if (!m) continue; // array items, multiline scalars, etc. - not bindings
    const indent = m[1].length;
    let value = (m[3] ?? '').trim();
    while (stack.length && stack[stack.length - 1].indent >= indent) {
      const done = stack.pop();
      if (done.envName && done.baseUrlLine !== undefined) {
        candidates.push({ lineIdx: done.baseUrlLine, envName: done.envName, fromUrl: done.baseUrlVal, block: done.name });
      }
    }
    if (value === '') {
      stack.push({ indent, name: m[2], baseUrlLine: undefined, baseUrlVal: null, envName: null });
      continue;
    }
    value = value.replace(/\s+#.*$/, '').replace(/^['"]|['"]$/g, '').trim();
    const cur = stack[stack.length - 1] || null;
    if (!cur) continue; // top-level scalar - nothing binds here
    if (/^base_url$/i.test(m[2])) {
      if (cur.baseUrlLine === undefined) { cur.baseUrlLine = i; cur.baseUrlVal = value; }
      continue;
    }
    if (/^key_env$/i.test(m[2])) {
      const env = value.replace(/^\$/, '').replace(/^\{|\}$/g, '');
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(env) && !cur.envName) cur.envName = env;
    }
  }
  drain();
  const edits = new Map(); // lineIdx -> { fromUrl, toUrl }
  for (const b of list) {
    let hits = 0;
    for (const t of candidates) {
      if (t.envName !== b.envVar || t.fromUrl !== b.fromUrl || edits.has(t.lineIdx)) continue;
      edits.set(t.lineIdx, { fromUrl: t.fromUrl, toUrl: b.toUrl, block: t.block });
      hits++;
    }
    blocks.push({ envVar: b.envVar, blocks: hits });
    if (hits === 0) return { updated: null, blocks, edits: 0, error: 'yaml-block-not-found' };
  }
  let missing = null;
  const updatedLines = lines.map((line, i) => {
    const edit = edits.get(i);
    if (!edit) return line;
    if (!line.includes(edit.fromUrl)) { missing = edit.fromUrl; return line; }
    return line.split(edit.fromUrl).join(edit.toUrl);
  });
  if (missing) return { updated: null, blocks, edits: edits.size, error: 'url-line-not-found' };
  const updated = updatedLines.join('\n');
  if (updated === text) return { updated, blocks, edits: edits.size, error: 'replacement-is-noop' };
  return { updated, blocks, edits: edits.size, error: null };
}

// block-scoped yaml rewrite (incident fix 2026-11-07) for hermes-shaped binding tables: for each
// { envVar, fromUrl, toUrl }, every block whose key_env names envVar and whose base_url equals fromUrl
// gets that one line re-pointed, nothing else. the walk is planYamlBlocks, shared with the extractor.
function rewriteYamlBlocks(file, bindings, opts) {
  const result = { ok: false, verified: false, backupPath: null, replacements: 0, error: null, blocks: [], rolledBack: false };
  const list = Array.isArray(bindings) ? bindings : [bindings];
  if (!list.length || list.some(b => !b || typeof b.envVar !== 'string' || typeof b.fromUrl !== 'string' || typeof b.toUrl !== 'string')) {
    result.error = 'invalid-replacements';
    return result;
  }
  try {
    const original = fs.readFileSync(file, 'utf8');
    const plan = planYamlBlocks(original, list);
    result.blocks = plan.blocks;
    if (plan.error) { result.error = plan.error; return result; }
    const wv = writeWithBackupAndVerify(file, original, plan.updated, list.map(b => b.fromUrl), {
      scopeRoot: opts && opts.scopeRoot,
      transform: (text) => {
        const again = planYamlBlocks(text, list);
        if (again.error) throw new Error(again.error);
        return again.updated;
      },
    });
    result.backupPath = wv.backupPath;
    result.verified = wv.verified;
    result.rolledBack = wv.rolledBack;
    if (!wv.verified) { result.error = wv.error || 'write-failed'; return result; }
    result.replacements = plan.edits;
    result.ok = true;
    return result;
  } catch (e) {
    result.error = String(e?.message || e).slice(0, 120);
    return result;
  }
}

// add a provider entry to an app that has none (owner demand 2026-11-25). env + yaml: key line plus a
// providers.<id> block. json: into the existing providers container, or a new top-level one. toml: a
// [providers.<id>] block that extractToml reads back as a paired key ([model_providers.<id>] if used).
// every write is atomic with a .cloakbak backup, a failure in the second file restores the first.
function undoWrite(file, backupPath, created, rollbackNeedles) {
  if (managing(file)) return false;
  // WP8c (finding 10): the declared needles reach rollbackFile and are verified on restore.
  if (!created) return rollbackFile(backupPath, file, rollbackNeedles || []);
  try { fs.unlinkSync(file); } catch { /* already gone */ }
  try { fs.unlinkSync(backupPath); } catch { /* no backup */ }
  return true;
}

// Only extend a uniform custom map. Built-in templates do not prove custom support.
function customJsonShape(doc) {
  const rules = doc?.config?.providerConfigRules?.providerRules;
  if (doc?.config?.providerConfigRules !== undefined) {
    if (doc.schemaVersion !== 1 || !Array.isArray(rules) || !Array.isArray(doc.config.providerOrder) ||
        ['providers', 'provider', 'model_providers', 'custom_providers'].some(key => key in doc) ||
        !rules.every(r => typeof r?.providerId === 'string' && r.providerId && r.config &&
          typeof r.config === 'object' && !Array.isArray(r.config))) return null;
    return new Set(rules.map(r => r.providerId)).size === rules.length ? 'provider-rules' : null;
  }
  const map = doc?.providers;
  if (!map || typeof map !== 'object' || Array.isArray(map) ||
      ['provider', 'model_providers', 'custom_providers'].some(key => key in doc)) return null;
  let shape = null;
  for (const [id, row] of Object.entries(map)) {
    if (!id || id.startsWith('builtin:') || !row || typeof row !== 'object') return null;
    const options = row.options || row;
    const url = row.options ? options.baseURL : options.baseUrl;
    if (typeof url !== 'string' || !/^https?:\/\//.test(url) || typeof options.apiKey !== 'string') return null;
    const next = row.options ? 'options-json' : 'flat-json';
    const fields = row.options ? ['name', 'options'] : ['name', 'baseUrl', 'apiKey'];
    if (Object.keys(row).some(k => !(fields.includes(k) || (k === 'model' && typeof row.model === 'string'))) || (row.options &&
        Object.keys(options).some(k => k !== 'baseURL' && k !== 'apiKey'))) return null;
    if (shape && shape !== next) return null;
    shape = next;
  }
  return shape || 'empty-json';
}

function planJsonInsert(text, { templateId, desktopPackage, customShape, apiMode, sdk, modelId, created, providerId, providerName, proxyUrl, reference }) {
  let doc;
  try { doc = JSON.parse(!text.trim() && created ? '{}' : text); } catch { return { reason: 'json-parse-failed' }; }
  if (desktopPackage) return require('./openCodeOverride').insertDesktop(doc,
    { providerId, providerName, proxyUrl, reference, modelId, desktopPackage });
  if (customShape && customJsonShape(doc) !== customShape) return { reason: 'config-changed' };
  if (customShape === 'provider-rules') {
    const { providerOrder, providerConfigRules: { providerRules } } = doc.config;
    if (!apiMode) return { reason: 'protocol-required' };
    if (providerRules.some(r => r.providerId === providerId) || providerOrder.includes(providerId)) return { reason: 'provider-exists' };
    const models = modelId ? [modelId] : [];
    providerRules.push({ providerId, providerName, ...(templateId ? { templateId } : {}), enabled: true, config: {
      group: 'standard-personal', access: { type: 'api-key', apiKey: reference },
      api: { type: apiMode, baseUrl: proxyUrl }, personalModelIds: models, modelOrder: models,
    } });
    providerOrder.push(providerId);
    return { next: JSON.stringify(doc, null, 2) + '\n' };
  }
  const CONTAINER_NAMES = ['providers', 'provider', 'model_providers', 'custom_providers'];
  let holder = CONTAINER_NAMES.map(k => doc && doc[k]).find(v => v && typeof v === 'object' && !Array.isArray(v)) || null;
  if (!holder) {
    // a json app without a providers container gains one instead of being refused.
    // refusal survives only for a container name the app already uses, or a non-object document root.
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return { reason: 'insert-shape-unknown' };
    const taken = CONTAINER_NAMES.some(k => doc[k] !== undefined && (!doc[k] || typeof doc[k] !== 'object' || Array.isArray(doc[k])));
    if (taken) return { reason: 'insert-shape-unknown' };
    doc.providers = {};
    holder = doc.providers;
  }
  if (holder[providerId]) return { next: text, exists: true };
  if (sdk && (holder !== doc.provider || 'providers' in doc)) return { reason: 'unsupported-layout' };
  if (sdk && (!modelId || doc.model !== `${providerId}/${modelId}`)) return { reason: 'config-changed' };
  holder[providerId] = customShape === 'flat-json' ? { name: providerName, baseUrl: proxyUrl, apiKey: reference }
    : { name: providerName, ...(sdk ? { npm: sdk, models: { [modelId]: { name: modelId } } } : {}),
    options: { baseURL: proxyUrl, apiKey: reference } };
  return { next: JSON.stringify(doc, null, 2) + '\n' };
}

function planTomlInsert(text, { providerId, providerName, proxyUrl, reference }) {
  const table = /(^|\n)\s*\[model_providers\]\s*(\n|$)/.test(text) ? 'model_providers' : 'providers';
  const header = `[${table}.${providerId}]`;
  const esc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (new RegExp('^\\s*\\[' + esc(table) + '\\.' + esc(providerId) + '\\]\\s*$', 'm').test(text)) {
    return { next: text, exists: true, header };
  }
  const lines = [
    header,
    'name = "' + String(providerName).replace(/["\\]/g, '') + '"',
    'base_url = "' + proxyUrl + '"',
    'api_key = "' + reference + '"',
  ];
  return { next: text.replace(/\s*$/, '') + '\n' + lines.join('\n') + '\n', header };
}

// targeted verify for one written file: the same per-file extraction the scan uses, answered
// for one reference instead of walking every profile root. enc stores decrypt first, so the
// bytes alone never count as proof. yaml carries no key rows in the scan either, so it is false.
function fileHoldsReference(file, reference, { format = null, encKey = null, expectedUrl, boundFile, sdk, providerId, modelId, apiMode, observe } = {}) {
  let buf;
  try { buf = fs.readFileSync(file); } catch { return false; }
  if (encKey) {
    const payload = encChromiumDecrypt(buf, encKey);
    if (!payload) return false;
    const { rows } = encExtract(payload);
    const hit = rows.find(r => r.value === reference && (!expectedUrl || r.baseUrl === expectedUrl));
    if (hit) observe?.(hit.context);
    return !!hit;
  }
  const text = buf.toString('utf8');
  const fmt = format && format !== 'enc-chromium' ? format
    : (/\.json$/i.test(file) ? 'json' : /\.toml$/i.test(file) ? 'toml' : 'env');
  let rows;
  try { rows = (EXTRACTORS[fmt] || (() => []))(text); } catch { return false; }
  const row = rows.find(r => r?.value === reference);
  if (!row) return false;
  if (sdk) {
    const doc = JSON.parse(text);
    const provider = doc.provider?.[providerId];
    if (provider?.npm !== sdk || provider.options?.apiKey !== reference || provider.options.baseURL !== expectedUrl) return false;
    if (doc.model !== `${providerId}/${modelId}` || provider.models?.[modelId]?.name !== modelId) return false;
  }
  if (fmt === 'json' && apiMode) {
    const rules = JSON.parse(text).config?.providerConfigRules?.providerRules;
    const entry = rules?.find(r => r.providerId === providerId)?.config;
    if (entry?.access?.apiKey !== reference || entry.api?.type !== apiMode || entry.api.baseUrl !== expectedUrl ||
        (modelId && entry.personalModelIds?.[0] !== modelId)) return false;
  }
  observe?.(row.context);
  if (!expectedUrl || !boundFile) return !expectedUrl || row.baseUrl === expectedUrl;
  const targets = extractYamlBindings(fs.readFileSync(boundFile, 'utf8')).filter(b => b.envName === row.context);
  return targets.length === 1 && (!modelId || targets[0].modelId === modelId) && targets[0].baseUrl === expectedUrl && (!apiMode || targets[0].apiMode === apiMode);
}

function insertProviderEntry(configs, opts) {
  const { providerId, providerName, envVar, reference, proxyUrl, apiMode } = opts || {};
  const out = { ok: false, reason: null, changes: [], backups: [], rollback: null };
  const undoAll = () => { for (const b of out.backups) undoWrite(b.file, b.backupPath, b.created); };
  if (!providerId || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(envVar || '') || !reference || !/^https?:\/\//.test(String(proxyUrl))) {
    out.reason = 'insert-arguments-missing';
    return out;
  }
  const byFormat = (f) => (configs || []).find(c => c.format === f && c.path);
  const envCfg = byFormat('env');
  const yamlCfg = byFormat('yaml');
  const jsonCfg = byFormat('json');
  // ---- env + yaml app -------------------------------------------------
  if (envCfg && yamlCfg) {
    // create-if-absent: a missing config is CREATED, so a never-opened install
    // becomes connectable. present-but-unreadable still refuses.
    const readOrCreate = (cfg) => {
      try { return { text: fs.readFileSync(cfg.path, 'utf8'), created: false }; } catch {
        if (fs.existsSync(cfg.path)) return null;
        return { text: '', created: true };
      }
    };
    const envRead = readOrCreate(envCfg);
    if (!envRead) { out.reason = 'env-file-unreadable'; return out; }
    const envText = envRead.text;
    if (envAssignmentRegex(envVar, 'm').test(envText)) {
      out.reason = 'env-var-exists';
      return out;
    }
    const yamlRead = readOrCreate(yamlCfg);
    if (!yamlRead) { out.reason = 'yaml-file-unreadable'; return out; }
    const yamlText = yamlRead.text;
    const providerHeader = /^providers\s*:/gm;
    const headers = [...yamlText.matchAll(providerHeader)];
    if (headers.length > 1 || (headers.length === 1 && !/^providers\s*:[ \t]*(?:#.*)?\r?$/m.test(yamlText))) {
      return { ...out, reason: 'insert-shape-unknown' };
    }
    if (providerBlocks({ text: yamlText }).some(b => b.id === providerId || b.envs.includes(envVar)) ||
        extractYamlBindings(yamlText).some(b => b.envName === envVar)) {
      out.reason = 'binding-exists';
      return out;
    }
    const block = [
      '  ' + providerId + ':',
      '    name: ' + JSON.stringify(providerName),
      ...(apiMode ? ['    api_mode: ' + apiMode] : []),
      ...(opts.modelId ? ['    default_model: ' + JSON.stringify(opts.modelId)] : []),
      '    base_url: ' + proxyUrl,
      '    key_env: ' + envVar,
    ];
    const envMarker = envAssignmentRegex(envVar, 'm');
    const envLine = envVar + '=' + reference;
    const applyEnv = (text) => (envMarker.test(text)
      ? text
      : text.replace(/\s*$/, '') + '\n' + envLine + '\n');
    const applyYaml = (text) => {
      if (extractYamlBindings(text).some(b => b.envName === envVar)) return text;
      const lines = text.split('\n');
      const top = lines.findIndex(l => /^providers\s*:[ \t]*(?:#.*)?\r?$/.test(l));
      if (top < 0) return text.replace(/\s*$/, '') + '\nproviders:\n' + block.join('\n') + '\n';
      let at = lines.length;
      for (let i = top + 1; i < lines.length; i++) {
        const l = lines[i];
        if (!l.trim() || /^\s*#/.test(l)) continue;
        if (!/^\s/.test(l)) { at = i; break; }
      }
      return [...lines.slice(0, at), ...block, ...lines.slice(at)].join('\n');
    };
    if (opts.endpointEnv) {
      const transform = text => envEndpoint(emptyEnvValue(text, envVar, reference), opts.endpointEnv, proxyUrl);
      const write = writeWithBackupAndVerify(envCfg.path, envText, transform(envText), [envLine, proxyUrl],
        { created: envRead.created, transform, scopeRoot: envCfg.root });
      if (!write.verified) return { ...out, reason: 'env-write-failed' };
      out.backups.push({ file: envCfg.path, backupPath: write.backupPath, created: envRead.created });
      out.changes.push({ file: envCfg.path, from: 'absent', to: envVar + '=<reference>' });
      out.ok = true;
      return out;
    }
    const envNext = applyEnv(envText);
    const envW = writeWithBackupAndVerify(envCfg.path, envText, envNext, [envLine], { created: envRead.created, transform: applyEnv, scopeRoot: envCfg.root });
    if (!envW.verified) { out.reason = 'env-write-failed: ' + (envW.error || 'unknown'); return out; }
    out.backups.push({ file: envCfg.path, backupPath: envW.backupPath, created: envRead.created });
    const yamlW = writeWithBackupAndVerify(yamlCfg.path, yamlText, applyYaml(yamlText), [providerId + ':', 'base_url: ' + proxyUrl, 'key_env: ' + envVar,
      ...(opts.modelId ? ['default_model: ' + JSON.stringify(opts.modelId)] : []),
      ...(apiMode ? ['api_mode: ' + apiMode] : [])], { created: yamlRead.created, transform: applyYaml, scopeRoot: yamlCfg.root });
    if (!yamlW.verified) {
      undoWrite(envCfg.path, envW.backupPath, envRead.created);
      out.backups.pop();
      out.reason = 'yaml-write-failed: ' + (yamlW.error || 'unknown');
      return out;
    }
    out.backups.push({ file: yamlCfg.path, backupPath: yamlW.backupPath, created: yamlRead.created });
    out.changes.push({ file: envCfg.path, from: 'absent', to: envVar + '=<reference>' }, { file: yamlCfg.path, from: 'absent', to: providerId + ' provider block' });
    out.ok = true;
    out.rollback = undoAll;
    return out;
  }
  // ---- json app ----------------------------------------------------------
  if (jsonCfg) {
    let text = null, jsonCreated = false;
    try { text = fs.readFileSync(jsonCfg.path, 'utf8'); } catch {
      if (fs.existsSync(jsonCfg.path)) { out.reason = 'json-parse-failed'; return out; }
      text = '{}';
      jsonCreated = true;
    }
    const shape = { templateId: opts.templateId, desktopPackage: opts.desktopPackage, customShape: opts.customShape, apiMode, sdk: opts.sdk, modelId: opts.modelId, created: jsonCreated, providerId, providerName, proxyUrl, reference };
    const plan = planJsonInsert(text, shape);
    if (plan.reason) { out.reason = plan.reason; return out; }
    if (plan.exists) { out.reason = 'provider-id-exists'; return out; }
    const w = writeWithBackupAndVerify(jsonCfg.path, text, plan.next, [reference, proxyUrl], {
      created: jsonCreated,
      scopeRoot: jsonCfg.root,
      transform: (current) => {
        const again = planJsonInsert(current, shape);
        if (again.reason) throw new Error(again.reason);
        return again.next;
      },
    });
    if (!w.verified) { out.reason = 'json-write-failed: ' + (w.error || 'unknown'); return out; }
    out.backups.push({ file: jsonCfg.path, backupPath: w.backupPath, created: jsonCreated });
    out.changes.push({ file: jsonCfg.path, from: 'absent', to: providerId + ' provider entry' });
    out.ok = true;
    out.rollback = undoAll;
    return out;
  }
  // ---- toml app (codex shape) -------------------------------------------
  const tomlCfg = byFormat('toml');
  if (tomlCfg) {
    let text = '', tomlCreated = false;
    try { text = fs.readFileSync(tomlCfg.path, 'utf8'); } catch {
      if (fs.existsSync(tomlCfg.path)) { out.reason = 'toml-file-unreadable'; return out; }
      tomlCreated = true;
    }
    const shape = { providerId, providerName, proxyUrl, reference };
    const plan = planTomlInsert(text, shape);
    if (plan.exists) { out.reason = 'provider-id-exists'; return out; }
    const header = plan.header;
    const w = writeWithBackupAndVerify(tomlCfg.path, text, plan.next, [header, 'base_url = "' + proxyUrl + '"', 'api_key = "' + reference + '"'], {
      created: tomlCreated,
      scopeRoot: tomlCfg.root,
      transform: (current) => {
        const again = planTomlInsert(current, shape);
        if (again.exists) return current;
        return again.next;
      },
    });
    if (!w.verified) { out.reason = 'toml-write-failed: ' + (w.error || 'unknown'); return out; }
    out.backups.push({ file: tomlCfg.path, backupPath: w.backupPath, created: tomlCreated });
    out.changes.push({ file: tomlCfg.path, from: 'absent', to: header + ' provider block' });
    out.ok = true;
    out.rollback = undoAll;
    return out;
  }
  out.reason = 'insert-unsupported-format';
  return out;
}

module.exports = { takeBackup, planProviderRemoval, removeProvider, fillEmptySlot, insertProviderEntry, fileHoldsReference, scanApps, stripValues, rewriteValueToFile, rewriteYamlBlocks, rollbackFile, sweepRollbackTmps, wrapBackup, unwrapBackup, setBackupKeyProvider, isKeyShaped, isProxyUrl, scanAppsCooperatively, profileRoots, ownerProfileRoots, extractEnv, sameUrlTarget, extractYamlBindings, REF_PATTERN, readLocalStateKey, resolveEncKey, encHomeOf, encChromiumDecrypt, encChromiumEncrypt, encExtract, encWriteProviders, encCloakWrite, encRollbackFile, encKeyCachePath, countBuiltinCatalogue, writeProof };
module.exports.serviceKeyMetadata = (value, secret) => ({
  valueId: keyIdOf(value, secret),
  mask: REF_PATTERN.test(value) || !value.startsWith('CLOAK_REF_') ? maskOf(value) : MASK_BULLETS,
});
module.exports.writeOpenCodeOverride = writeOpenCodeOverride;
module.exports.writeConsumerOverride = writeConsumerOverride;
module.exports.configUrlConflict = configUrlConflict;
