'use strict';

// D8 stage 1 (owner plan 2026-12-11): structural predicates over parsed trees.
// P1 co-location: one object holds a secret-shaped string and an http(s) string.
// P2 id-linkage: a secret and a URL share a map key or id across scopes or files.
// Parsing stays formatOf's job: json trees, env lines, yaml slots/bindings (yaml has no tree).
const { detectSecrets } = require('./detector');
const { endpointForProvider } = require('./builtinEndpoints');

const HTTP_RE = /^https?:\/\//i;

// field names that describe a value, never identify a provider block.
const GENERIC_ID_KEYS = new Set([
  'type', 'value', 'values', 'option', 'options', 'env', 'environment', 'config', 'configs',
  'setting', 'settings', 'header', 'headers', 'model', 'models', 'name', 'displayname',
  'display_name', 'key', 'keys', 'apikey', 'api_key', 'token', 'tokens', 'secret', 'secrets',
  'password', 'passwd', 'url', 'urls', 'baseurl', 'base_url', 'endpoint', 'endpoints',
  'provider', 'providers', 'data', 'id', 'auth', 'credential', 'credentials', 'mcp',
  'mcpservers', 'mcp_servers', 'server', 'servers', 'version',
]);

const ENV_SUFFIX_RE = /[_-](?:API[_-]?KEY|KEY|TOKEN|SECRET|PASSWORD|BASE[_-]?URL|URL|ENDPOINT)$/i;

function isHttpUrl(v) {
  return typeof v === 'string' && HTTP_RE.test(v.trim());
}

// The value is judged in its own field context, so the D7 id cut applies to the name
// exactly as in a text scan: projectId stays silent, key/credentialRef/API_KEY stay visible.
function secretShape(name, value) {
  if (typeof value !== 'string' || !value || isHttpUrl(value)) return null;
  const probe = JSON.stringify({ [String(name == null ? '' : name)]: value });
  const found = detectSecrets(probe);
  return found.find(f => value.includes(f.value)) || null;
}

function stemOf(name) {
  const s = String(name == null ? '' : name);
  const m = ENV_SUFFIX_RE.exec(s);
  if (!m) return null;
  return s.slice(0, m.index) || null;
}

function row(provider, value, endpoint, pairing, keyFile, endpointFile, endpointSource, context) {
  return { provider, value, endpoint, pairing, keyFile, endpointFile, endpointSource, context };
}

function slotPath(parts) {
  return parts.reduce((path, part) => typeof part === 'number' ? path + '[' + part + ']' :
    (path ? path + '.' : '') + part, '');
}

function blockId(pathArr) {
  for (let i = pathArr.length - 1; i >= 0; i--) {
    const k = String(pathArr[i]).toLowerCase();
    if (!GENERIC_ID_KEYS.has(k) && !/^\d+$/.test(k)) return pathArr[i];
  }
  return null;
}

// ---- P1: co-location ------------------------------------------------------------------

function p1ProviderBlocks(tree, filePath) {
  const rows = [];
  const walk = (node, pathArr) => {
    if (Array.isArray(node)) {
      node.forEach((item, index) => walk(item, pathArr.concat(index)));
      return;
    }
    if (!node || typeof node !== 'object') return;
    const secrets = [];
    const urls = [];
    for (const [k, v] of Object.entries(node)) {
      if (typeof v === 'string') {
        if (isHttpUrl(v)) urls.push(v.trim());
        else if (secretShape(k, v)) secrets.push({ key: k, value: v });
      } else if (v && typeof v === 'object') {
        walk(v, pathArr.concat(k));
      }
    }
    const distinct = [...new Set(urls)];
    // one destination per block: several URLs are ambiguous, so nothing pairs.
    if (!secrets.length || distinct.length !== 1) return;
    const provider = blockId(pathArr);
    for (const s of secrets) {
      rows.push(row(provider, s.value, distinct[0], 'co-location', filePath, filePath, 'config', slotPath(pathArr.concat(s.key))));
    }
  };
  walk(tree, []);
  return rows;
}

// yaml has no tree: the caller supplies slots and P1 groups them by block.
function p1SlotBlocks(slots, filePath) {
  const groups = new Map();
  for (const s of slots || []) {
    if (!s || typeof s.value !== 'string') continue;
    const block = s.block == null ? '' : String(s.block);
    const g = groups.get(block) || { secrets: [], urls: [] };
    if (isHttpUrl(s.value)) g.urls.push(s.value.trim());
    else if (secretShape(s.name, s.value)) g.secrets.push({ name: s.name, value: s.value });
    groups.set(block, g);
  }
  const rows = [];
  for (const [block, g] of groups) {
    const distinct = [...new Set(g.urls)];
    if (!g.secrets.length || distinct.length !== 1) continue;
    for (const s of g.secrets) {
      rows.push(row(block || null, s.value, distinct[0], 'co-location', filePath, filePath, 'config', [block, s.name].filter(Boolean).join('.')));
    }
  }
  return rows;
}

// ---- P2: id-linkage -------------------------------------------------------------------

function flattenTree(node, pathArr, out, inheritedIds) {
  if (Array.isArray(node)) {
    for (const [index, item] of node.entries()) {
      if (typeof item === 'string') out.push({ path: pathArr.concat(index), name: pathArr[pathArr.length - 1] || null, value: item, ids: inheritedIds.slice() });
      else flattenTree(item, pathArr.concat(index), out, inheritedIds);
    }
    return;
  }
  if (!node || typeof node !== 'object') return;
  const localIds = [];
  for (const field of ['id', 'name', 'provider']) {
    if (typeof node[field] === 'string' && node[field]) localIds.push(node[field]);
  }
  const ids = inheritedIds.concat(localIds);
  for (const [k, v] of Object.entries(node)) {
    if (typeof v === 'string') out.push({ path: pathArr.concat(k), name: k, value: v, ids: ids.slice() });
    else flattenTree(v, pathArr.concat(k), out, ids);
  }
}

function entriesOf(file) {
  const out = [];
  if (!file || !file.path) return out;
  const base = { file: file.path };
  if (file.format === 'json') {
    let tree = file.tree;
    if (tree === undefined && typeof file.text === 'string') {
      try { tree = JSON.parse(file.text); } catch { return out; }
    }
    if (tree !== undefined) flattenTree(tree, [], out, []);
  } else if (file.format === 'env') {
    for (const line of String(file.text || '').split(/\r?\n/)) {
      const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
      if (!m) continue;
      let value = m[2].trim();
      if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) value = value.slice(1, -1);
      out.push({ path: [m[1]], name: m[1], value, ids: [] });
    }
  } else if (file.format === 'yaml') {
    for (const b of file.bindings || []) {
      if (!b || !isHttpUrl(b.baseUrl)) continue;
      out.push({ path: [b.block, 'base_url'].filter(x => x != null), name: 'base_url', value: b.baseUrl, ids: [b.block, b.envName].filter(x => x != null) });
    }
    for (const s of file.slots || []) {
      if (!s || typeof s.value !== 'string') continue;
      out.push({ path: [s.block, s.name].filter(x => x != null), name: s.name, value: s.value, ids: s.block != null ? [s.block] : [] });
    }
  }
  return out.map(e => ({ ...base, ...e }));
}

function idsOf(entry) {
  const ids = [];
  const add = (x) => {
    const k = String(x == null ? '' : x).trim().toLowerCase();
    if (!k || GENERIC_ID_KEYS.has(k) || ids.includes(k)) return;
    ids.push(k);
  };
  for (let i = entry.path.length - 1; i >= 0; i--) if (typeof entry.path[i] === 'string') add(entry.path[i]);
  for (const x of entry.ids || []) add(x);
  add(stemOf(entry.name));
  return ids;
}

function classify(entry) {
  if (isHttpUrl(entry.value)) return { ...entry, kind: 'url', endpoint: entry.value.trim() };
  if (secretShape(entry.name, entry.value)) return { ...entry, kind: 'secret' };
  return { ...entry, kind: 'other' };
}

function p2IdLinkage(files, opts = {}) {
  const entries = [];
  for (const file of files || []) entries.push(...entriesOf(file).map(classify));
  const secrets = entries.filter(e => e.kind === 'secret');
  const urls = entries.filter(e => e.kind === 'url');
  const rows = [];
  for (const s of secrets) {
    const sIds = idsOf(s);
    if (!sIds.length) continue;
    let joined = null;
    let conflict = false;
    for (const id of sIds) {
      const hits = urls.filter(u => idsOf(u).includes(id));
      if (!hits.length) continue;
      const distinct = [...new Set(hits.map(u => u.endpoint))];
      // A catalogue default cannot resolve conflicting config destinations.
      if (distinct.length === 1) joined = { id, endpoint: distinct[0], file: hits.find(u => u.endpoint === distinct[0]).file };
      else conflict = true;
      break;
    }
    if (conflict) continue;
    if (joined) {
      rows.push(row(joined.id, s.value, joined.endpoint, 'id-linkage', s.file, joined.file, 'config', slotPath(s.path)));
      continue;
    }
    for (const id of sIds) {
      const endpoint = endpointForProvider(opts.catalogue, id);
      if (!endpoint) continue;
      rows.push(row(id, s.value, endpoint, 'id-linkage', s.file, null, 'catalogue', slotPath(s.path)));
      break;
    }
  }
  return rows;
}

// ---- both predicates over one app surface ----------------------------------------------

function matchStructure(surface = {}) {
  const files = surface.files || [];
  const rows = [];
  const paired = new Set();
  for (const f of files) {
    if (!f || !f.path) continue;
    let p1 = [];
    if (f.format === 'json') {
      let tree = f.tree;
      if (tree === undefined && typeof f.text === 'string') {
        try { tree = JSON.parse(f.text); } catch { continue; }
      }
      if (tree !== undefined) p1 = p1ProviderBlocks(tree, f.path);
    } else if (f.format === 'yaml') {
      p1 = p1SlotBlocks(f.slots || [], f.path);
    }
    for (const r of p1) {
      rows.push(r);
      paired.add(r.keyFile + '\u0000' + r.context);
    }
  }
  for (const r of p2IdLinkage(files, { catalogue: surface.catalogue })) {
    if (paired.has(r.keyFile + '\u0000' + r.context)) continue;
    rows.push(r);
  }
  return rows;
}

// Resolve each model independently. A provider can have several model destinations.
function serviceBlocked(view, integration) {
  if (!view) return true;
  if (!view.skippedRows) return false;
  return !Array.isArray(view.blockedIntegrations) || view.blockedIntegrations.includes(integration);
}

function resolveServiceRoutes(routes) {
  const { resolveProtocol, CLOAK_PROTOCOLS } = require('./endpointProtocol');
  const resolved = new Map();
  const routeViews = routes.map(route => {
    const result = route.baseUrl && route.model && route.protocol &&
      resolveProtocol({ url: route.baseUrl, declared: route.protocol });
    if (!CLOAK_PROTOCOLS.has(result?.protocol)) return { ...route, support: 'unsupported' };
    if (!resolved.has(route.integration)) resolved.set(route.integration, []);
    resolved.get(route.integration).push({ ...route, protocol: result.protocol });
    return { ...route, support: 'supported' };
  });
  return { resolved, routeViews };
}

module.exports = {
  resolveServiceRoutes, serviceBlocked,
  secretShape, p1ProviderBlocks, p1SlotBlocks, p2IdLinkage, matchStructure,
};
