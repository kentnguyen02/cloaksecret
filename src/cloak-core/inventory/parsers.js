'use strict';

const { isKeyShaped } = require('../keyShape');
const { REF_PATTERN } = require('../reference');
const { MCP_KEY_RE } = require('./matching');

// account-token field names: access/refresh/id tokens are account session
// material, never swappable keys. mirrors agentDiscovery's OAUTH_NAME_RE, keep the two in agreement.
const OAUTH_FIELD_RE = /^(access|refresh|id)[_-]?token$|^(access|refresh|id)token$|^(claudeAiOauth|oauth|tokens|session[_-]?token|expiry[a-z_]*)$/i;
const MAX_DEPTH = 8;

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

const EXTRACTORS = { env: extractEnv, json: extractJson, toml: extractToml };

module.exports = { extractEnv, extractJson, jsonProviderUrls, extractYamlBindings, EXTRACTORS };
