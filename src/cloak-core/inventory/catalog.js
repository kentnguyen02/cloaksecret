'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { isKeyShaped } = require('../keyShape');
const { fileStamp, exactConfigFile } = require('../agentDiscovery');
const { CLOAK_PROTOCOLS } = require('../endpointProtocol');
const { endpointsFromCatalogue } = require('../builtinEndpoints');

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

module.exports = { CATALOGUE_SDKS, countBuiltinCatalogue, catalogueFor, overrideCatalogue };
