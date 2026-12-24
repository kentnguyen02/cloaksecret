'use strict';

const crypto = require('node:crypto');
const { REF_PATTERN } = require('../reference');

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

// ---- slot shape ------------------------------------------
// what the config lets the owner PUT IN: a key slot and/or an endpoint slot, counted even when empty
// (`providers: {}` is a provider map). MCP blocks and *mcp*.json files name servers, not providers.
const MCP_FILE_RE = /^\.?mcp([_-]?config)?\.jsonc?$/i;
const MCP_KEY_RE = /^mcp([_-]?servers?)?([._-]|$)/i; // json keys / toml sections (mcpServers, mcp_servers.cloak.env)
const SLOT_KEY_RE = /(^|[_-])(api[_-]?keys?|apikey|credentials?|credential[_-]?refs?|key[_-]?envs?|keys?|tokens?|secrets?)$/i;
const SLOT_URL_RE = /(^|[_-])(base[_-]?urls?|baseurl|endpoints?|urls?)$/i;
const PROVIDER_MAP_RE = /^(providers?|model[_-]?providers?|custom[_-]?providers?)$/i;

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

const serviceKeyMetadata = (value, secret) => ({
  valueId: keyIdOf(value, secret),
  mask: REF_PATTERN.test(value) || !value.startsWith('CLOAK_REF_') ? maskOf(value) : MASK_BULLETS,
});

module.exports = {
  MCP_KEY_RE, MASK_BULLETS, keyIdOf, isProxyUrl, MCP_FILE_RE, slotShape, applyTierGate, classifyValue,
  maskOf, sameUrlTarget, cloakEligibility, serviceKeyMetadata, configUrlConflict,
};
