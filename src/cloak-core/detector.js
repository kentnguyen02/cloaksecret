'use strict';

// local secret detector. offline, heuristic, best-effort.
// findings: [{ start, end, value, kind, provider, confidence }]. never transmits, stores or logs the text.

const CHAR_CLASS = /[A-Za-z0-9+/=_.:@~-]/;
const { isReference } = require('./reference');

// every quantifier is bounded: unbounded runs go quadratic on a long single-token paste.
const PROVIDER_PATTERNS = [
  { provider: 'openai', kind: 'api-key', confidence: 'high',
    re: /\bsk-(?!(?:test|live)_)(?!ant-)(?!or-v1-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,400}\b/g },
  { provider: 'anthropic', kind: 'api-key', confidence: 'high',
    re: /\bsk-ant-(?:api|admin)?\d{0,3}-[A-Za-z0-9_-]{20,400}\b/g },
  { provider: 'openrouter', kind: 'api-key', confidence: 'high',
    re: /\bsk-or-v1-[a-f0-9]{40,100}\b/g },
  { provider: 'github', kind: 'api-key', confidence: 'high',
    re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b/g },
  { provider: 'gitlab', kind: 'api-token', confidence: 'high',
    re: /\bglpat-[A-Za-z0-9_-]{20,100}\b/g },
  { provider: 'google', kind: 'api-key', confidence: 'high',
    re: /\b(?:AIza[0-9A-Za-z_-]{35}|AQ\.[0-9A-Za-z_-]{20,100})\b/g },
  { provider: 'aws', kind: 'access-key', confidence: 'high',
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { provider: 'stripe', kind: 'api-key', confidence: 'high',
    re: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{20,200}\b/g },
  { provider: 'slack', kind: 'api-token', confidence: 'high',
    re: /\bxox[baprs]-[A-Za-z0-9-]{10,200}\b/g },
  { provider: 'huggingface', kind: 'api-token', confidence: 'high',
    re: /\bhf_[A-Za-z0-9]{20,200}\b/g },
  { provider: 'npm', kind: 'api-token', confidence: 'high',
    re: /\bnpm_[A-Za-z0-9]{20,200}\b/g },
  { provider: 'telegram', kind: 'bot-token', confidence: 'high',
    re: /\b\d{8,10}:AA[A-Za-z0-9_-]{30,100}\b/g },
  { provider: 'sendgrid', kind: 'api-key', confidence: 'high',
    re: /\bSG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{30,64}\b/g },
  { provider: 'digitalocean', kind: 'api-token', confidence: 'high',
    re: /\bdo[opr]_v1_[a-f0-9]{64}\b/g },
  { provider: 'supabase', kind: 'api-token', confidence: 'high',
    re: /\bsb_secret_[A-Za-z0-9_-]{20,100}\b/g },
  { provider: 'mailgun', kind: 'api-key', confidence: 'high',
    re: /\bkey-[0-9a-f]{32}\b/g },
  { provider: 'twilio', kind: 'api-key', confidence: 'high',
    re: /\bSK[0-9a-f]{32}\b/g },
  { provider: 'jwt', kind: 'jwt', confidence: 'medium',
    re: /\beyJ[A-Za-z0-9_-]{10,2048}\.[A-Za-z0-9_-]{10,4096}\.[A-Za-z0-9_-]{5,2048}\b/g },
  { provider: 'pem', kind: 'private-key', confidence: 'high',
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:(?!-----BEGIN)[\s\S]){20,16000}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/g },
  { provider: 'connection-string', kind: 'connection-string', confidence: 'high',
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver):\/\/[^\s:@/'"<>]{1,100}:[^\s@/'"<>]{3,200}@[^\s'"<>]{1,300}/g },
  { provider: 'gcp-service-account', kind: 'service-account-json', confidence: 'high',
    re: /\{(?=[^{}]{0,8000}"type"\s*:\s*"service_account")(?=[^{}]{0,8000}"private_key"\s*:)[^{}]{20,8000}\}/g },
  { provider: 'generic', kind: 'api-key', confidence: 'high',
    re: /\b(?:msy_|lrsk-|rv_|xpl_|fm_|sk-cs4-)[A-Za-z0-9_-]{8,200}\b/g },
];

// name=value / "name": "value" / authorization: bearer. lengths capped and the bare name must start at
// a run boundary, which keeps the scan linear. the d flag gives exact capture spans (H1, audit 2026-11-12).
const ASSIGNMENT_RE = /(?:(["'])((?:(?!\1)[^\n]){0,100})\1|(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,100}))[ \t]{0,20}[:=][ \t]{0,20}(?:(["'])((?:(?!\4)[^\n]){0,700})\4|([^\s,;)"'`]{1,700}))/gd;
const BEARER_RE = /\b(?:Authorization|authorization)["']?\s{0,20}[:=]\s{0,20}["']?Bearer\s{1,20}([A-Za-z0-9._~+/=-]{16,700})/gi;

const SECRET_NAME_RE = /(API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_?KEY|ACCESS_?KEY|AUTH|CREDENTIAL|APIKEY)/i;

const QUERY_SECRET_NAME_RE = /^(?:key|api_?key|apikey|token|secret|password|passwd|access[-_]?key|private[-_]?key|auth|credentials?|signature|sig|session|bearer|jwt)$/i;

const URL_TOKEN_RE = /\b[A-Za-z][A-Za-z0-9+.-]{1,24}:\/\/[^\s'"<>]{0,2000}/g;

const PLACEHOLDER_RE = /^(<[^>]+>|\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z0-9_+%]+%|process\.env\.[A-Za-z0-9_]+|os\.environ.*|your[-_].*|.*[-_]here|.*[-_]placeholder|changeme|change-me|xxx+|x{8,}|\*+|\.+|example|test|none|null|true|false|not[-_]?set|replace[-_]?me|dummy|sample|redacted|\[.*\]|\{\{.*\}\})$/i;

// matches the store's limit, so a structured credential found here can always be vaulted (M10, audit 2026-11-12).
const MAX_PATTERN_VALUE_CHARS = 16384;

function shannonEntropy(str) {
  if (!str.length) return 0;
  const counts = new Map();
  for (const ch of str) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / str.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function hasMixedClasses(str) {
  return /[a-z]/.test(str) && /[A-Z0-9]/.test(str) || /[A-Z]/.test(str) && /[0-9]/.test(str) || (/[a-z]/.test(str) && /[0-9]/.test(str) && str.length >= 20);
}

function isPlausibleSecretValue(v, maxLen = 600) {
  if (!v || v.length < 8) return false;
  if (v.length > maxLen) return false;
  if (PLACEHOLDER_RE.test(v.trim())) return false;
  if (/^CLOAK_REF_/.test(v)) return false;
  if (/^https?:\/\//i.test(v) && !/\/\/[^/:@]+:[^/@]+@/.test(v)) return false; // plain URL, not user:pass@
  const chars = new Set(v);
  if (chars.size <= 2) return false;
  if (!/[A-Za-z0-9]/.test(v)) return false;
  return true;
}

function pushFinding(out, seen, start, end, value, kind, provider, confidence, maxLen = 600) {
  if (!isPlausibleSecretValue(value, maxLen)) return;
  const key = `${start}:${end}`;
  if (seen.has(key)) return;
  seen.add(key);
  out.push({ start, end, value, kind, provider, confidence });
}

function scanProviders(text, out, seen) {
  for (const p of PROVIDER_PATTERNS) {
    p.re.lastIndex = 0;
    let m;
    while ((m = p.re.exec(text)) !== null) {
      if (m[0].length === 0) { p.re.lastIndex++; continue; }
      pushFinding(out, seen, m.index, m.index + m[0].length, m[0], p.kind, p.provider, p.confidence, MAX_PATTERN_VALUE_CHARS);
    }
  }
}

function scanAssignmentsIn(text, off, out, seen, queryMode) {
  ASSIGNMENT_RE.lastIndex = 0;
  let m;
  while ((m = ASSIGNMENT_RE.exec(text)) !== null) {
    const name = (m[2] !== undefined ? m[2] : m[3]) || '';
    const valueGroup = m[5] !== undefined ? 5 : 6;
    const rawValue = m[valueGroup];
    if (rawValue === undefined || !name) continue;
    const nameOk = SECRET_NAME_RE.test(name) || (queryMode === true && QUERY_SECRET_NAME_RE.test(name));
    if (!nameOk) continue;
    const trimmed = rawValue.trim();
    if (!isPlausibleSecretValue(trimmed)) continue;
    let kind = 'assigned-secret';
    let value = trimmed;
    // H1 (audit 2026-11-12): the span comes from the capture group's own indices, correct for quoted values too.
    let valueStart = m.indices[valueGroup][0] + (rawValue.length - rawValue.trimStart().length);
    // a value like "Bearer <token>": extract the token itself for precise matching.
    const bearerVal = /^Bearer\s+(\S+)$/i.exec(trimmed);
    if (bearerVal) {
      value = bearerVal[1];
      valueStart += trimmed.length - value.length; // the token is the tail of the trimmed value
      kind = 'bearer-token';
      if (!isPlausibleSecretValue(value)) continue;
    }
    const lowEntropyOK = value.length >= 12 && !/^\d+$/.test(value);
    const entropy = shannonEntropy(value);
    if (!lowEntropyOK || entropy < 2.2) continue;
    const provider = guessProviderFromName(name);
    pushFinding(out, seen, off + valueStart, off + valueStart + value.length, value, kind, provider, 'high');
  }
}

function scanAssignments(text, out, seen) {
  BEARER_RE.lastIndex = 0;
  let m;
  while ((m = BEARER_RE.exec(text)) !== null) {
    const valStart = m.index + m[0].length - m[1].length;
    pushFinding(out, seen, valStart, valStart + m[1].length, m[1], 'bearer-token', 'generic', 'high');
  }
  scanAssignmentsIn(text, 0, out, seen, false);
  // url-query rescan (audit 2026-11-20): inside scheme://...?param=SECRET the first match swallows the
  // whole url, so the query is rescanned. & and # become spaces to keep every reported span aligned.
  URL_TOKEN_RE.lastIndex = 0;
  while ((m = URL_TOKEN_RE.exec(text)) !== null) {
    if (m[0].length === 0) { URL_TOKEN_RE.lastIndex++; continue; }
    const qIdx = m[0].indexOf('?');
    if (qIdx < 0) continue;
    const query = m[0].slice(qIdx).replace(/[&#]/g, ' ');
    scanAssignmentsIn(query, m.index + qIdx, out, seen, true);
  }
}

function guessProviderFromName(name) {
  const n = name.toUpperCase();
  if (n.includes('OPENAI')) return 'openai';
  if (n.includes('ANTHROPIC') || n.includes('CLAUDE')) return 'anthropic';
  if (n.includes('GITHUB')) return 'github';
  if (n.includes('GOOGLE') || n.includes('GEMINI')) return 'google';
  if (n.includes('AWS') || n.includes('AMAZON')) return 'aws';
  if (n.includes('STRIPE')) return 'stripe';
  if (n.includes('SLACK')) return 'slack';
  if (n.includes('HUGGING') || n.includes('HF_')) return 'huggingface';
  // no unambiguous token prefix for these, so they are attributed only when the name says so.
  if (n.includes('CLOUDFLARE') || n.includes('CF_API')) return 'cloudflare';
  if (n.includes('VERCEL')) return 'vercel';
  return 'generic';
}

// the assignment name nearest before a value, bounded lookback. null when the token is
// not a value (a bare map key, a path segment, prose).
function assignmentNameBefore(text, at) {
  const head = text.slice(Math.max(0, at - 120), at);
  const m = /([A-Za-z_][A-Za-z0-9_.-]{0,40})["']?\s*[:=]\s*["']?$/.exec(head);
  return m ? m[1] : null;
}

function scanEntropy(text, out, seen) {
  const len = text.length;
  let i = 0;
  while (i < len) {
    const ch = text[i];
    if (!/[A-Za-z0-9+/=_-]/.test(ch)) { i++; continue; }
    let j = i;
    while (j < len && CHAR_CLASS.test(text[j])) j++;
    const token = text.slice(i, j);
    i = j;
    if (token.length < 24 || token.length > 200) continue;
    if (isReference(token)) continue;                              // only a REAL reference is ours; a substring is a secret
    if (token.includes('=')) continue;                              // prevents NAME=value swallowing the provider's own finding
    if (token.includes('://')) continue;
    // a token carrying a host shape (domain.tld/path, host:port/path, name@host) is an address, not a key
    // (owner hit 2026-11-15). credentials inside a url query are recovered by the rescan above.
    if (/\.[A-Za-z]{2,24}\//.test(token) || /:\d+\//.test(token) || /@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+/.test(token)) continue;
    // A (owner hit 2026-11-18): a filesystem path is a location, never a credential. drive-letter, UNC, or
    // a separator ending in ".ext" never appears in a real key.
    if (/^[A-Za-z]:[\\/]/.test(token) || /^\\\\/.test(token)) continue;
    if (token.includes('/') && /\.[A-Za-z0-9]{1,12}$/.test(token)) continue;
    // A2 (owner hit 2026-12-09): a path with a line citation tail (path/file.ext:330-352) ends in
    // digits, so the A tail guard misses it. key on the shape instead: separator + dotted extension
    // anywhere in the token is a location; no opaque key carries a /segment.ext run.
    if (token.includes('/') && /\/[A-Za-z0-9_.-]{1,120}\.[A-Za-z0-9]{1,12}(:\d+(-\d+)?)?$/.test(token)) continue;
    if (token.includes('\\')) continue; // windows path the drive guard never saw: the tokenizer splits at ':'
    // T1 (owner plan 2026-11-15): public by construction, cloaking them damages the service.
    if (/^AAAA[A-Za-z0-9+/]+={0,2}$/.test(token)) continue;   // openssh public-key body: the wire length prefix makes base64 chars 1-4 "AAAA"
    if (token.startsWith('arn:')) continue;                   // cloud resource ID (arn:aws:iam::account:role/X)
    if (token.startsWith('projects/')) continue;              // GCP resource path (projects/X/topics/Y)
    if (/sha256:[0-9a-f]{32,}/.test(token)) continue;         // content digest (docker image@sha256:<hex64>)
    if (token.startsWith('sb_publishable_') || /^pk_(?:live|test)_/.test(token)) continue;
    if (/^[0-9a-f]+$/.test(token)) continue;                       // likely hash/id
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(token)) continue; // uuid
    if (/^[A-Za-z]+-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(token)) continue; // prefixed uuid: an id
    if (/^\d+$/.test(token)) continue;
    if (!/\d/.test(token)) continue;                                 // pure-word identifiers (camelCase names) are not keys
    if (!hasMixedClasses(token)) continue;
    if (shannonEntropy(token) < 3.5) continue;
    // A3: an id-named field holding an opaque id is structure, not a
    // credential. vendor patterns ran first, so a real prefixed key under an id name is
    // still reported; a name carrying a secret word (api_key_id) is never skipped, and a
    // session id is a bearer credential, never a plain id.
    const ownerName = assignmentNameBefore(text, i - token.length);
    if (ownerName && /id$/i.test(ownerName) && !SECRET_NAME_RE.test(ownerName)
        && !/session|^sid$/i.test(ownerName)) continue;
    // owner mandate 2026-11-03: cloak every key. >=40 chars is a secret, short unknowns stay low-confidence
    // so they stay quiet on every copy.
    if (token.length >= 40) {
      pushFinding(out, seen, i - token.length, i, token, 'unknown-secret', 'generic', 'high');
    } else {
      pushFinding(out, seen, i - token.length, i, token, 'high-entropy', 'generic', 'low');
    }
  }
}

function maskOverlaps(findings) {
  // Prefer higher-confidence and longer findings on overlap.
  const rank = { high: 3, medium: 2, low: 1 };
  const sorted = [...findings].sort((a, b) =>
    (rank[b.confidence] - rank[a.confidence]) || ((b.end - b.start) - (a.end - a.start)) || (a.start - b.start));
  const kept = [];
  for (const f of sorted) {
    if (!kept.some(k => f.start < k.end && k.start < f.end)) kept.push(f);
  }
  return kept.sort((a, b) => a.start - b.start);
}

const PUBLIC_PEM_BLOCK = /-----BEGIN [A-Z0-9 ]*(?:PUBLIC|CERTIFICATE)[A-Z0-9 ]*-----(?:(?!-----BEGIN)[\s\S]){0,100000}?(?:-----END [A-Z0-9 ]*-----|$)/g;

function detectSecrets(text, options = {}) {
  if (typeof text !== 'string' || text.length === 0) return [];
  const out = [];
  const seen = new Set();
  scanProviders(text, out, seen);
  scanAssignments(text, out, seen);
  if (options.entropyScan !== false) scanEntropy(text, out, seen);
  // a public PEM body tokenizes per line, so drop findings inside a public block's span.
  let findings = out;
  if (/-----BEGIN [A-Z0-9 ]*(?:PUBLIC|CERTIFICATE)/.test(text)) {
    const spans = [];
    PUBLIC_PEM_BLOCK.lastIndex = 0;
    for (let m; (m = PUBLIC_PEM_BLOCK.exec(text)) !== null;) {
      if (m[0].length === 0) { PUBLIC_PEM_BLOCK.lastIndex++; continue; }
      spans.push([m.index, m.index + m[0].length]);
    }
    if (spans.length) findings = out.filter(f => !spans.some(([s, e]) => f.start < e && s < f.end));
  }
  return maskOverlaps(findings);
}

function containsExact(text, value) {
  return typeof text === 'string' && typeof value === 'string' && value.length > 0 && text.includes(value);
}

// mask every vendor-shaped token (M16, audit 2026-11-12): the Shield's logger holds no secret values, so
// it refuses to print anything that looks like one. F02-3: exact-length anchors (AIza, SK, key-) take a
// floor so a key one char off still masks. masking only, detectSecrets spans are unchanged.
const MASK_ANCHOR_RE = /\b(?:AIza[0-9A-Za-z_-]{30,60}|AQ\.[0-9A-Za-z_-]{16,120}|(?:AKIA|ASIA)[0-9A-Z]{14,24}|SK[0-9a-f]{28,44}|key-[0-9a-f]{28,44}|do[opr]_v1_[a-f0-9]{56,72}|whsec_[A-Za-z0-9]{10,200}|pypi-[A-Za-z0-9_-]{20,400}|r8_[A-Za-z0-9]{20,200})/g;

function maskKeyShapes(text) {
  let out = String(text);
  for (const p of PROVIDER_PATTERNS) {
    const flags = p.re.flags.includes('g') ? p.re.flags : p.re.flags + 'g';
    out = out.replace(new RegExp(p.re.source, flags), '[REDACTED:key-shape]');
  }
  return out.replace(MASK_ANCHOR_RE, '[REDACTED:key-shape]');
}

module.exports = { detectSecrets, containsExact, maskKeyShapes };
