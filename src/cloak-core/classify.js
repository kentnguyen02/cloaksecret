'use strict';

// key classification: public vs secret by shape; an assignment name is only a hint.
// asymmetry: cloaking a public key is undoable, leaking a secret is not, so an
// uncertain value is protected or asked about, never passed.

const { detectSecrets } = require('./detector');
const { isReference } = require('./reference');

const PUBLIC_FORMATS = [
  { re: /^pk_(?:live|test)_[A-Za-z0-9]{10,}$/, provider: 'stripe', note: 'Stripe publishable key - designed for client-side code' },
  { re: /^sb_publishable_[A-Za-z0-9_]{10,}$/, provider: 'supabase', note: 'Supabase publishable key - designed for client-side code' },
];

// tier 1: secret-shaped values with a known provider (llm = model-provider key).
const SECRET_FORMATS = [
  { re: /^sk-ant-/, provider: 'anthropic', class: 'llm' },
  { re: /^sk-(?:proj-|svcacct-)/, provider: 'openai', class: 'llm' },
  { re: /^gsk_/, provider: 'groq', class: 'llm' },
  { re: /^xox[baprs]-/, provider: 'slack', class: 'svc' },
  { re: /^gh[pousr]_|^github_pat_/, provider: 'github', class: 'svc' },
  { re: /^sb_secret_/, provider: 'supabase', class: 'svc' },
  { re: /^sk_(?:live|test)_/, provider: 'stripe', class: 'svc' },
  { re: /^AKIA[0-9A-Z]{16}$/, provider: 'aws', class: 'svc' },
];

// tier 2: assignment-name hints. a secret-shaped value overrides the name.
const PUBLIC_NAME_RE = /^(?:NEXT_PUBLIC|PUBLIC|PUBLISHABLE|ANON|VITE_PUBLIC|EXPO_PUBLIC)[A-Z0-9_]*$/;
const SECRET_NAME_RE = /(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|TOKEN|KEY|CREDENTIAL)/i;

function classOf(value, { name = null } = {}) {
  if (typeof value !== 'string' || value.length === 0) return null;

  if (isReference(value)) return { provider: parseRefProvider(value), class: 'ref', publicByDesign: false, confidence: 'high', note: 'Cloak reference - route through the Cloak proxy, never a provider directly' };

  for (const f of PUBLIC_FORMATS) {
    if (f.re.test(value)) {
      return { provider: f.provider, class: 'pub', publicByDesign: true, confidence: 'high', note: f.note };
    }
  }

  for (const f of SECRET_FORMATS) {
    if (f.re.test(value)) {
      return { provider: f.provider, class: f.class, publicByDesign: false, confidence: 'high', note: 'Known secret format' };
    }
  }

  const hits = detectSecrets(value);
  const shape = hits.length ? hits[0] : null;

  if (/^AIza[0-9A-Za-z_-]{35}$/.test(value)) {
    if (name && /(NEXT_PUBLIC|FIREBASE|VITE|MAPS|GOOGLE_CLIENT|WEB)/i.test(name)) {
      return { provider: 'google', class: 'pub', publicByDesign: true, confidence: 'medium', note: 'Google web/API key in client context - public-by-design (restrict it in the Google console)' };
    }
    return { provider: 'google', class: 'llm', publicByDesign: false, confidence: 'medium', note: 'Google key without client context - protected (could be a Firebase web key: re-classify if so)' };
  }

  if (name) {
    if (PUBLIC_NAME_RE.test(name)) {
      // a PUBLIC name does not save a SECRET-shaped value.
      if (shape && shape.kind !== 'unknown-secret' && shape.kind !== 'high-entropy') {
        return { provider: shape.provider, class: 'svc', publicByDesign: false, confidence: 'high', note: 'Named public but the value is a known secret format - protecting (asymmetry rule)' };
      }
      return { provider: 'generic', class: 'pub', publicByDesign: true, confidence: 'medium', note: 'Assignment name marks this public (no secret shape detected)' };
    }
  }

  if (shape) {
    const cls = (shape.kind === 'unknown-secret' || shape.kind === 'high-entropy')
      ? 'unknown'
      : 'svc';
    return { provider: shape.provider, class: cls, publicByDesign: false, confidence: shape.confidence, note: shape.kind === 'unknown-secret' ? 'Unknown 40+ char mixed token - protect or ask the owner' : 'Detector-identified secret shape' };
  }

  if (name && SECRET_NAME_RE.test(name)) {
    return { provider: 'generic', class: 'svc', publicByDesign: false, confidence: 'medium', note: 'Assignment name marks this sensitive' };
  }

  // tier 3: unknown bare token, the asymmetry rule applies to callers: protect or ask.
  const entropyish = value.length >= 40 && /[a-z]/.test(value) && /[A-Z0-9]/.test(value);
  if (entropyish) {
    return { provider: 'generic', class: 'unknown', publicByDesign: false, confidence: 'low', note: 'Unknown 40+ char mixed token - protect or ask the owner (never pass silently)' };
  }
  return { provider: 'generic', class: 'unknown', publicByDesign: false, confidence: 'low', note: 'Unrecognized token' };
}

function parseRefProvider(ref) {
  const m = /^CLOAK_REF_([A-Z0-9]{1,24})_/.exec(ref);
  return m ? m[1] : 'GENERIC';
}

module.exports = { classOf };
