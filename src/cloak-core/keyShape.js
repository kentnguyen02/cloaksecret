'use strict';

const { detectSecrets } = require('./detector');
const { REF_PATTERN } = require('./reference');
const { isPrivateAddress } = require('./policy');

// provider id from a base URL host: derived, never guessed. loopback/private, single-label and
// disposable tunnel hosts return null so the UI shows no vendor instead of junk.
const TUNNEL_HOST_RE = /(^|\.)ngrok[^.]*\.(io|app|dev)$/;

// delegate to policy.isPrivateAddress so scan and proxy never disagree about "private".
function isPrivateOrLoopbackIp(host) {
  return isPrivateAddress(host);
}

function isTunnelHost(host) {
  return host.endsWith('.trycloudflare.com')
    || host.endsWith('.loca.lt')
    || TUNNEL_HOST_RE.test(host);
}

function providerFromUrl(baseUrl) {
  try {
    const u = new URL(baseUrl);
    const host = u.hostname.toLowerCase();
    if (host === 'localhost' || isPrivateOrLoopbackIp(host) || isTunnelHost(host)) return null;
    if (!host.includes('.')) return null;
    const labels = host.split('.').filter(Boolean);
    if (labels.length < 2) return null;
    const skip = new Set(['api', 'platform', 'www', 'app', 'developer', 'gateway']);
    if (labels.length > 2 && skip.has(labels[0])) labels.shift();
    const name = labels[0].replace(/[^a-z0-9_-]/g, '');
    return /^[a-z0-9][a-z0-9_-]{0,30}$/.test(name) ? name : null;
  } catch { return null; }
}

// a filesystem path is a location, never a credential (owner hit 2026-12-03: an MCP `command` and
// node_repl env paths from a TOML became 8 "secrets"). the tokenizer splits at ':', so the detector's
// drive-letter guard sees '\Users\...' and misses. any backslash is enough: no key alphabet has one.
const PATH_SHAPE_RE = /^[A-Za-z]:[\\/]|^\\\\|\\/;

// credential-ish field names: the value is judged with the name in JSON form, where the
// value stays its own token (see isKeyShaped).
const CREDENTIAL_NAME_RE = /key|token|secret|credential|password|passwd/i;

function isKeyShaped(value, name = null) {
  if (typeof value !== 'string') return false;
  if (REF_PATTERN.test(value)) return true;
  if (PATH_SHAPE_RE.test(value)) return false;
  // M11 (audit 2026-11-12): the detector reads a whole line, so a generic secret needs its name attached.
  // `name=value` puts the '=' inside the token, so an unprefixed value is swallowed whole. Under a
  // credential-ish name the JSON form keeps the value its own token, and the id cut still sees the name.
  const probe = !name ? value
    : (CREDENTIAL_NAME_RE.test(name) ? JSON.stringify({ [name]: value }) : `${name}=${value}`);
  const f = detectSecrets(probe);
  return f.some(x => x.confidence === 'high' || (x.confidence === 'medium' && x.kind !== 'high-entropy'));
}

module.exports = { isKeyShaped, providerFromUrl };
