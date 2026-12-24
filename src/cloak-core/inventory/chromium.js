'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { dpapiUnwrap } = require('../store');
const { spawnSync } = require('node:child_process');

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

// key resolution with the wrapped-key cache (verify remedy 2026-12-01): the DPAPI unwrap works only in the
// owner session, the service runs as SYSTEM. the owner session writes the app key wrapped under the VAULT
// key (CLOAKBAK2, cache path as AAD) to <home>/.cloak-enc-key. never unwrapped on disk.
function encKeyCachePath(appHome) { return path.join(appHome, '.cloak-enc-key'); }

function encHomeOf(file) {
  const parts = path.normalize(String(file)).split(path.sep);
  const idx = parts.lastIndexOf('accounts');
  return idx > 0 ? parts.slice(0, idx).join(path.sep) : path.dirname(String(file));
}

function appProcessRunning(nameHint) {
  const safe = String(nameHint || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40);
  if (!safe) return false;
  const { exe } = require('../psRuntime').resolvePowerShell();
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

module.exports = {
  encChromiumDecrypt, encKeyCachePath, encExtract, encChromiumEncrypt, readLocalStateKey,
  appProcessRunning, providerUrls, encHomeOf,
};
