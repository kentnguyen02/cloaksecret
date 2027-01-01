'use strict';

// transformed forms of a stored secret. exact matching misses a key an agent re-encodes before
// sending (base64 basic auth, percent-encoded urls, hex in a log, escaped json), so each form is
// derived once and matched wherever the plaintext is. pure: runs in node and the browser bundle.
// Extra egress checks apply only to stored values. No recursive decoding of input.

const MIN_SECRET_LENGTH = 8;   // shorter values would make variants collide with ordinary text
const MIN_VARIANT_LENGTH = 12; // a base64 fragment shorter than this is not distinctive

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function utf8(str) {
  return new TextEncoder().encode(str);
}

function base64(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | ((bytes[i + 1] || 0) << 8) | (bytes[i + 2] || 0);
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + B64[n & 63];
  }
  const pad = (3 - (bytes.length % 3)) % 3;
  return pad ? out.slice(0, out.length - pad) + '='.repeat(pad) : out;
}

// the secret can sit at any byte offset in a larger base64 blob, so drop the leading and trailing
// characters that mix in neighbouring data.
function base64Alignments(bytes) {
  const out = [];
  const leadDrop = [0, 2, 3];
  for (let shift = 0; shift < 3; shift++) {
    const padded = new Uint8Array(shift + bytes.length);
    padded.set(bytes, shift);
    let enc = base64(padded).replace(/=+$/, '');
    const tail = (shift + bytes.length) % 3;
    if (tail === 1) enc = enc.slice(0, -2);
    else if (tail === 2) enc = enc.slice(0, -1);
    enc = enc.slice(leadDrop[shift]);
    if (enc.length >= MIN_VARIANT_LENGTH) out.push(enc);
  }
  return out;
}

function toUrlSafe(b64) {
  return b64.replace(/\+/g, '-').replace(/\//g, '_');
}

function hex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

function secretVariants(value) {
  if (typeof value !== 'string' || value.length < MIN_SECRET_LENGTH) return [];
  const bytes = utf8(value);
  const set = new Set();

  for (const enc of base64Alignments(bytes)) {
    set.add(enc);
    set.add(toUrlSafe(enc));
  }
  set.add(base64(bytes));                       // padded, the form that appears in Basic auth
  set.add(toUrlSafe(base64(bytes)).replace(/=+$/, ''));

  const h = hex(bytes);
  set.add(h);
  set.add(h.toUpperCase());

  const pct = encodeURIComponent(value);
  if (pct !== value) set.add(pct);
  const pctLower = pct.replace(/%[0-9A-F]{2}/g, m => m.toLowerCase());
  if (pctLower !== value) set.add(pctLower);

  const json = JSON.stringify(value).slice(1, -1);
  if (json !== value) set.add(json);
  const jsonU = json.replace(/[^\x20-\x7e]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
  if (jsonU !== value) set.add(jsonU);
  const jsonSlash = json.replace(/\//g, '\\/');
  if (jsonSlash !== value) set.add(jsonSlash);

  set.delete(value);
  return [...set].filter(v => v.length >= MIN_VARIANT_LENGTH);
}

// Two layers only. Keep the additional work bounded even for PEMs and large tokens.
function egressForms(value) {
  if (typeof value !== 'string' || value.length < 12 || value.length > 4096 || (value.length > 512 && new Set(value.slice(0, 64)).size < 8)) return [];
  const b64 = base64(utf8(value));
  const pct = encodeURIComponent(value);
  const outer = utf8(b64);
  const forms = new Set([base64(outer), ...base64Alignments(outer)]);
  if (pct !== value) {
    forms.add(base64(utf8(pct)));
    forms.add(encodeURIComponent(pct));
  }
  const escaped = encodeURIComponent(b64);
  if (escaped !== b64) forms.add(escaped);
  return [...forms];
}

// Require a distinctive payload beyond common vendor tags. Ignore short display hints.
function storedPrefix(value) {
  if (typeof value !== 'string' || value.length < 24) return '';
  const prefix = value.slice(0, 20);
  const payload = prefix.slice(8);
  return /^[A-Za-z0-9_+./=-]+$/.test(prefix) && new Set(payload).size >= 8 ? prefix : '';
}

function matchesStored(text, value) {
  if (!value || typeof value !== 'string') return false;
  const prefix = storedPrefix(value);
  return text.includes(value) || (prefix && text.includes(prefix)) ||
    secretVariants(value).some(v => text.includes(v)) || egressForms(value).some(v => text.includes(v));
}

module.exports = { secretVariants, egressForms, storedPrefix, matchesStored };
