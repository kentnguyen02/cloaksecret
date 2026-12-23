'use strict';

// body scrubber for model-bound traffic: raw text, format-agnostic, works on openai, anthropic and gemini
// bodies without parsing them. layer 1 replaces every stored secret with its reference, layer 2
// auto-cloaks unknown detections ('on') or blocks the request ('strict').

const { detectSecrets } = require('./detector');
const { isReference } = require('./reference');
const { secretVariants } = require('./variants');
const { Transform } = require('node:stream');

function scrubText(text, { stored, autocloak = 'on', onNewSecret }) {
  let out = String(text);
  let replacements = 0;

  // layer 1: exact replacement of stored secrets, longest value first so a short secret cannot corrupt a
  // longer one. reference values can never match a stored secret, so this is idempotent.
  const orderedStored = [...stored].sort((a, b) => ((b[0] || '').length) - ((a[0] || '').length));
  for (const [value, reference] of orderedStored) {
    if (value && out.includes(value)) {
      out = out.split(value).join(reference);
      replacements++;
    }
    for (const variant of secretVariants(value)) {
      if (out.includes(variant)) {
        out = out.split(variant).join(reference);
        replacements++;
      }
    }
  }

  if (autocloak === 'off') {
    return { text: out, replacements, newCloaked: 0, leftDetected: 0, blocked: false };
  }

  const findings = detectSecrets(out).filter(f => !isReference(f.value) && !stored.has(f.value));
  const actionable = findings.filter(f => f.confidence === 'high' || f.confidence === 'medium');
  const leftDetected = findings.length - actionable.length;

  if (actionable.length === 0) {
    return { text: out, replacements, newCloaked: 0, leftDetected, blocked: false };
  }
  if (autocloak === 'strict') {
    // fail closed: nothing is forwarded while uncloaked likely secrets are present.
    return { text: out, replacements, newCloaked: 0, leftDetected, blocked: true };
  }
  let newCloaked = 0;
  for (const f of actionable) {
    let reference;
    try {
      reference = onNewSecret(f.value, f.provider);
    } catch {
      // storage failed, so never forward the raw value: report blocking and let the caller fail closed.
      return { text: out, replacements, newCloaked, leftDetected: findings.length, blocked: true, storeFailed: true };
    }
    out = out.split(f.value).join(reference);
    for (const variant of secretVariants(f.value)) {
      if (out.includes(variant)) out = out.split(variant).join(reference);
    }
    stored.set(f.value, reference);
    newCloaked++;
  }
  return { text: out, replacements, newCloaked, leftDetected, blocked: false };
}

// streaming response scrubber for the proxy (2026-11-11): pipes vendor bytes to the caller, replacing
// stored secrets (and encoded variants) with references, and holds back only what a split match or a
// split UTF-8 sequence needs, so SSE and MCP streams stay live. over byteLimit the stream errors
// ('proxy_response_too_large') instead of buffering a hostile response.
function createProxyResponseScrubber(stored, byteLimit = Infinity) {
  const entries = [...stored]
    .flatMap(([v, r]) => {
      const value = String(v);
      const refBuf = Buffer.from(String(r), 'utf8');
      return [value, ...secretVariants(value)].map((s) => [Buffer.from(s, 'utf8'), refBuf]);
    })
    .filter(([b]) => b.length > 0)
    .sort((a, b) => b[0].length - a[0].length);
  const maxLen = entries.length ? entries[0][0].length : 0;
  const EMPTY = Buffer.alloc(0);
  let buf = EMPTY;
  let received = 0;

  const scrubSlice = (b) => {
    let out = b;
    for (const [value, reference] of entries) {
      let at = out.indexOf(value);
      while (at !== -1) {
        const merged = Buffer.allocUnsafe(out.length - value.length + reference.length);
        out.copy(merged, 0, 0, at);
        reference.copy(merged, at);
        out.copy(merged, at + reference.length, at + value.length);
        out = merged;
        at = out.indexOf(value, at + reference.length);
      }
    }
    return out;
  };

  return new Transform({
    transform(chunk, enc, cb) {
      try {
        received += chunk.length;
        if (received > byteLimit) { cb(new Error('proxy_response_too_large')); return; }
        if (maxLen === 0) { this.push(chunk); cb(); return; } // nothing to scrub: pure pipe
        buf = buf.length ? Buffer.concat([buf, chunk]) : Buffer.from(chunk);

        // emit boundary: hold only what a partial secret or a UTF-8 continuation byte needs, and re-check
        // the new tail each time. buf stays bounded by one chunk plus one secret length, so no valve is
        // needed; a valve that pushed the held tail is exactly how a split secret used to slip through.
        let emitLen = buf.length;
        for (;;) {
          let moved = false;
          const maxHold = Math.min(maxLen - 1, emitLen);
          for (let k = maxHold; k > 0; k--) {
            const tail = buf.subarray(emitLen - k, emitLen);
            if (entries.some(([v]) => v.length > k && v.subarray(0, k).equals(tail))) {
              emitLen -= k; moved = true; break;
            }
          }
          if (emitLen > 0 && (buf[emitLen] & 0xC0) === 0x80) { emitLen--; moved = true; }
          if (!moved || emitLen === 0) break;
        }
        if (emitLen > 0) {
          this.push(scrubSlice(buf.subarray(0, emitLen)));
          buf = buf.subarray(emitLen);
        }
        cb();
      } catch (e) { cb(e); }
    },
    flush(cb) {
      try {
        if (buf.length) this.push(scrubSlice(buf));
        cb();
      } catch (e) { cb(e); }
    },
  });
}

module.exports = { scrubText, createProxyResponseScrubber };
