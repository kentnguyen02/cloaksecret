'use strict';

// body scrubber for model-bound traffic: raw text, format-agnostic, works on openai, anthropic and gemini
// bodies without parsing them. layer 1 replaces every stored secret with its reference, layer 2
// auto-cloaks unknown detections ('on') or blocks the request ('strict').

const { detectSecrets } = require('./detector');
const { isReference } = require('./reference');
const { secretVariants, storedPrefix, egressForms } = require('./variants');
const { Transform } = require('node:stream');

function scrubText(text, { stored, autocloak = 'on', onNewSecret, egress = false, query = false }) {
  let out = String(text);
  let replacements = 0;

  // layer 1: exact replacement of stored secrets, longest value first so a short secret cannot corrupt a
  // longer one. reference values can never match a stored secret, so this is idempotent.
  if (egress && stored.size) {
    const result = filterBytes(Buffer.from(out), compileStored(stored, query), true);
    replacements = result.replacements;
    if (replacements) out = result.output.toString('utf8');
  }
  const orderedStored = egress ? [] : [...stored].sort((a, b) => ((b[0] || '').length) - ((a[0] || '').length));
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
const MASK = Buffer.from('[REDACTED]');

function compileStored(stored, query = false) {
  const patterns = [];
  for (const [value, reference] of stored) {
    if (!value) continue;
    const ref = Buffer.from(String(reference));
    const forms = [value, ...secretVariants(value)].map(v => [Buffer.from(v), ref]);
    for (const form of egressForms(value)) {
      forms.push([Buffer.from(form), MASK]);
      if (query && encodeURIComponent(form) !== form) forms.push([Buffer.from(encodeURIComponent(form)), MASK]);
    }
    forms[0][2] = storedPrefix(value).length;
    patterns.push(...forms);
  }
  return indexPatterns(patterns, 0);
}

// Split crowded buckets only. Cap index depth so long values stay compact.
function indexPatterns(patterns, depth) {
  const buckets = new Map();
  for (const entry of patterns) {
    const byte = entry[0][depth];
    if (!buckets.has(byte)) buckets.set(byte, []);
    buckets.get(byte).push(entry);
  }
  for (const [byte, entries] of buckets) {
    if (entries.length > 4 && depth < 19 && entries.every(([v]) => v.length > depth + 1)) {
      buckets.set(byte, indexPatterns(entries, depth + 1));
    }
  }
  return buckets;
}

// Wait for longer matches before masking a prefix. Never scan replacement bytes again.
function filterBytes(buf, buckets, final) {
  const pieces = [];
  let start = 0, i = 0, replacements = 0;
  scan: while (i < buf.length) {
    let entries = buckets.get(buf[i]);
    let depth = 1;
    while (entries instanceof Map) {
      if (i + depth === buf.length && !final) break scan;
      entries = entries.get(buf[i + depth++]);
    }
    if (!entries) { i++; continue; }
    let longest = 0, replacement;
    for (const [pattern, target, minPrefix] of entries) {
      const n = Math.min(pattern.length, buf.length - i);
      if (n > depth && pattern[depth] !== buf[i + depth] && (!minPrefix || depth < minPrefix)) continue;
      if (buf.compare(pattern, 0, n, i, i + n) === 0) {
        if (n < pattern.length && !final) break scan;
        if (n === pattern.length && n >= longest) {
          longest = n;
          replacement = target;
          continue;
        }
      }
      if (minPrefix && n >= minPrefix && buf.compare(pattern, 0, minPrefix, i, i + minPrefix) === 0) {
        let length = minPrefix;
        while (length < n && pattern[length] === buf[i + length]) length++;
        if (length > longest) { longest = length; replacement = MASK; }
      }
    }
    if (!longest) { i++; continue; }
    pieces.push(buf.subarray(start, i), replacement);
    replacements++;
    i += longest;
    start = i;
  }
  if (!final && i > start) {
    let lead = i - 1;
    while (lead > start && i - lead < 4 && (buf[lead] & 0xc0) === 0x80) lead--;
    const byte = buf[lead];
    const width = byte >= 0xf0 ? 4 : byte >= 0xe0 ? 3 : byte >= 0xc2 ? 2 : 1;
    if (i - lead < width) i = lead;
  }
  const tail = buf.subarray(start, i);
  const output = replacements ? Buffer.concat([...pieces, tail]) : buf.subarray(0, i);
  return { output, held: buf.subarray(i), replacements };
}

function createProxyResponseScrubber(stored, byteLimit = Infinity) {
  const buckets = compileStored(stored);
  let buf = Buffer.alloc(0);
  let received = 0;
  return new Transform({
    transform(chunk, enc, cb) {
      try {
        received += chunk.length;
        if (received > byteLimit) { cb(new Error('proxy_response_too_large')); return; }
        if (!buckets.size) { cb(null, chunk); return; }
        const result = filterBytes(buf.length ? Buffer.concat([buf, chunk]) : chunk, buckets, false);
        buf = Buffer.from(result.held);
        cb(null, result.output);
      } catch (e) { cb(e); }
    },
    flush(cb) {
      try { cb(null, filterBytes(buf, buckets, true).output); }
      catch (e) { cb(e); }
    },
  });
}

module.exports = { scrubText, createProxyResponseScrubber };
