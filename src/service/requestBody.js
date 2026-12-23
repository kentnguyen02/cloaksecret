'use strict';

const { Readable } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const zlib = require('node:zlib');
const { responseDecoders } = require('./proxyDial');
const { captureOperationTarget } = require('./historyActivity');

const REQUEST_ENCODERS = {
  'gzip': zlib.gzipSync,
  'x-gzip': zlib.gzipSync,
  'deflate': zlib.deflateSync,
  'br': zlib.brotliCompressSync,
};

const INFLATED_BODY_LIMIT = 8 * 1024 * 1024;

// decodeRequestBody -> { ok, buffer } or { ok: false, error: 'undecodable'
// (dial the bytes as they arrived) | 'inflated_too_large' (refuse, never buffer).
async function decodeRequestBody(body, encoding, { limit = INFLATED_BODY_LIMIT } = {}) {
  const decoders = responseDecoders(encoding);
  if (!decoders.length) return { ok: false, error: 'undecodable' };
  const chunks = [];
  let total = 0;
  let overflow = false;
  try {
    await pipeline(Readable.from(body), ...decoders, async (src) => {
      for await (const chunk of src) {
        total += chunk.length;
        // cap is checked per chunk while decompressing, so the peak stays near the cap,
        // not near the inflated size.
        if (total > limit) { overflow = true; throw new Error('inflated-too-large'); }
        chunks.push(chunk);
      }
    });
  } catch { return { ok: false, error: overflow ? 'inflated_too_large' : 'undecodable' }; }
  return { ok: true, buffer: Buffer.concat(chunks) };
}

function encodeRequestBody(body, encoding) {
  const parts = String(encoding).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  let out = body;
  // encode in client order (gzip, br = brotli(gzip(body))): the reverse of the decode
  // chain, which undoes the last codec first (F03-8).
  for (const enc of parts) {
    const encode = REQUEST_ENCODERS[enc];
    if (!encode) return null;
    out = encode(out);
  }
  return out;
}

function readBody(req, limit) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    let done = false;
    const finish = (r) => {
      if (!done) { done = true; if (r.ok) captureOperationTarget(req, r.buffer); resolve(r); }
    };
    req.on('data', (c) => {
      if (done) return;
      size += c.length;
      if (size > limit) {
        // M9 (audit 2026-11-10): an oversized body gets a 413 ANSWER, not a connection reset:
        // stop buffering, drain the rest, destroy only if the client never finishes.
        finish({ ok: false, reason: 'too_large' });
        req.removeAllListeners('data');
        req.resume();
        const t = setTimeout(() => { try { req.destroy(); } catch {  } }, 5000);
        t.unref?.();
        req.once('end', () => clearTimeout(t));
        req.once('close', () => clearTimeout(t));
        req.once('error', () => clearTimeout(t));
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => finish({ ok: true, buffer: Buffer.concat(chunks) }));
    req.on('error', () => finish({ ok: false, reason: 'read_error' }));
  });
}

module.exports = { readBody, decodeRequestBody, encodeRequestBody, INFLATED_BODY_LIMIT };
