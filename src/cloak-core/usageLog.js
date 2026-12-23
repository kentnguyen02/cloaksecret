'use strict';

// append-only usage log. a proxied use appends one line instead of
// rewriting registry.enc under a lock: 0.115 ms against 8 ms. the registry keeps the last folded
// snapshot and this file is the truth since it. no lock: one O_APPEND write of a short line is
// atomic. no fsync: a process crash keeps the bytes (the kernel owns them), only a power loss can
// drop a line, and a dropped line under-counts a use, never grants one.

const fs = require('node:fs');
const { atomicWriteFileSync } = require('./filelock');

const MAX_LINES = 5000;

function emptyUsage(now) { return { count: 0, windowCount: 0, windowStart: now }; }

// the one cap rule, shared by the live check and the log replay so both read the same way.
function spend(state, policy, now) {
  const usage = {
    count: state.count || 0,
    windowCount: state.windowCount || 0,
    windowStart: state.windowStart || now,
  };
  const p = policy || {};
  if (Number.isInteger(p.maxRequests) && p.maxRequests > 0 && usage.count >= p.maxRequests) {
    return { allowed: false, reason: 'spend_cap_reached', count: usage.count, usage };
  }
  if (p.rateLimit && Number.isInteger(p.rateLimit.count) && Number.isInteger(p.rateLimit.windowMs)) {
    if (now - usage.windowStart >= p.rateLimit.windowMs) {
      usage.windowStart = now;
      usage.windowCount = 0;
    }
    if (usage.windowCount >= p.rateLimit.count) {
      return {
        allowed: false,
        reason: 'rate_limited',
        retryAfterMs: Math.max(1, p.rateLimit.windowMs - (now - usage.windowStart)),
        usage,
      };
    }
    usage.windowCount++;
  }
  usage.count++;
  return { allowed: true, count: usage.count, windowStart: usage.windowStart, usage };
}

function encode(line) { return JSON.stringify(line) + '\n'; }

function append(file, line) {
  const text = encode(line);
  fs.appendFileSync(file, text, { mode: 0o600 });
  return Buffer.byteLength(text, 'utf8');
}

function applyLine(state, line, policy) {
  const at = Number.isInteger(line.at) ? line.at : Date.now();
  if (line.op === 'reset') return { count: 0, windowCount: 0, windowStart: at };
  if (line.op === 'refund') {
    const out = { count: state.count || 0, windowCount: state.windowCount || 0, windowStart: state.windowStart || at };
    if (out.count > 0) out.count--;
    const sameWindow = line.ws === undefined || line.ws === null || line.ws === out.windowStart;
    if (sameWindow && out.windowCount > 0) out.windowCount--;
    return out;
  }
  return spend(state, policy, at).usage;
}

// read the bytes appended since offset. a torn trailing line is left for the next read (offset
// does not advance past it), and a file smaller than the offset was folded by another process.
function readDelta(file, offset) {
  let size;
  try { size = fs.statSync(file).size; } catch { return { lines: [], offset: 0, size: 0 }; }
  if (size === offset) return { lines: [], offset, size };
  if (size < offset) return { lines: [], offset: 0, size, shrunk: true };
  const buf = Buffer.alloc(size - offset);
  const fd = fs.openSync(file, 'r');
  try { fs.readSync(fd, buf, 0, buf.length, offset); } finally { fs.closeSync(fd); }
  const text = buf.toString('utf8');
  const cut = text.lastIndexOf('\n');
  if (cut < 0) return { lines: [], offset, size };
  const complete = text.slice(0, cut + 1);
  const lines = [];
  for (const raw of complete.split('\n')) {
    if (!raw) continue;
    try {
      const line = JSON.parse(raw);
      if (line && typeof line.op === 'string' && typeof line.id === 'string') lines.push(line);
    } catch { /* a torn or corrupt line is dropped, never fatal */ }
  }
  return { lines, offset: offset + Buffer.byteLength(complete, 'utf8'), size };
}

// keep the lines this instance has not applied yet, for the fold.
function readTail(file, offset) {
  try {
    const size = fs.statSync(file).size;
    if (size <= offset) return '';
    const buf = Buffer.alloc(size - offset);
    const fd = fs.openSync(file, 'r');
    try { fs.readSync(fd, buf, 0, buf.length, offset); } finally { fs.closeSync(fd); }
    return buf.toString('utf8');
  } catch { return ''; }
}

function replaceWithTail(file, tail) {
  atomicWriteFileSync(file, tail, { mode: 0o600 });
}

module.exports = {
  MAX_LINES, emptyUsage, spend, encode, append, applyLine, readDelta, readTail, replaceWithTail,
};
