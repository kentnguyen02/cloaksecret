'use strict';

// decrypt audit: one history event per vault read, labelled with the caller from AsyncLocalStorage.
// records carry a 12-char credential id and the caller label, never a value or a reference.
// bulk contexts emit one vault-sync summary instead; no active history makes emitting a no-op, so
// audit never breaks a read.

const { AsyncLocalStorage } = require('node:async_hooks');
const { emitHistoryEvent } = require('./history');

const als = new AsyncLocalStorage();

function withSource(source, fn) {
  return als.run(typeof source === 'string' ? { source } : source, fn);
}

function enterForPath(pathname) {
  als.enterWith({ source: bucketFor(pathname) });
}

function bucketFor(p) {
  if (typeof p !== 'string' || !p) return 'service';
  if (p.startsWith('/proxy/') || p === '/proxy') return 'proxy';
  if (p.startsWith('/llm/') || p === '/llm') return 'llm-pass';
  const segs = p.split('/').filter(Boolean);
  if (segs[0] === 'admin' && segs[1]) return `admin/${segs[1]}`;
  return 'service';
}

function currentSource() {
  const s = als.getStore();
  return (s && typeof s.source === 'string') ? s.source : 'unattributed';
}

function isBulk() {
  const s = als.getStore();
  return !!(s && s.bulk === true);
}

function auditDecrypt({ id } = {}) {
  try {
    if (isBulk()) return;
    const subject = id ? String(id).slice(0, 12) : '?';
    emitHistoryEvent('credential-decrypt', subject, 'success', currentSource());
  } catch { /* audit must never break a read */ }
}

module.exports = { withSource, enterForPath, auditDecrypt };
