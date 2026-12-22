'use strict';

// history store: append-only JSONL at <vaultDir>/history.jsonl, rotated once past 2 MB (history.jsonl.1,
// read spans both, newest first). never persists raw key material: append shape-masks every string, and a
// failed write returns null instead of throwing.
// one JSON object per line: { id: <10-hex>, ts: <ISO>, kind, run|event|err|req: {...} }.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { maskKeyShapes } = require('./detector');
const { AsyncLocalStorage } = require('node:async_hooks');
const operationContext = new AsyncLocalStorage();
const ACTIVITY_KEYS = new Set(['type', 'action', 'operationId', 'role', 'actor', 'appId', 'appName', 'bindingId', 'credentialId', 'keyId', 'attention', 'eventId', 'requestId']);
const PRIVATE_FIELDS = /^(authorization|headers|body|messages|processPath|cmdline|image|reference|value|secret)$/i;

function activityType(e) {
  if (e.event?.action === 'decoy-hit') return 'system';
  if (['keys', 'connections', 'scans', 'system'].includes(e.activity?.type)) return e.activity.type;
  if (e.kind === 'proxy-request') return e.req?.probe ? 'keys' : 'connections';
  if (e.kind === 'cloak-run') return 'keys';
  if (e.kind === 'internal-error') return 'system';
  const action = e.event?.action || '';
  if (/^(fix|cloak|install|pair|bind|rebind|rotate|delete|uncloak|restore|connection-test|credential-|handoff)/.test(action)) return 'keys';
  if (/scan|discovery/.test(action)) return 'scans';
  if (/^(shield|service|diagnostic|vault-sync|reveal|decoy|broker|surface)/.test(action)) return 'system';
  return null;
}

function needsAttention(e) {
  if (typeof e.activity?.attention === 'boolean') return e.activity.attention;
  if (e.kind === 'internal-error') return true;
  if (e.kind === 'proxy-request') return e.req?.outcome === 'fail' || e.req?.deliveryOutcome === 'interrupted'
    || (!e.req?.probe && (e.req?.caller?.state === 'unknown'
      || (e.req?.caller?.state === 'verified' && !!e.req.bindingAppId && e.req.caller.appId !== e.req.bindingAppId)));
  if (e.kind === 'cloak-run') return Number(e.run?.failed) > 0 || Number(e.run?.skipped) > 0;
  return /^(fail|failed|error|blocked|refused|denied|detected|skipped|skip|auth-rejected|unreachable|rate-limited|partial)$/.test(e.event?.verdict || '');
}

function safeActivity(activity) {
  return Object.fromEntries(Object.entries(activity || {}).filter(([key, value]) => ACTIVITY_KEYS.has(key) && ['string', 'boolean'].includes(typeof value)));
}

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_LIMIT = 1000;
// WP7 (finding 6, owner 5B 2026-12-07): floor sidecar, written at rotation and clean shutdown only.
const ALARM_HEAD_FILE = 'alarm-head.json';

// URL locations lose their query strings; credential material is fingerprinted.
function fingerprint(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 8);
}

function maskValue(value) {
  if (typeof value !== 'string' || value === '') return value;
  if (/^https?:\/\//i.test(value)) {
    try { const u = new URL(value); return `${u.origin}${u.pathname}`; } catch { return '[url]'; }
  }
  return `#${fingerprint(value)}(${value.length})`;
}

const MAX_REDACT_DEPTH = 6;

function redactDeep(value, depth = 0, strings) {
  if (depth > MAX_REDACT_DEPTH) return '[depth-limit]';
  if (typeof value === 'string') {
    if (strings?.has(value)) return strings.get(value);
    const masked = maskKeyShapes(value.replace(/CLOAK_REF_[A-Z0-9_]+/gi, '[reference]')
      .replace(/(https?:\/\/[^\s?#]+)[?#][^\s]*/gi, '$1'));
    if (strings && strings.size < 1024 && value.length <= 512) strings.set(value, masked);
    return masked;
  }
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(x => redactDeep(x, depth + 1, strings));
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (PRIVATE_FIELDS.test(k)) continue;
    out[k] = k === 'path' && typeof v === 'string' ? v.split(/[?#]/)[0] : redactDeep(v, depth + 1, strings);
  }
  return out;
}

const PAYLOAD_KEYS = ['run', 'event', 'err', 'req'];
const SIDECAR_KEYS = ['chain'];

// write and flush the sidecar, same idiom as writeDurableSync (F04-3).
function writeDurableSync(file, data) {
  const fd = fs.openSync(file, 'w', 0o600);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function fsyncDir(dir) {
  let fd;
  try {
    fd = fs.openSync(dir, 'r');
    fs.fsyncSync(fd);
  } catch { /* best effort */ } finally {
    try { fs.closeSync(fd); } catch { /* never opened */ }
  }
}

class HistoryStore {
  constructor(vaultDir) {
    this.dir = vaultDir;
    this.file = path.join(vaultDir, 'history.jsonl');
    this.rotatedPath = `${this.file}.1`;
    this.alarmHeadFile = path.join(vaultDir, ALARM_HEAD_FILE);
    this.floor = null; // chain link the oldest readable record must carry, null = never recorded
    this.gens = [];    // generation files the sidecar claims must exist
    this.count = 0;    // sidecar writes so far, monotonic across restarts
    this.seal = null;  // { currentHead } injected by createSealedHistory
    const prior = this.readAlarmHead();
    if (prior && typeof prior.floor === 'string') {
      this.floor = prior.floor;
      this.count = Number(prior.count) || 0;
      if (Array.isArray(prior.gens)) this.gens = prior.gens.filter(g => typeof g === 'string');
    }
  }

  append(event) {
    try {
      const ts = typeof event?.ts === 'string' ? event.ts : new Date().toISOString();
      const record = {
        id: crypto.randomBytes(5).toString('hex'),
        ts,
        kind: String(event?.kind || 'event'),
      };
      for (const key of PAYLOAD_KEYS) {
        if (event && event[key] !== undefined) record[key] = redactDeep(event[key]);
      }
      for (const key of SIDECAR_KEYS) {
        if (event && event[key] !== undefined) record[key] = redactDeep(event[key]);
      }
      const operation = operationContext.getStore();
      const activity = { ...(operation ? { ...safeActivity(operation), role: 'step' } : {}), ...safeActivity(event?.activity) };
      const type = activityType({ ...record, activity });
      record.activity = redactDeep({ ...activity, ...(type ? { type } : {}) });
      let stat = null;
      try { stat = fs.statSync(this.file); } catch { /* first write */ }
      if (stat && stat.isFile() && stat.size > MAX_FILE_BYTES) this._rotate();
      fs.appendFileSync(this.file, `${JSON.stringify(record)}\n`, 'utf8');
      return record;
    } catch {
      return null;
    }
  }

  // rotation is best-effort, the append after it is the guarantee: the rename goes through a unique temp
  // name, so the loser of the race sees ENOENT and appends to the fresh file (audit 2026-11-20).
  _rotate() {
    const tmp = `${this.file}.rotating.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
    try {
      fs.renameSync(this.file, tmp);
    } catch {
      return; // live file already rotated away by a concurrent appender (or vanished)
    }
    // WP7: the floor lands before the delete; F2: the sidecar names the generation.
    this.gens = [path.basename(this.rotatedPath)];
    this._recordFloor(tmp);
    try { fs.rmSync(this.rotatedPath, { force: true }); } catch { /* best effort */ }
    try {
      fs.renameSync(tmp, this.rotatedPath);
    } catch {
      try { fs.rmSync(tmp, { force: true }); } catch { /* best effort */ }
    }
  }

  _recordFloor(rotatedTmp) {
    try {
      const text = fs.readFileSync(rotatedTmp, 'utf8');
      for (const line of text.split('\n')) {
        if (!line.trim()) continue;
        const rec = JSON.parse(line);
        const p = rec && rec.chain && rec.chain.p;
        if (typeof p !== 'string') return; // no chain claim to anchor
        this.floor = p;
        this._writeAlarmHead();
        return;
      }
    } catch { /* best effort: a floor we cannot read leaves the old anchor */ }
  }

  readAlarmHead() {
    try {
      const parsed = JSON.parse(fs.readFileSync(this.alarmHeadFile, 'utf8'));
      return parsed && typeof parsed === 'object' ? parsed : null;
    } catch { return null; }
  }

  attachSeal(seal) {
    this.seal = seal;
  }

  // a floor was recorded: sidecar present (or this run), or a rotated generation proves it.
  floorKnown() {
    if (this.floor !== null) return true;
    try { return fs.statSync(this.rotatedPath).isFile(); } catch { return false; }
  }

  // first record of the oldest generation; the floor check needs it inside the window.
  oldestGenerationFirst() {
    let target = null;
    try { if (fs.statSync(this.rotatedPath).isFile()) target = this.rotatedPath; } catch { /* none */ }
    if (!target) {
      try { if (fs.statSync(this.file).isFile()) target = this.file; } catch { return null; }
    }
    let text;
    try { text = fs.readFileSync(target, 'utf8'); } catch { return null; }
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      try { return JSON.parse(line); } catch { continue; } // torn line: read() skips it too
    }
    return null;
  }

  _writeAlarmHead() {
    if (this.floor === null) return;
    this.count += 1;
    const payload = JSON.stringify({
      head: this.seal ? this.seal.currentHead() : null,
      floor: this.floor,
      gens: this.gens,
      count: this.count,
    });
    const tmp = `${this.alarmHeadFile}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    try {
      writeDurableSync(tmp, payload);
      fs.renameSync(tmp, this.alarmHeadFile);
      fsyncDir(this.dir);
    } catch {
      try { fs.rmSync(tmp, { force: true }); } catch { /* best effort */ }
    }
  }

  // clean shutdown refresh (owner 5B 2026-12-07): one write per shutdown, a known floor is kept.
  writeAlarmHead() {
    if (this.floor === null) {
      const first = this.oldestGenerationFirst();
      const p = first && first.chain && first.chain.p;
      if (typeof p !== 'string') return; // nothing to anchor
      this.floor = p;
    }
    this.gens = this._directoryGenerations();
    this._writeAlarmHead();
  }

  // F2: the generations the sidecar vouches for; only the rotated name is ever claimed.
  _directoryGenerations() {
    try { return fs.statSync(this.rotatedPath).isFile() ? [path.basename(this.rotatedPath)] : []; }
    catch { return []; }
  }

  missingGenerations(names) {
    const known = path.basename(this.rotatedPath);
    return (Array.isArray(names) ? names : []).filter((n) => {
      if (n !== known) return true;
      try { return !fs.statSync(this.rotatedPath).isFile(); } catch { return true; }
    });
  }

  records(strict = false) {
    const lines = [];
    for (const file of [this.rotatedPath, this.file]) { // oldest generation first
      let text;
      try { text = fs.readFileSync(file, 'utf8'); } catch (e) { if (strict && e.code !== 'ENOENT') throw e; continue; }
      for (const line of text.split('\n')) {
        if (!line.trim()) continue;
        try { lines.push(JSON.parse(line)); } catch { /* torn or corrupt line: skip */ }
      }
    }
    return lines;
  }

  read({ limit = 200, includeAll = false } = {}) {
    const cap = Math.max(1, Math.min(Number(limit) || 200, MAX_LIMIT));
    const lines = this.records();
    const filtered = includeAll ? lines : lines.filter(e => !(e && ((e.kind === 'proxy-request' && e.req?.outcome === 'success')
      || (e.kind === 'event' && e.event?.action === 'credential-decrypt'))));
    return filtered.slice(-cap).reverse();
  }

  query({ limit = 200, includeAll = false, type, before, eventId } = {}) {
    if (type && !['keys', 'connections', 'scans', 'system'].includes(type)) return { error: 'invalid_activity_type' };
    // Repeated metadata only needs masking once per query. Never retain the cache across reads.
    const strings = new Map();
    const records = this.records(true).reverse().map(e => {
      const type = activityType(e);
      return { ...redactDeep(e, 0, strings), activity: { ...redactDeep(safeActivity(e.activity), 0, strings),
        ...(type ? { type } : {}), attention: needsAttention(e) } };
    });
    const receipts = new Map(records.filter(e => e.activity.role === 'receipt' && e.activity.operationId).map(e => [e.activity.operationId, e]));
    const parent = new Map();
    const enrichments = new Map();
    for (const row of records) {
      if (row.kind === 'caller-enrichment' && row.event?.requestId && row.event.targetEventId) {
        enrichments.set(row.event.targetEventId + ':' + row.event.requestId, row.event.caller);
      }
    }
    for (const e of records) {
      const receipt = receipts.get(e.activity.operationId || e.req?.operationId);
      if (receipt && receipt !== e && e.event?.action !== 'decoy-hit' && (e.activity.role === 'step' || e.activity.role === 'probe' || e.req?.probe === true)) {
        (receipt.related ||= []).push(e);
        parent.set(e.id, receipt);
      }
      if (e.req) {
        const caller = enrichments.get(e.id + ':' + e.req.requestId);
        if (caller) {
          e.req.caller = caller;
          e.req.enriched = true;
          delete e.activity.attention;
          e.activity.attention = needsAttention(e);
        }
      }
    }
    for (const receipt of receipts.values()) receipt.related?.reverse();
    const visible = records.filter(e => !parent.has(e.id) && e.kind !== 'caller-enrichment');
    const typed = visible.filter(e => !type || e.activity.type === type);
    const attentionCount = typed.filter(needsAttention).length;
    if (eventId) {
      const found = parent.get(eventId) || visible.find(e => e.id === eventId);
      return { events: found ? [found] : [], nextCursor: null, attentionCount, lookup: found ? 'found' : 'unavailable' };
    }
    const filtered = typed.filter(e => includeAll || needsAttention(e));
    let offset = 0;
    if (before) {
      const index = filtered.findIndex(e => e.id === before);
      if (index < 0) return { error: 'history_cursor_unavailable' };
      offset = index + 1;
    }
    const cap = Math.max(1, Math.min(Number(limit) || 200, MAX_LIMIT));
    const events = filtered.slice(offset, offset + cap);
    return { events, nextCursor: offset + cap < filtered.length ? events.at(-1).id : null, attentionCount };
  }
}

function createHistoryStore(vaultDir) {
  return new HistoryStore(vaultDir);
}

// ---- process-level active store -------------------------------------------------------
// rollbackFile and emitHistoryEvent have no handle on the service's store, so the service registers the
// active store here. tests that never start a service emit nothing.

let active = null;

function setActiveHistory(store) {
  active = store || null;
}

function emitHistoryEvent(action, subject, verdict, reason) {
  if (!active) return null;
  return active.append({ kind: 'event', event: { action, subject, verdict, reason } });
}

module.exports = { HistoryStore, createHistoryStore, setActiveHistory, emitHistoryEvent, maskValue, needsAttention,
  currentHistoryOperation: () => operationContext.getStore(),
  runHistoryOperation: (operation, fn) => operationContext.run(operation, fn),
};
