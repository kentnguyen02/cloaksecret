'use strict';

// alarm-trail seal (F08-3, audit 2026-11-28): every record carries chain.p, an HMAC of the previous record
// keyed with the vault master key, and the store remembers the head it wrote. a rewrite, reorder or
// truncation changes a hash the service knows, so verify reports ok:false instead of serving a laundered
// trail. a key cannot protect against a thief who holds it; entries written with no key say keyed:false.

const crypto = require('node:crypto');

const MAX_VERIFY_RECORDS = 1000;

function hashRecord(record) {
  return crypto.createHash('sha256').update(JSON.stringify(record), 'utf8').digest('hex');
}

// derived, not the master key: the store zeroizes its buffer on shutdown and the seal must outlive it.
function deriveSealKey(masterKey) {
  if (!Buffer.isBuffer(masterKey) || masterKey.length === 0) return null;
  return crypto.createHmac('sha256', masterKey).update('alarm-seal').digest();
}

function tailHead(base, linkOf) {
  try {
    const recent = base.read({ limit: MAX_VERIFY_RECORDS, includeAll: true });
    if (!recent.length) return 'genesis';
    return linkOf(recent[0]); // read() is newest-first
  } catch {
    return 'genesis';
  }
}

function createSealedHistory(base, { log = null, masterKey = null } = {}) {
  const sealKey = deriveSealKey(masterKey);
  const linkOf = (record) => (sealKey
    ? crypto.createHmac('sha256', sealKey).update(JSON.stringify(record), 'utf8').digest('hex')
    : hashRecord(record));
  let head = tailHead(base, linkOf);
  let lastVerdict = null;

  if (typeof base.attachSeal === 'function') base.attachSeal({ currentHead: () => head });

  function append(event) {
    const record = base.append({ ...(event || {}), chain: { p: head, keyed: !!sealKey } });
    if (!record || !record.chain) return record;
    head = linkOf(record);
    return record;
  }

  function verify() {
    let probe;
    try {
      probe = base.read({ limit: MAX_VERIFY_RECORDS, includeAll: true });
    } catch (e) {
      return { ok: false, reason: 'read-failed', detail: String(e && e.message || e).slice(0, 120) };
    }
    const ordered = probe.slice().reverse();
    let brokenAt = null;
    let unsealed = false;
    let unverifiable = false;
    for (let i = 1; i < ordered.length; i++) {
      const entry = ordered[i];
      // how an entry sealed its link is recorded IN the entry (keyed), never assumed.
      const entryKeyed = !!(entry && entry.chain && entry.chain.keyed === true);
      if (!entryKeyed) unsealed = true;
      else if (!sealKey) unverifiable = true;
      const prev = entryKeyed
        ? (sealKey ? linkOf(ordered[i - 1]) : null)
        : hashRecord(ordered[i - 1]);
      const link = entry && entry.chain && entry.chain.p;
      if (prev === null) continue; // sealed earlier, this boot has no key to check it with
      if (link !== prev) { brokenAt = { index: i, id: entry && entry.id, expected: prev, found: link || null }; break; }
    }
    const newest = ordered[ordered.length - 1] || null;
    const actualHead = newest ? linkOf(newest) : 'genesis';
    const headMatches = unverifiable || actualHead === head;
    // WP7 floor anchor (finding 6, owner 5B 2026-12-07): the sidecar floor closes the oldest-link gap.
    const anchor = base.readAlarmHead ? base.readAlarmHead() : null;
    const floorKnown = !!(base.floorKnown && base.floorKnown());
    const firstRec = base.oldestGenerationFirst ? base.oldestGenerationFirst() : null;
    const oldestFirstId = firstRec && firstRec.id;
    const floorFound = (ordered[0] && ordered[0].chain && ordered[0].chain.p) || null;
    let truncated = false;
    let expectedFloor = anchor ? anchor.floor : null;
    if (ordered.length === 0) {
      truncated = anchor !== null || floorKnown;
    } else if (oldestFirstId && ordered[0].id === oldestFirstId) {
      if (anchor) truncated = floorFound !== anchor.floor;
      else truncated = floorKnown || (typeof floorFound === 'string' && floorFound !== 'genesis');
    }
    // F2 (debug review 2026-12-07, owner A): a generation over the window is caught by name.
    let missingGeneration = null;
    const claimedGenerations = anchor && Array.isArray(anchor.gens) ? anchor.gens : null;
    if (claimedGenerations && claimedGenerations.length > 0 && typeof base.missingGenerations === 'function') {
      const missing = base.missingGenerations(claimedGenerations);
      if (missing.length > 0) { truncated = true; missingGeneration = missing[0]; }
    }
    const ok = !brokenAt && !truncated && !unverifiable && headMatches;
    const verdict = {
      ok,
      keyed: !unsealed && !!sealKey,
      records: ordered.length,
      checked: Math.min(ordered.length, MAX_VERIFY_RECORDS),
      // broken link: rewrite; bad head: truncated tail; bad floor: truncation at the old end.
      reason: brokenAt ? 'link-broken'
        : (truncated ? 'truncation'
          : (unverifiable ? 'key-unavailable' : (headMatches ? 'ok' : 'head-mismatch'))),
      brokenAt,
      expectedFloor,
      foundFloor: floorFound,
      missingGeneration,
      expectedHead: head,
      actualHead,
    };
    if (log && verdict.reason !== lastVerdict) {
      lastVerdict = verdict.reason;
      if (ok) log.event('audit-chain-verified', { records: verdict.records });
      else log.security('audit-chain-broken', { reason: verdict.reason, records: verdict.records, brokenAt: verdict.brokenAt });
    }
    return verdict;
  }

  return {
    dir: base.dir,
    file: base.file,
    append,
    verify,
    head: () => head,
    // clean shutdown hook (owner 5B): refresh the sidecar once, never per append.
    writeAlarmHead() { if (base.writeAlarmHead) base.writeAlarmHead(); },
    query(opts = {}) {
      return { ...base.query(opts), integrity: verify() };
    },
    read(opts = {}) {
      const events = base.read(opts);
      const verdict = verify();
      try {
        Object.defineProperty(events, 'integrity', { value: verdict, enumerable: false });
      } catch { /* frozen array: the caller still gets the events */ }
      return events;
    },
  };
}

module.exports = { createSealedHistory, hashRecord };
