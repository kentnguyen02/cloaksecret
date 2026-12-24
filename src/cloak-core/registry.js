'use strict';

// reference registry: opaque reference -> credential record. metadata only, values live in SecretStore.
// registry.enc is AES-256-GCM under the vault key. plaintext registry.json leaked the ref->id map to
// same-user processes (2026-11-03); legacy files migrate and delete on open.

const fs = require('node:fs');
const path = require('node:path');
const { generateReference } = require('./reference');
const { withFileLock, atomicWriteFileSync } = require('./filelock');
const { encryptValue, decryptValue } = require('./store');
const {
  MAX_LINES, emptyUsage, spend, encode, applyLine, readDelta, readTail, replaceWithTail,
} = require('./usageLog');

function revision(file) {
  const st = fs.statSync(file, { bigint: true });
  return [st.ino, st.mtimeNs, st.ctimeNs, st.size].join('/');
}

const REGISTRY_VERSION = 1;

class Registry {
  constructor(dataDir, { masterKeyProvider = null, usageMaxLines = MAX_LINES } = {}) {
    this.dataDir = dataDir;
    this.path = path.join(dataDir, 'registry.json');           // legacy plaintext (migration source only)
    this.encPath = path.join(dataDir, 'registry.enc');
    this.lockPath = path.join(dataDir, 'registry.json.lock');
    this.masterKeyProvider = masterKeyProvider;
    this.records = new Map(); // id -> record
    this.byReference = new Map(); // reference -> id
    this.loadedMtime = 0;
    this.usagePath = path.join(dataDir, 'usage.jsonl');
    this.usage = new Map(); // id -> live counters (folded snapshot + the log since it)
    this.usageOffset = 0;
    this.usageLines = 0;
    this.usageMaxLines = usageMaxLines;
    if (fs.existsSync(this.path) || fs.existsSync(this.encPath)) {
      this._adopt(this._readDisk());
    } else if (this._registryKey()) {
      this._commit([], []);
    } else {
      this._adopt(new Map());
    }
    this._seedUsage();
  }

  _registryKey() {
    if (!this.masterKeyProvider) return null;
    const k = this.masterKeyProvider();
    return (k && k.length === 32) ? k : null;
  }

  _readDisk() {
    const out = new Map();
    // Encrypted form first (the only production form since the 2026-11-03 incident).
    if (fs.existsSync(this.encPath)) {
      const key = this._registryKey();
      if (!key) throw new Error('registry-encrypted-but-no-master-key');
      const wrapped = JSON.parse(fs.readFileSync(this.encPath, 'utf8'));
      const parsed = JSON.parse(decryptValue(key, wrapped.payload).toString('utf8'));
      if (parsed.version !== REGISTRY_VERSION) throw new Error('registry-version-unsupported');
      for (const rec of parsed.records || []) out.set(rec.id, rec);
      this.loadedMtime = revision(this.encPath);
      return out;
    }
    // Legacy plaintext: load, migrate to the encrypted form, remove the plaintext.
    if (fs.existsSync(this.path)) {
      const parsed = JSON.parse(fs.readFileSync(this.path, 'utf8'));
      if (parsed.version !== REGISTRY_VERSION) throw new Error('registry-version-unsupported');
      for (const rec of parsed.records || []) out.set(rec.id, rec);
      this.loadedMtime = revision(this.path);
      if (this._registryKey()) {
        this._writeEncrypted(out);
        try { fs.rmSync(this.path, { force: true }); } catch { /* best effort */ }
      }
      return out;
    }
    return out;
  }

  _writeEncrypted(disk) {
    const key = this._registryKey();
    if (!key) {
      // S15 (audit 2026-11-06): writing the ref->id map in plaintext is the 2026-11-03 incident shape, so a
      // keyless context refuses instead of degrading. legacy reads still work.
      throw new Error('registry-keyless-write-refused: no master key available — refusing to write the registry as plaintext. '
        + 'Construct the Registry with a masterKeyProvider (the SecretStore\'s master key).');
    }
    const plain = JSON.stringify({ version: REGISTRY_VERSION, records: [...disk.values()] });
    atomicWriteFileSync(this.encPath, JSON.stringify({ format: 'enc-v1', payload: encryptValue(key, Buffer.from(plain, 'utf8')) }, null, 2), { mode: 0o600 });
    this.loadedMtime = revision(this.encPath);
  }

  _adopt(map) {
    this.records = map;
    this.byReference = new Map();
    this.bindingByReference = new Map();
    for (const rec of map.values()) {
      this.byReference.set(rec.reference, rec.id);
      for (const binding of rec.bindings || []) {
        this.byReference.set(binding.reference, rec.id);
        this.bindingByReference.set(binding.reference, binding.id);
      }
    }
  }

  // O1: counters live in usage.jsonl since the last fold; the record keeps the
  // folded snapshot. seeding replays the log over that snapshot.
  _seedUsage() {
    this.usage = new Map();
    this.usageOffset = 0;
    this.usageLines = 0;
    this._reseed = false;
    // the folded snapshot may be newer than our copy (another process compacted), so re-read it
    try { this._adopt(this._readDisk()); } catch { /* keep the copy we have */ }
    for (const rec of this.records.values()) {
      if (!rec.usage) continue;
      this.usage.set(rec.id, {
        count: rec.usage.count || 0,
        windowCount: rec.usage.windowCount || 0,
        windowStart: rec.usage.windowStart || 0,
      });
    }
    const d = readDelta(this.usagePath, 0);
    for (const line of d.lines) this._applyLine(line);
    this.usageOffset = d.offset;
  }

  _applyLine(line) {
    this.usageLines++;
    if (line.op === 'reset' && line.id === '*') {
      const at = Number.isInteger(line.at) ? line.at : Date.now();
      for (const [id] of this.usage) this.usage.set(id, emptyUsage(at));
      return;
    }
    const rec = this.records.get(line.id);
    if (!rec) return; // a removed credential keeps no counter
    const prev = this.usage.get(line.id) || emptyUsage(line.at || Date.now());
    this.usage.set(line.id, applyLine(prev, line, rec.policy || {}));
  }

  _syncUsage() {
    // a request that just appended already applied its own line, so the offset sits past it and
    // this is only a stat. reading happens when the file grew for someone else, and opening a
    // file another process just wrote is the expensive case (0.038 ms cold, 14 ms warm on Windows).
    if (this._reseed) { this._reseed = false; this._seedUsage(); return; }
    const d = readDelta(this.usagePath, this.usageOffset);
    if (d.shrunk) { this._seedUsage(); return; } // another process folded the log under us
    this.usageOffset = d.offset;
    for (const line of d.lines) this._applyLine(line);
  }

  // append our own line and move the offset past it without re-reading: the caller applied the
  // same change in memory. a size we did not predict means a foreign line slipped in, so the next
  // sync replays from the snapshot instead of guessing where that line starts.
  _appendOwn(line) {
    const text = encode(line);
    const bytes = Buffer.byteLength(text, 'utf8');
    let sizeBefore = -1;
    try { sizeBefore = fs.statSync(this.usagePath).size; } catch { /* the log appears here */ }
    try {
      fs.appendFileSync(this.usagePath, text, { mode: 0o600 });
    } catch { return false; }
    const expected = (sizeBefore < 0 ? 0 : sizeBefore) + bytes;
    let after = -1;
    try { after = fs.statSync(this.usagePath).size; } catch { /* keep -1 */ }
    if (after === expected) this.usageOffset = expected;
    else this._reseed = true;
    return true;
  }

  _usageOf(id, now) {
    const st = this.usage.get(id);
    return st ? { ...st } : emptyUsage(now);
  }

  // projections read the live counter, never the stale folded snapshot
  _withUsage(rec) {
    if (!rec) return null;
    const st = this.usage.get(rec.id);
    return st ? { ...rec, usage: { ...st } } : rec;
  }

  // fold the log into registry.enc so it never grows without bound. lines this instance has not
  // applied yet stay in the log, so a fold never swallows another process's write.
  _maybeCompact() {
    if (this.usageLines <= this.usageMaxLines) return;
    try {
      this._syncUsage();
      withFileLock(this.lockPath, () => {
        const disk = this._readDisk();
        for (const [id, st] of this.usage) {
          const rec = disk.get(id);
          if (!rec) continue;
          disk.set(id, { ...rec, usage: { count: st.count, windowCount: st.windowCount, windowStart: st.windowStart } });
        }
        this._writeEncrypted(disk);
        this._adopt(disk);
        replaceWithTail(this.usagePath, readTail(this.usagePath, this.usageOffset));
        this.usageOffset = 0;
        this.usageLines = 0;
      });
    } catch { /* compaction is optional: the log stays the truth */ }
  }

  _commit(touchedIds, removedIds) {
    withFileLock(this.lockPath, () => {
      const disk = this._readDisk();
      for (const id of touchedIds) { const r = this.records.get(id); if (r) disk.set(id, r); }
      for (const id of removedIds) disk.delete(id);
      this._writeEncrypted(disk);
      this._adopt(disk);
    });
  }

  // M10 (audit 2026-11-10): read-modify-write ONE record under the cross-process lock from the disk copy;
  // a whole-record overlay lost concurrent updates.
  _mutateRecord(id, mutate) {
    let out = null;
    withFileLock(this.lockPath, () => {
      const disk = this._readDisk();
      // disk decides existence: a record another process deleted must not come back.
      if (!disk.has(id)) { this._adopt(disk); return; }
      const rec = disk.get(id);
      if (!rec) return;
      const next = mutate(rec) || rec;
      disk.set(id, next);
      this._writeEncrypted(disk);
      this._adopt(disk);
      out = next;
    });
    return out;
  }

  _refreshIfChanged() {
    try {
      const statPath = fs.existsSync(this.encPath) ? this.encPath : this.path;
      if (revision(statPath) !== this.loadedMtime) { this._adopt(this._readDisk()); return true; }
    } catch { /* keep what we have */ }
    return false;
  }

  refresh() { return this._refreshIfChanged(); }

  create({ provider, reference, referenceTag, label, policy, upstream, decoy }) {
    const id = `cred_${require('node:crypto').randomBytes(12).toString('hex')}`;
    const ref = reference || generateReference(referenceTag || provider);
    if (this.byReference.has(ref)) throw new Error('reference-collision');
    const record = {
      id,
      reference: ref,
      provider: String(provider || 'generic'),
      label: label ? String(label).slice(0, 120) : null,
      policy,
      upstream: upstream || null,
      // decoy (owner design 2026-11-13): a fake key for token thieves, a hit fires a silent alarm.
      decoy: decoy === true,
      status: 'active',
      createdAt: new Date().toISOString(),
    };
    this.records.set(id, record);
    this.byReference.set(ref, id);
    try {
      this._commit([id], []);
    } catch (e) {
      // a failed write must not leave memory ahead of disk (served state the disk lacks)
      this.records.delete(id);
      this.byReference.delete(ref);
      throw e;
    }
    return { id, reference: ref };
  }

  // bind a validated upstream destination at cloak time (universal routing 2026-11-05). a binding is
  // locked once the credential has been USED (usage.count > 0); a never-used one is a cloak-time mistake
  // and may be corrected, returning { ok: true, rebound: true }.
  setUpstream(id, upstream, { expectedBaseUrl } = {}) {
    this._refreshIfChanged();
    if (!this.records.get(id)) return null;
    this._syncUsage();
    // M10: the used-check and the write are one RMW under the lock, so a stale view cannot rebind.
    // F03-4 (WP8h): an omitted verification field is kept; only markUpstreamVerified moves it.
    const boundUpstream = (rec) => {
      const old = rec.upstream;
      if (!old || old.baseUrl !== upstream.baseUrl) return upstream;
      const merged = { ...upstream };
      for (const k of ['verified', 'verifiedAt', 'verifyError']) {
        if (merged[k] === undefined && old[k] !== undefined) merged[k] = old[k];
      }
      return merged;
    };
    let result = null;
    const next = this._mutateRecord(id, (rec) => {
      if (expectedBaseUrl !== undefined && (rec.status !== 'active' || rec.upstream?.baseUrl !== expectedBaseUrl)) {
        result = { ok: false, reason: 'destination-changed' };
        return rec;
      }
      if (rec.upstream && rec.upstream.baseUrl !== upstream.baseUrl) {
        const tally = this.usage.get(id);
        const used = (tally && Number.isInteger(tally.count) && tally.count > 0)
          || (rec.usage && Number.isInteger(rec.usage.count) && rec.usage.count > 0);
        if (used || rec.bindings?.length || rec.pausedSlots?.length) { result = { ok: false, reason: 'already-bound' }; return rec; }
        rec.upstream = upstream;
        result = { ok: true, rebound: true };
        return rec;
      }
      rec.upstream = boundUpstream(rec);
      result = { ok: true };
      return rec;
    });
    if (!next) return null;
    return result;
  }

  // F03-4: a binding recorded while the hostname did not resolve stays with
  // verified: false until a connection test or a real forward clears it.
  markUpstreamVerified(id) {
    this._refreshIfChanged();
    if (!this.records.get(id)) return null;
    return this._mutateRecord(id, (rec) => {
      if (rec.upstream && rec.upstream.verified === false) {
        rec.upstream = { ...rec.upstream, verified: true, verifiedAt: new Date().toISOString() };
      }
      return rec;
    });
  }

  // M10 (WP4 2026-12-07): persist the auth style an accepted probe proved.
  recordAuthInjection(id, authInjection) {
    if (!['authorization-bearer', 'x-api-key', 'x-goog-api-key'].includes(authInjection)) return null;
    this._refreshIfChanged();
    if (!this.records.get(id)) return null;
    return this._mutateRecord(id, (rec) => {
      if (rec.upstream && rec.upstream.authInjection !== authInjection) {
        rec.upstream = { ...rec.upstream, authInjection };
      }
      return rec;
    });
  }

  // slot record (owner case 2026-11-14): a later key in the same {app, context} inherits this destination.
  recordSlot(id, slot) {
    this._refreshIfChanged();
    if (!this.records.get(id)) return null;
    return this._mutateRecord(id, (rec) => {
      rec.slot = { app: slot.app, context: slot.context, file: slot.file || null };
      return rec;
    });
  }

  // A shared credential may be used by more than one app. Keep override ownership per file.
  recordConsumerOverride(id, file, context, descriptor, keyFile = file) {
    return this._mutateRecord(id, rec => {
      const list = (rec.consumerOverrides || []).filter(item => item.file !== file || item.context !== context
        || (item.keyFile && item.keyFile !== keyFile));
      if (descriptor) list.push({ file, context, descriptor, keyFile });
      if (list.length) rec.consumerOverrides = list;
      else delete rec.consumerOverrides;
      return rec;
    });
  }

  recordOpenCodeOverride(id, file, context, depth) {
    return this._mutateRecord(id, rec => {
      const list = (rec.openCodeOverrides || []).filter(item => item.file !== file || item.context !== context);
      if (Number.isInteger(depth)) list.push({ file, context, depth });
      if (list.length) rec.openCodeOverrides = list;
      else delete rec.openCodeOverrides;
      return rec;
    });
  }

  // usage truth (owner spec 2026-11-14): a call the vendor never received is not a use. chargedWindowStart
  // (audit 2026-11-20): a refund must not free a slot in a window another request already rolled;
  // callers that do not know the window keep the old behavior.
  refundUse(id, chargedWindowStart = null) {
    this._refreshIfChanged();
    const rec = this.records.get(id);
    if (!rec) return null;
    this._syncUsage();
    const st = this.usage.get(id);
    if (st && (st.count > 0 || st.windowCount > 0)) {
      const line = { op: 'refund', id, at: Date.now() };
      if (chargedWindowStart !== null && chargedWindowStart !== undefined) line.ws = chargedWindowStart;
      this.usage.set(id, applyLine(st, line, rec.policy || {}));
      this._appendOwn(line);
    }
    return this._withUsage(rec);
  }

  // one-time reset of stored counters; the caller writes its own marker.
  resetUsage() {
    this._refreshIfChanged();
    this._syncUsage();
    let n = 0;
    for (const rec of this.records.values()) {
      const st = this.usage.get(rec.id);
      if (st && (st.count > 0 || st.windowCount > 0)) n++;
    }
    if (n === 0) return 0;
    const line = { op: 'reset', id: '*', at: Date.now() };
    for (const id of this.usage.keys()) this.usage.set(id, emptyUsage(line.at));
    this._appendOwn(line);
    return n;
  }

  get(id) {
    if (!this.records.has(id)) this._refreshIfChanged();
    const rec = this.records.get(id);
    if (!rec) return null;
    this._syncUsage();
    return this._withUsage(rec);
  }
  // A reference selects a binding. Policy, counters and the secret belong to the credential.
  getByReference(ref) {
    this._refreshIfChanged();
    const id = this.byReference.get(ref);
    if (!id) return null;
    const record = this.get(id);
    if (this.byReference.get(ref) !== id) return null;
    const bindingId = this.bindingByReference.get(ref);
    return record && bindingId ? { ...record, reference: ref, bindingId, protocol: record.bindings?.find(b => b.id === bindingId)?.protocol } : record;
  }

  ensureBinding(id, bindingId, { reference, ownership, upstream, metadata } = {}) {
    if (!/^binding_[a-f0-9]{32}$/.test(bindingId)) throw new Error('invalid-binding');
    const record = this._mutateRecord(id, rec => {
      if (rec.status !== 'active' || rec.decoy) throw new Error('credential-unavailable');
      rec.bindings ||= [];
      const existing = rec.bindings.find(b => b.id === bindingId);
      if (upstream && rec.upstream?.baseUrl !== upstream) throw new Error('destination-changed');
      if (existing && reference && existing.reference !== reference) throw new Error('binding-changed');
      const binding = existing || { id: bindingId, reference: reference || generateReference(rec.provider) };
      if (metadata) {
        const { appId, configurationId, providerId, context, verifiedAt, revision, protocol } = metadata;
        Object.assign(binding, { appId, configurationId, providerId, context, verifiedAt, revision });
        if (protocol) binding.protocol = protocol;
        if (metadata.templateApi) binding.templateApi = metadata.templateApi;
        if (metadata.origin) binding.origin = metadata.origin;
      }
      if (!existing) rec.bindings.push(binding);
      if (rec.pausedSlots) rec.pausedSlots = rec.pausedSlots.filter(slot => slot !== bindingId);
      if (ownership) {
        const { file, context, keyFile } = ownership;
        rec.consumerOverrides = (rec.consumerOverrides || []).filter(item => item.file !== file ||
          item.context !== context || (item.keyFile && item.keyFile !== keyFile));
        rec.consumerOverrides.push(ownership);
      }
      return rec;
    });
    if (!record) throw new Error('credential-unavailable');
    return record.bindings.find(b => b.id === bindingId).reference;
  }

  rejoinBinding(parent, id, reference) {
    return withFileLock(this.lockPath, () => {
      const disk = this._readDisk();
      const rec = disk.get(parent), split = disk.get(id);
      if (rec?.status !== 'active' || split?.status !== 'active' || split.bindings?.length !== 1 ||
          split.bindings[0].reference !== reference || rec.upstream?.baseUrl !== split.upstream?.baseUrl ||
          rec.bindings?.some(b => b.id === split.bindings[0].id)) return false;
      for (const field of ['bindings', 'consumerOverrides', 'openCodeOverrides']) {
        if (split[field]) (rec[field] ||= []).push(...split[field]);
      }
      disk.delete(id);
      this._writeEncrypted(disk);
      this._adopt(disk);
      return true;
    });
  }

  splitBinding(id, { bindingId, reference, file, context, boundFile }, saveSecret) {
    return withFileLock(this.lockPath, () => {
      const disk = this._readDisk();
      const rec = disk.get(id);
      const binding = rec?.bindings?.find(b => b.id === bindingId && b.reference === reference);
      if (!binding || binding.disconnected || rec.status !== 'active' || rec.decoy ||
          binding.context !== context || !rec.upstream) return null;
      if (rec.bindings.length < 2 && !rec.pausedSlots?.length) return null;

      const next = {
        id: 'cred_' + require('node:crypto').randomBytes(12).toString('hex'),
        reference: generateReference(rec.provider),
        provider: rec.provider,
        label: rec.label,
        policy: rec.policy,
        upstream: { ...rec.upstream, verified: false, verifiedAt: null, verifyError: null },
        status: 'active',
        createdAt: new Date().toISOString(),
        bindings: [binding],
      };
      const moveOverrides = (field, owns) => {
        const moved = rec[field]?.filter(owns);
        if (!moved?.length) return;
        next[field] = moved;
        rec[field] = rec[field].filter(item => !owns(item));
        if (!rec[field].length) delete rec[field];
      };
      moveOverrides('consumerOverrides', o => o.context === context && (o.keyFile || o.file) === file);
      moveOverrides('openCodeOverrides', o => o.context === context && o.file === boundFile);
      rec.bindings = rec.bindings.filter(b => b !== binding);
      if (!rec.bindings.length) delete rec.bindings;
      disk.set(next.id, next);
      // Publish both records together only after the new secret is durable.
      saveSecret(next.id);
      this._writeEncrypted(disk);
      this._adopt(disk);
      return next.id;
    });
  }

  setDisconnected(id, bindingId, reference, disconnected) {
    return this._mutateRecord(id, rec => {
      const binding = rec.bindings?.find(b => b.id === bindingId && b.reference === reference);
      if (!binding || rec.status !== 'active' || binding.origin === 'consumer') throw new Error('binding-changed');
      binding.disconnected = disconnected;
      return rec;
    });
  }

  rememberSlot(id, slot, paused) {
    return this._mutateRecord(id, rec => {
      if (rec.status !== 'active') throw Error('credential-unavailable');
      rec.pausedSlots = (rec.pausedSlots || []).filter(item => item !== slot);
      if (paused) rec.pausedSlots.push(slot);
      return rec;
    });
  }

  revokeBinding(id, bindingId, expectedReference, ownership, pause = false) {
    let removed = false;
    this._mutateRecord(id, rec => {
      const index = rec.bindings?.findIndex(b => b.id === bindingId
        && (!expectedReference || b.reference === expectedReference)) ?? -1;
      if (index >= 0) {
        if (ownership && rec.consumerOverrides) {
          rec.consumerOverrides = rec.consumerOverrides.filter(item => item.file !== ownership.file ||
            item.context !== ownership.context || item.keyFile !== ownership.keyFile);
          if (!rec.consumerOverrides.length) delete rec.consumerOverrides;
        }
        if (pause) rec.pausedSlots = [...new Set([...(rec.pausedSlots || []), bindingId])];
        rec.bindings.splice(index, 1);
        if (!rec.bindings.length) delete rec.bindings;
        removed = true;
      }
      return rec;
    });
    return removed;
  }

  remove(id) {
    const rec = this.records.get(id);
    if (!rec) return false;
    this.records.delete(id);
    this.byReference.delete(rec.reference);
    try {
      this._commit([], [id]);
    } catch (e) {
      // a failed write must not leave memory behind disk (a lost record the disk still has)
      this.records.set(id, rec);
      this.byReference.set(rec.reference, id);
      throw e;
    }
    return true;
  }

  removeIfUnused(id) {
    let result = { removed: false, reason: 'unknown' };
    // verifier note 2026-12-08 (Low): the usage tally used to be synced BEFORE the lock, so a
    // concurrent app could append a use line in the gap and get a just-used credential deleted
    // on a stale tally. disk is read first, THEN the tally is re-synced under the same lock:
    // a use appended before the lock (usage.jsonl appends are lock-free) is now honored.
    withFileLock(this.lockPath, () => {
      const disk = this._readDisk();
      this._syncUsage();
      const rec = disk.get(id);
      if (!rec) { result = { removed: false, reason: 'unknown' }; return; }
      const tally = this.usage.get(id);
      const used = (tally && Number.isInteger(tally.count) && tally.count > 0)
        || (rec.usage && Number.isInteger(rec.usage.count) && rec.usage.count > 0);
      if (used || rec.bindings?.length || rec.pausedSlots?.length) { result = { removed: false, reason: 'in_use' }; return; }
      disk.delete(id);
      this._writeEncrypted(disk);
      this._adopt(disk);
      result = { removed: true };
    });
    return result;
  }

  // reclassify (incident F6): promote or demote a credential's provider, the reference stays stable. the
  // upstream binding belongs to the old classification, so it is cleared with the rewrite.
  reclassify(id, { provider, allowedPathPrefixes }) {
    this._refreshIfChanged();
    if (!this.records.get(id)) return null;
    return this._mutateRecord(id, (rec) => {
      rec.provider = String(provider);
      rec.policy = { ...(rec.policy || {}), allowedPathPrefixes: [...(allowedPathPrefixes || [])] };
      rec.upstream = null;
      return rec;
    });
  }

  // discovery contract (2026-11-20): only allowDiscovery exists; an unknown flag is refused so the route
  // cannot persist something policy.js does not read.
  setPolicyFlag(id, { allowDiscovery }) {
    if (typeof allowDiscovery !== 'boolean') return null;
    this._refreshIfChanged();
    if (!this.records.get(id)) return null;
    return this._mutateRecord(id, (rec) => {
      rec.policy = { ...(rec.policy || {}), allowDiscovery };
      return rec;
    });
  }

  list() {
    this._refreshIfChanged();
    this._syncUsage();
    return [...this.records.values()].map(r => ({
      id: r.id, reference: r.reference, provider: r.provider,
      label: r.label, status: r.status, createdAt: r.createdAt,
      decoy: r.decoy === true,
      usage: { count: (this.usage.get(r.id) || r.usage || {}).count || 0 },
      upstream: r.upstream ? { host: r.upstream.host, baseUrl: r.upstream.baseUrl, boundAt: r.upstream.boundAt,
        // F03-4: carried into every projection so the dashboard can show unverified.
        ...(r.upstream.verified === false ? { verified: false } : {}) } : null,
      caps: {
        maxRequests: (r.policy && r.policy.maxRequests) || null,
        rateLimit: (r.policy && r.policy.rateLimit) || null,
        allowedPathPrefixes: (r.policy && r.policy.allowedPathPrefixes) || null,
      },
    }));
  }

  // O1: the cap check reads the ledger and appends one line. A use never
  // rewrites the registry, so the per-request cost is one small append instead of a lock plus a
  // full decrypt, encrypt and rename.
  checkAndRecordUse(id) {
    if (!this.records.has(id)) this._refreshIfChanged();
    const rec = this.records.get(id);
    if (!rec) return { allowed: false, reason: 'not_found' };
    this._syncUsage();
    const now = Date.now();
    const out = spend(this._usageOf(id, now), rec.policy || {}, now);
    if (!out.allowed) {
      if (out.reason === 'rate_limited') return { allowed: false, reason: 'rate_limited', retryAfterMs: out.retryAfterMs };
      return { allowed: false, reason: 'spend_cap_reached', count: out.count };
    }
    const line = { op: 'use', id, at: now, ws: out.windowStart };
    this.usage.set(id, out.usage); // applied here, the append is its durable copy
    this._appendOwn(line);         // a refused append keeps the count in memory, never grants twice
    this._maybeCompact();
    const live = this._usageOf(id, now);
    return { allowed: true, count: live.count, windowStart: live.windowStart };
  }
}

module.exports = { Registry };
