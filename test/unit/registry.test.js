'use strict';
const TEST_SECRETS = require('../fixtures/secrets');

// one file per subject (fewer test files, same tests).
// merged, in order, from: reference.test.js, registryReclassifyUpstream.test.js, registryUsageLog.test.js, instantForget.test.js, instantForgetCap.test.js, setUpstreamVerifiedFlags.test.js, bindingName.test.js, policy.test.js, policyCustomBasePath.test.js, allowDiscoveryGrowth.test.js, tierGate.test.js

// ---- reference.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const { generateReference, parseReference, isReference } = require('../../src/cloak-core/reference');
const { evaluateOutgoing } = require('../../src/cloak-core/sendGuard');

test('reference: strict format', () => {
  const ref = generateReference('openai');
  assert.match(ref, /^CLOAK_REF_OPENAI_[0-9a-f]{32}$/);
  assert.ok(isReference(ref));
  assert.equal(parseReference(ref).provider, 'OPENAI');
});

test('reference: uniqueness and non-derivability from the secret', () => {
  const secret = 'the-real-secret-value';
  const a = generateReference('generic');
  const b = generateReference('generic');
  assert.notEqual(a, b, 'same input context yields distinct random references');
  assert.ok(!a.includes(Buffer.from(secret).toString('base64')));
  assert.ok(!Buffer.from(secret).toString('hex').split(':').some(part => part && a.includes(part)));
  // 128-bit entropy: collision probability negligible, but assert distinctness across a sample.
  const seen = new Set();
  for (let i = 0; i < 200; i++) seen.add(generateReference('x'));
  assert.equal(seen.size, 200);
});

test('reference: parse rejects malformed input', () => {
  for (const bad of [
    '', 'CLOAK_REF_', 'CLOAK_REF_A_bbb', 'CLOAK_REF_A_' + 'z'.repeat(32),
    'CLOAK_REF_A_' + 'A'.repeat(32), 'cloak://credential/abc', 'CLOAK_REF_OPENAI_' + '0'.repeat(31),
    'CLOAK_REF_' + 'x'.repeat(33) + '_' + '0'.repeat(32),
    null, undefined, 42, {},
  ]) {
    assert.equal(isReference(bad), false, `should reject: ${JSON.stringify(bad)}`);
  }
});

test('reference: provider tag sanitization', () => {
  assert.match(generateReference('openai-project!'), /^CLOAK_REF_OPENAIPROJECT_[0-9a-f]{32}$/);
  assert.match(generateReference(''), /^CLOAK_REF_GENERIC_[0-9a-f]{32}$/);
  assert.match(generateReference(null), /^CLOAK_REF_GENERIC_[0-9a-f]{32}$/);
});

test('reference: harmless in .env / shell contexts (token form, no URI syntax)', () => {
  const ref = generateReference('openai');
  assert.ok(!ref.includes('://'));
  assert.ok(!ref.includes('$'));
  assert.ok(!ref.includes('&'));
  assert.ok(!ref.includes('#'));
  assert.ok(!ref.includes('"'));
  assert.ok(!ref.includes("'"));
});

test('reference: send guard never flags fresh references as secrets', () => {
  const ref = generateReference('generic');
  const d = evaluateOutgoing({ text: `KEY=${ref}`, storedSecrets: [] });
  assert.equal(d.action, 'allow');
});
}

// ---- registryReclassifyUpstream.test.js ----
{
/** P2 (audit 2026-11-20): reclassify rewrote provider/policy but left rec.upstream — the
 *  stale bound destination kept feeding recordForRawKey, inheritSlotUpstream, buildVaultView
 *  and the pairing view after the credential changed class. The rewrite must clear it.
 *
 *  P2 (audit 2026-11-20): a refund landing after another request rolled the rate-limit
 *  window must not free a slot in the NEW window — the charge's window rides the use
 *  record/result and the refund only touches its own window. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Registry } = require('../../src/cloak-core/registry');
const { SecretStore } = require('../../src/cloak-core/store');

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function delay(ms) { return new Promise((r) => setTimeout(r, ms)); }

function makeRegistry(t) {
  const dir = tmpDir('cloak-test-reg-');
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 2 }); } catch {} });
  const store = new SecretStore(dir);
  return new Registry(dir, { masterKeyProvider: () => store.masterKey });
}

const STALE_UPSTREAM = { baseUrl: 'https://stale.example.com/v1', host: 'stale.example.com', port: null, authInjection: 'authorization-bearer', boundAt: new Date().toISOString() };

test('reclassify: the stale bound upstream disappears from the record and the pairing view', (t) => {
  const registry = makeRegistry(t);
  const { id } = registry.create({ provider: 'generic', label: 'x', policy: {}, upstream: STALE_UPSTREAM });
  assert.equal(registry.get(id).upstream?.baseUrl, STALE_UPSTREAM.baseUrl, 'precondition: bound');

  const rec = registry.reclassify(id, { provider: 'openai', allowedPathPrefixes: ['/v1/'] });
  assert.equal(rec.provider, 'openai');
  assert.deepEqual(rec.policy.allowedPathPrefixes, ['/v1/']);
  assert.equal(rec.upstream, null, 'the stale binding is cleared');

  const view = registry.list().find(r => r.id === id);
  assert.equal(view.upstream, null, 'the stale host is gone from the pairing view');
});

test('refundUse: a refund after a window rollover never frees the new window slot', async (t) => {
  const registry = makeRegistry(t);
  const { id } = registry.create({ provider: 'openai', label: 'x', policy: { rateLimit: { count: 1, windowMs: 50 } } });

  const a = registry.checkAndRecordUse(id);
  assert.equal(a.allowed, true);
  await delay(70);
  const b = registry.checkAndRecordUse(id);
  assert.equal(b.allowed, true);
  assert.notEqual(b.windowStart, a.windowStart, 'the window rolled between the two charges');

  // Refund the OLD charge: the lifetime count drops, the NEW window keeps its slot.
  registry.refundUse(id, a.windowStart);
  let usage = registry.get(id).usage;
  assert.equal(usage.count, 1, 'lifetime count refunded once');
  assert.equal(usage.windowCount, 1, 'the newer window keeps its slot — no free request from the drift');

  // Refund the charge that landed in the current window: its slot is refunded.
  registry.refundUse(id, b.windowStart);
  usage = registry.get(id).usage;
  assert.equal(usage.count, 0);
  assert.equal(usage.windowCount, 0, 'the refund applies inside its own window');
});

test('refundUse: legacy callers without a window keep the old behavior', async (t) => {
  const registry = makeRegistry(t);
  const { id } = registry.create({ provider: 'openai', label: 'x', policy: { rateLimit: { count: 2, windowMs: 60000 } } });

  const a = registry.checkAndRecordUse(id);
  assert.equal(a.allowed, true);
  assert.ok(Number.isInteger(a.windowStart), 'the charge result carries its window for refund callers');

  registry.refundUse(id);
  const usage = registry.get(id).usage;
  assert.equal(usage.count, 0);
  assert.equal(usage.windowCount, 0, 'no window given: refund the current window (back-compat)');
});
}

// ---- registryUsageLog.test.js ----
{
/**
 * O1: a proxied use appends one line to usage.jsonl instead of
 * rewriting registry.enc under a lock. The counters must keep every property the old
 * read-modify-write had: hard cap, rolling window, refund inside its own window, reset,
 * cross-process visibility, and a count that survives compaction.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Registry } = require('../../src/cloak-core/registry');
const { SecretStore } = require('../../src/cloak-core/store');

function delay(ms) { return new Promise((r) => setTimeout(r, ms)); }

function makeVault(t, opts = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-usage-'));
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 2 }); } catch {} });
  const store = new SecretStore(dir);
  const open = (o = {}) => new Registry(dir, { masterKeyProvider: () => store.masterKey, ...opts, ...o });
  return { dir, store, reg: open(), open };
}

const BIND_A = 'binding_' + 'a'.repeat(32);
const BIND_B = 'binding_' + 'b'.repeat(32);

test('binding: two slots keep independent references across restart and credential rotation', (t) => {
  const { reg, store, open, dir } = makeVault(t);
  const route = { baseUrl: 'https://provider.example/v1', host: 'provider.example' };
  const { id, reference } = reg.create({ provider: 'generic', upstream: route, policy: { maxRequests: 1 } });
  store.put(id, 'synthetic-value-one');
  const a = reg.ensureBinding(id, BIND_A);
  const b = reg.ensureBinding(id, BIND_B);
  assert.ok(require('../../src/cloak-core/reference').isReference(a));
  assert.ok(require('../../src/cloak-core/reference').isReference(b));
  assert.equal(new Set([a, b, reference]).size, 3);
  assert.equal(reg.ensureBinding(id, BIND_A), a);
  assert.equal(reg.get(id).reference, reference);
  assert.equal(reg.getByReference(reference).id, id);
  assert.equal(reg.list().length, 1);
  const reopened = open();
  store.put(id, 'synthetic-value-two');
  for (const [ref, binding] of [[a, BIND_A], [b, BIND_B]]) {
    const record = reopened.getByReference(ref);
    assert.equal(record.id, id);
    assert.equal(record.reference, ref);
    assert.equal(record.bindingId, binding);
    assert.equal(record.upstream.baseUrl, route.baseUrl);
    assert.equal(store.get(record.id).toString(), 'synthetic-value-two');
    assert.equal(reopened.ensureBinding(id, binding), ref);
    assert.ok(!fs.readFileSync(path.join(dir, 'registry.enc'), 'utf8').includes(ref));
  }
  assert.equal(reopened.checkAndRecordUse(reopened.getByReference(a).id).allowed, true);
  assert.equal(reopened.checkAndRecordUse(reopened.getByReference(b).id).reason, 'spend_cap_reached');
  assert.equal(reopened.setUpstream(id, { baseUrl: 'https://other.example/v1' }).reason, 'already-bound');
});

test('binding: revoke invalidates copies, reissue uses a fresh reference, removal clears every route', (t) => {
  const { reg, open } = makeVault(t);
  const { id, reference } = reg.create({ provider: 'generic' });
  const a = reg.ensureBinding(id, BIND_A);
  const b = reg.ensureBinding(id, BIND_B);
  const reader = open();
  assert.equal(reader.getByReference(a).id, id);
  reg.revokeBinding(id, BIND_A);
  assert.equal(reg.getByReference(a), null);
  assert.equal(reader.getByReference(a), null, 'a reader with a warm cache must see revocation');
  const next = open();
  assert.equal(next.getByReference(a), null);
  assert.equal(next.getByReference(b).id, id);
  assert.equal(next.getByReference(reference).id, id);
  const newA = next.ensureBinding(id, BIND_A);
  assert.notEqual(newA, a);
  assert.equal(next.getByReference(newA).bindingId, BIND_A);
  assert.equal(next.ensureBinding(id, BIND_B), b);
  assert.equal(open().getByReference(a), null);
  assert.equal(next.remove(id), true);
  for (const ref of [a, b, newA, reference]) {
    assert.equal(next.getByReference(ref), null);
    assert.equal(open().getByReference(ref), null);
  }
});

test('binding: failed persistence leaves revocation unapplied in memory and on disk', (t) => {
  const { reg, open } = makeVault(t);
  const { id } = reg.create({ provider: 'generic' });
  const a = reg.ensureBinding(id, BIND_A);
  t.mock.method(reg, '_writeEncrypted', () => { throw new Error('simulated-disk-failure'); });
  assert.throws(() => reg.revokeBinding(id, BIND_A), /simulated-disk-failure/);
  assert.equal(reg.getByReference(a).id, id);
  assert.equal(open().getByReference(a).id, id);
});

test('binding: a legacy primary stays usable when the first binding is added', (t) => {
  const { dir, open } = makeVault(t);
  const legacy = { id: 'cred_legacy', reference: 'ref_legacy', provider: 'generic', status: 'active' };
  fs.unlinkSync(path.join(dir, 'registry.enc'));
  fs.writeFileSync(path.join(dir, 'registry.json'), JSON.stringify({ version: 1, records: [legacy] }));
  const migrated = open();
  assert.equal(migrated.getByReference(legacy.reference).id, legacy.id);
  const ref = migrated.ensureBinding(legacy.id, BIND_A);
  assert.notEqual(ref, legacy.reference);
  const restarted = open();
  assert.equal(restarted.getByReference(legacy.reference).id, legacy.id);
  assert.equal(restarted.getByReference(ref).bindingId, BIND_A);
  assert.ok(!fs.existsSync(path.join(dir, 'registry.json')));
});

test('a use appends a line and never rewrites registry.enc (O1)', (t) => {
  const { dir, reg } = makeVault(t);
  const { id } = reg.create({ provider: 'p', reference: 'ref_log_a', policy: { maxRequests: 9 } });
  const enc = path.join(dir, 'registry.enc');
  const before = fs.statSync(enc);

  for (let i = 0; i < 4; i++) assert.equal(reg.checkAndRecordUse(id).allowed, true);

  const after = fs.statSync(enc);
  assert.equal(after.mtimeMs, before.mtimeMs, 'registry.enc is not rewritten by a use');
  assert.equal(after.ino, before.ino, 'same file, never replaced');

  const lines = fs.readFileSync(path.join(dir, 'usage.jsonl'), 'utf8').trim().split('\n');
  assert.equal(lines.length, 4, 'one line per use');
  assert.equal(JSON.parse(lines[0]).op, 'use');
  assert.equal(JSON.parse(lines[0]).id, id);
  assert.equal(reg.list()[0].usage.count, 4, 'the projection reports the live count');
});

test('the spend cap still refuses the request past the cap (O1)', (t) => {
  const { reg } = makeVault(t);
  const { id } = reg.create({ provider: 'p', reference: 'ref_log_b', policy: { maxRequests: 2 } });
  assert.equal(reg.checkAndRecordUse(id).allowed, true);
  assert.equal(reg.checkAndRecordUse(id).allowed, true);
  const denied = reg.checkAndRecordUse(id);
  assert.equal(denied.allowed, false);
  assert.equal(denied.reason, 'spend_cap_reached');
  assert.equal(denied.count, 2);
});

test('the rate limit still rolls its window (O1)', async (t) => {
  const { reg } = makeVault(t);
  const { id } = reg.create({ provider: 'p', reference: 'ref_log_c', policy: { rateLimit: { count: 2, windowMs: 50 } } });
  assert.equal(reg.checkAndRecordUse(id).allowed, true);
  assert.equal(reg.checkAndRecordUse(id).allowed, true);
  const denied = reg.checkAndRecordUse(id);
  assert.equal(denied.reason, 'rate_limited');
  assert.ok(denied.retryAfterMs > 0 && denied.retryAfterMs <= 50, 'retryAfterMs stays inside the window');
  await delay(70);
  assert.equal(reg.checkAndRecordUse(id).allowed, true, 'a new window admits the next use');
});

test('a refund gives back a use in its own window (O1)', async (t) => {
  const { reg } = makeVault(t);
  const { id } = reg.create({ provider: 'p', reference: 'ref_log_d', policy: { rateLimit: { count: 1, windowMs: 50 } } });
  const a = reg.checkAndRecordUse(id);
  await delay(70);
  const b = reg.checkAndRecordUse(id);
  assert.equal(b.allowed, true);
  assert.notEqual(b.windowStart, a.windowStart, 'the window rolled between the charges');

  reg.refundUse(id, a.windowStart);
  let usage = reg.get(id).usage;
  assert.equal(usage.count, 1, 'lifetime count refunded once');
  assert.equal(usage.windowCount, 1, 'the newer window keeps its slot');

  reg.refundUse(id, b.windowStart);
  usage = reg.get(id).usage;
  assert.equal(usage.count, 0);
  assert.equal(usage.windowCount, 0, 'the refund applies inside its own window');
});

test('reset zeroes every counter and reports how many it reset (O1)', (t) => {
  const { reg } = makeVault(t);
  const a = reg.create({ provider: 'p', reference: 'ref_log_e' });
  const b = reg.create({ provider: 'p', reference: 'ref_log_f' });
  reg.checkAndRecordUse(a.id);
  reg.checkAndRecordUse(b.id);
  assert.equal(reg.resetUsage(), 2, 'two records had a count');
  assert.equal(reg.get(a.id).usage.count, 0);
  assert.equal(reg.get(b.id).usage.count, 0);
  assert.equal(reg.resetUsage(), 0, 'a second reset has nothing to do');
});

test('a second process sees the uses the first appended (O1)', (t) => {
  const { reg, open } = makeVault(t);
  const { id } = reg.create({ provider: 'p', reference: 'ref_log_g', policy: { maxRequests: 2 } });
  assert.equal(reg.checkAndRecordUse(id).allowed, true);
  assert.equal(reg.checkAndRecordUse(id).allowed, true);

  const other = open();
  const denied = other.checkAndRecordUse(id);
  assert.equal(denied.allowed, false, 'the second process reads the first process ledger');
  assert.equal(denied.reason, 'spend_cap_reached');
});

test('compaction folds the log into the registry and the count survives (O1)', (t) => {
  const { dir, reg, open } = makeVault(t, { usageMaxLines: 3 });
  const { id } = reg.create({ provider: 'p', reference: 'ref_log_h', policy: { maxRequests: 50 } });
  for (let i = 0; i < 8; i++) assert.equal(reg.checkAndRecordUse(id).allowed, true);

  const enc = fs.readFileSync(path.join(dir, 'registry.enc'), 'utf8');
  assert.ok(enc.length > 0, 'the registry exists');
  const reopened = open();
  assert.equal(reopened.get(id).usage.count, 8, 'the folded snapshot carries every use');
  assert.equal(reg.get(id).usage.count, 8, 'and the live instance still agrees');
});

test('a log another process folded away is reseeded, not double counted (O1)', (t) => {
  const { reg, open } = makeVault(t, { usageMaxLines: 2 });
  const { id } = reg.create({ provider: 'p', reference: 'ref_log_i', policy: { maxRequests: 50 } });
  const other = open(); // opens before the fold, so its offset is behind the truncation
  assert.equal(other.checkAndRecordUse(id).allowed, true);
  assert.equal(reg.checkAndRecordUse(id).allowed, true);
  assert.equal(reg.checkAndRecordUse(id).allowed, true); // enough uses to fold the log
  const after = other.checkAndRecordUse(id);
  assert.equal(after.allowed, true);
  assert.equal(after.count, 4, 'the reseeded ledger counts all four uses exactly once');
});
}

// ---- instantForget.test.js ----
{
// InstantForget: a DELETED credential must
// never re-list. The InstantForget store is the scan-level amnesia delete never had:
// delete -> suppress, deliberate re-cloak -> un-suppress, restart -> identity survives.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { createInstantForget } = require('../../src/service/instantForget');
const { SecretStore } = require('../../src/cloak-core/store');

function tmp(t, name = 'tomb-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), name));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

// The exact derivation server.js uses: a persistent subkey of the vault master key.
function keyFromStore(dir) {
  const store = new SecretStore(dir, { preferWeak: true });
  return store.deriveKey('instant-forget-test-v1');
}

const ROW = { file: 'C:\\Users\\u\\AppData\\Local\\hermes\\.env', context: 'NOUS_API_KEY' };

function ident(over = {}) {
  return Object.assign({ file: ROW.file, context: ROW.context, value: 'sk-test1234567890', credentialId: null }, over);
}

test('delete remembers: the row identity and the value identity both suppress', (t) => {
  const dir = tmp(t);
  const key = keyFromStore(dir);
  const tb = createInstantForget({ file: path.join(dir, 'instant-forget-test.json'), key });
  tb.remember({ rows: [ROW], value: 'sk-test1234567890' });
  assert.equal(tb.matchRow(ident()), true, 'path identity suppresses the same location');
  assert.equal(tb.matchRow(ident({ file: 'C:\\Users\\u\\AppData\\Local\\hermes\\auth.json', context: 'nous[0].access_token' })), true, 'value identity suppresses the same plaintext anywhere');
  assert.equal(tb.matchRow(ident({ value: 'sk-OTHER-9999' })), false, 'a different value at the same path still lists unless path-matched');
});

test('an InstantForget entry that cannot be persisted is never reported as recorded', (t) => {
  const dir = tmp(t);
  const file = path.join(dir, 'instant-forget-test.json');
  fs.mkdirSync(file); // persist cannot replace a directory
  const tb = createInstantForget({ file, key: keyFromStore(dir) });
  assert.throws(() => tb.remember({ rows: [ROW], value: 'sk-test1234567890' }), /instant-forget-persist-failed/);
  assert.equal(tb.matchRow(ident()), false, 'memory rolled back: nothing suppresses without a durable record');
});

test('vaulted rows to a LIVING credential are never suppressed (another app\'s drift stays visible)', (t) => {
  const dir = tmp(t);
  const key = keyFromStore(dir);
  const tb = createInstantForget({ file: path.join(dir, 'instant-forget-test.json'), key });
  tb.remember({ rows: [ROW], value: 'sk-test1234567890' });
  assert.equal(tb.matchRow(ident({ credentialId: 'cred_abc' })), false, 'a vaulted row is never dropped');
});

test('restart survival: a NEW store instance with the same dataDir still matches (the per-boot-secret regression test)', (t) => {
  const dir = tmp(t);
  const file = path.join(dir, 'instant-forget-test.json');
  const tb1 = createInstantForget({ file, key: keyFromStore(dir) });
  tb1.remember({ rows: [ROW], value: 'sk-test1234567890' });
  const tb2 = createInstantForget({ file, key: keyFromStore(dir) });
  assert.equal(tb2.matchRow(ident()), true, 'path identity survives the restart');
  assert.equal(tb2.matchRow(ident({ file: 'C:\\other\\file.env', context: 'x' })), true, 'value identity survives the restart');
});

test('different vault => different identities (no cross-vault suppression)', (t) => {
  const dir = tmp(t);
  const file = path.join(dir, 'instant-forget-test.json');
  const tb1 = createInstantForget({ file, key: crypto.randomBytes(32) });
  tb1.remember({ rows: [ROW], value: 'sk-test1234567890' });
  const tb2 = createInstantForget({ file, key: crypto.randomBytes(32) });
  assert.equal(tb2.matchRow(ident()), false, 'an entry under another key matches nothing');
});

test('deliberate re-cloak clears both identities', (t) => {
  const dir = tmp(t);
  const key = keyFromStore(dir);
  const tb = createInstantForget({ file: path.join(dir, 'instant-forget-test.json'), key });
  tb.remember({ rows: [ROW], value: 'sk-test1234567890' });
  assert.equal(tb.forget({ file: ROW.file, context: ROW.context, value: 'sk-test1234567890' }), true);
  assert.equal(tb.matchRow(ident()), false, 'path identity cleared');
  assert.equal(tb.matchRow(ident({ file: 'C:\\x\\other.env', context: 'y' })), false, 'value identity cleared');
});

test('cap + age: entries beyond the cap or older than the age window stop matching', (t) => {
  const dir = tmp(t);
  const file = path.join(dir, 'instant-forget-test.json');
  let tNow = 1_000_000;
  const now = () => tNow;
  const key = keyFromStore(dir);
  const tb = createInstantForget({ file, key, now, maxEntries: 2, maxAgeMs: 1000 });
  for (let i = 0; i < 3; i++) {
    tb.remember({ rows: [{ file: 'C:\\f' + i + '.env', context: 'K' }], value: 'sk-val-' + i });
  }
  assert.equal(tb.size(), 2, 'the cap keeps only the newest entries');
  assert.equal(tb.matchRow(ident({ file: 'C:\\f0.env', context: 'K' })), false, 'the oldest entry fell off the cap');
  tNow += 2000;
  const tb2 = createInstantForget({ file, key: keyFromStore(dir), now, maxAgeMs: 1000 });
  assert.equal(tb2.size(), 0, 'aged entries are dropped at load');
});

test('cap on load: a file above the cap is pruned at load, not only on the next write', (t) => {
  const dir = tmp(t);
  const file = path.join(dir, 'instant-forget-test.json');
  const key = keyFromStore(dir);
  const writer = createInstantForget({ file, key, maxEntries: 3 });
  for (let i = 0; i < 3; i++) {
    writer.remember({ rows: [{ file: 'C:\\f' + i + '.env', context: 'K' }], value: 'sk-val-' + i });
  }
  const reader = createInstantForget({ file, key: keyFromStore(dir), maxEntries: 2 });
  assert.equal(reader.size(), 2, 'the owner cap holds at load, not only after the next delete');
});

test('corrupted file recovers empty; raw values are never written to disk', (t) => {
  const dir = tmp(t);
  const file = path.join(dir, 'instant-forget-test.json');
  fs.writeFileSync(file, '{not json at all');
  const key = keyFromStore(dir);
  const tb = createInstantForget({ file, key });
  assert.equal(tb.size(), 0, 'corrupted file starts empty');
  assert.equal(tb.matchRow(ident()), false);
  tb.remember({ rows: [ROW], value: 'sk-PLAINTEXT-SECRET-VALUE' });
  const raw = fs.readFileSync(file, 'utf8');
  assert.equal(raw.includes('sk-PLAINTEXT-SECRET-VALUE'), false, 'the plaintext never reaches the file');
  assert.equal(raw.includes('C:\\\\Users'), false, 'the raw path never reaches the file (HMAC identities only)');
});

test('scanApps honors dropKey: suppressed rows never enter keys, summary or byKeyId', (t) => {
  const { scanApps } = require('../../src/cloak-core/appInventory');
  const dir = tmp(t, 'tomb-scan-');
  // A catalog-family fixture (hermes: AppData/Local/hermes/.env is a declared surface),
  // the same shape the real scan walks.
  const cfgDir = path.join(dir, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(cfgDir, { recursive: true });
  fs.writeFileSync(path.join(cfgDir, '.env'), 'OPENAI_API_KEY=' + TEST_SECRETS.SYNTH_OPENAI_OLD + '\nOTHER_KEY=' + TEST_SECRETS.SYNTH_OTHER_KEY_NONSECRET + '\n');
  // The binding table pairs each .env key with a base url — unpaired keys never list
  // (gate 1), so both keys need a block to prove the drop is InstantForget's doing.
  fs.writeFileSync(path.join(cfgDir, 'config.yaml'), 'providers:\n  openai:\n    base_url: https://api.openai.com/v1\n    key_env: OPENAI_API_KEY\n  other:\n    base_url: https://api.other.example/v1\n    key_env: OTHER_KEY\n');
  const vaultView = { valuesToReference: new Map(), referenceToRecord: new Map(), upstreamByReference: new Map() };
  const scanOpts = { roots: [dir], keyIdSecret: crypto.randomBytes(32), values: true };
  const baseline = scanApps(vaultView, scanOpts);
  assert.equal(baseline.summary.raw, 1, 'without the hook the key lists (fixture sanity)');
  const out = scanApps(vaultView, Object.assign({}, scanOpts, {
    dropKey: ({ value }) => value === TEST_SECRETS.SYNTH_OPENAI_OLD,
  }));
  const keys = out.apps.flatMap(a => a.configs.flatMap(c => c.keys || []));
  assert.equal(keys.length, 0, 'the InstantForget-suppressed key is gone');
  assert.equal(out.summary.raw, 0, 'the summary counts only surviving rows');
});
}

// ---- instantForgetCap.test.js ----
{
// WP8g (finding 10, at instantForget.js:3: delete means the scan
// must never list it again): the cap evicted the oldest INSERTION in memory while persist kept
// the oldest rows and dropped the NEWEST past the cap on disk, so a key suppressed in memory
// but dropped from the file resurrected after a restart. One eviction rule now governs both
// sides: rows leave by age first, then past the cap the OLDEST by ts go first (insertion order
// breaks ties), and a row dropped from disk is dropped in memory too (its value identity with
// it). Cap value: 10000.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createInstantForget } = require('../../src/service/instantForget');
const { SecretStore } = require('../../src/cloak-core/store');

function tmp(t, name = 'tomb-cap-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), name));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function keyFromStore(dir) {
  const store = new SecretStore(dir, { preferWeak: true });
  return store.deriveKey('instant-forget-test-v1');
}

function row(i) {
  return { file: `C:\\f${i}.env`, context: `K${i}` };
}

function ident(i, over = {}) {
  return Object.assign({ file: `C:\\f${i}.env`, context: `K${i}`, value: `sk-val-${i}`, credentialId: null }, over);
}

test('owner cap 2026-12-07: the default cap is 10000, the oldest rows fall off first', (t) => {
  const dir = tmp(t);
  const file = path.join(dir, 'instant-forget-test.json');
  const tb = createInstantForget({ file, key: keyFromStore(dir), now: () => 1000 });
  const rows = [];
  for (let i = 0; i < 10001; i++) rows.push(row(i));
  tb.remember({ rows }); // one delete-time stamp for the batch, insertion breaks the ts tie
  assert.equal(tb.size(), 10000, 'the default cap is 10000 (owner 2026-12-07, was 5000)');
  assert.equal(tb.matchRow(ident(0)), false, 'the oldest row fell off the cap');
  assert.equal(tb.matchRow(ident(10000)), true, 'the newest row survives');
});

test('cap coherence: memory and disk evict the SAME rows by the SAME rule (oldest by ts), no resurrection', (t) => {
  const dir = tmp(t);
  const file = path.join(dir, 'instant-forget-test.json');
  let tNow = 1000;
  const now = () => tNow;
  const tb = createInstantForget({ file, key: keyFromStore(dir), now, maxEntries: 5 });

  for (let i = 0; i < 8; i++) {
    tNow = 1000 + i * 10; // row i is NEWER than row i-1
    tb.remember({ rows: [row(i)], value: `sk-val-${i}` });
  }
  // the rule stated exactly: 8 rows past cap 5 -> rows 0..2 (oldest by ts) evicted, rows 3..7 kept.
  assert.equal(tb.size(), 5);
  for (let i = 3; i <= 7; i++) {
    assert.equal(tb.matchRow(ident(i)), true, `row ${i} (newest by ts) is suppressed`);
    assert.equal(tb.matchRow(ident(i, { file: 'C:\\elsewhere.env', context: 'X' })), true, `row ${i} value identity suppresses`);
  }
  for (let i = 0; i <= 2; i++) {
    assert.equal(tb.matchRow(ident(i)), false, `row ${i} is evicted from MEMORY too`);
    assert.equal(tb.matchRow(ident(i, { file: 'C:\\elsewhere.env', context: 'X' })), false,
      `row ${i} value identity is dropped with its row (a row dropped from disk is dropped in memory too)`);
  }

  // reload from disk: none of the suppressed keys resurrect in listing.
  const tb2 = createInstantForget({ file, key: keyFromStore(dir), now, maxEntries: 5 });
  assert.equal(tb2.size(), 5, 'memory and disk hold the same rows');
  for (let i = 3; i <= 7; i++) {
    assert.equal(tb2.matchRow(ident(i)), true, `row ${i} does not resurrect after the restart`);
    assert.equal(tb2.matchRow(ident(i, { file: 'C:\\elsewhere.env', context: 'X' })), true, `row ${i} value identity survives the restart`);
  }
  for (let i = 0; i <= 2; i++) {
    assert.equal(tb2.matchRow(ident(i)), false, `row ${i} is gone from both sides, not just one`);
  }
});

test('the eviction rule is oldest by TS, not by insertion (a late row with an old ts goes first)', (t) => {
  const dir = tmp(t);
  const file = path.join(dir, 'instant-forget-test.json');
  let tNow = 300;
  const now = () => tNow;
  const tb = createInstantForget({ file, key: keyFromStore(dir), now, maxEntries: 2 });

  // inserted newest-first: row A ts 300, row B ts 200, row C ts 100 (inserted LAST).
  for (const [i, ts] of [['A', 300], ['B', 200], ['C', 100]]) {
    tNow = ts;
    tb.remember({ rows: [{ file: `C:\\${i}.env`, context: 'K' }], value: `sk-val-${i}` });
  }
  const match = (i) => tb.matchRow({ file: `C:\\${i}.env`, context: 'K', value: `sk-val-${i}`, credentialId: null });
  assert.equal(match('C'), false, 'the oldest by ts is evicted even though it was inserted last');
  assert.equal(match('A'), true, 'the newest by ts survives');
  assert.equal(match('B'), true);

  const tb2 = createInstantForget({ file, key: keyFromStore(dir), now, maxEntries: 2 });
  const match2 = (i) => tb2.matchRow({ file: `C:\\${i}.env`, context: 'K', value: `sk-val-${i}`, credentialId: null });
  assert.equal(match2('A'), true, 'the reload sees exactly the same survivors');
  assert.equal(match2('B'), true);
  assert.equal(match2('C'), false);
});
}

// ---- setUpstreamVerifiedFlags.test.js ----
{
// WP8h (finding 10, F03-4): setUpstream replaced rec.upstream wholesale, so a same-URL rebind
// passing an upstream object WITHOUT verified/verifiedAt/verifyError dropped them - and per
// F03-4 only markUpstreamVerified may clear those fields. The rule, stated exactly: when the
// new upstream baseUrl equals the old and the new object OMITS a verification field (undefined),
// the old value is preserved; an explicit value (including null) is honored.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Registry } = require('../../src/cloak-core/registry');
const { SecretStore } = require('../../src/cloak-core/store');

function makeRegistry(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-test-reg-flags-'));
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 2 }); } catch { /* best effort */ } });
  const store = new SecretStore(dir);
  return new Registry(dir, { masterKeyProvider: () => store.masterKey });
}

const UP = {
  baseUrl: 'https://api.example.com/v1', host: 'api.example.com', port: null,
  authInjection: 'authorization-bearer', boundAt: '2026-12-07T00:00:00.000Z',
};

test('a same-URL rebind that omits the verified fields preserves them (F03-4: only markUpstreamVerified clears)', (t) => {
  const registry = makeRegistry(t);
  const { id } = registry.create({
    provider: 'generic', label: 'x', policy: {},
    upstream: { ...UP, verified: false, verifyError: 'destination_unresolved' },
  });

  // the server.js:2295 shape: a rebind with the same baseUrl and NO verification fields.
  assert.deepEqual(registry.setUpstream(id, { ...UP }), { ok: true });
  let rec = registry.get(id);
  assert.equal(rec.upstream.verified, false, 'the unverified mark survives the same-URL rebind');
  assert.equal(rec.upstream.verifyError, 'destination_unresolved', 'and so does its reason');

  // an explicit verdict is honored: a proven forward or markUpstreamVerified lands.
  assert.deepEqual(registry.setUpstream(id, { ...UP, verified: true, verifiedAt: '2026-12-07T01:00:00.000Z', verifyError: null }), { ok: true });
  rec = registry.get(id);
  assert.equal(rec.upstream.verified, true, 'explicit verified:true wins');
  assert.equal(rec.upstream.verifiedAt, '2026-12-07T01:00:00.000Z', 'explicit verifiedAt wins');
  assert.equal(rec.upstream.verifyError, null, 'an explicit null clears the stale reason');

  // and the proven state survives the same omission in the other direction.
  assert.deepEqual(registry.setUpstream(id, { ...UP }), { ok: true });
  rec = registry.get(id);
  assert.equal(rec.upstream.verified, true, 'the proven state is preserved too');
  assert.equal(rec.upstream.verifiedAt, '2026-12-07T01:00:00.000Z');
  assert.equal(rec.upstream.verifyError, null);
});

test('a rebind to a DIFFERENT baseUrl never carries the old verification state', (t) => {
  const registry = makeRegistry(t);
  const { id } = registry.create({
    provider: 'generic', label: 'x', policy: {},
    upstream: { ...UP, verified: false, verifyError: 'destination_unresolved' },
  });
  assert.deepEqual(registry.setUpstream(id, { ...UP, baseUrl: 'https://other.example.com/v2', host: 'other.example.com' }), { ok: true, rebound: true });
  const rec = registry.get(id);
  assert.equal(rec.upstream.baseUrl, 'https://other.example.com/v2');
  assert.equal(rec.upstream.verified, undefined, 'the new binding starts without a verdict');
  assert.equal(rec.upstream.verifyError, undefined, 'and without the old reason');
});

test('a guarded endpoint repair rejects stale state and preserves active consumer bindings', t => {
  const registry = makeRegistry(t);
  const original = { ...UP, baseUrl: 'https://gateway.example' };
  const repaired = { ...UP, baseUrl: original.baseUrl + '/v1' };
  const { id } = registry.create({ provider: 'generic', upstream: original });
  assert.equal(registry.setUpstream(id, repaired, { expectedBaseUrl: 'https://other.example' }).reason, 'destination-changed');
  const bindingId = 'binding_' + 'a'.repeat(32);
  const reference = registry.ensureBinding(id, bindingId, {});
  assert.equal(registry.setUpstream(id, repaired, { expectedBaseUrl: original.baseUrl }).reason, 'already-bound');
  assert.equal(registry.get(id).upstream.baseUrl, original.baseUrl);
  assert.equal(registry.get(id).bindings[0].reference, reference);
});
}

// ---- bindingName.test.js ----
{
// Binding-table chip name (owner report 2026-12-03): the hermes DEFAULT provider binds its
// key_env from the top-level `model:` block — a yaml container with no `name:` field — while
// the owner's typed display name ("nexus firework") lives in the matching providers.<id>
// block. Both blocks bind the SAME env var to the SAME url, so the winner selection must
// prefer a block that carries a display name; the chip must never degrade to the container
// key "model".
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanApps } = require('../../src/cloak-core/appInventory');

const EMPTY_VIEW = { referenceToRecord: new Map(), valuesToReference: new Map() };

function scanNexus() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-binding-name-'));
  try {
    const dir = path.join(root, 'AppData', 'Local', 'hermes');
    fs.mkdirSync(dir, { recursive: true });
    // the LIVE shape (post-cloak): the reference sits in .env, both blocks point at the
    // proxy. A proxy host derives no vendor name, so the chip falls through to the
    // binding-table name — exactly where "model" leaked on the owner's machine.
    fs.writeFileSync(path.join(dir, 'config.yaml'), [
      'model:',
      "  default: 'auto'",
      '  api_mode: chat_completions',
      '  provider: api-fireworks-ai',
      '  base_url: http://127.0.0.1:8787/proxy/inference/v1',
      '  key_env: HERMES_CUSTOM_API_FIREWORKS_AI_API_KEY',
      'providers:',
      '  api-fireworks-ai:',
      '    name: nexus firework',
      '    base_url: http://127.0.0.1:8787/proxy/inference/v1',
      '    model: auto',
      '    discover_models: true',
      '    key_env: HERMES_CUSTOM_API_FIREWORKS_AI_API_KEY',
      '    models:',
      '      auto: {}',
      '',
    ].join('\n'));
    fs.writeFileSync(path.join(dir, '.env'),
      'HERMES_CUSTOM_API_FIREWORKS_AI_API_KEY=CLOAK_REF_GENERIC_ca18de7562338f23d45ca6567a108c95\n');
    const scan = scanApps(EMPTY_VIEW, { roots: [root], keyIdSecret: Buffer.alloc(32, 1) });
    return scan.apps.flatMap(a => a.configs.flatMap(c => c.keys));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

test('binding name: the owner-typed provider name wins the chip over the yaml container key', () => {
  const keys = scanNexus();
  assert.equal(keys.length, 1);
  assert.equal(keys[0].providerName, 'nexus firework',
    'the chip must read the block that carries `name:`, never the container key "model"');
  assert.equal(keys[0].provider, null,
    'a proxy-bound row derives no vendor host id (that path is what exposed the bug)');
});

test('binding name: url joins stay exact-one (two blocks, same url, still one binding)', () => {
  const keys = scanNexus();
  assert.equal(keys[0].baseUrl, 'http://127.0.0.1:8787/proxy/inference/v1',
    'both blocks agree on one destination, so the binding holds');
});
}

// ---- policy.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const { evaluateProxyRequest, normalizePathSuffix, sanitizeForwardHeaders, buildAuthHeaders, isPrivateAddress, PROVIDERS } = require('../../src/cloak-core/policy');

// Hermeticity: the owner machine may carry CLOAK_UPSTREAM_*_URL user-env overrides (a
// supported feature) - unit tests must not inherit them.
const SAVED_UPSTREAM_ENV = {};
test.before(() => {
  for (const k of Object.keys(process.env)) {
    if (k.startsWith('CLOAK_UPSTREAM_')) { SAVED_UPSTREAM_ENV[k] = process.env[k]; delete process.env[k]; }
  }
});
test.after(() => {
  for (const [k, v] of Object.entries(SAVED_UPSTREAM_ENV)) process.env[k] = v;
});

const record = (provider = 'mock-provider', policy = { allowedPathPrefixes: ['/v1/'] }) => ({ id: 'cred_x', provider, policy });

test('policy M7: the private-address ranges are recognised (a key must never go there)', () => {
  const privateOnes = [
    '127.0.0.1', '127.1.2.3', '10.0.0.1', '10.255.255.254', '172.16.0.1', '172.31.255.255',
    '192.168.1.1', '169.254.169.254', // the cloud metadata endpoint
    '100.64.0.1', '198.18.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255',
    '::1', '::', 'fe80::1', 'fd00::1', 'fc00::1', 'ff02::1', '::ffff:10.0.0.1', '::ffff:127.0.0.1',
  ];
  for (const ip of privateOnes) {
    assert.equal(isPrivateAddress(ip), true, `${ip} is private`);
  }
  const publicOnes = ['8.8.8.8', '1.1.1.1', '93.184.216.34', '172.32.0.1', '192.169.0.1', '2606:4700::1111'];
  for (const ip of publicOnes) {
    assert.equal(isPrivateAddress(ip), false, `${ip} is public`);
  }
});

test('policy: real provider destinations and per-vendor auth injection', () => {
  const openai = evaluateProxyRequest(record('openai'), { method: 'POST', pathSuffix: '/v1/chat/completions' });
  assert.ok(openai.ok);
  assert.equal(openai.target.toString(), 'https://api.openai.com/v1/chat/completions');
  assert.equal(openai.authInjection, 'authorization-bearer');

  const anthropic = evaluateProxyRequest(record('anthropic'), { method: 'POST', pathSuffix: '/v1/messages' });
  assert.ok(anthropic.ok);
  assert.equal(anthropic.target.toString(), 'https://api.anthropic.com/v1/messages');
  assert.equal(anthropic.authInjection, 'x-api-key');

  const google = evaluateProxyRequest(record('google', { allowedPathPrefixes: ['/v1/', '/v1beta/'] }),
    { method: 'POST', pathSuffix: '/v1beta/models/x:generateContent' });
  assert.ok(google.ok);
  assert.equal(google.target.toString(), 'https://generativelanguage.googleapis.com/v1beta/models/x:generateContent');
  assert.equal(google.authInjection, 'x-goog-api-key');
});

test('policy: buildAuthHeaders maps injection style to the provider-required header', () => {
  assert.deepEqual(buildAuthHeaders('authorization-bearer', 'KEY'), { 'authorization': 'Bearer KEY' });
  assert.deepEqual(buildAuthHeaders('x-api-key', 'KEY'), { 'x-api-key': 'KEY' });
  assert.deepEqual(buildAuthHeaders('x-goog-api-key', 'KEY'), { 'x-goog-api-key': 'KEY' });
  assert.deepEqual(buildAuthHeaders(undefined, 'KEY'), { 'authorization': 'Bearer KEY' });
});

test('policy: google path prefixes cover both v1 and v1beta; other paths denied', () => {
  assert.ok(evaluateProxyRequest(record('google'), { method: 'GET', pathSuffix: '/v1/models' }).ok);
  assert.ok(!evaluateProxyRequest(record('openai'), { method: 'POST', pathSuffix: '/v1beta/x' }).ok);
});

test('policy: provider table entries all have sane allowlists', () => {
  for (const [name, p] of Object.entries(PROVIDERS)) {
    assert.ok(p.allowedPathPrefixes.length >= 1, `${name} has path prefixes`);
    assert.ok(p.allowedMethods.length >= 1, `${name} has methods`);
    assert.ok(['authorization-bearer', 'x-api-key', 'x-goog-api-key'].includes(p.authInjection), `${name} has known injection style`);
  }
});

test('policy: allowed request yields a target derived from the provider table', () => {
  const d = evaluateProxyRequest(record(), { method: 'POST', pathSuffix: '/v1/chat/completions', runtimePort: 51234 });
  assert.ok(d.ok);
  assert.equal(d.target.toString(), 'http://127.0.0.1:51234/v1/chat/completions');
});

test('policy: caller cannot choose destination host (absolute-URI forms rejected)', () => {
  for (const suffix of [
    '/v1/@evil.example/x',
    '/v1/..%2f..%2f',
    'http://evil.example/v1/x',
    '//evil.example/v1/x',
  ]) {
    const d = evaluateProxyRequest(record(), { method: 'POST', pathSuffix: suffix, runtimePort: 1 });
    assert.ok(!d.ok, `must reject: ${suffix}`);
  }
});

test('policy: path traversal rejected in all encodings', () => {
  for (const suffix of ['/v1/../admin', '/../etc/passwd', '/v1/%2e%2e/admin', '/v1/..\\admin', '/v1/%252e%252e/admin']) {
    const d = evaluateProxyRequest(record(), { method: 'GET', pathSuffix: suffix, runtimePort: 1 });
    assert.ok(!d.ok, `must reject traversal: ${suffix}`);
  }
});

test('policy: NUL bytes and backslashes rejected', () => {
  assert.equal(normalizePathSuffix('/v1/\0'), null);
  assert.equal(normalizePathSuffix('/v1\\admin'), null);
});

test('policy: path prefix allowlist enforced per credential', () => {
  const d = evaluateProxyRequest(record('mock-provider', { allowedPathPrefixes: ['/v1/chat'] }), {
    method: 'POST', pathSuffix: '/v1/embeddings', runtimePort: 1,
  });
  assert.ok(!d.ok);
  assert.equal(d.reason, 'destination_not_allowed');
});

test('policy: method allowlist enforced', () => {
  assert.equal(evaluateProxyRequest(record(), { method: 'DELETE', pathSuffix: '/v1/x', runtimePort: 1 }).status, 405);
  assert.equal(evaluateProxyRequest(record(), { method: 'CONNECT', pathSuffix: '/v1/x', runtimePort: 1 }).status, 405);
  assert.equal(evaluateProxyRequest(record(), { method: 'TRACE', pathSuffix: '/v1/x', runtimePort: 1 }).status, 405);
});

test('policy: unknown provider denied', () => {
  const d = evaluateProxyRequest(record('nonexistent-provider'), { method: 'POST', pathSuffix: '/v1/x', runtimePort: 1 });
  assert.ok(!d.ok);
  assert.equal(d.reason, 'unknown_provider');
});

test('policy: empty suffix rejected', () => {
  assert.ok(!evaluateProxyRequest(record(), { method: 'GET', pathSuffix: '', runtimePort: 1 }).ok);
});

test('policy: forward header sanitizer keeps only a safe allowlist', () => {
  const out = sanitizeForwardHeaders({
    'authorization': 'Bearer CLOAK_REF_X_' + 'a'.repeat(32),
    'cookie': 'session=attacker',
    'host': 'attacker.example',
    'x-cloak-return-secret': 'true',
    'content-type': 'application/json',
    'accept': 'application/json',
    'x-forwarded-host': 'evil',
  });
  assert.deepEqual(Object.keys(out).sort(), ['accept', 'content-type']);
});

// MCP Streamable-HTTP (2026-11-08): session headers must survive the hop to stateful
// servers, and the /mcp fallback prefix must not admit strangers one character apart.
test('policy: MCP session headers are forwarded (stateful streamable-http works)', () => {
  const out = sanitizeForwardHeaders({
    'mcp-session-id': 'sess-abc123',
    'mcp-protocol-version': '2025-06-18',
    'x-evil': '1',
    'cookie': 'session=attacker',
  });
  assert.deepEqual(Object.keys(out).sort(), ['mcp-protocol-version', 'mcp-session-id'],
    'both MCP headers forwarded, everything else still dropped');
});

test('policy: MCP fallback prefix admits /mcp and /mcp/... exactly, denies /mcpX', () => {
  const bare = boundRecordNoPath('https://relay.example');
  const exact = evaluateProxyRequest(bare, { method: 'POST', pathSuffix: '/mcp' });
  assert.ok(exact.ok, `bare /mcp must pass: ${exact.reason}`);
  assert.equal(exact.target.toString(), 'https://relay.example/mcp');
  assert.ok(evaluateProxyRequest(bare, { method: 'POST', pathSuffix: '/mcp/tools/list' }).ok,
    'mcp subpaths pass');
  const stranger = evaluateProxyRequest(bare, { method: 'POST', pathSuffix: '/mcpX' });
  assert.ok(!stranger.ok, 'an /mcpX stranger path must NOT pass');
  assert.equal(stranger.reason, 'destination_not_allowed');
  assert.ok(evaluateProxyRequest(bare, { method: 'GET', pathSuffix: '/v1/models' }).ok,
    'the classic fallback paths still pass');
});

// Bound destinations (universal routing): the credential carries its own immutable
// upstream. Regression for incident 2026-11-06: apps point at the proxy KEEPING the
// vendor's path (http://127.0.0.1:8787/proxy/v1/...), so base + suffix must not double
// the bound path (.../v1/v1/... 404s).
const boundRecord = (baseUrl) => ({
  id: 'cred_bound',
  provider: null,
  policy: null, // fall through to the bound destination's own path prefix
  upstream: { baseUrl, host: new URL(baseUrl).host, authInjection: 'authorization-bearer' },
});

const boundRecordNoPath = (baseUrl) => boundRecord(baseUrl); // bare host (the beatapi.io shape)

test('policy: bound destination keeps the vendor path exactly once (no /v1/v1 double)', () => {
  const d = evaluateProxyRequest(boundRecord('https://relay.example/v1'),
    { method: 'POST', pathSuffix: '/v1/chat/completions' });
  assert.ok(d.ok, `bound suffix with vendor path must pass: ${d.reason}`);
  assert.equal(d.target.toString(), 'https://relay.example/v1/chat/completions');
});

test('policy: bound destination accepts the bare bound path as a same-path hit', () => {
  const d = evaluateProxyRequest(boundRecord('https://relay.example/v1'), { method: 'GET', pathSuffix: '/v1' });
  assert.ok(d.ok, `bare bound path must pass: ${d.reason}`);
  assert.equal(d.target.toString(), 'https://relay.example/v1/');
});

test('policy: bound destination enforces its own path prefix, denies foreign paths', () => {
  assert.equal(evaluateProxyRequest(boundRecord('https://relay.example/v1'),
    { method: 'GET', pathSuffix: '/v1beta/models' }).reason, 'destination_not_allowed');
  assert.equal(evaluateProxyRequest(boundRecord('https://relay.example/v1'),
    { method: 'GET', pathSuffix: '/admin/x' }).reason, 'destination_not_allowed');
  assert.equal(evaluateProxyRequest(boundRecord('https://relay.example/v1'),
    { method: 'GET', pathSuffix: '/chat/completions' }).reason, 'destination_not_allowed',
    'apps must keep the vendor path when calling the proxy');
});

test('policy: bound destination with trailing slash does not double it either', () => {
  const d = evaluateProxyRequest(boundRecord('https://relay.example/v1/'),
    { method: 'POST', pathSuffix: '/v1/chat/completions' });
  assert.ok(d.ok, `must pass: ${d.reason}`);
  assert.equal(d.target.toString(), 'https://relay.example/v1/chat/completions');
  assert.ok(!d.target.pathname.includes('//'), 'no doubled slashes in the forward path');
});

test('policy: a malformed CLOAK_UPSTREAM_* override fails closed instead of throwing', () => {
  process.env.CLOAK_UPSTREAM_OPENAI_URL = 'not a url at all';
  try {
    const r = evaluateProxyRequest(record('openai'), { method: 'POST', pathSuffix: '/v1/chat/completions' });
    assert.equal(r.ok, false);
    assert.equal(r.reason, 'invalid_upstream_override');
    assert.equal(r.status, 403);
  } finally {
    delete process.env.CLOAK_UPSTREAM_OPENAI_URL;
  }
});
}

// ---- policyCustomBasePath.test.js ----
{
/** P2 (audit 2026-11-20): a custom provider whose baseUrl carries the vendor's own path
 *  (https://host/compatible-mode/v1) got base + unstripped suffix — .../v1/v1/... and 404s.
 *  The bound-destination dedup must apply to custom providers too (full base path repeat
 *  AND the overlap between the base path's tail and the suffix's head).
 *
 *  P3 (audit 2026-11-20): policy.allowDiscovery === true admits EXACTLY the four bare
 *  discovery entries; absent/false changes nothing. */

const test = require('node:test');
const assert = require('node:assert');
const { evaluateProxyRequest, DISCOVERY_PATHS } = require('../../src/cloak-core/policy');

function customProvider(baseUrl, prefixes) {
  return {
    displayName: 'MyGW',
    scheme: 'https',
    host: new URL(baseUrl).hostname,
    port: null,
    baseUrl,
    authStyle: 'authorization-bearer',
    allowedPathPrefixes: prefixes,
    allowedMethods: ['GET', 'POST'],
    custom: true,
  };
}

function gwRecord(policy) {
  return { provider: 'mygw', policy, upstream: null };
}

test('custom base path: /v1-style suffix against a /v1 base is not doubled', () => {
  const byName = new Map([['mygw', customProvider('https://gw.example.com/v1', ['/v1/'])]]);
  const d = evaluateProxyRequest(gwRecord({ allowedPathPrefixes: ['/v1/'] }), {
    method: 'POST', pathSuffix: '/v1/chat/completions', customByName: byName,
  });
  assert.equal(d.ok, true, `expected ok, got ${JSON.stringify(d)}`);
  assert.equal(d.target.toString(), 'https://gw.example.com/v1/chat/completions');
});

test('custom base path: the service probe shape /v1/models is not doubled either', () => {
  const byName = new Map([['mygw', customProvider('https://gw.example.com/v1', ['/v1/'])]]);
  const d = evaluateProxyRequest(gwRecord({ allowedPathPrefixes: ['/v1/'] }), {
    method: 'GET', pathSuffix: '/v1/models', customByName: byName,
  });
  assert.equal(d.target.toString(), 'https://gw.example.com/v1/models');
});

test('custom base path: the overlap segment is stripped once (compatible-mode shape)', () => {
  const byName = new Map([['mygw', customProvider('https://gw.example.com/compatible-mode/v1', ['/v1/'])]]);
  const d = evaluateProxyRequest(gwRecord({ allowedPathPrefixes: ['/v1/'] }), {
    method: 'POST', pathSuffix: '/v1/chat/completions', customByName: byName,
  });
  assert.equal(d.target.toString(), 'https://gw.example.com/compatible-mode/v1/chat/completions');
});

test('custom base path: a full vendor path that repeats the registered base is stripped', () => {
  const byName = new Map([['mygw', customProvider('https://gw.example.com/compatible-mode/v1', ['/compatible-mode/v1/'])]]);
  const d = evaluateProxyRequest(gwRecord({ allowedPathPrefixes: ['/compatible-mode/v1/'] }), {
    method: 'POST', pathSuffix: '/compatible-mode/v1/chat/completions', customByName: byName,
  });
  assert.equal(d.target.toString(), 'https://gw.example.com/compatible-mode/v1/chat/completions');
});

test('custom base path: a genuine mismatch is never rewritten', () => {
  const byName = new Map([['mygw', customProvider('https://gw.example.com/v2', ['/v1/'])]]);
  const d = evaluateProxyRequest(gwRecord({ allowedPathPrefixes: ['/v1/'] }), {
    method: 'POST', pathSuffix: '/v1/chat/completions', customByName: byName,
  });
  assert.equal(d.target.toString(), 'https://gw.example.com/v2/v1/chat/completions');
});

test('table providers keep their exact routing (no base-path strip introduced)', async () => {
  // Hermetic against the operator's shell: CLOAK_UPSTREAM_OPENAI_URL may be set in this
  // environment (a valid override — evaluateProxyRequest must honor it), so it is cleared
  // for the duration of this assertion only.
  const had = Object.prototype.hasOwnProperty.call(process.env, 'CLOAK_UPSTREAM_OPENAI_URL');
  const prev = process.env.CLOAK_UPSTREAM_OPENAI_URL;
  delete process.env.CLOAK_UPSTREAM_OPENAI_URL;
  try {
    const d = evaluateProxyRequest({ provider: 'openai', policy: {} }, {
      method: 'POST', pathSuffix: '/v1/chat/completions',
    });
    assert.equal(d.ok, true);
    assert.equal(d.target.toString(), 'https://api.openai.com/v1/chat/completions');
  } finally {
    if (had) process.env.CLOAK_UPSTREAM_OPENAI_URL = prev;
    else delete process.env.CLOAK_UPSTREAM_OPENAI_URL;
  }
});

// ---- P3: discovery policy contract ----------------------------------------------------

function boundRecord(policy) {
  return { provider: 'generic', policy, upstream: { baseUrl: 'https://vendor.example.com', host: 'vendor.example.com' } };
}

test('discovery: allowDiscovery=true admits exactly the four discovery entries', () => {
  assert.deepEqual(DISCOVERY_PATHS, ['/api/tags', '/api/show', '/api/v1/models', '/version']);
  for (const entry of DISCOVERY_PATHS) {
    const d = evaluateProxyRequest(boundRecord({ allowDiscovery: true }), { method: 'GET', pathSuffix: entry });
    assert.equal(d.ok, true, `${entry} must be admitted (got ${JSON.stringify(d)})`);
    assert.equal(d.target.toString(), `https://vendor.example.com${entry}`);
  }
});

test('discovery: bare entries admit their own subpaths and nothing else does', () => {
  assert.equal(evaluateProxyRequest(boundRecord({ allowDiscovery: true }), { method: 'GET', pathSuffix: '/api/tags/sub' }).ok, true);
  assert.equal(evaluateProxyRequest(boundRecord({ allowDiscovery: true }), { method: 'GET', pathSuffix: '/api/other' }).ok, false, '/api/other stays refused');
  assert.equal(evaluateProxyRequest(boundRecord({ allowDiscovery: true }), { method: 'GET', pathSuffix: '/version/extra/deep' }).ok, true);
});

test('discovery: absent or false changes nothing', () => {
  for (const policy of [{}, { allowDiscovery: false }, null]) {
    for (const entry of DISCOVERY_PATHS) {
      const d = evaluateProxyRequest(boundRecord(policy), { method: 'GET', pathSuffix: entry });
      assert.equal(d.ok, false, `${entry} must stay refused without the flag (policy: ${JSON.stringify(policy)})`);
    }
  }
});
}

// ---- allowDiscoveryGrowth.test.js ----
{
/** WP2 (finale 2026-12-07, finding 4): allowDiscovery pushes DISCOVERY_PATHS into an alias of
 *  the record's stored array or the live PROVIDERS table, so 403/405 loops grow shared arrays
 *  unbounded. Repeated evaluations must not change any stored length, and vault time must copy
 *  the provider's prefixes instead of aliasing them. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { evaluateProxyRequest, PROVIDERS, DISCOVERY_PATHS } = require('../../src/cloak-core/policy');
const { Registry } = require('../../src/cloak-core/registry');
const { SecretStore } = require('../../src/cloak-core/store');
const { storeDetectedSecret } = require('../../src/cloak-core/vault');

const N = 50;

test('allowDiscovery: 50 evaluations must not grow the record stored prefixes', () => {
  const rec = { id: 'c1', provider: 'openai', policy: { allowedPathPrefixes: ['/v1/'], allowDiscovery: true } };
  for (let i = 0; i < N; i++) {
    evaluateProxyRequest(rec, { method: 'GET', pathSuffix: '/api/tags' });
  }
  assert.equal(rec.policy.allowedPathPrefixes.length, 1,
    `stored array grew to ${rec.policy.allowedPathPrefixes.length}`);
});

test('allowDiscovery: 50 evaluations must not grow the live PROVIDERS table entry', () => {
  const before = PROVIDERS.openai.allowedPathPrefixes.slice();
  const rec = { id: 'c2', provider: 'openai', policy: { allowDiscovery: true } };
  for (let i = 0; i < N; i++) {
    evaluateProxyRequest(rec, { method: 'GET', pathSuffix: '/api/tags' });
  }
  assert.deepEqual(PROVIDERS.openai.allowedPathPrefixes, before,
    `PROVIDERS.openai grew to ${PROVIDERS.openai.allowedPathPrefixes.length}`);
  assert.equal(PROVIDERS.openai.allowedPathPrefixes.length, before.length);
});

test('allowDiscovery: a deny-path evaluation loop must not grow anything either', () => {
  const rec = { id: 'c3', provider: 'openai', policy: { allowedPathPrefixes: ['/v1/'], allowDiscovery: true } };
  const before = PROVIDERS.openai.allowedPathPrefixes.slice();
  for (let i = 0; i < N; i++) {
    const d = evaluateProxyRequest(rec, { method: 'POST', pathSuffix: '/forbidden/x' });
    assert.equal(d.ok, false);
  }
  assert.equal(rec.policy.allowedPathPrefixes.length, 1);
  assert.deepEqual(PROVIDERS.openai.allowedPathPrefixes, before);
});

test('storeDetectedSecret: stored prefixes are a copy, not an alias of the provider table', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-test-discgrow-'));
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 2 }); } catch {} });
  const store = new SecretStore(dir);
  const registry = new Registry(dir, { masterKeyProvider: () => store.masterKey });
  const created = storeDetectedSecret({
    registry, store, value: 'sk-grow-0123456789abcdef', provider: 'openai', label: 'growth',
  });
  const rec = registry.get(created.id);
  assert.ok(rec.policy.allowedPathPrefixes.length >= 1, 'prefixes stored');
  // mutating the stored copy must never reach the shared table
  rec.policy.allowedPathPrefixes.push('MUTANT');
  assert.ok(!PROVIDERS.openai.allowedPathPrefixes.includes('MUTANT'), 'vault aliases the provider table');
  assert.ok(!PROVIDERS.openai.allowedPathPrefixes.includes('MUTANT'));
});

test('allowDiscovery sanity: discovery paths are admitted, everything else denied', () => {
  const rec = { id: 'c4', provider: 'openai', policy: { allowedPathPrefixes: ['/v1/'], allowDiscovery: true } };
  for (const p of DISCOVERY_PATHS) {
    assert.equal(evaluateProxyRequest(rec, { method: 'GET', pathSuffix: p }).ok, true, `${p} admitted`);
  }
  assert.equal(evaluateProxyRequest(rec, { method: 'GET', pathSuffix: '/nope' }).ok, false);
});
}

// ---- tierGate.test.js ----
{
// Tier gate (owner check 2026-11-30, docs/rebuild-ui.md section 2): "config editable?"
// FIRST. no -> tier 3 "uncloak" (grey + reason) even when the slots look writable;
// yes -> key + endpoint = custom, key only = builtin. An EMPTY slot is still a slot
// (ruling 24): `providers: {}` is a custom-provider map. MCP files/blocks name SERVERS,
// not providers, and never count as provider surface.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { scanApps } = require('../../src/cloak-core/appInventory');

const VAULT = { referenceToRecord: new Map(), valuesToReference: new Map() };

function scan(t, files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'tier-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const [rel, content] of Object.entries(files)) {
    const p = path.join(root, ...rel.split('/'));
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
  }
  return scanApps(VAULT, { roots: [root], keyIdSecret: Buffer.alloc(32, 1) }).apps;
}

test('freebuff: perfect slots but ciphertext keys -> uncloak, blocked reason, never actionable', (t) => {
  const apps = scan(t, {
    // The real Freebuff shape (owner machine 2026-11-30): the connection carries a
    // credentialRef POINTER into the encrypted store — never a readable key value.
    '.config/freebuff/byok/connections.json': JSON.stringify([{
      id: '6244bd53-1bf9-4b4b-a6f9-e744950138c0', revision: 1,
      name: 'Custom OpenAI-compatible deepseek-ai/DeepSeek-V4.1-Flash',
      provider: 'openai-compatible', model: 'deepseek-ai/DeepSeek-V4.1-Flash',
      baseUrl: 'https://api.river.ai/v1', contextWindow: 32768, maxOutputTokens: 4096,
      credentialRef: 'connection:6244bd53-1bf9-4b4b-a6f9-e744950138c0',
    }]),
  });
  const row = apps.find(a => a.id === 'freebuff');
  assert.ok(row, 'freebuff is in the scan output');
  assert.equal(row.configEditable, false, 'the gate asks "config editable?" first');
  assert.equal(row.tier, 'uncloak');
  assert.match(row.tierReason, /config blocked/);
  assert.equal(row.state, 'blocked', 'slots exist but the write cannot complete');
});

test('qoder: providers:{} is an EMPTY slot and still a slot -> custom, actionable', (t) => {
  const apps = scan(t, { '.qoder/settings.json': '{"providers":{}}\n' });
  const row = apps.find(a => a.id === 'qoder');
  assert.ok(row, 'qoder is in the scan output');
  assert.equal(row.configEditable, true);
  assert.equal(row.tier, 'custom');
  assert.equal(row.state, 'actionable', 'Qoder can edit in');
});

test('codex: mcp_servers URL must not count -> builtin (key slot only)', (t) => {
  const apps = scan(t, {
    '.codex/config.toml': [
      'model = "gpt-6-luna"',
      '[mcp_servers.cloak]',
      'url = "http://127.0.0.1:4747"',
      '[mcp_servers.cloak.env]',
      'PROMPTLEDGER_API_KEY = "plk_abcdefghijkl"',
      '',
    ].join('\n'),
  });
  const row = apps.find(a => a.id === 'codex');
  assert.ok(row, 'codex is in the scan output');
  assert.equal(row.tier, 'builtin', 'an MCP server URL is not the app endpoint');
  assert.equal(row.configEditable, true);
});

test('gemini: api-key selector is a key slot, no URL -> builtin', (t) => {
  const apps = scan(t, {
    '.gemini/settings.json': '{"security":{"auth":{"selectedType":"gemini-api-key"}}}\n',
  });
  const row = apps.find(a => a.id === 'gemini');
  assert.ok(row, 'gemini is in the scan output');
  assert.equal(row.tier, 'builtin');
  assert.equal(row.configEditable, true);
});

test('copilot: an mcp-config.json is not a provider config -> uncloak, no-slot', (t) => {
  const apps = scan(t, {
    '.copilot/mcp-config.json': '{"mcpServers":{"docs":{"command":"node"}}}\n',
  });
  const row = apps.find(a => a.id === 'copilot');
  assert.ok(row, 'copilot is in the scan output');
  assert.equal(row.evidence.insertable, false, 'an absent-or-present MCP file is never sendable');
  assert.equal(row.tier, 'uncloak');
  assert.match(row.tierReason, /no key or endpoint slot/);
  assert.equal(row.state, 'no-slot');
});

test('kiro-cli: a MISSING declared mcp.json is not creatable -> uncloak (the old tickable lie dies)', (t) => {
  const apps = scan(t, { '.kiro/.keep': '', '.local/bin/kiro-cli': '' });
  const row = apps.find(a => a.id === 'kiro-cli');
  assert.ok(row, 'kiro-cli is in the scan output via its home');
  assert.equal(row.evidence.insertable, false, 'settings/mcp.json is absent and is NOT a provider slot');
  assert.equal(row.tier, 'uncloak');
  assert.equal(row.state, 'no-slot');
});

test('hermes: keys + yaml destination -> custom, and per-key urlPresent comes from vendorUrl', (t) => {
  const apps = scan(t, {
    'AppData/Local/hermes/.env': 'HERMES_CUSTOM_RIVER_AI_API_KEY=sk-test-key-0123456789abcd\n',
    'AppData/Local/hermes/config.yaml': 'providers:\n  river-ai:\n    base_url: https://api.river.ai/v1\n    key_env: HERMES_CUSTOM_RIVER_AI_API_KEY\n',
  });
  const row = apps.find(a => a.id === 'hermes');
  assert.ok(row, 'hermes is in the scan output');
  assert.equal(row.tier, 'custom');
  assert.equal(row.configEditable, true);
  const key = row.configs.flatMap(c => c.keys).find(k => k.context === 'HERMES_CUSTOM_RIVER_AI_API_KEY');
  assert.ok(key, 'the .env key is listed');
  assert.equal(key.urlPresent, true, 'urlPresent derives from the vendor URL, not the proxy');
});
}

// ---- removeIfUnused race (verifier note, Low) ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Registry } = require('../../src/cloak-core/registry');
const { SecretStore } = require('../../src/cloak-core/store');
const { encode } = require('../../src/cloak-core/usageLog');

function makeRaceRegistry(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-test-reg-race-'));
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 2 }); } catch { /* best effort */ } });
  const store = new SecretStore(dir);
  return new Registry(dir, { masterKeyProvider: () => store.masterKey });
}

test('removeIfUnused: a use appended between the sync and the lock is honored', (t) => {
  // Mechanical repro of the window: the pre-lock _syncUsage reads, THEN another process
  // appends a use line, THEN removeIfUnused takes the lock. The shipped disk read is
  // instrumented to hand the race its exact interleaving; the in-lock usage re-sync must
  // pick the fresh line up and refuse to delete a credential that is now in use.
  const registry = makeRaceRegistry(t);
  const { id } = registry.create({ provider: 'generic', label: 'x', policy: {} });
  const usagePath = registry.usagePath;
  const realReadDisk = registry._readDisk.bind(registry);
  let armed = false;
  registry._readDisk = () => {
    const disk = realReadDisk();
    if (armed) {
      armed = false;
      // the "other process" wrote after the tally was read, before the lock was taken
      require('node:fs').appendFileSync(usagePath, encode({ op: 'use', id, at: Date.now() }), { mode: 0o600 });
    }
    return disk;
  };
  armed = true;
  const result = registry.removeIfUnused(id);
  assert.deepEqual(result, { removed: false, reason: 'in_use' },
    'a credential that gained usage inside the race window is not deleted');
  assert.ok(registry.get(id), 'the record still exists');
});
}

// ---- a failed commit never leaves memory ahead of disk ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Registry } = require('../../src/cloak-core/registry');
const { SecretStore } = require('../../src/cloak-core/store');

test('a failed commit rolls memory back: create adds nothing, remove keeps the record', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-test-reg-rollback-'));
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 2 }); } catch { /* best effort */ } });
  const store = new SecretStore(dir);
  const registry = new Registry(dir, { masterKeyProvider: () => store.masterKey });
  const first = registry.create({ provider: 'generic', policy: {} });
  const enc = path.join(dir, 'registry.enc');
  fs.rmSync(enc);
  fs.mkdirSync(enc); // every later encrypted write fails

  assert.throws(() => registry.create({ provider: 'generic', policy: {} }));
  assert.equal(registry.list().length, 1, 'the failed create is not in memory');
  assert.throws(() => registry.remove(first.id));
  assert.ok(registry.get(first.id), 'the failed remove kept the record');
});
}

// ---- forget never turns another slot into an unconditional suppressor ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createInstantForget } = require('../../src/service/instantForget');
const { SecretStore } = require('../../src/cloak-core/store');

test('forget(V) clears V everywhere but a NEW value at another slot still lists', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-test-tb-forget-'));
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 2 }); } catch { /* best effort */ } });
  const key = new SecretStore(dir).deriveKey('instant-forget-test-v1');
  const tb = createInstantForget({ file: path.join(dir, 'instant-forget-test.json'), key });
  const A = { file: 'C:\\a\\.env', context: 'K' };
  const B = { file: 'C:\\b\\.env', context: 'K' };
  tb.remember({ rows: [A], value: 'sk-shared-0123456789' });
  tb.remember({ rows: [B], value: 'sk-shared-0123456789' });
  tb.forget({ file: A.file, context: A.context, value: 'sk-shared-0123456789' });
  assert.equal(tb.matchRow({ ...B, value: 'sk-NEW-VALUE-999', credentialId: null }), false,
    'a new value at B is not suppressed by the forget at A');
});
}
