'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: alarmSeal.test.js, historyRotation.test.js

// ---- alarmSeal.test.js ----
{
/** F08-3 second pass (audit 2026-11-28): the alarm trail's chain used to be an unkeyed
 *  SHA-256 chain, so a thief who rewrote the WHOLE file consistently while the service was
 *  stopped produced a chain that verified. The link is now an HMAC keyed with a key derived
 *  from the vault master key, and an entry written without that key says `keyed: false`
 *  instead of passing itself off as sealed. What each case proves:
 *    1. a keyed trail verifies, and says it is keyed;
 *    2. the SAME consistent rewrite the unkeyed chain accepts is caught once the chain is
 *       keyed (this is the finding — without the key it verifies, with it it does not);
 *    3. no master key falls back to the old chain, and the entry record shows the downgrade.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { createSealedHistory, hashRecord } = require('../../src/cloak-core/alarmSeal');
const { createHistoryStore } = require('../../src/cloak-core/history');

function fixture(t, masterKey) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-alarm-seal-'));
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* temp */ } });
  const base = createHistoryStore(dir);
  const seal = createSealedHistory(base, { masterKey });
  const file = path.join(dir, 'history.jsonl');
  const seed = () => {
    for (let i = 0; i < 3; i++) {
      seal.append({ kind: 'event', event: { action: 'seed', subject: String(i), verdict: 'success', reason: null } });
    }
    return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
  };
  return { dir, file, seal, seed };
}

/** The thief's move: rewrite every line consistently, recomputing each link with the PUBLIC
 *  hash function (which is all an unkeyed chain ever used) and leaving the entry's own
 *  content alone. `keyed` stays as it was: the thief has no key, and the seal is exactly the
 *  claim that they would need one. */
function rewriteConsistently(file) {
  const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
  let prev = 'genesis';
  const out = lines.map((rec) => {
    const next = { ...rec, chain: { ...rec.chain, p: prev } };
    prev = hashRecord(next);
    return JSON.stringify(next);
  });
  fs.writeFileSync(file, `${out.join('\n')}\n`);
}

test('seal: a keyed trail verifies and reports itself as keyed', (t) => {
  const fixtureDir = fixture(t, crypto.randomBytes(32));
  const lines = fixtureDir.seed();
  const verdict = fixtureDir.seal.verify();
  assert.equal(verdict.ok, true, 'an untouched keyed trail verifies');
  assert.equal(verdict.keyed, true, 'the verdict says the links are keyed');
  assert.equal(verdict.records, 3);
  assert.ok(lines.every((l) => JSON.parse(l).chain.keyed === true), 'every entry records that it was sealed with the key');
});

test('seal: a consistent whole-file rewrite verifies unkeyed and FAILS keyed', (t) => {
  const key = crypto.randomBytes(32);

  // The control: the old chain accepts the rewrite — this is the state the fix is about.
  const plain = fixture(t, null);
  plain.seed();
  rewriteConsistently(plain.file);
  assert.equal(plain.seal.verify().ok, true, 'an unkeyed chain cannot tell a consistent rewrite from the original');

  // Same rewrite, same shape: the keyed chain sees it.
  const sealed = fixture(t, key);
  sealed.seed();
  rewriteConsistently(sealed.file);
  const verdict = sealed.seal.verify();
  assert.equal(verdict.ok, false, 'the keyed chain catches the rewrite the unkeyed one accepts');
  assert.equal(verdict.reason, 'link-broken', 'a recomputed link does not match the HMAC the key produces');
  assert.equal(sealed.seal.read({ limit: 10 }).integrity.ok, false, 'the read path reports it too');
});

test('seal: no master key falls back to the old chain and says keyed:false', (t) => {
  const { seal, seed, file } = fixture(t, null);
  seed();
  for (const line of fs.readFileSync(file, 'utf8').split('\n').filter(Boolean)) {
    assert.equal(JSON.parse(line).chain.keyed, false, 'the entry records the fallback — never silent');
  }
  const verdict = seal.verify();
  assert.equal(verdict.ok, true, 'the trail still verifies (append-only + head), as it did before the key');
  assert.equal(verdict.keyed, false, 'the verdict names the weaker seal');
});

test('seal: a sealed trail read without its key says so instead of pretending', (t) => {
  const key = crypto.randomBytes(32);
  const { file, seed } = fixture(t, key);
  seed();
  const keyless = createSealedHistory(createHistoryStore(path.dirname(file)), { masterKey: null });
  const verdict = keyless.verify();
  assert.equal(verdict.ok, false, 'links it cannot check are not counted as good');
  assert.equal(verdict.reason, 'key-unavailable');
});

// ---- WP7 floor anchor (finding 6, owner 5B 2026-12-07) --------------------------------
// verify checked only the i>=1 links against a head recomputed from the surviving tail, so
// deleting history.jsonl.1 left the truncation invisible: F08-3's own guarantee was false.
// The sidecar alarm-head.json { head, floor, count } is written at rotation and clean
// shutdown only (owner 5B), never per append. What each case proves:
//   1. deleting the rotated generation reports truncation, same story at the next boot;
//   2. an honest rotation keeps verifying (no false alarm);
//   3. the sidecar is written at rotation and shutdown, never on appends;
//   4. a sidecar destroyed while a floor was recorded is truncation;
//   5. a window slide past the generation start skips the floor check (no false link-broken).

function floorFixture(t, masterKey) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-alarm-floor-'));
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* temp */ } });
  const base = createHistoryStore(dir);
  const seal = createSealedHistory(base, { masterKey });
  return {
    dir, base, seal,
    file: path.join(dir, 'history.jsonl'),
    rotated: path.join(dir, 'history.jsonl.1'),
    sidecar: path.join(dir, 'alarm-head.json'),
  };
}

function appendN(seal, n, kind = 'event') {
  for (let i = 0; i < n; i++) {
    seal.append(kind === 'proxy-request'
      ? { kind, req: { method: 'POST', outcome: 'success' } }
      : { kind, event: { action: 'seed', subject: String(i), verdict: 'success', reason: null } });
  }
}

function bootAgain(dir, masterKey) {
  return createSealedHistory(createHistoryStore(dir), { masterKey });
}

test('floor: deleting the rotated generation is truncation, not a quiet pass', (t) => {
  const key = crypto.randomBytes(32);
  const f = floorFixture(t, key);
  appendN(f.seal, 3);   // generation 1
  f.base._rotate();     // generation 1 moves to history.jsonl.1, floor recorded before the delete
  appendN(f.seal, 2);   // generation 2 keeps the trail readable after the delete
  assert.equal(bootAgain(f.dir, key).verify().ok, true, 'with the generation present the trail verifies');
  fs.rmSync(f.rotated, { force: true });
  const verdict = bootAgain(f.dir, key).verify();
  assert.equal(verdict.ok, false, 'the deleted generation is truncation');
  assert.equal(verdict.reason, 'truncation', 'the verdict names the truncation');
});

test('floor: losing every record after a rotation is truncation too', (t) => {
  const key = crypto.randomBytes(32);
  const f = floorFixture(t, key);
  appendN(f.seal, 3);
  f.base._rotate();
  fs.rmSync(f.rotated, { force: true });
  const verdict = bootAgain(f.dir, key).verify();
  assert.equal(verdict.ok, false, 'an empty trail with a recorded floor lost its records');
  assert.equal(verdict.reason, 'truncation');
});

test('floor: an honest rotation keeps verifying, same boot and after a restart', (t) => {
  const key = crypto.randomBytes(32);
  const f = floorFixture(t, key);
  appendN(f.seal, 3);
  f.base._rotate();
  appendN(f.seal, 3);
  f.base._rotate();
  appendN(f.seal, 3);
  const live = f.seal.verify();
  assert.equal(live.ok, true, `same-boot verify stays clean (${live.reason})`);
  const verdict = bootAgain(f.dir, key).verify();
  assert.equal(verdict.ok, true, `restart verify stays clean (${verdict.reason})`);
  assert.equal(verdict.reason, 'ok');
});

test('floor: a generation deleted from outside the verify window is still truncation (F2)', (t) => {
  const key = crypto.randomBytes(32);
  const f = floorFixture(t, key);
  appendN(f.seal, 1001);   // generation 1 alone is larger than the 1000-record verify window
  f.base._rotate();
  appendN(f.seal, 1001);   // generation 2 too: the window never reaches either generation's start
  assert.equal(bootAgain(f.dir, key).verify().ok, true, 'with both generations present the trail verifies');
  fs.rmSync(f.rotated, { force: true });
  const verdict = bootAgain(f.dir, key).verify();
  assert.equal(verdict.ok, false, 'a deleted generation outside the window is truncation');
  assert.equal(verdict.reason, 'truncation', `the verdict names the truncation (${verdict.reason})`);
  assert.equal(verdict.missingGeneration, 'history.jsonl.1', 'the verdict names the missing generation');
});

test('floor: the sidecar is written at rotation and shutdown, never on appends', (t) => {
  const key = crypto.randomBytes(32);
  const f = floorFixture(t, key);
  appendN(f.seal, 2, 'proxy-request');
  assert.equal(fs.existsSync(f.sidecar), false, 'proxy-request appends alone never write the sidecar');
  f.seal.writeAlarmHead();   // the clean shutdown hook
  const first = fs.readFileSync(f.sidecar, 'utf8');
  const anchor = JSON.parse(first);
  assert.equal(typeof anchor.head, 'string', 'the sidecar records the chain head');
  assert.equal(anchor.floor, 'genesis', 'an unrotated trail anchors at its genesis start');
  assert.equal(anchor.count, 1, 'the sidecar counts its own writes');
  appendN(f.seal, 3, 'proxy-request');
  assert.equal(fs.readFileSync(f.sidecar, 'utf8'), first, 'proxy-request appends leave the sidecar untouched');
  f.base._rotate();
  const afterFirst = JSON.parse(fs.readFileSync(f.sidecar, 'utf8'));
  assert.equal(afterFirst.count, 2, 'rotation refreshes the sidecar');
  assert.equal(afterFirst.floor, 'genesis', 'nothing was lost at the first rotation');
  appendN(f.seal, 2);
  f.base._rotate();
  const afterSecond = JSON.parse(fs.readFileSync(f.sidecar, 'utf8'));
  assert.equal(afterSecond.count, 3);
  assert.notEqual(afterSecond.floor, 'genesis', 'the floor advances over the deleted generation');
});

test('floor: a missing sidecar while a floor was recorded is truncation', (t) => {
  const key = crypto.randomBytes(32);
  const f = floorFixture(t, key);
  appendN(f.seal, 3);
  f.base._rotate();     // the rotation records the floor
  appendN(f.seal, 2);
  fs.rmSync(f.sidecar, { force: true });
  const verdict = bootAgain(f.dir, key).verify();
  assert.equal(verdict.ok, false, 'the destroyed anchor is not silently accepted');
  assert.equal(verdict.reason, 'truncation');
});

test('floor: a window slide past the generation start skips the floor check', (t) => {
  const key = crypto.randomBytes(32);
  const f = floorFixture(t, key);
  appendN(f.seal, 1005);   // more than MAX_VERIFY_RECORDS in one generation
  const verdict = bootAgain(f.dir, key).verify();
  assert.equal(verdict.ok, true, `a slid window must not invent a floor break (${verdict.reason})`);
  assert.equal(verdict.checked, 1000);
});
}

// ---- historyRotation.test.js ----
{
/** P2 (audit 2026-11-20): two concurrent appends past 2 MB both attempted renameSync onto
 *  the live path; the loser ENOENTed and ITS EVENT WAS SILENTLY DROPPED. Rotation now goes
 *  through a unique temp name, tolerates a lost race, and never lets a rotation failure
 *  lose the event being appended. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { HistoryStore } = require('../../src/cloak-core/history');

// Hygiene: sweep every temp dir this file creates (the suite used to leak these into %TEMP%).
const tmpDirs = new Set();
require('node:test').after(() => {
  for (const dir of tmpDirs) {
    try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 }); } catch { /* best effort */ }
  }
  tmpDirs.clear();
});

function tmpDir(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.add(dir);
  return dir;
}

function oversizedFile(store) {
  // Valid JSONL so read() can actually span the rotated generation.
  const line = `${JSON.stringify({ id: 'legacy000', ts: new Date().toISOString(), kind: 'event', event: { action: 'legacy-rotation', verdict: 'observed' } })}\n`;
  fs.writeFileSync(store.file, line.repeat(Math.ceil((2 * 1024 * 1024) / line.length) + 1));
}

test('history rotation: a lost rename race (ENOENT) never loses the event', () => {
  const dir = tmpDir('cloak-test-hist-');
  const store = new HistoryStore(dir);
  oversizedFile(store);

  const realRename = fs.renameSync;
  let attempts = 0;
  fs.renameSync = () => { attempts++; const e = new Error('simulated concurrent rotation'); e.code = 'ENOENT'; throw e; };
  let rec;
  try {
    rec = store.append({ kind: 'event', event: { action: 'race-loser', verdict: 'observed' } });
  } finally {
    fs.renameSync = realRename;
  }
  assert.equal(attempts, 1, 'rotation was attempted exactly once');
  assert.ok(rec, 'the append succeeded — the event is not silently dropped');
  const live = fs.readFileSync(store.file, 'utf8');
  assert.ok(live.includes('"action":"race-loser"'), 'the event line is in the live file');
});

test('history rotation: any other rotation failure also falls through to the append', () => {
  const dir = tmpDir('cloak-test-hist-');
  const store = new HistoryStore(dir);
  oversizedFile(store);

  const realRename = fs.renameSync;
  fs.renameSync = (a, b) => { const e = new Error('simulated lock'); e.code = 'EPERM'; throw e; };
  let rec;
  try {
    rec = store.append({ kind: 'event', event: { action: 'rotation-locked', verdict: 'observed' } });
  } finally {
    fs.renameSync = realRename;
  }
  assert.ok(rec, 'rotation failure did not lose the event');
  assert.ok(fs.readFileSync(store.file, 'utf8').includes('"action":"rotation-locked"'));
});

test('history rotation: the temp rename chain still lands .1 and a failed final rename cleans up', () => {
  const dir = tmpDir('cloak-test-hist-');
  const store = new HistoryStore(dir);
  oversizedFile(store);
  const realRename = fs.renameSync;
  let n = 0;
  fs.renameSync = (a, b) => { n++; if (n >= 2) { const e = new Error('simulated dest lock'); e.code = 'EPERM'; throw e; } return realRename(a, b); };
  let rec;
  try {
    rec = store.append({ kind: 'event', event: { action: 'dest-locked', verdict: 'observed' } });
  } finally {
    fs.renameSync = realRename;
  }
  assert.ok(rec, 'the event survived the failed final rename');
  assert.ok(fs.existsSync(store.file), 'the live file exists');
  assert.ok(!fs.existsSync(`${store.file}.rotating`), 'no stray temp file remains (prefix check)');
  const entries = fs.readdirSync(dir).filter((f) => f.includes('rotating'));
  assert.deepEqual(entries, [], 'the temp file was cleaned up');
  assert.ok(fs.readFileSync(store.file, 'utf8').includes('"action":"dest-locked"'));
});

test('history rotation: normal rotation still works and read() spans both generations', () => {
  const dir = tmpDir('cloak-test-hist-');
  const store = new HistoryStore(dir);
  oversizedFile(store);
  const rec = store.append({ kind: 'event', event: { action: 'normal-rotate', verdict: 'observed' } });
  assert.ok(rec, 'the append returned the record');
  assert.ok(fs.existsSync(store.rotatedPath), 'the previous generation became .1');
  assert.ok(fs.statSync(store.file).size < 2 * 1024 * 1024, 'the live file started fresh');
  const events = store.read({ includeAll: true, limit: 10 });
  assert.ok(events.some((e) => e.event && e.event.action === 'normal-rotate'), 'the new event is readable');
  assert.ok(events.some((e) => e.event && e.event.action === 'legacy-rotation'), 'read() spans both generations (rotated lines + the new event)');
});

test('activity query filters before pagination and can locate an older retained event', () => {
  const store = new HistoryStore(tmpDir('cloak-history-query-'));
  const first = store.append({ kind: 'event', event: { action: 'fix', verdict: 'fail' }, activity: { type: 'keys', attention: true } });
  const second = store.append({ kind: 'event', event: { action: 'rotate', verdict: 'success' }, activity: { type: 'keys', attention: false } });
  for (let i = 0; i < 5; i++) store.append({ kind: 'proxy-request', req: { status: 200, outcome: 'success' }, activity: { type: 'connections', attention: false } });
  assert.equal(typeof store.query, 'function', 'History needs a filtered query independent of its raw integrity reader');
  const page = store.query({ type: 'keys', includeAll: true, limit: 1 });
  assert.deepEqual(page.events.map(e => e.id), [second.id]);
  assert.equal(page.nextCursor, second.id);
  const older = store.query({ type: 'keys', includeAll: true, limit: 1, before: page.nextCursor });
  assert.deepEqual(older.events.map(e => e.id), [first.id]);
  assert.equal(older.nextCursor, null);
  const found = store.query({ eventId: first.id });
  assert.equal(found.lookup, 'found');
  assert.equal(found.events[0].id, first.id);
  assert.equal(store.query({ eventId: 'not-retained' }).lookup, 'unavailable');
});

test('activity Attention excludes legitimate settings and preserves failed operations', () => {
  const store = new HistoryStore(tmpDir('cloak-history-attention-'));
  store.append({ kind: 'event', event: { action: 'discovery', verdict: 'enabled' } });
  store.append({ kind: 'event', event: { action: 'reveal-session', verdict: 'granted' } });
  store.append({ kind: 'operation', event: { action: 'deep-scan', verdict: 'cancelled' }, activity: { type: 'scans', attention: false } });
  const fail = store.append({ kind: 'event', event: { action: 'connection-test', verdict: 'fail' } });
  assert.equal(typeof store.query, 'function');
  assert.deepEqual(store.query({ includeAll: false }).events.map(e => e.id), [fail.id]);
  assert.equal(store.query({ includeAll: true }).events.length, 4);
});

test('activity history retains correlated probes without claiming unrelated traffic', () => {
  const store = new HistoryStore(tmpDir('cloak-history-operation-'));
  const probe = store.append({ kind: 'proxy-request', req: { status: 401, outcome: 'fail', probe: true, operationId: 'op-one' }, activity: { type: 'keys', operationId: 'op-one', role: 'probe' } });
  const real = store.append({ kind: 'proxy-request', req: { status: 200, outcome: 'success' }, activity: { type: 'connections' } });
  const receipt = store.append({ kind: 'operation', event: { action: 'fix', verdict: 'fail' }, activity: { type: 'keys', operationId: 'op-one', role: 'receipt', attention: true } });
  assert.equal(typeof store.query, 'function');
  const page = store.query({ includeAll: true });
  assert.deepEqual(page.events.map(e => e.id), [receipt.id, real.id]);
  assert.deepEqual(page.events[0].related.map(e => e.id), [probe.id]);
  assert.equal(store.read({ includeAll: true }).length, 3, 'raw audit records are not deleted');
  assert.equal(store.query({ eventId: probe.id }).events[0].id, receipt.id);
});

test('activity operation receipts keep unsuccessful connection checks in Attention', t => {
  const { startOperation, completeOperation } = require('../../src/service/historyActivity');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-receipt-check-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const store = new HistoryStore(dir);
  for (const verdict of ['auth-rejected', 'unreachable', 'not-routable', 'vendor-error']) {
    const res = {};
    const result = startOperation(store, { method: 'POST' }, res, new URL('http://fixture/admin/credentials/cred-a/test'), () => completeOperation(res, 200, { verdict }));
    const receipt = store.query({ eventId: result.historyEventId }).events[0];
    assert.equal(receipt.activity.attention, true, verdict);
    assert.notEqual(receipt.event.verdict, 'success', verdict);
  }
});

test('activity diagnostics receipts retain failing and warning check outcomes', t => {
  const { startOperation, completeOperation } = require('../../src/service/historyActivity');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-diagnostics-receipt-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const store = new HistoryStore(dir);
  const res = {};
  const result = startOperation(store, { method: 'POST' }, res, new URL('http://fixture/admin/service/diagnostics'), () => completeOperation(res, 200, {
    checks: [
      { id: 'vault', status: 'fail', summary: 'One credential failed to open' },
      { id: 'storage', status: 'warn', summary: 'Vault storage uses a fallback' },
      { id: 'providers', status: 'ok', summary: 'Two providers configured' },
    ],
  }));
  const receipt = store.query({ eventId: result.historyEventId }).events[0];
  assert.equal(receipt.event.verdict, 'fail');
  assert.equal(receipt.activity.attention, true);
  assert.deepEqual(receipt.event.summary, { success: 1, failed: 1, warning: 1 });
  assert.deepEqual(receipt.event.report, [
    { id: 'vault', status: 'fail', summary: 'One credential failed to open' },
    { id: 'storage', status: 'warn', summary: 'Vault storage uses a fallback' },
    { id: 'providers', status: 'ok', summary: 'Two providers configured' },
  ]);
});

test('activity diagnostics warnings stay partial and visible in Attention', t => {
  const { startOperation, completeOperation } = require('../../src/service/historyActivity');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-diagnostics-warning-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const store = new HistoryStore(dir);
  const res = {};
  const result = startOperation(store, { method: 'POST' }, res, new URL('http://fixture/admin/service/diagnostics'), () => completeOperation(res, 200, {
    checks: [{ id: 'storage', status: 'warn', summary: 'Vault storage uses a fallback' }],
  }));
  const receipt = store.query({ eventId: result.historyEventId }).events[0];
  assert.equal(receipt.event.verdict, 'partial');
  assert.equal(receipt.event.reason, 'storage: warn');
  assert.equal(receipt.activity.attention, true);
});

test('activity service restart receipts stay pending until completion is verified', t => {
  const { startOperation, completeOperation } = require('../../src/service/historyActivity');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-restart-receipt-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const store = new HistoryStore(dir);
  const res = {};
  const result = startOperation(store, { method: 'POST' }, res, new URL('http://fixture/admin/service/restart'), () => completeOperation(res, 202, { status: 'restarting' }));
  const receipt = store.query({ eventId: result.historyEventId }).events[0];
  assert.equal(receipt.event.verdict, 'partial');
  assert.equal(receipt.event.result, 'restarting');
  assert.equal(receipt.event.reason, 'Restart scheduled; completion has not been verified');
  assert.equal(receipt.activity.attention, true);
});

test('activity Attention includes unknown real proxy callers but excludes probes', () => {
  const store = new HistoryStore(tmpDir('cloak-history-unknown-caller-'));
  const unknown = store.append({ kind: 'proxy-request', req: { outcome: 'success', deliveryOutcome: 'completed', caller: { state: 'unknown', reason: 'shared-runtime' } }, activity: { type: 'connections' } });
  store.append({ kind: 'proxy-request', req: { outcome: 'success', deliveryOutcome: 'completed', caller: { state: 'verified', appId: 'opencode' } }, activity: { type: 'connections' } });
  store.append({ kind: 'proxy-request', req: { outcome: 'success', deliveryOutcome: 'completed', probe: true, caller: { state: 'unknown', reason: 'cloak-probe' } }, activity: { type: 'keys', role: 'probe' } });
  const page = store.query();
  assert.deepEqual(page.events.map(event => event.id), [unknown.id]);
  assert.equal(page.events[0].activity.attention, true);
});

test('activity metadata survives append without full references or sensitive paths', () => {
  const store = new HistoryStore(tmpDir('cloak-history-privacy-'));
  const ref = 'CLOAK_REF_GENERIC_' + 'a'.repeat(32);
  const event = store.append({ kind: 'proxy-request', req: { refMask: ref, path: '/v1/chat/completions?api_key=private-query', authorization: 'Bearer hidden-value', processPath: 'C:\\Users\\Owner\\app.exe' }, activity: { type: 'connections', credentialId: 'cred_' + 'b'.repeat(24), appName: 'OpenCode', reference: ref, processPath: 'C:\\Users\\Owner\\app.exe' } });
  assert.equal(event.activity?.type, 'connections');
  assert.equal(event.activity?.appName, 'OpenCode');
  const disk = fs.readFileSync(store.file, 'utf8');
  assert.ok(!disk.includes(ref));
  assert.ok(!disk.includes('private-query'));
  assert.ok(!disk.includes('hidden-value'));
  assert.ok(!disk.includes('Owner'));
});
}
