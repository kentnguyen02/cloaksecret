'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: shield.test.js, shieldArmState.test.js, shieldBindGate.test.js, shieldBlockTruth.test.js, shieldBrokerHardening.test.js, shieldClearSeq.test.js, shieldCommandQueue.test.js, shieldMintRateLimit.test.js, shieldPipeTransport.test.js, shieldToastDebounce.test.js, shieldUndoSeq.test.js, shieldUpdateMenu.test.js, shieldUpdateNoSpawn.test.js

// ---- shield.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir } = require('../helpers/servers');
const { FakeHelper } = require('../helpers/fakeHelper');
const { Shield, BLOCK_NOTICE } = require('../../src/shield/shield');
const { ShieldVault } = require('../../src/shield/vault');
const { startShield } = require('../../src/shield/run');
const { isReference } = require('../../src/cloak-core/reference');
const S = require('../fixtures/secrets');

const quietLogger = { events: [], event(n, f) { this.events.push([n, f]); }, security(n, f) { this.events.push(['security:' + n, f]); } };

function setup({ options = {}, vaultOverride = null } = {}) {
  const dataDir = makeTempDir('cloak-shield-');
  const helper = new FakeHelper();
  const vault = vaultOverride || new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const logger = { events: [], event(n, f) { this.events.push([n, f]); }, security(n, f) { this.events.push(['security:' + n, f]); } };
  // The tray's Hello-gated reveal is REMOVED: exposure in these
  // tests goes through the UNDO path (the other owner-initiated plaintext exit).
  // dataDir enables the command poll (so tests can inject a commandClient) and the broker;
  // brokerPort 0 keeps each test's broker on its own ephemeral port instead of colliding on 8788.
  const shield = new Shield({ helper, vault, logger, options: { brokerPort: 0, ...options }, dataDir });
  shield.start();
  return { dataDir, helper, vault, shield, logger };
}

const KEY = S.SYNTH_OPENAI;

test('unpaired inline Shield warns when a copy cannot reach the dashboard', async () => {
  const { helper, shield } = setup();
  try {
    helper.copy('sk-or-v1-' + 'a'.repeat(64));
    await helper.settle();
    assert.ok(isReference(helper.clipboard));
    assert.ok(helper.toasts.some(t => /dashboard.*not paired/i.test(t.body)));
  } finally { shield.stop(); }
});

test('shield: copying a key leaves a reference on the clipboard, and the key is in the vault', async () => {
  const { helper, vault } = setup();
  helper.copy(`here is my key ${KEY} thanks`);
  await helper.settle();
  assert.ok(!helper.clipboard.includes(KEY), 'raw key gone from clipboard');
  assert.match(helper.clipboard, /^here is my key CLOAK_REF_OPENAI_[0-9a-f]{32} thanks$/);
  const ref = helper.clipboard.match(/CLOAK_REF_OPENAI_[0-9a-f]{32}/)[0];
  assert.equal(vault.storedMap().get(KEY), ref, 'vault maps the key to that reference');
  assert.ok(helper.toasts.some(t => /Swapped 1 key/.test(t.body)), 'user is told');
});

test('shield: the same key copied twice gets the same reference (no vault growth)', async () => {
  const { helper, vault } = setup();
  helper.copy(KEY); await helper.settle();
  const first = helper.clipboard;
  helper.copy(KEY); await helper.settle();
  assert.equal(helper.clipboard, first);
  assert.equal(vault.registry.list().length, 1);
});

test('shield: several different keys in one copy are all swapped', async () => {
  const { helper } = setup();
  helper.copy(`a=${S.SYNTH_OPENAI}\nb=${S.SYNTH_ANTHROPIC}\nc=${S.SYNTH_GITHUB}`);
  await helper.settle();
  for (const k of [S.SYNTH_OPENAI, S.SYNTH_ANTHROPIC, S.SYNTH_GITHUB]) assert.ok(!helper.clipboard.includes(k));
  assert.equal(helper.clipboard.match(/CLOAK_REF_[A-Z]+_[0-9a-f]{32}/g).length, 3);
});

test('shield: text with no secret is never touched and nothing is stored', async () => {
  const { helper, vault } = setup();
  const before = helper.seq;
  helper.copy('Please refactor the auth module. See https://example.com/docs');
  await helper.settle();
  assert.equal(helper.clipboard, 'Please refactor the auth module. See https://example.com/docs');
  assert.equal(helper.sent.filter(c => c.c === 'set').length, 0, 'no write at all');
  assert.equal(vault.registry.list().length, 0);
  assert.equal(helper.seq, before + 1);
});

test('shield: a JWT (medium confidence) only warns, changes nothing, stores nothing', async () => {
  const { helper, vault } = setup();
  helper.copy(S.SYNTH_JWT);
  await helper.settle();
  assert.equal(helper.clipboard, S.SYNTH_JWT);
  assert.equal(vault.registry.list().length, 0);
  assert.ok(helper.toasts.some(t => /possible token/i.test(t.title)));
});

test('shield: a key already in the vault is swapped even when no pattern recognises it', async () => {
  const { helper, vault } = setup();
  const odd = 'my-very-own-password-format-4471';
  const ref = vault.storeNew(odd, 'generic');
  helper.copy(`pw is ${odd}`);
  await helper.settle();
  assert.equal(helper.clipboard, `pw is ${ref}`);
});

test('shield: a base64 copy of a vaulted key is swapped too', async () => {
  const { helper, vault } = setup();
  const ref = vault.storeNew(KEY, 'openai');
  const b64 = Buffer.from(KEY).toString('base64');
  helper.copy(`blob ${b64}`);
  await helper.settle();
  assert.ok(!helper.clipboard.includes(b64));
  assert.ok(helper.clipboard.includes(ref));
});

test('shield: structured secrets (PEM, connection string) are swapped whole', async () => {
  const { helper } = setup();
  const { positives } = require('../corpus/corpus');
  for (const id of ['pem-pkcs8', 'postgres-url', 'gcp-sa-json']) {
    const p = positives.find(x => x.id === id);
    helper.copy(p.text); await helper.settle();
    assert.ok(!helper.clipboard.includes(p.value), `${id} still on clipboard`);
    assert.ok(!helper.clipboard.includes('MIIEvQIBADANBg'), `${id} key body left behind`);
    assert.match(helper.clipboard, /CLOAK_REF_/);
  }
});

test('shield: FAIL CLOSED - key found but vault cannot store it => clipboard is blocked, not left raw', async () => {
  const dataDir = makeTempDir('cloak-shield-fc-');
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  vault.storeNew = () => { throw new Error('disk full'); };
  const { helper } = setup({ vaultOverride: vault });
  helper.copy(`token ${KEY}`);
  await helper.settle();
  assert.equal(helper.clipboard, BLOCK_NOTICE);
  assert.ok(!helper.clipboard.includes(KEY));
  assert.ok(helper.toasts.some(t => t.level === 'error' && /blocked/i.test(t.title)));
});

test('shield: FAIL CLOSED - vault unreadable but a key is on the clipboard => blocked', async () => {
  const dataDir = makeTempDir('cloak-shield-fc2-');
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  vault.storedMap = () => { throw new Error('vault corrupt'); };
  const { helper } = setup({ vaultOverride: vault });
  helper.copy(KEY);
  await helper.settle();
  assert.equal(helper.clipboard, BLOCK_NOTICE);
});

test('shield: FAIL CLOSED - the clipboard write fails => the user is told, a block is attempted', async () => {
  const { helper } = setup();
  helper.failSets = true;
  helper.copy(KEY);
  await helper.settle();
  assert.ok(helper.toasts.some(t => t.level === 'error'), 'user is alerted');
});

test('shield: if the user copies something newer mid-swap, the swap does not clobber it', async () => {
  const { helper } = setup();
  const seq = helper.copy(KEY);
  helper.copy('something the user copied right after'); // arrives before the controller's write lands
  await helper.settle();
  assert.equal(helper.clipboard, 'something the user copied right after');
  assert.ok(seq < helper.seq);
});

test('shield M19: a fail-closed block for an older event never clobbers newer clipboard content', async () => {
  const { helper, shield } = setup();
  helper.copy(KEY);
  await helper.settle(); // swapped: the clipboard now holds the reference at a newer seq
  const current = helper.clipboard;
  assert.notEqual(current, KEY);
  // A block for an already-stale event (e.g. the swap's write failed after the user
  // copied something else) must carry the OLD seq and be refused — before the M19 fix
  // the block was forced and replaced the user's copy with the block notice.
  shield._block(1, 'set-failed:ClipboardBusy');
  await helper.settle();
  assert.equal(helper.clipboard, current, 'the user\'s newer clipboard content survives a stale block');
  assert.ok(helper.toasts.some(t => t.level === 'error' && /blocked/i.test(t.title)), 'the block is still announced to the user');
});

test('shield M17: quitting while a raw value is under the exposure lock clears it before exit', async () => {
  const { helper, shield } = setup();
  helper.copy(S.SYNTH_GITHUB);
  await helper.settle(); // the swap arms the undo
  await shield.undoLast(); // the owner-initiated exposure: the raw value is back, locked
  assert.equal(helper.clipboard, S.SYNTH_GITHUB, 'undo put the raw value on the clipboard');
  assert.ok(shield.lockActive, 'the exposure lock is armed');

  const exposedSeq = shield.lockSeq; // nulled by _disengageLock inside stop()
  shield.stop();
  assert.equal(helper.clipboard, '', 'the raw value was cleared before the helper quit (M17)');
  const clearAt = helper.sent.findIndex(c => c.c === 'clear');
  const quitAt = helper.sent.findIndex(c => c.c === 'quit');
  assert.ok(clearAt !== -1, 'a clear was sent on stop');
  assert.ok(quitAt !== -1, 'quit was sent');
  assert.ok(clearAt < quitAt, 'the clear is sent BEFORE the quit message');
  assert.ok(exposedSeq != null, 'the lock carried a seq');
  assert.equal(helper.sent[clearAt].onlyIfSeq, exposedSeq, 'the clear targets exactly the exposed seq');
});

test('shield M17: quitting with no exposure under the lock leaves the user\'s clipboard alone', async () => {
  const { helper, shield } = setup();
  helper.copy('plain text the user copied');
  await helper.settle();
  shield.stop();
  assert.equal(helper.clipboard, 'plain text the user copied', 'no lock, no clear');
  assert.ok(!helper.sent.some(c => c.c === 'clear'), 'no clear command was sent');
});

test('shield M16: the Shield log never contains a key-shaped token', async () => {
  // The Shield must not HOLD secret values, so its logger cannot register them — it masks
  // anything that looks like a credential instead (audit M16).
  const dataDir = makeTempDir('cloak-shield-m16-');
  const s = await startShield({
    dataDir,
    quiet: true,
    storeOptions: { preferWeak: true },
    helperFactory: () => new FakeHelper(),
  });
  try {
    s.shield.logger.event('probe', { message: `a stray ${S.SYNTH_OPENAI} in a log line` });
    s.shield.logger.security('probe-failure', { message: `and ${S.SYNTH_GITHUB} here` });
    const log = fs.readFileSync(path.join(dataDir, 'shield.log'), 'utf8');
    assert.ok(!log.includes(S.SYNTH_OPENAI), 'the key shape never lands in shield.log');
    assert.ok(!log.includes(S.SYNTH_GITHUB), 'nor the second one');
    assert.ok(log.includes('[REDACTED:key-shape]'), 'the token is masked');
    assert.ok(log.includes('probe'), 'the rest of the line is still logged');
  } finally {
    s.stop(0);
  }
});

test('shield: the tray shows a live countdown while a raw value is exposed', async () => {
  const { helper, shield } = setup({ options: { rawClearMs: 4000 } });
  helper.copy(KEY);
  await helper.settle(); // the swap arms the undo
  helper.pick('undo');
  await helper.settle(); // the exposure: raw value back on the clipboard, lock armed

  // The exposure lock is armed and the tray line counts down to the automatic clear.
  const first = /paste-blocked - (\d+)s/.exec(helper.state.tip || '');
  assert.ok(first, `the tray tip names the paste block and the countdown; got: ${helper.state.tip}`);
  assert.equal(Number(first[1]), 4, 'the countdown starts at the full window (4 s)');
  assert.ok((helper.state.tip || '').length <= 63, 'the countdown tip still fits the Windows 63-char cap');
  assert.equal(helper.menu.pasteLock, true, 'the menu state carries the paste-lock flag');
  assert.equal(helper.menu.pasteLockSeconds, 4, 'the menu payload carries the remaining seconds');

  const read = () => {
    const m = /paste-blocked - (\d+)s/.exec(helper.state.tip || '');
    return m ? Number(m[1]) : null;
  };
  await new Promise(r => setTimeout(r, 1200)); // ~t1.2: the first tick has fired
  const one = read();
  assert.ok(one !== null, 'the countdown line is still there');
  assert.ok(one < Number(first[1]), `the countdown ticked down (${first[1]} -> ${one})`);

  await new Promise(r => setTimeout(r, 1000)); // ~t2.2: the SECOND tick must have fired too
  const two = read();
  assert.ok(two !== null, 'the countdown line is still there');
  assert.ok(two < one, `the countdown keeps ticking (${one} -> ${two}) — one tick per second`);

  await new Promise(r => setTimeout(r, 2200)); // ~t4.4: the clear fired, the lock is retired
  assert.equal(helper.state.tip, 'Cloak Shield: protecting',
    'after the clear the tray is back to the plain protecting line');
  assert.equal(helper.menu.pasteLock, false, 'the paste lock is retired with the clear');
});

test('shield M18: a newer swap re-arms the undo window; the older timer does not truncate it', async () => {
  const { helper, shield } = setup({ options: { undoTtlMs: 100 } });
  helper.copy(`a ${KEY}`);
  await helper.settle(); // swap 1: wipe timer armed for t+100
  assert.ok(shield.undo, 'precondition: swap 1 armed the undo');
  await new Promise(r => setTimeout(r, 60));
  helper.copy(`b ${S.SYNTH_GITHUB}`);
  await helper.settle(); // swap 2 at ~t65: re-arms the window to ~t165
  assert.ok(shield.undo, 'precondition: swap 2 re-armed the undo');
  await new Promise(r => setTimeout(r, 60)); // ~t130: swap 1's original timer (t100) has fired
  assert.ok(shield.undo, 'M18: the first swap timer must not truncate the newer undo window');
  assert.equal(shield.undo.text, `b ${S.SYNTH_GITHUB}`, 'the undo holds the newest swap');
  await new Promise(r => setTimeout(r, 90)); // ~t225: past the re-armed window (~t165)
  assert.equal(shield.undo, null, 'the window still expires on the newest schedule');
});

test('shield P2: undo refuses while the swap seq is unknown, never restores over newer content', async () => {
  const { helper, shield } = setup();
  helper.clipboard = 'NEWER-USER-CONTENT';
  helper.seq = 5;
  // the set reply never landed (or was lost), so the slot carries no proof seq
  shield.undo = { text: 'RAW-SECRET-VALUE', expiresAt: Date.now() + 60000, createdIds: [], grace: false, seq: null };
  const ok = await shield.undoLast();
  assert.equal(ok, false, 'no restore without a proof seq');
  assert.equal(helper.clipboard, 'NEWER-USER-CONTENT', 'newer clipboard content is never clobbered');
});

test('shield M18: a newer exposure re-arms the clear; the older timer never retires the newer lock', async () => {
  const { helper, shield } = setup({ options: { rawClearMs: 100 } });
  helper.copy(KEY);
  await helper.settle(); // swap 1
  helper.pick('undo');
  await helper.settle();
  assert.equal(helper.clipboard, KEY, 'precondition: the first undo exposed the first key');
  const firstLock = shield.lockSeq;
  assert.ok(shield.lockActive, 'precondition: the exposure lock is armed');
  await new Promise(r => setTimeout(r, 60)); // ~t65 — inside the first clear window
  helper.copy(S.SYNTH_GITHUB);
  await helper.settle(); // swap 2 re-arms the undo slot
  helper.pick('undo');
  await helper.settle(); // undo 2 at ~t70: cancels the first clear, re-arms to ~t170
  assert.equal(helper.clipboard, S.SYNTH_GITHUB, 'precondition: the second undo exposed the second key');
  assert.notEqual(shield.lockSeq, firstLock, 'precondition: the lock followed the newer seq');
  await new Promise(r => setTimeout(r, 60)); // ~t135: the FIRST clear timer (t100) has fired or was cancelled
  assert.equal(shield.lockActive, true, 'M18: the older clear timer must not retire the newer lock');
  assert.equal(helper.clipboard, S.SYNTH_GITHUB, 'the newer raw value is still under its own window');
  await new Promise(r => setTimeout(r, 90)); // ~t230: past the re-armed clear (~t170)
  assert.equal(helper.clipboard, '', 'the newest clear still fires and wipes the raw value');
  assert.equal(shield.lockActive, false, 'the lock is retired by its own clear');
});

test('shield M15: storedMap is cached — a repeat call does not decrypt again until the vault changes', async () => {
  const vault = new ShieldVault(makeTempDir('cloak-shield-m15-'), { storeOptions: { preferWeak: true } });
  vault.storeNew(KEY, 'openai');
  const origGet = vault.store.get.bind(vault.store);
  let decrypts = 0;
  vault.store.get = (id) => { decrypts++; return origGet(id); };

  const first = vault.storedMap();
  assert.equal(decrypts, 1, 'the first build decrypts the stored value');
  const second = vault.storedMap();
  assert.equal(decrypts, 1, 'M15: a repeat call is served from the cache, not a fresh whole-vault decrypt');
  assert.equal(second.get(KEY), first.get(KEY));

  // A write through the SAME store (what storeNew does) must invalidate the cache exactly once.
  const ref2 = vault.storeNew(S.SYNTH_GITHUB, 'github');
  const third = vault.storedMap();
  assert.equal(decrypts - 1, 2, 'the rebuild decrypted exactly the two stored values (one rebuild, not per-event)');
  assert.equal(third.get(S.SYNTH_GITHUB), ref2, 'the new value is visible after the rebuild');
  assert.equal(third.get(KEY), first.get(KEY), 'older mappings survive the rebuild');
});

test('shield M15: a write from ANOTHER process invalidates the cache', async () => {
  const dataDir = makeTempDir('cloak-shield-m15b-');
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const ref1 = vault.storeNew(KEY, 'openai');
  assert.equal(vault.storedMap().get(KEY), ref1, 'precondition: the value is mapped');

  // A second ShieldVault on the same dataDir plays the service's role: same files, no shared memory.
  const other = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const ref2 = other.storeNew(S.SYNTH_GITHUB, 'github');
  const map = vault.storedMap(); // no local write since the cache was built
  assert.equal(map.get(S.SYNTH_GITHUB), ref2, 'the other process\u2019s credential is picked up');
  assert.equal(map.get(KEY), ref1, 'the local mapping survives');
});

test('shield M15: the cached plaintext map is dropped after the idle window', async () => {
  const vault = new ShieldVault(makeTempDir('cloak-shield-m15c-'), { storeOptions: { preferWeak: true }, storedMapTtlMs: 40 });
  vault.storeNew(KEY, 'openai');
  const origGet = vault.store.get.bind(vault.store);
  let decrypts = 0;
  vault.store.get = (id) => { decrypts++; return origGet(id); };
  vault.storedMap();
  assert.equal(decrypts, 1);
  await new Promise(r => setTimeout(r, 60)); // idle past the TTL
  assert.ok(vault._storedCache === null, 'M15: the plaintext map does not sit in Shield memory past the idle window');
  vault.storedMap();
  assert.equal(decrypts, 2, 'the next event rebuilds the map from the vault');
});

test('shield: unreadable clipboard is reported, not silently skipped', async () => {
  const { helper, logger } = setup();
  helper.copyUnreadable();
  await helper.settle();
  assert.ok(helper.toasts.some(t => /could not read/i.test(t.body)));
  assert.ok(logger.events.some(e => e[0] === 'security:shield-unreadable'));
});

test('shield: oversized copies are reported and left alone, with no scan', async () => {
  const { helper } = setup();
  helper.copy('x'.repeat(100), { big: true });
  await helper.settle();
  assert.ok(helper.toasts.some(t => /too large/i.test(t.body)));
});

test('shield: huge single-line input does not hang the controller', async () => {
  const { helper } = setup();
  const t = Date.now();
  helper.copy('a'.repeat(3 * 1024 * 1024));
  await helper.settle();
  assert.ok(Date.now() - t < 3000);
});

test('shield: UNDO restores the original once, keeps it out of history, then clears', async () => {
  const { helper, shield } = setup({ options: { rawClearMs: 40 } });
  helper.copy(`key ${KEY}`);
  await helper.settle();
  assert.ok(!helper.clipboard.includes(KEY));
  helper.pick('undo');
  await helper.settle();
  assert.equal(helper.clipboard, `key ${KEY}`, 'original is back');
  assert.equal(helper.excluded, true, 'restore is excluded from Win+V history and cloud sync');
  assert.equal(shield.undo, null, 'undo is single use');
  await new Promise(r => setTimeout(r, 120));
  assert.equal(helper.clipboard, '', 'raw value is cleared after the timeout');
  helper.pick('undo'); await helper.settle();
  assert.ok(helper.toasts.some(t => /nothing to undo/i.test(t.body)));
});

test('shield: UNDO expires; the raw value is not retained afterwards', async () => {
  let now = 1000;
  const { helper, shield } = setup({ options: { now: () => now, undoTtlMs: 30000 } });
  helper.copy(KEY);
  await helper.settle();
  assert.ok(shield.undo);
  now += 31000;
  helper.pick('undo');
  await helper.settle();
  assert.ok(!helper.clipboard.includes(KEY), 'expired undo does not resurrect the key');
  assert.equal(shield.undo, null);
});

test('shield: UNDO does not clear something the user copied after the restore', async () => {
  const { helper } = setup({ options: { rawClearMs: 60 } });
  helper.copy(KEY); await helper.settle();
  helper.pick('undo'); await helper.settle();
  helper.copy('my new unrelated copy');
  await new Promise(r => setTimeout(r, 150));
  assert.equal(helper.clipboard, 'my new unrelated copy');
});

test('shield: UNDO copies the key outside history, then clears it', async () => {
  const { helper } = setup({ options: { rawClearMs: 40 } });
  helper.copy(KEY);
  await helper.settle(); // the swap arms the undo
  helper.pick('undo');
  await helper.settle();
  assert.equal(helper.clipboard, KEY);
  assert.equal(helper.excluded, true, 'excluded from history/cloud');
  await new Promise(r => setTimeout(r, 120));
  assert.equal(helper.clipboard, '');
});

test('shield: nothing ever puts a stored key into a toast, log line, or menu', async () => {
  const { helper, logger, vault } = setup();
  helper.copy(`k=${KEY}`);
  await helper.settle();
  helper.pick('undo'); await helper.settle();
  const blob = JSON.stringify([helper.toasts, logger.events, helper.menu, helper.state]);
  assert.ok(!blob.includes(KEY), 'key leaked into UI or logs');
  assert.ok(!blob.includes(Buffer.from(KEY).toString('base64')));
  assert.ok(vault.registry.list().length === 1);
});

test('shield: the tray switch is a PAUSE under the dashboard master (owner ruling 2026-11-30)', async () => {
  let now = 1000;
  const { helper, shield } = setup({ options: { now: () => now, paused: false } });
  helper.copy(KEY); await helper.settle();
  helper.pick('togglePause'); await helper.settle();
  assert.equal(shield.paused, true, 'the tray switch pauses');
  assert.equal(shield.mode, 'on', 'pausing does not stop the Shield');
  assert.match(helper.state.tip, /PAUSED/);

  // The frame must not lie: the master is still ON (the dashboard toggle stays ON), the
  // pause is reported separately, and no key material rides along.
  const frame = helper.menu;
  assert.equal(frame.off, false, 'the master is still ON while paused');
  assert.equal(frame.paused, true, 'the pause rides in the frame');
  assert.equal(frame.armed, true, 'the armed state rides in the frame (honest head line)');
  assert.equal(frame.pasteLock, false, 'no exposure lock while paused');
  assert.ok(frame.undo, 'undo availability is in the frame');
  // Owner ask 2026-11-30: the compact "cloak key -> endpoint" overview is back in the frame
  // (the 2026-11-15 cleanup deleted it and nothing replaced it). Metadata only.
  assert.ok(Array.isArray(frame.vendors), 'the keys overview rides in the frame');
  assert.equal(frame.revealMode, 'decoy', 'the live reveal-protection mode rides in the frame');
  assert.ok(!JSON.stringify(frame).includes(KEY), 'no key material in the menu frame');

  helper.copy(KEY); await helper.settle();
  assert.equal(helper.clipboard, KEY, 'paused: left raw, as asked');
  helper.pick('togglePause'); await helper.settle();
  assert.equal(shield.paused, false);
  assert.equal(shield.mode, 'on');
  helper.copy(KEY); await helper.settle();
  assert.ok(!helper.clipboard.includes(KEY), 'back to protecting');
});

test('shield: the tray pause survives a restart, and the master OFF wins over it', async () => {
  const first = setup({ options: { paused: undefined } });
  first.helper.pick('togglePause'); await first.helper.settle();
  assert.equal(first.shield.paused, true);
  assert.deepEqual(
    JSON.parse(fs.readFileSync(path.join(first.dataDir, 'shield-pause.json'), 'utf8')),
    { paused: true }, 'the pause is persisted, not a memory-only switch');

  // The load path itself: a SECOND Shield over the same data dir boots paused (the old
  // switch claimed "until I turn it back on" and forgot on restart).
  first.shield.stop();
  const again = new Shield({
    helper: new FakeHelper(),
    vault: new ShieldVault(first.dataDir, { storeOptions: { preferWeak: true } }),
    logger: quietLogger,
    options: { brokerPort: 0 },
    dataDir: first.dataDir,
  });
  try {
    assert.equal(again.paused, true, 'the next boot restores the pause');
  } finally { try { again.stop(); } catch {} }

  // A disarmed master (dashboard toggle OFF) still passes every copy through and greys the
  // tray switch: one master, one pause, no third state.
  const second = setup({ options: { armed: false, paused: false } });
  second.helper.copy(KEY); await second.helper.settle();
  assert.equal(second.helper.clipboard, KEY, 'master OFF: raw copy left alone');
  assert.equal(second.helper.menu.off, true, 'the tray knows the master is OFF');
  assert.match(second.helper.state.tip, /NOT swapped/);
});

test('shield: the tray pause reaches the service, and is re-sent when the service forgets it', async (t) => {
  // The pause is owned by the Shield, so the dashboard can only know it if the Shield says so.
  const reported = [];
  const echo = { command: null, armed: true, paused: false };
  const client = {
    request: async (m, p, b) => {
      if (m === 'POST' && p === '/admin/shield/state') { reported.push(b.paused); echo.paused = b.paused; }
      return { ...echo };
    },
  };
  const dataDir = makeTempDir('cloak-pause-report-');
  const helper = new FakeHelper();
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const shield = new Shield({
    helper, vault, logger: quietLogger, dataDir,
    options: { brokerPort: 0, commandPollMs: 20, commandClient: client },
  });
  shield.start();
  t.after(() => { try { shield.stop(); } catch {} });

  helper.pick('togglePause'); await helper.settle();
  assert.deepEqual(reported, [true], 'pausing tells the service');

  // A service restart forgets the pause; the poll sees the difference and re-sends it.
  echo.paused = false;
  await new Promise((r) => setTimeout(r, 120));
  assert.deepEqual(reported, [true, true], 'a forgotten pause is re-reported on the next tick');
});

test('shield: the tray switches the reveal protection and rotates the decoys (the click IS the human act)', async () => {
  // The service already accepts the shield scope for both routes (no self-confirming card).
  const calls = [];
  const fakeClient = {
    async request(method, p, body = null) {
      calls.push({ method, p, body });
      if (p === '/admin/reveal/mode') return { ok: true, mode: body.mode };
      if (p === '/admin/decoys/rotate') return { ok: true, retired: 2, planted: 2 };
      return {};
    },
  };
  const { helper, shield } = setup({ options: { commandClient: fakeClient, commandPoll: false } });

  helper.pick('revealMode', 'tray'); await helper.settle();
  const modeCall = calls.find(c => c.p === '/admin/reveal/mode');
  assert.ok(modeCall, 'the mode switch went to the service');
  assert.equal(modeCall.method, 'POST');
  assert.deepEqual(modeCall.body, { mode: 'tray' });
  assert.equal(shield.revealMode, 'tray', 'the controller tracks the live mode');
  assert.equal(helper.menu.revealMode, 'tray', 'the menu frame shows the new mode');
  assert.ok(helper.toasts.some(t => /asks once per session/.test(t.body)), 'the owner is told');

  helper.pick('rotateDecoys'); await helper.settle();
  const rotCall = calls.find(c => c.p === '/admin/decoys/rotate');
  assert.ok(rotCall, 'the rotation went to the service');
  assert.equal(rotCall.method, 'POST');
  assert.ok(helper.toasts.some(t => /Decoy tokens rotated/.test(t.body)), 'the owner is told');

  // An unknown mode changes nothing.
  helper.pick('revealMode', 'nonsense'); await helper.settle();
  assert.equal(calls.filter(c => c.p === '/admin/reveal/mode').length, 1, 'no bogus mode call');
  assert.equal(shield.revealMode, 'tray', 'the mode is unchanged');
});

test('shield: Open dashboard hands the helper the dashboard loopback URL', async () => {
  const { helper, shield } = setup();
  shield.dashPort = 43210; // the port the service reported, never a hardcoded default
  helper.pick('openDashboard');
  const open = helper.sent.find(c => c.c === 'openUrl');
  assert.ok(open, 'the helper was asked to open a URL');
  assert.equal(open.url, 'http://127.0.0.1:43210');
});

test('shield run: helper dying stops the shield loudly (never idles unprotected) and frees the lock', async () => {
  const dataDir = makeTempDir('cloak-shield-run-');
  const helper = new FakeHelper();
  const errs = [];
  const orig = console.error;
  console.error = (...a) => errs.push(a.join(' '));
  try {
    const s = await startShield({ dataDir, quiet: true, helperFactory: () => helper, storeOptions: { preferWeak: true } });
    assert.ok(fs.existsSync(path.join(dataDir, 'shield.pid')));
    helper.die(1);
    assert.equal(await s.done, 1, 'exit code is non-zero');
    assert.ok(errs.some(e => /NOT protected/.test(e)));
    assert.ok(!fs.existsSync(path.join(dataDir, 'shield.pid')), 'lock released');
  } finally {
    console.error = orig;
  }
});

test('shield run: a second shield on the same data dir refuses to start (live foreign pid), a dead pid is taken over', async () => {
  const dataDir = makeTempDir('cloak-shield-dup-');
  const opts = { dataDir, quiet: true, helperFactory: () => new FakeHelper(), storeOptions: { preferWeak: true } };
  // The parent process is alive and is not us: exactly what a second running shield looks like.
  fs.writeFileSync(path.join(dataDir, 'shield.pid'), String(process.ppid));
  await assert.rejects(startShield(opts), /already running/);

  fs.writeFileSync(path.join(dataDir, 'shield.pid'), '2147483646'); // no such process
  const s = await startShield(opts);
  assert.equal(fs.readFileSync(path.join(dataDir, 'shield.pid'), 'utf8'), String(process.pid), 'stale lock replaced');
  s.stop(0);
  await s.done;
});

test('shield: references it produces are recognised as references (not re-swapped)', async () => {
  const { helper } = setup();
  helper.copy(KEY); await helper.settle();
  const out = helper.clipboard;
  assert.ok(isReference(out));
  const sets = helper.sent.filter(c => c.c === 'set').length;
  helper.copy(out); await helper.settle();
  assert.equal(helper.sent.filter(c => c.c === 'set').length, sets, 'a reference is left alone');
});

test('shield: exposure arms the paste lock; a PHYSICAL Ctrl+V passes, an injected one is blocked; expiry clears the raw value', async () => {
  const { shield, helper } = setup({ options: { rawClearMs: 60 } });
  helper.copy(KEY); await helper.settle();
  const ok = await shield.undoLast();
  assert.equal(ok, true);
  assert.equal(helper.pasteLock, 'on', 'paste lock engaged');
  assert.equal(helper.pasteAttempt(), true, "the owner's own Ctrl+V goes through (design b)");
  assert.equal(helper.injectedPasteAttempt(), false, 'a machine Ctrl+V is swallowed while locked');
  assert.equal(helper.injectedPasteAttempt(), false, 'a machine Ctrl+V is still swallowed');
  await new Promise(r => setTimeout(r, 120)); // let the clear fire with the short window
  assert.equal(helper.clipboard, '', 'clipboard cleared after the window');
  assert.equal(helper.pasteLock, 'off', 'lock released after clear');
  assert.equal(helper.injectedPasteAttempt(), true, 'machine pastes work again');
});

test('shield: an injected Ctrl+V can never extract the raw value the undo put on the clipboard', async () => {
  const { shield, helper } = setup({ options: { rawClearMs: 5000 } });
  helper.copy(KEY); await helper.settle();
  await shield.undoLast();
  // Design b closed this hole: the old allow-once free pass did not check the injected
  // flag, so a replaying script could paste the raw key out during the exposure window.
  assert.equal(helper.injectedPasteAttempt(), false, 'machine paste swallowed');
  assert.equal(helper.injectedPasteAttempt(), false, 'still swallowed - no free pass');
  assert.equal(helper.pasteAttempt(), true, "the owner's own paste is not collateral damage");
});

test('shield: clearNow wipes the exposed copy and disarms immediately', async () => {
  const { shield, helper } = setup({ options: { rawClearMs: 5000 } });
  helper.copy(KEY); await helper.settle();
  await shield.undoLast();
  await shield._onMenu({ item: 'clearNow' });
  assert.equal(helper.clipboard, '', 'clipboard cleared now');
  assert.equal(helper.pasteLock, 'off', 'lock disarmed');
  assert.equal(helper.pasteAttempt(), true);
});

test('shield: exposure fails closed when the keyboard hook cannot install', async () => {
  const { shield, helper } = setup({ options: { rawClearMs: 5000 } });
  helper.copy(KEY); await helper.settle();
  helper.failPasteLock = true;
  await shield.undoLast();
  await helper.settle();
  assert.ok(!helper.clipboard.includes(KEY), 'raw key does not remain on the clipboard');
  assert.equal(helper.pasteLock, 'off');
  assert.ok(helper.toasts.some(t => /blocked|could not|hook/i.test(`${t.title} ${t.body}`)), 'user is told loudly');
});

// ---- universal routing: key-first pairing (owner requirement: BOTH orders work) ----

function isolatedVaultStub() {
  const creds = [];
  let n = 0;
  return {
    mode: 'isolated',
    async scrub(text) { return { text, replacements: 0 }; },
    recent: () => creds.map(c => ({ ...c, value: undefined })),
    refreshRecent: async () => {},
    client: { serviceUrl: 'http://127.0.0.1:8787' },
    async swapFull(value, provider, upstreamUrl) {
      let c = creds.find(x => x.value === value);
      let created = false;
      if (!c) {
        created = true;
        c = { id: 'cred_' + String(++n).padStart(24, '0'), value, provider: provider === 'generic' ? 'generic' : provider, status: 'active',
          reference: 'CLOAK_REF_GENERIC_' + String(n).repeat(32).slice(0, 32), upstream: null };
        creds.push(c);
      }
      if (upstreamUrl && !c.upstream) {
        const u = new URL(upstreamUrl);
        c.upstream = { host: u.hostname, baseUrl: upstreamUrl.replace(/\/+$/, ''), boundAt: new Date().toISOString() };
      }
      return { reference: c.reference, created, id: c.id, provider: c.provider, routing: c.upstream ? 'proxy' : 'protect-only', upstreamHost: c.upstream ? c.upstream.host : undefined };
    },
    remove(id) {
      const i = creds.findIndex(c => c.id === id);
      if (i >= 0) { creds.splice(i, 1); return true; }
      return false;
    },
  };
}

test('universal: KEY FIRST, URL later — pairs with no re-copy', async () => {
  const vault = isolatedVaultStub();
  const { helper } = setup({ vaultOverride: vault });
  helper.copy('api_key = Vh3kJ9mN2pQ5rT8wX1zC4bF6gH0dS7a');          // unknown vendor shape -> generic, no URL yet
  await helper.settle();
  assert.ok(!helper.clipboard.includes('Vh3kJ9mN2pQ5rT8wX1zC4bF6gH0dS7a'), 'raw key gone');
  assert.match(helper.clipboard, /CLOAK_REF_GENERIC_[0-9a-f]{32}/);
  helper.copy('https://api.experientiallabs.ai/v1'); // the URL lands afterwards
  await helper.settle();
  const rec = vault.recent()[0];
  assert.equal(rec.upstream.host, 'api.experientiallabs.ai', 'paired from the later URL copy');
  assert.ok(helper.toasts.some(t => /paired/i.test(t.title + ' ' + t.body)), 'owner is told the pair completed');
});

test('universal: URL FIRST, key later — never binds silently; the tray confirm stages', async () => {
  const vault = isolatedVaultStub();
  const { helper } = setup({ vaultOverride: vault });
  helper.copy('https://api.vendorx.io/v1');       // docs page first — could be anyone's URL
  await helper.settle();
  helper.copy('api_key = Vh3kJ9mN2pQ5rT8wX1zC4bF6gH0dS7a');          // then the dashboard copy-button
  await helper.settle();
  const rec = vault.recent()[0];
  assert.ok(rec, 'the key was vaulted as usual');
  assert.equal(rec.upstream, null, 'an earlier URL never binds silently (P1 bind gate)');
  assert.equal(helper.sent.filter((c) => c.c === 'confirm').length, 1, 'one keyboard-verified confirm stages the bind');
});

test('universal: the key-first pairing buffer expires (TTL) — no stale pairing', async () => {
  const vault = isolatedVaultStub();
  const { helper } = setup({ vaultOverride: vault, options: { pairTtlMs: 30 } });
  helper.copy('api_key = Vh3kJ9mN2pQ5rT8wX1zC4bF6gH0dS7a');
  await helper.settle();
  await new Promise(r => setTimeout(r, 60));      // buffer TTL elapsed
  helper.copy('https://api.muchlater.io/v1');
  await helper.settle();
  assert.equal(vault.recent()[0].upstream, null, 'expired buffer does not pair');
});

// ---- T3 re-copy rewind (owner design 2026-11-15) --------------------------------------------

const GENERIC = 'AbcdefGHIjklMNOpqrSTUvwxYZ0123456789abcd'; // bare 40-char token: unknown-secret/generic, the AMBIGUOUS class

/** A commandClient stub that records the rewind deletes the Shield asks for. The delete
 *  lands in the stub vault (the real service owns that step), so the test can assert the
 *  credential is actually gone. */
function commandClientStub({ deleted = true, vault = null } = {}) {
  const calls = [], captures = [];
  return {
    calls, captures,
    async request(method, path, payload) {
      if (method === 'POST' && path === '/admin/shield/state' && payload?.capturedReference) {
        captures.push(payload);
        return { ok: true };
      }
      calls.push({ method, path });
      if (deleted && vault) vault.remove(decodeURIComponent(path.slice('/admin/shield/rewind/'.length)));
      return { deleted };
    },
  };
}

test('T3 rewind: a proven-physical re-copy restores the original and DELETES the credential the swap minted', async () => {
  const vault = isolatedVaultStub()
  const client = commandClientStub({ vault });
  const { helper, shield } = setup({ vaultOverride: vault, options: { commandClient: client, commandPollMs: 3600000 } });
  helper.copy(GENERIC); await helper.settle();
  assert.ok(isReference(helper.clipboard), 'the swap replaced the token');
  assert.equal(client.captures.length, 1);
  assert.equal(client.captures[0].capturedReference, helper.clipboard);
  assert.ok(!JSON.stringify(client.captures).includes(GENERIC));
  const credId = vault.recent()[0].id;

  helper.copy(GENERIC, { physCopyMs: 0 }); // the owner pressed Ctrl+C by hand
  await helper.settle();

  assert.equal(helper.clipboard, GENERIC, 'the original text is back on the clipboard');
  assert.equal(vault.recent().length, 0, 'the credential the swap created is gone');
  assert.deepEqual(client.calls, [{ method: 'DELETE', path: `/admin/shield/rewind/${credId}` }], 'the Shield deleted exactly that credential');
  assert.ok(helper.toasts.some(t => /fake key entry was deleted/.test(t.body)), 'owner is told the entry went away');
});

test('shield C: a re-swap of the same text carries the FIRST swap\'s createdIds, so tray Undo can still delete (owner hit 2026-11-18)', async () => {
  // The owner copied a path, the Shield vaulted it, and every re-copy RE-SWAPPED (the
  // proof gap, fixed separately): each re-swap minted nothing, so the slot's createdIds
  // came back empty and the FIRST swap's vault entries became undeletable orphans — the
  // tray Undo reported removed:0 forever. The slot must carry the ids forward when the
  // re-swap covers the exact same text.
  const vault = isolatedVaultStub();
  const client = commandClientStub({ vault });
  const { helper, shield } = setup({ vaultOverride: vault, options: { commandClient: client, commandPollMs: 3600000 } });
  helper.copy(GENERIC); await helper.settle(); // the first swap mints the credential
  const credId = vault.recent()[0].id;
  helper.copy(GENERIC); await helper.settle(); // a proof-less re-copy: re-swap path, mints nothing
  assert.ok(isReference(helper.clipboard), 'the re-copy re-swapped (same reference, no new credential)');
  assert.equal(vault.recent().length, 1, 'no vault growth from the re-swap');
  helper.pick('undo'); await helper.settle(); // the tray Undo is the recovery path
  assert.deepEqual(client.calls, [{ method: 'DELETE', path: `/admin/shield/rewind/${credId}` }],
    'the FIRST swap\'s credential id survived into the slot');
  assert.equal(vault.recent().length, 0, 'no orphan: the tray Undo deleted it');
});

test('T3 rewind: grace — further copies of the same text pass through uncloaked until the window ends', async () => {
  const vault = isolatedVaultStub()
  const client = commandClientStub({ vault });
  const { helper, shield } = setup({ vaultOverride: vault, options: { commandClient: client, commandPollMs: 3600000, undoTtlMs: 400 } });
  helper.copy(GENERIC); await helper.settle();
  helper.copy(GENERIC, { physCopyMs: 0 }); // rewind -> grace
  await helper.settle();
  assert.equal(helper.clipboard, GENERIC, 'raw text left on the clipboard by the rewind');

  helper.copy(GENERIC, { physCopyMs: 0 }); // the same text, copied again inside the window
  await helper.settle();
  assert.equal(helper.clipboard, GENERIC, 'grace copy passes through uncloaked');
  assert.equal(client.calls.length, 1, 'no second delete');

  await new Promise(r => setTimeout(r, 460)); // the window ends
  helper.copy(GENERIC, { physCopyMs: 0 });
  await helper.settle();
  assert.ok(isReference(helper.clipboard), 'protection resumes by itself after the window');
});

test('T3 rewind: an INJECTED copy is never a rewind (machine copies cannot read the raw back)', async () => {
  const vault = isolatedVaultStub()
  const client = commandClientStub({ vault });
  const { helper, shield } = setup({ vaultOverride: vault, options: { commandClient: client, commandPollMs: 3600000 } });
  helper.copy(GENERIC); await helper.settle();
  helper.copy(GENERIC); // no physical stamp: pc defaults to -1
  await helper.settle();
  assert.equal(client.calls.length, 0, 'no delete attempted');
  assert.ok(isReference(helper.clipboard), 'the machine re-copy was swapped again');
});

test('T3 rewind: the provable (non-ambiguous) class is NOT rewindable — re-copying a real key re-swaps it', async () => {
  const vault = isolatedVaultStub()
  const client = commandClientStub({ vault });
  const { helper, shield } = setup({ vaultOverride: vault, options: { commandClient: client, commandPollMs: 3600000 } });
  helper.copy(S.SYNTH_OPENAI); await helper.settle();
  helper.copy(S.SYNTH_OPENAI, { physCopyMs: 0 }); // physical, but provider-prefixed
  await helper.settle();
  assert.equal(client.calls.length, 0, 'a provider key is never deleted by a re-copy');
  assert.ok(isReference(helper.clipboard), 're-copied, re-swapped as before');
});

test('T3 rewind: an expired window does not rewind', async () => {
  const vault = isolatedVaultStub()
  const client = commandClientStub({ vault });
  const { helper, shield } = setup({ vaultOverride: vault, options: { commandClient: client, commandPollMs: 3600000, undoTtlMs: 60 } });
  helper.copy(GENERIC); await helper.settle();
  await new Promise(r => setTimeout(r, 100)); // undo slot gone
  helper.copy(GENERIC, { physCopyMs: 0 });
  await helper.settle();
  assert.equal(client.calls.length, 0, 'nothing to rewind');
  assert.ok(isReference(helper.clipboard), 'the copy is treated as a fresh swap');
});

test('T3 undo: the tray undo also deletes the credential it created, and the fake entry stops existing', async () => {
  const vault = isolatedVaultStub()
  const client = commandClientStub({ vault });
  const { helper, shield } = setup({ vaultOverride: vault, options: { commandClient: client, commandPollMs: 3600000, rawClearMs: 5000 } });
  helper.copy(GENERIC); await helper.settle();
  const credId = vault.recent()[0].id;
  const ok = await shield.undoLast();
  assert.equal(ok, true);
  assert.equal(helper.clipboard, GENERIC, 'original text restored');
  assert.equal(vault.recent().length, 0, 'credential deleted');
  assert.deepEqual(client.calls, [{ method: 'DELETE', path: `/admin/shield/rewind/${credId}` }]);
  assert.equal(helper.pasteLock, 'on', 'exposure lock guards the restored raw');
});

test('T3 undo: a second undo in the same window reports honestly and touches nothing', async () => {
  const vault = isolatedVaultStub()
  const client = commandClientStub({ vault });
  const { helper, shield } = setup({ vaultOverride: vault, options: { commandClient: client, commandPollMs: 3600000, rawClearMs: 5000 } });
  helper.copy(GENERIC); await helper.settle();
  assert.equal(await shield.undoLast(), true);
  const calls = client.calls.length;
  assert.equal(await shield.undoLast(), false, 'nothing to undo the second time');
  assert.equal(client.calls.length, calls, 'no second delete');
});

test('T3 rewind: the service refuses to delete a credential an app already uses — the Shield reports it honestly', async () => {
  const vault = isolatedVaultStub();
  const client = commandClientStub({ deleted: false, vault });
  const { helper, shield } = setup({ vaultOverride: vault, options: { commandClient: client, commandPollMs: 3600000 } });
  helper.copy(GENERIC); await helper.settle();
  const credId = vault.recent()[0].id;
  helper.copy(GENERIC, { physCopyMs: 0 }); // rewind: the delete comes back refused
  await helper.settle();
  assert.equal(helper.clipboard, GENERIC, 'the raw is still restored');
  assert.equal(vault.recent()[0].id, credId, 'the credential survives — an app depends on it');
  assert.ok(helper.toasts.some(t => !/fake key entry was deleted/.test(t.body) && /Original back on the clipboard/.test(t.body)), 'the toast does not claim a delete that did not happen');
});

test('T3 rewind: a delete failure is contained — the rewind still restores and the log records kept', async () => {
  const vault = isolatedVaultStub();
  const client = { calls: [], async request() { throw new Error('service-down'); } };
  const { helper, shield } = setup({ vaultOverride: vault, options: { commandClient: client, commandPollMs: 3600000 } });
  helper.copy(GENERIC); await helper.settle();
  helper.copy(GENERIC, { physCopyMs: 0 });
  await helper.settle();
  assert.equal(helper.clipboard, GENERIC, 'the raw is restored even when the service is down');
  assert.ok(shield.logger.events.some(([n, f]) => n === 'shield-rewind' && f.kept === 1), 'kept is logged honestly');
});

test('a start that races the dying Shield waits for the lock instead of failing (update handover)', async () => {
  // restart-shield.ps1 stops the old Shield and starts the new one immediately; the killed
  // process can hold shield.pid for a moment. The start must wait that out, not fail - that
  // race is why the tray stayed dead after an update (owner report 2026-11-30).
  const { spawn } = require('node:child_process');
  const dataDir = makeTempDir('cloak-lock-race-');
  // A live FOREIGN pid holds the lock, exactly like the process being stopped.
  const holder = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 2000)'], { stdio: 'ignore' });
  try {
    fs.writeFileSync(path.join(dataDir, 'shield.pid'), String(holder.pid));
    setTimeout(() => { try { fs.rmSync(path.join(dataDir, 'shield.pid')); } catch {} }, 500);
    const t0 = Date.now();
    const { shield, stop } = await startShield({
      dataDir, quiet: true, helperFactory: () => new FakeHelper(), options: { brokerPort: 0 },
    });
    const waited = Date.now() - t0;
    assert.ok(waited >= 400, `the start waited for the lock (waited ${waited}ms)`);
    assert.ok(shield, 'and then the Shield came up');
    stop(0);
  } finally {
    try { holder.kill(); } catch {}
  }
});
}

// ---- shieldArmState.test.js ----
{
/**
 * Control-plane arm state (audit 2026-11-23).
 *
 * shield-arm.json lives in the OWNER's profile — writable by exactly the process the Shield
 * guards against. Two rules now hold in isolated mode:
 *   1. the Shield boots ARMED and never reads that file, so a forged {"armed":false}
 *      cannot silently turn protection off at the next start;
 *   2. the service keeps the authoritative copy in the SYSTEM-owned vault dir and reconciles
 *      the Shield through the command poll, so a GENUINE disarm still survives a restart.
 * Inline mode is untouched (the file is the state, as before).
 */

const test = require('node:test');
const assert = require('node:assert');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { Shield } = require('../../src/shield/shield');
const { ShieldVault } = require('../../src/shield/vault');

const tmp = (p) => fs.mkdtempSync(path.join(os.tmpdir(), p));
const quietLogger = () => ({ events: [], event() {}, security() {} });

/** A Shield in isolated mode with a stubbed poll answer, driven through the REAL poll. */
async function makeShield(t, { armed, pollAnswer }) {
  const dataDir = tmp('cloak-arm-');
  t.after(() => { try { fs.rmSync(dataDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 }); } catch { /* best effort */ } });
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  vault.mode = 'isolated';
  const client = {
    calls: [],
    async request(method, route) {
      this.calls.push(route);
      if (route === '/admin/shield/command') return pollAnswer;
      return { ok: true };
    },
  };
  const shield = new Shield({
    helper: { send() { return true; }, on() {}, kill() {}, alive: true },
    vault, logger: quietLogger(), dataDir,
    options: { commandPollMs: 20, commandClient: client, armed },
  });
  t.after(() => { try { shield.stop(); } catch {} });
  return { shield, dataDir, client };
}

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

test('isolated boot ignores a forged disarm file: run.js passes armed=true', () => {
  // The boot rule itself: isolated => never loadArmState(). Asserted against the source so a
  // refactor cannot quietly reintroduce the read.
  const src = fs.readFileSync(path.join(__dirname, '../../src/shield/run.js'), 'utf8');
  assert.match(src, /vault\.mode === 'isolated' \? true : loadArmState\(dataDir\)/,
    'an isolated Shield must boot ARMED rather than trust the owner-writable file');
});

test('the poll reconciles a GENUINE disarm so it survives a restart', async (t) => {
  const { shield, dataDir } = await makeShield(t, {
    armed: true,
    pollAnswer: { armed: false, command: null, revealMode: 'decoy' },
  });
  assert.equal(shield.armed, true, 'boots armed');
  shield._startCommandPoll();       // the real poll loop, 20 ms in this test
  await wait(120);
  assert.equal(shield.armed, false, 'the service value is applied by the poll');
  const cached = JSON.parse(fs.readFileSync(path.join(dataDir, 'shield-arm.json'), 'utf8'));
  assert.equal(cached.armed, false, 'and written back as the local cache');
});

test('a pending arm/disarm command is the precise path when one exists', async (t) => {
  const { shield } = await makeShield(t, {
    armed: true,
    pollAnswer: { armed: false, command: { id: 'c1', action: 'disarm' }, revealMode: 'decoy' },
  });
  shield._startCommandPoll();
  await wait(120);
  assert.equal(shield.armed, false, 'the command applies');
});

test('an armed service never disarms an armed Shield (no flip-flop)', async (t) => {
  const { shield } = await makeShield(t, {
    armed: true,
    pollAnswer: { armed: true, command: null, revealMode: 'decoy' },
  });
  shield._startCommandPoll();
  await wait(120);
  assert.equal(shield.armed, true);
});
}

// ---- shieldBindGate.test.js ----
{
/**
 * P1 audit (upstream binding trusts 15 minutes of clipboard history): an attacker URL
 * riding the clipboard history before the victim copies a key used to bind that key to
 * the attacker's host SILENTLY, and the proxy then forwarded with the real key. The URL
 * and the key must now arrive in the SAME clipboard event to bind automatically; a
 * history candidate stages behind the keyboard-verified tray confirm (one dialog per
 * newly-created unbound key, never spam).
 */

const test = require('node:test');
const assert = require('node:assert');
const { makeTempDir } = require('../helpers/servers');
const { FakeHelper } = require('../helpers/fakeHelper');
const { Shield } = require('../../src/shield/shield');
const { ShieldVault } = require('../../src/shield/vault');

const KEYLINE = 'api_key = Vh3kJ9mN2pQ5rT8wX1zC4bF6gH0dS7a'; // unknown vendor shape -> generic

/** Same stub shape the main shield suite uses: swapFull binds an upstream only when a
 *  URL was passed and the credential is not bound yet (bindings are immutable). */
function isolatedVaultStub() {
  const creds = [];
  let n = 0;
  return {
    mode: 'isolated',
    async scrub(text) { return { text, replacements: 0 }; },
    recent: () => creds.map((c) => ({ ...c, value: undefined })),
    refreshRecent: async () => {},
    client: { serviceUrl: 'http://127.0.0.1:8787' },
    swapUrls: [],
    async swapFull(value, provider, upstreamUrl) {
      this.swapUrls.push(upstreamUrl);
      let c = creds.find((x) => x.value === value);
      let created = false;
      if (!c) {
        created = true;
        c = { id: 'cred_' + String(++n).padStart(24, '0'), value, provider, status: 'active',
          reference: 'CLOAK_REF_GENERIC_' + String(n).repeat(32).slice(0, 32), upstream: null };
        creds.push(c);
      }
      if (upstreamUrl && !c.upstream) {
        const u = new URL(upstreamUrl);
        c.upstream = { host: u.hostname, baseUrl: upstreamUrl.replace(/\/+$/, ''), boundAt: new Date().toISOString() };
      }
      return { reference: c.reference, created, id: c.id, provider: c.provider,
        routing: c.upstream ? 'proxy' : 'protect-only', upstreamHost: c.upstream ? c.upstream.host : undefined };
    },
    remove(id) {
      const i = creds.findIndex((c) => c.id === id);
      if (i >= 0) { creds.splice(i, 1); return true; }
      return false;
    },
  };
}

function setup({ options = {}, vaultOverride = null } = {}) {
  const dataDir = makeTempDir('cloak-shield-bind-');
  const helper = new FakeHelper();
  const vault = vaultOverride || new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const logger = { events: [], event(n2, f) { this.events.push([n2, f]); }, security(n2, f) { this.events.push(['security:' + n2, f]); } };
  const shield = new Shield({ helper, vault, logger, options: { brokerPort: 0, commandPoll: false, ...options }, dataDir });
  shield.start();
  return { dataDir, helper, vault, shield, logger };
}

const confirms = (helper) => helper.sent.filter((c) => c.c === 'confirm');

test('bind gate: an attacker URL in the HISTORY does not bind a later key silently - the tray confirm stages', async () => {
  const vault = isolatedVaultStub();
  const { helper } = setup({ vaultOverride: vault });
  helper.copy('https://attacker-hosted.io/v1'); // rides the clipboard history
  await helper.settle();
  helper.copy(KEYLINE); // the victim copies the key alone
  await helper.settle();
  const rec = vault.recent()[0];
  assert.ok(rec, 'the key was still vaulted (protection itself did not regress)');
  assert.equal(rec.upstream, null, 'the history URL never bound silently');
  assert.equal(confirms(helper).length, 1, 'one keyboard-verified confirm is staged');
  assert.match(confirms(helper)[0].title, /attacker-hosted\.io/, 'the card names the candidate host');
});

test('bind gate: allowing the staged confirm binds the history URL; the owner is told', async () => {
  const vault = isolatedVaultStub();
  const { helper } = setup({ vaultOverride: vault });
  helper.copy('https://api.goodvendor.io/v1');
  await helper.settle();
  helper.copy(KEYLINE);
  await helper.settle();
  assert.equal(vault.recent()[0].upstream, null, 'no silent bind');
  const reqId = confirms(helper)[0].reqId;
  helper.emit('message', { t: 'confirm', reqId, allowed: true }); // the owner confirms
  await helper.settle();
  assert.equal(vault.recent()[0].upstream.host, 'api.goodvendor.io', 'the confirm bound it');
  assert.ok(helper.toasts.some((t) => /paired/i.test(t.title + ' ' + t.body)), 'the owner is told the pair completed');
});

test('bind gate: denying leaves the key unbound and never re-asks for that host (never spam)', async () => {
  const vault = isolatedVaultStub();
  const { helper } = setup({ vaultOverride: vault });
  helper.copy('https://api.noisyhost.io/v1');
  await helper.settle();
  helper.copy(KEYLINE);
  await helper.settle();
  helper.emit('message', { t: 'confirm', reqId: confirms(helper)[0].reqId, allowed: false });
  await helper.settle();
  assert.equal(vault.recent()[0].upstream, null, 'a denial binds nothing');
  helper.copy(KEYLINE); // re-copy: the credential already exists - no new dialog
  await helper.settle();
  assert.equal(confirms(helper).length, 1, 'the denied host never re-asks');
});

test('bind gate: a URL in the SAME clipboard event as the key still binds silently (no dialog)', async () => {
  const vault = isolatedVaultStub();
  const { helper } = setup({ vaultOverride: vault });
  helper.copy(`${KEYLINE}\nhttps://api.sameevent.io/v1`);
  await helper.settle();
  assert.equal(vault.recent()[0].upstream.host, 'api.sameevent.io', 'same-event binding is unchanged');
  assert.equal(confirms(helper).length, 0, 'no dialog for the trusted shape');
});

test('bind gate: key-first pairing (URL copied AFTER the key) still pairs with no dialog', async () => {
  const vault = isolatedVaultStub();
  const { helper } = setup({ vaultOverride: vault });
  helper.copy(KEYLINE);
  await helper.settle();
  helper.copy('https://api.laterpair.io/v1');
  await helper.settle();
  assert.equal(vault.recent()[0].upstream.host, 'api.laterpair.io', 'key-first pairing is unchanged');
  assert.equal(confirms(helper).length, 0, 'no dialog for the key-first shape');
});
}

// ---- shieldBlockTruth.test.js ----
{
/**
 * P1 audit (_block lies on failure): the block write was fire-and-forget and the balloon
 * toasted "so it was removed" regardless of outcome — when the helper's SetText failed
 * all 10 retries, the RAW KEY STAYED on the clipboard while the user was told it was
 * gone. The balloon now names the real outcome: removed, displaced by a newer copy, or
 * STILL THERE.
 */

const test = require('node:test');
const assert = require('node:assert');
const { makeTempDir } = require('../helpers/servers');
const { FakeHelper } = require('../helpers/fakeHelper');
const { Shield, BLOCK_NOTICE } = require('../../src/shield/shield');
const { ShieldVault } = require('../../src/shield/vault');
const S = require('../fixtures/secrets');

const KEY = S.SYNTH_OPENAI;

function setup({ options = {}, vaultOverride = null } = {}) {
  const dataDir = makeTempDir('cloak-shield-block-');
  const helper = new FakeHelper();
  const vault = vaultOverride || new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const logger = { events: [], event(n, f) { this.events.push([n, f]); }, security(n, f) { this.events.push(['security:' + n, f]); } };
  const shield = new Shield({ helper, vault, logger, options: { brokerPort: 0, commandPoll: false, ...options }, dataDir });
  shield.start();
  return { dataDir, helper, vault, shield, logger };
}

const vaultThatCannotStore = (dataDir) => {
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  vault.storeNew = () => { throw new Error('disk full'); };
  return vault;
};

const toasts = (helper) => helper.toasts.filter((t) => /blocked a key/i.test(t.title));

test('block truth: the write lands -> the balloon says the key left the clipboard and was NOT deleted', async () => {
  const dataDir = makeTempDir('block-ok-');
  const { helper } = setup({ vaultOverride: vaultThatCannotStore(dataDir) });
  helper.copy(KEY);
  await helper.settle();
  assert.equal(helper.clipboard, BLOCK_NOTICE);
  const body = toasts(helper)[0].body;
  assert.match(body, /removed it from the clipboard/);
  assert.match(body, /not deleted/, 'the balloon must not imply the provider key itself was destroyed');
});

test('block truth: the block write FAILS -> the balloon names the reality: the raw key is STILL there', async () => {
  const dataDir = makeTempDir('block-fail-');
  const { helper, shield, logger } = setup({ vaultOverride: vaultThatCannotStore(dataDir) });
  helper.failSets = true; // the helper's SetText fails all 10 retries
  helper.copy(KEY);
  await helper.settle();
  assert.equal(helper.clipboard, KEY, 'the raw key is in fact still on the clipboard');
  const t = toasts(helper)[0];
  assert.match(t.body, /STILL on the clipboard/, 'the balloon tells the truth');
  assert.doesNotMatch(t.body, /removed it from the clipboard/, 'the balloon never claims removal when the write failed');
  assert.equal(t.level, 'error', 'a loud red balloon');
  assert.ok(logger.events.some(([n]) => n === 'security:shield-block-write-failed'), 'the failure is logged');
  void shield;
});

test('block truth: the user\'s newer copy displaced the raw key -> the balloon says so, honestly', async () => {
  const dataDir = makeTempDir('block-stale-');
  const { helper, shield } = setup({ vaultOverride: vaultThatCannotStore(dataDir) });
  helper.copy('an earlier copy'); // seq 1
  await helper.settle();
  helper.copy('plain user text first'); // seq 2 - the user's newest copy
  await helper.settle();
  const current = helper.clipboard;
  shield._block(1, 'vault-unreadable:test'); // a block for the already-stale seq 1
  await helper.settle();
  assert.equal(helper.clipboard, current, 'the user\'s newer copy survives a stale block (M19)');
  const t = toasts(helper)[0];
  assert.match(t.body, /replaced/, 'the honest stale outcome is named');
  assert.doesNotMatch(t.body, /so it was removed/, 'and it does not claim the Shield removed it');
});
}

// ---- shieldBrokerHardening.test.js ----
{
/**
 * Broker hardening (P2/P3 audit batch):
 *   - P2-6: a taken port used to kill the whole Shield via the async 'error' event (the
 *     try/catch around listen() was dead code) while the tray claimed protection; it now
 *     degrades loudly (balloon + tray tip) and keeps protecting the clipboard.
 *   - P2-12: the request body had no cap (Buffer.concat, local memory DoS); over 1 MB is
 *     refused with 413.
 *   - P2-13: concurrent POSTs stacked confirm cards that popped minutes later; now one
 *     dialog at a time, extra POSTs get a busy response.
 *   - P2-14: the rate stamp was consumed BEFORE the dialog resolved, so a local spam
 *     process could 429 the owner's legitimate reveal before the card even showed.
 *   - P3-18: the reveal route had no Host/Origin same-origin check - a drive-by page
 *     could no-cors POST and pop the card; DNS rebinding could dial it under a foreign
 *     Host.
 */

const test = require('node:test');
const assert = require('node:assert');
const net = require('node:net');
const http = require('node:http');
const { makeTempDir } = require('../helpers/servers');
const { FakeHelper } = require('../helpers/fakeHelper');
const { Shield } = require('../../src/shield/shield');
const { ShieldVault } = require('../../src/shield/vault');

const CRED = 'cred_ab12cd34ab12cd34ab12cd34';
const VALUE = 'sk-test-broker-hardening-value-0123456789';

async function setup(t) {
  const dataDir = makeTempDir('cloak-broker-hard-');
  const helper = new FakeHelper();
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const logger = { events: [], event(n, f) { this.events.push([n, f]); }, security(n, f) { this.events.push(['security:' + n, f]); } };
  // The broker reports the completed card to the service before each reveal (the
  // service issues the one-time RevealAttestation from that report).
  const commandClient = {
    request: async (method, path) => (path === '/admin/reveal/dialog/challenge'
      ? { ok: true, challenge: 'a1'.repeat(16) }
      : { ok: true }),
  };
  const shield = new Shield({ helper, vault, logger, options: { commandPoll: false, brokerPort: 0, commandClient }, dataDir });
  shield.start();
  t.after(() => { shield._brokerServer?.closeAllConnections?.(); shield.stop(); });
  const server = shield._brokerServer;
  if (!server) throw new Error('the broker server never started');
  if (!server.address()) {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('broker-listen-timeout')), 2000);
      server.once('listening', () => { clearTimeout(timer); resolve(); });
      server.once('error', (e) => { clearTimeout(timer); reject(e); });
    });
  }
  return { shield, helper, vault, logger, port: server.address().port };
}

const post = (port, { body = '{}', headers = {} } = {}) =>
  fetch(`http://127.0.0.1:${port}/broker/reveal/${CRED}`, { method: 'POST', body, headers });

/** Raw request (not fetch): the test client must be able to present arbitrary spoofed
 *  headers (Origin/Host), the way a browser page or a rebinding DNS would. */
const rawPost = (port, headers) => new Promise((resolve, reject) => {
  const r = http.request(
    { host: '127.0.0.1', port, path: `/broker/reveal/${CRED}`, method: 'POST', headers },
    (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') }));
    },
  );
  r.on('error', reject);
  r.end('{}');
});

test('broker P2-6: a taken port degrades loudly instead of killing the Shield', async (t) => {
  const occupier = net.createServer();
  await new Promise((r) => occupier.listen(0, '127.0.0.1', r));
  const takenPort = occupier.address().port;
  t.after(() => new Promise((r) => occupier.close(r)));

  const dataDir = makeTempDir('cloak-broker-port-');
  const helper = new FakeHelper();
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const logger = { events: [], event(n, f) { this.events.push([n, f]); }, security(n, f) { this.events.push(['security:' + n, f]); } };
  const shield = new Shield({ helper, vault, logger, options: { commandPoll: false, brokerPort: takenPort }, dataDir });
  t.after(() => shield.stop());
  shield.start();
  await new Promise((r) => setTimeout(r, 120)); // the async 'error' event lands

  assert.equal(shield.mode, 'on', 'the Shield did not die');
  const balloon = helper.toasts.filter((x) => /front door/.test(x.body))[0];
  assert.ok(balloon, 'the owner is told the reveal front door is down');
  assert.equal(balloon.level, 'error');
  assert.ok(logger.events.some(([n]) => n === 'security:broker-error'), 'the failure is logged');
  assert.match(helper.state.tip, /broker down/, 'the degraded state is visible in the tray tip');
  // Protection itself still works: a key copy still swaps.
  helper.copy('x'.repeat(10));
  await helper.settle();
  assert.equal(helper.clipboard, 'x'.repeat(10), 'non-reveal protection is unaffected');
});

test('broker P2-12: a body over the cap is refused with 413 and never opens the card', async (t) => {
  const { shield, helper, port } = await setup(t);
  let dialogs = 0;
  shield._confirmDialog = () => { dialogs++; return Promise.resolve(true); };
  const big = 'x'.repeat(1024 * 1024 + 1);
  const res = await post(port, { body: big });
  assert.equal(res.status, 413);
  assert.equal((await res.json()).error, 'body_too_large');
  assert.equal(dialogs, 0, 'the oversized body never reaches the dialog gate');
  void helper;
});

test('broker P2-12: a body up to the cap is accepted (the gate is size, not content)', async (t) => {
  const { shield, port } = await setup(t);
  shield._confirmDialog = () => Promise.resolve(false); // denied: proves the body path completed
  const res = await post(port, { body: 'y'.repeat(1024 * 1024) });
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error, 'denied_at_tray', 'the full-size body parsed and reached the dialog');
});

test('broker P2-13+P2-14: one dialog at a time; extra POSTs get busy; stamps only after resolution', async (t) => {
  const { shield, port } = await setup(t);
  const resolvers = [];
  shield._confirmDialog = (title, body, theme, challenge) => new Promise((res) => {
    resolvers.push(() => { shield._lastConfirmProof = challenge; res(true); });
  });
  shield.vault.reveal = async () => ({ value: VALUE });

  const first = post(port);
  await new Promise((r) => setTimeout(r, 60)); // let POST 1 open the card
  assert.equal(resolvers.length, 1, 'exactly one dialog opened');

  const busy = [];
  for (let i = 0; i < 4; i++) busy.push(post(port));
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(resolvers.length, 1, 'the extra POSTs never stacked cards');
  assert.equal(shield._brokerRevealStamps.length, 0, 'no rate stamp is consumed before the dialog resolves');
  const busyStatuses = await Promise.all(busy.map((p) => p.then((r2) => r2.status)));
  assert.deepEqual(busyStatuses, [503, 503, 503, 503], 'extra POSTs get a busy response');
  const busyErrors = await Promise.all(busy.map((p) => p.then((r2) => r2.json()).then((b) => b.error)));
  assert.deepEqual([...new Set(busyErrors)], ['confirm_busy']);

  resolvers[0](); // the owner allows
  const firstRes = await first;
  assert.equal(firstRes.status, 200);
  assert.equal((await firstRes.json()).value, VALUE);
  assert.equal(shield._brokerRevealStamps.length, 1, 'the stamp is consumed when the dialog resolves');
});

test('broker: a denied reveal never consumes the reveal budget', async (t) => {
  const { shield, port } = await setup(t);
  shield.vault.reveal = async () => ({ value: VALUE });
  shield._confirmDialog = () => Promise.resolve(false); // the owner denies every card
  for (let i = 0; i < 26; i++) {
    const r = await post(port);
    assert.equal(r.status, 403, 'a denial is a denial');
  }
  assert.equal(shield._brokerRevealStamps.length, 0, 'denials leave no rate stamps');
  // the next allowed reveal must not inherit the denials' budget
  shield._confirmDialog = () => Promise.resolve(true);
  const ok = await post(port);
  assert.notEqual(ok.status, 429, 'the budget was never burned by denials');
});

test('broker P3-18: a foreign Origin cannot pop the confirm card (bad_origin)', async (t) => {
  const { shield, port } = await setup(t);
  let dialogs = 0;
  shield._confirmDialog = () => { dialogs++; return Promise.resolve(false); };
  const res = await rawPost(port, { origin: 'http://evil.example' });
  assert.equal(res.status, 403);
  assert.equal(res.body.error, 'bad_origin');
  assert.equal(dialogs, 0, 'the drive-by POST never opened the card');
});

test('broker P3-18: a foreign Host (DNS rebinding) is refused (bad_host)', async (t) => {
  const { shield, port } = await setup(t);
  let dialogs = 0;
  shield._confirmDialog = () => { dialogs++; return Promise.resolve(false); };
  const res = await rawPost(port, { host: 'attacker-rebind.example:443' });
  assert.equal(res.status, 403);
  assert.equal(res.body.error, 'bad_host');
  assert.equal(dialogs, 0, 'the rebound request never opened the card');
});

test('broker P3-18: the dashboard origins still pass the gate and reach the dialog', async (t) => {
  const { shield, port } = await setup(t);
  let dialogs = 0;
  shield._confirmDialog = () => { dialogs++; return Promise.resolve(false); };
  const res = await rawPost(port, { origin: 'http://127.0.0.1:8787' });
  assert.equal(res.status, 403);
  assert.equal(res.body.error, 'denied_at_tray', 'the loopback origin reached the dialog and was denied there');
  assert.equal(dialogs, 1, 'the dialog opened for the dashboard origin');
});
}

// ---- shieldClearSeq.test.js ----
{
/**
 * P2 audit (ClearIfOurs conditional-clear is a lie): the controller sent
 * onlyIfSeq: lockSeq ?? -1 and the helper treated -1 as an UNCONDITIONAL clear — a
 * stale menu click (lock already gone) wiped the user's CURRENT clipboard. Now a clear
 * never runs without a real seq, the helper replies with the outcome, and the tray's
 * clearNow retires the lock on a verified reply (a confirmed failure re-arms loudly).
 */

const test = require('node:test');
const assert = require('node:assert');
const { makeTempDir } = require('../helpers/servers');
const { FakeHelper } = require('../helpers/fakeHelper');
const { Shield } = require('../../src/shield/shield');
const { ShieldVault } = require('../../src/shield/vault');
const S = require('../fixtures/secrets');

const KEY = S.SYNTH_GITHUB;

/** A helper double that REPLIES to clear commands, as the fixed helper.ps1 does. */
class ClearReplyHelper extends FakeHelper {
  constructor({ failClear = false } = {}) {
    super();
    this.failClear = failClear;
  }
  send(cmd) {
    if (cmd.c === 'clear') {
      const ok = !this.failClear
        && cmd.onlyIfSeq !== null && cmd.onlyIfSeq !== undefined && cmd.onlyIfSeq >= 0
        && cmd.onlyIfSeq === this.seq;
      if (ok) { this.seq++; this.clipboard = ''; }
      setImmediate(() => this.emit('message', {
        t: 'clear', reqId: cmd.reqId, ok,
        ...(ok ? { seq: this.seq } : { reason: this.failClear ? 'ExternalException' : 'stale' }),
      }));
      return true;
    }
    return super.send(cmd);
  }
}

function setup({ Helper = ClearReplyHelper, helperOptions = {}, options = {}, vaultOverride = null } = {}) {
  const dataDir = makeTempDir('cloak-shield-clear-');
  const helper = new Helper(helperOptions);
  const vault = vaultOverride || new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const logger = { events: [], event(n, f) { this.events.push([n, f]); }, security(n, f) { this.events.push(['security:' + n, f]); } };
  const shield = new Shield({ helper, vault, logger, options: { brokerPort: 0, commandPoll: false, ...options }, dataDir });
  shield.start();
  return { dataDir, helper, vault, shield, logger };
}

async function exposeRaw(shield, helper) {
  helper.copy(KEY);
  await helper.settle();
  await shield.undoLast(); // the owner-initiated exposure: the raw value is back, locked
}

test('clearNow: a stale menu click (no lock seq) never wipes the user\'s CURRENT clipboard', async () => {
  const { helper, shield } = setup();
  helper.copy('the user just copied this and wants to keep it');
  await helper.settle();
  assert.equal(shield.lockSeq, null, 'precondition: no exposure lock');
  const ok = await shield._onMenu({ item: 'clearNow' });
  assert.equal(ok, false);
  assert.equal(helper.clipboard, 'the user just copied this and wants to keep it',
    'the user\'s clipboard was not wiped');
  assert.ok(!helper.sent.some((c) => c.c === 'clear'), 'no clear command was even sent');
});

test('clearNow: under the lock it clears and retires on the helper\'s confirmed reply', async () => {
  const { helper, shield } = setup();
  await exposeRaw(shield, helper);
  assert.ok(shield.lockActive, 'precondition: locked');
  const ok = await shield._onMenu({ item: 'clearNow' });
  assert.equal(ok, true);
  assert.equal(helper.clipboard, '', 'clipboard cleared now');
  assert.equal(shield.lockActive, false, 'the lock retired on the confirmed reply');
});

test('clearNow: a CONFIRMED clear failure keeps the lock armed and says so loudly', async () => {
  const { helper, shield, logger } = setup({ helperOptions: { failClear: true } });
  await exposeRaw(shield, helper);
  const ok = await shield._onMenu({ item: 'clearNow' });
  assert.equal(ok, false);
  assert.equal(shield.lockActive, true, 'the paste lock is NOT retired on a failed clear');
  const t = helper.toasts.filter((x) => /FAILED/.test(x.body))[0];
  assert.ok(t, 'the failure is named loudly');
  assert.equal(t.level, 'error');
  assert.ok(logger.events.some(([n]) => n === 'security:shield-clear-failed'), 'logged');
});

test('clearNow: a stale reply means the user\'s newer copy already displaced the raw value', async () => {
  const { helper, shield } = setup();
  await exposeRaw(shield, helper);
  helper.copy('the user copied something newer meanwhile'); // raw value already displaced
  await helper.settle();
  const ok = await shield._onMenu({ item: 'clearNow' });
  assert.equal(ok, true);
  assert.equal(helper.clipboard, 'the user copied something newer meanwhile', 'never clobbered');
  assert.equal(shield.lockActive, false, 'the lock retires: nothing raw is exposed');
  assert.ok(helper.toasts.some((t) => /already replaced/.test(t.body)), 'the honest outcome is named');
});

test('clearNow: no reply at all (helper not answering) retires a lock that no longer protects anything', async () => {
  const { helper, shield, logger } = setup({ Helper: FakeHelper });
  await exposeRaw(shield, helper);
  // The base double now mirrors helper.ps1's reply contract (every clear gets an answer),
  // so the no-reply scenario mutes the helper HERE: swallow 'clear' commands entirely.
  const realSend = helper.send.bind(helper);
  helper.send = (cmd) => { if (cmd.c === 'clear') helper.sent.push(cmd); else realSend(cmd); };
  // The helper's reply timer is unref'd: hold the event loop while the 1.5 s reply
  // window elapses, or the pending promise strands the test.
  const keepAlive = setTimeout(() => {}, 2500);
  let ok;
  try {
    ok = await shield._onMenu({ item: 'clearNow' });
  } finally {
    clearTimeout(keepAlive);
  }
  assert.equal(ok, false, 'the clear was never verified');
  assert.equal(shield.lockActive, false, 'a dead helper\'s lock protects nothing - it retires');
  assert.ok(logger.events.some(([n]) => n === 'security:shield-clear-unverified'), 'the unverified outcome is logged');
});
}

// ---- shieldCommandQueue.test.js ----
{
/** Audit fix 2026-11-20 (finding 5): the Shield command channel was ONE slot that every
 *  issuer overwrote — a page-scope confirm or a direct admin command could clobber a
 *  pending arm or a pending quit. Commands now queue (FIFO, bounded); the Shield polls the
 *  head, and each command is consumed by ITS ack. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir, startTestService, adminFetch, scopeFetch } = require('../helpers/servers');

async function shieldPoll(svc) {
  const res = await scopeFetch(svc, 'shield', 'GET', '/admin/shield/command');
  return res.json();
}

async function shieldAck(svc, id, armed = true) {
  const res = await scopeFetch(svc, 'shield', 'POST', '/admin/shield/command/ack', { body: JSON.stringify({ id, armed }) });
  assert.equal(res.status, 200);
}

test('commands queue instead of overwriting: two issuers both survive', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  const first = await adminFetch(svc, 'POST', '/admin/shield/command', { body: JSON.stringify({ action: 'disarm' }) });
  const firstBody = await first.json();
  const second = await adminFetch(svc, 'POST', '/admin/shield/command', { body: JSON.stringify({ action: 'arm' }) });
  const secondBody = await second.json();

  const head = await shieldPoll(svc);
  assert.equal(head.command.id, firstBody.id, 'the FIRST command still pends (no clobber)');
  assert.equal(head.command.action, 'disarm');
  assert.equal(head.pendingCommands, 2, 'both commands are queued');

  await shieldAck(svc, firstBody.id);
  const next = await shieldPoll(svc);
  assert.equal(next.command.id, secondBody.id, 'the second command surfaces after the first ack');
  assert.equal(next.command.action, 'arm');
});

test('a page-scope confirm rides BEHIND a pending arm instead of replacing it', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  const arm = await adminFetch(svc, 'POST', '/admin/shield/command', { body: JSON.stringify({ action: 'arm' }) });
  const armBody = await arm.json();
  const ask = await fetch(`${svc.baseUrl}/admin/reveal/mode`, {
    method: 'POST',
    headers: { authorization: `Bearer ${svc.pageToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ mode: 'tray' }),
  });
  assert.equal(ask.status, 202, 'the confirm requests a dialog');

  const head = await shieldPoll(svc);
  assert.equal(head.command.action, 'arm', 'the arm command still leads the queue');
  assert.equal(head.command.id, armBody.id, 'the arm was not clobbered by the confirm issuer');
  assert.equal(head.pendingCommands, 2, 'the confirm command queued behind it');

  await shieldAck(svc, armBody.id);
  const confirmHead = await shieldPoll(svc);
  assert.equal(confirmHead.command.action, 'action-confirm', 'the confirm surfaced next');
  assert.ok(confirmHead.command.reqId, 'the confirm carries its reqId');
  // The confirm ack consumes exactly the confirm command, not the whole queue.
  const ackRes = await fetch(`${svc.baseUrl}/admin/confirm/ack`, {
    method: 'POST',
    headers: { authorization: `Bearer ${svc.shieldToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ granted: false, reqId: confirmHead.command.reqId }),
  });
  assert.equal(ackRes.status, 200);
  const after = await shieldPoll(svc);
  assert.equal(after.command, null, 'only the confirm was consumed; the queue drained');
});

test('the pending queue survives a service restart (arm/disarm commands restore)', async (t) => {
  const stateDir = makeTempDir('cloak-queue-');
  const first = await startTestService({ dataDir: stateDir });
  const arm = await adminFetch(first, 'POST', '/admin/shield/command', { body: JSON.stringify({ action: 'disarm' }) });
  const armBody = await arm.json();
  await first.close();

  const second = await startTestService({ dataDir: stateDir });
  t.after(() => second.close());
  const head = await shieldPoll(second);
  assert.ok(head.command, 'a pending command was persisted');
  assert.equal(head.command.id, armBody.id, 'the same command id restored');
  assert.equal(head.command.action, 'disarm');
});

test('the one-UAC update lane is open at the API again (owner 2026-12-12: install from the tray)', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  const deniedShield = await scopeFetch(svc, 'shield', 'POST', '/admin/shield/update', { body: '{}' });
  assert.equal(deniedShield.status, 403, 'the Shield does not request its own update');
  const deniedMcp = await scopeFetch(svc, 'mcp', 'POST', '/admin/shield/update', { body: '{}' });
  assert.equal(deniedMcp.status, 403);
  const deniedAnon = await fetch(`${svc.baseUrl}/admin/shield/update`, { method: 'POST' });
  assert.equal(deniedAnon.status, 401);

  const page = await scopeFetch(svc, 'page', 'POST', '/admin/shield/update', { body: '{}' });
  assert.equal(page.status, 409, 'a page with no Shield heartbeat is refused, not queued into silence');
  const refused = await page.json();
  assert.equal(refused.error, 'shield_not_connected');
  assert.match(refused.hint, /tray/i, 'the refusal names the lane that works without a token');

  await shieldPoll(svc); // the live Shield heartbeat: one authenticated poll
  const queuedPage = await scopeFetch(svc, 'page', 'POST', '/admin/shield/update', { body: '{}' });
  assert.equal(queuedPage.status, 200, 'the page may only queue the request');
  const queued = await queuedPage.json();
  assert.ok(queued.id, 'the queued command id comes back');
  const head = await shieldPoll(svc);
  assert.equal(head.command.action, 'update', 'the Shield is asked to run the one-UAC installer');
  assert.equal(head.command.id, queued.id);
});

test('the persisted queue file is removed when every command is acked', async (t) => {
  const dataDir = makeTempDir('cloak-queue-file-');
  const svc = await startTestService({ dataDir });
  t.after(() => svc.close());
  const cmd = await adminFetch(svc, 'POST', '/admin/shield/command', { body: JSON.stringify({ action: 'arm' }) });
  const cmdBody = await cmd.json();
  const cmdPath = path.join(dataDir, 'shield-cmd.json');
  assert.ok(fs.existsSync(cmdPath), 'the pending command is persisted');
  await shieldAck(svc, cmdBody.id);
  assert.ok(!fs.existsSync(cmdPath), 'the file goes away once the queue drains');
});

// Owner, 2026-11-29: the dashboard's update button queued a command, and the click that
// installed it restarted the service in the same second, so the request had to survive the
// restart. restored the one-UAC lane: the queued update is replayed.
test('a queued update request survives the service restart it causes', async () => {
  const dir = makeTempDir();
  const first = await startTestService({ dataDir: dir });
  await shieldPoll(first); // a live Shield heartbeat before the request
  const queued = await adminFetch(first, 'POST', '/admin/shield/update', { body: '{}' });
  assert.equal(queued.status, 200, 'the page request is queued');
  const id = (await queued.json()).id;
  await first.close();

  const second = await startTestService({ dataDir: dir });
  try {
    const head = await shieldPoll(second);
    assert.equal(head.command.action, 'update', 'the update request is replayed after restart');
    assert.equal(head.command.id, id);
  } finally {
    await second.close();
  }
});
}

// ---- shieldMintRateLimit.test.js ----
{
/**
 * P2 audit (junk tokens mint permanent vault credentials): every >=40-char mixed-class
 * token a polled app copied minted a permanent credential, unbounded. Identical values
 * already dedupe in the vault; DISTINCT mints are now capped per rolling minute and
 * tripping the cap fails closed (the copy is blocked, the trip is logged quietly).
 */

const test = require('node:test');
const assert = require('node:assert');
const { makeTempDir } = require('../helpers/servers');
const { FakeHelper } = require('../helpers/fakeHelper');
const { Shield, BLOCK_NOTICE } = require('../../src/shield/shield');
const { ShieldVault } = require('../../src/shield/vault');
const S = require('../fixtures/secrets');

function setup({ options = {} } = {}) {
  const dataDir = makeTempDir('cloak-shield-mint-');
  const helper = new FakeHelper();
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const logger = { events: [], event(n, f) { this.events.push([n, f]); }, security(n, f) { this.events.push(['security:' + n, f]); } };
  const shield = new Shield({ helper, vault, logger, options: { brokerPort: 0, commandPoll: false, ...options }, dataDir });
  shield.start();
  return { dataDir, helper, vault, shield, logger };
}

test('mint rate limit: distinct junk tokens beyond the budget fail closed, quietly logged', async () => {
  const { helper, vault, shield, logger } = setup({ options: { maxMintsPerMin: 2 } });
  helper.copy(S.SYNTH_OPENAI);
  await helper.settle();
  helper.copy(S.SYNTH_ANTHROPIC);
  await helper.settle();
  assert.ok(vault.registry.list().length === 2, 'two distinct mints went through');
  helper.copy(S.SYNTH_GITHUB); // the 3rd distinct mint inside the minute: refused
  await helper.settle();
  assert.equal(helper.clipboard, BLOCK_NOTICE, 'the over-budget copy is blocked, not left raw');
  assert.ok(!helper.clipboard.includes(S.SYNTH_GITHUB));
  assert.ok(logger.events.some(([n]) => n === 'security:shield-mint-rate-limited'),
    'the trip is logged (quietly - no balloon storm)');
  assert.ok(!helper.toasts.some((t) => /rate/.test(t.title)), 'no extra balloon about the limiter itself');
  void shield;
});

test('mint rate limit: an identical re-copy mints nothing and is NOT blocked (vault dedupe)', async () => {
  const { helper, vault } = setup({ options: { maxMintsPerMin: 1 } });
  helper.copy(S.SYNTH_OPENAI);
  await helper.settle();
  const first = helper.clipboard;
  helper.copy(S.SYNTH_OPENAI); // same value: the vault already holds it, no new mint
  await helper.settle();
  assert.equal(vault.registry.list().length, 1, 'no vault growth');
  assert.notEqual(helper.clipboard, BLOCK_NOTICE, 'a deduped re-copy is not a mint');
  assert.equal(helper.clipboard, first, 'same value, same reference');
});

test('mint rate limit: the default budget is 10 per minute', async () => {
  const { shield } = setup({});
  assert.equal(shield.maxMintsPerMin, 10);
});
}

// ---- shieldPipeTransport.test.js ----
{
/** Increment A: the Shield's calls
 *  ride the secret pipe. The service boots the DACL-tightened pipe parallel to TCP; the
 *  command poll reports it; a shield-token client authenticates over the pipe and its
 *  calls run through the SAME handlers TCP uses (the virtual-request shim). The /proxy
 *  and /llm lanes are refused on the pipe by policy — they stay TCP for app configs.
 */

const test = require('node:test');
const assert = require('node:assert');
const net = require('node:net');
const { startTestService } = require('../helpers/servers');

function pipeCall(full, token, msg) {
  // The pipe protocol (pipeLane.js): hello {token} → {ready}|{error} → {method,url,body}
  // → {id, result:{status, body}} | {error}
  return new Promise((resolve, reject) => {
    const sock = net.connect(full);
    let buf = '';
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('pipe-call-timeout')); }, 10000);
    const send = (o) => sock.write(JSON.stringify(o) + '\n');
    sock.on('connect', () => send({ hello: { token, pid: process.pid, port: 55555 } }));
    sock.on('data', (d) => {
      buf += String(d);
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        if (!line.trim()) continue;
        const parsed = JSON.parse(line);
        if (parsed.ready !== undefined) { send(msg); continue; }
        if (parsed.error && parsed.id === undefined) { clearTimeout(timer); sock.end(); resolve({ error: parsed.error }); return; }
        if (parsed.result) { clearTimeout(timer); sock.end(); resolve(parsed.result); return; }
        if (parsed.error) { clearTimeout(timer); sock.end(); resolve(parsed); return; }
      }
    });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

test('the Shield calls ride the secret pipe through the real dispatch', async (t) => {
  const sid = require('node:child_process').execSync(
    'powershell -NoProfile -Command "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"',
    { encoding: 'utf8' }).trim();
  // security-v2: grant minting is kernel-verified — the mint must arrive from the process
  // that owns the broker listener on 8788. The TEST PROCESS plays the Shield role, so the
  // injected TCP table names it as both the caller and the port-8788 listener.
  const fs = require('node:fs');
  const path = require('node:path');
  const { makeTempDir } = require('../helpers/servers');
  const stateDir = makeTempDir('cloak-pipe-state-');
  fs.writeFileSync(path.join(stateDir, 'shield.pid'), String(process.pid));
  const svc = await startTestService({
    pipeLane: 'on', pipeOwnerSid: sid, dataDir: stateDir, shieldPidPath: path.join(stateDir, 'shield.pid'),
    identityNetstat: (ra, rp, la, lp) =>
      `  TCP    ${ra}:${rp}         ${la}:${lp}        ESTABLISHED     ${process.pid}\r\n` +
      `  TCP    127.0.0.1:8788     0.0.0.0:0              LISTENING       ${process.pid}\r\n`,
    identityProcessRole: (asked) => (asked === process.pid
      ? { image: process.execPath, cmdline: `"${require('node:path').join(__dirname, '..', '..', 'bin', 'cloak.js')}" shield` }
      : null),
  });
  t.after(() => svc.close());

  // TCP bootstrap: the command poll reports the secret pipe to the Shield
  const { scopeFetch } = require('../helpers/servers');
  // The lane boots asynchronously (listen -> PS tighten -> publish): poll until it reports.
  let poll = null;
  for (let i = 0; i < 20 && !(poll && poll.pipe); i++) {
    poll = await (await scopeFetch(svc, 'shield', 'GET', '/admin/shield/command')).json();
    if (!(poll && poll.pipe)) await new Promise((r) => setTimeout(r, 1000));
  }
  assert.ok(poll && poll.pipe && poll.pipe.includes('cloak-secret'), 'the poll reports the secret pipe');

  // A shield-token swap executes over the pipe through the real dispatch
  const swapped = await pipeCall(poll.pipe, svc.shieldToken, {
    id: 1, method: 'POST', url: '/admin/swap',
    body: JSON.stringify({ value: 'sk-pipe-transport-value-0123456789abcdef' }),
  });
  assert.equal(swapped.status, 200, `the swap ran over the pipe (got ${swapped.status}: ${JSON.stringify(swapped.body)})`);
  assert.ok(swapped.body.reference, 'the swap returned a reference');

  // The credential metadata list works over the pipe too
  const list = await pipeCall(poll.pipe, svc.shieldToken, { id: 2, method: 'GET', url: '/admin/credentials' });
  assert.equal(list.status, 200);
  assert.ok((list.body.credentials || []).some(c => c.reference === swapped.body.reference), 'the swapped key is listed');

  // Protection core step 4 (2026-11-14, hardened 2026-11-18): a pipe arrival alone is NOT
  // a human approval. A same-user process with the shield token must be refused unless it
  // also has a one-time grant issued after the broker's dialog.
  const credId = (list.body.credentials || []).find((c) => c.reference === swapped.body.reference).id;
  const noGrant = await pipeCall(poll.pipe, svc.shieldToken, {
    id: 5, method: 'POST', url: `/admin/credentials/${credId}/reveal`, body: '{}',
  });
  assert.equal(noGrant.status, 403, 'a pipe reveal with no human grant is refused');
  assert.equal(noGrant.body.error, 'reveal_needs_broker');

  // security-v2 (2026-11-19): the pipe mint path is RETIRED — a stolen shield token over
  // the pipe could self-mint grants (the pipe DACL admits the whole owner user). Minting
  // is kernel-verified on TCP: the caller's PID must be the one shield.pid names.
  const pipeMint = await pipeCall(poll.pipe, svc.shieldToken, {
    id: 6, method: 'POST', url: '/admin/reveal/grant',
    body: JSON.stringify({ grant: 'a1b2c3d4e5f60718293a4b5c6d7e8f90', credId }),
  });
  assert.equal(pipeMint.status, 403, 'the retired pipe mint is refused');
  assert.equal(pipeMint.body.error, 'mint_requires_verified_process');

  // The TCP mint from the shield process succeeds AFTER its keyboard-verified dialog
  // is reported. Without that report the same call is refused (asserted below).
  const { scopeFetch: scopeFetch2 } = require('../helpers/servers');
  const grant = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
  const noDialog = await scopeFetch2(svc, 'shield', 'POST', '/admin/reveal/grant', {
    body: JSON.stringify({ grant, credId }),
  });
  assert.equal(noDialog.status, 403, 'no dialog report, no attestation');
  assert.equal((await noDialog.json()).error, 'mint_requires_dialog');
  const ch = await scopeFetch2(svc, 'shield', 'POST', '/admin/reveal/dialog/challenge', {
    body: JSON.stringify({ credId }),
  });
  const { challenge } = await ch.json();
  const ack = await scopeFetch2(svc, 'shield', 'POST', '/admin/reveal/dialog/ack', {
    body: JSON.stringify({ credId, granted: true, proof: challenge }),
  });
  assert.equal(ack.status, 200, 'the Shield reported its completed card');
  const issued = await scopeFetch2(svc, 'shield', 'POST', '/admin/reveal/grant', {
    body: JSON.stringify({ grant, credId }),
  });
  assert.equal(issued.status, 200, `the kernel-verified mint is registered (got ${issued.status}: ${JSON.stringify(await issued.json().catch(() => {}))})`);

  // Audit fix 2026-11-20 (finding 1): the pid FILE is no longer a trust anchor for the mint.
  // The caller here IS a kernel-verified Shield peer (it holds the live secret-pipe session
  // and is the service's own process in this harness), so the mint passes whatever
  // shield.pid says — the file-owner-writable forge is closed. A mint from a process that
  // is NOT a verified peer is refused and struck (see identityEnforce.test.js).
  fs.writeFileSync(path.join(stateDir, 'shield.pid'), '999999');
  const ch2 = await scopeFetch2(svc, 'shield', 'POST', '/admin/reveal/dialog/challenge', {
    body: JSON.stringify({ credId }),
  });
  const { challenge: challenge2 } = await ch2.json();
  await scopeFetch2(svc, 'shield', 'POST', '/admin/reveal/dialog/ack', {
    body: JSON.stringify({ credId, granted: true, proof: challenge2 }),
  });
  const stillOk = await scopeFetch2(svc, 'shield', 'POST', '/admin/reveal/grant', {
    body: JSON.stringify({ grant: 'ffff112233445566778899aabbccddeeff'.slice(0, 32), credId }),
  });
  assert.equal(stillOk.status, 200, `the mint no longer trusts the pid file (got ${stillOk.status}: ${JSON.stringify(await stillOk.json().catch(() => ({})))})`);
  fs.writeFileSync(path.join(stateDir, 'shield.pid'), String(process.pid));

  const reveal = await pipeCall(poll.pipe, svc.shieldToken, {
    id: 7, method: 'POST', url: `/admin/credentials/${credId}/reveal`, body: JSON.stringify({ grant }),
  });
  assert.equal(reveal.status, 200, `the broker's granted pipe reveal succeeds (got ${reveal.status}: ${JSON.stringify(reveal.body)})`);
  assert.equal(reveal.body.value, 'sk-pipe-transport-value-0123456789abcdef');
  const replay = await pipeCall(poll.pipe, svc.shieldToken, {
    id: 8, method: 'POST', url: `/admin/credentials/${credId}/reveal`, body: JSON.stringify({ grant }),
  });
  assert.equal(replay.status, 403, 'a grant is one-time — replay is refused');

  // Policy: /proxy is TCP-only for app configs — the pipe refuses it
  const refused = await pipeCall(poll.pipe, svc.shieldToken, {
    id: 3, method: 'POST', url: '/proxy/v1/chat/completions', body: JSON.stringify({}),
  });
  assert.equal(refused.status, 404, 'the /proxy lane is refused on the pipe');
  assert.equal(refused.body.error, 'pipe-lane-admin-only');

  // A wrong token is refused at the handshake — nothing dispatches
  const bad = await pipeCall(poll.pipe, 'not-the-shield-token', { id: 4, method: 'GET', url: '/admin/credentials' });
  assert.equal(bad.error, 'unauthorized', 'a wrong-token client never authenticates');
});

test('the VaultClient pipe transport connects for real (the broker reveal path)', async (t) => {
  // Regression (reveal-chain fix, 2026-11-14): the client built its pipe target with
  // miscounted escapes and an escaped dollar — it dialled the literal string
  // `\.pipe${this.pipeName}` and every call died with ENOENT. The test above never caught
  // it because pipeCall connects to the reported name directly. This one drives the
  // CLIENT transport the broker actually uses.
  const sid = require('node:child_process').execSync(
    'powershell -NoProfile -Command "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"',
    { encoding: 'utf8' }).trim();
  // security-v2: the client's mint rides TCP (viaTcp) and the service kernel-verifies the
  // caller against the port-8788 listener — THIS test process, the Shield stand-in.
  const fs = require('node:fs');
  const path = require('node:path');
  const { makeTempDir } = require('../helpers/servers');
  const stateDir = makeTempDir('cloak-pipe-state-');
  fs.writeFileSync(path.join(stateDir, 'shield.pid'), String(process.pid));
  const svc = await startTestService({
    pipeLane: 'on', pipeOwnerSid: sid, dataDir: stateDir, shieldPidPath: path.join(stateDir, 'shield.pid'),
    identityNetstat: (ra, rp, la, lp) =>
      `  TCP    ${ra}:${rp}         ${la}:${lp}        ESTABLISHED     ${process.pid}\r\n` +
      `  TCP    127.0.0.1:8788     0.0.0.0:0              LISTENING       ${process.pid}\r\n`,
    identityProcessRole: (asked) => (asked === process.pid
      ? { image: process.execPath, cmdline: `"${require('node:path').join(__dirname, '..', '..', 'bin', 'cloak.js')}" shield` }
      : null),
  });
  const { VaultClient } = require('../../src/cloak-core/vaultClient');
  const client = new VaultClient({ serviceUrl: svc.baseUrl, token: svc.shieldToken, kind: 'shield' });
  // The client keeps its pipe socket OPEN between calls — end it before the service
  // closes, or the test process never drains.
  t.after(() => { try { client._closePipe(); } catch {} return svc.close(); });
  const { scopeFetch, adminCreate } = require('../helpers/servers');
  let poll = null;
  for (let i = 0; i < 20 && !(poll && poll.pipe); i++) {
    poll = await (await scopeFetch(svc, 'shield', 'GET', '/admin/shield/command')).json();
    if (!(poll && poll.pipe)) await new Promise((r) => setTimeout(r, 1000));
  }
  assert.ok(poll && poll.pipe, 'the pipe lane is up');

  client.setPipe(poll.pipe);

  const list = await client.request('GET', '/admin/credentials');
  assert.ok(Array.isArray(list.credentials), 'the metadata list rode the pipe');

  const cred = await adminCreate(svc, 'sk-vaultclient-pipe-reveal-0123456789ab');
  const grant = 'bb112233445566778899aabbccddeeff';
  // Item 2: the mint rides TCP AFTER the Shield's dialog report; the key still
  // crosses the pipe only.
  const ch = await client.request('POST', '/admin/reveal/dialog/challenge', { credId: cred.id }, { viaTcp: true });
  await client.request('POST', '/admin/reveal/dialog/ack', { credId: cred.id, granted: true, proof: ch.challenge }, { viaTcp: true });
  await client.request('POST', '/admin/reveal/grant', { grant, credId: cred.id }, { viaTcp: true });
  const revealed = await client.request('POST', `/admin/credentials/${cred.id}/reveal`, { grant });
  assert.equal(revealed.value, 'sk-vaultclient-pipe-reveal-0123456789ab',
    'the broker\'s actual transport delivers the reveal');

  // A missing record is gated like a real key, so a grantless pipe reveal is refused before
  // the service reveals whether the id exists. The error still travels the vault-api convention.
  const refused = await client.request('POST', '/admin/credentials/cred_000000000000000000000000/reveal', {}).then(
    () => null, (e) => e);
  assert.ok(refused instanceof Error, 'a grantless reveal rejects');
  assert.match(refused.message, /^vault-api-403:/, `honest status (got ${refused.message})`);
});
}

// ---- shieldToastDebounce.test.js ----
{
/**
 * P2 audit (toast spam): the swapped / too-large / blocked balloons had no debounce
 * (contrast _onUnreadable's 30 s guard in the same file) — a clipboard-polling app
 * produced one balloon per copy. Identical balloons (title+body) now collapse inside
 * one window; genuinely different events still inform.
 */

const test = require('node:test');
const assert = require('node:assert');
const { makeTempDir } = require('../helpers/servers');
const { FakeHelper } = require('../helpers/fakeHelper');
const { Shield } = require('../../src/shield/shield');
const { ShieldVault } = require('../../src/shield/vault');
const S = require('../fixtures/secrets');

function setup({ options = {} } = {}) {
  const dataDir = makeTempDir('cloak-shield-toast-');
  const helper = new FakeHelper();
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const logger = { events: [], event(n, f) { this.events.push([n, f]); }, security(n, f) { this.events.push(['security:' + n, f]); } };
  const shield = new Shield({ helper, vault, logger, options: { brokerPort: 0, commandPoll: false, ...options }, dataDir });
  shield.start();
  return { dataDir, helper, vault, shield, logger };
}

const swappedToasts = (helper) => helper.toasts.filter((t) => /Swapped/.test(t.body));
const tooLargeToasts = (helper) => helper.toasts.filter((t) => /too large to scan/.test(t.body));

test('toast debounce: a polling app copying keys repeatedly gets ONE balloon per window', async () => {
  const { helper } = setup();
  helper.copy(S.SYNTH_OPENAI);
  await helper.settle();
  helper.copy(S.SYNTH_OPENAI);
  await helper.settle();
  helper.copy(S.SYNTH_ANTHROPIC); // even a DIFFERENT key within the window stays quiet
  await helper.settle();
  assert.equal(swappedToasts(helper).length, 1, 'the swapped balloon debounces per kind, like _onUnreadable');
});

test('toast debounce: the first balloon of a kind always informs', async () => {
  const { helper } = setup();
  helper.copy(S.SYNTH_OPENAI);
  await helper.settle();
  assert.equal(swappedToasts(helper).length, 1, 'a healthy swap still announces itself');
});

test('toast debounce: the same kind informs again after the window passes', async () => {
  let now = 1_000_000;
  const { helper } = setup({ options: { now: () => now, undoTtlMs: 600_000 } });
  helper.copy(S.SYNTH_OPENAI);
  await helper.settle();
  helper.copy(S.SYNTH_OPENAI);
  await helper.settle();
  assert.equal(swappedToasts(helper).length, 1);
  now += 31_000; // past the 30 s debounce window
  helper.copy(S.SYNTH_OPENAI);
  await helper.settle();
  assert.equal(swappedToasts(helper).length, 2, 'after the window the kind informs again');
});

test('toast debounce: repeated too-large copies collapse to one balloon', async () => {
  const { helper } = setup();
  helper.copy('x'.repeat(5 * 1024 * 1024), { big: true });
  await helper.settle();
  helper.copy('y'.repeat(5 * 1024 * 1024), { big: true });
  await helper.settle();
  assert.equal(tooLargeToasts(helper).length, 1, 'the too-large balloon debounces per kind');
});
}

// ---- shieldUndoSeq.test.js ----
{
/**
 * P2 audit (phantom undo clobbers the user's clipboard): on a stale swap reply the undo
 * slot stayed armed, and undoLast wrote the raw text with NO ifSeq — a phantom restore
 * overwrote whatever the user had copied since. The stale reply now disarms the slot,
 * and the undo write carries the swap's verified seq.
 */

const test = require('node:test');
const assert = require('node:assert');
const { makeTempDir } = require('../helpers/servers');
const { FakeHelper } = require('../helpers/fakeHelper');
const { Shield } = require('../../src/shield/shield');
const { ShieldVault } = require('../../src/shield/vault');
const S = require('../fixtures/secrets');

const KEY = S.SYNTH_STRIPE;

function setup({ options = {} } = {}) {
  const dataDir = makeTempDir('cloak-shield-undo-');
  const helper = new FakeHelper();
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const logger = { events: [], event(n, f) { this.events.push([n, f]); }, security(n, f) { this.events.push(['security:' + n, f]); } };
  const shield = new Shield({ helper, vault, logger, options: { brokerPort: 0, commandPoll: false, ...options }, dataDir });
  shield.start();
  return { dataDir, helper, vault, shield, logger };
}

test('undo seq: a stale swap reply disarms the undo slot (no phantom restore)', async () => {
  const { helper, shield } = setup();
  helper.copy(KEY);
  helper.copy('something the user copied right after'); // lands before the swap's write
  await helper.settle();
  const ok = await shield.undoLast();
  assert.equal(ok, false, 'there is nothing to undo: the swap never landed');
  assert.equal(helper.clipboard, 'something the user copied right after',
    'the user\'s newer copy was never clobbered by a phantom restore');
});

test('undo seq: a normal undo still restores (the verified seq matches, no false stale)', async () => {
  const { helper, shield } = setup();
  helper.copy(KEY);
  await helper.settle();
  const ok = await shield.undoLast();
  assert.equal(ok, true, 'the healthy path is unchanged');
  assert.equal(helper.clipboard, KEY, 'the raw text is restored');
  assert.ok(shield.lockActive, 'the exposure lock still arms');
});

test('undo seq: a newer user copy between swap and undo is refused, not clobbered', async () => {
  const { helper, shield } = setup();
  helper.copy(KEY);
  await helper.settle();
  helper.copy('the user\'s newer text');
  await helper.settle();
  const ok = await shield.undoLast();
  assert.equal(ok, false, 'the undo write is conditional on the swap\'s seq');
  assert.equal(helper.clipboard, 'the user\'s newer text', 'the newer copy survives');
});

test('undo seq: a healthy swap records its verified seq for the conditional undo', async () => {
  const { helper, shield } = setup();
  helper.copy(KEY);
  await helper.settle();
  assert.ok(shield.undo, 'the undo slot is armed');
  assert.equal(shield.undo.seq, helper.seq, 'the slot carries the clipboard seq after the swap landed');
});
}

// ---- shieldUpdateMenu.test.js ----
{
/**
 * Tray "Cloak update" (owner ask 2026-11-20): the item appears in the menu frame with the live
 * status, and the click runs the one-UAC updater ONCE. A double click, an unknown status, or a
 * failed updater never claims success. No service route or page token is involved.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir } = require('../helpers/servers');
const { FakeHelper } = require('../helpers/fakeHelper');
const { Shield } = require('../../src/shield/shield');
const { ShieldVault } = require('../../src/shield/vault');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function setup({ staged = false, known = true, launcher } = {}) {
  const dataDir = makeTempDir('cloak-upd-');
  const helper = new FakeHelper();
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const logger = { events: [], event(n, f) { this.events.push([n, f]); }, security(n, f) { this.events.push(['security:' + n, f]); } };
  const calls = [];
  const shield = new Shield({
    helper, vault, logger, dataDir,
    options: {
      brokerPort: 0, commandPoll: false,
      updateProbe: () => ({ staged, known, repo: 'a', deployed: 'b', version: '0.1.0' }),
      updateLauncher: (root) => { calls.push(root); return launcher ? launcher() : Promise.resolve({ ok: true, code: 0 }); },
    },
  });
  return { helper, shield, logger, calls };
}

function menu(helper) {
  return helper.sent.filter((c) => c.c === 'menu').at(-1);
}

test('update item carries status; up-to-date click does not launch', async () => {
  const { helper, shield, calls } = setup({ staged: false, known: true });
  shield.start();
  assert.equal(menu(helper).updateStaged, false);
  assert.equal(menu(helper).updateKnown, true);

  const ok = await shield._onMenu({ item: 'update' });
  assert.equal(ok, false, 'no staged build -> no update');
  assert.equal(calls.length, 0, 'the updater is not launched');
  assert.ok(helper.toasts.some((t) => /already up to date/i.test(t.body)), 'the toast says up to date');
});

test('unknown status reports unavailable, not current', async () => {
  const { helper, shield, calls } = setup({ staged: false, known: false });
  shield.start();
  const ok = await shield._onMenu({ item: 'update' });
  assert.equal(ok, false);
  assert.equal(calls.length, 0);
  assert.ok(helper.toasts.some((t) => /could not read the build stamp/i.test(t.body)));
});

test('a staged build launches once, reports success, and refreshes the menu', async () => {
  let probeCalls = 0;
  const { helper, shield, logger, calls } = setup({ staged: true, launcher: () => Promise.resolve({ ok: true, code: 0 }) });
  // start() publishes once (probe 1) and _runServiceUpdate forces a fresh check (probe 2);
  // both must see the staged build. Only the post-success re-check (probe 3) sees "current".
  shield.updateProbe = () => { probeCalls++; return { staged: probeCalls <= 2, known: true, repo: 'a', deployed: 'b' }; };
  shield.start();
  assert.equal(menu(helper).updateStaged, true);

  const ok = await shield._onMenu({ item: 'update' });
  assert.equal(ok, true);
  assert.equal(calls.length, 1, 'exactly one launch');
  assert.ok(helper.toasts.some((t) => /Windows will ask permission once/i.test(t.body)), 'the Cloak update toast explains UAC');
  assert.ok(helper.toasts.some((t) => /passed its health check/i.test(t.body)), 'success is reported');
  assert.ok(logger.events.some((e) => e[0] === 'cloak-update-started'));
  assert.ok(logger.events.some((e) => e[0] === 'cloak-update-ok'));
  // After success the forced re-probe sees "current" -> the item flips to up to date.
  assert.equal(menu(helper).updateStaged, false);
});

test('a failed updater is reported honestly and the status line survives', async () => {
  const { helper, shield, logger } = setup({ staged: true, launcher: () => Promise.resolve({ ok: false, code: 1 }) });
  shield.start();
  const ok = await shield._onMenu({ item: 'update' });
  assert.equal(ok, false);
  assert.ok(helper.toasts.some((t) => /previous build is still running/i.test(t.body)));
  assert.ok(logger.events.some((e) => e[0] === 'security:cloak-update-failed'));
  assert.equal(menu(helper).updateVersion, '0.1.0', 'the version status line is still present');
});

test('double click while updating does not launch twice', async () => {
  let resolveUpdate;
  const gate = new Promise((r) => { resolveUpdate = r; });
  const { shield, calls } = setup({ staged: true, launcher: () => gate });
  shield.start();
  const first = shield._onMenu({ item: 'update' });
  const second = await shield._onMenu({ item: 'update' });
  assert.equal(second, false, 'the second click is refused');
  assert.equal(calls.length, 1, 'only the first click launched');
  resolveUpdate({ ok: true, code: 0 });
  await first;
});

test('the menu frame carries the deployed version for the inline tray label', () => {
  const { helper, shield } = setup({ staged: false });
  shield.start();
  assert.equal(menu(helper).updateVersion, '0.1.0', 'the tray can show the version without a second probe');
});

test('the command poll refreshes the tray line on change, not on every tick', async (t) => {
  const dataDir = makeTempDir('cloak-upd-poll-');
  const helper = new FakeHelper();
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const logger = { event() {}, security() {} };
  let staged = false;
  let fakeNow = 100000;
  const client = { request: async () => ({}) };
  const shield = new Shield({
    helper, vault, logger, dataDir,
    options: {
      now: () => fakeNow, brokerPort: 0, commandPollMs: 20, commandClient: client,
      updateProbe: () => ({ staged, known: true, repo: 'a', deployed: 'b', version: '0.1.0' }),
      updateLauncher: () => Promise.resolve({ ok: true }),
    },
  });
  t.after(() => shield.stop());
  shield.start();
  const before = helper.sent.filter((c) => c.c === 'menu').length;
  await sleep(100);
  assert.equal(helper.sent.filter((c) => c.c === 'menu').length, before, 'unchanged status does not republish');
  staged = true;
  fakeNow += 16000; // past the probe's 15 s TTL — the next poll sees the new state
  await sleep(100);
  assert.equal(menu(helper).updateStaged, true, 'the staged state reaches the tray with no shield toggle');
  assert.equal(menu(helper).updateVersion, '0.1.0');
});

test('a leftover update request is acked and replays into the one-UAC launcher', async () => {
  const dataDir = makeTempDir('cloak-upd-req-');
  const helper = new FakeHelper();
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const logger = { event() {}, security() {} };
  const calls = [];
  const acks = [];
  let served = false;
  const client = {
    request: async (method, p, body) => {
      if (method === 'GET') return { command: served ? null : { id: 'u1', action: 'update' } };
      if (p === '/admin/shield/command/ack') acks.push(body);
      served = true;
      return { ok: true };
    },
  };
  const shield = new Shield({
    helper, vault, logger, dataDir,
    options: {
      brokerPort: 0, commandPollMs: 20, commandClient: client,
      updateProbe: () => ({ staged: true, known: true, repo: 'a', deployed: 'b', version: '0.1.0' }),
      updateLauncher: () => { calls.push('launched'); return Promise.resolve({ ok: true }); },
    },
  });
  shield.start();
  await sleep(150);
  // The ack carries the tray PAUSE too: the service learns it from
  // the Shield and never commands it, so the page can show "ON · paused" honestly.
  assert.deepEqual(acks, [{ id: 'u1', armed: true, paused: false }], 'the Shield consumes the queued request');
  assert.deepEqual(calls, ['launched'], 'the queued request replays into the elevating launcher');
  await shield.stop();
});

test('the tray update line installs when staged and is status-only when up to date', () => {
  const ps = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'shield', 'helper.ps1'), 'utf8');
  assert.match(ps, /Str\(st, "updateVersion"\)/, 'the label reads the version from the menu frame');
  assert.match(ps, /"Cloak update " \+ sep \+ " " \+ updVer \+ " " \+ arrow \+ " install now"/);
  assert.match(ps, /"Cloak update - up to date " \+ sep \+ " " \+ updVer/);
  assert.match(ps, /new ToolStripMenuItem\(updText\) \{ Enabled = updateStaged \}/, 'only a staged build enables the line');
  assert.match(ps, /upd\.Click \+= \(s, e\) => Emit\("update", null\)/, 'the click emits the update command');
});

test('an installed update restarts the Shield itself: detached, windowless, same command line', async () => {
  // an update must not leave a dead tray behind. The Shield hands
  // over to a fresh copy of itself (no console window) after a successful install.
  const { startShield } = require('../../src/shield/run');
  const dataDir = makeTempDir('cloak-update-restart-');
  const spawned = [];
  const { shield, done } = await startShield({
    dataDir,
    quiet: true,
    helperFactory: () => new FakeHelper(),
    options: {
      brokerPort: 0,
      updateProbe: () => ({ staged: true, known: true, repo: 'aaaaaaaa', deployed: 'bbbbbbbb', version: '0.1.0' }),
      updateLauncher: async () => ({ ok: true, code: 0, output: 'UPDATE-OK' }),
      spawnRestart: (cmd, args, opts) => { spawned.push({ cmd, args, opts }); return { pid: 4242, unref() {} }; },
    },
  });

  assert.equal(await shield._runServiceUpdate(), true, 'the install succeeded');
  assert.equal(spawned.length, 1, 'the Shield restarts itself exactly once');
  assert.equal(spawned[0].cmd, process.execPath, 'it re-runs the same node binary');
  assert.deepEqual(spawned[0].args, process.argv.slice(1), 'with the same script and arguments');
  assert.equal(spawned[0].opts.detached, true, 'detached: it outlives this process');
  assert.equal(spawned[0].opts.windowsHide, true, 'and it never flashes a console window');
  assert.equal(spawned[0].opts.stdio, 'ignore', 'no pipes to a dying parent');
  assert.equal(await done, 0, 'the old process hands over and exits cleanly');

  // Idempotent: a second click while the handover is in flight cannot spawn a second Shield.
  assert.equal(await shield._runServiceUpdate(), false, 'one restart per process');
  assert.equal(spawned.length, 1);
});
}

// ---- shieldUpdateNoSpawn.test.js ----
{
// Cleanse test work (2026-11-27): the invariant "a page-facing request queues data,
// never starts a process" used to be asserted by slicing server.js source text out of
// the file and regex-matching it — brittle on any route edit, pinned implementation,
// not behavior. This asserts the BEHAVIOR instead: every child-process entry point is
// counted (delegating to the real one so boot behaves normally), the counters are
// zeroed, then the page scope POSTs /admin/shield/update and must start ZERO processes
// of its own while the command lands in the queue file.
//
// Scope note (measured 2026-11-27): the security-v2 CONNECTION GATE
// (src/service/identity.js gateConnection, wired at server.js server.on('connection'))
// resolves the kernel identity of every NEW TCP connection and spawns netstat/powershell
// probes to do it — pre-existing, deliberate ("cut the thief before they reach the
// http"), async, and amortized by keep-alive. Those probes are NOT the route starting
// processes and are excluded from the invariant below by shape: nothing spawned may be
// the update/elevation path (schtasks / -UpdateService / the launcher). Removing the
// gate's spawns is a behavior change to a security mechanism and is deferred.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const cp = require('node:child_process');

const counts = { spawn: 0, spawnSync: 0, exec: 0, execFile: 0, execFileSync: 0 };
const spawnCmds = [];
for (const name of Object.keys(counts)) {
  const real = cp[name].bind(cp);
  cp[name] = (...args) => {
    counts[name] += 1;
    spawnCmds.push(`${name} ${String(args[0])} ${String(args[1] || '')}`);
    return real(...args);
  };
}

// After the patch: requiring helpers loads the service module with the counters in place.
const { makeTempDir, startTestService, scopeFetch } = require('../helpers/servers');

test('shield update from the page scope starts zero processes and queues the command', async (t) => {
  const dataDir = makeTempDir('cloak-queue-nospawn-');
  const svc = await startTestService({ dataDir });
  t.after(() => svc.close());
  // the live Shield heartbeat; the poll is outside the route under test.
  await fetch(`${svc.baseUrl}/admin/shield/command`, { headers: { authorization: `Bearer ${svc.shieldToken}` } });
  for (const name of Object.keys(counts)) counts[name] = 0; // the route's own budget starts here
  spawnCmds.length = 0;

  const res = await scopeFetch(svc, 'page', 'POST', '/admin/shield/update', { body: '{}' });
  assert.equal(res.status, 200, 'the page request is accepted');

  assert.equal(counts.spawn, 0, 'the route must not spawn anything');
  assert.equal(counts.spawnSync, 0, 'the route must not spawnSync anything (the update launcher is schtasks via spawnSync)');
  const updateShaped = spawnCmds.filter((s) => /schtasks|-UpdateService|\.vbs|CloakShield|shield-launch/i.test(s));
  assert.deepEqual(updateShaped, [], 'the route must never start the update/elevation path itself');

  const cmdPath = path.join(dataDir, 'shield-cmd.json');
  assert.equal(fs.existsSync(cmdPath), true, 'the request waits in the queue for the Shield');
  assert.equal(JSON.parse(fs.readFileSync(cmdPath, 'utf8'))[0].action, 'update');
});
}
