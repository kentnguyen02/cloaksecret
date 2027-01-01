'use strict';
const TEST_SECRETS = require('../fixtures/secrets');

// one file per subject (fewer test files, same tests).
// merged, in order, from: backupWrap.test.js, credentialRefresh.test.js, revealDecoy.test.js, revealNoStrike.test.js, brokerReveal.test.js, brokerTicket.test.js, upstreamUnverified.test.js, cloakDestinationUnverified.test.js, commentedOverride.test.js

// ---- backupWrap.test.js ----
{
/**
 * Mission rule (MVP §9.5 / SPEC §8): the real key is absent from workspace files.
 * Every config rewrite that keeps a `.cloakbak-<ts>` backup must write it encrypted —
 * a plaintext backup beside the config is a second readable copy of the key, readable
 * by any same-user process (including an agent).
 *
 * H5 (audit 2026-11-10, ruling R3): the backup is encrypted with the VAULT master key
 * (AES-256-GCM, `CLOAKBAK2:` marker, live config path as AAD) — a backup is never weaker
 * than the vault it protects. Legacy formats stay readable for rollback only.
 *
 * This suite proves on the SERVICE path (appInventory rewriteValueToFile):
 *   1. the live file gets the cloaked content;
 *   2. the backup file contains ZERO plaintext key bytes (CLOAKBAK2 vault-key wrap);
 *   3. rollback from the wrapped backup restores the original byte-for-byte;
 *   4. the AAD binds the backup to its config path — moved ciphertexts refuse to unwrap;
 *   5. with NO backup key provider the rewrite refuses outright (fail closed);
 *   6. legacy pre-wrap plaintext backups still roll back (compatibility-only read).
 *
 * F04-4 (audit 2026-11-28): retention keeps five backups, and the oldest of them is the
 * pre-change baseline — a newest-five cap aged out the only copy of the config as it was
 * before the first cloak on exactly the configs that get written often.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { rewriteValueToFile, insertProviderEntry, rollbackFile, wrapBackup, unwrapBackup, setBackupKeyProvider } = require('../../src/cloak-core/appInventory');
const S = require('../fixtures/secrets');

const KEY = S.SYNTH_OPENAI; // synthetic, never a real credential

// Fixed 32-byte test key standing in for the vault master key (the service wires its real
// store at boot; these lanes call the primitives directly).
const TEST_KEY = crypto.randomBytes(32);
setBackupKeyProvider(() => TEST_KEY);

function tmpEnv(t, content) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-backupwrap-'));
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* temp */ } });
  const file = path.join(dir, '.env');
  fs.writeFileSync(file, content);
  return { dir, file };
}

test('encrypted backup: rewrite leaves no plaintext key outside the vault; rollback restores bytes', (t) => {
  const original = `OPENAI_API_KEY=${KEY}\nKEEP=1\n`;
  const { dir, file } = tmpEnv(t, original);
  const ref = 'CLOAK_REF_SYNTH_' + 'a'.repeat(32);

  const rw = rewriteValueToFile(file, [{ from: KEY, to: ref }]);
  assert.equal(rw.ok, true, `rewrite ok: ${rw.error || ''}`);
  assert.equal(rw.verified, true);
  assert.ok(fs.readFileSync(file, 'utf8').includes(ref));
  assert.ok(!fs.readFileSync(file, 'utf8').includes(KEY), 'live file no longer holds the key');

  assert.ok(rw.backupPath && rw.backupPath.startsWith(file + '.cloakbak-'), 'backup naming unchanged');
  const bakBytes = fs.readFileSync(rw.backupPath);
  assert.ok(!bakBytes.toString('utf8').includes(KEY), 'backup contains NO plaintext key bytes');
  assert.ok(bakBytes.toString('utf8').startsWith('CLOAKBAK2:'), 'backup is the vault-key AES-GCM format (H5, ruling R3)');

  // Rollback round-trip: original bytes restored, needles verified.
  assert.equal(rollbackFile(rw.backupPath, file, [KEY, 'KEEP=1']), true, 'rollback from wrapped backup works');
  assert.equal(fs.readFileSync(file, 'utf8'), original, 'pre-cloak content restored byte-for-byte');
});

test('encrypted backup: the config path is the AAD — a moved ciphertext refuses to unwrap', (t) => {
  const { dir, file } = tmpEnv(t, 'KEEP=1\n');
  const other = path.join(dir, 'other.env');
  fs.writeFileSync(other, 'rewritten\n');
  const wrapped = wrapBackup('OPENAI_API_KEY=secret-value\n', file);

  assert.equal(unwrapBackup(wrapped, file), 'OPENAI_API_KEY=secret-value\n', 'the matching path unwraps');
  assert.throws(() => unwrapBackup(wrapped, other),
    null, 'a different live path (the AAD) fails GCM auth — the backup is bound to its config file');
  const bak = file + '.cloakbak-t';
  fs.writeFileSync(bak, wrapped);
  assert.equal(rollbackFile(bak, other, ['secret-value']), false, 'rollback with a mismatched AAD refuses');
  assert.equal(fs.readFileSync(other, 'utf8'), 'rewritten\n', 'the refused rollback left the live file alone');
});

test('fail closed: no backup key provider -> the rewrite refuses, the live file is untouched', (t) => {
  const original = `OPENAI_API_KEY=${KEY}\n`;
  const { dir, file } = tmpEnv(t, original);
  const ref = 'CLOAK_REF_SYNTH_' + 'b'.repeat(32);

  setBackupKeyProvider(null); // the wiring gap the fix exists to surface
  try {
    const rw = rewriteValueToFile(file, [{ from: KEY, to: ref }]);
    assert.equal(rw.ok, false, 'the rewrite is refused without a key');
    assert.match(String(rw.error), /backup-key-unavailable/);
    assert.equal(fs.readFileSync(file, 'utf8'), original, 'the live file is untouched');
    assert.equal(fs.readdirSync(dir).filter(f => f.includes('.cloakbak') || f.includes('.cloak-tmp')).length, 0,
      'no backup/tmp litter either');
  } finally {
    setBackupKeyProvider(() => TEST_KEY); // restore for the remaining lanes
  }
});

test('legacy plaintext backup still rolls back (compat read only — never written anymore)', (t) => {
  const { dir, file } = tmpEnv(t, 'rewritten\n');
  const bak = path.join(dir, '.env.cloakbak-legacy');
  const original = `OPENAI_API_KEY=legacy-raw-value\n`;
  fs.writeFileSync(bak, original);
  assert.equal(rollbackFile(bak, file, ['legacy-raw-value']), true);
  assert.equal(fs.readFileSync(file, 'utf8'), original);
});

test('retention: the cap keeps the OLDEST generation (the pre-change baseline), prunes the middle', async (t) => {
  const original = 'REV=0\nKEEP=1\n';
  const { dir, file } = tmpEnv(t, original);
  for (let i = 1; i <= 10; i++) {
    // Backups are NAMED by the millisecond, so a loop that out-runs the clock would give two
    // writes one file name and the count would prove nothing. 5 ms is well under any CI budget.
    await new Promise((r) => setTimeout(r, 5));
    const rw = rewriteValueToFile(file, [{ from: `REV=${i - 1}`, to: `REV=${i}` }]);
    assert.equal(rw.ok, true, `write ${i}: ${rw.error || ''}`);
  }
  const backups = fs.readdirSync(dir)
    .filter((f) => f.startsWith('.env.cloakbak-'))
    .map((f) => ({ p: path.join(dir, f), t: fs.statSync(path.join(dir, f)).mtimeMs }))
    .sort((a, b) => b.t - a.t); // newest first
  assert.equal(backups.length, 5, 'the cap still holds five backups');
  assert.equal(unwrapBackup(fs.readFileSync(backups[backups.length - 1].p, 'utf8'), file), original,
    'the OLDEST kept backup is the config as it was before the first cloak');
  assert.equal(unwrapBackup(fs.readFileSync(backups[0].p, 'utf8'), file), 'REV=9\nKEEP=1\n',
    'the newest kept backup is still the previous state — undoing the last change stays possible');
});

// ---- WP8c (finding 10): rollbackNeedles threaded through undoWrite into rollbackFile ----
// writeWithBackupAndVerify accepted rollbackNeedles but the verify-failure undo called
// rollbackFile(backupPath, file, []), so no caller's needles were ever checked on rollback.
// The pair below discriminates the real needles from a constant: an insert-style needle that
// blind copy-back loses must report failure, a rewrite-style needle that is back must report
// success. A hardcoded [] would report success for both; a hardcoded fail would break lane 2.

// force a verify-after-write failure: the rename lands the bytes and one extra line lands on
// top, so the byte-for-byte re-read cannot match. the rollback rename passes through clean.
function forceVerifyFailure(t) {
  const realRename = fs.renameSync;
  fs.renameSync = (src, dst) => {
    realRename(src, dst);
    if (String(src).includes('.cloak-tmp-')) fs.appendFileSync(dst, '# tampered after rename\n');
  };
  t.after(() => { fs.renameSync = realRename; });
}

test('rollback needles: a verify-failure rollback that would lose a declared needle reports failure', (t) => {
  forceVerifyFailure(t);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-rollback-needles-'));
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* temp */ } });
  const envFile = path.join(dir, '.env');
  const yamlFile = path.join(dir, 'config.yaml');
  fs.writeFileSync(envFile, 'EXISTING=1\n');
  fs.writeFileSync(yamlFile, 'providers:\n');
  const ref = 'CLOAK_REF_SYNTH_' + 'c'.repeat(32);

  // insertProviderEntry's env lane passes the inserted line as its rollback needle. the
  // backup holds the pre-insert bytes, so blind copy-back would lose that needle silently.
  const out = insertProviderEntry(
    [{ format: 'env', path: envFile, root: dir }, { format: 'yaml', path: yamlFile, root: dir }],
    { providerId: 'needleprov', providerName: 'Needle', envVar: 'NEEDLE_API_KEY', reference: ref, proxyUrl: 'http://127.0.0.1:9/proxy' },
  );
  assert.equal(out.ok, false);
  assert.match(String(out.reason), /rollback-failed/, 'the rollback checked the declared needle and reported it missing');
  assert.equal(fs.readFileSync(envFile, 'utf8'), 'EXISTING=1\n', 'the copy-back still restored the backup bytes');
});

test('rollback needles: a rollback whose needles are back still reports success', (t) => {
  forceVerifyFailure(t);
  const original = `OPENAI_API_KEY=${KEY}\nKEEP=1\n`;
  const { dir, file } = tmpEnv(t, original);
  const ref = 'CLOAK_REF_SYNTH_' + 'd'.repeat(32);

  const rw = rewriteValueToFile(file, [{ from: KEY, to: ref }]);
  assert.equal(rw.ok, false, 'the forced verify failure keeps the write from succeeding');
  assert.equal(rw.rolledBack, true, 'the original key needle is back in the restored file');
  assert.doesNotMatch(String(rw.error), /rollback-failed/);
  assert.equal(fs.readFileSync(file, 'utf8'), original, 'pre-cloak content restored byte-for-byte');
});

test('rollback needles: the created-file undo path still unlinks instead of restoring', (t) => {
  forceVerifyFailure(t);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-rollback-created-'));
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* temp */ } });
  const envFile = path.join(dir, '.env');
  const yamlFile = path.join(dir, 'config.yaml');
  fs.writeFileSync(yamlFile, 'providers:\n');
  const ref = 'CLOAK_REF_SYNTH_' + 'e'.repeat(32);

  const out = insertProviderEntry(
    [{ format: 'env', path: envFile, root: dir }, { format: 'yaml', path: yamlFile, root: dir }],
    { providerId: 'needleprov', providerName: 'Needle', envVar: 'NEEDLE_API_KEY', reference: ref, proxyUrl: 'http://127.0.0.1:9/proxy' },
  );
  assert.equal(out.ok, false);
  assert.doesNotMatch(String(out.reason), /rollback-failed/, 'the unlink path has no needle check');
  assert.equal(fs.existsSync(envFile), false, 'the created file is unlinked, not restored');
});
}

// ---- credentialRefresh.test.js ----
{
/**
 * The owner-side key rotation campaign (security-v2 "Still vulnerable" #2) depends on ONE
 * app-side promise: a refreshed key keeps its reference, so every app config keeps working,
 * and the old plaintext is actually gone. This test proves that promise before the owner
 * rotates anything at a vendor console. The vendor steps (create new key, revoke old key)
 * are human work and cannot be exercised here.
 */

const test = require('node:test');
const assert = require('node:assert');
const { startTestService, scopeFetch, adminCreate } = require('../helpers/servers');

// Synthetic values only — never real credentials.
const OLD = 'sk-proj-SYNTHETIC-ROTATE-OLD-4f8a2c91e7b3d605a9c1e2f3b';
const NEW = 'sk-proj-SYNTHETIC-ROTATE-NEW-9d2b8e4f1a7c3b5d6e8f0a2c4b';

async function reveal(svc, id) {
  const res = await scopeFetch(svc, 'admin', 'POST', `/admin/credentials/${id}/reveal`, { body: '{}' });
  assert.equal(res.status, 200);
  return (await res.json()).value;
}

test('refresh rotates the value under the SAME reference and removes the old one', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  const created = await adminCreate(svc, OLD, { referenceTag: 'openai' });
  assert.equal(typeof created.reference, 'string');
  assert.equal(await reveal(svc, created.id), OLD, 'the old key is stored first');

  const res = await scopeFetch(svc, 'admin', 'POST', `/admin/credentials/${created.id}/refresh`, {
    body: JSON.stringify({ value: NEW }),
  });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.reference, created.reference, 'apps keep working: the reference did not change');
  assert.match(body.note, /same reference/i);
  assert.match(body.note, /test each app.*revoke the old/i);
  assert.match(body.note, /revoke the old/i, 'the owner is told the remaining human step');

  const value = await reveal(svc, created.id);
  assert.equal(value, NEW, 'the new key is now stored');
  assert.notEqual(value, OLD, 'the old key is no longer stored');

  const listed = await (await scopeFetch(svc, 'admin', 'GET', '/admin/credentials')).json();
  const rec = listed.credentials.find((c) => c.id === created.id);
  assert.ok(rec, 'the credential still exists');
  assert.equal(rec.reference, created.reference, 'the listing shows the same reference');
});

test('refresh is admin-only — a weaker token cannot rotate a key', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const created = await adminCreate(svc, OLD);

  for (const scope of ['page', 'shield', 'mcp']) {
    const res = await scopeFetch(svc, scope, 'POST', `/admin/credentials/${created.id}/refresh`, {
      body: JSON.stringify({ value: NEW }),
    });
    assert.equal(res.status, 403, `${scope} cannot rotate a key`);
    assert.equal((await res.json()).error, 'admin_only');
  }

  assert.equal(await reveal(svc, created.id), OLD, 'the failed attempts did not touch the value');
});
}

// ---- revealDecoy.test.js ----
{
/** Reveal protection modes + decoy tripwires (owner design 2026-11-13, ROADMAP Phase 8).
 *
 *  Reveal contract: decoy mode (DEFAULT) needs no passphrase and no tray - the decoy layer
 *  is the protection; tray mode (fallback) asks ONCE per session via the shield command
 *  channel. Decoys: fake keys that behave normally while firing silent decoy-hit alarms.
 */

const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const { startTestService, adminFetch, adminCreate, scopeFetch } = require('../helpers/servers');


test('reveal: decoy mode (default) needs no passphrase and no tray', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, 'sk-test-plain-reveal-value-1234567890');
  const res = await adminFetch(svc, 'POST', `/admin/credentials/${cred.id}/reveal`, { body: '{}' });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.value, 'sk-test-plain-reveal-value-1234567890');
  // the OWNER's own dashboard click (page scope) sees the real
  // key in decoy mode too — no broker, no card. This pins that happy path.
  const page = await scopeFetch(svc, 'page', 'POST', `/admin/credentials/${cred.id}/reveal`, { body: '{}' });
  assert.equal(page.status, 200, 'decoy mode is click-and-see for the dashboard');
  assert.equal((await page.json()).value, 'sk-test-plain-reveal-value-1234567890');
  const status = await (await adminFetch(svc, 'GET', '/admin/status')).json();
  assert.equal(status.revealMode, 'decoy');
  assert.equal(status.revealSessionActive, false);
});

test('reveal chain: the dashboard CSP admits the Shield broker port (8788)', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const res = await fetch(`${svc.baseUrl}/`);
  assert.equal(res.status, 200);
  const csp = res.headers.get('content-security-policy') || '';
  assert.match(csp, /connect-src[^;]*\b127\.0\.0\.1:8788\b/, 'connect-src must admit the broker loopback port — the browser kills the reveal fetch otherwise');
  assert.match(csp, /connect-src[^;]*\blocalhost:8788\b/);
});

test('reveal: real keys are broker-gated at page scope; admin keeps whole keys; decoys stay free', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, 'sk-test-broker-gated-value-1234567890');
  await adminFetch(svc, 'POST', '/admin/reveal/mode', { body: JSON.stringify({ mode: 'tray' }) });

  // Protection core step 4: a REAL key never crosses TCP to
  // the page token — the broker (the Shield's keyboard-verified dialog over the pipe) is
  // the human channel. The tray-mode confirm is gone from the route entirely.
  const res = await scopeFetch(svc, 'page', 'POST', `/admin/credentials/${cred.id}/reveal`, { body: '{}' });
  assert.equal(res.status, 403);
  const body = await res.json();
  assert.equal(body.error, 'reveal_needs_broker');

  // The shield scope over plain TCP is the same refusal — a stolen shield-token.json
  // cannot pull real keys over the wire.
  const stolen = await scopeFetch(svc, 'shield', 'POST', `/admin/credentials/${cred.id}/reveal`, { body: '{}' });
  assert.equal(stolen.status, 403);
  assert.equal((await stolen.json()).error, 'reveal_needs_broker');

  // Admin keeps the full-authority hand (the admin link).
  const admin = await adminFetch(svc, 'POST', `/admin/credentials/${cred.id}/reveal`, { body: '{}' });
  assert.equal(admin.status, 200);
  assert.equal((await admin.json()).value, 'sk-test-broker-gated-value-1234567890');

  // The forged-ack hole stays dead: a page token cannot approve anything at the confirm.
  const forged = await scopeFetch(svc, 'page', 'POST', '/admin/confirm/ack', { body: JSON.stringify({ granted: true, reqId: 'cfm_fake' }) });
  assert.equal(forged.status, 403, 'the page token cannot self-approve the confirm');
});

test('reveal: a page-scope DECOY reveal stays free in every mode (the fake is the point)', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const planted = await (await adminFetch(svc, 'POST', '/admin/decoys/plant', { body: JSON.stringify({ providers: ['generic'], count: 1 }) })).json();
  const decoy = planted.planted[0];
  for (const mode of ['decoy', 'tray']) {
    await adminFetch(svc, 'POST', '/admin/reveal/mode', { body: JSON.stringify({ mode }) });
    const res = await scopeFetch(svc, 'page', 'POST', `/admin/credentials/${decoy.id}/reveal`, { body: '{}' });
    assert.equal(res.status, 200, `the decoy reveal stays free in ${mode} mode`);
    const body = await res.json();
    assert.ok(typeof body.value === 'string' && body.value.length >= 24, 'the fake value hands over normally');
  }
});

test('reveal: tray mode without a live Shield still brokers nothing — honest refusal', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, 'sk-test-noshield-reveal-value-1234567890');
  await adminFetch(svc, 'POST', '/admin/reveal/mode', { body: JSON.stringify({ mode: 'tray' }) });
  // Real key + page scope -> the broker gate (the Shield is the human channel; without it
  // the honest refusal names the broker, not the old tray-confirm mechanics).
  const res = await scopeFetch(svc, 'page', 'POST', `/admin/credentials/${cred.id}/reveal`, { body: '{}' });
  assert.equal(res.status, 403);
  const body = await res.json();
  assert.equal(body.error, 'reveal_needs_broker');
});

test('reveal: the mode persists (reveal-mode.json); the grant does not', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  await adminFetch(svc, 'POST', '/admin/reveal/mode', { body: JSON.stringify({ mode: 'tray' }) });
  const stored = JSON.parse(fs.readFileSync(path.join(svc.dataDir, 'reveal-mode.json'), 'utf8'));
  assert.equal(stored.mode, 'tray');
  // The session grant is memory-only per boot: a restart re-asks (owner rule).
  const status = await (await adminFetch(svc, 'GET', '/admin/status')).json();
  assert.equal(status.revealSessionActive, false);
});

test('decoys: plant -> reference use trips the alarm with a normal-looking response', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const planted = await (await adminFetch(svc, 'POST', '/admin/decoys/plant', { body: JSON.stringify({ providers: ['generic'], count: 1 }) })).json();
  assert.equal(planted.ok, true);
  assert.equal(planted.planted.length, 1);
  const decoy = planted.planted[0];

  // Proxy use of the decoy reference: the alarm fires and the request continues into the
  // standard refusal (a generic decoy is protect-only -> unknown_provider), so the thief
  // sees nothing unusual.
  const proxyRes = await fetch(`${svc.baseUrl}/proxy/v1/models`, { headers: { authorization: `Bearer ${decoy.reference}` } });
  assert.equal(proxyRes.status, 403);
  const status = await (await adminFetch(svc, 'GET', '/admin/status')).json();
  assert.equal(status.decoyCount, 1);
  assert.ok(status.lastDecoyHit);

  // The alert rides the SHIELD's next poll exactly once — and ONLY the Shield can read it
  // (P7 closed: a page/admin token can no longer drain the alarm before the tray sees it).
  const drained = await adminFetch(svc, 'GET', '/admin/shield/command');
  assert.equal(drained.status, 403, 'the alert channel refuses non-shield scopes');
  const poll1 = await (await scopeFetch(svc, 'shield', 'GET', '/admin/shield/command')).json();
  assert.equal(poll1.alert && poll1.alert.kind, 'decoy');
  const poll2 = await (await scopeFetch(svc, 'shield', 'GET', '/admin/shield/command')).json();
  assert.equal(poll2.alert, null);

  const hist = await (await adminFetch(svc, 'GET', '/admin/history')).json();
  assert.ok(hist.events.some((e) => e.event && e.event.action === 'decoy-hit'));
});

test('decoys: revealing a decoy returns the FAKE value and fires the silent alarm', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const planted = await (await adminFetch(svc, 'POST', '/admin/decoys/plant', { body: JSON.stringify({ providers: ['generic'], count: 1 }) })).json();
  const decoy = planted.planted[0];
  const res = await adminFetch(svc, 'POST', `/admin/credentials/${decoy.id}/reveal`, { body: '{}' });
  assert.equal(res.status, 200);
  const { value } = await res.json();
  assert.ok(typeof value === 'string' && value.length >= 24);
  assert.notEqual(value, decoy.reference);
  const hist = await (await adminFetch(svc, 'GET', '/admin/history')).json();
  assert.ok(hist.events.some((e) => e.event && e.event.action === 'decoy-hit' && e.event.reason === 'reveal'));
});

test('decoys: swapping a decoy value answers normally and trips the alarm', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const planted = await (await adminFetch(svc, 'POST', '/admin/decoys/plant', { body: JSON.stringify({ providers: ['generic'], count: 1 }) })).json();
  const decoy = planted.planted[0];
  const { value } = await (await adminFetch(svc, 'POST', `/admin/credentials/${decoy.id}/reveal`, { body: '{}' })).json();

  const swapRes = await adminFetch(svc, 'POST', '/admin/swap', { body: JSON.stringify({ value, provider: 'generic' }) });
  assert.equal(swapRes.status, 200);
  const swapBody = await swapRes.json();
  assert.equal(swapBody.created, false); // idempotent answer, like any stored value
  const hist = await (await adminFetch(svc, 'GET', '/admin/history')).json();
  const alarm = hist.events.find(e => e.event?.action === 'decoy-hit' && e.event.reason === 'swap');
  assert.ok(alarm);
  assert.equal(alarm.activity.type, 'system');
  assert.equal(alarm.activity.attention, true);
});

test('decoys: the raw-key tripwire catches a stolen fake even without a bound upstream', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const planted = await (await adminFetch(svc, 'POST', '/admin/decoys/plant', { body: JSON.stringify({ providers: ['generic'], count: 1 }) })).json();
  const decoy = planted.planted[0];
  const { value } = await (await adminFetch(svc, 'POST', `/admin/credentials/${decoy.id}/reveal`, { body: '{}' })).json();

  // A thief that reverts to the raw key (no proxy URL rewrite) gets the standard 401 -
  // and the service still fires the alarm.
  const proxyRes = await fetch(`${svc.baseUrl}/proxy/v1/models`, { headers: { authorization: `Bearer ${value}` } });
  assert.equal(proxyRes.status, 401);
  const hist = await (await adminFetch(svc, 'GET', '/admin/history')).json();
  assert.ok(hist.events.some((e) => e.event && e.event.action === 'decoy-hit' && e.event.reason === 'proxy-raw-key'));
});

test('decoys: rotation retires the old fakes (values stay tripwires) and plants fresh ones', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const planted = await (await adminFetch(svc, 'POST', '/admin/decoys/plant', { body: JSON.stringify({ providers: ['generic'], count: 1 }) })).json();
  const old = planted.planted[0];
  const { value } = await (await adminFetch(svc, 'POST', `/admin/credentials/${old.id}/reveal`, { body: '{}' })).json();

  const rot = await (await adminFetch(svc, 'POST', '/admin/decoys/rotate', { body: '{}' })).json();
  assert.equal(rot.ok, true);
  assert.equal(rot.retired, 1);
  assert.ok(rot.planted >= 1);

  // The old reference is gone (standard 401)...
  const oldRef = await fetch(`${svc.baseUrl}/proxy/v1/models`, { headers: { authorization: `Bearer ${old.reference}` } });
  assert.equal(oldRef.status, 401);
  // ...but the old VALUE is still a tripwire for this boot.
  await fetch(`${svc.baseUrl}/proxy/v1/models`, { headers: { authorization: `Bearer ${value}` } });
  const hist = await (await adminFetch(svc, 'GET', '/admin/history')).json();
  assert.ok(hist.events.some((e) => e.event && e.event.action === 'decoy-hit' && e.event.reason === 'proxy-retired'));
  const status = await (await adminFetch(svc, 'GET', '/admin/status')).json();
  assert.equal(status.decoyCount, rot.planted);
});

test('decoys: auto-planted on a production first boot; the marker keeps deletion sticky', async (t) => {
  const svc = await startTestService({ demo: false, autoPlantDecoys: true });
  t.after(() => svc.close());
  let status = await (await adminFetch(svc, 'GET', '/admin/status')).json();
  assert.equal(status.decoyCount, 3);
  assert.ok(fs.existsSync(path.join(svc.dataDir, 'decoys.json')));
  // A manual delete is NOT undone at the next boot: the marker stops re-planting.
  for (const rec of (await (await adminFetch(svc, 'GET', '/admin/credentials')).json()).credentials) {
    if (rec.decoy) await adminFetch(svc, 'DELETE', `/admin/credentials/${rec.id}`);
  }
  status = await (await adminFetch(svc, 'GET', '/admin/status')).json();
  assert.equal(status.decoyCount, 0);
  assert.ok(fs.existsSync(path.join(svc.dataDir, 'decoys.json')));
});
}

// ---- revealNoStrike.test.js ----
{
/**
 * The reveal route must never strike its own caller (audit 2026-11-23).
 *
 * `403 reveal_needs_broker` is not an attack — it is the DESIGNED first half of every real
 * reveal (page asks → service says "use the broker" → broker asks the human). It used to be
 * counted as a key-seek after 3 hits in 60 s, which stunned the owner's own browser
 * (5 s → 30 s → 300 s). A stunned socket is destroyed at accept, so the page showed
 * "the Cloak service is unreachable" and every retry made the block longer.
 *
 * This drives the real route repeatedly with a real page token and asserts the identity
 * board never records a strike.
 */

const test = require('node:test');
const assert = require('node:assert');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { startService } = require('../../src/service/server');

async function boot(t) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-revealstrike-'));
  const svc = await startService({ port: 0, dataDir, quiet: true, vaultMode: 'inline' });
  t.after(async () => { try { await svc.close(); } catch {} try { fs.rmSync(dataDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 }); } catch { /* best effort */ } });
  return svc;
}

test('five page-scope reveals that need the broker record NO strike', async (t) => {
  const svc = await boot(t);
  const base = `http://127.0.0.1:${svc.port}`;
  const auth = { authorization: `Bearer ${svc.pageToken}`, 'content-type': 'application/json' };

  // the broker mandate is the TRAY-mode gate ("decoy mode
  // needs no passphrase and no tray" - decoy mode's own contract). The no-strike guard
  // is asserted where the 403 still happens. The switch rides the ADMIN channel - a
  // page-scope mode change needs a tray confirm grant (audit fix 2026-11-20).
  const modeRes = await fetch(`${base}/admin/reveal/mode`, {
    method: 'POST',
    headers: { authorization: `Bearer ${svc.adminToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ mode: 'tray' }),
  });
  assert.equal(modeRes.status, 200, 'the mode switch is accepted');

  const created = await fetch(`${base}/admin/credentials`, {
    method: 'POST', headers: auth,
    body: JSON.stringify({ value: 'sk-test-' + 'a'.repeat(40), provider: 'openai', label: 'strike-guard' }),
  });
  assert.equal(created.status, 201);
  const { id } = await created.json();

  // Well past the old threshold (3 per 60 s) — an ordinary owner clicking reveal a few times.
  for (let i = 0; i < 5; i++) {
    const res = await fetch(`${base}/admin/credentials/${id}/reveal`, {
      method: 'POST', headers: auth, body: '{}',
    });
    assert.equal(res.status, 403, 'a real key never crosses TCP to the page scope');
    assert.equal((await res.json()).error, 'reveal_needs_broker');
    // The connection must still be alive: a stunned owner would see the socket destroyed.
    assert.equal((await fetch(`${base}/healthz`)).status, 200);
  }

  // No strike was recorded for this pid. The board is internal, so read it the way the
  // service exposes it: the history/security trail carries one 'stun' event per strike.
  const hist = await fetch(`${base}/admin/history?limit=100`, { headers: auth }).then((r) => r.json());
  const stuns = (hist.events || []).filter((e) => e.kind === 'event' && e.event && e.event.action === 'stun');
  assert.deepEqual(stuns, [], 'a normal reveal session must never stun the owner');
});
}

// ---- brokerReveal.test.js ----
{
/** The Shield broker's front door (protection core step 4) — regression gate for the
 *  2026-11-14 reveal-chain fixes:
 *  - the CORS preflight answers with the permission headers (b396cab);
 *  - every json() call uses (code, obj): four (res, code, obj) leftovers THREW — the 429
 *    and 404 paths crashed the whole Shield process (no uncaughtException guard), the
 *    deny path garbled into a 502, and the SUCCESS path dropped the key entirely;
 *  - the rate limiter keeps a real sliding 60 s window (the old filter was inverted).
 *
 *  The broker binds port 0 (an OS-assigned port) so the suite never touches the live 8788.
 */

const test = require('node:test');
const assert = require('node:assert');
const { makeTempDir } = require('../helpers/servers');
const { FakeHelper } = require('../helpers/fakeHelper');
const { Shield } = require('../../src/shield/shield');
const { ShieldVault } = require('../../src/shield/vault');

const CRED = 'cred_ab12cd34ab12cd34ab12cd34'; // matches the broker route's id shape

async function setup(t) {
  const dataDir = makeTempDir('cloak-broker-');
  const helper = new FakeHelper();
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  const logger = { events: [], event(n, f) { this.events.push([n, f]); }, security(n, f) { this.events.push(['security:' + n, f]); } };
  // The broker reports the completed card to the service so it can issue the one-time
  // RevealAttestation. An injected client records that report for the assertions below.
  const acks = [];
  const commandClient = {
    request: async (method, path, body) => {
      acks.push({ method, path, body });
      if (path === '/admin/reveal/dialog/challenge') return { ok: true, challenge: 'a1'.repeat(16) };
      return { ok: true };
    },
  };
  const shield = new Shield({ helper, vault, logger, options: { commandPoll: false, brokerPort: 0, commandClient }, dataDir });
  shield.start();
  // Cleanup registers FIRST: nothing below may strand the listening server.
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
  const port = server.address().port;
  return { shield, port, logger, acks };
}

test('broker: the CORS preflight answers the dashboard origins; a foreign origin gets NO read permission', async (t) => {
  const { port } = await setup(t);
  const http = require('node:http');
  // Raw http.request (not fetch): a browser forbids spoofing the Origin header; here we
  // ARE the test client and must be able to present arbitrary origins.
  const rawHeaders = (origin) => new Promise((resolve, reject) => {
    const r = http.request(
      { host: '127.0.0.1', port, path: `/broker/reveal/${CRED}`, method: 'OPTIONS', headers: origin ? { origin } : {} },
      (res) => { res.resume(); res.on('end', () => resolve(res.headers)); },
    );
    r.on('error', reject);
    r.end();
  });
  const dash = await rawHeaders('http://127.0.0.1:8787');
  assert.equal(dash['access-control-allow-origin'], 'http://127.0.0.1:8787');
  assert.match(dash['access-control-allow-methods'] || '', /POST/);
  const local = await rawHeaders('http://localhost:8787');
  assert.equal(local['access-control-allow-origin'], 'http://localhost:8787');
  // The pin (2026-11-15): a random https site may still SEND (browsers cannot be stopped
  // from sending), but the answer must be invisible to it - no allow-origin, no read.
  const foreign = await rawHeaders('https://evil.example');
  assert.equal(foreign['access-control-allow-origin'], undefined, 'a foreign origin gets no read permission');
  const noOrigin = await rawHeaders(null);
  assert.equal(noOrigin['access-control-allow-origin'], undefined);
});

test('broker: state answers; an unmatched route is a clean 404 (it used to throw and could kill the Shield)', async (t) => {
  const { port } = await setup(t);
  const state = await (await fetch(`http://127.0.0.1:${port}/broker/state`)).json();
  assert.equal(state.ok, true);
  assert.equal(state.revealAllowed, false);
  const nf = await fetch(`http://127.0.0.1:${port}/broker/reveal/${CRED}`); // GET: wrong method for the reveal route
  assert.equal(nf.status, 404);
  assert.equal((await nf.json()).error, 'not_found');
});

test('broker: a denied dialog answers 403 denied_at_tray and reports no approval', async (t) => {
  const { shield, port, acks } = await setup(t);
  const seen = [];
  shield._confirmDialog = async (title, body, theme) => { seen.push({ title, theme }); return false; }; // the owner chose Next time
  const res = await fetch(`http://127.0.0.1:${port}/broker/reveal/${CRED}`, { method: 'POST', body: '{}' });
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error, 'denied_at_tray');
  assert.equal(seen[0].theme, undefined, 'no theme in the body -> the card follows the OS app theme');
  assert.deepEqual(acks.map((a) => a.path), ['/admin/reveal/dialog/challenge'],
    'a denied card requests a challenge but issues no service approval');
});

test('broker: after the dialog allows, the service gets a fresh approval before each reveal', async (t) => {
  const { shield, port, logger, acks } = await setup(t);
  // Spy: the card must receive the page's theme (it wears the dashboard's skin) and the
  // owner's click-first copy (skinned card, 2026-11-15).
  const seen = [];
  shield._confirmDialog = async (title, body, theme, challenge) => {
    seen.push({ title, body, theme, challenge });
    shield._lastConfirmProof = challenge; // the card returns the per-request nonce on a verified answer
    return true;
  };
  shield.vault.reveal = async () => ({ value: 'sk-test-broker-success-value-0123456789' });
  const res = await fetch(`http://127.0.0.1:${port}/broker/reveal/${CRED}`, { method: 'POST', body: JSON.stringify({ theme: 'dark' }) });
  assert.equal(res.status, 200);
  assert.equal((await res.json()).value, 'sk-test-broker-success-value-0123456789');
  assert.equal(seen.length, 1, 'the first reveal ran the card');
  assert.ok(seen[0].body.includes(CRED.slice(-6)));
  assert.ok(!seen[0].body.includes(CRED));
  assert.match(seen[0].body, /unverified/i);
  assert.match(seen[0].title, /Click Confirm to see the key/, 'the owner copy names the Confirm button');
  assert.equal(seen[0].theme, 'dark', 'the page theme rides to the card');
  assert.equal(seen[0].challenge, 'a1'.repeat(16), 'the service challenge reaches the card');
  // Item 5: every reveal needs its own physical card answer and its own proof.
  const res2 = await fetch(`http://127.0.0.1:${port}/broker/reveal/${CRED}`, { method: 'POST', body: '{}' });
  assert.equal(res2.status, 200);
  assert.equal((await res2.json()).value, 'sk-test-broker-success-value-0123456789');
  assert.equal(seen.length, 2, 'a fresh dialog ran for the second reveal');
  assert.deepEqual(acks.map((a) => a.path), [
    '/admin/reveal/dialog/challenge', '/admin/reveal/dialog/ack',
    '/admin/reveal/dialog/challenge', '/admin/reveal/dialog/ack',
  ], 'each reveal binds its approval to a fresh challenge/proof pair');
  assert.ok(acks.filter((a) => a.path === '/admin/reveal/dialog/ack')
    .every((a) => a.body.credId === CRED && a.body.granted === true && a.body.proof === 'a1'.repeat(16)));
  void logger;
});

test('broker: the rate limit is a real sliding 60 s window — 25/min, the 26th attempt is a clean 429', async (t) => {
  const { shield, port } = await setup(t);
  shield._confirmDialog = async (title, body, theme, challenge) => { shield._lastConfirmProof = challenge; return true; };
  shield.vault.reveal = async () => ({ value: 'sk-test-broker-rate-value-0123456789' });
  const statuses = [];
  for (let i = 0; i < 26; i++) {
    statuses.push((await fetch(`http://127.0.0.1:${port}/broker/reveal/${CRED}`, { method: 'POST', body: '{}' })).status);
  }
  assert.deepEqual(statuses, [...Array(25).fill(200), 429]);
  const last = await (await fetch(`http://127.0.0.1:${port}/broker/reveal/${CRED}`, { method: 'POST', body: '{}' })).json();
  assert.equal(last.error, 'broker_rate_limited');
});

test('broker: isolated mode sends ONE start-confirm call, no challenge or ack, and still reveals', async (t) => {
  const dataDir = makeTempDir('cloak-broker-iso-');
  const helper = new FakeHelper();
  const logger = { events: [], event(n, f) { this.events.push([n, f]); }, security(n, f) { this.events.push(['security:' + n, f]); } };
  const starts = [];
  const calls = [];
  const vault = {
    mode: 'isolated',
    refreshRecent: async () => [],
    startSystemConfirm: async (credId, grant, theme) => {
      starts.push({ credId, grant, theme });
      return { ok: true, approved: true };
    },
    reveal: async (credId, grant) => {
      assert.match(grant, /^[0-9a-f]{32}$/, 'the same grant flows from start-confirm to reveal');
      return { value: 'sk-broker-isolated-real-key-0123456789' };
    },
  };
  const commandClient = {
    request: async (method, route, body) => { calls.push(route); return { ok: true }; },
  };
  const shield = new Shield({ helper, vault, logger, options: { commandPoll: false, brokerPort: 0, commandClient }, dataDir });
  shield.start();
  t.after(() => { shield._brokerServer?.closeAllConnections?.(); shield.stop(); });
  const server = shield._brokerServer;
  if (!server.address()) await new Promise((resolve) => server.once('listening', resolve));
  const port = server.address().port;

  const res = await fetch(`http://127.0.0.1:${port}/broker/reveal/${CRED}`, {
    method: 'POST', body: JSON.stringify({ theme: 'light' }),
    // Audit 2026-11-23: the reveal front door now requires the page-handshake ticket before
    // it will show a card; the service validates it over the secret pipe (shield scope).
    headers: { 'x-cloak-broker-ticket': 'c'.repeat(64) },
  });
  assert.equal(res.status, 200);
  assert.equal((await res.json()).value, 'sk-broker-isolated-real-key-0123456789');
  assert.equal(starts.length, 1, 'exactly one blocking start-confirm call');
  assert.equal(starts[0].credId, CRED);
  assert.equal(starts[0].theme, 'light', 'the dashboard theme rides to the SYSTEM card');
  assert.deepEqual(calls, ['/admin/broker/verify'], 'only the ticket check — no challenge fetch and no ack post in isolated mode');
  assert.equal(helper.blockKeyCards, true, 'the owner helper cannot receive a key-granting card');
});
}

// ---- brokerTicket.test.js ----
{
/**
 * Broker ticket gate (audit 2026-11-23).
 *
 * The reveal front door on 127.0.0.1:8788 was the only route in the app with no
 * authorization: any loopback caller could make it pop a card, and a success needed
 * nothing but the card's answer. In isolated mode a page-handshake ticket is now required
 * BEFORE a card is shown, and the ticket is validated over the secret pipe (shield scope),
 * so its own caller cannot mint one.
 *
 * These tests drive the broker directly with a duck-typed isolated vault (no OS card, no
 * OS pipe): the assertions are about ORDER — no ticket means no card, ever.
 */

const test = require('node:test');
const assert = require('node:assert');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { Shield } = require('../../src/shield/shield');
const { ShieldVault } = require('../../src/shield/vault');

const CRED = 'cred_' + 'a'.repeat(24);

function makeLogger() {
  const events = [];
  return {
    events,
    event(n, f) { events.push([n, f]); },
    security(n, f) { events.push(['security:' + n, f]); },
  };
}

/** A Shield whose vault REPORTS isolated mode and whose card/reveal are recorded stubs. */
async function setup(t, { verifyAnswer = { ok: true } } = {}) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-ticket-'));
  t.after(() => { try { fs.rmSync(dataDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 }); } catch { /* best effort */ } });
  const logger = makeLogger();
  const calls = { card: 0, verify: [], reveal: 0 };
  const helper = { send() { return true; }, on() {}, kill() {}, alive: true };

  // Real ShieldVault for the inline bits Shield's constructor touches, then flipped to the
  // isolated shape the broker branches on.
  const vault = new ShieldVault(dataDir, { storeOptions: { preferWeak: true } });
  vault.mode = 'isolated';
  vault.startSystemConfirm = async () => { calls.card++; return { approved: true }; };
  vault.reveal = async () => { calls.reveal++; return { ok: true, value: 'sk-real-value' }; };

  const commandClient = {
    request: async (method, p, body) => {
      if (p === '/admin/broker/verify') { calls.verify.push(body && body.ticket); return verifyAnswer; }
      return { ok: true };
    },
  };

  const shield = new Shield({
    helper, vault, logger, dataDir,
    options: { commandPoll: false, brokerPort: 0, commandClient },
  });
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
  return { port: server.address().port, calls, logger, shield };
}

const post = (port, headers = {}) =>
  fetch(`http://127.0.0.1:${port}/broker/reveal/${CRED}`, { method: 'POST', body: '{}', headers });

const TICKET = 'b'.repeat(64);

test('isolated broker: no ticket -> 403 ticket_required and NO card is shown', async (t) => {
  const { port, calls } = await setup(t);
  const res = await post(port);
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error, 'ticket_required');
  assert.equal(calls.card, 0, 'the card must never appear for a caller that did not handshake');
  assert.equal(calls.reveal, 0);
});

test('isolated broker: a ticket the service refuses -> 403 ticket_invalid, still no card', async (t) => {
  const { port, calls } = await setup(t, { verifyAnswer: { ok: false, error: 'ticket_invalid' } });
  const res = await post(port, { 'x-cloak-broker-ticket': TICKET });
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error, 'ticket_invalid');
  assert.deepEqual(calls.verify, [TICKET], 'the ticket is checked by the service over the pipe');
  assert.equal(calls.card, 0);
});

test('isolated broker: a verified ticket reaches the card and the key comes back', async (t) => {
  const { port, calls } = await setup(t);
  const res = await post(port, { 'x-cloak-broker-ticket': TICKET });
  assert.equal(res.status, 200);
  assert.equal((await res.json()).value, 'sk-real-value');
  assert.equal(calls.card, 1, 'a real handshake ticket is the only thing that opens a card');
  assert.equal(calls.reveal, 1);
});

test('broker CORS: the ticket header is allowed through the preflight', async (t) => {
  const { port } = await setup(t);
  const res = await fetch(`http://127.0.0.1:${port}/broker/reveal/${CRED}`, {
    method: 'OPTIONS', headers: { origin: 'http://127.0.0.1:8787' },
  });
  assert.equal(res.status, 204);
  assert.match(res.headers.get('access-control-allow-headers') || '', /x-cloak-broker-ticket/);
});
}

// ---- upstreamUnverified.test.js ----
{
/** F03-4 follow-up: a name that does not resolve is a MISSING
 *  answer, not a wrong one. Binding a key to a hostname while the machine has no usable
 *  DNS used to answer 400 and throw the paste away — the owner then had to paste again.
 *  Now the binding is stored and flagged `verified: false` (the dashboard shows an
 *  `unverified` chip); a destination that DOES resolve somewhere private is still refused,
 *  and the forward wall re-resolves every request, so no key ever leaves for a private
 *  address. A passing connection test clears the flag — and so does a real forward (F03-4
 *  residual, same audit): the owner's chip is about the DESTINATION answering, and the proxy
 *  resolving the name + the vendor answering a real request is exactly that proof. */

const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminFetch, scopeFetch, adminCreate } = require('../helpers/servers');

const DEAD_DNS = async () => {
  const err = new Error('getaddrinfo ENOTFOUND');
  err.code = 'ENOTFOUND';
  throw err;
};

const VALUED = TEST_SECRETS.SYNTH_OPENAI;

async function swap(svc, body) {
  const res = await adminFetch(svc, 'POST', '/admin/swap', { body: JSON.stringify(body) });
  return { status: res.status, body: await res.json() };
}

async function rowOf(svc, id) {
  const res = await adminFetch(svc, 'GET', '/admin/credentials');
  const list = await res.json();
  return list.credentials.find((c) => c.id === id);
}

test('dead DNS: the key+endpoint paste is STORED and flagged unverified, never thrown away', async () => {
  const svc = await startTestService({ dnsLookup: DEAD_DNS, autoPlantDecoys: false });
  try {
    const first = await swap(svc, { value: VALUED, upstreamUrl: 'https://llm.corp.example/v1' });
    assert.equal(first.status, 200, 'an unresolvable endpoint is not an error the owner has to retype');
    assert.equal(first.body.created, true);
    assert.equal(first.body.routing, 'proxy', 'the binding was kept, so the key routes through the proxy');

    const row = await rowOf(svc, first.body.id);
    assert.equal(row.upstreamVerified, false, 'the dashboard sees the state it must show');
    assert.equal(row.upstream.baseUrl, 'https://llm.corp.example/v1');

    // The paste the owner already made is enough: the same clipboard contents again find the
    // stored credential instead of minting a second one.
    const second = await swap(svc, { value: VALUED, upstreamUrl: 'https://llm.corp.example/v1' });
    assert.equal(second.status, 200);
    assert.equal(second.body.created, false);
    assert.equal(second.body.id, first.body.id);
    assert.equal(second.body.upstreamHost, 'llm.corp.example');
  } finally {
    await svc.close();
  }
});

test('a destination that RESOLVES private is still refused (the answer exists and is wrong)', async () => {
  const svc = await startTestService({
    dnsLookup: async () => [{ address: '192.168.1.50', family: 4 }],
    autoPlantDecoys: false,
  });
  try {
    const res = await swap(svc, { value: VALUED, upstreamUrl: 'https://lan.example/v1' });
    assert.equal(res.status, 400);
    assert.equal(res.body.hint, 'private-destination-not-allowed');
    const list = await (await adminFetch(svc, 'GET', '/admin/credentials')).json();
    assert.equal(list.credentials.some((c) => c.upstream && c.upstream.baseUrl === 'https://lan.example/v1'), false,
      'nothing was bound to the private destination');
  } finally {
    await svc.close();
  }
});

test('a real forward through the proxy clears the mark too — no chip waits on the owner', async () => {
  // A resolver that is dead at BIND time and healthy by the time a request is forwarded: the
  // case the residual is about (bound offline, used online). The dial is stubbed so no vendor
  // is needed; what the test proves is the FLAG, not the transport.
  const { Readable } = require('node:stream');
  let healthy = false;
  const svc = await startTestService({
    dnsLookup: async () => {
      if (!healthy) { const err = new Error('getaddrinfo ENOTFOUND'); err.code = 'ENOTFOUND'; throw err; }
      return [{ address: '203.0.113.10', family: 4 }];
    },
    upstreamDial: async () => {
      const body = Buffer.from(JSON.stringify({ ok: true }));
      const fake = new Readable({ read() {} });
      fake.statusCode = 200;
      fake.headers = { 'content-type': 'application/json', 'content-length': String(body.length) };
      fake.push(body);
      fake.push(null);
      return fake;
    },
    autoPlantDecoys: false,
  });
  try {
    const cred = await adminCreate(svc, 'sk-f034-forward-0123456789abcdef', { provider: 'generic' });
    const bind = await adminFetch(svc, 'POST', `/admin/credentials/${cred.id}/bind`, {
      body: JSON.stringify({ upstreamUrl: 'https://llm.corp.example/v1' }),
    });
    assert.equal(bind.status, 200, 'the unresolvable destination is bound anyway');
    assert.equal((await rowOf(svc, cred.id)).upstreamVerified, false, 'and marked unverified');

    healthy = true;
    const res = await scopeFetch(svc, 'page', 'POST', '/proxy/v1/chat/completions', {
      headers: { authorization: `Bearer ${cred.reference}`, 'content-type': 'application/json' },
      body: JSON.stringify({ messages: [{ role: 'user', content: 'hello' }] }),
    });
    assert.equal(res.status, 200, `the forward completes (got ${res.status})`);

    const row = await rowOf(svc, cred.id);
    assert.notEqual(row.upstreamVerified, false, 'the completed forward clears the chip — the destination proved itself');
    assert.equal(row.upstream.baseUrl, 'https://llm.corp.example/v1', 'clearing the mark does not disturb the binding');
  } finally {
    await svc.close();
  }
});

test('an unverified binding is persisted (survives a restart) and a passing test clears it', async () => {
  const svc = await startTestService({ dnsLookup: DEAD_DNS, autoPlantDecoys: false });
  let id = null;
  try {
    const res = await swap(svc, { value: VALUED, upstreamUrl: 'https://llm.corp.example/v1' });
    id = res.body.id;
    assert.equal((await rowOf(svc, id)).upstreamVerified, false);
  } finally {
    await svc.close();
  }

  // Same data dir, resolver now healthy: the flag and the binding live on disk, not in RAM.
  const reopened = await startTestService({ dnsLookup: DEAD_DNS, dataDir: svc.dataDir, autoPlantDecoys: false });
  try {
    const before = await rowOf(reopened, id);
    assert.equal(before.upstreamVerified, false, 'the unverified mark survives a restart');

    // The connection-test route clears the mark once the destination answers; drive the same
    // registry call the route makes (a verdict needs a reachable vendor, which a unit test
    // must not depend on) and check the projection the page reads.
    assert.ok(reopened.ctx.registry.get(id), 'the record is readable through the service registry');
    reopened.ctx.registry.markUpstreamVerified(id);

    const after = await rowOf(reopened, id);
    assert.notEqual(after.upstreamVerified, false, 'a verified binding no longer shows the chip');
    assert.equal(after.upstream.baseUrl, 'https://llm.corp.example/v1', 'verifying does not disturb the binding');
  } finally {
    await reopened.close();
  }
});
}

// ---- cloakDestinationUnverified.test.js ----
{
/** WP5 (owner 3A 2026-12-07): cloakOneKey used
 *  to SKIP a key whose destination does not resolve, so the credential/binding never landed
 *  and F03-4's store-unverified contract (the three other routes at server.js:1742, 2285,
 *  2768 all honor it) was contradicted. New: destination-unresolved (and ONLY unresolved -
 *  private / unresolvable-public stays a refusal, F03-5) stores the binding with
 *  verified:false + verifyError, logs apps-cloak-destination-unverified, and per owner
 *  decision 3A ALSO writes the config unverified so the app runs through the proxy lane
 *  offline. A rejected key writes NOTHING (a bad key still refuses everything). */

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { Readable } = require('node:stream');
const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminFetch } = require('../helpers/servers');

const CONTEXT = 'HERMES_CUSTOM_RIVER_AI_API_KEY';
const BASE_VAR = 'HERMES_CUSTOM_RIVER_AI_BASE_URL';
const KEY = 'sk-dead-dns-0123456789abcd';
const DEAD_HOST_URL = 'https://dead.example/v1';

function makeAppRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-dest-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const appDir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(appDir, { recursive: true });
  return { root, appDir };
}

const envPath = (appDir) => path.join(appDir, '.env');

async function scanKeys(svc) {
  const res = await adminFetch(svc, 'GET', '/admin/apps/scan');
  assert.equal(res.status, 200);
  const body = await res.json();
  const keys = [];
  for (const app of body.apps || []) {
    for (const cfg of app.configs || []) {
      for (const k of cfg.keys || []) keys.push({ app: app.id, ...k });
    }
  }
  return keys;
}

const enotfound = () => {
  const err = new Error('getaddrinfo ENOTFOUND');
  err.code = 'ENOTFOUND';
  return err;
};

test('Hermes reports DNS failure after a local OpenRouter models response', async t => {
  const { root, appDir } = makeAppRoot(t);
  const original = 'OPENROUTER_API_KEY=sk-or-v1-' + '8'.repeat(64) + '\n';
  fs.writeFileSync(envPath(appDir), original);
  fs.writeFileSync(path.join(appDir, 'config.yaml'), 'providers:\n  openrouter:\n    key_env: OPENROUTER_API_KEY\n');
  fs.writeFileSync(path.join(appDir, 'models_dev_cache.json'), JSON.stringify({
    openrouter: { id: 'openrouter', api: 'https://openrouter.ai/api/v1', models: {} },
  }));
  const svc = await startTestService({
    appScanRoots: [root], autoPlantDecoys: false, dnsLookup: async () => { throw enotfound(); },
  });
  t.after(() => svc.close());
  const key = (await scanKeys(svc)).find(k => k.app === 'hermes' && k.kind === 'raw');
  assert.ok(key?.targetId);
  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-all', { body: JSON.stringify({ targets: [key.targetId] }) });
  assert.equal(res.status, 200);
  const [entry] = (await res.json()).results;
  assert.equal(entry.status, 'skipped');
  assert.equal(entry.error, 'destination-unresolved');
  assert.equal(fs.readFileSync(envPath(appDir), 'utf8'), original);
});

test('WP5: dead-DNS destination stores the binding unverified AND writes the config for the proxy lane', async (t) => {
  const { root, appDir } = makeAppRoot(t);
  fs.writeFileSync(envPath(appDir), `${CONTEXT}=${KEY}\n${BASE_VAR}=${DEAD_HOST_URL}\n`);
  const svc = await startTestService({ appScanRoots: [root], dnsLookup: async () => { throw enotfound(); }, autoPlantDecoys: false });
  t.after(() => svc.close());

  const keys = await scanKeys(svc);
  const k = keys.find(x => x.context === CONTEXT);
  assert.ok(k, 'the scan found the key');

  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-all', { body: JSON.stringify({ keyIds: [k.keyId] }) });
  assert.equal(res.status, 200);
  const run = await res.json();
  const entry = run.results[0];
  assert.equal(entry.status, 'cloaked', `transport-unresolved writes the config unverified, never skips (got ${entry.status}: ${entry.error})`);

  // the config points at the proxy lane now: the raw key is a reference, the url is the proxy.
  const envText = fs.readFileSync(envPath(appDir), 'utf8');
  assert.ok(envText.includes(entry.reference), 'the key line holds the reference');
  assert.ok(envText.includes(svc.proxyBaseUrl), 'the app config gains the proxy endpoint');
  assert.ok(!envText.includes(KEY), 'the raw key is gone');

  // the binding lands flagged unverified, with the reason, exactly like the other routes.
  const list = await (await adminFetch(svc, 'GET', '/admin/credentials')).json();
  const row = list.credentials.find(c => c.upstream && c.upstream.baseUrl === DEAD_HOST_URL);
  assert.ok(row, 'the binding landed');
  assert.equal(row.upstreamVerified, false, 'the binding is stored verified:false');
  const raw = svc.ctx.registry.get(row.id);
  assert.equal(raw.upstream.verifyError, 'destination-unresolved', 'the binding carries the verifyError');

  // the unverified event is logged.
  const log = fs.readFileSync(path.join(svc.dataDir, 'audit', 'service.log'), 'utf8');
  assert.ok(log.includes('apps-cloak-destination-unverified'), 'the unverified event is recorded');
});

test('WP5: an auth-rejected key writes NOTHING when the destination is unresolved', async (t) => {
  const { root, appDir } = makeAppRoot(t);
  fs.writeFileSync(envPath(appDir), `${CONTEXT}=${KEY}\n${BASE_VAR}=${DEAD_HOST_URL}\n`);
  const envBefore = fs.readFileSync(envPath(appDir), 'utf8');

  // the resolver is dead only for the bind-time check; the probe's forward leg must reach a
  // vendor that rejects the key, so the gate sees transport-unresolved while auth says no.
  const seen = new Map();
  const dials = [];
  const svc = await startTestService({
    appScanRoots: [root],
    dnsLookup: async (host) => {
      const n = (seen.get(host) || 0) + 1;
      seen.set(host, n);
      if (n === 1) throw enotfound();
      return [{ address: '203.0.113.10', family: 4 }];
    },
    upstreamDial: async (input) => {
      dials.push(input);
      const body = Buffer.from(JSON.stringify({ error: { type: 'authentication_error' } }));
      const fake = new Readable({ read() {} });
      fake.statusCode = 401;
      fake.headers = { 'content-type': 'application/json', 'content-length': String(body.length) };
      fake.push(body);
      fake.push(null);
      return fake;
    },
    autoPlantDecoys: false,
  });
  t.after(() => svc.close());

  const keys = await scanKeys(svc);
  const k = keys.find(x => x.context === CONTEXT);
  assert.ok(k, 'the scan found the key');

  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-all', { body: JSON.stringify({ keyIds: [k.keyId] }) });
  assert.equal(res.status, 200);
  const run = await res.json();
  const entry = run.results[0];
  assert.ok(dials.length > 0, 'the probe reached the vendor (the reject verdict is real)');
  assert.equal(entry.status, 'skipped', `a rejected key refuses everything (got ${entry.status})`);
  assert.match(String(entry.error), /auth-rejected/, 'the skip reason is the auth verdict');
  assert.equal(fs.readFileSync(envPath(appDir), 'utf8'), envBefore, 'nothing is written to the app config');
});

test('WP5: a probe record with NO authVerdict writes NOTHING when the destination is unresolved', async (t) => {
  const { root, appDir } = makeAppRoot(t);
  fs.writeFileSync(envPath(appDir), `${CONTEXT}=${KEY}\n${BASE_VAR}=${DEAD_HOST_URL}\n`);
  const envBefore = fs.readFileSync(envPath(appDir), 'utf8');
  const svc = await startTestService({ appScanRoots: [root], dnsLookup: async () => { throw enotfound(); }, autoPlantDecoys: false });
  t.after(() => svc.close());

  const keys = await scanKeys(svc);
  const k = keys.find(x => x.context === CONTEXT);
  assert.ok(k, 'the scan found the key');

  // debug review F3: the vault lookup for the freshly created reference misses, so the probe
  // substitutes a not-routable record that carries no authVerdict. No auth was evaluated, so a
  // missing field must never be read as "not rejected" and let the write through.
  const reg = svc.ctx.registry;
  const known = new Set(reg.list().map(r => r.reference));
  const realGet = reg.getByReference.bind(reg);
  reg.getByReference = (ref) => (known.has(ref) ? realGet(ref) : undefined);
  t.after(() => { reg.getByReference = realGet; });

  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-all', { body: JSON.stringify({ keyIds: [k.keyId] }) });
  assert.equal(res.status, 200);
  const run = await res.json();
  const entry = run.results[0];
  assert.equal(entry.status, 'skipped', `a missing probe record refuses the write (got ${entry.status})`);
  assert.match(String(entry.error), /not-routable|reference-missing/, 'the skip reason names the missing reference');
  assert.equal(fs.readFileSync(envPath(appDir), 'utf8'), envBefore, 'nothing is written to the app config');

  // store-unverified (WP5) is not weakened by the gate: the binding still lands flagged false.
  const list = await (await adminFetch(svc, 'GET', '/admin/credentials')).json();
  const row = list.credentials.find(c => c.upstream && c.upstream.baseUrl === DEAD_HOST_URL);
  assert.ok(row, 'the binding landed');
  assert.equal(row.upstreamVerified, false, 'the binding is stored verified:false');
});
}

// ---- commentedOverride.test.js ----
{
/** WP6: the commented-override URL was never
 *  reachable. extractEnv folded the commented vendor URL away whenever an active URL won, so
 *  a config whose ACTIVE url is the proxy lane had no destination at all and computeRouting's
 *  raw-at-proxy repair skipped with no-vendor-destination-known. New: the commented candidate
 *  (altWeakUrl / altWeakLine) survives beside the active one, and when the active URL is a
 *  proxy URL (never a plain loopback URL: that is a real local vendor, debug F1) and the
 *  commented candidate is a real vendor URL, the aggregator reports the COMMENT as the
 *  base URL source (baseUrl + baseUrlWeak + baseUrlLine), through
 *  the existing baseUrlWeak channel. the raw-at-proxy repair can then rebind: the destination
 *  is the vendor URL, not the proxy. invariants kept: the drift chips classify on what the
 *  app reads (the active line), urlConflictSkip and slot inheritance decide the rest. */

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { Readable } = require('node:stream');
const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminFetch } = require('../helpers/servers');

const CONTEXT = 'HERMES_CUSTOM_RIVER_AI_API_KEY';
const BASE_VAR = 'HERMES_CUSTOM_RIVER_AI_BASE_URL';
const KEY = 'sk-comment-ovr-0123456789abcdef';
const VENDOR_URL = 'https://vendor.example/v1';
const COMMENT = `# ${BASE_VAR}=${VENDOR_URL}`;
const LOCAL_URL = 'http://localhost:11434/v1';

function makeAppRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-comment-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const appDir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(appDir, { recursive: true });
  return { root, appDir };
}

const envPath = (appDir) => path.join(appDir, '.env');

// the app reads the proxy lane actively; the vendor survives only as a commented override.
function writeConfig(appDir, proxyBaseUrl) {
  fs.writeFileSync(envPath(appDir), `${CONTEXT}=${KEY}\n${BASE_VAR}=${proxyBaseUrl}/v1\n${COMMENT}\n`);
}

async function scanKeys(svc) {
  const res = await adminFetch(svc, 'GET', '/admin/apps/scan');
  assert.equal(res.status, 200);
  const body = await res.json();
  const keys = [];
  for (const app of body.apps || []) {
    for (const cfg of app.configs || []) {
      for (const k of cfg.keys || []) keys.push({ app: app.id, ...k });
    }
  }
  return keys;
}

// public DNS for the vendor name; the dial stands in for the vendor itself.
async function startVendorLane(t, { root }) {
  const dials = [];
  const svc = await startTestService({
    appScanRoots: [root],
    dnsLookup: async () => [{ address: '203.0.113.10', family: 4 }],
    upstreamDial: async (input) => {
      dials.push(input);
      const body = Buffer.from(JSON.stringify({ models: [] }));
      const fake = new Readable({ read() {} });
      fake.statusCode = 200;
      fake.headers = { 'content-type': 'application/json', 'content-length': String(body.length) };
      fake.push(body);
      fake.push(null);
      return fake;
    },
    autoPlantDecoys: false,
  });
  t.after(() => svc.close());
  return { svc, dials };
}

test('WP6: the inventory reports the commented vendor as the base URL source', async (t) => {
  const { root, appDir } = makeAppRoot(t);
  const { svc } = await startVendorLane(t, { root });
  writeConfig(appDir, svc.proxyBaseUrl);

  const keys = await scanKeys(svc);
  const k = keys.find(x => x.context === CONTEXT);
  assert.ok(k, 'the scan found the key');
  assert.equal(k.baseUrl, VENDOR_URL, 'baseUrl is the commented vendor url, not the proxy');
  assert.equal(k.baseUrlWeak, true, 'the source rides the existing baseUrlWeak channel');
  assert.equal(k.baseUrlLine, COMMENT, 'baseUrlLine is the comment line, for the cloak re-point');
  // the drift chip classifies on what the app READS (the active proxy line): unchanged.
  assert.equal(k.status, 'mismatch-raw-proxy', 'raw key + active proxy url is still the raw-at-proxy drift');
});

test('WP6: the cloak rebinds through the commented vendor URL, not the proxy', async (t) => {
  const { root, appDir } = makeAppRoot(t);
  const { svc, dials } = await startVendorLane(t, { root });
  writeConfig(appDir, svc.proxyBaseUrl);

  const keys = await scanKeys(svc);
  const k = keys.find(x => x.context === CONTEXT);
  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-all', { body: JSON.stringify({ keyIds: [k.keyId] }) });
  assert.equal(res.status, 200);
  const run = await res.json();
  const entry = run.results[0];
  assert.equal(entry.status, 'cloaked', `the commented override supplies the destination (got ${entry.status}: ${entry.error})`);

  assert.equal(dials.length, 0);
  await adminFetch(svc, 'POST', '/admin/credentials/' + entry.credentialId + '/test');
  const vendorDial = dials.find(d => String(d.target.host) === 'vendor.example');
  assert.ok(vendorDial, 'the probe/cloak path used the vendor URL as the destination');
  assert.ok(!dials.some(d => String(d.target.host).startsWith('127.0.0.1')), 'the proxy was never dialed as a destination');

  const envText = fs.readFileSync(envPath(appDir), 'utf8');
  assert.ok(envText.includes(entry.reference), 'the key line holds the reference');
  assert.ok(!envText.includes(VENDOR_URL), 'the commented override was re-pointed whole (no value-only swap in a comment)');
  const activeLines = envText.split('\n').filter(l => l.trim() === `${BASE_VAR}=${svc.proxyBaseUrl}/v1`);
  assert.equal(activeLines.length, 2, 'the comment became an active proxy assignment (the app default is overridden)');
});

test('WP6: a loopback active url is a real local vendor, the comment never promotes (debug F1)', async (t) => {
  const { root, appDir } = makeAppRoot(t);
  const { svc } = await startVendorLane(t, { root });
  // the active line names a genuine local vendor; the remote vendor survives only as a comment.
  fs.writeFileSync(envPath(appDir), `${CONTEXT}=${KEY}\n${BASE_VAR}=${LOCAL_URL}\n${COMMENT}\n`);

  const keys = await scanKeys(svc);
  const k = keys.find(x => x.context === CONTEXT);
  assert.ok(k, 'the scan found the key');
  assert.equal(k.baseUrl, LOCAL_URL, 'baseUrl stays the active loopback url, not the commented remote one');
  assert.equal(k.baseUrlWeak, false, 'no promotion marker: loopback is not the proxy lane (plan WP6 sanctions proxy only)');
  assert.equal(k.baseUrlLine, null, 'the comment line is never the re-point source');
});
}

// ---- a deleted key never comes back through a cloak response scan ----
{
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminFetch, adminCreate } = require('../helpers/servers');

const KEY_A = 'sk-dead-a-0123456789abcdef';
const KEY_B = 'sk-dead-b-0123456789abcdef';
const CTX_A = 'HERMES_GONE_API_KEY';
const CTX_B = 'HERMES_EXTRA_API_KEY';

test('a deleted key is absent from the scan returned by a later cloak', async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-resurrect-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const appDir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(appDir, { recursive: true });
  const env = path.join(appDir, '.env');
  fs.writeFileSync(env, `${CTX_A}=${KEY_A}\n${CTX_B}=${KEY_B}\nHERMES_EXTRA_BASE_URL=https://dead.example/v1\n`);
  const svc = await startTestService({
    appScanRoots: [root], autoPlantDecoys: false,
    dnsLookup: async () => { const e = new Error('getaddrinfo ENOTFOUND'); e.code = 'ENOTFOUND'; throw e; },
  });
  t.after(() => svc.close());

  const scanKeys = async () => {
    const body = await (await adminFetch(svc, 'GET', '/admin/apps/scan')).json();
    return (body.apps || []).flatMap(app => (app.configs || []).flatMap(c => c.keys || []));
  };
  const keys = await scanKeys();
  const b = keys.find(k => k.context === CTX_B);
  assert.ok(b, 'the second key is scanned');
  const credA = await adminCreate(svc, KEY_A, { provider: 'generic' });
  assert.equal((await adminFetch(svc, 'DELETE', `/admin/credentials/${credA.id}`)).status, 200, 'the first key is deleted');

  const res = await adminFetch(svc, 'POST', '/admin/apps/cloak-all', { body: JSON.stringify({ keyIds: [b.keyId] }) });
  assert.equal(res.status, 200);
  const run = await res.json();
  assert.ok(run.scan && Array.isArray(run.scan.apps), 'the response carries a scan');
  const rows = run.scan.apps.flatMap(app => (app.configs || []).flatMap(c => c.keys || []));
  assert.equal(rows.some(k => k.context === CTX_A), false, 'a deleted key never reappears in the returned scan');
});
}
