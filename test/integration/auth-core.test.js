'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: authzMatrix.test.js, componentTokenRemint.test.js, confirmParams.test.js

// ---- authzMatrix.test.js ----
{
/**
 * Authz matrix — the table-driven
 * regression the 2026-11-13 pentest demanded: every privileged route × every scope, one row
 * per route, asserting 403/401 for the wrong identity BEFORE any body validation. "The
 * defect is not one bad handler, it is a missing gate on a growing list of handlers" — this
 * table is the gate list. The pentest chains (token mint → inventory → sweep; ack forgery;
 * shield kill; honeypot mutation) must all die here.
 *
 * Status codes per cell mean:
 *   200/201/202 — the scope may reach the route (200 ok, 202 = tray-confirm pending)
 *   400/404/409 — past auth, failed on body/id/state (reachability PROVEN, honestly)
 *   403         — the scope is refused before anything else happens
 *   401         — no token
 */

const test = require('node:test');
const assert = require('node:assert');
const { startTestService, scopeFetch, adminCreate } = require('../helpers/servers');
const S = require('../fixtures/secrets');

// Each row: [method, path, body, {admin, page, shield, mcp}] — the expected STATUS per scope
// when the call carries that scope's token (or none). Bodies are deliberately minimal: they
// prove reachability (past-auth failures surface as 400/404/409) without mutating anything.
const MATRIX = [
  // ---- reads ----------------------------------------------------------------------------------
  ['GET', '/admin/status', null, { admin: 200, page: 200, shield: 403, mcp: 403 }],
  // security-v2 (2026-11-19): the version drift view — dashboard-only, inform-only.
  ['GET', '/admin/version', null, { admin: 200, page: 200, shield: 403, mcp: 403 }],
  ['GET', '/admin/credentials', null, { admin: 200, page: 200, shield: 200, mcp: 200 }],
  ['GET', '/admin/history', null, { admin: 200, page: 200, shield: 403, mcp: 403 }],
  ['GET', '/admin/apps/scan', null, { admin: 200, page: 200, shield: 403, mcp: 403 }],
  ['GET', '/admin/reveal/state', null, { admin: 200, page: 200, shield: 200, mcp: 200 }],
  ['GET', '/admin/confirm/state', null, { admin: 200, page: 200, shield: 403, mcp: 403 }],
  ['POST', '/admin/service/diagnostics', null, { admin: 200, page: 200, shield: 403, mcp: 403 }],
  // ---- vault writes ----------------------------------------------------------------------------
  ['POST', '/admin/credentials', '{}', { admin: 400, page: 400, shield: 403, mcp: 403 }],
  // Key refresh (the owner-side rotation campaign): admin-only. A page token must never be
  // able to replace a stored key with one the attacker chooses.
  ['POST', '/admin/credentials/cred_000000000000000000000000/refresh', '{}', { admin: 400, page: 403, shield: 403, mcp: 403 }],
  ['POST', '/admin/credentials/cred_000000000000000000000000/refresh', '{"value":"fixture"}', { admin: 404, page: 403, shield: 403, mcp: 403 }],
  ['POST', '/admin/swap', '{}', { admin: 400, page: 400, shield: 400, mcp: 403 }],
  ['POST', '/admin/scrub', '{}', { admin: 400, page: 400, shield: 400, mcp: 403 }],
  // ---- reveal (decoy mode = token-gated; the treasure behind it is shards, Phase 4) ------------
  // A missing record is treated as a real key (fail closed), so page/shield need the broker
  // grant before they even learn whether the id exists; admin bypasses the gate and sees 404.
  ['POST', '/admin/credentials/cred_000000000000000000000000/reveal', '{}', { admin: 404, page: 403, shield: 403, mcp: 403 }],
  // ---- the confirm gate ------------------------------------------------------------------------
  // Tray-channel repair 2026-11-14 let the Shield token go direct (it then hosted the mode
  // switch + decoy rotation); the 2026-11-15 tray cleanup removed those items, so the shield
  // scope is dormant but still accepted. Page keeps its confirm gate; mcp stays out.
  // Plant/bait stay shield-403 (the tray never calls them).
  ['POST', '/admin/reveal/mode', '{"mode":"banana"}', { admin: 400, page: 400, shield: 400, mcp: 403 }],
  // Audit fix 2026-11-20 (finding 4): the confirm binds the body's params, so the body is
  // read before the dialog — a junk body is a 400 for every scope (the page's 202 confirm
  // flow with a real body is covered in confirmParams.test.js and the row below).
  ['POST', '/admin/decoys/plant', 'not-json', { admin: 400, page: 400, shield: 403, mcp: 403 }],
  ['POST', '/admin/decoys/rotate', null, { admin: 200, page: 202, shield: 200, mcp: 403 }],
  ['POST', '/admin/shield/toggle', '{"on":"banana"}', { admin: 400, page: 400, shield: 403, mcp: 403 }],
  ['POST', '/admin/reveal/session/start', null, { admin: 400, page: 400, shield: 403, mcp: 403 }],
  ['POST', '/admin/confirm/ack', '{}', { admin: 403, page: 403, shield: 400, mcp: 403 }],
  // ---- the Shield's own channels ----------------------------------------------------------------
  ['GET', '/admin/shield/command', null, { admin: 403, page: 403, shield: 200, mcp: 403 }],
  ['POST', '/admin/shield/command', '{}', { admin: 400, page: 403, shield: 403, mcp: 403 }],
  ['POST', '/admin/shield/command/ack', '{}', { admin: 403, page: 403, shield: 400, mcp: 403 }],
  // ---- owner-only -------------------------------------------------------------------------------
  ['POST', '/admin/verify-outgoing', '{}', { admin: 200, page: 403, shield: 403, mcp: 403 }],
  ['POST', '/admin/service/restart', null, { admin: 409, page: 403, shield: 403, mcp: 403 }],
  ['POST', '/admin/service/diagnostics', null, { admin: 200, page: 200, shield: 403, mcp: 403 }],
  ['POST', '/admin/credentials/cred_000000000000000000000000/test', null, { admin: 404, page: 404, shield: 403, mcp: 403 }],
  // delete is a PAGE power (confirm-click, no admin hop) — it
  // destroys a secret, never discloses one; reclassify/bind stay admin-only (re-pointing).
  // Unknown id answers 200/deleted:false (idempotent), so page and admin both show 200.
  ['DELETE', '/admin/credentials/cred_000000000000000000000000', null, { admin: 200, page: 200, shield: 403, mcp: 403 }],
  // T3 rewind delete (owner design 2026-11-15): shield-scoped, and the service answers
  // 200/deleted:false for an unknown id (idempotent retry after a crash) — so every allowed
  // scope shows 200. page/mcp never reach the safety rule.
  ['DELETE', '/admin/shield/rewind/cred_000000000000000000000000', null, { admin: 200, page: 403, shield: 200, mcp: 403 }],
];

test('authz matrix: every privileged route refuses every wrong scope before touching anything', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  for (const [method, path, body, expected] of MATRIX) {
    for (const scope of ['none', 'admin', 'page', 'shield', 'mcp']) {
      const res = await scopeFetch(svc, scope, method, path, { body: scope === 'none' ? null : body });
      const want = scope === 'none' ? 401 : expected[scope];
      assert.equal(
        res.status, want,
        `${method} ${path} as ${scope}: expected ${want}, got ${res.status}`,
      );
    }
  }
});

test('credential delete: the dashboard (page scope) deletes on confirm-click — owner ruling 2026-11-18, no admin hop', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);

  const del = await scopeFetch(svc, 'page', 'DELETE', `/admin/credentials/${cred.id}`);
  assert.equal(del.status, 200);
  assert.equal((await del.json()).deleted, true, 'the page token deleted the credential');

  const list = await scopeFetch(svc, 'page', 'GET', '/admin/credentials');
  assert.ok(!JSON.stringify(await list.json()).includes(cred.reference), 'the reference is gone from the vault list');

  const again = await scopeFetch(svc, 'page', 'DELETE', `/admin/credentials/${cred.id}`);
  assert.equal((await again.json()).deleted, false, 'a second delete is idempotent, not an error');
});

test('rewind route (T3, owner design 2026-11-15): deletes a never-used credential, refuses one in use, idempotent on unknown ids', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  // 1. never-used -> deleted, and the record really is gone from the list
  const fresh = await adminCreate(svc, S.SYNTH_OPENAI);
  const del = await scopeFetch(svc, 'shield', 'DELETE', `/admin/shield/rewind/${fresh.id}`);
  assert.equal(del.status, 200);
  assert.deepEqual(await del.json(), { deleted: true });
  const listed = await (await scopeFetch(svc, 'admin', 'GET', '/admin/credentials')).json();
  assert.ok(!listed.credentials.some(c => c.id === fresh.id), 'the record is gone');

  // 2. idempotent: a second delete of the same id answers deleted:false/unknown, not an error
  const again = await scopeFetch(svc, 'shield', 'DELETE', `/admin/shield/rewind/${fresh.id}`);
  assert.equal(again.status, 200);
  assert.deepEqual(await again.json(), { deleted: false, reason: 'unknown' });

  // 3. used -> refused (a rewind must never break an app that already depends on the reference)
  const used = await adminCreate(svc, S.SYNTH_OPENAI, { referenceTag: 'openai' });
  const hit = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
    method: 'POST',
    headers: { authorization: `Bearer ${used.reference}`, 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'x', messages: [] }),
  });
  assert.equal(hit.status, 200);
  const refused = await scopeFetch(svc, 'shield', 'DELETE', `/admin/shield/rewind/${used.id}`);
  assert.equal(refused.status, 200);
  assert.deepEqual(await refused.json(), { deleted: false, reason: 'in_use' });
  const listed2 = await (await scopeFetch(svc, 'admin', 'GET', '/admin/credentials')).json();
  assert.ok(listed2.credentials.some(c => c.id === used.id), 'the used credential survives');
});

test('rewind route (T3): an unknown id-shaped path is a 404, and a non-credential id is refused', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const bogus = await scopeFetch(svc, 'shield', 'DELETE', '/admin/shield/rewind/cred_zzzz');
  assert.equal(bogus.status, 404, 'the route shape is enforced (no wildcard deletion)');
  const other = await scopeFetch(svc, 'shield', 'DELETE', '/admin/shield/rewind/not-an-id');
  assert.equal(other.status, 404);
});

test('authz matrix: the pentest chains die — ack forgery, kill-switch, honeypot mutation', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  // Chain 1 (the tray-gate forgery, DeepSeek's demo): a page-token holder requests the
  // session confirm, then tries to ack it HIMSELF — the ack endpoint refuses every
  // non-shield scope, so the grant never exists and the reveal stays gated.
  await scopeFetch(svc, 'page', 'POST', '/admin/reveal/session/start');
  const forged = await scopeFetch(svc, 'page', 'POST', '/admin/confirm/ack', { body: JSON.stringify({ granted: true, reqId: 'whatever' }) });
  assert.equal(forged.status, 403, 'the page token cannot self-approve the tray confirm');
  const state = await (await scopeFetch(svc, 'page', 'GET', '/admin/confirm/state')).json();
  assert.equal(state.grantKind, null, 'no grant exists after the forged ack attempt');

  // Chain 2 (the kill-switch) — the Shield switch is the MASTER
  // control and NEVER asks (the tray-confirm gate stacked dialogs and the pentest proved
  // the confirm ack was possession-based anyway). The page token toggles DIRECTLY: the
  // request must not produce a pending confirm, and no 'shield-toggle' grant ever exists.
  const fs2 = require('node:fs');
  fs2.writeFileSync(require('node:path').join(svc.dataDir, 'shield.pid'), '999999'); // a dead Shield pid — the stop fails honestly, the test survives
  const kill = await scopeFetch(svc, 'page', 'POST', '/admin/shield/toggle', { body: JSON.stringify({ on: false }) });
  assert.notEqual(kill.status, 202, 'the Shield switch never asks (owner ruling 2026-11-14)');
  const toggleState = await (await scopeFetch(svc, 'page', 'GET', '/admin/confirm/state')).json();
  assert.equal(toggleState.pending && toggleState.pending.kind, undefined, 'no shield-toggle confirm is queued anymore');
  assert.equal(toggleState.grantKind, null, 'no shield-toggle grant exists for a page token');

  // Chain 3 (honeypot mutation): plant/rotate with a page token are pending-confirm only;
  // with the mcp token they are refused outright.
  const plant = await scopeFetch(svc, 'page', 'POST', '/admin/decoys/plant', { body: '{}' });
  assert.equal(plant.status, 202, 'decoy plant is pending-confirm for the page scope');
  const rotMcp = await scopeFetch(svc, 'mcp', 'POST', '/admin/decoys/rotate');
  assert.equal(rotMcp.status, 403, 'the mcp scope cannot rotate the honeypot');

  // The deployment-side chain (pagecap bootstrap) is GONE: the capability endpoint and
  // file no longer exist.
  assert.equal((await fetch(`${svc.baseUrl}/session/client-token`)).status, 404, 'the cap handout endpoint is gone');
  const fs = require('node:fs');
  const path = require('node:path');
  assert.ok(!fs.existsSync(path.join(svc.dataDir, 'pagecap.json')), 'no pagecap.json is written anymore');
});

test('4.1 page token: it expires absolutely, re-mints at the handout, and is loopback-origin only', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  // Same-origin GETs legitimately carry NO Origin header, and that is what the dashboard
  // does — absence must keep working (requiring Origin would break the page).
  assert.equal((await scopeFetch(svc, 'page', 'GET', '/admin/status')).status, 200, 'a tokenless-Origin same-origin call is served');
  const ownOrigin = await scopeFetch(svc, 'page', 'GET', '/admin/status', { headers: { origin: svc.baseUrl } });
  assert.equal(ownOrigin.status, 200, 'this service\u2019s own loopback origin is fine');

  // A PRESENT Origin that is not ours is refused: the token is not honoured off-origin.
  const foreign = await scopeFetch(svc, 'page', 'GET', '/admin/status', { headers: { origin: 'http://evil.example' } });
  assert.equal(foreign.status, 403, 'a foreign Origin is refused');
  assert.equal((await foreign.json()).error, 'page_token_origin_refused');

  // 12 h of wall clock later the token is DEAD — with a legible reason, not a generic 401.
  const realNow = Date.now;
  let now = realNow();
  Date.now = () => now;
  try {
    now += 13 * 60 * 60 * 1000;
    const expired = await scopeFetch(svc, 'page', 'GET', '/admin/status');
    assert.equal(expired.status, 401, 'an expired page token is refused');
    assert.equal((await expired.json()).error, 'page_token_expired', 'the refusal names the reason');

    // A reload re-handshakes: the handout IS the re-mint, so the page comes back to life
    // without a service restart — and the token it replaces stays dead.
    const handout = await (await fetch(`${svc.baseUrl}/session/page-token`)).json();
    assert.match(handout.pageToken, /^[0-9a-f]{64}$/, 'a well-formed token was handed out');
    assert.notEqual(handout.pageToken, svc.pageToken, 'the handout minted a NEW token, not the expired one');
    assert.ok(handout.expiresAt > now, 'the handout says when the new token dies');
    const fresh = await fetch(`${svc.baseUrl}/admin/status`, { headers: { authorization: `Bearer ${handout.pageToken}` } });
    assert.equal(fresh.status, 200, 'the re-minted token serves the page again');
    const stale = await fetch(`${svc.baseUrl}/admin/status`, { headers: { authorization: `Bearer ${svc.pageToken}` } });
    assert.equal(stale.status, 401, 'the replaced token is no longer honoured');
  } finally {
    Date.now = realNow;
  }
});
}

// ---- componentTokenRemint.test.js ----
{
/** Audit 2026-11-22: a corrupt/unreadable component-token file used to re-mint silently —
 *  a Shield or MCP still holding the old persisted token failed auth after the next boot
 *  with no signal at all. The fail-open mint stays (accepted behavior); the SILENCE was the
 *  gap: a corrupt file must fire a security event, a fresh dir must stay quiet. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir, startTestService } = require('../helpers/servers');

function readLog(dataDir) {
  return fs.readFileSync(path.join(dataDir, 'audit', 'service.log'), 'utf8');
}

test('component tokens: a corrupt token file re-mints LOUDLY, not silently', async (t) => {
  const dataDir = makeTempDir('cloak-tok-remint-');
  fs.mkdirSync(path.join(dataDir, 'gates'), { recursive: true });
  // Both persistent copies exist but are unreadable: invalid JSON fires the same catch a
  // failed DPAPI unwrap or an EACCES read would (SyntaxError carries no .code).
  fs.writeFileSync(path.join(dataDir, 'gates', 'shield-token.json'), '{corrupt json');
  fs.writeFileSync(path.join(dataDir, 'gates', 'mcp-token.json'), '{"format":"dpapi-v1",');
  const svc = await startTestService({ dataDir });
  t.after(() => svc.close());

  const log = readLog(dataDir);
  assert.match(log, /security:component-token-remint/, 'the re-mint is logged as a security event');
  assert.match(log, /"component":"shield"/, 'the event names the shield component');
  assert.match(log, /"component":"mcp"/, 'the event names the mcp component');
  // The mint behavior itself is unchanged: the boot still produced usable tokens.
  assert.match(svc.shieldToken, /^[0-9a-f]{64}$/, 'a fresh 32-byte shield token was minted');
  assert.match(svc.mcpToken, /^[0-9a-f]{64}$/, 'a fresh 32-byte mcp token was minted');
});

test('component tokens: a fresh data dir mints quietly (first boot is not an incident)', async (t) => {
  const svc = await startTestService({});
  t.after(() => svc.close());
  assert.match(svc.shieldToken, /^[0-9a-f]{64}$/, 'the fresh boot minted a shield token');
  assert.doesNotMatch(readLog(svc.dataDir), /security:component-token-remint/,
    'no re-mint event on a first boot — ENOENT stays quiet');
});
}

// ---- confirmParams.test.js ----
{
/** Audit fix 2026-11-20 (findings 4 + 18): the confirm grant binds KIND AND PARAMS — the
 *  human approved one specific action, so a page must not spend the grant on different
 *  parameters (an approved reveal-mode switch replayed with the opposite mode, or an empty
 *  plant approval executed with a body). A pending confirm also EXPIRES (10 minutes)
 *  instead of staying answerable forever. */

const test = require('node:test');
const assert = require('node:assert');
const { makeTempDir, startTestService } = require('../helpers/servers');

function page(svc, method, p, body = null) {
  return fetch(`${svc.baseUrl}${p}`, {
    method,
    headers: { authorization: `Bearer ${svc.pageToken}`, ...(body ? { 'content-type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
}

async function shieldAckPendingConfirm(svc) {
  // The Shield's side: read the command channel (the confirm command carries the reqId),
  // then ack the dialog grant with the Shield's own token.
  const poll = await fetch(`${svc.baseUrl}/admin/shield/command`, { headers: { authorization: `Bearer ${svc.shieldToken}` } });
  const body = await poll.json();
  const cmd = body.command;
  assert.ok(cmd && cmd.action === 'action-confirm', `the confirm command is pending (got ${JSON.stringify(body)})`);
  const ack = await fetch(`${svc.baseUrl}/admin/confirm/ack`, {
    method: 'POST',
    headers: { authorization: `Bearer ${svc.shieldToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ granted: true, reqId: cmd.reqId }),
  });
  assert.equal(ack.status, 200);
  return cmd;
}

async function revealState(svc) {
  return (await (await page(svc, 'GET', '/admin/reveal/state')).json());
}

test('reveal-mode: a page grant for one mode cannot execute the opposite mode', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  const first = await page(svc, 'POST', '/admin/reveal/mode', { mode: 'tray' });
  assert.equal(first.status, 202, 'the page request goes to the tray confirm');
  await shieldAckPendingConfirm(svc);

  // The retry must carry EXACTLY the approved params; the opposite mode asks again and
  // executes nothing.
  const wrong = await page(svc, 'POST', '/admin/reveal/mode', { mode: 'decoy' });
  assert.equal(wrong.status, 202, 'the mismatched mode re-asks the dialog');
  assert.equal((await revealState(svc)).mode, 'decoy', 'the mode is unchanged while the wrong retry waits');

  const right = await page(svc, 'POST', '/admin/reveal/mode', { mode: 'tray' });
  assert.equal(right.status, 200, 'the approved mode executes');
  assert.equal((await revealState(svc)).mode, 'tray', 'the approved mode is live');
});

test('decoys-plant: the grant binds the exact providers/count it approved', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  const ask = await page(svc, 'POST', '/admin/decoys/plant', { count: 1 });
  assert.equal(ask.status, 202, 'the plant goes to the tray confirm');
  const before = (await (await page(svc, 'GET', '/admin/status')).json()).decoyCount;
  await shieldAckPendingConfirm(svc);

  // The human approved ONE plain decoy; a different batch must not execute.
  const sneaky = await page(svc, 'POST', '/admin/decoys/plant', { count: 12, providers: ['google'] });
  assert.equal(sneaky.status, 202, 'the mismatched batch re-asks');
  const afterSneak = (await (await page(svc, 'GET', '/admin/status')).json()).decoyCount;
  assert.equal(afterSneak, before, 'nothing was planted behind the human\'s approval');

  const honest = await page(svc, 'POST', '/admin/decoys/plant', { count: 1 });
  assert.equal(honest.status, 200, 'the approved batch executes');
  assert.equal((await (await page(svc, 'GET', '/admin/status')).json()).decoyCount, before + 1, 'exactly the approved decoy landed');
});

test('pendingConfirm: expires after 10 minutes instead of staying answerable forever', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  const ask = await page(svc, 'POST', '/admin/reveal/mode', { mode: 'tray' });
  assert.equal(ask.status, 202, 'the confirm is requested');
  const state = await (await page(svc, 'GET', '/admin/confirm/state')).json();
  assert.ok(state.pending, 'the confirm pends for the dialog');
  const poll = await fetch(`${svc.baseUrl}/admin/shield/command`, { headers: { authorization: `Bearer ${svc.shieldToken}` } });
  const cmd = (await poll.json()).command;
  assert.ok(cmd && cmd.reqId, 'the confirm command rode the channel with its reqId');

  // Advance the service's clock past the 10-minute TTL (the service shares this process,
  // so Date.now is the only clock the confirm gate sees): the pending view clears AND the
  // expired confirm cannot be granted even with the right reqId.
  const realNow = Date.now;
  try {
    Date.now = () => realNow() + 11 * 60 * 1000;
    const expired = await (await page(svc, 'GET', '/admin/confirm/state')).json();
    assert.equal(expired.pending, null, 'an expired confirm is not pending');
    const ack = await fetch(`${svc.baseUrl}/admin/confirm/ack`, {
      method: 'POST',
      headers: { authorization: `Bearer ${svc.shieldToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ granted: true, reqId: cmd.reqId }),
    });
    assert.equal(ack.status, 200);
  } finally {
    Date.now = realNow;
  }
  const grant = await (await page(svc, 'GET', '/admin/confirm/state')).json();
  assert.equal(grant.grantKind, null, 'no grant was minted from an expired confirm');
});
}

{
const test = require('node:test');
const assert = require('node:assert/strict');
const { startTestService, scopeFetch } = require('../helpers/servers');

test('approval lifecycle: deduplicate, invalidate stale answers and expire at poll', async t => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const call = async (scope, method, path, data) => (await scopeFetch(svc, scope, method, path,
    data ? { body: JSON.stringify(data) } : {})).json();
  const poll = () => call('shield', 'GET', '/admin/shield/command');
  const state = () => call('page', 'GET', '/admin/confirm/state');
  const ask = mode => call('page', 'POST', '/admin/reveal/mode', { mode, source: 'spoof', consumer: 'fake' });
  const ack = (reqId, granted, outcome) => call('shield', 'POST', '/admin/confirm/ack', { reqId, granted, outcome });
  await ask('tray');
  const first = (await poll()).command;
  await ask('tray');
  assert.equal((await poll()).pendingCommands, 1);
  assert.equal(first.source, 'page');
  assert.equal((await state()).pending.label, first.label);
  assert.ok(!JSON.stringify(await state()).includes(first.reqId));
  await ask('decoy');
  const second = (await poll()).command;
  assert.notEqual(second.reqId, first.reqId);
  await ack(first.reqId, true);
  assert.equal((await state()).grantKind, null);
  assert.equal((await state()).last.status, 'invalidated');
  await ack(second.reqId, false);
  assert.equal((await state()).last.status, 'denied');
  await ask('tray');
  await ack((await poll()).command.reqId, false, 'cancelled');
  assert.equal((await state()).last.status, 'cancelled');
  await ask('tray');
  const now = Date.now;
  try {
    Date.now = () => now() + 660000;
    assert.equal((await poll()).command, null);
    assert.equal((await state()).last.status, 'expired');
  } finally { Date.now = now; }
  await ask('tray');
  const cmd = (await poll()).command;
  await ack(cmd.reqId, true);
  assert.equal((await state()).last.status, 'approved');
  await ask('tray');
  await ack(cmd.reqId, true);
  assert.equal((await state()).last.status, 'consumed');
  assert.equal((await state()).grantKind, null);
});
}
