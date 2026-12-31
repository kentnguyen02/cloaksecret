'use strict';
const TEST_SECRETS = require('../fixtures/secrets');

// one file per subject (fewer test files, same tests).
// merged, in order, from: appAddReload.test.js, appIcons.test.js, appInspectReport.test.js, appInventoryProvider.test.js, appLedgerNewApps.test.js, appLedgerWriteCap.test.js, appReloadPrune.test.js, appWipeTrigger.test.js, ownerAppsStore.test.js, ownerRowMerge.test.js, reinitRefusal.test.js

// ---- appAddReload.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

// Owner add-and-reload (docs/owner-add-and-reload.md) — the pure model behind the
// add-app tile/popup and the deck footer reload button. Same extraction style as
// appRowChip.test.js: the pure-logic block in composer.js must stay DOM-free.
const composerSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
const pureStart = composerSrc.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
const pureEnd = composerSrc.indexOf('// ---- end pure-logic (unit-tested) ----');
assert.ok(pureStart !== -1 && pureEnd > pureStart, 'the pure-logic block exists in composer.js');
const { switchboardModel, acResolvedDir, acInspectRows } =
  new Function(composerSrc.slice(pureStart, pureEnd) + '\nreturn { switchboardModel, acResolvedDir, acInspectRows };')();

const OPTS = { picked: new Set(), focusedId: null, tierFilter: 'all' };
const ADD = '__add__';
function app(over) {
  return Object.assign({
    id: 'a1', name: 'App', icon: '<svg/>', tier: 'builtin', configEditable: true,
    state: 'actionable', missing: false, pickable: true, configs: [],
  }, over);
}
const mk = (n) => Array.from({ length: n }, (_, i) => app({ id: 'n' + i, name: 'App ' + i }));

// ---- build item 1: the '+' tile ------------------------------------------------------

test('bank slots: __add__ leads EVERY bank and app tiles shift one slot right', () => {
  const b0 = switchboardModel(mk(20), { ...OPTS, bank: 0 }).banks;
  assert.equal(b0.total, 3);
  assert.equal(b0.slots[0].id, ADD, 'slot 0 of bank 1 is the add tile');
  assert.equal(b0.slots[0].add, true);
  assert.deepEqual(b0.slots.map(k => k.id), [ADD, 'n0', 'n1', 'n2', 'n3', 'n4', 'n5', 'n6', 'n7']);
  const b1 = switchboardModel(mk(20), { ...OPTS, bank: 1 }).banks;
  assert.deepEqual(b1.slots.map(k => k.id), [ADD, 'n8', 'n9', 'n10', 'n11', 'n12', 'n13', 'n14', 'n15']);
  const b2 = switchboardModel(mk(20), { ...OPTS, bank: 2 }).banks;
  assert.deepEqual(b2.slots.map(k => k.id), [ADD, 'n16', 'n17', 'n18', 'n19']);
  // 8 apps per bank: 20 apps need 3 banks, the last one is short.
  assert.equal(9 - b2.slots.length, 4, 'the rest of the last bank stays empty sockets');
});

test('__add__ is never counted, never in the stepper, never pickable', () => {
  const apps = mk(13);
  const m = switchboardModel(apps, { ...OPTS, bank: 0 });
  // The deck stepper walks keycaps: "13 apps on this machine" stays 13.
  assert.equal(m.keycaps.length, 13);
  assert.ok(m.keycaps.every(k => k.id !== ADD), 'the tile never enters the stepper list');
  assert.ok(!m.banks.slots.slice(1).some(k => k.id === ADD), 'the tile appears once per bank');
  // Tier chip counts derive from the app list; the tile adds nothing.
  assert.deepEqual(m.chips.map(c => [c.id, c.count]), [
    ['all', 13], ['custom', 0], ['builtin', 13], ['uncloak', 0], ['technical', 0],
  ]);
  // Never pickable, and its deck never opens (it has no deck).
  const tile = m.banks.slots[0];
  assert.equal(tile.selectable, false);
  assert.equal(tile.focusable, false);
  assert.equal(tile.picked, false);
  const focusAdd = switchboardModel(apps, { ...OPTS, focusedId: ADD });
  assert.equal(focusAdd.deck, null, '__add__ can never become a focused deck');
});

// ---- build items 4 + 6: deck.wiped drives the reload visibility ---------------------

test('deck.wiped is the boolean the DOM maps to reload-button visibility', () => {
  const live = switchboardModel([app({ id: 'a1' })], { ...OPTS, focusedId: 'a1' }).deck;
  assert.equal(live.wiped, false, 'a healthy app keeps the button hidden');
  const wiped = switchboardModel([app({ id: 'a1', wiped: true })], { ...OPTS, focusedId: 'a1' }).deck;
  assert.equal(wiped.wiped, true, 'an externally wiped app arms the button');
});

test('missing rows contribute wiped (seam: missing rows carry wiped:true too)', () => {
  const gone = switchboardModel([app({ id: 'a1', missing: true, wiped: true })], { ...OPTS, focusedId: 'a1' }).deck;
  assert.equal(gone.wiped, true);
  // Belt to the seam contract: wipe rule (a) is app.missing itself, so even a row
  // that lost the explicit flag still arms the button.
  const bare = switchboardModel([app({ id: 'a1', missing: true })], { ...OPTS, focusedId: 'a1' }).deck;
  assert.equal(bare.wiped, true);
});

// ---- build item 5: focus vs pick ----------------------------------------------------

test('wiped/missing rows are FOCUSABLE but never PICKABLE; healthy rows stay both', () => {
  const m = switchboardModel([
    app({ id: 'w', wiped: true }),
    app({ id: 'g', missing: true, wiped: true }),
    app({ id: 'ok' }),
  ], OPTS);
  const byId = Object.fromEntries(m.keycaps.map(k => [k.id, k]));
  for (const id of ['w', 'g']) {
    assert.equal(byId[id].focusable, true, id + ' must reach its deck and the reload button');
    assert.equal(byId[id].selectable, false, id + ' must never be tickable for cloaking');
  }
  assert.equal(byId.ok.focusable, true);
  assert.equal(byId.ok.selectable, true);
  // The existing tier rules stand untouched alongside the wipe gate.
  const tiers = switchboardModel([
    app({ id: 'unc', tier: 'uncloak' }),
    app({ id: 'det', state: 'detected' }),
  ], OPTS);
  for (const k of tiers.keycaps) {
    assert.equal(k.focusable, true);
    assert.equal(k.selectable, false);
  }
});

// ---- build item 3: the drop resolver ------------------------------------------------

test('drop resolver: configCandidates[0] wins, then targetPath/installDir fallbacks', () => {
  assert.deepEqual(
    acResolvedDir({ kind: 'lnk', configCandidates: ['C:/x/cfg.json', 'C:/y/cfg.json'], targetPath: 'C:/x/app.exe' }),
    { dir: 'C:/x/cfg.json', note: '' },
  );
  assert.deepEqual(
    acResolvedDir({ kind: 'exe', targetPath: 'C:/x/app.exe', installDir: 'C:/x' }),
    { dir: 'C:/x/app.exe', note: '' },
  );
  assert.deepEqual(acResolvedDir({ kind: 'lnk', installDir: 'C:/x' }), { dir: 'C:/x', note: '' });
});

test('drop resolver: uwp/unknown leave the field empty with the honest note', () => {
  const NOTE = 'shortcut could not be resolved \u2014 paste the app directory';
  assert.deepEqual(acResolvedDir({ kind: 'uwp', configCandidates: ['C:/uwp/cfg'] }), { dir: '', note: NOTE });
  assert.deepEqual(acResolvedDir({ kind: 'unknown' }), { dir: '', note: NOTE });
  assert.deepEqual(acResolvedDir(null), { dir: '', note: NOTE });
});

// ---- build item 2: the inspect report -----------------------------------------------

test('inspect report rows: rel/format/size/slots/pair/write only — never content', () => {
  const m = acInspectRows({
    dir: 'C:/x', found: true,
    files: [
      { rel: 'config.yaml', format: 'env+yaml', size: 128, slots: { key: true, url: true },
        pair: { provider: 'openai', baseUrl: 'https://api.openai.com/v1' }, write: 'candidate' },
      { rel: 'auth.json', format: 'json', size: 64, slots: { key: true, url: false },
        pair: null, write: 'unsupported' },
    ],
    verdict: { state: 'actionable', pairProven: true, insertable: true },
  });
  assert.equal(m.found, true);
  assert.equal(m.confirmable, true);
  assert.deepEqual(m.rows[0], {
    rel: 'config.yaml', format: 'env+yaml', size: 128,
    key: true, url: true,
    pair: { provider: 'openai', baseUrl: 'https://api.openai.com/v1' },
    writable: true,
  });
  assert.equal(m.rows[1].writable, false, "write:'unsupported' means Cloak cannot write here");
  assert.equal(m.rows[1].pair, null);
});

test('inspect report: zero-found is the honest nothing-found state, no confirm', () => {
  for (const r of [null, {}, { found: false, files: [] }, { dir: 'C:/wrong', found: true, files: [] }]) {
    const m = acInspectRows(r);
    assert.equal(m.confirmable, false, JSON.stringify(r));
    assert.deepEqual(m.rows, []);
  }
});
}

// ---- appIcons.test.js ----
{
// Path A icon resolution: an
// app's logo comes from the app's own machine at scan time — catalog embedded SVGs
// win, cached extractions are reused, a miss marker means "the app carries no icon"
// and is never retried. No letters, no crafted art, no network.
//
// WU-7 contract (cleanse, 2026-11-27): extraction is BACKGROUND work. The request
// call reads the cache and enqueues jobs; it never spawns and never mutates rows
// after returning. Verdict effects land in files only; the NEXT call sees them.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { resolveAppIcons, iconFile, missFile, iconQueueIdle } = require('../../src/service/appIcons');

const PNG_BYTES = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47]), Buffer.alloc(8, 0x0a)]);

function tmp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'icon-path-a-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** A fake spawn for defaultRunPs verdict coverage (no PowerShell). Returns the child
 *  shape defaultRunPs uses; `script` drives the outcome by emitting stdout + close.
 *  On 'ok' it also writes the PNG to the -Out path, exactly like the real extractor. */
function fakeSpawn(script) {
  const state = { calls: 0, args: null };
  const spawnImpl = (cmd, args) => {
    state.exe = cmd;
    state.calls += 1;
    state.args = args;
    const out = args.indexOf('-Out') >= 0 ? args[args.indexOf('-Out') + 1] : null;
    const handlers = {};
    const child = {
      stdout: { on: (ev, fn) => { handlers['stdout:' + ev] = fn; } },
      on: (ev, fn) => { handlers[ev] = fn; },
      kill: () => {},
      unref: () => {},
    };
    setImmediate(() => {
      if (script.throwOnSpawn) { if (handlers.error) handlers.error(new Error('spawn EPERM')); return; }
      if (script.text === 'ok' && out) {
        fs.mkdirSync(path.dirname(out), { recursive: true });
        fs.writeFileSync(out, PNG_BYTES);
      }
      if (script.text != null && handlers['stdout:data']) handlers['stdout:data'](Buffer.from(script.text));
      if (handlers.close) handlers.close(0);
    });
    return child;
  };
  return { state, spawnImpl };
}

test('path A: cached PNG is reused as a data URI and the extractor is not called', (t) => {
  const dir = tmp(t);
  fs.mkdirSync(path.join(dir, 'icons'), { recursive: true });
  fs.writeFileSync(iconFile(dir, 'hermes'), PNG_BYTES);
  let calls = 0;
  const app = { id: 'hermes', name: 'Hermes', icon: null, configs: [] };
  const enqueued = resolveAppIcons(dir, [app], { runPs: () => { calls += 1; return 'ok'; } });
  assert.equal(enqueued, 0);
  assert.equal(calls, 0, 'the cache answers, no extraction');
  assert.ok(app.icon.startsWith('data:image/png;base64,'), 'the icon is a PNG data URI');
});

test('path A: a catalog SVG is never replaced by an extraction', (t) => {
  const dir = tmp(t);
  let calls = 0;
  const app = { id: 'claude-code', name: 'Claude Code', icon: '<svg>official</svg>', configs: [] };
  resolveAppIcons(dir, [app], { runPs: () => { calls += 1; return 'ok'; } });
  assert.equal(calls, 0);
  assert.equal(app.icon, '<svg>official</svg>', 'the official embedded SVG wins');
});

test('path A: the request call enqueues only — rows are never mutated after it returns', async (t) => {
  const dir = tmp(t);
  const runPs = (root, name, out) => {
    fs.mkdirSync(path.dirname(out), { recursive: true });
    fs.writeFileSync(out, PNG_BYTES);
    return 'ok';
  };
  const app = { id: 'qoder', name: 'Qoder', icon: null, configs: [] };
  const enqueued = resolveAppIcons(dir, [app], { runPs });
  assert.equal(enqueued, 1, 'one extraction started');
  assert.equal(app.icon, null, 'the response state is final at return — no late mutation');
  await iconQueueIdle();
  assert.equal(app.icon, null, 'the background job writes FILES only — the handed-over row is untouched');

  const app2 = { id: 'qoder', name: 'Qoder', icon: null, configs: [] };
  const again = resolveAppIcons(dir, [app2], { runPs });
  assert.equal(again, 0, 'the next call reads the cache — no second extraction');
  assert.ok(app2.icon.startsWith('data:image/png;base64,'), 'the extracted icon lands one scan late');
});

test('path A: the miss marker stops every future attempt', async (t) => {
  const dir = tmp(t);
  let calls = 0;
  const runPs = () => { calls += 1; return 'missing'; };
  const app = { id: 'zro', name: 'zro CLI', icon: null, configs: [] };
  resolveAppIcons(dir, [app], { runPs });
  assert.equal(calls, 0, 'nothing runs on the request path');
  await iconQueueIdle();
  assert.equal(calls, 1, 'one extraction attempt, in the background');
  assert.equal(app.icon, null, 'no icon exists — composer renders the generic tile');
  assert.ok(fs.existsSync(missFile(dir, 'zro')), 'the miss marker is written');
  assert.ok(!fs.existsSync(iconFile(dir, 'zro')), 'missing writes no PNG');

  resolveAppIcons(dir, [{ ...app }], { runPs });
  assert.equal(calls, 1, 'a marked app is never re-extracted');
});

test('path A: an extraction ERROR is retryable — no marker, retried next scan', async (t) => {
  const dir = tmp(t);
  let calls = 0;
  const runPs = () => { calls += 1; return 'error'; };
  const app = { id: 'hermes', name: 'Hermes', icon: null, configs: [] };
  resolveAppIcons(dir, [app], { runPs });
  await iconQueueIdle();
  assert.equal(calls, 1);
  assert.ok(!fs.existsSync(missFile(dir, 'hermes')), 'an error must NEVER write the icon-less marker');
  resolveAppIcons(dir, [{ ...app }], { runPs });
  await iconQueueIdle();
  assert.equal(calls, 2, 'the next scan retries');
});

test('path A: one job per app while queued or running, at most 3 started per scan', async (t) => {
  const dir = tmp(t);
  let calls = 0;
  const runPs = () => { calls += 1; return 'missing'; };
  const mk = (id) => ({ id, name: `App ${id}`, icon: null, configs: [] });
  const five = () => [mk('a1'), mk('a2'), mk('a3'), mk('a4'), mk('a5')];
  assert.equal(resolveAppIcons(dir, five(), { runPs }), 3, 'the per-scan bound caps the start');
  // The capped remainder starts on a later scan; already-queued apps never double up.
  assert.equal(resolveAppIcons(dir, five(), { runPs }), 2, 'the remainder starts, queued apps skip');
  assert.equal(resolveAppIcons(dir, five(), { runPs }), 0, 'all five are queued or running — no double work');
  await iconQueueIdle();
  assert.equal(calls, 5, 'exactly one extraction per app');
  assert.equal(resolveAppIcons(dir, five(), { runPs }), 0, 'every row is marked — nothing ever starts again');
});

test('path A: bins travel as PATH names for the exe source, sanitized', async (t) => {
  const dir = tmp(t);
  let seen = null;
  const runPs = (scriptDir, name, out, bins) => { seen = bins; return 'missing'; };
  const app = { id: 'kiro-cli', name: 'Kiro CLI (AWS)', icon: null, bins: ['kiro-cli', 'kiro', 'bad name!', 'x'.repeat(80)], configs: [] };
  resolveAppIcons(dir, [app], { runPs });
  await iconQueueIdle();
  assert.deepEqual(seen, ['kiro-cli', 'kiro'], 'shape-checked (1-64 safe chars) and capped at 4');
});

test('path A: the exe source reaches the extractor as -Bins', async (t) => {
  const dir = tmp(t);
  const { state, spawnImpl } = fakeSpawn({ text: 'missing' });
  const app = { id: 'kiro-cli', name: 'Kiro CLI (AWS)', icon: null, bins: ['kiro-cli', 'kiro'], configs: [] };
  resolveAppIcons(dir, [app], { spawn: spawnImpl });
  await iconQueueIdle();
  assert.ok(state.args, 'the extractor ran');
  assert.equal(state.args[state.args.indexOf('-Bins') + 1], 'kiro-cli,kiro', 'bins ride one sanitized argument');
});

test('path A: the v3 migration drops stale miss markers (the exe source widened the search)', async (t) => {
  const dir = tmp(t);
  fs.mkdirSync(path.join(dir, 'icons'), { recursive: true });
  fs.writeFileSync(missFile(dir, 'kiro-cli'), '');
  fs.writeFileSync(path.join(dir, 'icons', '.resolver-v2'), ''); // the old stamp
  let calls = 0;
  const runPs = () => { calls += 1; return 'missing'; };
  const app = { id: 'kiro-cli', name: 'Kiro CLI (AWS)', icon: null, bins: [], configs: [] };
  resolveAppIcons(dir, [app], { runPs });
  await iconQueueIdle();
  assert.equal(calls, 1, 'the stale marker did not block the retry — old no-icon verdicts re-derive');
});

test('path A: junk ids and missing rows are never touched', (t) => {
  const dir = tmp(t);
  let calls = 0;
  const apps = [
    { id: 'gone', name: 'Gone', missing: true, icon: null, configs: [] },
    { id: 'not an id!!', name: 'Junk', icon: null, configs: [] },
  ];
  resolveAppIcons(dir, apps, { runPs: () => { calls += 1; return 'ok'; } });
  assert.equal(calls, 0);
});

test('path A: defaultRunPs verdict mapping, without PowerShell', async (t) => {
  const dir = tmp(t);
  // 'ok': the extractor writes the PNG and reports ok.
  {
    const { spawnImpl, state } = fakeSpawn({ text: 'ok' });
    const mod = require('../../src/service/appIcons');
    const app = { id: 'v-ok', name: 'V Ok', icon: null, configs: [] };
    mod.resolveAppIcons(dir, [app], { spawn: spawnImpl });
    await mod.iconQueueIdle();
    assert.ok(path.win32.isAbsolute(state.exe));
    assert.ok(fs.existsSync(iconFile(dir, 'v-ok')), 'ok lands the PNG');
    assert.ok(!fs.existsSync(missFile(dir, 'v-ok')));
  }
  // 'missing': marker, no PNG.
  {
    const { spawnImpl } = fakeSpawn({ text: 'missing' });
    const mod = require('../../src/service/appIcons');
    const app = { id: 'v-miss', name: 'V Miss', icon: null, configs: [] };
    mod.resolveAppIcons(dir, [app], { spawn: spawnImpl });
    await mod.iconQueueIdle();
    assert.ok(fs.existsSync(missFile(dir, 'v-miss')), 'missing marks once');
    assert.ok(!fs.existsSync(iconFile(dir, 'v-miss')));
  }
  // 'error': nothing marked, retried.
  {
    const { spawnImpl } = fakeSpawn({ text: 'error' });
    const mod = require('../../src/service/appIcons');
    const app = { id: 'v-err', name: 'V Err', icon: null, configs: [] };
    mod.resolveAppIcons(dir, [app], { spawn: spawnImpl });
    await mod.iconQueueIdle();
    assert.ok(!fs.existsSync(missFile(dir, 'v-err')), 'error marks NOTHING');
  }
  // A thrown spawn is an error too.
  {
    const { spawnImpl } = fakeSpawn({ throwOnSpawn: true });
    const mod = require('../../src/service/appIcons');
    const app = { id: 'v-throw', name: 'V Throw', icon: null, configs: [] };
    mod.resolveAppIcons(dir, [app], { spawn: spawnImpl });
    await mod.iconQueueIdle();
    assert.ok(!fs.existsSync(missFile(dir, 'v-throw')), 'a failed spawn never costs the app its logo');
    assert.ok(!fs.existsSync(iconFile(dir, 'v-throw')));
  }
});

test('path A: the scan request path spawns ZERO child processes', async (t) => {
  const dir = tmp(t);
  const { state, spawnImpl } = fakeSpawn({ text: 'missing' });
  const app = { id: 'zero-spawn', name: 'Zero Spawn', icon: null, configs: [] };
  const enqueued = resolveAppIcons(dir, [app], { spawn: spawnImpl });
  assert.equal(enqueued, 1);
  assert.equal(state.calls, 0, 'nothing spawns during the call — the response never waits on PowerShell');
  await iconQueueIdle();
  assert.equal(state.calls, 1, 'the extraction happens afterwards, in the background');
});

test('path A: real-extractor smoke (Windows only) — the shipped PowerShell path self-consistently resolves', { skip: process.platform === 'win32' ? false : 'Windows-only' }, async (t) => {
  const dir = tmp(t);
  const app = { id: 'smoke-zqx', name: 'Bench Zqx Nothing 9921', icon: null, configs: [] };
  resolveAppIcons(dir, [app]); // no deps: the REAL spawn path
  // The real child is deliberately unref'd (a short-lived process may exit mid-work and
  // the next scan self-heals), so this test holds the loop itself while waiting.
  const keeper = setInterval(() => {}, 50);
  await iconQueueIdle();
  clearInterval(keeper);
  const hasIcon = Boolean(app.icon) || fs.existsSync(iconFile(dir, 'smoke-zqx'));
  const hasMiss = fs.existsSync(missFile(dir, 'smoke-zqx'));
  assert.ok(!(hasIcon && hasMiss), 'a verdict is one thing: either a PNG or the marker, never both');
  if (!hasIcon && !hasMiss) {
    // 'error' outcome: the retry contract demands NOTHING was written.
    assert.ok(!fs.existsSync(path.join(dir, 'icons', 'smoke-zqx.png')), 'error left no half-file');
  }
});
}

// ---- appInspectReport.test.js ----
{
// Inspect report (owner add-and-reload, build item 4): POST /admin/apps/inspect is a
// targeted read-only discovery of ONE dir — probeConfigFiles + collectEvidence + the
// exported writeProof per file (the scan's joins, never re-derived). The pinned shape is
// { ok:true, report:{ dir, found, files:[{ rel, format, size, slots:{key,url}, pair, write }],
//   verdict:{ state, pairProven, insertable }|null } } | { ok:false, error }.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startTestService, adminFetch } = require('../helpers/servers');

function tmp(t, prefix = 'inspect-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function inspect(svc, dir) {
  return adminFetch(svc, 'POST', '/admin/apps/inspect', { body: JSON.stringify({ dir }) });
}

test('manual location lists eligible direct filenames without reading or recording configs', async (t) => {
  const dir = tmp(t, 'locate-config-');
  for (const name of ['models.json', '.env', 'config.yaml', 'backup.json', 'history.json', 'mcp.json', 'hidden.lock.json', 'notes.txt']) {
    fs.writeFileSync(path.join(dir, name), 'synthetic contents that must not reach the response');
  }
  fs.mkdirSync(path.join(dir, 'profiles'));
  fs.writeFileSync(path.join(dir, 'profiles', 'config.json'), 'nested');
  const svc = await startTestService();
  t.after(() => svc.close());
  const res = await adminFetch(svc, 'POST', '/admin/apps/locate-files', { body: JSON.stringify({ dir }) });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true, dir, files: ['.env', 'config.yaml', 'models.json'] });
  assert.equal(fs.existsSync(path.join(svc.dataDir, 'owner-apps.json')), false);
});

test('manual approval verifies the selected provider binding before saving its scope', async (t) => {
  const dir = tmp(t, 'locate-approval-');
  const scope = {
    dir,
    overrideLayout: { kind: 'env-yaml', catalogue: 'models.json', keyFile: '.env', endpointFile: 'config.yaml' },
  };
  fs.writeFileSync(path.join(dir, '.env'), 'OPENROUTER_API_KEY=sk-or-v1-' + 'a'.repeat(64) + '\n');
  fs.writeFileSync(path.join(dir, 'models.json'), JSON.stringify({
    openrouter: { id: 'openrouter', api: 'https://openrouter.ai/api/v1', models: {} },
  }));
  fs.writeFileSync(path.join(dir, 'config.yaml'), 'providers:\n  openrouter:\n    key_env: OTHER_API_KEY\n');
  fs.writeFileSync(path.join(dir, 'unapproved.yaml'), 'providers:\n  openrouter:\n    key_env: OPENROUTER_API_KEY\n');
  const svc = await startTestService({ appScanRoots: [dir] });
  t.after(() => svc.close());
  const add = (request = scope) => adminFetch(svc, 'POST', '/admin/apps/add', { body: JSON.stringify(request) });
  const file = path.join(svc.dataDir, 'owner-apps.json');
  const rejected = await add();
  assert.equal(rejected.status, 400);
  assert.equal((await rejected.json()).error, 'config_scope_unverified');
  assert.equal(fs.existsSync(file), false);

  fs.writeFileSync(path.join(dir, 'config.yaml'), 'providers:\n  openrouter:\n    key_env: OPENROUTER_API_KEY\n');
  const accepted = await add();
  assert.equal(accepted.status, 200);
  const { app } = await accepted.json();
  const saved = JSON.parse(fs.readFileSync(file, 'utf8')).apps.find(row => row.id === app.id);
  assert.deepEqual(saved.overrideLayout, scope.overrideLayout);

  const moved = tmp(t, 'locate-moved-');
  for (const name of ['.env', 'models.json', 'config.yaml']) fs.copyFileSync(path.join(dir, name), path.join(moved, name));
  const updated = await add({ ...scope, appId: app.id, dir: moved });
  assert.equal(updated.status, 200);
  assert.equal((await updated.json()).app.id, app.id);
  const rows = JSON.parse(fs.readFileSync(file, 'utf8')).apps;
  assert.equal(rows.length, 1);
  assert.equal(rows[0].dir, moved);
  const scan = await (await adminFetch(svc, 'GET', '/admin/apps/scan?force=1')).json();
  const configs = scan.apps.find(row => row.id === app.id).configs;
  assert.deepEqual(configs.map(config => config.path).sort(), ['.env', 'config.yaml'].map(name => path.join(moved, name)).sort());
});

function assertFileShape(f) {
  assert.equal(typeof f.rel, 'string');
  assert.ok(!path.isAbsolute(f.rel) && !f.rel.includes('..'), 'rel is inside the directory');
  assert.equal(typeof f.format, 'string');
  assert.equal(typeof f.size, 'number');
  assert.deepEqual(Object.keys(f.slots).sort(), ['key', 'url']);
  assert.equal(typeof f.slots.key, 'boolean');
  assert.equal(typeof f.slots.url, 'boolean');
  if (f.pair) {
    assert.equal(typeof f.pair.baseUrl, 'string');
    assert.ok('provider' in f.pair);
  } else {
    assert.equal(f.pair, null);
  }
  assert.ok(f.write === 'candidate' || f.write === 'unsupported', "write is 'candidate' | 'unsupported'");
}

test('inspect report: shape, per-file slots/pair/write and the dir verdict', async (t) => {
  const dir = tmp(t);
  // env+yaml binding split (hermes shape) + one good json + one broken json.
  fs.writeFileSync(path.join(dir, '.env'), 'X_API_KEY=sk-test-abcdef0123456789\n');
  fs.writeFileSync(path.join(dir, 'config.yaml'), 'providers:\n  river:\n    base_url: https://api.river.ai/v1\n    key_env: X_API_KEY\n');
  fs.writeFileSync(path.join(dir, 'config.json'), JSON.stringify({
    providers: { p: { options: { apiKey: 'sk-test-zzzz8888', baseURL: 'https://api.openai.com/v1' } } },
  }));
  fs.writeFileSync(path.join(dir, 'broken.json'), '{not json');
  const svc = await startTestService();
  t.after(() => svc.close());

  const res = await inspect(svc, dir);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  const r = body.report;
  assert.equal(r.dir, path.resolve(dir));
  assert.equal(r.found, true);
  assert.equal(r.files.length, 4);
  for (const f of r.files) assertFileShape(f);
  const byRel = Object.fromEntries(r.files.map(f => [f.rel, f]));

  const env = byRel['.env'];
  assert.equal(env.format, 'env');
  assert.equal(env.slots.key, true, 'a key slot is visible');
  assert.equal(env.slots.url, false);
  assert.equal(env.pair, null, 'the key file itself declares no destination');
  assert.equal(env.write, 'candidate', 'env+yaml is a working insert shape');

  const yaml = byRel['config.yaml'];
  assert.equal(yaml.format, 'yaml');
  assert.deepEqual(yaml.pair, { provider: 'river', baseUrl: 'https://api.river.ai/v1' }, 'the binding table carries the pair');
  assert.equal(yaml.write, 'candidate', 'the yaml half of the env+yaml insert shape');

  const json = byRel['config.json'];
  assert.deepEqual(json.pair, { provider: 'openai', baseUrl: 'https://api.openai.com/v1' });
  assert.equal(json.write, 'candidate', 'json inserts standalone');

  const broken = byRel['broken.json'];
  assert.equal(broken.write, 'unsupported', 'found-but-broken is never writable');
  assert.equal(broken.pair, null);

  assert.deepEqual(Object.keys(r.verdict).sort(), ['insertable', 'pairProven', 'state']);
  assert.equal(r.verdict.pairProven, true, 'the env+yaml binding split proves the pair');
  assert.equal(r.verdict.insertable, true, 'the dir completes an insert shape');
  assert.equal(r.verdict.state, 'actionable');
});

test('inspect report: a lone .env has no complete insert shape (env+yaml is joint)', async (t) => {
  const dir = tmp(t, 'inspect-lone-');
  fs.writeFileSync(path.join(dir, '.env'), 'X_API_KEY=sk-test-abcdef0123456789\n');
  const svc = await startTestService();
  t.after(() => svc.close());
  const body = await (await inspect(svc, dir)).json();
  assert.equal(body.ok, true);
  assert.equal(body.report.files[0].write, 'unsupported', 'without the yaml half nothing can be inserted');
  assert.equal(body.report.verdict.insertable, false);
});

test('inspect report: an existing but empty dir reports nothing found, a missing dir errors', async (t) => {
  const dir = tmp(t, 'inspect-empty-');
  const svc = await startTestService();
  t.after(() => svc.close());

  const empty = await (await inspect(svc, dir)).json();
  assert.equal(empty.ok, true);
  assert.equal(empty.report.found, false);
  assert.deepEqual(empty.report.files, []);
  assert.equal(empty.report.verdict, null, 'nothing found, no verdict');

  const res = await inspect(svc, path.join(dir, 'not-there'));
  assert.equal(res.status, 400);
  const body = await res.json();
  assert.equal(body.ok, false);
  assert.equal(body.error, 'invalid_dir');
});
}

// ---- appInventoryProvider.test.js ----
{
// S-batch #10 (audit 2026-11-22): the scan's private-host rule must agree with the proxy's
// SSRF classifier (policy.isPrivateAddress). A CGNAT or multicast base URL is not a vendor
// host, so no provider display name may derive from it.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanApps } = require('../../src/cloak-core/appInventory');

const EMPTY_VIEW = { referenceToRecord: new Map(), valuesToReference: new Map() };

function scanHermesEnvWithBaseUrl(baseUrl) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-appinv-'));
  try {
    const dir = path.join(root, 'AppData', 'Local', 'hermes');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, '.env'),
      'HERMES_CUSTOM_RIVER_AI_API_KEY=' + TEST_SECRETS.SYNTH_OPENAI + '\n' +
      `HERMES_CUSTOM_RIVER_AI_BASE_URL=${baseUrl}\n`);
    const scan = scanApps(EMPTY_VIEW, { roots: [root], keyIdSecret: Buffer.alloc(32, 1) });
    return scan.apps.flatMap(a => a.configs.flatMap(c => c.keys));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

test('appInventory: a CGNAT base URL (100.64/10) derives no vendor name', () => {
  const keys = scanHermesEnvWithBaseUrl('https://100.64.1.5/v1');
  assert.equal(keys.length, 1);
  assert.equal(keys[0].provider, null);
  assert.equal(keys[0].baseUrl, 'https://100.64.1.5/v1');
});

test('appInventory: a multicast base URL (>=224) derives no vendor name', () => {
  const keys = scanHermesEnvWithBaseUrl('https://224.0.0.5/v1');
  assert.equal(keys.length, 1);
  assert.equal(keys[0].provider, null);
});

test('appInventory: a public vendor base URL still derives its provider name', () => {
  const keys = scanHermesEnvWithBaseUrl('https://api.riverai.com/v1');
  assert.equal(keys.length, 1);
  assert.equal(keys[0].provider, 'riverai');
});

test('appInventory 4.4: a key mask shows two characters and a fixed run — never the length', () => {
  // The old mask was first-4 + the EXACT length, so history rows leaked four real characters
  // and how long the key is. The mask is now a fixed shape: two characters, one constant run.
  const maskFor = (value) => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-appinv-mask-'));
    try {
      const dir = path.join(root, 'AppData', 'Local', 'hermes');
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, '.env'), 'HERMES_CUSTOM_RIVER_AI_API_KEY=' + value + '\n');
      const keys = scanApps(EMPTY_VIEW, { roots: [root], keyIdSecret: Buffer.alloc(32, 1) }).apps.flatMap(a => a.configs.flatMap(c => c.keys));
      return keys.length === 1 ? keys[0].mask : null;
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  };

  const short = maskFor('sk-' + 'a'.repeat(27));   // 30 characters
  const long = maskFor('sk-' + 'a'.repeat(47));    // 50 characters
  assert.ok(short && long, 'both keys were scanned');
  assert.equal(short, long, 'two keys of different lengths are indistinguishable by their mask');
  assert.match(short, /^sk\u2022{6}$/, 'two leading characters and a fixed bullet run');
  assert.doesNotMatch(short, /[0-9]/, 'no length (or any digit) rides in the mask');
});
}

// ---- appLedgerNewApps.test.js ----
{
// "New apps since last scan" (owner add 2026-11-27): the ledger reports a row as new
// exactly once. The very first run is a baseline — everything is found once, and that
// is not news.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { rememberApps, newApps } = require('../../src/service/appLedger');

function tmp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ledger-new-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('newApps: baseline run reports none; a fresh install is reported exactly once', (t) => {
  const dir = tmp(t);
  const hermes = [{ id: 'hermes', name: 'Hermes', configs: [] }];
  assert.deepEqual(newApps(dir, hermes), [], 'the first run is a baseline, not news');
  rememberApps(dir, hermes);
  assert.deepEqual(newApps(dir, hermes), [], 'an already-known app is not new');

  const both = [...hermes, { id: 'qoder', name: 'Qoder', configs: [] }];
  assert.deepEqual(newApps(dir, both), [{ id: 'qoder', name: 'Qoder' }]);
  rememberApps(dir, both);
  assert.deepEqual(newApps(dir, both), [], 'new exactly once');
});

test('newApps: missing rows and junk ids never count as new', (t) => {
  const dir = tmp(t);
  rememberApps(dir, [{ id: 'hermes', name: 'Hermes', configs: [] }]);
  const scan = [
    { id: 'hermes', name: 'Hermes', configs: [] },
    { id: 'gone', name: 'Gone', missing: true, configs: [] },
    { id: 'not valid!!', name: 'Junk', configs: [] },
  ];
  assert.deepEqual(newApps(dir, scan), [], 'a missing row is not a find; a junk id is not an app');
});
}

// ---- appLedgerWriteCap.test.js ----
{
// WP8f (finding 10): readLedger stopped at MAX_APPS=64 while rememberApps appended and wrote,
// so the NEWEST app vanished at the next read (the 65th row wrote fine and read back gone).
// read the WHOLE file; cap at 128 ON WRITE. The two rules, stated exactly:
//   READ: readLedger returns every row the file holds, never dropping the newest.
//   WRITE CAP: the write keeps the rows in LAST WRITE ORDER (the order rows were last written
//   to the ledger), dropping the oldest first. Rows dropped at write are gone from the returned
//   doc too, so memory, disk and the next read all agree.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { readLedger, rememberApps } = require('../../src/service/appLedger');

function tmp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ledger-cap-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function appRow(i) {
  const id = `app-${String(i).padStart(3, '0')}`;
  return { id, name: `App ${i}`, configs: [] };
}

function seed(dir, count) {
  const apps = {};
  for (let i = 0; i < count; i++) {
    const { id, name } = appRow(i);
    apps[id] = { name, lastSeen: '2026-12-07T00:00:00.000Z', references: [] };
  }
  fs.writeFileSync(path.join(dir, 'known-apps.json'), JSON.stringify({ version: 1, apps }, null, 2));
}

test('the read never drops rows: a ledger remembering 130 distinct apps reads back all 130 (no drop)', (t) => {
  const dir = tmp(t);
  // seeded on disk directly (what any writer leaves behind) so the READ rule is isolated
  // from the write cap below: 130 distinct remembered apps must read back as 130 rows.
  seed(dir, 130);
  const doc = readLedger(dir);
  const ids = Object.keys(doc.apps);
  assert.equal(ids.length, 130, 'the whole file reads back');
  assert.ok(ids.includes('app-000'), 'the oldest row is still there');
  assert.ok(ids.includes('app-129'), 'the NEWEST app (the one the old 64-row read dropped) is there');
});

test('the write caps at 128: the 128 newest rows by last write order survive, the oldest are dropped at write', (t) => {
  const dir = tmp(t);
  const apps = [];
  for (let i = 0; i < 130; i++) apps.push(appRow(i));
  const doc = rememberApps(dir, apps);

  // the cap rule stated exactly: keep the rows in last write order (here app-000..app-129 in
  // one write), drop the oldest first. 130 rows leave the 128 newest on disk.
  const expected = [];
  for (let i = 2; i < 130; i++) expected.push(`app-${String(i).padStart(3, '0')}`);

  const onDisk = JSON.parse(fs.readFileSync(path.join(dir, 'known-apps.json'), 'utf8'));
  assert.deepEqual(Object.keys(onDisk.apps), expected, 'the file holds exactly the 128 newest by last write order');
  assert.deepEqual(Object.keys(doc.apps), expected, 'the returned doc agrees with the file (no memory/disk split)');

  const reread = readLedger(dir);
  assert.deepEqual(Object.keys(reread.apps), expected, 'the read agrees with the file');
  assert.ok(reread.apps['app-129'], 'the NEWEST app survives the cap (the old read dropped it)');
  assert.equal(reread.apps['app-000'], undefined, 'the oldest row is dropped at write and stays gone');
});
}

// ---- appReloadPrune.test.js ----
{
// Reload prune (owner add-and-reload, docs/owner-add-and-reload.md feature A cleanup):
// POST /admin/apps/reload forgets the ledger entry and prunes ONLY orphaned vault
// credentials — forgotten references no key in the CURRENT scan still carries. A
// credential referenced by ANY live key is NEVER deleted; live keys are never touched.
// End-to-end over the real service: add -> scan -> external wipe -> reload -> Vault state.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startTestService, adminFetch } = require('../helpers/servers');

function mkApp(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeEnv(dir, text) { fs.writeFileSync(path.join(dir, '.env'), text); }

async function addApp(svc, dir) {
  const res = await adminFetch(svc, 'POST', '/admin/apps/add', { body: JSON.stringify({ dir }) });
  assert.equal(res.status, 200, 'add answers 200');
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.ok(body.app && body.app.id && body.app.name && body.app.dir, 'the row carries id, name and dir');
  assert.equal(body.app.dir, path.resolve(dir));
  return body.app;
}

async function scan(svc) {
  // force=1: the scan VIEW is cached for 12s (owner P3b 2026-12-04), and these tests assert
  // what the NEXT scan sees after the disk changed, so they must never read a cached view.
  const res = await adminFetch(svc, 'GET', '/admin/apps/scan?force=1');
  assert.equal(res.status, 200);
  return res.json();
}

async function credRefs(svc) {
  const res = await adminFetch(svc, 'GET', '/admin/credentials');
  assert.equal(res.status, 200);
  return new Set((await res.json()).credentials.map(c => c.reference));
}

test('reload: orphan deleted, shared key survives, live keys untouched', async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'reload-root-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dirA = mkApp(t, 'reload-a-');
  const dirB = mkApp(t, 'reload-b-');
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());

  // Two vault credentials: ref1 shared by both apps, ref2 held by app A only.
  const c1 = await (await adminFetch(svc, 'POST', '/admin/credentials', { body: JSON.stringify({ value: TEST_SECRETS.SYNTH_OPENAI_OLD, provider: 'mock-provider' }) })).json();
  const c2 = await (await adminFetch(svc, 'POST', '/admin/credentials', { body: JSON.stringify({ value: TEST_SECRETS.SYNTH_OPENAI_NEW, provider: 'mock-provider' }) })).json();
  assert.match(c1.reference, /^CREDLOOP-/);
  assert.match(c2.reference, /^CREDLOOP-/);

  writeEnv(dirA, `A_ONE_API_KEY=${c1.reference}\nA_TWO_API_KEY=${c2.reference}\n`);
  writeEnv(dirB, `B_ONE_API_KEY=${c1.reference}\n`);
  const appA = await addApp(svc, dirA);
  const appB = await addApp(svc, dirB);

  let body = await scan(svc);
  const rowA = body.apps.find(a => a.id === appA.id);
  const rowB = body.apps.find(a => a.id === appB.id);
  assert.ok(rowA && rowB, 'both owner-declared apps are listed');
  assert.deepEqual(rowA.configs.flatMap(c => c.keys).map(k => k.reference).sort(), [c1.reference, c2.reference].sort());
  assert.deepEqual(rowB.configs.flatMap(c => c.keys).map(k => k.reference), [c1.reference]);
  assert.ok(!rowA.wiped, 'nothing is wiped yet');

  // External wipe of A ONLY (config regenerated / wiped outside Cloak): zero keys, but the
  // app is still owner-declared, so the row stays — armed with wiped:true (rule b).
  writeEnv(dirA, '');
  body = await scan(svc);
  const wipedA = body.apps.find(a => a.id === appA.id);
  assert.equal(wipedA.wiped, true, 'zero keys + ledger references arms the wipe');
  assert.equal(wipedA.configs.flatMap(c => c.keys).length, 0, 'the wipe is real: zero keys');
  assert.ok(!body.apps.find(a => a.id === appB.id).wiped, 'the healthy app is not stamped');

  // The reload click.
  const res = await adminFetch(svc, 'POST', '/admin/apps/reload', { body: JSON.stringify({ app: appA.id }) });
  assert.equal(res.status, 200);
  const reloaded = await res.json();
  assert.equal(reloaded.ok, true);
  assert.deepEqual(reloaded.forgotten, { id: appA.id });
  assert.equal(reloaded.prunedCredentials, 1, 'exactly the one orphaned credential is pruned');

  const refs = await credRefs(svc);
  assert.ok(refs.has(c1.reference), 'the SHARED credential survives');
  assert.ok(!refs.has(c2.reference), 'the orphaned credential is gone');

  body = await scan(svc);
  const afterB = body.apps.find(a => a.id === appB.id);
  const keysB = afterB.configs.flatMap(c => c.keys);
  assert.equal(keysB.length, 1, 'live keys are untouched');
  assert.equal(keysB[0].reference, c1.reference);
  assert.equal(keysB[0].status, 'cloaked');
  const afterA = body.apps.find(a => a.id === appA.id);
  assert.ok(afterA, 'the owner-declared app stays listed');
  assert.ok(!afterA.wiped, 'the ledger evidence is cleaned — the button disarms');
});

test('rule a: a missing row carries wiped:true and reload cleans its leftovers too', async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'reload-root2-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dirB = mkApp(t, 'reload-m-');
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());

  const c1 = await (await adminFetch(svc, 'POST', '/admin/credentials', { body: JSON.stringify({ value: TEST_SECRETS.SYNTH_OPENAI, provider: 'mock-provider' }) })).json();
  writeEnv(dirB, `M_ONE_API_KEY=${c1.reference}\n`);
  const appB = await addApp(svc, dirB);
  await scan(svc); // the ledger absorbs the app and its reference

  fs.rmSync(dirB, { recursive: true, force: true }); // uninstalled outside Cloak
  const body = await scan(svc);
  const ghost = body.apps.find(a => a.id === appB.id);
  assert.ok(ghost, 'the ghost is reported in the same list');
  assert.equal(ghost.missing, true);
  assert.equal(ghost.wiped, true, 'missing rows carry wiped:true (seam contract)');
  assert.equal((body.missingApps || []).some(a => a.id === appB.id), true);

  const res = await adminFetch(svc, 'POST', '/admin/apps/reload', { body: JSON.stringify({ app: appB.id }) });
  assert.equal(res.status, 200);
  const reloaded = await res.json();
  assert.deepEqual(reloaded.forgotten, { id: appB.id });
  assert.equal(reloaded.prunedCredentials, 1, 'its unreferenced credential leaves the Vault');

  const refs = await credRefs(svc);
  assert.ok(!refs.has(c1.reference));
  const after = await scan(svc);
  assert.ok(!(after.apps || []).some(a => a.id === appB.id), 'the ghost is gone from the list');
  assert.ok(!(after.missingApps || []).some(a => a.id === appB.id), 'and from the missing list');
});

test('reload on an unknown app is a clean no-op', async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'reload-root3-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());
  const res = await adminFetch(svc, 'POST', '/admin/apps/reload', { body: JSON.stringify({ app: 'never-seen' }) });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.forgotten, null);
  assert.equal(body.prunedCredentials, 0);
});
}

// ---- appWipeTrigger.test.js ----
{
// Wipe trigger (owner add-and-reload, docs/owner-add-and-reload.md feature A): a LIVE app
// is wiped when the ledger holds >=1 cloaked reference for it AND the app's current scan
// shows ZERO keys across all configs. Partial key removal is NOT wiped. Missing rows are
// wiped by definition (rule a). rememberApps PRESERVES stale references for a
// found-but-empty app, or the wipe signal would die after one refresh.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { rememberApps, missingApps, newApps, wipedApps, stampWiped, readLedger, forgetApp } = require('../../src/service/appLedger');

const REF_A = 'CLOAK_REF_UNIT01_' + 'a1'.repeat(16);
const REF_B = 'CLOAK_REF_UNIT02_' + 'b2'.repeat(16);

function tmp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ledger-wipe-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function key(ref, status = 'cloaked') { return { status, reference: ref, keyId: 'k' + String(ref || 'raw').slice(-4) }; }
function row(id, refs) {
  return {
    id, name: id.toUpperCase(), configs: refs ? [{ path: '/x/.env', format: 'env', keys: refs.map(r => key(r)) }] : [],
  };
}
function rowWithKeys(id, keys) {
  return { id, name: id.toUpperCase(), configs: [{ path: '/x/.env', format: 'env', keys }] };
}

test('rule b: zero keys + ledger references = wiped; the row is a COPY, never mutated', (t) => {
  const dir = tmp(t);
  rememberApps(dir, [row('hermes', [REF_A, REF_B])]);
  // External wipe: the app is still found but its configs hold zero keys now.
  const live = rowWithKeys('hermes', []);
  const wiped = wipedApps(dir, [live]);
  assert.deepEqual([...wiped], ['hermes'], 'all references gone with zero keys is a wipe');

  const before = JSON.stringify(live);
  const stamped = stampWiped([live], wiped);
  assert.equal(stamped[0].wiped, true, 'the wipe set stamps wiped:true');
  assert.equal(stamped[0] !== live, true, 'the row is copied');
  assert.equal(JSON.stringify(live), before, 'the original row is never mutated');
});

test('rule a: missing rows carry wiped:true even with an empty wipe set', (t) => {
  const dir = tmp(t);
  rememberApps(dir, [row('hermes', [REF_A])]);
  const miss = missingApps(dir, []);
  assert.equal(miss.length, 1);
  assert.equal(miss[0].missing, true);
  const stamped = stampWiped(miss, new Set());
  assert.equal(stamped[0].wiped, true, 'a missing row is wiped by definition');
  assert.equal(stamped[0] !== miss[0], true, 'copied, never mutated');
});

test('partial key removal is SILENT: some keys left is not a wipe', (t) => {
  const dir = tmp(t);
  rememberApps(dir, [row('hermes', [REF_A, REF_B])]);
  // One of two keys survived an external edit — key rotation must not arm the button.
  const partial = rowWithKeys('hermes', [key(REF_A)]);
  assert.deepEqual([...wipedApps(dir, [partial])], [], 'partial removal never wipes');
  // And rememberApps shrinks the ledger to what is actually there (not a preservation case).
  rememberApps(dir, [partial]);
  assert.deepEqual(readLedger(dir).apps.hermes.references, [REF_A]);
});

test('keys present but none cloaked is NOT a wipe (deliberate uncloak replaces the refs)', (t) => {
  const dir = tmp(t);
  rememberApps(dir, [row('hermes', [REF_A])]);
  const rawOnly = rowWithKeys('hermes', [key(null, 'raw')]);
  assert.deepEqual([...wipedApps(dir, [rawOnly])], [], 'a key is a key: zero-keys is the trigger');
  rememberApps(dir, [rawOnly]);
  assert.deepEqual(readLedger(dir).apps.hermes.references, [], 'uncloaked state is remembered honestly');
});

test('rememberApps PRESERVES stale references across scans while the app shows zero keys', (t) => {
  const dir = tmp(t);
  rememberApps(dir, [row('hermes', [REF_A, REF_B])]);
  const empty = rowWithKeys('hermes', []);
  rememberApps(dir, [empty]);
  assert.deepEqual(readLedger(dir).apps.hermes.references, [REF_A, REF_B],
    'the stale references survive the refresh, or the wipe signal dies');
  assert.deepEqual([...wipedApps(dir, [empty])], ['hermes'], 'the wipe signal still fires on the next scan');
  rememberApps(dir, [empty]);
  assert.deepEqual([...wipedApps(dir, [empty])], ['hermes'], 'and the one after that');

  // The signal clears only through forget (the reload click) — never through a refresh.
  forgetApp(dir, 'hermes');
  assert.deepEqual([...wipedApps(dir, [empty])], [], 'forget removes the ledger evidence');
});

test('apps that never had scan-visible keys never arm the trigger', (t) => {
  const dir = tmp(t);
  const quiet = rowWithKeys('quiet', []);
  rememberApps(dir, [quiet]);
  assert.deepEqual([...wipedApps(dir, [quiet])], [], 'no ledger references, no wipe');
  // Missing rows still report their references for the reload prune.
  rememberApps(dir, [row('hermes', [REF_A])]);
  const miss = missingApps(dir, [quiet]);
  assert.deepEqual(miss[0].references, [REF_A], 'the ghost carries its references for cleanup');
});

test('newApps stays computed against the same ledger semantics (baseline unchanged)', (t) => {
  const dir = tmp(t);
  assert.deepEqual(newApps(dir, [row('hermes', [REF_A])]), [], 'first run is a baseline');
  rememberApps(dir, [row('hermes', [REF_A])]);
  rememberApps(dir, [rowWithKeys('hermes', [])]); // wiped-but-found keeps the id known
  assert.deepEqual(newApps(dir, [rowWithKeys('hermes', [])]), [], 'a wiped app is not "new" on the next scan');
});
}

// ---- ownerAppsStore.test.js ----
{
// owner-apps.json (owner add-and-reload, docs/owner-add-and-reload.md persistence): rows
// are data — load/save/validate, id = slug of the dir name with a collision suffix, cap
// 64, atomic write. The pinned row schema is exactly
// { id, name, dir, provenance: 'owner', write: 'supported', pickable: true, multiProvider: true }.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { loadOwnerApps, addOwnerApp } = require('../../src/service/ownerApps');

const ID_RE = /^[a-z0-9-]{1,64}$/;

function tmp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'owner-store-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('addOwnerApp: id is the dir-name slug, name derives title-case, schema is pinned', (t) => {
  const dataDir = tmp(t);
  const appDir = path.join(tmp(t), 'My Cool App');
  fs.mkdirSync(appDir);
  const r = addOwnerApp(dataDir, { dir: appDir });
  assert.equal(r.ok, true);
  assert.deepEqual(r.app, {
    id: 'my-cool-app', name: 'My Cool App', dir: path.resolve(appDir),
    provenance: 'owner', write: 'supported', pickable: true, multiProvider: true,
  });
  assert.match(r.app.id, ID_RE, 'the id fits the ledger id grammar');

  const loaded = loadOwnerApps(dataDir);
  assert.equal(loaded.version, 1);
  assert.deepEqual(loaded.apps, [r.app], 'persisted rows round-trip unchanged');
  const raw = JSON.parse(fs.readFileSync(path.join(dataDir, 'owner-apps.json'), 'utf8'));
  assert.deepEqual(raw.apps[0], r.app, 'the file holds the row verbatim (atomic write left valid JSON)');
});

test('addOwnerApp: an explicit name wins; re-adding the same dir is idempotent', (t) => {
  const dataDir = tmp(t);
  const appDir = path.join(tmp(t), 'hermes');
  fs.mkdirSync(appDir);
  const first = addOwnerApp(dataDir, { dir: appDir, name: 'Hermes' });
  assert.equal(first.app.name, 'Hermes');
  const again = addOwnerApp(dataDir, { dir: appDir });
  assert.equal(again.ok, true);
  assert.deepEqual(again.app, { ...first.app, name: 'Hermes' }, 'the same dir returns the same row');
  assert.equal(loadOwnerApps(dataDir).apps.length, 1, 'never a duplicate row for one directory');
});

test('addOwnerApp: id collision gets a deterministic suffix', (t) => {
  const dataDir = tmp(t);
  const a = path.join(tmp(t), 'tools', 'agent');
  const b = path.join(tmp(t), 'elsewhere', 'agent');
  fs.mkdirSync(a, { recursive: true });
  fs.mkdirSync(b, { recursive: true });
  const ra = addOwnerApp(dataDir, { dir: a });
  const rb = addOwnerApp(dataDir, { dir: b });
  assert.equal(ra.app.id, 'agent');
  assert.equal(rb.app.id, 'agent-2', 'the second dir with the same slug takes the suffix');
  assert.notEqual(ra.app.dir, rb.app.dir);
});

test('addOwnerApp: the cap is 64 rows and refuses with cap_reached', (t) => {
  const dataDir = tmp(t);
  for (let i = 0; i < 64; i++) {
    const d = path.join(dataDir, 'apps', 'app-' + i);
    fs.mkdirSync(d, { recursive: true });
    assert.equal(addOwnerApp(dataDir, { dir: d }).ok, true);
  }
  const over = path.join(dataDir, 'apps', 'app-64');
  fs.mkdirSync(over, { recursive: true });
  const r = addOwnerApp(dataDir, { dir: over });
  assert.equal(r.ok, false);
  assert.equal(r.error, 'cap_reached');
  assert.equal(loadOwnerApps(dataDir).apps.length, 64);
});

test('addOwnerApp: invalid input never lands in the file', (t) => {
  const dataDir = tmp(t);
  assert.equal(addOwnerApp(dataDir, { dir: '   ' }).error, 'invalid_dir');
  assert.equal(addOwnerApp(null, { dir: 'x' }).error, 'no_data_dir');
  const missing = path.join(dataDir, 'not-there');
  assert.equal(addOwnerApp(dataDir, { dir: missing }).ok, true,
    'add records the DECLARATION — existence is the route/scan gate, not the store gate');
  assert.equal(loadOwnerApps(dataDir).apps[0].dir, path.resolve(missing));
});

test('loadOwnerApps: junk rows are dropped, duplicates deduped, ids validated', (t) => {
  const dataDir = tmp(t);
  const a = path.join(tmp(t), 'a'); fs.mkdirSync(a);
  const b = path.join(tmp(t), 'b'); fs.mkdirSync(b);
  addOwnerApp(dataDir, { dir: a });
  addOwnerApp(dataDir, { dir: b });
  const file = path.join(dataDir, 'owner-apps.json');
  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  doc.apps.push(
    { id: 'BAD ID', dir: a },                      // invalid id
    { id: 'no-dir' },                              // no dir
    { id: 'a', dir: path.join(tmp(t), 'c') },       // id already taken by the row for dir a
    { id: 'dup-dir', dir: a },                     // dir already listed
    'not-an-object',
  );
  fs.writeFileSync(file, JSON.stringify(doc));
  const loaded = loadOwnerApps(dataDir);
  assert.equal(loaded.apps.length, 2, 'only the two valid, unique rows survive');
  assert.deepEqual(loaded.apps.map(x => x.id).sort(), ['a', 'b']);
});
}

// ---- ownerRowMerge.test.js ----
{
// Owner row merge (owner add-and-reload, docs/owner-add-and-reload.md feature B scan
// integration): owner rows ride discoverApps' extraEntries — LISTED without pair proof
// (installed because the owner declared it), TICKABLE only where write-proof passes
// (pairProven/insertable still decide actionable — G1 gates unchanged), and files outside
// the profile root get sane rel paths (relativized against the candidate dir). Sweep and
// catalog behavior unchanged: a dir the scan already lists merges into that row.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanApps } = require('../../src/cloak-core/appInventory');

const EMPTY_VIEW = { referenceToRecord: new Map(), valuesToReference: new Map(), upstreamByReference: new Map() };

function tmp(t, prefix = 'owner-row-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function ownerRow(dir, over = {}) {
  return {
    id: path.basename(dir).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, ''),
    name: 'Owner App', dir, provenance: 'owner', write: 'supported', pickable: true, multiProvider: true, ...over,
  };
}

function scanWith(roots, extraEntries) {
  return scanApps(EMPTY_VIEW, { roots, extraEntries, proxyUrl: 'http://127.0.0.1:61999', keyIdSecret: 'unit' });
}

test('targeted inventory reads selected apps and leaves unrelated rows out of mutation plans', t => {
  const roots = [tmp(t)];
  const extraEntries = [ownerRow(tmp(t)), ownerRow(tmp(t))];
  for (const row of extraEntries) fs.writeFileSync(path.join(row.dir, '.env'), 'X_API_KEY=' + TEST_SECRETS.SYNTH_OPENAI + '\n');
  const full = scanWith(roots, extraEntries);
  assert.equal(full.apps.length, 2);
  const target = full.apps[1];
  const scoped = scanApps(EMPTY_VIEW, { roots, extraEntries, keyIdSecret: 'unit', targetApps: new Set([target.id]) });
  assert.deepEqual(scoped.apps.map(a => a.id), [target.id]);
  assert.equal(scoped.apps[0].configs[0].keys[0].keyId, target.configs[0].keys[0].keyId);
});

function rowIn(dir) {
  // Public scan rows carry no `dir` — the config paths are the dir evidence.
  return (a) => (a.configs || []).some(c => String(c.path || '').startsWith(dir + path.sep));
}

test('owner row: LISTED without pair proof (installed), never tickable without write-proof', (t) => {
  const root = tmp(t, 'owner-scan-root-');
  const dir = tmp(t, 'owner-app-noPair-');
  fs.writeFileSync(path.join(dir, '.env'), 'X_API_KEY=' + TEST_SECRETS.SYNTH_OPENAI + '\n');
  const scan = scanWith([root], [ownerRow(dir)]);
  const row = scan.apps.find(rowIn(dir));
  assert.ok(row, 'the owner-declared dir is listed even with no pair proof');
  assert.equal(row.evidence.pairProven, false);
  assert.equal(row.evidence.insertable, false);
  assert.equal(row.state, 'blocked', 'listed, not actionable (key slot present, nothing editable)');
  assert.equal(row.configEditable, false);
  assert.equal(row.tier, 'uncloak', 'the deck never offers a tick (no write-proof)');
  assert.equal(row.pickable, true, 'the row schema declares pickable; the STATE gates ticking');
});

test('owner row: TICKABLE exactly where write-proof passes (env+yaml and json insert shapes)', (t) => {
  const root = tmp(t, 'owner-scan-root2-');
  const dirEnvYaml = tmp(t, 'owner-app-envYaml-');
  fs.writeFileSync(path.join(dirEnvYaml, '.env'), '');
  fs.writeFileSync(path.join(dirEnvYaml, 'config.yaml'), 'providers:\n  river:\n    base_url: https://api.river.ai/v1\n    key_env: X_API_KEY\n');
  const dirJson = tmp(t, 'owner-app-json-');
  fs.writeFileSync(path.join(dirJson, 'config.json'), '{"providers":{}}');
  const dirBroken = tmp(t, 'owner-app-broken-');
  fs.writeFileSync(path.join(dirBroken, 'config.json'), '{not json');

  const scan = scanWith([root], [ownerRow(dirEnvYaml), ownerRow(dirJson), ownerRow(dirBroken)]);
  const envYaml = scan.apps.find(rowIn(dirEnvYaml));
  assert.equal(envYaml.evidence.insertable, true, 'env+yaml is a working insert shape');
  assert.equal(envYaml.state, 'actionable');
  assert.equal(envYaml.configEditable, true, 'tickable: the write completes here');

  const json = scan.apps.find(rowIn(dirJson));
  assert.equal(json.evidence.insertable, true, 'json is a working insert shape');
  assert.equal(json.state, 'actionable');

  const broken = scan.apps.find(rowIn(dirBroken));
  assert.equal(broken.evidence.insertable, false, 'a broken json is found-but-not-writable');
  assert.equal(broken.state, 'blocked');
  assert.equal(broken.configEditable, false);
});

test('owner row: sane rel paths for files outside the profile root (relativized to the candidate dir)', (t) => {
  const root = tmp(t, 'owner-scan-root3-');
  const dir = tmp(t, 'owner-app-rels-');
  fs.writeFileSync(path.join(dir, '.env'), '');
  fs.writeFileSync(path.join(dir, 'settings.json'), '{}');
  const scan = scanWith([root], [ownerRow(dir)]);
  const row = scan.apps.find(rowIn(dir));
  assert.ok(row);
  const rels = row.configs.map(c => c.rel).sort();
  assert.deepEqual(rels, ['.env', 'settings.json'], 'rel is the path inside the candidate dir');
  for (const rel of rels) {
    assert.ok(!rel.includes('..'), 'never a climb out of the candidate dir');
    assert.ok(!path.isAbsolute(rel), 'never an absolute path');
    assert.equal(path.join(dir, rel).split(path.sep).join('/'), path.join(dir, path.basename(rel)).split(path.sep).join('/'));
  }
});

test('owner row merge: an enrolled custom dir keeps its owner identity without duplication', (t) => {
  const root = tmp(t, 'owner-scan-root4-');
  const dir = path.join(root, '.merged');
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(dir, '.env'), 'X_API_KEY=sk-value-abcdef123456\n');
  fs.writeFileSync(path.join(dir, 'config.yaml'), 'providers:\n  river:\n    base_url: https://api.river.ai/v1\n    key_env: X_API_KEY\n');
  assert.equal(scanWith([root], []).apps.filter(rowIn(dir)).length, 0,
    'an unknown directory is not trusted solely because it contains a key and URL');
  const entry = ownerRow(dir, { id: 'merged-owner' });
  const scan = scanWith([root], [entry, entry]);
  const rows = scan.apps.filter(rowIn(dir));
  assert.equal(rows.length, 1, 'duplicate owner declarations still produce one row');
  assert.equal(rows[0].id, 'merged-owner', 'the enrolled row keeps the owner identity');
  assert.equal(rows[0].state, 'actionable');
  assert.deepEqual(rows[0].configs.map(c => c.rel).sort(), ['.env', 'config.yaml']);
});

test('owner row merge: a catalog dir already listed is not duplicated or renamed', (t) => {
  const root = tmp(t, 'owner-catalog-merge-');
  const dir = path.join(root, '.codex');
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(dir, 'config.toml'), 'model_provider = "river"\n[model_providers.river]\nbase_url = "https://api.river.ai/v1"\napi_key = "sk-value-abcdef123456"\n');
  const original = scanWith([root], []).apps.filter(rowIn(dir));
  assert.equal(original.length, 1, 'the catalog finds the directory before enrollment');
  assert.equal(original[0].id, 'codex');
  const rows = scanWith([root], [ownerRow(dir, { id: 'codex-owner' })]).apps.filter(rowIn(dir));
  assert.equal(rows.length, 1, 'the owner declaration merges into the catalog row');
  assert.equal(rows[0].id, original[0].id, 'the catalog keeps its existing identity');
  assert.deepEqual(rows[0].configs, original[0].configs);
});

test('owner row: deterministic id uniqueness against catalog ids', (t) => {
  const root = tmp(t, 'owner-scan-root5-');
  const dir = tmp(t, 'owner-app-claude-');
  fs.writeFileSync(path.join(dir, '.env'), '');
  fs.writeFileSync(path.join(dir, 'config.yaml'), 'providers: {}\n');
  const scan = scanWith([root], [ownerRow(dir, { id: 'claude-code' })]);
  const row = scan.apps.find(rowIn(dir));
  assert.ok(row);
  assert.equal(row.id, 'claude-code-2', 'a catalog id is never shadowed — the owner row takes a suffix');
  assert.match(row.id, /^[a-z0-9-]{1,64}$/, 'and still fits the ledger id grammar');
});
}

// ---- reinitRefusal.test.js ----
{
/**
 * Re-init / plaintext-fallback refusal tests (security pass 2026-11-07):
 *   - SecretStore must NEVER mint a fresh master key over an existing secrets.enc
 *     (re-init refusal, audit 2026-11-06 "Vault re-init silently orphans material").
 *   - Registry must NEVER silently fall back to a plaintext registry.json when keyless
 *     (S15): writes are refused instead.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { SecretStore } = require('../../src/cloak-core/store');
const { Registry } = require('../../src/cloak-core/registry');
const { makeTempDir } = require('../helpers/servers');
const S = require('../fixtures/secrets');

test('re-init: secrets.enc without a key file is REFUSED — no new key is minted', () => {
  const dir = makeTempDir('reinit-store-');
  // Build a real vault first, then simulate the lost-key state.
  const store = new SecretStore(dir, { preferWeak: true });
  store.put('cred_a', S.SYNTH_OPENAI);
  fs.rmSync(path.join(dir, 'master.key.weak-fallback'));
  assert.ok(fs.existsSync(path.join(dir, 'secrets.enc')), 'precondition: encrypted store exists');

  assert.throws(
    () => new SecretStore(dir, { preferWeak: true }),
    /vault-reinit-refused/,
    're-opening without the key must fail closed with recovery guidance',
  );
  // The refusal must not have side effects: no fresh key material was minted.
  assert.ok(!fs.existsSync(path.join(dir, 'master.key.weak-fallback')), 'no weak-fallback key minted');
  assert.ok(!fs.existsSync(path.join(dir, 'master.key.dpapi')), 'no DPAPI key minted');
  const onDisk = JSON.parse(fs.readFileSync(path.join(dir, 'secrets.enc'), 'utf8'));
  assert.ok(onDisk.credentials.cred_a, 'existing ciphertext untouched');
});

test('re-init: secrets.enc with the DPAPI key file still opens (legitimate restart path)', () => {
  const dir = makeTempDir('reinit-store-dpapi-');
  const store = new SecretStore(dir);
  store.put('cred_a', S.SYNTH_GITHUB);
  const reopened = new SecretStore(dir);
  assert.equal(reopened.get('cred_a'), S.SYNTH_GITHUB);
});

test('re-init: a FRESH vault (no secrets.enc) still initializes normally', () => {
  const dir = makeTempDir('reinit-fresh-');
  const store = new SecretStore(dir, { preferWeak: true });
  assert.equal(store.storageModeName, 'weak-fallback');
  store.put('cred_a', S.SYNTH_STRIPE);
  assert.equal(store.get('cred_a'), S.SYNTH_STRIPE);
});

test('S15: keyless registry write is REFUSED — never silently written as plaintext', () => {
  const dir = makeTempDir('s15-registry-');
  const registry = new Registry(dir); // no masterKeyProvider: keyless context
  assert.equal(registry.list().length, 0, 'keyless fresh context starts empty in memory');
  assert.throws(
    () => registry.create({ provider: 'generic', label: 'x', policy: { allowedPathPrefixes: [] } }),
    /registry-keyless-write-refused/,
  );
  assert.ok(!fs.existsSync(path.join(dir, 'registry.json')), 'NO plaintext registry was written');
  assert.ok(!fs.existsSync(path.join(dir, 'registry.enc')), 'nothing was written without a key');
});

test('S15: a legacy plaintext registry.json is still READABLE keyless, but writes stay refused', () => {
  const dir = makeTempDir('s15-legacy-');
  fs.writeFileSync(path.join(dir, 'registry.json'), JSON.stringify({
    version: 1,
    records: [{ id: 'cred_legacy', reference: 'CLOAK_REF_OLD_00000000000000000000000000000000', provider: 'generic', label: null, policy: {}, upstream: null, status: 'active', createdAt: new Date().toISOString() }],
  }));
  const registry = new Registry(dir); // keyless
  assert.equal(registry.list().length, 1, 'legacy records load (migration-source read path)');
  assert.throws(
    () => registry.create({ provider: 'generic', label: 'y', policy: { allowedPathPrefixes: [] } }),
    /registry-keyless-write-refused/,
  );
  const raw = fs.readFileSync(path.join(dir, 'registry.json'), 'utf8');
  assert.equal(raw.includes('cred_legacy'), true, 'plaintext legacy file untouched');
  assert.equal(JSON.parse(raw).records.length, 1, 'no new records were appended to the plaintext file');
});

test('S15: with a master key the registry writes encrypted (the only write form)', () => {
  const dir = makeTempDir('s15-enc-');
  const store = new SecretStore(dir, { preferWeak: true });
  const registry = new Registry(dir, { masterKeyProvider: () => store.masterKey });
  const { id } = registry.create({ provider: 'generic', label: 'enc', policy: { allowedPathPrefixes: [] } });
  assert.ok(fs.existsSync(path.join(dir, 'registry.enc')), 'encrypted registry written');
  assert.ok(!fs.existsSync(path.join(dir, 'registry.json')), 'no plaintext form');
  const onDisk = fs.readFileSync(path.join(dir, 'registry.enc'), 'utf8');
  const wrapped = JSON.parse(onDisk);
  assert.equal(wrapped.format, 'enc-v1');
  // Roundtrip through the cipher primitives proves the payload decrypts and holds the record.
  const crypto = require('node:crypto');
  const decipher = crypto.createDecipheriv('aes-256-gcm', store.masterKey, Buffer.from(wrapped.payload.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(wrapped.payload.tag, 'base64'));
  const plain = Buffer.concat([decipher.update(Buffer.from(wrapped.payload.ct, 'base64')), decipher.final()]).toString('utf8');
  assert.ok(plain.includes(id), 'ciphertext decrypts to the records (no plaintext registry on disk)');
});
}
