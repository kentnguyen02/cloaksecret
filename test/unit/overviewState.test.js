'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.join(__dirname, '../../src/composer/composer.js'), 'utf8');
const start = source.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
const end = source.indexOf('// ---- end pure-logic (unit-tested) ----');
assert.ok(start >= 0 && end > start);
const overviewState = new Function(source.slice(start, end) + '\nreturn overviewState;')();

test('overview navigation selects its corresponding panel from every state', () => {
  for (const current of ['protection', 'discovery', 'both', 'none']) {
    assert.equal(overviewState(current, 'keys', false), 'protection');
    assert.equal(overviewState(current, 'apps', false), 'discovery');
  }
});

test('overview toggles preserve at least one panel without diagnostics', () => {
  for (const [current, action, expected] of [
    ['protection', 'protection', 'discovery'], ['protection', 'discovery', 'both'],
    ['discovery', 'protection', 'both'], ['discovery', 'discovery', 'protection'],
    ['both', 'protection', 'discovery'], ['both', 'discovery', 'protection'],
    ['none', 'protection', 'protection'], ['none', 'discovery', 'discovery'],
  ]) assert.equal(overviewState(current, action, false), expected, `${current} ${action}`);
});

test('diagnostics restores the remembered panel and panel actions close diagnostics', () => {
  for (const current of ['protection', 'discovery', 'both']) {
    assert.equal(overviewState(current, 'diagnostics', 'protection'), 'diagnostics');
  }
  assert.equal(overviewState('diagnostics', 'close', 'discovery'), 'discovery');
  assert.equal(overviewState('diagnostics', 'close'), 'protection');
  for (const [action, expected] of [['protection', 'protection'], ['discovery', 'discovery'], ['keys', 'protection'], ['apps', 'discovery']]) {
    assert.equal(overviewState('diagnostics', action, 'protection'), expected);
  }
});
const { discoveryStatus, switchboardModel } = new Function(source.slice(start, end) + '\nreturn { discoveryStatus, switchboardModel };')();
const statusApps = [
  { id: 'ready', name: 'Ready', cloakEligibility: { ready: 2, total: 2 } },
  { id: 'partial', name: 'Partial', cloakEligibility: { ready: 1, total: 2 } },
  { id: 'setup', name: 'Setup', cloakEligibility: { ready: 0, total: 2 } },
  { id: 'account', name: 'Account', accountOnly: true },
  { id: 'missing', name: 'Missing', missing: true, accountOnly: true },
  { id: 'wiped', name: 'Wiped', wiped: true, cloakEligibility: { ready: 1, total: 1 } },
  { id: 'approval', name: 'Approval', needsApproval: true, cloakEligibility: { ready: 1, total: 1 } },
  { id: 'unknown', name: 'Unknown' },
];

test('discovery status classifies readiness and prioritizes missing or wiped apps', () => {
  assert.deepEqual(statusApps.map(discoveryStatus),
    ['ready', 'partial', 'setup', 'account', 'setup', 'setup', 'setup', 'setup']);
});

test('switchboard filters apps by discovery status while all retains every app', () => {
  for (const status of ['ready', 'partial', 'setup', 'account']) {
    const actual = switchboardModel(statusApps, { status }).keycaps.map(app => app.id).sort();
    const expected = statusApps.filter(app => discoveryStatus(app) === status).map(app => app.id).sort();
    assert.deepEqual(actual, expected, status);
  }
  assert.equal(switchboardModel(statusApps, { status: 'all' }).keycaps.length, statusApps.length);
  assert.equal(switchboardModel(statusApps, {}).keycaps.length, statusApps.length);
});

test('status and endpoint filters combine independently', () => {
  const apps = [
    { id: 'ready-custom', name: 'Ready custom', tier: 'custom', cloakEligibility: { ready: 1, total: 1 } },
    { id: 'ready-builtin', name: 'Ready builtin', tier: 'builtin', cloakEligibility: { ready: 1, total: 1 } },
    { id: 'partial-custom', name: 'Partial custom', tier: 'custom', cloakEligibility: { ready: 1, total: 2 } },
  ];
  const ids = opts => switchboardModel(apps, opts).keycaps.map(app => app.id).sort();
  assert.deepEqual(ids({ status: 'ready', tierFilter: 'custom' }), ['ready-custom']);
  assert.deepEqual(ids({ status: 'ready', tierFilter: 'all' }), ['ready-builtin', 'ready-custom']);
  assert.deepEqual(ids({ status: 'all', tierFilter: 'custom' }), ['partial-custom', 'ready-custom']);
});

test('automatic focus follows the visible page and filters, or closes an empty deck', () => {
  const apps = Array.from({ length: 10 }, (_, i) => ({
    id: 'app' + i, name: 'App ' + i, tier: i === 9 ? 'custom' : 'builtin',
    cloakEligibility: { ready: 1, total: 1 },
  }));
  const page = switchboardModel(apps, { autoFocus: true, focusedId: 'app0', bank: 1 });
  assert.equal(page.deck.id, page.banks.slots[1].id);
  assert.equal(page.deck.id, 'app8');
  const filtered = switchboardModel(apps, { autoFocus: true, focusedId: 'app0', tierFilter: 'custom' });
  assert.equal(filtered.deck.id, 'app9');
  const empty = switchboardModel(apps, { autoFocus: true, focusedId: 'app0', status: 'partial' });
  assert.equal(empty.deck, null);
});
