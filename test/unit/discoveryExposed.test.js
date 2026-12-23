'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

test('Discovery exposed count matches Vault for each app', () => {
  const source = fs.readFileSync(path.join(__dirname, '../../src/composer/composer.js'), 'utf8');
  const start = source.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
  const end = source.indexOf('// ---- end pure-logic (unit-tested) ----');
  const summary = fs.readFileSync(path.join(__dirname, '../../src/composer/features/vault/summary.js'), 'utf8');
  const fn = name => {
    const at = summary.indexOf('  function ' + name + '(');
    return summary.slice(at, summary.indexOf('\n  }', at) + 4);
  };
  const apps = [{ id: 'one', name: 'One', configs: [{ keys: [
    { status: 'raw', mask: '***' }, { status: 'raw copy', mask: '***' },
    { status: 'mismatch-raw-proxy', mask: '***' }, { status: 'raw', mask: 'none' },
    { status: 'raw' }, { status: 'unknown', mask: '***' },
  ] }] }, { id: 'two', name: 'Two', configs: [{ keys: [
    { status: 'cloaked', mask: '***' }, { status: 'raw copy', mask: '***' },
  ] }] }, { id: 'mixed', name: 'Mixed', configs: [{ keys: [
    { status: 'raw', mask: '***', serviceDuplicate: true },
  ] }], serviceKeys: [
    { status: 'raw', mask: '***' }, { status: 'raw', mask: '***' },
    { status: 'raw', mask: '***', readOnly: true },
  ] }];
  const state = { scan: { apps: [] } };
  const { switchboardModel, countByGroup } = new Function('state', source.slice(start, end) +
    fn('allRealKeys') + fn('countByGroup') + '\nreturn { switchboardModel, countByGroup };')(state);
  for (const app of apps) {
    state.scan.apps = [app];
    const deck = switchboardModel(apps, { picked: new Set(), focusedId: app.id }).deck;
    if (app.id === 'mixed') assert.equal(deck.exposed, 2);
    assert.equal(deck.exposed, countByGroup().raw, app.id);
  }
});
