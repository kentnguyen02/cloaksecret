'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const source = fs.readFileSync(path.join(__dirname, '../../src/composer/composer.js'), 'utf8');

test('endpoint and key input refresh the receipt without rebuilding app discovery', () => {
  const start = source.indexOf("  $('btn-ac-write').addEventListener(");
  const end = source.indexOf('  // A11 (audit', start);
  assert.ok(start !== -1 && end > start);

  const events = {};
  const calls = [];
  const field = name => ({ value: 'synthetic_complete_key_123456', addEventListener(type, fn) { const id = `${name}:${type}`; const prev = events[id]; events[id] = event => { prev?.(event); fn(event); }; } });
  const debounced = value => calls.push(value === null ? 'cancel-auto-cloak' : 'auto-cloak');
  const bind = new Function('$', 'acEndpoint', 'acProtocol', 'acKey', 'acWrite', 'acInstallPending', 'acSecret', 'state',
    'renderAcReceipt', 'debouncedAcAutoCloak', 'findModels', 'acModels', 'acModel', 'previewInstall', source.slice(start, end));
  const model = field('model');
  bind(field, field('endpoint'), field('protocol'), field('key'), { disabled: false }, false, () => ({}), { acSelected: new Set(['app']) },
    () => calls.push('receipt'), debounced, field('find'), { replaceChildren() {} }, model, () => calls.push('preview'));

  events['btn-ac-write:click']();
  assert.deepEqual(calls, ['preview']);
  calls.length = 0;

  events['endpoint:input']();
  assert.equal(model.value, '');
  assert.deepEqual(calls, ['receipt']);
  calls.length = 0;
  events['protocol:change']();
  assert.deepEqual(calls, ['receipt']);
  calls.length = 0;
  events['key:input']({ inputType: 'insertText' });
  assert.deepEqual(calls, ['receipt', 'cancel-auto-cloak']);
  calls.length = 0;
  events['key:input']({ inputType: 'insertFromPaste' });
  assert.deepEqual(calls, ['receipt', 'auto-cloak']);
});

test('a full app discovery render refreshes the receipt', () => {
  const start = source.indexOf('  function renderAppConnect(');
  assert.notEqual(start, -1, 'app discovery renderer exists regardless of its parameters');
  const end = source.indexOf('\n  }', start);
  assert.ok(end > start, 'renderer body has a closing boundary');
  assert.match(source.slice(start, end), /\brenderAcReceipt\(/);
});
