'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const source = fs.readFileSync(path.join(__dirname, '../../src/composer/features/connections/keySetup.js'), 'utf8');
const switchboard = fs.readFileSync(path.join(__dirname, '../../src/composer/features/discovery/switchboard.js'), 'utf8');

test('endpoint and key input refresh the receipt without rebuilding app discovery', () => {
  const modelStart = source.indexOf('  let modelRevision =');
  const modelEnd = source.indexOf('  // A11 (audit', modelStart);
  const start = source.indexOf("    $('btn-ac-write').addEventListener(");
  const end = source.indexOf('    if (acKey)', start);
  assert.ok(modelStart !== -1 && modelEnd > modelStart && start !== -1 && end > start);
  const inputCode = source.slice(modelStart, modelEnd) + source.slice(start, end);

  const events = {};
  const calls = [];
  const field = name => ({ value: 'synthetic_complete_key_123456', addEventListener(type, fn) { const id = `${name}:${type}`; const prev = events[id]; events[id] = event => { prev?.(event); fn(event); }; } });
  const debounced = value => calls.push(value === null ? 'cancel-auto-cloak' : 'auto-cloak');
  const bind = new Function('$', 'acEndpoint', 'acProtocol', 'acKey', 'acWrite', 'acInstallPending', 'acSecret', 'state',
    'renderAcReceipt', 'debouncedAcAutoCloak', 'findModels', 'acModels', 'acModel', 'previewInstall', inputCode);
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
  const start = switchboard.indexOf('  function renderAppConnect(');
  assert.notEqual(start, -1, 'app discovery renderer exists regardless of its parameters');
  const end = switchboard.indexOf('\n  }', start);
  assert.ok(end > start, 'renderer body has a closing boundary');
  assert.match(switchboard.slice(start, end), /\brenderAcReceipt\(/);
});

test('Star is a single passive footer link outside the emergency controls', () => {
  const html = fs.readFileSync(path.join(__dirname, '../../src/composer/index.html'), 'utf8');
  const footer = html.match(/<footer>[\s\S]*?<\/footer>/)[0];
  assert.match(footer, /class="repo-star" href="https:\/\/github.com\/kentnguyen02\/credloop"/);
  assert.equal(html.match(/class="repo-star"/g).length, 1);
  assert.doesNotMatch(html, /repo-invite/);
  assert.doesNotMatch(source, /offerRepoStar|starInvitationShown/);
});

test('restore warning precedes the switch and explains the irreversible plaintext risk', () => {
  const html = fs.readFileSync(path.join(__dirname, '../../src/composer/index.html'), 'utf8');
  const panel = html.match(/<details class="connection-settings">[\s\S]*?<\/details>/)[0];
  assert.doesNotMatch(panel, /github/i);
  assert.match(panel, /id="restore-warning"[\s\S]*?plain text[\s\S]*?cannot be undone[\s\S]*?id="restore-connections"[^>]*aria-describedby="restore-warning"/);
});
