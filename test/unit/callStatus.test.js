const fs = require('node:fs');
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
function feature(file, name, context = {}) {
  const src = fs.readFileSync(require.resolve('../../src/composer/features/' + file), 'utf8');
  return vm.runInNewContext(src + '\n' + name, context);
}

test('Vault only shows the first model call outcome', () => {
  const { showModelCall } = feature('vault/credentials', 'createComposerVaultCredentials')({});
  const label = {};
  showModelCall(label);
  assert.equal(label.textContent, 'No calls yet');
  for (const [result, text] of [['failed', 'Call failed'], ['succeeded', 'First call succeeded']]) {
    showModelCall(label, result);
    assert.equal(label.textContent, text);
    assert.equal(label.hidden, false);
    showModelCall(label, 'done');
    assert.equal(label.hidden, true);
    assert.equal(label.textContent, '');
  }
});

test('failed first call does not confirm a sibling or remove Ignore, reconnect refreshes', async () => {
  let events, retry, refreshes = 0;
  class EventSource {
    constructor() { events = this; }
    addEventListener(name, fn) { this[name] = fn; }
    close() {}
  }
  const state = { apiToken: 'fixture', scan: { connectedBindings: { b: 10 }, apps: [] } };
  const label = {};
  const slots = [{ dataset: { bindingId: 'a' }, firstElementChild: label }];
  const create = feature('discovery/events', 'createComposerScanEvents', {
    EventSource, setTimeout(fn) { retry = fn; },
    document: { querySelectorAll: s => s.startsWith('.conn-slot') ? slots : [] },
  });
  create({ state, acLoadDeepJobs() {}, loadClientToken() {},
    showModelCall(el, value) { el.value = value; },
    scanReload: { requestFreshView() { refreshes++; } },
  }).connectScanEvents();
  events.open();
  const send = body => events['model-call']({ data: JSON.stringify(body) });
  send({ id: 'a', firstCall: 'failed' });
  assert.equal(label.value, 'failed');
  assert.deepEqual(state.scan.connectedBindings, { b: 10 });
  send({ id: 'a', firstCall: 'done', at: 20 });
  assert.equal(label.value, 'done');
  assert.deepEqual(state.scan.connectedBindings, { a: 20, b: 10 });
  events.error();
  await retry();
  events.open();
  assert.equal(refreshes, 1);
});