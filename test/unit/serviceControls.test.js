'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../../src/composer/composer.js'), 'utf8');
const home = fs.readFileSync(path.join(__dirname, '../../src/composer/features/home/index.js'), 'utf8');
const diagnostics = fs.readFileSync(path.join(__dirname, '../../src/composer/features/diagnostics/index.js'), 'utf8');

function harness(api = async () => ({ status: 200, body: { checks: [] } }), options = {}) {
  const nodes = new Map();
  function node() {
    const classes = new Set();
    const attrs = {}; const listeners = {};
    return { _text: '', get textContent() { return this._text; },
      set textContent(value) { this._text = value; this.children = []; },
      disabled: false, children: [], dataset: {},
      classList: { add: x => classes.add(x), remove: x => classes.delete(x), contains: x => classes.has(x), toggle(x, force) { if (force === undefined) force = !classes.has(x); if (force) classes.add(x); else classes.delete(x); return force; } },
      append(...items) { for (const item of items) this.appendChild(item); }, appendChild(item) { item.parent = this; this.children.push(item); }, remove() { if (this.parent) this.parent.children = this.parent.children.filter(item => item !== this); }, focus() {},
      addEventListener(type, fn) { listeners[type] = fn; }, click() { if (!this.disabled) listeners.click?.(); },
      getAttribute(name) { return attrs[name]; }, setAttribute(name, value) { attrs[name] = value; } };
  }
  const $ = id => { if (!nodes.has(id)) nodes.set(id, node()); return nodes.get(id); };
  $('btn-diagnostics').textContent = 'Run diagnostics';
  $('btn-restart').textContent = 'Restart service';
  const notices = [];
  let slice = diagnostics.slice(diagnostics.indexOf('  // ---------------------------------------------------------------- diagnostics + restart'), diagnostics.lastIndexOf('\n};'));
  slice = slice.replaceAll('15000', '30').replaceAll('1000', '1');
  const pure = source.slice(source.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----'), source.indexOf('// ---- end pure-logic (unit-tested) ----'));
  const overview = home.slice(home.indexOf('  function setOverview(action)'), home.indexOf('  function showComposerPane('));
  const controls = new Function('$', 'document', 'api', 'authHeaders', 'mkBtn', 'toast', 'showNeedsAdminHint', 'setService', 'setStatus', 'sessionStorage', 'state', 'checkService', 'fetch', 'navbarCheck', `${pure}\n${overview}\n${slice}\nreturn { runDiagnostics, doRestart, setOverview };`)(
    $, { createElement: node }, api, () => ({}), (label, cls, click) => ({ textContent: label, click }),
    (...args) => notices.push(args), () => notices.push(['admin']),
    (value) => { $('navbar').dataset.state = value; }, () => {}, { removeItem() {} }, { apiToken: 'token' },
    async () => { $('navbar').dataset.state = options.connected ? 'ok' : 'error'; },
    options.fetch || (async () => new Promise(() => {})), $('navbar'));
  return { ...controls, $, notices };
}

test('diagnostics removes stale results while checking and keeps Close on failure', async () => {
  let finish;
  const h = harness(() => new Promise(resolve => { finish = resolve; }));
  h.$('diag-card').textContent = 'Old results';
  const pending = h.runDiagnostics();
  assert.notEqual(h.$('diag-card').textContent, 'Old results');
  finish({ status: 500, body: { error: 'failed' } });
  await pending;
  assert.equal(h.$('diag-card').children[0].children[1].textContent, 'Close');
  assert.equal(h.$('btn-diagnostics').disabled, false);
});

test('diagnostics times out even when its request never settles', async () => {
  const h = harness(() => new Promise(() => {}));
  await h.runDiagnostics();
  assert.equal(h.$('btn-diagnostics').disabled, false);
  assert.match(h.$('diag-card').children.at(-1).textContent, /timed out/i);
});

for (const status of [403, 409, 500]) test(`restart restores its label after HTTP ${status}`, async () => {
  const h = harness(async () => ({ status, body: {} }));
  await h.doRestart();
  assert.equal(h.$('btn-restart').textContent, 'Restart service');
  assert.equal(h.$('btn-restart').disabled, false);
});

test('restart health timeout offers retry when a probe hangs', async () => {
  const h = harness(async () => ({ status: 202 }));
  await h.doRestart();
  assert.equal(h.$('btn-restart').textContent, 'Retry restart');
  assert.equal(h.$('btn-restart').disabled, false);
  assert.equal(h.notices.some(([message]) => Array.isArray(message)), false);
});

test('closing diagnostics during a request keeps the completed report closed', async () => {
  let finish;
  let requests = 0;
  const h = harness(() => { requests++; return new Promise(resolve => { finish = resolve; }); });
  const pending = h.runDiagnostics();
  await h.runDiagnostics();
  h.$('diag-card').children[0].children[1].click();
  finish({ status: 200, body: { checks: [{ id: 'vault', status: 'ok' }] } });
  await pending;
  assert.equal(requests, 1);
  assert.equal(h.$('diag-card').classList.contains('hidden'), true);
  assert.match(h.$('diag-card').children[1].children[1].textContent, /Vault opens/);
});

test('restart does not announce success when the authenticated reconnect fails', async () => {
  const h = harness(async () => ({ status: 202 }), { fetch: async () => ({ ok: true }) });
  await h.doRestart();
  assert.equal(h.notices.some(([message]) => Array.isArray(message)), false);
  assert.match(h.notices.at(-1)[0], /reconnection failed/);
});

test('restart announces success only after reconnecting', async () => {
  const h = harness(async () => ({ status: 202 }), { connected: true, fetch: async () => ({ ok: true }) });
  await h.doRestart();
  assert.equal(h.notices.some(([message]) => Array.isArray(message)), true);
  assert.equal(h.$('btn-restart').textContent, 'Restart service');
});

test('diagnostics button hides and reopens an in-flight request, restoring the previous panel', async () => {
  let finish, requests = 0;
  const h = harness(() => { requests++; return new Promise(resolve => { finish = resolve; }); });
  h.$('tile-overview').dataset.open = 'discovery';
  h.$('btn-diagnostics').click();
  assert.equal(h.$('tile-overview').dataset.open, 'diagnostics');
  assert.equal(h.$('protection-body').inert, true);
  assert.equal(h.$('discovery-body').inert, true);
  assert.equal(h.$('btn-diagnostics').textContent, 'Hide diagnostics');
  assert.equal(h.$('btn-diagnostics').getAttribute('aria-expanded'), 'true');
  h.$('btn-diagnostics').click();
  assert.equal(h.$('tile-overview').dataset.open, 'discovery');
  assert.equal(h.$('diag-card').classList.contains('hidden'), true);
  h.$('btn-diagnostics').click();
  assert.equal(requests, 1);
  assert.equal(h.$('tile-overview').dataset.open, 'diagnostics');
  finish({ status: 200, body: { checks: [{ id: 'vault', status: 'ok' }] } });
  await new Promise(resolve => setImmediate(resolve));
});

test('diagnostics restores active subtab from both and header actions replace it', () => {
  for (const [appsHidden, expected] of [[false, 'discovery'], [true, 'protection']]) {
    const h = harness();
    h.$('tile-overview').dataset.open = 'both';
    h.$('pane-apps').hidden = appsHidden;
    h.setOverview('diagnostics');
    assert.equal(h.$('tile-overview').dataset.open, 'diagnostics');
    h.setOverview('close');
    assert.equal(h.$('tile-overview').dataset.open, expected);
    h.setOverview('diagnostics');
    h.setOverview('discovery');
    assert.equal(h.$('tile-overview').dataset.open, 'discovery');
    assert.equal(h.$('diag-card').classList.contains('hidden'), true);
  }
});

test('repeated Hide and Run after completed reports issue one request per run', async () => {
  let requests = 0;
  const h = harness(async () => {
    requests++;
    return { status: 200, body: { checks: [{ id: 'vault', status: 'ok' }] } };
  });
  h.$('tile-overview').dataset.open = 'protection';
  h.$('pane-apps').hidden = true;
  for (let count = 1; count <= 3; count++) {
    h.$('btn-diagnostics').click();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(requests, count);
    assert.equal(h.$('btn-diagnostics').textContent, 'Hide diagnostics');
    h.$('btn-diagnostics').click();
    assert.equal(h.$('btn-diagnostics').textContent, 'Run diagnostics');
    assert.equal(h.$('tile-overview').dataset.open, 'protection');
  }
});

test('diagnostics reports a single summary without copying check details', async () => {
  for (const [status, level] of [['ok', 'ok'], ['warn', 'warn'], ['fail', 'err']]) {
    const h = harness(async () => ({ status: 200, body: { checks: [{ id: 'fixture', status, detail: 'private-data' }] } }));
    await h.runDiagnostics();
    assert.equal(h.notices.length, 1);
    assert.equal(h.notices[0][1], level);
    assert.doesNotMatch(h.notices[0][0], /private-data/);
  }
});
