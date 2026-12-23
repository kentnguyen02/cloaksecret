'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createHistoryRows } = require('../../src/composer/historyRows');
const { historyAttention } = require('../../src/composer/historyView');

const source = fs.readFileSync(path.join(__dirname, '../../src/composer/composer.js'), 'utf8');
const history = fs.readFileSync(path.join(__dirname, '../../src/composer/features/history/index.js'), 'utf8');
const start = source.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
const end = source.indexOf('// ---- end pure-logic (unit-tested) ----');

test('activity target resolution follows the current credential location without mutations', () => {
  const resolveHistoryTarget = new Function(source.slice(start, end) + '\nreturn resolveHistoryTarget;')();
  const apps = [{ id: 'opencode', configs: [{ keys: [{ keyId: 'current-key', credentialId: 'cred-a' }] }] }];
  assert.deepEqual(resolveHistoryTarget({ credentialId: 'cred-a' }, apps, [{ id: 'cred-a' }]), { tab: 'vault', keyId: 'current-key', appId: 'opencode' });
  assert.deepEqual(resolveHistoryTarget({ credentialId: 'cred-b', appId: 'removed' }, apps, [{ id: 'cred-b' }]), { tab: 'unassigned', credentialId: 'cred-b' });
  assert.deepEqual(resolveHistoryTarget({ appId: 'opencode' }, apps, []), { tab: 'home', appId: 'opencode' });
  assert.equal(resolveHistoryTarget({ credentialId: 'deleted', appId: 'removed' }, apps, []), null);
});

test('receipt deep links clear the previous History page and cursor before lookup', async () => {
  const start = history.indexOf('  async function openHistoryReceipt(');
  const end = history.indexOf('  async function loadHistory(', start);
  assert.ok(start !== -1 && end > start);
  const hist = {
    showAll: false, type: 'keys', events: [{ id: 'filtered-row', ts: '2026-12-14T10:00:00Z' }],
    nextCursor: 'keys-page-cursor', targetEvent: { id: 'old-target' }, limit: 400,
    expanded: new Set(['old-target']), reqSeq: 0, dock: false,
  };
  const feed = { children: [] };
  const error = { textContent: '', classList: { add() {}, remove() {} } };
  const $ = id => id === 'hist-error' ? error : feed;
  const rendered = [];
  const renderHistory = events => {
    rendered.push(events.map(event => event.id));
    feed.children = events.map(event => ({
      dataset: { histId: event.id },
      scrollIntoView() {},
      querySelector: () => ({ focus() {} }),
    }));
  };
  let resolveLookup;
  const api = path => {
    assert.equal(path, '/admin/history?eventId=receipt-target');
    return new Promise(resolve => { resolveLookup = resolve; });
  };
  const openHistoryReceipt = new Function('hist', '$', 'syncHistoryFilters', 'showTab', 'api', 'authHeaders', 'renderHistory', 'HIST_DEFAULT_LIMIT',
    `${history.slice(start, end)}\nreturn openHistoryReceipt;`)(hist, $, () => {}, () => {}, api, () => ({}), renderHistory, 200);

  const pending = openHistoryReceipt('receipt-target');
  const beforeLookup = {
    showAll: hist.showAll,
    type: hist.type,
    events: hist.events.map(event => event.id),
    nextCursor: hist.nextCursor,
    targetEvent: hist.targetEvent,
    limit: hist.limit,
    rendered: [...rendered],
  };
  resolveLookup({ ok: true, body: { lookup: 'found', events: [{ id: 'receipt-target', ts: '2026-12-15T10:00:00Z' }] } });
  await pending;

  assert.equal(beforeLookup.showAll, true);
  assert.equal(beforeLookup.type, '');
  assert.deepEqual(beforeLookup.events, []);
  assert.equal(beforeLookup.nextCursor, null);
  assert.equal(beforeLookup.targetEvent, null);
  assert.equal(beforeLookup.limit, 200);
  assert.deepEqual(beforeLookup.rendered[0], []);
  assert.deepEqual(hist.events.map(event => event.id), ['receipt-target']);
  assert.deepEqual(rendered.at(-1), ['receipt-target']);
});

test('Repair confirms a saved endpoint without asking for a URL or a private override plan', () => {
  const actions = fs.readFileSync(path.join(__dirname, '../../src/composer/features/vault/actions.js'), 'utf8');
  const start = actions.indexOf('  function fixClick(');
  const end = actions.indexOf('  function startFixEditor(', start);
  assert.ok(start >= 0 && end > start);
  const key = { kind: 'ref', action: 'repair', baseUrl: null, refUrl: 'http://localhost/proxy/v1' };
  const row = { dataset: { app: 'demo' } };
  const calls = [];
  let confirm;
  const click = new Function('askConfirm', 'runFix', 'startFixEditor',
    actions.slice(start, end) + '\nreturn fixClick;')(
    (_, callback) => { confirm = callback; }, (...args) => calls.push(args),
    () => assert.fail('Repair should reuse the saved endpoint'));
  click(key, row, null);
  assert.equal(calls.length, 0);
  confirm();
  assert.deepEqual(calls, [[key, row, null, null]]);
});

test('History target navigation clears Vault and Unassigned filters before rendering and focuses the row', async () => {
  const start = source.indexOf('  async function openHistoryTarget(');
  const end = source.indexOf('\n  }', start) + 4;
  assert.ok(start !== -1 && end > start);

  for (const target of [
    { tab: 'vault', keyId: 'vault-key', appId: 'app' },
    { tab: 'unassigned', credentialId: 'unassigned-id' },
  ]) {
    const state = { filter: 'raw', openApps: new Set(), unassignedQuery: 'old search', scan: { apps: [] }, creds: [] };
    const feed = { scrollTop: 73 };
    const row = {
      dataset: target.keyId ? { app: target.appId, keyId: target.keyId } : { cred: target.credentialId },
      scrollIntoView(options) { this.scrolled = options; },
      focus(options) { this.focusOptions = options; },
    };
    const pane = { prepended: null, prepend(node) { this.prepended = node; }, querySelectorAll: () => target.keyId
      ? [{ dataset: { app: 'other', keyId: target.keyId } }, row] : [row] };
    const oldBack = { removed: false, remove() { this.removed = true; } };
    const $ = id => id === 'hist-feed' ? feed : id === 'hist-return' ? oldBack : id === `tab-${target.tab}` ? pane : null;
    const loadMatrix = async () => {};
    const resolveHistoryTarget = () => target;
    const renderMatrix = () => {
      if (target.tab === 'vault') {
        assert.equal(state.filter, null, 'the Vault filter is cleared before rows render');
        assert.equal(state.openApps.has(target.appId), true);
      } else assert.equal(state.unassignedQuery, '', 'the Unassigned query is cleared before rows render');
    };
    const selected = [];
    const showTab = name => selected.push(name);
    const mkBtn = () => ({ remove() {}, id: '' });
    const open = new Function('state', '$', 'loadMatrix', 'resolveHistoryTarget', 'renderMatrix', 'showTab', 'mkBtn',
      `${source.slice(start, end)}\nreturn openHistoryTarget;`)(state, $, loadMatrix, resolveHistoryTarget, renderMatrix, showTab, mkBtn);

    await open({ id: 'receipt' });
    assert.deepEqual(selected, [target.tab]);
    assert.equal(row.tabIndex, -1);
    assert.deepEqual(row.scrolled, { block: 'nearest' });
    assert.deepEqual(row.focusOptions, { preventScroll: true });
    assert.equal(pane.prepended.id, 'hist-return');
  }
});

function historyRowsFixture(hist = { expanded: new Set() }) {
  const makeNode = () => ({
    children: [],
    attributes: {},
    style: {},
    append(...nodes) { this.children.push(...nodes); },
    appendChild(node) { this.children.push(node); },
    setAttribute(name, value) { this.attributes[name] = value; },
    get classList() {
      const classes = new Set(this.className.split(' '));
      const update = (name, on) => {
        if (on) classes.add(name);
        else classes.delete(name);
        this.className = [...classes].join(' ');
      };
      return { remove: name => update(name, false), toggle: update };
    },
  });
  const document = { createElement: makeNode, createTextNode: text => ({ textContent: String(text) }) };
  const mkBtn = (textContent, className, activate) => Object.assign(makeNode(), { textContent, className, activate });
  return createHistoryRows({ document, state: {}, hist, mkBtn, reducedMotion: () => true, historyAttention });
}

function nodeText(node) {
  return (node.textContent || '') + (node.children || []).map(nodeText).join('');
}

test('proxy Details show the refusal reason stored on the request', () => {
  const renderRow = historyRowsFixture();
  const row = renderRow({ id: 'proxy-refusal', kind: 'proxy-request', req: { reason: 'credential rejected by Cloak' } });
  const details = row.children[0].children[2];
  assert.match(nodeText(details), /credential rejected by Cloak/);
});

test('diagnostic Details show each recorded check outcome', () => {
  const renderRow = historyRowsFixture();
  const row = renderRow({
    id: 'diagnostics', kind: 'operation', event: { action: 'diagnostics', summary: { success: 3, warning: 1, failed: 1 }, report: [
      { id: 'vault', status: 'fail', summary: 'One credential failed to open' },
      { id: 'storage', status: 'warn', summary: 'Vault storage uses a fallback' },
    ] },
  });
  const details = row.children[0].children[2];
  assert.match(nodeText(details), /vault: fail · One credential failed to open/);
  assert.match(nodeText(details), /storage: warn · Vault storage uses a fallback/);
  assert.match(nodeText(details), /3 checks passed · 1 warnings · 1 failed/);
});

test('History row Details share their expanded state with the next render', () => {
  const hist = { expanded: new Set() };
  const renderRow = historyRowsFixture(hist);
  const event = { id: 'request', kind: 'proxy-request' };
  const [, button, details] = renderRow(event).children[0].children;
  assert.equal(button.attributes['aria-expanded'], 'false');
  assert.match(details.className, /hidden/);
  button.activate();
  assert.equal(button.attributes['aria-expanded'], 'true');
  assert.doesNotMatch(details.className, /hidden/);
  assert.equal(hist.expanded.has(event.id), true);
  const [, nextButton, nextDetails] = renderRow(event).children[0].children;
  assert.equal(nextButton.attributes['aria-expanded'], 'true');
  assert.doesNotMatch(nextDetails.className, /hidden/);
  nextButton.activate();
  assert.match(nextDetails.className, /hidden/);
  assert.equal(hist.expanded.has(event.id), false);
});

test('scan refresh renders the visible view and catches up hidden views once', () => {
  assert.ok(start !== -1 && end > start);
  const createScanViewRefresh = new Function(source.slice(start, end) + '\nreturn createScanViewRefresh;')();
  let active = 'home';
  const calls = [];
  const refresh = createScanViewRefresh({
    renderMatrix: () => calls.push('matrix'),
    renderAppConnect: () => calls.push('home'),
    activeTab: () => active,
  });

  refresh.markDirty();
  refresh.markDirty();
  assert.deepEqual(calls, ['home', 'home']);
  active = 'vault';
  refresh.flush(active);
  refresh.flush(active);
  refresh.flush('unassigned');
  assert.deepEqual(calls, ['home', 'home', 'matrix']);

  active = 'history';
  refresh.markDirty();
  refresh.markDirty();
  refresh.flush(active);
  assert.deepEqual(calls, ['home', 'home', 'matrix']);
  active = 'unassigned';
  refresh.flush(active);
  refresh.flush('vault');
  active = 'home';
  refresh.flush(active);
  refresh.flush(active);
  assert.deepEqual(calls, ['home', 'home', 'matrix', 'matrix', 'home']);

  active = 'vault';
  refresh.markDirty();
  assert.deepEqual(calls, ['home', 'home', 'matrix', 'matrix', 'home', 'matrix']);
});

test('scan loading marks views dirty and tab switching flushes the active view', () => {
  const scanSrc = fs.readFileSync(path.join(__dirname, '../../src/composer/features/discovery/scan.js'), 'utf8');
  const load = scanSrc.slice(scanSrc.indexOf('  async function loadMatrix('), scanSrc.indexOf('  async function rescanAll('));
  const navigation = fs.readFileSync(path.join(__dirname, '../../src/composer/layout/navigation.js'), 'utf8');
  const tabStart = navigation.indexOf('  function showTab(');
  const tab = navigation.slice(tabStart, navigation.indexOf('\n  }', tabStart) + 4);
  assert.match(load, /markScanViewsDirty\(\)/);
  assert.doesNotMatch(load, /\brenderMatrix\(\)|\brenderAppConnect\(\)/);
  assert.match(tab, /flushScanViews\(active\)/);
});

test('shared credential links stay on the selected binding and paused rows count as drift', () => {
  const [resolve, group] = new Function(source.slice(start, end) + '\nreturn [resolveHistoryTarget,statusGroup];')();
  const apps = ['a','b'].map(id => ({id, configs:[{keys:[{keyId:id, bindingId:id, credentialId:'shared'}]}]}));
  assert.equal(resolve({credentialId:'shared',bindingId:'b'},apps,[]).appId,'b');
  assert.equal(resolve({credentialId:'shared',bindingId:'gone'},apps,[]),null);
  assert.equal(resolve({credentialId:'shared'},apps,[]),null);
  assert.equal(group({status:'cloaked',disconnected:true}),'drift');
});

test('late verified caller clears unknown attention only on successful requests', t => {
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'cloak-attn-'));
  t.after(() => fs.rmSync(dir,{recursive:true,force:true}));
  const history = require('../../src/cloak-core/history').createHistoryStore(dir);
  for (const outcome of ['success','fail']) {
    const row = history.append({kind:'proxy-request',req:{requestId:outcome, outcome, caller:{state:'unknown'}}});
    history.append({kind:'caller-enrichment',event:{targetEventId:row.id,requestId:outcome,caller:{state:'verified',appId:'a'}}});
  }
  assert.deepEqual(history.query({type:'connections'}).events.map(e=>e.req.outcome),['fail']);
});


test('background refresh ignores scan timestamps but notices changes to apps and credentials', () => {
  const sameScanContent = new Function(source.slice(start, end) + '\nreturn sameScanContent;')();
  const old = { generatedAt: 'one', apps: [{ id: 'a', configs: [{ keys: [{ status: 'raw' }] }] }] };
  const fresh = structuredClone(old); fresh.generatedAt = 'two';
  assert.equal(sameScanContent(old, fresh), true);
  fresh.apps[0].configs[0].keys[0].status = 'cloaked';
  assert.equal(sameScanContent(old, fresh), false);
  assert.equal(sameScanContent(null, fresh), false);
});
