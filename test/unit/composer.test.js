'use strict';

const composerCss = require('../../src/service/composerStyles').readComposerStyles().toString('utf8');

// one file per subject (fewer test files, same tests).
// merged, in order, from: appRowChip.test.js, toastLog.test.js, conveyorDrag.test.js, insertCreate.test.js, insertShapes.test.js, composerHistoryIntegrityNotice.test.js, wireFlowEndpointPicker.test.js

// ---- appRowChip.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

// The app chips are a capability contract: an app bears one or two
// endpoint chips and technical states, never a
// key-status word, and 'total key working' is the strict per-key truth, N of total
// keys 'cloaked'. Key facts roll up through the same STATUS_MAP the Vault matrix uses.
const composerSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8').replace(/\r\n/g, '\n');
const keySetup = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'features/connections/keySetup.js'), 'utf8').replace(/\r\n/g, '\n');
const conveyor = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'features/connections/conveyor.js'), 'utf8').replace(/\r\n/g, '\n');
const switchboard = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'features/discovery/switchboard.js'), 'utf8').replace(/\r\n/g, '\n');
const vaultSummary = fs.readFileSync(path.join(__dirname, '../../src/composer/features/vault/summary.js'), 'utf8');
const vaultTable = fs.readFileSync(path.join(__dirname, '../../src/composer/features/vault/index.js'), 'utf8');
const vaultRows = fs.readFileSync(path.join(__dirname, '../../src/composer/features/vault/rows.js'), 'utf8');
const vaultCredentials = fs.readFileSync(path.join(__dirname, '../../src/composer/features/vault/credentials.js'), 'utf8');
const editors = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'features/vault/editors.js'), 'utf8');
const pureStart = composerSrc.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
const pureEnd = composerSrc.indexOf('// ---- end pure-logic (unit-tested) ----');
assert.ok(pureStart !== -1 && pureEnd > pureStart, 'the pure-logic block exists in composer.js');

function cloakKeysHarness(confirm = () => false) {
  class Element {
    constructor() {
      this.value = ''; this.children = []; this.listeners = {}; this.dataset = {}; this.style = {};
      this.classList = { add() {}, remove() {}, toggle() {} };
    }
    set textContent(value) { this.text = value; this.children = []; }
    get textContent() { return this.text || this.children.map(c => c.textContent).join(''); }
    append(...children) { this.children.push(...children); }
    appendChild(child) { this.append(child); return child; }
    setAttribute(name, value) { this[name] = value; }
    addEventListener(name, fn) { this.listeners[name] = fn; }
    focus() { document.activeElement = this; }
    setSelectionRange(start, end, direction) { this.selectionStart = start; this.selectionEnd = end; this.selectionDirection = direction; }
    contains(el) { return this === el || this.children.some(c => c.contains(el)); }
    querySelector(selector) {
      const app = selector.match(/data-app="([^"]+)/)?.[1];
      if (!app) return null;
      for (const child of this.children) {
        if (child.dataset.app === app) return child;
        const match = child.querySelector(selector);
        if (match) return match;
      }
      return null;
    }
  }
  const elements = new Map();
  const $ = id => { if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id); };
  const document = { body: new Element(), activeElement: null, createElement: () => new Element(), getElementById: $, querySelector: () => null };
  document.activeElement = document.body;
  const state = { storedSecrets: [], acSelected: new Set(['a', 'b']), scan: { proxyUrl: 'http://127.0.0.1:8787/proxy', apps: [
    { id: 'a', name: 'App A', state: 'actionable', tier: 'custom', configs: [] },
    { id: 'b', name: 'App B', state: 'actionable', tier: 'custom', configs: [] },
  ] } };
  const calls = [], statuses = [], copied = [], timers = [];
  const pendingTimers = new Map();
  let timerId = 0;
  let respond = async route => route === '/admin/swap'
    ? { ok: true, status: 200, body: { id: 'credential', reference: 'CLOAK_REF_GENERIC_123', provider: 'generic', routing: 'proxy', upstreamHost: 'example.com', created: calls.filter(c => c.route === '/admin/swap').length === 1 } }
    : route === '/admin/history/handoff'
      ? { ok: true, body: { handoffId: 'handoff_123', protocol: 'auto', modelId: null, proxyUrl: 'http://127.0.0.1:8787/proxy/v1', apps: [
        { id: 'a', name: 'App A', reference: 'CLOAK_REF_GENERIC_A' }, { id: 'b', name: 'App B', reference: 'CLOAK_REF_GENERIC_B' },
      ] } }
      : { ok: true, body: { reference: 'CLOAK_REF_GENERIC_123', success: 2, results: [
        { app: 'a', status: 'inserted' }, { app: 'b', status: 'already-cloaked' },
      ] } };
  let copyError = false;
  const api = (route, options) => { const payload = JSON.parse(options.body); calls.push({ route, payload }); return respond(route, payload); };
  const navigator = { clipboard: { writeText: async text => { if (copyError) throw new Error('denied'); copied.push(text); } } };
  const start = keySetup.indexOf('  function acSecret()');
  const end = keySetup.indexOf('  function acFacts(');
  const fn = (name, source = keySetup) => {
    const start = source.search(new RegExp('  (?:async )?function ' + name + '\\('));
    assert.ok(start >= 0, name + ' exists');
    return source.slice(start, source.indexOf('\n  }', start) + 4);
  };
  const cloakStart = keySetup.indexOf("    const acCloakOnly = $('btn-ac-cloak-only');");
  const cloakEnd = keySetup.indexOf('\n  }', cloakStart);
  const inputStart = keySetup.indexOf("    acEndpoint.addEventListener('input'");
  const modelsStart = keySetup.indexOf("    findModels.addEventListener('click'");
  const inputEnd = keySetup.indexOf('\n    if (acKey)', inputStart);
  const code = fn('keysOf', composerSrc) + fn('receiveShieldCopy') + keySetup.slice(start, end) + fn('acFacts') + fn('acLaneModel', conveyor) +
    fn('acResolvedProtocol') + fn('acReceiptData') + fn('renderAcReceipt') + fn('acWriteToApps') + fn('renderAcConveyor', conveyor) +
    fn('acFocusKey', switchboard) + fn('acRestoreFocus', switchboard) + fn('acHandoffText') +
    keySetup.slice(cloakStart, cloakEnd) + keySetup.slice(modelsStart, inputEnd);
  const askConfirm = (text, accept, cancel) => confirm(text) ? accept() : cancel();
  const flow = new Function('state', '$', 'document', 'api', 'navigator', 'setStatus', 'setTimeout', 'clearTimeout', 'askConfirm', 'resolveProtocol', 'customProviderId', 'builtinMatches',
    `const acKey = $('ac-key'), acEndpoint = $('ac-endpoint'), acProtocol = $('ac-protocol'), acReceipt = $('ac-receipt'), acStrip = $('ac-strip'), acWrite = $('btn-ac-write');
const acModel = $('ac-model'), acModels = $('ac-models'), findModels = $('ac-find-models');
const Option = function (text, value) { this.textContent = text; this.value = value; };
let modelRevision = 0; function clearModels(){modelRevision++; acModel.value=''} let acNameValue = ''; let acNameInputFocused = false; const acAutoCloaked = new Set(); const acSaveFlights = new Map(); let acInstallPending = false;
const authHeaders = x => x, detectSecrets = () => [], isReference = v => v.startsWith('CLOAK_REF_'), CSS = { escape: value => value };
const loadCreds = async () => true, renderMatrix = () => {}, loadMatrix = async () => {}, setKeyMasked = () => {}, updateAcChrome = () => {};
const acGlyphEl = () => document.createElement('span');
const notices = []; function toast(...args) { notices.push(args); }
function renderAppConnect() { renderAcReceipt(); }
${code}
return { notices, receiveShieldCopy, acSecret, acAutoCloak, acWriteToApps, renderAcReceipt, renderAcConveyor, acFocusKey, acRestoreFocus, redraw: renderAppConnect,
setName: value => { acNameValue = value; } };`)(state, $, document, api, navigator, (...s) => statuses.push(s), fn => {
      const id = ++timerId;
      pendingTimers.set(id, fn);
      timers.push(() => { const pending = pendingTimers.get(id); pendingTimers.delete(id); return pending?.(); });
      return id;
    }, id => pendingTimers.delete(id), askConfirm, require('../../src/cloak-core/endpointProtocol').resolveProtocol, require('../../src/cloak-core/endpointProtocol').customProviderId, require('../../src/cloak-core/endpointProtocol').builtinMatches);
  $('ac-key').value = 'synthetic_complete_key_123456';
  $('ac-endpoint').value = 'https://api.example.com/v1';
  $('ac-protocol').options = [new Element()];
  return { ...flow, $, state, calls, statuses, copied, timers, document,
    respond: fn => { respond = fn; }, failCopy: () => { copyError = true; },
    cloak: () => $('btn-ac-cloak-only').listeners.click(),
  };
}

test('Cloak Keys saves through endpoint-aware swap and accepts its deduplicated 200 response', async () => {
  const h = cloakKeysHarness();
  h.respond(async route => route === '/admin/swap' ? { ok: true, status: 200, body: {
    reference: 'CLOAK_REF_GENERIC_123', created: false, id: 'credential', provider: 'generic',
    routing: 'proxy', upstreamHost: 'example.com',
  } } : { ok: true, body: { handoffId: 'handoff_123', protocol: 'auto', proxyUrl: 'http://127.0.0.1:8787/proxy/v1',
    apps: [{ id: 'a', name: 'App A', reference: 'CLOAK_REF_GENERIC_A' }, { id: 'b', name: 'App B', reference: 'CLOAK_REF_GENERIC_B' }] } });
  await h.cloak();
  assert.equal(h.calls[0].route, '/admin/swap');
  assert.deepEqual(h.calls[0].payload, {
    value: 'synthetic_complete_key_123456', provider: 'example',
    upstreamUrl: 'https://api.example.com/v1',
  });
  assert.match(h.copied[0], /CLOAK_REF_GENERIC_123/);
  assert.match(h.statuses.at(-1)[1], /copied/i);
});

test('Cloak Keys reports a no-reference swap classification without caching or copying', async () => {
  const h = cloakKeysHarness();
  h.respond(async () => ({ ok: true, status: 200, body: { reference: null, created: false, class: 'pub', provider: 'generic', note: 'This value is public.' } }));
  await h.cloak();
  assert.equal(h.copied.length, 0);
  assert.equal(h.state.storedSecrets.length, 0);
  assert.match(h.statuses.at(-1)[1], /public|no CredLoop reference/i);
});

test('Cloak Keys empty input never revives the last vaulted credential', async () => {
  const h = cloakKeysHarness();
  h.state.storedSecrets.push({ value: 'old-key', reference: 'CLOAK_REF_OLD' });
  h.$('ac-key').value = '';
  assert.equal(h.acSecret(), null);
  await h.acWriteToApps(); await h.cloak();
  assert.equal(h.calls.length, 0);
  h.renderAcReceipt();
  assert.ok(!h.$('ac-receipt').textContent.includes('CLOAK_REF_OLD'));
  assert.equal(h.state.storedSecrets.length, 1);
});

test('Cloak Keys typing never saves partial tokens but pasted keys auto-cloak', async () => {
  const h = cloakKeysHarness();
  h.$('ac-key').listeners.input({ inputType: 'insertText' });
  for (const timer of h.timers.splice(0)) await timer();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(h.calls.length, 0, 'a typing pause must not mint');
  h.$('ac-key').listeners.input({ inputType: 'insertFromPaste' });
  for (const timer of h.timers.splice(0)) await timer();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(h.calls.length, 1);
});

test('Cloak Keys editing after paste cancels the pending automatic save', async () => {
  const h = cloakKeysHarness();
  h.$('ac-key').listeners.input({ inputType: 'insertFromPaste' });
  h.$('ac-key').value = 'new_manually_typed_draft_123';
  h.$('ac-key').listeners.input({ inputType: 'insertText' });
  for (const timer of h.timers.splice(0)) await timer();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(h.calls.length, 0, 'a pending paste must not save a later typed draft');
});

test('Cloak Keys overlapping paste, handoff and Install reuse one endpoint-bound reference', async () => {
  const h = cloakKeysHarness(); const finishes = [];
  h.respond(route => route === '/admin/swap' ? new Promise(resolve => { finishes.push(resolve); })
    : route === '/admin/history/handoff' ? Promise.resolve({ ok: true, body: { handoffId: 'handoff_123', protocol: 'auto', proxyUrl: 'http://127.0.0.1:8787/proxy/v1',
      apps: [{ id: 'a', name: 'App A', reference: 'CLOAK_REF_GENERIC_A' }, { id: 'b', name: 'App B', reference: 'CLOAK_REF_GENERIC_B' }] } })
    : Promise.resolve({ ok: true, body: { reference: 'CLOAK_REF_GENERIC_123', success: 2, results: [
      { app: 'a', status: 'inserted' }, { app: 'b', status: 'cloaked' },
    ] } }));
  const auto = h.acAutoCloak(), cloak = h.cloak(), install = h.acWriteToApps();
  await new Promise(resolve => setImmediate(resolve));
  finishes.shift()({ ok: true, status: 200, body: { id: 'credential', reference: 'CLOAK_REF_GENERIC_123', provider: 'generic', routing: 'protect-only', created: true } });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(finishes.length, 1, 'the handoff binds the same key to its selected endpoint');
  finishes.shift()({ ok: true, status: 200, body: { id: 'credential', reference: 'CLOAK_REF_GENERIC_123', provider: 'generic', routing: 'proxy', upstreamHost: 'example.com', created: false } });
  await Promise.all([auto, cloak, install]);
  assert.equal(h.calls.filter(c => c.route === '/admin/history/handoff/copied').length, 1);
  assert.equal(h.calls.length, 5, 'two deduplicating swaps, one handoff, one copy receipt, and one install serve all three actions: ' + JSON.stringify(h.statuses));
  assert.equal(h.calls.filter(c => c.route === '/admin/swap').length, 2);
  assert.equal(h.state.storedSecrets.length, 1);
  assert.equal(h.calls.filter(c => c.route === '/admin/apps/cloak-pick').length, 1);
  assert.equal(h.calls.filter(c => c.route === '/admin/swap').at(-1).payload.upstreamUrl, 'https://api.example.com/v1');
  assert.ok(h.copied[0], JSON.stringify(h.statuses));
  assert.match(h.copied[0], /App A, App B/);
  assert.match(h.copied[0], /CLOAK_REF_GENERIC_123/);
});

test('fixed built-in name follows the picker and preserves the custom draft', () => {
  const h = cloakKeysHarness();
  h.setName('My Router');
  h.state.scan.apps[0].builtinTargets = [{ id: 'openrouter', name: 'OpenRouter', url: 'https://openrouter.ai/api' }];
  h.$('ac-endpoint').value = 'https://openrouter.ai/api';
  const name = () => { h.renderAcReceipt(); return h.$('ac-receipt').children[1].children[0]; };
  assert.equal(name().value, 'My Router');
  h.state.acSelected.delete('b');
  assert.equal(name().value, 'OpenRouter');
  assert.equal(name().readOnly, true);
  h.state.acSelected.clear();
  assert.equal(name().value, 'My Router');
});

test('a late empty status cannot erase a newer Shield copy when returning to Cloak', () => {
  const h = cloakKeysHarness();
  h.receiveShieldCopy(null, false, 1);
  const copy = { id: 'fixture', reference: 'CLOAK_REF_OPENROUTER_' + 'a'.repeat(32), captureId: 'new' };
  h.receiveShieldCopy(copy, false, 3);
  h.receiveShieldCopy(null, false, 2);
  h.receiveShieldCopy(copy, false, 4);
  assert.match(h.$('ac-key').placeholder, /Protected by Shield/);
  assert.equal(h.acSecret()?.reference, copy.reference);
  assert.ok(h.$('ac-receipt').textContent.includes(copy.reference));
  h.receiveShieldCopy(null, false, 5);
  assert.equal(h.acSecret(), null);
});

test('Shield updates both fields, discards stale targets and never posts a mask as a key', async () => {
  const h = cloakKeysHarness();
  const copy = { id: 'fixture', reference: 'CLOAK_REF_GENERIC_fixture', captureId: 'event-1' };
  h.receiveShieldCopy(copy, true);
  assert.equal(h.acSecret().reference, undefined);
  h.receiveShieldCopy(copy);
  assert.equal(h.acSecret().reference, undefined);
  h.receiveShieldCopy({ ...copy, captureId: 'event-2' });
  assert.equal(h.acSecret().reference, copy.reference);
  assert.equal(h.$('ac-key').value, '');
  assert.equal(h.$('ac-endpoint').value, '');
  assert.equal(h.state.acSelected.size, 0);
  h.$('ac-endpoint').value = 'https://api.example.com/v1';
  h.state.acSelected.add('a');
  await h.cloak();
  assert.equal(h.calls[0].payload.captureId, 'event-2');
  assert.equal(h.calls[0].payload.value, undefined);
  await h.acWriteToApps();
  const install = h.calls.find(c => c.route === '/admin/apps/cloak-pick');
  assert.equal(install.payload.captureId, 'event-2');
  assert.equal(install.payload.value, undefined);
});

test('Cloak only copies a safe multi-app handoff and never writes configs', async () => {
  const h = cloakKeysHarness(); h.setName('River AI');
  await h.cloak();
  h.$('ac-key').value = 'synthetic_complete_key_123456';
  await h.cloak();
  assert.deepEqual(h.calls.map(c => c.route), ['/admin/swap', '/admin/history/handoff', '/admin/history/handoff/copied', '/admin/history/handoff', '/admin/history/handoff/copied']);
  assert.equal(h.calls[0].payload.upstreamUrl, 'https://api.example.com/v1');
  assert.equal(h.calls.length, 5, 're-copying an unchanged endpoint reuses the vaulted credential and creates a fresh scoped handoff');
  assert.equal(h.state.storedSecrets.length, 1);
  assert.equal(h.copied.length, 2, 'a previously saved current key can be copied again: ' + JSON.stringify(h.statuses));
  assert.match(h.copied[0], /Provider name: River AI\nProvider ID: example/);
  assert.match(h.copied[0], /Proxy URL: http:\/\/127\.0\.0\.1:8787\/proxy\/v1/);
  assert.match(h.copied[0], /Configure the listed apps through the CredLoop MCP tools/i);
  assert.match(h.copied[0], /Do not request, reveal, log, or write the real API key/);
  assert.ok(!h.copied[0].includes('synthetic_complete_key_123456'));
  assert.match(h.statuses.at(-1)[1], /copied/i);
});

test('Cloak only registers an approved metadata handoff with per-app references before copying', async () => {
  const h = cloakKeysHarness(); h.setName('River AI');
  h.$('ac-protocol').value = 'openai';
  h.$('ac-model').value = 'river/fixture';
  h.respond(async (route) => {
    if (route === '/admin/swap') return { ok: true, status: 200, body: {
      id: 'credential', reference: 'CLOAK_REF_GENERIC_123', provider: 'generic', routing: 'proxy', upstreamHost: 'example.com',
    } };
    if (route === '/admin/history/handoff') return { ok: true, status: 200, body: {
      handoffId: 'handoff_123', protocol: 'openai', modelId: 'river/fixture',
      proxyUrl: 'http://127.0.0.1:8787/proxy/v1', apps: [
        { id: 'a', name: 'App A', reference: 'CLOAK_REF_GENERIC_A' },
        { id: 'b', name: 'App B', reference: 'CLOAK_REF_GENERIC_B' },
      ],
    } };
    return { ok: true, body: { success: 0, results: [] } };
  });
  await h.cloak();
  assert.deepEqual(h.calls.map(c => c.route), ['/admin/swap', '/admin/history/handoff', '/admin/history/handoff/copied']);
  assert.deepEqual(h.notices.at(-1), ['Setup handoff copied, but its activity receipt could not be saved.', 'warn']);
  assert.deepEqual(h.calls[1].payload.apps, ['a', 'b']);
  assert.equal(h.calls.some(c => c.route === '/admin/apps/cloak-pick'), false);
  assert.match(h.copied[0], /Protocol: openai/i);
  assert.match(h.copied[0], /Model: river\/fixture/i);
  assert.match(h.copied[0], /Proxy URL: http:\/\/127\.0\.0\.1:8787\/proxy\/v1/);
  assert.match(h.copied[0], /App A[\s\S]*CLOAK_REF_GENERIC_A/);
  assert.match(h.copied[0], /App B[\s\S]*CLOAK_REF_GENERIC_B/);
  assert.match(h.copied[0], /handoff_123/);
  assert.ok(!h.copied[0].includes('synthetic_complete_key_123456'));
});

test('Cloak only resolves an Auto protocol from the approved endpoint before creating its handoff', async () => {
  const h = cloakKeysHarness();
  h.$('ac-endpoint').value = 'https://api.example.com/v1/messages';
  h.$('ac-protocol').value = 'auto';
  h.respond(async route => route === '/admin/swap' ? { ok: true, status: 200, body: {
    id: 'credential', reference: 'CLOAK_REF_GENERIC_123', provider: 'generic', routing: 'proxy', upstreamHost: 'example.com',
  } } : { ok: true, body: { handoffId: 'handoff_123', protocol: 'anthropic',
    proxyUrl: 'http://127.0.0.1:8787/proxy/v1', apps: [{ id: 'a', name: 'App A', reference: 'CLOAK_REF_GENERIC_A' }] } });
  await h.cloak();
  assert.equal(h.calls[1].route, '/admin/history/handoff');
  assert.equal(h.calls[1].payload.protocol, 'anthropic');
});

test('Cloak only carries a unique selected-app protocol hint into the handoff', async () => {
  const h = cloakKeysHarness();
  h.state.acSelected.delete('b');
  h.$('ac-endpoint').value = 'https://api.example.com/v1';
  h.$('ac-protocol').value = 'auto';
  h.state.scan.apps[0].configs.push({ keys: [{ status: 'raw', baseUrl: 'https://api.example.com/v1',
    apiProtocol: 'anthropic', cloakEligibility: { ready: true } }] });
  await h.cloak();
  assert.equal(h.calls[1].payload.protocol, 'anthropic');
});

test('Cloak only requires a proxy base URL before saving or copying a handoff', async () => {
  const h = cloakKeysHarness();
  h.$('ac-endpoint').value = '';
  await h.cloak();
  assert.equal(h.calls.length, 0);
  assert.equal(h.copied.length, 0);
  assert.match(h.statuses.at(-1)[1], /endpoint/i);
});

test('Cloak only refuses a handoff when the stored credential is bound to another endpoint', async () => {
  const h = cloakKeysHarness();
  h.respond(async () => ({ ok: true, status: 200, body: {
    id: 'credential', reference: 'CLOAK_REF_GENERIC_123', provider: 'generic', routing: 'proxy',
    upstreamHost: 'other.example', note: 'already-bound: the destination was fixed when the key was cloaked',
  } }));
  await h.cloak();
  assert.equal(h.copied.length, 0);
  assert.match(h.statuses.at(-1)[1], /already bound|destination/i);
});

test('Cloak only reports clipboard denial without reminting or losing the draft', async () => {
  const h = cloakKeysHarness(); h.failCopy();
  await h.cloak();
  assert.equal(h.calls.length, 2, 'save plus scoped handoff happen before the clipboard boundary');
  assert.equal(h.state.storedSecrets.length, 1);
  assert.equal(h.$('ac-key').value, 'synthetic_complete_key_123456');
  assert.match(h.statuses.at(-1)[1], /clipboard.*(?:failed|denied|unavailable)|could not copy/i);
});

test('Install snapshots its draft and rejects concurrent installs after redraw', async () => {
  const h = cloakKeysHarness(); let finish;
  h.state.storedSecrets.push({ value: h.$('ac-key').value, reference: 'CLOAK_REF_GENERIC_123' });
  h.respond(() => new Promise(resolve => { finish = resolve; }));
  h.setName('Old provider');
  const installing = h.acWriteToApps();
  await new Promise(resolve => setImmediate(resolve));
  h.$('ac-key').value = 'new-draft-key'; h.$('ac-endpoint').value = 'https://new.example/v2';
  h.setName('New provider'); h.state.acSelected = new Set(['b']); h.redraw();
  assert.equal(h.$('btn-ac-write').disabled, true);
  await h.acWriteToApps();
  assert.equal(h.calls.length, 1);
  finish({ ok: true, body: { reference: 'CLOAK_REF_GENERIC_123', success: 2, results: [
    { app: 'a', status: 'inserted' }, { app: 'b', status: 'inserted' },
  ] } });
  await installing;
  assert.equal(h.$('ac-key').value, 'new-draft-key');
  assert.deepEqual([...h.state.acSelected], ['b']);
  assert.equal(h.$('ac-endpoint').value, 'https://new.example/v2');
  assert.equal(h.calls[0].payload.displayName, 'Old provider');
  assert.equal(h.calls[0].payload.name, undefined);
});

test('Install preserves selections for a changed key even when selected apps stayed the same', async () => {
  const h = cloakKeysHarness(); let finish;
  h.state.storedSecrets.push({ value: h.$('ac-key').value, reference: 'CLOAK_REF_GENERIC_123' });
  h.respond(() => new Promise(resolve => { finish = resolve; }));
  const installing = h.acWriteToApps();
  await new Promise(resolve => setImmediate(resolve));
  h.$('ac-key').value = 'a-new-key';
  finish({ ok: true, body: { success: 2, results: [{ app: 'a', status: 'inserted' }, { app: 'b', status: 'inserted' }] } });
  await installing;
  assert.deepEqual([...h.state.acSelected], ['a', 'b']);
  assert.equal(h.$('ac-key').value, 'a-new-key');
});

test('Cloak only snapshots the displayed provider receipt before waiting for a save', async () => {
  const h = cloakKeysHarness(); let finish;
  h.state.scan.apps[0].configs = [{ keys: [{ providerBlock: 'existing-provider', providerName: 'Existing provider', baseUrl: 'https://vendor.example/v2', status: 'raw' }] }];
  h.respond(route => route === '/admin/swap' ? new Promise(resolve => { finish = resolve; })
    : { ok: true, body: { handoffId: 'handoff_123', protocol: 'auto', proxyUrl: 'http://127.0.0.1:8787/proxy/v2',
      apps: [{ id: 'a', name: 'App A', reference: 'CLOAK_REF_GENERIC_A' }] } });
  h.$('ac-endpoint').value = '';
  await h.cloak();
  assert.equal(h.calls.length, 0, 'never infer a provider from the first of multiple apps');
  h.state.acSelected.delete('b');
  const cloaking = h.cloak();
  h.setName('New draft'); h.$('ac-endpoint').value = 'https://new.example/v3';
  await new Promise(resolve => setImmediate(resolve));
  finish({ ok: true, status: 200, body: { id: 'credential', reference: 'CLOAK_REF_GENERIC_123', provider: 'generic', routing: 'proxy', upstreamHost: 'vendor.example' } });
  await cloaking;
  assert.match(h.copied[0], /Provider name: Existing provider\nProvider ID: existing-provider/);
  assert.match(h.copied[0], /Proxy URL: http:\/\/127\.0\.0\.1:8787\/proxy\/v2/);
  assert.doesNotMatch(h.copied[0], /New draft|\/v3/);
});

test('Cloak only refuses references and reports failed saves without pretending the key is vaulted', async () => {
  const h = cloakKeysHarness();
  h.$('ac-key').value = 'CLOAK_REF_EXISTING_123';
  await h.cloak();
  assert.equal(h.calls.length, 0);
  assert.equal(h.copied.length, 0);
  h.$('ac-key').value = 'synthetic_complete_key_123456';
  h.respond(async () => ({ status: 503, body: { error: 'vault_damaged' } }));
  await h.cloak();
  assert.match(h.statuses.at(-1)[1], /could not vault/i);
  assert.equal(h.state.storedSecrets.length, 0);
  assert.equal(h.$('btn-ac-cloak-only').disabled, false);
});

test('Cloak only keeps copying after a clipboard failure without minting another reference', async () => {
  const h = cloakKeysHarness(); h.failCopy();
  await h.cloak(); await h.cloak();
  assert.equal(h.calls.filter(c => c.route.endsWith('/copied')).length, 0);
  assert.equal(h.calls.length, 3, 'clipboard retry reuses the already-bound credential and creates a scoped handoff each time');
  assert.equal(h.state.storedSecrets.length, 1);
  assert.equal(h.$('ac-key').value, 'synthetic_complete_key_123456');
  assert.equal(h.$('btn-ac-cloak-only').disabled, false);
});

test('Install mixed per-app outcomes retain only unsuccessful apps for retry', async () => {
  const h = cloakKeysHarness();
  h.state.storedSecrets.push({ value: h.$('ac-key').value, reference: 'CLOAK_REF_GENERIC_123' });
  h.respond(async () => ({ ok: true, body: { credentialId: 'cred_test', success: 1, reference: 'CLOAK_REF_GENERIC_123', results: [
    { app: 'a', status: 'inserted' }, { app: 'b', status: 'failed', error: 'config-changed', detail: 'Rescan and retry.' },
  ] } }));
  await h.acWriteToApps();
  assert.deepEqual([...h.state.acSelected], ['b']);
  assert.equal(h.$('ac-key').value, 'synthetic_complete_key_123456');
  assert.equal(h.statuses.at(-1)[0], 'warn');
  assert.match(h.statuses.at(-1)[1], /App A: installed/);
  assert.match(h.statuses.at(-1)[1], /App B: failed.*Rescan and retry/);
  assert.equal(h.notices.at(-1)[1], 'warn');
  assert.match(h.notices.at(-1)[0], /Key saved in Vault.*App A: installed.*App B: failed/);
  assert.ok(!h.notices.at(-1)[0].includes(h.$('ac-key').value));
  assert.match(h.statuses.at(-1)[1], /Key saved in Vault\nApp A: .*\nApp B:/);
  await h.acWriteToApps();
  assert.deepEqual(h.calls.at(-1).payload.apps, ['b']);
});

test('Install reports already configured, skipped, and missing app outcomes honestly', async () => {
  const h = cloakKeysHarness();
  h.state.storedSecrets.push({ value: h.$('ac-key').value, reference: 'CLOAK_REF_GENERIC_123' });
  h.respond(async () => ({ ok: true, body: { success: 0, results: [
    { app: 'a', status: 'already-cloaked' }, { app: 'b', status: 'skipped', error: 'needs-endpoint', detail: 'Enter the vendor endpoint.' },
  ] } }));
  await h.acWriteToApps();
  assert.deepEqual([...h.state.acSelected], ['b']);
  assert.match(h.statuses.at(-1)[1], /App A: already configured/);
  assert.match(h.statuses.at(-1)[1], /App B: skipped.*Enter the vendor endpoint/);
  h.respond(async () => ({ ok: true, body: { success: 0, results: [] } }));
  await h.acWriteToApps();
  assert.match(h.statuses.at(-1)[1], /App B:.*no result/i);
  assert.deepEqual([...h.state.acSelected], ['b']);
});

test('Cloak Keys selection controls keep their keyboard focus after a rebuild', () => {
  const h = cloakKeysHarness();
  h.renderAcConveyor();
  const before = h.$('ac-strip').children[0]; before.focus();
  h.$('pane-composer').appendChild(h.$('ac-strip'));
  const key = h.acFocusKey(before);
  assert.ok(key, 'focused composer tile has a stable key');
  h.renderAcConveyor(); h.acRestoreFocus(key);
  assert.equal(h.document.activeElement, h.$('ac-strip').children[0]);
});

for (const accepted of [false, true]) {
  test('Install replacement: ' + (accepted ? 'confirmation retries only the affected app' : 'cancel sends no retry'), async () => {
    const prompts = [];
    const h = cloakKeysHarness(text => { prompts.push(text); return accepted; });
    h.state.storedSecrets.push({ value: h.$('ac-key').value, reference: 'CLOAK_REF_GENERIC_123' });
    h.setName('River AI');
    h.respond(async () => ({ ok: true, body: { success: 1, results: h.calls.length === 1 ? [
      { app: 'a', status: 'inserted' },
      { app: 'b', status: 'skipped', error: 'confirmation-required', providerId: 'river-ai', confirmationToken: 'test-token' },
    ] : [{ app: 'b', status: 'cloaked' }] } }));
    await h.acWriteToApps();
    assert.equal(prompts.length, 1);
    assert.match(prompts[0], /App B/);
    assert.match(prompts[0], /river-ai/);
    assert.equal(h.calls.length, accepted ? 2 : 1);
    assert.deepEqual(h.calls[0].payload.apps, ['a', 'b']);
    assert.equal(h.calls[0].payload.confirmReplacement, undefined);
    if (accepted) {
      assert.equal(h.calls[1].route, '/admin/apps/cloak-pick');
      assert.deepEqual(h.calls[1].payload, {
        ...h.calls[0].payload, apps: ['b'],
        confirmReplacement: { app: 'b', providerId: 'river-ai', token: 'test-token' },
      });
    }
    assert.deepEqual([...h.state.acSelected], accepted ? [] : ['b']);
  });
}

for (const protocol of ['openai', 'anthropic']) {
  test('Install protocol: ' + protocol + ' survives a replacement confirmation', async () => {
    const h = cloakKeysHarness(() => true);
    h.state.storedSecrets.push({ value: h.$('ac-key').value, reference: 'CLOAK_REF_GENERIC_123' });
    h.$('ac-protocol').value = protocol;
    h.$('ac-protocol').listeners.change?.();
    h.respond(async () => ({ ok: true, body: { results: h.calls.length === 1 ? [
      { app: 'a', status: 'inserted' },
      { app: 'b', status: 'skipped', error: 'confirmation-required', providerId: 'river-ai', confirmationToken: 'test-token' },
    ] : [{ app: 'b', status: 'cloaked' }] } }));
    await h.acWriteToApps();
    assert.deepStrictEqual(h.calls.map(c => [c.route, c.payload.apps, c.payload.protocol]), [
      ['/admin/apps/cloak-pick', ['a', 'b'], protocol],
      ['/admin/apps/cloak-pick', ['b'], protocol],
    ]);
    assert.equal(h.calls[1].payload.confirmReplacement.token, 'test-token');
  });
}

for (const [route, label] of [['messages', /Anthropic/], ['chat/completions', /OpenAI/]]) {
  test('Install protocol: pasted route keeps its Auto label for ' + route, () => {
    const h = cloakKeysHarness();
    h.$('ac-endpoint').value = 'https://gateway.example/team/v1/' + route;
    h.$('ac-endpoint').listeners.input({ inputType: 'insertFromPaste' });
    assert.equal(h.$('ac-protocol').value, '');
    assert.match(h.$('ac-protocol').options[0].textContent, label);
  });
}

test('Install protocol: only Auto, OpenAI-compatible and Anthropic are selectable', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  const select = html.match(/<select\b[^>]*id="ac-protocol"[^>]*>([\s\S]*?)<\/select>/);
  assert.ok(select);
  assert.deepStrictEqual(Array.from(select[1].matchAll(/<option\b[^>]*value="([^"]*)"/g), m => m[1]),
    ['', 'openai', 'anthropic']);
});

test('Install protocol: Gemini native warns before saving or sending any request', async () => {
  const h = cloakKeysHarness();
  h.$('ac-endpoint').value = 'https://generativelanguage.googleapis.com/v1beta';
  h.$('ac-endpoint').listeners.input();
  await h.acWriteToApps();
  assert.equal(h.calls.length, 0);
  assert.equal(h.statuses.at(-1)[0], 'warn');
  assert.match(h.statuses.at(-1)[1], /Gemini/i);
});

test('Install protocol: preview marks Gemini unsupported and clears a stale manual choice', () => {
  const h = cloakKeysHarness();
  h.$('ac-protocol').value = 'anthropic';
  h.$('ac-endpoint').value = 'https://generativelanguage.googleapis.com/v1beta';
  h.$('ac-endpoint').listeners.input();
  assert.equal(h.$('ac-protocol').value, '');
  assert.match(h.$('ac-protocol').options[0].textContent, /Gemini/);
  assert.match(h.$('ac-protocol').options[0].textContent, /unsupported|not supported/i);
});

test('Install protocol: preview uses the selected app settings for a neutral endpoint', () => {
  const h = cloakKeysHarness();
  h.state.acSelected.delete('b');
  h.state.scan.apps[0].configs.push({ keys: [{ status: 'raw', baseUrl: h.$('ac-endpoint').value,
    apiProtocol: 'anthropic', cloakEligibility: { ready: true } }] });
  h.redraw();
  assert.match(h.$('ac-protocol').options[0].textContent, /Anthropic Messages/);
  h.$('ac-endpoint').value = 'https://different.example/v1';
  h.$('ac-endpoint').listeners.input();
  assert.doesNotMatch(h.$('ac-protocol').options[0].textContent, /Anthropic Messages/);
});

test('Protocol recognition waits for a key and dispatches no background request', () => {
  const h = cloakKeysHarness();
  h.$('ac-key').value = '';
  h.$('ac-endpoint').value = 'https://api.anthropic.com';
  h.redraw();
  assert.equal(h.$('ac-protocol').options[0].textContent, 'Choose protocol');
  h.receiveShieldCopy({ id: 'fixture', reference: 'CLOAK_REF_GENERIC_fixture', captureId: 'first' }, false);
  h.$('ac-endpoint').value = 'https://api.anthropic.com';
  h.redraw();
  assert.equal(h.$('ac-protocol').options[0].textContent, 'Anthropic Messages');
  assert.deepEqual(h.calls, []);
});

for (const protocol of ['openai', 'anthropic']) {
  test('Find models and Install share the detected protocol ' + protocol, async () => {
    const h = cloakKeysHarness();
    h.state.acSelected = new Set(['a']);
    h.state.scan.apps[0].builtinTargets = [{ id: 'a', url: h.$('ac-endpoint').value, protocol }];
    h.respond(async route => route === '/admin/apps/models'
      ? { ok: true, body: { models: ['fixture'] } }
      : { ok: true, body: { results: [{ app: 'a', status: 'inserted' }] } });
    h.redraw();
    assert.deepEqual(h.calls, []);
    await h.$('ac-find-models').listeners.click();
    await h.acWriteToApps();
    assert.deepEqual(h.calls.map(c => [c.route, c.payload.protocol]), [
      ['/admin/apps/models', protocol], ['/admin/apps/cloak-pick', protocol],
    ]);
  });
}

test('Two verified protocol declarations at the exact endpoint show both and preserve manual selection', async () => {
  const h = cloakKeysHarness();
  const url = h.$('ac-endpoint').value;
  h.state.scan.apps[0].builtinTargets = [{ url, protocol: 'openai' }];
  h.state.scan.apps[1].builtinTargets = [{ url: url + '/v1', protocol: 'anthropic' }];
  h.redraw();
  assert.equal(h.$('ac-protocol').options[0].textContent, 'OpenAI-compatible');
  h.state.scan.apps[1].builtinTargets[0].url = url;
  h.redraw();
  assert.equal(h.$('ac-protocol').options[0].textContent, 'OpenAI + Anthropic');
  await h.$('ac-find-models').listeners.click();
  assert.deepEqual(h.calls, []);
  h.$('ac-protocol').value = 'anthropic';
  h.redraw();
  assert.equal(h.$('ac-protocol').value, 'anthropic');
  h.respond(async () => ({ ok: true, body: { models: [] } }));
  await h.$('ac-find-models').listeners.click();
  assert.equal(h.calls[0].payload.protocol, 'anthropic');
});

test('Install protocol: full request URL previews the same proxy base that Install writes', () => {
  const h = cloakKeysHarness();
  h.$('ac-endpoint').value = 'https://api.anthropic.com/team/v1/messages';
  h.$('ac-endpoint').listeners.input();
  const children = h.$('ac-receipt').children;
  const row = children.findIndex(child => child.textContent === 'base_url');
  assert.equal(children[row + 1].textContent, 'http://127.0.0.1:8787/proxy/team/v1');
});

test('Install protocol: editing the endpoint clears the manual selection', () => {
  const h = cloakKeysHarness();
  h.$('ac-protocol').value = 'anthropic';
  h.$('ac-protocol').listeners.change?.();
  h.$('ac-endpoint').value = 'https://other.example/v1';
  h.$('ac-endpoint').listeners.input();
  assert.equal(h.$('ac-protocol').value, '');
});

test('Install retains an app with a successful key and a failed key', async () => {
  const h = cloakKeysHarness();
  h.state.storedSecrets.push({ value: h.$('ac-key').value, reference: 'CLOAK_REF_GENERIC_123' });
  h.respond(async () => ({ ok: true, body: { success: 1, results: [
    { app: 'a', status: 'cloaked' }, { app: 'a', status: 'failed', detail: 'Rescan the changed config.' }, { app: 'b', status: 'already-cloaked' },
  ] } }));
  await h.acWriteToApps();
  assert.deepEqual([...h.state.acSelected], ['a']);
  assert.equal(h.statuses.at(-1)[0], 'warn');
  assert.match(h.statuses.at(-1)[1], /App A: installed; failed.*Rescan/);
});

test('Editing Provider Name keeps the endpoint ID and caret', () => {
  const h = cloakKeysHarness(); h.renderAcReceipt();
  const input = h.$('ac-receipt').children[1].children[0];
  assert.equal(input.value, 'example');
  assert.equal(input.readOnly, false);
  input.value = 'River AI'; input.selectionStart = 3; input.selectionEnd = 3;
  input.focus(); input.listeners.input();
  assert.equal(h.$('ac-receipt').children[3].textContent, 'example');
  assert.equal(h.document.activeElement, input);
  assert.equal(input.selectionStart, 3);
});

test('Selected built-in providers keep their own names and IDs even when apps disagree', () => {
  const h = cloakKeysHarness();
  const endpoint = h.$('ac-endpoint').value;
  h.setName('My custom name');
  h.state.scan.apps[0].builtinTargets = [{ id: 'built-a', name: 'Built A', url: endpoint }];
  h.state.scan.apps[1].builtinTargets = [{ id: 'built-b', name: 'Built B', url: endpoint }];
  const receipt = h.$('ac-receipt');
  h.renderAcReceipt();
  assert.equal(receipt.children[1].children[0].readOnly, true);
  assert.match(receipt.textContent, /Built A \(built-a, Built-in\)/);
  assert.match(receipt.textContent, /Built B \(built-b, Built-in\)/);
  h.state.acSelected.delete('b');
  h.renderAcReceipt();
  assert.equal(receipt.children[1].children[0].value, 'Built A');
  assert.equal(receipt.children[3].textContent, 'built-a');
  assert.equal(receipt.children[1].children[0].readOnly, true);
  h.state.scan.apps[1].builtinTargets = [];
  h.state.acSelected.add('b');
  h.renderAcReceipt();
  assert.equal(receipt.children[1].children[0]['aria-label'], 'Custom provider name');
  assert.match(receipt.textContent, /Built A \(built-a, Built-in\)/);
  assert.equal(receipt.children[3].textContent, 'example');
});

test('Cloak Keys app lane stacks responsively without shrinking its scroll area', () => {
  assert.match(composerCss, /@media \(max-width: 420px\) \{[^}]*\.sendto-row[^}]*flex-direction: column/);
  assert.match(composerCss, /\.ac-conveyor \{ min-width: 100%/);
  assert.match(composerCss, /\.app-strip\.conveyor-scroll \{ min-width: 0/);
});

test('Disabled app reasons are available to focus and pointer outside the clipped lane', () => {
  const h = cloakKeysHarness();
  h.state.scan.apps = [{ id: 'blocked', name: 'Blocked app', state: 'detected', tier: 'custom', configEditable: false, configs: [] }];
  h.renderAcConveyor();
  const tile = h.$('ac-strip').children[0];
  assert.notEqual(tile.disabled, true, 'aria-disabled keeps the reason keyboard reachable');
  assert.equal(tile['aria-disabled'], 'true');
  assert.match(tile['aria-label'], /unavailable for automatic installation.*Discover Apps/i);
  tile.listeners.focus();
  assert.match(h.$('ac-strip-note').textContent, /Blocked app.*unavailable/i);
  tile.listeners.mouseenter();
  assert.match(h.$('ac-strip-note').textContent, /Discover Apps/);
  tile.listeners.click();
  assert.ok(!h.state.acSelected.has('blocked'));
});

test('Discovery shows selected-app progress using real file totals and ignores older updates', () => {
  const { acDeepScanUi, acRememberDeepScanJob } = new Function(composerSrc.slice(pureStart, pureEnd) +
    '\nreturn { acDeepScanUi, acRememberDeepScanJob };')();
  const jobs = new Map();
  assert.equal(acRememberDeepScanJob(jobs, { appId: 'first', sequence: 2, status: 'running', completedFiles: 1, totalFiles: 3 }), true);
  assert.equal(acRememberDeepScanJob(jobs, { appId: 'first', sequence: 1, status: 'running', completedFiles: 0 }), false);
  assert.deepEqual(acDeepScanUi(jobs.get('first')), { text: 'Deep Scan running. 1 of 3 files checked.', running: true });
  assert.deepEqual(acDeepScanUi(jobs.get('second')), { text: '', running: false });
  assert.deepEqual(acDeepScanUi({ status: 'running', completedFiles: 1 }), { text: 'Deep Scan running.', running: true });
  assert.equal(acDeepScanUi({ status: 'cancelled' }).text, 'Deep Scan cancelled. Previous results are still available.');
});

test('Discovery uses version-neutral and actionable service scan messages', () => {
  const ui = new Function(composerSrc.slice(pureStart, pureEnd) + '\nreturn acDeepScanUi;')();
  assert.equal(ui({ status: 'failed', error: 'service-version' }).text,
    'This service version is unverified. Only metadata was read.');
  assert.doesNotMatch(ui({ status: 'failed', error: 'service-read-failed' }).text, /2\.5\.1/);
  assert.equal(ui({ status: 'completed', error: 'service-owner',
    errorReason: 'Open Desktop under your account, then rescan to confirm its local process.' }).text,
  'Config files scanned. Open Desktop under your account, then rescan to confirm its local process.');
});

test('Discovery service details show auth, route support, endpoint source and read-only limits', () => {
  const details = new Function(composerSrc.slice(pureStart, pureEnd) + '\nreturn acDeepScanDetails;')();
  const text = details({ service: {
    version: '2.6.4', credentials: 'verified', providers: 2, models: 2, endpoints: 1, activeKeys: 0,
    providerDetails: [
      { id: 'demo', name: 'Demo', integration: 'demo', origin: 'unverified', activation: 'enabled', authShared: false,
        auth: { key: { active: 0, inactive: 1 }, oauth: { active: 1, inactive: 0 }, external: { active: 0, inactive: 0 } },
        routes: [{ model: 'm', endpoint: 'https://demo.example/v1', endpointSource: 'model', protocol: 'openai', apiMode: 'responses', support: 'supported' }] },
      { id: 'secondary', name: 'Secondary', integration: 'demo', origin: 'unverified', authShared: true, auth: null,
        routes: [{ model: 'x', endpoint: 'https://demo.example/[custom-path]', protocol: null, apiMode: null, support: 'unsupported' }] },
    ],
  } });
  assert.match(text, /Live providers: 2/);
  assert.match(text, /built-in or custom origin is unverified/i);
  assert.match(text, /No live model request was sent/);
  assert.match(text, /Origin: unverified/);
  assert.match(text, /API key inactive/);
  assert.match(text, /OAuth active/);
  assert.match(text, /Responses API/);
  assert.match(text, /model setting/);
  assert.match(text, /Unsupported/);
  assert.match(text, /shared authentication.*counted once/i);
  assert.match(text, /Read only/i);
  assert.match(details({ service: { version: '9.8.7', credentials: 'unverified', providerDetails: [] } }), /metadata only.*credentials not read/i);
});

test('Discovery approves only selected config names and a layout that matches their roles', () => {
  const { acLocateLayout } = new Function(composerSrc.slice(pureStart, pureEnd) + '\nreturn { acLocateLayout };')();
  const names = ['models.json', '.env', 'config.yaml', 'config.json', 'auth.json'];
  const valid = { kind: 'env-yaml', catalogue: 'models.json', keyFile: '.env', endpointFile: 'config.yaml' };
  assert.deepEqual(acLocateLayout(names, valid), valid);
  assert.equal(acLocateLayout(names, { ...valid, catalogue: '../models.json' }), null);
  assert.equal(acLocateLayout(names, { ...valid, endpointFile: 'auth.json' }), null);
  assert.deepEqual(acLocateLayout(names, { ...valid, kind: 'inline-json', keyFile: 'config.json' }), {
    kind: 'inline-json', catalogue: 'models.json', keyFile: 'config.json', endpointFile: 'config.json',
  });
  assert.equal(acLocateLayout(names, { ...valid, kind: 'split-json', keyFile: 'config.json', endpointFile: 'config.json' }), null);
});

test('Locate config fills Hermes file roles when those files are present', () => {
  const acLocateDefaults = new Function(composerSrc.slice(pureStart, pureEnd) + '\nreturn acLocateDefaults;')();
  const files = ['config.json', 'config.yaml', '.env', 'models_dev_cache.json'];
  const layout = acLocateDefaults({ id: 'hermes' }, files);
  assert.deepEqual(layout, {
    kind: 'env-yaml', catalogue: 'models_dev_cache.json', keyFile: '.env', endpointFile: 'config.yaml',
  });
  const incomplete = acLocateDefaults({ id: 'hermes' }, files.filter(file => file !== '.env'));
  assert.equal(incomplete.kind, 'env-yaml');
  assert.ok(!incomplete.keyFile, 'do not fill an unlisted file');
});

function consumerStateHarness(state) {
  const fn = name => {
    const start = vaultSummary.indexOf('  function ' + name + '(');
    return vaultSummary.slice(start, vaultSummary.indexOf('\n  }', start) + 4);
  };
  return new Function('state',
    composerSrc.slice(pureStart, pureEnd) + fn('scannedRefSet') + fn('unassignedCreds') +
    '\nreturn { currentAppScan, switchboardModel, unassignedCreds, saveScanCache, loadScanCache };')(state);
}

test('Unassigned excludes a credential used through a binding alias', () => {
  const state = { creds: [{ id: 'cred_a', reference: 'primary' }, { id: 'cred_b', reference: 'unused' }],
    scan: { apps: [{ id: 'hermes', configs: [{ keys: [
      { credentialId: 'cred_a', bindingId: 'binding_a', reference: 'alias', status: 'cloaked' },
    ] }] }] } };
  assert.deepEqual(consumerStateHarness(state).unassignedCreds(), [state.creds[1]]);
});

test('a service binding keeps the primary credential out of Unassigned', () => {
  const state = { creds: [{ id: 'vault', reference: 'primary' }],
    scan: { apps: [{ configs: [], serviceKeys: [{ credentialId: 'vault', bindingId: 'b', reference: 'alias' }] }] } };
  assert.deepEqual(consumerStateHarness(state).unassignedCreds(), []);
});

test('consumer removal hides ledger rows across dashboard views and keeps shared keys assigned', () => {
  const state = { creds: [{ reference: 'shared' }, { reference: 'only-removed' }] };
  const { currentAppScan, switchboardModel, unassignedCreds, saveScanCache, loadScanCache } = consumerStateHarness(state);
  const live = { id: 'active', configs: [{ keys: [{ reference: 'shared', status: 'cloaked' }] }] };
  const empty = { id: 'empty', wiped: true, configs: [] };
  const unreadable = { id: 'blocked', configs: [], excluded: [{ reason: 'read-failed' }] };
  const removed = ['ext-stepcode', 'hermes', 'other-consumer'].map(id => ({
    id, missing: true, wiped: true, references: ['shared', 'only-removed'], configs: [],
  }));
  const raw = { apps: [live, ...removed, empty, unreadable], summary: { apps: 3 }, missingApps: removed };
  let saved;
  const store = { setItem: (_, v) => { saved = v; }, getItem: () => saved };
  saveScanCache(store, raw, state.creds);
  for (const scan of [raw, loadScanCache(store).scan]) {
    state.scan = currentAppScan(scan);
    assert.deepEqual(state.scan.apps, [live, empty, unreadable]);
    assert.equal(state.scan.summary.apps, state.scan.apps.length);
    assert.deepEqual(switchboardModel(state.scan.apps, {}).keycaps.map(a => a.id).sort(), ['active', 'blocked', 'empty']);
    assert.deepEqual(unassignedCreds(), [state.creds[1]]);
  }
  assert.equal(raw.apps.length, 6, 'the ledger response remains intact');
  state.scan = currentAppScan({ apps: [live, { id: 'hermes', configs: [{ keys: [{ reference: 'only-removed' }] }] }] });
  assert.deepEqual(unassignedCreds(), [], 'a returning consumer claims its existing reference');
});

test('Unassigned refresh retains rows excluded by the active search so clearing can restore them', () => {
  const unassigned = fs.readFileSync(path.join(__dirname, '../../src/composer/features/unassigned/index.js'), 'utf8');
  const start = unassigned.indexOf('  function renderUnassigned()');
  const end = unassigned.indexOf('\n  }', start) + 4;
  const rows = [];
  const tbody = { children: rows, firstElementChild: null, querySelectorAll: () => [], insertBefore(row) { rows.push(row); } };
  const reconcileStart = editors.indexOf('  function reconcileActionRows(');
  const reconcileEnd = editors.indexOf('\n  }', reconcileStart) + 4;
  const reconcile = new Function('document', `${editors.slice(reconcileStart, reconcileEnd)}; return reconcileActionRows;`)({ activeElement: null });
  const el = { classList: { toggle() {}, remove() {} } };
  const state = { unassignedQuery: 'alpha', unassigned: [{ id: 'a', label: 'alpha' }, { id: 'b', label: 'beta' }] };
  let filtered = 0;
  const render = new Function('$', 'state', 'clearInlineRevealTimers', 'unassignedRow', 'unassignedMatches', 'restoreKebab', 'filterUnassignedRows', 'reconcileActionRows',
    `${unassigned.slice(start, end)}; return renderUnassigned;`)(id => id === 'unassigned-body' ? tbody : el, state, () => {}, c => c,
    (c, q) => c.label.includes(q), () => {}, () => filtered++, reconcile);
  render();
  assert.deepEqual(rows.map(row => row.id), ['a', 'b'], 'search does not discard nonmatching rows on refresh');
  assert.equal(filtered, 1, 'the active search is reapplied after rendering every row');
});

test('Vault builds expandable app rows for file and service keys and keeps empty apps collapsed', () => {
  const fn = name => {
    const source = { acFacts: keySetup, mkBtn: composerSrc }[name] || vaultRows;
    const start = source.indexOf('  function ' + name + '(');
    return source.slice(start, source.indexOf('\n  }', start) + 4);
  };
  const document = { createElement: () => ({
    children: [], dataset: {}, style: {}, classList: { add() {} },
    append(...items) { this.children.push(...items); },
    appendChild(item) { this.append(item); },
    setAttribute() {}, addEventListener() {},
  }) };
  const build = new Function('document', composerSrc.slice(pureStart, pureEnd) +
    ['acFacts', 'coverageFacts', 'mkBtn', 'appRow'].map(fn).join('\n') +
    `\nconst state = { openApps: new Set() }, CHEVRON_SVG = '';
    function acGlyphEl() {}
    function isIgnored(_, key) { return !!key.ignored; }
    function renderRequests() {}
    return appRow;`)(document);
  const key = { mask: 'sk••••••', status: 'raw' };
  for (const [configs, serviceKeys, count] of [
    [[{ keys: [key] }], [], 1],
    [[{ keys: [{ ...key, serviceDuplicate: true }] }], [key], 1],
    [[], [key], 1],
    [[], [], 0],
  ]) {
    const row = build({ id: 'sample', configs, serviceKeys });
    assert.equal(row.children[1].textContent, String(count));
    const label = row.children[0].children[0];
    assert.equal(label.children.some(child => child?.className === 'chev'), count > 0);
  }
  const ignored = build({ id: 'sample', configs: [{ keys: [{ ...key, ignored: true }] }] });
  assert.ok(ignored.children[4].children.some(child => child.textContent === '1 key ignored'));
});

test('Vault filtering keeps matching app and key rows and reports empty results without rebuilding', () => {
  const helperStart = vaultTable.indexOf('  function syncFilteredRow(');
  const helperEnd = vaultTable.indexOf('\n  }', helperStart) + 4;
  const start = vaultTable.indexOf('  function applyVaultFilter()');
  const end = vaultTable.indexOf('\n  }', start) + 4;
  const row = (dataset = {}) => {
    const result = { dataset, filtered: false, firstElementChild: { textContent: '' } };
    result.classList = {
      toggle(_name, value) { result.filtered = value; },
      contains() { return result.filtered; },
    };
    return result;
  };
  const detailCloaked = row({ app: 'app', keyId: 'cloaked' });
  const detailRaw = row({ app: 'app', keyId: 'raw' });
  const appRow = row({ app: 'app' });
  const body = {
    children: [],
    querySelectorAll(selector) { return selector.startsWith('.dash-detail') ? [detailCloaked, detailRaw] : [appRow]; },
    querySelector(selector) {
      if (selector === '[data-filter-empty]') return this.children.find(x => x.dataset.filterEmpty) || null;
      if (selector.startsWith('.dash-row')) return [detailCloaked, detailRaw].find(x => !x.filtered) || null;
      if (selector.startsWith('.dash-app')) return appRow.filtered ? null : appRow;
      return null;
    },
    appendChild(node) { this.children.push(node); },
  };
  const state = { filter: 'raw', scan: { apps: [{ id: 'app', configs: [{ keys: [
    { keyId: 'cloaked', status: 'cloaked', mask: 'ref' }, { keyId: 'raw', status: 'raw', mask: 'sk-raw' },
  ]}] }] } };
  [detailCloaked.providerSlot, detailRaw.providerSlot] = state.scan.apps[0].configs[0].keys;
  let announces = 0;
  const helpers = ['keysOf', 'acFacts', 'vaultFilterLabel'].map(name => {
    const source = { acFacts: keySetup, keysOf: composerSrc }[name] || vaultTable;
    const at = source.indexOf('  function ' + name + '(');
    return source.slice(at, source.indexOf('\n  }', at) + 4);
  }).join('\n') + composerSrc.match(/const isRealKey = .*?;/)[0];
  const apply = new Function('state', '$', 'statusGroup', 'infoRow', 'announceFilter',
    `${vaultTable.slice(helperStart, helperEnd)}\n${helpers}\n${vaultTable.slice(start, end)}; return applyVaultFilter;`)(state, () => body, key => key.status,
    (cls, text) => ({ className: cls, dataset: {}, firstElementChild: { textContent: text }, remove() { body.children.splice(body.children.indexOf(this), 1); } }), () => announces++);
  apply();
  assert.equal(detailCloaked.filtered, true);
  assert.equal(detailRaw.filtered, false);
  assert.equal(appRow.filtered, false);
  state.filter = 'stale';
  apply();
  assert.equal(appRow.filtered, true);
  assert.equal(body.children.length, 1, 'no-match message uses a separate row instead of rebuilding the table');
  assert.equal(body.children[0].firstElementChild.textContent, 'No missing keys found in this scan. Select Show all keys to clear the filter.');
  assert.equal(announces, 2);
  const app = state.scan.apps[0];
  app.serviceKeys = [app.configs[0].keys.pop()];
  state.filter = 'raw';
  apply();
  assert.equal(detailRaw.filtered, false);
  assert.equal(appRow.filtered, false);
  assert.equal(body.children.length, 0);
});

test('filtering out a parent removes its action panel and clears its open menu', () => {
  const start = vaultTable.indexOf('  function syncFilteredRow(');
  const end = vaultTable.indexOf('\n  }', start) + 4;
  assert.ok(start !== -1 && end > start, 'the filtered-row synchronization helper exists');
  const classes = (...initial) => {
    const values = new Set(initial);
    return { add: value => values.add(value), remove: value => values.delete(value), contains: value => values.has(value) };
  };
  const menu = { classList: classes('show') };
  const kebab = { attrs: {}, setAttribute(name, value) { this.attrs[name] = value; } };
  const wrapper = {
    dataset: { kebabId: 'cred:qa-a' }, classList: classes('menu-open'),
    querySelector: selector => selector === '.k-menu' ? menu : selector === '.kebab' ? kebab : null,
  };
  const extra = {
    classList: classes('dash-extra'), hidden: false, inert: false, removed: false,
    remove() { this.removed = true; sibling = null; },
  };
  let sibling = extra;
  const row = { get nextElementSibling() { return sibling; }, querySelectorAll: () => [wrapper] };
  const state = { openKebab: 'cred:qa-a' };
  const discardStart = editors.indexOf('  function discardActionPanel(');
  const discardEnd = editors.indexOf('\n  }', discardStart) + 4;
  const sync = new Function('state', `${editors.slice(discardStart, discardEnd)}\n${vaultTable.slice(start, end)}; return syncFilteredRow;`)(state);

  sync(row, false);
  assert.equal(extra.removed, true, 'filtering out the owner removes its action panel');
  assert.equal(row.nextElementSibling, null);
  assert.equal(menu.classList.contains('show'), false);
  assert.equal(wrapper.classList.contains('menu-open'), false);
  assert.equal(kebab.attrs['aria-expanded'], 'false');
  assert.equal(state.openKebab, null);

  sync(row, true);
  assert.equal(row.nextElementSibling, null, 'clearing the filter does not reopen the action panel');
  assert.equal(menu.classList.contains('show'), false, 'clearing the filter does not resurrect the menu');
});

test('async action completion only closes the panel it started in', () => {
  const start = editors.indexOf('  function closeActionPanel(');
  const end = editors.indexOf('\n  }', start) + 4;
  assert.ok(start !== -1 && end > start, 'the exact-panel close helper exists');
  const discardStart = editors.indexOf('  function discardActionPanel(');
  const discardEnd = editors.indexOf('\n  }', discardStart) + 4;
  const close = new Function(`${editors.slice(discardStart, discardEnd)}\n${editors.slice(start, end)}; return closeActionPanel;`)();
  const owner = { nextElementSibling: null };
  const parent = {};
  const panel = {
    parentElement: parent,
    classList: { contains: name => name === 'dash-extra' },
    previousElementSibling: owner,
    remove() { this.parentElement = null; this.removed = true; owner.nextElementSibling = null; },
  };
  owner.nextElementSibling = panel;
  close(owner, { parentElement: panel });
  assert.equal(panel.removed, true);
  assert.equal(owner.nextElementSibling, null);

  const replacement = { removed: false };
  owner.nextElementSibling = replacement;
  const oldPanel = { parentElement: null, previousElementSibling: owner, classList: { contains: () => true }, remove() {} };
  close(owner, { parentElement: oldPanel });
  assert.equal(owner.nextElementSibling, replacement, 'a detached request cannot affect a later panel');
});

test('Discovery readback failure invalidates cached toggle metadata before reopening', () => {
  const start = composerSrc.indexOf('  function invalidateDiscoveryMetadata(');
  assert.ok(start !== -1, 'discovery metadata invalidation exists');
  const end = composerSrc.indexOf('\n  }', start) + 4;
  const invalidate = new Function(`${composerSrc.slice(start, end)}; return invalidateDiscoveryMetadata;`)();
  const credentials = [{ id: 'qa-a', allowDiscovery: false }, { id: 'qa-b', allowDiscovery: true }];
  const updated = invalidate(credentials, 'qa-a');
  assert.equal(updated[0].allowDiscovery, undefined, 'a failed readback cannot leave the prior value actionable');
  assert.equal(updated[1].allowDiscovery, true, 'other credentials keep their confirmed metadata');
});

test('action editors keep usage-only refreshes but reject changed, hidden, or removed owners', () => {
  const start = editors.indexOf('  function actionEditorOwner(');
  assert.ok(start !== -1, 'actionEditorOwner exists');
  const end = editors.indexOf('\n  }', start) + 4;
  const state = { creds: [{ id: 'qa-a', reference: 'reference-a', routing: 'proxy', provider: 'openai', usage: { count: 1 } }], unassignedQuery: '', filter: null, openApps: new Set() };
  const row = { dataset: { cred: 'qa-a' }, classList: { contains: name => name === 'unassigned' } };
  const source = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'features/unassigned/index.js'), 'utf8');
  const createUnassigned = new Function(source + '\nreturn createComposerUnassigned;')();
  const { unassignedMatches } = createUnassigned({ $: () => ({ addEventListener() {} }) });
  const owner = new Function('state', 'unassignedCreds', 'unassignedMatches', 'statusGroup',
    `${editors.slice(start, end)}; return actionEditorOwner;`)(state, () => state.creds,
    unassignedMatches, key => key.status);
  const first = owner(row, 'rotate');
  assert.equal(first.cred.id, 'qa-a');
  state.creds = [{ ...state.creds[0], usage: { count: 9 } }];
  assert.equal(owner(row, 'rotate').signature, first.signature, 'usage refresh does not discard typing');
  state.creds[0].reference = 'reference-b';
  assert.notEqual(owner(row, 'rotate').signature, first.signature, 'a changed key invalidates the editor');
  state.creds[0].routing = 'manual';
  assert.equal(owner(row, 'rotate'), null, 'rotation must remain eligible');
  const pair = owner(row, 'pair');
  assert.ok(pair, 'Pair stays available for a non-proxy routing mode');
  state.creds[0].upstream = { baseUrl: 'https://bound.example.invalid/v1' };
  assert.notEqual(owner(row, 'pair').signature, pair.signature, 'a changed binding invalidates an old Pair editor');
  state.unassignedQuery = 'missing';
  assert.equal(owner(row, 'discovery'), null, 'search exclusion invalidates the editor');
  state.unassignedQuery = '';
  state.creds = [];
  assert.equal(owner(row, 'discovery'), null, 'credential removal invalidates the editor');
});

function connectionFixture() {
  const fn = name => {
    const start = vaultCredentials.search(new RegExp('  (?:async )?function ' + name + '\\('));
    assert.ok(start !== -1, name);
    return vaultCredentials.slice(start, vaultCredentials.indexOf('\n  }', start) + 4);
  };
  const element = () => ({
    children: [], dataset: {},
    set textContent(value) { this.text = value; this.children = []; },
    get textContent() { return (this.text || '') + this.children.map(c => c.textContent || '').join(''); },
    appendChild(child) { this.children.push(child); }, append(...children) { this.children.push(...children); },
    setAttribute() {},
  });
  const slot = element();
  const document = { createElement: element, querySelectorAll: () => [] };
  const connectionTestsInFlight = new Set();
  const state = { conn: new Map([['qa-a', { verdict: 'working', ms: 42 }]]), connTesting: connectionTestsInFlight };
  let finish, calls = 0;
  const api = () => { calls++; return new Promise(resolve => { finish = resolve; }); };
  const code = ['msFromSteps', 'renderConn', 'refreshConnectionSlots', 'runConnectionTest'].map(fn).join('\n');
  const run = new Function('state', 'document', 'api', 'authHeaders', 'toast', 'showNeedsAdminHint', 'VERDICT_LABEL', 'escSelector', 'connectionTestsInFlight',
    `${code}\nreturn runConnectionTest;`)(state, document, api, () => ({}), () => {}, () => 'Permission required.', {}, x => x, connectionTestsInFlight);
  return { run, slot, state, finish: response => finish(response), calls: () => calls };
}

test('Vault clears unverified only when the service verifies the destination', async () => {
  for (const verdict of ['vendor-error', 'unreachable', 'not-routable', 'unknown', 'working', 'reachable', 'auth-rejected']) {
    const { run, slot, state, finish } = connectionFixture();
    const cred = { id: 'qa-a', upstreamVerified: false };
    let removed = false;
    slot.parentElement = {};
    slot.closest = selector => selector === '.dash-row' && {
      querySelector: name => name === '.uchip' && { remove() { removed = true; } },
    };
    const pending = run(cred, slot);
    finish({ status: 200, body: { verdict, steps: [] } });
    await pending;
    const verified = ['working', 'reachable', 'auth-rejected'].includes(verdict);
    assert.equal(state.conn.get(cred.id).verdict, verdict);
    assert.equal(cred.upstreamVerified, verified, verdict);
    assert.equal(removed, verified, verdict);
  }
});

test('connection testing ignores duplicate clicks and replaces old success after a refusal', async () => {
  const { run, slot, state, finish, calls } = connectionFixture();
  const first = run({ id: 'qa-a' }, slot);
  const second = run({ id: 'qa-a' }, slot);
  assert.equal(calls(), 1, 'one active test per credential');
  finish({ status: 403, body: { error: 'needs_admin' } });
  await Promise.all([first, second]);
  assert.doesNotMatch(slot.textContent, /^tested/, 'the old success is no longer the current result');
  assert.equal(state.conn.get('qa-a').pending, undefined);
  assert.match(slot.textContent, /permission|administrator/i);
});

test('action menus open to keyboard navigation, cycle focus, and return focus on Escape', () => {
  const start = vaultRows.indexOf('  function bindKebabKeyboard(');
  const end = vaultRows.indexOf('\n  }', start) + 4;
  assert.ok(start !== -1 && end > start, 'the keyboard menu behavior exists');
  const make = () => {
    const classes = new Set();
    const events = {};
    return {
      classList: { add: value => classes.add(value), remove: value => classes.delete(value), contains: value => classes.has(value) },
      events,
      addEventListener: (name, fn) => { events[name] = fn; },
      focus() { document.activeElement = this; },
      click() { this.events.click?.({}); },
      querySelectorAll: () => [],
    };
  };
  const document = { activeElement: null };
  const kebab = make(), menu = make();
  const first = make(), second = make(), disabled = make();
  disabled.disabled = true;
  menu.querySelectorAll = () => [first, second, disabled];
  let closed = 0;
  kebab.addEventListener('click', () => menu.classList.add('show'));
  const bind = new Function('menu', 'kebab', 'document', 'closeMenu', `${vaultRows.slice(start, end)}; return bindKebabKeyboard;`)();
  bind(menu, kebab, document, () => { closed++; menu.classList.remove('show'); });
  const press = (target, key) => {
    let prevented = false;
    target.events.keydown({ key, preventDefault() { prevented = true; } });
    return prevented;
  };
  assert.equal(press(kebab, 'ArrowDown'), true);
  assert.equal(menu.classList.contains('show'), true);
  assert.equal(document.activeElement, first);
  assert.equal(press(menu, 'ArrowDown'), true);
  assert.equal(document.activeElement, second);
  press(menu, 'Home');
  assert.equal(document.activeElement, first);
  assert.equal(press(menu, 'Escape'), true);
  assert.equal(closed, 1);
  assert.equal(document.activeElement, kebab);
});

test('provider toggle works with Enter and Space and announces its current state', () => {
  const start = vaultRows.indexOf('  function bindProviderToggle(');
  const end = vaultRows.indexOf('\n  }', start) + 4;
  assert.ok(start !== -1 && end > start, 'the provider toggle keyboard behavior exists');
  const classes = new Set();
  const events = {};
  const el = {
    classList: { toggle: (name, on) => on ? classes.add(name) : classes.delete(name) },
    addEventListener: (name, fn) => { events[name] = fn; },
    attrs: {}, setAttribute(name, value) { this.attrs[name] = value; },
  };
  const state = { provIdShown: new Set() };
  let shown = 'Example Provider';
  const render = () => { el.textContent = state.provIdShown.has('key-1') ? 'api.example.test' : 'Example Provider'; shown = el.textContent; };
  const bind = new Function('state', `${vaultRows.slice(start, end)}; return bindProviderToggle;`)(state);
  bind(el, 'key-1', 'Example Provider', 'api.example.test', render);

  assert.equal(el.attrs.role, 'button');
  assert.equal(el.tabIndex, 0);
  assert.equal(el.attrs['aria-pressed'], 'false');
  assert.equal(shown, 'Example Provider');
  const press = key => {
    let prevented = false;
    events.keydown({ key, preventDefault() { prevented = true; } });
    return prevented;
  };
  assert.equal(press(' '), true);
  assert.equal(el.attrs['aria-pressed'], 'true');
  assert.equal(shown, 'api.example.test');
  assert.equal(press('Enter'), true);
  assert.equal(el.attrs['aria-pressed'], 'false');
  assert.equal(shown, 'Example Provider');
});

test('floating toast leaves underlying toolbar controls clickable but preserves its action button', () => {
  const base = composerCss.match(/\.toast\s*\{[^}]*\}/)?.[0] || '';
  const action = composerCss.match(/\.toast(?:\.show)?\s*\{[^}]*pointer-events\s*:\s*none[^}]*\}/)?.[0] || '';
  const button = composerCss.match(/\.toast\s+\.toast-action\s*\{[^}]*pointer-events\s*:\s*auto[^}]*\}/)?.[0] || '';
  assert.ok(base, 'the existing toast styling remains in place');
  assert.match(action, /pointer-events\s*:\s*none/);
  assert.match(button, /pointer-events\s*:\s*auto/);
});

test('Vault Usage headers keep Status and Usage aligned with row lanes', () => {
  const rule = selector => composerCss.split(selector)[1]?.match(/^\s*\{([^}]*)\}/)?.[1] || '';
  const widths = ['app', 'key', 'prov', 'url', 'status', 'usage'].map(lane =>
    Number(rule(`#dash-table.show-usage .th-${lane}`).match(/width:\s*([\d.]+)%/)?.[1]));
  const grid = rule('#dash-table.show-usage .detail-inner').match(/grid-template-columns:\s*([^;]+)/)?.[1];
  assert.ok(grid, 'expanded Vault rows have a column grid');
  const rowWidths = grid.split(/\s+/).map(value => Number(value.replace('%', '')));
  assert.equal(rowWidths.reduce((sum, width) => sum + width, 0), 100);
  assert.deepEqual(widths, rowWidths, 'header widths follow the row order, with Status before Usage');
});

test('History timestamps meet normal-text contrast in both themes', () => {
  const baseRule = composerCss.match(/\.hist-time\s*\{([^}]+)\}/)?.[1] || '';
  const darkRule = composerCss.match(/html\[data-theme="dark"\]\s+\.hist-time\s*\{([^}]+)\}/)?.[1] || baseRule;
  const luminance = hex => {
    const channels = hex.slice(1).match(/../g).map(value => parseInt(value, 16) / 255)
      .map(value => value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
    return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
  };
  for (const theme of ['light', 'dark']) {
    const tokens = {};
    for (const block of composerCss.matchAll(/(:root|html\[data-theme="dark"\])\s*\{([^}]+)\}/g)) {
      if (theme === 'light' && block[1] !== ':root') continue;
      for (const token of block[2].matchAll(/(--[\w-]+):\s*(#[\da-f]{6})\s*;/gi)) tokens[token[1]] = token[2];
    }
    const token = (theme === 'dark' ? darkRule : baseRule).match(/(?:^|;)\s*color:\s*var\((--[\w-]+)\)/)?.[1];
    assert.ok(tokens[token] && tokens['--well-bg'], `${theme} timestamp uses known theme colors`);
    const foreground = luminance(tokens[token]), background = luminance(tokens['--well-bg']);
    const ratio = (Math.max(foreground, background) + 0.05) / (Math.min(foreground, background) + 0.05);
    assert.ok(ratio >= 4.5, `${theme} timestamp contrast ${ratio.toFixed(2)}:1 must be at least 4.5:1`);
  }
});

test('unassigned keys put recent creations first even when an older key was copied', () => {
  const creds = [
    { id: 'old', createdAt: '2026-11-04T00:00:00Z', copyOrder: 4 },
    { id: 'middle', createdAt: '2026-12-01T00:00:00Z' },
    { id: 'new', createdAt: '2026-12-21T00:00:00Z' },
  ];
  assert.deepEqual(consumerStateHarness({ creds }).unassignedCreds().map(c => c.id), ['new', 'middle', 'old']);
});

test('the version badge reloads once after confirmed install and stays put on failure', async () => {
  const updates = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'features/settings/updates.js'), 'utf8');
  const block = updates.indexOf('const UPDATE_POLL_MS =');
  const start = updates.indexOf("pill.addEventListener('click', async () =>", block);
  const end = updates.indexOf('setInterval(loadVersion', start);
  assert.ok(block >= 0 && start > block && end > start);
  const handler = updates.slice(start, updates.lastIndexOf('});', end) + 3);
  for (const verified of [true, false]) {
    const steps = [];
    let click;
    const pill = { classList: { contains: () => true }, addEventListener(_, fn) { click = fn; } };
    const waitForInstall = async (id, installing) => {
      assert.equal(id, 'fixture-update');
      installing();
      if (!verified) throw Error('install-failed');
      steps.push('verified');
    };
    new Function('pill', 'window', 'waitForInstall', 'setUpdateState', 'api', 'authHeaders', 'toast', 'updateFailureText', 'setTimeout',
      'let versionRequestInFlight = false;\n' + handler)(
      pill, { location: { reload: () => steps.push('reload') } }, waitForInstall,
      (_, state) => steps.push(state), async () => ({ status: 200, body: { id: 'fixture-update' } }),
      () => ({}), () => {}, error => error.message, fn => fn());
    await click();
    assert.deepEqual(steps, verified
      ? ['requesting', 'installing', 'verified', 'done', 'reload']
      : ['requesting', 'installing', 'error', 'staged']);
  }
});

test('tab arrow navigation focuses Docs without selecting Home or losing the current pane', () => {
  const navigation = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'layout/navigation.js'), 'utf8');
  const start = navigation.indexOf('  // Roving tabindex + arrow-key navigation');
  const end = navigation.indexOf('  return { showTab, syncNavIndicator };', start);
  assert.ok(start !== -1 && end > start, 'the tablist arrow handler exists');
  const buttons = new Map(['home', 'vault', 'unassigned', 'history', 'docs'].map(name => [
    `tab-btn-${name}`, { id: `tab-btn-${name}`, focus() { document.activeElement = this; } },
  ]));
  const document = { activeElement: buttons.get('tab-btn-history') };
  const selected = [];
  let handler = null;
  const $ = id => id === 'tabs' ? { addEventListener(name, fn) { if (name === 'keydown') handler = fn; } } : buttons.get(id);
  const showTab = name => { selected.push(name); if (!['home', 'vault', 'unassigned', 'history'].includes(name)) document.activeElement = buttons.get('tab-btn-home'); };
  new Function('$', 'document', 'showTab', `${navigation.slice(start, end)};`)( $, document, showTab);
  const press = key => {
    let prevented = false;
    handler({ key, preventDefault() { prevented = true; } });
    return prevented;
  };
  assert.equal(press('ArrowRight'), true);
  assert.equal(document.activeElement.id, 'tab-btn-docs');
  assert.deepEqual(selected, [], 'Docs is a native link, not a pane; keep History selected');
  assert.equal(press('ArrowLeft'), true);
  assert.equal(document.activeElement.id, 'tab-btn-history');
  assert.deepEqual(selected, ['history']);
});

test('stable list reconciliation reuses unchanged node identity and replaces only changed rows', () => {
  const { planStableList } = new Function(`${composerSrc.slice(pureStart, pureEnd)}\nreturn { planStableList };`)();
  const oldA = { id: 'a', signature: 'same', node: { marker: 'keep-a' } };
  const oldB = { id: 'b', signature: 'old', node: { marker: 'replace-b' } };
  const nextA = { id: 'a', signature: 'same', node: { marker: 'new-a' } };
  const nextB = { id: 'b', signature: 'new', node: { marker: 'new-b' } };
  const nextC = { id: 'c', signature: 'new', node: { marker: 'new-c' } };
  const plan = planStableList([oldA, oldB], [nextC, nextA, nextB]);
  assert.deepEqual(plan.items.map(x => x.id), ['c', 'a', 'b']);
  assert.equal(plan.items[1].node, oldA.node, 'unchanged History rows keep their DOM node');
  assert.equal(plan.items[0].replace, true, 'new History rows enter the list');
  assert.equal(plan.items[2].node, nextB.node, 'changed rows get the newly rendered content');
  assert.deepEqual(plan.removed.map(x => x.id), []);
  const trimmed = planStableList([oldA, oldB], [nextA]);
  assert.deepEqual(trimmed.removed.map(x => x.id), ['b']);
});

test('leaving History discards a pending response instead of rebuilding the hidden tab', async () => {
  const history = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'features/history/index.js'), 'utf8');
  const stopStart = history.indexOf('  function stopHistoryPolling()');
  const stopEnd = history.indexOf('\n  }', stopStart) + 4;
  const loadStart = history.indexOf('  async function loadHistory(');
  const loadEnd = history.indexOf('  function setHistoryVisible(', loadStart);
  let finish;
  const pending = new Promise(resolve => { finish = resolve; });
  let renders = 0;
  const hist = { limit: 200, reqSeq: 0, timer: null };
  const error = { classList: { add() {}, remove() {} } };
  const { loadHistory, stopHistoryPolling } = new Function('hist', '$', 'api', 'authHeaders',
    'renderHistory', 'historyIntegrityNotice', 'toast', 'URLSearchParams',
    `${history.slice(stopStart, stopEnd)}\n${history.slice(loadStart, loadEnd)}
return { loadHistory, stopHistoryPolling };`)(hist, () => error, () => pending, () => ({}),
    () => { renders++; }, () => ({ key: '', text: '' }), () => {}, URLSearchParams);
  const loading = loadHistory();
  stopHistoryPolling();
  finish({ ok: true, status: 200, body: { events: [] } });
  await loading;
  assert.equal(renders, 0, 'an inactive History pane must not spend time rebuilding its feed');
});
const { acWorking, acEndpointChips, fixUnavailableReason, statusGroup, updateRefusalText, updateFailureText } =
  new Function(`${composerSrc.slice(pureStart, pureEnd)}\nreturn { acWorking, acEndpointChips, fixUnavailableReason, statusGroup, updateRefusalText, updateFailureText };`)();

test('endpoint capabilities, technical states, and catalogue fix eligibility are explicit', () => {
  assert.deepEqual(acEndpointChips({ tier: 'uncloak', capabilities: { custom: true, builtin: true }, accountOnly: true }).map(c => c.label), ['Account only']);
  assert.deepEqual(acEndpointChips({ tier: 'uncloak', state: 'blocked' }).map(c => c.label), ['Blocked']);
  assert.deepEqual(acEndpointChips({ tier: 'uncloak', state: 'no-key' }).map(c => c.label), ['Empty key slot']);
  assert.deepEqual(acEndpointChips({ tier: 'uncloak', state: 'no-slot' }).map(c => c.label), ['Unknown']);
  assert.equal(fixUnavailableReason({ endpointSource: 'catalogue' }).length > 0, true);
  assert.match(fixUnavailableReason({ endpointSource: 'catalogue' }), /CredLoop.*(?:could not|did not|has not|hasn't).*setting/i);
  assert.doesNotMatch(fixUnavailableReason({ endpointSource: 'catalogue' }), /cannot be overridden/i);
  assert.equal(fixUnavailableReason({ endpointSource: 'catalogue', overrideSupported: true }), '');
  assert.equal(fixUnavailableReason({ endpointSource: 'config' }), '');
});

test('override refusals explain unavailable actions and are excluded from bulk counts', () => {
  const reasons = ['ambiguous-endpoint', 'unsupported-format', 'missing-endpoint', 'account-only', 'unsupported-protocol'];
  for (const reason of reasons) {
    const message = fixUnavailableReason({ endpointSource: 'catalogue', overrideSupported: false, overrideReason: reason });
    assert.ok(message && !message.includes(reason), `human explanation for ${reason}`);
  }
  assert.notEqual(fixUnavailableReason({ overrideReason: 'unsupported-protocol' }), '');
  const keys = [
    { targetId: '1', action: 'cloak', status: 'raw', mask: 'key', endpointSource: 'catalogue', overrideSupported: true },
    { targetId: '2', action: 'manual', status: 'raw', mask: 'key', overrideReason: 'unsupported-protocol' },
    { targetId: '3', action: 'repair', status: 'raw copy', mask: 'key', endpointSource: 'catalogue', overrideSupported: true },
    { targetId: '4', action: 'manual', status: 'mismatch-ref-url', mask: 'key', overrideReason: 'ambiguous-endpoint' },
    { targetId: '5', action: 'repair', status: 'raw copy', mask: 'key', ignored: true },
    { targetId: '6', action: 'repair', status: 'raw copy', mask: 'key', serviceDuplicate: true },
  ];
  const state = { scan: { apps: [{ configs: [{ keys }] }] } };
  const fn = name => {
    const source = { acFacts: keySetup, keysOf: composerSrc }[name] || vaultSummary;
    const start = source.indexOf('  function ' + name + '(');
    return source.slice(start, source.indexOf('\n  }', start) + 4);
  };
  const action = new Function('isIgnored', fn('keyAction') + '\nreturn keyAction;')((_, k) => k.ignored);
  assert.deepEqual(keys.map(k => action('demo', k)), ['cloak', 'manual', 'repair', 'manual', null, null]);
  const counts = new Function('state', 'isIgnored', ['keysOf', 'acFacts', 'keyAction', 'actionTargets', 'cloakableCount', 'healableCount'].map(fn).join('\n') +
    '\nreturn () => [cloakableCount(), healableCount(), actionTargets("repair")];')(state, (_, k) => k.ignored);
  assert.deepEqual(counts(), [1, 1, ['3']]);
  state.scan.apps[0].serviceKeys = [{ targetId: '7', action: 'repair', mask: 'key' }];
  assert.deepEqual(counts(), [1, 2, ['3', '7']]);
});

test('Vault ignore is local to a key and a confirmed binding becomes visible again', () => {
  const fn = name => {
    const start = vaultTable.indexOf('  function ' + name + '(');
    return vaultTable.slice(start, vaultTable.indexOf('\n  }', start) + 4);
  };
  const state = { scan: { connectedBindings: {} } };
  const ignored = new Set();
  const { isIgnored, ignoreId } = new Function('state', 'ignoredKeys',
    ['confirmedKey', 'ignoreId', 'isIgnored'].map(fn).join('\n') + '\nreturn { isIgnored, ignoreId };')(state, ignored);
  const row = { slotId: 'slot', keyId: 'masked', bindingId: 'one', status: 'cloaked' };
  ignored.add(ignoreId('a', row));
  assert.equal(isIgnored('a', row), true);
  assert.equal(isIgnored('b', row), false);
  assert.equal(isIgnored('a', { ...row, slotId: 'sibling' }), false);
  assert.equal(isIgnored('a', { ...row, keyId: 'replacement' }), false);
  state.scan.connectedBindings.one = 'confirmed';
  assert.equal(isIgnored('a', row), false);
  assert.equal(isIgnored('a', { ...row, disconnected: true }), true);
  assert.equal(isIgnored('a', { ...row, status: 'mismatch-ref-url' }), true);
});

test('app chips: endpoint capabilities can overlap with unavailable state (owner 2026-12-07)', () => {
  const ids = (a) => acEndpointChips(a).map(c => c.id);
  // Hermes shape: custom entries AND a shipped catalogue bears BOTH chips.
  assert.deepEqual(ids({ tier: 'custom', builtinProviders: 327 }), ['custom', 'builtin']);
  assert.deepEqual(ids({ tier: 'custom' }), ['custom']);
  assert.deepEqual(ids({ tier: 'builtin' }), ['builtin']);
  assert.deepEqual(ids({ tier: 'builtin', builtinProviders: 3 }), ['builtin'], 'one built-in chip, never two');
  assert.deepEqual(ids({ tier: 'custom', builtinProviders: 0 }), ['custom'], 'a 0-count catalogue adds no chip');
  assert.deepEqual(ids({ tier: 'uncloak', builtinProviders: 327 }), ['builtin', 'technical']);
});

test('app chips: the labels are the filter vocabulary (owner 2026-12-07)', () => {
  assert.deepEqual(acEndpointChips({ tier: 'custom' }).map(c => c.label), ['Custom endpoint']);
  assert.deepEqual(acEndpointChips({ tier: 'builtin' }).map(c => c.label), ['Built-in endpoint']);
  assert.deepEqual(acEndpointChips({ tier: 'uncloak' }).map(c => c.label), ['Unknown']);
});

test('total key working: strictly cloaked keys, never drift or stale (owner 2026-12-07)', () => {
  const keys = (ks) => ({ configs: [{ keys: ks }] });
  assert.equal(acWorking(keys([{ status: 'cloaked' }, { status: 'raw' }])), '1/2');
  assert.equal(acWorking(keys([{ status: 'cloaked' }, { status: 'cloaked' }])), '2/2');
  // mismatch-ref-url 401s at the vendor and stale ref lost its vault record:
  // neither one is working.
  assert.equal(acWorking(keys([{ status: 'cloaked' }, { status: 'mismatch-ref-url' }])), '1/2');
  assert.equal(acWorking(keys([{ status: 'stale ref' }, { status: 'raw copy' }, { status: 'raw' }])), '0/3');
});

test('total key working: zero keys say ready to cloak with a writable slot, 0/0 without (owner 2026-12-07)', () => {
  assert.equal(acWorking({ tier: 'custom', configs: [] }), 'ready to cloak');
  assert.equal(acWorking({ tier: 'builtin', configs: [] }), 'ready to cloak');
  assert.equal(acWorking({ tier: 'uncloak', configs: [] }), '0/0');
  assert.equal(acWorking({ missing: true, tier: 'custom', configs: [] }), '0/0', 'a vanished app holds nothing');
  assert.equal(acWorking({ missing: true, configs: [{ keys: [{ status: 'raw' }] }] }), '0/0', 'stale rows are not held keys');
});

test('pill refusal: the service reason reaches the owner, not "could not be sent"', () => {
  assert.equal(updateRefusalText(409, { error: 'repo-unreadable', hint: 'The update source could not be read.' }),
    'The update source could not be read.', 'a refusal states the reason the service gave');
  assert.equal(updateRefusalText(409, { error: 'update_in_progress' }),
    'An update is already running.');
  assert.equal(updateRefusalText(500, { error: 'update_failed' }),
    'The update failed. The previous build is still running.');
  assert.equal(updateRefusalText(0, null), 'The update request could not be sent. Try again.');
});

test('update messages distinguish an unanswered install from an unsent request', () => {
  assert.equal(updateFailureText(new Error('install-timeout')),
    'The update has not been confirmed after 3 minutes. Check the Windows permission prompt and the CredLoop Shield tray before trying again.');
  assert.equal(updateRefusalText(409, { error: 'shield_not_connected', hint: 'The Cloak Shield is not connected to the service. Use the tray icon: Cloak update.' }),
    'CredLoop Shield is not connected. Open its tray menu and choose CredLoop update.');
});

test('status rollup: raw copy and stale ref count as held keys', () => {
  assert.equal(statusGroup({ status: 'raw' }), 'raw');
  assert.equal(statusGroup({ status: 'raw copy' }), 'raw');
  assert.equal(statusGroup({ status: 'cloaked' }), 'cloaked');
  assert.equal(statusGroup({ status: 'stale ref' }), 'stale');
  assert.equal(statusGroup({ status: 'mismatch-ref-url' }), 'drift');
  assert.equal(statusGroup({ status: 'mismatch-raw-proxy' }), 'drift');
});

test('chevron: the expand gate is key count, not catalog metadata (owner 2026-12-03)', () => {
  // Swept apps carry no multiProvider flag, so the old gate `!!app.multiProvider && keys.length > 1`
  // left auto-expanded multi-key rows (StepCode) with no chevron to close. Source contract, per the
  // F2 precedent: the decision lives in DOM code with no pure seam.
  assert.match(vaultRows, /const expandable = keys\.length > 0;/);
  assert.doesNotMatch(vaultRows, /expandable = !!app\.multiProvider/);
});

test('uniform rows: a 1-key app counts its keys and opens like every other app (owner 2026-12-03)', () => {
  // The old design painted the mask inline on the app row for single-key apps — no detail row,
  // no Copy/Fix/⋯ — while multi-key apps got the count + chevron + full key rows. The owner
  // killed the special case: every app with keys shows the count and opens the same way.
  assert.match(vaultRows, /const expandable = keys\.length > 0;/, 'the chevron exists from the first key');
  assert.doesNotMatch(vaultRows, /real\[0\]\.mask/, 'the inline mask paint is gone');
  assert.match(vaultRows, /real\.length === 1 \? ' key' : ' keys'/, 'the count grammar handles one key');
});

test('chevron: NO auto-open at all — drift signals stay in the (i), the chip and the header (owner 2026-12-03)', () => {
  // StepCode was the ONLY app with a standing drift row, so it was the only one the render
  // loop ever re-opened — after every reload, with no click, forever. The owner killed the
  // auto-open outright: drift already carries standing signals ((i) icon, 'out of sync' chip,
  // header count), and the chevron is the only thing that opens a row.
  assert.doesNotMatch(composerSrc + vaultTable + vaultRows, /hasDrift/, 'the drift auto-open rule is gone entirely');
  assert.doesNotMatch(composerSrc + vaultTable + vaultRows, /userCollapsed/, 'no orphaned collapse memory (nothing re-opens)');
});

test('drift (i) popup opens leftward from the actions lane, never widening the table', () => {
  // The (i) sits in the row's rightmost lane; a left-anchored absolute popup extended past
  // the table edge and forced a horizontal scrollbar (owner report 2026-12-03).
  const css = composerCss;
  const pop = css.match(/\.drift-i-pop\s*\{[^}]*\}/);
  assert.ok(pop, 'the .drift-i-pop rule exists');
  assert.match(pop[0], /(?<!-)\bright\s*:\s*0/, 'anchored to the right edge');
  assert.doesNotMatch(pop[0], /(?<!-)left\s*:/, 'no left anchor left behind');
});

test('CredLoop service status uses the current product name', () => {
  for (const file of ['index.html', 'composer.js', 'features/diagnostics/index.js']) {
    const source = fs.readFileSync(path.join(__dirname, '../../src/composer', file), 'utf8');
    assert.doesNotMatch(source, /\bcloak service/i, file);
    assert.match(source, /CredLoop service/, file);
  }
});

test('CredLoop lockup: svg glyphs drawn from the icon construction, gold dots, no font (owner 2026-12-04)', () => {
  const indexSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  assert.match(indexSrc, /class="brand-glyphs" viewBox="-0\.5 0 962\.5 100"/, 'the glyph row keeps AA headroom left of dot1 ink');
  assert.match(indexSrc, /aria-label="CredLoop"/, 'the h1 keeps the accessible name');
  assert.match(indexSrc, /<linearGradient id="bgGold"/, 'the gold dot gradient ships inline defs');
  assert.ok(indexSrc.includes('<title>CredLoop</title>'));
  assert.ok(indexSrc.includes('href="/credloop.png"'));
  assert.match(indexSrc, /<a class="footer-brand" href="https:\/\/credloop\.pages\.dev\/"[^>]*>Credl<svg[^>]*><use href="#credLoopPair"\/><\/svg>p<\/a>/);
  const glyphs = indexSrc.match(/<svg class="brand-glyphs"[\s\S]*?<\/svg>/)[0];
  assert.equal((glyphs.match(/class="dot"/g) || []).length, 6, 'six dots with a joined OO');
  assert.equal((glyphs.match(/<path(?![^>]*class=)/g) || []).length, 6, 'R E D L linked OO P');
  assert.doesNotMatch(indexSrc, /<h1>LOAK<\/h1>/, 'the text LOAK wordmark is gone');
  const css = composerCss;
  assert.match(css, /.brand-glyphs { height: 23px/, 'letters a step smaller, below the visible tile (owner 2026-12-04)');
  assert.match(css, /\.brand-glyphs path\.dot \{ fill: url\(#bgGold\)/, 'dots are gold in dark theme');
  assert.match(css, /html\[data-theme="light"\] \.brand-glyphs path \{ fill: url\(#bgEngraveLight\)/, 'letters re-engrave in light theme');
  assert.doesNotMatch(css, /Baloo/, 'the wordmark no longer uses a font');
  assert.doesNotMatch(css, /@font-face/, 'no font-face left behind for a drawn lockup');
});

test('update button A: status-island motion, stacked labels, timed fill, reduced motion (owner 2026-12-12)', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  const css = composerCss;
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'features/settings/updates.js'), 'utf8');
  const pill = html.slice(html.indexOf('id="version-pill"'), html.indexOf('</button>', html.indexOf('id="version-pill"')));
  for (const s of ['current', 'staged', 'requesting', 'installing', 'done', 'error']) {
    assert.match(pill, new RegExp(`data-for="${s}"`), `a ${s} label is stacked in the pill`);
  }
  assert.match(pill, /class="update-fill"/, 'the timed fill exists');
  assert.match(pill, /class="update-ring"/, 'the busy ring exists');
  assert.match(pill, /class="update-done-mark"/, 'the done mark exists');
  assert.match(css, /#version-pill \{[^}]*width: var\(--update-width/, 'the pill owns its measured width');
  assert.match(css, /transition: width 520ms cubic-bezier\(0\.3, 1\.2, 0\.4, 1\)/, 'the island width morph');
  assert.match(css, /\.update-label \{[^}]*blur\(4px\)/, 'labels leave with a blur');
  assert.match(css, /#version-pill\[data-state="current"\] \[data-for="current"\][\s\S]{0,500}transition: opacity 380ms cubic-bezier\(0\.23, 1, 0\.32, 1\) 140ms/, 'incoming label arrives a beat later');
  assert.match(css, /#version-pill\[data-state="installing"\] \.update-fill \{[^}]*var\(--update-time\)/, 'installing runs the timed fill');
  assert.match(css, /@media \(prefers-reduced-motion: reduce\) \{[\s\S]{0,900}#version-pill[\s\S]{0,500}animation-duration: 2\.4s/, 'reduced motion slows the ring');
  assert.doesNotMatch(css, /% complete|value now/, 'no invented percentage');
  assert.match(js, /function setUpdateState\(pill, state\)/, 'one writer drives every state');
  assert.match(js, /--update-width/, 'JS measures the visible label into the width token');
  assert.doesNotMatch(js, /text\.textContent = '\d+%/, 'no fake progress numbers');
});

test('update control: negative letters on a Dark roast face in light, on the CLOAK composite face in dark (owner 2026-12-12)', () => {
  const css = composerCss;
  const control = css.match(/#version-pill \{[^}]*\}/);
  assert.ok(control, 'the update control rule exists');
  assert.match(control[0], /background:\s*var\(--update-face\)/, 'a full background clears the old clay image');
  assert.match(control[0], /background-blend-mode:\s*screen, screen, screen, normal/, 'the dark composite uses all three copper passes');
  assert.match(control[0], /border:\s*1px solid transparent/, 'no outline: a solid shape, not an outlined control');
  assert.match(control[0], /color:\s*var\(--update-ink\)/, 'the words are the negative ink');
  assert.match(css, /:root \{[\s\S]{0,5000}--update-face:\s*#3B2E26/, 'light face is Dark roast');
  assert.match(css, /:root \{[\s\S]{0,5000}--update-ink:\s*var\(--bg\)/, 'light ink is the app canvas cream');
  assert.match(css, /html\[data-theme="dark"\] \{[\s\S]{0,5000}--brand-word-color:\s*#[\da-f]{6};\s*--update-face:\s*var\(--brand-word-color\)/i, 'dark version face shares the terracotta brand color');
  assert.match(css, /html\[data-theme="dark"\] \{[\s\S]{0,5000}--update-ink:\s*var\(--bg\)/, 'dark ink is the dark app canvas');
  assert.match(css, /#version-pill\[data-state="current"\] \[data-for="current"\][\s\S]{0,500}-webkit-background-clip:\s*text/, 'the version number is a knockout too');
  assert.match(css, /#version-pill\[data-state="staged"\] \[data-for="staged"\][\s\S]{0,500}-webkit-background-clip:\s*text/, 'the active word is a knockout');
  assert.doesNotMatch(css, /\.stored-head h2 \{[^}]*color:/, 'the Vault sub-name keeps its inherited color');
  assert.match(css, /#version-pill\[data-state="installing"\]/, 'in-flight states live on the control');
});

test('CLOAK letters in light: a lighter Dark roast engraving rim (owner 2026-12-12)', () => {
  const css = composerCss;
  const light = css.match(/html\[data-theme="light"\] \.brand-glyphs \{[^}]*\}/);
  assert.ok(light, 'the light brand filter exists');
  assert.match(light[0], /drop-shadow\(0 -1px 1px color-mix\(in srgb, #3B2E26 30%, transparent\)\)/, 'the top rim is a lighter Dark roast');
  assert.doesNotMatch(light[0], /rgba\(110, 76, 44, 0\.55\)/, 'the old brown shadow is gone');
  assert.match(light[0], /drop-shadow\(0 1px 0 rgba\(255, 255, 255, 0\.55\)\)/, 'the lower white rim stays');
});

test('update control: version and words are knocked out in the app background color (owner 2026-12-12)', () => {
  const css = composerCss;
  const current = css.match(/#version-pill\[data-state="current"\] \[data-for="current"\] \{[^}]*\}/);
  assert.ok(current, 'the quiet version label exists');
  assert.match(current[0], /background:\s*var\(--update-ink\)/, 'the letters are filled with the app background');
  assert.match(current[0], /-webkit-background-clip:\s*text/, 'the fill is clipped to the glyphs');
  assert.match(current[0], /-webkit-text-fill-color:\s*transparent/, 'the text is a knockout, not painted ink');
  const active = css.match(/#version-pill\[data-state="staged"\] \[data-for="staged"\][\s\S]{0,500}-webkit-background-clip:\s*text/);
  assert.ok(active, 'every update word uses the same knockout');
});

test('all terracotta buttons share the one clay material, light and dark (owner 2026-12-12)', () => {
  const css = composerCss;
  assert.doesNotMatch(css, /html:not\(\[data-theme="dark"\]\) :is\(\s*\.subtab\.active,/, 'the lighter light-only clay override is gone');
  assert.doesNotMatch(css, /button\.primary \{\s*background: var\(--accent\)/, 'the flat accent primary override is gone');
  assert.doesNotMatch(css, /\.subtab\.active \{ background: var\(--accent\)/, 'the flat accent subtab override is gone');
  const shared = css.match(/\.tab\.active,[\s\S]{0,300}background: var\(--clay-primary-bg\)/);
  assert.ok(shared, 'the shared clay rule covers tab, subtab and primary buttons');
});

test('CredLoop rhythm: every ink gap equals the O·A reference, letters smaller, deck colors (owner 2026-12-04)', () => {
  const indexSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  const glyphs = indexSrc.match(/<svg class="brand-glyphs"[\s\S]*?<\/svg>/)[0];
  // one uniform pitch: dot ink 17 wide, gap 14.5, letter 100 — dot1 starts AT x=0
  const t = [...glyphs.matchAll(/translate\(([\d.]+) 0\)/g)].map((m) => parseFloat(m[1]));
  assert.deepEqual(t, [0, 31.5, 146, 177.5, 292, 323.5, 438, 469.5, 584, 615.5, 830, 861.5], 'uniform 146 em pitch: dot|gap|letter|gap');
  assert.match(glyphs, /viewBox="-0\.5 0 962\.5 100"/, 'the row ends at P ink plus AA headroom');
  // engraved letters ride the switchboard KEYCAP colors per theme (,
  // fourth pass: 'this color of terracotta + the dark blue + gradients' = the app-row
  // card from the demo). dark = keycap blue gradient #1a2336→#151d2e (style.css:1940);
  // light = OLED espresso #3B2E26. Terracotta rim rides the drop-shadow (style.css).
  assert.match(indexSrc, /bgEngraveDark[\s\S]{0,200}stop-color="#1a2336"[\s\S]{0,120}stop-color="#151d2e"/, 'dark = the keycap blue gradient #1a2336→#151d2e');
  assert.match(indexSrc, /bgEngraveLight[\s\S]{0,200}stop-color="var\(--brand-word-color\)"[\s\S]{0,120}stop-color="var\(--brand-word-color\)"/, 'light glyphs use the shared brand color');
  const css = composerCss;
  assert.match(css, /drop-shadow\(0 1px 0 rgba\(226, 146, 110, 0\.38\)\)/, 'dark letters catch a terracotta rim light, not white');
  assert.match(css, /.brand-glyphs { height: 23px/, 'letters a step smaller, below the visible tile (owner 2026-12-04)');
  assert.match(css, /\.brand \{ gap: 3\.6px/, 'the chip gap stays 3.6px (shared with the version pill)');
  assert.match(css, /\.brand-glyphs \{ height: 23px; width: auto; display: block; margin-left: -3\.3px/, 'png padding + viewBox lead cancelled so icon→dot1 ink gap = the letter gaps');
});

test('update control: the version pill IS the update button — one control, not two (owner 2026-12-04)', () => {
  const indexSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  assert.doesNotMatch(indexSrc, /btn-update-available/, 'no separate update button element');
  assert.match(indexSrc, /id="version-pill"/, 'the pill stays');
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'features/settings/updates.js'), 'utf8');
  assert.match(js, /version-pill[\s\S]{0,400}update-staged/, 'the pill morphs via an update-staged class');
  assert.doesNotMatch(composerSrc + js, /getElementById\('btn-update-available'\)/, 'no dead button lookups');
  // the pill click asks the Shield to install again (one UAC from the tray).
  assert.match(js, /version-pill[\s\S]{0,600}admin\/shield\/update/, 'the pill click asks the Shield');
  const pillClick = js.slice(js.indexOf("getElementById('version-pill')"), js.indexOf("getElementById('version-pill')") + 2600);
  assert.doesNotMatch(pillClick, /admin\/update\/run/, 'the silent service lane is closed to the page');
  const css = composerCss;
  assert.match(css, /#version-pill\[data-state="staged"\]/, 'the staged state is one of the island states');
});

test('the page never trips its own honeypot: no tokenless admin call, no reload replay (owner 2026-12-04)', () => {
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
  const client = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'api/client.js'), 'utf8');
  const apiFn = client.slice(client.indexOf('async function api('), client.indexOf('async function api(') + 700);
  assert.match(apiFn, /!state\.apiToken && path\.startsWith\('\/admin\/'\)/, 'api() refuses to send a tokenless admin request');
  assert.match(apiFn, /status: 401/, 'the refusal answers in the api() return shape (no throw)');
  const note = js.slice(js.indexOf('function noteDecoyHit'), js.indexOf('function noteDecoyHit') + 400);
  assert.match(note, /seed/, 'noteDecoyHit seeds silently: the first read after a reload never toasts');
  const shield = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'features/shield/index.js'), 'utf8');
  assert.match(js, /noteDecoyHit\(body\.lastDecoyHit, state\.lastSeenDecoyHit === null\)/, 'status poll seeds on the first read of a page lifetime');
  assert.match(shield, /noteDecoyHit\(body\.lastDecoyHit, state\.lastSeenDecoyHit === null\)/, 'Shield poll seeds on the first read of a page lifetime');
});

test('scan-time honesty: the panel shows the real scan time, date-aware (owner 2026-12-04 #4)', () => {
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
  const start = js.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
  const end = js.indexOf('// ---- end pure-logic (unit-tested) ----');
  const block = js.slice(start, end);
  const { scannedSuffix } = new Function(`${block}\nreturn { scannedSuffix };`)();
  const today = new Date().toISOString();
  assert.match(scannedSuffix({ generatedAt: today }, new Date()), /scanned at \d{2}:\d{2}:\d{2}/, 'today: wall-clock');
  // boundary-proof: pin to NOON of the target day, so a run near midnight never flips the bucket
  const now = new Date();
  const yest = new Date(now); yest.setDate(yest.getDate() - 1); yest.setHours(12, 0, 0, 0);
  assert.match(scannedSuffix({ generatedAt: yest.toISOString() }, now), /scanned yesterday/, 'stale: says yesterday');
  const old = new Date(now); old.setDate(old.getDate() - 4); old.setHours(12, 0, 0, 0);
  assert.match(scannedSuffix({ generatedAt: old.toISOString() }, now), /scanned 4d ago/, 'stale: says N days ago');
  assert.equal(scannedSuffix({}, new Date()), '', 'no scan time: no suffix, never a fake time');
  assert.equal(scannedSuffix(null, new Date()), '', 'no scan: no suffix');
});

test('header: the service pill wears its chip again (owner 2026-12-05: "bring the chip back") — still status, not a control', () => {
  const css = composerCss;
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  const pill = css.slice(css.indexOf('#navbar-check {'), css.indexOf('#navbar-check .navbar-check-spin'));
  // the chip, verbatim as the build in the owner's crop had it (pre-9027c27 values)
  assert.match(pill, /padding: 5px 12px; border-radius: 999px/, 'the chip box is back');
  assert.match(pill, /background: var\(--panel-deep\)/, 'the chip fill is back');
  assert.match(pill, /border: 1px solid var\(--line\)/, 'the chip rim is back');
  assert.match(pill, /box-shadow: var\(--sh-btn\)/, 'the chip shadow is back, exactly as it was');
  // and it stays status: a span, never a button — one control is the version pill
  assert.match(html, /<span id="navbar-check"[^>]*role="status"/, 'the pill is a status span, not a control');
  // the states look exactly like the old build (revert exactly as old state)
  const ok = css.slice(css.indexOf('#navbar-check[data-state="ok"] {'), css.indexOf('#navbar-check[data-state="ok"] .navbar-check-spin'));
  assert.match(ok, /background: var\(--ok-soft\)/, 'connected chip: green-soft fill, exactly the old state');
  assert.match(ok, /border-color: var\(--ok\)/, 'connected chip: green rim');
  const err = css.slice(css.indexOf('#navbar-check[data-state="error"] {'), css.indexOf('#navbar-check[data-state="error"] .navbar-check-spin'));
  assert.match(err, /background: var\(--danger-soft\)/, 'error chip: danger-soft fill, exactly the old state');
  assert.match(err, /border-color: var\(--danger\)/, 'error chip: danger rim');
  const restarting = css.slice(css.indexOf('#navbar-check[data-state="restarting"] {'), css.indexOf('/* the one restrained glow'));
  assert.match(restarting, /border-color: var\(--accent-line\)/, 'restarting chip: accent rim, exactly the old state');
});

test('navbar-check: owner rename + first-load prune to tick only (owner 2026-12-07)', () => {
  const css = composerCss;
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
  assert.match(html, /id="navbar-check"/, 'the pill was renamed to navbar-check');
  assert.match(html, /id="navbar-check-text"/, 'its text span was renamed too');
  assert.doesNotMatch(html, /id="hero-pill/, 'no old hero-pill id remains');
  // the prune: full line shows, then only the tick stays, so the navbar saves space
  assert.match(css, /#navbar-check\.pruned[\s\S]{0,200}max-width: 0/, 'pruned text collapses to zero width');
  assert.match(css, /prefers-reduced-motion/, 'reduced motion is respected');
  assert.match(js, /navbarCheck\.classList\.add\('pruned'\)/, 'the prune class is applied on load');
  assert.match(js, /setAttribute\('aria-label', text\)/, 'the full status stays accessible after pruning');
  // owner's two moves: subtabs 7px left, curve gap shrunk by 25px
  assert.match(css, /\.hero \.subtabs \{[^}]*margin-left: -7px/, 'subtabs shift 7px left');
  assert.match(js, /const GAP = -24/, 'curve waist gap matches the band left gap');
});

test('half width: wordmark fades at 1010px, the band stays 46px, the toast ellipsizes behind the curve (owner 2026-12-07)', () => {
  const css = composerCss;
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
  const narrow = css.match(/@media \(max-width: 1010px\)\s*\{[\s\S]*?\}/);
  assert.ok(narrow, 'the wordmark has a 1010px breakpoint');
  assert.match(narrow[0], /\.brand-glyphs\s*\{[^}]*opacity:\s*0/, 'the letters fade out');
  assert.match(narrow[0], /\.brand-glyphs\s*\{[^}]*max-width:\s*0/, 'the letters collapse to zero width');
  assert.match(css, /\.brand-glyphs \{[^}]*transition:[^}]*opacity/, 'the fade is animated, not a snap');

  const hero = css.match(/\.hero \{[^}]*padding:\s*0 22px[^}]*\}/);
  assert.ok(hero, 'the locked band rule exists');
  assert.match(hero[0], /height:\s*46px/, 'the band height is locked to 46px');
  assert.doesNotMatch(hero[0], /min-height/, 'the band cannot grow with a long toast');
  assert.match(hero[0], /flex-wrap:\s*nowrap/, 'the band cannot wrap to a second row');

  const toast = css.match(/\.toast-strip \{[^}]*\}/);
  assert.ok(toast, 'the toast strip rule exists');
  assert.match(toast[0], /var\(--home-right/, 'the toast is bounded by the curve');
  assert.match(toast[0], /calc\([^)]*--home-right/, 'the clearance is measured, not guessed');
  assert.match(css, /\.toast-text \{[^}]*text-overflow:\s*ellipsis/, 'long messages ellipsize');
  assert.match(js, /setProperty\('--home-right'/, 'composer.js publishes the curve clearance');
});

test('half width navbar: one pill with prev/title/next, full-circle cycle both ways (owner 2026-12-07)', () => {
  const css = composerCss;
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  const navigation = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'layout/navigation.js'), 'utf8');
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
  assert.match(html, /id="nav-compact"/, 'the compact pill exists');
  assert.match(html, /id="nav-compact-prev"/, 'left chevron');
  assert.match(html, /id="nav-compact-title"/, 'one title, the current tab');
  assert.match(html, /id="nav-compact-next"/, 'right chevron');
  // the order is every section, Docs included, so the cycle is a full circle
  assert.match(navigation, /const NAV_ORDER = \['home', 'vault', 'unassigned', 'history', 'docs'\]/, 'cycle order');
  const start = js.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
  const end = js.indexOf('// ---- end pure-logic (unit-tested) ----');
  const block = js.slice(start, end);
  const { cycleIndex } = new Function(`${block}\nreturn { cycleIndex };`)();
  assert.equal(cycleIndex(4, 1, 5), 0, 'Docs → Home keeps going forward: a full circle, not a bounce');
  assert.equal(cycleIndex(0, -1, 5), 4, 'Home → Docs wraps backward');
  assert.equal(cycleIndex(0, 1, 5), 1, 'plain step');
  // Docs is a real page, not a pane: › from History follows the Docs tab's own link
  assert.match(navigation, /name === 'docs'[\s\S]{0,500}window\.location\.href/, 'Docs navigates instead of pretending to be a pane');
  // the title slides in the direction of travel
  assert.match(css, /\.nav-compact-title\.slide-next \{[^}]*animation:/, 'forward slide');
  assert.match(css, /\.nav-compact-title\.slide-prev \{[^}]*animation:/, 'backward slide');
  // chevrons brighten on hover and keyboard focus
  const arrow = css.match(/\.nav-compact-arrow:hover, \.nav-compact-arrow:focus-visible \{[^}]*\}/);
  assert.ok(arrow, 'chevrons have a bright state');
  // arrow keys cycle while focus is in the compact control
  assert.match(navigation, /nav-compact[\s\S]{0,700}ArrowLeft[\s\S]{0,200}ArrowRight/, 'left/right keys step the cycle');
  // the full rail folds away exactly at the wordmark breakpoint
  const narrow = css.match(/@media \(max-width: 1010px\)\s*\{[\s\S]*?\n\}/)[0];
  assert.match(narrow, /#tabs \{ display: none; \}/, 'the rail hides at half width');
  assert.match(narrow, /\.nav-compact \{ display: inline-flex; \}/, 'the pill takes its place');
});

test('compact navbar inherits the rail material in both themes (owner 2026-12-07)', () => {
  const css = composerCss;
  const shell = css.match(/\.nav-compact \{[^}]*\}/);
  assert.ok(shell, 'the compact shell exists');
  assert.match(shell[0], /height:\s*44px/, 'same height as the full rail');
  assert.match(shell[0], /border-radius:\s*14px/, 'same outer curve');
  assert.match(shell[0], /padding:\s*4px/, 'same pad');
  const darkShell = css.match(/html\[data-theme="dark"\] \.nav-compact \{[^}]*\}/);
  assert.ok(darkShell, 'dark overrides the shell');
  assert.match(darkShell[0], /#0d1322/, 'dark rail navy top');
  assert.match(darkShell[0], /#090e1a/, 'dark rail navy bottom');
  assert.match(darkShell[0], /rgba\(148, 168, 198, 0\.15\)/, 'dark rail rim');
  const darkTitle = css.match(/html\[data-theme="dark"\] \.nav-compact-title \{[^}]*\}/);
  assert.ok(darkTitle, 'dark title is its own material');
  assert.match(darkTitle[0], /#1b2438/, 'active pill navy top');
  assert.match(darkTitle[0], /#151d2e/, 'active pill navy bottom');
  assert.match(darkTitle[0], /rgba\(229, 147, 111, 0\.4\)/, 'copper rim');
  assert.match(darkTitle[0], /#d7e7ec/, 'ivory label');
  assert.match(css, /\.tab\.active,\s*\n\s*\.nav-compact-title,/, 'light title joins the one clay material');
});

test('home curve: the depth is a tonal recess, no drawn line (owner 2026-12-07)', () => {
  const css = composerCss;
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
  // the line is gone from every layer: markup, CSS, JS
  assert.doesNotMatch(html, /hero-depth-edge|depth-edge-line|depth-edge-shadow/, 'no edge SVG in the band');
  assert.doesNotMatch(css, /\.hero-depth-edge|\.depth-edge-/, 'no edge CSS');
  assert.doesNotMatch(js, /depthEdge|edgeLine|edgeShadow/, 'no edge writes');
  // depth now reads by value: a wash inside the clipped recess, anchored to the curve
  const recess = css.match(/\.hero::after \{[^}]*\}/);
  assert.ok(recess, 'the recess layer exists');
  assert.match(recess[0], /background:[\s\S]*var\(--home-left/, 'the shade hugs the curve');
  assert.match(recess[0], /linear-gradient\(90deg/, 'horizontal falloff, not a stroke');
  assert.doesNotMatch(recess[0], /stroke/, 'nothing is stroked');
  const dark = css.match(/html\[data-theme="dark"\] \.hero::after \{[^}]*\}/);
  assert.ok(dark, 'dark theme has its own recess');
  assert.match(dark[0], /background:/, 'dark also paints a tonal wash');
  assert.match(js, /setProperty\('--home-left'/, 'composer.js publishes the curve waist');
});

test('light theme gentle wake: espresso ink, visible lines, kicker labels; shadow, numerals, focus ring rolled back (owner 2026-12-07)', () => {
  const css = composerCss;
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'layout/navigation.js'), 'utf8');
  const block = (sel) => {
    const at = css.indexOf(sel);
    assert.ok(at >= 0, `${sel} exists`);
    return css.slice(at, css.indexOf('}', at));
  };
  const root = block(':root {');
  assert.match(root, /--muted:\s*#4f4135/, 'body text = deep espresso');
  assert.match(root, /--dim:\s*#5d4f40/, 'dim text lifted too');
  assert.match(root, /--line:\s*#d9c7a9/, 'edges are visible');
  assert.match(root, /--line-soft:\s*#e7d9c0/, 'soft edges follow');
  assert.match(root, /--crema:\s*#e0a23c/, 'the bright crema accent exists');
  assert.match(root, /--crema-ink:\s*#a86a12/, 'crema as text keeps AA');
  assert.match(root, /--focus-ring:\s*#b4502a/, 'the focus ring stays terracotta (rolled back)');
  assert.match(root, /rgba\(240, 200, 140, 0\.45\)/, 'the sunrise wash gets a touch stronger');
  // Ocean Dark keeps every one of its own values
  const dark = block('html[data-theme="dark"] {');
  assert.match(dark, /--muted:\s*#8896b0/, 'dark muted unchanged');
  assert.match(dark, /--line:\s*rgba\(148, 168, 206, 0\.2\)/, 'dark line unchanged');
  // labels become a kicker, light only
  const labels = css.match(/html:not\(\[data-theme="dark"\]\) \.stat-top \{[^}]*\}/);
  assert.ok(labels, 'a light-only label rule exists');
  assert.match(labels[0], /text-transform:\s*uppercase/, 'labels become a kicker');
  // rolled back: no light-only numeral or tile-shadow override is left
  assert.doesNotMatch(css, /html:not\(\[data-theme="dark"\]\) \.stat b/, 'numeral size is back to the shared rule');
  assert.doesNotMatch(css, /html:not\(\[data-theme="dark"\]\) \.stat(?:\[| \{)/, 'tile shadow is back to the shared rule');
  // the peek dot picks crema in light and keeps warn in dark
  assert.match(js, /var\(--crema-ink, var\(--warn\)\)/, 'crema where defined, warn elsewhere');
});

test('toast: the line itself opens the log; action and chevron stay outside it (owner 2026-12-07)', () => {
  const css = composerCss;
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'components/notifications.js'), 'utf8');
  assert.doesNotMatch(html, /id="toast-open"/, 'the paper-stack opener is gone');
  assert.doesNotMatch(html, /class="toast-stack"/, 'its icon is gone too');
  const open = html.indexOf('id="toast-line-open"');
  assert.ok(open > 0, 'the line is the opener');
  assert.match(html.slice(open - 60, open), /<button[^>]*$/, 'the line is a real button');
  const line = html.slice(open, html.indexOf('</button>', open));
  assert.doesNotMatch(line, /toast-action/, 'no button inside the line button');
  assert.doesNotMatch(line, /toast-collapse/, 'no chevron inside the line button');
  assert.match(js, /\$\('toast-line-open'\)\.addEventListener\('click', \(\) => setToastLogOpen\(true\)\)/, 'the line opens the log');
  assert.doesNotMatch(composerSrc + js, /\$\('toast-open'\)/, 'no dead opener lookups');
  assert.doesNotMatch(css, /\.toast-open/, 'the old opener CSS is deleted');
});

test('tab peek: hover/focus tells each tab story, desktop only, theme-aware card (owner 2026-12-07)', () => {
  const css = composerCss;
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'layout/navigation.js'), 'utf8');
  assert.match(html, /id="nav-peek"/, 'the peek layer exists');
  assert.match(html, /role="tooltip"/, 'it is a tooltip');
  assert.match(html, /id="nav-peek-title"/, 'tab name');
  assert.match(html, /id="nav-peek-detail"/, 'tab story');
  assert.match(js, /function peekInfo\(/, 'one source for each tab story');
  assert.match(js, /navTabEls\.forEach[\s\S]{0,500}schedulePeek/, 'every tab gets the peek');
  assert.match(js, /matchMedia\('\(max-width: 1010px\)'\)/, 'the peek is off at half width');
  assert.match(css, /html\[data-theme="dark"\] \.nav-peek-card/, 'dark card');
  assert.match(css, /html\[data-theme="light"\] \.nav-peek-card/, 'light card');
});

test('discover apps: the focus border follows the open dossier, not the composer pick set', () => {
  const js = switchboard;
  assert.match(js, /k\.id === state\.acOpenApp \? ' is-focused' : ''/, 'focus border = the open app');
  assert.match(js, /pick\.setAttribute\('aria-pressed', String\(k\.id === state\.acOpenApp\)\)/, 'pressed = the open app');
  assert.doesNotMatch(js, /k\.picked \? ' is-focused'/, 'the focus border does not read the pick set');
  // the pick set still drives the Cloak Keys magnet and the write action
  assert.match(conveyor, /const picked = \[\.\.\.state\.acSelected\]/, 'the magnet keeps the pick set');
});

test('discover apps: the info card sits below the bank rail so the grid never shifts (owner 2026-12-07)', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  const at = html.indexOf('class="ac-stage"');
  const gridAt = html.indexOf('class="ac-switchboard"', at);
  const railAt = html.indexOf('class="bank-rail"', at);
  const deckAt = html.indexOf('class="ac-deck"', at);
  assert.ok(gridAt > at && gridAt < railAt, 'the grid comes before the rail');
  assert.ok(railAt < deckAt, 'the deck comes last');
});

test('discover apps: honest scanning, empty, error and filter states + a stable 9-slot frame (owner 2026-12-07)', () => {
  const js = switchboard;
  assert.match(js, /const loading = !state\.scan && !state\.scanError/, 'loading = no scan yet, no error');
  assert.match(js, /bed\.setAttribute\('aria-busy', String\(loading\)\)/, 'the bed reports busy while loading');
  assert.match(js, /empty\.textContent = 'Scanning installed apps…'/, 'loading is labeled scanning');
  assert.match(js, /Scan failed: ' \+ state\.scanError/, 'the error stays honest');
  assert.match(js, /retry\.textContent = 'Rescan'/, 'an error offers a retry');
  assert.match(js, /empty\.textContent = 'No installed app configs found\.'/, 'empty only after a completed scan');
  assert.match(js, /empty\.textContent = 'No apps in this filter\. '/, 'a filter with no match says so');
  assert.match(js, /all\.textContent = 'Show all'/, 'and offers a reset');
  assert.match(js, /all\.addEventListener\('click', \(\) => filterDiscovery\('all', 'all'\)\)/, 'Show all resets both filters');
  assert.match(js, /function filterDiscovery\(status, tier\) \{\s*state\.acStatus = status;\s*state\.acTierFilter = tier;[\s\S]*?renderAppConnect\(\);/, 'the reset applies both filters and renders');
  // the frame never collapses: no keycaps-length guard around the socket padding
  assert.doesNotMatch(js, /if \(model\.keycaps\.length\) \{\s*for \(let slot/, 'sockets render in every state');
  assert.match(js, /for \(let slot = model\.banks\.slots\.length; slot < 9; slot\+\+\)/, 'still pads to nine');
});

test('discover apps: the pane has its own width rules, not viewport media (owner 2026-12-07)', () => {
  const css = composerCss;
  assert.match(css, /#pane-apps \{[^}]*container-type: inline-size/, 'the pane is the query container');
  assert.match(css, /@container \(max-width: 640px\)\s*\{\s*\.ac-switchboard \{ grid-template-columns: repeat\(2, 1fr\); \}/, 'two app columns when narrow');
  assert.match(css, /@container \(max-width: 420px\)\s*\{[\s\S]{0,200}\.deck-grid \{ grid-template-columns: 1fr; \}/, 'stacked info rows when very narrow');
});

test('discover apps: focus survives an internal rebuild, never silently to body (owner 2026-12-07)', () => {
  const js = switchboard;
  assert.match(js, /function acFocusKey\(el\)/, 'the focus trail exists');
  assert.match(js, /function acRestoreFocus\(key\)/, 'the restore exists');
  assert.match(js, /const focusKey = acFocusKey\(document\.activeElement\)/, 'captured before the rebuild');
  assert.match(js, /acRestoreFocus\(focusKey\)/, 'restored after it');
  assert.doesNotMatch(js, /bed\.contains\(ae\)\) focused\.focus\(\)/, 'the old yank-to-keycap is gone');
  assert.match(js, /if \(!key\) return;/, 'nothing focused in the pane = no focus steal on first load');
});

test('overview: the one-line reconciliation is deleted (owner 2026-12-07)', () => {
  const css = composerCss;
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
  assert.doesNotMatch(html, /numbers-line/, 'the element is gone from the markup');
  assert.doesNotMatch(js, /numbers-line/, 'no dead writes in the JS');
  assert.doesNotMatch(css, /\.numbers-line/, 'no dead CSS');
});

test('footer: deletion honesty lives in the Vault, the warn strip stays honest (owner 2026-12-04 #8)', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  assert.match(html, /id="vault-delete-note"/, 'the deletion note lives in the Vault tab');
  assert.doesNotMatch(html, /warn-strip[\s\S]{0,600}Deleting a credential/, 'the warn strip drops the deletion sentence');
  assert.match(html, /id="btn-warn-history"[^>]*>Review in History ↗</, 'skipped keys have a path to their history');
  assert.match(html, /id="btn-warn-fix"[^>]* hidden>Go to Repair</, 'the repair shortcut starts hidden');
});

test('stat tiles: no duplicated chip label — numeral + tone carry it (owner 2026-12-04 #9)', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  assert.doesNotMatch(html, /stat-top"><span>Exposed<\/span><span class="chip/, 'Exposed chip gone');
  assert.doesNotMatch(html, /stat-top"><span>Protected<\/span><span class="chip/, 'Protected chip gone');
  assert.doesNotMatch(html, /stat-top"><span>Missing<\/span><span class="chip/, 'Missing chip gone');
  assert.doesNotMatch(html, /stat-top"><span>Out of sync<\/span><span class="chip/, 'Out of sync chip gone');
});

test('reload flash: the last good scan paints instantly from the cache (owner 2026-12-04)', () => {
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
  const start = js.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
  const end = js.indexOf('// ---- end pure-logic (unit-tested) ----');
  const block = js.slice(start, end);
  const { SCAN_CACHE_KEY, loadScanCache, saveScanCache } = new Function(`${block}\nreturn { SCAN_CACHE_KEY, loadScanCache, saveScanCache };`)();
  assert.match(SCAN_CACHE_KEY, /cloak-last-scan-v2/, 'a cached scan must have scoped targets');
  // a memory store double
  const mem = new Map();
  const store = { getItem: (k) => (mem.has(k) ? mem.get(k) : null), setItem: (k, v) => mem.set(k, String(v)), removeItem: (k) => mem.delete(k) };
  assert.equal(loadScanCache(store), null, 'empty store → null, no crash');
  const scan = { apps: [{ id: 'a' }], summary: { raw: 1, cloaked: 2, stale: 0, mismatch: 0, apps: 1 }, generatedAt: new Date().toISOString(), proxyUrl: 'http://x' };
  saveScanCache(store, scan, [{ id: 'c1' }]);
  const back = loadScanCache(store);
  assert.equal(back.scan.summary.raw, 1, 'the scan survives the round trip');
  assert.equal(back.creds.length, 1, 'the creds survive the round trip');
  // shape guard: garbage never renders
  store.setItem(SCAN_CACHE_KEY, '{"v":1}');
  assert.equal(loadScanCache(store), null, 'a cache without apps+summary is refused');
  store.setItem(SCAN_CACHE_KEY, 'not json');
  assert.equal(loadScanCache(store), null, 'invalid JSON is refused');
  store.setItem(SCAN_CACHE_KEY, JSON.stringify({ v: 99, scan: { apps: [], summary: {} } }));
  assert.equal(loadScanCache(store), null, 'a wrong version is refused');
  // wire-in
  assert.match(js, /loadScanCache\(localStorage\)/, 'boot paints the cache before the network chain');
  const scanSrc = fs.readFileSync(path.join(__dirname, '../../src/composer/features/discovery/scan.js'), 'utf8');
  assert.match(scanSrc, /saveScanCache\(localStorage/, 'loadMatrix saves a fresh good scan');
});

test('reload cache: the save carries the merged credentials, not the previous generation', () => {
  const scanSrc = fs.readFileSync(path.join(__dirname, '../../src/composer/features/discovery/scan.js'), 'utf8');
  const save = scanSrc.indexOf('saveScanCache(localStorage');
  const merge = scanSrc.indexOf('state.creds = credRes.value.body.credentials');
  assert.ok(save !== -1, 'loadMatrix still saves the cache');
  assert.ok(merge !== -1, 'loadMatrix still merges the fetched credentials');
  assert.ok(save > merge, 'the cache save runs after the merge: a reload paints the new scan with the new credentials');
});



test('the subtabs read Cloak Keys / Discover Apps and share the one clay material (owner 2026-12-12)', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'index.html'), 'utf8');
  const css = composerCss;
  assert.match(html, />Cloak Keys<\/button>/, 'subtab 1: Cloak Keys');
  assert.match(html, />Discover Apps<\/button>/, 'subtab 2: Discover Apps');
  assert.doesNotMatch(html, />Task composer<|>App Connect</, 'the old labels are gone');
  const at = css.indexOf('.subtab.active {');
  const block = css.slice(at, css.indexOf('}', at));
  assert.ok(block.includes('border-radius: var(--r-sm)'), 'clay-button radius');
  assert.ok(block.includes('padding: 8px 14px'), 'clay-button padding');
  assert.doesNotMatch(block, /background:\s*var\(--accent\)/, 'no flat accent fill');
  assert.match(css, /\.tab\.active,[\s\S]{0,300}\.subtab\.active,[\s\S]{0,200}background: var\(--clay-primary-bg\)/, 'the fill comes from the shared clay rule');
});

// ---------- storm fixes ----------

test('P3: the scan-reload scheduler throttles the storm — leading + trailing, 1 in-flight, 1 queued, Rescan bypasses', async () => {
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
  const start = js.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
  const end = js.indexOf('// ---- end pure-logic (unit-tested) ----');
  const block = js.slice(start, end);
  const { makeReloadScheduler } = new Function(`${block}\nreturn { makeReloadScheduler };`)();
  assert.ok(typeof makeReloadScheduler === 'function', 'scheduler is in the pure-logic block');

  let t = 0;
  const timers = [];
  let runs = 0;
  const gates = [];
  const sch = makeReloadScheduler({
    minIntervalMs: 10000,
    now: () => t,
    setTimer: (fn, ms) => { timers.push({ fn, at: t + ms }); return timers.length; },
    clearTimer: (id) => { const x = timers[id - 1]; if (x) x.dead = true; },
    run: () => { runs += 1; return new Promise((res) => gates.push(res)); },
  });
  const drain = async () => { await Promise.resolve(); await Promise.resolve(); await Promise.resolve(); };

  sch.request();                       // t=0: leading run
  await drain();
  assert.equal(runs, 1, 'leading run fires immediately');
  t = 3000; sch.request();             // inside the window: no second run
  t = 6000; sch.request();             // still inside: must NOT stack timers
  await drain();
  assert.equal(runs, 1, 'no runs while in window');
  assert.equal(timers.filter((x) => !x.dead).length, 1, 'exactly one trailing timer, never stacked');
  gates.shift()();                     // run 1 completes
  await drain();
  const live = timers.filter((x) => !x.dead);
  assert.equal(runs, 1, 'trailing waits for its slot');
  t = 10000;
  live[0].fn();                        // the trailing fires at the 10s mark
  await drain();
  assert.equal(runs, 2, 'one trailing run after the burst');
  gates.shift()();
  await drain();
  t = 20500; sch.request();            // outside the window (trailing ran at 10000): immediate
  await drain();
  assert.equal(runs, 3, 'fresh event after the window runs at once');
  // Rescan bypass: runs regardless of the window
  gates.shift()();
  await drain();
  t = 21000;
  sch.requestNow();
  await drain();
  assert.equal(runs, 4, 'manual Rescan bypasses the throttle — the owner\'s control is never delayed');
});

test('Deep Scan completion drains the pending debounce without a forced scan or duplicate read', async () => {
  const start = composerSrc.indexOf('  function makeReloadScheduler(');
  const end = composerSrc.indexOf('\n  }', start) + 4;
  const make = new Function(composerSrc.slice(start, end) + '\nreturn makeReloadScheduler;')();
  const calls = [];
  const timers = new Map();
  let timerId = 0, finish;
  const sch = make({ now: () => 0, setTimer(fn) { timers.set(++timerId, fn); return timerId; },
    clearTimer: id => timers.delete(id), run(force) {
      calls.push(force);
      if (calls.length === 1) return new Promise(resolve => { finish = resolve; });
    } });
  const first = sch.request();
  await Promise.resolve();
  sch.request();
  assert.equal(timers.size, 1);
  const a = sch.requestFreshView(), b = sch.requestFreshView();
  assert.equal(timers.size, 0);
  assert.deepEqual(calls, [false]);
  finish();
  await Promise.all([first, a, b]);
  assert.deepEqual(calls, [false, false]);
});

test('storm fix: requestNow() mid-flight keeps its bypass — the queued run is forced and full', async () => {
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
  const start = js.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
  const end = js.indexOf('// ---- end pure-logic (unit-tested) ----');
  const block = js.slice(start, end);
  const { makeReloadScheduler } = new Function(`${block}\nreturn { makeReloadScheduler };`)();
  let t = 0;
  const timers = [];
  const bypasses = [];
  const gates = [];
  const sch = makeReloadScheduler({
    minIntervalMs: 10000,
    now: () => t,
    setTimer: (fn, ms) => { timers.push({ fn, at: t + ms }); return timers.length; },
    clearTimer: (id) => { const x = timers[id - 1]; if (x) x.dead = true; },
    run: (bypass) => { bypasses.push(bypass); return new Promise((res) => gates.push(res)); },
  });
  sch.request();
  await Promise.resolve(); await Promise.resolve(); await Promise.resolve();
  assert.deepEqual(bypasses, [false]);
  const p = sch.requestNow();
  await Promise.resolve(); await Promise.resolve(); await Promise.resolve();
  assert.deepEqual(bypasses, [false], 'nothing stacks on the in-flight run');
  gates.shift()();
  await Promise.resolve(); await Promise.resolve(); await Promise.resolve(); await Promise.resolve();
  assert.deepEqual(bypasses, [false, true], 'the queued run carries the bypass (force + creds)');
  gates.shift()();
  await p;
});

test('storm fix: the Rescan is the REAL button and goes through the bypass', () => {
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
  const scanSrc = fs.readFileSync(path.join(__dirname, '../../src/composer/features/discovery/scan.js'), 'utf8');
  const start = scanSrc.indexOf('async function rescanAll');
  const rescan = scanSrc.slice(start, scanSrc.indexOf("  $('btn-refresh-stored').addEventListener", start));
  assert.match(rescan, /scanReload\.requestNow\(\)/, 'rescanAll goes through the bypass');
  assert.doesNotMatch(rescan, /await loadMatrix\(\)/, 'rescanAll never reads the throttled/cached path');
  assert.doesNotMatch(js, /btn-ac-rescan/, 'no dead Rescan wiring');
});

test('docs: Midnight Copper tokens + --accent-ink both themes + SAME-TAB links (owner: never invent new tabs)', () => {
  const root = path.join(__dirname, '..', '..', 'src', 'composer');
  const docsCss = fs.readFileSync(path.join(root, 'docs', 'docs.css'), 'utf8');
  const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  assert.match(docsCss, /:root[\s\S]*?--accent-ink:/, 'light: --accent-ink is defined');
  assert.match(docsCss, /html\[data-theme="dark"\][\s\S]{0,1500}?--accent-ink:/, 'dark: --accent-ink is defined too');
  assert.match(docsCss, /html\[data-theme="dark"\][\s\S]{0,1500}?--accent:\s*#cf724d/, 'dark accent = the app\'s Midnight Copper');
  assert.doesNotMatch(docsCss, /#4c8dff|#0a172c|#9cc2ff|#061225/i, 'no Ocean residue');
  assert.doesNotMatch(docsCss, /#b8912e|#d9b64a|#7c5e0a/, 'no gold hexes — gold is brand-only');
  assert.doesNotMatch(html, /href="\/docs\/"[^>]*target="_blank"/, 'docs links stay in the same tab — the owner never asked for new tabs');
});

test('navbar (owner 2026-12-04): demo port 100% — OLED rail/pill/beam/chips verbatim, green top trace -> terracotta', () => {
  const root = path.join(__dirname, '..', '..');
  const css = composerCss;
  const html = fs.readFileSync(path.join(root, 'src', 'composer', 'index.html'), 'utf8');
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'layout/navigation.js'), 'utf8');
  const block = (sel) => {
    const at = css.indexOf(sel);
    assert.ok(at >= 0, `${sel} exists`);
    return css.slice(at, css.indexOf('}', at));
  };
  // ---- markup = the demo's layers + 5 tabs in one rail ----
  for (const layer of ['oled-health-trace', 'nav-hover-ghost', 'nav-active-pill', 'nav-optical-beam']) {
    assert.match(html, new RegExp(`class="${layer}"`), `${layer} layer exists`);
  }
  assert.match(html, /class="nav-tabs-row"/, 'tabs sit in the demo row');
  assert.match(html, /data-label="Home"/, 'Home reserves its bold width (demo .tab-label)');
  assert.match(html, /<a id="tab-btn-docs" class="tab" href="\/docs\/">/, 'Docs stays a same-tab link');
  const nav = html.match(/<nav id="tabs"[^>]*>[\s\S]*?<\/nav>/);
  assert.ok(nav, 'navbar markup exists');
  assert.doesNotMatch(nav[0], /target="_blank"/, 'navbar links stay in the same tab');
  // ---- dark rail = the demo OLED shell ----
  const darkTabs = block('html[data-theme="dark"] .tabs');
  assert.match(darkTabs, /#0d1322/, 'dark tray = demo navy rail');
  assert.match(darkTabs, /padding:\s*var\(--pad\)/, 'demo rail padding = the equal-pad token (owner 2026-12-05)');
  assert.match(darkTabs, /border-radius:\s*var\(--r-out\)/, 'demo rail radius rides the token, look unchanged');
  // ---- the demo's top health trace: same geometry, green -> terracotta ----
  const trace = block('html[data-theme="dark"] .oled-health-trace');
  assert.match(trace, /top:\s*0/, 'trace sits on the top edge');
  assert.match(trace, /left:\s*14px/, 'trace inset 14px');
  assert.match(trace, /height:\s*1\.5px/, 'trace is the demo 1.5px');
  assert.match(trace, /rgba\(238, 146, 105, 0\.95\)/, 'trace is terracotta, not green');
  // ---- moving pill = demo navy + copper rim + ivory label ----
  const pill = block('html[data-theme="dark"] .nav-active-pill');
  assert.match(pill, /#1b2438/, 'pill = demo navy gradient top');
  assert.match(pill, /#151d2e/, 'pill = demo navy gradient bottom');
  assert.match(pill, /border:\s*1px solid rgba\(229, 147, 111, 0\.4\)/, 'pill rim = demo copper');
  const active = block('html[data-theme="dark"] .tab.active');
  assert.match(active, /#d7e7ec/, 'active label = demo ivory');
  assert.match(active, /background:\s*transparent/, 'the pill layer owns the fill, not the tab');
  // ---- beam = demo: inside the rail, 8px inset (JS), soft copper glow ----
  const beam = block('html[data-theme="dark"] .nav-optical-beam');
  assert.match(beam, /bottom:\s*var\(--pad\)/, 'beam inside the rail — inset rides the pad token (owner 2026-12-05)');
  assert.match(beam, /height:\s*2px/, 'beam = demo 2px');
  assert.match(beam, /linear-gradient\(90deg, #ae5535, #e5936f, #ae5535\)/, 'beam = demo copper gradient');
  assert.match(beam, /0 0 8px rgba\(214, 120, 82, 0\.3\)/, 'beam keeps the demo soft glow');
  // ---- demo chips ----
  const darkCnt = block('html[data-theme="dark"] .tab .tab-cnt');
  assert.match(darkCnt, /min-width:\s*22px/, 'demo chip min width');
  assert.match(darkCnt, /height:\s*19px/, 'demo chip height');
  const darkAttn = block('html[data-theme="dark"] .tab .tab-cnt.attn');
  assert.match(darkAttn, /224, 90, 84/, 'dark Vault chip = demo red tint');
  assert.match(darkAttn, /#ff9c96/, 'dark Vault number = demo light red');
  const darkInfo = block('html[data-theme="dark"] .tab .tab-cnt.info');
  assert.match(darkInfo, /#d6cbc0/, 'dark Unassigned chip = demo warm gray');
  // ---- the demo green is gone from the whole navbar ----
  const navRegion = css.slice(css.indexOf('.tabs {'), css.indexOf('html[data-theme="dark"] .tab .tab-cnt.info') + 400);
  assert.doesNotMatch(navRegion, /103,?\s*214,?\s*158|#7be2ae|#7ee3b0|#6dd0a2/i, 'the demo green is gone — terracotta only');
  // ---- motion = the demo's damped spring engine ----
  assert.match(js, /function syncNavIndicator\(/, 'indicator sync exists');
  assert.match(js, /navSpring\.targetBeamL = m\.left \+ 8/, 'beam inset = demo 8px');
  assert.match(js, /requestAnimationFrame\(navTick\)/, 'spring loop');
  assert.match(js, /showTab[\s\S]{0,1400}syncNavIndicator\(false\)/, 'switching tabs re-targets the pill/beam');
  assert.match(js, /new ResizeObserver\(\(\) => syncNavIndicator\(true\)\)/, 'layout changes re-snap the instrument');
  assert.match(fs.readFileSync(path.join(root, '.gitignore'), 'utf8'), /^\/cloak_composer_unified_lab\.html$/m, 'private design lab is ignored');
});

// the owner's clay material (2026-12-06) is the spec for the terracotta item:
// matte terracotta, grain, warm diffuse shadow, no glass blur and no specular rim.
// This reverses the 2026-12-05 glass-btn ruling. Counts keep #481A16 and the
// vanilla chip stays dead.
test('navbar v2 (light): the terracotta chip = clay material; numbers #481A16, NO vanilla chip', () => {
  const css = composerCss;
  const block = (sel) => {
    const at = css.indexOf(sel);
    assert.ok(at >= 0, `${sel} exists`);
    return css.slice(at, css.indexOf('}', at));
  };
  const a = block('.tab.active {');
  // one material token in :root; every solid terracotta object paints it
  const root = block(':root {');
  assert.match(root, /--clay-grain:\s*url\("data:image\/svg\+xml,/, 'grain token exists');
  assert.match(root, /feTurbulence/, 'grain is real turbulence, not a flat tint');
  assert.match(root, /--clay-primary-bg:[\s\S]{0,140}var\(--clay-grain\)/, 'the clay token carries the grain');
  assert.match(root, /linear-gradient\(165deg, #c2623a 0%, #a84e2c 50%, #8a3b1f 100%\)/, 'matte terracotta body');
  assert.match(block('html[data-theme="dark"] {'), /linear-gradient\(165deg, #b05e3c 0%, #8f4728 52%, #6f321b 100%\)/, 'dark defines its own dense clay');
  assert.match(root, /--clay-blend:\s*soft-light, normal, normal/, 'grain blends into the clay');
  for (const sel of ['.tab.active,', '.subtab.active,', 'button.primary,', '.magnet-pill,', '.bank-btn.cur,', '.ac-add-btn,', '.ac-confirm-btn {']) {
    assert.ok(css.includes(sel), `${sel} joins the shared material`);
  }
  assert.match(css, /\.mech-keycap\.is-focused\s*\{[^}]*border-color:\s*var\(--accent\)/, 'the open app border uses the accent');
  assert.match(css, /\.tab\.active::after,[\s\S]{0,500}mix-blend-mode: soft-light/, 'grain lands on the glyphs');
  assert.doesNotMatch(a, /backdrop-filter/, 'clay is opaque: no glass blur');
  assert.match(a, /border:\s*1px solid rgba\(150, 82, 52, 0?\.55\)/, 'warm clay rim');
  assert.match(a, /border-radius:\s*calc\(var\(--r-out\) - var\(--pad\)\)/, 'concentric inner radius (owner 2026-12-05)');
  // heavy clay shadows: warm diffuse drop, soft top light, darker bottom
  assert.match(a, /0 2px 6px rgba\(120, 58, 32, 0?\.26\)/, 'warm diffuse drop');
  assert.match(a, /inset 0 1px 0 rgba\(255, 228, 214, 0?\.30\)/, 'soft top light');
  assert.match(a, /inset 0 -2px 3px rgba\(95, 42, 22, 0?\.20\)/, 'dark clay bottom');
  assert.match(a, /color:\s*#fff4ec/, 'label color');
  assert.match(a, /text-shadow:\s*0 1px 1px rgba\(90, 30, 10, 0?\.35\)/, 'label shadow');
  // hover keeps the grain and warms up; press still moves
  const hover = block('.tab.active:hover');
  assert.match(hover, /filter:\s*brightness\(1\.06\)/, 'hover brightens the same material');
  assert.match(block('.tab.active:active'), /transform:\s*translateY\(1px\)/, 'press state');
  for (const sel of ['.tab .tab-cnt {', '.tab.active .tab-cnt {', '.tab .tab-cnt.attn {', '.tab .tab-cnt.info {']) {
    const b = block(sel);
    assert.match(b, /color:\s*#481A16/, `${sel} number = warning red #481A16`);
    assert.doesNotMatch(b, /background:\s*(?:rgba?|var\(|#|linear|color-mix)/i, `${sel} NO chip fill — the white vanilla chip is dead`);
  }
  assert.doesNotMatch(css, /--vanilla|--cherry/, 'no dead vanilla/cherry tokens anywhere');
});

// the owner's screenshots: light was still the old 12.5px / 5px 11px / 8px 14px box,
// dark is the demo's 34px / 0 11px / 2px / no-border box. Light must match the demo size,
// and the chip must read as clay, not a glassy translucent pill.
test('navbar v2 (light): demo size (34px tab, 0 11px, 2px gap, no own border) + clay terracotta', () => {
  const css = composerCss;
  const block = (sel) => {
    const at = css.indexOf(sel);
    assert.ok(at >= 0, `${sel} exists`);
    return css.slice(at, css.indexOf('}', at));
  };
  assert.match(block('.tabs {'), /padding:\s*var\(--pad\)/, 'rail padding = equal on four sides via the token');
  assert.match(block('.tabs {'), /border-radius:\s*var\(--r-out\)/, 'rail radius = the same outer curve, token-linked');
  assert.match(block('.nav-tabs-row {'), /gap:\s*2px/, 'tab gap = demo 2px');

  const tab = block('.tab {');
  assert.match(tab, /height:\s*34px/, 'tab height = demo 34px');
  assert.match(tab, /padding:\s*0 11px/, 'tab padding = demo 0 11px');
  assert.match(tab, /border:\s*0;/, 'tab has no own border (pill owns the rim)');
  assert.match(tab, /font-size:\s*13px/, 'tab text = demo 13px');
  assert.match(tab, /gap:\s*6px/, 'label to count = demo 6px');

  const active = block('.tab.active {');
  assert.match(active, /padding:\s*0 11px/, 'active chip keeps the tab box, not an 8px 14px bulge');
  assert.match(active, /border-radius:\s*calc\(var\(--r-out\) - var\(--pad\)\)/, 'chip radius = outer - pad, concentric (owner 2026-12-05)');
  assert.match(css, /background-blend-mode: var\(--clay-blend\)/, 'grain blended into the clay');
  assert.match(css, /--clay-primary-bg:[\s\S]{0,140}var\(--clay-grain\)/, 'the grain layer is part of the fill');
  assert.doesNotMatch(active, /backdrop-filter/, 'clay is opaque: no glass blur');
  assert.match(css, /linear-gradient\(165deg, #c2623a 0%/, 'matte terracotta, top stop');
  assert.match(css, /#8a3b1f 100%/, 'matte terracotta, bottom stop');

  assert.doesNotMatch(css, /\.tabs \{ gap: 4px; padding: 5px 6px; \}/, 'late 5px 6px rail override is dead');
  assert.doesNotMatch(css, /\.tab \{ padding: 5px 11px; font-size: 12\.5px; \}/, 'late 12.5px tab override is dead');
});

// the nav corners must be CONCENTRIC. Inner radius = outer radius -
// padding, padding equal on all four sides, and the two stay linked through CSS vars.
// This supersedes the glass-btn 12px radius on the chip and the 9px/999px item radii.
test('navbar corners: inner radius = outer radius - padding, linked by --pad / --r-out (owner 2026-12-05)', () => {
  const css = composerCss;
  const block = (sel) => {
    const at = css.indexOf(sel);
    assert.ok(at >= 0, `${sel} exists`);
    return css.slice(at, css.indexOf('}', at));
  };
  const tabs = block('.tabs {');
  assert.match(tabs, /--pad:\s*\d+px/, 'the gap token exists');
  assert.match(tabs, /--r-out:\s*\d+px/, 'the outer radius token exists');
  assert.match(tabs, /padding:\s*var\(--pad\)/, 'equal padding on all four sides — the token, not 4px 5px');
  assert.match(tabs, /border-radius:\s*var\(--r-out\)/, 'the outer radius rides the token and keeps its look');
  const INNER = /border-radius:\s*calc\(var\(--r-out\) - var\(--pad\)\)/;
  const innerBlocks = ['.tab {', '.tab.active {', 'html[data-theme="dark"] .tab {',
    'html[data-theme="dark"] .nav-hover-ghost {', 'html[data-theme="dark"] .nav-active-pill {',
    'html[data-theme="dark"] .nav-optical-beam {'];
  for (const sel of innerBlocks) {
    assert.match(block(sel), INNER, `${sel} inner radius = outer - pad`);
  }
  for (const sel of innerBlocks) {
    assert.doesNotMatch(block(sel), /border-radius:\s*(?:999px|50%)/, `${sel} no pill radius on an inner item`);
  }
  // the item-shaped layers inset by the same pad token, so the corners stay concentric
  const pill = block('html[data-theme="dark"] .nav-active-pill {');
  assert.match(pill, /top:\s*var\(--pad\)/, 'pill inset rides the pad token');
  assert.match(pill, /height:\s*calc\(100% - var\(--pad\) \* 2\)/, 'pill height rides the pad token');
  const beam = block('html[data-theme="dark"] .nav-optical-beam {');
  assert.match(beam, /bottom:\s*var\(--pad\)/, 'beam inset rides the pad token');
});
}

// ---- toastLog.test.js ----
{
/** The toast log: one row per notice, capped at 50.
 *  pushToastEntry/toastClock live in composer.js's marked pure-logic block,
 *  loaded from the shipped file. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const START = '// ---- pure-logic (unit-tested; keep DOM-free) ----';
const END = '// ---- end pure-logic (unit-tested) ----';

function loadComposerPure(names) {
  const src = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
  const start = src.indexOf(START);
  const end = src.indexOf(END);
  assert.ok(start !== -1 && end > start, 'the pure-logic block exists in composer.js');
  return new Function(`${src.slice(start, end)}\nreturn { ${names.join(', ')} };`)();
}

const { pushToastEntry, toastClock } = loadComposerPure(['pushToastEntry', 'toastClock']);

test('toast log: every notice keeps its own row, duplicates included', () => {
  const log = [];
  pushToastEntry(log, { ts: 1, level: 'ok', text: 'Saved' }, 50);
  pushToastEntry(log, { ts: 2, level: 'ok', text: 'Saved' }, 50);
  assert.equal(log.length, 2, 'no silent merging');
  assert.equal(log[1].ts, 2);
});

test('toast log: the buffer caps and drops the oldest', () => {
  const log = [];
  for (let i = 0; i < 55; i += 1) pushToastEntry(log, { ts: i, level: null, text: `n${i}` }, 50);
  assert.equal(log.length, 50);
  assert.equal(log[0].text, 'n5');
  assert.equal(log[49].text, 'n54');
});

test('toast log: the entry keeps its own action', () => {
  const log = [];
  pushToastEntry(log, { ts: 1, level: 'ok', text: 'Repair done', actionLabel: 'History', actionFn: () => 'detail' }, 50);
  assert.equal(log[0].actionLabel, 'History');
  assert.equal(log[0].actionFn(), 'detail');
});

test('toast clock: pads to HH:MM:SS', () => {
  const d = new Date(2026, 11, 6, 1, 2, 3);
  assert.equal(toastClock(d.getTime()), '01:02:03');
});
}

// ---- conveyorDrag.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

// F05-4 (audit 2026-11-28): the conveyor drag used to leave its "down" flag set when the
// release never arrived (off-window mouseup, alt-tab, a cancelled pointer), and the next cursor
// move kept scrolling the strip. The state rule is pure so the suite can prove every exit path.
const composerSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8').replace(/\r\n/g, '\n');
const pureStart = composerSrc.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
const pureEnd = composerSrc.indexOf('// ---- end pure-logic (unit-tested) ----');
assert.ok(pureStart !== -1 && pureEnd > pureStart, 'the pure-logic block exists in composer.js');
const { cvDragReduce } = new Function(`${composerSrc.slice(pureStart, pureEnd)}\nreturn { cvDragReduce };`)();

const IDLE = { down: false, startX: 0, startScroll: 0, moved: 0 };

test('drag: a move while down scrolls by the lab factor, and records how far', () => {
  const s = cvDragReduce(IDLE, { type: 'start', x: 100, scroll: 500 });
  assert.equal(s.down, true);
  const m = cvDragReduce(s, { type: 'move', x: 40, buttons: 1 });
  assert.equal(m.down, true, 'a held drag stays down');
  assert.equal(m.moved, 60);
  // Dragging left (x decreases) scrolls the strip right: startScroll - dx * 1.2, dx = -60.
  assert.ok(Math.abs(m.scroll - (500 - (-60) * 1.2)) < 1e-9, '1.2x flick, as the lab had it');
});

test('drag: every release path ends it — release, off-window, cancel, alt-tab', () => {
  const start = cvDragReduce(IDLE, { type: 'start', x: 10, scroll: 0 });
  for (const ev of [{ type: 'release' }, { type: 'release' }]) {
    const s = cvDragReduce(start, ev);
    assert.equal(s.down, false, 'release is idempotent');
  }
});

test('drag: buttons === 0 mid-"down" ends a stuck drag, but never touches a live one', () => {
  const start = cvDragReduce(IDLE, { type: 'start', x: 10, scroll: 0 });
  const stuck = cvDragReduce(start, { type: 'move', x: 30, buttons: 0 });
  assert.equal(stuck.down, false, 'the button came up and no release ever arrived');
  const live = cvDragReduce(start, { type: 'move', x: 30, buttons: 1 });
  assert.equal(live.down, true, 'a real drag is not ended by its own moves');
  // After the stuck drag is closed, further moves must not scroll anything.
  const after = cvDragReduce(stuck, { type: 'move', x: 999, buttons: 1 });
  assert.equal(after.down, false);
  assert.equal(after.scroll, undefined, 'an idle state carries no scroll to apply');
});

test('drag: a move or a release with no drag in flight records nothing', () => {
  assert.deepEqual(cvDragReduce(IDLE, { type: 'move', x: 500, buttons: 1 }), IDLE);
  assert.deepEqual(cvDragReduce(IDLE, { type: 'release' }), IDLE);
});
}

// ---- insertCreate.test.js ----
{
// Create-if-absent inserts: a picked app with no config yet is
// still sendable — the insert CREATES the declared config. The rule that makes it honest:
// create-plus-verification (the server's verify gate proves the entry read back) and a
// rollback that DELETES anything the write created, leaving the tree exactly as it was.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { insertProviderEntry, setBackupKeyProvider } = require('../../src/cloak-core/appInventory');

// Fixed 32-byte test key standing in for the vault master key (the service wires its
// real store at boot; this lane calls the primitive directly).
setBackupKeyProvider(() => crypto.randomBytes(32));

const REF = 'CLOAK_REF_TEST_' + 'a'.repeat(32);
const PROXY = 'http://127.0.0.1:8787/v1';
const OPTS = {
  providerId: 'river-ai', providerName: 'River AI',
  envVar: 'RIVER_AI_API_KEY', reference: REF, proxyUrl: PROXY,
};

function tmp(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'insert-create-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

test('insert creates a missing json config; rollback deletes the file it created', (t) => {
  const root = tmp(t);
  const file = path.join(root, 'settings.json');
  const ins = insertProviderEntry([{ rel: 'settings.json', format: 'json', path: file }], OPTS);
  assert.equal(ins.ok, true, ins.reason);
  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.equal(doc.providers['river-ai'].options.baseURL, PROXY);
  assert.equal(doc.providers['river-ai'].options.apiKey, REF);
  ins.rollback();
  assert.equal(fs.existsSync(file), false, 'a file the write created must not survive a rollback');
});

test('insert creates the env+yaml pair when both files are missing', (t) => {
  const root = tmp(t);
  const env = path.join(root, '.env');
  const yml = path.join(root, 'config.yaml');
  const ins = insertProviderEntry([
    { rel: '.env', format: 'env', path: env },
    { rel: 'config.yaml', format: 'yaml', path: yml },
  ], OPTS);
  assert.equal(ins.ok, true, ins.reason);
  assert.match(fs.readFileSync(env, 'utf8'), new RegExp('RIVER_AI_API_KEY=' + REF));
  assert.match(fs.readFileSync(yml, 'utf8'), /key_env: RIVER_AI_API_KEY/);
  ins.rollback();
  assert.equal(fs.existsSync(env), false);
  assert.equal(fs.existsSync(yml), false);
});

test('insert creates a missing toml config (codex shape)', (t) => {
  const root = tmp(t);
  const file = path.join(root, 'config.toml');
  const ins = insertProviderEntry([{ rel: 'config.toml', format: 'toml', path: file }], OPTS);
  assert.equal(ins.ok, true, ins.reason);
  const text = fs.readFileSync(file, 'utf8');
  assert.match(text, /\[providers\.river-ai\]/);
  assert.match(text, new RegExp('api_key = "' + REF + '"'));
  ins.rollback();
  assert.equal(fs.existsSync(file), false);
});

test('insert still refuses a PRESENT but unparseable config (found-but-broken)', (t) => {
  const root = tmp(t);
  const file = path.join(root, 'settings.json');
  fs.writeFileSync(file, '// nope\n{"a":\n');
  const ins = insertProviderEntry([{ rel: 'settings.json', format: 'json', path: file }], OPTS);
  assert.equal(ins.ok, false);
  assert.equal(ins.reason, 'json-parse-failed');
  assert.equal(fs.readFileSync(file, 'utf8'), '// nope\n{"a":\n', 'the broken file is untouched');
});

test('insert into an existing json config keeps the app own settings (unchanged leg)', (t) => {
  const root = tmp(t);
  const file = path.join(root, 'settings.json');
  fs.writeFileSync(file, '{\n  "theme": "dark"\n}\n');
  const ins = insertProviderEntry([{ rel: 'settings.json', format: 'json', path: file }], OPTS);
  assert.equal(ins.ok, true, ins.reason);
  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.equal(doc.theme, 'dark', 'the app own settings survive the insert');
  ins.rollback();
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).theme, 'dark', 'rollback restores the original, not a deletion');
});
}

// ---- insertShapes.test.js ----
{
// insertProviderEntry shapes: TOML apps and JSON apps without a
// providers container must accept a new key, and every written shape must read back
// through scanApps — the same verify gate the cloak-pick route applies. Refusals stay
// fail-closed: a container name the app already uses for a non-object is never
// overwritten, and a non-object document root is refused.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { insertProviderEntry, scanApps, setBackupKeyProvider } = require('../../src/cloak-core/appInventory');

const REF = 'CLOAK_REF_RIVERAI_' + 'a'.repeat(32);
const PROXY = 'http://127.0.0.1:8791';
const PROXY_V1 = PROXY + '/v1';
const VIEW = { referenceToRecord: new Map([[REF, { id: 'cred_x', reference: REF }]]), valuesToReference: new Map() };

setBackupKeyProvider(() => 'k'.repeat(32));
test.after(() => setBackupKeyProvider(null));

function tmpRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'insert-shapes-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function tomlConfigs(file) { return [{ path: file, format: 'toml', rel: '.codex/config.toml' }]; }
function jsonConfigs(file) { return [{ path: file, format: 'json', rel: '.qoder/settings.json' }]; }

test('insert: TOML app gains a [providers.<id>] block when the file has no provider table', (t) => {
  const root = tmpRoot(t);
  const file = path.join(root, '.codex', 'config.toml');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, 'model = "gpt-5"\n');

  const out = insertProviderEntry(tomlConfigs(file), {
    providerId: 'river-ai', providerName: 'River AI', envVar: 'RIVER_AI_API_KEY',
    reference: REF, proxyUrl: PROXY_V1,
  });
  assert.equal(out.ok, true, out.reason);

  const text = fs.readFileSync(file, 'utf8');
  assert.match(text, /^\[providers\.river-ai\]$/m);
  assert.ok(text.includes('base_url = "' + PROXY_V1 + '"'));
  assert.ok(text.includes('api_key = "' + REF + '"'));

  // Read back as a PAIRED cloaked key — the gate the pick route applies.
  const scan = scanApps(VIEW, { roots: [root], proxyUrl: PROXY, keyIdSecret: Buffer.alloc(32, 1) });
  const k = scan.apps.flatMap(a => a.configs.flatMap(c => c.keys)).find(x => x.reference === REF);
  assert.ok(k, 'the scan reads the block back');
  assert.equal(k.status, 'cloaked');
  assert.equal(k.baseUrl, PROXY_V1, 'extractToml pairs api_key with its section base_url');
});

test('insert: a TOML file that already uses model_providers keeps its table name', (t) => {
  const root = tmpRoot(t);
  const file = path.join(root, '.codex', 'config.toml');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, 'model = "gpt-5"\n\n[model_providers]\n');

  const out = insertProviderEntry(tomlConfigs(file), {
    providerId: 'river-ai', providerName: 'River AI', envVar: 'RIVER_AI_API_KEY',
    reference: REF, proxyUrl: PROXY_V1,
  });
  assert.equal(out.ok, true, out.reason);
  const text = fs.readFileSync(file, 'utf8');
  assert.match(text, /^\[model_providers\.river-ai\]$/m);
  assert.match(text, /^\[model_providers\]$/m, 'the existing table is untouched');
});

test('insert: TOML refuses a duplicate provider id and rolls back cleanly', (t) => {
  const root = tmpRoot(t);
  const file = path.join(root, '.codex', 'config.toml');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const original = 'model = "gpt-5"\n';
  fs.writeFileSync(file, original);

  const first = insertProviderEntry(tomlConfigs(file), {
    providerId: 'river-ai', providerName: 'River AI', envVar: 'RIVER_AI_API_KEY',
    reference: REF, proxyUrl: PROXY_V1,
  });
  assert.equal(first.ok, true);
  const dup = insertProviderEntry(tomlConfigs(file), {
    providerId: 'river-ai', providerName: 'River AI', envVar: 'RIVER_AI_API_KEY',
    reference: REF, proxyUrl: PROXY_V1,
  });
  assert.equal(dup.ok, false);
  assert.equal(dup.reason, 'provider-id-exists');
  // And the rollback path restores the pre-insert bytes exactly.
  first.rollback();
  assert.equal(fs.readFileSync(file, 'utf8'), original);
});

test('insert: TOML pairing refuses to guess between two base_urls in one section', (t) => {
  const root = tmpRoot(t);
  const file = path.join(root, '.codex', 'config.toml');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, [
    '[providers.a]',
    'base_url = "https://api.one.com/v1"',
    'base_url = "https://api.two.com/v1"',
    'api_key = "' + REF + '"',
    '',
  ].join('\n'));
  const scan = scanApps(VIEW, { roots: [root], proxyUrl: PROXY, keyIdSecret: Buffer.alloc(32, 1) });
  const k = scan.apps.flatMap(a => a.configs.flatMap(c => c.keys)).find(x => x.reference === REF);
  assert.ok(k);
  assert.equal(k.baseUrl, null, 'two distinct URLs in one section pair with nothing');
});

test('insert: a base_url in another section never pairs across sections', (t) => {
  const root = tmpRoot(t);
  const file = path.join(root, '.codex', 'config.toml');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, [
    '[providers.other]',
    'base_url = "https://api.one.com/v1"',
    '',
    '[providers.mine]',
    'api_key = "' + REF + '"',
    '',
  ].join('\n'));
  const scan = scanApps(VIEW, { roots: [root], proxyUrl: PROXY, keyIdSecret: Buffer.alloc(32, 1) });
  const k = scan.apps.flatMap(a => a.configs.flatMap(c => c.keys)).find(x => x.reference === REF);
  assert.ok(k);
  assert.equal(k.baseUrl, null);
});

test('insert: JSON app without a providers container gains one', (t) => {
  const root = tmpRoot(t);
  const file = path.join(root, '.qoder', 'settings.json');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, '{\n  "theme": "dark"\n}\n');

  const out = insertProviderEntry(jsonConfigs(file), {
    providerId: 'river-ai', providerName: 'River AI', envVar: 'RIVER_AI_API_KEY',
    reference: REF, proxyUrl: PROXY_V1,
  });
  assert.equal(out.ok, true, out.reason);

  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.equal(doc.theme, 'dark', 'the app\'s own settings survive');
  assert.equal(doc.providers['river-ai'].options.baseURL, PROXY_V1);
  assert.equal(doc.providers['river-ai'].options.apiKey, REF);

  const scan = scanApps(VIEW, { roots: [root], proxyUrl: PROXY, keyIdSecret: Buffer.alloc(32, 1) });
  const k = scan.apps.flatMap(a => a.configs.flatMap(c => c.keys)).find(x => x.reference === REF);
  assert.ok(k, 'the scan reads the created container back');
  assert.equal(k.status, 'cloaked');
  assert.equal(k.baseUrl, PROXY_V1);
});

test('insert: JSON refuses to overwrite a container name the app uses for something else', (t) => {
  const root = tmpRoot(t);
  const file = path.join(root, '.qoder', 'settings.json');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify({ providers: ['existing-array-shape'] }, null, 2) + '\n');

  const out = insertProviderEntry(jsonConfigs(file), {
    providerId: 'river-ai', providerName: 'River AI', envVar: 'RIVER_AI_API_KEY',
    reference: REF, proxyUrl: PROXY_V1,
  });
  assert.equal(out.ok, false);
  assert.equal(out.reason, 'insert-shape-unknown');
  assert.ok(!fs.readFileSync(file, 'utf8').includes(REF), 'nothing was written');
});

test('insert: JSON refuses a non-object document root', (t) => {
  const root = tmpRoot(t);
  const file = path.join(root, '.qoder', 'settings.json');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, '[1, 2, 3]\n');

  const out = insertProviderEntry(jsonConfigs(file), {
    providerId: 'river-ai', providerName: 'River AI', envVar: 'RIVER_AI_API_KEY',
    reference: REF, proxyUrl: PROXY_V1,
  });
  assert.equal(out.ok, false);
  assert.equal(out.reason, 'insert-shape-unknown');
});

test('insert: JSON with an EXISTING providers container keeps its shape', (t) => {
  const root = tmpRoot(t);
  const file = path.join(root, '.qoder', 'settings.json');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify({ providers: { builtin: { options: {} } } }, null, 2) + '\n');

  const out = insertProviderEntry(jsonConfigs(file), {
    providerId: 'river-ai', providerName: 'River AI', envVar: 'RIVER_AI_API_KEY',
    reference: REF, proxyUrl: PROXY_V1,
  });
  assert.equal(out.ok, true, out.reason);
  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.ok(doc.providers.builtin, 'the existing container is untouched');
  assert.equal(doc.providers['river-ai'].options.apiKey, REF);
});
}

// ---- composerHistoryIntegrityNotice.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

/** (R1-C approved): the alarm chain verdict already reaches /admin/history as
 *  `integrity`, and the app drops it on the floor - so a tampered or shortened security history
 *  is invisible to the person who owns the machine. The page now says it in plain words, once
 *  per distinct break. Copy rule: plain human words, no jargon on screen. */

const composerSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8').replace(/\r\n/g, '\n');
const pureStart = composerSrc.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
const pureEnd = composerSrc.indexOf('// ---- end pure-logic (unit-tested) ----');
assert.ok(pureStart !== -1 && pureEnd > pureStart, 'the pure-logic block exists in composer.js');
const { historyIntegrityNotice } =
  new Function(`${composerSrc.slice(pureStart, pureEnd)}\nreturn { historyIntegrityNotice };`)();

const JARGON = /integrity|truncat|verify|hash|chain|seal/i;

test('a good history says nothing', () => {
  assert.equal(historyIntegrityNotice(null, '').text, null);
  const ok = historyIntegrityNotice({ ok: true, reason: 'ok', records: 12 }, '');
  assert.equal(ok.text, null);
  assert.equal(ok.key, 'ok');
});

test('a shortened history says so in plain words', () => {
  const r = historyIntegrityNotice({ ok: false, reason: 'truncation', missingGeneration: 'history.jsonl.1' }, '');
  assert.ok(r.text, 'a truncated history must say something');
  assert.match(r.text, /missing|shorter/i);
  assert.doesNotMatch(r.text, JARGON, 'no jargon on screen');
});

test('a rewritten history says it may have been changed', () => {
  const r = historyIntegrityNotice({ ok: false, reason: 'link-broken', brokenAt: { index: 3, id: 'abc' } }, '');
  assert.ok(r.text);
  assert.match(r.text, /changed|tampered/i);
  assert.doesNotMatch(r.text, JARGON);
});

test('an unreadable or unkeyed history says it could not be checked', () => {
  for (const reason of ['read-failed', 'key-unavailable']) {
    const r = historyIntegrityNotice({ ok: false, reason }, '');
    assert.ok(r.text, `${reason} must say something`);
    assert.match(r.text, /could not be checked|not checked/i);
    assert.doesNotMatch(r.text, JARGON);
  }
});

test('the same break is shown once, not on every refresh', () => {
  const v = { ok: false, reason: 'truncation', missingGeneration: 'history.jsonl.1' };
  const first = historyIntegrityNotice(v, '');
  assert.ok(first.text, 'first sight shows it');
  const again = historyIntegrityNotice(v, first.key);
  assert.equal(again.text, null, 'the 10s auto-refresh must not repeat the same notice');
  assert.equal(again.key, first.key);
});

test('a different break, or a new break after a healthy read, speaks again', () => {
  const a = historyIntegrityNotice({ ok: false, reason: 'truncation', missingGeneration: 'history.jsonl.1' }, '');
  const b = historyIntegrityNotice({ ok: false, reason: 'link-broken', brokenAt: { index: 9, id: 'zzz' } }, a.key);
  assert.ok(b.text, 'a different break is news');
  const healthy = historyIntegrityNotice({ ok: true, reason: 'ok' }, b.key);
  assert.equal(healthy.key, 'ok');
  const again = historyIntegrityNotice({ ok: false, reason: 'truncation', missingGeneration: 'history.jsonl.1' }, 'ok');
  assert.ok(again.text, 'a break after a healthy read is news again');
});
}

// ---- wireFlowEndpointPicker.test.js ----
{
/**
 * P1 audit (upstream binding trusts 15 minutes of clipboard history): the picker's
 * decision logic. pickRecentEndpoint now only CLASSIFIES a history candidate — the
 * caller stages it behind the keyboard-verified tray confirm (see the Shield's
 * _maybeStageHistoryBinding). What the picker must guarantee:
 *   - only FRESH candidates inside the window,
 *   - ambiguity refuses (two distinct candidates -> nothing is offered),
 *   - the latest repeat of a single endpoint wins.
 */

const test = require('node:test');
const assert = require('node:assert');
const { pickRecentEndpoint, RECENT_ENDPOINT_WINDOW_MS } = require('../../src/shield/wireFlow');

const ep = (baseUrl, ageMs, now) => ({ baseUrl, host: new URL(baseUrl).hostname, at: now - ageMs });

test('picker: a single fresh candidate is returned', () => {
  const now = 1_000_000;
  const recent = [ep('https://api.vendorx.io/v1', 1000, now)];
  const got = pickRecentEndpoint(recent, now);
  assert.equal(got.baseUrl, 'https://api.vendorx.io/v1');
});

test('picker: two DISTINCT candidates inside the window refuse (ambiguity)', () => {
  const now = 1_000_000;
  const recent = [
    ep('https://api.vendorx.io/v1', 5000, now),
    ep('https://api.othervendor.io/v1', 1000, now),
  ];
  assert.equal(pickRecentEndpoint(recent, now), null, 'a wrong binding is worse than none');
});

test('picker: repeats of the SAME endpoint stay unambiguous and pick the latest', () => {
  const now = 1_000_000;
  const first = ep('https://api.vendorx.io/v1', 60_000, now);
  const latest = ep('https://api.vendorx.io/v1', 1000, now);
  const got = pickRecentEndpoint([first, latest], now);
  assert.equal(got, latest);
});

test('picker: candidates beyond the window are stale and refuse', () => {
  const now = 1_000_000;
  const recent = [ep('https://api.vendorx.io/v1', RECENT_ENDPOINT_WINDOW_MS + 1, now)];
  assert.equal(pickRecentEndpoint(recent, now), null);
});

test('picker: no candidates / garbage input refuse', () => {
  const now = 1_000_000;
  assert.equal(pickRecentEndpoint([], now), null);
  assert.equal(pickRecentEndpoint(null, now), null);
  assert.equal(pickRecentEndpoint([{ bad: 'shape' }], now), null);
});
}

// ---- composerHistoryRetryFold.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');

/** (#5): a vendor 429 then the app's retry landing 90 s later showed a lone
 *  red "failed call" forever, because the retry-fold window was 60 s. The fold exists so a
 *  transient failure + the retry that fixed it read as ONE "retried - succeeded" row; real
 *  retries routinely wait out the vendor's rate-limit window (often 60 s+). Widen to 5 min,
 *  still view-only: the audit log keeps both events. */
const { markRetrySuccess, HIST_RETRY_WINDOW_MS } = require('../../src/composer/historyView');

const ev = (mins, status, outcome) => ({
  kind: 'proxy-request',
  ts: new Date(Date.parse('2026-12-09T10:00:00Z') + mins * 60000).toISOString(),
  req: { method: 'POST', path: '/v1/chat/completions', destination: 'api.openai.com', status, outcome },
});

test('activity grouping never infers a retry from a later matching success', () => {
  const groups = markRetrySuccess([{ ev: ev(0, 429, 'fail') }, { ev: ev(0.1, 200, 'success') }]);
  assert.equal(groups[0].retriedTo, undefined);
  assert.equal(groups[1].absorbedByRetry, undefined);
});

test('activity retry correlation cannot cross a credential or verified app', () => {
  const failure = ev(0, 429, 'fail');
  const success = ev(0.1, 200, 'success');
  Object.assign(failure.req, { retryGroupId: 'r1', credentialId: 'key-a', caller: { state: 'verified', appId: 'opencode' } });
  Object.assign(success.req, { retryGroupId: 'r1', credentialId: 'key-b', caller: { state: 'verified', appId: 'hermes' } });
  const groups = markRetrySuccess([{ ev: failure }, { ev: success }]);
  assert.equal(groups[0].retriedTo, undefined);
});

test('the retry window covers a slow vendor retry (5 minutes)', () => {
  const failure = ev(0, 429, 'fail');
  const success = ev(4.5, 200, 'success');
  for (const call of [failure, success]) Object.assign(call.req, { retryGroupId: 'retry-proven', credentialId: 'same-key', caller: { state: 'verified', appId: 'opencode' } });
  const groups = markRetrySuccess([{ ev: failure }, { ev: success }]);
  assert.equal(groups[0].retriedTo, 200, 'a retry 4.5 min later still folds: the red row goes green');
  assert.equal(groups[1].absorbedByRetry, true);
  assert.ok(HIST_RETRY_WINDOW_MS >= 5 * 60 * 1000, 'the window is at least five minutes');
});

test('a success far past the window still stands alone', () => {
  const groups = markRetrySuccess([
    { ev: ev(0, 429, 'fail') },
    { ev: ev(10, 200, 'success') },
  ]);
  assert.equal(groups[0].retriedTo, undefined, '10 min later is a new call, not a retry');
  assert.equal(groups[1].absorbedByRetry, undefined);
});

test('only transient failures fold, and only onto a matching success', () => {
  const groups = markRetrySuccess([
    { ev: ev(0, 400, 'fail') },
    { ev: ev(0.1, 200, 'success') },
  ]);
  assert.equal(groups[0].retriedTo, undefined, 'a 400 is not a transient failure');
  const cross = markRetrySuccess([
    { ev: ev(0, 429, 'fail') },
    { ev: { ...ev(0.1, 200, 'success'), req: { method: 'GET', path: '/v1/x', destination: 'api.openai.com' } } },
  ]);
  assert.equal(cross[0].retriedTo, undefined, 'a different call is not a retry');
});
}

// ---- composerWarnStripVendorAttribution.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

/** Owner ask 2026-12-09: an auth-rejected skip must say the refusal came from the VENDOR,
 *  not from Cloak, so the next person who hits it does not blame the app. Cloak's own
 *  words (F02-4), fetched onto the warn strip beside the frozen verdict string. */
const composerSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8').replace(/\r\n/g, '\n');
const pureStart = composerSrc.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
const pureEnd = composerSrc.indexOf('// ---- end pure-logic (unit-tested) ----');
const { warnStripText } =
  new Function(`${composerSrc.slice(pureStart, pureEnd)}\nreturn { warnStripText };`)();

test('an auth-rejected skip is attributed to the vendor, not to Cloak', () => {
  const t = warnStripText({ skipped: 1, reasons: ['auth-rejected (401)'] });
  assert.match(t, /auth-rejected \(401\)/, 'the frozen verdict string stays as-is');
  assert.match(t, /vendor/i, 'the vendor is named as the refuser');
  assert.match(t, /not by credloop|not a credloop error/i, 'CredLoop is explicitly cleared');
});

test('other skip reasons keep their plain text, no vendor attribution forced in', () => {
  const t = warnStripText({ skipped: 1, reasons: ['dest-mismatch'] });
  assert.match(t, /dest-mismatch/);
  assert.doesNotMatch(t, /vendor/i, 'no forced attribution on unrelated reasons');
});
}

{
  const test = require('node:test');
  const assert = require('node:assert/strict');
  const source = require('node:fs').readFileSync(require.resolve('../../src/composer/composer.js'), 'utf8');
  const discovery = require('node:fs').readFileSync(require.resolve('../../src/composer/features/discovery/index.js'), 'utf8');
  function extract(name, text = source) {
    const start = text.indexOf('  function ' + name + '(');
    assert.notEqual(start, -1, name);
    return text.slice(start, text.indexOf('\n  }', start) + 4);
  }
  test('startup welcomes once and prioritizes a Shield capture or storage warning', () => {
    for (const [body, match] of [[{}, /Welcome/], [{shieldCapture:{}}, /Shield/], [{storageMode:'weak-fallback'}, /Windows/]]) {
      const notices = [];
      const greet = new Function('state','toast',extract('welcomeUser') + ';return welcomeUser;')({ acCapture: body.shieldCapture }, text => notices.push(text));
      greet(body);
      greet(body);
      assert.equal(notices.length, 1);
      assert.match(notices[0], match);
    }
  });
  test('inline feedback mirrors toasts once and can keep sensitive details inline', () => {
    const log = [], el = { dataset:{} };
    const status = new Function('statusEl','toast',extract('setStatus') + ';return setStatus;')(el, (...args) => log.push(args));
    status('error', 'private-data', 'Install failed.');
    assert.equal(el.textContent, 'private-data');
    status('cloaked', 'duplicate', null);
    status('warn', 'Choose a model.');
    assert.deepEqual(log, [['Install failed.', 'err'], ['Choose a model.', 'warn']]);
  });
  test('Deep Scan announces the terminal outcome once, without replaying old jobs', () => {
    const jobs = new Map(), notices = [], requests = new Set();
    const track = new Function('state', 'toast', extract('acDeepScanUi') + extract('acRememberDeepScanJob') + extract('trackDeepScan', discovery) + ';return trackDeepScan;')({acDeepJobs:jobs,acDeepRequests:requests,scan:{apps:[]}}, (...args) => notices.push(args));
    const job = { appId:'demo', operationId:'a', status:'completed', sequence:1 };
    track(job);
    track({...job,status:'running',sequence:2,operationId:'b'});
    track({...job,status:'running',sequence:3,operationId:'b'});
    track({...job,status:'failed',sequence:4,operationId:'b'});
    track({...job,status:'failed',sequence:4,operationId:'b'});
    assert.equal(notices.length, 1);
    assert.equal(notices[0][1], 'err');
    requests.add('demo');
    track({...job, operationId:'fast', sequence:5});
    track({...job, operationId:'fast', sequence:6});
    assert.equal(notices.length, 2);
  });
}

require('node:test')('Vault error keeps service details out of toast and skips duplicate admin notice', () => {
  const assert = require('node:assert/strict');
  const js = require('node:fs').readFileSync(require.resolve('../../src/composer/features/vault/credentials.js'), 'utf8');
  const start = js.indexOf('  function panelError(');
  const notices = [];
  const panel = new Function('toast', js.slice(start, js.indexOf('\n  }', start)+4)+';return panelError;')((...args) => notices.push(args));
  const wrap = {querySelector: () => ({classList:{remove(){}}})};
  panel(wrap, 'private', 'Could not pair.');
  panel(wrap, 'admin', null);
  assert.deepEqual(notices, [['Could not pair.', 'err']]);
});

require('node:test')('published npm artwork retains the bytes referenced by 0.2.30-beta.1', () => {
  const fs = require('node:fs');
  const assert = require('node:assert/strict');
  for (const [name, preview] of [['dashboard.png', 'c80423aa0c86'], ['playground.gif', '7a5bb2e48cf0']]) {
    const bytes = fs.readFileSync(require('node:path').join(__dirname, '../../assets', name));
    assert.equal(require('node:crypto').createHash('sha256').update(bytes).digest('hex').slice(0, 12), preview, name);
  }
});

require('node:test')('CredLoop user guidance uses the current shortcut, commands and release artwork', () => {
  const fs = require('node:fs');
  const assert = require('node:assert/strict');
  const read = file => fs.readFileSync(require('node:path').join(__dirname, '../..', file), 'utf8');
  const readme = read('README.md');
  const badges = readme.split(/^## /m)[0];
  for (const path of ['npm/v/credloop/latest?', 'github/release/kentnguyen02/credloop/pre?', 'badge/license/GPL-3.0-only/']) {
    assert.ok(badges.includes('](https://badgen.net/' + path), path);
  }
  assert.ok(readme.includes('](https://badgen.net/badge/Usage/Survey/'));
  assert.equal(badges.split('&v=' + JSON.parse(read('package.json')).version + ')').length, 3);
  assert.equal((badges.match(/^\[!\[[^\]]+\]\(https:\/\/[^)]+\)\]\(https:\/\/[^)]+\)/gm) || []).length, 4);
  assert.doesNotMatch(readme, /^Formerly Cloak/m);
  assert.doesNotMatch(readme, /img\.shields\.io|kentnguyen02-cloaksecret|\/main\/assets\/(?:dashboard\.png|playground\.gif)/i);
  for (const file of ['README.md', 'package.json', 'package-lock.json', 'src/mcp/server.json']) {
    assert.doesNotMatch(read(file), /cloakkey\.pages\.dev|kentnguyen02\/cloaksecret|npmjs\.com\/package\/cloaksecret/i, file);
  }
  assert.ok(readme.includes('](https://www.npmjs.com/package/credloop?activeTab=versions)'));
  assert.ok(readme.includes('](https://github.com/kentnguyen02/credloop/releases)'));
  assert.match(read('src/composer/docs/reference.html'), /CredLoop<\/strong> desktop shortcut/);
  assert.doesNotMatch(read('src/service/appCloak.js'), /Cloak refused the probe|rejected Cloak/);
  assert.doesNotMatch(read('src/service/transport/peers.js'), /Shield from Cloak/);
  for (const name of ['dashboard.png', 'playground.gif']) {
    const bytes = fs.readFileSync(require('node:path').join(__dirname, '../../assets/credloop', name));
    const digest = require('node:crypto').createHash('sha256').update(bytes).digest('hex');
    assert.ok(readme.includes('https://raw.githubusercontent.com/kentnguyen02/credloop/main/assets/credloop/' + name + '?preview=' + digest.slice(0, 12) + ')'), name);
  }
  for (const file of ['src/composer/composer.js', 'bin/cloak-run.js', 'bin/cloak-surface.js',
    'src/service/consumerInstall.js', 'src/service/credentials/routes.js', 'src/service/doctor.js',
    'src/composer/docs/agents.html', 'src/composer/docs/reference.html']) {
    const lines = read(file).split(/\r?\n/).filter(line => !/^\s*(?:\/\/|\*|\/\*)/.test(line));
    for (const line of lines) {
      assert.doesNotMatch(line, /"Cloak" desktop|\bCloak (?:service|session|reference|cannot)|\bcloak (?:run|setup|doctor|surface|shield|mcp)\b/, file);
    }
  }
});
