'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.join(__dirname, '../..');
const js = fs.readFileSync(path.join(root, 'src/composer/composer.js'), 'utf8');
const discovery = fs.readFileSync(path.join(root, 'src/composer/features/discovery/index.js'), 'utf8');
const switchboard = fs.readFileSync(path.join(root, 'src/composer/features/discovery/switchboard.js'), 'utf8');
const scanSrc = fs.readFileSync(path.join(root, 'src/composer/features/discovery/scan.js'), 'utf8');
const html = fs.readFileSync(path.join(root, 'src/composer/index.html'), 'utf8');

test('Discovery Scan app and Vault Rescan use the same scan action', () => {
  assert.match(html, /id="btn-scan-apps"/);
  assert.match(scanSrc, /\$\('btn-scan-apps'\)\.addEventListener\('click',\s*\(\)\s*=>\s*void rescanAll\(\)\)/);
  assert.match(scanSrc, /\$\('btn-refresh-stored'\)\.addEventListener\('click',\s*\(\)\s*=>\s*void rescanAll\(\)\)/);
});

test('a failed refresh keeps the last scan and labels it until a new result arrives', async () => {
  const start = scanSrc.indexOf('  async function loadMatrix(');
  const end = scanSrc.indexOf('  // Both manual buttons', start);
  const previous = { apps: [{ id: 'hermes' }], summary: { apps: 1 } };
  const state = { scan: previous, creds: [], acDeepJobs: new Map() };
  const health = {};
  const response = { ok: false, status: 503 };
  const load = new Function('state', 'health', 'response', `
    let iconRescanTries = 0;
    const api = async () => response, authHeaders = () => ({}), currentAppScan = scan => scan;
    const trackDeepScan = () => {}, saveScanCache = () => {}, localStorage = {};
    const $ = id => id === 'svc-health' ? health : { classList: { toggle() {} } };
    const scannedSuffix = () => '', sameScanContent = (a, b) => a === b;
    const markScanViewsDirty = () => {}, updateActionButtons = () => {};
    ${scanSrc.slice(start, end)}
    return loadMatrix;
  `)(state, health, response);

  await load({ creds: false, force: true });
  assert.equal(state.scan, previous);
  assert.match(health.textContent, /showing last successful scan/i);
  response.ok = true;
  response.body = { apps: [], summary: { apps: 0 } };
  await load({ creds: false, force: true });
  assert.equal(state.scan, response.body);
  assert.equal(state.scanError, null);
  assert.doesNotMatch(health.textContent, /last successful scan/i);
});

test('Technical details open state survives Discovery rebuild per app', () => {
  const start = switchboard.indexOf("const technical = document.createElement('details')");
  const end = switchboard.indexOf("const dock = document.createElement('div');", start);
  assert.ok(start >= 0 && end > start);
  const pure = js.slice(js.indexOf('// ---- pure-logic (unit-tested'), js.indexOf('// ---- end pure-logic'));
  const helperStart = discovery.indexOf('  function discoveryDetails(');
  const helperEnd = discovery.indexOf('  function refreshDeepScan(', helperStart);
  assert.ok(helperStart >= 0 && helperEnd > helperStart);
  const source = pure + '\n' + discovery.slice(helperStart, helperEnd) + switchboard.slice(start, end);
  const open = new Set(['first']);
  const listeners = {};
  const makeNode = () => ({ isConnected: true, append() {}, addEventListener(type, fn) { listeners[type] = fn; } });
  const { technical, providerDetails } = new Function('document', 'state', 'app', 'deck', `${source}\nreturn { technical, providerDetails };`)({ createElement: makeNode }, { acTechnicalOpen: open, acDeepJobs: new Map([['first', { service: { credentialBlock: 'integration-mismatch' } }]]) }, { id: 'first' }, { technicalDetails: 'details' });
  assert.match(providerDetails.textContent, /No provider matched the service integrations/);
  assert.equal(technical.open, true);
  technical.open = false;
  listeners.toggle();
  assert.equal(open.has('first'), false);
  technical.open = true;
  listeners.toggle();
  assert.equal(open.has('first'), true);
  assert.equal(open.has('second'), false);
  technical.isConnected = false;
  technical.open = false;
  listeners.toggle();
  assert.equal(open.has('first'), true, 'a detached details toggle preserves the saved state');
});

test('Deep Scan appears in the selected app deck and not on tiles', () => {
  const tile = switchboard.slice(switchboard.indexOf("const b = document.createElement('div');", switchboard.indexOf('const bed = document.querySelector')), switchboard.indexOf('bed.appendChild(b);', switchboard.indexOf('const bed = document.querySelector')));
  assert.doesNotMatch(tile, /ac-tile-scan|acToggleDeepScan\(/);
  assert.match(tile, /ac-trash/);
  assert.match(switchboard, /const actions = acDiscoveryActions\(app\);\s*if \(actions\) deckEl\.appendChild\(actions\);[\s\S]*?dock\.append\(technical\)/);
});
test('shared rescan disables all controls until settled and does not report success after a scan error', async () => {
  let finish;
  const nodes = Object.fromEntries(['btn-refresh-stored', 'btn-scan-apps'].map(id => [id, { disabled: false }]));
  const notices = [];
  const state = { scan: { summary: { apps: 3 } }, scanError: null };
  const scanReload = { requestNow: () => new Promise(resolve => { finish = resolve; }) };
  const start = scanSrc.indexOf('  async function rescanAll()');
  const end = scanSrc.indexOf("  $('btn-refresh-stored').addEventListener", start);
  assert.ok(start >= 0 && end > start);
  const rescanAll = new Function('$', 'state', 'scanReload', 'toast', scanSrc.slice(start, end) + '\nreturn rescanAll;')(
    id => nodes[id], state, scanReload, (...args) => notices.push(args));
  const pending = rescanAll();
  assert.equal(nodes['btn-refresh-stored'].disabled, true);
  assert.equal(nodes['btn-scan-apps'].disabled, true);
  state.scanError = 'scan failed';
  finish();
  await pending;
  assert.equal(nodes['btn-refresh-stored'].disabled, false);
  assert.equal(nodes['btn-scan-apps'].disabled, false);
  assert.deepEqual(notices.map(([, kind]) => kind), ['err']);
  assert.equal(notices.some(([, kind]) => kind === 'ok'), false);
});

test('selected app Deep Scan invokes and cancels for that app, and explains unavailable scans', () => {
  const start = discovery.indexOf('  function acDiscoveryActions(');
  const end = discovery.indexOf('\n  }', start) + 4;
  assert.ok(start >= 0 && end > start);
  const state = { acDeepJobs: new Map(), acDeepRequests: new Set(), acDiscoveryErrors: new Map() };
  const calls = [];
  const node = () => ({ children: [], append(...items) { this.children.push(...items); }, setAttribute(name, value) { this[name] = value; } });
  const actions = new Function('state', 'document', 'acDeepScanUi', 'mkBtn', 'acToggleDeepScan', 'acOpenAddPopup', discovery.slice(start, end) + '\nreturn acDiscoveryActions;')(
    state, { createElement: node }, job => ({ running: !!job?.running, text: '' }),
    (label, cls, click, title) => ({ textContent: label, click, title, setAttribute(name, value) { this[name] = value; } }), (...args) => calls.push(args), () => {});
  const app = { id: 'first', name: 'Example', deepScanAvailable: true };
  let container = actions(app);
  assert.equal(container.className, 'deck-discovery-actions');
  let button = container.children.find(child => child.id === 'ac-deep-scan');
  assert.equal(button.textContent, 'Deep Scan');
  assert.equal(button['aria-label'], 'Deep Scan Example');
  assert.equal(button['aria-describedby'], 'ac-deep-status');
  assert.equal(!!button.disabled, false);
  button.click();
  assert.deepEqual(calls.pop(), ['first', false]);
  state.acDeepJobs.set(app.id, { running: true });
  app.deepScanAvailable = false;
  button = actions(app).children.find(child => child.id === 'ac-deep-scan');
  assert.equal(button.textContent, 'Cancel');
  assert.equal(button['aria-label'], 'Cancel Deep Scan for Example');
  assert.equal(button['aria-describedby'], 'ac-deep-status');
  button.click();
  assert.deepEqual(calls.pop(), ['first', true]);
  state.acDeepRequests.add(app.id);
  assert.equal(actions(app).children.find(child => child.id === 'ac-deep-scan').disabled, true);
  state.acDeepRequests.clear();
  state.acDeepJobs.clear();
  container = actions(app);
  button = container.children.find(child => child.id === 'ac-deep-scan');
  assert.equal(button.textContent, 'Deep Scan');
  assert.equal(button.disabled, true);
  const explanation = result => result.children.find(child => child.id === 'ac-deep-status')?.textContent || '';
  assert.match(explanation(container), /no additional files to scan in approved locations/i);
  const approval = actions({ ...app, needsApproval: true });
  assert.match(explanation(approval), /review the config folder before scanning/i);
  const account = actions({ ...app, accountOnly: true });
  assert.match(explanation(account), /this app uses account sign-in only/i);
});

test('loading the matrix leaves diagnostics visible', () => {
  const start = scanSrc.indexOf('  async function loadMatrix(');
  const end = scanSrc.indexOf('\n  }', start) + 4;
  assert.ok(start >= 0 && end > start);
  assert.doesNotMatch(scanSrc.slice(start, end), /diag-card/);
});

test('app tile opens information without changing Cloak Keys selection', () => {
  const start = switchboard.indexOf('        const activate = () => {', switchboard.indexOf('const bed = document.querySelector'));
  const end = switchboard.indexOf('\n        };', start);
  assert.ok(start >= 0 && end > start);
  const state = { acSelected: new Set(['other']), acOpenApp: null };
  const activate = new Function('state', 'k', 'renderAppConnect', '$', 'setOverview', 'document', switchboard.slice(start, end + 10) + '\nreturn activate;')(
    state, { id: 'first', selectable: true, focusable: true }, () => {}, () => ({ inert: false }), () => {}, { querySelector: () => null });
  activate();
  assert.equal(state.acOpenApp, 'first');
  assert.deepEqual([...state.acSelected], ['other']);
  activate();
  assert.deepEqual([...state.acSelected], ['other']);
  assert.match(switchboard, /Use in Cloak Keys/);
});

test('changing either Discovery filter preserves the other selection', () => {
  assert.match(switchboard, /filterDiscovery\(state\.acStatus,\s*e\.target\.value\)/);
  assert.match(switchboard, /filterDiscovery\(id,\s*state\.acTierFilter\)/);
});
