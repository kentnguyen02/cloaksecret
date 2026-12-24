'use strict';
const TEST_SECRETS = require('../fixtures/secrets');

// one file per subject (fewer test files, same tests).
// merged, in order, from: agentDiscovery.test.js, agentDiscoveryScan.test.js, scanAutoAdd.test.js, scanCache.test.js, scanCoverage.test.js, scanWakeAction.test.js, scanWatch.test.js, scanAuditFixes.test.js, discoveryToggleState.test.js

// ---- agentDiscovery.test.js ----
{
// The capability rule: scoreCandidate is the one emission
// function and the folder name never decides. A row exists exactly when the app can
// take an api key + base url — pairProven (contents prove it) or insertable (the family
// proves it). There are no informational rows and no confidence tier below 'high':
// anything the cloak cannot connect is simply not listed.
const test = require('node:test');
const assert = require('node:assert');
const { scoreCandidate } = require('../../src/cloak-core/agentDiscovery');

const DIR = '/x/.mystery-agent';

test('no proof: no row — not "found but unwritable", not "low confidence"', () => {
  assert.equal(scoreCandidate(DIR, {}), null);
  assert.equal(scoreCandidate(DIR, { catalog: false, pairProven: false, insertable: false }), null);
  assert.equal(scoreCandidate(DIR, { catalog: 'trusted', pairProven: false, insertable: false }), null);
  assert.equal(scoreCandidate(DIR, { catalog: 'provisional', pairProven: false, insertable: false }), null);
});

test('pairProven alone lists an unknown dir at confidence high', () => {
  const row = scoreCandidate(DIR, { catalog: false, pairProven: true, insertable: false });
  assert.deepEqual(row, {
    evidence: { catalog: false, pairProven: true, insertable: false, slotProven: false, accountToken: false, configMissing: false },
    confidence: 'high',
    state: 'actionable',
  });
});

test('a family row is FOUND even when the cloak cannot write it yet (detected, never tickable)', () => {
  const fresh = scoreCandidate(DIR, { catalog: 'trusted', installed: true, configMissing: true, pairProven: false, insertable: false });
  assert.equal(fresh.state, 'detected');
  assert.equal(fresh.evidence.configMissing, true, 'the chip says: not configured yet');
  const locked = scoreCandidate(DIR, { catalog: 'trusted', installed: true, configMissing: false, pairProven: false, insertable: false });
  assert.equal(locked.state, 'detected');
  assert.equal(locked.evidence.configMissing, false, 'config present but unwritable: format-not-supported chip');
});

test('insertable alone lists a fresh family install at confidence 100', () => {
  const row = scoreCandidate(DIR, { catalog: 'trusted', pairProven: false, insertable: true });
  assert.equal(row.state, 'actionable');
  assert.equal(row.confidence, 100);
});

test('catalog provenance raises confidence, never decides existence', () => {
  const both = scoreCandidate(DIR, { catalog: 'provisional', pairProven: true, insertable: true });
  assert.equal(both.confidence, 100);
  assert.equal(both.state, 'actionable');
  const ext = scoreCandidate(DIR, { catalog: false, pairProven: true, insertable: true });
  assert.equal(ext.confidence, 'high', 'evidence decides; provenance only colors confidence');
});
}

// ---- agentDiscoveryScan.test.js ----
{
// Gate 1 scan integration: fixture root in, scan rows out. Owner rule (2026-11-27): the
// scan lists the apps that take an API key + base URL and nothing else — pairProven
// (contents prove it) or insertable (the family proves it). No informational rows:
// non-AI dirs, SaaS-only configs, unreadable configs and non-insertable families are
// simply absent. Install then delete shows up then drops on rescan.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanApps } = require('../../src/cloak-core/appInventory');

const EMPTY_VIEW = { referenceToRecord: new Map(), valuesToReference: new Map() };

function tmpRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'discovery-scan-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function scan(root, approvedDir) {
  const extraEntries = approvedDir ? [{ id: 'ext-' + approvedDir.slice(1), dir: path.join(root, approvedDir),
    name: approvedDir, provenance: 'owner', pickable: true, multiProvider: true, write: 'unsupported' }] : [];
  return scanApps(EMPTY_VIEW, { roots: [root], keyIdSecret: Buffer.alloc(32, 1), extraEntries });
}

test('LLM inventory excludes extension slots and keeps custom providers', t => {
  const root = tmpRoot(t);
  const dir = path.join(root, 'AppData/Local/hermes');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, '.env'), 'MESHY_API_KEY=sk-fixture1234567890abcdefghijk\nRIVER_API_KEY=sk-fixture1234567890abcdefghijk\n');
  fs.writeFileSync(path.join(dir, 'config.yaml'), 'providers:\n  river:\n    base_url: https://river.invalid/v1\n    key_env: RIVER_API_KEY\n');
  assert.deepEqual(scan(root).apps.find(a => a.id === 'hermes').configs.flatMap(c => c.keys.map(k => k.context)), ['RIVER_API_KEY']);
});

test('service scan joins routes by integration and keeps legacy writes blocked', t => {
  const root = tmpRoot(t);
  const dir = path.join(root, '.local/state/opencode');
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, 'service.json');
  fs.writeFileSync(file, '{}');
  const route = { provider: 'demo', integration: 'demo', model: 'sample',
    protocol: 'openai', baseUrl: 'https://one.example/v1', apiMode: 'responses' };
  const view = { providers: 2, credentials: 'verified', slots: [
    { id: 'first', integration: 'demo', routes: [route] },
    { id: 'other', integration: 'other', routes: [route] },
  ] };
  const result = scanApps(EMPTY_VIEW, { roots: [root], keyIdSecret: Buffer.alloc(32, 1),
    discoveryFor: (app, item) => app === 'opencode' && item.file === file ? view : null });
  const app = result.apps.find(a => a.id === 'opencode');
  assert.equal(app.resolvedServiceKeys, 1);
  assert.deepEqual(app.serviceKeys.map(k => [k.integration, k.routeCount]), [['demo', 1], ['other', 0]]);
  assert.ok(app.serviceKeys.every(k => k.readOnly && !k.reference && !k.file));
  assert.equal(app.pickable, false);
  assert.equal(result.scanSources.get(app.id).discovery.slots[0].routes[0].apiMode, 'responses');
  assert.doesNotMatch(JSON.stringify(app), /one.example|first/);
});

test('service registration alone offers a read-only Deep Scan without exposing registration', t => {
  const root = tmpRoot(t);
  const dir = path.join(root, '.local/state/opencode');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'service.json'), '{"password":"private-fixture"}');
  const app = scan(root).apps.find(a => a.id === 'opencode');
  assert.equal(app?.serviceDiscovery, true);
  assert.equal(app.deepScanAvailable, true);
  assert.equal(app.pickable, false);
  assert.doesNotMatch(JSON.stringify(app), /private-fixture/);
});

test('scan: a nested family home is found (Kiro Crew keeps its config inside .kiro)', (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, '.kiro', 'crew'), { recursive: true });
  fs.writeFileSync(
    path.join(root, '.kiro', 'crew', 'config.json'),
    JSON.stringify({ decisions: { provider: { endpoint: 'https://api.typesafe.ai/v1/systemone', api_key: 'secret://TYPE1', model: 'jev-latest', timeout_ms: 1000 } } }) + '\n',
  );

  const row = scan(root).apps.find(a => a.id === 'kiro-crew');
  assert.ok(row, 'kiro-crew is in the scan output via its nested home');
  assert.equal(row.name, 'Kiro Crew');
  assert.deepEqual(row.bins, ['KiroCrew'], 'the row carries its bins for the icon exe source');
  assert.equal(row.evidence.insertable, true, 'the declared nested config is writable json');
  assert.equal(row.state, 'actionable');
});

test('scan: a fresh family install is listed by insertable proof (json settings, no keys yet)', (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, '.gemini'), { recursive: true });
  fs.writeFileSync(path.join(root, '.gemini', 'settings.json'), '{"theme":"dark"}\n');

  const row = scan(root).apps.find(a => a.id === 'gemini');
  assert.ok(row, 'gemini is in the scan output');
  assert.ok(row.icon && row.icon.startsWith('<svg'), 'the brand mark is an embedded SVG');
  assert.deepEqual(row.evidence, { catalog: 'trusted', pairProven: false, insertable: true, slotProven: false, accountToken: false, configMissing: false },
    'the family knows the settings.json takes custom providers');
  assert.equal(row.confidence, 100);
  assert.equal(row.state, 'actionable', 'a fresh install is ready to cloak');
});

test('scan: an MCP-registry config is not a provider config (cursor is FOUND, never cloakable)', (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, '.cursor', 'rules'), { recursive: true });
  fs.writeFileSync(path.join(root, '.cursor', 'mcp.json'), '{"mcpServers":{"docs":{"command":"node"}}}\n');

  const row = scan(root).apps.find(a => a.id === 'cursor');
  assert.ok(row, 'the family knows cursor takes custom providers: FOUND');
  assert.equal(row.state, 'no-slot', 'mcp.json is not an api key input: found, not cloakable (uncloak)');
  assert.deepEqual(row.evidence, { catalog: 'trusted', pairProven: false, insertable: false, slotProven: false, accountToken: false, configMissing: false });
});

test('scan: a signal-free dot-dir emits nothing, even with config-shaped files', (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, '.random-tool'), { recursive: true });
  fs.writeFileSync(path.join(root, '.random-tool', 'notes.txt'), 'nothing AI here');
  fs.mkdirSync(path.join(root, '.plain-settings'), { recursive: true });
  fs.writeFileSync(path.join(root, '.plain-settings', 'settings.json'), '{"theme":"dark"}');

  const apps = scan(root).apps;
  assert.deepEqual(apps, [], 'a name alone never creates a row');
});

test('scan: a skip-dir is never an agent no matter what markers it hides', (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, '.cache', 'skills'), { recursive: true });
  fs.writeFileSync(path.join(root, '.cache', 'mcp.json'), '{"mcpServers":{"x":{"command":"node"}}}\n');

  assert.deepEqual(scan(root).apps, [], '.cache is walker-invisible');
});

test('scan: a stripe-keyed non-AI dir is never a row (a SaaS config is not an AI app)', (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, '.api-notes'), { recursive: true });
  fs.writeFileSync(path.join(root, '.api-notes', 'config.json'),
    '{"api_key":"sk_live_51H8xYabcdefghijklmnop","endpoint":"https://api.stripe.com/v1"}\n');

  assert.deepEqual(scan(root).apps, [], 'a generic SaaS pair matches no proof arm');
});

test('scan: a new agent holding an ai key + base url pair is listed at high confidence', (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, '.mystery-agent'), { recursive: true });
  fs.writeFileSync(path.join(root, '.mystery-agent', 'agent.json'),
    '{"api_key":"sk-openai-test-key-0123456789abcd","base_url":"https://api.openai.com/v1"}\n');
  fs.writeFileSync(path.join(root, '.mystery-agent', 'AGENTS.md'), '# run the tasks\n');

  const row = scan(root, '.mystery-agent').apps.find(a => a.id === 'ext-mystery-agent');
  assert.ok(row, 'the swept dir is listed');
  assert.equal(row.confidence, 'high');
  assert.equal(row.state, 'actionable');
  assert.deepEqual(row.evidence, { catalog: false, pairProven: true, insertable: false, slotProven: false, accountToken: false, configMissing: false },
    'the extractor pair joins key and destination — contents prove the app takes both');
  assert.equal(row.icon, null, 'unknown dirs carry no icon — the composer renders the neutral generic tile (no letters, Path A)');
});

test('scan: a vendor-shaped key proves the pair even behind a private base URL', (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, '.corp-agent'), { recursive: true });
  fs.writeFileSync(path.join(root, '.corp-agent', 'config.json'),
    '{"api_key":"sk-ant-api03-abcdef0123456789","base_url":"https://llm-gateway.corp.internal/v1"}\n');

  const row = scan(root, '.corp-agent').apps.find(a => a.id === 'ext-corp-agent');
  assert.ok(row, 'an sk-ant key is an AI-provider key wherever the gateway lives');
  assert.equal(row.evidence.pairProven, true);
});

test('scan: install then delete shows up then drops', (t) => {
  const root = tmpRoot(t);
  assert.equal(scan(root).apps.some(a => a.id === 'opencode'), false, 'nothing before install');

  const dir = path.join(root, '.config', 'opencode');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'opencode.json'), '{}\n');
  assert.ok(scan(root).apps.some(a => a.id === 'opencode'), 'install shows up on the next rescan');

  fs.rmSync(dir, { recursive: true, force: true });
  assert.equal(scan(root).apps.some(a => a.id === 'opencode'), false, 'delete drops it on the next rescan');
});

test('scan: a catalog app keeps its existing fields and gains the discovery fields', (t) => {
  const root = tmpRoot(t);
  const dir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, '.env'), 'HERMES_CUSTOM_RIVER_AI_API_KEY=' + TEST_SECRETS.SYNTH_OPENAI + '\nHERMES_CUSTOM_RIVER_AI_BASE_URL=https://api.riverai.com/v1\n');
  fs.writeFileSync(path.join(dir, 'config.yaml'), 'providers:\n  river-ai:\n    base_url: https://api.riverai.com/v1\n    key_env: HERMES_CUSTOM_RIVER_AI_API_KEY\n');

  const row = scan(root).apps.find(a => a.id === 'hermes');
  assert.equal(row.name, 'Hermes');
  assert.equal(row.multiProvider, true);
  assert.equal(row.resolvable, true);
  assert.equal(row.configs.length, 2);
  assert.equal(row.configs[0].rel, 'AppData/Local/hermes/.env');
  const key = row.configs.flatMap(c => c.keys).find(k => k.context === 'HERMES_CUSTOM_RIVER_AI_API_KEY');
  assert.equal(key.status, 'raw');
  assert.equal(key.provider, 'riverai');
  assert.equal(row.evidence.catalog, 'trusted');
  assert.equal(row.confidence, 100);
  assert.equal(row.state, 'actionable');
  assert.equal(row.pickable, true);
});

test('scan: the hermes env+yaml split still proves the app takes key + base url', (t) => {
  const root = tmpRoot(t);
  const dir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, '.env'), 'HERMES_CUSTOM_RIVER_AI_API_KEY=' + TEST_SECRETS.SYNTH_OPENAI + '\n');
  fs.writeFileSync(path.join(dir, 'config.yaml'), 'providers:\n  river-ai:\n    base_url: https://api.riverai.com/v1\n    key_env: HERMES_CUSTOM_RIVER_AI_API_KEY\n');

  const row = scan(root).apps.find(a => a.id === 'hermes');
  assert.equal(row.state, 'actionable', 'key in .env and destination in config.yaml is the shape the cloak writes');
  assert.equal(row.evidence.pairProven, true, 'the binding split is structural proof');
});

test('scan: CRLF config files still count their env keys', (t) => {
  const root = tmpRoot(t);
  const dir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(dir, { recursive: true });
  // Real Windows files end every line with \r\n; the pair regexes must not lose the keys.
  // The binding carries key_env (the real hermes shape): without it the destination is
  // not a binding at all and the key would stay unroutable.
  fs.writeFileSync(path.join(dir, '.env'), 'HERMES_CUSTOM_RIVER_AI_API_KEY=' + TEST_SECRETS.SYNTH_OPENAI + '\r\n');
  fs.writeFileSync(path.join(dir, 'config.yaml'), 'providers:\r\n  river-ai:\r\n    base_url: https://api.riverai.com/v1\r\n    key_env: HERMES_CUSTOM_RIVER_AI_API_KEY\r\n');

  const row = scan(root).apps.find(a => a.id === 'hermes');
  const key = row.configs.flatMap(c => c.keys).find(k => k.context === 'HERMES_CUSTOM_RIVER_AI_API_KEY');
  assert.ok(key, 'the CRLF env key is extracted, not lost to the trailing \\r');
  assert.equal(row.evidence.pairProven, true, 'CRLF key and CRLF destination still pair');
  assert.equal(row.state, 'actionable');
});

test('scan: kilo — unparseable JSONC lists nothing; a parseable pair is cloakable proof', (t) => {
  const root = tmpRoot(t);
  const dir = path.join(root, '.config', 'kilo');
  fs.mkdirSync(dir, { recursive: true });
  // Real kilo configs are JSONC (comments): the readers parse nothing, so nothing is
  // claimed — but the family row is still FOUND (kilo is an AI app that takes keys).
  fs.writeFileSync(path.join(dir, 'kilo.jsonc'),
    '// kilo settings\n{"api_key":"sk-openai-test-key-0123456789abcd","base_url":"https://api.openai.com/v1"}\n');
  const found = scan(root).apps.find(a => a.id === 'kilo');
  assert.ok(found, 'found-but-unreadable is still found');
  assert.equal(found.state, 'blocked', 'not writable — never tickable (uncloak: config not learned)');

  // A PARSEABLE key + LLM-vendor pair is proof by contents whatever the catalog says
  // about inserts: the rewrite leg cloaks proven pairs (the scan's joins are the
  // write's joins), so listing it promises nothing that fails.
  fs.writeFileSync(path.join(dir, 'kilo.jsonc'),
    '{"api_key":"sk-openai-test-key-0123456789abcd","base_url":"https://api.openai.com/v1"}\n');
  const row = scan(root).apps.find(a => a.id === 'kilo');
  assert.ok(row, 'contents prove the app takes an api key + base url');
  assert.equal(row.state, 'actionable');
  assert.equal(row.evidence.pairProven, true);
  assert.equal(row.evidence.insertable, false,
    "write:'unsupported' blocks the insert claim, not the pair proof");
});

test('scan: flat yaml is not proof — aider is FOUND but never cloakable until its format is learned', (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, '.aider'), { recursive: true });
  fs.writeFileSync(path.join(root, '.aider.conf.yml'),
    'api-key: sk-openai-test-key-0123456789abcd\napi-base: https://api.openai.com/v1\n');

  const row = scan(root).apps.find(a => a.id === 'aider');
  assert.ok(row, 'the family knows aider takes keys — it is found');
  assert.equal(row.state, 'blocked', 'flat yaml is invisible to the readers that would complete the write (uncloak: config not learned)');
});

test('scan: an env key and an UNRELATED yaml binding never form a proof', (t) => {
  const root = tmpRoot(t);
  const dir = path.join(root, '.join-mismatch');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, '.env'), 'FOO_API_KEY=sk-openai-test-key-0123456789abcd\n');
  fs.writeFileSync(path.join(dir, 'config.yaml'),
    'providers:\n  other:\n    base_url: https://api.openai.com/v1\n    key_env: BAR_API_KEY\n');
  fs.writeFileSync(path.join(dir, 'mcp.json'), '{"mcpServers":{"docs":{"command":"node"}}}\n');
  fs.writeFileSync(path.join(dir, 'AGENTS.md'), '# run the tasks\n');

  assert.deepEqual(scan(root).apps, [],
    'the binding names another env var: no pair, and mcp/shape markers no longer list');
});

test('scan: an unparseable config on a LISTED row surfaces parse-failed, never silent zero keys', (t) => {
  const root = tmpRoot(t);
  const dir = path.join(root, '.mystery-agent');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'agent.json'),
    '{"api_key":"sk-openai-test-key-0123456789abcd","base_url":"https://api.openai.com/v1"}\n');
  fs.writeFileSync(path.join(dir, 'extra.json'), '// broken\n{"api_key":\n');

  const row = scan(root, '.mystery-agent').apps.find(a => a.id === 'ext-mystery-agent');
  assert.ok(row, 'the proven pair still lists the row');
  const cfg = row.configs.find(c => c.path.endsWith('extra.json'));
  assert.equal(cfg.error, 'parse-failed', 'a malformed config surfaces an error, never a silent zero keys');
  assert.deepEqual(cfg.keys, [], 'its keys are not guessed');
});

test('scan: a fresh family install with NO config file is actionable — the send creates the config', (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, '.gemini'), { recursive: true }); // installed, never opened
  fs.writeFileSync(path.join(root, '.gemini', 'gemini.cmd'), '');
  const row = scan(root).apps.find(a => a.id === 'gemini');
  assert.ok(row, 'the family knows gemini takes custom providers: found');
  assert.equal(row.state, 'actionable', 'create-if-absent makes a config-less install cloakable');
  assert.equal(row.evidence.configMissing, true);
  assert.equal(row.evidence.insertable, true);
});
}

// ---- scanAutoAdd.test.js ----
{
// Owner goal 2026-12-02: the scan AUTO-ADDS a newly found AI app to the App Connect
// switchboard and to the Vault table — no catalog row and no manual 'add app' step —
// and it never claims it can connect an app that only has a sign-in (account) token.
//
// Two gaps this pins:
// 1. an AI app whose key SLOT is still empty (fresh install, key added later in the app)
//    was invisible: no pair, no catalog family -> no row at all.
// 2. an app whose only credential on disk is an OAuth/account token was reported
//    ACTIONABLE (insertable, from its missing config) — a write that cannot connect it.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanApps } = require('../../src/cloak-core/appInventory');

const VAULT = { referenceToRecord: new Map(), valuesToReference: new Map(), upstreamByReference: new Map() };

// The App Connect switchboard model is extracted exactly as switchboard.test.js does it:
// the pure block stays DOM-free, so the same rows the deck draws are the rows asserted here.
const composerSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
const pureStart = composerSrc.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
const pureEnd = composerSrc.indexOf('// ---- end pure-logic (unit-tested) ----');
assert.ok(pureStart !== -1 && pureEnd > pureStart, 'the pure-logic block exists in composer.js');
const { switchboardModel } = new Function(composerSrc.slice(pureStart, pureEnd) + '\nreturn { switchboardModel };')();
const OPTS = { picked: new Set(), focusedId: null, tierFilter: 'all' };

function root(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'auto-add-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function write(rootDir, files) {
  for (const [rel, content] of Object.entries(files)) {
    const p = path.join(rootDir, ...rel.split('/'));
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
  }
}

function scan(rootDir, approved = false) {
  const extraEntries = approved ? [{ id: 'ext-acmecode', name: 'acmecode', dir: path.join(rootDir, '.acmecode'),
    provenance: 'owner', pickable: true, multiProvider: true, write: 'unsupported' }] : [];
  return scanApps(VAULT, { roots: [rootDir], keyIdSecret: Buffer.alloc(32, 1), extraEntries });
}

// A fresh install of an app Cloak has never heard of: the config already declares the
// provider and its endpoint, the key slot is still empty (the owner adds it in the app).
const EMPTY_SLOT_APP = {
  '.acmecode/settings.json': JSON.stringify({ provider: { apiKey: '', baseUrl: 'https://api.anthropic.com/v1' } }),
};

test('auto-add: an unknown AI app with an EMPTY key slot reaches App Connect and the Vault', (t) => {
  const dir = root(t);
  write(dir, EMPTY_SLOT_APP);
  const out = scan(dir, true);
  const row = out.apps.find(a => a.id === 'ext-acmecode');
  assert.ok(row, 'the app is listed without a catalog row and without a key');
  assert.equal(row.evidence.slotProven, true, 'a key slot + a curated vendor host is proof the app takes a key');
  assert.equal(row.evidence.pairProven, false, 'no key exists yet: nothing is paired');
  assert.equal(row.state, 'no-key', 'FOUND, honest about why it is not tickable');
  assert.equal(row.configEditable, false, 'an empty slot has no write shape yet');
  assert.match(row.tierReason, /key slot is empty/, 'the reason names the real cause');

  // The App Connect switchboard: the row is a keycap (not the '__add__' tile), with a
  // chip that says why it cannot be ticked.
  const m = switchboardModel(out.apps, OPTS);
  const cap = m.keycaps.find(k => k.id === 'ext-acmecode');
  assert.ok(cap, 'the new app occupies a keycap on the switchboard');
  assert.equal(cap.selectable, false, 'nothing to cloak yet: never tickable');
  assert.deepEqual(cap.chips.map(c => c.label), ['Empty key slot'], 'the chip states the real condition');
  assert.equal(cap.working, '0/0', 'no key is active yet, nothing to count');

  // The Vault table renders every app row, including this one; app.configs[].keys only
  // controls key rows. An empty slot contributes no key row, and the same app gains one
  // the moment a key appears (next test).
  const keys = row.configs.flatMap(c => c.keys || []);
  assert.equal(keys.length, 0, 'no key, no key row — the app row still stays honest');
});

test('auto-add: the key written later into that app shows up in the Vault table on rescan', (t) => {
  const dir = root(t);
  write(dir, EMPTY_SLOT_APP);
  write(dir, {
    '.acmecode/settings.json': JSON.stringify({ provider: { apiKey: 'sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789', baseUrl: 'https://api.anthropic.com/v1' } }),
  });
  const out = scan(dir, true);
  const row = out.apps.find(a => a.id === 'ext-acmecode');
  assert.ok(row, 'the same app row is found again');
  assert.equal(row.state, 'actionable', 'a real key makes it ready to cloak');
  const keys = row.configs.flatMap(c => c.keys || []);
  assert.equal(keys.length, 1, 'the Vault table receives the key row');
  assert.equal(keys[0].status, 'raw');
  assert.equal(keys[0].provider, 'anthropic', 'the vendor chip derives from the endpoint');
});

test('auto-add: a SaaS pair is NOT an AI app (no false positive)', (t) => {
  const dir = root(t);
  write(dir, { '.acmecode/settings.json': JSON.stringify({ provider: { apiKey: '', baseUrl: 'https://api.stripe.com/v1' } }) });
  assert.equal(scan(dir).apps.length, 0, 'a non-vendor destination never becomes a row');
});

test('account token: a sign-in-only app is FOUND but never actionable (Claude Code shape)', (t) => {
  const dir = root(t);
  write(dir, {
    '.claude/.credentials.json': JSON.stringify({ claudeAiOauth: { accessToken: 'sk-ant-oat01-abcdefghijklmnopqrstuvwxyz0123456789', refreshToken: 'r', expiresAt: 1767225600000 } }),
  });
  const out = scan(dir);
  const row = out.apps.find(a => a.id === 'claude-code');
  assert.ok(row, 'the installed app is still FOUND');
  assert.equal(row.evidence.accountToken, true, 'the account token store is named as the evidence');
  assert.equal(row.evidence.insertable, false, 'a missing config is not an insert shape when the app signs in');
  assert.equal(row.configEditable, false);
  assert.equal(row.state, 'no-slot', 'never tickable');
  assert.match(row.tierReason, /account token/, 'the reason names the hard wall');
  const cap = switchboardModel(out.apps, OPTS).keycaps.find(k => k.id === 'claude-code');
  assert.equal(cap.selectable, false);
});

test('account token: an auth.json that holds a REAL key is not walled off (Codex shape)', (t) => {
  const dir = root(t);
  write(dir, { '.codex/auth.json': JSON.stringify({ OPENAI_API_KEY: 'sk-proj-abcdefghijklmnopqrstuvwxyz0123456789' }) });
  const row = scan(dir).apps.find(a => a.id === 'codex');
  assert.ok(row);
  assert.notEqual(row.evidence.accountToken, true, 'an API key on disk is not an account token');
  assert.equal(row.evidence.insertable, true, 'the app keeps its insert shape');
  assert.equal(row.state, 'actionable');
});

test('account token: a paired config still wins over the token store (Codex with config.toml)', (t) => {
  const dir = root(t);
  write(dir, {
    '.codex/auth.json': JSON.stringify({ tokens: { access_token: 'eyJhbGciOiJSUzI1NiJ9.x.y', id_token: 'z' }, last_refresh: '2026-12-01T00:00:00Z' }),
    '.codex/config.toml': '[providers.custom]\nbase_url = "https://api.openai.com/v1"\napi_key = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"\n',
  });
  const row = scan(dir).apps.find(a => a.id === 'codex');
  assert.ok(row);
  assert.equal(row.evidence.pairProven, true, 'a proven pair outranks the token heuristic');
  assert.equal(row.state, 'actionable');
  assert.equal(row.configs.flatMap(c => c.keys || []).length, 1);
});
}

// ---- scanCache.test.js ----
{
// P3b server scan cache ("do it" — the 3-way diagnosis's cure for the
// loadMatrix storm: /admin/apps/scan ran a 1.1-1.7s sync fs walk per request on a
// single-threaded service and every tab click queued behind it).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const { makeScanCache } = require('../../src/service/scanCache');

test('scan cache: serves a fresh result, expires on TTL, force bypasses, invalidate drops', () => {
  let t = 1000;
  const cache = makeScanCache({ ttlMs: 10000, now: () => t });
  let walks = 0;
  const walk = () => { walks += 1; return { generatedAt: new Date(t).toISOString(), walk: walks }; };

  // first call: miss, walks once
  let r = cache.get('owner', false, walk);
  assert.equal(r.hit, false, 'first read is a miss');
  assert.equal(walks, 1, 'the fs walk runs on a miss');
  // immediately again: hit, no second walk (this is the storm killer)
  r = cache.get('owner', false, walk);
  assert.equal(r.hit, true, 'second read within TTL is a hit');
  assert.equal(walks, 1, 'no fs walk on a hit');
  // other key space (all-profiles sweep) is cached separately
  cache.get('all', false, walk);
  assert.equal(walks, 2, 'the all-profiles sweep has its own slot');

  // TTL expiry: after the window the walk runs again
  t += 10001;
  r = cache.get('owner', false, walk);
  assert.equal(r.hit, false, 'expired: miss again');
  assert.equal(walks, 3, 'expired: the walk runs');

  // force (the owner's Rescan): always a fresh walk, and it resets the slot
  t += 100;
  r = cache.get('owner', true, walk);
  assert.equal(r.hit, false, 'force is never a hit — the Rescan is always truth');
  assert.equal(walks, 4, 'force walks');
  r = cache.get('owner', false, walk);
  assert.equal(r.hit, true, 'force re-seeded the slot');

  // mutation invalidation: a write drops the slot so the next read reflects it
  cache.invalidate();
  r = cache.get('owner', false, walk);
  assert.equal(r.hit, false, 'invalidated: miss');
  assert.equal(walks, 5, 'invalidated: the walk runs');
});

test('scan cache: wired into /admin/apps/scan, and the Rescan sends force=1 (contract)', () => {
  const scanning = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'service', 'discovery', 'scanning.js'), 'utf8');
  const routes = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'service', 'discovery', 'routes.js'), 'utf8');
  const admin = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'service', 'http', 'admin.js'), 'utf8');
  const js = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'features', 'discovery', 'scan.js'), 'utf8');
  assert.match(scanning, /require\('\.\.\/scanCache'\)|require\("\.\.\/scanCache"\)/, 'scanning uses scanCache');
  assert.match(routes, /scanResultCache\.get\(/, 'the scan handler goes through the cache');
  assert.match(admin, /scanResultCache\.invalidate\(\)/, 'mutations invalidate the cache');
  assert.match(js, /force=1/, 'the Rescan path forces a fresh scan');
  assert.match(js, /requestNow/, 'the Rescan bypasses the client throttle (P3)');
});
}

// ---- scanCoverage.test.js ----
{
// Scan coverage (docs/scan-reliability.md): a drop is NAMED, never silent. Every case
// here pins one drop mechanism from the 2026-12-01 root-cause trace — the point of the
// fix is that "missing" and "not there" can never again look the same.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanApps, countBuiltinCatalogue } = require('../../src/cloak-core/appInventory');

const EMPTY_VIEW = { referenceToRecord: new Map(), valuesToReference: new Map() };

function tmpRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'scan-coverage-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function scan(root) {
  // M2/F8: key ids are HMAC under a per-boot secret, so every caller must carry one.
  return scanApps(EMPTY_VIEW, { roots: [root], keyIdSecret: 'test-secret' });
}

function hermesFixture(root) {
  fs.mkdirSync(path.join(root, 'AppData', 'Local', 'hermes'), { recursive: true });
  fs.writeFileSync(path.join(root, 'AppData', 'Local', 'hermes', '.env'), 'HERMES_API_KEY=sk-test-hermes-0123456789abcdef\n');
  fs.writeFileSync(path.join(root, 'AppData', 'Local', 'hermes', 'config.yaml'), 'providers:\n  openai:\n    base_url: https://api.openai.com/v1\n    key_env: HERMES_API_KEY\n');
}

// ---- P2: proven files the closed list had never opened -------------------------------

test('coverage: hermes auth.json keys surface — the file the scan could never open before', (t) => {
  const root = tmpRoot(t);
  hermesFixture(root);
  fs.writeFileSync(
    path.join(root, 'AppData', 'Local', 'hermes', 'auth.json'),
    JSON.stringify({ providers: { openai: { apiKey: 'sk-test-auth-0123456789abcdef', baseURL: 'https://api.openai.com/v1' } } }),
  );
  const row = scan(root).apps.find(a => a.id === 'hermes');
  const auth = row.configs.find(c => c.rel === 'AppData/Local/hermes/auth.json');
  assert.ok(auth, 'auth.json is a scanned config of the hermes row');
  assert.ok(auth.keys.length > 0, 'its keys are extracted');
});

// ---- every silent drop mechanism is named with a reason -------------------------------

test("coverage: a size-capped sibling is named 'size-cap', not silently skipped", (t) => {
  const root = tmpRoot(t);
  hermesFixture(root);
  fs.writeFileSync(path.join(root, 'AppData', 'Local', 'hermes', 'big-state.json'), Buffer.alloc(600 * 1024, 0x20));
  const row = scan(root).apps.find(a => a.id === 'hermes');
  assert.ok(row.excluded.some(e => e.rel.endsWith('big-state.json') && e.reason === 'size-cap'));
});

test("coverage: a size-capped DECLARED config is named on its own row entry", (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, 'AppData', 'Local', 'hermes'), { recursive: true });
  fs.writeFileSync(path.join(root, 'AppData', 'Local', 'hermes', '.env'), 'HERMES_API_KEY=' + 'x'.repeat(600 * 1024) + '\n');
  fs.writeFileSync(path.join(root, 'AppData', 'Local', 'hermes', 'config.yaml'), 'providers: {}\n');
  const row = scan(root).apps.find(a => a.id === 'hermes');
  assert.ok(row.excluded.some(e => e.rel === 'AppData/Local/hermes/.env' && e.reason === 'size-cap'));
});

test("coverage: an undeclared sibling config is named 'not-declared-sibling'", (t) => {
  const root = tmpRoot(t);
  hermesFixture(root);
  fs.writeFileSync(path.join(root, 'AppData', 'Local', 'hermes', 'extra.json'), '{"apiKey":"sk-x","baseURL":"https://api.openai.com/v1"}');
  const row = scan(root).apps.find(a => a.id === 'hermes');
  assert.ok(row.excluded.some(e => e.rel.endsWith('extra.json') && e.reason === 'not-declared-sibling'));
});

test("coverage: a credential-shaped name outside the extension whitelist is named 'format-unknown'", (t) => {
  const root = tmpRoot(t);
  hermesFixture(root);
  fs.writeFileSync(path.join(root, 'AppData', 'Local', 'hermes', '.local_secret'), 'opaque');
  const row = scan(root).apps.find(a => a.id === 'hermes');
  assert.ok(row.excluded.some(e => e.rel.endsWith('.local_secret') && e.reason === 'format-unknown'));
});

test("coverage: an unparseable declared config reports 'parse-failed' on row and exclusion", (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, '.zcode', 'v2'), { recursive: true });
  fs.writeFileSync(path.join(root, '.zcode', 'v2', 'config.json'), '{bad');
  const row = scan(root).apps.find(a => a.id === 'zcode');
  assert.ok(row, 'the zcode row exists via its declared config');
  const cfg = row.configs.find(c => c.rel === '.zcode/v2/config.json');
  assert.equal(cfg.error, 'parse-failed');
  assert.ok(row.excluded.some(e => e.rel === '.zcode/v2/config.json' && e.reason === 'parse-failed'));
});

// ---- bounded samples: the count survives the cap -------------------------------------

test('coverage: the exclusion sample is bounded but the total is exact', (t) => {
  const root = tmpRoot(t);
  hermesFixture(root);
  for (let i = 0; i < 60; i++) fs.writeFileSync(path.join(root, 'AppData', 'Local', 'hermes', 'token-' + i + '.dat'), 'x');
  const row = scan(root).apps.find(a => a.id === 'hermes');
  assert.equal(row.excluded.length, 50, 'the sample is capped');
  assert.ok(row.excludedTotal >= 60, 'the count survives the cap');
});

test('coverage: probe truncation sets the cap flag instead of vanishing', (t) => {
  const root = tmpRoot(t);
  hermesFixture(root);
  for (let i = 0; i < 40; i++) fs.writeFileSync(path.join(root, 'AppData', 'Local', 'hermes', 'state-' + i + '.json'), '{}');
  const result = scan(root);
  assert.equal(result.coverage.caps.probeFiles, true, 'the owner is told the list is incomplete');
});

// ---- P1b: apps the scan never formed an opinion about --------------------------------

test('coverage: a verdict-dropped candidate names its dir and files in unattributed', (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, '.zzsweeper'), { recursive: true });
  fs.writeFileSync(path.join(root, '.zzsweeper', 'config.json'), '{"theme":"dark"}');
  fs.writeFileSync(path.join(root, '.zzsweeper', '.local_secret'), 'opaque');
  fs.mkdirSync(path.join(root, '.zzbare'), { recursive: true });
  fs.writeFileSync(path.join(root, '.zzbare', '.local_secret'), 'opaque');
  const result = scan(root);
  const reasons = result.coverage.unattributed.map(e => e.app + ':' + e.reason);
  assert.ok(reasons.includes('ext-zzsweeper:verdict-drop'), 'a candidate the verdict swallowed is named');
  assert.ok(reasons.includes('ext-zzsweeper:format-unknown'), 'its files are named with it');
  assert.ok(reasons.includes('ext-zzbare:no-config-hint'), 'a dir never evaluated is named');
  assert.ok(result.coverage.unattributed.every(e => typeof e.app === 'string' && typeof e.rel === 'string'), 'entries are {app, rel, reason} only');
});

// ---- P3: the template-rules catalogue counter (hermetic — no real install paths) ------

function catalogueEntry(root, over = {}) {
  return { builtinCatalogue: Object.assign({ rel: 'resources/config/provider/zcode-builtin.json', kind: 'template-rules', tryRoots: [root] }, over) };
}

test('catalogue: template-rules counts templates + account plans (34 + 10 shape)', (t) => {
  const base = tmpRoot(t);
  const dir = path.join(base, 'resources', 'config', 'provider');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'zcode-builtin.json'), JSON.stringify({
    schemaVersion: 1, revision: 44,
    config: { providerConfigRules: { templateRules: [{}, {}, {}], providerRules: [{}, {}] } },
  }));
  assert.equal(countBuiltinCatalogue(catalogueEntry(base), tmpRoot(t)), 5);
});

test("catalogue: absent file reports null (deck 'none'), never 0", (t) => {
  assert.equal(countBuiltinCatalogue(catalogueEntry(tmpRoot(t)), tmpRoot(t)), null);
});

test('catalogue: a malformed catalogue reports null, never 0', (t) => {
  const base = tmpRoot(t);
  const dir = path.join(base, 'resources', 'config', 'provider');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'zcode-builtin.json'), '{broken');
  assert.equal(countBuiltinCatalogue(catalogueEntry(base), tmpRoot(t)), null);
});

test('catalogue: builtin-prefix counts only builtin: keys (instantiated plans)', (t) => {
  const base = tmpRoot(t);
  fs.writeFileSync(path.join(base, 'cfg.json'), JSON.stringify({ provider: { 'builtin:zai': {}, 'builtin:bigmodel': {}, custom: {} } }));
  assert.equal(countBuiltinCatalogue({ builtinCatalogue: { rel: 'cfg.json', kind: 'builtin-prefix', tryRoots: [base] } }, tmpRoot(t)), 2);
});

// ---- P4: the deck's 'not scanned' block (pure, DOM-free) ------------------------------

const composerSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
const pureStart = composerSrc.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
const pureEnd = composerSrc.indexOf('// ---- end pure-logic (unit-tested) ----');
assert.ok(pureStart !== -1 && pureEnd > pureStart, 'the pure-logic block exists in composer.js');
const { acExcludedText } =
  new Function(`${composerSrc.slice(pureStart, pureEnd)}\nreturn { acExcludedText };`)();

test('deck coverage row: none without drops, exact count and rel+reason with them', () => {
  assert.equal(acExcludedText({}), 'none');
  assert.equal(acExcludedText({ excluded: [], excludedTotal: 0 }), 'none');
  const text = acExcludedText({
    excluded: [{ rel: 'AppData/Local/hermes/auth.json', reason: 'not-declared-sibling' }],
    excludedTotal: 3,
  });
  assert.ok(text.startsWith('3 files not scanned:'));
  assert.ok(text.includes('AppData/Local/hermes/auth.json \u2014 not-declared-sibling'), 'rel and reason, never content');
  assert.ok(text.includes('\u2026 and 2 more'), 'the tail is counted');
});
}

// ---- scanWakeAction.test.js ----
{
// O2 (perf note 2026-12-08): a wake has two jobs — ping the listeners and report the last known
// count. The invalidate that follows an eager scan threw its result away, so every change on disk
// cost two full walks. The walk now runs on the next read, once.
const test = require('node:test');
const assert = require('node:assert');
const { makeWakeAction } = require('../../src/service/scanWakeAction');

test('a scan wake pings the listeners and never walks the disk (O2)', () => {
  let broadcast = 0;
  let scan = 0;
  const onWake = makeWakeAction({
    broadcast: () => { broadcast++; },
    lastApps: () => 7,
    scan: () => { scan++; },
  });
  const out = onWake();
  assert.equal(broadcast, 1, 'the listeners hear the wake');
  assert.equal(scan, 0, 'a wake never walks the disk — the next read pays that walk, once');
  assert.deepEqual(out, { apps: 7 }, 'the log line reports the last completed scan');
});

test('a scan wake survives a listener that throws, and an unknown count', () => {
  const onWake = makeWakeAction({
    broadcast: () => { throw new Error('client gone'); },
    lastApps: () => null,
  });
  assert.deepEqual(onWake(), { apps: 0 }, 'no count yet is 0, not undefined');
});
}

// ---- scanWatch.test.js ----
{
// Wake-on-change scanner: the scan SLEEPS and wakes only when
// something changes in a watched root — no polling, no timers. Bursts coalesce into one
// debounced wake; close() stops the wake and tolerates dead roots.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createScanWatcher } = require('../../src/service/scanWatch');

function tmpRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'scan-watch-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

test('wake-on-change: a change wakes the scanner once (debounced)', async (t) => {
  const root = tmpRoot(t);
  let wakes = 0;
  const w = createScanWatcher({ roots: [root], debounceMs: 60, onChange: () => { wakes += 1; } });
  t.after(() => w.close());

  fs.writeFileSync(path.join(root, 'a.txt'), '1');
  await sleep(300);
  assert.equal(wakes, 1, 'one change, one wake');
});

test('wake-on-change: a burst of changes coalesces into one wake', async (t) => {
  const root = tmpRoot(t);
  let wakes = 0;
  const w = createScanWatcher({ roots: [root], debounceMs: 120, onChange: () => { wakes += 1; } });
  t.after(() => w.close());

  for (let i = 0; i < 5; i += 1) {
    fs.writeFileSync(path.join(root, `f${i}.txt`), String(i));
    await sleep(20);
  }
  await sleep(400);
  assert.equal(wakes, 1, 'the burst woke the scanner exactly once');
});

test('wake-on-change: close() stops the wake; a dead root is tolerated', async (t) => {
  const root = tmpRoot(t);
  let wakes = 0;
  const w = createScanWatcher({ roots: [root, path.join(root, 'nope')], debounceMs: 40, onChange: () => { wakes += 1; } });

  fs.writeFileSync(path.join(root, 'a.txt'), '1');
  await sleep(250);
  assert.equal(wakes, 1, 'the dead root did not stop the live one');

  w.close();
  fs.writeFileSync(path.join(root, 'b.txt'), '2');
  await sleep(250);
  assert.equal(wakes, 1, 'closed watchers never wake again');
});
}

// ---- scanAuditFixes.test.js ----
{
// Audit fixes F1-F8 (external scan audit 2026-12-04, owner-directed batch):
// F1  duplicate app ids on the all-profiles sweep — one id = one row, owner profile wins.
// F2  the all-profiles sweep ignores InstantForget (ruling violation) - source contract.
// F3  countBuiltinCatalogue parses multi-MB datasets on every scan — memoised by mtime.
// F4  a junction under the scanned root reads keys OUTSIDE the root (read-side scope).
// F6  the 10-profile cap spends its slots on TEMP junk first.
// F7  a scan watcher that blips is never re-armed — roots re-arm on retry.
// F8  keyIdOf silently fell back to plain sha256 when the secret was omitted (M2 oracle).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanApps, profileRoots } = require('../../src/cloak-core/appInventory');
const { discoverApps } = require('../../src/cloak-core/agentDiscovery');
const { createScanWatcher } = require('../../src/service/scanWatch');
const { keyIdOf } = require('../../src/cloak-core/appInventory');

const VAULT = { referenceToRecord: new Map(), valuesToReference: new Map(), upstreamByReference: new Map() };
const SECRET = Buffer.alloc(32, 7);

function tmpRoot(t, prefix) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function write(rootDir, files) {
  for (const [rel, content] of Object.entries(files)) {
    const p = path.join(rootDir, ...rel.split('/'));
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
  }
}

const CODEX_PAIR = { '.codex/config.toml': '[providers.custom]\nbase_url = "https://api.openai.com/v1"\napi_key = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"\n' };

test('F1: the same catalog app under two homes yields ONE row, owner root wins', (t) => {
  const sandbox = tmpRoot(t, 'f1-sandbox-');
  const owner = tmpRoot(t, 'f1-owner-');
  write(sandbox, CODEX_PAIR);
  write(owner, CODEX_PAIR);
  const out = scanApps(VAULT, { roots: [sandbox, owner], ownerProfile: owner, keyIdSecret: SECRET });
  const rows = out.apps.filter(a => a.id === 'codex');
  assert.equal(rows.length, 1, `one codex row, got ${rows.length}`);
  assert.ok(rows[0].configs[0].path.startsWith(owner), 'the owner profile row wins the id');
});

test('F1: dedupe is stable without an owner profile (first root wins)', (t) => {
  const a = tmpRoot(t, 'f1a-');
  const b = tmpRoot(t, 'f1b-');
  write(a, CODEX_PAIR);
  write(b, CODEX_PAIR);
  const out = scanApps(VAULT, { roots: [a, b], keyIdSecret: SECRET });
  assert.equal(out.apps.filter(x => x.id === 'codex').length, 1);
});

test('F2: every scan goes through ONE InstantForget gate (source contract)', (t) => {
  const src = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'service', 'discovery', 'scanning.js'), 'utf8');
  const lines = src.split('\n');
  const at = lines.findIndex(l => l.includes('function scanApps(vaultView'));
  assert.ok(at !== -1, 'the scan wrapper exists');
  const wrapper = lines.slice(at, at + 10).join('\n');
  assert.match(wrapper, /dropKey: opts\.dropKey !== undefined \? opts\.dropKey : \(ident\) => instantForget\.matchRow\(ident\)/,
    'the wrapper injects the InstantForget gate for every scan (ruling 2026-12-02)');
  const routes = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'service', 'discovery', 'routes.js'), 'utf8');
  const allSweep = routes.split('\n').find(l => l.includes("scanRootsFor('all')") && l.includes('scanApps('));
  assert.ok(allSweep, 'the all-profiles scanApps call exists');
  assert.ok(!/dropKey/.test(allSweep), 'no call site overrides the central gate');
});

test('F3: the builtin catalogue is parsed once per mtime, not once per scan', (t) => {
  const root = tmpRoot(t, 'f3-');
  const dir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(dir, { recursive: true });
  // production shape: the real catalogue is 6.7 MB — bigger than the 512 KB key-file gate (the
  // fixture stays over the gate too, so ONLY countBuiltinCatalogue ever reads it).
  const big = {}; for (let i = 0; i < 80000; i++) big['p' + i] = {};
  fs.writeFileSync(path.join(dir, 'models_dev_cache.json'), JSON.stringify(big));
  fs.writeFileSync(path.join(dir, '.env'), 'HERMES_CUSTOM_RIVER_AI_API_KEY=sk-test-key-0123456789abcd\n');
  fs.writeFileSync(path.join(dir, 'config.yaml'), 'providers:\n river-ai:\n base_url: https://api.river.ai/v1\n key_env: HERMES_CUSTOM_RIVER_AI_API_KEY\n');

  const catPath = path.join(dir, 'models_dev_cache.json');
  const realRead = fs.readFileSync;
  let catReads = 0;
  fs.readFileSync = function patched(p, ...rest) {
    if (String(p) === catPath) catReads++;
    return realRead.call(fs, p, ...rest);
  };
  t.after(() => { fs.readFileSync = realRead; });

  scanApps(VAULT, { roots: [root], keyIdSecret: SECRET });
  const first = catReads;
  assert.equal(first, 1, 'first scan reads+parses the catalogue exactly once');
  scanApps(VAULT, { roots: [root], keyIdSecret: SECRET });
  assert.equal(catReads, first, 'second scan on an unchanged file reuses the memo — zero new reads');
});

test('F4: a junction under the scanned root never reads keys outside it', (t) => {
  const root = tmpRoot(t, 'f4-root-');
  const outside = tmpRoot(t, 'f4-out-');
  write(outside, { '.env': 'LEAKED_API_KEY=sk-test-abcdef0123456789\nLEAKED_BASE_URL=https://api.openai.com/v1\n' });
  const link = path.join(root, '.linkapp');
  fs.symlinkSync(outside, link, 'junction');
  const out = scanApps(VAULT, { roots: [root], keyIdSecret: SECRET });
  assert.equal(out.apps.some(a => a.id === 'ext-linkapp'), false, 'the junctioned dir is not a candidate');
  assert.equal(out.apps.flatMap(a => a.configs).some(c => String(c.path || '').startsWith(outside)), false,
    'no config path from outside the root');
});

test('F6: TEMP junk profiles never spend scan-root slots', (t) => {
  const users = tmpRoot(t, 'f6-users-');
  for (const n of ['Demo', 'TEMP', 'TEMP.Font Driver Host', 'TEMP.Font Driver Host.000', 'RealUser']) {
    fs.mkdirSync(path.join(users, n), { recursive: true });
  }
  const roots = profileRoots(os.homedir(), { usersDir: users });
  assert.deepEqual(roots.map(r => path.basename(r)).sort(), ['Demo', 'RealUser'], 'only real profiles are roots');
});

test('F7: a vanished root re-arms its watcher when the root returns', async (t) => {
  const root = tmpRoot(t, 'f7-');
  const sw = createScanWatcher({ roots: [], retryMs: 25 });
  t.after(() => sw.close());
  const gone = path.join(root, 'blip');
  sw.addRoot(gone); // root does not exist yet: arm is deferred, not lost
  assert.equal(sw.has(gone), false);
  fs.mkdirSync(gone, { recursive: true });
  await new Promise(r => setTimeout(r, 60));
  assert.equal(sw.has(gone), true, 'the watcher re-arms on the retry');
});

test('F8: scanApps without the per-boot secret fails closed (M2 ruling)', (t) => {
  const root = tmpRoot(t, 'f8-');
  write(root, { '.mystery/app.json': '{}' });
  assert.throws(() => scanApps(VAULT, { roots: [root] }), /key-id-secret-required/,
    'the plain-sha256 fallback was an offline confirmation oracle');
});
}

// ---- discoveryToggleState.test.js ----
{
/** Audit fix F3: the model discovery toggle. The panel renders its state line, button
 *  label and flip direction ONLY from the service metadata (allowDiscovery) — never
 *  optimistically. discoveryUi maps that metadata; it lives in composer.js's marked
 *  pure-logic block, loaded from the shipped file here. */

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

const { discoveryUi, needsRehandshake, enterSubmitAction, keyTagOf } = loadComposerPure(
  ['discoveryUi', 'needsRehandshake', 'enterSubmitAction', 'keyTagOf']);

test('discovery toggle: ON metadata renders the off-flip', () => {
  const ui = discoveryUi(true);
  assert.equal(ui.known, true);
  assert.equal(ui.on, true);
  assert.equal(ui.action, 'Turn discovery off');
});

test('discovery toggle: OFF metadata renders the on-flip', () => {
  const ui = discoveryUi(false);
  assert.equal(ui.known, true);
  assert.equal(ui.on, false);
  assert.equal(ui.action, 'Turn discovery on');
});

test('discovery toggle: unknown metadata disables the flip (no optimistic guessing)', () => {
  const ui = discoveryUi(undefined);
  assert.equal(ui.known, false);
  assert.equal(ui.on, null);
  assert.equal(ui.action, null);
});

test('discovery toggle: the flip direction is the negation of the rendered state', () => {
  // The panel POSTs { enabled: !ui.on } — assert the contract both ways.
  assert.equal(!discoveryUi(true).on, false, 'ON metadata sends enabled=false');
  assert.equal(!discoveryUi(false).on, true, 'OFF metadata sends enabled=true');
});

test('status poll after a service restart re-handshakes once on a dead token', () => {
  assert.equal(needsRehandshake(401, false), true, 'a 401 triggers a re-handshake');
  assert.equal(needsRehandshake(403, false), true, 'a 403 triggers a re-handshake');
  assert.equal(needsRehandshake(401, true), false, 'never re-handshake twice in flight');
  assert.equal(needsRehandshake(200, false), false, 'a healthy poll does not re-handshake');
  assert.equal(needsRehandshake(500, false), false, 'a server error is not a stale token');
});

test('composer keyboard submit: Enter cloaks and sends, Shift+Enter does not', () => {
  assert.equal(enterSubmitAction({ key: 'Enter' }), 'cloak-and-send');
  assert.equal(enterSubmitAction({ key: 'Enter', ctrlKey: true }), 'cloak-and-send');
  assert.equal(enterSubmitAction({ key: 'Enter', shiftKey: true }), 'none');
  assert.equal(enterSubmitAction({ key: 'Enter', isComposing: true }), 'none', 'IME composition is not a submit');
  assert.equal(enterSubmitAction({ key: 'a' }), 'none');
  assert.equal(enterSubmitAction(null), 'none');
});

test('composer key cell re-masks to the reference tag, not the CLOAK_REF_ wrapper', () => {
  assert.equal(keyTagOf('CLOAK_REF_abc123'), 'abc123');
  assert.equal(keyTagOf('plain-value'), 'plain-value');
  assert.equal(keyTagOf(undefined), '');
});
}

// ---- fileHoldsReference: the scan's per-file proof, without a full profile walk ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { fileHoldsReference, encChromiumEncrypt } = require('../../src/cloak-core/appInventory');

const REF = 'CLOAK_REF_OPENAI_' + '0123456789abcdef'.repeat(2);

test('fileHoldsReference: an env file holding the reference verifies, a wrong one does not', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-file-verify-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, '.env');
  fs.writeFileSync(file, `OPENAI_API_KEY=${REF}\n`);
  assert.equal(fileHoldsReference(file, REF, { format: 'env' }), true);
  assert.equal(fileHoldsReference(file, 'CLOAK_REF_OPENAI_' + 'f'.repeat(32), { format: 'env' }), false);
  assert.equal(fileHoldsReference(path.join(dir, 'missing.env'), REF), false, 'a missing file never verifies');
});

test('fileHoldsReference: an enc store verifies by decrypting, never by trusting the bytes', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-file-verify-enc-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const key = crypto.randomBytes(32);
  const file = path.join(dir, 'third-party-providers.enc');
  fs.writeFileSync(file, encChromiumEncrypt({ version: 1, providers: [{ providerId: 'p', credential: REF }] }, key));
  assert.equal(fileHoldsReference(file, REF, { encKey: key }), true);
  assert.equal(fileHoldsReference(file, REF, { encKey: crypto.randomBytes(32) }), false, 'a wrong key never verifies');
});
}

{
const test = require('node:test');
const assert = require('node:assert/strict');
const { makeScanCache } = require('../../src/service/scanCache');
const { scanApps, scanAppsCooperatively } = require('../../src/cloak-core/appInventory');

test('an invalidated asynchronous scan cannot replace newer cache data', async () => {
  const cache = makeScanCache();
  let complete;
  const pending = cache.getAsync('owner', false, () => new Promise(resolve => { complete = resolve; }));
  cache.invalidate();
  cache.get('owner', true, () => 'fresh');
  complete('stale');
  assert.strictEqual(await pending, null);
  assert.deepStrictEqual(cache.get('owner', false, () => 'unexpected'), { hit: true, value: 'fresh' });
});

test('cooperative scan preserves all inventory and source details', async t => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cooperative-scan-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, '.env'), 'OPENROUTER_API_KEY=sk-fixture-0123456789abcdef\n');
  fs.writeFileSync(path.join(dir, 'config.yaml'), 'providers:\n  openrouter:\n    base_url: https://openrouter.ai/api/v1\n    key_env: OPENROUTER_API_KEY\n');
  const view = { referenceToRecord: new Map(), valuesToReference: new Map() };
  const opts = { roots: [root], keyIdSecret: Buffer.alloc(32, 1) };
  const expected = scanApps(view, opts);
  const actual = await scanAppsCooperatively(view, opts, () => true);
  assert.equal(expected.summary.raw, 1);
  actual.generatedAt = expected.generatedAt;
  assert.deepEqual(actual, expected);
  assert.deepEqual(actual.scanSources, expected.scanSources);
  assert.deepEqual(actual.callerApps, expected.callerApps);
});
}
