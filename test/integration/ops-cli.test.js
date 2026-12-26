'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: mcp.test.js, skillInstall.test.js, setupShortcut.test.js

// ---- mcp.test.js ----
{
/** Integration: the MCP stdio server (`bin/cloak.js mcp`) over its real boundary — a spawned
 *  child process speaking newline-delimited JSON-RPC 2.0 on stdin/stdout, pointed at a temp
 *  inline-mode service. This suite is the regression gate for the metadata-only promise:
 *
 *    - the handshake advertises the package.json version (commit 852d95a);
 *    - tools/list is EXACTLY the three metadata tools, described without mutation, and the
 *      tool surface is read-only;
 *    - classify/lookup/status answer from the seeded vault;
 *    - after EVERY call, no seeded RAW secret value appears anywhere in a response line or
 *      in the child's stderr (the leak scan).
 *
 *  The child locates its component token exactly the way the module expects: VaultClient
 *  reads mcp-token.json from the profile dir, so the spawn overrides the profile to a temp
 *  dir holding a DPAPI-free plain-fallback token file (test/inline vault mode). */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const readline = require('node:readline');
const { makeTempDir, startTestService, adminFetch, adminCreate } = require('../helpers/servers');
const S = require('../fixtures/secrets');

const ROOT = path.resolve(__dirname, '..', '..');
const CLOAK_JS = path.join(ROOT, 'bin', 'cloak.js');
const PKG_VERSION = require(path.join(ROOT, 'package.json')).version;

// Every RAW secret this suite seeds into the vault or feeds as input. The leak scan asserts
// that none of these ever appears whole in a response (masked echoes must stay masked).
const RAW_SECRETS = [S.SYNTH_OPENAI, S.SYNTH_GITHUB];
const PUBLIC_TOKEN = 'pk_test_SYNTHETIC0000000000';
const GARBAGE = 'hello world';

// The metadata-only gate: a tool that mutated anything would have to say so.
const MUTATION_RE = /\b(stores?|saves?|creates?|deletes?|removes?|revokes?|rotates?|reveals?|swaps?|scrubs?|writes?|mutates?|plants?|updates?|toggles?|mints?|appends?|inserts?)\b/i;

function maskOf(token) { return `${token.slice(0, 6)}...${token.slice(-4)}`; }

/** A JSON-RPC client over one MCP child process (the observable stdio boundary only). */
class McpClient {
  constructor(child) {
    this.child = child;
    this.pending = new Map();
    this.nextId = 1;
    this.lines = [];
    this.stderr = '';
    this.closed = new Promise((resolve) => child.on('exit', () => resolve('exit')));
    child.stderr.on('data', (d) => { this.stderr += String(d); });
    const rl = readline.createInterface({ input: child.stdout, terminal: false });
    rl.on('line', (line) => {
      this.lines.push(line);
      let msg;
      try { msg = JSON.parse(line); } catch { return; }
      const p = this.pending.get(msg.id);
      if (p) { this.pending.delete(msg.id); p(msg); }
    });
  }

  request(method, params = {}) {
    const id = this.nextId++;
    const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params });
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending.has(id)) { this.pending.delete(id); reject(new Error(`timeout waiting for ${method}`)); }
      }, 15000);
      this.pending.set(id, (msg) => { clearTimeout(timer); resolve(msg); });
      this.child.stdin.write(payload + '\n');
    });
  }

  /** Send a tools/call and return the parsed tool result object (asserts transport shape). */
  async callTool(name, args = {}) {
    const msg = await this.request('tools/call', { name, arguments: args });
    assert.equal(msg.error, undefined, `${name} must not fail at the transport level`);
    assert.ok(msg.result, `${name} must return a result`);
    assert.equal(Array.isArray(msg.result.content) && msg.result.content.length, 1, `${name} returns one text block`);
    return { isError: msg.result.isError, parsed: JSON.parse(msg.result.content[0].text) };
  }

  /** THE LEAK SCAN: no seeded RAW secret may appear whole in any response line or stderr. */
  assertNoLeaks(label) {
    for (const raw of RAW_SECRETS) {
      for (const line of this.lines) {
        assert.ok(!line.includes(raw), `${label}: a response leaked the raw secret value`);
      }
      assert.ok(!this.stderr.includes(raw), `${label}: the child's stderr leaked the raw secret value`);
    }
  }

  async close() {
    this.child.stdin.end();
    const outcome = await Promise.race([this.closed, new Promise((r) => setTimeout(() => r('timeout'), 5000))]);
    if (outcome !== 'exit') { try { this.child.kill(); } catch { /* already gone */ } }
  }
}

/** Spawn the REAL launcher (`bin/cloak.js mcp`) with a temp profile holding the token file. */
function spawnMcp(t, svc, tokenFileBody) {
  const profile = makeTempDir('cloak-mcp-profile-');
  fs.mkdirSync(path.join(profile, '.cloak-mvp'), { recursive: true });
  const tokenFile = path.join(profile, '.cloak-mvp', 'mcp-token.json');
  if (tokenFileBody !== undefined) fs.writeFileSync(tokenFile, tokenFileBody);
  const child = spawn(process.execPath, [CLOAK_JS, 'mcp'], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, CLOAK_SERVICE_URL: svc.baseUrl, USERPROFILE: profile, HOME: profile },
    windowsHide: true,
  });
  const client = new McpClient(child);
  client.tokenFile = tokenFile;
  t.after(() => client.close());
  return client;
}

async function initialize(client) {
  const msg = await client.request('initialize', {});
  assert.equal(msg.error, undefined, 'the handshake succeeds');
  return msg.result;
}

test('initialize: the handshake succeeds with the version the server advertises (package.json, commit 852d95a)', { timeout: 30000 }, async (t) => {
  const svc = await startTestService({});
  t.after(() => svc.close());
  const client = spawnMcp(t, svc, JSON.stringify({ format: 'plain-fallback', token: svc.mcpToken }));
  const result = await initialize(client);
  assert.equal(result.protocolVersion, '2024-11-05', 'the advertised protocol version is answered');
  assert.deepEqual(result.serverInfo, { name: 'cloak', version: PKG_VERSION }, 'serverInfo.version is the committed package.json version, never drifted');
  assert.ok(result.capabilities && result.capabilities.tools, 'the tools capability is declared');
  client.assertNoLeaks('initialize');
});

test('tools/list: metadata tools plus scoped install and verify, with no raw-secret surface', { timeout: 30000 }, async (t) => {
  const svc = await startTestService({});
  t.after(() => svc.close());
  const client = spawnMcp(t, svc, JSON.stringify({ format: 'plain-fallback', token: svc.mcpToken }));
  await initialize(client);
  const msg = await client.request('tools/list', {});
  const tools = msg.result.tools;
  assert.deepEqual(tools.map(x => x.name), [
    'classify_reference', 'cloak_lookup_reference', 'cloak_vault_status',
    'cloak_install_consumer', 'cloak_verify_consumer',
  ], 'the tool list includes only the approved metadata and scoped consumer tools');
  const localRead = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
  assert.deepEqual(Object.fromEntries(tools.map(tool => [tool.name, tool.annotations])), {
    classify_reference: localRead,
    cloak_lookup_reference: localRead,
    cloak_vault_status: localRead,
    cloak_install_consumer: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    cloak_verify_consumer: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  });
  for (const tool of tools) {
    if (['classify_reference', 'cloak_lookup_reference', 'cloak_vault_status'].includes(tool.name)) {
      assert.equal(MUTATION_RE.test(tool.description), false, `${tool.name}: metadata tools remain non-mutating`);
    }
    assert.equal(typeof tool.inputSchema, 'object', `${tool.name}: declares an input schema`);
  }
  client.assertNoLeaks('tools/list');
});

test('MCP consumer actions require an approved multi-app handoff and reject raw secret input', { timeout: 30000 }, async (t) => {
  const svc = await startTestService({});
  t.after(() => svc.close());
  const created = await adminCreate(svc, S.SYNTH_OPENAI);
  const withoutProof = await adminFetch(svc, 'POST', '/admin/history/handoff', { body: JSON.stringify({
    credentialId: created.id, apps: ['hermes'], upstreamUrl: 'https://api.example.com/v1',
  }) });
  assert.equal(withoutProof.status, 403);
  const approval = await adminFetch(svc, 'POST', '/admin/history/handoff', { body: JSON.stringify({
    credentialId: created.id, saveProof: created.saveProof,
    providerId: 'mock-provider', providerName: 'Mock Provider',
    protocol: 'openai', modelId: 'fixture-model', upstreamUrl: 'https://api.example.com/v1',
    proxyUrl: `${svc.baseUrl}/proxy/v1`, apps: ['hermes', 'zcode'],
  }) });
  assert.equal(approval.status, 200);
  const approved = await approval.json();
  assert.ok(approved.handoffId, 'the service returns an opaque handoff scope id');
  assert.deepEqual(approved.apps.map(app => app.id), ['hermes', 'zcode']);
  assert.ok(approved.apps.every(app => app.reference && !app.reference.includes(S.SYNTH_OPENAI)),
    'per-app references are metadata, never the vaulted value');

  const client = spawnMcp(t, svc, JSON.stringify({ format: 'plain-fallback', token: svc.mcpToken }));
  await initialize(client);
  const outside = await client.callTool('cloak_install_consumer', {
    handoffId: approved.handoffId, apps: ['cursor'],
  });
  assert.equal(outside.isError, true);
  assert.equal(outside.parsed.error, 'approval-scope');
  const raw = await client.callTool('cloak_install_consumer', {
    handoffId: approved.handoffId, apps: ['hermes'], value: S.SYNTH_OPENAI,
  });
  assert.equal(raw.isError, true);
  assert.equal(raw.parsed.error, 'raw-secret-not-accepted');
  const verifyOutside = await client.callTool('cloak_verify_consumer', {
    handoffId: approved.handoffId, apps: ['cursor'],
  });
  assert.equal(verifyOutside.isError, true);
  assert.equal(verifyOutside.parsed.error, 'approval-scope');
  client.assertNoLeaks('scoped consumer refusal');
});

test('MCP installs and verifies each approved app with its own reference, without returning config values', { timeout: 30000 }, async (t) => {
  const root = makeTempDir('mcp-install-');
  const configFile = path.join(root, '.config', 'opencode', 'opencode.json');
  fs.mkdirSync(path.dirname(configFile), { recursive: true });
  fs.writeFileSync(configFile, JSON.stringify({ provider: {}, model: 'mock-provider/fixture' }, null, 2) + '\n');
  const hermesDir = path.join(root, 'AppData', 'Local', 'hermes');
  fs.mkdirSync(hermesDir, { recursive: true });
  fs.writeFileSync(path.join(hermesDir, '.env'), '# fixture env file\n');
  fs.writeFileSync(path.join(hermesDir, 'config.yaml'), 'providers:\n');
  const svc = await startTestService({
    appScanRoots: [root],
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
  });
  t.after(() => svc.close());
  const createdResponse = await adminFetch(svc, 'POST', '/admin/swap', { body: JSON.stringify({
    value: S.SYNTH_OPENAI, provider: 'mock-provider', upstreamUrl: 'https://vendor.example/v1',
  }) });
  assert.equal(createdResponse.status, 200);
  const created = await createdResponse.json();
  assert.equal(created.provider, 'generic', 'an unknown provider name stays a generic Vault classification');
  const approval = await adminFetch(svc, 'POST', '/admin/history/handoff', { body: JSON.stringify({
    credentialId: created.id, saveProof: created.saveProof, providerId: 'mock-provider', providerName: 'Mock Provider', protocol: 'openai', modelId: 'fixture',
    upstreamUrl: 'https://vendor.example/v1', proxyUrl: `${svc.baseUrl}/proxy/v1`, apps: ['opencode', 'hermes'],
  }) });
  assert.equal(approval.status, 200);
  const approved = await approval.json();
  assert.equal(approved.providerId, 'mock-provider', 'the handoff keeps the app provider ID separate from the Vault classification');
  const approvedReferences = Object.fromEntries(approved.apps.map(app => [app.id, app.reference]));
  assert.notEqual(approvedReferences.opencode, approvedReferences.hermes);
  const client = spawnMcp(t, svc, JSON.stringify({ format: 'plain-fallback', token: svc.mcpToken }));
  await initialize(client);
  const wrongReference = await client.callTool('cloak_install_consumer', {
    handoffId: approved.handoffId, apps: ['opencode'], references: { opencode: approvedReferences.hermes },
  });
  assert.equal(wrongReference.isError, true);
  assert.equal(wrongReference.parsed.error, 'approval-scope');
  assert.equal(fs.readFileSync(configFile, 'utf8').includes(approvedReferences.opencode), false);
  const installed = await client.callTool('cloak_install_consumer', {
    handoffId: approved.handoffId, apps: ['opencode', 'hermes'], references: approvedReferences,
  });
  assert.equal(installed.isError, undefined, JSON.stringify(installed.parsed));
  const installedByApp = new Map(installed.parsed.results.map(row => [row.app, row]));
  assert.equal(installedByApp.size, 2);
  for (const app of ['opencode', 'hermes']) {
    assert.equal(installedByApp.get(app).status, 'inserted', JSON.stringify(installed.parsed));
    assert.equal(installedByApp.get(app).reference, approvedReferences[app]);
  }
  const openCodeWritten = fs.readFileSync(configFile, 'utf8');
  const hermesEnv = fs.readFileSync(path.join(hermesDir, '.env'), 'utf8');
  assert.ok(openCodeWritten.includes(approvedReferences.opencode));
  assert.ok(hermesEnv.includes(approvedReferences.hermes));
  assert.ok(!openCodeWritten.includes(S.SYNTH_OPENAI));
  assert.ok(!hermesEnv.includes(S.SYNTH_OPENAI));
  for (const logName of ['service.log', 'history.jsonl']) {
    const logFile = path.join(svc.dataDir, 'audit', logName);
    assert.ok(fs.existsSync(logFile), `${logName} was written in the isolated audit directory`);
    assert.ok(!fs.readFileSync(logFile, 'utf8').includes(S.SYNTH_OPENAI), `${logName} contains no raw key`);
  }
  const verified = await client.callTool('cloak_verify_consumer', { handoffId: approved.handoffId, apps: ['opencode', 'hermes'] });
  assert.equal(verified.isError, undefined);
  const verifiedByApp = new Map(verified.parsed.results.map(row => [row.app, row]));
  assert.equal(verifiedByApp.size, 2);
  for (const app of ['opencode', 'hermes']) {
    assert.equal(verifiedByApp.get(app).reference, approvedReferences[app]);
    assert.equal(verifiedByApp.get(app).verified, true, JSON.stringify(verified.parsed));
    assert.equal(verifiedByApp.get(app).protocol, 'openai');
    assert.equal(verifiedByApp.get(app).modelId, 'fixture');
    assert.equal(verifiedByApp.get(app).proxyUrl, `${svc.baseUrl}/proxy/v1`);
  }
  const drift = JSON.parse(fs.readFileSync(configFile, 'utf8'));
  drift.model = 'mock-provider/changed';
  fs.writeFileSync(configFile, JSON.stringify(drift));
  const check = await client.callTool('cloak_verify_consumer', { handoffId: approved.handoffId, apps: ['opencode'] });
  assert.equal(check.parsed.results[0].verified, false);
  assert.equal(check.parsed.results[0].modelId, null);
  client.assertNoLeaks('scoped install and verify');
});

test('the tool surface keeps metadata calls non-mutating and leaves the vault unchanged', { timeout: 30000 }, async (t) => {
  const mcpModule = require(path.join(ROOT, 'src', 'mcp', 'server.js'));
  assert.deepEqual(Object.keys(mcpModule).sort(), ['startMcpStdio'], 'the server module exports the stdio entrypoint only — no write path exists to register');

  const svc = await startTestService({});
  t.after(() => svc.close());
  const created = await adminCreate(svc, S.SYNTH_OPENAI);
  const countBefore = (await (await adminFetch(svc, 'GET', '/admin/credentials')).json()).credentials.length;

  const client = spawnMcp(t, svc, JSON.stringify({ format: 'plain-fallback', token: svc.mcpToken }));
  await initialize(client);
  await client.request('tools/list', {});
  await client.callTool('classify_reference', { token: created.reference });
  await client.callTool('cloak_lookup_reference', { reference: created.reference });
  await client.callTool('cloak_vault_status', {});
  await client.callTool('classify_reference', { token: S.SYNTH_GITHUB, name: 'GITHUB_TOKEN' });
  const unknown = await client.request('no/such/method', {});
  assert.equal(unknown.error.code, -32601, 'an unknown method is a clean JSON-RPC refusal');

  const after = (await (await adminFetch(svc, 'GET', '/admin/credentials')).json()).credentials.length;
  assert.equal(after, countBefore, 'every tool call left the vault exactly as it was — the tool surface is read-only');
  client.assertNoLeaks('read-only sequence');
});

test('classify_reference: a real-shaped reference is class ref with the proxy call pattern', { timeout: 30000 }, async (t) => {
  const svc = await startTestService({});
  t.after(() => svc.close());
  const created = await adminCreate(svc, S.SYNTH_OPENAI);
  const client = spawnMcp(t, svc, JSON.stringify({ format: 'plain-fallback', token: svc.mcpToken }));
  await initialize(client);
  const { isError, parsed } = await client.callTool('classify_reference', { token: created.reference });
  assert.equal(isError, undefined);
  assert.equal(parsed.class, 'ref');
  assert.equal(parsed.provider, 'MOCKPROVIDER', 'the provider tag comes from the reference string');
  assert.ok(parsed.call.how.includes('POST'), 'the call pattern names the proxy method');
  assert.ok(parsed.call.how.includes('Bearer'), 'the call pattern names the Bearer reference');
  client.assertNoLeaks('classify reference');
});

test('classify_reference: a raw provider key is a secret with a masked echo (first 6 + last 4 only)', { timeout: 30000 }, async (t) => {
  const svc = await startTestService({});
  t.after(() => svc.close());
  const client = spawnMcp(t, svc, JSON.stringify({ format: 'plain-fallback', token: svc.mcpToken }));
  await initialize(client);
  const { parsed } = await client.callTool('classify_reference', { token: S.SYNTH_GITHUB, name: 'GITHUB_TOKEN' });
  assert.equal(parsed.class, 'svc');
  assert.equal(parsed.provider, 'github');
  assert.equal(parsed.token, maskOf(S.SYNTH_GITHUB), 'the echo is exactly first 6 + last 4');
  assert.ok(!S.SYNTH_GITHUB.includes(parsed.token.slice(6, -4)), 'the masked middle carries nothing reconstructable');
  client.assertNoLeaks('classify raw key');
});

test('classify_reference: a public token is pub and garbage is unknown, both graceful', { timeout: 30000 }, async (t) => {
  const svc = await startTestService({});
  t.after(() => svc.close());
  const client = spawnMcp(t, svc, JSON.stringify({ format: 'plain-fallback', token: svc.mcpToken }));
  await initialize(client);
  const pub = await client.callTool('classify_reference', { token: PUBLIC_TOKEN });
  assert.equal(pub.parsed.class, 'pub');
  assert.equal(pub.parsed.publicByDesign, true);
  const junk = await client.callTool('classify_reference', { token: GARBAGE });
  assert.equal(junk.isError, undefined, 'garbage answers gracefully, not as a transport error');
  assert.equal(junk.parsed.class, 'unknown');
  client.assertNoLeaks('classify pub/garbage');
});

test('cloak_lookup_reference: the seeded vault answers with provider, proxy pattern, and the never-ask instruction', { timeout: 30000 }, async (t) => {
  const svc = await startTestService({});
  t.after(() => svc.close());
  const created = await adminCreate(svc, S.SYNTH_OPENAI);
  const client = spawnMcp(t, svc, JSON.stringify({ format: 'plain-fallback', token: svc.mcpToken }));
  await initialize(client);
  const { parsed } = await client.callTool('cloak_lookup_reference', { reference: created.reference });
  assert.equal(parsed.found, true);
  assert.equal(parsed.provider, 'mock-provider');
  assert.ok(parsed.status, 'the vault record carries a status');
  assert.equal(parsed.call.method, 'POST');
  assert.equal(parsed.call.baseUrl, `${svc.baseUrl}/proxy`);
  assert.equal(parsed.call.headers.authorization, `Bearer ${created.reference}`);
  assert.ok(parsed.call.note.includes('Never ask the owner for the underlying key'),
    'the answer carries the never-ask instruction');
  client.assertNoLeaks('lookup seeded reference');
});

test('cloak_lookup_reference: a nonexistent reference is an honest not-found', { timeout: 30000 }, async (t) => {
  const svc = await startTestService({});
  t.after(() => svc.close());
  await adminCreate(svc, S.SYNTH_GITHUB);
  const client = spawnMcp(t, svc, JSON.stringify({ format: 'plain-fallback', token: svc.mcpToken }));
  await initialize(client);
  const missing = await client.callTool('cloak_lookup_reference', { reference: `CLOAK_REF_OPENAI_${'ab'.repeat(16)}` });
  assert.equal(missing.parsed.found, false);
  assert.ok(typeof missing.parsed.reason === 'string' && missing.parsed.reason.length > 0, 'the refusal names a reason');
  const malformed = await client.callTool('cloak_lookup_reference', { reference: 'sk-proj-not-a-reference' });
  assert.equal(malformed.parsed.found, false);
  assert.ok(malformed.parsed.reason.includes('not-a-cloak-reference'), 'a non-reference shape is refused by grammar, not by the vault');
  client.assertNoLeaks('lookup not-found');
});

test('cloak_vault_status: counts match the seeded vault', { timeout: 30000 }, async (t) => {
  const svc = await startTestService({});
  t.after(() => svc.close());
  await adminCreate(svc, S.SYNTH_OPENAI);
  await adminCreate(svc, S.SYNTH_GITHUB);
  const client = spawnMcp(t, svc, JSON.stringify({ format: 'plain-fallback', token: svc.mcpToken }));
  await initialize(client);
  const { parsed } = await client.callTool('cloak_vault_status', {});
  assert.equal(parsed.credentialCount, 2, 'the count matches the seeded vault');
  assert.deepEqual(parsed.providers, { 'mock-provider': 2 }, 'the provider histogram matches the seeded vault');
  assert.equal(parsed.mode, 'isolated-metadata-only');
  client.assertNoLeaks('vault status');
});

test('corrupt mcp-token.json: the server starts, refuses vault calls honestly, and never mints', { timeout: 30000 }, async (t) => {
  const svc = await startTestService({});
  t.after(() => svc.close());
  const created = await adminCreate(svc, S.SYNTH_OPENAI);
  const client = spawnMcp(t, svc, '{"format":"dpapi-v1",');
  const result = await initialize(client);
  assert.ok(result.serverInfo, 'the server still comes up loud, not crashed and not silent');
  const status = await client.callTool('cloak_vault_status', {});
  assert.ok(status.parsed.degraded, 'vault status refuses with a degraded marker');
  assert.equal(status.parsed.credentialCount, undefined, 'the refused call yields NO vault data');
  const lookup = await client.callTool('cloak_lookup_reference', { reference: created.reference });
  assert.equal(lookup.parsed.found, null, 'lookup refuses honestly instead of pretending');
  const classify = await client.callTool('classify_reference', { token: created.reference });
  assert.equal(classify.parsed.class, 'ref', 'classification needs no vault and still works');
  const tokenFileNow = fs.readFileSync(client.tokenFile, 'utf8');
  assert.equal(tokenFileNow, '{"format":"dpapi-v1",',
    'the server never repairs or re-mints the corrupt token file — minting is the service boot job, not the MCP server');
  client.assertNoLeaks('corrupt token');
});
}

// ---- skillInstall.test.js ----
{
/** Regression suite (verifier findings 2026-11-22): the `cloak setup` skill auto-load
 *  wiring. Drives the REAL exported functions (installSkillsEverywhere, markSetup,
 *  undoSkillInstall) in a sandbox child process whose USERPROFILE points at a temp dir, so
 *  the setup mark lives in the sandbox and nothing touches PATH, schtasks, or the real
 *  profile. Asserted here:
 *    - the first install backs up pre-existing user content and marks it;
 *    - a re-run overwrites in place WITHOUT stacking a second backup;
 *    - runs ACCUMULATE in the mark, and undo restores the user content across runs;
 *    - a junctioned skills dir is skipped, and nothing lands through it. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { makeTempDir } = require('../helpers/servers');

const ROOT = path.resolve(__dirname, '..', '..');
const REPO_AGENT_SKILL = path.join(ROOT, 'skills', 'cloak-agent', 'SKILL.md');

// One driver process per step: install+record, or undo. Env carries the action so the -e
// script needs no argv gymnastics; the module path comes from the same env.
const DRIVER = `
const fs = require('node:fs');
const path = require('node:path');
const action = JSON.parse(process.env.CLOAK_DRIVER_ACTION);
const mod = require(path.join(process.env.CLOAK_DRIVER_ROOT, 'bin', 'cloak-setup.js'));
if (action.type === 'install') {
  const run = mod.installSkillsEverywhere({ home: action.home });
  mod.markSetup([], 'already', null, [], run);
  const markPath = path.join(action.home, '.cloak', '.setup-mark');
  const mark = fs.existsSync(markPath) ? JSON.parse(fs.readFileSync(markPath, 'utf8')) : null;
  console.log(JSON.stringify({ run, mark }));
} else if (action.type === 'undo') {
  mod.undoSkillInstall();
  console.log(JSON.stringify({ ok: true }));
} else {
  console.log(JSON.stringify({ error: 'unknown action' }));
  process.exit(1);
}
`;

function step(profile, action) {
  const res = spawnSync(process.execPath, ['-e', DRIVER], {
    encoding: 'utf8',
    env: {
      ...process.env,
      USERPROFILE: profile,
      HOME: profile,
      CLOAK_DRIVER_ACTION: JSON.stringify(action),
      CLOAK_DRIVER_ROOT: ROOT,
    },
    windowsHide: true,
    timeout: 30000,
  });
  if (res.status !== 0) throw new Error(`driver step failed (${action.type}): ${res.stderr || res.stdout}`);
  return JSON.parse(res.stdout.trim());
}

function backupsOnDisk(dir, acc = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) backupsOnDisk(p, acc);
    else if (/\.cloak-backup-\d+$/.test(e.name)) acc.push(p);
  }
  return acc;
}

test('first install: backs up pre-existing user content, marks paths, installs in place', () => {
  const profile = makeTempDir('cloak-skill-first-');
  const skillsDir = path.join(profile, '.claude', 'skills');
  const userFile = path.join(skillsDir, 'cloak', 'SKILL.md');
  fs.mkdirSync(path.dirname(userFile), { recursive: true });
  fs.writeFileSync(userFile, 'USER OWNED');

  const { run, mark } = step(profile, { type: 'install', home: profile });

  assert.deepEqual(run.results.map(r => r.skill), ['cloak-agent', 'cloak-setup'], 'both skills install');
  for (const r of run.results) {
    assert.equal(r.result, 'installed', `${r.skill} reports the installed result`);
    assert.ok(r.dest && r.dest.startsWith(skillsDir), `${r.skill} lands inside the profile`);
  }
  assert.equal(mark.createdSkillsDir, false,
    'the seed pre-created the skills dir, so the mark does not claim it');
  assert.deepEqual(mark.skills.sort(), [userFile, path.join(skillsDir, 'cloak-setup', 'SKILL.md')].sort(),
    'the mark lists every installed path');
  assert.equal(mark.skillsRuns.length, 2, 'both skill rows are recorded for the run');
  const entry = mark.skillsRuns.find(r => r.skill === 'cloak-agent').files.find(f => f.path === userFile);
  assert.ok(entry && entry.backup, 'run 1 backs up the pre-existing user file');
  assert.equal(fs.readFileSync(userFile, 'utf8'), fs.readFileSync(REPO_AGENT_SKILL, 'utf8'),
    'the user file is overwritten in place with the shipped skill');
  assert.equal(backupsOnDisk(skillsDir).length, 1, 'exactly one backup exists on disk');
});

test('second install: no backup stacking, runs accumulate, content stays current', () => {
  const profile = makeTempDir('cloak-skill-second-');
  const skillsDir = path.join(profile, '.claude', 'skills');
  const userFile = path.join(skillsDir, 'cloak', 'SKILL.md');
  fs.mkdirSync(path.dirname(userFile), { recursive: true });
  fs.writeFileSync(userFile, 'USER OWNED');
  step(profile, { type: 'install', home: profile });

  const second = step(profile, { type: 'install', home: profile });

  assert.equal(backupsOnDisk(skillsDir).length, 1, 'a re-run does NOT stack a second backup');
  assert.equal(second.mark.skillsRuns.length, 4, 'runs accumulate in the mark (two skill rows per run), newest last');
  assert.equal(second.mark.skills.length, 2, 'the flat installed-path list stays stable');
  const run2row = second.mark.skillsRuns[2];
  assert.equal(run2row.skill, 'cloak-agent', 'the newest rows come last');
  const run2entry = run2row.files.find(f => f.path === userFile);
  assert.equal(run2entry.backup, null, 'a re-run overwrites our own copy without a backup');
  assert.equal(fs.readFileSync(userFile, 'utf8'), fs.readFileSync(REPO_AGENT_SKILL, 'utf8'),
    'the overwrite kept the shipped skill current');
  const run1entry = second.mark.skillsRuns[0].files.find(f => f.path === userFile);
  assert.ok(run1entry.backup, 'the run-1 backup entry survives accumulation');
});

test('created skills dir: recorded as ours, and undo removes it when the revert empties it', () => {
  const profile = makeTempDir('cloak-skill-created-');
  fs.mkdirSync(path.join(profile, '.claude'), { recursive: true });
  const { mark } = step(profile, { type: 'install', home: profile });
  const skillsDir = path.join(profile, '.claude', 'skills');
  assert.equal(mark.createdSkillsDir, true, 'the setup-created skills dir is recorded');
  assert.ok(fs.existsSync(skillsDir), 'the skills dir exists after install');

  step(profile, { type: 'undo' });

  assert.ok(!fs.existsSync(path.join(skillsDir, 'cloak')), 'the cloak skill dir is gone');
  assert.ok(!fs.existsSync(path.join(skillsDir, 'cloak-setup')), 'the cloak-setup skill dir is gone');
  assert.ok(!fs.existsSync(skillsDir), 'undo removes the skills dir setup itself created');
});

test('undo: restores user content across runs, removes our files and emptied dirs, consumes backups', () => {
  const profile = makeTempDir('cloak-skill-undo-');
  const skillsDir = path.join(profile, '.claude', 'skills');
  const userFile = path.join(skillsDir, 'cloak', 'SKILL.md');
  fs.mkdirSync(path.dirname(userFile), { recursive: true });
  fs.writeFileSync(userFile, 'USER OWNED');
  step(profile, { type: 'install', home: profile });
  step(profile, { type: 'install', home: profile });

  step(profile, { type: 'undo' });

  assert.equal(fs.readFileSync(userFile, 'utf8'), 'USER OWNED',
    'undo restores the user content from the run-1 backup, across the later backupless run');
  assert.ok(!fs.existsSync(path.join(skillsDir, 'cloak-setup')), 'the never-user-owned skill dir is gone');
  assert.equal(backupsOnDisk(skillsDir).length, 0, 'backups are consumed, not left behind');
  assert.ok(fs.existsSync(skillsDir), 'the skills dir keeps the restored user content');
});

test('junctioned skills dir: skipped and reported, nothing lands through the link', () => {
  const profile = makeTempDir('cloak-skill-junction-');
  fs.mkdirSync(path.join(profile, '.claude'), { recursive: true });
  const outside = makeTempDir('cloak-skill-outside-');
  const skillsDir = path.join(profile, '.claude', 'skills');
  fs.symlinkSync(outside, skillsDir, process.platform === 'win32' ? 'junction' : 'dir');

  const { run, mark } = step(profile, { type: 'install', home: profile });

  assert.deepEqual(run.results, [{ skill: 'all', result: 'skipped-symlink' }],
    'the whole install is skipped with the symlink reason');
  assert.equal(fs.readdirSync(outside).length, 0, 'no file landed through the link');
  assert.equal(mark.skills.length, 0, 'no installed path is recorded');
});
}

// ---- setupShortcut.test.js ----
{
/** The desktop restart shortcut (owner ask 2026-11-16): one double-click restarts the
 *  Shield on the latest code and opens the dashboard. cloak-setup creates it on every
 *  install; the PowerShell script owns the .lnk itself (it knows its own path and the
 *  runtime it runs under), so the Node side only calls it with the right mode. The runner
 *  is injected here - powershell never runs from the suite.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const {
  installShieldShortcut,
  removeShieldShortcut,
  shieldShortcutArgs,
  RESTART_SCRIPT,
} = require('../../bin/cloak-setup');

test('setup: the desktop restart shortcut runs the shipped restart script', () => {
  assert.ok(fs.existsSync(RESTART_SCRIPT), 'the restart script is in the package');
  const args = shieldShortcutArgs('-InstallShortcut');
  assert.ok(args.includes('-NoProfile'));
  assert.ok(args.includes(RESTART_SCRIPT));
  assert.equal(args[args.length - 1], '-InstallShortcut');

  let seen = null;
  const result = installShieldShortcut({ run: (a) => { seen = a; return 'created'; } });
  assert.equal(result, 'created');
  assert.deepEqual(seen, args);
});

test('setup: uninstall removes the desktop shortcut', () => {
  let seen = null;
  const result = removeShieldShortcut({ run: (a) => { seen = a; return 'removed'; } });
  assert.equal(result, 'removed');
  assert.equal(seen[seen.length - 1], '-RemoveShortcut');
});

test('setup: the desktop shortcut uses the Cloak product name', () => {
  const src = fs.readFileSync(RESTART_SCRIPT, 'utf8');
  assert.match(src, /^\$SHORTCUT_NAME = 'Cloak\.lnk'$/m);
});

test('shield: the restart stops the helper before the controller (no false alarm)', () => {
  const src = fs.readFileSync(RESTART_SCRIPT, 'utf8');
  const helperStop = src.indexOf('Stop-Process -Id $h.ProcessId');
  const controllerStop = src.indexOf('Stop-Process -Id $controllerPid');
  assert.ok(helperStop > -1, 'the helper stop exists');
  assert.ok(controllerStop > -1, 'the controller stop exists');
  assert.ok(helperStop < controllerStop,
    'the helper dies first, so the "your clipboard is NOT protected" balloon cannot fire during a planned restart');
  const nonAscii = [...src].filter((c) => c.charCodeAt(0) > 127).length;
  assert.equal(nonAscii, 0, 'the script stays pure ASCII (Windows PowerShell 5.1 reads BOM-less UTF-8 as ANSI)');
});
}

// ---- update route (the Shield tray installs again, one UAC) ----
{
const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminFetch } = require('../helpers/servers');

/** /admin/update/run was the silent SYSTEM lane. It is closed: the route answers an
 *  honest 410 pointing at the shield tray, and never runs an installer in tests. */

test('update route: the silent service lane answers 410 pointing at the tray', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  for (const scope of ['admin', 'page']) {
    const res = scope === 'admin'
      ? await adminFetch(svc, 'POST', '/admin/update/run', { body: '{}' })
      : await fetch(`${svc.baseUrl}/admin/update/run`, {
        method: 'POST',
        headers: { authorization: `Bearer ${svc.pageToken}`, 'content-type': 'application/json' },
        body: '{}',
      });
    assert.equal(res.status, 410, `${scope} gets the closed-lane answer`);
    const body = await res.json();
    assert.equal(body.error, 'update_lane_closed');
    assert.match(body.hint, /tray/i, 'the hint points at the tray');
  }
});

test('update route: mcp and shield tokens may not reach it (page/admin only)', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const res = await adminFetch(svc, 'POST', '/admin/update/run', { body: '{}', headers: { authorization: `Bearer ${svc.shieldToken}` } });
  assert.equal(res.status, 403);
});
}
