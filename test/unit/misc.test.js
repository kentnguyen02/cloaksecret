'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: envGrammarAgreement.test.js, kebabSurvive.test.js, oauthMcpRule.test.js, shieldInstanceLock.test.js, shieldLaunchPaths.test.js, shortcutResolver.test.js, stepcodePair.test.js, switchboard.test.js

// ---- envGrammarAgreement.test.js ----
{
// Executable encoding of a failure mode the 2026-12-05 ablation reproduced 3 of 9 times:
// a fix applied to ONE env-line matcher leaves the sibling matchers behind. The three sites
// that decide what an env line is today disagree about the `export ` prefix:
//   - extractEnv (appInventory.js ~257): rejects `export NAME=value` (the reported gap)
//   - the insert guard (~1531) and envMarker (~1550): regex-built `^\s*NAME\s*=` and also reject it,
//     so an insert into an export-prefixed .env appends a duplicate plain var instead of
//     answering 'env-var-exists'
//   - slotShape's env branch already accepts `(?:export\s+)?`, which is why a row appears with
//     zero keys instead of not appearing at all
// Todo tests run but do not fail the suite and flip the moment the grammar converges; delete the
// todo flag together with the fix, never before.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { extractEnv, insertProviderEntry } = require('../../src/cloak-core/appInventory');
const SYNTH_OPENROUTER = 'sk-or-v1-' + 'a'.repeat(64);

test('env grammar extracts an active export-prefixed key', () => {
  const rows = extractEnv('export OPENROUTER_API_KEY=' + SYNTH_OPENROUTER);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].context, 'OPENROUTER_API_KEY');
  assert.equal(rows[0].value, SYNTH_OPENROUTER);
});

test('env grammar: consumer insertion refuses an existing export-prefixed key without changing files', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-export-env-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const env = path.join(root, '.env');
  const yaml = path.join(root, 'config.yaml');
  const originalEnv = 'export OPENROUTER_API_KEY=' + SYNTH_OPENROUTER + '\n';
  const originalYaml = 'providers:\n';
  fs.writeFileSync(env, originalEnv);
  fs.writeFileSync(yaml, originalYaml);
  const result = insertProviderEntry([
    { format: 'env', path: env, root }, { format: 'yaml', path: yaml, root },
  ], {
    providerId: 'openrouter', providerName: 'OpenRouter', envVar: 'OPENROUTER_API_KEY',
    reference: 'CLOAK_REF_OPENROUTER_' + '0'.repeat(32), proxyUrl: 'http://127.0.0.1:8787/proxy/v1',
  });
  assert.equal(result.reason, 'env-var-exists');
  assert.equal(fs.readFileSync(env, 'utf8'), originalEnv);
  assert.equal(fs.readFileSync(yaml, 'utf8'), originalYaml);
});

test('env grammar pairs an export-prefixed commented endpoint with its key', () => {
  const rows = extractEnv([
    'export OPENROUTER_API_KEY=' + SYNTH_OPENROUTER,
    '# export OPENROUTER_BASE_URL=https://openrouter.ai/api/v1',
  ].join('\n'));
  assert.equal(rows.length, 1);
  assert.equal(rows[0].baseUrl, 'https://openrouter.ai/api/v1');
  assert.equal(rows[0].baseUrlWeak, true);
  assert.equal(rows[0].baseUrlLine, '# export OPENROUTER_BASE_URL=https://openrouter.ai/api/v1');
});
}

// ---- kebabSurvive.test.js ----
{
// C1 (owner bug 2026-12-02): the open ⋯ menu's identity survives deck rebuilds. The
// pure helper decides whether an open menu id is worth restoring after a rebuild.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const composerSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
const pureStart = composerSrc.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
const pureEnd = composerSrc.indexOf('// ---- end pure-logic (unit-tested) ----');
assert.ok(pureStart !== -1 && pureEnd > pureStart, 'the pure-logic block exists in composer.js');
const { survivesRebuild } =
  new Function(composerSrc.slice(pureStart, pureEnd) + '\nreturn { survivesRebuild };')();

test('an open menu id present in the rebuilt deck is restored', () => {
  assert.equal(survivesRebuild('cred:abc', ['key:1', 'cred:abc']), 'cred:abc');
  assert.equal(survivesRebuild('key:42', ['key:42']), 'key:42');
});

test('an open menu whose row vanished stays closed (no resurrection)', () => {
  assert.equal(survivesRebuild('cred:gone', ['key:1']), null);
  assert.equal(survivesRebuild(null, ['key:1']), null);
  assert.equal(survivesRebuild(undefined, ['key:1']), null);
});

test('an empty rebuilt deck closes the menu', () => {
  assert.equal(survivesRebuild('cred:abc', []), null);
  assert.equal(survivesRebuild('cred:abc', undefined), null);
});
}

// ---- oauthMcpRule.test.js ----
{
// Two design decision from the 2026-12-03 machine review:
//
// (1) OAuth BLOCK SHAPE (item 1, option B): a block that declares itself OAuth — an
//     oauth-valued auth_method, a type:'oauth', or access_token/refresh_token siblings —
//     is account material. The vendor issues and rotates those tokens; no app row may
//     exist for them, and cloaking one would corrupt the app's own session store. A
//     field holding a vault REF stays visible (it is a deliberate pointer). A block
//     whose auth_method is NOT oauth-ish (e.g. 'bearer') with a real api_key stays
//     visible: the shape rule must not eat plain bearer keys.
//
// (2) MCP DISTINCTION (item 2, option C): MCP server env keys are a distinct class —
//     never app API-key rows, never cloakable by the app flow (the server process reads
//     its env directly, a reference would 401). They leave the matrix with a recorded
//     drop reason; the doctor check is their visibility surface.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanApps } = require('../../src/cloak-core/appInventory');

const VAULT = { referenceToRecord: new Map(), valuesToReference: new Map(), upstreamByReference: new Map() };

function scan(t, files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'oauth-mcp-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const [rel, content] of Object.entries(files)) {
    const p = path.join(root, ...rel.split('/'));
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
  }
  return scanApps(VAULT, { roots: [root], keyIdSecret: Buffer.alloc(32, 1) });
}

const JWT = (n) => `eyJhbGciOiJIUzI1NiJ9.${'A'.repeat(n)}.sig`;

test('oauth block shape: the nous session block produces no rows (agent_key, auth_method)', (t) => {
  const out = scan(t, {
    'AppData/Local/hermes/auth.json': JSON.stringify({
      providers: {
        nous: {
          auth_method: 'oauth_agent_key',
          access_token: JWT(400),
          refresh_token: 'rt_07idemo00000000000000000000000000000',
          client_id: 'hermes-cli',
          portal_base_url: 'https://portal.nousresearch.example',
          inference_base_url: 'https://inference-api.nousresearch.example/v1',
          scope: 'inference',
          agent_key: JWT(400),
          agent_key_expires_at: '2026-12-10T00:00:00Z',
        },
      },
      credential_pool: {
        nous: [{ label: 'nous connect', agent_key: JWT(400), auth_method: 'oauth_agent_key' }],
      },
    }),
  });
  const hermes = out.apps.find(a => a.id === 'hermes');
  assert.ok(hermes, 'hermes is in the scan output');
  const keys = hermes.configs.flatMap(c => c.keys || []);
  assert.equal(keys.length, 0, 'an oauth-shaped block is account material — no rows at all');
});

test('oauth block shape: a REF inside an oauth block stays visible (a deliberate pointer)', (t) => {
  const out = scan(t, {
    'AppData/Local/hermes/auth.json': JSON.stringify({
      pool: [{ label: 'vaulted', auth_method: 'oauth_agent_key', secret: 'CLOAK_REF_GENERIC_aabbccddeeff00112233445566778899' }],
    }),
  });
  const hermes = out.apps.find(a => a.id === 'hermes');
  const keys = hermes.configs.flatMap(c => c.keys || []);
  assert.equal(keys.length, 1, 'a vault reference is not account material');
  assert.equal(keys[0].kind, 'ref');
});

test('oauth block shape: a bearer block with a real api_key stays visible', (t) => {
  const out = scan(t, {
    'AppData/Local/hermes/auth.json': JSON.stringify({
      plain: { auth_method: 'bearer', api_key: 'sk-abcdefghijklmnopqrstuvwxyz012345' },
    }),
  });
  const hermes = out.apps.find(a => a.id === 'hermes');
  const keys = hermes.configs.flatMap(c => c.keys || []);
  assert.equal(keys.length, 1, 'the shape rule must not eat plain bearer keys');
  assert.equal(keys[0].context, 'plain.api_key');
});

test('mcp distinction: toml mcp env keys leave the matrix, recorded as mcp-server-env drops', (t) => {
  const out = scan(t, {
    '.codex/config.toml': [
      '[model_providers.berget]',
      'name = "Berget"',
      'base_url = "https://api.berget.example/v1"',
      'api_key = "bk_abcdefghijklmnop"',
      '',
      '[mcp_servers.promptledger.env]',
      'PROMPTLEDGER_API_KEY = "plk_abcdefghijkl"',
      '',
    ].join('\n'),
  });
  const codex = out.apps.find(a => a.id === 'codex');
  assert.ok(codex, 'codex is in the scan output');
  const keys = codex.configs.flatMap(c => c.keys || []);
  const pl = keys.find(k => /PROMPTLEDGER/i.test(k.context));
  assert.equal(pl, undefined, 'an MCP server env key is never an app API-key row');
  assert.ok(keys.some(k => /model_providers\.berget\.api_key/.test(k.context)), 'a real provider key still rows');
  assert.ok(codex.excluded.some(e => e.reason === 'mcp-server-env'),
    'the drop is recorded for coverage, not swallowed');
});

test('mcp distinction: json mcpServers subtrees leave the matrix too (claude code .claude.json)', (t) => {
  const out = scan(t, {
    '.claude.json': JSON.stringify({
      mcpServers: {
        promptledger: { command: 'node', env: { PROMPTLEDGER_API_KEY: 'plk_abcdefghijkl' } },
      },
    }),
  });
  const cc = out.apps.find(a => a.id === 'claude-code');
  assert.ok(cc, 'claude code is in the scan output');
  const keys = cc.configs.flatMap(c => c.keys || []);
  assert.equal(keys.length, 0, 'a mcpServers env key is never an app API-key row — json or toml alike');
  assert.ok(cc.excluded.some(e => e.reason === 'mcp-server-env'), 'the drop is recorded');
  const hit = (out.mcpExposure || []).find(e => /PROMPTLEDGER/i.test(e.context));
  assert.ok(hit, 'the doctor exposure list still reports it');
  assert.equal(hit.kind, 'raw');
});

test('mcp distinction: the scan carries the exposure list for the doctor', (t) => {
  const out = scan(t, {
    '.codex/config.toml': [
      '[mcp_servers.promptledger.env]',
      'PROMPTLEDGER_API_KEY = "plk_abcdefghijkl"',
      '',
    ].join('\n'),
  });
  assert.ok(Array.isArray(out.mcpExposure), 'scanApps exposes the mcp findings');
  const hit = out.mcpExposure.find(e => /PROMPTLEDGER/i.test(e.context));
  assert.ok(hit, 'the plaintext mcp key is reported');
  assert.equal(hit.kind, 'raw', 'raw plaintext values are the exposure');
  assert.match(hit.rel, /config\.toml$/);
});
}

// ---- shieldInstanceLock.test.js ----
{
/**
 * P2 audit (single-instance lock TOCTOU): the lock used to be exists->read->write with
 * no exclusive create, so two concurrent starts could BOTH win (each overwrote the
 * other's pid), and a stale file blocked nothing reliably. acquireInstanceLock now
 * creates the file with 'wx' (atomic: exactly one starter wins) and takes over only a
 * verified-stale file.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { acquireInstanceLock } = require('../../src/shield/run');
const { makeTempDir } = require('../helpers/servers');

const lockPath = (dir) => path.join(dir, 'shield.pid');

/** A live pid that is not this process (a short-lived child held open for the test). */
async function withLiveForeignPid(fn) {
  const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 8000)'], { windowsHide: true });
  try {
    await new Promise((r) => setTimeout(r, 150)); // let it come up
    return await fn(child.pid);
  } finally {
    try { child.kill(); } catch { /* already gone */ }
  }
}

test('lock: a fresh dir acquires, and release removes the file', async () => {
  const dir = makeTempDir('lock-fresh-');
  const lock = acquireInstanceLock(dir);
  assert.equal(lock.ok, true);
  assert.equal(fs.readFileSync(lockPath(dir), 'utf8'), String(process.pid));
  lock.release();
  assert.ok(!fs.existsSync(lockPath(dir)), 'release removed the lock file');
  assert.equal(acquireInstanceLock(dir).ok, true, 'reacquire after release works');
});

test('lock: a LIVE foreign holder makes the acquire lose (reported, never overwritten)', async () => {
  const dir = makeTempDir('lock-live-');
  await withLiveForeignPid(async (pid) => {
    fs.writeFileSync(lockPath(dir), String(pid));
    const lock = acquireInstanceLock(dir);
    assert.equal(lock.ok, false, 'a live holder is never displaced');
    assert.equal(lock.pid, pid);
  });
});

test('lock: a stale file with a DEAD pid is taken over', async () => {
  const dir = makeTempDir('lock-stale-');
  await withLiveForeignPid(async (pid) => {
    fs.writeFileSync(lockPath(dir), String(pid));
  });
  // The child above has exited: its pid is now dead, the file is stale.
  const pid = parseInt(fs.readFileSync(lockPath(dir), 'utf8'), 10);
  const lock = acquireInstanceLock(dir);
  assert.equal(lock.ok, true, `stale takeover wins (dead pid ${pid})`);
  lock.release();
});

test('lock: a garbage file is taken over too', () => {
  const dir = makeTempDir('lock-garbage-');
  fs.writeFileSync(lockPath(dir), 'not-a-pid at all');
  const lock = acquireInstanceLock(dir);
  assert.equal(lock.ok, true);
  lock.release();
});

test('lock: the create is EXCLUSIVE — a racer that wins the create makes us lose (the old TOCTOU interleaving)', async () => {
  const dir = makeTempDir('lock-race-');
  await withLiveForeignPid(async (foreignPid) => {
    const realWrite = fs.writeFileSync;
    let raced = false;
    fs.writeFileSync = function patched(p, data, opts) {
      if (String(p).endsWith('shield.pid') && !raced && !fs.existsSync(p)) {
        // Deterministically reproduce the interleaving the old exists->write window
        // allowed: another starter wins the create right before ours. After this, the
        // old code blindly overwrote the racer's pid and "won" too; the exclusive
        // create must fail instead and re-check who actually holds the lock.
        raced = true;
        realWrite(p, String(foreignPid));
      }
      return realWrite(p, data, opts);
    };
    try {
      const lock = acquireInstanceLock(dir);
      assert.equal(lock.ok, false, 'the racer holds the lock - we lose instead of overwriting');
      assert.equal(lock.pid, foreignPid, 'the loser reports the real holder');
      assert.equal(fs.readFileSync(lockPath(dir), 'utf8'), String(foreignPid),
        'the holder\'s pid survived (never overwritten by the loser)');
    } finally {
      fs.writeFileSync = realWrite;
    }
  });
});
}

// ---- shieldLaunchPaths.test.js ----
{
/** Deployment regression 2026-11-22: after the SYSTEM deploy the Shield toggle returned 503
 *  because the launch VBS named the SYSTEM-only app copy and node, which the owner's limited
 *  token task cannot read (EPERM). A deployed service must emit the owner-readable node from
 *  the login Startup VBS and the repo named by the installer stamp. A repo run must not move. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { startService, ownerNodeFromStartupVbs, shieldWrapperFileContent } = require('../../src/service/server');
const { resolveOwnerSid } = require('../../src/service/shieldTask');
const { makeTempDir, adminFetch } = require('../helpers/servers');

const OWNER_NODE = 'C:\\Users\\Demo\\AppData\\Roaming\\nvm\\v20.19.0\\node.exe';
const SYSTEM_NODE = 'C:\\ProgramData\\Cloak\\node.exe';

function writeJson(p, obj) {
  fs.writeFileSync(p, JSON.stringify(obj));
}

function startupVbs(node, cloakJs) {
  const line = (args) => `sh.Run "${args.replace(/"/g, '""')}", 0, False`;
  const cmd = `"${node}" "${cloakJs}" --port 8787`;
  return `Set sh = CreateObject("WScript.Shell")\r\n${line(cmd)}\r\n`;
}

function readWrapper(dataDir) {
  return fs.readFileSync(path.join(dataDir, 'shield-launch.vbs'), 'utf16le').replace(/^\uFEFF/, '');
}

const quickRunner = {
  query: async () => ({ ok: false }),
  create: async () => ({ ok: true }),
  start: async () => ({ ok: true }),
};

async function toggleOn(dataDir, overrides) {
  const svc = await startService({
    port: 0,
    dataDir,
    quiet: true,
    demo: true,
    shieldTaskRunner: quickRunner,
    shieldStartTimeoutMs: 1,
    shieldStartPollMs: 1,
    ...overrides,
  });
  try {
    svc.baseUrl = `http://127.0.0.1:${svc.port}`;
    const res = await adminFetch(svc, 'POST', '/admin/shield/toggle', { body: JSON.stringify({ on: true }) });
    assert.equal(res.status, 503, 'no pid appears in this stub run; the wrapper is written before the poll');
    return readWrapper(dataDir);
  } finally {
    await svc.close();
  }
}

test('ownerNodeFromStartupVbs: decodes the doubled quotes of the Run line', () => {
  const cloakJs = 'D:\\sample workspace\\cloak-api\\bin\\cloak.js';
  assert.equal(ownerNodeFromStartupVbs(startupVbs(OWNER_NODE, cloakJs)), OWNER_NODE);
  assert.equal(ownerNodeFromStartupVbs('\uFEFF' + startupVbs(OWNER_NODE, cloakJs)), OWNER_NODE, 'a BOM is tolerated');
  assert.equal(ownerNodeFromStartupVbs('Set sh = CreateObject("WScript.Shell")\r\n'), null, 'no Run line, no node');
  assert.equal(ownerNodeFromStartupVbs('sh.Run "not-a-node.exe", 0, False'), null, 'a non-node first token is rejected');
});

test('deployed wrapper names the owner node and the stamped repo, never the SYSTEM copy', async () => {
  const dataDir = makeTempDir('cloak-shield-path-');
  const appRoot = makeTempDir('cloak-shield-app-');
  const repo = makeTempDir('cloak-shield-repo-');
  writeJson(path.join(appRoot, '.deploy-repo'), { repo });
  const vbsDir = makeTempDir('cloak-shield-vbs-');
  const vbsPath = path.join(vbsDir, 'CloakService.vbs');
  fs.writeFileSync(vbsPath, startupVbs(OWNER_NODE, path.join(repo, 'bin', 'cloak.js')));

  const wrapper = await toggleOn(dataDir, { repoRoot: appRoot, ownerStartupVbsPath: vbsPath });
  assert.ok(wrapper.includes(OWNER_NODE), `owner node is in the wrapper (got ${wrapper})`);
  assert.ok(wrapper.includes(path.join(repo, 'bin', 'cloak.js')), `stamped repo cloak.js is in the wrapper (got ${wrapper})`);
  assert.ok(!wrapper.includes(SYSTEM_NODE), 'the SYSTEM node path is gone');
  assert.ok(!wrapper.includes(appRoot), 'the SYSTEM-only app copy is gone');
});

test('repo-run wrapper stays byte-identical: service node and local repo', async () => {
  const dataDir = makeTempDir('cloak-shield-dev-');
  const wrapper = await toggleOn(dataDir, {});
  const repoRoot = path.resolve(__dirname, '..', '..');
  assert.equal(wrapper, shieldWrapperFileContent(process.execPath, path.join(repoRoot, 'bin', 'cloak.js')),
    'no stamp means process.execPath and repoRoot, exactly as before');
});

test('resolveOwnerSid cache is keyed by owner profile: two owners get different SIDs', () => {
  const cp = require('node:child_process');
  const realExecFileSync = cp.execFileSync;
  const sidA = 'S-1-5-21-100-200-300-1001';
  const sidB = 'S-1-5-21-100-200-300-1002';
  const profileList = [
    `HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\${sidA}`,
    '    ProfileImagePath    REG_SZ    C:\\Users\\alice',
    `HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\${sidB}`,
    '    ProfileImagePath    REG_SZ    C:\\Users\\bob',
  ].join('\r\n');
  let queries = 0;
  resolveOwnerSid.cache = null;
  try {
    cp.execFileSync = () => { queries++; return Buffer.from(profileList); };
    const alice = 'C:\\Users\\alice';
    const bob = 'C:\\Users\\bob';

    const first = resolveOwnerSid({}, { ownerProfile: alice });
    assert.equal(first, sidA, 'the first owner resolves to its own SID');
    const cached = resolveOwnerSid({}, { ownerProfile: alice });
    assert.equal(cached, sidA, 'the same owner reuses its cached SID');
    assert.equal(queries, 1, 'a cache hit makes no registry call');

    const other = resolveOwnerSid({}, { ownerProfile: bob });
    assert.equal(other, sidB, 'a second owner gets its own SID, not the first owner cached one');
    assert.equal(queries, 2, 'a different owner forces a fresh registry lookup');
  } finally {
    cp.execFileSync = realExecFileSync;
    resolveOwnerSid.cache = null;
  }
});
}

// ---- shortcutResolver.test.js ----
{
// Drop resolver (owner add-and-reload, build item 4): POST /admin/apps/resolve-shortcut
// classifies the dropped file — .lnk bytes resolve through the PowerShell seam
// (WScript.Shell CreateShortcut -> TargetPath), no target = 'uwp'; a bare .exe resolves
// from its name alone; anything else is 'unknown'. configCandidates: exe base name
// matching a catalog row's bins puts that row's homes first, else name-match
// %LOCALAPPDATA%/<name>, %APPDATA%/<name>, ~/.config/<name>, ~/<name>, plus the
// beside-the-exe portable dir — existing dirs only, best first.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { startTestService, adminFetch } = require('../helpers/servers');

const WIN = process.platform === 'win32';

function tmp(t, prefix = 'shortcut-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Name-match dirs read %LOCALAPPDATA%/%APPDATA%/home — point them at fresh temp dirs so
 *  a real hermes/claude/Teams install on the test machine can never leak into the list. */
function isolatedEnv(t) {
  const local = tmp(t, 'shortcut-local-');
  const roam = tmp(t, 'shortcut-roam-');
  const prof = tmp(t, 'shortcut-prof-');
  const prev = { LOCALAPPDATA: process.env.LOCALAPPDATA, APPDATA: process.env.APPDATA, USERPROFILE: process.env.USERPROFILE };
  process.env.LOCALAPPDATA = local;
  process.env.APPDATA = roam;
  process.env.USERPROFILE = prof;
  t.after(() => {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  });
  return { local, roam, prof };
}

function resolve(svc, name, bytes) {
  return adminFetch(svc, 'POST', '/admin/apps/resolve-shortcut', {
    body: JSON.stringify({ name, base64: bytes ? Buffer.from(bytes).toString('base64') : '' }),
  });
}

/** Create a real .lnk via PowerShell's own WScript.Shell. target '' = a UWP shortcut. */
function makeLnk(file, target) {
  const q = (s) => "'" + String(s).replace(/'/g, "''") + "'";
  const script = `$s = New-Object -ComObject WScript.Shell; $sc = $s.CreateShortcut(${q(file)}); $sc.TargetPath = ${q(target)}; $sc.Save()`;
  const res = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
    { timeout: 30000, windowsHide: true, encoding: 'utf8' });
  assert.equal(res.status, 0, 'the fixture shortcut is created by PowerShell: ' + (res.stderr || ''));
  return fs.readFileSync(file);
}

test('resolver: Vietnamese shortcut targets preserve the original directory and app name', { skip: !WIN }, async (t) => {
  // Windows runners can expose TEMP via an 8.3 alias that Shell expands.
  const work = fs.realpathSync.native(tmp(t, 'shortcut-utf8-'));
  const dir = path.join(work, "O'Brien - Biên Hòa");
  fs.mkdirSync(dir);
  const target = path.join(dir, 'Ứng dụng.exe');
  fs.writeFileSync(target, 'MZ');
  const file = path.join(work, 'Demo.lnk');
  // WScript.Shell cannot set a target outside the current ANSI code page.
  const script = `
    $ErrorActionPreference = 'Stop'
    (New-Object -ComObject WScript.Shell).CreateShortcut($env:TEST_LINK_FILE).Save()
    $folder = (New-Object -ComObject Shell.Application).Namespace($env:TEST_LINK_DIR)
    $link = $folder.ParseName('Demo.lnk').GetLink
    $link.Path = $env:TEST_LINK_TARGET
    $link.Save($env:TEST_LINK_FILE)
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    [Console]::Write($folder.ParseName('Demo.lnk').GetLink.Path)
  `;
  const fixture = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
    env: { ...process.env, TEST_LINK_DIR: work, TEST_LINK_FILE: file, TEST_LINK_TARGET: target },
    timeout: 30000, windowsHide: true, encoding: 'utf8',
  });
  assert.equal(fixture.status, 0, fixture.stderr);
  assert.equal(path.basename(fixture.stdout), 'Ứng dụng.exe');
  assert.equal(fs.realpathSync.native(fixture.stdout), fs.realpathSync.native(target));
  const bytes = fs.readFileSync(file);
  isolatedEnv(t);
  const svc = await startTestService({ appScanRoots: [work] });
  t.after(() => svc.close());
  const res = await resolve(svc, 'Demo.lnk', bytes);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.exeName, 'Ứng dụng');
  assert.equal(fs.realpathSync.native(body.targetPath), fs.realpathSync.native(target));
  assert.equal(fs.realpathSync.native(body.installDir), fs.realpathSync.native(dir));
});

test('resolver: a real .lnk round-trips through the PowerShell seam (win32)', { skip: !WIN }, async (t) => {
  const work = tmp(t, 'shortcut-lnk-');
  const exeDir = path.join(work, 'bin');
  fs.mkdirSync(exeDir);
  const target = path.join(exeDir, 'claude.exe');
  fs.writeFileSync(target, 'MZ');
  const lnkBytes = makeLnk(path.join(work, 'Claude Code.lnk'), target);

  // Name-match dirs: LOCALAPPDATA/APPDATA/home point at temp dirs for determinism.
  const { local } = isolatedEnv(t);
  const localApp = path.join(local, 'claude');
  fs.mkdirSync(localApp);

  const root = tmp(t, 'shortcut-root-');
  const catalogHome = path.join(root, '.claude'); // the catalog row's home for bins ['claude']
  fs.mkdirSync(catalogHome);
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());

  const res = await resolve(svc, 'Claude Code.lnk', lnkBytes);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.kind, 'lnk');
  // WScript can expand the 8.3 alias of the runner's temp directory.
  const canonical = (p) => fs.realpathSync.native(p);
  assert.equal(canonical(body.targetPath), canonical(target), 'WScript.Shell TargetPath round-trips');
  assert.equal(canonical(body.installDir), canonical(exeDir));
  assert.equal(body.exeName, 'claude');
  assert.ok(Array.isArray(body.configCandidates));
  for (const c of body.configCandidates) assert.ok(fs.existsSync(c), 'existing dirs only: ' + c);
  // bins-match homes first, then name-match dirs, then beside-the-exe.
  assert.deepEqual(body.configCandidates.map(canonical), [catalogHome, localApp, exeDir].map(canonical), 'best first');
});

test('resolver: a targetless .lnk is a UWP shortcut', { skip: !WIN }, async (t) => {
  isolatedEnv(t);
  const work = tmp(t, 'shortcut-uwp-');
  const lnkBytes = makeLnk(path.join(work, 'Teams.lnk'), '');
  const svc = await startTestService();
  t.after(() => svc.close());
  const body = await (await resolve(svc, 'Teams.lnk', lnkBytes)).json();
  assert.equal(body.ok, true);
  assert.equal(body.kind, 'uwp', 'no target = uwp');
  assert.ok(!('targetPath' in body));
  assert.deepEqual(body.configCandidates, [], 'a UWP shortcut names no exe');
});

test('resolver: a dropped .exe resolves from its name alone; anything else is unknown', async (t) => {
  const root = tmp(t, 'shortcut-root2-');
  const { local } = isolatedEnv(t);
  const home = path.join(root, 'AppData', 'Local', 'hermes'); // the catalog home for bins ['hermes']
  fs.mkdirSync(home, { recursive: true });
  const localHermes = path.join(local, 'hermes'); // NOT created: name-match is existing-dirs-only
  const svc = await startTestService({ appScanRoots: [root] });
  t.after(() => svc.close());

  const exe = await (await resolve(svc, 'hermes.exe', null)).json();
  assert.equal(exe.ok, true);
  assert.equal(exe.kind, 'exe');
  assert.equal(exe.exeName, 'hermes');
  assert.ok(!('targetPath' in exe) && !('installDir' in exe), 'a bare .exe knows no location');
  assert.deepEqual(exe.configCandidates, [home], 'catalog home first; a missing name-match dir never appears');
  assert.ok(!exe.configCandidates.includes(localHermes));

  const other = await (await resolve(svc, 'readme.txt', Buffer.from('hi'))).json();
  assert.equal(other.ok, true);
  assert.equal(other.kind, 'unknown');
  assert.deepEqual(other.configCandidates, []);
});

test('resolver: junk input is refused, and the .lnk temp file never survives', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const res = await resolve(svc, 'x.lnk', null);
  assert.equal(res.status, 400);
  const body = await res.json();
  assert.equal(body.ok, false);
  assert.equal(body.error, 'invalid_shortcut', 'zero shortcut bytes resolve to nothing');
  const leftovers = fs.readdirSync(svc.dataDir).filter(n => /^resolve-.*\.lnk$/.test(n));
  assert.deepEqual(leftovers, [], 'the temp .lnk is deleted either way');
});
}

// ---- stepcodePair.test.js ----
{
// StepCode cross-file pair (owner machine 2026-12-03): provider keys live in auth.json,
// the matching endpoints live in models.json, joined by the exact provider id. The scan's
// joins are the write's joins, so the bridge is proven only when the endpoint block
// declares an OpenAI-compatible/completions api or a model list — a SaaS endpoint never
// bridges. The oauth account block (type:'oauth') is never key evidence.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanApps } = require('../../src/cloak-core/appInventory');

const VAULT = { referenceToRecord: new Map(), valuesToReference: new Map(), upstreamByReference: new Map() };

function tmpRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'stepcode-'));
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

function scan(rootDir, approved = false) {
  const extraEntries = approved ? [{ id: 'ext-stepcode', dir: path.join(rootDir, '.stepcode'), name: 'stepcode',
    provenance: 'owner', pickable: true, multiProvider: true, write: 'unsupported' }] : [];
  return scanApps(VAULT, { roots: [rootDir], keyIdSecret: Buffer.alloc(32, 1), extraEntries });
}

const AUTH = JSON.stringify({
  'stepfun-step-plan': { type: 'api_key', key: '1VKOwJvXqZmNpLrTsYuHbGcFeDdAxSzQwErTyUiOpAsDfGhJkLzXcVbNm1234567' },
  'api.howtofix.id': { type: 'api_key', key: 'hwfx_9f8e7d6c5b4a3210fedcba9876543210ab' },
  step: { type: 'oauth', access: '1j8DqWeRtYuIoPasDfGhJkLzXcVbNmQwErTyUiOpAsDfGhJkLzX', refresh: 'step_refresh_tial', profile: 'step_plan_oversea', uid: '439403872910655488' },
});
const MODELS = JSON.stringify({
  providers: {
    'stepfun-step-plan': { api: 'openai-completions', name: 'StepFun Step Plan (China)', baseUrl: 'https://api.stepfun.com/step_plan/v1', models: ['step-3'] },
    'api.howtofix.id': { api: 'openai-completions', name: 'emma', baseUrl: 'https://api.howtofix.id/v1', models: ['emma-1'] },
  },
});

test('cross-file: keys in auth.json join their endpoints in models.json by provider id', (t) => {
  const root = tmpRoot(t);
  write(root, { '.stepcode/auth.json': AUTH, '.stepcode/models.json': MODELS });
  const out = scan(root, true);
  const row = out.apps.find(a => a.id === 'ext-stepcode');
  assert.ok(row, 'the app is listed with no catalog row');
  assert.equal(row.evidence.pairProven, true, 'the provider-id join proves the pair');
  assert.equal(row.state, 'actionable', 'a proven pair is tickable');
  const keys = row.configs.flatMap(c => c.keys || []);
  assert.equal(keys.length, 2, 'both provider keys, never the oauth block');
  const sf = keys.find(k => k.context === 'stepfun-step-plan.key');
  assert.ok(sf, 'the structural api_key block is key evidence');
  assert.equal(sf.baseUrl, 'https://api.stepfun.com/step_plan/v1', 'the endpoint came from models.json');
  assert.equal(sf.provider, 'stepfun', 'the vendor chip derives from the bridged endpoint');
  assert.equal(sf.status, 'raw');
  const hw = keys.find(k => k.context === 'api.howtofix.id.key');
  assert.ok(hw);
  assert.equal(hw.baseUrl, 'https://api.howtofix.id/v1');
  assert.equal(hw.provider, 'howtofix');
});

test('cross-file: the oauth account block contributes no key rows', (t) => {
  const root = tmpRoot(t);
  write(root, { '.stepcode/auth.json': AUTH, '.stepcode/models.json': MODELS });
  const keys = scan(root, true).apps.find(a => a.id === 'ext-stepcode').configs.flatMap(c => c.keys || []);
  for (const k of keys) {
    assert.ok(!/access|refresh|uid|profile/i.test(k.context), `no account field leaks: ${k.context}`);
  }
});

test('cross-file: a SaaS endpoint block never bridges (no AI markers)', (t) => {
  const root = tmpRoot(t);
  write(root, {
    '.billtool/auth.json': JSON.stringify({ stripe: { type: 'api_key', key: 'sk_live_51H8xYabcdefghijklmnop' } }),
    '.billtool/models.json': JSON.stringify({ providers: { stripe: { baseUrl: 'https://api.stripe.com/v1' } } }),
  });
  assert.equal(scan(root).apps.length, 0, 'a SaaS endpoint never proves an AI pair');
});

test('cross-file: an oauth-only key file with no endpoint stays invisible', (t) => {
  const root = tmpRoot(t);
  write(root, { '.stepcode/auth.json': AUTH });
  assert.equal(scan(root).apps.length, 0, 'no endpoint, no pair, no row');
});
}

// ---- switchboard.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

// The switchboard model is the contract between live scan data (GET /admin/apps/scan)
// and the App Connect Switchboard DOM (keycaps, tier chips, focused deck). Same
// extraction style as appRowChip.test.js: the pure block must stay DOM-free.
const composerSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
const pureStart = composerSrc.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
const pureEnd = composerSrc.indexOf('// ---- end pure-logic (unit-tested) ----');
assert.ok(pureStart !== -1 && pureEnd > pureStart, 'the pure-logic block exists in composer.js');
const { switchboardModel } =
  new Function(composerSrc.slice(pureStart, pureEnd) + '\nreturn { switchboardModel };')();

const OPTS = { picked: new Set(), focusedId: null, tierFilter: 'all' };
function app(over) {
  return Object.assign({
    id: 'a1', name: 'App', icon: '<svg/>', tier: 'builtin', configEditable: true,
    state: 'actionable', missing: false, pickable: true, configs: [],
  }, over);
}

test('keycaps follow scan order, missing apps trail as ghosts', () => {
  const apps = [
    app({ id: 'm1', name: 'Gone', missing: true }),
    app({ id: 'b', name: 'Bee' }),
    app({ id: 'm2', name: 'Vanished', missing: true }),
    app({ id: 'a', name: 'Ay' }),
  ];
  const m = switchboardModel(apps, OPTS);
  assert.deepEqual(m.keycaps.map(k => k.id), ['b', 'a', 'm1', 'm2']);
  assert.deepEqual(m.keycaps.map(k => k.ghost), [false, false, true, true]);
  assert.equal(m.keycaps[0].name, 'Bee');
  assert.equal(m.keycaps[0].icon, '<svg/>');
  assert.equal(m.keycaps[2].tierReason, null);
});

test('keycaps: selectable is false for uncloak, missing, and unpickable rows', () => {
  const m = switchboardModel([
    app({ id: 'ok' }),
    app({ id: 'unc', tier: 'uncloak', tierReason: 'keys are encrypted' }),
    app({ id: 'mis', missing: true }),
    app({ id: 'nop', pickable: false }),
  ], OPTS);
  const byId = Object.fromEntries(m.keycaps.map(k => [k.id, k]));
  assert.equal(byId.ok.selectable, true);
  assert.equal(byId.unc.selectable, false);
  assert.equal(byId.mis.selectable, false);
  assert.equal(byId.nop.selectable, false);
  assert.equal(byId.unc.tierReason, 'keys are encrypted');
});

test('keycaps: a row the cloak cannot write is never selectable (owner ruling R5)', () => {
  const m = switchboardModel([
    app({ id: 'det', state: 'detected' }),
    app({ id: 'blk', state: 'blocked' }),
    app({ id: 'nos', state: 'no-slot' }),
    app({ id: 'nce', configEditable: false }),
    app({ id: 'act' }),
  ], OPTS);
  const byId = Object.fromEntries(m.keycaps.map(k => [k.id, k]));
  for (const id of ['det', 'blk', 'nos', 'nce']) assert.equal(byId[id].selectable, false, id);
  assert.equal(byId.act.selectable, true);
});

test('keycaps: picked comes from the picked set', () => {
  const m = switchboardModel([app({ id: 'x' }), app({ id: 'y' })],
    { picked: new Set(['y']), focusedId: null, tierFilter: 'all' });
  assert.deepEqual(m.keycaps.map(k => k.picked), [false, true]);
});

test('chips: counts derive from the endpoint chips, overlapping allowed (owner 2026-12-07)', () => {
  const apps = [
    app({ id: '1', tier: 'custom' }),
    app({ id: '2', tier: 'builtin' }),
    app({ id: '3', tier: 'builtin' }),
    app({ id: '4', tier: 'uncloak', accountOnly: true }),
    app({ id: 'h', tier: 'custom', builtinProviders: 327 }),
  ];
  const m = switchboardModel(apps, { picked: new Set(), focusedId: null, tierFilter: 'builtin' });
  assert.deepEqual(m.chips.map(c => [c.id, c.label, c.count, c.active]), [
    ['all', 'All', 5, false],
    ['custom', 'Custom endpoint', 2, false],
    ['builtin', 'Built-in endpoint', 3, true],
    ['uncloak', 'Account only', 1, false],
    ['technical', 'Setup or unknown', 0, false],
  ]);
  // The active filter never changes the counts. Overlap is the point: the three
  // buckets no longer partition 'All', the Hermes shape counts in both.
  const all = switchboardModel(apps, OPTS);
  assert.deepEqual(all.chips.map(c => c.count), [5, 2, 3, 1, 0]);
  assert.equal(all.chips[0].active, true);
  assert.ok(all.chips[1].count + all.chips[2].count + all.chips[3].count > all.chips[0].count,
    'an app with custom AND built-in endpoints counts in both');
});

test('tierFilter narrows the keycaps to the chips each app bears (owner 2026-12-07)', () => {
  const apps = [
    app({ id: '1', tier: 'custom' }),
    app({ id: '2', tier: 'builtin' }),
    app({ id: 'h', tier: 'custom', builtinProviders: 327 }),
    app({ id: 'u', tier: 'uncloak', accountOnly: true }),
    app({ id: 'blocked', tier: 'uncloak', state: 'blocked' }),
    app({ id: 'new-app', tier: 'uncloak', state: 'detected', needsApproval: true }),
  ];
  const of = (f) => switchboardModel(apps, { picked: new Set(), focusedId: null, tierFilter: f }).keycaps.map(k => k.id);
  assert.deepEqual(of('custom'), ['1', 'h']);
  assert.deepEqual(of('builtin'), ['2', 'h'], 'the Hermes shape matches both endpoint filters');
  assert.deepEqual(of('uncloak'), ['u']);
  assert.deepEqual(new Set(of('technical')), new Set(['blocked', 'new-app']));
  const setup = switchboardModel(apps, { ...OPTS, tierFilter: 'technical' }).chips.find(c => c.id === 'technical');
  assert.deepEqual([setup.label, setup.count, setup.active], ['Setup or unknown', 2, true]);
  const ghosts = switchboardModel(
    [app({ id: 'g', tier: 'custom', missing: true }), app({ id: 'l', tier: 'custom' })],
    { picked: new Set(), focusedId: null, tierFilter: 'custom' });
  assert.deepEqual(ghosts.keycaps.map(k => [k.id, k.ghost]), [['l', false], ['g', true]]);
});

test('deck is null without a focused app and follows focusedId instantly', () => {
  const apps = [app({ id: '1', name: 'One' }), app({ id: '2', name: 'Two' })];
  assert.equal(switchboardModel(apps, OPTS).deck, null);
  assert.equal(switchboardModel(apps, { ...OPTS, focusedId: 'nope' }).deck, null);
  const d = switchboardModel(apps, { ...OPTS, focusedId: '2' }).deck;
  assert.equal(d.id, '2');
  assert.equal(d.name, 'Two');
  assert.equal(d.tier, 'builtin');
  assert.equal(d.icon, '<svg/>');
});

test('deck rows keep technical scan details collapsed outside the main panel (owner 2026-12-07)', () => {
  const a = app({
    tier: 'custom', multiProvider: true, resolvable: true, builtinProviders: 1,
    configs: [{ path: 'C:/x/cfg.json', keys: [
      { status: 'raw', providerName: 'OpenAI' },
      { status: 'cloaked', providerName: 'OpenAI', baseUrl: 'http://127.0.0.1:8787/proxy/v1' },
    ] }],
  });
  const rows = switchboardModel([a], { ...OPTS, focusedId: 'a1' }).deck.rows;
  // Contract change 2026-12-07 (owner): the app-level status pill is deleted and the
  // single-string 'endpoint' row is superseded by the endpoint chips; 'keys' becomes
  // 'total key working'. Deliberate shape change, updated in the same commit.
  assert.deepEqual(rows.map(r => r[0]), ['built-in', 'total key working']);
  // The built-in count is the SCAN's catalogue count (the app's own provider catalogue),
  // never key slots: Hermes' hand-edited providers are custom entries.
  assert.equal(rows[0][1], '[1] built-in endpoints found');
  assert.equal(rows[1][1], '1/2', 'N of total keys are cloaked, no rollup words');
  assert.equal(switchboardModel([a], { ...OPTS, focusedId: 'a1' }).deck.technicalDetails,
    'Config files:\nC:/x/cfg.json', 'configured file paths stay in technical details');

  const b = app({
    tier: 'custom', multiProvider: true, resolvable: true, builtinProviders: 1,
    excluded: [{ rel: 'AppData/Local/hermes/auth.json', reason: 'not-declared-sibling' }],
    excludedTotal: 3,
    configs: [{ path: 'C:/x/cfg.json', keys: [{ status: 'raw', providerName: 'OpenAI' }] }],
  });
  const deckB = switchboardModel([b], { ...OPTS, focusedId: 'a1' }).deck;
  assert.deepEqual(deckB.rows.map(r => r[0]), ['built-in', 'total key working'], 'file lists stay out of the main panel');
  assert.doesNotMatch(deckB.technicalDetails, /not scanned:|not-declared-sibling|auth\.json/,
    'skipped files stay out of the app panel, even when technical details are open');
  assert.ok(deckB.technicalDetails.includes('Config files:\nC:/x/cfg.json'), 'configured file paths are also in technical details');
});

test('app card readiness is separate from Working', () => {
  const fixture = app({
    cloakEligibility: { installable: true, ready: 12, total: 16 },
    configs: [{ keys: [
      { cloakEligibility: { ready: true, reason: null } },
      { cloakEligibility: { ready: false, reason: 'ambiguous-endpoint' } },
    ] }],
  });
  const model = switchboardModel([fixture], { ...OPTS, focusedId: fixture.id });
  const cap = model.keycaps.find(k => k.id === fixture.id);
  assert.deepEqual(cap.readiness, { label: 'Partial', ready: 12, total: 16 });
  assert.equal(cap.working, '0/2', 'the existing Working ratio remains separate');
  assert.equal(model.deck.readiness.ready, 12);
  assert.equal(model.deck.readiness.total, 16);
});

test('Discovery keeps the catalogue count and directs key details to Vault', () => {
  const { deck } = switchboardModel([app({
    id: 'hermes', name: 'Hermes', tier: 'custom', builtinProviders: 330,
    cloakEligibility: { ready: 1, total: 4 },
    configs: [{ rel: '.env', path: 'C:/private/hermes/.env', keys: [
      { status: 'raw', provider: 'token', mask: 'sk••••11', context: 'TOKEN_API_KEY',
        value: 'test-secret-must-not-render', cloakEligibility: { ready: false, reason: 'no-writable-endpoint-config' } },
      { status: 'raw', provider: 'example', mask: 'sk••••22', context: 'EXAMPLE_API_KEY',
        cloakEligibility: { ready: false, reason: 'no-writable-endpoint-config' } },
      { status: 'raw', provider: 'missing', mask: 'sk••••33', context: 'MISSING_API_KEY',
        cloakEligibility: { ready: false, reason: 'no-base-url-in-config' } },
      { status: 'cloaked', provider: 'held', mask: 'sk••••44',
        cloakEligibility: { ready: false, reason: 'no-base-url-in-config' } },
    ] }],
  })], { ...OPTS, focusedId: 'hermes' });
  assert.equal(deck.rows[0][1], '[330] built-in endpoints found');
  assert.equal(deck.exposed, 3);
  assert.equal('readinessReasons' in deck, false);
});

test('deck: built-in row is the catalogue count, and none without a catalogue', () => {
  const rowsOf = (over) => switchboardModel([app(over)], { ...OPTS, focusedId: 'a1' }).deck;
  assert.equal(rowsOf({ builtinProviders: 327 }).rows[0][1], '[327] built-in endpoints found');
  assert.equal(rowsOf({ builtinProviders: 0 }).rows[0][1], '[0] built-in endpoints found');
  assert.equal(rowsOf({}).rows[0][1], 'none');
  assert.equal(rowsOf({}).builtinShort, 'none');
  assert.equal(rowsOf({ builtinProviders: 326 }).builtinShort, '[326]');
});

test('deck: the endpoint chips name the kinds (owner 2026-12-07)', () => {
  const of = (over) => switchboardModel([app(over)], { ...OPTS, focusedId: 'a1' }).deck;
  assert.deepEqual(of({ tier: 'custom' }).chips.map(c => c.id), ['custom']);
  assert.deepEqual(of({ tier: 'builtin' }).chips.map(c => c.id), ['builtin']);
  assert.deepEqual(of({ tier: 'custom', builtinProviders: 327 }).chips.map(c => c.id), ['custom', 'builtin'],
    'the Hermes shape bears both, never a rollup word');
  const unc = of({ tier: 'uncloak', tierReason: 'keys are encrypted' });
  assert.deepEqual(unc.chips.map(c => c.label), ['Unknown']);
  assert.equal(unc.working, '0/0');
});

test('deck: vanished apps say not on disk, total key working falls back to 0/0', () => {
  const of = (over) => switchboardModel([app(over)], { ...OPTS, focusedId: 'a1' }).deck;
  assert.equal(of({ missing: true }).technicalDetails, 'Config files:\nnot on disk');
  assert.equal(of({ missing: true }).rows[1][1], '0/0');
  assert.equal(of({}).rows[1][1], 'ready to cloak', 'no keys but a writable slot');
  assert.equal(of({ tier: 'uncloak' }).rows[1][1], '0/0', 'unavailable: nothing to count');
});

test('deck: endpoint chips and a ratio-metric led replace the status pill (owner 2026-12-07)', () => {
  const of = (over) => switchboardModel([app(over)], { ...OPTS, focusedId: 'a1' }).deck;
  const d0 = of({});
  assert.deepEqual(d0.chips.map(c => c.id), ['builtin']);
  assert.deepEqual([d0.working, d0.ledTone], ['ready to cloak', 'ready']);
  const held = app({ configs: [{ keys: [{ status: 'cloaked' }] }] });
  const d = switchboardModel([held], { ...OPTS, focusedId: 'a1' }).deck;
  assert.deepEqual([d.working, d.ledTone], ['1/1', 'cloaked']);
  const mixed = app({ configs: [{ keys: [{ status: 'cloaked' }, { status: 'raw' }] }] });
  const dm = switchboardModel([mixed], { ...OPTS, focusedId: 'a1' }).deck;
  assert.deepEqual([dm.working, dm.ledTone], ['1/2', 'raw'], 'the led tells the ratio, never the best key');
  const gone = of({ missing: true });
  assert.deepEqual([gone.working, gone.ledTone], ['0/0', 'setup']);
});

test('banks: the __add__ tile leads every bank slot; 8 apps per bank, rest are sockets', () => {
  // Contract change 2026-12-01 (docs/owner-add-and-reload.md): slot 0 of EVERY bank is
  // the '__add__' add-app tile and app tiles shift one slot right — 8 apps per bank.
  // This assertion was updated in the same change on purpose (pinned shape change).
  const mk = (n) => Array.from({ length: n }, (_, i) => app({ id: 'n' + i, name: 'App ' + i }));
  const m = switchboardModel(mk(20), { ...OPTS, bank: 0 });
  assert.equal(m.banks.total, 3);
  assert.equal(m.banks.index, 0);
  assert.equal(m.banks.slots.length, 9);
  assert.deepEqual(m.banks.slots.map(k => k.id), ['__add__', 'n0', 'n1', 'n2', 'n3', 'n4', 'n5', 'n6', 'n7']);
  const last = switchboardModel(mk(20), { ...OPTS, bank: 2 });
  assert.equal(last.banks.index, 2);
  assert.equal(last.banks.slots.length, 5);
  assert.equal(9 - last.banks.slots.length, 4, 'four mech-socket-empty slots');
  const clamped = switchboardModel(mk(20), { ...OPTS, bank: 99 });
  assert.equal(clamped.banks.index, 2, 'an out-of-range bank clamps to the last bank');
  const one = switchboardModel(mk(1), OPTS);
  assert.equal(one.banks.total, 1);
  assert.equal(one.banks.index, 0);
});

test('banks: pages show every bank up to 4, then the demo smart ellipsis', () => {
  const mk = (n) => Array.from({ length: n }, (_, i) => app({ id: 'n' + i }));
  assert.deepEqual(switchboardModel(mk(21), { ...OPTS, bank: 1 }).banks.pages, [0, 1, 2]);
  assert.deepEqual(switchboardModel(mk(40), { ...OPTS, bank: 0 }).banks.pages, [0, 1, 2, '...', 4]);
  assert.deepEqual(switchboardModel(mk(40), { ...OPTS, bank: 4 }).banks.pages, [0, '...', 2, 3, 4]);
  assert.deepEqual(switchboardModel(mk(60), { ...OPTS, bank: 3 }).banks.pages, [0, '...', 2, 3, 4, '...', 7]); // 8 apps/bank: 60 apps = 8 banks
});

test('rack order (demo Rack steal): raw first, then ready, cloaked, then the rest', () => {
  const apps = [
    app({ id: 'cloaked', configs: [{ keys: [{ status: 'cloaked' }] }] }),
    app({ id: 'raw', configs: [{ keys: [{ status: 'raw' }] }] }),
    app({ id: 'ready' }),
    app({ id: 'blocked', state: 'blocked' }),
    app({ id: 'gone', missing: true }),
    app({ id: 'mix', configs: [{ keys: [{ status: 'cloaked' }, { status: 'raw' }] }] }),
  ];
  const order = ['raw', 'mix', 'ready', 'cloaked', 'blocked', 'gone'];
  assert.deepEqual(switchboardModel(apps, OPTS).keycaps.map(k => k.id), order);
  const filtered = switchboardModel(apps.map(a => ({ ...a, tier: 'custom' })),
    { ...OPTS, tierFilter: 'custom' });
  assert.deepEqual(filtered.keycaps.map(k => k.id), order, 'a tier filter keeps the order');
});

test('keycap meta is the keys-working count; the led is the ratio meter (owner 2026-12-07)', () => {
  const m = switchboardModel([
    app({ id: 'c', tier: 'custom', configs: [{ keys: [{ status: 'raw' }, { status: 'cloaked' }] }] }),
    app({ id: 'b', tier: 'builtin' }),
    app({ id: 'g', tier: 'custom', missing: true }),
  ], OPTS);
  const byId = Object.fromEntries(m.keycaps.map(k => [k.id, k]));
  assert.equal(byId.c.working, '1/2');
  assert.deepEqual(byId.c.chips.map(x => x.id), ['custom']);
  assert.equal(byId.b.working, 'ready to cloak');
  assert.equal(byId.g.working, '0/0');
  assert.deepEqual([byId.c.led, byId.b.led, byId.g.led], ['led-raw', 'led-ready', 'led-setup']);
  assert.ok(!('statusText' in byId.c), 'the lie chip field is deleted, not renamed');
});

test('deck: a missing app forces its rows from app.missing, not from stale configs', () => {
  const gone = app({
    id: 'g', name: 'Gone', missing: true,
    configs: [{ path: 'C:/stale/cfg.json', keys: [{ status: 'raw' }] }],
  });
  const d = switchboardModel([gone], { ...OPTS, focusedId: 'g' }).deck;
  // The vanished fact stays in Technical details, never in stale config paths.
  assert.deepEqual(d.rows.map(r => r[0]), ['built-in', 'total key working']);
  assert.match(d.technicalDetails, /not on disk/);
  assert.equal(d.working, '0/0');
});
}
