'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFileSync } = require('node:child_process');

function isolated(t, body) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-setup-test-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  execFileSync(process.execPath, ['-e', `
    const fs = require('fs'), path = require('path'), assert = require('node:assert/strict');
    const home = process.env.USERPROFILE;
    assert.equal(require('os').homedir(), home);
    const setup = require('./bin/cloak-setup');
    const codex = path.join(home, '.codex', 'config.toml');
    fs.mkdirSync(path.dirname(codex));
    const install = () => setup.markSetup([], 'x', false, setup.registerMcpEverywhere({ home, appdata: home }));
    (${body.toString()})();
  `], { cwd: path.resolve(__dirname, '../..'), env: { ...process.env, USERPROFILE: home, HOME: home, APPDATA: home } });
}

test('two protected config writes in the same millisecond retain both originals', t => {
  const inventory = require('../../src/cloak-core/appInventory');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-backup-'));
  t.after(() => { inventory.setBackupKeyProvider(null); fs.rmSync(dir, { recursive: true, force: true }); });
  inventory.setBackupKeyProvider(() => Buffer.alloc(32, 5));
  const file = path.join(dir, '.env');
  fs.writeFileSync(file, 'REV=0');
  const now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const a = inventory.rewriteValueToFile(file, 'REV=0', 'REV=1');
  const b = inventory.rewriteValueToFile(file, 'REV=1', 'REV=2');
  assert.ok(a.ok && b.ok);
  assert.notEqual(a.backupPath, b.backupPath);
  for (const [index, row] of [a, b].entries()) {
    const stored = fs.readFileSync(row.backupPath, 'utf8');
    assert.ok(stored.startsWith('CLOAKBAK2:'));
    assert.equal(inventory.unwrapBackup(stored, file), 'REV=' + index);
  }
});

test('migration rejects non-local URLs, unreadable credentials and incomplete counts', () => {
  const vm = require('node:vm');
  const script = fs.readFileSync(path.join(__dirname, '../../scripts/migrate-push.js'), 'utf8').replace(/^#!.*\n/, '');
  return Promise.all(['remote', 'unreadable', 'partial', 'complete', 'binding'].map(async mode => {
    let exit = 0, calls = 0;
    const rec = { id: 'sample', status: 'active', reference: 'CLOAK_REF_GENERIC_sample' };
    const ctx = {
      URL, AbortSignal,
      process: { argv: ['node', 'script', '--from', 'fixture', '--url', mode === 'remote' ? 'https://example.invalid' : 'http://127.0.0.1:19099'], exit(code) { exit = code; throw Error('exit'); } },
      console: { log() {}, error() {} },
      require: name => name === 'node:fs' ? { readFileSync: () => 'fixture' } : {
        SecretStore: class { has() { return true; } get() { if (mode === 'unreadable') throw Error('failed'); return 'sample'; } },
        Registry: class { list() { return [rec]; } get() { return mode === 'binding' ? { ...rec, bindings: [{}] } : rec; } },
      },
      fetch: async (url, opts) => {
        calls++;
        return { ok: true, status: 200, json: async () => ({ migrated: mode === 'partial' ? 0 : 1 }) };
      },
    };
    await vm.runInNewContext(script, ctx).catch(e => assert.equal(e.message, 'exit'));
    assert.equal(calls, ['partial', 'complete'].includes(mode) ? 1 : 0, mode);
    assert.equal(exit, mode === 'complete' ? 0 : 1, mode);
  }));
});

test('isolation setup preserves legacy users and previous backups on migration failure', () => {
  const script = fs.readFileSync(path.join(__dirname, '../../scripts/setup-isolation.ps1'), 'utf8');
  assert.doesNotMatch(script, /net user cloak-svc \/delete|takeown \/F|Remove-Item \$bak|Stop-Process -Id \$z/);
  assert.match(script, /if \(\$migrationFailed\) \{[^}]*throw [^}]*\}/);
  assert.match(script, /if \(\$migrationVerified\) \{[\s\S]+?pre-isolation[\s\S]+?Rename-Item/);
  assert.match(script, /\$existing = Get-ActiveCredentialCount/);
  assert.match(script, /\$migrationVerified = \(Get-ActiveCredentialCount\) -eq \$migrated/);
  assert.match(script, /-not \$_\.decoy/);
});

test('scan and inventory use the same exclusive backup writer', () => {
  const scan = fs.readFileSync(path.join(__dirname, '../../src/service/scan.js'), 'utf8');
  assert.match(scan, /takeBackup\(file, text\)/);
  assert.doesNotMatch(scan, /writeFileSync\(backupPath/);
});

test('setup retains a changed skill and verifies the backup before recovery', t => isolated(t, () => {
  const file = path.join(home, '.claude', 'skills', 'cloak', 'SKILL.md');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, 'original');
  const save = () => setup.markSetup([], 'x', false, [], setup.installSkillsEverywhere({ home }));
  save();
  const shipped = fs.readFileSync(file);
  const mark = JSON.parse(fs.readFileSync(path.join(home, '.cloak', '.setup-mark')));
  const backup = mark.skillsRuns.flatMap(r => r.files).find(f => f.path === file).backup;
  fs.writeFileSync(file, 'my edits');
  save();
  assert.equal(fs.readFileSync(file, 'utf8'), 'my edits');
  assert.equal(setup.undoSkillInstall(), false);
  fs.writeFileSync(file, shipped);
  fs.writeFileSync(backup, 'damaged');
  assert.equal(setup.undoSkillInstall(), false);
  assert.deepEqual(fs.readFileSync(file), shipped);
  fs.writeFileSync(backup, 'original');
  assert.equal(setup.undoSkillInstall(), true);
  assert.equal(setup.undoSkillInstall(), true);
  assert.equal(fs.readFileSync(file, 'utf8'), 'original');
}));

test('setup remembers PATH ownership across repeated installs and detects edited startup', t => isolated(t, () => {
  const file = path.join(home, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup', 'CloakService.vbs');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, 'installed');
  setup.markSetup([], 'added', file);
  setup.markSetup([], 'already', file);
  const mark = JSON.parse(fs.readFileSync(path.join(home, '.cloak', '.setup-mark')));
  assert.equal(mark.pathState, 'added');
  assert.equal(setup.canUndoSetup(), true);
  fs.writeFileSync(file, 'edited');
  assert.equal(setup.canUndoSetup(), false);
  assert.equal(fs.readFileSync(file, 'utf8'), 'edited');
}));

test('setup writes valid shims and only removes unchanged managed files', t => isolated(t, () => {
  const dir = path.join(home, '.cloak', 'bin');
  fs.mkdirSync(dir, { recursive: true });
  const extra = path.join(dir, 'mine.cmd');
  fs.writeFileSync(extra, 'personal');
  const [file] = setup.writeShims([{ cli: 'codex' }]);
  const content = fs.readFileSync(file);
  fs.writeFileSync(file, 'modified');
  assert.equal(setup.undoShims({ shims: ['codex.cmd'] }), false);
  assert.equal(fs.readFileSync(file, 'utf8'), 'modified');
  fs.writeFileSync(file, content);
  assert.equal(setup.undoShims({ shims: ['codex.cmd'] }), true);
  assert.deepEqual(fs.readdirSync(dir), ['mine.cmd']);
}));

test('setup undo refuses a damaged MCP backup without touching settings', t => isolated(t, () => {
  fs.writeFileSync(codex, 'model = "local"\n');
  install();
  const active = fs.readFileSync(codex);
  const backup = fs.readdirSync(path.dirname(codex)).find(n => n.includes('.cloak-backup-'));
  fs.writeFileSync(path.join(path.dirname(codex), backup), 'broken');
  assert.equal(setup.undoMcpRegistration(), false);
  assert.deepEqual(fs.readFileSync(codex), active);
}));

test('MCP undo preserves malformed legacy JSON and its backup', t => isolated(t, () => {
  const file = path.join(home, '.claude.json');
  fs.writeFileSync(file, 'truncated}');
  fs.writeFileSync(file + '.bak', '{}');
  setup.markSetup([], 'x', false, [{ config: 'legacy', result: { written: file, backup: file + '.bak' } }]);
  assert.equal(setup.undoMcpRegistration(), false);
  assert.equal(fs.readFileSync(file, 'utf8'), 'truncated}');
  assert.ok(fs.existsSync(file + '.bak'));
}));

test('setup removal verifies every original slot and retries only unfinished restores', async () => {
  const { prepareRemoval } = require('../../bin/cloak-setup');
  const restored = new Set(), attempts = [];
  let disappear = false;
  const call = async (method, route, body) => {
    if (method === 'POST') {
      attempts.push(body.app);
      if (attempts.length === 2) throw Error('interrupted');
      restored.add(body.app);
      return { status: 'disconnected', credentialKept: true };
    }
    return { proxyUrl: 'http://127.0.0.1:19000/proxy', unresolvedApps: [], apps: ['a', 'b'].map(id => ({
      id, serviceKeys: disappear && restored.has(id) ? [] : [{
        file: id, context: 'key', targetId: id, keyId: 'shared', origin: 'consumer',
        ...(restored.has(id) ? { kind: 'raw', status: 'raw' } : { kind: 'ref', status: 'cloaked' }),
      }],
    })) };
  };
  const run = () => prepareRemoval('', { call, confirm: () => true, out() {} });
  assert.equal(await run(), false);
  assert.equal(await run(), true);
  assert.deepEqual(attempts, ['a', 'b', 'b']);
  restored.clear();
  disappear = true;
  assert.equal(await run(), false);
});

test('removal refuses unavailable scan, installed references, proxy drift and incomplete restore', async () => {
  const { prepareRemoval } = require('../../bin/cloak-setup');
  const key = { kind: 'ref', status: 'cloaked', origin: 'consumer', file: 'config', context: 'provider', keyId: 'k', targetId: 't' };
  for (const row of [null, { ...key, origin: 'install' }, { kind: 'raw', baseUrl: 'http://127.0.0.1:12345/proxy/v1' }, key]) {
    let writes = 0;
    const call = async method => {
      if (!row) throw new Error('offline');
      if (method === 'GET') return { unresolvedApps: [], proxyUrl: 'http://127.0.0.1:12345/proxy', apps: [{ id: 'demo', serviceKeys: [row] }] };
      writes++;
      return { status: 'disconnected', credentialKept: true };
    };
    assert.equal(await prepareRemoval(null, { out: () => {}, confirm: () => true, call }), false);
    assert.equal(writes, row === key ? 1 : 0);
  }
});

test('setup undo removes only generated Codex TOML and preserves later settings', t => isolated(t, () => {
  install();
  fs.appendFileSync(codex, '[projects]\ntrusted = false\n');
  assert.equal(setup.undoMcpRegistration(), true);
  assert.equal(fs.readFileSync(codex, 'utf8'), '[projects]\ntrusted = false\n');
}));

test('MCP undo preserves JSON edits and never overwrites a replaced entry', t => isolated(t, () => {
  const file = path.join(home, '.claude.json');
  fs.writeFileSync(file, '{"theme":"light"}');
  install();
  const json = JSON.parse(fs.readFileSync(file));
  json.theme = 'dark';
  fs.writeFileSync(file, JSON.stringify(json));
  assert.equal(setup.undoMcpRegistration(), true);
  assert.equal(JSON.parse(fs.readFileSync(file)).theme, 'dark');
  assert.ok(!JSON.parse(fs.readFileSync(file)).mcpServers?.cloak);
  install();
  fs.writeFileSync(file, '{"mcpServers":{"cloak":{"command":"changed"}}}');
  assert.equal(setup.undoMcpRegistration(), false);
  assert.equal(JSON.parse(fs.readFileSync(file)).mcpServers.cloak.command, 'changed');
}));

test('setup does not stack Codex backups and restores original bytes', t => isolated(t, () => {
  fs.writeFileSync(codex, '[user]\r\n# original\r\n');
  install();
  install();
  assert.equal(fs.readdirSync(path.dirname(codex)).length, 2);
  assert.equal(setup.undoMcpRegistration(), true);
  assert.equal(fs.readFileSync(codex, 'utf8'), '[user]\r\n# original\r\n');
}));

test('isolation setup rotates both component tokens in the service gates directory', () => {
  const script = fs.readFileSync(path.join(__dirname, '../../scripts/setup-isolation.ps1'), 'utf8');
  const service = fs.readFileSync(path.join(__dirname, '../../src/service/http/tokens.js'), 'utf8');
  assert.match(service, /\[plainPath, legacyPlain\]\.find/);
  assert.match(script, /\$gatesDir = Join-Path \$vaultDir 'gates'/);
  assert.match(script, /Set-Content -LiteralPath \(Join-Path \$gatesDir 'shield\.token'\) -Value \$shieldToken/);
  assert.match(script, /Set-Content -LiteralPath \(Join-Path \$gatesDir 'mcp\.token'\) -Value \$mcpToken/);
});

test('P0 startup retries only a timed out DPAPI process, once, with identical input', () => {
  execFileSync(process.execPath, ['-e', `
    const assert = require('node:assert/strict');
    const child = require('node:child_process');
    require('./src/cloak-core/psRuntime').resolvePowerShell = () => ({ exe: 'fixture' });
    const timeout = { error: { code: 'ETIMEDOUT' }, status: null, stdout: 'partial' };
    let results, calls;
    child.spawnSync = (exe, args, options) => {
      assert.equal(exe, 'fixture');
      assert.equal(options.timeout, 20000);
      calls.push({ exe, args, input: options.input });
      return results.shift();
    };
    const { dpapiWrap, dpapiUnwrap } = require('./src/cloak-core/store');
    for (const run of [dpapiWrap, dpapiUnwrap]) {
      const input = Buffer.alloc(32, 5);
      calls = [];
      results = [timeout];
      assert.throws(() => run(input), /failed:timeout$/);
      assert.equal(calls.length, 1);
      const output = Buffer.alloc(32, 6);
      calls = [];
      results = [timeout, { status: 0, stdout: output.toString('base64') }];
      assert.deepEqual(run(input, { retryTimeout: true }), output);
      assert.equal(calls.length, 2);
      assert.equal(calls[0].input, input.toString('base64'));
      assert.deepEqual(calls[0], calls[1]);
      calls = [];
      results = [timeout, timeout];
      assert.throws(() => run(input, { retryTimeout: true }), /failed:timeout$/);
      assert.equal(calls.length, 2);
      for (const failure of [{ status: 1 }, { status: 0, stdout: '' }, { status: null, error: { code: 'EACCES' } }]) {
        calls = [];
        results = [failure];
        assert.throws(() => run(input, { retryTimeout: true }), /failed:(1|no-output|spawn)$/);
        assert.equal(calls.length, 1);
      }
    }
  `], { cwd: path.join(__dirname, '../..') });
});

test('P0 startup diagnostics use the audit log without exposing its contents', () => {
  const script = fs.readFileSync(path.join(__dirname, '../../scripts/setup-isolation.ps1'), 'utf8');
  const diagnostics = script.slice(script.indexOf('if (-not $healthy) {'), script.indexOf('# 6. Migrate'));
  assert.ok(diagnostics.includes("Join-Path $vaultDir 'audit\\service.log'"));
  assert.doesNotMatch(diagnostics, /process never started|Get-Content\s+\$log/i);
});
