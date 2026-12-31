'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const ps = require('../../src/cloak-core/psRuntime');

test('portable PowerShell selection respects the user and the privilege boundary', () => {
  const path = require('node:path').win32;
  const source = require('node:fs').readFileSync(require.resolve('../../src/cloak-core/psRuntime'), 'utf8');
  const dir = 'D:\\tools\\Portable PS7';
  const portable = path.join(dir, 'pwsh.exe');
  const standard = 'C:\\Program Files\\PowerShell\\7\\pwsh.exe';
  const inbox = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
  function select({ override, installed = false, sid = 'S-1-16-8192', complete = true, search = dir } = {}) {
    const files = new Set([portable, inbox]);
    if (complete) for (const name of ['pwsh.dll', 'pwsh.runtimeconfig.json']) files.add(path.join(dir, name));
    if (installed) files.add(standard);
    const mod = {};
    const fs = { statSync: f => ({ isFile: () => files.has(f) }), realpathSync: f => f };
    const cp = { spawnSync: cmd => {
      assert.equal(cmd, 'C:\\Windows\\System32\\whoami.exe');
      return { status: 0, stdout: '"' + sid + '"' };
    } };
    require('node:vm').runInNewContext(source, { module: mod, process: { platform: 'win32',
      cwd: () => 'D:\\project', env: { PATH: search, CLOAK_PWSH: override } },
      require: id => id === 'node:fs' ? fs : id === 'node:child_process' ? cp : require(id) });
    return mod.exports.resolvePowerShell().exe;
  }
  assert.equal(select(), portable);
  assert.equal(select({ installed: true }), standard);
  assert.equal(select({ installed: true, override: portable, search: '' }), portable);
  assert.equal(select({ complete: false }), inbox);
  assert.equal(select({ search: '.;tools', override: 'pwsh.exe' }), inbox);
  for (const sid of ['S-1-16-12288', 'S-1-16-16384', '']) {
    assert.equal(select({ override: portable, sid }), inbox);
  }
});

test('setup uses inbox PowerShell for PATH reads, writes and both shortcut operations', () => {
  const cp = require('node:child_process');
  const script = `
    const calls = [];
    Object.defineProperty(process, 'platform', { value: 'win32' });
    require('node:child_process').spawnSync = (cmd, args) => {
      calls.push([cmd, args.join(' ')]);
      return { status: 0, stdout: '' };
    };
    const setup = require('./bin/cloak-setup');
    setup.addToUserPath();
    setup.installShieldShortcut();
    setup.removeShieldShortcut();
    process.stdout.write(JSON.stringify(calls));
  `;
  const calls = JSON.parse(cp.execFileSync(process.execPath, ['-e', script], {
    cwd: require('node:path').resolve(__dirname, '../..'), encoding: 'utf8',
  }));
  assert.deepEqual(calls.map(([cmd]) => cmd), Array(4).fill(ps.windowsPowerShell));
  assert.match(calls[0][1], /GetEnvironmentVariable/);
  assert.match(calls[1][1], /SetEnvironmentVariable/);
  assert.match(calls[2][1], /Shortcut/);
  assert.match(calls[3][1], /RemoveShortcut/);
});

test('unrelated executable override cannot select the interpreter', () => {
  const saved = process.env.CLOAK_PWSH;
  try {
    process.env.CLOAK_PWSH = process.execPath;
    const selected = ps.resolvePowerShell();
    assert.notEqual(selected.exe, process.execPath);
    assert.match(selected.exe, /^[A-Z]:\\.+\\(?:pwsh|powershell)\.exe$/i);
  } finally {
    if (saved === undefined) delete process.env.CLOAK_PWSH;
    else process.env.CLOAK_PWSH = saved;
  }
});

test('admin paths stay literal with apostrophes and dollar signs', () => {
  assert.equal(ps.psLiteral("D:\\O'Brien\\$test"), "'D:\\O''Brien\\$test'");
});
