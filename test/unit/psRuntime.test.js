'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const ps = require('../../src/cloak-core/psRuntime');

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
