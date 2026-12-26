'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const gate = path.resolve(__dirname, '../../scripts/check-privacy.cjs');
function fixture(t) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-policy-'));
  t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
  function run(cmd, args, input) {
    return spawnSync(cmd, args, { cwd, windowsHide: true, encoding: 'utf8', input });
  }
  function git(...args) {
    const r = run('git', ['-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', ...args]);
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim();
  }
  function add(name, body) {
    fs.mkdirSync(path.dirname(path.join(cwd, name)), { recursive: true });
    fs.writeFileSync(path.join(cwd, name), body);
    git('add', '-f', name);
  }
  git('init', '-q');
  add('src/composer/docs/start.html', 'public');
  add('skills/cloak-agent/SKILL.md', 'product');
  git('commit', '-qm', 'base');
  return { cwd, git, add, check: (...args) => run(process.execPath, [gate, ...args]),
    push: (url, line) => run(process.execPath, [gate, '--pre-push', 'origin', url], line) };
}

test('public docs and product skills pass, private and unexpected paths fail', t => {
  const f = fixture(t);
  f.add('llms.txt', 'Public install instructions');
  f.add('nested/llms.txt', 'private');
  assert.notEqual(f.check().status, 0);
  f.git('rm', '-f', 'nested/llms.txt');
  assert.equal(f.check().status, 0);
  for (const file of ['DoCs/private.md', '.agents/skills/local/SKILL.md', 'AGENTS.md',
    'src/service/.env', 'src/service/backup.key', 'other.js', 'assets/src/design.png', 'scripts/benchmark.cjs', 'scripts/benchmark-quick-scan.cjs', 'test/unit/benchmark.test.js', 'test/performance/scan.cjs']) {
    f.add(file, 'local');
    assert.notEqual(f.check().status, 0, file);
    f.git('rm', '-qf', file);
  }
});

test('privacy examines indexed bytes and never prints the matching value', t => {
  const f = fixture(t);
  const data = ['C:', 'Users', 'FixturePerson', 'workspace'].join('\\');
  f.add('src/service/sample.js', data);
  fs.writeFileSync(path.join(f.cwd, 'src/service/sample.js'), 'clean');
  const result = f.check();
  assert.notEqual(result.status, 0);
  assert.ok(!(result.stdout + result.stderr).includes(data));
  f.add('src/service/sample.js', 'clean');
  assert.equal(f.check().status, 0);
  f.add('src/service/sample.js', ['ghp', 'a'.repeat(36)].join('_'));
  assert.notEqual(f.check().status, 0);
});

test('history checks include files removed before the final commit and refuse rewrites', t => {
  const f = fixture(t);
  const base = f.git('rev-parse', 'HEAD');
  const url = 'https://github.com/kentnguyen02/cloaksecret.git';
  function line(from, to) { return 'refs/heads/main ' + to + ' refs/heads/main ' + from + '\n'; }
  f.add('src/service/sample.js', 'public');
  f.git('commit', '-qm', 'ordinary');
  const next = f.git('rev-parse', 'HEAD');
  assert.equal(f.push(url, line(base, next)).status, 0);
  assert.notEqual(f.push(url, line(next, base)).status, 0);
  assert.notEqual(f.push('https://example.invalid/repo', line(base, next)).status, 0);
  f.add('docs/private.md', 'private');
  f.git('commit', '-qm', 'temporary');
  f.git('rm', '-q', 'docs/private.md');
  f.git('commit', '-qm', 'remove');
  assert.equal(f.check().status, 0);
  assert.notEqual(f.check('--base', base).status, 0);
  assert.notEqual(f.push(url, line(base, f.git('rev-parse', 'HEAD'))).status, 0);
});

test('new branches cannot import unrelated private history', t => {
  const f = fixture(t);
  const base = f.git('rev-parse', 'HEAD');
  f.git('update-ref', 'refs/remotes/origin/main', base);
  f.git('checkout', '--orphan', 'private-fixture');
  f.git('commit', '-qm', 'private ancestry');
  const privateTip = f.git('rev-parse', 'HEAD');
  f.git('checkout', '--detach', base);
  f.git('merge', '--allow-unrelated-histories', '--no-edit', privateTip);
  const tip = f.git('rev-parse', 'HEAD');
  const line = 'refs/heads/demo ' + tip + ' refs/heads/demo ' + '0'.repeat(40) + '\n';
  assert.notEqual(f.push('https://github.com/kentnguyen02/cloaksecret.git', line).status, 0);
});

test('rejects absolute checkout paths embedded in prose', t => {
  const f = fixture(t);
  f.add('README.md', 'Run from ' + ['D:', 'my projects', 'example'].join('\\'));
  assert.notEqual(f.check().status, 0);
});

test('Composer Home route is public while a home directory path is private', t => {
  const f = fixture(t);
  f.add('src/composer/index.html', '<script src="/features/' + 'home/index.js"></script>');
  assert.equal(f.check().status, 0);
  f.add('src/composer/index.html', ['', 'home', 'fixture' + '-person', 'settings'].join('/'));
  assert.notEqual(f.check().status, 0);
});

test('Composer Home route read by a unit test is public', t => {
  const f = fixture(t);
  f.add('test/unit/serviceControls.test.js', "const home = fs.readFileSync('../../src/composer/features/home/index.js');");
  assert.equal(f.check().status, 0);
});

test('only exact Composer Home CSS literals pass in the style list and its contract test', t => {
  const f = fixture(t);
  const style = ['features', 'home', 'style.css'].join('/');
  const overview = ['features', 'home', 'overview.css'].join('/');
  for (const file of ['src/service/composerStyles.js', 'test/unit/composerStyles.test.js']) {
    f.add(file, `['${style}', '${overview}']`);
    assert.equal(f.check().status, 0);
    for (const invalid of [`'/${style}'`, `'${overview}/private'`, ['', 'home', 'fixture-person'].join('/')]) {
      f.add(file, `'${style}', ${invalid}`);
      assert.notEqual(f.check().status, 0);
    }
    f.add(file, 'clean');
  }
  f.add('src/service/sample.js', `'${style}'`);
  assert.notEqual(f.check().status, 0);
});

for (const scenario of ['clean', 'private file', 'private message']) {
  test('merged side branch forked before main advanced: ' + scenario, t => {
    const f = fixture(t);
    const fork = f.git('rev-parse', 'HEAD');
    f.add('README.md', 'main');
    f.git('commit', '-qm', 'advance main');
    const base = f.git('rev-parse', 'HEAD');
    f.git('checkout', '--detach', fork);
    f.add('ROADMAP.md', scenario === 'private file' ? 'npm_' + 'a'.repeat(36) : 'public');
    f.git('commit', '-qm', scenario === 'private message' ? 'npm_' + 'b'.repeat(36) : 'side');
    f.add('ROADMAP.md', 'final');
    f.git('commit', '-qm', 'finish');
    const side = f.git('rev-parse', 'HEAD');
    assert.notEqual(f.check('--base', base).status, 0);
    f.git('checkout', '--detach', base);
    f.git('merge', '--no-edit', side);
    const tip = f.git('rev-parse', 'HEAD');
    const line = 'refs/heads/main ' + tip + ' refs/heads/main ' + base + '\n';
    for (const result of [f.check('--base', base),
      f.push('https://github.com/kentnguyen02/cloaksecret.git', line)]) {
      if (scenario === 'clean') assert.equal(result.status, 0, result.stderr);
      else {
        assert.notEqual(result.status, 0);
        assert.match(result.stderr, scenario === 'private file' ? /possible credential/ : /commit message/);
      }
    }
  });
}
