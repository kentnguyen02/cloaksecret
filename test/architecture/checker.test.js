'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { fixture } = require('./fixtures');

function passes(result) { assert.equal(result.status, 0, result.output); }
function fails(result, rule) {
  assert.notEqual(result.status, 0, result.output);
  assert.match(result.output, new RegExp(`error \\[${rule}\\]`));
}

test('unchanged baseline is accepted', t => passes(fixture(t).check()));

test('new reverse import and dependency cycle are refused', t => {
  const f = fixture(t);
  f.write('src/cloak-core/index.js', "require('../service/index');\n");
  fails(f.check(), 'forbidden-edge');
  f.write('src/service/index.js', "require('../cloak-core/index');\n");
  fails(f.check(), 'dependency-cycle');
});

test('a cycle inside an otherwise allowed module is refused', t => {
  const f = fixture(t);
  f.write('src/service/one.js', "require('./two');\n");
  f.write('src/service/two.js', "require('./one');\n");
  fails(f.check(), 'dependency-cycle');
});

test('a removed legacy reverse edge cannot be recreated', t => {
  const f = fixture(t);
  f.write('bin/cloak-setup.js', "'use strict';\n");
  f.write('src/service/server.js', "require('../../bin/cloak-setup');\n");
  f.write('scripts/architecture/baseline.json', JSON.stringify({ legacyEdges: [['src/service/server.js', 'bin/cloak-setup.js']], cycles: [], missingAssets: [] }));
  f.git('add', '.');
  f.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'legacy edge');
  passes(f.check());
  f.write('src/service/server.js', "'use strict';\n");
  f.git('add', 'src/service/server.js');
  f.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'remove edge');
  f.write('src/service/server.js', "require('../../bin/cloak-setup');\n");
  fails(f.check(), 'forbidden-edge');
});

test('sixth runtime root is refused', t => {
  const f = fixture(t);
  f.write('src/extra/index.js', "'use strict';\n");
  fails(f.check(), 'runtime-root');
});

test('runtime dependencies in package and lock are refused', t => {
  const f = fixture(t);
  f.write('package.json', JSON.stringify({ name: 'fixture', version: '1.0.0', files: ['bin/', 'src/'], dependencies: { example: '1.0.0' } }));
  fails(f.check(), 'runtime-dependency');
  f.git('checkout', '--', 'package.json');
  f.write('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { '': { dependencies: { example: '1.0.0' } }, 'node_modules/example': { version: '1.0.0' } } }));
  fails(f.check(), 'runtime-dependency');
});

test('browser assets must exist and load before their consumer', t => {
  const f = fixture(t);
  f.write('src/service/composerStatic.js', "const STATIC_FILES = { '/historyView.js': ['historyView.js', 'text/javascript'], '/composer.js': ['composer.js', 'text/javascript'] };\n");
  f.write('src/composer/index.html', '<script src="/historyView.js"></script><script src="/composer.js"></script>');
  f.write('src/composer/composer.js', '');
  fails(f.check(), 'browser-assets');
  f.write('src/composer/historyView.js', '');
  f.write('src/composer/index.html', '<script src="/composer.js"></script><script src="/historyView.js"></script>');
  fails(f.check(), 'browser-assets');
});

test('private roadmap and development skills cannot be staged or packaged', t => {
  const f = fixture(t);
  f.write('docs/private.md', 'private\n');
  f.git('add', '-f', 'docs/private.md');
  fails(f.check('--staged'), 'private-path');
  f.git('reset', '-q', 'HEAD', '--', 'docs/private.md');
  fs.unlinkSync(path.join(f.dir, 'docs/private.md'));
  f.write('.agents/skills/local-only/SKILL.md', 'private\n');
  f.git('add', '-f', '.agents/skills/local-only/SKILL.md');
  fails(f.check('--staged'), 'private-path');
  f.git('reset', '-q', 'HEAD', '--', '.agents/skills/local-only/SKILL.md');
  fs.rmSync(path.join(f.dir, '.agents'), { recursive: true, force: true });
  f.write('package.json', JSON.stringify({ name: 'fixture', version: '1.0.0', files: ['src/', '.agents/skills/'] }));
  fails(f.check(), 'private-path');
  f.write('package.json', JSON.stringify({ name: 'fixture', version: '1.0.0', files: ['src/', 'docs/'] }));
  fails(f.check(), 'private-path');
});

test('large new files warn and baseline changes are refused', t => {
  const f = fixture(t);
  f.write('src/service/large.js', '// line\n'.repeat(501));
  const warning = f.check();
  passes(warning);
  assert.match(warning.output, /warning \[file-size\]/);
  f.write('scripts/architecture/baseline.json', JSON.stringify({ legacyEdges: [['src/cloak-core/index.js', 'src/service/index.js']], cycles: [], missingAssets: [] }));
  fails(f.check(), 'baseline-lock');
});

test('new files over 800 lines require review', t => {
  const f = fixture(t);
  f.write('src/service/large.js', '// line\n'.repeat(801));
  fails(f.check(), 'file-size');
});

test('staged checks use index content rather than unstaged content', t => {
  const f = fixture(t);
  f.write('src/cloak-core/index.js', "require('../service/index');\n");
  fails(f.check(), 'forbidden-edge');
  passes(f.check('--staged'));
  f.git('add', 'src/cloak-core/index.js');
  f.write('src/cloak-core/index.js', "'use strict';\n");
  fails(f.check('--staged'), 'forbidden-edge');
  passes(f.check());
});

test('explicit base detects test removal across commits', t => {
  const f = fixture(t);
  f.write('test/unit/existing.test.js', "'use strict';\n");
  f.git('add', 'test/unit/existing.test.js');
  f.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'add test');
  const base = f.git('rev-parse', 'HEAD').output.trim();
  f.git('rm', '-q', 'test/unit/existing.test.js');
  f.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'remove test');
  fails(f.check('--base', base), 'test-removal');
});

test('removing an existing test and missing local imports are refused', t => {
  const f = fixture(t);
  f.write('test/unit/existing.test.js', "'use strict';\n");
  f.git('add', 'test/unit/existing.test.js');
  f.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'test fixture');
  f.git('rm', '-q', 'test/unit/existing.test.js');
  fails(f.check(), 'test-removal');
  f.git('restore', '--staged', '--worktree', 'test/unit/existing.test.js');
  f.write('src/service/index.js', "require('./missing');\n");
  fails(f.check(), 'missing-target');
});

test('missing Windows helper is refused', t => {
  const f = fixture(t);
  f.git('rm', '-q', 'src/shield/helper.ps1');
  fails(f.check(), 'installer-assets');
});

test('the Shield reveal route must reference a packaged confirmation script', t => {
  const f = fixture(t);
  f.write('src/service/shield/reveal.js', "const card = path.join(__dirname, '..', '..', 'shield', 'missing.ps1');\n");
  f.git('add', 'src/service/shield/reveal.js');
  fails(f.check(), 'installer-assets');
});

test('comments, strings, builtins and allowed imports do not create false violations', t => {
  const f = fixture(t);
  f.write('src/cloak-core/index.js', "// require('../service/index')\nconst text = \"require('../service/index')\";\nrequire('node:fs');\n");
  f.write('src/service/index.js', "require('../cloak-core/index');\n");
  passes(f.check());
});

test('development-only dependencies are not runtime dependencies', t => {
  const f = fixture(t);
  f.write('package.json', JSON.stringify({ name: 'fixture', version: '1.0.0', files: ['bin/', 'src/'], devDependencies: { example: '1.0.0' } }));
  f.write('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { '': { devDependencies: { example: '1.0.0' } }, 'node_modules/example': { version: '1.0.0', dev: true } } }));
  passes(f.check());
});

test('private roots use Windows case and separator rules', t => {
  const f = fixture(t);
  f.write('package.json', JSON.stringify({ name: 'fixture', files: ['src/', 'bin/', 'DoCs\\notes/'] }));
  fails(f.check(), 'private-path');
});

test('explicit directory entries work without a recent glob API', () => {
  const matcher = require('../../scripts/architecture/release-assets');
  const errors = [];
  const view = { files: new Map(), has: () => true };
  const posix = path.posix;
  const old = posix.matchesGlob;
  try {
    posix.matchesGlob = undefined;
    matcher.checkPackage(view, ['src/service/server.js'], { files: ['src/'] }, rule => errors.push(rule));
    assert.deepEqual(errors, []);
  } finally { posix.matchesGlob = old; }
});
