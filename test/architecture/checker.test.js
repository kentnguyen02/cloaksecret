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

function composerStylesFixture(t) {
  const f = fixture(t);
  const styleFiles = ['style.css', 'styles/base.css', 'features/vault/style.css'];
  const styleInputs = (paths = styleFiles) => {
    const literals = paths.map(file => `  '${file}',`).join('\n');
    f.write('src/service/composerStyles.js', `const STYLE_FILES = [\n${literals}\n];\n`);
  };
  const staticFiles = extra => f.write('src/service/composerStatic.js', `
const { readComposerStyles } = require('./composerStyles');
const STATIC_FILES = {
  '/style.css': [readComposerStyles, 'text/css; charset=utf-8'],
  '/icon.png': ['icon.png', 'image/png'],
  '/docs/docs.css': ['docs/docs.css', 'text/css'],
  '/docs/mark.png': ['docs/mark.png', 'image/png'],
  ${extra || ''}
};\n`);
  staticFiles();
  styleInputs();
  f.write('src/composer/index.html', '<link rel="stylesheet" href="/style.css">');
  f.write('src/composer/icon.png', 'fixture');
  f.write('src/composer/docs/docs.css', '.mark { background: url(mark.png) }');
  f.write('src/composer/docs/mark.png', 'fixture');
  for (const file of styleFiles) f.write(`src/composer/${file}`, '.icon { background: url(icon.png) }');
  return { ...f, styleFiles, styleInputs, staticFiles };
}

test('Composer stylesheet fragments resolve URLs from /style.css and count as package assets', t => {
  const f = composerStylesFixture(t);
  passes(f.check());

  f.write('src/composer/features/vault/style.css', '.icon { background: url(missing.png) }');
  const url = f.check();
  fails(url, 'browser-assets');
  assert.match(url.output, /\/style\.css references an asset with no static route \/missing\.png/);
  f.write('src/composer/features/vault/style.css', '.icon { background: url(icon.png) }');

  f.write('package.json', JSON.stringify({ name: 'fixture', files: [
    'bin/', 'src/cloak-core/', 'src/service/', 'src/shield/', 'src/mcp/', 'src/composer/index.js',
    'src/composer/index.html', 'src/composer/icon.png', 'src/composer/style.css', 'src/composer/styles/', 'src/composer/docs/',
  ] }));
  const packaged = f.check();
  fails(packaged, 'package-assets');
  assert.match(packaged.output, /excludes src\/composer\/features\/vault\/style\.css/);
});

test('the Windows payload must stage Composer stylesheet inputs', t => {
  const f = composerStylesFixture(t);
  f.write('installer/windows/build.ps1', "$files = @(& git -C $repo ls-files -- bin src)\nif ($file -notmatch '\\.(js|ps1|html|css|png)$') { throw 'fixture' }\n");
  f.git('add', 'installer/windows/build.ps1', 'src');
  passes(f.check('--staged'));
  f.git('reset', '-q', 'HEAD', '--', 'src/composer/features/vault/style.css');
  const payload = f.check();
  fails(payload, 'installer-assets');
  assert.match(payload.output, /cannot stage src\/composer\/features\/vault\/style\.css/);
});

test('the composed stylesheet preserves the existing /style.css route through migration', t => {
  const f = composerStylesFixture(t);
  const staticFile = 'src/service/composerStatic.js';
  const source = fs.readFileSync(path.join(f.dir, staticFile), 'utf8');
  f.write(staticFile, "const STATIC_FILES = { '/style.css': ['style.css', 'text/css'] };\n");
  f.git('add', staticFile, 'src/composer/style.css');
  f.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'legacy stylesheet');
  f.write(staticFile, source);
  passes(f.check());
  f.write(staticFile, source.replace("'/style.css': [readComposerStyles, 'text/css; charset=utf-8'],", ''));
  fails(f.check(), 'browser-assets');
});

test('Composer stylesheet fragments must be listed exactly once and stay private', t => {
  const f = composerStylesFixture(t);
  const [, base, feature] = f.styleFiles;
  f.styleInputs([...f.styleFiles, base]);
  const duplicate = f.check();
  fails(duplicate, 'browser-assets');
  assert.match(duplicate.output, /duplicate stylesheet input src\/composer\/styles\/base\.css/);

  f.styleInputs([base, feature]);
  const omitted = f.check();
  fails(omitted, 'browser-assets');
  assert.match(omitted.output, /omits stylesheet input src\/composer\/style\.css/);
  f.styleInputs([f.styleFiles[0], base]);
  const omittedFeature = f.check();
  fails(omittedFeature, 'browser-assets');
  assert.match(omittedFeature.output, /omits stylesheet input src\/composer\/features\/vault\/style\.css/);

  f.styleInputs();
  f.staticFiles("'/styles/base.css': ['styles/base.css', 'text/css'],");
  const exposed = f.check();
  fails(exposed, 'browser-assets');
  assert.match(exposed.output, /exposes a Composer stylesheet input/);

  f.staticFiles("'/styles.css': [readComposerStyles, 'text/css'],");
  const alias = f.check();
  fails(alias, 'browser-assets');
  assert.match(alias.output, /\/styles\.css exposes the composed Composer stylesheet/);
  f.staticFiles();

  fs.unlinkSync(path.join(f.dir, 'src/composer/styles/base.css'));
  const missing = f.check();
  fails(missing, 'browser-assets');
  assert.match(missing.output, /static file src\/composer\/styles\/base\.css is missing/);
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
