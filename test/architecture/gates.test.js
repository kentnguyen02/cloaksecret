'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { verifyPack } = require('../../scripts/verify-pack');
const read = file => fs.readFileSync(path.resolve(__dirname, '../..', file), 'utf8');

test('package permits browser docs but rejects private roots', () => {
  const pkg = { files: ['src/'] };
  const files = ['package.json', 'LICENSE', 'README.md', 'src/composer/docs/start.html'];
  assert.deepEqual(verifyPack(pkg, files), []);
  for (const file of ['docs/local.md', '.agents/skills/task/SKILL.md', 'DOCS\\notes.md', 'AGENTS.md', 'CLAUDE.md', '.codex/rules.md', 'test-artifacts/results.json', 'test/performance/scan.cjs', 'scripts/benchmark.cjs']) {
    assert.ok(verifyPack(pkg, [...files, file]).some(msg => msg.includes('private data')));
  }
});

test('staged architecture gate stops before version changes and CI checks the base', () => {
  const hook = read('.githooks/pre-commit');
  const gate = hook.indexOf('check-architecture.js" --staged || exit 1');
  assert.ok(gate >= 0 && hook.indexOf('bump-version.js" --hook') > gate);
  const workflow = read('.github/workflows/test.yml');
  assert.match(workflow, /check:architecture -- --base/);
  assert.match(workflow, /npm run test:architecture/);
  assert.match(read('.gitignore'), /^\/\.agents\/$/m);
});
