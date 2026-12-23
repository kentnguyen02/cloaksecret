'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

test('Playground uses only the built-in example and skips cleanup for unconfirmed creation', async () => {
  const code = fs.readFileSync(require.resolve('../../src/composer/docs/playground.js'), 'utf8');
  const requests = [];
  const node = () => ({ appendChild() {}, value: 'edited', classList: { add() {} } });
  const demo = vm.runInNewContext(code.slice(0, code.indexOf("  $('swap-run').addEventListener")) +
    'return { runSwapDemo, runTestDemo }; })()', {
    document: { createElement: node, getElementById: node, createTextNode: node },
    window: {}, sessionStorage: { getItem: () => 'test' },
    navigator: { clipboard: { writeText: async text => requests.push(text) } },
    fetch: async (url, options) => {
      requests.push([url, options.body]);
      return { status: 200, json: async () => ({ id: 'example', reference: 'sample' }) };
    },
  });
  await demo.runSwapDemo();
  assert.equal(requests[0], 'sk-demo-4f8a9c2e7b1d6a3f');
  assert.equal(JSON.parse(requests[1][1]).value, requests[0]);
  assert.equal(requests.length, 2);
});

test('pack gate refuses local data even inside a declared source directory', () => {
  const { verifyPack } = require('../../scripts/verify-pack');
  const pkg = { files: ['src/'] };
  const files = ['package.json', 'README.md', 'LICENSE', 'src/app.js'];
  for (const file of ['src/.env.local', 'src/test.cloakbak-123', 'src/file.cloak-backup-123', 'src/.git/config',
    'src/.cloak-mvp/secrets.enc', 'src/history.jsonl.1', 'src/auth.json', 'src/service.log.old', 'src/key.pem',
    'src/master.key.dpapi', 'src/migrate.key', 'doc/internal.md', 'src/.private.tmp', 'src/profile.db-wal']) {
    const errors = verifyPack(pkg, [...files, file]);
    assert.equal(errors.length, 1, file);
    assert.ok(!errors[0].includes(file));
  }
  assert.deepEqual(verifyPack(pkg, files), []);
});

test('release transitions preserve ordered beta, RC and stable versions', () => {
  const { releaseVersion } = require('../../scripts/bump-version');
  for (const [from, to] of [['0.1.82','0.2.0-beta.1'],['0.2.0-beta.2','0.2.0-beta.10'],
    ['0.2.0-beta.10','0.2.0-rc.1'],['0.2.0-rc.1','0.2.0']]) assert.equal(releaseVersion(from, to), to);
  for (const bad of ['0.2.0-beta.1','0.2.0-beta.2','0.1.99','0.2.0-rc.01','0.2.0-alpha','1.0']) {
    assert.throws(() => releaseVersion('0.2.0-beta.2', bad), /release/);
  }
});
