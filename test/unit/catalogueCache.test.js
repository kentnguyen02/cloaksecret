'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { countBuiltinCatalogue } = require('../../src/cloak-core/appInventory');

test('catalogue cache invalidates a same-size replacement with restored mtime', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-cat-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const file = path.join(root, 'catalogue.json');
  const entry = { builtinCatalogue: { rel: 'catalogue.json', kind: 'builtin-prefix' } };
  fs.writeFileSync(file, '{"provider":{"builtin:a":{}}}');
  const realStat = fs.statSync;
  let change = 1;
  fs.statSync = function (p, ...args) {
    const stat = realStat.call(fs, p, ...args);
    if (String(p) === file) { stat.mtimeMs = 100; stat.ctimeMs = change; }
    return stat;
  };
  t.after(() => { fs.statSync = realStat; });
  assert.equal(countBuiltinCatalogue(entry, root), 1);
  fs.writeFileSync(file, '{"provider":{"ordinaryx":{}}}');
  change++;
  assert.equal(countBuiltinCatalogue(entry, root), 0);
});

test('catalogue count reuses the computed result on repeated lookups', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-cat-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, 'catalogue.json'), JSON.stringify({ provider: { 'builtin:a': {}, 'builtin:b': {} } }));
  const entry = { builtinCatalogue: { rel: 'catalogue.json', kind: 'builtin-prefix' } };
  const realKeys = Object.keys;
  let enumerations = 0;
  Object.keys = function (obj) {
    if (obj && obj['builtin:a'] && obj['builtin:b']) enumerations++;
    return realKeys(obj);
  };
  t.after(() => { Object.keys = realKeys; });
  assert.equal(countBuiltinCatalogue(entry, root), 2);
  assert.equal(countBuiltinCatalogue(entry, root), 2);
  assert.equal(enumerations, 1);
});
