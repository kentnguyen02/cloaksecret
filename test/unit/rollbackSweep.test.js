'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { sweepRollbackTmps } = require('../../src/cloak-core/appInventory');

test('stale rollback tmp files are swept, fresh ones are left alone', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-rollback-'));
  try {
    const live = path.join(dir, '.env');
    fs.writeFileSync(live, 'KEY=1\n');
    const stale = `${live}.rollback-tmp-1111`;
    const fresh = `${live}.rollback-tmp-2222`;
    const other = path.join(dir, 'other.rollback-tmp-3333');
    fs.writeFileSync(stale, 'OLD=1\n');
    fs.writeFileSync(fresh, 'NEW=1\n');
    fs.writeFileSync(other, 'X=1\n');
    const old = new Date(Date.now() - 60 * 60 * 1000);
    fs.utimesSync(stale, old, old);
    fs.utimesSync(other, old, old);

    const removed = sweepRollbackTmps(live);

    assert.equal(removed, 1, 'one stale sibling removed');
    assert.equal(fs.existsSync(stale), false, 'the stale plaintext tmp is gone');
    assert.equal(fs.existsSync(fresh), true, 'an in-flight tmp survives the age gate');
    assert.equal(fs.existsSync(other), true, 'only this config file\'s tmps are touched');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
