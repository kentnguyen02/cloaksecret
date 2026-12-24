'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const inventory = require('../../src/cloak-core/appInventory');
const { rewriteValueToFile } = require('../../src/cloak-core/integration/writers');
const { rollbackFile } = require('../../src/cloak-core/integration/rollback');

test('the public backup provider covers direct writes and rollback across modules', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-write-'));
  t.after(() => {
    inventory.setBackupKeyProvider(null);
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const file = path.join(dir, '.env');
  const original = 'REV=0\r\nSIBLING=kept\r\n';
  fs.writeFileSync(file, original);
  inventory.setBackupKeyProvider(() => Buffer.alloc(32, 7));

  const result = rewriteValueToFile(file, 'REV=0', 'REV=1');
  assert.equal(result.verified, true);
  assert.equal(fs.readFileSync(file, 'utf8'), original.replace('REV=0', 'REV=1'));
  const backup = fs.readFileSync(result.backupPath, 'utf8');
  assert.equal(backup.includes('SIBLING=kept'), false);
  assert.equal(inventory.unwrapBackup(backup, file), original);
  assert.equal(rollbackFile(result.backupPath, file, ['REV=0']), true);
  assert.equal(fs.readFileSync(file, 'utf8'), original);
});
