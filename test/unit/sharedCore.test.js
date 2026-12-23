'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

test('CLI and Shield retain the shared Core exports', () => {
  const removal = require('../../src/cloak-core/integration/removal');
  const mode = require('../../src/cloak-core/vault/mode');
  assert.equal(require('../../bin/cloak-setup').prepareRemoval, removal.prepareRemoval);
  assert.equal(require('../../src/shield/vault').detectVaultMode, mode.detectVaultMode);
  assert.equal(typeof mode.detectVaultMode, 'function');
  assert.equal(typeof removal.prepareRemoval, 'function');
});

test('Service no longer registers the retired Baloo font', () => {
  const dir = path.resolve(__dirname, '../../src/service');
  for (const file of fs.readdirSync(dir).filter(name => name.endsWith('.js'))) {
    assert.doesNotMatch(fs.readFileSync(path.join(dir, file), 'utf8'), /baloo2-var\.ttf/);
  }
});
