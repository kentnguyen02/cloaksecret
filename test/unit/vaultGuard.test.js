'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { reconcileDamaged } = require('../../src/cloak-core/vaultGuard');

test('damaged vault ids clear when the record heals or disappears, and keep blocking while damaged', () => {
  const ids = new Set(['healed', 'gone', 'still']);
  const verdicts = { healed: 'ok', gone: 'gone', still: 'damaged' };
  const left = reconcileDamaged(ids, (id) => verdicts[id]);
  assert.equal(left, 1, 'only the still-damaged record blocks');
  assert.deepEqual([...ids], ['still'], 'healed and deleted ids are dropped');
});

test('an id that is still unreadable is never dropped', () => {
  const ids = new Set(['a']);
  reconcileDamaged(ids, () => 'damaged');
  assert.deepEqual([...ids], ['a']);
});
