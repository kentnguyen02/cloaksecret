'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { pruneExpired } = require('../../src/cloak-core/expiring');

test('pruneExpired drops only entries past their expiry, whatever their shape', () => {
  const now = 1_000_000;
  const map = new Map([
    ['stamp', { expiresAt: now - 1 }],
    ['live', { expiresAt: now + 5000 }],
    ['number', now - 1],
    ['forever', null],
  ]);
  const removed = pruneExpired(map, (v) => (typeof v === 'number' ? v : (v && v.expiresAt)), now);
  assert.equal(removed, 2);
  assert.deepEqual([...map.keys()], ['live', 'forever']);
});

test('pruneExpired keeps the map when nothing is expired', () => {
  const map = new Map([['a', { expiresAt: 5 }]]);
  assert.equal(pruneExpired(map, (v) => v.expiresAt, 1), 0);
  assert.equal(map.size, 1);
});
