'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createAdminHandler } = require('../../src/service/http/admin');

test('admin dispatch stops even when a matched handler returns undefined', async () => {
  const calls = [];
  const handle = createAdminHandler({
    authScope: () => 'shield',
    routes: [
      async () => { calls.push('matched'); },
      async () => { calls.push('unexpected'); },
    ],
    updateChannel: { route: '/internal' },
  });
  await handle({ method: 'GET' }, {}, new URL('http://localhost/admin/example'));
  assert.deepEqual(calls, ['matched']);
});
