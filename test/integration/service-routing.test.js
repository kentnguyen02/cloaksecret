'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { startTestService } = require('../helpers/servers');

test('admin routes authenticate unknown paths before they can reach fallback', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  const unknownPath = '/admin/__routing_probe__';
  const anonymous = await fetch(svc.baseUrl + unknownPath);
  assert.equal(anonymous.status, 401);
  assert.deepEqual(await anonymous.json(), { error: 'unauthorized' });

  const authorized = await fetch(svc.baseUrl + unknownPath, {
    headers: { authorization: `Bearer ${svc.adminToken}` },
  });
  assert.equal(authorized.status, 404);
  assert.deepEqual(await authorized.json(), { error: 'not_found' });
  assert.match(authorized.headers.get('content-type'), /application\/json/);
});

test('admin method and path routing stays isolated to its service instance', async (t) => {
  const first = await startTestService();
  const second = await startTestService();
  t.after(async () => { await Promise.all([first.close(), second.close()]); });

  const valid = await fetch(first.baseUrl + '/admin/status/', {
    headers: { authorization: `Bearer ${first.adminToken}` },
  });
  assert.equal(valid.status, 200);
  assert.match(valid.headers.get('content-type'), /application\/json/);
  assert.notEqual((await valid.text()).trim(), '');

  const wrongMethod = await fetch(first.baseUrl + '/admin/status', {
    method: 'POST', headers: { authorization: `Bearer ${first.adminToken}` },
  });
  assert.equal(wrongMethod.status, 404);
  assert.deepEqual(await wrongMethod.json(), { error: 'not_found' });

  const wrongInstance = await fetch(second.baseUrl + '/admin/status', {
    headers: { authorization: `Bearer ${first.adminToken}` },
  });
  assert.equal(wrongInstance.status, 401);
  assert.deepEqual(await wrongInstance.json(), { error: 'unauthorized' });
});
