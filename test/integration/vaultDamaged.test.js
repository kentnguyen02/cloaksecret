'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir, startTestService, adminFetch, adminCreate, scopeFetch } = require('../helpers/servers');

// M21 follow-up: an unreadable record blocks create/swap, but a bare
// counter could never go down. Once the record is gone, the next refusal check re-probes
// and stops blocking - without a service restart.
test('a deleted damaged record stops blocking create: the guard reconciles instead of latching', async (t) => {
  const dataDir = makeTempDir('cloak-vault-damaged-');
  const first = await startTestService({ dataDir });
  const created = await adminCreate(first, 'sk-test-damaged-0000000001');
  await first.close();

  // Corrupt the stored ciphertext: the record stays listed, but GCM auth now fails on read.
  const storePath = path.join(dataDir, 'secrets.enc');
  const db = JSON.parse(fs.readFileSync(storePath, 'utf8'));
  const rec = db.credentials[created.id];
  assert.ok(rec && rec.ct, 'the credential is on disk');
  rec.ct = (rec.ct[0] === 'A' ? 'B' : 'A') + rec.ct.slice(1);
  fs.writeFileSync(storePath, JSON.stringify(db));

  const second = await startTestService({ dataDir });
  t.after(() => second.close());

  const blocked = await adminFetch(second, 'POST', '/admin/credentials', {
    body: JSON.stringify({ value: 'sk-test-new-0000000002', provider: 'mock-provider' }),
  });
  assert.equal(blocked.status, 503, 'an unreadable record still blocks while it is unreadable');

  // The Shield's rewind lane removes the record without decrypting it.
  const del = await scopeFetch(second, 'shield', 'DELETE', `/admin/shield/rewind/${created.id}`);
  assert.equal(del.status, 200, 'the damaged record can be removed');
  assert.equal((await del.json()).deleted, true);

  const after = await adminFetch(second, 'POST', '/admin/credentials', {
    body: JSON.stringify({ value: 'sk-test-new-0000000003', provider: 'mock-provider' }),
  });
  assert.equal(after.status, 201, 'once the record is gone the guard stops blocking');
});
