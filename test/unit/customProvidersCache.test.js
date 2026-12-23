'use strict';

/** Audit fix 2026-11-20 (finding 16): customProviders' mtime cache returned the PREVIOUS
 *  cache when providers.json vanished (statSync throw inside the try) — a deleted
 *  providers.json kept routing forever. A stat failure now reads as "no file": the cache
 *  recomputes EMPTY and custom-provider routing stops immediately. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir, startTestService, adminCreate, adminFetch } = require('../helpers/servers');

const PROVIDER_DEF = {
  cachevendor: {
    displayName: 'Cache vendor',
    baseUrl: 'https://cachevendor.example/v1',
    authStyle: 'authorization-bearer',
    allowedPathPrefixes: ['/v1/'],
  },
};

async function routingOf(svc, reference) {
  const res = await adminFetch(svc, 'GET', '/admin/credentials');
  const row = (await res.json()).credentials.find((c) => c.reference === reference);
  return row ? row.routing : null;
}

test('a deleted providers.json stops custom-provider routing immediately', async (t) => {
  const dataDir = makeTempDir('cloak-cache-');
  const svc = await startTestService({ dataDir });
  t.after(() => svc.close());

  fs.writeFileSync(path.join(dataDir, 'providers.json'), JSON.stringify({ providers: PROVIDER_DEF }));
  const cred = await adminCreate(svc, 'sk-cache-0123456789abcdef', { provider: 'cachevendor' });
  assert.equal(await routingOf(svc, cred.reference), 'proxy', 'the custom provider routes while the file exists');

  fs.rmSync(path.join(dataDir, 'providers.json'), { force: true });
  assert.equal(await routingOf(svc, cred.reference), 'protect-only', `the deleted table no longer routes (stat failure is a missing file, not a stale cache)`);
});
