'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { performance } = require('node:perf_hooks');

function stats(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return { n: values.length, p50: sorted[Math.ceil(sorted.length * .5) - 1], p95: sorted[Math.ceil(sorted.length * .95) - 1] };
}

async function main() {
  const build = path.resolve(process.argv[2]);
  const { scanApps } = require(path.join(build, 'src/cloak-core/appInventory.js'));
  const { addOwnerApp, loadOwnerApps } = require(path.join(build, 'src/service/ownerApps.js'));
  const { makeTempDir, startTestService, adminCreate, adminFetch } = require(path.join(build, 'test/helpers/servers.js'));
  const { SYNTH_OPENAI } = require(path.join(build, 'test/fixtures/secrets.js'));
  const appCount = Number(process.argv[3] ?? 12);
  const keysPerApp = Number(process.argv[4] ?? 10);
  assert.ok([appCount, keysPerApp].every(n => Number.isSafeInteger(n) && n > 0));
  const root = makeTempDir('cloak-bench-apps-');
  const dataDir = makeTempDir('cloak-bench-data-');
  for (let app = 0; app < appCount; app++) {
    const dir = path.join(root, '.benchagent-' + app);
    fs.mkdirSync(dir);
    const provider = {};
    for (let entry = 0; entry < keysPerApp; entry++) {
      provider['vendor-' + entry] = { options: { apiKey: `sk-bench-${app}-${entry}-abcdefghijklmnopqrstuvwxyz`, baseURL: `https://api.vendor-${entry}.example/v1` } };
    }
    fs.writeFileSync(path.join(dir, 'config.json'), JSON.stringify({ provider }));
    assert.ok(addOwnerApp(dataDir, { dir, name: 'Fixture ' + app }).ok);
  }
  const verifyShape = scan => {
    assert.equal(scan.apps.length, appCount);
    assert.equal(scan.apps.flatMap(a => a.configs).flatMap(c => c.keys).length, appCount * keysPerApp);
  };
  const options = { roots: [root], extraEntries: loadOwnerApps(dataDir).apps, keyIdSecret: Buffer.alloc(32, 1) };
  const view = { referenceToRecord: new Map(), valuesToReference: new Map() };
  const targetApps = new Set([scanApps(view, options).apps[0].id]);
  const targeted = [];
  const core = [];
  for (let index = 0; index < 31; index++) {
    const started = performance.now();
    const data = scanApps(view, options);
    core.push(performance.now() - started);
    verifyShape(data);
    const start = performance.now();
    const partial = scanApps(view, {...options, targetApps});
    targeted.push(performance.now()-start);
    assert.equal(partial.apps.length,1);
  }

  const svc = await startTestService({ dataDir, appScanRoots: [root], vaultMode: 'inline', bindHost: '127.0.0.1' });
  try {
    assert.ok([svc.port, svc.providerPort, svc.modelPort].every(port => port > 0 && port !== 8787 && port !== 8788));
    const credential = await adminCreate(svc, SYNTH_OPENAI, { referenceTag: 'openai' });
    const forced = [];
    const cached = [];
    async function scanHttp(force) {
      const started = performance.now();
      const answer = await adminFetch(svc, 'GET', '/admin/apps/scan' + (force ? '?force=1' : ''));
      const data = await answer.json();
      const ms = performance.now() - started;
      assert.equal(answer.status, 200);
      assert.equal(answer.headers.get('x-cloak-scan-cache'), force ? 'miss' : 'hit');
      verifyShape(data);
      return ms;
    }
    await scanHttp(true);
    for (let index = 0; index < 30; index++) {
      forced.push(await scanHttp(true));
      cached.push(await scanHttp(false));
    }

    async function call(proxy) {
      const url = proxy ? svc.baseUrl + '/proxy/v1/chat/completions' : `http://127.0.0.1:${svc.providerPort}/v1/chat/completions`;
      const started = performance.now();
      const answer = await fetch(url, {
        method: 'POST',
        headers: {
          authorization: 'Bearer ' + (proxy ? credential.reference : SYNTH_OPENAI),
          'content-type': 'application/json',
        },
        body: '{"model":"bench","messages":[{"role":"user","content":"fixture"}]}',
      });
      const data = await answer.json();
      const ms = performance.now() - started;
      assert.equal(answer.status, 200);
      assert.equal(data.object, 'chat.completion');
      return ms;
    }
    const direct = [], proxied = [], delta = [];
    for (let index = 0; index < 80; index++) {
      const firstIsProxy = index % 2 === 0;
      const first = await call(firstIsProxy);
      const second = await call(!firstIsProxy);
      const [d, p] = firstIsProxy ? [second, first] : [first, second];
      if (index < 20) continue;
      direct.push(d); proxied.push(p); delta.push(p - d);
    }

    const parallel = [];
    for(let i=0;i<20;i++) parallel.push(...await Promise.all([call(true),call(true)]));
    const arrivals = [];
    let onArrival;
    const trackOrder = req => {
      const kind = req.url === '/admin/apps/scan?force=1' ? 'scan'
        : req.url === '/proxy/v1/chat/completions' ? 'proxy' : null;
      if (!kind) return;
      arrivals.push(kind);
      onArrival?.(kind);
    };
    const byOrder = {};
    svc.server.prependListener('request', trackOrder);
    try {
      for (const first of ['scan', 'proxy']) {
        const proxyTimes = [], scanTimes = [];
        for (let index = 0; index < 30; index++) {
          arrivals.length = 0;
          const arrived = new Promise(resolve => { onArrival = resolve; });
          const operations = { scan: () => scanHttp(true), proxy: () => call(true) };
          const started = operations[first]();
          const kind = await Promise.race([arrived, started.then(() => null)]);
          assert.equal(kind, first);
          const second = first === 'scan' ? 'proxy' : 'scan';
          const [a, b] = await Promise.all([started, operations[second]()]);
          assert.deepEqual(arrivals, [first, second]);
          proxyTimes.push(first === 'proxy' ? a : b);
          scanTimes.push(first === 'scan' ? a : b);
        }
        byOrder[first] = { proxy: stats(proxyTimes), scan: stats(scanTimes) };
      }
    } finally {
      svc.server.removeListener('request', trackOrder);
    }
    console.log(JSON.stringify({
      appCount, keysPerApp, at: new Date().toISOString(), node: process.version, os: os.release(), cpu: os.cpus()[0]?.model,
      targeted:stats(targeted.slice(1)), coreFirst: core[0], core: stats(core.slice(1)), forced: stats(forced), cached: stats(cached),
      direct: stats(direct), proxied: stats(proxied), delta: stats(delta),
      parallel:stats(parallel), byOrder,
    }));
  } finally {
    await svc.close();
  }
}

main().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
