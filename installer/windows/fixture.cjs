'use strict';
const path = require('node:path');
const { serviceCall } = require(path.resolve('bin/cloak-surface.js'));

async function guestFixture(step, url) {
  const call = (method, route, data) => serviceCall(url, method, '/admin/apps/' + route, data,
    (input, init) => fetch(input, { ...init, redirect: 'error', signal: AbortSignal.timeout(60000) }));
  async function key(id) {
    const scan = await call('GET', 'scan?force=1');
    const keys = scan.apps.find(app => app.id === id).configs.flatMap(cfg => cfg.keys);
    if (keys.length !== 1) throw Error('Unexpected fixture count');
    return keys[0];
  }
  if (step === 'seed') {
    const raw = await key('hermes');
    if (raw.kind !== 'raw' || !raw.targetId) throw Error('Unexpected fixture');
    await call('POST', 'cloak-all', { targets: [raw.targetId] });
    const pick = await call('POST', 'cloak-pick', {
      value: 'sk-or-v1-' + '8'.repeat(64), upstreamUrl: 'https://openrouter.ai/api/v1', apps: ['zcode'],
    });
    if (pick.success !== 1) throw Error('Install failed');
  }
  const a = await key('hermes'), b = await key('zcode');
  if (a.status !== 'cloaked' || b.status !== 'cloaked' || !a.reference || !b.reference ||
      a.reference === b.reference || a.origin !== 'consumer' || b.origin === 'consumer') throw Error('Unexpected bindings');
}
module.exports = guestFixture;
if (require.main === module) {
  if (process.argv[3] !== '--disposable-guest') throw Error('Run acceptance.ps1 in a clean guest');
  guestFixture(process.argv[2], 'http://127.0.0.1:8787').catch(() => {
    console.error('Fixture verification failed. Review guest diagnostics privately.');
    process.exitCode = 1;
  });
}
