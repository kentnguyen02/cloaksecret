'use strict';

/**
 * npm publish hook. An accidental publish must never reach the registry: the owner has to set
 * CLOAK_PUBLISH=1 explicitly. Once opted in, the same checks CI runs must pass first.
 */

const { spawnSync } = require('node:child_process');

function runNpm(args) {
  // Node 22 will not spawn the Windows .cmd shim without a shell.
  const res = spawnSync('npm', args, { stdio: 'inherit', windowsHide: true, shell: process.platform === 'win32' });
  if (res.error) throw res.error;
  return res.status === 0;
}

function main(env = process.env, run = runNpm) {
  if (env.CLOAK_PUBLISH !== '1') {
    console.error('REFUSED: npm publish requires CLOAK_PUBLISH=1. Set it only for an intentional release.');
    return 1;
  }
  for (const args of [['run', 'check'], ['run', 'check:docs'], ['test'], ['run', 'verify:pack']]) {
    if (!run(args)) {
      console.error('REFUSED: publish blocked because npm ' + args.join(' ') + ' failed.');
      return 1;
    }
  }
  console.log('publish gate passed');
  return 0;
}

if (require.main === module) process.exit(main());

module.exports = { main };
