'use strict';

/**
 * Launch an isolated Cloak service for verification and hold it open.
 *
 * The harness lives HERE, not in test/helpers/servers.js (audit 2026-11-28 F07-2): package.json
 * ships bin/, src/, scripts/, skills/ and assets/, so a relative require into test/ resolved in
 * the repo and threw "Cannot find module '../../test/helpers/servers'" for everyone who
 * installed the package. This file now depends only on shipped code.
 *
 * The data dir AND the deploy stamp are temporary. The CLI --demo launch does NOT isolate the
 * deploy stamp (server.js:553), so it would read the live C:\ProgramData stamp and corrupt the
 * version proof.
 *
 * Demo mode needs test-doubles/, which is dev-only and absent from the tarball, so it is used
 * only where it exists; an installed package gets the production paths against the temp dir.
 *
 * Usage:
 *   node skills/verify-cloak/launch.js <port>
 *
 * Prints READY with the base URL, data dir, and stamp path. Stays alive until SIGINT or
 * SIGTERM, then closes the service and removes only the data dir it created.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startService } = require('../../src/service/server');
const { readRepoCommit } = require('../../src/cloak-core/updateStatus');

const repoRoot = path.resolve(__dirname, '..', '..');

const port = Number(process.argv[2] || 0);
if (!Number.isInteger(port) || port < 0 || port > 65535) {
  console.error('Usage: node skills/verify-cloak/launch.js [port]  (0 = ephemeral)');
  process.exit(2);
}

const doublesDir = path.join(repoRoot, 'test-doubles');
const demo = ['mockProvider.js', 'mockModel.js'].every((f) => fs.existsSync(path.join(doublesDir, f)));

/** Start the service on a fresh temp data dir with its own deploy stamp. */
async function startIsolatedService() {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-verify-'));
  const svc = await startService({
    port,
    dataDir,
    quiet: true,
    demo,
    // Tests must not read the host's real deploy stamp (a local install would make drift
    // depend on whichever commit happened to be deployed on the machine).
    deployStampPath: path.join(dataDir, 'deploy-stamp.json'),
  });
  svc.dataDir = dataDir;
  svc.baseUrl = `http://127.0.0.1:${svc.port}`;
  return svc;
}

let svc = null;
let stopping = false;

async function shutdown() {
  if (stopping) return;
  stopping = true;
  const dir = svc ? svc.dataDir : null;
  try { if (svc) await svc.close(); } catch { /* already closed */ }
  // The service's own temp-dir sweep runs from a node:test after() hook, which does not fire
  // in a plain process. Remove only the dir this run created.
  try { if (dir) fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 }); } catch { /* best effort */ }
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

(async () => {
  // deployStampPath points into the temp dir but startService does not create the file.
  // Write a stamp matching the CURRENT repo so the baseline is "up to date". A staged
  // build is then simulated by changing this temp stamp in the update-control recipe.
  svc = await startIsolatedService();
  const version = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8')).version;
  fs.writeFileSync(
    path.join(svc.dataDir, 'deploy-stamp.json'),
    JSON.stringify({
      version,
      commit: readRepoCommit(repoRoot),
      installedAt: new Date().toISOString(),
    }),
    'utf8',
  );
  console.log(`READY ${svc.baseUrl} DATA_DIR=${svc.dataDir} STAMP=${svc.dataDir}/deploy-stamp.json`);
})().catch((e) => {
  console.error('LAUNCH_FAILED ' + (e && e.message ? e.message : String(e)));
  process.exit(1);
});
