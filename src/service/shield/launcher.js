'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { ownerNodeFromStartupVbs, shieldWrapperFileContent } = require('../shieldLauncher');
const { defaultShieldTaskRunner } = require('../shieldTask');
const { processAlive } = require('../../cloak-core/filelock');

function createShieldLauncher({
  shieldStateDir, options, repoRoot, deployedRepoPath, ownerContext, logger, shieldWrapperPath, shieldPidPath,
}) {
  function writeShieldLaunchWrapper() {
    fs.mkdirSync(shieldStateDir, { recursive: true });
    const appRoot = options.repoRoot || repoRoot;
    const deployedRepo = deployedRepoPath(appRoot);
    const cloakJsPath = path.join(deployedRepo || appRoot, 'bin', 'cloak.js');
    let nodePath = process.execPath;
    if (options.shieldNodePath) {
      nodePath = options.shieldNodePath;
    } else if (deployedRepo) {
      const vbsPath = options.ownerStartupVbsPath || path.join(
        ownerContext.ownerProfile || os.homedir(), 'AppData', 'Roaming', 'Microsoft',
        'Windows', 'Start Menu', 'Programs', 'Startup', 'CloakService.vbs');
      let ownerNode = null;
      try { ownerNode = ownerNodeFromStartupVbs(fs.readFileSync(vbsPath, 'utf8')); } catch {  }
      if (ownerNode) nodePath = ownerNode;
      else logger.security('shield-owner-node-unresolved', { vbsPath, hint: 'Startup CloakService.vbs has no owner node path — launching with the service node' });
    }
    const content = shieldWrapperFileContent(nodePath, cloakJsPath);
    // launcher file is UTF-16LE + BOM: wscript reads it natively, unicode owner paths survive.
    fs.writeFileSync(shieldWrapperPath, Buffer.from('\uFEFF' + content, 'utf16le'));
  }

  const shieldRunner = options.shieldTaskRunner
    ? (typeof options.shieldTaskRunner === 'function' ? options.shieldTaskRunner() : options.shieldTaskRunner)
    : defaultShieldTaskRunner(shieldWrapperPath);

  function shieldRunningNow() {
    if (typeof options.shieldLiveness === 'function') return !!options.shieldLiveness();
    try {
      const pid = parseInt(fs.readFileSync(shieldPidPath, 'utf8'), 10);
      return !!(pid && processAlive(pid));
    } catch { return false; }
  }
  return { writeShieldLaunchWrapper, shieldRunner, shieldRunningNow };
}

module.exports = { createShieldLauncher };
