'use strict';

const fs = require('node:fs');
const path = require('node:path');

function createSystemRestart({
  dir, demo, options,
}) {
// ---- Service panel + Shield command channel (build contract) -------------------------------
  // isolation marker read once per boot. restart fires only when we run as the isolated
  // scheduled task; an inline run is honestly refused (409).
  const serviceMarker = (() => {
    try {
      const m = JSON.parse(fs.readFileSync(path.join(dir, 'mode.json'), 'utf8'));
      return m && m.mode === 'isolated' ? m : null;
    } catch { return null; }
  })();
  const serviceTaskName = (serviceMarker && typeof serviceMarker.taskName === 'string' && serviceMarker.taskName)
    ? serviceMarker.taskName
    : 'CloakService';
  const runsAsTask = !demo && !!serviceMarker && options.vaultMode === 'isolated';

  function defaultRestartScheduler(taskName) {
    const { execFile } = require('node:child_process');
    const run = (args) => new Promise((resolve) => {
      execFile('schtasks', args, { windowsHide: true, timeout: 15000 }, (err) => resolve(!err));
    });
    return (async () => {
      const ended = await run(['/End', '/TN', taskName]);
      const started = await run(['/Run', '/TN', taskName]);
      return { ended, started };
    })();
  }
  return {
    runsAsTask, serviceTaskName, defaultRestartScheduler,
  };
}

module.exports = { createSystemRestart };
