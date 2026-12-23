'use strict';

// owner arm switch, persisted as shield-arm.json { "armed": bool }.
// missing, unreadable or corrupt: armed. disarmed passes every copy through untouched.
// the tray pause lives in its own file: the service reads shield-arm.json as arm truth.

const fs = require('node:fs');
const path = require('node:path');

const ARM_FILE = 'shield-arm.json';
const PAUSE_FILE = 'shield-pause.json';

function loadArmState(dataDir) {
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(dataDir, ARM_FILE), 'utf8'));
    if (raw && typeof raw.armed === 'boolean') return raw.armed;
    return true;
  } catch {
    return true; // missing / corrupt / unreadable: ARMED default, never fail the boot
  }
}

function saveArmState(dataDir, armed) {
  fs.writeFileSync(path.join(dataDir, ARM_FILE), JSON.stringify({ armed: !!armed }), { mode: 0o600 });
}

function loadPauseState(dataDir) {
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(dataDir, PAUSE_FILE), 'utf8'));
    if (raw && typeof raw.paused === 'boolean') return raw.paused;
    return false;
  } catch {
    return false; // missing / corrupt / unreadable: NOT paused, never fail the boot
  }
}

function savePauseState(dataDir, paused) {
  fs.writeFileSync(path.join(dataDir, PAUSE_FILE), JSON.stringify({ paused: !!paused }), { mode: 0o600 });
}

module.exports = { loadArmState, saveArmState, loadPauseState, savePauseState };
