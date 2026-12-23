'use strict';

const fs = require('node:fs');
const path = require('node:path');

// mode.json wins over CLOAK_VAULT_MODE (P2 audit). the env decides only when no marker exists.
function detectVaultMode(dataDir) {
  try {
    const marker = JSON.parse(fs.readFileSync(path.join(dataDir, 'mode.json'), 'utf8'));
    if (marker.mode === 'isolated') return 'isolated';
    if (marker.mode === 'inline') return 'inline';
  } catch { /* no/unreadable marker: the env decides */ }
  if (process.env.CLOAK_VAULT_MODE === 'isolated') return 'isolated';
  return 'inline';
}

module.exports = { detectVaultMode };
