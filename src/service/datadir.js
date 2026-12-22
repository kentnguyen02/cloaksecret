'use strict';

// data dir: explicit arg, CLOAK_DATA_DIR, ~/.cloak-mvp. same-user processes can read it anyway.

const path = require('node:path');
const os = require('node:os');

function resolveDataDir(explicit = null) {
  if (explicit) return path.resolve(explicit);
  if (process.env.CLOAK_DATA_DIR) return path.resolve(process.env.CLOAK_DATA_DIR);
  return path.join(os.homedir(), '.cloak-mvp');
}

module.exports = { resolveDataDir };
