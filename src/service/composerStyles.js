'use strict';

const fs = require('node:fs');
const path = require('node:path');

// Cascade order is shared by the HTTP response, selector checks and tests.
const STYLE_FILES = [
  'styles/tokens.css',
  'styles/themes.css',
  'styles/base.css',
  'styles/navigation.css',
  'features/home/style.css',
  'styles/buttons.css',
  'styles/tables.css',
  'styles/dialogs.css',
  'features/history/style.css',
  'styles/notifications.css',
  'styles/motion.css',
  'styles/narrow.css',
  'features/settings/updates.css',
  'features/connections/style.css',
  'features/discovery/style.css',
  'features/discovery/addApp.css',
  'styles/layout.css',
  'styles/header.css',
  'style.css',
  'features/home/overview.css',
  'features/connections/receipt.css',
  'features/vault/style.css',
  'styles/controls.css',
  'features/unassigned/style.css',
  'features/settings/style.css',
];
Object.freeze(STYLE_FILES);

const sources = STYLE_FILES.map(file => path.join(__dirname, '..', 'composer', file));
let cached;

function readComposerStyles() {
  // Check every input, including after a hit. Missing files must still fail the request.
  const stats = sources.map(file => fs.statSync(file));
  if (cached && stats.every((stat, index) => {
    const prior = cached.stats[index];
    return stat.ino === prior.ino && stat.size === prior.size &&
      stat.mtimeMs === prior.mtimeMs && stat.ctimeMs === prior.ctimeMs;
  })) return cached.content;

  const content = Buffer.concat(sources.map(file => fs.readFileSync(file)));
  cached = { stats, content };
  return content;
}

module.exports = { STYLE_FILES, readComposerStyles };
