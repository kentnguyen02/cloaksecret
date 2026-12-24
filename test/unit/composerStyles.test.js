'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { STYLE_FILES, readComposerStyles } = require('../../src/service/composerStyles');

test('Composer preserves cascade order across shared and feature styles', () => {
  const order = [
    'styles/tokens.css', 'styles/themes.css', 'styles/base.css', 'styles/navigation.css',
    'features/home/style.css', 'styles/buttons.css', 'styles/tables.css', 'styles/dialogs.css',
    'features/history/style.css', 'styles/notifications.css', 'styles/motion.css', 'styles/narrow.css',
    'features/settings/updates.css', 'features/connections/style.css', 'features/discovery/style.css',
    'features/discovery/addApp.css', 'styles/layout.css', 'styles/header.css', 'style.css',
    'features/home/overview.css', 'features/connections/receipt.css', 'features/vault/style.css',
    'styles/controls.css', 'features/unassigned/style.css', 'features/settings/style.css',
  ];
  assert.deepEqual(STYLE_FILES, order);
});

test('Composer styles expose an ordered list of physical source files and concatenate their exact bytes', () => {
  assert.ok(Array.isArray(STYLE_FILES));
  assert.ok(STYLE_FILES.length > 0);
  assert.ok(STYLE_FILES.every((file) => typeof file === 'string'
    && (file === 'style.css' || file.startsWith('styles/') || file.startsWith('features/'))
    && file.endsWith('.css') && !file.includes('\\')));
  const expected = Buffer.concat(STYLE_FILES.map((file) => fs.readFileSync(
    path.join(__dirname, '..', '..', 'src', 'composer', file),
  )));
  assert.ok(Buffer.isBuffer(readComposerStyles()));
  assert.deepEqual(readComposerStyles(), expected);
});

test('Composer style manifest has no duplicate paths and every physical CSS file is listed', () => {
  const listed = new Set(STYLE_FILES);
  assert.equal(listed.size, STYLE_FILES.length, 'style paths are unique');
  const root = path.join(__dirname, '..', '..', 'src', 'composer');
  const physical = [];
  const visit = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) visit(full);
      else if (entry.isFile() && entry.name.endsWith('.css')) {
        const rel = path.relative(root, full).split(path.sep).join('/');
        if (rel === 'style.css' || rel.startsWith('styles/') || rel.startsWith('features/')) physical.push(rel);
      }
    }
  };
  visit(root);
  assert.deepEqual([...listed].sort(), physical.sort(), 'every Composer CSS file is represented exactly once');
});
