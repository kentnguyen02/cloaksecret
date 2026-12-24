'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const MAX_PROFILES = 10;

function realOrNull(p) {
  try {
    return (typeof fs.realpathSync.native === 'function' ? fs.realpathSync.native : fs.realpathSync)(p);
  } catch { return null; }
}

function withinRoot(realTarget, root) {
  const realRoot = realOrNull(root);
  if (!realRoot) return false;
  const norm = (s) => (process.platform === 'win32' ? s.toLowerCase() : s);
  const target = norm(realTarget);
  const base = norm(realRoot).replace(/[\\/]+$/, '');
  return target === base || target.startsWith(base + path.sep);
}

// candidate roots: every C:\Users\<name> (bounded) plus the current home. never derive the users dir
// from os.homedir() on windows: the service runs as SYSTEM, whose home is systemprofile.
function profileRoots(homedir = os.homedir(), opts = {}) {
  const roots = new Set();
  if (process.platform === 'win32') {
    const usersDir = opts.usersDir || path.join(process.env.SystemDrive || 'C:', 'Users');
    try {
      for (const name of fs.readdirSync(usersDir)) {
        if (['Public', 'Default', 'Default User', 'All Users'].includes(name)) continue;
        // F6 (external scan audit 2026-12-04): TEMP junk profiles (this box: six
        // "TEMP.Font Driver Host.00*" dirs) spent scan-root slots in readdir order, so a
        // real profile past the cap was skipped. they are never real users.
        if (/^temp([.\-_ ]|$)/i.test(name)) continue;
        const full = path.join(usersDir, name);
        try { if (fs.statSync(full).isDirectory()) roots.add(full); } catch { /* unreadable */ }
        if (roots.size >= MAX_PROFILES) break;
      }
    } catch { /* users dir unreadable: home-only fallback */ }
  }
  if (!roots.size) roots.add(path.resolve(homedir));
  return [...roots];
}

// owner profile roots (S3, audit 2026-11-06): the default scan target is the OWNER's profile only. the old
// sweep disclosed other users' key metadata and let SYSTEM rewrite their configs. opts.ownerProfile wins
// when it is an existing dir, else the current home (systemprofile for SYSTEM: fewer, never more).
function ownerProfileRoots(homedir = os.homedir(), opts = {}) {
  if (opts.ownerProfile) {
    const p = path.resolve(opts.ownerProfile);
    try { if (fs.statSync(p).isDirectory()) return [p]; } catch { /* fall through to home */ }
  }
  return [path.resolve(homedir)];
}

// coverage paths stay relative to their root; a candidate dropped at its own dir (swept, no row)
// would otherwise render as an empty string and lose the only name it has.
function relOf(root, p) {
  const rel = path.relative(root, p).split(path.sep).join('/');
  return rel || path.basename(p);
}

module.exports = { relOf, profileRoots, realOrNull, withinRoot, ownerProfileRoots };
