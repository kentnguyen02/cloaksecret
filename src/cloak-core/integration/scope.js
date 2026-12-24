'use strict';

const os = require('node:os');
const path = require('node:path');
const { profileRoots, realOrNull, withinRoot } = require('../inventory/profiles');

let defaultScopeRoots = null;
// allowed write scopes: the caller's own scan root, else every root this process may scan plus tmpdir.
function scopeRootsOf(opts) {
  if (opts && typeof opts.scopeRoot === 'string' && opts.scopeRoot) return [opts.scopeRoot];
  if (!defaultScopeRoots) defaultScopeRoots = [...profileRoots(), os.tmpdir()];
  return defaultScopeRoots;
}

// true when the REAL target of a write sits outside every allowed scope (F04-1). a junction or symlink
// under a scanned root redirects read, backup and rename elsewhere. a hop above the root cancels out,
// any hop below it is a refusal. an unresolvable target uses its parent's real path.
function escapesScope(file, opts) {
  const parentReal = realOrNull(file) || (() => {
    const dir = realOrNull(path.dirname(file));
    return dir ? path.join(dir, path.basename(file)) : null;
  })();
  if (!parentReal) return false;
  return !scopeRootsOf(opts).some(root => withinRoot(parentReal, root));
}

module.exports = { escapesScope };
