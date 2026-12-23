'use strict';

/**
 * Verify the npm tarball contains every file the manifest declares. `npm pack --dry-run` exits 0
 * even when a declared file is missing on disk — it silently omits it — so CI needs this check
 * to catch a broken publish artifact before it reaches a user.
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

/** Pure check over the manifest and the packed path list. Returns one message per problem. */
function verifyPack(pkg, packedPaths) {
  const present = new Set(packedPaths);
  const errors = [];
  const privateDir = /(^|\/)(?:\.git|\.cloak(?:-mvp)?|doc|\.aws|\.ssh)(?:\/|$)/i;
  const privateFile = /(?:^|\/)(?:\.env(?:\..*)?|auth\.json|master\.key(?:\..*)?|.*-token\.json)$|\.(?:cloakbak|cloak-backup|rollback-tmp|cloak-tmp)(?:-|$)|\.(?:log|jsonl)(?:\..*)?$|\.(?:db|sqlite3?)(?:-wal|-shm)?$|\.(?:enc|pem|pfx|key|token|bak|tmp|dpapi)$/i;
  for (const file of packedPaths) {
    const name = file.replaceAll('\\', '/');
    if (/^(?:docs|doc|\.agents|\.codex|AGENTS\.md|CLAUDE\.md|test|test-artifacts|scripts\/benchmark\.cjs)(?:\/|$)/i.test(name) || privateDir.test(name) || privateFile.test(name)) errors.push('Possible private data in package. Review the local pack manifest.');
  }
  const declared = Array.isArray(pkg.files) ? pkg.files : [];
  if (declared.length === 0) errors.push('package.json declares no files - the tarball would be empty');
  for (const entry of declared) {
    const name = String(entry);
    if (name.endsWith('/')) {
      if (!packedPaths.some((p) => p.startsWith(name))) errors.push('declared directory is missing from the tarball: ' + name);
    } else if (!present.has(name)) {
      errors.push('declared file is missing from the tarball: ' + name);
    }
  }
  for (const [cmd, rel] of Object.entries(pkg.bin || {})) {
    if (!present.has(rel)) errors.push('bin target is missing from the tarball: ' + rel + ' (' + cmd + ')');
  }
  if (!present.has('package.json')) errors.push('package.json is missing from the tarball');
  if (!present.has('README.md')) errors.push('README.md is missing from the tarball');
  if (!present.has('LICENSE')) errors.push('LICENSE is missing from the tarball');
  return errors;
}

/**
 * Every relative require inside a packed .js file must resolve to a packed file.
 *
 * `npm pack` only carries what `files` names, so a shipped file may require a dev tree the
 * tarball does not have and still pass every check that only looks at the manifest. That is
 * exactly how skills/verify-cloak/launch.js shipped a launcher that threw on its first line
 * (audit 2026-11-28 F07-2): it required ../../test/helpers/servers, and test/ is not packed.
 *
 * @param {string} root directory the packed paths are relative to
 * @param {string[]} packedPaths packed file list
 * @returns {string[]} one message per unresolved relative require
 */
function verifyRequires(root, packedPaths) {
  const present = new Set(packedPaths);
  const errors = [];
  const specifier = /require\(\s*['"](\.[^'"]*)['"]\s*\)/g;
  for (const rel of packedPaths) {
    if (!rel.endsWith('.js')) continue;
    let text;
    try { text = fs.readFileSync(path.join(root, rel), 'utf8'); } catch (e) { errors.push('cannot read packed file ' + rel + ': ' + (e.message || e)); continue; }
    let m;
    specifier.lastIndex = 0;
    while ((m = specifier.exec(text))) {
      const target = path.posix.normalize(path.posix.join(path.posix.dirname(rel), m[1]));
      const found = [target, target + '.js', target + '/index.js', target + '.json']
        .some((candidate) => present.has(candidate));
      if (!found) errors.push('unresolved relative require in packed file: ' + rel + ' -> ' + m[1] + ' (' + target + ')');
    }
  }
  return errors;
}

/** Boundary: ask npm for the dry-run manifest and return its packed paths. */
function packFileList(root) {
  // Node 22 refuses to spawn a Windows .cmd shim without a shell.
  const res = spawnSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'],
    { cwd: root, encoding: 'utf8', timeout: 120000, windowsHide: true, shell: process.platform === 'win32' });
  if (res.error || res.status !== 0) throw new Error('npm pack --dry-run failed: ' + (res.stderr || res.error || 'exit ' + res.status));
  const parsed = JSON.parse(res.stdout);
  const entry = Array.isArray(parsed) ? parsed[0] : parsed[Object.keys(parsed)[0]];
  if (!entry || !Array.isArray(entry.files)) throw new Error('npm pack --dry-run returned no file list');
  return entry.files.map((f) => f.path);
}

function main() {
  const root = path.resolve(__dirname, '..');
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const packed = packFileList(root);
  const errors = [...verifyPack(pkg, packed), ...verifyRequires(root, packed)];
  for (const error of errors) console.error('FAIL ' + error);
  console.log(errors.length === 0 ? 'tarball contains all declared files' : 'tarball verification failed');
  if (errors.length) process.exit(1);
}

if (require.main === module) main();

module.exports = { verifyPack, verifyRequires, packFileList };
