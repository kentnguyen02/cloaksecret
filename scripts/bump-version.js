#!/usr/bin/env node
'use strict';

/**
 * Bump the package patch version by one: 0.1.1 -> 0.1.2.
 *
 * Writes package.json and both version fields in package-lock.json. Refuses to write
 * anything unless both files parse, both currently agree on the same version, and the
 * patch bumps support stable, beta, and RC versions. Use --to for explicit release transitions.
 *
 * Usage: node scripts/bump-version.js [--dir <repo root>] [--to 0.2.0-beta.1]
 */

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(beta|rc)\.[1-9]\d*)?$/;

function nextPatch(version) {
  const m = SEMVER.exec(version);
  if (!m) throw new Error(`version must be major.minor.patch, got ${JSON.stringify(version)}`);
  return [m[1], m[2], BigInt(m[3]) + 1n].join('.') + (m[4] ? '-' + m[4] + '.1' : '');
}

function releaseVersion(from, to) {
  function parts(value) {
    const m = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(beta|rc)\.([1-9]\d*))?$/.exec(value);
    if (!m) throw new Error('Invalid release version');
    return [m[1], m[2], m[3], m[4] === 'beta' ? 0 : m[4] === 'rc' ? 1 : 2, m[5] || 0].map(BigInt);
  }
  const before = parts(from);
  const after = parts(to);
  const i = before.findIndex((v, index) => v !== after[index]);
  if (i < 0 || before[i] > after[i]) throw new Error('Expected a newer release');
  return to;
}

function parseRoot(file) {
  const text = fs.readFileSync(file, 'utf8');
  const json = JSON.parse(text);
  if (!json || typeof json.version !== 'string') throw new Error(`${file}: no version field`);
  return { text, json };
}

function rebuild(text, from, to, expected) {
  const needle = `"version": "${from}"`;
  const parts = text.split(needle);
  if (parts.length - 1 !== expected) throw new Error(`expected ${expected} version field(s), found ${parts.length - 1}`);
  return parts.join(`"version": "${to}"`);
}

function syncMcpVersion(text, to) {
  const manifest = JSON.parse(text);
  if (!manifest.version || manifest.packages?.length !== 1 || manifest.packages[0].version !== manifest.version) {
    throw new Error('Inconsistent MCP template versions');
  }
  return rebuild(text, manifest.version, to, 2);
}

function syncReadmeBadges(text, to) {
  const seen = new Set();
  const next = text.replace(/(https:\/\/badgen\.net\/(npm\/v\/credloop\/latest|github\/release\/kentnguyen02\/credloop\/pre)\?[^)\s]*?&v=)[^&)]+(?=\))/g,
    (_, prefix, route) => {
      if (seen.has(route)) throw new Error('Duplicate version badge');
      seen.add(route);
      return prefix + to;
    });
  if (seen.size !== 2) throw new Error('Expected both version badges in README.md');
  return next;
}

function prepareReleaseFiles(root, to, stage) {
  const readme = path.join(root, 'README.md');
  if (!fs.existsSync(readme)) return prepareMcp(root, to, stage);
  const text = fs.readFileSync(readme, 'utf8');
  if (!text.includes('badgen.net/') && parseRoot(path.join(root, 'package.json')).json.name !== 'credloop') {
    return prepareMcp(root, to, stage);
  }
  const next = syncReadmeBadges(text, to);
  if (stage) execFileSync('git', ['diff', '--quiet', '--', 'README.md'], { cwd: root });
  prepareMcp(root, to, stage);
  if (text !== next) {
    fs.writeFileSync(readme, next);
    if (stage) execFileSync('git', ['add', '--', 'README.md'], { cwd: root });
  }
}

function prepareMcp(root, to, stage) {
  const file = 'src/mcp/server.json';
  const target = path.join(root, file);
  if (!fs.existsSync(target)) return;
  if (stage) execFileSync('git', ['diff', '--quiet', '--', file], { cwd: root });
  const text = fs.readFileSync(target, 'utf8');
  const next = syncMcpVersion(text, to);
  if (text === next) return;
  fs.writeFileSync(target, next);
  if (stage) execFileSync('git', ['add', '--', file], { cwd: root });
}

function gitShow(spec, root) {
  return execFileSync('git', ['show', spec], { cwd: root, encoding: 'utf8' }).trim();
}

const production = [
  'src/mcp/server.json',
  ':(glob)src/**/*.js', ':(glob)src/**/*.ps1', ':(glob)src/**/*.css', ':(glob)src/**/*.html',
  ':(exclude)src/composer/docs/*.html', ':(glob)bin/*.js',
  'scripts/cloak-paths.ps1', 'scripts/install-app-code.ps1', 'scripts/register-service-task.ps1',
  'scripts/restart-shield.ps1', 'scripts/setup-isolation.ps1', 'scripts/repair-shield-pairing.ps1',
  'installer/windows/lifecycle.ps1', 'installer/windows/check-node.ps1', 'installer/windows/cloak.iss',
];

function productionSince(root, base, head = 'HEAD') {
  const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' });
  git('merge-base', '--is-ancestor', base, head);
  return Boolean(git('diff', '--name-only', base, head, '--', ...production).trim());
}

// An explicit correction may move an untagged later beta to the next patch.
function correctUnreleasedBeta(root, previous, version, head) {
  if (!/-beta\.(?:[2-9]|[1-9]\d+)$/.test(previous) || version !== nextPatch(previous)) return false;
  const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();
  if (git('tag', '--list', 'v' + previous)) return false;
  const base = git('describe', '--tags', '--abbrev=0', '--match', 'v*-beta.*', head);
  return productionSince(root, base, head);
}

function productionEdit(root, committed = false) {
  const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
  const flags = ['--raw', '--no-abbrev', '--no-renames', '--', ...production];
  if (committed && !git('rev-list', '--parents', '-1', 'HEAD').trim().includes(' ')) return false;
  const range = committed ? ['HEAD^', 'HEAD'] : ['--cached'];
  const inverse = git('diff', ...range, '-R', ...flags).trim();
  if (!inverse) return false;
  if (fs.existsSync(path.resolve(root, git('rev-parse', '--git-path', 'REVERT_HEAD').trim()))) return false;
  // Walk first-parent changes backwards. Track only paths differing from the proposed build.
  const history = git('log', '--first-parent', '--diff-merges=first-parent',
    '--format=format:commit', committed ? 'HEAD^' : 'HEAD', ...flags);
  const differences = new Map();
  function compare(raw, reverse) {
    for (const line of raw.split('\n').filter(Boolean)) {
      const [meta, name] = line.split('\t');
      const [beforeMode, afterMode, before, after] = meta.slice(1).split(' ');
      if (!name || !after) throw new Error('Unexpected production diff');
      const left = beforeMode + before;
      const right = afterMode + after;
      const proposed = differences.get(name) || (reverse ? left : right);
      if (proposed === (reverse ? right : left)) differences.delete(name);
      else differences.set(name, proposed);
    }
  }
  compare(inverse, true);
  const changes = history.split(/^commit$/m).map(value => value.trim()).filter(Boolean);
  for (const [index, change] of changes.entries()) {
    if (change === inverse) return false;
    if (index === changes.length - 1) break;
    compare(change, false);
    if (differences.size === 0) return false;
  }
  return true;
}

function checkVersionChange(root) {
  const version = JSON.parse(gitShow('HEAD:package.json', root)).version;
  const lock = JSON.parse(gitShow('HEAD:package-lock.json', root));
  if (version !== lock.version || version !== lock.packages?.['']?.version) {
    throw new Error('Committed manifest versions disagree');
  }
  const parents = execFileSync('git', ['show', '-s', '--format=%P', 'HEAD'], { cwd: root, encoding: 'utf8' });
  if (!parents.trim()) return false;
  const previous = JSON.parse(gitShow('HEAD^:package.json', root)).version;
  const changed = productionEdit(root, true);
  if (!changed && previous !== version && !correctUnreleasedBeta(root, previous, version, 'HEAD^')) throw new Error('Version changed on maintenance or revert');
  if (changed) releaseVersion(previous, version);
  return changed;
}

/** Pre-commit mode: bump from HEAD only for production changes. */
function hookMain(root) {
  const staged = spawnSync('git', ['diff', '--cached', '--quiet'], { cwd: root });
  if (staged.status === 0) return 0;
  if (staged.status !== 1) throw new Error('Unable to inspect staged changes');
  if (/^next-index-.*\.lock$/.test(path.basename(process.env.GIT_INDEX_FILE || ''))) {
    throw new Error('Stage the intended files and run git commit without a path list so the version files stay in sync.');
  }
  const pkgFile = path.join(root, 'package.json');
  const lockFile = path.join(root, 'package-lock.json');
  const headVersion = JSON.parse(gitShow('HEAD:package.json', root)).version;
  const indexVersion = JSON.parse(gitShow(':package.json', root)).version;
  const indexLock = JSON.parse(gitShow(':package-lock.json', root));
  if (indexVersion !== indexLock.version || indexLock.packages?.['']?.version !== indexVersion) {
    throw new Error('Stage both package manifests with the same version.');
  }
  if (!productionEdit(root)) {
    const correction = indexVersion !== headVersion && correctUnreleasedBeta(root, headVersion, indexVersion, 'HEAD');
    if (indexVersion !== headVersion && !correction) {
      const clean = spawnSync('git', ['diff', '--quiet', '--', 'package.json', 'package-lock.json'], { cwd: root });
      if (clean.status !== 0) throw new Error('Resolve unstaged manifest edits first.');
      for (const [file, count] of [[pkgFile, 1], [lockFile, 2]]) {
        fs.writeFileSync(file, rebuild(parseRoot(file).text, indexVersion, headVersion, count));
      }
      execFileSync('git', ['add', '--', 'package.json', 'package-lock.json'], { cwd: root });
    }
    if (indexVersion !== headVersion) prepareReleaseFiles(root, correction ? indexVersion : headVersion, true);
    return 0;
  }
  if (indexVersion !== headVersion) {
    releaseVersion(headVersion, indexVersion);
    prepareReleaseFiles(root, indexVersion, true);
    console.log('bump: explicit version staged (' + headVersion + ' -> ' + indexVersion + ')');
    return 0;
  }
  const unstaged = spawnSync('git', ['diff', '--quiet', '--', 'package.json', 'package-lock.json'], { cwd: root });
  if (unstaged.status !== 0) throw new Error('Resolve unstaged package manifest changes before committing.');
  const to = nextPatch(headVersion);
  const pkg = parseRoot(pkgFile);
  const lock = parseRoot(lockFile);
  if (pkg.json.version !== lock.json.version) {
    throw new Error(`version mismatch: package.json ${pkg.json.version}, package-lock.json ${lock.json.version}`);
  }
  const from = pkg.json.version;
  if (from !== headVersion && from !== to) {
    console.log(`bump: working tree version ${from} is neither HEAD (${headVersion}) nor the next patch (${to}); skipping`);
    return 0;
  }
  const pkgNext = rebuild(pkg.text, from, to, 1);
  const lockNext = rebuild(lock.text, from, to, 2);
  prepareReleaseFiles(root, to, true);
  fs.writeFileSync(pkgFile, pkgNext, 'utf8');
  fs.writeFileSync(lockFile, lockNext, 'utf8');
  execFileSync('git', ['add', '--', 'package.json', 'package-lock.json'], { cwd: root });
  console.log(`bump: ${headVersion} -> ${to} (staged for this commit)`);
  return 0;
}

function main() {
  const args = process.argv.slice(2);
  let root = path.resolve(__dirname, '..');
  let target;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--check') { checkVersionChange(root); return; }
    if (args[i] === '--hook') { process.exitCode = hookMain(root); return; }
    if (args[i] === '--dir' && args[i + 1]) root = path.resolve(args[++i]);
    else if (args[i] === '--to' && args[i + 1]) target = args[++i];
    else throw new Error(`unknown argument: ${args[i]}`);
  }

  const pkgFile = path.join(root, 'package.json');
  const lockFile = path.join(root, 'package-lock.json');
  const pkg = parseRoot(pkgFile);
  const lock = parseRoot(lockFile);
  if (pkg.json.version !== lock.json.version) {
    throw new Error(`version mismatch: package.json ${pkg.json.version}, package-lock.json ${lock.json.version}`);
  }
  const from = pkg.json.version;
  const tracked = fs.existsSync(path.join(root, '.git'));
  if (tracked && !productionEdit(root)) throw new Error('Stage production code before bumping.');
  const to = target ? releaseVersion(from, target) : nextPatch(from);
  if (lock.json.packages?.['']?.version !== from) throw new Error('version mismatch: lockfile root');
  const pkgNext = rebuild(pkg.text, from, to, 1);
  const lockNext = rebuild(lock.text, from, to, 2);
  JSON.parse(pkgNext);
  JSON.parse(lockNext);
  prepareReleaseFiles(root, to, false);
  fs.writeFileSync(pkgFile, pkgNext, 'utf8');
  fs.writeFileSync(lockFile, lockNext, 'utf8');
  console.log(`${from} -> ${to}`);
}

if (require.main === module) {
  try { main(); } catch (e) { console.error(String(e && e.message || e)); process.exit(1); }
}

module.exports = { syncReadmeBadges, syncMcpVersion, nextPatch, rebuild, releaseVersion, productionEdit, productionSince, checkVersionChange };
