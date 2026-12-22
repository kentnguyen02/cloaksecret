'use strict';

// is a newer build staged for the SYSTEM service copy? compares the repo commit against the
// deploy stamp the installer wrote, the same probe restart-shield.ps1 makes. no git needed.
// UNKNOWN is never "up to date": an unreadable stamp or commit gives known:false.

const fs = require('node:fs');
const path = require('node:path');

function readTextNoBom(file) {
  try {
    const b = fs.readFileSync(file);
    return b.toString('utf8').replace(/^\uFEFF/, '').trim();
  } catch { return null; }
}

// the worktree-aware HEAD reader
const { readRepoCommit } = require('./gitHead');

function readDeployInfo(stampPath) {
  try {
    const stamp = JSON.parse(readTextNoBom(stampPath) || '');
    if (!stamp || typeof stamp !== 'object') return null;
    const version = typeof stamp.version === 'string' && /^\d+\.\d+\.\d+/.test(stamp.version) ? stamp.version : null;
    const commit = typeof stamp.commit === 'string' && /^[0-9a-f]{7,40}$/i.test(stamp.commit) ? stamp.commit : null;
    return version || commit ? { version, commit } : null;
  } catch { return null; }
}

function readStamp(stampPath) {
  const deploy = readDeployInfo(stampPath);
  return deploy ? deploy.commit : null;
}

function probeUpdate(opts = {}) {
  const repo = opts.repoRoot || path.join(__dirname, '..', '..');
  const stampPath = opts.stampPath || path.join(process.env.ProgramData || 'C:\\ProgramData', 'CloakRuntime', 'deploy-stamp.json');
  const deploy = readDeployInfo(stampPath);
  const deployed = deploy ? deploy.commit : null;
  const version = deploy ? deploy.version : null;
  const current = readRepoCommit(repo);
  // A dev run has no stamp: the running copy IS the repo, so there is nothing staged.
  if (!deployed) return { staged: false, known: false, repo: current, deployed: null, version };
  if (!current) return { staged: false, known: false, repo: null, deployed, version };
  return { staged: current !== deployed, known: true, repo: current, deployed, version };
}

// build number (the version pill shows a fourth part, and it must be a
// real build, not a decoration). One build = one commit, so the count of commits reachable
// from the shown commit IS the build number. git absent, repo unreadable or the commit
// unknown -> null, and the caller falls back to the plain three-part version. No new state
// to keep in sync, nothing to fabricate.
function readRepoBuild(repo, commit) {
  try {
    const { execFileSync } = require('node:child_process');
    const rev = commit || 'HEAD';
    const out = execFileSync('git', ['-C', repo, 'rev-list', '--count', rev], {
      encoding: 'utf8', timeout: 4000, windowsHide: true,
    }).trim();
    const n = Number(out);
    return Number.isInteger(n) && n > 0 ? n : null;
  } catch { return null; }
}

module.exports = { probeUpdate, readRepoCommit, readStamp, readDeployInfo, readRepoBuild };
