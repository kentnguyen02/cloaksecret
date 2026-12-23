'use strict';

// ONE reader for the repo's current commit: the drift probe behind the
// version view and the verify lane both read it, and it must survive a linked worktree. HEAD
// comes from the repo's own files because the SYSTEM service has no git on its PATH; git is
// only a fallback for a checkout whose files cannot be read.
const fs = require('node:fs');
const path = require('node:path');

function readGitDir(repo) {
  const dotGit = path.join(repo, '.git');
  try {
    if (fs.statSync(dotGit).isDirectory()) return dotGit;
    const text = fs.readFileSync(dotGit, 'utf8').replace(/^\uFEFF/, '').trim();
    const m = /^gitdir:\s*(.+)$/i.exec(text);
    if (m) return path.resolve(repo, m[1].trim());
  } catch { }
  return null;
}

function readCommonDir(gitDir) {
  try {
    const common = fs.readFileSync(path.join(gitDir, 'commondir'), 'utf8').trim();
    if (common) return path.resolve(gitDir, common);
  } catch { }
  return gitDir;
}

function readRefHash(gitDir, commonDir, ref) {
  const parts = ref.split('/');
  for (const dir of [gitDir, commonDir]) {
    try {
      const direct = fs.readFileSync(path.join(dir, ...parts), 'utf8').trim();
      if (/^[0-9a-f]{40}$/i.test(direct)) return direct.toLowerCase();
    } catch { }
    try {
      const packed = fs.readFileSync(path.join(dir, 'packed-refs'), 'utf8');
      for (const line of packed.split(/\r?\n/)) {
        if (!line || line.startsWith('#') || line.startsWith('^')) continue;
        const [hash, name] = line.trim().split(/\s+/);
        if (name === ref && /^[0-9a-f]{40}$/i.test(hash)) return hash.toLowerCase();
      }
    } catch { }
  }
  return null;
}

function readRepoCommitFromFiles(repo) {
  const gitDir = readGitDir(repo);
  if (!gitDir) return null;
  let head;
  try { head = fs.readFileSync(path.join(gitDir, 'HEAD'), 'utf8').replace(/^\uFEFF/, '').trim(); } catch { return null; }
  if (/^[0-9a-f]{40}$/i.test(head)) return head.toLowerCase();
  const m = /^ref:\s*(.+)$/i.exec(head);
  if (!m) return null;
  return readRefHash(gitDir, readCommonDir(gitDir), m[1].trim());
}

function readRepoCommit(repo) {
  const fromFiles = readRepoCommitFromFiles(repo);
  if (fromFiles) return fromFiles;
  try {
    const { execFileSync } = require('node:child_process');
    const out = execFileSync('git', ['-C', repo, 'rev-parse', 'HEAD'], {
      encoding: 'utf8', timeout: 4000, windowsHide: true,
    }).trim().toLowerCase();
    return /^[0-9a-f]{7,40}$/.test(out) ? out : null;
  } catch { return null; }
}

module.exports = { readRepoCommitFromFiles, readRepoCommit };
