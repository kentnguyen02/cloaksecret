'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { emitHistoryEvent } = require('../history');
const { unwrapBackup, writeDurableSync, fsyncDir } = require('./backup');

const ROLLBACK_TMP_STALE_MS = 10 * 60 * 1000;

// a crash between the tmp write and the rename leaves the plaintext
// rollback beside the config. Sweep stale siblings whenever the file is scanned or
// rolled back. The age gate keeps an in-flight rollback (milliseconds) safe.
function sweepRollbackTmps(liveFile, now = Date.now()) {
  const dir = path.dirname(liveFile);
  const prefix = path.basename(liveFile) + '.rollback-tmp-';
  let names;
  try { names = fs.readdirSync(dir); } catch { return 0; }
  let removed = 0;
  for (const name of names) {
    if (!name.startsWith(prefix)) continue;
    const full = path.join(dir, name);
    try {
      if (now - fs.statSync(full).mtimeMs >= ROLLBACK_TMP_STALE_MS) { fs.unlinkSync(full); removed++; }
    } catch { /* another process may have moved it; best effort */ }
  }
  return removed;
}

// restore a file from a rewriteValueToFile backup. true only when the live file holds the backup bytes and
// every needle is back. a partial re-point is undone, so the app never calls the vendor with a reference.
function rollbackFile(backupPath, liveFile, needles) {
  sweepRollbackTmps(liveFile);
  let ok = false;
  try {
    const backup = unwrapBackup(fs.readFileSync(backupPath, 'utf8'), liveFile);
    if (typeof backup !== 'string' && backup !== null) throw new Error('unauthenticated-backup');
    const tmp = `${liveFile}.rollback-tmp-${process.pid}`;
    try {
      // plaintext lives in this tmp between write and rename. 0o600 limits it on POSIX; on windows the
      // mode is advisory, so same-user processes get a brief window.
      writeDurableSync(tmp, backup);
      fs.renameSync(tmp, liveFile);
      fsyncDir(path.dirname(liveFile));
    } finally {
      try { fs.unlinkSync(tmp); } catch { /* rename already moved it, or the write never landed */ }
    }
    const reread = fs.readFileSync(liveFile, 'utf8');
    ok = reread === backup && (needles || []).every(n => reread.includes(n));
  } catch {
    ok = false;
  }
  emitHistoryEvent('rollback', liveFile, ok ? 'success' : 'fail', ok ? null : 'restore-failed');
  return ok;
}

function encRollbackFile(backupPath, file) {
  try {
    const b64 = unwrapBackup(fs.readFileSync(backupPath, 'utf8'), file);
    // F04-3 (WP8e): the restore is a write like any other, flush it and the dir before claiming true.
    writeDurableSync(file, Buffer.from(String(b64), 'base64'));
    fsyncDir(path.dirname(file));
    return true;
  } catch { return false; }
}

module.exports = { sweepRollbackTmps, rollbackFile, encRollbackFile };
