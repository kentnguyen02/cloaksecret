'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

function git(cwd, args, input) {
  const result = spawnSync('git', args, { cwd, input, windowsHide: true, maxBuffer: 32 * 1024 * 1024 });
  if (result.status !== 0 || result.error) throw new Error(`git ${args[0]} failed`);
  return result.stdout;
}

function records(bytes) {
  return bytes.toString('utf8').split('\0').filter(Boolean);
}

function tracked(root, revision) {
  const entries = revision ? git(root, ['ls-tree', '-rz', revision]) : git(root, ['ls-files', '--stage', '-z']);
  return new Map(records(entries).map(entry => {
    const tab = entry.indexOf('\t');
    const [mode, second, third] = entry.slice(0, tab).split(' ');
    if (!revision && third !== '0') throw new Error('resolve unmerged index entries before checking architecture');
    return [entry.slice(tab + 1), { mode, oid: revision ? third : second }];
  }));
}

function readBlobs(root, oids) {
  const contents = new Map();
  if (!oids.length) return contents;
  const batch = git(root, ['cat-file', '--batch'], oids.join('\n') + '\n');
  let offset = 0;
  for (const oid of oids) {
    const end = batch.indexOf(10, offset);
    const [actual, type, size] = batch.toString('utf8', offset, end).split(' ');
    if (actual !== oid || type !== 'blob' || !/^\d+$/.test(size || '')) throw new Error('could not read a Git blob');
    offset = end + 1;
    contents.set(oid, batch.subarray(offset, offset + Number(size)));
    offset += Number(size) + 1;
  }
  return contents;
}

function regular(entry) { return entry?.mode?.startsWith('100'); }

function createViews(cwd, { staged, base }) {
  const root = git(cwd, ['rev-parse', '--show-toplevel']).toString('utf8').trimEnd();
  const revision = git(root, ['rev-parse', '--verify', '--end-of-options', `${base || 'HEAD'}^{commit}`]).toString('utf8').trim();
  const index = tracked(root);
  const previous = tracked(root, revision);
  const current = staged ? index : new Map(index);
  if (!staged) {
    for (const name of records(git(root, ['ls-files', '--others', '--exclude-standard', '-z']))) current.set(name, {});
    for (const [name, entry] of current) {
      const info = fs.lstatSync(path.join(root, name), { throwIfNoEntry: false });
      if (!info) current.delete(name);
      else current.set(name, { ...entry, mode: info.isFile() ? '100644' : '120000' });
    }
  }

  function snapshot(files, fromGit) {
    const cache = new Map();
    const blobs = new Map();
    return {
      files,
      has: name => regular(files.get(name)),
      prime(names) {
        if (!fromGit) return;
        const oids = new Set();
        for (const name of names) {
          const entry = files.get(name);
          if (regular(entry) && !blobs.has(entry.oid)) oids.add(entry.oid);
        }
        for (const [oid, bytes] of readBlobs(root, [...oids])) blobs.set(oid, bytes);
      },
      read(name) {
        const entry = files.get(name);
        if (!regular(entry)) return null;
        if (fromGit) {
          this.prime([name]);
          return blobs.get(entry.oid).toString('utf8');
        }
        if (!cache.has(name)) cache.set(name, fs.readFileSync(path.join(root, name), 'utf8'));
        return cache.get(name);
      },
    };
  }

  return { current: snapshot(current, staged), previous: snapshot(previous, true), index };
}

module.exports = { createViews, regular, tracked, readBlobs };
