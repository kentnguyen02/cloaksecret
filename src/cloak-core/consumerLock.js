'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { atomicWriteFileSync, withFileLock } = require('./filelock');

const validApp = id => typeof id === 'string' && /^[a-z0-9_-]{1,64}$/.test(id);

function consumerLock(dir) {
  const file = path.join(dir, 'consumer-locks.json');
  function read() {
    try {
      const ids = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (!Array.isArray(ids) || !ids.every(validApp)) throw new Error('invalid consumer lock state');
      return new Set(ids);
    } catch (error) {
      if (error.code === 'ENOENT') return new Set();
      throw new Error('Cannot load consumer locks. Check consumer-locks.json before restarting.');
    }
  }

  function set(appId, active) {
    if (!validApp(appId)) throw new Error('invalid consumer');
    withFileLock(file + '.lock', () => {
      const next = read();
      if (next.has(appId) === active) return;
      if (active) next.add(appId); else next.delete(appId);
      atomicWriteFileSync(file, JSON.stringify([...next]));
    });
  }

  // An unscoped key cannot prove which of its consumers sent the request.
  function blocks(record, locked = read()) {
    if (!locked.size || !record) return false;
    const bindings = record.bindings || [];
    const owner = record.bindingId && bindings.find(b => b.id === record.bindingId)?.appId;
    return owner ? locked.has(owner) : bindings.some(b => locked.has(b.appId));
  }

  return { set, blocks, read, has: id => read().has(id), list: () => [...read()] };
}

module.exports = { consumerLock };
