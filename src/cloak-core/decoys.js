'use strict';

// decoy credentials: provider-shaped fake keys stored as real credentials. using one routes normally
// through the proxy and fires a decoy-hit alarm; at the vendor it answers 401.

const crypto = require('node:crypto');

const DECOY_PROVIDERS = ['openai', 'anthropic', 'google', 'github', 'generic'];

const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const B64 = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_';

function rand(len, alphabet) {
  const chars = alphabet || ALNUM;
  const limit = Math.floor(256 / chars.length) * chars.length;
  let out = '';
  while (out.length < len) {
    for (const b of crypto.randomBytes(len * 2)) {
      if (b < limit) out += chars[b % chars.length];
      if (out.length === len) break;
    }
  }
  return out;
}

// lengths mirror the detector's corpus (test/corpus/corpus.js) so a decoy trips the Shield like a real key.
function generateDecoyValue(provider) {
  switch (provider) {
    case 'openai': return 'sk-proj-' + rand(56, ALNUM) + rand(10, B64);
    case 'anthropic': return 'sk-ant-api03-' + rand(64, ALNUM) + '-' + rand(32, ALNUM);
    case 'google': return 'AIza' + rand(35, ALNUM);
    case 'github': return 'ghp_' + rand(36, ALNUM);
    default: return rand(24, ALNUM) + rand(27, ALNUM + '._-');
  }
}

module.exports = { DECOY_PROVIDERS, generateDecoyValue };
