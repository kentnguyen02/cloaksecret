'use strict';

const path = require('node:path');
const { writeWithBackupAndVerify } = require('./writers');
const { configStamp } = require('../inventory/manifests');
const { envEndpoint, replaceEnvKey, countOccurrences } = require('./planning');

function writeConsumerOverride(file, descriptor, url, remove, pair, remember, expectedStamp) {
  const result = writeWithBackupAndVerify(file, '', '', remove ? [url] : [], {
    scopeRoot: path.dirname(file),
    transform(text) {
      if (expectedStamp && configStamp(text) !== expectedStamp) throw new Error('override-target-changed');
      if (descriptor.kind === 'split-json') {
        const edit = require('../openCodeOverride').plan(text, descriptor.id, url, remove ? descriptor : null);
        if (remember && !remember({ ...descriptor, depth: edit.depth })) throw new Error('override-metadata-unavailable');
        return edit.next;
      }
      if (descriptor.kind === 'env-pair') {
        const next = envEndpoint(pair ? replaceEnvKey(text, descriptor.env, pair) : text, descriptor.endpointEnv, url, remove);
        if (remember && !remember(descriptor)) throw new Error('override-metadata-unavailable');
        return next;
      }
      let next = require('../consumerOverride').plan(text, descriptor, url, remove);
      if (pair) {
        const doc = JSON.parse(next);
        const before = descriptor.providerId
          ? doc.config.providerConfigRules.providerRules.find(r => r.providerId === descriptor.providerId)?.config.access.apiKey
          : doc.provider?.[descriptor.id]?.options?.apiKey;
        const needle = JSON.stringify(pair.from);
        if (before !== pair.from || countOccurrences(next, needle) !== 1) throw new Error('override-key-changed');
        next = next.replace(needle, () => JSON.stringify(pair.to));
      }
      if (remember && !remember(descriptor)) throw new Error('override-metadata-unavailable');
      return next;
    },
  });
  return { ...result, ok: result.verified && !result.error, replacements: 1 };
}

function writeOpenCodeOverride(file, id, url, remove, remember) {
  const result = writeWithBackupAndVerify(file, '', '', [url], {
    scopeRoot: path.dirname(file),
    transform(text) {
      const edit = require('../openCodeOverride').plan(text, id, url, remove);
      if (remember && !remember(edit.depth)) throw new Error('override-metadata-unavailable');
      return edit.next;
    },
  });
  return { ...result, ok: result.verified && !result.error, replacements: 1 };
}

module.exports = { writeOpenCodeOverride, writeConsumerOverride };
