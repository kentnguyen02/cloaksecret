'use strict';

// send guard: the single decision point every submission path must pass (composer, then the
// service's model gate server-side). fail closed: block on a stored secret, confirm on a detected one.

const { detectSecrets } = require('./detector');
const { isReference } = require('./reference');
const { matchesStored } = require('./variants');

function evaluateOutgoing({ text, storedSecrets, confirmedUnprotected = false }) {
  if (typeof text !== 'string') return { action: 'block', reason: 'invalid_text', matchedStored: 0, detectedUncloaked: 0 };

  let matchedStored = 0;
  for (const s of storedSecrets || []) {
    if (matchesStored(text, s.value)) matchedStored++;
  }
  if (matchedStored > 0) {
    return { action: 'block', reason: 'stored_secret_in_outgoing', matchedStored, detectedUncloaked: 0 };
  }

  const findings = detectSecrets(text).filter(f => !isReference(f.value));
  const detectedUncloaked = findings.length;
  if (detectedUncloaked > 0 && !confirmedUnprotected) {
    return { action: 'confirm', reason: 'likely_secret_detected', matchedStored, detectedUncloaked };
  }

  return { action: 'allow', reason: detectedUncloaked > 0 ? 'confirmed_unprotected' : 'clean', matchedStored, detectedUncloaked };
}

module.exports = { evaluateOutgoing };
