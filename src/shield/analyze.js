'use strict';

// clipboard analysis: pick an action for copied text. pure, no i/o.
// swap: high-confidence secret becomes a reference. warn: medium only (jwt), change nothing.
// too_large: over the scan cap, reported not skipped. low-confidence entropy ignored on purpose.

const { detectSecrets } = require('../cloak-core/detector');
const { isReference } = require('../cloak-core/reference');

const MAX_SCAN_CHARS = 4 * 1024 * 1024;

function analyzeClipboard(text, { maxScan = MAX_SCAN_CHARS } = {}) {
  if (typeof text !== 'string' || text.length === 0) return { action: 'ignore' };
  if (text.length > maxScan) return { action: 'too_large', length: text.length };
  const findings = detectSecrets(text).filter(f => !isReference(f.value));
  const swap = findings.filter(f => f.confidence === 'high');
  if (swap.length > 0) return { action: 'swap', swap, warn: findings.filter(f => f.confidence === 'medium') };
  const warn = findings.filter(f => f.confidence === 'medium');
  if (warn.length > 0) return { action: 'warn', warn };
  return { action: 'ignore' };
}

function applySwaps(text, findings, referenceFor) {
  let out = text;
  for (const f of [...findings].sort((a, b) => b.start - a.start)) {
    out = out.slice(0, f.start) + referenceFor(f) + out.slice(f.end);
  }
  return out;
}

module.exports = { analyzeClipboard, applySwaps, MAX_SCAN_CHARS };
