'use strict';

/**
 * Scan coverage audit ("the scan keeps missing items").
 *
 * The premise under test: the scan already reads what matters on disk, so every miss is a
 * one-off listing bug. This tool tests that premise directly. For each agent-catalog row
 * it walks the app's home dirs read-only, collects every config-shaped file (name matches
 * config/settings/state/auth/credential/provider/models/.env, or a config extension) and
 * classifies it:
 *
 *   read-by-scan  a catalog configs entry covers the path (the scan opens it)
 *   SIZE-GATE     the scan's 512KB per-file gate skips it at read time
 *   MISSED        no catalog entry covers it: the scan never opens the file at all
 *
 * Usage: node scripts/scan-coverage-audit.js [rootDir]   (default: os.homedir())
 * Read-only. Prints a per-app report and a totals line. Exit 0 always: this is evidence,
 * not a gate.
 */

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { AGENT_CATALOG } = require('../src/cloak-core/agentCatalog');
const { MAX_FILE_BYTES, isConfigShapedName } = require('../src/cloak-core/agentDiscovery'); // imported, never copied — the gate and the definition of 'config-shaped' cannot drift from the scan

const PLATFORM_TAG = { win32: 'win', darwin: 'mac', linux: 'lin' };
const SKIP_DIRS = new Set(['node_modules', '.git', 'sessions', 'logs', 'cache', 'Cache', 'tmp', 'rollout', 'artifacts']);
const MAX_DEPTH = 6;

function isConfigShaped(file) {
  return isConfigShapedName(file);
}

function walk(dir, depth, out) {
  if (depth > MAX_DEPTH || out.length > 4000) return;
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      walk(path.join(dir, e.name), depth + 1, out);
    } else if (e.isFile() && isConfigShaped(e.name)) {
      const p = path.join(dir, e.name);
      let size = 0;
      try { size = fs.statSync(p).size; } catch { continue; }
      out.push({ path: p, size });
    }
  }
}

function coveredByRow(rel, fileRel) {
  const parts = String(rel).split('/');
  const star = parts.indexOf('*');
  if (star === -1) return rel === fileRel;
  const rx = new RegExp('^' + parts.map((x) => (x === '*' ? '[^/]+' : x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).join('/') + '$');
  return rx.test(fileRel);
}

function main() {
  const root = path.resolve(process.argv[2] || os.homedir());
  const tag = PLATFORM_TAG[process.platform];
  let totalRead = 0;
  let totalMissed = 0;
  for (const row of AGENT_CATALOG) {
    const homes = (row.homes || []).filter((h) => !h.os || h.os === tag);
    const found = [];
    for (const h of homes) {
      const dir = path.join(root, ...h.rel.split('/'));
      if (!fs.existsSync(dir)) continue;
      walk(dir, 0, found);
    }
    if (!found.length) continue;
    const rels = (row.configs || []).map((c) => c.rel);
    const lines = [];
    let read = 0;
    let missed = 0;
    for (const f of found.sort((a, b) => a.path.localeCompare(b.path))) {
      const fileRel = path.relative(root, f.path).split(path.sep).join('/');
      const covered = rels.some((r) => coveredByRow(r, fileRel));
      if (covered) {
        read += 1;
        lines.push('  read-by-scan  ' + fileRel + ' (' + Math.round(f.size / 1024) + 'KB)');
      } else if (f.size > MAX_FILE_BYTES && rels.some((r) => r.split('/').pop() === fileRel.split('/').pop())) {
        lines.push('  SIZE-GATE     ' + fileRel + ' (' + Math.round(f.size / 1024) + 'KB)');
      } else {
        missed += 1;
        lines.push('  MISSED        ' + fileRel + ' (' + Math.round(f.size / 1024) + 'KB)');
      }
    }
    totalRead += read;
    totalMissed += missed;
    console.log(row.id + '  read ' + read + ' / missed ' + missed);
    for (const l of lines.slice(0, 40)) console.log(l);
    if (lines.length > 40) console.log('  ... ' + (lines.length - 40) + ' more');
  }
  console.log('TOTAL read-by-scan ' + totalRead + ' / MISSED ' + totalMissed + '  (root ' + root + ')');
}

main();
