'use strict';

const { createHash } = require('node:crypto');
const { createViews } = require('./architecture/git-view');
const { ROOTS, runtimeJs, importGraph, forbiddenEdges, cycles } = require('./architecture/dependencies');
const { privatePath, checkPackage, browserAssets, checkInstaller } = require('./architecture/release-assets');

const BASELINE = 'scripts/architecture/baseline.json';
const SIZE_REVIEWS = 'scripts/architecture/size-reviews.json';
const PUBLIC_JSON = new Set(['package.json', 'package-lock.json', BASELINE, SIZE_REVIEWS]);
const LEGACY_EDGES = new Set([
  'src/service/server.js->bin/cloak-setup.js',
  'src/service/scan.js->src/shield/vault.js',
]);
const ENTRY_POINTS = [
  'bin/cloak.js', 'src/service/server.js', 'src/composer/composer.js', 'src/shield/run.js', 'src/mcp/server.js',
];
const SOURCE_FILE = /^(?:src|bin|scripts|test|installer)\/.*\.(?:js|cjs|mjs|html|css|ps1|cs|vbs|cmd|json|iss)$/;

function json(view, file, report, required = true) {
  const source = view.read(file);
  if (source === null && !required) return null;
  try {
    const parsed = source === null ? null : JSON.parse(source);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
  } catch { /* report without echoing file contents */ }
  report('manifest', `${file} is missing or invalid`);
  return {};
}

function parseOptions(args) {
  const result = { staged: false, base: null };
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--staged' && !result.staged) result.staged = true;
    else if (args[i] === '--base' && !result.base && args[i + 1] && !args[i + 1].startsWith('--')) result.base = args[++i];
    else throw new Error('usage: node scripts/check-architecture.js [--staged] [--base <ref>]');
  }
  return result;
}

function edgeKey(edge) { return edge.join('->'); }

function baseline(view, report) {
  const source = json(view, BASELINE, report, false);
  if (!source) return null;
  const { legacyEdges, cycles, missingAssets } = source;
  if (!Array.isArray(legacyEdges) || !legacyEdges.every(edge => Array.isArray(edge) && edge.length === 2 && edge.every(name => typeof name === 'string')) ||
      !Array.isArray(cycles) || !cycles.every(group => Array.isArray(group) && group.length && group.every(edge => typeof edge === 'string')) ||
      !Array.isArray(missingAssets) || !missingAssets.every(name => typeof name === 'string') ||
      Object.keys(source).some(key => !['legacyEdges', 'cycles', 'missingAssets'].includes(key))) {
    report('baseline-lock', 'the architecture baseline has an invalid schema');
    return null;
  }
  return { legacyEdges: new Set(legacyEdges.map(edgeKey)), cycleGroups: cycles.map(group => new Set(group)), missingAssets: new Set(missingAssets) };
}

const EMPTY_BASELINE = { legacyEdges: new Set(), cycleGroups: [], missingAssets: new Set() };

function hasGroup(groups, group) { return groups.some(previous => [...group].every(edge => previous.has(edge))); }

function checkGraphAndBaseline(view, previous, graph, missingAssets, report) {
  const edges = new Set(forbiddenEdges(graph).map(edgeKey));
  const circular = cycles(graph).map(group => new Set(group));
  const current = baseline(view, report);
  let old = baseline(previous, report);
  if (old && !current) report('baseline-lock', 'the architecture baseline was removed');
  if (current) {
    const before = importGraph(previous);
    const measured = {
      legacyEdges: new Set(forbiddenEdges(before).map(edgeKey)),
      cycleGroups: cycles(before).map(group => new Set(group)),
      missingAssets: browserAssets(previous, previous, () => {}).missing,
    };
    // A retired exception stays retired even if its record was left behind.
    if (old) {
      for (const edge of old.legacyEdges) if (!measured.legacyEdges.has(edge)) old.legacyEdges.delete(edge);
      for (const file of old.missingAssets) if (!measured.missingAssets.has(file)) old.missingAssets.delete(file);
      old.cycleGroups = old.cycleGroups.flatMap(group =>
        measured.cycleGroups.map(actual => new Set([...group].filter(edge => actual.has(edge)))));
    } else old = measured;
  }
  old ||= EMPTY_BASELINE;
  const allowed = current || EMPTY_BASELINE;
  for (const edge of allowed.legacyEdges) {
    if (!LEGACY_EDGES.has(edge) || !old.legacyEdges.has(edge)) report('baseline-lock', 'the baseline adds a forbidden dependency exception');
    else if (!edges.has(edge)) report('baseline-lock', 'remove retired dependency exceptions from the baseline');
  }
  for (const group of allowed.cycleGroups) {
    if (!hasGroup(old.cycleGroups, group)) report('baseline-lock', 'the baseline adds a dependency cycle exception');
    else if (!hasGroup(circular, group)) report('baseline-lock', 'remove retired cycle edges from the baseline');
  }
  for (const file of allowed.missingAssets) {
    if (!old.missingAssets.has(file)) report('baseline-lock', 'the baseline adds a missing asset exception');
    else if (!missingAssets.has(file)) report('baseline-lock', 'remove restored assets from the missing asset baseline');
  }

  for (const edge of edges) {
    if (!allowed.legacyEdges.has(edge) || !old.legacyEdges.has(edge) || !LEGACY_EDGES.has(edge)) report('forbidden-edge', edge.replace('->', ' -> '));
  }
  for (const group of circular) {
    if (!hasGroup(allowed.cycleGroups, group) || !hasGroup(old.cycleGroups, group)) report('dependency-cycle', [...group].join(', '));
  }
  for (const file of missingAssets) {
    if (!allowed.missingAssets.has(file) || !old.missingAssets.has(file)) report('browser-assets', `static file ${file} is missing`);
  }
}

function checkDependencies(view, report, warn) {
  const pkg = json(view, 'package.json', report);
  const lock = json(view, 'package-lock.json', report);
  const scopes = ['dependencies', 'optionalDependencies', 'peerDependencies', 'bundleDependencies', 'bundledDependencies'];
  const declarations = [pkg, lock, lock.packages?.['']];
  const declares = (value, fields) => fields.some(field => value?.[field] && Object.keys(value[field]).length > 0);
  const installed = Object.entries(lock.packages || {}).filter(([name]) => name);
  if (declarations.some(value => declares(value, scopes)) || installed.some(([, entry]) => entry?.dev !== true)) {
    report('runtime-dependency', 'npm manifests declare or lock a runtime dependency');
  }
  if (declarations.some(value => declares(value, ['devDependencies'])) || installed.some(([, entry]) => entry?.dev === true)) {
    warn('development-dependency', 'npm manifests declare or lock a development dependency');
  }
  return pkg;
}

function lineCount(source) { return source ? source.split('\n').length - Number(source.endsWith('\n')) : 0; }

function checkSizes(view, previous, report, warn) {
  const reviews = json(view, SIZE_REVIEWS, report, false) || {};
  for (const [file] of view.files) {
    if (!SOURCE_FILE.test(file) || !view.has(file) || previous.has(file)) continue;
    const source = view.read(file);
    const lines = lineCount(source);
    if (lines > 800) {
      const digest = createHash('sha256').update(source.replace(/\r\n/g, '\n')).digest('hex');
      const review = reviews[file];
      if (review?.sha256 !== digest || typeof review.reason !== 'string' || !review.reason.trim()) {
        report('file-size', `${file} is ${lines} lines and requires review. Record owner review with SHA-256 ${digest} and a reason in ${SIZE_REVIEWS}`);
      }
    } else if (lines > 500) warn('file-size', `${file} is ${lines} lines`);
  }
  for (const file of ENTRY_POINTS) {
    const prior = lineCount(previous.read(file));
    const lines = lineCount(view.read(file));
    if (prior && lines - prior >= Math.min(50, Math.max(20, Math.ceil(prior * 0.1)))) {
      warn('entry-growth', `${file} grew from ${prior} to ${lines} lines`);
    }
    if (prior && !view.has(file)) report('runtime-root', `runtime entry ${file} is missing`);
  }
}

function check(cwd, args) {
  const { current, previous, index } = createViews(cwd, parseOptions(args));
  const errors = new Set();
  const warnings = new Set();
  const report = (rule, text) => errors.add(`error [${rule}] ${text}`);
  const warn = (rule, text) => warnings.add(`warning [${rule}] ${text}`);
  const inScope = name => PUBLIC_JSON.has(name) || SOURCE_FILE.test(name);
  current.prime([...current.files.keys()].filter(inScope));
  previous.prime([...previous.files.keys()].filter(name => inScope(name) && !name.startsWith('test/')));

  const actual = new Set();
  for (const name of current.files.keys()) {
    if (!name.startsWith('src/')) continue;
    const subdir = name.split('/')[1];
    if (name.split('/').length < 3 || !ROOTS.includes(subdir)) report('runtime-root', `unexpected source root ${subdir}`);
    else if (runtimeJs(name) && current.has(name)) actual.add(subdir);
  }
  for (const root of ROOTS) if (!actual.has(root)) report('runtime-root', `missing runtime root src/${root}`);
  if ([...index.keys()].some(name => privatePath(name) && !previous.files.has(name))) {
    report('private-path', 'a private project path is staged for addition');
  }
  for (const file of previous.files.keys()) {
    if (file === 'test/unit/benchmark.test.js') continue;
    if (/^test\/.*\.test\.(?:js|cjs|mjs)$/.test(file) && !current.has(file)) report('test-removal', `${file} is missing`);
  }

  const pkg = checkDependencies(current, report, warn);
  const graph = importGraph(current, report);
  const { needed, missing } = browserAssets(current, previous, report);
  checkGraphAndBaseline(current, previous, graph, missing, report);
  for (const [file, targets] of graph) {
    needed.add(file);
    for (const target of targets) needed.add(target);
  }
  checkInstaller(current, previous, index, needed, report);
  checkPackage(current, needed, pkg, report);
  checkSizes(current, previous, report, warn);
  return { errors, warnings };
}

function main() {
  try {
    const { errors, warnings } = check(process.cwd(), process.argv.slice(2));
    for (const warning of warnings) console.warn(warning);
    for (const error of errors) console.error(error);
    if (errors.size) process.exitCode = 1;
    else console.log('architecture checks passed');
  } catch (error) {
    console.error(`error [checker] ${error.message}`);
    process.exitCode = 1;
  }
}

if (require.main === module) main();
