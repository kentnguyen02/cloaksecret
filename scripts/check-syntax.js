'use strict';

/**
 * Syntax check every source file. The behavioural suite lives in `npm test`.
 *
 * `.js` uses `node --check`; `.ps1` uses PowerShell's own AST parser, so a broken script can
 * no longer ship past a green build. A missing or unreadable expected directory, or a run
 * that finds no files at all, is an ERROR: "0/0 parse cleanly" used to exit 0 and look like
 * a green build on a broken tree.
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { resolvePowerShell } = require('../src/cloak-core/psRuntime');

const DEFAULT_DIRS = ['src', 'bin', 'scripts'];
const skip = new Set(['node_modules', '.git']);

function parseJs(file) {
  return spawnSync(process.execPath, ['--check', file], { encoding: 'utf8', timeout: 30000, windowsHide: true });
}

function parsePs1(file) {
  // The path travels through the environment, never through the command string: a file name
  // with quotes or shell characters cannot turn into PowerShell code. ParseFile reports every
  // syntax error, so one broken script fails the whole check with its line numbers.
  const script = `
$errors = $null
[System.Management.Automation.Language.Parser]::ParseFile($env:CLOAK_SYNTAX_FILE, [ref]$null, [ref]$errors) | Out-Null
if ($errors.Count -gt 0) {
  $errors | ForEach-Object { [Console]::Error.WriteLine($_.Extent.StartLineNumber.ToString() + ': ' + $_.Message) }
  exit 1
}
`;
  const { exe } = resolvePowerShell();
  const res = spawnSync(exe, ['-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(script, 'utf16le').toString('base64')],
  { encoding: 'utf8', timeout: 60000, windowsHide: true, env: { ...process.env, CLOAK_SYNTAX_FILE: file } });
  return { status: res.status, stderr: (res.stderr || '') + (res.error ? '\n' + String(res.error) : '') };
}

// One entry per supported extension. Adding a language means one table row, not another walk.
const PARSERS = { '.js': parseJs, '.ps1': parsePs1, '.html': parseHtml };

function parseHtml(file) {
  // Structural balance check: one dropped </div> silently wrecked the whole pane layout
  // and no JS parser ever sees HTML. Comments are stripped first so
  // commented-out markup never counts. Returns the same { status, stderr } shape as the
  // language parsers so one walk serves every extension.
  let text;
  try { text = fs.readFileSync(file, 'utf8').replace(/<!--[\s\S]*?-->/g, ''); }
  catch (e) { return { status: 1, stderr: String(e && e.message || e) }; }
  const problems = [];
  for (const tag of ['div', 'section']) {
    const open = (text.match(new RegExp('<' + tag + '\\b', 'g')) || []).length;
    const close = (text.match(new RegExp('</' + tag + '>', 'g')) || []).length;
    if (open !== close) problems.push(tag + ': ' + open + ' opened vs ' + close + ' closed');
  }
  return problems.length
    ? { status: 1, stderr: 'unbalanced markup - ' + problems.join('; ') }
    : { status: 0, stderr: '' };
}

function walk(dir, state) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); }
  catch (e) { state.unreadable.push({ dir, error: e }); return; }
  for (const e of entries) {
    if (skip.has(e.name)) continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, state);
    else if (e.isFile() && Object.hasOwn(PARSERS, path.extname(e.name).toLowerCase())) state.files.push(p);
  }
}

/**
 * Runs the parse check over `root`'s expected source dirs. Returns
 * { files, unreadable, failed } where unreadable names dirs that could not be walked
 * and failed names files whose parse errored.
 */
function runCheck(root, dirs = DEFAULT_DIRS) {
  const state = { files: [], unreadable: [] };
  for (const d of dirs) walk(path.join(root, d), state);
  const failed = [];
  for (const f of state.files) {
    const r = PARSERS[path.extname(f).toLowerCase()](f);
    if (r.status !== 0) {
      failed.push({ file: f, stderr: (r.stderr || '').trim() });
    }
  }
  return { files: state.files, unreadable: state.unreadable, failed };
}

function main() {
  const root = path.resolve(__dirname, '..');
  const { files, unreadable, failed } = runCheck(root);
  let errored = false;
  for (const { dir } of unreadable) {
    errored = true;
    console.error('FAIL expected source dir is missing or unreadable: ' + path.relative(root, dir));
  }
  if (files.length === 0 && unreadable.length === 0) {
    errored = true;
    console.error('FAIL no source files found at all - the tree layout changed or is empty');
  }
  for (const { file, stderr } of failed) {
    errored = true;
    console.error('FAIL ' + path.relative(root, file) + '\n' + stderr);
  }
  const js = files.filter((f) => path.extname(f) === '.js').length;
  const ps1 = files.filter((f) => path.extname(f) === '.ps1').length;
  const html = files.filter((f) => path.extname(f) === '.html').length;
  console.log(files.length - failed.length + '/' + files.length + ' source files (' + js + ' js, ' + ps1 + ' ps1, ' + html + ' html) parse cleanly on Node ' + process.version);
  if (errored) process.exit(1);
}

if (require.main === module) main();

module.exports = { runCheck, DEFAULT_DIRS };
