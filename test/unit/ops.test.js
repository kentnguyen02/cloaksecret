'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: bumpVersion.test.js, checkSyntaxRunner.test.js, cliSubcommandScan.test.js, cloakSetupPortGuard.test.js, demoDataDirGuard.test.js, doctor.test.js, helperStderrRing.test.js, publishGate.test.js, verifyPack.test.js, updateStatus.test.js

// ---- bumpVersion.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { nextPatch, rebuild } = require('../../scripts/bump-version');

test('bump: patch increments by one and keeps major and minor', () => {
  assert.equal(nextPatch('0.1.1'), '0.1.2');
  assert.equal(nextPatch('1.9.9'), '1.9.10');
  assert.equal(nextPatch('12.0.0'), '12.0.1');
  assert.equal(nextPatch('0.2.12-beta.1'), '0.2.13-beta.1');
});

test('bump: refuses a non-plain semver', () => {
  for (const bad of ['0.1', 'v0.1.1', '0.1.1-alpha.1', 'x.y.z', '']) {
    assert.throws(() => nextPatch(bad), /major\.minor\.patch/, `rejects ${bad}`);
  }
});

test('bump: rebuild changes only the expected count', () => {
  const pkg = '{\n  "name": "x",\n  "version": "0.1.1",\n  "other": "0.1.1"\n}\n';
  assert.equal(rebuild(pkg, '0.1.1', '0.1.2', 1).includes('"other": "0.1.1"'), true);
  assert.throws(() => rebuild(pkg, '0.1.1', '0.1.2', 2), /expected 2/);
});

test('bump: keep both README badge URLs in sync without rewriting examples', () => {
  const { syncReadmeBadges } = require('../../scripts/bump-version');
  const original = fs.readFileSync(path.resolve(__dirname, '../../README.md'), 'utf8');
  const version = require('../../package.json').version;
  const next = nextPatch(version);
  const updated = syncReadmeBadges(original, next);
  assert.equal(updated, original.replaceAll('&v=' + version + ')', '&v=' + next + ')'));
  assert.equal(syncReadmeBadges(updated, next), updated);
  assert.throws(() => syncReadmeBadges(original.replace('badgen.net/npm', 'invalid/npm'), next), /badge/);
});

test('release badges check the displayed image and reject stale URLs', () => {
  const { badgeUrls, renderedUrl } = require('../../scripts/check-badges');
  const text = fs.readFileSync(path.resolve(__dirname, '../../README.md'), 'utf8');
  const version = require('../../package.json').version;
  const [npm, release] = badgeUrls(text, version);
  assert.throws(() => badgeUrls(text, nextPatch(version)), /stale/);
  assert.equal(renderedUrl('<img src="' + npm + '">', npm), npm);
  const proxy = 'https://camo.githubusercontent.com/example';
  const html = '<img src="' + proxy + '" data-canonical-src="' + release.replaceAll('&', '&amp;') + '">';
  assert.equal(renderedUrl(html, release), proxy);
  assert.throws(() => renderedUrl(html, npm), /missing/);
});

test('bump: CLI updates both files and nothing else', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-bump-'));
  const root = path.resolve(__dirname, '..', '..');
  const pkgText = fs.readFileSync(path.join(root, 'package.json'), 'utf8');
  const lockText = fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8');
  const from = JSON.parse(pkgText).version;
  const to = nextPatch(from);
  fs.writeFileSync(path.join(dir, 'package.json'), pkgText);
  fs.writeFileSync(path.join(dir, 'package-lock.json'), lockText);
  try {
    const out = execFileSync(process.execPath, [path.join(root, 'scripts', 'bump-version.js'), '--dir', dir], { encoding: 'utf8' });
    assert.equal(out.trim(), `${from} -> ${to}`);
    const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
    const lock = JSON.parse(fs.readFileSync(path.join(dir, 'package-lock.json'), 'utf8'));
    assert.equal(pkg.version, to);
    assert.equal(lock.version, to);
    assert.equal(lock.packages[''].version, to);
    assert.equal(pkg.name, 'credloop');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('bump: CLI refuses mismatched files without writing', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-bump-'));
  const root = path.resolve(__dirname, '..', '..');
  const pkgText = fs.readFileSync(path.join(root, 'package.json'), 'utf8');
  const lockText = fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8');
  const from = JSON.parse(pkgText).version;
  fs.writeFileSync(path.join(dir, 'package.json'), pkgText);
  fs.writeFileSync(path.join(dir, 'package-lock.json'), lockText.replace(`"version": "${from}"`, '"version": "9.9.9"'));
  try {
    assert.throws(() => execFileSync(process.execPath, [path.join(root, 'scripts', 'bump-version.js'), '--dir', dir], { encoding: 'utf8', stdio: 'pipe' }));
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')).version, from, 'package.json unchanged');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
}

// ---- checkSyntaxRunner.test.js ----
{
/**
 * Audit 2026-11-20: the syntax check used to return "0/0 parse cleanly" with exit 0 when
 * an expected source dir was missing or unreadable - a vacuous green build on a broken
 * tree. Missing/unreadable dirs and a zero-file run are now errors.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { runCheck } = require('../../scripts/check-syntax');

function fixtureRoot(name) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'check-syntax-' + name + '-'));
  // All three expected dirs exist by default; a test that wants one missing removes it.
  for (const d of ['src', 'bin', 'scripts']) fs.mkdirSync(path.join(root, d));
  return root;
}

function writeJs(root, rel, body) {
  const p = path.join(root, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, body);
  return p;
}

function writePs1(root, rel, body) {
  const p = path.join(root, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, body);
  return p;
}

// PowerShell's own AST parser is only available where the app runs.
const windowsOnly = { skip: process.platform !== 'win32' && 'PowerShell parse requires Windows' };

test('a healthy tree reports every file and no failures', () => {
  const root = fixtureRoot('ok');
  writeJs(root, 'src/a.js', 'const x = 1;\n');
  writeJs(root, 'bin/b.js', 'module.exports = 2;\n');
  const r = runCheck(root, ['src', 'bin', 'scripts']);
  assert.equal(r.files.length, 2);
  assert.equal(r.failed.length, 0);
  assert.equal(r.unreadable.length, 0);
});

test('a syntax-broken file is named in failed', () => {
  const root = fixtureRoot('broken');
  writeJs(root, 'src/good.js', 'const x = 1;\n');
  writeJs(root, 'src/bad.js', 'function ( {;\n');
  const r = runCheck(root, ['src']);
  assert.equal(r.files.length, 2);
  assert.equal(r.failed.length, 1);
  assert.equal(path.basename(r.failed[0].file), 'bad.js');
  assert.ok(r.failed[0].stderr.length > 0);
});

test('a missing expected dir is an explicit unreadable entry, not a silent zero', () => {
  const root = fixtureRoot('missing');
  writeJs(root, 'bin/only.js', 'module.exports = 1;\n');
  fs.rmSync(path.join(root, 'src'), { recursive: true, force: true });
  const r = runCheck(root, ['src', 'bin', 'scripts']);
  assert.equal(r.unreadable.length, 1);
  assert.equal(r.unreadable[0].dir, path.join(root, 'src'));
  assert.equal(r.files.length, 1);
});

test('a zero-file tree is reported (no files at all)', () => {
  const root = fixtureRoot('empty');
  const r = runCheck(root, ['src', 'bin', 'scripts']);
  assert.equal(r.files.length, 0);
  assert.equal(r.failed.length, 0);
  assert.equal(r.unreadable.length, 0);
});

test('an unreadable dir is an explicit unreadable entry', () => {
  const root = fixtureRoot('denied');
  // A plain file where the expected directory should be hits the same readdirSync failure
  // branch as a chmod-denied dir, and works on win32 where chmod cannot deny directory reads.
  fs.rmSync(path.join(root, 'src'), { recursive: true, force: true });
  fs.writeFileSync(path.join(root, 'src'), 'not a directory');
  const r = runCheck(root, ['src']);
  assert.equal(r.unreadable.length, 1);
  assert.equal(r.files.length, 0);
});

test('a valid PowerShell file parses cleanly', windowsOnly, () => {
  const root = fixtureRoot('ps-ok');
  writePs1(root, 'scripts/good.ps1', "Write-Output 'ok'\n");
  const r = runCheck(root, ['scripts']);
  assert.equal(r.files.length, 1);
  assert.equal(r.failed.length, 0);
  assert.equal(r.unreadable.length, 0);
});

test('a syntax-broken PowerShell file is named in failed', windowsOnly, () => {
  const root = fixtureRoot('ps-broken');
  writePs1(root, 'scripts/good.ps1', "Write-Output 'ok'\n");
  writePs1(root, 'scripts/bad.ps1', "if (\n");
  const r = runCheck(root, ['scripts']);
  assert.equal(r.files.length, 2);
  assert.equal(r.failed.length, 1);
  assert.equal(path.basename(r.failed[0].file), 'bad.ps1');
  assert.ok(r.failed[0].stderr.length > 0, 'the parse error names the PowerShell syntax problem');
});

test('the real tree checks every PowerShell file alongside JavaScript', windowsOnly, () => {
  const root = path.resolve(__dirname, '..', '..');
  const r = runCheck(root, ['src', 'bin', 'scripts']);
  const ps1 = r.files.filter((f) => path.extname(f) === '.ps1');
  assert.ok(ps1.length >= 8, 'all eight .ps1 files are collected by the walk');
  assert.equal(r.failed.length, 0, r.failed.map((f) => f.file + ': ' + f.stderr).join('\n'));
});
}

// ---- cliSubcommandScan.test.js ----
{
/**
 * Audit 2026-11-20: the CLI subcommand scanner only skipped --data-dir/--port values, so
 * `--vault-mode isolated shield` parsed 'isolated' as the subcommand and silently started
 * a service. Every value-taking flag must skip its value, and --port must validate.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { scanSubcommand, isFlagPresent, parsePort, cmdShimBody } = require('../../bin/cloak-args');
const { shimBody } = require('../../bin/cloak-setup');

const root = path.resolve(__dirname, '..', '..');

test('value-flag registry: the exact audit repro parses the subcommand, not a flag value', () => {
  assert.equal(scanSubcommand(['--vault-mode', 'isolated', 'shield']), 'shield');
});

test('every registered value flag skips its value', () => {
  for (const flag of ['--data-dir', '--port', '--vault-mode', '--migrate-key', '--autocloak']) {
    const sub = flag === '--port' || flag === '--data-dir' ? 'doctor' : 'shield';
    assert.equal(scanSubcommand([flag, 'value-here', sub]), sub, flag);
  }
});

test('subcommand before flags still wins, and flags after it do not confuse the scan', () => {
  assert.equal(scanSubcommand(['shield', '--data-dir', 'x']), 'shield');
  assert.equal(scanSubcommand(['--port', '8787', '--vault-mode', 'isolated', 'doctor']), 'doctor');
  assert.equal(scanSubcommand(['run', '--autocloak', 'strict', '--', 'gemini']), 'run');
});

test('no subcommand present returns null', () => {
  assert.equal(scanSubcommand(['--demo']), null);
  assert.equal(scanSubcommand(['--data-dir', 'x']), null);
  assert.equal(scanSubcommand(['--port']), null);
  assert.equal(scanSubcommand([]), null);
});

test('isFlagPresent matches the exact token, never a value another flag carried', () => {
  assert.equal(isFlagPresent(['--demo'], '--demo'), true);
  assert.equal(isFlagPresent(['--port', '8787', '--demo'], '--demo'), true);
  // The value flag's value is skipped, so it can never be mistaken for the flag itself.
  assert.equal(isFlagPresent(['--vault-mode', '--demo'], '--demo'), false);
  assert.equal(isFlagPresent(['--data-dir', 'x'], '--demo'), false);
});

test('parsePort accepts integers 1024-65535 and rejects garbage', () => {
  assert.equal(parsePort('8787'), 8787);
  assert.equal(parsePort(8787), 8787);
  assert.equal(parsePort('1024'), 1024);
  assert.equal(parsePort('65535'), 65535);
  assert.equal(parsePort('1023'), null);
  assert.equal(parsePort('65536'), null);
  assert.equal(parsePort('abc'), null);
  assert.equal(parsePort(''), null);
  assert.equal(parsePort('90.5'), null);
  assert.equal(parsePort(undefined), null);
  assert.equal(parsePort(null), null);
});

test('shim body: one helper emits the exact shipped .cmd bytes for both CLI paths', () => {
  const runJs = 'C:\\Program Files\\Cloak\\bin\\cloak-run.js';
  const exact = '@echo off\r\nnode "' + runJs + '" -- gemini %*\r\n';
  assert.equal(cmdShimBody(runJs, 'gemini'), exact, 'CRLF and trailing CRLF are preserved');
  assert.equal(shimBody(runJs, 'gemini'), exact, 'cloak setup uses the same bytes');
});

test('cloak install writes the shared shim bytes through the helper', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-shim-'));
  try {
    const r = spawnSync(process.execPath, [path.join(root, 'bin/cloak.js'), 'install', 'gemini', '--data-dir', dir], {
      encoding: 'utf8', timeout: 10000,
    });
    assert.equal(r.status, 0, `install should succeed (${r.stderr || r.stdout})`);
    const runJs = path.resolve(root, 'bin/cloak-run.js');
    const shim = path.join(dir, 'bin', 'cloak-gemini.cmd');
    assert.equal(fs.readFileSync(shim, 'utf8'), cmdShimBody(runJs, 'gemini'), 'installed shim is byte-identical');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('cloak run: an out-of-range --port is refused before any service starts', () => {
  const script = path.join(__dirname, '../../bin/cloak-run.js');
  const r = spawnSync(process.execPath, [script, '--port', '99999', '--', 'echo', 'hi'], {
    encoding: 'utf8', timeout: 10000,
  });
  assert.equal(r.status, 2, `an invalid port exits 2 (got ${r.status}: ${r.stderr || r.stdout})`);
  assert.match(String(r.stderr), /--port must be an integer between 1024 and 65535/);
  assert.doesNotMatch(String(r.stdout), /(?:CredLoop|Cloak) session active/, 'no service was started');
});
}

// ---- cloakSetupPortGuard.test.js ----
{
/**
 * Audit 2026-11-20: cloak setup interpolated --port into the startup VBS command line
 * with only a parseInt on the caller side. applySetup is exported and callable directly,
 * so the boundary validates here too - BEFORE any filesystem effect, so a rejected run
 * touches nothing.
 */

const test = require('node:test');
const assert = require('node:assert');
const { applySetup } = require('../../bin/cloak-setup');

function rejected(port) {
  const lines = [];
  const code = applySetup({ port, out: (m) => lines.push(String(m)) });
  return { code, lines };
}

test('an out-of-range port is rejected with exit code 2 and no side effects', () => {
  for (const port of [0, 80, 1023, 65536, 99999, -1]) {
    const { code, lines } = rejected(port);
    assert.equal(code, 2, String(port));
    assert.ok(lines.some((l) => l.includes('1024 and 65535')), lines.join(' | '));
  }
});

test('garbage port values are rejected with exit code 2', () => {
  // NOTE: `undefined` is deliberately absent - the destructuring default (8787) applies to
  // it by design, and passing it would run the whole real setup.
  for (const port of ['abc', '', '90.5', null]) {
    const { code, lines } = rejected(port);
    assert.equal(code, 2, String(port));
    assert.ok(lines.some((l) => l.includes('1024 and 65535')), lines.join(' | '));
  }
});
}

// ---- demoDataDirGuard.test.js ----
{
/**
 * Audit 2026-11-20: --demo boots a user-context service and the server's ISOLATED-VAULT
 * GUARD is production-only, so the CLI gate must refuse demo against the isolated vault
 * (the canonical vault dir or any isolated-mode marker dir) and default demo to its own
 * data dir. providers.json resolution must match add-provider (vault on isolated machines).
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir } = require('../helpers/servers');
const { resolveDemoDataDir, demoDirRejection, resolveProvidersPath, CANONICAL_VAULT_DIR } = require('../../bin/cloak-args');

function dirWithMarker(mode) {
  const dir = makeTempDir('demo-guard-');
  if (mode) fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ mode }));
  return dir;
}

test('demo resolves to its own data dir when nothing explicit is given', () => {
  const resolved = resolveDemoDataDir(null);
  assert.ok(resolved.endsWith('.cloak-demo'), resolved);
  assert.notEqual(resolved.toLowerCase(), path.join(require('node:os').homedir(), '.cloak-mvp').toLowerCase());
});

test('demo honors an explicit --data-dir', () => {
  const dir = makeTempDir('demo-explicit-');
  assert.equal(path.resolve(resolveDemoDataDir(dir)), path.resolve(dir));
});

test('demo refuses the canonical isolated vault dir itself', () => {
  assert.ok(demoDirRejection(CANONICAL_VAULT_DIR), 'vault dir must be refused');
  // Case-insensitive Windows path: a different casing must still be refused.
  assert.ok(demoDirRejection(CANONICAL_VAULT_DIR.toUpperCase()), 'cased vault dir must be refused');
});

test('demo refuses a dir whose mode.json says isolated', () => {
  const dir = dirWithMarker('isolated');
  const reason = demoDirRejection(dir);
  assert.ok(reason && reason.includes('isolated'), reason);
});

test('demo boots against a plain marker-less dir', () => {
  assert.equal(demoDirRejection(dirWithMarker(null)), null);
  assert.equal(demoDirRejection(dirWithMarker('inline')), null);
});

test('providers resolve into the vault when the marker points there', () => {
  const dataDir = dirWithMarker(null);
  // Resolution is pure path computation (no vault access), so the canonical vault dir
  // itself is a safe fixture even though the test process cannot read the real vault.
  fs.writeFileSync(path.join(dataDir, 'mode.json'), JSON.stringify({ mode: 'isolated', vaultDir: CANONICAL_VAULT_DIR }));
  const r = resolveProvidersPath(dataDir);
  assert.equal(r.error, undefined);
  assert.equal(r.path, path.join(CANONICAL_VAULT_DIR, 'providers.json'));
});

test('providers resolve to the plain data dir without a marker', () => {
  const dataDir = dirWithMarker(null);
  const r = resolveProvidersPath(dataDir);
  assert.equal(r.path, path.join(dataDir, 'providers.json'));
});

test('providers resolution refuses a vaultDir outside the canonical root', () => {
  const dataDir = dirWithMarker(null);
  const outside = makeTempDir('outside-vault-');
  fs.writeFileSync(path.join(dataDir, 'mode.json'), JSON.stringify({ mode: 'isolated', vaultDir: outside }));
  const r = resolveProvidersPath(dataDir);
  assert.ok(r.error && r.error.includes('canonical vault root'), JSON.stringify(r));
});
}

// ---- doctor.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { runDoctor, formatReport } = require('../../src/service/doctor');

// The WSL2 hint lives in `cloak doctor` only (the dashboard diagnostics run service-side
// checks, not this list). Detection is injected, so these tests never touch the registry.
async function doctorWith({ detectWsl, platform, mcpExposure }) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-doctor-wsl-'));
  try {
    return await runDoctor({
      dataDir,
      env: {},
      platform,
      live: false,
      findOnPath: () => null,
      detectWsl,
      mcpExposure,
      startService: require('../../src/service/server').startService,
    });
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
}

// MCP DISTINCTION: MCP server env keys never become
// app API-key rows; the doctor's mcp-keys check is their visibility surface.
test('doctor: mcp-keys warns with the exposed files when plaintext keys sit in MCP blocks', async () => {
  const report = await doctorWith({
    detectWsl: () => false,
    platform: 'win32',
    mcpExposure: [{ app: 'codex', rel: '.codex/config.toml', context: 'mcp_servers.promptledger.env.PROMPTLEDGER_API_KEY', kind: 'raw' }],
  });
  const c = report.checks.find(x => x.id === 'mcp-keys');
  assert.ok(c, 'the mcp-keys check is present');
  assert.equal(c.status, 'warn');
  assert.match(c.summary, /config\.toml/);
  assert.match(c.summary, /MCP server blocks/);
  assert.match(c.hint, /cannot be substituted/);
});

test('doctor: mcp-keys reports ok when no plaintext key sits in an MCP block', async () => {
  const report = await doctorWith({ detectWsl: () => false, platform: 'win32', mcpExposure: [] });
  const c = report.checks.find(x => x.id === 'mcp-keys');
  assert.ok(c, 'the mcp-keys check is present');
  assert.equal(c.status, 'ok');
});

test('doctor: mcp-keys ignores vault references inside MCP blocks (deliberate pointers)', async () => {
  const report = await doctorWith({
    detectWsl: () => false,
    platform: 'win32',
    mcpExposure: [{ app: 'hermes', rel: 'auth.json', context: 'pool[0].secret', kind: 'ref' }],
  });
  const c = report.checks.find(x => x.id === 'mcp-keys');
  assert.equal(c.status, 'ok', 'a CLOAK_REF inside an MCP block is not an exposure');
});

test('doctor: the WSL2 hint appears when a WSL distro is registered', async () => {
  const report = await doctorWith({ detectWsl: () => true, platform: 'win32' });
  const wsl = report.checks.find(c => c.id === 'wsl2');
  assert.ok(wsl, 'the wsl2 check is present');
  assert.equal(wsl.status, 'info');
  assert.match(wsl.hint, /127\.0\.0\.1:8787 inside WSL does not reach the Windows service/);
  assert.match(wsl.hint, /The service binds 127\.0\.0\.1 on Windows only, so a NAT-mode host IP will not work either/);
  assert.match(wsl.hint, /networkingMode=mirrored/);
  const text = formatReport(report);
  assert.match(text, /\[info\] WSL2 detected on this machine/);
  assert.match(text, /-> AI CLIs inside WSL2 have their own loopback/);
  assert.match(text, /\n\s+The service binds 127\.0\.0\.1 on Windows only/);
  assert.match(text, /\n\s+The working remedy: enable mirrored networking/);
});

test('doctor: no WSL hint when no WSL distro is registered', async () => {
  const report = await doctorWith({ detectWsl: () => false, platform: 'win32' });
  assert.equal(report.checks.some(c => c.id === 'wsl2'), false, 'the wsl2 check stays silent without a marker');
});

test('doctor: no WSL hint off Windows', async () => {
  const report = await doctorWith({ detectWsl: () => true, platform: 'linux' });
  assert.equal(report.checks.some(c => c.id === 'wsl2'), false, 'the wsl2 check is Windows-only');
});

// F02-6 (audit 2026-11-28): the doctor's live self-test used to hand its synthetic probe key
// to the child through the environment — the same channel `checkEnvSecrets` warns about. The
// probe now travels as argv; the child reports back whether it also saw the probe in its own
// environment, so a regression fails this check instead of hiding.
test('doctor: the live self-test keeps its synthetic probe out of the child environment', async () => {
  const { liveSelfTest } = require('../../src/service/doctor');
  const result = await liveSelfTest({ startService: require('../../src/service/server').startService });
  assert.equal(result.id, 'self-test');
  assert.equal(result.status, 'ok', result.summary);
  assert.match(result.summary, /synthetic key was replaced before the vendor/);
});
}

// ---- helperStderrRing.test.js ----
{
/**
 * P2 audit (helper stderr unbounded): the helper's stderr used to accumulate in one
 * string for the helper's whole lifetime (err += d, no cap). The ring keeps the LAST
 * 64 KB only - exit diagnostics read the tail.
 */

const test = require('node:test');
const assert = require('node:assert');
const { makeStderrRing } = require('../../src/shield/helperProcess');

test('stderr ring: bounded at 64 KB no matter how much is pushed', () => {
  const ring = makeStderrRing();
  for (let i = 0; i < 40; i++) ring.push('x'.repeat(8192)); // 320 KB total
  assert.equal(ring.length, 64 * 1024, 'the ring never grows past the cap');
});

test('stderr ring: the tail preserves the most recent bytes', () => {
  const ring = makeStderrRing();
  ring.push('old-noise'.repeat(8000)); // push the cap out
  ring.push('NEW-TAIL-MARKER');
  assert.equal(ring.tail(15), 'NEW-TAIL-MARKER');
  assert.equal(ring.tail(400).length, Math.min(400, ring.length), 'tail(400) never exceeds what exists');
});

test('stderr ring: a fresh ring is empty and tail is safe', () => {
  const ring = makeStderrRing();
  assert.equal(ring.length, 0);
  assert.equal(ring.tail(10), '');
});
}

// ---- publishGate.test.js ----
{
/**
 * Publish must be an explicit act: the package ships an opt-in prepublishOnly gate, and the
 * desktop icon's assets/ directory is part of the tarball. The gate's runner is injected here
 * so the test never publishes or re-runs the whole suite.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { main } = require('../../scripts/prepublish-gate');

const root = path.resolve(__dirname, '..', '..');
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));

test('M5: the manifest declares the publish gate and ships assets/', () => {
  assert.equal(pkg.scripts.prepublishOnly, 'node scripts/prepublish-gate.js');
  // F07-6 (audit 2026-11-28): the tarball stopped shipping assets/src (a 1 MB source asset);
  // the desktop icon must still be in it. The contract is "the icon ships", not "the whole
  // assets tree ships", so either form satisfies it.
  assert.ok(pkg.files.some((f) => f === 'assets/' || f.startsWith('assets/')), 'the desktop icon is in the tarball');
  assert.equal(pkg.private, false, 'the package stays publishable');
  assert.equal(pkg.publishConfig.access, 'public');
  assert.match(pkg.version, /^\d+\.\d+\.\d+(?:-(?:beta|rc)\.\d+)?$/, 'the version is a patch-tracked release or prerelease');
  assert.equal(pkg.scripts['verify:pack'], 'node scripts/verify-pack.js', 'the M2 check is untouched');
});

test('M5: the gate refuses without the explicit opt-in', () => {
  const calls = [];
  assert.equal(main({}, () => { calls.push('ran'); return true; }), 1);
  assert.deepEqual(calls, [], 'no checks run on an accidental publish');
});

test('M5: the opt-in runs all four gate steps, and a failed check blocks publish', () => {
  const calls = [];
  assert.equal(main({ CLOAK_PUBLISH: '1' }, (args) => { calls.push(args.join(' ')); return true; }), 0);
  assert.deepEqual(calls, ['run check', 'run check:docs', 'test', 'run verify:pack']);
  assert.equal(main({ CLOAK_PUBLISH: '1' }, (args) => args[1] !== 'check'), 1, 'a failed check stops before npm test');
});
}

// ---- verifyPack.test.js ----
{
/**
 * The publish tarball must fail CI when a declared file does not ship. npm pack --dry-run
 * silently omits missing files, so verifyPack is the gate that turns that into a failure.
 */

const test = require('node:test');
const assert = require('node:assert');
const { verifyPack } = require('../../scripts/verify-pack');

const pkg = {
  files: ['bin/', 'src/', 'README.md', 'LICENSE'],
  bin: { cloak: 'bin/cloak.js' },
};
const packed = ['README.md', 'LICENSE', 'package.json', 'bin/cloak.js', 'src/cloak-core/filelock.js'];

test('verify-pack: a complete tarball passes', () => {
  assert.deepEqual(verifyPack(pkg, packed), []);
});

test('verify-pack: a missing declared file fails with a clear message', () => {
  const errors = verifyPack(pkg, packed.filter((p) => p !== 'LICENSE'));
  assert.ok(errors.some((e) => /declared file is missing.*LICENSE/.test(e)), errors.join('\n'));
});

test('verify-pack: a declared directory with no packed files fails', () => {
  const errors = verifyPack(pkg, packed.filter((p) => !p.startsWith('src/')));
  assert.ok(errors.some((e) => /declared directory is missing.*src\//.test(e)), errors.join('\n'));
});

test('verify-pack: a missing bin target fails', () => {
  const errors = verifyPack(pkg, packed.filter((p) => p !== 'bin/cloak.js'));
  assert.ok(errors.some((e) => /bin target is missing.*bin\/cloak.js/.test(e)), errors.join('\n'));
});

test('verify-pack: an empty files array fails', () => {
  const errors = verifyPack({ ...pkg, files: [] }, packed);
  assert.ok(errors.some((e) => /declares no files/.test(e)), errors.join('\n'));
});
}

// ---- updateStatus.test.js ----
{
/** The tray's "Cloak update" status must never claim "up to date" when it cannot read the
 *  inputs — an unreadable stamp or repo is UNKNOWN, not current. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir } = require('../helpers/servers');
const { probeUpdate, readRepoCommit, readStamp, readDeployInfo } = require('../../src/cloak-core/updateStatus');

test('version probe counts each commit once per refresh and retries missing Git on the next refresh', async t => {
  const { createSystemVersion } = require('../../src/service/system/version');
  const root = makeTempDir('credloop-version-');
  const stamp = path.join(root, 'stamp.json');
  const commit = 'a'.repeat(40);
  fs.writeFileSync(stamp, JSON.stringify({ version: '1.0.0', commit }));
  const calls = [];
  let offline = false;
  t.mock.method(require('node:child_process'), 'execFileSync', (cmd, args) => {
    calls.push([cmd, ...args]);
    if (offline) throw Error('Git unavailable');
    return args.at(-1) === commit ? '12' : '13';
  });
  let head = commit;
  const { versionDriftCache } = createSystemVersion({
    selfStampCandidates: () => [stamp], repoRoot: root, deployedRepoPath: () => root,
    options: { deployStampPath: stamp, repoCommitProbe: () => head },
    readJsonNoBom: () => ({ version: '1.0.0' }),
  });
  const same = await versionDriftCache();
  assert.equal(same.running.build, 12);
  assert.equal(same.available.build, 12);
  assert.equal(same.buildVerified, true);
  await versionDriftCache();
  assert.deepEqual(calls, [['git', '-C', root, 'rev-list', '--count', commit]]);
  offline = true;
  const unavailable = await versionDriftCache(true);
  assert.equal(unavailable.running.build, null);
  assert.equal(unavailable.available.build, null);
  assert.equal(calls.length, 2);
  offline = false;
  head = 'b'.repeat(40);
  const changed = await versionDriftCache(true);
  assert.equal(changed.running.build, 12);
  assert.equal(changed.available.build, 13);
  assert.equal(changed.updateAvailable, true);
  assert.equal(changed.buildVerified, false);
  assert.equal(calls.length, 4);
});

function fakeRepo(commit) {
  const root = makeTempDir('cloak-update-repo-');
  fs.mkdirSync(path.join(root, '.git', 'refs', 'heads'), { recursive: true });
  fs.writeFileSync(path.join(root, '.git', 'HEAD'), 'ref: refs/heads/main\n');
  fs.writeFileSync(path.join(root, '.git', 'refs', 'heads', 'main'), commit + '\n');
  return root;
}

function stampFile(commit) {
  const dir = makeTempDir('cloak-update-stamp-');
  const p = path.join(dir, 'deploy-stamp.json');
  fs.writeFileSync(p, commit ? JSON.stringify({ commit, version: '0.1.0' }) : '{}');
  return p;
}

test('probe: staged when repo and stamp differ', () => {
  const repo = fakeRepo('5f15c39a'.padEnd(40, 'a'));
  const r = probeUpdate({ repoRoot: repo, stampPath: stampFile('44e9fe68'.padEnd(40, 'b')) });
  assert.equal(r.known, true);
  assert.equal(r.staged, true);
});

test('probe: up to date when commits match', () => {
  const sha = '5f15c39a'.padEnd(40, 'c');
  const r = probeUpdate({ repoRoot: fakeRepo(sha), stampPath: stampFile(sha) });
  assert.equal(r.known, true);
  assert.equal(r.staged, false);
});

test('probe: a missing stamp is UNKNOWN, never fake-current', () => {
  const r = probeUpdate({ repoRoot: fakeRepo('5f15c39a'.padEnd(40, 'a')), stampPath: path.join(makeTempDir('none-'), 'none.json') });
  assert.equal(r.known, false);
  assert.equal(r.staged, false);
});

test('probe: a BOM-prefixed stamp still reads', () => {
  const dir = makeTempDir('cloak-update-stamp-');
  const p = path.join(dir, 'deploy-stamp.json');
  fs.writeFileSync(p, '\uFEFF' + JSON.stringify({ commit: '44e9fe68'.padEnd(40, 'b') }));
  assert.equal(readStamp(p), '44e9fe68'.padEnd(40, 'b'));
});

test('probe: the stamp version travels with the status, even when staged', () => {
  const repo = fakeRepo('5f15c39a'.padEnd(40, 'a'));
  const stampPath = stampFile('44e9fe68'.padEnd(40, 'b'));
  const r = probeUpdate({ repoRoot: repo, stampPath });
  assert.equal(r.version, '0.1.0', 'the pill shows the version the installer actually deployed');
  assert.equal(r.staged, true, 'the staged flag still describes the commit drift');
  assert.equal(readDeployInfo(stampPath).version, '0.1.0', 'the pure reader exposes the same version');
});

test('probe: a stamp with no version reports null, not a guessed number', () => {
  const dir = makeTempDir('cloak-update-stamp-');
  const p = path.join(dir, 'deploy-stamp.json');
  fs.writeFileSync(p, JSON.stringify({ commit: '44e9fe68'.padEnd(40, 'b') }));
  assert.equal(readDeployInfo(p).version, null);
  assert.equal(probeUpdate({ repoRoot: fakeRepo('5f15c39a'.padEnd(40, 'a')), stampPath: p }).version, null);
});

test('probe: a detached HEAD reads its own commit', () => {
  const root = makeTempDir('cloak-update-repo-');
  fs.mkdirSync(path.join(root, '.git'), { recursive: true });
  fs.writeFileSync(path.join(root, '.git', 'HEAD'), '5f15c39a'.padEnd(40, 'd') + '\n');
  assert.equal(readRepoCommit(root), '5f15c39a'.padEnd(40, 'd'));
});

test('probe: a linked worktree reads HEAD through the gitdir pointer and common refs', () => {
  // A linked worktree has .git as a FILE pointing into the main repo's .git/worktrees/<name>,
  // whose refs live in the common dir. The drift probe must read it like the tray does.
  const main = makeTempDir('cloak-update-main-');
  const wt = makeTempDir('cloak-update-wt-');
  const wtGitDir = path.join(main, '.git', 'worktrees', 'wt');
  fs.mkdirSync(path.join(wtGitDir), { recursive: true });
  fs.mkdirSync(path.join(main, '.git', 'refs', 'heads'), { recursive: true });
  fs.writeFileSync(path.join(wt, '.git'), `gitdir: ${wtGitDir}\n`);
  fs.writeFileSync(path.join(wtGitDir, 'HEAD'), 'ref: refs/heads/main\n');
  fs.writeFileSync(path.join(wtGitDir, 'commondir'), '../..\n');
  fs.writeFileSync(path.join(main, '.git', 'refs', 'heads', 'main'), '5f15c39a'.padEnd(40, 'e') + '\n');
  assert.equal(readRepoCommit(wt), '5f15c39a'.padEnd(40, 'e'));
});
}

// ---- setup PATH: a failed read is never written back as an empty PATH ----
{
const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const cp = require('node:child_process');

test('setup: a failed PATH read never writes an empty PATH', () => {
  const setupPath = path.join(__dirname, '..', '..', 'bin', 'cloak-setup.js');
  const script = `
    const cp = require('node:child_process');
    const calls = [];
    cp.spawnSync = (cmd, args) => { calls.push(String(args[args.length - 1])); return { status: 1, stdout: '', stderr: 'read failed' }; };
    const s = require(${JSON.stringify(setupPath)});
    const add = s.addToUserPath();
    const remove = s.removeFromUserPath();
    process.stdout.write(JSON.stringify({ add, remove, calls }));
  `;
  const r = cp.spawnSync(process.execPath, ['-e', script], { encoding: 'utf8' });
  const out = JSON.parse(r.stdout);
  assert.equal(out.calls.length, 2, 'both reads failed, so neither path was written');
  assert.equal(out.add, 'failed');
  assert.equal(out.remove, false);
});
}

// ---- setup mark: MCP runs accumulate so uninstall restores every run ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');

test('setup: a second run never orphans the first MCP backup', (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'setup-mcp-runs-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const setupPath = path.join(__dirname, '..', '..', 'bin', 'cloak-setup.js');
  const script = `
    const fs = require('fs'), path = require('path');
    console.log = () => {};
    const s = require(${JSON.stringify(setupPath)});
    const dir = ${JSON.stringify(home)};
    const f1 = path.join(dir, 'one.json'), b1 = f1 + '.bak';
    const f2 = path.join(dir, 'two.json'), b2 = f2 + '.bak';
    const cloak = { command: process.execPath, args: [path.resolve('bin/cloak.js'), 'mcp'], env: { CLOAK_SERVICE_URL: 'http://127.0.0.1:8787' } };
    for (const [f, b, name] of [[f1, b1, 'original1'], [f2, b2, 'original2']]) {
      fs.writeFileSync(f, JSON.stringify({ name, mcpServers: { cloak } }));
      fs.writeFileSync(b, JSON.stringify({ name }));
    }
    s.markSetup([], 'x', false, [{ config: 'one', result: { written: f1, backup: b1 } }]);
    s.markSetup([], 'x', false, [{ config: 'two', result: { written: f2, backup: b2 } }]);
    const mark = JSON.parse(fs.readFileSync(path.join(dir, '.cloak', '.setup-mark'), 'utf8'));
    s.undoMcpRegistration();
    process.stdout.write(JSON.stringify({
      runs: (mark.mcpRuns || []).length,
      restored: [fs.readFileSync(f1, 'utf8'), fs.readFileSync(f2, 'utf8')],
    }));
  `;
  const r = cp.spawnSync(process.execPath, ['-e', script], { encoding: 'utf8', env: { ...process.env, USERPROFILE: home, HOME: home } });
  const out = JSON.parse(r.stdout);
  assert.equal(out.runs, 2, 'both runs are kept in the mark');
  assert.deepEqual(out.restored, ['{"name":"original1"}', '{"name":"original2"}'], 'uninstall restores every run backup byte for byte');
});
}

// ---- doctor reads the token paths the service actually writes ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { runDoctor } = require('../../src/service/doctor');

test('doctor: optional MCP versus missing registered or previously paired MCP', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'doctor-pair-'));
  try {
    const mode = { mode: 'isolated', serviceUrl: 'http://127.0.0.1:1' };
    const save = () => fs.writeFileSync(path.join(home, 'mode.json'), JSON.stringify(mode));
    save();
    const status = async () => (await runDoctor({ dataDir: home, home, platform: 'win32',
      env: {}, live: false, detectWsl: () => false, mcpExposure: [] })).checks.find(c => c.id === 'mcp-token').status;
    assert.equal(await status(), 'info');
    fs.writeFileSync(path.join(home, '.claude.json'), '{"mcpServers":{"cloak":{}}}');
    assert.equal(await status(), 'fail');
    fs.unlinkSync(path.join(home, '.claude.json'));
    fs.mkdirSync(path.join(home, '.codex'));
    const config = path.join(home, '.codex/config.toml');
    fs.writeFileSync(config, '[mcp_servers.credloop]');
    assert.equal(await status(), 'fail');
    fs.writeFileSync(config, '# [mcp_servers.cloak]');
    assert.equal(await status(), 'info');
    mode.mcpPaired = true;
    save();
    assert.equal(await status(), 'fail');
    fs.writeFileSync(path.join(home, 'mcp-token.json'), '{}');
    assert.equal(await status(), 'ok');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('doctor: component tokens under gates/ are found, a healthy isolated install is not failed', async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-doctor-gates-'));
  try {
    fs.mkdirSync(path.join(dataDir, 'gates'), { recursive: true });
    fs.writeFileSync(path.join(dataDir, 'mode.json'), JSON.stringify({ mode: 'isolated', serviceUrl: 'http://127.0.0.1:1' }));
    fs.writeFileSync(path.join(dataDir, 'gates', 'shield-token.json'), '{}');
    fs.writeFileSync(path.join(dataDir, 'gates', 'mcp-token.json'), '{}');
    const report = await runDoctor({ dataDir, env: {}, platform: 'win32', live: false, findOnPath: () => null, detectWsl: () => false, mcpExposure: [] });
    const by = Object.fromEntries(report.checks.map(c => [c.id, c.status]));
    assert.equal(by['shield-token'], 'ok', 'the Shield token lives under gates/');
    assert.equal(by['mcp-token'], 'ok', 'the MCP token lives under gates/');
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
}
