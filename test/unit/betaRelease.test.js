'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { candidate, approved } = require('../../scripts/beta-release');

const version = '0.2.23-beta.1';
const lock = { version, packages: { '': { version } } };
const registry = { 'dist-tags': { beta: '0.2.9-beta.1' }, versions: {} };

test('only a newer, unpublished beta with matching manifests is staged', () => {
  assert.equal(candidate(version, lock, registry), true);
  assert.equal(candidate(version, lock, { ...registry, versions: { [version]: {} } }), false);
  assert.equal(candidate(version, lock, { ...registry, 'dist-tags': { beta: '0.2.24-beta.1' } }), false);
  assert.equal(candidate('0.2.23', lock, registry), false);
  assert.throws(() => candidate(version, { ...lock, version: '0.2.21' }, registry));
  assert.throws(() => candidate(version, { ...lock, packages: {} }, registry));
});

test('publication requires the current beta and exact tarball integrity', () => {
  const live = { 'dist-tags': { beta: version }, versions: { [version]: { dist: { integrity: 'sha512-test' } } } };
  assert.equal(approved(version, registry, 'sha512-test'), false);
  assert.equal(approved(version, live, 'sha512-test'), true);
  assert.throws(() => approved(version, live, 'sha512-other'));
});

test('latest follows the verified beta once and never replaces stable or newer releases', async () => {
  const { syncLatest } = require('../../scripts/beta-release');
  const tags = { beta: version, latest: '0.2.13-beta.1' };
  const live = { 'dist-tags': tags, versions: { [version]: { dist: { integrity: 'sha512-test' } } } };
  const calls = [];
  const add = value => { calls.push(value); tags.latest = value; };
  const sync = (digest = 'sha512-test') => syncLatest(version, digest, async () => live, add);
  await assert.rejects(sync('bad'));
  tags.beta = '0.2.22-beta.1';
  await assert.rejects(sync());
  tags.beta = version;
  for (const blocked of ['0.1.0', '0.2.24-beta.1']) {
    tags.latest = blocked;
    await assert.rejects(sync());
  }
  assert.deepEqual(calls, []);
  tags.latest = '0.2.13-beta.1';
  await sync();
  await sync();
  assert.deepEqual(calls, [version]);
  tags.latest = '0.2.13-beta.1';
  await assert.rejects(syncLatest(version, 'sha512-test', async () => live, () => {}));
});

test('release workflows can read drafts and only dispatch on verified commits', () => {
  const fs = require('node:fs');
  const release = fs.readFileSync('.github/workflows/release.yml', 'utf8');
  const npm = fs.readFileSync('.github/workflows/npm-beta.yml', 'utf8');
  const watch = release.split('  watch:')[1].split('  finalize:')[0];
  assert.match(watch, /needs\.prepare\.outputs\.created == 'true'/);
  assert.match(watch, /node scripts\/beta-release\.js watch/);
  assert.doesNotMatch(watch, /: write|GH_TOKEN|npm stage publish/);
  assert.match(release, /needs\.watch\.outputs\.ready == 'true'/);
  assert.match(release, /schedule:/);
  assert.match(release.split('  finalize:')[1].split('    steps:')[0], /contents: write/);
  for (const job of ['promote', 'publish']) {
    assert.match(npm.split('\n  ' + job + ':')[1].split('    steps:')[0], /contents: write/);
  }
  assert.match(npm, /npm stage publish .*--tag beta/);
  assert.doesNotMatch(npm, /npm publish /);
  const { verifiedCommit } = require('../../scripts/beta-release');
  assert.throws(() => verifiedCommit({ verification: { verified: false } }));
  assert.throws(() => verifiedCommit({}));
  verifiedCommit({ verification: { verified: true } });
});

test('npm 12 pack metadata identifies the exact approved archive', () => {
  const { archiveIntegrity } = require('../../scripts/beta-release');
  const pack = { id: 'cloaksecret@' + version, integrity: 'sha512-test' };
  assert.equal(archiveIntegrity({ cloaksecret: pack }, version), pack.integrity);
  assert.throws(() => archiveIntegrity({ cloaksecret: pack }, '0.2.22-beta.1'));
  assert.throws(() => archiveIntegrity({}, version));
});

test('commit hook counts production edits only and skips reversals', t => {
  const fs = require('node:fs');
  const path = require('node:path');
  const { execFileSync } = require('node:child_process');
  const root = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'cloak-version-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' });
  git('init', '-q');
  git('config', 'user.name', 'Test');
  git('config', 'user.email', 'test@example.invalid');
  git('config', 'commit.gpgsign', 'false');
  const write = (file, value) => fs.writeFileSync(path.join(root, file), value);
  fs.mkdirSync(path.join(root, 'src'));
  const version = '0.2.12-beta.1';
  write('package.json', JSON.stringify({ version }, null, 2));
  write('package-lock.json', JSON.stringify({ version, packages: { '': { version } } }, null, 2));
  write('src/app.js', 'initial\n');
  git('add', '.');
  git('commit', '-qm', 'Initial');
  const check = expected => {
    git('add', '.');
    execFileSync(process.execPath, [require.resolve('../../scripts/bump-version'), '--dir', root, '--hook']);
    assert.equal(JSON.parse(git('show', ':package.json')).version, expected);
    git('commit', '-qm', 'Change');
  };
  fs.mkdirSync(path.join(root, '.github', 'workflows'), { recursive: true });
  fs.mkdirSync(path.join(root, 'test'));
  fs.mkdirSync(path.join(root, 'scripts'));
  write('.github/workflows/test.yml', 'name: test');
  write('test/maintenance.test.js', '// fixture');
  write('scripts/beta-release.js', '// maintenance');
  const base = git('rev-parse', 'HEAD').trim();
  const { productionSince } = require('../../scripts/bump-version');
  write('README.md', 'docs');
  check(version);
  write('src/app.js', 'changed\n');
  check('0.2.13-beta.1');
  write('README.md', 'more docs');
  check('0.2.13-beta.1');
  assert.equal(productionSince(root, base), true);
  assert.equal(productionSince(root, git('rev-parse', 'HEAD^').trim()), false);
  git('revert', '--no-commit', 'HEAD^');
  check('0.2.13-beta.1');
  assert.equal(productionSince(root, base), false);
  write('src/app.js', 'second feature\n');
  check('0.2.14-beta.1');
  write('src/app.js', 'third feature\n');
  check('0.2.15-beta.1');
  write('src/app.js', 'initial\n');
  check('0.2.15-beta.1');
  const { checkVersionChange } = require('../../scripts/bump-version');
  assert.equal(checkVersionChange(root), false);
  write('src/app.js', 'fixed\n');
  check('0.2.16-beta.1');
  assert.equal(checkVersionChange(root), true);
  write('package.json', JSON.stringify({ version }, null, 2));
  write('package-lock.json', JSON.stringify({ version, packages: { '': { version } } }, null, 2));
  git('add', '.');
  git('commit', '-qm', 'Bypass hook');
  assert.throws(() => checkVersionChange(root), /maintenance/);
  git('tag', 'v' + version);
  const select = selected => {
    write('package.json', JSON.stringify({ version: selected }, null, 2));
    write('package-lock.json', JSON.stringify({ version: selected, packages: { '': { version: selected } } }, null, 2));
    check(selected);
  };
  write('src/app.js', 'refactor\n');
  select('0.2.13-beta.2');
  write('README.md', 'citation');
  check('0.2.13-beta.2');
  select('0.2.14-beta.1');
  assert.equal(checkVersionChange(root), false);
  assert.equal(productionSince(root, 'v' + version), true);
});

test('only the approved snapshot reset can replace the old beta', async () => {
  const { syncLatest } = require('../../scripts/beta-release');
  const parent = '26bf73ceb2722b762f31791b09b6520a3ad5c6fe';
  const v = '0.2.12-beta.1';
  const old = '0.2.24-beta.1';
  const manifests = { version: v, packages: { '': { version: v } } };
  const tags = { beta: old, latest: old };
  const live = { 'dist-tags': tags, versions: {} };
  assert.equal(candidate(v, manifests, live, 'wrong'), false);
  assert.equal(candidate(v, manifests, live, parent), true);
  live.versions[v] = { dist: { integrity: 'sha512-test' } };
  assert.equal(candidate(v, manifests, live, parent), false);
  tags.beta = v;
  const read = async () => live;
  await assert.rejects(syncLatest(v, 'sha512-test', read, assert.fail, 'wrong'));
  await assert.rejects(syncLatest(v, 'bad', read, assert.fail, parent));
  let writes = 0;
  await syncLatest(v, 'sha512-test', read, () => { writes++; }, parent, async () => { tags.latest = v; });
  assert.equal(writes, 1);
  assert.equal(tags.latest, v);
});

test('staging requires a verified commit and no prior successful staging for the same SHA', () => {
  const { checkStaging } = require('../../scripts/beta-release');
  const commit = { verification: { verified: true } };
  assert.doesNotThrow(() => checkStaging(commit, []));
  assert.throws(() => checkStaging(commit, [{ databaseId: 7 }]), /already staged/);
  assert.throws(() => checkStaging({ verification: { verified: false } }, []), /verified/);
});

test('release baseline is the most recently published version, ignoring drafts', () => {
  const { lastPublished } = require('../../scripts/beta-release');
  const older = { tag_name: 'v0.2.24-beta.1', published_at: '2026-01-01T00:00:00Z' };
  const current = { tag_name: 'v0.2.12-beta.1', published_at: '2026-02-01T00:00:00Z', prerelease: true };
  assert.equal(lastPublished([older, { ...current, draft: true, published_at: null }, current]), current);
  assert.throws(() => lastPublished([]));
});

test('watch only wakes for the staged beta, tolerates outages and stops on timeout', async () => {
  const { waitForBeta } = require('../../scripts/beta-release');
  const live = { 'dist-tags': { beta: version }, versions: { [version]: { dist: { integrity: 'fixture' } } } };
  const sequence = [null, registry, { ...live, versions: {} }, live];
  let now = 0;
  const clock = () => now;
  const sleep = async ms => { now += ms; };
  const read = async () => {
    const result = sequence.shift();
    if (!result) throw Error('offline');
    return result;
  };
  assert.equal(await waitForBeta(version, read, sleep, clock), true);
  assert.equal(now, 90000);
  assert.equal(await waitForBeta(version, async () => registry, sleep, clock), false);
  assert.equal(await waitForBeta(version, async () => ({
    ...live, 'dist-tags': { beta: version, latest: version },
  }), sleep, clock), false);
  await assert.rejects(waitForBeta('invalid', read, sleep, clock));
});

test('published MCP manifest identifies the npm CLI and starts the stdio subcommand', () => {
  const pkg = require('../../package.json');
  const manifest = require('../../src/mcp/server.json');
  assert.equal(pkg.mcpName, 'io.github.kentnguyen02/cloaksecret');
  assert.equal(manifest.name, pkg.mcpName);
  assert.equal(manifest.repository.url + '.git', pkg.repository.url.slice(4));
  assert.equal(manifest.websiteUrl, pkg.homepage);
  assert.equal(manifest.packages.length, 1);
  const [entry] = manifest.packages;
  assert.equal(entry.version, manifest.version);
  assert.equal(entry.registryType, 'npm');
  assert.equal(entry.identifier, pkg.name);
  assert.equal(entry.transport.type, 'stdio');
  assert.deepEqual(entry.packageArguments, [{ type: 'positional', value: 'mcp' }]);
});

test('MCP release derives both versions from the tagged npm package', () => {
  const render = require('../../scripts/mcp-release.cjs');
  const pkg = { ...require('../../package.json'), version: '0.3.1-beta.2' };
  const template = require('../../src/mcp/server.json');
  const result = render(pkg, template, 'v' + pkg.version);
  assert.equal(result.version, pkg.version);
  assert.deepEqual(result.packages, [{ ...template.packages[0], version: pkg.version }]);
  assert.throws(() => render(pkg, template, 'v0.1.1'));
  assert.throws(() => render({ ...pkg, name: 'other' }, template, 'v' + pkg.version));
});

test('MCP registration follows the published release and uses an isolated GitHub identity', () => {
  const workflow = require('node:fs').readFileSync('.github/workflows/npm-beta.yml', 'utf8');
  const job = workflow.split('\n  register-mcp:')[1];
  assert.ok(job);
  assert.match(job, /needs: publish/);
  assert.match(job, /contents: read/);
  assert.match(job, /id-token: write/);
  assert.doesNotMatch(job, /environment: npm-beta|contents: write/);
  assert.match(job, /sha256sum -c/);
  assert.match(job, /login github-oidc/);
  assert.match(job, /publish --skip-existing/);
});
