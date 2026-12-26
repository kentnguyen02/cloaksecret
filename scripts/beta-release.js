'use strict';

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const assert = require('node:assert/strict');

const { releaseVersion, productionSince, checkVersionChange } = require('./bump-version');

const beta = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)-beta\.([1-9]\d*)$/;

function lastPublished(releases) {
  const published = releases.filter(r => !r.draft && r.published_at && /^v\d+\.\d+\.\d+(-(?:beta|rc)\.\d+)?$/.test(r.tag_name));
  assert.ok(published.length, 'No published release baseline');
  return published.sort((a, b) => Date.parse(b.published_at) - Date.parse(a.published_at))[0];
}

function snapshot(version, parent) {
  return version === '0.2.12-beta.1' && parent === '26bf73ceb2722b762f31791b09b6520a3ad5c6fe';
}

function parents(sha) {
  return execFileSync('git', ['show', '-s', '--format=%P', sha], { encoding: 'utf8' }).trim();
}

function candidate(version, lock, registry, parent) {
  if (!beta.test(version)) return false;
  assert.equal(lock.version, version);
  assert.equal(lock.packages['']?.version, version);
  if (Object.hasOwn(registry.versions, version)) return false;
  const previous = registry['dist-tags'].beta;
  if (snapshot(version, parent)) {
    return previous === '0.2.24-beta.1' && registry['dist-tags'].latest === previous;
  }
  if (!previous) return true;
  assert.match(previous, beta);
  try {
    return releaseVersion(previous, version) === version;
  } catch {
    return false;
  }
}

function approved(version, registry, integrity) {
  if (registry['dist-tags'].beta !== version) return false;
  assert.ok(integrity);
  assert.equal(registry.versions[version].dist.integrity, integrity);
  return true;
}

async function syncLatest(version, integrity, read, add, parent, wait) {
  const live = await read();
  assert.match(version, beta);
  assert.ok(approved(version, live, integrity), 'Beta is not public or has changed');
  const latest = live['dist-tags'].latest;
  if (latest === version) return;
  if (latest) {
    assert.match(latest, beta, 'Refusing to replace a non-beta latest');
    if (!snapshot(version, parent) || latest !== '0.2.24-beta.1') releaseVersion(latest, version);
  }
  await add(version);
  let updated = await read();
  for (const delay of [1000, 3000, 6000, 12000, 24000]) {
    if (!wait || updated['dist-tags'].latest !== latest) break;
    assert.ok(approved(version, updated, integrity));
    await wait(delay);
    updated = await read();
  }
  assert.ok(approved(version, updated, integrity));
  assert.equal(updated['dist-tags'].latest, version, 'Tag change not visible yet. Retry finalization.');
}

async function waitForBeta(version, read = () => registry(AbortSignal.timeout(15000)), sleep = require('node:timers/promises').setTimeout, clock = Date.now) {
  assert.match(version, beta);
  const deadline = clock() + 5 * 60 * 60 * 1000;
  while (clock() < deadline) {
    const live = await read().catch(() => null);
    const tags = live?.['dist-tags'];
    if (tags?.beta === version && live.versions?.[version]?.dist?.integrity) {
      return tags.latest !== version;
    }
    await sleep(30000);
  }
  console.log('Approval window ended. Scheduled finalization remains enabled.');
  return false;
}

function gh(...args) {
  return execFileSync('gh', args, { encoding: 'utf8' }).trim();
}

function api(path, ...args) {
  return JSON.parse(gh('api', 'repos/{owner}/{repo}/' + path, ...args));
}

async function registry(signal) {
  const response = await fetch('https://registry.npmjs.org/cloaksecret', { signal });
  assert.ok(response.ok, 'Cannot read npm registry');
  return response.json();
}

function output(key, value) {
  fs.appendFileSync(process.env.GITHUB_OUTPUT, key + '=' + value + '\n');
}

function archiveIntegrity(metadata, version) {
  const pack = metadata.cloaksecret;
  assert.equal(pack?.id, 'cloaksecret@' + version);
  assert.ok(pack.integrity);
  return pack.integrity;
}

function verifiedCommit(commit) {
  assert.equal(commit.verification?.verified, true,
    'Release requires a GitHub-verified commit. Sign the commit or merge through GitHub.');
}

function checkStaging(commit, receipts) {
  verifiedCommit(commit);
  assert.equal(receipts.length, 0, 'Package already staged for this commit. Inspect npm before retrying.');
}

function releaseCheckout(tag, head) {
  assert.match(tag, /^v\d+\.\d+\.\d+-beta\.\d+$/);
  const target = api('git/ref/tags/' + tag).object.sha;
  verifiedCommit(api('commits/' + target).commit);
  execFileSync('git', ['merge-base', '--is-ancestor', target, head]);
  const passed = gh('run', 'list', '--workflow', 'test.yml', '--commit', target,
    '--branch', 'main', '--event', 'push', '--status', 'success', '--json', 'databaseId', '--jq', 'length');
  assert.ok(Number(passed) > 0, 'No successful main CI for the approved tag');
  if (target !== head) {
    const dir = fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(), 'approved-'));
    execFileSync('git', ['worktree', 'add', '--detach', dir, target]);
    process.chdir(dir);
  }
  return target;
}

async function main(mode) {
  const { version } = require('../package.json');
  if (mode === 'watch') return output('ready', String(await waitForBeta(version)));
  const tag = 'v' + version;
  const sha = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const releases = JSON.parse(gh('api', '--paginate', '--slurp',
    'repos/{owner}/{repo}/releases?per_page=100')).flat();
  if (mode === 'check' || mode === 'stage') {
    const parent = parents(sha);
    checkVersionChange(process.cwd());
    const baseline = lastPublished(releases);
    const base = api('git/ref/tags/' + baseline.tag_name).object.sha;
    assert.equal(base, baseline.target_commitish, 'Published tag moved');
    const changed = productionSince(process.cwd(), base);
    if (!changed || (mode === 'check' && releases.some(r => r.tag_name === tag && r.draft))) {
      assert.equal(mode, 'check', 'Staging requires unpublished production changes');
      return;
    }
    releaseVersion(baseline.tag_name.slice(1), version);
    const eligible = candidate(version, require('../package-lock.json'), await registry(), parent);
    assert.ok(eligible, 'Version unavailable on npm. Choose an unused release version.');
    const current = api('git/ref/heads/main').object.sha === sha;
    if (mode === 'stage') {
      assert.ok(eligible && current, 'Stale or already published beta');
      assert.equal(api('git/ref/tags/' + tag).object.sha, sha);
      const runs = JSON.parse(gh('run', 'list', '--workflow', 'npm-beta.yml', '--commit', sha,
        '--event', 'workflow_dispatch', '--status', 'success', '--json', 'databaseId'));
      const receipts = runs.filter(run => api('actions/runs/' + run.databaseId + '/jobs').jobs
        .some(job => job.name === 'stage' && job.conclusion === 'success'));
      checkStaging(api('commits/' + sha).commit, receipts);
    } else if (eligible && current) {
      verifiedCommit(api('commits/' + sha).commit);
      output('tag', tag);
    }
    return;
  }

  if (mode === 'pending') {
    const live = (await registry())['dist-tags'].beta;
    if (!beta.test(live)) return;
    const draft = releases.find(r => r.draft && r.prerelease && r.tag_name === 'v' + live);
    if (draft && /^[a-f0-9]{40}$/.test(draft.target_commitish)) {
      const target = draft.target_commitish;
      assert.equal(api('git/ref/tags/' + draft.tag_name).object.sha, target);
      // Use the current release tooling even for a draft left by an older workflow.
      const workflowTag = tag;
      const ref = api('git/matching-refs/tags/' + tag).find(r => r.ref === 'refs/tags/' + tag);
      if (!ref) return;
      const workflowSha = ref.object.sha;
      // Documentation can advance main while the signed package awaits approval.
      execFileSync('git', ['merge-base', '--is-ancestor', workflowSha, sha]);
      verifiedCommit(api('commits/' + workflowSha).commit);
      output('workflow_tag', workflowTag);
      output('tag', draft.tag_name);
    }
    return;
  }

  assert.match(version, beta);
  const release = releases.find(r => r.tag_name === (mode === 'draft' ? tag : process.env.RELEASE_TAG));
  const exe = 'Cloak-Setup-x64.exe';
  if (mode === 'draft') {
    if (api('git/ref/heads/main').object.sha !== sha) return;
    verifiedCommit(api('commits/' + sha).commit);
    const refs = api('git/matching-refs/tags/' + tag);
    const ref = refs.find(r => r.ref === 'refs/tags/' + tag);
    if (ref) assert.equal(ref.object.sha, sha);
    else api('git/refs', '-f', 'ref=refs/tags/' + tag, '-f', 'sha=' + sha);
    if (release) {
      assert.equal(release.target_commitish, sha);
      console.log('Release exists. Retry npm staging from the tag if needed.');
      return;
    }
    const file = 'dist/windows-preview/' + exe;
    gh('release', 'create', tag, '--verify-tag', '--target', sha, '--draft', '--prerelease',
      '--title', 'Cloak ' + tag, '--generate-notes', '--notes', 'Unsigned Windows x64 preview.',
      file, file + '.sha256');
    output('created', 'true');
    return;
  }

  assert.ok(mode === 'promote' || mode === 'publish');
  assert.equal(process.env.GITHUB_REF, 'refs/tags/' + tag);
  verifiedCommit(api('commits/' + sha).commit);
  assert.ok(release?.draft && release.prerelease);
  const target = releaseCheckout(process.env.RELEASE_TAG, sha);
  assert.equal(release.target_commitish, target);
  const approvedVersion = JSON.parse(fs.readFileSync('package.json', 'utf8')).version;
  assert.equal(process.env.RELEASE_TAG, 'v' + approvedVersion);
  assert.deepEqual(release.assets.map(a => a.name).sort(), [exe, exe + '.sha256']);
  assert.ok(release.assets.every(a => a.state === 'uploaded' && a.size > 0));
  const metadata = JSON.parse(execFileSync('npm', ['pack', '--json'], { encoding: 'utf8' }));
  const integrity = archiveIntegrity(metadata, approvedVersion);
  if (mode === 'promote') {
    await syncLatest(approvedVersion, integrity, registry, value => {
      execFileSync('npm', ['dist-tag', 'add', 'cloaksecret@' + value, 'latest'], { stdio: 'inherit' });
    }, parents(target), require('node:timers/promises').setTimeout);
    return;
  }
  const live = await registry();
  if (approved(approvedVersion, live, integrity)) {
    assert.equal(live['dist-tags'].latest, approvedVersion);
    api('releases/' + release.id, '-X', 'PATCH', '-F', 'draft=false');
  }
}

module.exports = { waitForBeta, lastPublished, candidate, approved, syncLatest, verifiedCommit, archiveIntegrity, checkStaging };
if (require.main === module) main(process.argv[2]).catch(error => {
  console.error(error);
  process.exitCode = 1;
});
