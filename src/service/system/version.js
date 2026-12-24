'use strict';

const path = require('node:path');
const { readDeployInfo, readRepoCommit, readRepoBuild } = require('../../cloak-core/updateStatus');

function createSystemVersion({
  selfStampCandidates, serviceDir, options, deployedRepoPath, repoRoot, readJsonNoBom,
}) {
// ---- Version drift ---------------------------------
  // The installer replaces both stamps before the old process exits.
  let selfStamp = null;
  for (const p of selfStampCandidates(serviceDir, options.selfStampPath)) {
    selfStamp = readDeployInfo(p);
    if (selfStamp) break;
  }
  const versionDrift = { at: 0, running: null, available: null, drift: 'ok', updateAvailable: false, deployedVersion: null };
  async function versionDriftCache(force = false) {
    const t = Date.now();
    if (!force && versionDrift.at && t - versionDrift.at < 60000) return versionDrift;
    // finding 9 (2026-11-20): a deployed copy's repoRoot is the app dir; .deploy-repo names
    // the real repo. an unreadable one reports drift 'unknown', never a fake equal.
    const stampedRepo = deployedRepoPath(options.repoRoot || repoRoot);
    const probeRepo = stampedRepo || (options.repoRoot || repoRoot);
    let available = null;
    let drift = 'ok';
    try {
      const commit = options.repoCommitProbe ? await options.repoCommitProbe() : readRepoCommit(probeRepo);
      let pkgVersion = null;
      try { pkgVersion = readJsonNoBom(path.join(probeRepo, 'package.json')).version || null; } catch { pkgVersion = null; }
      if (commit || pkgVersion) available = { version: pkgVersion, commit };
      else if (stampedRepo) drift = 'unknown';
    } catch { available = null; if (stampedRepo) drift = 'unknown'; }
    // the dashboard shows a fourth version part and it is a REAL build
    // number, not a decoration. One build = one commit, so the commit count of the running
    // commit is the build. Unreadable git -> null, and the page falls back to vX.Y.Z.
    if (available) available = { ...available, build: readRepoBuild(probeRepo, available.commit) };
    let running = selfStamp || (available && !stampedRepo ? { ...available } : null);
    if (running) {
      const build = (typeof running.build === 'number') ? running.build
        : readRepoBuild(probeRepo, running.commit || available?.commit);
      running = { ...running, build };
    }
    const deploy = readDeployInfo(options.deployStampPath || path.join(process.env.ProgramData || 'C:\\ProgramData', 'CloakRuntime', 'deploy-stamp.json'));
    const stagedFromDeploy = !!(deploy && deploy.commit && available && available.commit && deploy.commit !== available.commit);
    const updateAvailable = !!(running && available
      && (running.commit !== available.commit || running.version !== available.version)) || stagedFromDeploy;
    const out = {
      running,
      available,
      drift,
      updateAvailable,
      deployedVersion: deploy ? deploy.version : null,
      buildVerified: !!selfStamp?.commit && selfStamp.commit === deploy?.commit
        && selfStamp.commit === available?.commit && !updateAvailable,
    };
    Object.assign(versionDrift, out, { at: t });
    return out;
  }
  return {
    selfStamp, versionDriftCache,
  };
}

module.exports = { createSystemVersion };
