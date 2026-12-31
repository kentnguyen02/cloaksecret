'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { MAX_FILE_BYTES, isProviderConfig, probeConfigFiles, collectEvidence, scoreCandidate, exactConfigFile } = require('../../cloak-core/agentDiscovery');
const { writeProof, scanApps: scanAppsCore } = require('../../cloak-core/appInventory');
const { providerFromUrl } = require('../../cloak-core/keyShape');
const { AGENT_CATALOG } = require('../../cloak-core/agentCatalog');
const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const { isOverrideConfigFilename, normalizeOverrideLayout, addOwnerApp } = require('../ownerApps');
const { forgetApp } = require('../appLedger');
const NEXT = require('../http/next');

function createDiscoveryInspect({
  isDirectorySync, scanRootsFor, sendJson, logger, discovery, buildVaultView, ctx, keyIdSecret, dataDir,
  deepScan, refreshScan, broadcastScanChanged, connectionState, syncSecrets, scanApps, registry,
  deleteCredentialRecord, historyStore,
}) {
  return async function route(req, res, url, scope) {
    function inspectFileFact(dir, cfg) {
      let size = 0;
      let text = null;
      try {
        const st = fs.statSync(cfg.path);
        size = st.size;
        if (st.size <= MAX_FILE_BYTES) text = fs.readFileSync(cfg.path, 'utf8');
      } catch { text = null; }
      const seen = text === null ? null : writeProof(cfg.format, text);
      const slots = { key: !!(seen && seen.slots && seen.slots.key), url: !!(seen && seen.slots && seen.slots.url) };
      let pair = null;
      if (seen && seen.pair && seen.pairSample && seen.pairSample.url) {
        pair = { provider: providerFromUrl(seen.pairSample.url), baseUrl: seen.pairSample.url };
      } else if (seen) {
        const b = (seen.binds || []).find(x => x && x.baseUrl) || null;
        if (b) pair = { provider: providerFromUrl(b.baseUrl), baseUrl: b.baseUrl };
      }
      return {
        rel: path.relative(dir, cfg.path).split(path.sep).join('/') || cfg.rel,
        format: cfg.format,
        size,
        slots,
        pair,
        parseOk: !!seen && seen.parseOk !== false && !(seen.slots && seen.slots.parseOk === false),
        providerShaped: isProviderConfig(cfg.path),
      };
    }
    function inspectDirReport(dir) {
      const sink = { skipped: [], caps: {} };
      const configs = probeConfigFiles(dir, sink);
      const entry = {
        id: 'owner-inspect', name: path.basename(dir), dir,
        provenance: 'owner', write: 'supported', pickable: true, multiProvider: true,
        configs: configs.map(c => ({ rel: c.rel, format: c.format })),
      };
      const evidence = collectEvidence({ dir, root: dir, entry, configs }, writeProof, sink);
      const record = scoreCandidate(dir, evidence);
      const facts = configs.map(c => inspectFileFact(dir, c));
      const okEnv = facts.some(f => f.format === 'env' && f.parseOk && f.providerShaped);
      const okYaml = facts.some(f => f.format === 'yaml' && f.parseOk && f.providerShaped);
      const files = facts.map(f => ({
        rel: f.rel,
        format: f.format,
        size: f.size,
        slots: f.slots,
        pair: f.pair,
        write: (f.parseOk && f.providerShaped
          && (f.format === 'json' || f.format === 'toml' || (f.format === 'env' && okYaml) || (f.format === 'yaml' && okEnv)))
          ? 'candidate' : 'unsupported',
      }));
      return {
        dir,
        found: files.length > 0,
        files,
        verdict: files.length && record
          ? { state: record.state, pairProven: !!evidence.pairProven, insertable: !!evidence.insertable }
          : null,
      };
    }

    function resolveLnkTarget(lnkPath) {
      const { spawnSync } = require('node:child_process');
      const { resolvePowerShell } = require('../../cloak-core/psRuntime');
      // Shell.Application preserves Unicode. WScript is the fallback on minimal Windows hosts.
      const script = `
        $ErrorActionPreference = 'Stop'
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        $file = $env:CREDLOOP_SHORTCUT_FILE
        try {
          $folder = (New-Object -ComObject Shell.Application).Namespace([IO.Path]::GetDirectoryName($file))
          $link = $folder.ParseName([IO.Path]::GetFileName($file)).GetLink
          if ($null -eq $link) { throw 'No shell link' }
          $t = $link.Path
        } catch {
          $t = (New-Object -ComObject WScript.Shell).CreateShortcut($file).TargetPath
          if ($t -match '\\?') { exit 1 }
        }
        if ($t) { [Console]::Write($t) }
      `;
      let res = null;
      try {
        res = spawnSync(resolvePowerShell().exe, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
          { timeout: 20000, windowsHide: true, encoding: 'utf8', maxBuffer: 1024 * 1024,
            env: { ...process.env, CREDLOOP_SHORTCUT_FILE: lnkPath } });
      } catch { return null; }
      if (!res || res.error || res.status !== 0) return null;
      return String(res.stdout || '').split(/\r?\n/).map(s => s.trim()).find(Boolean) || '';
    }

    function shortcutConfigCandidates(matchName, targetPath) {
      const out = [];
      const push = (p) => {
        if (!p || out.includes(p)) return;
        if (isDirectorySync(p)) out.push(p);
      };
      const tag = { win32: 'win', darwin: 'mac', linux: 'lin' }[process.platform];
      const roots = (scanRootsFor('owner') || {}).roots || [];
      const low = String(matchName || '').toLowerCase();
      if (low) {
        for (const cat of AGENT_CATALOG) {
          if (!(cat.bins || []).some(b => String(b).toLowerCase() === low)) continue;
          for (const home of cat.homes || []) {
            if (home.os && home.os !== tag) continue;
            for (const root of roots) push(path.join(root, ...String(home.rel).split('/')));
          }
        }
      }
      const name = String(matchName || '');
      if (/^[A-Za-z0-9._ -]{1,64}$/.test(name) && name !== '.' && name !== '..') {
        if (process.env.LOCALAPPDATA) push(path.join(process.env.LOCALAPPDATA, name));
        if (process.env.APPDATA) push(path.join(process.env.APPDATA, name));
        const home = os.homedir();
        if (home) { push(path.join(home, '.config', name)); push(path.join(home, name)); }
      }
      if (targetPath) push(path.dirname(targetPath));
      return out;
    }

    // Manual location returns only names. Contents are read after scope approval.
    if (req.method === 'POST' && url.pathname === '/admin/apps/locate-files') {
      if (scope !== 'admin' && scope !== 'page') {
        return sendJson(res, 403, { ok: false, error: 'admin_only' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { ok: false, error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }); }
      const rawDir = typeof payload?.dir === 'string' ? payload.dir.trim() : '';
      if (!path.isAbsolute(rawDir) || /^[\\/]{2}/.test(rawDir)) return sendJson(res, 400, { ok: false, error: 'invalid_dir' });
      const dir = path.resolve(rawDir);
      const files = [];
      let entries;
      try {
        if (!fs.lstatSync(dir).isDirectory()) return sendJson(res, 400, { ok: false, error: 'invalid_dir' });
        entries = fs.opendirSync(dir);
        for (let checked = 0; checked < 256 && files.length < 64; checked++) {
          const entry = entries.readSync();
          if (!entry) break;
          if (entry.isFile() && isOverrideConfigFilename(entry.name)) files.push(entry.name);
        }
      } catch {
        return sendJson(res, 400, { ok: false, error: 'invalid_dir' });
      } finally {
        entries?.closeSync();
      }
      return sendJson(res, 200, { ok: true, dir, files: files.sort() });
    }

    // ---- inspect: which config files can receive cloak keys, and which provider/endpoint
    // pairs exist in this directory. Wrong-but-existing dirs simply report nothing found.
    if (req.method === 'POST' && url.pathname === '/admin/apps/inspect') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-inspect-denied', { scope });
        return sendJson(res, 403, { ok: false, error: 'admin_only', hint: 'Scanning a directory is a dashboard action.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { ok: false, error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }); }
      const rawDir = payload && typeof payload.dir === 'string' ? payload.dir.trim() : '';
      const dir = rawDir ? path.resolve(rawDir) : '';
      if (!dir || !isDirectorySync(dir)) return sendJson(res, 400, { ok: false, error: 'invalid_dir' });
      return sendJson(res, 200, { ok: true, report: inspectDirReport(dir) });
    }
    if (req.method === 'POST' && url.pathname === '/admin/apps/add') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-add-denied', { scope });
        return sendJson(res, 403, { ok: false, error: 'admin_only', hint: 'Adding an app is a dashboard action.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { ok: false, error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }); }
      const rawDir = payload && typeof payload.dir === 'string' ? payload.dir.trim() : '';
      const dir = rawDir ? path.resolve(rawDir) : '';
      if (!dir || !isDirectorySync(dir)) return sendJson(res, 400, { ok: false, error: 'invalid_dir' });
      const name = payload && typeof payload.name === 'string' && payload.name.trim() ? payload.name.trim().slice(0, 80) : undefined;
      let overrideLayout;
      let selectedApp;
      if (payload.overrideLayout !== undefined) {
        overrideLayout = normalizeOverrideLayout(payload.overrideLayout);
        if (!overrideLayout) return sendJson(res, 400, { ok: false, error: 'invalid_override_layout' });
        if (payload.appId !== undefined) {
          selectedApp = discovery.scanCache?.apps.find(app => app.id === payload.appId && !app.missing && !app.accountOnly);
          if (!selectedApp) return sendJson(res, 400, { ok: false, error: 'unknown_app' });
        }
        const { catalogue, keyFile, endpointFile } = overrideLayout;
        const inScope = [catalogue, keyFile, endpointFile].every(file => exactConfigFile(dir, file));
        if (!inScope) return sendJson(res, 400, { ok: false, error: 'config_scope_unverified' });
        const preview = scanAppsCore(buildVaultView(), {
          roots: [dir], onlyScopedExtraEntries: true, proxyUrl: ctx.proxyBaseUrl, keyIdSecret,
          extraEntries: [{ id: 'scope-preview', name: 'Config scope', dir, provenance: 'owner', overrideLayout }],
        });
        const keys = preview.apps[0]?.configs.find(config => config.path === path.join(dir, keyFile))?.keys || [];
        if (!keys.some(key => key.overrideSupported === true && key.cloakEligibility?.ready === true)) {
          return sendJson(res, 400, { ok: false, error: 'config_scope_unverified' });
        }
      }
      const r = addOwnerApp(dataDir, { dir, name: selectedApp?.name || name, overrideLayout, appId: selectedApp?.id });
      if (!r.ok) {
        return sendJson(res, r.error === 'no_data_dir' ? 409 : r.error === 'cap_reached' ? 409 : 400, { ok: false, error: r.error });
      }
      if (selectedApp) deepScan.invalidate(r.app.id);
      logger.event('apps-add', { app: r.app.id });
      refreshScan();
      broadcastScanChanged();
      return sendJson(res, 200, { ok: true, app: { id: r.app.id, name: r.app.name, dir: r.app.dir } });
    }
    // reload: clean Cloak's leftover state for ONE wiped app. safe by construction:
    // references only, never values.
    if (req.method === 'POST' && url.pathname === '/admin/apps/reload') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-reload-denied', { scope });
        return sendJson(res, 403, { ok: false, error: 'admin_only', hint: 'Reloading an app is a dashboard action.' });
      }
      if (connectionState.cloakAllBusy) return sendJson(res, 429, { ok: false, error: 'cloak_all_in_progress' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { ok: false, error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }); }
      const appId = payload && payload.app;
      if (typeof appId !== 'string' || !/^[a-z0-9-]{1,64}$/.test(appId)) {
        return sendJson(res, 400, { ok: false, error: 'invalid_target' });
      }
      if (!dataDir) return sendJson(res, 409, { ok: false, error: 'no_data_dir' });
      connectionState.cloakAllBusy = true;
      try {
        syncSecrets();
        const scan = scanApps(buildVaultView(), { keyIdSecret, ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl });
        const liveRefs = new Set();
        for (const a of scan.apps || []) {
          for (const c of a.configs || []) for (const k of c.keys || []) if (k && k.reference) liveRefs.add(k.reference);
        }
        const forgotten = forgetApp(dataDir, appId);
        let prunedCredentials = 0;
        for (const ref of (forgotten && forgotten.references) || []) {
          if (liveRefs.has(ref)) continue;
          const rec = registry.getByReference(ref);
          if (rec?.bindingId) registry.revokeBinding(rec.id, rec.bindingId, ref);
          else if (rec && !rec.bindings?.length && !rec.pausedSlots?.length) { deleteCredentialRecord(rec.id); prunedCredentials++; }
        }
        if (forgotten) historyStore.append({ kind: 'event', event: { action: 'reload', subject: appId, verdict: 'success', reason: null } });
        logger.event('apps-reload', { app: appId, forgotten: !!forgotten, pruned: prunedCredentials });
        refreshScan();
        broadcastScanChanged();
        return sendJson(res, 200, { ok: true, forgotten: forgotten ? { id: appId } : null, prunedCredentials });
      } finally {
        connectionState.cloakAllBusy = false;
      }
    }
    // resolve-shortcut: a dropped .lnk/.exe names the app dir. name + bytes must match.
    if (req.method === 'POST' && url.pathname === '/admin/apps/resolve-shortcut') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-resolve-denied', { scope });
        return sendJson(res, 403, { ok: false, error: 'admin_only', hint: 'Resolving a shortcut is a dashboard action.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { ok: false, error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }); }
      const rawName = payload && typeof payload.name === 'string' ? payload.name : '';
      const base = path.basename(rawName);
      if (!base || base.length > 255) return sendJson(res, 400, { ok: false, error: 'invalid_name' });
      const lower = base.toLowerCase();
      const ext = path.extname(lower);
      let kind = 'unknown';
      let targetPath = null;
      let installDir = null;
      let exeName = null;
      if (ext === '.lnk') {
        if (!dataDir) return sendJson(res, 409, { ok: false, error: 'no_data_dir' });
        let bytes = null;
        try { bytes = Buffer.from(String(payload.base64 || ''), 'base64'); } catch { bytes = null; }
        if (!bytes || !bytes.length || bytes.length > 256 * 1024) return sendJson(res, 400, { ok: false, error: 'invalid_shortcut' });
        const tmpLnk = path.join(dataDir, 'resolve-' + process.pid + '-' + Date.now() + '-' + crypto.randomBytes(4).toString('hex') + '.lnk');
        let target = null;
        try {
          fs.writeFileSync(tmpLnk, bytes, { mode: 0o600 });
          target = resolveLnkTarget(tmpLnk);
        } catch { target = null; } finally {
          try { fs.unlinkSync(tmpLnk); } catch {  }
        }
        if (target === null) {
          logger.security('shortcut-resolve-failed', {});
          return sendJson(res, 500, { ok: false, error: 'shortcut_resolve_failed' });
        }
        if (target) {
          kind = 'lnk';
          targetPath = target;
          installDir = path.dirname(target);
          exeName = path.basename(target, path.extname(target));
        } else {
          kind = 'uwp';
        }
      } else if (ext === '.exe') {
        kind = 'exe';
        exeName = base.slice(0, -('.exe'.length));
      }
      const stem = base.slice(0, base.length - ext.length) || base;
      const configCandidates = shortcutConfigCandidates(exeName || stem, targetPath);
      const out = { ok: true, kind, configCandidates };
      if (targetPath) out.targetPath = targetPath;
      if (installDir) out.installDir = installDir;
      if (exeName) out.exeName = exeName;
      return sendJson(res, 200, out);
    }
    return NEXT;
  };
}

module.exports = { createDiscoveryInspect };
