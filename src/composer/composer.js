'use strict';

/**
 * Cloak Composer, the trusted capture surface.
 *
 * Security contract of this page:
 *  - Detection runs locally (same code as the tests, via /core.js).
 *  - The plaintext secret is held ONLY in page memory and the textarea until the user accepts
 *    Cloak; it is then sent exactly once to the local store API and immediately replaced in the
 *    composer text. It is never logged, never sent anywhere else.
 *  - Fail closed: if verification is unavailable, the message is not sent.
 *
 * Shell (build contract 2026-11-08, §2/§3/§9 + owner correction round 2026-11-08):
 * header tabs Home | Vault | Unassigned | History with count badges; hero pill as the single
 * service-state truth; ONE neumorphic Home chassis (composer + overview + warn strip joined
 * as a whole, inset seams between sections); dual-well composer as LIGHT inset wells (dark
 * high-contrast edge on the editable well; the OLED treatment survives only in Ocean Dark);
 * Vault with stat filters + drift notices + the ONE Rescan; Unassigned with search and
 * click-to-reveal key cells (15 s inline, NEVER copied, audit H3); History
 * in the recessed well; the Shield switch is the master start/stop control; two themes via
 * html[data-theme]. No focus mode.
 */

(() => {
  const $ = (id) => document.getElementById(id);
  const uiMotions = new WeakMap();
  function reducedMotion() {
    return !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }
  function playUiMotion(el, frames, duration = 180) {
    if (!el || typeof el.animate !== 'function' || reducedMotion()) return null;
    uiMotions.get(el)?.cancel();
    const motion = el.animate(frames, { duration, easing: 'cubic-bezier(.22, 1, .36, 1)' });
    uiMotions.set(el, motion);
    motion.finished.then(() => {
      if (uiMotions.get(el) !== motion) return;
      uiMotions.delete(el);
      motion.cancel();
    }).catch(() => {});
    return motion;
  }
  const statusEl = $('status');
  const storageNote = $('storage-note');

  // ONE connection indicator:
  // #navbar-check lives in the navbar, carries the honest line on load, then
  // prunes to the tick to save space. Spinner while connecting, tick when ok.
  const navbarCheck = $('navbar-check');
  const navbarCheckText = $('navbar-check-text');

  const { detectSecrets, isReference } = window.CloakCore || {};

  const state = {
    storedSecrets: [],   // { id, value, reference, provider }, page memory only
    scan: null,          // /admin/apps/scan response (apps + summary + proxyUrl)
    scanError: null,     // honest failure line when the scan itself fails
    creds: [],           // /admin/credentials list, usage join + the Unassigned group
    unassigned: [],      // creds with no scanned app (render source for the Unassigned tab)
    acSelected: new Set(), // App Connect: app ids picked for the composer-cloaked key
    magnetOpen: false, // step-3 magnet-pin popover (Tactile Conveyor + Magnet Pin, ROADMAP 2026-11-27)
    acOpenApp: null,      // App Connect: the one expanded app row
    acStatus: 'all',
    acTechnicalOpen: new Set(),
    acTierFilter: 'all',  // App Connect switchboard: endpoint tier chip filter
    acBank: 0,           // App Connect switchboard: current bank (__add__ tile + 8 apps)
    acReloadNote: null,  // deck footer: inline confirmation after a reload { id, text }
    acDeepJobs: new Map(),
    acDeepRequests: new Set(),
    acDiscoveryErrors: new Map(),
    openApps: new Set(), // expanded app ids (survives re-renders)
    openKebab: null,     // ⋯ menu open-state id (survives re-renders; see restoreKebab)
    conn: new Map(),     // credentialId -> latest connection-test result, page memory only
    connTesting: new Set(), // one active connection test per credential
    fixMsg: new Map(),   // keyId -> one-line Fix result (surfaced inline in the row)
    filter: null,        // vault table filter: null | 'raw' | 'cloaked' | 'stale' | 'drift'
    provIdShown: new Set(), // keyIds whose provider chip shows the URL-derived id (click toggle)
    lastRun: null,       // { skipped, reasons } from the last cloak-all / fix-all run (warn strip)
    shieldArmed: null,       // null = unknown (honest default); true/false from /admin/status
    shieldPaused: null,      // tray PAUSE: armed stays true, clipboard work stops
    shieldConnected: null,   // Shield LIVENESS from /admin/status, liveness wins the display
    revealMode: 'decoy',        // reveal protection mode from /admin/status
    revealSessionActive: false, // tray-confirm mode: the balloon was granted this session
    revealSessionAsked: false,  // the proactive once-per-open balloon was already fired
    lastSeenDecoyHit: null,     // last decoy-hit timestamp this page has toasted
    shieldBusy: null,        // 'starting' | 'stopping' | null (transition, never a state claim)
    shieldNeedsRetry: null,  // attention flag: the last toggle did not settle
    shieldLastWant: null,    // true = the last toggle wanted ON, false = wanted OFF
    serviceIntro: false,  // first Home visit of the day → the tick gets its glow (moved to the navbar pill)
    unassignedQuery: '', // Unassigned tab search text
  };

  // ---------------------------------------------------------------- helpers

  function setStatus(stateName, text, notice = text) {
    statusEl.dataset.state = stateName;
    statusEl.textContent = text;
    if (notice) toast(notice, stateName === 'error' ? 'err' : stateName === 'warn' ? 'warn' : 'ok');
  }

  const { authHeaders, api, loadToken, loadClientToken } = createComposerApi({
    state, rememberChanges: (results) => rememberChanges(results),
  });

  function escSelector(v) {
    return window.CSS && CSS.escape ? CSS.escape(String(v)) : String(v).replace(/[^a-zA-Z0-9_-]/g, '');
  }

  function mkBtn(label, className, fn, title) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = className;
    b.textContent = label;
    if (title) b.title = title;
    if (fn) b.addEventListener('click', fn);
    return b;
  }

  // ---- pure-logic (unit-tested; keep DOM-free) ----

  // The key tag shown in a key cell: the reference without its reference prefix.
  // The reveal paths re-mask to THIS tag (audit: dataset.keyTag was never set, so a
  // panel switch re-masked a revealed cell to the literal CLOAK_REF_… string).
  function keyTagOf(reference) {
    return typeof reference === 'string'
      ? reference.replace(/^(?:CLOAK_REF_|CREDLOOP-)/, '')
      : (reference || '');
  }

  // Compact navbar cycle: the index wraps in a full circle both ways,
  // so Docs → Home keeps moving forward instead of bouncing back.
  function cycleIndex(cur, dir, len) {
    return ((cur + dir) % len + len) % len;
  }

  function warnStripText(run) {
    // owner ask 2026-12-09: an auth-rejected reason is attributed in plain words so the
    // reader does not blame Cloak for a vendor refusal. the verdict string itself stays frozen.
    const attributed = (r) => (/^auth-rejected/.test(r) ? `${r}, refused by the vendor, not by CredLoop` : r);
    const reasons = run && Array.isArray(run.reasons) && run.reasons.length
      ? [...new Set(run.reasons)].map(attributed)
      : ['not routable'];
    const list = reasons.join(', ');
    const needsUrl = reasons.some((r) => r === 'not routable' || /url/i.test(String(r)));
    return needsUrl
      ? ` — skipped: ${list}. For these, add the vendor url next to the key, then run again.`
      : ` — skipped: ${list}. Clear the cause, then run again.`;
  }

  // Toast log ring buffer: newest last, one entry per notice,
  // and the log never grows past its cap.
  function pushToastEntry(log, entry, cap = 50) {
    log.push(entry);
    while (log.length > cap) log.shift();
    return log;
  }

  // Group only the preview. Each log row retains its own action.
  function toastRepeatCount(log) {
    const latest = log.at(-1);
    if (!latest) return 0;
    let count = 1;
    for (let i = log.length - 2; i >= 0; i--) {
      const e = log[i];
      if (e.text !== latest.text || e.level !== latest.level || e.actionLabel !== latest.actionLabel
          || latest.ts - e.ts > 30000 || e.ts > latest.ts) break;
      count++;
    }
    return count;
  }

  function toastClock(ts) {
    const d = new Date(ts);
    const p = (n) => String(n).padStart(2, '0');
    return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }

  // Model discovery toggle (owner's 403 screenshots): everything the panel renders
  // derives from the service metadata alone; unknown metadata disables the flip so the
  // panel never acts on a guessed state.
  function discoveryUi(allowDiscovery) {
    if (allowDiscovery === true) return { known: true, on: true, line: 'Discovery is ON for this key.', action: 'Turn discovery off' };
    if (allowDiscovery === false) return { known: true, on: false, line: 'Discovery is OFF for this key.', action: 'Turn discovery on' };
    return { known: false, on: null, line: 'Discovery state unknown — rescan to refresh it.', action: null };
  }

  function invalidateDiscoveryMetadata(credentials, credentialId) {
    return (credentials || []).map(credential => String(credential.id) === String(credentialId)
      ? { ...credential, allowDiscovery: undefined } : credential);
  }

  function versionUi(body) {
    const b = body || {};
    const running = b.running || {};
    const v = b.deployedVersion || running.version;
    // the fourth part is the REAL build number the service reports
    // (commit count). No build available -> the honest three-part label, never a fake '.0'.
    const build = (running && Number.isInteger(running.build)) ? running.build : null;
    const label = v ? (build ? `v${v}.${build}` : `v${v}`)
      : (running.commit ? `v·${String(running.commit).slice(0, 7)}` : null);
    return { label, showUpdate: !!b.updateAvailable };
  }

  function needsRehandshake(status, inFlight) {
    return !inFlight && (status === 401 || status === 403);
  }

  // Scan-time honesty: the panel shows the real scan time — the scan's
  // own generatedAt, never the render clock. Today → wall-clock; yesterday → yesterday;
  // older → "N days ago". No scan time → no suffix, never a fake "scanned at".
  function scannedSuffix(scan, now = new Date()) {
    const at = scan && scan.generatedAt ? new Date(scan.generatedAt) : null;
    if (!at || isNaN(at.getTime())) return '';
    const startOfDay = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
    const days = Math.round((startOfDay(now) - startOfDay(at)) / 86400000);
    const hm = at.toTimeString().slice(0, 5);
    if (days <= 0) return ` · scanned at ${at.toTimeString().slice(0, 8)}`;
    if (days === 1) return ` · scanned yesterday ${hm}`;
    if (days < 7) return ` · scanned ${days}d ago`;
    return ` · scanned ${at.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })}`;
  }

  function enterSubmitAction(event) {
    if (!event || event.key !== 'Enter' || event.isComposing) return 'none';
    return event.ctrlKey || !event.shiftKey ? 'cloak-and-send' : 'none';
  }
  const DRIFT_STATUSES = new Set(['mismatch-ref-url', 'mismatch-raw-proxy']);

  const STATUS_MAP = Object.freeze({
    'raw': 'raw',
    'raw copy': 'raw',
    'cloaked': 'cloaked',
    'stale ref': 'stale',
    ...Object.fromEntries([...DRIFT_STATUSES].map((s) => [s, 'drift'])),
  });

  function statusGroup(k) {
    return k.disconnected ? 'drift' : STATUS_MAP[k.status] || 'raw';
  }

  // plain words on screen (owner copy rule 2026-12-03): the vault tiles say Exposed /
  // Missing / Out of sync, so the vault row chips use the same three words.
  const GROUP_WORDS = Object.freeze({ raw: 'exposed', stale: 'missing', drift: 'out of sync', cloaked: 'cloaked' });

  // Endpoint capabilities can overlap; account and technical states require evidence.
  function acEndpointChips(a) {
    if (!a) return [];
    if (a.accountOnly === true) return [{ id: 'uncloak', label: 'Account only' }];
    const out = [];
    const caps = a.capabilities;
    if (caps ? caps.custom === true : a.tier === 'custom') out.push({ id: 'custom', label: 'Custom endpoint' });
    if (caps ? caps.builtin === true : (a.tier === 'builtin' || a.builtinProviders > 0)) {
      out.push({ id: 'builtin', label: 'Built-in endpoint' });
    }
    if (a.tier === 'uncloak') out.push({ id: 'technical', label: a.state === 'blocked' ? 'Blocked' : a.state === 'no-key' ? 'Empty key slot' : 'Unknown' });
    return out;
  }

  function fixUnavailableReason(k) {
    const reasons = {
      'ambiguous-endpoint': 'The app has more than one possible endpoint.',
      'unsupported-format': 'The app config format cannot be updated.',
      'missing-endpoint': 'The app endpoint could not be found.',
      'account-only': 'This app uses an account rather than an API key.',
      'unsupported-protocol': 'The app endpoint protocol is not supported.',
    };
    if (k.overrideReason) return 'Repair unavailable: ' + (reasons[k.overrideReason] || 'This endpoint cannot be overridden.');
    return k.endpointSource === 'catalogue' && k.overrideSupported !== true
      ? 'Repair unavailable: CredLoop found the provider URL in the catalogue but could not find a setting to change it for this key.' : '';
  }

  // total key working: N counts strictly 'cloaked' keys. A drift
  // ref 401s and a stale ref lost its vault record, so neither is working. Zero keys:
  // 'ready to cloak' when the config has a writable slot, '0/0' when it has no active
  // key or the app is gone.
  function acWorking(a) {
    if (a.missing) return '0/0';
    const keys = keysOf(a);
    if (!keys.length) return a.accountOnly || a.tier === 'uncloak' ? '0/0' : 'ready to cloak';
    return keys.filter(k => k.status === 'cloaked' && !k.disconnected).length + '/' + keys.length;
  }

  // The LED is the ratio meter: green only when every key works.
  function acLedTone(a) {
    if (a.missing) return 'setup';
    const keys = keysOf(a);
    if (!keys.length) return a.accountOnly || a.tier === 'uncloak' ? 'setup' : 'ready';
    return keys.every(k => k.status === 'cloaked' && !k.disconnected) ? 'cloaked' : 'raw';
  }

  // Coverage (docs/scan-reliability.md): the deck's 'not scanned' block. Names and
  // reasons only ({rel, reason} entries — no content, and no field names the public
  // JSON replacer strips), sample bounded, total always exact.
  function acExcludedText(app) {
    const list = Array.isArray(app && app.excluded) ? app.excluded : [];
    const total = (app && app.excludedTotal) || list.length;
    if (!total) return 'none';
    const lines = list.slice(0, 8).map(e => String(e.rel || '') + ' \u2014 ' + e.reason);
    if (total > list.length) lines.push('\u2026 and ' + (total - list.length) + ' more');
    return total + ' file' + (total === 1 ? '' : 's') + ' not scanned:\n' + lines.join('\n');
  }

  function overviewState(current, action, restore) {
    if (action === 'keys') return 'protection';
    if (action === 'apps') return 'discovery';
    if (action === 'diagnostics') return 'diagnostics';
    if (action === 'close') return current === 'diagnostics' ? (restore || 'protection') : current;
    if (current === 'diagnostics' || current === 'none') return action;
    if (current === 'both' || current === action) return action === 'protection' ? 'discovery' : 'protection';
    return 'both';
  }

  function discoveryStatus(app) {
    if (app.missing || app.wiped) return 'setup';
    if (acEndpointChips(app).some(c => c.id === 'uncloak')) return 'account';
    const r = acReadiness(app);
    return r?.label === 'Ready' ? 'ready' : r?.label === 'Partial' ? 'partial' : 'setup';
  }

  function acReadiness(app) {
    if (app?.needsApproval) return { label: 'Needs setup', ready: 0, total: 0 };
    const eligibility = app && app.cloakEligibility;
    if (!eligibility || !Number.isInteger(eligibility.ready) || !Number.isInteger(eligibility.total)) return null;
    const ready = Math.max(0, eligibility.ready);
    const total = Math.max(0, eligibility.total);
    const label = total === 0 ? 'No configured rows'
      : ready === total ? 'Ready'
      : ready > 0 ? 'Partial'
      : 'Not ready';
    return { label, ready, total };
  }

  function acTechnicalDetails(app) {
    const paths = app && !app.missing
      ? (app.configs || []).map(c => c.path || c.file || c.rel || '').filter(Boolean)
      : [];
    const files = paths.length ? paths.join('\n') : (app && app.missing ? 'not on disk' : 'none');
    return 'Config files:\n' + files;
  }

  function acLocateDefaults(app, files) {
    if (app?.id !== 'hermes') return {};
    return {
      kind: 'env-yaml',
      catalogue: files.includes('models_dev_cache.json') ? 'models_dev_cache.json' : '',
      keyFile: files.includes('.env') ? '.env' : '',
      endpointFile: files.includes('config.yaml') ? 'config.yaml' : '',
    };
  }

  // F05-4 (audit 2026-11-28, residual closed 2026-11-29): the conveyor drag's state rule, DOM-free
  // so the suite can prove the release paths without a browser. The bug it encodes: a drag that
  // ended off-window / on alt-tab / on a cancelled pointer left `down` true, and the next cursor
  // move kept scrolling the strip. Three ways out, and every one of them is idempotent.
  function cvDragReduce(state, event) {
    const s = state && typeof state === 'object' ? state : { down: false, startX: 0, startScroll: 0, moved: 0 };
    const type = String(event && event.type || '');
    if (type === 'start') {
      return { down: true, startX: Number(event.x) || 0, startScroll: Number(event.scroll) || 0, moved: 0 };
    }
    if (!s.down) return s;                    // a move or a release with no drag records nothing
    if (type === 'release') return { ...s, down: false };
    if (type === 'move') {
      if (Number(event.buttons) === 0) return { ...s, down: false };
      const dx = (Number(event.x) || 0) - s.startX;
      return { ...s, moved: Math.abs(dx), scroll: s.startScroll - dx * 1.2 };
    }
    return s;
  }

  function smartPages(cur, total) {
    if (total <= 4) return Array.from({ length: total }, (_, i) => i);
    if (cur <= 2) return [0, 1, 2, '...', total - 1];
    if (cur >= total - 3) return [0, '...', total - 3, total - 2, total - 1];
    return [0, '...', cur - 1, cur, cur + 1, '...', total - 1];
  }

  const RACK_ORDER = { raw: 0, ready: 1, cloaked: 2, setup: 3 };
  function keysOf(app) {
    return (app.configs || []).flatMap(c => c.keys || []).filter(k => !k.serviceDuplicate)
      .concat((app.serviceKeys || []).filter(k => !k.readOnly));
  }
  const isRealKey = (k) => !!k.mask && k.mask !== 'none';

  // The add-app tile (owner add-and-reload 2026-12-01): slot 0 of every bank, the same
  // tile chrome as an app keycap, and its only action is opening the add-app popup.
  // id '__add__' is the DOM's hook; it never counts, never steps, never picks.
  const ADD_TILE = Object.freeze({
    id: '__add__', add: true, name: 'add an app', icon: null, ghost: false,
    focusable: false, selectable: false, picked: false, tierReason: null,
    chips: [], working: '', led: 'led-setup',
  });
  function rackTier(a) {
    if (a.missing) return 'setup';
    const groups = new Set(keysOf(a).map(statusGroup));
    if (groups.has('raw')) return 'raw';
    if (groups.size) return [...groups].every(g => g === 'cloaked') ? 'cloaked' : 'setup';
    return a.state === 'actionable' ? 'ready' : 'setup';
  }

  // Drop resolver (owner add-and-reload seam): map a resolve-shortcut response to what
  // the directory input receives, configCandidates[0] first, then targetPath /
  // installDir. 'uwp' / 'unknown' resolve to nothing and leave the honest note. The
  // dropped file's bytes never reach the DOM: only these derived strings do.
  function acResolvedDir(res) {
    const NOTE = 'shortcut could not be resolved \u2014 paste the app directory';
    const r = res && typeof res === 'object' ? res : {};
    if (r.kind !== 'lnk' && r.kind !== 'exe') return { dir: '', note: NOTE };
    const dir = (Array.isArray(r.configCandidates) && r.configCandidates[0]) || r.targetPath || r.installDir || '';
    return dir ? { dir: String(dir), note: '' } : { dir: '', note: NOTE };
  }

  function acInspectRows(report) {
    const r = report && typeof report === 'object' ? report : {};
    const files = Array.isArray(r.files) ? r.files : [];
    return {
      found: !!r.found,
      rows: files.map((f) => ({
        rel: String((f && f.rel) || ''),
        format: String((f && f.format) || ''),
        size: Number(f && f.size) || 0,
        key: !!(f && f.slots && f.slots.key),
        url: !!(f && f.slots && f.slots.url),
        pair: f && f.pair && f.pair.provider
          ? { provider: String(f.pair.provider), baseUrl: String(f.pair.baseUrl || '') }
          : null,
        writable: !!f && f.write === 'candidate',
      })),
      confirmable: !!r.found && files.length > 0,
    };
  }

  function acRememberDeepScanJob(jobs, job) {
    if (!job || typeof job.appId !== 'string' || !Number.isSafeInteger(job.sequence)) return false;
    const previous = jobs.get(job.appId);
    if (previous && previous.sequence >= job.sequence) return false;
    jobs.set(job.appId, job);
    return true;
  }

  function credentialReadNotice(reason) {
    switch (reason) {
      case 'approval-required': return 'Credentials not read. Approve access in Deep Scan.';
      case 'integration-mismatch': return 'Credentials not read. No provider matched the service integrations.';
      case 'model-mismatch': return 'Credentials not read. The model list belongs to different provider IDs.';
      default: return 'Credentials not read.';
    }
  }

  function acDeepScanUi(job) {
    switch (job?.status) {
      case 'running': {
        const { totalFiles, completedFiles } = job;
        const measured = Number.isSafeInteger(totalFiles) && totalFiles > 0
          && Number.isSafeInteger(completedFiles) && completedFiles >= 0 && completedFiles <= totalFiles;
        return { text: measured ? `Deep Scan running. ${completedFiles} of ${totalFiles} files checked.` : 'Deep Scan running.', running: true };
      }
      case 'completed': {
        if (job.error) {
          const issue = acDeepScanUi({ status: 'failed', error: job.error, errorReason: job.errorReason });
          return { text: 'Config files scanned. ' + issue.text, running: false };
        }
        if (job.service) {
          const s = job.service;
          if (s.offline) return { text: s.activeKeys + ' saved active API keys · Offline scan · See technical details', running: false };
          const keys = s.credentials === 'verified'
            ? s.activeKeys + ' matched API keys · ' + (s.unroutedKeys || 0) + ' without a supported route' +
              (s.unmatchedKeys ? ' · ' + s.unmatchedKeys + ' unmatched' : '') + '. Read only.'
            : credentialReadNotice(s.credentialBlock);
          return { text: s.providers + ' live providers · ' + s.models + ' models · ' + s.endpoints + ' endpoint hosts · ' + keys, running: false };
        }
        const skipped = job.skippedFiles;
        return { text: skipped > 0 ? `Deep Scan complete. ${skipped} config ${skipped === 1 ? 'file' : 'files'} could not be read.` : 'Deep Scan complete.', running: false };
      }
      case 'cancelled': return { text: 'Deep Scan cancelled. Previous results are still available.', running: false };
      case 'failed': return { text: job.errorReason || ({
        'service-version': 'This service version is unverified. Only metadata was read.',
        'service-registration': 'Invalid service registration. Restart Desktop and rescan.',
        'service-owner': 'Cannot verify the local process. Open Desktop under your account and retry.',
        'service-permission': 'Service access denied. Check your account and restart Desktop.',
        'service-unavailable': 'Local service unavailable. Open Desktop and retry.',
        'service-api': 'The local service response was unsupported. Update CredLoop and rescan.',
        'service-limit': 'The service response exceeded the scan size limit.',
        'service-changed': 'The service changed during verification. Rescan apps.',
        'config-changed': 'Configuration changed. Rescan apps.',
        'scope-changed': 'Folder access changed. Rescan apps.',
      })[job.error] || (job.error === 'service-read-failed'
        ? 'Could not verify the local service. Check that OpenCode Desktop is running.'
        : job.error === 'scan-no-readable-config' ? 'Deep Scan could not read the selected config files.' : 'Deep Scan could not finish. Check the config folder and try again.'), running: false };
      default: return { text: '', running: false };
    }
  }

  function acDeepScanDetails(job) {
    const service = job?.service;
    if (!service) return '';
    const providers = Array.isArray(service.providerDetails) ? service.providerDetails : [];
    if (service.offline) return 'OpenCode · opencode.db · Saved active API keys: ' + service.activeKeys +
      '. Open OpenCode and run Deep Scan to manage them through its service.' +
      providers.map(p => '\n' + p.name).join('');
    const count = Number.isSafeInteger(service.providers) ? service.providers : providers.length;
    const lines = [
      ...(service.skippedRows ? [`Incompatible records skipped: ${service.skippedRows}.`] : []),
      `OpenCode service ${typeof service.version === 'string' ? service.version : 'version not reported'}`,
      `Live providers: ${count}. Catalogue provider count is shown separately.`,
      'Provider source is not reported, so built-in or custom origin is unverified.',
      service.credentials === 'verified'
        ? 'Credential metadata checked. Values hidden. OAuth status only.'
        : 'Metadata only. ' + credentialReadNotice(service.credentialBlock),
      'Read only. No OpenCode settings or sign-ins changed.',
      'No live model request was sent.',
    ];
    const authLabels = [
      ['key', 'API key'], ['oauth', 'OAuth'], ['external', 'External sign-in'],
    ];
    const modeLabels = { 'chat-completions': 'Chat Completions', responses: 'Responses API', messages: 'Messages API' };
    const sourceLabels = { model: 'model setting', provider: 'provider setting', package: 'provider package; config source not reported' };
    for (const provider of providers) {
      const name = provider.name && provider.name !== provider.id ? `${provider.name} (${provider.id})` : provider.id || 'Provider';
      const origin = ['built-in', 'custom'].includes(provider.origin) ? provider.origin : 'unverified';
      lines.push(`${name} · Origin: ${origin} · ${provider.activation || 'activation not reported'}`);
      lines.push(`  Integration: ${provider.integration || 'not reported'}`);
      if (provider.authShared) {
        lines.push(`  Shared authentication for integration ${provider.integration || 'not reported'}; counted once.`);
      } else if (provider.auth) {
        const states = [];
        for (const [kind, label] of authLabels) {
          const counts = provider.auth[kind] || {};
          for (const state of ['active', 'inactive']) {
            const amount = Number.isSafeInteger(counts[state]) && counts[state] > 0 ? counts[state] : 0;
            if (amount) states.push(`${label} ${state}` + (amount > 1 ? ` (${amount})` : ''));
          }
        }
        lines.push('  Authentication: ' + (states.join(', ') || 'no credential records'));
      } else {
        lines.push('  Authentication: not read');
      }
      for (const route of Array.isArray(provider.routes) ? provider.routes : []) {
        const protocol = route.protocol === 'openai' ? 'OpenAI' : route.protocol === 'anthropic' ? 'Anthropic' : 'protocol unknown';
        const mode = modeLabels[route.apiMode] || 'mode unknown';
        const source = sourceLabels[route.endpointSource] || 'source not reported';
        const support = route.support === 'supported' ? 'CredLoop protocol supported' : 'Unsupported';
        lines.push(`  ${support} · ${protocol} ${mode} · model ${route.model || 'not reported'} · endpoint ${route.endpoint || 'not reported'} · ${source}`);
      }
      if (provider.omittedRoutes > 0) lines.push(`  ${provider.omittedRoutes} more routes not shown.`);
    }
    return lines.join('\n');
  }

  function acLocateLayout(names, selection) {
    const { kind, catalogue, keyFile } = selection;
    if (!['env-yaml', 'inline-json', 'split-json'].includes(kind)) return null;
    const endpointFile = kind === 'inline-json' ? keyFile : selection.endpointFile;
    if (![catalogue, keyFile, endpointFile].every(name => names.includes(name)) || !/\.json$/i.test(catalogue)) return null;
    if ([keyFile, endpointFile].some(name => name.toLowerCase() === catalogue.toLowerCase())) return null;
    if (kind === 'env-yaml') {
      if (!/\.env$/i.test(keyFile) || !/\.ya?ml$/i.test(endpointFile)) return null;
    } else if (!/\.json$/i.test(keyFile) || !/\.json$/i.test(endpointFile)
      || (kind === 'split-json' && keyFile.toLowerCase() === endpointFile.toLowerCase())) return null;
    return { kind, catalogue, keyFile, endpointFile };
  }

  function switchboardModel(apps, opts) {
    const list = Array.isArray(apps) ? apps : [];
    const o = opts || {};
    const picked = o.picked instanceof Set ? o.picked : new Set();
    const tierFilter = o.tierFilter || 'all';
    const focusedId = o.focusedId || null;

    // Focus vs pick are DIFFERENT gates :
    // FOCUSABLE = the row's deck opens. EVERY row is focusable, including wiped/missing
    // ghosts, so the user can reach the deck footer's reload button. PICKABLE (kept
    // under the legacy `selectable` name the DOM speaks) is the strict union of the
    // selection rules (uncloak / missing / unpickable are never selectable), the wipe
    // gate (a row wiped outside Cloak is never tickable until its reload cleans the
    // leftover state), and design decision R5 in acLaneModel (only ACTIONABLE,
    // config-editable rows may be ticked), a blocked or detected keycap can open its
    // deck but can never claim a write will land.
    const focusable = () => true;
    const pickable = (a) => !a.missing && !a.wiped && a.tier !== 'uncloak' && a.pickable !== false
      && a.state === 'actionable' && a.configEditable !== false;

    const live = list.filter(a => !a.missing);
    const missing = list.filter(a => a.missing);
    const byStatus = live.concat(missing)
      .filter(a => !o.status || o.status === 'all' || discoveryStatus(a) === o.status);
    const keycaps = byStatus
      .filter(a => tierFilter === 'all' || acEndpointChips(a).some(c => c.id === tierFilter))
      .sort((x, y) => RACK_ORDER[rackTier(x, keysOf)] - RACK_ORDER[rackTier(y, keysOf)])
      .map((a) => ({
        id: a.id,
        name: a.name,
        icon: a.icon || null,
        ghost: !!a.missing,
        focusable: focusable(a),
        selectable: pickable(a),
        picked: picked.has(a.id),
        tierReason: a.tierReason || null,
        readiness: acReadiness(a),
        chips: acEndpointChips(a),
        working: acWorking(a),
        led: 'led-' + acLedTone(a),
      }));

    // (docs/owner-add-and-reload.md): slot 0 of EVERY bank is
    // the '__add__' tile ("add an app"); app tiles shift one slot right, 8 apps per
    // bank. The tile lives ONLY here: never in keycaps, so it is never counted ("13
    // apps on this machine" stays 13), never in the deck stepper, never pickable.
    const bankCount = Math.max(1, Math.ceil(keycaps.length / 8));
    const bankIndex = Math.min(Math.max(0, Math.floor(Number(o.bank)) || 0), bankCount - 1);
    const banks = {
      index: bankIndex,
      total: bankCount,
      pages: smartPages(bankIndex, bankCount),
      slots: [ADD_TILE].concat(keycaps.slice(bankIndex * 8, bankIndex * 8 + 8)),
    };

    const chips = [
      { id: 'all', label: 'All' },
      { id: 'custom', label: 'Custom endpoint' },
      { id: 'builtin', label: 'Built-in endpoint' },
      { id: 'uncloak', label: 'Account only' },
      { id: 'technical', label: 'Setup or unknown' },
    ].map(c => ({
      ...c,
      // chips are per-app capabilities, so the buckets overlap and
      // only All is a partition (the Hermes shape counts under custom AND built-in).
      count: c.id === 'all' ? byStatus.length : byStatus.filter(a => acEndpointChips(a).some(x => x.id === c.id)).length,
      active: tierFilter === c.id,
    }));

    const visibleId = o.autoFocus && !banks.slots.some(slot => slot.id === focusedId)
      ? banks.slots[1]?.id : focusedId;
    const app = visibleId ? list.find(a => a.id === visibleId) || null : null;
    let deck = null;
    if (app) {
      // Built-in endpoint providers come from the SCAN (the app's own catalogue, owner
      // label): '[N] built-in endpoints found', or 'none' when the app keeps
      // no countable catalogue. Never a guess, never key slots (Hermes' hand-edited
      // providers are custom entries, its models.dev cache is the built-in catalogue).
      const builtinCount = app.builtinProviders != null ? app.builtinProviders : null;
      const builtinShort = builtinCount != null ? '[' + builtinCount + ']' : 'none';
      deck = {
        id: app.id,
        name: app.name,
        icon: app.icon || null,
        tier: app.tier || null,
        builtinShort,
        // Owner add-and-reload: the pure boolean the DOM maps to the footer reload
        // button's visibility. Wipe rule (docs/owner-add-and-reload.md): app.missing
        // (rule a) OR the scan's explicit wiped flag (rule b). The seam contract gives
        // missing rows wiped:true too, so on contract rows this is exactly !!app.wiped.
        wiped: !!(app.wiped || app.missing),
        rows: [
          ['built-in', builtinCount != null ? builtinShort + ' built-in endpoints found' : 'none'],
          // 'total key working' replaces the old key count, and the
          // single-string 'endpoint' row is superseded by the endpoint chips.
          ['total key working', acWorking(app)],
        ],
        technicalDetails: acTechnicalDetails(app),
        readiness: acReadiness(app),
        exposed: keysOf(app).filter(k => isRealKey(k) && statusGroup(k) === 'raw').length,
        chips: acEndpointChips(app),
        working: acWorking(app),
        ledTone: acLedTone(app),
      };
    }
    return { keycaps, chips, deck, banks };
  }

  // Rebuild survival (owner bug 2026-12-02, C1): a UI-open identity (⋯ menu) is worth
  // restoring after a deck rebuild only when the rebuilt data still contains its row.
  function survivesRebuild(id, presentIds) {
    return id != null && Array.isArray(presentIds) && presentIds.includes(id) ? id : null;
  }

  // The ledger keeps missing apps for recovery. A live app can have zero readable keys.
  function sameScanContent(a, b) {
    if (!a || !b) return a === b;
    const content = ({ generatedAt, ...rest }) => JSON.stringify(rest);
    return content(a) === content(b);
  }

  function currentAppScan(scan) {
    if (!Array.isArray(scan?.apps)) return scan;
    const apps = scan.apps.filter(app => !app.missing);
    return apps.length === scan.apps.length ? scan : { ...scan, apps };
  }

  // ---- last-scan cache: a reload must not flash zeros for a second.
  // The last good scan paints instantly (marked as the LAST scan), then the fresh scan
  // replaces it when loadMatrix lands. DOM-free: the store is injected (localStorage in
  // the page, a Map double in tests). Versioned: a schema change refuses to render.
  const SCAN_CACHE_KEY = 'cloak-last-scan-v2';
  function loadScanCache(store) {
    try {
      const raw = store.getItem(SCAN_CACHE_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (!parsed || parsed.v !== 1 || !parsed.scan) return null;
      const s = parsed.scan;
      if (!Array.isArray(s.apps) || !s.summary || typeof s.summary !== 'object') return null;
      return { scan: s, creds: Array.isArray(parsed.creds) ? parsed.creds : [], at: parsed.at || null };
    } catch { return null; }
  }
  function saveScanCache(store, scan, creds) {
    try {
      store.setItem(SCAN_CACHE_KEY, JSON.stringify({
        v: 1,
        at: new Date().toISOString(),
        scan: {
          apps: scan.apps, summary: scan.summary, generatedAt: scan.generatedAt,
          proxyUrl: scan.proxyUrl, iconsPending: scan.iconsPending,
        },
        creds: creds || [],
      }));
    } catch { /* quota or privacy mode: the flash save is best effort, never fatal */ }
  }

  // Scan-reload scheduler: the SSE scan-changed feed fired ~4x/12s and every
  // reload stormed the single-threaded service (scan 1.1-1.7s + credentials 1.4-2.7s each), so
  // every tab click queued behind it. Throttle with leading + trailing run and EXACTLY one
  // in-flight plus one queued trailing — never stacked. run(bypass): bypass=true is the manual
  // Rescan path (full refresh); bypass=false is the SSE path (scan only).
  function planStableList(current, desired) {
    const previous = new Map(current.map(item => [item.id, item]));
    const nextIds = new Set(desired.map(item => item.id));
    const items = desired.map(item => {
      const old = previous.get(item.id);
      if (old && old.signature === item.signature) return { ...item, node: old.node, replace: false };
      return { ...item, replace: true };
    });
    return { items, removed: current.filter(item => !nextIds.has(item.id)) };
  }

  function createScanViewRefresh({ renderMatrix, renderAppConnect, activeTab }) {
    let homeDirty = false;
    let matrixDirty = false;

    function flush(tab) {
      if (tab === 'home' && homeDirty) {
        renderAppConnect();
        homeDirty = false;
      } else if ((tab === 'vault' || tab === 'unassigned') && matrixDirty) {
        renderMatrix();
        matrixDirty = false;
        return true;
      }
      return false;
    }

    return {
      markDirty() {
        homeDirty = true;
        matrixDirty = true;
        return flush(activeTab());
      },
      flush,
    };
  }

  function makeReloadScheduler({ minIntervalMs = 10000, run, now, setTimer, clearTimer }) {
    const clock = now || (() => Date.now());
    const setT = setTimer || ((fn, ms) => setTimeout(fn, ms));
    const clearT = clearTimer || ((id) => clearTimeout(id));
    let lastStart = -Infinity;
    let timerId = null;
    let inFlight = false;
    let queued = false;        // a run is wanted the moment the in-flight one ends
    let queuedUrgent = false;  // the queued run carries the BYPASS (force + creds) if one asked
    const waiters = [];        // callers awaiting completion (the Rescan toast reads the count)

    function settle() {
      for (const r of waiters.splice(0, waiters.length)) r();
    }

    function startRun(bypass) {
      if (inFlight) {
        queued = true;
        queuedUrgent = queuedUrgent || bypass; // debug #2: the bypass survives the queue
        return new Promise((res) => waiters.push(res));
      }
      inFlight = true;
      lastStart = clock();
      return Promise.resolve()
        .then(() => run(bypass))
        .catch(() => {})
        .then(() => {
          inFlight = false;
          if (queued) {
            queued = false;
            const urgent = queuedUrgent;
            queuedUrgent = false;
            if (timerId !== null) { clearT(timerId); timerId = null; }
            return startRun(urgent).then(settle); // runs AT ONCE after the in-flight one
          }
          settle();
        });
    }
    function scheduleTrailing() {
      if (timerId !== null || queued) return; // one trailing timer only — the storm never stacks
      const wait = Math.max(0, lastStart + minIntervalMs - clock());
      const id = setT(() => {
        if (timerId !== id) return;
        timerId = null;
        if (inFlight) { queued = true; return; }
        startRun(false);
      }, wait);
      timerId = id;
    }
    function request() {
      if (!inFlight && clock() - lastStart >= minIntervalMs) return startRun(false);
      scheduleTrailing();
      return null;
    }
    function requestFreshView() {
      if (timerId !== null) { clearT(timerId); timerId = null; }
      return startRun(false);
    }
    function requestNow() {
      if (timerId !== null) { clearT(timerId); timerId = null; }
      return startRun(true);
    }
    return { request, requestNow, requestFreshView };
  }

  // (R1-C): /admin/history already carries the alarm verdict; the page used
  // to drop it. one plain-words notice per distinct break, silent while healthy. copy rule
  // 2026-12-03: plain human words on screen, no jargon.
  function historyIntegrityNotice(v, lastKey) {
    if (!v || v.ok !== false) return { key: 'ok', text: null };
    const at = v.brokenAt ? `${v.brokenAt.index || 0}:${v.brokenAt.id || ''}` : '';
    const key = `${v.reason || 'unknown'}|${v.missingGeneration || ''}|${at}`;
    if (key === lastKey) return { key, text: null };
    let text;
    if (v.reason === 'truncation') text = 'The security history looks shorter than it should be. Some records may be missing.';
    else if (v.reason === 'link-broken' || v.reason === 'head-mismatch') text = 'The security history did not check out. It may have been changed.';
    else text = 'The security history could not be checked right now.';
    return { key, text };
  }

  // a refused pill used to say "could not be sent" for every reason, so
  // the one line that names the real cause (repo unreadable, install failed) never showed.
  function updateRefusalText(status, body) {
    const hint = body && typeof body === 'object' && typeof body.hint === 'string' ? body.hint.trim() : '';
    const error = body && typeof body === 'object' ? body.error : '';
    if (error === 'shield_not_connected') return 'CredLoop Shield is not connected. Open its tray menu and choose CredLoop update.';
    if (hint) return hint;
    if (error === 'update_in_progress') return 'An update is already running.';
    if (error === 'update_failed') return 'The update failed. The previous build is still running.';
    return 'The update request could not be sent. Try again.';
  }

  function updateFailureText(error) {
    if (error?.message === 'install-cancelled') return 'Update cancelled. Click Update when you’re ready to allow the Windows prompt.';
    if (error?.message === 'install-failed') return 'CredLoop could not install the update. Check the Shield notification for details.';
    if (error?.message === 'install-unanswered') return 'Shield did not confirm the request. Check that CredLoop Shield is running, then try again.';
    if (error && error.message === 'install-timeout') {
      return 'The update has not been confirmed after 3 minutes. Check the Windows permission prompt and the CredLoop Shield tray before trying again.';
    }
    return 'The update could not be started. Check that CredLoop Shield is running, then try again.';
  }

  function resolveHistoryTarget(activity, apps, credentials) {
    const candidates = [];
    for (const app of apps || []) for (const key of keysOf(app)) {
      if (activity.appId && activity.appId !== app.id) continue;
      if (activity.bindingId && activity.bindingId !== key.bindingId) continue;
      if (activity.credentialId && activity.credentialId !== key.credentialId) continue;
      if (!activity.bindingId && !activity.credentialId && (!activity.keyId || activity.keyId !== key.keyId)) continue;
      candidates.push({ tab: 'vault', keyId: key.keyId, appId: app.id });
    }
    if (candidates.length === 1) return candidates[0];
    if (activity.keyId && candidates.length > 1) {
      const exact = candidates.filter(c => c.keyId === activity.keyId);
      if (exact.length === 1) return exact[0];
    }
    if (candidates.length || activity.bindingId) return null;
    if (activity.credentialId && credentials?.some(c => c.id === activity.credentialId && !c.hasDisconnectedBinding)
        && !apps?.some(app => keysOf(app).some(k => k.credentialId === activity.credentialId))) {
      return { tab: 'unassigned', credentialId: activity.credentialId };
    }
    if (!activity.keyId && !activity.credentialId && activity.appId && (apps || []).some(app => app.id === activity.appId)) return { tab: 'home', appId: activity.appId };
    return null;
  }

  // ---- end pure-logic (unit-tested) ----

  const { initializeTheme } = createComposerTheme({
    $, syncNavIndicator: (snap) => syncNavIndicator(snap),
  });

  // ---------------------------------------------------------------- hero pill

  function navbarCheckFirstVisitOfDay() {
    const key = 'cloak-navbar-check-day';
    const today = new Date().toDateString();
    try {
      if (localStorage.getItem(key) === today) return false;
      localStorage.setItem(key, today);
      return true;
    } catch {
      return true; // storage blocked: the intro is the safe default
    }
  }

  function applyServiceBanner(stateName, text) {
    const b = $('service-banner');
    if (!b) return;
    let copy = '';
    if (stateName === 'error') {
      copy = text === 'no capability'
        ? 'This page has no capability for this boot — open CredLoop with the "CredLoop" desktop shortcut. Secret storage is unavailable.'
        : 'CredLoop service is unreachable — composer actions are paused until it returns.';
    } else if (stateName === 'checking') {
      copy = 'Connecting to the CredLoop service…';
    } else if (stateName === 'restarting') {
      copy = 'Restarting the CredLoop service…';
    }
    const blocked = stateName === 'error' || stateName === 'checking' || stateName === 'restarting';
    b.classList.toggle('hidden', !copy);
    if (copy) b.textContent = copy;
    const serviceGated = ['btn-cloak-all', 'btn-fix-all', 'btn-fix-all-vault'];
    if (blocked) {
      for (const id of serviceGated) {
        const btn = $(id);
        if (!btn) continue;
        if (btn.dataset.bannerWasDisabled === undefined) {
          btn.dataset.bannerWasDisabled = btn.disabled ? '1' : '0';
        }
        btn.disabled = true;
      }
    } else if (stateName === 'ok') {
      for (const id of serviceGated) {
        const btn = $(id);
        if (!btn) continue;
        if (btn.dataset.bannerWasDisabled === '0') btn.disabled = false;
        delete btn.dataset.bannerWasDisabled;
      }
      updateActionButtons(); // restore the count-based disabled states
    }
  }

  let pruneTimer = null;
  function setService(stateName, text) {
    navbarCheck.dataset.state = stateName;
    navbarCheckText.textContent = text;
    // the full status stays available to assistive tech after the words prune
    navbarCheck.setAttribute('aria-label', text);
    applyServiceBanner(stateName, text);
    if (stateName === 'ok') {
      // first load of a session shows the honest line, then it prunes to the tick
      navbarCheck.classList.remove('pruned');
      if (state.serviceIntro) {
        navbarCheck.classList.add('just-connected');
        state.serviceIntro = false;
      }
      if (pruneTimer) clearTimeout(pruneTimer);
      pruneTimer = setTimeout(() => {
        navbarCheck.classList.add('pruned');
        pruneTimer = null;
      }, 1400);
    } else {
      // a state change (checking/error/restart) restores the full honest line
      if (pruneTimer) { clearTimeout(pruneTimer); pruneTimer = null; }
      navbarCheck.classList.remove('pruned');
      navbarCheck.classList.remove('just-connected');
    }
  }

  // ---------------------------------------------------------------------- service pill (sole indicator)

  // Decoy alarm toast (owner design 2026-11-13): the service fires silent decoy-hit alarms;
  // the page toasts once per hit timestamp on whichever poll sees it first.
  function noteDecoyHit(ts, seed = false) {
    if (!ts || ts === state.lastSeenDecoyHit) return;
    state.lastSeenDecoyHit = ts;
    // The first status read of a page lifetime SEEDS silently: the
    // service reports its current lastDecoyHitAt on every boot, and a reload used to
    // re-toast an hours-old hit. A hit is announced only when it lands while the page
    // is open; page-closed alerts stay with History and the Shield balloons.
    if (seed) return;
    toast('HONEYPOT TRIPPED — a fake token was just used. Something tried your honeypots; check History for what and when.', 'warn');
  }

  function welcomeUser(body) {
    if (state.welcomed) return;
    state.welcomed = true;
    if (body.storageMode === 'weak-fallback') {
      toast('Welcome to CredLoop. Windows protection is unavailable. Review Vault storage before adding keys.', 'warn');
    } else {
      toast(body.shieldCapture && state.acCapture
        ? 'Welcome to CredLoop. Your Shield key is ready in Cloak Keys.'
        : 'Welcome to CredLoop. Your dashboard is ready.', 'ok');
    }
  }

  async function fetchStatus() {
    const request = nextShieldRequest();
    const { ok, status, body } = await api('/admin/status', { headers: authHeaders() });
    if (!ok) {
      const err = new Error('status-failed');
      err.status = status;
      throw err;
    }
    setService('ok', 'CredLoop service connected');
    receiveShieldCopy(body.shieldCapture, undefined, request);
    welcomeUser(body);
    if (typeof body.shieldConnected === 'boolean') state.shieldConnected = body.shieldConnected;
    if (typeof body.shieldArmed === 'boolean') state.shieldArmed = body.shieldArmed;
    if (typeof body.shieldPaused === 'boolean') state.shieldPaused = body.shieldPaused;
    // Reveal protection (owner design 2026-11-13): mode + session state ride /admin/status.
    state.revealMode = body.revealMode || 'decoy';
    state.revealSessionActive = body.revealSessionActive === true;
    noteDecoyHit(body.lastDecoyHit, state.lastSeenDecoyHit === null);
    // Tray-confirm mode asks ONCE per session, proactively at app open (owner rule: the
    // balloon appears when the app opens, not on every reveal). Decoy mode: no balloon.
    if (state.revealMode === 'tray' && !state.revealSessionActive && state.shieldConnected === true && !state.revealSessionAsked) {
      state.revealSessionAsked = true;
      try { await api('/admin/reveal/session/start', { method: 'POST', headers: authHeaders() }); } catch { /* honest denial at reveal time */ }
    }
    renderShield();
    if (body.storageMode === 'weak-fallback') {
      storageNote.classList.remove('hidden');
      storageNote.textContent = 'Vault storage: portable. Windows key protection (DPAPI, machine bound) is unavailable on this machine, so the master key is a plain file beside the encrypted data — secrets are encrypted at rest, but a copy of the vault folder decrypts on another machine.';
    }
    loadMatrix();
    connectScanEvents(); // §9 wake-on-change: re-render when the scanner wakes
  }

  async function checkService() {
    setService('checking', 'CredLoop service is connecting…');
    await loadClientToken();
    if (state.apiToken) {
      loadVersion(); // security-v2: the version pill needs the page token, re-run after the handshake
      connectScanEvents(); // self-heal the wake lane after a re-handshake (idempotent)
      try { await fetchStatus(); return; } catch (e) {
        if (e.status !== 401 && e.status !== 403) {
          setService('error', 'CredLoop service unreachable');
          setStatus('error', 'CredLoop service unreachable — secret storage and verified sending are unavailable. The page will retry with its existing token.');
          return;
        }
      }
    }
    sessionStorage.removeItem('cloak-page-token');
    state.apiToken = null;
    await loadClientToken();
    if (!state.apiToken) {
      setService('error', 'service unreachable');
      setStatus('error', 'CredLoop service unreachable — the page-token handshake failed. Secret storage is unavailable.');
      return;
    }
    loadVersion(); // security-v2: the re-handshake path must refresh the pill too
    try {
      await fetchStatus();
    } catch {
      setService('error', 'CredLoop service unreachable');
      setStatus('error', 'CredLoop service unreachable — secret storage and verified sending are unavailable.');
    }
  }

  const { acGlyphEl, acLaneModel, acIconSrc, renderAcMagnet, renderAcConveyor, bindConveyor } = createComposerConveyor({
    $, state, cvDragReduce, renderAppConnect: (...args) => renderAppConnect(...args),
  });
  const {
    receiveShieldCopy, acFacts, renderAcReceipt,
    focusKeyInput, isInstallPending, updateInstallButton, askConfirm, bindCloakOnly, bindConfirmation, bindInputs,
  } = createComposerKeySetup({
    $, state, detectSecrets, isReference, authHeaders, api, setStatus, keysOf, acLaneModel,
    renderAppConnect: (...args) => renderAppConnect(...args), loadMatrix, loadCreds, renderMatrix: () => renderMatrix(),
    toast: (...args) => toast(...args), openHistoryReceipt: (id) => openHistoryReceipt(id),
  });
  bindConveyor();

  const { acOpenAddPopup } = createComposerAddApp({
    state, authHeaders, api, mkBtn, acLocateDefaults, acResolvedDir, acInspectRows, acLocateLayout,
    renderAppConnect: (...args) => renderAppConnect(...args), loadMatrix, toast: (...args) => toast(...args),
  });

  const { trackDeepScan, acLoadDeepJobs, discoveryDetails, refreshDeepScan, acDiscoveryActions } = createComposerDiscovery({
    $, state, authHeaders, api, mkBtn, acRememberDeepScanJob, acDeepScanUi, acDeepScanDetails,
    acOpenAddPopup, updateDiscoveryBadge: (...args) => updateDiscoveryBadge(...args), askConfirm,
    toast: (...args) => toast(...args), openHistoryReceipt: (id) => openHistoryReceipt(id),
  });

  const { renderAppConnect, updateDiscoveryBadge, ignoredKeys } = createComposerSwitchboard({
    $, state, mkBtn, setStatus, scannedSuffix, acEndpointChips, discoveryStatus, acReadiness, isRealKey, switchboardModel,
    acFacts, acGlyphEl, acLaneModel, acIconSrc, renderAcMagnet, renderAcConveyor, renderAcReceipt,
    focusKeyInput, isInstallPending, updateInstallButton,
    coverageFacts: (keys) => coverageFacts(keys), setFilter: (group) => setFilter(group), loadMatrix,
    toast: (...args) => toast(...args), showTab: (name) => showTab(name),
    acOpenAddPopup, discoveryDetails, acDiscoveryActions, askConfirm,
    setOverview: (action) => setOverview(action), showComposerPane: (pane) => showComposerPane(pane),
    acReloadApp: (id) => acReloadApp(id), acDisconnect: (...args) => acDisconnect(...args), acForget: (app) => acForget(app),
  });
  bindCloakOnly();
  bindConfirmation();

  const { setOverview, showComposerPane } = createComposerHome({
    $, state, overviewState, acLoadDeepJobs, renderAppConnect, requestScan: () => scanReload.request(),
  });

  const { acReloadApp, acDisconnect, acForget, offerRollback, rememberChanges } = createComposerConnections({
    $, state, api, authHeaders, setStatus, loadMatrix, renderAppConnect, mkBtn, askConfirm, toast: (...args) => toast(...args),
  });

  bindInputs();

  const { clearInlineReveal, clearInlineRevealTimers, resetInlineReveals, revealInline } = createComposerVaultReveal({
    state, authHeaders, api, loadClientToken, escSelector, toast: (...args) => toast(...args),
  });

  const {
    discardActionPanel, beginActionEditor, submitActionEditor, reconcileActionRows, extraRow, closeActionPanel,
  } = createComposerVaultEditors({
    state, statusGroup, fixUnavailableReason, acFacts, unassignedCreds: () => unassignedCreds(), clearInlineReveal,
    unassignedMatches: (cred, query) => unassignedMatches(cred, query), toast: (...args) => toast(...args),
  });

  const {
    appNameOf, countByGroup, unassignedCreds, keyAction, actionTargets, cloakableCount, updateActionButtons, updateWarnStrip, bindWarnStrip,
  } = createComposerVaultSummary({
    $, state, warnStripText, statusGroup, keysOf, isRealKey, acFacts, setOverview,
    isIgnored: (...args) => isIgnored(...args), openHistoryReceipt: (id) => openHistoryReceipt(id),
  });
  bindWarnStrip();

  const {
    msFromSteps, showModelCall, connectionHealth, renderConn, runConnectionTest, startRefresh, deleteCredential,
    startPair, startDiscovery, clearDeleteArming,
  } = createComposerVaultCredentials({
    state, authHeaders, api, keysOf, mkBtn, discoveryUi, invalidateDiscoveryMetadata, offerRollback,
    beginActionEditor, submitActionEditor, extraRow, closeActionPanel, clearInlineReveal,
    loadCreds: (...args) => loadCreds(...args), loadMatrix: (...args) => loadMatrix(...args),
    toast: (...args) => toast(...args), showNeedsAdminHint, openHistoryReceipt: (id) => openHistoryReceipt(id),
  });

  const { coverageFacts, loadRequests, keyRow, appRow, unassignedRow, infoRow } = createComposerVaultRows({
    $, state, uiMotions, reducedMotion, authHeaders, api, escSelector, mkBtn, keyTagOf, DRIFT_STATUSES, STATUS_MAP, statusGroup,
    GROUP_WORDS, isRealKey, acGlyphEl, acFacts, askConfirm, ignoredKeys, acDisconnect, appNameOf, keyAction,
    connectionHealth, renderConn, runConnectionTest, resetInlineReveals, revealInline, startRefresh, deleteCredential,
    startPair, startDiscovery, removeFromApp: (...args) => removeFromApp(...args), confirmedKey: (key) => confirmedKey(key),
    ignoreId: (...args) => ignoreId(...args), isIgnored: (...args) => isIgnored(...args), renderMatrix: () => renderMatrix(),
    syncFilteredRow: (...args) => syncFilteredRow(...args), runCloakAll: (...args) => runCloakAll(...args),
    fixClick: (...args) => fixClick(...args), startFixEditor: (...args) => startFixEditor(...args),
    toast: (...args) => toast(...args), openHistoryReceipt: (id) => openHistoryReceipt(id),
  });

  const {
    confirmedKey, ignoreId, isIgnored, removeFromApp, renderMatrix, setFilter, syncFilteredRow, restoreKebab,
    bindVaultFilters, bindVaultUsage, bindVaultMenuDismiss,
  } = createComposerVaultTable({
    $, state, authHeaders, api, escSelector, survivesRebuild, acFacts, askConfirm, ignoredKeys, discardActionPanel,
    reconcileActionRows, unassignedCreds, updateActionButtons, clearInlineRevealTimers, keyRow, appRow, infoRow,
    renderUnassigned: () => renderUnassigned(), loadMatrix: (...args) => loadMatrix(...args),
    clearDeleteArming, toast: (...args) => toast(...args), statusGroup, isRealKey, showTab: (name) => showTab(name),
    playUiMotion, reducedMotion, loadRequests,
  });

  const { unassignedMatches, renderUnassigned } = createComposerUnassigned({
    $, reducedMotion, state, syncFilteredRow, restoreKebab, reconcileActionRows, clearInlineRevealTimers, unassignedRow,
  });

  bindVaultFilters();

  // ---- data ------------------------------------------------------------------------------

  function loadCreds() { return scanController.loadCreds(); }
  function loadMatrix(options) { return scanController.loadMatrix(options); }
  const scanController = createComposerScan({
    $, state, api, authHeaders, createScanViewRefresh, makeReloadScheduler,
    renderMatrix, renderAppConnect, updateActionButtons, currentAppScan, trackDeepScan,
    saveScanCache, scannedSuffix, sameScanContent, toast: (...args) => toast(...args),
  });
  const { scanReload, markScanViewsDirty, flushScanViews } = scanController;
  bindVaultUsage();

  const { runCloakAll, fixClick, startFixEditor, bindRepairAll } = createComposerVaultActions({
    $, state, api, authHeaders, fixUnavailableReason, currentAppScan,
    loadMatrix, loadCreds, markScanViewsDirty, acFacts, renderMatrix, renderAppConnect, askConfirm,
    beginActionEditor, submitActionEditor, extraRow, clearInlineReveal, closeActionPanel, actionTargets, cloakableCount,
    updateActionButtons, updateWarnStrip, msFromSteps, renderConn,
    toast: (...args) => toast(...args), showNeedsAdminHint, toastHistoryAction: (...args) => toastHistoryAction(...args),
  });

  bindRepairAll();

  bindVaultMenuDismiss();

  const { nextShieldRequest, renderShield, refreshShieldState } = createComposerShield({
    $, state, api, authHeaders, needsRehandshake, loadClientToken,
    receiveShieldCopy, noteDecoyHit, toast: (...args) => toast(...args), showNeedsAdminHint,
  });

  bindComposerDiagnostics({
    $, document, api, authHeaders, mkBtn, toast: (...args) => toast(...args),
    showNeedsAdminHint, setOverview, setService, setStatus, state, checkService, navbarCheck,
  });

  const { toast } = createComposerNotifications({
    $, document, pushToastEntry, toastClock, toastRepeatCount,
  });

  function showNeedsAdminHint(action, level = 'warn') {
    const msg = `Open CredLoop as administrator to ${action}.`;
    toast(msg, level);
    return msg;
  }

  // ---------------------------------------------------------------- tabs + history feed

  const {
    setHistoryVisible, historyCounts, openHistoryReceipt, toastHistoryAction, loadHistory, bindHistoryFilters,
  } = createComposerHistory({
    $, document, state, mkBtn, reducedMotion, credentialReadNotice, planStableList, playUiMotion,
    showTab: (name) => showTab(name), openHistoryTarget, api, authHeaders, historyIntegrityNotice, toast,
  });

  const { showTab, syncNavIndicator } = createComposerNavigation({
    $, state, cycleIndex, playUiMotion, resetInlineReveals,
    loadRequests, flushScanViews, setHistoryVisible, historyCounts, loadHistory, countByGroup, unassignedCreds,
  });

  async function openHistoryTarget(activity) {
    await loadMatrix();
    const target = resolveHistoryTarget(activity, state.scan?.apps || [], state.creds);
    if (!target) { toast('Could not identify a unique current app or key. The receipt is still available.', 'warn'); return; }
    const scrollTop = $('hist-feed').scrollTop;
    if (target.tab === 'vault') { state.filter = null; state.openApps.add(target.appId); renderMatrix(); }
    if (target.tab === 'unassigned') { state.unassignedQuery = ''; state.focusCredential = target.credentialId; renderMatrix(); }
    if (target.tab === 'home') { state.focusDiscovery = target.appId; state.acOpenApp = target.appId; state.acStatus = 'all'; state.acTierFilter = 'all'; }
    showTab(target.tab);
    if (target.tab === 'home') {
      [...$('tab-home').querySelectorAll('button')].find(button => button.textContent.trim() === 'Discover Apps')?.click();
      renderAppConnect();
    }
    $('hist-return')?.remove();
    const back = mkBtn('← Back to History receipt', 'secondary small hist-return', () => {
      back.remove(); showTab('history'); $('hist-feed').scrollTop = scrollTop;
    });
    back.id = 'hist-return';
    const pane = $(`tab-${target.tab}`);
    pane.prepend(back);
    const row = [...pane.querySelectorAll('[data-key-id], [data-cred], [data-app]')].find(node => target.keyId ? node.dataset.app === target.appId && node.dataset.keyId === target.keyId : target.credentialId ? node.dataset.cred === target.credentialId : node.dataset.app === target.appId);
    if (row) { row.scrollIntoView({ block: 'nearest' }); row.tabIndex = -1; row.focus({ preventScroll: true }); }
  }

  bindHistoryFilters();

  // The one universal rule, made unmissable: every app points at the local proxy.
  $('baseurl-text').textContent = `${location.origin}/proxy/v1`;
  $('btn-copy-baseurl').addEventListener('click', () => {
    navigator.clipboard.writeText(`${location.origin}/proxy/v1`).then(
      () => toast('Base URL copied — use it as the base URL in any app, with the reference as the key.', 'ok'),
      () => toast('Could not copy — the base URL is: ' + location.origin + '/proxy/v1', 'warn'),
    );
  });

  // ---------------------------------------------------------------- init

  const { loadVersion } = createComposerUpdates({
    document, state, api, authHeaders, loadClientToken, refreshShieldState,
    toast, versionUi, updateRefusalText, updateFailureText,
  });

  const { connectScanEvents } = createComposerScanEvents({
    state, scanReload, refreshShieldState, acLoadDeepJobs, acFacts, toast, confirmedKey,
    ignoredKeys, ignoreId, renderMatrix, showModelCall, trackDeepScan, refreshDeepScan, loadClientToken,
  });

  initializeTheme();
  state.serviceIntro = navbarCheckFirstVisitOfDay();
  // Last-scan cache: paint the previous scan BEFORE the network chain,
  // so a reload shows the last known truth instead of a second of zeros. The health line
  // says this is the LAST scan; loadMatrix replaces it with the fresh one on arrival.
  {
    const cached = loadScanCache(localStorage);
    if (cached && cached.scan.summary) {
      state.scan = currentAppScan(cached.scan);
      state.creds = cached.creds;
      markScanViewsDirty();
      const health = $('svc-health');
      if (health) {
        const hm = cached.at ? new Date(cached.at).toTimeString().slice(0, 5) : '?';
        health.textContent = `showing the last scan (${hm}) — refreshing…`;
      }
    }
  }
  renderShield();
  loadToken();
  checkService();
  loadVersion();
})();

/* ---- Home boundary: the curve is the depth border -------
   Measures the last tab's right edge and the band's height, writes option 2's
   path only as --depth-clip. No stroke is painted: the recess itself follows
   that curve, which is the whole point of the boundary. */
(() => {
  const hero = document.querySelector('#tab-home .hero');
  if (!hero) return;

  const GAP = -24;  // curve waist lands 18px right of the last tab = the band's left gap
  let queued = false;

  function draw() {
    queued = false;
    const tabs = hero.querySelectorAll('.subtabs .subtab');
    const hr = hero.getBoundingClientRect();
    if (!tabs.length || !hr.width || !hr.height) return;
    const tab = tabs[tabs.length - 1].getBoundingClientRect();
    const sx = Math.round(tab.right - hr.left + GAP);
    const y0 = 1;
    const y1 = Math.round(hr.height);
    // owner's option 2 (2026-12-07): long top arm, vertical drop, low sweep.
    // sx is the tab anchor; L is the waist; T/B are the two band-edge ends.
    const scale = Math.max(0, Math.min(1, (hr.width - sx - 58) / 86));
    const L = sx + 42 * scale, T = L + 44 * scale, B = L + 30 * scale;
    const d = `M${T} ${y0}H${L + 8}Q${L} ${y0} ${L} ${y0 + 8}V${y0 + 20}C${L} ${y1 - 8} ${L + 12} ${y1} ${B} ${y1}`;
    // the path is closed to the band's right edge and used only as the depth
    // clip, so the recess begins exactly on the removed stroke's curve
    const w = Math.round(hr.width);
    hero.style.setProperty('--depth-clip', `path("${d} L${w} ${y1} L${w} 0 Z")`);
    // toast clearance: the band's toast stops before the curve's rightmost point (T)
    hero.style.setProperty('--home-right', Math.max(0, w - T) + 'px');
    // the tonal recess anchors its shade on the curve's waist
    hero.style.setProperty('--home-left', L + 'px');
  }

  const request = () => {
    if (queued) return;
    queued = true;
    requestAnimationFrame(draw);
  };

  if (window.ResizeObserver) {
    const ro = new ResizeObserver(request);
    ro.observe(hero);
    const tabsEl = hero.querySelector('.subtabs');
    if (tabsEl) ro.observe(tabsEl);
  }
  window.addEventListener('resize', request);
  window.addEventListener('load', request);
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(request);
  request();
})();
