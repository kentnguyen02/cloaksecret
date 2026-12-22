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
  const historyDetailMotions = new WeakMap();
  const unassignedSearchMotions = new WeakMap();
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
  const acEndpoint = $('ac-endpoint');
  const acProtocol = $('ac-protocol');
  const acModel = $('ac-model');
  const acModels = $('ac-models');
  const findModels = $('ac-find-models');
  const acKey = $('ac-key');
  let acNameValue = '';
  const acAutoCloaked = new Set(); // values minted or minting this session, the create route never dedupes
  const acSaveFlights = new Map();
  let acInstallPending = false;
  const acStrip = $('ac-strip');
  const acReceipt = $('ac-receipt');
  const acWrite = $('btn-ac-write');
  const statusEl = $('status');
  const storageNote = $('storage-note');

  // ONE connection indicator:
  // #navbar-check lives in the navbar, carries the honest line on load, then
  // prunes to the tick to save space. Spinner while connecting, tick when ok.
  const navbarCheck = $('navbar-check');
  const navbarCheckText = $('navbar-check-text');

  const { detectSecrets, isReference, evaluateOutgoing } = window.CloakCore || {};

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

  function authHeaders(extra = {}) {
    return { 'authorization': `Bearer ${state.apiToken}`, ...extra };
  }

  async function api(path, options = {}) {
    // The page never fires a tokenless admin request: after a service
    // restart the stale window sent "Bearer null", which is a tokenless win32 caller —
    // the honeypot door fed on our own page and the next poll toasted "HONEYPOT TRIPPED".
    // Refuse in the api() return shape; the 401 callers re-handshake exactly like a
    // service restart.
    if (!state.apiToken && path.startsWith('/admin/')) {
      return { ok: false, status: 401, body: null };
    }
    const res = await fetch(path, options);
    let body = null;
    try { body = await res.json(); } catch { /* non-JSON error body */ }
    return { status: res.status, ok: res.ok, body };
  }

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

  // The key tag shown in a key cell: the reference without its CLOAK_REF_ wrapper.
  // The reveal paths re-mask to THIS tag (audit: dataset.keyTag was never set, so a
  // panel switch re-masked a revealed cell to the literal CLOAK_REF_… string).
  function keyTagOf(reference) {
    return typeof reference === 'string' && reference.startsWith('CLOAK_REF_')
      ? reference.slice('CLOAK_REF_'.length)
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
    const attributed = (r) => (/^auth-rejected/.test(r) ? `${r}, refused by the vendor, not by Cloak` : r);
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
      ? 'Repair unavailable: Cloak found the provider URL in the catalogue but could not find a setting to change it for this key.' : '';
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
        'service-api': 'The local service response was unsupported. Update Cloak and rescan.',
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
        const support = route.support === 'supported' ? 'Cloak protocol supported' : 'Unsupported';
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
    if (error === 'shield_not_connected') return 'Cloak Shield is not connected. Open its tray menu and choose Cloak update.';
    if (hint) return hint;
    if (error === 'update_in_progress') return 'An update is already running.';
    if (error === 'update_failed') return 'The update failed. The previous build is still running.';
    return 'The update request could not be sent. Try again.';
  }

  function updateFailureText(error) {
    if (error?.message === 'install-cancelled') return 'Update cancelled. Click Update when you’re ready to allow the Windows prompt.';
    if (error?.message === 'install-failed') return 'Cloak could not install the update. Check the Shield notification for details.';
    if (error?.message === 'install-unanswered') return 'Shield did not confirm the request. Check that Cloak Shield is running, then try again.';
    if (error && error.message === 'install-timeout') {
      return 'The update has not been confirmed after 3 minutes. Check the Windows permission prompt and the Cloak Shield tray before trying again.';
    }
    return 'The update could not be started. Check that Cloak Shield is running, then try again.';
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

  const THEME_KEY = 'cloak-theme';

  function applyTheme(theme, save = true) {
    const t = theme === 'dark' ? 'dark' : 'light'; // Cream & Terracotta light is DEFAULT
    document.documentElement.dataset.theme = t;
    const btn = $('btn-theme');
    // Icon-only glass toggle (, based on the glass-light-toggle
    // experiment): the knob markup persists, NO textContent writes here (a text write
    // would wipe the sun/moon spans). The name + tooltip carry the action instead.
    btn.setAttribute('aria-label', t === 'light' ? 'Switch to dark mode' : 'Switch to light mode');
    btn.title = t === 'light' ? 'Switch to dark mode' : 'Switch to light mode';
    // save=false on first paint: an untouched install keeps following the OS preference
    //; only an explicit click stores a choice.
    if (save) try { localStorage.setItem(THEME_KEY, t); } catch { /* storage may be blocked */ }
    // the rails differ between themes (light chip vs dark pill): re-measure and snap
    requestAnimationFrame(() => syncNavIndicator(true));
  }

  $('btn-theme').addEventListener('click', () => {
    applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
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
        ? 'This page has no capability for this boot — open Cloak with the "Cloak Shield" desktop shortcut. Secret storage is unavailable.'
        : 'Cloak service is unreachable — composer actions are paused until it returns.';
    } else if (stateName === 'checking') {
      copy = 'Connecting to the Cloak service…';
    } else if (stateName === 'restarting') {
      copy = 'Restarting the Cloak service…';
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

  // --------------------------------------------------------------------- token bootstrap

  function loadToken() {
    const adminFromUrl = window.__cloakAdminToken;
    if (typeof adminFromUrl === 'string' && adminFromUrl) {
      delete window.__cloakAdminToken;
      state.apiToken = adminFromUrl;
      return;
    }
    state.apiToken = sessionStorage.getItem('cloak-page-token');
  }

  // Page-token bootstrap: CAP IS
  // DELETED, no ?cap= handshake, no capability file. the page token is minted fresh every
  // boot and handed to any loopback caller; the page keeps it in sessionStorage for the tab
  // (F05-5, audit 2026-11-28), so it is not memory-only. it can toggle the Shield, plant or
  // rotate decoys, drive the apps matrix and, in decoy mode, reveal a registered key with a
  // plain click (the decoy layer is the protection). it cannot ack
  // a tray confirm and cannot see the honeypot map. dangerous page actions go through the
  // keyboard-verified tray dialog.
  async function loadClientToken(force = false, signal) {
    if (state.apiToken && !force) return true;
    try {
      const res = await fetch('/session/page-token', { signal });
      if (!res.ok) return false;
      const body = await res.json();
      state.apiToken = body.pageToken;
      // Broker ticket (audit 2026-11-23): minted with the token, needed by the reveal
      // front door on 8788 before it will show a card. Memory only, like the token, a
      // reload gets a fresh pair in the same request.
      state.brokerTicket = body.brokerTicket || null;
      sessionStorage.setItem('cloak-page-token', state.apiToken);
      return true;
    } catch {
      return false;
    }
  }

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

  let shieldRequest = 0;
  function receiveShieldCopy(copy, reloaded = performance.getEntriesByType('navigation')[0]?.type === 'reload', request) {
    // Poll, focus and SSE replies can arrive out of order.
    if (request !== undefined) {
      if (request < state.lastShieldReply) return;
      state.lastShieldReply = request;
    }
    if (acInstallPending || state.copyingHandoff) return;
    const first = !state.copyInitialized;
    state.copyInitialized = true;
    if (!copy && state.acCapture) {
      state.acCapture = null;
      acKey.placeholder = 'sk-…';
      renderAppConnect();
    }
    if (!copy || state.lastCopy === copy.captureId) return;
    state.lastCopy = copy.captureId;
    if (first && reloaded) return;
    if (state.acCapture?.id !== copy.id) {
      acEndpoint.value = '';
      acProtocol.value = '';
      acNameValue = '';
      clearModels();
      state.acSelected.clear();
    }
    state.acCapture = copy;
    acKey.value = '';
    acKey.placeholder = '••••••••••••••••  ·  Protected by Shield';
    setKeyMasked(true);
    renderAppConnect();
    if (!first) {
      toast('Shield saved a key. Set its endpoint in Cloak Keys.', 'ok');
      void loadCreds().then(ok => { if (ok) renderMatrix(); });
    }
  }

  function welcomeUser(body) {
    if (state.welcomed) return;
    state.welcomed = true;
    if (body.storageMode === 'weak-fallback') {
      toast('Welcome to Cloak. Windows protection is unavailable. Review Vault storage before adding keys.', 'warn');
    } else {
      toast(body.shieldCapture && state.acCapture
        ? 'Welcome to Cloak. Your Shield key is ready in Cloak Keys.'
        : 'Welcome to Cloak. Your dashboard is ready.', 'ok');
    }
  }

  async function fetchStatus() {
    const request = ++shieldRequest;
    const { ok, status, body } = await api('/admin/status', { headers: authHeaders() });
    if (!ok) {
      const err = new Error('status-failed');
      err.status = status;
      throw err;
    }
    setService('ok', 'cloak service connected');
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

  // §9: one SSE stream, one re-render per change, the scan
  // sleeps and pings here when something changed on disk. The token rides the query
  // string (EventSource cannot send headers).
  let scanEvents = null;
  function connectScanEvents() {
    if (scanEvents || !state.apiToken || typeof EventSource === 'undefined') return;
    try {
      scanEvents = new EventSource('/admin/apps/scan-events?token=' + encodeURIComponent(state.apiToken));
      scanEvents.addEventListener('shield-copy', () => void refreshShieldState());
      scanEvents.addEventListener('scan-changed', event => {
        let completed = false;
        try { completed = JSON.parse(event.data)?.deepScanComplete === true; } catch { /* regular refresh */ }
        if (completed) void scanReload.requestFreshView();
        else scanReload.request();
      });
      scanEvents.addEventListener('open', () => {
        state.acDeepJobs = new Map();
        void acLoadDeepJobs();
      });
      scanEvents.addEventListener('model-call', event => {
        if (!state.scan) return;
        const { id, at } = JSON.parse(event.data);
        if (id && !state.scan.connectedBindings?.[id]) {
          const app = state.scan.apps?.find(a => acFacts(a).keys.some(k => k.bindingId === id && !k.disconnected));
          if (app) toast(app.name + ' connected. A model response came through Cloak.', 'ok');
        }
        (state.scan.connectedBindings ||= {})[id] = at;
        for (const app of state.scan.apps || []) {
          const key = acFacts(app).keys.find(k => k.bindingId === id && confirmedKey(k));
          if (key && ignoredKeys.has(ignoreId(app.id, key))) renderMatrix();
        }
        for (const row of document.querySelectorAll('#dash-body .dash-detail')) {
          if (row.providerSlot?.bindingId !== id) continue;
          for (const button of row.querySelectorAll('.k-menu button')) if (button.textContent === 'Ignore this key') button.remove();
        }
        for (const slot of document.querySelectorAll('.conn-slot[data-binding-id]')) {
          if (slot.dataset.bindingId === id) showModelCall(slot.firstElementChild, at);
        }
      });
      scanEvents.addEventListener('deep-scan', (event) => {
        let job;
        try { job = JSON.parse(event.data).job; } catch { return; }
        if (!trackDeepScan(job)) return;
        refreshDeepScan(job.appId);
      });
      // One clean reconnect after the token is re-minted (owner incident 2026-11-28). The
      // NATIVE EventSource retry re-fires the SAME stale token every few seconds, after a
      // service restart every retry hit the admin gate tokenless and tripped the honeypot
      // door. Close on error, re-mint once, then reconnect with the fresh token.
      let retries = 0;
      scanEvents.addEventListener('error', () => {
        const dead = scanEvents;
        scanEvents = null;
        try { if (dead) dead.close(); } catch { /* already closed */ }
        const retry = async () => {
          await Promise.resolve().then(() => loadClientToken()).catch(() => {});
          if (state.apiToken) return connectScanEvents();
          if (++retries < 3) setTimeout(retry, 15000);
        };
        setTimeout(retry, 5000);
      });
    } catch { scanEvents = null; }
  }

  async function checkService() {
    setService('checking', 'cloak service is connecting…');
    await loadClientToken();
    if (state.apiToken) {
      loadVersion(); // security-v2: the version pill needs the page token, re-run after the handshake
      connectScanEvents(); // self-heal the wake lane after a re-handshake (idempotent)
      try { await fetchStatus(); return; } catch (e) {
        if (e.status !== 401 && e.status !== 403) {
          setService('error', 'cloak service unreachable');
          setStatus('error', 'Cloak service unreachable — secret storage and verified sending are unavailable. The page will retry with its existing token.');
          return;
        }
      }
    }
    sessionStorage.removeItem('cloak-page-token');
    state.apiToken = null;
    await loadClientToken();
    if (!state.apiToken) {
      setService('error', 'service unreachable');
      setStatus('error', 'Cloak service unreachable — the page-token handshake failed. Secret storage is unavailable.');
      return;
    }
    loadVersion(); // security-v2: the re-handshake path must refresh the pill too
    try {
      await fetchStatus();
    } catch {
      setService('error', 'cloak service unreachable');
      setStatus('error', 'Cloak service unreachable — secret storage and verified sending are unavailable.');
    }
  }

  // ---- App Connect: write the composer-cloaked key into the apps you pick -----------------
  // Owner scope 2026-11-24: one key, cloaked once in the task composer, is written into the
  // picked apps' own configs. That write (reference in the key line, proxy base URL in the
  // URL line) is the manual paste this replaces. The server owns matching and probing: the
  // page never sends an app's key anywhere.
  function acSecret() {
    const typed = acKey ? acKey.value.trim() : '';
    if (!typed && state.acCapture) return state.acCapture;
    if (typed && !isReference(typed)) return state.storedSecrets.find(s => s.value === typed) || { value: typed, reference: null, provider: 'generic' };
    return null;
  }

  function acProxyBase(rawUrl) {
    const base = (state.scan && state.scan.proxyUrl) || '';
    let p = '';
    try { p = new URL(rawUrl || '').pathname || ''; } catch { p = ''; }
    if (!base) return '';
    const root = base.replace(/\/+$/, '');
    const tail = p && p !== '/' ? p.replace(/\/+$/, '') : '';
    return root + tail;
  }

  // The v1.56 paste auto-cloak, carried into the key well (owner flow contract 2026-11-26):
  // pasting the real key vaults it within ~150 ms so composer 2 shows the REAL cloak key
  // immediately instead of a promise to mint one. One credential per distinct value per
  // session; /admin/credentials never dedupes, so the guard lives here. The mint stays
  // UNBOUND on purpose: the endpoint field may still be half-typed, and a credential
  // bound to the wrong destination can never be repointed (destination_mismatch at pick).
  async function acSaveKey(typed, { name, provider, upstreamUrl } = {}) {
    const captureId = !typed && state.acCapture?.captureId;
    const existing = typed && state.storedSecrets.find(s => s.value === typed);
    if (existing && existing.reference && (!upstreamUrl || existing.upstreamUrl === upstreamUrl)) return existing;
    if (acSaveFlights.has(typed)) {
      const pending = await acSaveFlights.get(typed);
      if (!upstreamUrl || pending.upstreamUrl === upstreamUrl) return pending;
    }
    const flight = (async () => {
      const res = await api('/admin/swap', {
        method: 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ ...(captureId ? { captureId } : { value: typed }), provider: provider || 'generic', name, upstreamUrl: upstreamUrl || undefined }),
      });
      if (res.status !== 200) throw new Error((res.body && res.body.error) || ('HTTP ' + res.status));
      if (!res.body.reference) {
        throw new Error(res.body.note || 'No Cloak reference was created for this value.');
      }
      if (upstreamUrl && (res.body.routing !== 'proxy' || /already-bound/.test(res.body.note || ''))) {
        throw new Error(res.body.note || 'The stored key is not bound to the selected endpoint.');
      }
      const secret = { id: res.body.id, saveProof: res.body.saveProof, value: typed, reference: res.body.reference, provider: res.body.provider || 'generic',
        routing: res.body.routing, upstreamHost: res.body.upstreamHost, note: res.body.note, upstreamUrl: upstreamUrl || existing?.upstreamUrl,
        historyEventId: res.body.historyEventId };
      if (captureId) return secret;
      const existingIndex = state.storedSecrets.findIndex(s => s.value === typed);
      if (existingIndex >= 0) state.storedSecrets[existingIndex] = { ...state.storedSecrets[existingIndex], ...secret };
      else state.storedSecrets.push(secret);
      acAutoCloaked.add(typed);
      renderAppConnect();
      void loadMatrix();
      return secret;
    })();
    acSaveFlights.set(typed, flight);
    try { return await flight; }
    finally { acSaveFlights.delete(typed); }
  }

  async function acAutoCloak(value) {
    const typed = value === undefined ? (acKey ? acKey.value.trim() : '') : value.trim();
    if (!typed || isReference(typed)) return;
    if (state.storedSecrets.some(s => s.value === typed) || acSaveFlights.has(typed)) return;
    const findings = detectSecrets ? detectSecrets(typed).filter(f => !isReference(f.value)) : [];
    const tokenShaped = /^[A-Za-z0-9_-]{16,}$/.test(typed);
    if (!findings.length && !tokenShaped) return;
    acAutoCloaked.add(typed);
    try {
      await acSaveKey(typed);
      if (acKey.value.trim() === typed && !acInstallPending && !state.copyingHandoff) toast('Key saved in Vault.', 'ok');
    } catch {
      acAutoCloaked.delete(typed);
      if (acKey.value.trim() === typed) toast('Could not save the pasted key. Check the Cloak service.', 'err');
    }
  }
  const debouncedAcAutoCloak = (() => {
    let t = null;
    return value => {
      clearTimeout(t);
      t = value === null ? null : setTimeout(() => void acAutoCloak(value), 150);
    };
  })();

  function acReferenceDisplay(secret) {
    if (!secret) return '—';
    if (secret.reference) return secret.reference;
    const typed = acKey ? acKey.value.trim() : '';
    if (typed && acAutoCloaked.has(typed)) {
      const findings = detectSecrets ? detectSecrets(typed).filter(f => !isReference(f.value)) : [];
      const tag = (((findings[0] && findings[0].provider) || 'generic').toString().toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 24)) || 'GENERIC';
      return 'CLOAK_REF_' + tag + '_…';
    }
    return 'will be minted on write';
  }

  function acFacts(app) {
    const keys = keysOf(app);
    return { keys, cloaked: keys.filter(k => !k.readOnly && k.status === 'cloaked' && !k.disconnected) };
  }

  // Path A: the app's logo, catalog's official SVG, a machine-
  // extracted PNG (data URI from the scan), or ONE neutral generic tile. No letter
  // marks, no crafted art, no runtime fetch.
  const GENERIC_TILE = '<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg"><rect x="3.5" y="3.5" width="17" height="17" rx="5" fill="none" stroke="currentColor" stroke-width="2"/><path d="M12 8.2v7.6M8.2 12h7.6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>';
  function acGlyphEl(app, className) {
    const wrap = document.createElement('span');
    wrap.className = className;
    const icon = app.icon;
    if (icon && icon.startsWith('data:image')) {
      const img = document.createElement('img');
      img.className = 'ico-img';
      img.src = icon;
      img.alt = '';
      img.draggable = false;
      wrap.appendChild(img);
    } else if (icon) {
      const ico = document.createElement('span');
      ico.className = 'ico';
      ico.innerHTML = icon;
      wrap.appendChild(ico);
    } else {
      const ico = document.createElement('span');
      ico.className = 'ico';
      ico.innerHTML = GENERIC_TILE;
      wrap.appendChild(ico);
    }
    return wrap;
  }

  // Step 3: Tactile Conveyor + Magnet Pin (ROADMAP 2026-11-27, design decision from the
  // step-3 UI lab; lab solution 2, amended). Zone A (magnet pin) shows exactly what is
  // picked and never scrolls away; Zone B (conveyor well) browses one drag-scrollable lane.
  function acLaneModel() {
    const apps = (state.scan && state.scan.apps) || [];
    // Owner: show all currently detected apps in scan order. Only actionable rows are tickable.
    return {
      live: apps,
      tickable: a => !a.missing && a.state === 'actionable' && a.tier !== 'uncloak' && a.configEditable !== false && a.pickable !== false
        && (!a.cloakEligibility || a.cloakEligibility.ready > 0 || a.cloakEligibility.installable),
    };
  }

  function renderAcMagnet() {
    const wrap = $('ac-magnet');
    if (!wrap) return;
    const apps = (state.scan && state.scan.apps) || [];
    const picked = [...state.acSelected].map(id => apps.find(a => a.id === id)).filter(Boolean);
    wrap.textContent = '';
    if (picked.length <= 2) {
      wrap.classList.add('hidden');
      state.magnetOpen = false;
      return;
    }
    wrap.classList.remove('hidden');

    const pill = document.createElement('button');
    pill.type = 'button';
    pill.className = 'magnet-pill';
    pill.setAttribute('aria-expanded', String(state.magnetOpen));
    pill.setAttribute('aria-label', picked.length + ' selected apps. Review selection');
    picked.slice(0, 3).forEach((app, i) => {
      const g = acGlyphEl(app, 'mp-ico');
      g.style.setProperty('--i', String(i));
      pill.appendChild(g);
    });
    const count = document.createElement('span');
    count.className = 'mp-count';
    const b = document.createElement('b');
    b.textContent = String(picked.length);
    count.append(b);
    pill.appendChild(count);
    pill.addEventListener('click', (e) => {
      e.stopPropagation(); // the re-render detaches this node, the document click-away would re-close it
      state.magnetOpen = !state.magnetOpen;
      renderAppConnect();
    });
    wrap.appendChild(pill);

    if (!state.magnetOpen) return;
    // The popover: every pinned app one-click uncheckable, plus clear all, nothing that
    // installs is ever out of sight (never hide what installs).
    const pop = document.createElement('div');
    pop.className = 'magnet-popover';
    pop.setAttribute('role', 'group');
    pop.setAttribute('aria-label', 'Selected apps');
    pop.addEventListener('click', e => e.stopPropagation());
    const head = document.createElement('div');
    head.className = 'mp-head';
    const title = document.createElement('span');
    title.textContent = 'Selected apps (' + picked.length + ')';
    const clear = document.createElement('button');
    clear.type = 'button';
    clear.className = 'mp-clear';
    clear.textContent = 'clear all';
    clear.addEventListener('click', () => {
      state.acSelected.clear();
      state.magnetOpen = false;
      renderAppConnect();
    });
    head.append(title, clear);
    pop.appendChild(head);
    for (const app of picked) {
      const row = document.createElement('div');
      row.className = 'mp-row';
      row.appendChild(acGlyphEl(app, 'mp-ico'));
      const nm = document.createElement('span');
      nm.className = 'mp-name';
      nm.textContent = app.name;
      const un = document.createElement('button');
      un.type = 'button';
      un.className = 'mp-un';
      un.title = 'Unpin ' + app.name;
      un.setAttribute('aria-label', 'Unpin ' + app.name);
      un.innerHTML = '<svg viewBox="0 0 16 16" width="10" height="10"><path d="M4 4l8 8M12 4l-8 8" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>';
      un.addEventListener('click', () => {
        state.acSelected.delete(app.id);
        renderAppConnect();
      });
      row.append(nm, un);
      pop.appendChild(row);
    }
    wrap.appendChild(pop);
  }

  function renderAcConveyor() {
    if (!acStrip) return;
    const model = acLaneModel();

    const keepScroll = acStrip.scrollLeft;
    acStrip.textContent = '';
    if (!model.live.length) {
      const empty = document.createElement('span');
      empty.className = 'hint';
      empty.textContent = state.scanError ? 'Scan failed: ' + state.scanError : 'No installed app configs found.';
      acStrip.appendChild(empty);
    }
    for (const app of model.live) {
      const can = model.tickable(app);
      const on = can && state.acSelected.has(app.id);
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'app-tile';
      b.dataset.app = app.id;
      const unavailableReason = app.tierReason || 'Unavailable for automatic installation. Open Discover Apps to inspect this app.';
      b.setAttribute('aria-disabled', String(!can));
      b.setAttribute('aria-pressed', String(on));
      b.setAttribute('aria-label', can ? app.name : app.name + ' (' + unavailableReason + ')');
      const zone = acGlyphEl(app, 'zone');
      const nm = document.createElement('span');
      nm.className = 'nm';
      nm.textContent = app.name;
      b.append(zone, nm);
      const explainUnavailable = () => {
        if (!can && stripNote) stripNote.textContent = app.name + ': ' + unavailableReason;
      };
      b.addEventListener('focus', explainUnavailable);
      if (!can) {
        b.addEventListener('mouseenter', explainUnavailable);
        b.addEventListener('mouseleave', () => { if (document.activeElement !== b) resetNote(); });
      }
      b.addEventListener('blur', resetNote);
      b.addEventListener('click', () => {
        if (!can) return explainUnavailable();
        if (state.acSelected.has(app.id)) state.acSelected.delete(app.id);
        else state.acSelected.add(app.id);
        renderAppConnect();
        const active = [...acStrip.children].find(tile => tile.dataset.app === app.id);
        active?.focus({ preventScroll: true });
        active?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      });
      acStrip.appendChild(b);
    }
    // a disabled tile is correct (only actionable rows
    // are tickable) but its reason lived only in the hover tooltip. Say it in plain text.
    const blocked = model.live.filter(app => !model.tickable(app)).length;
    const stripNote = $('ac-strip-note');
    function resetNote() {
      if (!stripNote) return;
      stripNote.textContent = blocked + ' unavailable · Select a dimmed icon for details';
      stripNote.classList.toggle('hidden', blocked === 0);
    }
    resetNote();
    acStrip.scrollLeft = keepScroll;
    updateAcChrome();
  }

  function updateAcChrome() {
    if (!acStrip) return;
    const max = acStrip.scrollWidth - acStrip.clientWidth;
    const left = $('ac-paddle-l');
    const right = $('ac-paddle-r');
    if (left) left.disabled = acStrip.scrollLeft <= 1;
    if (right) right.disabled = max <= 1 || acStrip.scrollLeft >= max - 1;
    const ruler = $('ac-ruler');
    if (ruler) {
      // Lab mechanic (ROADMAP 2026-11-27, match the lab): segment ticks
      // on the well's bottom lip, one wide active tick is the needle, every tick clicks
      // to jump to its section ("click ticks").
      const want = Math.min(24, Math.max(6, Math.ceil(acStrip.children.length / 2)));
      if (Number(ruler.dataset.ticks) !== want) {
        ruler.textContent = '';
        for (let i = 0; i < want; i++) {
          const t = document.createElement('span');
          t.className = 'r-tick';
          t.title = 'Jump to section ' + (i + 1) + '/' + want;
          t.addEventListener('click', (e) => {
            e.stopPropagation();
            const m = Math.max(1, acStrip.scrollWidth - acStrip.clientWidth);
            acStrip.scrollTo({ left: (i / Math.max(1, want - 1)) * m, behavior: 'smooth' });
          });
          ruler.appendChild(t);
        }
        ruler.dataset.ticks = String(want);
      }
      const ratio = max > 2 ? acStrip.scrollLeft / max : 0;
      const activeIdx = Math.min(want - 1, Math.round(ratio * (want - 1)));
      for (let idx = 0; idx < ruler.children.length; idx++) ruler.children[idx].classList.toggle('active', idx === activeIdx);
    }
  }

  // Conveyor + magnet chrome binds once: the lab's mouse drag, wheel flick, paddles, ruler,
  // and the magnet popover's click-away / Esc (popups collapse on click-away
  // and Esc).
  if (acStrip) {
    acStrip.addEventListener('wheel', (e) => {
      if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
        e.preventDefault();
        acStrip.scrollBy({ left: e.deltaY * 1.6, behavior: 'auto' });
      }
    }, { passive: false });

    // Tactile drag-to-flick with the mouse (lab: mousedown on the track, move/up on the
    // WINDOW so the drag survives leaving the lane; 1.2x flick factor).
    // F05-4 (audit 2026-11-28): every exit path releases, not only a mouseup the window
    // happens to hear. A release off-window, an alt-tab mid-drag or a cancelled pointer
    // used to leave the drag stuck, and the next cursor move kept scrolling the strip. The
    // state rule lives in cvDragReduce (pure, unit-tested); this is only the glue.
    let drag = { down: false, startX: 0, startScroll: 0, moved: 0 };
    const endDrag = () => {
      drag = cvDragReduce(drag, { type: 'release' });
      acStrip.classList.remove('dragging');
    };
    acStrip.addEventListener('mousedown', (e) => {
      drag = cvDragReduce(drag, { type: 'start', x: e.pageX, scroll: acStrip.scrollLeft });
      acStrip.classList.add('dragging');
    });
    window.addEventListener('mousemove', (e) => {
      const next = cvDragReduce(drag, { type: 'move', x: e.pageX, buttons: e.buttons });
      const wasDown = drag.down;
      drag = next;
      if (!drag.down) { if (wasDown) acStrip.classList.remove('dragging'); return; }
      acStrip.scrollLeft = drag.scroll;
    });
    window.addEventListener('mouseup', endDrag);
    window.addEventListener('blur', endDrag);
    document.addEventListener('pointerup', endDrag);
    document.addEventListener('pointercancel', endDrag);
    document.addEventListener('visibilitychange', () => { if (document.hidden) endDrag(); });
    acStrip.addEventListener('click', (e) => {
      if (drag.moved > 6) {
        e.stopPropagation();
        e.preventDefault();
      }
    }, true);
    acStrip.addEventListener('scroll', updateAcChrome, { passive: true });
    new ResizeObserver(updateAcChrome).observe(acStrip);
  }
  const acPaddleL = $('ac-paddle-l');
  const acPaddleR = $('ac-paddle-r');
  if (acPaddleL) acPaddleL.addEventListener('click', () => { if (acStrip) acStrip.scrollBy({ left: -224, behavior: 'smooth' }); });
  if (acPaddleR) acPaddleR.addEventListener('click', () => { if (acStrip) acStrip.scrollBy({ left: 224, behavior: 'smooth' }); });
  document.addEventListener('click', (e) => {
    if (!state.magnetOpen) return;
    const wrap = $('ac-magnet');
    if (wrap && wrap.contains(e.target)) return;
    state.magnetOpen = false;
    renderAppConnect();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && state.magnetOpen) {
      state.magnetOpen = false;
      renderAppConnect();
    }
  });

  // The picker collapses on click-away and Esc; the document hooks bind
  // img.ac-app-icon needs a URL: data URIs pass through, inline SVG strings become
  // a data URI (xmlns injected so the browser parses them), anything else is the
  // one approved generic tile.
  function acIconSrc(icon) {
    if (icon && icon.startsWith('data:')) return icon;
    const svg = icon
      ? (icon.includes('xmlns') ? icon : icon.replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"'))
      : GENERIC_TILE;
    return 'data:image/svg+xml;utf8,' + encodeURIComponent(svg);
  }
  function acCopyText(text) {
    navigator.clipboard.writeText(text).then(
      () => toast('Copied: ' + text, 'ok'),
      () => toast('Could not copy \u2014 select the path manually.', 'warn'),
    );
  }

  // Reload (owner add-and-reload): clean Cloak's leftover state for ONE wiped app.
  // POST /admin/apps/reload { app: deck.id } forgets the ledger row and prunes only
  // orphaned credentials; the view re-renders from the fresh scan and the footer shows
  // the small inline confirmation. Live keys are never touched (service-side rule).
  async function acReloadApp(appId) {
    try {
      const res = await api('/admin/apps/reload', {
        method: 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ app: appId }),
      });
      if (!res.ok || !res.body || res.body.ok === false) {
        setStatus('error', 'Reload failed: ' + ((res.body && res.body.error) || ('HTTP ' + res.status)) + '. Nothing was cleaned.', 'Reload failed. Nothing was cleaned.');
        return;
      }
      const pruned = Number(res.body.prunedCredentials) || 0;
      state.acReloadNote = {
        id: appId,
        text: 'leftover state cleaned' + (pruned ? ' \u00b7 ' + pruned + ' orphaned credential' + (pruned === 1 ? '' : 's') + ' pruned' : ''),
      };
      await loadMatrix();
      renderAppConnect();
      setStatus('cloaked', 'Reloaded \u2014 ' + state.acReloadNote.text + '.');
    } catch {
      setStatus('error', 'Service unreachable \u2014 nothing was cleaned.');
    }
  }

  function trackDeepScan(job) {
    const jobs = state.acDeepJobs;
    const previous = jobs.get(job?.appId);
    if (!acRememberDeepScanJob(jobs, job)) return false;
    const tracked = previous?.operationId === job.operationId
      ? previous?.status === 'running'
      : state.acDeepRequests.has(job.appId);
    if (tracked && job.status !== 'running') {
      const app = state.scan?.apps?.find(a => a.id === job.appId);
      const level = job.status === 'failed' ? 'err' : job.skippedFiles || job.status === 'cancelled' ? 'warn' : 'ok';
      toast((app?.name || job.appId) + ' · ' + acDeepScanUi(job).text, level, job.historyEventId
        ? { actionLabel: 'History → details', actionFn: () => void openHistoryReceipt(job.historyEventId) } : undefined);
    }
    return true;
  }

  async function acLoadDeepJobs() {
    if (!state.apiToken) return;
    const jobs = state.acDeepJobs;
    try {
      const res = await api('/admin/apps/deep-scan', { headers: authHeaders() });
      if (!res.ok || !Array.isArray(res.body?.jobs) || jobs !== state.acDeepJobs) return;
      for (const job of res.body.jobs) trackDeepScan(job);
      for (const id of jobs.keys()) refreshDeepScan(id);
    } catch { /* the next scan event can still supply job state */ }
  }

  async function acToggleDeepScan(appId, cancel) {
    if (state.acDeepRequests.has(appId)) return;
    const approveService = !cancel && state.scan?.apps?.find(app => app.id === appId)?.serviceDiscovery;
    if (approveService && !await new Promise(resolve => askConfirm(
      'Read credentials locally and remember this app for future scans? Its service returns all credentials, including secrets. Cloak stores an encrypted list of active providers for this profile. Offline, only selected provider IDs are read. No app settings will change.',
      () => resolve(true), () => resolve(false)))) return;
    state.acDeepRequests.add(appId);
    state.acDiscoveryErrors.delete(appId);
    const jobs = state.acDeepJobs;
    refreshDeepScan(appId);
    const fallback = cancel ? 'Could not cancel Deep Scan.' : 'Could not start Deep Scan.';
    try {
      const res = await api('/admin/apps/deep-scan', {
        method: cancel ? 'DELETE' : 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ appId, approveService, approveSaved: approveService, rememberService: approveService }),
      });
      if (!res.ok || !res.body?.job) state.acDiscoveryErrors.set(appId,
        res.body?.error === 'service-approval-required' ? 'Select a single running service before scanning.' : fallback);
      else if (jobs === state.acDeepJobs) trackDeepScan(res.body.job);
    } catch {
      state.acDiscoveryErrors.set(appId, fallback + ' Run diagnostics to check the Cloak service.');
    } finally {
      if (state.acDiscoveryErrors.has(appId)) toast(state.acDiscoveryErrors.get(appId), 'err');
      state.acDeepRequests.delete(appId);
      refreshDeepScan(appId);
    }
  }

  // Update scan progress without rebuilding the grid or closing details.
  function discoveryDetails(app) {
    const details = acDeepScanDetails(state.acDeepJobs.get(app.id));
    const issues = (app.serviceKeys || []).filter(k => k.managementReason)
      .map(k => k.providerName + ' · ' + k.managementReason);
    return [details, ...issues].filter(Boolean).join('\n');
  }

  function refreshDeepScan(id) {
    const app = state.scan?.apps?.find(a => a.id === id);
    if (!app) return;
    const badge = document.querySelector('.keycap-pick[data-app="' + CSS.escape(id) + '"] .ac-tally b');
    if (badge) updateDiscoveryBadge(app, badge);
    if (state.acOpenApp !== id) return;
    const scan = $('ac-deep-scan');
    const status = $('ac-deep-status');
    if (!scan || !status) return;
    const actions = acDiscoveryActions(app);
    if (!actions) return;
    const next = actions.querySelector('#ac-deep-scan');
    if (scan.textContent !== next.textContent) {
      const focused = scan === document.activeElement;
      scan.replaceWith(next);
      if (focused && !next.disabled) next.focus({ preventScroll: true });
    } else scan.disabled = next.disabled;
    status.textContent = actions.querySelector('#ac-deep-status').textContent;
    const providerDetails = $('ac-deep-provider-details');
    if (providerDetails) {
      providerDetails.textContent = discoveryDetails(app);
      providerDetails.hidden = !providerDetails.textContent;
      const summary = $('ac-technical-summary');
      if (summary) summary.textContent = 'Detail';
    }
  }

  function acDiscoveryActions(app) {
    if (!app || app.missing) return null;
    const job = state.acDeepJobs.get(app.id);
    const error = state.acDiscoveryErrors.get(app.id);
    const ui = acDeepScanUi(job);
    const locate = !app.accountOnly && (app.state === 'detected' || app.tier === 'uncloak');
    const actions = document.createElement('div');
    actions.className = 'deck-discovery-actions';
    const unavailable = !ui.running && !app.deepScanAvailable;
    const scan = mkBtn(ui.running ? 'Cancel' : 'Deep Scan', 'btn-oled', () => void acToggleDeepScan(app.id, ui.running),
      (ui.running ? 'Cancel Deep Scan for ' : 'Deep Scan ') + app.name);
    scan.id = 'ac-deep-scan';
    scan.disabled = unavailable || state.acDeepRequests.has(app.id);
    actions.append(scan);
    if (locate) {
      if (app.needsApproval) {
        actions.append(mkBtn('Review folder', 'btn-oled', () => acOpenAddPopup(null, app.setupDir)));
      }
      const choose = mkBtn('Locate config', 'btn-oled', () => acOpenAddPopup(app));
      choose.id = 'ac-locate-config';
      actions.append(choose);
    }
    let hint = '';
    if (unavailable) {
      if (app.accountOnly) hint = 'This app uses account sign-in only.';
      else if (app.needsApproval) hint = 'Review the config folder before scanning.';
      else if (locate && !app.configs?.length) hint = 'Locate a configuration file to continue.';
      else if (app.cloakEligibility?.total === 0) hint = 'Save a provider key in the app, then scan again.';
      else hint = 'No additional files to scan in approved locations.';
    }
    const status = document.createElement('span');
    status.id = 'ac-deep-status';
    status.setAttribute('role', 'status');
    status.textContent = [error || ui.text, hint].filter(Boolean).join(' ') || (app.serviceDiscovery ? 'Check the running local service. Read only.' : 'Check larger config files for this app.');
    scan.setAttribute('aria-label', scan.title);
    scan.setAttribute('aria-describedby', status.id);
    actions.append(status);
    return actions;
  }

  // ---- add-app popup (owner add-and-reload: "modern style with curves") ----
  // Directory registration previews config metadata. Manual location approves an exact file set.

  function acB64(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(bin);
  }

  function acOpenAddPopup(locateApp = null, suggestedDir = '') {
    if (document.querySelector('.ac-modal-backdrop')) return;
    const backdrop = document.createElement('div');
    backdrop.className = 'ac-modal-backdrop';
    const modal = document.createElement('div');
    modal.className = 'ac-modal';
    modal.setAttribute('role', 'dialog');
    modal.setAttribute('aria-modal', 'true');
    const dialogTitle = locateApp ? 'Locate config manually' : 'Add an app';
    modal.setAttribute('aria-label', dialogTitle);

    const head = document.createElement('div');
    head.className = 'ac-modal-head';
    const title = document.createElement('h3');
    title.textContent = dialogTitle;
    const closeBtn = mkBtn('\u00d7', 'ac-modal-close', () => closePopup(), 'Close');
    head.append(title, closeBtn);

    const sub = document.createElement('p');
    sub.className = 'ac-modal-sub';
    sub.textContent = locateApp
      ? 'Enter the config folder for ' + locateApp.name + ' and select which files Cloak may read.'
      : 'Choose Scan directory to let Cloak read config files in this folder. Choose Add to remember the folder for future scans.';

    const drop = document.createElement('div');
    drop.className = 'ac-dropzone';
    drop.innerHTML = '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12"/><path d="M7 10l5 5 5-5"/><path d="M4 21h16"/></svg><span>drop an app shortcut or its .exe here</span>';

    const dirRow = document.createElement('div');
    dirRow.className = 'ac-dir-row';
    const input = document.createElement('input');
    input.type = 'text';
    input.className = 'ac-dir-input';
    input.spellcheck = false;
    input.autocomplete = 'off';
    input.placeholder = 'app directory, e.g. C:\\Users\\you\\AppData\\Local\\hermes';
    input.setAttribute('aria-label', 'App directory');
    const addBtn = mkBtn(locateApp ? 'List files' : 'Scan directory', 'ac-add-btn', () => runInspect());
    dirRow.append(input, addBtn);

    const note = document.createElement('div');
    note.className = 'ac-note hidden';
    note.setAttribute('role', 'status');
    const report = document.createElement('div');
    report.className = 'ac-report';

    modal.append(head, sub);
    if (!locateApp) modal.append(drop);
    modal.append(dirRow, note, report);
    backdrop.appendChild(modal);
    document.body.appendChild(backdrop);

    const closePopup = () => {
      document.removeEventListener('keydown', onKey, true);
      backdrop.remove();
    };
    const onKey = (e) => {
      if (e.key === 'Escape') { e.stopPropagation(); closePopup(); }
    };
    document.addEventListener('keydown', onKey, true);
    backdrop.addEventListener('mousedown', (e) => { if (e.target === backdrop) closePopup(); });

    const setNote = (text, level) => {
      if (level) toast(text, level);
      note.textContent = text || '';
      note.classList.toggle('hidden', !text);
    };

    let adding = false;
    const runAdd = async (dir, overrideLayout) => {
      if (adding) return;
      adding = true;
      const confirm = report.querySelector('.ac-confirm-btn');
      if (confirm) confirm.disabled = true;
      try {
        const res = await api('/admin/apps/add', {
          method: 'POST',
          headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify(locateApp ? { dir, appId: locateApp.id, name: locateApp.name, overrideLayout } : { dir }),
        });
        if (!res.ok || !res.body || res.body.ok === false) {
          toast('Could not add the app. Check the selected config files.', 'err');
          setNote(locateApp
            ? 'Could not verify these config files. Check the selections or choose a different folder.'
            : 'Could not add this app: ' + ((res.body && res.body.error) || ('HTTP ' + res.status)) + '.');
          if (confirm) confirm.disabled = false;
          return;
        }
        closePopup();
        if (locateApp && res.body.app?.id) state.acOpenApp = res.body.app.id;
        toast(locateApp ? 'Approved config files for ' + locateApp.name : 'Added ' + (res.body.app?.name || dir), 'ok');
        await loadMatrix();
        renderAppConnect();
      } catch {
        setNote('Could not reach the Cloak service.', 'err');
        if (confirm) confirm.disabled = false;
      } finally {
        adding = false;
      }
    };

    const renderReport = (data) => {
      report.textContent = '';
      setNote('');
      const dirLine = document.createElement('div');
      dirLine.className = 'ac-report-dir';
      const dir = String((data && data.dir) || input.value.trim());
      dirLine.textContent = dir;
      report.appendChild(dirLine);
      const m = acInspectRows(data);
      if (!m.confirmable) {
        const empty = document.createElement('div');
        empty.className = 'ac-report-empty';
        empty.textContent = 'nothing found here \u2014 a wrong directory adds nothing';
        report.appendChild(empty);
        return;
      }
      for (const f of m.rows) {
        const row = document.createElement('div');
        row.className = 'ac-file-row';
        const rel = document.createElement('code');
        rel.className = 'ac-file-rel';
        rel.textContent = f.rel;
        const facts = document.createElement('span');
        facts.className = 'ac-file-facts';
        facts.textContent = f.format + ' \u00b7 ' + f.size + ' B \u00b7 key slot: ' + (f.key ? 'yes' : 'no')
          + ' \u00b7 url slot: ' + (f.url ? 'yes' : 'no')
          + (f.pair
            ? ' \u00b7 paired: ' + f.pair.provider + (f.pair.baseUrl ? ' \u2192 ' + f.pair.baseUrl : '')
            : ' \u00b7 no provider pair');
        const write = document.createElement('span');
        write.className = 'ac-file-write ' + (f.writable ? 'can' : 'cant');
        write.textContent = f.writable ? 'Cloak can write a key here' : 'cannot write a key here yet';
        row.append(rel, facts, write);
        report.appendChild(row);
      }
      const confirm = mkBtn('Add this app', 'ac-confirm-btn', () => runAdd(dir), 'Record this directory and rescan');
      report.appendChild(confirm);
    };

    const renderFileChoices = (dir, files) => {
      report.textContent = '';
      setNote('');
      const folder = document.createElement('div');
      folder.className = 'ac-report-dir';
      folder.textContent = dir;
      report.append(folder);
      if (!files.length) {
        setNote('No supported config filenames were found in this folder.', 'err');
        return;
      }
      const jsonFiles = files.filter(name => /\.json$/i.test(name));
      function field(text, options) {
        const label = document.createElement('label');
        label.className = 'ac-locate-field';
        const caption = document.createElement('span');
        caption.textContent = text;
        const choices = document.createElement('select');
        choices.className = 'ac-dir-input';
        for (const [value, title] of options) choices.add(new Option(title, value));
        label.append(caption, choices);
        report.append(label);
        return choices;
      }
      const defaults = acLocateDefaults(locateApp, files);
      const layout = field('Where the key and provider URL are stored', [
        ['inline-json', 'Key and endpoint in one JSON file'],
        ['split-json', 'Key and endpoint in separate JSON files'],
        ['env-yaml', 'Key in .env and endpoint in YAML'],
      ]);
      const catalogue = field('Provider catalogue', [['', 'Choose a file'], ...jsonFiles.map(file => [file, file])]);
      const key = field('Key config', []);
      const endpoint = field('Endpoint config', []);
      if (defaults.kind) layout.value = defaults.kind;
      if (defaults.catalogue) catalogue.value = defaults.catalogue;
      const summary = document.createElement('p');
      summary.className = 'ac-modal-sub';
      summary.setAttribute('role', 'status');
      const selected = () => acLocateLayout(files, {
        kind: layout.value, catalogue: catalogue.value, keyFile: key.value, endpointFile: endpoint.value,
      });
      const confirm = mkBtn('Approve and verify', 'ac-confirm-btn', () => {
        const scope = selected();
        if (scope) void runAdd(dir, scope);
      });
      function updateSummary() {
        const scope = selected();
        confirm.disabled = !scope;
        summary.textContent = scope
          ? 'Cloak may read and remember these files if verification succeeds: ' + [...new Set([scope.catalogue, scope.keyFile, scope.endpointFile])].join(', ') + '.'
          : 'Choose a catalogue and the files that contain the config for this app.';
      }
      layout.addEventListener('change', updateLayout);
      for (const select of [catalogue, key, endpoint]) select.addEventListener('change', updateSummary);
      function updateLayout() {
        const env = layout.value === 'env-yaml';
        const inline = layout.value === 'inline-json';
        const setFiles = (select, names) => select.replaceChildren(new Option('Choose a file', ''), ...names.map(name => new Option(name, name)));
        setFiles(key, env ? files.filter(name => /\.env$/i.test(name)) : jsonFiles);
        setFiles(endpoint, env ? files.filter(name => /\.ya?ml$/i.test(name)) : jsonFiles);
        endpoint.parentElement.hidden = inline;
        endpoint.disabled = inline;
        updateSummary();
      }
      updateLayout();
      if (defaults.keyFile) key.value = defaults.keyFile;
      if (defaults.endpointFile) endpoint.value = defaults.endpointFile;
      updateSummary();
      report.append(summary, confirm);
    };

    const runInspect = async () => {
      const dir = input.value.trim();
      if (!dir) { setNote('Paste the app directory first.', 'err'); return; }
      if (addBtn.disabled) return;
      addBtn.disabled = true;
      report.textContent = '';
      const hint = document.createElement('div');
      hint.className = 'ac-report-hint';
      hint.textContent = (locateApp ? 'Listing filenames in ' : 'Scanning ') + dir + ' \u2026';
      report.appendChild(hint);
      try {
        const res = await api(locateApp ? '/admin/apps/locate-files' : '/admin/apps/inspect', {
          method: 'POST',
          headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify({ dir }),
        });
        if (!backdrop.isConnected || input.value.trim() !== dir) return;
        if (!res.ok || !res.body || res.body.ok === false) {
          report.textContent = '';
          toast('Could not read this folder. Check the path and permissions.', 'err');
          setNote(locateApp ? 'Could not list files in this folder.'
            : 'Could not scan this directory: ' + ((res.body && res.body.error) || ('HTTP ' + res.status)) + '.');
          return;
        }
        if (locateApp) renderFileChoices(res.body.dir, Array.isArray(res.body.files) ? res.body.files : []);
        else renderReport(res.body.report);
      } catch {
        report.textContent = '';
        setNote('Could not reach the Cloak service.', 'err');
      } finally {
        addBtn.disabled = false;
      }
    };

    drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
    drop.addEventListener('dragleave', () => drop.classList.remove('over'));
    drop.addEventListener('drop', async (e) => {
      e.preventDefault();
      drop.classList.remove('over');
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (!file) return;
      setNote('resolving ' + file.name + ' \u2026');
      try {
        const buf = await file.arrayBuffer();
        const res = await api('/admin/apps/resolve-shortcut', {
          method: 'POST',
          headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify({ name: file.name, base64: acB64(buf) }),
        });
        const solved = res.ok && res.body && res.body.ok !== false
          ? acResolvedDir(res.body)
          : acResolvedDir(null);
        input.value = solved.dir;
        report.textContent = '';
        setNote(solved.note);
        if (solved.dir) await runInspect();
      } catch {
        setNote('shortcut could not be resolved \u2014 paste the app directory');
      }
    });
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); runInspect(); }
    });
    input.addEventListener('input', () => { report.textContent = ''; setNote(''); });
    if (locateApp) {
      const folders = new Set((locateApp.configs || []).map(config => config.path?.match(/^.*[\\/]/)?.[0]).filter(Boolean));
      if (folders.size === 1) input.value = folders.values().next().value;
      else if (locateApp.setupDir) input.value = locateApp.setupDir;
    } else if (suggestedDir) input.value = suggestedDir;
    input.focus();
  }

  let acWave = false;
  let acWheelAt = 0;
  function acSetBank(idx) {
    const apps = discoveryApps();
    const m = switchboardModel(apps, {
      picked: state.acSelected,
      focusedId: state.acOpenApp,
      status: state.acStatus,
      tierFilter: state.acTierFilter || 'all',
      bank: state.acBank,
    });
    const total = m.banks.total;
    state.acBank = ((idx % total) + total) % total;
    const first = m.keycaps[state.acBank * 8];
    if (first) state.acOpenApp = first.id; // bank switch focuses the first app of the bank
    acWave = true;
    renderAppConnect();
  }

  // Focus survives an internal rebuild: remember the focused
  // control by a stable key, re-find its replacement, and fall back to a sensible
  // parent - never silently to <body>.
  function acFocusKey(el) {
    if (!el || el === document.body) return null;
    const pane = $('pane-composer');
    if (pane && pane.contains(el)) {
      if (el.dataset.app) return 'composer-app:' + el.dataset.app;
      if (el.id) return 'composer-id:' + el.id;
    }
    const appsPane = $('pane-apps');
    if (!appsPane || (!appsPane.contains(el) && !$('discovery-body').contains(el))) return null;
    if (el.dataset.app) return 'app:' + el.dataset.app;
    if (el.dataset.tier) return 'tier:' + el.dataset.tier;
    if (el.dataset.step) return 'step:' + el.dataset.step;
    if (el.id) return 'id:' + el.id;
    return null;
  }

  function acRestoreFocus(key) {
    const pane = $('pane-apps');
    const composerPane = $('pane-composer');
    if (!pane && !composerPane) return;
    const ae = document.activeElement;
    if (!key && ae && ae !== document.body && !(pane && pane.contains(ae)) && !(composerPane && composerPane.contains(ae))) return;
    if (!key) return;
    let el = null;
    const i = key.indexOf(':');
    const kind = key.slice(0, i), val = key.slice(i + 1);
    if (kind === 'composer-app') el = composerPane?.querySelector(`[data-app="${CSS.escape(val)}"]`);
    else if (kind === 'composer-id') el = document.getElementById(val);
    else if (kind === 'app') el = pane?.querySelector(`[data-app="${CSS.escape(val)}"]`);
    else if (kind === 'tier') el = pane?.querySelector(`.ac-chip[data-tier="${CSS.escape(val)}"]`);
    else if (kind === 'step') el = $('discovery-body').querySelector(`[data-step="${CSS.escape(val)}"]`);
    else if (kind === 'id') el = document.getElementById(val);
    if (el?.disabled && pane) el = pane.querySelector('[aria-current="page"]');
    if (!el && pane) el = pane.querySelector('.ac-chip.on') || pane.querySelector('.mech-keycap.is-focused');
    if (el && el.focus && document.activeElement !== el) el.focus({ preventScroll: true });
  }

  function viewPreference(name) {
    let items;
    try { items = new Set(JSON.parse(localStorage.getItem(name) || '[]')); }
    catch { items = new Set(); }
    return {
      has: id => items.has(id),
      toggle(id) {
        if (items.has(id)) items.delete(id);
        else items.add(id);
        try { localStorage.setItem(name, JSON.stringify([...items])); }
        catch { toast('Preference saved for this session only.', 'warn'); }
      },
    };
  }

  const hiddenApps = viewPreference('cloak.hiddenApps');
  const ignoredKeys = viewPreference('cloak.ignoredKeys');
  let showingHidden = false;

  function discoveryApps() {
    const all = state.scan?.apps || [];
    if (state.focusDiscovery) {
      showingHidden = hiddenApps.has(state.focusDiscovery);
      state.focusDiscovery = null;
    }
    const count = all.filter(app => hiddenApps.has(app.id)).length;
    if (!count) showingHidden = false;
    const button = $('show-hidden-apps');
    button.classList.toggle('hidden', !count);
    button.textContent = showingHidden ? 'Back to apps' : 'Show hidden apps (' + count + ')';
    return all.filter(app => hiddenApps.has(app.id) === showingHidden);
  }
  $('show-hidden-apps').addEventListener('click', () => {
    showingHidden = !showingHidden;
    filterDiscovery('all', 'all');
  });


  function filterDiscovery(status, tier) {
    state.acStatus = status;
    state.acTierFilter = tier;
    state.acBank = 0;
    renderAppConnect();
  }
  $('ac-endpoint-filter').addEventListener('change', e => filterDiscovery(state.acStatus, e.target.value));

  function acAppType(app) {
    const labels = acEndpointChips(app).filter(c => c.id !== 'technical');
    return labels.map(c => c.label.replace(' endpoint', '')).join(' · ') || 'Type unknown';
  }

  function acStatusLabel(status) {
    return { ready: 'Ready', partial: 'Partial', setup: 'Needs setup', account: 'Account only' }[status];
  }

  function discoveryBadge(app, badge = {}) {
    if (app.needsApproval) return 'Access required';
    if (app.accountOnly) return 'Account only';
    const keys = acFacts(app).keys.filter(isRealKey);
    const facts = coverageFacts(keys);
    if (facts.exposed) {
      badge.tone = 'risk';
      return facts.exposed + (facts.exposed === 1 ? ' key needs protection' : ' keys need protection');
    }
    if (!keys.length) return 'No keys configured';
    if (facts.protected === keys.length) {
      badge.tone = 'safe';
      return keys.length === 1 ? '1 key protected' : 'All ' + keys.length + ' keys protected';
    }
    return facts.paused ? 'Key disconnected' : 'Review keys';
  }

  function updateDiscoveryBadge(app, badge) {
    delete badge.dataset.tone;
    badge.textContent = state.acDeepJobs.get(app.id)?.status === 'running'
      ? 'Scanning…' : discoveryBadge(app, badge.dataset);
  }

  function acCoverage(app, detailed = false) {
    const status = discoveryStatus(app);
    const readiness = acReadiness(app);
    const total = app.missing || app.wiped ? 0 : readiness?.total;
    const ready = total ? Math.min(readiness.ready, total) : 0;
    const label = acStatusLabel(status);
    const box = document.createElement('span');
    box.className = detailed ? 'ac-coverage detailed' : 'ac-coverage';
    box.dataset.status = status;
    const row = document.createElement('span');
    row.className = 'ac-tally';
    const count = document.createElement('span');
    const badge = document.createElement('b');
    const summary = total ? ready + ' of ' + total + ' ready'
      : app.serviceKeys?.length ? app.serviceKeys.length + (app.serviceKeys.length === 1 ? ' service key' : ' service keys') + (app.serviceKeys.every(k => k.readOnly) ? ' · Read only' : '')
      : app.missing || app.wiped ? 'Review connection'
      : app.needsApproval ? 'Review folder'
      : !app.configs?.length && (app.state === 'detected' || app.tier === 'uncloak') ? 'Locate config' : 'No keys configured';
    if (detailed) {
      count.textContent = 'Configuration coverage';
      badge.textContent = total ? summary : label;
      row.append(count, badge);
    } else {
      updateDiscoveryBadge(app, badge);
      count.textContent = 'Setup';
      const value = document.createElement('span');
      value.textContent = total ? ready + ' / ' + total : status === 'account' ? 'Sign-in'
        : summary === 'No keys configured' ? 'Not started' : summary;
      row.append(badge, count, value);
    }
    const track = document.createElement('span');
    track.className = 'ac-track';
    const fill = document.createElement('i');
    fill.style.width = (total ? 100 * ready / total : 0) + '%';
    track.append(fill);
    if (detailed && !total) box.append(row);
    else box.append(row, track);
    return box;
  }

  function acViewVault(app, exposed = false) {
    state.openApps.add(app.id);
    showTab('vault');
    setFilter(null);
    if (exposed) setFilter('raw');
    requestAnimationFrame(() => {
      const row = document.querySelector('.dash-app[data-app="' + CSS.escape(app.id) + '"]');
      row?.scrollIntoView({ block: 'nearest' });
      row?.querySelector('button')?.focus({ preventScroll: true });
    });
  }

  function renderAppConnect(deckOnly = false) {
    if (!$('pane-apps')) return;
    const focusKey = acFocusKey(document.activeElement);
    const apps = discoveryApps();
    renderDiscoveryOverview(apps);
    const model = switchboardModel(apps, {
      autoFocus: true,
      focusedId: state.acOpenApp,
      status: state.acStatus,
      tierFilter: state.acTierFilter || 'all',
      bank: state.acBank,
    });
    state.acBank = model.banks.index;

    state.acOpenApp = model.deck?.id || null;
    if (deckOnly === true) {
      for (const pick of document.querySelectorAll('#pane-apps .keycap-pick')) {
        const selected = pick.dataset.app === state.acOpenApp;
        pick.setAttribute('aria-pressed', String(selected));
        pick.parentElement.classList.toggle('is-focused', selected);
      }
      renderDiscoveryDeck(apps, model);
      acRestoreFocus(focusKey);
      return;
    }
    for (const id of [...state.acSelected]) if (!state.scan?.apps?.some(a => a.id === id && !a.missing)) state.acSelected.delete(id);

    renderAcMagnet();
    renderAcConveyor();

    // "New apps since last scan" (owner add 2026-11-27): a quiet one-line alert.
    const newNote = $('ac-new-apps');
    if (newNote) {
      const fresh = (state.scan && state.scan.newApps) || [];
      if (fresh.length) {
        newNote.classList.remove('hidden');
        newNote.textContent = fresh.length + ' new app' + (fresh.length === 1 ? '' : 's')
          + ' since last scan: ' + fresh.map(a => a.name).join(', ');
      } else {
        newNote.classList.add('hidden');
        newNote.textContent = '';
      }
    }

    const endpoint = $('ac-endpoint-filter');
    endpoint.replaceChildren(...model.chips.map(c => new Option(
      (c.id === 'all' ? 'All endpoint types' : c.label) + ' (' + c.count + ')', c.id, false, c.active)));
    const groups = { all: 'All apps', ready: 'Ready', partial: 'Partial', setup: 'Needs setup', account: 'Account only' };
    const counts = { all: 0, ready: 0, partial: 0, setup: 0, account: 0 };
    for (const app of apps) {
      if (state.acTierFilter !== 'all' && !acEndpointChips(app).some(c => c.id === state.acTierFilter)) continue;
      counts.all++;
      counts[discoveryStatus(app)]++;
    }
    const chipsWrap = document.querySelector('#pane-apps .ac-tier-chips');
    const summary = $('discovery-summary');
    summary.hidden = !!model.deck;
    summary.textContent = '';
    chipsWrap.textContent = '';
    for (const [id, label] of Object.entries(groups)) {
      const row = document.createElement('div');
      const count = document.createElement('strong');
      count.textContent = String(counts[id]);
      row.append(label, count);
      summary.appendChild(row);
      if (id === 'account' && !counts.account && state.acStatus !== id) continue;
      const active = state.acStatus === id;
      const btn = mkBtn(label + ' ' + counts[id], 'ac-chip' + (active ? ' on' : ''), () => filterDiscovery(id, state.acTierFilter));
      btn.dataset.tier = id;
      btn.setAttribute('aria-pressed', String(active));
      chipsWrap.appendChild(btn);
    }
    document.querySelector('#toggle-discovery .ac-count').textContent = apps.length + ' apps';

    const bed = document.querySelector('#pane-apps .ac-switchboard');
    if (bed) {
      bed.textContent = '';
      // Honest states: before the first scan resolves there is no
      // list yet, so never print "no apps found"; a filter with no match says so.
      const loading = !state.scan && !state.scanError;
      bed.setAttribute('aria-busy', String(loading));
      if (!apps.length || !model.keycaps.length) {
        const empty = document.createElement('div');
        empty.className = 'ac-empty';
        empty.setAttribute('role', 'status');
        if (loading) {
          empty.textContent = 'Scanning installed apps…';
        } else if (!apps.length && state.scanError) {
          empty.textContent = 'Scan failed: ' + state.scanError + ' ';
          const retry = document.createElement('button');
          retry.type = 'button';
          retry.className = 'secondary small';
          retry.textContent = 'Rescan';
          retry.addEventListener('click', () => void loadMatrix());
          empty.appendChild(retry);
        } else if (!apps.length) {
          empty.textContent = 'No installed app configs found.';
        } else {
          empty.textContent = 'No apps in this filter. ';
          const all = document.createElement('button');
          all.type = 'button';
          all.className = 'secondary small';
          all.textContent = 'Show all';
          all.addEventListener('click', () => filterDiscovery('all', 'all'));
          empty.appendChild(all);
        }
        bed.appendChild(empty);
      }
      const wave = acWave; // a bank switch lands the caps as a domino wave
      acWave = false;
      model.banks.slots.forEach((k, slot) => {
        // Slot 0 of every bank is the add tile (owner add-and-reload 2026-12-01):
        // same tile chrome as an app keycap, its only action opens the add-app popup.
        if (k.add) {
          const addTile = document.createElement('div');
          addTile.setAttribute('role', 'button');
          addTile.setAttribute('tabindex', '0');
          addTile.className = 'mech-keycap mech-keycap-add' + (wave ? ' domino-in' : '');
          if (wave) addTile.style.animationDelay = (slot * 9) + 'ms';
          addTile.title = 'Add an app';
          addTile.setAttribute('aria-label', 'Add an app');
          const plus = document.createElement('div');
          plus.className = 'keycap-add-plus';
          plus.setAttribute('aria-hidden', 'true');
          plus.textContent = '+';
          const addName = document.createElement('div');
          addName.className = 'keycap-name';
          addName.textContent = 'Add an app';
          addTile.append(plus, addName);
          addTile.addEventListener('click', () => acOpenAddPopup());
          addTile.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); acOpenAddPopup(); }
          });
          bed.appendChild(addTile);
          return;
        }
        const app = apps.find(a => a.id === k.id);
        const b = document.createElement('div');
        b.className = 'mech-keycap' + (k.ghost ? ' ghost' : '') + (k.id === state.acOpenApp ? ' is-focused' : '') + (wave ? ' domino-in' : '');
        if (wave) b.style.animationDelay = (slot * 9) + 'ms';
        const activate = () => {
          state.acOpenApp = k.id;
          if ($('discovery-body').inert) setOverview('apps');
          renderAppConnect(true);
        };
        const pick = mkBtn('', 'keycap-pick', () => {
          activate();
          if (matchMedia('(max-width: 1080px)').matches) {
            $('tile-overview').scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth' });
          }
        }, 'View ' + k.name);
        pick.dataset.app = k.id;
        pick.setAttribute('aria-pressed', String(k.id === state.acOpenApp));
        pick.setAttribute('aria-controls', 'discovery-body');
        const top = document.createElement('span');
        top.className = 'keycap-top';
        const img = document.createElement('img');
        img.className = 'ac-app-icon';
        img.src = acIconSrc(k.icon);
        img.alt = '';
        img.draggable = false;
        const idw = document.createElement('span');
        idw.className = 'keycap-id';
        const name = document.createElement('strong');
        name.className = 'keycap-name';
        name.textContent = k.name;
        const type = document.createElement('span');
        type.className = 'keycap-meta';
        type.textContent = acAppType(app);
        idw.append(name, type);
        top.append(img, idw);
        pick.append(top, acCoverage(app));

        const menu = document.createElement('div');
        menu.className = 'ac-options';
        menu.popover = 'auto';
        const more = mkBtn('⋯', 'ac-more', () => {
          const rect = more.getBoundingClientRect();
          menu.style.left = Math.max(6, rect.right - 196) + 'px';
          menu.style.top = Math.max(6, Math.min(rect.bottom + 3, innerHeight - 150)) + 'px';
        }, 'More actions for ' + k.name);
        more.id = 'ac-more-' + k.id;
        more.setAttribute('aria-label', more.title);
        more.popoverTargetElement = menu;
        menu.append(mkBtn('Detail', '', () => {
          menu.hidePopover();
          state.acTechnicalOpen.add(k.id);
          activate();
          const details = document.querySelector('.deck-technical');
          details.querySelector('summary').focus({ preventScroll: true });
          details.scrollIntoView({ block: 'nearest' });
        }));
        if (acFacts(app).keys.some(isRealKey)) menu.append(mkBtn('View keys in Vault', '', () => {
          menu.hidePopover();
          acViewVault(app);
        }));
        const trash = document.createElement('button');
        trash.type = 'button';
        trash.className = 'ac-trash';
        trash.title = app.missing
          ? 'Forget ' + app.name + ' and review the effect on saved keys'
          : 'Delete the cloak connection to ' + app.name + ' (its own key and URL come back)';
        trash.setAttribute('aria-label', app.missing ? 'Forget ' + app.name : 'Delete the cloak connection to ' + app.name);
        trash.innerHTML = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v5"/><path d="M14 11v5"/></svg>';
        trash.addEventListener('click', (e) => {
          e.stopPropagation();
          menu.hidePopover();
          const { cloaked } = acFacts(app);
          if (app.missing) {
            askConfirm('Forget ' + app.name + '? This removes its row and revokes its app references. Shared keys stay in Vault. Unshared legacy keys may be deleted.', () => acForget(app));
            return;
          }
          if (!cloaked.length) {
            setStatus('warn', app.name + ' has no cloak connection to remove.');
            return;
          }
          const paused = cloaked.filter(k => k.bindingId && k.origin !== 'consumer').length;
          const back = [
            paused < cloaked.length && 'Restore original keys and URLs to the app for ' + (cloaked.length - paused) + ' imported connections.',
            paused && 'Pause ' + paused + ' connections and keep their keys in the Vault.',
          ].filter(Boolean).join(' ');
          askConfirm('Disconnect ' + app.name + '? ' + back + ' The other apps keep the cloak.', () => acDisconnect(app, cloaked));
        });
        trash.append(app.missing ? 'Forget app' : 'Disconnect app');
        if (app.missing || acFacts(app).cloaked.length) menu.append(trash);
        menu.append(mkBtn(showingHidden ? 'Show app' : 'Hide app', '', () => {
          menu.hidePopover();
          hiddenApps.toggle(app.id);
          toast(app.name + (showingHidden ? ' visible again.' : ' hidden. Scans and protection are unchanged.'), 'ok');
          filterDiscovery('all', 'all');
        }));
        b.append(pick, more, menu);
        bed.appendChild(b);
      });
      // the frame never collapses: nine slots in every state,
      // so the grid does not jump when the scan lands
      for (let slot = model.banks.slots.length; slot < 9; slot++) {
        const empty = document.createElement('div');
        empty.className = 'mech-socket-empty';
        empty.innerHTML = '<span class="mech-socket-stem"></span>';
        bed.appendChild(empty);
      }
      bed.dataset.bankTotal = String(model.banks.total);
      if (!bed.dataset.wheelBound) {
        bed.dataset.wheelBound = '1';
        bed.addEventListener('wheel', (e) => {
          if (Number(bed.dataset.bankTotal || 0) <= 1) return;
          e.preventDefault();
          const now = Date.now();
          if (now - acWheelAt < 220) return;
          acWheelAt = now;
          acSetBank(state.acBank + (e.deltaY > 0 ? 1 : -1));
        }, { passive: false });
      }
    }

    renderDiscoveryDeck(apps, model);

    const rail = document.querySelector('#pane-apps .bank-rail');
    if (rail) {
      rail.textContent = '';
      const mkBankNav = (dir) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn-cream bank-nav';
        btn.disabled = model.banks.index + dir < 0 || model.banks.index + dir >= model.banks.total;
        btn.id = dir < 0 ? 'ac-prev' : 'ac-next';
        btn.setAttribute('aria-label', dir < 0 ? 'Previous page' : 'Next page');
        btn.textContent = dir < 0 ? '‹' : '›';
        btn.addEventListener('click', () => acSetBank(model.banks.index + dir));
        return btn;
      };
      const center = document.createElement('div');
      center.className = 'bank-center';
      for (const p of model.banks.pages) {
        if (p === '...') {
          const ell = document.createElement('span');
          ell.className = 'bank-ell';
          ell.textContent = '\u2026';
          center.appendChild(ell);
          continue;
        }
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'bank-btn ' + (p === model.banks.index ? 'cur' : 'idle');
        btn.textContent = String(p + 1);
        btn.id = 'ac-page-' + p;
        btn.setAttribute('aria-label', 'Page ' + (p + 1));
        if (p === model.banks.index) btn.setAttribute('aria-current', 'page');
        btn.addEventListener('click', () => {
          if (p !== model.banks.index) acSetBank(p);
        });
        center.appendChild(btn);
      }
      rail.append(mkBankNav(-1), center, mkBankNav(1));
    }

    acWrite.textContent = 'Install to your AI agent';
    acWrite.disabled = acInstallPending || !acSecret() || !state.acSelected.size;
    renderAcReceipt();
    acRestoreFocus(focusKey);
  }

  function renderDiscoveryOverview(apps) {
    const { tickable } = acLaneModel();
    const found = apps.filter(app => !app.missing && !app.wiped);
    const unavailable = found.filter(app => !tickable(app));
    const noAccess = unavailable.filter(app => app.needsApproval);
    const account = unavailable.filter(app => !app.needsApproval &&
      acEndpointChips(app).some(chip => chip.id === 'uncloak'));
    const noConfig = unavailable.filter(app => !noAccess.includes(app) && !account.includes(app) &&
      !app.configs?.length && !app.serviceKeys?.length);
    const other = unavailable.length - noAccess.length - account.length - noConfig.length;
    const hasScan = !!state.scan && !state.scanError;
    $('discovery-found').textContent = hasScan
      ? found.length + (found.length === 1 ? ' app' : ' apps') + ' found with'
      : state.scanError ? 'Scan failed. Open Discover Apps with' : 'Find apps with';
    for (const [id, count] of Object.entries({
      custom: found.filter(app => acEndpointChips(app).some(chip => chip.id === 'custom')).length,
      builtin: found.filter(app => acEndpointChips(app).some(chip => chip.id === 'builtin')).length,
      'no-support': unavailable.length,
      'no-config': noConfig.length,
      'no-access': noAccess.length,
      account: account.length,
      other,
    })) $('discovery-' + id).textContent = hasScan ? count : '—';
    $('discovery-other').hidden = $('discovery-other-label').hidden = !hasScan || !other;
  }

  function renderDiscoveryDeck(apps, model) {
    const deckEl = document.querySelector('#discovery-body .ac-deck');
    if (deckEl) {
      const deck = model.deck;
      const changed = deckEl.dataset.id !== (deck?.id || '');
      deckEl.dataset.id = deck?.id || '';
      if (changed) {
        $('discovery-body').scrollTop = 0;
        if (deck && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
          deckEl.animate([{ opacity: .55, transform: 'translateY(4px)' }, { opacity: 1, transform: 'none' }],
            { duration: 145, easing: 'ease-out' });
        }
      }
      deckEl.textContent = '';
      if (!deck) {
        deckEl.hidden = true;
      } else {
        deckEl.hidden = false;
        const app = apps.find(a => a.id === deck.id);
        const top = document.createElement('div');
        top.className = 'deck-top';
        const idw = document.createElement('div');
        idw.className = 'deck-id';
        idw.appendChild(acGlyphEl(app, 'deck-icon'));
        const deckName = document.createElement('div');
        deckName.className = 'deck-name';
        deckName.textContent = deck.name;
        const identity = document.createElement('div');
        identity.className = 'deck-identity';
        const type = document.createElement('div');
        type.className = 'deck-type';
        type.textContent = acAppType(app);
        identity.append(deckName, type);
        idw.append(identity);

        const stepper = document.createElement('div');
        stepper.className = 'deck-stepper';
        const pos = model.keycaps.findIndex(k2 => k2.id === deck.id);
        const total = model.keycaps.length || 1;
        const mkStep = (dir) => {
          const s = document.createElement('button');
          s.type = 'button';
          s.className = 'btn-oled';
          s.dataset.step = String(dir);
          s.textContent = dir < 0 ? '‹' : '›';
          s.disabled = total < 2;
          s.setAttribute('aria-label', dir < 0 ? 'Previous app' : 'Next app');
          s.addEventListener('click', () => {
            if (!model.keycaps.length) return;
            const nextPos = (pos + dir + model.keycaps.length) % model.keycaps.length;
            state.acOpenApp = model.keycaps[nextPos].id;
            const targetBank = Math.floor(nextPos / 8); // 8 apps per bank (slot 0 is __add__)
            const changed = targetBank !== state.acBank;
            state.acBank = targetBank;
            acWave = changed; // crossing a bank re-lands the caps as a domino wave
            renderAppConnect(!changed);
          });
          return s;
        };
        const idxEl = document.createElement('span');
        idxEl.className = 'idx';
        idxEl.textContent = (pos + 1) + ' / ' + total;
        stepper.append(mkStep(-1), idxEl, mkStep(1));
        top.append(idw, stepper);

        const grid = document.createElement('div');
        grid.className = 'deck-grid';
        const real = acFacts(app).keys.filter(isRealKey);
        const facts = coverageFacts(real);
        const lastScan = scannedSuffix(state.scan).replace(/^ · scanned (at )?/, '');
        for (const [label, value] of [
          ['Protected', facts.protected],
          ['Exposed', facts.exposed],
          ['Catalogue providers', app.builtinProviders ?? '—'],
          ...(app.serviceKeys?.length ? [['Service keys', app.serviceKeys.length],
            ['With supported routes', app.resolvedServiceKeys]] : []),
          ...(app.availableProviders != null ? [['Live service providers', app.availableProviders]] : []),
          ['Config files', app.missing ? '—' : app.configs?.length || '—'],
          ['Last scan', lastScan || '—'],
        ]) {
          const key = document.createElement('span');
          key.className = 'k';
          key.textContent = label;
          const val = document.createElement('span');
          val.className = 'v';
          val.textContent = value;
          grid.append(key, val);
        }
        deckEl.append(top, acCoverage(app, true), grid);
        const status = document.createElement('div');
        status.className = 'deck-status';
        // Keep cleanup restricted to wiped or missing apps.
        const reload = mkBtn('reload', 'btn-oled deck-reload', () => acReloadApp(deck.id),
          'Clean up Cloak\u2019s leftover state for ' + deck.name);
        reload.style.visibility = deck.wiped ? 'visible' : 'hidden';
        status.append(reload);
        if (state.acReloadNote && state.acReloadNote.id === deck.id) {
          const noteEl = document.createElement('span');
          noteEl.className = 'deck-reload-note';
          noteEl.textContent = state.acReloadNote.text;
          status.append(noteEl);
        }
        if (deck.wiped || status.children.length > 1) deckEl.appendChild(status);
        const actions = acDiscoveryActions(app);
        if (actions) deckEl.appendChild(actions);
        if (actions) {
          const next = document.createElement('div');
          next.className = 'deck-next';
          next.textContent = app.needsApproval ? 'Review the folder to check this app.'
            : app.accountOnly ? 'This app uses account sign-in.'
            : facts.paused ? 'Reconnect to resume routing through Cloak.'
            : facts.exposed ? facts.exposed + (facts.exposed === 1 ? ' key needs protection.' : ' keys need protection.')
            : app.serviceKeys?.some(k => !k.readOnly) ? 'Review active service keys in Vault.'
            : real.length ? 'Review individual connections in Vault.'
            : app.cloakEligibility?.installable ? 'Add a provider from Cloak Keys.' : 'Check the configuration before adding a key.';
          deckEl.insertBefore(next, actions);
          if (facts.paused && !app.needsApproval && !app.wiped) {
            actions.append(mkBtn('Reconnect', 'primary', () => acDisconnect(app, real.filter(k => k.disconnected), true)));
          }
        }
        if (actions && !app.wiped && !app.needsApproval && acLaneModel().tickable(app)) {
          const use = mkBtn(!real.length && app.cloakEligibility?.installable ? 'Add provider →' : 'Use in Cloak Keys →', 'primary', () => {
            const lane = acLaneModel();
            const target = lane.live.find(a => a.id === app.id);
            if (acInstallPending || !target || target.wiped || target.needsApproval || !lane.tickable(target)) return;
            state.acSelected.clear();
            state.acSelected.add(target.id);
            showComposerPane('task');
            renderAppConnect();
            acKey.focus({ preventScroll: true });
          }, 'Select ' + app.name + ' as the destination in Cloak Keys');
          use.id = 'ac-use-app';
          const scope = document.createElement('small');
          scope.textContent = app.cloakEligibility?.installable ? 'Can add a provider' : 'Existing providers only. Add new providers in ' + app.name + ' first.';
          use.title += '. ' + scope.textContent;
          actions.append(use);
        }
        const technical = document.createElement('details');
        technical.className = 'deck-technical';
        technical.open = state.acTechnicalOpen.has(app.id);
        technical.addEventListener('toggle', () => {
          if (!technical.isConnected) return;
          if (technical.open) state.acTechnicalOpen.add(app.id);
          else state.acTechnicalOpen.delete(app.id);
        });
        const technicalSummary = document.createElement('summary');
        technicalSummary.id = 'ac-technical-summary';
        const providerText = discoveryDetails(app);
        technicalSummary.textContent = 'Detail';
        const excluded = document.createElement('pre');
        excluded.textContent = deck.technicalDetails;
        const providerDetails = document.createElement('pre');
        providerDetails.id = 'ac-deep-provider-details';
        providerDetails.className = 'deck-provider-details';
        providerDetails.textContent = providerText;
        providerDetails.hidden = !providerText;
        technical.append(technicalSummary, excluded, providerDetails);
        const dock = document.createElement('div');
        dock.className = 'deck-dock';
        const paths = app.missing ? [] : (app.configs || []).map(c => c.path || c.file || c.rel).filter(Boolean);
        if (paths.length) technical.append(mkBtn('Copy paths', 'btn-oled small', () => acCopyText(paths.join('\n'))));
        dock.append(technical);
        if (acFacts(app).keys.some(isRealKey)) {
          const view = mkBtn(facts.exposed ? 'Review keys ↗' : 'View in Vault ↗', 'deck-vault', () => acViewVault(app, facts.exposed > 0));
          view.id = 'ac-view-vault';
          dock.append(view);
        }
        deckEl.append(dock);
      }
    }
  }

  function acResolvedProtocol(picked, upstreamUrl, endpointUrl) {
    const endpoint = resolveProtocol({ url: endpointUrl || upstreamUrl });
    if (endpoint.protocol) return endpoint.protocol;
    const hints = new Set();
    const selectedUrls = new Map();
    for (const app of picked) for (const key of acFacts(app).keys) {
      const selected = key.apiProtocol;
      if (!selected || !key.cloakEligibility?.ready) continue;
      const hint = resolveProtocol({ url: key.baseUrl, selected });
      if (!selectedUrls.has(selected)) selectedUrls.set(selected, resolveProtocol({ url: upstreamUrl, selected }).baseUrl);
      if (hint.baseUrl && hint.baseUrl === selectedUrls.get(selected)) hints.add(selected);
    }
    return hints.size === 1 ? [...hints][0] : null;
  }

  function acReceiptData() {
    const apps = (state.scan && state.scan.apps) || [];
    const picked = [...state.acSelected].map(id => apps.find(a => a.id === id)).filter(Boolean);
    const keys = picked.length ? acFacts(picked[0]).keys.filter(k => !k.readOnly && k.cloakEligibility?.ready !== false) : [];
    const endpoint = acEndpoint.value.trim();
    const raw = !endpoint && picked.length === 1 && keys.length === 1 ? keys[0] : {};
    const typed = acNameValue.trim();
    const providerId = typed || endpoint ? customProviderId(typed, endpoint) : raw.providerBlock || raw.provider || '';
    const url = endpoint || raw.baseUrl || '';
    const resolved = resolveProtocol({ url });
    const upstreamUrl = resolved.baseUrl || url;
    const protocol = acProtocol.value && acProtocol.value !== 'auto'
      ? acProtocol.value : acResolvedProtocol(picked, upstreamUrl, endpoint) || 'auto';
    const matches = picked.map(app => builtinMatches(app, upstreamUrl));
    const first = matches[0]?.[0];
    const fixed = first && matches.every(rows => rows.length === 1 && rows[0].id === first.id && rows[0].name === first.name);
    const labels = matches.map((rows, i) => rows.length === 1 ? picked[i].name + ' · ' + rows[0].name + ' (Built-in)'
      : rows.length > 1 ? picked[i].name + ' · Multiple matches' : '').filter(Boolean);
    if (URL.canParse(upstreamUrl)) {
      const host = new URL(upstreamUrl).hostname;
      for (const app of picked) {
        if (app.serviceKeys?.some(key => key.hosts.includes(host))) labels.push(app.name + ' · Service key on this host');
      }
    }
    const protocols = new Set(matches.flat().map(t => t.protocol).filter(Boolean));
    return { picked, fixed, labels, providerId: fixed ? first.id : providerId,
      providerName: fixed ? first.name : typed || raw.providerName || providerId || '',
      upstreamUrl, protocol: !acProtocol.value && protocols.size === 1 ? [...protocols][0] : protocol, modelId: acModel.value.trim(), baseUrl: upstreamUrl ? acProxyBase(upstreamUrl) : '' };
  }

  function renderAcReceipt() {
    if (!acReceipt) return;
    const restoreNameFocus = document.activeElement?.id === 'ac-prov-name';
    const nameSelection = restoreNameFocus ? [document.activeElement.selectionStart, document.activeElement.selectionEnd, document.activeElement.selectionDirection] : null;
    const secret = acSecret();
    const { picked, fixed, labels, providerId, providerName, baseUrl, upstreamUrl, protocol } = acReceiptData();
    if (acProtocol.options?.[0]) {
      acProtocol.options[0].textContent = protocol === 'anthropic' ? 'Auto · Anthropic Messages'
        : protocol === 'openai' ? 'Auto · OpenAI-compatible' : protocol === 'gemini' ? 'Gemini · Unsupported'
          : upstreamUrl ? 'Auto · Check app' : 'Auto';
    }
    acReceipt.textContent = '';

    const nameDt = document.createElement('dt');
    nameDt.textContent = 'name';
    const nameDd = document.createElement('dd');
    const nameInput = document.createElement('input');
    nameInput.className = 'prov-name';
    nameInput.id = 'ac-prov-name';
    nameInput.type = 'text';
    nameInput.spellcheck = false;
    nameInput.autocomplete = 'off';
    nameInput.setAttribute('aria-label', 'Provider name');
    nameInput.value = providerName;
    nameInput.readOnly = !!fixed;
    nameInput.placeholder = providerId || 'Provider name';
    const fitName = () => { nameInput.style.width = Math.max(14, (nameInput.value || nameInput.placeholder).length + 1) + 'ch'; };
    nameInput.addEventListener('input', () => {
      acNameValue = nameInput.value;
      fitName();
      const idRow = acReceipt.children[3];
      if (idRow) {
        const currentId = acReceiptData().providerId;
        idRow.textContent = currentId || '—';
        idRow.classList.toggle('dim', !currentId);
      }
    });
    nameInput.addEventListener('blur', () => {
      if (!nameInput.value.trim()) {
        acNameValue = '';
        nameInput.value = acReceiptData().providerName;
        fitName();
      }
    });
    nameDd.appendChild(nameInput);
    if (labels.length) {
      const hint = document.createElement('span');
      hint.className = 'dim';
      hint.textContent = fixed ? ' · Built-in' : ' · ' + labels.join(' · ');
      nameDd.appendChild(hint);
    }
    acReceipt.append(nameDt, nameDd);
    fitName();

    const rows = [
      ['provider id', providerId || '—', !providerId],
      ['base_url', baseUrl || '—', !baseUrl],
      ['reference', acReferenceDisplay(secret), !secret],
    ];
    for (const [label, value, dim] of rows) {
      const dt = document.createElement('dt');
      dt.textContent = label;
      const dd = document.createElement('dd');
      if (dim) dd.classList.add('dim');
      if (label === 'reference') dd.classList.add('ref');
      dd.textContent = value;
      acReceipt.append(dt, dd);
    }
    if (restoreNameFocus) {
      const replacement = $('ac-prov-name');
      replacement.focus({ preventScroll: true });
      replacement.setSelectionRange(...nameSelection);
    }
  }
  async function acWriteToApps() {
    const key = acKey ? acKey.value.trim() : '';
    const lane = acLaneModel();
    const apps = lane.live.filter(app => state.acSelected.has(app.id) && lane.tickable(app)).map(app => app.id);
    const captureId = !key && state.acCapture?.captureId;
    if (captureId && !acEndpoint.value.trim()) return setStatus('warn', 'Enter a provider endpoint first.');
    if (!captureId && (!key || isReference(key))) { setStatus('warn', 'Paste the plain-text key and its endpoint first.'); if (acKey) acKey.focus(); return; }
    if (!apps.length) { setStatus('warn', 'Pick at least one app that should receive this key.'); return; }
    if (acInstallPending) return;
    const snapshot = { key, modelId: acModel.value.trim(), protocol: acProtocol.value, endpoint: acEndpoint.value.trim(), name: acNameValue.trim(), apps };
    if (resolveProtocol({ url: snapshot.endpoint }).protocol === 'gemini') {
      setStatus('warn', 'Gemini Native is not supported here. Use an OpenAI-compatible or Anthropic Messages endpoint.');
      return;
    }
    acInstallPending = true;
    acWrite.disabled = true;
    try {
      const submit = (apps, confirmReplacement) => api('/admin/apps/cloak-pick', {
        method: 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ ...(captureId ? { captureId } : { value: snapshot.key }), name: snapshot.name || undefined,
          modelId: snapshot.modelId || undefined, upstreamUrl: snapshot.endpoint || undefined, protocol: snapshot.protocol || (snapshot.endpoint ? 'auto' : undefined), apps, confirmReplacement }),
      });
      const res = await submit(snapshot.apps);
      if (!res.ok) {
        const hint = res.body && res.body.hint ? ' — ' + res.body.hint : '';
        setStatus('error', 'Write failed: ' + ((res.body && res.body.error) || ('HTTP ' + res.status)) + hint + '. Nothing was written.', 'Install failed. Check the details in Cloak Keys.');
        return;
      }
      const body = res.body;
      let latestScan = body.scan;
      let receiptId = body.historyEventId;
      const appsById = new Map((state.scan?.apps || []).map(app => [app.id, app.name]));
      const unchanged = () => snapshot.modelId === acModel.value.trim() && snapshot.protocol === acProtocol.value && snapshot.key === acKey.value.trim() && snapshot.endpoint === acEndpoint.value.trim()
        && snapshot.name === acNameValue.trim() && snapshot.apps.length === state.acSelected.size
        && snapshot.apps.every(id => state.acSelected.has(id));
      for (const result of body.results || []) {
        if (result.error !== 'confirmation-required' || !snapshot.apps.includes(result.app)) continue;
        const { app, providerId, confirmationToken: token } = result;
        const name = result.appName || appsById.get(app) || app;
        const accepted = unchanged() && await new Promise(resolve => askConfirm(
          'Replace the existing key for ' + providerId + ' in ' + name + '? This changes the key the app uses.',
          () => resolve(true), () => resolve(false)));
        if (!accepted || !unchanged()) {
          result.detail = 'The existing key was kept.';
          continue;
        }
        try {
          const retry = await submit([app], { app, providerId, token });
          latestScan = retry.ok ? retry.body.scan : null;
          if (retry.body?.historyEventId) receiptId = retry.body.historyEventId;
          const updated = retry.ok && retry.body.results?.find(row => row.app === app);
          if (updated && updated.error !== 'confirmation-required') Object.assign(result, updated, { detail: updated.detail, error: updated.error });
          else result.detail = 'Check the current app settings before trying again.';
        } catch { latestScan = null; result.detail = 'Could not confirm the change. Rescan the app.'; }
      }
      const outcomes = new Map();
      for (const result of body.results || []) {
        const group = outcomes.get(result.app) || { successes: [], issues: [] };
        if (result.status === 'inserted' || result.status === 'cloaked') group.successes.push(result.status);
        else if (result.status === 'already-cloaked') group.successes.push('already');
        else group.issues.push({ status: result.status, detail: result.detail || result.error || 'No reason was provided.' });
        outcomes.set(result.app, group);
      }
      const failedIds = new Set((body.results || []).filter(r => !['inserted', 'cloaked', 'already-cloaked'].includes(r.status)).map(r => r.app));
      const resultIds = new Set((body.results || []).map(r => r.app));
      const successfulIds = new Set(snapshot.apps.filter(id => resultIds.has(id) && !failedIds.has(id)));
      const selectionUnchanged = unchanged();
      if (selectionUnchanged) for (const appId of successfulIds) state.acSelected.delete(appId);
      const summary = snapshot.apps.map(id => {
        const name = appsById.get(id) || id;
        const group = outcomes.get(id);
        if (!group) return name + ': failed — no result was returned.';
        const parts = [];
        if (group.successes.includes('inserted')) parts.push('installed · awaiting connection');
        else if (group.successes.includes('cloaked')) parts.push('installed');
        if (group.successes.includes('already')) parts.push('already configured');
        for (const issue of group.issues) parts.push((issue.status || 'failed') + ' — ' + issue.detail);
        return name + ': ' + parts.join('; ');
      });
      const hasIssue = snapshot.apps.some(id => !successfulIds.has(id));
      if (!hasIssue && selectionUnchanged && snapshot.modelId === acModel.value.trim() && snapshot.protocol === acProtocol.value && snapshot.key === acKey.value.trim() && snapshot.endpoint === acEndpoint.value.trim() && snapshot.name === acNameValue.trim()) {
        acKey.value = '';
        if (captureId) { state.acCapture = null; acKey.placeholder = 'sk-…'; }
        clearModels();
        state.acSelected.clear();
        setKeyMasked(true);
      }
      renderAppConnect();
      if (body.credentialId) summary.unshift('Key saved in Vault');
      setStatus(hasIssue ? 'warn' : 'cloaked', summary.join('\n'), null);
      toast(summary.join(' · '), hasIssue ? 'warn' : 'ok', receiptId
        ? { actionLabel: 'History → details', actionFn: () => void openHistoryReceipt(receiptId) } : undefined);
      void loadMatrix({ scan: latestScan });
    } catch (e) {
      setStatus('error', e && e.message ? 'Service unreachable or credential save failed — ' + e.message : 'Service unreachable — nothing was written.', 'Could not confirm installation. Check Vault before retrying.');
    } finally {
      acInstallPending = false;
      acWrite.disabled = !acSecret() || !state.acSelected.size;
    }
  }

  function acHandoffText(secret, names, providerName, providerId, baseUrl, handoff = {}) {
    const apps = (handoff.apps || []).map(app => `- ${app.name || app.id}: ${app.reference || 'reference assigned during install'}`);
    const appLines = apps.length ? apps : names.map(name => `- ${name}: reference assigned during install`);
    return `Cloak setup for: ${names.join(', ')}\nProvider name: ${providerName || providerId}\nProvider ID: ${providerId}\nProtocol: ${handoff.protocol || 'auto'}\nModel: ${handoff.modelId || '(selected app model)'}\nProxy URL: ${handoff.proxyUrl || baseUrl}\nVault reference: ${secret.reference}\nHandoff ID: ${handoff.handoffId || '(not available)'}\nApp destinations and references:\n${appLines.join('\n')}\n\nInstruction for the receiving AI agent:\nUse only the approved handoff scope above. Configure the listed apps through the Cloak MCP tools, using each app's own reference; do not install into any other app. Do not request, reveal, log, or write the real API key, and do not read consumer config values. Call cloak_verify_consumer after installation and report only app, reference, protocol, model, proxy URL, and verification status.`;
  }

  const acCloakOnly = $('btn-ac-cloak-only');
  if (acCloakOnly) acCloakOnly.addEventListener('click', async () => {
    const key = acKey ? acKey.value.trim() : '';
    if (!state.acCapture && (!key || isReference(key))) { setStatus('warn', 'Paste the plain-text key first, not a Cloak reference.'); if (acKey) acKey.focus(); return; }
    const receipt = acReceiptData();
    const selected = receipt.picked;
    if (!receipt.upstreamUrl || !receipt.baseUrl) { setStatus('warn', 'Enter a provider endpoint before copying the handoff.'); return; }
    if (!selected.length) { setStatus('warn', 'Pick at least one app for the handoff.'); return; }
    acCloakOnly.disabled = state.copyingHandoff = true;
    let secret;
    try { secret = await acSaveKey(key, { name: acNameValue.trim() || undefined, provider: receipt.providerId || undefined, upstreamUrl: receipt.upstreamUrl }); }
    catch (e) {
      setStatus('error', 'Could not vault the key — ' + ((e && e.message) || 'Cloak service unavailable.'), 'Could not save the key. Check the Cloak service.');
      acCloakOnly.disabled = state.copyingHandoff = false;
      return;
    }
    try {
      if (secret.note && secret.note.startsWith('already-bound:')) {
        setStatus('warn', 'This credential is already bound to a different destination. Nothing was copied.');
        return;
      }
      const handoffRes = await api('/admin/history/handoff', { method: 'POST', headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ credentialId: secret.id, saveProof: secret.saveProof, apps: selected.map(app => app.id), providerId: receipt.providerId,
          providerName: receipt.providerName, protocol: receipt.protocol, modelId: receipt.modelId || undefined,
          upstreamUrl: receipt.upstreamUrl, proxyUrl: receipt.baseUrl }) });
      if (!handoffRes.ok || !handoffRes.body?.handoffId) throw new Error(handoffRes.body?.error || 'Could not save the approved handoff scope.');
      const text = acHandoffText(secret, selected.map(app => app.name), receipt.providerName, receipt.providerId, receipt.baseUrl, handoffRes.body);
      await navigator.clipboard.writeText(text);
      const ack = await api('/admin/history/handoff/copied', { method: 'POST', headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ handoffId: handoffRes.body.handoffId }) }).catch(() => null);
      setStatus('cloaked', 'Cloak setup instructions copied for ' + selected.map(app => app.name).join(', ') + '.', null);
      if (ack?.ok && ack.body?.historyEventId) {
        toast('Setup handoff copied. App configurations were not changed.', 'ok', {
          actionLabel: 'History → details', actionFn: () => void openHistoryReceipt(ack.body.historyEventId),
        });
      } else {
        toast('Setup handoff copied, but its activity receipt could not be saved.', 'warn');
      }
    } catch (e) {
      setStatus('error', e && e.name === 'NotAllowedError' ? 'Clipboard permission denied — the key remains safely vaulted; try copying again.' : 'Could not copy the Cloak handoff. The key remains safely vaulted.' + (e && e.message ? ' ' + e.message : ''), 'Key saved in Vault. Setup instructions were not copied.');
    } finally { acCloakOnly.disabled = state.copyingHandoff = false; }
  });

  async function acDisconnect(app, keys, reconnect = false) {
    const action = reconnect ? 'Reconnect' : 'Disconnect';
    let done = 0, paused = 0;
    const summary = () => app.name + (reconnect ? ': ' + done + ' awaiting connection.' :
      ': ' + (done - paused) + ' restored to app, ' + paused + ' paused in Vault.');
    for (const k of keys) {
      let res;
      try {
        res = await api(reconnect ? '/admin/apps/reconnect' : '/admin/apps/uncloak', {
          method: 'POST',
          headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify({ app: app.id, keyId: k.keyId, file: k.file, context: k.context,
            targetId: k.targetId, disconnect: !reconnect }),
        });
      } catch {
        setStatus('error', summary() + ' Service unreachable. Check Vault.');
        return loadMatrix({ force: true });
      }
      if (!res.ok) {
        setStatus('error', summary() + ' ' + action + ' failed. ' + (res.body?.detail || res.body?.error || 'HTTP ' + res.status), summary() + ' ' + action + ' failed. Check Vault.');
        return loadMatrix({ force: true });
      }
      done++;
      if (k.bindingId && k.origin !== 'consumer') paused++;
      if (res.body && res.body.credentialKept === false) {
        state.storedSecrets = state.storedSecrets.filter(s => s.reference !== k.reference);
      }
    }
    setStatus('cloaked', summary());
    await loadMatrix({ force: true });
  }

  // ---- Confirm before any destructive App Connect action --------------------------------
  let acConfirmAction = null;
  function askConfirm(text, fn, cancel) {
    const dlg = $('ac-dialog');
    if (!dlg) return cancel?.();
    if (acConfirmAction) closeAcConfirm();
    const action = text.match(/^(Repair|Forget|Disconnect|Remove|Delete|Replace|Reconnect|Restore)\b/)?.[1];
    $('btn-ac-confirm').textContent = action || (text.includes('local OpenCode') ? 'Allow scan' : 'Continue');
    $('ac-dialog-text').textContent = text;
    acConfirmAction = { fn, cancel };
    dlg.classList.remove('hidden');
    dlg.showModal();
    $('btn-ac-cancel').focus();
  }
  function closeAcConfirm() {
    const dlg = $('ac-dialog');
    if (dlg) { dlg.close(); dlg.classList.add('hidden'); }
    const pending = acConfirmAction;
    acConfirmAction = null;
    pending?.cancel?.();
  }
  $('btn-ac-cancel').addEventListener('click', closeAcConfirm);
  $('btn-ac-confirm').addEventListener('click', () => {
    const fn = acConfirmAction?.fn;
    acConfirmAction = null;
    closeAcConfirm();
    if (fn) void fn();
  });
  $('ac-dialog').addEventListener('cancel', ev => { ev.preventDefault(); closeAcConfirm(); });

  const restoreSwitch = $('restore-connections');
  restoreSwitch?.addEventListener('click', () => {
    askConfirm('Restore the real keys and endpoints in all connected apps? This may write plain-text keys. The Vault is kept and these connections will stop using Cloak.', async () => {
      const result = $('restore-result');
      restoreSwitch.disabled = true;
      result.textContent = 'Restoring connections…';
      let completed = false;
      try {
        const res = await api('/admin/apps/restore-connections', { method: 'POST', headers: authHeaders() });
        completed = res.ok && res.body?.ok === true;
        if (completed) {
          restoreSwitch.setAttribute('aria-checked', 'true');
          result.textContent = 'Restored. Reload any connected app that keeps its settings in memory.';
        } else {
          result.textContent = res.body?.messages?.join(' ') || 'Restore did not complete. Check the service and try again.';
        }
      } catch {
        result.textContent = 'Could not verify the result. Reopen Cloak and review the remaining connections before retrying.';
      } finally {
        restoreSwitch.disabled = completed;
        await loadMatrix({ force: true }).catch(() => {});
      }
    });
  });

  async function acForget(app) {
    let res;
    try {
      res = await api('/admin/apps/forget', {
        method: 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ app: app.id }),
      });
    } catch {
      setStatus('error', 'Service unreachable — ' + app.name + ' was not forgotten.');
      return;
    }
    if (!res.ok) {
      setStatus('error', 'Forget failed: ' + ((res.body && res.body.error) || ('HTTP ' + res.status)) + '.', 'Could not forget this app. Try again.');
      return;
    }
    const d = res.body || {};
    const keys = d.deleted ? ' ' + d.deleted + ' Vault key' + (d.deleted === 1 ? '' : 's') + ' deleted.' : ' No Vault keys deleted.';
    const kept = d.kept ? ' ' + d.kept + ' kept in Vault.' : '';
    setStatus('cloaked', 'Forgot ' + app.name + '.' + keys + kept);
    await loadMatrix();
  }

  // ---- Composer subtabs: Task composer / App Connect -----------------------------------
  // Keep the grid level with the composer without measuring during a scan.
  new ResizeObserver(([entry]) => {
    const height = entry.contentRect.height;
    if (height > 0) $('pane-apps').style.setProperty('--composer-height', height + 'px');
  }).observe($('pane-composer'));

  function setOverview(action) {
    const root = $('tile-overview');
    const current = root.dataset.open;
    const next = overviewState(current, action, root.dataset.restoreOverview);
    const diagnostics = next === 'diagnostics';
    if (diagnostics && current !== next) {
      root.dataset.restoreOverview = current === 'protection' || current === 'discovery'
        ? current : $('pane-apps').hidden ? 'protection' : 'discovery';
    }
    root.dataset.open = next;
    for (const name of ['protection', 'discovery']) {
      const open = next === name || next === 'both';
      $(name + '-body').inert = !open;
      $('toggle-' + name).setAttribute('aria-expanded', String(open));
    }
    $('diag-card').classList.toggle('hidden', !diagnostics);
    const button = $('btn-diagnostics');
    button.setAttribute('aria-expanded', String(diagnostics));
    button.textContent = diagnostics ? 'Hide diagnostics' : 'Run diagnostics';
  }
  for (const name of ['protection', 'discovery']) {
    $('toggle-' + name).addEventListener('click', () => setOverview(name));
  }

  function showComposerPane(which) {
    setOverview(which === 'apps' ? 'apps' : 'keys');
    const task = which !== 'apps';
    const paneTask = $('pane-composer');
    const paneApps = $('pane-apps');
    if (paneTask) paneTask.hidden = !task;
    if (paneApps) paneApps.hidden = task;
    $('discovery-panel').classList.toggle('shows-app-detail', !task);
    document.querySelector('#toggle-discovery .ac-count').hidden = task;
    for (const [id, on] of [['tab-composer', task], ['tab-apps', !task]]) {
      const b = $(id);
      if (!b) continue;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', String(on));
    }
  }
  $('tab-composer').addEventListener('click', () => showComposerPane('task'));
  for (const id of ['discovery-open-scan', 'discovery-full-review']) {
    $(id).addEventListener('click', () => {
      $('tab-apps').click();
      $('tab-apps').focus();
    });
  }
  $('tab-apps').addEventListener('click', () => {
    renderAppConnect();
    showComposerPane('apps');
    if (state.apiToken) {
      scanReload.request();
      void acLoadDeepJobs();
    }
  });

  $('btn-ac-write').addEventListener('click', () => void acWriteToApps());
  let modelRevision = 0;
  function clearModels() {
    modelRevision++;
    acModels.replaceChildren();
    acModel.value = '';
  }
  acKey.addEventListener('input', clearModels);
  acProtocol.addEventListener('change', clearModels);
  findModels.addEventListener('click', async () => {
    const value = acKey.value.trim(), upstreamUrl = acEndpoint.value.trim();
    const captureId = !value && state.acCapture?.captureId;
    if ((!value && !captureId) || !upstreamUrl) return setStatus('warn', 'Enter a key and endpoint first.');
    const revision = modelRevision;
    findModels.disabled = true;
    findModels.textContent = 'Loading…';
    try {
      const res = await api('/admin/apps/models', {
        method: 'POST', headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ ...(captureId ? { captureId } : { value }), upstreamUrl, protocol: acProtocol.value || 'auto' }),
      });
      if (revision !== modelRevision) return;
      if (res.body?.error === 'protocol-required') return setStatus('warn', 'Choose an API protocol first.');
      if (!res.ok) throw new Error();
      acModels.replaceChildren(...res.body.models.map(id => new Option(id, id)));
      if (!res.body.models.length) return setStatus('warn', 'No models listed. Enter a model ID manually.');
      acModel.focus();
      setStatus('idle', res.body.models.length + ' models found. Choose one in Model ID.');
    } catch {
      if (revision === modelRevision) setStatus('warn', 'Could not list models. Enter a model ID manually.');
    } finally {
      findModels.disabled = false;
      findModels.textContent = 'Find models';
    }
  });
  acEndpoint.addEventListener('input', () => {
    clearModels();
    acProtocol.value = '';
    renderAcReceipt();
  });
  acProtocol.addEventListener('change', () => renderAcReceipt());
  acKey.addEventListener('input', (event) => {
    if (state.acCapture) { state.acCapture = null; acKey.placeholder = 'sk-…'; }
    renderAcReceipt();
    acWrite.disabled = acInstallPending || !acSecret() || !state.acSelected.size;
    if (event.inputType === 'insertFromPaste') debouncedAcAutoCloak(acKey.value.trim());
    else debouncedAcAutoCloak(null);
  });

  // A11 (audit 2026-11-28, finding F05-2): the pasted key is masked by default so it is not
  // legible on screen, on a screen share, or in a screenshot. The reveal is explicit and
  // keyboard reachable; it only flips the field's rendering type, never the value the rest
  // of the page reads (acSecret/auto-cloak see the same string either way).
  // the eye button is gone; the field itself is the reveal control.
  // Hover shows the key in place, leaving or blurring masks it again. The reveal only
  // flips the field's rendering type, never the value the rest of the page reads.
  function setKeyMasked(masked) {
    if (!acKey) return;
    acKey.type = masked ? 'password' : 'text';
  }
  if (acKey) {
    // the hover state lives in a flag rather than a :hover query at paste time, so the
    // paste handler never depends on a CSS state lookup inside the event.
    let keyHovered = false;
    setKeyMasked(true);
    acKey.addEventListener('mouseenter', () => { keyHovered = true; setKeyMasked(false); });
    acKey.addEventListener('mouseleave', () => { keyHovered = false; setKeyMasked(true); });
    acKey.addEventListener('blur', () => setKeyMasked(true));
    // pasting masks again so a shoulder doesn't catch the value; but when the pointer is
    // already over the field no new mouseenter fires, so a blanket mask would leave it
    // stuck masked while hovered.
    acKey.addEventListener('paste', () => { if (!keyHovered) setKeyMasked(true); });
  }

  // ---------------------------------------------------------------- dashboard: Vault

  // Owner-ratified merged app table (P3): one app-pivot table where every installed AI
  // tool's keys live. Vault keys not found in any scanned app ("Unassigned keys") live on
  // their own tab (owner spec 2026-11-07). The scan never exposes raw values: masks and
  // references only. Status set: raw | raw copy | stale ref | cloaked | mismatch-ref-url |
  // mismatch-raw-proxy (drift, build contract §5).

  const VERDICT_LABEL = {
    'working': 'working',
    'auth-rejected': 'auth rejected',
    'not-routable': 'no destination',
    'reachable': 'reachable, auth unverified',
    'vendor-error': 'vendor error',
    'unreachable': 'unreachable',
  };

  const CHEVRON_SVG = '<svg viewBox="0 0 8 12" aria-hidden="true"><path d="M2 1l4 5-4 5"/></svg>';

  function scannedRefSet() {
    const primary = new Map((state.creds || []).map(c => [c.id, c.reference]));
    const refs = new Set();
    for (const app of ((state.scan && state.scan.apps) || [])) {
      for (const k of [...(app.configs || []).flatMap(cfg => cfg.keys || []), ...(app.serviceKeys || [])]) {
        if (k.reference) refs.add(k.reference);
        if (k.bindingId && k.credentialId && primary.has(k.credentialId)) refs.add(primary.get(k.credentialId));
      }
    }
    return refs;
  }

  function copyReference(ref) {
    if (!ref) { toast('Nothing to copy yet — this key is not vaulted.', 'warn'); return; }
    navigator.clipboard.writeText(ref).then(
      () => toast('Reference copied — paste it into any app with the proxy base URL.', 'ok'),
      () => toast('Could not copy — select the reference text manually.', 'warn'),
    );
  }

  function actionEditorOwner(row, kind) {
    let key = null;
    let cred;
    if (row.dataset.cred) {
      cred = unassignedCreds().find(item => String(item.id) === row.dataset.cred);
      if (!cred || !unassignedMatches(cred, state.unassignedQuery.trim().toLowerCase())) return null;
      if (kind === 'rotate' && cred.routing !== 'proxy') return null;
      if (kind === 'pair' && cred.routing === 'proxy') return null;
    } else {
      const app = state.scan?.apps?.find(item => item.id === row.dataset.app);
      key = app && acFacts(app).keys.find(item => String(item.keyId) === row.dataset.keyId && (!row.providerSlot || (item.file === row.providerSlot.file && item.context === row.providerSlot.context)));
      if (!key || !state.openApps.has(app.id) || (state.filter && statusGroup(key) !== state.filter)) return null;
      cred = state.creds.find(item => item.id === key.credentialId);
      if (kind === 'fix') {
        if ((key.baseUrl && key.status !== 'mismatch-raw-proxy') || fixUnavailableReason(key)) return null;
        cred ||= {};
      } else if (!cred || (key.reference && !key.bindingId && key.reference !== cred.reference)) return null;
      const canRotate = (key.canRotateBinding || (!key.bindingId && key.canEditCredential)) && cred.routing === 'proxy';
      if ((kind === 'rotate' && !canRotate) || (kind === 'pair' && canRotate)) return null;
    }
    const signature = JSON.stringify([
      cred.id, cred.reference, cred.routing, cred.provider, cred.label, cred.createdAt,
      cred.upstream, cred.upstreamVerified, cred.decoy,
      key && [key.targetId, key.canEditCredential, key.canRotateBinding, key.keyId, key.credentialId, key.reference, key.status, key.mask, key.provider,
        key.providerName, key.providerBlock, key.baseUrl, key.provenance, key.sharedWith,
        key.fixUnavailableReason, key.capabilities],
    ]);
    return { cred, key, signature };
  }

  function discardActionPanel(panel) {
    if (!panel) return;
    if (panel.actionEditor) {
      panel.actionEditor.phase = 'closed';
      panel.actionEditor.refreshMetadata = null;
      delete panel.actionEditor;
    }
    for (const input of panel.querySelectorAll?.('input') || []) input.value = '';
    panel.remove();
  }

  function beginActionEditor(row, td, kind) {
    const owner = actionEditorOwner(row, kind);
    if (!owner) { discardActionPanel(td.parentElement); return null; }
    const editor = { row, panel: td.parentElement, kind, signature: owner.signature, phase: 'editing' };
    editor.panel.actionEditor = editor;
    return editor;
  }

  function submitActionEditor(editor) {
    if (!editor || editor.phase !== 'editing' || !editor.panel.isConnected) return false;
    const owner = actionEditorOwner(editor.row, editor.kind);
    if (!owner || owner.signature !== editor.signature || editor.panel.previousElementSibling !== editor.row) {
      discardActionPanel(editor.panel);
      toast('This key changed. Reopen its action to continue.', 'warn');
      return false;
    }
    editor.phase = 'submitting';
    return true;
  }

  function reconcileActionRows(tbody, rows) {
    const kept = new Map();
    for (const panel of Array.from(tbody.querySelectorAll('tr.dash-extra'))) {
      const editor = panel.actionEditor;
      const owner = editor && actionEditorOwner(editor.row, editor.kind);
      const fresh = editor && rows.find(row => row.dataset.app === editor.row.dataset.app
        && row.dataset.keyId === editor.row.dataset.keyId && row.providerSlot?.context === editor.row.providerSlot?.context && row.providerSlot?.file === editor.row.providerSlot?.file && row.dataset.cred === editor.row.dataset.cred);
      if (!editor || !owner || owner.signature !== editor.signature || !fresh || panel.previousElementSibling !== editor.row) {
        if (editor?.kind === 'fix' && editor.phase === 'editing' && (!owner || owner.signature !== editor.signature)) toast('This key changed. Reopen Add endpoint.', 'warn');
        discardActionPanel(panel);
        continue;
      }
      clearInlineReveal(owner.cred, editor.row);
      for (const selector of ['.usage-col', '.conn-slot']) {
        const current = editor.row.querySelector(selector);
        const next = fresh.querySelector(selector);
        if (current && next) current.replaceChildren(...next.childNodes);
      }
      editor.refreshMetadata?.();
      kept.set(fresh, editor);
    }
    const desired = rows.flatMap(row => {
      const editor = kept.get(row);
      return editor ? [editor.row, editor.panel] : [row];
    });
    const retain = new Set(desired);
    const active = document.activeElement;
    const focused = Array.from(kept.values()).some(editor => editor.panel.contains(active));
    const selection = focused && typeof active.selectionStart === 'number'
      ? [active.selectionStart, active.selectionEnd, active.selectionDirection] : null;
    for (const node of Array.from(tbody.children)) if (!retain.has(node)) node.remove();
    let cursor = tbody.firstElementChild;
    for (const node of desired) {
      if (node === cursor) cursor = cursor.nextElementSibling;
      else tbody.insertBefore(node, cursor);
    }
    if (focused && active.isConnected && document.activeElement !== active) {
      active.focus({ preventScroll: true });
      if (selection) active.setSelectionRange(...selection);
    }
  }

  function extraRow(row, colSpan, replace = false) {
    const table = row.closest('table');
    const span = colSpan || (table ? table.querySelectorAll('thead th').length : 5);
    let extra = row.nextElementSibling;
    if (extra && extra.classList.contains('dash-extra')) {
      if (!replace) { discardActionPanel(extra); return null; }
      discardActionPanel(extra);
    }
    extra = document.createElement('tr');
    extra.className = 'dash-extra';
    extra.dataset.app = row.dataset.app || '';
    const td = document.createElement('td');
    td.colSpan = span;
    extra.appendChild(td);
    row.after(extra);
    return td;
  }

  function closeActionPanel(row, panelCell) {
    const panel = panelCell?.parentElement;
    if (!panel?.parentElement || !panel.classList.contains('dash-extra') || panel.previousElementSibling !== row) return;
    discardActionPanel(panel);
  }

  function appNameOf(id) {
    const app = ((state.scan && state.scan.apps) || []).find(a => a.id === id);
    return app ? (app.name || id) : id;
  }

  function allRealKeys() {
    return (state.scan?.apps || []).flatMap(app => keysOf(app).filter(isRealKey));
  }

  function countByGroup() {
    const counts = { raw: 0, cloaked: 0, stale: 0, drift: 0 };
    for (const k of allRealKeys()) counts[statusGroup(k)]++;
    return counts;
  }

  function statusCounts() {
    const counts = {};
    for (const k of allRealKeys()) counts[k.status] = (counts[k.status] || 0) + 1;
    return counts;
  }

  function unassignedCreds() {
    const scannedRefs = scannedRefSet();
    return (state.creds || []).filter(c => !c.hasDisconnectedBinding && !scannedRefs.has(c.reference))
      .sort((a, b) => (Date.parse(b.createdAt) || 0) - (Date.parse(a.createdAt) || 0)
        || (b.copyOrder || 0) - (a.copyOrder || 0));
  }

  function keyAction(appId, key) {
    if (!key.targetId || !key.mask || key.mask === 'none' || key.serviceDuplicate || key.readOnly || isIgnored(appId, key)) return null;
    return key.disconnected ? 'reconnect' : key.action;
  }

  function actionTargets(action) {
    const ids = [];
    for (const app of state.scan?.apps || []) {
      for (const key of acFacts(app).keys) {
        if (keyAction(app.id, key) === action) ids.push(key.targetId);
      }
    }
    return ids;
  }

  function cloakableCount() {
    return actionTargets('cloak').length;
  }

  function healableCount() {
    return actionTargets('repair').length;
  }

  function updateActionButtons() {
    const counts = countByGroup();
    const raw = cloakableCount();

    // ONE obvious next action: the PRIMARY button
    // is the most urgent fix (broken cloaks first, they 401 now); the other stays as a
    // secondary. The why + what-to-do line sits under both.
    const healable = healableCount();
    const primaryIsRepair = healable > 0;
    const needsUrl = actionTargets('endpoint').length;

    const cloakAll = $('btn-cloak-all');
    // Idle fallback deliberately does NOT say "Rescan" (Rescan lives only in
    // the Vault tab), the wording names what it checks for.
    // the count is a subset of Exposed, so the label names the action
    // ("new") instead of repeating the tile's number.
    cloakAll.textContent = raw > 0 ? `Cloak ${raw} new key${raw === 1 ? '' : 's'}` : 'Check for new keys';
    cloakAll.title = raw > 0
      ? 'Protect new keys with a known destination. Ignored and disconnected keys stay unchanged.'
      : 'Re-read every installed app\'s config for keys';
    cloakAll.classList.toggle('primary', !primaryIsRepair);
    cloakAll.classList.toggle('secondary', primaryIsRepair);

    // Two repair buttons (owner pic 2026-11-08; owner decision 2026-11-09: ONE name),
    // the Home overview's "Repair N" and the Vault toolbar's "Repair N", same action,
    // same count, same disabled logic (single source; the gate can never diverge).
    const n = healable;
    for (const id of ['btn-fix-all', 'btn-fix-all-vault']) {
      const fixAll = $(id);
      if (!fixAll || fixAll.dataset.busy === '1') continue;
      const clay = primaryIsRepair || id === 'btn-fix-all-vault';
      fixAll.classList.toggle('primary', clay);
      fixAll.classList.toggle('secondary', !clay);
      fixAll.textContent = `Repair ${n} broken`;
      fixAll.disabled = n === 0;
      fixAll.title = n > 0
        ? 'Restore the selected broken key connections across apps. Ignored and disconnected keys stay unchanged.'
        : 'No connections can be repaired automatically. Review individual key issues in Vault.';
    }

    const unassigned = unassignedCreds();
    $('protection-count').textContent = counts.raw + ' exposed';
    const pairs = [
      ['stat-raw', counts.raw], ['stat-cloaked', counts.cloaked],
      ['stat-stale', counts.stale], ['stat-drift', counts.drift],
      ['stat-unassigned', unassigned.length],
      ['vstat-raw', counts.raw], ['vstat-cloaked', counts.cloaked],
      ['vstat-stale', counts.stale], ['vstat-drift', counts.drift],
    ];
    for (const [id, v] of pairs) { const el = $(id); if (el) el.textContent = String(v); }

    // Badge semantics: a RED badge = act now
    // (raw + drift on Vault); the Unassigned badge stays muted, it is a total, not an alarm.
    const cntVault = $('tab-cnt-vault');
    const attn = counts.raw + counts.drift;
    cntVault.textContent = String(attn);
    cntVault.hidden = attn === 0;
    cntVault.classList.toggle('attn', attn > 0);
    const cntUn = $('tab-cnt-unassigned');
    cntUn.textContent = String(unassigned.length);
    cntUn.hidden = unassigned.length === 0;
    cntUn.classList.add('info');

    const why = $('overview-why');
    const whyInfo = $('overview-why-info');
    if (why) {
      // ONE compact line (owner correction 2026-11-14: no paragraph), the longer
      // explanations live in the tiles and the row hints.
      // the warning hides behind the (i) in the scan line below.
      const sc = statusCounts();
      const bits = [];
      if (counts.raw) bits.push(counts.raw + ' exposed');
      if (healable) bits.push(healable + ' connections ready for Repair');
      if (sc['stale ref']) bits.push(sc['stale ref'] + ' missing keys to restore in the app');
      if (counts.drift) bits.push(counts.drift + ' out of sync or disconnected');
      if (needsUrl) bits.push(needsUrl + ' need an endpoint in Vault');
      const warn = bits.length ? bits.join(' · ') + '.' : '';
      why.textContent = warn || (state.scan?.apps?.length ? 'Everything is healthy — nothing needs action.' : 'Scan for apps or add an app to check its configuration.');
      const open = whyInfo && whyInfo.getAttribute('aria-expanded') === 'true';
      why.classList.toggle('hidden', !!warn && !open);
      if (whyInfo) {
        whyInfo.classList.toggle('hidden', !warn);
        if (!warn) whyInfo.setAttribute('aria-expanded', 'false');
      }
    }

    updateWarnStrip();
  }

  function updateWarnStrip() {
    const strip = $('home-warn-strip');
    const run = state.lastRun;
    if (!run || !run.skipped) { strip.classList.add('hidden'); return; }
    strip.classList.remove('hidden');
    const count = $('warn-strip-count');
    count.textContent = `${run.skipped} key${run.skipped === 1 ? '' : 's'} skipped`;
    count.title = warnStripText(run).replace(/^ — /, '');
    $('btn-warn-fix').hidden = healableCount() === 0;
  }

  $('btn-warn-history').addEventListener('click', () => void openHistoryReceipt(state.lastRun?.historyEventId));
  $('btn-warn-fix').addEventListener('click', () => {
    setOverview('keys');
    const fixAll = $('btn-fix-all');
    fixAll.scrollIntoView({ behavior: 'smooth', block: 'center' });
    fixAll.focus();
    const tile = $('tile-overview');
    tile.classList.remove('flash');
    void tile.offsetWidth; // restart the animation on repeated clicks
    tile.classList.add('flash');
  });

  // Connection state is OUR map, keyed by credentialId, the matrix renders from it after
  // Owner spec 2026-11-09: the status column says "not tested" or "tested", plain words,
  // latency kept as the suffix, never obscure verdict jargon. Default for vaulted keys:
  // "not tested". Raw keys: no lane at all.
  function msFromSteps(steps) {
    const vendor = (steps || []).find(s => s.step === 'vendor');
    const m = vendor && /(\d+)\s*ms/.exec(String(vendor.detail || ''));
    return m ? Number(m[1]) : null;
  }

  function showModelCall(label, at) {
    if (!label) return;
    label.className = at ? 'conn working' : 'conn';
    label.textContent = at ? 'Connected · ' + new Date(at).toLocaleTimeString() : 'Awaiting connection';
    label.title = 'Last successful model call through this connection during this service session.';
  }

  function renderConn(slot, k) {
    if (!k.credentialId) return; // raw / stale: nothing to test, lane stays empty
    const id = slot.dataset?.targetId || String(k.credentialId);
    if (k.bindingId) slot.dataset.bindingId = k.bindingId;
    if (slot.dataset?.bindingId) {
      const at = state.scan?.connectedBindings?.[slot.dataset.bindingId];
      const label = document.createElement('span');
      showModelCall(label, at);
      slot.appendChild(label);
      if (!state.conn.has(id) && !state.connTesting.has(id)) return;
      const details = document.createElement('details');
      const summary = document.createElement('summary');
      summary.textContent = 'Key probe';
      details.open = state.connTesting.has(id) || !!state.conn.get(id)?.error;
      details.appendChild(summary);
      slot.appendChild(details);
      slot = details;
    }
    const entry = state.conn.get(id);
    const span = document.createElement('span');
    if (state.connTesting.has(id)) {
      span.className = 'conn';
      span.textContent = 'testing…';
      slot.appendChild(span);
      return;
    }
    if (entry?.error) {
      span.className = 'test-hint fail';
      span.textContent = entry.error;
      slot.appendChild(span);
      return;
    }
    if (!entry) {
      span.className = 'conn';
      span.textContent = 'not tested';
    } else if (entry.verdict === 'working') {
      span.className = 'conn working';
      span.textContent = entry.ms ? `tested · ${entry.ms}ms` : 'tested';
      span.title = 'Cloak probe passed. This does not verify a request sent by the app.';
    } else if (entry.verdict === 'auth-rejected') {
      span.className = 'conn rejected';
      span.textContent = 'tested — auth rejected';
    } else {
      span.className = 'conn';
      span.textContent = VERDICT_LABEL[entry.verdict] || entry.verdict;
    }
    slot.appendChild(span);
    if (Array.isArray(entry?.steps) && entry.steps.length) {
      const chips = document.createElement('div');
      chips.className = 'test-steps';
      for (const step of entry.steps) {
        const chip = document.createElement('span');
        chip.className = `step-chip ${step.ok ? 'ok' : 'fail'}`;
        chip.textContent = `${step.ok ? '✓' : '✕'} ${step.step}: ${step.detail}`;
        chips.appendChild(chip);
      }
      slot.appendChild(chips);
      const hint = document.createElement('div');
      hint.className = `test-hint ${entry.verdict === 'working' ? 'ok' : 'fail'}`;
      hint.textContent = entry.hint || '';
      slot.appendChild(hint);
    }
  }

  function refreshConnectionSlots(credentialId, preferred) {
    const id = String(credentialId);
    const slots = new Set(preferred ? [preferred] : []);
    for (const slot of document.querySelectorAll('.conn-slot[data-credential-id]')) {
      if (slot.dataset.credentialId === id) slots.add(slot);
    }
    for (const slot of slots) {
      slot.textContent = '';
      renderConn(slot, { credentialId: id });
    }
    return Array.from(slots);
  }

  async function runConnectionTest(cred, connSlot) {
    if (!connSlot) return;
    if (!cred || !cred.id) { toast('This key is not in the vault yet — cloak it first to test it.', 'warn'); return; }
    const id = connSlot.dataset.targetId || String(cred.id);
    if (state.connTesting.has(id)) return;
    state.connTesting.add(id);
    state.conn.delete(id);
    connSlot.dataset.credentialId = id;
    refreshConnectionSlots(id, connSlot);
    toast('Testing the connection (this reaches the vendor through the proxy)…', 'warn');
    try {
      const { status, body } = await api(`/admin/credentials/${cred.id}/test`, { method: 'POST', headers: authHeaders() });
      if (status === 403) {
        state.conn.set(id, { error: showNeedsAdminHint('test this key', 'err') });
        return;
      }
      if (status !== 200 || !body.steps) {
        const message = body?.error === 'test_too_frequent' ? 'Tested too recently — wait a moment.' : `Test failed (${body?.error || status}).`;
        state.conn.set(id, { error: message });
        toast('Connection test could not run.', 'err');
        return;
      }
      const result = { verdict: body.verdict, ms: msFromSteps(body.steps), steps: body.steps, hint: body.hint || '' };
      state.conn.set(id, result);
      // F03-4: the destination answered, so the row's `unverified` chip is spent. Clear it in
      // place (the server cleared the flag on the same three verdicts) rather than re-rendering
      // the table mid-test.
      if (cred.upstreamVerified === false && body.verdict && body.verdict !== 'not-routable' && body.verdict !== 'unreachable') {
        cred.upstreamVerified = true;
        const stale = connSlot.parentElement && connSlot.closest('.dash-row');
        const chip = stale && stale.querySelector('.uchip');
        if (chip) chip.remove();
      }
      toast(body.verdict === 'working' ? 'This key works end to end.' : (body.hint || `Diagnosis: ${body.verdict}.`), body.verdict === 'working' ? 'ok' : 'warn', body.historyEventId ? { actionLabel: 'History → details', actionFn: () => void openHistoryReceipt(body.historyEventId) } : undefined);
    } catch {
      state.conn.set(id, { error: 'Connection test failed — the Cloak service is unreachable.' });
      toast('Connection test could not run.', 'err');
    } finally {
      state.connTesting.delete(id);
      refreshConnectionSlots(id, connSlot);
    }
  }

  function clearInlineReveal(cred, row) {
    const cell = row?.querySelector('[data-reveal-cred]');
    if (cell) maskReveal(cell);
  }

  function clearInlineRevealTimers() {
    for (const cell of document.querySelectorAll('[data-reveal-cred].revealed-inline')) maskReveal(cell);
    for (const t of inlineRevealTimers.values()) clearTimeout(t);
    inlineRevealTimers.clear();
    for (const t of revealCountdowns.values()) clearInterval(t);
    revealCountdowns.clear();
  }

  // Inline panel error (audit: Rotate/Pair results went to #status, which lives only on
  // the Home tab, on Vault/Unassigned both success AND failure were invisible, and the
  // panel closed itself before the status check). Renders where the action happened.
  function panelError(wrap, msg, notice = msg) {
    if (notice) toast(notice, 'err');
    let el = wrap.querySelector('.panel-error');
    if (!el) {
      el = document.createElement('p');
      el.className = 'panel-error';
      wrap.appendChild(el);
    }
    el.textContent = msg;
  }

  function startRefresh(cred, row) {
    clearInlineReveal(cred, row);
    const td = extraRow(row, 0, true);
    if (!td) return;
    const editor = beginActionEditor(row, td, 'rotate');
    if (!editor) return;
    td.textContent = '';
    const wrap = document.createElement('div');
    wrap.className = 'refresh-box';
    const note = document.createElement('p');
    const app = state.scan?.apps?.find(item => item.id === row.dataset.app);
    note.textContent = row.providerSlot
      ? 'This replaces the key for ' + (app?.name || 'this app') + ' only. Other apps keep their current keys. Test this connection before revoking a key. Keep the old key while any app still uses it.'
      : 'This replaces the unassigned key in Vault. Test the new key before revoking the old one.';
    const input = document.createElement('input');
    input.type = 'password';
    input.placeholder = 'Paste the new key here (it is sent once, to the local vault only)';
    input.autocomplete = 'off';
    const ok = document.createElement('button');
    ok.className = 'primary small';
    ok.textContent = 'Replace stored key';
    const cancel = document.createElement('button');
    cancel.className = 'secondary small';
    cancel.textContent = 'Cancel';
    cancel.addEventListener('click', () => closeActionPanel(row, td));
    ok.addEventListener('click', async () => {
      const value = input.value;
      if (!value) { panelError(wrap, 'Paste the new key first.'); return; }
      if (!submitActionEditor(editor)) return;
      ok.disabled = true;
      try {
        const { status, body } = await api(`/admin/credentials/${cred.id}/refresh`, {
          method: 'POST',
          headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify({ value, targetId: row.providerSlot?.targetId }),
        });
        if (status === 200) {
          closeActionPanel(row, td); // close only this request's panel; it may already be filtered or replaced
          void loadMatrix(); // the row must show the NEW key's mask/usage, not the old one
          state.conn.delete(row.providerSlot?.targetId || String(cred.id));
          toast(body.note || 'Key saved. Test the connection before revoking an old key.', 'ok', body.historyEventId ? { actionLabel: 'History → details', actionFn: () => void openHistoryReceipt(body.historyEventId) } : undefined);
          return;
        }
        if (status === 403) { panelError(wrap, showNeedsAdminHint('rotate the key'), null); return; }
        const reason = body?.error === 'key-already-in-vault' ? 'This key is already in Vault.' : body?.detail || body?.error || status;
        panelError(wrap, `Rotate failed. ${reason}`, 'Rotate failed. The old key is still in place.');
      } catch {
        panelError(wrap, 'Cloak could not confirm the result. Rescan to check the current key.');
      } finally {
        if (editor.phase !== 'closed') { editor.phase = 'editing'; ok.disabled = false; }
      }
    });
    const fieldRow = document.createElement('div');
    fieldRow.className = 'refresh-field-row';
    fieldRow.appendChild(input);
    const actions = document.createElement('div');
    actions.className = 'refresh-actions';
    actions.append(ok, cancel);
    fieldRow.appendChild(actions);
    wrap.append(note, fieldRow);
    td.appendChild(wrap);
    input.focus();
  }

  function docButton(label) {
    const b = mkBtn(label, 'doc-link', () => { window.location.href = '/docs/how-it-works.html#drift'; },
      'Open the Cloak docs on URL drift');
    return b;
  }

  // Drift notice (owner spec 2026-11-14): an (i) ICON under the errored key's row, no
  // standing words; the notice (with [doc]) appears while the cursor is on the (i).
  function driftNote() {
    const wrap = document.createElement('span');
    wrap.className = 'drift-i';
    wrap.tabIndex = 0;
    const dot = document.createElement('span');
    dot.className = 'drift-i-dot';
    dot.textContent = '(i)';
    const pop = document.createElement('span');
    pop.className = 'drift-i-pop';
    pop.appendChild(document.createTextNode('The key and endpoint do not match. Use Repair to check the route. See '));
    pop.appendChild(docButton('[doc]'));
    pop.appendChild(document.createTextNode(' for repair instructions.'));
    wrap.appendChild(dot);
    wrap.appendChild(pop);
    return wrap;
  }

  // ---- row builders ---------------------------------------------------------------------

  function coverageFacts(keys) {
    return {
      protected: keys.filter(k => !k.disconnected && k.status === 'cloaked').length,
      exposed: keys.filter(k => !k.disconnected && ['raw', 'raw copy'].includes(k.status)).length,
      paused: keys.filter(k => k.disconnected).length,
    };
  }

  function requestCounts(events) {
    const counts = new Map();
    const today = new Date().setHours(0, 0, 0, 0);
    const week = new Date(today);
    week.setDate(week.getDate() - 6);
    for (const { req: q, ts, id } of events) {
      if (!q?.bindingId || !q.bindingAppId || q.probe || !['success', 'fail'].includes(q.outcome)) continue;
      if (q.caller?.state === 'verified' && q.caller.appId !== q.bindingAppId) continue;
      const at = Date.parse(ts);
      if (!Number.isFinite(at)) continue;
      const key = q.bindingAppId;
      const n = counts.get(key) || { total: 0, today: 0, week: 0, failed: 0, last: 0 };
      n.total++;
      if (at >= today) n.today++;
      if (at >= week) n.week++;
      if (q.outcome === 'fail') n.failed++;
      if (at > n.last) { n.last = at; n.id = id; }
      counts.set(key, n);
    }
    return counts;
  }

  async function loadRequests() {
    const seq = state.requestSeq = (state.requestSeq || 0) + 1;
    try {
      const { ok, body } = await api('/admin/history?type=connections&all=1&limit=1000', { headers: authHeaders() });
      if (seq !== state.requestSeq) return;
      if (!ok || !Array.isArray(body?.events)) throw new Error();
      state.requestStats = requestCounts(body.events);
      state.requestScope = body.nextCursor ? 'Latest 1,000 connections' : 'Retained History';
    } catch {
      if (seq !== state.requestSeq) return;
      state.requestStats = null;
      toast('Request activity unavailable. Reopen Requests to retry.', 'warn');
    }
    for (const row of document.querySelectorAll('#dash-body .dash-app')) renderRequests(row.lastElementChild, row.dataset.app);
  }

  function renderRequests(cell, appId) {
    const n = state.requestStats?.get(appId);
    cell.replaceChildren();
    cell.title = n ? state.requestScope + ' · Requests routed through app bindings' : 'No confirmed request data';
    if (!n) { cell.textContent = '—'; return; }
    const panel = document.createElement('div');
    panel.className = 'request-card';
    panel.popover = 'auto';
    const button = mkBtn(n.total.toLocaleString('en-US'), 'secondary small', () => {
      if (panel.matches(':popover-open')) return panel.hidePopover();
      panel.showPopover();
      const r = button.getBoundingClientRect();
      panel.style.left = Math.max(6, r.right - panel.offsetWidth) + 'px';
      panel.style.top = Math.max(6, Math.min(r.bottom + 5, innerHeight - panel.offsetHeight - 6)) + 'px';
    });
    const title = document.createElement('strong');
    button.setAttribute('aria-label', n.total + ' requests for ' + appId + ' · ' + state.requestScope);
    title.textContent = 'Request activity';
    const scope = document.createElement('small');
    scope.textContent = state.requestScope + ' · App bindings only';
    panel.append(title, scope);
    for (const [label, value] of [['Today', n.today], ['Last 7 days', n.week], ['Total', n.total], ['Successful', n.total - n.failed], ['Failed', n.failed], ['Last request', new Date(n.last).toLocaleString()]]) {
      const row = document.createElement('div');
      const count = document.createElement('b');
      count.textContent = value.toLocaleString('en-US');
      row.append(label, count);
      panel.append(row);
    }
    panel.append(mkBtn('View activity ↗', 'secondary small', () => { panel.hidePopover(); void openHistoryReceipt(n.id); }));
    cell.append(button, panel);
  }

  function bindKebabKeyboard(menu, kebab, doc, closeMenu) {
    const items = () => Array.from(menu.querySelectorAll('[role="menuitem"]')).filter(item => !item.disabled);
    kebab.addEventListener('keydown', event => {
      if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
      event.preventDefault();
      if (!menu.classList.contains('show')) kebab.click();
      const choices = items();
      (event.key === 'ArrowUp' ? choices.at(-1) : choices[0])?.focus();
    });
    menu.addEventListener('keydown', event => {
      const choices = items();
      if (event.key === 'Escape') {
        event.preventDefault();
        closeMenu();
        kebab.focus();
        return;
      }
      if (!choices.length) return;
      const current = choices.indexOf(doc.activeElement);
      let next = null;
      if (event.key === 'ArrowDown') next = (current + 1 + choices.length) % choices.length;
      else if (event.key === 'ArrowUp') next = (current - 1 + choices.length) % choices.length;
      else if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = choices.length - 1;
      if (next === null) return;
      event.preventDefault();
      choices[next].focus();
    });
  }

  function kebabMenu(row, cred, opts) {
    const { connSlot, rotate, id } = opts || {};
    const wrap = document.createElement('div');
    // Open-state identity (owner bug 2026-12-02): the deck rebuilds every few seconds
    // while the service churns, and the rebuild used to destroy the open menu with its
    // row. The id lets restoreKebab() re-open the menu on the rebuilt row.
    if (id) wrap.dataset.kebabId = String(id);
    const kebab = mkBtn('⋯', 'secondary small kebab', null, 'More actions');
    kebab.setAttribute('aria-label', 'More actions for this key');
    kebab.setAttribute('aria-haspopup', 'menu');
    kebab.setAttribute('aria-expanded', 'false');
    const menu = document.createElement('div');
    menu.className = 'k-menu';
    menu.setAttribute('role', 'menu');
    menu.setAttribute('aria-label', 'Key actions');
    const closeMenu = () => {
      if (menu.contains(document.activeElement)) kebab.focus({ preventScroll: true });
      menu.classList.remove('show');
      wrap.classList.remove('menu-open');
      kebab.setAttribute('aria-expanded', 'false');
      if (id && state.openKebab === id) state.openKebab = null;
    };
    const addMenuItem = (label, fn, danger) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.setAttribute('role', 'menuitem');
      b.textContent = label;
      if (danger) b.className = 'danger delete';
      b.addEventListener('click', () => {
        if (!danger) closeMenu();
        if (fn) fn(); // null fn = an info item (no action)
      });
      menu.appendChild(b);
    };
    const slot = row.providerSlot;
    const app = slot && state.scan.apps.find(a => a.id === row.dataset.app);
    if (slot) {
      if (!confirmedKey(slot)) addMenuItem('Ignore this key', () => {
        if (confirmedKey(slot)) return;
        ignoredKeys.toggle(ignoreId(app.id, slot));
        renderMatrix();
        toast('Key ignored in ' + app.name + '. Exposed keys still count.', 'ok');
      });
      if (slot.status === 'cloaked' && !slot.disconnected) {
        addMenuItem('Key disconnect', () => {
          const message = slot.origin === 'consumer' || !slot.bindingId
            ? 'Restore the original key and endpoint in this app. You can reconnect later.'
            : 'Pause this connection and keep the key and endpoint in Vault.';
          askConfirm('Disconnect ' + (slot.providerName || slot.provider || 'this key') + ' in ' + app.name + '? ' + message,
            () => acDisconnect(app, [slot]));
        });
      }
    }
    if (cred) {
      if (!slot?.disconnected) addMenuItem('Test connection', () => void runConnectionTest(cred, connSlot));
      if (rotate && (!slot || slot.canRotateBinding || (!slot.bindingId && slot.canEditCredential))) {
        addMenuItem('Rotate key', () => void startRefresh(cred, row));
      }
      if (!slot || slot.canEditCredential) {
        if (!rotate) addMenuItem('Pair vendor URL', () => void startPair(cred, row));
        addMenuItem('Model discovery', () => void startDiscovery(cred, row));
      }
      if (cred.upstream?.baseUrl) addMenuItem('Real base url: ' + cred.upstream.baseUrl, null);
    }
    if (slot) {
      addMenuItem('Delete', () => {
        closeMenu();
        removeFromApp(app.id, slot);
      }, true);
    } else if (cred) {
      addMenuItem('Delete', () => {
        askConfirm('Delete this unassigned key from Vault? Its references will stop working.', () => void deleteCredential(cred.id, row));
      }, true);
    }
    kebab.addEventListener('click', (e) => {
      e.stopPropagation();
      const wasOpen = menu.classList.contains('show');
      document.querySelectorAll('.k-menu.show').forEach(m => {
        m.classList.remove('show');
        m.parentElement?.classList.remove('menu-open');
        m.parentElement?.querySelector('.kebab')?.setAttribute('aria-expanded', 'false');
      });
      document.querySelectorAll('.menu-open').forEach(r => r.classList.remove('menu-open'));
      menu.classList.toggle('show', !wasOpen);
      wrap.classList.toggle('menu-open', !wasOpen);
      kebab.setAttribute('aria-expanded', String(!wasOpen));
      state.openKebab = wasOpen ? null : (id || null);
    });
    menu.addEventListener('click', (e) => e.stopPropagation());
    menu.addEventListener('focusout', () => {
      setTimeout(() => { if (!wrap.contains(document.activeElement)) closeMenu(); }, 0);
    });
    bindKebabKeyboard(menu, kebab, document, closeMenu);
    wrap.append(kebab, menu);
    return wrap;
  }

  // Usage lane: joined from the credentials list by reference. "N× used" only when the
  // proxy has actually routed requests; raw keys (never vaulted) also read "never used".
  // Owner spec 2026-11-09: usage is a COLUMN, hidden by default, the table-level
  // "Usage ▸" toggle expands the table to reveal it (no per-row buttons).
  function appendUsage(el, cred) {
    const used = cred && cred.usage && cred.usage.count > 0 ? cred.usage.count : 0;
    if (used > 0) {
      const b = document.createElement('b');
      b.textContent = `${used}×`;
      el.append(b, ' used');
    } else {
      el.textContent = 'never used';
    }
  }

  // Owner spec 2026-11-14: the provider id = the URL part before /v1, scheme stripped,
  // https://api.novita.ai/v1 -> api.novita.ai · https://openrouter.ai/api/v1 -> openrouter.ai/api
  function providerIdFromUrl(url) {
    if (!url) return null;
    try {
      const u = new URL(url);
      const path = (u.pathname || '').replace(/\/+$/, '');
      const stem = /\/v\d+$/.test(path) ? path.slice(0, path.lastIndexOf('/')) : path;
      const id = u.host + (stem && stem !== '/' ? stem : '');
      return id.replace(/\/+$/, '') || null;
    } catch { return null; }
  }

  function bindProviderToggle(element, keyId, providerName, providerId, render) {
    const sync = () => {
      render();
      element.setAttribute('role', 'button');
      element.tabIndex = 0;
      element.setAttribute('aria-pressed', String(state.provIdShown.has(keyId)));
      element.setAttribute('aria-label', `Toggle between ${providerName} and ${providerId}`);
    };
    const toggle = () => {
      if (state.provIdShown.has(keyId)) state.provIdShown.delete(keyId);
      else state.provIdShown.add(keyId);
      sync();
    };
    element.addEventListener('click', toggle);
    element.addEventListener('keydown', event => {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      event.preventDefault();
      toggle();
    });
    sync();
  }

  // A key counts as registered (owner rule 2026-11-30) only when its CURRENT base url is
  // already the local Cloak proxy, the localhost base url cloaked keys point at. A raw
  // key whose provider happens to run on localhost (a local gateway) does not count.
  function isLocalProxyUrl(u) {
    return typeof u === 'string' && /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?\/proxy\//.test(u);
  }

  function keyRow(k, app, byId) {
    const tr = document.createElement('tr');
    tr.className = 'dash-row dash-detail' + (state.openApps.has(app.id) ? ' open' : '');
    tr.dataset.app = app.id;
    tr.dataset.keyId = k.keyId;
    tr.providerSlot = k;
    const group = statusGroup(k);
    if (state.filter && state.filter !== group) tr.classList.add('filtered-out');

    const td = document.createElement('td');
    td.colSpan = 6;
    const inner = document.createElement('div');
    inner.className = 'detail-inner';

    const keyCell = document.createElement('div');
    keyCell.className = 'key-cell';
    const mask = document.createElement('b');
    mask.textContent = k.mask || '(unknown)';
    keyCell.appendChild(mask);
    keyCell.title = k.reference
      ? `Cloak reference: ${k.reference}`
      : k.source === 'service' ? 'Active key in the local service' : 'Raw key found in this app\'s config';
    if (k.provenance) {
      const prov = document.createElement('div');
      prov.className = 'prov';
      prov.textContent = k.provenance;
      keyCell.appendChild(prov);
    }
    if (k.credentialId && k.capabilities?.reveal !== false && k.status !== 'stale ref') {
      mask.dataset.revealCred = k.targetId || k.keyId;
      mask.dataset.keyTag = mask.textContent;
      const toggle = mkBtn('Reveal key', 'reveal-slot', () =>
        void revealInline({ id: k.credentialId }, mask, mask.dataset.keyTag));
      keyCell.append(toggle);
    }
    inner.appendChild(keyCell);

    // Lane 3: provider chip, the app's own provider NAME when the config declares one
    // (yaml provider block / json provider path, surfaced by the scan as providerName);
    // click toggles to the URL-derived provider id (everything before /v1), click again
    // toggles back (owner spec 2026-11-14). A key with neither shows a dash.
    const provCol = document.createElement('div');
    provCol.className = 'prov-col';
    const pchip = document.createElement('span');
    pchip.className = 'pchip';
    // The id: from the REAL vendor url (before /v1) when the config carries one, NEVER
    // from a localhost/proxy url (owner correction 2026-11-14: the localhost url is not a
    // provider id); when the config only points at the proxy, the config's own provider id
    // (the yaml block key).
    const urlId = providerIdFromUrl(k.baseUrl);
    const urlIdReal = urlId && !/^(127\.|localhost|::1|\[::1\])/i.test(urlId) ? urlId : null;
    const providerId = k.builtinId || (k.provider && urlIdReal ? urlIdReal : null) || k.providerBlock || null;
    const providerName = k.providerName || k.provider || null;
    const renderProvChip = () => {
      const shown = state.provIdShown.has(k.keyId) && providerId ? providerId : providerName;
      pchip.textContent = shown || '—';
      pchip.classList.toggle('pchip-muted', !shown);
    };
    if (providerName && providerId) {
      pchip.classList.add('pchip-toggle');
      pchip.title = 'click to switch between the provider name and its id';
      bindProviderToggle(pchip, k.keyId, providerName, providerId, renderProvChip);
    } else {
      renderProvChip();
      if (k.baseUrl) pchip.title = k.baseUrl;
    }
    provCol.appendChild(pchip);
    if (k.builtinId) {
      const badge = document.createElement('span');
      badge.className = 'shared';
      badge.textContent = 'Built-in';
      provCol.appendChild(badge);
    }
    if (Array.isArray(k.sharedWith) && k.sharedWith.length) {
      const sh = document.createElement('span');
      sh.className = 'shared';
      sh.textContent = 'also in ' + k.sharedWith.map(appNameOf).join(', ');
      provCol.appendChild(sh);
    }
    inner.prepend(provCol);

    // Lane 4: Base Url, the PROVIDER's base url for this key (owner spec 2026-11-14,
    // pairing). The vault's upstream binding is the original endpoint; the
    // config's localhost rewrite after cloak is state, shown as the "via Cloak" chip.
    const urlLane = document.createElement('div');
    urlLane.className = 'url-cell';
    // Owner rule (original build, restated 2026-11-30): this column shows the config's
    // CURRENT base url - the localhost proxy once the key is cloaked ("it becomes the base
    // url of my localhost"). A not-yet-cloaked key keeps the provider's real url, in RED.
    // Paused connections show the saved endpoint.
    const cred = k.credentialId ? (byId.get(k.credentialId) || { id: k.credentialId }) : null;
    const endpoint = k.disconnected && cred?.upstream?.baseUrl || k.baseUrl;
    const kRaw = k.kind === 'raw';
    if (endpoint) {
      const u = document.createElement('span');
      u.className = kRaw ? 'u-proxy raw' : 'u-proxy';
      u.textContent = endpoint;
      u.title = endpoint;
      urlLane.appendChild(u);
    } else {
      const none = document.createElement('span');
      none.className = 'none';
      none.textContent = 'no base URL registered';
      urlLane.appendChild(none);
    }
    inner.appendChild(urlLane);

    // Lane 5: status + actions (owner spec 2026-11-09). The status words
    // ("not tested"/"tested") sit above the row's actions.
    const statusCell = document.createElement('div');
    statusCell.className = 'status-lane';
    const statusLine = document.createElement('div');
    statusLine.className = 'status-line';
    const connSlot = document.createElement('div');
    connSlot.className = 'conn-slot';

    if (k.disconnected) connSlot.textContent = 'Disconnected';
    else {
      connSlot.dataset.targetId = k.targetId;
      connSlot.dataset.credentialId = k.targetId;
      renderConn(connSlot, k);
    }
    if (!k.disconnected && state.fixMsg.has(k.targetId)) {
      const fixLine = document.createElement('div');
      fixLine.className = 'test-hint fix-line';
      fixLine.textContent = state.fixMsg.get(k.targetId);
      connSlot.appendChild(fixLine);
    }
    statusLine.appendChild(connSlot);
    statusCell.appendChild(statusLine);
    // Lane 5 (header order): Status sits BEFORE Usage, the key rows
    // used to append Usage first and sat one column off the header (owner caught it live).
    inner.appendChild(statusCell);
    for (const [el, label] of [[provCol, 'Provider'], [keyCell, 'Credential'], [urlLane, 'Endpoint'], [statusCell, 'Connection & actions']]) {
      el.dataset.label = label;
    }

    const actions = document.createElement('div');
    actions.className = 'k-actions';
    if (k.kind === 'ref' && k.reference && k.status !== 'stale ref' && !k.disconnected) {
      actions.appendChild(mkBtn('Copy', 'secondary small', () => copyReference(k.reference), 'Copy the reference only'));
    }
    const action = keyAction(app.id, k);
    if (action === 'reconnect') {
      actions.appendChild(mkBtn('Reconnect', 'primary small', () => acDisconnect(app, [k], true)));
    } else if (action === 'cloak') {
      actions.appendChild(mkBtn('Cloak key', 'primary small', () => void runCloakAll([k.targetId])));
    } else if (action === 'endpoint') {
      actions.appendChild(mkBtn('Add endpoint', 'primary small', () => startFixEditor(k, tr, connSlot)));
    } else if (action === 'repair') {
      actions.appendChild(mkBtn('Repair', 'primary small', () => fixClick(k, tr, connSlot),
        'Restore this key and endpoint in ' + app.name));
    } else if (action === 'manual') {
      actions.appendChild(mkBtn('Could not change settings ⓘ', 'secondary small', () => fixClick(k, tr, connSlot),
        'See how to restore this key'));
    }
    actions.appendChild(kebabMenu(tr, cred, { connSlot, rotate: cred?.routing === 'proxy', id: 'slot:' + k.targetId }));
    statusCell.appendChild(actions);
    // The (i) icon sits under the errored key's actions (owner spec 2026-11-14: icon only;
    // the words appear on hover over the (i)).
    if (DRIFT_STATUSES.has(k.status)) statusCell.appendChild(driftNote());

    td.appendChild(inner);
    tr.appendChild(td);
    return tr;
  }

  function setVaultAppOpen(appId, open) {
    if (!open) { revealEpoch++; clearInlineRevealTimers(); }
    if (open) state.openApps.add(appId); else state.openApps.delete(appId);
    const appRow = Array.from(document.querySelectorAll('#dash-body .dash-app'))
      .find(row => row.dataset.app === appId);
    appRow?.classList.toggle('open', open);
    appRow?.querySelectorAll('[aria-expanded]').forEach(el => el.setAttribute('aria-expanded', String(open)));
    const detailRows = document.querySelectorAll('#dash-body .dash-detail[data-app="' + escSelector(appId) + '"]');
    for (const row of detailRows) {
      const inner = row.querySelector('.detail-inner');
      if (row.classList.contains('filtered-out') || !inner) {
        row.classList.toggle('open', open);
        syncFilteredRow(row, open && !row.classList.contains('filtered-out'));
        continue;
      }
      const previous = uiMotions.get(inner);
      const fromOpacity = previous ? getComputedStyle(inner).opacity : (open ? '0' : '1');
      previous?.cancel();
      uiMotions.delete(inner);
      if (open) row.classList.add('open');
      syncFilteredRow(row, open && !row.classList.contains('filtered-out'));
      if (reducedMotion() || typeof inner.animate !== 'function') {
        if (!open) row.classList.remove('open');
        continue;
      }
      const motion = inner.animate([
        { opacity: fromOpacity, transform: open ? 'translateY(-3px)' : 'translateY(0)' },
        { opacity: open ? 1 : 0, transform: open ? 'translateY(0)' : 'translateY(-3px)' },
      ], { duration: 170, easing: 'cubic-bezier(.22, 1, .36, 1)' });
      uiMotions.set(inner, motion);
      motion.finished.then(() => {
        if (uiMotions.get(inner) !== motion) return;
        uiMotions.delete(inner);
        motion.cancel();
        if (!state.openApps.has(appId)) row.classList.remove('open');
      }).catch(() => {});
    }
  }

  function appRow(app) {
    const { keys } = acFacts(app);
    const real = keys.filter(isRealKey);
    const tr = document.createElement('tr');
    tr.className = 'dash-app' + (state.openApps.has(app.id) ? ' open' : '');
    tr.dataset.app = app.id;
    if (state.filter && !real.some(k => statusGroup(k) === state.filter)) tr.classList.add('filtered-out');

    const tdApp = document.createElement('td');
    tdApp.className = 'app-cell';
    const lbl = document.createElement('div');
    lbl.className = 'app-lbl';
    const ico = acGlyphEl(app, 'app-ico'); // official SVG, extracted PNG, or generic tile, never letters, never raw base64 text
    const name = document.createElement('span');
    name.className = 'app-name';
    name.textContent = app.name || app.id;
    lbl.append(ico, name);
    tdApp.appendChild(lbl);
    tr.appendChild(tdApp);
    const tdKey = document.createElement('td');
    tdKey.className = 'key-cell';
    tdKey.textContent = String(real.length);
    tdKey.dataset.unit = real.length === 1 ? ' key' : ' keys';
    tdKey.setAttribute('aria-label', real.length + tdKey.dataset.unit);
    const facts = coverageFacts(real);
    const tdProtection = document.createElement('td');
    const meter = document.createElement('div');
    meter.className = 'vault-meter';
    const ratio = document.createElement('td');
    ratio.className = 'key-cell';
    if (real.length) {
      const track = document.createElement('span');
      track.className = 'ac-track';
      const fill = document.createElement('i');
      fill.style.width = 100 * facts.protected / real.length + '%';
      track.append(fill);
      meter.append(track);
      ratio.textContent = facts.protected + '/' + real.length;
    } else meter.textContent = 'No keys';
    tdProtection.append(meter);
    tr.append(tdKey, tdProtection, ratio);

    const tdSt = document.createElement('td');
    tdSt.className = 'status-cell';
    const paused = real.filter(k => k.disconnected);
    const issues = [];
    for (const group of ['raw', 'stale', 'drift']) {
      const count = group === 'raw' ? facts.exposed : real.filter(k => !k.disconnected && statusGroup(k) === group).length;
      if (count) issues.push(count + ' ' + GROUP_WORDS[group]);
    }
    if (paused.length) issues.push(paused.length + ' disconnected');
    const unknown = real.filter(k => !k.disconnected && !Object.hasOwn(STATUS_MAP, k.status)).length;
    if (unknown) issues.push(unknown + ' unknown');
    const ignored = real.filter(k => isIgnored(app.id, k));
    if (ignored.length) {
      const count = ignored.length + (ignored.length === 1 ? ' key ignored' : ' keys ignored');
      tdSt.appendChild(mkBtn(count, 'secondary small ignored-count', () => {
        for (const k of ignored) if (isIgnored(app.id, k)) ignoredKeys.toggle(ignoreId(app.id, k));
        state.openApps.add(app.id);
        state.filter = null;
        renderMatrix();
        toast('All keys are visible in ' + app.name + '.', 'ok');
      }, 'Show all ignored keys in ' + app.name));
    }
    tdSt.append(issues.join(' · ') || '—');
    if (issues.length) tdSt.classList.add('has-issues');
    if (paused.length) {
      const warning = document.createElement('div');
      warning.className = 'test-hint';
      warning.textContent = 'Use Reconnect to resume protection.';
      tdSt.appendChild(warning);
    }
    const tdUsage = document.createElement('td');
    tdUsage.className = 'usage-col';
    renderRequests(tdUsage, app.id);
    tr.append(tdSt, tdUsage);
    const expandable = keys.length > 0;
    if (expandable) {
      const toggle = () => setVaultAppOpen(app.id, !state.openApps.has(app.id));
      const chev = mkBtn('', 'chev', toggle);
      chev.setAttribute('aria-label', 'Show all keys for ' + (app.name || app.id));
      chev.setAttribute('aria-expanded', String(state.openApps.has(app.id)));
      chev.innerHTML = CHEVRON_SVG;
      lbl.append(chev);
      tr.addEventListener('click', e => {
        if (!e.target.closest('button, a, [popover]')) toggle();
      });
    }
    return tr;
  }

  // Owner spec 2026-11-09: Key = the reference with the CLOAK_REF_ wrapper stripped
  // (hover shows the full reference, the reveal tooltip), Reference = the full pointer
  // you paste into configs. Usage hides behind the chip; only Test stays visible,
  // Copy / Reveal / Pair / Delete live in the ⋯ menu, and the last column is "Status".
  function unassignedRow(cred) {
    const tr = document.createElement('tr');
    tr.className = 'dash-row unassigned';
    tr.dataset.cred = cred.id;
    const td = document.createElement('td');
    td.colSpan = 5; // Key | Reference | Provider | Usage (hidden) | Status
    const inner = document.createElement('div');
    inner.className = 'detail-inner';

    const keyCell = document.createElement('div');
    keyCell.className = 'key-cell';
    const keyTag = cred.label || (cred.provider && cred.provider !== 'generic' ? cred.provider : keyTagOf(cred.reference).slice(-10));
    if (cred.copyOrder && cred === state.unassigned[0]) tr.classList.add('newest-key');
    const mask = document.createElement('b');
    mask.className = 'ref-short revealable';
    mask.textContent = keyTag;
    mask.dataset.keyTag = keyTag;
    mask.dataset.revealCred = cred.id;
    // One hover affordance: the cursor-riding "click to reveal" hint is
    // THE chip - no native title duplicating it on hover.
    mask.addEventListener('click', () => void revealInline(cred, mask, keyTag));
    keyCell.appendChild(mask);
    const prov = document.createElement('div');
    prov.className = 'prov';
    prov.textContent = [cred.copyOrder ? 'Shield' : cred.provider, cred.createdAt && new Date(cred.createdAt).toLocaleString()].filter(Boolean).join(' · ');
    keyCell.appendChild(prov);
    inner.appendChild(keyCell);

    const refCell = document.createElement('div');
    refCell.className = 'ref-cell';
    refCell.textContent = cred.reference;
    refCell.title = cred.reference;
    inner.appendChild(refCell);

    const provCol = document.createElement('div');
    provCol.className = 'prov-col';
    const pchip = document.createElement('span');
    pchip.className = 'pchip';
    pchip.textContent = cred.provider || '—';
    if (cred.upstream && cred.upstream.baseUrl) pchip.title = cred.upstream.baseUrl;
    provCol.appendChild(pchip);
    // F03-4: the binding was recorded while its hostname did not
    // resolve, so it was stored rather than refused. The chip is the owner's cue that the
    // destination has not been proven yet, one Test clears it. Position: the status column
    // of the provider cell, beside the provider chip.
    if (cred.upstreamVerified === false) {
      const uchip = document.createElement('span');
      uchip.className = 'uchip';
      uchip.textContent = 'unverified';
      uchip.title = 'Endpoint was not resolvable when this key was added - run Test to confirm it answers';
      provCol.appendChild(uchip);
    }
    // Decoy chip (owner design 2026-11-13): fake tokens are visible to the OWNER so a
    // revealed decoy never surprises them, thieves only see normal-looking behavior.
    if (cred.decoy) {
      const dchip = document.createElement('span');
      dchip.className = 'dchip';
      dchip.textContent = 'decoy';
      dchip.title = 'Fake token planted to catch token thieves - never real, safe to delete';
      provCol.appendChild(dchip);
    }
    inner.appendChild(provCol);

    const usageLane = document.createElement('div');
    usageLane.className = 'usage-col';
    appendUsage(usageLane, cred);
    inner.appendChild(usageLane);

    // Last column: status words, with Test + the ⋯ menu (Copy / Reveal / Pair / Delete
    // live in the menu now, owner spec 2026-11-09).
    const statusCell = document.createElement('div');
    statusCell.className = 'status-lane';
    const statusLine = document.createElement('div');
    statusLine.className = 'status-line';
    const connSlot = document.createElement('div');
    connSlot.className = 'conn-slot';
    connSlot.dataset.credentialId = String(cred.id);
    if (cred.routing !== 'proxy') connSlot.textContent = 'Unavailable';
    else if (!state.conn.has(String(cred.id)) && !state.connTesting.has(String(cred.id))) connSlot.textContent = 'Untested';
    else renderConn(connSlot, { credentialId: cred.id });
    statusLine.appendChild(connSlot);
    statusCell.appendChild(statusLine);

    const actions = document.createElement('div');
    actions.className = 'k-actions';
    if (cred.routing === 'proxy') actions.appendChild(mkBtn('Test', 'secondary small', () => void runConnectionTest(cred, connSlot), 'Test the connection through the proxy'));
    actions.appendChild(kebabMenu(tr, cred, { connSlot, rotate: cred.routing === 'proxy', reveal: false, id: 'cred:' + cred.id }));
    statusCell.appendChild(actions);
    inner.appendChild(statusCell);

    td.appendChild(inner);
    tr.appendChild(td);
    return tr;
  }

  function infoRow(cls, text, span = 5) {
    const tr = document.createElement('tr');
    tr.className = cls;
    const td = document.createElement('td');
    td.colSpan = span;
    td.textContent = text;
    tr.appendChild(td);
    return tr;
  }

  // ---- render ----------------------------------------------------------------------------

  function removeFromApp(app, slot) {
    const name = state.scan.apps.find(a => a.id === app)?.name || app;
    const target = slot.providerName || slot.provider || slot.context;
    askConfirm('Delete the ' + target + ' key from ' + name +
      '? This removes the key from this app only. Saved Vault keys and other apps are unchanged.', async () => {
      try {
        const { keyId, file, context, targetId } = slot;
        const res = await api('/admin/apps/remove-provider', {
          method: 'POST', headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify({ app, keyId, file, context, targetId, deleteKey: true }),
        });
        if (res.ok) toast('Key deleted from ' + name + '. Saved Vault keys are unchanged.', 'ok');
        else toast('Could not verify deletion in ' + name + '. Check the key and rescan. ' + (res.body?.error || ''), 'warn');
      } catch { toast('Connection lost. Rescan to check the key.', 'warn'); }
      await loadMatrix({ force: true });
    });
  }

  function confirmedKey(key) {
    return key.status === 'cloaked' && !key.disconnected && !!state.scan?.connectedBindings?.[key.bindingId];
  }

  function ignoreId(app, key) {
    return JSON.stringify([app, key.slotId || key.file, key.context, key.kind === 'ref' ? key.reference : key.keyId]);
  }

  function isIgnored(app, key) {
    return !confirmedKey(key) && ignoredKeys.has(ignoreId(app, key));
  }

  function renderMatrix() {
    clearInlineRevealTimers();
    const tbody = $('dash-body');
    const thead = $('dash-thead');
    const rows = [];
    const apps = (state.scan && state.scan.apps) || [];
    const byId = new Map((state.creds || []).map(c => [c.id, c]));
    state.unassigned = unassignedCreds();

    // Owner pic 2026-11-08: no summary line under the title, the KPI tiles carry the
    // counts, and the toolbar carries the actions. (The old summary + Manage row is gone.)
    updateActionButtons();

    const hasApps = apps.length > 0;
    thead.classList.toggle('hidden', !hasApps);

    if (state.scanError) {
      rows.push(infoRow('dash-error-row',
        `App scan failed (${state.scanError}) — ${state.scan ? 'showing last successful scan.' :
          'unassigned keys are still listed on the Unassigned tab.'}`, 6));
    } else if (!hasApps) {
      rows.push(infoRow('dash-zero', 'No AI apps found yet — cloak your first key on Home.', 6));
    }
    // no filter pill anywhere, the pressed tile IS the filter
    // indicator; clicking the active tile again clears.

    // NO auto-open, not even for drift. The old render-loop rule
    // re-opened any drifted app on every rebuild AND after every reload — StepCode was the
    // only app with a standing drift row, so only it resurrected. Drift keeps its standing
    // signals: the (i) icon, the 'out of sync' chip and the header count. The chevron opens.
    for (const app of apps) {
      rows.push(appRow(app));
      for (const key of acFacts(app).keys) {
        const id = ignoreId(app.id, key);
        if (confirmedKey(key) && ignoredKeys.has(id)) ignoredKeys.toggle(id);
        if (!isIgnored(app.id, key)) rows.push(keyRow(key, app, byId));
      }
    }
    reconcileActionRows(tbody, rows);
    applyVaultFilter();
    renderUnassigned();
  }

  function vaultFilterLabel(group) {
    return { raw: 'exposed', cloaked: 'protected', stale: 'missing', drift: 'out-of-sync' }[group] || group;
  }

  function announceFilter() {
    const el = $('filter-announcer');
    const tbody = $('dash-body');
    if (!el || !tbody) return;
    const visible = tbody.querySelectorAll('.dash-row:not(.filtered-out)').length;
    const text = state.filter
      ? `Filter ${vaultFilterLabel(state.filter)}: ${visible} key row${visible === 1 ? '' : 's'} shown.`
      : 'Showing all key rows.';
    if (el.textContent !== text) el.textContent = text;
  }

  // Unassigned keys (owner spec 2026-11-07): their own tab, the Vault table holds only
  // scanned apps. Renders from the same state / same data fetch (no separate endpoint),
  // narrowed by the tab's search input.
  function unassignedMatches(cred, q) {
    if (!q) return true;
    const hay = [cred.reference, cred.provider, cred.label, cred.upstream && cred.upstream.baseUrl]
      .filter(Boolean).join(' ').toLowerCase();
    return hay.includes(q);
  }

  // C1 (owner bug 2026-12-02): the deck rebuilds every few seconds while the service
  // churns, and a rebuild replaces every row node, the open ⋯ menu died with its row.
  // Runs at the end of both rebuild paths (renderMatrix ends in renderUnassigned).
  // A rebuild also wipes the two-step Delete arming with its dead row: the fresh menu
  // must never inherit an armed confirm (a first click that deletes immediately).
  function restoreKebab() {
    for (const [armedId, timer] of deleteArmed) {
      clearTimeout(timer);
      deleteArmed.delete(armedId);
    }
    if (!state.openKebab) return;
    const present = Array.from(document.querySelectorAll('[data-kebab-id]'))
      .map(w => w.dataset.kebabId);
    const restoreId = survivesRebuild(state.openKebab, present);
    state.openKebab = restoreId;
    if (!restoreId) return;
    document.querySelectorAll('.k-menu.show').forEach(m => m.classList.remove('show'));
    document.querySelectorAll('.menu-open').forEach(r => r.classList.remove('menu-open'));
    const wrap = document.querySelector('[data-kebab-id="' + escSelector(restoreId) + '"]');
    if (!wrap) return;
    const owner = wrap.closest('tr');
    if (!owner || owner.hidden || owner.inert || owner.classList.contains('filtered-out')) {
      state.openKebab = null;
      return;
    }
    wrap.querySelector('.k-menu')?.classList.add('show');
    wrap.querySelector('.kebab')?.setAttribute('aria-expanded', 'true');
    wrap.classList.add('menu-open');
  }

  function syncFilteredRow(row, visible) {
    if (!row) return;
    const extra = row.nextElementSibling;
    if (!visible && extra?.classList.contains('dash-extra')) discardActionPanel(extra);
    if (visible) return;
    for (const wrap of Array.from(row.querySelectorAll?.('[data-kebab-id]') || [])) {
      wrap.querySelector('.k-menu')?.classList.remove('show');
      wrap.classList.remove('menu-open');
      wrap.querySelector('.kebab')?.setAttribute('aria-expanded', 'false');
      if (state.openKebab === wrap.dataset.kebabId) state.openKebab = null;
    }
  }

  function renderUnassigned() {
    clearInlineRevealTimers();
    const tbody = $('unassigned-body');
    reconcileActionRows(tbody, state.unassigned.map(unassignedRow));
    filterUnassignedRows();
    restoreKebab();
  }

  function keyPage(total, size, requested) {
    const index = Math.max(0, Math.min(requested, Math.ceil(total / size) - 1));
    const start = size * index;
    return { index, start, end: Math.min(total, start + size) };
  }

  let keyIndex = 0;
  for (const id of ['key-category', 'key-size', 'key-prev', 'key-next']) {
    $(id).addEventListener($(id).tagName === 'SELECT' ? 'change' : 'click', () => {
      keyIndex = id === 'key-prev' ? keyIndex - 1 : id === 'key-next' ? keyIndex + 1 : 0;
      filterUnassignedRows();
    });
  }

  function filterUnassignedRows() {
    const q = state.unassignedQuery.trim().toLowerCase();
    const tbody = $('unassigned-body');
    const thead = $('unassigned-thead');
    const empty = $('unassigned-empty');
    const rows = Array.from(tbody.querySelectorAll('tr.unassigned[data-cred]'));
    const credentials = new Map(state.unassigned.map(item => [String(item.id), item]));
    if (state.focusCredential) {
      $('key-category').value = 'all';
      $('unassigned-search').value = '';
      const position = state.unassigned.findIndex(c => c.id === state.focusCredential);
      keyIndex = Math.floor(position / Number($('key-size').value));
      state.focusCredential = null;
    }
    const category = $('key-category').value;
    const matches = state.unassigned.filter(c => {
      const group = c.routing === 'proxy' ? 'ready' : c.upstream?.baseUrl ? 'unknown' : 'needs';
      return (category === 'all' || category === group) && unassignedMatches(c, q);
    });
    const page = keyPage(matches.length, Number($('key-size').value), keyIndex);
    keyIndex = page.index;
    $('key-range').textContent = (matches.length ? page.start + 1 : 0) + '–' + page.end + ' of ' + matches.length;
    $('key-prev').disabled = !page.start;
    $('key-next').disabled = page.end === matches.length;
    const visibleIds = new Set(matches.slice(page.start, page.end).map(c => String(c.id)));
    let shown = 0;
    for (const row of rows) {
      const visible = visibleIds.has(row.dataset.cred);
      if (visible) shown++;
      syncFilteredRow(row, visible);
      const previous = unassignedSearchMotions.get(row);
      const wasHidden = row.hidden;
      const fromOpacity = previous ? getComputedStyle(row.querySelector('.detail-inner')).opacity : (wasHidden ? '0' : '1');
      previous?.cancel();
      unassignedSearchMotions.delete(row);
      if (visible) {
        row.hidden = false;
        row.inert = false;
        const inner = row.querySelector('.detail-inner');
        if ((wasHidden || previous) && inner && typeof inner.animate === 'function' && !reducedMotion()) {
          const motion = inner.animate([{ opacity: fromOpacity, transform: 'translateY(-2px)' }, { opacity: 1, transform: 'translateY(0)' }],
            { duration: 145, easing: 'cubic-bezier(.22, 1, .36, 1)' });
          unassignedSearchMotions.set(row, motion);
          motion.finished.then(() => {
            if (unassignedSearchMotions.get(row) !== motion) return;
            unassignedSearchMotions.delete(row);
            motion.cancel();
          }).catch(() => {});
        }
      } else if (!row.hidden) {
        row.inert = true;
        const inner = row.querySelector('.detail-inner');
        if (inner && typeof inner.animate === 'function' && !reducedMotion()) {
          const motion = inner.animate([{ opacity: fromOpacity, transform: 'translateY(0)' }, { opacity: 0, transform: 'translateY(-2px)' }],
            { duration: 125, easing: 'ease-in' });
          unassignedSearchMotions.set(row, motion);
          motion.finished.then(() => {
            if (unassignedSearchMotions.get(row) !== motion) return;
            unassignedSearchMotions.delete(row);
            motion.cancel();
            if (row.inert) row.hidden = true;
          }).catch(() => {});
        } else row.hidden = true;
      }
    }
    if (thead) thead.classList.toggle('hidden', shown === 0);
    if (empty) {
      empty.textContent = shown === 0
        ? (state.unassigned.length ? 'No unassigned keys match this search.' : 'No unassigned keys — every vaulted key lives in a scanned app\'s config.')
        : '';
      empty.classList.toggle('hidden', shown > 0);
    }
  }

  $('unassigned-search').addEventListener('input', () => {
    keyIndex = 0;
    state.unassignedQuery = $('unassigned-search').value;
    filterUnassignedRows();
  });

  // ---- vault stat filters ----------------------------------------------------------------

  function applyVaultFilter() {
    const appsById = new Map(((state.scan && state.scan.apps) || []).map(app => [app.id, app]));
    const body = $('dash-body');
    for (const row of body.querySelectorAll('.dash-detail[data-key-id]')) {
      const visible = !state.filter || statusGroup(row.providerSlot) === state.filter;
      row.classList.toggle('filtered-out', !visible);
      syncFilteredRow(row, visible && row.classList.contains('open'));
    }
    for (const row of body.querySelectorAll('.dash-app[data-app]')) {
      const app = appsById.get(row.dataset.app);
      const hasMatch = !state.filter || (app && acFacts(app).keys.some(key =>
        isRealKey(key) && statusGroup(key) === state.filter));
      row.classList.toggle('filtered-out', !hasMatch);
    }
    let empty = body.querySelector('[data-filter-empty]');
    const hasVisible = body.querySelector('.dash-row:not(.filtered-out)') || body.querySelector('.dash-app:not(.filtered-out)');
    if (state.filter && !hasVisible && appsById.size) {
      if (!empty) {
        empty = infoRow('dash-zero', '', 6);
        empty.dataset.filterEmpty = 'true';
        body.appendChild(empty);
      }
      empty.firstElementChild.textContent = `No ${vaultFilterLabel(state.filter)} keys found in this scan. Select Show all keys to clear the filter.`;
    } else if (empty) empty.remove();
    announceFilter();
  }

  function setFilter(group) {
    state.filter = (state.filter === group) ? null : group;
    document.querySelectorAll('.stat[data-filter]').forEach((el) => {
      if (el.dataset.filter === 'unassigned') return; // jump tile, not a filter toggle
      el.setAttribute('aria-pressed', String(el.dataset.filter === state.filter));
    });
    applyVaultFilter();
    // The clear affordance names itself.
    const clear = $('btn-filter-clear');
    if (clear) clear.setAttribute('aria-label', state.filter
      ? `Show all keys and clear the ${vaultFilterLabel(state.filter)} filter` : 'Show all keys');
  }

  document.querySelectorAll('.stat[data-filter]').forEach((el) => {
    el.addEventListener('click', () => {
      const f = el.dataset.filter;
      if (f === 'unassigned') { showTab('unassigned'); return; }
      // no filter pill, clicking the ACTIVE tile again clears.
      setFilter(state.filter === f ? null : f);
      if ($('tab-vault').classList.contains('hidden')) showTab('vault');
    });
  });

  // the stat cards are filters, but nothing told you, a small
  // "filter this" hint rides next to the cursor while hovering any stat card.
  const statHint = $('stat-hint');
  document.addEventListener('mousemove', (e) => {
    const card = e.target.closest ? e.target.closest('.stat[data-filter]') : null;
    if (card) {
      statHint.hidden = false;
      statHint.style.left = `${e.clientX + 14}px`;
      statHint.style.top = `${e.clientY + 18}px`;
    } else {
      statHint.hidden = true;
    }
  });

  // the reveal hotspots (Vault blank cells, Unassigned Key column) get
  // the same cursor-riding affordance the stat cards have, "click to reveal" follows the
  // cursor so the hidden interaction is visible before the first click.
  const revealHint = $('reveal-hint');
  document.addEventListener('mousemove', (e) => {
    const spot = e.target.closest ? e.target.closest('.revealable') : null;
    if (spot) {
      revealHint.hidden = false;
      revealHint.style.left = `${e.clientX + 14}px`;
      revealHint.style.top = `${e.clientY + 18}px`;
    } else {
      revealHint.hidden = true;
    }
  });

  // ---- data ------------------------------------------------------------------------------

  async function loadCreds() {
    try {
      const { ok, body } = await api('/admin/credentials', { headers: authHeaders() });
      if (ok) state.creds = body.credentials || [];
      return ok;
    } catch {
      return false;
    }
  }

  let iconRescanTries = 0;
  // The storm gate: one throttled reload pipeline for everything that
  // refreshes the matrix. SSE path → request() = scan only, credentials OFF the storm path,
  // min-interval 10s; the owner's Rescan → requestNow() = full refresh, never throttled.
  let scanActiveTab = 'home';
  const scanViewRefresh = createScanViewRefresh({ renderMatrix, renderAppConnect, activeTab: () => scanActiveTab });
  function markScanViewsDirty() {
    if (!scanViewRefresh.markDirty()) updateActionButtons();
  }
  function flushScanViews(tab) {
    scanActiveTab = tab;
    scanViewRefresh.flush(tab);
  }

  const scanReload = makeReloadScheduler({
    minIntervalMs: 10000,
    run: (bypass) => loadMatrix({ creds: !!bypass, force: !!bypass }),
  });
  let iconRescanTimer = null;
  function scheduleIconRescan() {
    if (iconRescanTries >= 2 || iconRescanTimer) return;
    iconRescanTimer = setTimeout(() => {
      iconRescanTimer = null;
      iconRescanTries += 1;
      scanReload.request(); // through the gate — an icon retry never stacks on a live reload
    }, 3000);
    if (iconRescanTimer.unref) iconRescanTimer.unref();
  }
  async function loadMatrix({ creds = true, force = false, scan = null } = {}) {
    const jobs = state.acDeepJobs;
    const previousScan = state.scan;
    const previousError = state.scanError;
    const previousCreds = JSON.stringify(state.creds);
    const pending = [scan && !force ? { ok: true, body: scan } : api('/admin/apps/scan' + (force ? '?force=1' : ''), { headers: authHeaders() })];
    if (creds) pending.push(api('/admin/credentials', { headers: authHeaders() }));
    const [scanRes, credRes] = await Promise.allSettled(pending);
    if (scanRes.status === 'fulfilled' && scanRes.value.ok) {
      state.scan = currentAppScan(scanRes.value.body);
      if (jobs === state.acDeepJobs) {
        for (const job of state.scan?.deepScanJobs || []) trackDeepScan(job);
      }
      state.scanError = null;
      if (state.scan && state.scan.iconsPending > 0) scheduleIconRescan();
      else iconRescanTries = 0;
    } else {
      state.scanError = scanRes.status === 'fulfilled'
        ? (scanRes.value.body?.error || `HTTP ${scanRes.value.status}`)
        : 'service unreachable';
    }
    if (credRes && credRes.status === 'fulfilled' && credRes.value.ok) {
      state.creds = credRes.value.body.credentials || [];
    }
    if (state.scan && !state.scanError) saveScanCache(localStorage, state.scan, state.creds);
    const panel = $('stored-panel');
    panel.classList.toggle('hidden', false);
    const health = $('svc-health');
    const suffix = scannedSuffix(state.scan);
    if (state.scanError) health.textContent = `scan failed: ${state.scanError}${state.scan ? ' · showing last successful scan' : ''}${suffix}`;
    else if (state.scan && state.scan.summary) {
      const sum = state.scan.summary;
      const apps = sum.apps || 0;
      const appsTxt = `${apps} app${apps === 1 ? '' : 's'} scanned`;
      const issues = (sum.raw || 0) + (sum.stale || 0) + (sum.mismatch || 0);
      health.textContent = issues > 0
        ? `${issues} key issue${issues === 1 ? '' : 's'} in app configs · ${appsTxt}${suffix}`
        : `No key issues found · ${appsTxt}${suffix}`;
    } else {
      health.textContent = `vault state unknown${suffix}`;
    }
    const changed = !sameScanContent(previousScan, state.scan) || previousError !== state.scanError
      || previousCreds !== JSON.stringify(state.creds);
    if (changed) markScanViewsDirty();
    else updateActionButtons();
  }

  // Both manual buttons share the forced scan. Background requests stay throttled.
  async function rescanAll() {
    const scan = $('btn-scan-apps');
    const vault = $('btn-refresh-stored');
    if (scan.disabled) return;
    scan.disabled = vault.disabled = true;
    scan.textContent = 'Scanning…';
    try {
      await scanReload.requestNow();
      if (state.scanError || !state.scan) {
        toast('Scan failed. Check the service and try again.', 'err');
        return;
      }
      const apps = state.scan.summary?.apps || 0;
      toast(['Rescanned — ', apps, ` app${apps === 1 ? '' : 's'}`], 'ok');
    } finally {
      scan.disabled = vault.disabled = false;
      scan.textContent = 'Scan apps';
    }
  }
  $('btn-refresh-stored').addEventListener('click', () => void rescanAll());
  $('btn-scan-apps').addEventListener('click', () => void rescanAll());
  // "Show all" (Vault toolbar, owner pic 2026-11-08): clears the active stat filter.
  $('btn-filter-clear').addEventListener('click', () => setFilter(state.filter));

  function animateTableLayout(table, mutate) {
    const selector = 'thead th, .dash-app > td, .dash-detail.open .detail-inner > *, .unassigned .detail-inner > *';
    const before = new Map(Array.from(table.querySelectorAll(selector))
      .filter(el => el.getClientRects().length)
      .map(el => [el, el.getBoundingClientRect()]));
    mutate();
    if (reducedMotion()) return;
    const after = Array.from(table.querySelectorAll(selector)).filter(el => el.getClientRects().length);
    for (const el of after) {
      const rect = before.get(el);
      if (!rect) {
        playUiMotion(el, [{ opacity: 0 }, { opacity: 1 }], 155);
        continue;
      }
      if (!el.isConnected) continue;
      const next = el.getBoundingClientRect();
      const dx = rect.left - next.left;
      const dy = rect.top - next.top;
      if (Math.abs(dx) + Math.abs(dy) < 1) continue;
      playUiMotion(el, [
        { transform: `translate(${dx}px, ${dy}px)` },
        { transform: 'translate(0, 0)' },
      ], 190);
    }
  }

  // ---- usage column toggle (owner spec 2026-11-09) ----------------------------------------
  // The usage COLUMN is hidden by default; one sign per table expands the table to
  // reveal it (the grid templates re-ratio so header and content stay aligned).
  function bindUsageToggle(btnId, tableId) {
    const btn = $(btnId);
    const table = $(tableId);
    if (!btn || !table) return;
    btn.addEventListener('click', () => {
      const show = !table.classList.contains('show-usage');
      animateTableLayout(table, () => table.classList.toggle('show-usage', show));
      btn.setAttribute('aria-pressed', String(show));
      btn.textContent = (tableId === 'dash-table' ? 'Requests' : 'Usage') + (show ? ' ▾' : ' ▸');
      if (show && tableId === 'dash-table') void loadRequests();
    });
  }
  bindUsageToggle('btn-toggle-usage', 'dash-table');
  bindUsageToggle('btn-toggle-usage-unassigned', 'unassigned-table');

  // ---- cloak-all / one-click repair ------------------------------------------------------

  // Single and bulk actions use the same consumer-scoped targets.
  // Results surface ONLY as a toast (owner spec 2026-11-07: the persistent status line died);
  // full per-key detail stays on the History tab via the server's cloak-run event.
  async function runCloakAll(keyIds) {
    try {
      await runCloakAllRequest(keyIds);
    } catch {
      toast('Connection lost. Rescan to check which keys were protected.', 'err');
    }
  }

  async function refreshVaultActionScan(scan) {
    if (!scan) {
      await loadMatrix();
      return;
    }
    state.scan = currentAppScan(scan);
    await loadCreds();
    markScanViewsDirty();
  }

  async function runCloakAllRequest(keyIds) {
    const res = await api('/admin/apps/cloak-all', {
      method: 'POST',
      headers: authHeaders({ 'content-type': 'application/json' }),
      body: JSON.stringify({ targets: keyIds || actionTargets('cloak') }),
    });
    if (res.status === 403) {
      showNeedsAdminHint('cloak all keys', 'err');
      return;
    }
    if (res.status === 429) {
      toast('A cloak or repair run is already in progress — try again in a moment.', 'warn');
      return;
    }
    if (res.status !== 200 || !res.body || !res.body.scan) {
      toast(`Cloak failed (${res.body?.error || res.status}). Rescan to check the current configuration.`, 'err');
      return;
    }
    const results = res.body.results || [];
    const failed = results.filter(r => r.status === 'failed');
    const skipped = results.filter(r => r.status === 'skipped');
    const ok = results.filter(r => r.status === 'cloaked').length;
    state.lastRun = skipped.length
      ? { skipped: skipped.length, reasons: [...new Set(skipped.map(s => s.error || 'not routable'))],
        historyEventId: res.body.historyEventId }
      : null;
    updateWarnStrip();
    if (!results.length) {
      toast('No new keys are ready to cloak. Review keys in Vault.', 'ok');
      await refreshVaultActionScan(res.body.scan);
      return;
    }
    const parts = [];
    if (ok > 0) {
      parts.push(ok, ` key${ok === 1 ? '' : 's'} cloaked → replaced with safe references. Apps keep working via the proxy.`);
    }
    if (failed.length) {
      parts.push(` ${failed.length} failed: `, failed.map(f => f.mask).join(', '), '.');
    }
    if (skipped.length) {
      const reasons = [...new Set(skipped.map(s => s.error || 'not routable'))].join(', ');
      parts.push(` ${skipped.length} skipped (${reasons}) - the plain-text keys were kept in place.`);
    }
    toast(parts, failed.length ? 'err' : (skipped.length ? 'warn' : 'ok'), toastHistoryAction(res.body?.historyEventId));
    await refreshVaultActionScan(res.body.scan);
  }

  // Global head button: cloak every actionable key when unvaulted raw keys exist, otherwise rescan.
  // Single count source (owner spec 2026-11-08 + crash review 2026-11-09): the click gates on
  // the same count the label shows, countByGroup's 'raw' bucket (raw + raw copy) is NOT the
  // cloak-all job, and letting the two disagree meant "Cloak all N" could act as a rescan.
  $('btn-cloak-all').addEventListener('click', () => {
    const raw = cloakableCount();
    if (raw > 0) void runCloakAll();
    else void loadMatrix();
  });

  // ---- per-key FIX ("make this key cloaked, or explain honestly why not") ---------------

  function fixClick(k, row, connSlot) {
    if (k.action === 'manual') {
      const app = state.scan.apps.find(a => a.id === row.dataset.app);
      const why = k.status === 'stale ref'
        ? 'The reference has no key in Vault. Enter the original key again in ' + app.name + ', then rescan and choose Cloak key.'
        : k.kind === 'ref' && !k.baseUrl && k.refUrl
          ? 'Set the endpoint in ' + app.name + ' to ' + k.refUrl + ', then rescan.'
          : (fixUnavailableReason(k) || 'Cloak could not verify a unique key and endpoint.') +
          ' Check the provider settings in ' + app.name + (app.deepScanAvailable ? ' and run Deep Scan.' : ' and rescan.');
      askConfirm(why + ' No settings changed.', () => {});
      $('btn-ac-confirm').textContent = 'Got it';
      return;
    }
    return askConfirm('Repair ' + (k.providerName || k.provider || 'this provider') +
      ' in ' + (row.dataset.app || 'this app') + '? Cloak will restore the saved Vault endpoint and reference in this configuration.',
      () => void runFix(k, row, connSlot, null));
  }

  function startFixEditor(k, row, connSlot) {
    clearInlineReveal({ id: k.credentialId }, row); // the Fix panel switches from an active reveal like every other panel
    const td = extraRow(row, 0, true); // span derived from the table (the Vault table has 6 columns)
    if (!td) return;
    const editor = beginActionEditor(row, td, 'fix');
    if (!editor) return;
    td.textContent = '';
    const wrap = document.createElement('div');
    wrap.className = 'refresh-box fix-box';
    const note = document.createElement('p');
    note.textContent = 'Enter the API base URL for this key. Cloak checks the destination before saving. A successful model call confirms the connection.';
    const input = document.createElement('input');
    input.type = 'url';
    input.placeholder = 'https://api.vendor.io';
    if (k.baseUrl && k.status !== 'mismatch-raw-proxy') input.value = k.baseUrl;
    const ok = document.createElement('button');
    ok.className = 'primary small';
    ok.textContent = 'Save and cloak';
    const cancel = document.createElement('button');
    cancel.className = 'secondary small';
    cancel.textContent = 'Cancel';
    cancel.addEventListener('click', () => closeActionPanel(row, td));
    ok.addEventListener('click', async () => {
      const url = input.value.trim();
      if (!url) { toast('Paste the vendor base URL first.', 'warn'); return; }
      if (!submitActionEditor(editor)) return;
      ok.disabled = input.disabled = true;
      if (await runFix(k, row, connSlot, url)) closeActionPanel(row, td);
      else if (editor.phase !== 'closed') {
        editor.phase = 'editing';
        ok.disabled = input.disabled = false;
      }
    });
    const fieldRow = document.createElement('div');
    fieldRow.className = 'refresh-field-row';
    fieldRow.appendChild(input);
    const actions = document.createElement('div');
    actions.className = 'refresh-actions';
    actions.append(ok, cancel);
    fieldRow.appendChild(actions);
    wrap.append(note, fieldRow);
    td.appendChild(wrap);
    input.focus();
  }

  async function runFix(k, row, connSlot, baseUrl) {
    let chip = null;
    if (connSlot) {
      connSlot.textContent = '';
      chip = document.createElement('span');
      chip.className = 'conn';
      chip.textContent = 'Repairing…';
      connSlot.appendChild(chip);
    }
    const payload = { app: row.dataset.app, file: k.file, context: k.context, keyId: k.keyId, targetId: k.targetId };
    if (baseUrl) payload.baseUrl = baseUrl;
    try {
      const res = await api('/admin/apps/fix', {
        method: 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify(payload),
      });
      if (res.status === 429) { toast('A cloak or repair run is already in progress — try again in a moment.', 'warn'); return; }
      if (res.status === 403) { showNeedsAdminHint('repair this key', 'err'); return; }
      if (res.status !== 200 || !res.body) {
        toast(`Repair (${k.mask}) failed (${res.body?.error || res.status}). ${res.body?.detail || ''}`.trim(), 'err');
        return;
      }
      const b = res.body;
      if (!baseUrl && k.status === 'mismatch-raw-proxy' && b.reason?.startsWith('no-vendor-destination-known')) {
        startFixEditor(k, row, connSlot);
        return;
      }
      if (b.status === 'already-cloaked') {
        toast(`Repair (${k.mask}): already cloaked — nothing to repair.`, 'ok');
        return true;
      }
      if (b.test && b.credentialId) state.conn.set(k.targetId, { verdict: b.test.verdict, ms: msFromSteps(b.steps) });
      const line = `${b.status}${b.reason ? `: ${b.reason}` : ''}${b.test ? ` · connection test: ${b.test.verdict}` : ''}${b.fixHint ? ` — ${b.fixHint}` : ''}`;
      state.fixMsg.set(k.targetId, line);
      // The result is a toast (owner spec 2026-11-07): transient, colored by outcome, never a
      // persistent line under the composer. Full detail stays on the History tab.
      if (b.status === 'cloaked') {
        const okTest = !b.test || b.test.verdict === 'working' || b.test.verdict === 'reachable';
        const reloadHint = payload.app === 'hermes' ? ' Restart Hermes and start a new chat to use the saved endpoint.' : '';
        toast(`Repair (${k.mask}): configuration saved.` + reloadHint +
          (b.fixHint ? ' ' + b.fixHint : b.test ? ` Cloak probe: ${b.test.verdict}.` : ''), okTest && !b.fixHint ? 'ok' : 'warn', toastHistoryAction(res.body?.historyEventId));
      } else if (b.status === 'failed') {
        toast(`Repair (${k.mask}) failed: ${b.reason || 'unknown reason'}. Check History before retrying.` +
          (b.fixHint ? ` ${b.fixHint}` : ''), 'err', toastHistoryAction(res.body?.historyEventId));
      } else {
        toast(`Repair (${k.mask}) skipped — ${b.reason || 'not routable'}. Check the key settings in Vault.` +
          (b.fixHint ? ` — ${b.fixHint}` : ''), 'warn', toastHistoryAction(res.body?.historyEventId));
      }
      await refreshVaultActionScan(b.scan);
      return b.status === 'cloaked';
    } catch {
      toast(`Repair (${k.mask}) failed — the Cloak service is unreachable. Rescan to check the key.`, 'err');
    } finally {
      // Every exit path (429/403/non-200/throw) must kill the chip; success re-renders the
      // matrix, which detaches it, so a still-attached chip means an early return happened.
      if (chip && chip.isConnected) {
        connSlot.textContent = '';
        renderConn(connSlot, k);
      }
    }
  }

  // Owner-only recovery: the service returns the plaintext to this page's token, and the
  // protection is the decoy layer (default) or the tray dialog (fallback). design decision
  // 2026-11-11 (audit H3): a reveal NEVER touches the clipboard — the plain Web Clipboard
  // API cannot set the Windows history/cloud exclusion formats (helper.ps1:286-289), so a
  // copy would outlive the mask in Win+V and the cloud clipboard. The value is SHOWN on
  // THIS screen, briefly, and re-masks itself.
  const REVEAL_MASK_MS = 15000;

  // Owner rule 2026-11-30: a revealed key shows its own expiry — the raw value, a small
  // gap, then [15]…[1] ticking down — so the 15 s window is visible, not remembered.
  const revealCountdowns = new Map();
  function startRevealCountdown(el, credId) {
    stopRevealCountdown(credId);
    const counter = document.createElement('span');
    counter.className = 'reveal-count';
    let left = Math.max(1, Math.round(REVEAL_MASK_MS / 1000));
    counter.textContent = `[${left}]`;
    el.appendChild(counter);
    const tick = setInterval(() => {
      left -= 1;
      if (left <= 0) { clearInterval(tick); revealCountdowns.delete(credId); return; }
      counter.textContent = `[${left}]`;
    }, 1000);
    revealCountdowns.set(credId, tick);
  }
  function stopRevealCountdown(credId) {
    const tick = revealCountdowns.get(credId);
    if (tick != null) { clearInterval(tick); revealCountdowns.delete(credId); }
  }

  // Owner design 2026-11-13: no passphrase prompt. The reveal is authorized by this page's
  // token; the PROTECTION is the decoy layer (default mode) or the tray balloon (fallback
  // mode). A 403 with reveal_needs_tray_confirm means the tray balloon is up: poll the
  // service until the session is granted or the confirm is denied, then retry once.
  // One reveal per credential at a time: clicking reveal again while the tray-Enter wait
  // is pending used to fire a parallel /broker/reveal request.
  const revealInFlight = new Set();

  async function postReveal(id) {
    if (revealInFlight.has(id)) {
      toast('A reveal for this key is already waiting — confirm or dismiss the tray prompt first.', 'warn');
      return null;
    }
    revealInFlight.add(id);
    try {
      return await postRevealRequest(id);
    } finally {
      revealInFlight.delete(id);
    }
  }

  async function postRevealRequest(id) {
    let res;
    try {
      res = await api(`/admin/credentials/${id}/reveal`, {
        method: 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({}),
      });
    } catch {
      toast('Reveal failed — the Cloak service is unreachable.', 'err');
      return null;
    }
    if (res.status === 403 && res.body?.error === 'reveal_requires_shield') {
      toast(`Reveal needs the Cloak Shield running (tray-confirm mode). ${res.body.hint || ''}`.trim(), 'err');
      return null;
    }
    // Protection core step 4: a REAL key never crosses TCP to
    // the page token, it crosses via the Shield broker, whose tray dialog (physical
    // Enter, once per session) is the human gate. The broker fetched the key from the
    // service over the secret pipe.
    if (res.status === 403 && res.body?.error === 'reveal_needs_broker') {
      toast('Real keys are revealed by the Cloak Shield broker — the tray will ask once (click Confirm)…', 'warn');
      try {
        // The broker needs this page's handshake ticket (audit 2026-11-23). A stale ticket
        // (service restarted since the tab loaded) self-heals: one re-handshake, one retry,
        // no visible error for the owner.
        const askBroker = async (ticket) => fetch(`http://127.0.0.1:8788/broker/reveal/${id}`, {
          method: 'POST',
          headers: ticket ? { 'x-cloak-broker-ticket': ticket } : {},
          body: JSON.stringify({ theme: document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light' }),
          signal: AbortSignal.timeout(60000),
        });
        let br = await askBroker(state.brokerTicket);
        let bb = await br.json().catch(() => ({}));
        // Self-heal: an update restarts the service mid-session,
        // which kills the page ticket and re-keys the pipe under a pending click. One
        // re-handshake + retry on any recoverable class, instead of dead-ending the owner
        // behind a code word.
        const recoverable = (br.status === 403 && (bb.error === 'ticket_required' || bb.error === 'ticket_invalid'))
          || (br.status === 503 && (bb.error === 'vault_unavailable' || bb.error === 'attest_unavailable'));
        if (recoverable) {
          if (await loadClientToken(true)) {
            br = await askBroker(state.brokerTicket);
            bb = await br.json().catch(() => ({}));
          }
        }
        if (br.status === 200 && bb.value) return bb.value;
        if (br.status === 403 && bb.error === 'denied_at_tray') { toast('The reveal was denied at the tray — nothing was shown.', 'err'); return null; }
        if (bb.error === 'ticket_required' || bb.error === 'ticket_invalid') {
          toast('Your dashboard session was refreshed — click reveal once more and it self-heals.', 'warn');
          return null;
        }
        if (bb.error === 'vault_unavailable' || bb.error === 'attest_unavailable') {
          toast('The Cloak Shield could not reach the service — toggle the Shield off and on once, then reveal again.', 'warn');
          return null;
        }
        if (br.status === 403) { toast('The reveal was refused at the Shield — nothing was shown.', 'err'); return null; }
        toast(`The broker refused the reveal (${bb.error || br.status}).`, 'err');
        return null;
      } catch (e) {
        if (e && e.name === 'TimeoutError') toast('The tray confirm window timed out — nothing was revealed.', 'warn');
        else toast('The Cloak Shield broker is not running — start the Shield, then reveal again.', 'err');
        return null;
      }
    }
    if (res.status !== 200) {
      toast(`Reveal denied (${res.body?.error || res.status}). Attempts are rate-limited and audited.`, 'err');
      return null;
    }
    return res.body.value;
  }

  // , 2026-11-30, C2 2026-12-02: one live cell and a 15 s countdown.
  const inlineRevealTimers = new Map();
  let revealEpoch = 0;
  function maskReveal(cell) {
    const id = cell.dataset.revealCred;
    clearTimeout(inlineRevealTimers.get(id));
    inlineRevealTimers.delete(id);
    stopRevealCountdown(id);
    cell.classList.remove('revealed-inline');
    cell.textContent = cell.dataset.keyTag;
    const button = cell.parentElement?.querySelector('.reveal-slot');
    if (button) button.textContent = 'Reveal key';
  }

  async function revealInline(cred, el, keyTag) {
    const id = el.dataset.revealCred;
    if (inlineRevealTimers.has(id)) return maskReveal(el);
    if (el.classList.contains('reveal-busy')) return;
    const epoch = revealEpoch;
    el.classList.add('reveal-busy');
    let value;
    try { value = await postReveal(cred.id); }
    finally { el.classList.remove('reveal-busy'); }
    if (!value || epoch !== revealEpoch) return;
    const live = document.querySelector('[data-reveal-cred="' + escSelector(id) + '"]');
    if (!live || live.dataset.keyTag !== keyTag || !live.getClientRects().length) return;
    live.classList.add('revealed-inline');
    live.textContent = value;
    const button = live.parentElement.querySelector('.reveal-slot');
    if (button) button.textContent = 'Hide key';
    startRevealCountdown(live, id);
    inlineRevealTimers.set(id, setTimeout(() => maskReveal(live), REVEAL_MASK_MS));
  }

  const deleteArmed = new Map();

  async function deleteCredential(id, row) {
    const btn = row && row.querySelector('button.delete');
    if (btn && !deleteArmed.has(id)) {
      deleteArmed.set(id, setTimeout(() => { btn.textContent = 'Delete'; deleteArmed.delete(id); }, 3000));
      btn.textContent = 'Confirm?';
      toast('Click Confirm to delete. Every app using this reference will stop working.', 'warn');
      return;
    }
    if (btn) { clearTimeout(deleteArmed.get(id)); deleteArmed.delete(id); }
    let res;
    try {
      res = await api(`/admin/credentials/${id}`, { method: 'DELETE', headers: authHeaders() });
    } catch {
      toast('Delete failed — the Cloak service is unreachable. The credential is untouched.', 'err');
      return;
    }
    if (res.ok) {
      // delete is confirm-click on this page, no admin hop.
      toast('Deleted locally. Revoke at the provider.', 'warn', res.body?.historyEventId ? { actionLabel: 'History → details', actionFn: () => void openHistoryReceipt(res.body.historyEventId) } : undefined);
    } else {
      toast(`Delete failed (${res.body?.error || res.status}).`, 'err');
      return;
    }
    state.storedSecrets = state.storedSecrets.filter(s => s.id !== id);
    state.conn.delete(id);
    loadMatrix();
  }

  function startPair(cred, row) {
    clearInlineReveal(cred, row);
    const td = extraRow(row, 0, true);
    if (!td) return;
    const editor = beginActionEditor(row, td, 'pair');
    if (!editor) return;
    td.textContent = '';
    const wrap = document.createElement('div');
    wrap.className = 'refresh-box';
    const note = document.createElement('p');
    note.textContent = 'Paste the vendor\'s API base URL (e.g. https://api.vendor.io — from their docs). It is validated and bound to this key; it cannot be changed afterwards through this page.';
    const input = document.createElement('input');
    input.type = 'url';
    input.placeholder = 'https://api.vendor.io';
    const ok = document.createElement('button');
    ok.className = 'primary small';
    ok.textContent = 'Pair this key';
    const cancel = document.createElement('button');
    cancel.className = 'secondary small';
    cancel.textContent = 'Cancel';
    cancel.addEventListener('click', () => closeActionPanel(row, td));
    ok.addEventListener('click', async () => {
      const url = input.value.trim();
      if (!url) { panelError(wrap, 'Paste the vendor base URL first.'); return; }
      if (!submitActionEditor(editor)) return;
      ok.disabled = true;
      try {
        const { status, body } = await api(`/admin/credentials/${cred.id}/bind`, {
          method: 'POST',
          headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify({ upstreamUrl: url, targetId: row.providerSlot?.targetId }),
        });
        if (status === 200 && body.upstreamHost) {
          closeActionPanel(row, td); // close only this request's panel; it may already be filtered or replaced
          void loadMatrix(); // the row's ⋯ menu carries the newly bound real base url
          toast(`Paired to ${body.upstreamHost}. Point the app at the proxy base URL with the reference as the key.`, 'ok', body.historyEventId ? { actionLabel: 'History → details', actionFn: () => void openHistoryReceipt(body.historyEventId) } : undefined);
          return;
        }
        if (status === 403) { panelError(wrap, showNeedsAdminHint('pair this key'), null); return; }
        panelError(wrap, `Pairing failed (${body?.error || status}). ${body?.hint || ''}`, 'Pairing failed. Check the vendor URL.');
      } catch {
        panelError(wrap, 'Pairing failed — the Cloak service is unreachable.');
      } finally {
        if (editor.phase !== 'closed') { editor.phase = 'editing'; ok.disabled = false; }
      }
    });
    const fieldRow = document.createElement('div');
    fieldRow.className = 'refresh-field-row';
    fieldRow.appendChild(input);
    const actions = document.createElement('div');
    actions.className = 'refresh-actions';
    actions.append(ok, cancel);
    fieldRow.appendChild(actions);
    wrap.append(note, fieldRow);
    td.appendChild(wrap);
    input.focus();
  }

  // Model discovery panel (owner's 403 screenshots): per-credential switch that lets the
  // proxy answer the consumer app's discovery probes (/api/tags, /api/show, /api/v1/models,
  // /version) instead of refusing them with 403. The panel renders ONLY from the service's
  // own credentials metadata, the flip is sent, then confirmed by re-reading the metadata;
  // nothing is toggled optimistically.
  function startDiscovery(cred, row) {
    clearInlineReveal(cred, row);
    const td = extraRow(row, 0, true);
    if (!td) return;
    const editor = beginActionEditor(row, td, 'discovery');
    if (!editor) return;
    td.textContent = '';
    const wrap = document.createElement('div');
    wrap.className = 'refresh-box';
    const note = document.createElement('p');
    note.textContent = 'Model discovery paths (/api/tags, /api/show, /api/v1/models, /version) are refused for this key unless allowed here. The switch applies to THIS credential only.';
    const stateLine = document.createElement('div');
    stateLine.className = 'discovery-state';
    const errLine = document.createElement('p');
    errLine.className = 'panel-error hidden';
    const btn = document.createElement('button');
    btn.className = 'primary small';
    const cancel = mkBtn('Close', 'secondary small', () => closeActionPanel(row, td));
    const showError = (msg, notice = 'Could not update model discovery. Check the key settings.') => {
      errLine.textContent = msg;
      errLine.classList.remove('hidden');
      if (notice) toast(notice, 'err');
    };
    let readUnknown = false;
    let shown;
    const renderState = (clearError = true) => {
      if (editor.phase === 'closed' || editor.phase === 'submitting') return;
      const c = (state.creds || []).find(x => x.id === cred.id);
      const ui = discoveryUi(c && !readUnknown ? c.allowDiscovery : undefined);
      shown = ui;
      stateLine.textContent = ui.line;
      btn.textContent = ui.known ? ui.action : 'Reopen to read state';
      btn.disabled = !ui.known;
      if (clearError) {
        errLine.textContent = '';
        errLine.classList.add('hidden');
      }
    };
    editor.refreshMetadata = () => renderState(false);
    renderState();
    btn.addEventListener('click', async () => {
      const c = (state.creds || []).find(x => x.id === cred.id);
      const ui = discoveryUi(c && !readUnknown ? c.allowDiscovery : undefined);
      if (!ui.known || !shown?.known || ui.on !== shown.on) { renderState(); return; }
      if (!submitActionEditor(editor)) return;
      btn.disabled = true;
      try {
        const res = await api(`/admin/credentials/${cred.id}/discovery`, {
          method: 'POST',
          headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify({ enabled: !ui.on, targetId: row.providerSlot?.targetId }),
        });
        if (res.status === 403) {
          showError(showNeedsAdminHint('change model discovery', 'err'), null);
          return;
        }
        if (res.status !== 200) {
          showError(`Discovery update failed (${res.body?.error || res.status}).`);
          return;
        }
        const refreshed = await loadCreds();
        readUnknown = !refreshed;
        if (!refreshed) state.creds = invalidateDiscoveryMetadata(state.creds, cred.id);
        if (editor.phase !== 'closed') { editor.phase = 'editing'; renderState(); }
        toast(`Model discovery ${ui.on ? 'disabled' : 'enabled'} for this key.`, 'ok');
        if (!refreshed) showError('Changed on the service, but the state read back failed — reopen this panel to confirm.', 'Model discovery changed. Reopen the panel to confirm.');
      } catch {
        showError('Discovery update failed — the Cloak service is unreachable.');
      } finally {
        if (editor.phase !== 'closed') {
          editor.phase = 'editing';
          renderState(false);
        }
      }
    });
    const actions = document.createElement('div');
    actions.className = 'refresh-actions';
    actions.append(btn, cancel);
    wrap.append(note, stateLine, errLine, actions);
    td.appendChild(wrap);
  }

  // Global REPAIR (owner-ratified, 2026-11-07 naming 2026-11-09): one click runs the shared
  // per-key repair pipeline over EVERY broken cloak (raw copy values + the 401
  // mismatch-ref-url class, the URL re-point never vaults anything new). Results surface
  // as a toast; full detail lands on the History tab.
  async function runFixAll() {
    const btns = [$('btn-fix-all'), $('btn-fix-all-vault')].filter(Boolean);
    for (const btn of btns) { btn.dataset.busy = '1'; btn.disabled = true; btn.textContent = 'Repairing…'; }
    try {
      const res = await api('/admin/apps/fix-all', {
        method: 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ targets: actionTargets('repair') }),
      });
      if (res.status === 401) {
        toast('Repair was refused — reload the composer page and try again.', 'err');
        return;
      }
      if (res.status === 403) {
        showNeedsAdminHint('repair broken cloaks', 'err');
        return;
      }
      if (res.status === 429) {
        toast('A cloak or repair run is already in progress — try again in a moment.', 'warn');
        return;
      }
      if (res.status !== 200 || !res.body || !res.body.results) {
        toast(`Repair failed (${res.body?.error || res.status}). Rescan to check the current configuration.`, 'err');
        return;
      }
      if (res.body.scan) {
        state.scan = currentAppScan(res.body.scan);
        await loadCreds();
        renderMatrix();
        renderAppConnect();
      }
      const s = res.body.summary || { success: 0, failed: 0, skipped: 0, needsUrl: 0 };
      state.lastRun = (s.skipped || 0) > 0
        ? { skipped: s.skipped, reasons: s.needsUrl ? ['needs URL'] : ['not routable'],
          historyEventId: res.body.historyEventId }
        : null;
      updateWarnStrip();
      const bits = [`${s.success || 0} cloaked`];
      if (s.failed) bits.push(`${s.failed} refused`);
      if (s.needsUrl) bits.push(`${s.needsUrl} needs URL`);
      const otherSkips = (s.skipped || 0) - (s.needsUrl || 0);
      if (otherSkips > 0) bits.push(`${otherSkips} skipped`);
      toast(`Repair: ` + bits.join(' · '), s.failed ? 'err' : (s.success ? 'ok' : 'warn'), toastHistoryAction(res.body?.historyEventId));
    } catch {
      toast('Repair failed — the Cloak service is unreachable.', 'err');
    } finally {
      for (const btn of btns) { delete btn.dataset.busy; btn.disabled = false; }
      updateActionButtons();
    }
  }
  $('btn-fix-all').addEventListener('click', () => void runFixAll());
  $('btn-fix-all-vault').addEventListener('click', () => void runFixAll());

  document.addEventListener('click', () => {
    document.querySelectorAll('.k-menu.show').forEach(m => {
      m.classList.remove('show');
      m.parentElement?.querySelector('.kebab')?.setAttribute('aria-expanded', 'false');
    });
    document.querySelectorAll('.menu-open').forEach(r => r.classList.remove('menu-open'));
    state.openKebab = null;
  });

  // ---------------------------------------------------------------- shield master control

  // The switch is the MASTER control: ON starts the Shield
  // PROCESS in this user session (tray icon appears) and arms it; OFF disarms and stops
  // it (tray icon gone). Contract (Builder A):
  //   POST /admin/shield/toggle {on:true|false} → {status:'started'|'already-running'|
  //     'stopped'|'failed', hint?}
  //   /admin/status carries shieldConnected (LIVENESS heartbeat) + shieldArmed.
  // Display states (liveness always wins, never a lying ON): on / off / not-running
  // ("Shield OFF · not running") / starting… / stopping…. The arm/disarm green visuals
  // remain the state dressing, but only while the process is actually connected.

  function renderShield() {
    const btn = $('btn-shield');
    const on = state.shieldConnected === true && state.shieldArmed === true;
    let ds, label, title;
    if (state.shieldNeedsRetry || state.shieldBusy) {
      const retryWantedOn = state.shieldLastWant !== false;
      ds = state.shieldNeedsRetry ? 'retry' : (state.shieldBusy === 'starting' ? 'starting' : 'stopping');
      label = state.shieldNeedsRetry
        ? (retryWantedOn ? 'Needs attention — click to retry' : 'Stop uncertain — click to retry')
        : (state.shieldBusy === 'starting' ? 'Shield starting…' : 'Shield stopping…');
      title = state.shieldNeedsRetry
        ? (retryWantedOn
          ? 'The Shield did not report back in time — protection is uncertain. Click to run the Shield switch again, or open Run diagnostics first.'
          : 'The Shield stop did not settle — protection state is uncertain. Click to retry the stop, or open Run diagnostics first.')
        : (state.shieldBusy === 'starting'
          ? 'Starting the Shield process in this session — the tray icon appears when it is up.'
          : 'Stopping the Shield process — the tray icon disappears when it is down.');
    } else if (state.shieldConnected === false) {
      ds = 'not-running'; label = 'Shield OFF · not running';
      title = 'The Shield process is not running — click to start it in this session (tray icon appears).';
    } else if (state.shieldConnected === null || state.shieldConnected === undefined) {
      ds = 'unknown'; label = 'Shield state unknown';
      title = 'The Shield has not reported its state yet — click to check and start it if needed.';
    } else if (on) {
      ds = 'on';
      if (state.shieldPaused === true) {
        // Tray pause: the master is ON, the clipboard work is stopped. The
        // toggle stays ON because that is the truth about the master; the label carries the
        // pause so the switch never claims protection the Shield is not providing.
        label = 'Shield ON · paused';
        title = 'Clipboard cloak is PAUSED from the tray icon — copies are left untouched. Click to stop the Shield, or resume from the tray.';
      } else {
        label = 'Shield ON';
        title = 'Clipboard cloak is on — click to stop the Shield (tray icon disappears).';
      }
    } else {
      ds = 'off'; label = 'Shield OFF';
      title = 'Clipboard cloak is off (the Shield process keeps running) — click to turn clipboard cloak on, stop the Shield, or open the tray icon.';
    }
    btn.dataset.state = ds;
    if (ds === 'unknown') btn.removeAttribute('aria-pressed'); // never assert a state we do not know
    else btn.setAttribute('aria-pressed', String(on));
    btn.querySelector('.shield-label').textContent = label;
    btn.title = title;
    // Audit 2026-11-10 #2 ("offers Turn on"): the accessible name must say what clicking
    // does, not just the fact, in the unshielded states the name carries the action.
    const actionable = ds === 'off' || ds === 'not-running' || ds === 'unknown';
    btn.setAttribute('aria-label', actionable ? `${label} — click to turn the Shield on` : label);
  }

  async function refreshShieldState() {
    const request = ++shieldRequest;
    try {
      let { status, ok, body } = await api('/admin/status', { headers: authHeaders() });
      if (needsRehandshake(status, !!state.rehandshaking)) {
        state.rehandshaking = true;
        try {
          sessionStorage.removeItem('cloak-page-token');
          state.apiToken = null;
          await loadClientToken(true);
          if (state.apiToken) ({ status, ok, body } = await api('/admin/status', { headers: authHeaders() }));
        } finally {
          state.rehandshaking = false;
        }
      }
      if (ok && body) {
        receiveShieldCopy(body.shieldCapture, undefined, request);
        if (typeof body.shieldConnected === 'boolean') state.shieldConnected = body.shieldConnected;
        if (typeof body.shieldArmed === 'boolean') state.shieldArmed = body.shieldArmed;
        if (typeof body.shieldPaused === 'boolean') state.shieldPaused = body.shieldPaused;
        if (body.revealMode) state.revealMode = body.revealMode;
        if (typeof body.revealSessionActive === 'boolean') state.revealSessionActive = body.revealSessionActive;
        noteDecoyHit(body.lastDecoyHit, state.lastSeenDecoyHit === null);
      }
    } catch { /* keep the last known honest state */ }
    renderShield();
  }

  // After a toggle, wait for the Shield to AGREE with the command before the switch settles
  // (bounded poll; the honest state renders at every step). DEFECT (2026-11-08): ON settled
  // on shieldConnected alone, but the ARM ack rides the Shield's 750 ms command poll, so the
  // switch fell back to "Shield OFF" (running, cloak off) while the cloak was coming on, and
  // the owner had to click a second time to see ON. Full agreement now: ON waits for
  // connected+armed, OFF waits for not-connected; budget ~13 s (boot ~1-2 s + ack ≤750 ms,
  // generous for slow helper starts) with the busy label ("starting…") covering the whole
  // wait, never a lying OFF mid-toggle.
  async function pollShieldLiveness(target) {
    const agree = () => target
      ? state.shieldConnected === true && state.shieldArmed === true
      : state.shieldConnected === false;
    for (let tries = 0; tries < 26; tries++) {
      await refreshShieldState();
      if (agree()) return true;
      await new Promise((r) => setTimeout(r, 500));
    }
    return agree();
  }

  $('btn-shield').addEventListener('click', async () => {
    const btn = $('btn-shield');
    if (state.shieldBusy) return; // a transition is already in flight
    const wantOn = state.shieldNeedsRetry ? state.shieldLastWant === true : !(state.shieldConnected === true && state.shieldArmed === true);
    state.shieldNeedsRetry = null;  // re-running the switch clears the needs-attention state
    state.shieldLastWant = wantOn;
    state.shieldBusy = wantOn ? 'starting' : 'stopping';
    btn.disabled = true;
    renderShield();
    try {
      // the Shield switch NEVER asks, it is the master control
      // (the tray-confirm gate on this action was removed; the pentest proved the confirm
      // ack was possession-based, so the dialog was friction without security).
      const toggleRes = await api('/admin/shield/toggle', {
        method: 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ on: wantOn }),
      });
      const { status, body } = toggleRes;
      if (status === 409 && body?.error === 'toggle_in_progress') {
        toast(body.detail || 'A Shield switch is already settling — one moment.', 'warn');
        return;
      }
      if (status === 403) { showNeedsAdminHint('control the Shield', 'err'); return; }
      if (status !== 200 || !body) {
        toast(`Shield ${wantOn ? 'start' : 'stop'} failed (${body?.error || status}).`, 'err');
        return;
      }
      if (body.status === 'failed') {
        toast(`Shield could not be ${wantOn ? 'started' : 'stopped'}: ${body.hint || 'the service reported a failure'}`, 'err');
        return;
      }
      if (body.status === 'superseded') {
        await refreshShieldState();
        toast(body.note || 'The stop was replaced by a newer Shield command.', 'warn');
        return;
      }
      if (body.status === 'started' || body.status === 'already-running') {
        const live = await pollShieldLiveness(true);
        if (live) toast('Shield ON — the Shield process is running in this session (tray icon active).', 'ok');
        else {
          state.shieldNeedsRetry = true; state.shieldLastWant = wantOn;
          renderShield();
          toast('The Shield was started but has not reported back yet — protection is uncertain. Click the pill to retry, or open Run diagnostics.', 'warn');
        }
      } else if (body.status === 'stopped') {
        const live = await pollShieldLiveness(false);
        if (live) toast('Shield OFF — the Shield process is stopped (tray icon gone).', 'ok');
        else {
          state.shieldNeedsRetry = true; state.shieldLastWant = wantOn;
          renderShield();
          toast('The Shield stop was issued but it still reports in — protection state uncertain. Click the pill to retry, or open Run diagnostics.', 'warn');
        }
      } else {
        await refreshShieldState();
        toast(`Shield: unexpected response "${body.status}".`, 'warn');
      }
    } catch {
      toast('Shield command failed — the Cloak service is unreachable.', 'err');
    } finally {
      state.shieldBusy = null;
      btn.disabled = false;
      await refreshShieldState();
    }
  });

  // ---------------------------------------------------------------- diagnostics + restart

  const SERVICE_ACTION_TIMEOUT_MS = 15000;

  async function serviceActionRequest(request, timeoutMs = SERVICE_ACTION_TIMEOUT_MS) {
    const controller = new AbortController();
    let timer;
    try {
      return await Promise.race([
        request(controller.signal),
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            controller.abort();
            reject(new Error('service-action-timeout'));
          }, timeoutMs);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  function diagnosticsPanel(card) {
    card.textContent = '';
    const head = document.createElement('div');
    head.className = 'diag-head';
    const title = document.createElement('span');
    title.textContent = 'Diagnostics';
    head.append(title, mkBtn('Close', 'secondary small', () => {
      setOverview('close');
      $('btn-diagnostics').focus({ preventScroll: true });
    }));
    card.appendChild(head);
    return card;
  }

  function plainDiagText(check) {
    const plain = {
      storage: check.status === 'ok'
        ? 'Vault storage: machine bound — the key is wrapped by Windows for this machine, so a copied vault folder does not open elsewhere.'
        : 'Vault storage: portable — the key is a plain file beside the encrypted data, so a copied vault folder decrypts on another machine.',
      vault: check.status === 'ok'
        ? 'Vault opens; every stored credential can be decrypted.'
        : 'Some stored credentials fail to decrypt or are missing — run "cloak doctor" for the full probe.',
    };
    const mapped = plain[check.id];
    if (mapped) return check.hint ? `${mapped} ${check.hint}` : mapped;
    return check.hint ? `${check.summary || check.id} — ${check.hint}` : (check.summary || check.id);
  }

  // A late report may update its content, never the user's panel choice.
  let diagnosticsPending = false;
  async function runDiagnostics() {
    setOverview('diagnostics');
    if (diagnosticsPending) return;
    diagnosticsPending = true;
    const card = $('diag-card');
    card.setAttribute('aria-busy', 'true');
    diagnosticsPanel(card);
    const loading = document.createElement('div');
    loading.className = 'diag-row';
    loading.textContent = 'Checking the Cloak service…';
    card.appendChild(loading);
    try {
      const { status, body } = await serviceActionRequest(signal => api('/admin/service/diagnostics', {
        method: 'POST',
        headers: authHeaders(),
        signal,
      }));
      if (status !== 200 || !body || !Array.isArray(body.checks) || !body.checks.length ||
          body.checks.some(check => !check || typeof check.id !== 'string' || !['ok', 'warn', 'fail'].includes(check.status))) {
        const err = document.createElement('div');
        err.className = 'diag-row';
        err.textContent = `Diagnostics failed (${body?.error || status}) — try again, or run cloak doctor in a terminal for the full probe.`;
        card.appendChild(err);
        const message = 'Diagnostics failed. Try again or run cloak doctor.';
        toast(message, 'err');
      } else {
        const issues = body.checks.filter(check => check.status !== 'ok');
        toast(issues.length ? 'Diagnostics found ' + issues.length + (issues.length === 1 ? ' issue.' : ' issues.') + ' Review the checks.'
          : 'Diagnostics complete. All checks passed.', issues.some(check => check.status === 'fail') ? 'err' : issues.length ? 'warn' : 'ok');
        for (const check of body.checks) {
          const row = document.createElement('div');
          row.className = 'diag-row';
          const dot = document.createElement('span');
          dot.className = `diag-dot diag-${check.status === 'ok' ? 'ok' : check.status === 'warn' ? 'warn' : 'fail'}`;
          const text = document.createElement('span');
          text.className = 'diag-text';
          text.textContent = plainDiagText(check);
          row.append(dot, text);
          card.appendChild(row);
        }
        if (body.note) {
          const note = document.createElement('div');
          note.className = 'diag-note';
          note.textContent = body.note;
          card.appendChild(note);
        }
      }
    } catch (error) {
      const err = document.createElement('div');
      err.className = 'diag-row';
      err.textContent = error.message === 'service-action-timeout'
        ? 'Diagnostics timed out. Try again, or run cloak doctor in a terminal.'
        : 'Diagnostics failed — the Cloak service is unreachable.';
      card.appendChild(err);
      toast(err.textContent, 'err');
    } finally {
      loading.remove();
      card.setAttribute('aria-busy', 'false');
      diagnosticsPending = false;
    }
  }
  const whyInfoBtn = $('overview-why-info');
  if (whyInfoBtn) whyInfoBtn.addEventListener('click', () => {
    const why = $('overview-why');
    const open = whyInfoBtn.getAttribute('aria-expanded') === 'true';
    whyInfoBtn.setAttribute('aria-expanded', String(!open));
    whyInfoBtn.setAttribute('aria-label', open ? 'Show the protection warning' : 'Hide the protection warning');
    if (why) why.classList.toggle('hidden', open);
  });
  $('btn-diagnostics').addEventListener('click', () => {
    if ($('tile-overview').dataset.open === 'diagnostics') setOverview('close');
    else void runDiagnostics();
  });

  // Reveal protection + decoy rotation moved BACK to the tray menu (
  // "bring it to the shield tray"). The tray click is the human act, so the service runs
  // these on the shield token directly. The dashboard keeps the READ side only (the mode
  // rides /admin/status and the tray-mode session banner).

  const RESTART_TIMEOUT_MS = 15000;

  function setServicePillRestarting() {
    setService('restarting', 'restarting the cloak service…');
  }

  async function restartReturn() {
    sessionStorage.removeItem('cloak-page-token');
    state.apiToken = null;
    await serviceActionRequest(() => checkService());
    return navbarCheck.dataset.state === 'ok';
  }

  async function doRestart() {
    const btn = $('btn-restart');
    if (btn.disabled) return;
    btn.disabled = true;
    btn.textContent = 'Restarting…';
    try {
      const res = await serviceActionRequest(signal => api('/admin/service/restart', { method: 'POST', headers: authHeaders(), signal }));
      if (res.status === 409) {
        toast('This service runs in inline mode — restart it from its own console window.', 'warn');
        return;
      }
      if (res.status === 403) {
        // M5 (audit 2026-11-12): restarting is admin-scoped now, say so in plain words
        // instead of "Restart failed (admin_only)".
        showNeedsAdminHint('restart the Cloak service');
        return;
      }
      if (res.status !== 202) {
        toast(`Restart failed (${res.body?.error || res.status}).`, 'err');
        return;
      }
      setServicePillRestarting();
      toast('Restarting the Cloak service — cloaked apps lose the proxy for a few seconds.', 'warn');
      const started = Date.now();
      let back = false;
      while (Date.now() - started < RESTART_TIMEOUT_MS) {
        await new Promise(resolve => setTimeout(resolve, Math.min(1000, RESTART_TIMEOUT_MS - (Date.now() - started))));
        const remaining = RESTART_TIMEOUT_MS - (Date.now() - started);
        if (remaining <= 0) break;
        try {
          const response = await serviceActionRequest(signal => fetch('/healthz', { signal, cache: 'no-store' }), remaining);
          if (response.ok) { back = true; break; }
        } catch { /* still down */ }
      }
      if (!back) {
        setService('error', 'cloak service unreachable');
        setStatus('error', 'The service did not come back within 15 s — it may still be starting. Use Retry restart.');
        toast('The service did not come back within 15 s. Check the service window; Retry restart is available.', 'err');
        btn.textContent = 'Retry restart'; // the one retry the contract promises
        return;
      }
      const secs = Math.max(1, Math.round((Date.now() - started) / 1000));
      btn.textContent = 'Restart service';
      if (!await restartReturn()) {
        toast('The service is responding, but dashboard reconnection failed. Reload the page to reconnect.', 'err');
        return;
      }
      toast(['Service back — reconnected in ', secs, 's'], 'ok');
    } catch (error) {
      toast(error.message === 'service-action-timeout'
        ? 'Restart timed out. The service may still be restarting; reload the page to reconnect.'
        : 'Restart failed — the Cloak service is unreachable.', 'err');
      btn.textContent = 'Restart service';
    } finally {
      btn.disabled = false;
      if (btn.textContent === 'Restarting…') btn.textContent = 'Restart service';
    }
  }

  const restartArmed = new Map();
  $('btn-restart').addEventListener('click', () => {
    const btn = $('btn-restart');
    if (btn.disabled) return;
    if (!restartArmed.has('restart')) {
      restartArmed.set('restart', setTimeout(() => {
        btn.textContent = 'Restart service';
        btn.title = 'Restart the Cloak service (asks to confirm)';
        restartArmed.delete('restart');
      }, 5000));
      btn.textContent = 'Restart service?';
      btn.title = 'All cloaked apps lose the proxy for a few seconds — click again to confirm';
      return;
    }
    clearTimeout(restartArmed.get('restart'));
    restartArmed.delete('restart');
    btn.title = 'Restart the Cloak service (asks to confirm)';
    void doRestart();
  });

  // ---------------------------------------------------------------- toast

  const TOAST_MS = 7000;
  const TOAST_CAP = 50;
  // Recent notices: memory only, newest last. On Home the
  // latest line opens the log. Other tabs keep their floating toast.
  const toastLog = [];
  let toastUnread = 0;
  let toastCollapsed = false;
  let toastTimer = null;
  let toastHovered = false;
  let toastFocused = false;
  function scheduleToastDismiss() {
    if (toastHovered || toastFocused) return;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      const t = $('toast');
      if (t) t.classList.remove('show');
    }, TOAST_MS);
  }
  function pauseToastDismiss() {
    clearTimeout(toastTimer);
    toastTimer = null;
  }

  const onHome = () => {
    const pane = $('tab-home');
    return !!pane && !pane.classList.contains('hidden');
  };

  function renderToastStrip() {
    const strip = $('toast-strip');
    if (!strip) return;
    const e = toastLog.at(-1);
    strip.hidden = !e;
    const act = $('toast-action');
    act.hidden = !e?.actionFn;
    act.textContent = e?.actionLabel || '';
    act.title = act.textContent;
    act.onclick = e?.actionFn ? () => e.actionFn() : null;
    if (!e) {
      $('toast-text').textContent = '';
      return;
    }

    strip.dataset.level = e.level || 'info';
    $('toast-time').textContent = toastClock(e.ts);
    const message = document.createElement('span');
    message.textContent = e.text;
    $('toast-text').replaceChildren(message);
    const count = toastRepeatCount(toastLog);
    const repeat = $('toast-repeat');
    repeat.hidden = count < 2;
    repeat.textContent = count > 1 ? '×' + count : '';
    updateToastUnread();
    setToastCollapsed(toastCollapsed);
  }

  function updateToastUnread() {
    const badge = $('toast-unread');
    badge.hidden = !toastUnread;
    badge.textContent = toastUnread ? toastUnread + ' new' : '';
    const label = 'Open recent notices' + (toastUnread ? ', ' + toastUnread + ' new' : '');
    $('toast-line-open').setAttribute('aria-label', label);
  }

  function setToastCollapsed(collapsed) {
    toastCollapsed = collapsed;
    const strip = $('toast-strip');
    const btn = $('toast-collapse');
    if (strip) strip.classList.toggle('collapsed', collapsed);
    $('toast-line-open').inert = collapsed;
    if (btn) {
      btn.setAttribute('aria-expanded', String(!collapsed));
      btn.setAttribute('aria-label', collapsed ? 'Show notice line' : 'Hide notice line');
      btn.textContent = collapsed ? '‹' : '›';
    }
  }

  function renderToastLog() {
    const list = $('toast-log-list');
    if (!list) return;
    list.textContent = '';
    for (const e of toastLog) {
      const li = document.createElement('li');
      li.className = 'toast-log-item' + (e.level ? ` toast-${e.level}` : '');
      const time = document.createElement('time');
      time.textContent = toastClock(e.ts);
      const msg = document.createElement('span');
      msg.className = 'tli-msg';
      msg.textContent = e.text;
      li.append(time, msg);
      if (e.actionLabel && e.actionFn) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'secondary small toast-action';
        btn.textContent = e.actionLabel;
        btn.addEventListener('click', () => {
          setToastLogOpen(false);
          e.actionFn();
        });
        li.append(btn);
      }
      list.append(li);
    }
  }

  function setToastLogOpen(open) {
    const pop = $('toast-log');
    if (!pop) return;
    pop.hidden = !open;
    if (!open) return;
    toastUnread = 0;
    updateToastUnread();
    renderToastLog();
    const list = $('toast-log-list');
    list.scrollTop = list.lastElementChild?.offsetTop || 0;
    list.focus({ preventScroll: true });
  }

  if ($('toast-line-open')) {
    // the line itself is the log opener: the action chip and the
    // chevron are separate buttons beside it, never nested inside it.
    $('toast-line-open').addEventListener('click', () => setToastLogOpen(true));
    $('toast-collapse').addEventListener('click', () => setToastCollapsed(!toastCollapsed));
    $('toast-log-close').addEventListener('click', () => {
      setToastLogOpen(false);
      $('toast-line-open').focus();
    });
    $('toast-log-clear').addEventListener('click', () => {
      toastLog.length = 0;
      toastUnread = 0;
      updateToastUnread();
      renderToastStrip();
      setToastLogOpen(false);
      $($('pane-apps').hidden ? 'tab-composer' : 'tab-apps').focus();
    });
    $('toast-log').addEventListener('pointerdown', (e) => {
      if (e.target === $('toast-log')) {
        setToastLogOpen(false);
        $('toast-line-open').focus();
      }
    });
    document.addEventListener('keydown', (e) => {
      const pop = $('toast-log');
      if (e.key === 'Escape' && pop && !pop.hidden) {
        setToastLogOpen(false);
        $('toast-line-open').focus();
      }
    });
  }

  function toast(parts, level = null, opts = null) {
    const entry = {
      ts: Date.now(),
      level,
      text: (Array.isArray(parts) ? parts : [parts]).map(String).join(''),
    };
    if (opts && typeof opts.actionLabel === 'string' && typeof opts.actionFn === 'function') {
      entry.actionLabel = opts.actionLabel;
      entry.actionFn = opts.actionFn;
    }
    pushToastEntry(toastLog, entry, TOAST_CAP);
    const logOpen = !$('toast-log').hidden;
    toastUnread = logOpen ? 0 : Math.min(toastUnread + 1, toastLog.length);
    toastCollapsed = false;
    renderToastStrip();
    if (logOpen) renderToastLog();

    // Home prints it in the band; other tabs keep the floating toast.
    if (onHome()) {
      const t = $('toast');
      if (t) t.classList.remove('show');
      return;
    }

    const t = $('toast');
    t.textContent = '';
    t.classList.remove('toast-ok', 'toast-warn', 'toast-err');
    if (level) t.classList.add(`toast-${level}`);
    for (const p of (Array.isArray(parts) ? parts : [parts])) {
      if (typeof p === 'string') {
        t.appendChild(document.createTextNode(p));
      } else {
        const b = document.createElement('b');
        b.textContent = String(p);
        t.appendChild(b);
      }
    }
    if (opts && typeof opts.actionLabel === 'string' && typeof opts.actionFn === 'function') {
      t.appendChild(document.createTextNode(' '));
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'secondary small toast-action';
      btn.textContent = opts.actionLabel;
      btn.addEventListener('click', () => {
        pauseToastDismiss();
        t.classList.remove('show');
        opts.actionFn();
      });
      t.appendChild(btn);
    }
    t.classList.add('show');
    t.onmouseenter = () => { toastHovered = true; pauseToastDismiss(); };
    t.onmouseleave = () => { toastHovered = false; scheduleToastDismiss(); };
    t.onfocusin = () => { toastFocused = true; pauseToastDismiss(); };
    t.onfocusout = () => { toastFocused = false; scheduleToastDismiss(); };
    pauseToastDismiss();
    scheduleToastDismiss();
  }

  function showNeedsAdminHint(action, level = 'warn') {
    const msg = `Open Cloak as administrator to ${action}.`;
    toast(msg, level);
    return msg;
  }

  // ---------------------------------------------------------------- tabs + history feed

  const HIST_DEFAULT_LIMIT = 200;
  const HIST_MAX_LIMIT = 1000;

  const hist = {
    timer: null,          // 10s auto-refresh, ONLY while the History tab is visible
    limit: HIST_DEFAULT_LIMIT,
    showAll: false,       // "All" → all=1 (successful proxy requests included)
    type: '',
    events: [],
    nextCursor: null,
    attentionCount: null,
    targetEvent: null,
    scrollTop: 0,
    loaded: false,
    expanded: new Set(),  // cloak-run event ids with the details section open (survives re-renders)
    dock: false,          // open on the newest bubble (chat with AI), consumed on next render
    seenIds: new Set(),   // ids seen at the previous render, for the polite "N new below"
    lastLimit: HIST_DEFAULT_LIMIT,
    reqSeq: 0,            // monotonically increasing request id; stale responses are ignored
    count: null,          // events in the last loaded page (null = never loaded) - the tab peek reads it
    attn: 0,              // how many of those need attention (failed/skipped/not-success)
    integrityKey: '',     // R1-C: the last security-history break already shown to the owner
  };

  // Compact navbar: every section in one cycle, Docs included.
  // dir is the direction of travel for the title slide (+1 next, -1 prev, 0 no motion).
  const NAV_ORDER = ['home', 'vault', 'unassigned', 'history', 'docs'];
  const NAV_LABELS = { home: 'Home', vault: 'Vault', unassigned: 'Unassigned', history: 'History', docs: 'Docs' };
  let compactIdx = 0;

  function setCompactTitle(name, dir = 0) {
    const el = $('nav-compact-title');
    if (!el) return;
    el.textContent = NAV_LABELS[name] || 'Home';
    el.classList.remove('slide-next', 'slide-prev');
    if (!dir) return;
    void el.offsetWidth; // restart the slide when the same direction repeats
    el.classList.add(dir > 0 ? 'slide-next' : 'slide-prev');
  }

  function showTab(name, dir = 0) {
    revealEpoch++;
    clearInlineRevealTimers();
    if (name === 'vault' && $('dash-table')?.classList.contains('show-usage')) void loadRequests();
    const tabs = ['home', 'vault', 'unassigned', 'history'];
    const active = tabs.includes(name) ? name : 'home'; // default and anything unknown → Home
    const statHint = $('stat-hint');
    const revealHint = $('reveal-hint');
    if (statHint) statHint.hidden = true;
    if (revealHint) revealHint.hidden = true;
    for (const t of tabs) {
      const btn = $(`tab-btn-${t}`);
      const pane = $(`tab-${t}`);
      const on = t === active;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', String(on));
      btn.tabIndex = on ? 0 : -1;
      pane.classList.toggle('hidden', !on);
    }
    flushScanViews(active);
    if (active === 'history') {
      hist.dock = !hist.loaded;
      startHistoryPolling();
    } else stopHistoryPolling();
    // Only Home uses the notice band.
    if (active === 'home') {
      const t = $('toast');
      if (t) t.classList.remove('show');
    }
    compactIdx = Math.max(0, NAV_ORDER.indexOf(active));
    setCompactTitle(active, dir);
    // the demo's pill/beam spring chase the newly active tab
    requestAnimationFrame(() => syncNavIndicator(false));
    if (['vault', 'unassigned', 'history'].includes(active)) {
      playUiMotion($(`tab-${active}`), [
        { opacity: 0.55, transform: 'translateY(3px)' },
        { opacity: 1, transform: 'translateY(0)' },
      ], 160);
    }
  }

  function startHistoryPolling() {
    if (hist.timer) return;
    void loadHistory();
    hist.timer = setInterval(() => void loadHistory(), 10000);
  }

  function stopHistoryPolling() {
    hist.reqSeq++;
    if (hist.timer) { clearInterval(hist.timer); hist.timer = null; }
  }

  // Owner-ratified bubble color formula (counts per event; single events use 1/0 or 0/1):
  //   all success (failed === 0, success > 0) → green
  //   0 < failed < success                    → orange
  //   failed > success > 0                    → red
  //   failed > 0 && success === 0             → dark purple (filled)
  //   nothing succeeded AND nothing failed (all skipped, 2026-11-07 owner call) → orange:
  //   a run where nothing got cloaked needs attention even though nothing failed.
  function histColorClass(success, failed, skipped = 0) {
    // Semantic severity: red = failed,
    // amber = skipped/partial, green = all success. The saturated all-failed purple is gone.
    if (failed > 0) return 'hist-red';
    if (skipped > 0) return 'hist-amber';
    if (success > 0) return 'hist-green';
    return '';
  }

  function histTimeLabel(ts) {
    const d = new Date(ts);
    if (!ts || isNaN(d.getTime())) return String(ts || '');
    const p = (n) => String(n).padStart(2, '0');
    return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }

  // Chat layout (owner spec 2026-11-07): bubble LEFT, HH:MM:SS label to its RIGHT on the
  // same row (right-aligned; muted mono, small). The bubble is a chat bubble, max ~72%
  // width with a larger corner on the timestamp side, never a full-width slab.
  function histItem(colorClass, ts) {
    const item = document.createElement('div');
    item.className = 'hist-item';
    const bubble = document.createElement('div');
    bubble.className = 'hist-bubble' + (colorClass ? ` ${colorClass}` : '');
    const time = document.createElement('span');
    time.className = 'hist-time';
    time.textContent = histTimeLabel(ts);
    item.append(bubble, time);
    return { item, bubble };
  }

  function histVerdictClass(verdict) {
    const v = String(verdict || '').toLowerCase();
    if (['success', 'cloaked', 'ok', 'working'].includes(v)) return 'hist-v-ok';
    if (['failed', 'fail', 'error', 'auth-rejected', 'unreachable'].includes(v)) return 'hist-v-fail';
    return 'hist-v-skip';
  }

  // "Probe attempts" subsection (owner spec 2026-11-07): the probe requests a cloak run or
  // fix fired are full details of that run, they live INSIDE its expander, not as separate
  // bubbles. Each row is the same compact line a standalone proxy bubble carries.
  function probeAttemptsSection(probes) {
    const wrap = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'hist-detail-title';
    title.textContent = `Probe attempts (${probes.length})`;
    wrap.appendChild(title);
    for (const p of probes) {
      const q = p.req || {};
      const row = document.createElement('div');
      row.className = 'hist-krow';
      row.textContent = `${q.method || '?'} ${q.path || ''} → ${q.destination || '?'} · ${q.status === undefined || q.status === null ? '?' : q.status}`;
      wrap.appendChild(row);
    }
    return wrap;
  }

  function cloakRunDetails(ev, probes = []) {
    const r = ev.run || {};
    const wrap = document.createElement('div');
    wrap.className = 'hist-detail' + (hist.expanded.has(ev.id) ? '' : ' hidden');

    const keysTitle = document.createElement('div');
    keysTitle.className = 'hist-detail-title';
    keysTitle.textContent = 'Per key';
    wrap.appendChild(keysTitle);
    for (const pk of (r.perKey || [])) {
      const row = document.createElement('div');
      row.className = 'hist-krow';
      const app = document.createElement('b');
      app.textContent = pk.app || '(unknown app)';
      const key = document.createElement('span');
      key.textContent = ` · ${pk.keyMask || '?'}`;
      const verdict = document.createElement('span');
      verdict.className = histVerdictClass(pk.verdict);
      verdict.textContent = ` · ${pk.verdict || '?'}`;
      row.append(app, key, verdict);
      if (pk.reason) {
        const reason = document.createElement('span');
        reason.className = 'hist-reason';
        reason.textContent = ` · ${pk.reason}`;
        row.appendChild(reason);
      }
      wrap.appendChild(row);
    }

    const changes = r.changes || [];
    if (changes.length) {
      const chTitle = document.createElement('div');
      chTitle.className = 'hist-detail-title';
      chTitle.textContent = 'Changes';
      wrap.appendChild(chTitle);
      for (const c of changes) {
        const row = document.createElement('div');
        row.className = 'hist-crow';
        const file = document.createElement('b');
        file.textContent = c.file || '?';
        const rest = document.createElement('span');
        rest.textContent = `: ${c.from} → ${c.to}`;
        row.append(file, rest);
        wrap.appendChild(row);
      }
    }

    if (probes.length) wrap.appendChild(probeAttemptsSection(probes));
    return wrap;
  }

  function animateHistoryDetail(detail, open) {
    const previous = historyDetailMotions.get(detail);
    const currentHeight = previous ? detail.getBoundingClientRect().height : (open ? 0 : detail.scrollHeight);
    const currentOpacity = previous ? getComputedStyle(detail).opacity : (open ? '0' : '1');
    previous?.cancel();
    historyDetailMotions.delete(detail);
    if (open) detail.classList.remove('hidden');
    if (reducedMotion() || typeof detail.animate !== 'function') {
      detail.classList.toggle('hidden', !open);
      detail.style.height = '';
      detail.style.overflow = '';
      return;
    }
    const targetHeight = open ? detail.scrollHeight : 0;
    detail.style.overflow = 'clip';
    const motion = detail.animate([
      { height: `${currentHeight}px`, opacity: currentOpacity },
      { height: `${targetHeight}px`, opacity: open ? 1 : 0 },
    ], { duration: 170, easing: 'cubic-bezier(.22, 1, .36, 1)' });
    historyDetailMotions.set(detail, motion);
    motion.finished.then(() => {
      if (historyDetailMotions.get(detail) !== motion) return;
      historyDetailMotions.delete(detail);
      motion.cancel();
      detail.style.height = '';
      detail.style.overflow = '';
      if (!open) detail.classList.add('hidden');
    }).catch(() => {});
  }

  function attachExpander(bubble, detail, ev) {
    const btn = mkBtn(hist.expanded.has(ev.id) ? 'details ▴' : 'details ▾', 'secondary small hist-details', () => {
      const open = !hist.expanded.has(ev.id);
      if (open) hist.expanded.add(ev.id); else hist.expanded.delete(ev.id);
      btn.textContent = open ? 'details ▴' : 'details ▾';
      btn.setAttribute('aria-expanded', String(open));
      if (detail) animateHistoryDetail(detail, open);
    });
    btn.setAttribute('aria-expanded', String(hist.expanded.has(ev.id)));
    if (detail) bubble.append(btn, detail);
    return btn;
  }

  function appendRepeatFold(bubble, ev, group) {
    const detail = document.createElement('div');
    detail.className = 'hist-fold' + (hist.expanded.has(ev.id) ? '' : ' hidden');
    const titleEl = document.createElement('div');
    titleEl.className = 'hist-detail-title';
    titleEl.textContent = `Repeated ${group.count} times`;
    const row = document.createElement('div');
    row.className = 'hist-krow';
    row.textContent = `first ${histTimeLabel(ev.ts)} → last ${histTimeLabel(new Date(group.lastTs).toISOString())} · ×${group.count}`;
    detail.append(titleEl, row);
    attachExpander(bubble, detail, ev);
  }

  function historyAppMention(name, unknown = false) {
    const span = document.createElement('span');
    span.className = 'hist-app' + (unknown ? ' hist-app-unknown' : '');
    span.textContent = name;
    return span;
  }

  function activityDetails(ev, probes = [], group = null) {
    const a = ev.activity || {}, q = ev.req || {}, e = ev.event || {};
    const detail = document.createElement('div');
    detail.className = 'hist-detail' + (hist.expanded.has(ev.id) ? '' : ' hidden');
    const rows = [ ['Time', ev.ts], ['Activity', a.type || 'Legacy event'], ['Action', e.action || a.action],
      ['Actor', a.actor], ['Target app', a.appName || a.appId], ['Configured app', q.bindingAppId], ['Binding', q.bindingId || a.bindingId],
      ['Observed caller', q.probe ? 'Cloak probe' : q.caller?.state === 'verified' ? q.caller.appName : (ev.kind === 'proxy-request' ? 'Unknown app' : null)],
      ['Caller evidence', q.caller?.evidence || q.caller?.reason], ['Identity update', q.enriched ? 'Linked after the request was recorded' : null],
      ['HTTP status', q.status],
      ['Requests using this key at dispatch (including this request)', q.concurrentAtStart],
      ['Destination check', Number.isFinite(q.resolutionMs) ? q.resolutionMs + ' ms' : null],
      ['Vault read', Number.isFinite(q.vaultReadMs) ? q.vaultReadMs + ' ms' : null],
      ['Response filter setup', Number.isFinite(q.scrubberSetupMs) ? q.scrubberSetupMs + ' ms' : null],
      ['Upstream request started', Number.isFinite(q.upstreamStartMs) ? q.upstreamStartMs + ' ms from proxy entry' : null],
      ['Waiting for headers', Number.isFinite(q.upstreamStartMs) && Number.isFinite(q.upstreamHeadersMs) ? (q.upstreamHeadersMs - q.upstreamStartMs) + ' ms' : null],
      ['Next step', q.status === 429 ? 'Check the limit at the response source before retrying.' :
        q.status === 401 ? 'Check the configured credential and endpoint.' :
        q.deliveryOutcome === 'interrupted' ? 'Check the app connection and retry.' : null],
      ['Upstream headers', Number.isFinite(q.upstreamHeadersMs) ? `${q.upstreamHeadersMs} ms` : null],
      ['First byte from upstream', Number.isFinite(q.upstreamFirstByteMs) ? `${q.upstreamFirstByteMs} ms` : null],
      ['First byte sent by Cloak', Number.isFinite(q.firstForwardedByteMs) ? `${q.firstForwardedByteMs} ms` : null],
      ['Total time in Cloak', Number.isFinite(q.totalMs) ? `${q.totalMs} ms` : null], ['Response source', q.responseSource || (ev.kind === 'proxy-request' ? 'Unknown (older event)' : null)],
      ['Delivery', q.deliveryOutcome || (ev.kind === 'proxy-request' ? 'Not recorded' : null)], ['Request', q.method ? `${q.method} ${q.path || ''}` : null],
      ['Destination', q.destination], ['Result', e.result || e.verdict], ['Configuration', e.configuration], ['Reason', e.reason || q.reason],
      ['Operation', a.operationId], ['Credential record', a.credentialId || q.credentialId], ['Key record', a.keyId] ];
    for (const [label, value] of rows) {
      if (value === undefined || value === null || value === '') continue;
      const row = document.createElement('div');
      row.className = 'hist-krow';
      const title = document.createElement('b');
      title.textContent = label + ': ';
      row.append(title, document.createTextNode(String(value)));
      detail.appendChild(row);
    }
    if (e.summary) {
      const row = document.createElement('div'); row.className = 'hist-krow';
      row.textContent = e.action === 'quick-scan' ? `${e.summary.apps || 0} apps · ${e.summary.raw || 0} raw keys · ${e.summary.cloaked || 0} cloaked keys`
        : e.action === 'deep-scan' ? `${e.summary.completedFiles || 0} of ${e.summary.totalFiles || 0} sources checked · ${e.summary.skipped || 0} skipped` +
          (e.summary.savedSelection ? ' · ' + e.summary.activeKeys + ' saved active API keys · Routes unverified'
            : e.summary.serviceChecked === true ? ` · ${e.summary.activeKeys} matched API keys · ${e.summary.unroutedKeys} without a supported route · ${e.summary.unmatchedKeys || 0} unmatched · ${e.summary.skippedRows} rows skipped`
            : e.summary.serviceChecked === false ? ' · ' + credentialReadNotice(e.summary.credentialBlock) : '')
          : e.action === 'diagnostics' ? `${e.summary.success || 0} checks passed · ${e.summary.warning || 0} warnings · ${e.summary.failed || 0} failed`
            : `${e.summary.success || 0} succeeded · ${e.summary.failed || 0} failed · ${e.summary.skipped || 0} skipped`;
      detail.appendChild(row);
    }
    if (e.action === 'diagnostics' && Array.isArray(e.report)) {
      for (const check of e.report) {
        const row = document.createElement('div'); row.className = 'hist-krow';
        row.textContent = `${check.id}: ${check.status}` + (check.summary ? ` · ${check.summary}` : '');
        detail.appendChild(row);
      }
    }
    for (const target of e.targets || []) {
      if (target.result) {
        const result = document.createElement('div');
        result.textContent = (target.appName || target.appId) + ' · ' + target.result.replaceAll('-', ' ');
        detail.appendChild(result);
      }
      detail.appendChild(mkBtn(`Open ${target.appName || target.appId || 'key'} →`, 'secondary small hist-target', () => void openHistoryTarget(target)));
    }
    for (const related of ev.related || []) {
      if (related.kind === 'cloak-run') {
        const runDetail = cloakRunDetails({ ...related, id: ev.id }, []);
        runDetail.classList.remove('hidden');
        detail.appendChild(runDetail);
      }
      else if (related.event && !related.req) {
        const row = document.createElement('div'); row.className = 'hist-krow';
        row.textContent = `${related.event.action}: ${related.event.verdict || 'recorded'}` + (related.event.reason ? ` · ${related.event.reason}` : '');
        detail.appendChild(row);
      }
    }
    if (probes.length) detail.appendChild(probeAttemptsSection(probes));
    if (group?.count > 1) {
      const row = document.createElement('div'); row.className = 'hist-krow';
      row.textContent = `Repeated ${group.count} times · ${histTimeLabel(new Date(group.firstTs).toISOString())} → ${histTimeLabel(new Date(group.lastTs).toISOString())}`;
      detail.appendChild(row);
    }
    if (!e.targets?.length && (a.appId || a.keyId || a.credentialId || q.credentialId)) {
      detail.appendChild(mkBtn('Open current app / key →', 'secondary small hist-target', () => void openHistoryTarget({ ...a, bindingId: q.bindingId || a.bindingId, appId: q.bindingAppId || a.appId, credentialId: a.credentialId || q.credentialId })));
    }
    return detail;
  }

  function historyEventNode(ev, probes = [], group = null) {
    if (ev.kind === 'operation') {
      const e = ev.event || {}, a = ev.activity || {};
      const attention = historyAttention([ev]) > 0;
      const failed = e.verdict === 'fail' || e.verdict === 'failed';
      const { item, bubble } = histItem(failed ? 'hist-red' : attention ? 'hist-amber' : e.verdict === 'success' ? 'hist-green' : '', ev.ts);
      const line = document.createElement('div'); line.className = 'hist-line';
      const labels = { cloak: 'Key saved in Cloak', 'credential-created': 'Key added to Cloak', 'handoff-created': 'Setup instructions prepared', 'handoff-copied': 'Setup handoff copied', install: 'Install configuration', fix: 'Repair configuration', 'fix-all': 'Repair configurations', 'cloak-all': 'Protect configurations', 'connection-test': 'Connection check by Cloak', pair: 'Pair provider', rotate: 'Rotate key', delete: 'Delete credential', uncloak: 'Restore configuration', disconnect: 'Key disconnect', reconnect: 'Reconnect key', 'remove-provider': 'Delete from app', 'quick-scan': 'Quick Scan', 'deep-scan': 'Deep Scan', diagnostics: 'Diagnostics', 'shield-toggle': 'Shield setting', 'service-restart': 'Service restart' };
      const installed = e.action === 'install' && e.targets?.length;
      const headline = installed ? e.targets.map(target => {
        const result = { 'awaiting-connection': 'installed, waiting for first call', 'already-cloaked': 'already configured',
          cloaked: 'installed', skipped: 'skipped', failed: 'install failed' }[target.result] || target.result || 'check details';
        return (target.appName || target.appId) + ' · ' + result;
      }).join(' / ') : (labels[e.action] || e.action || 'Activity') + ' · ' + (e.verdict || 'recorded');
      line.append(document.createTextNode(headline));
      const appName = a.appName || (state.scan?.apps || []).find(app => app.id === a.appId)?.name || a.appId;
      if (appName && !installed) line.append(document.createTextNode(' · '), historyAppMention(appName));
      bubble.appendChild(line);
      attachExpander(bubble, activityDetails(ev, probes, group), ev);
      return item;
    }
    if (ev.kind === 'cloak-run') {
      const r = ev.run || {};
      const success = Number(r.success) || 0;
      const failed = Number(r.failed) || 0;
      const apps = Number(r.apps) || 0;
      const skipped = Number(r.skipped) || 0;
      const { item, bubble } = histItem(histColorClass(success, failed, skipped), ev.ts);
      const line = document.createElement('div');
      line.className = 'hist-line';
      // Plain-language headline: the run hash and
      // the per-key raw log live behind the details expander, not in the headline.
      const total = success + failed + skipped;
      const failures = (r.perKey || []).filter(pk => pk.verdict === 'failed');
      const failWhy = failures.slice(0, 2).map(f => `${f.app} — ${f.reason || 'failed'}`).join(', ');
      const parts = [];
      parts.push(total > 0 ? `Cloaked ${success} of ${total} keys` : 'Nothing to cloak');
      if (failed > 0) parts.push(`${failed} failed${failWhy ? `: ${failWhy}` : ''}`);
      if (skipped > 0) parts.push(`${skipped} skipped (details)`);
      line.textContent = parts.join('. ') + '.';
      line.title = line.textContent;
      bubble.append(line, attachExpander(bubble, cloakRunDetails(ev, probes), ev));
      return item;
    }
    if (ev.kind === 'event') {
      const e = ev.event || {};
      const ok = ['success', 'enabled', 'disabled', 'granted', 'already-cloaked'].includes(String(e.verdict));
      const attention = historyAttention([ev]) > 0;
      const { item, bubble } = histItem(attention ? 'hist-amber' : ok ? 'hist-green' : '', ev.ts);
      const line = document.createElement('div');
      line.className = 'hist-line';
      const rep = (group && group.count > 1) ? ` ×${group.count}` : '';
      line.textContent = e.action === 'decoy-hit' ? 'Security alert · A decoy key was used. Review access to this device.' + rep
        : e.action === 'credential-decrypt' && ok && e.reason === 'proxy' ? 'Vault supplied the key to the local proxy.' + rep
          : `${e.action || 'event'} ${e.subject || ''}: ${e.verdict || '?'}` + (e.reason ? ` — ${e.reason}` : '') + rep;
      // Compact one-line bubble; vault-sync repeats say "boot summary ×N" (view-folded 2026-11-10).
      line.title = rep
        ? `${line.textContent} — ${group.count} identical boot/sync summaries (view-folded; the audit log keeps every one)`
        : line.textContent;
      bubble.appendChild(line);
      if (group && group.count > 1) appendRepeatFold(bubble, ev, group);
      // A fix event whose probe attempts were grouped into it gets an expander too —
      // the probes are part of the fix's full detail (owner spec 2026-11-07).
      if (e.action === 'fix' && probes.length) {
        const detail = document.createElement('div');
        detail.className = 'hist-detail' + (hist.expanded.has(ev.id) ? '' : ' hidden');
        detail.appendChild(probeAttemptsSection(probes));
        attachExpander(bubble, detail, ev);
      }
      return item;
    }
    if (ev.kind === 'internal-error') {
      const e = ev.err || {};
      const { item, bubble } = histItem('', ev.ts);
      const line = document.createElement('div');
      line.className = 'hist-line';
      line.textContent = `internal error at ${e.where || '?'}: ${e.message || ''}`;
      line.title = line.textContent;
      bubble.appendChild(line);
      return item;
    }
    if (ev.kind === 'proxy-request') {
      const q = ev.req || {};
      const ok = q.outcome === 'success';
      const { item, bubble } = histItem(q.deliveryOutcome === 'interrupted' ? 'hist-amber' : histColorClass(ok ? 1 : 0, ok ? 0 : 1), group?.count > 1 ? new Date(group.lastTs).toISOString() : ev.ts);
      const line = document.createElement('div');
      line.className = 'hist-line';
      const caller = q.probe ? 'Cloak probe' : q.caller?.state === 'verified' ? q.caller.appName : 'Unknown app';
      line.append(historyAppMention(caller, caller === 'Unknown app'), document.createTextNode(` → ${q.destination || 'destination not established'} · `));
      const connected = q.modelResult === 'confirmed' && q.deliveryOutcome === 'completed';
      if (!q.probe && q.bindingAppId && (q.caller?.state !== 'verified' || q.caller.appId !== q.bindingAppId)) {
        const app = state.scan?.apps?.find(a => a.id === q.bindingAppId);
        line.append(document.createTextNode('Connection configured for ' + (app?.name || q.bindingAppId) + ' · '));
      }
      const message = connected ? 'Connected' : q.deliveryOutcome === 'interrupted' ? 'Response interrupted'
        : q.modelResult === 'error' ? 'Upstream returned a model error'
        : q.modelResult === 'unconfirmed' && ok ? 'Model response not confirmed'
        : q.status === 429 ? `Request limited${q.responseSource === 'cloak' ? ' by Cloak' : q.responseSource === 'upstream' ? ' by upstream' : ''}`
          : q.destination === '(local discovery)' ? 'Local capability check answered'
            : q.responseSource === 'cloak' && !ok ? 'Request refused by Cloak'
              : ok && q.deliveryOutcome === 'completed' ? 'Response delivered' : 'HTTP response recorded';
      const suffix = group?.count > 1 ? ` · ×${group.count}` : '';
      const elapsed = Number.isFinite(q.totalMs) && !suffix ? ' · Proxy ' + q.totalMs + ' ms' : '';
      line.append(document.createTextNode(`${message} · HTTP ${q.status ?? '?'}${suffix}${elapsed}`));
      line.title = line.textContent;
      bubble.appendChild(line);
      attachExpander(bubble, activityDetails(ev, probes, group), ev);
      return item;
    }
    // Unknown kind: render honestly instead of dropping it.
    const { item, bubble } = histItem('', ev.ts);
    bubble.textContent = `(${ev.kind || 'unknown event'})`;
    return item;
  }

  // Operation IDs, not timing, establish which probes belong to a receipt.

  function assignProbeAttempts(chrono) {
    const probesByAnchor = new Map();
    const claimed = new Set();
    for (const anchor of chrono) {
      const operationId = anchor.activity?.operationId;
      if (!operationId || anchor.activity?.role !== 'receipt') continue;
      const probes = chrono.filter(p => p !== anchor && p.kind === 'proxy-request' && p.req?.probe === true && p.req?.operationId === operationId);
      for (const probe of probes) claimed.add(probe);
      probes.push(...(anchor.related || []).filter(p => p.kind === 'proxy-request' && p.req?.probe === true && p.req?.operationId === operationId));
      if (probes.length) probesByAnchor.set(anchor, probes);
    }
    return { probesByAnchor, claimed };
  }

  // View-only repeat folding (2026-11-08, the /proxy/mcp 405 storm): a retrying MCP bridge
  // emits one identical proxy failure every few seconds; the JSONL audit keeps EVERY event,
  // but the feed collapses CONSECUTIVE identical proxy requests (method + path + destination
  // + status + outcome within 10 minutes) into a single row marked ×N. Claimed probe
  // attempts are untouched; every other event renders as before.
  const HIST_REPEAT_WINDOW_MS = 10 * 60 * 1000;

  function foldProxyRepeats(chrono, claimed) {
    const out = [];
    for (const ev of chrono) {
      if (claimed.has(ev)) continue;
      const last = out[out.length - 1];
      if (last && ev.kind === 'proxy-request' && last.ev.kind === 'proxy-request'
        && ev.req && last.ev.req
        && ev.req.caller?.state === 'verified' && last.ev.req.caller?.state === 'verified'
        && ev.req.caller.appId === last.ev.req.caller.appId
        && ev.req.bindingId === last.ev.req.bindingId
        && ev.req.credentialId && ev.req.credentialId === last.ev.req.credentialId
        && ev.req.responseSource === last.ev.req.responseSource
        && ev.req.deliveryOutcome === last.ev.req.deliveryOutcome
        && ev.req.probe === last.ev.req.probe
        && ev.req.operationId === last.ev.req.operationId
        && ev.req.method === last.ev.req.method
        && ev.req.path === last.ev.req.path
        && ev.req.destination === last.ev.req.destination
        && ev.req.status === last.ev.req.status
        && ev.req.outcome === last.ev.req.outcome) {
        const t = Date.parse(ev.ts);
        if (Number.isFinite(t) && Math.abs(t - last.firstTs) <= HIST_REPEAT_WINDOW_MS) {
          last.count += 1;
          last.lastTs = t;
          continue; // folded into the previous row
        }
      }
      const t = Date.parse(ev.ts);
      out.push({ ev, count: 1, lastTs: Number.isFinite(t) ? t : 0, firstTs: Number.isFinite(t) ? t : 0 });
    }
    return out;
  }

  // View-only fold: a transient failure immediately followed by a SUCCESS on the same call
  // (method + path + destination, e.g. a vendor 429 then the app's automatic retry returned 200)
  // reads as ONE "retried · succeeded" row instead of a lone red "failed call". The audit log
  // keeps BOTH events — this changes only the History view, never the recorded truth.
  // (#5): 60 s was tighter than real vendor rate-limit backoffs; 5 min covers them.
  const HIST_RETRY_WINDOW_MS = 5 * 60 * 1000;
  const TRANSIENT = new Set([408, 425, 429, 500, 502, 503, 504]);

  function markRetrySuccess(groups) {
    for (let i = 0; i < groups.length - 1; i++) {
      const fail = groups[i], ok = groups[i + 1];
      if (!fail.ev || !ok.ev || fail.ev.kind !== 'proxy-request' || ok.ev.kind !== 'proxy-request') continue;
      const f = fail.ev.req || {}, s = ok.ev.req || {};
      if (f.bindingId !== s.bindingId || !f.retryGroupId || f.retryGroupId !== s.retryGroupId || !f.credentialId || f.credentialId !== s.credentialId) continue;
      if (f.caller?.state !== 'verified' || s.caller?.state !== 'verified' || f.caller.appId !== s.caller.appId) continue;
      if (f.responseSource !== s.responseSource || f.probe !== s.probe || s.deliveryOutcome === 'interrupted') continue;
      if (f.outcome !== 'fail' || s.outcome !== 'success' || !TRANSIENT.has(f.status)) continue;
      if (f.method !== s.method || f.path !== s.path || f.destination !== s.destination) continue;
      const tf = Date.parse(fail.ev.ts), ts = Date.parse(ok.ev.ts);
      if (!Number.isFinite(tf) || !Number.isFinite(ts) || ts - tf < 0 || ts - tf > HIST_RETRY_WINDOW_MS) continue;
      fail.retriedTo = s.status;   // renders the fail row green with "· retried → 200"
      ok.absorbedByRetry = true;   // the success row is hidden; its status lives on the fail row
    }
    return groups;
  }

  // View-only folding for the service's OWN boot/sync audit summaries (2026-11-10
  // polish): every service restart re-loads every credential and emits one identical
  // "vault-sync … success — boot" event per cycle; two boots in a minute read as
  // duplicate noise. Consecutive identical summaries (same subject + verdict + reason,
  // within 10 minutes) collapse into one ×N bubble — the audit log keeps every one.
  const HIST_VAULTSYNC_WINDOW_MS = 10 * 60 * 1000;

  function foldEventRepeats(groups) {
    const out = [];
    for (const grp of groups) {
      const last = out[out.length - 1];
      const isVaultSync = (grp) => grp.ev.kind === 'event' && grp.ev.event && grp.ev.event.action === 'vault-sync';
      if (last && isVaultSync(grp) && isVaultSync(last)
          && grp.ev.event.subject === last.ev.event.subject
          && grp.ev.event.verdict === last.ev.event.verdict
          && grp.ev.event.reason === last.ev.event.reason) {
        const t = Date.parse(grp.ev.ts);
        if (Number.isFinite(t) && Math.abs(t - last.firstTs) <= HIST_VAULTSYNC_WINDOW_MS) {
          last.count += 1;
          last.lastTs = t;
          continue; // folded into the previous row
        }
      }
      out.push({ ev: grp.ev, count: grp.count, lastTs: grp.lastTs, firstTs: grp.lastTs });
    }
    return out;
  }

  // Peek attention count: failed runs, skipped keys, non-success events, internal errors.
  function historyAttention(events) {
    let n = 0;
    for (const ev of events || []) {
      if (!ev) continue;
      if (typeof ev.activity?.attention === 'boolean') { if (ev.activity.attention) n++; continue; }
      if (ev.kind === 'cloak-run') {
        const r = ev.run || {};
        if ((Number(r.failed) || 0) > 0 || (Number(r.skipped) || 0) > 0) n++;
      } else if (ev.kind === 'event') {
        if (['fail', 'failed', 'error', 'blocked', 'refused', 'denied', 'detected', 'skipped', 'skip', 'auth-rejected', 'unreachable', 'rate-limited', 'partial'].includes(String((ev.event || {}).verdict))) n++;
      } else if (ev.kind === 'internal-error') {
        n++;
      } else if (ev.kind === 'proxy-request') {
        if (String((ev.req || {}).outcome) !== 'success') n++;
      }
    }
    return n;
  }

  function renderHistory(events) {
    const feed = $('hist-feed');
    hist.count = (events || []).length;
    hist.attn = Number.isFinite(hist.attentionCount) ? hist.attentionCount : historyAttention(events);
    // Focus preservation (Theme-3): a poll rebuild while focus is inside the
    // feed would destroy the expanded details button mid-interaction — skip
    // this rebuild; the next poll after focus leaves rebuilds. Dock-targeted
    // opens (hist.dock) always rebuild.
    if (!hist.dock && feed.contains(document.activeElement)) {
      // Keep the 'N new below' count honest even while the rebuild is deferred:
      // advance seenIds so a later rebuild does not re-announce stale items.
      const skippedNew = (events || []).filter(e => e && e.id && !hist.seenIds.has(e.id)).length;
      hist.seenIds = new Set((events || []).map(e => e && e.id).filter(Boolean));
      if (skippedNew > 0) {
        const a = $('hist-announcer');
        if (a) { a.textContent = ''; requestAnimationFrame(() => { a.textContent = `${skippedNew} new event${skippedNew === 1 ? '' : 's'} below`; }); }
      }
      return;
    }
    const wasAtBottom = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 40;
    const oldScrollTop = feed.scrollTop;
    const feedRect = feed.getBoundingClientRect();
    const anchor = Array.from(feed.children).find(node => node.getBoundingClientRect().bottom > feedRect.top);
    const anchorTop = anchor ? anchor.getBoundingClientRect().top : null;
    const dock = hist.dock;
    hist.dock = false;
    // Which ids arrived since the previous render (for the 'N new below' announce when
    // the reader is mid-feed). Empty fetches never announce.
    const newCount = (events || []).filter(e => e && e.id && !hist.seenIds.has(e.id)).length;
    // API is newest-first → reverse into chat order (oldest at top, newest at bottom),
    // then fold probe attempts, retries and repeated events in the view only.
    const chrono = [...(events || [])].reverse();
    const { probesByAnchor, claimed } = assignProbeAttempts(chrono);
    const groups = markRetrySuccess(foldEventRepeats(foldProxyRepeats(chrono, claimed)));
    const current = Array.from(feed.children).filter(node => node.dataset.histId).map(node => ({
      id: node.dataset.histId, signature: node.dataset.histSignature, node,
    }));
    const desired = [];
    for (let index = 0; index < groups.length; index++) {
      const grp = groups[index];
      if (grp.absorbedByRetry) continue; // folded into the preceding row; audit keeps the event
      const ev = grp.ev;
      const id = ev && ev.id != null ? String(ev.id) : `${ev?.kind || 'unknown'}:${ev?.ts || index}`;
      const probes = probesByAnchor.get(ev) || [];
      const signature = JSON.stringify([ev, probes, {
        count: grp.count, lastTs: grp.lastTs, retriedTo: grp.retriedTo, absorbedByRetry: grp.absorbedByRetry,
      }]);
      const node = historyEventNode(ev, probes, grp);
      node.dataset.histId = id;
      node.dataset.histSignature = signature;
      desired.push({ id, signature, node });
    }
    if (!events || events.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'hist-empty';
      empty.textContent = 'No matching activity in this view.';
      empty.dataset.histId = 'empty';
      empty.dataset.histSignature = 'empty';
      desired.push({ id: 'empty', signature: 'empty', node: empty });
    }
    const plan = planStableList(current, desired);
    for (let index = 0; index < plan.items.length; index++) {
      const node = plan.items[index].node;
      const at = feed.children[index] || null;
      if (at !== node) feed.insertBefore(node, at);
    }
    const keep = new Set(plan.items.map(item => item.node));
    for (const node of Array.from(feed.children)) if (!keep.has(node)) node.remove();
    for (const item of plan.items) {
      if (item.replace) playUiMotion(item.node, [{ opacity: 0 }, { opacity: 1 }], 150);
    }
    $('btn-hist-more').classList.toggle('hidden',
      !hist.nextCursor || hist.limit >= HIST_MAX_LIMIT);
    hist.seenIds = new Set((events || []).map(e => e && e.id).filter(Boolean));
    const bulkLoad = hist.lastLimit !== hist.limit;
    hist.lastLimit = hist.limit;
    if (dock) feed.scrollTop = feed.scrollHeight;         // just opened: read the newest
    else if (wasAtBottom) feed.scrollTop = feed.scrollHeight;
    else {
      const keptAnchor = anchor && keep.has(anchor);
      if (keptAnchor) feed.scrollTop = oldScrollTop + anchor.getBoundingClientRect().top - anchorTop;
      else feed.scrollTop = oldScrollTop;
    }
    if (!dock && !wasAtBottom && newCount > 0 && !bulkLoad) {
      const a = $('hist-announcer');
      if (a) {
        a.textContent = '';
        requestAnimationFrame(() => { a.textContent = `${newCount} new event${newCount === 1 ? '' : 's'} below`; });
      }
    }
  }

  function syncHistoryFilters() {
    $('hist-btn-attention').classList.toggle('active', !hist.showAll);
    $('hist-btn-all').classList.toggle('active', hist.showAll);
    $('hist-btn-attention').setAttribute('aria-pressed', String(!hist.showAll));
    $('hist-btn-all').setAttribute('aria-pressed', String(hist.showAll));
    for (const button of $('hist-types')?.querySelectorAll('button') || []) {
      const selected = button.dataset.type === hist.type;
      button.classList.toggle('active', selected);
      button.setAttribute('aria-pressed', String(selected));
    }
  }

  function toastHistoryAction(eventId) {
    return {
      actionLabel: eventId ? 'History → details' : 'History',
      actionFn: () => openHistoryReceipt(eventId),
    };
  }

  async function openHistoryReceipt(eventId) {
    if (!eventId) { showTab('history'); return; }
    hist.showAll = true;
    hist.type = '';
    hist.limit = HIST_DEFAULT_LIMIT;
    hist.events = [];
    hist.nextCursor = null;
    hist.attentionCount = null;
    hist.targetEvent = null;
    hist.loaded = false;
    hist.dock = true;
    syncHistoryFilters();
    renderHistory([]);
    showTab('history');
    const seq = ++hist.reqSeq;
    const error = $('hist-error');
    try {
      const result = await api(`/admin/history?eventId=${encodeURIComponent(eventId)}`, { headers: authHeaders() });
      if (seq !== hist.reqSeq) return;
      if (!result.ok || !Array.isArray(result.body?.events)) throw new Error('The receipt could not be loaded. Try again.');
      if (result.body.lookup !== 'found') throw new Error('This event is unavailable in retained history. It may have been removed by retention; expiry is not confirmed.');
      const event = result.body.events[0];
      hist.targetEvent = event;
      hist.expanded.add(event.id);
      hist.dock = true;
      const events = [event];
      hist.events = events;
      hist.nextCursor = null;
      renderHistory(events);
      hist.loaded = true;
      hist.loadFailed = false;
      error.classList.add('hidden');
      const node = [...$('hist-feed').children].find(node => node.dataset.histId === event.id);
      node?.scrollIntoView({ block: 'nearest' });
      node?.querySelector('.hist-details')?.focus({ preventScroll: true });
    } catch (e) {
      if (seq !== hist.reqSeq) return;
      error.textContent = e.message;
      toast('Could not open this History entry.', 'err');
      error.classList.remove('hidden');
    }
  }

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

  async function loadHistory(more = false) {
    const errEl = $('hist-error');
    const q = new URLSearchParams({ limit: String(more ? HIST_DEFAULT_LIMIT : hist.limit) });
    if (hist.showAll) q.set('all', '1');
    if (hist.type) q.set('type', hist.type);
    if (more && hist.nextCursor) q.set('before', hist.nextCursor);
    const seq = ++hist.reqSeq;
    try {
      const { ok, status, body } = await api(`/admin/history?${q}`, { headers: authHeaders() });
      if (seq !== hist.reqSeq) return;
      if (!ok || !body || !Array.isArray(body.events)) throw new Error(body?.error || `HTTP ${status}`);
      let events = more ? [...hist.events, ...body.events] : body.events;
      if (hist.targetEvent && !events.some(e => e.id === hist.targetEvent.id)) events.push(hist.targetEvent);
      events = [...new Map(events.map(e => [e.id, e])).values()].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts));
      hist.events = events;
      hist.nextCursor = body.nextCursor || null;
      hist.attentionCount = body.attentionCount;
      hist.loaded = true;
      hist.loadFailed = false;
      if (more) hist.limit = Math.min(HIST_MAX_LIMIT, Math.max(hist.limit, events.length));
      errEl.classList.add('hidden');
      renderHistory(events);
      const inotice = historyIntegrityNotice(body.integrity, hist.integrityKey);
      hist.integrityKey = inotice.key;
      if (inotice.text) toast([inotice.text], 'err');
    } catch (e) {
      if (seq !== hist.reqSeq) return;
      if (!hist.loadFailed) toast('History unavailable. Cloak will retry automatically.', 'warn');
      hist.loadFailed = true;
      errEl.textContent = `History unavailable (${e.message}) — retrying automatically.`;
      errEl.classList.remove('hidden');
    }
  }

  $('tab-btn-home').addEventListener('click', () => showTab('home'));
  $('tab-btn-vault').addEventListener('click', () => showTab('vault'));
  $('tab-btn-unassigned').addEventListener('click', () => showTab('unassigned'));
  $('tab-btn-history').addEventListener('click', () => showTab('history'));

  // Compact navbar: chevrons and arrow keys step the same full cycle.
  function selectNav(name, dir) {
    if (name === 'docs') {
      setCompactTitle(name, dir);
      compactIdx = NAV_ORDER.indexOf(name);
      // Docs is a real page, not a pane: follow the Docs tab's own link.
      const link = $('tab-btn-docs');
      setTimeout(() => { window.location.href = link ? link.href : '/docs/'; }, 180);
      return;
    }
    showTab(name, dir);
  }
  function stepCompact(dir) {
    selectNav(NAV_ORDER[cycleIndex(compactIdx, dir, NAV_ORDER.length)], dir);
  }
  const compactBar = $('nav-compact');
  if (compactBar) {
    $('nav-compact-prev').addEventListener('click', () => stepCompact(-1));
    $('nav-compact-next').addEventListener('click', () => stepCompact(1));
    compactBar.addEventListener('keydown', (e) => {
      if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
      e.preventDefault();
      stepCompact(e.key === 'ArrowRight' ? 1 : -1);
    });
  }
  $('btn-hist-refresh').addEventListener('click', () => void loadHistory());

  // ---- demo navbar instrument: the demo's damped-spring engine,
  // verbatim. Pill position/width, the growing optical beam (8px inset) and the hover
  // ghost are measured off the real active tab and chased with the demo's constants
  // (pill 395/30, beam 380/30 fast vs 340/29 slow, ghost 420/34). ----
  const navSpring = {
    initialized: false,
    x: 0, vx: 0, targetX: 0,
    w: 0, vw: 0, targetW: 0,
    beamL: 0, vBeamL: 0, targetBeamL: 0,
    beamR: 0, vBeamR: 0, targetBeamR: 0,
    beamDir: 1,
    gx: 0, vgx: 0, targetGx: 0,
    gw: 0, vgw: 0, targetGw: 0,
    ghostInit: false,
    rafId: null,
    lastTime: 0,
  };
  const navPill = $('navActivePill');
  const navBeam = $('navOpticalBeam');
  const navGhost = $('navHoverGhost');

  function navMeasure(el) {
    const shell = $('tabs').getBoundingClientRect();
    const r = el.getBoundingClientRect();
    return { left: r.left - shell.left, width: r.width };
  }

  function navApply() {
    navPill.style.transform = 'translate3d(' + navSpring.x.toFixed(2) + 'px, 0, 0)';
    navPill.style.width = Math.max(0, navSpring.w).toFixed(2) + 'px';
    const beamLeft = Math.min(navSpring.beamL, navSpring.beamR);
    const beamWidth = Math.max(8, Math.abs(navSpring.beamR - navSpring.beamL));
    navBeam.style.transform = 'translate3d(' + beamLeft.toFixed(2) + 'px, 0, 0)';
    navBeam.style.width = beamWidth.toFixed(2) + 'px';
    if (navSpring.ghostInit) {
      navGhost.style.transform = 'translate3d(' + navSpring.gx.toFixed(2) + 'px, 0, 0)';
      navGhost.style.width = Math.max(0, navSpring.gw).toFixed(2) + 'px';
    }
  }

  function navStep(pos, vel, target, stiffness, damping, dt) {
    const accel = (target - pos) * stiffness - vel * damping;
    const nextVel = vel + accel * dt;
    return [pos + nextVel * dt, nextVel];
  }

  function navKick() {
    if (navSpring.rafId) return;
    navSpring.lastTime = performance.now();
    navSpring.rafId = requestAnimationFrame(navTick);
  }

  function navTick(now) {
    const dt = Math.min(0.032, Math.max(0.004, (now - navSpring.lastTime) / 1000));
    navSpring.lastTime = now;
    [navSpring.x, navSpring.vx] = navStep(navSpring.x, navSpring.vx, navSpring.targetX, 395, 30, dt);
    [navSpring.w, navSpring.vw] = navStep(navSpring.w, navSpring.vw, navSpring.targetW, 415, 32, dt);
    const leftK = navSpring.beamDir > 0 ? 340 : 380;
    const leftD = navSpring.beamDir > 0 ? 29 : 30;
    const rightK = navSpring.beamDir > 0 ? 380 : 340;
    const rightD = navSpring.beamDir > 0 ? 30 : 29;
    [navSpring.beamL, navSpring.vBeamL] = navStep(navSpring.beamL, navSpring.vBeamL, navSpring.targetBeamL, leftK, leftD, dt);
    [navSpring.beamR, navSpring.vBeamR] = navStep(navSpring.beamR, navSpring.vBeamR, navSpring.targetBeamR, rightK, rightD, dt);
    if (navSpring.ghostInit) {
      [navSpring.gx, navSpring.vgx] = navStep(navSpring.gx, navSpring.vgx, navSpring.targetGx, 420, 34, dt);
      [navSpring.gw, navSpring.vgw] = navStep(navSpring.gw, navSpring.vgw, navSpring.targetGw, 420, 34, dt);
    }
    navApply();
    const eps = 0.08;
    const settled =
      Math.abs(navSpring.targetX - navSpring.x) < eps && Math.abs(navSpring.vx) < eps &&
      Math.abs(navSpring.targetW - navSpring.w) < eps && Math.abs(navSpring.vw) < eps &&
      Math.abs(navSpring.targetBeamL - navSpring.beamL) < eps && Math.abs(navSpring.vBeamL) < eps &&
      Math.abs(navSpring.targetBeamR - navSpring.beamR) < eps && Math.abs(navSpring.vBeamR) < eps &&
      (!navSpring.ghostInit || (Math.abs(navSpring.targetGx - navSpring.gx) < eps && Math.abs(navSpring.vgx) < eps));
    if (settled) {
      navSpring.x = navSpring.targetX;
      navSpring.w = navSpring.targetW;
      navSpring.beamL = navSpring.targetBeamL;
      navSpring.beamR = navSpring.targetBeamR;
      if (navSpring.ghostInit) { navSpring.gx = navSpring.targetGx; navSpring.gw = navSpring.targetGw; }
      navApply();
      navSpring.rafId = null;
    } else {
      navSpring.rafId = requestAnimationFrame(navTick);
    }
  }

  function syncNavIndicator(snap = false) {
    const el = document.querySelector('#tabs .tab.active');
    if (!el) return;
    const m = navMeasure(el);
    if (m.width <= 0) return;
    if (m.left > navSpring.targetX + 1) navSpring.beamDir = 1;
    else if (m.left < navSpring.targetX - 1) navSpring.beamDir = -1;
    navSpring.targetX = m.left;
    navSpring.targetW = m.width;
    navSpring.targetBeamL = m.left + 8;
    navSpring.targetBeamR = m.left + m.width - 8;
    if (snap || !navSpring.initialized) {
      navSpring.x = navSpring.targetX;
      navSpring.w = navSpring.targetW;
      navSpring.vx = 0;
      navSpring.vw = 0;
      navSpring.beamL = navSpring.targetBeamL;
      navSpring.beamR = navSpring.targetBeamR;
      navSpring.vBeamL = 0;
      navSpring.vBeamR = 0;
      navSpring.initialized = true;
      navApply();
    } else {
      navKick();
    }
  }

  function syncNavHoverGhost(el) {
    if (!el || el.classList.contains('active')) {
      navGhost.style.opacity = '0';
      return;
    }
    const m = navMeasure(el);
    navSpring.targetGx = m.left;
    navSpring.targetGw = m.width;
    if (!navSpring.ghostInit) {
      navSpring.gx = m.left;
      navSpring.gw = m.width;
      navSpring.vgx = 0;
      navSpring.vgw = 0;
      navSpring.ghostInit = true;
    }
    navGhost.style.opacity = '1';
    navKick();
  }

  function hideNavHoverGhost() { navGhost.style.opacity = '0'; }

  const navTabEls = Array.from(document.querySelectorAll('#tabs .tab'));
  navTabEls.forEach((el) => {
    el.addEventListener('mouseenter', () => syncNavHoverGhost(el));
    el.addEventListener('focus', () => { if (!el.classList.contains('active')) syncNavHoverGhost(el); });
    el.addEventListener('blur', hideNavHoverGhost);
  });
  $('tabs').addEventListener('mouseleave', hideNavHoverGhost);
  new ResizeObserver(() => syncNavIndicator(true)).observe($('tabs'));
  window.addEventListener('resize', () => syncNavIndicator(true));
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(() => syncNavIndicator(true));
  requestAnimationFrame(() => syncNavIndicator(true));

  // ---- tab peek: hovering or focusing a navbar tab shows that
  // tab's story instead of a bare label. Desktop only: at half width the rail folds
  // into the compact pill. The card is theme-aware and reads only live app data. ----
  const navPeek = $('nav-peek');
  const peekNarrow = window.matchMedia('(max-width: 1010px)');
  let peekOpenTimer = null;
  let peekCloseTimer = null;
  let peekVisible = false;

  function peekInfo(id) {
    const counts = countByGroup();
    const attn = counts.raw + counts.drift;
    const un = unassignedCreds().length;
    const apps = ((state.scan && state.scan.apps) || []).length;
    const shieldOn = state.shieldConnected === true && state.shieldArmed === true;
    const shield = shieldOn
      ? (state.shieldPaused ? 'shield paused' : 'shield on')
      : state.shieldConnected === false ? 'shield off' : 'shield connecting';
    switch (id) {
      case 'home':
        return { title: 'Home', dot: shieldOn ? 'var(--ok)' : 'var(--warn)', detail: `${apps} apps scanned · ${shield}` };
      case 'vault':
        return {
          title: 'Vault',
          dot: attn > 0 ? 'var(--danger)' : 'var(--ok)',
          detail: attn > 0 ? `${attn} to fix · ${counts.cloaked} cloaked` : `0 to fix · ${counts.cloaked} cloaked`,
        };
      case 'unassigned':
        return { title: 'Unassigned', dot: un > 0 ? 'var(--info)' : 'var(--ok)', detail: `${un} vaulted key${un === 1 ? '' : 's'}` };
      case 'history':
        return {
          title: 'History',
          dot: hist.attn > 0 ? 'var(--crema-ink, var(--warn))' : 'var(--ok)',
          detail: hist.count === null
            ? 'cloak runs · vault sync · proxy traffic'
            : `${hist.count} event${hist.count === 1 ? '' : 's'} · ${hist.attn} attention`,
        };
      case 'docs':
        return { title: 'Docs', dot: 'var(--accent)', detail: 'Local proxy spec · CLI flags · offline reference' };
      default:
        return { title: 'Cloak', dot: 'var(--muted)', detail: '' };
    }
  }

  function showPeekFor(el, id) {
    if (!navPeek || peekNarrow.matches) return;
    const info = peekInfo(id);
    $('nav-peek-title').textContent = info.title;
    $('nav-peek-detail').textContent = info.detail;
    const dot = $('nav-peek-dot');
    if (dot) dot.style.background = info.dot;
    const rect = el.getBoundingClientRect();
    navPeek.classList.add('is-visible');
    navPeek.setAttribute('aria-hidden', 'false');
    const card = navPeek.querySelector('.nav-peek-card');
    const half = (card ? card.offsetWidth : 240) / 2;
    const x = Math.max(half + 8, Math.min(window.innerWidth - half - 8, rect.left + rect.width / 2));
    navPeek.style.left = `${x}px`;
    navPeek.style.top = `${rect.bottom + 10}px`;
    peekVisible = true;
  }

  function schedulePeek(el, id) {
    clearTimeout(peekOpenTimer);
    clearTimeout(peekCloseTimer);
    peekOpenTimer = setTimeout(() => showPeekFor(el, id), peekVisible ? 0 : 220);
  }

  function closePeek() {
    clearTimeout(peekOpenTimer);
    clearTimeout(peekCloseTimer);
    peekCloseTimer = setTimeout(() => {
      if (!navPeek) return;
      navPeek.classList.remove('is-visible');
      navPeek.setAttribute('aria-hidden', 'true');
      peekVisible = false;
    }, 110);
  }

  navTabEls.forEach((el) => {
    const id = String(el.id || '').replace('tab-btn-', '');
    el.addEventListener('mouseenter', () => schedulePeek(el, id));
    el.addEventListener('mouseleave', closePeek);
    el.addEventListener('focus', () => schedulePeek(el, id));
    el.addEventListener('blur', closePeek);
  });
  $('tabs').addEventListener('mouseleave', closePeek);
  window.addEventListener('scroll', closePeek, { passive: true });
  if (peekNarrow.addEventListener) peekNarrow.addEventListener('change', closePeek);

  // Roving tabindex + arrow-key navigation for the tablist (M40).
  // Docs is a native link, so focus it without selecting the Home fallback pane.
  function handleTabArrowKey(event) {
    const ids = ['tab-btn-home', 'tab-btn-vault', 'tab-btn-unassigned', 'tab-btn-history', 'tab-btn-docs'];
    const current = ids.indexOf(document.activeElement?.id);
    if (current < 0) return;
    let next = current;
    if (event.key === 'ArrowRight') next = (current + 1) % ids.length;
    else if (event.key === 'ArrowLeft') next = (current - 1 + ids.length) % ids.length;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = ids.length - 1;
    else return;
    event.preventDefault();
    const nextId = ids[next];
    if (nextId !== 'tab-btn-docs') showTab(nextId.slice('tab-btn-'.length));
    $(nextId)?.focus();
  }
  $('tabs').addEventListener('keydown', handleTabArrowKey);

  // Attention/All toggle (build contract §9): "Attention" hides successful proxy traffic;
  // "All" shows everything (all=1).
  function setHistScope(showAll) {
    hist.showAll = showAll;
    hist.events = [];
    hist.targetEvent = null;
    hist.nextCursor = null;
    $('hist-btn-attention').classList.toggle('active', !showAll);
    $('hist-btn-attention').setAttribute('aria-pressed', String(!showAll));
    $('hist-btn-all').classList.toggle('active', showAll);
    $('hist-btn-all').setAttribute('aria-pressed', String(showAll));
    void loadHistory(); // toggling refetches with/without all=1
  }
  $('hist-btn-attention').addEventListener('click', () => setHistScope(false));
  $('hist-btn-all').addEventListener('click', () => setHistScope(true));

  $('hist-types').addEventListener('click', event => {
    const button = event.target.closest('button[data-type]');
    if (!button || hist.type === button.dataset.type) return;
    hist.type = button.dataset.type;
    hist.limit = HIST_DEFAULT_LIMIT;
    hist.events = [];
    hist.targetEvent = null;
    hist.nextCursor = null;
    hist.dock = true;
    syncHistoryFilters();
    void loadHistory();
  });
  $('btn-hist-more').addEventListener('click', () => void loadHistory(true));

  // The one universal rule, made unmissable: every app points at the local proxy.
  $('baseurl-text').textContent = `${location.origin}/proxy/v1`;
  $('btn-copy-baseurl').addEventListener('click', () => {
    navigator.clipboard.writeText(`${location.origin}/proxy/v1`).then(
      () => toast('Base URL copied — use it as the base URL in any app, with the reference as the key.', 'ok'),
      () => toast('Could not copy — the base URL is: ' + location.origin + '/proxy/v1', 'warn'),
    );
  });

  // ---------------------------------------------------------------- init

  // ONE update control: the version pill IS
  // the update button. Its labels are stacked in one cell; setUpdateState is the only
  // writer of the visible text, the measured width and the accessible announcement.
  // The fill is a timed sweep, never a percentage (the API exposes no progress value).
  let versionRequestInFlight = false;
  let versionLabel = null;
  const UPDATE_LABELS = Object.freeze({
    current: 'v—', staged: 'Update', requesting: 'Requesting…',
    installing: 'Installing…', done: 'Updated', error: 'Update failed',
  });

  function setUpdateState(pill, state) {
    if (!pill) return;
    pill.dataset.state = state;
    const label = state === 'current' ? (versionLabel || UPDATE_LABELS.current) : UPDATE_LABELS[state];
    const aria = state === 'current' ? 'Running version'
      : state === 'staged' ? 'Update available — click to install'
        : state === 'error' ? 'Update failed — see the notice'
          : label;
    pill.setAttribute('aria-label', aria);
    if (state === 'current') {
      const text = document.getElementById('version-pill-text');
      if (text && versionLabel) text.textContent = versionLabel;
    }
    // measure the ACTIVE label: the stack keeps every label in the same grid cell,
    // so the pill can reshape to the right width for the words actually showing.
    const visible = pill.querySelector(`.update-label[data-for="${state}"]`);
    const measure = () => {
      if (!visible) return;
      const w = Math.max(60, visible.offsetWidth + 42);
      pill.style.setProperty('--update-width', w + 'px');
    };
    requestAnimationFrame(measure);
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(measure);
  }

  function setPillState(pill, ui) {
    if (ui.label) {
      versionLabel = ui.label;
      pill.title = ui.showUpdate ? 'A newer build is staged — click to install' : 'Running version (up to date)';
    }
    if (versionRequestInFlight) return; // the click flow owns the state while it runs
    if (ui.showUpdate) {
      pill.classList.add('update-staged');
      setUpdateState(pill, 'staged');
    } else {
      pill.classList.remove('update-staged');
      setUpdateState(pill, 'current');
    }
  }

  async function loadVersion(fresh = false) {
    const pill = document.getElementById('version-pill');
    if (!pill) return;
    try {
      const { status, body } = await api(`/admin/version${fresh ? '?fresh=1' : ''}`, { headers: authHeaders() });
      if (status !== 200 || !body) return; // keep the last known version on a failed refresh
      setPillState(pill, versionUi(body));
    } catch { /* a transient failure is not a downgrade: keep the last known version */ }
  }

  const UPDATE_POLL_MS = 700;
  const UPDATE_WAIT_MS = 180000;

  async function waitForInstall() {
    const [id, onInstalling] = arguments;
    let acknowledged = false;
    const deadline = Date.now() + UPDATE_WAIT_MS;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, UPDATE_POLL_MS));
      let response;
      try {
        response = await api('/admin/version?fresh=1', { headers: authHeaders(), signal: AbortSignal.timeout(5000) });
        if (response.status === 401) await loadClientToken(true, AbortSignal.timeout(5000));
      } catch { /* the service restarts mid-install */ }
      const body = response?.status === 200 ? response.body : null;
      if (body?.buildVerified === true && !body.updateAvailable && body.deployedVersion) return;
      if (id && body?.updateRequest?.id === id) {
        const phase = body.updateRequest.state;
        if (phase === 'cancelled' || phase === 'failed') throw new Error('install-' + phase);
        if (phase === 'installing' && !acknowledged) {
          acknowledged = true;
          onInstalling();
        }
      }
      if (id && !acknowledged && Date.now() >= deadline - UPDATE_WAIT_MS + 15000) throw new Error('install-unanswered');
    }
    throw new Error('install-timeout');
  }

  {
    /* Queue and verify the update through Shield. */
    const pill = document.getElementById('version-pill');
    if (pill) {
      pill.addEventListener('click', async () => {
        if (versionRequestInFlight || !pill.classList.contains('update-staged')) return;
        versionRequestInFlight = true;
        setUpdateState(pill, 'requesting');
        let refusal = '';
        try {
          // the Shield installs again with one UAC. this click only
          // queues the request on the shield command path; the Shield runs it.
          const { status, body } = await api('/admin/shield/update', {
            method: 'POST',
            signal: AbortSignal.timeout(10000),
            headers: authHeaders({ 'content-type': 'application/json' }),
          });
          if (status !== 200 || !body || !body.id) {
            refusal = updateRefusalText(status, body);
            throw new Error('update-request-refused');
          }
          await waitForInstall(body.id, () => setUpdateState(pill, 'installing'));
          // Let the verified success state paint before loading the new assets.
          setUpdateState(pill, 'done');
          await new Promise((r) => setTimeout(r, 700));
          window.location.reload();
        } catch (error) {
          setUpdateState(pill, 'error');
          await new Promise((r) => setTimeout(r, 700));
          setUpdateState(pill, 'staged'); // still staged, so the control stays actionable
          toast(refusal || updateFailureText(error), 'warn');
        } finally {
          versionRequestInFlight = false;
        }
      });
      setInterval(loadVersion, 60000); // a staged build morphs the pill without a shield toggle or reload
      // Reconcile the Shield switch on a timer. An update restarts CloakService and the tray
      // Shield; the service's in-memory ACK is lost and the page's token is from the old
      // process. A periodic poll with a one-shot re-handshake makes the switch show the true
      // state again without a reload or a manual toggle.
      const syncShield = () => {
        if (!state.shieldBusy && !state.rehandshaking) void refreshShieldState();
      };
      window.addEventListener('focus', syncShield);
      setInterval(syncShield, 3000);
    }
  }

  applyTheme((() => {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      if (saved) return saved;
    } catch { /* storage may be blocked */ }
    try {
      return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    } catch { return 'light'; }
  })(), false);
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
