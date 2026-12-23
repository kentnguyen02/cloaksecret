'use strict';

const createComposerApi = ({ state, rememberChanges }) => {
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
    if (res.ok && ['/admin/apps/cloak-pick', '/admin/apps/cloak-all'].includes(path)) rememberChanges(body?.results || []);
    return { status: res.status, ok: res.ok, body };
  }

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

  return { authHeaders, api, loadToken, loadClientToken };
};
