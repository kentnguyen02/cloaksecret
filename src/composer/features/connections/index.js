'use strict';

const createComposerConnections = ({
  $, state, api, authHeaders, setStatus, loadMatrix, renderAppConnect, mkBtn, askConfirm, toast,
}) => {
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

  function offerRollback(id, token, name) {
    const button = mkBtn('Roll back key · ' + name, 'secondary small', () => {
      askConfirm('Restore the previous key for ' + name + '? Make sure the provider still accepts it.', async () => {
        button.disabled = true;
        try {
          const res = await api('/admin/credentials/' + id + '/refresh', { method: 'POST',
            headers: authHeaders({ 'content-type': 'application/json' }), body: JSON.stringify({ rollback: token }) });
          if (res.ok) {
            button.remove();
            state.conn.clear();
          }
          toast(res.ok ? 'Previous key restored.' : 'Rollback unavailable. Check the connection in Vault.', res.ok ? 'ok' : 'err');
        } catch { toast('Could not confirm rollback. Check Vault.', 'err'); }
        finally { button.disabled = false; void loadMatrix({ force: true }); }
      });
    });
    $('recent-changes').prepend(button);
    setTimeout(() => button.remove(), 600000);
  }

  function rememberChanges(results) {
    const panel = $('recent-changes');
    for (const { undo, app, appName } of results) {
      if (!undo || !panel) continue;
      const label = appName || app;
      const button = mkBtn('Undo · ' + label + ' (' + undo.files + (undo.files === 1 ? ' file)' : ' files)'), 'secondary small', () => {
        askConfirm('Undo changes to ' + label + '? Original files may contain plain-text keys. Vault entries stay saved.', async () => {
          button.disabled = true;
          try {
            const res = await api('/admin/apps/undo', { method: 'POST', headers: authHeaders({ 'content-type': 'application/json' }),
              body: JSON.stringify({ id: undo.id }) });
            if (res.ok) button.remove();
            toast(res.ok ? 'Original files restored. Reload ' + label + '.' : 'Undo stopped · ' + (res.body?.error || res.status), res.ok ? 'ok' : 'err');
          } catch { toast('Could not verify Undo. Rescan the app.', 'err'); }
          finally { button.disabled = false; void loadMatrix({ force: true }); }
        });
      });
      panel.prepend(button);
      setTimeout(() => button.remove(), 600000);
    }
  }

  return { acReloadApp, acDisconnect, acForget, offerRollback, rememberChanges };
};
