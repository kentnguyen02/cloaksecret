'use strict';

const createComposerVaultEditors = ({
  state, statusGroup, fixUnavailableReason, acFacts, unassignedCreds, clearInlineReveal, unassignedMatches, toast,
}) => {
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

  return { discardActionPanel, beginActionEditor, submitActionEditor, reconcileActionRows, extraRow, closeActionPanel };
};
