'use strict';

const createComposerAddApp = ({
  state, authHeaders, api, mkBtn, acLocateDefaults, acResolvedDir, acInspectRows, acLocateLayout,
  renderAppConnect, loadMatrix, toast,
}) => {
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

  return { acOpenAddPopup };
};
