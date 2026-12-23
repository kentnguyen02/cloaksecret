'use strict';

const createComposerHome = ({
  $, state, overviewState, acLoadDeepJobs, renderAppConnect, requestScan,
}) => {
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
      requestScan();
      void acLoadDeepJobs();
    }
  });

  return { setOverview, showComposerPane };
};
