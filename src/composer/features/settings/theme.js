'use strict';

const createComposerTheme = ({ $, syncNavIndicator }) => {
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

  function initializeTheme() {
    applyTheme((() => {
      try {
        const saved = localStorage.getItem(THEME_KEY);
        if (saved) return saved;
      } catch { /* storage may be blocked */ }
      try {
        return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
      } catch { return 'light'; }
    })(), false);
  }

  return { initializeTheme };
};
