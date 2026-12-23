'use strict';

(() => {
  const THEME_KEY = 'cloak-theme';

  function storedTheme() {
    try { return localStorage.getItem(THEME_KEY); } catch { return null; }
  }

  function saveTheme(value) {
    try { localStorage.setItem(THEME_KEY, value); } catch { /* storage may be blocked */ }
  }

  function preferredTheme() {
    const stored = storedTheme();
    if (stored === 'light' || stored === 'dark') return stored;
    // First visit: the light theme is the default, and prefers-color-scheme may override it.
    if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) return 'dark';
    return 'light';
  }

  function applyTheme(value) {
    document.documentElement.dataset.theme = value;
    const toggle = document.querySelector('.theme-toggle');
    if (toggle) {
      const next = value === 'dark' ? 'light' : 'dark';
      toggle.setAttribute('aria-label', `Switch to the ${next === 'dark' ? 'Midnight Copper dark' : 'light'} theme`);
      toggle.setAttribute('title', `Switch to the ${next === 'dark' ? 'Midnight Copper dark' : 'light'} theme`);
    }
  }

  applyTheme(preferredTheme());

  const toggle = document.querySelector('.theme-toggle');
  if (toggle) {
    toggle.addEventListener('click', () => {
      const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      applyTheme(next);
      saveTheme(next);
    });
  }

  // Mark the nav link for the page you are on.
  const here = location.pathname.split('/').pop() || 'index.html';
  document.querySelectorAll('.doc-nav a').forEach((link) => {
    const target = link.getAttribute('href');
    if (target === here) link.setAttribute('aria-current', 'page');
  });

  const search = document.querySelector('#doc-topic-search');
  if (search) {
    const topics = [...document.querySelectorAll('.doc-overview-main .card-grid .card')];
    const empty = document.querySelector('#doc-topic-empty');
    const filterTopics = () => {
      const terms = search.value.toLowerCase().trim().split(/\s+/);
      for (const topic of topics) {
        const text = topic.textContent.toLowerCase();
        topic.hidden = !terms.every(term => text.includes(term));
      }
      empty.hidden = topics.some(topic => !topic.hidden);
    };
    search.closest('.doc-overview-search').hidden = false;
    search.addEventListener('input', filterTopics);
    filterTopics();
  }

  document.querySelectorAll('details.doc-details').forEach((box) => {
    if (!box.id) return;
    if (location.hash === `#${box.id}`) box.open = true;
  });
})();
