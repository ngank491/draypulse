'use strict';
/* Runs before the page is drawn so it never flashes in the wrong colours.
   The choice (auto | light | dark) is kept per browser; auto follows the OS. */
const theme = (() => {
  const KEY = 'draypulse-theme', mq = matchMedia('(prefers-color-scheme: dark)');
  let choice = 'auto';
  try { choice = localStorage.getItem(KEY) || 'auto'; } catch { }
  if (!['auto', 'light', 'dark'].includes(choice)) choice = 'auto';
  const now = () => choice === 'auto' ? (mq.matches ? 'dark' : 'light') : choice;
  const apply = () => { document.documentElement.dataset.theme = now(); document.dispatchEvent(new Event('themechange')); };
  mq.addEventListener('change', apply);
  // another tab changed it
  addEventListener('storage', e => { if (e.key === KEY) { choice = e.newValue || 'auto'; apply(); } });
  apply();
  return {
    now, get choice() { return choice; },
    set(c) { choice = c; try { localStorage.setItem(KEY, c); } catch { } apply(); },
  };
})();
