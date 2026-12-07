// SPDX-License-Identifier: AGPL-3.0-or-later
// Day / night / same as the device, remembered in this browser. Loaded in <head> so the page never flashes.
(function () {
  let pick = 'auto';
  try { pick = localStorage.getItem('tdcpc-theme') || 'auto'; } catch (_) {}
  const mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  const apply = () => {
    const dark = pick === 'dark' || (pick === 'auto' && mq && mq.matches);
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  };
  apply();
  if (mq && mq.addEventListener) mq.addEventListener('change', apply);
  window.tdcpcTheme = {
    get: () => pick,
    set: v => { pick = v; try { localStorage.setItem('tdcpc-theme', v); } catch (_) {} apply(); }
  };
})();
