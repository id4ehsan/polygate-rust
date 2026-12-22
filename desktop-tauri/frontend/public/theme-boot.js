// Runs before the page paints (index.html loads it first), so the chosen theme, mode, font and text size are in place from the
// first frame instead of flashing the default. Kept in step with src/appearance.ts, which takes over once the app runs.
(function () {
  var root = document.documentElement;
  var read = function (key) { try { return localStorage.getItem(key) || ''; } catch (e) { return ''; } };
  var density = read('polygate-density');
  if (density === 'compact' || density === 'dense') root.setAttribute('data-density', density);
  var dark = false;
  try { dark = matchMedia('(prefers-color-scheme: dark)').matches; } catch (e) { /* no media queries: light */ }
  var mode = read('polygate-mode');
  var isDark = mode === 'dark' || (mode !== 'light' && dark);
  root.setAttribute('data-mode', isDark ? 'dark' : 'light');
  var set = function (attribute, value, standard, allowed) {
    if (!value || allowed.indexOf(value) === -1) return;
    if (value !== standard) root.setAttribute(attribute, value);
  };
  var theme = read('polygate-theme');
  if (!theme || ['mono', 'sea', 'graphite', 'sand', 'violet', 'contrast'].indexOf(theme) === -1) theme = 'mono';
  var font = read('polygate-font');
  if (!font || ['inter', 'barlow', 'geist', 'instrument', 'dm-sans', 'figtree', 'system'].indexOf(font) === -1) font = 'inter';
  set('data-theme', theme, 'sea', ['mono', 'sea', 'graphite', 'sand', 'violet', 'contrast']);
  set('data-font', font, 'barlow', ['inter', 'barlow', 'geist', 'instrument', 'dm-sans', 'figtree', 'system']);
  set('data-text', read('polygate-text'), 'default', ['small', 'default', 'large', 'larger']);
  var colors = {
    mono: ['#f4f4f4', '#000000'],
    sea: ['#eef3f1', '#040d12'],
    graphite: ['#f1f3f5', '#0d0f12'],
    sand: ['#f6f1ea', '#120d09'],
    violet: ['#f3f1f8', '#0c0a14'],
    contrast: ['#ffffff', '#000000'],
  };
  var meta = document.querySelector('meta[name="theme-color"]');
  if (meta && colors[theme]) meta.setAttribute('content', colors[theme][isDark ? 1 : 0]);
})();

// Boot watchdog (port addition, 2026-12-17): a dashboard script
// failure must never be a silent black window again. If React has
// not replaced the boot placeholder, surface the error / timeout
// in its place. Runs from theme-boot.js because it loads before
// the module bundle and is allowed by script-src 'self'.
(function () {
  var show = function (message) {
    var status = document.getElementById('polygate-boot-status');
    if (!status) return; // React rendered; placeholder is gone.
    status.textContent = message;
    status.style.opacity = '1';
  };
  window.addEventListener('error', function (event) {
    show('The dashboard failed to start: ' + (event.message || 'script error') +
      '. Please send polygate-desktop.log (beside the app / in its config folder) with a screenshot of this message.');
  });
  window.addEventListener('unhandledrejection', function (event) {
    var reason = event.reason;
    show('The dashboard failed to start: ' + ((reason && reason.message) || reason || 'unknown error') +
      '. Please send polygate-desktop.log (beside the app / in its config folder) with a screenshot of this message.');
  });
  setTimeout(function () {
    if (document.getElementById('polygate-boot')) {
      show('The dashboard is taking too long to start. Check that the gateway is reachable at ' +
        location.origin + '/healthz, then reload. If it persists, send polygate-desktop.log ' +
        '(beside the app / in its config folder) with a screenshot of this message.');
    }
  }, 15000);
})();
