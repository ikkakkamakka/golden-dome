// Phone layout: below 820 px wide the globe fills the screen and a bottom bar switches
// between MAP / LIVE / ATTACKERS / DEVICES / HEALTH. The panels themselves are the desktop ones,
// moved into one scrolling sheet while a tab other than MAP is open and put back after.
// Kiosk and desktop never reach the phone width, so they are untouched.
(() => {
  const media = window.matchMedia('(max-width: 820px)');
  const TABS = [
    { id: 'map', label: 'MAP', icon: '◎', panels: [] },
    { id: 'live', label: 'LIVE', icon: '≋', panels: ['#pushes', '#feed'] },
    { id: 'attackers', label: 'ATTACKERS', icon: '⌖', panels: ['#card', '.tops', '#recap'] },
    { id: 'devices', label: 'DEVICES', icon: '▦', panels: ['#devices'] },
    { id: 'health', label: 'HEALTH', icon: '♥', panels: ['#health', '.legend', '.wkey'] },
  ];
  const home = new Map();          // panel -> [parent, next sibling] for putting it back
  let nav = null, sheet = null, tab = 'map';
  // Shorter words on the phone so nothing wraps or runs into its neighbour; the desktop words come back on leave().
  const WORDS = [
    ['.counters h2', 'LAST 24 HOURS'],
    ['#c-home + .lbl', 'HOME'], ['#c-edge + .lbl', 'CF EDGE'], ['#c-ips + .lbl', 'SOURCES'],
    ['#c-countries + .lbl', 'NATIONS'], ['#c-last + .lbl', 'LAST HIT'],
  ];
  const desk = new Map();
  function words(on) {
    for (const [sel, short] of WORDS) {
      const el = document.querySelector(sel);
      if (!el) continue;
      if (on) { if (!desk.has(el)) desk.set(el, el.textContent); el.textContent = short; }
      else if (desk.has(el)) el.textContent = desk.get(el);
    }
    if (!on) desk.clear();
    const rb = document.getElementById('replay-btn');      // app.js rewrites this one when a replay ends
    if (rb) rb.textContent = rb.textContent.replace(on ? '▶ REPLAY 24H' : /^▶ REPLAY$/, on ? '▶ REPLAY' : '▶ REPLAY 24H');
  }
  const rbWatch = document.getElementById('replay-btn');
  if (rbWatch) new MutationObserver(() => {
    if (document.body.classList.contains('gdm') && rbWatch.textContent === '▶ REPLAY 24H') rbWatch.textContent = '▶ REPLAY';
  }).observe(rbWatch, { childList: true, characterData: true, subtree: true });
  // How to use the globe, shown on the first two visits.
  function hint() {
    let n = 0;
    try { n = +localStorage.getItem('gdm-hint') || 0; localStorage.setItem('gdm-hint', n + 1); } catch (e) { /* private mode */ }
    if (n >= 2) return;
    const h = document.createElement('div');
    h.id = 'gdm-hint';
    h.innerHTML = '<b>DRAG</b> to turn · <b>PINCH</b> to zoom · <b>DOUBLE-TAP</b> for the dome';
    document.body.appendChild(h);
    setTimeout(() => h.classList.add('gone'), 6000);
    setTimeout(() => h.remove(), 7000);
  }

  function panel(sel) {            // '#feed' and '#pushes' are lists: move their frame
    const el = document.querySelector(sel);
    return el && (el.closest('.frame') || el);
  }

  function restore() {
    for (const [el, [parent, next]] of home) parent.insertBefore(el, next && next.parentNode === parent ? next : null);
    home.clear();
  }

  function show(id) {
    tab = id;
    restore();
    const t = TABS.find(x => x.id === id) || TABS[0];
    for (const sel of t.panels) {
      const el = panel(sel);
      if (!el || home.has(el)) continue;
      home.set(el, [el.parentNode, el.nextSibling]);
      sheet.appendChild(el);
    }
    document.body.dataset.gdmTab = t.id;
    sheet.scrollTop = 0;
    nav.querySelectorAll('button').forEach(b => b.setAttribute('aria-selected', String(b.dataset.tab === t.id)));
    try { sessionStorage.setItem('gdm-tab', t.id); } catch (e) { /* private mode */ }
    window.dispatchEvent(new Event('resize'));         // globe and smoke refit
  }

  function enter() {
    document.body.classList.add('gdm');
    if (!nav) {
      sheet = document.createElement('div');
      sheet.id = 'gdm-sheet';
      nav = document.createElement('nav');
      nav.id = 'gdm-tabs';
      nav.setAttribute('role', 'tablist');
      nav.innerHTML = TABS.map(t => `<button role="tab" data-tab="${t.id}"><i aria-hidden="true">${t.icon}</i>${t.label}</button>`).join('');
      nav.addEventListener('click', e => { const b = e.target.closest('button'); if (b) show(b.dataset.tab); });
    }
    document.body.append(sheet, nav);
    words(true);
    let saved = 'map';
    try { saved = sessionStorage.getItem('gdm-tab') || 'map'; } catch (e) { /* private mode */ }
    show(saved);
    if (saved === 'map') hint();
  }

  function leave() {
    restore();
    words(false);
    document.body.classList.remove('gdm');
    delete document.body.dataset.gdmTab;
    if (nav) { nav.remove(); sheet.remove(); }
    window.dispatchEvent(new Event('resize'));
  }

  function apply() {
    const on = document.body.classList.contains('gdm');
    if (media.matches && !on) enter();
    else if (!media.matches && on) leave();
    else if (on) { words(true); show(tab); }   // panels and words app.js makes later join in
  }
  // Show the tab bar as soon as the page is parsed (the earth pictures can take seconds on a
  // phone), then again once everything has loaded, for panels app.js makes later.
  setTimeout(apply, 0);
  setTimeout(apply, 1500);
  window.addEventListener('load', () => setTimeout(apply, 300));
  media.addEventListener('change', apply);
  let resizeTimer = 0;
  window.addEventListener('resize', () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(() => {
    if (media.matches !== document.body.classList.contains('gdm')) apply(); }, 250); });
  // A breach alert always takes you to the map, wherever you are.
  const ia = document.getElementById('intrusion');
  if (ia) new MutationObserver(() => {
    if (media.matches && nav && !ia.classList.contains('hidden') && tab !== 'map') show('map');
  }).observe(ia, { attributes: true, attributeFilter: ['class'] });
})();
