// Click the map: a sci-fi cursor that locks onto things on the globe, and pages that open over it.
//   cursor   PC only (a mouse that has moved). A reticle with the coordinates under it; over the dome, an attacker's
//            launch site or a recent attack it locks on and names it. Touch screens and the kiosk never see it.
//   click    the dome -> HOME (devices and system health) · an attacker -> its dossier · elsewhere near attacks -> that nation.
//            Double-click still flies back to the dome (app.js). The ⌂ HOME button opens HOME too.
//   column   the left side holds the analysis sections (origin, targets, returning attackers, the recap, the two keys), each
//            folded to a one-line header with a teaser. Click one to unfold it; one is open at a time. Left alone for
//            90 seconds (and always on the kiosk, which has no mouse) the column unfolds them in turn, 15 seconds each.
//   pages    one at a time, over a dimmed globe, with their own address (#attackers, #attacker/1.2.3.4 ...), so the
//            browser's back button closes them. Esc or ✕ closes; a breach closes them; 3 idle minutes close them.
// The phone layout (mobile.js) keeps its own tabs and is left alone.
(() => {
  const M = () => window.gdMap;
  const IDLE = 180000, LOCK_PX = 40;
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const phone = () => document.body.classList.contains('gdm');
  const KIND = { critical: 'BREACH', auth: 'LOGIN ATTACK', ids: 'IDS DETECTION', edge: 'WEBSITE PROBE', blocked: 'PORT PROBE', alert: 'SECURITY ALERT' };
  const date = t => new Date(t * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  const ago = t => { const s = Date.now() / 1000 - t; return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 172800 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' days ago'; };

  // returning attackers with their places, from the map's own database (/api/sites), refreshed every minute
  let siteList = [];
  const loadSites = () => fetch('/api/sites').then(r => r.ok ? r.json() : null).then(d => {
    if (d && Array.isArray(d.sites)) siteList = d.sites.filter(s => s && s.ip && typeof s.lat === 'number' && typeof s.lon === 'number');
  }).catch(() => {});
  loadSites(); setInterval(loadSites, 60000);


  // ---------------------------------------------------------------- buttons in the row
  const row = document.getElementById('layers');
  const BTN = [['home', '⌂ HOME', 'var(--peach)']];
  if (row) for (const [id, label, c] of BTN) {
    const b = document.createElement('button');
    b.className = 'pg-btn'; b.dataset.page = id; b.textContent = label; b.style.cssText = `--c:${c}`;
    b.addEventListener('click', () => go(route === id ? '' : id));
    row.appendChild(b);
  }
  const oldDev = document.getElementById('devices-btn');
  if (oldDev) oldDev.classList.add('pg-hide');           // HOME holds the device list now

  // ---------------------------------------------------------------- pages
  const page = document.createElement('section');
  page.id = 'gd-page'; page.className = 'pg shut'; page.setAttribute('role', 'dialog'); page.setAttribute('aria-modal', 'false');
  page.innerHTML = '<div class="pg-frame"><header><span class="pg-kicker"></span><h1></h1><button class="pg-x" aria-label="Close">✕ CLOSE</button></header><div class="pg-body"></div></div>';
  document.body.appendChild(page);
  const body = page.querySelector('.pg-body'), h1 = page.querySelector('h1'), kicker = page.querySelector('.pg-kicker');
  const moved = new Map();
  let route = '', idle = 0;

  function borrow(sel, into) {                         // move a desktop panel into the page; put back on close
    const el = document.querySelector(sel);
    if (!el) return null;
    if (!moved.has(el)) moved.set(el, [el.parentNode, el.nextSibling]);
    el.classList.add('in-page');
    into.appendChild(el);
    return el;
  }
  function giveBack() {
    if (window.gdDevices) window.gdDevices.back();
    for (const [el, [p, n]] of moved) { el.classList.remove('in-page'); p.insertBefore(el, n && n.parentNode === p ? n : null); }
    moved.clear();
  }
  const col = (cls = '', into = body) => { const d = document.createElement('div'); d.className = 'pg-col ' + cls; into.appendChild(d); return d; };
  const block = (into, title, html) => { const d = document.createElement('div'); d.className = 'pg-block'; d.innerHTML = (title ? `<h3>${title}</h3>` : '') + html; into.appendChild(d); return d; };

  const PAGES = {
    home() {
      kicker.textContent = 'GOLDEN DOME'; h1.textContent = 'HOME · DEVICES AND SYSTEMS';
      const a = col('narrow'), b = col('wide');
      borrow('#health', a);
      block(a, 'WHAT THIS SHOWS', '<p>Each device on your main network and what it used on the internet in the last 24 hours. Tap one for its sites, countries and anything new.</p><p class="dim">Guest Wi-Fi is never shown. A PC on a VPN shows only the VPN.</p>');
      if (window.gdDevices) window.gdDevices.into(b); else block(b, '', '<p class="dim">The device list is not available here.</p>');
    },
    async attacker(ip) {
      kicker.textContent = 'ATTACKER DOSSIER'; h1.textContent = ip;
      const s = siteList.find(x => x.ip === ip);
      const seen = (M() ? M().feed : []).map(f => f.e).filter(e => e.ip === ip);
      const where = s ? [s.city, s.country].filter(Boolean).join(', ') : seen.length ? [seen[0].city, seen[0].country].filter(Boolean).join(', ') : '';
      const a = col(), b = col();
      const head = block(a, '', `<p class="pg-big">${esc(where || 'Location unknown')}</p><p class="dim">Loading its record…</p>`);
      let d = null;
      try { const r = await fetch('/api/history?ip=' + encodeURIComponent(ip)); if (r.ok) d = (await r.json()).one; } catch (e) { /* offline */ }
      if (route !== 'attacker/' + ip) return;
      if (!d) { head.querySelector('.dim').textContent = 'No record kept for this address.'; return; }
      const days = d.days || [], max = Math.max(1, ...days.map(x => x[1]));
      const bars = Array.from({ length: 30 }, (_, i) => { const x = days.find(y => y[0] === 29 - i); return `<i style="height:${x ? Math.max(8, x[1] / max * 100) : 0}%"></i>`; }).join('');
      head.innerHTML = `<p class="pg-big">${esc(where || 'Location unknown')}</p>
        <dl class="pg-facts"><dt>Label</dt><dd>${esc(d.list && d.list.cat ? (d.list.cat + (d.list.name ? ' · ' + d.list.name : '')).toUpperCase() : 'NOT ON ANY LIST')}</dd>
        <dt>Attacks</dt><dd>${(d.n || 0).toLocaleString()}</dd><dt>First seen</dt><dd>${d.first ? date(d.first) + ' · ' + ago(d.first) : '—'}</dd>
        <dt>Last seen</dt><dd>${d.last ? date(d.last) + ' · ' + ago(d.last) : '—'}</dd></dl>
        <h3>LAST 30 DAYS</h3><div class="pg-days">${bars}</div><p class="dim">A label is not a verdict: anyone can rent a cloud machine.</p>`;
      const svc = M() && M().svc ? M().svc : p => 'port ' + p;
      block(b, 'EVERYTHING IT TRIED', '<ul class="pg-tried">' + (d.tried || []).slice(0, 20).map(t =>
        `<li><b>${esc(KIND[t.kind] || t.kind || '')}</b><span>${esc(t.sig ? String(t.sig).replace(/^(ET|GPL)\s+/, '') : t.port ? svc(t.port) : '')}</span><em>×${(t.n || 0).toLocaleString()}</em></li>`).join('') + '</ul>');
    },
    nation(iso) {
      const evs = (M() ? M().feed : []).map(f => f.e).filter(e => e.iso === iso);
      const name = evs[0] ? evs[0].country : iso;
      kicker.textContent = 'NATION'; h1.textContent = String(name).toUpperCase();
      const by = new Map();
      for (const e of evs) { const x = by.get(e.ip) || { ip: e.ip, city: e.city, n: 0, kinds: new Set(), last: 0 }; x.n++; x.kinds.add(KIND[e.kind] || e.kind); x.last = Math.max(x.last, e.ts); by.set(e.ip, x); }
      const top = (M() && M().stats ? M().stats.top_countries || [] : []).findIndex(c => c.iso === iso);
      const a = col(), b = col();
      block(a, '', `<p class="pg-big">${evs.length.toLocaleString()} recent attack${evs.length === 1 ? '' : 's'} · ${by.size} address${by.size === 1 ? '' : 'es'}</p>` +
        (top >= 0 ? `<p>Number ${top + 1} among attacking nations in the last 24 hours.</p>` : '') + '<p class="dim">From the sensor log on this screen (the latest 200 events).</p>');
      block(b, 'ADDRESSES', '<ul class="pg-list">' + [...by.values()].sort((x, y) => y.n - x.n).slice(0, 14).map(x =>
        `<li><a href="#attacker/${esc(x.ip)}"><b>${esc(x.ip)}</b><span>${esc(x.city || '')}</span><em>${x.n} · ${esc([...x.kinds].join(', '))} · ${ago(x.last)}</em></a></li>`).join('') + '</ul>');
    },
  };

  function open(r) {
    const [name, arg] = r.split('/');
    if (!PAGES[name] || phone()) return close();
    giveBack(); body.innerHTML = ''; body.className = 'pg-body';
    route = r; idle = Date.now();
    setLock(null, null);
    page.classList.remove('shut'); page.dataset.page = name;
    document.body.classList.add('pg-open');
    row && row.querySelectorAll('.pg-btn').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.page === name)));
    PAGES[name](arg);
  }
  function close() {
    if (!route && page.classList.contains('shut')) return;
    giveBack(); body.innerHTML = ''; route = '';
    page.classList.add('shut'); document.body.classList.remove('pg-open');
    row && row.querySelectorAll('.pg-btn').forEach(b => b.setAttribute('aria-pressed', 'false'));
  }
  function go(r) {                                     // through the address, so the back button works
    if (r) location.hash = r; else if (location.hash) history.pushState('', '', location.pathname + location.search);
    sync();
  }
  function sync() { const r = decodeURIComponent(location.hash.slice(1)); if (r) { if (r !== route) open(r); } else close(); }
  addEventListener('hashchange', sync);
  addEventListener('popstate', sync);
  page.querySelector('.pg-x').addEventListener('click', () => go(''));
  page.addEventListener('click', e => { if (e.target === page) go(''); });       // the dimmed edge
  addEventListener('keydown', e => { if (e.key === 'Escape' && route) go(''); });
  page.addEventListener('pointerdown', () => { idle = Date.now(); });
  page.addEventListener('wheel', () => { idle = Date.now(); }, { passive: true });
  setInterval(() => { if (route && Date.now() - idle > IDLE) go(''); }, 5000);
  const ia = document.getElementById('intrusion');
  if (ia) new MutationObserver(() => { if (!ia.classList.contains('hidden') && route) go(''); }).observe(ia, { attributes: true, attributeFilter: ['class'] });
  addEventListener('resize', () => { if (phone() && route) go(''); });
  setTimeout(sync, 1200);                              // a page in the address when the map loads

  // ---------------------------------------------------------------- the left column: folded sections
  const SECTIONS = [
    { id: 'origin', title: 'ORIGIN ANALYSIS', c: 'var(--amber)', take: '#top-countries', tease: () => first('#top-countries') },
    { id: 'targets', title: 'TARGETED SYSTEMS', c: 'var(--rust)', take: '#top-ports', tease: () => first('#top-ports') },
    { id: 'returning', title: 'RETURNING ATTACKERS', c: 'var(--rust)', own: true,
      tease: () => siteList.length ? `${siteList.length} · TOP ${siteList[0].iso || ''} ×${siteList[0].visits || 0}` : 'NONE YET' },
    { id: 'recap', title: 'DAILY RECAP', c: 'var(--lav)', take: '#recap', tease: () => {
      const n = document.querySelector('#recap [data-f="n"]'), l = document.querySelector('#recap [data-f="nl"]');
      return n && n.textContent ? `${n.textContent} ${(l && l.textContent) || 'ATTACKS'}` : ''; } },
    { id: 'key', title: 'MAP KEY', c: 'var(--peri)', take: '.legend', tease: () => 'WHAT THE COLOURS MEAN' },
    { id: 'weapons', title: 'WEAPONS KEY', c: 'var(--gold)', take: '.wkey', tease: () => 'WHAT FIRES WHAT' },
  ];
  function first(sel) {
    const li = document.querySelector(sel + ' li .row');
    if (!li) return '';
    const sp = li.querySelectorAll(':scope > span');
    const iso = sp[0] && sp[0].querySelector('.iso'), cf = sp[0] && sp[0].querySelector('.cf');
    const name = sp[0] ? [...sp[0].childNodes].filter(n => n !== iso && n !== cf).map(n => n.textContent).join('').trim() : '';
    return sp.length > 1 ? `${iso ? iso.textContent + ' ' : cf ? 'CF ' : ''}${name} · ${sp[1].textContent.trim()}` : li.textContent.trim();
  }
  const media = matchMedia('(max-width: 820px)');
  const side = document.createElement('aside');
  side.id = 'gd-side'; side.setAttribute('aria-label', 'Analysis');
  const taken = new Map();
  let sideOn = false, openId = '', lastTouch = Date.now(), cycleAt = 0;
  try { openId = localStorage.getItem('gd-side-open') || 'origin'; } catch (e) { openId = 'origin'; }

  function returning(el) {
    el.innerHTML = siteList.length ? '<ul class="pg-list">' + siteList.slice(0, 12).map(s =>
      `<li><a href="#attacker/${esc(s.ip)}"><b>${esc(s.ip)}</b><span>${esc([s.city, s.iso].filter(Boolean).join(' · '))}</span><em>${s.visits || 0} visits · ${(s.n || 0).toLocaleString()} tries · last ${ago(s.last)}</em></a></li>`).join('') + '</ul>'
      : '<p class="dim">No address has come back often enough yet.</p>';
  }
  function build() {
    if (sideOn) return;
    sideOn = true;
    side.innerHTML = '';
    for (const sec of SECTIONS) {
      const t = document.createElement('section');
      t.className = 'gs-tile'; t.dataset.id = sec.id; t.style.cssText = `--c:${sec.c}`;
      t.innerHTML = `<button class="gs-head" aria-expanded="false"><b>${sec.title}</b><span class="gs-tease"></span><i aria-hidden="true">▸</i></button><div class="gs-body" data-autoscroll></div>`;
      const bodyEl = t.querySelector('.gs-body');
      if (sec.take) {
        const el = document.querySelector(sec.take);
        if (el) { taken.set(el, [el.parentNode, el.nextSibling]); el.classList.add('in-side'); bodyEl.appendChild(el); }
      } else if (sec.own) returning(bodyEl);
      t.querySelector('.gs-head').addEventListener('click', () => { lastTouch = Date.now(); unfold(openId === sec.id ? '' : sec.id, true); });
      side.appendChild(t);
    }
    document.body.appendChild(side);
    document.body.classList.add('gs-on');
    unfold(openId || 'origin', false);
    tease();
  }
  function dismantle() {
    if (!sideOn) return;
    sideOn = false;
    for (const [el, [p, n]] of taken) { el.classList.remove('in-side'); p.insertBefore(el, n && n.parentNode === p ? n : null); }
    taken.clear();
    side.remove();
    document.body.classList.remove('gs-on');
  }
  function unfold(id, remember) {
    openId = id;
    for (const t of side.children) {
      const on = t.dataset.id === id;
      t.classList.toggle('open', on);
      t.querySelector('.gs-head').setAttribute('aria-expanded', String(on));
      if (on && t.dataset.id === 'returning') returning(t.querySelector('.gs-body'));
    }
    if (remember) try { localStorage.setItem('gd-side-open', id); } catch (e) { /* private mode */ }
    cycleAt = Date.now();
  }
  function tease() {
    for (const t of side.children) {
      const sec = SECTIONS.find(x => x.id === t.dataset.id), el = t.querySelector('.gs-tease');
      const v = sec && sec.tease ? sec.tease() : '';
      if (el.textContent !== v) el.textContent = v;
    }
  }
  function placeSide() {                               // just under the button row, down to the bottom edge
    const row2 = document.getElementById('layers');
    if (row2) side.style.top = Math.round(row2.getBoundingClientRect().bottom + 10) + 'px';
  }
  function fit() { if (media.matches || phone()) dismantle(); else { build(); placeSide(); } }
  media.addEventListener('change', fit);
  addEventListener('resize', () => { if (sideOn) placeSide(); });
  setTimeout(fit, 400);
  window.addEventListener('load', () => setTimeout(fit, 500));
  for (const ev of ['pointerdown', 'keydown', 'wheel']) addEventListener(ev, () => { lastTouch = Date.now(); }, { passive: true, capture: true });
  setInterval(() => {
    if (!sideOn) return;
    tease();
    const open2 = side.querySelector('.gs-tile.open[data-id="returning"] .gs-body');
    if (open2) returning(open2);
  }, 3000);
  setInterval(() => {                                  // nobody here: show each section in turn
    if (!sideOn || route || Date.now() - lastTouch < 90000 || Date.now() - cycleAt < 15000) return;
    const ids = SECTIONS.map(x => x.id), i = ids.indexOf(openId);
    unfold(ids[(i + 1) % ids.length], false);
  }, 1000);

  // ---------------------------------------------------------------- the cursor and what it locks onto
  const cur = document.createElement('div');
  cur.id = 'gd-cur'; cur.setAttribute('aria-hidden', 'true');
  cur.innerHTML = `<svg viewBox="-50 -50 100 100"><g class="ring"><circle r="20" /><path d="M0-27v8M0 27v-8M-27 0h8M27 0h-8" /></g>
    <g class="lock"><path d="M-30-18v-12h12M30-18v-12h-12M-30 18v12h12M30 18v12h-12" /></g><circle class="dot" r="1.6" /></svg>
    <div class="cur-tag"><b></b><span></span></div>`;
  document.body.appendChild(cur);
  const tagB = cur.querySelector('.cur-tag b'), tagS = cur.querySelector('.cur-tag span');
  const fine = matchMedia('(pointer: fine)');
  let mx = -1, my = -1, onGlobe = false, lock = null, raf = 0, down = null, lookAt = 0, lookLater = 0;

  const deg = (a, b) => {                              // angle between two places, in degrees
    const r = Math.PI / 180, s1 = Math.sin((b.lat - a.lat) * r / 2) ** 2 + Math.cos(a.lat * r) * Math.cos(b.lat * r) * Math.sin((b.lon - a.lng) * r / 2) ** 2;
    return 2 * Math.asin(Math.min(1, Math.sqrt(s1))) / r;
  };
  let tCache = [], tAt = 0;
  function targets() {                                 // rebuilt at most every 2 seconds
    if (performance.now() - tAt < 2000) return tCache;
    tAt = performance.now(); tCache = build2();
    return tCache;
  }
  function build2() {
    const m = M(), out = [];
    if (!m) return out;
    out.push({ lat: m.home.lat, lon: m.home.lon, r: 'home', name: 'GOLDEN DOME', sub: 'YOUR HOME · DEVICES AND SYSTEMS', pri: 0 });
    for (const s of siteList.slice(0, 40)) out.push({ lat: s.lat, lon: s.lon, r: 'attacker/' + s.ip, name: s.ip, sub: `RETURNING ATTACKER · ${[s.city, s.country].filter(Boolean).join(', ')} · ${s.visits} VISITS`, pri: 1 });
    const seen = new Set();
    for (const { e } of m.feed.slice(0, 120)) {
      if (!e.ip || seen.has(e.ip) || typeof e.lat !== 'number' || e.dir === 'out' || e.layer === 'mine') continue;
      seen.add(e.ip);
      out.push({ lat: e.lat, lon: e.lon, r: 'attacker/' + e.ip, name: e.ip, sub: `${KIND[e.kind] || 'ATTACK'} · ${[e.city, e.country].filter(Boolean).join(', ')} · ${ago(e.ts)}`, pri: 2 });
    }
    return out;
  }
  function nation(ll) {                                // the closest recent attack within about 900 km names the country
    let best = null, bd = 64;
    for (const { e } of M().feed.slice(0, 200)) {
      if (!e.iso || typeof e.lat !== 'number' || e.dir === 'out') continue;
      const d = (e.lat - ll.lat) ** 2 + ((((e.lon - ll.lng) % 360) + 540) % 360 - 180) ** 2 * Math.cos(ll.lat * Math.PI / 180) ** 2;
      if (d < bd) { bd = d; best = e; }
    }
    if (!best) return null;
    const n = M().feed.filter(f => f.e.iso === best.iso).length;
    return { r: 'nation/' + best.iso, name: String(best.country || best.iso).toUpperCase(), sub: `NATION · ${n} RECENT ATTACK${n === 1 ? '' : 'S'}`, soft: true };
  }
  const fmt = ll => `${Math.abs(ll.lat).toFixed(2)}°${ll.lat >= 0 ? 'N' : 'S'} ${Math.abs(ll.lng).toFixed(2)}°${ll.lng >= 0 ? 'E' : 'W'}`;

  function look() {
    raf = 0;
    if (!M() || route || !onGlobe) { setLock(null, null); return; }
    const rect = M().world.renderer().domElement.getBoundingClientRect();
    const x = mx - rect.left, y = my - rect.top;
    const ll = M().world.toGlobeCoords(x, y);          // the one ray test per look
    if (!ll) { setLock(null, null); return; }
    let best = null, bd = LOCK_PX * LOCK_PX;
    const reach = Math.max(2, Math.min(25, (M().world.pointOfView().altitude || 2) * 6));   // near the cursor only: also keeps out the far side
    for (const t of targets()) {
      if (deg(ll, t) > reach) continue;
      const p = M().world.getScreenCoords(t.lat, t.lon, 0.01);
      if (!p) continue;
      const d = (p.x - x) ** 2 + (p.y - y) ** 2 - (t.pri === 0 ? 300 : 0);
      if (d < bd) { bd = d; best = t; }
    }
    setLock(best || nation(ll), ll);
  }
  function setLock(t, ll) {
    lock = t;
    cur.classList.toggle('locked', !!(t && !t.soft));
    cur.classList.toggle('soft', !!(t && t.soft));
    cur.classList.toggle('globe', !!ll);
    if (t) { tagB.textContent = t.name; tagS.textContent = t.sub + ' · CLICK TO OPEN'; }
    else if (ll) { tagB.textContent = fmt(ll); tagS.textContent = ''; }
    else { tagB.textContent = ''; tagS.textContent = ''; }
  }

  function moveCur(ev) {
    if (ev.pointerType !== 'mouse' || !fine.matches || phone()) return;
    document.body.classList.add('sci-cur');
    mx = ev.clientX; my = ev.clientY;
    cur.style.transform = `translate(${mx}px, ${my}px)`;
    cur.classList.toggle('flip', mx > innerWidth - 520);
    const over = document.elementFromPoint(mx, my);
    onGlobe = !!(over && over.closest('#globe'));
    cur.classList.toggle('ui', !!(over && over.closest('button, a, [role="tab"], .dv-row, input, select')));
    const now = performance.now();                     // at most 10 looks a second: the globe keeps its frame rate
    if (!raf && now - lookAt > 100) { lookAt = now; raf = requestAnimationFrame(look); }
    else if (!raf && !lookLater) lookLater = setTimeout(() => { lookLater = 0; lookAt = performance.now(); raf = requestAnimationFrame(look); }, 110);
  }
  addEventListener('pointermove', moveCur, { passive: true });
  addEventListener('pointerdown', ev => { if (ev.pointerType === 'mouse') cur.classList.add('press'); }, true);
  addEventListener('pointerup', () => cur.classList.remove('press'), true);
  document.addEventListener('mouseleave', () => cur.classList.add('away'));
  document.addEventListener('mouseenter', () => cur.classList.remove('away'));

  // a click (not a drag) on the globe opens what the cursor is locked on; a tap on a touch screen waits to see if it is a double tap
  const g = document.getElementById('globe');
  let tapTimer = 0;
  g.addEventListener('pointerdown', ev => { down = { x: ev.clientX, y: ev.clientY, t: performance.now() }; }, true);
  g.addEventListener('pointerup', ev => {
    if (!down || Math.hypot(ev.clientX - down.x, ev.clientY - down.y) > 6 || performance.now() - down.t > 400 || phone()) return;
    if (ev.pointerType === 'mouse') { if (lock) go(lock.r); return; }
    const x = ev.clientX, y = ev.clientY;
    if (tapTimer) { clearTimeout(tapTimer); tapTimer = 0; return; }          // second tap: app.js flies to the dome
    tapTimer = setTimeout(() => {
      tapTimer = 0; mx = x; my = y; onGlobe = true; look();
      if (lock) go(lock.r);
    }, 330);
  }, true);
})();
