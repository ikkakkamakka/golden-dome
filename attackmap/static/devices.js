// DEVICES: what each home device did on the internet in the last 24 hours (from /api/devices).
// PC: a DEVICES button in the button row opens this panel over the right-hand column (the alerts and the
// sensor log come back when it closes). Phone: the DEVICES tab in the bottom bar (mobile.js moves it into the sheet).
// Never opens by itself, closes after 3 idle minutes and at a breach. The server refuses the iMac kiosk screen,
// and then the button is not shown at all.
(() => {
  const IDLE = 180000, REFRESH = 60000;
  let data = null, open = false, timer = 0, idle = 0, openOne = '', last = 0;
  const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const size = b => b >= 1e9 ? (b / 1e9).toFixed(1) + ' GB' : b >= 1e6 ? Math.round(b / 1e6) + ' MB' : b >= 1e3 ? Math.round(b / 1e3) + ' KB' : b + ' B';
  const ago = t => { const s = Date.now() / 1000 - t; return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' min ago' : Math.round(s / 3600) + ' h ago'; };
  const PORTS = { 443: '', 80: 'web', 993: 'mail', 853: 'DNS', 53: 'DNS', 51820: 'VPN', 1194: 'VPN', 32400: 'Plex', 22: 'SSH', 123: 'time' };

  const panel = document.createElement('aside');
  panel.id = 'devices';
  panel.className = 'frame tr devices shut';
  panel.style.cssText = '--c:var(--peach);--c2:var(--amber)';
  panel.innerHTML = '<h2>DEVICES · LAST 24 HOURS</h2><button class="dv-x" aria-label="Close">✕</button>' +
    '<div class="dv-sub"></div><ul class="dv-list" role="list"></ul><div class="dv-foot">A PC on a VPN shows only the VPN · home-to-home traffic is not seen · guest Wi-Fi is never shown</div>';
  document.body.appendChild(panel);
  const list = panel.querySelector('.dv-list'), sub = panel.querySelector('.dv-sub');

  const btn = document.createElement('button');
  btn.id = 'devices-btn';
  btn.className = 'dv-btn';
  btn.style.cssText = '--c:var(--peach)';
  btn.textContent = '▦ DEVICES';
  btn.hidden = true;
  const row = document.getElementById('layers');
  if (row) row.appendChild(btn);

  function strip(hours) {
    const max = Math.max(1, ...hours);
    return '<span class="dv-strip" title="each bar is one hour, oldest on the left">' +
      hours.map(h => `<i style="height:${h ? Math.max(8, Math.round(h / max * 100)) : 0}%"></i>`).join('') + '</span>';
  }

  function card(d, dup) {
    const name = esc(d.name) + (dup ? ` <small>·${esc(d.ip.split('.').pop())}</small>` : '');
    const tags = (d.alerts ? `<b class="dv-tag al">${d.alerts} ALERT${d.alerts > 1 ? 'S' : ''}</b>` : '') +
      (d.new_n && !data.learning ? `<b class="dv-tag nw">${d.new_n} NEW</b>` : '');
    const main = d.top.filter(t => t.what.includes('.') && !/^\d/.test(t.what)).slice(0, 3).map(t => esc(t.what)).join(', ') || '—';
    const sel = openOne === d.ip;
    let more = '';
    if (sel) {
      const top = d.top.map(t => {
        const p = t.port in PORTS ? PORTS[t.port] : 'port ' + t.port;
        return `<li><span class="w">${t.iso ? `<em>${esc(t.iso)}</em>` : ''}${esc(t.what)}${p ? ` <small>${esc(p)}</small>` : ''}${t.new ? ' <b class="dv-tag nw">NEW</b>' : ''}</span>` +
          `<span class="a">↓${size(t.in)} ↑${size(t.out)}</span></li>`;
      }).join('');
      const ctry = d.countries.map(c => `<span class="dv-chip"><em>${esc(c.iso)}</em>${esc(c.country)} ${size(c.b)}</span>`).join('');
      more = `<div class="dv-more">
        ${d.alert ? `<div class="dv-alert">Latest alert: ${esc(d.alert)}</div>` : ''}
        <div class="dv-h">MOST USED</div><ul class="dv-top">${top || '<li>Nothing named</li>'}</ul>
        ${ctry ? `<div class="dv-h">COUNTRIES</div><div class="dv-chips">${ctry}</div>` : ''}
        ${d.new.length && !data.learning ? `<div class="dv-h">FIRST TIME IN 2 WEEKS</div><div class="dv-new">${d.new.map(esc).join(' · ')}${d.new_n > d.new.length ? ` · +${d.new_n - d.new.length} more` : ''}</div>` : ''}
        <div class="dv-n">${d.n.toLocaleString()} connections · ${esc(d.ip)}</div></div>`;
    }
    return `<li class="dv-card${sel ? ' sel' : ''}" data-ip="${esc(d.ip)}"><button class="dv-row" aria-expanded="${sel}">
      <span class="dv-name">${name}</span><span class="dv-amt">↓${size(d.in)} <i>↑${size(d.out)}</i></span>
      <span class="dv-what">${main}</span>${tags ? `<span class="dv-tags">${tags}</span>` : ''}${strip(d.hours)}</button>${more}</li>`;
  }

  function draw() {
    if (!data) { list.innerHTML = '<li class="dv-empty">Loading…</li>'; return; }
    if (!data.devices.length) { list.innerHTML = '<li class="dv-empty">No summary yet. It is made every 5 minutes.</li>'; }
    const names = {};
    data.devices.forEach(d => { names[d.name] = (names[d.name] || 0) + 1; });
    if (data.devices.length) list.innerHTML = data.devices.map(d => card(d, names[d.name] > 1)).join('');
    sub.textContent = (data.at ? 'Updated ' + ago(data.at) : '') + (data.old && data.at ? ' · OUT OF DATE' : '') +
      (data.learning ? ' · still learning what is normal, so nothing is marked new yet' : '') + ' · tap a device for details';
    sub.classList.toggle('old', !!data.old);
  }

  async function load() {
    try {
      const r = await fetch('/api/devices', { cache: 'no-store' });
      if (r.status === 403) { btn.hidden = true; panel.remove(); return false; }
      if (!r.ok) throw new Error(r.status);
      data = await r.json(); last = Date.now();
      btn.hidden = false;
    } catch (e) { if (!data) data = { devices: [], at: 0 }; }
    draw();
    return true;
  }

  const visible = () => open || document.body.dataset.gdmTab === 'devices';
  function tick() {
    clearTimeout(timer);
    if (!visible()) return;
    if (Date.now() - last > REFRESH - 1000) load();
    timer = setTimeout(tick, REFRESH);
  }
  function poke() { idle = Date.now(); }

  function setOpen(on) {
    open = on;
    panel.classList.toggle('shut', !on);
    document.body.classList.toggle('dv-open', on);
    btn.setAttribute('aria-pressed', String(on));
    if (on) { poke(); draw(); tick(); }
  }

  // pages.js shows the list inside its HOME page
  let inPage = null;
  window.gdDevices = {
    into(el) { if (!panel.isConnected) return; inPage = [panel.parentNode, panel.nextSibling]; el.appendChild(panel);
      panel.classList.remove('shut'); panel.classList.add('in-page'); open = true; poke(); draw(); tick(); },
    back() { if (!inPage) return; const [p, n] = inPage; inPage = null; p.insertBefore(panel, n && n.parentNode === p ? n : null);
      panel.classList.remove('in-page'); setOpen(false); },
  };
  btn.addEventListener('click', () => setOpen(!open));
  panel.querySelector('.dv-x').addEventListener('click', () => setOpen(false));
  addEventListener('keydown', e => { if (e.key === 'Escape' && open) setOpen(false); });
  list.addEventListener('click', e => {
    const b = e.target.closest('.dv-row');
    if (!b) return;
    const ip = b.parentNode.dataset.ip;
    openOne = openOne === ip ? '' : ip;
    draw(); poke();
    const sel = list.querySelector('.dv-card.sel');
    if (sel) sel.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  });
  panel.addEventListener('pointerdown', poke);
  panel.addEventListener('wheel', poke, { passive: true });
  setInterval(() => { if (open && !inPage && Date.now() - idle > IDLE) setOpen(false); }, 5000);
  // the phone tab: refresh while it is the open tab
  new MutationObserver(() => { if (visible()) { draw(); tick(); } }).observe(document.body, { attributes: true, attributeFilter: ['data-gdm-tab'] });
  // a breach takes the screen back
  const ia = document.getElementById('intrusion');
  if (ia) new MutationObserver(() => { if (!ia.classList.contains('hidden') && open) setOpen(false); }).observe(ia, { attributes: true, attributeFilter: ['class'] });

  load();
})();
