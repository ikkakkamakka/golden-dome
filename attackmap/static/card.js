/* Attacker card, under the sensor log: who is attacking right now and everything that address has ever tried.
   The overall record comes from the map's own database (/api/history); without it the card shows the last 24 hours.
   Between attacks it lists the most persistent attackers. Nothing is looked up outside the house. */
const DAY = 86400, KEEP = 400, HOLD_MS = 5000, LINGER_MS = 13000, ROWS = 3, MAX_DAYS = 60;
const TYPES = { critical: 'BREACH', auth: 'LOGIN ATTACK', ids: 'IDS DETECTION', edge: 'WEBSITE PROBE', blocked: 'PORT PROBE', alert: 'SECURITY ALERT' };
const RANK = ['critical', 'auth', 'ids', 'alert', 'edge', 'blocked'];

/* Who the address belongs to, from the lists gd_lists.py fetches. A label, not a verdict: anyone can rent a cloud machine. */
const WHO = { bad: 'KNOWN BAD NETWORK', scanner: 'INTERNET SCANNER', rented: 'RENTED MACHINE', service: 'KNOWN SERVICE' };
const BRIEF = { bad: 'BAD NETWORK', scanner: 'SCANNER', rented: 'RENTED', service: 'SERVICE' };
export const who = l => (l && WHO[l.cat] ? WHO[l.cat] + (l.name ? ` · ${l.name}` : '') : 'NOT ON ANY LIST');

export function miles(a, b) {
  const r = Math.PI / 180, s = Math.sin((b.lat - a.lat) * r / 2) ** 2 +
    Math.cos(a.lat * r) * Math.cos(b.lat * r) * Math.sin((b.lon - a.lon) * r / 2) ** 2;
  return 7917.5 * Math.asin(Math.min(1, Math.sqrt(s)));
}

/* What an attack was aimed at, in a few words. */
export function aim(e, svc) {
  const sig = String(e.sig || '');
  if (e.layer === 'edge') { const i = sig.indexOf(' · '); return i >= 0 ? sig.slice(i + 3) : sig || e.host || 'website'; }
  if (e.kind === 'blocked' || e.kind === 'auth') return e.port ? svc(e.port) : 'unknown port';
  return sig.replace(/^(ET|GPL)\s+/, '') || e.desc || (e.port ? svc(e.port) : 'unknown');
}

/* rows: attacks, or groups of the same attack with a count n */
export function tally(rows, svc) {
  const tried = new Map(), kinds = new Set(), ports = new Set();
  for (const e of rows) {
    const a = aim(e, svc), k = e.layer === 'edge' ? 'edge' : e.kind, i = RANK.indexOf(k) < 0 ? 9 : RANK.indexOf(k);
    const t = tried.get(a) || { n: 0, worst: 9 };
    t.n += e.n || 1; t.worst = Math.min(t.worst, i); tried.set(a, t); kinds.add(k);
    if (k !== 'edge' && e.port) ports.add(e.port);
  }
  const kind = RANK.find(k => kinds.has(k)) || 'alert';
  return { kind, type: kind === 'blocked' && ports.size >= 3 ? 'PORT SCAN' : TYPES[kind],
    tried: [...tried].sort(([, x], [, y]) => x.worst - y.worst || y.n - x.n).map(([a, t]) => [a, t.n]) };   // worst first, then most often
}

export function spanText(s) {                  // how long this address has been coming back
  if (s < 60) return 'ONE VISIT';
  if (s < 3600) return `${Math.round(s / 60)} MIN`;
  if (s < 2 * DAY) return `${Math.round(s / 3600)} HR`;
  return `${Math.round(s / DAY)} DAYS`;
}

/* outcome(event, kind) -> { ok, text }; pinned() -> an event whose attacker must stay on the card, or null */
export function createCard({ site = () => null, home, svc, place, colorOf, when, date, outcome, pinned }) {
  const book = new Map();                      // address -> its events of the last day, newest last
  const el = document.createElement('section');
  el.id = 'card'; el.className = 'frame tr attacker'; el.setAttribute('aria-label', 'Attacker card');
  el.innerHTML = '<h2 data-f="title"></h2><div class="ac-one"><div class="ac-who"><span class="bar"></span><span class="ip"><span class="iso" data-f="iso"></span><b data-f="ip"></b></span>' +
    '<span class="where" data-f="where"></span><span class="ty" data-f="type"></span></div>' +
    '<div class="ac-nums"><div><b data-f="n"></b><span data-f="nl"></span></div><div><b data-f="day"></b><span>LAST 24H</span></div><div><b data-f="span"></b><span>ACTIVE FOR</span></div>' +
    '<div><b data-f="first"></b><span>FIRST SEEN</span></div><div><b data-f="last"></b><span>LAST SEEN</span></div></div>' +
    '<div class="ac-low"><div><div class="ac-cap">WHAT THEY TRIED</div><ul data-f="tried"></ul></div><div><div class="ac-cap" data-f="cap"></div><div class="ac-bars" data-f="bars"></div><div class="ac-scale"><span data-f="from"></span><span data-f="to"></span></div></div></div>' +
    '<div class="ac-state" data-f="state"></div><div class="ac-far" data-f="far"></div></div><div class="ac-top"><ul data-f="top"></ul><div class="ac-all" data-f="all"></div></div>';
  document.body.appendChild(el);
  const f = {}; el.querySelectorAll('[data-f]').forEach(x => { f[x.dataset.f] = x; });
  const set = (k, v) => { if (f[k].textContent !== String(v)) f[k].textContent = v; };
  const make = (tag, cls, text) => { const x = document.createElement(tag); if (cls) x.className = cls; if (text != null) x.textContent = text; return x; };
  let cur = null, next = null, shownAt = -1e9, touched = -1e9, drawn = 0, dirty = false;
  let rec = null, all = null, want = true, asking = false, askedAt = -1e9;      // rec: this attacker's whole record

  const usable = e => e && e.ip && e.dir !== 'out' && e.kind !== 'neighbor' && e.lat != null;
  const events = e => { const l = book.get(e.ip); return l && l.length ? l : [e]; };
  const same = (a, b) => a && b && a.ip === b.ip && (a.ip !== 'demo' || (a.lat === b.lat && a.lon === b.lon));
  const weight = e => (e.kind === 'critical' && e.layer !== 'edge' ? 1e6 : events(e).length);

  async function ask(t) {
    const ip = cur && cur.ip !== 'demo' ? cur.ip : null;
    asking = true; want = false; askedAt = t;
    try {
      const r = await fetch('/api/history' + (ip ? `?ip=${encodeURIComponent(ip)}` : ''), { cache: 'no-store' });
      if (!r.ok) throw new Error(r.status);
      const d = await r.json();
      all = d.all;
      if (cur && cur.ip === ip) rec = d.one && d.one.n ? d.one : null;
    } catch (err) { /* keep what is shown; the 24-hour view still works */ }
    asking = false; draw();
  }
  function bars(list) {
    const top = Math.max(1, ...list);
    f.bars.replaceChildren(...list.map(n => { const i = make('i', n ? 'on' : ''); if (n) i.style.height = `${30 + 70 * n / top}%`; return i; }));
  }
  function row(a, n) { const li = make('li'); li.append(make('span', '', a), make('b', '', n)); return li; }
  function draw() {
    drawn = performance.now(); dirty = false;
    el.classList.toggle('idle', !cur);
    if (!cur) return drawTop();
    const now = Date.now() / 1000, e = cur, demo = e.ip === 'demo', day = events(e).filter(x => now - x.ts < DAY), r = rec;
    const s = tally(r ? r.tried : day.length ? day : [e], svc), first = r ? r.first : day.length ? Math.min(...day.map(x => x.ts)) : e.ts || now;
    const last = r ? r.last : day.length ? Math.max(...day.map(x => x.ts)) : e.ts || now, n = r ? r.n : Math.max(1, day.length);
    el.style.setProperty('--k', colorOf(s.kind));
    set('title', 'ATTACKER' + (r && 'list' in r ? ` · ${who(r.list)}` : '')); f.title.className = r && r.list && r.list.cat === 'bad' ? 'bad' : ''; set('type', s.type); set('iso', e.iso || '??'); set('ip', demo ? 'DEMO ATTACK' : e.ip);
    f.ip.parentElement.parentElement.classList.toggle('long', e.ip.length > 18);
    set('where', place(e)); const base = demo ? null : site(e.ip);
    set('far', demo ? '' : (base && base.level ? `${base.visits} VISITS · LAUNCH SITE LEVEL ${base.level} · ` : '') + `${(Math.round(miles(home(), e) / 10) * 10).toLocaleString('en-US')} MI AWAY`);
    set('n', n.toLocaleString('en-US')); set('nl', (n === 1 ? 'ATTACK' : 'ATTACKS') + (r ? ' · ALL TIME' : ' · 24H'));
    set('day', Math.max(demo ? 1 : 0, day.length).toLocaleString('en-US')); set('span', spanText(last - first));
    set('first', now - first < DAY ? when(first) : date(first)); set('last', now - last < DAY ? when(last) : date(last));
    if (r && all && all.since) {                                             // one bar per day since the database began
      const len = Math.min(MAX_DAYS, Math.max(7, Math.ceil((now - all.since) / DAY))), list = new Array(len).fill(0);
      for (const [ago, c] of r.days) if (ago >= 0 && ago < len) list[len - 1 - ago] += c;
      bars(list); set('cap', 'ATTACKS PER DAY'); set('from', `${len} DAYS AGO`); set('to', 'TODAY');
    } else {
      const list = new Array(24).fill(0);
      for (const x of day.length ? day : [{ ts: now }]) list[Math.min(23, Math.max(0, Math.floor((x.ts - (now - DAY)) / 3600)))]++;
      bars(list); set('cap', 'ATTACKS PER HOUR'); set('from', '24H AGO'); set('to', 'NOW');
    }
    const rows = s.tried.length > ROWS ? s.tried.slice(0, ROWS - 1) : s.tried;
    f.tried.replaceChildren(...rows.map(([a, c]) => row(a, `×${c}`)), ...(rows.length < s.tried.length ? [row(`+ ${s.tried.length - rows.length} more`, '')] : []));
    const o = outcome(e, s.kind);
    f.state.className = 'ac-state' + (o.ok ? ' ok' : ''); set('state', o.text);
  }
  function drawTop() {                         // nobody attacking: the ones who keep coming back
    set('title', 'MOST PERSISTENT ATTACKERS'); f.title.className = '';
    if (!all || !all.attacks) { f.top.replaceChildren(make('li', 'empty', all ? 'No attackers on record yet.' : 'Attacker record not available.')); set('all', ''); return; }
    f.top.replaceChildren(...all.top.map(a => {
      const li = make('li'), ip = make('span', 'ip');
      ip.append(make('span', 'iso', a.iso || '??'), a.ip);
      li.append(ip, make('span', 'where', (a.list && BRIEF[a.list.cat] ? `${BRIEF[a.list.cat]} · ` : '') + place(a)), make('span', 'sp', spanText(a.last - a.first)), make('b', '', `×${a.n.toLocaleString('en-US')}`));
      return li;
    }));
    set('all', `${all.attackers.toLocaleString('en-US')} ATTACKERS · ${all.attacks.toLocaleString('en-US')} ATTACKS · SINCE ${date(all.since)}`);
  }
  function swapIn() { el.classList.remove('in'); void el.offsetWidth; el.classList.add('in'); }
  function show(e, t) {
    if (!same(cur, e)) { shownAt = t; rec = null; want = true; swapIn(); }
    cur = e; touched = t; draw();
  }
  function idle() { if (cur) { cur = null; rec = null; want = true; swapIn(); draw(); } }
  draw();
  return {
    get current() { return cur; },
    add(e) {
      if (!usable(e) || e.ip === 'demo') return;
      const l = book.get(e.ip) || [];
      l.push(e); if (l.length > KEEP) l.shift();
      book.delete(e.ip); book.set(e.ip, l);                                   // most recent last, so the oldest is dropped first
      if (book.size > 3000) book.delete(book.keys().next().value);
      if (cur && cur.ip === e.ip) dirty = want = true;
    },
    reset() { book.clear(); want = true; },
    clear() { next = null; idle(); },
    offer(e) {                                                                // an attack from this address was just launched on the map
      if (!usable(e)) return;
      if (same(cur, e)) { cur = e; touched = performance.now(); dirty = true; return; }
      if (!next || weight(e) >= weight(next)) next = e;
    },
    update(t) {
      const pin = pinned();
      if (usable(pin)) { touched = t; if (!same(cur, pin)) show(pin, t); if (same(next, pin)) next = null; }
      else if (next && (!cur || t - shownAt > HOLD_MS)) { const e = next; next = null; show(e, t); }
      if (cur && t - touched > LINGER_MS) idle();
      if (!asking && ((want && t - askedAt > 700) || t - askedAt > 60000)) ask(t);
      if (cur && (dirty ? t - drawn > 300 : t - drawn > 1000)) draw();
    }
  };
}
