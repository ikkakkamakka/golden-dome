/* Daily recap, in the corner the replay bar uses: shown whenever no replay is running.
   Yesterday's full day until 6 PM, then today so far. Key D swaps the day for two minutes.
   Counts come from the map's own attack database (/api/recap), by calendar day at home. */
const EVENING = 18, SWAP_MS = 120000, ASK_MS = 60000, TURN_MS = 9000;
const num = n => Number(n || 0).toLocaleString('en-US');

/* Only router drops and Cloudflare blocks are known to be stopped; a login attempt or sensor hit is not claimed as one. */
export function verdict(d) {
  if (d.breaches) return { cls: 'bad', text: `⚠ ${num(d.breaches)} BREACH ALERT${d.breaches === 1 ? '' : 'S'}` };
  if (!d.n) return { cls: 'ok', text: '◉ ALL QUIET · NO ATTACKS' };
  if (d.stopped === d.n) return { cls: 'ok', text: `◉ ${d.n === 1 ? 'STOPPED' : `ALL ${num(d.n)} STOPPED`} · NO BREACHES` };
  return { cls: 'ok', text: `◉ ${num(d.stopped)} OF ${num(d.n)} STOPPED · NO BREACHES` };
}

/* Who the attackers were, by the lists gd_lists.py fetches: [label, count] for the ones seen that day. */
const WHO = [['bad', 'BAD NETWORKS'], ['scanner', 'SCANNERS'], ['rented', 'RENTED MACHINES'], ['service', 'SERVICES'], ['none', 'NOT ON A LIST']];
export const whoSeen = lists => WHO.filter(([k]) => lists && lists[k]).map(([k, name]) => [name, lists[k]]);

/* against: the day before, or null when there is no full record of it */
export function change(n, against, today) {
  if (against == null || today) return '';                 // a day that is still running can't be compared with a whole one
  const d = n - against;
  return d ? `${d > 0 ? '▲' : '▼'} ${num(Math.abs(d))} ${d > 0 ? 'MORE' : 'FEWER'} THAN THE DAY BEFORE` : 'SAME AS THE DAY BEFORE';
}

export function createRecap({ tz }) {
  const el = document.createElement('section');
  el.id = 'recap'; el.className = 'frame tr'; el.setAttribute('aria-label', 'Daily recap');
  el.innerHTML = '<h2 data-f="title"></h2><div class="rc-row"><div class="rc-nums"><div><b data-f="n"></b><span data-f="nl"></span></div><div><b data-f="house"></b><span>HOUSE</span></div>' +
    '<div><b data-f="sites"></b><span>WEBSITES</span></div><div><b data-f="ips"></b><span data-f="il"></span></div><div><b data-f="nations"></b><span data-f="cl"></span></div></div>' +
    '<div class="rc-week"><div class="rc-bars" data-f="bars"></div><div class="rc-days" data-f="days"></div></div></div>' +
    '<div class="rc-line" data-f="line"></div><div class="rc-foot"><span data-f="state"></span><span data-f="delta"></span></div>';
  document.body.appendChild(el);
  const f = {}; el.querySelectorAll('[data-f]').forEach(x => { f[x.dataset.f] = x; });
  const set = (k, v) => { if (f[k].textContent !== String(v)) f[k].textContent = v; };
  const make = (tag, cls, text) => { const x = document.createElement(tag); if (cls) x.className = cls; if (text != null) x.textContent = text; return x; };
  const fmt = (ts, o) => new Date(ts * 1000).toLocaleString('en-US', { timeZone: tz, ...o }).toUpperCase();
  let data = null, askedAt = -1e9, asking = false, swapAt = -1e9, shown = '', busy = null, turn = 0;

  const auto = () => (+new Date().toLocaleString('en-US', { timeZone: tz, hour: 'numeric', hourCycle: 'h23' }) >= EVENING ? 'today' : 'yesterday');
  const pick = t => (t - swapAt < SWAP_MS ? (auto() === 'today' ? 'yesterday' : 'today') : auto());

  async function ask(t) {
    asking = true; askedAt = t;
    try {
      const r = await fetch('/api/recap', { cache: 'no-store' });
      if (!r.ok) throw new Error(r.status);
      data = (await r.json()).recap;
    } catch (err) { /* keep what is shown */ }
    asking = false; draw(t);
  }
  function part(label, value, n) {
    const s = make('span'); s.append(make('i', '', label), make('em', '', value));
    if (n) s.append(make('b', '', `×${num(n)}`));
    return s;
  }
  function draw(t) {
    if (!data) return;
    const today = (shown = pick(t)) === 'today', d = data[shown], days = data.days, at = days.length - (today ? 1 : 2);
    set('title', `DAILY RECAP · ${today ? 'TODAY SO FAR' : 'YESTERDAY'} · ${fmt(d.start + 43200, { weekday: 'short', month: 'short', day: 'numeric' }).replace(',', '')}`);
    set('n', num(d.n)); set('nl', d.n === 1 ? 'ATTACK' : 'ATTACKS'); set('house', num(d.home)); set('sites', num(d.edge));
    set('ips', num(d.ips)); set('il', d.ips === 1 ? 'ATTACKER' : 'ATTACKERS'); set('nations', num(d.countries)); set('cl', d.countries === 1 ? 'COUNTRY' : 'COUNTRIES');
    const top = Math.max(1, ...days.map(x => x.n || 0));
    f.bars.replaceChildren(...days.map((x, i) => { const b = make('i', (x.n ? 'on' : x.n === null ? 'none' : '') + (i === at ? ' now' : '')); if (x.n) b.style.height = `${20 + 80 * x.n / top}%`; return b; }));
    f.days.replaceChildren(...days.map((x, i) => make('span', i === at ? 'now' : '', fmt(x.start + 43200, { weekday: 'short' })[0])));
    const line = [], seen = whoSeen(d.lists);
    turn = Math.floor(t / TURN_MS) % 2;
    if (turn && seen.length) for (const [name, n] of seen.slice(0, 4)) line.push(part(name, num(n)));       // takes turns with the usual line
    else {
    if (d.top) line.push(part('TOP ATTACKER', d.top.ip, d.top.n));
    if (d.from) line.push(part('MOST FROM', d.from.country || 'unknown', d.from.n));
    if (d.n > 2 && d.busiest) line.push(part('BUSIEST', fmt(d.busiest.ts, { hour: 'numeric' })));
    }
    f.line.replaceChildren(...line);
    const v = verdict(d);
    f.state.className = v.cls; set('state', v.text); set('delta', change(d.n, at > 0 ? days[at - 1].n : null, today));
  }
  return {
    get on() { return !!data && !busy; },
    swap() { const t = performance.now(); swapAt = t - swapAt < SWAP_MS ? -1e9 : t; draw(t); },
    update(t, replaying) {
      if (busy !== replaying) { busy = replaying; askedAt = Math.min(askedAt, t - ASK_MS + 5000); }   // fresh numbers as it comes back
      el.classList.toggle('on', this.on);
      if (!asking && t - askedAt > ASK_MS) ask(t);
      if (data && (shown !== pick(t) || turn !== Math.floor(t / TURN_MS) % 2)) draw(t);
    }
  };
}
