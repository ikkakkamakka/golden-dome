/* Health lights: one per system, from the map server's own checks ("health" in /api/events).
   ok green, warn amber, down red, off grey (switched off, which is fine), none hollow (not known: never shown as green). */
const STATES = ['ok', 'warn', 'down', 'off', 'none'];
const SAY = { ok: 'working', warn: 'needs a look', down: 'not working', off: 'switched off', none: 'not known' };

export function verdict(lights) {
  const n = s => lights.filter(l => l.state === s).length, down = n('down'), warn = n('warn'), none = n('none');
  if (!lights.length || none === lights.length) return { cls: 'none', text: 'NO HEALTH DATA' };
  if (down) return { cls: 'down', text: `${down} NOT WORKING` };
  if (warn) return { cls: 'warn', text: `${warn} TO CHECK` };
  if (none) return { cls: 'none', text: `${none} NOT KNOWN` };
  return { cls: 'ok', text: 'ALL SYSTEMS OK' };
}

export function createHealth() {
  const el = document.createElement('section'), bar = document.createElement('div');
  el.id = 'health'; el.className = 'frame tl'; el.setAttribute('aria-label', 'System health');
  bar.id = 'health-bar'; bar.setAttribute('role', 'status');
  el.innerHTML = '<h2>SYSTEMS</h2><ul></ul><div class="hl-sum"></div>';
  document.body.append(el, bar);
  const ul = el.querySelector('ul'), sum = el.querySelector('.hl-sum');
  let key = '', last = [];
  function draw(lights) {
    last = (Array.isArray(lights) ? lights : []).map(l => ({ ...l, state: STATES.includes(l.state) ? l.state : 'none' }));
    const k = JSON.stringify(last);
    if (k === key) return;
    key = k;
    ul.replaceChildren(...last.map(l => {
      const li = document.createElement('li'), i = document.createElement('i');
      li.className = l.state; li.title = `${l.name}: ${SAY[l.state]}${l.note ? ` (${l.note.toLowerCase()})` : ''}`;
      li.append(i, l.name); return li;
    }));
    const v = verdict(last);
    sum.className = `hl-sum ${v.cls}`; sum.textContent = v.text;
    const bad = last.filter(l => l.state === 'down').concat(last.filter(l => l.state === 'warn'));      // what is wrong, worst first
    bar.className = bad.length ? `on ${bad[0].state}` : '';
    bar.replaceChildren(...bad.slice(0, 2).map(l => { const s = document.createElement('span'), b = document.createElement('b'); b.textContent = l.name; s.append(b, ' ', l.note || SAY[l.state].toUpperCase()); return s; }));
    if (bad.length > 2) { const m = document.createElement('span'); m.textContent = `+${bad.length - 2} MORE`; bar.append(m); }
  }
  draw([]); key = ''; draw([]);
  return { draw, lost() { draw(last.map(l => ({ ...l, state: 'none', note: '' }))); } };      // the map itself gets no data: nothing is known
}
