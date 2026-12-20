/* Slow automatic scrolling for every list on the map that holds more rows than its panel shows.
   It waits at the top, drifts down slowly, waits at the bottom, glides back up, and starts again.
   Lists that fit are left alone. A mouse resting on a list pauses it; the wheel pauses it for a few seconds.
   Any list added later (ul or ol with its overflow clipped, or anything marked data-autoscroll) is picked up by itself. */
const SPEED = 14;          // pixels a second on a 1080-pixel-high screen, scaled to the real height
const HOLD_TOP = 4;        // seconds at the top (the newest rows) before moving
const HOLD_END = 3;        // seconds at the bottom
const BACK = 1.2;          // seconds to glide back to the top
const LOOK = 1000;         // how often to look for lists that overflow, in ms

export function startAutoScroll(root = document) {
  const state = new Map();
  let lists = [], last = performance.now();

  function clipped(el) {
    const o = getComputedStyle(el).overflowY;
    return o === 'hidden' || o === 'auto' || o === 'scroll';
  }
  function look() {
    lists = [...root.querySelectorAll('ul, ol, [data-autoscroll]')].filter(el => el.clientHeight > 0 && clipped(el) && el.scrollHeight - el.clientHeight > 2);
    for (const el of lists) {
      if (state.has(el)) continue;
      const s = { y: el.scrollTop, phase: 'top', t: 0, pause: 0, hover: false };
      state.set(el, s);
      el.addEventListener('mouseenter', () => { s.hover = true; });
      el.addEventListener('mouseleave', () => { s.hover = false; });
      el.addEventListener('wheel', () => { s.pause = 8; }, { passive: true });
    }
    for (const [el, s] of state) {                      // fits again (fewer rows, bigger window): back to the top
      if (lists.includes(el)) continue;
      if (el.scrollTop) el.scrollTop = 0;
      Object.assign(s, { y: 0, phase: 'top', t: 0 });
    }
  }

  function tick(now) {
    const dt = Math.min(0.1, (now - last) / 1000);
    last = now;
    const v = SPEED * innerHeight / 1080;
    for (const el of lists) {
      const s = state.get(el), max = el.scrollHeight - el.clientHeight;
      if (!s || s.hover) continue;
      if (s.pause > 0) { s.pause -= dt; s.y = el.scrollTop; continue; }
      if (Math.abs(el.scrollTop - s.y) > 1.5) s.y = el.scrollTop;    // moved by something else
      s.y = Math.min(s.y, max);
      s.t += dt;
      if (s.phase === 'top') {
        if (s.t >= HOLD_TOP) Object.assign(s, { phase: 'down', t: 0 });
      } else if (s.phase === 'down') {
        s.y = Math.min(max, s.y + v * dt);
        if (s.y >= max) Object.assign(s, { phase: 'end', t: 0 });
      } else if (s.phase === 'end') {
        if (s.t >= HOLD_END) Object.assign(s, { phase: 'back', t: 0, from: s.y });
      } else {
        const k = Math.min(1, s.t / BACK), e = k * k * (3 - 2 * k);
        s.y = s.from * (1 - e);
        if (k >= 1) Object.assign(s, { phase: 'top', t: 0, y: 0 });
      }
      el.scrollTop = s.y;
    }
    requestAnimationFrame(tick);
  }

  look();
  setInterval(look, LOOK);
  requestAnimationFrame(tick);
}
