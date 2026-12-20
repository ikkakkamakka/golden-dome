/* fly(): an attack from a launch site, drawn as a real missile instead of tracers. With `stopped` (the router or Cloudflare
   confirmed the block, see stoppedBy in app.js) the launcher beside the dome shoots it down; without, it reaches the dome like
   any other attack. All fast and at normal speed: missileTime in weapons.js. Pictures only: it counts nothing and raises no alert. */
import { missileTime } from '/static/weapons.js';
const smooth = x => { x = Math.max(0, Math.min(1, x)); return x * x * (3 - 2 * x); };
const RAISE = 1500, EASE = 1.3, BIG = 1.5, SMALL = 0.3;                  // ms to raise the missile; model size in flight and on its truck

export function createDuel(THREE, { R, launcher, models, addEffect, trailMesh, pushTrail, glowSprite, explode, emitSmoke }) {
  const V = () => new THREE.Vector3();
  function body(scale) {                                                 // drawn after the air, or daylight haze would cover it from close by
    const m = models.get('breach', scale) || models.get('missile', scale);
    if (m) m.traverse(o => { if (o.isMesh) { o.material = o.material.clone(); o.material.transparent = true; o.renderOrder = 1.6; } });
    return m;
  }
  function course(from, to, barrier, reach) {
    const ang = Math.max(1e-3, from.angleTo(to)), s = Math.sin(ang) || 1e-3, peak = 0.03 + 0.24 * ang / Math.PI, A = V();
    const path = (t, out) => out.copy(from).multiplyScalar(Math.sin((1 - t) * ang) / s).addScaledVector(to, Math.sin(t * ang) / s).normalize().multiplyScalar(R * (1.004 + peak * Math.sin(Math.PI * t)));
    let tHit = 1;
    for (let t = 0.05; t <= 1; t += 0.001) if (path(t, A).distanceTo(barrier.center) <= barrier.radius * reach) { tHit = t; break; }
    return { ang, path, tHit };
  }

  // ---- the live flight
  function fly({ from, to, color, barrier, reach, stage, stopped, now, onHit }) {
    const c = course(stage ? stage.dir : from, to, barrier, reach), wait = stage ? RAISE : 0, dur = missileTime(c.ang), flight = dur * Math.pow(c.tHit, 1 / EASE), lift = flight * 0.3;
    const g = new THREE.Group(), m = body(1), trail = trailMesh(color, 90, 0.55), fire = glowSprite(0xffd9a0, 1, 0), mark = glowSprite(color, 4.5, 0);
    const hit = c.path(c.tHit, V()), p = V(), q = V(), up = V(), seat = V(), turn = new THREE.Quaternion(), face = new THREE.Quaternion();
    if (m) { m.visible = false; g.add(m); }
    g.add(trail.pts, fire, mark);
    const at = (ms, out) => {                                            // straight up from its truck, then over onto the arc
      c.path(Math.min(c.tHit, Math.pow(Math.max(0, ms) / dur, EASE)), out);
      if (stage && ms < lift) { const s = ms / lift; out.lerp(q.copy(seat).addScaledVector(stage.up, 3.6 * s * s), 1 - smooth(s)); }
      return out;
    };
    let from0 = null, fired = false, gone = false, done = 0, puff = 0;
    if (stage) stage.load();
    if (stopped) launcher.watch(hit);
    addEffect(g, age => {
      if (done) { const k = 1 - (age - done) / 600; trail.pts.material.opacity = Math.max(0, k); return k > 0; }
      const ms = age - wait;
      if (ms < 0) {
        stage.raise(smooth((age - 100) / 1050));
        if (age > 1100 && age - puff > 90) { puff = age; stage.exhaust(0.5); }
        return true;
      }
      if (!gone) { gone = true; if (stage) { stage.seat(seat, turn); stage.leave(); } else explode(at(0, p).clone(), '#ffb060', 1.5, { ring: false, smokeAmt: 0.3 }); }
      if (stage && ms < 900 && age - puff > 60) { puff = age; stage.exhaust(1 - ms / 900); }
      at(ms, p); up.copy(p).normalize();
      const d = at(ms + 25, V()).sub(p), size = stage ? SMALL + (BIG - SMALL) * smooth(ms / (flight * 0.45)) : BIG;
      if (m) {
        m.visible = true; m.position.copy(p); m.scale.setScalar(size);
        if (d.lengthSq() > 1e-10) { m.up.copy(up); m.lookAt(q.copy(p).add(d)); if (stage && ms < lift / 2) { face.copy(m.quaternion); m.quaternion.copy(turn).slerp(face, smooth(ms / (lift / 2))); } }
      }
      d.normalize();
      fire.position.copy(p).addScaledVector(d, -1.6 * size); fire.scale.setScalar(1.5 * size * (0.9 + 0.1 * Math.sin(age / 21))); fire.material.opacity = 0.95;
      mark.position.copy(p); mark.material.opacity = 0.35 * smooth(ms / (flight * 0.3));
      trail.width = 0.4 * size;
      if (from0) for (let i = 1; i <= 2; i++) pushTrail(trail, q.copy(from0).lerp(fire.position, i / 2)); else pushTrail(trail, fire.position);
      (from0 = from0 || V()).copy(fire.position);
      if (p.length() < R * 1.04 && age - puff > 20) { puff = age; emitSmoke(fire.position, { life: 2.4, s0: 0.35 * size, s1: 1.6 * size, rise: 0.15, color: 0xc9c4ba, alpha: 0.35, jitter: 0.12 * size }); }
      if (stopped && !fired && flight - ms <= 420) { fired = true; if (launcher.ready) launcher.fire('#ffd27a', out => out.copy(hit), Math.max(300, flight - ms), now(), () => {}); }
      if (ms >= flight) { done = age; if (m) m.visible = false; fire.visible = mark.visible = false; if (stopped) launcher.watch(null); onHit(hit.clone()); }
      return true;
    });
    return { ...c, hit, total: wait + flight, dur: (wait + flight) / c.tHit };
  }
  return { fly };
}
