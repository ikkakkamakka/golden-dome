/* Golden Dome threat map: weapons.
   tracers  routine attacks: short bursts of glowing rounds that fizzle out on the dome. Every round and spark on
            screen is one instanced mesh (a single draw call), so a busy minute costs about the same as a quiet one.
   orbital  the defense satellite. It patrols above home, and fires its laser ONLY when the router has confirmed a
            block. If the block failed, the laser misfires and the attacker stays marked in red. */

const smooth = x => { const k = Math.min(1, Math.max(0, x)); return k * k * (3 - 2 * k); };

// ------------------------------------------------------------------ tracers
export function createTracers(THREE, { R, scene, barrierFor, onMuzzle, onHit }) {
  const MAX = 480;
  const quad = new THREE.PlaneGeometry(2, 1);
  const g = new THREE.InstancedBufferGeometry();
  g.index = quad.index; g.setAttribute('position', quad.attributes.position); g.setAttribute('uv', quad.attributes.uv);
  const attr = size => { const a = new THREE.InstancedBufferAttribute(new Float32Array(MAX * size), size); a.setUsage(THREE.DynamicDrawUsage); return a; };
  const head = attr(3), tail = attr(3), tint = attr(4);          // tint: rgb brightness already applied, w = half width
  g.setAttribute('aHead', head); g.setAttribute('aTail', tail); g.setAttribute('aTint', tint);
  g.instanceCount = 0;
  const mesh = new THREE.Mesh(g, new THREE.ShaderMaterial({
    transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, side: THREE.DoubleSide,
    vertexShader: `
      attribute vec3 aHead; attribute vec3 aTail; attribute vec4 aTint; varying vec2 vUv; varying vec3 vC;
      void main(){
        vUv = uv; vC = aTint.rgb;
        vec3 p = mix(aTail, aHead, uv.y), d = aHead - aTail;
        vec3 side = cross(d, cameraPosition - p); float l = length(side);
        side = l > 1e-5 ? side / l : vec3(0.0);
        gl_Position = projectionMatrix * viewMatrix * vec4(p + side * position.x * aTint.w, 1.0);
      }`,
    fragmentShader: `
      varying vec2 vUv; varying vec3 vC;
      void main(){
        float x = abs(vUv.x * 2.0 - 1.0), y = vUv.y;
        float core = exp(-x * x * 14.0), halo = exp(-x * x * 3.0) * (1.0 - x);
        float along = pow(y, 1.6) * smoothstep(1.0, 0.93, y);    // bright nose, fading tail
        gl_FragColor = vec4((vC * halo * 0.9 + mix(vC, vec3(1.0, 0.97, 0.88), 0.75) * core * 1.5) * along, 1.0);
        #include <colorspace_fragment>
      }` }));
  mesh.frustumCulled = false; mesh.renderOrder = 3;
  scene.add(mesh);

  const live = [], col = new THREE.Color();
  const A = new THREE.Vector3(), B = new THREE.Vector3();
  const LEN = 12;                                                // length of a streak, in globe units (R = 100)

  function arc(a, b, peak) {
    const ang = Math.max(1e-4, a.angleTo(b)), s = Math.sin(ang) || 1e-4;
    return (t, out) => out.copy(a).multiplyScalar(Math.sin((1 - t) * ang) / s).addScaledVector(b, Math.sin(t * ang) / s)
      .normalize().multiplyScalar(R * (1.004 + peak * Math.sin(Math.PI * t)));
  }
  // one burst. from/to are unit vectors; count = attacks this burst stands for
  function fire({ from, to, color, count = 1, inbound = true, edge = false }, now) {
    const rounds = Math.min(16, 3 + Math.round(2.4 * Math.log2(Math.max(1, count))));
    const ang = from.angleTo(to), barrier = inbound ? barrierFor(edge) : null;
    const peak = 0.025 + 0.2 * (ang / Math.PI), dur = 300 + 650 * ang;
    const spread = (barrier ? barrier.radius / R : 0.03) * 0.5;
    let first = null;
    for (let i = 0; i < rounds && live.length < MAX - 40; i++) {
      const wob = new THREE.Vector3().randomDirection().multiplyScalar(spread);
      const path = arc(from, to.clone().add(wob).normalize(), peak * (0.94 + Math.random() * 0.12));
      let tHit = 1;
      if (barrier) for (let t = 0.2; t <= 1; t += 0.004) if (path(t, A).distanceTo(barrier.center) <= barrier.radius * 1.02) { tHit = t; break; }
      const round = { t0: now + i * 50, path, tHit, dur, lenT: LEN / Math.max(4, R * ang), color, inbound, edge,
        first: i === 0, hit: false, width: count > 5 ? 1.5 : 1.15 };
      if (!first) first = round;
      live.push(round);
    }
    if (first) onMuzzle({ at: first.path(0.002, A).clone(), color, count });
    return first && { path: first.path, tHit: first.tHit, dur };
  }
  // straight gunfire from a jet to the dome
  function strafe({ from, to, color, first }, now) {
    if (live.length > MAX - 10) return;
    const a = from.clone(), b = to.clone(), d = Math.max(1, a.distanceTo(b));
    live.push({ t0: now, path: (t, out) => out.lerpVectors(a, b, t), tHit: 1, dur: d * 13, lenT: 3.4 / d, color, inbound: true, edge: false, first, hit: false, width: 0.42 });
  }
  function sparks(p, color, n, now, size = 1) {                  // ricochets thrown off the surface
    const up = p.clone().normalize();
    for (let i = 0; i < n && live.length < MAX; i++) {
      const v = new THREE.Vector3().randomDirection().addScaledVector(up, 0.9).normalize().multiplyScalar((7 + Math.random() * 12) * size);
      live.push({ spark: true, t0: now, p: p.clone(), v, up, life: 260 + Math.random() * 320, color, width: 0.38 * size });
    }
  }
  function update(now) {
    let n = 0;
    for (let i = live.length - 1; i >= 0; i--) {
      const r = live[i], age = now - r.t0;
      if (age < 0) continue;
      let k = 1;
      if (r.spark) {
        const s = age / 1000;
        k = 1 - age / r.life;
        if (k <= 0) { live.splice(i, 1); continue; }
        A.copy(r.p).addScaledVector(r.v, s).addScaledVector(r.up, -14 * s * s);
        const s0 = Math.max(0, s - 0.06);
        B.copy(r.p).addScaledVector(r.v, s0).addScaledVector(r.up, -14 * s0 * s0);
      } else {
        const t = age / r.dur, th = Math.min(t, r.tHit), tt = Math.max(0, t - r.lenT);
        if (t >= r.tHit && !r.hit) {
          r.hit = true;
          const p = r.path(r.tHit, A).clone();
          onHit({ at: p, color: r.color, first: r.first, inbound: r.inbound, edge: r.edge });
          sparks(p, r.color, 3, now);
        }
        if (tt >= r.tHit) { live.splice(i, 1); continue; }
        r.path(th, A); r.path(tt, B);
      }
      if (n >= MAX) continue;
      col.set(r.color).multiplyScalar(r.spark ? 1.8 * k : 2.4);
      head.setXYZ(n, A.x, A.y, A.z); tail.setXYZ(n, B.x, B.y, B.z);
      tint.setXYZW(n, col.r, col.g, col.b, r.width);
      n++;
    }
    g.instanceCount = n;
    mesh.visible = n > 0;
    if (n) for (const a of [head, tail, tint]) { a.clearUpdateRanges(); a.addUpdateRange(0, n * a.itemSize); a.needsUpdate = true; }
  }
  return { fire, strafe, sparks, update, get count() { return live.length; } };
}

// ------------------------------------------------------------------ the orbital laser
// Speeds on the map, fastest first: the laser (light: there at once), missiles, then the breach. Flight times in ms for an angle over the globe:
// a moment to get going, then a steady speed, so a missile beats a breach at any distance.
export const missileTime = ang => 250 + 620 * ang;
export const breachTime = ang => 350 + 800 * ang;
const T = { slew: 650, slewMax: 1500, charge: 450, fire: 1500, misfire: 1300, hold: 2000 };
const ALT = { patrol: 0.3, station: 0.42 };

export function createOrbital(THREE, ctx) {
  const { R, scene, glowSprite, explode, emitSmoke, groundRing, home, dirOf, markBlocked, markFailed, stillBlocked, busy,
    onStart, onEnd, gold, safe, red } = ctx;

  // --- the satellite: gold-foil body, two solar wings, a focusing dish that points at the target (+Z)
  const sat = new THREE.Group(), shape = new THREE.Group();      // shape: the simple version, shown until (or unless) the real model loads
  sat.add(shape);
  let barrel = 3.0;                                              // how far in front of the centre the laser leaves
  const basic = (color, extra) => new THREE.MeshBasicMaterial({ color, ...extra });
  const panelTex = (() => {
    const c = document.createElement('canvas'); c.width = 256; c.height = 96;
    const x = c.getContext('2d');
    const grd = x.createLinearGradient(0, 0, 256, 96); grd.addColorStop(0, '#16306b'); grd.addColorStop(0.5, '#3f6fc0'); grd.addColorStop(1, '#14295a');
    x.fillStyle = grd; x.fillRect(0, 0, 256, 96);
    x.strokeStyle = 'rgba(190,210,245,.55)'; x.lineWidth = 2;
    for (let i = 0; i <= 8; i++) { x.beginPath(); x.moveTo(i * 32, 0); x.lineTo(i * 32, 96); x.stroke(); }
    for (let i = 0; i <= 3; i++) { x.beginPath(); x.moveTo(0, i * 32); x.lineTo(256, i * 32); x.stroke(); }
    const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; return t;
  })();
  const add = (geo, mat, x = 0, y = 0, z = 0) => { const m = new THREE.Mesh(geo, mat); m.position.set(x, y, z); shape.add(m); return m; };
  const foil = [0xb08b3c, 0x7f6228, 0xd8b45c, 0x5e4a20, 0xc49c46, 0x8e7032].map(c => basic(c));      // a shade per face stands in for lighting
  add(new THREE.BoxGeometry(1.5, 1.5, 2.6), foil);
  for (const s of [-1, 1]) {
    add(new THREE.PlaneGeometry(4.6, 1.7), basic(0xffffff, { map: panelTex, side: THREE.DoubleSide }), s * 3.5, 0, -0.2);
    add(new THREE.BoxGeometry(0.6, 0.14, 0.14), basic(0x9aa0aa), s * 1.0, 0, -0.2);
  }
  add(new THREE.CylinderGeometry(0.32, 0.5, 1.3, 16).rotateX(Math.PI / 2), basic(0x565c68), 0, 0, 1.9);
  add(new THREE.ConeGeometry(1.15, 0.7, 28, 1, true).rotateX(-Math.PI / 2), basic(0xc9ced8, { side: THREE.DoubleSide }), 0, 0, 2.6);
  const lens = glowSprite(gold, 1.4, 0.8); lens.position.z = 3.0; sat.add(lens);
  const beacon = glowSprite(red, 0.9, 1); beacon.position.set(0, 1.1, -1.2); sat.add(beacon);
  sat.scale.setScalar(1.8);
  if (ctx.loadModel) ctx.loadModel('/static/models/icesat.gltf').then(model => {        // NASA's ICESat (see models/CREDITS.md)
    model.traverse(o => { if (o.isMesh) { o.material.metalness = /gogo|genericgo|metal/.test(o.material.name) ? 0.35 : 0.1; o.material.roughness = 0.55; o.material.side = THREE.DoubleSide; } });
    sat.add(model); shape.visible = false;
    barrel = 2.1; lens.position.z = barrel; beacon.position.set(1.8, 0.9, -1.9);
  }).catch(err => console.warn('satellite model not loaded, keeping the simple one:', err));
  scene.add(sat);

  // --- beam: a ribbon that always faces the camera, with a white-hot core and energy running down it
  const beam = new THREE.Mesh(new THREE.PlaneGeometry(2, 1), new THREE.ShaderMaterial({
    uniforms: { uA: { value: new THREE.Vector3() }, uB: { value: new THREE.Vector3() }, uW: { value: 1 }, uK: { value: 0 },
      uT: { value: 0 }, uColor: { value: new THREE.Color(gold) } },
    transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, side: THREE.DoubleSide,
    vertexShader: `
      uniform vec3 uA, uB; uniform float uW; varying vec2 vUv;
      void main(){ vUv = uv; vec3 p = mix(uA, uB, uv.y);
        vec3 side = normalize(cross(uB - uA, cameraPosition - p));
        gl_Position = projectionMatrix * viewMatrix * vec4(p + side * position.x * uW, 1.0); }`,
    fragmentShader: `
      uniform vec3 uColor; uniform float uK, uT; varying vec2 vUv;
      void main(){
        float x = abs(vUv.x * 2.0 - 1.0);
        float run = 0.8 + 0.2 * sin(vUv.y * 46.0 - uT * 60.0) + 0.12 * sin(vUv.y * 17.0 - uT * 31.0);
        float core = exp(-x * x * 110.0), mid = exp(-x * x * 22.0), halo = exp(-x * 4.0) * (1.0 - x);
        gl_FragColor = vec4((vec3(1.0, 0.98, 0.92) * core * 2.4 + uColor * mid * 1.3 * run + uColor * halo * 0.6 * run) * uK, 1.0);
        #include <colorspace_fragment>
      }` }));
  beam.frustumCulled = false; beam.renderOrder = 4; beam.visible = false;
  scene.add(beam);
  const hot = glowSprite(0xfff0cc, 1, 0); hot.visible = false; scene.add(hot);          // glare where the beam lands

  // --- charging: motes of light spiral into the lens
  const MOTES = 48, mp = new Float32Array(MOTES * 3), seeds = Array.from({ length: MOTES }, () => [Math.random(), Math.random() * 6.283, 0.5 + Math.random()]);
  const mg = new THREE.BufferGeometry(); mg.setAttribute('position', new THREE.BufferAttribute(mp, 3));
  const motes = new THREE.Points(mg, new THREE.PointsMaterial({ map: lens.material.map, color: gold, size: 1.5, transparent: true, opacity: 0,
    blending: THREE.AdditiveBlending, depthWrite: false }));
  motes.frustumCulled = false; sat.add(motes);

  const strikes = [];
  let phase = 'patrol', t0 = 0, job = null, lockOn = null, lastSmoke = 0;
  const dir = dirOf(home().lat, home().lon), aim = new THREE.Vector3();
  let alt = ALT.patrol;
  const want = new THREE.Vector3(), tmp = new THREE.Vector3(), tmp2 = new THREE.Vector3(), muzzle = new THREE.Vector3();
  const ghost = new THREE.Object3D();

  const NORTH = new THREE.Vector3(0, 1, 0);
  function offsetFrom(d, deg, bearing, out) {                    // a point `deg` degrees away from d
    const east = tmp.crossVectors(NORTH, d); if (east.lengthSq() < 1e-6) east.set(1, 0, 0); east.normalize();
    const north = tmp2.crossVectors(d, east), r = deg * Math.PI / 180;
    return out.copy(d).multiplyScalar(Math.cos(r)).addScaledVector(east, Math.sin(r) * Math.sin(bearing)).addScaledVector(north, Math.sin(r) * Math.cos(bearing)).normalize();
  }
  function setPhase(p, now) { phase = p; t0 = now; }
  // fly along the great circle toward `want`, easing in, never faster than maxRate radians a second
  function fly(dt, maxRate, wantAlt, ease = 2.4) {
    const ang = dir.angleTo(want);
    if (ang > 1e-4) {
      const step = Math.min(ang, maxRate * dt, ang * (1 - Math.exp(-dt * ease)));
      tmp.crossVectors(dir, want); if (tmp.lengthSq() < 1e-8) tmp.set(0, 1, 0).cross(dir);
      dir.applyAxisAngle(tmp.normalize(), step).normalize();
    }
    alt += (wantAlt - alt) * (1 - Math.exp(-dt * 1.8));
    sat.position.copy(dir).multiplyScalar(R * (1 + alt));
  }
  function face(point, dt, rate) {
    ghost.position.copy(sat.position); ghost.up.copy(dir).applyAxisAngle(tmp.set(1, 0, 0), 0.6);
    ghost.lookAt(point);
    sat.quaternion.slerp(ghost.quaternion, 1 - Math.exp(-dt * rate));
  }
  function drawBeam(k, width, color, now) {
    beam.visible = k > 0.002;
    if (!beam.visible) return;
    const u = beam.material.uniforms;
    u.uA.value.copy(muzzle); u.uB.value.copy(aim); u.uW.value = width; u.uK.value = k; u.uT.value = (now / 1000) % 1000;
    u.uColor.value.set(color);
  }
  function strike(b, { fail = false } = {}) { if (b.lat != null) strikes.push({ b, fail }); }
  function lock(b) { if (b.lat != null) lockOn = b; }

  function update(dt, now) {
    const h = home(), homeDir = dirOf(h.lat, h.lon), age = now - t0;
    beacon.material.opacity = (now % 1400) < 130 ? 1 : 0.08;
    lens.material.color.set(phase === 'misfire' ? red : gold);
    motes.material.opacity = 0; hot.visible = false;
    let lensSize = 1.3 + 0.2 * Math.sin(now / 700);

    if (lockOn && !stillBlocked(lockOn)) lockOn = null;
    if ((phase === 'patrol' || phase === 'lock') && strikes.length && !busy()) {
      job = strikes.shift();
      if (job.fail || stillBlocked(job.b)) { setPhase('slew', now); onStart(job.b, job.fail); } else job = null;
    }

    if (job) {
      const d = dirOf(job.b.lat, job.b.lon);
      aim.copy(d).multiplyScalar(R * 1.004);
      offsetFrom(d, 21, 0.95, want);                             // stand off to one side so the beam is seen at a slant
      fly(dt, 5, ALT.station, 6);
      face(aim, dt, 12);
    } else if (lockOn) {
      const d = dirOf(lockOn.lat, lockOn.lon);
      aim.copy(d).multiplyScalar(R * 1.004);
      offsetFrom(d, 21, 0.95, want); fly(dt, 1.2, ALT.station); face(aim, dt, 3);
    } else {
      offsetFrom(homeDir, 25, now / 11000, want); fly(dt, 0.6, ALT.patrol); face(tmp.copy(homeDir).multiplyScalar(R), dt, 1.5);
    }
    sat.updateMatrixWorld(true);
    muzzle.set(0, 0, barrel).applyMatrix4(sat.matrixWorld);

    const a = now - t0;
    if (phase === 'slew') {
      drawBeam(a > 350 && dir.angleTo(want) < 0.5 ? 0.1 + 0.08 * Math.sin(now / 40) : 0, 0.9, job.fail ? red : gold, now);          // aiming line
      if (a >= T.slew && dir.angleTo(want) < 0.12 || a >= T.slewMax) { setPhase('charge', now); if (!job.fail) markBlocked(job.b); }
    } else if (phase === 'charge') {
      const k = Math.min(1, a / T.charge);
      lensSize = 1.4 + 6 * k * k + Math.sin(now / 23) * 0.5 * k;
      motes.material.opacity = Math.min(1, k * 3);
      motes.material.color.set(job.fail && k > 0.7 ? red : gold);
      for (let i = 0; i < MOTES; i++) {
        const [s, th, sp] = seeds[i], r = 1 - ((s + a / 900 * sp) % 1), w = th + (1 - r) * 5;
        mp[i * 3] = Math.cos(w) * r * 7; mp[i * 3 + 1] = Math.sin(w) * r * 7; mp[i * 3 + 2] = barrel + r * 3;
      }
      mg.attributes.position.needsUpdate = true;
      drawBeam(0.12 + 0.2 * k + 0.08 * Math.sin(now / (40 - 25 * k)), 0.9, job.fail ? red : gold, now);
      if (k >= 1) {
        if (job.fail) { setPhase('misfire', now); }
        else {
          setPhase('fire', now);
          explode(aim.clone(), gold, 4.2, { smokeAmt: 1.6 });
          groundRing(job.b, gold);
          lockOn = job.b;
        }
      }
    } else if (phase === 'fire') {
      const on = smooth(a / 25), off = 1 - smooth((a - T.fire + 420) / 420), k = on * off;
      drawBeam(k * (0.92 + 0.08 * Math.sin(now / 13)), 4.4 * (0.35 + 0.65 * off) * (1 + 0.7 * Math.exp(-a / 120)), gold, now);
      lensSize = 7 * k + 1.4;
      hot.visible = true; hot.position.copy(aim).multiplyScalar(1.006);
      hot.scale.setScalar(13 * k * (0.9 + 0.1 * Math.sin(now / 17)) + 0.01); hot.material.opacity = 0.9 * k;
      if (now - lastSmoke > 70 && k > 0.3) {
        lastSmoke = now;
        emitSmoke(aim, { life: 3.5, s0: 1.2, s1: 6, rise: 1.4, color: 0x6b5a4c, alpha: 0.4, jitter: 1.5 });
      }
      if (a >= T.fire) setPhase('hold', now);
    } else if (phase === 'misfire') {
      const alive = a < 900 && (Math.sin(now / 19) + Math.sin(now / 7.3)) > 0.2;                        // sputters, then dies
      drawBeam(alive ? 0.45 * (1 - a / 900) : 0, 1.6, red, now);
      lensSize = alive ? 5 : 1.2;
      if (!job.popped && a > 820) { job.popped = true; explode(muzzle.clone(), red, 1.3, { ring: false, smokeAmt: 0.5 }); markFailed(job.b); }
      if (a >= T.misfire) setPhase('hold', now);
    } else if (phase === 'hold') {
      drawBeam(0, 1, gold, now);
      if (!job.fail) drawBeam(0.16 + 0.05 * Math.sin(now / 300), 0.9, safe, now);
      if (a >= T.hold) { const b = job.b, f = job.fail; job = null; setPhase(lockOn ? 'lock' : 'patrol', now); onEnd(b, f); }
    } else if (lockOn) {                                         // locked on for as long as the block lasts
      phase = 'lock';
      drawBeam(dir.angleTo(want) < 0.05 ? 0.14 + 0.05 * Math.sin(now / 300) : 0, 0.9, safe, now);
    } else { phase = 'patrol'; drawBeam(0, 1, gold, now); }
    lens.scale.setScalar(lensSize);
  }
  return { strike, lock, update, get position() { return sat.position; }, get phase() { return phase; }, get active() { return !!job; }, get pending() { return strikes.length; } };
}

// ------------------------------------------------------------------ countdown ring round a blocked attacker
// A 60-tick dial that empties over the hour, with the minutes left written beside it.
export function createCountdown(THREE, { color, radius = 5.2 }) {
  const mat = new THREE.ShaderMaterial({
    uniforms: { uFrac: { value: 1 }, uK: { value: 0 }, uColor: { value: new THREE.Color(color) } },
    transparent: true, depthWrite: false, side: THREE.DoubleSide,
    vertexShader: 'varying vec2 vP; void main(){ vP = position.xy; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }',
    fragmentShader: `
      uniform float uFrac, uK; uniform vec3 uColor; varying vec2 vP;
      void main(){
        float a = fract(atan(vP.x, vP.y) / 6.2831853 + 1.0);
        float tick = smoothstep(0.08, 0.16, abs(fract(a * 60.0) - 0.5) < 0.36 ? 1.0 : 0.0);
        float on = a < uFrac ? 1.0 : 0.16;
        gl_FragColor = vec4(uColor * 1.2, tick * on * uK);
        #include <colorspace_fragment>
      }` });
  return { mesh: new THREE.Mesh(new THREE.RingGeometry(radius * 0.88, radius, 120), mat), mat };
}

// ------------------------------------------------------------------ warm panels
// Each hexagon of a bubble remembers when and how hard it was hit; the shader cools it from there. The texture is only
// touched on a hit (one texel per panel), so panels that are merely glowing cost nothing to keep.
export const HEAT_GLSL = `
  vec4 panelHeat(sampler2D map, vec2 p, float now){
    const vec2 s = vec2(1.0, 1.7320508);
    vec2 a = mod(p, s) - s * 0.5, b = mod(p - s * 0.5, s) - s * 0.5;
    vec2 c = p - (dot(a, a) < dot(b, b) ? a : b);
    vec4 h = texelFetch(map, ivec2(int(floor(c.x * 2.0 + 0.5)) + 32, int(floor(c.y / 0.8660254 + 0.5)) + 16), 0);
    return vec4(h.rgb, exp(-max(0.0, now - h.a) / 11.0));
  }`;
export function createHeat(THREE, hex) {
  const W = 64, H = 32, data = new Float32Array(W * H * 4), SY = Math.sqrt(3), col = new THREE.Color();
  const tex = new THREE.DataTexture(data, W, H, THREE.RGBAFormat, THREE.FloatType);
  tex.magFilter = tex.minFilter = THREE.NearestFilter; tex.needsUpdate = true;
  const mod = (x, n) => x - n * Math.floor(x / n);
  const warm = (ix, iy, amount, now) => {
    const x = ix + 32, y = iy + 16;
    if (x < 0 || x >= W || y < 0 || y >= H) return;
    const i = (y * W + x) * 4, keep = Math.exp(-Math.max(0, now - data[i + 3]) / 11);
    for (const [j, v] of [[0, col.r], [1, col.g], [2, col.b]]) data[i + j] = Math.min(1.6, data[i + j] * keep + v * amount);
    data[i + 3] = now;
  };
  tex.userData.hit = (dir, color, amount, now, spread = 1) => {       // dir: unit vector in the bubble's own space
    const k = hex / (1 + Math.max(dir.y, 0)), px = dir.x * k, py = dir.z * k;
    const ax = mod(px, 1) - 0.5, ay = mod(py, SY) - SY / 2, bx = mod(px - 0.5, 1) - 0.5, by = mod(py - SY / 2, SY) - SY / 2;
    const near = ax * ax + ay * ay < bx * bx + by * by;
    const ix = Math.round((px - (near ? ax : bx)) * 2), iy = Math.round((py - (near ? ay : by)) / (SY / 2));
    col.set(color);
    for (let dy = -spread; dy <= spread; dy++) for (let dx = -2 * spread; dx <= 2 * spread; dx++) {
      if ((dx + dy) & 1) continue;                                    // not a panel centre
      const ring = Math.max(Math.abs(dy), (Math.abs(dx) + Math.abs(dy)) / 2);
      if (ring <= spread) warm(ix + dx, iy + dy, amount * Math.pow(0.3, ring / Math.max(1, spread * 0.6)), now);
    }
    tex.needsUpdate = true;
  };
  return tex;
}

// ------------------------------------------------------------------ detailed models
// Loads each model once and hands out cheap copies that share its shape and textures. get() returns null until it is
// ready (or if it fails to load), and the caller draws its simple shape instead.
export function createModels(THREE, { loadModel, prepare, files }) {
  const ready = {};
  for (const [name, url] of Object.entries(files)) loadModel(url).then(async model => {
    model.traverse(o => {
      if (!o.isMesh) return;
      o.geometry.dispose = o.material.dispose = () => {};           // shared: cleaning up one copy must not free the others
    });
    if (name === 'truck') model.traverse(o => {                     // dark green paint disappears at night: let it glow a little
      if (o.isMesh) { o.material.emissive.set(0xffffff); o.material.emissiveMap = o.material.map; o.material.emissiveIntensity = 0.14; }
    });
    await prepare(model);                                           // build shaders and upload textures now, not mid-attack
    ready[name] = model;
  }).catch(err => console.warn(name + ' model not loaded, keeping the simple one:', err));
  return { get: (name, scale = 1) => { if (!ready[name]) return null; const m = ready[name].clone(); m.scale.multiplyScalar(scale); m.userData.gdModel = name; return m; } };
}

// ------------------------------------------------------------------ the launcher that fires back
// A NASAMS truck parked beside the dome. Its tubes follow the nearest jet. When the failed logins stop, it fires two
// missiles: the jet's flares draw off the first, the second brings it down.
export function createLauncher(THREE, { R, scene, home, dirOf, models, trailMesh, pushTrail, glowSprite, explode, emitSmoke }) {
  const base = new THREE.Group(); base.visible = false; scene.add(base);
  const SIZE = 1.15, PITCH = 0.545, TUBES = [-0.4, 0, 0.4];           // the tubes are fixed at about 31 degrees
  let turret = null, placed = '', yaw = 0, tube = 0, held = null;
  const up = new THREE.Vector3(), east = new THREE.Vector3(), north = new THREE.Vector3(), a = new THREE.Vector3(), b = new THREE.Vector3();
  const shots = [];
  function build() {
    const m = models.get('launcher', SIZE);
    if (!m) return false;
    m.traverse(o => {                                                 // dark green paint disappears at night: let it glow a little
      if (!o.isMesh || o.material.userData.lit) return;
      o.material.userData.lit = true;
      o.material.emissive.set(0xffffff); o.material.emissiveMap = o.material.map; o.material.emissiveIntensity = 0.3; o.material.transparent = false; o.material.opacity = 1; o.material.depthWrite = true; o.material.color.multiplyScalar(1.25); o.material.needsUpdate = true;
    });
    turret = m.getObjectByName('turret');
    if (!turret) return false;
    base.add(m); base.visible = true;
    return true;
  }
  function place() {
    const h = home(), key = h.lat + ',' + h.lon;
    if (key === placed) return;
    placed = key;
    const n = dirOf(h.lat, h.lon);
    east.set(0, 1, 0).cross(n).normalize(); north.crossVectors(n, east);
    up.copy(n).multiplyScalar(R).addScaledVector(east, -5.2).addScaledVector(north, -5.6).normalize();     // south-west of the dome
    base.position.copy(up).multiplyScalar(R * 1.002);
    const z = a.copy(east).multiplyScalar(-0.9).addScaledVector(north, -0.45); z.addScaledVector(up, -z.dot(up)).normalize();
    base.quaternion.setFromRotationMatrix(new THREE.Matrix4().makeBasis(b.crossVectors(up, z), up, z));
  }
  const yawTo = p => { base.worldToLocal(a.copy(p)); a.sub(b.copy(turret.position).multiplyScalar(SIZE)); return Math.atan2(a.x, a.z); };
  const wrap = x => Math.atan2(Math.sin(x), Math.cos(x));
  // target(out) writes where the missile should end; onHit runs when it gets there
  function fire(color, target, ms, now, onHit) {
    const t = TUBES[tube++ % 3] * 0.5;
    base.updateMatrixWorld(true);
    const from = turret.localToWorld(new THREE.Vector3(t, 2.2, 1.15));
    const dir = turret.localToWorld(new THREE.Vector3(t, 2.2 + Math.sin(PITCH), 1.15 + Math.cos(PITCH))).sub(from).normalize();
    const g = new THREE.Group(), body = models.get('missile', 0.8), trail = trailMesh(color, 40, 0.34, '#ffffff'), fire1 = glowSprite(0xffd9a0, 1.6, 1);
    trail.gain = 1.1;
    g.add(trail.pts, fire1); if (body) g.add(body);
    scene.add(g);
    explode(from.clone(), '#ffd9a0', 0.5, { ring: false, smokeAmt: 0, fire: false });
    b.copy(dir).multiplyScalar(-2.6).add(from);
    for (let i = 0; i < 7; i++) emitSmoke(b, { life: 2.2, s0: 0.6, s1: 2.6, rise: 0.5, color: 0xb9b4aa, alpha: 0.4, jitter: 0.9 });
    shots.push({ g, body, trail, fire1, from, mid: from.clone().addScaledVector(dir, 6), target, ms, t0: now, onHit, pos: from.clone(), end: new THREE.Vector3(), last: now, done: 0 });
  }
  const p = new THREE.Vector3();
  function update(dt, now, nearest) {
    if (!turret && !build()) return;
    place();
    if (held) nearest = held;
    const want = nearest ? yawTo(nearest) : yaw + 0.12 * dt;          // no target: sweep slowly
    yaw = wrap(yaw + Math.max(-2.6 * dt, Math.min(2.6 * dt, wrap(want - yaw))));
    turret.rotation.y = yaw;
    for (const s of [...shots]) {
      if (s.done) {
        const k = 1 - (now - s.done) / 600;
        s.trail.pts.material.opacity = Math.max(0, k);
        if (k <= 0) { scene.remove(s.g); s.g.traverse(o => { if (o.geometry && !o.isSprite) o.geometry.dispose(); if (o.material) o.material.dispose(); }); shots.splice(shots.indexOf(s), 1); }
        continue;
      }
      const u = Math.min(1, (now - s.t0) / s.ms), k = Math.pow(u, 1.5), q = 1 - k;
      s.target(s.end);
      p.copy(s.from).multiplyScalar(q * q).addScaledVector(s.mid, 2 * q * k).addScaledVector(s.end, k * k);
      a.subVectors(p, s.pos);
      if (a.lengthSq() > 1e-8) {
        a.normalize();
        if (s.body) { s.body.position.copy(p); s.body.up.copy(up); s.body.lookAt(b.copy(p).add(a)); }
        s.fire1.position.copy(p).addScaledVector(a, -1.3);
        pushTrail(s.trail, s.fire1.position);
      }
      s.pos.copy(p);
      if (now - s.last > 20) { s.last = now; emitSmoke(s.fire1.position, { life: 1.5, s0: 0.3, s1: 1.2, rise: 0.15, color: 0xa9a49b, alpha: 0.3, jitter: 0.1 }); }
      if (u >= 1) { s.done = now; s.fire1.visible = false; if (s.body) s.body.visible = false; s.onHit(p.clone()); }
    }
  }
  const aimed = q => Math.abs(wrap(yawTo(q) - yaw)) < 0.5;
  // keep the tubes on one point (null: let go)
  function watch(point) { held = point; }
  return { fire, update, aimed, watch, get position() { return turret ? base.position : null; }, get ready() { return !!turret; }, get busy() { return shots.length > 0; } };
}

// ------------------------------------------------------------------ jets
// Repeated failed logins from one place scramble a jet: it spirals in from the attacker's direction, circles the dome
// firing one burst per attempt. When the attempts stop the launcher shoots it down (without a launcher it peels away).
export function createJets(THREE, { R, scene, home, dirOf, dome, tracers, trailMesh, pushTrail, textSprite, glowSprite, models, launcher, explode, emitSmoke }) {
  const MAX_JETS = 3, SPEED = 23, ORBIT = 12.5, START = 62;
  const jets = [];
  const tri = pts => { const g = new THREE.BufferGeometry(); g.setAttribute('position', new THREE.BufferAttribute(new Float32Array(pts.flat()), 3)); return g; };
  function model(color) {                                             // nose along +Z
    const m = new THREE.Group(), mat = (c, o) => new THREE.MeshBasicMaterial({ color: c, side: THREE.DoubleSide, ...o });
    const real = models && models.get('jet', 0.8);
    if (real) {                                                       // Su-30MK2 (see models/CREDITS.md)
      m.add(real);
      const [burner, twin] = [-1, 1].map(s => { const b = glowSprite(0xffb060, 1.4, 0.9); b.position.set(0.34 * s, 0, -2.75); m.add(b); return b; });
      const flash = glowSprite(0xfff0c0, 1.8, 0); flash.position.z = 3.2; m.add(flash);
      m.add(glowSprite(color, 7, 0.16));                              // a faint glow in the threat's colour
      m.scale.setScalar(0.85);
      return { m, burner, twin, flash };
    }
    const top = mat(0xa9b0bd), dark = mat(0x5f6674), lit = mat(0xd3d8e2), trim = mat(color);
    const add = (g, mt, x = 0, y = 0, z = 0) => { const o = new THREE.Mesh(g, mt); o.position.set(x, y, z); m.add(o); return o; };
    add(new THREE.ConeGeometry(0.34, 2.2, 10).rotateX(Math.PI / 2), lit, 0, 0, 1.7);
    add(new THREE.CylinderGeometry(0.34, 0.42, 2.6, 10).rotateX(Math.PI / 2), top, 0, 0, -0.7);
    add(new THREE.SphereGeometry(0.26, 10, 8).scale(0.8, 0.8, 2), mat(0x1c2a44), 0, 0.26, 0.8);
    for (const s of [-1, 1]) {
      add(tri([[0.25 * s, 0, 0.9], [2.5 * s, 0, -1.3], [0.25 * s, 0, -1.3]]), s > 0 ? top : dark);       // swept wing
      add(tri([[2.0 * s, 0.02, -0.82], [2.5 * s, 0.02, -1.3], [2.0 * s, 0.02, -1.3]]), trim);            // wingtip in the threat's colour
      add(tri([[0.25 * s, 0, -1.5], [1.2 * s, 0, -2.3], [0.25 * s, 0, -2.2]]), dark);
      add(tri([[0.3 * s, 0.2, -1.1], [0.65 * s, 1.15, -2.2], [0.3 * s, 0.2, -2.1]]), trim);
    }
    const burner = glowSprite(0xffb060, 2, 0.9); burner.position.z = -2.3; m.add(burner);
    const flash = glowSprite(0xfff0c0, 1.8, 0); flash.position.z = 3; m.add(flash);
    const halo = glowSprite(color, 7, 0.22); m.add(halo);
    m.scale.setScalar(0.85);
    return { m, burner, flash };
  }
  function place(j, r, th, h, out) {
    const a = r / R;
    return out.copy(j.n).multiplyScalar(Math.cos(a)).addScaledVector(j.e, Math.sin(a) * Math.cos(th)).addScaledVector(j.f, Math.sin(a) * Math.sin(th)).multiplyScalar(R + h);
  }
  function setTag(j, text) {
    if (j.tagText === text) return;
    if (j.tag) { scene.remove(j.tag); j.tag.material.map.dispose(); j.tag.material.dispose(); }
    j.tagText = text; j.tag = text ? textSprite(text, j.color, 256) : null;
    if (j.tag) { j.tag.scale.set(4.6, 1.72, 1); scene.add(j.tag); }
  }
  // returns false when the sky is full (the attack is then drawn as tracers instead)
  function engage(key, e, color, attempts) {
    let j = jets.find(x => x.key === key && (x.phase === 'in' || x.phase === 'orbit'));
    if (j) { j.bursts = Math.min(12, j.bursts + attempts); j.total += attempts; return true; }
    if (jets.length >= MAX_JETS || !dome()) return false;
    const h = home(), n = dirOf(h.lat, h.lon), from = dirOf(e.lat, e.lon);
    const eDir = from.clone().addScaledVector(n, -from.dot(n));
    if (eDir.lengthSq() < 1e-6) eDir.set(0, 1, 0).addScaledVector(n, -n.y);
    eDir.normalize();
    const body = model(color), trail = trailMesh(color, 44, 0.3, '#ffe2b8');
    j = { key, color, n, e: eDir, f: new THREE.Vector3().crossVectors(n, eDir), r: START, th: 0, phase: 'in', bursts: Math.min(12, attempts), total: attempts,
      rounds: 0, nextShot: 0, nextBurst: 0, level: jets.length * 2.2, flares: [], spin: jets.length % 2 ? -1 : 1, ...body, trail, pos: new THREE.Vector3(), vel: new THREE.Vector3(0, 0, 1), k: 0 };
    place(j, j.r, 0, 9, j.pos);
    scene.add(j.m, trail.pts);
    jets.push(j);
    return true;
  }
  function remove(j) {
    setTag(j, '');
    for (const o of [j.m, j.trail.pts]) { scene.remove(o); o.traverse(x => { if (x.geometry && !x.isSprite) x.geometry.dispose(); if (x.material) x.material.dispose(); }); }
    jets.splice(jets.indexOf(j), 1);
  }
  // --- shot down: flares, a near miss, a hit, then it tumbles to the ground trailing fire
  function dropFlares(j, now) {
    for (let i = 0; i < 6; i++) {
      const m = glowSprite(0xfff3c8, 2, 0);
      scene.add(m);
      const side = new THREE.Vector3().crossVectors(j.vel, j.pos).normalize().multiplyScalar((i % 2 ? 1 : -1) * (2 + Math.random() * 2));
      j.flares.push({ m, t0: now + i * 90, side, p: null, up: null, smoke: 0 });
    }
  }
  function flyFlares(j, dt, now) {
    for (const f of [...j.flares]) {
      const a = (now - f.t0) / 1000;
      if (a < 0) continue;
      if (!f.p) { f.p = j.pos.clone().addScaledVector(j.vel, -2); f.up = j.pos.clone().normalize(); f.v = j.vel.clone().multiplyScalar(SPEED * 0.12).add(f.side); }
      f.v.multiplyScalar(Math.exp(-dt * 1.6)).addScaledVector(f.up, -3.2 * dt);
      f.p.addScaledVector(f.v, dt); f.m.position.copy(f.p);
      f.m.material.opacity = Math.max(0, 1 - a / 1.7) * (0.75 + 0.25 * Math.sin(now / 13));
      f.m.scale.setScalar(2 + 0.5 * Math.sin(now / 17));
      if (now - f.smoke > 110 && a < 1.3) { f.smoke = now; emitSmoke(f.p, { life: 1.3, s0: 0.25, s1: 1, rise: 0.1, color: 0xc9c6be, alpha: 0.3, jitter: 0.1 }); }
      if (a > 1.7) { scene.remove(f.m); f.m.material.dispose(); j.flares.splice(j.flares.indexOf(f), 1); }
    }
  }
  function shootDown(j, now) {
    j.phase = 'hunted'; j.flareAt = now + 120;
    const decoy = new THREE.Vector3(); let lured = null;
    launcher.fire('#ffd27a', out => {                                  // the first goes for a flare
      if (!lured) lured = j.flares.find(f => f.p) || null;
      if (lured && lured.p) decoy.copy(lured.p); else decoy.copy(j.pos);
      return out.copy(decoy);
    }, 480, now, at => explode(at, '#ffd27a', 0.8, { ring: false, smokeAmt: 0.4 }));
    j.second = now + 450;
  }
  function hit(j, at, now) {
    explode(at, '#ffb060', 2, { smokeAmt: 0.6 });
    j.phase = 'falling'; j.hitAt = now; j.smoke = 0; j.flash.material.opacity = 0; setTag(j, '');
    j.fall = j.vel.clone().multiplyScalar(SPEED * 0.55); j.twin ? j.twin.visible = j.burner.visible = false : j.burner.visible = false;
    j.fireball = glowSprite(0xff8a3c, 5, 0.9); j.m.add(j.fireball);
    j.spinAxis = new THREE.Vector3(0.35, 0.2, 1).normalize();
  }
  function tumble(j, dt, now) {
    const a = (now - j.hitAt) / 1000;
    up.copy(j.pos).normalize();
    j.fall.multiplyScalar(Math.exp(-dt * 0.5)).addScaledVector(up, -7 * dt);
    j.pos.addScaledVector(j.fall, dt);
    j.m.position.copy(j.pos); j.m.rotateOnAxis(j.spinAxis, dt * (3 + a * 3));
    j.fireball.material.opacity = 0.75 + 0.25 * Math.sin(now / 23); j.fireball.scale.setScalar(5 + 0.9 * Math.sin(now / 31));
    j.trail.gain = 0.9; pushTrail(j.trail, j.pos);
    if (now - j.smoke > 55) { j.smoke = now; emitSmoke(j.pos, { life: 2.8, s0: 0.7, s1: 3, rise: 0.5, color: 0x2f2e31, alpha: 0.5, jitter: 0.4 }); }
    if (j.pos.length() <= R + 0.6 || a > 4) {
      explode(j.pos.clone().setLength(R + 0.6), '#ff8a3c', 1.7, { smokeAmt: 0.9 });
      for (const f of j.flares) { scene.remove(f.m); f.m.material.dispose(); }
      j.flares.length = 0; remove(j);
    }
  }
  let clock = 0;
  const next = new THREE.Vector3(), up = new THREE.Vector3(), aim = new THREE.Vector3(), nose = new THREE.Vector3();
  function update(dt, now) {
    clock = now;
    const prey = jets.filter(j => j.phase !== 'exit' && j.phase !== 'falling').sort((x, y) => (y.phase === 'hunted') - (x.phase === 'hunted') || x.r - y.r)[0];
    if (launcher) launcher.update(dt, now, prey ? prey.pos : null);
    for (const j of [...jets]) {
      flyFlares(j, dt, now);
      if (j.phase === 'falling') { tumble(j, dt, now); continue; }
      const gap = j.r - ORBIT;
      let vr = 0;                                                     // speed toward (-) or away from (+) the dome
      if (j.phase === 'in') { vr = -SPEED * Math.min(1, gap / 16); if (gap < 0.8) { j.phase = 'orbit'; j.nextBurst = now + 250; } }
      else if (j.phase === 'exit') { j.out = Math.min(1, j.out + dt * 0.8); vr = SPEED * j.out; }
      else if (j.phase === 'hunted') {                                // breaks outward, dropping flares
        vr = 1.5;
        if (j.flareAt && now >= j.flareAt) { j.flareAt = 0; dropFlares(j, now); }
        if (j.second && now >= j.second) { j.second = 0; launcher.fire('#ffd27a', out => out.copy(j.pos), 520, now, at => hit(j, at, clock)); }
      }
      j.r += vr * dt;
      j.th += j.spin * Math.sqrt(Math.max(0, SPEED * SPEED - vr * vr)) / j.r * dt;
      const h = 5 + j.level + Math.max(0, j.r - ORBIT) * 0.07 + 0.5 * Math.sin(now / 600);
      place(j, j.r, j.th, h, next);
      if (dt > 0) { j.vel.subVectors(next, j.pos); if (j.vel.lengthSq() < 1e-9) j.vel.copy(j.e); j.vel.normalize(); }
      j.pos.copy(next);
      // bank into the turn: tip "up" toward the centre of the circle
      const tangential = Math.sqrt(Math.max(0, 1 - (vr / SPEED) ** 2));
      up.copy(j.pos).normalize(); aim.copy(j.n).multiplyScalar(R + h).sub(j.pos).normalize();
      up.addScaledVector(aim, 1.1 * tangential * Math.min(1, ORBIT * 1.6 / j.r)).normalize();
      j.m.position.copy(j.pos); j.m.up.copy(up); j.m.lookAt(next.copy(j.pos).add(j.vel));
      j.k = Math.min(1, j.k + dt * 2);
      const fade = j.phase === 'exit' ? Math.max(0, 1 - (j.r - 45) / 25) : j.k;
      j.m.scale.setScalar(0.85 * Math.min(1, Math.max(0.01, fade)));
      j.burner.scale.setScalar((j.phase === 'exit' ? 3.4 : 2.1) * (0.85 + 0.15 * Math.sin(now / 21)) * (j.twin ? 0.6 : 1));
      if (j.twin) j.twin.scale.copy(j.burner.scale);
      j.trail.gain = 0.5 * fade; pushTrail(j.trail, next.copy(j.pos).addScaledVector(j.vel, -1.9));
      setTag(j, j.total > 1 ? `×${j.total}` : '');
      if (j.tag) { j.tag.position.copy(j.pos).multiplyScalar(1 + 3.4 / R); j.tag.material.opacity = fade; }
      // guns: one burst per failed login
      j.flash.material.opacity = Math.max(0, j.flash.material.opacity - dt * 14);
      if (j.phase === 'orbit') {
        if (!j.rounds && j.bursts && now >= j.nextBurst) { j.bursts--; j.rounds = 7; j.nextShot = now; }
        if (j.rounds && now >= j.nextShot) {
          const d = dome();
          nose.copy(j.pos).addScaledVector(j.vel, 2.4);
          aim.subVectors(j.pos, d.center).normalize().add(next.randomDirection().multiplyScalar(0.45)).normalize();
          if (aim.dot(j.n) < 0.2) aim.addScaledVector(j.n, 0.4).normalize();
          tracers.strafe({ from: nose, to: aim.multiplyScalar(d.radius * 1.01).add(d.center), color: j.color, first: j.rounds % 3 === 1 }, now);
          j.flash.material.opacity = 1; j.rounds--; j.nextShot = now + 62;
          if (!j.rounds) j.nextBurst = now + 520;
        }
        if (!j.bursts && !j.rounds) {
          const armed = launcher && launcher.ready;
          if (armed && now > j.nextBurst + 500 && !launcher.busy && prey === j && launcher.aimed(j.pos)) shootDown(j, now);
          else if (now > j.nextBurst + (armed ? 9000 : 1800)) { j.phase = 'exit'; j.out = 0; }
        }
      }
      if (j.phase === 'exit' && j.r > 70) remove(j);
    }
  }
  return { engage, update, get active() { return jets.some(j => j.phase !== 'exit' || j.r < 24); }, get count() { return jets.length; } };
}

// ------------------------------------------------------------------ the breach missile's launch truck
// Parked where the attack came from. The table at its back tilts up with the missile on it. Null until the model has loaded.
const SEAT = [0, 0.27167, 1.57659];                                   // the middle of the missile on the table (models/convert_hwasong_truck.py)
export function launchTruck(THREE, { R, models, from, front, late = false }) {
  const m = models.get('truck', 3.6), table = m && m.getObjectByName('table');
  if (!table) return null;
  const mats = [];
  m.traverse(o => { if (o.isMesh) { o.material = o.material.clone(); mats.push(o.material); if (late) { o.material.transparent = true; o.renderOrder = 1.55; } } });
  // level with the ground under its middle, or the front wheels would hang in the air where the Earth curves away
  const z = front.clone().addScaledVector(from, -front.dot(from)).normalize(), up = from.clone().addScaledVector(z, 5 / R).normalize();
  z.addScaledVector(up, -z.dot(up)).normalize();
  m.quaternion.setFromRotationMatrix(new THREE.Matrix4().makeBasis(new THREE.Vector3().crossVectors(up, z), up, z));
  m.position.copy(up).multiplyScalar(R * 1.002 - 0.1).addScaledVector(z, -5);
  const seat = new THREE.Vector3(), turn = new THREE.Quaternion();
  function raise(k) { table.rotation.x = -Math.PI / 2 * k; m.updateMatrixWorld(true); table.localToWorld(seat.set(...SEAT)); table.getWorldQuaternion(turn); }
  raise(1);
  return { obj: m, up, z, raise, seat, turn, foot: m.position.clone(),
    fade(k) { for (const q of mats) { q.transparent = late || k < 1; q.opacity = k; } } };
}

// ------------------------------------------------------------------ hypersonic breach
// No arc, no weaving: a flash at the origin, then a white-hot line straight to the dome in well under a second.
export function createStrike(THREE, { R, scene, addEffect, trailMesh, pushTrail, glowSprite, explode, emitSmoke, models }) {
  function course(from, to, dome) {                                    // the line it flies, and where along it the dome is
    const ang = Math.max(1e-3, from.angleTo(to)), s = Math.sin(ang) || 1e-3, A = new THREE.Vector3();
    const path = (t, out) => out.copy(from).multiplyScalar(Math.sin((1 - t) * ang) / s).addScaledVector(to, Math.sin(t * ang) / s).normalize()
      .multiplyScalar(R * (1.004 + 0.045 * smooth(t / 0.08) * (1 - 0.75 * t)));
    let tHit = 1;
    for (let t = 0.2; t <= 1; t += 0.002) if (path(t, A).distanceTo(dome.center) <= dome.radius * 1.02) { tHit = t; break; }
    return { ang, path, tHit };
  }
  function fire({ from, to, color, dome, onHit }) {
    const { ang, path, tHit } = course(from, to, dome);
    const A = new THREE.Vector3(), B = new THREE.Vector3(), C = new THREE.Vector3();
    const wind = 700, dur = breachTime(ang);
    const group = new THREE.Group(), trail = trailMesh(color, 240, 1.7, '#ffffff'), head = glowSprite(0xfff2d8, 1, 1), halo = glowSprite(color, 1, 0.9);
    trail.mid.set('#ffb46a'); trail.gain = 1.5;
    const big = models && models.get('breach', 3.6), body = big || (models && models.get('missile', 2.6));   // Hwasong-17, or the AIM-120 if it didn't load
    const tail = big ? 5.6 : 4.4;                                     // from the middle of the missile back to its engines
    group.add(trail.pts, head, halo);
    if (body) group.add(body);
    path(0.002, A);
    explode(A.clone(), '#ffb060', 3.2, { smokeAmt: 0.6 });
    let t = 0, hitAt = 0;
    const site = big && launchTruck(THREE, { R, models, from, front: to.clone().negate(), late: true });
    if (site) {                                                        // the truck stays a while after the launch, then fades
      addEffect(site.obj, age => { const k = Math.min(1, (26000 - age) / 1500); if (k < 1) site.fade(Math.max(0, k)); return k > 0; });
      for (let i = 0; i < 26; i++) setTimeout(() => emitSmoke(site.foot.clone().addScaledVector(site.up, 0.4).addScaledVector(new THREE.Vector3().randomDirection(), 0.6 + i * 0.16),
        { life: 5, s0: 1, s1: 4.2, rise: 0.5, color: 0xb3a596, alpha: 0.34, jitter: 1.2 }), 120 + i * 32);
    }
    addEffect(group, age => {
      if (hitAt) {                                                    // the line it burned through the air hangs, then fades
        const k = 1 - (age - hitAt) / 1500;
        trail.pts.material.opacity = Math.max(0, k * k);
        return k > 0;
      }
      const goal = tHit * Math.pow(Math.min(1, Math.max(0, age - wind) / dur), 1.15);
      for (let i = 1; i <= 3; i++) {                                  // exhaust comes out of the engines, not the middle
        const at = t + (goal - t) * i / 4;
        path(at, A); B.copy(A);
        if (body) B.sub(path(Math.min(1, at + 0.01), C)).normalize().multiplyScalar(tail).add(A);
        if (goal > 0) pushTrail(trail, B);
      }
      t = goal;
      head.position.copy(A); halo.position.copy(A);
      const lit = Math.min(1, age / wind);                            // engines build up on the pad, then it is gone
      head.scale.setScalar(5); halo.scale.setScalar(13);
      if (body) {                                                     // the fire sits behind the missile so its shape shows
        body.position.copy(A); body.up.copy(A).normalize(); body.lookAt(path(Math.min(1, t + 0.01), B));
        B.sub(A).normalize();
        const up = site ? 1 - smooth((age - wind) / 110) : 0;          // standing on its truck until it goes
        if (up > 0) { body.position.lerp(site.seat, up); body.quaternion.slerp(site.turn, up); head.position.copy(body.position); B.set(0, 0, 1).applyQuaternion(body.quaternion); }
        head.position.addScaledVector(B, -tail); halo.position.copy(head.position);
        head.scale.setScalar(1.5 + 3.5 * lit * lit); halo.scale.setScalar(2 + 7 * lit * lit);
      }
      if (t >= tHit) { hitAt = age; head.visible = halo.visible = false; if (body) body.visible = false; onHit(A.clone()); bang(A.clone(), color, dome); }
      return true;
    });
  }
  function bang(p, color, dome, slow = 1, z = 1) {                    // for a replay: slow = how much longer the follow-ups take, z = size seen from close by
    const n = dome.normal;
    explode(p, color, 11 * z, { ring: false, smokeAmt: 0.6, over: z < 1 });
    [[140, 7, '#ffd27a'], [300, 9, '#ff8a3c'], [520, 6, color]].forEach(([ms, size, c]) => setTimeout(() =>
      explode(dome.center.clone().addScaledVector(n, 2).add(new THREE.Vector3().randomDirection().multiplyScalar(5)), c, size * z, { ring: false, smokeAmt: 0.2, over: z < 1 }), ms * slow));
    // pressure wave rolling out across the ground
    const wave = new THREE.Group(); wave.position.copy(dome.center).addScaledVector(n, 1.2);
    wave.quaternion.setFromUnitVectors(new THREE.Vector3(0, 0, 1), n);
    const rings = [0].map(() => { const m = new THREE.Mesh(new THREE.RingGeometry(0.9, 1, 96), new THREE.MeshBasicMaterial({ color: 0xffe2c4,
      transparent: true, blending: THREE.AdditiveBlending, depthWrite: false, depthTest: false, side: THREE.DoubleSide })); wave.add(m); return m; });
    addEffect(wave, age => {
      const k = Math.min(1, age / 1500), r = 4 + 44 * (1 - Math.pow(1 - k, 3));
      rings.forEach(m => { m.scale.setScalar(r); m.material.opacity = 0.22 * (1 - k) * (1 - k); });
      return k < 1;
    });
    // column of smoke climbing out of the blast
    for (let i = 0; i < 46; i++) setTimeout(() => emitSmoke(p.clone().addScaledVector(n, i * 0.28), { life: 4.5, s0: 1.4, s1: 4.5 + i * 0.1, rise: 1.6,
      color: i < 12 ? 0x8a5a3a : 0x46444a, alpha: 0.34, jitter: 1.6 + (i > 30 ? (i - 30) * 0.45 : 0) }), i * 28 * slow);
  }
  return { fire, course, bang };
}

// ------------------------------------------------------------------ breach replay
// The strike is over in about two seconds, so once its alert has been read the map shows it again from close by, at normal speed:
// the launch, then the hit. Pictures only: it raises no alert and counts nothing. A new breach ends it at once.
export function createReplay(THREE, { R, world, scene, strike, trailMesh, pushTrail, glowSprite, emitSmoke, models, dome, blocked, onShot, onCut, onHit, onEnd }) {
  const V = () => new THREE.Vector3(), CUT = 0.16;                     // seconds to dip to black at each cut
  const LEN = [4.4, 3.8], APPROACH = 1.1, UP = 1.0, GO = 1.6;                        // seconds per shot; in the last, seconds until it hits;
                                                                      // in the first, seconds until it stands upright and until it lifts off
  const p = V(), d = V(), n = V(), s = V(), tail = V(), q = V(), c0 = V(), look = V();
  let run = null, waiting = null;
  const aim = t => {                                                  // where it is, which way it points, up, and its right-hand side
    run.path(t, p); run.path(Math.min(1, t + 0.004), d).sub(p).normalize();
    n.copy(p).normalize(); s.crossVectors(d, n).normalize();
  };
  function missile() {                                                 // drawn after the air, or daylight haze would cover it even this close
    const body = models.get('breach', 3.6) || models.get('missile', 2.6);
    if (!body) return null;
    body.traverse(o => { if (o.isMesh) { o.material = o.material.clone(); o.material.transparent = true; o.renderOrder = 1.6; } });
    world.renderer().compileAsync(body, world.camera(), scene).catch(() => {});      // ready before the first shot
    return body;
  }
  function play({ from, to, color, body }) {
    const b = dome(), k = strike.course(from, to, b), reach = k.ang * R;
    const group = new THREE.Group(), head = glowSprite(0xfff2d8, 1, 1), halo = glowSprite(0xff8a3c, 1, 0.55);
    if (body) group.add(body);
    group.add(head, halo); scene.add(group);
    run = null;
    const start = k.path(0, V()).normalize(), ahead = k.path(0.01, V()).sub(k.path(0, V())).normalize(), right = V().crossVectors(ahead, start).normalize();
    const site = body && body.userData.gdModel === 'breach' ? launchTruck(THREE, { R, models, from: start, front: ahead.clone().multiplyScalar(-0.85).addScaledVector(right, 0.5), late: true }) : null;
    if (site) { group.add(site.obj); site.ahead = ahead; site.right = right; }
    run = { ...k, site, color, group, body, head, halo, trail: null, shot: -1, time: 0, hit: false, puff: 0,
      span: u => Math.min(u / reach, k.tHit * 0.35) };                 // a distance on the map as a part of the flight
    next();
  }
  function next() {
    run.shot++; run.time = 0; run.puff = 0;
    run.head.visible = run.halo.visible = true;
    if (run.site) run.site.obj.visible = !run.shot;
    if (run.trail) { run.group.remove(run.trail.pts); run.trail.g.dispose(); run.trail.pts.material.dispose(); }
    run.trail = trailMesh(run.color, 70, 1.1, '#ffffff'); run.trail.mid.set('#ffb46a'); run.trail.gain = 1.4;
    run.group.add(run.trail.pts);
    const t = at(0);
    if (run.shot) for (let i = 60; i > 0; i--) { aim(Math.max(0, t - run.span(60) * i / 60)); pushTrail(run.trail, tail.copy(p).addScaledVector(d, -5.6)); }
    onShot(run.shot);
  }
  function at(time) {                                                  // how far along the flight it is at this moment of this shot
    if (run.shot === 0) return run.span(34) * Math.pow(Math.max(0, time - 1.1) / (LEN[0] - 1.1), 2.2);
    return run.tHit - run.span(24) * Math.max(0, 1 - time / APPROACH);
  }
  // the launch from its truck: raised upright, engines, then straight up and over toward home
  const rise = (s, out) => out.copy(s.seat).addScaledVector(s.up, 1.75 * s.t * s.t).addScaledVector(s.ahead, 1.5 * Math.pow(Math.max(0, s.t - 1.1), 2.2));
  function liftOff(time) {
    const { site, body, head, halo } = run, lit = smooth((time - UP) / (GO - UP)), flick = 0.92 + 0.08 * Math.sin(time * 47) * Math.sin(time * 31);
    site.raise(0.45 + 0.55 * smooth(time / UP)); site.t = Math.max(0, time - GO);
    rise(site, p); body.position.copy(p); body.quaternion.copy(site.turn);
    if (site.t > 0) {
      site.t += 0.03; rise(site, d).sub(p).normalize(); site.t -= 0.03;
      q.set(0, 0, 1).applyQuaternion(site.turn); turnBy.setFromUnitVectors(q, d); body.quaternion.premultiply(turnBy);
    } else d.set(0, 0, 1).applyQuaternion(site.turn);
    tail.copy(p).addScaledVector(d, -5.6);
    head.visible = halo.visible = lit > 0;
    head.position.copy(tail); halo.position.copy(tail);
    head.scale.setScalar((0.6 + 2.4 * lit) * flick); halo.scale.setScalar((0.8 + 2.6 * lit) * flick);
    if (site.t > 0) pushTrail(run.trail, tail);
    if (lit > 0 && time - run.puff > 0.04) {                            // the blast hits the ground and rolls outward
      run.puff = time;
      const near = Math.max(0, 1 - 1.75 * site.t * site.t / 16), reach = 1 + 5.5 * Math.max(0, time - UP);
      for (let i = 0; i < 3 && near > 0; i++) {
        const a = Math.random() * Math.PI * 2, far = reach * (0.35 + 0.65 * Math.random());
        q.copy(site.foot).addScaledVector(site.ahead, Math.cos(a) * far).addScaledVector(site.right, Math.sin(a) * far).addScaledVector(site.up, 0.5 + 0.5 * Math.random());
        emitSmoke(q, { life: 1.7, s0: 1.2, s1: 4.2, rise: 0.7, color: far < 2 ? 0xe8c8a0 : 0xb5aca2, alpha: 0.36 * near, jitter: 0.5 });
      }
      if (site.t > 0.4) emitSmoke(q.copy(tail).addScaledVector(d, -1.6), { life: 1.8, s0: 0.7, s1: 2.6, rise: 0.1, color: 0xc4b8aa, alpha: 0.34, jitter: 0.3 });
    }
    const k = smooth((time - GO) / (LEN[0] - GO));
    c0.copy(site.foot).addScaledVector(site.right, 22 - 4 * k).addScaledVector(site.ahead, 8).addScaledVector(site.up, 4.2 + 1.5 * k);
    look.copy(site.foot).addScaledVector(site.up, 5).addScaledVector(site.ahead, -2.6).lerp(p, smooth((site.t - 0.3) / 1.6));
  }
  const turnBy = new THREE.Quaternion();
  function stop() {
    if (!run) return;
    const g = run.group; run = null;
    scene.remove(g);
    g.traverse(o => { if (o.geometry && !o.isSprite) o.geometry.dispose(); if (o.material) o.material.dispose(); });
    onCut(0); world.camera().up.set(0, 1, 0); world.controls().enabled = true;
    onEnd();
  }
  function update(dt) {
    const go = blocked();                                              // 'no': not now, 'wait': something is still going on
    if (waiting) {
      waiting.age += dt;
      if (go === 'no' || waiting.age > 25) waiting = null;
      else if (go !== 'wait' && (waiting.delay -= dt) <= 0) { const w = waiting; waiting = null; w.onStart(); play(w); }
    }
    if (!run) return;
    if (go) return stop();
    run.time += dt;
    if (run.time >= LEN[run.shot]) { if (run.shot === 1) return stop(); next(); }
    const { shot, time, body, head, halo } = run, b = dome(), t = at(time), k = time / LEN[shot];
    onCut(Math.max(1 - time / CUT, 1 - (LEN[shot] - time) / CUT, 0));
    aim(t);
    if (!shot && run.site) liftOff(time);
    else if (!run.hit) {
      const lit = shot ? 1 : Math.min(1, time / 1.1), flick = 0.92 + 0.08 * Math.sin(time * 47) * Math.sin(time * 31);
      if (body) { body.position.copy(p); body.up.copy(n); body.lookAt(q.copy(p).add(d)); }
      tail.copy(p).addScaledVector(d, -5.6);
      head.position.copy(tail); halo.position.copy(tail);
      head.scale.setScalar((0.6 + 2 * lit * lit) * flick); halo.scale.setScalar((0.8 + 3.4 * lit * lit) * flick);
      if (t > 0) pushTrail(run.trail, tail);
      if (!shot && time > 0.25 && time - run.puff > 0.05) {             // smoke rolls out behind it while the engines build up
        run.puff = time; run.path(0, q); q.addScaledVector(d, -6.5);
        emitSmoke(q, { life: 2.2, s0: 0.8, s1: 3.6, rise: 0.5, color: 0xb9a898, alpha: 0.4, jitter: 1.8 });
      }
      if (shot === 1 && time >= APPROACH) {
        run.hit = true;
        if (body) body.visible = false;
        head.visible = halo.visible = false;
        onHit(p.clone()); strike.bang(p.clone(), run.color, b, 1, 0.25);
      }
    } else run.trail.pts.material.opacity = Math.max(0, 1 - (time - APPROACH) / 2.2);
    if (shot === 0 && run.site) n.copy(run.site.up);
    else if (shot === 0) {                                             // no truck: low beside the launch; it accelerates away past the camera
      run.path(0, q); aim(0);
      c0.copy(q).addScaledVector(d, 9 - k * 2).addScaledVector(s, 12).addScaledVector(n, 3.2 + k * 1.5);
      run.path(t, look);
    } else {                                                           // waiting beside the dome
      const r = b.radius, e = Math.min(1, time / LEN[1]);
      aim(run.tHit); look.copy(p);
      c0.copy(b.center).addScaledVector(s, r * (4.4 - 0.4 * e)).addScaledVector(d, -r * 1.7).addScaledVector(b.normal, r * 1.7);
      q.copy(look).lerp(b.center, 0.45); run.path(t, look); look.lerp(q, run.hit ? 1 : Math.min(1, 0.45 + 0.55 * time / APPROACH));
    }
    const cam = world.camera();
    world.controls().enabled = false;
    cam.position.copy(c0); cam.up.copy(shot === 1 ? b.normal : n); cam.lookAt(look); cam.updateMatrixWorld(true);
  }
  return { update, stop, arm(from, to, color, delay, onStart) { waiting = { from, to, color, delay, age: 0, onStart, body: missile() }; },
    drop() { waiting = null; }, get on() { return !!run; }, get pending() { return !!waiting; }, get shot() { return run ? run.shot : -1; } };
}

// ------------------------------------------------------------------ quiet mode
// When nothing is happening the camera takes a slow tour: the whole Earth, the sunrise, the satellite, the launcher, the
// city lights. Anything happening ends it at once. It only moves the camera; the rest of the map carries on as usual.
export function createTour(THREE, { R, world, home, dirOf, sun, satellite, launcher, station = null, site = () => null, scar = () => null, moon = null, weather = null, kpText = () => '', onBare = () => {}, calm, onTag, onChange }) {
  const V = (x = 0, y = 0, z = 0) => new THREE.Vector3(x, y, z), Y = V(0, 1, 0);
  const esc = v => String(v).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
  const IDLE = 45000, HOLD = 17, MOVE = 6;                            // ms of calm before a tour; seconds per shot and per move between shots
  const frameAt = n => { const e = V().crossVectors(Y, n).normalize(); return { e, n: V().crossVectors(n, e) }; };
  const homeDir = () => dirOf(home().lat, home().lon);
  const deg = (v, p, n) => `${Math.abs(Math.round(v))}°${v < 0 ? n : p}`;
  let auroraAt = null;                                              // where the aurora shot looks, chosen as each round starts
  // each shot: given its own clock (seconds), where the camera is, what it looks at, and which way is up
  const all = [
    { tag: 'PLANET EARTH', pose(t) {
      const age = weather && weather.cloudAge;                       // say how old the cloud picture is, as it is never quite now
      this.tag = 'PLANET EARTH' + (age === null || !weather ? '' : ` <span>CLOUDS ${Math.max(1, Math.round(age / 3600))} H AGO</span>`);
      const h = homeDir(), { e } = frameAt(h);
      const d = h.clone().applyAxisAngle(Y, 0.5 - t * 0.022); d.addScaledVector(Y, -0.12).normalize();
      return { p: d.multiplyScalar(R * 3.3), t: V(), u: Y.clone(), e };
    } },
    { tag: '', pose(t) {                                              // from the night side, the Sun climbs over the edge of the Earth
      const s = sun(), n = V().crossVectors(s, Y).normalize();        // the side of the day/night line that is turning into the light
      n.addScaledVector(V().copy(Y).addScaledVector(s, -Y.dot(s)).normalize(), 0.65).normalize().applyAxisAngle(s, 0.1 - t * 0.006);
      const miss = R * (0.975 + 0.0085 * t), back = R * 0.95;
      const ll = world.toGeoCoords(n.clone().multiplyScalar(R));
      this.tag = `SUNRISE <span>${deg(ll.lat, 'N', 'S')} ${deg(ll.lng, 'E', 'W')}</span>`;
      const p = n.clone().multiplyScalar(miss).addScaledVector(s, -back);
      return { p, t: p.clone().addScaledVector(s, R).addScaledVector(n, -R * 0.1), u: n };
    } },
    { tag: '', bare: true, when: () => moon && moon.lit > 0.04, pose(t) {           // the Moon comes up over the far edge of the Earth
      const m = moon.dir, n = V().copy(Y).addScaledVector(m, -Y.dot(m)).normalize().applyAxisAngle(m, 0.55 - t * 0.006);
      this.tag = `MOONRISE <span>${moon.text}</span>`;
      const p = n.clone().multiplyScalar(R * (0.985 + 0.0075 * t)).addScaledVector(m, -R * 1.25);
      return { p, t: p.clone().addScaledVector(m, R).addScaledVector(n, -R * 0.12), u: n };
    } },
    { tag: '', bare: true, when: () => weather && !!(auroraAt = weather.peak()), pose(t) {       // low beside the brightest aurora that is in the dark
      const c = auroraAt.dir, side = V().crossVectors(Y, c).normalize(), out = V().crossVectors(side, c).multiplyScalar(auroraAt.lat > 0 ? 1 : -1);      // toward the equator
      const kp = kpText(weather.kp);
      this.tag = `${auroraAt.lat > 0 ? 'NORTHERN' : 'SOUTHERN'} LIGHTS${kp ? ` <span>${kp}</span>` : ''}`;
      const p = c.clone().addScaledVector(out, 0.44).addScaledVector(side, -0.16 + t * 0.012).normalize().multiplyScalar(R * 1.17);
      return { p, t: c.clone().multiplyScalar(R * 1.01), u: c.clone().addScaledVector(p.clone().normalize(), 0.6).normalize() };
    } },
    { tag: '', bare: true, when: () => !!site(), pose(t) {             // the attacker who has come back most often
      const s = site() || this.last, up = s.dir.clone(), { e, n } = frameAt(up), a = 0.6 + t * 0.045, far = 1.1 + s.r * 2.05;
      this.last = s; this.tag = `REPEAT ATTACKER <span>LEVEL ${s.level} · ${s.visits} VISITS · ${esc(s.place)}</span>`;
      const p = s.at.clone().addScaledVector(e, Math.sin(a) * far).addScaledVector(n, -Math.cos(a) * far).addScaledVector(up, 0.5 + s.r * 0.72);
      return { p, t: s.at.clone().addScaledVector(up, s.r * 0.12), u: up };
    } },
    { tag: '', bare: true, when: () => station && station.shown, pose(t) {                // beside the real space station, the Earth turning below
      const s = station, c = s.position, up = c.clone().normalize(), a = 0.55 + t * 0.03;
      this.tag = `SPACE STATION <span>REAL POSITION · ${deg(s.lat, 'N', 'S')} ${deg(s.lon, 'E', 'W')} · ${Math.round(s.km)} KM UP</span>`;
      const p = c.clone().addScaledVector(s.side, Math.sin(a) * 14.5).addScaledVector(s.forward, -Math.cos(a) * 14.5).addScaledVector(up, 5.4);
      return { p, t: c.clone().addScaledVector(up, -0.4), u: up };
    } },
    { tag: 'ORBITAL LASER <span>ON STATION</span>', pose(t) {
      const c = satellite(), up = c.clone().normalize(), { e, n } = frameAt(up), a = 0.9 + t * 0.035;
      const p = c.clone().addScaledVector(e, Math.sin(a) * 29).addScaledVector(n, -Math.cos(a) * 29).addScaledVector(up, 8.5);
      return { p, t: c.clone().addScaledVector(up, -1.5), u: up };
    } },
    { tag: '', when: () => { const s = scar(); return s && s.on; }, pose(t) {       // only while the dome is mending after a breach
      const s = scar(), h = homeDir(), r = R * 0.04, c = h.clone().multiplyScalar(R), a = -0.35 + t * 0.04;
      this.tag = `DOME DAMAGE <span>${s.text}</span>`;
      const flat = s.dir.clone().addScaledVector(h, -s.dir.dot(h)).normalize().applyAxisAngle(h, a);
      return { p: c.clone().addScaledVector(flat, r * 3.1).addScaledVector(h, r * 2.1), t: c.clone().addScaledVector(h, r * 0.45), u: h };
    } },
    { tag: 'LAUNCHER <span>READY</span>', pose(t) {
      const c = launcher(), up = c.clone().normalize(), { e, n } = frameAt(up), a = -0.75 + t * 0.045;
      const p = c.clone().addScaledVector(e, Math.sin(a) * 10.5).addScaledVector(n, -Math.cos(a) * 10.5).addScaledVector(up, 4.6);
      return { p, t: c.clone().lerp(homeDir().multiplyScalar(R * 1.01), 0.22).addScaledVector(up, 1), u: up };
    } },
    { tag: 'HOME APPROACH', pose(t) {                                   // low over the ground from the coast toward home
      const h = homeDir(), from = dirOf(home().lat - 9, home().lon + 38), axis = V().crossVectors(from, h).normalize();
      const at = from.clone().applyAxisAngle(axis, t * 0.012), ahead = at.clone().applyAxisAngle(axis, 0.42);
      return { p: at.clone().multiplyScalar(R * 1.26), t: ahead.multiplyScalar(R), u: at };
    } }
  ];
  let shots = all;
  const ease = k => { k = Math.max(0, Math.min(1, k)); return k * k * k * (k * (k * 6 - 15) + 10); };
  // blend two views by swinging around the Earth, never through it
  function mix(a, b, k) {
    const da = a.p.clone().normalize(), db = b.p.clone().normalize(), ang = da.angleTo(db), axis = V().crossVectors(da, db);
    if (axis.lengthSq() < 1e-8) axis.copy(Y).cross(da);
    const r = a.p.length() * (1 - k) + b.p.length() * k + Math.sin(Math.PI * k) * Math.min(1, ang) * R * 0.45;
    return { p: da.applyAxisAngle(axis.normalize(), ang * k).multiplyScalar(r), t: a.t.clone().lerp(b.t, k), u: a.u.clone().lerp(b.u, k).normalize() };
  }
  let bare = false;
  let on = false, i = 0, time = 0, left = -1, calmFor = 0, view = null, from = null, back = 1, backFor = 1, rest = null, wanted = false, lastChange = 0;
  function stop(seconds) {
    if (!on) return;
    on = false; from = view; back = 0; backFor = seconds; calmFor = 0; onChange(false);
  }
  function finishRest() { const cb = rest.cb; rest = null; cb(); }
  function update(dt, now) {
    const quiet = calm();
    calmFor = quiet ? calmFor + dt * 1000 : 0;
    if (on && !quiet) { stop(1.3); if (rest) rest.done = true; }
    if (rest && !on && (rest.done || quiet === null) && calmFor + (quiet === null ? 1e9 : 0) > 5000) finishRest();
    if (!on && quiet && (wanted || calmFor > (rest && !rest.done ? 2500 : IDLE)) && satellite() && launcher()) { on = true; wanted = false; shots = all.filter(x => !x.when || x.when()); i = 0; time = 0; left = -1; onChange(true); from = null; back = 1; }
    if (!on && back >= 1) { if (!world.controls().enabled) world.controls().enabled = true; return; }
    if (bare !== !!(on && shots[i].bare)) { bare = !bare; onBare(bare); }
    const cam = world.camera();
    world.controls().enabled = false;                                 // the globe's own controls would hold the camera away from close shots
    const usual = { p: cam.position.clone(), t: V(), u: Y.clone() };   // where the camera would be without the tour
    if (on) {
      time += dt;
      if (time >= HOLD) { left = i; i++; time -= HOLD; if (i === shots.length) { if (rest) { rest.done = true; i--; left--; time += HOLD; stop(4); } else i = 0; } }
    }
    if (on) {
      const b = shots[i].pose(time), a = left < 0 ? usual : shots[left].pose(HOLD + time);
      view = time < MOVE ? mix(a, b, ease(time / MOVE)) : b;
      onTag(shots[i].tag);
    } else {
      back = Math.min(1, back + dt / backFor);
      view = mix(from, usual, ease(back));
    }
    cam.position.copy(view.p); cam.up.copy(view.u); cam.lookAt(view.t); cam.updateMatrixWorld(true);
    if (!on && back >= 1) { cam.up.copy(Y); world.controls().enabled = true; }
    if (now - lastChange > 200) { lastChange = now; world.controls().dispatchEvent({ type: 'change' }); }      // keeps the home label's hiding up to date
  }
  return { update, stop, start() { wanted = true; }, skip() { if (on) time = HOLD; },
    rest(cb) { rest = { cb, done: false }; calmFor = 0; },            // one round, then cb
    get on() { return on; }, get shot() { return on ? i : -1; } };
}
