/* Dome damage: every hit on the dome leaves cracks that repair themselves from the outside in. Stopped attacks leave hairlines
   that are gone in about a minute. A breach knocks whole panels out and takes REPAIR to mend, counted from the time of the real
   breach, so the scar is still right after the page reloads. Pictures only: "repaired" means time has passed, nothing more. */
export const REPAIR = 6 * 3600e3;
const SMALL = 75e3, MAX_SMALL = 10, MAX_BIG = 4, RECAST = 60e3;

function rngOf(text) {                                                 // same breach, same cracks, also after a reload
  let h = 2166136261;
  for (const c of String(text)) h = Math.imul(h ^ c.charCodeAt(0), 16777619);
  return () => { h = Math.imul(h ^ (h >>> 15), 2246822519) + 0x6d2b79f5 | 0; let t = Math.imul(h ^ (h >>> 13), 3266489917); return ((t ^ (t >>> 16)) >>> 0) / 4294967296; };
}

// branching lines running out from the middle: lists of [angle from the hit, direction, 0..1 how late it opens, width]
export function crackLines(rnd, size, big) {
  const lines = [], arms = big ? 8 : 4 + Math.floor(rnd() * 2), step = size / (big ? 13 : 8);
  const walk = (x, y, a, len, w, depth) => {
    const line = [[x, y, w]];
    for (let d = 0; d < len; d += step) {
      const turn = (rnd() - 0.5) * 0.9; a += turn * 0.45;                  // glass breaks in straight runs with sharp corners
      const s = step * (0.6 + rnd() * 0.8); x += Math.cos(a + turn) * s; y += Math.sin(a + turn) * s;
      line.push([x, y, w * (1 - 0.8 * Math.min(1, (d + step) / len))]);
      if (depth < (big ? 2 : 1) && rnd() < 0.3) walk(x, y, a + (rnd() < 0.5 ? -1 : 1) * (0.5 + rnd() * 0.7), (len - d) * (0.35 + rnd() * 0.35), w * 0.6, depth + 1);
    }
    lines.push(line);
  };
  for (let i = 0; i < arms; i++) walk(0, 0, (i + rnd() * 0.7) / arms * Math.PI * 2, size * (0.55 + rnd() * 0.5), 1, 0);
  if (big) for (const r of [0.3, 0.55]) for (let i = 0; i < 5; i++) {     // the rings broken glass shows around the hole
    const a0 = rnd() * Math.PI * 2, n = 3 + Math.floor(rnd() * 4), line = [];
    for (let j = 0; j <= n; j++) { const rr = size * r * (0.92 + rnd() * 0.16), a = a0 + j * 0.2; line.push([Math.cos(a) * rr, Math.sin(a) * rr, 0.45]); }
    lines.push(line);
  }
  return lines;
}

export function createDamage(THREE, { dome, time, glowSprite, emitSmoke, label }) {
  const scars = [], V = () => new THREE.Vector3();
  let home = null, skipped = 0, lastLabel = 0, lastPuff = 0, last = null;
  const clock = () => Date.now() + skipped;
  const vertexShader = `attribute vec2 crack; varying float vSide; varying float vAlong;
    void main(){ vSide = crack.x; vAlong = crack.y; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }`;
  const fragmentShader = `uniform float uTime, uAge, uLeft, uBig, uSeed; varying float vSide; varying float vAlong;
    void main(){
      float open = 1.0 - exp(-uAge * mix(9.0, 5.0, uBig));
      if (vAlong > open * 1.02 || vAlong > uLeft) discard;
      float d = abs(vSide), w = fwidth(d);
      float core = 1.0 - smoothstep(0.10, 0.10 + max(w, 0.14), d), halo = (1.0 - d) * (1.0 - d);
      float hot = exp(-uAge * mix(1.1, 0.6, uBig));
      float run = exp(-pow((vAlong - open) / 0.07, 2.0)) * exp(-uAge * 2.0);                  // white-hot where it is still tearing
      float pulse = 0.82 + 0.18 * sin(uTime * 1.7 + vAlong * 9.0 + uSeed);
      vec3 ember = mix(vec3(1.0, 0.34, 0.07), vec3(0.95, 0.10, 0.02), smoothstep(0.1, 0.9, vAlong));
      vec3 col = mix(ember, vec3(1.0, 0.86, 0.62), clamp(hot + core * 0.12, 0.0, 1.0));
      float lit = (core * 0.95 + halo * 0.2) * (0.8 * pulse + 1.2 * hot + 2.2 * run);
      float arc = step(0.35, fract(sin(floor(uTime * 17.0) + floor(vAlong * 40.0) * 7.1 + uSeed) * 43758.5));       // welding at the tips
      float weld = smoothstep(uLeft - 0.07, uLeft, vAlong) * (1.0 - hot) * (0.35 + 0.65 * arc) * step(uLeft, 0.999);
      col = mix(col, vec3(1.0, 0.95, 0.75), weld); lit += weld * (core * 1.6 + halo * 0.7);
      gl_FragColor = vec4(col * lit * (1.0 - 0.5 * smoothstep(0.7, 1.0, vAlong)), 0.72 * smoothstep(0.0, 0.5, 1.0 - d) * (1.0 - hot));      // charred edges, so it shows over bright ground too
      #include <colorspace_fragment>
    }`;

  function build(s) {
    const b = dome(), n = s.dir, r = b.radius * 1.004;
    const e = V().crossVectors(Math.abs(n.y) > 0.95 ? new THREE.Vector3(1, 0, 0) : new THREE.Vector3(0, 1, 0), n).normalize(), f = V().crossVectors(n, e);
    const at = (x, y) => { const a = Math.hypot(x, y), k = a ? Math.sin(a) / a : 0; return V().copy(n).multiplyScalar(Math.cos(a)).addScaledVector(e, x * k).addScaledVector(f, y * k); };
    const pos = [], att = [], idx = [], half = s.big ? 0.017 : 0.013;
    for (const line of crackLines(rngOf(s.key), s.size, s.big)) {
      let from = -1;
      for (let i = 0; i < line.length; i++) {
        const [x, y, w] = line[i], p = at(x, y);
        if (p.y < 0.015) break;                                        // the dome ends at the ground
        const [x0, y0] = line[Math.max(0, i - 1)], [x1, y1] = line[Math.min(line.length - 1, i + 1)];
        const side = V().subVectors(at(x1, y1), at(x0, y0)).cross(p).normalize().multiplyScalar(half * (0.2 + 0.8 * w));
        const far = Math.max(0, Math.min(1, Math.hypot(x, y) / (s.size * 1.12) * (1 + 0.1 * Math.sin(Math.atan2(y, x) * 3 + 1)))), k = pos.length / 3;
        for (const sg of [-1, 1]) { const q = p.clone().addScaledVector(side, sg).multiplyScalar(r); pos.push(q.x, q.y, q.z); att.push(sg, far); }
        if (from >= 0) idx.push(from, from + 1, k, k, from + 1, k + 1);
        from = k;
      }
    }
    const g = new THREE.BufferGeometry();
    g.setAttribute('position', new THREE.Float32BufferAttribute(pos, 3)); g.setAttribute('crack', new THREE.Float32BufferAttribute(att, 2)); g.setIndex(idx);
    s.mat = new THREE.ShaderMaterial({ vertexShader, fragmentShader, transparent: true, depthWrite: false, side: THREE.DoubleSide, blending: THREE.CustomBlending, blendSrc: THREE.OneFactor, blendDst: THREE.OneMinusSrcAlphaFactor,
      uniforms: { uTime: { value: 0 }, uAge: { value: 0 }, uLeft: { value: 1 }, uBig: { value: s.big ? 1 : 0 }, uSeed: { value: (pos[0] || 0) * 50 } } });
    s.group = new THREE.Group();
    const mesh = new THREE.Mesh(g, s.mat); mesh.renderOrder = 1.5; s.group.add(mesh);
    if (s.big) { s.glow = glowSprite(0xff4a1c, 1, 0); s.glow.position.copy(n).multiplyScalar(r * 1.02); s.group.add(s.glow); }
    b.group.add(s.group);
  }
  function drop(s) {
    scars.splice(scars.indexOf(s), 1);
    s.group.removeFromParent();
    s.group.traverse(o => { if (o.geometry && !o.isSprite) o.geometry.dispose(); if (o.material) o.material.dispose(); });
  }
  const localDir = p => { const d = dome().group.worldToLocal(p.clone()).normalize(); if (d.y < 0.06) { d.y = 0.06; d.normalize(); } return d; };
  function add(s) {
    const same = scars.filter(x => x.big === s.big).sort((a, b) => a.t0 - b.t0);
    while (same.length >= (s.big ? MAX_BIG : MAX_SMALL)) drop(same.shift());
    scars.push(s); build(s); return s;
  }
  // a stopped attack, or a jet's guns; hits close together open one crack further instead of making many
  function hit(p) {
    if (!dome()) return;
    const dir = localDir(p), near = scars.find(s => !s.big && s.dir.angleTo(dir) < 0.2);
    if (!near) { add({ key: Math.random(), dir, size: 0.2, big: false, t0: clock(), born: time(), life: SMALL }); return; }
    near.t0 = clock();
    if (near.size < 0.42 && time() - near.born > 0.25) {
      const s = { ...near, size: near.size + 0.04, born: time() - 0.12 };
      drop(near); scars.push(s); build(s);
    }
  }
  // a breach: real ones mend over REPAIR; one shown again by the 24-hour replay is already mended, so its scar is brief
  function breach(p, key, real) {
    if (!dome()) return;
    const old = scars.find(s => s.key === key);
    if (old) { old.born = time(); old.hold = false; return; }
    add({ key, dir: localDir(p), size: 0.95, big: true, real, t0: clock(), born: time(), life: real ? REPAIR : RECAST });
  }
  function seed(p, key, ts) {                                           // a breach from before this page was opened
    if (!dome() || clock() - ts >= REPAIR || scars.some(s => s.key === key)) return;
    add({ key, dir: localDir(p), size: 0.95, big: true, real: true, t0: Math.min(clock(), ts), born: -1e4, life: REPAIR });
  }
  const newest = () => scars.filter(s => s.real).sort((a, b) => b.t0 - a.t0)[0] || null;
  const done = s => Math.max(0, Math.min(1, (clock() - s.t0) / s.life));
  const ago = ms => { const m = Math.floor(ms / 60e3); return m < 1 ? 'JUST NOW' : m < 60 ? `${m}M AGO` : `${Math.floor(m / 60)}H AGO`; };
  function update(now) {
    const b = dome(); if (!b) return;
    if (home !== b) { home = b; for (const s of scars) build(s); }       // home moved: the old dome took its cracks with it
    const t = time(), gaps = b.mat.uniforms.uGaps.value;
    let n = 0;
    for (const s of [...scars]) {
      const k = done(s), u = s.mat.uniforms, age = Math.max(0, t - s.born);
      if (k >= 1) { drop(s); continue; }
      s.group.visible = !s.hold;
      u.uTime.value = t; u.uAge.value = age; u.uLeft.value = s.big ? 1 - 0.92 * k : Math.min(1, 1.15 - 1.15 * k);
      if (!s.big) continue;
      const size = s.hold ? 0 : 0.5 * (1 - Math.exp(-age * 7)) * Math.pow(1 - k, 0.6);
      if (n < MAX_BIG) gaps[n++].set(s.dir.x, s.dir.y, s.dir.z, size);
      const breathe = 0.75 + 0.25 * Math.sin(t * 2.1 + s.mat.uniforms.uSeed.value);
      s.glow.material.opacity = (0.10 * (1 - k) + 0.05) * breathe + 0.45 * Math.exp(-age * 0.6);
      s.glow.scale.setScalar(b.radius * (0.7 + 0.5 * (1 - k)));
    }
    for (; n < MAX_BIG; n++) gaps[n].set(0, 1, 0, 0);
    const top = newest(), k = top ? done(top) : 1;
    if (top && !top.hold && k < 0.35 && now - lastPuff > 110) {      // smoulders for the first couple of hours
      lastPuff = now;
      const p = b.group.localToWorld(top.dir.clone().multiplyScalar(b.radius * 1.02));
      emitSmoke(p, { life: 3.6, s0: 0.25, s1: 1.8, rise: 1.2, color: 0x6a6460, alpha: 0.13 * (1 - k / 0.35), jitter: 0.35 });
    }
    if (now < lastPuff) lastPuff = now;
    if (Math.abs(now - lastLabel) > 1000) { lastLabel = now; label(top ? `DOME REPAIRING ${Math.floor(k * 100)}%` : ''); }
  }
  return { hit, breach, seed, update,
    hold(key, on) { const s = scars.find(x => x.key === key); if (s) s.hold = on; },       // the breach replay starts with the dome still whole
    skip(ms) { skipped += ms; },                                        // preview only
    get scar() {                                                       // the newest real breach, for the quiet tour
      const s = newest(); if (!s || !dome()) return last && { ...last, on: false };
      return last = { on: true, dir: s.dir.clone().transformDirection(dome().group.matrixWorld), text: `BREACH ${ago(clock() - s.t0)} · ${Math.floor(done(s) * 100)}% REPAIRED` };
    },
    get count() { return scars.length; } };
}
export const gapUniform = THREE => ({ value: Array.from({ length: MAX_BIG }, () => new THREE.Vector4(0, 1, 0, 0)) });
// in the dome's shader: panels inside a gap are gone, with glowing rims; the next to come back flickers
export const GAP_GLSL = `
        for (int i = 0; i < ${MAX_BIG}; i++) {
          if (uGaps[i].w <= 0.0) continue;
          float ga = acos(clamp(dot(cdir, uGaps[i].xyz), -1.0, 1.0)) + (crnd - 0.5) * 0.14;
          if (ga > uGaps[i].w) continue;
          float back = smoothstep(uGaps[i].w - 0.05, uGaps[i].w, ga) * step(0.72, fract(sin(floor(uTime * 11.0) + crnd * 91.0) * 43758.5));
          vec3 rim = vec3(1.0, 0.24, 0.05) * (1.1 * exp(-e * 16.0) + 0.06) * (0.8 + 0.2 * sin(uTime * 2.3 + crnd * 40.0));
          col = mix(rim, col, 0.05 + 0.6 * back);
        }
`;
