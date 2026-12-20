/* Launch sites of repeat attackers. An address that comes back gets a site where its attacks come from, and every return makes
   it bigger: one truck on a dirt pad at first, a walled base in the end. The visits come from the map's own database
   (/api/sites) and only the last 30 days count, so a site shrinks again when its owner stays away. The buildings are a picture
   of "how often has this address been back"; nobody has seen a real base there. */
export const VISITS = [2, 3, 5, 8, 12];                                // separate visits needed for level 1 to 5
export const levelOf = v => VISITS.filter(n => v >= n).length;
const RADIUS = [0, 1.7, 2.3, 2.9, 3.5, 4.2], ASK = 20000, NEAR = 45;

// [x, z, turn] of the launch trucks; the level they arrive at is the first number
const TRUCKS = [[1, 0, 0, 0], [2, -1.2, 0.75, 0.15], [3, -0.3, 1.75, -0.1], [4, -2.2, 0.5, 0.25], [5, -2.1, 2.1, 0.1]];
const TENTS = [[1, 0.95, -0.55], [1, 0.95, -0.12], [2, 1.4, 0.5], [2, 1.4, 0.93], [2, 0.8, 0.75], [4, 0.75, 2.5], [4, 1.2, 2.5]];
const TANKS = [[2, 0.15, -1.35], [2, 0.5, -1.35], [4, 0.15, -1.75], [4, 0.5, -1.75]];
const BUNKERS = [[3, 1.4, 1.75], [3, 2.1, 1.2], [5, 2.9, 1.6]];
const RADARS = [[3, -1.75, -0.95, 1], [5, 2.95, 0.2, 1.35]];
const BARRACKS = [[4, 2.2, -0.35], [4, 2.2, -0.85], [4, 2.2, -1.35], [5, 1.6, -2.5], [5, 2.3, -2.15]];
const HANGARS = [[4, -1.0, -2.1, 0.75], [5, -0.1, -2.95, 1]];
const WALLS = [[4, 3.2], [5, 3.95]];

export function createSites(THREE, { R, scene, home, launcher, dirOf, models, glowTex, emitSmoke, sun, time, hidden, shown, onChange, onGrow }) {
  const V = (x = 0, y = 0, z = 0) => new THREE.Vector3(x, y, z), Y = V(0, 1, 0);
  const all = new Map(), M = new THREE.Matrix4(), Q = new THREE.Quaternion(), C = new THREE.Color();
  let booted = false, stats = new Map();

  // ---- building blocks: everything that arrives with one level becomes a single mesh, shared by all sites
  function rand(seed) { let s = seed; return () => (s = (s * 16807) % 2147483647) / 2147483647; }
  function maker() {
    const pos = [], nor = [], col = [], v = V(), n = V(), nm = new THREE.Matrix3();
    return {
      add(geo, color, x, y, z, turn = 0, tilt = 0) {
        const g = geo.index ? geo.toNonIndexed() : geo, p = g.attributes.position, m = g.attributes.normal;
        M.compose(V(x, y - (x * x + z * z) / (2 * R), z), Q.setFromEuler(new THREE.Euler(tilt, turn, 0, 'YXZ')), V(1, 1, 1)); nm.getNormalMatrix(M); C.set(color);
        for (let i = 0; i < p.count; i++) {
          v.fromBufferAttribute(p, i).applyMatrix4(M); n.fromBufferAttribute(m, i).applyMatrix3(nm).normalize();
          const dirt = (0.72 + 0.28 * Math.min(1, Math.max(0, v.y) / 0.16)) * (0.80 + 0.20 * n.y + 0.14 * n.x - 0.10 * n.z) * 1.08;      // shade at the foot and on one side, so shapes stay readable at night
          pos.push(v.x, v.y, v.z); nor.push(n.x, n.y, n.z); col.push(C.r * dirt, C.g * dirt, C.b * dirt);
        }
      },
      done() {
        const g = new THREE.BufferGeometry();
        for (const [k, a] of [['position', pos], ['normal', nor], ['color', col]]) g.setAttribute(k, new THREE.Float32BufferAttribute(a, 3));
        return g;
      }
    };
  }
  const box = (w, h, d) => new THREE.BoxGeometry(w, h, d).translate(0, h / 2, 0);
  const cyl = (r, h, n = 14, top = r) => new THREE.CylinderGeometry(top, r, h, n).translate(0, h / 2, 0);
  const vault = (r, d) => new THREE.CylinderGeometry(r, r, d, 18, 1, false, -Math.PI / 2, Math.PI).rotateX(-Math.PI / 2);      // half a barrel lying down
  const roof = (w, h, d) => {                                            // a ridge tent
    const s = new THREE.Shape([new THREE.Vector2(-w / 2, 0), new THREE.Vector2(w / 2, 0), new THREE.Vector2(w / 2, h * 0.45), new THREE.Vector2(0, h), new THREE.Vector2(-w / 2, h * 0.45)]);
    return new THREE.ExtrudeGeometry(s, { depth: d, bevelEnabled: false }).translate(0, 0, -d / 2);
  };
  const OLIVE = '#5d6247', DRAB = '#6f6a52', SAND = '#8d8163', CONC = '#8a8880', DARK = '#34352f', STEEL = '#777c7e', EARTH = '#6b5d45';
  const at = lv => a => a[0] === lv;
  function solids(lv) {
    const m = maker(), rnd = rand(lv * 977 + 5);
    for (const [, x, z] of TENTS.filter(at(lv))) { m.add(roof(0.30, 0.17, 0.36), rnd() < 0.5 ? OLIVE : DRAB, x, 0, z, 0.05); m.add(box(0.09, 0.09, 0.01), DARK, x, 0, z + 0.185, 0.05); }
    for (const [, x, z] of TANKS.filter(at(lv))) { m.add(cyl(0.13, 0.17, 20), '#a3a297', x, 0, z); m.add(cyl(0.134, 0.012, 20, 0.02), '#8f8e84', x, 0.17, z); m.add(box(0.02, 0.19, 0.03), STEEL, x + 0.13, 0, z); }
    for (const [, x, z] of BUNKERS.filter(at(lv))) { m.add(new THREE.SphereGeometry(0.36, 20, 8, 0, Math.PI * 2, 0, Math.PI / 2).scale(1, 0.42, 1.15), EARTH, x, 0, z); m.add(box(0.2, 0.11, 0.12), CONC, x, 0, z + 0.36); m.add(box(0.11, 0.08, 0.02), DARK, x, 0, z + 0.42); }
    for (const [, x, z] of BARRACKS.filter(at(lv))) { m.add(box(0.72, 0.12, 0.24), SAND, x, 0, z); m.add(new THREE.CylinderGeometry(0.15, 0.15, 0.74, 3, 1).rotateX(Math.PI).rotateZ(Math.PI / 2).scale(1, 0.5, 1).translate(0, 0.155, 0), '#5c5347', x, 0, z); for (let i = 0; i < 6; i++) m.add(box(0.05, 0.035, 0.006), DARK, x - 0.28 + i * 0.112, 0.05, z + 0.122); }
    for (const [, x, z, s] of HANGARS.filter(at(lv))) { m.add(vault(0.34 * s, 0.95 * s), '#7b7f78', x, 0, z); m.add(box(0.5 * s, 0.24 * s, 0.02), DARK, x, 0, z + 0.48 * s); m.add(box(0.74 * s, 0.03, 1.02 * s), CONC, x, -0.01, z); }
    for (const [, x, z, s] of RADARS.filter(at(lv))) { m.add(box(0.30 * s, 0.14, 0.22 * s), OLIVE, x, 0, z); m.add(cyl(0.035 * s, 0.34 * s, 10), STEEL, x, 0.12, z); }
    for (const [, r] of WALLS.filter(at(lv))) {                          // an earth wall with a gate, and a watchtower at each corner
      const n = 56;
      for (let i = 0; i < n; i++) { const a = i / n * Math.PI * 2; if (Math.abs(a - Math.PI) < 0.14) continue; m.add(box(r * Math.PI * 2 / n * 1.1, 0.10 + rnd() * 0.025, 0.07), EARTH, Math.sin(a) * r, 0, Math.cos(a) * r, a); }
      for (let i = 0; i < 4; i++) { const a = (i + 0.5) * Math.PI / 2, x = Math.sin(a) * r * 0.96, z = Math.cos(a) * r * 0.96; for (const [p, q] of [[-1, -1], [1, -1], [1, 1], [-1, 1]]) m.add(box(0.014, 0.3, 0.014), DARK, x + p * 0.05, 0, z + q * 0.05); m.add(box(0.14, 0.08, 0.14), DRAB, x, 0.3, z); m.add(cyl(0.12, 0.05, 4, 0.01), DARK, x, 0.38, z, Math.PI / 4); }
    }
    for (let i = 0; i < 5 + lv * 2; i++) {                               // crates and containers lying about
      const a = rnd() * 6.28, r = RADIUS[lv] * (0.45 + rnd() * 0.42), x = Math.sin(a) * r, z = Math.cos(a) * r;
      if (TRUCKS.some(t => Math.abs(t[1] - x) < 0.3 && Math.abs(t[2] - z) < 0.75)) continue;
      m.add(box(0.06 + rnd() * 0.12, 0.05 + rnd() * 0.03, 0.06), ['#5a4e39', OLIVE, '#4b5a5e', '#7d4b35'][Math.floor(rnd() * 4)], x, 0, z, rnd() * 3);
    }
    if (lv === 1) { m.add(cyl(0.008, 0.5, 6), STEEL, 1.25, 0, -0.35); m.add(box(0.12, 0.09, 0.2), OLIVE, 1.25, 0, -0.75, 0.4); }
    return m.done();
  }
  function simpleTruck() {                                               // from far away; close up the real model takes over
    const m = maker();
    m.add(box(0.15, 0.06, 1.0), '#3d4232', 0, 0.06, 0); m.add(box(0.14, 0.12, 0.17), '#4a5040', 0, 0.08, 0.47);
    for (const s of [-1, 1]) for (let i = 0; i < 6; i++) m.add(new THREE.CylinderGeometry(0.045, 0.045, 0.035, 10).rotateZ(Math.PI / 2), '#1d1d1b', s * 0.07, 0.045, -0.42 + i * 0.16);
    return m.done();
  }
  function cargo() {                                                     // the missile lying on a truck
    const m = maker();
    m.add(new THREE.CylinderGeometry(0.042, 0.042, 0.72, 16).rotateX(Math.PI / 2), '#7d8264', 0, 0.172, -0.08); m.add(new THREE.ConeGeometry(0.042, 0.17, 16).rotateX(Math.PI / 2), '#3a3c33', 0, 0.172, 0.365);
    for (const z of [-0.3, -0.02, 0.18]) m.add(new THREE.CylinderGeometry(0.0435, 0.0435, 0.012, 16).rotateX(Math.PI / 2), '#d8d3bd', 0, 0.172, z);
    return m.done();
  }
  function dish() {
    const m = maker();
    m.add(new THREE.SphereGeometry(0.30, 18, 8, 0, Math.PI * 2, 0, 0.75).rotateX(-Math.PI / 2).translate(0, 0, 0.30), '#9aa08c', 0, 0.2, -0.04, 0, -0.35);
    m.add(box(0.02, 0.02, 0.24), STEEL, 0, 0.2, 0.0, 0, -0.35); m.add(box(0.1, 0.1, 0.08), DARK, 0, 0.12, -0.06);
    return m.done();
  }
  // the bare earth of a site: tracks, pads, scorch marks and soft shade under the buildings, fading into the NASA photo
  function ground(lv) {
    const S = 1024, c = document.createElement('canvas'), x = c.getContext('2d'), rnd = rand(lv * 31 + 7), k = S / 2 / RADIUS[lv], P = (a, b) => [S / 2 + a * k, S / 2 + b * k];
    c.width = c.height = S;
    const blob = (a, b, r, color, alpha) => { const [u, v] = P(a, b), g = x.createRadialGradient(u, v, 0, u, v, r * k); g.addColorStop(0, color); g.addColorStop(1, color.replace(/[\d.]+\)$/, '0)')); x.globalAlpha = alpha; x.fillStyle = g; x.fillRect(u - r * k, v - r * k, 2 * r * k, 2 * r * k); x.globalAlpha = 1; };
    { const g = x.createRadialGradient(S / 2, S / 2, 0, S / 2, S / 2, S * 0.43); g.addColorStop(0, 'rgba(112,98,73,.96)'); g.addColorStop(0.72, 'rgba(112,98,73,.93)'); g.addColorStop(1, 'rgba(112,98,73,0)'); x.fillStyle = g; x.fillRect(0, 0, S, S); }
    for (let i = 0; i < 260; i++) { const a = rnd() * 6.28, r = Math.sqrt(rnd()) * RADIUS[lv] * 0.74; blob(Math.sin(a) * r, Math.cos(a) * r, 0.25 + rnd() * 0.45, ['rgba(124,108,80,1)', 'rgba(104,91,68,1)', 'rgba(140,124,95,1)'][i % 3], 0.30); }
    x.lineCap = 'round'; x.lineJoin = 'round';
    const track = (pts, w, color, alpha) => { x.globalAlpha = alpha; x.strokeStyle = color; x.lineWidth = w * k; x.beginPath(); pts.forEach((p, i) => x[i ? 'lineTo' : 'moveTo'](...P(...p))); x.stroke(); x.globalAlpha = 1; };
    const road = pts => { track(pts, 0.24, 'rgb(86,76,58)', 0.55); track(pts, 0.17, 'rgb(150,134,104)', 0.5); for (const d of [-0.045, 0.045]) track(pts.map(([a, b]) => [a + d, b + d * 0.4]), 0.025, 'rgb(70,61,46)', 0.6); };
    const list = a => a.filter(q => q[0] <= lv);
    road([[0.45, -RADIUS[lv] * 0.97], [0.45, -0.6], [0.5, 0.6], [0.2, RADIUS[lv] * 0.7]]);
    for (const [l, a, b] of list(TRUCKS)) if (l > 1) road([[0.5, b * 0.6], [a * 0.5, b - 0.75], [a, b - 0.6]]);
    for (const [, a, b] of list(TRUCKS)) {                               // concrete pad, burnt behind the truck
      const [u, v] = P(a, b); x.save(); x.translate(u, v); x.fillStyle = 'rgba(120,118,108,.92)'; x.fillRect(-0.27 * k, -0.72 * k, 0.54 * k, 1.44 * k);
      x.strokeStyle = 'rgba(60,58,52,.55)'; x.lineWidth = 0.012 * k; for (let i = -2; i <= 3; i++) { x.beginPath(); x.moveTo(-0.27 * k, (i * 0.288 - 0.144) * k); x.lineTo(0.27 * k, (i * 0.288 - 0.144) * k); x.stroke(); } x.restore();
      blob(a, b - 0.5, 0.42, 'rgba(18,15,12,1)', 0.75); blob(a, b, 0.5, 'rgba(10,9,8,1)', 0.45);
    }
    for (const [, a, b] of [...list(TENTS), ...list(TANKS)]) blob(a, b, 0.3, 'rgba(15,13,10,1)', 0.65);
    for (const [, a, b] of [...list(BUNKERS), ...list(BARRACKS), ...list(HANGARS), ...list(RADARS)]) blob(a, b, 0.62, 'rgba(15,13,10,1)', 0.6);
    for (const [, r] of list(WALLS)) { x.globalAlpha = 0.4; x.strokeStyle = 'rgb(20,17,13)'; x.lineWidth = 0.2 * k; x.beginPath(); x.arc(S / 2, S / 2, r * k, 0, 7); x.stroke(); x.globalAlpha = 1; }
    const px = x.getImageData(0, 0, S, S); for (let i = 0; i < px.data.length; i += 4) { const d = (rnd() - 0.5) * 22; px.data[i] += d; px.data[i + 1] += d; px.data[i + 2] += d; } x.putImageData(px, 0, 0);
    const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 8;
    const c2 = document.createElement('canvas'), y = c2.getContext('2d'); c2.width = c2.height = S; y.fillStyle = '#000'; y.fillRect(0, 0, S, S); y.globalCompositeOperation = 'lighter';
    for (const q of lampList(lv)) { const [u, v] = P(q[0], q[2]), rr = (q[4] || 0.6) * k, g = y.createRadialGradient(u, v, 0, u, v, rr); g.addColorStop(0, q[3] + 'b0'); g.addColorStop(0.25, q[3] + '50'); g.addColorStop(1, q[3] + '00'); y.fillStyle = g; y.fillRect(u - rr, v - rr, 2 * rr, 2 * rr); }
    const glow = new THREE.CanvasTexture(c2); glow.colorSpace = THREE.SRGBColorSpace;
    const g = new THREE.CircleGeometry(RADIUS[lv], 48).rotateX(-Math.PI / 2), p = g.attributes.position, uv = g.attributes.uv;
    for (let i = 0; i < p.count; i++) { const a = p.getX(i), b = p.getZ(i); p.setY(i, -(a * a + b * b) / (2 * R) + 0.004 * lv); uv.setXY(i, 0.5 + a / 2 / RADIUS[lv], 0.5 - b / 2 / RADIUS[lv]); }
    return { geo: g, map: t, glow };
  }
  // floodlights [x, height, z, color, reach]: warm white, a few red ones up high. The light is painted on the ground; the lamp is a spark.
  const lampsOf = lv => [
    ...TRUCKS.filter(at(lv)).flatMap(([, a, b]) => [[a + 0.3, 0.2, b + 0.45, '#ffd9a0', 0.85], [a - 0.3, 0.2, b - 0.4, '#ffd9a0', 0.85]]),
    ...[...TENTS, ...BARRACKS, ...BUNKERS].filter(at(lv)).map(([, a, b]) => [a, 0.1, b + 0.27, '#ffb866', 0.42]),
    ...HANGARS.filter(at(lv)).map(([, a, b, k]) => [a, 0.27 * k, b + 0.53 * k, '#fff0d0', 0.8]),
    ...RADARS.filter(at(lv)).map(([, a, b, k]) => [a, 0.62 * k, b, '#ff3b28', 0.3]),
    ...WALLS.filter(at(lv)).flatMap(([, r]) => Array.from({ length: 12 }, (_, i) => [Math.sin(i / 12 * 6.283) * r, 0.14, Math.cos(i / 12 * 6.283) * r, i % 3 ? '#ffcf90' : '#ff3b28', 0.4]))];
  const lampList = lv => [1, 2, 3, 4, 5].filter(l => l <= lv).flatMap(lampsOf);
  function lamps(lv) {
    const pos = [], col = [];
    for (const [a, y, b, c] of lampsOf(lv)) { pos.push(a, y - (a * a + b * b) / (2 * R), b); C.set(c); col.push(C.r, C.g, C.b); }
    const g = new THREE.BufferGeometry(); g.setAttribute('position', new THREE.Float32BufferAttribute(pos, 3)); g.setAttribute('color', new THREE.Float32BufferAttribute(col, 3));
    return g;
  }
  let kit = null;
  function build() {                                                     // made once, the first time anyone has come back
    if (kit) return kit;
    kit = { solid: [], ground: [], lamps: [], truck: simpleTruck(), cargo: cargo(), dish: dish() };
    for (let l = 1; l <= 5; l++) { kit.solid[l] = solids(l); kit.ground[l] = ground(l); kit.lamps[l] = lamps(l); }
    return kit;
  }

  // ---- one site
  function raise(s, now) {
    const K = build();
    s.group = new THREE.Group();
    s.paint = new THREE.MeshStandardMaterial({ vertexColors: true, roughness: 0.92, metalness: 0.05, transparent: true });      // 'transparent' only to be drawn after the air, or its haze would cover the site
    s.light = new THREE.PointsMaterial({ map: glowTex, vertexColors: true, size: 0.12, transparent: true, depthWrite: false, blending: THREE.AdditiveBlending });
    s.parts = [];
    for (let l = 1; l <= 5; l++) {
      const g = new THREE.Group(), floor = new THREE.Mesh(K.ground[l].geo, new THREE.MeshStandardMaterial({ map: K.ground[l].map, emissive: 0xffffff, emissiveMap: K.ground[l].glow, transparent: true, depthWrite: false, roughness: 1 }));
      const up = new THREE.Group(); floor.renderOrder = 1.51 + l * 0.001;
      up.add(new THREE.Mesh(K.solid[l], s.paint), new THREE.Points(K.lamps[l], s.light)); up.children[1].renderOrder = 1.6;
      const trucks = TRUCKS.filter(at(l)).map(([, x, z, turn]) => { const t = new THREE.Group(); t.position.set(x, -(x * x + z * z) / (2 * R), z); t.rotation.y = turn; t.add(new THREE.Mesh(K.truck, s.paint), new THREE.Mesh(K.cargo, s.paint)); up.add(t); return t; });
      const dishes = RADARS.filter(at(l)).map(([, x, z, k]) => { const d = new THREE.Mesh(K.dish, s.paint); d.position.set(x, 0.3 * k - (x * x + z * z) / (2 * R), z); d.scale.setScalar(k); up.add(d); return d; });
      g.add(floor, up); s.group.add(g);
      s.parts.push({ g, up, floor, trucks, dishes, k: !booted && l <= s.level ? 1 : 0 });
    }
    s.group.traverse(o => { if (o.isMesh && o.material === s.paint) o.renderOrder = 1.55; });
    const ring = new THREE.Mesh(new THREE.RingGeometry(0.93, 1, 96).rotateX(-Math.PI / 2), new THREE.MeshBasicMaterial({ color: 0xff4433, transparent: true, opacity: 0.5, depthWrite: false, side: THREE.DoubleSide }));
    ring.position.y = 0.05; ring.renderOrder = 1.6; s.ring = ring; s.group.add(ring);
    scene.add(s.group);
  }
  function drop(s) {
    s.group.removeFromParent();                                          // shapes and ground pictures are shared; only these belong to the site
    s.paint.dispose(); s.light.dispose(); s.ring.geometry.dispose(); s.ring.material.dispose(); s.parts.forEach(p => p.floor.material.dispose());
    all.delete(s.ip);
  }
  // sites from one city stand side by side, and none stands on the dome or its launcher
  function arrange() {
    const h = home(), hd = dirOf(h.lat, h.lon), busy = [{ d: hd, r: 5 }], lp = launcher();
    if (lp) busy.push({ d: lp.clone().normalize(), r: 1.6 });
    for (const s of [...all.values()].sort((a, b) => b.visits - a.visits || (a.ip < b.ip ? -1 : 1))) {
      const d = dirOf(s.lat, s.lon).clone(), r = RADIUS[Math.max(1, s.level)] * 0.9;
      for (let i = 0; i < 40; i++) {
        const hit = busy.find(b => b.d.angleTo(d) * R < b.r + r - 0.01);
        if (!hit) break;
        const away = d.clone().addScaledVector(hit.d, -d.dot(hit.d));
        if (away.lengthSq() < 1e-7) away.crossVectors(hit.d, Y).applyAxisAngle(hit.d, [...s.ip].reduce((n, c) => n * 31 + c.charCodeAt(0) | 0, 7) % 628 / 100);
        d.copy(hit.d).applyAxisAngle(V().crossVectors(hit.d, away.normalize()).normalize(), (hit.r + r) / R * (1 + i * 0.01));
      }
      busy.push({ d, r }); s.want = d;
      if (!s.dir) s.dir = d.clone();
    }
  }
  function pose(s) {                                                     // trucks point toward home
    const h = home(), up = s.dir, z = dirOf(h.lat, h.lon).clone(); z.addScaledVector(up, -z.dot(up));
    if (z.lengthSq() < 1e-6) z.copy(Y).addScaledVector(up, -up.y); z.normalize();
    s.group.position.copy(up).multiplyScalar(R * 1.0022);
    s.group.quaternion.setFromRotationMatrix(M.makeBasis(V().crossVectors(up, z), up, z));
  }
  function set(list) {
    const fresh = new Map(list.map(x => [x.ip, x])), grown = []; let news = false;
    stats = fresh;
    for (const x of list) {
      const s = all.get(x.ip), level = levelOf(x.visits);
      if (!s) { all.set(x.ip, { ...x, level }); news = true; if (booted) grown.push(x); }
      else { if (level !== s.level) news = true; if (level > s.level) grown.push(x); Object.assign(s, x, { level }); }
    }
    for (const s of all.values()) if (!fresh.has(s.ip) && s.level) { s.level = 0; news = true; }
    if (news) arrange();
    for (const s of all.values()) if (!s.group) { raise(s); pose(s); }
    booted = true;
    if (news) onChange();
    for (const x of grown) if (shown(x)) onGrow(x);
  }
  async function ask() {
    try {
      const r = await fetch('/api/sites', { cache: 'no-store' });
      if (r.ok) set((await r.json()).sites.filter(s => s.visits >= 2 && Number.isFinite(s.lat) && Number.isFinite(s.lon)));
    } catch (err) { /* keep what stands; ask again later */ }
    setTimeout(ask, Math.min(ASK, (window.GD_POLL_MS || ASK / 4) * 4));
  }

  const day = V(), w = V(), late = new Map();
  function detail(s, near) {                                             // real truck models only for a site the camera is close to
    if (s.near === near) return;
    if (near && !models.get('truck', 1)) return;
    s.near = near;
    for (const p of s.parts) for (const t of p.trucks) {
      t.children[0].visible = !near;
      if (!near) { const m = t.children.find(c => c.userData.gdModel === 'truck'); if (m) t.remove(m); continue; }
      const m = models.get('truck', 0.3); m.position.set(0, 0.004, -0.5); t.add(m);
      m.traverse(o => { if (o.isMesh) { o.renderOrder = 1.55; if (!late.has(o.material)) { const q = o.material.clone(); q.transparent = true; q.emissiveIntensity = 0.24; late.set(o.material, q); } o.material = late.get(o.material); } });
    }
  }
  function update(dt, now, camera) {
    if (!all.size) return;
    const off = hidden(), t = time();
    for (const s of [...all.values()]) {
      s.group.visible = !off && shown(s);
      if (!s.dir.equals(s.want)) { s.dir.lerp(s.want, Math.min(1, dt * 2)).normalize(); if (s.dir.angleTo(s.want) < 1e-4) s.dir.copy(s.want); pose(s); }
      let standing = 0;
      s.parts.forEach((p, i) => {
        const to = i < s.level ? 1 : 0, before = p.k;
        if (p.k !== to && (to ? i === 0 || s.parts[i - 1].k > 0.6 : true)) p.k = to ? Math.min(1, p.k + dt / 3.2) : Math.max(0, p.k - dt / 5);
        standing = Math.max(standing, p.k);
        p.g.visible = p.k > 0.001;
        if (!p.g.visible) return;
        const e = 1 - Math.pow(1 - p.k, 3);
        p.up.scale.set(1, Math.max(0.001, e), 1); p.floor.material.opacity = Math.min(1, p.k * 1.6);
        if (p.k > before && Math.random() < dt * 14) {                   // dust while it is being built
          const a = Math.random() * 6.28, r = RADIUS[i + 1] * (0.4 + Math.random() * 0.5);
          emitSmoke(s.group.localToWorld(w.set(Math.sin(a) * r, 0.1, Math.cos(a) * r)), { life: 1.8, s0: 0.3, s1: 1.3, rise: 0.35, color: 0xa8946c, alpha: 0.3, jitter: 0.3 });
        }
        for (const d of p.dishes) d.rotation.y = t * 0.9 + i;
      });
      if (!s.level && standing <= 0.001) { drop(s); continue; }
      if (!s.group.visible) continue;
      const lit = Math.max(0, Math.min(1, s.dir.dot(day.copy(sun())) * 5 - 0.25));      // 0 at night and dusk, 1 in daylight
      s.paint.color.setScalar(0.75 + 0.25 * lit); s.paint.emissive.setRGB(0.030 * (1 - lit), 0.022 * (1 - lit), 0.012 * (1 - lit));
      s.parts.forEach((p, i) => { const f = p.floor.material; f.color.setScalar(0.34 + 0.5 * lit); f.emissiveIntensity = i + 1 === Math.max(1, s.level) ? 0.75 * (1 - lit) : 0; });
      const left = s.alarm ? (s.alarm - performance.now()) / 1000 : 0, loud = Math.max(0, Math.min(1, left / 2)), beat = loud * (0.5 + 0.5 * Math.sin(performance.now() / 110));
      s.light.opacity = Math.min(1, 0.95 - 0.85 * lit + loud * 0.8); s.light.color.setRGB(1, 1 - 0.75 * beat, 1 - 0.85 * beat);
      if (loud) for (const p of s.parts) p.floor.material.emissive.setRGB(1 + 1.4 * beat, 1 - 0.3 * beat, 1 - 0.5 * beat);
      else if (s.alarm) { s.alarm = 0; for (const p of s.parts) p.floor.material.emissive.setScalar(1); }
      const far = camera.position.distanceTo(s.group.position), r = RADIUS[Math.max(1, s.level)] * 1.04;
      s.light.size = (far < NEAR ? 0.12 : 0.5) * (1 + 0.9 * beat);
      s.ring.scale.setScalar(s.ringR = s.ringR ? s.ringR + (r - s.ringR) * Math.min(1, dt * 1.5) : r);
      s.ring.material.opacity = far < NEAR ? Math.max(0, (far - 25) / 20) * 0.6 : 0.62 + 0.25 * Math.sin(t * 2.2 + s.dir.x * 9) + 0.38 * beat;
      detail(s, far < NEAR * 0.6);
    }
  }
  // ---- the attacker is back: lights and ring flash, and the truck in the middle raises a missile and lets it go (duel.js flies it)
  const ALARM = 16000, HINGE = [0, 0.0762, -0.4185], SEAT = [0, 0.0815, 0.473];      // where the truck's table turns, and the missile on it (hwatruck.gltf at 0.3)
  function alarm(s) { s.alarm = performance.now() + ALARM; }
  function stage(ip) {                                    // null: no site, not shown, or that truck is still busy
    const s = all.get(ip);
    if (!s || !s.level || !s.group || !shown(s) || s.parts[0].k < 0.9 || s.busy) return null;
    const t = s.parts[0].trucks[0], pivot = new THREE.Group(), up = s.dir.clone(), ahead = V(0, 0, 1).applyQuaternion(s.group.quaternion), right = V().crossVectors(ahead, up).normalize();
    const missile = models.get('breach', 0.3), me = { tilt: 0 };
    s.busy = me; pivot.position.set(...HINGE); t.add(pivot); t.children[1].visible = false; alarm(s);
    if (missile) { missile.position.set(...SEAT); missile.traverse(o => { if (o.isMesh) { o.material = o.material.clone(); o.material.transparent = true; o.renderOrder = 1.56; } }); pivot.add(missile); }
    s.group.updateMatrixWorld(true);
    const foot = t.localToWorld(V());
    const table = () => { const m = t.children.find(c => c.userData.gdModel === 'truck'); return m && m.getObjectByName('table'); };
    let timer = 0;
    return Object.assign(me, { dir: up.clone(), up, ahead, right, foot,
      load() { clearTimeout(timer); if (missile) missile.visible = true; me.raise(0); alarm(s); },
      raise(k) { me.tilt = k; pivot.rotation.x = -Math.PI / 2 * k; const q = table(); if (q) q.rotation.x = pivot.rotation.x; },
      seat(p, q) { pivot.updateWorldMatrix(true, false); pivot.localToWorld(p.set(...SEAT)); pivot.getWorldQuaternion(q); },
      exhaust(k) {                                                       // smoke rolls out along the ground behind the truck
        for (let i = 0; i < 2; i++) { const a = Math.random() * 6.28, r = 0.15 + Math.random() * 0.5 * (1.5 - k);
          emitSmoke(t.localToWorld(w.set(Math.sin(a) * r, 0.05, HINGE[2] - 0.1 + Math.cos(a) * r)), { life: 1.6, s0: 0.12, s1: 0.55, rise: 0.08, color: 0xbdb2a4, alpha: 0.36 * k, jitter: 0.05 }); }
      },
      leave() { if (missile) missile.visible = false; clearTimeout(timer); timer = setTimeout(me.end, 9000); },
      end() {                                                            // table down, a new missile on the truck
        clearTimeout(timer); if (s.busy !== me) return;
        me.raise(0); s.busy = null; t.remove(pivot); t.children[1].visible = true;
        if (missile) missile.traverse(o => { if (o.isMesh) o.material.dispose(); });
      } });
  }
  ask();
  return { update, stage, alarm(ip) { const s = all.get(ip); if (s && s.level) alarm(s); },
    covers(lat, lon) { for (const s of all.values()) if (s.level && Math.abs(s.lat - lat) < 0.2 && Math.abs(s.lon - lon) < 0.2) return true; return false; },
    of(ip) { const s = stats.get(ip); return s ? { level: levelOf(s.visits), visits: s.visits } : null; },
    get list() { return [...all.values()].filter(s => s.level && s.group && shown(s)).sort((a, b) => b.visits - a.visits || b.n - a.n)
      .map(b => ({ at: b.group.position, dir: b.dir, r: RADIUS[b.level], level: b.level, visits: b.visits, place: [b.city, b.iso].filter(Boolean).join(', ') })); },
    get biggest() { return this.list[0] || null; },
    get count() { return all.size; }
  };
}
