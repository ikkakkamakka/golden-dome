/* The International Space Station, where it really is. Once a day the server gets its orbit (CelesTrak) as eight checked numbers;
   this works out the place for every moment from them: an ellipse that slowly turns because the Earth is not a perfect ball.
   Good to a few kilometres. Size is made up (the real one would be far too small to see), height and place are real.
   Model: NASA, painted (models/CREDITS.md). */
const rad = Math.PI / 180, MU = 398600.4418, EARTH = 6378.137, J2 = 1.08262668e-3, TAU = Math.PI * 2;

/** orbit = [epoch s, turns/day, eccentricity, inclination, node, perigee, mean anomaly (degrees), turns/day per day], t = Unix seconds */
export function locate(orbit, t) {
  const [at, turns, ecc, incl, node, peri, mean, drag] = orbit, days = (t - at) / 86400;
  const n = turns * TAU / 86400, a = Math.cbrt(MU / (n * n)), inc = incl * rad, c = Math.cos(inc), p = a * (1 - ecc * ecc);
  const k = 1.5 * J2 * (EARTH / p) ** 2 * n * (t - at);
  const O = node * rad - k * c, w = peri * rad + k * (2 - 2.5 * Math.sin(inc) ** 2);
  const M = mean * rad + (turns * days + drag * days * days) * TAU;              // CelesTrak's number is already half the change per day
  let E = M; for (let i = 0; i < 6; i++) E = M + ecc * Math.sin(E);
  const v = 2 * Math.atan2(Math.sqrt(1 + ecc) * Math.sin(E / 2), Math.sqrt(1 - ecc) * Math.cos(E / 2)), u = v + w, r = a * (1 - ecc * Math.cos(E));
  const x = r * (Math.cos(O) * Math.cos(u) - Math.sin(O) * Math.sin(u) * c), y = r * (Math.sin(O) * Math.cos(u) + Math.cos(O) * Math.sin(u) * c), z = r * Math.sin(u) * Math.sin(inc);
  const J = t / 86400 + 2440587.5 - 2451545, turn = (280.46061837 + 360.98564736629 * J) * rad;          // how far the Earth has turned
  let lon = (Math.atan2(y, x) - turn) % TAU; if (lon > Math.PI) lon -= TAU; if (lon < -Math.PI) lon += TAU;
  const flat = Math.atan2(z, Math.hypot(x, y)), lat = Math.atan(Math.tan(flat) / 0.99330562);              // as on a map: the Earth is a little flat
  const ground = EARTH * (1 - Math.sin(flat) ** 2 / 298.257);
  return { flat: flat / rad, lat: lat / rad, lon: lon / rad, km: r - ground };
}

function dot(THREE) {
  const c = document.createElement('canvas'); c.width = c.height = 64;
  const x = c.getContext('2d'), g = x.createRadialGradient(32, 32, 0, 32, 32, 32);
  g.addColorStop(0, 'rgba(255,255,255,1)'); g.addColorStop(0.12, 'rgba(255,255,255,.5)'); g.addColorStop(0.45, 'rgba(255,255,255,.08)'); g.addColorStop(1, 'rgba(255,255,255,0)');
  x.fillStyle = g; x.fillRect(0, 0, 64, 64);
  return new THREE.CanvasTexture(c);
}

export function createStation(THREE, { R, scene, loadModel, weather, sun, dirOf }) {
  const V = () => new THREE.Vector3(), group = new THREE.Group(), forward = V(), side = V(), up = V(), next = V(), s = V(), m = new THREE.Matrix4();
  const paints = [], SIZE = 0.27;
  let wings = null, ready = false, place = null, lit = -1;
  const lamp = new THREE.Sprite(new THREE.SpriteMaterial({ map: dot(THREE), color: 0xffe2b8, transparent: true, opacity: 0, depthWrite: false, blending: THREE.AdditiveBlending }));
  lamp.scale.setScalar(34); lamp.position.y = 4; group.add(lamp);        // its own lights: seen from afar in the dark, gone up close
  lamp.onBeforeRender = (r, sc, cam) => { lamp.material.opacity = (1 - lit) * 1.5 * Math.max(0, Math.min(1, (cam.position.distanceTo(group.position) - 30) / 90)); };
  group.visible = false; group.scale.setScalar(SIZE); scene.add(group);
  loadModel('/static/models/iss/iss.gltf').then(model => {
    model.traverse(o => {
      if (o.name === 'wings') wings = o;
      if (o.isMesh && !paints.some(p => p.m === o.material)) { o.material.side = THREE.DoubleSide; if (o.material.map) o.material.map.anisotropy = 8; paints.push({ m: o.material, c: o.material.color.clone() }); }
    });
    group.add(model); ready = true;
  }).catch(err => console.warn('space station model not loaded:', err));

  const at = (p, out) => out.copy(dirOf(p.flat, p.lon)).multiplyScalar(R * (1 + p.km / 6371));
  function update() {
    const orbit = weather.station; group.visible = !!(ready && orbit);
    if (!group.visible) return;
    const t = weather.time;
    place = locate(orbit, t); at(place, group.position); at(locate(orbit, t + 2), next);
    up.copy(group.position).normalize(); forward.copy(next).sub(group.position).addScaledVector(up, -up.dot(next) + up.dot(group.position)).normalize(); side.crossVectors(up, forward);
    group.quaternion.setFromRotationMatrix(m.makeBasis(side, up, forward));
    // the big wings turn around the long beam to face the Sun
    if (wings) wings.rotation.x = Math.atan2(sun.value.dot(forward), sun.value.dot(up));
    // no sunlight in the Earth's shadow, over a third of every 93-minute round; a little light stays, so it can be seen passing
    const along = group.position.dot(sun.value), off = s.copy(group.position).addScaledVector(sun.value, -along).length() / R;
    const k = along > 0 ? 1 : 0.42 + 0.58 * Math.max(0, Math.min(1, (off - 0.985) / 0.02));
    if (Math.abs(k - lit) > 0.004) { lit = k; for (const p of paints) p.m.color.copy(p.c).multiplyScalar(k); }
  }
  return { update, position: group.position, forward, side, get shown() { return group.visible; },
    get lat() { return place.lat; }, get lon() { return place.lon; }, get km() { return place.km; }, get lit() { return lit; } };
}
