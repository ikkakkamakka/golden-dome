/* Golden Dome threat map: the real sky. Live clouds, the aurora forecast, and where the Moon is.
   The numbers come from this map's own server (/api/sky), which gets redrawn pictures from gd_sky.py: the browser never
   contacts an outside service. Whatever is missing or too old is simply not shown (clouds: NASA's still photo is used). */
const rad = Math.PI / 180;
const CLOUDS_MAX = 13 * 3600, AURORA_MAX = 3 * 3600, STATION_MAX = 5 * 86400, KP_MAX = 12 * 3600, LIGHTNING_MAX = 5400, SNOW_MAX = 8 * 86400;       // seconds before a reading is too old to show

// The Moon's direction over the rotating Earth (main terms of the lunar theory, good to about 0.3 degrees), its distance in
// Earth radii and how much of it is lit.
export function moonNow(d = new Date()) {
  const n = d.getTime() / 86400000 + 2440587.5 - 2451545.0, sin = x => Math.sin(x * rad), cos = x => Math.cos(x * rad);
  const L = 218.316 + 13.176396 * n, M = 134.963 + 13.064993 * n, F = 93.272 + 13.229350 * n;
  const D = 297.850 + 12.190749 * n, Ms = 357.529 + 0.98560028 * n;
  const lon = L + 6.289 * sin(M) - 1.274 * sin(M - 2 * D) + 0.658 * sin(2 * D) + 0.214 * sin(2 * M) - 0.186 * sin(Ms) - 0.114 * sin(2 * F);
  const lat = 5.128 * sin(F) + 0.281 * sin(M + F) - 0.278 * sin(F - M) - 0.173 * sin(F - 2 * D);
  const eps = 23.439 - 4e-7 * n;
  const x = cos(lat) * cos(lon), y = cos(eps) * cos(lat) * sin(lon) - sin(eps) * sin(lat), z = sin(eps) * cos(lat) * sin(lon) + cos(eps) * sin(lat);
  const ra = Math.atan2(y, x) / rad, gmst = (280.46061837 + 360.98564736629 * n) % 360;
  const sun = 280.460 + 0.9856474 * n + 1.915 * sin(Ms) + 0.020 * sin(2 * Ms);
  const apart = ((lon - sun) % 360 + 360) % 360;                                 // 0 new, 180 full
  return { lat: Math.asin(z) / rad, lng: ((ra - gmst) % 360 + 540) % 360 - 180,
    dist: 60.2666 - 3.2776 * cos(M) - 0.5807 * cos(2 * D - M) - 0.4632 * cos(2 * D), apart, lit: (1 - cos(apart) * cos(lat)) / 2 };
}
export function phaseName(a) {
  return a < 8 || a > 352 ? 'NEW MOON' : a < 82 ? 'WAXING CRESCENT' : a < 98 ? 'FIRST QUARTER' : a < 172 ? 'WAXING GIBBOUS' :
    a < 188 ? 'FULL MOON' : a < 262 ? 'WANING GIBBOUS' : a < 278 ? 'LAST QUARTER' : 'WANING CRESCENT';
}

const AURORA_VERT = `
  varying vec3 vP; varying vec3 vW;
  void main(){ vP = normalize(position); vec4 w = modelMatrix * vec4(position, 1.0); vW = w.xyz; gl_Position = projectionMatrix * viewMatrix * w; }`;

/* Lightning. Where it strikes is real: the places gd_lightning.py found in the last satellite and ground-station reports.
   Those reports are a few minutes old and count strikes rather than time them, so the moment of each flash is ours. India,
   central Asia and the far south have no report and stay dark. */
export const BOLTS = 10;
const flicker = (s, two, three) => s < 0 ? 0 : Math.exp(-s * 16) + (two && s > 0.13 ? 0.7 * Math.exp(-(s - 0.13) * 13) : 0) + (three && s > 0.30 ? 0.5 * Math.exp(-(s - 0.30) * 9) : 0);
export function createLightning(THREE, { sun, dirOf, eye, uniform }) {
  let storms = [], count = 0;
  const live = [], side = new THREE.Vector3();
  return {
    get storms() { return storms; }, get flashes() { return count; },
    set(cells) { storms = cells.map(([lat, lon, n]) => ({ dir: dirOf(lat, lon), n, size: 0.004 + 0.0006 * Math.min(12, n) })); },
    update(dt, k) {
      if (k > 0.01 && storms.length) {
        const e = eye(), near = e.length();                        // only storms that can be seen: this side of the globe, and in the dark
        let sum = 0;
        for (const s of storms) { s.w = s.dir.dot(e) / near > 0.3 && s.dir.dot(sun.value) < -0.02 ? s.n : 0; sum += s.w; }
        if (live.length < BOLTS && Math.random() < dt * Math.min(5, sum * 0.016)) {
          let x = Math.random() * sum, s = null;
          for (s of storms) if ((x -= s.w) < 0) break;
          const dir = s.dir.clone().add(side.randomDirection().multiplyScalar(s.size)).normalize();
          live.push({ dir, t: 0, b: (0.35 + 0.65 * Math.random()) * (0.6 + 0.4 * Math.min(1, s.n / 15)), two: Math.random() < 0.7, three: Math.random() < 0.35 });
          count++;
        }
      }
      for (let i = live.length - 1; i >= 0; i--) if ((live[i].t += dt) > 0.75) live.splice(i, 1);
      for (let i = 0; i < BOLTS; i++) {
        const f = live[i], u = uniform.value[i];
        if (f) u.set(f.dir.x, f.dir.y, f.dir.z, k * f.b * flicker(f.t, f.two, f.three)); else u.w = 0;
      }
    }
  };
}

export function createWeather(THREE, { R, scene, sun, time, noise, live, dirOf, eye, bolts, snow, rain }) {
  // ---- aurora: for each pixel, add up the glow along the line of sight through a layer above the air. Green below and
  // red-violet on top, only where the forecast has it and only in the dark.
  const LOW = 1.009, TOP = 1.043, group = new THREE.Group(), blank = new THREE.DataTexture(new Uint8Array([0, 0, 0, 255]), 1, 1);
  blank.needsUpdate = true;
  const tex = { value: blank }, k = { value: 0 };
  const mat = new THREE.ShaderMaterial({
    uniforms: { uMap: tex, uK: k, uSun: sun, uTime: time },
    transparent: true, depthWrite: false, blending: THREE.CustomBlending, blendSrc: THREE.OneFactor, blendDst: THREE.OneFactor, vertexShader: AURORA_VERT,
    fragmentShader: `
      uniform sampler2D uMap; uniform float uK, uTime; uniform vec3 uSun; varying vec3 vP; varying vec3 vW;
      ${noise}
      vec3 glow(vec3 p){
        float r = length(p); vec3 d = p / r; float h = (r - ${LOW.toFixed(4)}) / ${(TOP - LOW).toFixed(4)};
        float v = textureLod(uMap, vec2((degrees(atan(d.x, d.z)) + 180.5) / 360.0, (degrees(asin(clamp(d.y, -1.0, 1.0))) + 90.5) / 181.0), 0.0).r;
        float night = 1.0 - smoothstep(-0.16, 0.04, dot(d, uSun));
        if (v < 0.02 || night < 0.004 || h < 0.0) return vec3(0.0);
        vec3 q = d * 11.0 + vec3(noise(d * 8.0 + uTime * 0.02), noise(d * 8.0 + 31.0 - uTime * 0.016), 0.3) * 2.6;
        float n = noise(q) * 0.72 + noise(q * 2.3 + 5.0) * 0.28, fold = 1.0 - abs(2.0 * n - 1.0);   // bright folds of the curtain
        float ray = 0.40 + 0.90 * noise(d * 230.0 + vec3(uTime * 0.25, 0.0, -uTime * 0.2));          // fine upright rays
        float top = 0.35 + 0.65 * noise(q * 0.7 + 40.0);                                             // reaching different heights
        float tall = smoothstep(0.0, 0.10, h) * (1.0 - smoothstep(top * 0.25, top, h));
        float b = smoothstep(0.02, 0.16, v) * (0.09 + 0.90 * smoothstep(0.08, 0.85, v)) * (0.06 + 1.7 * pow(fold, 8.0)) * ray * tall * night;
        return mix(vec3(0.10, 1.0, 0.42), vec3(0.62, 0.14, 0.62), smoothstep(0.22, 0.80, h)) * b;
      }
      void main(){
        vec3 ro = cameraPosition / ${R.toFixed(1)}, rd = normalize(vW - cameraPosition);
        float b = dot(ro, rd), near2 = dot(ro, ro) - b * b, top = ${TOP.toFixed(4)}, low = ${LOW.toFixed(4)};
        float far = sqrt(max(0.0, top * top - near2)), t0 = -b - far, t1 = -b + far;
        if (near2 < 1.0) t1 = -b - sqrt(low * low - near2);                                  // the ground is behind it: stop at the bottom of the layer
        const int N = 26; float ds = (t1 - t0) / float(N);
        float jit = fract(52.9829189 * fract(dot(gl_FragCoord.xy, vec2(0.06711056, 0.00583715))));
        vec3 sum = vec3(0.0);
        for (int i = 0; i < N; i++) sum += glow(ro + rd * (t0 + (float(i) + jit) * ds));
        sum *= ds * 34.0 * uK;
        if (max(sum.r, sum.g) < 0.002) discard;
        sum = 1.0 - exp(-sum * 1.3);
        gl_FragColor = vec4(sum, pow(max(sum.r, max(sum.g, sum.b)), 1.0 / 2.2) * 0.4);      // only as solid as it is bright, so the stars stay visible
        #include <colorspace_fragment>
      }`
  });
  for (const south of [0, 1]) {                                       // from 35 degrees latitude to the pole
    const m = new THREE.Mesh(new THREE.SphereGeometry(R * TOP, 120, 40, 0, Math.PI * 2, south ? Math.PI * 125 / 180 : 0, Math.PI * 55 / 180), mat);
    m.renderOrder = 2; group.add(m);
  }
  group.visible = false; scene.add(group);

  const lightning = createLightning(THREE, { sun, dirOf, eye, uniform: bolts });
  let shownBolts = 0, boltK = 0, shownSnow = 0, shownRain = '', rainFor = 0;
  let data = null, skew = 0, shownClouds = 0, shownAurora = 0, grid = null, wantClouds = 0, wantAurora = 0, testing = null;
  const now = () => Date.now() / 1000 + skew, fresh = (at, max) => at > 0 && now() - at < max;
  const loader = new THREE.TextureLoader();
  const load = (url, w, h) => new Promise((ok, no) => loader.load(url, t => {
    if (t.image.width !== w || t.image.height !== h) { t.dispose(); no(new Error('wrong size')); return; }
    t.wrapS = THREE.RepeatWrapping; ok(t);
  }, undefined, no));
  function read(img) {                                                // the forecast as numbers, to find where it is brightest
    const c = document.createElement('canvas'); c.width = 360; c.height = 181;
    const x = c.getContext('2d', { willReadFrequently: true }); x.drawImage(img, 0, 0);
    const d = x.getImageData(0, 0, 360, 181).data, out = new Uint8Array(360 * 181);
    for (let i = 0; i < out.length; i++) out[i] = d[i * 4];
    return out;
  }
  async function poll() {
    try {
      const r = await fetch('/api/sky', { cache: 'no-store' });
      if (!r.ok) return;
      const s = await r.json();
      data = s; skew = s.now - Date.now() / 1000;
      if (s.lightning && s.lightning.at !== shownBolts) { lightning.set(s.lightning.cells); shownBolts = s.lightning.at; }
      if (s.clouds && s.clouds !== shownClouds) {
        const t = await load('/sky/clouds.png?t=' + s.clouds, 2048, 1024), old = live.tex.value;
        live.tex.value = t; shownClouds = s.clouds; if (old !== blank) old.dispose();
      }
      if (s.rain && s.rain.join() !== shownRain) {
        const t = await load('/sky/rain.png?t=' + s.rain.join('-'), 2048, 1024), old = rain.tex.value;
        rain.tex.value = t; shownRain = s.rain.join(); rainFor = s.rain[0]; if (old !== blank) old.dispose();
      }
      if (s.snow && s.snow !== shownSnow) {
        const t = await load('/sky/snow.png?t=' + s.snow, 2048, 1024), old = snow.tex.value;
        snow.tex.value = t; shownSnow = s.snow; if (old !== blank) old.dispose();
      }
      if (s.aurora && s.aurora !== shownAurora && !testing) {
        const t = await load('/sky/aurora.png?t=' + s.aurora, 360, 181), old = tex.value;
        tex.value = t; grid = read(t.image); shownAurora = s.aurora; if (old !== blank) old.dispose();
      }
    } catch (err) { console.warn('sky data:', err.message || err); }
  }
  live.tex.value = blank; snow.tex.value = blank; rain.tex.value = blank;
  poll(); setInterval(poll, 300000);

  function update(dt) {
    wantClouds = shownClouds && fresh(shownClouds, CLOUDS_MAX) ? 1 : 0;
    wantAurora = testing || shownAurora && fresh(shownAurora, AURORA_MAX) ? 1 : 0;
    const go = (u, to) => { u.value += Math.max(-dt / 4, Math.min(dt / 4, to - u.value)); };
    go(snow.k, shownSnow && fresh(shownSnow, SNOW_MAX) ? 1 : 0);
    go(rain.k, wantClouds && rainFor === shownClouds ? 1 : 0);         // only with the clouds it belongs to
    go(live.k, wantClouds); go(k, wantAurora);
    boltK += Math.max(-dt / 4, Math.min(dt / 4, (shownBolts && fresh(shownBolts, LIGHTNING_MAX) ? 1 : 0) - boltK));
    lightning.update(dt, boltK);
    group.visible = k.value > 0.001;
  }
  // the brightest place that is in the dark, in the north or else the south: what the quiet tour goes to look at
  function peak() {
    if (!grid || !wantAurora) return null;
    let best = null;
    for (let y = 8; y < 173; y += 1) for (let x = 0; x < 360; x += 3) {
      const v = grid[y * 360 + x]; if (v < 10) continue;
      const lat = 90 - y, d = dirOf(lat, x - 180), dark = -d.dot(sun.value);
      if (dark < 0.12) continue;
      const score = v * (lat > 0 ? 1.25 : 1);
      if (!best || score > best.score) best = { score, lat, dir: d, percent: Math.round(v / 2.55) };
    }
    return best;
  }
  return { update, peak, lightning,
    get time() { return now(); },
    get station() { return data && Array.isArray(data.station) && fresh(data.station[0], STATION_MAX) ? data.station : null; },
    get cloudAge() { return wantClouds ? now() - shownClouds : null; },
    get kp() { return testing ? testing.kp : data && typeof data.kp === 'number' && fresh(data.kp_at, KP_MAX) ? data.kp : null; },
    // preview only: a made-up strong storm
    test(kp) {
      if (testing) { testing = null; shownAurora = 0; poll(); return false; }
      testing = { kp }; const px = new Uint8Array(360 * 181 * 4); grid = new Uint8Array(360 * 181);
      for (let y = 0; y < 181; y++) for (let x = 0; x < 360; x++) {
        const lat = 90 - y, lon = x - 180, mag = Math.asin(Math.sin(lat * rad) * Math.sin(80.7 * rad) + Math.cos(lat * rad) * Math.cos(80.7 * rad) * Math.cos((lon + 72.7) * rad)) / rad;
        const v = Math.round(235 * Math.exp(-(((Math.abs(mag) - 63) / 5.5) ** 2))); grid[y * 360 + x] = v;
        const i = ((180 - y) * 360 + x) * 4; px[i] = px[i + 1] = px[i + 2] = v; px[i + 3] = 255;
      }
      const t = new THREE.DataTexture(px, 360, 181); t.magFilter = t.minFilter = THREE.LinearFilter; t.wrapS = THREE.RepeatWrapping; t.needsUpdate = true;
      tex.value = t; return true;
    } };
}
export const kpText = kp => kp === null ? '' : `KP ${Math.round(kp)} · ${kp < 3.67 ? 'QUIET' : kp < 4.67 ? 'ACTIVE' : 'SOLAR STORM G' + Math.max(1, Math.min(5, Math.round(kp) - 4))}`;
