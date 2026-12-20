/* Golden Dome threat map: the sky behind the globe.
   A full-page canvas under the globe canvas, drawn with a camera that matches the globe camera exactly, so the
   stars line up across the whole screen (the globe only covers the middle of it).
   - The ~45 brightest stars are real, at approximate J2000 positions (Orion, the Big Dipper, Cassiopeia,
     the Southern Cross...). Fainter stars and the Milky Way are generated, but laid along the real galactic
     plane, with the bright bulge toward Sagittarius.
   - The sky turns with sidereal time, so the stars sit where they really are over the Earth right now.
   - The Sun is drawn where it really is; the Earth hides it most of the time. */

// name, RA deg, Dec deg, magnitude, B-V colour index
const BRIGHT = [
  ['Sirius', 101.29, -16.72, -1.46, 0.00], ['Canopus', 95.99, -52.70, -0.74, 0.15], ['Arcturus', 213.92, 19.18, -0.05, 1.23],
  ['Vega', 279.23, 38.78, 0.03, 0.00], ['Capella', 79.17, 46.00, 0.08, 0.80], ['Rigel', 78.63, -8.20, 0.13, -0.03],
  ['Procyon', 114.83, 5.22, 0.34, 0.42], ['Betelgeuse', 88.79, 7.41, 0.50, 1.85], ['Achernar', 24.43, -57.24, 0.46, -0.16],
  ['Hadar', 210.96, -60.37, 0.61, -0.23], ['Altair', 297.70, 8.87, 0.77, 0.22], ['Acrux', 186.65, -63.10, 0.77, -0.24],
  ['Aldebaran', 68.98, 16.51, 0.86, 1.54], ['Antares', 247.35, -26.43, 0.96, 1.83], ['Spica', 201.30, -11.16, 0.97, -0.23],
  ['Pollux', 116.33, 28.03, 1.14, 1.00], ['Fomalhaut', 344.41, -29.62, 1.16, 0.09], ['Deneb', 310.36, 45.28, 1.25, 0.09],
  ['Mimosa', 191.93, -59.69, 1.25, -0.23], ['Regulus', 152.09, 11.97, 1.35, -0.11], ['Castor', 113.65, 31.89, 1.58, 0.03],
  ['Gacrux', 187.79, -57.11, 1.59, 1.60], ['Shaula', 263.40, -37.10, 1.62, -0.22], ['Bellatrix', 81.28, 6.35, 1.64, -0.22],
  ['Alnilam', 84.05, -1.20, 1.69, -0.18], ['Alnitak', 85.19, -1.94, 1.77, -0.21], ['Mintaka', 83.00, -0.30, 2.23, -0.22],
  ['Saiph', 86.94, -9.67, 2.09, -0.18], ['Polaris', 37.95, 89.26, 1.98, 0.60], ['Dubhe', 165.93, 61.75, 1.79, 1.07],
  ['Merak', 165.46, 56.38, 2.37, 0.03], ['Phecda', 178.46, 53.69, 2.44, 0.00], ['Megrez', 183.86, 57.03, 3.31, 0.08],
  ['Alioth', 193.51, 55.96, 1.77, -0.02], ['Mizar', 200.98, 54.93, 2.27, 0.02], ['Alkaid', 206.89, 49.31, 1.86, -0.10],
  ['Schedar', 10.13, 56.54, 2.24, 1.17], ['Caph', 2.29, 59.15, 2.28, 0.34], ['Gamma Cas', 14.18, 60.72, 2.15, -0.15],
  ['Ruchbah', 21.45, 60.24, 2.68, 0.13], ['Segin', 28.60, 63.67, 3.35, -0.15], ['Alhena', 99.43, 16.40, 1.93, 0.00],
  ['Elnath', 81.57, 28.61, 1.65, -0.13], ['Kaus Australis', 276.04, -34.38, 1.85, -0.03], ['Peacock', 306.41, -56.74, 1.94, -0.20]
];

const NOISE = `
  float hash(vec3 p){ p = fract(p * 0.3183099 + .1); p *= 17.0; return fract(p.x * p.y * p.z * (p.x + p.y + p.z)); }
  float noise(vec3 x){ vec3 i = floor(x), f = fract(x); f = f * f * (3.0 - 2.0 * f);
    return mix(mix(mix(hash(i), hash(i + vec3(1,0,0)), f.x), mix(hash(i + vec3(0,1,0)), hash(i + vec3(1,1,0)), f.x), f.y),
               mix(mix(hash(i + vec3(0,0,1)), hash(i + vec3(1,0,1)), f.x), mix(hash(i + vec3(0,1,1)), hash(i + vec3(1,1,1)), f.x), f.y), f.z); }
  float fbm(vec3 p){ float s = 0.0, a = 0.5; for (int i = 0; i < 6; i++) { s += a * noise(p); p = p * 2.03 + 11.7; a *= 0.5; } return s; }`;

function mulberry32(a) {
  return () => { a |= 0; a = (a + 0x6D2B79F5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
// B-V colour index -> star colour (blue-white hot stars ... orange-red cool giants)
const BV = [[-0.3, [0.62, 0.72, 1.0]], [0.0, [0.80, 0.86, 1.0]], [0.4, [1.0, 0.98, 0.95]], [0.8, [1.0, 0.91, 0.76]],
            [1.2, [1.0, 0.80, 0.60]], [1.9, [1.0, 0.66, 0.42]]];
function bvRgb(bv) {
  for (let i = 1; i < BV.length; i++) {
    if (bv <= BV[i][0]) {
      const [x0, a] = BV[i - 1], [x1, b] = BV[i], k = Math.max(0, (bv - x0) / (x1 - x0));
      return a.map((v, j) => v + (b[j] - v) * k);
    }
  }
  return BV[BV.length - 1][1];
}

export function createSky(THREE, world, globeEl, { pixelRatio = 1, sunDir, moon } = {}) {
  const canvas = document.createElement('canvas');
  canvas.id = 'sky';
  Object.assign(canvas.style, { position: 'fixed', left: '0', top: '0', width: '100%', height: '100%', pointerEvents: 'none' });
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: false, alpha: false, powerPreference: 'high-performance' });
  document.body.prepend(canvas);
  renderer.setPixelRatio(pixelRatio);
  renderer.setClearColor(0x000000, 1);
  const scene = new THREE.Scene();
  const cam = new THREE.PerspectiveCamera(50, 1, 0.5, 400);
  const sky = new THREE.Group();          // celestial frame: turned by sidereal time
  scene.add(sky);

  // RA/Dec -> a direction in the globe's own (Earth-fixed) frame, as if RA were longitude at sidereal time 0
  const dir = (ra, dec) => { const c = world.getCoords(dec, ra, 0); return new THREE.Vector3(c.x, c.y, c.z).normalize(); };
  const G = dir(192.859, 27.128);                                   // north galactic pole
  const C = dir(266.405, -28.936); C.addScaledVector(G, -C.dot(G)).normalize();   // galactic centre (Sagittarius)
  const Y = dir(317.85, 48.33); Y.addScaledVector(G, -Y.dot(G)).addScaledVector(C, -Y.dot(C)).normalize();  // l = 90 (Cygnus)

  // ---- stars
  const rnd = mulberry32(19620);
  const gauss = () => Math.sqrt(-2 * Math.log(1 - rnd())) * Math.cos(2 * Math.PI * rnd());
  const pos = [], col = [], size = [];
  const add = (v, mag, bv) => {
    const f = Math.pow(10, -0.4 * (mag - 6.5));                    // flux relative to a mag 6.5 star
    const a = Math.min(1, 0.32 + 0.68 * Math.min(1, f / 25));
    const c = bvRgb(bv);
    pos.push(v.x * 100, v.y * 100, v.z * 100);
    col.push(c[0] * a, c[1] * a, c[2] * a);
    size.push(Math.min(8, 1.9 + 0.3 * Math.sqrt(f)));
  };
  for (const [, ra, dec, mag, bv] of BRIGHT) add(dir(ra, dec), mag, bv);
  const lo = Math.pow(10, 0.47 * 3.2), hi = Math.pow(10, 0.47 * 7.2);
  const tmp = new THREE.Vector3();
  for (let i = 0; i < 11000; i++) {
    const mag = Math.log10(lo + rnd() * (hi - lo)) / 0.47;          // star counts rise ~3x per magnitude
    if (rnd() < 0.55) {                                             // along the Milky Way
      const l = rnd() < 0.5 ? gauss() * 0.9 : (rnd() * 2 - 1) * Math.PI;
      const b = (rnd() < 0.5 ? -1 : 1) * -Math.log(1 - rnd()) * 0.16;
      tmp.copy(C).multiplyScalar(Math.cos(b) * Math.cos(l)).addScaledVector(Y, Math.cos(b) * Math.sin(l)).addScaledVector(G, Math.sin(b));
    } else {
      tmp.randomDirection();
    }
    const r = rnd();
    const bv = (r < 0.08 ? -0.2 : r < 0.28 ? 0.1 : r < 0.58 ? 0.5 : r < 0.83 ? 0.9 : 1.4) + (rnd() - 0.5) * 0.3;
    add(tmp, mag, bv);
  }
  const sg = new THREE.BufferGeometry();
  sg.setAttribute('position', new THREE.Float32BufferAttribute(pos, 3));
  sg.setAttribute('color', new THREE.Float32BufferAttribute(col, 3));
  sg.setAttribute('size', new THREE.Float32BufferAttribute(size, 1));
  const stars = new THREE.Points(sg, new THREE.ShaderMaterial({
    uniforms: { uPR: { value: pixelRatio } },
    transparent: true, depthTest: false, depthWrite: false, blending: THREE.AdditiveBlending,
    vertexShader: `
      attribute float size; attribute vec3 color; uniform float uPR; varying vec3 vC;
      void main(){ vC = color; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); gl_PointSize = size * uPR; }`,
    fragmentShader: `
      varying vec3 vC;
      void main(){ vec2 c = gl_PointCoord - 0.5; float r2 = dot(c, c) * 4.0;
        float a = exp(-r2 * 6.0) + 0.12 * exp(-r2 * 1.5);
        gl_FragColor = vec4(vC * a, 1.0);
        #include <colorspace_fragment>
      }`
  }));
  stars.frustumCulled = false; stars.renderOrder = 2;
  sky.add(stars);

  // ---- Milky Way: baked once into a texture on the GPU, then wrapped on a sphere around the camera
  const rt = new THREE.WebGLRenderTarget(2048, 1024, { type: THREE.HalfFloatType, depthBuffer: false });
  const bake = new THREE.Mesh(new THREE.PlaneGeometry(2, 2), new THREE.ShaderMaterial({
    uniforms: { uG: { value: G }, uC: { value: C }, uY: { value: Y } },
    depthTest: false, depthWrite: false,
    vertexShader: 'varying vec2 vUv; void main(){ vUv = uv; gl_Position = vec4(position.xy, 0.0, 1.0); }',
    fragmentShader: `
      uniform vec3 uG, uC, uY; varying vec2 vUv;
      ${NOISE}
      void main(){
        // the same mapping THREE.SphereGeometry uses for its uv
        float phi = vUv.x * 6.2831853, th = (1.0 - vUv.y) * 3.14159265;
        vec3 d = vec3(-cos(phi) * sin(th), cos(th), sin(phi) * sin(th));
        float b = asin(clamp(dot(d, uG), -1.0, 1.0)), l = atan(dot(d, uY), dot(d, uC));
        float n = fbm(d * 5.0), n2 = fbm(d * 16.0 + 3.1);
        float band = exp(-pow(b / (0.13 + 0.05 * n), 2.0)) * (0.35 + 0.65 * exp(-pow(l / 1.3, 2.0)));
        float bulge = exp(-(l * l / 0.07 + b * b / 0.025));
        float glow = band * (0.15 + 2.2 * pow(n * n2 * 1.6, 1.6)) + bulge * 1.1;
        float lane = smoothstep(0.40, 0.70, fbm(d * 9.0 + 7.0)) * exp(-pow(b / 0.045, 2.0)) * exp(-pow(l / 1.6, 2.0));
        glow *= 1.0 - 0.8 * lane;                                                    // the dark rift / dust lanes
        vec3 c = mix(vec3(0.55, 0.62, 0.80), vec3(1.0, 0.84, 0.64), clamp(bulge * 1.6 + 0.2 * n, 0.0, 1.0));
        c += vec3(0.55, 0.25, 0.35) * smoothstep(0.62, 0.8, n2) * band * 0.4;         // faint pink nebulae
        gl_FragColor = vec4(c * glow * 0.09, 1.0);
      }`
  }));
  const bakeScene = new THREE.Scene(); bakeScene.add(bake); bake.frustumCulled = false;
  renderer.setRenderTarget(rt); renderer.render(bakeScene, new THREE.OrthographicCamera(-1, 1, 1, -1, 0, 1)); renderer.setRenderTarget(null);
  bake.geometry.dispose(); bake.material.dispose();
  const milky = new THREE.Mesh(new THREE.SphereGeometry(150, 96, 48),
    new THREE.MeshBasicMaterial({ map: rt.texture, side: THREE.BackSide, depthTest: false, depthWrite: false }));
  milky.renderOrder = 1; milky.frustumCulled = false;
  sky.add(milky);

  // ---- the Sun: a small white disc and a soft glow (the Earth in the globe canvas hides it when it is behind)
  const glow = (() => {
    const c = document.createElement('canvas'); c.width = c.height = 256;
    const g = c.getContext('2d'), grd = g.createRadialGradient(128, 128, 0, 128, 128, 128);
    grd.addColorStop(0, 'rgba(255,255,255,1)'); grd.addColorStop(0.06, 'rgba(255,250,235,.95)');
    grd.addColorStop(0.15, 'rgba(255,225,180,.35)'); grd.addColorStop(0.45, 'rgba(255,200,150,.07)'); grd.addColorStop(1, 'rgba(255,190,140,0)');
    g.fillStyle = grd; g.fillRect(0, 0, 256, 256);
    const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; return t;
  })();
  const sun = new THREE.Sprite(new THREE.SpriteMaterial({ map: glow, blending: THREE.AdditiveBlending, depthTest: false, depthWrite: false }));
  sun.scale.setScalar(26); sun.renderOrder = 3;
  scene.add(sun);

  // ---- the Moon: its seas and brightest craters at their real places on the near side, which always faces the Earth
  let ball = null;
  if (moon && sunDir) {
    const spot = (lon, lat, r, v) => { const a = Math.PI / 180; return `s += ${v.toFixed(2)} * smoothstep(${Math.cos(r * 1.35 * a).toFixed(5)}, ${Math.cos(r * 0.65 * a).toFixed(5)}, dot(q, vec3(${[Math.sin(lon * a) * Math.cos(lat * a), Math.sin(lat * a), Math.cos(lon * a) * Math.cos(lat * a)].map(x => x.toFixed(4)).join(', ')})));`; };
    const SEAS = [[-16, 33, 18], [17, 28, 11], [31, 9, 13], [59, 17, 7], [51, -8, 10], [35, -15, 5], [-17, -21, 11], [-39, -24, 6], [-57, 18, 17], [-48, -2, 13],
      [-23, -10, 7], [0, 56, 6], [-22, 57, 6], [22, 55, 6], [4, 13, 5]];
    const RAYS = [[-11, -43, 5, 0.40], [-11, -43, 16, 0.10], [-20, 10, 3.5, 0.35], [-38, 8, 2.5, 0.30], [-47, 24, 2, 0.45]];
    ball = new THREE.Mesh(new THREE.SphereGeometry(110 * Math.tan(0.259 * 5.0 * Math.PI / 180), 48, 32), new THREE.ShaderMaterial({
      uniforms: { uSun: { value: sunDir } }, depthTest: false, depthWrite: false, transparent: true,
      vertexShader: 'varying vec3 vQ; varying vec3 vN; void main(){ vQ = normalize(position); vN = normalize(mat3(modelMatrix) * position); gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }',
      fragmentShader: `
        uniform vec3 uSun; varying vec3 vQ; varying vec3 vN;
        ${NOISE}
        void main(){
          vec3 q = normalize(vQ + (vec3(fbm(vQ * 5.0), fbm(vQ * 5.0 + 9.0), fbm(vQ * 5.0 + 21.0)) - 0.5) * 0.22);
          float s = 0.0;
          ${SEAS.map(([a, b, r]) => spot(a, b, r, 1)).join('\n          ')}
          float sea = min(s, 1.0); s = 0.0;
          ${RAYS.map(([a, b, r, v]) => spot(a, b, r, v)).join('\n          ')}
          float tone = mix(0.62, 0.26, sea) * (0.82 + 0.36 * fbm(vQ * 14.0)) + s * 0.6;
          float l = dot(normalize(vN), uSun);
          vec3 c = vec3(1.0, 0.975, 0.93) * tone * (pow(max(l, 0.0), 0.55) * 1.25) + vec3(0.010, 0.013, 0.019) * tone;    // sunlight, and a little earthshine
          gl_FragColor = vec4(c, 1.0);
          #include <colorspace_fragment>
        }`
    }));
    ball.renderOrder = 5; ball.frustumCulled = false; scene.add(ball);
  }
  const _m = new THREE.Vector3(), _x = new THREE.Vector3(), _y = new THREE.Vector3(), _z = new THREE.Vector3(), _f = new THREE.Matrix4();

  // ---- sidereal rotation: a star at RA a sits over longitude a - GMST
  const s = Math.sign(new THREE.Vector3().crossVectors(dir(0, 0), dir(90, 0)).y) || 1;
  function sidereal() {
    const n = Date.now() / 86400000 + 2440587.5 - 2451545.0;
    const gmst = ((280.46061837 + 360.98564736629 * n) % 360 + 360) % 360;
    sky.rotation.y = s * (-gmst) * Math.PI / 180;
  }
  sidereal(); setInterval(sidereal, 30000);

  // ---- per frame: copy the globe camera's orientation; widen the projection to cover the whole page, with the
  // globe canvas's centre as the optical axis and the same pixels per radian
  let W = 0, H = 0, rect = null;
  const measure = () => { rect = globeEl.getBoundingClientRect(); };
  window.addEventListener('resize', measure); measure();
  function render() {
    const w = window.innerWidth, h = window.innerHeight;
    if (w !== W || h !== H) { W = w; H = h; renderer.setSize(W, H, false); measure(); }
    const mc = world.camera();
    const near = cam.near, k = 2 * near * Math.tan(mc.fov * Math.PI / 360) / rect.height;
    const cx = rect.left + rect.width / 2, cy = rect.top + rect.height / 2;
    cam.projectionMatrix.makePerspective((0 - cx) * k, (W - cx) * k, cy * k, (cy - H) * k, near, cam.far);
    cam.projectionMatrixInverse.copy(cam.projectionMatrix).invert();
    cam.quaternion.copy(mc.quaternion);
    cam.updateMatrixWorld(true);
    if (sunDir) sun.position.copy(sunDir).multiplyScalar(120);
    if (ball) {
      ball.position.copy(_m.copy(moon.pos).sub(mc.position).normalize().multiplyScalar(110));
      _z.copy(moon.dir).negate(); _x.set(0, 1, 0).cross(_z).normalize(); _y.crossVectors(_z, _x);
      ball.quaternion.setFromRotationMatrix(_f.makeBasis(_x, _y, _z));
    }
    renderer.render(scene, cam);
  }
  return { render, canvas };
}
