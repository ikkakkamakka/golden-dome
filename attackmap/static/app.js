/* Golden Dome threat map: polls /api/events; each new attack flies in as a missile and is
   shot down by an interceptor from the dome over home. */
import * as THREE from '/static/vendor/three.module.min.js';
import { createPostFX } from '/static/postfx.js';
import { createSky } from '/static/sky.js';
import { createCard } from '/static/card.js';
import { createHealth } from '/static/health.js';
import { startAutoScroll } from '/static/scroll.js';
import { createRecap } from '/static/recap.js';
import { createDamage, gapUniform, GAP_GLSL } from '/static/damage.js';
import { createTracers, createOrbital, createCountdown, createHeat, createJets, createStrike, createModels, createLauncher, createTour, createReplay, HEAT_GLSL } from '/static/weapons.js';
import { createWeather, moonNow, phaseName, kpText } from '/static/weather.js';
import { createSites } from '/static/sites.js';
import { createStation } from '/static/station.js';
import { createTraffic } from '/static/traffic.js';
import { createDuel } from '/static/duel.js';
import { GLTFLoader } from '/static/vendor/three/loaders/GLTFLoader.js';

const TZ = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';   // this screen's own time zone
const TZ_ABBR = (new Intl.DateTimeFormat('en-US', { timeZone: TZ, timeZoneName: 'short' }).formatToParts(new Date()).find(p => p.type === 'timeZoneName') || {}).value || '';
const POLL_MS = 3000;
const FEED_LIMIT = 16;
const MAX_FLYING = 28;          // missiles in the air at once
const LAUNCH_GAP_MS = 320;      // stagger bursts
const TRACER_GAP_MS = 130;      // tracer bursts are light, so they can follow each other faster
// Muted for the iMac's bright wide-gamut panel. Keep in step with the CSS variables in style.css.
const COLORS = { neighbor: '#9cc463', blocked: '#5aaed0', ids: '#d48a4c', auth: '#c472ad', critical: '#d9505b', out: '#8f82cc', alert: '#cfae5a', edge: '#c6ccd6' };
const RGB = Object.fromEntries(Object.entries(COLORS).map(([k, h]) =>
  [k, [1, 3, 5].map(i => parseInt(h.slice(i, i + 2), 16)).join(',')]));
const GOLD = '#d2b056';
const SILVER = '#c6ccd6';
// Sizes as a fraction of the globe radius. 0.04 ≈ a 250 km radius: about the size of a small state, centred on home.
const DOME_SIZE = 0.04;
const SHIELD_SIZE = 0.17;
const HIT_SCALE = 0.7;          // explosions on the smaller dome are scaled down to match
// Layer filter: all | home (reached the router/PC/servers) | edge (stopped by Cloudflare before reaching home).
// Pick with ?layer=home, the buttons in the header, or keys 1 / 2 / 3.
const LAYERS = ['all', 'home', 'edge'];
let layer = (() => {
  const q = new URLSearchParams(location.search).get('layer');
  if (LAYERS.includes(q)) return q;
  try { const s = localStorage.getItem('gd-layer'); if (LAYERS.includes(s)) return s; } catch (err) { /* private mode */ }
  return 'all';
})();
const layerOf = e => e.layer || 'home';
const shown = e => layer === 'all' || layerOf(e) === layer;
const PORTS = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 81: 'HTTP-alt', 110: 'POP3', 111: 'RPC',
  123: 'NTP', 135: 'MS-RPC', 137: 'NetBIOS', 139: 'NetBIOS', 143: 'IMAP', 161: 'SNMP', 389: 'LDAP', 443: 'HTTPS',
  445: 'SMB', 465: 'SMTPS', 502: 'Modbus', 554: 'RTSP', 587: 'SMTP', 623: 'IPMI', 993: 'IMAPS', 995: 'POP3S',
  1080: 'SOCKS', 1433: 'MSSQL', 1521: 'Oracle', 1723: 'PPTP', 1883: 'MQTT', 1900: 'SSDP', 2222: 'SSH-alt',
  2323: 'Telnet-alt', 2375: 'Docker', 3306: 'MySQL', 3389: 'RDP', 4444: 'Metasploit', 5060: 'SIP', 5222: 'XMPP',
  5432: 'Postgres', 5555: 'ADB', 5900: 'VNC', 5985: 'WinRM', 6379: 'Redis', 6443: 'Kubernetes', 7547: 'TR-069',
  8000: 'HTTP-alt', 8080: 'HTTP-proxy', 8081: 'HTTP-alt', 8291: 'MikroTik', 8443: 'HTTPS-alt', 8888: 'HTTP-alt',
  9000: 'HTTP-alt', 9200: 'Elastic', 10000: 'Webmin', 11211: 'Memcached', 27017: 'MongoDB', 32400: 'Plex',
  37215: 'Huawei-RCE', 49152: 'UPnP', 52869: 'UPnP-RCE'
};
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const kindOf = e => (e.dir === 'out' ? 'out' : (COLORS[e.kind] ? e.kind : 'alert'));
const svc = p => (p ? (PORTS[p] ? `${PORTS[p]} ${p}` : `port ${p}`) : '');
const what = e => {
  if (layerOf(e) === 'edge' && e.sig) {          // "block · host/path" -> "BLOCK ▸ host/path"
    const [act, ...rest] = e.sig.split(' · ');
    return rest.length ? `${act.toUpperCase()} ▸ ${rest.join(' · ')}` : e.sig;
  }
  return e.sig ? e.sig.replace(/^(ET|GPL)\s+/, '') : (e.port ? svc(e.port) : e.desc);
};
const place = e => [String(e.city || '').replace(/\s*\(.*?\)/g, ''), e.country].filter(Boolean).join(', ') || 'Unknown location';

let home = { lat: 39.7, lon: -105.0, label: 'GOLDEN DOME' };
let seq = 0, rings = [], origins = new Map(), feed = [], lastOk = 0, booted = false;

// ------------------------------------------------------------------ globe
const world = Globe({ rendererConfig: { antialias: true, alpha: true, powerPreference: 'high-performance' } })($('globe'))
  .backgroundColor('rgba(0,0,0,0)')    /* stars are the page background, so the globe's box has no visible edge */
  .showAtmosphere(false)              /* our own, further down: the library's is an even ring */
  .ringLat(d => d.lat).ringLng(d => d.lng).ringColor(d => t => `rgba(${d.rgb},${Math.max(0, 1 - t)})`)
  .ringMaxRadius(d => d.r).ringPropagationSpeed(d => d.speed).ringRepeatPeriod(d => d.period)
  .pointLat(d => d.lat).pointLng(d => d.lng).pointColor(d => d.color).pointAltitude(d => d.alt)
  .pointRadius(d => d.radius).pointsTransitionDuration(800)
  .htmlLat(d => d.lat).htmlLng(d => d.lng).htmlAltitude(0.012).htmlElement(d => d.el);

const controls = world.controls();
controls.autoRotate = false;   // camera sways around home instead (see frame())
controls.enableZoom = false;
const scene = world.scene();
const R = world.getGlobeRadius ? world.getGlobeRadius() : 100;
const ORBIT = { min: controls.minDistance, max: controls.maxDistance };   // the zoom limits below apply only while a finger has the globe
controls.zoomSpeed = 0.8; controls.rotateSpeed = 0.5;

const PIXEL_RATIO = Math.min(1.5, window.devicePixelRatio || 1);
world.renderer().setPixelRatio(PIXEL_RATIO);

// Graphics quality: 2 = everything, 1 = lighter bloom and no cloud shadows / focus blur, 0 = no post-processing.
// Starts at 2 and steps down by itself if the screen can't keep up (see watchFps). Force with ?fx=0|1|2.
const FX_FORCED = (() => { const q = new URLSearchParams(location.search).get('fx'); return q === null ? null : Math.max(0, Math.min(2, +q || 0)); })();
let fxQuality = FX_FORCED ?? 2;
let post = null, sky = null;
try { post = createPostFX(THREE, world, { pixelRatio: PIXEL_RATIO }); } catch (err) { console.warn('post-processing off:', err); }
function fit() { const el = $('globe'); world.width(el.clientWidth).height(el.clientHeight); try { fitSmoke(); } catch (err) { /* smoke not built yet */ } }
window.addEventListener('resize', fit); fit();

// ------------------------------------------------------------------ realistic Earth
// Day side is painted from the elevation map (oceans are 0 there) plus latitude climate bands,
// lit by the real sun; the night side shows the city-lights photo. Clouds drift on their own shell.
function sunLatLng(d = new Date()) {
  const rad = Math.PI / 180, n = d.getTime() / 86400000 + 2440587.5 - 2451545.0;
  const L = (280.46 + 0.9856474 * n) % 360, g = ((357.528 + 0.9856003 * n) % 360) * rad;
  const lam = (L + 1.915 * Math.sin(g) + 0.02 * Math.sin(2 * g)) * rad, eps = (23.439 - 4e-7 * n) * rad;
  const dec = Math.asin(Math.sin(eps) * Math.sin(lam));
  const ra = Math.atan2(Math.cos(eps) * Math.sin(lam), Math.cos(lam)) / rad;
  const gmst = (280.46061837 + 360.98564736629 * n) % 360;
  return { lat: dec / rad, lng: ((ra - gmst) % 360 + 540) % 360 - 180 };
}
const NOISE_GLSL = `
  float hash(vec3 p){ p = fract(p * 0.3183099 + .1); p *= 17.0; return fract(p.x * p.y * p.z * (p.x + p.y + p.z)); }
  float noise(vec3 x){ vec3 i = floor(x), f = fract(x); f = f * f * (3.0 - 2.0 * f);
    return mix(mix(mix(hash(i), hash(i + vec3(1,0,0)), f.x), mix(hash(i + vec3(0,1,0)), hash(i + vec3(1,1,0)), f.x), f.y),
               mix(mix(hash(i + vec3(0,0,1)), hash(i + vec3(1,0,1)), f.x), mix(hash(i + vec3(0,1,1)), hash(i + vec3(1,1,1)), f.x), f.y), f.z); }
  float fbm(vec3 p){ float s = 0.0, a = 0.5; for (int i = 0; i < 5; i++) { s += a * noise(p); p = p * 2.03 + 11.7; a *= 0.5; } return s; }
  float fbm3(vec3 p){ float s = 0.0, a = 0.5; for (int i = 0; i < 3; i++) { s += a * noise(p); p = p * 2.03 + 11.7; a *= 0.5; } return s; }`;
// cloud cover at a unit-sphere direction; shared by the cloud shell and the cloud shadows on the ground
const rainNow = { tex: { value: null }, k: { value: 0 } };
const snowToday = { tex: { value: null }, k: { value: 0 } };
const boltUniform = { value: Array.from({ length: 10 }, () => new THREE.Vector4()) };
const liveClouds = { tex: { value: null }, k: { value: 0 } };       // today's clouds, and how far they have replaced the still photo
const CLOUD_GLSL = `
  uniform sampler2D uClouds, uLive; uniform float uLiveK;
  float liveCover(vec3 dir){                                      // today's satellite picture: stays exactly where the weather is
    vec3 q = normalize(dir + (vec3(noise(dir * 110.0), noise(dir * 110.0 + 9.0), noise(dir * 110.0 + 21.0)) - 0.5) * 0.005);
    vec2 at = vec2(atan(q.x, q.z) / 6.2831853 + 0.5, asin(clamp(q.y, -1.0, 1.0)) / 3.14159265 + 0.5), s = vec2(0.7 / 2048.0, 0.7 / 1024.0);
    float c = 0.25 * (textureLod(uLive, at + s, 0.0).r + textureLod(uLive, at - s, 0.0).r + textureLod(uLive, at + vec2(s.x, -s.y), 0.0).r + textureLod(uLive, at + vec2(-s.x, s.y), 0.0).r);
    float wisps = fbm(dir * 60.0) - 0.48;
    return smoothstep(0.05, 0.95, c + wisps * 0.50 * smoothstep(0.02, 0.30, c));
  }
  float stillCover(vec3 dir, float t){                            // NASA's cloud photo, drifting slowly, with finer wisps added
    float a = t * 0.0005; mat2 rot = mat2(cos(a), -sin(a), sin(a), cos(a));
    vec3 p = dir; p.xz = rot * p.xz;
    vec3 q = normalize(p + (vec3(noise(p * 70.0), noise(p * 70.0 + 9.0), noise(p * 70.0 + 21.0)) - 0.5) * 0.006);
    float c = textureLod(uClouds, vec2(atan(q.x, q.z) / 6.2831853 + 0.5, asin(clamp(q.y, -1.0, 1.0)) / 3.14159265 + 0.5), 0.0).r;
    float wisps = fbm(p * 45.0) - 0.48;
    return smoothstep(0.16, 0.92, c + wisps * 0.55 * smoothstep(0.05, 0.35, c));
  }
  float cloudCover(vec3 dir, float t){                            // the weather satellites see the poles badly: the photo stays there
    float lat = degrees(asin(clamp(dir.y, -1.0, 1.0)));
    float k = uLiveK * (1.0 - smoothstep(54.0, 63.0, lat)) * smoothstep(-65.0, -56.0, lat);
    if (k > 0.999) return liveCover(dir);
    if (k < 0.001) return stillCover(dir, t);
    return mix(stillCover(dir, t), liveCover(dir), k);
  }`;
// Air: Rayleigh (blue) and Mie (haze) scattering. Lengths are in Earth radii. The air is about three times thicker than
// the real thing, which would be under a pixel wide. airMass(): how much air sunlight crosses to reach a point (Schueler's
// Chapman approximation); it grows huge when the Earth is in the way, so the shadow comes out of it as well.
const AIR_GLSL = `
  const float HA = 0.0038; const vec3 TAU = vec3(0.050, 0.115, 0.265); const float TAUM = 0.022;
  float airMass(float r, float cosSun){
    float X = 1.0 / HA, x = r / HA, c = sqrt(x), dens = exp(clamp(X - x, -60.0, 2.0));
    if (cosSun >= 0.0) return c / (c * cosSun + 1.0) * dens;
    float x0 = sqrt(max(0.0, 1.0 - cosSun * cosSun)) * x;
    return 2.0 * sqrt(x0) * exp(min(X - x0, 30.0)) - c / (1.0 - c * cosSun) * dens;
  }
  vec3 sunThrough(float r, float cosSun){ return exp(-(TAU + TAUM) * max(0.0, airMass(r, cosSun))); }`;
const SPHERE_VERT = `
  varying vec2 vUv; varying vec3 vN; varying vec3 vW; varying vec3 vP;
  void main(){ vUv = uv; vP = normalize(position); vN = normalize(mat3(modelMatrix) * normal);
    vec4 w = modelMatrix * vec4(position, 1.0); vW = w.xyz; gl_Position = projectionMatrix * viewMatrix * w; }`;
const texLoader = new THREE.TextureLoader();
const dayTex = texLoader.load('/static/earth/day.jpg'); dayTex.colorSpace = THREE.SRGBColorSpace; dayTex.anisotropy = 8;
const cloudTex = texLoader.load('/static/earth/clouds.jpg'); cloudTex.wrapS = THREE.RepeatWrapping;
const nightTex = texLoader.load('/static/earth/night.jpg'); nightTex.colorSpace = THREE.SRGBColorSpace;
const topoTex = texLoader.load('/static/vendor/earth-topology.png');
[nightTex, topoTex].forEach(t => { t.anisotropy = 4; });
const sunUniform = { value: new THREE.Vector3(1, 0, 0) };
const timeUniform = { value: 0 };
const fxUniform = { value: 2 };
const moonUniform = { value: new THREE.Vector3() };      // toward the real Moon; its length is how bright it is now
const earthMat = new THREE.ShaderMaterial({
  uniforms: { uSnow: snowToday.tex, uSnowK: snowToday.k, uDay: { value: dayTex }, uClouds: { value: cloudTex }, uLive: liveClouds.tex, uLiveK: liveClouds.k, uNight: { value: nightTex }, uTopo: { value: topoTex }, uSun: sunUniform, uMoon: moonUniform, uTime: timeUniform, uFX: fxUniform },
  vertexShader: SPHERE_VERT,
  fragmentShader: `
    uniform sampler2D uDay, uNight, uTopo, uSnow; uniform vec3 uSun, uMoon; uniform float uTime, uFX, uSnowK;
    varying vec2 vUv; varying vec3 vN; varying vec3 vW; varying vec3 vP;
    ${NOISE_GLSL}
    ${CLOUD_GLSL}
    ${AIR_GLSL}
    float twinkle(vec3 p, float t){                               // one soft point per cell, gone before the cell's edge
      vec3 c = floor(p), f = fract(p); float h = hash(c), k = hash(c + 17.0);
      float spot = smoothstep(0.50, 0.05, length(f - 0.5 - 0.16 * (vec3(h, k, fract(h * 7.0 + k)) - 0.5)));
      return spot * pow(0.5 + 0.5 * sin(t * (1.2 + 4.5 * h) + k * 90.0), 2.0);
    }
    // bump mapping from the elevation map (three.js's perturbNormalArb, screen-space derivatives)
    vec3 relief(vec3 n){
      vec2 dx = dFdx(vUv), dy = dFdy(vUv);
      float h0 = texture2D(uTopo, vUv).r;
      vec2 dh = vec2(texture2D(uTopo, vUv + dx).r - h0, texture2D(uTopo, vUv + dy).r - h0) * 3.0;
      vec3 sx = normalize(dFdx(vW)), sy = normalize(dFdy(vW));
      vec3 r1 = cross(sy, n), r2 = cross(n, sx);
      float det = dot(sx, r1);
      return normalize(abs(det) * n - sign(det) * (dh.x * r1 + dh.y * r2));
    }
    void main(){
      vec3 n = normalize(vN), v = normalize(cameraPosition - vW);
      float h = texture2D(uTopo, vUv).r;
      vec3 night = texture2D(uNight, vUv).rgb;
      float lights = max(night.r, max(night.g, night.b));
      float land = max(step(0.002, h), smoothstep(0.10, 0.28, lights));
      float alat = abs(degrees((vUv.y - 0.5) * 3.14159265));
      // NASA's December photo. Its sea shows the sea floor; real deep water is darker, so only a hint of that stays.
      vec3 photo = texture2D(uDay, vUv).rgb;
      land = max(step(0.002, h), 1.0 - smoothstep(0.0, 0.02, photo.b - photo.r));
      vec3 albedo = mix(mix(vec3(0.010, 0.030, 0.062), photo, 0.30), photo, land);
      float ice = smoothstep(76.0, 82.0, alat + 8.0 * (fbm(vP * 9.0) - 0.5)) * step(0.5, vUv.y) * (1.0 - land);   // the photo has no Arctic sea ice
      if (uSnowK > 0.0 && abs(vP.y) > 0.3) {                                         // today's snow and sea ice (gd_snow.py) instead of what was there in the photo
        vec3 q = normalize(normalize(vW) + (vec3(noise(vP * 130.0), noise(vP * 130.0 + 9.0), noise(vP * 130.0 + 21.0)) - 0.5) * 0.004);
        vec2 at = vec2(atan(q.x, q.z) / 6.2831853 + 0.5, asin(clamp(q.y, -1.0, 1.0)) / 3.14159265 + 0.5), o = vec2(0.5 / 2048.0, 0.5 / 1024.0);
        float s = 0.25 * (textureLod(uSnow, at + o, 0.0).r + textureLod(uSnow, at - o, 0.0).r + textureLod(uSnow, at + vec2(o.x, -o.y), 0.0).r + textureLod(uSnow, at + vec2(-o.x, o.y), 0.0).r);
        s = smoothstep(0.12, 0.80, s + (fbm3(vP * 90.0) - 0.44) * 0.7 * smoothstep(0.02, 0.4, s) * smoothstep(1.0, 0.7, s));
        float pale = smoothstep(0.22, 0.50, min(photo.r, min(photo.g, photo.b))) * smoothstep(0.72, 0.88, photo.b / max(photo.r, 0.01)) * step(0.0, vP.y);      // snow in the photo (not sand): melted where there is none today (north only, the south has no land data)
        vec3 bare = mix(photo, vec3(0.105, 0.098, 0.060) * (0.45 + 0.9 * photo.g), pale);
        float wet = smoothstep(-0.005, 0.02, photo.b - photo.r) * (1.0 - smoothstep(0.10, 0.25, photo.r));       // shallow water in the photo, along the coast
        float woods = (1.0 - smoothstep(0.015, 0.075, photo.g)) * (1.0 - wet) * smoothstep(0.80, 1.0, land), had = smoothstep(0.07, 0.24, min(photo.r, min(photo.g, photo.b)));
        vec3 fresh = mix(photo, vec3(0.60, 0.65, 0.72) * (0.70 + 0.9 * min(0.4, photo.g)) * (0.82 + 0.36 * fbm3(vP * 120.0)), mix(0.88, 0.42, woods));
        vec3 white = mix(fresh, photo, had * (1.0 - wet));          // where the photo has snow too, it keeps its own detail
        vec3 ground = vP.y > 0.0 ? mix(bare, white, s) : photo;
        vec3 floe = vec3(0.60, 0.68, 0.77) * (0.70 + 0.55 * fbm3(vP * 55.0));                                            // cracked sea ice
        albedo = mix(albedo, mix(mix(vec3(0.010, 0.030, 0.062), photo, 0.30), floe, s) * (1.0 - land) + ground * land, uSnowK);
        ice = mix(ice, s * (1.0 - land), uSnowK);
        if (uSnowK < 1.0) albedo = mix(albedo, vec3(0.72, 0.78, 0.84), ice * (1.0 - uSnowK));
      } else albedo = mix(albedo, vec3(0.72, 0.78, 0.84), ice);

      float ndl = dot(n, uSun);
      float day = smoothstep(-0.10, 0.20, ndl);
      vec3 nb = land > 0.5 ? relief(n) : n;                       // mountains catch the light from the side
      float ndlb = mix(ndl, dot(nb, uSun), smoothstep(-0.05, 0.15, ndl));
      vec3 sunlight = sunThrough(1.0, ndl);                        // dims and reddens as the Sun gets low
      vec3 col = albedo * (vec3(0.05, 0.07, 0.10) * smoothstep(-0.12, 0.25, ndl) + sunlight * 1.75 * max(ndlb, 0.0));
      if (uFX > 1.5 && ndl > -0.05) {                             // cloud shadows, cast toward the sun's ground track
        vec3 d = normalize(vW);
        vec3 sd = normalize(d + (uSun - d * dot(d, uSun)) * 0.010 / max(dot(d, uSun), 0.25));
        col *= 1.0 - 0.42 * clamp(cloudCover(sd, uTime), 0.0, 1.0) * day;
      }
      vec3 r = reflect(-uSun, n);
      float gl = max(dot(r, v), 0.0);
      col += sunlight * (pow(gl, 220.0) * 0.55 + pow(gl, 24.0) * 0.06) * (1.0 - land) * (1.0 - ice) * day;   // sun glint on water
      // night: the ground is barely there (moonlight), the cities are warm and bright
      float city = max(0.0, night.r - 0.45 * night.b) + 0.5 * smoothstep(0.45, 1.0, night.b);
      // thousands of separate points of light, each brightening and dimming at its own pace
      city *= 0.70 + 2.0 * twinkle(vP * 95.0, uTime) + 1.7 * twinkle(vP * 170.0 + 5.3, uTime) + 1.4 * twinkle(vP * 310.0 + 9.1, uTime);
      vec3 dark = night * vec3(0.16, 0.24, 0.30) + vec3(0.0015, 0.0022, 0.004) + vec3(1.0, 0.72, 0.40) * (city * 2.2 + pow(city, 2.0) * 5.0);
      float moon = max(dot(nb, uMoon), 0.0);                      // moonlight: a hint of the land, and a soft shine on the sea
      dark += albedo * vec3(0.62, 0.78, 1.0) * moon * 0.10;
      dark += vec3(0.62, 0.78, 1.0) * length(uMoon) * pow(max(dot(reflect(-normalize(uMoon + 1e-5), n), v), 0.0), 40.0) * 0.04 * (1.0 - land) * (1.0 - ice);
      col += dark * (1.0 - smoothstep(-0.12, 0.06, ndl));
      gl_FragColor = vec4(col, 1.0);
      #include <colorspace_fragment>
    }`
});
world.globeMaterial(earthMat);

const clouds = new THREE.Mesh(new THREE.SphereGeometry(R * 1.007, 96, 64), new THREE.ShaderMaterial({
  uniforms: { uSun: sunUniform, uMoon: moonUniform, uNight: { value: nightTex }, uTime: timeUniform, uClouds: { value: cloudTex }, uLive: liveClouds.tex, uLiveK: liveClouds.k, uRain: rainNow.tex, uRainK: rainNow.k, uBolts: boltUniform },
  vertexShader: SPHERE_VERT,
  transparent: true, depthWrite: false,
  fragmentShader: `
    uniform vec3 uSun, uMoon; uniform float uTime; uniform sampler2D uNight;
    varying vec2 vUv; varying vec3 vN; varying vec3 vW; varying vec3 vP;
    ${NOISE_GLSL}
    ${CLOUD_GLSL}
    ${AIR_GLSL}
    uniform sampler2D uRain; uniform float uRainK;
    uniform vec4 uBolts[10];                                            // flashes going on now: where, and how bright (weather.js)
    float lightning(vec3 p, float thick){                               // light spreading inside the cloud; a little shows where today's picture has none
      float b = 0.0;
      for (int i = 0; i < 10; i++) {
        if (uBolts[i].w < 0.004) continue;
        vec3 q = p - uBolts[i].xyz; float s = dot(q, q);
        if (s < 0.0025) b += uBolts[i].w * (exp(-s * 16000.0) + 0.30 * exp(-s * 2600.0)) * smoothstep(0.0025, 0.0012, s);
      }
      return b * (0.45 + 0.75 * smoothstep(0.05, 0.60, thick));
    }
    void main(){
      vec3 n = normalize(vN), v = normalize(cameraPosition - vW);
      float d = cloudCover(vP, uTime);
      float ndl = dot(n, uSun), day = smoothstep(-0.12, 0.25, ndl);
      vec3 c = vec3(0.006, 0.008, 0.012) + vec3(0.10, 0.13, 0.18) * day + sunThrough(1.006, ndl) * 0.95 * smoothstep(-0.10, 0.75, ndl);
      float edge = smoothstep(0.0, 0.25, dot(n, v));                    // thin out toward the limb
      float wet = 0.0;
      if (uRainK > 0.0 && d > 0.03) {                                   // raining clouds (gd_rain.py): solid, with lumpy tops and gray creases
        vec3 q = normalize(normalize(vP) + (vec3(noise(vP * 90.0), noise(vP * 90.0 + 9.0), noise(vP * 90.0 + 21.0)) - 0.5) * 0.010);
        vec2 at = vec2(atan(q.x, q.z) / 6.2831853 + 0.5, asin(clamp(q.y, -1.0, 1.0)) / 3.14159265 + 0.5), o = vec2(0.8 / 2048.0, 0.8 / 1024.0);
        wet = 0.2 * (textureLod(uRain, at, 0.0).r + textureLod(uRain, at + o, 0.0).r + textureLod(uRain, at - o, 0.0).r + textureLod(uRain, at + vec2(o.x, -o.y), 0.0).r + textureLod(uRain, at + vec2(-o.x, o.y), 0.0).r);
        wet = smoothstep(0.04, 0.65, wet) * smoothstep(0.03, 0.30, d) * uRainK;
        if (wet > 0.01) {
          float top = fbm3(vP * 60.0), side = fbm3(vP * 60.0 + uSun * 0.30);   // higher than its neighbor toward the sun: lit, lower: in its shadow
          c *= 1.0 - wet * (0.24 + clamp((side - top) * 4.2 + 0.14, -0.20, 0.55));
          d = mix(d, max(d, 0.95 + 0.25 * top), wet * 0.8);
        }
      }
      float dark = 1.0 - smoothstep(-0.14, 0.02, ndl), a = min(d, 1.0) * mix(0.78, 0.96, wet) * edge * (0.22 + 0.78 * day), lit = 0.0;
      if (dark > 0.0) {
        c += vec3(0.62, 0.78, 1.0) * max(dot(n, uMoon), 0.0) * 0.075 * dark;
        vec3 below = textureLod(uNight, vUv, 3.5).rgb;                  // city light, spread out by the cloud above it
        lit = max(0.0, below.r - 0.45 * below.b) * dark * min(d, 1.0);
        c += vec3(1.0, 0.66, 0.36) * lit * 1.5;
        float b = lightning(vP, d); if (b > 0.002) { b *= dark * (0.55 + 0.9 * noise(vP * 260.0)); c += vec3(0.74, 0.82, 1.0) * b * 3.4; a = max(a, min(1.0, b * 2.0) * edge); }
      }
      gl_FragColor = vec4(c, min(1.0, a + lit * 0.5 * edge));
      #include <colorspace_fragment>
    }`
}));
clouds.renderOrder = 1;
scene.add(clouds);
// the air itself: for each pixel, add up the sunlight scattered toward the camera along the line of sight
const AIR_TOP = 1.03;
const air = new THREE.Mesh(new THREE.SphereGeometry(R * AIR_TOP, 160, 100), new THREE.ShaderMaterial({
  uniforms: { uSun: sunUniform },
  vertexShader: SPHERE_VERT,
  transparent: true, depthWrite: false,
  blending: THREE.CustomBlending, blendSrc: THREE.OneFactor, blendDst: THREE.OneMinusSrcAlphaFactor,
  fragmentShader: `
    uniform vec3 uSun; varying vec2 vUv; varying vec3 vN; varying vec3 vW; varying vec3 vP;
    ${AIR_GLSL}
    void main(){
      vec3 ro = cameraPosition / ${R.toFixed(1)}, rd = normalize(vW - cameraPosition);
      float b = dot(ro, rd), near2 = dot(ro, ro) - b * b, top = ${AIR_TOP.toFixed(3)};
      float half1 = sqrt(max(0.0, top * top - near2)), t0 = max(0.0, -b - half1), t1 = -b + half1;
      bool ground = near2 < 1.0 && b < 0.0;
      if (ground) t1 = -b - sqrt(1.0 - near2);
      const int N = 10; float ds = (t1 - t0) / float(N), seen = 0.0; vec3 sum = vec3(0.0), sumM = vec3(0.0);
      for (int i = 0; i < N; i++) {
        vec3 p = ro + rd * (t0 + (float(i) + 0.5) * ds); float r = length(p), d = exp(-max(0.0, r - 1.0) / HA) * ds / HA;
        seen += d * 0.5;
        vec3 l = exp(-(TAU + TAUM) * (max(0.0, airMass(r, dot(p, uSun) / r)) + seen)) * d;
        seen += d * 0.5; sum += l;
      }
      float mu = dot(rd, uSun), g = 0.78;
      vec3 c = sum * TAU * 0.0597 * (1.0 + mu * mu) + sum * TAUM * 0.0796 * (1.0 - g * g) / pow(1.0 + g * g - 2.0 * g * mu, 1.5);
      c = 1.0 - exp(-c * (ground ? mix(4.8, 10.0, smoothstep(0.90, 1.0, near2)) : 10.0));       // true to the sunlit ground, brighter at the edge
      if (!ground) c += vec3(0.30, 0.55, 0.32) * 0.006 * exp(-pow((sqrt(near2) - 1.014) / 0.002, 2.0));     // airglow: the faint line seen from orbit at night
      float a = ground ? 1.0 - exp(-seen * 0.13) : 0.0, m = max(c.r, max(c.g, c.b));
      a = ground ? a : pow(clamp(m, 0.0, 1.0), 1.0 / 2.2);                       // over empty sky the alpha must cover the colour
      gl_FragColor = vec4(c, a);
      #include <colorspace_fragment>
    }`
}));
air.renderOrder = 1.5;
scene.add(air);
function updateSun() {
  const fake = new URLSearchParams(location.search).get('suntime');     // e.g. ?suntime=2026-12-13T19:00Z to preview daylight
  const s = sunLatLng(fake ? new Date(fake) : new Date()), c = world.getCoords(s.lat, s.lng, 0);
  sunUniform.value.set(c.x, c.y, c.z).normalize();
  if (updateSun.light) updateSun.light.position.copy(sunUniform.value).multiplyScalar(1000);
}
// satellite, jets, missiles and launcher are lit from where the Sun really is, with a soft fill so they stay readable at night
world.lights([new THREE.AmbientLight(0xb8c8e6, 2.1), (() => { const l = new THREE.DirectionalLight(0xfff1dc, 3.4); l.position.set(1, 0, 0); updateSun.light = l; return l; })()]);
updateSun(); setInterval(updateSun, 20000);

// ------------------------------------------------------------------ 3D effects
const glowTex = (() => {
  const c = document.createElement('canvas'); c.width = c.height = 128;
  const g = c.getContext('2d');
  const grd = g.createRadialGradient(64, 64, 0, 64, 64, 64);
  grd.addColorStop(0, 'rgba(255,255,255,1)');
  grd.addColorStop(0.18, 'rgba(255,255,255,.85)');
  grd.addColorStop(0.45, 'rgba(255,255,255,.25)');
  grd.addColorStop(1, 'rgba(255,255,255,0)');
  g.fillStyle = grd; g.fillRect(0, 0, 128, 128);
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; return t;
})();

const vec = (lat, lng, alt = 0) => { const c = world.getCoords(lat, lng, alt); return new THREE.Vector3(c.x, c.y, c.z); };

function glowSprite(color, scale, opacity = 1) {
  const m = new THREE.SpriteMaterial({ map: glowTex, color, transparent: true, opacity,
    blending: THREE.AdditiveBlending, depthWrite: false });
  const s = new THREE.Sprite(m); s.scale.setScalar(scale); return s;
}

// Simulation clock: every effect runs on this. It stands still while the screen sleeps.
let simNow = performance.now();
const effects = new Set();
function addEffect(obj, update) {
  scene.add(obj);
  effects.add({ obj, update, t0: simNow });
}
function dispose(obj) {
  obj.traverse(o => {
    if (o.geometry) o.geometry.dispose();
    if (o.material) (Array.isArray(o.material) ? o.material : [o.material]).forEach(m => m.dispose());
  });
  scene.remove(obj);
}

// --- the dome over home and the Cloudflare shield: energy bubbles with a hexagon lattice that only really shows
// at the edges (fresnel), and where a hit sends a ripple running out across the surface from the impact point.
const MAX_HITS = 6;
function bubbleMaterial(color, { hex, base, lines, speed, plate = 0, life = 2.6 }) {
  return new THREE.ShaderMaterial({
    uniforms: {
      uColor: { value: new THREE.Color(color) }, uBase: { value: base }, uLines: { value: lines }, uHex: { value: hex },
      uTime: timeUniform, uSpeed: { value: speed }, uPlate: { value: plate }, uLife: { value: life }, uGaps: gapUniform(THREE), uHeat: { value: createHeat(THREE, hex) },
      uHits: { value: Array.from({ length: MAX_HITS }, () => new THREE.Vector4(0, 1, 0, -1e4)) },
      uHitCol: { value: Array.from({ length: MAX_HITS }, () => new THREE.Color(0)) }
    },
    transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, side: THREE.DoubleSide,
    vertexShader: `
      varying vec3 vL; varying vec3 vN; varying vec3 vW;
      void main(){ vL = normalize(position); vN = normalize(mat3(modelMatrix) * normal);
        vec4 w = modelMatrix * vec4(position, 1.0); vW = w.xyz; gl_Position = projectionMatrix * viewMatrix * w; }`,
    fragmentShader: `
      uniform vec3 uColor; uniform float uBase, uLines, uHex, uTime, uSpeed, uPlate, uLife; uniform vec4 uGaps[4]; uniform sampler2D uHeat;
      uniform vec4 uHits[${MAX_HITS}]; uniform vec3 uHitCol[${MAX_HITS}];
      varying vec3 vL; varying vec3 vN; varying vec3 vW;
      ${HEAT_GLSL}
      float hexEdge(vec2 p){
        const vec2 s = vec2(1.0, 1.7320508);
        vec2 a = mod(p, s) - s * 0.5, b = mod(p - s * 0.5, s) - s * 0.5;
        vec2 g = dot(a, a) < dot(b, b) ? a : b, q = abs(g);
        return 0.5 - max(dot(q, s * 0.5), q.x);
      }
      void main(){
        vec2 st = vL.xz / (1.0 + max(vL.y, 0.0)) * uHex;             // hex grid laid on a stereographic projection
        float e = hexEdge(st);
        float line = 1.0 - smoothstep(0.015, 0.015 + 1.5 * fwidth(e), e);
        float fres = pow(1.0 - abs(dot(normalize(vN), normalize(cameraPosition - vW))), 2.2);
        float foot = exp(-vL.y * 18.0);                                // bright seam where it meets the ground
        vec3 col = uColor * (uBase * (0.35 + 1.8 * fres) + uLines * line * (0.25 + 0.9 * fres) + uBase * foot * 1.5);
        vec4 warm = panelHeat(uHeat, st, uTime);
        col += warm.rgb * warm.a * (0.5 * smoothstep(0.02, 0.12, e) + 1.3 * line) * (0.5 + 0.5 * warm.a);
        const vec2 hs = vec2(1.0, 1.7320508);
        vec2 ha = mod(st, hs) - hs * 0.5, hb = mod(st - hs * 0.5, hs) - hs * 0.5;
        vec2 cell = (st - (dot(ha, ha) < dot(hb, hb) ? ha : hb)) / uHex;          // middle of this panel, and where that is on the bubble
        vec3 cdir = vec3(2.0 * cell.x, 1.0 - dot(cell, cell), 2.0 * cell.y) / (1.0 + dot(cell, cell));
        float crnd = fract(sin(dot(floor(cell * uHex * 4.0 + 0.5), vec2(12.9898, 78.233))) * 43758.5453), inner = smoothstep(0.02, 0.10, e);
        for (int i = 0; i < ${MAX_HITS}; i++) {
          float age = uTime - uHits[i].w;
          if (age < 0.0 || age > uLife) continue;
          if (uPlate > 0.0) {                                          // panels snap on outward from the hit, then cool
            float pa = acos(clamp(dot(cdir, uHits[i].xyz), -1.0, 1.0)) + crnd * 0.16, t = age - pa * 0.9;
            if (t > 0.0) col += uHitCol[i] * (1.0 - smoothstep(uPlate * 0.25, uPlate, pa)) * (1.0 - smoothstep(uLife * 0.6, uLife, age))
              * exp(-t * 0.8) * (inner * (0.34 + 0.8 * exp(-t * 7.0)) + line * 1.3) * (0.75 + 0.25 * crnd);
          }
          if (age > 2.6) continue;
          float ang = acos(clamp(dot(vL, uHits[i].xyz), -1.0, 1.0));
          float front = age * uSpeed;
          float ring = exp(-pow((ang - front) / (0.06 + 0.05 * age), 2.0));
          float trail = smoothstep(front, 0.0, ang) * exp(-age * 2.5) * 0.35;
          float fade = 1.0 - age / 2.6; fade *= fade;
          float spot = exp(-ang * ang / 0.012) * exp(-age * 4.0);
          col += uHitCol[i] * ((ring + trail) * (0.18 + 1.5 * line) + spot * 2.2) * fade;
        }
${GAP_GLSL}
        gl_FragColor = vec4(col, 1.0);
        #include <colorspace_fragment>
      }`
  });
}
// hit a bubble: dir is where it was hit (world position), strength scales the colour
function rippleAt(b, worldPos, color, strength = 1) {
  if (!b) return;
  const local = b.group.worldToLocal(worldPos.clone()).normalize();
  if (local.y < 0.05) { local.y = 0.05; local.normalize(); }
  const u = b.mat.uniforms, i = b.next = ((b.next || 0) + 1) % MAX_HITS;
  u.uHits.value[i].set(local.x, local.y, local.z, timeUniform.value);
  u.uHitCol.value[i].set(color).multiplyScalar(strength);
}
function heatAt(b, worldPos, color, amount, spread) {
  if (!b) return;
  const d = b.group.worldToLocal(worldPos.clone()).normalize();
  if (d.y < 0.02) { d.y = 0.02; d.normalize(); }
  b.mat.uniforms.uHeat.value.userData.hit(d, color, amount, timeUniform.value, spread);
}
function makeBubble(radius, color, opts, seg) {
  const center = vec(home.lat, home.lon, 0);
  const normal = center.clone().normalize();
  const group = new THREE.Group();
  const mat = bubbleMaterial(color, opts);
  const shell = new THREE.Mesh(new THREE.SphereGeometry(radius, seg, seg / 2, 0, Math.PI * 2, 0, Math.PI / 2), mat);
  group.add(shell);
  group.position.copy(center);
  group.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), normal);
  group.updateMatrixWorld(true);
  scene.add(group);
  return { group, shell, mat, center, normal, radius, flash: 0 };
}
let dome = null;
function buildDome() {
  if (dome) dispose(dome.group);
  const radius = R * DOME_SIZE;
  dome = makeBubble(radius, GOLD, { hex: 7, base: 0.05, lines: 0.16, speed: 1.6 }, 64);
  dome.cap = glowSprite(GOLD, radius * 0.9, 0.3);
  dome.cap.position.y = radius * 0.35;
  dome.group.add(dome.cap);
  dome.flashColor = new THREE.Color(GOLD);
}
// --- the Cloudflare shield: a much larger, faint silver bubble over home. Edge attacks burst on it.
let shield = null;
function buildShield() {
  if (shield) dispose(shield.group);
  shield = makeBubble(R * SHIELD_SIZE, SILVER, { hex: 13, base: 0.016, lines: 0.04, speed: 1.0, plate: 0.8, life: 4.5 }, 96);
  shield.group.visible = layer !== 'home';
}
function updateShield(dt, now) {
  if (!shield) return;
  shield.flash = Math.max(0, shield.flash - dt * 1.2);
  const u = shield.mat.uniforms;
  u.uBase.value = 0.015 + 0.05 * shield.flash;
  u.uLines.value = 0.036 + 0.12 * shield.flash;
}

function flashDome(color, strength = 1) {
  if (!dome) return;
  dome.flash = Math.min(1.6, dome.flash + strength);
  dome.flashColor.set(color);
}
const _dc = new THREE.Color();
function updateDome(dt, now) {
  if (!dome) return;
  dome.flash = Math.max(0, dome.flash - dt * 1.6);
  const u = dome.mat.uniforms;
  u.uColor.value.copy(_dc.set(GOLD).lerp(dome.flashColor, Math.min(1, dome.flash)));
  u.uBase.value = 0.05 + 0.16 * dome.flash;
  u.uLines.value = 0.145 + 0.4 * dome.flash;
  dome.cap.material.color.copy(u.uColor.value);
  dome.cap.material.opacity = 0.12 + 0.45 * dome.flash;
}

// --- smoke: one shared particle system. Each puff stays where it was released, swells, drifts upward and fades,
// so missiles leave real-looking contrails and explosions leave a lingering cloud.
const smokeTex = (() => {
  const c = document.createElement('canvas'); c.width = c.height = 128;
  const g = c.getContext('2d');
  for (let i = 0; i < 14; i++) {         // lumpy, cloud-like blob rather than a perfect disc
    const x = 64 + (Math.random() - 0.5) * 38, y = 64 + (Math.random() - 0.5) * 38, r = 22 + Math.random() * 26;
    const grd = g.createRadialGradient(x, y, 0, x, y, r);
    grd.addColorStop(0, 'rgba(255,255,255,.32)'); grd.addColorStop(1, 'rgba(255,255,255,0)');
    g.fillStyle = grd; g.fillRect(0, 0, 128, 128);
  }
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; return t;
})();
const SMOKE_N = 5000;
const T0 = 0;
const smoke = (() => {
  const g = new THREE.BufferGeometry();
  const pos = new Float32Array(SMOKE_N * 3), birth = new Float32Array(SMOKE_N).fill(-1e5);
  const info = new Float32Array(SMOKE_N * 4), tint = new Float32Array(SMOKE_N * 4);
  g.setAttribute('position', new THREE.BufferAttribute(pos, 3));
  g.setAttribute('birth', new THREE.BufferAttribute(birth, 1));
  g.setAttribute('info', new THREE.BufferAttribute(info, 4));    // life s, start size, end size, rise
  g.setAttribute('tint', new THREE.BufferAttribute(tint, 4));    // rgb, peak opacity
  const mat = new THREE.ShaderMaterial({
    uniforms: { uTime: { value: 0 }, uScale: { value: 400 }, uMap: { value: smokeTex } },
    transparent: true, depthWrite: false,
    vertexShader: `
      attribute float birth; attribute vec4 info; attribute vec4 tint;
      uniform float uTime; uniform float uScale;
      varying vec4 vTint; varying float vA; varying float vRot;
      void main() {
        float age = uTime - birth;
        float k = clamp(age / info.x, 0.0, 1.0);
        vec3 up = normalize(position);
        vec3 p = position + up * info.w * (1.0 - (1.0 - k) * (1.0 - k)) * info.x;
        // high-altitude wind: an eastward drift that varies with place, plus a little turbulence, so trails bend
        vec3 east = cross(vec3(0.0, 1.0, 0.0), up); float el = length(east); east = el > 1e-3 ? east / el : vec3(1.0, 0.0, 0.0);
        vec3 north = cross(up, east);
        float sa = max(age, 0.0), gust = sin(position.x * 0.031 + position.z * 0.027) * 0.5 + 0.5;
        p += (east * (0.25 + 0.55 * gust) + north * 0.18 * sin(position.y * 0.043)) * sa * 0.55;
        p += vec3(sin(sa * 1.3 + birth * 17.0), sin(sa * 1.1 + birth * 23.0), sin(sa * 0.9 + birth * 29.0)) * info.y * 0.18 * k;
        vec4 mv = modelViewMatrix * vec4(p, 1.0);
        gl_Position = projectionMatrix * mv;
        float size = mix(info.y, info.z, 1.0 - pow(1.0 - k, 2.2));
        gl_PointSize = (age < 0.0 || k >= 1.0) ? 0.0 : size * uScale / -mv.z;
        vA = tint.a * smoothstep(0.0, 0.06, k) * (1.0 - k) * (1.0 - k);
        vTint = tint; vRot = fract(birth * 7.31) * 6.283;
      }`,
    fragmentShader: `
      uniform sampler2D uMap; varying vec4 vTint; varying float vA; varying float vRot;
      void main() {
        vec2 c = gl_PointCoord - 0.5;
        c = mat2(cos(vRot), -sin(vRot), sin(vRot), cos(vRot)) * c + 0.5;
        vec4 t = texture2D(uMap, c);
        gl_FragColor = vec4(vTint.rgb, t.a * vA * 2.4);
        if (gl_FragColor.a < 0.004) discard;
      }`
  });
  const pts = new THREE.Points(g, mat);
  pts.frustumCulled = false;
  pts.renderOrder = 2;
  scene.add(pts);
  return { g, pos, birth, info, tint, mat, i: 0 };
})();
const _c = new THREE.Color();
function emitSmoke(p, { life = 3, s0 = 1, s1 = 4, rise = 0.4, color = 0xbfc4cc, alpha = 0.5, jitter = 0 } = {}) {
  const i = smoke.i; smoke.i = (smoke.i + 1) % SMOKE_N;
  smoke.pos[i * 3] = p.x + (Math.random() - 0.5) * jitter;
  smoke.pos[i * 3 + 1] = p.y + (Math.random() - 0.5) * jitter;
  smoke.pos[i * 3 + 2] = p.z + (Math.random() - 0.5) * jitter;
  smoke.birth[i] = (simNow - T0) / 1000;
  smoke.info.set([life * (0.8 + Math.random() * 0.4), s0, s1 * (0.8 + Math.random() * 0.4), rise], i * 4);
  _c.set(color);
  smoke.tint.set([_c.r, _c.g, _c.b, alpha], i * 4);
  if (smoke.lo === undefined) { smoke.lo = i; smoke.n = 0; }
  smoke.n++;
  smoke.dirty = true;
}
function updateSmoke() {
  smoke.mat.uniforms.uTime.value = (simNow - T0) / 1000;
  if (!smoke.dirty) return;
  // upload only the puffs released since last frame (whole buffers would be ~200 KB a frame)
  const lo = smoke.lo, n = Math.min(smoke.n, SMOKE_N), wraps = lo + n > SMOKE_N;
  for (const [k, size] of [['position', 3], ['birth', 1], ['info', 4], ['tint', 4]]) {
    const at = smoke.g.attributes[k];
    at.clearUpdateRanges();
    if (wraps) { at.addUpdateRange(lo * size, (SMOKE_N - lo) * size); at.addUpdateRange(0, (lo + n - SMOKE_N) * size); }
    else at.addUpdateRange(lo * size, n * size);
    at.needsUpdate = true;
  }
  smoke.dirty = false; smoke.lo = undefined; smoke.n = 0;
}
function fitSmoke() {
  const cam = world.camera(), el = $('globe');
  smoke.mat.uniforms.uScale.value = (el.clientHeight * PIXEL_RATIO) /
    (2 * Math.tan((cam.fov * Math.PI) / 360));
}
window.addEventListener('resize', fitSmoke); fitSmoke();

// --- explosions: white flash, a fireball that cools from yellow-white to deep red, falling debris,
// a thin shock ring in the threat's colour, then a dark smoke cloud that lingers and rises.
const FIRE = [new THREE.Color('#fff6d8'), new THREE.Color('#ffc552'), new THREE.Color('#ff7a1c'), new THREE.Color('#a8260e')];
function fireColor(k, out) {   // k: 0 (hot) .. 1 (cool)
  const f = Math.min(0.999, k) * (FIRE.length - 1), i = Math.floor(f);
  return out.copy(FIRE[i]).lerp(FIRE[i + 1], f - i);
}
// fireball: a camera-facing disc of churning noise. Its edge boils, it starts white-hot and cools through yellow
// and orange to dull red as it swells, and the cooler, darker parts burn away first.
const billboardGeo = new THREE.PlaneGeometry(1, 1);
const FIREBALL_FS = `
  uniform float uK, uT, uSeed; varying vec2 vUv;
  ${NOISE_GLSL}
  vec3 ramp(float x){
    vec3 c = mix(vec3(0.18, 0.03, 0.01), vec3(0.95, 0.28, 0.05), smoothstep(0.0, 0.35, x));
    c = mix(c, vec3(1.0, 0.66, 0.20), smoothstep(0.35, 0.65, x));
    return mix(c, vec3(1.0, 0.96, 0.84) * 1.6, smoothstep(0.65, 1.0, x));
  }
  void main(){
    vec2 p = vUv * 2.0 - 1.0; float r = length(p);
    float n = fbm3(vec3(p * 2.2, uSeed + uT * 1.5));
    float n2 = fbm3(vec3(p * 5.0 + n * 1.5, uSeed * 1.7 - uT * 2.4));
    float edge = 0.55 + 0.32 * (n - 0.5) * 2.0;
    float body = smoothstep(edge + 0.08, edge - 0.30, r + 0.22 * (n2 - 0.5));
    float heat = clamp(1.15 - uK * 1.25 - r * 0.7 + (n2 - 0.5) * 0.9, 0.0, 1.0);
    float a = body * pow(1.0 - uK, 1.3) * smoothstep(0.0, 0.15, heat + 0.1);
    gl_FragColor = vec4(ramp(heat) * a * 1.3, a);
    #include <colorspace_fragment>
  }`;
function fireballMaterial() {
  return new THREE.ShaderMaterial({
    uniforms: { uK: { value: 0 }, uT: { value: 0 }, uSeed: { value: Math.random() * 50 } },
    vertexShader: 'varying vec2 vUv; void main(){ vUv = uv; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }',
    fragmentShader: FIREBALL_FS, transparent: true, depthWrite: false, blending: THREE.AdditiveBlending
  });
}
const _sp = new THREE.Vector3();
function toScreen(p) {   // world position -> canvas uv (0..1, origin bottom-left) or null when behind the camera
  const cam = world.camera();
  _sp.copy(p).project(cam);
  if (_sp.z > 1) return null;
  return { x: _sp.x * 0.5 + 0.5, y: _sp.y * 0.5 + 0.5 };
}
function explode(pos, color, size, { ring = true, smokeAmt = 1, fire = true, over = false } = {}) {
  const col = new THREE.Color(color);
  const group = new THREE.Group();
  group.position.copy(pos);
  const normal = pos.clone().normalize();
  const flash = glowSprite(0xffffff, 0.1);
  const core = glowSprite(0xffffff, 0.1);
  let ball = null;
  if (fire) { ball = new THREE.Mesh(billboardGeo, fireballMaterial()); ball.renderOrder = 3; group.add(ball, core); }
  group.add(flash);
  if (over) [flash, core, ball].forEach(o => { if (o) o.material.depthTest = false; });      // seen from close by the ground would slice it
  let shock = null;
  if (ring) {
    shock = new THREE.Mesh(new THREE.RingGeometry(0.9, 1, 64), new THREE.MeshBasicMaterial({ color: col, transparent: true,
      blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide }));
    shock.lookAt(pos.clone().multiplyScalar(2));
    group.add(shock);
  }
  // debris: hot fragments thrown out, pulled back down toward the ground, cooling as they fall. Each leaves a short
  // streak (a line from where it was a moment ago), so they read as sparks rather than dots.
  const N = 44, p3 = new Float32Array(N * 3), c3 = new Float32Array(N * 3), l3 = new Float32Array(N * 6), lc = new Float32Array(N * 6), vel = [];
  for (let i = 0; i < N; i++) {
    const v = new THREE.Vector3().randomDirection().multiplyScalar(size * (0.5 + Math.random() * 1.6));
    v.addScaledVector(normal, size * (0.4 + Math.random() * 0.9));
    vel.push(v);
  }
  const sg = new THREE.BufferGeometry();
  sg.setAttribute('position', new THREE.BufferAttribute(p3, 3));
  sg.setAttribute('color', new THREE.BufferAttribute(c3, 3));
  const sparks = new THREE.Points(sg, new THREE.PointsMaterial({ map: glowTex, size: size * 0.16, vertexColors: true,
    transparent: true, blending: THREE.AdditiveBlending, depthWrite: false }));
  const lg = new THREE.BufferGeometry();
  lg.setAttribute('position', new THREE.BufferAttribute(l3, 3));
  lg.setAttribute('color', new THREE.BufferAttribute(lc, 3));
  const streaks = new THREE.LineSegments(lg, new THREE.LineBasicMaterial({ vertexColors: true, transparent: true,
    blending: THREE.AdditiveBlending, depthWrite: false }));
  sparks.frustumCulled = streaks.frustumCulled = false;
  group.add(sparks, streaks);
  // heat shimmer on bigger blasts
  if (size >= 3 && post) { const s = toScreen(pos); if (s) post.shimmer(s.x, s.y, Math.min(0.012, 0.0022 * size)); }
  const puffs = Math.round(10 * smokeAmt);
  let released = 0;
  const tmp = new THREE.Color();
  const at = (i, a, out) => {
    const k = (1 - Math.exp(-a * 2.4)) / 2.4, g = -size * 1.1 * a * a;
    return out.set(vel[i].x * k + normal.x * g, vel[i].y * k + normal.y * g, vel[i].z * k + normal.z * g);
  };
  const h = new THREE.Vector3(), t = new THREE.Vector3();
  const cam = world.camera();
  addEffect(group, (age) => {
    const a = age / 1000;
    flash.scale.setScalar(size * 3.6 * Math.min(1, a / 0.05));
    flash.material.opacity = 0.75 * Math.max(0, 1 - a / 0.18);
    if (fire) {
      const grow = 1 - Math.exp(-a * 6);
      ball.scale.setScalar(size * (2.2 + 5.2 * grow));
      ball.quaternion.copy(cam.quaternion);
      ball.position.copy(normal).multiplyScalar(size * 0.9 * a);      // the fireball rises as it burns
      ball.material.uniforms.uK.value = Math.min(1, a / 1.5);
      ball.material.uniforms.uT.value = a;
      core.scale.setScalar(size * 1.8 * (1 - Math.min(1, a / 0.45)) + 0.01);
      core.material.color.copy(fireColor(a / 0.6, tmp));
    }
    if (shock) { shock.scale.setScalar(size * (0.4 + a * 6)); shock.material.opacity = Math.max(0, 0.8 - a / 0.7); }
    for (let i = 0; i < N; i++) {
      at(i, a, h); at(i, Math.max(0, a - 0.07), t);
      p3[i * 3] = h.x; p3[i * 3 + 1] = h.y; p3[i * 3 + 2] = h.z;
      fireColor(Math.min(1, a / 1.4 + (i % 5) * 0.06), tmp);
      c3[i * 3] = tmp.r; c3[i * 3 + 1] = tmp.g; c3[i * 3 + 2] = tmp.b;
      l3.set([h.x, h.y, h.z, t.x, t.y, t.z], i * 6);
      lc.set([tmp.r * 1.3, tmp.g * 1.3, tmp.b * 1.3, 0, 0, 0], i * 6);
    }
    sg.attributes.position.needsUpdate = true; sg.attributes.color.needsUpdate = true;
    lg.attributes.position.needsUpdate = true; lg.attributes.color.needsUpdate = true;
    sparks.material.opacity = streaks.material.opacity = Math.max(0, 1 - a / 1.6);
    while (released < puffs && a > 0.05 + released * 0.05) {
      released++;
      const off = new THREE.Vector3().randomDirection().multiplyScalar(size * 0.9).addScaledVector(normal, size * 0.5);
      emitSmoke(pos.clone().add(off), { life: 4 + Math.random() * 2.5, s0: size * 1.2, s1: size * 4.2,
        rise: size * 0.25, color: released < 3 ? 0x6b5a4c : 0x3c3d42, alpha: 0.55 });
    }
    return a < 1.7;
  });
}

// --- missiles
const coneGeo = new THREE.ConeGeometry(0.42, 3.4, 12); coneGeo.rotateX(Math.PI / 2);   // nose along +Z
const finGeo = new THREE.BoxGeometry(1.5, 0.08, 0.7); finGeo.translate(0, 0, -1.3);
function slerpFn(a, b) {
  const ang = a.angleTo(b), s = Math.sin(ang);
  return t => (ang < 1e-6 ? a.clone() : a.clone().multiplyScalar(Math.sin((1 - t) * ang) / s).add(b.clone().multiplyScalar(Math.sin(t * ang) / s)));
}

// exhaust: a camera-facing ribbon, widest and white-hot at the nozzle, thinning and cooling to orange and then
// the threat colour as it fades. Points are laid by distance, not per frame, so the length is the same at any fps.
const streakTex = (() => {
  const c = document.createElement('canvas'); c.width = 256; c.height = 32;
  const g = c.getContext('2d'), grd = g.createLinearGradient(0, 0, 256, 0);
  grd.addColorStop(0, 'rgba(255,255,255,0)'); grd.addColorStop(0.5, 'rgba(255,255,255,1)'); grd.addColorStop(1, 'rgba(255,255,255,0)');
  g.fillStyle = grd; g.fillRect(0, 0, 256, 32);
  const id = g.getImageData(0, 0, 256, 32);              // fade top and bottom
  for (let y = 0; y < 32; y++) { const f = Math.exp(-Math.pow((y - 15.5) / 5, 2)); for (let x = 0; x < 256; x++) id.data[(y * 256 + x) * 4 + 3] *= f; }
  g.putImageData(id, 0, 0);
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; return t;
})();
const TRAIL_STEP = 0.45;
function trailMesh(cool, n, width = 0.55, hot = '#fff1cf') {
  const g = new THREE.BufferGeometry();
  const p = new Float32Array(n * 6), c = new Float32Array(n * 6), idx = [];
  for (let i = 0; i < n - 1; i++) { const a = i * 2; idx.push(a, a + 1, a + 2, a + 1, a + 3, a + 2); }
  g.setIndex(idx);
  g.setAttribute('position', new THREE.BufferAttribute(p, 3));
  g.setAttribute('color', new THREE.BufferAttribute(c, 3));
  g.setDrawRange(0, 0);
  const pts = new THREE.Mesh(g, new THREE.MeshBasicMaterial({ vertexColors: true, transparent: true,
    blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide }));
  pts.frustumCulled = false;
  return { pts, g, p, c, n, width, hist: [], hot: new THREE.Color(hot), mid: new THREE.Color('#ff9a3c'), col: new THREE.Color(cool) };
}
const _ta = new THREE.Vector3(), _tv = new THREE.Vector3(), _ts = new THREE.Vector3(), _tc = new THREE.Color();
function pushTrail(tr, v) {
  if (tr.hist.length < 2 || tr.hist[1].distanceTo(v) > TRAIL_STEP) tr.hist.unshift(v.clone());
  else tr.hist[0].copy(v);
  if (tr.hist.length > tr.n) tr.hist.pop();
  const m = tr.hist.length, cam = world.camera().position;
  for (let i = 0; i < m; i++) {
    const h = tr.hist[i];
    _ta.subVectors(tr.hist[Math.max(0, i - 1)], tr.hist[Math.min(m - 1, i + 1)]);
    if (_ta.lengthSq() < 1e-10) _ta.set(0, 1, 0);
    _ts.crossVectors(_ta, _tv.subVectors(cam, h)).normalize();
    const k = i / (tr.n - 1);
    const w = tr.width * (i === 0 ? 0.35 : Math.pow(1 - k, 1.2) * (0.6 + 0.4 * Math.min(1, i / 2)));
    if (k < 0.25) _tc.copy(tr.hot).lerp(tr.mid, k / 0.25); else _tc.copy(tr.mid).lerp(tr.col, Math.min(1, (k - 0.25) / 0.5));
    const f = Math.pow(1 - k, 1.8) * 1.4 * (tr.gain ?? 1);
    for (const [j, s] of [[i * 2, 1], [i * 2 + 1, -1]]) {
      tr.p[j * 3] = h.x + _ts.x * w * s; tr.p[j * 3 + 1] = h.y + _ts.y * w * s; tr.p[j * 3 + 2] = h.z + _ts.z * w * s;
      tr.c[j * 3] = _tc.r * f; tr.c[j * 3 + 1] = _tc.g * f; tr.c[j * 3 + 2] = _tc.b * f;
    }
  }
  tr.g.setDrawRange(0, Math.max(0, m - 1) * 6);
  tr.g.attributes.position.needsUpdate = true; tr.g.attributes.color.needsUpdate = true;
}
// hypersonic glide vehicle: a flat dark wedge (nose along +Z, belly toward the ground) inside a glowing shock cone
const gliderGeo = new THREE.ConeGeometry(1.05, 4.4, 3); gliderGeo.rotateX(Math.PI / 2); gliderGeo.rotateZ(Math.PI); gliderGeo.scale(1, 0.32, 1);
const shockGeo = new THREE.ConeGeometry(1.7, 5.2, 20, 1, true); shockGeo.rotateX(Math.PI / 2); shockGeo.translate(0, 0, 0.5);
function gliderize(r) {
  r.m.children.filter(o => o.isMesh).forEach(o => { o.visible = false; });
  const body = new THREE.Mesh(gliderGeo, new THREE.MeshBasicMaterial({ color: 0x3a3f49 }));
  const shock = new THREE.Mesh(shockGeo, new THREE.MeshBasicMaterial({ color: 0xff7a3c, transparent: true, opacity: 0,
    blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide }));
  r.m.add(body, shock);
  return shock;
}
function rocket(bodyColor, haloColor, haloSize) {
  const m = new THREE.Group();
  const mat = new THREE.MeshBasicMaterial({ color: bodyColor });
  const real = models.get('missile', 1.6);
  if (real) m.add(real); else m.add(new THREE.Mesh(coneGeo, mat));
  const f1 = new THREE.Mesh(finGeo, mat), f2 = new THREE.Mesh(finGeo, mat); f2.rotation.z = Math.PI / 2;
  if (!real) m.add(f1, f2);
  const halo = glowSprite(haloColor, haloSize, 0.4);              // threat colour, so the legend still applies
  const plume = glowSprite(0xffd9a0, 3.4, 0.95); plume.position.z = -2.4;
  const plumeCore = glowSprite(0xffffff, 1.6, 1); plumeCore.position.z = -2.0;
  // engine flare: a thin horizontal lens streak (sprites stay level on screen, like a camera's anamorphic flare)
  const flare = new THREE.Sprite(new THREE.SpriteMaterial({ map: streakTex, color: 0xffe2b0, transparent: true, opacity: 0.55,
    blending: THREE.AdditiveBlending, depthWrite: false }));
  flare.scale.set(13, 0.7, 1); flare.position.z = -2.2;
  m.add(halo, plume, plumeCore, flare);
  return { m, plume, plumeCore, flare };
}

const EASE = 1.35;
const INTERCEPT_AT = 2.8;   // interceptions happen this many dome radii out from the dome centre   // boost phase: slow off the pad, then accelerating along the arc
let flying = 0, breachesUp = 0, breachLanded = -1e9;
// count tag that rides above a heavy missile ("×12")
const countSprite = (n, color) => textSprite(`×${n}`, color, 256);
function textSprite(text, color, width) {
  const c = document.createElement('canvas'); c.width = width; c.height = 96;
  const g = c.getContext('2d');
  g.font = 'bold 64px "Antonio", "Bahnschrift Condensed", "Arial Narrow", sans-serif';
  g.textAlign = 'center'; g.textBaseline = 'middle';
  g.lineWidth = 10; g.strokeStyle = 'rgba(0,0,0,.75)'; g.strokeText(text, width / 2, 50);
  g.fillStyle = color; g.fillText(text, width / 2, 50);
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace;
  const s = new THREE.Sprite(new THREE.SpriteMaterial({ map: t, transparent: true, depthWrite: false, depthTest: false }));
  s.renderOrder = 5; return s;
}

// Flight like a real ballistic missile:
//  BOOST   engine burning: bright plume and a smoke contrail while still in the lower atmosphere; above it the
//          plume balloons out in the thin air and the contrail stops
//  COAST   engine cut off: no flame, just the threat-colour marker and a faint radar track behind it
//  RE-ENTRY coming back down: air friction wraps the nose in an orange-white plasma glow with a glowing wake
// A "heavy" missile stands for many attacks from one place at once (count > 5): bigger missile, wider exhaust,
// a ×N tag, two interceptors, a bigger blast and more smoke.
//
// A BREACH (severity 12+, the only kind that gets through) flies as a hypersonic glide vehicle instead:
//  BOOST  a short climb, much lower than a ballistic arc
//  GLIDE  low and accelerating, skipping on the upper air and weaving from side to side, wrapped in plasma
//  DIVE   a hard swerve past both interceptors, then steeply down into the dome
const HYPER_EASE = 1.8;
const smooth = (a, b, x) => { const k = Math.min(1, Math.max(0, (x - a) / (b - a))); return k * k * (3 - 2 * k); };
function hypersonicPath(a, b, ang) {
  const sl = slerpFn(a, b), side = new THREE.Vector3().crossVectors(a, b);
  if (side.lengthSq() < 1e-10) side.set(0, 0, 0); else side.normalize();
  const size = Math.min(1, ang / 0.6);                        // short hops weave and climb less
  const apex = 0.035 + 0.06 * size, glide = 0.026 + 0.012 * size;
  const dive = 1 - Math.min(0.3, 0.085 / Math.max(ang, 0.01));  // the dive starts about two dome radii out
  const alt = t => {
    const up = apex * smooth(0, 0.14, t);
    const skip = 0.008 * size * Math.sin((t - 0.3) * 26) * smooth(0.28, 0.4, t);
    const cruise = up + (glide + skip - apex) * smooth(0.14, 0.32, t);
    return 0.004 + cruise * (1 - smooth(dive, 1, t));
  };
  const weave = t => 0.05 * size * Math.sin((t - 0.2) * 15) * smooth(0.2, 0.34, t) * (1 - smooth(dive - 0.12, dive, t));
  const swerve = t => 0.045 * size * Math.sin(Math.PI * smooth(dive - 0.05, 1, t));
  const at = (t, off) => sl(t).addScaledVector(side, off).normalize().multiplyScalar(R * (1 + alt(t)));
  return { alt, path: t => at(t, weave(t) + swerve(t)), predicted: t => at(t, 0), bank: t => (weave(t + 0.01) + swerve(t + 0.01) - 2 * (weave(t) + swerve(t)) + weave(t - 0.01) + swerve(t - 0.01)) };
}
const HEAVY_AT = 5;
const heavyScale = n => (n > HEAVY_AT ? Math.min(2.4, 1 + 0.45 * Math.log2(n / HEAVY_AT + 1)) : 1);
const plasmaCol = new THREE.Color('#ffb070');
function launchMissile(e, count = 1) {
  const k = kindOf(e);
  const out = e.dir === 'out';
  const color = COLORS[k];
  const heavy = count > HEAVY_AT, S = heavyScale(count);
  e._count = count;
  const src = out ? { lat: home.lat, lng: home.lon } : { lat: e.lat, lng: e.lon };
  const dst = out ? { lat: e.lat, lng: e.lon } : { lat: home.lat, lng: home.lon };
  const a = vec(src.lat, src.lng).normalize(), b = vec(dst.lat, dst.lng).normalize();
  const ang = a.angleTo(b);
  const edge = layerOf(e) === 'edge';
  const breach = !out && !edge && k === 'critical';
  const hyper = breach ? hypersonicPath(a, b, ang) : null;
  const peak = 0.04 + 0.3 * (ang / Math.PI);
  const sl = slerpFn(a, b);
  const alt = hyper ? hyper.alt : t => peak * Math.sin(Math.PI * t) + 0.004;      // height above the ground, as a fraction of R
  const path = hyper ? hyper.path : t => sl(t).multiplyScalar(R * (1 + alt(t)));
  const dur = hyper ? 6400 : 3000 + 4600 * (ang / Math.PI);   // long enough for the camera to show the launch and the hit
  const ease = hyper ? HYPER_EASE : EASE;
  const burnT = hyper ? 0.15 : ang < 0.35 ? 0.42 : 0.26;      // engine burnout (fraction of the flight)
  const AIR = 0.035;                                          // top of the dense atmosphere (fraction of R)
  const reThr = Math.max(0.05, peak * 0.5);                   // re-entry heating starts below this height

  // Where does it end?
  //  - edge (Cloudflare) events burst on the outer silver shield;
  //  - home events Golden Dome stopped (router blocks, IDS detections, failed logins…) are shot down in the air by
  //    an interceptor, well before the dome;
  //  - only a BREACH (Wazuh severity 12+, the same alerts that go to your phone) gets through: the interceptor
  //    misses, the missile strikes the dome and an INTRUSION ALERT goes up.
  const intercept = !out && !edge && !breach;
  const barrier = edge ? shield : dome;
  const reach = intercept ? INTERCEPT_AT : 1.02;   // in dome radii from the dome centre
  let tHit = 1, hitPos = path(1);
  if (!out && barrier) {
    for (let t = 0.2; t <= 1; t += 0.002) {
      const p = path(t);
      if (p.distanceTo(barrier.center) <= barrier.radius * reach) { tHit = t; hitPos = p; break; }
    }
  }
  const uHit = Math.pow(tHit, 1 / ease);
  // for a breach, the interceptor aims where the missile crosses the intercept line, but arrives too late
  // (aimed along the predicted straight course, which the glide vehicle swerves off)
  let missPos = null;
  if (breach && dome) {
    for (let t = 0.2; t <= 1; t += 0.002) {
      const p = hyper.predicted(t);
      if (p.distanceTo(dome.center) <= dome.radius * INTERCEPT_AT) { missPos = p; break; }
    }
  }

  const r = rocket(0xd8dce3, color, 7 * S);
  r.m.scale.setScalar(S);
  const shock = hyper ? gliderize(r) : null;
  const trail = trailMesh(color, hyper ? 60 : heavy ? 34 : 26, 0.6 * S);
  const plasma = glowSprite(0xffc890, 3 * S, 0);           // re-entry sheath around the nose
  const label = [hyper ? 'HYPERSONIC' : '', heavy ? `×${count}` : ''].filter(Boolean).join(' ');
  const tagW = hyper ? 640 : 256;
  const tag = label ? textSprite(label, color, tagW) : null;
  const group = new THREE.Group(); group.add(r.m, trail.pts, plasma);
  if (tag) group.add(tag);

  // launch: flash, a billowing ground cloud, and a ripple at the origin
  const pad = path(0.002);
  explode(pad, '#ffb060', 1.6 * S, { ring: false, smokeAmt: 0 });
  for (let i = 0; i < 8 * S; i++) emitSmoke(pad, { life: 3.5 * S, s0: 2 * S, s1: 7 * S, rise: 0.3, color: 0xa9a49b, alpha: 0.4, jitter: 2.5 * S });
  rings.push({ lat: src.lat, lng: src.lng, rgb: RGB[k], r: (k === 'critical' ? 6 : 3.5) * S, speed: 2.4, period: 650, until: Date.now() + 2500 * S });
  renderRings.dirty = true;

  flying++;
  if (k === 'critical' || e.kind === 'critical') breachesUp++;
  director.launch(e, src, dst, uHit * dur);
  let interceptorFired = false, done = false, lastPuff = 0, burnedOut = false;
  const last = new THREE.Vector3().copy(pad), up = new THREE.Vector3();
  addEffect(group, (age) => {
    if (done) {   // let the exhaust glow fade out after detonation
      const fade = 1 - (age - done) / 500;
      trail.pts.material.opacity = Math.max(0, fade);
      plasma.material.opacity *= 0.85;
      return fade > 0;
    }
    const u = Math.min(uHit, Math.max(0, age / dur));   // age can be slightly negative on the first frame
    const t = Math.pow(u, ease);
    const p = path(t), h = alt(t);
    const burning = t < burnT, inAir = h < AIR, descending = t > 0.5;
    r.m.position.copy(p);
    up.copy(p).normalize();
    if (hyper) r.m.up.copy(up);                      // belly down, not spinning
    r.m.lookAt(path(Math.min(1, t + 0.004)));
    r.m.rotateZ(hyper ? Math.max(-1.1, Math.min(1.1, hyper.bank(t) * 1400)) : age / 300);   // bank into the turns / slow roll
    // engine: plume balloons in thin air; at burnout a puff and flash as the stage drops away
    const flick = 0.85 + 0.15 * Math.sin(age / 37) * Math.sin(age / 23);
    const thin = Math.min(1, Math.max(0, (h - 0.01) / (AIR + 0.02)));
    if (burning) {
      r.plume.material.opacity = 0.75 * flick * (1 - 0.45 * thin); r.plume.scale.setScalar(3.2 * flick * (1 + 2.2 * thin));
      r.plumeCore.material.opacity = 0.85 * flick;
      r.flare.material.opacity = 0.45 * flick; r.flare.scale.x = 11 + 4 * flick;
    } else {
      if (!burnedOut) {
        burnedOut = true;
        explode(p, '#fff2d0', 0.9 * S, { ring: false, smokeAmt: 0, fire: false });
        for (let i = 0; i < 4; i++) emitSmoke(p, { life: 2.2, s0: 0.8 * S, s1: 4 * S, rise: 0, color: 0xc8c6c0, alpha: 0.3, jitter: 0.8 });
      }
      const fadeOut = Math.max(0, 1 - (t - burnT) / 0.03);
      r.plume.material.opacity = 0.75 * fadeOut; r.plumeCore.material.opacity = 0.85 * fadeOut; r.flare.material.opacity = 0.45 * fadeOut;
    }
    // re-entry heating
    const heat = hyper ? smooth(burnT, burnT + 0.12, t) * (0.75 + 0.25 * smooth(0.8, 1, t))   // plasma for the whole glide
      : descending ? Math.min(1, Math.max(0, (reThr - h) / reThr) * 1.6) : 0;
    if (shock) { shock.material.opacity = 0.34 * heat * (0.85 + 0.15 * Math.sin(age / 17)); shock.scale.z = 1 + 0.06 * Math.sin(age / 23); }
    plasma.position.copy(p).addScaledVector(up, -0.4 * S);
    plasma.material.opacity = heat * (0.7 + 0.3 * Math.sin(age / 19));
    plasma.scale.setScalar((2.2 + 2.5 * heat) * S);
    // the ribbon: hot exhaust while burning, a glowing plasma wake on re-entry, a faint radar track while coasting
    if (burning) { trail.width = 0.6 * S; trail.hot.set('#fff1cf'); trail.mid.set('#ff9a3c'); trail.gain = 1; }
    else if (heat > 0.05) { trail.width = (0.18 + 0.4 * heat) * S; trail.hot.set('#fff6e8'); trail.mid.copy(plasmaCol); trail.gain = 0.4 + 0.8 * heat; }
    else { trail.width = 0.12 * S; trail.hot.set(color); trail.mid.set(color); trail.gain = 0.45; }
    pushTrail(trail, p);
    if (tag) { tag.position.copy(p).addScaledVector(up, 4.5 * S); tag.scale.set(2.25 * S * tagW / 96, 2.25 * S, 1); }
    // contrail: only while burning in the lower atmosphere, laid every ~0.9 units so it is continuous at any speed
    const step = p.distanceTo(last);
    if (burning && inAir && (step > 0.9 || age - lastPuff > 90)) {
      const n = Math.min(6, Math.max(1, Math.round(step / 0.9)));
      for (let i = 1; i <= n; i++) {
        emitSmoke(last.clone().lerp(p, i / n), { life: 3.2 * Math.sqrt(S), s0: 0.9 * S, s1: 3.6 * S, rise: 0.15,
          color: _c.set(color).lerp(new THREE.Color(0xd6d9de), 0.72).getHex(), alpha: 0.42, jitter: 0.25 * S });
      }
      lastPuff = age;
    }
    if (step > 0.9 || !burning || !inAir) last.copy(p);

    const msLeft = (uHit - u) * dur;
    if (intercept && !interceptorFired && dome && msLeft <= 1300) {
      interceptorFired = true;
      fireInterceptor(hitPos, Math.max(400, msLeft));
      if (heavy) fireInterceptor(hitPos, Math.max(400, msLeft), { side: 1 });   // a second shot to be sure
    }
    if (breach && !interceptorFired && dome && missPos && msLeft <= 1700) {
      interceptorFired = true;               // too late: it reaches the intercept point after the missile has passed
      fireInterceptor(missPos, Math.max(900, msLeft - 200), { miss: true });
      setTimeout(() => fireInterceptor(missPos, Math.max(800, msLeft - 350), { miss: true, side: -1 }), 180);   // and so does the second
    }
    if (u >= uHit) {
      done = age;
      r.m.visible = false; if (tag) tag.visible = false;
      flying--;
      if (k === 'critical' || e.kind === 'critical') { breachesUp--; breachLanded = performance.now(); }
      if (out) {
        explode(p, color, 5 * S, { smokeAmt: S });
        if (e.kind === 'critical') intrusionAlert(e);      // a home device called out to a serious threat
      } else if (edge) {        // Cloudflare stopped it: energy flare on the outer shield, home untouched
        const big = k === 'critical';
        explode(p, big ? COLORS.critical : SILVER, (big ? 6 : 4) * S, { fire: big || heavy, smokeAmt: (big ? 0.6 : 0.2) * S });
        if (shield) shield.flash = Math.min(1.4, shield.flash + (big ? 0.7 : 0.3) * S);
        rippleAt(shield, p, big ? COLORS.critical : '#dfe6f0', (big ? 1.4 : 0.8) * S);
      } else if (intercept) {   // shot down in the air: debris and smoke well outside the dome, dome untouched
        explode(p, color, 5 * HIT_SCALE * S, { smokeAmt: S });
        explode(p, GOLD, 2.4 * HIT_SCALE * S, { ring: false, smokeAmt: 0.3 * S });
        if (heavy) setTimeout(() => explode(p.clone().addScaledVector(up, 1.2 * S), '#ffd27a', 3 * HIT_SCALE * S, { ring: false, smokeAmt: 0.4 }), 140);
        rippleAt(dome, p, GOLD, 0.45 * S);                   // the blast wave washes over the dome
      } else {                  // breach: it reached the dome
        explode(p, COLORS.critical, 9 * HIT_SCALE * S, { smokeAmt: S });
        explode(p, '#ffffff', 4 * HIT_SCALE * S, { ring: false, smokeAmt: 0.5 });
        flashDome(COLORS.critical, 1.0);
        rippleAt(dome, p, COLORS.critical, 2.2 * S);
        intrusionAlert(e);
      }
    }
    return true;
  });
}

// interceptor: punches straight up out of the dome, then pitches over onto the incoming missile
function fireInterceptor(target, ms, { miss = false, side = 0 } = {}) {
  const start = dome.center.clone().addScaledVector(dome.normal, dome.radius * 0.15);
  const up = start.clone().addScaledVector(dome.normal, dome.radius * 3.2);
  if (side) up.add(new THREE.Vector3().crossVectors(dome.normal, target.clone().sub(start)).normalize().multiplyScalar(dome.radius * 1.6 * side));
  const ctrl = up.clone().lerp(target, 0.45);
  const curve = new THREE.CubicBezierCurve3(start, up, ctrl, target.clone());
  const r = rocket(0xf3ead2, GOLD, 4 * HIT_SCALE);
  r.m.scale.setScalar(0.65);
  const trail = trailMesh('#ffd27a', 18, 0.42);
  const group = new THREE.Group(); group.add(r.m, trail.pts);
  for (let i = 0; i < 5; i++) emitSmoke(start, { life: 3, s0: 1, s1: 4, rise: 0.25, color: 0xc9c3b8, alpha: 0.45, jitter: 1.2 });
  explode(start, GOLD, 1.4, { ring: false, smokeAmt: 0 });
  let done = false;
  const last = start.clone();
  addEffect(group, (age) => {
    if (done) { const f = 1 - (age - done) / 400; trail.pts.material.opacity = Math.max(0, f); return f > 0; }
    const t = Math.min(1, Math.pow(Math.max(0, age / ms), 1.25));
    const p = curve.getPoint(t);
    r.m.position.copy(p);
    r.m.lookAt(curve.getPoint(Math.min(1, t + 0.02)));
    r.plume.material.opacity = 0.7 + 0.15 * Math.sin(age / 29);
    r.flare.material.opacity = 0.4 + 0.1 * Math.sin(age / 31);
    pushTrail(trail, p);
    if (p.distanceTo(last) > 0.6) {
      const n = Math.min(6, Math.max(1, Math.round(p.distanceTo(last) / 0.6)));
      for (let i = 1; i <= n; i++) emitSmoke(last.clone().lerp(p, i / n), { life: 2.6, s0: 0.6, s1: 2.6, rise: 0.12, color: 0xe6e2da, alpha: 0.5, jitter: 0.15 });
      last.copy(p);
    }
    if (t >= 1) {
      done = age; r.m.visible = false;
      if (miss) explode(p, GOLD, 2 * HIT_SCALE, { ring: false, smokeAmt: 0.4 });   // detonates on empty air
    }
    return true;
  });
}

// ------------------------------------------------------------------ intrusion alert (a breach reached the dome)
let intrusionTimer = 0, alertShownAt = 0;
function intrusionAlert(e) {
  const el = $('intrusion');
  $('ia-desc').textContent = e.desc || e.sig || 'Severity ' + (e.level || 12) + ' security alert';
  const bits = [e.ip, e.ip === 'demo' ? '' : place(e), e.agent ? 'on ' + e.agent : '', e.port ? svc(e.port) : '',
    e.level ? 'severity ' + e.level : ''].filter(Boolean);
  $('ia-meta').textContent = bits.join(' · ');
  $('ia-when').textContent = replay ? 'REPLAY · ' + timeStr(e.ts) : timeStr(e.ts) + ' ' + TZ_ABBR;
  alertOn = e; alertShownAt = performance.now();
  showContained(false);
  setTimeout(() => { if (alertOn === e) checkContained(); }, 2600);      // let the breach land first
  el.classList.remove('hidden');
  document.body.classList.remove('alarm'); void document.body.offsetWidth; document.body.classList.add('alarm');
  clearTimeout(intrusionTimer);
  intrusionTimer = setTimeout(alertDone, 14000, e);
}
function alertDone(e) {
  const el = $('intrusion'), b = blockFor(e); if (b && view === 'track' && !struck.has(b.ip)) director.visit(b);
  alertOn = null; el.classList.add('hidden'); document.body.classList.remove('alarm');
}

// ------------------------------------------------------------------ active defense: attackers blocked at the router
// Only ever shows what the router confirmed (gd-defend -> /api/events "defense").
const SAFE = '#5fb98a';
let alertOn = null, defense = null;
const blocks = new Map();        // address -> confirmed block
const struck = new Set(), knownFailed = new Set();   // blocks the laser has fired for; failures already shown
let defenseSeen = false;
const blockFor = e => {          // the block that answered this event, if any (not an older or later attack's block)
  const b = blocks.get(e.ip);
  return b && (!b.since || Math.abs(b.since - e.ts) < 600) ? b : null;
};
function showContained(b, failed) {
  $('intrusion').classList.toggle('contained', !!b);
  cineStatus(b, failed);
  $('ia-icon').textContent = b ? '◉' : '⚠';
  $('ia-title').textContent = b ? 'CONTAINED · BLOCKED AT ROUTER' : 'INTRUSION ALERT';
  $('ia-foot').textContent = b ? `ATTACKER CUT OFF${b.took ? ` ${b.took} S AFTER THE ALERT` : ''} · 1 HOUR BLOCK`
    : failed ? 'NOT CONTAINED · ROUTER BLOCK FAILED · PHONE ALERT ISSUED'
      : 'DEFENSES PENETRATED · SEVERITY 12+ · PHONE ALERT ISSUED';
}
function checkContained() {
  if (!alertOn) return;
  const b = blockFor(alertOn);
  showContained(b, !b && defense && defense.failed.includes(alertOn.ip) && Date.now() / 1000 - alertOn.ts < 900);
  if (b) document.body.classList.remove('alarm');
}
function containmentRing(b, again = false) {    // three rings close in on the attacker's location; one stays while the block lasts
  if (b.lat == null || !booted) return;
  const at = world.getCoords(b.lat, b.lon, 0.012);
  const centre = new THREE.Vector3(at.x, at.y, at.z), normal = centre.clone().normalize();
  const group = new THREE.Group();
  group.position.copy(centre);
  group.quaternion.setFromUnitVectors(new THREE.Vector3(0, 0, 1), normal);
  const mats = [0, 1, 2].map(i => {
    const m = new THREE.MeshBasicMaterial({ color: SAFE, transparent: true, opacity: 0, side: THREE.DoubleSide, depthWrite: false });
    const ring = new THREE.Mesh(new THREE.RingGeometry(0.93, 1, 64), m);
    group.add(ring);
    return { m, ring, delay: i * 350 };
  });
  const dial = again ? null : createCountdown(THREE, { color: SAFE, radius: 7.5 });
  let mins = '', tag = null;
  if (dial) group.add(dial.mesh);
  addEffect(group, age => {
    if (dial) {
      const cur = blocks.get(b.ip) || b, left = Math.max(0, cur.expires - Date.now() / 1000);
      dial.mat.uniforms.uFrac.value = Math.min(1, left / 3600);
      dial.mat.uniforms.uK.value = 0.9 * smooth(1200, 2200, age);
      const label = left >= 90 ? `${Math.round(left / 60)} MIN` : `${Math.ceil(left)} S`;
      if (label !== mins) {
        mins = label;
        if (tag) { group.remove(tag); tag.material.map.dispose(); tag.material.dispose(); }
        tag = textSprite(label, SAFE, 320); tag.scale.set(19, 5.7, 1); tag.center.set(0.5, 2.4); tag.material.depthTest = true; group.add(tag);
      }
      tag.material.opacity = smooth(1600, 2400, age);
    }
    const live = blocks.has(b.ip) && !(again && age > 5000);      // the first ring stays; a repeat only closes in
    mats.forEach(({ m, ring, delay }, i) => {
      const k = Math.min(1, Math.max(0, (age - delay) / 1500)), e = 1 - Math.pow(1 - k, 3);
      ring.scale.setScalar(16 - (13.4 - i * 0.9) * e);
      const hold = i === 0 ? 0.55 + 0.25 * Math.sin(age / 500) : Math.max(0, 1 - (age - delay - 1500) / 1200) * 0.8;
      m.opacity = k < 1 ? 0.8 * k : hold;
    });
    return live;
  });
}
function leftStr(expires) {
  const s = Math.max(0, expires - Date.now() / 1000);
  return s >= 90 ? `${Math.round(s / 60)} MIN LEFT` : `${Math.round(s)} S LEFT`;
}
function drawDefense(d) {
  defense = d || { state: 'off', active: [], failed: [] };
  const now = new Set(defense.active.map(b => b.ip));
  for (const ip of [...blocks.keys()]) if (!now.has(ip)) blocks.delete(ip);
  for (const b of defense.active) {
    const fresh = !blocks.has(b.ip);
    blocks.set(b.ip, b);
    if (!fresh) continue;
    if (defenseSeen && (!b.since || Date.now() / 1000 - b.since < 600)) { struck.add(b.ip); orbital.strike(b); }
    else { containmentRing(b); orbital.lock(b); }
  }
  const failedNow = new Set(defense.failed);
  for (const ip of [...knownFailed]) if (!failedNow.has(ip)) knownFailed.delete(ip);
  for (const ip of failedNow) {
    if (knownFailed.has(ip)) continue;
    knownFailed.add(ip);
    const hit = feed.find(f => f.e.ip === ip);              // the server sends only the address, so take the place from the attack
    if (defenseSeen && hit) orbital.strike(hit.e, { fail: true });
  }
  if (d) defenseSeen = true;
  const n = defense.active.length, newest = [...defense.active].sort((a, b) => b.expires - a.expires)[0];
  $('defense').className = 'defense ' + (n && defense.state !== 'off' ? 'engaged' : defense.state === 'on' ? 'armed' : defense.state) +
    (defense.state === 'fault' ? ' fault' : '');
  $('df-text').textContent = (defense.state === 'fault' ? 'ROUTER NOT ANSWERING' + (n ? ' · ' : '') : '') + (n
    ? `${n} BLOCKED · ${newest.ip}${newest.iso ? ' ' + newest.iso : ''} · ${leftStr(newest.expires)}`
    : defense.state === 'on' ? 'ARMED · NO ATTACKERS BLOCKED' : defense.state === 'off' ? 'OFF · ALERTS ONLY' : '');
  const el = $('intrusion');
  if (alertOn && !el.classList.contains('contained') && performance.now() - alertShownAt > 2600) checkContained();
}

// ------------------------------------------------------------------ camera director
// VIEW HOME: the globe stays centred on Golden Dome.
// VIEW TRACK: the camera cuts to where each attack is launched from, then swings back to the dome in time
// to watch the intercept, then settles on home again when things are quiet.
// Pick with the VIEW button, key V, or ?view=home / ?view=track (remembered on this screen).
const VIEWS = ['track', 'home'];
let view = (() => {
  const q = new URLSearchParams(location.search).get('view');
  if (VIEWS.includes(q)) return q;
  try { const s = localStorage.getItem('gd-view'); if (VIEWS.includes(s)) return s; } catch (err) { /* private mode */ }
  return 'track';
})();
const CAM = { alt: 1.8, close: 1.3, laser: 1.4, jets: 0.8, bang: 1.0, minFlight: 5200, homeMove: 3200, settle: 2500, quiet: 4000 };
const easeInOut = x => (x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2);
const toVec = (lat, lng) => { const la = lat * Math.PI / 180, ln = lng * Math.PI / 180;
  return new THREE.Vector3(Math.cos(la) * Math.cos(ln), Math.sin(la), Math.cos(la) * Math.sin(ln)); };
const toLatLng = v => ({ lat: Math.asin(Math.max(-1, Math.min(1, v.y))) * 180 / Math.PI, lng: Math.atan2(v.z, v.x) * 180 / Math.PI });
// The camera follows ONE featured attack at a time with slow eased moves: to its launch site, then back to the
// dome in time for the intercept. Short flights and attacks fired during a salvo are not featured, so the view
// never darts about; they still fly and explode on screen.
const director = {
  pos: null, move: null, featured: null, visiting: null, shots: [], lastShot: 0, label: '', mode: '',
  alt: CAM.alt, closeUp: false, bangUntil: -1e9,
  launch(e, src, dst, msToHit) {
    const now = performance.now();
    if (hand.on && e.dir !== 'out' && layerOf(e) !== 'edge' && kindOf(e) === 'critical') handBack(false);   // a breach takes the camera back
    this.shots.push({ e, src, dst, at: now, hitAt: now + msToHit });
    if (this.shots.length > 40) this.shots.shift();
    this.lastShot = now;
  },
  tag(mode, html) {
    if (html === this.label || (tour.on && mode !== 'calm')) return;
    this.label = html; this.mode = mode;
    const t = $('view-tag'); t.className = `view-tag ${mode}`; t.innerHTML = html;
  },
  strike(b, fail) {    // watch the laser: hold on the attacker until the shot is over
    if (b.lat == null) return;
    this.visiting = { b, until: Infinity, fail, strike: true };
  },
  strikeOver() { this.lastStrike = performance.now(); if (this.visiting && this.visiting.strike) this.visiting = null; this.lastShot = performance.now() - CAM.quiet; },
  visit(b) {           // after a breach was contained: show the ring closing on the attacker
    if (b.lat == null) return;
    this.visiting = { b, until: performance.now() + 8000 };
    setTimeout(() => containmentRing(b, true), 3000);
  },
  goTo(lat, lng, now, ms) {
    const from = this.pos || { lat, lng };
    const a = toVec(from.lat, from.lng), b = toVec(lat, lng);
    const ang = a.angleTo(b) * 180 / Math.PI;
    if (this.move && Math.abs(this.move.lat - lat) < 0.5 && Math.abs(this.move.lng - lng) < 0.5) return;
    this.move = { a, b, ang, lat, lng, t0: now, ms: ms || Math.min(5000, Math.max(2600, 1800 + ang * 30)) };
  },
  update(dt, now) {
    this.shots = this.shots.filter(s => now < s.hitAt + 1000);
    if (hand.on) {
      if (now - hand.last > HAND_IDLE && !hand.pts.size) handBack(false);
      else { this.tag('free', `<b>✋ FREE LOOK</b> DOUBLE-${hand.word} TO RETURN TO THE DOME`); return; }
    }
    const homeName = esc(home.label || 'GOLDEN DOME');
    const f = this.featured;
    if (view === 'home' || now < hand.homeUntil) {
      this.featured = null;
      this.goTo(home.lat, home.lon, now);
      this.tag('home', `<b>◎ DEFENSE</b> ${homeName}`);
    } else if (this.visiting && now < this.visiting.until) {
      const b = this.visiting.b;
      this.goTo(b.lat, b.lon, now, this.visiting.strike ? 1200 : undefined);
      const v = this.visiting, firing = v.strike && ['slew', 'charge'].includes(orbital.phase);
      this.tag(v.fail ? 'src' : 'safe', `<b>${firing ? '◎ ORBITAL LASER · LOCKING' : v.fail ? '⚠ NOT CONTAINED' : '◉ CONTAINED'}</b> ${esc(place(b))} <span>${esc(b.ip)}</span>`);
    } else if (f) {
      if (now > f.hitAt + CAM.settle) {
        this.featured = null;                                    // done: next attack can be featured
      } else if (f.e.dir !== 'out' && f.hitAt - now <= CAM.homeMove + 300) {
        this.goTo(home.lat, home.lon, now, Math.max(1500, Math.min(CAM.homeMove, f.hitAt - now - 200)));
        this.tag('home', `<b>◎ INTERCEPT</b> ${homeName}`);
        this.closeUp = layerOf(f.e) !== 'edge';            // push in on the dome for the intercept
      }
    } else {
      const now2 = now;
      const salvo = this.shots.filter(s => now2 - s.at < 1500).length > 3;
      const fresh = [...this.shots].reverse().filter(s => now2 - s.at < 1500 && s.hitAt - now2 > CAM.minFlight);
      const isBreach = s => s.e.dir !== 'out' && layerOf(s.e) !== 'edge' && kindOf(s.e) === 'critical';
      const pick = fresh.find(isBreach) || fresh.find(s => s.e._count > HEAVY_AT) || (salvo ? null : fresh[0]);
      if (pick) {
        this.featured = pick;
        const out = pick.e.dir === 'out';
        const p = out ? pick.dst : pick.src;
        this.goTo(p.lat, p.lng, now);
        const where = pick.e.ip === 'demo' ? 'DEMO' : esc(place(pick.e));
        this.tag('src', `<b>${out ? '◎ OUTBOUND TARGET' : '◎ LAUNCH ORIGIN'}</b> ${where}` +
          (pick.e.ip && pick.e.ip !== 'demo' ? ` <span>${esc(pick.e.ip)}</span>` : '') +
          (isBreach(pick) ? ' <span>HYPERSONIC</span>' : '') +
          (pick.e._count > HEAVY_AT ? ` <span>×${pick.e._count} HEAVY</span>` : ''));
      } else if (now - this.lastShot > CAM.quiet || !this.pos) {
        this.goTo(home.lat, home.lon, now);
        this.tag('home', `<b>◎ DEFENSE</b> ${homeName}`);
      }
    }
    // advance the current eased move along the great circle
    let lift = 0;
    if (this.move) {
      const m = this.move, k = Math.min(1, (now - m.t0) / m.ms), e = easeInOut(k);
      if (m.ang < 0.01) this.pos = { lat: m.lat, lng: m.lng };
      else {
        const v = m.a.clone().lerp(m.b, e).normalize();   // fine for camera moves; avoids slerp edge cases
        this.pos = toLatLng(v);
      }
      lift = Math.sin(Math.PI * e) * Math.min(1, m.ang / 100) * 0.45;   // ease out a little on long swings
      if (k >= 1) this.pos = { lat: m.lat, lng: m.lng };
    }
    if (!this.pos) return;
    if (!this.featured) this.closeUp = false;
    // close-up: ease in toward the dome, hold through the intercept, ease back out when it is over
    const onShot = !!(this.visiting && this.visiting.strike);
    const target = onShot ? CAM.laser : now < this.bangUntil ? CAM.bang : jets.active && !this.visiting && !f ? CAM.jets : f && f.near > now ? 0.4 : this.closeUp ? CAM.close : CAM.alt;
    this.alt += (target - this.alt) * Math.min(1, dt / (onShot || f && f.near > now ? 1.3 : now < this.bangUntil ? 0.35 : this.closeUp ? 1.6 : 2.2));
    const drift = { lat: 1.2 * Math.sin(now / 26000), lng: 2.5 * Math.sin(now / 37000) };
    const tilt = 6 * (this.alt / CAM.alt);
    world.pointOfView({ lat: this.pos.lat - tilt + drift.lat, lng: this.pos.lng + drift.lng, altitude: this.alt + lift }, 0);
  }
};
function setView(next) {
  if (!VIEWS.includes(next)) return;
  view = next;
  try { localStorage.setItem('gd-view', view); } catch (err) { /* private mode */ }
  $('view-btn').textContent = view === 'track' ? '◎ VIEW: TRACK' : '◎ VIEW: HOME';
  $('view-btn').classList.toggle('on', view === 'track');
  director.featured = null;
}

// ------------------------------------------------------------------ hand control (finger or mouse)
const HAND_IDLE = 60000;
const hand = { on: false, last: 0, homeUntil: -1e9, pts: new Map(), tap: null,
  word: window.matchMedia('(pointer: coarse)').matches ? 'TAP' : 'CLICK' };
function handTake() {
  if (!controls.enabled) return;                   // the tour or the breach replay has the camera
  if (!hand.on) { hand.on = true; controls.enableZoom = true; controls.minDistance = R * 1.25; controls.maxDistance = R * 5; director.move = null; director.label = ''; }
  hand.last = performance.now();
}
function handBack(toDome) {
  const now = performance.now(), pov = world.pointOfView();
  if (hand.on) {                                   // carry on from exactly where the finger left the camera
    const tilt = 6 * (pov.altitude / CAM.alt);
    director.pos = { lat: Math.max(-85, Math.min(85, pov.lat + tilt - 1.2 * Math.sin(now / 26000))), lng: pov.lng - 2.5 * Math.sin(now / 37000) };
    director.alt = pov.altitude;
  }
  hand.on = false; controls.enableZoom = false; controls.minDistance = ORBIT.min; controls.maxDistance = ORBIT.max;
  director.move = null; director.featured = null; director.label = '';
  if (toDome) { hand.homeUntil = now + 20000; director.goTo(home.lat, home.lon, now, 1600); }
}
{
  const g = $('globe');
  g.addEventListener('pointerdown', ev => {
    if (tour.on) tour.stop(0.8);                     // a touch ends the quiet-time tour (skip() only jumps to its next shot)
    hand.pts.set(ev.pointerId, { x: ev.clientX, y: ev.clientY, t: performance.now(), moved: false });
    if (hand.pts.size > 1) handTake();               // second finger: pinch
  }, true);
  g.addEventListener('pointermove', ev => {
    const p = hand.pts.get(ev.pointerId);
    if (!p) return;
    if (!p.moved && Math.hypot(ev.clientX - p.x, ev.clientY - p.y) > 8) p.moved = true;
    if (p.moved) handTake();                         // keeps trying while the tour eases out
  }, true);
  const up = ev => {
    const p = hand.pts.get(ev.pointerId), now = performance.now();
    if (!p) return;
    hand.pts.delete(ev.pointerId);
    if (hand.on) hand.last = now;
    if (ev.type === 'pointercancel' || p.moved || now - p.t > 350) return;
    const t = hand.tap;
    if (t && now - t.t < 380 && Math.hypot(ev.clientX - t.x, ev.clientY - t.y) < 40) { hand.tap = null; handBack(true); }
    else hand.tap = { t: now, x: ev.clientX, y: ev.clientY };
  };
  g.addEventListener('pointerup', up, true);
  g.addEventListener('pointercancel', up, true);
  g.addEventListener('wheel', () => handTake(), { capture: true, passive: true });
  g.addEventListener('dblclick', ev => ev.preventDefault());
}

window.gdMap = { world, get home() { return home; }, get feed() { return feed; }, get stats() { return lastStats; },
  svc };   // for pages.js: read-only views of what this page already holds

// ------------------------------------------------------------------ weapons (see weapons.js)
const tracers = createTracers(THREE, { R, scene,
  barrierFor: edge => (edge ? shield : dome),
  onMuzzle({ at, color, count }) {
    const f = glowSprite(color, 0.1, 0.9); f.position.copy(at).multiplyScalar(1.004);
    const s = count > HEAVY_AT ? 6 : 4;
    addEffect(f, age => { const k = age / 420; f.scale.setScalar(s * (0.5 + k)); f.material.opacity = 0.9 * Math.max(0, 1 - k); return k < 1; });
  },
  onHit({ at, color, first, inbound, edge }) {
    if (inbound) heatAt(edge ? shield : dome, at, color, edge ? 0.3 : 0.45);
    if (!inbound) { if (first) explode(at, color, 1.2, { smokeAmt: 0, fire: false }); return; }
    if (edge) { if (first) { rippleAt(shield, at, '#dfe6f0', 0.9); shield.flash = Math.min(0.6, shield.flash + 0.2); } }
    else { if (first) { rippleAt(dome, at, color, 0.7); flashDome(color, 0.12); } damage.hit(at); }
  }
});
// names the site a stopped attack was after, beside the spot where it hit the shield (the newest hit takes over)
const cfEl = document.createElement('div'); cfEl.id = 'cf-hit'; document.body.appendChild(cfEl);
let cfNow = null;
function shieldTag(e, count, shot) {
  const at = shot.path(shot.tHit, new THREE.Vector3()).clone(), [act, ...rest] = String(e.sig || '').split(' · ');
  const site = e.host || rest.join(' · ').split('/')[0], hitAt = shot.dur * shot.tHit, me = {}, probe = new THREE.Object3D();
  addEffect(probe, age => {
    if (age < hitAt) return true;
    if (!me.on) {
      me.on = true; cfNow = me;
      cfEl.innerHTML = `<b>CLOUDFLARE SHIELD</b><span>${esc(act === 'block' ? 'BLOCKED' : 'STOPPED')}${count > 1 ? ` ×${count}` : ''}${site ? ` · ${esc(site)}` : ''}</span>`;
    }
    if (cfNow !== me) return false;
    const s = toScreen(at), h = toScreen(dome.center), k = age - hitAt;
    const hidden = !s || !h || at.clone().sub(world.camera().position).dot(at) > 0 || k > 3600 || cine.on || alertOn || layer === 'home';
    cfEl.classList.toggle('on', !hidden);
    if (s && h) {
      cfEl.classList.toggle('left', s.x < h.x);
      const c = world.renderer().domElement.getBoundingClientRect();       // the globe's picture is not the whole window
      cfEl.style.transform = `translate(${(c.left + s.x * c.width).toFixed(1)}px, ${(c.top + (1 - s.y) * c.height).toFixed(1)}px)`;
    }
    if (k > 3600) cfNow = null;
    return k <= 3600;
  });
}
function fireTracers(e, count = 1) {
  const out = e.dir === 'out', k = kindOf(e), there = vec(e.lat, e.lon).normalize(), here = vec(home.lat, home.lon).normalize();
  const shot = tracers.fire({ from: out ? here : there, to: out ? there : here, color: COLORS[k], count, inbound: !out, edge: layerOf(e) === 'edge' }, simNow);
  if (shot && layerOf(e) === 'edge') shieldTag(e, count, shot);
  if (!shot || count <= HEAVY_AT) return;
  const tag = textSprite(`×${count}`, COLORS[k], 256), p = new THREE.Vector3(); tag.scale.set(6, 2.25, 1);
  addEffect(tag, age => {
    const t = age / shot.dur;
    if (t >= shot.tHit) { tag.material.map.dispose(); return false; }
    tag.position.copy(shot.path(t, p)).multiplyScalar(1.035); return true;
  });
}
const loadModel = url => new GLTFLoader().loadAsync(url).then(g => g.scene);
const models = createModels(THREE, { loadModel, files: { jet: '/static/models/su30/su30.gltf', missile: '/static/models/aim120/aim120.gltf',
    breach: '/static/models/hwasong17/hwasong17.gltf', launcher: '/static/models/nasams/nasams.gltf',
    truck: '/static/models/hwatruck/hwatruck.gltf' },
  async prepare(model) {
    const r = world.renderer();
    model.traverse(o => { if (o.isMesh && o.material.map) r.initTexture(o.material.map); });
    await r.compileAsync(model, world.camera(), scene);
  } });
const launcher = createLauncher(THREE, { R, scene, home: () => home, dirOf: (lat, lon) => vec(lat, lon).normalize(), models, trailMesh, pushTrail, glowSprite, explode, emitSmoke });
const jets = createJets(THREE, { R, scene, home: () => home, dirOf: (lat, lon) => vec(lat, lon).normalize(), dome: () => dome,
  tracers, trailMesh, pushTrail, textSprite, glowSprite, models, launcher, explode, emitSmoke });
const strike = createStrike(THREE, { R, scene, addEffect, trailMesh, pushTrail, glowSprite, explode, emitSmoke, models });
const damage = createDamage(THREE, { dome: () => dome, time: () => timeUniform.value, glowSprite, emitSmoke, label: text => {
  const el = document.querySelector('.hm-dome');
  if (el) { el.textContent = text || 'DOME ACTIVE'; el.classList.toggle('hurt', !!text); }
} });
const breachKey = e => `${e.ip}|${e.ts}`;
let cineKey = '';
const PANEL_WAIT = 2800;          // let the explosion be seen before the alert panel covers it
function breachPoint(e) {           // where on the dome a breach from there lands
  const k = strike.course(vec(e.lat, e.lon).normalize(), vec(home.lat, home.lon).normalize(), dome);
  return k.path(k.tHit, new THREE.Vector3());
}
function launchBreach(e) {
  breachesUp++; flying++;
  rings.push({ lat: e.lat, lng: e.lon, rgb: RGB.critical, r: 9, speed: 8, period: 300, until: Date.now() + 1200 }); renderRings.dirty = true; renderRings();
  director.lastShot = performance.now();
  strike.fire({ from: vec(e.lat, e.lon).normalize(), to: vec(home.lat, home.lon).normalize(), color: COLORS.critical, dome, onHit(p) {
    breachesUp--; flying--; breachLanded = performance.now() + PANEL_WAIT;
    flashDome(COLORS.critical, 1.6); rippleAt(dome, p, COLORS.critical, 3);
    damage.breach(p, breachKey(e), !(replay && replay.sched.some(s => s.e === e)));
    heatAt(dome, p, COLORS.critical, 1.6, 6);
    director.bangUntil = performance.now() + 5000;
    setTimeout(() => { intrusionAlert(e); armCine(e); }, PANEL_WAIT);
  } });
}
const JET_AT = 3;                 // this many failed logins from one place within a minute scramble a jet
function launch(e, count, total) {      // count: attacks waiting now; total: all from there in the last minute
  const home_in = e.dir !== 'out' && layerOf(e) !== 'edge', k = kindOf(e);
  if (k === 'critical' && home_in) launchBreach(e);
  else if (e.kind === 'critical') launchMissile(e, total);
  else if (k === 'auth' && home_in && total >= JET_AT && jets.engage(originKey(e), e, COLORS.auth, count)) { sites.alarm(e.ip); return; }
  else {
    const base = e.dir !== 'out' && count <= HEAVY_AT ? sites.stage(e.ip) : null;
    if (base) launchIncoming(e, total, base); else { sites.alarm(e.ip); fireTracers(e, total); }
  }
}
const orbital = createOrbital(THREE, { R, scene, loadModel, glowSprite, explode, emitSmoke, gold: GOLD, safe: SAFE, red: COLORS.critical,
  home: () => home, dirOf: (lat, lon) => vec(lat, lon).normalize(),
  groundRing(b) { rings.push({ lat: b.lat, lng: b.lon, rgb: '210,176,86', r: 9, speed: 6, period: 380, until: Date.now() + 1500 }); renderRings.dirty = true; renderRings(); },
  markBlocked: b => containmentRing(b), markFailed: b => failedMark(b), stillBlocked: b => blocks.has(b.ip),
  // let the attack finish, and leave the alert on screen for a moment, before the laser answers it
  busy: () => breachesUp > 0 || cine.on || cine.pending || performance.now() - breachLanded < 2600 || queue.some(e => e.kind === 'critical' && shown(e)),
  onStart: (b, fail) => { document.body.classList.add('lasing'); if (view === 'track') director.strike(b, fail); },
  onEnd: () => { document.body.classList.remove('lasing'); director.strikeOver(); }
});
// Quiet mode: nothing flying, queued, alerting or replaying, and VIEW TRACK (VIEW HOME keeps the globe centred).
// After 45 s of that the tour starts; on ?replay=loop one round plays between passes instead. Key Q starts it now.
const weather = createWeather(THREE, { R, scene, sun: sunUniform, time: timeUniform, noise: NOISE_GLSL, live: liveClouds, snow: snowToday, rain: rainNow, bolts: boltUniform, eye: () => world.camera().position, dirOf: (lat, lon) => vec(lat, lon).normalize() });
const moon = { dir: new THREE.Vector3(0, 0, 1), pos: new THREE.Vector3(0, 0, 6000), lit: 0, apart: 0, text: '' };
function placeMoon() {
  const m = moonNow(); moon.dir.copy(vec(m.lat, m.lng)).normalize(); moon.pos.copy(moon.dir).multiplyScalar(R * m.dist);
  moonUniform.value.copy(moon.dir).multiplyScalar(Math.pow(m.lit, 1.5));
  moon.lit = m.lit; moon.apart = m.apart; moon.text = `${phaseName(m.apart)} · ${Math.round(m.lit * 100)}% LIT`;
}
placeMoon(); setInterval(placeMoon, 20000);
const sites = createSites(THREE, { R, scene, home: () => home, launcher: () => launcher.position, dirOf: (lat, lon) => vec(lat, lon).normalize(), models, glowTex, emitSmoke,
  sun: () => sunUniform.value, time: () => timeUniform.value, hidden: () => cine.on, shown: s => layer === 'all' || (layer === 'edge' ? s.edge : s.home) > 0, onChange: () => renderPoints(),
  onGrow(s) { rings.push({ lat: s.lat, lng: s.lon, rgb: RGB.critical, r: 10, speed: 4, period: 700, until: Date.now() + 5000 }); renderRings.dirty = true; renderRings(); } });
let bare = false;                  // true while the tour is close to the ground: the origin markers would be big blocks
const station = createStation(THREE, { R, scene, loadModel, weather, sun: sunUniform, dirOf: (lat, lon) => vec(lat, lon).normalize() });
const tour = createTour(THREE, { station, site: () => sites.biggest, moon, weather, kpText, onBare: v => { bare = v; if (v) world.pointsData([]); else renderPoints(); }, R, world, home: () => home, dirOf: (lat, lon) => vec(lat, lon).normalize(), sun: () => sunUniform.value,
  satellite: () => orbital.position, launcher: () => launcher.position, scar: () => damage.scar,
  calm: () => view !== 'track' || hand.on ? null : !replay && !queue.length && !flying && !jets.active && !jets.count && !launcher.busy && !tracers.count && !alertOn && !cine.on && !cine.pending && !orbital.active && !orbital.pending &&
    !director.visiting && !director.featured && performance.now() > director.bangUntil,
  onTag: t => director.tag('calm', `<b>◌ QUIET</b> ${t}`),
  onChange: on => { document.body.classList.toggle('touring', on); if (!on) director.label = ''; }
});
// Breach replay (createReplay in weapons.js): starts 4 s after the alert appears, then the alert comes back for 8 s.
// In the 24-hour replay only the newest breach gets it. VIEW HOME never does (it keeps the globe centred).
const CINE_SHOTS = ['LAUNCH', 'IMPACT'];
const cineEl = document.createElement('div'), cutEl = document.createElement('div');
cineEl.id = 'cine'; cutEl.id = 'cut';
cineEl.innerHTML = '<div class="cn-top"><b>◂◂ BREACH REPLAY</b><em id="cn-shot"></em></div>' +
  '<div class="cn-card"><div class="cn-ip"><span class="iso" id="cn-iso"></span><b id="cn-ip"></b></div><div id="cn-place"></div><div id="cn-what"></div><div id="cn-state"></div></div>';
$('globe').after(cutEl); document.body.appendChild(cineEl);
function cineStatus(b, failed) {
  const el = $('cn-state');
  if (!el) return;
  el.className = b ? 'ok' : '';
  el.textContent = b ? '◉ BLOCKED AT ROUTER' : failed ? '⚠ ROUTER BLOCK FAILED' : '⚠ GOT THROUGH THE DOME';
}
const homeBreach = e => e.dir !== 'out' && layerOf(e) !== 'edge' && kindOf(e) === 'critical';
const cine = createReplay(THREE, { R, world, scene, strike, trailMesh, pushTrail, glowSprite, emitSmoke, models, dome: () => dome,
  blocked: () => view !== 'track' || queue.some(e => homeBreach(e) && shown(e)) ? 'no' : breachesUp > 0 ? 'wait' : '',
  onShot: i => { if (!i) damage.hold(cineKey, true); $('cn-shot').textContent = `${i + 1}/2 ${CINE_SHOTS[i]}`; },
  onCut: k => { cutEl.style.opacity = k; },
  onHit(p) {
    flashDome(COLORS.critical, 1.2); rippleAt(dome, p, COLORS.critical, 2.4); heatAt(dome, p, COLORS.critical, 1.2, 6);
    damage.breach(p, cineKey, false);
  },
  onEnd() {
    document.body.classList.remove('cine'); renderPoints(); damage.hold(cineKey, false);
    director.label = ''; director.lastShot = performance.now() - CAM.quiet;
    if (alertOn) { clearTimeout(intrusionTimer); intrusionTimer = setTimeout(alertDone, 8000, alertOn); }
  }
});
// Really stopped: dropped by the router, or a Cloudflare action that starts with "block". Nothing else is shown as intercepted.
const stoppedBy = e => e.dir === 'out' ? '' : layerOf(e) === 'edge' ? (/^block\b/i.test(e.sig || '') ? 'CLOUDFLARE' : '') : kindOf(e) === 'blocked' ? 'ROUTER' : '';
const duel = createDuel(THREE, { R, launcher, models, addEffect, trailMesh, pushTrail, glowSprite, explode, emitSmoke });
function launchIncoming(e, count, base) {
  const by = stoppedBy(e), edge = layerOf(e) === 'edge', color = COLORS[kindOf(e)], barrier = edge ? shield : dome, to = vec(home.lat, home.lon).normalize();
  flying++;
  const shot = duel.fly({ from: vec(e.lat, e.lon).normalize(), to, color, barrier, reach: edge ? 1.02 : by ? INTERCEPT_AT : 1.02, stage: base, stopped: !!by, now: () => simNow, onHit(p) {
    flying--;
    if (by) {
      explode(p, color, 4 * HIT_SCALE, { smokeAmt: 0.8 }); explode(p, GOLD, 2.4 * HIT_SCALE, { ring: false, smokeAmt: 0.3 });
      if (edge) { rippleAt(shield, p, '#dfe6f0', 0.9); shield.flash = Math.min(0.6, shield.flash + 0.3); } else rippleAt(dome, p, GOLD, 0.45);
    } else { explode(p, color, 1.6, { smokeAmt: 0.3 }); heatAt(barrier, p, color, 0.5); rippleAt(barrier, p, color, 0.8); if (!edge) damage.hit(p); }
  } });
  const src = { lat: e.lat, lng: e.lon }, dst = { lat: home.lat, lng: home.lon };
  director.launch(e, src, dst, shot.total);
  director.shots[director.shots.length - 1].near = performance.now() + 1800;
  if (edge) shieldTag(e, count, shot);
}
function armCine(e) {
  if (replay) {
    const all = replay.sched.filter(s => homeBreach(s.e));
    if (all.some(s => s.e === e) && all[all.length - 1].e !== e) return;
  }
  cine.arm(vec(e.lat, e.lon).normalize(), vec(home.lat, home.lon).normalize(), COLORS.critical, 4, () => {
    $('cn-iso').textContent = e.iso || ''; $('cn-ip').textContent = e.ip === 'demo' ? 'DEMO ATTACK' : e.ip || 'UNKNOWN ADDRESS';
    $('cn-place').textContent = place(e); $('cn-what').textContent = e.desc || e.sig || 'Severity ' + (e.level || 12) + ' security alert';
    cineKey = breachKey(e);
    clearTimeout(intrusionTimer);                                     // the alert waits underneath and comes back afterwards
    document.body.classList.add('cine'); world.pointsData([]);         // the origin markers would be big blocks from this close
  });
}
const restThenReplay = () => tour.rest(() => { if (loop && !replay) startReplay(true); });
function failedMark(b) {         // the attacker stays marked in red for as long as the server reports the failure
  const g = new THREE.Group(), at = vec(b.lat, b.lon, 0.012);
  g.position.copy(at); g.quaternion.setFromUnitVectors(new THREE.Vector3(0, 0, 1), at.clone().normalize());
  const m = new THREE.MeshBasicMaterial({ color: COLORS.critical, transparent: true, side: THREE.DoubleSide, depthWrite: false });
  const ring = new THREE.Mesh(new THREE.RingGeometry(0.9, 1, 64), m), tag = textSprite('NOT CONTAINED', COLORS.critical, 640);
  tag.scale.set(36, 5.4, 1); tag.center.set(0.5, 2.1); tag.material.depthTest = true; g.add(ring, tag);
  addEffect(g, age => { const k = (age % 1300) / 1300; ring.scale.setScalar(2.5 + 5 * k); m.opacity = 0.9 * (1 - k); return knownFailed.has(b.ip); });
}

// Attacker card: follows the attacks as they fly; a breach, or an attacker being cut off, keeps its card up until that is over.
const card = createCard({ site: ip => sites.of(ip), home: () => home, svc, place, colorOf: k => COLORS[k] || COLORS.alert,
  when: ts => new Date(ts * 1000).toLocaleString('en-US', { timeZone: TZ, hourCycle: 'h23', hour: '2-digit', minute: '2-digit' }),
  date: ts => new Date(ts * 1000).toLocaleDateString('en-US', { timeZone: TZ, month: 'short', day: 'numeric' }).toUpperCase(),
  pinned: () => alertOn || (director.visiting && performance.now() < director.visiting.until ? director.visiting.b : null),
  outcome(e, kind) {
    const b = blocks.get(e.ip);
    if (b) return { ok: true, text: `◉ CUT OFF AT ROUTER · ${leftStr(b.expires)}` };
    if (defense && defense.failed.includes(e.ip)) return { text: '⚠ ROUTER BLOCK FAILED' };
    return { critical: { text: '⚠ RAISED A BREACH ALERT' }, auth: { text: 'FAILED LOGINS' }, ids: { text: 'SPOTTED BY INTRUSION SENSOR' },
      edge: { ok: true, text: '◉ STOPPED BY CLOUDFLARE' }, blocked: { ok: true, text: '◉ STOPPED BY ROUTER' } }[kind] || { text: 'ALERT RAISED' };
  } });

const health = createHealth();
startAutoScroll();
const recap = createRecap({ tz: TZ });
const traffic = createTraffic(THREE, { R, scene, home: () => home, dirOf: (lat, lon) => vec(lat, lon).normalize(),
  show: () => cine.on || bare || layer === 'edge' ? 0 : alertOn || breachesUp > 0 || orbital.active ? 0.15 : flying || jets.active || tracers.count ? 0.45 : 1 });

// launch queue so bursts don't all fire in the same frame
const queue = [];
let lastLaunch = 0;
const launchLog = new Map();   // origin -> recent launch times
const originKey = e => `${layerOf(e)}:${kindOf(e)}:${e.dir === 'out' ? 'o' : 'i'}:${(+e.lat).toFixed(1)},${(+e.lon).toFixed(1)}`;
function scheduleLaunches(now) {
  if (!queue.length || cine.on) return;      // attacks wait for the breach replay; a new breach ends it
  const heavy = queue[0].kind === 'critical';
  if (!heavy && ['charge', 'fire'].includes(orbital.phase)) return;   // keep the laser's shot clear; they fly right after
  if (heavy ? flying >= MAX_FLYING || now - lastLaunch < LAUNCH_GAP_MS : now - lastLaunch < TRACER_GAP_MS) return;
  lastLaunch = now;
  const e = queue.shift();
  if (!shown(e)) return;
  // Many attacks from one place: once more than HEAVY_AT have come from there in the last minute, the ones waiting
  // in the queue fly together as one heavy missile. Breaches are never merged (each raises its own alert).
  const key = originKey(e);
  const recent = (launchLog.get(key) || []).filter(t => now - t < 60000);
  let count = 1;   // how many queued attacks this missile carries
  const same = queue.filter(x => shown(x) && originKey(x) === key);
  if (kindOf(e) !== 'critical' && recent.length + same.length + 1 > HEAVY_AT) {
    for (const x of same) queue.splice(queue.indexOf(x), 1);
    count = same.length + 1;
  }
  for (let i = 0; i < count; i++) recent.push(now);
  launchLog.set(key, recent.slice(-200));
  if (launchLog.size > 500) launchLog.delete(launchLog.keys().next().value);
  card.offer(e);
  launch(e, count, recent.length);   // size and ×N tag reflect everything from there in the last minute
}

// ------------------------------------------------------------------ the sky, lens flare, focus, quality
try { sky = createSky(THREE, world, $('globe'), { pixelRatio: PIXEL_RATIO, sunDir: sunUniform.value, moon }); document.body.style.backgroundImage = 'none'; }
catch (err) { console.warn('sky off (keeping the static star picture):', err); }

const _sun = new THREE.Vector3(), _cd = new THREE.Vector3();
function updateLens() {
  if (!post) return;
  // lens flare: the Sun on screen and not hidden by the Earth (closest approach of the camera->sun ray vs radius)
  const cam = world.camera();
  const s = sunUniform.value, c = cam.position;
  const tc = -c.dot(s), miss = tc > 0 ? _cd.copy(c).addScaledVector(s, tc).length() : Infinity;
  let vis = Math.min(1, Math.max(0, (miss - R * 1.0) / (R * 0.06)));
  _sun.copy(c).addScaledVector(s, 5000).project(cam);
  if (_sun.z > 1) vis = 0;
  const edge = Math.min(1, Math.max(0, 1.15 - Math.max(Math.abs(_sun.x), Math.abs(_sun.y))) / 0.25);
  post.setSun(_sun.x * 0.5 + 0.5, _sun.y * 0.5 + 0.5, vis * edge);
  // focus blur toward the dome during a close-up
  const away = cine.on || jets.active || performance.now() < director.bangUntil + 4000 || director.visiting && director.visiting.strike || !director.closeUp && director.lastStrike && performance.now() - director.lastStrike < 9000;
  const f = away ? 0 : Math.max(0, Math.min(1, (CAM.alt - director.alt) / (CAM.alt - CAM.close)));
  const d = dome && f > 0.02 ? toScreen(dome.center) : null;
  post.setFocus(d ? d.x : 0.5, d ? d.y : 0.5, d ? f * f * 0.9 : 0);
}

// Quality watch: after things settle, if the screen averages under 40 fps for a few seconds, step down a level.
const fpsWin = { t0: 0, n: 0, start: performance.now() };
function applyQuality(q) {
  fxQuality = q;
  fxUniform.value = q;
  if (post) post.setQuality(q);
  console.info('graphics quality', q);
}
applyQuality(fxQuality);
function watchFps(now) {
  if (FX_FORCED !== null || fxQuality === 0 || document.hidden || now - fpsWin.start < 10000) return;
  if (!fpsWin.t0) { fpsWin.t0 = now; fpsWin.n = 0; return; }
  fpsWin.n++;
  if (now - fpsWin.t0 >= 4000) {
    const fps = fpsWin.n * 1000 / (now - fpsWin.t0);
    fpsWin.t0 = 0;
    if (fps < 40) { applyQuality(fxQuality - 1); fpsWin.start = now; }
  }
}

// Performance readout: quality level, frame rate and slowest frame over the last 5 s, shown small in the corner
// of the globe (key F hides it) and sent with each poll so the server can report what the kiosk is doing.
const perf = { fps: 0, worst: 0, n: 0, sum: 0, max: 0, t0: performance.now(), gpu: '' };
try {
  const gl = world.renderer().getContext(), ext = gl.getExtension('WEBGL_debug_renderer_info');
  perf.gpu = String(ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER)).slice(0, 120);
} catch (err) { /* unknown */ }
const fxEl = document.createElement('div');
fxEl.id = 'fxstat';
document.body.appendChild(fxEl);
try { if (localStorage.getItem('gd-fxstat') !== 'on') fxEl.classList.add('hidden'); } catch (err) { /* private mode */ }
function trackPerf(now, rdt) {
  perf.n++; perf.sum += rdt; perf.max = Math.max(perf.max, rdt);
  if (now - perf.t0 < 5000) return;
  perf.fps = Math.round(perf.n * 1000 / (now - perf.t0)); perf.worst = Math.round(perf.max);
  perf.n = 0; perf.sum = 0; perf.max = 0; perf.t0 = now;
  fxEl.textContent = `FX ${fxQuality} · ${perf.fps} FPS · WORST ${perf.worst} MS`;
  fxEl.classList.toggle('slow', perf.fps < 40);
}

let prev = performance.now();
// The kiosk switches its screen off when nobody is looking. Drawing stops but attacks keep arriving, so on waking:
// carry on from where things paused, skip the backlog, and still play any breach (it is what woke the screen).
const SLEEP_MS = 2000, STALE_REPLAY_MS = 10 * 60000;
function wakeUp(now, gap) {
  for (const s of new Set([...director.shots, director.featured])) if (s) { s.at += gap; s.hitAt += gap; }
  if (director.move) director.move.t0 += gap;
  lastLaunch = now + 1500;
  const keep = queue.filter(e => kindOf(e) === 'critical' && layerOf(e) !== 'edge');
  queue.splice(0, queue.length, ...keep);
  fpsWin.t0 = 0; fpsWin.n = 0; fpsWin.start = now;             // the pause is not a slow graphics card
  perf.n = 0; perf.sum = 0; perf.max = 0; perf.t0 = now;
  if (replay) {
    replay.t0 += gap;
    if (replay.endAt) replay.endAt += gap;
    if (loop && gap > STALE_REPLAY_MS) { stopReplay(); startReplay(true); }   // long sleep: replay a fresh 24 h
  }
  console.info('woke after', Math.round(gap / 1000), 's; kept', keep.length, 'breaches');
}
function frame(now) {
  if (now - prev > SLEEP_MS) { wakeUp(now, now - prev); frame.last = now; }
  const rdt = Math.min(100, now - prev); prev = now;
  if (!document.hidden) trackPerf(now, now - (frame.last || now)); frame.last = now;
  simNow += rdt;
  const dt = rdt / 1000;
  for (const fx of effects) {
    let keep = false;
    try { keep = fx.update(simNow - fx.t0); } catch (err) { keep = false; }
    if (!keep) { dispose(fx.obj); effects.delete(fx); }
  }
  timeUniform.value = simNow / 1000;
  updateDome(dt, simNow);
  updateShield(dt, simNow);
  damage.update(simNow);
  weather.update(rdt / 1000);
  station.update();
  if (booted) traffic.update(rdt / 1000);
  sites.update(rdt / 1000, simNow, world.camera());
  tracers.update(simNow);
  jets.update(dt, simNow);
  orbital.update(dt, simNow);
  updateSmoke();
  stepReplay(now);
  scheduleLaunches(now);
  if (booted) { director.update(rdt / 1000, now); tour.update(rdt / 1000, now); cine.update(rdt / 1000); card.update(now); recap.update(now, !!replay); }
  if (post) { post.update(dt); updateLens(); post.bloom = 0.8; }
  if (sky) sky.render();
  watchFps(now);
  requestAnimationFrame(frame);
}
requestAnimationFrame(frame);

// ------------------------------------------------------------------ globe.gl layers (rings, beacons, label)
function renderRings() {
  const now = Date.now();
  const before = rings.length;
  rings = rings.filter(r => r.until > now);
  if (before === rings.length && !renderRings.dirty) return;
  renderRings.dirty = false;
  world.ringsData([...rings]);
}
function renderPoints() {
  if (cine.on || bare) return;
  world.pointsData([...origins.values()].filter(o => (layer === 'all' || o.layer === layer) && !sites.covers(o.lat, o.lng)).map(o => ({
    lat: o.lat, lng: o.lng, color: COLORS[o.kind], radius: 0.28,
    alt: Math.min(0.03, 0.006 + Math.log10(1 + o.n) * 0.008)
  })));
}
function homeLayers() {
  // HTML call-out for home (crisp text, styled like the rest of the HUD)
  const el = document.createElement('div');
  el.className = 'hm';
  el.innerHTML = `<div class="hm-line"></div><div class="hm-box"><b>${esc(home.label || 'GOLDEN DOME')}</b>` +
    `<span>${home.lat.toFixed(2)}°N ${Math.abs(home.lon).toFixed(2)}°W · <i class="hm-dome">DOME ACTIVE</i></span><span class="hm-cf"></span></div>`;
  world.htmlElementsData([{ lat: home.lat, lng: home.lon, el }]);
  buildDome();
  buildShield();
}

// ------------------------------------------------------------------ data + HUD
function ingest(events, animate) {
  for (const e of events) {
    const k = kindOf(e);
    const key = `${layerOf(e)}:${e.lat.toFixed(1)},${e.lon.toFixed(1)}`;
    const o = origins.get(key) || { lat: e.lat, lng: e.lon, n: 0, kind: k, layer: layerOf(e) };
    o.n += 1;
    if (k === 'critical' || o.kind === 'blocked') o.kind = k;
    origins.set(key, o);
    card.add(e);
    if (!animate && homeBreach(e)) damage.seed(breachPoint(e), breachKey(e), e.ts * 1000);
    if (animate) queue.push(e);
    feed.unshift({ e, fresh: animate });
    if (animate && replay) replay.feed.unshift({ e, fresh: true, live: true });   // live attacks still show during a replay
  }
  if (queue.length > 60) queue.splice(0, queue.length - 60);
  if (origins.size > 1500) origins = new Map([...origins.entries()].slice(-1500));
  feed = feed.slice(0, 200);     // keep enough history that switching layers still fills the feed
}

function timeStr(ts) { return new Date(ts * 1000).toLocaleTimeString('en-US', { timeZone: TZ, hour12: false }); }
function ago(ts) {
  if (!ts) return '—';
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return `${Math.round(s)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

function drawFeed() {
  const rows = (replay ? replay.feed : feed).filter(f => shown(f.e)).slice(0, FEED_LIMIT);
  if (!rows.length) {
    const msg = layer === 'edge'
      ? 'NO EDGE CONTACTS.<br>Requests Cloudflare blocks or challenges on your sites appear here.'
      : 'NO CONTACTS.<br>Blocked scans, IDS detections and login attacks from the internet appear here in real time.';
    $('feed').innerHTML = `<li class="empty" style="display:block">${msg}</li>`;
    return;
  }
  $('feed').innerHTML = rows.map(({ e, fresh, live }) => {
    const k = kindOf(e);
    const tag = (live ? '<span class="livetag">LIVE</span>' : '') + (layerOf(e) === 'edge' ? '<span class="cf">CF</span>' : '');
    return `<li class="${fresh ? 'new' : ''}${live ? ' live' : ''}" style="--k:${COLORS[k]}">
      <span class="bar"></span>
      <span class="ip">${tag}<span class="iso">${esc(e.iso || '??')}</span>${esc(e.ip)}</span>
      <span class="where">${esc(place(e))}</span>
      <span class="t">${timeStr(e.ts)}</span>
      <span class="what">${esc(what(e))}</span></li>`;
  }).join('');
  (replay ? replay.feed : feed).forEach(f => { f.fresh = false; });
}

// ------------------------------------------------------------------ 24-hour replay
// Replays the last 24 h of events (both layers, honouring the layer filter). Quiet stretches are skipped:
// the replay jumps straight from one attack to the next, so a pass is only as long as the attacks in it.
// Start with the REPLAY button, the R key or ?replay=1; ?autoreplay=30 replays every 30 min when quiet.
// ?replay=loop replays continuously, back to back (the iMac kiosk); live attacks still fire instantly and
// appear in the feed tagged LIVE.
const REPLAY = {
  lead: 1500,        // pause before the first attack
  step: 1400,        // time between attacks
  minStep: 420,      // when there are many attacks, shrink the step down to this
  burst: 200,        // attacks within BURST_S seconds of each other fire as a salvo
  budget: 150000,    // aim to finish a pass in about this long
  jumpS: 900         // a gap longer than this (15 min) is announced as a time jump
};
const BURST_S = 5;
let replay = null;
let loop = false;
const clockFmt = ts => new Date(ts * 1000).toLocaleString('en-US', { timeZone: TZ, hour12: false,
  weekday: 'short', hour: '2-digit', minute: '2-digit' }).toUpperCase();
function gapStr(s) {
  const h = Math.floor(s / 3600), m = Math.round((s % 3600) / 60);
  return h ? `${h}H ${String(m).padStart(2, '0')}M` : `${m}M`;
}
function buildSchedule(list) {
  const step = Math.max(REPLAY.minStep, Math.min(REPLAY.step, REPLAY.budget / Math.max(1, list.length)));
  let at = REPLAY.lead;
  return list.map((e, i) => {
    const gap = i ? e.ts - list[i - 1].ts : 0;
    if (i) at += gap <= BURST_S ? Math.min(step, REPLAY.burst) : step;
    return { e, at, gap };
  });
}
async function startReplay(fromLoop = false) {
  if (replay) { if (!fromLoop) loop = false; stopReplay(); return; }   // a manual STOP also ends the loop
  let d;
  try { d = await (await fetch('/api/events?since=0', { cache: 'no-store' })).json(); } catch (err) {
    if (loop) setTimeout(() => startReplay(true), 30000);
    return;
  }
  const end = Date.now() / 1000, start = end - 86400;
  const list = d.events.filter(e => e.ts >= start && e.ts <= end + 60 && shown(e)).sort((a, b) => a.ts - b.ts);
  if (!list.length) {              // nothing to replay yet: stay live, try again in a minute
    if (loop) setTimeout(() => startReplay(true), 60000);
    return;
  }
  replay = { sched: buildSchedule(list), i: 0, t0: performance.now(), start, span: 86400, feed: [], fired: 0, endAt: 0 };
  $('replay').classList.remove('hidden');
  $('quiet').classList.add('hidden');
  $('replay-btn').classList.add('on');
  $('replay-btn').textContent = '■ STOP';
  $('rp-total').textContent = list.length;
  $('rp-count').textContent = 0;
  $('rp-clock').textContent = clockFmt(list[0].ts);
  $('rp-fill').style.width = '0%';
  $('rp-jump').classList.remove('show');
  // one tick per attack on the 24-hour track
  $('rp-ticks').innerHTML = list.map(e =>
    `<i style="left:${((e.ts - start) / 86400 * 100).toFixed(2)}%;background:${COLORS[kindOf(e)]}"></i>`).join('');
  drawFeed();
}
function stopReplay() {
  replay = null;
  $('replay').classList.add('hidden');
  $('replay-btn').classList.remove('on');
  $('replay-btn').textContent = '▶ REPLAY 24H';
  drawFeed();
  if (lastStats) drawStats(lastStats);
}
let jumpTimer = 0;
function showJump(gap) {
  const el = $('rp-jump');
  el.textContent = `▸▸ SKIPPED ${gapStr(gap)} OF QUIET`;
  el.classList.add('show');
  clearTimeout(jumpTimer);
  jumpTimer = setTimeout(() => el.classList.remove('show'), 1600);
}
function stepReplay(now) {
  if (!replay) return;
  if (cine.on) { const w = now - (stepReplay.last || now); replay.t0 += w; if (replay.endAt) replay.endAt += w; stepReplay.last = now; return; }
  stepReplay.last = now;
  const el = now - replay.t0;
  let added = false;
  while (replay.i < replay.sched.length && replay.sched[replay.i].at <= el) {
    const { e, gap } = replay.sched[replay.i++];
    if (gap >= REPLAY.jumpS) showJump(gap);
    queue.push(e);
    replay.feed.unshift({ e, fresh: true });
    replay.fired++;
    added = true;
    $('rp-clock').textContent = clockFmt(e.ts);
    $('rp-fill').style.width = `${Math.min(100, (e.ts - replay.start) / replay.span * 100)}%`;
  }
  if (added) {
    replay.feed = replay.feed.slice(0, 200);
    $('rp-count').textContent = replay.fired;
    drawFeed();
  }
  if (replay.i >= replay.sched.length && !replay.endAt) replay.endAt = now;
  if (replay.endAt && now - replay.endAt > (loop ? 3000 : 6000) && !queue.length && !flying) {
    stopReplay();
    if (loop) restThenReplay();
  }
}

function setLayer(next) {
  if (!LAYERS.includes(next) || next === layer) return;
  layer = next;
  try { localStorage.setItem('gd-layer', layer); } catch (err) { /* private mode */ }
  if (shield) shield.group.visible = layer !== 'home';
  document.querySelectorAll('#layers button[data-layer]').forEach(b => b.classList.toggle('on', b.dataset.layer === layer));
  if (replay) { stopReplay(); startReplay(true); }   // rebuild the replay for the new layer
  card.clear(); drawFeed(); renderPoints();
  if (lastStats) drawStats(lastStats);
}
document.querySelectorAll('#layers button[data-layer]').forEach(b => {
  b.classList.toggle('on', b.dataset.layer === layer);
  b.addEventListener('click', () => setLayer(b.dataset.layer));
});
$('replay-btn').addEventListener('click', () => startReplay());
$('view-btn').addEventListener('click', () => setView(view === 'track' ? 'home' : 'track'));
setView(view);
window.addEventListener('keydown', ev => {
  const i = '123'.indexOf(ev.key);
  if (i >= 0) setLayer(LAYERS[i]);
  if (ev.key === 'r' || ev.key === 'R') startReplay();
  if (ev.key === 'q' || ev.key === 'Q') { if (replay) { stopReplay(); if (loop) restThenReplay(); } if (tour.on) tour.skip(); else tour.start(); }
  if (ev.key === 'v' || ev.key === 'V') setView(view === 'track' ? 'home' : 'track');
  if (ev.key === 'd' || ev.key === 'D') recap.swap();
  if (ev.key === 't' || ev.key === 'T') traffic.toggle();
  if (ev.key === 'Escape' && replay) stopReplay();
  if (ev.key === 'f' || ev.key === 'F') {
    const off = fxEl.classList.toggle('hidden');
    try { localStorage.setItem('gd-fxstat', off ? 'off' : 'on'); } catch (err) { /* private mode */ }
  }
});
{
  const q = new URLSearchParams(location.search);
  if (q.get('replay') === '1') setTimeout(startReplay, 4000);
  if (q.get('replay') === 'loop') { loop = true; setTimeout(() => startReplay(true), 4000); }
  const every = parseInt(q.get('autoreplay') || '0', 10);
  if (every > 0) {
    setInterval(() => {   // only when nothing live has happened in the last 10 minutes
      if (!replay && lastStats && (!lastStats.last_event_ts || Date.now() / 1000 - lastStats.last_event_ts > 600)) startReplay();
    }, every * 60000);
  }
}

function bars(el, rows, label) {
  if (!rows.length) { el.innerHTML = '<li class="empty">No data yet</li>'; return; }
  rows = rows.slice(0, 8);
  const max = rows[0].n;
  el.innerHTML = rows.map(r => `<li><div class="row"><span>${label(r)}</span><span>${r.n.toLocaleString()}</span></div>
    <div class="track"><div class="fill" style="width:${Math.max(4, (r.n / max) * 100)}%"></div></div></li>`).join('');
}

let lastStats = null;
function drawStats(all) {
  lastStats = all;
  const by = all.by_layer || {};
  const s = (layer !== 'all' && by[layer]) || all;
  $('c-home').textContent = (by.home ? by.home.events_24h : all.events_24h).toLocaleString();
  $('c-edge').textContent = (by.edge ? by.edge.events_24h : 0).toLocaleString();
  const cfLine = document.querySelector('.hm-cf'), cfN = by.edge ? by.edge.events_24h : 0;
  if (cfLine) cfLine.textContent = layer === 'home' ? '' : `CLOUDFLARE SHIELD · ${cfN.toLocaleString()} STOPPED · 24H`;
  $('c-ips').textContent = s.unique_ips_24h.toLocaleString();
  $('c-countries').textContent = s.countries_24h.toLocaleString();
  $('c-last').textContent = ago(s.last_event_ts);
  bars($('top-countries'), s.top_countries, r => `<span class="iso">${esc(r.iso || '??')}</span>${esc(r.country || 'Unknown')}`);
  const targets = [...s.top_ports.map(r => ({ label: esc(svc(r.port)), n: r.n })),
                   ...(s.top_hosts || []).map(r => ({ label: `<span class="cf">CF</span>${esc(r.host)}`, n: r.n }))]
    .sort((a, b) => b.n - a.n).slice(0, 8);
  bars($('top-ports'), targets, r => r.label);
  $('quiet').classList.toggle('hidden', s.events_24h > 0 || !!replay || recap.on);
}

// ------------------------------------------------------------------ phone notifications (Pushover) sent
let pushKey = null, pushNewest = null;
const pdesc = p => String(p.desc || '').replace(/^Golden Dome:\s*/i, '');
const PUSH_TITLE = { 'Backup failure': 'BACKUP FAILURE', 'Attacker blocked': 'ATTACKER BLOCKED', 'Defense failed': 'DEFENSE FAILED' };
function pushColor(p) {
  if (p.kind === 'Attacker blocked') return SAFE;
  if (p.kind === 'Backup failure') return 'var(--lav)';
  return p.level >= 15 ? 'var(--critical)' : p.level >= 13 ? 'var(--rust)' : 'var(--amber)';
}
function drawPushes(list) {
  const key = list.map(p => p.ts).join(',');
  if (key === pushKey) {          // only the "x min ago" ages need refreshing
    document.querySelectorAll('#pushes [data-ts]').forEach(el => { el.textContent = ago(+el.dataset.ts); });
    return;
  }
  const newest = list.length ? list[0].ts : 0;
  if (pushNewest !== null && newest > pushNewest) announcePush(list[0]);
  pushKey = key; pushNewest = newest;
  if (!list.length) {
    $('pushes').innerHTML = '<li class="empty" style="display:block">No phone alerts sent recently.<br>' +
      'When Golden Dome pushes an alert to your phone it shows here too.</li>';
    return;
  }
  const now = Date.now() / 1000;
  $('pushes').innerHTML = list.map(p => {
    const fresh = now - p.ts < 900;
    const meta = [esc(p.host),
      p.src ? `from <span class="ipx">${esc(p.src)}</span>${p.iso ? ` <span class="iso">${esc(p.iso)}</span>` : ''}` : '',
      p.site ? esc(p.site) : ''].filter(Boolean).join(' · ');
    return `<li class="${fresh ? 'fresh' : ''}" style="--p:${pushColor(p)}">
      <span class="lv">${p.kind === 'Backup failure' ? 'BACKUP' : 'LVL ' + esc(p.level)}</span>
      <span class="ds">${fresh ? '<span class="newtag">NEW</span>' : ''}${esc(pdesc(p))}</span>
      <span class="pt">${timeStr(p.ts).slice(0, 5)} · <span data-ts="${p.ts}">${ago(p.ts)}</span></span>
      <span class="mt">${meta}</span></li>`;
  }).join('');
}
let incomingTimer = 0;
function announcePush(p) {
  $('in-title').textContent = (PUSH_TITLE[p.kind] || 'SECURITY ALERT') + ' · PHONE ALERT SENT';
  $('in-desc').textContent = `${pdesc(p)} — ${p.host}${p.src ? ' · ' + p.src : ''}`;
  $('incoming').classList.remove('hidden');
  const c = document.querySelector('.comms');
  c.classList.remove('flash'); void c.offsetWidth; c.classList.add('flash');
  flashDome(p.kind === 'Attacker blocked' ? SAFE : COLORS.critical, 1.2);
  clearTimeout(incomingTimer);
  incomingTimer = setTimeout(() => $('incoming').classList.add('hidden'), 12000);
}

function setStatus(cls, text) { const el = $('status'); el.className = `pill ${cls}`; el.textContent = text; }

async function poll() {
  try {
    const r = await fetch(`/api/events?since=${seq}&fx=${fxQuality}&fps=${perf.fps}&worst=${perf.worst}` +
      (perf.gpu ? `&gpu=${encodeURIComponent(perf.gpu)}` : ''), { cache: 'no-store' });
    if (!r.ok) throw new Error(r.status);
    const d = await r.json();
    if (!booted) {
      home = d.home; homeLayers();
    }
    if (d.seq < seq) { seq = 0; origins.clear(); feed = []; card.reset(); }   // service restarted
    const changed = d.events.length > 0 || !booted;
    ingest(d.events, booted);
    seq = d.seq;
    booted = true;
    lastOk = Date.now();
    drawStats(d.stats);
    drawPushes(d.pushes || []);
    drawDefense(d.defense);
    health.draw(d.health);
    if (changed) { drawFeed(); renderPoints(); }
    setStatus('live', 'ONLINE');
  } catch (err) {
    if (Date.now() - lastOk > 15000) { setStatus('down', 'SIGNAL LOST'); health.lost(); }
  } finally {
    setTimeout(poll, POLL_MS);
  }
}

function tick() {
  const d = new Date();
  $('clock').textContent = d.toLocaleTimeString('en-US', { timeZone: TZ, hour12: false });
  $('date').textContent = d.toLocaleDateString('en-US', { timeZone: TZ, weekday: 'short', month: 'short', day: 'numeric' }).toUpperCase() + ' · ' + TZ_ABBR;
  // "stardate": YY + day of year + tenths of a day, in local time
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone: TZ, year: 'numeric', month: 'numeric', day: 'numeric',
    hour: 'numeric', minute: 'numeric', hourCycle: 'h23' }).formatToParts(d).map(x => [x.type, x.value]));
  const doy = Math.round((Date.UTC(+p.year, +p.month - 1, +p.day) - Date.UTC(+p.year, 0, 1)) / 86400000) + 1;
  const frac = Math.floor(((+p.hour * 60 + +p.minute) / 1440) * 10);
  $('stardate').textContent = `${String(p.year).slice(2)}${String(doy).padStart(3, '0')}.${frac}`;
  renderRings();
}

// Demo salvo for checking the animation: open the page with #demo (never shown on the kiosk URL)
if (location.hash === '#demo') {
  window.gd = { effects, queue, scene, world, get flying() { return flying; } };
  const demo = [[55.75, 37.62, 'blocked'], [39.9, 116.4, 'ids'], [-23.5, -46.6, 'blocked'], [52.5, 13.4, 'auth'],
    [35.7, 139.7, 'critical'], [1.35, 103.8, 'blocked'], [51.5, -0.1, 'blocked'], [19.4, -99.1, 'ids']];
  setTimeout(() => demo.forEach(([lat, lon, kind], i) =>
    queue.push({ lat, lon, kind, dir: 'in', ip: 'demo', ts: Date.now() / 1000 })), 2500);
  setTimeout(() => queue.push({ lat: 48.86, lon: 2.35, kind: 'ids', dir: 'out', ip: 'demo' }), 6000);
  setTimeout(() => [[50.1, 8.7], [37.6, 127.0], [-33.9, 151.2], [40.4, -3.7], [28.6, 77.2]].forEach(([lat, lon]) =>
    queue.push({ lat, lon, kind: 'edge', layer: 'edge', dir: 'in', ip: 'demo', ts: Date.now() / 1000 })), 8000);
  // a burst of 9 from one place: flies as one heavy missile
  setTimeout(() => { for (let i = 0; i < 9; i++) queue.push({ lat: -26.2, lon: 28.0, kind: 'blocked', dir: 'in', ip: 'demo', ts: Date.now() / 1000 }); }, 16000);
  // three places guessing passwords: three jets at once
  setTimeout(() => [[35.7, 139.7], [52.5, 13.4], [-23.5, -46.6]].forEach(([lat, lon]) => { for (let i = 0; i < 8; i++)
    queue.push({ lat, lon, kind: 'auth', dir: 'in', ip: 'demo', ts: Date.now() / 1000 }); }), 19000);
  setTimeout(() => orbital.strike({ lat: 59.9, lon: 30.3, ip: 'demo' }, { fail: true }), 36000);
  // a single breach: flies as a hypersonic glide vehicle and gets through
  setTimeout(() => queue.push({ lat: 59.9, lon: 30.3, kind: 'critical', dir: 'in', ip: 'demo', desc: 'DEMO breach', ts: Date.now() / 1000 }), 30000);
}

homeLayers();
renderRings();
setInterval(tick, 1000); tick();
poll();
