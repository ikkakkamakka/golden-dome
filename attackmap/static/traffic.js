/* Our own internet traffic: one faint line per country, from the last minute. The iMac counts packet sizes on a copy of the
   router's traffic, and this map's server turns addresses into countries, so the page never sees an address (/api/traffic).
   It is background: the lines step back while an attack is in the air, and disappear when the numbers are older than two minutes. */
const ASK = 30000, OLD = 120000, N = 72;

export function createTraffic(THREE, { R, scene, home, dirOf, show }) {
  const lines = new Map(), el = document.createElement('div'), V = () => new THREE.Vector3();
  let last = 0, on = true, time = 0, text = '';
  el.id = 'traffic'; document.body.appendChild(el);
  try { on = localStorage.getItem('gd-traffic') !== 'off'; } catch (err) { /* private mode */ }
  const amount = b => (b >= 1e9 ? `${(b / 1e9).toFixed(1)} GB` : b >= 1e6 ? `${Math.round(b / 1e6)} MB` : b >= 1e3 ? `${Math.round(b / 1e3)} KB` : `${Math.round(b)} B`);

  function make(l) {
    const a = dirOf(home().lat, home().lon), b = dirOf(l.lat, l.lon), ang = Math.max(1e-3, a.angleTo(b)), s = Math.sin(ang) || 1e-3;
    const pos = new Float32Array(N * 3), t = new Float32Array(N), p = V(), peak = 0.006 + 0.09 * ang / Math.PI;
    for (let i = 0; i < N; i++) {
      const k = t[i] = i / (N - 1);
      p.copy(a).multiplyScalar(Math.sin((1 - k) * ang) / s).addScaledVector(b, Math.sin(k * ang) / s).normalize().multiplyScalar(R * (1.003 + peak * Math.sin(Math.PI * k)));
      p.toArray(pos, i * 3);
    }
    const g = new THREE.BufferGeometry();
    g.setAttribute('position', new THREE.BufferAttribute(pos, 3)); g.setAttribute('t', new THREE.BufferAttribute(t, 1));
    const m = new THREE.ShaderMaterial({ transparent: true, depthWrite: false, blending: THREE.AdditiveBlending,
      uniforms: { uK: { value: 0 }, uS: { value: 0 }, uLen: { value: ang * R / 14 } },
      vertexShader: 'attribute float t; varying float vT; void main(){ vT = t; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }',
      fragmentShader: `uniform float uK, uS, uLen; varying float vT;
        void main(){                                                     // a steady thin line, with soft stretches of light moving along it
          float ends = smoothstep(0.0, 0.06, vT) * smoothstep(1.0, 0.94, vT);
          float flow = pow(0.5 + 0.5 * sin(6.2832 * (vT * uLen - uS)), 6.0);
          gl_FragColor = vec4(vec3(0.78, 0.87, 1.0) * uK * ends * (0.45 + 0.75 * flow), 1.0);
          #include <colorspace_fragment>
        }` });
    const line = new THREE.Line(g, m); line.renderOrder = 1.5; line.frustumCulled = false; scene.add(line);
    return { line, m, k: 0, want: 0, speed: 0, at: `${l.lat},${l.lon}` };
  }
  function drop(id) { const l = lines.get(id); scene.remove(l.line); l.line.geometry.dispose(); l.m.dispose(); lines.delete(id); }
  function take(d) {
    const rows = (d.lines || []).filter(l => l.in + l.out > 2000), most = Math.max(1, ...rows.map(l => l.in + l.out));
    for (const l of lines.values()) l.want = 0;
    for (const l of rows) {
      let x = lines.get(l.iso);
      if (x && x.at !== `${l.lat},${l.lon}`) { const k = x.k; drop(l.iso); x = make(l); x.k = k; lines.set(l.iso, x); }       // the busiest place there moved
      if (!x) { x = make(l); lines.set(l.iso, x); }
      const n = l.in + l.out;
      x.want = 0.16 + 0.44 * Math.min(1, Math.log10(n / 2000) / 5);
      x.speed = (l.in > l.out ? -1 : 1) * (0.10 + 0.25 * Math.sqrt(n / most));                                              // toward home when we mostly download
    }
    text = rows.length ? `<b>OUR TRAFFIC · LAST MINUTE</b> ${rows.slice(0, 4).map(l => `<i>${String(l.iso).replace(/[^A-Z]/g, '')}</i> ${amount(l.in + l.out)}`).join(' · ')}${rows.length > 4 ? ` · +${rows.length - 4}` : ''}` : '';
    last = performance.now();
  }
  async function ask() {
    if (on && !document.hidden) try {
      const r = await fetch('/api/traffic', { cache: 'no-store' });
      if (r.ok) { const d = await r.json(); if (d.at) take(d); }
    } catch (err) { /* keep the last numbers until they are too old */ }
    setTimeout(ask, ASK);
  }
  function update(dt) {
    time += dt;
    const level = !on || performance.now() - last > OLD ? 0 : show();    // 0 hidden, 1 normal, in between: something matters more
    for (const [id, l] of lines) {
      const want = l.want * level;
      l.k += (want - l.k) * Math.min(1, dt / 0.8);
      if (!l.want && l.k < 0.004) { drop(id); continue; }
      l.line.visible = l.k > 0.004; l.m.uniforms.uK.value = l.k; l.m.uniforms.uS.value += l.speed * dt;
    }
    const html = level > 0 ? text : '';
    if (el.dataset.t !== html) { el.dataset.t = html; el.innerHTML = html; }
  }
  ask();
  return { update, toggle() { on = !on; try { localStorage.setItem('gd-traffic', on ? 'on' : 'off'); } catch (err) { /* private mode */ } return on; }, get count() { return lines.size; } };
}
