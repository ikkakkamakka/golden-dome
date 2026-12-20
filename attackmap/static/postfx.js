/* Golden Dome threat map: post-processing, added as one pass to globe.gl's own EffectComposer.
   - bloom: bright things (explosions, engines, the dome, city lights) light up the air around them
   - lens flare when the Sun peeks round the Earth
   - heat shimmer: a ripple of refraction that runs out from big explosions
   - focus blur: everything away from the dome goes soft during a close-up
   quality 2 = everything; 1 = lighter bloom, no focus blur; 0 = pass off (globe.gl renders straight to screen). */
export function createPostFX(THREE, world, { pixelRatio = 1 } = {}) {
  const renderer = world.renderer();
  const composer = world.postProcessingComposer();
  composer.setPixelRatio(pixelRatio);

  const rt = () => new THREE.WebGLRenderTarget(1, 1, { type: THREE.HalfFloatType, depthBuffer: false });
  const LEVELS = 4;
  const A = Array.from({ length: LEVELS }, rt), B = Array.from({ length: LEVELS }, rt);
  const S = [rt(), rt(), rt()];                       // soft (unthresholded) copy for the focus blur
  const quadCam = new THREE.OrthographicCamera(-1, 1, 1, -1, 0, 1);
  const quad = new THREE.Mesh(new THREE.PlaneGeometry(2, 2)); quad.frustumCulled = false;
  const qScene = new THREE.Scene(); qScene.add(quad);
  const VERT = 'varying vec2 vUv; void main(){ vUv = uv; gl_Position = vec4(position.xy, 0.0, 1.0); }';
  const mat = (fragmentShader, uniforms) => new THREE.ShaderMaterial({ uniforms, vertexShader: VERT, fragmentShader,
    depthTest: false, depthWrite: false, blending: THREE.NoBlending });

  // 2x2 box downsample, optionally keeping only what is brighter than uThr (soft knee)
  const down = mat(`
    uniform sampler2D tIn; uniform vec2 uTexel; uniform float uThr; uniform float uBright; varying vec2 vUv;
    void main(){
      vec4 c = (texture2D(tIn, vUv + uTexel * vec2(-0.5, -0.5)) + texture2D(tIn, vUv + uTexel * vec2(0.5, -0.5)) +
                texture2D(tIn, vUv + uTexel * vec2(-0.5, 0.5)) + texture2D(tIn, vUv + uTexel * vec2(0.5, 0.5))) * 0.25;
      if (uBright > 0.5) {
        vec3 x = min(c.rgb, vec3(6.0));
        float l = max(x.r, max(x.g, x.b)), knee = uThr * 0.5;
        float s = clamp(l - uThr + knee, 0.0, 2.0 * knee); s = s * s / (4.0 * knee + 1e-5);
        c = vec4(x * max(s, l - uThr) / max(l, 1e-5), 1.0);
      }
      gl_FragColor = c;
    }`, { tIn: { value: null }, uTexel: { value: new THREE.Vector2() }, uThr: { value: 0.92 }, uBright: { value: 1 } });
  // separable 9-tap gaussian done with 5 linear fetches
  const blur = mat(`
    uniform sampler2D tIn; uniform vec2 uDir; varying vec2 vUv;
    void main(){
      vec4 s = texture2D(tIn, vUv) * 0.2270270270;
      s += (texture2D(tIn, vUv + uDir * 1.3846153846) + texture2D(tIn, vUv - uDir * 1.3846153846)) * 0.3162162162;
      s += (texture2D(tIn, vUv + uDir * 3.2307692308) + texture2D(tIn, vUv - uDir * 3.2307692308)) * 0.0702702703;
      gl_FragColor = s;
    }`, { tIn: { value: null }, uDir: { value: new THREE.Vector2() } });
  const waves = Array.from({ length: 4 }, () => new THREE.Vector4(0, 0, 0, 0));
  const comp = mat(`
    uniform sampler2D tScene, tB0, tB1, tB2, tB3, tSoft;
    uniform vec4 uW; uniform float uBloom; uniform vec2 uAspect;
    uniform vec4 uWaves[4]; uniform vec3 uFocus; uniform vec3 uSun;
    varying vec2 vUv;
    float disc(vec2 p, float r){ float d = length((vUv - p) * uAspect); return smoothstep(r, r * 0.82, d) * (0.55 + 0.45 * smoothstep(r * 0.4, r, d)); }
    void main(){
      vec2 off = vec2(0.0);
      for (int i = 0; i < 4; i++) {
        vec4 w = uWaves[i];
        if (w.w <= 0.0) continue;
        vec2 d = (vUv - w.xy) * uAspect; float r = length(d);
        float ring = exp(-pow((r - w.z) / (0.012 + w.z * 0.22), 2.0));
        off += d / max(r, 1e-4) * ring * w.w / uAspect;
      }
      vec2 uv = vUv + off;
      vec4 sc = texture2D(tScene, uv);
      if (uFocus.z > 0.001) {
        float m = smoothstep(0.08, 0.40, length((vUv - uFocus.xy) * uAspect)) * uFocus.z;
        sc = mix(sc, texture2D(tSoft, uv), m);
      }
      vec3 bloom = texture2D(tB0, vUv).rgb * uW.x + texture2D(tB1, vUv).rgb * uW.y +
                   texture2D(tB2, vUv).rgb * uW.z + texture2D(tB3, vUv).rgb * uW.w;
      vec3 col = sc.rgb + bloom * uBloom; float al = sc.a;
      if (uSun.z > 0.001) {
        vec2 sd = (vUv - uSun.xy) * uAspect; float sr = length(sd), an = atan(sd.y, sd.x);
        float rays = pow(abs(cos(an * 3.0)), 80.0) + 0.6 * pow(abs(cos(an * 3.0 + 0.5236)), 120.0);
        vec3 fl = vec3(1.0, 0.93, 0.82) * (rays * exp(-sr * 10.0) * 0.16 + exp(-sr * sr * 300.0) * 1.4 + exp(-sr * 10.0) * 0.22);
        fl += vec3(0.55, 0.70, 1.0) * exp(-abs(sd.y) * 220.0) * exp(-abs(sd.x) * 5.0) * 0.07;      // anamorphic streak
        vec2 ax = vec2(0.5) - uSun.xy;
        fl += vec3(0.30, 0.55, 1.00) * disc(uSun.xy + ax * 0.70, 0.035) * 0.003;                     // ghosts along the axis
        fl += vec3(0.95, 0.60, 0.25) * disc(uSun.xy + ax * 1.15, 0.060) * 0.002;
        fl += vec3(0.40, 0.95, 0.60) * disc(uSun.xy + ax * 1.45, 0.022) * 0.003;
        fl += vec3(0.70, 0.45, 1.00) * disc(uSun.xy + ax * 1.90, 0.110) * 0.0015;
        fl *= uSun.z;
        al = max(sc.a, pow(clamp(max(fl.r, max(fl.g, fl.b)), 0.0, 1.0), 1.0 / 2.2));      // colours may not exceed the alpha
        col += fl;
      }
      gl_FragColor = vec4(col, al);
      #include <colorspace_fragment>
    }`, {
    tScene: { value: null }, tB0: { value: null }, tB1: { value: null }, tB2: { value: null }, tB3: { value: null }, tSoft: { value: null },
    uW: { value: new THREE.Vector4(0.55, 0.75, 0.85, 0.9) }, uBloom: { value: 0.8 }, uAspect: { value: new THREE.Vector2(1, 1) },
    uWaves: { value: waves }, uFocus: { value: new THREE.Vector3() }, uSun: { value: new THREE.Vector3() }
  });
  const black = new THREE.DataTexture(new Uint8Array([0, 0, 0, 255]), 1, 1); black.needsUpdate = true;

  let quality = 2, w = 1, h = 1;
  const run = (m, target) => { quad.material = m; renderer.setRenderTarget(target); renderer.render(qScene, quadCam); };
  const doDown = (src, sw, sh, target, bright) => {
    down.uniforms.tIn.value = src; down.uniforms.uTexel.value.set(1 / sw, 1 / sh); down.uniforms.uBright.value = bright ? 1 : 0;
    run(down, target);
  };
  const doBlur = (a, b) => {
    blur.uniforms.tIn.value = a.texture; blur.uniforms.uDir.value.set(1 / a.width, 0); run(blur, b);
    blur.uniforms.tIn.value = b.texture; blur.uniforms.uDir.value.set(0, 1 / a.height); run(blur, a);
  };

  const pass = {
    enabled: true, needsSwap: true, clear: false, renderToScreen: false,
    setSize(width, height) {
      w = Math.max(1, width); h = Math.max(1, height);
      for (let i = 0; i < LEVELS; i++) {
        const k = 2 ** (i + 1);
        A[i].setSize(Math.max(1, Math.floor(w / k)), Math.max(1, Math.floor(h / k)));
        B[i].setSize(A[i].width, A[i].height);
      }
      S[0].setSize(Math.max(1, w >> 1), Math.max(1, h >> 1));
      S[1].setSize(Math.max(1, w >> 2), Math.max(1, h >> 2)); S[2].setSize(S[1].width, S[1].height);
      comp.uniforms.uAspect.value.set(w / h, 1);
    },
    render(renderer_, writeBuffer, readBuffer) {
      const src = readBuffer.texture, levels = quality >= 2 ? 4 : 3;
      doDown(src, w, h, A[0], true);
      if (quality >= 2) doBlur(A[0], B[0]);
      for (let i = 1; i < levels; i++) { doDown(A[i - 1].texture, A[i - 1].width, A[i - 1].height, A[i], false); doBlur(A[i], B[i]); }
      const u = comp.uniforms;
      u.tScene.value = src;
      u.tB0.value = A[0].texture; u.tB1.value = A[1].texture; u.tB2.value = A[2].texture;
      u.tB3.value = levels > 3 ? A[3].texture : black;
      if (u.uFocus.value.z > 0.001 && quality >= 2) {
        doDown(src, w, h, S[0], false);
        doDown(S[0].texture, S[0].width, S[0].height, S[1], false);
        doBlur(S[1], S[2]); doBlur(S[1], S[2]);
        u.tSoft.value = S[1].texture;
      } else { u.uFocus.value.z = 0; u.tSoft.value = black; }
      run(comp, this.renderToScreen ? null : writeBuffer);
    },
    dispose() {}
  };
  composer.addPass(pass);

  // shimmer waves: [x, y, age s, strength]
  const live = [];
  return {
    get quality() { return quality; },
    setQuality(q) { quality = q; pass.enabled = q > 0; },
    set bloom(v) { comp.uniforms.uBloom.value = v; },
    get bloom() { return comp.uniforms.uBloom.value; },
    shimmer(x, y, strength) {
      if (quality < 2 || x < -0.1 || x > 1.1 || y < -0.1 || y > 1.1) return;
      live.push({ x, y, t: 0, s: strength });
      if (live.length > 4) live.shift();
    },
    setFocus(x, y, amt) { comp.uniforms.uFocus.value.set(x, y, amt); },
    setSun(x, y, vis) { comp.uniforms.uSun.value.set(x, y, vis); },
    update(dt) {
      for (let i = live.length - 1; i >= 0; i--) { live[i].t += dt; if (live[i].t > 0.9) live.splice(i, 1); }
      for (let i = 0; i < 4; i++) {
        const l = live[i];
        if (l) waves[i].set(l.x, l.y, l.t * 0.32, l.s * Math.pow(1 - l.t / 0.9, 2)); else waves[i].w = 0;
      }
    }
  };
}
