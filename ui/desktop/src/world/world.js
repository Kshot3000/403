// The 3D world behind the app's pages. It shows what 403 is doing, in the look of 403.kshot.tech.
import {
  AdditiveBlending, BufferAttribute, BufferGeometry, CanvasTexture, Color, ConeGeometry, DoubleSide,
  ExtrudeGeometry, Group, HalfFloatType, IcosahedronGeometry, InstancedMesh, MathUtils, Mesh,
  MeshBasicMaterial, MeshPhysicalMaterial, MeshStandardMaterial, Object3D, PerspectiveCamera, PlaneGeometry,
  PMREMGenerator, Points, Quaternion, Scene, ShaderMaterial, SphereGeometry, SRGBColorSpace, Vector2, Vector3,
  WebGLRenderer, WebGLRenderTarget, NoToneMapping,
} from 'three';
import { SVGLoader } from 'three/addons/loaders/SVGLoader.js';
import { RoundedBoxGeometry } from 'three/addons/geometries/RoundedBoxGeometry.js';
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/addons/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js';
import { ShaderPass } from 'three/addons/postprocessing/ShaderPass.js';

const { lerp, clamp, smoothstep, damp } = MathUtils;
const MARK = 'M1 7 20 0l19 7v6L20 6 7 11v10q0 10 13 17 11-7 12-16l-12-5-6 2v-6l6-2 19 7q0 17-19 26Q1 34 1 21ZM12 23l8-3 7 3q-1 6-7 10-7-5-8-10Z';
const CASE_Y = -15, CORE_Y = -31;

// The same numbers every time, so the world always looks the same.
let seed = 403;
const rand = () => (seed = (seed * 16807) % 2147483647) / 2147483647;

// ---------- Light that the metal and the ice reflect ----------
function surroundings(renderer, cold = false) {
  const room = new Scene();
  const panel = (color, power, w, h, x, y, z) => {
    const m = new Mesh(new PlaneGeometry(w, h), new MeshBasicMaterial({ color: new Color(cold ? '#a9dcff' : color).multiplyScalar(power * (cold ? 0.8 : 1)), side: DoubleSide }));
    m.position.set(x, y, z); m.lookAt(0, 0, 0); room.add(m);
  };
  room.add(new Mesh(new SphereGeometry(30, 32, 24), new ShaderMaterial({
    side: DoubleSide, vertexShader: 'varying vec3 d; void main(){ d = normalize(position); gl_Position = projectionMatrix * modelViewMatrix * vec4(position,1.); }',
    fragmentShader: `varying vec3 d; void main(){ vec3 n = normalize(d);
      float band = .5 + .5 * sin(n.x * 5. + n.y * 7. + sin(n.z * 4.) * 1.6);
      vec3 c = mix(vec3(.01,.012,.03), vec3(1.1,.26,.05), pow(band, 3.));
      c += vec3(.9,.72,.6) * pow(.5 + .5 * sin(n.y * 9. - n.x * 3. + 1.), 14.) * 1.6;
      c += vec3(.03,.12,.4) * pow(.5 - .5 * sin(n.x * 4. - n.y * 3.), 4.);
      gl_FragColor = vec4(${cold ? 'vec3(.16,.5,.9) * (c.r * .8 + .03) + vec3(.5,.75,.9) * c.b * .5' : 'c'}, 1.); }` })));
  panel('#ff6a24', 9, 9, 3, -7, 3, 5);
  panel('#ff3a10', 7, 3, 12, 9, -2, 2);
  panel('#ffe6cf', 12, 10, 1.2, 1, 9, 3);
  panel('#7fc4ff', 5, 3, 9, -9, -3, -5);
  panel('#ffb27a', 6, 1, 14, 3, 0, 10);
  panel('#3d6cff', 3, 12, 3, 3, -9, -4);
  const maker = new PMREMGenerator(renderer);
  const map = maker.fromScene(room, 0.02).texture;
  maker.dispose();
  return map;
}

// ---------- Grains ----------
function grains(count) {
  const seeds = new Float32Array(count * 4);
  for (let i = 0; i < count; i++) {
    seeds.set([rand(), rand(), rand(), rand()], i * 4);
  }
  const geometry = new BufferGeometry();
  geometry.setAttribute('position', new BufferAttribute(new Float32Array(count * 3), 3));
  geometry.setAttribute('seed', new BufferAttribute(seeds, 4));
  const material = new ShaderMaterial({
    uniforms: {
      uTime: { value: 0 }, uCam: { value: 0 }, uPx: { value: 1 }, uCold: { value: 0 },
      uAlarm: { value: 0 }, uBurst: { value: 0 }, uPointer: { value: new Vector3(0, 99, 0) }, uWide: { value: 1 }, uFar: { value: 10 }, uClear: { value: 2.4 },
    },
    vertexShader: /* glsl */`
      attribute vec4 seed;
      uniform float uTime, uCam, uPx, uCold, uAlarm, uBurst, uWide, uFar, uClear;
      uniform vec3 uPointer;
      varying vec3 vColor; varying float vDim;
      const float H = 21.0;
      vec3 stream(float t) {
        float fall = seed.x * H - t * (.35 + seed.w * .4);
        float y = uCam + mod(fall - uCam, H) - H * .5;
        float pick = fract(seed.y * 4.0), lane = floor(seed.y * 4.0);
        float g = seed.z * 2. - 1.; g = g * abs(g);
        float h = pick * 2. - 1.; h = h * abs(h);
        float a, r;
        if (lane < 3.) { // three braided currents
          a = lane * 2.094 + y * .3 + t * .045 + g * .75;
          r = 4.1 + lane * .55 + h * 1.3 + sin(y * .55 + lane * 2.) * .7;
        } else { // loose grains between them
          a = pick * 6.283 + t * .02; r = 3. + seed.z * 7.5;
        }
        vec3 p = vec3(cos(a) * r, y, sin(a) * r * .85 - 1.);
        p += .3 * vec3(sin(y * 1.9 + t * .5 + seed.w * 6.), sin(a * 3. + t * .4 + seed.w * 3.), cos(y * 1.6 + seed.y * 9. + t * .3));
        return p;
      }
      void main() {
        vec3 p = stream(uTime);
        // Cold reaches out from the case. A grain glides to where it will rest.
        vec3 rest = stream(40.0 + seed.w);
        float up = seed.x * 2. - 1., turn = seed.y * 6.283 * 9.;
        rest = vec3(cos(turn) * sqrt(1. - up * up), up, sin(turn) * sqrt(1. - up * up)) * (2.1 + pow(seed.z, 1.6) * 4.2) + vec3(0., ${CASE_Y.toFixed(1)}, 0.);
        float away = length(rest - vec3(0., ${CASE_Y.toFixed(1)}, 0.));
        float near = step(seed.w, .42) * smoothstep(uCold * 8.5, uCold * 8.5 - 2.5, away) * step(.001, uCold);
        p = mix(p, rest, near);
        p += normalize(p - vec3(0., ${CASE_Y.toFixed(1)}, 0.) + .001) * uBurst * near * 2.4;
        // The pointer pushes grains aside.
        vec3 d = p - uPointer; d.z *= .45;
        float touch = exp(-dot(d, d) * .55);
        p += normalize(d + .001) * touch * .55;

        vec4 view = modelViewMatrix * vec4(p, 1.);
        float depth = -view.z;
        float size = .011 + .07 * pow(fract(seed.w * 13.), 9.0) + .014 * seed.x;
        size *= smoothstep(2.6, 5.5, depth);
        // Nothing passes in front of what the scene is about.
        vec2 off = view.xy - (viewMatrix * vec4(0., uCam, 0., 1.)).xy;
        float front = smoothstep(uFar + 1.2, uFar - .2, depth);
        size *= 1. - front * smoothstep(uClear + .9, uClear - .3, length(off * vec2(.85, 1.)));
        gl_Position = projectionMatrix * view;
        gl_PointSize = size * uPx / depth * 2.0;
        // Quieter behind the words.
        float word = uWide > .5 ? smoothstep(.12, -.3, gl_Position.x / gl_Position.w) : 0.;
        gl_PointSize *= 1. - .35 * word;

        vec3 warm = mix(vec3(.10, .085, .085), vec3(.85, .24, .06), pow(seed.y * 7.0 - floor(seed.y * 7.0), 2.2));
        warm = mix(warm, vec3(1., .78, .56), step(.93, seed.z * 11.0 - floor(seed.z * 11.0)));
        warm = mix(warm, vec3(.9, .05, .02), uAlarm * smoothstep(7., 1., length(p - vec3(0., ${CASE_Y.toFixed(1)}, 0.))) * .8);
        vec3 cold = mix(vec3(.10, .24, .36), vec3(.72, .93, 1.), seed.y);
        vColor = mix(warm, cold, near);
        vDim = smoothstep(uFar + 9., uFar - 2.5, depth) * (1. - .6 * word);
      }`,
    fragmentShader: /* glsl */`
      varying vec3 vColor; varying float vDim;
      void main() {
        vec2 q = gl_PointCoord * 2. - 1.;
        float r = dot(q, q);
        if (r > 1.) discard;
        vec3 n = vec3(q.x, -q.y, sqrt(1. - r));
        float light = .22 + .95 * max(0., dot(n, normalize(vec3(-.5, .8, .6))));
        float shine = pow(max(0., dot(n, normalize(vec3(-.35, .6, .85)))), 28.);
        float edge = pow(1. - n.z, 2.5);
        vec3 c = vColor * light + vColor * edge * .8 + shine * .55;
        gl_FragColor = vec4(c * vDim, 1.);
      }`,
  });
  const points = new Points(geometry, material);
  points.frustumCulled = false;
  return points;
}

// ---------- Signs on the program ----------
function canvasTexture(w, h, paint) {
  const c = document.createElement('canvas'); c.width = w; c.height = h;
  paint(c.getContext('2d'), w, h);
  const t = new CanvasTexture(c); t.colorSpace = SRGBColorSpace; t.anisotropy = 8;
  return t;
}
const SIGNS = {
  command: c => { c.beginPath(); c.moveTo(130, 150); c.lineTo(245, 255); c.lineTo(130, 360); c.moveTo(285, 365); c.lineTo(395, 365); c.stroke(); },
  app: c => { c.beginPath(); c.roundRect(105, 125, 302, 262, 36); c.moveTo(105, 212); c.lineTo(407, 212); c.stroke(); },
};
const sign = name => canvasTexture(512, 512, c => {
  c.strokeStyle = '#fff'; c.lineWidth = 40; c.lineCap = c.lineJoin = 'round';
  SIGNS[name](c);
});

// Where the camera stands on each page: height, turn, distance, tilt.
const PLACES = {
  guard: [0, 0, 10.5, 0],
  case: [CASE_Y, 0.25, 9.4, 0.1],
  alerts: [-7.5, 0.7, 11, 0.4],
  quarantine: [CASE_Y, -0.6, 11.5, 0.5],
  ai: [CORE_Y, 1.1, 10, 0.8],
  settings: [-23, -0.7, 11, 0.2],
};

// ---------- The world ----------
export function start(canvas, { fps = 30, force = false } = {}) {
  // A PC without a graphics card keeps the still pictures.
  const renderer = new WebGLRenderer({ canvas, antialias: false, powerPreference: 'low-power', failIfMajorPerformanceCaveat: !force });
  renderer.toneMapping = NoToneMapping;
  const scene = new Scene();
  const warmLight = surroundings(renderer), coldLight = surroundings(renderer, true);
  scene.environment = warmLight;
  const camera = new PerspectiveCamera(36, 1, 0.1, 80);

  // Background
  const sky = new Mesh(new PlaneGeometry(2, 2), new ShaderMaterial({
    depthTest: false, depthWrite: false,
    uniforms: { uCold: { value: 0 }, uAlarm: { value: 0 }, uAspect: { value: 1 }, uTime: { value: 0 }, uSink: { value: 0 } },
    vertexShader: 'varying vec2 v; void main(){ v = position.xy; gl_Position = vec4(position.xy, 1., 1.); }',
    fragmentShader: /* glsl */`
      varying vec2 v; uniform float uCold, uAlarm, uAspect, uTime, uSink;
      float glow(vec2 c, float s) { vec2 d = (v - c) * vec2(uAspect, 1.); return exp(-dot(d, d) * s); }
      void main() {
        vec3 c = vec3(.0012, .0014, .0024);
        float drift = sin(uTime * .13) * .25;
        vec3 ember = mix(vec3(.15, .03, .006), vec3(.12, .006, .004), uAlarm);
        vec3 ice = vec3(.012, .075, .14);
        c += mix(ember, ice, uCold) * glow(vec2(-1.05 + drift, -1.1 + uSink * .5), .55) * .6;
        c += mix(vec3(.05, .012, .02), vec3(.008, .035, .09), uCold) * glow(vec2(1.15, 1. - uSink * .6 - drift), .5) * .75;
        gl_FragColor = vec4(c, 1.);
      }`,
  }));
  sky.frustumCulled = false; sky.renderOrder = -10;
  scene.add(sky);

  const dust = grains(20000);
  scene.add(dust);

  // The emblem
  const metal = new MeshPhysicalMaterial({ color: '#ff8a55', metalness: 1, roughness: 0.13, envMapIntensity: 0.5, iridescence: 0.22, iridescenceIOR: 1.7, clearcoat: 0.5, clearcoatRoughness: 0.08 });
  // Soft ripples, so that the light runs over the flat faces like liquid.
  const flow = { value: 0 }, warmMetal = metal.color.clone();
  metal.onBeforeCompile = shader => {
    shader.uniforms.uFlow = flow;
    shader.vertexShader = shader.vertexShader.replace('void main() {', 'varying vec3 vAt;\nvoid main() { vAt = position;');
    shader.fragmentShader = shader.fragmentShader.replace('void main() {', 'varying vec3 vAt; uniform float uFlow;\nvoid main() {')
      .replace('#include <normal_fragment_maps>', `#include <normal_fragment_maps>
        vec2 q = vAt.xy * .16; q += .7 * vec2(sin(q.y * 1.7 + uFlow), cos(q.x * 1.5 - uFlow * .8));
        normal = normalize(normal + .2 * vec3(sin(q.x * 2.3 + q.y + uFlow * .6), cos(q.y * 2.1 - q.x * .8), 0.));`)
      .replace('#include <clearcoat_normal_fragment_maps>', '#include <clearcoat_normal_fragment_maps>\n clearcoatNormal = normal;');
  };
  const emblem = new Group();
  const shapes = new SVGLoader().parse(`<svg xmlns="http://www.w3.org/2000/svg"><path d="${MARK}"/></svg>`).paths.flatMap(p => p.toShapes());
  const body = new ExtrudeGeometry(shapes, { depth: 5, bevelSize: 0.55, bevelThickness: 1, bevelSegments: 5, curveSegments: 20 });
  body.center();
  const mark = new Mesh(body, metal);
  mark.scale.set(0.098, -0.098, 0.098);
  metal.side = DoubleSide;
  emblem.add(mark);
  scene.add(emblem);

  // Ordinary programs, which keep running
  const tileShape = new RoundedBoxGeometry(0.5, 0.5, 0.09, 3, 0.07);
  const tiles = new InstancedMesh(tileShape, new MeshStandardMaterial({ color: '#2a2422', metalness: 0.85, roughness: 0.28, envMapIntensity: 1.1 }), 30);
  tiles.frustumCulled = false;
  const tileSeeds = Array.from({ length: 30 }, () => [rand(), rand(), rand(), rand()]);
  scene.add(tiles);

  // The program that looks like an attack
  const incident = new Group(); incident.position.y = CASE_Y; scene.add(incident);
  const heat = new MeshStandardMaterial({ color: '#1a0503', metalness: 0.6, roughness: 0.3, emissive: '#ff1f08', emissiveIntensity: 0.3 });
  const suspect = new Group();
  suspect.add(new Mesh(new RoundedBoxGeometry(1.5, 1.5, 0.3, 5, 0.2), heat));
  const signs = { command: sign('command'), app: sign('app') };
  const prompt = new MeshBasicMaterial({ transparent: true, depthWrite: false, map: signs.command });
  for (const side of [1, -1]) {
    const face = new Mesh(new PlaneGeometry(1.2, 1.2), prompt);
    face.position.z = 0.155 * side; if (side < 0) face.rotation.y = Math.PI;
    suspect.add(face);
  }
  incident.add(suspect);

  // Ice
  const ice = new MeshPhysicalMaterial({ color: '#d5f0ff', metalness: 0, roughness: 0.06, transmission: 1, thickness: 0.7, ior: 1.34, dispersion: 4, attenuationColor: '#58b4ff', attenuationDistance: 1.6, envMapIntensity: 1.5, specularIntensity: 1 });
  ice.envMap = coldLight;
  const spike = new ConeGeometry(0.17, 1, 6, 1); spike.translate(0, 0.5, 0);
  const SPIKES = 56;
  const spikes = new InstancedMesh(spike.toNonIndexed(), ice, SPIKES);
  spikes.geometry.computeVertexNormals();
  spikes.frustumCulled = false;
  const up = new Vector3(0, 1, 0);
  const spikeInfo = Array.from({ length: SPIKES }, (_, i) => {
    const y = 1 - 2 * (i + 0.5) / SPIKES, a = i * 2.39996, r = Math.sqrt(1 - y * y);
    const dir = new Vector3(Math.cos(a) * r, y, Math.sin(a) * r * 0.85).addScaledVector(new Vector3(rand() - 0.5, rand() - 0.5, rand() - 0.5), 0.35).normalize();
    return { dir, turn: new Quaternion().setFromUnitVectors(up, dir), long: 1.05 + rand() ** 2.4 * 1.75, wide: 0.9 + rand() * 1.5, late: rand() * 0.45, spin: new Vector3(rand() - 0.5, rand() - 0.5, rand() - 0.5).multiplyScalar(6) };
  });
  incident.add(spikes);
  const flash = new Mesh(new IcosahedronGeometry(1, 4), new ShaderMaterial({
    transparent: true, depthWrite: false, blending: AdditiveBlending, uniforms: { uA: { value: 0 } },
    vertexShader: 'varying vec3 n, e; void main(){ vec4 p = modelViewMatrix * vec4(position,1.); n = normalMatrix * normal; e = -p.xyz; gl_Position = projectionMatrix * p; }',
    fragmentShader: 'varying vec3 n, e; uniform float uA; void main(){ float f = pow(1. - abs(dot(normalize(n), normalize(e))), 4.); gl_FragColor = vec4(vec3(.45,.8,1.) * f * uA, 1.); }',
  }));
  incident.add(flash);

  // The AI
  const core = new Mesh(new IcosahedronGeometry(1.45, 1), new MeshPhysicalMaterial({ color: '#ff8b57', metalness: 1, roughness: 0.16, flatShading: true, envMapIntensity: 0.42 }));
  core.position.y = CORE_Y; scene.add(core);

  // ---------- Finish: glow, grain and a little lens ----------
  const target = new WebGLRenderTarget(1, 1, { type: HalfFloatType, samples: 2 });
  const composer = new EffectComposer(renderer, target);
  composer.addPass(new RenderPass(scene, camera));
  const bloom = new UnrealBloomPass(new Vector2(1, 1), 0.4, 0.7, 0.8);
  composer.addPass(bloom);
  const finish = new ShaderPass({
    uniforms: { tDiffuse: { value: null }, uTime: { value: 0 }, uShake: { value: 0 } },
    vertexShader: 'varying vec2 v; void main(){ v = uv; gl_Position = vec4(position.xy, 0., 1.); }',
    fragmentShader: /* glsl */`
      varying vec2 v; uniform sampler2D tDiffuse; uniform float uTime, uShake;
      float hash(vec2 p) { return fract(sin(dot(p, vec2(12.9898, 78.233))) * 43758.5453); }
      void main() {
        vec2 d = v - .5; float r = dot(d, d);
        vec2 split = d * r * (.01 + uShake * .01);
        vec3 c = vec3(texture2D(tDiffuse, v - split).r, texture2D(tDiffuse, v).g, texture2D(tDiffuse, v + split).b);
        c = c / (1. + max(c - .75, 0.) * .55);
        c *= 1. - r * .75;
        c = pow(max(c, 0.), vec3(1. / 2.2));
        c += (hash(gl_FragCoord.xy + fract(uTime) * 91.) - .5) * .045;
        gl_FragColor = vec4(c, 1.);
      }`,
  });
  composer.addPass(finish);

  let w = 0, h = 0, wide = true, ratio = Math.min(devicePixelRatio, 1.25);
  function size() {
    w = canvas.clientWidth || 1; h = canvas.clientHeight || 1; wide = w / h > 1.05;
    renderer.setPixelRatio(ratio); renderer.setSize(w, h, false);
    composer.setPixelRatio(ratio); composer.setSize(w, h);
    camera.aspect = w / h;
    dust.material.uniforms.uPx.value = h * ratio / (2 * Math.tan(camera.fov * Math.PI / 360));
    sky.material.uniforms.uAspect.value = w / h;
  }

  // What the page asks for, and where the world is on its way there.
  const goal = { place: PLACES.guard, awake: 1, alarm: 0, cold: 0, ended: 0, freed: 0, there: 0 };
  const now = { y: 0, turn: 0, far: 10.5, tilt: 0, awake: 1, alarm: 0, cold: 0, ended: 0, freed: 0, there: 0, mx: 0, my: 0 };
  let px = 0, py = 0, time = 20, playing = true, settle = 0;
  const dummy = new Object3D(), v1 = new Vector3(), v2 = new Vector3();
  const blue = new Color('#2b8fd6'), asleep = new Color('#59616b');

  function update(dt) {
    const ease = (key, to, speed) => { now[key] = dt ? damp(now[key], to, speed, dt) : to; };
    time += dt;
    const [y, turnTo, farTo, tilt] = goal.place;
    ease('y', y, 2.6); ease('turn', turnTo, 2.4); ease('far', farTo, 2.4); ease('tilt', tilt, 2.4);
    ease('mx', px, 3); ease('my', py, 3);
    ease('awake', goal.awake, 2); ease('alarm', goal.alarm, 3); ease('cold', goal.cold, goal.cold ? 1.5 : 3);
    ease('ended', goal.ended, goal.ended ? 1.7 : 9); ease('freed', goal.freed, goal.freed ? 1.9 : 9); ease('there', goal.there, 2.6);
    const { alarm, cold: freeze, ended, freed, there, awake } = now;
    const cold = freeze * (1 - freed);
    const atCase = smoothstep(7 - Math.abs(now.y - CASE_Y), 0, 6);
    const atTop = smoothstep(6 - Math.abs(now.y), 0, 5);

    // Camera
    const turn = now.turn + now.mx * 0.07, far = now.far * (wide ? clamp(1.62 / (w / h), 1, 1.3) : clamp(0.82 / (w / h), 1.25, 1.8)), camY = now.y;
    camera.position.set(Math.sin(turn) * far, camY + now.tilt - now.my * 0.3, Math.cos(turn) * far);
    camera.lookAt(0, camY, 0);
    camera.setViewOffset(w, h, wide ? -0.235 * w : 0, wide ? 0 : 0.19 * h, w, h);

    // Grains
    const u = dust.material.uniforms;
    u.uTime.value = time; u.uCam.value = camY; u.uCold.value = cold * atCase; u.uAlarm.value = alarm * (1 - cold); u.uBurst.value = ended * cold;
    u.uWide.value = wide ? 1 : 0; u.uFar.value = far; u.uClear.value = 2.5;
    v1.set(px, -py, 0.5).unproject(camera).sub(camera.position).normalize();
    v2.set(Math.sin(turn), 0, Math.cos(turn));
    const reach = -v2.dot(v2.clone().set(camera.position.x, 0, camera.position.z)) / v1.dot(v2);
    u.uPointer.value.copy(camera.position).addScaledVector(v1, reach);

    const su = sky.material.uniforms;
    su.uCold.value = cold * atCase; su.uAlarm.value = alarm * atCase; su.uTime.value = time; su.uSink.value = clamp(-camY / 46, 0, 1);

    // The shield loses its color and its light while nothing is on guard.
    emblem.visible = atTop > 0.01;
    flow.value = time * 0.35 * lerp(0.3, 1, awake);
    metal.color.copy(asleep).lerp(warmMetal, awake); metal.envMapIntensity = lerp(0.16, 0.4, awake);
    emblem.position.y = 0.05 + Math.sin(time * 0.7) * 0.09;
    emblem.rotation.set(Math.sin(time * 0.5) * 0.06 + now.my * 0.14, -0.42 + Math.sin(time * 0.36) * 0.28 + now.mx * 0.45, 0);

    // Ordinary programs
    for (let i = 0; i < tileSeeds.length; i++) {
      const [a, b, c, d] = tileSeeds[i];
      const ty = camY + ((((a * 20 - time * (0.5 + d * 0.5) - camY) % 20) + 20) % 20) - 10;
      const angle = b * 6.283 + ty * 0.22, r = 3.5 + c * 4.5;
      dummy.position.set(Math.cos(angle) * r, ty, Math.sin(angle) * r - 1);
      dummy.rotation.set(time * 0.2 * (d - 0.5) + a * 6, time * 0.3 * (c - 0.5) + b * 6, a);
      dummy.scale.setScalar((0.45 + c * 0.75) * smoothstep(dummy.position.distanceTo(camera.position), 5, 8));
      dummy.updateMatrix(); tiles.setMatrixAt(i, dummy.matrix);
    }
    tiles.instanceMatrix.needsUpdate = true;

    // The case
    incident.visible = atCase > 0.01 && there > 0.01;
    if (incident.visible) {
      const shaking = alarm * (1 - cold), shake = shaking * 0.05, fall = -freed * 9 * smoothstep(freed, 0.25, 1);
      suspect.position.set(Math.sin(time * 31) * shake, fall + (1 - there) * 5 + Math.sin(time * 27) * shake, 0);
      suspect.rotation.set(0.16 + Math.sin(time * 1.3) * 0.2 * shaking, 0.45 + Math.sin(time * 0.9) * 0.5 * (1 - cold), 0.1);
      suspect.scale.setScalar(Math.max(0.0001, 1 - smoothstep(ended, 0, 0.35)));
      heat.emissiveIntensity = lerp(lerp(0.08, 1.5 + Math.sin(time * 9) * 0.5, alarm), 0.22, cold) * (1 - freed * 0.85);
      heat.emissive.set('#ff1f08').lerp(blue, cold * 0.55);
      const calm = Math.max(cold, freed, 1 - alarm);
      prompt.color.setRGB(lerp(3.2, 2, cold), lerp(0.75, 2.6, calm), lerp(0.4, 3.2, calm));

      v2.set(Math.sin(turn), 0, Math.cos(turn));
      for (let i = 0; i < SPIKES; i++) {
        const k = spikeInfo[i];
        const grown = smoothstep(cold, k.late, k.late + 0.55);
        const over = grown + Math.sin(grown * Math.PI) * 0.12;
        dummy.position.copy(k.dir).multiplyScalar(0.5 + ended * (1.2 + k.long * 1.7));
        dummy.quaternion.copy(k.turn);
        if (ended > 0.001) { dummy.rotateX(k.spin.x * ended); dummy.rotateY(k.spin.y * ended); dummy.rotateZ(k.spin.z * ended); }
        // Spikes that point at the camera would hide the program inside.
        const open = 1 - 0.9 * smoothstep(k.dir.dot(v2), 0.5, 0.82) * (1 - ended);
        const big = Math.max(0.0001, over * open * (1 - smoothstep(ended, 0.25, 0.95)) * smoothstep(there, 0.4, 1));
        dummy.scale.set(k.wide * big, k.long * big, k.wide * big);
        dummy.updateMatrix(); spikes.setMatrixAt(i, dummy.matrix);
      }
      spikes.instanceMatrix.needsUpdate = true;
      spikes.visible = cold > 0.002 && ended < 0.99;
      flash.visible = ended > 0.01 && ended < 0.98;
      flash.scale.setScalar(0.3 + ended * 4.6);
      flash.material.uniforms.uA.value = Math.sin(ended * Math.PI) * 1.2;
    }

    core.visible = Math.abs(camY - CORE_Y) < 7;
    core.rotation.set(time * 0.18, time * 0.25, 0);

    finish.uniforms.uTime.value = time % 10;
    finish.uniforms.uShake.value = alarm * (1 - cold) * atCase * 0.5 + Math.sin(ended * Math.PI) * 2;
    composer.render();
  }

  // It draws only while someone can be looking, and never faster than `fps`.
  let last = 0, slow = 0, frames = 0, request = 0, lost = false, away = false;
  function frame(at) {
    request = 0;
    if (lost || document.hidden || !canvas.isConnected) return;
    const gap = at - last;
    if (last && gap < 1000 / fps - 4) return wake();
    const dt = last ? Math.min(gap / 1000, 0.1) : 0.016;
    last = at;
    update(dt);
    settle -= dt;
    if (++frames > 12) {
      slow = lerp(slow, dt, 0.06);
      // Lower the resolution on a PC that can't keep up.
      if (slow > 1.5 / fps && ratio > 0.6 && frames > 50) { ratio = Math.max(0.6, ratio * 0.8); frames = 0; slow = 0; size(); }
    }
    if ((playing && !away) || settle > 0) wake(); else last = 0;
  }
  function wake() { if (!request && !lost) request = requestAnimationFrame(frame); }
  function stir(seconds) { settle = Math.max(settle, seconds); wake(); }

  const listen = new AbortController(), { signal } = listen;
  addEventListener('resize', () => { size(); stir(0.1); }, { signal });
  addEventListener('pointermove', e => { px = e.clientX / innerWidth * 2 - 1; py = e.clientY / innerHeight * 2 - 1; }, { signal, passive: true });
  addEventListener('blur', () => { away = true; }, { signal });
  addEventListener('focus', () => { away = false; wake(); }, { signal });
  document.addEventListener('visibilitychange', () => { last = 0; wake(); }, { signal });
  size(); wake();

  return {
    /** Moves to a page and shows one of: watching, resting, alarm, frozen, ended, freed, idle. */
    show(place, mood, command) {
      goal.place = PLACES[place];
      goal.awake = mood === 'resting' ? 0 : 1;
      const inCase = ['alarm', 'frozen', 'ended', 'freed', 'idle'].includes(mood);
      if (inCase) {
        // A new case starts afresh, without the end of the last one.
        if (mood !== 'ended') { if (now.ended > 0.5) now.ended = 0; }
        if (mood !== 'freed' && now.freed > 0.5) { now.freed = 0; }
        if (command !== undefined) prompt.map = command ? signs.command : signs.app;
        goal.alarm = mood === 'alarm' || mood === 'freed' ? 1 : 0;
        if (mood !== 'ended' && mood !== 'freed') goal.cold = mood === 'frozen' ? 1 : 0;
        goal.ended = mood === 'ended' ? 1 : 0;
        goal.freed = mood === 'freed' ? 1 : 0;
      }
      goal.there = inCase ? 1 : 0;
      stir(5);
    },
    /** For still pictures: jumps to the end of every movement. */
    still(at = 20) { playing = false; time = at; update(0); },
    stop() {
      listen.abort();
      cancelAnimationFrame(request); lost = true;
      composer.dispose(); warmLight.dispose(); coldLight.dispose(); renderer.dispose(); renderer.forceContextLoss();
    },
  };
}
