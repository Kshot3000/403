// The 3D world behind 403.kshot.tech. Build it with `npm run build` in /site.
import {
  AdditiveBlending, BoxGeometry, BufferAttribute, BufferGeometry, CanvasTexture, Color, ConeGeometry,
  DoubleSide, ExtrudeGeometry, Group, HalfFloatType, IcosahedronGeometry, InstancedMesh, LineBasicMaterial,
  LineSegments, MathUtils, Mesh, MeshBasicMaterial, MeshPhysicalMaterial, MeshStandardMaterial, Object3D,
  PerspectiveCamera, PlaneGeometry, PMREMGenerator, Points, Quaternion, Scene, ShaderMaterial, Shape,
  ShapeGeometry, SphereGeometry, SRGBColorSpace, Vector2, Vector3, WebGLRenderer, WebGLRenderTarget, NoToneMapping,
} from 'three';
import { SVGLoader } from 'three/addons/loaders/SVGLoader.js';
import { RoundedBoxGeometry } from 'three/addons/geometries/RoundedBoxGeometry.js';
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/addons/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js';
import { ShaderPass } from 'three/addons/postprocessing/ShaderPass.js';

const { lerp, clamp, smoothstep, damp } = MathUtils;
const MARK = 'M1 7 20 0l19 7v6L20 6 7 11v10q0 10 13 17 11-7 12-16l-12-5-6 2v-6l6-2 19 7q0 17-19 26Q1 34 1 21ZM12 23l8-3 7 3q-1 6-7 10-7-5-8-10Z';
const CASE_Y = -15, RING_Y = -31, END_Y = -46;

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
const SHIELD = (x, y) => { // x and y from -1 to 1
  const top = 1 - 0.3 * Math.abs(x) ** 1.15;
  const side = y > 0 ? 1 : Math.sqrt(Math.max(0, 1 - (-y) ** 2.1));
  return y < top * 0.96 && y > -1 && Math.abs(x) < 0.86 * side;
};
const KEYHOLE = (x, y) => Math.hypot(x, y - 0.14) < 0.2 || (y < 0.14 && y > -0.36 && Math.abs(x) < 0.085 + (0.14 - y) * 0.16);

function grains(count) {
  const seeds = new Float32Array(count * 4), goal = new Float32Array(count * 3);
  for (let i = 0; i < count; i++) {
    seeds.set([rand(), rand(), rand(), rand()], i * 4);
    let x, y;
    do { x = rand() * 2 - 1; y = rand() * 2 - 1; } while (!SHIELD(x, y) || KEYHOLE(x, y));
    const swell = 1 - Math.hypot(x, y) ** 2;
    goal.set([x * 2.5, y * 2.9, (rand() < 0.5 ? 1 : -1) * 0.5 * swell + rand() * 0.25], i * 3);
  }
  const geometry = new BufferGeometry();
  geometry.setAttribute('position', new BufferAttribute(goal, 3));
  geometry.setAttribute('seed', new BufferAttribute(seeds, 4));
  const material = new ShaderMaterial({
    uniforms: {
      uTime: { value: 0 }, uCam: { value: 0 }, uPx: { value: 1 }, uCold: { value: 0 }, uForm: { value: 0 },
      uAlarm: { value: 0 }, uBurst: { value: 0 }, uPointer: { value: new Vector3(0, 99, 0) }, uPress: { value: 0 }, uWide: { value: 1 }, uFar: { value: 10 }, uClear: { value: 2.4 },
    },
    vertexShader: /* glsl */`
      attribute vec4 seed;
      uniform float uTime, uCam, uPx, uCold, uForm, uAlarm, uBurst, uPress, uWide, uFar, uClear;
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
        // The last scene: they settle into the shield.
        float form = smoothstep(seed.w * .5, .5 + seed.w * .5, uForm) * step(seed.z, .72);
        vec3 goal = position + vec3(0., ${END_Y.toFixed(1)}, 0.);
        goal += .03 * vec3(sin(uTime + seed.x * 40.), cos(uTime * .9 + seed.y * 40.), sin(uTime * .8 + seed.w * 40.));
        p = mix(p, goal, form);
        // The pointer pushes grains aside. Holding it down freezes them.
        vec3 d = p - uPointer; d.z *= .45;
        float touch = exp(-dot(d, d) * .55);
        p += normalize(d + .001) * touch * (.55 - .35 * uPress);
        float ice = clamp(near + exp(-dot(d, d) * .16) * uPress * 1.4, 0., 1.);

        vec4 view = modelViewMatrix * vec4(p, 1.);
        float depth = -view.z;
        float size = .011 + .07 * pow(fract(seed.w * 13.), 9.0) + .014 * seed.x;
        size *= mix(1., .62, form);
        size *= smoothstep(2.6, 5.5, depth);
        // Nothing passes in front of what the scene is about.
        vec2 off = view.xy - (viewMatrix * vec4(0., uCam, 0., 1.)).xy;
        float front = smoothstep(uFar + 1.2, uFar - .2, depth) * (1. - form);
        size *= 1. - front * smoothstep(uClear + .9, uClear - .3, length(off * vec2(.85, 1.)));
        gl_Position = projectionMatrix * view;
        gl_PointSize = size * uPx / depth * 2.0;
        // Quieter behind the words.
        float word = uWide > .5 ? smoothstep(.12, -.3, gl_Position.x / gl_Position.w) : 0.;
        gl_PointSize *= 1. - .35 * word;

        vec3 warm = mix(vec3(.10, .085, .085), vec3(.85, .24, .06), pow(seed.y * 7.0 - floor(seed.y * 7.0), 2.2));
        warm = mix(warm, vec3(1., .78, .56), step(.93, seed.z * 11.0 - floor(seed.z * 11.0)));
        warm = mix(warm, vec3(.9, .05, .02), uAlarm * smoothstep(7., 1., length(p - vec3(0., ${CASE_Y.toFixed(1)}, 0.))) * .8);
        warm = mix(warm, vec3(1.25, .38, .09) * (.45 + seed.x), form);
        vec3 cold = mix(vec3(.10, .24, .36), vec3(.72, .93, 1.), seed.y);
        vColor = mix(warm, cold, ice);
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

// ---------- Words on things ----------
function canvasTexture(w, h, paint) {
  const c = document.createElement('canvas'); c.width = w; c.height = h;
  paint(c.getContext('2d'), w, h);
  const t = new CanvasTexture(c); t.colorSpace = SRGBColorSpace; t.anisotropy = 8;
  return t;
}
const font = (size, weight = 600, width = 'normal') => `${weight} ${size}px ${width === 'wide' ? '"Archivo Wide",' : ''}Archivo, Arial, sans-serif`;

function roundedShape(w, h, r) {
  const s = new Shape(), x = -w / 2, y = -h / 2;
  s.moveTo(x + r, y).lineTo(x + w - r, y).quadraticCurveTo(x + w, y, x + w, y + r).lineTo(x + w, y + h - r)
    .quadraticCurveTo(x + w, y + h, x + w - r, y + h).lineTo(x + r, y + h).quadraticCurveTo(x, y + h, x, y + h - r)
    .lineTo(x, y + r).quadraticCurveTo(x, y, x + r, y);
  return s;
}

function glassCard(w, h, glass, paint) {
  const card = new Group();
  const slab = new Mesh(new ExtrudeGeometry(roundedShape(w, h, 0.14), { depth: 0.05, bevelSize: 0.022, bevelThickness: 0.022, bevelSegments: 3, curveSegments: 8 }), glass);
  slab.position.z = -0.06;
  const words = new Mesh(new PlaneGeometry(w, h), new MeshBasicMaterial({ color: '#c2c8cc', map: canvasTexture(Math.round(w * 340), Math.round(h * 340), paint), transparent: true, depthWrite: false }));
  words.position.z = 0.04; words.renderOrder = 3;
  card.add(slab, words);
  card.userData.words = words.material;
  return card;
}

const there5 = s => smoothstep(s, 4.2, 5) * (1 - smoothstep(s, 5.3, 6));

// ---------- The world ----------
export function start(canvas, { still = false } = {}) {
  const small = Math.min(innerWidth, innerHeight) < 600 || matchMedia('(pointer: coarse)').matches;
  const renderer = new WebGLRenderer({ canvas, antialias: false, powerPreference: 'high-performance' });
  renderer.toneMapping = NoToneMapping;
  const scene = new Scene();
  scene.environment = surroundings(renderer);
  const coldLight = surroundings(renderer, true);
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

  const dust = grains(small ? 15000 : 42000);
  scene.add(dust);

  // The emblem
  const metal = new MeshPhysicalMaterial({ color: '#ff8a55', metalness: 1, roughness: 0.13, envMapIntensity: 0.5, iridescence: 0.22, iridescenceIOR: 1.7, clearcoat: 0.5, clearcoatRoughness: 0.08 });
  // Soft ripples, so that the light runs over the flat faces like liquid.
  const flow = { value: 0 }, warmMetal = metal.color.clone(), coldMetal = new Color('#b5e2ff');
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
  const tiles = new InstancedMesh(tileShape, new MeshStandardMaterial({ color: '#2a2422', metalness: 0.85, roughness: 0.28, envMapIntensity: 1.1 }), 46);
  tiles.frustumCulled = false;
  const tileSeeds = Array.from({ length: 46 }, () => [rand(), rand(), rand(), rand()]);
  scene.add(tiles);

  // The program that looks like an attack
  const incident = new Group(); incident.position.y = CASE_Y; scene.add(incident);
  const heat = new MeshStandardMaterial({ color: '#1a0503', metalness: 0.6, roughness: 0.3, emissive: '#ff1f08', emissiveIntensity: 0.3 });
  const suspect = new Group();
  suspect.add(new Mesh(new RoundedBoxGeometry(1.5, 1.5, 0.3, 5, 0.2), heat));
  const prompt = new MeshBasicMaterial({
    transparent: true, depthWrite: false, map: canvasTexture(512, 512, (c, w) => {
      c.strokeStyle = '#fff'; c.lineWidth = 42; c.lineCap = c.lineJoin = 'round';
      c.beginPath(); c.moveTo(130, 150); c.lineTo(245, 255); c.lineTo(130, 360); c.moveTo(285, 365); c.lineTo(395, 365); c.stroke();
    }),
  });
  for (const side of [1, -1]) {
    const face = new Mesh(new PlaneGeometry(1.2, 1.2), prompt);
    face.position.z = 0.155 * side; if (side < 0) face.rotation.y = Math.PI;
    suspect.add(face);
  }
  incident.add(suspect);

  // Ice
  const ice = small
    ? new MeshPhysicalMaterial({ color: '#a8dcff', metalness: 0.1, roughness: 0.08, transparent: true, opacity: 0.3, envMapIntensity: 0.55, depthWrite: false })
    : new MeshPhysicalMaterial({ color: '#d5f0ff', metalness: 0, roughness: 0.06, transmission: 1, thickness: 0.7, ior: 1.34, dispersion: 4, attenuationColor: '#58b4ff', attenuationDistance: 1.6, envMapIntensity: 1.5, specularIntensity: 1 });
  ice.envMap = coldLight;
  const spike = new ConeGeometry(0.17, 1, 6, 1); spike.translate(0, 0.5, 0);
  const SPIKES = 74;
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

  // What the AI reads
  const glass = small
    ? new MeshPhysicalMaterial({ color: '#16242e', roughness: 0.25, metalness: 0.2, transparent: true, opacity: 0.72, envMapIntensity: 1.2 })
    : new MeshPhysicalMaterial({ color: '#8fb4c9', roughness: 0.34, transmission: 1, thickness: 0.4, ior: 1.3, dispersion: 2, envMapIntensity: 0.3, attenuationColor: '#35607d', attenuationDistance: 0.7 });
  glass.envMap = coldLight;
  const facts = [
    ['Started by', 'WINWORD.EXE', [-1.95, 1.75, 0.9]],
    ['Window', 'Hidden', [2.0, 1.85, 0.3]],
    ['Connected to', 'A new address', [2.05, -1.2, 0.8]],
    ['File written', 'svchost.exe', [-1.8, -1.75, 0.6]],
  ].map(([label, value, at]) => {
    const card = glassCard(2.15, 0.86, glass, (c, w, h) => {
      c.fillStyle = '#c4e4f6'; c.font = font(58, 500); c.fillText(label, 54, 108);
      c.fillStyle = '#ffffff'; c.font = font(92, 650); c.fillText(value, 52, 220, w - 90);
    });
    card.position.set(...at); incident.add(card);
    return card;
  });
  const wires = new LineSegments(new BufferGeometry().setAttribute('position', new BufferAttribute(new Float32Array(facts.length * 6), 3)),
    new LineBasicMaterial({ color: '#9fdcff', transparent: true, opacity: 0 }));
  wires.frustumCulled = false; incident.add(wires);

  // The AIs to choose from
  const ring = new Group(); ring.position.y = RING_Y; scene.add(ring);
  const ais = [['Claude', 'Online'], ['Gemma', 'On your PC'], ['ChatGPT', 'Online'], ['Ollama', 'On your PC'], ['Muse', 'Online'], ['LM Studio', 'On your PC']].map(([name, place], i) => {
    const local = place !== 'Online';
    const card = glassCard(1.75, 2.3, glass, (c, w, h) => {
      c.strokeStyle = c.fillStyle = local ? '#ffb58f' : '#bfe6ff'; c.lineWidth = 11;
      c.beginPath();
      if (local) { c.roundRect(56, 62, 118, 82, 14); c.moveTo(85, 176); c.lineTo(145, 176); } else { c.arc(115, 120, 58, 0, 7); c.moveTo(57, 120); c.lineTo(173, 120); c.ellipse(115, 120, 25, 58, 0, 0, 7); }
      c.stroke();
      c.font = font(50, 500); c.fillText(place, 54, h - 62);
      c.fillStyle = '#fff'; c.font = font(104, 680); c.fillText(name, 50, h - 140, w - 90);
    });
    ring.add(card);
    return card;
  });
  const core = new Mesh(new IcosahedronGeometry(0.62, 1), new MeshPhysicalMaterial({ color: '#ff8b57', metalness: 1, roughness: 0.14, flatShading: true, envMapIntensity: 1.7 }));
  ring.add(core);

  // ---------- Finish: glow, grain and a little lens ----------
  const target = new WebGLRenderTarget(1, 1, { type: HalfFloatType, samples: small ? 2 : 4 });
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

  // ---------- Camera path. Each row belongs to one section of the page. ----------
  //            camera y        turn   distance  tilt
  const path = [
    [0, 0, 10.5, 0], [CASE_Y, -0.55, 9.5, 0.5], [CASE_Y, 0.25, 8.6, 0.1], [CASE_Y, 0.95, 11, 0.7],
    [CASE_Y, 1.75, 9.6, 0], [RING_Y, 2.2, 11.5, 1.6], [END_Y, 2 * Math.PI, 11.5, 0],
  ];
  const along = (s, k) => {
    const i = clamp(Math.floor(s), 0, path.length - 2);
    return lerp(path[i][k], path[i + 1][k], smoothstep(s, i, i + 1));
  };

  let w = 0, h = 0, wide = true, ratio = Math.min(devicePixelRatio, small ? 1.5 : 1.75);
  function size() {
    w = canvas.clientWidth; h = canvas.clientHeight; wide = w / h > 1.05;
    renderer.setPixelRatio(ratio); renderer.setSize(w, h, false);
    composer.setPixelRatio(ratio); composer.setSize(w, h);
    camera.aspect = w / h;
    dust.material.uniforms.uPx.value = h * ratio / (2 * Math.tan(camera.fov * Math.PI / 360));
    sky.material.uniforms.uAspect.value = w / h;
  }

  const state = { goal: 0, s: 0, choice: null, ended: 0, freed: 0, press: 0, pressing: false, playing: !still, mx: 0, my: 0, x: 0, y: 0 };
  const dummy = new Object3D(), v1 = new Vector3(), v2 = new Vector3();
  let time = 0;

  function update(dt) {
    const snap = still || dt === 0;
    const ease = (from, to, speed) => snap ? to : damp(from, to, speed, dt);
    if (state.playing) time += dt;
    state.s = ease(state.s, state.goal, 4.2);
    state.mx = ease(state.mx, state.x, 3); state.my = ease(state.my, state.y, 3);
    state.press = ease(state.press, state.pressing ? 1 : 0, state.pressing ? 5 : 1.6);
    state.ended = ease(state.ended, state.choice === 'end' ? 1 : 0, 1.5);
    state.freed = ease(state.freed, state.choice === 'run' ? 1 : 0, 1.9);
    const s = state.s, { ended, freed } = state;

    const alarm = smoothstep(s, 0.45, 0.95) * (1 - smoothstep(s, 1.5, 1.95));
    const cold = smoothstep(s, 1.45, 2.05) * (1 - smoothstep(s, 4.4, 4.9)) * (1 - freed);
    const read = smoothstep(s, 2.35, 2.95) * (1 - smoothstep(s, 3.35, 3.75));

    // Camera
    const turn = along(s, 1) + state.mx * 0.09, far = along(s, 2) * (wide ? clamp(1.62 / (w / h), 1, 1.3) : clamp(0.82 / (w / h), 1.25, 1.8)), camY = along(s, 0);
    camera.position.set(Math.sin(turn) * far, camY + along(s, 3) - state.my * 0.35, Math.cos(turn) * far);
    camera.lookAt(0, camY, 0);
    const shiftX = wide ? 0.2 + there5(s) * 0.025 : 0, shiftY = wide ? 0 : -0.2;
    camera.setViewOffset(w, h, -shiftX * w, -shiftY * h, w, h);
    if (shiftY) camera.updateProjectionMatrix();

    // Grains
    const u = dust.material.uniforms;
    u.uTime.value = time + 20; u.uCam.value = camY; u.uCold.value = cold; u.uAlarm.value = alarm; u.uBurst.value = ended * cold;
    u.uWide.value = wide ? 1 : 0; u.uFar.value = far; u.uClear.value = 2.5 + read * 1.5 + smoothstep(s, 4.4, 5) * 1.4;
    u.uForm.value = smoothstep(s, 5.35, 6); u.uPress.value = state.press;
    v1.set(state.x, -state.y, 0.5).unproject(camera).sub(camera.position).normalize();
    v2.set(Math.sin(turn), 0, Math.cos(turn));
    const reach = -v2.dot(v2.clone().set(camera.position.x, 0, camera.position.z)) / v1.dot(v2);
    u.uPointer.value.copy(camera.position).addScaledVector(v1, reach);
    if (small && state.press < 0.02) u.uPointer.value.y = 999;

    const su = sky.material.uniforms;
    su.uCold.value = Math.max(cold, state.press * 0.5); su.uAlarm.value = alarm; su.uTime.value = time; su.uSink.value = s / 6;

    // Emblem
    flow.value = time * 0.35;
    metal.color.copy(warmMetal).lerp(coldMetal, state.press); metal.envMapIntensity = 0.5 + state.press * 0.9;
    metal.envMap = state.press > 0.35 ? coldLight : scene.environment;
    emblem.visible = s < 1.2;
    emblem.position.y = 0.05 + Math.sin(time * 0.7) * 0.09 + s * 1.5;
    emblem.rotation.set(Math.sin(time * 0.5) * 0.06 + state.my * 0.16, -0.5 + Math.sin(time * 0.36) * 0.3 + state.mx * 0.5 + s * 3.4, 0);

    // Ordinary programs
    for (let i = 0; i < tileSeeds.length; i++) {
      const [a, b, c, d] = tileSeeds[i];
      const y = camY + ((((a * 20 - time * (0.5 + d * 0.5) - camY) % 20) + 20) % 20) - 10;
      const angle = b * 6.283 + y * 0.22, r = 3.5 + c * 4.5;
      dummy.position.set(Math.cos(angle) * r, y, Math.sin(angle) * r - 1);
      dummy.rotation.set(time * 0.2 * (d - 0.5) + a * 6, time * 0.3 * (c - 0.5) + b * 6, a);
      dummy.scale.setScalar((0.45 + c * 0.75) * (1 - smoothstep(s, 5.2, 5.8)) * smoothstep(dummy.position.distanceTo(camera.position), 5, 8));
      dummy.updateMatrix(); tiles.setMatrixAt(i, dummy.matrix);
    }
    tiles.instanceMatrix.needsUpdate = true;

    // The case
    incident.visible = s > 0.35 && s < 5.2;
    if (incident.visible) {
      const shake = alarm * 0.05, fall = (1 - smoothstep(s, 0.4, 1)) * 5 - freed * 9 * smoothstep(freed, 0.25, 1);
      suspect.position.set(Math.sin(time * 31) * shake, fall + Math.sin(time * 27) * shake, 0);
      suspect.rotation.set(0.16 + Math.sin(time * 1.3) * 0.2 * alarm, 0.45 + Math.sin(time * 0.9) * 0.5 * (1 - cold), 0.1);
      suspect.scale.setScalar(Math.max(0.0001, 1 - smoothstep(ended, 0, 0.35)));
      heat.emissiveIntensity = lerp(lerp(0.5, 1.5 + Math.sin(time * 9) * 0.5, alarm), 0.22, cold) * (1 - freed * 0.85);
      heat.emissive.set('#ff1f08').lerp(new Color('#2b8fd6'), cold * 0.55);
      prompt.color.setRGB(lerp(3.2, 2, cold), lerp(0.75, 2.6, Math.max(cold, freed)), lerp(0.4, 3.2, Math.max(cold, freed)));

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
        const size = Math.max(0.0001, over * open * (1 - smoothstep(ended, 0.25, 0.95)));
        dummy.scale.set(k.wide * size, k.long * size, k.wide * size);
        dummy.updateMatrix(); spikes.setMatrixAt(i, dummy.matrix);
      }
      spikes.instanceMatrix.needsUpdate = true;
      spikes.visible = cold > 0.002 && ended < 0.99;
      spikes.rotation.y = state.mx * 0.15;

      const wave = smoothstep(s, 1.45, 2.1);
      flash.visible = (wave > 0.01 && wave < 0.99) || (ended > 0.01 && ended < 0.98);
      flash.scale.setScalar(0.3 + (ended > 0.01 ? ended : wave) * 4.6);
      flash.material.uniforms.uA.value = Math.sin((ended > 0.01 ? ended : wave) * Math.PI) * 1.2;

      const line = wires.geometry.attributes.position;
      facts.forEach((card, i) => {
        const on = clamp(read * 2.2 - i * 0.34, 0, 1), e = 1 - (1 - on) ** 3;
        card.visible = on > 0.005;
        const at = card.userData.at ??= card.position.clone();
        v1.copy(at); if (!wide) v1.multiply(v2.set(0.62, 0.95, 1));
        v1.y += Math.sin(time * 0.8 + i * 1.7) * 0.06;
        // Cards stand in front of the camera, whatever side it looks from.
        v1.applyAxisAngle(up, turn);
        card.position.copy(v1).multiplyScalar(lerp(0.5, 1, e));
        card.rotation.set(0, turn + (at.x < 0 ? 0.3 : -0.3) + state.mx * 0.1, 0);
        card.scale.setScalar(Math.max(0.0001, e) * (wide ? 1 : 0.8));
        card.userData.words.opacity = e;
        v2.copy(card.position).multiplyScalar(0.3);
        line.setXYZ(i * 2, v2.x, v2.y, v2.z); line.setXYZ(i * 2 + 1, card.position.x, card.position.y, card.position.z - 0.02);
      });
      line.needsUpdate = true; wires.material.opacity = read * 0.55; wires.visible = read > 0.01;
    }

    // The ring of AIs
    const there = smoothstep(s, 4.35, 4.95) * (1 - smoothstep(s, 5.45, 5.9));
    ring.visible = there > 0.004;
    if (ring.visible) {
      const spin = turn + (s - 5) * 1.5 + time * 0.11;
      ais.forEach((card, i) => {
        const a = i / ais.length * Math.PI * 2 + spin, r = (wide ? 2.85 : 2.5) * lerp(1.9, 1, there);
        card.position.set(Math.sin(a) * r, Math.sin(time * 0.6 + i * 2) * 0.1 + (1 - there) * (i % 2 ? 5 : -5), Math.cos(a) * r);
        card.rotation.set(0, a, 0);
        // A card seen from behind would show its words mirrored, so turn it around.
        v1.set(Math.sin(a), 0, Math.cos(a)); v2.set(Math.sin(turn), 0, Math.cos(turn));
        const facing = v1.dot(v2);
        if (facing < 0) card.rotation.y += Math.PI;
        card.userData.words.opacity = there * smoothstep(Math.abs(facing), 0.1, 0.5) * (facing < 0 ? 0.25 : 1);
        card.scale.setScalar(Math.max(0.0001, there) * (wide ? 0.95 : 0.8));
      });
      core.rotation.set(time * 0.25, time * 0.35, 0);
      core.scale.setScalar(Math.max(0.0001, there) * (1 + Math.sin(time * 1.4) * 0.04));
    }

    finish.uniforms.uTime.value = state.playing ? time % 10 : 0.5;
    finish.uniforms.uShake.value = alarm * 0.6 + Math.sin(ended * Math.PI) * 2;
    composer.render();
  }

  let last = 0, slow = 0, frames = 0, queued = false, lost = false;
  function frame(now) {
    queued = false;
    if (lost || document.hidden) return;
    const dt = Math.min((now - (last || now - 16)) / 1000, 0.1);
    last = now;
    update(still ? 0 : dt);
    // Lower the resolution on a PC that can't keep up.
    if (!still && ++frames > 20) {
      slow = lerp(slow, dt, 0.05);
      if (slow > 0.027 && ratio > 0.8 && frames > 80) { ratio = Math.max(0.75, ratio * 0.8); frames = 0; slow = 0; size(); }
    }
    const moving = state.playing || Math.abs(state.s - state.goal) > 0.0005 || state.press > 0.01 || state.pressing
      || Math.abs(state.mx - state.x) > 0.002 || Math.abs(state.ended - (state.choice === 'end')) > 0.002 || Math.abs(state.freed - (state.choice === 'run')) > 0.002;
    if (moving && !still) wake();
  }
  function wake() { if (!queued) { queued = true; requestAnimationFrame(frame); } }

  size();
  addEventListener('resize', () => { size(); wake(); });
  document.addEventListener('visibilitychange', () => { last = 0; wake(); });
  canvas.addEventListener('webglcontextlost', e => { e.preventDefault(); lost = true; document.documentElement.classList.remove('deep'); });
  wake();

  return {
    scroll(s) { state.goal = s; if (s < 3.4) state.choice = null; wake(); },
    jump(s) { state.goal = state.s = s; wake(); },
    pointer(x, y) { state.x = x; state.y = y; wake(); },
    press(on) { state.pressing = on; wake(); },
    choose(what) { state.choice = what; wake(); },
    play(on) { state.playing = on; last = 0; wake(); },
    renderer,
  };
}
