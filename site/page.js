// Ties scrolling, the pointer and the buttons to the 3D world. The page reads fine without it.
const $ = s => document.querySelector(s), root = document.documentElement;
const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
const canvas = $('#world'), sections = [...document.querySelectorAll('section')];
const copies = sections.map(s => s.querySelector('.stage'));
const clamp = (v, a, b) => Math.min(b, Math.max(a, v));

const works = () => { try { return !!document.createElement('canvas').getContext('webgl2'); } catch { return false; } };

if (works()) {
  try {
    // Words in the world are drawn with the page's font.
    const [{ start }] = await Promise.all([import('./world.js?v=1'), document.fonts.load('600 40px Archivo').catch(() => {})]);
    run(start(canvas, { still }));
  } catch (error) { console.error(error); }
}

function run(world) {
  // Where the page is, as a section number with a fraction.
  function place() {
    const middle = scrollY + innerHeight * 0.5;
    // Each scene is complete when its words are in the middle of the window.
    const stops = sections.map((el, i) => {
      if (i === 0) return innerHeight * 0.5;
      if (i === sections.length - 1) return root.scrollHeight - innerHeight * 0.5;
      const top = el.offsetTop;
      if (el.classList.contains('long') && innerWidth / innerHeight <= 1.05) return top + innerHeight * 0.5;
      return el.classList.contains('long') ? top + el.offsetHeight * 0.5 : top + innerHeight * 0.5 + (el.offsetHeight - innerHeight) * 0.45;
    });
    let i = stops.findIndex(y => y > middle);
    if (i < 0) return stops.length - 1;
    if (i === 0) return 0;
    const t = (middle - stops[i - 1]) / (stops[i] - stops[i - 1]);
    return i - 1 + clamp(t, 0, 1);
  }
  let shown = -1;
  function scroll() {
    const s = place();
    if (still) { if (Math.round(s) !== shown) world.jump(shown = Math.round(s)); return; }
    world.scroll(s);
    sections.forEach((el, i) => {
      if (el.classList.contains('long')) return;
      const box = el.getBoundingClientRect(), edge = innerHeight * 0.42;
      const into = i === 0 ? 1 : clamp((innerHeight * 0.45 - box.top) / edge, 0, 1);
      const out = clamp((box.bottom - innerHeight * 0.95) / edge, 0, 1);
      const show = Math.min(into, out), stage = copies[i];
      stage.style.setProperty('--show', show);
      stage.style.setProperty('--rise', `${((1 - into) - (1 - out)) * 46}px`);
      stage.querySelector('.copy').classList.toggle('away', show === 0);
    });
  }
  addEventListener('scroll', scroll, { passive: true });
  addEventListener('resize', scroll);
  // Keyboard users reach links in words that had faded out.
  document.addEventListener('focusin', e => { if (e.target.closest('.copy')) scroll(); });
  world.jump(still ? Math.round(place()) : place()); scroll();
  root.classList.add('deep');

  const choice = $('.choice'), result = $('.result');
  choice.hidden = false;
  choice.onclick = e => {
    const what = e.target.dataset.choose;
    if (!what) return;
    world.choose(what);
    result.textContent = what === 'end' ? 'Ended. The program can’t go on.' : 'Released. 403 keeps watching it for signs of ransomware.';
  };

  if (still) return;
  const at = e => world.pointer(e.clientX / innerWidth * 2 - 1, e.clientY / innerHeight * 2 - 1);
  addEventListener('pointermove', at, { passive: true });
  addEventListener('pointerdown', e => { if (e.button || e.target.closest('a,button')) return; at(e); world.press(true); });
  for (const name of ['pointerup', 'pointercancel', 'blur']) addEventListener(name, () => world.press(false));
  $('.hint').hidden = !matchMedia('(hover: hover)').matches;

  const pause = $('#pause');
  let playing = true;
  pause.hidden = false;
  pause.onclick = () => {
    playing = !playing; world.play(playing);
    pause.setAttribute('aria-label', playing ? 'Pause motion' : 'Play motion');
    pause.querySelector('path').setAttribute('d', playing ? 'M7 5v10M13 5v10' : 'M7 5v10l8-5z');
  };
}
