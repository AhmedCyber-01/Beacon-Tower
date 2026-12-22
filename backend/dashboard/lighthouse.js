// The lighthouse on the Watch and Sources pages. All the heavy work was done once, in Blender:
// the page only plays finished layers, so it stays sharp and smooth without a graphics card.
// Back to front: sky, water loop, beam, far buoys, island, near buoys. Each buoy is one source.
import layout from "./lighthouse/layout.js";

export const BUOYS = layout.buoys;
const C = [3, -39, 8.5]; // camera
const R = [
  [0.9970544576644897, -0.005476187914609909, 0.07650074362754822],
  [0.0766964927315712, 0.07119039446115494, -0.9945096969604492],
  [0, 0.9974477291107178, 0.0714007094502449],
];
const FACING = Math.atan2(C[1], C[0]); // the beam direction that points at the viewer
const BEAM = { w: 512, h: 320, n: 96, cols: 8 };
const GLOW = { w: 136, h: 240, n: 16 };
const LOOP = 8; // seconds of water
const TURN = 14; // seconds for one full sweep
const TAU = Math.PI * 2;

const ease = (a, b, rate, dt) => a + (b - a) * (1 - Math.exp(-rate * dt));
const wrap = a => ((a % TAU) + TAU) % TAU;
const turnTo = (a, b) => { const d = wrap(b - a); return d > Math.PI ? d - TAU : d; };
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
const url = name => `/static/lighthouse/${name}`;

function loadImage(name) {
  const im = new Image();
  im.decoding = "async";
  im.src = url(name);
  return im.decode().then(() => im);
}
function node(tag, className, box) {
  const n = document.createElement(tag);
  n.className = className;
  if (box) ["left", "top", "width", "height"].forEach((k, i) => { n.style[k] = `${box[i] * 100}%`; });
  return n;
}

export function createLighthouse(stage, tag, { describe, onHover, onPick, onFail }) {
  const calm = matchMedia("(prefers-reduced-motion: reduce)");
  const picture = node("div", "picture");
  const water = node("video", "layer", [0, layout.top, 1, 1 - layout.top]);
  const beam = node("canvas", "layer beam", [0, 0, 1, 1]);
  beam.width = BEAM.w; beam.height = BEAM.h;
  const pen = beam.getContext("2d");
  water.muted = water.loop = water.playsInline = true;
  water.preload = "auto";
  stage.append(picture);

  let states = [], hover = -1, pin = -1, active = false, sweeping = true, ready = false, loading = false;
  let cw = 1, ch = 1, home = null, view = null, raf = 0, last = 0, lastPaint = 0, lastGlow = 0;
  let az = Math.PI * 1.02, speed = 0, aim = null, push = 0, power = 0, settled = false, beams = null;
  const glows = {}; // sprite sheets by state
  const buoys = BUOYS.map(b => ({ ...b, level: 0, colour: null }));

  async function load() {
    loading = true;
    try {
      const [sky, island, bodies, sheet, on] = await Promise.all(["sky.webp", "island.webp", "buoys.webp", "beam.webp", "on.webp"].map(loadImage));
      beams = sheet; glows.on = on;
      sky.className = "layer sky";
      island.className = "layer island";
      ["left", "top", "width", "height"].forEach((k, i) => { island.style[k] = `${layout.island[i] * 100}%`; });
      const back = [], front = [];
      buoys.forEach((b, i) => {
        const [x, y, w, h] = b.cut;
        const body = node("canvas", `layer buoy bob${i % 3}`, b.body);
        body.width = w; body.height = h;
        body.getContext("2d").drawImage(bodies, x, y, w, h, 0, 0, w, h);
        b.light = node("canvas", "layer light", b.glow);
        b.light.width = GLOW.w; b.light.height = GLOW.h;
        b.pen = b.light.getContext("2d");
        (b.back ? back : front).push(body, b.light);
      });
      picture.append(sky, water, beam, ...back, island, ...front, node("div", "layer fade", [0, 0, 0.2, 1]));
      // The picture under the video shows the same water, so nothing is missing if it can't play.
      water.addEventListener("playing", () => water.classList.add("playing"), { once: true });
      water.src = url("water.webm");
      ready = true;
      size();
      new ResizeObserver(() => { size(); wake(); }).observe(stage);
      stage.classList.add("ready");
      wake();
    } catch (error) { console.error(error); onFail(); }
  }

  // Which part of the picture fills the stage: [left, top, width, height] as fractions.
  function size() {
    cw = stage.clientWidth || 1; ch = stage.clientHeight || 1;
    const a = cw / ch, narrow = innerWidth < 860;
    let w = 1, h = 1;
    if (a < 1.6) w = a / 1.6; else { h = 0.97; w = (a * h) / 1.6; }
    // On a wide window the whole tower stays in view and the picture sits on the right. The gap on
    // the left is behind the text, and the picture fades into it.
    home = [narrow ? Math.min(1 - w, 0.72 - w / 2) : 1 - w, 0, w, h];
    settled = false;
  }
  // The whole picture, or a slow push toward the chosen buoy.
  function frameView() {
    const k = 1 - 0.3 * push, [x, y, w, h] = home;
    if (BUOYS[pin]) frameView.last = pin;
    const s = BUOYS[frameView.last]?.at || [x + w * 0.7, y + h / 2];
    const nw = w * k, nh = h * k;
    const at = [clamp(s[0] - nw * (innerWidth < 860 ? 0.5 : 0.7), x, x + w - nw), clamp(s[1] - nh * 0.55, y, y + h - nh)];
    view = [x + (at[0] - x) * push, y + (at[1] - y) * push, nw, nh];
    // One transform on the parent: the layers inside never need laying out again.
    const pw = cw / home[2], scale = home[2] / nw;
    picture.style.width = `${pw}px`;
    picture.style.height = `${pw / 1.6}px`;
    picture.style.transform = `translate(${-view[0] * pw * scale}px, ${-view[1] * (pw / 1.6) * scale}px) scale(${scale})`;
  }
  const toPx = p => [((p[0] - view[0]) / view[2]) * cw, ((p[1] - view[1]) / view[3]) * ch];

  // Where the lamp should point for a spot on the screen: follow the line of sight to the sea.
  function heading(x, y) {
    const u = view[0] + (x / cw) * view[2], v = view[1] + (y / ch) * view[3];
    const cam = [(u - 0.7) * 0.81818, ((0.5 - v) * 0.625 + 0.02) * 0.81818, -1];
    const d = R.map(r => r[0] * cam[0] + r[1] * cam[1] + r[2] * cam[2]);
    const t = d[2] < -0.05 ? Math.min(-C[2] / d[2], 90) : 90;
    return Math.atan2(C[1] + d[1] * t, C[0] + d[0] * t);
  }

  function drawBeam() {
    const at = (wrap(az) / TAU) * BEAM.n, i = Math.floor(at), f = at - i;
    pen.clearRect(0, 0, BEAM.w, BEAM.h);
    pen.globalCompositeOperation = "lighter";
    for (const [n, a] of [[i % BEAM.n, 1 - f], [(i + 1) % BEAM.n, f]]) {
      pen.globalAlpha = a * power;
      if (pen.globalAlpha > 0.004) pen.drawImage(beams, (n % BEAM.cols) * BEAM.w, Math.floor(n / BEAM.cols) * BEAM.h, BEAM.w, BEAM.h, 0, 0, BEAM.w, BEAM.h);
    }
    // In front of the tower when it points our way, behind it when it points out to sea.
    beam.classList.toggle("near", Math.cos(az - FACING) > 0);
  }
  function drawLights(dt, still) {
    const at = (((water.currentTime || 0) % LOOP) / LOOP) * GLOW.n, i = Math.floor(at), f = at - i;
    let busy = false;
    buoys.forEach((b, k) => {
      const state = glows[states[k]] ? states[k] : null;
      if (state && b.level < 0.02) b.colour = state;
      const goal = state && state === b.colour ? 1 : 0;
      b.level = still ? goal : ease(b.level, goal, 7, dt);
      if (still && state) { b.colour = state; b.level = 1; }
      if (Math.abs(goal - b.level) > 0.01 || (state && state !== b.colour)) busy = true;
      b.light.classList.toggle("alarm-light", b.colour === "failing" && goal === 1);
      if (b.level < 0.01 && b.dark) return;
      b.pen.clearRect(0, 0, GLOW.w, GLOW.h);
      b.dark = b.level < 0.01;
      if (b.dark) return;
      b.pen.globalCompositeOperation = "lighter";
      for (const [n, a] of [[i % GLOW.n, 1 - f], [(i + 1) % GLOW.n, f]]) {
        b.pen.globalAlpha = a * b.level;
        b.pen.drawImage(glows[b.colour], n * GLOW.w, k * GLOW.h, GLOW.w, GLOW.h, 0, 0, GLOW.w, GLOW.h);
      }
    });
    return busy;
  }
  function placeTag() {
    const shown = hover >= 0 ? hover : pin;
    if (!states[shown] || !BUOYS[shown]) return;
    const [x, y] = toPx(BUOYS[shown].at), w = tag.offsetWidth, h = tag.offsetHeight;
    tag.style.transform = `translate3d(${clamp(x - w / 2, 8, cw - w - 8)}px, ${Math.max(78, y - h - 24)}px, 0)`;
  }

  function frame(now) {
    raf = 0;
    if (!active || !ready) return;
    const still = calm.matches, dt = Math.min((now - last) / 1000 || 0, 0.1);
    last = now;
    const goal = +(pin >= 0);
    push = still ? goal : ease(push, goal, 3.2, dt);
    if (Math.abs(push - goal) < 0.0008) push = goal;
    if (push !== goal || !settled) { frameView(); placeTag(); settled = push === goal; }
    power = still ? 1 : ease(power, 1, 1.6, dt);

    // The lamp has weight: it speeds up and slows down instead of jumping to the pointer.
    const spot = BUOYS[hover >= 0 ? hover : pin];
    const target = spot ? Math.atan2(spot.xy[1], spot.xy[0]) : aim;
    if (still) az = target ?? az;
    else {
      const wanted = target !== null ? clamp(turnTo(az, target) * 3.2, -2.6, 2.6) : sweeping ? TAU / TURN : 0;
      speed = ease(speed, wanted, 6, dt);
      az = wrap(az + speed * dt);
    }
    // The light is soft, so 30 drawings a second look the same as 60 and cost half.
    if (still || now - lastPaint > 30) { lastPaint = now; drawBeam(); }
    let busy = false;
    if (still || now - lastGlow > 60) { busy = drawLights(Math.min((now - lastGlow) / 1000, 0.2), still); lastGlow = now; }
    if (!still || busy) raf = requestAnimationFrame(frame);
  }
  function wake() {
    if (!active || !ready) return;
    if (calm.matches || document.hidden) water.pause(); else water.play().catch(() => {});
    if (!raf) { last = performance.now(); raf = requestAnimationFrame(frame); }
  }

  function label() {
    const i = hover >= 0 ? hover : pin, d = active && states[i] && BUOYS[i] ? describe(i) : null;
    tag.classList.toggle("show", !!d);
    if (d) {
      const b = document.createElement("b"), s = document.createElement("span");
      b.textContent = d.title; s.textContent = d.text;
      tag.replaceChildren(b, s);
      if (view) placeTag();
    }
    wake();
  }

  // ---------- pointer ----------
  const local = e => { const r = stage.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
  function near(x, y) {
    let best = -1, reach = 40;
    states.forEach((_, i) => {
      if (!BUOYS[i]) return;
      const p = toPx(BUOYS[i].at), d = Math.hypot(p[0] - x, (p[1] - y) * 0.7);
      if (d < reach) { reach = d; best = i; }
    });
    return best;
  }
  function steer(e) {
    if (!ready || !view) return;
    const [x, y] = local(e), n = near(x, y);
    aim = heading(x, y);
    stage.classList.toggle("over", n >= 0);
    if (n !== hover) { hover = n; label(); onHover(n); } else wake();
  }
  const leave = () => { aim = null; if (hover >= 0) { hover = -1; onHover(-1); } label(); };
  stage.addEventListener("pointermove", e => { if (e.pointerType === "mouse" || e.buttons) steer(e); });
  stage.addEventListener("pointerleave", leave);
  stage.addEventListener("pointercancel", leave);
  stage.addEventListener("click", e => { if (!ready || !view) return; steer(e); onPick(near(...local(e))); });
  document.addEventListener("visibilitychange", wake);

  return {
    setStates(list) {
      states = list.slice(0, BUOYS.length);
      // The red lights are only fetched once something fails.
      if (states.includes("failing") && !("failing" in glows)) {
        glows.failing = null;
        loadImage("failing.webp").then(im => { glows.failing = im; wake(); }, () => { delete glows.failing; });
      }
      label();
    },
    setHover(i) { hover = i; label(); },
    setPin(i) { pin = i; settled = false; label(); },
    setSweeping(on) { sweeping = on; wake(); },
    setActive(on) {
      if (on && !loading) load();
      active = on;
      if (!on) { hover = -1; aim = null; cancelAnimationFrame(raf); raf = 0; water.pause(); }
      label();
    },
  };
}
