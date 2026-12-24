// The 3D field behind every page. Each indicator is a slab: the taller it is, the higher its
// confidence score. The lighthouse in the middle turns to whatever is being pointed at.
import * as T from "./vendor/three.min.js";

export const PART_COLORS = {
  reliability: "#dfe4e2", corroboration: "#e5344f", recency: "#76878c", enrichment: "#b59c76", cve_boost: "#ff8a5c",
};
const STONE = new T.Color("#69757c");
const HIGH = 75;
const LAMP_Y = 9;
const heightOf = c => (c === null || c === undefined ? 0.35 : 0.5 + (c / 100) ** 1.6 * 7.2);
const damp = (a, b, rate, dt) => a + (b - a) * (1 - Math.exp(-rate * dt));
const dampAngle = (a, b, rate, dt) => a + Math.atan2(Math.sin(b - a), Math.cos(b - a)) * (1 - Math.exp(-rate * dt));

// A small seeded random, so the rock and the plaster look the same on every load.
function random(seed) { return () => { seed = (seed * 16807) % 2147483647; return seed / 2147483647; }; }

function plaster() {
  const c = document.createElement("canvas"), rnd = random(77);
  c.width = c.height = 512;
  const g = c.getContext("2d");
  g.fillStyle = "#b9b5ab"; g.fillRect(0, 0, 512, 512);
  for (let i = 0; i < 900; i++) {
    const r = 5 + rnd() * 30, x = rnd() * 512, y = rnd() * 512, dark = rnd() > 0.5;
    const blot = g.createRadialGradient(x, y, 0, x, y, r);
    blot.addColorStop(0, dark ? "rgba(70,78,82,.09)" : "rgba(240,242,240,.09)"); blot.addColorStop(1, "rgba(0,0,0,0)");
    g.fillStyle = blot; g.fillRect(x - r, y - r, r * 2, r * 2);
  }
  for (let i = 0; i < 5000; i++) { g.fillStyle = `rgba(${rnd() > 0.5 ? "40,42,42" : "255,250,240"},${rnd() * 0.12})`; g.fillRect(rnd() * 512, rnd() * 512, 1 + rnd() * 2, 1 + rnd() * 2); }
  const map = new T.CanvasTexture(c);
  map.wrapS = map.wrapT = T.RepeatWrapping; map.repeat.set(3, 5); map.colorSpace = T.SRGBColorSpace; map.anisotropy = 8;
  return map;
}

// The same lighthouse as on the Watch page, modelled, so the camera can go all the way round it.
function buildTower() {
  const group = new T.Group(), rnd = random(4242);
  const map = plaster();
  const wall = new T.MeshStandardMaterial({ map, bumpMap: map, bumpScale: 0.6, roughness: 1 });
  const iron = new T.MeshStandardMaterial({ color: "#1c2125", roughness: 0.45, metalness: 0.6 });
  const lit = new T.MeshBasicMaterial({ color: "#ffb765" });
  const add = (geo, mat, x = 0, y = 0, z = 0, into = group) => { const m = new T.Mesh(geo, mat); m.position.set(x, y, z); m.receiveShadow = mat !== lit; into.add(m); return m; };

  const rock = new T.IcosahedronGeometry(1, 7), at = rock.attributes.position;
  const bumps = Array.from({ length: 34 }, () => ({ d: new T.Vector3(rnd() - 0.5, rnd() - 0.5, rnd() - 0.5).normalize(), h: rnd() * 0.3 - 0.13, w: 5 + rnd() * 22 }));
  const p = new T.Vector3();
  for (let i = 0; i < at.count; i++) {
    p.fromBufferAttribute(at, i).normalize();
    let r = 1;
    for (const b of bumps) r += b.h * Math.exp((p.dot(b.d) - 1) * b.w);
    at.setXYZ(i, p.x * r * 2.15, p.y * r * 0.85, p.z * r * 2.15);
  }
  rock.computeVertexNormals();
  add(rock, new T.MeshStandardMaterial({ color: "#626a6c", roughness: 1, flatShading: true }), 0, -0.12, 0);

  const outline = [[0, 0.5], [1.12, 0.5], [1.12, 0.98], [1.06, 1.05], [0.93, 1.05], [0.62, 7.55], [0.66, 7.75], [0.9, 7.98], [0.9, 8.04], [0, 8.04]];
  add(new T.LatheGeometry(outline.map(([x, y]) => new T.Vector2(x, y)), 72), wall);
  for (const [y, r] of [[1.12, 0.95], [7.5, 0.65]]) add(new T.TorusGeometry(r, 0.035, 8, 64), wall, 0, y).rotation.x = Math.PI / 2;

  // Windows and doors on four sides, set into dark frames.
  for (let side = 0; side < 4; side++) {
    const face = new T.Group();
    face.rotation.y = side * (Math.PI / 2) + 0.35;
    for (const y of [2.6, 4.3, 6]) {
      const r = 0.93 - ((y - 1.05) / 6.5) * 0.31;
      add(new T.BoxGeometry(0.27, 0.46, 0.06), iron, 0, y, r - 0.01, face);
      add(new T.BoxGeometry(0.2, 0.38, 0.06), lit, 0, y, r + 0.008, face);
      add(new T.BoxGeometry(0.018, 0.38, 0.07), iron, 0, y, r + 0.01, face);
      add(new T.BoxGeometry(0.2, 0.018, 0.07), iron, 0, y, r + 0.01, face);
      add(new T.BoxGeometry(0.34, 0.045, 0.12), wall, 0, y - 0.26, r + 0.01, face);
    }
    if (side % 2 === 0) { add(new T.BoxGeometry(0.42, 0.82, 0.08), iron, 0, 1.46, 0.9, face); add(new T.BoxGeometry(0.54, 0.07, 0.2), wall, 0, 1.92, 0.92, face); }
    group.add(face);
  }

  // The gallery: a deck, brackets, posts and three rails.
  add(new T.CylinderGeometry(1.02, 0.96, 0.09, 64), iron, 0, 8.08);
  const posts = new T.InstancedMesh(new T.CylinderGeometry(0.014, 0.014, 0.42, 6), iron, 28), at3 = new T.Object3D();
  const brackets = new T.InstancedMesh(new T.BoxGeometry(0.035, 0.24, 0.2), iron, 14);
  for (let i = 0; i < 28; i++) { const a = (i / 28) * Math.PI * 2; at3.position.set(Math.sin(a) * 0.97, 8.33, Math.cos(a) * 0.97); at3.rotation.y = a; at3.updateMatrix(); posts.setMatrixAt(i, at3.matrix); }
  for (let i = 0; i < 14; i++) { const a = (i / 14) * Math.PI * 2; at3.position.set(Math.sin(a) * 0.83, 7.92, Math.cos(a) * 0.83); at3.rotation.y = a; at3.updateMatrix(); brackets.setMatrixAt(i, at3.matrix); }
  group.add(posts, brackets);
  for (const y of [8.26, 8.4, 8.54]) add(new T.TorusGeometry(0.97, y > 8.5 ? 0.022 : 0.011, 6, 72), iron, 0, y).rotation.x = Math.PI / 2;

  // The lantern room: glazing bars, glass, and a ribbed lens that turns with the beam.
  add(new T.CylinderGeometry(0.56, 0.6, 0.3, 40), iron, 0, 8.26);
  for (let i = 0; i < 10; i++) { const a = (i / 10) * Math.PI * 2; add(new T.CylinderGeometry(0.018, 0.018, 1.2, 6), iron, Math.sin(a) * 0.54, 9.0, Math.cos(a) * 0.54); }
  for (const y of [8.8, 9.2]) add(new T.TorusGeometry(0.54, 0.012, 6, 48), iron, 0, y).rotation.x = Math.PI / 2;
  add(new T.CylinderGeometry(0.53, 0.53, 1.18, 40, 1, true), new T.MeshStandardMaterial({ color: "#ffe9c8", roughness: 0.08, metalness: 0.1, transparent: true, opacity: 0.12, depthWrite: false, side: T.DoubleSide }), 0, 9.0);
  const lens = new T.Group();
  const ribbed = new T.MeshStandardMaterial({ color: "#fff0d6", roughness: 0.15, metalness: 0.2, emissive: "#ffcf8c", emissiveIntensity: 1.1 });
  for (let i = -5; i <= 5; i++) add(new T.TorusGeometry(0.31 * Math.sqrt(1 - (i / 7) ** 2), 0.032, 8, 40), ribbed, 0, LAMP_Y + i * 0.082, 0, lens).rotation.x = Math.PI / 2;
  add(new T.SphereGeometry(0.17, 20, 14), new T.MeshBasicMaterial({ color: "#fff6e6" }), 0, LAMP_Y, 0, lens);
  for (let i = 0; i < 4; i++) add(new T.BoxGeometry(0.02, 0.98, 0.05), iron, Math.sin(i * 1.571 + 0.785) * 0.33, LAMP_Y, Math.cos(i * 1.571 + 0.785) * 0.33, lens);
  group.add(lens);
  const roof = [[0.72, 9.58], [0.72, 9.66], [0.52, 9.86], [0.24, 10.2], [0.07, 10.42], [0, 10.44]];
  add(new T.LatheGeometry(roof.map(([x, y]) => new T.Vector2(x, y)), 48), iron);
  add(new T.CylinderGeometry(0.72, 0.6, 0.06, 48), iron, 0, 9.58);
  add(new T.SphereGeometry(0.1, 16, 12), iron, 0, 10.52);
  add(new T.CylinderGeometry(0.012, 0.02, 0.8, 6), iron, 0, 10.95);
  return { group, lens };
}

// True when the browser draws 3D on the processor, as it does in most virtual machines.
function softwareOnly() {
  const gl = document.createElement("canvas").getContext("webgl2");
  if (!gl) return false;
  const info = gl.getExtension("WEBGL_debug_renderer_info");
  const name = String(gl.getParameter(info ? info.UNMASKED_RENDERER_WEBGL : gl.RENDERER));
  gl.getExtension("WEBGL_lose_context")?.loseContext();
  return /swiftshader|llvmpipe|softpipe|software|basic render/i.test(name);
}

export function createScene(canvas, labels, { onPick, onHover }) {
  const calm = matchMedia("(prefers-reduced-motion: reduce)");
  const still = () => calm.matches || lite; // arrive at once instead of animating
  let lite = softwareOnly(); // no graphics card: draw only when something changes
  const renderer = new T.WebGLRenderer({ canvas, antialias: !lite, preserveDrawingBuffer: lite, powerPreference: "high-performance" });
  renderer.toneMapping = T.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.25;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = T.PCFShadowMap;

  const scene = new T.Scene();
  scene.background = new T.Color("#0c1013");
  scene.fog = new T.Fog("#0c1013", 24, 80);
  const camera = new T.PerspectiveCamera(34, 1, 0.1, 260);

  scene.add(new T.HemisphereLight("#b4bfc4", "#22272a", 1.5));
  const moon = new T.DirectionalLight("#cdd6da", 1.5);
  scene.add(moon);

  const ground = new T.Mesh(
    new T.CircleGeometry(240, 64),
    new T.MeshStandardMaterial({ color: "#1b2125", roughness: 0.94, metalness: 0 }),
  );
  ground.rotation.x = -Math.PI / 2;
  ground.receiveShadow = true;
  scene.add(ground);

  // ---------- the lamp ----------
  const tower = buildTower();
  const spill = new T.PointLight("#ffdcb0", 26, 26, 1.7);
  spill.position.y = LAMP_Y + 0.1;
  const beam = new T.SpotLight("#ffe6c4", 900, 90, 0.34, 0.65, 1.6);
  beam.position.set(0, LAMP_Y, 0);
  beam.castShadow = true;
  beam.shadow.mapSize.set(1024, 1024);
  beam.shadow.camera.near = 1;
  beam.shadow.camera.far = 60;
  beam.shadow.bias = -0.0006;
  beam.shadow.normalBias = 0.04;
  scene.add(tower.group, spill, beam, beam.target);

  const coneGeo = new T.CylinderGeometry(0.12, 4.2, 14, 40, 1, true);
  coneGeo.translate(0, -7, 0);
  const cone = new T.Mesh(coneGeo, new T.ShaderMaterial({
    transparent: true, depthWrite: false, side: T.DoubleSide, blending: T.AdditiveBlending,
    vertexShader: "varying float d; varying vec3 n; varying vec3 v; void main(){ d=-position.y/14.; vec4 p=modelViewMatrix*vec4(position,1.); n=normalize(normalMatrix*normal); v=normalize(-p.xyz); gl_Position=projectionMatrix*p; }",
    fragmentShader: "varying float d; varying vec3 n; varying vec3 v; void main(){ float e=pow(abs(dot(normalize(n),normalize(v))),1.8); gl_FragColor=vec4(vec3(1.,.86,.66), e*pow(1.-d,1.7)*.2); }",
  }));
  cone.position.y = LAMP_Y;
  scene.add(cone);

  // ---------- slabs ----------
  const outline = new T.Shape();
  outline.moveTo(-0.5, -0.17); outline.lineTo(0.5, -0.17); outline.lineTo(0.5, 0.17); outline.lineTo(-0.5, 0.17); outline.closePath();
  const slabGeo = new T.ExtrudeGeometry(outline, { depth: 1, bevelEnabled: true, bevelSize: 0.05, bevelThickness: 0.008, bevelSegments: 2 });
  slabGeo.rotateX(-Math.PI / 2);
  slabGeo.computeVertexNormals();
  const capGeo = new T.BoxGeometry(1.1, 0.07, 0.44);
  const slabMat = new T.MeshStandardMaterial({ color: "#ffffff", roughness: 0.62, metalness: 0.05 });
  const capMat = new T.MeshBasicMaterial({ color: "#ffffff" });
  const field = new T.Group();
  scene.add(field);

  let slabs = [];
  let byId = new Map();
  let slabMesh = null;
  let capMesh = null;
  let links = [];
  let extent = 8;
  let signs = [];
  let settling = true;
  let hoverId = null;
  let focusId = null;
  let match = null;
  let strata = null;
  let entityMarks = [];
  let mode = "indicators";
  let sharp = false, drawn = 0, stirred = true, fade = false; // lite mode only
  const stir = () => { stirred = true; };
  const dummy = new T.Object3D();
  const tint = new T.Color();

  // Each type gets a wedge of the circle. The highest scores stand closest to the lamp.
  function place(items) {
    const groups = new Map();
    for (const it of items) (groups.get(it.type) || groups.set(it.type, []).get(it.type)).push(it);
    const order = [...groups.entries()].sort((a, b) => b[1].length - a[1].length);
    const weight = n => Math.sqrt(n) + 0.7;
    const total = order.reduce((s, [, g]) => s + weight(g.length), 0) || 1;
    let from = -Math.PI * 0.62;
    const out = [], names = [];
    let far = 7;
    for (const [type, group] of order) {
      const wedge = (weight(group.length) / total) * Math.PI * 2;
      let r = 3.4, i = 0;
      while (i < group.length) {
        const room = Math.max(1, Math.floor((wedge * r) / 2));
        const here = Math.min(room, group.length - i);
        for (let k = 0; k < here; k++, i++) {
          const a = from + wedge * ((k + 0.5) / here);
          const rr = r + (((i * 7) % 5) - 2) * 0.13;
          out.push({ item: group[i], x: Math.sin(a) * rr, z: Math.cos(a) * rr, ry: a + (((i * 13) % 7) - 3) * 0.05 });
        }
        r += 2.3;
      }
      far = Math.max(far, r);
      names.push({ type, a: from + wedge / 2, r: r + 0.2 });
      from += wedge;
    }
    extent = far;
    return { out, names };
  }

  function sign(text) {
    const c = document.createElement("canvas");
    c.width = 512; c.height = 128;
    const g = c.getContext("2d");
    g.font = "600 76px Archivo, sans-serif";
    g.textAlign = "center"; g.textBaseline = "middle";
    g.fillStyle = "#c9d2d4";
    g.fillText(text, 256, 66);
    const map = new T.CanvasTexture(c);
    map.colorSpace = T.SRGBColorSpace;
    map.anisotropy = 8;
    const m = new T.Mesh(new T.PlaneGeometry(4.4, 1.1), new T.MeshBasicMaterial({ map, transparent: true, opacity: 0.6, depthWrite: false }));
    m.rotation.order = "YXZ";
    m.rotation.x = -Math.PI / 2;
    m.position.y = 0.02;
    return m;
  }
  function dispose(obj) {
    obj.traverse?.(o => { if (o.geometry && o.geometry !== slabGeo && o.geometry !== capGeo) o.geometry.dispose(); if (o.material && o.material !== slabMat && o.material !== capMat) { o.material.map?.dispose(); o.material.dispose(); } });
    obj.removeFromParent();
  }

  function setData({ items, graph }) {
    const before = new Map(slabs.map(s => [s.item.id, s]));
    for (const child of [...field.children]) dispose(child);
    const { out, names } = place(items);
    slabs = out.map((s, i) => {
      const old = before.get(s.item.id);
      return { ...s, i, full: heightOf(s.item.confidence), h: old ? old.h : 0.01, lift: old ? old.lift : 0, wait: old || still() ? 0 : Math.hypot(s.x, s.z) * 0.07 };
    });
    byId = new Map(slabs.map(s => [s.item.id, s]));
    const n = Math.max(1, slabs.length);
    slabMesh = new T.InstancedMesh(slabGeo, slabMat, n);
    capMesh = new T.InstancedMesh(capGeo, capMat, n);
    slabMesh.count = capMesh.count = slabs.length;
    slabMesh.castShadow = slabMesh.receiveShadow = true;
    slabMesh.frustumCulled = capMesh.frustumCulled = false;
    field.add(slabMesh, capMesh);
    signs = names.map(({ type, a, r }) => {
      const m = sign(type);
      m.position.x = Math.sin(a) * r; m.position.z = Math.cos(a) * r;
      field.add(m);
      return m;
    });

    // Actors and malware float above the indicators they are linked to.
    links = []; entityMarks = [];
    for (const node of graph.nodes.filter(x => x.id[0] === "e")) {
      const edges = graph.edges.filter(e => e.source === node.id && byId.has(Number(e.target.slice(1))));
      if (!edges.length) continue;
      const ends = edges.map(e => byId.get(Number(e.target.slice(1))));
      let x = 0, z = 0, top = 0;
      for (const s of ends) { x += s.x / ends.length; z += s.z / ends.length; top = Math.max(top, s.full); }
      // Keep the marker clear of the tower in the middle.
      const out = Math.hypot(x, z) || 0.01;
      if (out < 2.4) { x *= 2.4 / out; z *= 2.4 / out; }
      const at = new T.Vector3(x, top + 2.6 + (entityMarks.length % 3) * 0.9, z);
      const mark = new T.Mesh(new T.OctahedronGeometry(0.34), new T.MeshStandardMaterial({ color: "#eef2f1", roughness: 0.35, emissive: "#38434a" }));
      mark.position.copy(at);
      field.add(mark);
      entityMarks.push({ node, mark, at });
      edges.forEach((e, k) => {
        const end = new T.Vector3(ends[k].x, ends[k].full + 0.1, ends[k].z);
        const line = new T.Mesh(
          new T.CylinderGeometry(1, 1, 1, 6),
          new T.MeshBasicMaterial({ color: e.expired ? "#5d686d" : "#e5344f", transparent: true, opacity: 0 }),
        );
        line.position.copy(at).add(end).multiplyScalar(0.5);
        line.scale.set(0.012 + e.sources * 0.007, at.distanceTo(end), 0.012 + e.sources * 0.007);
        line.quaternion.setFromUnitVectors(new T.Vector3(0, 1, 0), end.clone().sub(at).normalize());
        field.add(line);
        links.push({ line, entity: node.ref, slab: ends[k].item.id, on: 0 });
      });
    }

    settling = true;
    if (focusId !== null && !byId.has(focusId)) focusId = null;
    applyView();
  }

  function writeSlabs(dt) {
    let moving = false;
    for (const s of slabs) {
      if (s.wait > 0) { s.wait -= dt; moving = true; }
      const shown = !match || match.has(s.item.id);
      const goal = s.wait > 0 ? 0.01 : strata && strata.id === s.item.id ? 0.001 : shown ? s.full : 0.05;
      const lift = s.item.id === hoverId && focusId === null ? 0.35 : 0;
      if (still() || goal === 0.001) s.h = goal; else s.h = damp(s.h, goal, 5.5, dt);
      s.lift = damp(s.lift, lift, still() ? 999 : 14, dt);
      if (Math.abs(s.h - goal) > 0.002 || Math.abs(s.lift - lift) > 0.002) moving = true;
      dummy.position.set(s.x, s.lift, s.z);
      dummy.rotation.set(0, s.ry, 0);
      dummy.scale.set(1, Math.max(0.001, s.h), 1);
      dummy.updateMatrix();
      slabMesh.setMatrixAt(s.i, dummy.matrix);
      dummy.position.y = s.h * 1.008 + s.lift + 0.02; // the bevel makes a slab 0.8% taller
      const cap = goal === 0.001 || s.wait > 0 ? 0.001 : 1; // no cap until its slab is up
      dummy.scale.set(cap, cap, cap);
      dummy.updateMatrix();
      capMesh.setMatrixAt(s.i, dummy.matrix);
      slabMesh.setColorAt(s.i, tint.copy(STONE).multiplyScalar(s.item.id === hoverId ? 1.7 : shown ? 1 : 0.5));
      const strong = (s.item.confidence ?? 0) >= HIGH;
      capMesh.setColorAt(s.i, tint.set(!shown ? "#20282c" : s.item.id === hoverId ? "#ffffff" : strong ? "#e5344f" : "#8d9a9f"));
    }
    slabMesh.instanceMatrix.needsUpdate = capMesh.instanceMatrix.needsUpdate = true;
    if (slabMesh.instanceColor) slabMesh.instanceColor.needsUpdate = capMesh.instanceColor.needsUpdate = true;
    settling = moving;
  }

  // ---------- an opened indicator comes apart into the pieces of its score ----------
  function clearStrata() {
    if (!strata) return;
    dispose(strata.group);
    for (const p of strata.parts) p.label.remove();
    strata = null;
    settling = true;
  }
  function setStrata(id, parts) {
    if (strata && strata.id === id) return;
    clearStrata();
    const s = byId.get(id);
    if (!s || !parts.length) return;
    const group = new T.Group();
    group.position.set(s.x, 0, s.z);
    group.rotation.y = s.ry;
    const sum = parts.reduce((t, p) => t + p.points, 0) || 1;
    let y = 0;
    const made = parts.map((p, k) => {
      const h = (p.points / sum) * s.full;
      const m = new T.Mesh(slabGeo, new T.MeshStandardMaterial({ color: PART_COLORS[p.name] || "#8d9a9f", roughness: 0.55 }));
      m.scale.y = h;
      m.position.y = y;
      m.castShadow = m.receiveShadow = true;
      group.add(m);
      const label = document.createElement("div");
      label.className = "tag3d";
      const b = document.createElement("b");
      b.textContent = Math.round(p.points);
      label.append(b, p.label);
      labels.append(label);
      const part = { m, label, y, h, gap: k * 0.34, delay: 0.55 + k * 0.09 };
      y += h;
      return part;
    });
    strata = { id, group, parts: made, t: still() ? 9 : 0 };
    field.add(group);
    settling = true;
  }

  // ---------- camera ----------
  const cam = { x: 0, y: 2, z: 0, r: 46, az: 0.5, pol: 1.05, ox: 0, oy: 0 };
  const want = { ...cam };
  const drag = { az: 0, pol: 0, on: false, moved: 0, x: 0, y: 0 };
  const lean = { x: 0, y: 0 };
  const small = () => innerWidth < 860;

  function applyView() {
    stirred = fade = true;
    const fit = Math.max(1, (small() ? 1.75 : 1) * (extent / 9));
    const views = {
      indicators: { x: 0, y: 1, z: 0, r: 36 * fit, az: 0.95, pol: 0.82, ox: 0.23, oy: 0 },
      actors: { x: 0, y: 3.4, z: 0, r: 32 * fit, az: -0.35, pol: 1.32, ox: 0.23, oy: 0.06 },
      graph: { x: 0, y: 3.6, z: 0, r: 27 * fit, az: -0.8, pol: 1.12, ox: 0.2, oy: 0 },
    };
    Object.assign(want, views[mode] || views.indicators);
    const s = focusId !== null && byId.get(focusId);
    if (s) {
      // Stand outside the slab, slightly to one side, so the lamp lights it from behind and across.
      Object.assign(want, { x: s.x, y: s.full * 0.52, z: s.z, r: (small() ? 21 : 17) + s.full, az: Math.atan2(s.x, s.z) + 0.55, pol: 1.24, ox: 0.25, oy: -0.03 });
    }
    if (small()) { want.ox = 0; want.oy = -0.03; want.r *= 0.86; }
    drag.az = drag.pol = 0;
    if (still()) Object.assign(cam, want);
  }
  function setView(name, id = null) {
    mode = name;
    if (focusId !== id) clearStrata();
    focusId = id !== null && byId.has(id) ? id : null;
    applyView();
  }
  let litEntity = null;

  // ---------- pointer ----------
  const ray = new T.Raycaster();
  const mouse = new T.Vector2(9, 9);
  let mouseDirty = false;
  canvas.addEventListener("pointerdown", e => { drag.on = true; drag.moved = 0; drag.x = e.clientX; drag.y = e.clientY; if (e.pointerType === "mouse") canvas.setPointerCapture(e.pointerId); });
  canvas.addEventListener("pointermove", e => {
    mouse.set((e.clientX / innerWidth) * 2 - 1, -(e.clientY / canvas.clientHeight) * 2 + 1);
    mouseDirty = true;
    if (!drag.on) return;
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    drag.moved += Math.abs(dx) + Math.abs(dy);
    drag.az -= dx * 0.005;
    drag.pol = Math.max(-0.6, Math.min(0.25, drag.pol - dy * 0.003));
    drag.x = e.clientX; drag.y = e.clientY;
    stir();
  });
  const release = () => { if (drag.moved) stir(); drag.on = false; };
  canvas.addEventListener("pointerup", e => {
    if (drag.moved < 6) {
      mouse.set((e.clientX / innerWidth) * 2 - 1, -(e.clientY / canvas.clientHeight) * 2 + 1);
      const id = pick();
      if (id !== null) onPick(id);
    }
    release();
  });
  canvas.addEventListener("pointercancel", release);
  canvas.addEventListener("pointerleave", () => { mouse.set(9, 9); mouseDirty = true; });
  addEventListener("pointermove", e => { lean.x = e.clientX / innerWidth - 0.5; lean.y = e.clientY / innerHeight - 0.5; }, { passive: true });
  function pick() {
    if (!slabMesh || !slabs.length) return null;
    slabMesh.computeBoundingSphere();
    ray.setFromCamera(mouse, camera);
    const hit = ray.intersectObject(slabMesh)[0];
    return hit ? slabs[hit.instanceId].item.id : null;
  }

  // ---------- frame ----------
  let W = 0, H = 0, quality = 1, slow = 0, frames = 0, active = false;
  function resize(reframe = true) {
    W = innerWidth; H = canvas.clientHeight;
    renderer.setPixelRatio(lite ? (sharp ? 1.75 : drag.on ? 0.5 : 1) : Math.min(devicePixelRatio || 1, 1.75) * quality);
    renderer.setSize(W, H, false);
    camera.aspect = W / H;
    if (reframe) applyView();
  }
  addEventListener("resize", () => { resize(); stir(); });

  const v = new T.Vector3();
  function pin(node, x, y, z, dx = 0) {
    v.set(x, y, z).project(camera);
    const ok = v.z < 1 && Math.abs(v.x) < 1.05 && Math.abs(v.y) < 1.05;
    node.style.opacity = ok ? node.dataset.show || "1" : "0";
    node.style.transform = `translate3d(${((v.x + 1) * W) / 2 + dx}px, ${((1 - v.y) * H) / 2}px, 0) translateY(-50%)`;
  }

  // Lite mode: fade the last picture out over the new one, which any machine can do smoothly.
  const past = document.createElement("canvas");
  past.className = "ghost";
  if (lite) canvas.after(past);
  function ghost() {
    if (!drawn || !canvas.width) return;
    past.width = W; past.height = H;
    past.getContext("2d").drawImage(canvas, 0, 0, W, H);
    past.getAnimations().forEach(a => a.cancel());
    past.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 420, easing: "cubic-bezier(.23,1,.32,1)" });
  }

  let beamAng = 0.6, beamR = 7, last = performance.now(), clock = 0;
  function frame(now) {
    requestAnimationFrame(frame);
    if (document.hidden || !active) { last = now; slow = frames = 0; return; }
    // Draw fewer pixels on slow machines instead of dropping frames.
    slow += Math.min(0.5, (now - last) / 1000); frames += 1;
    if (frames === 24) { if (!lite && slow / frames > 1 / 28 && !still()) { if (quality > 0.65) quality *= 0.85; else { lite = true; stir(); } resize(false); } slow = frames = 0; }
    const dt = still() ? 1 : Math.min(0.05, (now - last) / 1000); // reduced motion: arrive at once
    last = now;
    clock += dt;
    if (!slabMesh) return;

    if (mouseDirty && !drag.on) {
      mouseDirty = false;
      const id = mouse.x > 5 ? null : pick();
      if (id !== hoverId) { setHover(id); onHover(id); }
      canvas.style.cursor = id !== null ? "pointer" : "grab";
    }
    if (lite) {
      // Nothing changed: keep the picture. A moment after a change, draw it once more in full detail.
      const refine = !sharp && !drag.on && now - drawn > 450;
      if (!stirred && !settling && !refine) return;
      if (fade && !drag.on) { ghost(); fade = false; }
      stirred = false;
      sharp = refine && !settling;
      drawn = now;
      resize(false);
    }
    if (settling || hoverId !== null || strata) writeSlabs(dt);

    const rate = still() ? 999 : 2.6;
    for (const k of ["x", "y", "z", "r", "ox", "oy"]) cam[k] = damp(cam[k], want[k], rate, dt);
    const drift = still() ? 0 : Math.sin(clock * 0.12) * 0.07;
    cam.az = dampAngle(cam.az, want.az + drag.az + drift + (still() ? 0 : lean.x * -0.07), drag.on ? 14 : rate, dt);
    cam.pol = damp(cam.pol, Math.min(1.48, want.pol + drag.pol + (still() ? 0 : lean.y * -0.03)), drag.on ? 14 : rate, dt);
    camera.position.set(cam.x + cam.r * Math.sin(cam.pol) * Math.sin(cam.az), Math.max(0.6, cam.y + cam.r * Math.cos(cam.pol)), cam.z + cam.r * Math.sin(cam.pol) * Math.cos(cam.az));
    camera.lookAt(cam.x, cam.y, cam.z);
    // Moonlight comes over the viewer's left shoulder, so the near faces never go black.
    moon.position.set(Math.sin(cam.az - 0.9) * 20, 14, Math.cos(cam.az - 0.9) * 20);
    scene.fog.near = cam.r * 0.85;
    scene.fog.far = cam.r * 2.1 + extent;
    camera.setViewOffset(W, H, -cam.ox * W, cam.oy * H, W, H);

    // The lamp follows the pointer, else the open indicator, else it keeps its slow round.
    const aim = byId.get(hoverId) || byId.get(focusId) || (litEntity !== null && byId.get(links.find(l => l.entity === litEntity)?.slab));
    if (aim) {
      beamAng = dampAngle(beamAng, Math.atan2(aim.x, aim.z), still() ? 999 : 6, dt);
      beamR = damp(beamR, Math.hypot(aim.x, aim.z), still() ? 999 : 6, dt);
    } else {
      if (!still()) beamAng += dt * 0.28;
      beamR = damp(beamR, extent * 0.72, still() ? 999 : 2, dt);
    }
    beam.target.position.set(Math.sin(beamAng) * beamR, aim ? aim.full * 0.35 : 0.4, Math.cos(beamAng) * beamR);
    tower.lens.rotation.y = beamAng;
    cone.quaternion.setFromUnitVectors(v.set(0, -1, 0), beam.target.position.clone().sub(beam.position).normalize());

    for (const l of links) {
      const on = mode === "graph" ? 0.85 : l.entity === litEntity || l.slab === focusId || l.slab === hoverId ? 1 : mode === "actors" ? 0.28 : 0.07;
      l.on = damp(l.on, on, still() ? 999 : 7, dt);
      l.line.material.opacity = l.on;
    }
    for (const e of entityMarks) {
      if (!still()) e.mark.rotation.y = clock * 0.5;
      e.mark.scale.setScalar(damp(e.mark.scale.x, e.node.ref === litEntity ? 1.8 : 1, still() ? 999 : 9, dt));
      if (e.label) pin(e.label, e.at.x, e.at.y + 0.75, e.at.z);
    }
    for (const m of signs) m.rotation.y = cam.az;

    if (strata) {
      strata.t += dt;
      for (const p of strata.parts) {
        const k = Math.max(0, Math.min(1, (strata.t - p.delay) / 0.8));
        const open = 1 - (1 - k) ** 4;
        p.m.position.y = p.y + p.gap * open;
        p.label.dataset.show = String(open);
        const s = byId.get(strata.id);
        if (s) pin(p.label, s.x, p.y + p.gap * open + p.h / 2, s.z, small() ? 34 : 74);
      }
    }
    renderer.render(scene, camera);
  }

  function setHover(id) { stir(); hoverId = id !== null && byId.has(id) ? id : null; settling = true; }
  function setEntity(ref) { litEntity = ref; stir(); }
  function setMatch(ids) { stir(); match = ids; settling = true; }
  function labelEntities(on) {
    for (const e of entityMarks) {
      e.label?.remove(); e.label = null;
      if (!on) continue;
      e.label = document.createElement("div");
      e.label.className = "tag3d center";
      e.label.textContent = e.node.label;
      labels.append(e.label);
    }
  }
  resize();
  requestAnimationFrame(frame);
  return { setData, setView, setHover, setEntity, setMatch, setStrata, labelEntities, setActive: on => { active = on; stir(); labels.hidden = !on; } };
}
