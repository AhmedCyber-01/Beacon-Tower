// The lighthouse on the Watch and Sources pages. A finished render supplies the colour, depth and
// surface direction (lighthouse/*.webp). The shader relights it live: beam, fog, buoys and water.
// Each buoy is one source.
const C = [3, -39, 8.5]; // camera
const L = [0, 0, 11.75]; // lamp
const R = [
  [0.9970544576644897, -0.005476187914609909, 0.07650074362754822],
  [0.0766964927315712, 0.07119039446115494, -0.9945096969604492],
  [0, 0.9974477291107178, 0.0714007094502449],
];
export const BUOYS = [
  [-4.2, -12.5, 1.86], [1.6, -13.6, 1.86], [6.3, -10.5, 1.86], [-5.3, 0, 1.86], [3.7, -11.8, 1.86],
  [7.4, 3, 1.86], [-4.2, 11, 1.86], [5.6, 13, 1.86], [9.4, 24, 1.86],
];
const LAYERS = ["base", "depth", "normal", "albedo"];
const SAMPLERS = ["base", "dep", "nor", "alb"];
const LIT = { on: [1, 0.68, 0.36], failing: [1.6, 0.013, 0.035], off: [0, 0, 0] };

const VS=`#version 300 es
void main(){vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2);gl_Position=vec4(p*2.-1.,0,1);}`;
const HEAD=`#version 300 es
precision highp float;precision highp int;
out vec4 o;uniform vec2 res;uniform vec4 view;uniform float T;
uniform sampler2D base,dep,nor,alb,fog;
uniform vec3 C,L,D;uniform vec2 M;uniform float I;uniform mat3 R;uniform vec4 B[9];uniform vec3 K[9];
const vec3 WARM=vec3(1.,.70,.38);
vec2 UV(){vec2 p=gl_FragCoord.xy/res;return view.xy+p*view.zw;}
vec3 ray(vec2 u){return R*vec3((u.x-.5-.2)*.81818,((u.y-.5)*.625+.02)*.81818,-1.);}
vec2 im(vec2 u){return vec2(u.x,1.-u.y);}
float depth(vec2 u){ivec2 s=textureSize(dep,0);vec4 t=texelFetch(dep,clamp(ivec2(im(u)*vec2(s)),ivec2(0),s-1),0);
 float v=(t.r*65280.+t.g*255.)/65535.;return v<.001?400.:15./v;}
// Small camera moves: shift each pixel by its depth, so near things slide more than far ones.
vec2 warp(vec2 u){vec2 s=u;for(int i=0;i<5;i++)s=u-M/depth(clamp(s,0.,1.));return s;}
float hash(vec3 p){p=fract(p*.3183+.1);p*=17.;return fract(p.x*p.y*p.z*(p.x+p.y+p.z));}
float noise(vec3 x){vec3 i=floor(x),f=fract(x);f=f*f*(3.-2.*f);
 return mix(mix(mix(hash(i),hash(i+vec3(1,0,0)),f.x),mix(hash(i+vec3(0,1,0)),hash(i+vec3(1,1,0)),f.x),f.y),
 mix(mix(hash(i+vec3(0,0,1)),hash(i+vec3(1,0,1)),f.x),mix(hash(i+vec3(0,1,1)),hash(i+vec3(1,1,1)),f.x),f.y),f.z);}
float cone(vec3 p,vec3 d){vec3 v=p-L;float s=dot(v,d);if(s<.45)return 0.;float w=.34+.07*s,r=length(v-s*d)/w;return exp(-r*r*r*1.5)*pow(w,-1.35);}
`;
const FOG=HEAD+`
void main(){vec2 u=warp(UV());vec3 rd=ray(u);float z=min(depth(u),130.),len=length(rd);rd/=len;float tm=z*len;
 float t0=dot(L-C,rd),h=max(length(C+rd*t0-L),.06),a=atan(-t0,h),b=atan(tm-t0,h),sum=0.;
 float j=fract(52.9829*fract(dot(gl_FragCoord.xy,vec2(.06711,.00584))));const int N=44;float dth=(b-a)/float(N);
 for(int i=0;i<N;i++){float tn=tan(a+(float(i)+j)*dth),t=t0+h*tn;vec3 p=C+rd*t;
  float c=cone(p,D)+.35*cone(p,-D);if(c>.002){float dt=h*(1.+tn*tn)*dth;
   float n=.45+1.1*noise(p*.42+vec3(T*.16,T*.05,-T*.03))*noise(p*1.1+vec3(-T*.2,0,T*.06))*2.;sum+=c*n*min(dt,6.);}}
 o=vec4(sqrt(1.-exp(-sum*.085*I))+(j-.5)/255.,0,0,1);}`;
const MAIN=HEAD+`
float glow(vec3 ro,vec3 rd,float tm,vec3 q){float t=dot(q-ro,rd),h=max(length(ro+rd*t-q),.05);return(atan(tm-t,h)+atan(t,h))/h;}
void main(){vec2 u=warp(UV());vec2 q=clamp(u,0.,1.);float z=depth(q);vec3 r0=ray(q);vec3 P=C+r0*z;
 vec4 m=texture(dep,im(q));bool sea=m.b>.5&&z<390.;vec3 n=normalize(texture(nor,im(q)).rgb*2.-1.);vec2 su=q;
 if(sea){vec2 w=P.xy;float f=clamp(26./z,0.,1.);
  vec2 g=vec2(noise(vec3(w*1.5,T*.7))-.5,noise(vec3(w*1.5+37.,T*.7))-.5)+.6*vec2(noise(vec3(w*4.1+9.,T*1.3))-.5,noise(vec3(w*4.1+71.,T*1.3))-.5);
  n=normalize(n+vec3(g*.34*f,0));vec2 e=q+vec2(g.x*.006,g.y*.011)*f;if(texture(dep,im(e)).b>.99)su=e;}
 vec3 col=pow(texture(base,im(su)).rgb,vec3(2.2)),A=pow(texture(alb,im(q)).rgb,vec3(2.2)),V=normalize(C-P),add=vec3(0);
 if(sea)A=vec3(.03,.04,.045);
 float len=length(r0);vec3 rd=r0/len;float tm=z*len;
 if(z<390.){
  vec3 v=L-P;float d2=dot(v,v);v/=sqrt(d2);float c=I*(cone(P,D)+.35*cone(P,-D));
  if(c>.001){float nl=max(dot(n,v),0.);add+=WARM*c*(A*nl*16.+(sea?pow(max(dot(n,normalize(v+V)),0.),46.)*1.7:pow(max(dot(n,normalize(v+V)),0.),24.)*.12));}
  for(int i=0;i<9;i++){vec3 k=K[i];if(k.r<=0.)continue;vec3 l=B[i].xyz-P;float e=dot(l,l);
   if(e<.036){add+=k*5.;continue;}
   if(e<160.){l/=sqrt(e);float s=pow(max(dot(n,normalize(l+V)),0.),sea?110.:20.);add+=k*(A*max(dot(n,l),0.)*5./(e+.15)+(sea?s*2.6/(1.+e*.06):s*.3/(e+.2)));}}
 }
 for(int i=0;i<9;i++)if(K[i].r>0.)add+=K[i]*glow(C,rd,tm,B[i].xyz)*.0021;
 add+=WARM*glow(C,rd,tm,L)*.0048*I;
 float hz=smoothstep(45.,300.,z)*exp(-abs(rd.z)*16.);add+=vec3(.012,.022,.036)*hz;
 float b=texture(fog,gl_FragCoord.xy/res).r;vec3 tc=normalize(C-L);float fl=I*(pow(max(dot(D,tc),0.),60.)+.35*pow(max(dot(-D,tc),0.),60.));
 add+=WARM*-log(max(1.-b*b,.004))*1.05*(1.-.8*min(fl,1.));
 if(fl>.002){float a=length(cross(rd,tc)),y=abs(rd.z-(-tc.z));add+=vec3(1.,.8,.55)*fl*(.0016/(a*a+.0007)+.05*exp(-y*170.)*exp(-a*5.)+.012);}
 col*=mix(.6,1.,smoothstep(.02,.4,max(col.r,col.b)))*mix(.3,1.,I);vec3 c=1.-(1.-min(col,.995))*exp(-add);c=pow(c,vec3(1./2.2));
 c+=(hash(vec3(gl_FragCoord.xy,fract(T)*91.))-.5)/160.;o=vec4(c,1);}`;

const sub = (a, b) => a.map((x, i) => x - b[i]);
const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const norm = a => { const l = Math.hypot(...a) || 1; return a.map(x => x / l); };
const ease = (a, b, rate, dt) => a + (b - a) * (1 - Math.exp(-rate * dt));
function project(p) {
  const v = sub(p, C);
  const c = [0, 1, 2].map(j => R[0][j] * v[0] + R[1][j] * v[1] + R[2][j] * v[2]);
  return [c[0] / -c[2] / 0.81818 + 0.7, (c[1] / -c[2] / 0.81818 - 0.02) / 0.625 + 0.5, -c[2]];
}
const rayAt = (u, v) => { const a = [(u - 0.7) * 0.81818, ((v - 0.5) * 0.625 + 0.02) * 0.81818, -1]; return R.map(r => dot(r, a)); };
const loadImage = src => new Promise((ok, no) => { const i = new Image(); i.onload = () => ok(i); i.onerror = no; i.src = src; });

export function createLighthouse(canvas, tag, { describe, onHover, onPick, onFail }) {
  const calm = matchMedia("(prefers-reduced-motion: reduce)");
  const gl = canvas.getContext("webgl2", { antialias: false, alpha: false, powerPreference: "high-performance" });
  if (!gl) throw new Error("WebGL2 is not available");
  const spots = BUOYS.map(project);
  const lights = BUOYS.map(() => [0, 0, 0]);
  const buoyData = new Float32Array(36);
  BUOYS.forEach((b, i) => buoyData.set(b, i * 4));

  let states = [], hover = -1, pin = -1, active = false, sweeping = true, ready = false, loading = false;
  let cw = 1, ch = 1, W = 1, H = 1, fw = 1, fh = 1, quality = 1, slow = 0, frames = 0;
  let home = [0, 0, 1, 1], view = null, fogP, mainP, fbo, depthPx, dw, dh;
  let dir = norm([-1, -0.55, -0.06]), az = Math.atan2(dir[1], dir[0]), aim = null;
  let last = 0, time = 6, raf = 0, power = 0, push = 0;
  const move = [0, 0], lean = [0, 0];

  function program(fragment) {
    const p = gl.createProgram();
    for (const [type, src] of [[gl.VERTEX_SHADER, VS], [gl.FRAGMENT_SHADER, fragment]]) {
      const s = gl.createShader(type);
      gl.shaderSource(s, src); gl.compileShader(s);
      if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(s) || "shader failed");
      gl.attachShader(p, s);
    }
    gl.linkProgram(p);
    const cache = {};
    return { p, u: n => (n in cache ? cache[n] : (cache[n] = gl.getUniformLocation(p, n))) };
  }
  function texture(unit, smooth) {
    const t = gl.createTexture();
    gl.activeTexture(gl.TEXTURE0 + unit); gl.bindTexture(gl.TEXTURE_2D, t);
    const f = smooth ? gl.LINEAR : gl.NEAREST;
    for (const [k, v] of [[gl.TEXTURE_MIN_FILTER, f], [gl.TEXTURE_MAG_FILTER, f], [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE]]) gl.texParameteri(gl.TEXTURE_2D, k, v);
    return t;
  }
  async function load() {
    loading = true;
    try {
      const images = await Promise.all(LAYERS.map(n => loadImage(`/static/lighthouse/${n}.webp`)));
      fogP = program(FOG); mainP = program(MAIN);
      gl.pixelStorei(gl.UNPACK_COLORSPACE_CONVERSION_WEBGL, gl.NONE);
      images.forEach((im, i) => { texture(i, i !== 1); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, im); });
      const fogTex = texture(4, true);
      const c = document.createElement("canvas");
      dw = c.width = images[1].width; dh = c.height = images[1].height;
      const g = c.getContext("2d", { willReadFrequently: true });
      g.drawImage(images[1], 0, 0);
      depthPx = g.getImageData(0, 0, dw, dh).data;
      size();
      fbo = gl.createFramebuffer();
      gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, fogTex, 0);
      ready = true;
      new ResizeObserver(() => { size(); wake(); }).observe(canvas);
      canvas.classList.add("ready");
      wake();
    } catch (error) { console.error(error); onFail(); }
  }

  function size() {
    cw = canvas.clientWidth || 1; ch = canvas.clientHeight || 1;
    const a = cw / ch, narrow = innerWidth < 860;
    let su = 1, sv = 1;
    if (a < 1.6) su = a / 1.6; else { sv = Math.max(1.6 / a, 0.82); su = (a * sv) / 1.6; }
    // Keep a thin margin so the small camera moves never show the edge of the picture.
    su = Math.min(su, 1) * 0.98; sv *= 0.98;
    home = [narrow ? Math.min(0.99 - su, 0.72 - su / 2) : 0.99 - su, 0.01 + (0.98 - sv) * 0.62, su, sv];
    const k = Math.min(devicePixelRatio || 1, (1920 / cw) * Math.min(1, (1 / su) * 1.2), 1.75) * quality;
    W = canvas.width = Math.max(1, Math.round(cw * k)); H = canvas.height = Math.max(1, Math.round(ch * k));
    fw = Math.ceil(W / 2); fh = Math.ceil(H / 2);
    gl.activeTexture(gl.TEXTURE4);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, fw, fh, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);
  }
  // The whole picture, or a slow push toward the chosen buoy.
  function framing() {
    const k = 1 - 0.3 * push - 0.08 * (1 - power);
    const [x, y, w, h] = home;
    const s = spots[pin] || spots[framing.last] || [x + w * 0.7, y + h / 2];
    if (spots[pin]) framing.last = pin;
    const nw = w * k, nh = h * k, clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
    const at = [clamp(s[0] - nw * (innerWidth < 860 ? 0.5 : 0.7), x, x + w - nw), clamp(s[1] - nh * 0.42, y, y + h - nh)];
    const still = [x + (w - nw) * 0.7, y + (h - nh) / 2];
    return [still[0] + (at[0] - still[0]) * push, still[1] + (at[1] - still[1]) * push, nw, nh];
  }
  const toUV = (x, y) => [view[0] + (x / cw) * view[2], view[1] + (1 - y / ch) * view[3]];
  const toPx = p => [((p[0] + move[0] / p[2] - view[0]) / view[2]) * cw, (1 - (p[1] + move[1] / p[2] - view[1]) / view[3]) * ch];
  function pointAt(x, y) {
    const [u, v] = toUV(x, y);
    const i = (Math.min(dh - 1, Math.max(0, ((1 - v) * dh) | 0)) * dw + Math.min(dw - 1, Math.max(0, (u * dw) | 0))) * 4;
    const e = (depthPx[i] * 256 + depthPx[i + 1]) / 65535, r = rayAt(u, v), z = e < 0.001 || 15 / e > 90 ? 41 : 15 / e;
    return C.map((c, k) => c + r[k] * z);
  }

  function frame(now) {
    raf = 0;
    if (!active || !ready) return;
    const real = Math.min((now - last) / 1000 || 0, 0.5), still = calm.matches;
    const dt = still ? 1 : Math.min(real, 0.05);
    last = now;
    // Draw fewer pixels on slow machines instead of dropping frames.
    slow += real; frames += 1;
    if (frames === 24) { if (slow / frames > 1 / 28 && quality > 0.4 && !still) { quality *= 0.78; size(); } slow = frames = 0; }

    if (!still) time += dt;
    power = still ? 1 : ease(power, 1, 1.7, dt);
    push = still ? +(pin >= 0) : ease(push, +(pin >= 0), 2.6, dt);
    move[0] = still ? 0 : ease(move[0], lean[0] * -0.42, 3, dt);
    move[1] = still ? 0 : ease(move[1], lean[1] * 0.2, 3, dt);
    view = framing();

    const t = BUOYS[hover >= 0 ? hover : pin] || aim;
    let want;
    if (t) { want = norm(sub(t, L)); want[2] = Math.max(want[2], -0.93); want = norm(want); az = Math.atan2(dir[1], dir[0]); }
    else { if (sweeping && !still) az += (dt * Math.PI * 2) / 12; want = norm([Math.cos(az), Math.sin(az), -0.05]); }
    const k = still ? 1 : 1 - Math.exp(-dt * (t ? 5 : 4));
    let next = dir.map((d, i) => d + (want[i] - d) * k);
    if (dot(dir, want) < -0.9) next = still ? want : norm([dir[0] - dir[1] * 0.1, dir[1] + dir[0] * 0.1, dir[2]]);
    dir = norm(next);
    lights.forEach((l, i) => {
      const goal = LIT[states[i]] || LIT.off;
      const pulse = states[i] === "failing" && !still ? 0.72 + 0.28 * Math.sin(time * 4) : 1;
      for (let c = 0; c < 3; c++) { l[c] = still ? goal[c] : ease(l[c], goal[c] * pulse, 9, dt); if (l[c] < 0.002) l[c] = 0; }
    });
    paint();
    const shown = hover >= 0 ? hover : pin;
    if (states[shown]) {
      const [x, y] = toPx(spots[shown]), w = tag.offsetWidth, h = tag.offsetHeight;
      tag.style.transform = `translate3d(${Math.max(8, Math.min(cw - w - 8, x - w / 2))}px, ${Math.max(78, y - h - 24)}px, 0)`;
    }
    if (!still) raf = requestAnimationFrame(frame);
  }
  function paint() {
    const K = new Float32Array(27);
    // The shader skips a buoy whose red channel is zero, so an unlit one costs nothing.
    lights.forEach((l, i) => K.set(l, i * 3));
    for (const [P, target, w, h] of [[fogP, fbo, fw, fh], [mainP, null, W, H]]) {
      gl.bindFramebuffer(gl.FRAMEBUFFER, target); gl.viewport(0, 0, w, h); gl.useProgram(P.p);
      SAMPLERS.forEach((n, i) => gl.uniform1i(P.u(n), i));
      if (!target) gl.uniform1i(P.u("fog"), 4);
      gl.uniform2f(P.u("res"), w, h); gl.uniform4fv(P.u("view"), view); gl.uniform1f(P.u("T"), time);
      gl.uniform2fv(P.u("M"), move); gl.uniform1f(P.u("I"), power);
      gl.uniform3fv(P.u("C"), C); gl.uniform3fv(P.u("L"), L); gl.uniform3fv(P.u("D"), dir);
      gl.uniformMatrix3fv(P.u("R"), true, R.flat()); gl.uniform4fv(P.u("B"), buoyData); gl.uniform3fv(P.u("K"), K);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    }
  }
  function wake() { if (active && ready && !raf) { last = performance.now(); raf = requestAnimationFrame(frame); } }

  function label() {
    const i = hover >= 0 ? hover : pin, d = active && states[i] ? describe(i) : null;
    tag.classList.toggle("show", !!d);
    if (d) {
      const b = document.createElement("b"), s = document.createElement("span");
      b.textContent = d.title; s.textContent = d.text;
      tag.replaceChildren(b, s);
    }
    wake();
  }
  // ---------- pointer ----------
  const local = e => { const r = canvas.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
  function near(x, y) {
    let best = -1, reach = 36;
    states.forEach((_, i) => { if (!spots[i]) return; const p = toPx(spots[i]), d = Math.hypot(p[0] - x, p[1] - y); if (d < reach) { reach = d; best = i; } });
    return best;
  }
  function steer(e) {
    if (!ready || !view) return;
    const [x, y] = local(e), n = near(x, y);
    aim = pointAt(x, y);
    canvas.style.cursor = n < 0 ? "" : "pointer";
    if (n !== hover) { hover = n; label(); onHover(n); } else wake();
  }
  const leave = () => { aim = null; if (hover >= 0) { hover = -1; onHover(-1); } label(); };
  canvas.addEventListener("pointermove", e => { if (e.pointerType === "mouse" || e.buttons) steer(e); });
  canvas.addEventListener("pointerleave", leave);
  canvas.addEventListener("pointercancel", leave);
  canvas.addEventListener("click", e => { if (!ready || !view) return; steer(e); onPick(near(...local(e))); });
  addEventListener("pointermove", e => { if (e.pointerType === "mouse") { lean[0] = e.clientX / innerWidth - 0.5; lean[1] = e.clientY / innerHeight - 0.5; } }, { passive: true });
  canvas.addEventListener("webglcontextlost", () => { active = false; onFail(); });
  document.addEventListener("visibilitychange", () => { slow = frames = 0; last = performance.now(); });

  return {
    setStates(list) { states = list.slice(0, BUOYS.length); label(); },
    setHover(i) { hover = i; label(); },
    setPin(i) { pin = i; label(); },
    setSweeping(on) { sweeping = on; wake(); },
    setActive(on) {
      if (on && !loading) load();
      if (on && !active) { slow = frames = 0; }
      active = on;
      if (!on) { hover = -1; aim = null; cancelAnimationFrame(raf); raf = 0; }
      label();
    },
  };
}
