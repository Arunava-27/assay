import { CUBE, LENSES, MAX_PARTICLES, TRACE_Y, extent, pick, place, plan, rows, type Lens, type Plan } from "../core/layout";
import { KINDS, type Analysis } from "../core/types";
import { CLASS_COLOR, KIND_COLOR, RAMP_ENTROPY, RAMP_VALUE, rgb } from "../palette";
import { LINE_FS, LINE_VS, POINTS_FS, POINTS_VS, QUAD_FS, QUAD_VS } from "./shaders";

const F = 1 / Math.tan((28 * Math.PI) / 360);
/** Guide lines of the entropy lens, in bits per byte. Seven is where compressed and encrypted data begin. */
export const ENTROPY_LINES = [0, 4, 7, 8];
const TOP = 52, FOOT = 92; // room for the controls that float over the drawing
type Cam = { x: number; y: number; dist: number; yaw: number; pitch: number };
export type ColorMode = "material" | "class" | "value" | "entropy" | "pixels";
const MODES: ColorMode[] = ["material", "class", "value", "entropy", "pixels"], OPS = ["off", "xor", "add", "rol", "not"];

export class Scope {
  plan: Plan | null = null;
  lens: Lens = "map";
  onFrame: () => void = () => {};
  private gl: WebGL2RenderingContext;
  private prog: { p: WebGLProgram; q: WebGLProgram; l: WebGLProgram };
  private loc = new Map<string, WebGLUniformLocation | null>();
  private vao: WebGLVertexArrayObject; private lines: WebGLVertexArrayObject; private lineCount = 0;
  private buf: Record<"bytes" | "sel" | "xy", WebGLBuffer>;
  private blocks: WebGLTexture; private tex: WebGLTexture; private fbo: WebGLFramebuffer;
  /** One weight per lens, in LENSES order. */
  private from = [1, 0, 0, 0, 0]; private to = [1, 0, 0, 0, 0]; private t = 1; private birth = 1;
  private cam: Cam = { x: 0, y: 0, dist: 4, yaw: 0, pitch: 0 }; private goal: Cam = { ...this.cam };
  private boost = 1; private dim = 0; private dimTo = 0; private focus: [number, number] = [0, 0]; private focusA = 0; private focusTo = 0;
  private mode: ColorMode = "material"; private phase = 0; private bgr = false;
  private treat = { op: 0, key: [0], start: 0, end: 0 };
  private playAt = -1; private playLen = 1;
  private dirty = true; private raf = 0; private last = 0; private spin = true; private mvp = new Float32Array(16);
  private W = 0; private H = 0; private dpr = 1; private alive = true;
  private still = matchMedia("(prefers-reduced-motion: reduce)").matches;

  constructor(private canvas: HTMLCanvasElement) {
    const gl = canvas.getContext("webgl2", { antialias: false, alpha: false, powerPreference: "high-performance" });
    if (!gl || !gl.getExtension("EXT_color_buffer_float"))
      throw new Error("Assay draws with WebGL 2, which this browser or graphics driver does not provide.");
    this.gl = gl;
    this.prog = { p: this.link(POINTS_VS, POINTS_FS), q: this.link(QUAD_VS, QUAD_FS), l: this.link(LINE_VS, LINE_FS) };
    this.buf = { bytes: gl.createBuffer()!, sel: gl.createBuffer()!, xy: gl.createBuffer()! };
    this.vao = gl.createVertexArray()!; this.lines = gl.createVertexArray()!;
    this.blocks = gl.createTexture()!; this.tex = gl.createTexture()!; this.fbo = gl.createFramebuffer()!;
    this.buildLines();
    canvas.addEventListener("webglcontextlost", this.lost);
    this.raf = requestAnimationFrame(this.frame);
  }
  private lost = (e: Event) => { e.preventDefault(); this.alive = false; this.canvas.dispatchEvent(new CustomEvent("scopelost", { bubbles: true })); };
  dispose() { this.alive = false; cancelAnimationFrame(this.raf); clearTimeout(this.refit); this.canvas.removeEventListener("webglcontextlost", this.lost); }

  private link(vs: string, fs: string): WebGLProgram {
    const gl = this.gl, p = gl.createProgram()!;
    for (const [t, s] of [[gl.VERTEX_SHADER, vs], [gl.FRAGMENT_SHADER, fs]] as const) {
      const sh = gl.createShader(t)!;
      gl.shaderSource(sh, s); gl.compileShader(sh);
      if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS) && !gl.isContextLost()) throw new Error("Shader: " + gl.getShaderInfoLog(sh));
      gl.attachShader(p, sh);
    }
    gl.linkProgram(p);
    if (!gl.getProgramParameter(p, gl.LINK_STATUS) && !gl.isContextLost()) throw new Error("Shader link: " + gl.getProgramInfoLog(p));
    return p;
  }
  private u(p: keyof Scope["prog"], n: string) {
    const k = p + n;
    if (!this.loc.has(k)) this.loc.set(k, this.gl.getUniformLocation(this.prog[p], n));
    return this.loc.get(k)!;
  }
  /** Guides: the cube, the sub-cube that readable text falls in, and the value axis of the trace. */
  private buildLines() {
    const v: number[] = [], box = (a: number, b: number, w: number) => {
      const c = [a, b];
      for (let i = 0; i < 2; i++) for (let j = 0; j < 2; j++) v.push(a, c[i], c[j], w, b, c[i], c[j], w, c[i], a, c[j], w, c[i], b, c[j], w, c[i], c[j], a, w, c[i], c[j], b, w);
    };
    box(-CUBE, CUBE, 0.2); box((32 / 128 - 1) * CUBE, (127 / 128 - 1) * CUBE, 0.42);
    const gl = this.gl;
    this.lineCount = v.length / 4;
    for (const y of [0, 32, 127, 255]) { const q = (y / 128 - 1) * TRACE_Y; v.push(-1, q, 0, 0.22, 1, q, 0, 0.22); }
    for (const bits of ENTROPY_LINES) { const q = (bits / 4 - 1) * TRACE_Y; v.push(-1, q, 0, bits === 7 ? 0.4 : 0.22, 1, q, 0, bits === 7 ? 0.4 : 0.22); }
    gl.bindVertexArray(this.lines); gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(v), gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 4, gl.FLOAT, false, 0, 0); gl.bindVertexArray(null);
  }

  load(bytes: Uint8Array, width: number, lead: number, animate = true) {
    this.fold = true;
    const gl = this.gl, p = (this.plan = plan(bytes, width, lead, MAX_PARTICLES, this.aspect(), this.sx())), pad = new Uint8Array(bytes.length + 8);
    pad.set(bytes, 2);
    gl.bindVertexArray(this.vao);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buf.bytes); gl.bufferData(gl.ARRAY_BUFFER, pad, gl.STATIC_DRAW);
    for (let i = 0; i < 5; i++) { gl.enableVertexAttribArray(i); gl.vertexAttribIPointer(i, 1, gl.UNSIGNED_BYTE, p.stride, i); }
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buf.xy); gl.bufferData(gl.ARRAY_BUFFER, p.xy, gl.STATIC_DRAW);
    gl.enableVertexAttribArray(6); gl.vertexAttribIPointer(6, 2, gl.UNSIGNED_SHORT, 0, 0);
    gl.bindVertexArray(null);
    this.wide = [width, lead];
    this.setSelection(null);
    this.setAnalysis(null);
    this.birth = animate && !this.still ? 0 : 1;
    this.home(true);
  }
  private refit = 0;
  /** Lay the bytes out again for a window of a different shape. */
  private reshape() {
    if (!this.alive || !this.plan) return;
    const gl = this.gl, blocks = this.plan.blocks, p = (this.plan = plan(this.plan.bytes, ...this.wide, MAX_PARTICLES, this.aspect(), this.sx(), this.fold));
    p.blocks = blocks;
    gl.bindBuffer(gl.ARRAY_BUFFER, this.buf.xy); gl.bufferData(gl.ARRAY_BUFFER, p.xy, gl.STATIC_DRAW);
    this.home();
  }
  setAnalysis(a: Analysis | null) {
    if (this.plan) this.plan.blocks = a?.blocks; // the entropy lens places bytes by these, on the CPU as on the GPU
    const gl = this.gl, n = Math.ceil((this.plan?.bytes.length ?? 0) / 64), h = Math.max(1, Math.ceil(n / 2048)), d = new Uint8Array(2048 * h * 2);
    if (a) for (let i = 0; i < n; i++) { d[i * 2] = a.blocks[i]; d[i * 2 + 1] = a.kinds[i]; } else d.fill(KINDS.indexOf("dense"));
    gl.bindTexture(gl.TEXTURE_2D, this.blocks); gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RG8, 2048, h, 0, gl.RG, gl.UNSIGNED_BYTE, d);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
    this.dirty = true;
  }
  setSelection(s: { start: number; end: number; mask?: Uint8Array } | null) {
    if (!this.plan) return;
    if (s) {
      const gl = this.gl, m = new Uint8Array(this.plan.bytes.length + 8);
      if (s.mask) m.set(s.mask); else m.fill(1, s.start, s.end);
      gl.bindVertexArray(this.vao); gl.bindBuffer(gl.ARRAY_BUFFER, this.buf.sel); gl.bufferData(gl.ARRAY_BUFFER, m, gl.DYNAMIC_DRAW);
      gl.enableVertexAttribArray(5); gl.vertexAttribIPointer(5, 1, gl.UNSIGNED_BYTE, this.plan.stride, 0); gl.bindVertexArray(null);
    } else { this.gl.bindVertexArray(this.vao); this.gl.disableVertexAttribArray(5); this.gl.vertexAttribI4ui(5, 1, 0, 0, 0); this.gl.bindVertexArray(null); }
    if (s) { let c = s.end - s.start; if (s.mask) { c = 0; for (const v of s.mask) c += v; } this.boost = Math.min(9, Math.max(1, (this.plan.n / Math.max(1, c)) ** 0.45)); }
    this.dimTo = s ? 1 : 0; this.dirty = true;
  }
  setLens(l: Lens) {
    if (l === this.lens) return;
    const e = Math.min(1, this.t);
    this.from = this.from.map((v, i) => v + (this.to[i] - v) * e * e * (3 - 2 * e));
    this.to = LENSES.map((x) => (x === l ? 1 : 0));
    this.t = this.still ? 1 : 0; this.lens = l; this.spin = !this.still;
    this.home();
  }
  setRows(width: number, lead: number, fold = this.fold) { this.fold = fold; if (this.plan) { Object.assign(this.plan, rows(this.plan.n, this.plan.stride, width, lead, this.plan.aspect, this.sx(), fold)); this.wide = [width, lead]; this.dirty = true; } }
  private wide: [number, number] = [64, 0]; private fold = true;
  private sx = () => (this.mode === "pixels" ? 1 / 3 : 1);
  /** The shape of the drawing follows the shape of the window. */
  private aspect = () => Math.max(0.5, Math.min(2.4, (this.W - 32) / Math.max(80, this.H - TOP - FOOT)));
  setColor(mode: ColorMode, phase: number, bgr: boolean) { const was = this.sx(); this.mode = mode; if (was !== this.sx()) { this.setRows(...this.wide); if (this.lens === "rows") this.home(); } this.phase = phase; this.bgr = bgr; this.dirty = true; }
  setFocus(r: [number, number] | null) { if (r) this.focus = r; this.focusTo = r ? 1 : 0; this.dirty = true; }
  setTreat(t: { op: string; key: number[]; start: number; end: number } | null) { this.treat = t ? { ...t, op: OPS.indexOf(t.op), key: t.key.length ? t.key : [0] } : { op: 0, key: [0], start: 0, end: 0 }; this.dirty = true; }
  setPlay(at: number, len = 1) { this.playAt = at; this.playLen = len; this.dirty = true; }

  private fit(hw: number, hh: number) { const a = (this.W - 24) / Math.max(1, this.H), clear = Math.max(0.35, (this.H - TOP - FOOT) / this.H); return Math.max((hh * F) / clear, (hw * F) / a); }
  /** Centre between the floating controls rather than in the canvas. */
  private lift(dist: number) { return (-(FOOT - TOP) / 2 / this.H) * ((2 * dist) / F); }
  home(jump = false) {
    if (!this.plan) return;
    const [w, h] = extent(this.lens, this.plan), cube = this.lens === "cube";
    this.goal = { x: 0, y: cube ? -0.06 : this.lift(this.fit(w, h)), dist: this.fit(w, h), yaw: cube ? -0.62 : 0, pitch: cube ? 0.42 : 0 };
    if (jump || this.still) this.cam = { ...this.goal };
    this.dirty = true;
  }
  /** Fly to a range of bytes. */
  frameRange(start: number, end: number) {
    const p = this.plan;
    if (!p || this.lens === "cube") return this.home();
    let [x0, y0, x1, y1] = [Infinity, Infinity, -Infinity, -Infinity];
    const a = Math.floor(start / p.stride), z = Math.max(a + 1, Math.ceil(end / p.stride)), step = Math.max(1, Math.floor((z - a) / 6000)), o = new Float32Array(3);
    for (let i = a; i < z; i += step) { place(this.lens, p, Math.min(i, p.n - 1), o); x0 = Math.min(x0, o[0]); x1 = Math.max(x1, o[0]); y0 = Math.min(y0, o[1]); y1 = Math.max(y1, o[1]); }
    if (this.lens === "trace" || this.lens === "entropy") { y0 = -TRACE_Y; y1 = TRACE_Y; }
    const h = Math.max((y1 - y0) / 2, 0.012), w = Math.max((x1 - x0) / 2, 0.012), full = this.fit(...extent(this.lens, p)), d = Math.min(this.fit(w, h) * 1.12, full);
    this.goal = { x: (x0 + x1) / 2, y: (y0 + y1) / 2 + this.lift(d), dist: d, yaw: 0, pitch: 0 };
    if (this.still) this.cam = { ...this.goal };
    this.dirty = true;
  }
  resize(w: number, h: number) {
    const gl = this.gl;
    this.dpr = Math.min(2, devicePixelRatio || 1);
    const [cw, ch] = [Math.max(1, Math.round(w * this.dpr)), Math.max(1, Math.round(h * this.dpr))], first = !this.W, kept = this.plan ? this.goal.dist / this.fit(...extent(this.lens, this.plan)) : 0;
    this.W = w; this.H = h;
    if (this.canvas.width !== cw || this.canvas.height !== ch) {
      this.canvas.width = cw; this.canvas.height = ch;
      gl.bindTexture(gl.TEXTURE_2D, this.tex); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA16F, cw, ch, 0, gl.RGBA, gl.HALF_FLOAT, null);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
      gl.bindFramebuffer(gl.FRAMEBUFFER, this.fbo); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, this.tex, 0); gl.bindFramebuffer(gl.FRAMEBUFFER, null);
    }
    if (this.plan && !first && Math.abs(Math.log(this.aspect() / this.plan.aspect)) > 0.12) { clearTimeout(this.refit); this.refit = window.setTimeout(() => this.reshape(), 160); }
    if (this.plan) { if (first) this.home(true); else { this.goal.dist = kept * this.fit(...extent(this.lens, this.plan)); this.cam.dist = this.goal.dist; } }
    this.dirty = true; this.draw();
  }

  drag(dx: number, dy: number) {
    this.spin = false;
    if (this.lens === "cube") { this.goal.yaw += dx * 0.006; this.goal.pitch = Math.max(-1.55, Math.min(1.55, this.goal.pitch + dy * 0.006)); this.cam.yaw = this.goal.yaw; this.cam.pitch = this.goal.pitch; }
    else { const k = (2 * this.cam.dist) / F / this.H; this.goal.x -= dx * k; this.goal.y += dy * k; this.cam.x -= dx * k; this.cam.y += dy * k; }
    this.dirty = true;
  }
  zoom(f: number, sx = this.W / 2, sy = this.H / 2) {
    if (!this.plan) return;
    const full = this.fit(...extent(this.lens, this.plan)), d = Math.max(full * 0.004, Math.min(full * 2.2, this.goal.dist * f));
    if (this.lens !== "cube") { const k = (2 * (this.goal.dist - d)) / F / this.H; this.goal.x += (sx - this.W / 2) * k; this.goal.y -= (sy - this.H / 2) * k; }
    this.goal.dist = d; if (this.still) this.cam = { ...this.goal };
    this.spin = false; this.dirty = true;
  }
  /** Screen position of a world point: x, y, and whether it is in front of the camera. */
  project(x: number, y: number, z: number): [number, number, boolean] {
    const m = this.mvp, w = m[3] * x + m[7] * y + m[11] * z + m[15];
    return [((m[0] * x + m[4] * y + m[8] * z + m[12]) / w + 1) * 0.5 * this.W, (1 - (m[1] * x + m[5] * y + m[9] * z + m[13]) / w) * 0.5 * this.H, w > 0];
  }
  private scratch = new Float32Array(3);
  at(i: number): [number, number, boolean] { place(this.lens, this.plan!, i, this.scratch); return this.project(this.scratch[0], this.scratch[1], this.scratch[2]); }
  cellPx(): number { const p = this.plan!; return ((this.lens === "map" ? p.mk : this.lens === "rows" ? p.rk : 0) * F * this.H) / 2 / this.cam.dist; }
  /** Offset of the byte under the pointer, or -1. */
  pickAt(sx: number, sy: number): number {
    const p = this.plan;
    if (!p) return -1;
    if (this.lens !== "cube") { const k = (2 * this.cam.dist) / F / this.H, i = pick(this.lens, p, this.cam.x + (sx - this.W / 2) * k, this.cam.y - (sy - this.H / 2) * k); return i < 0 ? -1 : i * p.stride; }
    let best = -1, near = 64;
    for (let i = 0, step = Math.max(1, Math.ceil(p.n / 400_000)); i < p.n; i += step) { const [x, y] = this.at(i), d = (x - sx) ** 2 + (y - sy) ** 2; if (d < near) { near = d; best = i; } }
    return best < 0 ? -1 : best * p.stride;
  }
  /** Every byte inside a drawn outline, whatever the lens. */
  lasso(path: [number, number][]): Uint8Array {
    const p = this.plan!, out = new Uint8Array(p.bytes.length), w = Math.ceil(this.W), h = Math.ceil(this.H), c = new OffscreenCanvas(w, h).getContext("2d", { willReadFrequently: true })!;
    c.beginPath(); path.forEach(([x, y], i) => (i ? c.lineTo(x, y) : c.moveTo(x, y))); c.closePath(); c.fill();
    const px = c.getImageData(0, 0, w, h).data;
    for (let i = 0; i < p.n; i++) { const [x, y, ok] = this.at(i); if (ok && x >= 0 && y >= 0 && x < w && y < h && px[((y | 0) * w + (x | 0)) * 4 + 3] > 127) out.fill(1, i * p.stride, (i + 1) * p.stride); }
    return out;
  }

  private matrix() {
    const { x, y, dist, yaw, pitch } = this.cam, a = this.W / Math.max(1, this.H), cy = Math.cos(yaw), sy = Math.sin(yaw), cp = Math.cos(pitch), sp = Math.sin(pitch), n = 0.002, f = 40;
    const r = [[cy, 0, sy], [sp * sy, cp, -sp * cy], [-cp * sy, sp, cp * cy]], t = [0, 1, 2].map((i) => -(r[i][0] * x + r[i][1] * y) - (i === 2 ? dist : 0)), m = this.mvp, A = (f + n) / (n - f), B = (2 * f * n) / (n - f);
    for (let c = 0; c < 4; c++) { const v = [0, 1, 2].map((i) => (c < 3 ? r[i][c] : t[i])); m[c * 4] = (F / a) * v[0]; m[c * 4 + 1] = F * v[1]; m[c * 4 + 2] = A * v[2] + (c === 3 ? B : 0); m[c * 4 + 3] = -v[2]; }
  }
  get moving() { return this.t < 1 || this.birth < 1; }
  private frame = (now: number) => {
    if (!this.alive) return;
    this.raf = requestAnimationFrame(this.frame);
    const dt = Math.min(0.05, (now - this.last) / 1000); this.last = now;
    if (!this.plan || !this.W) return;
    let live = false;
    const ease = (v: number, to: number, r: number) => { if (Math.abs(v - to) < 1e-4 * Math.max(1, Math.abs(to))) return to; live = true; return v + (to - v) * (1 - Math.exp(-dt * r)); };
    if (this.t < 1) { this.t = Math.min(1, this.t + dt / 1.5); live = true; }
    if (this.birth < 1) { this.birth = Math.min(1, this.birth + dt / 1.9); live = true; }
    if (this.lens === "cube" && this.spin && this.t >= 0.6) { this.goal.yaw += dt * 0.11; live = true; }
    const rate = this.t < 1 ? 4.2 : 9;
    for (const k of ["x", "y", "yaw", "pitch"] as const) this.cam[k] = ease(this.cam[k], this.goal[k], rate);
    const d = this.goal.dist; if (Math.abs(this.cam.dist / d - 1) > 1e-4) { this.cam.dist *= Math.pow(d / this.cam.dist, 1 - Math.exp(-dt * rate)); live = true; } else this.cam.dist = d;
    this.dim = ease(this.dim, this.dimTo, 10); this.focusA = ease(this.focusA, this.focusTo, 14);
    if (live || this.dirty) this.draw();
  };
  draw() {
    const gl = this.gl, p = this.plan;
    if (!p || !this.W || !this.alive) return;
    this.dirty = false; this.matrix();
    const e = Math.min(1, this.t), s = e * e * (3 - 2 * e), mix = this.from.map((v, i) => v + (this.to[i] - v) * s), add = Math.min(1, mix[1] + mix[3] + mix[4]), U = (n: string) => this.u("p", n);
    gl.viewport(0, 0, this.canvas.width, this.canvas.height);
    gl.bindFramebuffer(gl.FRAMEBUFFER, this.fbo); gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT);
    gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE); gl.useProgram(this.prog.p);
    gl.uniformMatrix4fv(U("uMvp"), false, this.mvp); gl.uniform4fv(U("uFrom"), this.from.slice(0, 4)); gl.uniform4fv(U("uTo"), this.to.slice(0, 4)); gl.uniform1f(U("uFromE"), this.from[4]); gl.uniform1f(U("uToE"), this.to[4]);
    for (const [k, v] of Object.entries({ uT: this.t, uBirth: this.birth, uPx: (F * this.canvas.height) / 2, uDim: this.dim, uBoost: this.boost, uFocusOn: this.focusA, uAdd: add, uDpr: this.dpr, uPlay: this.playAt, uPlayLen: this.playLen })) gl.uniform1f(U(k), v);
    for (const [k, v] of Object.entries({ uN: p.n, uStride: p.stride, uMode: MODES.indexOf(this.mode), uOp: this.treat.op, uKeyLen: Math.min(32, this.treat.key.length), uPhase: this.phase, uBgr: +this.bgr, uBlocks: 0 })) gl.uniform1i(U(k), v);
    gl.uniform1iv(U("uKey"), Int32Array.from({ length: 32 }, (_, i) => this.treat.key[i] ?? 0)); gl.uniform2i(U("uTreat"), this.treat.start, this.treat.end); gl.uniform2f(U("uFocus"), ...this.focus);
    gl.uniform4f(U("uMap"), p.mw, p.mh, p.mk, 0); gl.uniform4i(U("uRows"), p.width, p.per, p.gap, p.lead); gl.uniform3f(U("uRowsK"), p.rw, p.rk, p.sx); gl.uniform1f(U("uAspect"), p.aspect);
    gl.uniform3fv(U("uKinds"), KINDS.flatMap((k) => rgb(KIND_COLOR[k]))); gl.uniform3fv(U("uClass"), CLASS_COLOR.flatMap(rgb)); gl.uniform3fv(U("uRampA"), RAMP_VALUE.flatMap(rgb)); gl.uniform3fv(U("uRampB"), RAMP_ENTROPY.flatMap(rgb));
    gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, this.blocks); gl.bindVertexArray(this.vao); gl.drawArrays(gl.POINTS, 0, p.n);
    gl.bindFramebuffer(gl.FRAMEBUFFER, null); gl.disable(gl.BLEND); gl.useProgram(this.prog.q); gl.bindTexture(gl.TEXTURE_2D, this.tex);
    gl.uniform1i(this.u("q", "uTex"), 0); gl.uniform1f(this.u("q", "uAdd"), add); gl.uniform1f(this.u("q", "uGain"), (26 * 900_000) / Math.max(20_000, p.n) * (this.canvas.width * this.canvas.height) / 2_000_000); gl.uniform2f(this.u("q", "uSize"), this.canvas.width, this.canvas.height); gl.uniform3f(this.u("q", "uBg"), 0.05, 0.053, 0.06);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    if (add > 0.01) {
      gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA); gl.useProgram(this.prog.l); gl.uniformMatrix4fv(this.u("l", "uMvp"), false, this.mvp); gl.bindVertexArray(this.lines);
      if (mix[1] > 0.01) { gl.uniform1f(this.u("l", "uX"), 1); gl.uniform1f(this.u("l", "uA"), mix[1] * mix[1]); gl.drawArrays(gl.LINES, 0, this.lineCount); }
      if (mix[3] > 0.01) { gl.uniform1f(this.u("l", "uX"), p.aspect); gl.uniform1f(this.u("l", "uA"), mix[3] * mix[3]); gl.drawArrays(gl.LINES, this.lineCount, 8); }
      if (mix[4] > 0.01) { gl.uniform1f(this.u("l", "uX"), p.aspect); gl.uniform1f(this.u("l", "uA"), mix[4] * mix[4]); gl.drawArrays(gl.LINES, this.lineCount + 8, ENTROPY_LINES.length * 2); }
    }
    gl.bindVertexArray(null);
    this.onFrame();
  }
}
