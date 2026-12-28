/** Where each byte sits in each lens. The vertex shader computes the same positions for rows, cube, trace and entropy. */
export const LENSES = ["map", "cube", "rows", "trace", "entropy"] as const;
export type Lens = (typeof LENSES)[number];
export interface Plan {
  bytes: Uint8Array; n: number /* particles */; stride: number /* bytes per particle */;
  mw: number; mh: number; mk: number; xy: Uint16Array; inv: Int32Array;
  aspect: number; width: number; lead: number; cols: number; per: number; gap: number; rk: number; rw: number; sx: number /* a byte is this wide for each unit of height */;
  blocks?: Uint8Array /* entropy per 64 bytes, scaled to 255, once the analysis has it */;
}
export const MAX_PARTICLES = 4_000_000;
export const CUBE = 0.8, TRACE_Y = 0.92;

/** Generalised Hilbert curve: fills any rectangle, and bytes that are close in the file stay close on screen. */
export function curve(w: number, h: number, n: number): { xy: Uint16Array; inv: Int32Array } {
  const xy = new Uint16Array(n * 2), inv = new Int32Array(w * h).fill(-1);
  let at = 0;
  const put = (x: number, y: number) => { if (at < n) { xy[at * 2] = x; xy[at * 2 + 1] = y; inv[y * w + x] = at++; } };
  const go = (x: number, y: number, ax: number, ay: number, bx: number, by: number): void => {
    if (at >= n) return;
    const W = Math.abs(ax + ay), H = Math.abs(bx + by), dax = Math.sign(ax), day = Math.sign(ay), dbx = Math.sign(bx), dby = Math.sign(by);
    if (H === 1) { for (let i = 0; i < W; i++) { put(x, y); x += dax; y += day; } return; }
    if (W === 1) { for (let i = 0; i < H; i++) { put(x, y); x += dbx; y += dby; } return; }
    let ax2 = Math.floor(ax / 2), ay2 = Math.floor(ay / 2), bx2 = Math.floor(bx / 2), by2 = Math.floor(by / 2);
    const W2 = Math.abs(ax2 + ay2), H2 = Math.abs(bx2 + by2);
    if (2 * W > 3 * H) {
      if (W2 % 2 && W > 2) { ax2 += dax; ay2 += day; }
      go(x, y, ax2, ay2, bx, by); go(x + ax2, y + ay2, ax - ax2, ay - ay2, bx, by);
    } else {
      if (H2 % 2 && H > 2) { bx2 += dbx; by2 += dby; }
      go(x, y, bx2, by2, ax2, ay2); go(x + bx2, y + by2, ax, ay, bx - bx2, by - by2);
      go(x + (ax - dax) + (bx2 - dbx), y + (ay - day) + (by2 - dby), -bx2, -by2, -(ax - ax2), -(ay - ay2));
    }
  };
  if (w >= h) go(0, 0, w, 0, 0, h); else go(0, 0, 0, h, w, 0);
  return { xy, inv };
}

const even = (v: number) => Math.max(2, Math.ceil(v / 2) * 2);
export function plan(bytes: Uint8Array, width: number, lead = 0, max = MAX_PARTICLES, aspect = 1.6, sx = 1, fold = true): Plan {
  const stride = Math.max(1, Math.ceil(bytes.length / max)), n = Math.ceil(bytes.length / stride);
  const mw = even(Math.sqrt(Math.max(n, 4) * aspect)), mh = even(n / mw);
  return { bytes, n, stride, mw, mh, mk: Math.min((2 * aspect) / mw, 2 / mh), aspect, ...curve(mw, mh, n), ...rows(n, stride, width, lead, aspect, sx, fold) };
}
export function rows(n: number, stride: number, bytesWide: number, leadBytes: number, aspect: number, sx: number, fold = true) {
  const width = Math.max(1, Math.round(bytesWide / stride)), lead = Math.round(leadBytes / stride) % width, count = Math.max(1, Math.ceil((n + lead) / width));
  const cols = !fold ? 1 : Math.max(1, Math.min(count, Math.round(Math.sqrt((aspect * count) / (width * sx))))), per = Math.ceil(count / cols), gap = cols > 1 ? Math.max(1, Math.round(width * 0.08)) : 0, rw = cols * (width + gap) - gap;
  return { width, lead, cols, per, gap, rw, sx, rk: Math.min((2 * aspect) / (rw * sx), 2 / per) };
}
export function place(l: Lens, p: Plan, i: number, out: Float32Array): void {
  out[2] = 0;
  if (l === "map") { out[0] = (p.xy[i * 2] + 0.5 - p.mw / 2) * p.mk; out[1] = (p.mh / 2 - p.xy[i * 2 + 1] - 0.5) * p.mk; }
  else if (l === "rows") {
    const j = i + p.lead, r = Math.floor(j / p.width), c = Math.floor(r / p.per);
    out[0] = (c * (p.width + p.gap) + (j % p.width) + 0.5 - p.rw / 2) * p.rk * p.sx; out[1] = (p.per / 2 - (r % p.per) - 0.5) * p.rk;
  } else if (l === "cube") { const o = i * p.stride; for (let a = 0; a < 3; a++) out[a] = (((p.bytes[o + a] ?? 0) + 0.5) / 128 - 1) * CUBE; }
  else if (l === "trace") { out[0] = ((i + 0.5) / p.n * 2 - 1) * p.aspect; out[1] = ((p.bytes[i * p.stride] + 0.5) / 128 - 1) * TRACE_Y; }
  else { out[0] = ((i + 0.5) / p.n * 2 - 1) * p.aspect; out[1] = (((p.blocks?.[(i * p.stride) >> 6] ?? 0) / 255) * 2 - 1) * TRACE_Y; }
}
/** The particle under a point of a flat lens, or -1. */
export function pick(l: Lens, p: Plan, x: number, y: number): number {
  if (l === "map") {
    const cx = Math.floor(x / p.mk + p.mw / 2), cy = Math.floor(p.mh / 2 - y / p.mk);
    return cx < 0 || cy < 0 || cx >= p.mw || cy >= p.mh ? -1 : p.inv[cy * p.mw + cx];
  }
  if (l === "rows") {
    const u = x / (p.rk * p.sx) + p.rw / 2, c = Math.floor(u / (p.width + p.gap)), col = Math.floor(u - c * (p.width + p.gap)), r = Math.floor(p.per / 2 - y / p.rk);
    if (c < 0 || c >= p.cols || col < 0 || col >= p.width || r < 0 || r >= p.per) return -1;
    const i = (c * p.per + r) * p.width + col - p.lead;
    return i >= 0 && i < p.n ? i : -1;
  }
  if (l === "trace" || l === "entropy") { const i = Math.floor(((x / p.aspect + 1) / 2) * p.n); return i >= 0 && i < p.n && Math.abs(y) <= TRACE_Y ? i : -1; }
  return -1;
}
/** Half-width and half-height of a lens, for framing the camera. */
export function extent(l: Lens, p: Plan): [number, number] {
  if (l === "map") return [(p.mw * p.mk) / 2, (p.mh * p.mk) / 2];
  if (l === "rows") return [(p.rw * p.rk * p.sx) / 2, (p.per * p.rk) / 2];
  return l === "cube" ? [1.22, 1.22] : [p.aspect, TRACE_Y];
}
