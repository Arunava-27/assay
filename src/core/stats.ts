import { BLOCK, KINDS, type Kind, type Region } from "./types";

export function histogram(b: Uint8Array, from = 0, to = b.length, mask?: Uint8Array): Uint32Array {
  const h = new Uint32Array(256);
  if (mask) { for (let i = from; i < to; i++) if (mask[i]) h[b[i]]++; }
  else for (let i = from; i < to; i++) h[b[i]]++;
  return h;
}

const NLOGN = Float64Array.from({ length: 2049 }, (_, i) => (i ? i * Math.log2(i) : 0));
/** Shannon entropy in bits per byte. */
export function entropyOf(h: ArrayLike<number>, n?: number): number {
  let total = n ?? 0;
  if (n === undefined) for (let i = 0; i < h.length; i++) total += h[i];
  if (!total) return 0;
  let e = 0;
  if (total < NLOGN.length) { for (let i = 0; i < h.length; i++) e += NLOGN[h[i]]; return Math.max(0, Math.log2(total) - e / total); }
  for (let i = 0; i < h.length; i++) if (h[i]) { const p = h[i] / total; e -= p * Math.log2(p); }
  return e;
}

/** Sliding-window entropy, one value per block, quantised to a byte. */
export function entropyBlocks(b: Uint8Array, window = 1024): Uint8Array {
  const n = Math.ceil(b.length / BLOCK), out = new Uint8Array(n), h = new Uint32Array(256);
  let lo = 0, hi = 0;
  for (let k = 0; k < n; k++) {
    const mid = k * BLOCK + BLOCK / 2, a = Math.max(0, Math.min(mid - window / 2, b.length - window)), z = Math.min(b.length, Math.max(window, mid + window / 2));
    while (hi < z) h[b[hi++]]++;
    while (lo < a) h[b[lo++]]--;
    out[k] = Math.round((entropyOf(h, hi - lo) / 8) * 255);
  }
  return out;
}

const B64 = new Uint8Array(256), PRINT = new Uint8Array(256);
for (const c of "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\r\n") B64[c.charCodeAt(0)] = 1;
for (let i = 32; i < 127; i++) PRINT[i] = 1;
PRINT[9] = PRINT[10] = PRINT[13] = 1;
const MODRM = new Set([0x8b, 0x89, 0x8d, 0x83, 0x85, 0x39, 0x3b, 0xc7, 0xff, 0x81, 0x01, 0x29, 0x63, 0x0f, 0xc1, 0x31, 0x21]);
const A64 = new Set([0xf9, 0xa9, 0xb9, 0x91, 0x94, 0x97, 0x52, 0x54, 0xd1, 0xd5, 0xaa, 0x2a, 0xeb, 0x71, 0xb4, 0xb5, 0x14, 0xf1, 0x90, 0xb0, 0xd0, 0xf0, 0xd6]);

/** What a window of bytes most resembles. Thresholds were set on known files and are checked in tests. */
export function classify(b: Uint8Array, from: number, to: number): Kind {
  const n = to - from;
  if (n < 8) return "data";
  const h = histogram(b, from, to);
  let top = 0, print = 0, b64 = 0, letters = 0;
  for (let i = 0; i < 256; i++) {
    if (h[i] > top) top = h[i];
    if (PRINT[i]) print += h[i];
    if (B64[i]) b64 += h[i];
  }
  for (let i = 97; i < 123; i++) letters += h[i];
  if (top / n > 0.96) return "padding";
  const e = entropyOf(h, n);
  if (b64 / n > 0.985 && h[32] === 0 && e > 5.4 && letters / n < 0.62) return "encoded";
  if (print / n > 0.93) return "text";
  let wide = 0;
  for (let i = from + 1; i < to; i += 2) if (!b[i] && PRINT[b[i - 1]]) wide++;
  if (wide / (n / 2) > 0.9) return "text";
  // Compressed and encrypted data look uniform. The most a window of n bytes can show falls short of 8 bits.
  if (e > 8 - 255 / (2 * n * Math.LN2) - 0.13) return "dense";
  let smooth = 0;
  for (let s = 1; s <= 4; s++) {
    let d = 0;
    for (let i = from + s; i < to; i++) d += Math.abs(b[i] - b[i - s]);
    smooth = Math.max(smooth, 1 - d / (n - s) / 85);
  }
  if (smooth > 0.78 && e > 3.2 && top / n < 0.25) return "signal";
  let x86 = 0, arm = 0;
  for (let i = from; i < to - 1; i++) if (b[i] >= 0x44 && b[i] <= 0x4f && MODRM.has(b[i + 1])) x86++;
  for (let i = (from + 3) & ~3 | 3; i < to; i += 4) if (A64.has(b[i])) arm++;
  if (e > 4.4 && (x86 / n > 0.028 || arm / (n / 4) > 0.62)) return "code";
  return "data";
}

const usual = (b: Uint8Array, r: { start: number; end: number }) => { const h = histogram(b, r.start, r.end); return h.indexOf(Math.max(...h)); };
/** Splits a file into runs of like material: classify overlapping windows, vote, then absorb slivers. */
export function segment(b: Uint8Array, blocks: Uint8Array): { regions: Region[]; kinds: Uint8Array } {
  const STEP = 256, n = Math.ceil(b.length / STEP), raw = new Uint8Array(n);
  for (let k = 0; k < n; k++) {
    const fine = classify(b, k * STEP, Math.min(b.length, (k + 1) * STEP));
    // Padding and text are certain from little evidence; everything else needs a wider look.
    const c = fine === "padding" || fine === "text" ? fine
      : classify(b, Math.max(0, (k - 1) * STEP - 128), Math.min(b.length, (k + 2) * STEP + 128));
    raw[k] = KINDS.indexOf(c);
  }
  const vote = raw.slice(), R = 3, count = new Uint8Array(KINDS.length);
  for (let k = 0; k < n; k++) {
    if (raw[k] <= 1) continue;
    count.fill(0);
    for (let j = Math.max(0, k - R); j <= Math.min(n - 1, k + R); j++) count[raw[j]]++;
    let best = raw[k];
    for (let c = 0; c < count.length; c++) if (count[c] > count[best]) best = c;
    vote[k] = best;
  }
  type Run = { s: number; e: number; k: number };
  const join = (rs: Run[]) => rs.reduce<Run[]>((o, r) => { const l = o.at(-1); if (l && l.k === r.k) l.e = r.e; else o.push({ ...r }); return o; }, []);
  let runs: Run[] = join(Array.from(vote, (k, i) => ({ s: i, e: i + 1, k })));
  for (const least of [2, 4, 8]) {
    const min = b.length < 65536 ? Math.min(least, 2) : least;
    runs = join(runs.map((r, i) => {
      if (r.e - r.s >= min || runs.length === 1) return r;
      const p = runs[i - 1], q = runs[i + 1], big = !p ? q : !q ? p : p.e - p.s >= q.e - q.s ? p : q;
      return { ...r, k: big.k };
    }));
  }
  // Compressed data is slightly lumpy. Judge a whole run by its own size, not by the small window that voted on it.
  const spread = (r: Run) => { const n = (r.e - r.s) * STEP; return entropyOf(histogram(b, r.s * STEP, Math.min(b.length, r.e * STEP))) - (8 - 255 / (2 * n * Math.LN2)); };
  runs = join(runs.map((r) => (KINDS[r.k] === "data" && r.e - r.s >= 4 && spread(r) > -0.3 ? { ...r, k: KINDS.indexOf("dense") } : r)));
  const regions = runs.map((r) => {
    const start = r.s * STEP, end = Math.min(b.length, r.e * STEP);
    return { start, end, kind: KINDS[r.k], entropy: entropyOf(histogram(b, start, end)) };
  });
  // Move each boundary beside padding to the exact byte where the padding stops.
  for (let i = 1; i < regions.length; i++) {
    const [p, q] = [regions[i - 1], regions[i]];
    // An exact boundary is where a solid run of the fill byte begins or ends.
    if (q.kind === "padding") {
      const v = usual(b, q);
      for (let s = Math.max(p.start + 1, q.start - 512), run = 0; s < q.end; s++) { run = b[s] === v ? run + 1 : 0; if (run === 16) { p.end = q.start = s - 15; break; } }
    } else if (p.kind === "padding") {
      const v = usual(b, p);
      for (let s = Math.min(q.end - 1, p.end + 512), run = 0; s > p.start; s--) { run = b[s] === v ? run + 1 : 0; if (run === 16) { p.end = q.start = s + 16; break; } }
    }
  }
  const kinds = new Uint8Array(blocks.length);
  for (const r of regions) kinds.fill(KINDS.indexOf(r.kind), Math.floor(r.start / BLOCK), Math.ceil(r.end / BLOCK));
  return { regions, kinds };
}

const MIN_PEAK = 0.11;
/** Row width at which the bytes repeat or line up, if any. Finds record sizes and image strides. */
export function findPeriod(b: Uint8Array, from: number, to: number, max = 4096): { width: number; strength: number } | null {
  const n = Math.min(to - from, 48_000);
  const L = Math.min(max, n >> 2);
  if (L < 12) return null;
  const at = from + ((to - from - n) >> 1), m = n - L, step = m > 12_000 ? 3 : 1, score = new Float32Array(L + 1);
  for (let l = 1; l <= L; l++) {
    let same = 0, diff = 0, c = 0;
    for (let i = at; i < at + m; i += step) { const d = b[i] - b[i + l]; if (!d) same++; diff += d < 0 ? -d : d; c++; }
    score[l] = same / c + 1.6 * (1 - diff / c / 85);
  }
  // Neighbouring lags also score well in smooth images, and pixel spacing adds a ripple. Take the upper envelope to
  // flatten the ripple, then rank peaks by prominence: how far you must descend before finding anything higher.
  const env = score.map((_, l) => (l ? Math.max(...score.subarray(Math.max(1, l - 2), l + 3)) : 0));
  let best = 0, gain = 0;
  const peak = new Float32Array(L + 1);
  for (let l = 2; l < L; l++) {
    if (l < 8 || score[l] < env[l]) continue;
    let dip = Infinity;
    for (let j = l - 1; j > 0 && score[j] <= score[l]; j--) dip = Math.min(dip, env[j]);
    peak[l] = dip === Infinity ? 0 : score[l] - dip;
    if (peak[l] > gain) { gain = peak[l]; best = l; }
  }
  if (gain < MIN_PEAK) return null;
  // Multiples of the true width score almost as well as it does; take the smallest that nearly ties.
  for (let l = 8; l <= best / 2 + 1; l++) if (peak[l] > gain * 0.7 && Math.abs(best / l - Math.round(best / l)) < 0.004) { best = l; break; }
  return { width: best, strength: Math.min(1, gain) };
}
