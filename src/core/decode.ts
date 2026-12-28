import { Gunzip, Inflate, Unzlib } from "fflate";
import { histogram } from "./stats";

const FREQ: Record<string, number> = { " ": 14, e: 9, t: 7, a: 6.5, o: 6, i: 6, n: 6, s: 5.5, r: 5, h: 4, l: 3.5, d: 3.5, u: 2.5, c: 2.5, m: 2, "\n": 2, "\"": 1.8, ",": 1.6, ":": 1.6, ".": 1.4, "-": 1.4, "=": 1, "_": 1 };
const LIKE = new Float32Array(256).fill(-7);
for (let i = 32; i < 127; i++) LIKE[i] = -0.9;
LIKE[9] = LIKE[13] = -0.8;
for (let i = 48; i < 58; i++) LIKE[i] = 0.5;
for (const [c, f] of Object.entries(FREQ)) LIKE[c.charCodeAt(0)] = Math.log2(f);

/** How much bytes read like English text: the average log-likelihood per byte, higher is more like it. */
export function englishScore(b: Uint8Array, from = 0, to = b.length): number { let s = 0; for (let i = from; i < to; i++) s += LIKE[b[i]]; return to > from ? s / (to - from) : -7; }

export interface KeyGuess { key: number[]; score: number; text: boolean }

/** Recovers a repeating XOR key without knowing its length.
 *  Bytes a key-length apart share a key byte, so they coincide as often as plaintext does. */
export function guessXor(b: Uint8Array, from: number, to: number, maxLen = 32): KeyGuess | null {
  const n = Math.min(to - from, 60_000);
  if (n < 96) return null;
  const at = from, ic = new Float64Array(maxLen + 1);
  for (let l = 1; l <= maxLen; l++) {
    let c = 0;
    for (let i = at; i < at + n - l; i++) if (b[i] === b[i + l]) c++;
    ic[l] = c / (n - l);
  }
  // Average the lags that are multiples of each candidate length, so a long key is not mistaken for noise.
  let best = 0, top = 0;
  const mean = (l: number) => { let s = 0, c = 0; for (let k = l; k <= maxLen; k += l) { s += ic[k]; c++; } return s / c; };
  for (let l = 1; l <= maxLen; l++) if (mean(l) > top) { top = mean(l); best = l; }
  for (let l = 1; l < best; l++) if (best % l === 0 && mean(l) > top * 0.88) { best = l; break; }
  // Uniform data coincides 1 time in 256. Without a clear excess there is no structure left to recover.
  if (top < 0.02 || n / best < 24) return null;
  const zero: number[] = [], text: number[] = [];
  let textScore = 0, zeroShare = 0;
  for (let k = 0; k < best; k++) {
    const h = new Uint32Array(256);
    let c = 0;
    for (let i = at + k; i < at + n; i += best) { h[b[i]]++; c++; }
    let mode = 0, pick = 0, high = -Infinity;
    for (let v = 1; v < 256; v++) if (h[v] > h[mode]) mode = v;
    for (let key = 0; key < 256; key++) { let s = 0; for (let v = 0; v < 256; v++) if (h[v]) s += h[v] * LIKE[v ^ key]; if (s > high) { high = s; pick = key; } }
    zero.push(mode); text.push(pick);
    textScore += high / c; zeroShare += h[mode] / c;
  }
  textScore /= best; zeroShare /= best;
  const useful = (k: number[]) => k.some((x) => x !== 0);
  let print = 0;
  for (let i = 0; i < n; i++) { const v = b[at + i] ^ text[i % best]; if ((v >= 32 && v < 127) || v === 10 || v === 13 || v === 9) print++; }
  if (textScore > 0.35 && print / n > 0.93 && useful(text)) return { key: text, score: Math.min(1, 0.6 + textScore / 6), text: true };
  if (zeroShare > 0.2 && useful(zero)) return { key: zero, score: Math.min(1, zeroShare * 1.4), text: false };
  return null;
}

/** A key as it reads best: quoted text when every byte is printable, hex otherwise. */
export const keyText = (k: number[]) => (k.every((x) => x >= 32 && x < 127) ? `“${String.fromCharCode(...k)}”` : k.map((x) => x.toString(16).padStart(2, "0")).join(" "));

export type Op = "xor" | "add" | "rol" | "not";
/** Must stay in step with treat() in the vertex shader, which previews the same operation. */
export function applyOp(v: number, op: Op, k: number): number {
  switch (op) {
    case "xor": return v ^ k;
    case "add": return (v + k) & 255;
    case "rol": { const r = k & 7; return ((v << r) | (v >> (8 - r))) & 255; }
    case "not": return v ^ 255;
  }
}
export function transform(b: Uint8Array, from: number, to: number, op: Op, key: number[]): Uint8Array {
  const out = b.slice(from, to), k = key.length ? key : [0];
  for (let i = 0; i < out.length; i++) out[i] = applyOp(out[i], op, k[i % k.length]);
  return out;
}

export class TooBig extends Error {}
/** Decompresses in steps, so a stream cut short or followed by other data still gives what it holds, and a bomb stops at the limit. */
export function inflateSync(b: Uint8Array, format: "gzip" | "deflate" | "deflate-raw", limit = 64 * 1024 * 1024): Uint8Array {
  const chunks: Uint8Array[] = [];
  let size = 0;
  const sink = (c: Uint8Array) => { size += c.length; if (size > limit) throw new TooBig(`It decompresses to more than ${limit.toLocaleString("en")} bytes, the limit.`); chunks.push(c); };
  const s = format === "gzip" ? new Gunzip(sink) : format === "deflate" ? new Unzlib(sink) : new Inflate(sink);
  try { for (let o = 0; o < b.length; o += 65536) s.push(b.subarray(o, Math.min(b.length, o + 65536)), o + 65536 >= b.length); }
  catch (e) { if (e instanceof TooBig) throw e; /* Carved streams are often followed by other data, or cut short. Keep whatever came out. */ }
  if (!size) throw new Error("These bytes are not a valid compressed stream.");
  const out = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.length; }
  return out;
}
export const inflate = async (b: Uint8Array, format: "gzip" | "deflate" | "deflate-raw", limit?: number) => inflateSync(b, format, limit);

export function fromBase64(b: Uint8Array): Uint8Array {
  let s = new TextDecoder("latin1").decode(b).replace(/-----[A-Z ]+-----/g, "").replace(/[^A-Za-z0-9+/_-]/g, "").replace(/-/g, "+").replace(/_/g, "/");
  s = s.slice(0, s.length - (s.length % 4 === 1 ? 1 : 0));
  if (s.length < 4) throw new Error("There is no base64 text here.");
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

/** "de ad ?? ef" with wildcards, or plain text in quotes or not. */
export function parsePattern(q: string): (number | null)[] | null {
  const t = q.trim();
  if (!t) return null;
  const hex = t.replace(/^(hex:|0x)/i, "").replace(/[\s,]+/g, "");
  if ((/^(hex:|0x)/i.test(t) || /^([0-9a-f?]{2}\s+)+[0-9a-f?]{2}$/i.test(t)) && /^([0-9a-f]{2}|\?\?)+$/i.test(hex))
    return hex.match(/../g)!.map((x) => (x === "??" ? null : parseInt(x, 16)));
  return [...new TextEncoder().encode(t.replace(/^"(.*)"$/, "$1"))];
}
/** Whether a query is hex bytes, which must match exactly, rather than text, which matches either case. */
export const isHexPattern = (q: string) => { const t = q.trim(), h = t.replace(/^(hex:|0x)/i, "").replace(/[\s,]+/g, ""); return (/^(hex:|0x)/i.test(t) || /^([0-9a-f?]{2}\s+)+[0-9a-f?]{2}$/i.test(t)) && /^([0-9a-f]{2}|\?\?)+$/i.test(h); };
export function findAll(b: Uint8Array, p: (number | null)[], limit = 20_000, anyCase = true): number[] {
  const out: number[] = [], lead = p.findIndex((x) => x !== null);
  if (lead < 0) return out;
  const fold = (v: number) => (v >= 65 && v <= 90 ? v + 32 : v), ascii = anyCase && p.every((x) => x !== null && x >= 32 && x < 127);
  const eq = ascii ? (a: number, c: number | null) => fold(a) === fold(c!) : (a: number, c: number | null) => c === null || a === c;
  outer: for (let i = 0; i + p.length <= b.length && out.length < limit; i++) {
    if (!eq(b[i + lead], p[lead])) continue;
    for (let j = 0; j < p.length; j++) if (!eq(b[i + j], p[j])) continue outer;
    out.push(i);
  }
  return out;
}

export interface Str { at: number; text: string; wide: boolean }
export function strings(b: Uint8Array, from = 0, to = b.length, min = 6, limit = 200_000): Str[] {
  const out: Str[] = [];
  const ok = (v: number) => v >= 32 && v < 127;
  for (let i = from; i < to && out.length < limit;) {
    let j = i;
    while (j < to && ok(b[j])) j++;
    if (j - i >= min) { out.push({ at: i, text: String.fromCharCode(...b.subarray(i, Math.min(j, i + 20_000))), wide: false }); i = j + 1; continue; }
    let w = i;
    while (w + 1 < to && ok(b[w]) && !b[w + 1]) w += 2;
    if ((w - i) / 2 >= min) { let s = ""; for (let k = i; k < w && s.length < 20_000; k += 2) s += String.fromCharCode(b[k]); out.push({ at: i, text: s, wide: true }); i = w; continue; }
    i = j > i ? j : i + 1;
  }
  return out;
}
export const topBytes = (b: Uint8Array, from: number, to: number) => [...histogram(b, from, to)].map((c, v) => ({ v, c })).sort((x, y) => y.c - x.c).slice(0, 8);
