import { englishScore, fromBase64 } from "./decode";
import { deriveSync } from "./derive";
import type { Codec, Derivation } from "./types";
import { hex } from "./units";

const latin = (b: Uint8Array) => new TextDecoder("latin1").decode(b);
const printable = (v: number) => (v >= 32 && v < 127) || v === 9 || v === 10 || v === 13;
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** Decodes text in one encoding. Input that is not in it is refused with a reason, never decoded halfway. */
export function decodeAs(codec: Codec, b: Uint8Array): Uint8Array {
  switch (codec) {
    case "base64": return fromBase64(b);
    case "base32": {
      const s = latin(b).replace(/[\s=]/g, "").toUpperCase(), out: number[] = [];
      if (!/^[A-Z2-7]+$/.test(s)) throw new Error("This is not base32: only A to Z and 2 to 7 are allowed.");
      let v = 0, bits = 0;
      for (const c of s) { v = (v << 5) | B32.indexOf(c); bits += 5; if (bits >= 8) { bits -= 8; out.push((v >> bits) & 255); v &= (1 << bits) - 1; } }
      return Uint8Array.from(out);
    }
    case "base85": {
      let s = latin(b).replace(/\s/g, "");
      if (s.startsWith("<~")) s = s.slice(2);
      if (s.endsWith("~>")) s = s.slice(0, -2);
      const out: number[] = [], word = (g: number[]) => { let v = 0; for (const x of g) v = v * 85 + x; if (v > 0xffffffff) throw new Error("This is not base85: a group is out of range."); return [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]; };
      let g: number[] = [];
      for (const c of s) {
        if (c === "z" && !g.length) { out.push(0, 0, 0, 0); continue; }
        const d = c.charCodeAt(0) - 33;
        if (d < 0 || d > 84) throw new Error("This is not base85: its characters run from ! to u.");
        g.push(d);
        if (g.length === 5) { out.push(...word(g)); g = []; }
      }
      if (g.length === 1) throw new Error("This is not base85: it ends with a lone character.");
      if (g.length) { const n = g.length; while (g.length < 5) g.push(84); out.push(...word(g).slice(0, n - 1)); }
      return Uint8Array.from(out);
    }
    case "hex": {
      const s = latin(b).replace(/0x|\\x|[\s,:;-]/gi, "");
      if (!s || s.length % 2 || !/^[0-9a-f]+$/i.test(s)) throw new Error("This is not hex: it needs pairs of 0 to 9 and A to F.");
      return Uint8Array.from(s.match(/../g)!, (x) => parseInt(x, 16));
    }
    case "binary": {
      const s = latin(b).replace(/\s/g, "");
      if (!/^[01]+$/.test(s)) throw new Error("This is not binary: only 0 and 1 are allowed.");
      if (s.length % 8) throw new Error("This is not binary text: the number of digits is not a multiple of 8.");
      return Uint8Array.from(s.match(/.{8}/g)!, (x) => parseInt(x, 2));
    }
    case "url": {
      const s = latin(b), out: number[] = [];
      if (!/%[0-9a-f]{2}/i.test(s)) throw new Error("There is no URL encoding here.");
      for (let i = 0; i < s.length; i++) if (s[i] === "%" && /^[0-9a-f]{2}$/i.test(s.slice(i + 1, i + 3))) { out.push(parseInt(s.slice(i + 1, i + 3), 16)); i += 2; } else out.push(s.charCodeAt(i));
      return Uint8Array.from(out);
    }
    case "rot47": return b.map((c) => (c >= 33 && c <= 126 ? 33 + ((c - 33 + 47) % 94) : c));
    case "reverse": return b.slice().reverse();
  }
}
/** Shifts letters only, as Caesar and ROT13 do. */
export const rot = (b: Uint8Array, n: number) => { const k = ((n % 26) + 26) % 26; return b.map((c) => (c >= 65 && c <= 90 ? 65 + ((c - 65 + k) % 26) : c >= 97 && c <= 122 ? 97 + ((c - 97 + k) % 26) : c)); };

/** Every Caesar shift, most English first. */
export const caesar = (b: Uint8Array) => Array.from({ length: 25 }, (_, i) => { const out = rot(b.subarray(0, 4096), i + 1); return { n: i + 1, score: englishScore(out), preview: out.subarray(0, 120) }; }).sort((x, y) => y.score - x.score);

/** Every single-byte XOR key, most English first. */
export function bruteXor(b: Uint8Array, top = 5) {
  const s = b.subarray(0, 4096);
  return Array.from({ length: 256 }, (_, key) => { const out = s.map((v) => v ^ key); return { key, score: englishScore(out), preview: out.subarray(0, 120) }; }).sort((x, y) => y.score - x.score).slice(0, top);
}

/** Known-plaintext XOR. Slides the crib along the bytes; where it fits a repeating key of some length, the key bytes it covers
 *  are known. The candidate whose known bytes decrypt the rest into the most English-like text wins; among near ties, the
 *  shortest key, since a key's multiples fit just as well. Key bytes the crib does not reach are null. */
export function cribXor(b: Uint8Array, crib: Uint8Array, maxLen = 32): { key: (number | null)[]; offset: number; complete: boolean; readable: number } | null {
  const n = Math.min(b.length, 16384), c = crib.length;
  if (c < 2 || n < c) return null;
  let best: { key: (number | null)[]; offset: number; score: number; readable: number } | null = null;
  const sample = new Uint8Array(2048);
  for (let L = 1; L <= maxLen; L++) for (let p = 0; p + c <= n; p++) {
    const key: (number | null)[] = new Array(L).fill(null);
    let ok = true;
    for (let i = 0; i < c && ok; i++) { const k = b[p + i] ^ crib[i], s = (p + i) % L; if (key[s] === null) key[s] = k; else if (key[s] !== k) ok = false; }
    if (!ok) continue;
    // A quick look at 64 covered positions first, since most placements fail it.
    let k = 0, g = 0;
    for (let i = 0, step = Math.max(1, Math.floor(n / 64)); i < n && k < 64; i += step) if (key[i % L] !== null) { k++; if (printable(b[i] ^ key[i % L]!)) g++; }
    if (!k || g / k < 0.9) continue;
    // Then up to 2,048 covered positions, decrypted into one buffer and scored together.
    let known = 0, good = 0;
    for (let i = 0; i < n && known < sample.length; i++) { const x = key[i % L]; if (x === null) continue; const v = b[i] ^ x; sample[known++] = v; if (printable(v)) good++; }
    const score = englishScore(sample, 0, known);
    if (good / known >= 0.95 && (!best || score > best.score + 0.3)) best = { key, offset: p, score, readable: good / known };
  }
  return best && { key: best.key, offset: best.offset, complete: best.key.every((x) => x !== null), readable: best.readable };
}

const FLAG = /(?:[A-Za-z0-9_]*(?:[Ff][Ll][Aa][Gg]|[Cc][Tt][Ff])[A-Za-z0-9_]*|HTB|THM|DUCTF|CSAW|SECCON)\{[\x21-\x7a\x7c\x7e]{2,160}\}/g;
/** Strings shaped like CTF flags: a name with "flag" or "ctf" in it, or a well-known event's, then text in braces. */
export function findFlags(b: Uint8Array, limit = 20): { text: string; at: number }[] {
  const seen = new Set<string>(), out: { text: string; at: number }[] = [];
  for (const m of latin(b).matchAll(FLAG)) { if (!seen.has(m[0])) { seen.add(m[0]); out.push({ text: m[0], at: m.index! }); } if (out.length >= limit) break; }
  return out;
}

const CODECS: [Codec, RegExp][] = [["base64", /^[A-Za-z0-9+/=_\s-]{8,}$/], ["base32", /^[A-Za-z2-7=\s]{8,}$/], ["hex", /^(?:0x|\\x|[0-9a-fA-F\s,:])+$/], ["binary", /^[01\s]{8,}$/], ["base85", /^(<~)?[!-uz\s]{5,}(~>)?$/], ["url", /%[0-9a-fA-F]{2}/]];
/** The next steps worth trying on some bytes. */
function moves(b: Uint8Array): [string, Derivation][] {
  const all = { start: 0, end: b.length }, out: [string, Derivation][] = [];
  if (b[0] === 0x1f && b[1] === 0x8b) out.push(["gzip", { op: "inflate", format: "gzip", ...all }]);
  if (b[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(b[1])) out.push(["zlib", { op: "inflate", format: "deflate", ...all }]);
  let p = 0, letters = 0;
  for (const v of b) { if (printable(v)) p++; if ((v | 32) >= 97 && (v | 32) <= 122) letters++; }
  if (p / b.length > 0.97) {
    const s = latin(b.subarray(0, 4096)).trim();
    for (const [c, r] of CODECS) if (r.test(s)) out.push([c, { op: "decode", codec: c, ...all }]);
    if (letters / b.length > 0.3) out.push(["ROT13", { op: "rot", n: 13, ...all }]);
    out.push(["ROT47", { op: "decode", codec: "rot47", ...all }], ["reverse", { op: "decode", codec: "reverse", ...all }]);
  } else if (!out.length) { const k = bruteXor(b, 1)[0]; if (k.key && k.score > -2.5) out.push([`XOR ${hex(k.key, 2)}`, { op: "treat", treat: "xor", key: [k.key], ...all }]); }
  return out;
}
const MAGIC = [[0x1f, 0x8b], [0x78, 0x9c], [0x78, 0xda], [0x78, 0x01], [0x50, 0x4b, 3, 4], [0x89, 0x50, 0x4e, 0x47]];
const promise = (b: Uint8Array) => (MAGIC.some((m) => m.every((x, i) => b[i] === x)) ? 3 : 0) + (b.length ? b.subarray(0, 2048).reduce((n, v) => n + (printable(v) ? 1 : 0), 0) / Math.min(b.length, 2048) : 0) + englishScore(b, 0, Math.min(b.length, 2048)) / 8;

export interface Solved { flag: string; steps: { name: string; from: Derivation }[] }
/** Tries chains of decodings and decompressions, keeping the most promising few at each depth, until a flag appears or time runs out. */
export function solve(b: Uint8Array, { depth = 6, millis = 2000, beam = 8 } = {}): Solved | null {
  const t0 = performance.now(), seen = new Set<string>(), key = (x: Uint8Array) => `${x.length}:${Array.from(x.subarray(0, 48)).join(",")}`;
  let frontier = [{ bytes: b, steps: [] as Solved["steps"], score: 0 }];
  seen.add(key(b));
  for (let d = 0; d < depth && frontier.length; d++) {
    const next: typeof frontier = [];
    for (const n of frontier) for (const [name, from] of moves(n.bytes)) {
      if (performance.now() - t0 > millis) return null;
      let out: Uint8Array;
      try { out = deriveSync(n.bytes, from, 64 * 1024 * 1024); } catch { continue; }
      if (out.length < 2 || seen.has(key(out))) continue;
      seen.add(key(out));
      const steps = [...n.steps, { name, from }], flag = findFlags(out, 1)[0];
      if (flag) return { flag: flag.text, steps };
      next.push({ bytes: out, steps, score: promise(out) });
    }
    frontier = next.sort((x, y) => y.score - x.score).slice(0, beam);
  }
  return null;
}
