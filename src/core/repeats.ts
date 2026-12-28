import { entropyOf } from "./stats";

/** blocks: aligned blocks looked at. copies: blocks that repeat an earlier one. groups: the offsets of each repeated block, most copies first.
 *  entropy: of the distinct blocks only, so a file made of copies of random-looking blocks still reads as random. */
export interface Repeats { blocks: number; copies: number; groups: number[][]; entropy: number; distinct: number }

/** Finds aligned blocks of `size` bytes that occur more than once. Blocks of one repeated byte are padding, and are skipped. */
export function repeatedBlocks(b: Uint8Array, from: number, to: number, size = 16, limit = 1 << 20): Repeats {
  const seen = new Map<number, number[][]>(), hist = new Uint32Array(256);
  let blocks = 0, distinct = 0;
  const same = (x: number, y: number) => { for (let i = 0; i < size; i++) if (b[x + i] !== b[y + i]) return false; return true; };
  for (let o = from; o + size <= to && blocks < limit; o += size) {
    blocks++;
    let flat = true;
    for (let i = 1; i < size; i++) if (b[o + i] !== b[o]) { flat = false; break; }
    if (flat) continue;
    // Two independent 32-bit FNV hashes make a 53-bit key; equal keys are still compared byte by byte.
    let h1 = 0x811c9dc5, h2 = 0x01000193;
    for (let i = 0; i < size; i++) { h1 = Math.imul(h1 ^ b[o + i], 0x01000193); h2 = Math.imul(h2 ^ b[o + i], 0x5bd1e995) ^ (h2 >>> 15); }
    const key = (h1 >>> 0) * 0x200000 + (h2 & 0x1fffff), bucket = seen.get(key), group = bucket?.find((g) => same(g[0], o));
    if (group) { group.push(o); continue; }
    if (bucket) bucket.push([o]); else seen.set(key, [[o]]);
    distinct++;
    for (let i = 0; i < size; i++) hist[b[o + i]]++;
  }
  const groups = [...seen.values()].flat().filter((g) => g.length > 1).sort((x, y) => y.length - x.length || x[0] - y[0]);
  return { blocks, copies: groups.reduce((n, g) => n + g.length - 1, 0), groups, entropy: entropyOf(hist), distinct };
}
