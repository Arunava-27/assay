/** File identity. SHA-256 is computed here rather than with crypto.subtle, which is missing outside secure contexts. */
const K = Uint32Array.from([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Feeds b to a 64-byte block function, then the padding and bit length that MD5, SHA-1 and SHA-256 share. */
function feed(b: Uint8Array, block: (s: Uint8Array, o: number) => void, le: boolean) {
  const n = b.length, full = n >> 6, rest = n - full * 64;
  for (let k = 0; k < full; k++) block(b, k * 64);
  const tail = new Uint8Array(rest < 56 ? 64 : 128), v = new DataView(tail.buffer), hi = Math.floor(n / 0x20000000), lo = (n << 3) >>> 0;
  tail.set(b.subarray(full * 64)); tail[rest] = 0x80;
  if (le) { v.setUint32(tail.length - 8, lo, true); v.setUint32(tail.length - 4, hi, true); } else { v.setUint32(tail.length - 8, hi); v.setUint32(tail.length - 4, lo); }
  for (let o = 0; o < tail.length; o += 64) block(tail, o);
}
const rol = (x: number, n: number) => (x << n) | (x >>> (32 - n)), ror = (x: number, n: number) => (x >>> n) | (x << (32 - n));
const big = (H: Uint32Array) => Array.from(H, (x) => x.toString(16).padStart(8, "0")).join("");

export function sha256(b: Uint8Array): string {
  const H = Uint32Array.from([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]), W = new Uint32Array(64);
  feed(b, (s, o) => {
    for (let i = 0; i < 16; i++, o += 4) W[i] = (s[o] << 24) | (s[o + 1] << 16) | (s[o + 2] << 8) | s[o + 3];
    for (let i = 16; i < 64; i++) {
      const x = W[i - 15], y = W[i - 2];
      W[i] = W[i - 16] + (ror(x, 7) ^ ror(x, 18) ^ (x >>> 3)) + W[i - 7] + (ror(y, 17) ^ ror(y, 19) ^ (y >>> 10));
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
      const t2 = ((ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
  }, false);
  return big(H);
}

export function sha1(b: Uint8Array): string {
  const H = Uint32Array.from([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]), W = new Uint32Array(80);
  feed(b, (s, o) => {
    for (let i = 0; i < 16; i++, o += 4) W[i] = (s[o] << 24) | (s[o + 1] << 16) | (s[o + 2] << 8) | s[o + 3];
    for (let i = 16; i < 80; i++) W[i] = rol(W[i - 3] ^ W[i - 8] ^ W[i - 14] ^ W[i - 16], 1);
    let [a, b, c, d, e] = H;
    for (let i = 0; i < 80; i++) {
      const f = i < 20 ? ((b & c) | (~b & d)) + 0x5a827999 : i < 40 ? (b ^ c ^ d) + 0x6ed9eba1 : i < 60 ? ((b & c) | (b & d) | (c & d)) + 0x8f1bbcdc : (b ^ c ^ d) + 0xca62c1d6;
      const t = (rol(a, 5) + f + e + W[i]) | 0;
      e = d; d = c; c = rol(b, 30); b = a; a = t;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e;
  }, false);
  return big(H);
}

const S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21], T = Uint32Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32));
export function md5(b: Uint8Array): string {
  const H = Uint32Array.from([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]), M = new Uint32Array(16);
  feed(b, (s, o) => {
    for (let i = 0; i < 16; i++, o += 4) M[i] = s[o] | (s[o + 1] << 8) | (s[o + 2] << 16) | (s[o + 3] << 24);
    let [a, b, c, d] = H;
    for (let i = 0; i < 64; i++) {
      const r = i >> 4, f = r === 0 ? (b & c) | (~b & d) : r === 1 ? (d & b) | (~d & c) : r === 2 ? b ^ c ^ d : c ^ (b | ~d);
      const g = r === 0 ? i : r === 1 ? (5 * i + 1) & 15 : r === 2 ? (3 * i + 5) & 15 : (7 * i) & 15, t = d;
      d = c; c = b; b = (b + rol((a + f + T[i] + M[g]) | 0, S[r * 4 + (i & 3)])) | 0; a = t;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d;
  }, true);
  return Array.from(new Uint8Array(H.buffer), (x) => x.toString(16).padStart(2, "0")).join("");
}

export interface Hashes { md5: string; sha1: string; sha256: string; crc32: string }
export const hashes = (b: Uint8Array): Hashes => ({ md5: md5(b), sha1: sha1(b), sha256: sha256(b), crc32: crc32(b).toString(16).padStart(8, "0") });

const CRC = Uint32Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
/** CRC-32 as used by PNG, gzip and ZIP. */
export function crc32(b: Uint8Array, from = 0, to = b.length): number {
  let c = 0xffffffff;
  for (let i = from; i < to; i++) c = CRC[(c ^ b[i]) & 255] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Adler-32, as zlib and Android's DEX files use. */
export function adler32(b: Uint8Array, from = 0, to = b.length): number {
  let a = 1, s = 0;
  for (let i = from; i < to;) { const stop = Math.min(to, i + 3800); for (; i < stop; i++) { a += b[i]; s += a; } a %= 65521; s %= 65521; }
  return ((s << 16) | a) >>> 0;
}
