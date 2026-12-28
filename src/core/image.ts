import { inflateSync } from "./decode";
import type { Channels } from "./types";

export interface Picture { width: number; height: number; channels: number; pixels: Uint8Array /* rows top to bottom, channels in RGB(A) order */ }

/** Decodes 8-bit PNGs (any colour type, not interlaced) and uncompressed 24- or 32-bit BMPs to raw pixels. */
export function decodeImage(b: Uint8Array): Picture {
  const d = new DataView(b.buffer, b.byteOffset, b.byteLength);
  if (b[0] === 0x89 && b[1] === 0x50) {
    let p = 8, w = 0, h = 0, depth = 0, type = 0, lace = 0;
    const idat: Uint8Array[] = [];
    while (p + 8 <= b.length) {
      const n = d.getUint32(p), t = String.fromCharCode(...b.subarray(p + 4, p + 8));
      if (t === "IHDR") { w = d.getUint32(p + 8); h = d.getUint32(p + 12); depth = b[p + 16]; type = b[p + 17]; lace = b[p + 20]; }
      if (t === "IDAT") idat.push(b.subarray(p + 8, p + 8 + n));
      if (t === "IEND") break;
      p += 12 + n;
    }
    const channels = ({ 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 } as Record<number, number>)[type];
    if (depth !== 8 || !channels) throw new Error("Only 8-bit PNGs are decoded.");
    if (lace) throw new Error("Interlaced PNGs are not decoded.");
    const all = new Uint8Array(idat.reduce((n, x) => n + x.length, 0));
    idat.reduce((at, x) => (all.set(x, at), at + x.length), 0);
    const raw = inflateSync(all, "deflate"), stride = w * channels, px = new Uint8Array(stride * h);
    for (let y = 0; y < h; y++) {
      const f = raw[y * (stride + 1)], src = y * (stride + 1) + 1, row = y * stride;
      for (let x = 0; x < stride; x++) {
        const a = x >= channels ? px[row + x - channels] : 0, up = y ? px[row - stride + x] : 0, c = x >= channels && y ? px[row - stride + x - channels] : 0, v = raw[src + x];
        const pa = Math.abs(up - c), pb = Math.abs(a - c), pc = Math.abs(a + up - 2 * c);
        px[row + x] = (f === 0 ? v : f === 1 ? v + a : f === 2 ? v + up : f === 3 ? v + ((a + up) >> 1) : v + (pa <= pb && pa <= pc ? a : pb <= pc ? up : c)) & 255;
      }
    }
    return { width: w, height: h, channels, pixels: px };
  }
  if (b[0] === 0x42 && b[1] === 0x4d) {
    const at = d.getUint32(10, true), w = d.getInt32(18, true), hh = d.getInt32(22, true), bits = d.getUint16(28, true), h = Math.abs(hh);
    if ((bits !== 24 && bits !== 32) || d.getUint32(30, true) % 3) throw new Error("Only uncompressed 24- and 32-bit BMPs are decoded.");
    const ch = bits / 8, stride = ((w * bits + 31) >> 5) << 2, px = new Uint8Array(w * h * ch);
    for (let y = 0; y < h; y++) {
      const src = at + (hh > 0 ? h - 1 - y : y) * stride;
      for (let x = 0; x < w; x++) { const s = src + x * ch, o = (y * w + x) * ch; px[o] = b[s + 2]; px[o + 1] = b[s + 1]; px[o + 2] = b[s]; if (ch === 4) px[o + 3] = b[s + 3]; }
    }
    return { width: w, height: h, channels: ch, pixels: px };
  }
  throw new Error("Only PNG and BMP pictures are decoded.");
}

const USE: Record<Channels, number[]> = { rgb: [0, 1, 2], bgr: [2, 1, 0], r: [0], g: [1], b: [2], rgba: [0, 1, 2, 3] };
/** The lowest bit of each chosen colour value, pixel by pixel along the rows, packed most significant bit first. */
export function lowBits(img: Picture, channels: Channels, plane = 0): Uint8Array {
  const use = img.channels < 3 ? [0] : USE[channels].filter((c) => c < img.channels), n = img.width * img.height, out = new Uint8Array(Math.floor((n * use.length) / 8));
  let bit = 0;
  for (let i = 0; i < n && bit >> 3 < out.length; i++) for (const c of use) { if ((img.pixels[i * img.channels + c] >> plane) & 1) out[bit >> 3] |= 0x80 >> (bit & 7); bit++; }
  return out;
}
