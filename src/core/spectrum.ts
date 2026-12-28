import type { Part } from "./types";

/** A short-time Fourier transform with a Hann window. data holds cols columns of bins magnitudes in decibels. */
export function spectrogram(s: Float32Array, rate: number, size = 512, cols = 600) {
  const bins = size / 2, n = Math.max(1, Math.min(cols, s.length - size + 1)), hop = n > 1 ? (s.length - size) / (n - 1) : 0, data = new Float32Array(n * bins);
  const re = new Float64Array(size), im = new Float64Array(size), win = Float64Array.from({ length: size }, (_, i) => 0.5 - 0.5 * Math.cos((2 * Math.PI * i) / (size - 1)));
  let min = Infinity, max = -Infinity;
  for (let c = 0; c < n; c++) {
    const at = Math.round(c * hop);
    for (let i = 0; i < size; i++) { re[i] = (s[at + i] ?? 0) * win[i]; im[i] = 0; }
    fft(re, im);
    for (let k = 0; k < bins; k++) { const v = 20 * Math.log10(Math.hypot(re[k], im[k]) + 1e-9); data[c * bins + k] = v; if (v < min) min = v; if (v > max) max = v; }
  }
  return { data, cols: n, bins, maxHz: rate / 2, min, max };
}
function fft(re: Float64Array, im: Float64Array) {
  const n = re.length;
  for (let i = 1, j = 0; i < n; i++) { let bit = n >> 1; for (; j & bit; bit >>= 1) j ^= bit; j ^= bit; if (i < j) { [re[i], re[j]] = [re[j], re[i]]; [im[i], im[j]] = [im[j], im[i]]; } }
  for (let len = 2; len <= n; len <<= 1) {
    const a = (-2 * Math.PI) / len, wr = Math.cos(a), wi = Math.sin(a);
    for (let i = 0; i < n; i += len) for (let j = 0, cr = 1, ci = 0; j < len / 2; j++) {
      const p = i + j, q = p + len / 2, tr = re[q] * cr - im[q] * ci, ti = re[q] * ci + im[q] * cr;
      re[q] = re[p] - tr; im[q] = im[p] - ti; re[p] += tr; im[p] += ti;
      [cr, ci] = [cr * wr - ci * wi, cr * wi + ci * wr];
    }
  }
}

/** The first channel of a WAV part's samples, scaled to -1..1. 8-bit samples are unsigned, wider ones signed. */
export function wavSamples(b: Uint8Array, wav: Part, max = 44100 * 120): { samples: Float32Array; rate: number } | null {
  const f = (n: string) => Number(wav.fields?.find((x) => x.name === n)?.value.replace(/\D/g, "")), data = wav.children?.find((c) => c.name === "data");
  const rate = f("Sample rate"), bits = f("Bits"), channels = f("Channels") || 1, step = (bits / 8) * channels;
  if (!data || !rate || ![8, 16, 24, 32].includes(bits)) return null;
  const n = Math.min(max, Math.floor((data.end - data.start - 8) / step)), d = new DataView(b.buffer, b.byteOffset), s = new Float32Array(n);
  for (let i = 0; i < n; i++) {
    const o = data.start + 8 + i * step;
    s[i] = bits === 8 ? (b[o] - 128) / 128 : bits === 16 ? d.getInt16(o, true) / 32768 : bits === 24 ? ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) << 8 >> 8) / 8388608 : d.getInt32(o, true) / 2147483648;
  }
  return { samples: s, rate };
}
