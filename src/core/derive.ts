import { hex } from "./analyse";
import { fromBase64, inflateSync, keyText, transform } from "./decode";
import { decodeAs, rot } from "./ctf";
import { decodeImage, lowBits } from "./image";
import { applyPatches } from "./patch";
import type { Derivation } from "./types";

export type { Derivation };

/** Never writes to b: every operation copies first or reads through a view. limit caps decompressed output. */
export function deriveSync(b: Uint8Array, d: Derivation, limit?: number): Uint8Array {
  switch (d.op) {
    case "cut": return b.slice(d.start, d.end);
    case "inflate": return inflateSync(b.subarray(d.start, d.end), d.format, limit);
    case "base64": return fromBase64(b.subarray(d.start, d.end));
    case "treat": return transform(b, d.start, d.end, d.treat, d.key);
    case "decode": return decodeAs(d.codec, b.subarray(d.start, d.end));
    case "rot": return rot(b.subarray(d.start, d.end), d.n);
    case "lsb": return lowBits(decodeImage(b.subarray(d.start, d.end)), d.channels);
    case "patch": return applyPatches(b, d.patches);
    case "samples": { const sep = d.sep ?? [], n = d.ranges.reduce((t, [s0, e0]) => t + e0 - s0, 0) + sep.length * Math.max(0, d.ranges.length - 1), out = new Uint8Array(n); let at = 0; d.ranges.forEach(([s0, e0], i) => { if (i && sep.length) { out.set(sep, at); at += sep.length; } out.set(b.subarray(s0, e0), at); at += e0 - s0; }); return out; }
    case "frame": throw new Error("A video frame is decoded by the browser's video player, so it cannot be rebuilt here. Open the video and save the frame again.");
  }
}
export const derive = async (b: Uint8Array, d: Derivation) => deriveSync(b, d);

/** Reads after "made by", so it starts in lower case. */
export function explain(d: Derivation): string {
  const span = `bytes ${hex(d.start)} to ${hex(d.end)}`;
  switch (d.op) {
    case "cut": return `copying out ${span}`;
    case "inflate": return `${d.format === "gzip" ? "gzip" : d.format === "deflate" ? "zlib" : "deflate"} decompression of ${span}`;
    case "base64": return `base64 decoding of ${span}`;
    case "treat": switch (d.treat) {
      case "xor": return `XOR with key ${keyText(d.key)} over ${span}`;
      case "add": return `adding key ${keyText(d.key)} to ${span}`;
      case "rol": return `rotating ${span} left by ${(d.key[0] ?? 0) & 7} bits`;
      case "not": return `inverting ${span}`;
    }
    case "decode": return d.codec === "reverse" ? `reversing ${span}` : d.codec === "rot47" ? `ROT47 of ${span}` : `${d.codec} decoding of ${span}`;
    case "rot": return `ROT${d.n} of ${span}`;
    case "samples": return `joining the ${d.ranges.length.toLocaleString("en")} samples of a media track`;
    case "frame": return `saving the video frame at ${d.time.toFixed(2)} s as a picture`;
    case "patch": return `${d.patches.length} edit${d.patches.length === 1 ? "" : "s"}, the original left as it was`;
    case "lsb": return `reading the lowest bit of each ${d.channels.length > 1 ? d.channels.toUpperCase() : d.channels.toUpperCase() + " channel"} value of the picture in ${span}`;
  }
}
/** The short word shown beside a layer in the layer list. */
export const verb = (d: Derivation) => (d.op === "cut" ? "Cut out" : d.op === "inflate" ? "Decompressed" : d.op === "base64" || d.op === "decode" || d.op === "rot" ? "Decoded" : d.op === "lsb" ? "Low bits" : d.op === "patch" ? "Edited" : d.op === "samples" ? "Track" : d.op === "frame" ? "Frame" : d.treat === "xor" ? "Unlocked" : "Treated");
