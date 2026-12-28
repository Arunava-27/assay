import { hex } from "./analyse";
import { fromBase64, inflateSync, keyText, transform } from "./decode";
import type { Derivation } from "./types";

export type { Derivation };

/** Never writes to b: every operation copies first or reads through a view. limit caps decompressed output. */
export function deriveSync(b: Uint8Array, d: Derivation, limit?: number): Uint8Array {
  switch (d.op) {
    case "cut": return b.slice(d.start, d.end);
    case "inflate": return inflateSync(b.subarray(d.start, d.end), d.format, limit);
    case "base64": return fromBase64(b.subarray(d.start, d.end));
    case "treat": return transform(b, d.start, d.end, d.treat, d.key);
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
  }
}
/** The short word shown beside a layer in the layer list. */
export const verb = (d: Derivation) => (d.op === "cut" ? "Cut out" : d.op === "inflate" ? "Decompressed" : d.op === "base64" ? "Decoded" : d.treat === "xor" ? "Unlocked" : "Treated");
