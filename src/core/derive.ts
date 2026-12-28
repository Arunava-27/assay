import { hex } from "./analyse";
import { fromBase64, inflate, keyText, transform, type Op } from "./decode";

/** How a layer was made from its parent. A layer's bytes are always derive(parent bytes, its record), so any layer can be rebuilt. */
export type Derivation = { start: number; end: number } & (
  | { op: "cut" }
  | { op: "inflate"; format: "gzip" | "deflate" | "deflate-raw" }
  | { op: "base64" }
  | { op: "treat"; treat: Op; key: number[] }
);

/** Never writes to b: every operation copies first or reads through a view. */
export async function derive(b: Uint8Array, d: Derivation): Promise<Uint8Array> {
  switch (d.op) {
    case "cut": return b.slice(d.start, d.end);
    case "inflate": return inflate(b.subarray(d.start, d.end), d.format);
    case "base64": return fromBase64(b.subarray(d.start, d.end));
    case "treat": return transform(b, d.start, d.end, d.treat, d.key);
  }
}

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
