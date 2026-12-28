import { findAll, isHexPattern, parsePattern } from "./decode";
import { adler32, crc32, sha1, sha256 } from "./hash";
import type { Analysis, Part } from "./types";
import { hex } from "./units";

/** One change: at an offset, these bytes become those. Insertion has no before bytes, deletion no after bytes.
 *  Offsets are in the bytes as they stand when the patch applies, after the patches before it. */
export interface Patch { at: number; before: number[]; after: number[]; why?: string }

/** Applies patches to a copy, checking each one's before bytes, so a patch never silently lands on the wrong data. */
export function applyPatches(b: Uint8Array, patches: Patch[]): Uint8Array {
  let out = b;
  for (const p of patches) {
    for (let i = 0; i < p.before.length; i++) if (out[p.at + i] !== p.before[i]) throw new Error(`The patch does not fit: expected ${hex(p.before[i], 2).slice(2)} at ${hex(p.at + i)}, found ${out[p.at + i] === undefined ? "the end" : hex(out[p.at + i], 2).slice(2)}.`);
    const next = new Uint8Array(out.length - p.before.length + p.after.length);
    next.set(out.subarray(0, p.at)); next.set(p.after, p.at); next.set(out.subarray(p.at + p.before.length), p.at + p.after.length);
    out = next;
  }
  return out === b ? b.slice() : out;
}
export const invert = (p: Patch): Patch => ({ ...p, before: p.after, after: p.before });

/** One patch per match. Text matches either case; hex such as "de ad ?? ef" matches exactly. Later offsets come first in effect,
 *  because each patch is offset by the length changes before it. */
export function replaceAll(b: Uint8Array, find: string, by: number[] | Uint8Array, limit = 10_000): Patch[] {
  const pat = parsePattern(find);
  if (!pat) return [];
  let shift = 0;
  return findAll(b, pat, limit, !isHexPattern(find)).map((at) => {
    const p = { at: at + shift, before: Array.from(b.subarray(at, at + pat.length)), after: Array.from(by), why: `Replace “${find}”` };
    shift += by.length - pat.length;
    return p;
  });
}

/** A patch as a file: the patches, and the SHA-256 of the file they were made for and of the result. */
export const toPatchFile = (base: Uint8Array, patches: Patch[], name: string) =>
  JSON.stringify({ tool: "Assay", kind: "patch", base: { name, sha256: sha256(base), size: base.length }, result: { sha256: sha256(applyPatches(base, patches)) }, patches }, null, 1);
export function fromPatchFile(text: string, base: Uint8Array): Patch[] {
  const f = JSON.parse(text) as { kind?: string; base?: { name?: string; sha256?: string }; patches?: Patch[] };
  if (f.kind !== "patch" || !Array.isArray(f.patches)) throw new Error("That is not an Assay patch.");
  if (f.base?.sha256 && f.base.sha256 !== sha256(base)) throw new Error(`This patch was made for ${f.base.name ?? "another file"}, whose SHA-256 is different.`);
  return f.patches;
}

const be32 = (v: number) => [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255], le32 = (v: number) => be32(v).reverse();
const put = (b: Uint8Array, at: number, after: number[], why: string): Patch[] => { const before = Array.from(b.subarray(at, at + after.length)); return before.every((x, i) => x === after[i]) ? [] : [{ at, before, after, why }]; };
/** The PE checksum, as Windows computes it: 16-bit words with the checksum field left out, carries folded in, plus the length. */
export function peChecksum(b: Uint8Array, pe: Part): number {
  const field = (pe.fields?.find((f) => f.name === "Entry point")?.at ?? 0) - 16 + 64;
  let sum = 0;
  for (let i = pe.start; i < b.length; i += 2) { if (i >= field && i < field + 4) continue; sum += b[i] | ((b[i + 1] ?? 0) << 8); sum = (sum & 0xffff) + (sum >>> 16); }
  return ((sum & 0xffff) + (sum >>> 16) + b.length - pe.start) >>> 0;
}
/** Patches that make a file's checksums true again after an edit: PNG chunk CRCs, DEX checksum and signature, U-Boot data and
 *  header CRCs, GPT array and header CRCs, and the PE header checksum when one is set. Each is a patch like any other. */
export function repairs(b: Uint8Array, a: Analysis): Patch[] {
  const out: Patch[] = [], d = new DataView(b.buffer, b.byteOffset, b.byteLength);
  for (const p of a.parts) {
    if (p.name === "PNG image") for (const k of p.children ?? []) if (/^[A-Za-z]{4}$/.test(k.name) && k.note !== "cut short") out.push(...put(b, k.end - 4, be32(crc32(b, k.start + 4, k.end - 4)), `PNG ${k.name} chunk CRC`));
    if (p.name === "Android DEX code") {
      const sig = sha1(b.subarray(p.start + 32, p.end)).match(/../g)!.map((x) => parseInt(x, 16)), fixed = b.slice(); fixed.set(sig, p.start + 12);
      out.push(...put(b, p.start + 12, sig, "DEX SHA-1 signature"), ...put(b, p.start + 8, le32(adler32(fixed, p.start + 12, p.end)), "DEX checksum"));
    }
    if (p.name === "U-Boot image") {
      const dcrc = be32(crc32(b, p.start + 64, p.end)), head = b.slice(p.start, p.start + 64); head.set(dcrc, 24); head.fill(0, 4, 8);
      out.push(...put(b, p.start + 24, dcrc, "U-Boot data CRC"), ...put(b, p.start + 4, be32(crc32(head)), "U-Boot header CRC"));
    }
    if (p.name === "GPT partition table") {
      const arr = p.children?.find((c) => c.name === "Partition array"), hsize = d.getUint32(p.start + 12, true);
      if (arr) {
        const acrc = le32(crc32(b, arr.start, arr.end)), head = b.slice(p.start, p.start + hsize); head.set(acrc, 88); head.fill(0, 16, 20);
        out.push(...put(b, p.start + 88, acrc, "GPT partition array CRC"), ...put(b, p.start + 16, le32(crc32(head)), "GPT header CRC"));
      }
    }
    if (p.name === "Windows executable") {
      const at = (p.fields?.find((f) => f.name === "Entry point")?.at ?? 0) - 16 + 64;
      if (at > 64 && d.getUint32(at, true)) out.push(...put(b, at, le32(peChecksum(b, p)), "PE header checksum"));
    }
  }
  return out;
}
