import type { Check, Part } from "../types";

/** Shared by every format parser. Reads past the end throw, so a parser that walks off its data fails instead of inventing values. */
export type Read = { u8(o: number): number; u16(o: number): number; u32(o: number): number; u64(o: number): number; s(o: number, n: number): string; z(o: number, max?: number): string };
export function reader(b: Uint8Array, le: boolean): Read {
  const d = new DataView(b.buffer, b.byteOffset, b.byteLength), t = new TextDecoder("latin1");
  const guard = (o: number, n: number) => { if (o < 0 || o + n > b.length) throw new RangeError("past end"); };
  return {
    u8: (o) => (guard(o, 1), d.getUint8(o)), u16: (o) => (guard(o, 2), d.getUint16(o, le)), u32: (o) => (guard(o, 4), d.getUint32(o, le)),
    u64: (o) => (guard(o, 8), Number(d.getBigUint64(o, le))), s: (o, n) => (guard(o, n), t.decode(b.subarray(o, o + n))),
    z: (o, max = 64) => { let e = o; while (e < b.length && e < o + max && b[e]) e++; return t.decode(b.subarray(o, e)); },
  };
}
export const hex = (n: number) => "0x" + n.toString(16);
export const count = (n: number) => n.toLocaleString("en");
export const short = (want: number, have: number): Check => ({ ok: false, text: `It is cut short: the header promises ${count(want)} bytes, but only ${count(have)} are here.` });
let serial = 0;
export const part = (name: string, start: number, end: number, extra: Partial<Part> = {}): Part => ({ id: `p${serial++}`, name, start, end, ...extra });

/** One format: its signature, where the signature sits from the start of the structure, and the parser that must accept it. */
/** start: the format is only trusted at the start of a file (its signature is too common to look for anywhere else). */
/** name: what a file with this signature claims to be, for messages when the parser rejects it. */
export interface Format { name: string; magic: number[]; at?: number; start?: boolean; run: (b: Uint8Array, o: number, limit: number) => Part }
export const ch = (s: string) => [...s].map((c) => c.charCodeAt(0));
