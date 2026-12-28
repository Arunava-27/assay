export const KINDS = ["padding", "text", "encoded", "code", "dense", "signal", "data"] as const;
export type Kind = (typeof KINDS)[number];
export interface Region { start: number; end: number; kind: Kind; entropy: number }
export interface Field { name: string; value: string; at?: number; size?: number }
/** A named span: a file format element, or something carved out of unknown bytes. */
export interface Part { id: string; name: string; start: number; end: number; note?: string; fields?: Field[]; children?: Part[]; inflate?: "gzip" | "deflate" | "deflate-raw" }
export type Action = { do: "xor"; key: number[] } | { do: "inflate"; format: "gzip" | "deflate" | "deflate-raw" } | { do: "base64" } | { do: "rows"; width: number; picture?: boolean; bgr?: boolean } | { do: "open" } | { do: "listen" } | { do: "none" };
export interface Finding { id: string; title: string; detail: string; start: number; end: number; action: Action; label?: string }
export interface Analysis {
  format: string; entropy: number; blocks: Uint8Array /* entropy*31.875 per 64 B */; kinds: Uint8Array /* kind per 64 B */;
  regions: Region[]; parts: Part[]; findings: Finding[]; millis: number;
}
export const BLOCK = 64;
