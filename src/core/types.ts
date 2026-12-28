export const KINDS = ["padding", "text", "encoded", "code", "dense", "signal", "data"] as const;
export type Kind = (typeof KINDS)[number];
export interface Region { start: number; end: number; kind: Kind; entropy: number }
export interface Field { name: string; value: string; at?: number; size?: number }
/** What a parser could verify about a structure: checksums, declared sizes, end markers. */
export interface Check { ok: boolean; text: string }
/** Where a run of file bytes sits in a program's memory: a section, or a load segment. */
export interface Mapping { name: string; offset: number; addr: number; size: number }
/** How bytes are made from other bytes. A layer's bytes are always derive(parent's bytes, its record), so any layer can be rebuilt. */
export type Derivation = { start: number; end: number } & (
  | { op: "cut" }
  | { op: "inflate"; format: "gzip" | "deflate" | "deflate-raw" }
  | { op: "base64" }
  | { op: "treat"; treat: "xor" | "add" | "rol" | "not"; key: number[] }
  | { op: "decode"; codec: Codec }
  | { op: "rot"; n: number }
  | { op: "lsb"; channels: Channels } /* the lowest bit of each colour value of the image in start..end */
  | { op: "samples"; ranges: [number, number][]; sep?: number[] } /* a media track's samples, joined in order */
  | { op: "frame"; time: number } /* a video frame decoded by the browser, saved as PNG */
  | { op: "patch"; patches: { at: number; before: number[]; after: number[]; why?: string }[] } /* edits, applied in order to a copy */
);
export type Codec = "base64" | "base32" | "base85" | "hex" | "binary" | "url" | "rot47" | "reverse";
export type Channels = "rgb" | "bgr" | "r" | "g" | "b" | "rgba";
/** A named span: a file format element, or something carved out of unknown bytes. maps: for programs, sections first, then segments.
 *  extract: how to get the object this part holds, such as an archive member. leaf: extractable, but not worth opening automatically. */
export interface Part { id: string; name: string; start: number; end: number; note?: string; fields?: Field[]; children?: Part[]; check?: Check; maps?: Mapping[]; extract?: Derivation; leaf?: boolean; program?: Program }
/** What a program declares about itself: what it calls, what it offers, what it carries, where it starts. */
export interface Program {
  imports: { lib: string; names: string[] }[]; exports: string[]; resources: { type: string; name: string; lang: number; offset: number; size: number }[]; tls: number[];
  entry?: { addr: number; offset: number; section: string };
  sections: { name: string; offset: number; size: number; vsize: number; addr: number; write: boolean; exec: boolean }[];
}
/** A string that points outside the file: an address, a host, a key, a path. at is its byte offset. */
export interface Indicator { kind: "URL" | "Domain" | "IP address" | "Email" | "Registry key" | "Path" | "User agent"; value: string; at: number; wide?: boolean /* UTF-16: two bytes a character */ }
/** An object found inside another and opened automatically. from: how to make its bytes from its parent's. */
export interface Nested { name: string; from: Derivation; size: number; format: string; findings: number; sha256: string; children: Nested[]; skipped?: string }
export type Action = { do: "xor"; key: number[] } | { do: "inflate"; format: "gzip" | "deflate" | "deflate-raw" } | { do: "base64" } | { do: "rows"; width: number; picture?: boolean; bgr?: boolean } | { do: "open" } | { do: "listen" } | { do: "repeats"; size: number } | { do: "chain"; steps: { name: string; from: Derivation }[] } | { do: "none" };
/** High: verified against the bytes, such as matching checksums. Medium: consistent, but not cross-checked. Low: a weak statistical hint. */
export type Confidence = "high" | "medium" | "low";
export interface Finding {
  id: string; title: string; detail: string; start: number; end: number; action: Action; label?: string;
  confidence: Confidence; method: string; evidence: string; part?: string /* the Part this finding is about */;
}
export interface Module { name: string; status: "done" | "failed" | "skipped"; millis: number; note?: string }
export interface Analysis {
  format: string; entropy: number; blocks: Uint8Array /* entropy*31.875 per 64 B */; kinds: Uint8Array /* kind per 64 B */;
  regions: Region[]; parts: Part[]; findings: Finding[]; modules: Module[]; millis: number; nested?: Nested[]; intel?: { indicators: Indicator[] };
}
export const BLOCK = 64;
/** Whether running a finding's action produces a new layer. */
export const extractable = (f: Finding) => ["xor", "inflate", "base64", "open", "chain"].includes(f.action.do);
