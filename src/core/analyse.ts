import { guessXor, keyText } from "./decode";
import { ZIP_KINDS } from "./formats/archive";
import { findFlags } from "./ctf";
import { decodeImage, lowBits, type Picture } from "./image";
import { capabilities, indicators, packed } from "./intel";
import { carve, falseStarts } from "./parse";
import { article } from "./signatures";
import { repeatedBlocks } from "./repeats";
import { entropyBlocks, entropyOf, findPeriod, histogram, segment } from "./stats";
import { hex, size } from "./units";
import { BLOCK, KINDS, type Analysis, type Channels, type Confidence, type Finding, type Module, type Part, type Region } from "./types";

export const KIND_NAME: Record<(typeof KINDS)[number], string> = {
  padding: "Padding", text: "Text", encoded: "Base64 text", code: "Machine code", dense: "Compressed or encrypted", signal: "Image or audio", data: "Structured data",
};
export const STAGES = ["Material", "Formats", "Hidden layers", "Intel"] as const;

/** Runs each analysis module in turn. A module that fails is reported, and the others still run. */
export function analyse(b: Uint8Array, onStage?: (name: (typeof STAGES)[number]) => void): Analysis {
  const t0 = performance.now(), modules: Module[] = [];
  const step = <T,>(name: (typeof STAGES)[number], run: () => T, fallback: () => T): T => {
    onStage?.(name);
    const t = performance.now();
    try { const v = run(); modules.push({ name, status: "done", millis: performance.now() - t }); return v; }
    catch (e) { modules.push({ name, status: "failed", millis: performance.now() - t, note: e instanceof Error ? e.message : String(e) }); return fallback(); }
  };
  const { blocks, regions, kinds } = step("Material", () => { const blocks = entropyBlocks(b); return { blocks, ...segment(b, blocks) }; },
    () => ({ blocks: new Uint8Array(Math.ceil(b.length / BLOCK)), regions: [] as Region[], kinds: new Uint8Array(Math.ceil(b.length / BLOCK)) }));
  // A compressed stream does not state its length, so it runs until the bytes stop looking compressed.
  const boundary = (at: number) => {
    let i = regions.findIndex((r) => r.end > at + 512);
    if (i < 0) return b.length;
    while (i + 1 < regions.length && regions[i + 1].entropy > 7.3) i++;
    return regions[i].end;
  };
  const parts = step("Formats", () => carve(b, boundary), () => []);
  const whole = parts.length === 1 && parts[0].start === 0 && parts[0].end >= b.length * 0.98;
  const findings = step("Hidden layers", () => discover(b, regions, parts, whole), () => []);
  const intel = step("Intel", () => {
    const more: Finding[] = [], add = (f: Omit<Finding, "id">) => more.push({ ...f, id: `i${more.length}` });
    for (const p of parts) if (p.program) { capabilities(b, p.program, add, p); packed(b, p.program, add, p); }
    return { indicators: indicators(b), more };
  }, () => ({ indicators: [], more: [] as Finding[] }));
  findings.push(...intel.more);
  return { format: whole ? parts[0].name : describe(regions, parts, b.length), entropy: entropyOf(histogram(b)), blocks, kinds, regions, parts, findings, modules, intel: { indicators: intel.indicators }, millis: performance.now() - t0 };
}

const GZIP = "The header is valid. Its length is estimated from where the bytes stop looking compressed.";
const UNCHECKED = "The signature matches and the header parses. Nothing else in this format can be cross-checked here.";
const trust = (p: Part): Confidence => (p.check?.ok ? "high" : "medium");

function discover(b: Uint8Array, regions: Region[], parts: Part[], whole: boolean): Finding[] {
  const findings: Finding[] = [];
  const add = (f: Omit<Finding, "id">) => findings.push({ ...f, id: `f${findings.length}` });
  const inside = (r: { start: number; end: number }) => parts.find((p) => p.start < r.end && p.end > r.start && Math.min(p.end, r.end) - Math.max(p.start, r.start) > (r.end - r.start) * 0.5);

  for (const p of parts) if (p.check && !p.check.ok) add({ title: `${p.name} looks damaged`, detail: p.check.text, start: p.start, end: p.end, action: { do: "none" }, confidence: "high", method: "Parser check", evidence: "Found while reading the structure, not guessed from statistics.", part: p.id });
  for (const p of parts) {
    const px = p.name === "BMP image" ? p.children?.find((c) => c.name === "Pixels") : undefined, w = px && Number(px.note?.match(/^\d+/)?.[0]);
    if (px && w && p.fields?.[1].value === "24-bit") add({ title: "Uncompressed picture", detail: `${p.fields[0].value}, ${w} bytes per row`, start: px.start, end: px.end, action: { do: "rows", width: w, picture: true, bgr: true }, label: "View as rows", confidence: trust(p), method: "Parser", evidence: `The header gives the row width. ${p.check?.text ?? ""}`.trim(), part: p.id });
    if (whole && p.name === "WAV audio") add({ title: "Uncompressed sound", detail: `${p.fields?.find((f) => f.name === "Sample rate")?.value ?? "Unknown rate"}`, start: p.start, end: p.end, action: { do: "listen" }, label: "Listen", confidence: trust(p), method: "Parser", evidence: p.check?.text ?? UNCHECKED, part: p.id });
  }
  for (const p of parts) if (!whole) add({
    title: p.name, detail: `Embedded at ${hex(p.start)}${p.note ? `: ${p.note}` : ""}`, start: p.start, end: p.end,
    action: p.extract?.op === "inflate" ? { do: "inflate", format: p.extract.format } : p.name === "WAV audio" ? { do: "listen" } : { do: "open" }, label: p.extract?.op === "inflate" ? "Decompress" : p.name === "WAV audio" ? "Listen" : "Open",
    confidence: trust(p), method: "Signature and parser", evidence: p.check?.ok ? p.check.text : p.name === "gzip stream" ? GZIP : UNCHECKED, part: p.id,
  });
  beyond(b, parts, add);
  // Free space that is not empty: players skip it, which is why data gets hidden there.
  const free = (ps: Part[] | undefined) => { for (const p of ps ?? []) { if ((p.name === "free" || p.name === "skip") && p.note === "holds data" && p.extract) { const t = new TextDecoder("latin1").decode(b.subarray(p.extract.start, Math.min(p.extract.end, p.extract.start + 120))).replace(/[^\x20-\x7e]/g, "·"); add({ title: "Data in a free box", detail: `${size(p.extract.end - p.extract.start)} at ${hex(p.extract.start)}: “${t}”`, start: p.extract.start, end: p.extract.end, action: { do: "open" }, label: "Open", confidence: "high", method: "Parser", evidence: "A free box is padding that players skip, so it should hold nothing; this one holds bytes that are not zero.", part: p.id }); } free(p.children); } };
  free(parts);
  const odd = (ps: Part[] | undefined) => { for (const p of ps ?? []) {
    const preview = (s0: number, e0: number) => new TextDecoder("latin1").decode(b.subarray(s0, Math.min(e0, s0 + 120))).replace(/[^\x20-\x7e]/g, "·");
    if (p.note === "not in any standard") { const n = Math.min(8, (p.end - p.start - 8) >> 2), v = new DataView(b.buffer, b.byteOffset); add({ title: `A box from no standard: “${p.name}”`, detail: `${size(p.end - p.start)} at ${hex(p.start)}. As little-endian numbers: ${Array.from({ length: n }, (_, i) => v.getUint32(p.start + 8 + i * 4, true)).join(", ")}.`, start: p.start, end: p.end, action: { do: "none" }, confidence: "medium", method: "Parser", evidence: "Neither the MP4 nor the QuickTime standard defines this box here. Recorders and editors sometimes add their own; so do people hiding data.", part: p.id }); }
    if (p.name === "Unused bytes" && p.extract) add({ title: "Bytes no track uses", detail: `${size(p.end - p.start)} at ${hex(p.start)}, inside the media data: “${preview(p.start, p.end)}”`, start: p.start, end: p.end, action: { do: "open" }, label: "Open", confidence: "high", method: "Parser", evidence: "Every track's sample table was read; these bytes sit inside the media data, but no table points at them, so no player reads them.", part: p.id });
    odd(p.children);
  } };
  odd(parts);
  for (const f of findFlags(b)) add({ title: `Flag: ${f.text.slice(0, 80)}`, detail: `At ${hex(f.at)}.`, start: f.at, end: f.at + f.text.length, action: { do: "none" }, confidence: "medium", method: "Flag pattern", evidence: "It has the shape CTF flags take: a name with flag or CTF in it, then text in braces." });
  const pic = whole && /^(PNG|BMP) image$/.test(parts[0].name) ? parts[0] : undefined;
  if (pic) hidden(b, pic, add);
  if (!parts.some((p) => p.start === 0)) for (const { name, reason } of falseStarts(b)) add({
    title: `Starts like ${article(name)}, but is not one`, detail: `The signature is there, but the structure after it does not parse (${reason}). The header may be damaged, or made to mislead.`,
    start: 0, end: Math.min(b.length, 64), action: { do: "none" }, confidence: "medium", method: "Signature and parser", evidence: `The first bytes match the ${name} signature, and the ${name} parser rejected what follows.`,
  });
  for (const r of regions) {
    if (r.end - r.start < 768) continue;
    const owner = inside(r);
    if (r.kind === "encoded" && !owner) add({ title: "Base64 text", detail: `${size(r.end - r.start)} that decodes to binary`, start: r.start, end: r.end, action: { do: "base64" }, label: "Decode", confidence: "medium", method: "Byte statistics", evidence: "Every byte is in the base64 alphabet, and there are no spaces." });
    if (owner) continue;
    if (r.kind === "data" || r.kind === "dense") {
      const g = guessXor(b, r.start, r.end);
      if (g && g.score > 0.6 && g.text) {
        let ok = 0;
        for (let i = r.start; i < r.end; i++) { const v = b[i] ^ g.key[(i - r.start) % g.key.length]; if ((v >= 32 && v < 127) || v === 9 || v === 10 || v === 13) ok++; }
        const share = ok / (r.end - r.start);
        add({ title: "Hidden with a repeating key", detail: `XOR key ${keyText(g.key)} turns this into readable text`, start: r.start, end: r.end, action: { do: "xor", key: g.key }, label: "Try the key", confidence: share >= 0.98 ? "high" : "medium", method: "Key search", evidence: `With this key, ${Math.floor(share * 100)}% of the bytes are readable text.` });
        continue;
      }
      const e = ecb(b, r);
      if (e) { add(e); continue; }
    }
    if (r.kind === "signal" || r.kind === "data") {
      const p = findPeriod(b, r.start, r.end);
      if (p) add({ title: r.kind === "signal" ? "Likely a raw image" : "Fixed-size records", detail: `Lines up every ${p.width} bytes`, start: r.start, end: r.end, action: { do: "rows", width: p.width, picture: r.kind === "signal" }, label: "View as rows", confidence: p.strength >= 0.25 ? "medium" : "low", method: "Period search", evidence: `Bytes match best when lined up every ${p.width} bytes (strength ${p.strength.toFixed(2)} of 1).` });
    }
  }
  return findings.slice(0, 200);
}

/** Copies of 16-byte blocks among blocks that otherwise look random: the trace a block cipher leaves in ECB mode. */
function ecb(b: Uint8Array, r: Region): Omit<Finding, "id"> | null {
  const to = Math.min(r.end, r.start + (1 << 20)), starts = [...new Set([r.start, (r.start + 15) & ~15])];
  const rep = starts.map((s) => repeatedBlocks(b, s, to, 16)).sort((x, y) => y.copies - x.copies)[0], n = rep.distinct * 16;
  if (rep.copies < 4 || rep.distinct < 16 || rep.entropy < 8 - 255 / (2 * n * Math.LN2) - 0.13) return null;
  return {
    title: "Repeating 16-byte blocks in random-looking data", detail: `${rep.copies.toLocaleString("en")} of ${rep.blocks.toLocaleString("en")} blocks are copies. A block cipher in ECB mode leaves this trace.`,
    start: r.start, end: r.end, action: { do: "repeats", size: 16 }, label: "Show copies", confidence: "medium", method: "Block repeats",
    evidence: `${rep.groups.length.toLocaleString("en")} distinct blocks recur, yet the distinct blocks look random (${rep.entropy.toFixed(2)} bits per byte). Random data almost never repeats a 16-byte block by chance.`,
  };
}

/** Bytes a format's readers never see: data after its end, or a second format that other readers find first. */
function beyond(b: Uint8Array, parts: Part[], add: (f: Omit<Finding, "id">) => void) {
  const head = parts[0];
  if (!head || head.start !== 0) return;
  const zip = parts.find((p) => p !== head && ZIP_KINDS.includes(p.name) && p.end === b.length && p.check?.ok);
  if (zip) add({ title: `Also a ${zip.name}`, detail: `ZIP readers start from the end of a file, so they open the archive at ${hex(zip.start)}, while other programs see a ${head.name}.`, start: zip.start, end: zip.end, action: { do: "open" }, label: "Open", confidence: "high", method: "Parser", evidence: `A complete ZIP end record sits at the very end of the file. ${zip.check!.text}`, part: zip.id });
  const t = new TextDecoder("latin1").decode(b.subarray(1, 1024)).indexOf("%PDF-") + 1;
  if (t > 0 && head.name !== "PDF document") {
    const tail = new TextDecoder("latin1").decode(b.subarray(Math.max(t, b.length - 2048))).lastIndexOf("%%EOF"), end = tail < 0 ? b.length : Math.max(t, b.length - 2048) + tail + 5;
    add({ title: "Also a PDF document", detail: `PDF readers accept a header anywhere in the first 1,024 bytes. This one is at ${hex(t)}, inside the ${head.name}.`, start: t, end, action: { do: "open" }, label: "Open", confidence: "medium", method: "Signature", evidence: "A %PDF- header lies within the first 1,024 bytes, and the file ends with %%EOF." });
  }
  if (head.end >= b.length || head.name === "gzip stream" || parts.some((p) => p !== head && p.start < b.length && p.end > head.end)) return;
  let flat = true;
  for (let i = head.end + 1; i < b.length && flat; i++) flat = b[i] === b[head.end];
  if (b.length - head.end < 8 || flat) return;
  add({ title: `Data after the end of the ${head.name}`, detail: `${size(b.length - head.end)} follow its end at ${hex(head.end)}. Programs that open it stop at the end, so they never show these bytes.`,
    start: head.end, end: b.length, action: { do: "open" }, label: "Open", confidence: head.check?.ok ? "high" : "medium", method: "Parser",
    evidence: head.check?.ok ? `The structure ends exactly at ${hex(head.end)}. ${head.check.text}` : `The parser reached the end of the ${head.name} at ${hex(head.end)}, but could not verify it.`, part: head.id });
}

const MAGIC: [string, number[]][] = [["a ZIP archive", [0x50, 0x4b, 3, 4]], ["a PNG image", [0x89, 0x50, 0x4e, 0x47]], ["a gzip stream", [0x1f, 0x8b]], ["a JPEG image", [0xff, 0xd8, 0xff]], ["a PDF document", [0x25, 0x50, 0x44, 0x46]]];
/** Reads the lowest bit of each colour value, as steganography tools hide data, and reports it only if what comes out
 *  is a flag, a known file, or a run of readable text: the lowest bits of an ordinary picture are noise. */
function hidden(b: Uint8Array, pic: Part, add: (f: Omit<Finding, "id">) => void) {
  let img: Picture;
  try { img = decodeImage(b); } catch { return; }
  if (img.width * img.height > 16_000_000) return;
  for (const channels of ["rgb", "bgr", "r", "g", "b", ...(img.channels === 4 ? ["rgba"] : [])] as Channels[]) {
    const out = lowBits(img, channels), flag = findFlags(out.subarray(0, 4096), 1)[0], magic = MAGIC.find(([, m]) => m.every((x, i) => out[i] === x));
    let run = 0;
    while (run < out.length && run < 200 && ((out[run] >= 32 && out[run] < 127) || out[run] === 10)) run++;
    if (!flag && !magic && run < 12) continue;
    const said = flag ? flag.text : magic ? magic[0] : `“${String.fromCharCode(...out.subarray(0, Math.min(run, 80)))}”`;
    add({ title: "Hidden in the lowest bits", detail: `Reading the lowest bit of each ${channels.toUpperCase()} value, row by row, gives ${said}.`, start: pic.start, end: pic.end,
      action: { do: "chain", steps: [{ name: `Lowest bits (${channels.toUpperCase()})`, from: { op: "lsb", channels, start: 0, end: b.length } }] }, label: "Open",
      confidence: flag || magic ? "high" : "medium", method: "Bit planes", evidence: flag ? "A flag appears in the extracted bits." : magic ? `The extracted bits start with the signature of ${magic[0]}.` : `The extracted bits start with ${run} readable characters; in an ordinary picture they are noise.` });
    return;
  }
}

function describe(regions: Region[], parts: Part[], n: number): string {
  if (parts[0]?.start === 0 && parts[0].name === "Partition table (MBR)") return parts[1]?.name === "GPT partition table" ? "Disk image (GPT)" : "Disk image (MBR)";
  if (parts.length > 1 || regions.length > 6) return "Unknown container";
  const by = new Map<string, number>();
  for (const r of regions) by.set(KIND_NAME[r.kind], (by.get(KIND_NAME[r.kind]) ?? 0) + r.end - r.start);
  const [name, size] = [...by].sort((a, b) => b[1] - a[1])[0] ?? ["Empty file", 0];
  return size > n * 0.6 ? name : "Unknown format";
}
export { hex, size } from "./units";
