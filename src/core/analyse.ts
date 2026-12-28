import { guessXor } from "./decode";
import { carve } from "./parse";
import { entropyBlocks, entropyOf, findPeriod, histogram, segment } from "./stats";
import { KINDS, type Analysis, type Finding, type Part, type Region } from "./types";

export const KIND_NAME: Record<(typeof KINDS)[number], string> = {
  padding: "Padding", text: "Text", encoded: "Base64 text", code: "Machine code", dense: "Compressed or encrypted", signal: "Image or audio", data: "Structured data",
};

export function analyse(b: Uint8Array): Analysis {
  const t0 = performance.now(), blocks = entropyBlocks(b);
  const { regions, kinds } = segment(b, blocks);
  // A compressed stream does not state its length, so it runs until the bytes stop looking compressed.
  const boundary = (at: number) => {
    let i = regions.findIndex((r) => r.end > at + 512);
    if (i < 0) return b.length;
    while (i + 1 < regions.length && regions[i + 1].entropy > 7.3) i++;
    return regions[i].end;
  };
  const parts = carve(b, boundary);
  const findings: Finding[] = [];
  const add = (f: Omit<Finding, "id">) => findings.push({ ...f, id: `f${findings.length}` });
  const whole = parts.length === 1 && parts[0].start === 0 && parts[0].end >= b.length * 0.98;
  const inside = (r: { start: number; end: number }) => parts.find((p) => p.start < r.end && p.end > r.start && Math.min(p.end, r.end) - Math.max(p.start, r.start) > (r.end - r.start) * 0.5);

  for (const p of parts) {
    const px = p.name === "BMP image" ? p.children?.find((c) => c.name === "Pixels") : undefined, w = px && Number(px.note?.match(/^\d+/)?.[0]);
    if (px && w && p.fields?.[1].value === "24-bit") add({ title: "Uncompressed picture", detail: `${p.fields[0].value}, ${w} bytes per row`, start: px.start, end: px.end, action: { do: "rows", width: w, picture: true, bgr: true }, label: "View as rows" });
    if (whole && p.name === "WAV audio") add({ title: "Uncompressed sound", detail: `${p.fields?.find((f) => f.name === "Sample rate")?.value ?? "Unknown rate"}`, start: p.start, end: p.end, action: { do: "listen" }, label: "Listen" });
  }
  for (const p of parts) if (!whole) add({ title: p.name, detail: `Embedded at ${hex(p.start)}${p.note ? `: ${p.note}` : ""}`, start: p.start, end: p.end, action: p.inflate ? { do: "inflate", format: p.inflate } : p.name === "WAV audio" ? { do: "listen" } : { do: "open" }, label: p.inflate ? "Decompress" : p.name === "WAV audio" ? "Listen" : "Open" });
  for (const r of regions) {
    if (r.end - r.start < 768) continue;
    const owner = inside(r);
    if (r.kind === "encoded" && !owner) add({ title: "Base64 text", detail: `${size(r.end - r.start)} that decodes to binary`, start: r.start, end: r.end, action: { do: "base64" }, label: "Decode" });
    if (owner) continue;
    if (r.kind === "data" || r.kind === "dense") {
      const g = guessXor(b, r.start, r.end);
      if (g && g.score > 0.6 && !(g.key.length === 1 && !g.text)) {
        const name = g.key.every((k) => k >= 32 && k < 127) ? `“${String.fromCharCode(...g.key)}”` : g.key.map((k) => k.toString(16).padStart(2, "0")).join(" ");
        if (g.text) { add({ title: "Hidden with a repeating key", detail: `XOR key ${name} turns this into readable text`, start: r.start, end: r.end, action: { do: "xor", key: g.key }, label: "Try the key" }); continue; }
      }
    }
    if (r.kind === "signal" || r.kind === "data") {
      const p = findPeriod(b, r.start, r.end);
      if (p) add({ title: r.kind === "signal" ? "Likely a raw image" : "Fixed-size records", detail: `Lines up every ${p.width} bytes`, start: r.start, end: r.end, action: { do: "rows", width: p.width, picture: r.kind === "signal" }, label: "View as rows" });
    }
  }
  const e = entropyOf(histogram(b));
  return { format: whole ? parts[0].name : describe(regions, parts, b.length), entropy: e, blocks, kinds, regions, parts, findings: findings.slice(0, 200), millis: performance.now() - t0 };
}

function describe(regions: Region[], parts: Part[], n: number): string {
  if (parts.length > 1 || regions.length > 6) return "Unknown container";
  const by = new Map<string, number>();
  for (const r of regions) by.set(KIND_NAME[r.kind], (by.get(KIND_NAME[r.kind]) ?? 0) + r.end - r.start);
  const [name, size] = [...by].sort((a, b) => b[1] - a[1])[0] ?? ["Empty file", 0];
  return size > n * 0.6 ? name : "Unknown format";
}
export const hex = (n: number, pad = 0) => "0x" + n.toString(16).toUpperCase().padStart(pad, "0");
export const size = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB` : `${(n / 1048576).toFixed(1)} MB`);
