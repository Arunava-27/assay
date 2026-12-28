import { zipSync } from "fflate";
import { analyse } from "./analyse";
import { deriveSync } from "./derive";
import { explore } from "./explore";
import { sha256 } from "./hash";
import { article } from "./signatures";
import type { Analysis, Derivation, Nested } from "./types";
import { hex } from "./units";

/** carved: copied out of the file as it is. extracted: made by decompressing or decoding, with the record that does it. */
export interface ManifestEntry {
  path: string; kind: "carved" | "extracted"; name: string; format: string; start: number; end: number; size: number; sha256: string;
  verified: boolean; verification: string; from?: Derivation; inside?: string;
}
export interface Carved { bytes: Uint8Array; entry: ManifestEntry }

const EXT: [RegExp, string][] = [[/^PNG/, "png"], [/^JPEG/, "jpg"], [/^GIF/, "gif"], [/^BMP/, "bmp"], [/^TIFF/, "tif"], [/^WebP/, "webp"], [/^WAV/, "wav"], [/^MP3/, "mp3"], [/^FLAC/, "flac"],
  [/^(MP4|QuickTime|3GP)/, "mp4"], [/^Matroska/, "mkv"], [/^WebM/, "webm"], [/^PDF/, "pdf"], [/^Word/, "docx"], [/^Excel/, "xlsx"], [/^PowerPoint/, "pptx"], [/^Android app/, "apk"],
  [/^Java archive/, "jar"], [/^(ZIP|Office|EPUB|OpenDocument)/, "zip"], [/^gzip/, "gz"], [/^TAR/, "tar"], [/^7-Zip/, "7z"], [/^RAR/, "rar"], [/^CPIO/, "cpio"], [/^SQLite/, "db"],
  [/^Packet capture \(/, "pcapng"], [/^Packet capture/, "pcap"], [/^Windows/, "exe"], [/^ELF/, "elf"], [/^Mach-O/, "macho"], [/^Android DEX/, "dex"], [/^Java class/, "class"],
  [/^Python/, "pyc"], [/^WebAssembly/, "wasm"], [/^SquashFS/, "squashfs"], [/^U-Boot/, "uimage"]];
const ext = (format: string) => EXT.find(([r]) => r.test(format))?.[1] ?? "bin";
const safe = (s: string) => s.replace(/[\\/:*?"<>|\x00-\x1f]/g, "_").slice(0, 80);

/** Every embedded file copied out, and every object found inside extracted, each checked. A carved file is read again on its
 *  own, to show it is a complete file of the same format. An extracted one is extracted again, to show it has the same hash. */
export function carvedFiles(b: Uint8Array, a: Analysis): Carved[] {
  const out: Carved[] = [], whole = a.parts.length === 1 && a.parts[0].start === 0 && a.parts[0].end >= b.length * 0.98;
  if (!whole) for (const p of a.parts) {
    const bytes = b.slice(p.start, p.end), head = analyse(bytes).parts[0], same = head && head.start === 0 && head.name === p.name;
    const verification = !same ? `Read again on its own, it is not recognised as ${article(p.name)}.`
      : head.check && !head.check.ok ? `Read again on its own, it is ${article(p.name)}, but damaged: ${head.check.text}`
      : head.end < bytes.length ? `Read again on its own, it is ${article(p.name)} that ends at ${hex(head.end)}, before the carved bytes do.`
      : p.name === "gzip stream" ? "Read again on its own, it is a gzip stream. Its length was estimated, so its end may include other bytes." : `Read again on its own, it is a complete ${p.name}.`;
    out.push({ bytes, entry: { path: `carved/${hex(p.start, 6)} ${safe(p.name)}.${ext(p.name)}`, kind: "carved", name: p.name, format: p.name, start: p.start, end: p.end, size: bytes.length,
      sha256: sha256(bytes), verified: !!same && head.end >= bytes.length && head.check?.ok !== false, verification } });
  }
  const walk = (nodes: Nested[], parent: Uint8Array, dir: string, inside: string) => {
    for (const n of nodes) {
      if (n.skipped) continue;
      const bytes = deriveSync(parent, n.from), hash = sha256(bytes), path = `${dir}/${hex(n.from.start, 6)} ${safe(n.name)}`;
      out.push({ bytes, entry: { path, kind: "extracted", name: n.name, format: n.format, start: n.from.start, end: n.from.end, size: bytes.length, sha256: hash, verified: hash === n.sha256,
        verification: hash === n.sha256 ? "Extracted again, it has the same SHA-256 as when it was found." : "Extracted again, its SHA-256 differs from when it was found.", from: n.from, inside } });
      walk(n.children, bytes, `${path} (inside)`, path);
    }
  };
  walk(a.nested ?? explore(b, a), b, "extracted", "the source file");
  return out;
}

/** The carved and extracted files as one ZIP, with a manifest in JSON for tools and in Markdown for people. */
export function carveBundle(b: Uint8Array, a: Analysis, name: string, files = carvedFiles(b, a)): Uint8Array {
  const source = { name, size: b.length, sha256: sha256(b) }, ok = files.filter((f) => f.entry.verified).length;
  const md = [`# Carved from ${name}`, "", `${b.length.toLocaleString("en")} bytes, SHA-256 ${source.sha256}.`, `${files.length} files, ${ok} verified. Made by Assay on ${new Date().toISOString().slice(0, 10)}.`, "",
    ...files.map(({ entry: e }) => `- **${e.path}**: ${e.format}, ${e.size.toLocaleString("en")} bytes, ${e.kind === "carved" ? `copied from ${hex(e.start)} to ${hex(e.end)}` : `extracted from ${hex(e.start)} to ${hex(e.end)} of ${e.inside}`}. SHA-256 ${e.sha256}. ${e.verification}`), ""].join("\n");
  const enc = new TextEncoder(), zip: Record<string, Uint8Array> = { "manifest.json": enc.encode(JSON.stringify({ tool: "Assay", created: new Date().toISOString(), source, files: files.map((f) => f.entry) }, null, 1)), "MANIFEST.md": enc.encode(md) };
  for (const f of files) zip[f.entry.path] = f.bytes;
  return zipSync(zip, { level: 0 });
}
