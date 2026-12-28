import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { analyse } from "../src/core/analyse";
import { deriveSync } from "../src/core/derive";
import { explore, type Nested } from "../src/core/explore";
import { carve } from "../src/core/parse";
import type { Part } from "../src/core/types";

const corpus = (n: string) => new Uint8Array(readFileSync(new URL(`./corpus/${n}`, import.meta.url)));
const fields = (p: Part) => Object.fromEntries((p.fields ?? []).map((f) => [f.name, f.value]));
const text = (b: Uint8Array) => new TextDecoder("latin1").decode(b);

// file, format, fields that must match exactly, what a passing check says (null: this format has nothing to verify)
const CASES: [string, string, Record<string, string>, RegExp | null][] = [
  ["image.gif", "GIF image", { Size: "40 × 30", Frames: "2" }, /ends with the trailer/],
  ["image.tif", "TIFF image", { Size: "48 × 32", "Byte order": "Little endian" }, /strips lie inside the file/],
  ["image.webp", "WebP image", { Size: "64 × 48", Encoding: "Lossless" }, /chunk sizes add up/],
  ["photo.jpg", "JPEG image", { Size: "64 × 48" }, /end-of-image marker/],
  ["tone.mp3", "MP3 audio", { "Sample rate": "44,100 Hz", Bitrate: "128 kbit/s", Frames: "20", Title: "Field tone" }, /frames run to the end/],
  ["tone.flac", "FLAC audio", { "Sample rate": "44,100 Hz", Channels: "2", Bits: "16", Duration: "10.0 s", Title: "Field tone" }, /last metadata block/],
  ["clip.mp4", "MP4 video", { Brand: "isom", Duration: "12.5 s" }, /box sizes add up/],
  ["clip.mkv", "Matroska video", { "Document type": "matroska" }, /element sizes add up/],
  ["doc.pdf", "PDF document", { Version: "1.7", Objects: "4", Updates: "0" }, /startxref points to a cross-reference table/],
  ["doc-updated.pdf", "PDF document", { Updates: "1", Scripts: "JavaScript, OpenAction" }, /startxref points to a cross-reference table/],
  ["report.docx", "Word document", { Files: "2" }, /lists all 2 files/],
  ["macro.docm", "Word document", { Macros: "Yes: word/vbaProject.bin" }, /lists all 3 files/],
  ["ledger.xlsx", "Excel workbook", {}, /lists all 2 files/],
  ["app.apk", "Android app", { Files: "3" }, /lists all 3 files/],
  ["tool.jar", "Java archive", {}, /lists all 2 files/],
  ["classes.dex", "Android DEX code", { Version: "035", Strings: "2", Types: "1", Methods: "3", Classes: "1" }, /checksum and SHA-1 signature match/],
  ["Hello.class", "Java class", { Class: "Hello", Extends: "java/lang/Object", "Java version": "8" }, /constant pool parses/],
  ["hello.pyc", "Python bytecode", { "Python version": "3.13", "Source size": "17 bytes", "Source modified": "2023-11-14 22:13:20 UTC" }, null],
  ["tiny.macho", "Mach-O executable", { Machine: "x86-64", "Load commands": "2", "Entry point": "0x100001000" }, /all 2 load commands fit/],
  ["fat.macho", "Mach-O universal binary", { Architectures: "x86-64" }, /every slice lies inside the file/],
  ["bundle.tar", "TAR archive", { Files: "3" }, /all 3 header checksums match/],
  ["archive.7z", "7-Zip archive", { Version: "0.4" }, /both header checksums match/],
  ["archive.rar", "RAR archive", { Version: "5" }, /all 2 header checksums match/],
  ["rootfs.cpio", "CPIO archive", { Files: "2" }, /ends with the trailer/],
  ["firmware.uimage", "U-Boot image", { Name: "kestrel-kernel", System: "Linux", Architecture: "ARM", Compression: "gzip" }, /header and data checksums match/],
  ["image.squashfs", "SquashFS filesystem", { Version: "4.0", Compression: "gzip", "Block size": "131,072 bytes" }, /fits the size in the superblock/],
  ["capture.pcap", "Packet capture", { Link: "Ethernet", Packets: "5", First: "2023-11-14 22:13:20 UTC" }, /every record fits/],
  ["capture.pcapng", "Packet capture (pcapng)", { Packets: "3" }, /every block's lengths match/],
];

describe("formats", () => {
  test.each(CASES)("%s is a %s", (file, format, want, ok) => {
    const a = analyse(corpus(file)), p = a.parts[0];
    expect(a.format).toBe(format);
    expect(fields(p)).toMatchObject(want);
    if (ok) { expect(p.check?.ok).toBe(true); expect(p.check?.text).toMatch(new RegExp(ok.source, "i")); }
    expect(a.findings.filter((f) => f.title.endsWith("looks damaged"))).toEqual([]);
  });
  test("an MBR disk: the partition table, then the FAT volume inside it", () => {
    const a = analyse(corpus("disk.img"));
    expect(a.parts.map((p) => p.name)).toEqual(["Partition table (MBR)", "FAT12 volume"]);
    expect(a.format).toBe("Disk image (MBR)");
    expect(fields(a.parts[0])).toMatchObject({ "Partition 1": "FAT12, 64 KB at 0x200" });
    expect(fields(a.parts[1])).toMatchObject({ Label: "ASSAYDISK", "Bytes per sector": "512" }); expect(a.parts[1].start).toBe(0x200);
  });
  test("a GPT disk: protective MBR, checked GPT, then the ext2 filesystem in its partition", () => {
    const a = analyse(corpus("gpt.img"));
    expect(a.parts.map((p) => p.name)).toEqual(["Partition table (MBR)", "GPT partition table", "ext2 filesystem"]);
    expect(a.format).toBe("Disk image (GPT)");
    expect(a.parts[1].check).toEqual({ ok: true, text: "The header and partition array checksums match." });
    expect(fields(a.parts[1])).toMatchObject({ "Partition 1": "assay-data, 64 KB at 0x4400" });
    expect(fields(a.parts[2])).toMatchObject({ Label: "assay-data", "Block size": "1,024 bytes" }); expect(a.parts[2].start).toBe(0x4400);
  });
  test("a Mach-O program's entry point maps through its sections", async () => {
    const { toOffset } = await import("../src/core/address"), a = analyse(corpus("tiny.macho"));
    expect(toOffset(a, 0x100001000)).toEqual({ offset: 0x1000, section: "__text" });
  });
});

describe("damage", () => {
  const damage = (f: string) => analyse(corpus(f)).findings.find((x) => x.title.endsWith("looks damaged"))?.detail;
  test("a GIF cut in half", () => expect(damage("cut.gif")).toMatch(/cut short/));
  test("a capture whose last packet is cut", () => expect(damage("cut.pcap")).toMatch(/cut short/));
  test("a pcapng block whose two lengths disagree", () => expect(damage("bad.pcapng")).toMatch(/lengths do not match/));
  test("a GPT header with one changed byte", () => expect(damage("bad-crc.img")).toMatch(/header checksum does not match/));
});

describe("appended data and polyglots", () => {
  const find = (f: string, t: RegExp) => analyse(corpus(f)).findings.find((x) => t.test(x.title));
  test("bytes after a PNG's end marker", () => { const f = find("appended.png", /^Data after the end/)!; expect(f.title).toBe("Data after the end of the PNG image"); expect(f.detail).toMatch(/^207 B /); expect(f.confidence).toBe("high"); });
  test("an overlay after a Windows program's last section", () => expect(find("overlay.exe", /^Data after the end/)?.detail).toMatch(/^2\.0 KB /));
  test("a complete file has nothing after it", () => { expect(find("image.gif", /^Data after/)).toBeUndefined(); expect(find("tiny.exe", /^Data after/)).toBeUndefined(); });
  test("a GIF that is also a ZIP", () => expect(find("gifar.gif", /^Also a/)?.title).toBe("Also a ZIP archive"));
  test("a JPEG that is also a PDF", () => expect(find("polyglot.jpg", /^Also a/)?.title).toBe("Also a PDF document"));
});

describe("nested objects", () => {
  const walk = (ns: Nested[], path: string[]): Nested[] => { const n = ns.find((x) => x.name === path[0])!; expect(n, path[0]).toBeDefined(); return path.length > 1 ? [n, ...walk(n.children, path.slice(1))] : [n]; };
  const replay = (b: Uint8Array, chain: Nested[]) => chain.reduce((x, n) => deriveSync(x, n.from), b);
  test("zip, then tar, then gzip: each level found, and replaying the records gives the innermost bytes", () => {
    const b = corpus("nested.zip"), nested = explore(b, analyse(b)), chain = walk(nested, ["bundle.tar", "inner.txt.gz", "gzip stream"]);
    expect(chain.map((n) => n.format)).toEqual(["TAR archive", "gzip stream", "Text"]);
    expect(text(replay(b, chain))).toMatch(/^flag\{tar_then_gzip\}/);
  });
  test("a compressed PDF stream is opened", () => {
    const b = corpus("doc.pdf"), n = explore(b, analyse(b)).find((x) => x.name === "Stream in object 4")!;
    expect(text(deriveSync(b, n.from))).toContain("flag{nested_pdf_stream}");
  });
  test("a U-Boot image's gzip payload is opened", () => {
    const b = corpus("firmware.uimage"), n = explore(b, analyse(b)).find((x) => x.name === "Data")!;
    expect(text(deriveSync(b, n.from))).toMatch(/^kestrel kernel image/);
  });
  test("limits are reported, not silently applied", () => {
    const b = corpus("nested.zip"), top = explore(b, analyse(b), { depth: 1 }).find((x) => x.name === "bundle.tar")!;
    expect(top.format).toBe("TAR archive");
    expect(top.children.map((c) => [c.name, c.skipped])).toEqual(["notes.txt", "image.gif", "inner.txt.gz"].map((n) => [n, "Not opened: the depth limit is 1 level."]));
  });
  test("a decompression bomb stops at the size limit", () => {
    const b = corpus("firmware.uimage"), n = explore(b, analyse(b), { bytes: 1000 }).find((x) => x.name === "Data")!;
    expect(n.skipped).toMatch(/size limit/);
  });
});

describe("scanning speed", () => {
  // Formats whose signature is a single common byte once raised an exception at every byte of padding: 16 MB took over two minutes.
  test.each([["0xFF padding", 0xff], ["line breaks", 0x0a]])("8 MB of %s is scanned in well under a second per megabyte", (_, v) => {
    const b = new Uint8Array(8 << 20).fill(v as number), t = performance.now();
    if (v === 0x0a) for (let i = 0; i < b.length; i += 2) b[i] = 0x0d;
    expect(carve(b, () => b.length)).toEqual([]); expect(performance.now() - t).toBeLessThan(3000);
  });
});
