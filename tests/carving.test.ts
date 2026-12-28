import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { unzipSync } from "fflate";
import { describe, expect, test } from "vitest";
import { analyse } from "../src/core/analyse";
import { carveBundle, carvedFiles } from "../src/core/carving";
import { entropyBlocks } from "../src/core/stats";
import { pick, place, plan, type Lens } from "../src/core/layout";
import { nameCheck } from "../src/core/signatures";

const specimen = (n: string) => new Uint8Array(readFileSync(new URL(`../public/specimens/${n}`, import.meta.url)));
const corpus = (n: string) => new Uint8Array(readFileSync(new URL(`./corpus/${n}`, import.meta.url)));
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

describe("signature validation", () => {
  const falseStart = (b: Uint8Array) => analyse(b).findings.find((f) => f.title.startsWith("Starts like"));
  test("a GIF header with nothing valid behind it", () => {
    const b = corpus("image.gif").slice(); b.fill(0, 6, 10);
    const f = falseStart(b)!;
    expect(f.title).toBe("Starts like a GIF image, but is not one"); expect(f.detail).toMatch(/^The signature is there, but the structure after it does not parse/);
  });
  test("short, common signatures are not reported, so text starting with MZ is left alone", () => {
    expect(falseStart(new TextEncoder().encode("MZ is a fine name for a dog. ".repeat(20)))).toBeUndefined();
  });
  test("real files are not reported", () => { for (const f of ["image.gif", "doc.pdf", "tiny.macho", "capture.pcap"]) expect(falseStart(corpus(f))).toBeUndefined(); });
  test("a name that promises one format for another's content", () => {
    expect(nameCheck("photo.jpg", analyse(corpus("appended.png")))?.title).toBe("Named .jpg, but it is a PNG image");
    expect(nameCheck("update.exe", analyse(corpus("image.gif")))?.title).toBe("Named .exe, but it is a GIF image");
    expect(nameCheck("image.png", analyse(new Uint8Array(4000).fill(7)))?.title).toBe("Named .png, but Assay does not recognise it as a PNG image");
  });
  test("names that fit, and names that promise nothing, raise nothing", () => {
    expect(nameCheck("report.docx", analyse(corpus("report.docx")))).toBeNull();
    expect(nameCheck("archive.zip", analyse(corpus("report.docx")))).toBeNull(); // a Word document is a ZIP archive too
    expect(nameCheck("PHOTO.JPEG", analyse(corpus("photo.jpg")))).toBeNull();
    expect(nameCheck("notes.txt", analyse(corpus("image.gif")))).toBeNull();
    expect(nameCheck("no-extension", analyse(corpus("image.gif")))).toBeNull();
  });
});

describe("carving", () => {
  const fw = specimen("kestrel-fw.bin"), files = carvedFiles(fw, analyse(fw));
  test("each embedded file is carved, named by its format, and checked by reading it again on its own", () => {
    const carved = files.filter((f) => f.entry.kind === "carved");
    expect(carved.map((f) => f.entry.path)).toEqual(["carved/0x020000 gzip stream.gz", "carved/0x0B1000 WAV audio.wav", "carved/0x0D6400 PNG image.png"]);
    for (const f of carved) { expect(f.entry.verified).toBe(true); expect(f.entry.sha256).toBe(sha(f.bytes)); expect(f.bytes).toEqual(fw.slice(f.entry.start, f.entry.end)); }
    expect(carved[2].entry.verification).toBe("Read again on its own, it is a complete PNG image.");
    expect(carved[0].entry.verification).toMatch(/length was estimated/);
  });
  test("objects found inside are exported too, with the record that rebuilds them, re-extracted to the same hash", () => {
    const x = files.find((f) => f.entry.kind === "extracted")!;
    expect(x.entry.path).toBe("extracted/0x020000 rootfs.bin"); expect(x.entry.from).toMatchObject({ op: "inflate", format: "gzip" });
    expect(x.entry.verified).toBe(true); expect(x.entry.verification).toBe("Extracted again, it has the same SHA-256 as when it was found.");
  });
  test("a file that is all one format has nothing to carve", () => expect(carvedFiles(specimen("agate.bmp"), analyse(specimen("agate.bmp")))).toEqual([]));
  test("the bundle is a ZIP of the files and a manifest, and every file matches the manifest's hash", () => {
    const z = unzipSync(carveBundle(fw, analyse(fw), "kestrel-fw.bin")), manifest = JSON.parse(new TextDecoder().decode(z["manifest.json"]));
    expect(manifest.source).toMatchObject({ name: "kestrel-fw.bin", sha256: sha(fw), size: fw.length });
    expect(manifest.files.length).toBe(files.length);
    for (const e of manifest.files) expect(sha(z[e.path])).toBe(e.sha256);
    expect(new TextDecoder().decode(z["MANIFEST.md"])).toMatch(/^# Carved from kestrel-fw\.bin/);
  });
  test("a carved file that does not stand on its own says so", () => {
    const b = corpus("cut.gif"), padded = new Uint8Array(b.length + 600); padded.set(b, 600);
    const f = carvedFiles(padded, analyse(padded)).find((x) => x.entry.kind === "carved")!;
    expect(f.entry.verified).toBe(false); expect(f.entry.verification).toMatch(/^Read again on its own, it is a GIF image, but damaged: It is cut short/);
  });
});

describe("entropy lens", () => {
  test.each(["map", "rows", "trace", "entropy"] as Lens[])("%s: placing then picking returns the same byte", (l) => {
    let s = 1; const bytes = Uint8Array.from({ length: 5000 }, (_, i) => (i < 2500 ? i % 7 : (s = (s * 1103515245 + 12345) >>> 0) >>> 24));
    const p = plan(bytes, 48, 5), out = new Float32Array(3);
    p.blocks = entropyBlocks(bytes);
    for (let i = 0; i < p.n; i++) { place(l, p, i, out); expect(pick(l, p, out[0], out[1])).toBe(i); }
  });
  test("height follows the window's randomness", () => {
    let s = 1; const bytes = Uint8Array.from({ length: 8192 }, (_, i) => (i < 4096 ? 0 : (s = (s * 1103515245 + 12345) >>> 0) >>> 24));
    const p = plan(bytes, 64, 0), out = new Float32Array(3), y = (i: number) => (place("entropy", p, i, out), out[1]);
    p.blocks = entropyBlocks(bytes);
    expect(y(100)).toBeLessThan(y(8000)); expect(y(100)).toBeCloseTo(-0.92, 2); expect(y(8000)).toBeGreaterThan(0.8);
  });
});
