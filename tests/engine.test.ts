import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { analyse } from "../src/core/analyse";
import { derive, explain, type Derivation } from "../src/core/derive";
import { crc32, sameBytes, sha256 } from "../src/core/hash";
import { Jobs, type Port } from "../src/core/jobs";

const load = (n: string) => new Uint8Array(readFileSync(new URL(`../public/specimens/${n}`, import.meta.url)));
const ascii = (s: string) => new TextEncoder().encode(s);
const random = (n: number, seed = 0x9e3779b9) => { let s = seed; return Uint8Array.from({ length: n }, () => { s ^= s << 13; s ^= s >>> 17; s ^= s << 5; return (s >>> 11) & 255; }); };
const nodeSha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

describe("identity", () => {
  test("SHA-256 agrees with Node at every padding boundary", () => {
    for (const n of [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000]) { const b = random(n, n + 1); expect(sha256(b)).toBe(nodeSha(b)); }
  });
  test("SHA-256 of a whole specimen", () => { const b = load("kestrel-fw.bin"); expect(sha256(b)).toBe(nodeSha(b)); });
  test("SHA-256 of a view into a larger buffer covers only the view", () => { const b = random(500); expect(sha256(b.subarray(100, 300))).toBe(nodeSha(b.slice(100, 300))); });
  test("CRC-32 check value", () => expect(crc32(ascii("123456789"))).toBe(0xcbf43926));
  test("files that differ in one byte are not the same", () => {
    const a = new Uint8Array(1 << 20).fill(7), b = a.slice(); b[1] = 9;
    expect(sameBytes(a, a.slice())).toBe(true);
    expect(sameBytes(a, b)).toBe(false);
    expect(sameBytes(a, a.subarray(1))).toBe(false);
  });
});

/** A stored (uncompressed) ZIP archive, written by hand so the test controls every byte. */
function zipOf(files: [string, string][]): Uint8Array {
  const out: number[] = [], dir: number[] = [], u16 = (a: number[], v: number) => a.push(v & 255, (v >> 8) & 255), u32 = (a: number[], v: number) => { u16(a, v & 0xffff); u16(a, v >>> 16); };
  for (const [name, text] of files) {
    const at = out.length, nm = ascii(name), data = ascii(text), c = crc32(data);
    u32(out, 0x04034b50); for (const v of [20, 0, 0, 0, 0]) u16(out, v); u32(out, c); u32(out, data.length); u32(out, data.length); u16(out, nm.length); u16(out, 0); out.push(...nm, ...data);
    u32(dir, 0x02014b50); for (const v of [20, 20, 0, 0, 0, 0]) u16(dir, v); u32(dir, c); u32(dir, data.length); u32(dir, data.length); for (const v of [nm.length, 0, 0, 0, 0]) u16(dir, v); u32(dir, 0); u32(dir, at); dir.push(...nm);
  }
  const cd = out.length; out.push(...dir); u32(out, 0x06054b50); for (const v of [0, 0, files.length, files.length]) u16(out, v); u32(out, dir.length); u32(out, cd); u16(out, 0);
  return Uint8Array.from(out);
}
const damage = (b: Uint8Array) => analyse(b).findings.find((f) => f.title.endsWith("looks damaged"));

describe("evidence", () => {
  const fw = analyse(load("kestrel-fw.bin")), by = (t: string) => fw.findings.find((f) => f.title === t)!;
  test("every finding says how it was found and how sure it is", () => {
    for (const f of fw.findings) { expect(["high", "medium", "low"]).toContain(f.confidence); expect(f.method).toBeTruthy(); expect(f.evidence.length).toBeGreaterThan(10); }
  });
  test("a structure whose checksums all match is high confidence", () => { expect(by("PNG image").confidence).toBe("high"); expect(by("PNG image").evidence).toMatch(/All \d+ chunk checksums match/); });
  test("a recovered key says how readable it makes the bytes", () => { const x = by("Hidden with a repeating key"); expect(x.confidence).toBe("high"); expect(x.evidence).toMatch(/\b(99|100)% of the bytes are readable/); });
  test("a gzip stream's length is reported as an estimate", () => { expect(by("gzip stream").confidence).toBe("medium"); expect(by("gzip stream").evidence).toMatch(/estimated/); });
  test("findings about a parsed part point at it", () => expect(by("WAV audio").part).toBe(fw.parts.find((p) => p.name === "WAV audio")!.id));
  test("analysis reports each module, in the order it ran", () => {
    const seen: string[] = [], a = analyse(load("bells.wav"), (s) => seen.push(s));
    expect(seen).toEqual(["Material", "Formats", "Hidden layers"]);
    expect(a.modules.map((m) => [m.name, m.status])).toEqual([["Material", "done"], ["Formats", "done"], ["Hidden layers", "done"]]);
  });
});

describe("damage", () => {
  test("intact specimens are not called damaged", () => { for (const f of ["courier", "agate.bmp", "bells.wav", "sightings.db", "kestrel-fw.bin"]) expect(damage(load(f))).toBeUndefined(); });
  test("a PNG with one changed byte fails its checksum", () => {
    const fw = load("kestrel-fw.bin"), p = analyse(fw).parts.find((x) => x.name === "PNG image")!, png = fw.slice(p.start, p.end);
    png[png.length >> 1] ^= 1;
    expect(damage(png)?.detail).toMatch(/^1 of \d+ chunk checksums do not match/);
  });
  test("a PNG cut short is still recognised, and called cut short", () => {
    const fw = load("kestrel-fw.bin"), p = analyse(fw).parts.find((x) => x.name === "PNG image")!, a = analyse(fw.slice(p.start, p.start + 3000));
    expect(a.format).toBe("PNG image"); expect(damage(fw.slice(p.start, p.start + 3000))?.detail).toMatch(/cut short/);
  });
  test.each([["bells.wav", 300_000], ["sightings.db", 200_000], ["agate.bmp", 600_000], ["courier", 800_000]])("%s cut to %i bytes is recognised and called cut short", (f, n) => {
    const b = load(f).slice(0, n), a = analyse(b);
    expect(a.parts.length).toBeGreaterThan(0); expect(damage(b)?.detail).toMatch(/cut short/);
  });
  test("a ZIP's end record is checked", () => {
    const z = zipOf([["notes.txt", "kestrel field notes, ".repeat(20)], ["key.txt", "MAGPIE7! ".repeat(10)]]), a = analyse(z);
    expect(a.format).toBe("ZIP archive"); expect(a.parts[0].check).toEqual({ ok: true, text: "The end record lists all 2 files." });
    expect(damage(z.slice(0, z.length - 22))?.detail).toMatch(/no end record/i);
  });
});

describe("provenance", () => {
  const fw = load("kestrel-fw.bin"), a = analyse(fw), at = (t: string) => a.findings.find((f) => f.title === t)!;
  test("replaying a recorded derivation reproduces the layer byte for byte", async () => {
    const d: Derivation = { op: "inflate", format: "gzip", start: at("gzip stream").start, end: at("gzip stream").end };
    const once = await derive(fw, d), again = await derive(fw, d);
    expect(once.length).toBe(760_000); expect(sha256(again)).toBe(sha256(once));
  });
  test("each operation does what its record says", async () => {
    expect(sameBytes(await derive(fw, { op: "cut", start: 10, end: 20 }), fw.slice(10, 20))).toBe(true);
    expect((await derive(fw, { op: "base64", start: at("Base64 text").start, end: at("Base64 text").end })).length).toBe(9000);
    const sealed = load("sealed.bin"), key = [...ascii("thin-section")];
    expect(new TextDecoder().decode((await derive(sealed, { op: "treat", treat: "xor", key, start: 0, end: 60 })))).toMatch(/^2026-11-01/);
  });
  test("deriving never changes the source", async () => {
    const before = sha256(fw);
    for (const d of [{ op: "cut", start: 0, end: 100 }, { op: "treat", treat: "not", key: [], start: 0, end: fw.length }, { op: "inflate", format: "gzip", start: at("gzip stream").start, end: at("gzip stream").end }] as Derivation[]) await derive(fw, d);
    expect(sha256(fw)).toBe(before);
  });
  test("a record reads as a sentence", () => {
    expect(explain({ op: "inflate", format: "gzip", start: 0x20000, end: 0x6e800 })).toBe("gzip decompression of bytes 0x20000 to 0x6E800");
    expect(explain({ op: "treat", treat: "xor", key: [...ascii("MAGPIE7!")], start: 0, end: 16 })).toBe("XOR with key “MAGPIE7!” over bytes 0x0 to 0x10");
    expect(explain({ op: "cut", start: 16, end: 32 })).toBe("copying out bytes 0x10 to 0x20");
    expect(explain({ op: "treat", treat: "not", key: [], start: 0, end: 4 })).toBe("inverting bytes 0x0 to 0x4");
    expect(explain({ op: "treat", treat: "rol", key: [3], start: 0, end: 4 })).toBe("rotating bytes 0x0 to 0x4 left by 3 bits");
    expect(explain({ op: "treat", treat: "add", key: [1, 2], start: 0, end: 4 })).toBe("adding key 01 02 to bytes 0x0 to 0x4");
    expect(explain({ op: "base64", start: 0, end: 8 })).toBe("base64 decoding of bytes 0x0 to 0x8");
  });
});

describe("analysis queue", () => {
  type Msg = { id: string; stage?: string; done?: boolean };
  class Fake implements Port { posted: { id: string }[] = []; dead = false; onmessage: ((e: { data: Msg }) => void) | null = null; postMessage(m: { id: string }) { this.posted.push(m); } terminate() { this.dead = true; } say(m: Msg) { this.onmessage?.({ data: m }); } }
  const setup = () => { const ports: Fake[] = [], got: Msg[] = [], q = new Jobs<{ id: string }, Msg>(() => { const p = new Fake(); ports.push(p); return p; }, (m) => !!m.done, (m) => got.push(m)); return { ports, got, q }; };
  test("runs one job at a time, in order, passing progress through", () => {
    const { ports, got, q } = setup();
    q.add({ id: "a" }); q.add({ id: "b" });
    expect(ports[0].posted.map((j) => j.id)).toEqual(["a"]);
    ports[0].say({ id: "a", stage: "Formats" }); ports[0].say({ id: "a", done: true });
    expect(got).toEqual([{ id: "a", stage: "Formats" }, { id: "a", done: true }]);
    expect(ports[0].posted.map((j) => j.id)).toEqual(["a", "b"]);
  });
  test("cancelling the running job stops its worker and starts the next on a fresh one", () => {
    const { ports, got, q } = setup();
    q.add({ id: "a" }); q.add({ id: "b" });
    expect(q.cancel("a")).toBe(true);
    expect(ports[0].dead).toBe(true); expect(ports[1].posted.map((j) => j.id)).toEqual(["b"]);
    ports[0].say({ id: "a", done: true });
    expect(got).toEqual([]);
  });
  test("a cancelled job that was still waiting never runs", () => {
    const { ports, q } = setup();
    q.add({ id: "a" }); q.add({ id: "b" }); expect(q.cancel("b")).toBe(true);
    ports[0].say({ id: "a", done: true });
    expect(ports[0].posted.map((j) => j.id)).toEqual(["a"]); expect(ports[0].dead).toBe(false);
  });
  test("cancelling a job that is not there does nothing", () => { const { q } = setup(); expect(q.cancel("zz")).toBe(false); });
});
