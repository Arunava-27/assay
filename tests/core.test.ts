import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { analyse } from "../src/core/analyse";
import { applyOp, findAll, fromBase64, guessXor, inflate, parsePattern, strings, transform } from "../src/core/decode";
import { curve, pick, place, plan, type Lens } from "../src/core/layout";
import { classify, entropyOf, findPeriod, histogram } from "../src/core/stats";

const load = (n: string) => new Uint8Array(readFileSync(new URL(`../public/specimens/${n}`, import.meta.url)));
const ascii = (s: string) => new TextEncoder().encode(s);
const text = (b: Uint8Array) => new TextDecoder("latin1").decode(b);
const random = (n: number) => { let s = 0x9e3779b9; return Uint8Array.from({ length: n }, () => { s ^= s << 13; s ^= s >>> 17; s ^= s << 5; return (s >>> 11) & 255; }); };

describe("layout", () => {
  test("the map curve visits every cell once and never jumps", () => {
    const { xy, inv } = curve(46, 30, 46 * 30);
    expect(new Set(inv).size).toBe(46 * 30);
    for (let d = 1; d < 46 * 30; d++) expect(Math.abs(xy[d * 2] - xy[d * 2 - 2]) + Math.abs(xy[d * 2 + 1] - xy[d * 2 - 1])).toBe(1);
  });
  test.each(["map", "rows"] as Lens[])("%s: placing then picking returns the same byte", (l) => {
    const p = plan(random(5000), 48, 5), out = new Float32Array(3);
    for (let i = 0; i < p.n; i++) { place(l, p, i, out); expect(pick(l, p, out[0], out[1])).toBe(i); }
  });
  test("files too large to draw whole are sampled evenly", () => { const p = plan(new Uint8Array(1000), 10, 0, 300); expect(p.stride).toBe(4); expect(p.n).toBe(250); });
});

describe("statistics", () => {
  test("entropy", () => { expect(entropyOf(histogram(new Uint8Array(100)))).toBe(0); expect(entropyOf(histogram(Uint8Array.from({ length: 256 }, (_, i) => i)))).toBeCloseTo(8); });
  test("classifies plain cases", () => {
    expect(classify(random(1024), 0, 1024)).toBe("dense");
    expect(classify(new Uint8Array(1024).fill(255), 0, 1024)).toBe("padding");
    expect(classify(ascii("the quick brown fox jumps over the lazy dog. ".repeat(20)), 0, 800)).toBe("text");
  });
  test("finds the row width of a real bitmap", () => { const b = load("agate.bmp"); expect(findPeriod(b, 54, b.length)?.width).toBe(2160); });
  test("random bytes have no period", () => expect(findPeriod(random(20000), 0, 20000)).toBeNull());
});

describe("decoding", () => {
  test("recovers unknown repeating keys", () => {
    const b = load("sealed.bin"), g = guessXor(b, 0, b.length)!;
    expect(String.fromCharCode(...g.key)).toBe("thin-section");
    expect(text(transform(b, 0, 60, "xor", g.key))).toMatch(/^2026-11-01/);
  });
  test("does not invent a key for random or plain data", () => {
    expect(guessXor(random(20000), 0, 20000)).toBeNull();
    const plain = ascii("nothing is hidden in this sentence, it is simply english. ".repeat(60));
    expect(guessXor(plain, 0, plain.length)).toBeNull();
  });
  test("byte operations invert", () => { for (let v = 0; v < 256; v++) { expect(applyOp(applyOp(v, "rol", 3), "rol", 5)).toBe(v); expect(applyOp(applyOp(v, "add", 200), "add", 56)).toBe(v); } });
  test("inflate tolerates trailing bytes, rejects garbage", async () => {
    const z = new Uint8Array(await new Response(new Blob(["mineral ".repeat(500)]).stream().pipeThrough(new CompressionStream("gzip"))).arrayBuffer());
    const more = new Uint8Array(z.length + 50); more.set(z);
    expect(text(await inflate(more, "gzip")).startsWith("mineral ")).toBe(true);
    await expect(inflate(random(100), "gzip")).rejects.toThrow();
  });
  test("base64 and patterns", () => {
    expect(text(fromBase64(ascii("-----BEGIN X-----\naGVs\nbG8=\n-----END X-----")))).toBe("hello");
    expect(parsePattern("de ad ?? ef")).toEqual([0xde, 0xad, null, 0xef]);
    expect(findAll(ascii("abcABC"), parsePattern("bc")!)).toEqual([1, 4]);
    expect(findAll(Uint8Array.of(1, 2, 3, 1, 9, 3), parsePattern("01 ?? 03")!)).toEqual([0, 3]);
    expect(strings(ascii("\x01\x02kestrel\x00w\0i\0d\0e\0s\0t\0r\0")).map((s) => s.text)).toEqual(["kestrel", "widestr"]);
  });
});

describe("whole specimens", () => {
  test.each([["courier", "ELF executable"], ["agate.bmp", "BMP image"], ["bells.wav", "WAV audio"], ["sightings.db", "SQLite database"]])("%s is recognised as %s", (f, format) => expect(analyse(load(f)).format).toBe(format));
  test("real x86-64 code is found where the ELF says it is", () => {
    const a = analyse(load("courier")), t = a.parts[0].children!.find((p) => p.name === ".text")!;
    const code = a.regions.filter((r) => r.kind === "code").reduce((s, r) => s + Math.max(0, Math.min(r.end, t.end) - Math.max(r.start, t.start)), 0);
    expect(code / (t.end - t.start)).toBeGreaterThan(0.9);
  });
  test("firmware: every hidden layer is found, at the right width and with the right key", () => {
    const a = analyse(load("kestrel-fw.bin")), titles = a.findings.map((f) => f.title);
    expect(a.parts.map((p) => p.name)).toEqual(["gzip stream", "WAV audio", "PNG image"]);
    const xor = a.findings.find((f) => f.action.do === "xor")!;
    expect(String.fromCharCode(...(xor.action as { key: number[] }).key)).toMatch(/^(MAGPIE7!)$/);
    expect(a.findings.filter((f) => f.action.do === "rows").map((f) => (f.action as { width: number }).width)).toEqual([960, 28]);
    expect(titles).toContain("Base64 text");
  });
  test("an empty and a tiny file do not crash", () => { expect(analyse(new Uint8Array(0)).regions).toEqual([]); expect(analyse(Uint8Array.of(1, 2, 3)).regions).toHaveLength(1); });
});
