import { readFileSync } from "node:fs";
import { gzipSync } from "fflate";
import { describe, expect, test } from "vitest";
import { analyse } from "../src/core/analyse";
import { bruteXor, caesar, cribXor, decodeAs, findFlags, solve } from "../src/core/ctf";
import { findAll, isHexPattern, parsePattern, transform } from "../src/core/decode";
import { deriveSync, explain } from "../src/core/derive";
import { decodeImage } from "../src/core/image";
import { spectrogram } from "../src/core/spectrum";
import type { Part } from "../src/core/types";

const corpus = (n: string) => new Uint8Array(readFileSync(new URL(`./corpus/${n}`, import.meta.url)));
const specimen = (n: string) => new Uint8Array(readFileSync(new URL(`../public/specimens/${n}`, import.meta.url)));
const ascii = (s: string) => new TextEncoder().encode(s);
const text = (b: Uint8Array) => new TextDecoder("latin1").decode(b);
const fields = (p: Part) => Object.fromEntries((p.fields ?? []).map((f) => [f.name, f.value]));
const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const hexOf = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const rot13 = (s: string) => s.replace(/[a-z]/gi, (c) => String.fromCharCode(((c.charCodeAt(0) & 31) + 12) % 26 + (c.charCodeAt(0) & 96) + 1));
const SECRET = "the relay keeps its notes here. flag{chained_decoders_work} and nothing else.";

describe("decoders", () => {
  test.each([
    ["base32", "MZWGCZ33MJQXGZJTGJ6Q===="], ["base32", "mzwgcz33mjqxgzjtgj6q"], ["base85", "<~Ao(mgHX^E)AMZ)i~>"], ["base85", "Ao(mgHX^E)AMZ)i"],
    ["hex", "66 6c 61 67 7b 62 61 73 65 33 32 7d"], ["hex", "0x66,0x6c,0x61,0x67,0x7b,0x62,0x61,0x73,0x65,0x33,0x32,0x7d"], ["binary", "01100110 01101100 01100001 01100111 01111011 01100010 01100001 01110011 01100101 00110011 00110010 01111101"],
    ["url", "%66%6C%61%67%7Bbase32%7D"],
  ] as const)("%s: %s", (codec, input) => expect(text(decodeAs(codec, ascii(input)))).toBe("flag{base32}"));
  test("base85 decodes to the bytes it encodes", () => expect(text(decodeAs("base85", ascii("<~87cURD]i,\"Ebo7~>")))).toBe("Hello World"));
  test("ROT47 and reversal undo themselves", () => { const s = ascii("flag{rot_47_and_back}"); expect(decodeAs("rot47", decodeAs("rot47", s))).toEqual(s); expect(decodeAs("reverse", decodeAs("reverse", s))).toEqual(s); });
  test("bad input is refused with a reason, not half decoded", () => { expect(() => decodeAs("hex", ascii("6g6c"))).toThrow(/hex/); expect(() => decodeAs("binary", ascii("0101 01"))).toThrow(/multiple of 8/); });
  test("every decoder is a layer operation that explains itself and replays", () => {
    const b = ascii("SGVsbG8=XX MZWGCZ33"), d = { op: "decode", codec: "base32", start: 11, end: 19 } as const;
    expect(text(deriveSync(b, d))).toBe("flag{"); expect(explain(d)).toBe("base32 decoding of bytes 0xB to 0x13");
    expect(explain({ op: "rot", n: 13, start: 0, end: 4 })).toBe("ROT13 of bytes 0x0 to 0x4");
  });
});

describe("XOR", () => {
  test("Caesar shifts are ranked, and the English one wins", () => expect(caesar(ascii(rot13(SECRET)))[0]).toMatchObject({ n: 13 }));
  test("every single-byte key is tried, best first", () => { const b = transform(ascii(SECRET), 0, SECRET.length, "xor", [0x5a]); expect(bruteXor(b)[0]).toMatchObject({ key: 0x5a }); expect(text(bruteXor(b)[0].preview)).toMatch(/^the relay/); });
  test("a known piece of plaintext gives back a repeating key", () => {
    const fw = specimen("kestrel-fw.bin"), f = analyse(fw).findings.find((x) => x.action.do === "xor")!, r = cribXor(fw.subarray(f.start, f.end), ascii("relay.example.net"))!;
    expect(String.fromCharCode(...(r.key as number[]))).toBe("MAGPIE7!"); expect(r.complete).toBe(true);
  });
  test("a short crib gives the key bytes it covers, and marks the rest unknown", () => {
    const b = transform(ascii(SECRET), 0, SECRET.length, "xor", ascii("LONGKEY") as unknown as number[]), r = cribXor(b, ascii("flag{"))!;
    expect(r.key.length).toBe(7); expect(r.complete).toBe(false); expect(r.key.filter((k) => k === null).length).toBe(2);
  });
});

describe("flags and solving", () => {
  test("flag-shaped strings are found where they are", () => {
    const b = ascii("noise ... CTF{first_one} more picoCTF{second} and HTB{third_1} but not code{x} or struct foo{int a;}");
    expect(findFlags(b).map((f) => [f.text, f.at])).toEqual([["CTF{first_one}", 10], ["picoCTF{second}", 30], ["HTB{third_1}", 50]]);
  });
  test("flags become findings", () => expect(analyse(ascii(`log line\n${SECRET}\n`)).findings.find((f) => f.method === "Flag pattern")?.title).toBe("Flag: flag{chained_decoders_work}"));
  test("a chain of encodings is unwound to the flag, and the steps replay", () => {
    const layered = ascii(b64(gzipSync(ascii(hexOf(ascii(rot13(SECRET)))))));
    const r = solve(layered)!;
    expect(r.flag).toBe("flag{chained_decoders_work}");
    expect(r.steps.map((s) => s.name)).toEqual(["base64", "gzip", "hex", "ROT13"]);
    expect(text(r.steps.reduce((b, s) => deriveSync(b, s.from), layered))).toContain(r.flag);
  });
  test("data with no flag in reach gives up within its time", () => { let s = 9; const b = Uint8Array.from({ length: 50_000 }, () => (s = (s * 1103515245 + 12345) >>> 0) >>> 24), t = performance.now(); expect(solve(b, { millis: 800 })).toBeNull(); expect(performance.now() - t).toBeLessThan(2000); });
});

describe("images", () => {
  test("PNG and BMP decode to the same pixels", () => { const a = decodeImage(corpus("lsb.png")), b = decodeImage(corpus("lsb.bmp")); expect([a.width, a.height, a.channels]).toEqual([64, 48, 3]); expect(b.pixels).toEqual(a.pixels); });
  test.each(["lsb.png", "lsb.bmp"])("%s: a message in the lowest bits is found and opens as a layer", (f) => {
    const b = corpus(f), x = analyse(b).findings.find((y) => y.title === "Hidden in the lowest bits")!;
    expect(x.detail).toMatch(/flag\{lsb_in_the_low_bits\}/);
    const step = (x.action as { do: "chain"; steps: { from: Parameters<typeof deriveSync>[1] }[] }).steps[0];
    expect(text(deriveSync(b, step.from))).toMatch(/^flag\{lsb_in_the_low_bits\}/);
  });
  test("ordinary pictures have nothing in their lowest bits", () => { for (const f of ["image.gif", "photo.jpg", "comment.png"]) expect(analyse(corpus(f)).findings.find((y) => y.title === "Hidden in the lowest bits")).toBeUndefined(); expect(analyse(specimen("agate.bmp")).findings.find((y) => y.title === "Hidden in the lowest bits")).toBeUndefined(); });
  test("EXIF: camera, software, time and place", () => expect(fields(analyse(corpus("exif.jpg")).parts[0])).toMatchObject({ Camera: "Kestrel Optics KO-7", Software: "assay corpus", Taken: "2026-11-01 12:00:00", GPS: "51.5000, -0.1275" }));
  test("PNG text chunks, plain and compressed", () => {
    const a = analyse(corpus("comment.png"));
    expect(fields(a.parts[0])).toMatchObject({ "Text: Comment": "flag{text_chunk}", "Text: Author": "assay corpus" });
    expect(a.findings.map((f) => f.title)).toContain("Flag: flag{text_chunk}");
  });
});

describe("sound", () => {
  test("a pure tone peaks in its own frequency band", () => {
    const rate = 8000, s = Float32Array.from({ length: rate }, (_, i) => Math.sin((2 * Math.PI * 1000 * i) / rate)), g = spectrogram(s, rate, 512, 40);
    const col = g.data.subarray(20 * g.bins, 21 * g.bins), peak = col.indexOf(Math.max(...col));
    expect(Math.abs(peak - 64)).toBeLessThanOrEqual(1); expect(g.maxHz).toBe(4000);
  });
});

describe("search", () => {
  test("hex patterns match exactly; text matches either case", () => {
    const b = ascii("abAB");
    expect(isHexPattern("41 42")).toBe(true); expect(isHexPattern("AB")).toBe(false);
    expect(findAll(b, parsePattern("41 42")!, 20_000, false)).toEqual([2]); expect(findAll(b, parsePattern("ab")!)).toEqual([0, 2]);
  });
});
