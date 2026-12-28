import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { analyse } from "../src/core/analyse";
import { deriveSync } from "../src/core/derive";
import { sha256 } from "../src/core/hash";
import { applyPatches, fromPatchFile, invert, peChecksum, repairs, replaceAll, toPatchFile, type Patch } from "../src/core/patch";

const corpus = (n: string) => new Uint8Array(readFileSync(new URL(`./corpus/${n}`, import.meta.url)));
const ascii = (s: string) => new TextEncoder().encode(s);
const text = (b: Uint8Array) => new TextDecoder("latin1").decode(b);
const damaged = (b: Uint8Array) => analyse(b).findings.some((f) => f.title.endsWith("looks damaged"));

describe("patches", () => {
  const base = ascii("kestrel field unit");
  test("replace, insert and delete, in order, on a copy", () => {
    const ps: Patch[] = [{ at: 0, before: [0x6b], after: [0x4b] }, { at: 7, before: [], after: [...ascii("-7")] }, { at: 9, before: [...ascii(" field")], after: [] }];
    expect(text(applyPatches(base, ps))).toBe("Kestrel-7 unit"); expect(text(base)).toBe("kestrel field unit");
  });
  test("a patch whose before bytes do not match refuses, rather than corrupting", () => expect(() => applyPatches(base, [{ at: 0, before: [0x41], after: [0x42] }])).toThrow(/expected 41 at 0x0, found 6B/));
  test("undoing is applying the inverses in reverse", () => {
    const ps: Patch[] = [{ at: 2, before: [0x73], after: [0x53, 0x53] }, { at: 0, before: [0x6b, 0x65], after: [] }], edited = applyPatches(base, ps);
    expect(applyPatches(edited, ps.map(invert).reverse())).toEqual(base);
  });
  test("an edited layer is a derivation of its parent, so it replays", () => {
    const d = { op: "patch", patches: [{ at: 0, before: [0x6b], after: [0x4b] }], start: 0, end: base.length } as const;
    expect(text(deriveSync(base, d))).toBe("Kestrel field unit"); expect(text(base)).toBe("kestrel field unit");
  });
  test("search and replace makes one patch per match, text in either case, hex exactly", () => {
    const r = replaceAll(ascii("Relay relay RELAY"), "relay", ascii("node"));
    expect(text(applyPatches(ascii("Relay relay RELAY"), r))).toBe("node node node");
    // Patches apply in turn, so each one's offset allows for the bytes the ones before it removed.
    expect(r).toEqual([0, 5, 10].map((at, i) => ({ at, before: [...ascii(["Relay", "relay", "RELAY"][i])], after: [...ascii("node")], why: "Replace “relay”" })));
    expect(replaceAll(ascii("abAB"), "41 42", [0x58])).toEqual([{ at: 2, before: [0x41, 0x42], after: [0x58], why: "Replace “41 42”" }]);
  });
  test("a patch file is tied to the file it was made for", () => {
    const ps: Patch[] = [{ at: 0, before: [0x6b], after: [0x4b] }], f = toPatchFile(base, ps, "notes.txt");
    expect(JSON.parse(f)).toMatchObject({ tool: "Assay", kind: "patch", base: { name: "notes.txt", sha256: sha256(base) }, result: { sha256: sha256(applyPatches(base, ps)) } });
    expect(fromPatchFile(f, base)).toEqual(ps);
    expect(() => fromPatchFile(f, ascii("another file entirely"))).toThrow(/made for notes\.txt/);
  });
});

describe("checksum repair", () => {
  test("the PE checksum matches pefile's", () => expect(peChecksum(corpus("suspicious.exe"), analyse(corpus("suspicious.exe")).parts[0])).toBe(0xbcf9));
  test.each([["comment.png", (b: Uint8Array) => { b[b.length >> 1] ^= 1; }], ["classes.dex", (b: Uint8Array) => { b[0x75] ^= 1; }],
    ["firmware.uimage", (b: Uint8Array) => { b[0x40 + 20] ^= 1; }], ["gpt.img", (b: Uint8Array) => { b[512 + 40] ^= 1; }]] as const)("%s: an edit breaks its checksums, and the repair fixes them", (f, edit) => {
    const b = corpus(f).slice(); edit(b);
    expect(damaged(b)).toBe(true);
    const fix = repairs(b, analyse(b));
    expect(fix.length).toBeGreaterThan(0); for (const p of fix) expect(p.why).toMatch(/checksum|signature|CRC/i);
    expect(damaged(applyPatches(b, fix))).toBe(false);
  });
  test("a PE checksum is repaired only when one is set", () => {
    const b = corpus("suspicious.exe"), a = analyse(b);
    expect(repairs(b, a)).toEqual([]);
    const set = b.slice(), at = 0x98 + 64; set[at] = 1;
    const fix = repairs(set, analyse(set));
    expect(fix).toEqual([{ at, before: [1, 0, 0, 0], after: [0xf9, 0xbc, 0, 0], why: "PE header checksum" }]);
  });
  test("an intact file needs nothing", () => { for (const f of ["comment.png", "classes.dex", "firmware.uimage", "gpt.img"]) expect(repairs(corpus(f), analyse(corpus(f)))).toEqual([]); });
});
