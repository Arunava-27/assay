import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { analyse } from "../src/core/analyse";
import { diff } from "../src/core/diff";
import { related } from "../src/core/related";

const corpus = (n: string) => new Uint8Array(readFileSync(new URL(`./corpus/${n}`, import.meta.url)));
const specimen = (n: string) => new Uint8Array(readFileSync(new URL(`../public/specimens/${n}`, import.meta.url)));

describe("comparing", () => {
  const a = corpus("suspicious.exe"), b = a.slice();
  b[0x401] ^= 1; b[0x402] ^= 1; b[0x980] = 0x41; // two bytes of code, one of data
  test("changed bytes, as runs", () => {
    const d = diff(a, b);
    expect(d).toMatchObject({ same: false, changed: 3, extra: 0 }); expect(d.runs).toEqual([{ start: 0x401, end: 0x403 }, { start: 0x980, end: 0x981 }]);
  });
  test("sections that changed, and those that did not", () => expect(diff(a, b, analyse(a), analyse(b)).sections).toEqual([
    { name: ".text", status: "changed" }, { name: ".rdata", status: "changed" }, { name: ".rsrc", status: "same" }]));
  test("a longer copy: the extra bytes, and what is shared at each end", () => {
    const longer = new Uint8Array(a.length + 10); longer.set(a); longer.fill(7, a.length);
    expect(diff(a, longer)).toMatchObject({ same: false, changed: 0, extra: 10, prefix: a.length });
  });
  test("an insertion: the shared start and end are found, so the change is not everything after it", () => {
    const ins = new Uint8Array(a.length + 4); ins.set(a.subarray(0, 0x500)); ins.set([1, 2, 3, 4], 0x500); ins.set(a.subarray(0x500), 0x504);
    expect(diff(a, ins)).toMatchObject({ prefix: 0x500, suffix: a.length - 0x500, extra: 4 });
  });
  test("identical files", () => expect(diff(a, a.slice())).toMatchObject({ same: true, changed: 0, runs: [] }));
});

describe("context", () => {
  test("where a byte sits, its address, and what points at it", () => {
    const b = corpus("suspicious.exe"), at = new TextDecoder("latin1").decode(b).indexOf("http://update"), r = related(analyse(b), at, at + "http://update.kestrel-relay.example/payload.bin".length);
    expect(r.path).toEqual(["Windows executable", ".rdata"]); expect(r.address).toEqual({ addr: 0x140002000 + at - 0x600, section: ".rdata" });
    expect(r.indicators.map((x) => x.kind)).toEqual(["URL", "Domain"]);
  });
  test("findings and objects found inside, for a stretch of firmware", () => {
    const fw = specimen("kestrel-fw.bin"), a = analyse(fw); a.nested = [{ name: "rootfs.bin", from: { op: "inflate", format: "gzip", start: 0x20000, end: 0x68e95 }, size: 760000, format: "Unknown container", findings: 3, sha256: "", children: [] }];
    const r = related(a, 0x20010, 0x20011);
    expect(r.path).toEqual(["gzip stream"]); expect(r.findings.map((f) => f.title)).toEqual(["gzip stream"]); expect(r.nested.map((n) => n.name)).toEqual(["rootfs.bin"]);
  });
});
