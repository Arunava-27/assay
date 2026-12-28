import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { analyse } from "../src/core/analyse";
import { explore } from "../src/core/explore";
import { hashes } from "../src/core/hash";
import { suggest } from "../src/core/next";
import { reportJson, reportMarkdown, type ReportInput } from "../src/core/report";

const corpus = (n: string) => new Uint8Array(readFileSync(new URL(`./corpus/${n}`, import.meta.url)));
const specimen = (n: string) => new Uint8Array(readFileSync(new URL(`../public/specimens/${n}`, import.meta.url)));
const steps = (b: Uint8Array, limits?: Parameters<typeof explore>[2]) => { const a = analyse(b); a.nested = explore(b, a, limits); return suggest(a).map((s) => s.title); };

describe("next steps follow from what was found", () => {
  test("a program: its code, then the tools that read code", () => expect(steps(corpus("suspicious.exe"))).toEqual(expect.arrayContaining(["Disassemble the entry point", "Run capa and Ghidra in the Lab", "Turn the indicators into YARA rules"])));
  test("a packed program: run it where it can unpack, safely", () => expect(steps(corpus("packed.exe"))).toContain("Send it to a sandbox to unpack"));
  test("a damaged picture: repair its checksums", () => { const b = corpus("comment.png").slice(); b[b.length >> 1] ^= 1; expect(steps(b)[0]).toBe("Repair checksums"); });
  test("objects a limit stopped: open them", () => expect(steps(corpus("nested.zip"), { depth: 1 })).toContain("Open what the limits stopped"));
  test("firmware: export what is embedded in it", () => expect(steps(specimen("kestrel-fw.bin"))).toContain("Export carved files"));
  test("random-looking bytes with nothing recognised: try to unlock them", () => { let s = 3; const b = Uint8Array.from({ length: 40_000 }, () => (s = (s * 1103515245 + 12345) >>> 0) >>> 24); expect(steps(b)).toContain("Try to unlock the random-looking bytes"); });
  test("every step says why", () => { const a = analyse(corpus("suspicious.exe")); for (const s of suggest(a)) expect(s.why.length).toBeGreaterThan(20); });
});

describe("the report", () => {
  const b = corpus("suspicious.exe"), a = analyse(b); a.nested = explore(b, a);
  const input: ReportInput = { name: "suspicious.exe", size: b.length, hashes: hashes(b), analysis: a, chain: [{ name: "suspicious.exe", how: "Opened from disk.", sha256: hashes(b).sha256 }], marks: [{ name: "relay URL", start: 0x9a0, end: 0x9cf }],
    history: [{ at: Date.UTC(2026, 11, 29, 9, 30), text: "Opened suspicious.exe, 3.6 KB" }], next: suggest(a), edits: [], created: Date.UTC(2026, 11, 29, 10, 0) };
  const md = reportMarkdown(input);
  test("every section, in order", () => {
    const heads = [...md.matchAll(/^## (.+)$/gm)].map((m) => m[1]);
    expect(heads).toEqual(["Summary", "Findings", "Indicators", "Inside", "Provenance", "Marks", "History", "Next steps", "How it was analysed"]);
  });
  test("findings carry their confidence, method and evidence", () => expect(md).toMatch(/\*\*May inject code into other processes\*\* \(medium confidence, imports and strings\)\. ATT&CK T1055 \(Process Injection\)\.\n {2}Evidence: It imports VirtualAllocEx, WriteProcessMemory, CreateRemoteThread\./));
  test("it says what the report is not", () => expect(md).toMatch(/Nothing in this report comes from running the file/));
  test("the JSON holds the same facts, for tools", () => {
    const j = JSON.parse(reportJson(input));
    expect(j.file).toMatchObject({ name: "suspicious.exe", sha256: hashes(b).sha256, format: "Windows executable" });
    expect(j.findings.find((f: { title: string }) => f.title.startsWith("May inject")).evidence).toMatch(/VirtualAllocEx/);
    expect(j.indicators.some((x: { kind: string }) => x.kind === "URL")).toBe(true); expect(j.next.length).toBeGreaterThan(0);
  });
});

describe("large files stay responsive", () => {
  test("16 MB of mixed data is analysed in seconds, off the page's thread", () => {
    let s = 5; const b = new Uint8Array(16 << 20); for (let i = 0; i < b.length; i++) b[i] = i % 3 ? (s = (s * 1103515245 + 12345) >>> 0) >>> 24 : 0x41 + (i % 26);
    const t = performance.now(); analyse(b); expect(performance.now() - t).toBeLessThan(20_000);
  }, 30_000);
});
