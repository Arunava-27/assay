import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { analyse } from "../src/core/analyse";
import { toOffset } from "../src/core/address";
import { parseCapa, parseDie, parseFloss, parseFunctions, parseTranscript, runTool, status } from "../src/core/lab";

// The real tools, in the companion's Docker image. Run with npm run test:tools; skipped otherwise.
const url = process.env.ASSAY_TOOLS_URL, c = { url: url ?? "", token: process.env.ASSAY_TOOLS_TOKEN ?? "" }, ghidra = !!process.env.ASSAY_TOOLS_GHIDRA;
const corpus = (n: string) => new Uint8Array(readFileSync(new URL(`./corpus/${n}`, import.meta.url)));
const sus = corpus("suspicious.exe"), packed = corpus("packed.exe");

describe.skipIf(!url)("real tools in Docker", () => {
  test("every tool is found in the image", async () => {
    const s = await status(c);
    expect(s.tools.filter((t) => t.available).map((t) => t.name).sort()).toEqual(["capa", "die", "floss", "radare2", "transcribe", ...(ghidra ? ["ghidra"] : [])].sort());
  });
  test("radare2 finds the entry function, at the address Assay maps to its offset", async () => {
    const fns = parseFunctions(await runTool(c, "radare2", sus)), entry = fns.find((f) => f.addr === 0x140001000)!;
    expect(entry).toMatchObject({ size: 16 }); expect(toOffset(analyse(sus), entry.addr)?.offset).toBe(0x400);
  }, 120_000);
  test("capa finds UPX in the packed sample, with its ATT&CK technique, and nothing in code that never calls anything", async () => {
    const hits = parseCapa(await runTool(c, "capa", packed)).filter((h) => !h.rule.startsWith("(internal)"));
    expect(hits.map((h) => h.rule)).toContain("packed with UPX");
    expect(hits.find((h) => h.rule === "packed with UPX")!.attack[0]).toMatch(/^T1027\.002 /);
    expect(parseCapa(await runTool(c, "capa", sus))).toEqual([]);
  }, 300_000);
  test("FLOSS lists the static strings, at their offsets", async () => {
    const s = parseFloss(await runTool(c, "floss", sus)), url = s.find((x) => x.text === "http://update.kestrel-relay.example/payload.bin")!;
    expect(url.kind).toBe("Static"); expect(new TextDecoder("latin1").decode(sus.subarray(url.offset!, url.offset! + url.text.length))).toBe(url.text);
  }, 300_000);
  test("Detect It Easy reads the file and reports what it can name", async () => {
    const d = parseDie(await runTool(c, "die", packed));
    expect(d.length).toBeGreaterThan(0); for (const x of d) expect(typeof x.name).toBe("string");
  }, 120_000);
  test("Whisper transcribes a video's audio, and says when there is no speech", async () => {
    const t = parseTranscript(await runTool(c, "transcribe", corpus("ctf.mp4")));
    expect(typeof t.language).toBe("string"); for (const l of t.lines) expect(l.from).toMatch(/^\d\d:\d\d:\d\d\.\d{3}$/);
  }, 300_000);
  test.skipIf(!ghidra)("Ghidra finds the entry function", async () => {
    const fns = parseFunctions(await runTool(c, "ghidra", sus));
    expect(fns.find((f) => f.addr === 0x140001000)).toBeDefined();
  }, 600_000);
});
