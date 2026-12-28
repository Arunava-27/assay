import { readdirSync, readFileSync } from "node:fs";
import { createServer, request, type IncomingMessage } from "node:http";
import { tmpdir } from "node:os";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { start } from "../companion/assay-companion.mjs";
import { parseCape, parseCapa, parseDie, parseFloss, parseFunctions, parseTranscript, runTool, sandboxReport, status, submitSandbox } from "../src/core/lab";

const corpus = (n: string) => new Uint8Array(readFileSync(new URL(`./corpus/${n}`, import.meta.url)));
const stub = (name: string) => JSON.stringify(["node", new URL("./stubs/tool.mjs", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"), name]);
const ORIGIN = "http://127.0.0.1:4173";
let srv: { port: number; token: string; close(): Promise<void> }, cape: ReturnType<typeof createServer>, capeUrl = "", got: { path: string; body: number }[] = [];

beforeAll(async () => {
  cape = createServer((req: IncomingMessage, res) => {
    let n = 0; req.on("data", (c: Buffer) => (n += c.length)); req.on("end", () => {
      got.push({ path: req.url!, body: n });
      res.setHeader("content-type", "application/json");
      if (req.url === "/apiv2/tasks/create/file/") res.end(JSON.stringify({ error: false, data: { task_ids: [42] } }));
      else if (req.url === "/apiv2/tasks/view/42/") res.end(JSON.stringify({ error: false, data: { status: "reported" } }));
      else if (req.url === "/apiv2/tasks/get/report/42/json/") res.end(readFileSync(new URL("./corpus/sandbox-report.json", import.meta.url)));
      else { res.statusCode = 404; res.end("{}"); }
    });
  });
  await new Promise<void>((r) => cape.listen(0, "127.0.0.1", r));
  capeUrl = `http://127.0.0.1:${(cape.address() as { port: number }).port}`;
  srv = await start({ port: 0, token: "t0ken", quiet: true, timeout: 3000, maxBody: 1 << 20, sandbox: capeUrl,
    tools: { capa: JSON.parse(stub("capa")), floss: JSON.parse(stub("floss")), radare2: JSON.parse(stub("r2")), die: JSON.parse(stub("diec")), rizin: JSON.parse(stub("slow")), ghidra: JSON.parse(stub("broken")) } });
});
afterAll(async () => { await srv.close(); cape.close(); });
const url = () => `http://127.0.0.1:${srv.port}`, call = (path: string, init: RequestInit & { headers?: Record<string, string> } = {}) => fetch(url() + path, { ...init, headers: { origin: ORIGIN, authorization: "Bearer t0ken", ...init.headers } });

describe("the companion only answers Assay", () => {
  test("no token, no answer", async () => expect((await call("/status", { headers: { authorization: "" } })).status).toBe(401));
  test("a wrong token, no answer", async () => expect((await call("/status", { headers: { authorization: "Bearer guess" } })).status).toBe(401));
  test("another website is refused, even with the token", async () => expect((await call("/status", { headers: { origin: "https://evil.example" } })).status).toBe(403));
  test("a request for another host name is refused, which stops DNS rebinding", async () => {
    const r = await new Promise<number>((done) => { const req = request({ host: "127.0.0.1", port: srv.port, path: "/status", headers: { host: `evil.example:${srv.port}`, origin: ORIGIN, authorization: "Bearer t0ken" } }, (res: { statusCode: number }) => done(res.statusCode)); req.end(); });
    expect(r).toBe(403);
  });
  test("the CORS answer names Assay, never everyone", async () => { const r = await call("/status", { method: "OPTIONS" }); expect(r.headers.get("access-control-allow-origin")).toBe(ORIGIN); });
  test("it reports its tools and its sandbox", async () => {
    const s = await status({ url: url(), token: "t0ken" });
    expect(s.tools.filter((t) => t.available).map((t) => t.name).sort()).toEqual(["capa", "die", "floss", "ghidra", "radare2", "rizin"]); // no stand-in for Whisper here
    expect(s.sandbox).toEqual({ configured: true, host: new URL(capeUrl).host });
  });
});

describe("tools run on a copy, and their output comes back", () => {
  const c = () => ({ url: url(), token: "t0ken" }), sus = corpus("suspicious.exe");
  test("capa: capabilities with ATT&CK and where they match", async () => {
    const r = await runTool(c(), "capa", sus);
    expect(parseCapa(r)).toEqual([{ rule: "inject thread", namespace: "host-interaction/process/inject", attack: ["T1055 Process Injection"], mbc: ["E1055 Process Injection"], addresses: [0x140001000, 0x140001010] },
      { rule: "check for debugger via API", namespace: "anti-analysis/anti-debugging/debugger-detection", attack: [], mbc: ["B0001 Debugger Detection"], addresses: [0x140001000] }]);
  });
  test("FLOSS: decoded and stack strings, with where they came from", async () => expect(parseFloss(await runTool(c(), "floss", sus))).toEqual([
    { kind: "Decoded", text: "http://second.stage.example/x", addr: 0x140003000 }, { kind: "Stack", text: "cmd.exe /c whoami", addr: 0x140001000 }, { kind: "Static", text: "kestrel-relay", offset: 0x980 }]));
  test("radare2: functions, past the warnings it prints first, in either field naming", async () => expect(parseFunctions(await runTool(c(), "radare2", sus))).toEqual([{ name: "entry0", addr: 0x140001000, size: 16 }, { name: "fcn.tls_callback", addr: 0x140001010, size: 1 }]));
  test("Detect It Easy: what built or packed it, given the file's exact bytes", async () => {
    const r = await runTool(c(), "die", sus) as { size: number; head: string };
    expect(parseDie(r)).toEqual([{ type: "Packer", name: "UPX", version: "4.0" }, { type: "Linker", name: "Microsoft Linker", version: "14.0" }]);
    expect([r.size, r.head]).toEqual([sus.length, "MZ"]);
  });
  test("a tool that hangs is stopped at the time limit", async () => { const t = performance.now(); await expect(runTool(c(), "rizin", sus)).rejects.toThrow(/time limit/); expect(performance.now() - t).toBeLessThan(6000); });
  test("a tool that fails says why", async () => await expect(runTool(c(), "ghidra", sus)).rejects.toThrow(/could not read the input/));
  test("a file over the size limit is refused before anything runs", async () => await expect(runTool(c(), "capa", new Uint8Array(2 << 20))).rejects.toThrow(/too large/));
  test("an unknown tool name is refused", async () => expect((await call("/run/rm", { method: "POST", body: new Uint8Array(4) })).status).toBe(404));
  test("the copy is deleted afterwards", async () => { await runTool(c(), "capa", sus); expect(readdirSync(tmpdir()).filter((n) => n.startsWith("assay-companion-"))).toEqual([]); });
});

describe("sandbox", () => {
  const c = () => ({ url: url(), token: "t0ken" });
  test("nothing goes to the sandbox without the confirmation", async () => { got = []; expect((await call("/sandbox/submit", { method: "POST", body: new Uint8Array(8) })).status).toBe(428); expect(got).toEqual([]); });
  test("confirmed, the file goes to the configured sandbox, and the report comes back", async () => {
    got = [];
    const id = await submitSandbox(c(), corpus("suspicious.exe"), "suspicious.exe");
    expect(id).toBe(42); expect(got[0].path).toBe("/apiv2/tasks/create/file/"); expect(got[0].body).toBeGreaterThan(corpus("suspicious.exe").length);
    expect(parseCape(await sandboxReport(c(), id)).tree[0].name).toBe("suspicious.exe");
  });
});

describe("reading a behaviour report", () => {
  const r = parseCape(JSON.parse(readFileSync(new URL("./corpus/sandbox-report.json", import.meta.url), "utf8")));
  test("processes as a tree", () => expect(r.tree).toEqual([{ pid: 1200, name: "suspicious.exe", path: "C:\\Users\\Public\\suspicious.exe", started: "2026-11-01 12:00:01", children: [
    { pid: 1300, name: "cmd.exe", path: "C:\\Windows\\System32\\cmd.exe", started: "2026-11-01 12:00:03", children: [{ pid: 1310, name: "whoami.exe", path: "C:\\Windows\\System32\\whoami.exe", started: "2026-11-01 12:00:03", children: [] }] }] }]));
  test("what it did, by kind", () => expect(r.events.map((e) => [e.kind, e.text])).toEqual([
    ["Process", "suspicious.exe started (1200)"], ["Process", "cmd.exe started (1300), by 1200"], ["Process", "whoami.exe started (1310), by 1300"],
    ["Command", "cmd.exe /c whoami"], ["File written", "C:\\Users\\Public\\svchost.exe"], ["File deleted", "C:\\Users\\Public\\suspicious.exe"],
    ["Registry written", "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\updater"], ["Mutex", "Global\\kestrel-relay"],
    ["DNS", "update.kestrel-relay.example → 10.13.37.7"], ["HTTP", "GET update.kestrel-relay.example/payload.bin"], ["Connection", "192.168.56.10:49712 → 10.13.37.7:80"]]));
  test("signatures keep the sandbox's own ATT&CK tags", () => expect(r.signatures).toEqual([{ name: "persistence_autorun", description: "Installs itself for autorun at Windows startup", severity: 3, ttps: ["T1547.001"] }, { name: "network_http", description: "Makes HTTP requests", severity: 2, ttps: [] }]));
  test("the report names the sample it ran, so it can be matched to the file", () => expect(r.sample).toMatchObject({ name: "suspicious.exe" }));
});

describe("reading a transcript", () => {
  test("whisper.cpp's JSON: the language, and each line with its time", () => expect(parseTranscript({ result: { language: "en" }, transcription: [{ timestamps: { from: "00:00:00,000", to: "00:00:02,500" }, text: " The relay is up." }, { timestamps: { from: "00:00:02,500", to: "00:00:03,000" }, text: " " }] }))
    .toEqual({ language: "en", lines: [{ from: "00:00:00.000", to: "00:00:02.500", text: "The relay is up." }] }));
});
