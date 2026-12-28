#!/usr/bin/env node
/**
 * Assay companion. Runs static analysis tools (radare2 or rizin, capa, FLOSS, Detect It Easy, Ghidra) on files you send from
 * Assay, on this computer, and returns what they print. Optionally forwards a file to a CAPE sandbox you have set up.
 *
 * It never runs the file. The tools it starts read files; they do not execute them. The sandbox, if you configure one, does run
 * files: that is what it is for, and Assay asks before every submission.
 *
 * Safety: it listens on 127.0.0.1 only; every request needs the token it prints at start; requests from any web page other than
 * Assay's are refused (Origin), and so are requests for any other host name (Host), which stops DNS rebinding. Tools are started
 * with fixed arguments and no shell, so nothing in a file can become a command. Each file is written to a new private folder and
 * deleted when the tool ends. Run times and sizes are limited.
 *
 * Settings, all optional: ASSAY_HOST (127.0.0.1; 0.0.0.0 only inside a container published to the host's 127.0.0.1), ASSAY_PORT (7373), ASSAY_TOKEN (random), ASSAY_ORIGINS (comma separated), ASSAY_TIMEOUT seconds (120),
 * ASSAY_SANDBOX_URL (a CAPE server, such as http://192.168.56.10:8000), GHIDRA_HOME, and ASSAY_TOOL_<NAME> to point at a tool,
 * as a path or a JSON array of a command and its first arguments.
 */
import { spawn } from "node:child_process";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const WIN = process.platform === "win32", HERE = dirname(fileURLToPath(import.meta.url));
/** Each tool: where to look for it, and its fixed arguments. f is the copy of the file, out a file for tools that write one. */
const TOOLS = {
  radare2: { label: "radare2", look: ["r2", "radare2"], args: (f) => ["-q", "-2", "-e", "scr.color=0", "-c", "aaa;aflj", f], install: "https://github.com/radareorg/radare2/releases" },
  rizin: { label: "rizin", look: ["rizin"], args: (f) => ["-q", "-c", "aaa;aflj", f], install: "https://rizin.re" },
  capa: { label: "capa", look: ["capa"], args: (f) => ["-j", "-q", f], install: "https://github.com/mandiant/capa/releases" },
  floss: { label: "FLOSS", look: ["floss"], args: (f) => ["-j", "-q", f], install: "https://github.com/mandiant/flare-floss/releases" },
  die: { label: "Detect It Easy", look: ["diec"], args: (f) => ["-j", f], install: "https://github.com/horsicq/DIE-engine/releases" },
  transcribe: { label: "Whisper", look: ["assay-transcribe"], args: (f) => [f], install: "https://github.com/ggml-org/whisper.cpp" },
  ghidra: { label: "Ghidra", look: [], args: (f, out, dir) => [dir, "assay", "-import", f, "-scriptPath", join(HERE, "ghidra"), "-postScript", "ExportFunctions.java", out, "-deleteProject"], output: true, install: "https://ghidra-sre.org" },
};

function onPath(names) {
  const exts = WIN ? (process.env.PATHEXT ?? ".EXE;.BAT;.CMD").split(";") : [""];
  for (const dir of (process.env.PATH ?? "").split(delimiter)) for (const n of names) for (const e of exts) { const p = join(dir, n + e.toLowerCase()); if (existsSync(p)) return [p]; }
  return null;
}
/** The command for each tool: from ASSAY_TOOL_<NAME>, GHIDRA_HOME, or the PATH. */
export function detect(env = process.env) {
  const out = {};
  for (const [name, t] of Object.entries(TOOLS)) {
    const set = env[`ASSAY_TOOL_${name.toUpperCase()}`];
    if (set) { out[name] = set.trim().startsWith("[") ? JSON.parse(set) : [set]; continue; }
    if (name === "ghidra" && env.GHIDRA_HOME) { const p = join(env.GHIDRA_HOME, "support", WIN ? "analyzeHeadless.bat" : "analyzeHeadless"); if (existsSync(p)) out[name] = [p]; continue; }
    const found = onPath(t.look);
    if (found) out[name] = found;
  }
  return out;
}

function run(cmd, args, timeout, limit) {
  return new Promise((resolve, reject) => {
    // Windows will not start a .bat without a shell. Only Ghidra's launcher is one, and its arguments are paths this script made.
    const bat = WIN && /\.(bat|cmd)$/i.test(cmd[0]), p = bat ? spawn("cmd.exe", ["/d", "/s", "/c", [...cmd, ...args].map((a) => `"${a}"`).join(" ")], { windowsHide: true, windowsVerbatimArguments: true })
      : spawn(cmd[0], [...cmd.slice(1), ...args], { shell: false, windowsHide: true });
    const out = [], err = [];
    let size = 0, killed = "";
    const timer = setTimeout(() => { killed = `It passed the time limit of ${timeout / 1000} s.`; p.kill("SIGKILL"); }, timeout);
    p.stdout.on("data", (c) => { size += c.length; if (size > limit) { killed = "Its output passed the size limit."; p.kill("SIGKILL"); } else out.push(c); });
    p.stderr.on("data", (c) => { if (err.length < 64) err.push(c); });
    p.on("error", (e) => { clearTimeout(timer); reject(new Error(`It could not be started: ${e.message}`)); });
    p.on("close", (code) => {
      clearTimeout(timer);
      if (killed) return reject(new Error(killed));
      if (code !== 0) return reject(new Error(`It stopped with code ${code}. ${Buffer.concat(err).toString().trim().split("\n").slice(-3).join(" ")}`.trim()));
      resolve(Buffer.concat(out).toString("utf8"));
    });
  });
}
/** Tools often print warnings before their JSON. Take the JSON. */
const json = (text) => { const i = text.search(/[[{]/); if (i < 0) throw new Error("It printed no JSON."); return JSON.parse(text.slice(i)); };

export async function start({ host = process.env.ASSAY_HOST ?? "127.0.0.1", port = Number(process.env.ASSAY_PORT ?? 7373), token = process.env.ASSAY_TOKEN ?? randomBytes(24).toString("hex"), origins = (process.env.ASSAY_ORIGINS ?? "http://127.0.0.1:4173,http://localhost:4173,http://127.0.0.1:5173,http://localhost:5173").split(","),
  tools = detect(), sandbox = process.env.ASSAY_SANDBOX_URL, timeout = Number(process.env.ASSAY_TIMEOUT ?? 120) * 1000, maxBody = 64 * 1024 * 1024, quiet = false } = {}) {
  const want = Buffer.from(token);
  const server = createServer(async (req, res) => {
    const origin = req.headers.origin, send = (code, body) => { res.statusCode = code; res.setHeader("content-type", "application/json"); res.end(JSON.stringify(body)); };
    if (origin && origins.includes(origin)) { res.setHeader("access-control-allow-origin", origin); res.setHeader("vary", "origin"); res.setHeader("access-control-allow-headers", "authorization, content-type, x-assay-confirm, x-assay-name"); res.setHeader("access-control-allow-methods", "GET, POST"); }
    // The name, not the port: Docker may publish the port as another number. A page on any other name is a DNS rebinding attempt.
    if (!/^(127\.0\.0\.1|localhost)(:\d+)?$/.test(req.headers.host ?? "")) return send(403, { error: "This companion only answers to 127.0.0.1." });
    if (origin && !origins.includes(origin)) return send(403, { error: "This companion only answers to Assay." });
    if (req.method === "OPTIONS") { res.statusCode = 204; return res.end(); }
    const got = Buffer.from((req.headers.authorization ?? "").replace(/^Bearer /, ""));
    if (got.length !== want.length || !timingSafeEqual(got, want)) return send(401, { error: "The token is missing or wrong. It is printed where the companion was started." });
    const body = () => new Promise((resolve, reject) => { const parts = []; let n = 0; req.on("data", (c) => { n += c.length; if (n > maxBody) { reject(new Error("too large")); req.destroy(); } else parts.push(c); }); req.on("end", () => resolve(Buffer.concat(parts))); });
    const url = new URL(req.url, "http://x");
    try {
      if (req.method === "GET" && url.pathname === "/status")
        return send(200, { version: 1, tools: Object.entries(TOOLS).map(([name, t]) => ({ name, label: t.label, available: !!tools[name], install: t.install })), sandbox: { configured: !!sandbox, host: sandbox ? new URL(sandbox).host : null } });
      const tool = url.pathname.match(/^\/run\/(\w+)$/)?.[1];
      if (req.method === "POST" && tool) {
        if (!TOOLS[tool]) return send(404, { error: `There is no tool called ${tool}.` });
        if (!tools[tool]) return send(409, { error: `${TOOLS[tool].label} is not installed. Get it from ${TOOLS[tool].install}.` });
        if (Number(req.headers["content-length"] ?? 0) > maxBody) return send(413, { error: "The file is too large for the companion." });
        const data = await body().catch(() => null);
        if (!data) return send(413, { error: "The file is too large for the companion." });
        const dir = await mkdtemp(join(tmpdir(), "assay-companion-")), file = join(dir, "sample.bin"), out = join(dir, "out.json"), t0 = Date.now();
        let reply;
        try {
          await writeFile(file, data, { mode: 0o600 });
          const text = await run(tools[tool], TOOLS[tool].args(file, out, dir), timeout, 32 * 1024 * 1024);
          reply = [200, { tool, ok: true, millis: Date.now() - t0, output: TOOLS[tool].output ? JSON.parse(await readFile(out, "utf8")) : json(text) }];
        } catch (e) { reply = [502, { tool, ok: false, error: e.message }]; }
        // The copy is gone before the answer is sent. Windows may hold a killed tool's file open for a moment, hence the retries.
        await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
        return send(...reply);
      }
      if (url.pathname.startsWith("/sandbox/")) {
        if (!sandbox) return send(409, { error: "No sandbox is configured. Set ASSAY_SANDBOX_URL to a CAPE server you run in an isolated machine." });
        if (req.method === "POST" && url.pathname === "/sandbox/submit") {
          if (req.headers["x-assay-confirm"] !== "run-in-sandbox") return send(428, { error: "Submitting runs the file in the sandbox. Assay must confirm that first." });
          const data = await body().catch(() => null);
          if (!data) return send(413, { error: "The file is too large for the companion." });
          const form = new FormData();
          form.append("file", new Blob([data]), String(req.headers["x-assay-name"] ?? "sample.bin").replace(/[^\w.-]/g, "_"));
          const r = await (await fetch(`${sandbox}/apiv2/tasks/create/file/`, { method: "POST", body: form })).json();
          if (r.error || !r.data?.task_ids?.length) return send(502, { error: `The sandbox refused it: ${JSON.stringify(r.error_value ?? r).slice(0, 200)}` });
          return send(200, { task: r.data.task_ids[0] });
        }
        const id = url.pathname.match(/^\/sandbox\/report\/(\d+)$/)?.[1];
        if (req.method === "GET" && id) {
          const v = await (await fetch(`${sandbox}/apiv2/tasks/view/${id}/`)).json();
          if (v.data?.status !== "reported") return send(202, { status: v.data?.status ?? "unknown" });
          return send(200, await (await fetch(`${sandbox}/apiv2/tasks/get/report/${id}/json/`)).json());
        }
      }
      return send(404, { error: "There is nothing here." });
    } catch (e) { return send(500, { error: e.message }); }
  });
  await new Promise((r) => server.listen(port, host, r));
  const actual = server.address().port;
  if (!quiet) {
    console.log(`Assay companion on http://127.0.0.1:${actual}\nToken: ${token}\nTools: ${Object.keys(tools).join(", ") || "none found"}\nSandbox: ${sandbox ?? "none"}`);
  }
  return { port: actual, token, close: () => new Promise((r) => server.close(() => r())) };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) start();
