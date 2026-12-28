// Runs tests/tools.test.ts against the real tools: builds the companion image, starts it with a known token on
// 127.0.0.1:7398, runs the tests, and stops it. Pass --ghidra to use the image that includes Ghidra.
import { execFileSync, spawnSync } from "node:child_process";
const ghidra = process.argv.includes("--ghidra"), image = ghidra ? "assay-companion:ghidra" : "assay-companion", name = "assay-companion-test", token = "tools-" + Date.now();
const docker = (...a) => execFileSync("docker", a, { stdio: ["ignore", "pipe", "inherit"] }).toString().trim();
docker("build", "--target", ghidra ? "ghidra" : "tools", "-t", image, "companion");
spawnSync("docker", ["rm", "-f", name], { stdio: "ignore" });
docker("run", "-d", "--rm", "--name", name, "-p", "127.0.0.1:7398:7373", "-e", `ASSAY_TOKEN=${token}`, "-e", "ASSAY_TIMEOUT=600", image);
let code = 1;
try {
  for (let i = 0; i < 60; i++) { try { if ((await fetch("http://127.0.0.1:7398/status", { headers: { authorization: `Bearer ${token}` } })).ok) break; } catch { /* starting */ } await new Promise((r) => setTimeout(r, 500)); }
  code = spawnSync(process.execPath, ["node_modules/vitest/vitest.mjs", "run", "tests/tools.test.ts"], { stdio: "inherit", env: { ...process.env, ASSAY_TOOLS_URL: "http://127.0.0.1:7398", ASSAY_TOOLS_TOKEN: token, ASSAY_TOOLS_GHIDRA: ghidra ? "1" : "" } }).status ?? 1;
} finally { spawnSync("docker", ["stop", name], { stdio: "ignore" }); }
process.exit(code);
