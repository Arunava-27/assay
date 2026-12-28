// npm start: builds Assay, makes sure the analysis tools are running in Docker, tells the app where they are, and serves it.
// The tools container is kept running between sessions (npm run companion:stop stops it). Without Docker, Assay still runs;
// the Lab then says the tools are offline. Set ASSAY_GHIDRA=1 to include Ghidra (a much larger image).
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
const NAME = "assay-companion", ghidra = process.env.ASSAY_GHIDRA === "1", image = ghidra ? "assay-companion:ghidra" : "assay-companion", say = (m) => console.log(`[assay] ${m}`);
const docker = (args, quiet = true) => spawnSync("docker", args, { encoding: "utf8", stdio: quiet ? "pipe" : "inherit" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

execFileSync(process.execPath, ["node_modules/vite/bin/vite.js", "build"], { stdio: "inherit" });

async function tools() {
  if (docker(["info"]).status !== 0) {
    const desktop = process.platform === "win32" ? "C:\\Program Files\\Docker\\Docker\\Docker Desktop.exe" : process.platform === "darwin" ? "/Applications/Docker.app" : "";
    if (desktop && existsSync(desktop)) { say("Starting Docker Desktop..."); process.platform === "win32" ? spawn(desktop, [], { detached: true, stdio: "ignore" }).unref() : spawnSync("open", ["-a", "Docker"]); }
    for (let i = 0; i < 60 && docker(["info"]).status !== 0; i++) await sleep(3000);
    if (docker(["info"]).status !== 0) return say("Docker is not running, so the analysis tools are offline. Start Docker and run npm start again.");
  }
  mkdirSync(".assay", { recursive: true });
  const saved = existsSync(".assay/companion.json") ? JSON.parse(readFileSync(".assay/companion.json", "utf8")) : {}, token = saved.token ?? randomBytes(24).toString("hex");
  writeFileSync(".assay/companion.json", JSON.stringify({ token, image }));
  say(`Preparing the tools image${ghidra ? " with Ghidra" : ""} (the first time takes a few minutes)...`);
  if (docker(["build", "--target", ghidra ? "ghidra" : "tools", "-t", image, "companion"], false).status !== 0) return say("The tools image could not be built. The analysis tools are offline.");
  // Restart the container when the image was rebuilt (a new image ID, such as after an update), or the token changed.
  const running = docker(["inspect", "-f", "{{.State.Running}} {{.Image}} {{range .Config.Env}}{{println .}}{{end}}", NAME]).stdout ?? "", id = (docker(["image", "inspect", "-f", "{{.Id}}", image]).stdout ?? "").trim();
  if (!(running.startsWith(`true ${id}`) && running.includes(`ASSAY_TOKEN=${token}`))) {
    docker(["rm", "-f", NAME]);
    // --restart keeps the tools ready across reboots until npm run companion:stop. Published to 127.0.0.1 only.
    const r = docker(["run", "-d", "--name", NAME, "--restart", "unless-stopped", "-p", "127.0.0.1:7373:7373", "-e", `ASSAY_TOKEN=${token}`, "-e", "ASSAY_TIMEOUT=900", image]);
    if (r.status !== 0) return say(`The tools container did not start: ${r.stderr.trim()}`);
  }
  for (let i = 0; i < 40; i++) { try { if ((await fetch("http://127.0.0.1:7373/status", { headers: { authorization: `Bearer ${token}` } })).ok) break; } catch { /* starting */ } await sleep(500); }
  writeFileSync("dist/companion.json", JSON.stringify({ url: "http://127.0.0.1:7373", token }));
  say("Analysis tools ready in Docker on 127.0.0.1:7373.");
}
await tools();
say("Assay is at http://127.0.0.1:4173");
spawn(process.execPath, ["node_modules/vite/bin/vite.js", "preview", "--host", "127.0.0.1", "--port", "4173", "--strictPort"], { stdio: "inherit" });
