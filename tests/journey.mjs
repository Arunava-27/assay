/** Drives the built app in Chrome the way a person would. Run `npm start` first, then `npm run test:e2e`. */
import assert from "node:assert/strict";
import { createCipheriv, createHash, randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { gzipSync, unzipSync } from "fflate";
import { chromium } from "playwright-core";
const URL_ = process.env.ASSAY_URL ?? "http://127.0.0.1:4173/";
const b = await chromium.launch({ executablePath: process.env.CHROME ?? "/usr/bin/google-chrome", args: ["--enable-gpu", "--use-angle=gl", "--ignore-gpu-blocklist", "--autoplay-policy=no-user-gesture-required"] });
const inspector = (p) => p.getByRole("complementary", { name: "Inspector" }), heading = (p) => inspector(p).getByRole("heading", { level: 2 });
const ready = (p) => p.getByText("Studying").first().waitFor({ state: "hidden" });
const settled = (p) => p.waitForFunction(() => window.__scope && !window.__scope.moving && window.__scope.plan);
// A sample is fetched before it opens. Until then nothing is studying, so ready() alone would pass at once, with the dialog
// still open and the old file still showing. Wait for the dialog to close, which happens when the new file becomes active.
const open = async (p, name) => { await p.keyboard.press("Control+o"); await p.getByRole("button", { name }).click(); await p.getByRole("dialog", { name: "Open a file" }).waitFor({ state: "detached" }); await ready(p); await settled(p); };
const finding = (p, title) => p.getByRole("complementary", { name: "Findings and structure" }).locator(".row", { hasText: title });
// Tabs live in workspaces. Go to the tab, switching workspace first if this one does not have it.
const SPACE_OF = { Findings: "Overview", Marks: "Overview", Structure: "Structure", Intel: "Investigate", Lab: "Lab", Bytes: "Overview", Values: "Overview", Strings: "Structure", Treat: "Investigate", Code: "Investigate", Rules: "Investigate" };
const tabTo = async (p, name) => { const t = () => p.getByRole("tab", { name: new RegExp(`^${name}`) }); if (!(await t().count())) await p.getByRole("radiogroup", { name: "Workspace" }).getByRole("radio", { name: SPACE_OF[name] }).click(); if (await t().count()) await t().click(); }; // a workspace with one panel shows it without a tab
const give = async (p, name, buffer) => { await p.keyboard.press("Control+o"); await p.getByTestId("file").setInputFiles({ name, mimeType: "application/octet-stream", buffer }); };

const tests = {
  "every buried layer opens, and an encrypted one is unlocked": async (p) => {
    await finding(p, "Hidden with a repeating key").getByRole("button", { name: "Try the key" }).click();
    await p.getByTestId("preview").filter({ hasText: "relay.example.net" }).waitFor();
    assert.equal(await p.getByTestId("readable").textContent(), "100%");
    const wheel = p.getByRole("slider", { name: "Key byte 1" });
    await wheel.focus(); await p.keyboard.press("ArrowUp");
    assert.equal(await wheel.getAttribute("aria-valuetext"), "4e");
    for (let i = 0; i < 8; i++) await p.keyboard.press("PageUp");
    await p.waitForFunction(() => document.querySelector("[data-testid=readable]").textContent !== "100%");
    await p.getByRole("button", { name: "Find key" }).click();
    await p.getByTestId("preview").filter({ hasText: "relay.example.net" }).waitFor();
    await p.getByRole("button", { name: "Open the result as a layer" }).click(); await ready(p);
    assert.match(await inspector(p).getByText("Text", { exact: true }).first().textContent(), /Text/);
    await p.getByRole("navigation", { name: "Layers" }).getByRole("button", { name: "kestrel-fw.bin" }).click();
    await finding(p, "gzip stream").getByRole("button", { name: "Decompress" }).click();
    await heading(p).filter({ hasText: "rootfs.bin" }).waitFor(); await ready(p);
    assert.match(await inspector(p).textContent(), /742 KB/);
    await p.getByRole("button", { name: "Close rootfs.bin" }).click();
    await finding(p, "Base64 text").getByRole("button", { name: "Decode", exact: true }).click();
    await heading(p).filter({ hasText: "base64 at" }).waitFor();
  },
  "the hidden picture lines up and is framed": async (p) => {
    await finding(p, "Likely a raw image").getByRole("button").last().click(); await settled(p); await p.waitForTimeout(1500);
    assert.equal(await p.getByLabel("Row width in bytes").inputValue(), "960");
    const box = await p.evaluate(() => { const s = window.__scope, a = 0x6e800, z = a + 192000 - 1; return [s.at(a), s.at(z), s.W, s.H]; });
    assert.ok(box[0][0] > 0 && box[1][0] < box[2] && box[0][1] > 40 && box[1][1] < box[3] - 60, "whole picture on screen " + JSON.stringify(box));
    const ratio = (box[1][0] - box[0][0]) / (box[1][1] - box[0][1]);
    assert.ok(Math.abs(ratio - 1.6) < 0.05, `true proportions, got ${ratio}`);
    await p.getByLabel("Row width in bytes").fill("700"); await p.getByRole("button", { name: "Detect" }).click();
    assert.equal(await p.getByLabel("Row width in bytes").inputValue(), "960");
  },
  "lasso, region click, brush and escape": async (p) => {
    const box = await p.locator("canvas").first().boundingBox(), cx = box.x + box.width / 2, cy = box.y + box.height / 2;
    await p.keyboard.press("2"); await settled(p); await p.waitForTimeout(900);
    await p.keyboard.press("l"); await p.mouse.move(cx - 90, cy - 90); await p.mouse.down();
    for (const [x, y] of [[90, -90], [90, 90], [-90, 90], [-90, -80]]) await p.mouse.move(cx + x, cy + y, { steps: 5 });
    await p.mouse.up(); await heading(p).filter({ hasText: "Lassoed bytes" }).waitFor();
    const n = await p.evaluate(() => document.querySelector("[aria-label=Inspector] dd").textContent); assert.match(n, /KB/); assert.notEqual(n, "912 KB");
    await p.keyboard.press("Escape"); await heading(p).filter({ hasText: "kestrel-fw.bin" }).waitFor();
    await p.keyboard.press("1"); await settled(p); await p.waitForTimeout(900);
    const at = await p.evaluate(() => window.__scope.at(0x5000)); await p.mouse.click(box.x + at[0], box.y + at[1]);
    await heading(p).filter({ hasText: "Machine code" }).waitFor();
    const c = await p.getByRole("img", { name: /start to end/ }).boundingBox();
    await p.mouse.move(c.x + 200, c.y + 20); await p.mouse.down(); await p.mouse.move(c.x + 400, c.y + 20, { steps: 6 }); await p.mouse.up();
    await heading(p).filter({ hasText: "Section" }).waitFor();
  },
  "the drawing puts each byte where picking expects it": async (p) => {
    const buf = Buffer.alloc(1500); for (let i = 0; i < 1500; i++) buf[i] = 60 + ((i * 7919) % 97); buf[777] = 255;
    await p.keyboard.press("Control+o"); await p.getByTestId("file").setInputFiles({ name: "probe.bin", mimeType: "application/octet-stream", buffer: buf });
    // Wait for probe.bin itself: measured while it is still flying in, its particles are off their places by design.
    await heading(p).filter({ hasText: "probe.bin" }).waitFor(); await ready(p); await settled(p);
    for (const lens of ["map", "rows", "trace", "cube", "entropy"]) {
      await p.keyboard.press({ map: "1", cube: "2", rows: "3", trace: "4", entropy: "5" }[lens]); await settled(p); await p.waitForTimeout(1100);
      const off = await p.evaluate(() => {
        const s = window.__scope, g = s.gl; s.setColor("value", 0, false); s.setSelection({ start: 777, end: 778 }); s.dim = 1; s.boost = 9; s.draw();
        const W = s.canvas.width, H = s.canvas.height, px = new Float32Array(W * H * 4); g.bindFramebuffer(g.FRAMEBUFFER, s.fbo); g.readPixels(0, 0, W, H, g.RGBA, g.FLOAT, px); g.bindFramebuffer(g.FRAMEBUFFER, null);
        if (s.lens === "map" || s.lens === "rows") for (let i = 0; i < px.length; i += 4) px[i] /= Math.max(1, px[i + 3]); // flat lenses average what overlaps
        let m = 0, sx = 0, sy = 0, c = 0; for (let i = 0; i < px.length; i += 4) m = Math.max(m, px[i]);
        for (let i = 0; i < W * H; i++) if (px[i * 4] > m * 0.95) { sx += i % W; sy += Math.floor(i / W); c++; }
        const [x, y] = s.at(777), dx = (sx / c + 0.5) / s.dpr, dy = s.H - (sy / c + 0.5) / s.dpr; s.setSelection(null);
        return [Math.hypot(dx - x, dy - y), s.pickAt(dx, dy)];
      });
      // Where the byte is drawn must be where picking finds it: either within 3 px of its computed place, or picking there returns it.
      assert.ok(off[0] < 3 || off[1] === 777, `${lens}: drawn ${off[0].toFixed(1)}px away, and picking there gives ${off[1]}`);
    }
    const g = await p.evaluate(() => { const s = window.__scope; return [s.plan.n, s.plan.bytes.length]; }); assert.deepEqual(g, [1500, 1500]);
  },
  "layers record where they came from, with hashes": async (p) => {
    const sha = (b) => createHash("sha256").update(b).digest("hex"), fw = readFileSync(new URL("../public/specimens/kestrel-fw.bin", import.meta.url));
    const prov = () => inspector(p).getByRole("region", { name: "Provenance" });
    await prov().getByText(sha(fw)).waitFor();
    await finding(p, "gzip stream").getByRole("button", { name: "Decompress" }).click(); await heading(p).filter({ hasText: "rootfs.bin" }).waitFor(); await ready(p);
    await prov().getByText(/^gzip decompression of bytes 0x20000 to 0x[0-9A-F]+$/).waitFor();
    const [d] = await Promise.all([p.waitForEvent("download"), p.getByRole("button", { name: "Save these bytes" }).click()]);
    await prov().getByText(sha(readFileSync(await d.path()))).waitFor();
    await p.keyboard.press("Control+k"); await p.keyboard.type("Save a report");
    const [r] = await Promise.all([p.waitForEvent("download"), p.keyboard.press("Enter")]), report = readFileSync(await r.path(), "utf8");
    assert.match(report, /Made from kestrel-fw\.bin by gzip decompression of bytes 0x20000 to 0x[0-9A-F]+/);
    assert.ok(report.includes(`SHA-256 ${sha(fw)}`), "the report names the parent's hash");
    await prov().getByRole("button", { name: "kestrel-fw.bin" }).click();
    await heading(p).filter({ hasText: "Source of rootfs.bin" }).waitFor();
    assert.match(await inspector(p).locator("p.mono").first().textContent(), /^0x20000 to /);
  },
  "findings carry their evidence": async (p) => {
    const row = finding(p, "PNG image");
    await row.getByRole("img", { name: "High confidence" }).waitFor();
    await row.locator("button").first().click(); await row.getByText("All 3 chunk checksums match.").waitFor();
  },
  "a long analysis can be stopped and run again": async (p) => {
    await give(p, "noise.bin", randomBytes(24 << 20));
    await p.getByRole("status").filter({ hasText: "Studying 24.0 MB" }).waitFor();
    await p.getByRole("button", { name: "Stop the analysis" }).click();
    await p.getByRole("alert").filter({ hasText: "You stopped the analysis" }).waitFor();
    await p.getByRole("button", { name: "Study again" }).click();
    await p.getByRole("button", { name: "Stop the analysis" }).waitFor(); await ready(p);
    await heading(p).filter({ hasText: "noise.bin" }).waitFor(); assert.equal(await inspector(p).locator("p.mono").first().textContent(), "Compressed or encrypted");
  },
  "every hash of a layer is shown, and of a selection when asked": async (p) => {
    const fw = readFileSync(new URL("../public/specimens/kestrel-fw.bin", import.meta.url)), h = (alg, b) => createHash(alg).update(b).digest("hex");
    const prov = inspector(p).getByRole("region", { name: "Provenance" });
    for (const alg of ["md5", "sha1", "sha256"]) await prov.getByText(h(alg, fw)).waitFor();
    const png = fw.indexOf(Buffer.from([0x89, 0x50, 0x4e, 0x47])), end = fw.indexOf("IEND", png) + 8;
    await finding(p, "PNG image").locator("button").first().click(); await heading(p).filter({ hasText: "PNG image" }).waitFor();
    await inspector(p).getByRole("button", { name: "Hash these bytes" }).click();
    await inspector(p).getByRole("region", { name: "Selection hashes" }).getByText(h("sha256", fw.subarray(png, end))).waitFor();
  },
  "values at the cursor, in either byte order, and as bits": async (p) => {
    await p.keyboard.press("Control+k"); await p.keyboard.type("0x0"); await p.keyboard.press("Enter");
    await tabTo(p, "Values");
    const value = (name) => inspector(p).getByRole("row", { name: new RegExp(`^${name} `) }).getByRole("cell").nth(1);
    await p.getByRole("radio", { name: "Little endian" }).click();
    assert.equal(await value("Unsigned 32").textContent(), String(0x5254534b)); // "KSTR"
    await p.getByRole("radio", { name: "Big endian" }).click();
    assert.equal(await value("Unsigned 32").textContent(), String(0x4b535452));
    await inspector(p).getByRole("row", { name: /^Unsigned 32 / }).click(); await heading(p).filter({ hasText: "Unsigned 32 at 0x0" }).waitFor();
    assert.match(await inspector(p).locator("p.mono").first().textContent(), /^0x0 to 0x4$/);
    await tabTo(p, "Bytes"); await inspector(p).getByRole("radio", { name: "Bits" }).click();
    assert.equal(await p.locator("[aria-label=Bytes] [data-at='0']").first().textContent(), "01001011");
  },
  "program addresses and relative jumps": async (p) => {
    const elf = readFileSync(new URL("../public/specimens/courier", import.meta.url)), entry = "0x" + elf.readBigUInt64LE(24).toString(16).toUpperCase();
    await open(p, /Linux program/);
    await p.keyboard.press("Control+k"); await p.keyboard.type(entry);
    await p.getByRole("option", { name: new RegExp(`^Go to address ${entry} .*\\.text`) }).click();
    await heading(p).filter({ hasText: `Address ${entry}` }).waitFor();
    await tabTo(p, "Values");
    assert.match(await inspector(p).getByRole("row", { name: /^Address / }).textContent(), new RegExp(`${entry} in \\.text`));
    const at = Number(await p.evaluate(() => document.querySelector("[aria-label=Inspector] p.mono").textContent.split(" ")[0]));
    await p.keyboard.press("Control+k"); await p.keyboard.type("+0x10"); await p.keyboard.press("Enter");
    await heading(p).filter({ hasText: `Byte 0x${(at + 16).toString(16).toUpperCase()}` }).waitFor();
  },
  "ECB encryption is shown by its repeated blocks": async (p) => {
    const plain = randomBytes(65536); for (let k = 0; k < 4096; k++) if (k % 7 < 4) plain.fill(0x41 + (k % 3), k * 16, k * 16 + 16);
    const c = createCipheriv("aes-128-ecb", Buffer.alloc(16, 9), null), sealed = Buffer.concat([c.update(plain), c.final()]);
    await give(p, "sealed-ecb.bin", sealed); await heading(p).filter({ hasText: "sealed-ecb.bin" }).waitFor(); await ready(p);
    await finding(p, "Repeating 16-byte blocks").getByRole("button", { name: "Show copies" }).click();
    await heading(p).filter({ hasText: "Repeated 16-byte blocks" }).waitFor();
    await inspector(p).getByRole("button", { name: "Next match" }).waitFor();
  },
  "objects inside are found, and one opens with its whole chain of layers": async (p) => {
    await give(p, "nested.zip", readFileSync(new URL("./corpus/nested.zip", import.meta.url))); await heading(p).filter({ hasText: "nested.zip" }).waitFor(); await ready(p);
    const left = p.getByRole("complementary", { name: "Findings and structure" });
    await tabTo(p, "Structure");
    await left.getByRole("button", { name: "Open gzip stream" }).click(); await heading(p).filter({ hasText: "gzip stream" }).waitFor();
    assert.deepEqual(await p.getByRole("navigation", { name: "Layers" }).getByRole("button").allTextContents(), ["nested.zip", "bundle.tar", "inner.txt.gz", "gzip stream"]);
    await tabTo(p, "Strings"); await inspector(p).getByText(/flag\{tar_then_gzip\}/).first().waitFor();
  },
  "the entropy lens plots randomness against position": async (p) => {
    await p.keyboard.press("5"); await settled(p); await p.waitForTimeout(400);
    assert.equal(await p.getByRole("radio", { name: "Entropy" }).getAttribute("aria-checked"), "true");
    const [high, low] = await p.evaluate(() => [window.__scope.at(0x30000)[1], window.__scope.at(0x10)[1]]); // compressed rootfs, then the zeroed header
    assert.ok(high < low - 100, `compressed bytes plot higher: ${high} vs ${low}`);
    await finding(p, "gzip stream").locator("button").first().click(); await heading(p).filter({ hasText: "gzip stream" }).waitFor(); await settled(p);
    await p.waitForTimeout(900); // the camera keeps the whole height in view here, so framing pans to centre the selection
    const [a, z] = await p.evaluate(() => [window.__scope.at(0x20000)[0], window.__scope.at(0x6e000)[0]]), box = await p.locator("canvas").first().boundingBox();
    assert.ok(a > 0 && z < box.width && Math.abs((a + z) / 2 - box.width / 2) < box.width * 0.05, `the selection is centred and whole: ${a} to ${z} of ${box.width}`);
  },
  "embedded files export as a verified bundle": async (p) => {
    await tabTo(p, "Structure");
    const [d] = await Promise.all([p.waitForEvent("download"), p.getByRole("button", { name: "Export carved files" }).click()]);
    assert.equal(d.suggestedFilename(), "kestrel-fw.bin.carved.zip");
    const z = unzipSync(readFileSync(await d.path())), m = JSON.parse(new TextDecoder().decode(z["manifest.json"]));
    assert.deepEqual(m.files.filter((f) => f.kind === "carved").map((f) => f.format), ["gzip stream", "WAV audio", "PNG image"]);
    for (const f of m.files) { assert.equal(createHash("sha256").update(z[f.path]).digest("hex"), f.sha256); assert.ok(f.verified, f.path); }
    await p.getByRole("status").filter({ hasText: /all verified/ }).waitFor();
  },
  "a file named for one format but holding another is called out": async (p) => {
    await give(p, "holiday.jpg", readFileSync(new URL("./corpus/appended.png", import.meta.url))); await heading(p).filter({ hasText: "holiday.jpg" }).waitFor(); await ready(p);
    await finding(p, "Named .jpg, but it is a PNG image").waitFor();
  },
  "a layered encoding is solved, each step is a layer, and the recipe replays": async (p) => {
    const rot13 = (t) => t.replace(/[a-z]/gi, (c) => String.fromCharCode(((c.charCodeAt(0) & 31) + 12) % 26 + (c.charCodeAt(0) & 96) + 1));
    const secret = "the relay keeps its notes here. flag{chained_decoders_work} and nothing else.", layered = Buffer.from(gzipSync(Buffer.from(Buffer.from(rot13(secret)).toString("hex")))).toString("base64"); // fflate returns a Uint8Array, whose toString ignores "base64"
    await give(p, "challenge.txt", Buffer.from(layered)); await heading(p).filter({ hasText: "challenge.txt" }).waitFor(); await ready(p);
    await finding(p, "Decodes to a flag").getByRole("button", { name: "Open" }).click(); await heading(p).filter({ hasText: "ROT13" }).waitFor();
    const trail = () => p.getByRole("navigation", { name: "Layers" }).getByRole("button").allTextContents();
    assert.deepEqual(await trail(), ["challenge.txt", "base64", "gzip", "hex", "ROT13"]);
    await tabTo(p, "Strings"); await inspector(p).getByText(/flag\{chained_decoders_work\}/).first().waitFor();
    const [d] = await Promise.all([p.waitForEvent("download"), inspector(p).getByRole("button", { name: "Save recipe" }).click()]), recipe = JSON.parse(readFileSync(await d.path(), "utf8"));
    assert.deepEqual(recipe.steps.map((x) => x.name), ["base64", "gzip", "hex", "ROT13"]);
    await p.getByRole("navigation", { name: "Layers" }).getByRole("button", { name: "challenge.txt" }).click(); await heading(p).filter({ hasText: "challenge.txt" }).waitFor();
    await p.getByTestId("recipe").setInputFiles(await d.path()); await heading(p).filter({ hasText: "ROT13" }).waitFor();
  },
  "the Treat tab decodes, brute-forces single-byte XOR and recovers a key from known text": async (p) => {
    await finding(p, "Hidden with a repeating key").locator("button").first().click(); await heading(p).filter({ hasText: "Hidden with a repeating key" }).waitFor();
    await tabTo(p, "Treat");
    await inspector(p).getByLabel("Known text", { exact: true }).fill("relay.example.net"); await inspector(p).getByRole("button", { name: "Recover key from known text" }).click();
    await p.waitForFunction(() => document.querySelector("[aria-label='Key as text or hex']")?.value === "MAGPIE7!", null, { timeout: 8000 });
    const one = Buffer.from("the relay keeps its notes here, and nothing else. ".repeat(8)).map((v) => v ^ 0x5a);
    await give(p, "single.bin", one); await heading(p).filter({ hasText: "single.bin" }).waitFor(); await ready(p);
    await tabTo(p, "Treat"); await inspector(p).getByRole("button", { name: "Try every single-byte key" }).click();
    await inspector(p).getByRole("button", { name: /^5a .*the relay/ }).click();
    assert.equal(await inspector(p).getByLabel("Key as text or hex").inputValue(), "Z"); // 0x5A is printable, so the key reads as text
    await give(p, "words.txt", Buffer.from("01100110 01101100 01100001 01100111")); await heading(p).filter({ hasText: "words.txt" }).waitFor(); await ready(p);
    await tabTo(p, "Treat"); await inspector(p).getByRole("button", { name: "binary", exact: true }).click();
    await heading(p).filter({ hasText: "binary" }).waitFor(); await tabTo(p, "Strings");
  },
  "pictures give up their lowest bits and metadata, and sound shows its spectrogram": async (p) => {
    await give(p, "lsb.png", readFileSync(new URL("./corpus/lsb.png", import.meta.url))); await heading(p).filter({ hasText: "lsb.png" }).waitFor(); await ready(p);
    await finding(p, "Hidden in the lowest bits").getByRole("button", { name: "Open" }).click(); await heading(p).filter({ hasText: "Lowest bits (RGB)" }).waitFor();
    await tabTo(p, "Strings"); await inspector(p).getByText(/flag\{lsb_in_the_low_bits\}/).first().waitFor();
    await give(p, "exif.jpg", readFileSync(new URL("./corpus/exif.jpg", import.meta.url))); await heading(p).filter({ hasText: "exif.jpg" }).waitFor(); await ready(p);
    await inspector(p).getByText("Kestrel Optics KO-7").waitFor(); await inspector(p).getByText("51.5000, -0.1275").waitFor();
    await open(p, /Bells/); await inspector(p).getByRole("img", { name: /^Spectrogram, 0 to 11,025 Hz/ }).waitFor();
  },
  "a suspicious program: capabilities, intel, disassembly and YARA": async (p) => {
    await give(p, "suspicious.exe", readFileSync(new URL("./corpus/suspicious.exe", import.meta.url))); await heading(p).filter({ hasText: "suspicious.exe" }).waitFor(); await ready(p);
    await finding(p, "May inject code into other processes").waitFor(); await finding(p, "May inject code into other processes").getByText(/ATT&CK T1055/).waitFor();
    const left = p.getByRole("complementary", { name: "Findings and structure" });
    await tabTo(p, "Intel");
    await left.getByRole("button", { name: /^URL http:\/\/update\.kestrel-relay\.example\/payload\.bin/ }).click();
    await heading(p).filter({ hasText: "URL" }).waitFor();
    await left.getByText("KERNEL32.dll").waitFor(); await left.getByText("VirtualAllocEx").waitFor();
    await tabTo(p, "Code"); await inspector(p).getByRole("button", { name: "Go to the entry point" }).click();
    await inspector(p).getByRole("button", { name: /^140001000 .*push rbp$/ }).waitFor(); await inspector(p).getByRole("button", { name: /^140001001 .*mov rbp, rsp$/ }).waitFor();
    await tabTo(p, "Rules");
    await inspector(p).getByLabel("YARA rules").fill('rule relay { strings: $u = "kestrel-relay" condition: #u == 2 }');
    await inspector(p).getByRole("button", { name: "Run rules" }).click();
    await inspector(p).getByText("1 rule matched").waitFor(); await inspector(p).getByRole("button", { name: /^\$u at 0x/ }).first().click();
    await heading(p).filter({ hasText: "relay: $u" }).waitFor();
  },
  "the lab: companion tools, and a sandbox report matched to the file": async (p) => {
    await give(p, "suspicious.exe", readFileSync(new URL("./corpus/suspicious.exe", import.meta.url))); await heading(p).filter({ hasText: "suspicious.exe" }).waitFor(); await ready(p);
    const left = p.getByRole("complementary", { name: "Findings and structure" });
    // The harness wrote companion.json, as npm start does: the header says the tools are ready, and the Lab is connected without asking.
    await p.getByRole("button", { name: "3 tools ready" }).click();
    await left.getByText("The tools are running in Docker").waitFor();
    await left.getByRole("button", { name: "Run capa" }).click();
    await left.getByRole("button", { name: /inject thread.*T1055/ }).click(); await heading(p).filter({ hasText: "inject thread" }).waitFor();
    assert.match(await inspector(p).locator("p.mono").first().textContent(), /^0x400 to /);
    await left.getByRole("button", { name: "Run FLOSS" }).click(); await left.getByText("http://second.stage.example/x").waitFor();
    await p.getByTestId("sandbox-report").setInputFiles(fileURLToPath(new URL("./corpus/sandbox-report.json", import.meta.url)));
    await left.getByText("This report is for this file.").waitFor(); await left.getByText("whoami.exe").first().waitFor();
    await left.getByText("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\updater").waitFor(); await left.getByText("T1547.001").waitFor();
  },
  "compare, context and history stay in step with the selection": async (p) => {
    const orig = readFileSync(new URL("./corpus/suspicious.exe", import.meta.url)), patched = Buffer.from(orig), url = orig.indexOf("http://update"); patched[0x401] ^= 1; patched[0x402] ^= 1; patched[url + 20] = 0x41; // two bytes of code, and a letter of the URL's host name
    await give(p, "suspicious.exe", orig); await heading(p).filter({ hasText: "suspicious.exe" }).waitFor(); await ready(p);
    await give(p, "patched.exe", patched); await heading(p).filter({ hasText: "patched.exe" }).waitFor(); await ready(p);
    await p.keyboard.press("Control+k"); await p.keyboard.type("Compare with suspicious.exe"); await p.keyboard.press("Enter");
    await heading(p).filter({ hasText: "Differs from suspicious.exe" }).waitFor();
    const box = inspector(p).getByRole("region", { name: "Comparison" });
    await box.getByText("3 bytes differ, in 2 places.").waitFor(); await box.getByText(".text: changed").waitFor(); await box.getByText(".rsrc: same").waitFor();
    const ctx = inspector(p).getByRole("region", { name: "Context" });
    await ctx.getByText("Windows executable › .text").waitFor();
    await p.keyboard.press("n"); await ctx.getByText("Windows executable › .rdata").waitFor();
    await ctx.getByRole("button", { name: /^URL / }).waitFor();
    await box.getByRole("button", { name: "Stop comparing" }).click();
    const left = p.getByRole("complementary", { name: "Findings and structure" });
    await tabTo(p, "Marks");
    await left.getByRole("button", { name: /Compared patched\.exe with suspicious\.exe/ }).waitFor();
    await left.getByRole("button", { name: /^Opened suspicious\.exe/ }).click(); await heading(p).filter({ hasText: "suspicious.exe" }).waitFor();
  },
  "editing works on a copy: checksums repaired, undo and redo, the patch saved, the original untouched": async (p) => {
    const png = readFileSync(new URL("./corpus/comment.png", import.meta.url)), sha = (b) => createHash("sha256").update(b).digest("hex");
    await give(p, "comment.png", png); await heading(p).filter({ hasText: "comment.png" }).waitFor(); await ready(p);
    await p.keyboard.press("Control+k"); await p.keyboard.type("0x60"); await p.keyboard.press("Enter");
    await inspector(p).getByRole("button", { name: "Edit bytes" }).click();
    await p.locator("[aria-label=Bytes]").focus(); await p.keyboard.type("41");
    await heading(p).filter({ hasText: "comment.png (edited)" }).waitFor(); await ready(p);
    await finding(p, "PNG image looks damaged").waitFor();
    const edits = inspector(p).getByRole("region", { name: "Edits" });
    await edits.getByText("1 edit").waitFor(); await edits.getByText(sha(png)).waitFor();
    await edits.getByRole("button", { name: "Repair checksums" }).click(); await edits.getByText("2 edits").waitFor(); await edits.getByText(/chunk CRC/).waitFor(); await ready(p);
    assert.equal(await finding(p, "PNG image looks damaged").count(), 0);
    await edits.getByRole("button", { name: "Undo" }).click(); await edits.getByText("1 edit").waitFor(); await ready(p); await finding(p, "PNG image looks damaged").waitFor();
    await edits.getByRole("button", { name: "Redo" }).click(); await edits.getByText("2 edits").waitFor();
    const [d] = await Promise.all([p.waitForEvent("download"), edits.getByRole("button", { name: "Save patch" }).click()]), patch = JSON.parse(readFileSync(await d.path(), "utf8"));
    assert.equal(patch.base.sha256, sha(png)); assert.equal(patch.patches.length, 2); assert.deepEqual(patch.patches[0].after, [0x41]);
    await edits.getByRole("button", { name: "Back to the original" }).click(); await heading(p).filter({ hasText: /^comment\.png$/ }).waitFor();
    await inspector(p).getByRole("region", { name: "Provenance" }).getByText(sha(png)).waitFor();
  },
  "next steps follow from the findings, and the report carries the evidence": async (p) => {
    await give(p, "suspicious.exe", readFileSync(new URL("./corpus/suspicious.exe", import.meta.url))); await heading(p).filter({ hasText: "suspicious.exe" }).waitFor(); await ready(p);
    const next = p.getByRole("region", { name: "Next steps" });
    await next.getByRole("button", { name: /^Disassemble the entry point/ }).click();
    await inspector(p).getByRole("tab", { name: "Code", selected: true }).waitFor();
    await next.getByRole("button", { name: /^Turn the indicators into YARA rules/ }).click(); await inspector(p).getByRole("tab", { name: "Rules", selected: true }).waitFor();
    await p.keyboard.press("Control+k"); await p.keyboard.type("Save a report");
    const [d] = await Promise.all([p.waitForEvent("download"), p.keyboard.press("Enter")]), md = readFileSync(await d.path(), "utf8");
    assert.equal(d.suggestedFilename(), "suspicious.exe.assay.md");
    for (const h of ["## Findings", "## Indicators", "## Provenance", "## History", "## Next steps", "## How it was analysed"]) assert.ok(md.includes(h), h);
    assert.match(md, /Decoding search: skipped \(not text\)/);
    await p.keyboard.press("Control+k"); await p.keyboard.type("Save a report as JSON");
    const [j] = await Promise.all([p.waitForEvent("download"), p.keyboard.press("Enter")]), json = JSON.parse(readFileSync(await j.path(), "utf8"));
    assert.equal(json.file.format, "Windows executable"); assert.ok(json.findings.some((f) => f.title === "May inject code into other processes"));
  },
  "a CTF video: tracks, the subtitle text, the free box, frames and the audio spectrogram": async (p) => {
    await give(p, "ctf.mp4", readFileSync(new URL("./corpus/ctf.mp4", import.meta.url))); await heading(p).filter({ hasText: "ctf.mp4" }).waitFor(); await ready(p);
    await finding(p, "Data in a free box").getByText(/flag\{free_box_after_the_media\}/).waitFor();
    await inspector(p).getByText("flag{metadata_comment}").waitFor(); await inspector(p).getByText(/^Subtitles, tx3g/).waitFor();
    await inspector(p).getByRole("img", { name: /^Spectrogram, 0 to 22,050 Hz/ }).waitFor({ timeout: 15000 });
    const video = inspector(p).getByLabel("Video");
    await p.waitForFunction(() => document.querySelector("video[aria-label=Video]")?.readyState >= 2, null, { timeout: 15000 });
    await video.evaluate((v) => { v.currentTime = 1.5; return new Promise((r) => v.addEventListener("seeked", r, { once: true })); });
    await inspector(p).getByRole("button", { name: "Save this frame as a layer" }).click();
    await heading(p).filter({ hasText: /^ctf\.mp4 at 1\.50 s\.png$/ }).waitFor(); await ready(p);
    assert.match(await inspector(p).locator("p.mono").first().textContent(), /^PNG image$/);
    await p.getByRole("navigation", { name: "Layers" }).getByRole("button", { name: "ctf.mp4", exact: true }).click();
    await tabTo(p, "Structure"); await p.getByRole("complementary", { name: "Findings and structure" }).getByRole("button", { name: "Open Track 3 (subtitles)" }).click();
    await heading(p).filter({ hasText: "Track 3 (subtitles)" }).waitFor(); await tabTo(p, "Strings"); await inspector(p).getByText(/flag\{subtitle_track\}/).first().waitFor();
  },
  "a file opened after another starts at its own row width": async (p) => {
    const buf = Buffer.alloc(1500); for (let i = 0; i < 1500; i++) buf[i] = (i * 7919) % 251;
    await give(p, "small.bin", buf); await heading(p).filter({ hasText: "small.bin" }).waitFor(); await ready(p);
    await p.keyboard.press("3"); assert.equal(await p.getByLabel("Row width in bytes").inputValue(), "32");
  },
  "two different files of the same size both open": async (p) => {
    const a = Buffer.alloc(1 << 20, 7), c = Buffer.from(a); c[1] = 9;
    await give(p, "first.bin", a); await heading(p).filter({ hasText: "first.bin" }).waitFor(); await ready(p);
    await give(p, "second.bin", c); await heading(p).filter({ hasText: "second.bin" }).waitFor({ timeout: 4000 });
    await p.getByRole("button", { name: "Close first.bin" }).waitFor();
  },
  "search, stepping, marks and settings survive a reload": async (p) => {
    const fw = readFileSync(new URL("../public/specimens/kestrel-fw.bin", import.meta.url)), first = fw.indexOf("frequency_khz"), second = fw.indexOf("frequency_khz", first + 1);
    const cur = () => p.evaluate(() => document.querySelector("[aria-label=Bytes] .bg-bone")?.dataset.at);
    // Keys pressed while the palette fades out must reach the workspace, not the closing search box.
    await p.keyboard.press("Control+k"); await p.keyboard.type("frequency_khz"); await p.keyboard.press("Enter"); await p.keyboard.press("n");
    await heading(p).filter({ hasText: "“frequency_khz”" }).waitFor(); await p.getByText("150 matches").waitFor();
    await p.getByRole("dialog", { name: "Search and commands" }).waitFor({ state: "detached" });
    await p.waitForFunction((at) => document.querySelector("[aria-label=Bytes] .bg-bone")?.dataset.at === String(at), second, { timeout: 3000 });
    await p.keyboard.press("N"); await p.waitForFunction((at) => document.querySelector("[aria-label=Bytes] .bg-bone")?.dataset.at === String(at), first, { timeout: 3000 }); assert.equal(await cur(), String(first));
    await p.keyboard.press("m"); await p.getByLabel("Mark name").fill("radio table"); await p.getByLabel("Mark name").blur();
    await p.keyboard.press("4"); await p.reload(); await ready(p);
    assert.equal(await p.getByLabel("Mark name").inputValue(), "radio table");
    assert.equal(await p.getByRole("radio", { name: "Trace" }).getAttribute("aria-checked"), "true");
    await p.keyboard.press("Control+k"); await p.keyboard.type("zzqqxx"); await p.keyboard.press("Enter"); await p.getByRole("alert").filter({ hasText: "No match" }).waitFor();
    await p.keyboard.press("Control+k"); await p.keyboard.type("0x6e800"); await p.keyboard.press("Enter"); await heading(p).filter({ hasText: "Byte 0x6E800" }).waitFor();
  },
  "listening plays, moves the playhead and stops": async (p) => {
    await open(p, /Bells/); await p.keyboard.press("4"); await settled(p); await p.keyboard.press(" ");
    await p.getByRole("button", { name: "Stop" }).waitFor(); await p.waitForFunction(() => window.__scope.playAt > 5000, null, { timeout: 5000 });
    await p.keyboard.press(" "); await p.getByRole("button", { name: "Listen to the file" }).waitFor(); assert.equal(await p.evaluate(() => window.__scope.playAt), -1);
  },
  "structure, strings, filters and downloads": async (p) => {
    await open(p, /Linux program/); await tabTo(p, "Structure"); await p.getByLabel("Filter structure").fill(".text"); await p.getByRole("button", { name: /^\.text/ }).click();
    await heading(p).filter({ hasText: ".text" }).waitFor();
    await p.keyboard.press("Escape"); await p.keyboard.press("Escape"); await tabTo(p, "Strings"); await p.getByLabel("Filter strings").fill("cannot read manifest");
    await p.getByRole("button", { name: /courier: cannot read manifest/ }).first().waitFor();
    const [d] = await Promise.all([p.waitForEvent("download"), p.getByRole("button", { name: "Save these bytes" }).click()]); assert.match(d.suggestedFilename(), /^courier\./);
    await open(p, /Bitmap/); await p.getByAltText("BMP image decoded").waitFor(); assert.equal(await p.getByAltText("BMP image decoded").evaluate((i) => i.naturalWidth), 720);
    await p.getByLabel("Colour").selectOption("entropy"); await p.getByText("OrderedRandom").waitFor();
  },
  "bad input is explained and nothing breaks": async (p) => {
    await tabTo(p, "Treat"); await p.getByRole("button", { name: "gzip", exact: true }).click(); await p.getByRole("alert").filter({ hasText: "not a valid compressed stream" }).waitFor();
    await p.keyboard.press("Control+o"); await p.getByTestId("file").setInputFiles({ name: "nothing.bin", mimeType: "application/octet-stream", buffer: Buffer.alloc(0) }); await p.getByRole("alert").filter({ hasText: "is empty" }).waitFor();
    await p.getByTestId("file").setInputFiles({ name: "tiny.bin", mimeType: "application/octet-stream", buffer: Buffer.from([1]) }); await ready(p); await heading(p).filter({ hasText: "tiny.bin" }).waitFor();
    for (const k of ["2", "3", "4", "1"]) { await p.keyboard.press(k); await p.waitForTimeout(120); }
    await p.getByRole("button", { name: "Close tiny.bin" }).click(); await p.getByRole("button", { name: "Close kestrel-fw.bin" }).click(); await p.getByRole("dialog", { name: "Open a file" }).waitFor();
  },
  "phone: phones, tablets and narrow windows are turned away": async (p) => {
    await p.getByRole("alert").filter({ hasText: "Make this window wider" }).waitFor();
    const t = await (await b.newContext({ viewport: { width: 1180, height: 820 }, hasTouch: true, isMobile: true })).newPage();
    await t.goto(URL_); await t.getByRole("heading", { name: "Assay needs a desktop computer" }).waitFor(); await t.context().close();
  },
  "the smallest desktop window: nothing overflows, every workspace fits": async (p) => {
    assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    for (const w of ["Structure", "Investigate", "Lab", "Overview"]) { await p.getByRole("radiogroup", { name: "Workspace" }).getByRole("radio", { name: w }).click(); assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth), w); }
    await tabTo(p, "Treat"); await inspector(p).getByRole("button", { name: "Solve: look for a flag" }).waitFor();
  },
};
// A companion with stand-in tools, for the lab test. It only listens on 127.0.0.1.
const stub = (t) => JSON.stringify(["node", fileURLToPath(new URL("./stubs/tool.mjs", import.meta.url)), t]);
(await import("node:fs")).writeFileSync(new URL("../dist/companion.json", import.meta.url), JSON.stringify({ url: "http://127.0.0.1:7399", token: "e2e-token" }));
const companion = spawn(process.execPath, [fileURLToPath(new URL("../companion/assay-companion.mjs", import.meta.url))], { env: { ...process.env, ASSAY_PORT: "7399", ASSAY_TOKEN: "e2e-token", ASSAY_TOOL_CAPA: stub("capa"), ASSAY_TOOL_FLOSS: stub("floss"), ASSAY_TOOL_RADARE2: stub("r2") }, stdio: "ignore" });
let bad = 0;
const only = process.argv[2], list = Object.entries(tests).filter(([n]) => !only || n.includes(only));
const one = async ([name, run]) => {
  const phone = name.startsWith("phone"), small = name.startsWith("the smallest"), c = await b.newContext({ viewport: phone ? { width: 390, height: 844 } : small ? { width: 1024, height: 700 } : { width: 1440, height: 900 }, acceptDownloads: true }), p = await c.newPage(), errors = [];
  p.setDefaultTimeout(9000); p.on("pageerror", (e) => errors.push(e.message)); p.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  try { await p.goto(URL_); if (phone) { await run(p); assert.deepEqual(errors, []); console.log("ok   ", name); await c.close(); return; } await p.locator("header").waitFor(); await p.waitForFunction(() => window.__scope?.plan); await ready(p); await settled(p); await run(p); assert.deepEqual(errors, []); console.log("ok   ", name); }
  catch (e) { bad++; console.log("FAIL ", name, "\n      ", e.message.split("\n").slice(0, 6).join("\n       "), errors); }
  await c.close();
};
for (let i = 0; i < list.length; i += 3) await Promise.all(list.slice(i, i + 3).map(one));
companion.kill(); (await import("node:fs")).rmSync(new URL("../dist/companion.json", import.meta.url), { force: true }); await b.close(); console.log(bad ? `${bad} failed` : `${list.length} passed`); process.exit(bad ? 1 : 0);
