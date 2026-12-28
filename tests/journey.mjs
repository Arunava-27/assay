/** Drives the built app in Chrome the way a person would. Run `npm start` first, then `npm run test:e2e`. */
import assert from "node:assert/strict";
import { chromium } from "playwright-core";
const URL_ = process.env.ASSAY_URL ?? "http://127.0.0.1:4173/";
const b = await chromium.launch({ executablePath: process.env.CHROME ?? "/usr/bin/google-chrome", args: ["--enable-gpu", "--use-angle=gl", "--ignore-gpu-blocklist", "--autoplay-policy=no-user-gesture-required"] });
const inspector = (p) => p.getByRole("complementary", { name: "Inspector" }), heading = (p) => inspector(p).getByRole("heading", { level: 2 });
const ready = (p) => p.getByText("Studying").first().waitFor({ state: "hidden" });
const settled = (p) => p.waitForFunction(() => window.__scope && !window.__scope.moving && window.__scope.plan);
const open = async (p, name) => { await p.keyboard.press("Control+o"); await p.getByRole("button", { name }).click(); await ready(p); await settled(p); };
const finding = (p, title) => p.getByRole("complementary", { name: "Findings and structure" }).locator(".row", { hasText: title });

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
    await ready(p); await settled(p);
    for (const lens of ["map", "rows", "trace", "cube"]) {
      await p.keyboard.press({ map: "1", cube: "2", rows: "3", trace: "4" }[lens]); await settled(p); await p.waitForTimeout(1100);
      const off = await p.evaluate(() => {
        const s = window.__scope, g = s.gl; s.setColor("value", 0, false); s.setSelection({ start: 777, end: 778 }); s.dim = 1; s.boost = 9; s.draw();
        const W = s.canvas.width, H = s.canvas.height, px = new Float32Array(W * H * 4); g.bindFramebuffer(g.FRAMEBUFFER, s.fbo); g.readPixels(0, 0, W, H, g.RGBA, g.FLOAT, px); g.bindFramebuffer(g.FRAMEBUFFER, null);
        if (s.lens === "map" || s.lens === "rows") for (let i = 0; i < px.length; i += 4) px[i] /= Math.max(1, px[i + 3]); // flat lenses average what overlaps
        let m = 0, sx = 0, sy = 0, c = 0; for (let i = 0; i < px.length; i += 4) m = Math.max(m, px[i]);
        for (let i = 0; i < W * H; i++) if (px[i * 4] > m * 0.95) { sx += i % W; sy += Math.floor(i / W); c++; }
        const [x, y] = s.at(777); s.setSelection(null); return Math.hypot((sx / c + 0.5) / s.dpr - x, s.H - (sy / c + 0.5) / s.dpr - y);
      });
      assert.ok(off < 3, `${lens}: drawn ${off.toFixed(1)}px away`);
    }
    const g = await p.evaluate(() => { const s = window.__scope; return [s.plan.n, s.plan.bytes.length]; }); assert.deepEqual(g, [1500, 1500]);
  },
  "search, stepping, marks and settings survive a reload": async (p) => {
    await p.keyboard.press("Control+k"); await p.keyboard.type("frequency_khz"); await p.keyboard.press("Enter");
    await heading(p).filter({ hasText: "“frequency_khz”" }).waitFor(); await p.getByText("150 matches").waitFor();
    const cur = () => p.evaluate(() => document.querySelector("[aria-label=Bytes] .bg-bone")?.dataset.at), a = await cur(); await p.keyboard.press("n"); await p.waitForTimeout(80); assert.ok(+(await cur()) > +a);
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
    await open(p, /Linux program/); await p.getByRole("tab", { name: "Structure" }).click(); await p.getByLabel("Filter structure").fill(".text"); await p.getByRole("button", { name: /^\.text/ }).click();
    await heading(p).filter({ hasText: ".text" }).waitFor();
    await p.keyboard.press("Escape"); await p.keyboard.press("Escape"); await p.getByRole("tab", { name: "Strings" }).click(); await p.getByLabel("Filter strings").fill("cannot read manifest");
    await p.getByRole("button", { name: /courier: cannot read manifest/ }).first().waitFor();
    const [d] = await Promise.all([p.waitForEvent("download"), p.getByRole("button", { name: "Save these bytes" }).click()]); assert.match(d.suggestedFilename(), /^courier\./);
    await open(p, /Bitmap/); await p.getByAltText("BMP image decoded").waitFor(); assert.equal(await p.getByAltText("BMP image decoded").evaluate((i) => i.naturalWidth), 720);
    await p.getByLabel("Colour").selectOption("entropy"); await p.getByText("OrderedRandom").waitFor();
  },
  "bad input is explained and nothing breaks": async (p) => {
    await p.getByRole("tab", { name: "Treat" }).click(); await p.getByRole("button", { name: "gzip", exact: true }).click(); await p.getByRole("alert").filter({ hasText: "not a valid compressed stream" }).waitFor();
    await p.keyboard.press("Control+o"); await p.getByTestId("file").setInputFiles({ name: "nothing.bin", mimeType: "application/octet-stream", buffer: Buffer.alloc(0) }); await p.getByRole("alert").filter({ hasText: "is empty" }).waitFor();
    await p.getByTestId("file").setInputFiles({ name: "tiny.bin", mimeType: "application/octet-stream", buffer: Buffer.from([1]) }); await ready(p); await heading(p).filter({ hasText: "tiny.bin" }).waitFor();
    for (const k of ["2", "3", "4", "1"]) { await p.keyboard.press(k); await p.waitForTimeout(120); }
    await p.getByRole("button", { name: "Close tiny.bin" }).click(); await p.getByRole("button", { name: "Close kestrel-fw.bin" }).click(); await p.getByRole("dialog", { name: "Open a file" }).waitFor();
  },
  "phone: panels open over the drawing and nothing overflows": async (p) => {
    assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await p.getByRole("button", { name: "Findings panel" }).click(); await finding(p, "gzip stream").waitFor(); await p.getByRole("button", { name: "Findings panel" }).click();
    await p.getByRole("button", { name: "Inspector panel" }).click(); await heading(p).waitFor();
  },
};
let bad = 0;
const only = process.argv[2], list = Object.entries(tests).filter(([n]) => !only || n.includes(only));
const one = async ([name, run]) => {
  const phone = name.startsWith("phone"), c = await b.newContext({ viewport: phone ? { width: 390, height: 844 } : { width: 1440, height: 900 }, acceptDownloads: true }), p = await c.newPage(), errors = [];
  p.setDefaultTimeout(9000); p.on("pageerror", (e) => errors.push(e.message)); p.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  try { await p.goto(URL_); await p.locator("header").waitFor(); await p.waitForFunction(() => window.__scope?.plan); await ready(p); await settled(p); await run(p); assert.deepEqual(errors, []); console.log("ok   ", name); }
  catch (e) { bad++; console.log("FAIL ", name, "\n      ", e.message.split("\n").slice(0, 6).join("\n       "), errors); }
  await c.close();
};
for (let i = 0; i < list.length; i += 3) await Promise.all(list.slice(i, i + 3).map(one));
await b.close(); console.log(bad ? `${bad} failed` : `${list.length} passed`); process.exit(bad ? 1 : 0);
