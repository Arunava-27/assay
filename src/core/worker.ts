import { analyse } from "./analyse";
import { solve } from "./ctf";
import { explore } from "./explore";
import { hashes } from "./hash";
import { nameCheck } from "./signatures";
/** One job per message. Posts the hashes first, so the file's marks can load before the slower analysis finishes. */
self.onmessage = (e: MessageEvent<{ id: string; bytes: Uint8Array; name?: string }>) => {
  const { id, bytes, name } = e.data, post = (m: object) => self.postMessage({ id, ...m });
  try {
    post({ stage: "Fingerprint" });
    post({ hashes: hashes(bytes) });
    const analysis = analyse(bytes, (stage) => post({ stage })), t = performance.now();
    post({ stage: "Inside" });
    try { analysis.nested = explore(bytes, analysis); analysis.modules.push({ name: "Inside", status: "done", millis: performance.now() - t }); }
    catch (err) { analysis.modules.push({ name: "Inside", status: "failed", millis: performance.now() - t, note: String(err) }); }
    // The name is compared with the content, never used to decide what the content is.
    // Text with no flag in sight may be a flag under layers of encoding: search a few levels deep, briefly.
    let shown = 0;
    for (let i = 0; i < Math.min(bytes.length, 65536); i++) if ((bytes[i] >= 32 && bytes[i] < 127) || bytes[i] === 10 || bytes[i] === 13) shown++;
    // Costly modules run only where what was found says they can help, and the analysis records why each was skipped.
    const textual = shown / Math.max(1, Math.min(bytes.length, 65536)) > 0.95, flagged = analysis.findings.some((f) => f.method === "Flag pattern");
    const skip = !textual ? "not text" : bytes.length > 1 << 20 ? "larger than 1 MB" : flagged ? "a flag is already in plain sight" : "";
    if (skip) analysis.modules.push({ name: "Decoding search", status: "skipped", millis: 0, note: skip });
    else {
      post({ stage: "Decoding" });
      const t1 = performance.now();
      const r = solve(bytes, { millis: 1500 });
      if (r?.steps.length) analysis.findings.unshift({ id: "solve", title: "Decodes to a flag", detail: `${r.steps.map((x) => x.name).join(" → ")} gives ${r.flag}`, start: 0, end: bytes.length,
        action: { do: "chain", steps: r.steps }, label: "Open", confidence: "high", method: "Decoding search", evidence: "Each step was applied to the bytes, and the flag appears in what came out." });
      analysis.modules.push({ name: "Decoding search", status: "done", millis: performance.now() - t1, note: r ? `found ${r.flag}` : "no flag within six steps" });
    }
    const named = name ? nameCheck(name, analysis) : null;
    if (named) analysis.findings.unshift({ ...named, id: "name" });
    post({ analysis });
  } catch (err) { post({ error: String(err) }); }
};
