import { analyse } from "./analyse";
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
    const named = name ? nameCheck(name, analysis) : null;
    if (named) analysis.findings.unshift({ ...named, id: "name" });
    post({ analysis });
  } catch (err) { post({ error: String(err) }); }
};
