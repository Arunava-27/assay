import { analyse } from "./analyse";
import { explore } from "./explore";
import { hashes } from "./hash";
/** One job per message. Posts the hashes first, so the file's marks can load before the slower analysis finishes. */
self.onmessage = (e: MessageEvent<{ id: string; bytes: Uint8Array }>) => {
  const { id, bytes } = e.data, post = (m: object) => self.postMessage({ id, ...m });
  try {
    post({ stage: "Fingerprint" });
    post({ hashes: hashes(bytes) });
    const analysis = analyse(bytes, (stage) => post({ stage })), t = performance.now();
    post({ stage: "Inside" });
    try { analysis.nested = explore(bytes, analysis); analysis.modules.push({ name: "Inside", status: "done", millis: performance.now() - t }); }
    catch (err) { analysis.modules.push({ name: "Inside", status: "failed", millis: performance.now() - t, note: String(err) }); }
    post({ analysis });
  } catch (err) { post({ error: String(err) }); }
};
