import { analyse } from "./analyse";
import { hashes } from "./hash";
/** One job per message. Posts the hashes first, so the file's marks can load before the slower analysis finishes. */
self.onmessage = (e: MessageEvent<{ id: string; bytes: Uint8Array }>) => {
  const { id, bytes } = e.data, post = (m: object) => self.postMessage({ id, ...m });
  try {
    post({ stage: "Fingerprint" });
    post({ hashes: hashes(bytes) });
    post({ analysis: analyse(bytes, (stage) => post({ stage })) });
  } catch (err) { post({ error: String(err) }); }
};
