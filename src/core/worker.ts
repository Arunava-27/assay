import { analyse } from "./analyse";
import { sha256 } from "./hash";
/** One job per message. Posts the hash first, so the file's marks can load before the slower analysis finishes. */
self.onmessage = (e: MessageEvent<{ id: string; bytes: Uint8Array }>) => {
  const { id, bytes } = e.data, post = (m: object) => self.postMessage({ id, ...m });
  try {
    post({ stage: "Fingerprint" });
    post({ sha256: sha256(bytes) });
    post({ analysis: analyse(bytes, (stage) => post({ stage })) });
  } catch (err) { post({ error: String(err) }); }
};
