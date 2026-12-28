import { analyse } from "./analyse";
self.onmessage = (e: MessageEvent<{ id: string; bytes: Uint8Array }>) => {
  try { self.postMessage({ id: e.data.id, analysis: analyse(e.data.bytes) }); }
  catch (err) { self.postMessage({ id: e.data.id, error: String(err) }); }
};
