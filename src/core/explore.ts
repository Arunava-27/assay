import { analyse } from "./analyse";
import { TooBig } from "./decode";
import { deriveSync } from "./derive";
import { sha256 } from "./hash";
import type { Analysis, Nested, Part } from "./types";
import { size } from "./units";

export type { Nested };
/** depth: levels opened below the file. bytes: total that extraction may produce. millis: time for the whole walk. nodes: objects opened. */
export interface Limits { depth: number; bytes: number; millis: number; nodes: number }
export const LIMITS: Limits = { depth: 3, bytes: 128 * 1024 * 1024, millis: 4000, nodes: 300 };

/** Opens every object the parsers can extract (archive members, compressed streams, PDF streams, firmware payloads), analyses
 *  it, and repeats inside it. Each node keeps the record that rebuilds its bytes from its parent's. A limit that stops the
 *  walk is written on the node it stopped, never applied silently. */
export function explore(b: Uint8Array, a: Analysis, limits: Partial<Limits> = {}): Nested[] {
  const L = { ...LIMITS, ...limits }, t0 = performance.now();
  let used = 0, opened = 0;
  const walk = (bytes: Uint8Array, an: Analysis, depth: number): Nested[] => {
    const found: Part[] = [], visit = (p: Part) => { if (p.extract && !p.leaf) found.push(p); p.children?.forEach(visit); };
    an.parts.forEach(visit);
    return found.map((p) => {
      // A gzip stream that records its original file name is better known by that name.
      const node: Nested = { name: p.name === "gzip stream" && p.note ? p.note : p.name, from: p.extract!, size: 0, format: "", findings: 0, sha256: "", children: [] };
      const stop = depth > L.depth ? `the depth limit is ${L.depth} level${L.depth === 1 ? "" : "s"}` : opened >= L.nodes ? `the limit of ${L.nodes} objects was reached`
        : performance.now() - t0 > L.millis ? `the time limit of ${L.millis / 1000} s was reached` : "";
      if (stop) return { ...node, skipped: `Not opened: ${stop}.` };
      let inner: Uint8Array;
      try { inner = deriveSync(bytes, p.extract!, L.bytes - used); }
      catch (e) { return { ...node, skipped: e instanceof TooBig ? `Not opened: it would pass the size limit of ${size(L.bytes)} for everything opened.` : `Not opened: ${e instanceof Error ? e.message : String(e)}` }; }
      used += inner.length; opened++;
      const ia = analyse(inner);
      return { ...node, size: inner.length, format: ia.format, findings: ia.findings.length, sha256: sha256(inner), children: walk(inner, ia, depth + 1) };
    });
  };
  return walk(b, a, 1);
}
