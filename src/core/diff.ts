import { sha256 } from "./hash";
import type { Analysis, Part } from "./types";

/** changed: differing bytes where both files have bytes. extra: how much longer one is. prefix and suffix: bytes the two share
 *  at the start and end, which is how an insertion shows up. sections: for programs, which sections changed. */
export interface Diff { same: boolean; changed: number; extra: number; prefix: number; suffix: number; runs: { start: number; end: number }[]; sections?: { name: string; status: "same" | "changed" | "added" | "removed" }[] }

export function diff(a: Uint8Array, b: Uint8Array, aa?: Analysis, ab?: Analysis, maxRuns = 20_000): Diff {
  const n = Math.min(a.length, b.length), runs: Diff["runs"] = [];
  let changed = 0, prefix = 0, suffix = 0;
  while (prefix < n && a[prefix] === b[prefix]) prefix++;
  while (suffix < n - prefix && a[a.length - 1 - suffix] === b[b.length - 1 - suffix]) suffix++;
  for (let i = prefix; i < n; i++) if (a[i] !== b[i]) {
    changed++;
    const last = runs.at(-1);
    if (last && last.end === i) last.end = i + 1; else if (runs.length < maxRuns) runs.push({ start: i, end: i + 1 });
  }
  const out: Diff = { same: !changed && a.length === b.length, changed, extra: Math.abs(a.length - b.length), prefix, suffix, runs };
  // A program's sections come from its section table; anything else's from its top-level structure.
  const kids = (x?: Analysis): Pick<Part, "name" | "start" | "end">[] => { const p = x?.parts[0]; return p?.program ? p.program.sections.filter((c) => c.size).map((c) => ({ name: c.name, start: c.offset, end: c.offset + c.size })) : p?.children?.filter((c) => !/header|stub/i.test(c.name)) ?? []; };
  if (kids(aa).length) {
    const hash = (bytes: Uint8Array, p: Pick<Part, "start" | "end">) => sha256(bytes.subarray(p.start, p.end)), bs = new Map(kids(ab).map((p) => [p.name, p]));
    out.sections = kids(aa).map((p) => { const q = bs.get(p.name); bs.delete(p.name); return { name: p.name, status: !q ? "removed" as const : hash(a, p) === hash(b, q) ? "same" as const : "changed" as const }; });
    for (const name of bs.keys()) out.sections.push({ name, status: "added" });
  }
  return out;
}
