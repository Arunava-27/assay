import { toAddress } from "./address";
import type { Analysis, Finding, Indicator, Nested, Part } from "./types";

/** Everything that connects to a stretch of bytes: the structures it is inside, its program address, the findings and
 *  indicators that overlap it, and the objects extracted from it. */
export function related(a: Analysis, start: number, end: number) {
  const over = (x: { start: number; end: number }) => x.start < end && x.end > start, path: Part[] = [];
  for (let level = a.parts; ;) { const p = level.find((x) => start >= x.start && start < x.end); if (!p) break; path.push(p); level = p.children ?? []; }
  const findings: Finding[] = a.findings.filter(over), indicators: Indicator[] = (a.intel?.indicators ?? []).filter((x) => x.at < end && x.at + x.value.length * (x.wide ? 2 : 1) > start);
  const nested: Nested[] = (a.nested ?? []).filter((n) => n.from.start < end && n.from.end > start);
  return { path: path.map((p) => p.name), parts: path, address: toAddress(a, start), findings, indicators, nested };
}
