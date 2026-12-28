import type { Hashes } from "./hash";
import type { Step } from "./next";
import type { Analysis } from "./types";
import { hex, size, stamp } from "./units";

export interface ReportInput {
  name: string; size: number; hashes?: Hashes; analysis?: Analysis; chain: { name: string; how: string; sha256?: string }[]; marks: { name: string; start: number; end: number }[];
  history: { at: number; text: string }[]; next: Step[]; edits?: { at: number; before: number[]; after: number[]; why?: string }[]; compare?: string; created: number;
}
const range = (x: { start: number; end: number }) => `${hex(x.start, 6)} to ${hex(x.end, 6)}`, when = (ms: number) => stamp(Math.floor(ms / 1000));

/** The investigation as a document a person can read and check: every finding with how sure it is and why. */
export function reportMarkdown(r: ReportInput): string {
  const a = r.analysis, h = r.hashes, L: string[] = [];
  L.push(`# ${r.name}`, "", `Report made by Assay on ${when(r.created)}. Nothing in this report comes from running the file: every finding was read from its bytes.`, "");
  L.push("## Summary", "", `- ${r.size.toLocaleString("en")} bytes. ${a?.format ?? "Not analysed"}.${a ? ` ${a.entropy.toFixed(2)} bits per byte.` : ""}`);
  if (h) L.push(`- MD5 ${h.md5}`, `- SHA-1 ${h.sha1}`, `- SHA-256 ${h.sha256}`, `- CRC-32 ${h.crc32}`);
  if (a) L.push(`- ${a.findings.length} findings, ${(a.intel?.indicators ?? []).length} indicators, ${a.nested?.length ?? 0} objects opened inside.`);
  if (r.compare) L.push(`- ${r.compare}`);
  L.push("", "## Findings", "", "High confidence means verified against the bytes, medium consistent but not cross-checked, low a weak hint.", "");
  for (const f of a?.findings ?? []) L.push(`- **${f.title}** (${f.confidence} confidence, ${f.method.toLowerCase()}). ${f.detail}`, `  Evidence: ${f.evidence} At ${range(f)}.`);
  if (!a?.findings.length) L.push("- None.");
  L.push("", "## Indicators", "");
  for (const x of a?.intel?.indicators ?? []) L.push(`- ${x.kind}: \`${x.value}\` at ${hex(x.at)}${x.wide ? " (UTF-16)" : ""}`);
  if (!a?.intel?.indicators.length) L.push("- None found.");
  L.push("", "## Inside", "");
  const walk = (ns: NonNullable<Analysis["nested"]>, d: number) => { for (const n of ns) { L.push(`${"  ".repeat(d)}- ${n.name}: ${n.skipped ?? `${n.format}, ${size(n.size)}, SHA-256 ${n.sha256}`}`); walk(n.children, d + 1); } };
  walk(a?.nested ?? [], 0);
  if (!a?.nested?.length) L.push("- Nothing was found inside.");
  L.push("", "## Provenance", "", ...r.chain.map((c) => `- ${c.name}: ${c.how}${c.sha256 ? ` SHA-256 ${c.sha256}` : ""}`));
  if (r.edits?.length) { L.push("", "Edits on this working copy, in order (the original is unchanged):"); for (const e of r.edits) L.push(`- ${hex(e.at)}: ${e.before.map((x) => x.toString(16).padStart(2, "0")).join(" ") || "nothing"} → ${e.after.map((x) => x.toString(16).padStart(2, "0")).join(" ") || "nothing"}${e.why ? ` (${e.why})` : ""}`); }
  L.push("", "## Marks", "", ...(r.marks.length ? r.marks.map((m) => `- ${range(m)}: ${m.name}`) : ["- None."]));
  L.push("", "## History", "", ...(r.history.length ? r.history.map((x) => `- ${when(x.at)}: ${x.text}`) : ["- Nothing recorded."]));
  L.push("", "## Next steps", "", ...(r.next.length ? r.next.map((s) => `- **${s.title}**. ${s.why}`) : ["- None suggested."]));
  L.push("", "## How it was analysed", "", ...(a?.modules ?? []).map((m) => `- ${m.name}: ${m.status}${m.note ? ` (${m.note})` : ""}, ${Math.round(m.millis)} ms`), "");
  return L.join("\n");
}
/** The same facts as JSON, for other tools. */
export function reportJson(r: ReportInput): string {
  const a = r.analysis;
  return JSON.stringify({ tool: "Assay", kind: "report", created: new Date(r.created).toISOString(), statement: "Read from the bytes; nothing was run.",
    file: { name: r.name, size: r.size, ...r.hashes, format: a?.format, entropy: a?.entropy }, findings: a?.findings.map(({ id: _id, ...f }) => f) ?? [], indicators: a?.intel?.indicators ?? [],
    inside: a?.nested ?? [], parts: a?.parts.map((p) => ({ name: p.name, start: p.start, end: p.end, check: p.check, fields: p.fields })) ?? [], provenance: r.chain, edits: r.edits ?? [], marks: r.marks,
    history: r.history.map((x) => ({ at: new Date(x.at).toISOString(), text: x.text })), next: r.next, modules: a?.modules ?? [] }, null, 1);
}
