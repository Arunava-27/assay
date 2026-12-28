import type { Analysis } from "./types";

/** What to do next, chosen from what the analysis found. go names the panel or action that does it. */
export interface Step { title: string; why: string; go: "repair" | "code" | "lab" | "rules" | "treat" | "inside" | "carve" | "sandbox" }
const REPAIRABLE = new Set(["PNG image", "Android DEX code", "U-Boot image", "GPT partition table", "Windows executable"]);

export function suggest(a: Analysis): Step[] {
  const out: Step[] = [], has = (t: RegExp) => a.findings.some((f) => t.test(f.title)), prog = a.parts.find((p) => p.program || /^(ELF|Mach-O)/.test(p.name));
  const broken = a.parts.find((p) => p.check && !p.check.ok && REPAIRABLE.has(p.name));
  if (broken) out.push({ title: "Repair checksums", why: `The ${broken.name} fails a checksum. Assay can recompute it on a working copy and leave the original as it is.`, go: "repair" });
  if (has(/^Packed or obfuscated$/)) out.push({ title: "Send it to a sandbox to unpack", why: "Packed code shows itself only when it runs. An isolated sandbox can run it and report what it did; static tools see only the packer.", go: "sandbox" });
  if (prog?.fields?.some((f) => f.name === "Entry point")) out.push({ title: "Disassemble the entry point", why: `The ${prog.name}'s first instructions show what it does before anything else, and whether they match its imports.`, go: "code" });
  if (prog) out.push({ title: "Run capa and Ghidra in the Lab", why: "Imports say what a program can call. capa and Ghidra read the code itself, to show what it does call, and where.", go: "lab" });
  if (a.nested?.some(function stopped(n): boolean { return !!n.skipped || n.children.some(stopped); })) out.push({ title: "Open what the limits stopped", why: "Some objects inside were not opened because of the depth, size or time limit. They are listed under Inside, in Structure.", go: "inside" });
  const embedded = a.parts.filter((p) => !(p.start === 0 && a.parts.length === 1)).length;
  if (embedded >= 2 || (embedded && a.parts[0]?.start !== 0)) out.push({ title: "Export carved files", why: `${embedded} files are embedded here. Exporting copies each one out, checks it stands on its own, and writes a manifest with hashes.`, go: "carve" });
  const dense = (a.regions ?? []).filter((r) => r.kind === "dense" && r.end - r.start >= 4096 && !a.parts.some((p) => p.start < r.end && p.end > r.start));
  if (dense.length && !has(/^Hidden with a repeating key|^Decodes to a flag/)) out.push({ title: "Try to unlock the random-looking bytes", why: "Random-looking bytes that are not a known format are compressed, encrypted or packed. The Treat tab can try XOR keys, known plaintext and decoding chains.", go: "treat" });
  if ((a.intel?.indicators ?? []).some((x) => x.kind === "URL" || x.kind === "IP address" || x.kind === "Domain")) out.push({ title: "Turn the indicators into YARA rules", why: "The addresses and hosts it names can find related files. The Rules tab runs YARA against any file you open.", go: "rules" });
  return out.slice(0, 6);
}
