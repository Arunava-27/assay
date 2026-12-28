import { motion } from "motion/react";
import { useEffect, useMemo, useRef, useState } from "react";
import { hasAddresses, toOffset } from "../core/address";
import { hex, size } from "../core/analyse";
import { LENSES } from "../core/layout";
import type { Part } from "../core/types";
import { activate, addMark, compareWith, exportCarved, redoEdit, repairChecksums, savePatch, undoEdit, saveRecipe, solveScope, detectRows, listen, openSample, resetView, reveal, run, SAMPLES, save, scope, search, select, selectPart, showRepeats, useCurrent, useStore } from "../store";
import { COLOR_NAME, LENS_NAME } from "./Stage";
import type { ColorMode } from "../gl/scope";

type Item = { t: string; d?: string; k?: string; go: () => void };
const set = useStore.setState;
const fuzzy = (q: string, t: string) => { const s = t.toLowerCase(); if (s.includes(q)) return s.startsWith(q) ? 3 : 2; let i = 0; for (const c of s) if (c === q[i]) i++; return i === q.length && q.length > 2 ? 0.5 : 0; };
export function Palette() {
  const now = useStore((s) => s.palette), kept = useRef(""), q = now ?? kept.current, spec = useCurrent(), specimens = useStore((s) => s.specimens), [i, setI] = useState(0), list = useRef<HTMLDivElement>(null), back = useRef(document.activeElement as HTMLElement | null), input = useRef<HTMLInputElement>(null), open = now !== null;
  // Also when reopened mid-fade. While it fades out the box must give up focus, or keys meant for the workspace type into it.
  useEffect(() => { if (open) input.current?.focus(); else input.current?.blur(); }, [open]);
  kept.current = q; // the text stays put while the palette fades out
  const shut = () => { set({ palette: null }); input.current?.blur(); back.current?.focus?.(); };
  const items = useMemo<Item[]>(() => {
    const s = q.trim(), l = s.toLowerCase(), n = spec?.bytes.length ?? 0, out: Item[] = [];
    const goto = (at: number, name: string) => () => { select(at, at + 1, name); reveal(Math.max(0, at - 512), Math.min(n, at + 512)); set({ cursor: at }); };
    if (/^(0x)?[0-9a-f]+$/i.test(s) && (/^0x/i.test(s) || /^\d+$/.test(s))) {
      const at = Number(s), a = spec?.analysis, mapped = a && toOffset(a, at);
      if (at < n) out.push({ t: `Go to ${hex(at)}`, d: `Byte ${at.toLocaleString("en")}`, go: goto(at, `Byte ${hex(at)}`) });
      if (mapped) out.push({ t: `Go to address ${hex(at)} in ${mapped.section}`, d: `File offset ${hex(mapped.offset)}`, go: goto(mapped.offset, `Address ${hex(at)}`) });
      else if (a && hasAddresses(a) && at >= n) out.push({ t: `No section holds address ${hex(at)}`, d: "Nothing to go to", go: () => {} });
    }
    const rel = s.match(/^([+-])\s*((?:0x)?[0-9a-f]+)$/i);
    if (rel && (/^0x/i.test(rel[2]) || /^\d+$/.test(rel[2])) && spec) {
      const d = Number(rel[2]) * (rel[1] === "-" ? -1 : 1), to = Math.max(0, Math.min(n - 1, useStore.getState().cursor + d));
      out.push({ t: `Move ${d < 0 ? "back" : "forward"} ${Math.abs(d).toLocaleString("en")} bytes, to ${hex(to)}`, d: "From the cursor", go: goto(to, `Byte ${hex(to)}`) });
    }
    const cmds: Item[] = [
      ...LENSES.map((x, k) => ({ t: `${LENS_NAME[x]} lens`, k: String(k + 1), go: () => set({ lens: x }) })), { t: "Open a file", k: "⌘O", go: () => set({ picker: true }) }, { t: "Lasso bytes", k: "L", go: () => set({ lasso: true }) }, { t: "Listen", d: "Play these bytes as sound", k: "Space", go: listen },
      { t: "Detect row width", d: "Find where the bytes line up", go: () => { detectRows(); set({ lens: "rows" }); } }, { t: "Mark the selection", k: "M", go: addMark }, { t: "Reset the view", k: "0", go: resetView }, { t: "Treat with a key", go: () => set({ tab: "treat", rightOpen: true }) }, { t: "Find repeated 16-byte blocks", d: "Copies give away ECB encryption", go: () => { const r = scope(); showRepeats(r.start, r.end, 16); } }, { t: "Values at the cursor", d: "Numbers, text and times", go: () => set({ tab: "values", rightOpen: true }) },
      ...(Object.keys(COLOR_NAME) as ColorMode[]).map((c) => ({ t: `Colour by ${COLOR_NAME[c].toLowerCase()}`, go: () => set(c === "pixels" ? { color: c, lens: "rows" as const } : { color: c }) })), { t: "Save these bytes", go: () => save("bytes") }, { t: "Save a report", d: "Findings with their evidence, indicators, provenance, history, next steps", go: () => save("report") }, { t: "Save a report as JSON", d: "The same facts, for other tools", go: () => save("json") }, { t: "Export carved files", d: "Embedded and nested files, verified, in a ZIP", go: exportCarved }, { t: "Edit bytes", d: "On a working copy; the original is never changed", go: () => set({ editing: true, tab: "hex", rightOpen: true }) }, { t: "Undo edit", k: "Ctrl+Z", go: undoEdit }, { t: "Redo edit", go: redoEdit }, { t: "Repair checksums", d: "PNG, DEX, U-Boot, GPT, PE", go: repairChecksums }, { t: "Save patch", go: savePatch }, { t: "Apply a patch file", go: () => document.querySelector<HTMLInputElement>("[data-testid=patch-file]")?.click() }, { t: "Solve: look for a flag", d: "Chains of decodings, six steps deep", go: solveScope }, { t: "Replay a recipe", d: "Apply saved steps to this layer", go: () => document.querySelector<HTMLInputElement>("[data-testid=recipe]")?.click() }, { t: "Save recipe", d: "The steps that made this layer", go: saveRecipe }, { t: "Show or hide lens descriptions", go: () => set((x) => ({ hints: !x.hints })) }, { t: "Keyboard shortcuts", k: "?", go: () => set({ help: true }) },
    ];
    const flat = (p: Part): Part[] => [p, ...(p.children ?? []).flatMap(flat)];
    const more: Item[] = [...(spec?.analysis?.findings.filter((f) => f.label).map((f) => ({ t: `${f.label}: ${f.title}`, d: f.detail, go: () => run(f) })) ?? []), ...specimens.filter((x) => x.id !== spec?.id).map((x) => ({ t: x.name, d: `Switch to this, ${size(x.bytes.length)}`, go: () => activate(x.id) })), ...specimens.filter((x) => x.id !== spec?.id).map((x) => ({ t: `Compare with ${x.name}`, d: "Bytes and sections that differ", go: () => compareWith(x.id) })), ...(l ? (spec?.analysis?.parts.flatMap(flat) ?? []).slice(0, 2000).map((p) => ({ t: p.name, d: `${hex(p.start)}, ${size(p.end - p.start)}`, go: () => selectPart(p) })) : []), ...(l ? SAMPLES.map((x) => ({ t: `Sample: ${x.title}`, d: x.file, go: () => void openSample(x.file) })) : [])];
    const ranked = l ? [...cmds, ...more].map((x) => [x, fuzzy(l, x.t)] as const).filter((x) => x[1]).sort((a, b) => b[1] - a[1]).map((x) => x[0]) : [...more.slice(0, 6), ...cmds];
    if (s && spec) out.push(...(ranked.length && fuzzy(l, ranked[0].t) >= 2 ? [] : [find()])), out.push(...ranked.slice(0, 40)), out.includes(find()) || out.push(...(ranked.length && fuzzy(l, ranked[0].t) >= 2 ? [find()] : [])); else out.push(...ranked);
    return out;
    function find(): Item { return { t: `Find “${s}” in ${spec!.name}`, d: "Text, or hex such as de ad ?? ef", go: () => search(s) }; }
  }, [q, spec, specimens]);
  useEffect(() => setI(0), [q]);
  useEffect(() => { list.current?.children[i]?.scrollIntoView({ block: "nearest" }); }, [i]);
  const go = (x?: Item) => { if (x) { shut(); x.go(); } };
  return (
    <motion.div className="fixed inset-0 z-50 bg-[#08090b99]" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.12 }} onPointerDown={(e) => e.target === e.currentTarget && shut()}>
      <motion.div role="dialog" aria-label="Search and commands" aria-modal initial={{ y: -10, scale: 0.985 }} animate={{ y: 0, scale: 1 }} exit={{ y: -6 }} transition={{ type: "spring", stiffness: 600, damping: 40 }} className="mx-auto mt-[13vh] w-[min(580px,calc(100vw-24px))] overflow-hidden rounded-[8px] border border-edge bg-panel shadow-[0_30px_90px_#000]">
        <input ref={input} autoFocus value={q} readOnly={!open} onChange={(e) => open && set({ palette: e.target.value })} role="combobox" aria-expanded aria-controls="cmds" aria-activedescendant={`cmd${i}`} aria-label="Search and commands" placeholder="Find text or hex, go to an offset, or run a command" className="h-12 w-full border-b border-line bg-transparent px-4 text-[15px] text-bone outline-none placeholder:text-faint"
          onKeyDown={(e) => { if (e.key === "ArrowDown") { e.preventDefault(); setI((i + 1) % Math.max(1, items.length)); } else if (e.key === "ArrowUp") { e.preventDefault(); setI((i - 1 + items.length) % Math.max(1, items.length)); } else if (e.key === "Enter") { e.preventDefault(); go(items[i]); } else if (e.key === "Escape") { e.stopPropagation(); shut(); } else if (e.key === "Tab") e.preventDefault(); }} />
        <div ref={list} id="cmds" role="listbox" className="max-h-[46vh] overflow-y-auto p-1.5">{items.map((x, k) => <div key={k + x.t} id={`cmd${k}`} role="option" aria-selected={k === i} data-on={k === i} onPointerMove={() => k !== i && setI(k)} onClick={() => go(x)} className="flex h-9 cursor-pointer items-center gap-3 rounded-[4px] px-2.5 data-[on=true]:bg-press"><span className="shrink-0 text-bone">{x.t}</span><span className="truncate text-mute">{x.d}</span>{x.k && <kbd className="ml-auto">{x.k}</kbd>}</div>)}</div>
      </motion.div>
    </motion.div>
  );
}
