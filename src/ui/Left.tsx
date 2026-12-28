import { AnimatePresence, motion } from "motion/react";
import { useMemo, useState, type ReactNode } from "react";
import { KIND_NAME, hex, size } from "../core/analyse";
import { verb } from "../core/derive";
import { suggest, type Step } from "../core/next";
import type { Nested, Part } from "../core/types";
import { KIND_COLOR } from "../palette";
import { SPACES, activate, close, editMarks, exportCarved, extract, openNested, repairChecksums, run, select, selectPart, useCurrent, useStore, type Side, type Specimen } from "../store";
import { Icon, Swatch, Tabs, Trust } from "./bits";
import { Lab } from "./Lab";

const focus = (r: { start: number; end: number } | null) => useStore.setState({ focus: r ? [r.start, r.end] : null });
const over = (r: { start: number; end: number }) => ({ onMouseEnter: () => focus(r), onMouseLeave: () => focus(null), onFocus: () => focus(r), onBlur: () => focus(null) });

function Tree({ parent, depth }: { parent?: string; depth: number }) {
  const all = useStore((s) => s.specimens), active = useStore((s) => s.active);
  return <>{all.filter((s) => s.parent === parent).map((s: Specimen) => (
    <motion.div key={s.id} initial={{ opacity: 0, x: -8 }} animate={{ opacity: 1, x: 0 }}>
      <div className="row group flex h-8 items-center rounded-[4px] pr-1" data-on={s.id === active}>
        <button onClick={() => activate(s.id)} className="flex h-full min-w-0 flex-1 items-center gap-2 pl-2 text-left" style={{ paddingLeft: 8 + depth * 14 }}>{depth > 0 && <span aria-hidden className="-mr-0.5 h-2.5 w-2 shrink-0 -translate-y-1 border-b border-l border-edge" />}<span className="truncate font-medium">{s.name}</span><span className="ml-auto shrink-0 text-[11.5px] text-mute">{s.from ? verb(s.from) : size(s.bytes.length)}</span></button>
        <button aria-label={`Close ${s.name}`} onClick={() => close(s.id)} className="ml-1 grid size-6 place-items-center rounded text-mute opacity-0 hover:text-bone focus-visible:opacity-100 group-hover:opacity-100"><Icon n="close" s={11} /></button>
      </div><Tree parent={s.id} depth={depth + 1} />
    </motion.div>))}</>;
}

function Node({ p, depth, q }: { p: Part; depth: number; q: string }) {
  const [open, setOpen] = useState(depth === 0 && (p.children?.length ?? 0) < 40), sel = useStore((s) => s.selection?.start === p.start && s.selection.end === p.end), kids = p.children?.filter((c) => match(c, q)) ?? [], show = open || !!q;
  return <>
    <div className="row flex h-7 items-center rounded-[4px]" data-on={sel} {...over(p)}>
      <button aria-label={show ? `Collapse ${p.name}` : `Expand ${p.name}`} aria-expanded={show} disabled={!kids.length} onClick={() => setOpen(!open)} className="grid h-full w-5 shrink-0 place-items-center text-mute disabled:!opacity-0" style={{ marginLeft: depth * 13 }}><span className={`transition-transform ${show ? "rotate-90" : ""}`}><Icon n="next" s={10} /></span></button>
      <button onClick={() => selectPart(p)} className="flex h-full min-w-0 flex-1 items-center gap-2 pr-2 text-left"><span className="truncate text-bone">{p.name}</span><span className="truncate text-[11.5px] text-mute">{p.note}</span><span className="ml-auto shrink-0 text-[11.5px] text-mute">{size(p.end - p.start)}</span></button>
      {p.extract && <button className="mr-1 rounded-[3px] border border-edge px-1.5 text-[11px] text-bone hover:bg-press" title="Open what this holds as a new layer" onClick={() => void extract(p.name, p.extract!)}>Open</button>}
    </div>
    {show && kids.slice(0, 300).map((c) => <Node key={c.id} p={c} depth={depth + 1} q={q} />)}
  </>;
}
/** Objects found inside the file. Open makes every layer between here and there, so each keeps its provenance. */
function Inside({ nodes, path, depth }: { nodes: Nested[]; path: Nested[]; depth: number }) {
  return <>{nodes.map((n, i) => <div key={i}>
    <div className="row flex h-7 items-center gap-2 rounded-[4px] pr-1" style={{ paddingLeft: 8 + depth * 13 }} title={n.skipped ?? `${n.findings} findings. SHA-256 ${n.sha256}`}>
      <span className="truncate text-bone">{n.name}</span><span className={`truncate text-[11.5px] ${n.skipped ? "text-faint" : "text-mute"}`}>{n.skipped ? "not opened" : n.format}</span>
      <span className="ml-auto shrink-0 text-[11.5px] text-mute">{n.skipped ? "" : size(n.size)}</span>
      {!n.skipped && <button aria-label={`Open ${n.name}`} onClick={() => openNested([...path, n])} className="mr-1 rounded-[3px] border border-edge px-1.5 text-[11px] text-bone hover:bg-press">Open</button>}
    </div>
    <Inside nodes={n.children} path={[...path, n]} depth={depth + 1} />
  </div>)}</>;
}
/** What points outside the file, and for programs what they import, export, carry and run before main. */
function Intel({ q }: { q: string }) {
  const spec = useCurrent()!, a = spec.analysis!, prog = a.parts.find((p) => p.program)?.program, hit = (t: string) => !q || t.toLowerCase().includes(q);
  const ind = (a.intel?.indicators ?? []).filter((x) => hit(`${x.kind} ${x.value}`)), H = ({ children }: { children: ReactNode }) => <h3 className="px-2 pb-1 pt-3 font-medium text-mute">{children}</h3>;
  return <>
    <H>Indicators</H>
    {ind.slice(0, 600).map((x) => <button key={x.kind + x.at} onClick={() => select(x.at, x.at + x.value.length * (x.wide ? 2 : 1), x.kind, true)} className="row flex w-full items-baseline gap-2 rounded-[4px] px-2 py-1 text-left" title={`At ${hex(x.at)}${x.wide ? ", in UTF-16" : ""}`}><span className="w-20 shrink-0 text-[11.5px] text-mute">{x.kind}</span><span className="mono min-w-0 break-all text-bone">{x.value}</span></button>)}
    {!ind.length && <Empty>{q ? `Nothing matches “${q}”.` : "No URLs, addresses, keys or paths were found."}</Empty>}
    {prog && <>
      <H>Imports</H>
      {prog.imports.filter((x) => hit(x.lib + x.names.join(" "))).map((x) => <div key={x.lib} className="px-2 pb-1.5"><div className="font-medium text-bone">{x.lib}</div><div className="mono flex flex-wrap gap-x-2 text-ink">{x.names.filter((n) => hit(x.lib + n)).map((n, i) => <span key={i}>{n}</span>)}</div></div>)}
      {!prog.imports.length && <Empty>No imports: a program that loads everything itself, or a packed one.</Empty>}
      {!!prog.exports.length && <><H>Exports</H><div className="mono flex flex-wrap gap-x-2 px-2 text-ink">{prog.exports.filter(hit).map((n, i) => <span key={i}>{n}</span>)}</div></>}
      {!!prog.resources.length && <><H>Resources</H>{prog.resources.map((x, i) => <button key={i} onClick={() => select(x.offset, x.offset + x.size, `${x.type} ${x.name}`, true)} className="row flex w-full gap-2 rounded-[4px] px-2 py-1 text-left"><span className="text-bone">{x.type} {x.name}</span><span className="mono ml-auto text-mute">{hex(x.offset)}</span><span className="w-14 text-right text-[11.5px] text-mute">{size(x.size)}</span></button>)}</>}
      {!!prog.tls.length && <><H>TLS callbacks</H><p className="px-2 text-[12px] text-mute">These run before the entry point, which some programs use to act before a debugger stops them.</p><div className="mono px-2 text-bone">{prog.tls.map((v) => hex(v)).join(", ")}</div></>}
    </>}
  </>;
}
/** What was done, newest first. Each entry goes back to its layer and bytes, while that layer is open. */
function History({ q }: { q: string }) {
  const h = useStore((s) => s.history), open = useStore((s) => s.specimens), list = [...h].reverse().filter((x) => !q || x.text.toLowerCase().includes(q));
  if (!list.length) return null;
  return <><h3 className="px-2 pb-1 pt-4 font-medium text-mute">History</h3>{list.map((x, i) => {
    const here = open.some((s) => s.id === x.layer);
    return <button key={i} disabled={!here} onClick={() => { activate(x.layer!); if (x.range) select(x.range[0], x.range[1], x.text, true); }} className="row flex w-full gap-2 rounded-[4px] px-2 py-1 text-left disabled:!opacity-60"><span className="min-w-0 flex-1 text-ink">{x.text}</span><span className="mono shrink-0 text-faint">{new Date(x.at).toTimeString().slice(0, 5)}</span></button>;
  })}</>;
}
/** What to do next, from what was found. Each step opens the panel that does it. */
function NextSteps() {
  const spec = useCurrent()!, steps = spec.analysis ? suggest(spec.analysis) : [], go = (g: Step["go"]) => {
    const st = useStore.setState;
    if (g === "repair") repairChecksums(); else if (g === "carve") exportCarved();
    else if (g === "code" || g === "rules" || g === "treat") st({ tab: g, rightOpen: true });
    else st({ side: g === "inside" ? "structure" : "lab" });
  };
  if (!steps.length) return null;
  return <section aria-label="Next steps" className="mb-2 rounded-[4px] border border-line px-1 pb-1"><h3 className="px-1.5 pb-0.5 pt-1.5 text-[11.5px] font-medium uppercase tracking-[0.04em] text-faint">Next steps</h3>
    {steps.map((x) => <button key={x.title} onClick={() => go(x.go)} title={x.why} className="row block w-full rounded-[3px] px-1.5 py-1 text-left"><span className="block text-bone">{x.title}</span><span className="block text-[11.5px] leading-snug text-mute">{x.why}</span></button>)}</section>;
}
const match = (p: Part, q: string): boolean => !q || `${p.name} ${p.note ?? ""}`.toLowerCase().includes(q) || !!p.children?.some((c) => match(c, q));
const Empty = ({ children }: { children: ReactNode }) => <p className="px-2 py-3 text-mute">{children}</p>;

export function Left() {
  const spec = useCurrent(), side = useStore((s) => s.side), space = useStore((s) => s.space), marks = useStore((s) => s.marks), sel = useStore((s) => s.selection), [raw, setRaw] = useState(""), q = raw.trim().toLowerCase(), a = spec?.analysis;
  const finds = useMemo(() => a?.findings.filter((f) => `${f.title} ${f.detail}`.toLowerCase().includes(q)) ?? [], [a, q]), parts = a?.parts.filter((p) => match(p, q)) ?? [];
  const regions = useMemo(() => a?.regions.filter((r) => KIND_NAME[r.kind].toLowerCase().includes(q)) ?? [], [a, q]), mk = marks.filter((m) => m.name.toLowerCase().includes(q));
  return (
    <div className="flex h-full flex-col">
      <div className="max-h-[34%] shrink-0 overflow-y-auto border-b border-line p-1.5"><Tree depth={0} /></div>
      <p className="shrink-0 px-3 pb-1 pt-2.5 text-[12px] leading-snug text-mute">{SPACES[space].about}</p>
      {SPACES[space].left.length > 1 && <Tabs<Side> label="Explore" value={side} onChange={(v) => useStore.setState({ side: v })} items={([["findings", <>Findings{a && <span className="text-mute">{a.findings.length}</span>}</>], ["structure", "Structure"], ["intel", <>Intel{!!a?.intel?.indicators.length && <span className="text-mute">{a.intel.indicators.length}</span>}</>], ["lab", "Lab"], ["marks", <>Marks{marks.length > 0 && <span className="text-mute">{marks.length}</span>}</>]] as [Side, ReactNode][]).filter(([k]) => SPACES[space].left.includes(k))} />}
      {side !== "lab" && <div className="shrink-0 p-2 pb-1"><input className="field" value={raw} onChange={(e) => setRaw(e.target.value)} placeholder={`Filter ${side}`} aria-label={`Filter ${side}`} /></div>}
      <div className="min-h-0 flex-1 overflow-y-auto p-1.5">
        {spec?.status === "reading" && [70, 52, 64, 45].map((w, i) => <div key={i} className="m-2 h-3 animate-pulse rounded-[2px] bg-lift" style={{ width: `${w}%`, animationDelay: `${i * 90}ms` }} />)}
        {a && side === "findings" && <>
          {a.modules.some((m) => m.status === "failed") && <p role="alert" className="m-1 mb-2 rounded-[4px] border border-bad/50 px-2.5 py-2 text-[12px] text-bone">Part of the analysis failed, so some findings may be missing. <span className="text-mute">{a.modules.filter((m) => m.status === "failed").map((m) => `${m.name}: ${m.note}`).join(". ")}</span></p>}
          {!q && <NextSteps />}
          <AnimatePresence initial>{finds.map((f, i) => { const on = sel?.start === f.start && sel.end === f.end; return (
            <motion.div key={spec.id + f.id} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0, transition: { delay: Math.min(0.5, i * 0.045) } }} className="row group relative rounded-[4px]" data-on={on} {...over(f)}>
              <button onClick={() => select(f.start, f.end, f.title, true)} className="block w-full px-2 py-2 text-left"><span className="flex items-start gap-2 pr-24 font-medium text-bone"><span className="mt-[5px] flex"><Trust c={f.confidence} why={`${f.method}: ${f.evidence}`} /></span><span>{f.title}</span></span><span className="block text-[12px] leading-snug text-mute">{f.detail}</span>{on && <span className="mt-1 block text-[11.5px] leading-snug text-faint">{f.method}. {f.evidence}</span>}</button>
              {f.label && <button onClick={() => run(f)} className="absolute right-2 top-1.5 h-6 rounded-[4px] border border-edge bg-panel px-2 text-[11.5px] font-medium text-bone transition-colors hover:border-bone hover:bg-bone hover:text-[#14150f]">{f.label}</button>}
            </motion.div>); })}</AnimatePresence>
          {!finds.length && <Empty>{q ? `Nothing matches “${raw}”.` : a.nested?.some((x) => !x.skipped) ? `Recognised as ${a.format}. What it holds was opened and analysed: see Inside, under Structure.` : a.parts.length ? `Recognised as ${a.parts[0].name}. No hidden layers were found. Its parts are under Structure.` : "Nothing recognised. Try the Cube lens: its shape often says what the data is."}</Empty>}</>}
        {a && side === "structure" && <>
          <div className="flex justify-end px-1 pb-1"><button className="btn !h-6 !px-2 text-[11.5px]" onClick={exportCarved} title="Every embedded file and every object found inside, each checked, in one ZIP with a manifest"><Icon n="export" s={12} />Export carved files</button></div>
          {parts.map((p) => <Node key={p.id} p={p} depth={0} q={q} />)}
          {!q && !!a.nested?.length && <><h3 className="px-2 pb-1 pt-4 font-medium text-mute" title="Extracted and analysed in the background, up to 3 levels deep">Inside, opened automatically</h3><Inside nodes={a.nested} path={[]} depth={0} /></>}
          {parts.length > 0 && regions.length > 0 && <h3 className="px-2 pb-1 pt-4 font-medium text-mute">Material</h3>}
          {regions.slice(0, 400).map((r) => <button key={r.start} {...over(r)} onClick={() => select(r.start, r.end, KIND_NAME[r.kind], true)} data-on={sel?.start === r.start && sel.end === r.end} className="row flex h-7 w-full items-center gap-2 rounded-[4px] px-2 text-left"><Swatch c={KIND_COLOR[r.kind]} /><span className="truncate">{KIND_NAME[r.kind]}</span><span className="mono ml-auto text-mute">{hex(r.start)}</span><span className="w-14 text-right text-[11.5px] text-mute">{size(r.end - r.start)}</span></button>)}
          {!parts.length && !regions.length && <Empty>Nothing matches “{raw}”.</Empty>}</>}
        {a && side === "intel" && <Intel q={q} />}
        {spec && side === "lab" && <Lab />}
        {side === "marks" && <>{mk.map((m) => (
          <div key={m.id} className="row group flex h-9 items-center rounded-[4px] pr-1" {...over(m)}><button aria-label={`Go to ${m.name}`} onClick={() => select(m.start, m.end, m.name, true)} className="mono h-full pl-2 pr-1 text-mute hover:text-bone">{hex(m.start)}</button><input aria-label="Mark name" value={m.name} onChange={(e) => editMarks(marks.map((x) => (x.id === m.id ? { ...x, name: e.target.value } : x)))} className="h-7 min-w-0 flex-1 rounded-[3px] bg-transparent px-1.5 text-bone focus:bg-base" /><button aria-label={`Delete mark ${m.name}`} onClick={() => editMarks(marks.filter((x) => x.id !== m.id))} className="grid size-6 place-items-center text-mute opacity-0 hover:text-bone focus-visible:opacity-100 group-hover:opacity-100"><Icon n="close" s={11} /></button></div>))}
          {!mk.length && <Empty>{q ? `Nothing matches “${raw}”.` : <>Select some bytes and press <kbd>M</kbd> to keep your place. Marks are remembered for this file.</>}</Empty>}
          <History q={q} /></>}
      </div>
    </div>
  );
}
