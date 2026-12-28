import { AnimatePresence, motion } from "motion/react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { size } from "../core/analyse";
import { LENSES } from "../core/layout";
import { SPACES, type Space, activate, addMark, findTools, applyPatchFile, clear, cut, listen, redoEdit, replayRecipe, undoEdit, openFiles, openSample, resetView, SAMPLES, scope, step, useCurrent, useStore, type Specimen } from "../store";
import { Grip, Icon, IconBtn } from "./bits";
import { Core } from "./Core";
import { Left } from "./Left";
import { Palette } from "./Palette";
import { Right } from "./Right";
import { Stage } from "./Stage";

const set = useStore.setState, mac = /Mac|iP/.test(navigator.platform), mod = mac ? "⌘" : "Ctrl+";
const KEYS: [string, string][] = [["1 to 5", "Switch lens"], [`${mod}K or /`, "Search and commands"], ["L, or Shift + drag", "Lasso bytes in any lens"], ["Click, double-click", "Select a region, fly to it"], ["Drag, scroll", "Move or turn, zoom"], ["Space", "Listen"], ["N, Shift+N", "Next and previous match"], ["M", "Mark the selection"], [`${mod}Z, ${mod}Shift+Z`, "Undo and redo an edit"], ["O", "Open the selection as a layer"], ["[ and ]", "Side panels"], ["0", "Reset the view"], ["Esc", "Clear"]];

function Modal({ title, onClose, children, wide }: { title: string; onClose?: () => void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => { const was = document.activeElement as HTMLElement | null; ref.current?.focus(); return () => (was && was.tagName !== "BUTTON" ? was : document.querySelector("canvas"))?.focus(); }, []);
  return <motion.div className="fixed inset-0 z-40 grid place-items-center overflow-y-auto bg-[#08090bb0] p-3" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.14 }} onPointerDown={(e) => e.target === e.currentTarget && onClose?.()}>
    <motion.div ref={ref} tabIndex={-1} role="dialog" aria-modal aria-label={title} initial={{ y: 12 }} animate={{ y: 0 }} exit={{ y: 8 }} className={`w-full rounded-[8px] border border-edge bg-panel p-5 shadow-[0_30px_90px_#000] outline-none ${wide ? "max-w-[680px]" : "max-w-[430px]"}`}
      onKeyDown={(e) => { if (e.key !== "Tab") return; const f = [...ref.current!.querySelectorAll<HTMLElement>("button:not(:disabled),input")], a = f[0], z = f.at(-1); if (e.shiftKey && (document.activeElement === a || document.activeElement === ref.current)) { e.preventDefault(); z?.focus(); } else if (!e.shiftKey && document.activeElement === z) { e.preventDefault(); a?.focus(); } }}>
      <div className="mb-4 flex items-center justify-between"><h2 className="text-[17px] font-semibold text-bone">{title}</h2>{onClose && <IconBtn n="close" label="Close" onClick={onClose} />}</div>{children}</motion.div></motion.div>;
}
function Picker() {
  const input = useRef<HTMLInputElement>(null), any = useStore((s) => s.specimens.length > 0);
  return <Modal title="Open a file" wide onClose={any ? () => set({ picker: false }) : undefined}>
    <button onClick={() => input.current?.click()} className="mb-5 flex w-full flex-col items-center gap-1 rounded-[6px] border border-dashed border-edge bg-base py-7 transition-colors hover:border-mute hover:bg-lift"><span className="mb-1 text-bone"><Icon n="open" s={20} /></span><span className="font-medium text-bone">Choose a file, or drop one anywhere</span><span className="text-mute">Any type, up to 64 MB. It stays in this browser.</span></button>
    <input ref={input} type="file" multiple hidden data-testid="file" onChange={(e) => { if (e.target.files) void openFiles(e.target.files); e.target.value = ""; }} />
    <h3 className="mb-2 font-medium text-mute">Samples</h3><div className="grid gap-x-3 sm:grid-cols-2">{SAMPLES.map((s) => <button key={s.file} onClick={() => void openSample(s.file)} className="row -mx-1 rounded-[4px] px-2.5 py-2 text-left"><span className="block font-medium text-bone">{s.title}</span><span className="block text-[12px] text-mute">{s.note}</span></button>)}</div></Modal>;
}
/** Whether the analysis tools in Docker are ready. Clicking opens the Lab, where they run. */
function ToolsChip() {
  const t = useStore((s) => s.tools), ready = t && t !== "offline" ? t.tools.filter((x) => x.available).length : 0;
  return <button onClick={() => set({ space: "lab", leftOpen: true })} title={ready ? `${t !== "offline" && t?.tools.filter((x) => x.available).map((x) => x.label).join(", ")} are ready in Docker` : "Run npm start with Docker running to start the analysis tools"} className="flex h-7 shrink-0 items-center gap-1.5 rounded-[4px] px-2 text-[12px] text-mute hover:bg-lift hover:text-bone">
    <i className={`size-1.5 rounded-full ${ready ? "bg-[#2FA36B]" : t === null ? "bg-edge" : "bg-bad"}`} />{t === null ? "Finding tools" : ready ? `${ready} tools ready` : "Tools offline"}</button>;
}
function Bar() {
  const spec = useCurrent(), all = useStore((s) => s.specimens), l = useStore((s) => s.leftOpen), r = useStore((s) => s.rightOpen), space = useStore((s) => s.space), trail: Specimen[] = [];
  for (let s = spec; s; s = all.find((x) => x.id === s!.parent) ?? null) trail.unshift(s);
  return <header className="flex h-11 shrink-0 items-center gap-3 border-b border-line bg-panel px-2">
    <IconBtn n="left" label="Left panel" keys="[" on={l} onClick={() => set({ leftOpen: !l })} /><span className="text-[15px] font-semibold tracking-[-0.01em] text-bone">Assay</span>
    <div role="radiogroup" aria-label="Workspace" className="flex shrink-0 rounded-[5px] border border-line bg-base p-0.5">{(Object.keys(SPACES) as Space[]).map((k) => <button key={k} role="radio" aria-checked={space === k} title={SPACES[k].about} onClick={() => set({ space: k, leftOpen: true, rightOpen: true })} className={`h-7 rounded-[3px] px-2.5 font-medium transition-colors ${space === k ? "bg-bone text-[#14150f]" : "text-mute hover:text-bone"}`}>{SPACES[k].name}</button>)}</div>
    <nav aria-label="Layers" className="flex min-w-0 flex-1 items-center gap-1 overflow-hidden text-mute">{trail.map((s, i) => <span key={s.id} className="flex min-w-0 items-center gap-1">{i > 0 && <Icon n="next" s={10} />}<button onClick={() => activate(s.id)} className={`truncate rounded-[3px] px-1.5 py-0.5 hover:text-bone ${s === spec ? "text-bone" : ""}`}>{s.name}</button></span>)}{spec && <span className="shrink-0 pl-1 text-[12px] max-md:hidden">{size(spec.bytes.length)}</span>}</nav>
    <ToolsChip />
    <button onClick={() => set({ palette: "" })} className="flex h-7 w-[clamp(150px,18vw,300px)] shrink-0 items-center gap-2 rounded-[4px] border border-line bg-base px-2.5 text-mute transition-colors hover:border-edge hover:text-ink" aria-label="Search and commands"><Icon n="search" s={13} /><span className="truncate">Search or run a command</span><kbd className="ml-auto shrink-0">{mod}K</kbd></button>
    <button className="btn" onClick={() => set({ picker: true })}><Icon n="open" s={13} />Open</button><IconBtn n="help" label="Keyboard shortcuts" keys="?" onClick={() => set({ help: true })} /><IconBtn n="right" label="Inspector panel" keys="]" on={r} onClick={() => set({ rightOpen: !r })} /></header>;
}

/** Assay is for desktop computers. Touch-only devices get one screen saying so; a desktop window too narrow to work in is asked to widen. */
function useDesktop() {
  const read = () => ({ touch: !matchMedia("(any-pointer: fine)").matches, narrow: innerWidth < 1024 }), [d, setD] = useState(read);
  useEffect(() => { const f = () => setD(read()); addEventListener("resize", f); return () => removeEventListener("resize", f); }, []);
  return d;
}
function Gate({ touch }: { touch: boolean }) {
  return <div role="alert" className="grid h-full place-items-center bg-base p-8"><div className="max-w-sm"><h1 className="mb-2 text-[20px] font-semibold text-bone">{touch ? "Assay needs a desktop computer" : "Make this window wider"}</h1>
    <p className="text-mute">{touch ? "It works with a mouse or trackpad and a screen at least 1,024 pixels wide. Open it on a desktop or laptop." : "Assay needs at least 1,024 pixels across. Widen the window, or zoom the page out."}</p></div></div>;
}

export function App() {
  const desk = useDesktop();
  return desk.touch || desk.narrow ? <Gate touch={desk.touch} /> : <Workbench />;
}
function Workbench() {
  const { leftOpen, rightOpen, leftW, rightW, palette, picker, toast, help } = useStore(), [drop, setDrop] = useState(false), clamp = (v: number, a: number, b: number) => Math.max(a, Math.min(b, v));
  useEffect(() => { if (!useStore.getState().specimens.length) void openSample("kestrel-fw.bin"); void findTools(); }, []);
  useEffect(() => {
    let depth = 0;
    const over = (e: DragEvent) => e.preventDefault(), enter = () => { depth++; setDrop(true); }, leave = () => { if (--depth <= 0) { depth = 0; setDrop(false); } }, dropped = (e: DragEvent) => { e.preventDefault(); depth = 0; setDrop(false); if (e.dataTransfer?.files.length) void openFiles(e.dataTransfer.files); };
    const key = (e: KeyboardEvent) => {
      const s = useStore.getState(), t = e.target as HTMLElement, typing = /^(INPUT|SELECT|TEXTAREA)$/.test(t.tagName);
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); set({ palette: s.palette === null ? "" : null }); return; }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "o") { e.preventDefault(); set({ picker: true }); return; }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "z" && !typing) { e.preventDefault(); if (e.shiftKey) redoEdit(); else undoEdit(); return; }
      if (e.key === "Escape") { if (s.palette !== null) set({ palette: null }); else if (s.help) set({ help: false }); else if (s.picker && s.specimens.length) set({ picker: false }); else if (typing) t.blur(); else clear(); return; }
      if (typing || e.metaKey || e.ctrlKey || e.altKey || s.palette !== null || s.picker || s.help) return;
      if (e.key === " " && t.tagName === "BUTTON") return;
      const zoom = (f: number) => window.dispatchEvent(new CustomEvent("assay:zoom", { detail: f }));
      const act: Record<string, () => void> = { "/": () => set({ palette: "" }), "?": () => set({ help: true }), l: () => set({ lasso: !s.lasso }), " ": listen, n: () => step(1), N: () => step(-1), m: addMark, "0": resetView, "[": () => set({ leftOpen: !s.leftOpen }), "]": () => set({ rightOpen: !s.rightOpen }), "+": () => zoom(0.7), "=": () => zoom(0.7), "-": () => zoom(1.4), o: () => { const r = scope(); if (s.selection) cut(r.start, r.end, s.selection.name); } };
      LENSES.forEach((l, i) => (act[String(i + 1)] = () => set({ lens: l, color: s.color === "pixels" && l !== "rows" ? "material" : s.color })));
      if (act[e.key]) { e.preventDefault(); act[e.key](); }
    };
    const w = window; w.addEventListener("dragover", over); w.addEventListener("dragenter", enter); w.addEventListener("dragleave", leave); w.addEventListener("drop", dropped); w.addEventListener("keydown", key);
    return () => { w.removeEventListener("dragover", over); w.removeEventListener("dragenter", enter); w.removeEventListener("dragleave", leave); w.removeEventListener("drop", dropped); w.removeEventListener("keydown", key); };
  }, []);
  // Panels follow the window: a share of its width, within limits, and never wider than a resize asked for.
  const side = "relative min-h-0 shrink-0 bg-panel";
  return (
    <div className="flex h-full flex-col">
      <Bar />
      <main className="relative flex min-h-0 flex-1">
        {leftOpen && <aside aria-label="Findings and structure" className={`${side} border-r border-line`} style={{ width: `clamp(240px, max(${leftW}px, 16vw), 26vw)` }}><Left /><Grip axis="x" label="Resize the left panel" className="-right-1" onMove={(d) => set((s) => ({ leftW: clamp(s.leftW + d, 240, 520) }))} /></aside>}
        <div className="flex min-w-0 flex-1 flex-col"><Stage /><Core /></div>
        {rightOpen && <aside aria-label="Inspector" className={`${side} border-l border-line`} style={{ width: `clamp(300px, max(${rightW}px, 20vw), 32vw)` }}><Grip axis="x" label="Resize the inspector" className="-left-1" onMove={(d) => set((s) => ({ rightW: clamp(s.rightW - d, 300, 720) }))} /><Right /></aside>}
      </main>
      <input type="file" hidden accept=".json,application/json" data-testid="patch-file" aria-label="Patch to apply" onChange={(e) => { const f = e.target.files?.[0]; if (f) void f.text().then(applyPatchFile); e.target.value = ""; }} />
      <input type="file" hidden accept=".json,application/json" data-testid="recipe" aria-label="Recipe to replay" onChange={(e) => { const f = e.target.files?.[0]; if (f) void f.text().then(replayRecipe); e.target.value = ""; }} />
      <AnimatePresence>
        {picker && <Picker key="p" />}
        {help && <Modal key="h" title="Keyboard shortcuts" onClose={() => set({ help: false })}><dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2">{KEYS.map(([k, t]) => <div key={k} className="contents"><dt className="text-bone">{k}</dt><dd className="text-mute">{t}</dd></div>)}</dl></Modal>}
        {palette !== null && <Palette key="c" />}
        {toast && <motion.div key={toast.tick} role={toast.bad ? "alert" : "status"} initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} className={`fixed bottom-[176px] left-1/2 z-50 max-w-[90vw] -translate-x-1/2 rounded-[5px] border bg-lift px-3.5 py-2 text-bone shadow-[0_10px_40px_#000] ${toast.bad ? "border-bad/60" : "border-edge"}`}>{toast.text}</motion.div>}
        {drop && <motion.div key="d" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="pointer-events-none fixed inset-2 z-50 grid place-items-center rounded-[8px] border border-dashed border-bone bg-[#0c0d0fcc] text-[18px] font-medium text-bone">Drop to open</motion.div>}
      </AnimatePresence>
    </div>
  );
}

