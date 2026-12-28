import { AnimatePresence, motion } from "motion/react";
import { useEffect, useRef, useState } from "react";
import { KIND_NAME, hex, size } from "../core/analyse";
import { applyOp } from "../core/decode";
import { CUBE, LENSES, TRACE_Y, type Lens } from "../core/layout";
import type { Region } from "../core/types";
import { ENTROPY_LINES, Scope, type ColorMode } from "../gl/scope";
import { CLASS_COLOR, CLASS_NAME, KIND_COLOR, RAMP_ENTROPY, RAMP_VALUE } from "../palette";
import { clear, detectRows, listen, regionAt, resetView, restudy, scope as range, select, selectMask, setRows, stopStudy, useCurrent, useStore } from "../store";
import { Icon, IconBtn, Swatch } from "./bits";

const set = useStore.setState;
export const LENS_NAME: Record<Lens, string> = { map: "Map", cube: "Cube", rows: "Rows", trace: "Trace", entropy: "Entropy" };
const ABOUT: Record<Lens, string> = {
  map: "The whole file on a folded line. Neighbours in the file stay neighbours here.",
  cube: "Each byte placed by its value and the two after it. Every kind of data has its own shape.",
  rows: "Bytes in reading order. Change the width until pictures and tables line up.",
  trace: "Value against position, like a seismograph. Sound and counters show as curves.",
  entropy: "Randomness against position. Compressed and encrypted bytes sit near the top, padding on the floor.",
};
export const COLOR_NAME: Record<ColorMode, string> = { material: "Material", class: "Byte class", value: "Value", entropy: "Randomness", pixels: "Pixels" };

export function Stage() {
  const canvas = useRef<HTMLCanvasElement>(null), box = useRef<HTMLDivElement>(null), tags = useRef<HTMLDivElement>(null), dot = useRef<HTMLDivElement>(null), svg = useRef<SVGPolygonElement>(null);
  const ref = useRef<Scope | null>(null), [fail, setFail] = useState<string | null>(null), [tip, setTip] = useState<{ x: number; y: number; at: number } | null>(null);
  const spec = useCurrent(), lens = useStore((s) => s.lens), lasso = useStore((s) => s.lasso), hints = useStore((s) => s.hints);

  useEffect(() => {
    const el = canvas.current!, host = box.current!;
    let sc: Scope;
    try { sc = ref.current = new Scope(el); } catch (e) { setFail(e instanceof Error ? e.message : String(e)); return; }
    (window as unknown as { __scope: Scope }).__scope = sc;
    const s0 = useStore.getState();
    sc.setColor(s0.color, s0.phase, s0.bgr); sc.setLens(s0.lens);
    let shown = "", labels: { el: HTMLElement; at: [number, number, number] | number }[] = [], ruled = "";
    const load = (animate: boolean) => { const s = useStore.getState(), c = s.specimens.find((x) => x.id === s.active); if (!c) return; shown = c.id; sc.load(c.bytes, s.width, s.lead, animate); sc.setRows(s.width, s.lead, s.fold); sc.setAnalysis(c.analysis ?? null); };
    const tag = (text: string, at: [number, number, number] | number, color?: string, quiet = false) => {
      const d = document.createElement("div"); d.className = "tag"; if (quiet) d.style.color = "#b5b3ab";
      if (color) { const i = document.createElement("i"); i.style.cssText = `display:inline-block;width:7px;height:7px;border-radius:1px;margin-right:6px;background:${color}`; d.append(i); }
      d.append(text); tags.current!.append(d); labels.push({ el: d, at });
    };
    const relabel = () => {
      const s = useStore.getState(), c = s.specimens.find((x) => x.id === s.active), key = `${c?.id}|${c?.status}|${s.lens}|${s.width}|${s.lead}`;
      if (key === ruled) return;
      ruled = key; labels = []; tags.current!.replaceChildren();
      if (s.lens === "cube") { tag("First byte", [0, -CUBE * 1.12, -CUBE], undefined, true); tag("Second", [-CUBE * 1.1, 0, -CUBE], undefined, true); tag("Third", [CUBE * 1.08, -CUBE * 1.08, 0], undefined, true); const t = (127 / 128 - 1) * CUBE; tag("Readable text lives here", [t, t, t]); }
      else if (s.lens === "trace") for (const v of [0, 32, 127, 255]) tag(hex(v, 2).replace("0X", "0x"), [0, (v / 128 - 1) * TRACE_Y, 0], undefined, true);
      else if (s.lens === "entropy") for (const v of ENTROPY_LINES) tag(v === 8 ? "8 bits per byte" : v === 7 ? "7: compressed or encrypted above" : String(v), [0, (v / 4 - 1) * TRACE_Y, 0], undefined, v !== 7);
      else if (c?.analysis) { const n = c.bytes.length; [...c.analysis.regions].filter((r) => r.kind !== "padding" && r.end - r.start > n * 0.006).sort((a, b) => b.end - b.start - a.end + a.start).slice(0, 14).forEach((r) => tag(KIND_NAME[r.kind], (r.start + r.end) >> 1, KIND_COLOR[r.kind])); }
    };
    sc.onFrame = () => {
      const s = useStore.getState(), w = host.clientWidth, h = host.clientHeight, used: [number, number, number][] = [], quiet = sc.moving || s.color === "pixels" && s.lens === "rows";
      for (const l of labels) {
        const i = typeof l.at === "number" ? Math.floor(l.at / sc.plan!.stride) : 0, [x, y, ok] = typeof l.at === "number" ? sc.at(i) : sc.project(s.lens === "trace" || s.lens === "entropy" ? -sc.plan!.aspect : l.at[0], l.at[1], l.at[2]), W = l.el.offsetWidth, px = Math.round(x - (typeof l.at === "number" ? W / 2 : 0)), py = Math.round(y - 8);
        const hit = used.some(([a, b, c]) => Math.abs(b - py) < 19 && px < a + c + 10 && a < px + W + 10), vis = ok && !hit && !quiet && px > 2 && py > 44 && px + W < w - 2 && py < h - 64;
        if (vis) used.push([px, py, W]);
        l.el.style.opacity = vis ? "1" : "0"; l.el.style.transform = `translate(${px}px,${py}px)`;
      }
      const c = s.cursor, d = dot.current!;
      if (sc.plan && c > 0 && !sc.moving && !s.playing) { const [x, y, ok] = sc.at(Math.min(sc.plan.n - 1, Math.floor(c / sc.plan.stride))), z = Math.max(9, sc.cellPx() + 5); d.style.opacity = ok ? "1" : "0"; d.style.width = d.style.height = `${z}px`; d.style.transform = `translate(${x - z / 2}px,${y - z / 2}px)`; } else d.style.opacity = "0";
    };
    const un = useStore.subscribe((s, o) => {
      const c = s.specimens.find((x) => x.id === s.active), p = o.specimens.find((x) => x.id === s.active);
      if (s.active !== shown) { if (!s.active) { shown = ""; } else load(true); }
      else if (c && p && c.bytes !== p.bytes) load(false); // an edit rebuilt this layer's bytes
      if (c?.analysis && c.analysis !== p?.analysis) sc.setAnalysis(c.analysis);
      if (s.width !== o.width || s.lead !== o.lead || s.fold !== o.fold) sc.setRows(s.width, s.lead, s.fold);
      if (s.selection !== o.selection) sc.setSelection(s.selection);
      if (s.color !== o.color || s.phase !== o.phase || s.bgr !== o.bgr) sc.setColor(s.color, s.phase, s.bgr);
      if (s.lens !== o.lens) { sc.setLens(s.lens); if (s.selection && s.fly === o.fly && s.lens !== "cube" && !s.selection.mask && s.lens !== "trace" && s.lens !== "entropy") sc.home(); }
      if (s.treat !== o.treat || s.selection !== o.selection) { const r = range(s); sc.setTreat(s.treat ? { ...s.treat, start: r.start, end: r.end } : null); }
      if (s.focus !== o.focus) sc.setFocus(s.focus);
      if (s.playAt !== o.playAt || s.playing !== o.playing) sc.setPlay(s.playing ? s.playAt : -1, (s.playing?.rate ?? 1) * 0.09);
      if (s.fly !== o.fly) { if (s.fly.home) sc.home(); else sc.frameRange(s.fly.start, s.fly.end); }
      relabel();
      if (s.cursor !== o.cursor) sc.draw();
    });
    const ro = new ResizeObserver(() => sc.resize(host.clientWidth, host.clientHeight));
    ro.observe(host); sc.resize(host.clientWidth, host.clientHeight);
    if (s0.active) { load(true); relabel(); }

    const pts = new Map<number, [number, number]>();
    let moved = 0, path: [number, number][] | null = null, hoverAt = 0, timer = 0, pinch = 0;
    const local = (e: { clientX: number; clientY: number }): [number, number] => { const r = el.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
    const hover = (x: number, y: number) => { const at = sc.moving ? -1 : sc.pickAt(x, y); set({ hover: at }); setTip(at < 0 ? null : { x, y, at }); };
    const down = (e: PointerEvent) => { if (e.button === 2) return; el.setPointerCapture(e.pointerId); el.focus(); pts.set(e.pointerId, local(e)); moved = 0; pinch = 0; setTip(null); if (pts.size === 1 && (e.shiftKey || useStore.getState().lasso)) path = [local(e)]; else path = null; };
    const move = (e: PointerEvent) => {
      const p = local(e), q = pts.get(e.pointerId);
      if (!q) { clearTimeout(timer); const gap = sc.lens === "cube" ? 45 : 12; if (e.timeStamp - hoverAt > gap && sc.lens !== "cube") { hoverAt = e.timeStamp; hover(...p); } else timer = window.setTimeout(() => hover(...p), gap); return; }
      moved += Math.hypot(p[0] - q[0], p[1] - q[1]); pts.set(e.pointerId, p);
      if (pts.size === 2) { const [a, b] = [...pts.values()], d = Math.hypot(a[0] - b[0], a[1] - b[1]); if (pinch) sc.zoom(pinch / d, (a[0] + b[0]) / 2, (a[1] + b[1]) / 2); pinch = d; return; }
      if (path) { path.push(p); svg.current!.setAttribute("points", path.map((x) => x.join()).join(" ")); } else if (moved > 3) sc.drag(p[0] - q[0], p[1] - q[1]);
    };
    const up = (e: PointerEvent) => {
      if (!pts.delete(e.pointerId)) return;
      if (path) {
        const done = path; path = null; svg.current!.setAttribute("points", "");
        if (done.length > 4 && moved > 12) { if (!selectMask(sc.lasso(done), "Lassoed bytes")) set({ selection: null }); set({ lasso: false }); return; }
      }
      if (moved > 4 || e.type === "pointercancel") return;
      const at = sc.pickAt(...local(e)), r = at < 0 ? undefined : regionAt(at);
      if (at < 0) { set({ selection: null, treat: null }); return; }
      if (r) { const s = useStore.getState().selection; if (!s || s.mask || s.start !== r.start || s.end !== r.end) select(r.start, r.end, KIND_NAME[r.kind]); }
      set({ cursor: at });
    };
    const dbl = (e: MouseEvent) => { const at = sc.pickAt(...local(e)), r = at < 0 ? undefined : regionAt(at); if (r) sc.frameRange(r.start, r.end); else sc.home(); };
    const wheel = (e: WheelEvent) => { e.preventDefault(); setTip(null); sc.zoom(Math.exp(Math.max(-120, Math.min(120, e.deltaY * (e.deltaMode ? 16 : 1))) * (e.ctrlKey ? 0.009 : 0.0018)), ...local(e)); };
    const leave = () => { clearTimeout(timer); set({ hover: -1 }); setTip(null); };
    const lost = () => setFail("The graphics driver reset. Reload the page to carry on; your marks are saved.");
    const keys = (e: KeyboardEvent) => { const d = ({ ArrowLeft: [40, 0], ArrowRight: [-40, 0], ArrowUp: [0, 40], ArrowDown: [0, -40] } as Record<string, [number, number]>)[e.key]; if (d) { e.preventDefault(); sc.drag(...d); } };
    el.addEventListener("pointerdown", down); el.addEventListener("pointermove", move); el.addEventListener("pointerup", up); el.addEventListener("pointercancel", up); el.addEventListener("dblclick", dbl); el.addEventListener("wheel", wheel, { passive: false }); el.addEventListener("pointerleave", leave); el.addEventListener("scopelost", lost); el.addEventListener("keydown", keys);
    const zoomKey = (e: Event) => sc.zoom((e as CustomEvent<number>).detail);
    window.addEventListener("assay:zoom", zoomKey);
    return () => { un(); ro.disconnect(); sc.dispose(); window.removeEventListener("assay:zoom", zoomKey); for (const [n, f] of Object.entries({ pointerdown: down, pointermove: move, pointerup: up, pointercancel: up, dblclick: dbl, wheel, pointerleave: leave, scopelost: lost, keydown: keys })) el.removeEventListener(n, f as EventListener); };
  }, []);

  const stride = Math.max(1, Math.ceil((spec?.bytes.length ?? 0) / 4_000_000));
  return (
    <section ref={box} aria-label="Workspace" className="@container relative min-h-0 min-w-0 flex-1 overflow-hidden bg-base">
      <canvas ref={canvas} tabIndex={0} aria-label={`${spec?.name ?? "No file"} drawn as a ${LENS_NAME[lens].toLowerCase()}. Arrow keys move, plus and minus zoom.`} className={`absolute inset-0 size-full touch-none outline-none ${lasso ? "cursor-crosshair" : lens === "cube" ? "cursor-grab active:cursor-grabbing" : "cursor-default"}`} />
      <div ref={tags} aria-hidden className="pointer-events-none absolute inset-0 overflow-hidden [&>*]:transition-opacity [&>*]:duration-200" />
      <div ref={dot} aria-hidden className="pointer-events-none absolute left-0 top-0 border border-bone opacity-0 shadow-[0_0_0_1px_#0c0d0f]" />
      <svg aria-hidden className="pointer-events-none absolute inset-0 size-full"><polygon ref={svg} points="" fill="#e9e4d6" fillOpacity=".08" stroke="#e9e4d6" strokeWidth="1.25" strokeDasharray="4 3" /></svg>
      {tip && spec && <Loupe {...tip} bytes={spec.bytes} />}
      <Top />
      <AnimatePresence>{hints && !fail && <motion.p key={lens} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0, transition: { delay: 0.25 } }} exit={{ opacity: 0, transition: { duration: 0.1 } }} className="pointer-events-none absolute inset-x-4 bottom-[58px] text-center text-[12.5px] text-mute @max-[640px]:hidden" style={{ textShadow: "0 0 8px #0c0d0f, 0 0 3px #0c0d0f" }}>{ABOUT[lens]}{stride > 1 ? ` Large file: 1 in ${stride} bytes drawn.` : ""}</motion.p>}</AnimatePresence>
      {spec?.status === "reading" && <div role="status" className="absolute right-3 top-14 flex items-center gap-2 rounded-[4px] border border-line bg-panel py-1 pl-2.5 pr-1 text-[12px]"><i className="size-1.5 animate-pulse rounded-full bg-bone" />Studying {size(spec.bytes.length)}{spec.stage && <span className="text-mute">{spec.stage}</span>}<button className="btn !h-6 !px-2 text-[11.5px]" aria-label="Stop the analysis" title="Stop the analysis. The bytes stay open." onClick={() => stopStudy(spec.id)}>Stop</button></div>}
      {(spec?.status === "error" || spec?.status === "stopped") && <div role="alert" className="absolute right-3 top-14 flex max-w-72 flex-col items-start gap-2 rounded-[4px] border border-bad/50 bg-panel px-3 py-2 text-[12px] text-bone"><span>{spec.status === "stopped" ? "You stopped the analysis, so there are no findings yet. You can still explore the bytes." : <>The analysis failed, so there are no findings. You can still explore the bytes. <span className="text-mute">{spec.error}</span></>}</span><button className="btn !h-6 !px-2 text-[11.5px]" onClick={() => restudy(spec.id)}>Study again</button></div>}
      {fail && <div role="alert" className="absolute inset-0 grid place-items-center bg-base p-8"><div className="max-w-sm"><h2 className="mb-1 text-[16px] font-semibold text-bone">The workspace cannot draw</h2><p className="text-mute">{fail}</p></div></div>}
      <Dock />
    </section>
  );
}

function Loupe({ x, y, at, bytes }: { x: number; y: number; at: number; bytes: Uint8Array }) {
  const st = useStore.getState(), r = regionAt(at) as Region | undefined, t = range(st), v = (i: number) => { const b = bytes[i]; return st.treat && i >= t.start && i < t.end ? applyOp(b, st.treat.op, st.treat.key[(i - t.start) % st.treat.key.length] ?? 0) : b; };
  const from = Math.max(0, Math.min(bytes.length - 9, at - 4)), idx = Array.from({ length: Math.min(9, bytes.length) }, (_, i) => from + i), W = document.querySelector("[aria-label=Workspace]")?.clientWidth ?? 900;
  return (
    <div className="pointer-events-none absolute z-10 w-[252px] rounded-[5px] border border-edge bg-panel/95 p-2 shadow-[0_8px_30px_#000a]" style={{ left: Math.min(x + 16, W - 262), top: y > 130 ? y - 92 : y + 18 }}>
      <div className="mb-1.5 flex justify-between gap-3 whitespace-nowrap text-[12px]"><span className="mono text-bone">{hex(at, 6)}</span><span className="flex items-center gap-1.5">{r && <><Swatch c={KIND_COLOR[r.kind]} />{KIND_NAME[r.kind]}</>}</span></div>
      <div className="mono grid grid-cols-9 text-center leading-[17px]">{idx.map((i) => <span key={i} className={i === at ? "rounded-[2px] bg-bone text-base" : "text-mute"}>{v(i).toString(16).padStart(2, "0")}</span>)}{idx.map((i) => <span key={"c" + i} className={i === at ? "text-bone" : "text-faint"}>{v(i) > 32 && v(i) < 127 ? String.fromCharCode(v(i)) : "·"}</span>)}</div>
    </div>
  );
}

function Top() {
  const lens = useStore((s) => s.lens), color = useStore((s) => s.color), width = useStore((s) => s.width), phase = useStore((s) => s.phase), bgr = useStore((s) => s.bgr), spec = useCurrent();
  const kinds = spec?.analysis ? [...new Set(spec.analysis.regions.map((r) => r.kind))] : [];
  return (
    <div className="pointer-events-none absolute inset-x-3 top-3 flex flex-wrap items-start justify-between gap-2 [&>*]:pointer-events-auto">
      <div className="flex min-h-7 max-w-full flex-wrap items-center gap-x-3 gap-y-1 text-[12px]">
        <label className="flex items-center gap-1.5 text-mute">Colour
          <select value={color} onChange={(e) => set(e.target.value === "pixels" ? { color: "pixels", lens: "rows" } : { color: e.target.value as ColorMode })} className="h-7 rounded-[4px] border border-line bg-panel px-1.5 font-medium text-bone hover:border-edge">{(Object.keys(COLOR_NAME) as ColorMode[]).map((c) => <option key={c} value={c}>{COLOR_NAME[c]}</option>)}</select></label>
        {color === "material" && kinds.filter((k) => k !== "padding").map((k) => <button key={k} onMouseEnter={() => { const r = spec!.analysis!.regions.filter((x) => x.kind === k).sort((a, b) => b.end - b.start - a.end + a.start)[0]; set({ focus: [r.start, r.end] }); }} onMouseLeave={() => set({ focus: null })} title={`Select all ${KIND_NAME[k].toLowerCase()}`}
          onClick={() => { const m = new Uint8Array(spec!.bytes.length); for (const r of spec!.analysis!.regions) if (r.kind === k) m.fill(1, r.start, r.end); set({ focus: null }); selectMask(m, `All ${KIND_NAME[k].toLowerCase()}`); }} className="flex items-center gap-1.5 text-mute transition-colors hover:text-bone @max-[860px]:hidden"><Swatch c={KIND_COLOR[k]} />{KIND_NAME[k]}</button>)}
        {color === "class" && CLASS_NAME.map((n, i) => <span key={n} className="flex items-center gap-1.5 text-mute"><Swatch c={CLASS_COLOR[i]} />{n}</span>)}
        {(color === "value" || color === "entropy") && <span className="flex items-center gap-1.5 text-mute">{color === "value" ? "0x00" : "Ordered"}<i className="h-2 w-24 rounded-[1px]" style={{ background: `linear-gradient(90deg,${(color === "value" ? RAMP_VALUE : RAMP_ENTROPY).join()})` }} />{color === "value" ? "0xFF" : "Random"}</span>}
        {color === "pixels" && lens === "rows" && <span className="flex items-center gap-1.5"><button className="btn !h-7" title="Which byte starts a pixel" onClick={() => set({ phase: (phase + 1) % 3 })}>Shift {phase}</button><button className="btn !h-7" title="Order of the colour channels" onClick={() => set({ bgr: !bgr })}>{bgr ? "BGR" : "RGB"}</button></span>}
      </div>
      {lens === "rows" && <div className="flex items-center gap-2 rounded-[4px] border border-line bg-panel py-0.5 pl-2.5 pr-0.5">
        <label className="flex items-center gap-2 text-[12px] text-mute">Row width<input type="range" aria-label="Row width slider" min={0} max={1000} value={Math.round((Math.log(width) / Math.log(4096)) * 1000)} onChange={(e) => setRows(Math.pow(4096, +e.target.value / 1000))} className="w-28" /></label>
        <input aria-label="Row width in bytes" type="number" min={1} max={8192} value={width} onChange={(e) => setRows(+e.target.value)} className="mono h-6 w-14 rounded-[3px] bg-base px-1.5 text-bone" />
        <button className="btn !h-6 !px-2 text-[12px]" onClick={detectRows} title="Find the width at which these bytes line up">Detect</button></div>}
    </div>
  );
}

function Dock() {
  const lens = useStore((s) => s.lens), lasso = useStore((s) => s.lasso), playing = useStore((s) => !!s.playing), sel = useStore((s) => !!s.selection);
  return (
    <div className="absolute inset-x-0 bottom-3 flex justify-center">
      <div className="flex items-center gap-0.5 rounded-[7px] border border-edge bg-panel p-1 shadow-[0_10px_40px_#000b]">
        <div role="radiogroup" aria-label="Lens" className="flex">
          {LENSES.map((l, i) => <button key={l} role="radio" aria-checked={l === lens} onClick={() => set({ lens: l, color: useStore.getState().color === "pixels" && l !== "rows" ? "material" : useStore.getState().color })} title={`${LENS_NAME[l]} (${i + 1})`} className={`relative flex h-8 items-center gap-2 rounded-[4px] px-3 font-medium transition-colors @max-[600px]:px-2.5 ${l === lens ? "text-[#14150f]" : "text-mute hover:text-bone"}`}>
            {l === lens && <motion.i layoutId="lens" className="absolute inset-0 rounded-[4px] bg-bone" transition={{ type: "spring", stiffness: 480, damping: 38 }} />}<span className="relative flex items-center gap-2"><Icon n={l} /><span className="@max-[600px]:hidden">{LENS_NAME[l]}</span></span></button>)}
        </div>
        <i className="mx-1 h-5 w-px bg-edge" />
        <IconBtn n="lasso" label="Lasso bytes" keys="L, or hold Shift and drag" on={lasso} onClick={() => set({ lasso: !lasso })} />
        <IconBtn n={playing ? "stop" : "play"} label={playing ? "Stop" : sel ? "Listen to the selection" : "Listen to the file"} keys="Space" on={playing} onClick={listen} />
        <IconBtn n="home" label="Reset the view" keys="0" onClick={resetView} />
        <IconBtn n="close" label="Clear the selection" keys="Esc" disabled={!sel} onClick={clear} />
      </div>
    </div>
  );
}
