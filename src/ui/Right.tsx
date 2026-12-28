import { useDeferredValue, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { hex, size } from "../core/analyse";
import { applyOp, guessXor, strings, transform, type Op } from "../core/decode";
import { toAddress, toOffset } from "../core/address";
import { disassemble, type Arch, type Instruction } from "../core/disasm";
import type { Analysis } from "../core/types";
import { runYara, type YaraResult } from "../core/yara";
import { explain } from "../core/derive";
import { related } from "../core/related";
import { hashes, type Hashes } from "../core/hash";
import { interpret } from "../core/interpret";
import { spectrogram, wavSamples } from "../core/spectrum";
import { bruteXor, cribXor } from "../core/ctf";
import { entropyOf, histogram } from "../core/stats";
import { CLASS_COLOR } from "../palette";
import { SPACES, activate, addMark, compareWith, open as openLayer, editBytes, openNested, redoEdit, repairChecksums, replaceScope, savePatch, undoEdit, reveal, decodeScope, saveRecipe, solveScope, cut, decode64, decompress, peel, save, scope, say, select, step, useCurrent, useStore, type Tab } from "../store";
import { IconBtn, Tabs } from "./bits";

const set = useStore.setState;
const klass = (v: number) => (v === 0 ? 0 : v === 255 ? 4 : (v >= 32 && v < 127) || v === 9 || v === 10 || v === 13 ? 1 : v < 32 || v === 127 ? 2 : 3);
const say8 = (e: number) => (e > 7.9 ? "Looks random: compressed or encrypted" : e > 6.8 ? "Dense, but not random" : e > 4.5 ? "Varied, with clear structure" : e > 1 ? "Ordered and repetitive" : "Almost entirely one value");

function Histogram({ h, total }: { h: Uint32Array; total: number }) {
  const ref = useRef<HTMLCanvasElement>(null), [at, setAt] = useState(-1);
  useEffect(() => {
    const el = ref.current!, draw = () => {
      const g = el.getContext("2d")!, d = devicePixelRatio || 1, W = el.clientWidth, H = el.clientHeight; el.width = W * d; el.height = H * d; g.scale(d, d);
      const top = Math.log1p(Math.max(...h)) || 1, w = W / 256;
      for (let i = 0; i < 256; i++) { const y = (Math.log1p(h[i]) / top) * (H - 1); g.fillStyle = CLASS_COLOR[klass(i)] === "#33363D" ? "#6f706e" : CLASS_COLOR[klass(i)]; g.globalAlpha = at < 0 || at === i ? 1 : 0.45; g.fillRect(i * w, H - y, Math.max(0.8, w - 0.25), y); }
      g.globalAlpha = 1; g.fillStyle = "#363a41"; g.fillRect(0, H - 1, W, 1);
    }, ro = new ResizeObserver(draw);
    ro.observe(el); return () => ro.disconnect();
  }, [h, at]);
  return <div><canvas ref={ref} role="img" aria-label="How often each byte value appears, on a log scale" className="block h-16 w-full cursor-crosshair" onPointerMove={(e) => { const r = e.currentTarget.getBoundingClientRect(); setAt(Math.max(0, Math.min(255, Math.floor(((e.clientX - r.left) / r.width) * 256)))); }} onPointerLeave={() => setAt(-1)} />
    <div className="mono mt-1 flex h-4 justify-between text-mute">{at < 0 ? <><span>00</span><span className="font-sans text-[11.5px]">Byte values, log scale</span><span>FF</span></> : <span className="text-bone">{hex(at, 2)} {at > 32 && at < 127 ? `“${String.fromCharCode(at)}” ` : ""}{h[at].toLocaleString("en")} times, {((h[at] / total) * 100).toFixed(2)}%</span>}</div></div>;
}

export function Right() {
  const spec = useCurrent(), sel = useStore((s) => s.selection), treat = useStore((s) => s.treat), tab = useStore((s) => s.tab), space = useStore((s) => s.space), details = useStore((s) => s.details), r = scope(useStore.getState()), later = useDeferredValue(treat);
  const read = useMemo(() => {
    if (!spec) return null;
    const b = later ? transform(spec.bytes, r.start, r.end, later.op, later.key) : null, h = b ? histogram(b) : histogram(spec.bytes, r.start, r.end, sel?.mask), n = b ? b.length : sel?.count ?? spec.bytes.length;
    let print = 0; for (let i = 0; i < 256; i++) if (klass(i) === 1) print += h[i];
    return { h, n, e: entropyOf(h, n), print: print / n };
  }, [spec, sel, later]);
  const fields = useMemo(() => { const out: { name: string; value: string; at?: number; size?: number }[] = []; for (const p of spec?.analysis?.parts ?? []) if (!sel ? spec!.analysis!.parts.length === 1 : p.start === sel.start && p.end === sel.end) out.push(...(p.fields ?? [])); return out; }, [spec, sel]);
  if (!spec || !read) return null;
  return (
    <div className="flex h-full flex-col">
      <div className="max-h-[52%] shrink-0 overflow-y-auto p-3">
        <div className="flex items-start gap-1"><div className="min-w-0 flex-1"><h2 className="truncate text-[15px] font-semibold text-bone">{sel?.name ?? spec.name}</h2>
          <p className="mono truncate text-mute">{sel ? `${hex(sel.start)} to ${hex(sel.end)}` : spec.analysis?.format ?? (spec.status === "reading" ? "Studying" : spec.status === "stopped" ? "Not analysed" : "Analysis failed")}</p></div>
          {sel?.hits && <><IconBtn n="prev" label="Previous match" keys="Shift+N" onClick={() => step(-1)} /><IconBtn n="next" label="Next match" keys="N" onClick={() => step(1)} /></>}
          <IconBtn n="mark" label="Mark the selection" keys="M" disabled={!sel} onClick={addMark} /><IconBtn n="cut" label="Open the selection as its own layer" keys="O" disabled={!sel} onClick={() => cut(r.start, r.end, `${sel!.name} at ${hex(r.start)}`)} /><IconBtn n="save" label="Save these bytes" onClick={() => save("bytes")} /><button aria-pressed={details} onClick={() => set({ details: !details })} title={details ? "Hide the summary, hashes and context" : "Show the summary, hashes and context"} className="h-7 rounded-[4px] px-1.5 text-[11.5px] text-mute hover:bg-lift hover:text-bone">{details ? "Less" : "More"}</button></div>
        {details && <>
        <dl className="my-3 grid grid-cols-3 gap-3 [&_dd]:text-[17px] [&_dd]:font-medium [&_dd]:text-bone [&_dt]:text-[12px] [&_dt]:text-mute"><div><dt>Size</dt><dd>{size(read.n)}</dd></div><div><dt>Bits per byte</dt><dd data-testid="entropy">{read.e.toFixed(2)}</dd></div><div><dt>Readable</dt><dd data-testid="readable">{Math.round(read.print * 100)}%</dd></div></dl>
        <Histogram h={read.h} total={read.n} />
        <p className="mt-1.5 text-[12px]">{say8(read.e)}</p>
        <Picture />
        <Video />
        <Spectrogram />
        {fields.length > 0 && <dl className="mt-2.5 grid grid-cols-[auto_1fr] gap-x-4 gap-y-0.5 border-t border-line pt-2.5 text-[12px]">{fields.map((f) => <div key={f.name} className="contents"><dt className="text-mute">{f.name}</dt><dd className="truncate text-right text-bone">{f.at !== undefined ? <button className="underline decoration-edge underline-offset-3 hover:decoration-bone" onClick={() => select(f.at!, f.at! + (f.size ?? 1), f.name, true)}>{f.value}</button> : f.value}</dd></div>)}</dl>}
        <Edits />
        <CompareBox />
        <Context />
        {!sel && <Provenance />}
        {sel && !sel.mask && <SelectionHashes key={`${spec.id}:${sel.start}:${sel.end}`} start={sel.start} end={sel.end} />}
        </>}
      </div>
      <div className="border-t border-line"><Tabs<Tab> label="Inspect" value={tab} onChange={(v) => set({ tab: v })} items={([["hex", "Bytes"], ["values", "Values"], ["strings", "Strings"], ["treat", "Treat"], ["code", "Code"], ["rules", "Rules"]] as [Tab, string][]).filter(([k]) => SPACES[space].right.includes(k))} /></div>
      <div className="min-h-0 flex-1">{tab === "hex" ? <Hex key={spec.id} /> : tab === "values" ? <Values /> : tab === "strings" ? <Strings key={spec.id} /> : tab === "code" ? <Code key={spec.id} /> : tab === "rules" ? <Rules key={spec.id} /> : <TreatPanel />}</div>
    </div>
  );
}

const HASH_NAMES = [["md5", "MD5"], ["sha1", "SHA-1"], ["sha256", "SHA-256"], ["crc32", "CRC-32"]] as const;
function HashList({ h }: { h: Hashes }) {
  const copy = (name: string, v: string) => navigator.clipboard?.writeText(v).then(() => say(`Copied the ${name}`), () => say("This browser would not allow copying.", true));
  return <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">{HASH_NAMES.map(([k, name]) => <div key={k} className="contents"><dt className="text-mute">{name}</dt><dd className="min-w-0"><button onClick={() => copy(name, h[k])} title={`Copy the ${name}`} className="mono break-all text-left leading-[1.5] text-ink hover:text-bone">{h[k]}</button></dd></div>)}</dl>;
}

/** An edited layer's patches, before and after side by side, with the hashes either side of them. */
function Edits() {
  const spec = useCurrent()!, parent = useStore((s) => s.specimens.find((x) => x.id === spec.parent)), redo = useStore((s) => s.redo[spec.id]?.length ?? 0);
  if (spec.from?.op !== "patch" || !parent) return null;
  const ps = spec.from.patches, hx = (b: number[]) => b.slice(0, 12).map((x) => x.toString(16).padStart(2, "0")).join(" ") + (b.length > 12 ? " …" : "") || "nothing";
  return <section aria-label="Edits" className="mt-2.5 border-t border-line pt-2.5 text-[12px]">
    <div className="flex flex-wrap items-center gap-1.5"><span className="mr-auto text-bone">{ps.length} edit{ps.length === 1 ? "" : "s"}</span>
      <button className="btn !h-6 !px-2 text-[11.5px]" disabled={!ps.length} onClick={undoEdit}>Undo</button><button className="btn !h-6 !px-2 text-[11.5px]" disabled={!redo} onClick={redoEdit}>Redo</button>
      <button className="btn !h-6 !px-2 text-[11.5px]" onClick={repairChecksums}>Repair checksums</button></div>
    <div className="mt-1.5 max-h-36 overflow-y-auto">{ps.slice(-200).map((p, i) => <button key={i} onClick={() => select(p.at, p.at + Math.max(1, p.after.length), p.why ?? "Edit", true)} className="row mono grid w-full grid-cols-[52px_1fr_1fr] gap-2 rounded-[3px] px-1 text-left"><span className="text-faint">{hex(p.at)}</span><span className="truncate text-mute line-through decoration-edge">{hx(p.before)}</span><span className="truncate text-bone">{hx(p.after)}</span>{p.why && <span className="col-span-3 -mt-0.5 font-sans text-[11px] text-faint">{p.why}</span>}</button>)}</div>
    <dl className="mt-1.5 grid grid-cols-[auto_1fr] gap-x-3"><dt className="text-mute">Before</dt><dd className="mono break-all text-ink">{parent.hashes?.sha256 ?? "…"}</dd><dt className="text-mute">After</dt><dd className="mono break-all text-ink">{spec.hashes?.sha256 ?? "working it out"}</dd></dl>
    <div className="mt-1.5 flex flex-wrap gap-1.5"><button className="btn !h-6 !px-2 text-[11.5px]" onClick={() => save("bytes")}>Save file</button><button className="btn !h-6 !px-2 text-[11.5px]" onClick={savePatch}>Save patch</button>
      <button className="btn !h-6 !px-2 text-[11.5px]" onClick={() => compareWith(parent.id)}>Compare with the original</button><button className="btn !h-6 !px-2 text-[11.5px]" onClick={() => activate(parent.id)}>Back to the original</button></div>
  </section>;
}

/** The comparison with another layer, while it lasts. The differing bytes are the selection, so every view shows them. */
function CompareBox() {
  const spec = useCurrent()!, cmp = useStore((s) => s.compare), other = useStore((s) => s.specimens.find((x) => x.id === s.compare?.other));
  if (!cmp || cmp.self !== spec.id || !other) return null;
  const d = cmp.diff;
  return <section aria-label="Comparison" className="mt-2.5 border-t border-line pt-2.5 text-[12px]">
    <p className="text-bone">Compared with {other.name}</p>
    <p className="text-mute">{d.same ? "The two are identical." : `${d.changed.toLocaleString("en")} bytes differ, in ${d.runs.length.toLocaleString("en")} place${d.runs.length === 1 ? "" : "s"}.`}{d.extra ? ` One is ${d.extra.toLocaleString("en")} bytes longer.` : ""}{!d.same && d.prefix + d.suffix >= Math.min(spec.bytes.length, other.bytes.length) && d.extra ? ` They share their first ${size(d.prefix)} and last ${size(d.suffix)}, so bytes were inserted or removed between.` : ""}</p>
    {d.sections && <div className="mt-1 flex flex-wrap gap-x-3">{d.sections.map((x) => <span key={x.name} className={x.status === "same" ? "text-mute" : "text-bone"}>{x.name}: {x.status}</span>)}</div>}
    <button className="btn mt-1.5 !h-6 !px-2 text-[11.5px]" onClick={() => set({ compare: null, selection: null })}>Stop comparing</button>
  </section>;
}

/** What the cursor or selection is inside, and what connects to it: one place where the views meet. */
function Context() {
  const spec = useCurrent()!, a = spec.analysis, sel = useStore((s) => s.selection), cursor = useStore((s) => s.cursor);
  if (!a) return null;
  const [s0, e0] = sel && !sel.mask ? [sel.start, sel.end] : [cursor, cursor + 1], r = related(a, s0, e0);
  if (!r.path.length && !r.address && !r.indicators.length && !r.nested.length) return null;
  const B = ({ children, go, label }: { children: ReactNode; go: () => void; label?: string }) => <button aria-label={label} onClick={go} className="row block w-full truncate rounded-[3px] px-1 text-left text-ink">{children}</button>;
  return <section aria-label="Context" className="mt-2.5 border-t border-line pt-2 text-[12px]">
    {!!r.path.length && <p className="text-bone">{r.path.join(" › ")}</p>}
    {r.address && <p className="mono text-mute">Address {hex(r.address.addr)}</p>}
    {r.findings.filter((f) => !(sel && f.start === sel.start && f.end === sel.end)).slice(0, 4).map((f) => <B key={f.id} go={() => select(f.start, f.end, f.title, true)}>{f.title}</B>)}
    {r.indicators.slice(0, 6).map((x) => <B key={x.kind + x.at} label={`${x.kind} ${x.value}`} go={() => select(x.at, x.at + x.value.length * (x.wide ? 2 : 1), x.kind, true)}><span className="text-mute">{x.kind} </span><span className="mono">{x.value}</span></B>)}
    {r.nested.slice(0, 4).map((n) => <B key={n.name + n.from.start} go={() => openNested([n])}><span className="text-mute">Opens as </span>{n.name}<span className="text-mute"> · {n.format}</span></B>)}
  </section>;
}

/** Where this layer came from, and its hashes: enough to rebuild it and to show it was not changed. */
function Provenance() {
  const spec = useCurrent()!, parent = useStore((s) => s.specimens.find((x) => x.id === spec.parent));
  const back = () => { if (!parent || !spec.from) return; activate(parent.id); select(spec.from.start, spec.from.end, `Source of ${spec.name}`, true); };
  return <section aria-label="Provenance" className="mt-2.5 border-t border-line pt-2.5 text-[12px]">
    {parent && spec.from && <p className="mb-1.5 text-mute">Made from <button className="text-bone underline decoration-edge underline-offset-3 hover:decoration-bone" onClick={back} title="Show the bytes this was made from">{parent.name}</button> by <span className="text-ink">{explain(spec.from)}</span></p>}
    {spec.hashes ? <HashList h={spec.hashes} /> : <p className="text-faint">Working out the hashes</p>}
    {spec.from && <button className="btn mt-2 !h-6 !px-2 text-[11.5px]" onClick={saveRecipe} title="Every step from the file on disk to this layer, as JSON that replays on any copy of that file">Save recipe</button>}
  </section>;
}

/** Hashing a selection is on request: a large one takes a moment, and most selections are not evidence. */
function SelectionHashes({ start, end }: { start: number; end: number }) {
  const spec = useCurrent()!, [h, setH] = useState<Hashes | null>(null);
  return <section aria-label="Selection hashes" className="mt-2.5 border-t border-line pt-2.5 text-[12px]">
    {h ? <HashList h={h} /> : <button className="btn !h-6 !px-2 text-[11.5px]" onClick={() => setH(hashes(spec.bytes.subarray(start, end)))}>Hash these bytes</button>}
  </section>;
}

/** Sound as frequency against time. Pictures drawn into audio show up here, and nowhere else. */
function Spectrogram() {
  const spec = useCurrent()!, sel = useStore((s) => s.selection), ref = useRef<HTMLCanvasElement>(null);
  const wav = spec.analysis?.parts.find((p) => p.name === "WAV audio" && (sel ? p.start === sel.start && p.end === sel.end : p.start === 0 && spec.analysis!.parts.length === 1));
  const movie = spec.analysis?.parts.find((p) => MOVIE.test(p.name) && p.fields?.some((f) => f.value.startsWith("Audio")) && (sel ? p.start === sel.start && p.end === sel.end : p.start === 0));
  const [g, setG] = useState<(ReturnType<typeof spectrogram> & { seconds: number }) | null>(null);
  useEffect(() => {
    let live = true;
    setG(null);
    if (wav) { const w = wavSamples(spec.bytes, wav); if (w && w.samples.length >= 1024) setG({ ...spectrogram(w.samples, w.rate, 512, 480), seconds: w.samples.length / w.rate }); }
    // A video's audio track is compressed, so the browser decodes it.
    else if (movie) new OfflineAudioContext(1, 1, 44100).decodeAudioData(spec.bytes.slice(movie.start, movie.end).buffer).then((ab) => { const s0 = ab.getChannelData(0); if (live && s0.length >= 1024) setG({ ...spectrogram(s0, ab.sampleRate, 512, 480), seconds: ab.duration }); }, () => {});
    return () => { live = false; };
  }, [spec, wav, movie]);
  useEffect(() => {
    const el = ref.current;
    if (!el || !g) return;
    el.width = g.cols; el.height = g.bins;
    const c = el.getContext("2d")!, img = c.createImageData(g.cols, g.bins), lo = Math.max(g.min, g.max - 90);
    for (let x = 0; x < g.cols; x++) for (let k = 0; k < g.bins; k++) {
      const t = Math.max(0, Math.min(1, (g.data[x * g.bins + k] - lo) / (g.max - lo))), o = ((g.bins - 1 - k) * g.cols + x) * 4;
      img.data[o] = 12 + t * t * 221; img.data[o + 1] = 13 + t * t * t * 215; img.data[o + 2] = 15 + t * 199; img.data[o + 3] = 255;
    }
    c.putImageData(img, 0, 0);
  }, [g]);
  return g ? <canvas ref={ref} role="img" aria-label={`Spectrogram, 0 to ${g.maxHz.toLocaleString("en")} Hz, ${g.seconds.toFixed(1)} seconds`} className="mt-3 block h-28 w-full rounded-[3px] border border-line [image-rendering:pixelated]" /> : null;
}

const MOVIE = /^(MP4 video|QuickTime movie|3GP video|WebM video|Matroska video)$/;
/** A video, played by the browser. A frame saved from it becomes a PNG layer, open to every picture check. */
function Video() {
  const spec = useCurrent()!, sel = useStore((s) => s.selection), ref = useRef<HTMLVideoElement>(null), [url, setUrl] = useState<string | null>(null);
  const part = spec.analysis?.parts.find((p) => MOVIE.test(p.name) && p.fields?.some((f) => f.value.startsWith("Video")) && (sel ? p.start === sel.start && p.end === sel.end : p.start === 0));
  useEffect(() => { if (!part) return setUrl(null); const u = URL.createObjectURL(new Blob([spec.bytes.slice(part.start, part.end) as BlobPart], { type: /WebM|Matroska/.test(part.name) ? "video/webm" : "video/mp4" })); setUrl(u); return () => URL.revokeObjectURL(u); }, [spec, part]);
  const save = () => {
    const v = ref.current!;
    if (!v.videoWidth) return say("The video has not shown a frame yet. Play or seek it first.", true);
    const c = document.createElement("canvas");
    c.width = v.videoWidth; c.height = v.videoHeight; c.getContext("2d")!.drawImage(v, 0, 0);
    const t = v.currentTime;
    c.toBlob((blob) => { if (blob) void blob.arrayBuffer().then((buf) => openLayer(`${spec.name} at ${t.toFixed(2)} s.png`, new Uint8Array(buf), spec.id, { op: "frame", time: t, start: 0, end: spec.bytes.length })); }, "image/png");
  };
  return url ? <div className="mt-3"><video ref={ref} src={url} controls muted preload="auto" aria-label="Video" className="max-h-44 w-full rounded-[3px] border border-line bg-black" onError={() => setUrl(null)} />
    <button className="btn mt-1.5 !h-6 !px-2 text-[11.5px]" onClick={save}>Save this frame as a layer</button></div> : null;
}

/** Images the browser can decode are shown as they are meant to look. */
function Picture() {
  const spec = useCurrent()!, sel = useStore((s) => s.selection), [url, setUrl] = useState<string | null>(null);
  const part = spec.analysis?.parts.find((p) => /^(PNG|JPEG|BMP|GIF|WebP) image$/.test(p.name) && (sel ? p.start === sel.start && p.end === sel.end : p.start === 0));
  useEffect(() => { if (!part) return setUrl(null); const u = URL.createObjectURL(new Blob([spec.bytes.slice(part.start, part.end) as BlobPart], { type: `image/${part.name.split(" ")[0].toLowerCase()}` })); setUrl(u); return () => URL.revokeObjectURL(u); }, [spec, part]);
  return url && part ? <img src={url} alt={`${part.name} decoded`} onError={() => setUrl(null)} className="mt-3 max-h-36 rounded-[3px] border border-line" /> : null;
}

/** A byte as it reads through any treatment being tried, so every view agrees with the workspace. */
function useShown() {
  const spec = useCurrent()!, treat = useStore((s) => s.treat), st = scope(useStore.getState());
  return (i: number) => (treat && i >= st.start && i < st.end ? applyOp(spec.bytes[i], treat.op, treat.key[(i - st.start) % treat.key.length] ?? 0) : spec.bytes[i]);
}

function Hex() {
  const spec = useCurrent()!, ref = useRef<HTMLDivElement>(null), [box, setBox] = useState([340, 300]), [top, setTop] = useState(0), cursor = useStore((s) => s.cursor), hover = useStore((s) => s.hover), sel = useStore((s) => s.selection), radix = useStore((s) => s.radix), val = useShown();
  // A bit cell is eight digits at 9.5px (57px measured), a gap between the nibbles, and room either side.
  const bits = radix === "bits", cw = bits ? 66 : 21, cols = bits ? (box[0] >= 86 + 8 * cw ? 8 : box[0] >= 78 + 4 * cw ? 4 : 2) : box[0] > 560 ? 16 : 8, RH = 19, vis = Math.max(1, Math.floor(box[1] / RH)), total = Math.ceil(spec.bytes.length / cols), last = Math.max(0, total - vis), go = (t: number) => setTop(Math.max(0, Math.min(last, Math.round(t))));
  useEffect(() => { const ro = new ResizeObserver(() => setBox([ref.current!.clientWidth, ref.current!.clientHeight])); ro.observe(ref.current!); return () => ro.disconnect(); }, []);
  useEffect(() => { const row = Math.floor(cursor / cols); setTop((t) => (row >= t && row < t + vis - 1 ? t : Math.max(0, Math.min(last, row - 2)))); }, [cursor, cols, spec.id]);
  useEffect(() => { const el = ref.current!, w = (e: WheelEvent) => { e.preventDefault(); setTop((t) => Math.max(0, Math.min(last, t + Math.sign(e.deltaY) * Math.max(1, Math.round(Math.abs(e.deltaY) / RH))))); }; el.addEventListener("wheel", w, { passive: false }); return () => el.removeEventListener("wheel", w); }, [last]);
  const drag = (e: React.PointerEvent) => { const r = e.currentTarget.getBoundingClientRect(); go(((e.clientY - r.top) / r.height) * last); };
  const editing = useStore((s) => s.editing), [pending, setPending] = useState<number | null>(null);
  const remove = () => { const s = sel && !sel.mask ? [sel.start, sel.end] : [cursor, cursor + 1]; editBytes([{ at: s[0], before: Array.from(spec.bytes.subarray(s[0], s[1])), after: [], why: "Delete" }]); };
  /** Two hex digits replace the byte at the cursor, then the cursor moves on. */
  const type = (e: React.KeyboardEvent) => {
    if (!editing) return false;
    if (/^[0-9a-f]$/i.test(e.key)) {
      const v = parseInt(e.key, 16);
      if (pending === null) setPending(v);
      else { setPending(null); if (cursor < spec.bytes.length) { editBytes([{ at: cursor, before: [spec.bytes[cursor]], after: [(pending << 4) | v], why: "Typed" }]); set({ cursor: cursor + 1 }); } }
      return true;
    }
    if (e.key === "Insert") { editBytes([{ at: cursor, before: [], after: [0], why: "Insert" }]); return true; }
    if (e.key === "Delete") { remove(); return true; }
    return false;
  };
  return (
    <div className="flex h-full flex-col">
      <div className="flex shrink-0 items-center gap-1 px-2 pt-1.5 text-[11.5px]">
        <button aria-pressed={editing} onClick={() => set({ editing: !editing })} className={`h-5 rounded-[3px] px-1.5 font-medium ${editing ? "bg-bone text-[#14150f]" : "text-mute hover:text-bone"}`} title="Type hex to overwrite, Insert to insert a zero byte, Delete to remove bytes. The original is never changed.">Edit bytes</button>
        {editing && <><button className="h-5 rounded-[3px] px-1.5 text-mute hover:text-bone" onClick={() => editBytes([{ at: cursor, before: [], after: [0], why: "Insert" }])}>Insert</button><button className="h-5 rounded-[3px] px-1.5 text-mute hover:text-bone" onClick={remove}>Delete</button>{pending !== null && <span className="mono text-bone">{pending.toString(16)}_</span>}</>}
        <div role="radiogroup" aria-label="Show bytes as" className="ml-auto flex gap-0.5">{([["hex", "Hex"], ["bits", "Bits"]] as const).map(([k, t]) => <button key={k} role="radio" aria-checked={radix === k} onClick={() => set({ radix: k })} className={`h-5 rounded-[3px] px-1.5 font-medium ${radix === k ? "bg-press text-bone" : "text-mute hover:text-bone"}`}>{t}</button>)}</div>
      </div>
      <div ref={ref} tabIndex={0} role="group" aria-label="Bytes" className="mono relative min-h-0 flex-1 select-none overflow-hidden pl-3 pt-0.5 leading-[19px]" onKeyDown={(e) => { if (type(e)) { e.preventDefault(); e.stopPropagation(); return; } const d = { ArrowDown: 1, ArrowUp: -1, PageDown: vis, PageUp: -vis, Home: -1e9, End: 1e9 }[e.key]; if (d) { e.preventDefault(); e.stopPropagation(); go(top + d); } }} onPointerLeave={() => set({ hover: -1 })}>
        {Array.from({ length: Math.min(vis, total - top) }, (_, k) => { const at = (top + k) * cols, idx = Array.from({ length: Math.min(cols, spec.bytes.length - at) }, (_, i) => at + i);
          const cls = (i: number) => (i === cursor ? "bg-bone text-base" : i === hover ? "bg-edge text-bone" : sel && (sel.mask ? sel.mask[i] : i >= sel.start && i < sel.end) ? "bg-press text-bone" : val(i) === 0 ? "text-edge" : "text-mute");
          return <div key={at} className="flex h-[19px]"><span className="w-[62px] shrink-0 text-faint">{at.toString(16).toUpperCase().padStart(6, "0")}</span><span className="flex">{idx.map((i) => <span key={i} data-at={i} onPointerEnter={() => set({ hover: i })} onClick={() => set({ cursor: i })} className={`cursor-default text-center ${cls(i)}`} style={{ width: cw }}>{bits ? (() => { const t = val(i).toString(2).padStart(8, "0"); return <span className="text-[9.5px]">{t.slice(0, 4)}<span className="ml-[3px]">{t.slice(4)}</span></span>; })() : val(i).toString(16).padStart(2, "0")}</span>)}</span>{!bits && <span className="absolute flex" style={{ left: 86 + cols * cw }}>{idx.map((i) => { const v = val(i); return <span key={i} onPointerEnter={() => set({ hover: i })} onClick={() => set({ cursor: i })} className={`w-[8.5px] text-center ${cls(i)}`}>{v > 32 && v < 127 ? String.fromCharCode(v) : "·"}</span>; })}</span>}</div>; })}
        {last > 0 && <div aria-hidden className="absolute inset-y-0 right-0 w-3 cursor-ns-resize touch-none" onPointerDown={(e) => { e.currentTarget.setPointerCapture(e.pointerId); drag(e); }} onPointerMove={(e) => e.currentTarget.hasPointerCapture(e.pointerId) && drag(e)}><i className="absolute right-0.5 w-1 rounded-full bg-edge" style={{ height: 28, top: (top / last) * (box[1] - 28) }} /></div>}
      </div>
    </div>
  );
}

/** The bytes at the cursor read as numbers, text and times. A row selects the bytes it read. */
function Values() {
  const spec = useCurrent()!, cursor = useStore((s) => s.cursor), le = useStore((s) => s.le), val = useShown(), n = spec.bytes.length;
  const editing = useStore((s) => s.editing);
  const view = Uint8Array.from({ length: Math.max(0, Math.min(8, n - cursor)) }, (_, i) => val(cursor + i)), rows = interpret(view, 0, le), addr = spec.analysis ? toAddress(spec.analysis, cursor) : null;
  const pick = (name: string, size: number) => select(cursor, Math.min(n, cursor + size), `${name} at ${hex(cursor)}`);
  return (
    <div className="h-full overflow-y-auto p-3 text-[12px]">
      <div className="mb-2 flex items-center justify-between gap-2"><span className="mono text-bone">At {hex(cursor)}</span>
        <div role="radiogroup" aria-label="Byte order" className="flex rounded-[4px] border border-line p-0.5">{([[true, "Little endian", "Little"], [false, "Big endian", "Big"]] as const).map(([v, name, t]) => <button key={name} role="radio" aria-checked={le === v} aria-label={name} title={`${name}: the ${v ? "first" : "last"} byte is the smallest`} onClick={() => set({ le: v })} className={`h-5 rounded-[3px] px-2 font-medium ${le === v ? "bg-bone text-[#14150f]" : "text-mute hover:text-bone"}`}>{t}</button>)}</div></div>
      <table className="w-full border-collapse"><tbody>
        {addr && <tr className="border-b border-line"><td className="py-1 pr-3 text-mute">Address</td><td className="mono py-1 text-right text-bone">{hex(addr.addr)} in {addr.section}</td></tr>}
        {editing && cursor < n && <tr><td className="py-1 pl-1 pr-3 text-mute">Flip a bit</td><td className="py-1 text-right">{Array.from({ length: 8 }, (_, k) => 7 - k).map((k) => <button key={k} aria-label={`Bit ${k}`} onClick={() => editBytes([{ at: cursor, before: [spec.bytes[cursor]], after: [spec.bytes[cursor] ^ (1 << k)], why: `Flip bit ${k}` }])} className={`mono ml-0.5 w-4 rounded-[2px] ${(spec.bytes[cursor] >> k) & 1 ? "bg-bone text-[#14150f]" : "bg-press text-mute"}`}>{(spec.bytes[cursor] >> k) & 1}</button>)}</td></tr>}
        {rows.map((r) => <tr key={r.name} onClick={r.value === null ? undefined : () => pick(r.name, r.size)} onMouseEnter={() => set({ focus: [cursor, cursor + r.size] })} onMouseLeave={() => set({ focus: null })} className={r.value === null ? "" : "row cursor-pointer"}><td className="py-[3px] pl-1 pr-3 text-mute">{r.name}</td><td className={`mono truncate py-[3px] pr-1 text-right ${r.value === null ? "text-faint" : "text-bone"}`}>{r.value ?? "—"}</td></tr>)}
      </tbody></table>
    </div>
  );
}

function Strings() {
  const spec = useCurrent()!, sel = useStore((s) => s.selection), treat = useStore((s) => s.treat), [q, setQ] = useState(""), [min, setMin] = useState(6), r = scope(useStore.getState()), dq = useDeferredValue(q), dt = useDeferredValue(treat);
  const all = useMemo(() => (dt ? strings(transform(spec.bytes, r.start, r.end, dt.op, dt.key), 0, undefined, min).map((s) => ({ ...s, at: s.at + r.start })) : strings(spec.bytes, r.start, r.end, min)), [spec, sel, dt, min]), hit = useMemo(() => all.filter((s) => s.text.toLowerCase().includes(dq.toLowerCase())), [all, dq]);
  return <div className="flex h-full flex-col"><div className="flex shrink-0 items-center gap-2 p-2"><input className="field" value={q} onChange={(e) => setQ(e.target.value)} placeholder={`Filter ${all.length.toLocaleString("en")}${all.length === 200000 ? "+" : ""} strings`} aria-label="Filter strings" /><label className="flex shrink-0 items-center gap-1.5 text-[12px] text-mute">Min<input type="number" min={3} max={99} value={min} onChange={(e) => setMin(Math.max(3, Math.min(99, +e.target.value || 3)))} className="field mono !w-12 !px-1.5" /></label></div>
    <div className="min-h-0 flex-1 overflow-y-auto px-1.5 pb-2">{hit.slice(0, 500).map((s) => { const m = dq ? Math.max(0, s.text.toLowerCase().indexOf(dq.toLowerCase())) : 0, from = Math.max(0, m - 12), w = s.wide ? 2 : 1, len = dq && s.text.length > 200 ? dq.length : Math.min(s.text.length, 400), at = s.at + (dq && s.text.length > 200 ? m : 0) * w; return <button key={s.at} onClick={() => { set({ cursor: at }); if (!treat) select(at, at + len * w, "String", true); }} className="row mono flex w-full gap-3 rounded-[3px] px-1.5 py-[3px] text-left"><span className="shrink-0 text-faint">{at.toString(16).toUpperCase().padStart(6, "0")}</span><span className="truncate text-ink">{from > 0 ? "…" : ""}{s.text.slice(from, from + 300)}</span></button>; })}
      {hit.length > 500 && <p className="p-2 text-mute">Showing the first 500 of {hit.length.toLocaleString("en")}. Filter to narrow them.</p>}{!hit.length && <p className="p-2 text-mute">{q ? `No string contains “${q}”.` : "No readable strings here."}</p>}</div></div>;
}

const OPS: [Op, string][] = [["xor", "XOR"], ["add", "Add"], ["rol", "Rotate"], ["not", "Invert"]];
function TreatPanel() {
  const spec = useCurrent()!, sel = useStore((s) => s.selection), treat = useStore((s) => s.treat), r = scope(useStore.getState()), op = treat?.op ?? "xor", key = treat?.key ?? [0], [txt, setTxt] = useState<string | null>(null);
  const put = (k: number[]) => { setTxt(null); set({ treat: { op, key: k } }); }, sample = useMemo(() => (treat ? new TextDecoder("latin1").decode(transform(spec.bytes, r.start, Math.min(r.end, r.start + 420), op, key)).replace(/[^\x20-\x7e\n]/g, "·") : ""), [spec, sel, treat]);
  const guess = () => { const g = guessXor(spec.bytes, r.start, r.end); if (g) { setTxt(null); set({ treat: { op: "xor", key: g.key } }); say(g.text ? `Found a ${g.key.length}-byte key` : `A ${g.key.length}-byte key is likely, but the result is not plain text`); } else say("No repeating key fits these bytes.", true); };
  const parse = (v: string) => { setTxt(v); const h = v.replace(/\s/g, ""), k = /^([0-9a-f]{2})+$/i.test(h) ? h.match(/../g)!.map((x) => parseInt(x, 16)) : [...new TextEncoder().encode(v)]; if (k.length) set({ treat: { op, key: k.slice(0, 32) } }); };
  if (r.split) return <p className="p-3 text-mute">Treatments need one unbroken run of bytes. Click a region, or drag along the core sample below, then try again.</p>;
  return (
    <div className="h-full overflow-y-auto p-3">
      <p className="mb-3 text-[12px] text-mute">Works on {sel ? "the selection" : "the whole file"}. The workspace shows the result as you turn the key; the file is not changed.</p>
      <div role="radiogroup" aria-label="Treatment" className="mb-3 grid grid-cols-4 rounded-[5px] border border-line p-0.5">{OPS.map(([k, t]) => <button key={k} role="radio" aria-checked={treat?.op === k} onClick={() => set({ treat: treat?.op === k ? null : { op: k, key: k === "rol" ? [key[0] % 8 || 1] : key } })} className={`h-7 rounded-[3px] font-medium transition-colors ${treat?.op === k ? "bg-bone text-[#14150f]" : "text-mute hover:text-bone"}`}>{t}</button>)}</div>
      {op !== "not" && <><div className="mb-2 flex flex-wrap gap-1">{key.map((k, i) => <Wheel key={i} v={k} max={op === "rol" ? 8 : 256} onChange={(v) => put(key.map((x, j) => (j === i ? v : x)))} label={`Key byte ${i + 1}`} />)}
        {op !== "rol" && <div className="flex flex-col justify-center gap-1"><button className="btn !h-[22px] !px-2" aria-label="Longer key" title="Longer key" disabled={key.length >= 32} onClick={() => put([...key, 0])}>+</button><button className="btn !h-[22px] !px-2" aria-label="Shorter key" title="Shorter key" disabled={key.length < 2} onClick={() => put(key.slice(0, -1))}>−</button></div>}</div>
        {op !== "rol" && <div className="mb-3 flex gap-2"><input className="field mono" aria-label="Key as text or hex" value={txt ?? (key.every((k) => k > 32 && k < 127) ? String.fromCharCode(...key) : key.map((k) => k.toString(16).padStart(2, "0")).join(" "))} onChange={(e) => parse(e.target.value)} onBlur={() => setTxt(null)} />{op === "xor" && <button className="btn" onClick={guess}>Find key</button>}</div>}</>}
      {treat && <><pre data-testid="preview" className="mono mb-3 max-h-40 overflow-hidden whitespace-pre-wrap break-all rounded-[4px] border border-line bg-base p-2.5 leading-[1.6] text-ink">{sample}</pre><button className="btn main w-full" onClick={peel}>Open the result as a layer</button></>}
      <h3 className="mb-2 mt-5 font-medium text-bone">Unpack</h3>
      <div className="flex flex-wrap gap-2">{([["gzip", "gzip"], ["deflate", "zlib"], ["deflate-raw", "deflate"]] as const).map(([f, t]) => <button key={f} className="btn" onClick={() => decompress(r.start, r.end, f)}>{t}</button>)}<button className="btn" onClick={() => decode64(r.start, r.end)}>base64</button></div>
      <h3 className="mb-2 mt-5 font-medium text-bone">Decode</h3>
      <div className="flex flex-wrap gap-2">{(["base32", "base85", "hex", "binary", "url", "rot13", "rot47", "reverse"] as const).map((c) => <button key={c} className="btn" onClick={() => decodeScope(c)}>{c === "rot13" ? "ROT13" : c === "rot47" ? "ROT47" : c === "url" ? "URL" : c}</button>)}</div>
      <button className="btn main mt-3 w-full" onClick={solveScope} title="Tries chains of decodings and decompressions, six steps deep, until a flag appears">Solve: look for a flag</button>
      <XorTools />
      <ReplaceTool />
    </div>
  );
}
/** Single-byte keys ranked by how English the result reads, and a key recovered from a piece of known plaintext. */
function XorTools() {
  const spec = useCurrent()!, r = scope(useStore.getState()), [keys, setKeys] = useState<ReturnType<typeof bruteXor> | null>(null), [crib, setCrib] = useState("");
  const use = (key: number[]) => set({ treat: { op: "xor", key } });
  const find = () => {
    const k = cribXor(spec.bytes.subarray(r.start, r.end), new TextEncoder().encode(crib));
    if (!k) return say("The known text does not fit a repeating key of up to 32 bytes here.", true);
    use(k.key.map((x) => x ?? 0));
    const known = k.key.filter((x) => x !== null).length;
    say(k.complete ? `Found a ${k.key.length}-byte key` : `Found ${known} of ${k.key.length} key bytes. The others are set to 00: turn their wheels.`);
  };
  return <>
    <h3 className="mb-2 mt-5 font-medium text-bone">XOR</h3>
    <div className="mb-2 flex gap-2"><input className="field" aria-label="Known text" placeholder="Known text, such as flag{" value={crib} onChange={(e) => setCrib(e.target.value)} /><button className="btn" aria-label="Recover key from known text" disabled={crib.length < 2} onClick={find}>Recover</button></div>
    {!keys ? <button className="btn w-full" onClick={() => setKeys(bruteXor(spec.bytes.subarray(r.start, Math.min(r.end, r.start + 4096))))}>Try every single-byte key</button>
      : keys.map((k) => <button key={k.key} onClick={() => use([k.key])} className="row mono flex w-full gap-3 rounded-[3px] px-1.5 py-[3px] text-left"><span className="text-bone">{k.key.toString(16).padStart(2, "0")}</span><span className="truncate text-ink">{new TextDecoder("latin1").decode(k.preview).replace(/[^\x20-\x7e]/g, "·")}</span></button>)}
  </>;
}

const ARCHES: Arch[] = ["x86-64", "x86", "ARM64", "ARM", "Thumb"];
/** The machine the bytes at an offset were built for, from the program that holds them. */
function archAt(a: Analysis | undefined, at: number): Arch {
  const p = a?.parts.find((x) => at >= x.start && at < x.end && x.fields?.some((f) => f.name === "Machine")), m = p?.fields?.find((f) => f.name === "Machine")?.value;
  return m === "x86" ? "x86" : m === "ARM64" ? "ARM64" : m === "ARM" ? "ARM" : "x86-64";
}
/** Disassembly from the cursor, by Capstone, at program addresses where the file has them. */
function Code() {
  const spec = useCurrent()!, a = spec.analysis, cursor = useStore((s) => s.cursor), [pick, setPick] = useState<Arch | null>(null), arch = pick ?? archAt(a, cursor);
  const [ins, setIns] = useState<Instruction[] | null>(null), [err, setErr] = useState(""), mapped = a ? toAddress(a, cursor) : null;
  const entryField = a?.parts[0]?.fields?.find((f) => f.name === "Entry point")?.value, entry = a && entryField ? toOffset(a, Number(entryField))?.offset : undefined;
  useEffect(() => { let live = true; setErr(""); disassemble(spec.bytes, cursor, { arch, addr: mapped?.addr ?? cursor, count: 64 }).then((x) => live && setIns(x), (e) => live && setErr(String(e))); return () => { live = false; }; }, [spec, cursor, arch, mapped?.addr]);
  return (
    <div className="flex h-full flex-col">
      <div className="flex shrink-0 flex-wrap items-center gap-2 p-2 text-[12px]">
        <span className="mono text-bone">{hex(cursor)}{mapped ? ` = ${hex(mapped.addr)} in ${mapped.section}` : ""}</span>
        <select aria-label="Architecture" value={arch} onChange={(e) => setPick(e.target.value as Arch)} className="ml-auto h-6 rounded-[4px] border border-line bg-panel px-1 text-bone">{ARCHES.map((x) => <option key={x}>{x}</option>)}</select>
        {entry !== undefined && <button className="btn !h-6 !px-2 text-[11.5px]" aria-label="Go to the entry point" onClick={() => { set({ cursor: entry }); reveal(entry, entry + 64); }}>Entry point</button>}
      </div>
      {err ? <p className="p-3 text-bad">{err}</p> : !ins ? <p className="p-3 text-mute">Loading the disassembler</p> : <div className="mono min-h-0 flex-1 overflow-y-auto px-1.5 pb-2">{ins.map((i) => (
        <button key={i.offset} onClick={() => select(i.offset, i.offset + i.size, i.text)} className={`row flex w-full gap-2 rounded-[3px] px-1.5 py-[2px] text-left ${i.mnemonic === ".byte" ? "text-faint" : "text-ink"}`}>
          <span className="shrink-0 text-faint">{i.addr.toString(16)}</span>{" "}<span className="w-[88px] shrink-0 truncate text-edge">{i.bytes.map((x) => x.toString(16).padStart(2, "0")).join("")}</span>{" "}<span className="truncate"><span className="text-bone">{i.mnemonic}</span>{i.operands ? ` ${i.operands}` : ""}</span>
        </button>))}</div>}
    </div>
  );
}

const RULES_KEY = "assay.yara", STARTER = `rule upx_sections {
  meta: description = "UPX packer section names"
  strings: $a = "UPX0" $b = "UPX1"
  condition: uint16(0) == 0x5A4D and all of them
}

rule run_key {
  meta: description = "Mentions the Run key used to start with Windows"
  strings: $r = "CurrentVersion\\Run" nocase ascii wide
  condition: $r
}`;
/** YARA rules, run against the current layer by YARA itself, compiled to WebAssembly. The rules are kept between visits. */
function Rules() {
  const spec = useCurrent()!, [text, setText] = useState(() => { try { return localStorage.getItem(RULES_KEY) ?? STARTER; } catch { return STARTER; } }), [res, setRes] = useState<YaraResult | null>(null), [busy, setBusy] = useState(false);
  const run = async () => { setBusy(true); try { localStorage.setItem(RULES_KEY, text); } catch { /* not kept */ } try { setRes(await runYara(spec.bytes, text)); } catch (e) { say(String(e), true); } setBusy(false); };
  return (
    <div className="flex h-full flex-col p-2">
      <textarea aria-label="YARA rules" spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} className="field mono !h-40 shrink-0 resize-y py-1.5 leading-[1.5]" />
      <button className="btn main mt-2 shrink-0" disabled={busy} onClick={() => void run()}>{busy ? "Running" : "Run rules"}</button>
      {res && <div className="mt-2 min-h-0 flex-1 overflow-y-auto text-[12px]">
        {res.errors.map((e, i) => <p key={i} role="alert" className="text-bad">Line {e.line}: {e.message}</p>)}
        {res.warnings.map((e, i) => <p key={i} className="text-mute">Line {e.line}: {e.message}</p>)}
        {!res.errors.length && <p className="mb-1 font-medium text-bone">{res.matches.length ? `${res.matches.length} rule${res.matches.length === 1 ? "" : "s"} matched` : "No rule matched"}</p>}
        {res.matches.map((m) => <div key={m.rule} className="mb-2"><div className="text-bone">{m.rule}</div>{Object.entries(m.meta).map(([k, v]) => <div key={k} className="text-mute">{k}: {v}</div>)}
          {m.strings.slice(0, 200).map((x, i) => <button key={i} onClick={() => select(x.at, x.at + x.length, `${m.rule}: ${x.id}`, true)} className="row mono block w-full rounded-[3px] px-1.5 text-left text-ink">{x.id} at {hex(x.at)}</button>)}</div>)}
      </div>}
    </div>
  );
}

/** Search and replace, as edits on a working copy. Hex such as "de ad" matches exactly; text matches either case. */
function ReplaceTool() {
  const [f, setF] = useState(""), [r, setR] = useState("");
  return <><h3 className="mb-2 mt-5 font-medium text-bone">Replace</h3>
    <div className="flex flex-col gap-1.5"><input className="field" aria-label="Find" placeholder="Find: text, or hex such as de ad" value={f} onChange={(e) => setF(e.target.value)} />
      <div className="flex gap-1.5"><input className="field" aria-label="Replace with" placeholder="Replace with" value={r} onChange={(e) => setR(e.target.value)} /><button className="btn" disabled={!f} onClick={() => replaceScope(f, r)}>Replace all</button></div></div></>;
}

/** One key byte. Drag up and down, scroll, or use the arrow keys. */
function Wheel({ v, max, onChange, label }: { v: number; max: number; onChange: (v: number) => void; label: string }) {
  const ref = useRef<HTMLDivElement>(null), from = useRef([0, 0]), now = useRef({ v, onChange }); now.current = { v, onChange };
  const wrap = (x: number) => ((x % max) + max) % max, f = (x: number) => (max === 8 ? String(wrap(x)) : wrap(x).toString(16).padStart(2, "0"));
  useEffect(() => { const el = ref.current!, w = (e: WheelEvent) => { e.preventDefault(); now.current.onChange(wrap(now.current.v - Math.sign(e.deltaY))); }; el.addEventListener("wheel", w, { passive: false }); return () => el.removeEventListener("wheel", w); }, [max]);
  return <div ref={ref} role="slider" tabIndex={0} aria-label={label} aria-valuemin={0} aria-valuemax={max - 1} aria-valuenow={v} aria-valuetext={f(v)} className="mono grid h-[52px] w-[30px] cursor-ns-resize touch-none select-none overflow-hidden rounded-[4px] border border-edge bg-base text-center leading-[17px] hover:border-mute"
    onPointerDown={(e) => { e.currentTarget.setPointerCapture(e.pointerId); from.current = [e.clientY, v]; }} onPointerMove={(e) => { if (e.currentTarget.hasPointerCapture(e.pointerId)) { const n = wrap(from.current[1] + Math.round((from.current[0] - e.clientY) / 5)); if (n !== v) onChange(n); } }}
    onKeyDown={(e) => { const d = { ArrowUp: 1, ArrowDown: -1, PageUp: 16, PageDown: -16 }[e.key]; if (d) { e.preventDefault(); e.stopPropagation(); onChange(wrap(v + d)); } }}><span className="text-faint opacity-60">{f(v + 1)}</span><span className="bg-press text-bone">{f(v)}</span><span className="text-faint opacity-60">{f(v - 1)}</span></div>;
}
