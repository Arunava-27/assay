import { create } from "zustand";
import * as audio from "./audio";
import { hex, size } from "./core/analyse";
import { findAll, fromBase64, inflate, parsePattern, transform, type Op } from "./core/decode";
import type { Lens } from "./core/layout";
import { findPeriod } from "./core/stats";
import type { Analysis, Finding, Part, Region } from "./core/types";
import type { ColorMode } from "./gl/scope";

export const MAX_FILE = 64 * 1024 * 1024;
export interface Specimen { id: string; name: string; bytes: Uint8Array; parent?: string; how?: string; status: "reading" | "ready" | "error"; analysis?: Analysis; error?: string; print: string }
export interface Selection { start: number; end: number; count: number; name: string; mask?: Uint8Array; hits?: number[] }
export interface Mark { id: string; name: string; start: number; end: number }
export interface Treat { op: Op; key: number[] }
export type Side = "findings" | "structure" | "marks";
export type Tab = "hex" | "strings" | "treat";
interface Prefs { lens: Lens; color: ColorMode; leftW: number; rightW: number; coreH: number; leftOpen: boolean; rightOpen: boolean; side: Side; tab: Tab; hints: boolean }
interface State extends Prefs {
  specimens: Specimen[]; active: string | null; selection: Selection | null; hover: number; cursor: number; focus: [number, number] | null;
  width: number; lead: number; fold: boolean; phase: number; bgr: boolean; treat: Treat | null; lasso: boolean; playing: { start: number; end: number; rate: number } | null; playAt: number;
  marks: Mark[]; fly: { start: number; end: number; home?: boolean; tick: number }; palette: string | null; picker: boolean; toast: { text: string; bad?: boolean; tick: number } | null; help: boolean;
}

const KEY = "assay.prefs", narrow = typeof innerWidth !== "undefined" && innerWidth < 900;
const defaults: Prefs = { lens: "map", color: "material", leftW: 272, rightW: 348, coreH: 104, leftOpen: true, rightOpen: true, side: "findings", tab: "hex", hints: true };
function saved(): Prefs {
  let p = defaults;
  try { p = { ...defaults, ...JSON.parse(localStorage.getItem(KEY) ?? "{}") }; } catch { /* unreadable settings fall back to the defaults */ }
  return narrow ? { ...p, leftOpen: false, rightOpen: false } : p;
}
const store = (k: string, v: unknown) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* storage may be blocked; settings then last for this visit */ } };

export const useStore = create<State>(() => ({
  ...saved(), specimens: [], active: null, selection: null, hover: -1, cursor: 0, focus: null, width: 64, lead: 0, fold: true, phase: 0, bgr: false, treat: null, lasso: false,
  playing: null, playAt: -1, marks: [], fly: { start: 0, end: 0, tick: 0 }, palette: null, picker: false, toast: null, help: false,
}));
const set = useStore.setState, get = useStore.getState;
useStore.subscribe((s, o) => {
  if ((Object.keys(defaults) as (keyof Prefs)[]).some((k) => s[k] !== o[k])) { const p = Object.fromEntries(Object.keys(defaults).map((k) => [k, s[k as keyof Prefs]])); if (narrow) { delete p.leftOpen; delete p.rightOpen; } store(KEY, p); }
});
export const current = (s: State = get()) => s.specimens.find((x) => x.id === s.active) ?? null;
export const useCurrent = () => useStore((s) => s.specimens.find((x) => x.id === s.active) ?? null);

let toastTimer = 0;
export function say(text: string, bad = false) { set({ toast: { text, bad, tick: performance.now() } }); clearTimeout(toastTimer); toastTimer = window.setTimeout(() => set({ toast: null }), bad ? 6000 : 2600); }

const fingerprint = (b: Uint8Array) => { let h = 2166136261; const step = Math.max(1, Math.floor(b.length / 65536)); for (let i = 0; i < b.length; i += step) h = Math.imul(h ^ b[i], 16777619); return `${b.length}-${(h >>> 0).toString(16)}`; };
let worker: Worker | null = null, serial = 0;
function study(id: string, bytes: Uint8Array) {
  if (!worker) {
    worker = new Worker(new URL("./core/worker.ts", import.meta.url), { type: "module" });
    worker.onmessage = (e: MessageEvent<{ id: string; analysis?: Analysis; error?: string }>) => {
      const { id, analysis, error } = e.data;
      set((s) => ({ specimens: s.specimens.map((x) => (x.id === id ? { ...x, analysis, error, status: error ? "error" : "ready" } : x)) }));
      if (analysis && get().active === id) fitRows(analysis, bytes.length);
    };
  }
  worker.postMessage({ id, bytes });
}
/** Start each file at a row width that suits it: a bitmap's own stride, or the width the bytes line up at. */
function fitRows(a: Analysis, n: number) {
  const px = a.format === "BMP image" ? a.parts[0].children?.find((c) => c.name === "Pixels") : undefined, w = px?.note?.match(/^\d+/);
  if (px && w) return set({ width: +w[0], lead: (+w[0] - (px.start % +w[0])) % +w[0], fold: true, bgr: true, phase: 0 });
  const f = a.findings.find((x) => x.action.do === "rows" && x.end - x.start > n * 0.5);
  set({ width: f?.action.do === "rows" ? f.action.width : n < 4096 ? 32 : 256, lead: 0, fold: true, bgr: false, phase: 0 });
}

export function open(name: string, bytes: Uint8Array, parent?: string, how?: string) {
  if (!bytes.length) return say(`${name} is empty, so there is nothing to show.`, true);
  if (bytes.length > MAX_FILE) return say(`${name} is ${size(bytes.length)}. Assay opens files up to ${size(MAX_FILE)}.`, true);
  const print = fingerprint(bytes), same = get().specimens.find((s) => s.print === print && s.parent === parent);
  if (same) return activate(same.id);
  const s: Specimen = { id: `s${serial++}`, name, bytes, parent, how, status: "reading", print };
  set((o) => ({ specimens: [...o.specimens, s] }));
  activate(s.id);
  study(s.id, bytes);
}
export function activate(id: string) {
  const s = get().specimens.find((x) => x.id === id);
  if (!s) return;
  stopAudio();
  let marks: Mark[] = [];
  try { marks = JSON.parse(localStorage.getItem("assay.marks." + s.print) ?? "[]"); } catch { /* no marks */ }
  set({ active: id, selection: null, treat: null, focus: null, hover: -1, cursor: 0, marks, picker: false });
  if (s.analysis) fitRows(s.analysis, s.bytes.length);
}
export function close(id: string) {
  const { specimens, active } = get(), gone = new Set([id]);
  for (const s of specimens) if (s.parent && gone.has(s.parent)) gone.add(s.id);
  const left = specimens.filter((s) => !gone.has(s.id)), up = specimens.find((s) => s.id === id)?.parent;
  set({ specimens: left });
  if (active && gone.has(active)) { const next = left.find((s) => s.id === up) ?? left.at(-1); if (next) activate(next.id); else { stopAudio(); set({ active: null, selection: null, treat: null, picker: true }); } }
}
export async function openFiles(files: Iterable<File>) {
  for (const f of files) {
    if (f.size > MAX_FILE) { say(`${f.name} is ${size(f.size)}. Assay opens files up to ${size(MAX_FILE)}.`, true); continue; }
    try { open(f.name, new Uint8Array(await f.arrayBuffer())); } catch { say(`${f.name} could not be read. If it is a folder, open the files inside it.`, true); }
  }
}
export const SAMPLES = [
  { file: "kestrel-fw.bin", title: "Field unit firmware", note: "Nine buried layers. One is encrypted, one is a picture." },
  { file: "courier", title: "Linux program", note: "Real x86-64 machine code, stripped of its names." },
  { file: "agate.bmp", title: "Bitmap", note: "See the picture appear when the rows line up." },
  { file: "sealed.bin", title: "Sealed log", note: "Hidden with a repeating key you can recover." },
  { file: "bells.wav", title: "Bells", note: "Uncompressed sound. Press Listen." },
  { file: "sightings.db", title: "Database", note: "SQLite pages, leaves and free space." },
] as const;
export async function openSample(file: string) {
  try { const r = await fetch(`./specimens/${file}`); if (!r.ok) throw new Error(); open(file, new Uint8Array(await r.arrayBuffer())); }
  catch { say(`The sample ${file} could not be loaded. Check that the app is still being served.`, true); }
}

export function select(start: number, end: number, name: string, fly = false) {
  const n = current()?.bytes.length ?? 0, a = Math.max(0, Math.min(start, end)), z = Math.min(n, Math.max(start, end));
  if (z <= a) return;
  set((s) => ({ selection: { start: a, end: z, count: z - a, name }, cursor: a, treat: null, fly: fly ? { start: a, end: z, tick: s.fly.tick + 1 } : s.fly }));
}
export function selectMask(mask: Uint8Array, name: string, hits?: number[]) {
  let count = 0, start = -1, end = 0;
  for (let i = 0; i < mask.length; i++) if (mask[i]) { count++; if (start < 0) start = i; end = i + 1; }
  if (!count) { set({ selection: null }); return false; }
  set({ selection: { start, end, count, name, mask: count === end - start ? undefined : mask, hits }, cursor: start, treat: null });
  return true;
}
export const clear = () => set((s) => (s.lasso && !s.selection ? { lasso: false } : { selection: null, treat: null }));
export const reveal = (start: number, end: number) => set((s) => ({ fly: { start, end, tick: s.fly.tick + 1 }, cursor: start }));
export const resetView = () => set((s) => ({ fly: { start: 0, end: 0, home: true, tick: s.fly.tick + 1 } }));
export const regionAt = (at: number): Region | undefined => current()?.analysis?.regions.find((r) => at >= r.start && at < r.end);

export function search(q: string) {
  const s = current(), p = parsePattern(q);
  if (!s || !p) return;
  const hits = findAll(s.bytes, p);
  if (!hits.length) return say(`No match for ${q} in ${s.name}.`, true);
  const m = new Uint8Array(s.bytes.length);
  for (const h of hits) m.fill(1, h, h + p.length);
  selectMask(m, `“${q}”`, hits);
  say(`${hits.length === 20000 ? "First 20,000" : hits.length.toLocaleString("en")} ${hits.length === 1 ? "match" : "matches"}`);
}
export function step(dir: 1 | -1) {
  const { selection: s, cursor } = get(), h = s?.hits;
  if (!h) return;
  const i = dir > 0 ? h.findIndex((x) => x > cursor) : h.findLastIndex((x) => x < cursor);
  set({ cursor: h[i < 0 ? (dir > 0 ? 0 : h.length - 1) : i] });
}

export const scope = (s: State = get()) => { const c = current(s), sel = s.selection; return { start: sel?.start ?? 0, end: sel?.end ?? c?.bytes.length ?? 0, whole: !sel, split: !!sel?.mask }; };
export async function decompress(start: number, end: number, format: "gzip" | "deflate" | "deflate-raw", name?: string) {
  const s = current();
  if (!s) return;
  try { open(name ?? `${format === "gzip" ? "gzip" : "deflate"} at ${hex(start)}`, await inflate(s.bytes.subarray(start, end), format), s.id, "Decompressed"); }
  catch (e) { say(e instanceof Error ? e.message : String(e), true); }
}
export function decode64(start: number, end: number) {
  const s = current();
  if (s) try { open(`base64 at ${hex(start)}`, fromBase64(s.bytes.subarray(start, end)), s.id, "Decoded"); } catch (e) { say(e instanceof Error ? e.message : String(e), true); }
}
export function cut(start: number, end: number, name: string) { const s = current(); if (s) open(name, s.bytes.slice(start, end), s.id, "Cut out"); }
export function peel() {
  const s = current(), { treat } = get(), r = scope();
  if (s && treat) open(`treated at ${hex(r.start)}`, transform(s.bytes, r.start, r.end, treat.op, treat.key), s.id, treat.op === "xor" ? "Unlocked" : "Treated");
}
export function setRows(width: number, start?: number) { const w = Math.max(1, Math.min(8192, Math.round(width) || 1)); set((s) => ({ width: w, lead: start === undefined ? s.lead % w : (w - (start % w)) % w, fold: start === undefined ? s.fold : !start, phase: 0 })); }
export function detectRows() {
  const s = current(), r = scope();
  if (!s) return;
  const p = findPeriod(s.bytes, r.start, r.end);
  if (!p) return say("These bytes do not line up at any width up to 4,096.", true);
  setRows(p.width, r.start); say(`Lines up every ${p.width} bytes`);
}
export function run(f: Finding) {
  const a = f.action, s = current();
  if (!s) return;
  if (a.do === "inflate") { const name = s.analysis?.parts.find((p) => p.start === f.start)?.note; return void decompress(f.start, f.end, a.format, name); }
  if (a.do === "base64") return decode64(f.start, f.end);
  if (a.do === "open") return cut(f.start, f.end, f.title);
  if (a.do === "listen") { stopAudio(); select(f.start, f.end, f.title, true); return listen(); }
  if (a.do === "rows") { setRows(a.width, f.start); set({ lens: "rows", color: a.picture ? (a.width % 3 === 0 || a.bgr ? "pixels" : "value") : get().color, bgr: !!a.bgr }); select(f.start, f.end, f.title, true); return; }
  select(f.start, f.end, f.title, true);
  if (a.do === "xor") set({ treat: { op: "xor", key: a.key }, tab: "treat", rightOpen: true });
}
export const selectPart = (p: Part) => select(p.start, p.end, p.name, true);

export function addMark() {
  const { selection: s, marks } = get(), c = current();
  if (!s || !c) return say("Select some bytes first, then mark them.", true);
  const next = [...marks, { id: crypto.randomUUID?.() ?? String(performance.now()), name: s.name, start: s.start, end: s.end }];
  set({ marks: next, side: "marks", leftOpen: narrow ? get().leftOpen : true }); store("assay.marks." + c.print, next); say("Marked");
}
export function editMarks(next: Mark[]) { const c = current(); set({ marks: next }); if (c) store("assay.marks." + c.print, next); }

export function stopAudio() { audio.stop(); set({ playing: null, playAt: -1 }); }
export function listen() {
  const s = current(), r = scope();
  if (get().playing) return stopAudio();
  if (!s) return;
  const wav = s.analysis?.parts.find((p) => p.name === "WAV audio" && p.start < r.end && p.end > r.start), rate = Number(wav?.fields?.find((f) => f.name === "Sample rate")?.value.replace(/\D/g, "")) || 11025;
  const data = r.whole && wav ? wav.children?.find((c) => c.name === "data") : undefined, start = data?.start ?? r.start, end = Math.min(data?.end ?? r.end, start + rate * 180);
  try { audio.play(s.bytes.subarray(start, end), Math.max(3000, Math.min(192000, rate)), (b) => set({ playAt: start + Math.floor(b) }), () => set({ playing: null, playAt: -1 })); set({ playing: { start, end, rate } }); }
  catch { say("This browser could not start audio.", true); }
}
export function save(kind: "bytes" | "report") {
  const s = current(), r = scope(), a = s?.analysis;
  if (!s) return;
  const line = (x: { start: number; end: number }) => `${hex(x.start, 6)} to ${hex(x.end, 6)}`;
  const body: BlobPart = kind === "bytes" ? (s.bytes.slice(r.start, r.end) as BlobPart) : [`# ${s.name}`, "", `${s.bytes.length.toLocaleString("en")} bytes. ${a?.format}. ${a?.entropy.toFixed(2)} bits per byte.`, "", "## Findings", ...(a?.findings.map((f) => `- ${line(f)}: ${f.title}. ${f.detail}`) ?? []), "", "## Material", ...(a?.regions.map((x) => `- ${line(x)}: ${x.kind}, ${x.entropy.toFixed(2)} bits per byte`) ?? []), "", "## Marks", ...get().marks.map((m) => `- ${line(m)}: ${m.name}`), ""].join("\n");
  const url = URL.createObjectURL(new Blob([body])), el = document.createElement("a");
  el.href = url; el.download = kind === "bytes" ? `${s.name}.${r.start.toString(16)}-${r.end.toString(16)}.bin` : `${s.name}.assay.md`; el.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
