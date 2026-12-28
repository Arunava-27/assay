import { create } from "zustand";
import * as audio from "./audio";
import { hex, size } from "./core/analyse";
import { carveBundle, carvedFiles } from "./core/carving";
import { solve } from "./core/ctf";
import { findAll, isHexPattern, parsePattern, type Op } from "./core/decode";
import { derive, deriveSync, explain, type Derivation } from "./core/derive";
import type { Lens } from "./core/layout";
import { diff, type Diff } from "./core/diff";
import { status, type Status } from "./core/lab";
import { suggest } from "./core/next";
import { reportJson, reportMarkdown, type ReportInput } from "./core/report";
import { applyPatches, fromPatchFile, repairs, replaceAll, toPatchFile, type Patch } from "./core/patch";
import { sameBytes, type Hashes } from "./core/hash";
import { Jobs, type Port } from "./core/jobs";
import { repeatedBlocks } from "./core/repeats";
import { findPeriod } from "./core/stats";
import { type Analysis, type Codec, type Finding, type Part, type Region } from "./core/types";
import type { ColorMode } from "./gl/scope";

export const MAX_FILE = 64 * 1024 * 1024;
/** An open file or a layer made from one. A layer's bytes are always derive(parent's bytes, from). */
export interface Specimen { id: string; name: string; bytes: Uint8Array; parent?: string; from?: Derivation; status: "reading" | "ready" | "error" | "stopped"; stage?: string; hashes?: Hashes; analysis?: Analysis; error?: string }
export interface Selection { start: number; end: number; count: number; name: string; mask?: Uint8Array; hits?: number[] }
export interface Mark { id: string; name: string; start: number; end: number }
/** One thing done in the investigation, for the history: when, what, and which layer and bytes it was about. */
export interface Moment { at: number; text: string; layer?: string; range?: [number, number] }
export interface Treat { op: Op; key: number[] }
export type Side = "findings" | "structure" | "intel" | "lab" | "marks";
export type Tab = "hex" | "values" | "strings" | "treat" | "code" | "rules";
/** The four workspaces. Each shows only the panels it needs, so there is always one clear place to be. */
export type Space = "overview" | "structure" | "investigate" | "lab";
export const SPACES: Record<Space, { name: string; about: string; left: Side[]; right: Tab[] }> = {
  overview: { name: "Overview", about: "What this file is, what stands out, and what to do next.", left: ["findings", "marks"], right: ["hex", "values"] },
  structure: { name: "Structure", about: "How the file is built, part by part, and what is inside it.", left: ["structure"], right: ["hex", "values", "strings"] },
  investigate: { name: "Investigate", about: "Decode, unlock and search for hidden data.", left: ["findings", "intel"], right: ["treat", "strings", "code", "rules"] },
  lab: { name: "Lab", about: "Run real analysis tools and a sandbox on this file.", left: ["lab"], right: ["code", "rules", "hex"] },
};
interface Prefs { lens: Lens; color: ColorMode; leftW: number; rightW: number; coreH: number; leftOpen: boolean; rightOpen: boolean; side: Side; tab: Tab; space: Space; details: boolean; hints: boolean; le: boolean; radix: "hex" | "bits" }
interface State extends Prefs {
  specimens: Specimen[]; active: string | null; selection: Selection | null; hover: number; cursor: number; focus: [number, number] | null;
  width: number; lead: number; fold: boolean; phase: number; bgr: boolean; treat: Treat | null; lasso: boolean; playing: { start: number; end: number; rate: number } | null; playAt: number;
  history: Moment[]; companion: { url: string; token: string } | null; tools: Status | null | "offline"; editing: boolean; redo: Record<string, Patch[]>; compare: { self: string; other: string; diff: Diff } | null;
  marks: Mark[]; fly: { start: number; end: number; home?: boolean; tick: number }; palette: string | null; picker: boolean; toast: { text: string; bad?: boolean; tick: number } | null; help: boolean;
}

const KEY = "assay.prefs", narrow = false; // touch and narrow screens are turned away before the workbench opens
const defaults: Prefs = { lens: "map", color: "material", leftW: 300, rightW: 348, coreH: 104, leftOpen: true, rightOpen: true, side: "findings", tab: "hex", space: "overview", details: true, hints: true, le: true, radix: "hex" };
function saved(): Prefs {
  let p = defaults;
  try { p = { ...defaults, ...JSON.parse(localStorage.getItem(KEY) ?? "{}") }; } catch { /* unreadable settings fall back to the defaults */ }
  return narrow ? { ...p, leftOpen: false, rightOpen: false } : p;
}
const store = (k: string, v: unknown) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* storage may be blocked; settings then last for this visit */ } };

export const useStore = create<State>(() => ({
  ...saved(), specimens: [], active: null, selection: null, hover: -1, cursor: 0, focus: null, width: 64, lead: 0, fold: true, phase: 0, bgr: false, treat: null, lasso: false,
  playing: null, playAt: -1, history: [], companion: null, tools: null, editing: false, redo: {}, compare: null, marks: [], fly: { start: 0, end: 0, tick: 0 }, palette: null, picker: false, toast: null, help: false,
}));
const set = useStore.setState, get = useStore.getState;
/** Keeps the panels and the workspace in agreement. Asking for a panel another workspace has moves there; changing workspace
 *  shows that workspace's own panels. */
useStore.subscribe((s, o) => {
  const sp = SPACES[s.space];
  if (s.space !== o.space && (!sp.left.includes(s.side) || !sp.right.includes(s.tab))) return set({ side: sp.left.includes(s.side) ? s.side : sp.left[0], tab: sp.right.includes(s.tab) ? s.tab : sp.right[0] });
  if (s.space === o.space && (!sp.left.includes(s.side) || !sp.right.includes(s.tab))) {
    const wantTab = s.tab !== o.tab, all = Object.entries(SPACES) as [Space, (typeof SPACES)[Space]][];
    const fit = all.find(([, x]) => x.left.includes(s.side) && x.right.includes(s.tab)) ?? all.find(([, x]) => (wantTab ? x.right.includes(s.tab) : x.left.includes(s.side)))!;
    set({ space: fit[0], side: fit[1].left.includes(s.side) ? s.side : fit[1].left[0], tab: fit[1].right.includes(s.tab) ? s.tab : fit[1].right[0] });
  }
});
useStore.subscribe((s, o) => {
  if ((Object.keys(defaults) as (keyof Prefs)[]).some((k) => s[k] !== o[k])) { const p = Object.fromEntries(Object.keys(defaults).map((k) => [k, s[k as keyof Prefs]])); if (narrow) { delete p.leftOpen; delete p.rightOpen; } store(KEY, p); }
});
export const current = (s: State = get()) => s.specimens.find((x) => x.id === s.active) ?? null;
export const useCurrent = () => useStore((s) => s.specimens.find((x) => x.id === s.active) ?? null);

let toastTimer = 0;
export function say(text: string, bad = false) { set({ toast: { text, bad, tick: performance.now() } }); clearTimeout(toastTimer); toastTimer = window.setTimeout(() => set({ toast: null }), bad ? 6000 : 2600); }

type Job = { id: string; bytes: Uint8Array; name: string };
type Msg = { id: string; stage?: string; hashes?: Hashes; analysis?: Analysis; error?: string };
const patch = (id: string, p: Partial<Specimen>) => set((s) => ({ specimens: s.specimens.map((x) => (x.id === id ? { ...x, ...p } : x)) }));
const marksKey = (sha: string) => "assay.marks." + sha;
const readMarks = (sha: string): Mark[] => { try { return JSON.parse(localStorage.getItem(marksKey(sha)) ?? "[]"); } catch { return []; } };
const jobs = new Jobs<Job, Msg>(() => new Worker(new URL("./core/worker.ts", import.meta.url), { type: "module" }) as unknown as Port<Msg>, (m) => !!(m.analysis || m.error), (m) => {
  if (m.stage) patch(m.id, { stage: m.stage });
  if (m.hashes) {
    const sha = m.hashes.sha256;
    patch(m.id, { hashes: m.hashes });
    // Marks made before the hash arrived are kept, and saved now that the file has a name to save them under.
    if (get().active === m.id) { const kept = readMarks(sha), made = get().marks.filter((x) => !kept.some((k) => k.id === x.id)); set({ marks: [...kept, ...made] }); if (made.length) store(marksKey(sha), get().marks); }
  }
  if (m.analysis || m.error) {
    patch(m.id, { analysis: m.analysis, error: m.error, status: m.error ? "error" : "ready", stage: undefined });
    const s = get().specimens.find((x) => x.id === m.id);
    if (m.analysis && s && get().active === m.id) fitRows(m.analysis, s.bytes.length);
  }
});
let serial = 0;
export function stopStudy(id: string) { if (jobs.cancel(id)) patch(id, { status: "stopped", stage: undefined }); }
export function restudy(id: string) { const s = get().specimens.find((x) => x.id === id); if (s) { patch(id, { status: "reading", error: undefined, analysis: undefined }); jobs.add({ id, bytes: s.bytes, name: s.name }); } }
/** Start each file at a row width that suits it: a bitmap's own stride, or the width the bytes line up at. */
function fitRows(a: Analysis, n: number) {
  const px = a.format === "BMP image" ? a.parts[0].children?.find((c) => c.name === "Pixels") : undefined, w = px?.note?.match(/^\d+/);
  if (px && w) return set({ width: +w[0], lead: (+w[0] - (px.start % +w[0])) % +w[0], fold: true, bgr: true, phase: 0 });
  const f = a.findings.find((x) => x.action.do === "rows" && x.end - x.start > n * 0.5);
  set({ width: f?.action.do === "rows" ? f.action.width : n < 4096 ? 32 : 256, lead: 0, fold: true, bgr: false, phase: 0 });
}

export function open(name: string, bytes: Uint8Array, parent?: string, from?: Derivation) {
  if (!bytes.length) return say(`${name} is empty, so there is nothing to show.`, true);
  if (bytes.length > MAX_FILE) return say(`${name} is ${size(bytes.length)}. Assay opens files up to ${size(MAX_FILE)}.`, true);
  const same = get().specimens.find((s) => s.parent === parent && sameBytes(s.bytes, bytes));
  if (same) return activate(same.id);
  const s: Specimen = { id: `s${serial++}`, name, bytes, parent, from, status: "reading" };
  set((o) => ({ specimens: [...o.specimens, s] }));
  const up = parent ? get().specimens.find((x) => x.id === parent) : undefined;
  log(up && from ? `Made ${name} from ${up.name} by ${explain(from)}` : `Opened ${name}, ${size(bytes.length)}`, s.id);
  activate(s.id);
  jobs.add({ id: s.id, bytes, name });
}
export function activate(id: string) {
  const s = get().specimens.find((x) => x.id === id);
  if (!s) return;
  stopAudio();
  const marks = s.hashes ? readMarks(s.hashes.sha256) : [];
  set((o) => ({ active: id, selection: null, treat: null, focus: null, hover: -1, cursor: 0, marks, picker: false, compare: o.compare?.self === id ? o.compare : null }));
  if (s.analysis) fitRows(s.analysis, s.bytes.length);
}
export function close(id: string) {
  const { specimens, active } = get(), gone = new Set([id]);
  for (const s of specimens) if (s.parent && gone.has(s.parent)) gone.add(s.id);
  const left = specimens.filter((s) => !gone.has(s.id)), up = specimens.find((s) => s.id === id)?.parent;
  for (const g of gone) jobs.cancel(g);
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
  const hits = findAll(s.bytes, p, 20_000, !isHexPattern(q));
  if (!hits.length) return say(`No match for ${q} in ${s.name}.`, true);
  const m = new Uint8Array(s.bytes.length);
  for (const h of hits) m.fill(1, h, h + p.length);
  selectMask(m, `“${q}”`, hits);
  log(`Searched ${s.name} for “${q}”: ${hits.length.toLocaleString("en")} matches`, s.id, [hits[0], hits[0] + p.length]);
  say(`${hits.length === 20000 ? "First 20,000" : hits.length.toLocaleString("en")} ${hits.length === 1 ? "match" : "matches"}`);
}
export function step(dir: 1 | -1) {
  const { selection: s, cursor } = get(), h = s?.hits;
  if (!h) return;
  const i = dir > 0 ? h.findIndex((x) => x > cursor) : h.findLastIndex((x) => x < cursor);
  set({ cursor: h[i < 0 ? (dir > 0 ? 0 : h.length - 1) : i] });
}

export const scope = (s: State = get()) => { const c = current(s), sel = s.selection; return { start: sel?.start ?? 0, end: sel?.end ?? c?.bytes.length ?? 0, whole: !sel, split: !!sel?.mask }; };
/** Every new layer goes through derive(), so its record can always rebuild it from its parent. */
async function spawn(name: string, d: Derivation) {
  const s = current();
  if (!s) return;
  try { open(name, await derive(s.bytes, d), s.id, d); } catch (e) { say(e instanceof Error ? e.message : String(e), true); }
}
export const decompress = (start: number, end: number, format: "gzip" | "deflate" | "deflate-raw", name?: string) => spawn(name ?? `${format === "gzip" ? "gzip" : "deflate"} at ${hex(start)}`, { op: "inflate", format, start, end });
export const decode64 = (start: number, end: number) => spawn(`base64 at ${hex(start)}`, { op: "base64", start, end });
export const cut = (start: number, end: number, name: string) => spawn(name, { op: "cut", start, end });
export const extract = (name: string, d: Derivation) => spawn(name, d);
/** Opens an object found inside others, making each layer on the way, so its provenance chain is complete. */
export function openNested(chain: { name: string; from: Derivation }[]) {
  for (const n of chain) {
    const s = current();
    if (!s) return;
    try { open(n.name, deriveSync(s.bytes, n.from), s.id, n.from); } catch (e) { return say(e instanceof Error ? e.message : String(e), true); }
  }
}
export function peel() { const { treat } = get(), r = scope(); if (treat) void spawn(`treated at ${hex(r.start)}`, { op: "treat", treat: treat.op, key: treat.key, start: r.start, end: r.end }); }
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
  if (a.do === "base64") return void decode64(f.start, f.end);
  if (a.do === "open") return void cut(f.start, f.end, f.title);
  if (a.do === "repeats") return showRepeats(f.start, f.end, a.size);
  if (a.do === "chain") return openNested(a.steps);
  if (a.do === "listen") { stopAudio(); select(f.start, f.end, f.title, true); return listen(); }
  if (a.do === "rows") { setRows(a.width, f.start); set({ lens: "rows", color: a.picture ? (a.width % 3 === 0 || a.bgr ? "pixels" : "value") : get().color, bgr: !!a.bgr }); select(f.start, f.end, f.title, true); return; }
  select(f.start, f.end, f.title, true);
  if (a.do === "xor") set({ treat: { op: "xor", key: a.key }, tab: "treat", rightOpen: true });
}
export const selectPart = (p: Part) => select(p.start, p.end, p.name, true);
/** Selects every copy of every repeated block, aligned to the start of the range or to the block size, whichever finds more. */
export function showRepeats(start: number, end: number, size = 16) {
  const s = current();
  if (!s) return;
  const r = [...new Set([start, Math.ceil(start / size) * size])].map((x) => repeatedBlocks(s.bytes, x, end, size)).sort((a, b) => b.copies - a.copies)[0];
  if (!r.copies) return say(`No ${size}-byte block repeats here.`, true);
  const hits = r.groups.flat().sort((a, b) => a - b), m = new Uint8Array(s.bytes.length);
  for (const o of hits) m.fill(1, o, o + size);
  selectMask(m, `Repeated ${size}-byte blocks`, hits);
  say(`${r.copies.toLocaleString("en")} copies of ${r.groups.length.toLocaleString("en")} blocks. The most common appears ${r.groups[0].length} times.`);
}

/** Edits make a working copy: a child layer whose record is the list of patches applied to its parent. Later edits extend that
 *  list, and the layer is rebuilt from the untouched parent each time. */
export function editBytes(patches: Patch[], keepRedo = false) {
  const s = current();
  if (!s || !patches.length) return;
  if (s.from?.op !== "patch") {
    let bytes: Uint8Array;
    try { bytes = applyPatches(s.bytes, patches); } catch (e) { return say(e instanceof Error ? e.message : String(e), true); }
    const cur = get().cursor;
    open(`${s.name} (edited)`, bytes, s.id, { op: "patch", patches, start: 0, end: s.bytes.length });
    set({ cursor: cur });
    return;
  }
  rebuild(s, [...s.from.patches, ...patches], keepRedo);
}
function rebuild(s: Specimen, patches: Patch[], keepRedo: boolean) {
  const parent = get().specimens.find((x) => x.id === s.parent);
  if (!parent || s.from?.op !== "patch") return;
  let bytes: Uint8Array;
  try { bytes = applyPatches(parent.bytes, patches); } catch (e) { return say(e instanceof Error ? e.message : String(e), true); }
  jobs.cancel(s.id);
  patch(s.id, { bytes, from: { ...s.from, patches }, status: "reading", analysis: undefined, hashes: undefined, stage: undefined });
  if (!keepRedo) set((o) => ({ redo: { ...o.redo, [s.id]: [] } }));
  jobs.add({ id: s.id, bytes, name: s.name });
}
export function undoEdit() {
  const s = current();
  if (s?.from?.op !== "patch" || !s.from.patches.length) return say("There is no edit to undo.", true);
  const last = s.from.patches.at(-1)!;
  set((o) => ({ redo: { ...o.redo, [s.id]: [...(o.redo[s.id] ?? []), last] } }));
  rebuild(s, s.from.patches.slice(0, -1), true);
  log(`Undid an edit to ${s.name}`);
}
export function redoEdit() {
  const s = current(), r = s ? get().redo[s.id] ?? [] : [];
  if (!s || !r.length) return say("There is no edit to redo.", true);
  set((o) => ({ redo: { ...o.redo, [s.id]: r.slice(0, -1) } }));
  editBytes([r.at(-1)!], true);
}
export function repairChecksums() {
  const s = current();
  if (!s?.analysis) return say("Wait for the analysis to finish, then repair.", true);
  const fix = repairs(s.bytes, s.analysis);
  if (!fix.length) return say("Every checksum Assay can check is already right.");
  editBytes(fix); log(`Repaired ${fix.length} checksum${fix.length === 1 ? "" : "s"} in ${s.name}`); say(`Repaired: ${fix.map((x) => x.why).join(", ")}`);
}
export function replaceScope(find: string, by: string) {
  const s = current();
  if (!s) return;
  const bytes = isHexPattern(by) ? (parsePattern(by) ?? []).map((x) => x ?? 0) : [...new TextEncoder().encode(by)], ps = replaceAll(s.bytes, find, bytes);
  if (!ps.length) return say(`No match for ${find} in ${s.name}.`, true);
  editBytes(ps); log(`Replaced ${ps.length} match${ps.length === 1 ? "" : "es"} of “${find}” in ${s.name}`); say(`${ps.length} replaced`);
}
export function savePatch() {
  const s = current(), parent = s && get().specimens.find((x) => x.id === s.parent);
  if (s?.from?.op !== "patch" || !parent) return say("This layer has no edits to save.", true);
  download(toPatchFile(parent.bytes, s.from.patches, parent.name), `${parent.name}.patch.json`); log(`Saved the patch for ${parent.name}`);
}
export function applyPatchFile(text: string) {
  const s = current();
  if (!s) return;
  if (s.from?.op === "patch") return say("This layer already has edits. Go to the original, then apply the patch.", true);
  try { editBytes(fromPatchFile(text, s.bytes)); log(`Applied a patch to ${s.name}`); } catch (e) { say(e instanceof Error ? e.message : String(e), true); }
}

/** Finds the tools npm start left running in Docker, from the companion.json it wrote beside the app, and connects to them. */
export async function findTools() {
  try {
    const r = await fetch("./companion.json", { cache: "no-store" });
    if (!r.ok) return set({ tools: "offline" });
    const c = (await r.json()) as { url: string; token: string };
    set({ companion: c, tools: await status(c) });
  } catch { set({ tools: "offline" }); }
}

/** Adds to the history. Everything that changes what is open, or finds something, says so here. */
export function log(text: string, layer = get().active ?? undefined, range?: [number, number]) { set((s) => ({ history: [...s.history, { at: Date.now(), text, layer, range }].slice(-500) })); }
/** Compares this layer with another, byte by byte and section by section, and selects every byte that differs. */
export function compareWith(id: string) {
  const s = current(), o = get().specimens.find((x) => x.id === id);
  if (!s || !o) return;
  const d = diff(s.bytes, o.bytes, s.analysis, o.analysis), m = new Uint8Array(s.bytes.length);
  for (const r of d.runs) m.fill(1, r.start, r.end);
  if (s.bytes.length > o.bytes.length) m.fill(1, o.bytes.length);
  set({ compare: { self: s.id, other: o.id, diff: d } });
  if (!selectMask(m, `Differs from ${o.name}`, d.runs.map((r) => r.start))) set({ selection: null });
  log(`Compared ${s.name} with ${o.name}: ${d.same ? "identical" : `${d.changed.toLocaleString("en")} bytes differ${d.extra ? `, and one is ${d.extra.toLocaleString("en")} bytes longer` : ""}`}`);
}
export function addMark() {
  const { selection: s, marks } = get(), c = current();
  if (!s || !c) return say("Select some bytes first, then mark them.", true);
  log(`Marked ${s.name}`, c.id, [s.start, s.end]);
  const next = [...marks, { id: crypto.randomUUID?.() ?? String(performance.now()), name: s.name, start: s.start, end: s.end }];
  set({ marks: next, side: "marks", leftOpen: narrow ? get().leftOpen : true }); if (c.hashes) store(marksKey(c.hashes.sha256), next); say("Marked");
}
export function editMarks(next: Mark[]) { const c = current(); set({ marks: next }); if (c?.hashes) store(marksKey(c.hashes.sha256), next); }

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
export function save(kind: "bytes" | "report" | "json") {
  const s = current(), r = scope(), a = s?.analysis;
  if (!s) return;
  if (kind === "bytes") return download(s.bytes.slice(r.start, r.end) as BlobPart, `${s.name}.${r.start.toString(16)}-${r.end.toString(16)}.bin`);
  const all = get().specimens, chain: Specimen[] = [];
  for (let x: Specimen | undefined = s; x; x = all.find((y) => y.id === x!.parent)) chain.unshift(x);
  const origin = (x: Specimen) => { const up = all.find((y) => y.id === x.parent); return up && x.from ? `Made from ${up.name} by ${explain(x.from)}.` : "Opened from disk."; };
  const cmp = get().compare, other = cmp?.self === s.id ? all.find((x) => x.id === cmp.other) : undefined;
  const input: ReportInput = {
    name: s.name, size: s.bytes.length, hashes: s.hashes, analysis: a, chain: chain.map((x) => ({ name: x.name, how: origin(x), sha256: x.hashes?.sha256 })), marks: get().marks,
    history: get().history, next: a ? suggest(a) : [], edits: s.from?.op === "patch" ? s.from.patches : [], created: Date.now(),
    compare: other && cmp ? `Compared with ${other.name}: ${cmp.diff.same ? "identical" : `${cmp.diff.changed.toLocaleString("en")} bytes differ in ${cmp.diff.runs.length} places`}.` : undefined,
  };
  download(kind === "json" ? reportJson(input) : reportMarkdown(input), `${s.name}.assay.${kind === "json" ? "json" : "md"}`);
  log(`Saved a report on ${s.name}`);
}
function download(body: BlobPart, name: string) {
  const url = URL.createObjectURL(new Blob([body])), el = document.createElement("a");
  el.href = url; el.download = name; el.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
/** The provenance chain from the file on disk to this layer, as steps any copy of that file can replay. */
export function saveRecipe() {
  const s = current(), all = get().specimens, chain: Specimen[] = [];
  for (let x: Specimen | undefined = s ?? undefined; x; x = all.find((y) => y.id === x!.parent)) chain.unshift(x);
  if (chain.length < 2) return say("This is the file itself: there are no steps to save.", true);
  const recipe = { tool: "Assay", kind: "recipe", root: { name: chain[0].name, sha256: chain[0].hashes?.sha256 }, steps: chain.slice(1).map((x) => ({ name: x.name, from: x.from })) };
  download(JSON.stringify(recipe, null, 1), `${s!.name}.recipe.json`);
  log(`Saved the recipe for ${s!.name}`);
}
export function replayRecipe(text: string) {
  const s = current();
  let r: { root?: { sha256?: string }; steps?: { name: string; from: Derivation }[] };
  try { r = JSON.parse(text); } catch { return say("That file is not a recipe: it is not JSON.", true); }
  if (!s || !Array.isArray(r.steps) || !r.steps.every((x) => x && typeof x.name === "string" && x.from && typeof x.from.op === "string")) return say("That file is not an Assay recipe.", true);
  if (r.root?.sha256 && s.hashes && r.root.sha256 !== s.hashes.sha256) say("This layer is not the file the recipe was made from. Replaying it anyway.", true);
  openNested(r.steps);
}
/** Decodes the selection, or the whole layer, as one encoding, into a new layer. */
export function decodeScope(codec: Codec | "rot13") {
  const r = scope();
  void spawn(codec === "rot13" ? "ROT13" : codec, codec === "rot13" ? { op: "rot", n: 13, start: r.start, end: r.end } : { op: "decode", codec, start: r.start, end: r.end });
}
/** Searches chains of decodings for a flag, and opens the chain it finds as layers. */
export function solveScope() {
  const s = current(), r = scope();
  if (!s) return;
  const found = solve(s.bytes.subarray(r.start, r.end), { millis: 3000 });
  if (!found) return say("No flag within six decoding steps. Try a key, or decode by hand.", true);
  openNested(found.steps.map((x, i) => (i ? x : { ...x, from: { ...x.from, start: x.from.start + r.start, end: x.from.end + r.start } })));
  say(`${found.steps.map((x) => x.name).join(" → ")} gives ${found.flag}`);
  log(`Solved: ${found.steps.map((x) => x.name).join(" → ")} gives ${found.flag}`);
}

/** Every embedded file and every object found inside, each checked, in one ZIP with a manifest. */
export function exportCarved() {
  const s = current(), a = s?.analysis;
  if (!s || !a) return say("Wait for the analysis to finish, then export.", true);
  const files = carvedFiles(s.bytes, a);
  if (!files.length) return say("Nothing is embedded in this file, so there is nothing to carve.", true);
  const z = carveBundle(s.bytes, a, s.name, files);
  download(z as BlobPart, `${s.name}.carved.zip`);
  log(`Exported ${files.length} carved files from ${s.name}`);
  const bad = files.filter((f) => !f.entry.verified).length;
  say(`${files.length} files exported, ${bad ? `${bad} could not be verified: see MANIFEST.md` : "all verified"}`, bad > 0);
}
