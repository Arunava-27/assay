/** Talking to the Assay companion, and reading what its tools and the sandbox return. Nothing here runs a file. */
export interface Companion { url: string; token: string }
export interface Status { version: number; tools: { name: string; label: string; available: boolean; install: string }[]; sandbox: { configured: boolean; host: string | null } }

async function call(c: Companion, path: string, init: RequestInit = {}) {
  let r: Response;
  try { r = await fetch(c.url.replace(/\/$/, "") + path, { ...init, headers: { authorization: `Bearer ${c.token}`, ...(init.headers as Record<string, string>) } }); }
  catch { throw new Error("The companion is not answering. Start it with npm run companion, then connect."); }
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error ?? `The companion answered ${r.status}.`);
  return { status: r.status, body };
}
export const status = async (c: Companion) => (await call(c, "/status")).body as Status;
export const runTool = async (c: Companion, tool: string, b: Uint8Array): Promise<unknown> => (await call(c, `/run/${tool}`, { method: "POST", body: b as BodyInit })).body.output;
/** Sends a file to the sandbox, where it will run. Callers must have asked the person first. */
export const submitSandbox = async (c: Companion, b: Uint8Array, name: string): Promise<number> =>
  (await call(c, "/sandbox/submit", { method: "POST", body: b as BodyInit, headers: { "x-assay-confirm": "run-in-sandbox", "x-assay-name": name } })).body.task;
/** The sandbox's report, or null while the task is still running. */
export const sandboxReport = async (c: Companion, id: number): Promise<unknown> => { const r = await call(c, `/sandbox/report/${id}`); return r.status === 202 ? null : r.body; };

type Obj = Record<string, unknown>;
const num = (v: unknown) => (typeof v === "string" ? Number(v.startsWith("0x") ? v : v) : Number(v));
export interface LabFunction { name: string; addr: number; size: number }
/** radare2 and rizin (aflj, which names the address offset or addr by version), or Ghidra (through ExportFunctions.java). */
export function parseFunctions(out: unknown): LabFunction[] {
  const list = Array.isArray(out) ? out : ((out as Obj)?.functions as Obj[]) ?? [];
  return (list as Obj[]).map((f) => ({ name: String(f.name), addr: num(f.offset ?? f.addr ?? f.entry), size: num(f.size ?? f.realsz ?? 0) }));
}
export interface CapaHit { rule: string; namespace: string; attack: string[]; mbc: string[]; addresses: number[] }
/** capa's JSON. Matches are a list of [address, result] pairs in capa 7, and an object keyed by address before it. */
export function parseCapa(out: unknown): CapaHit[] {
  return Object.values(((out as Obj)?.rules ?? {}) as Record<string, Obj>).map((r) => {
    const meta = r.meta as Obj, m = r.matches, attack = (meta.attack as Obj[] | undefined) ?? [], mbc = (meta.mbc as Obj[] | undefined) ?? [];
    const addresses = Array.isArray(m) ? (m as [Obj][]).map(([a]) => num(a?.value)) : Object.keys((m ?? {}) as Obj).map(Number);
    return { rule: String(meta.name), namespace: String(meta.namespace ?? ""), attack: attack.map((a) => `${a.id} ${[a.technique, a.subtechnique].filter(Boolean).join(": ")}`), mbc: mbc.map((x) => `${x.id} ${x.behavior}`), addresses: addresses.filter((x) => !isNaN(x)) };
  });
}
export interface FlossString { kind: "Decoded" | "Stack" | "Tight" | "Static"; text: string; addr?: number; offset?: number }
/** FLOSS's JSON: strings it decoded by emulating the program, and those built on the stack, then ordinary ones. */
export function parseFloss(out: unknown): FlossString[] {
  const s = ((out as Obj)?.strings ?? {}) as Record<string, Obj[]>;
  return [
    ...(s.decoded_strings ?? []).map((x) => ({ kind: "Decoded" as const, text: String(x.string), addr: num(x.address) })),
    ...(s.stack_strings ?? []).map((x) => ({ kind: "Stack" as const, text: String(x.string), addr: num(x.function) })),
    ...(s.tight_strings ?? []).map((x) => ({ kind: "Tight" as const, text: String(x.string), addr: num(x.function) })),
    ...(s.static_strings ?? []).map((x) => ({ kind: "Static" as const, text: String(x.string), offset: num(x.offset) })),
  ];
}
/** Detect It Easy's JSON: what compiled, linked, packed or protected the file. */
export const parseDie = (out: unknown) => (((out as Obj)?.detects ?? []) as Obj[]).flatMap((d) => ((d.values ?? []) as Obj[]).map((v) => ({ type: String(v.type), name: String(v.name), version: String(v.version ?? "") })));

export interface Proc { pid: number; name: string; path: string; started: string; children: Proc[] }
export interface BehaviourEvent { kind: string; text: string; at?: string }
/** A CAPE behaviour report: the process tree, what the processes did, the network, and the sandbox's own signatures. */
export function parseCape(r: unknown) {
  const o = (r ?? {}) as Obj, b = (o.behavior ?? {}) as Obj, sum = (b.summary ?? {}) as Record<string, string[]>, net = (o.network ?? {}) as Record<string, Obj[]>;
  const when = (v: unknown) => (typeof v === "number" ? new Date(v * 1000).toISOString().slice(0, 19).replace("T", " ") : String(v ?? "").split(",")[0].split(".")[0]);
  const procs = ((b.processes ?? []) as Obj[]).map((p) => ({ pid: num(p.process_id), ppid: num(p.parent_id), name: String(p.process_name), path: String(p.module_path ?? ""), started: when(p.first_seen) }));
  const ids = new Set(procs.map((p) => p.pid)), kids = (pid: number): Proc[] => procs.filter((p) => p.ppid === pid).map((p) => ({ pid: p.pid, name: p.name, path: p.path, started: p.started, children: kids(p.pid) }));
  const tree = procs.filter((p) => !ids.has(p.ppid)).map((p) => ({ pid: p.pid, name: p.name, path: p.path, started: p.started, children: kids(p.pid) }));
  const events: BehaviourEvent[] = [
    ...[...procs].sort((x, y) => x.started.localeCompare(y.started)).map((p) => ({ kind: "Process", text: `${p.name} started (${p.pid})${ids.has(p.ppid) ? `, by ${p.ppid}` : ""}`, at: p.started })),
    ...(sum.executed_commands ?? []).map((t) => ({ kind: "Command", text: t })), ...(sum.write_files ?? []).map((t) => ({ kind: "File written", text: t })),
    ...(sum.delete_files ?? []).map((t) => ({ kind: "File deleted", text: t })), ...(sum.write_keys ?? []).map((t) => ({ kind: "Registry written", text: t })),
    ...(sum.mutexes ?? []).map((t) => ({ kind: "Mutex", text: t })),
    ...(net.dns ?? []).map((d) => ({ kind: "DNS", text: `${d.request} → ${((d.answers ?? []) as Obj[]).map((a) => a.data).join(", ") || "no answer"}` })),
    ...(net.http ?? []).map((h) => ({ kind: "HTTP", text: `${h.method} ${h.host}${h.uri}` })),
    ...[...(net.tcp ?? []), ...(net.udp ?? [])].map((c) => ({ kind: "Connection", text: `${c.src}:${c.sport} → ${c.dst}:${c.dport}` })),
  ];
  const signatures = ((o.signatures ?? []) as Obj[]).map((s) => ({ name: String(s.name), description: String(s.description ?? ""), severity: num(s.severity ?? 0), ttps: ((s.ttp ?? s.ttps ?? []) as (string | Obj)[]).map((t) => (typeof t === "string" ? t : String(t.ttp))) }));
  const info = (o.info ?? {}) as Obj, file = ((o.target as Obj)?.file ?? {}) as Obj;
  return { started: info.started ? String(info.started) : undefined, machine: ((info.machine as Obj)?.name as string) ?? undefined, sample: { name: String(file.name ?? ""), sha256: String(file.sha256 ?? "") }, tree, events, signatures };
}

/** whisper.cpp's JSON: the language it heard, and each stretch of speech with its time. */
export function parseTranscript(out: unknown) {
  const o = (out ?? {}) as Obj, lines = ((o.transcription ?? []) as Obj[]).map((t) => ({ from: String((t.timestamps as Obj)?.from ?? "").replace(",", "."), to: String((t.timestamps as Obj)?.to ?? "").replace(",", "."), text: String(t.text ?? "").trim() })).filter((l) => l.text);
  return { language: String((o.result as Obj)?.language ?? ""), lines };
}
