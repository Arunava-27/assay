import { useEffect, useState, type ReactNode } from "react";
import { toOffset } from "../core/address";
import { hex } from "../core/analyse";
import { parseCape, parseCapa, parseDie, parseTranscript, parseFloss, parseFunctions, runTool, sandboxReport, status, submitSandbox, type Companion, type Proc, type Status } from "../core/lab";
import { say, select, useCurrent, useStore } from "../store";

const H = ({ children }: { children: ReactNode }) => <h3 className="px-2 pb-1 pt-3 font-medium text-mute">{children}</h3>;
const keep = (k: string, v: string) => { try { sessionStorage.setItem(k, v); } catch { /* not kept */ } }, kept = (k: string, d: string) => { try { return sessionStorage.getItem(k) ?? d; } catch { return d; } };

/** Tools that cannot run in a browser, through the companion on this computer, and a sandbox's account of running the file. */
export function Lab() {
  const spec = useCurrent()!, a = spec.analysis, [c, setC] = useState<Companion>(() => ({ url: kept("assay.companion", "http://127.0.0.1:7373"), token: kept("assay.token", "") }));
  const found = useStore((s) => s.companion), tools = useStore((s) => s.tools);
  useEffect(() => { if (found) { setC(found); if (tools && tools !== "offline") setSt(tools); } }, [found, tools]);
  const [st, setSt] = useState<Status | null>(null), [busy, setBusy] = useState(""), [out, setOut] = useState<Record<string, unknown>>({}), [report, setReport] = useState<ReturnType<typeof parseCape> | null>(null), [agree, setAgree] = useState(false);
  const at = (addr: number | undefined, size: number, name: string) => { if (addr === undefined) return; const o = a ? toOffset(a, addr) : null; if (o) select(o.offset, o.offset + Math.max(1, size), name, true); else say(`${hex(addr)} is not inside any section of this file.`, true); };
  const connect = async () => { keep("assay.companion", c.url); keep("assay.token", c.token); try { setSt(await status(c)); } catch (e) { setSt(null); say(e instanceof Error ? e.message : String(e), true); } };
  const run = async (tool: string) => { setBusy(tool); try { const r = await runTool(c, tool, spec.bytes); setOut((o) => ({ ...o, [tool]: r })); } catch (e) { say(e instanceof Error ? e.message : String(e), true); } setBusy(""); };
  const send = async () => {
    setBusy("sandbox");
    try {
      const id = await submitSandbox(c, spec.bytes, spec.name);
      say(`Sent as task ${id}. The report appears here when the sandbox finishes.`);
      for (let i = 0; i < 180; i++) { const r = await sandboxReport(c, id); if (r) { setReport(parseCape(r)); break; } await new Promise((d) => setTimeout(d, 10_000)); }
    } catch (e) { say(e instanceof Error ? e.message : String(e), true); }
    setBusy("");
  };
  const fns = ["radare2", "rizin", "ghidra"].flatMap((t) => (out[t] ? parseFunctions(out[t]).map((f) => ({ ...f, by: t })) : []));
  return <div className="pb-4 text-[12.5px]">
    <H>Analysis tools</H>
    <p className="px-2 pb-2 text-[12px] text-mute">{found && st ? "The tools are running in Docker, started by npm start. They read the file; they never run it." : <>Real analysis tools, in Docker. <span className="mono text-ink">npm start</span> starts them with Docker running, and Assay connects by itself. Or start <span className="mono text-ink">npm run companion</span> and connect here.</>}</p>
    {!(found && st) && <div className="flex flex-col gap-1.5 px-2">
      <input className="field" aria-label="Companion address" value={c.url} onChange={(e) => setC({ ...c, url: e.target.value })} />
      <div className="flex gap-1.5"><input className="field mono" aria-label="Companion token" type="password" placeholder="Token" value={c.token} onChange={(e) => setC({ ...c, token: e.target.value })} /><button className="btn" onClick={() => void connect()}>Connect</button></div>
    </div>}
    {st && <div className="mt-2 flex flex-col gap-1 px-2">{st.tools.map((t) => <div key={t.name} className="flex items-center gap-2"><span className={t.available ? "text-bone" : "text-faint"}>{t.label}</span>
      {t.available ? <button className="btn ml-auto !h-6 !px-2 text-[11.5px]" aria-label={`Run ${t.label}`} disabled={!!busy} onClick={() => void run(t.name)}>{busy === t.name ? "Running" : "Run"}</button> : <a className="ml-auto text-[11.5px] text-mute underline" href={t.install} target="_blank" rel="noreferrer">not installed</a>}</div>)}</div>}

    {!!fns.length && <><H>Functions</H>{fns.slice(0, 2000).map((f, i) => <button key={i} onClick={() => at(f.addr, f.size, f.name)} className="row mono flex w-full gap-2 rounded-[3px] px-2 py-[2px] text-left"><span className="text-faint">{f.addr.toString(16)}</span><span className="truncate text-ink">{f.name}</span><span className="ml-auto text-faint">{f.by}</span></button>)}</>}
    {!!out.capa && <><H>capa</H>{parseCapa(out.capa).map((r) => <button key={r.rule} onClick={() => at(r.addresses[0], 1, r.rule)} className="row block w-full rounded-[4px] px-2 py-1 text-left"><span className="block text-bone">{r.rule}</span><span className="block text-[11.5px] text-mute">{r.namespace}{r.attack.length ? ` · ATT&CK ${r.attack.join(", ")}` : ""}{r.mbc.length ? ` · MBC ${r.mbc.join(", ")}` : ""}</span></button>)}</>}
    {!!out.floss && <><H>FLOSS</H>{parseFloss(out.floss).filter((x) => x.kind !== "Static").slice(0, 1000).map((x, i) => <button key={i} onClick={() => (x.offset !== undefined ? select(x.offset, x.offset + x.text.length, x.kind, true) : at(x.addr, 1, `${x.kind} string`))} className="row flex w-full gap-2 rounded-[3px] px-2 py-[2px] text-left"><span className="w-16 shrink-0 text-mute">{x.kind}</span><span className="mono min-w-0 break-all text-ink">{x.text}</span></button>)}</>}
    {!!out.transcribe && (() => { const t = parseTranscript(out.transcribe); return <><H>Speech{t.language ? `, in ${t.language}` : ""}</H>
      {t.lines.length ? <><button className="btn mx-2 mb-1 !h-6 !px-2 text-[11.5px]" onClick={() => void navigator.clipboard?.writeText(t.lines.map((l) => l.text).join(" ")).then(() => say("Copied the transcript"))}>Copy the transcript</button>
        {t.lines.map((l, i) => <div key={i} className="flex gap-2 px-2 py-[2px]"><span className="mono w-16 shrink-0 text-faint">{l.from.slice(3, 8)}</span><span className="text-ink">{l.text}</span></div>)}</> : <p className="px-2 text-mute">Whisper heard no speech.</p>}</>; })()}
    {!!out.die && <><H>Detect It Easy</H>{parseDie(out.die).map((d, i) => <div key={i} className="px-2"><span className="text-mute">{d.type}: </span><span className="text-bone">{d.name} {d.version}</span></div>)}</>}

    <H>Sandbox</H>
    <p className="px-2 pb-2 text-[12px] text-mute">A sandbox runs the file in an isolated machine and reports what it did. Load a CAPE report, or send the file to a sandbox the companion is set up for.</p>
    <label className="btn mx-2 cursor-pointer">Load a sandbox report<input data-testid="sandbox-report" type="file" accept=".json,application/json" hidden onChange={(e) => { const f = e.target.files?.[0]; if (f) void f.text().then((t) => { try { setReport(parseCape(JSON.parse(t))); } catch { say("That is not a JSON report.", true); } }); e.target.value = ""; }} /></label>
    {st?.sandbox.configured && <div className="mt-2 px-2">
      <label className="flex items-start gap-2 text-[12px] text-ink"><input type="checkbox" className="mt-0.5" checked={agree} onChange={(e) => setAgree(e.target.checked)} />I understand this file will be run inside my sandbox at {st.sandbox.host}, which must be an isolated machine.</label>
      <button className="btn mt-1.5 w-full" disabled={!agree || !!busy} onClick={() => void send()}>{busy === "sandbox" ? "Waiting for the report" : "Send to sandbox"}</button>
    </div>}
    {report && <Report r={report} sha={spec.hashes?.sha256} />}
  </div>;
}

function Report({ r, sha }: { r: ReturnType<typeof parseCape>; sha?: string }) {
  const tree = (ps: Proc[], d: number): ReactNode => ps.map((p) => <div key={p.pid}><div className="mono flex gap-2 py-[1px]" style={{ paddingLeft: 8 + d * 14 }} title={p.path}><span className="text-bone">{p.name}</span><span className="text-faint">{p.pid}</span><span className="ml-auto pr-2 text-faint">{p.started.slice(11)}</span></div>{tree(p.children, d + 1)}</div>);
  return <>
    <H>Report{r.machine ? `, on ${r.machine}` : ""}</H>
    <p className={`px-2 pb-1 text-[12px] ${r.sample.sha256 && sha && r.sample.sha256 !== sha ? "text-bad" : "text-mute"}`}>{!r.sample.sha256 || !sha ? `For ${r.sample.name || "an unnamed file"}. It does not say which bytes, so it cannot be matched to this file.` : r.sample.sha256 === sha ? "This report is for this file." : `This report is for a different file: ${r.sample.name}, SHA-256 ${r.sample.sha256.slice(0, 16)}…`}</p>
    {!!r.tree.length && <><H>Processes</H>{tree(r.tree, 0)}</>}
    {!!r.events.length && <><H>What it did</H>{r.events.map((e, i) => <div key={i} className="flex gap-2 px-2 py-[2px]"><span className="w-24 shrink-0 text-mute">{e.kind}</span><span className="mono min-w-0 text-ink [overflow-wrap:anywhere]">{e.text}</span></div>)}</>}
    {!!r.signatures.length && <><H>The sandbox's signatures</H>{r.signatures.map((s) => <div key={s.name} className="px-2 py-1"><span className="text-bone">{s.description || s.name}</span><span className="block text-[11.5px] text-mute">{s.name}, severity {s.severity}</span>{!!s.ttps.length && <span className="mono text-[11.5px] text-ink">{s.ttps.join(", ")}</span>}</div>)}</>}
  </>;
}
