import { strings } from "./decode";
import { entropyOf, histogram } from "./stats";
import type { Finding, Indicator, Part, Program } from "./types";
import { hex, size } from "./units";

type Add = (f: Omit<Finding, "id">) => void;
const TLD = "com|net|org|io|co|info|biz|ru|cn|su|top|xyz|onion|example|local|internal|de|uk|fr|nl|br|in|jp|kr|ir|tk|ml|ga|cf|gq|cc|ws|me|tv|pw|online|site|club|live|app|dev|cloud";
const RX: [Indicator["kind"], RegExp][] = [
  ["URL", /\b(?:https?|ftp):\/\/[^\s"'<>\x00-\x1f\x7f-\xff]{3,300}/g],
  ["Email", /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}\b/g],
  ["IP address", /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g],
  ["Registry key", /\b(?:(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR)\\|(?:SOFTWARE|Software|SYSTEM|System)\\(?:Microsoft|CurrentControlSet|Classes|Policies|Wow6432Node)\\)[^\x00-\x1f"]{2,250}/g],
  // Readable ASCII only, two or more parts or a file extension, and no space in the last part (folders may have them; prose
  // follows a file name after one). Compressed data is full of byte pairs that spell "X:\".
  ["Path", /\b[A-Za-z]:\\(?:[\w .$~()-]{1,120}\\)+[\w.$~()-]+|\b[A-Za-z]:\\[\w.$~()-]{1,120}\.[A-Za-z0-9]{1,6}\b|%(?:APPDATA|TEMP|TMP|USERPROFILE|PROGRAMDATA|SYSTEMROOT|WINDIR|LOCALAPPDATA)%\\[\x20-\x7e]{1,200}|\/(?:etc|tmp|var|usr|home|dev\/shm|root)\/[\x21-\x7e]{1,200}/g],
  ["User agent", /Mozilla\/\d\.\d \([^)\x00]{3,200}\)[^\x00\r\n"]{0,200}/g],
  ["Domain", new RegExp(`\\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:${TLD})\\b`, "gi")],
];

/** Strings that point outside the file, in ASCII and in UTF-16. Each is listed once, at its first offset. */
export function indicators(b: Uint8Array, limit = 2000): Indicator[] {
  const out: Indicator[] = [], seen = new Set<string>();
  const add = (kind: Indicator["kind"], value: string, at: number, wide: boolean) => { const k = `${kind}\n${value.toLowerCase()}`; if (!seen.has(k) && out.length < limit) { seen.add(k); out.push({ kind, value, at, ...(wide ? { wide } : {}) }); } };
  const scan = (text: string, at: (i: number) => number, wide = false) => {
    for (const [kind, rx] of RX) for (const m of text.matchAll(rx)) {
      const v = kind === "URL" || kind === "Email" || kind === "Domain" ? m[0].replace(/[.,;:)\]]+$/, "") : m[0], i = m.index!;
      if (kind === "IP address" && (v.split(".").some((x) => Number(x) > 255) || /v(?:ersion)?\s*$/i.test(text.slice(Math.max(0, i - 10), i)))) continue;
      // A real host name has labels of two or more characters, in one case: "z.cC" and "R.nL" are bytes, not hosts.
      if (kind === "Domain" && (/^\d+(\.\d+)+$/.test(v) || v.split(".").some((l) => l.length < 2) || (/[a-z]/.test(v) && /[A-Z]/.test(v)))) continue;
      add(kind, v, at(i), wide);
      if (kind === "URL") { const host = v.match(/^\w+:\/\/([^/:?#]+)/)?.[1]; if (host && !/^[\d.]+$/.test(host)) add("Domain", host, at(i + v.indexOf(host)), wide); }
      if (kind === "Email") add("Domain", v.slice(v.indexOf("@") + 1), at(i + v.indexOf("@") + 1), wide);
    }
  };
  scan(new TextDecoder("latin1").decode(b), (i) => i);
  for (const s of strings(b, 0, b.length, 6)) if (s.wide) scan(s.text, (i) => s.at + i * 2, true);
  return out.sort((x, y) => x.at - y.at);
}

interface Rule { title: string; technique: string; name: string; all?: RegExp[]; any?: RegExp[]; text?: RegExp; low?: boolean }
const RULES: Rule[] = [
  { title: "May inject code into other processes", technique: "T1055", name: "Process Injection", all: [/^(VirtualAllocEx|NtAllocateVirtualMemory)$/, /^(WriteProcessMemory|NtWriteVirtualMemory)$/, /^(CreateRemoteThread(Ex)?|NtCreateThreadEx|RtlCreateUserThread|QueueUserAPC|SetThreadContext)$/] },
  { title: "May start with Windows, through a Run key", technique: "T1547.001", name: "Registry Run Keys", all: [/^Reg(SetValueEx|SetKeyValue|CreateKeyEx)[AW]?$/], text: /Software\\Microsoft\\Windows\\CurrentVersion\\Run(?:Once)?(?![A-Za-z])/i },
  { title: "May download files", technique: "T1105", name: "Ingress Tool Transfer", any: [/^URLDownloadToFile[AW]$/, /^(InternetOpenUrl|HttpSendRequest)[AW]$/, /^WinHttpSendRequest$/] },
  { title: "May record keystrokes", technique: "T1056.001", name: "Keylogging", all: [/^SetWindowsHookEx[AW]$/, /^(GetAsyncKeyState|GetKeyState|GetKeyboardState)$/] },
  { title: "May install a service", technique: "T1543.003", name: "Windows Service", any: [/^CreateService[AW]$/] },
  { title: "Checks whether a debugger is attached", technique: "T1622", name: "Debugger Evasion", any: [/^(IsDebuggerPresent|CheckRemoteDebuggerPresent)$/], low: true },
];
/** What a program's imports and strings say it can do, mapped to ATT&CK only where those imports or strings support it.
 *  An import is the ability to call a function, not proof that the program calls it. */
export function capabilities(b: Uint8Array, prog: Program, add: Add, at: Part) {
  const names = prog.imports.flatMap((x) => x.names);
  let text: string | null = null;
  for (const rule of RULES) {
    const groups = rule.all ?? (rule.any ? [new RegExp(rule.any.map((x) => x.source).join("|"))] : []), hits = groups.map((g) => names.filter((n) => g.test(n)));
    if (!groups.length || hits.some((h) => !h.length)) continue;
    let found = "";
    if (rule.text) { text ??= new TextDecoder("latin1").decode(b); const m = text.match(rule.text); if (!m) continue; found = ` The string “${m[0]}” is at ${hex(m.index!)}.`; }
    add({ title: rule.title, detail: `ATT&CK ${rule.technique} (${rule.name}).`, start: at.start, end: at.end, action: { do: "none" },
      confidence: rule.low ? "low" : "medium", method: "Imports and strings", evidence: `It imports ${[...new Set(hits.flat())].join(", ")}.${found}${rule.low ? " Many ordinary programs do this too." : ""} An import is the ability to call a function, not proof that the program calls it.`, part: at.id });
  }
}

const PACKERS: [RegExp, string][] = [[/^UPX\d?$/i, "UPX"], [/^\.?aspack$|^\.adata$/i, "ASPack"], [/^\.petite$/i, "Petite"], [/^\.nsp[012]$/i, "NsPack"], [/^\.MPRESS[12]$/i, "MPRESS"], [/^\.themida$|^\.winlice$/i, "Themida"], [/^\.vmp\d$/i, "VMProtect"], [/^\.enigma\d$/i, "Enigma"], [/^PEC2|^pec\d$/i, "PECompact"]];
/** Signs that a program's real code is compressed or encrypted, to be unpacked when it runs. One sign alone is common, so two or more are needed. */
export function packed(b: Uint8Array, prog: Program, add: Add, at: Part) {
  const signs: string[] = [], s = prog.sections, named = s.flatMap((x) => { const p = PACKERS.find(([r]) => r.test(x.name)); return p ? [[x.name, p[1]] as const] : []; });
  if (named.length) signs.push(`Section names ${named.map((x) => x[0]).join(", ")} belong to ${[...new Set(named.map((x) => x[1]))].join(", ")}.`);
  const rwx = s.filter((x) => x.write && x.exec);
  if (rwx.length) signs.push(`Sections ${rwx.map((x) => x.name).join(", ")} are writable and executable.`);
  for (const x of s) if (x.exec && !x.size && x.vsize) signs.push(`${x.name} has no data in the file, but takes ${size(x.vsize)} in memory.`);
  for (const x of s) if (x.exec && x.size >= 512 && x.offset + x.size <= b.length) { const e = entropyOf(histogram(b, x.offset, x.offset + x.size)); if (e > 7.2) signs.push(`${x.name} is random-looking (${e.toFixed(2)} bits per byte), as compressed code is.`); }
  const first = s.find((x) => x.exec), home = prog.entry?.section;
  if (home && first && home !== first.name) signs.push(`The entry point is in ${home}${home === s.at(-1)?.name ? ", the last section" : ""}, not the first code section.`);
  const names = prog.imports.flatMap((x) => x.names);
  if (names.length < 10 && names.some((n) => /^LoadLibrary/.test(n)) && names.includes("GetProcAddress")) signs.push(`Only ${names.length} imports, including LoadLibrary and GetProcAddress: the rest are found at run time.`);
  if (signs.length < 2) return;
  const who = [...new Set(named.map((x) => x[1]))];
  add({ title: "Packed or obfuscated", detail: `${who.length ? who.join(", ") : "Its layout"} suggests the code is compressed or encrypted, and unpacks itself when run. ATT&CK T1027.002 (Software Packing).`, start: at.start, end: at.end,
    action: { do: "none" }, confidence: signs.length >= 3 ? "high" : "medium", method: "Program layout", evidence: signs.join(" "), part: at.id });
}
