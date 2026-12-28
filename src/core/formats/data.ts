import type { Check, Field, Part } from "../types";
import { stamp } from "../units";
import { count, part, reader, short } from "./read";

export function sqlite(b: Uint8Array, o: number): Part {
  const r = reader(b, false), ps = r.u16(o + 16) === 1 ? 65536 : r.u16(o + 16), n = r.u32(o + 28);
  if (ps < 512 || ps & (ps - 1)) throw new RangeError("bad page size");
  const kinds: Record<number, string> = { 2: "index branch", 5: "table branch", 10: "index leaf", 13: "table leaf" }, kids: Part[] = [];
  for (let i = 0; i < n && o + i * ps < b.length; i++) {
    const s = o + i * ps, k = kinds[b[s + (i ? 0 : 100)]] ?? "overflow or free", last = kids.at(-1), e = Math.min(b.length, s + ps);
    if (last && last.note === k) { last.end = e; last.name = `Pages ${last.name.match(/\d+/)![0]} to ${i + 1}`; } else kids.push(part(`Page ${i + 1}`, s, e, { note: k }));
  }
  const check: Check | undefined = !n ? undefined : o + n * ps > b.length ? short(n * ps, b.length - o) : { ok: true, text: `All ${count(n)} pages the header lists are present.` };
  return part("SQLite database", o, Math.min(b.length, o + n * ps), { check, children: kids.slice(0, 400), fields: [{ name: "Page size", value: String(ps), at: o + 16, size: 2 }, { name: "Pages", value: String(n), at: o + 28, size: 4 }] });
}

const SCRIPTS = ["JavaScript", "OpenAction", "Launch", "AA"], OTHER: [string, string][] = [["EmbeddedFile", "Embedded files"], ["RichMedia", "Rich media"], ["XFA", "XFA forms"], ["Encrypt", "Encrypted"], ["SubmitForm", "Submits forms"], ["URI", "Links"]];
/** PDF is text with binary streams in it. Read as Latin-1 so every byte keeps its offset. */
export function pdf(b: Uint8Array, o: number): Part {
  const t = new TextDecoder("latin1").decode(b.subarray(o)), version = t.slice(5, 8);
  if (!/^\d\.\d$/.test(version)) throw new RangeError("not PDF");
  const eofs = [...t.matchAll(/%%EOF/g)].map((m) => m.index!), last = eofs.at(-1);
  const end = last === undefined ? b.length : o + last + 5 + (t[last + 5] === "\r" ? (t[last + 6] === "\n" ? 2 : 1) : t[last + 5] === "\n" ? 1 : 0);
  const objects = new Set([...t.slice(0, end - o).matchAll(/(\d+)\s+(\d+)\s+obj\b/g)].map((m) => `${m[1]} ${m[2]}`));
  const xref = [...t.matchAll(/startxref\s+(\d+)/g)].at(-1), at = xref ? Number(xref[1]) : -1;
  const check: Check = last === undefined ? { ok: false, text: "It is cut short: there is no %%EOF marker." }
    : at >= 0 && (t.startsWith("xref", at) || /^\d+\s+\d+\s+obj\b/.test(t.slice(at, at + 32))) ? { ok: true, text: "startxref points to a cross-reference table." }
    : { ok: false, text: "startxref does not point to a cross-reference table: the file was edited, or is damaged." };
  const kids: Part[] = [], streams = /(\d+)\s+\d+\s+obj\b((?:(?!endobj)[\s\S]){0,4000}?)\bstream\r?\n/g;
  for (let m: RegExpExecArray | null; (m = streams.exec(t)) && kids.length < 2000;) {
    const s = m.index + m[0].length, len = m[2].match(/\/Length\s+(\d+)(?!\s+\d+\s+R)/), stop = len ? s + Number(len[1]) : t.indexOf("endstream", s);
    if (stop < s || stop > t.length) continue;
    const flate = /\/FlateDecode\b/.test(m[2]) && !/\/Filter\s*\[[^\]]*\/\w+[^\]]*\/\w+/.test(m[2]);
    kids.push(part(`Stream in object ${m[1]}`, o + s, o + stop, { note: flate ? "FlateDecode" : /\/Filter/.test(m[2]) ? "other filter, not opened" : "plain", extract: flate ? { op: "inflate", format: "deflate", start: o + s, end: o + stop } : undefined }));
    streams.lastIndex = stop;
  }
  const has = (k: string) => new RegExp(`/${k}\\b`).test(t), scripts = SCRIPTS.filter(has), other = OTHER.filter(([k]) => has(k)).map(([, n]) => n);
  const fields: Field[] = [{ name: "Version", value: version, at: o + 5, size: 3 }, { name: "Objects", value: String(objects.size) }, { name: "Updates", value: String(Math.max(0, eofs.length - 1)) }, { name: "Streams", value: String(kids.length) }];
  if (scripts.length) fields.push({ name: "Scripts", value: scripts.join(", ") });
  if (other.length) fields.push({ name: "Contains", value: other.join(", ") });
  return part("PDF document", o, end, { check, children: kids, fields });
}

const LINK: Record<number, string> = { 1: "Ethernet", 101: "Raw IP", 113: "Linux cooked", 105: "802.11 Wi-Fi", 127: "802.11 radiotap", 228: "IPv4", 229: "IPv6", 0: "Loopback" };
export function pcap(b: Uint8Array, o: number): Part {
  const le = b[o] === 0xd4 || b[o] === 0x4d, nano = b[o] === 0x4d || b[o + 3] === 0x4d, r = reader(b, le);
  if (r.u16(o + 4) !== 2 || r.u16(o + 6) !== 4) throw new RangeError("not pcap");
  const snap = r.u32(o + 16), link = r.u32(o + 20) & 0x0fffffff;
  let p = o + 24, n = 0, cut = false, bad = false, first = 0, last = 0;
  while (p < b.length) {
    if (p + 16 > b.length) { cut = true; break; }
    const ts = r.u32(p), incl = r.u32(p + 8), orig = r.u32(p + 12);
    if (incl > Math.max(snap, 262144) || (orig && incl > orig)) { bad = true; break; }
    if (p + 16 + incl > b.length) { cut = true; break; }
    if (!n) first = ts;
    last = ts; n++; p += 16 + incl;
  }
  if (!n && !cut) throw new RangeError("no packets");
  const check: Check = cut ? { ok: false, text: "It is cut short: the last packet record runs past the end of the bytes." } : bad ? { ok: false, text: `Packet record ${n + 1} claims more bytes than a packet can hold.` } : { ok: true, text: `All ${n} records parse, and every record fits inside the file.` };
  const end = cut ? b.length : p;
  return part("Packet capture", o, end, { check, children: [part("File header", o, o + 24), part("Packets", o + 24, end, { note: `${n} packets` })], fields: [
    { name: "Link", value: LINK[link] ?? `Type ${link}`, at: o + 20, size: 4 }, { name: "Packets", value: count(n) }, ...(n ? [{ name: "First", value: stamp(first) }, { name: "Last", value: stamp(last) }] : []), { name: "Timestamps", value: nano ? "Nanoseconds" : "Microseconds" }] });
}

export function pcapng(b: Uint8Array, o: number): Part {
  const le = b[o + 8] === 0x4d && b[o + 9] === 0x3c, r = reader(b, le);
  if (r.u32(o + 8) !== 0x1a2b3c4d) throw new RangeError("not pcapng");
  const kids: Part[] = [], NAME: Record<number, string> = { 0x0a0d0d0a: "Section header", 1: "Interface", 2: "Packet", 3: "Simple packet", 5: "Statistics", 6: "Packet" };
  let p = o, blocks = 0, packets = 0, link = -1, cut = false, mismatch = false;
  while (p + 12 <= b.length) {
    const type = r.u32(p), len = r.u32(p + 4);
    if (len < 12 || len % 4) { mismatch = true; break; }
    if (p + len > b.length) { cut = true; break; }
    if (r.u32(p + len - 4) !== len) { mismatch = true; break; }
    if (type === 1 && link < 0) link = r.u16(p + 8);
    if (type === 2 || type === 3 || type === 6) packets++;
    if (kids.length < 2000) kids.push(part(NAME[type] ?? `Block ${hexType(type)}`, p, p + len));
    blocks++; p += len;
  }
  if (!blocks) throw new RangeError("no blocks");
  const check: Check = mismatch ? { ok: false, text: `Block ${blocks + 1}'s two lengths do not match: the file is damaged.` } : cut ? { ok: false, text: "It is cut short: the last block runs past the end of the bytes." } : { ok: true, text: `All ${blocks} blocks parse, and every block's lengths match.` };
  return part("Packet capture (pcapng)", o, mismatch || cut ? b.length : p, { check, children: kids, fields: [{ name: "Packets", value: count(packets) }, ...(link >= 0 ? [{ name: "Link", value: LINK[link] ?? `Type ${link}` }] : [])] });
}
const hexType = (n: number) => "0x" + n.toString(16);
