import { crc32 } from "../hash";
import type { Check, Derivation, Field, Part } from "../types";
import { part, reader, short } from "./read";

export function zip(b: Uint8Array, o: number): Part {
  const r = reader(b, true), kids: Part[] = [];
  let p = o, lost = false;
  while (p + 30 < b.length && r.u32(p) === 0x04034b50) {
    const method = r.u16(p + 8), n = r.u32(p + 18), head = 30 + r.u16(p + 26) + r.u16(p + 28), name = r.s(p + 30, r.u16(p + 26));
    if (r.u16(p + 6) & 8 && !n) { kids.push(part(name, p, p + head, { note: "streamed, size unknown" })); p += head; lost = true; break; }
    const body = p + head;
    if (body + n > b.length) { kids.push(part(name, p, b.length, { note: "cut short" })); p = b.length; break; }
    const extract: Derivation | undefined = !n || name.endsWith("/") ? undefined : method === 8 ? { op: "inflate", format: "deflate-raw", start: body, end: body + n } : method === 0 ? { op: "cut", start: body, end: body + n } : undefined;
    kids.push(part(name, p, body + n, { extract, note: method === 8 ? "deflate" : method ? `method ${method}, not opened` : "stored", children: n ? [part("Contents", body, body + n)] : undefined }));
    p = body + n;
  }
  while (p + 46 < b.length && r.u32(p) === 0x02014b50) p += 46 + r.u16(p + 28) + r.u16(p + 30) + r.u16(p + 32);
  let check: Check | undefined;
  if (p + 22 <= b.length && r.u32(p) === 0x06054b50) {
    const listed = r.u16(p + 10); // total entries; the field before it counts only this disk
    check = listed === kids.length ? { ok: true, text: `The end record lists all ${listed} files.` } : { ok: false, text: `The end record lists ${listed} files, but ${kids.length} were found.` };
    p += 22 + r.u16(p + 20);
  } else if (!lost && p >= b.length - 22) check = { ok: false, text: "There is no end record: the archive is cut short, or was never finished." };
  // Otherwise the walk stopped at bytes it does not understand, so it cannot say whether the end record is missing.
  const [kind, extra] = zipKind(b, kids);
  return part(kind, o, p, { check, children: kids, fields: [{ name: "Files", value: String(kids.length) }, ...extra] });
}

export function gzip(b: Uint8Array, o: number, limit: number): Part {
  const r = reader(b, true), f = r.u8(o + 3);
  if (r.u8(o + 2) !== 8 || f & 0xe0) throw new RangeError("not gzip");
  let p = o + 10, name = "";
  if (f & 4) p += 2 + r.u16(p);
  if (f & 8) { name = r.z(p, 200); if (!/^[\x20-\x7e]+$/.test(name)) throw new RangeError("bad name"); p += name.length + 1; }
  return part("gzip stream", o, limit, { note: name || undefined, extract: { op: "inflate", format: "gzip", start: o, end: limit }, fields: name ? [{ name: "Original name", value: name, at: o + 10, size: name.length }] : undefined });
}

export const ZIP_KINDS = ["ZIP archive", "Word document", "Excel workbook", "PowerPoint presentation", "Office Open XML package", "Android app", "Java archive", "EPUB book", "OpenDocument file"];
/** Many formats are ZIP archives with agreed member names. The names, not the file extension, say which. */
function zipKind(b: Uint8Array, kids: Part[]): [string, Field[]] {
  const names = kids.map((k) => k.name), has = (n: string) => names.includes(n), under = (d: string) => names.some((n) => n.startsWith(d));
  const macros = names.filter((n) => /(^|\/)vbaProject\.bin$/i.test(n)), extra: Field[] = macros.length ? [{ name: "Macros", value: `Yes: ${macros.join(", ")}` }] : [];
  const first = kids[0], mime = first?.name === "mimetype" && first.extract?.op === "cut" ? String.fromCharCode(...b.subarray(first.extract.start, Math.min(first.extract.end, first.extract.start + 80))) : "";
  if (has("[Content_Types].xml")) return [under("word/") ? "Word document" : under("xl/") ? "Excel workbook" : under("ppt/") ? "PowerPoint presentation" : "Office Open XML package", extra];
  if (has("AndroidManifest.xml") && names.some((n) => /^classes\d*\.dex$/.test(n))) return ["Android app", extra];
  if (mime === "application/epub+zip") return ["EPUB book", extra];
  if (mime.startsWith("application/vnd.oasis.opendocument")) return ["OpenDocument file", extra];
  if (has("META-INF/MANIFEST.MF")) return ["Java archive", extra];
  return ["ZIP archive", extra];
}

/** USTAR: 512-byte headers, each with its own checksum, file data padded to 512, two zero blocks at the end. */
export function tar(b: Uint8Array, o: number): Part {
  const text = (q: number, n: number) => String.fromCharCode(...b.subarray(q, q + n)).replace(/\0.*$/s, "");
  const oct = (q: number, n: number) => { const t = text(q, n).trim(); if (!/^[0-7]*$/.test(t)) throw new RangeError("bad number"); return parseInt(t || "0", 8); };
  const kids: Part[] = [];
  let p = o, n = 0, bad = 0, cut = false, done = false;
  while (p + 512 <= b.length) {
    if (b.subarray(p, p + 512).every((x) => !x)) {
      // Two zero blocks end the archive; writers then pad with zeros to a whole record, often 10 KB.
      done = true;
      while (p + 512 <= b.length && b.subarray(p, p + 512).every((x) => !x)) p += 512;
      break;
    }
    if (text(p + 257, 5) !== "ustar") break;
    let sum = 256;
    for (let i = 0; i < 512; i++) if (i < 148 || i >= 156) sum += b[i + p];
    if (sum !== oct(p + 148, 8)) bad++;
    const len = oct(p + 124, 12), type = String.fromCharCode(b[p + 156]), prefix = text(p + 345, 155), name = (prefix ? prefix + "/" : "") + text(p, 100), body = p + 512;
    if (body + len > b.length) { kids.push(part(name, p, b.length, { note: "cut short" })); cut = true; p = b.length; break; }
    const file = type === "0" || type === "\0" || type === "7";
    kids.push(part(name, p, body + len, { note: type === "5" ? "folder" : type === "2" ? "link" : undefined, extract: file && len ? { op: "cut", start: body, end: body + len } : undefined }));
    p = body + Math.ceil(len / 512) * 512; n++;
  }
  if (!n) throw new RangeError("no entries");
  const check: Check = cut ? { ok: false, text: "It is cut short: the last file runs past the end of the bytes." } : bad ? { ok: false, text: `${bad} of ${n} header checksums do not match: headers were changed.` }
    : { ok: true, text: `All ${n} header checksums match${done ? ", and it ends with the end-of-archive blocks" : ""}.` };
  return part("TAR archive", o, Math.min(p, b.length), { check, children: kids, fields: [{ name: "Files", value: String(n) }] });
}

export function sevenZip(b: Uint8Array, o: number): Part {
  const r = reader(b, true), major = b[o + 6], minor = b[o + 7];
  if (major !== 0 || minor > 9) throw new RangeError("unknown 7z version");
  const off = r.u64(o + 12), len = r.u64(o + 20), end = o + 32 + off + len, startOk = crc32(b, o + 12, o + 32) === r.u32(o + 8);
  const check: Check = !startOk ? { ok: false, text: "The start header checksum does not match." } : end > b.length ? short(end - o, b.length - o)
    : crc32(b, o + 32 + off, end) !== r.u32(o + 28) ? { ok: false, text: "The header checksum at the end does not match." } : { ok: true, text: "Both header checksums match." };
  const kids = [part("Signature header", o, o + 32), part("Packed streams", o + 32, Math.min(b.length, o + 32 + off), { note: "compressed, not opened" })];
  if (end <= b.length) kids.push(part("Header", o + 32 + off, end));
  return part("7-Zip archive", o, Math.min(end, b.length), { check, children: kids, fields: [{ name: "Version", value: `${major}.${minor}` }] });
}

/** RAR 5 blocks each start with a CRC-32 of their header, then the header size, as variable-length integers. */
export function rar(b: Uint8Array, o: number): Part {
  if (b[o + 6] !== 1 || b[o + 7] !== 0) {
    if (b[o + 6] !== 0) throw new RangeError("unknown RAR");
    return part("RAR archive", o, o + 7, { fields: [{ name: "Version", value: "4" }], note: "older format, headers not read" });
  }
  const r = reader(b, true), vint = (q: number): [number, number] => { let v = 0, s = 1, n = 0; for (;;) { if (q + n >= b.length || n > 9) throw new RangeError("bad number"); const x = b[q + n++]; v += (x & 0x7f) * s; s *= 128; if (!(x & 0x80)) return [v, n]; } };
  const TYPE: Record<number, string> = { 1: "Main header", 2: "File", 3: "Service", 4: "Encryption header", 5: "End of archive" }, kids = [part("Signature", o, o + 8)];
  let p = o + 8, blocks = 0, bad = 0, done = false, cut = false;
  while (p + 7 <= b.length && blocks < 10_000) {
    const [hs, n] = vint(p + 4), hend = p + 4 + n + hs;
    if (hend > b.length) { cut = true; break; }
    if (crc32(b, p + 4, hend) !== r.u32(p)) bad++;
    let q = p + 4 + n;
    const [type, k] = vint(q); q += k;
    const [flags, k2] = vint(q); q += k2;
    if (flags & 1) q += vint(q)[1];
    const data = flags & 2 ? vint(q)[0] : 0;
    kids.push(part(TYPE[type] ?? `Block type ${type}`, p, Math.min(b.length, hend + data), { note: type === 2 ? "compressed, not opened" : undefined }));
    blocks++; p = hend + data;
    if (type === 5) { done = true; break; }
  }
  if (!blocks) throw new RangeError("no blocks");
  const check: Check = bad ? { ok: false, text: `${bad} of ${blocks} header checksums do not match.` } : cut || p > b.length ? { ok: false, text: "It is cut short: a block runs past the end of the bytes." }
    : { ok: true, text: `All ${blocks} header checksums match${done ? ", and it ends with the end-of-archive block" : ""}.` };
  return part("RAR archive", o, Math.min(p, b.length), { check, children: kids, fields: [{ name: "Version", value: "5" }] });
}

/** The "newc" cpio used by Linux initramfs: text headers of hex numbers, padded to four bytes, ending with TRAILER!!!. */
export function cpio(b: Uint8Array, o: number): Part {
  const kids: Part[] = [], at4 = (q: number) => o + Math.ceil((q - o) / 4) * 4;
  let p = o, n = 0, done = false, cut = false;
  while (p + 110 <= b.length) {
    const head = String.fromCharCode(...b.subarray(p, p + 110));
    if (!/^07070[12][0-9A-Fa-f]{104}$/.test(head)) break;
    const f = (i: number) => parseInt(head.slice(6 + i * 8, 14 + i * 8), 16), mode = f(1), len = f(6), nlen = f(11);
    const name = String.fromCharCode(...b.subarray(p + 110, p + 110 + nlen - 1)), body = at4(p + 110 + nlen), stop = body + len;
    if (name === "TRAILER!!!") { done = true; p = at4(stop); break; }
    if (stop > b.length) { kids.push(part(name, p, b.length, { note: "cut short" })); cut = true; p = b.length; break; }
    const file = (mode & 0o170000) === 0o100000;
    kids.push(part(name, p, stop, { note: (mode & 0o170000) === 0o040000 ? "folder" : undefined, extract: file && len ? { op: "cut", start: body, end: stop } : undefined }));
    p = at4(stop); n++;
  }
  if (!n && !done) throw new RangeError("no entries");
  const check: Check = cut ? { ok: false, text: "It is cut short: the last file runs past the end of the bytes." } : done ? { ok: true, text: `It holds ${n} files and ends with the trailer.` } : { ok: false, text: "There is no trailer: the archive is cut short, or was never finished." };
  return part("CPIO archive", o, Math.min(p, b.length), { check, children: kids, fields: [{ name: "Files", value: String(n) }] });
}
