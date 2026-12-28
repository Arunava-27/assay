import { crc32 } from "./hash";
import type { Check, Field, Mapping, Part } from "./types";

type Read = { u8(o: number): number; u16(o: number): number; u32(o: number): number; u64(o: number): number; s(o: number, n: number): string; z(o: number, max?: number): string };
function reader(b: Uint8Array, le: boolean): Read {
  const d = new DataView(b.buffer, b.byteOffset, b.byteLength), t = new TextDecoder("latin1");
  const guard = (o: number, n: number) => { if (o < 0 || o + n > b.length) throw new RangeError("past end"); };
  return {
    u8: (o) => (guard(o, 1), d.getUint8(o)), u16: (o) => (guard(o, 2), d.getUint16(o, le)), u32: (o) => (guard(o, 4), d.getUint32(o, le)),
    u64: (o) => (guard(o, 8), Number(d.getBigUint64(o, le))), s: (o, n) => (guard(o, n), t.decode(b.subarray(o, o + n))),
    z: (o, max = 64) => { let e = o; while (e < b.length && e < o + max && b[e]) e++; return t.decode(b.subarray(o, e)); },
  };
}
const hex = (n: number) => "0x" + n.toString(16);
const count = (n: number) => n.toLocaleString("en");
const short = (want: number, have: number): Check => ({ ok: false, text: `It is cut short: the header promises ${count(want)} bytes, but only ${count(have)} are here.` });
let serial = 0;
const part = (name: string, start: number, end: number, extra: Partial<Part> = {}): Part => ({ id: `p${serial++}`, name, start, end, ...extra });

function elf(b: Uint8Array, o: number): Part {
  const wide = b[o + 4] === 2, r = reader(b, b[o + 5] !== 2), w = (a: number) => (wide ? r.u64(a) : r.u32(a));
  const machine: Record<number, string> = { 3: "x86", 8: "MIPS", 40: "ARM", 62: "x86-64", 183: "ARM64", 243: "RISC-V" };
  const type: Record<number, string> = { 1: "object", 2: "executable", 3: "shared object", 4: "core dump" };
  const shoff = w(o + (wide ? 40 : 32)), h = o + (wide ? 58 : 46), size = r.u16(h), num = r.u16(h + 2), stri = r.u16(h + 4);
  // A real header, not four bytes that happen to spell the signature: class, byte order, version, type and table entry size all agree.
  if (![1, 2].includes(b[o + 4]) || ![1, 2].includes(b[o + 5]) || b[o + 6] !== 1 || !type[r.u16(o + 16)] || (num && size !== (wide ? 64 : 40))) throw new RangeError("not ELF");
  const at = (i: number) => o + shoff + i * size, off = (i: number) => w(at(i) + (wide ? 24 : 16)), len = (i: number) => w(at(i) + (wide ? 32 : 20));
  const kids = [part("ELF header", o, o + (wide ? 64 : 52))], table = o + shoff + num * size;
  let end = o + (wide ? 64 : 52), check: Check | undefined;
  const maps: Mapping[] = [], loads: Mapping[] = [];
  if (shoff && num && num < 5000 && table > b.length) { check = { ok: false, text: "It is cut short: the section table lies past the end of the bytes." }; end = table; }
  else if (shoff && num && num < 5000) {
    const names = o + off(stri);
    let held = 0, past = 0;
    for (let i = 1; i < num; i++) {
      const t = r.u32(at(i) + 4);
      if (t === 8 || !len(i)) continue;
      const s = o + off(i), e = Math.min(b.length, s + len(i)), flags = w(at(i) + 8);
      held++;
      if (s + len(i) > b.length) past++;
      if (s >= b.length) continue;
      const name = r.z(names + r.u32(at(i))) || `section ${i}`, addr = w(at(i) + (wide ? 16 : 12));
      kids.push(part(name, s, e, { note: flags & 4 ? "executable" : flags & 1 ? "writable" : undefined }));
      if (flags & 2 && addr) maps.push({ name, offset: s, addr, size: e - s }); // SHF_ALLOC: loaded into memory
      end = Math.max(end, e);
    }
    kids.push(part("Section headers", o + shoff, table));
    end = Math.max(end, table);
    check = past ? { ok: false, text: `It is cut short: ${past} of ${held} sections run past the end of the bytes.` } : { ok: true, text: `All ${held} sections lie inside the file.` };
  }
  // Load segments are what the loader maps, so they still give addresses when the section table is stripped.
  const phoff = w(o + (wide ? 32 : 28)), phent = r.u16(o + (wide ? 54 : 42)), phnum = r.u16(o + (wide ? 56 : 44));
  if (phoff && phnum < 256 && phent === (wide ? 56 : 32)) for (let i = 0; i < phnum && o + phoff + (i + 1) * phent <= b.length; i++) {
    const q = o + phoff + i * phent;
    if (r.u32(q) !== 1) continue; // PT_LOAD
    const off = o + (wide ? r.u64(q + 8) : r.u32(q + 4)), size = Math.min(wide ? r.u64(q + 32) : r.u32(q + 16), Math.max(0, b.length - off));
    if (size) loads.push({ name: `Load segment ${loads.length + 1}`, offset: off, addr: wide ? r.u64(q + 16) : r.u32(q + 8), size });
  }
  kids.sort((x, y) => x.start - y.start);
  return part(`ELF ${type[r.u16(o + 16)] ?? "file"}`, o, Math.min(end, b.length), { check, maps: [...maps, ...loads], children: kids, fields: [
    { name: "Machine", value: machine[r.u16(o + 18)] ?? hex(r.u16(o + 18)), at: o + 18, size: 2 }, { name: "Word size", value: wide ? "64-bit" : "32-bit", at: o + 4, size: 1 },
    { name: "Entry point", value: hex(w(o + 24)), at: o + 24, size: wide ? 8 : 4 }, { name: "Sections", value: String(num), at: h + 2, size: 2 }] });
}
function pe(b: Uint8Array, o: number): Part {
  const r = reader(b, true), p = o + r.u32(o + 60);
  if (r.s(p, 4) !== "PE\0\0") throw new RangeError("no PE header");
  const n = r.u16(p + 6), opt = r.u16(p + 20), m = r.u16(p + 4), kids = [part("DOS header and stub", o, p), part("PE headers", p, p + 24 + opt + n * 40)];
  let end = p + 24 + opt + n * 40;
  const magic = opt >= 2 ? r.u16(p + 24) : 0, base = magic === 0x20b ? r.u64(p + 48) : magic === 0x10b ? r.u32(p + 52) : 0, maps: Mapping[] = [];
  for (let i = 0; i < n; i++) {
    const s = p + 24 + opt + i * 40, len = r.u32(s + 16), at = o + r.u32(s + 20);
    if (!len) continue;
    kids.push(part(r.z(s, 8), at, Math.min(b.length, at + len), { note: r.u32(s + 36) & 0x20000000 ? "executable" : undefined }));
    if (at < b.length) maps.push({ name: r.z(s, 8), offset: at, addr: base + r.u32(s + 12), size: Math.min(len, b.length - at) });
    end = Math.max(end, at + len);
  }
  return part("Windows executable", o, Math.min(end, b.length), { maps, children: kids, fields: [
    { name: "Machine", value: ({ 0x14c: "x86", 0x8664: "x86-64", 0xaa64: "ARM64" } as Record<number, string>)[m] ?? hex(m), at: p + 4, size: 2 },
    { name: "Built", value: new Date(r.u32(p + 8) * 1000).toISOString().slice(0, 19).replace("T", " "), at: p + 8, size: 4 }] });
}
function png(b: Uint8Array, o: number): Part {
  const r = reader(b, false), kids = [part("Signature", o, o + 8)], fields: Field[] = [];
  let p = o + 8, chunks = 0, bad = 0, cut = false;
  for (let type = ""; type !== "IEND";) {
    if (p + 8 > b.length) { cut = true; break; }
    const n = r.u32(p);
    type = r.s(p + 4, 4);
    if (!/^[A-Za-z]{4}$/.test(type) || (!chunks && type !== "IHDR")) throw new RangeError("bad chunk");
    if (p + 12 + n > b.length) { kids.push(part(type, p, b.length, { note: "cut short" })); p = b.length; cut = true; break; }
    if (type === "IHDR") fields.push({ name: "Size", value: `${r.u32(p + 8)} × ${r.u32(p + 12)}`, at: p + 8, size: 8 }, { name: "Bit depth", value: String(r.u8(p + 16)), at: p + 16, size: 1 });
    chunks++;
    if (crc32(b, p + 4, p + 8 + n) !== r.u32(p + 8 + n)) bad++;
    kids.push(part(type, p, p + 12 + n, { note: ({ IHDR: "image header", IDAT: "compressed pixels", PLTE: "palette", IEND: "end", tEXt: "text" } as Record<string, string>)[type] }));
    p += 12 + n;
  }
  const idat = kids.filter((k) => k.name === "IDAT");
  if (idat.length === 1 && !cut) kids[kids.indexOf(idat[0])].children = [part("Pixel stream", idat[0].start + 8, idat[0].end - 4, { inflate: "deflate", note: "zlib" })];
  const sums = bad ? `${bad} of ${chunks} chunk checksums do not match.` : "";
  const check: Check = cut ? { ok: false, text: `It is cut short: the bytes end before the image's end marker.${sums && ` ${sums}`}` }
    : bad ? { ok: false, text: `${sums} The image may be damaged or edited.` } : { ok: true, text: `All ${chunks} chunk checksums match.` };
  return part("PNG image", o, p, { check, children: kids, fields });
}
function zip(b: Uint8Array, o: number): Part {
  const r = reader(b, true), kids: Part[] = [];
  let p = o, lost = false;
  while (p + 30 < b.length && r.u32(p) === 0x04034b50) {
    const method = r.u16(p + 8), n = r.u32(p + 18), head = 30 + r.u16(p + 26) + r.u16(p + 28), name = r.s(p + 30, r.u16(p + 26));
    if (r.u16(p + 6) & 8 && !n) { kids.push(part(name, p, p + head, { note: "streamed, size unknown" })); p += head; lost = true; break; }
    const body = p + head;
    if (body + n > b.length) { kids.push(part(name, p, b.length, { note: "cut short" })); p = b.length; break; }
    kids.push(part(name, p, body + n, { children: n ? [part("Contents", body, body + n, { note: method === 8 ? "deflate" : method ? `method ${method}` : "stored", inflate: method === 8 ? "deflate-raw" : undefined })] : undefined }));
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
  return part("ZIP archive", o, p, { check, children: kids, fields: [{ name: "Files", value: String(kids.length) }] });
}
function gzip(b: Uint8Array, o: number, limit: number): Part {
  const r = reader(b, true), f = r.u8(o + 3);
  if (r.u8(o + 2) !== 8 || f & 0xe0) throw new RangeError("not gzip");
  let p = o + 10, name = "";
  if (f & 4) p += 2 + r.u16(p);
  if (f & 8) { name = r.z(p, 200); if (!/^[\x20-\x7e]+$/.test(name)) throw new RangeError("bad name"); p += name.length + 1; }
  return part("gzip stream", o, limit, { note: name || undefined, inflate: "gzip", fields: name ? [{ name: "Original name", value: name, at: o + 10, size: name.length }] : undefined });
}
function bmp(b: Uint8Array, o: number): Part {
  const r = reader(b, true), size = r.u32(o + 2), px = r.u32(o + 10), w = r.u32(o + 18), h = r.u32(o + 22) | 0, bits = r.u16(o + 28), packed = r.u32(o + 30);
  if (r.u32(o + 6) || px < 26 || px > size || !w || !h || ![1, 4, 8, 16, 24, 32].includes(bits)) throw new RangeError("not BMP");
  const stride = ((w * bits + 31) >> 5) << 2, end = Math.min(b.length, o + size), need = stride * Math.abs(h);
  const check: Check | undefined = o + size > b.length ? short(size, b.length - o) : packed ? undefined
    : size - px < need ? { ok: false, text: `The pixel data holds ${count(size - px)} bytes, but the width and height need ${count(need)}.` } : { ok: true, text: "The pixel data is the size the width and height need." };
  return part("BMP image", o, end, { check, children: [part("Headers", o, o + px), part("Pixels", o + px, end, { note: `${stride} bytes per row` })],
    fields: [{ name: "Size", value: `${w} × ${Math.abs(h)}`, at: o + 18, size: 8 }, { name: "Depth", value: `${bits}-bit`, at: o + 28, size: 2 }] });
}
function riff(b: Uint8Array, o: number): Part {
  const r = reader(b, true), declared = o + 8 + r.u32(o + 4), end = Math.min(b.length, declared), form = r.s(o + 8, 4), kids = [part("RIFF header", o, o + 12)], fields: Field[] = [];
  if (!/^[A-Z0-9 ]{4}$/.test(form)) throw new RangeError("not RIFF");
  let p = o + 12;
  while (p + 8 <= end) {
    const id = r.s(p, 4), n = r.u32(p + 4);
    if (id === "fmt ") fields.push({ name: "Channels", value: String(r.u16(p + 10)), at: p + 10, size: 2 }, { name: "Sample rate", value: `${r.u32(p + 12).toLocaleString("en")} Hz`, at: p + 12, size: 4 }, { name: "Bits", value: String(r.u16(p + 22)), at: p + 22, size: 2 });
    kids.push(part(id.trim(), p, Math.min(end, p + 8 + n), { note: id === "data" ? "samples" : undefined }));
    p += 8 + n + (n & 1);
  }
  const check: Check = declared > b.length ? short(declared - o, b.length - o)
    : p === declared || p === declared + 1 /* some writers leave out the last pad byte */ ? { ok: true, text: "The chunk sizes add up to the size in the header." } : { ok: false, text: "The chunk sizes do not add up to the size in the header." };
  return part(form === "WAVE" ? "WAV audio" : `RIFF ${form}`, o, end, { check, children: kids, fields });
}
function jpeg(b: Uint8Array, o: number): Part {
  const r = reader(b, false), kids: Part[] = [], fields: Field[] = [];
  let p = o + 2;
  for (;;) {
    if (r.u8(p) !== 0xff) throw new RangeError("bad marker");
    const m = r.u8(p + 1), n = r.u16(p + 2);
    if (n < 2 || m < 0xc0) throw new RangeError("bad marker");
    if (m >= 0xc0 && m <= 0xc2) fields.push({ name: "Size", value: `${r.u16(p + 7)} × ${r.u16(p + 5)}`, at: p + 5, size: 4 });
    kids.push(part(m >= 0xe0 && m <= 0xef ? `APP${m - 0xe0}` : ({ 0xdb: "Quantisation table", 0xc4: "Huffman table", 0xda: "Scan header", 0xfe: "Comment" } as Record<number, string>)[m] ?? `Marker ${m.toString(16)}`, p, p + 2 + n));
    p += 2 + n;
    if (m === 0xda) break;
  }
  if (!fields.length) throw new RangeError("no frame header");
  let e = p;
  while (e + 1 < b.length && !(b[e] === 0xff && b[e + 1] === 0xd9)) e++;
  kids.push(part("Pixels", p, e, { note: "compressed" }));
  return part("JPEG image", o, Math.min(b.length, e + 2), { children: kids, fields });
}
function sqlite(b: Uint8Array, o: number): Part {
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
function wasm(b: Uint8Array, o: number): Part {
  const names = ["custom", "type", "import", "function", "table", "memory", "global", "export", "start", "element", "code", "data", "data count"], kids = [part("Header", o, o + 8)];
  let p = o + 8;
  while (p < b.length) {
    const id = b[p]; let n = 0, s = 0, q = p + 1;
    if (id > 12) break;
    for (;;) { const v = b[q++]; n |= (v & 127) << s; s += 7; if (!(v & 128)) break; if (s > 28) throw new RangeError("bad size"); }
    if (q + n > b.length) break;
    kids.push(part(names[id], p, q + n)); p = q + n;
  }
  return part("WebAssembly module", o, p, { children: kids });
}

type Rule = { magic: number[]; run: (b: Uint8Array, o: number, limit: number) => Part };
const ch = (s: string) => [...s].map((c) => c.charCodeAt(0));
const RULES: Rule[] = [
  { magic: [0x7f, ...ch("ELF")], run: elf }, { magic: [0x89, ...ch("PNG"), 13, 10, 26, 10], run: png }, { magic: [...ch("PK"), 3, 4], run: zip },
  { magic: [0x1f, 0x8b, 8], run: gzip }, { magic: ch("BM"), run: bmp }, { magic: ch("RIFF"), run: riff }, { magic: [0xff, 0xd8, 0xff], run: jpeg },
  { magic: ch("SQLite format 3\0"), run: sqlite }, { magic: [0, ...ch("asm"), 1, 0, 0, 0], run: wasm }, { magic: ch("MZ"), run: pe },
];

/** Finds every recognisable format at any offset. A match must parse, not merely share a signature. */
export function carve(b: Uint8Array, boundary: (at: number) => number): Part[] {
  const out: Part[] = [], first = new Map<number, Rule[]>();
  for (const r of RULES) first.set(r.magic[0], [...(first.get(r.magic[0]) ?? []), r]);
  for (let i = 0; i < b.length - 8 && out.length < 500; i++) {
    const rs = first.get(b[i]);
    if (!rs) continue;
    for (const r of rs) {
      if (!r.magic.every((m, k) => b[i + k] === m)) continue;
      try { const p = r.run(b, i, boundary(i)); if (p.end - p.start >= 24) { out.push(p); i = p.end - 1; break; } } catch { /* the signature was a coincidence */ }
    }
  }
  return out;
}
