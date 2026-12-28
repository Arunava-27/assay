import { inflateSync } from "../decode";
import { crc32 } from "../hash";
import type { Check, Field, Part } from "../types";
import { count, hex, part, reader, short } from "./read";

export function png(b: Uint8Array, o: number): Part {
  const r = reader(b, false), kids = [part("Signature", o, o + 8)], fields: Field[] = [];
  let p = o + 8, chunks = 0, bad = 0, cut = false;
  for (let type = ""; type !== "IEND";) {
    if (p + 8 > b.length) { cut = true; break; }
    const n = r.u32(p);
    type = r.s(p + 4, 4);
    if (!/^[A-Za-z]{4}$/.test(type) || (!chunks && type !== "IHDR")) throw new RangeError("bad chunk");
    if (p + 12 + n > b.length) { kids.push(part(type, p, b.length, { note: "cut short" })); p = b.length; cut = true; break; }
    if (type === "tEXt" || type === "zTXt" || type === "iTXt") { const t = pngText(b, type, p + 8, p + 8 + n); if (t) fields.push({ name: `Text: ${t[0]}`, value: t[1], at: p + 8, size: n }); }
    if (type === "IHDR") fields.push({ name: "Size", value: `${r.u32(p + 8)} × ${r.u32(p + 12)}`, at: p + 8, size: 8 }, { name: "Bit depth", value: String(r.u8(p + 16)), at: p + 16, size: 1 });
    chunks++;
    if (crc32(b, p + 4, p + 8 + n) !== r.u32(p + 8 + n)) bad++;
    kids.push(part(type, p, p + 12 + n, { note: ({ IHDR: "image header", IDAT: "compressed pixels", PLTE: "palette", IEND: "end", tEXt: "text" } as Record<string, string>)[type] }));
    p += 12 + n;
  }
  const idat = kids.filter((k) => k.name === "IDAT");
  if (idat.length === 1 && !cut) kids[kids.indexOf(idat[0])].children = [part("Pixel stream", idat[0].start + 8, idat[0].end - 4, { extract: { op: "inflate", format: "deflate", start: idat[0].start + 8, end: idat[0].end - 4 }, leaf: true, note: "zlib" })];
  const sums = bad ? `${bad} of ${chunks} chunk checksums do not match.` : "";
  const check: Check = cut ? { ok: false, text: `It is cut short: the bytes end before the image's end marker.${sums && ` ${sums}`}` }
    : bad ? { ok: false, text: `${sums} The image may be damaged or edited.` } : { ok: true, text: `All ${chunks} chunk checksums match.` };
  return part("PNG image", o, p, { check, children: kids, fields });
}

export function bmp(b: Uint8Array, o: number): Part {
  const r = reader(b, true), size = r.u32(o + 2), px = r.u32(o + 10), w = r.u32(o + 18), h = r.u32(o + 22) | 0, bits = r.u16(o + 28), packed = r.u32(o + 30);
  if (r.u32(o + 6) || px < 26 || px > size || !w || !h || ![1, 4, 8, 16, 24, 32].includes(bits)) throw new RangeError("not BMP");
  const stride = ((w * bits + 31) >> 5) << 2, end = Math.min(b.length, o + size), need = stride * Math.abs(h);
  const check: Check | undefined = o + size > b.length ? short(size, b.length - o) : packed ? undefined
    : size - px < need ? { ok: false, text: `The pixel data holds ${count(size - px)} bytes, but the width and height need ${count(need)}.` } : { ok: true, text: "The pixel data is the size the width and height need." };
  return part("BMP image", o, end, { check, children: [part("Headers", o, o + px), part("Pixels", o + px, end, { note: `${stride} bytes per row` })],
    fields: [{ name: "Size", value: `${w} × ${Math.abs(h)}`, at: o + 18, size: 8 }, { name: "Depth", value: `${bits}-bit`, at: o + 28, size: 2 }] });
}

export function riff(b: Uint8Array, o: number): Part {
  const r = reader(b, true), declared = o + 8 + r.u32(o + 4), end = Math.min(b.length, declared), form = r.s(o + 8, 4), kids = [part("RIFF header", o, o + 12)], fields: Field[] = [];
  if (!/^[A-Z0-9 ]{4}$/.test(form)) throw new RangeError("not RIFF");
  let p = o + 12;
  while (p + 8 <= end) {
    const id = r.s(p, 4), n = r.u32(p + 4);
    if (form === "WEBP") webp(id, p + 8, b, fields);
    if (id === "fmt ") fields.push({ name: "Channels", value: String(r.u16(p + 10)), at: p + 10, size: 2 }, { name: "Sample rate", value: `${r.u32(p + 12).toLocaleString("en")} Hz`, at: p + 12, size: 4 }, { name: "Bits", value: String(r.u16(p + 22)), at: p + 22, size: 2 });
    kids.push(part(id.trim(), p, Math.min(end, p + 8 + n), { note: id === "data" ? "samples" : undefined }));
    p += 8 + n + (n & 1);
  }
  const check: Check = declared > b.length ? short(declared - o, b.length - o)
    : p === declared || p === declared + 1 /* some writers leave out the last pad byte */ ? { ok: true, text: "The chunk sizes add up to the size in the header." } : { ok: false, text: "The chunk sizes do not add up to the size in the header." };
  return part(form === "WAVE" ? "WAV audio" : form === "WEBP" ? "WebP image" : `RIFF ${form}`, o, end, { check, children: kids, fields });
}

export function jpeg(b: Uint8Array, o: number): Part {
  const r = reader(b, false), kids: Part[] = [], fields: Field[] = [];
  let p = o + 2;
  for (;;) {
    if (r.u8(p) !== 0xff) throw new RangeError("bad marker");
    const m = r.u8(p + 1), n = r.u16(p + 2);
    if (n < 2 || m < 0xc0) throw new RangeError("bad marker");
    if (m >= 0xc0 && m <= 0xc2) fields.push({ name: "Size", value: `${r.u16(p + 7)} × ${r.u16(p + 5)}`, at: p + 5, size: 4 });
    if (m === 0xe1 && r.s(p + 4, 6) === "Exif\0\0") { try { fields.push(...exif(b, p + 10, p + 2 + n)); } catch { /* unreadable EXIF leaves the picture readable */ } }
    kids.push(part(m >= 0xe0 && m <= 0xef ? `APP${m - 0xe0}` : ({ 0xdb: "Quantisation table", 0xc4: "Huffman table", 0xda: "Scan header", 0xfe: "Comment" } as Record<number, string>)[m] ?? `Marker ${m.toString(16)}`, p, p + 2 + n));
    p += 2 + n;
    if (m === 0xda) break;
  }
  if (!fields.length) throw new RangeError("no frame header");
  let e = p;
  while (e + 1 < b.length && !(b[e] === 0xff && b[e + 1] === 0xd9)) e++;
  kids.push(part("Pixels", p, e, { note: "compressed" }));
  const check: Check = e + 1 < b.length ? { ok: true, text: "It ends with an end-of-image marker." } : { ok: false, text: "It is cut short: there is no end-of-image marker." };
  return part("JPEG image", o, Math.min(b.length, e + 2), { check, children: kids, fields });
}

/** WebP keeps its picture size in the first image chunk, in a different layout for each encoding. */
function webp(id: string, d: number, b: Uint8Array, fields: Field[]) {
  if (fields.length || d + 10 > b.length) return;
  const u24 = (q: number) => b[q] | (b[q + 1] << 8) | (b[q + 2] << 16), at = (w: number, h: number, kind: string) => fields.push({ name: "Size", value: `${w} × ${h}`, at: d, size: 10 }, { name: "Encoding", value: kind });
  if (id === "VP8L" && b[d] === 0x2f) { const v = (b[d + 1] | (b[d + 2] << 8) | (b[d + 3] << 16) | (b[d + 4] << 24)) >>> 0; at((v & 0x3fff) + 1, ((v >>> 14) & 0x3fff) + 1, "Lossless"); }
  else if (id === "VP8 " && b[d + 3] === 0x9d && b[d + 4] === 0x01 && b[d + 5] === 0x2a) at((b[d + 6] | (b[d + 7] << 8)) & 0x3fff, (b[d + 8] | (b[d + 9] << 8)) & 0x3fff, "Lossy");
  else if (id === "VP8X") at(u24(d + 4) + 1, u24(d + 7) + 1, "Extended");
}

export function gif(b: Uint8Array, o: number): Part {
  const r = reader(b, true), w = r.u16(o + 6), h = r.u16(o + 8), flags = r.u8(o + 10), kids: Part[] = [];
  if (!w || !h) throw new RangeError("not GIF");
  let p = o + 13 + (flags & 0x80 ? 3 << ((flags & 7) + 1) : 0), frames = 0, cut = false, done = false;
  kids.push(part("Header", o, Math.min(p, b.length)));
  // Image data and extensions are runs of sub-blocks, each led by its length, ending with a zero-length block.
  const blocks = (q: number) => { for (;;) { if (q >= b.length) { cut = true; return b.length; } const n = b[q]; q += 1 + n; if (!n) return q; } };
  const EXT: Record<number, string> = { 0xf9: "Graphic control", 0xff: "Application extension", 0xfe: "Comment", 0x01: "Plain text" };
  while (!done && !cut) {
    if (p >= b.length) { cut = true; break; }
    const s = p, t = b[p];
    if (t === 0x3b) { kids.push(part("Trailer", p, p + 1)); p++; done = true; }
    else if (t === 0x21 && p + 2 <= b.length) { p = blocks(p + 2); kids.push(part(EXT[b[s + 1]] ?? "Extension", s, p)); }
    else if (t === 0x2c) {
      if (p + 11 > b.length) { cut = true; break; }
      const lf = b[p + 9];
      p = blocks(p + 11 + (lf & 0x80 ? 3 << ((lf & 7) + 1) : 0)); frames++;
      kids.push(part(`Frame ${frames}`, s, p, { note: "image data" }));
    } else if (frames) break;
    else throw new RangeError("bad GIF block");
  }
  const check: Check = cut ? { ok: false, text: "It is cut short: the bytes end before the trailer." } : done ? { ok: true, text: "Every block parses, and it ends with the trailer." } : { ok: false, text: `An unknown block at ${hex(p)} stops it before the trailer.` };
  return part("GIF image", o, p, { check, children: kids, fields: [{ name: "Size", value: `${w} × ${h}`, at: o + 6, size: 4 }, { name: "Frames", value: String(frames) }] });
}

export function tiff(b: Uint8Array, o: number): Part {
  const le = b[o] === 0x49, r = reader(b, le), width: Record<number, number> = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8 }, seen = new Set<number>(), kids: Part[] = [part("Header", o, o + 8)];
  let ifd = r.u32(o + 4), end = o + 8, w = 0, h = 0, pages = 0, strips: number[] = [], counts: number[] = [];
  while (ifd && !seen.has(ifd) && pages < 64) {
    seen.add(ifd);
    const q = o + ifd, n = r.u16(q);
    if (n > 1000) throw new RangeError("bad IFD");
    for (let i = 0; i < n; i++) {
      const e = q + 2 + i * 12, tag = r.u16(e), type = r.u16(e + 2), num = r.u32(e + 4), bytes = (width[type] ?? 1) * num, at = bytes > 4 ? o + r.u32(e + 8) : e + 8;
      if (bytes > 4) end = Math.max(end, at + bytes);
      const val = (k: number) => (type === 3 ? r.u16(at + k * 2) : r.u32(at + k * 4));
      if (pages) continue;
      if (tag === 256) w = val(0); else if (tag === 257) h = val(0);
      else if (tag === 273) strips = Array.from({ length: num }, (_, k) => val(k)); else if (tag === 279) counts = Array.from({ length: num }, (_, k) => val(k));
    }
    kids.push(part(`Image directory ${pages + 1}`, q, q + 6 + n * 12));
    end = Math.max(end, q + 6 + n * 12); pages++; ifd = r.u32(q + 2 + n * 12);
  }
  if (!w || !h) throw new RangeError("no TIFF size");
  let outside = 0;
  strips.forEach((s, k) => { const e = o + s + (counts[k] ?? 0); end = Math.max(end, e); if (e > b.length) outside++; });
  const check: Check = outside ? { ok: false, text: `It is cut short: ${outside} of ${strips.length} strips run past the end of the bytes.` } : { ok: true, text: `All ${strips.length} strips lie inside the file.` };
  return part("TIFF image", o, Math.min(end, b.length), { check, children: kids, fields: [{ name: "Size", value: `${w} × ${h}` }, { name: "Byte order", value: le ? "Little endian" : "Big endian" }, { name: "Pages", value: String(pages) }] });
}

const KBPS = { 1: [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320], 2: [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160] };
const RATES: Record<number, number[]> = { 3: [44100, 48000, 32000], 2: [22050, 24000, 16000], 0: [11025, 12000, 8000] };
/** One MPEG audio layer III frame header, or null. */
function frame(b: Uint8Array, p: number) {
  if (p + 4 > b.length || b[p] !== 0xff || (b[p + 1] & 0xe0) !== 0xe0) return null;
  const ver = (b[p + 1] >> 3) & 3, layer = (b[p + 1] >> 1) & 3, bi = b[p + 2] >> 4, si = (b[p + 2] >> 2) & 3, pad = (b[p + 2] >> 1) & 1;
  if (ver === 1 || layer !== 1 || !bi || bi === 15 || si === 3) return null;
  const kbps = KBPS[ver === 3 ? 1 : 2][bi], rate = RATES[ver][si], len = Math.floor(((ver === 3 ? 144 : 72) * kbps * 1000) / rate) + pad;
  return { len, kbps, rate, samples: ver === 3 ? 1152 : 576, ver };
}
export function mp3(b: Uint8Array, o: number): Part {
  const kids: Part[] = [], fields: Field[] = [];
  let p = o, title = "";
  if (b[o] === 0x49) {
    const ver = b[o + 3], tag = o + 10 + ((b[o + 6] << 21) | (b[o + 7] << 14) | (b[o + 8] << 7) | b[o + 9]);
    if (ver < 2 || ver > 4 || tag > b.length) throw new RangeError("bad ID3");
    for (let q = o + 10; q + 10 <= tag && b[q];) {
      const id = String.fromCharCode(...b.subarray(q, q + 4)), raw = (b[q + 4] << 24) | (b[q + 5] << 16) | (b[q + 6] << 8) | b[q + 7];
      const n = ver === 4 ? (b[q + 4] << 21) | (b[q + 5] << 14) | (b[q + 6] << 7) | b[q + 7] : raw >>> 0;
      if (id === "TIT2" && n > 1) title = new TextDecoder(b[q + 10] === 1 || b[q + 10] === 2 ? "utf-16" : b[q + 10] === 3 ? "utf-8" : "latin1").decode(b.subarray(q + 11, Math.min(tag, q + 10 + n))).replace(/\0+$/, "");
      q += 10 + n;
    }
    kids.push(part("ID3 tag", o, tag)); p = tag;
  }
  const first = frame(b, p);
  if (!first) throw new RangeError("no MPEG frame");
  let frames = 0, cut = false;
  const s = p;
  for (let f: ReturnType<typeof frame> = first; f; f = frame(b, p)) { if (p + f.len > b.length) { cut = true; p = b.length; break; } p += f.len; frames++; }
  if (frames < 2 && !cut) throw new RangeError("too few frames");
  kids.push(part("Audio frames", s, p, { note: `${frames} frames` }));
  if (b[p] === 0x54 && b[p + 1] === 0x41 && b[p + 2] === 0x47 && p + 128 <= b.length) { kids.push(part("ID3v1 tag", p, p + 128)); p += 128; }
  const check: Check | undefined = cut ? { ok: false, text: "It is cut short: the last frame runs past the end of the bytes." } : p === b.length ? { ok: true, text: "The frames run to the end of the file without a break." } : undefined;
  fields.push({ name: "Version", value: `MPEG-${first.ver === 3 ? "1" : first.ver === 2 ? "2" : "2.5"} layer III` }, { name: "Bitrate", value: `${first.kbps} kbit/s` }, { name: "Sample rate", value: `${count(first.rate)} Hz` }, { name: "Frames", value: String(frames) }, { name: "Duration", value: `${((frames * first.samples) / first.rate).toFixed(1)} s` });
  if (title) fields.push({ name: "Title", value: title });
  return part("MP3 audio", o, p, { check, children: kids, fields });
}

export function flac(b: Uint8Array, o: number, limit: number): Part {
  const r = reader(b, false), names = ["Stream info", "Padding", "Application", "Seek table", "Comments", "Cue sheet", "Picture"], kids = [part("Signature", o, o + 4)], fields: Field[] = [];
  let p = o + 4, last = false, cut = false;
  while (!last) {
    if (p + 4 > b.length) { cut = true; break; }
    const type = b[p] & 0x7f, len = (b[p + 1] << 16) | (b[p + 2] << 8) | b[p + 3];
    last = !!(b[p] & 0x80);
    if (type === 127 || (kids.length === 1 && type !== 0) || kids.length > 128) throw new RangeError("bad FLAC block");
    if (p + 4 + len > b.length) { cut = true; break; }
    const q = p + 4;
    if (type === 0) {
      const rate = (b[q + 10] << 12) | (b[q + 11] << 4) | (b[q + 12] >> 4), samples = (b[q + 13] & 15) * 2 ** 32 + r.u32(q + 14);
      if (!rate) throw new RangeError("no sample rate");
      fields.push({ name: "Sample rate", value: `${count(rate)} Hz`, at: q + 10, size: 3 }, { name: "Channels", value: String(((b[q + 12] >> 1) & 7) + 1) }, { name: "Bits", value: String((((b[q + 12] & 1) << 4) | (b[q + 13] >> 4)) + 1) }, { name: "Duration", value: `${(samples / rate).toFixed(1)} s` });
    }
    if (type === 4) {
      const le = reader(b, true), vendor = le.u32(q), n = le.u32(q + 4 + vendor);
      for (let c = q + 8 + vendor, k = 0; k < n && c + 4 <= q + len; k++) { const m = le.u32(c), t = new TextDecoder().decode(b.subarray(c + 4, c + 4 + m)); if (/^title=/i.test(t)) fields.push({ name: "Title", value: t.slice(6) }); c += 4 + m; }
    }
    kids.push(part(names[type] ?? `Block type ${type}`, p, q + len)); p = q + len;
  }
  const end = cut ? b.length : o === 0 ? b.length : Math.max(p, limit);
  if (!cut) kids.push(part("Audio frames", p, end));
  return part("FLAC audio", o, end, { check: cut ? { ok: false, text: "It is cut short inside its metadata." } : { ok: true, text: "The metadata blocks parse through to the last metadata block." }, children: kids, fields });
}

const BRAND: Record<string, string> = { "qt  ": "QuickTime movie", "M4A ": "MPEG-4 audio", heic: "HEIF image", heix: "HEIF image", mif1: "HEIF image", avif: "AVIF image", "3gp4": "3GP video", "3gp5": "3GP video" };
const CONTAINERS = new Set(["moov", "trak", "mdia", "minf", "stbl", "dinf", "edts", "udta", "mvex", "moof", "traf", "sinf", "schi", "meta", "ilst"]);
const KIND: Record<string, string> = { vide: "video", soun: "audio", text: "subtitles", sbtl: "subtitles", subt: "subtitles", hint: "hint", meta: "metadata" };
const BOX_NOTE: Record<string, string> = { ftyp: "file type", moov: "movie header", mdat: "media data", free: "free space", skip: "free space", mvhd: "movie times", tkhd: "track header", mdhd: "media times", hdlr: "handler", stsd: "sample formats", stsz: "sample sizes", stco: "chunk offsets", co64: "chunk offsets", stsc: "samples per chunk", stts: "sample times", udta: "user data", ilst: "metadata list" };
/** Boxes the MP4 and QuickTime standards define at the top level and directly inside moov. Anything else there is somebody's own. */
const STANDARD = new Set(["ftyp", "moov", "mdat", "free", "skip", "wide", "uuid", "pdin", "moof", "mfra", "meta", "sidx", "styp", "ssix", "prft", "emsg", "udta", "pnot", "mvhd", "trak", "mvex", "iods", "ipmc", "ctab", "clip", "cmov", "rmra", "prfl"]);
const META: Record<string, string> = { "\xa9nam": "Title", "\xa9cmt": "Comment", "\xa9too": "Encoder", "\xa9ART": "Artist", "\xa9day": "Date", desc: "Description", "\xa9des": "Description", "\xa9alb": "Album" };
/** MP4 and QuickTime: a tree of boxes. Tracks are found by their headers and sample tables, so each can be extracted; a subtitle
 *  track as its text. Free boxes that hold anything but zeros are marked, because players skip them. */
export function mp4(b: Uint8Array, o: number): Part {
  const r = reader(b, false), first = r.u32(o), brand = r.s(o + 8, 4), fields: Field[] = [], meta: Field[] = [];
  if (first < 16 || first > 512) throw new RangeError("bad ftyp");
  let cut = false, duration = "", tracks = 0;
  const used: [number, number][] = [];
  const walk = (from: number, to: number, depth: number): [Part[], number] => {
    const out: Part[] = [];
    let p = from;
    while (p + 8 <= to) {
      let len = r.u32(p), head = 8;
      const type = r.s(p + 4, 4);
      if (!/^[A-Za-z0-9 \xa9_-]{4}$/.test(type)) break;
      if (len === 1) { len = r.u64(p + 8); head = 16; } else if (len === 0) len = to - p;
      if (len < head) break;
      if (p + len > to) { if (!depth) { out.push(part(type, p, b.length, { note: "cut short" })); cut = true; p = b.length; } break; }
      const inner = p + head + (type === "meta" && r.u32(p + head + 4) !== 0x68646c72 ? 4 : 0), kids = depth < 8 && CONTAINERS.has(type) ? walk(inner, p + len, depth + 1)[0] : undefined;
      const box = part(type, p, p + len, { note: BOX_NOTE[type], children: kids });
      if (type === "mvhd") { const v1 = b[p + 8] === 1, scale = r.u32(p + (v1 ? 28 : 20)), d = v1 ? r.u64(p + 32) : r.u32(p + 24); if (scale) duration = `${(d / scale).toFixed(1)} s`; }
      if ((type === "free" || type === "skip") && b.subarray(p + head, p + len).some((x) => x)) Object.assign(box, { note: "holds data", extract: { op: "cut", start: p + head, end: p + len } });
      if (depth && META[type]) { const d = kids?.find((k) => k.name === "data") ?? (b[p + 8 + 4] !== undefined && r.s(p + 12, 4) === "data" ? part("data", p + 8, p + len) : undefined); if (d) meta.push({ name: META[type], value: new TextDecoder().decode(b.subarray(d.start + 16, d.end)).replace(/\0+$/, "").slice(0, 300), at: d.start + 16, size: d.end - d.start - 16 }); }
      if (type === "trak") track(box);
      if (depth <= 1 && !STANDARD.has(type) && (depth === 0 || r.s(from - 4, 4) === "moov")) box.note = "not in any standard";
      out.push(box);
      p += len;
      if (out.length > 4000) break;
    }
    return [out, p];
  };
  /** Reads a track's kind, codec, size and samples, and makes it extractable: its samples, joined, or for subtitles their text. */
  const track = (t: Part) => {
    const find = (ps: Part[] | undefined, path: string[]): Part | undefined => { const x = ps?.find((k) => k.name === path[0]); return path.length > 1 ? find(x?.children, path.slice(1)) : x; };
    const hdlr = find(t.children, ["mdia", "hdlr"]), mdhd = find(t.children, ["mdia", "mdhd"]), stbl = find(t.children, ["mdia", "minf", "stbl"]), stsd = find(stbl?.children, ["stsd"]), tkhd = find(t.children, ["tkhd"]);
    const kind = hdlr ? KIND[r.s(hdlr.start + 16, 4)] ?? r.s(hdlr.start + 16, 4) : "track", codec = stsd ? r.s(stsd.start + 20, 4) : "?", n = ++tracks, bits = [`${kind[0].toUpperCase()}${kind.slice(1)}`, codec.trim()];
    if (kind === "video" && tkhd) bits.push(`${r.u32(tkhd.end - 8) >>> 16} × ${r.u32(tkhd.end - 4) >>> 16}`);
    if (kind === "audio" && stsd) bits.push(`${count(r.u32(stsd.start + 48) >>> 16)} Hz`);
    if (mdhd) { const v1 = b[mdhd.start + 8] === 1, scale = r.u32(mdhd.start + (v1 ? 28 : 20)), d = v1 ? r.u64(mdhd.start + 32) : r.u32(mdhd.start + 24); if (scale) bits.push(`${(d / scale).toFixed(1)} s`); }
    // Samples: sizes from stsz, chunk offsets from stco or co64, and how many samples each chunk holds from stsc.
    const stsz = find(stbl?.children, ["stsz"]), stco = find(stbl?.children, ["stco"]) ?? find(stbl?.children, ["co64"]), stsc = find(stbl?.children, ["stsc"]), ranges: [number, number][] = [];
    if (stsz && stco && stsc) {
      const fixed = r.u32(stsz.start + 12), count_ = Math.min(r.u32(stsz.start + 16), 200_000), wide = stco.name === "co64", chunks = Math.min(r.u32(stco.start + 12), 200_000), runs = Math.min(r.u32(stsc.start + 12), 200_000);
      let sample = 0;
      for (let k = 0; k < runs && sample < count_; k++) {
        const e = stsc.start + 16 + k * 12, firstChunk = r.u32(e), per = r.u32(e + 4), until = k + 1 < runs ? r.u32(e + 12) : chunks + 1;
        for (let c = firstChunk; c < until && sample < count_; c++) {
          let at = o + (wide ? r.u64(stco.start + 16 + (c - 1) * 8) : r.u32(stco.start + 16 + (c - 1) * 4));
          for (let s0 = 0; s0 < per && sample < count_; s0++, sample++) { const size = fixed || r.u32(stsz.start + 20 + sample * 4); if (at + size <= b.length) ranges.push([at, at + size]); at += size; }
        }
      }
    }
    const text = kind === "subtitles" && codec === "tx3g", spans = text ? ranges.filter(([s0, e0]) => e0 - s0 >= 2).map(([s0]) => [s0 + 2, s0 + 2 + r.u16(s0)] as [number, number]).filter(([s0, e0]) => e0 > s0) : ranges;
    used.push(...ranges);
    Object.assign(t, { name: `Track ${n} (${kind})`, note: `trak box, ${ranges.length} samples`, ...(spans.length ? { extract: { op: "samples", ranges: spans, sep: text ? [10] : undefined, start: spans[0][0], end: spans.at(-1)![1] }, leaf: !text } : {}) });
    fields.push({ name: `Track ${n}`, value: bits.join(", "), at: t.start, size: t.end - t.start });
  };
  const [kids, p] = walk(o, b.length, 0);
  // Bytes in mdat that no sample table points to are never played. Checked only when the tables account for most of it,
  // since fragmented files keep their tables elsewhere.
  for (const m of kids.filter((k) => k.name === "mdat")) {
    const head = r.u32(m.start) === 1 ? 16 : 8, inside = used.filter(([s0, e0]) => s0 >= m.start && e0 <= m.end).sort((x, y) => x[0] - y[0]), gaps: Part[] = [];
    if (inside.reduce((t, [s0, e0]) => t + e0 - s0, 0) < (m.end - m.start) * 0.5) continue;
    let at = m.start + head;
    for (const [s0, e0] of [...inside, [m.end, m.end] as [number, number]]) { if (s0 - at >= 4 && gaps.length < 50) gaps.push(part("Unused bytes", at, s0, { note: "no track uses these", extract: { op: "cut", start: at, end: s0 } })); at = Math.max(at, e0); }
    if (gaps.length) m.children = gaps;
  }
  if (kids[0]?.name !== "ftyp") throw new RangeError("no ftyp");
  const check: Check | undefined = cut ? { ok: false, text: "It is cut short: the last box runs past the end of the bytes." } : p === b.length ? { ok: true, text: "The box sizes add up to the end of the file." } : undefined;
  return part(BRAND[brand] ?? "MP4 video", o, p, { check, children: kids, fields: [{ name: "Brand", value: brand.trim(), at: o + 8, size: 4 }, ...(duration ? [{ name: "Duration", value: duration }] : []), ...fields, ...meta] });
}

/** Matroska and WebM are EBML: every element is an ID and a size, both variable-length integers. */
export function mkv(b: Uint8Array, o: number, limit: number): Part {
  const id = (p: number): [number, number] => { const f = b[p], n = f >= 0x80 ? 1 : f >= 0x40 ? 2 : f >= 0x20 ? 3 : f >= 0x10 ? 4 : 0; if (!n || p + n > b.length) throw new RangeError("bad id"); let v = 0; for (let i = 0; i < n; i++) v = v * 256 + b[p + i]; return [v, n]; };
  const len = (p: number): [number, number] => {
    const f = b[p]; let n = 1, m = 0x80;
    while (n <= 8 && !(f & m)) { n++; m >>= 1; }
    if (n > 8 || p + n > b.length) throw new RangeError("bad size");
    let v = f & (m - 1), all = v === m - 1;
    for (let i = 1; i < n; i++) { v = v * 256 + b[p + i]; all &&= b[p + i] === 255; }
    return [all ? -1 : v, n];
  };
  const [, a] = id(o), [hs, c] = len(o + a), body = o + a + c, kids = [part("EBML header", o, body + hs)];
  let doc = "", version = "";
  for (let p = body; p < body + hs;) { const [e, x] = id(p), [n, y] = len(p + x), v = p + x + y; if (e === 0x4282) doc = String.fromCharCode(...b.subarray(v, v + n)).replace(/\0+$/, ""); if (e === 0x4287) version = String(b[v + n - 1]); p = v + n; }
  if (!doc) throw new RangeError("no DocType");
  const s = body + hs, [seg, x] = id(s), [n, y] = len(s + x);
  if (seg !== 0x18538067) throw new RangeError("no segment");
  const want = n < 0 ? (o === 0 ? b.length : limit) : s + x + y + n, end = Math.min(want, b.length);
  kids.push(part("Segment", s, end, { note: n < 0 ? "size not stated" : undefined }));
  const check: Check = want > b.length ? short(want - o, b.length - o) : { ok: true, text: "The element sizes add up to the end of the segment." };
  return part(doc === "webm" ? "WebM video" : "Matroska video", o, end, { check, children: kids, fields: [{ name: "Document type", value: doc }, ...(version ? [{ name: "Version", value: version }] : [])] });
}

/** A PNG text chunk: Latin-1 in tEXt, compressed in zTXt, UTF-8 and maybe compressed in iTXt. */
function pngText(b: Uint8Array, type: string, s: number, e: number): [string, string] | null {
  const z = b.indexOf(0, s);
  if (z < 0 || z >= e) return null;
  const key = String.fromCharCode(...b.subarray(s, z)), latin = new TextDecoder("latin1"), clip = (t: string) => t.slice(0, 500);
  try {
    if (type === "tEXt") return [key, clip(latin.decode(b.subarray(z + 1, e)))];
    if (type === "zTXt") return [key, clip(latin.decode(inflateSync(b.subarray(z + 2, e), "deflate", 1 << 20)))];
    const packed = b[z + 1], lang = b.indexOf(0, z + 3), trans = b.indexOf(0, lang + 1), body = b.subarray(trans + 1, e);
    return [key, clip(new TextDecoder().decode(packed ? inflateSync(body, "deflate", 1 << 20) : body))];
  } catch { return [key, "(could not be read)"]; }
}

/** The EXIF tags that matter in an investigation: camera, software, when, and where. t is the start of its TIFF block. */
function exif(b: Uint8Array, t: number, end: number): Field[] {
  const le = b[t] === 0x49, d = new DataView(b.buffer, b.byteOffset, b.byteLength), u16 = (o: number) => d.getUint16(t + o, le), u32 = (o: number) => d.getUint32(t + o, le);
  const ifd = (o: number) => {
    const tags = new Map<number, { type: number; n: number; at: number }>();
    if (!o || t + o + 2 > end) return tags;
    for (let i = 0, c = u16(o); i < c && i < 200; i++) { const e = o + 2 + i * 12, type = u16(e + 2), n = u32(e + 4), size = n * ({ 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 10: 8 } as Record<number, number>)[type]!; tags.set(u16(e), { type, n, at: size > 4 ? u32(e + 8) : e + 8 }); }
    return tags;
  };
  const text = (m: Map<number, { type: number; n: number; at: number }>, k: number) => { const x = m.get(k); return x && x.type === 2 ? String.fromCharCode(...b.subarray(t + x.at, t + x.at + x.n)).replace(/\0.*$/s, "").trim() : ""; };
  const angle = (m: Map<number, { type: number; n: number; at: number }>, k: number) => { const x = m.get(k); if (!x || x.type !== 5 || x.n < 3) return NaN; let v = 0; for (let i = 0; i < 3; i++) v += u32(x.at + i * 8) / (u32(x.at + i * 8 + 4) || 1) / 60 ** i; return v; };
  const top = ifd(u32(4)), sub = ifd(top.get(0x8769) ? u32(top.get(0x8769)!.at) : 0), gps = ifd(top.get(0x8825) ? u32(top.get(0x8825)!.at) : 0), out: Field[] = [];
  const camera = `${text(top, 0x010f)} ${text(top, 0x0110)}`.trim(), when = text(sub, 0x9003) || text(top, 0x0132), lat = angle(gps, 2), lon = angle(gps, 4);
  if (camera) out.push({ name: "Camera", value: camera });
  if (text(top, 0x0131)) out.push({ name: "Software", value: text(top, 0x0131) });
  if (when) out.push({ name: "Taken", value: when.replace(/^(\d{4}):(\d\d):(\d\d)/, "$1-$2-$3") });
  if (!isNaN(lat) && !isNaN(lon)) out.push({ name: "GPS", value: `${(text(gps, 1) === "S" ? -lat : lat).toFixed(4)}, ${(text(gps, 3) === "W" ? -lon : lon).toFixed(4)}` });
  return out;
}
