import { adler32, md5, sha1 } from "../hash";
import type { Check, Field, Mapping, Part, Program } from "../types";
import * as units from "../units";
import { stamp } from "../units";
import { count, hex, part, reader, short } from "./read";

export function elf(b: Uint8Array, o: number): Part {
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

const SUBSYSTEM: Record<number, string> = { 1: "Native", 2: "Windows GUI", 3: "Console", 9: "Windows CE", 10: "EFI application", 11: "EFI boot driver", 12: "EFI runtime driver", 14: "Xbox", 16: "Boot application" };
const RESOURCE: Record<string, string> = { 1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING", 9: "ACCELERATOR", 10: "RCDATA", 11: "MESSAGETABLE", 12: "GROUP_CURSOR", 14: "GROUP_ICON", 16: "VERSION", 24: "MANIFEST" };
const ORDINARY = new Set(["CURSOR", "BITMAP", "ICON", "MENU", "DIALOG", "STRING", "ACCELERATOR", "MESSAGETABLE", "GROUP_CURSOR", "GROUP_ICON", "VERSION", "MANIFEST"]);
/** Windows PE: headers, sections, and the data directories that say what the program imports, exports, carries and runs first. */
export function pe(b: Uint8Array, o: number): Part {
  const r = reader(b, true), p = o + r.u32(o + 60);
  if (r.s(p, 4) !== "PE\0\0") throw new RangeError("no PE header");
  const m = r.u16(p + 4), n = r.u16(p + 6), optSize = r.u16(p + 20), chars = r.u16(p + 22), opt = p + 24, magic = optSize >= 2 ? r.u16(opt) : 0, plus = magic === 0x20b;
  const base = plus ? r.u64(opt + 24) : magic === 0x10b ? r.u32(opt + 28) : 0, entryRva = optSize >= 20 ? r.u32(opt + 16) : 0, subsystem = optSize >= 70 ? r.u16(opt + 68) : 0;
  const dirAt = opt + (plus ? 112 : 96), ndirs = optSize >= (plus ? 112 : 96) ? Math.min(16, r.u32(opt + (plus ? 108 : 92))) : 0;
  const dir = (i: number): [number, number] => (i < ndirs && dirAt + i * 8 + 8 <= opt + optSize ? [r.u32(dirAt + i * 8), r.u32(dirAt + i * 8 + 4)] : [0, 0]);
  const head = opt + optSize + n * 40, kids = [part("DOS header and stub", o, p), part("PE headers", p, head)], maps: Mapping[] = [], sections: Program["sections"] = [];
  let end = head, outside = 0;
  for (let i = 0; i < n; i++) {
    const s = opt + optSize + i * 40, name = r.z(s, 8), vsize = r.u32(s + 8), va = r.u32(s + 12), len = r.u32(s + 16), at = o + r.u32(s + 20), flags = r.u32(s + 36);
    sections.push({ name, offset: at, size: len, vsize, addr: base + va, write: !!(flags & 0x80000000), exec: !!(flags & 0x20000000) });
    if (!len) continue;
    if (at + len > b.length) outside++;
    kids.push(part(name, at, Math.min(b.length, at + len), { note: flags & 0x20000000 ? "executable" : flags & 0x80000000 ? "writable" : undefined }));
    end = Math.max(end, at + len);
    if (at < b.length) maps.push({ name, offset: at, addr: base + va, size: Math.min(len, b.length - at) });
  }
  const off = (rva: number) => { const x = sections.find((y) => rva >= y.addr - base && rva < y.addr - base + Math.max(y.vsize, y.size)); return x ? (rva - (x.addr - base) < x.size ? x.offset + rva - (x.addr - base) : -1) : rva < head - o ? o + rva : -1; };
  const name = (rva: number, max = 256) => { const at = off(rva); return at < 0 ? "" : r.z(at, max); }, word = (at: number) => (plus ? r.u64(at) : r.u32(at));
  const program: Program = { imports: [], exports: [], resources: [], tls: [], sections };
  // Each failure below loses one table, not the program.
  try {
    const [irva] = dir(1);
    for (let d = off(irva); irva && d >= 0 && d + 20 <= b.length && program.imports.length < 256; d += 20) {
      if (!r.u32(d) && !r.u32(d + 12) && !r.u32(d + 16)) break; // the all-zero descriptor that ends the table
      const lookup = r.u32(d) || r.u32(d + 16), lib = name(r.u32(d + 12));
      const names: string[] = [];
      for (let t = off(lookup); t >= 0 && names.length < 4096; t += plus ? 8 : 4) {
        const v = word(t);
        if (!v) break;
        names.push((plus ? v >= 2 ** 63 : v >= 2 ** 31) ? `#${v % 65536}` : name((v % 2 ** 31) + 2));
      }
      program.imports.push({ lib, names });
    }
  } catch { /* a damaged import table */ }
  try {
    const e = off(dir(0)[0]);
    if (dir(0)[0] && e >= 0) for (let k = 0, c = Math.min(r.u32(e + 24), 65536), at = off(r.u32(e + 32)); k < c && at >= 0; k++) program.exports.push(name(r.u32(at + k * 4)));
  } catch { /* a damaged export table */ }
  try {
    const root = off(dir(2)[0]);
    const walk = (d: number, path: string[]) => {
      for (let k = 0, c = Math.min(r.u16(d + 12) + r.u16(d + 14), 512); k < c && program.resources.length < 2000; k++) {
        const e = d + 16 + k * 8, id = r.u32(e), to = r.u32(e + 4);
        const label = id & 0x80000000 ? new TextDecoder("utf-16le").decode(b.subarray(root + (id & 0x7fffffff) + 2, root + (id & 0x7fffffff) + 2 + r.u16(root + (id & 0x7fffffff)) * 2)) : String(id);
        if (to & 0x80000000) { if (path.length < 2) walk(root + (to & 0x7fffffff), [...path, label]); continue; }
        const at = off(r.u32(root + to)), size = r.u32(root + to + 4);
        if (at >= 0) program.resources.push({ type: RESOURCE[path[0]] ?? path[0] ?? label, name: path[1] ?? label, lang: Number(label) || 0, offset: at, size });
      }
    };
    if (dir(2)[0] && root >= 0) walk(root, []);
  } catch { /* a damaged resource tree */ }
  try {
    const t = off(dir(9)[0]);
    if (dir(9)[0] && t >= 0) for (let c = off(word(t + (plus ? 24 : 12)) - base); c >= 0 && program.tls.length < 64; c += plus ? 8 : 4) { const v = word(c); if (!v) break; program.tls.push(v); }
  } catch { /* a damaged TLS directory */ }
  const home = sections.find((x) => entryRva >= x.addr - base && entryRva < x.addr - base + Math.max(x.vsize, x.size));
  if (entryRva) program.entry = { addr: base + entryRva, offset: off(entryRva), section: home?.name ?? "headers" };
  for (const x of program.resources) kids.push(part(`${x.type} ${x.name}`, x.offset, Math.min(b.length, x.offset + x.size), { note: "resource", extract: { op: "cut", start: x.offset, end: Math.min(b.length, x.offset + x.size) }, leaf: ORDINARY.has(x.type) }));
  const [sigAt, sigLen] = dir(4);
  if (sigLen) end = Math.max(end, o + sigAt + sigLen);
  const listed = program.imports.flatMap((x) => x.names.map((f) => `${x.lib.toLowerCase().replace(/\.(dll|ocx|sys)$/, "")}.${f.startsWith("#") ? `ord${f.slice(1)}` : f.toLowerCase()}`));
  kids.sort((x, y) => x.start - y.start);
  const check: Check = outside ? short(end - o, b.length - o) : { ok: true, text: `All ${sections.length} sections lie inside the file.` };
  return part("Windows executable", o, Math.min(end, b.length), { check, maps, program, children: kids, fields: [
    { name: "Machine", value: ({ 0x14c: "x86", 0x8664: "x86-64", 0xaa64: "ARM64", 0x1c0: "ARM", 0x1c4: "ARM" } as Record<number, string>)[m] ?? hex(m), at: p + 4, size: 2 },
    { name: "Kind", value: chars & 0x2000 ? "DLL" : "Program" }, { name: "Subsystem", value: SUBSYSTEM[subsystem] ?? String(subsystem) },
    { name: "Built", value: stamp(r.u32(p + 8)), at: p + 8, size: 4 },
    ...(program.entry ? [{ name: "Entry point", value: hex(program.entry.addr), at: opt + 16, size: 4 }, { name: "Entry section", value: program.entry.section }] : []),
    { name: "Imports", value: `${listed.length} from ${program.imports.length} libraries` }, { name: "Exports", value: String(program.exports.length) }, { name: "TLS callbacks", value: String(program.tls.length) },
    { name: "Signature", value: sigLen ? `Present at ${units.hex(o + sigAt)}, not verified` : "None" }, ...(listed.length ? [{ name: "Imphash", value: md5(new TextEncoder().encode(listed.join(","))) }] : []),
  ] });
}

export function wasm(b: Uint8Array, o: number): Part {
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

const CPU: Record<number, string> = { 7: "x86", 0x01000007: "x86-64", 12: "ARM", 0x0100000c: "ARM64", 18: "PowerPC", 0x01000012: "PowerPC 64" };
const MACHO: Record<number, string> = { 1: "object", 2: "executable", 4: "core dump", 6: "dynamic library", 7: "dynamic linker", 8: "bundle", 11: "kernel extension" };
export function macho(b: Uint8Array, o: number): Part {
  const le = b[o] === 0xce || b[o] === 0xcf, wide = b[o] === 0xcf || b[o + 3] === 0xcf, r = reader(b, le), w = (q: number) => (wide ? r.u64(q) : r.u32(q));
  const cpu = r.u32(o + 4), type = r.u32(o + 12), ncmds = r.u32(o + 16), sizecmds = r.u32(o + 20), head = wide ? 32 : 28, table = o + head + sizecmds;
  if (!MACHO[type] || !ncmds || ncmds > 2000 || sizecmds > 0x1000000) throw new RangeError("not Mach-O");
  const kids = [part("Mach-O header", o, o + head), part("Load commands", o + head, Math.min(table, b.length))], maps: Mapping[] = [], loads: Mapping[] = [];
  let p = o + head, fit = 0, end = table, entry = -1, text = 0;
  for (let i = 0; i < ncmds; i++) {
    if (p + 8 > table || p + 8 > b.length) break;
    const cmd = r.u32(p), n = r.u32(p + 4);
    if (n < 8 || p + n > table) break;
    if (cmd === 0x19 || cmd === 0x1) {
      const seg = cmd === 0x19, name = r.z(p + 8, 16), vm = w(p + 24), off = seg ? r.u64(p + 40) : r.u32(p + 32), len = seg ? r.u64(p + 48) : r.u32(p + 36), nsect = r.u32(p + (seg ? 64 : 48));
      if (name === "__TEXT") text = vm;
      if (len && o + off < b.length) { loads.push({ name: `Segment ${name}`, offset: o + off, addr: vm, size: Math.min(len, b.length - o - off) }); end = Math.max(end, o + off + len); }
      for (let k = 0, q = p + (seg ? 72 : 56); k < nsect && k < 256; k++, q += seg ? 80 : 68) {
        const sect = r.z(q, 16), addr = w(q + 32), size = seg ? r.u64(q + 40) : r.u32(q + 36), at = r.u32(q + (seg ? 48 : 40)), zero = (r.u32(q + (seg ? 64 : 56)) & 0xff) === 1;
        if (!at || !size || zero) continue;
        kids.push(part(sect, o + at, Math.min(b.length, o + at + size), { note: name })); maps.push({ name: sect, offset: o + at, addr, size: Math.min(size, Math.max(0, b.length - o - at)) });
      }
    }
    if (cmd === 0x80000028) entry = r.u64(p + 8);
    p += n; fit++;
  }
  const check: Check = end > b.length ? short(end - o, b.length - o) : fit === ncmds ? { ok: true, text: `All ${ncmds} load commands fit in the space the header gives them.` } : { ok: false, text: `Only ${fit} of ${ncmds} load commands fit in the space the header gives them.` };
  kids.sort((x, y) => x.start - y.start);
  return part(`Mach-O ${MACHO[type]}`, o, Math.min(end, b.length), { check, maps: [...maps, ...loads], children: kids, fields: [
    { name: "Machine", value: CPU[cpu] ?? hex(cpu), at: o + 4, size: 4 }, { name: "Word size", value: wide ? "64-bit" : "32-bit" }, { name: "Load commands", value: String(ncmds), at: o + 16, size: 4 },
    ...(entry >= 0 ? [{ name: "Entry point", value: hex(text + entry) }] : [])] });
}

/** 0xCAFEBABE starts both Java classes and universal Mach-O binaries. The next word tells them apart: a handful of
 *  architectures, or a Java version of 45 or more. */
export function cafebabe(b: Uint8Array, o: number): Part {
  const r = reader(b, false), n = r.u32(o + 4);
  if (n >= 1 && n < 30) return fat(b, o, n);
  if (r.u16(o + 6) >= 45 && r.u16(o + 6) < 100) return javaClass(b, o);
  throw new RangeError("neither");
}
function fat(b: Uint8Array, o: number, n: number): Part {
  const r = reader(b, false), kids = [part("Universal header", o, o + 8 + n * 20)], arch: string[] = [];
  let end = o + 8 + n * 20, outside = 0;
  for (let i = 0; i < n; i++) {
    const q = o + 8 + i * 20, cpu = r.u32(q), at = o + r.u32(q + 8), len = r.u32(q + 12), name = CPU[cpu] ?? hex(cpu);
    if (at + len > b.length) outside++;
    arch.push(name); kids.push(part(`${name} slice`, at, Math.min(b.length, at + len), { extract: { op: "cut", start: at, end: Math.min(b.length, at + len) } })); end = Math.max(end, at + len);
  }
  const check: Check = outside ? short(end - o, b.length - o) : { ok: true, text: "Every slice lies inside the file." };
  return part("Mach-O universal binary", o, Math.min(end, b.length), { check, children: kids, fields: [{ name: "Architectures", value: arch.join(", ") }] });
}
function javaClass(b: Uint8Array, o: number): Part {
  const r = reader(b, false), major = r.u16(o + 6), count = r.u16(o + 8), utf: Record<number, string> = {}, cls: Record<number, number> = {};
  let p = o + 10;
  for (let i = 1; i < count; i++) {
    const tag = r.u8(p);
    if (tag === 1) { const n = r.u16(p + 1); utf[i] = r.s(p + 3, n); p += 3 + n; }
    else if (tag === 7) { cls[i] = r.u16(p + 1); p += 3; }
    else if ([8, 16, 19, 20].includes(tag)) p += 3;
    else if ([3, 4, 9, 10, 11, 12, 17, 18].includes(tag)) p += 5;
    else if (tag === 5 || tag === 6) { p += 9; i++; }
    else if (tag === 15) p += 4;
    else throw new RangeError(`bad constant tag ${tag}`);
  }
  const pool = p, me = r.u16(p + 2), sup = r.u16(p + 4);
  p += 8 + r.u16(p + 6) * 2;
  const members = () => { const n = r.u16(p); p += 2; for (let k = 0; k < n; k++) { const a = r.u16(p + 6); p += 8; for (let j = 0; j < a; j++) p += 6 + r.u32(p + 2); } return n; };
  const fields = members(), methods = members(), attrs = r.u16(p);
  p += 2;
  for (let j = 0; j < attrs; j++) p += 6 + r.u32(p + 2);
  if (p > b.length) throw new RangeError("past end");
  return part("Java class", o, p, { check: { ok: true, text: "The constant pool parses, and so does the rest of the class." }, children: [part("Header", o, o + 10), part("Constant pool", o + 10, pool), part("Members", pool, p)],
    fields: [{ name: "Class", value: utf[cls[me]] ?? "?" }, { name: "Extends", value: utf[cls[sup]] ?? "?" }, { name: "Java version", value: String(major - 44), at: o + 6, size: 2 }, { name: "Fields", value: String(fields) }, { name: "Methods", value: String(methods) }] });
}

export function dex(b: Uint8Array, o: number): Part {
  const r = reader(b, true), ver = r.s(o + 4, 3), len = r.u32(o + 32), end = o + len;
  if (!/^0\d\d$/.test(ver) || b[o + 7] !== 0 || r.u32(o + 36) !== 0x70 || r.u32(o + 40) !== 0x12345678 || len < 0x70) throw new RangeError("not DEX");
  const sum = end <= b.length && adler32(b, o + 12, end) === r.u32(o + 8), sig = end <= b.length && sha1(b.subarray(o + 32, end)) === Array.from(b.subarray(o + 12, o + 32), (x) => x.toString(16).padStart(2, "0")).join("");
  const check: Check = end > b.length ? short(len, b.length - o) : sum && sig ? { ok: true, text: "The checksum and SHA-1 signature match." } : { ok: false, text: `The ${!sum ? "checksum" : "SHA-1 signature"} does not match: the code was changed after it was built.` };
  const n = (q: number) => String(r.u32(o + q));
  return part("Android DEX code", o, Math.min(end, b.length), { check, children: [part("Header", o, o + 0x70), part("Tables and code", o + 0x70, Math.min(end, b.length))],
    fields: [{ name: "Version", value: ver }, { name: "Strings", value: n(56) }, { name: "Types", value: n(64) }, { name: "Methods", value: n(88) }, { name: "Classes", value: n(96) }] });
}

const PYTHON: [number, number, string][] = [[3360, 3379, "3.6"], [3390, 3394, "3.7"], [3400, 3413, "3.8"], [3420, 3425, "3.9"], [3430, 3439, "3.10"], [3450, 3495, "3.11"], [3500, 3531, "3.12"], [3550, 3571, "3.13"], [3600, 3699, "3.14"]];
/** Compiled Python. The version is in the magic number; a timestamp-checked file also records its source's time and size. */
export function pyc(b: Uint8Array, o: number): Part {
  const r = reader(b, true), m = r.u16(o), v = PYTHON.find(([a, z]) => m >= a && m <= z), flags = r.u32(o + 4);
  if (!v || flags > 3 || (b[o + 16] !== 0xe3 && b[o + 16] !== 0x63)) throw new RangeError("not pyc");
  const fields: Field[] = [{ name: "Python version", value: v[2], at: o, size: 2 }];
  if (flags & 1) fields.push({ name: "Source hash", value: Array.from(b.subarray(o + 8, o + 16), (x) => x.toString(16).padStart(2, "0")).join("") });
  else fields.push({ name: "Source modified", value: stamp(r.u32(o + 8)), at: o + 8, size: 4 }, { name: "Source size", value: `${count(r.u32(o + 12))} bytes`, at: o + 12, size: 4 });
  return part("Python bytecode", o, b.length, { fields, children: [part("Header", o, o + 16), part("Code object", o + 16, b.length)] });
}
