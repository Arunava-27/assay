import { crc32 } from "../hash";
import type { Check, Field, Part } from "../types";
import { size, stamp } from "../units";
import { count, hex, part, reader, short } from "./read";

// Disk structures have weak signatures (0x55AA, 0xEF53), so each parser checks every field it can before accepting.

const PART_TYPE: Record<number, string> = { 0x01: "FAT12", 0x04: "FAT16", 0x06: "FAT16", 0x0e: "FAT16", 0x0b: "FAT32", 0x0c: "FAT32", 0x07: "NTFS or exFAT", 0x83: "Linux", 0x82: "Linux swap", 0x8e: "Linux LVM", 0xee: "GPT protective", 0xef: "EFI system", 0x05: "Extended", 0x0f: "Extended" };
export function mbr(b: Uint8Array, o: number): Part {
  const r = reader(b, true), fields: Field[] = [];
  let protective = false;
  for (let k = 0; k < 4; k++) {
    const e = o + 446 + k * 16, status = b[e], type = b[e + 4], lba = r.u32(e + 8), n = r.u32(e + 12);
    if (status !== 0 && status !== 0x80) throw new RangeError("bad status");
    if (!type) { if (lba || n) throw new RangeError("empty entry with a range"); continue; }
    if (!lba || !n) throw new RangeError("partition without a range");
    protective ||= type === 0xee;
    fields.push({ name: `Partition ${k + 1}`, value: `${PART_TYPE[type] ?? hex(type)}, ${size(n * 512)} at ${hex(o + lba * 512).toLowerCase()}`, at: e, size: 16 });
  }
  if (!fields.length) throw new RangeError("no partitions");
  return part("Partition table (MBR)", o, o + 512, { fields, note: protective ? "protective: a GPT table follows" : undefined });
}

export function fatVolume(b: Uint8Array, o: number): Part {
  const r = reader(b, true), bps = r.u16(o + 11), spc = b[o + 13], reserved = r.u16(o + 14), fats = b[o + 16], media = b[o + 21], total = r.u16(o + 19) || r.u32(o + 32);
  if (![512, 1024, 2048, 4096].includes(bps) || !spc || spc & (spc - 1) || !reserved || ![1, 2].includes(fats) || media < 0xf0 || !total) throw new RangeError("not FAT");
  const f32 = r.s(o + 82, 5) === "FAT32", kind = f32 ? "FAT32" : /^FAT1[26]/.test(r.s(o + 54, 5)) ? r.s(o + 54, 5) : "";
  if (!kind) throw new RangeError("no FAT type");
  const label = r.s(o + (f32 ? 71 : 43), 11).trim(), end = o + total * bps;
  const check: Check = end > b.length ? short(total * bps, b.length - o) : { ok: true, text: "The volume fits the size its boot sector gives." };
  return part(`${kind} volume`, o, Math.min(end, b.length), { check, children: [part("Boot sector", o, o + 512)], fields: [
    { name: "Label", value: label || "none", at: o + (f32 ? 71 : 43), size: 11 }, { name: "Bytes per sector", value: String(bps), at: o + 11, size: 2 }, { name: "Sectors per cluster", value: String(spc) }, { name: "Size", value: size(total * bps) }] });
}

/** The GPT header sits in the second sector. It and its partition array each carry a CRC-32. */
export function gpt(b: Uint8Array, o: number): Part {
  const r = reader(b, true), hsize = r.u32(o + 12);
  if (hsize < 92 || hsize > 512 || r.u64(o + 24) !== 1) throw new RangeError("not GPT");
  const disk = o - 512, head = b.slice(o, o + hsize);
  head.fill(0, 16, 20);
  const headOk = crc32(head) === r.u32(o + 16), num = r.u32(o + 80), esz = r.u32(o + 84);
  if (num > 4096 || esz < 128 || esz > 1024) throw new RangeError("bad partition array");
  const arr = disk + r.u64(o + 72) * 512, arrEnd = arr + num * esz, fields: Field[] = [];
  if (arrEnd > b.length) return part("GPT partition table", o, b.length, { check: short(arrEnd - o, b.length - o) });
  for (let k = 0; k < num; k++) {
    const e = arr + k * esz;
    if (b.subarray(e, e + 16).every((x) => !x)) continue;
    const name = new TextDecoder("utf-16le").decode(b.subarray(e + 56, e + 128)).replace(/\0.*$/s, ""), first = r.u64(e + 32), last = r.u64(e + 40);
    fields.push({ name: `Partition ${k + 1}`, value: `${name || "unnamed"}, ${size((last - first + 1) * 512)} at ${hex(disk + first * 512).toLowerCase()}`, at: e, size: esz });
  }
  const arrOk = crc32(b, arr, arrEnd) === r.u32(o + 88);
  const check: Check = !headOk ? { ok: false, text: "The header checksum does not match: the table was edited, or is damaged." } : !arrOk ? { ok: false, text: "The partition array checksum does not match: the table was edited, or is damaged." } : { ok: true, text: "The header and partition array checksums match." };
  return part("GPT partition table", o, arrEnd, { check, fields, children: [part("Header", o, o + hsize), part("Partition array", arr, arrEnd)] });
}

/** ext2, ext3 and ext4 share a superblock 1,024 bytes into the volume. */
export function ext(b: Uint8Array, o: number): Part {
  const r = reader(b, true), s = o + 1024, inodes = r.u32(s), blocks = r.u32(s + 4), log = r.u32(s + 24), bpg = r.u32(s + 32), ipg = r.u32(s + 40), rev = r.u32(s + 76);
  if (!inodes || !blocks || log > 6 || !bpg || !ipg || rev > 1) throw new RangeError("not ext");
  const bs = 1024 << log, compat = r.u32(s + 92), incompat = r.u32(s + 96), kind = incompat & 0x40 ? "ext4" : compat & 4 ? "ext3" : "ext2", end = o + blocks * bs;
  const label = new TextDecoder().decode(b.subarray(s + 120, s + 136)).replace(/\0.*$/s, "");
  const check: Check = end > b.length ? short(blocks * bs, b.length - o) : { ok: true, text: "The filesystem fits the block count in its superblock." };
  return part(`${kind} filesystem`, o, Math.min(end, b.length), { check, children: [part("Superblock", s, s + 1024)], fields: [
    { name: "Label", value: label || "none", at: s + 120, size: 16 }, { name: "Block size", value: `${count(bs)} bytes` }, { name: "Blocks", value: count(blocks) }, { name: "Inodes", value: count(inodes) }] });
}

const OS: Record<number, string> = { 1: "OpenBSD", 2: "NetBSD", 3: "FreeBSD", 5: "Linux", 7: "VxWorks", 17: "U-Boot", 23: "ARM Trusted Firmware" };
const ARCH: Record<number, string> = { 2: "ARM", 3: "x86", 5: "MIPS", 6: "MIPS64", 7: "PowerPC", 22: "OpenRISC", 23: "ARM64", 25: "x86-64", 26: "Xtensa", 27: "RISC-V" };
const KIND: Record<number, string> = { 1: "standalone program", 2: "kernel", 3: "RAM disk", 4: "multi-file", 5: "firmware", 6: "script", 7: "filesystem", 8: "device tree" };
const COMP = ["none", "gzip", "bzip2", "LZMA", "LZO", "LZ4", "Zstandard"];
/** U-Boot's legacy image: a 64-byte header with a CRC-32 of itself and of the data. */
export function uimage(b: Uint8Array, o: number): Part {
  const r = reader(b, false), len = r.u32(o + 12), os = b[o + 28], arch = b[o + 29], type = b[o + 30], comp = b[o + 31], end = o + 64 + len;
  if (!KIND[type] || comp >= COMP.length) throw new RangeError("not uImage");
  const head = b.slice(o, o + 64);
  head.fill(0, 4, 8);
  const headOk = crc32(head) === r.u32(o + 4), cut = end > b.length;
  const check: Check = !headOk ? { ok: false, text: "The header checksum does not match." } : cut ? short(len + 64, b.length - o)
    : crc32(b, o + 64, end) !== r.u32(o + 24) ? { ok: false, text: "The data checksum does not match: the payload was changed." } : { ok: true, text: "The header and data checksums match." };
  const stop = Math.min(end, b.length), data = part("Data", o + 64, stop, { note: COMP[comp], extract: comp === 1 ? { op: "inflate", format: "gzip", start: o + 64, end: stop } : comp === 0 ? { op: "cut", start: o + 64, end: stop } : undefined });
  return part("U-Boot image", o, stop, { check, children: [part("Header", o, o + 64), data], fields: [
    { name: "Name", value: r.z(o + 32, 32), at: o + 32, size: 32 }, { name: "System", value: OS[os] ?? String(os) }, { name: "Architecture", value: ARCH[arch] ?? String(arch) }, { name: "Type", value: KIND[type] },
    { name: "Compression", value: COMP[comp] }, { name: "Load address", value: hex(r.u32(o + 16)) }, { name: "Entry point", value: hex(r.u32(o + 20)) }, { name: "Built", value: stamp(r.u32(o + 8)) }] });
}

const SQUASH = ["", "gzip", "LZMA", "LZO", "XZ", "LZ4", "Zstandard"];
export function squashfs(b: Uint8Array, o: number): Part {
  const r = reader(b, true), bsz = r.u32(o + 12), comp = r.u16(o + 20), blog = r.u16(o + 22), major = r.u16(o + 28), minor = r.u16(o + 30), used = r.u64(o + 40);
  if (major !== 4 || 1 << blog !== bsz || !SQUASH[comp] || !used) throw new RangeError("not SquashFS 4");
  const end = o + used, check: Check = end > b.length ? short(used, b.length - o) : { ok: true, text: "The image fits the size in the superblock." };
  return part("SquashFS filesystem", o, Math.min(end, b.length), { check, children: [part("Superblock", o, o + 96)], fields: [
    { name: "Version", value: `${major}.${minor}` }, { name: "Compression", value: SQUASH[comp] }, { name: "Block size", value: `${count(bsz)} bytes` }, { name: "Inodes", value: count(r.u32(o + 4)) }, { name: "Built", value: stamp(r.u32(o + 8)) }] });
}
