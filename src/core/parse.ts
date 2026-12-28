import { cpio, gzip, rar, sevenZip, tar, zip } from "./formats/archive";
import { pcap, pcapng, pdf, sqlite } from "./formats/data";
import { ext, fatVolume, gpt, mbr, squashfs, uimage } from "./formats/disk";
import { cafebabe, dex, elf, macho, pe, pyc, wasm } from "./formats/exec";
import { bmp, flac, gif, jpeg, mkv, mp3, mp4, png, riff, tiff } from "./formats/media";
import { ch, type Format } from "./formats/read";
import type { Part } from "./types";

/** Every format Assay recognises. A format joins by adding a line here; nothing else needs to know about it.
 *  Formats sharing a first signature byte are tried in this order. */
export const FORMATS: Format[] = [
  { magic: [0x7f, ...ch("ELF")], run: elf }, { magic: ch("MZ"), run: pe }, { magic: [0, ...ch("asm"), 1, 0, 0, 0], run: wasm },
  ...[[0xcf, 0xfa, 0xed, 0xfe], [0xce, 0xfa, 0xed, 0xfe], [0xfe, 0xed, 0xfa, 0xcf], [0xfe, 0xed, 0xfa, 0xce]].map((magic) => ({ magic, run: macho })),
  { magic: [0xca, 0xfe, 0xba, 0xbe], run: cafebabe }, { magic: [...ch("dex\n")], run: dex }, { magic: [0x0d, 0x0a], at: 2, start: true, run: pyc },
  { magic: [0x89, ...ch("PNG"), 13, 10, 26, 10], run: png }, { magic: [0xff, 0xd8, 0xff], run: jpeg }, { magic: ch("GIF8"), run: gif }, { magic: ch("BM"), run: bmp },
  { magic: [0x49, 0x49, 0x2a, 0], run: tiff }, { magic: [0x4d, 0x4d, 0, 0x2a], run: tiff }, { magic: ch("RIFF"), run: riff },
  { magic: ch("ID3"), run: mp3 }, { magic: [0xff], start: true, run: mp3 }, { magic: ch("fLaC"), run: flac }, { magic: ch("ftyp"), at: 4, run: mp4 }, { magic: [0x1a, 0x45, 0xdf, 0xa3], run: mkv },
  { magic: [...ch("PK"), 3, 4], run: zip }, { magic: [0x1f, 0x8b, 8], run: gzip }, { magic: ch("ustar"), at: 257, run: tar }, { magic: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], run: sevenZip },
  { magic: [...ch("Rar!"), 0x1a, 0x07], run: rar }, { magic: ch("07070"), run: cpio },
  { magic: ch("SQLite format 3\0"), run: sqlite }, { magic: ch("%PDF-"), run: pdf },
  ...[[0xd4, 0xc3, 0xb2, 0xa1], [0x4d, 0x3c, 0xb2, 0xa1], [0xa1, 0xb2, 0xc3, 0xd4], [0xa1, 0xb2, 0x3c, 0x4d]].map((magic) => ({ magic, run: pcap })), { magic: [0x0a, 0x0d, 0x0d, 0x0a], run: pcapng },
  { magic: [0x27, 0x05, 0x19, 0x56], run: uimage }, { magic: ch("hsqs"), run: squashfs }, { magic: ch("EFI PART"), run: gpt },
  { magic: [0x55, 0xaa], at: 510, run: fatVolume }, { magic: [0x55, 0xaa], at: 510, run: mbr }, { magic: [0x53, 0xef], at: 1080, run: ext },
];

/** Finds every recognisable format at any offset. A match must parse, not merely share a signature, and parts never overlap. */
export function carve(b: Uint8Array, boundary: (at: number) => number): Part[] {
  // This loop visits every byte, so it avoids anything per byte that it can: a table lookup, then a plain comparison.
  const out: Part[] = [], first: (Format[] | undefined)[] = new Array(256);
  for (const f of FORMATS) (first[f.magic[0]] ??= []).push(f);
  let floor = 0;
  for (let i = 0; i < b.length - 1 && out.length < 500; i++) {
    const fs = first[b[i]];
    if (!fs) continue;
    next: for (const f of fs) {
      const o = i - (f.at ?? 0);
      if (o < floor || (f.start && o !== 0)) continue;
      for (let k = 1; k < f.magic.length; k++) if (b[i + k] !== f.magic[k]) continue next;
      try {
        const p = f.run(b, o, boundary(o));
        if (p.end - p.start >= 24 && p.end > i) { out.push(p); floor = p.end; i = p.end - 1; break; }
      } catch { /* the signature was a coincidence */ }
    }
  }
  return out;
}
