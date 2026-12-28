import { ZIP_KINDS } from "./formats/archive";
import type { Analysis, Finding } from "./types";

/** "a PNG image", "an ELF executable", "an MP3 audio file": the article follows how the name is said. */
export const article = (name: string) => (/^([AEIOU]|ELF|MP[34]|MBR|SQLite|FLAC|HEIF|RAR)/.test(name) ? `an ${name}` : `a ${name}`);

const ELF = ["ELF"], MACHO = ["Mach-O"], AUDIO_MP4 = ["MPEG-4 audio", "MP4 video"], MOVIE = ["MP4 video", "QuickTime movie", "3GP video"];
/** What each extension promises. Names are matched from their start, so "ELF" covers every kind of ELF file. */
const PROMISES: Record<string, string[]> = {
  jpg: ["JPEG image"], jpeg: ["JPEG image"], jfif: ["JPEG image"], png: ["PNG image"], gif: ["GIF image"], bmp: ["BMP image"], tif: ["TIFF image"], tiff: ["TIFF image"], webp: ["WebP image"],
  heic: ["HEIF image"], avif: ["AVIF image"], wav: ["WAV audio"], mp3: ["MP3 audio"], flac: ["FLAC audio"], m4a: AUDIO_MP4, mp4: MOVIE, m4v: MOVIE, mov: MOVIE, "3gp": MOVIE,
  mkv: ["Matroska video"], webm: ["WebM video", "Matroska video"], pdf: ["PDF document"], zip: ZIP_KINDS, docx: ["Word document"], docm: ["Word document"], xlsx: ["Excel workbook"],
  xlsm: ["Excel workbook"], pptx: ["PowerPoint presentation"], pptm: ["PowerPoint presentation"], apk: ["Android app"], jar: ["Java archive"], epub: ["EPUB book"],
  odt: ["OpenDocument file"], ods: ["OpenDocument file"], odp: ["OpenDocument file"], gz: ["gzip stream"], tgz: ["gzip stream"], tar: ["TAR archive"], "7z": ["7-Zip archive"],
  rar: ["RAR archive"], cpio: ["CPIO archive"], sqlite: ["SQLite database"], sqlite3: ["SQLite database"], pcap: ["Packet capture"], pcapng: ["Packet capture (pcapng)"],
  exe: ["Windows executable"], dll: ["Windows executable"], sys: ["Windows executable"], scr: ["Windows executable"], so: ELF, elf: ELF, dylib: MACHO, dex: ["Android DEX code"],
  class: ["Java class"], pyc: ["Python bytecode"], wasm: ["WebAssembly module"], squashfs: ["SquashFS filesystem"], uimage: ["U-Boot image"],
};

/** A file named for one format whose bytes are another, or none Assay knows. The name is only ever compared, never trusted. */
export function nameCheck(name: string, a: Analysis): Omit<Finding, "id"> | null {
  const ext = name.match(/\.([a-z0-9]{1,8})$/i)?.[1].toLowerCase(), want = ext ? PROMISES[ext] : undefined;
  if (!ext || !want) return null;
  const head = a.parts[0]?.start === 0 ? a.parts[0] : undefined, fits = (n: string) => want.some((w) => n.startsWith(w));
  if (head && fits(head.name)) return null;
  if (head) return {
    title: `Named .${ext}, but it is ${article(head.name)}`, detail: `Its name promises ${article(want[0])}, but from its first byte it parses as ${article(head.name)}. Programs that go by the name will misread it.`,
    start: 0, end: head.end, action: { do: "none" }, confidence: head.check?.ok ? "high" : "medium", method: "Signature and parser",
    evidence: `The ${head.name} parser accepted the bytes from offset 0.${head.check ? ` ${head.check.text}` : ""}`, part: head.id,
  };
  return {
    title: `Named .${ext}, but Assay does not recognise it as ${article(want[0])}`, detail: `No ${want[0]} structure starts at the first byte. The file may be damaged, disguised, or a variant Assay does not read.`,
    start: 0, end: Math.min(a.blocks.length * 64, 1 << 30), action: { do: "none" }, confidence: "low", method: "Signature and parser",
    evidence: `The ${want[0]} parser found nothing it accepts at offset 0.`,
  };
}
