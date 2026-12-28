import type { Analysis, Mapping } from "./types";

/** Program addresses and file offsets, translated through the section and segment tables the parsers read. Sections come first, because they have names. */
const maps = (a: Analysis): Mapping[] => a.parts.flatMap((p) => p.maps ?? []);
export function toOffset(a: Analysis, addr: number): { offset: number; section: string } | null {
  const m = maps(a).find((x) => addr >= x.addr && addr < x.addr + x.size);
  return m ? { offset: m.offset + addr - m.addr, section: m.name } : null;
}
export function toAddress(a: Analysis, offset: number): { addr: number; section: string } | null {
  const m = maps(a).find((x) => offset >= x.offset && offset < x.offset + x.size);
  return m ? { addr: m.addr + offset - m.offset, section: m.name } : null;
}
export const hasAddresses = (a: Analysis) => maps(a).length > 0;
