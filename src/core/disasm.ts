import wasm from "@alexaltea/capstone-js/dist/capstone.wasm?url";

/** Capstone, compiled to WebAssembly, loaded the first time code is disassembled. */
export type Arch = "x86" | "x86-64" | "ARM" | "Thumb" | "ARM64";
export interface Instruction { offset: number; addr: number; size: number; bytes: number[]; text: string; mnemonic: string; operands: string }
type CS = { Capstone: new (arch: number, mode: number) => { disasm(b: number[] | Uint8Array, at: number, count?: number): { address: number; size: number; bytes: number[]; mnemonic: string; op_str: string }[]; close(): void }; [k: string]: unknown };
let engine: Promise<CS> | null = null;
const inNode = typeof window === "undefined" && !("importScripts" in globalThis) && !!(globalThis as { process?: { versions?: { node?: string } } }).process?.versions?.node;

/** Disassembles from an offset. Bytes that are not an instruction are shown as one data byte each, and disassembly carries on after them. */
export async function disassemble(b: Uint8Array, offset: number, { arch, addr, count = 80 }: { arch: Arch; addr: number; count?: number }): Promise<Instruction[]> {
  engine ??= import("@alexaltea/capstone-js").then((m) => ((m as { default?: unknown }).default ?? m) as (o?: object) => Promise<CS>).then((f) => f(inNode ? {} : { locateFile: () => wasm }));
  const cs = await engine, [a, mode] = ({ x86: [cs.ARCH_X86, cs.MODE_32], "x86-64": [cs.ARCH_X86, cs.MODE_64], ARM: [cs.ARCH_ARM, cs.MODE_ARM], Thumb: [cs.ARCH_ARM, cs.MODE_THUMB], ARM64: [cs.ARCH_ARM64, cs.MODE_ARM] } as Record<Arch, [number, number]>)[arch];
  const d = new cs.Capstone(a, mode), out: Instruction[] = [];
  try {
    let at = offset;
    while (out.length < count && at < b.length) {
      const chunk = b.subarray(at, Math.min(b.length, at + 16 * (count - out.length) + 16));
      let got: ReturnType<typeof d.disasm> = [];
      try { got = d.disasm(chunk, addr + (at - offset), count - out.length); } catch { /* the wrapper throws when not one instruction decodes */ }
      for (const i of got) { out.push({ offset: at, addr: Number(i.address), size: i.size, bytes: Array.from(i.bytes), mnemonic: i.mnemonic, operands: i.op_str, text: `${i.mnemonic}${i.op_str ? " " + i.op_str : ""}` }); at += i.size; }
      if (out.length < count && at < b.length) { out.push({ offset: at, addr: addr + (at - offset), size: 1, bytes: [b[at]], mnemonic: ".byte", operands: `0x${b[at].toString(16).padStart(2, "0")}`, text: `.byte 0x${b[at].toString(16).padStart(2, "0")}` }); at++; }
    }
  } finally { d.close(); }
  return out;
}
