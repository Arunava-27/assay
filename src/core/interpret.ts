/** The bytes at one offset, read every common way. A reading that would run past the end is null, never padded. */
export interface Reading { name: string; value: string | null; size: number }

const stamp = (ms: number) => new Date(ms).toISOString().slice(0, 19).replace("T", " ") + " UTC";
// Times are only shown inside a plausible window, so random bytes are not dressed up as dates.
const FROM = Date.UTC(1990, 0, 1), TO = Date.UTC(2040, 0, 1);
const when = (ms: number) => (ms >= FROM && ms < TO ? stamp(ms) : null);
/** The shortest decimal that reads back as the same 32-bit float. */
const short = (x: number) => { if (!Number.isFinite(x)) return String(x); for (let p = 1; p < 9; p++) { const t = Number(x.toPrecision(p)); if (Math.fround(t) === x) return String(t); } return String(Number(x.toPrecision(9))); };

export function interpret(b: Uint8Array, at: number, le: boolean): Reading[] {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength), fits = (n: number) => at >= 0 && at + n <= b.length;
  const read = <T,>(n: number, f: () => T) => (fits(n) ? f() : null);
  const s = (x: { toString(): string } | null) => (x === null ? null : x.toString());
  const char = (() => {
    if (!fits(1)) return { value: null, size: 1 };
    const lead = b[at], n = lead < 0x80 ? 1 : lead >> 5 === 6 ? 2 : lead >> 4 === 14 ? 3 : lead >> 3 === 30 ? 4 : 0;
    if (!n || !fits(n)) return { value: null, size: 1 };
    try { const t = new TextDecoder("utf-8", { fatal: true }).decode(b.subarray(at, at + n)); return { value: /^[\x00-\x1f\x7f]$/.test(t) ? `control ${lead}` : t, size: n }; }
    catch { return { value: null, size: 1 }; }
  })();
  const filetime = read(8, () => v.getBigUint64(at, le));
  return [
    { name: "Bits", value: read(1, () => b[at].toString(2).padStart(8, "0").replace(/^(....)/, "$1 ")), size: 1 },
    { name: "Unsigned 8", value: s(read(1, () => v.getUint8(at))), size: 1 }, { name: "Signed 8", value: s(read(1, () => v.getInt8(at))), size: 1 },
    { name: "Unsigned 16", value: s(read(2, () => v.getUint16(at, le))), size: 2 }, { name: "Signed 16", value: s(read(2, () => v.getInt16(at, le))), size: 2 },
    { name: "Unsigned 32", value: s(read(4, () => v.getUint32(at, le))), size: 4 }, { name: "Signed 32", value: s(read(4, () => v.getInt32(at, le))), size: 4 },
    { name: "Unsigned 64", value: s(read(8, () => v.getBigUint64(at, le))), size: 8 }, { name: "Signed 64", value: s(read(8, () => v.getBigInt64(at, le))), size: 8 },
    { name: "Float 32", value: read(4, () => short(v.getFloat32(at, le))), size: 4 }, { name: "Float 64", value: read(8, () => String(v.getFloat64(at, le))), size: 8 },
    { name: "UTF-8", ...char },
    { name: "Unix time", value: read(4, () => when(v.getUint32(at, le) * 1000)), size: 4 },
    // 100-nanosecond steps since 1601.
    { name: "Windows time", value: filetime === null ? null : when(Number(filetime / 10_000n) - 11_644_473_600_000), size: 8 },
  ];
}
