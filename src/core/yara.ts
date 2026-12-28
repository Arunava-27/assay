/** YARA, through libyara-wasm (YARA compiled to WebAssembly), loaded the first time a rule runs. */
type Vec<T> = { size(): number; get(i: number): T };
interface Raw { compileErrors: Vec<{ message: string; lineNumber: number; warning: boolean }>; matchedRules: Vec<{ ruleName: string; metadata: Vec<{ identifier: string; data: string }>; resolvedMatches: Vec<{ location: number; matchLength: number; stringIdentifier: string }> }> }
let engine: Promise<{ run(data: Uint8Array, rules: string): Raw }> | null = null;
const list = <T,>(v: Vec<T>) => Array.from({ length: v.size() }, (_, i) => v.get(i));

export interface YaraResult { errors: { line: number; message: string }[]; warnings: { line: number; message: string }[]; matches: { rule: string; meta: Record<string, string>; strings: { id: string; at: number; length: number }[] }[] }
/** The bytes go in as a Uint8Array: given a string, the wrapper encodes it as UTF-8 and every offset after a byte above 0x7F moves. */
export async function runYara(b: Uint8Array, rules: string): Promise<YaraResult> {
  engine ??= import("libyara-wasm").then((m) => ((m as { default?: () => Promise<never> }).default ?? (m as unknown as () => Promise<never>))());
  const r = (await engine).run(b, rules), notes = list(r.compileErrors).map((e) => ({ line: e.lineNumber, message: e.message, warning: e.warning }));
  return {
    errors: notes.filter((e) => !e.warning).map(({ line, message }) => ({ line, message })), warnings: notes.filter((e) => e.warning).map(({ line, message }) => ({ line, message })),
    matches: list(r.matchedRules).map((m) => ({ rule: m.ruleName, meta: Object.fromEntries(list(m.metadata).map((x) => [x.identifier, x.data])), strings: list(m.resolvedMatches).map((x) => ({ id: x.stringIdentifier, at: x.location, length: x.matchLength })) })),
  };
}
