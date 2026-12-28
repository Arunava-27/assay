// Stands in for an analysis tool in tests: prints output in the tool's own JSON format for the file it is given.
// Usage: node tool.mjs <capa|floss|r2|diec|slow|broken> ...tool arguments, the file last.
import { readFileSync, statSync } from "node:fs";
const [tool, ...args] = process.argv.slice(2);
if (tool === "slow") setTimeout(() => {}, 60_000);
else if (tool === "broken") { process.stderr.write("fatal: could not read the input\n"); process.exit(2); }
const file = args.at(-1), size = tool === "diec" ? statSync(file).size : 0, head = tool === "diec" ? readFileSync(file).subarray(0, 2).toString("latin1") : "";
if (tool === "slow" || tool === "broken") { /* handled above */ }
else if (tool === "capa") console.log(JSON.stringify({ meta: { analysis: { format: "pe", arch: "amd64" }, sample: { path: file } }, rules: {
  "inject thread": { meta: { name: "inject thread", namespace: "host-interaction/process/inject", attack: [{ tactic: "Defense Evasion", technique: "Process Injection", subtechnique: "", id: "T1055" }], mbc: [{ objective: "Defense Evasion", behavior: "Process Injection", id: "E1055" }] },
    matches: [[{ type: "absolute", value: 0x140001000 }, {}], [{ type: "absolute", value: 0x140001010 }, {}]] },
  "check for debugger via API": { meta: { name: "check for debugger via API", namespace: "anti-analysis/anti-debugging/debugger-detection", attack: [], mbc: [{ objective: "Anti-Behavioral Analysis", behavior: "Debugger Detection", id: "B0001" }] }, matches: [[{ type: "absolute", value: 0x140001000 }, {}]] },
} }));
else if (tool === "floss") console.log(JSON.stringify({ metadata: { file_path: file }, strings: { static_strings: [{ string: "kestrel-relay", offset: 0x980, encoding: "ASCII" }], stack_strings: [{ string: "cmd.exe /c whoami", function: 0x140001000, frame_offset: 32 }], tight_strings: [], decoded_strings: [{ string: "http://second.stage.example/x", address: 0x140003000, decoding_routine: 0x140001000, encoding: "ASCII" }] } }));
else if (tool === "r2") console.log("WARNING: r2 is noisy\n" + JSON.stringify([{ offset: 0x140001000, name: "entry0", size: 16, nbbs: 1 }, { addr: 0x140001010, name: "fcn.tls_callback", size: 1 }]));
else if (tool === "diec") console.log(JSON.stringify({ detects: [{ filetype: "PE64", values: [{ type: "Packer", name: "UPX", version: "4.0", info: "", string: "Packer: UPX(4.0)" }, { type: "Linker", name: "Microsoft Linker", version: "14.0", info: "", string: "Linker: Microsoft Linker(14.0)" }] }], size, head }));
else { console.error("unknown stub " + tool); process.exit(3); }
