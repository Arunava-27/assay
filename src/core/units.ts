/** How offsets, sizes and times are written everywhere, so a value reads the same in every panel and report. */
export const hex = (n: number, pad = 0) => "0x" + n.toString(16).toUpperCase().padStart(pad, "0");
export const size = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB` : `${(n / 1048576).toFixed(1)} MB`);
export const stamp = (seconds: number) => new Date(seconds * 1000).toISOString().slice(0, 19).replace("T", " ") + " UTC";
