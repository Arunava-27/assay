import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { analyse } from "../src/core/analyse";
import { deriveSync } from "../src/core/derive";
import { explore } from "../src/core/explore";
import type { Part } from "../src/core/types";

// ctf.mp4 is made by scripts/make_video.sh with ffmpeg: H.264 video, an AAC tone, a subtitle track, a metadata comment, and a free box after the media.
const b = new Uint8Array(readFileSync(new URL("./corpus/ctf.mp4", import.meta.url))), a = analyse(b), mp4 = a.parts[0];
const fields = (p: Part) => Object.fromEntries((p.fields ?? []).map((f) => [f.name, f.value]));
const find = (ps: Part[] | undefined, path: string[]): Part | undefined => { const p = ps?.find((x) => x.name === path[0]); return path.length > 1 ? find(p?.children, path.slice(1)) : p; };

describe("MP4 from a real encoder", () => {
  test("recognised, with every track: what it is, its codec and its size", () => {
    expect(a.format).toBe("MP4 video");
    expect(fields(mp4)).toMatchObject({ "Track 1": expect.stringMatching(/^Video, avc1, 160 × 120, 3\.0 s$/), "Track 2": expect.stringMatching(/^Audio, mp4a, 44,100 Hz/), "Track 3": expect.stringMatching(/^Subtitles, tx3g/) });
  });
  test("metadata: title and comment", () => expect(fields(mp4)).toMatchObject({ Title: "kestrel field footage", Comment: "flag{metadata_comment}" }));
  test("the box tree goes all the way down", () => {
    expect(find(mp4.children, ["moov", "Track 1 (video)", "mdia", "minf", "stbl", "stsz"])).toBeDefined();
    expect(find(mp4.children, ["moov", "udta", "meta", "ilst"])).toBeDefined();
  });
  test("the subtitle track opens as its text", () => {
    const node = explore(b, a).find((x) => x.name === "Track 3 (subtitles)");
    expect(node?.format).toBe("Text"); expect(new TextDecoder().decode(deriveSync(b, node!.from))).toBe("the relay says flag{subtitle_track}");
  });
  test("data in a free box, which players skip, is reported and opens", () => {
    const f = a.findings.find((x) => x.title === "Data in a free box")!;
    expect(f.detail).toContain("flag{free_box_after_the_media}"); expect(f.confidence).toBe("high");
    expect(new TextDecoder().decode(b.subarray(f.start, f.end))).toBe("flag{free_box_after_the_media}");
  });
  test("a free box at the end belongs to the file: it is not called data after the end", () => expect(a.findings.find((x) => x.title.startsWith("Data after the end"))).toBeUndefined());
  test("the earlier hand-built clip still reads the same", () => {
    const c = analyse(new Uint8Array(readFileSync(new URL("./corpus/clip.mp4", import.meta.url))));
    expect(fields(c.parts[0])).toMatchObject({ Brand: "isom", Duration: "12.5 s" }); expect(c.parts[0].check?.ok).toBe(true);
  });
});

describe("hiding places a player never reads", () => {
  const top = (x: Uint8Array) => { const out: [string, number, number][] = []; for (let p = 0; p + 8 <= x.length;) { const n = new DataView(x.buffer, x.byteOffset).getUint32(p); out.push([String.fromCharCode(...x.subarray(p + 4, p + 8)), p, n]); if (n < 8) break; p += n; } return out; };
  test("a box from no standard is reported, with its numbers", () => {
    const box = new Uint8Array(24), v = new DataView(box.buffer); v.setUint32(0, 24); box.set([0x62, 0x65, 0x61, 0x6d], 4); [1, 1, 0, 6].forEach((n, i) => v.setUint32(8 + i * 4, n, true));
    const x = new Uint8Array(b.length + 24); x.set(b); x.set(box, b.length);
    const f = analyse(x).findings.find((y) => y.title === "A box from no standard: “beam”")!;
    expect(f.detail).toMatch(/^24 B at 0x[0-9A-F]+\. As little-endian numbers: 1, 1, 0, 6\.$/);
  });
  test("bytes inside the media data that no track uses are found, and open", () => {
    const [, at, n] = top(b).find(([t]) => t === "mdat")!, hidden = new TextEncoder().encode("flag{between_the_samples}"), x = new Uint8Array(b.length + hidden.length);
    x.set(b.subarray(0, at + n)); x.set(hidden, at + n); x.set(b.subarray(at + n), at + n + hidden.length); new DataView(x.buffer).setUint32(at, n + hidden.length);
    const f = analyse(x).findings.find((y) => y.title === "Bytes no track uses")!;
    expect(f.detail).toContain("flag{between_the_samples}"); expect(new TextDecoder().decode(x.subarray(f.start, f.end))).toBe("flag{between_the_samples}");
  });
  test("an ordinary video has neither", () => expect(a.findings.filter((y) => /^(A box from no standard|Bytes no track uses)/.test(y.title))).toEqual([]));
});
