import { useEffect, useRef } from "react";
import { KIND_NAME, hex } from "../core/analyse";
import { KIND_COLOR } from "../palette";
import { regionAt, select, useCurrent, useStore } from "../store";
import { Grip } from "./bits";

/** The whole file as a drill core: material on top, randomness below. Drag to take a section. */
export function Core() {
  const ref = useRef<HTMLCanvasElement>(null), view = useRef<[number, number]>([0, 1]), spec = useCurrent(), h = useStore((s) => s.coreH);
  useEffect(() => { view.current = [0, spec?.bytes.length ?? 1]; }, [spec?.id]);
  useEffect(() => {
    const el = ref.current!, g = el.getContext("2d")!, base = document.createElement("canvas");
    let W = 0, H = 0, raf = 0, stale = true, brush: number | null = null, moved = false, pan: number | null = null;
    const n = spec?.bytes.length ?? 1, a = spec?.analysis, X = (at: number) => ((at - view.current[0]) / (view.current[1] - view.current[0])) * W, at = (x: number) => Math.max(0, Math.min(n, view.current[0] + (x / W) * (view.current[1] - view.current[0])));
    const bake = () => {
      const c = base.getContext("2d")!, d = Math.min(2, devicePixelRatio || 1), [v0, v1] = view.current, band = Math.max(14, (H - 20) * 0.34), foot = H - 17, top = band + 6;
      base.width = el.width; base.height = el.height; c.scale(d, d);
      if (a) {
        for (const r of a.regions) { const x = X(r.start), w = Math.max(0.6, X(r.end) - x); if (x > W || x + w < 0) continue; c.fillStyle = KIND_COLOR[r.kind]; c.globalAlpha = r.kind === "padding" ? 0.7 : 0.92; c.fillRect(x, 0, Math.max(0.6, w - (w > 3 ? 1 : 0)), band); }
        c.globalAlpha = 1;
        for (const r of a.regions) { const x = Math.max(0, X(r.start)), w = Math.min(W, X(r.end)) - x; c.font = "600 11px 'Instrument Sans Variable', sans-serif"; const t = KIND_NAME[r.kind]; if (r.kind !== "padding" && w > c.measureText(t).width + 14) { c.fillStyle = "#0c0d0f"; c.fillText(t, x + 7, band / 2 + 4); } }
        c.beginPath(); c.moveTo(0, foot);
        for (let x = 0; x <= W; x++) { const i0 = Math.floor((v0 + (x / W) * (v1 - v0)) / 64), i1 = Math.max(i0 + 1, Math.floor((v0 + ((x + 1) / W) * (v1 - v0)) / 64)); let m = 0; for (let i = i0; i < i1; i++) m = Math.max(m, a.blocks[Math.min(i, a.blocks.length - 1)]); c.lineTo(x, foot - (m / 255) * (foot - top)); }
        c.lineTo(W, foot); c.closePath(); c.fillStyle = "#2a2d33"; c.fill();
      }
      const step = [16, 64, 256, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304, 16777216].find((s) => (s / (v1 - v0)) * W > 74) ?? 16777216;
      c.font = "9.5px 'Martian Mono Variable', monospace"; c.fillStyle = "#6f706e";
      for (let t = Math.ceil(v0 / step) * step; t < v1; t += step) { const x = X(t); c.fillRect(x, foot, 1, 4); if (x < W - 56) c.fillText(hex(t), x + 4, H - 4); }
    };
    const draw = () => {
      raf = 0; if (!W) return;
      if (stale) { bake(); stale = false; }
      const s = useStore.getState(), foot = H - 17, d = Math.min(2, devicePixelRatio || 1);
      g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, el.width, el.height); g.drawImage(base, 0, 0); g.scale(d, d);
      if (s.selection) {
        const q = s.selection, x = X(q.start), x1 = Math.max(x + 1.5, X(q.end));
        g.fillStyle = "#0c0d0fb0"; g.fillRect(0, 0, Math.max(0, x), foot); g.fillRect(x1, 0, Math.max(0, W - x1), foot);
        if (q.mask) { g.fillStyle = "#e9e4d6"; const m = q.mask, sp = (view.current[1] - view.current[0]) / W; for (let i = 0; i < W; i++) { const b = Math.floor(at(i)), e = Math.max(b + 1, Math.min(m.length, Math.floor(b + sp))); let c = 0; for (let j = b; j < e; j++) c += m[j]; if (c) g.fillRect(i, foot - 2 - (c / (e - b)) * 12, 1, 2 + (c / (e - b)) * 12); } }
        g.strokeStyle = "#e9e4d6"; g.strokeRect(x + 0.5, 0.5, x1 - x - 1, foot - 1);
      }
      const bar = (o: number, c: string, w: number) => { if (o >= 0) { g.fillStyle = c; g.fillRect(X(o) - w / 2, 0, w, foot); } };
      if (s.hover >= 0) bar(s.hover, "#e9e4d6", 1);
      if (s.playing) bar(s.playAt, "#fff7e6", 2);
    };
    const ask = () => { raf ||= requestAnimationFrame(draw); };
    const ro = new ResizeObserver(() => { W = el.clientWidth; H = el.clientHeight; const d = Math.min(2, devicePixelRatio || 1); el.width = W * d; el.height = H * d; stale = true; draw(); });
    ro.observe(el); void document.fonts?.ready.then(() => { stale = true; ask(); });
    const un = useStore.subscribe((s, o) => { if (s.hover !== o.hover || s.selection !== o.selection || s.playAt !== o.playAt || s.playing !== o.playing) ask(); });
    const x = (e: MouseEvent) => e.clientX - el.getBoundingClientRect().left;
    const down = (e: PointerEvent) => { el.setPointerCapture(e.pointerId); moved = false; if (e.shiftKey || e.button === 1) pan = x(e); else brush = at(x(e)); };
    const move = (e: PointerEvent) => {
      const q = at(x(e));
      if (pan !== null) { const [a0, a1] = view.current, d = ((pan - x(e)) / W) * (a1 - a0), k = Math.max(-a0, Math.min(n - a1, d)); view.current = [a0 + k, a1 + k]; pan = x(e); stale = true; ask(); return; }
      if (brush === null) { useStore.setState({ hover: Math.min(n - 1, Math.floor(q)) }); return; }
      if (Math.abs(X(brush) - x(e)) > 3) moved = true;
      if (moved) select(Math.floor(brush), Math.ceil(q), "Section");
    };
    const up = (e: PointerEvent) => { if (brush !== null && !moved) { const r = regionAt(Math.min(n - 1, Math.floor(at(x(e))))); if (r) select(r.start, r.end, KIND_NAME[r.kind], true); } brush = pan = null; };
    const wheel = (e: WheelEvent) => { e.preventDefault(); const [a0, a1] = view.current, c = at(x(e)), f = Math.exp(Math.max(-100, Math.min(100, e.deltaY)) * 0.0022), s = Math.max(256, Math.min(n, (a1 - a0) * f)), l = Math.max(0, Math.min(n - s, c - (x(e) / W) * s)); view.current = [l, Math.min(n, l + s)]; stale = true; ask(); };
    const dbl = () => { view.current = [0, n]; stale = true; ask(); };
    const out = () => useStore.setState({ hover: -1 });
    const L = { pointerdown: down, pointermove: move, pointerup: up, pointercancel: up, dblclick: dbl, pointerleave: out } as Record<string, unknown>;
    for (const k in L) el.addEventListener(k, L[k] as EventListener);
    el.addEventListener("wheel", wheel, { passive: false });
    return () => { un(); ro.disconnect(); cancelAnimationFrame(raf); for (const k in L) el.removeEventListener(k, L[k] as EventListener); el.removeEventListener("wheel", wheel); };
  }, [spec?.id, spec?.analysis]);
  return <section aria-label="Core sample" className="relative shrink-0 border-t border-line bg-panel px-3 pt-3" style={{ height: h }}><Grip axis="y" label="Resize the core sample" className="-top-1" onMove={(d) => useStore.setState((s) => ({ coreH: Math.max(64, Math.min(240, s.coreH - d)) }))} /><canvas ref={ref} role="img" aria-label="The file from start to end. Drag to select a section, scroll to zoom." className="block size-full cursor-crosshair touch-none" /></section>;
}
