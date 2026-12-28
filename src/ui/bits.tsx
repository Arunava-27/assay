import { useRef, type PointerEvent, type ReactNode } from "react";
const P: Record<string, string> = {
  map: "M2 2h5v5H2zM9 2h5v5H9zM9 9h5v5H9zM2 9h5v5H2z", cube: "M8 1.5l5.6 3.2v6.6L8 14.5l-5.6-3.2V4.7zM8 8l5.6-3.3M8 8L2.4 4.7M8 8v6.5", rows: "M2 3.5h12M2 6.5h12M2 9.5h12M2 12.5h7", trace: "M1.5 9l2-5 2.3 9L8.2 3l2.2 8 1.6-4 2.5 1", entropy: "M1.5 13.5h13M1.5 12l3-5 2.5 2 3-6.5 2 3.5 2.5-2", export: "M8 2.5v8M4.8 7.3L8 10.5l3.2-3.2M2.5 9.5v4h11v-4",
  search: "M7 12A5 5 0 107 2a5 5 0 000 10zM10.6 10.6L14 14", open: "M8 11V2.5M4.8 5.5L8 2.3l3.2 3.2M2.5 10.5v3h11v-3", close: "M4 4l8 8M12 4l-8 8", lasso: "M8 2.5c3.6 0 6 1.7 6 4s-2.4 4-6 4-6-1.7-6-4 2.4-4 6-4zM4.8 9.8c-1.4 1.6-.2 3.7 1.8 3.7",
  play: "M4.5 2.8v10.4l8.5-5.2z", stop: "M4 4h8v8H4z", mark: "M4 2h8v12l-4-3.2L4 14z", cut: "M2 5h9v9H2zM5 5V2h9v9h-3", left: "M2 3h12v10H2zM6 3v10", right: "M2 3h12v10H2zM10 3v10", home: "M2 6V2h4M10 2h4v4M14 10v4h-4M6 14H2v-4", save: "M8 2v8.5M4.8 7.5L8 10.7l3.2-3.2M2.5 13.5h11", next: "M6 3.5L10.5 8 6 12.5", prev: "M10 3.5L5.5 8l4.5 4.5", help: "M5.8 6a2.2 2.2 0 114 1.3c-.8.8-1.8 1-1.8 2.2M8 12v.6",
};
export const Icon = ({ n, s = 14 }: { n: string; s?: number }) => <svg width={s} height={s} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.35" strokeLinecap="round" strokeLinejoin="round" aria-hidden className="shrink-0"><path d={P[n]} /></svg>;
export function IconBtn({ n, label, on, keys, ...p }: { n: string; label: string; on?: boolean; keys?: string; onClick: () => void; disabled?: boolean }) {
  return <button {...p} aria-label={label} aria-pressed={on} title={keys ? `${label} (${keys})` : label} className={`grid size-7 shrink-0 place-items-center rounded-[4px] transition-colors ${on ? "bg-press text-bone" : "text-mute hover:bg-lift hover:text-bone"}`}><Icon n={n} /></button>;
}
export function Tabs<T extends string>({ items, value, onChange, label }: { items: [T, ReactNode][]; value: T; onChange: (v: T) => void; label: string }) {
  const ref = useRef<HTMLDivElement>(null);
  return (
    <div ref={ref} role="tablist" aria-label={label} className="flex shrink-0 gap-3 overflow-x-auto border-b border-line px-3 [scrollbar-width:none] [&>*]:shrink-0" onKeyDown={(e) => {
      const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
      if (!d) return;
      e.preventDefault(); e.stopPropagation();
      const i = (items.findIndex((x) => x[0] === value) + d + items.length) % items.length;
      onChange(items[i][0]); (ref.current?.children[i] as HTMLElement).focus();
    }}>
      {items.map(([k, t]) => <button key={k} role="tab" aria-selected={k === value} tabIndex={k === value ? 0 : -1} onClick={() => onChange(k)} className={`-mb-px flex h-9 items-center gap-1.5 border-b font-medium transition-colors ${k === value ? "border-bone text-bone" : "border-transparent text-mute hover:text-ink"}`}>{t}</button>)}
    </div>
  );
}
/** A drag handle between panels. Arrow keys work too. */
export function Grip({ axis, onMove, label, className = "" }: { axis: "x" | "y"; onMove: (d: number) => void; label: string; className?: string }) {
  const at = useRef(0), v = (e: PointerEvent) => (axis === "x" ? e.clientX : e.clientY);
  return <div role="separator" aria-label={label} aria-orientation={axis === "x" ? "vertical" : "horizontal"} tabIndex={0}
    className={`group absolute z-20 touch-none ${axis === "x" ? "inset-y-0 w-2 cursor-col-resize" : "inset-x-0 h-2 cursor-row-resize"} ${className}`}
    onPointerDown={(e) => { at.current = v(e); e.currentTarget.setPointerCapture(e.pointerId); }}
    onPointerMove={(e) => { if (e.currentTarget.hasPointerCapture(e.pointerId)) { onMove(v(e) - at.current); at.current = v(e); } }}
    onKeyDown={(e) => { const d = { ArrowLeft: -12, ArrowUp: -12, ArrowRight: 12, ArrowDown: 12 }[e.key]; if (d) { e.preventDefault(); e.stopPropagation(); onMove(d); } }}>
    <div className={`bg-mute opacity-0 transition-opacity group-hover:opacity-60 group-active:opacity-100 ${axis === "x" ? "mx-auto h-full w-px" : "mt-[3px] h-px w-full"}`} /></div>;
}
export const Swatch = ({ c }: { c: string }) => <i className="inline-block size-2 shrink-0 rounded-[1px]" style={{ background: c }} />;
const LEVEL = { high: 3, medium: 2, low: 1 } as const;
/** How sure a finding is, as a three-step meter. The reason is in the tooltip. */
export function Trust({ c, why }: { c: keyof typeof LEVEL; why: string }) {
  const name = `${c[0].toUpperCase()}${c.slice(1)} confidence`;
  return <span role="img" aria-label={name} title={`${name}. ${why}`} className="inline-flex h-[9px] shrink-0 items-end gap-[2px]">{[1, 2, 3].map((i) => <i key={i} className={`w-[3px] rounded-[1px] ${i <= LEVEL[c] ? "bg-bone" : "bg-edge"}`} style={{ height: 2 + i * 2.33 }} />)}</span>;
}
