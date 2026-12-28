/** Plays raw bytes as 8-bit audio, quietly: arbitrary data can be harsh. */
let ctx: AudioContext | null = null, node: AudioBufferSourceNode | null = null, raf = 0;
export function stop() { cancelAnimationFrame(raf); if (node) { node.onended = null; try { node.stop(); } catch { /* already ended */ } node = null; } }
export function play(bytes: Uint8Array, rate: number, tick: (byte: number) => void, done: () => void) {
  stop();
  ctx ??= new AudioContext();
  void ctx.resume();
  const b = ctx.createBuffer(1, bytes.length, rate), ch = b.getChannelData(0), gain = ctx.createGain();
  for (let i = 0; i < bytes.length; i++) ch[i] = (bytes[i] - 128) / 128;
  gain.gain.value = 0.3;
  node = ctx.createBufferSource(); node.buffer = b; node.connect(gain).connect(ctx.destination);
  const t0 = ctx.currentTime, c = ctx, step = () => { tick(Math.min(bytes.length - 1, (c.currentTime - t0) * rate)); raf = requestAnimationFrame(step); };
  node.onended = () => { stop(); done(); };
  node.start(); step();
}
