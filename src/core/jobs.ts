/** The part of a Worker the queue needs. */
export interface Port<M = unknown> { postMessage(job: unknown): void; terminate(): void; onmessage: ((e: { data: M }) => void) | null }

/** Runs jobs on a worker one at a time. Analysis cannot be interrupted from inside, so cancelling the running job
 *  terminates its worker and carries on with a fresh one. */
export class Jobs<J extends { id: string }, M extends { id: string }> {
  private queue: J[] = [];
  private running: string | null = null;
  private port: Port<M> | null = null;
  constructor(private spawn: () => Port<M>, private finished: (m: M) => boolean, private deliver: (m: M) => void) {}

  add(job: J) { this.queue.push(job); this.pump(); }
  /** True if the job was waiting or running. */
  cancel(id: string): boolean {
    const waiting = this.queue.length;
    this.queue = this.queue.filter((j) => j.id !== id);
    if (this.running !== id) return this.queue.length < waiting;
    this.port?.terminate(); this.port = null; this.running = null;
    this.pump();
    return true;
  }
  private pump() {
    if (this.running || !this.queue.length) return;
    const job = this.queue.shift()!;
    this.running = job.id;
    if (!this.port) {
      const port = (this.port = this.spawn());
      port.onmessage = (e) => {
        // A terminated worker can still have messages in flight; only the current worker's current job counts.
        if (port !== this.port || e.data.id !== this.running) return;
        this.deliver(e.data);
        if (this.finished(e.data)) { this.running = null; this.pump(); }
      };
    }
    this.port.postMessage(job);
  }
}
