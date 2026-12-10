/**
 * Reading from a host that may never stop sending (document 30 TM5).
 *
 * Every session shares one event loop with the other sessions, their timers
 * and the kill switch. What a host sends is worked through here in slices. A
 * session that uses up its allowance for a turn stops reading from its host,
 * rests for at least as long as it worked, and goes on (BOFF-20123). Nothing
 * is lost, and an ordinary host never gets near the allowance.
 */

/** The work one session may do in a turn: about one unit for each byte read or screen cell written. */
export const INBOUND_TURN_UNITS = 128 * 1024;
/** Work that comes in less than this long after a turn began counts towards that turn. */
export const INBOUND_TURN_MS = 10;
/** The shortest rest after a turn that used up its allowance. */
export const INBOUND_REST_MS = 5;
/** The most unread bytes one session may hold while it rests. A source that was told to pause stays far below it. */
export const MAX_INBOUND_QUEUE_BYTES = 4 * 1024 * 1024;

/** A stream that stops and starts its reading: a socket or an SSH channel. */
export interface InboundSource {
  pause(): unknown;
  resume(): unknown;
}

export interface InboundPumpOptions {
  source: InboundSource;
  /** Work through some bytes, and say what that cost in units. */
  process: (bytes: Uint8Array) => number;
  /** The source kept sending after it was told to pause: end the session. */
  overflow: () => void;
  /** The most bytes handed to `process` at once. */
  sliceBytes: number;
}

export class InboundPump {
  private queue: Uint8Array[] = [];
  private queuedBytes = 0;
  private units = 0;
  private turnStarted = 0;
  private rest: ReturnType<typeof setTimeout> | undefined;
  /** Set by `pause()`: the session itself asked for less. */
  private held = false;
  private stopped = false;
  private sourcePaused = false;
  private draining = false;

  constructor(private readonly options: InboundPumpOptions) {}

  /** Take bytes the host sent. */
  push(bytes: Uint8Array): void {
    if (this.stopped || bytes.length === 0) return;
    if (this.queuedBytes + bytes.length > MAX_INBOUND_QUEUE_BYTES) {
      this.stop();
      this.options.overflow();
      return;
    }
    this.queue.push(bytes);
    this.queuedBytes += bytes.length;
    this.drain();
  }

  /** Stop working and reading until `resume()`. */
  pause(): void {
    this.held = true;
    this.syncSource();
  }

  resume(): void {
    this.held = false;
    this.drain();
  }

  /** Drop what is left and never work again. Safe to call twice. */
  stop(): void {
    this.stopped = true;
    this.queue = [];
    this.queuedBytes = 0;
    clearTimeout(this.rest);
    this.rest = undefined;
  }

  private drain(): void {
    if (this.draining) return;
    this.draining = true;
    try {
      this.work();
    } finally {
      this.draining = false;
    }
    this.syncSource();
  }

  private work(): void {
    const began = performance.now();
    if (began - this.turnStarted >= INBOUND_TURN_MS) {
      this.turnStarted = began;
      this.units = 0;
    }
    while (!this.stopped && !this.held && this.rest === undefined) {
      if (this.units >= INBOUND_TURN_UNITS) {
        // Rest at least as long as the turn took, so a flooding host gets half the time at most.
        const worked = performance.now() - this.turnStarted;
        this.rest = setTimeout(
          () => {
            this.rest = undefined;
            this.turnStarted = performance.now();
            this.units = 0;
            this.drain();
          },
          Math.max(INBOUND_REST_MS, worked),
        );
        return;
      }
      const slice = this.nextSlice();
      if (!slice) return;
      this.units += this.options.process(slice);
    }
  }

  private nextSlice(): Uint8Array | undefined {
    const head = this.queue[0];
    if (!head) return undefined;
    const slice = head.subarray(0, this.options.sliceBytes);
    if (slice.length === head.length) this.queue.shift();
    else this.queue[0] = head.subarray(slice.length);
    this.queuedBytes -= slice.length;
    return slice;
  }

  /** The source reads only while nothing waits here and the session wants more. */
  private syncSource(): void {
    if (this.stopped) return;
    const pause = this.held || this.rest !== undefined;
    if (pause === this.sourcePaused) return;
    this.sourcePaused = pause;
    if (pause) this.options.source.pause();
    else this.options.source.resume();
  }
}
