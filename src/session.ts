/**
 * What every terminal session (TN3270 through s3270, TN5250, VT over SSH or
 * telnet) offers the backend. The backend holds the rules (targets, the
 * secret-fill checks, waits, timeouts); a session only drives its protocol.
 */
import type {
  TerminalKey,
  TerminalProtocol,
  TerminalScreenText,
  TerminalTarget,
} from "@burdenoff/ui-engine/terminal";

import type { ScreenField, ScreenSnapshot } from "./screen.js";

/** Guard verified against the live screen immediately before writing a secret (H3). */
export interface SecretWriteGuard {
  expectedScreen: TerminalScreenText;
  target: TerminalTarget;
  /** Host-update revision captured before secret resolution, when supported. */
  expectedRevision?: number;
  /** Expected cursor position on the screen right before writing. */
  cursor: { row: number; col: number };
  /** Whether the screen is formatted (3270/5250) or unformatted (VT). */
  formatted: boolean;
  /** Expected target field geometry and protection/visibility attributes (formatted screens). */
  field?: ScreenField;
  /** Position where the secret write begins on formatted screens. */
  at?: { row: number; col: number };
}

export interface TerminalSession {
  readonly protocol: TerminalProtocol;
  /** True once the session ended, by `close()` or because the host went away. */
  readonly closed: boolean;
  /** The current screen. */
  snapshot(): Promise<ScreenSnapshot>;
  /** Resolve when the screen may have changed, or after `ms`, or when `signal` aborts. Never rejects. */
  waitForUpdate(ms: number, signal?: AbortSignal): Promise<void>;
  /** Move the cursor (formatted screens only). */
  moveCursor(row: number, col: number): Promise<void>;
  /** Type text at the cursor. The backend has already refused control characters. */
  typeText(text: string): Promise<void>;
  /** Clear the input field from the cursor to its end (formatted screens only). */
  eraseToEndOfField(): Promise<void>;
  /** Press one key from the fixed list. */
  pressKey(key: TerminalKey): Promise<void>;
  /**
   * Optional guarded secret write that verifies the live screen state
   * immediately before writing the secret (H3).
   */
  secretWrite?(guard: SecretWriteGuard, secret: string): Promise<void>;
  /** End the session and release everything it holds. Safe to call twice. */
  close(): Promise<void>;
}

/** A small promise-based signal for "something changed", shared by the stream sessions. */
export class ChangeSignal {
  private waiters: Array<() => void> = [];

  /** Wake every waiter. */
  notify(): void {
    const waiters = this.waiters;
    this.waiters = [];
    for (const wake of waiters) wake();
  }

  /** Resolve on the next `notify()`, after `ms`, or when `signal` aborts. */
  wait(ms: number, signal?: AbortSignal): Promise<void> {
    return new Promise((resolve) => {
      if (signal?.aborted) {
        resolve();
        return;
      }
      const done = () => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", done);
        this.waiters = this.waiters.filter((w) => w !== done);
        resolve();
      };
      const timer = setTimeout(done, Math.max(0, ms));
      signal?.addEventListener("abort", done, { once: true });
      this.waiters.push(done);
    });
  }
}
