/**
 * VT sessions over SSH or telnet, emulated with `@xterm/headless` (decision
 * D-P6-3; document 30 TM5).
 *
 * The host's data stream passes through `VtStreamFilter` first, so OSC
 * (clipboard OSC 52, hyperlinks OSC 8, titles), DCS, SOS, PM and APC strings
 * never reach the emulator; the emulator's own OSC and DCS handlers are also
 * set to swallow everything, and it may only answer the host with a cursor
 * position report or device attributes. Screen text is read from the
 * emulator's buffer with control characters removed. Scrollback is capped at
 * 10,000 lines, and pending inbound bytes are bounded with backpressure (M3).
 * A string sequence that never ends ends the session.
 *
 * The emulator does some control sequences once per count (scroll, insert or
 * delete lines, tab, repeat a character) in one go, so a few bytes could keep
 * the shared event loop busy for minutes. The filter lowers those counts to
 * the screen's size, which leaves the screen the same, and a handler drops any
 * that still asks for more. Host text reaches the emulator in pieces of at
 * most `VT_WRITE_PIECE` characters, and the emulator lets other work run
 * between pieces, so one piece is the longest it can hold up the others
 * (BOFF-20241).
 */
import { Terminal } from "@xterm/headless";
import type {
  TerminalKey,
  TerminalProtocol,
} from "@burdenoff/ui-engine/terminal";

import { TerminalDeskError } from "./errors.js";
import {
  isAllowedEmulatorReply,
  REPEAT_CONTROL_FINALS,
  repeatLimitFor,
  type RepeatLimits,
  stripControls,
  VtStreamFilter,
} from "./sanitize.js";
import { screenHasText, type ScreenSnapshot } from "./screen.js";
import {
  ChangeSignal,
  type SecretWriteGuard,
  type TerminalSession,
} from "./session.js";

/** The byte channel under a VT session: an SSH shell channel or a telnet socket. */
export interface VtChannel {
  write(data: string): void;
  /** Called with host output already decoded to text. */
  onData(listener: (text: string) => void): void;
  onClose(listener: () => void): void;
  /** Optional flow-control hooks to pause/resume host reads under backpressure. */
  pause?(): void;
  resume?(): void;
  close(): void;
}

export const VT_SCROLLBACK_LINES = 10_000;
/** Pending emulator write bytes above which the channel is paused (M3). */
export const VT_BACKPRESSURE_HIGH_WATER = 256 * 1024;
/** Hard cap on pending emulator write bytes; exceeding it closes the session (M3). */
export const VT_MAX_PENDING_BYTES = 1024 * 1024;
/** The most host characters handed to the emulator in one write (BOFF-20241). */
export const VT_WRITE_PIECE = 1024;

/** Text cut into pieces of at most `size` characters, never inside a surrogate pair. */
export function writePieces(text: string, size: number): string[] {
  const pieces: string[] = [];
  let start = 0;
  while (start < text.length) {
    let end = Math.min(text.length, start + size);
    const last = text.charCodeAt(end - 1);
    // Keep a high surrogate with the low surrogate after it.
    if (end < text.length && last >= 0xd800 && last <= 0xdbff) end--;
    pieces.push(text.slice(start, end));
    start = end;
  }
  return pieces;
}

/** What each key sends. Application cursor mode changes the arrow keys. */
function keySequence(
  key: TerminalKey,
  applicationCursor: boolean,
): string | undefined {
  const cursor = (final: string) =>
    applicationCursor ? `\u001bO${final}` : `\u001b[${final}`;
  const table: Partial<Record<TerminalKey, string>> = {
    ENTER: "\r",
    TAB: "\t",
    BACKTAB: "\u001b[Z",
    HOME: "\u001b[H",
    UP: cursor("A"),
    DOWN: cursor("B"),
    RIGHT: cursor("C"),
    LEFT: cursor("D"),
    CTRL_C: "\u0003",
    CTRL_D: "\u0004",
    PF1: "\u001bOP",
    PF2: "\u001bOQ",
    PF3: "\u001bOR",
    PF4: "\u001bOS",
    PF5: "\u001b[15~",
    PF6: "\u001b[17~",
    PF7: "\u001b[18~",
    PF8: "\u001b[19~",
    PF9: "\u001b[20~",
    PF10: "\u001b[21~",
    PF11: "\u001b[23~",
    PF12: "\u001b[24~",
  };
  return table[key];
}

export interface VtSessionOptions {
  protocol: Extract<TerminalProtocol, "ssh" | "telnet">;
  channel: VtChannel;
  cols?: number;
  rows?: number;
  /** Override pending-byte cap for tests. */
  maxPendingBytes?: number;
}

export class VtSession implements TerminalSession {
  readonly protocol: Extract<TerminalProtocol, "ssh" | "telnet">;
  private readonly terminal: Terminal;
  private readonly channel: VtChannel;
  private readonly filter: VtStreamFilter;
  private readonly changes = new ChangeSignal();
  private readonly maxPendingBytes: number;
  private ended = false;
  private disposed = false;
  private hostRevision = 0;
  private pendingBytes = 0;
  private pendingWrites = 0;
  private paused = false;

  constructor(options: VtSessionOptions) {
    this.protocol = options.protocol;
    this.channel = options.channel;
    this.maxPendingBytes = options.maxPendingBytes ?? VT_MAX_PENDING_BYTES;
    const limits: RepeatLimits = {
      lines: options.rows ?? 24,
      columns: options.cols ?? 80,
    };
    this.filter = new VtStreamFilter(limits);
    this.terminal = new Terminal({
      cols: limits.columns,
      rows: limits.lines,
      scrollback: VT_SCROLLBACK_LINES,
      allowProposedApi: true,
    });
    // Behind the filter: a repeating sequence that still asks for more than
    // the screen holds is dropped instead of run (BOFF-20241).
    for (const final of REPEAT_CONTROL_FINALS) {
      const limit = repeatLimitFor(final, limits) ?? 0;
      this.terminal.parser.registerCsiHandler({ final }, (params) =>
        params.some((param) =>
          (Array.isArray(param) ? param : [param]).some(
            (value) => value > limit,
          ),
        ),
      );
    }
    // Belt and braces behind the stream filter: swallow every OSC we know of and every DCS.
    for (const osc of [
      0, 1, 2, 4, 7, 8, 10, 11, 12, 52, 104, 110, 111, 112, 1337,
    ]) {
      this.terminal.parser.registerOscHandler(osc, () => true);
    }
    for (const final of ["q", "p", "|", "{", "}", "t", "s"]) {
      this.terminal.parser.registerDcsHandler({ final }, () => true);
      this.terminal.parser.registerDcsHandler(
        { intermediates: "$", final },
        () => true,
      );
      this.terminal.parser.registerDcsHandler(
        { intermediates: "+", final },
        () => true,
      );
    }
    this.terminal.onData((reply) => {
      if (!this.ended && isAllowedEmulatorReply(reply))
        this.channel.write(reply);
    });
    this.channel.onData((text) => {
      if (this.disposed || this.ended) return;
      const clean = this.filter.push(text);
      if (this.filter.overlong) {
        void this.close();
        return;
      }
      if (clean.length === 0) return;
      const byteLength = Buffer.byteLength(clean, "utf8");
      if (this.pendingBytes + byteLength > this.maxPendingBytes) {
        void this.close();
        return;
      }
      this.hostRevision++;
      this.pendingBytes += byteLength;
      this.pendingWrites++;
      if (!this.paused && this.pendingBytes >= VT_BACKPRESSURE_HIGH_WATER) {
        this.paused = true;
        this.channel.pause?.();
      }
      const pieces = writePieces(clean, VT_WRITE_PIECE);
      const lastPiece = pieces.length - 1;
      pieces.forEach((piece, index) => {
        // The emulator writes in order, so the last piece's callback means all of them are done.
        if (index < lastPiece) {
          this.terminal.write(piece);
          return;
        }
        this.terminal.write(piece, () => {
          this.pendingBytes = Math.max(0, this.pendingBytes - byteLength);
          this.pendingWrites = Math.max(0, this.pendingWrites - 1);
          if (
            this.paused &&
            !this.ended &&
            this.pendingBytes < VT_BACKPRESSURE_HIGH_WATER / 2
          ) {
            this.paused = false;
            this.channel.resume?.();
          }
          this.hostRevision++;
          this.changes.notify();
        });
      });
    });
    this.channel.onClose(() => {
      this.ended = true;
      this.changes.notify();
    });
  }

  get closed(): boolean {
    return this.ended;
  }

  private buildSnapshot(): ScreenSnapshot {
    const buffer = this.terminal.buffer.active;
    const { cols, rows } = this.terminal;
    const lines: string[] = [];
    for (let y = 0; y < rows; y++) {
      const line =
        buffer
          .getLine(buffer.viewportY + y)
          ?.translateToString(false, 0, cols) ?? "";
      lines.push(stripControls(line).padEnd(cols, " ").slice(0, cols));
    }
    return {
      rows,
      cols,
      cursor: { row: buffer.cursorY + 1, col: buffer.cursorX + 1 },
      lines,
      fields: [],
      formatted: false,
      revision: this.hostRevision,
    };
  }

  snapshot(): Promise<ScreenSnapshot> {
    return Promise.resolve(this.buildSnapshot());
  }

  /**
   * Synchronously verify the live VT buffer, revision, marker, and cursor
   * immediately before writing the secret (H3).
   */
  secretWrite(guard: SecretWriteGuard, secret: string): Promise<void> {
    this.assertOpen();
    if (
      this.pendingWrites > 0 ||
      (guard.expectedRevision !== undefined &&
        this.hostRevision !== guard.expectedRevision)
    ) {
      return Promise.reject(
        new TerminalDeskError(
          "TERMINAL_SECRET_FIELD_MISMATCH",
          "The robot did not type the password: the screen changed before typing",
          { reason: "SCREEN_CHANGED" },
        ),
      );
    }
    const live = this.buildSnapshot();
    if (
      live.formatted !== guard.formatted ||
      !screenHasText(live, guard.expectedScreen) ||
      live.cursor.row !== guard.cursor.row ||
      live.cursor.col !== guard.cursor.col
    ) {
      return Promise.reject(
        new TerminalDeskError(
          "TERMINAL_SECRET_FIELD_MISMATCH",
          "The robot did not type the password: the screen or cursor changed before typing",
          { reason: "SCREEN_CHANGED" },
        ),
      );
    }
    // Bind VT text targets to the active cursor row so a stale prompt scrolled
    // above a shell prompt can never authorize secret entry (H3).
    if ("text" in guard.target) {
      const cursorLine = live.lines[live.cursor.row - 1] ?? "";
      const prefixBeforeCursor = cursorLine.slice(
        0,
        Math.max(0, live.cursor.col - 1),
      );
      if (!prefixBeforeCursor.includes(guard.target.text.equals)) {
        return Promise.reject(
          new TerminalDeskError(
            "TERMINAL_SECRET_FIELD_MISMATCH",
            "The robot did not type the password: the prompt is not on the cursor's row",
            { reason: "VT_CURSOR_ROW" },
          ),
        );
      }
    }
    this.channel.write(secret);
    return Promise.resolve();
  }

  waitForUpdate(ms: number, signal?: AbortSignal): Promise<void> {
    if (this.ended) return Promise.resolve();
    return this.changes.wait(ms, signal);
  }

  moveCursor(): Promise<void> {
    return Promise.reject(
      new TerminalDeskError(
        "UNSUPPORTED_ON_DESK",
        "A VT session cannot move the cursor to a position",
        {
          reason: "VT_CURSOR",
        },
      ),
    );
  }

  typeText(text: string): Promise<void> {
    this.assertOpen();
    this.channel.write(text);
    return Promise.resolve();
  }

  eraseToEndOfField(): Promise<void> {
    return Promise.reject(
      new TerminalDeskError(
        "UNSUPPORTED_ON_DESK",
        "A VT screen has no fields",
        { reason: "VT_HAS_NO_FIELDS" },
      ),
    );
  }

  pressKey(key: TerminalKey): Promise<void> {
    this.assertOpen();
    const sequence = keySequence(
      key,
      this.terminal.modes.applicationCursorKeysMode,
    );
    if (sequence === undefined) {
      return Promise.reject(
        new TerminalDeskError(
          "UNSUPPORTED_ON_DESK",
          `The key ${key} does not exist on a VT terminal`,
          {
            reason: "KEY_NOT_ON_VT",
          },
        ),
      );
    }
    this.channel.write(sequence);
    return Promise.resolve();
  }

  close(): Promise<void> {
    const wasOpen = !this.ended;
    this.ended = true;
    // Always invoke channel.close() so underlying transport disposal runs even if
    // the remote shell closed first (M6).
    this.channel.close();
    if (wasOpen) this.changes.notify();
    if (!this.disposed) {
      this.disposed = true;
      this.terminal.dispose();
    }
    return Promise.resolve();
  }

  private assertOpen(): void {
    if (this.ended) {
      throw new TerminalDeskError(
        "DESK_UNAVAILABLE",
        "The terminal session has ended",
        {
          reason: "session_closed",
        },
      );
    }
  }
}
