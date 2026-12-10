/**
 * TN5250 sessions: the in-house subset of decision D-P6-3 over telnet
 * (RFC 1205, RFC 2877) on a TLS or, when the connection allows it, a plain
 * TCP stream (`transport.ts`).
 *
 * - Telnet options: TERMINAL-TYPE, END-OF-RECORD and BINARY only. Anything
 *   else the host asks for (NEW-ENVIRON auto sign-on among them) is refused,
 *   so no device name, user or password ever travels in negotiation.
 * - Records are General Data Stream records (`0x12A0`). The header is
 *   checked and the data goes through `Display5250`, which bounds-checks
 *   every length and address (document 30 TM5). A record that fails a check
 *   is dropped whole; a host that sends more than 64 KiB in one record, or
 *   whose records never end, is cut off. A host that sends records faster
 *   than they are worth reading is read more slowly (`inbound.ts`).
 * - Non-display fields are blanked in every screen read (TM1).
 */
import type { Socket } from "node:net";
import type { TLSSocket } from "node:tls";

import type {
  RobotCredentialTerminal,
  TerminalKey,
} from "@burdenoff/ui-engine/terminal";

import { TerminalDeskError } from "../errors.js";
import { InboundPump } from "../inbound.js";
import { writeBounded } from "../outbound.js";
import { stripControls } from "../sanitize.js";
import {
  resolveTarget,
  roomInField,
  screenHasText,
  type ScreenField,
  type ScreenSnapshot,
} from "../screen.js";
import {
  ChangeSignal,
  type SecretWriteGuard,
  type TerminalSession,
} from "../session.js";
import {
  OPT_BINARY,
  OPT_EOR,
  OPT_TTYPE,
  TelnetParser,
  telnetEncode,
} from "../telnet.js";
import { openStream, type OpenStreamOptions } from "../transport.js";
import { type CodePage, codePageOf } from "./codepages.js";
import {
  Display5250,
  type HostRequest,
  isNonDisplay,
  screenSizeOf,
  StreamError,
} from "./display.js";

/** GDS record type of a 5250 record. */
const GDS_RECORD_TYPE = 0x12a0;
/** Length of the record header: length (2), type (2), reserved (2), variable header length (1), flags (2), opcode (1). */
export const RECORD_HEADER_LENGTH = 10;
/** The largest record the subset accepts from a host. */
export const MAX_RECORD_BYTES = 65_536;
/** Maximum host-triggered replies answered from a single record (M3). */
export const MAX_REPLIES_PER_RECORD = 8;

export const OPCODE = {
  noOp: 0x00,
  invite: 0x01,
  outputOnly: 0x02,
  putGet: 0x03,
  saveScreen: 0x04,
  restoreScreen: 0x05,
  readImmediate: 0x06,
  readScreen: 0x08,
  cancelInvite: 0x0a,
} as const;

/** First flag byte: ATN (attention key) and SRQ (system request). */
const FLAG_ATN = 0x40;
const FLAG_SRQ = 0x04;

/** AID bytes of the keys a step may press. */
const AID: Partial<Record<TerminalKey, number>> = {
  ENTER: 0xf1,
  CLEAR: 0xbd,
  PF1: 0x31,
  PF2: 0x32,
  PF3: 0x33,
  PF4: 0x34,
  PF5: 0x35,
  PF6: 0x36,
  PF7: 0x37,
  PF8: 0x38,
  PF9: 0x39,
  PF10: 0x3a,
  PF11: 0x3b,
  PF12: 0x3c,
  PF13: 0xb1,
  PF14: 0xb2,
  PF15: 0xb3,
  PF16: 0xb4,
  PF17: 0xb5,
  PF18: 0xb6,
  PF19: 0xb7,
  PF20: 0xb8,
  PF21: 0xb9,
  PF22: 0xba,
  PF23: 0xbb,
  PF24: 0xbc,
};

/** The AID byte of a key, if the key sends the screen to the host. */
export function aidOf(key: TerminalKey): number | undefined {
  return AID[key];
}

/** A record header for the wire: length, GDS type, reserved, variable header length 4, flags, opcode. */
export function recordHeader(
  dataLength: number,
  opcode: number,
  flags = 0,
): number[] {
  const length = RECORD_HEADER_LENGTH + dataLength;
  return [
    (length >> 8) & 0xff,
    length & 0xff,
    0x12,
    0xa0,
    0x00,
    0x00,
    0x04,
    flags & 0xff,
    0x00,
    opcode,
  ];
}

/** A parsed record: its opcode, first flag byte and data. */
export interface Record5250 {
  opcode: number;
  flags: number;
  data: Uint8Array;
}

/** Parse one record (the bytes between two IAC EOR). Throws `StreamError` on a malformed header. */
export function parseRecord(bytes: Uint8Array): Record5250 {
  if (bytes.length < RECORD_HEADER_LENGTH)
    throw new StreamError("record shorter than its header");
  const length = ((bytes[0] ?? 0) << 8) | (bytes[1] ?? 0);
  if (length !== bytes.length)
    throw new StreamError("record length does not match");
  const type = ((bytes[2] ?? 0) << 8) | (bytes[3] ?? 0);
  if (type !== GDS_RECORD_TYPE) throw new StreamError("not a 5250 record");
  const variable = bytes[6] ?? 0;
  // The variable header holds itself (1), the flags (2) and the opcode (1) at least.
  if (variable < 4 || 6 + variable > bytes.length)
    throw new StreamError("variable header length");
  return {
    flags: bytes[7] ?? 0,
    opcode: bytes[6 + variable - 1] ?? 0,
    data: bytes.subarray(6 + variable),
  };
}

/**
 * The reply to a 5250 Query (IBM 5494 Functions Reference, Query reply):
 * cursor 0,0, AID 0x88, then the device: a 5250 emulator (class 0x0600),
 * display, type 3179 model 002, standard keyboard.
 */
export function queryReply(): Uint8Array {
  const ebcdic = (text: string) => [...text].map((c) => 0xf0 + Number(c));
  const body = [
    0xd9,
    0x70,
    0x80,
    0x06,
    0x00,
    0x01,
    0x01,
    0x00,
    ...new Array<number>(16).fill(0),
    0x01,
    ...ebcdic("3179"),
    ...ebcdic("002"),
    0x02,
    0x00,
    0x00,
    0x00,
    0x61,
    0x50,
    0x00,
    0x01,
    0x00,
    0x00,
    0x00,
    0x00,
    0x01,
    0x10,
  ];
  while (body.length < 56) body.push(0x00);
  const length = body.length + 2;
  return Uint8Array.from([
    0x00,
    0x00,
    0x88,
    (length >> 8) & 0xff,
    length & 0xff,
    ...body,
  ]);
}

export interface Tn5250SessionOptions {
  settings: RobotCredentialTerminal;
  timeoutMs: number;
  signal?: AbortSignal;
  /** Pre-resolved numeric IP address pinned by the caller. */
  resolvedAddress?: string;
  /** Allow loopback/private/link-local addresses when explicitly approved by policy. */
  allowPrivateAddresses?: boolean;
  /** Injectable DNS lookup for direct callers that do not pass `resolvedAddress`. */
  lookup?: OpenStreamOptions["lookup"];
  /** Replaces the socket factories. Tests only. */
  connectTcp?: OpenStreamOptions["connectTcp"];
  connectTls?: OpenStreamOptions["connectTls"];
  /** How long an AID key waits for the host to unlock the keyboard (default 10 seconds). */
  keyboardWaitMs?: number;
}

/** How long an AID key waits for the host to unlock the keyboard. */
export const KEYBOARD_WAIT_MS = 10_000;

export class Tn5250Session implements TerminalSession {
  readonly protocol = "tn5250" as const;
  private readonly socket: Socket | TLSSocket;
  private readonly display: Display5250;
  private readonly codePage: CodePage;
  private readonly parser: TelnetParser;
  private readonly changes = new ChangeSignal();
  private readonly inbound: InboundPump;
  /** What the host's records have cost so far, for the pump. */
  private work = 0;
  private record: number[] = [];
  private recordTooLong = false;
  private ended = false;
  /** Set once the host painted anything, so connect can tell a live host from a silent port. */
  private painted = false;
  /** Monotonic revision incremented on every valid host record (H3). */
  private hostRevision = 0;
  /** How long an AID key waits for the keyboard. */
  keyboardWaitMs = KEYBOARD_WAIT_MS;

  private constructor(
    socket: Socket | TLSSocket,
    display: Display5250,
    codePage: CodePage,
    device: string,
  ) {
    this.socket = socket;
    this.display = display;
    this.codePage = codePage;
    this.parser = new TelnetParser(
      {
        will: [OPT_TTYPE, OPT_EOR, OPT_BINARY],
        do: [OPT_EOR, OPT_BINARY],
        terminalType: device,
      },
      (bytes) => this.onData(bytes),
      () => this.onRecord(),
    );
    this.inbound = new InboundPump({
      source: socket,
      sliceBytes: 1024,
      overflow: () => socket.destroy(),
      process: (bytes) => this.receive(bytes),
    });
    socket.on("data", (chunk: Buffer) => this.inbound.push(chunk));
    socket.on("error", () => socket.destroy());
    socket.on("close", () => {
      this.ended = true;
      this.inbound.stop();
      this.changes.notify();
    });
  }

  /** Work through bytes from the host. Returns what they cost. */
  private receive(bytes: Uint8Array): number {
    const before = this.work;
    const reply = this.parser.push(bytes);
    if (this.parser.overlong) {
      this.inbound.stop();
      this.socket.destroy();
    } else if (reply.length > 0 && !this.ended) this.write(reply);
    return bytes.length + this.work - before;
  }

  /** Open the stream, negotiate and wait for the host's first screen. */
  static async open(options: Tn5250SessionOptions): Promise<Tn5250Session> {
    const codePage = codePageOf(options.settings.codePage);
    if (!codePage) {
      throw new TerminalDeskError(
        "UNSUPPORTED_ON_DESK",
        "The code page is not supported for TN5250",
        {
          reason: "CODE_PAGE",
        },
      );
    }
    let size: { rows: number; cols: number; device: string };
    try {
      size = screenSizeOf(options.settings.terminalModel);
    } catch {
      throw new TerminalDeskError(
        "UNSUPPORTED_ON_DESK",
        "The terminal model is not supported for TN5250",
        {
          reason: "TERMINAL_MODEL",
        },
      );
    }
    const socket = await openStream({
      settings: options.settings,
      timeoutMs: options.timeoutMs,
      ...(options.signal ? { signal: options.signal } : {}),
      ...(options.resolvedAddress !== undefined
        ? { resolvedAddress: options.resolvedAddress }
        : {}),
      ...(options.allowPrivateAddresses ? { allowPrivateAddresses: true } : {}),
      ...(options.lookup ? { lookup: options.lookup } : {}),
      ...(options.connectTcp ? { connectTcp: options.connectTcp } : {}),
      ...(options.connectTls ? { connectTls: options.connectTls } : {}),
    });
    const session = new Tn5250Session(
      socket,
      new Display5250(size.rows, size.cols),
      codePage,
      size.device,
    );
    if (options.keyboardWaitMs !== undefined)
      session.keyboardWaitMs = options.keyboardWaitMs;
    const deadline = Date.now() + options.timeoutMs;
    while (
      !session.painted &&
      !session.ended &&
      Date.now() < deadline &&
      !options.signal?.aborted
    ) {
      await session.changes.wait(
        Math.min(500, deadline - Date.now()),
        options.signal,
      );
    }
    if (!session.painted) {
      await session.close();
      throw new TerminalDeskError(
        "TERMINAL_CONNECT_FAILED",
        "The host did not send a 5250 screen",
        {
          reason: options.signal?.aborted ? "cancelled" : "no_screen",
        },
      );
    }
    return session;
  }

  get closed(): boolean {
    return this.ended;
  }

  private onData(bytes: Uint8Array): void {
    if (this.recordTooLong) return;
    if (this.record.length + bytes.length > MAX_RECORD_BYTES) {
      // A record that never ends: drop it and cut the host off.
      this.recordTooLong = true;
      this.record = [];
      this.socket.destroy();
      return;
    }
    for (const byte of bytes) this.record.push(byte);
  }

  private onRecord(): void {
    const bytes = Uint8Array.from(this.record);
    this.record = [];
    if (this.recordTooLong) return;
    let requests: HostRequest[] = [];
    let opcode: number;
    try {
      const record = parseRecord(bytes);
      opcode = record.opcode;
      if (record.data.length > 0) {
        try {
          requests = this.display.applyRecord(record.data);
        } finally {
          this.work += this.display.lastRecordWork;
        }
      }
      this.painted = true;
      this.hostRevision++;
    } catch (err) {
      // A malformed record is dropped whole; the screen keeps what earlier records painted.
      if (!(err instanceof StreamError)) throw err;
      return;
    }
    if (opcode === OPCODE.cancelInvite) this.send(OPCODE.cancelInvite, []);
    let repliesSent = 0;
    for (const request of requests) {
      if (request.kind !== "read") {
        if (repliesSent >= MAX_REPLIES_PER_RECORD) break;
        repliesSent++;
      }
      this.answer(request);
    }
    this.changes.notify();
  }

  private answer(request: HostRequest): void {
    switch (request.kind) {
      case "query":
        this.send(OPCODE.noOp, queryReply());
        break;
      case "readImmediate":
        this.send(OPCODE.putGet, this.display.aidResponse(0x00, true));
        break;
      case "readScreen":
        this.send(OPCODE.noOp, this.display.screenBytes());
        break;
      case "saveScreen":
        this.send(OPCODE.noOp, this.display.saveBytes());
        break;
      case "read":
        // The host waits for an AID key; nothing to send yet.
        break;
    }
  }

  private send(opcode: number, data: ArrayLike<number>, flags = 0): void {
    if (this.ended) return;
    const record = Uint8Array.from([
      ...recordHeader(data.length, opcode, flags),
      ...Array.from(data),
    ]);
    this.write(telnetEncode(record, true));
  }

  /** Send bytes, or cut off a host that asks for more than it reads. */
  private write(bytes: Uint8Array): void {
    this.work += bytes.length;
    writeBounded(this.socket, bytes, () => this.socket.destroy());
  }

  private buildSnapshot(): ScreenSnapshot {
    const { rows, cols } = this.display;
    const lines = this.display
      .lines(this.codePage)
      .map((line) => stripControls(line));
    const fields: ScreenField[] = this.display.fields.map((field) => ({
      row: Math.floor(field.start / cols) + 1,
      col: (field.start % cols) + 1,
      length: field.length,
      protected: !Display5250.isInput(field),
      hidden: isNonDisplay(field.attribute),
    }));
    const cursor = this.display.cursor;
    return {
      rows,
      cols,
      cursor: { row: Math.floor(cursor / cols) + 1, col: (cursor % cols) + 1 },
      lines,
      fields,
      formatted: fields.length > 0,
      revision: this.hostRevision,
    };
  }

  snapshot(): Promise<ScreenSnapshot> {
    return Promise.resolve(this.buildSnapshot());
  }

  /**
   * Synchronously verify the live screen, target field attributes, and capacity
   * immediately before moving, erasing, and writing the secret (H3).
   */
  secretWrite(guard: SecretWriteGuard, secret: string): Promise<void> {
    this.assertOpen();
    if (
      guard.expectedRevision !== undefined &&
      this.hostRevision !== guard.expectedRevision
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
    if (!live.formatted || !guard.formatted || !guard.field || !guard.at) {
      return Promise.reject(
        new TerminalDeskError(
          "TERMINAL_SECRET_FIELD_MISMATCH",
          "The robot did not type the password: the screen changed before typing",
          { reason: "SCREEN_CHANGED" },
        ),
      );
    }
    if (!screenHasText(live, guard.expectedScreen)) {
      return Promise.reject(
        new TerminalDeskError(
          "TERMINAL_SECRET_FIELD_MISMATCH",
          "The robot did not type the password: the screen changed before typing",
          { reason: "SCREEN_CHANGED" },
        ),
      );
    }
    let resolved;
    try {
      resolved = resolveTarget(live, guard.target);
    } catch {
      return Promise.reject(
        new TerminalDeskError(
          "TERMINAL_SECRET_FIELD_MISMATCH",
          "The robot did not type the password: the field changed before typing",
          { reason: "SCREEN_CHANGED" },
        ),
      );
    }
    const field = resolved.field;
    if (
      !field ||
      field.protected ||
      !field.hidden ||
      field.row !== guard.field.row ||
      field.col !== guard.field.col ||
      field.length !== guard.field.length
    ) {
      return Promise.reject(
        new TerminalDeskError(
          "TERMINAL_SECRET_FIELD_MISMATCH",
          "The robot did not type the password: the field changed before typing",
          { reason: "SCREEN_CHANGED" },
        ),
      );
    }
    const at =
      "field" in guard.target
        ? { row: field.row, col: field.col }
        : { row: resolved.row, col: resolved.col };
    if (at.row !== guard.at.row || at.col !== guard.at.col) {
      return Promise.reject(
        new TerminalDeskError(
          "TERMINAL_SECRET_FIELD_MISMATCH",
          "The robot did not type the password: the cursor target changed before typing",
          { reason: "SCREEN_CHANGED" },
        ),
      );
    }
    if (secret.length > roomInField(live, field, at.row, at.col)) {
      return Promise.reject(
        new TerminalDeskError(
          "TERMINAL_SECRET_FIELD_MISMATCH",
          "The robot did not type the password: it is longer than the field",
          { reason: "SECRET_LONGER_THAN_FIELD" },
        ),
      );
    }
    const bytes: number[] = [];
    for (const char of secret) {
      const byte = this.codePage.toByte(char);
      if (byte === undefined) {
        return Promise.reject(
          new TerminalDeskError(
            "UNSUPPORTED_ON_DESK",
            "The text has a character the code page cannot send",
            { reason: "CODE_PAGE_CHARACTER" },
          ),
        );
      }
      bytes.push(byte);
    }
    this.local(() => {
      this.display.moveCursor(at.row, at.col);
      this.display.eraseToEndOfField();
      this.display.typeAtCursor(bytes);
    });
    return Promise.resolve();
  }

  waitForUpdate(ms: number, signal?: AbortSignal): Promise<void> {
    if (this.ended) return Promise.resolve();
    return this.changes.wait(ms, signal);
  }

  async moveCursor(row: number, col: number): Promise<void> {
    this.assertOpen();
    this.local(() => this.display.moveCursor(row, col));
  }

  async typeText(text: string): Promise<void> {
    this.assertOpen();
    const bytes: number[] = [];
    for (const char of text) {
      const byte = this.codePage.toByte(char);
      if (byte === undefined) {
        throw new TerminalDeskError(
          "UNSUPPORTED_ON_DESK",
          "The text has a character the code page cannot send",
          {
            reason: "CODE_PAGE_CHARACTER",
          },
        );
      }
      bytes.push(byte);
    }
    this.local(() => this.display.typeAtCursor(bytes));
  }

  async eraseToEndOfField(): Promise<void> {
    this.assertOpen();
    this.local(() => this.display.eraseToEndOfField());
  }

  async pressKey(key: TerminalKey): Promise<void> {
    this.assertOpen();
    switch (key) {
      case "TAB":
        this.display.tab(false);
        return;
      case "BACKTAB":
        this.display.tab(true);
        return;
      case "HOME": {
        const first = this.display.fields.find((f) => Display5250.isInput(f));
        this.display.cursor = first ? first.start : 0;
        return;
      }
      case "UP":
        this.display.step(-1, 0);
        return;
      case "DOWN":
        this.display.step(1, 0);
        return;
      case "LEFT":
        this.display.step(0, -1);
        return;
      case "RIGHT":
        this.display.step(0, 1);
        return;
      case "ERASE_EOF":
        this.local(() => this.display.eraseToEndOfField());
        return;
      case "RESET":
        this.display.errorBytes = null;
        this.display.errorLine = null;
        return;
      case "SYSREQ":
        this.send(OPCODE.noOp, [], FLAG_SRQ);
        return;
      case "ATTN":
        this.send(OPCODE.noOp, [], FLAG_ATN);
        return;
      default:
        break;
    }
    const aid = aidOf(key);
    if (aid === undefined) {
      throw new TerminalDeskError(
        "UNSUPPORTED_ON_DESK",
        `The key ${key} does not exist on a 5250 terminal`,
        {
          reason: "KEY_NOT_ON_5250",
        },
      );
    }
    // An AID goes out only while the host waits for one; give the host a moment to unlock.
    const deadline = Date.now() + this.keyboardWaitMs;
    while (
      this.display.pendingRead === null &&
      !this.ended &&
      Date.now() < deadline
    ) {
      await this.changes.wait(Math.min(250, deadline - Date.now()));
    }
    this.assertOpen();
    if (this.display.pendingRead === null) {
      throw new TerminalDeskError(
        "TERMINAL_WAIT_TIMEOUT",
        "The host did not unlock the keyboard",
        {
          reason: "KEYBOARD_LOCKED",
        },
      );
    }
    const response = this.display.aidResponse(aid, key !== "CLEAR");
    this.display.pendingRead = null;
    this.display.errorBytes = null;
    this.display.errorLine = null;
    this.send(OPCODE.putGet, response);
  }

  close(): Promise<void> {
    if (!this.ended) {
      this.ended = true;
      this.inbound.stop();
      this.socket.destroy();
      this.changes.notify();
    }
    return Promise.resolve();
  }

  private assertOpen(): void {
    if (this.ended) {
      throw new TerminalDeskError(
        "DESK_UNAVAILABLE",
        "The terminal session has ended",
        { reason: "session_closed" },
      );
    }
  }

  /** Run a local screen edit; a refused edit (outside an input field, too long) is a target problem. */
  private local(edit: () => void): void {
    try {
      edit();
    } catch (err) {
      if (!(err instanceof StreamError)) throw err;
      throw new TerminalDeskError(
        "TARGET_NOT_FOUND",
        "The terminal refused the input at that position",
        {
          reason: "FIELD_REFUSED",
        },
      );
    }
  }
}
