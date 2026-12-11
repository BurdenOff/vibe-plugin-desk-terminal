/**
 * Text that comes from a terminal host is untrusted (document 26 DR11,
 * document 30 TM5). These helpers remove what must never reach logs, run
 * data or the VT emulator.
 */

/**
 * Whether a code point is a C0 or C1 control character, DEL, or one of the
 * Unicode bidirectional marks, overrides and isolates that could make screen
 * text read differently from what it is.
 */
export function isControlCodePoint(code: number): boolean {
  return (
    code <= 0x1f ||
    (code >= 0x7f && code <= 0x9f) ||
    code === 0x200e ||
    code === 0x200f ||
    (code >= 0x202a && code <= 0x202e) ||
    (code >= 0x2066 && code <= 0x2069)
  );
}

/** Screen text with every control character replaced by a space (positions stay where they are). */
export function stripControls(text: string): string {
  let out = "";
  for (const char of text) {
    out += isControlCodePoint(char.codePointAt(0) ?? 0) ? " " : char;
  }
  return out;
}

/** Whether a text holds any control character (step text with one is refused, TM4). */
export function hasControls(text: string): boolean {
  for (const char of text) {
    if (isControlCodePoint(char.codePointAt(0) ?? 0)) return true;
  }
  return false;
}

const ESC = 0x1b;
const BEL = 0x07;

/** The longest string sequence a host may send: far more than a title, a link or a clipboard needs. */
export const MAX_CONTROL_STRING = 1024 * 1024;

const CAN = 0x18;
const SUB = 0x1a;
const DEL = 0x7f;
/** The 8-bit form of `ESC [`. */
const C1_CSI = 0x9b;

/**
 * The longest control sequence (`ESC [` ... final) passed on. Real ones,
 * colours with many parameters included, stay well under it; a longer one is
 * dropped whole, so no count can hide behind padding.
 */
export const MAX_CONTROL_SEQUENCE = 128;

/**
 * The most a host may ask for at once in a control sequence whose emulator
 * handler repeats its work once per count (BOFF-20241): scroll up or down
 * (`S`, `T`), insert or delete lines (`L`, `M`), tab forward or back (`I`,
 * `Z`) and repeat the last character (`b`). Scrolling, inserting or deleting
 * more lines than the screen has gives the same screen as the screen's
 * height, and tabbing or repeating past the line's width gives the same as
 * the width, so a count is lowered to these without changing what the
 * screen shows.
 */
export interface RepeatLimits {
  /** The screen's height in rows. */
  lines: number;
  /** The screen's width in columns. */
  columns: number;
}

/** Which limit applies to each repeating final byte. */
const REPEAT_FINALS: Readonly<Record<string, keyof RepeatLimits>> = {
  S: "lines",
  T: "lines",
  L: "lines",
  M: "lines",
  I: "columns",
  Z: "columns",
  b: "columns",
};

/** The final bytes whose counts `RepeatLimits` bound. */
export const REPEAT_CONTROL_FINALS = Object.keys(REPEAT_FINALS);

/** The limit for a final byte, or undefined when it does not repeat. */
export function repeatLimitFor(
  final: string,
  limits: RepeatLimits,
): number | undefined {
  const key = REPEAT_FINALS[final];
  return key === undefined ? undefined : limits[key];
}

type FilterState = "text" | "esc" | "csi" | "csiDrop" | "string" | "stringEsc";

/**
 * A streaming filter for a VT data stream that drops every string control
 * sequence before it reaches the emulator: OSC (`ESC ]`, which carries the
 * clipboard (OSC 52), hyperlinks (OSC 8) and window titles), DCS (`ESC P`),
 * SOS (`ESC X`), PM (`ESC ^`) and APC (`ESC _`), and their 8-bit C1 forms.
 * A string ends at BEL or ST (`ESC \` or U+009C). The filter keeps its state
 * between chunks, so a sequence split across reads is still dropped. A host
 * whose string passes `MAX_CONTROL_STRING` is cut off (`overlong`).
 *
 * Given `RepeatLimits`, it also lowers the counts of the control sequences
 * that repeat their work per count (`ESC [ 2147483647 S` would otherwise keep
 * the emulator busy for an hour), and drops any control sequence longer than
 * `MAX_CONTROL_SEQUENCE`. Inside a control sequence it follows the emulator's
 * parser: C0 controls act at once, DEL is ignored, `ESC`, CAN, SUB, a C1
 * control or any other character ends the sequence unfinished.
 */
export class VtStreamFilter {
  private state: FilterState = "text";
  private stringLength = 0;
  /** The control sequence read so far, its opener included. */
  private sequence = "";

  constructor(private readonly limits?: RepeatLimits) {}

  /** The host sent a string past the cap, or one that never ends: the caller ends the session. */
  get overlong(): boolean {
    return this.stringLength > MAX_CONTROL_STRING;
  }

  /** The chunk with string sequences removed and repeat counts bounded. */
  push(chunk: string): string {
    let out = "";
    for (const char of chunk) {
      const code = char.codePointAt(0) ?? 0;
      if (this.state === "string" || this.state === "stringEsc") {
        this.stringLength++;
        if (this.overlong) break;
      }
      switch (this.state) {
        case "text":
          out += this.text(char, code);
          break;
        case "esc":
          if (
            char === "]" ||
            char === "P" ||
            char === "X" ||
            char === "^" ||
            char === "_"
          ) {
            this.enterString();
          } else if (char === "[") {
            this.enterSequence("\u001b[");
          } else {
            this.state = "text";
            out += "\u001b" + char;
          }
          break;
        case "csi":
        case "csiDrop":
          out += this.sequenceChar(char, code);
          break;
        case "string":
          // Everything inside a string is dropped.
          if (code === BEL || code === 0x9c) {
            this.state = "text";
          } else if (code === ESC) {
            this.state = "stringEsc";
          }
          break;
        case "stringEsc":
          // ESC \ ends the string; any other ESC x inside a string is dropped with it.
          this.state = char === "\\" ? "text" : "string";
          break;
      }
    }
    return out;
  }

  /** A character outside any sequence: what of it goes on. */
  private text(char: string, code: number): string {
    if (code === ESC) {
      this.state = "esc";
      return "";
    }
    if (
      code === 0x9d ||
      code === 0x90 ||
      code === 0x98 ||
      code === 0x9e ||
      code === 0x9f
    ) {
      this.enterString();
      return "";
    }
    if (code === C1_CSI) {
      this.enterSequence(char);
      return "";
    }
    return char;
  }

  /** A character inside a control sequence: what goes on now. */
  private sequenceChar(char: string, code: number): string {
    if (code >= 0x20 && code <= 0x3f) {
      // A parameter, a private marker or an intermediate byte.
      if (this.state === "csi") {
        this.sequence += char;
        if (this.sequence.length > MAX_CONTROL_SEQUENCE) {
          this.state = "csiDrop";
          this.sequence = "";
        }
      }
      return "";
    }
    if (code >= 0x40 && code <= 0x7e) {
      const finished = this.state === "csi" ? this.bounded(char) : "";
      this.state = "text";
      this.sequence = "";
      return finished;
    }
    if (code === DEL) return "";
    if (code === ESC) {
      this.sequence = "";
      this.state = "esc";
      return "";
    }
    if (code === CAN || code === SUB) {
      this.sequence = "";
      this.state = "text";
      return char;
    }
    // Any other C0 control acts where it stands, and the sequence goes on.
    if (code < 0x20) return char;
    // A C1 control ends the sequence and is read on its own; anything else
    // ends it and is dropped, as the emulator drops it.
    this.sequence = "";
    this.state = "text";
    return code <= 0x9f ? this.text(char, code) : "";
  }

  /** The finished sequence, its counts lowered to the screen when it repeats. */
  private bounded(final: string): string {
    const whole = this.sequence + final;
    const limit = this.limits ? repeatLimitFor(final, this.limits) : undefined;
    if (limit === undefined) return whole;
    const opener = this.sequence.startsWith("\u001b[") ? 2 : 1;
    const parameters = this.sequence.slice(opener);
    // Private markers and intermediates make it a different sequence.
    if (!/^[\d;:]*$/.test(parameters)) return whole;
    const lowered = parameters.replace(/\d+/g, (digits) =>
      Number(digits) > limit ? String(limit) : digits,
    );
    return this.sequence.slice(0, opener) + lowered + final;
  }

  private enterSequence(opener: string): void {
    this.state = "csi";
    this.sequence = opener;
  }

  private enterString(): void {
    this.state = "string";
    this.stringLength = 0;
  }
}

/**
 * The replies a VT emulator may send back to the host by itself. Only the
 * cursor position report and the primary device attributes answer go out;
 * anything else the emulator would answer (window reports, colour queries)
 * is dropped, so a host cannot read local state through the emulator.
 */
export function isAllowedEmulatorReply(data: string): boolean {
  if (!data.startsWith("\u001b[")) return false;
  const rest = data.slice(2);
  return /^\d{1,3};\d{1,3}R$/.test(rest) || /^\?[\d;]{1,32}c$/.test(rest);
}
