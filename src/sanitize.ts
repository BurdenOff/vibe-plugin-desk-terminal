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

type FilterState = "text" | "esc" | "string" | "stringEsc";

/**
 * A streaming filter for a VT data stream that drops every string control
 * sequence before it reaches the emulator: OSC (`ESC ]`, which carries the
 * clipboard (OSC 52), hyperlinks (OSC 8) and window titles), DCS (`ESC P`),
 * SOS (`ESC X`), PM (`ESC ^`) and APC (`ESC _`), and their 8-bit C1 forms.
 * A string ends at BEL or ST (`ESC \` or U+009C). The filter keeps its state
 * between chunks, so a sequence split across reads is still dropped. A host
 * whose string passes `MAX_CONTROL_STRING` is cut off (`overlong`).
 */
export class VtStreamFilter {
  private state: FilterState = "text";
  private stringLength = 0;

  /** The host sent a string past the cap, or one that never ends: the caller ends the session. */
  get overlong(): boolean {
    return this.stringLength > MAX_CONTROL_STRING;
  }

  /** The chunk with string sequences removed. */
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
          if (code === ESC) {
            this.state = "esc";
          } else if (
            code === 0x9d ||
            code === 0x90 ||
            code === 0x98 ||
            code === 0x9e ||
            code === 0x9f
          ) {
            this.enterString();
          } else {
            out += char;
          }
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
          } else {
            this.state = "text";
            out += "\u001b" + char;
          }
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
