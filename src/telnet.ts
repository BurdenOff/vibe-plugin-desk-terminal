/**
 * The telnet layer shared by TN5250 and VT over telnet (RFC 854, 855, 856
 * BINARY, 857 ECHO, 858 SGA, 885 EOR, 1073 NAWS, 1091 TERMINAL-TYPE).
 *
 * The parser separates data from commands and answers option negotiation
 * from a fixed allow-list: an option the client does not list is refused
 * (DONT/WONT), so a host cannot switch on anything else (environment
 * variables, forwarding, linemode, charset). Sub-negotiations are capped at
 * 1 KiB; a host that sends a longer one, or one that never ends, is cut off
 * (`overlong`).
 */

export const IAC = 0xff;
export const DONT = 0xfe;
export const DO = 0xfd;
export const WONT = 0xfc;
export const WILL = 0xfb;
export const SB = 0xfa;
export const SE = 0xf0;
export const EOR = 0xef;

export const OPT_BINARY = 0;
export const OPT_ECHO = 1;
export const OPT_SGA = 3;
export const OPT_TTYPE = 24;
export const OPT_EOR = 25;
export const OPT_NAWS = 31;

const TTYPE_IS = 0;
const TTYPE_SEND = 1;
const MAX_SUBNEGOTIATION = 1024;

export interface TelnetPolicy {
  /** Options the client agrees to perform when the host sends DO. */
  will: readonly number[];
  /** Options the client wants the host to perform when the host sends WILL. */
  do: readonly number[];
  /** The terminal type sent for TERMINAL-TYPE SEND. */
  terminalType: string;
  /** The window size sent for NAWS, if NAWS is in `will`. */
  windowSize?: { cols: number; rows: number };
}

type State = "data" | "iac" | "option" | "sb" | "sbIac";

/**
 * A telnet parser. `push` takes received bytes and calls `onData` with data
 * bytes (IAC IAC unescaped) and `onRecord` at each IAC EOR, and returns the
 * bytes to send back for negotiation.
 */
export class TelnetParser {
  private state: State = "data";
  private command = 0;
  private sub: number[] = [];
  private subTooLong = false;
  private readonly answered = new Set<string>();

  constructor(
    private readonly policy: TelnetPolicy,
    private readonly onData: (bytes: Uint8Array) => void,
    private readonly onRecord: () => void = () => {},
  ) {}

  /** The host sent a sub-negotiation past the cap: the caller ends the session. */
  get overlong(): boolean {
    return this.subTooLong;
  }

  push(input: Uint8Array): Uint8Array {
    if (this.subTooLong) return new Uint8Array(0);
    const replies: number[] = [];
    let data: number[] = [];
    const flush = () => {
      if (data.length > 0) {
        this.onData(Uint8Array.from(data));
        data = [];
      }
    };
    for (const byte of input) {
      switch (this.state) {
        case "data":
          if (byte === IAC) this.state = "iac";
          else data.push(byte);
          break;
        case "iac":
          if (byte === IAC) {
            data.push(IAC);
            this.state = "data";
          } else if (
            byte === DO ||
            byte === DONT ||
            byte === WILL ||
            byte === WONT
          ) {
            this.command = byte;
            this.state = "option";
          } else if (byte === SB) {
            this.sub = [];
            this.state = "sb";
          } else {
            if (byte === EOR) {
              flush();
              this.onRecord();
            }
            // NOP, GA, AYT and the rest carry nothing for a robot.
            this.state = "data";
          }
          break;
        case "option":
          replies.push(...this.negotiate(this.command, byte));
          this.state = "data";
          break;
        case "sb":
          if (byte === IAC) this.state = "sbIac";
          else this.pushSub(byte);
          break;
        case "sbIac":
          if (byte === SE) {
            replies.push(...this.subnegotiation());
            this.state = "data";
          } else {
            // IAC IAC inside a sub-negotiation is a data 0xFF.
            this.pushSub(byte);
            this.state = "sb";
          }
          break;
      }
      if (this.subTooLong) break;
    }
    flush();
    return Uint8Array.from(replies);
  }

  private pushSub(byte: number): void {
    if (this.sub.length >= MAX_SUBNEGOTIATION) this.subTooLong = true;
    else this.sub.push(byte);
  }

  private negotiate(command: number, option: number): number[] {
    let reply: number;
    if (command === DO) reply = this.policy.will.includes(option) ? WILL : WONT;
    else if (command === WILL)
      reply = this.policy.do.includes(option) ? DO : DONT;
    else if (command === DONT) reply = WONT;
    else reply = DONT;
    // Answer each request once per state, so two peers never loop (RFC 854).
    const key = `${reply}:${option}`;
    if (this.answered.has(key)) return [];
    this.answered.add(key);
    this.answered.delete(`${opposite(reply)}:${option}`);
    const out = [IAC, reply, option];
    if (reply === WILL && option === OPT_NAWS && this.policy.windowSize) {
      out.push(
        ...nawsBytes(this.policy.windowSize.cols, this.policy.windowSize.rows),
      );
    }
    return out;
  }

  private subnegotiation(): number[] {
    const [option, verb] = this.sub;
    if (
      option === OPT_TTYPE &&
      verb === TTYPE_SEND &&
      this.policy.will.includes(OPT_TTYPE)
    ) {
      const name = [...this.policy.terminalType].map(
        (c) => c.charCodeAt(0) & 0x7f,
      );
      return [IAC, SB, OPT_TTYPE, TTYPE_IS, ...name, IAC, SE];
    }
    return [];
  }
}

function opposite(reply: number): number {
  if (reply === WILL) return WONT;
  if (reply === WONT) return WILL;
  if (reply === DO) return DONT;
  return DO;
}

/** IAC SB NAWS <cols> <rows> IAC SE, with 0xFF bytes doubled. */
export function nawsBytes(cols: number, rows: number): number[] {
  const values = [
    (cols >> 8) & 0xff,
    cols & 0xff,
    (rows >> 8) & 0xff,
    rows & 0xff,
  ];
  const escaped = values.flatMap((v) => (v === IAC ? [IAC, IAC] : [v]));
  return [IAC, SB, OPT_NAWS, ...escaped, IAC, SE];
}

/** Data bytes for the wire: every 0xFF doubled, and IAC EOR appended for a record. */
export function telnetEncode(data: Uint8Array, record: boolean): Uint8Array {
  const out: number[] = [];
  for (const byte of data) {
    out.push(byte);
    if (byte === IAC) out.push(IAC);
  }
  if (record) out.push(IAC, EOR);
  return Uint8Array.from(out);
}
