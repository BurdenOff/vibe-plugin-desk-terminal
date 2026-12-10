/**
 * The 5250 display: the screen buffer, the format table (fields), the
 * cursor, and the parser of the 5250 data stream that changes them (IBM
 * 5494 Remote Control Unit Functions Reference, chapter 15; RPA plan package
 * P6-07, the in-house TN5250 subset of decision D-P6-3).
 *
 * The parser is the trust boundary for a hostile host (document 30 TM5):
 * every read goes through `Reader`, which refuses to pass the end of the
 * record, every address is checked against the screen size, and every
 * length is bounded. A record that fails a check is dropped whole and the
 * screen keeps what the earlier records painted. The record parser is fuzzed
 * in `tests/tn5250-fuzz.test.ts`.
 *
 * Supported commands: Clear Unit (0x40), Clear Unit Alternate (0x20), Clear
 * Format Table (0x50), Write To Display (0x11) with the orders SOH, RA, EA,
 * TD, SBA, WEA, IC, MC, WDSF (skipped) and SF, Write Error Code (0x21) and to
 * Window (0x22), Read Input Fields (0x42), Read MDT Fields (0x52), Read MDT
 * Alternate (0x82), Read Immediate (0x72), Read Screen (0x62), Save Screen
 * (0x02), Restore Screen (0x12), Roll (0x23) and Write Structured Field
 * (0xF3) with the 5250 Query. Anything else ends the record.
 */
import type { CodePage } from "./codepages.js";

export class StreamError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StreamError";
  }
}

/** A bounds-checked reader over one record. */
export class Reader {
  private offset = 0;

  constructor(private readonly bytes: Uint8Array) {}

  get done(): boolean {
    return this.offset >= this.bytes.length;
  }

  peek(): number | undefined {
    return this.bytes[this.offset];
  }

  byte(): number {
    const value = this.bytes[this.offset];
    if (value === undefined) throw new StreamError("record ended early");
    this.offset++;
    return value;
  }

  take(count: number): Uint8Array {
    if (count < 0 || this.offset + count > this.bytes.length)
      throw new StreamError("length past the record");
    const out = this.bytes.subarray(this.offset, this.offset + count);
    this.offset += count;
    return out;
  }
}

export const ESC = 0x04;

/** One 5250 input or output field. `start` is the offset of its first data position. */
export interface Field5250 {
  start: number;
  length: number;
  /** Field format word: present for input fields. */
  ffw?: number;
  attribute: number;
  modified: boolean;
}

/**
 * The screen size the subset emulates: 24 by 80 (IBM-3179-2). The 27 by 132
 * model (IBM-3477-FC) is refused until it can be checked against a real IBM i
 * host (PUB400, human gate H5-8).
 */
export function screenSizeOf(terminalModel: string | undefined): {
  rows: number;
  cols: number;
  device: string;
} {
  if (terminalModel === undefined || /^IBM-3179-2$/i.test(terminalModel))
    return { rows: 24, cols: 80, device: "IBM-3179-2" };
  throw new StreamError("unsupported terminal model");
}

/** Attribute bytes are 0x20 to 0x3F; the non-display ones have the low three bits set. */
export function isAttributeByte(byte: number): boolean {
  return byte >= 0x20 && byte <= 0x3f;
}

export function isNonDisplay(attribute: number): boolean {
  return (attribute & 0x07) === 0x07;
}

/** FFW bit 0x2000: bypass (an output-only field that cannot be typed into). */
const FFW_BYPASS = 0x2000;
/** FFW bit 0x0800: the modified data tag. */
const FFW_MDT = 0x0800;

/** What a host command asks the session to send back. */
export type HostRequest =
  | { kind: "read"; command: number }
  | { kind: "readImmediate" }
  | { kind: "readScreen" }
  | { kind: "saveScreen" }
  | { kind: "query" };

/** The most cell writes and field visits one record may cause: some hundred full screens. */
export const MAX_RECORD_WORK = 1_000_000;

export class Display5250 {
  readonly rows: number;
  readonly cols: number;
  readonly size: number;
  /** EBCDIC bytes; attribute positions hold the attribute byte. */
  readonly chars: Uint8Array;
  /** Whether a position holds an attribute (shown as a blank). */
  readonly attributeAt: Uint8Array;
  fields: Field5250[] = [];
  cursor = 0;
  address = 0;
  /** Set while the host waits for an AID (after a read command). */
  pendingRead: number | null = null;
  errorLine: string | null = null;
  /** Work done for the record being applied (a record is applied to a fresh clone). */
  private work = 0;
  /** What the last record cost, refused or not: the copy it was applied to and its own work. */
  lastRecordWork = 0;

  constructor(rows: number, cols: number) {
    this.rows = rows;
    this.cols = cols;
    this.size = rows * cols;
    this.chars = new Uint8Array(this.size);
    this.attributeAt = new Uint8Array(this.size);
  }

  /** Count work a record asks for: a few bytes can ask for a whole screen of it (BOFF-20123). */
  private charge(units: number): void {
    this.work += units;
    if (this.work > MAX_RECORD_WORK)
      throw new StreamError("the record asks for too much work");
  }

  /** Clear the screen and the format table. */
  clearUnit(): void {
    this.charge(this.size);
    this.chars.fill(0);
    this.attributeAt.fill(0);
    this.fields = [];
    this.cursor = 0;
    this.address = 0;
    this.errorLine = null;
    this.errorBytes = null;
    this.pendingRead = null;
  }

  private addressOf(row: number, col: number): number {
    if (row < 1 || row > this.rows || col < 1 || col > this.cols)
      throw new StreamError("address outside the screen");
    return (row - 1) * this.cols + (col - 1);
  }

  private put(byte: number): void {
    if (this.address >= this.size)
      throw new StreamError("write past the screen");
    this.charge(1);
    this.chars[this.address] = byte;
    this.attributeAt[this.address] = isAttributeByte(byte) ? 1 : 0;
    this.address++;
  }

  /** Clone mutable screen state so `applyRecord` can stage and commit atomically (M2). */
  private clone(): Display5250 {
    const copy = new Display5250(this.rows, this.cols);
    copy.chars.set(this.chars);
    copy.attributeAt.set(this.attributeAt);
    copy.fields = this.fields.map((field) => ({ ...field }));
    copy.cursor = this.cursor;
    copy.address = this.address;
    copy.pendingRead = this.pendingRead;
    copy.errorLine = this.errorLine;
    copy.errorBytes = this.errorBytes ? Uint8Array.from(this.errorBytes) : null;
    return copy;
  }

  private commitFrom(staged: Display5250): void {
    this.chars.set(staged.chars);
    this.attributeAt.set(staged.attributeAt);
    this.fields = staged.fields;
    this.cursor = staged.cursor;
    this.address = staged.address;
    this.pendingRead = staged.pendingRead;
    this.errorLine = staged.errorLine;
    this.errorBytes = staged.errorBytes;
  }

  /** Parse one record's data (after the record header) atomically. Returns what the host asks for. */
  applyRecord(data: Uint8Array): HostRequest[] {
    const staged = this.clone();
    try {
      const requests = staged.applyRecordInPlace(data);
      this.commitFrom(staged);
      return requests;
    } finally {
      this.lastRecordWork = this.size + this.fields.length + staged.work;
    }
  }

  private applyRecordInPlace(data: Uint8Array): HostRequest[] {
    const requests: HostRequest[] = [];
    const reader = new Reader(data);
    while (!reader.done) {
      if (reader.byte() !== ESC)
        throw new StreamError("command without escape");
      const command = reader.byte();
      switch (command) {
        case 0x40:
        case 0x20:
          this.clearUnit();
          break;
        case 0x50:
          this.fields = [];
          break;
        case 0x11:
          this.writeToDisplay(reader);
          break;
        case 0x21:
        case 0x22:
          this.writeErrorCode(reader);
          break;
        case 0x42:
        case 0x52:
        case 0x82:
          // Read commands carry two control characters.
          reader.take(2);
          this.pendingRead = command;
          requests.push({ kind: "read", command });
          break;
        case 0x72:
          requests.push({ kind: "readImmediate" });
          break;
        case 0x62:
          requests.push({ kind: "readScreen" });
          break;
        case 0x02:
          requests.push({ kind: "saveScreen" });
          break;
        case 0x12:
          this.restore(reader);
          break;
        case 0x23:
          // Roll: direction byte, top line, bottom line. The subset does not scroll; it skips the order.
          reader.take(3);
          break;
        case 0xf3:
          if (this.structuredField(reader)) requests.push({ kind: "query" });
          break;
        default:
          throw new StreamError(
            `unsupported command 0x${command.toString(16)}`,
          );
      }
    }
    return requests;
  }

  private writeToDisplay(reader: Reader): void {
    // CC1 and CC2. CC1 bits 0xE0 can reset MDT flags; the subset resets them on 0x40-0x60 values.
    const cc1 = reader.byte();
    reader.byte();
    this.charge(this.fields.length);
    if ((cc1 & 0xe0) !== 0)
      for (const field of this.fields) field.modified = false;
    let icSet = false;
    while (!reader.done && reader.peek() !== ESC) {
      const order = reader.byte();
      switch (order) {
        case 0x01: {
          // SOH: length byte, then the header (error row and so on), skipped.
          const length = reader.byte();
          if (length > 7) throw new StreamError("SOH too long");
          reader.take(Math.max(0, length - 1));
          break;
        }
        case 0x02: {
          // RA: repeat a character to an address (inclusive).
          const end = this.addressOf(reader.byte(), reader.byte());
          const char = reader.byte();
          if (end < this.address) throw new StreamError("RA backwards");
          while (this.address <= end) this.put(char);
          break;
        }
        case 0x03: {
          // EA: erase to an address; attribute types follow.
          const end = this.addressOf(reader.byte(), reader.byte());
          const length = reader.byte();
          if (length < 1 || length > 5) throw new StreamError("EA length");
          reader.take(length - 1);
          if (end < this.address) throw new StreamError("EA backwards");
          while (this.address <= end) this.put(0);
          break;
        }
        case 0x10: {
          // TD: transparent data with a two-byte length.
          const length = (reader.byte() << 8) | reader.byte();
          for (const byte of reader.take(length)) this.put(byte);
          break;
        }
        case 0x11:
          this.address = this.addressOf(reader.byte(), reader.byte());
          break;
        case 0x12: {
          // WEA: write extended attribute (type, value). Display only; skipped.
          reader.take(2);
          break;
        }
        case 0x13:
          this.cursor = this.addressOf(reader.byte(), reader.byte());
          icSet = true;
          break;
        case 0x14:
          this.cursor = this.addressOf(reader.byte(), reader.byte());
          icSet = true;
          break;
        case 0x15: {
          // WDSF: a structured field with a two-byte length (including itself); windows and menus are skipped.
          const length = (reader.byte() << 8) | reader.byte();
          if (length < 2) throw new StreamError("WDSF length");
          reader.take(length - 2);
          break;
        }
        case 0x1d:
          this.startField(reader);
          break;
        default:
          if (order >= 0x20) this.put(order);
          else
            throw new StreamError(`unsupported order 0x${order.toString(16)}`);
      }
    }
    if (!icSet) {
      const first = this.fields.find(
        (f) => f.ffw !== undefined && (f.ffw & FFW_BYPASS) === 0,
      );
      if (first) this.cursor = first.start;
    }
  }

  private startField(reader: Reader): void {
    let ffw: number | undefined;
    let next = reader.byte();
    if ((next & 0xc0) === 0x40) {
      ffw = (next << 8) | reader.byte();
      next = reader.byte();
      // Field control words: pairs whose first byte has 0x80 set.
      let guard = 0;
      while ((next & 0xe0) === 0x80) {
        if (++guard > 16) throw new StreamError("too many FCWs");
        reader.byte();
        next = reader.byte();
      }
    }
    const attribute = next;
    if (!isAttributeByte(attribute))
      throw new StreamError("SF without an attribute");
    const length = (reader.byte() << 8) | reader.byte();
    const attrAddress = this.address;
    if (attrAddress >= this.size)
      throw new StreamError("write past the screen");
    const start = attrAddress + 1;
    if (start >= this.size || length < 1 || start + length > this.size)
      throw new StreamError("SF length");
    const end = start + length;
    this.charge(this.fields.length);
    const remaining = this.fields.filter((f) => f.start !== start);
    for (const other of remaining) {
      const otherAttr = other.start - 1;
      const otherEnd = other.start + other.length;
      if (attrAddress < otherEnd && otherAttr < end) {
        throw new StreamError("overlapping SF field");
      }
    }
    this.put(attribute);
    remaining.push({
      start,
      length,
      ...(ffw !== undefined ? { ffw } : {}),
      attribute,
      modified: ffw !== undefined && (ffw & FFW_MDT) !== 0,
    });
    remaining.sort((a, b) => a.start - b.start);
    this.fields = remaining;
  }

  private writeErrorCode(reader: Reader): void {
    const bytes: number[] = [];
    while (!reader.done && reader.peek() !== ESC) {
      const byte = reader.byte();
      if (byte === 0x11 || byte === 0x13) {
        reader.take(2);
        continue;
      }
      if (bytes.length < this.cols) bytes.push(byte);
    }
    this.errorLine = String.fromCharCode(...bytes);
    this.errorBytes = Uint8Array.from(bytes);
  }

  /** The error line as EBCDIC bytes, shown on the last row until the next AID. */
  errorBytes: Uint8Array | null = null;

  /** Write Structured Field: true for a 5250 Query (class 0xD9, type 0x70). Other fields are skipped. */
  private structuredField(reader: Reader): boolean {
    const length = (reader.byte() << 8) | reader.byte();
    if (length < 5) throw new StreamError("WSF length");
    const body = reader.take(length - 2);
    return body[0] === 0xd9 && body[1] === 0x70;
  }

  /** Is the field an input field (has an FFW and is not bypass)? */
  static isInput(field: Field5250): boolean {
    return field.ffw !== undefined && (field.ffw & FFW_BYPASS) === 0;
  }

  /** The field whose data area holds an offset. */
  fieldAt(offset: number): Field5250 | undefined {
    return this.fields.find(
      (f) => offset >= f.start && offset < f.start + f.length,
    );
  }

  /** Type characters at the cursor into the input field there. Refuses when the cursor is not in an input field. */
  typeAtCursor(bytes: readonly number[]): void {
    const field = this.fieldAt(this.cursor);
    if (!field || !Display5250.isInput(field))
      throw new StreamError("the cursor is not in an input field");
    const end = field.start + field.length;
    if (this.cursor + bytes.length > end)
      throw new StreamError("the text is longer than the field");
    for (const byte of bytes) {
      this.chars[this.cursor] = byte;
      this.attributeAt[this.cursor] = 0;
      this.cursor++;
    }
    field.modified = true;
    if (this.cursor >= end) this.cursor = end - 1;
  }

  /** Clear the input field from the cursor to its end. */
  eraseToEndOfField(): void {
    const field = this.fieldAt(this.cursor);
    if (!field || !Display5250.isInput(field))
      throw new StreamError("the cursor is not in an input field");
    this.chars.fill(0, this.cursor, field.start + field.length);
    field.modified = true;
  }

  moveCursor(row: number, col: number): void {
    this.cursor = this.addressOf(row, col);
  }

  /** Move the cursor to the next (or previous) input field. */
  tab(backwards: boolean): void {
    const inputs = this.fields.filter((f) => Display5250.isInput(f));
    if (inputs.length === 0) return;
    const current = this.fieldAt(this.cursor);
    const index = current ? inputs.indexOf(current) : -1;
    const target = backwards
      ? (inputs[index > 0 ? index - 1 : inputs.length - 1] ?? inputs[0])
      : ((index >= 0
          ? inputs[(index + 1) % inputs.length]
          : inputs.find((f) => f.start > this.cursor)) ?? inputs[0]);
    if (target) this.cursor = target.start;
  }

  /** Move the cursor one position, wrapping at the screen edges. */
  step(dRow: number, dCol: number): void {
    const row = Math.floor(this.cursor / this.cols);
    const col = this.cursor % this.cols;
    const newRow = (row + dRow + this.rows) % this.rows;
    const newCol = (col + dCol + this.cols) % this.cols;
    this.cursor = newRow * this.cols + newCol;
  }

  /**
   * The bytes of an AID response: cursor row and column, the AID, and the
   * fields the read command asks for (modified fields, or every input field
   * for Read Input Fields), each after an SBA, with trailing nulls dropped
   * and embedded nulls sent as blanks.
   */
  aidResponse(aid: number, includeFields: boolean): Uint8Array {
    const out: number[] = [
      Math.floor(this.cursor / this.cols) + 1,
      (this.cursor % this.cols) + 1,
      aid,
    ];
    if (includeFields) {
      const all = this.pendingRead === 0x42;
      for (const field of this.fields) {
        if (!Display5250.isInput(field) || (!all && !field.modified)) continue;
        const data = Array.from(
          this.chars.subarray(
            field.start,
            Math.min(this.size, field.start + field.length),
          ),
        );
        while (data.length > 0 && data[data.length - 1] === 0) data.pop();
        out.push(
          0x11,
          Math.floor(field.start / this.cols) + 1,
          (field.start % this.cols) + 1,
        );
        out.push(...data.map((b) => (b === 0 ? 0x40 : b)));
      }
    }
    return Uint8Array.from(out);
  }

  /** Read Screen: every position as EBCDIC, attributes included. */
  screenBytes(): Uint8Array {
    return Uint8Array.from(this.chars, (b) => (b === 0 ? 0x40 : b));
  }

  /** Save Screen: an opaque copy the host stores and sends back in Restore Screen. */
  saveBytes(): Uint8Array {
    const out: number[] = [0x04, 0x12, 0x54, 0x35, this.rows, this.cols];
    out.push((this.cursor >> 8) & 0xff, this.cursor & 0xff);
    out.push(...this.chars);
    out.push(this.fields.length & 0xff);
    for (const field of this.fields.slice(0, 255)) {
      const ffw = field.ffw ?? 0;
      out.push(
        (field.start >> 8) & 0xff,
        field.start & 0xff,
        (field.length >> 8) & 0xff,
        field.length & 0xff,
        field.ffw === undefined ? 0 : 1,
        (ffw >> 8) & 0xff,
        ffw & 0xff,
        field.attribute,
        field.modified ? 1 : 0,
      );
    }
    return Uint8Array.from(out);
  }

  private restore(reader: Reader): void {
    if (reader.byte() !== 0x54 || reader.byte() !== 0x35)
      throw new StreamError("not a saved screen");
    if (reader.byte() !== this.rows || reader.byte() !== this.cols)
      throw new StreamError("saved screen size");
    const cursor = (reader.byte() << 8) | reader.byte();
    this.charge(this.size);
    const chars = reader.take(this.size);
    const count = reader.byte();
    const fields: Field5250[] = [];
    for (let i = 0; i < count; i++) {
      const start = (reader.byte() << 8) | reader.byte();
      const length = (reader.byte() << 8) | reader.byte();
      const hasFfw = reader.byte() === 1;
      const ffw = (reader.byte() << 8) | reader.byte();
      const attribute = reader.byte();
      const modified = reader.byte() === 1;
      if (
        start < 1 ||
        start >= this.size ||
        length < 1 ||
        start + length > this.size ||
        !isAttributeByte(attribute)
      )
        throw new StreamError("saved field");
      fields.push({
        start,
        length,
        ...(hasFfw ? { ffw } : {}),
        attribute,
        modified,
      });
    }
    fields.sort((a, b) => a.start - b.start);
    for (let i = 1; i < fields.length; i++) {
      const prev = fields[i - 1];
      const curr = fields[i];
      if (prev && curr && prev.start + prev.length > curr.start - 1) {
        throw new StreamError("overlapping saved field");
      }
    }
    if (cursor >= this.size) throw new StreamError("saved cursor");
    this.chars.set(chars);
    for (let i = 0; i < this.size; i++)
      this.attributeAt[i] = isAttributeByte(chars[i] ?? 0) ? 1 : 0;
    this.fields = fields;
    this.cursor = cursor;
  }

  /** The screen as text with non-display fields blanked; the error line, if any, on the last row. */
  lines(codePage: CodePage): string[] {
    const hidden = new Uint8Array(this.size);
    for (const field of this.fields) {
      if (!isNonDisplay(field.attribute)) continue;
      for (
        let i = field.start;
        i < Math.min(this.size, field.start + field.length);
        i++
      )
        hidden[i] = 1;
    }
    const out: string[] = [];
    for (let r = 0; r < this.rows; r++) {
      let line = "";
      for (let c = 0; c < this.cols; c++) {
        const i = r * this.cols + c;
        const byte = this.chars[i] ?? 0;
        line +=
          hidden[i] || this.attributeAt[i] || byte < 0x40
            ? " "
            : (codePage.toChar(byte) ?? " ");
      }
      out.push(line);
    }
    if (this.errorBytes && this.errorBytes.length > 0) {
      let line = "";
      for (const byte of this.errorBytes)
        line += byte < 0x40 ? " " : (codePage.toChar(byte) ?? " ");
      out[this.rows - 1] = line.padEnd(this.cols, " ").slice(0, this.cols);
    }
    return out;
  }
}
