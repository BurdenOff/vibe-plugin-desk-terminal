/**
 * The screen model every terminal session reports, and how terminal targets
 * resolve against it (fluidgrids-specs `rpa-phase6-v1.schema.json`
 * `$defs/terminalTarget`; RPA plan package P6-07).
 *
 * Rows and columns are 1-based, as in the contract. A 3270 or 5250 screen is
 * "formatted": it has fields, and each field is protected or an input field,
 * displayed or non-display. A VT screen has no fields. Screen text is already
 * sanitised (`stripControls`) and has every non-display field blanked when it
 * reaches this module, so nothing here can leak a hidden value.
 */
import type {
  TerminalPosition,
  TerminalScreenText,
  TerminalTarget,
} from "@burdenoff/ui-engine/terminal";

import { TerminalDeskError } from "./errors.js";

/** One 3270 or 5250 field. `row` and `col` name its first data position (after the attribute). */
export interface ScreenField {
  row: number;
  col: number;
  length: number;
  /** Output only: the host's text, which cannot be typed over. */
  protected: boolean;
  /** Non-display (3270 zero intensity, 5250 ND attribute): its content is never shown or read. */
  hidden: boolean;
}

/** What a session reports about its screen. */
export interface ScreenSnapshot {
  rows: number;
  cols: number;
  cursor: { row: number; col: number };
  /** One string per row, exactly `cols` characters, controls stripped and hidden fields blanked. */
  lines: string[];
  /** Fields in reading order. Empty for a VT screen. */
  fields: ScreenField[];
  /** True for 3270 and 5250 (block mode), false for VT. */
  formatted: boolean;
  /** Monotonic host-update revision for TOCTOU checks, when tracked by the session. */
  revision?: number;
}

/** Where a target points: a screen position, and the field there, if any. */
export interface ResolvedTarget {
  row: number;
  col: number;
  /** How many characters a read covers from the position. */
  length: number;
  field?: ScreenField;
}

/** The buffer offset (0-based) of a 1-based position. */
function offsetOf(snapshot: ScreenSnapshot, row: number, col: number): number {
  return (row - 1) * snapshot.cols + (col - 1);
}

function positionOf(
  snapshot: ScreenSnapshot,
  offset: number,
): { row: number; col: number } {
  return {
    row: Math.floor(offset / snapshot.cols) + 1,
    col: (offset % snapshot.cols) + 1,
  };
}

/** The whole screen as one string, row after row. */
function bufferOf(snapshot: ScreenSnapshot): string {
  return snapshot.lines.join("");
}

function inScreen(
  snapshot: ScreenSnapshot,
  position: TerminalPosition,
): boolean {
  return position.row <= snapshot.rows && position.col <= snapshot.cols;
}

/** The text covered by a position: `length` characters from it, or to the end of its row. Wraps rows. */
export function textAt(
  snapshot: ScreenSnapshot,
  position: TerminalPosition,
): string {
  if (!inScreen(snapshot, position)) return "";
  const start = offsetOf(snapshot, position.row, position.col);
  const length = position.length ?? snapshot.cols - position.col + 1;
  return bufferOf(snapshot).slice(start, start + length);
}

/** Where a text first appears on the screen (or inside a region), as a buffer offset; -1 when absent. */
function findText(snapshot: ScreenSnapshot, text: TerminalScreenText): number {
  if (text.region) {
    if (!inScreen(snapshot, text.region)) return -1;
    const found = textAt(snapshot, text.region).indexOf(text.equals);
    return found < 0
      ? -1
      : offsetOf(snapshot, text.region.row, text.region.col) + found;
  }
  return bufferOf(snapshot).indexOf(text.equals);
}

/** Whether a text is on the screen (or inside its region). */
export function screenHasText(
  snapshot: ScreenSnapshot,
  text: TerminalScreenText,
): boolean {
  return findText(snapshot, text) >= 0;
}

/** How many characters fit in a field from a position inside it to the field's end. */
export function roomInField(
  snapshot: ScreenSnapshot,
  field: ScreenField,
  row: number,
  col: number,
): number {
  const size = snapshot.rows * snapshot.cols;
  const start = offsetOf(snapshot, field.row, field.col);
  const into = (offsetOf(snapshot, row, col) - start + size) % size;
  return field.length - into;
}

/** The field that holds a position (its data area), if any. */
export function fieldAt(
  snapshot: ScreenSnapshot,
  row: number,
  col: number,
): ScreenField | undefined {
  const offset = offsetOf(snapshot, row, col);
  const size = snapshot.rows * snapshot.cols;
  return snapshot.fields.find((field) => {
    const start = offsetOf(snapshot, field.row, field.col);
    const end = start + field.length;
    // A field may wrap past the last position back to the first.
    return end <= size
      ? offset >= start && offset < end
      : offset >= start || offset < end - size;
  });
}

/**
 * Whether text typed from a position inside an input field lands in a
 * non-display field: that field itself, or one after it, when the text is
 * longer than the fields before (a 3270 keeps typing in the next field).
 */
export function reachesHiddenField(
  snapshot: ScreenSnapshot,
  field: ScreenField,
  at: { row: number; col: number },
  length: number,
): boolean {
  if (field.hidden) return true;
  const inputs = snapshot.fields.filter((f) => !f.protected);
  const first = inputs.indexOf(field);
  let left = length - roomInField(snapshot, field, at.row, at.col);
  for (let i = 1; left > 0 && i < inputs.length; i++) {
    const next = inputs[(first + i) % inputs.length];
    if (!next) return false;
    if (next.hidden) return true;
    left -= next.length;
  }
  return false;
}

/** A line that asks for a secret: the word, perhaps a remark or whom it is for, and a colon at the end. */
const PASSWORD_PROMPT =
  /(?:password|passwd|passcode|passphrase|\bpin|\botp|\btoken|\bsecret|\b(?:verification|security|access|auth|authentication) code)(?:\s*\((?!\s*y(?:es)?\s*\/)[^()]*\))?(?:\s+(?:again|for|of)\b.*)?\s*:\s*$/i;

/** Whether the text before the cursor asks for a password, on a screen that has no fields to tell. */
export function atPasswordPrompt(snapshot: ScreenSnapshot): boolean {
  const line = snapshot.lines[snapshot.cursor.row - 1] ?? "";
  return PASSWORD_PROMPT.test(
    line.slice(0, Math.max(0, snapshot.cursor.col - 1)),
  );
}

function notFound(reason: string, message: string): TerminalDeskError {
  return new TerminalDeskError("TARGET_NOT_FOUND", message, { reason });
}

/**
 * Resolve a terminal target on a snapshot. A position resolves anywhere on
 * the screen; a field locator needs a formatted screen and names an input
 * field; a text target resolves to where the text starts.
 */
export function resolveTarget(
  snapshot: ScreenSnapshot,
  target: TerminalTarget,
): ResolvedTarget {
  if ("position" in target) {
    const { position } = target;
    if (!inScreen(snapshot, position)) {
      throw notFound("OUTSIDE_SCREEN", "The position is outside the screen");
    }
    const field = fieldAt(snapshot, position.row, position.col);
    return {
      row: position.row,
      col: position.col,
      length: position.length ?? snapshot.cols - position.col + 1,
      ...(field ? { field } : {}),
    };
  }
  if ("field" in target) {
    if (!snapshot.formatted) {
      throw new TerminalDeskError(
        "UNSUPPORTED_ON_DESK",
        "A VT screen has no fields; use a position or text target",
        { reason: "VT_HAS_NO_FIELDS" },
      );
    }
    const field = findInputField(snapshot, target.field);
    return { row: field.row, col: field.col, length: field.length, field };
  }
  const offset = findText(snapshot, target.text);
  if (offset < 0)
    throw notFound("TEXT_NOT_ON_SCREEN", "The text is not on the screen");
  const { row, col } = positionOf(snapshot, offset);
  const field = fieldAt(snapshot, row, col);
  return {
    row,
    col,
    length: target.text.equals.length,
    ...(field ? { field } : {}),
  };
}

function findInputField(
  snapshot: ScreenSnapshot,
  locator:
    { at: TerminalPosition } | { afterLabel: string; occurrence?: number },
): ScreenField {
  const inputs = snapshot.fields.filter((field) => !field.protected);
  if ("at" in locator) {
    const field = inputs.find(
      (f) => f.row === locator.at.row && f.col === locator.at.col,
    );
    if (!field)
      throw notFound(
        "NO_INPUT_FIELD_AT",
        "No input field starts at that position",
      );
    return field;
  }
  const labelOffset = bufferOf(snapshot).indexOf(locator.afterLabel);
  if (labelOffset < 0)
    throw notFound("LABEL_NOT_ON_SCREEN", "The label is not on the screen");
  const labelEnd = labelOffset + locator.afterLabel.length;
  // The label must be host text, not something typed into an input field.
  const labelPosition = positionOf(snapshot, labelOffset);
  const labelField = fieldAt(snapshot, labelPosition.row, labelPosition.col);
  if (labelField && !labelField.protected) {
    throw notFound(
      "LABEL_IN_INPUT_FIELD",
      "The label text is inside an input field",
    );
  }
  const after = inputs.filter(
    (field) => offsetOf(snapshot, field.row, field.col) >= labelEnd,
  );
  const field = after[(locator.occurrence ?? 1) - 1];
  if (!field)
    throw notFound(
      "NO_INPUT_FIELD_AFTER_LABEL",
      "No such input field after the label",
    );
  return field;
}

/** The screen as text for a read: rows joined with newlines, trailing spaces kept off. */
export function screenText(snapshot: ScreenSnapshot): string {
  return snapshot.lines.map((line) => line.replace(/\s+$/, "")).join("\n");
}

/** Minimum fragment length masked anywhere on screen for partial/clipped secret echoes. */
const MIN_FRAGMENT_MASK_LENGTH = 4;
/** Minimum prefix length masked when followed by whitespace or end-of-line (incomplete echo). */
const MIN_PREFIX_MASK_LENGTH = 3;

/** Anchored entry position of a secret typed on an unformatted (VT) screen. */
export interface SecretEchoAnchor {
  row: number;
  col: number;
  secretIndex: number;
}

/**
 * Replace every occurrence of a typed secret — and partial, prefix, or clipped
 * fragments of it — in screen lines (VT echo, TM1, M1).
 *
 * Lines keep their width. The lines are searched as one run, so a secret that
 * wraps past the right margin onto the next row is masked too.
 */
export function maskSecrets(
  lines: string[],
  secrets: readonly string[],
  anchors?: readonly SecretEchoAnchor[],
  onMatch?: (secretIndex: number) => void,
  /** Whether only the whole secret is masked, and no part of it. */
  wholeOnly?: (secretIndex: number) => boolean,
): string[] {
  const real = secrets
    .map((secret, index) => ({ secret, index }))
    .filter((item) => item.secret.length > 0);
  if (real.length === 0) return lines;
  const joined = lines.join("");
  const hidden = new Uint8Array(joined.length);
  const cols = lines[0]?.length ?? 0;
  const matchedIndices = onMatch ? new Set<number>() : undefined;

  const markAll = (needle: string, secretIndex: number): void => {
    for (
      let at = joined.indexOf(needle);
      at >= 0;
      at = joined.indexOf(needle, at + 1)
    ) {
      hidden.fill(1, at, at + needle.length);
      matchedIndices?.add(secretIndex);
    }
  };

  for (const { secret, index } of real) {
    // 1. Always mask exact full occurrences (including wrapped across rows).
    markAll(secret, index);
    if (wholeOnly?.(index)) continue;

    // 2. Mask any contiguous substring of length >= 4 (covers partial prefixes,
    //    suffixes, and clipped/overwritten echoes without regex backtracking).
    if (secret.length >= MIN_FRAGMENT_MASK_LENGTH) {
      const seen = new Set<string>();
      for (let i = 0; i <= secret.length - MIN_FRAGMENT_MASK_LENGTH; i++) {
        const window = secret.slice(i, i + MIN_FRAGMENT_MASK_LENGTH);
        if (seen.has(window)) continue;
        seen.add(window);
        markAll(window, index);
      }
    }

    // 3. Mask a 3-character prefix when immediately followed by whitespace or
    //    a row/screen boundary (catches short incomplete echoes in flight).
    if (secret.length >= MIN_PREFIX_MASK_LENGTH) {
      const prefix = secret.slice(0, MIN_PREFIX_MASK_LENGTH);
      for (
        let at = joined.indexOf(prefix);
        at >= 0;
        at = joined.indexOf(prefix, at + 1)
      ) {
        const end = at + prefix.length;
        const atRowEnd = cols > 0 && end % cols === 0;
        const nextChar = joined[end];
        if (
          end >= joined.length ||
          atRowEnd ||
          nextChar === undefined ||
          /\s/.test(nextChar)
        ) {
          hidden.fill(1, at, end);
          matchedIndices?.add(index);
        }
      }
    }
  }

  // 4. Mask even 1-3 character partial echoes at the anchored VT entry position.
  if (anchors && cols > 0) {
    for (const anchor of anchors) {
      const secret = secrets[anchor.secretIndex];
      if (!secret || secret.length === 0) continue;
      if (anchor.row < 1 || anchor.col < 1) continue;
      const start = (anchor.row - 1) * cols + (anchor.col - 1);
      if (start < 0 || start >= joined.length) continue;
      let matched = 0;
      const limit = Math.min(secret.length, joined.length - start);
      while (matched < limit && joined[start + matched] === secret[matched]) {
        matched++;
      }
      if (matched > 0) {
        hidden.fill(1, start, start + matched);
        matchedIndices?.add(anchor.secretIndex);
      }
    }
  }

  if (onMatch && matchedIndices) {
    for (const index of matchedIndices) onMatch(index);
  }

  const out: string[] = [];
  let offset = 0;
  for (const line of lines) {
    let masked = "";
    for (let i = 0; i < line.length; i++)
      masked += hidden[offset + i] === 1 ? "*" : line[i];
    out.push(masked);
    offset += line.length;
  }
  return out;
}
