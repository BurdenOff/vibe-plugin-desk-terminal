/**
 * Desk error codes the terminal provider answers with (fluidgrids-specs
 * `contracts/README.md` section 59; desk contract v3 section 11), and the
 * error a session throws to end an action with one of them.
 */
import type { TerminalErrorCode } from "@burdenoff/ui-engine/terminal";

import { stripControls } from "./sanitize.js";

/** The desk codes this provider uses: the six terminal codes and five existing desk codes. */
export type TerminalDeskCode =
  | TerminalErrorCode
  | "TARGET_NOT_FOUND"
  | "UNSUPPORTED_ON_DESK"
  | "URL_BLOCKED"
  | "KILL_SWITCH"
  | "DESK_UNAVAILABLE";

/** A failure that ends one terminal action with a desk code. `detail` never holds screen text or secrets. */
export class TerminalDeskError extends Error {
  readonly code: TerminalDeskCode;
  readonly detail:
    Readonly<Record<string, string | number | boolean>> | undefined;

  constructor(
    code: TerminalDeskCode,
    message: string,
    detail?: Readonly<Record<string, string | number | boolean>>,
  ) {
    super(message);
    this.name = "TerminalDeskError";
    this.code = code;
    this.detail = detail;
  }
}

/** A short, single-line description of an unknown failure, for logs and `detail`. */
export function describeFailure(err: unknown): string {
  const text = err instanceof Error ? err.message : String(err);
  return stripControls(text).replace(/\s+/g, " ").trim().slice(0, 200);
}
