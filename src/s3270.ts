/**
 * TN3270 sessions through `s3270` (BSD licence; decision D-P6-3; document 30
 * TM2 and TM4).
 *
 * - `s3270` is spawned without a shell, from the pinned copy
 *   (`s3270-binary.ts`), with a fixed argument array, an empty environment
 *   apart from a private `HOME` and a UTF-8 locale, and no script port, HTTP
 *   port or session file: it reads actions only from its standard input.
 * - The destination host is resolved and pinned to a verified numeric IP
 *   before dialing (H2), while `-accepthostname` preserves certificate name
 *   verification for the original host name (or configured `tls.serverName`).
 * - The only actions sent are fixed strings built here. Step text reaches
 *   `s3270` only inside a quoted `String("...")` argument with backslashes
 *   and quotes escaped; text with a control character (a newline would start
 *   a new action) is refused before it gets here.
 * - TLS is the default: `L:` host prefix, `-verifycert`, TLS 1.2 or later, an
 *   optional custom CA file and accepted host name. There is no way to pass
 *   `-noverifycert`.
 * - Stdout line length, command response bytes/lines, and screen dimensions
 *   are bounded, and stdin/stdout/stderr pipe errors funnel into one bounded
 *   idempotent teardown (M7).
 * - Non-display fields are blanked in every screen read.
 */
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { isIP, connect as netConnect } from "node:net";
import { join } from "node:path";

import type {
  RobotCredentialTerminal,
  TerminalKey,
} from "@burdenoff/ui-engine/terminal";

import { TerminalDeskError, describeFailure } from "./errors.js";
import {
  canonicalizeIp,
  isRestrictedIp,
  isTlsServerName,
  resolveDestination,
  type DnsLookup,
} from "./hosts.js";
import { stripControls } from "./sanitize.js";
import {
  fieldAt,
  roomInField,
  screenHasText,
  type ScreenField,
  type ScreenSnapshot,
} from "./screen.js";
import type { SecretWriteGuard, TerminalSession } from "./session.js";
import { isPlaintext } from "./transport.js";

/** Maximum bytes accepted for a single stdout line from `s3270` (M7). */
export const MAX_S3270_LINE_BYTES = 65_536;
/** Maximum cumulative stdout bytes accepted for a single `s3270` command response (M7). */
export const MAX_S3270_RESPONSE_BYTES = 262_144;
/** Maximum lines accepted for a single `s3270` command response (M7). */
export const MAX_S3270_RESPONSE_LINES = 512;
/** Maximum parsed screen rows/cols from `ReadBuffer(Ascii)` (M7). */
export const MAX_S3270_ROWS = 64;
export const MAX_S3270_COLS = 256;

/** The `s3270` action of each named key; PF and PA keys are built from their number. */
const NAMED_KEY_ACTIONS: Partial<Record<TerminalKey, string>> = {
  ENTER: "Enter",
  TAB: "Tab",
  BACKTAB: "BackTab",
  CLEAR: "Clear",
  RESET: "Reset",
  SYSREQ: "SysReq",
  ATTN: "Attn",
  HOME: "Home",
  ERASE_EOF: "EraseEOF",
  UP: "Up",
  DOWN: "Down",
  LEFT: "Left",
  RIGHT: "Right",
};

/** The `s3270` action for a key, or `undefined` for a key 3270 does not have (CTRL_C, CTRL_D). */
export function s3270KeyAction(key: TerminalKey): string | undefined {
  const numbered = /^(PF|PA)(\d{1,2})$/.exec(key);
  if (numbered) return `${numbered[1]}(${numbered[2]})`;
  return NAMED_KEY_ACTIONS[key];
}

/** Keys that send the screen to the host (AID keys): after them the session waits for the keyboard to unlock. */
function isAidKey(key: TerminalKey): boolean {
  return (
    /^(PF|PA)\d{1,2}$/.test(key) ||
    key === "ENTER" ||
    key === "CLEAR" ||
    key === "SYSREQ" ||
    key === "ATTN"
  );
}

/**
 * Encode text as a `s3270` `String(...)` argument using only `\uXXXX` escapes
 * (4 hex digits per BMP code point). Because the payload inside the outer
 * quotes contains only `\u` and `[0-9a-f]`, no character — including `"`, `\`,
 * `(`, `)`, `;`, or spaces — can ever terminate the quoted argument or reach
 * `s3270`'s action parser (`task.c`) or `String()` escape sequences (TM4, H1).
 */
export function quoteS3270(text: string): string {
  let out = '"';
  for (const char of text) {
    const code = char.codePointAt(0);
    if (code === undefined || code > 0xffff) {
      throw new TerminalDeskError(
        "UNSUPPORTED_ON_DESK",
        "The text has a character that s3270 cannot type",
        { reason: "UNSUPPORTED_CHARACTER" },
      );
    }
    out += `\\u${code.toString(16).padStart(4, "0")}`;
  }
  return `${out}"`;
}

/** `-model` for a terminal model name: IBM-3278-2 to -5 and IBM-3279-2 to -5, `-E` allowed. */
export function s3270Model(terminalModel: string | undefined): string {
  if (terminalModel === undefined) return "3278-2";
  const match = /^IBM-(327[89])-([2-5])(-E)?$/i.exec(terminalModel);
  if (!match) {
    throw new TerminalDeskError(
      "UNSUPPORTED_ON_DESK",
      "The terminal model is not a 3278 or 3279 model 2 to 5",
      {
        reason: "TERMINAL_MODEL",
      },
    );
  }
  return `${match[1]}-${match[2]}`;
}

/** `-codepage` for a connection's code page: `cp037` for `37`, `037` or `cp37`. */
export function s3270CodePage(codePage: string | undefined): string {
  if (codePage === undefined) return "cp037";
  const digits = codePage.toLowerCase().replace(/^cp/, "").replace(/^0+/, "");
  return `cp${digits.padStart(3, "0")}`;
}

/** The host string of `Connect()`: `L:` for TLS, brackets for an IPv6 literal. */
export function s3270HostString(
  settings: RobotCredentialTerminal,
  resolvedAddress?: string,
): string {
  const target = resolvedAddress ?? settings.host;
  const host =
    target.includes(":") && !target.startsWith("[") ? `[${target}]` : target;
  return `${isPlaintext(settings) ? "" : "L:"}${host}:${settings.port}`;
}

/** Printable ASCII only, with runs of space folded: what a failure detail may carry. */
function readableText(text: string): string {
  return text
    .replace(/[^\x20-\x7e]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Whether a connect failure names its reason. `s3270` 4.1 prints only
 * "Connection failed:" for a refused port and a refused certificate alike;
 * later builds name the reason ("Connection refused", "TLS: ...").
 */
function hasFailureReason(text: string): boolean {
  return text.replace(/^Connection failed:?/i, "").trim().length > 0;
}

/**
 * Whether a plain TCP connection to the pinned numeric address opens (and is
 * closed at once). Used only when `s3270` gives no reason for a failed TLS
 * connect, to tell a host that refused the TLS handshake or certificate from
 * one that is not listening. Nothing is sent on the connection.
 */
function defaultTcpReachable(
  host: string,
  port: number,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<boolean> {
  return new Promise((resolve) => {
    if (signal?.aborted || timeoutMs <= 0) {
      resolve(false);
      return;
    }
    const socket = netConnect({ host, port });
    const onAbort = () => done(false);
    const done = (reachable: boolean) => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      socket.destroy();
      resolve(reachable);
    };
    const timer = setTimeout(() => done(false), timeoutMs);
    signal?.addEventListener("abort", onAbort, { once: true });
    socket.once("connect", () => done(true));
    socket.once("error", () => done(false));
  });
}

/** The error for a connect that its signal cancelled. */
function connectCancelled(): TerminalDeskError {
  return new TerminalDeskError(
    "TERMINAL_CONNECT_FAILED",
    "The connection was cancelled",
    { reason: "cancelled" },
  );
}

/**
 * The `-accepthostname` value for a server name: an IP address takes the
 * `IP:` form, so it is compared with the certificate's IP addresses; a host
 * name is passed as it is (compared with its DNS names). The backend has
 * already refused anything else, `any` included.
 */
export function s3270AcceptHostname(serverName: string): string {
  return isIP(serverName) !== 0 ? `IP:${serverName}` : serverName;
}

interface CommandResult {
  ok: boolean;
  data: string[];
  status: string;
}

interface PendingCommand {
  lines: string[];
  bytes: number;
  resolve: (result: CommandResult) => void;
  reject: (err: TerminalDeskError) => void;
}

/** One parsed `ReadBuffer(Ascii)` cell. */
interface Cell {
  char: string;
  /** Set on a field attribute position. */
  attribute?: number;
}

const FA_PROTECT = 0x20;
const FA_INTENSITY = 0x0c;
const FA_NONDISPLAY = 0x0c;

/** Parse the rows of `ReadBuffer(Ascii)` into cells. */
export function parseReadBuffer(rows: readonly string[]): Cell[][] {
  return rows.map((row) => {
    const cells: Cell[] = [];
    for (const token of row.trim().split(/\s+/).filter(Boolean)) {
      const sf = /^SF\((.*)\)$/.exec(token);
      if (sf) {
        const c0 = /(?:^|,)c0=([0-9a-fA-F]{1,2})/.exec(sf[1] ?? "");
        cells.push({
          char: " ",
          attribute: c0 ? parseInt(c0[1] ?? "0", 16) : 0,
        });
        continue;
      }
      if (/^SA\(/.test(token)) continue;
      if (/^([0-9a-fA-F]{2})+$/.test(token)) {
        const bytes = Uint8Array.from(token.match(/../g) ?? [], (h) =>
          parseInt(h, 16),
        );
        cells.push({ char: new TextDecoder("utf-8").decode(bytes) || " " });
        continue;
      }
      cells.push({ char: " " });
    }
    return cells;
  });
}

/** Build the screen from `ReadBuffer` cells: fields from the attributes, hidden fields blanked. */
export function screenFromCells(
  grid: Cell[][],
  cursor: { row: number; col: number },
): Pick<
  ScreenSnapshot,
  "rows" | "cols" | "lines" | "fields" | "formatted" | "cursor"
> {
  const rows = grid.length;
  const cols = grid.reduce((max, row) => Math.max(max, row.length), 0);
  if (rows > MAX_S3270_ROWS || cols > MAX_S3270_COLS) {
    throw new TerminalDeskError(
      "DESK_UNAVAILABLE",
      "s3270 reported a screen larger than allowed",
      { reason: "s3270_output_limit" },
    );
  }
  const flat: Cell[] = [];
  for (const row of grid) {
    for (let c = 0; c < cols; c++) flat.push(row[c] ?? { char: " " });
  }
  const starts = flat.flatMap((cell, index) =>
    cell.attribute === undefined ? [] : [index],
  );
  const fields: ScreenField[] = [];
  const hidden = new Array<boolean>(flat.length).fill(false);
  const size = flat.length;
  starts.forEach((start, i) => {
    const attribute = flat[start]?.attribute ?? 0;
    const next = starts[(i + 1) % starts.length] ?? start;
    // Up to the next attribute, wrapping past the last position; a single attribute covers the rest of the screen.
    const length = (next - start - 1 + size) % size;
    const dataStart = (start + 1) % size;
    const isHidden = (attribute & FA_INTENSITY) === FA_NONDISPLAY;
    if (isHidden)
      for (let k = 0; k < length; k++) hidden[(dataStart + k) % size] = true;
    fields.push({
      row: Math.floor(dataStart / cols) + 1,
      col: (dataStart % cols) + 1,
      length,
      protected: (attribute & FA_PROTECT) !== 0,
      hidden: isHidden,
    });
  });
  fields.sort((a, b) => (a.row - b.row) * cols + (a.col - b.col));
  const lines: string[] = [];
  for (let r = 0; r < rows; r++) {
    let line = "";
    for (let c = 0; c < cols; c++) {
      const index = r * cols + c;
      line += hidden[index] ? " " : (flat[index]?.char ?? " ");
    }
    lines.push(stripControls(line));
  }
  return { rows, cols, lines, fields, formatted: starts.length > 0, cursor };
}

export interface S3270SessionOptions {
  binaryPath: string;
  binarySha256: string;
  settings: RobotCredentialTerminal;
  /** A private folder for the session's HOME and CA file; removed on close. */
  workDir: string;
  /** Pre-resolved numeric IP address pinned by the caller (H2). */
  resolvedAddress?: string;
  /** Allow loopback/private/link-local addresses when explicitly approved by policy. */
  allowPrivateAddresses?: boolean;
  /** Injectable DNS lookup for direct callers that do not pass `resolvedAddress`. */
  lookup?: DnsLookup;
  /**
   * Whether this build takes `-tlsminprotocol` (default true). Builds before
   * suite3270 4.2 do not; they rely on OpenSSL 3 refusing TLS before 1.2.
   */
  tlsMinProtocol?: boolean;
  /** How long one s3270 action may take before the session is ended (default 30 seconds). */
  commandTimeoutMs?: number;
  /** Overrides for stdout line/response safety caps. Tests only. */
  maxLineBytes?: number;
  maxResponseBytes?: number;
  maxResponseLines?: number;
  /** Replaces the plain TCP reachability probe. Tests only. */
  tcpReachable?: (
    host: string,
    port: number,
    timeoutMs: number,
    signal?: AbortSignal,
  ) => Promise<boolean>;
  /** Replaces `spawn`. Tests only. */
  spawnProcess?: (
    command: string,
    args: readonly string[],
    env: Record<string, string>,
  ) => ChildProcessWithoutNullStreams;
}

function stripHostBrackets(host: string): string {
  const trimmed = host.trim();
  return trimmed.startsWith("[") && trimmed.endsWith("]")
    ? trimmed.slice(1, -1)
    : trimmed;
}

export class S3270Session implements TerminalSession {
  readonly protocol = "tn3270" as const;
  private readonly process: ChildProcessWithoutNullStreams;
  private readonly settings: RobotCredentialTerminal;
  private readonly dialAddress: string;
  private readonly allowPrivateAddresses: boolean;
  private readonly lookup: DnsLookup | undefined;
  private readonly workDir: string;
  private readonly maxLineBytes: number;
  private readonly maxResponseBytes: number;
  private readonly maxResponseLines: number;
  private buffer = "";
  private pending: PendingCommand[] = [];
  private queue: Promise<unknown> = Promise.resolve();
  private ended = false;
  private childTerminated = false;
  private fatalError: TerminalDeskError | null = null;
  private closePromise: Promise<void> | null = null;
  private cursor = { row: 1, col: 1 };
  private connected = false;
  private readonly commandTimeoutMs: number;
  private readonly tcpReachable: (
    host: string,
    port: number,
    timeoutMs: number,
    signal?: AbortSignal,
  ) => Promise<boolean>;

  private constructor(
    options: S3270SessionOptions,
    dialAddress: string,
    child: ChildProcessWithoutNullStreams,
  ) {
    this.settings = options.settings;
    this.dialAddress = dialAddress;
    this.allowPrivateAddresses = options.allowPrivateAddresses === true;
    this.lookup = options.lookup;
    this.workDir = options.workDir;
    this.process = child;
    this.commandTimeoutMs = options.commandTimeoutMs ?? 30_000;
    this.maxLineBytes = options.maxLineBytes ?? MAX_S3270_LINE_BYTES;
    this.maxResponseBytes =
      options.maxResponseBytes ?? MAX_S3270_RESPONSE_BYTES;
    this.maxResponseLines =
      options.maxResponseLines ?? MAX_S3270_RESPONSE_LINES;
    this.tcpReachable = options.tcpReachable ?? defaultTcpReachable;
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => this.onOutput(chunk));
    child.stdout.on("error", () =>
      this.abortWithError(
        new TerminalDeskError(
          "DESK_UNAVAILABLE",
          "The s3270 output stream failed",
          { reason: "s3270_pipe_error" },
        ),
      ),
    );
    // Attach stdin error listener so broken-pipe errors never become uncaught exceptions (M7).
    child.stdin.on("error", () =>
      this.abortWithError(
        new TerminalDeskError(
          "DESK_UNAVAILABLE",
          "The s3270 input stream failed",
          { reason: "s3270_pipe_error" },
        ),
      ),
    );
    // s3270 writes diagnostics to stderr; they are not screen text and never logged here.
    child.stderr.on("error", () => {});
    child.stderr.resume();
    child.on("exit", () => this.onExit());
    child.on("error", () => this.onExit());
  }

  /** Start `s3270` and connect. */
  static async open(
    options: S3270SessionOptions,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<S3270Session> {
    const deadline = Date.now() + timeoutMs;
    const actual = createHash("sha256")
      .update(readFileSync(options.binaryPath))
      .digest("hex");
    if (actual !== options.binarySha256) {
      throw new TerminalDeskError(
        "UNSUPPORTED_ON_DESK",
        "The pinned s3270 binary changed",
        {
          reason: "S3270_UNVERIFIED",
        },
      );
    }
    // Checked before anything is written, so a refused model leaves nothing behind.
    const model = s3270Model(options.settings.terminalModel);
    const codePage = s3270CodePage(options.settings.codePage);

    // Resolve and validate the destination IP before spawning s3270 (H2).
    let dialAddress: string;
    if (options.resolvedAddress !== undefined) {
      const canonical = canonicalizeIp(options.resolvedAddress);
      if (canonical === undefined) {
        throw new TerminalDeskError(
          "URL_BLOCKED",
          "The robot is not allowed to reach this host",
          { reason: "INVALID_HOST" },
        );
      }
      if (isRestrictedIp(canonical) && !options.allowPrivateAddresses) {
        throw new TerminalDeskError(
          "URL_BLOCKED",
          "The robot is not allowed to reach a private or local address",
          { reason: "RESTRICTED_IP" },
        );
      }
      dialAddress = canonical;
    } else {
      const destination = await resolveDestination({
        host: options.settings.host,
        port: options.settings.port,
        timeoutMs: Math.max(0, deadline - Date.now()),
        ...(signal ? { signal } : {}),
        ...(options.lookup ? { lookup: options.lookup } : {}),
        ...(options.allowPrivateAddresses
          ? { allowPrivateAddresses: true }
          : {}),
      });
      dialAddress = destination.address;
    }

    const bareOriginalHost = stripHostBrackets(options.settings.host);
    const acceptHost =
      options.settings.tls?.serverName ??
      (bareOriginalHost !== dialAddress ? bareOriginalHost : undefined);
    if (
      !isPlaintext(options.settings) &&
      acceptHost !== undefined &&
      !isTlsServerName(acceptHost)
    ) {
      throw new TerminalDeskError(
        "UNSUPPORTED_ON_DESK",
        "The connection's TLS server name is not a host name",
        { reason: "CONNECTION_SETTINGS", issues: "tls.serverName" },
      );
    }

    const remainingMs = deadline - Date.now();
    if (signal?.aborted) throw connectCancelled();
    if (remainingMs <= 0) {
      throw new TerminalDeskError(
        "TERMINAL_CONNECT_FAILED",
        "The host did not answer in time",
        { reason: "timeout" },
      );
    }

    const home = mkdtempSync(join(options.workDir, "home-"));
    let session: S3270Session;
    try {
      // An empty hosts file: a host name never becomes an alias from the system ibm_hosts file.
      const hostsFile = join(home, "ibm_hosts");
      writeFileSync(hostsFile, "", { mode: 0o600 });
      const args = [
        "-utf8",
        "-model",
        model,
        "-codepage",
        codePage,
        "-hostsfile",
        hostsFile,
      ];
      args.push(
        "-connecttimeout",
        String(Math.max(1, Math.ceil(remainingMs / 1000))),
      );
      if (!isPlaintext(options.settings)) {
        args.push("-verifycert");
        if (options.tlsMinProtocol !== false)
          args.push("-tlsminprotocol", "TLS1_2");
        if (options.settings.tls?.caCertificatePem) {
          const caFile = join(home, "ca.pem");
          writeFileSync(caFile, options.settings.tls.caCertificatePem, {
            mode: 0o600,
          });
          args.push("-cafile", caFile);
        }
        if (acceptHost !== undefined)
          args.push("-accepthostname", s3270AcceptHostname(acceptHost));
      }
      args.push("--");
      const env = { HOME: home, LANG: "C.UTF-8", LC_ALL: "C.UTF-8" };
      const child = (options.spawnProcess ?? defaultSpawn)(
        options.binaryPath,
        args,
        env,
      );
      session = new S3270Session(
        { ...options, workDir: home },
        dialAddress,
        child,
      );
    } catch (err) {
      try {
        rmSync(home, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup of temp home dir if setup or spawn fails.
      }
      throw err;
    }
    try {
      await session.connect(deadline, signal);
    } catch (err) {
      await session.close();
      throw err;
    }
    return session;
  }

  get closed(): boolean {
    return this.ended;
  }

  /** Re-validate destination before connect or probe so DNS rebinding cannot reach blocked IPs (H2). */
  private async revalidateDestination(
    remainingMs: number,
    signal?: AbortSignal,
  ): Promise<void> {
    if (isRestrictedIp(this.dialAddress) && !this.allowPrivateAddresses) {
      throw new TerminalDeskError(
        "URL_BLOCKED",
        "The robot is not allowed to reach a private or local address",
        { reason: "RESTRICTED_IP" },
      );
    }
    if (this.lookup) {
      const bare = stripHostBrackets(this.settings.host);
      if (canonicalizeIp(bare) === undefined) {
        const fresh = await resolveDestination({
          host: this.settings.host,
          port: this.settings.port,
          timeoutMs: Math.max(1, remainingMs),
          ...(signal ? { signal } : {}),
          lookup: this.lookup,
          ...(this.allowPrivateAddresses
            ? { allowPrivateAddresses: true }
            : {}),
        });
        if (!fresh.addresses.includes(this.dialAddress)) {
          throw new TerminalDeskError(
            "URL_BLOCKED",
            "The host address changed during connection",
            { reason: "DNS_REBINDING" },
          );
        }
      }
    }
  }

  private async connect(deadline: number, signal?: AbortSignal): Promise<void> {
    const onAbort = () => void this.close();
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      const remainingBeforeConnect = Math.max(1, deadline - Date.now());
      await this.revalidateDestination(remainingBeforeConnect, signal);
      const result = await this.run(
        `Connect(${s3270HostString(this.settings, this.dialAddress)})`,
        remainingBeforeConnect + 5_000,
      );
      if (signal?.aborted) throw connectCancelled();
      if (!result.ok || !this.connected) {
        const text = readableText(result.data.join(" "));
        let tls =
          !isPlaintext(this.settings) &&
          /SSL|TLS|certificate|verify|handshake/i.test(text);
        if (
          !tls &&
          !isPlaintext(this.settings) &&
          !this.ended &&
          !hasFailureReason(text)
        ) {
          const probeRemaining = Math.min(5_000, deadline - Date.now());
          if (probeRemaining > 0) {
            // Re-validate before probing the pinned numeric IP (never re-resolving hostname in net.connect).
            await this.revalidateDestination(probeRemaining, signal);
            tls = await this.tcpReachable(
              this.dialAddress,
              this.settings.port,
              probeRemaining,
              signal,
            );
          }
        }
        if (signal?.aborted) throw connectCancelled();
        throw new TerminalDeskError(
          tls ? "TERMINAL_TLS_FAILED" : "TERMINAL_CONNECT_FAILED",
          tls
            ? "The robot could not open a secure connection to the host"
            : "The robot could not reach the host",
          this.ended
            ? { reason: "s3270_exited", cause: text.slice(0, 200) }
            : { cause: text.slice(0, 200) },
        );
      }
      // Give the host a moment to paint its first screen; a timeout here is not an error.
      const waitRemaining = Math.max(1, deadline - Date.now());
      await this.run(
        `Wait(${Math.max(1, Math.min(10, Math.ceil(waitRemaining / 1000)))},InputField)`,
        waitRemaining + 5_000,
      );
    } finally {
      signal?.removeEventListener("abort", onAbort);
    }
    if (signal?.aborted) throw connectCancelled();
  }

  async snapshot(): Promise<ScreenSnapshot> {
    const result = await this.run("ReadBuffer(Ascii)");
    if (!result.ok) throw this.lost("The screen could not be read");
    try {
      return screenFromCells(parseReadBuffer(result.data), this.cursor);
    } catch (err) {
      await this.close();
      throw err;
    }
  }

  /**
   * Guarded TN3270 secret write serialized inside the s3270 command queue:
   * moves cursor and erases, re-reads the live screen buffer and cursor,
   * verifies marker, cursor position, field attributes, and capacity, and
   * writes immediately only if every check passes (H3).
   */
  secretWrite(guard: SecretWriteGuard, secret: string): Promise<void> {
    const next = this.queue.then(async () => {
      if (!guard.formatted || !guard.field || !guard.at) {
        throw new TerminalDeskError(
          "TERMINAL_SECRET_FIELD_MISMATCH",
          "The robot did not type the password: the screen changed before typing",
          { reason: "SCREEN_CHANGED" },
        );
      }
      await this.expectOkDirect(
        `MoveCursor(${guard.at.row - 1},${guard.at.col - 1})`,
      );
      await this.expectOkDirect("EraseEOF");
      const read = await this.send("ReadBuffer(Ascii)", this.commandTimeoutMs);
      if (!read.ok) throw this.lost("The screen could not be read");
      let live: ScreenSnapshot;
      try {
        live = screenFromCells(parseReadBuffer(read.data), this.cursor);
      } catch (err) {
        await this.close();
        throw err;
      }
      if (
        !live.formatted ||
        !screenHasText(live, guard.expectedScreen) ||
        live.cursor.row !== guard.at.row ||
        live.cursor.col !== guard.at.col
      ) {
        throw new TerminalDeskError(
          "TERMINAL_SECRET_FIELD_MISMATCH",
          "The robot did not type the password: the screen or cursor changed before typing",
          { reason: "SCREEN_CHANGED" },
        );
      }
      const field = fieldAt(live, guard.at.row, guard.at.col);
      if (
        !field ||
        field.protected ||
        !field.hidden ||
        field.row !== guard.field.row ||
        field.col !== guard.field.col ||
        field.length !== guard.field.length
      ) {
        throw new TerminalDeskError(
          "TERMINAL_SECRET_FIELD_MISMATCH",
          "The robot did not type the password: the field changed before typing",
          { reason: "SCREEN_CHANGED" },
        );
      }
      if (
        secret.length > roomInField(live, field, guard.at.row, guard.at.col)
      ) {
        throw new TerminalDeskError(
          "TERMINAL_SECRET_FIELD_MISMATCH",
          "The robot did not type the password: it is longer than the field",
          { reason: "SECRET_LONGER_THAN_FIELD" },
        );
      }
      await this.expectOkDirect(`String(${quoteS3270(secret)})`);
    });
    this.queue = next.catch(() => undefined);
    return next;
  }

  async waitForUpdate(ms: number, signal?: AbortSignal): Promise<void> {
    if (this.ended || signal?.aborted) return;
    const seconds = Math.max(1, Math.min(60, Math.round(ms / 1000)));
    // Wait(n,Output) returns as soon as the host writes, or fails after n seconds; both are fine.
    await this.run(`Wait(${seconds},Output)`, seconds * 1000 + 5_000).catch(
      () => undefined,
    );
  }

  async moveCursor(row: number, col: number): Promise<void> {
    await this.expectOk(`MoveCursor(${row - 1},${col - 1})`);
  }

  async typeText(text: string): Promise<void> {
    await this.expectOk(`String(${quoteS3270(text)})`);
  }

  async eraseToEndOfField(): Promise<void> {
    await this.expectOk("EraseEOF");
  }

  async pressKey(key: TerminalKey): Promise<void> {
    const action = s3270KeyAction(key);
    if (action === undefined) {
      throw new TerminalDeskError(
        "UNSUPPORTED_ON_DESK",
        `The key ${key} does not exist on a 3270 terminal`,
        {
          reason: "KEY_NOT_ON_3270",
        },
      );
    }
    await this.expectOk(action);
    if (isAidKey(key)) {
      // Wait for the host to unlock the keyboard; a host that keeps it locked is the next step's concern.
      await this.run("Wait(10,Unlock)", 15_000).catch(() => undefined);
    }
  }

  /** Bounded, idempotent teardown shared by exit, timeout, limit breaches, and caller close (M7). */
  close(): Promise<void> {
    this.closePromise ??= this.doClose();
    return this.closePromise;
  }

  private async doClose(): Promise<void> {
    this.ended = true;
    this.connected = false;
    this.buffer = "";
    this.failPending();
    try {
      if (!this.process.stdin.destroyed && this.process.stdin.writable) {
        this.process.stdin.write("Disconnect\nQuit\n", () => {});
        this.process.stdin.end();
      }
    } catch {
      // The process may already be gone.
    }
    const exited = new Promise<void>((resolve) => {
      if (
        this.childTerminated ||
        this.process.exitCode !== null ||
        this.process.signalCode !== null
      ) {
        resolve();
        return;
      }
      let settled = false;
      let postKillTimer: ReturnType<typeof setTimeout> | undefined;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(killTimer);
        if (postKillTimer) clearTimeout(postKillTimer);
        this.process.removeListener("exit", done);
        this.process.removeListener("error", done);
        resolve();
      };
      const killTimer = setTimeout(() => {
        let killed = false;
        try {
          killed = this.process.kill("SIGKILL");
        } catch {
          // Process already gone.
        }
        if (!killed) {
          done();
          return;
        }
        // Bounded fallback if an unresponsive child never emits exit after SIGKILL.
        postKillTimer = setTimeout(done, 1_000);
        if (typeof postKillTimer === "object" && "unref" in postKillTimer)
          postKillTimer.unref();
      }, 2_000);
      if (typeof killTimer === "object" && "unref" in killTimer)
        killTimer.unref();
      this.process.once("exit", done);
      this.process.once("error", done);
    });
    await exited;
    this.failPending();
    try {
      rmSync(this.workDir, { recursive: true, force: true });
    } catch {
      // Work directory already cleaned up.
    }
  }

  private lost(message: string): TerminalDeskError {
    return new TerminalDeskError("DESK_UNAVAILABLE", message, {
      reason: "session_closed",
    });
  }

  private async expectOk(command: string): Promise<void> {
    const result = await this.run(command);
    this.assertCommandOk(result);
  }

  private async expectOkDirect(command: string): Promise<void> {
    const result = await this.send(command, this.commandTimeoutMs);
    this.assertCommandOk(result);
  }

  private assertCommandOk(result: CommandResult): void {
    if (!result.ok) {
      if (this.ended || !this.connected)
        throw this.lost("The terminal session has ended");
      throw new TerminalDeskError(
        "TARGET_NOT_FOUND",
        "The terminal refused the input at that position",
        {
          reason: "S3270_REFUSED",
        },
      );
    }
  }

  /** Run one action. Actions are serialised: s3270 answers them in order. */
  private run(
    command: string,
    timeoutMs = this.commandTimeoutMs,
  ): Promise<CommandResult> {
    const next = this.queue.then(() => this.send(command, timeoutMs));
    this.queue = next.catch(() => undefined);
    return next;
  }

  private send(command: string, timeoutMs: number): Promise<CommandResult> {
    if (this.ended)
      return Promise.reject(
        this.fatalError ?? this.lost("The terminal session has ended"),
      );
    if (this.process.stdin.destroyed || !this.process.stdin.writable) {
      const err = new TerminalDeskError(
        "DESK_UNAVAILABLE",
        "The s3270 input stream is closed",
        { reason: "s3270_pipe_error" },
      );
      this.abortWithError(err);
      return Promise.reject(err);
    }
    return new Promise((resolve, reject) => {
      const entry: PendingCommand = {
        lines: [],
        bytes: 0,
        resolve: (result: CommandResult) => {
          clearTimeout(timer);
          resolve(result);
        },
        reject: (err: TerminalDeskError) => {
          clearTimeout(timer);
          reject(err);
        },
      };
      const timer = setTimeout(() => {
        this.pending = this.pending.filter((p) => p !== entry);
        entry.reject(
          new TerminalDeskError("DESK_UNAVAILABLE", "s3270 did not answer", {
            reason: "s3270_timeout",
          }),
        );
        void this.close();
      }, timeoutMs);
      this.pending.push(entry);
      try {
        this.process.stdin.write(`${command}\n`, (err) => {
          if (err) {
            this.abortWithError(
              new TerminalDeskError(
                "DESK_UNAVAILABLE",
                "The s3270 input stream failed",
                { reason: "s3270_pipe_error" },
              ),
            );
          }
        });
      } catch {
        this.abortWithError(
          new TerminalDeskError(
            "DESK_UNAVAILABLE",
            "The s3270 input stream failed",
            { reason: "s3270_pipe_error" },
          ),
        );
      }
    });
  }

  private onOutput(chunk: string): void {
    if (this.ended) return;
    this.buffer += chunk;
    let newline = this.buffer.indexOf("\n");
    while (newline >= 0) {
      const line = this.buffer.slice(0, newline).replace(/\r$/, "");
      if (Buffer.byteLength(line, "utf8") > this.maxLineBytes) {
        this.abortWithError(
          new TerminalDeskError(
            "DESK_UNAVAILABLE",
            "s3270 output line exceeded safety limit",
            { reason: "s3270_output_limit" },
          ),
        );
        return;
      }
      this.buffer = this.buffer.slice(newline + 1);
      this.onLine(line);
      if (this.ended) return;
      newline = this.buffer.indexOf("\n");
    }
    if (Buffer.byteLength(this.buffer, "utf8") > this.maxLineBytes) {
      this.abortWithError(
        new TerminalDeskError(
          "DESK_UNAVAILABLE",
          "s3270 output line exceeded safety limit",
          { reason: "s3270_output_limit" },
        ),
      );
    }
  }

  private onLine(line: string): void {
    const current = this.pending[0];
    if (!current) return;
    if (line === "ok" || line === "error") {
      this.pending.shift();
      const status = current.lines.pop() ?? "";
      this.readStatus(status);
      current.resolve({
        ok: line === "ok",
        // Only `data:` lines are answers; s3270 4.1 can print a stray line of
        // unreadable bytes after "Connection failed:", which is dropped here.
        data: current.lines
          .filter((l) => l.startsWith("data:"))
          .map((l) => l.replace(/^data: ?/, "")),
        status,
      });
      return;
    }
    current.bytes += Buffer.byteLength(line, "utf8") + 1;
    if (
      current.bytes > this.maxResponseBytes ||
      current.lines.length >= this.maxResponseLines
    ) {
      this.abortWithError(
        new TerminalDeskError(
          "DESK_UNAVAILABLE",
          "s3270 command response exceeded safety limit",
          { reason: "s3270_output_limit" },
        ),
      );
      return;
    }
    current.lines.push(line);
  }

  /** The status line: field 4 is the connection state, fields 9 and 10 the 0-based cursor. */
  private readStatus(status: string): void {
    const fields = status.split(" ");
    if (fields.length < 10) return;
    this.connected = (fields[3] ?? "").startsWith("C(");
    const row = Number(fields[8]);
    const col = Number(fields[9]);
    if (Number.isInteger(row) && Number.isInteger(col))
      this.cursor = { row: row + 1, col: col + 1 };
  }

  private abortWithError(err: TerminalDeskError): void {
    this.ended = true;
    this.fatalError ??= err;
    this.connected = false;
    this.buffer = "";
    const pending = this.pending;
    this.pending = [];
    for (const entry of pending) entry.reject(err);
    void this.close();
  }

  private onExit(): void {
    this.childTerminated = true;
    this.ended = true;
    this.connected = false;
    this.buffer = "";
    this.failPending();
  }

  private failPending(): void {
    const pending = this.pending;
    this.pending = [];
    for (const entry of pending)
      entry.resolve({ ok: false, data: [], status: "" });
  }
}

function defaultSpawn(
  command: string,
  args: readonly string[],
  env: Record<string, string>,
): ChildProcessWithoutNullStreams {
  try {
    return spawn(command, [...args], {
      env,
      shell: false,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
  } catch (err) {
    throw new TerminalDeskError(
      "UNSUPPORTED_ON_DESK",
      "s3270 could not be started",
      {
        reason: "S3270_START",
        cause: describeFailure(err),
      },
    );
  }
}
