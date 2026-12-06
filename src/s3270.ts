/**
 * TN3270 sessions through `s3270` (BSD licence; decision D-P6-3; document 30
 * TM2 and TM4).
 *
 * - `s3270` is spawned without a shell, from the pinned copy
 *   (`s3270-binary.ts`), with a fixed argument array, an empty environment
 *   apart from a private `HOME` and a UTF-8 locale, and no script port, HTTP
 *   port or session file: it reads actions only from its standard input.
 * - The only actions sent are fixed strings built here. Step text reaches
 *   `s3270` only inside a quoted `String("...")` argument with backslashes
 *   and quotes escaped; text with a control character (a newline would start
 *   a new action) is refused before it gets here.
 * - TLS is the default: `L:` host prefix, `-verifycert`, TLS 1.2 or later, an
 *   optional custom CA file and accepted host name. There is no way to pass
 *   `-noverifycert`.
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
import { stripControls } from "./sanitize.js";
import type { ScreenField, ScreenSnapshot } from "./screen.js";
import type { TerminalSession } from "./session.js";
import { isPlaintext } from "./transport.js";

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

/** The `s3270` quoted-string form of a text: backslashes and quotes escaped. */
export function quoteS3270(text: string): string {
  return `"${text.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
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
export function s3270HostString(settings: RobotCredentialTerminal): string {
  const host =
    settings.host.includes(":") && !settings.host.startsWith("[")
      ? `[${settings.host}]`
      : settings.host;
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
 * Whether a plain TCP connection to the host opens (and is closed at once).
 * Used only when `s3270` gives no reason for a failed TLS connect, to tell a
 * host that refused the TLS handshake or certificate from one that is not
 * listening. Nothing is sent on the connection.
 */
function defaultTcpReachable(
  host: string,
  port: number,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<boolean> {
  return new Promise((resolve) => {
    if (signal?.aborted) {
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
  /**
   * Whether this build takes `-tlsminprotocol` (default true). Builds before
   * suite3270 4.2 do not; they rely on OpenSSL 3 refusing TLS before 1.2.
   */
  tlsMinProtocol?: boolean;
  /** How long one s3270 action may take before the session is ended (default 30 seconds). */
  commandTimeoutMs?: number;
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

export class S3270Session implements TerminalSession {
  readonly protocol = "tn3270" as const;
  private readonly process: ChildProcessWithoutNullStreams;
  private readonly settings: RobotCredentialTerminal;
  private readonly workDir: string;
  private buffer = "";
  private pending: Array<{
    lines: string[];
    resolve: (result: CommandResult) => void;
  }> = [];
  private queue: Promise<unknown> = Promise.resolve();
  private ended = false;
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
    child: ChildProcessWithoutNullStreams,
  ) {
    this.settings = options.settings;
    this.workDir = options.workDir;
    this.process = child;
    this.commandTimeoutMs = options.commandTimeoutMs ?? 30_000;
    this.tcpReachable = options.tcpReachable ?? defaultTcpReachable;
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => this.onOutput(chunk));
    // s3270 writes diagnostics to stderr; they are not screen text and never logged here.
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
    const home = mkdtempSync(join(options.workDir, "home-"));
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
      String(Math.max(1, Math.ceil(timeoutMs / 1000))),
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
      if (options.settings.tls?.serverName)
        args.push(
          "-accepthostname",
          s3270AcceptHostname(options.settings.tls.serverName),
        );
    }
    args.push("--");
    const env = { HOME: home, LANG: "C.UTF-8", LC_ALL: "C.UTF-8" };
    const child = (options.spawnProcess ?? defaultSpawn)(
      options.binaryPath,
      args,
      env,
    );
    const session = new S3270Session({ ...options, workDir: home }, child);
    try {
      await session.connect(timeoutMs, signal);
    } catch (err) {
      await session.close();
      throw err;
    }
    return session;
  }

  get closed(): boolean {
    return this.ended;
  }

  private async connect(
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<void> {
    const onAbort = () => void this.close();
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      const result = await this.run(
        `Connect(${s3270HostString(this.settings)})`,
        timeoutMs + 5_000,
      );
      if (signal?.aborted) throw connectCancelled();
      if (!result.ok || !this.connected) {
        const text = readableText(result.data.join(" "));
        const tls =
          !isPlaintext(this.settings) &&
          (/SSL|TLS|certificate|verify|handshake/i.test(text) ||
            (!this.ended &&
              !hasFailureReason(text) &&
              (await this.tcpReachable(
                this.settings.host,
                this.settings.port,
                5_000,
                signal,
              ))));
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
      await this.run(
        `Wait(${Math.max(1, Math.min(10, Math.ceil(timeoutMs / 1000)))},InputField)`,
        timeoutMs + 5_000,
      );
    } finally {
      signal?.removeEventListener("abort", onAbort);
    }
    if (signal?.aborted) throw connectCancelled();
  }

  async snapshot(): Promise<ScreenSnapshot> {
    const result = await this.run("ReadBuffer(Ascii)");
    if (!result.ok) throw this.lost("The screen could not be read");
    return screenFromCells(parseReadBuffer(result.data), this.cursor);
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

  async close(): Promise<void> {
    if (!this.ended) {
      this.ended = true;
      try {
        this.process.stdin.write("Disconnect\nQuit\n");
        this.process.stdin.end();
      } catch {
        // The process may already be gone.
      }
      const exited = new Promise<void>((resolve) => {
        if (this.process.exitCode !== null || this.process.signalCode !== null)
          resolve();
        else this.process.once("exit", () => resolve());
      });
      const timer = setTimeout(() => this.process.kill("SIGKILL"), 2_000);
      await exited;
      clearTimeout(timer);
    }
    this.failPending();
    rmSync(this.workDir, { recursive: true, force: true });
  }

  private lost(message: string): TerminalDeskError {
    return new TerminalDeskError("DESK_UNAVAILABLE", message, {
      reason: "session_closed",
    });
  }

  private async expectOk(command: string): Promise<void> {
    const result = await this.run(command);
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
      return Promise.reject(this.lost("The terminal session has ended"));
    return new Promise((resolve, reject) => {
      const entry = {
        lines: [] as string[],
        resolve: (result: CommandResult) => {
          clearTimeout(timer);
          resolve(result);
        },
      };
      const timer = setTimeout(() => {
        this.pending = this.pending.filter((p) => p !== entry);
        reject(
          new TerminalDeskError("DESK_UNAVAILABLE", "s3270 did not answer", {
            reason: "s3270_timeout",
          }),
        );
        void this.close();
      }, timeoutMs);
      this.pending.push(entry);
      this.process.stdin.write(`${command}\n`);
    });
  }

  private onOutput(chunk: string): void {
    this.buffer += chunk;
    let newline = this.buffer.indexOf("\n");
    while (newline >= 0) {
      const line = this.buffer.slice(0, newline).replace(/\r$/, "");
      this.buffer = this.buffer.slice(newline + 1);
      this.onLine(line);
      newline = this.buffer.indexOf("\n");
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

  private onExit(): void {
    this.ended = true;
    this.connected = false;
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
