/**
 * The terminal desk backend (RPA plan package P6-07; fluidgrids-specs
 * `contracts/README.md` sections 54.7, 55, 58, 59 and 61.2; document 30 TM1
 * to TM10).
 *
 * It runs the seven `terminal.*` actions of `rpa-phase6-v1.schema.json`
 * against one terminal session per caller key (a job or a run), over TN3270
 * (`s3270`), the TN5250 subset or VT over SSH or telnet. The rules live here,
 * once for every protocol:
 *
 * - A step never carries a host, port, TLS setting or password. `connect`
 *   names a dispatch-time `connectionRef`; the caller's `resolveConnection`
 *   turns it into the `robotcredential` settings, checked again with the
 *   engine's schema (TLS verification cannot be turned off, telnet needs
 *   `allowPlaintext`, SSH needs a pinned host key).
 * - The host is checked with the caller's policy hook and the machine's own
 *   hook before anything is opened (TM7).
 * - `secret_fill` types a one-time secret only on a screen that shows
 *   `expectedScreen`, and on a 3270 or 5250 screen only into a non-display
 *   input field (TM1). A typed secret is masked in every later read of the
 *   session, which covers a VT host that echoes it.
 * - Step text with a control character is refused (TM4); screen text is read
 *   with control characters removed (TM5).
 * - A session closes on `disconnect`, when its action is cancelled, on the
 *   kill switch, after the idle timeout and when the plugin stops (TM6). The
 *   same events end a connect that is still opening: every connect is tracked
 *   from its start, and one that was ended never hands out its session.
 */
import {
  checkTerminalActionForDesk,
  parseRobotCredentialTerminal,
  parseTerminalAction,
  type RobotCredentialTerminal,
  TERMINAL_ACTION_TYPES,
  TERMINAL_LIMITS,
  TERMINAL_TARGET_KIND,
  type TerminalAction,
  type TerminalCapabilitiesLike,
  type TerminalProtocol,
  type TerminalTarget,
} from "@burdenoff/ui-engine/terminal";

import {
  describeFailure,
  TerminalDeskError,
  type TerminalDeskCode,
} from "./errors.js";
import { isTlsServerName } from "./hosts.js";
import { hasControls } from "./sanitize.js";
import {
  maskSecrets,
  resolveTarget,
  roomInField,
  screenHasText,
  screenText,
  textAt,
  type ScreenSnapshot,
} from "./screen.js";
import type { TerminalSession } from "./session.js";
import { isPlaintext } from "./transport.js";

/** The desk contract version the terminal kind needs (contracts README section 61.2). */
export const TERMINAL_DESK_CONTRACT_VERSION = 3;

/** Default connect timeout when the step sets none. */
export const DEFAULT_CONNECT_TIMEOUT_MS = 30_000;

/**
 * How long a disconnect, a replacing connect, the kill switch or a stop waits
 * for a connect it ended. The connect closes its own session however late it
 * finishes, so this only bounds the wait on an opener that ignores its signal.
 */
const ENDED_CONNECT_WAIT_MS = 5_000;

/** The host a terminal connection reaches, as the policy hooks see it. */
export interface TerminalHost {
  protocol: TerminalProtocol;
  host: string;
  port: number;
}

/** A host check: true lets the connection open (document 30 TM7). */
export type TerminalHostCheck = (
  host: TerminalHost,
) => boolean | Promise<boolean>;

/** What `resolveConnection` returns for a `connectionRef`. */
export interface TerminalConnection {
  /** The `robotcredential` terminal settings; checked again here. */
  settings: unknown;
  /** The SSH user name. Not a secret. */
  username?: string;
  /** One-time secret reference of the SSH password or private key. */
  credentialSecretRef?: string;
}

/** The SSH credential handed to an opener: held only for the handshake. */
export interface SshLogin {
  username: string;
  password?: string;
  privateKey?: string;
}

/** Opens a session for a connection. One per protocol; tests replace them. */
export interface SessionOpeners {
  tn3270?: (
    settings: RobotCredentialTerminal,
    timeoutMs: number,
    signal: AbortSignal,
  ) => Promise<TerminalSession>;
  tn5250: (
    settings: RobotCredentialTerminal,
    timeoutMs: number,
    signal: AbortSignal,
  ) => Promise<TerminalSession>;
  ssh: (
    settings: RobotCredentialTerminal,
    login: SshLogin,
    timeoutMs: number,
    signal: AbortSignal,
  ) => Promise<TerminalSession>;
  telnet: (
    settings: RobotCredentialTerminal,
    timeoutMs: number,
    signal: AbortSignal,
  ) => Promise<TerminalSession>;
}

/** Per-request hooks of the caller (the desk meta, once it speaks desk contract v3). */
export interface TerminalActContext {
  /** Cancels the action. A cancelled action closes its session (TM6). */
  signal?: AbortSignal;
  /** Turn a dispatch-time `connectionRef` into the connection; `null` when it is unknown or expired. */
  resolveConnection(
    connectionRef: string,
    signal?: AbortSignal,
  ): Promise<TerminalConnection | null>;
  /** Turn a one-time `secretRef` into its value; `null` when it is unknown, used or expired. */
  resolveSecret(
    secretRef: string,
    signal?: AbortSignal,
  ): Promise<string | null>;
  /** The RPA policy's allowed hosts for this run (TM7). */
  checkHost?: TerminalHostCheck;
}

export interface TerminalActRequest {
  /** One session per key: the job or run the steps belong to. */
  sessionKey: string;
  /** A `terminal.*` action; parsed here. */
  action: unknown;
  context: TerminalActContext;
}

/** The screen as a read returns it. Host text is untrusted (document 26 DR11). */
export interface TerminalScreenView {
  rows: number;
  cols: number;
  cursor: { row: number; col: number };
  text: string;
  formatted: boolean;
}

export type TerminalActResult =
  | {
      ok: true;
      /** `terminal.read` with a target: the text there. */
      value?: string;
      /** `terminal.read` and `terminal.connect`: the screen. */
      screen?: TerminalScreenView;
      /** Set whenever the result carries host text. */
      untrusted?: true;
      /** `terminal.connect`: the protocol that was opened. */
      protocol?: TerminalProtocol;
    }
  | {
      ok: false;
      error: {
        code: TerminalDeskCode;
        message: string;
        detail?: Readonly<Record<string, string | number | boolean>>;
      };
    };

/** What a terminal desk adds to the desk's capabilities (desk contract v3 section 6 and the P6-07 addendum). */
export interface TerminalProviderCapabilities extends TerminalCapabilitiesLike {
  deskContractVersion: 3;
  actions: (typeof TERMINAL_ACTION_TYPES)[number][];
  targetKinds: (typeof TERMINAL_TARGET_KIND)[];
  terminalProtocols: TerminalProtocol[];
}

export interface TerminalDeskBackendOptions {
  openers: SessionOpeners;
  /** The machine's own host check (owner configuration), applied with the caller's. */
  hostCheck?: TerminalHostCheck;
  /** Whether the machine's kill switch is engaged; checked before each action. */
  killSwitchEngaged?: () => boolean;
  /** Replaces the bound on waiting for a connect that was ended. Tests only. */
  endedConnectWaitMs?: number;
  /** Replaces timers. Tests only. */
  setTimer?: (callback: () => void, ms: number) => { cancel(): void };
  /** Called for each session that opens or closes. Never given screen text or secrets. */
  onEvent?: (event: TerminalSessionEvent) => void;
}

export type TerminalSessionEvent =
  | { kind: "opened"; protocol: TerminalProtocol }
  | { kind: "closed"; protocol: TerminalProtocol; reason: TerminalCloseReason };

export type TerminalCloseReason =
  | "disconnect"
  | "cancelled"
  | "kill_switch"
  | "idle"
  | "replaced"
  | "host"
  | "shutdown";

interface Entry {
  session: TerminalSession;
  protocol: TerminalProtocol;
  secrets: string[];
  idleMs: number;
  timer: { cancel(): void } | null;
  /** Serialises the actions of one session. */
  queue: Promise<unknown>;
}

/** A `terminal.connect` in flight, from its start until its first screen is read. */
interface ConnectAttempt {
  key: string;
  controller: AbortController;
  /** Why the attempt was ended, once it was. */
  ended: TerminalCloseReason | null;
  /** Resolves when the attempt is over and holds no untracked session. */
  settled: Promise<void>;
}

/** The caller key: printable, 1 to 200 characters. */
const SESSION_KEY_PATTERN = /^[\x21-\x7e]{1,200}$/;
/** An SSH user name: 1 to 128 characters, no white space and no control character. */
function validUsername(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length >= 1 &&
    value.length <= 128 &&
    !/\s/.test(value) &&
    !hasControls(value)
  );
}

function defaultTimer(callback: () => void, ms: number): { cancel(): void } {
  const handle = setTimeout(callback, ms);
  if (typeof handle === "object" && "unref" in handle) handle.unref();
  return { cancel: () => clearTimeout(handle) };
}

export class TerminalDeskBackend {
  private readonly sessions = new Map<string, Entry>();
  private readonly attempts = new Set<ConnectAttempt>();
  private readonly setTimer: (
    callback: () => void,
    ms: number,
  ) => { cancel(): void };
  private stopped = false;

  constructor(private readonly options: TerminalDeskBackendOptions) {
    this.setTimer = options.setTimer ?? defaultTimer;
  }

  /** The protocols this desk speaks: TN3270 only with a pinned `s3270`. */
  protocols(): TerminalProtocol[] {
    const out: TerminalProtocol[] = [];
    if (this.options.openers.tn3270) out.push("tn3270");
    out.push("tn5250", "ssh", "telnet");
    return out;
  }

  capabilities(): TerminalProviderCapabilities {
    return {
      deskContractVersion: TERMINAL_DESK_CONTRACT_VERSION,
      actions: [...TERMINAL_ACTION_TYPES],
      targetKinds: [TERMINAL_TARGET_KIND],
      terminalProtocols: this.protocols(),
    };
  }

  /** How many sessions are open. */
  get openSessions(): number {
    return this.sessions.size;
  }

  /** How many connects are still opening. */
  get openingSessions(): number {
    return this.attempts.size;
  }

  /** Run one terminal action. Never throws: failures are results with a desk code. */
  async act(request: TerminalActRequest): Promise<TerminalActResult> {
    try {
      if (this.stopped) throw stoppedRefusal();
      if (
        typeof request.sessionKey !== "string" ||
        !SESSION_KEY_PATTERN.test(request.sessionKey)
      ) {
        throw new TerminalDeskError(
          "UNSUPPORTED_ON_DESK",
          "The session key is not valid",
          { reason: "SESSION_KEY" },
        );
      }
      const parsed = parseTerminalAction(request.action);
      if (!parsed.ok) {
        throw new TerminalDeskError(
          "UNSUPPORTED_ON_DESK",
          "The terminal action is not valid",
          {
            reason: "INVALID_ACTION",
            issues: parsed.issues.slice(0, 5).join("; ").slice(0, 500),
          },
        );
      }
      const action = parsed.value;
      const refusal = checkTerminalActionForDesk(action, this.capabilities());
      if (refusal)
        throw new TerminalDeskError("UNSUPPORTED_ON_DESK", refusal.message, {
          reason: refusal.reason,
        });
      if (this.options.killSwitchEngaged?.()) {
        await this.closeAll("kill_switch");
        throw killSwitchRefusal();
      }
      if (action.type === "terminal.connect")
        return await this.connect(request.sessionKey, action, request.context);
      return await this.onSession(request.sessionKey, action, request.context);
    } catch (err) {
      return failure(err);
    }
  }

  /** Close every session and end every connect in flight (the kill switch, or the plugin stopping). */
  async closeAll(reason: TerminalCloseReason): Promise<void> {
    await Promise.all([
      this.endAttempts([...this.attempts], reason),
      ...[...this.sessions].map(([key, entry]) =>
        this.closeSession(key, entry, reason),
      ),
    ]);
  }

  /** Stop: close every session and refuse new actions. */
  async stop(): Promise<void> {
    this.stopped = true;
    await this.closeAll("shutdown");
  }

  /**
   * Run a connect as a tracked attempt. A newer connect for the same key ends
   * the older ones before it does anything else, so at most one attempt per
   * key can still hand out a session.
   */
  private async connect(
    key: string,
    action: Extract<TerminalAction, { type: "terminal.connect" }>,
    context: TerminalActContext,
  ): Promise<TerminalActResult> {
    const earlier = this.attemptsFor(key);
    const { promise: settled, resolve: settle } = Promise.withResolvers<void>();
    const attempt: ConnectAttempt = {
      key,
      controller: new AbortController(),
      ended: null,
      settled,
    };
    this.attempts.add(attempt);
    const onAbort = () => endAttempt(attempt, "cancelled");
    if (context.signal?.aborted) onAbort();
    else context.signal?.addEventListener("abort", onAbort, { once: true });
    try {
      const current = this.sessions.get(key);
      await Promise.all([
        this.endAttempts(earlier, "replaced"),
        current ? this.closeSession(key, current, "replaced") : undefined,
      ]);
      return await this.openSession(attempt, action, context);
    } catch (err) {
      // An opener reports an abort in its own words; say why it was ended.
      throw attempt.ended ? connectEnded(attempt.ended) : err;
    } finally {
      context.signal?.removeEventListener("abort", onAbort);
      this.attempts.delete(attempt);
      settle();
    }
  }

  private attemptsFor(key: string): ConnectAttempt[] {
    return [...this.attempts].filter((attempt) => attempt.key === key);
  }

  /** End connects in flight, and wait (bounded) until they have let go of their sessions. */
  private async endAttempts(
    attempts: ConnectAttempt[],
    reason: TerminalCloseReason,
  ): Promise<void> {
    if (attempts.length === 0) return;
    for (const attempt of attempts) endAttempt(attempt, reason);
    const { promise: waited, resolve } = Promise.withResolvers<void>();
    const timer = setTimeout(
      resolve,
      this.options.endedConnectWaitMs ?? ENDED_CONNECT_WAIT_MS,
    );
    await Promise.race([
      Promise.all(attempts.map((attempt) => attempt.settled)),
      waited,
    ]);
    clearTimeout(timer);
  }

  /** Refuse a connect that was ended, or that the kill switch now forbids. */
  private checkAttempt(attempt: ConnectAttempt): void {
    if (!attempt.ended && this.options.killSwitchEngaged?.())
      endAttempt(attempt, "kill_switch");
    if (attempt.ended) throw connectEnded(attempt.ended);
  }

  private async openSession(
    attempt: ConnectAttempt,
    action: Extract<TerminalAction, { type: "terminal.connect" }>,
    context: TerminalActContext,
  ): Promise<TerminalActResult> {
    const { key } = attempt;
    const signal = attempt.controller.signal;
    this.checkAttempt(attempt);
    const connection = await context.resolveConnection(
      action.connectionRef,
      signal,
    );
    if (!connection) {
      throw new TerminalDeskError(
        "TERMINAL_CONNECT_FAILED",
        "The connection is unknown or has expired",
        {
          reason: "connection_unresolved",
        },
      );
    }
    const parsed = parseRobotCredentialTerminal(connection.settings);
    if (!parsed.ok) {
      const plaintext = parsed.issues.some((issue) =>
        issue.startsWith("allowPlaintext"),
      );
      throw new TerminalDeskError(
        plaintext ? "TERMINAL_PLAINTEXT_NOT_ALLOWED" : "UNSUPPORTED_ON_DESK",
        plaintext
          ? "This connection needs TLS, or must be allowed to send in clear text"
          : "The connection's terminal settings are not valid",
        {
          reason: "CONNECTION_SETTINGS",
          issues: parsed.issues.slice(0, 5).join("; ").slice(0, 500),
        },
      );
    }
    const settings = parsed.value;
    const serverName = settings.tls?.serverName;
    if (
      serverName !== undefined &&
      (settings.protocol === "tn3270" || settings.protocol === "tn5250") &&
      !isPlaintext(settings) &&
      !isTlsServerName(serverName)
    ) {
      // `s3270 -accepthostname` reads `any` as "skip the name check" and
      // `DNS:`/`IP:` as prefixes, so only a plain host name or IP address
      // is accepted: certificate verification can never be turned off (TM2).
      throw new TerminalDeskError(
        "UNSUPPORTED_ON_DESK",
        "The connection's TLS server name is not a host name",
        { reason: "CONNECTION_SETTINGS", issues: "tls.serverName" },
      );
    }
    if (!this.protocols().includes(settings.protocol)) {
      throw new TerminalDeskError(
        "UNSUPPORTED_ON_DESK",
        `This desk does not speak ${settings.protocol}`,
        {
          reason: "PROTOCOL_MISSING",
        },
      );
    }
    const host: TerminalHost = {
      protocol: settings.protocol,
      host: settings.host,
      port: settings.port,
    };
    for (const check of [context.checkHost, this.options.hostCheck]) {
      if (check && !(await check(host))) {
        throw new TerminalDeskError(
          "URL_BLOCKED",
          "The robot is not allowed to reach this host",
          {
            reason: "HOST_NOT_ALLOWED",
          },
        );
      }
    }
    this.checkAttempt(attempt);
    const timeoutMs = action.timeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
    const session = await this.open(
      settings,
      connection,
      timeoutMs,
      signal,
      context,
    );
    try {
      this.checkAttempt(attempt);
    } catch (err) {
      await closeQuietly(session);
      throw err;
    }
    // No await from the check above to the entry below: an attempt that was
    // ended can never add its session.
    const idleSeconds =
      settings.idleTimeoutSeconds ?? TERMINAL_LIMITS.defaultIdleTimeoutSeconds;
    const entry: Entry = {
      session,
      protocol: settings.protocol,
      secrets: [],
      idleMs: idleSeconds * 1000,
      timer: null,
      queue: Promise.resolve(),
    };
    this.sessions.set(key, entry);
    this.touch(key, entry);
    this.options.onEvent?.({ kind: "opened", protocol: settings.protocol });
    // Ending the attempt now closes the session at once: reading the first
    // screen can take as long as the host lets it.
    let closing: Promise<void> | undefined;
    const closeNow = () => {
      closing ??= this.closeSession(key, entry, attempt.ended ?? "host");
      return closing;
    };
    signal.addEventListener("abort", () => void closeNow(), { once: true });
    try {
      const screen = await this.view(entry);
      this.checkAttempt(attempt);
      return {
        ok: true,
        protocol: settings.protocol,
        screen,
        untrusted: true,
      };
    } catch (err) {
      // A connect that fails leaves no session behind.
      await closeNow();
      throw err;
    }
  }

  private async open(
    settings: RobotCredentialTerminal,
    connection: TerminalConnection,
    timeoutMs: number,
    signal: AbortSignal,
    context: TerminalActContext,
  ): Promise<TerminalSession> {
    const { openers } = this.options;
    switch (settings.protocol) {
      case "tn3270":
        if (!openers.tn3270)
          throw new TerminalDeskError(
            "UNSUPPORTED_ON_DESK",
            "This desk does not speak tn3270",
          );
        return openers.tn3270(settings, timeoutMs, signal);
      case "tn5250":
        return openers.tn5250(settings, timeoutMs, signal);
      case "telnet":
        return openers.telnet(settings, timeoutMs, signal);
      case "ssh": {
        const username = connection.username;
        if (!validUsername(username)) {
          throw new TerminalDeskError(
            "TERMINAL_CONNECT_FAILED",
            "The connection has no valid SSH user name",
            {
              reason: "ssh_username",
            },
          );
        }
        if (connection.credentialSecretRef === undefined) {
          throw new TerminalDeskError(
            "TERMINAL_CONNECT_FAILED",
            "The connection has no SSH credential",
            {
              reason: "ssh_credential",
            },
          );
        }
        const secret = await context.resolveSecret(
          connection.credentialSecretRef,
          signal,
        );
        if (secret === null || secret.length === 0) {
          throw new TerminalDeskError(
            "TERMINAL_CONNECT_FAILED",
            "The SSH credential is unknown or has expired",
            {
              reason: "ssh_credential",
            },
          );
        }
        const isKey = /^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(
          secret.trimStart(),
        );
        const login: SshLogin = isKey
          ? { username, privateKey: secret }
          : { username, password: secret };
        return openers.ssh(settings, login, timeoutMs, signal);
      }
    }
  }

  private async onSession(
    key: string,
    action: TerminalAction,
    context: TerminalActContext,
  ): Promise<TerminalActResult> {
    const entry = this.sessions.get(key);
    // A disconnect also ends a connect of this run that is still opening. The
    // entry is read first, so a connect sent after the disconnect is kept.
    if (action.type === "terminal.disconnect")
      await this.endAttempts(this.attemptsFor(key), "disconnect");
    if (!entry) {
      if (action.type === "terminal.disconnect") return { ok: true };
      throw new TerminalDeskError(
        "DESK_UNAVAILABLE",
        "No terminal session is open for this run",
        {
          reason: "no_session",
        },
      );
    }
    // Actions on one session run one after the other.
    const run = entry.queue.then(() => this.runOn(key, entry, action, context));
    entry.queue = run.catch(() => undefined);
    return run;
  }

  private async runOn(
    key: string,
    entry: Entry,
    action: TerminalAction,
    context: TerminalActContext,
  ): Promise<TerminalActResult> {
    const signal = context.signal;
    const onAbort = () => void this.closeSession(key, entry, "cancelled");
    if (signal?.aborted) {
      await this.closeSession(key, entry, "cancelled");
      throw cancelled();
    }
    if (this.sessions.get(key) !== entry) {
      // Closed or replaced while this action waited its turn.
      if (action.type === "terminal.disconnect") return { ok: true };
      throw new TerminalDeskError(
        "DESK_UNAVAILABLE",
        "The terminal session was closed before this action ran",
        { reason: "session_closed" },
      );
    }
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      if (entry.session.closed) {
        await this.closeSession(key, entry, "host");
        throw new TerminalDeskError(
          "DESK_UNAVAILABLE",
          "The host ended the terminal session",
          {
            reason: "session_closed",
          },
        );
      }
      const result = await this.perform(key, entry, action, context);
      if (signal?.aborted) throw cancelled();
      if (this.sessions.get(key) === entry) this.touch(key, entry);
      return result;
    } finally {
      signal?.removeEventListener("abort", onAbort);
    }
  }

  private async perform(
    key: string,
    entry: Entry,
    action: TerminalAction,
    context: TerminalActContext,
  ): Promise<TerminalActResult> {
    const { session } = entry;
    switch (action.type) {
      case "terminal.type": {
        if (hasControls(action.text)) {
          throw new TerminalDeskError(
            "UNSUPPORTED_ON_DESK",
            "Typed text cannot hold control characters; press a key instead",
            {
              reason: "CONTROL_CHARACTERS",
            },
          );
        }
        await this.placeCursor(entry, action.target, false);
        await session.typeText(action.text);
        return { ok: true };
      }
      case "terminal.secret_fill":
        await this.secretFill(entry, action, context);
        return { ok: true };
      case "terminal.key":
        await session.pressKey(action.key);
        return { ok: true };
      case "terminal.read": {
        const snapshot = await this.masked(entry);
        if (!action.target)
          return { ok: true, screen: viewOf(snapshot), untrusted: true };
        const resolved = resolveTarget(snapshot, action.target);
        const value = resolved.field?.hidden
          ? ""
          : textAt(snapshot, {
              row: resolved.row,
              col: resolved.col,
              length: resolved.length,
            });
        return { ok: true, value, untrusted: true };
      }
      case "terminal.wait": {
        await this.waitFor(
          entry,
          action.text,
          action.timeoutMs,
          context.signal,
        );
        return { ok: true };
      }
      case "terminal.disconnect":
        await this.closeSession(key, entry, "disconnect");
        return { ok: true };
      case "terminal.connect":
        // Routed to connect() before a session is looked up.
        throw new TerminalDeskError(
          "UNSUPPORTED_ON_DESK",
          "connect is not an action on an open session",
        );
    }
  }

  /**
   * Put the cursor on a target before typing. On a 3270 or 5250 screen the
   * target must be an input field (a field locator, or a position or text
   * inside one); on a VT screen, where typing always happens at the cursor,
   * the target must be text on the screen or a position on the cursor's row.
   */
  private async placeCursor(
    entry: Entry,
    target: TerminalTarget,
    secret: boolean,
  ): Promise<number | undefined> {
    const snapshot = await entry.session.snapshot();
    const resolved = resolveTarget(snapshot, target);
    if (!snapshot.formatted) {
      if ("position" in target && target.position.row !== snapshot.cursor.row) {
        throw new TerminalDeskError(
          secret ? "TERMINAL_SECRET_FIELD_MISMATCH" : "TARGET_NOT_FOUND",
          "On a VT screen, text is typed at the cursor; the position is not on the cursor's row",
          { reason: "VT_CURSOR_ROW" },
        );
      }
      return undefined;
    }
    const field = resolved.field;
    if (!field || field.protected) {
      throw new TerminalDeskError(
        secret ? "TERMINAL_SECRET_FIELD_MISMATCH" : "TARGET_NOT_FOUND",
        "The target is not an input field",
        { reason: "NOT_AN_INPUT_FIELD" },
      );
    }
    if (secret && !field.hidden) {
      throw new TerminalDeskError(
        "TERMINAL_SECRET_FIELD_MISMATCH",
        "The robot did not type the password: the field would show it",
        { reason: "FIELD_IS_DISPLAYED" },
      );
    }
    // A field locator types from the field's start; a position or text types where it points.
    const at =
      "field" in target
        ? { row: field.row, col: field.col }
        : { row: resolved.row, col: resolved.col };
    await entry.session.moveCursor(at.row, at.col);
    if (secret || "field" in target) await entry.session.eraseToEndOfField();
    return roomInField(snapshot, field, at.row, at.col);
  }

  /** TM1: only on the expected screen, only into a non-display input field (or at a VT prompt), never echoed back. */
  private async secretFill(
    entry: Entry,
    action: Extract<TerminalAction, { type: "terminal.secret_fill" }>,
    context: TerminalActContext,
  ): Promise<void> {
    const before = await entry.session.snapshot();
    if (!screenHasText(before, action.expectedScreen)) {
      throw new TerminalDeskError(
        "TERMINAL_SECRET_FIELD_MISMATCH",
        "The robot did not type the password: the screen was not the expected sign-on screen",
        { reason: "EXPECTED_SCREEN_ABSENT" },
      );
    }
    let room: number | undefined;
    try {
      room = await this.placeCursor(entry, action.target, true);
    } catch (err) {
      if (err instanceof TerminalDeskError && err.code === "TARGET_NOT_FOUND") {
        throw new TerminalDeskError(
          "TERMINAL_SECRET_FIELD_MISMATCH",
          "The robot did not type the password: the field was not found",
          {
            reason: "FIELD_NOT_FOUND",
          },
        );
      }
      throw err;
    }
    const secret = await context.resolveSecret(
      action.secretRef,
      context.signal,
    );
    if (secret === null || secret.length === 0) {
      throw new TerminalDeskError(
        "TERMINAL_SECRET_FIELD_MISMATCH",
        "The robot did not type the password: the secret is unavailable",
        {
          reason: "SECRET_UNAVAILABLE",
        },
      );
    }
    if (hasControls(secret)) {
      throw new TerminalDeskError(
        "TERMINAL_SECRET_FIELD_MISMATCH",
        "The robot did not type the password: it holds control characters",
        {
          reason: "SECRET_CONTROL_CHARACTERS",
        },
      );
    }
    if (room !== undefined && secret.length > room) {
      // 3270 would carry the rest into the next input field, which may be displayed.
      throw new TerminalDeskError(
        "TERMINAL_SECRET_FIELD_MISMATCH",
        "The robot did not type the password: it is longer than the field",
        { reason: "SECRET_LONGER_THAN_FIELD" },
      );
    }
    // Remember it first, so even an echo that arrives during the write is masked.
    entry.secrets.push(secret);
    await entry.session.typeText(secret);
  }

  private async waitFor(
    entry: Entry,
    text: {
      equals: string;
      region?: { row: number; col: number; length?: number };
    },
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const snapshot = await this.masked(entry);
      if (screenHasText(snapshot, text)) return;
      if (entry.session.closed) {
        throw new TerminalDeskError(
          "DESK_UNAVAILABLE",
          "The host ended the terminal session",
          { reason: "session_closed" },
        );
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new TerminalDeskError(
          "TERMINAL_WAIT_TIMEOUT",
          "The expected screen did not appear",
        );
      }
      if (signal?.aborted) throw cancelled();
      await entry.session.waitForUpdate(Math.min(remaining, 1_000), signal);
    }
  }

  private async masked(entry: Entry): Promise<ScreenSnapshot> {
    const snapshot = await entry.session.snapshot();
    return { ...snapshot, lines: maskSecrets(snapshot.lines, entry.secrets) };
  }

  private async view(entry: Entry): Promise<TerminalScreenView> {
    return viewOf(await this.masked(entry));
  }

  private touch(key: string, entry: Entry): void {
    entry.timer?.cancel();
    entry.timer = this.setTimer(
      () => void this.closeSession(key, entry, "idle"),
      entry.idleMs,
    );
  }

  /** Close one session. A newer session under the same key is left alone. */
  private async closeSession(
    key: string,
    entry: Entry,
    reason: TerminalCloseReason,
  ): Promise<void> {
    if (this.sessions.get(key) !== entry) return;
    this.sessions.delete(key);
    entry.timer?.cancel();
    entry.secrets.length = 0;
    await closeQuietly(entry.session);
    this.options.onEvent?.({
      kind: "closed",
      protocol: entry.protocol,
      reason,
    });
  }
}

async function closeQuietly(session: TerminalSession): Promise<void> {
  try {
    await session.close();
  } catch {
    // The session is gone either way.
  }
}

/** End a connect in flight. The first reason is kept. */
function endAttempt(
  attempt: ConnectAttempt,
  reason: TerminalCloseReason,
): void {
  if (attempt.ended) return;
  attempt.ended = reason;
  attempt.controller.abort();
}

/** The refusal of a connect that was ended while it was opening. */
function connectEnded(reason: TerminalCloseReason): TerminalDeskError {
  switch (reason) {
    case "kill_switch":
      return killSwitchRefusal();
    case "shutdown":
      return stoppedRefusal();
    case "replaced":
      return new TerminalDeskError(
        "DESK_UNAVAILABLE",
        "A newer connect for this run replaced this one",
        { reason: "replaced" },
      );
    default:
      // The contract's code for a cancelled connect (desk-contract-v3 16.5);
      // every other cancelled action is DESK_UNAVAILABLE.
      return new TerminalDeskError(
        "TERMINAL_CONNECT_FAILED",
        "The connection was cancelled",
        { reason: "cancelled" },
      );
  }
}

function killSwitchRefusal(): TerminalDeskError {
  return new TerminalDeskError(
    "KILL_SWITCH",
    "The kill switch is engaged on this machine",
  );
}

function stoppedRefusal(): TerminalDeskError {
  return new TerminalDeskError(
    "DESK_UNAVAILABLE",
    "The terminal desk is stopping",
    { reason: "stopped" },
  );
}

function viewOf(snapshot: ScreenSnapshot): TerminalScreenView {
  return {
    rows: snapshot.rows,
    cols: snapshot.cols,
    cursor: snapshot.cursor,
    text: screenText(snapshot),
    formatted: snapshot.formatted,
  };
}

function cancelled(): TerminalDeskError {
  return new TerminalDeskError(
    "DESK_UNAVAILABLE",
    "The action was cancelled and its session closed",
    {
      reason: "cancelled",
    },
  );
}

function failure(err: unknown): TerminalActResult {
  if (err instanceof TerminalDeskError) {
    return {
      ok: false,
      error: {
        code: err.code,
        message: err.message,
        ...(err.detail ? { detail: err.detail } : {}),
      },
    };
  }
  return {
    ok: false,
    error: {
      code: "DESK_UNAVAILABLE",
      message: "The terminal action failed",
      detail: { reason: "internal", cause: describeFailure(err) },
    },
  };
}
