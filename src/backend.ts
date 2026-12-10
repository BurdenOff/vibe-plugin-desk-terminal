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
 * - The host is resolved to canonical numeric IP address(es), restricted IP
 *   ranges (loopback, link-local/metadata, RFC1918, ULA, CGNAT) are rejected
 *   unless explicitly permitted by policy/allowlist, and both the caller's
 *   policy hook and the machine's hook see the resolved addresses before a
 *   pinned IP is dialed (TM7, H2).
 * - `secret_fill` validates the screen and target before resolving the secret,
 *   then re-verifies screen revision, marker, cursor, and non-display input
 *   field attributes on the live screen immediately before writing (TM1, H3).
 *   Typed secrets are retained in bounded, expiring byte buffers, masked
 *   including partial/clipped echoes, and zeroed on eviction or close (M1).
 * - Step text with a control character is refused (TM4); screen text is read
 *   with control characters removed (TM5).
 * - Admission is bounded by global session and action queue caps; a single
 *   absolute connect deadline covers hooks, DNS, and protocol setup; queued
 *   cancellations register immediately; and disconnect bypasses the queue (M4).
 * - A session closes on `disconnect`, when its action is cancelled, on the
 *   kill switch, after the idle timeout and when the plugin stops (TM6).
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
import {
  isTlsServerName,
  ownerEntriesOf,
  resolveDestination,
  type DnsLookup,
  type HostEntry,
  type ResolvedDestination,
} from "./hosts.js";
import { hasControls } from "./sanitize.js";
import {
  atPasswordPrompt,
  fieldAt,
  reachesHiddenField,
  maskSecrets,
  resolveTarget,
  roomInField,
  screenHasText,
  screenText,
  textAt,
  type ScreenField,
  type ScreenSnapshot,
  type SecretEchoAnchor,
} from "./screen.js";
import type { SecretWriteGuard, TerminalSession } from "./session.js";
import { isPlaintext } from "./transport.js";

/** The desk contract version the terminal kind needs (contracts README section 61.2). */
export const TERMINAL_DESK_CONTRACT_VERSION = 3;

/** Default connect timeout when the step sets none. */
export const DEFAULT_CONNECT_TIMEOUT_MS = 30_000;

/** Default global cap on concurrent active/opening sessions (M4). */
export const DEFAULT_MAX_SESSIONS = 16;

/** Default per-session cap on queued actions (M4). */
export const DEFAULT_MAX_QUEUED_ACTIONS = 32;

/** Default global cap on queued actions across all sessions (M4). */
export const DEFAULT_MAX_TOTAL_QUEUED_ACTIONS = 128;

/** Default cap on retained secret entries per session (M1). */
export const DEFAULT_MAX_RETAINED_SECRETS = 64;

/** Default cap on retained secret bytes per session (M1). */
export const DEFAULT_MAX_RETAINED_SECRET_BYTES = 64 * 1024;

/**
 * Default lifetime of a retained secret buffer. A screen can show an old echo for as long as its
 * session is open, so by default a secret is masked until the session closes, which zeroes it
 * (BOFF-20123); a day is far past any session.
 */
export const DEFAULT_SECRET_RETENTION_MS = 24 * 60 * 60_000;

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
  /** Primary canonical numeric destination IP address once resolved (H2). */
  resolvedAddress?: string;
  /** All canonical numeric IP addresses returned for the host (H2). */
  resolvedAddresses?: readonly string[];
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
    destination?: ResolvedDestination,
  ) => Promise<TerminalSession>;
  tn5250: (
    settings: RobotCredentialTerminal,
    timeoutMs: number,
    signal: AbortSignal,
    destination?: ResolvedDestination,
  ) => Promise<TerminalSession>;
  ssh: (
    settings: RobotCredentialTerminal,
    login: SshLogin,
    timeoutMs: number,
    signal: AbortSignal,
    destination?: ResolvedDestination,
  ) => Promise<TerminalSession>;
  telnet: (
    settings: RobotCredentialTerminal,
    timeoutMs: number,
    signal: AbortSignal,
    destination?: ResolvedDestination,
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
  /** Injectable DNS lookup for host-to-IP resolution (H2). */
  lookup?: DnsLookup;
  /** Explicitly permit loopback/private/link-local/ULA/CGNAT destinations (default false). */
  allowPrivateAddresses?: boolean;
  /** Maximum concurrent active/opening sessions globally (default 16, M4). */
  maxSessions?: number;
  /** Maximum queued actions per session (default 32, M4). */
  maxQueuedActions?: number;
  /** Maximum queued actions across all sessions (default 128, M4). */
  maxTotalQueuedActions?: number;
  /** Maximum retained secrets per session for echo masking (default 64, M1). */
  maxRetainedSecrets?: number;
  /** Maximum total retained secret bytes per session (default 65536, M1). A longer secret is refused. */
  maxRetainedSecretBytes?: number;
  /** Lifetime in ms of retained secret buffers before eviction and zeroing (M1). */
  secretRetentionMs?: number;
  /** Whether the machine's kill switch is engaged; checked before each action. */
  killSwitchEngaged?: () => boolean;
  /** Replaces the bound on waiting for a connect that was ended. Tests only. */
  endedConnectWaitMs?: number;
  /** Replaces idle timers. Tests only. */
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

interface SecretRecord {
  /** UTF-8 bytes so memory can be explicitly zeroed on eviction or close (M1). */
  bytes: Uint8Array;
  /** Entry position on an unformatted (VT) screen for short partial-echo masking. */
  vtAnchor?: { row: number; col: number };
  /** Mask only the whole secret: it was never typed here, so no part of it is an echo. */
  wholeOnly?: boolean;
  /** Epoch ms when this secret record expires. */
  expiresAt: number;
}

interface Entry {
  session: TerminalSession;
  protocol: TerminalProtocol;
  secrets: SecretRecord[];
  idleMs: number;
  timer: { cancel(): void } | null;
  /** Serialises the actions of one session. */
  queue: Promise<unknown>;
  /** Number of actions currently queued or running on this session. */
  queuedCount: number;
}

/** A `terminal.connect` in flight, from its start until its first screen is read. */
interface ConnectAttempt {
  key: string;
  controller: AbortController;
  /** Absolute epoch ms deadline covering hooks, DNS, connect, and first screen (M4). */
  deadline: number;
  /** Why the attempt was ended, once it was. */
  ended: TerminalCloseReason | null;
  /** True when the attempt ended specifically because the connect deadline expired. */
  timedOut: boolean;
  /** Resolves when the attempt is over and holds no untracked session. */
  settled: Promise<void>;
}

/** The caller key: printable, 1 to 200 characters. */
const SESSION_KEY_PATTERN = /^[\x21-\x7e]{1,200}$/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8");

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

function stripBrackets(host: string): string {
  const trimmed = host.trim();
  return trimmed.startsWith("[") && trimmed.endsWith("]")
    ? trimmed.slice(1, -1)
    : trimmed;
}

export class TerminalDeskBackend {
  private readonly sessions = new Map<string, Entry>();
  private readonly attempts = new Set<ConnectAttempt>();
  private readonly setTimer: (
    callback: () => void,
    ms: number,
  ) => { cancel(): void };
  private readonly maxSessions: number;
  private readonly maxQueuedActions: number;
  private readonly maxTotalQueuedActions: number;
  private readonly maxRetainedSecrets: number;
  private readonly maxRetainedSecretBytes: number;
  private readonly secretRetentionMs: number;
  private totalQueuedActions = 0;
  private stopped = false;

  constructor(private readonly options: TerminalDeskBackendOptions) {
    this.setTimer = options.setTimer ?? defaultTimer;
    this.maxSessions = Math.max(1, options.maxSessions ?? DEFAULT_MAX_SESSIONS);
    this.maxQueuedActions = Math.max(
      1,
      options.maxQueuedActions ?? DEFAULT_MAX_QUEUED_ACTIONS,
    );
    this.maxTotalQueuedActions = Math.max(
      1,
      options.maxTotalQueuedActions ?? DEFAULT_MAX_TOTAL_QUEUED_ACTIONS,
    );
    this.maxRetainedSecrets = Math.max(
      1,
      options.maxRetainedSecrets ?? DEFAULT_MAX_RETAINED_SECRETS,
    );
    this.maxRetainedSecretBytes = Math.max(
      1,
      options.maxRetainedSecretBytes ?? DEFAULT_MAX_RETAINED_SECRET_BYTES,
    );
    this.secretRetentionMs = Math.max(
      1,
      options.secretRetentionMs ?? DEFAULT_SECRET_RETENTION_MS,
    );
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
   * Run a connect as a tracked attempt with one absolute deadline across
   * hooks, DNS resolution, protocol connect, and first screen read (M4).
   */
  private async connect(
    key: string,
    action: Extract<TerminalAction, { type: "terminal.connect" }>,
    context: TerminalActContext,
  ): Promise<TerminalActResult> {
    const earlier = this.attemptsFor(key);
    const activeKeys = new Set<string>(this.sessions.keys());
    for (const active of this.attempts) activeKeys.add(active.key);
    if (
      (!activeKeys.has(key) && activeKeys.size >= this.maxSessions) ||
      this.attempts.size >= this.maxSessions * 2
    ) {
      throw new TerminalDeskError(
        "DESK_UNAVAILABLE",
        "The maximum number of terminal sessions is already open",
        { reason: "max_sessions" },
      );
    }
    const timeoutMs = action.timeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
    const deadline = Date.now() + timeoutMs;
    const { promise: settled, resolve: settle } = Promise.withResolvers<void>();
    const attempt: ConnectAttempt = {
      key,
      controller: new AbortController(),
      deadline,
      ended: null,
      timedOut: false,
      settled,
    };
    this.attempts.add(attempt);
    const onAbort = () => endAttempt(attempt, "cancelled");
    if (context.signal?.aborted) onAbort();
    else context.signal?.addEventListener("abort", onAbort, { once: true });
    const deadlineHandle = setTimeout(
      () => {
        if (!attempt.ended) {
          attempt.timedOut = true;
          endAttempt(attempt, "host");
        }
      },
      Math.max(0, timeoutMs),
    );
    if (typeof deadlineHandle === "object" && "unref" in deadlineHandle)
      deadlineHandle.unref();
    try {
      const current = this.sessions.get(key);
      await Promise.all([
        this.endAttempts(earlier, "replaced"),
        current ? this.closeSession(key, current, "replaced") : undefined,
      ]);
      return await this.openSession(attempt, action, context);
    } catch (err) {
      // An opener reports an abort in its own words; say why it was ended.
      throw attempt.ended ? connectEnded(attempt) : err;
    } finally {
      clearTimeout(deadlineHandle);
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

  /** Refuse a connect that was ended, timed out, or that the kill switch now forbids. */
  private checkAttempt(attempt: ConnectAttempt): void {
    if (!attempt.ended && this.options.killSwitchEngaged?.())
      endAttempt(attempt, "kill_switch");
    if (!attempt.ended && Date.now() >= attempt.deadline) {
      attempt.timedOut = true;
      endAttempt(attempt, "host");
    }
    if (attempt.ended) throw connectEnded(attempt);
  }

  private remainingConnectMs(attempt: ConnectAttempt): number {
    this.checkAttempt(attempt);
    return Math.max(1, attempt.deadline - Date.now());
  }

  private async openSession(
    attempt: ConnectAttempt,
    action: Extract<TerminalAction, { type: "terminal.connect" }>,
    context: TerminalActContext,
  ): Promise<TerminalActResult> {
    const { key } = attempt;
    const signal = attempt.controller.signal;
    this.checkAttempt(attempt);
    const connection = await raceAttempt(
      context.resolveConnection(action.connectionRef, signal),
      attempt,
    );
    this.checkAttempt(attempt);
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
      (settings.protocol === "tn3270" || settings.protocol === "tn5250") &&
      !isPlaintext(settings)
    ) {
      const tlsIdentity = serverName ?? stripBrackets(settings.host);
      if (!isTlsServerName(tlsIdentity)) {
        // `s3270 -accepthostname` reads `any` as "skip the name check" and
        // `DNS:`/`IP:` as prefixes, so only a plain host name or IP address
        // is accepted: certificate verification can never be turned off (TM2).
        throw new TerminalDeskError(
          "UNSUPPORTED_ON_DESK",
          "The connection's TLS server name is not a host name",
          { reason: "CONNECTION_SETTINGS", issues: "tls.serverName" },
        );
      }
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

    // Resolve destination IP(s) and block restricted ranges unless explicitly permitted
    // by EVERY configured allow-list policy layer (intersection, never union; H2).
    const explicitAllowLayers: Array<readonly HostEntry[]> = [];
    if (this.options.hostCheck) {
      explicitAllowLayers.push(ownerEntriesOf(this.options.hostCheck) ?? []);
    }
    const callerEntries = ownerEntriesOf(context.checkHost);
    if (callerEntries !== undefined) {
      explicitAllowLayers.push(callerEntries);
    }
    const destination = await resolveDestination({
      host: settings.host,
      port: settings.port,
      timeoutMs: this.remainingConnectMs(attempt),
      signal,
      ...(this.options.lookup ? { lookup: this.options.lookup } : {}),
      ...(this.options.allowPrivateAddresses
        ? { allowPrivateAddresses: true }
        : {}),
      ...(explicitAllowLayers.length > 0 ? { explicitAllowLayers } : {}),
    });

    const host: TerminalHost = {
      protocol: settings.protocol,
      host: settings.host,
      port: settings.port,
      resolvedAddress: destination.address,
      resolvedAddresses: destination.addresses,
    };
    for (const check of [context.checkHost, this.options.hostCheck]) {
      if (check) {
        this.checkAttempt(attempt);
        const allowed = await raceAttempt(
          Promise.resolve(check(host)),
          attempt,
        );
        if (!allowed) {
          throw new TerminalDeskError(
            "URL_BLOCKED",
            "The robot is not allowed to reach this host",
            {
              reason: "HOST_NOT_ALLOWED",
            },
          );
        }
      }
    }
    this.checkAttempt(attempt);
    let loginPassword: string | undefined;
    const session = await this.open(
      settings,
      connection,
      attempt,
      signal,
      context,
      destination,
      (password) => {
        loginPassword = password;
      },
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
      queuedCount: 0,
    };
    // A host that prints the password it was signed in with must not show it to the caller.
    if (
      loginPassword !== undefined &&
      textEncoder.encode(loginPassword).byteLength <=
        this.maxRetainedSecretBytes
    ) {
      this.retainSecret(entry, loginPassword, undefined, true);
    }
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
      const screen = await raceAttempt(this.view(entry), attempt);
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
    attempt: ConnectAttempt,
    signal: AbortSignal,
    context: TerminalActContext,
    destination: ResolvedDestination,
    onPassword: (password: string) => void,
  ): Promise<TerminalSession> {
    const { openers } = this.options;
    const timeoutMs = this.remainingConnectMs(attempt);
    switch (settings.protocol) {
      case "tn3270":
        if (!openers.tn3270)
          throw new TerminalDeskError(
            "UNSUPPORTED_ON_DESK",
            "This desk does not speak tn3270",
          );
        return openers.tn3270(settings, timeoutMs, signal, destination);
      case "tn5250":
        return openers.tn5250(settings, timeoutMs, signal, destination);
      case "telnet":
        return openers.telnet(settings, timeoutMs, signal, destination);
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
        const secret = await raceAttempt(
          context.resolveSecret(connection.credentialSecretRef, signal),
          attempt,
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
        if (!isKey) onPassword(secret);
        return openers.ssh(
          settings,
          login,
          this.remainingConnectMs(attempt),
          signal,
          destination,
        );
      }
    }
  }

  private async onSession(
    key: string,
    action: TerminalAction,
    context: TerminalActContext,
  ): Promise<TerminalActResult> {
    const entry = this.sessions.get(key);
    // Disconnect ends in-flight connects and bypasses the action queue (M4).
    if (action.type === "terminal.disconnect") {
      await this.endAttempts(this.attemptsFor(key), "disconnect");
      if (entry) await this.closeSession(key, entry, "disconnect");
      return { ok: true };
    }
    if (!entry) {
      throw new TerminalDeskError(
        "DESK_UNAVAILABLE",
        "No terminal session is open for this run",
        {
          reason: "no_session",
        },
      );
    }
    const signal = context.signal;
    if (signal?.aborted) {
      await this.closeSession(key, entry, "cancelled");
      throw cancelled();
    }
    if (
      entry.queuedCount >= this.maxQueuedActions ||
      this.totalQueuedActions >= this.maxTotalQueuedActions
    ) {
      throw new TerminalDeskError(
        "DESK_UNAVAILABLE",
        "Too many queued terminal actions",
        { reason: "queue_full" },
      );
    }
    // Register cancellation immediately while the action waits in the queue (M4).
    const onQueuedAbort = () => void this.closeSession(key, entry, "cancelled");
    signal?.addEventListener("abort", onQueuedAbort, { once: true });
    entry.queuedCount++;
    this.totalQueuedActions++;
    // Actions on one session run one after the other.
    const run = entry.queue
      .then(() => this.runOn(key, entry, action, context))
      .finally(() => {
        signal?.removeEventListener("abort", onQueuedAbort);
        entry.queuedCount = Math.max(0, entry.queuedCount - 1);
        this.totalQueuedActions = Math.max(0, this.totalQueuedActions - 1);
      });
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
        await this.placeCursor(entry, action.target, action.text);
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
   * Plain text never goes where a secret goes (TM1).
   */
  private async placeCursor(
    entry: Entry,
    target: TerminalTarget,
    text: string,
  ): Promise<void> {
    const snapshot = await this.masked(entry);
    const checked = validateTargetOnSnapshot(snapshot, target, false);
    if (text.length > 0) refusePlainSecret(snapshot, checked, text.length);
    if (!snapshot.formatted || !checked.at) return;
    await entry.session.moveCursor(checked.at.row, checked.at.col);
    if ("field" in target) await entry.session.eraseToEndOfField();
  }

  /**
   * TM1 + H3: validate marker and target on one snapshot before resolving the
   * secret, then re-verify screen revision, marker, field attributes, and
   * cursor position on the live screen immediately before writing.
   */
  private async secretFill(
    entry: Entry,
    action: Extract<TerminalAction, { type: "terminal.secret_fill" }>,
    context: TerminalActContext,
  ): Promise<void> {
    const before = await this.masked(entry);
    if (!screenHasText(before, action.expectedScreen)) {
      throw new TerminalDeskError(
        "TERMINAL_SECRET_FIELD_MISMATCH",
        "The robot did not type the password: the screen was not the expected sign-on screen",
        { reason: "EXPECTED_SCREEN_ABSENT" },
      );
    }
    const precheck = validateTargetForSecret(before, action.target);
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
    if (precheck.room !== undefined && secret.length > precheck.room) {
      // 3270 would carry the rest into the next input field, which may be displayed.
      throw new TerminalDeskError(
        "TERMINAL_SECRET_FIELD_MISMATCH",
        "The robot did not type the password: it is longer than the field",
        { reason: "SECRET_LONGER_THAN_FIELD" },
      );
    }

    // Re-verify live screen state AFTER resolving the secret (H3).
    const afterResolve = await this.masked(entry);
    verifyLiveScreenMatches(
      before,
      afterResolve,
      action,
      precheck,
      secret.length,
    );

    const guard: SecretWriteGuard = {
      expectedScreen: action.expectedScreen,
      target: action.target,
      ...(before.revision !== undefined
        ? { expectedRevision: before.revision }
        : {}),
      cursor: precheck.at ?? before.cursor,
      formatted: before.formatted,
      ...(precheck.field ? { field: precheck.field } : {}),
      ...(precheck.at ? { at: precheck.at } : {}),
    };

    const vtAnchor = before.formatted
      ? undefined
      : { row: afterResolve.cursor.row, col: afterResolve.cursor.col };

    // Remember the secret in bounded byte storage before writing so even an
    // echo that arrives during the write is masked (M1).
    const record = this.retainSecret(entry, secret, vtAnchor);
    let mayHaveWritten = false;
    try {
      if (entry.session.secretWrite) {
        mayHaveWritten = true;
        await entry.session.secretWrite(guard, secret);
        return;
      }
      if (before.formatted && precheck.at && precheck.field) {
        await entry.session.moveCursor(precheck.at.row, precheck.at.col);
        await entry.session.eraseToEndOfField();
      }
      // Final live check immediately before writing (H3).
      const preWrite = await this.masked(entry);
      verifyPreWriteSnapshot(before, preWrite, action, precheck, secret.length);
      mayHaveWritten = true;
      await entry.session.typeText(secret);
    } catch (err) {
      const preWriteRejection =
        err instanceof TerminalDeskError &&
        (err.code === "TERMINAL_SECRET_FIELD_MISMATCH" ||
          err.detail?.reason === "CODE_PAGE_CHARACTER");
      if (!mayHaveWritten || preWriteRejection) {
        this.evictSecretRecord(entry, record);
      }
      throw err;
    }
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

  private retainSecret(
    entry: Entry,
    secret: string,
    vtAnchor?: { row: number; col: number },
    wholeOnly = false,
  ): SecretRecord {
    const now = Date.now();
    this.pruneSecrets(entry, now);
    const bytes = textEncoder.encode(secret);
    if (bytes.byteLength > this.maxRetainedSecretBytes) {
      // One that cannot be masked whole is not typed at all.
      bytes.fill(0);
      throw new TerminalDeskError(
        "TERMINAL_SECRET_FIELD_MISMATCH",
        "The robot did not type the password: it is too long",
        { reason: "SECRET_TOO_LONG" },
      );
    }
    let totalBytes = entry.secrets.reduce(
      (sum, rec) => sum + rec.bytes.byteLength,
      0,
    );
    while (
      entry.secrets.length > 0 &&
      (entry.secrets.length >= this.maxRetainedSecrets ||
        totalBytes + bytes.byteLength > this.maxRetainedSecretBytes)
    ) {
      const oldest = entry.secrets.shift();
      if (oldest) {
        totalBytes -= oldest.bytes.byteLength;
        oldest.bytes.fill(0);
      }
    }
    const record: SecretRecord = {
      bytes,
      ...(vtAnchor ? { vtAnchor } : {}),
      ...(wholeOnly ? { wholeOnly } : {}),
      expiresAt: now + this.secretRetentionMs,
    };
    entry.secrets.push(record);
    return record;
  }

  private evictSecretRecord(entry: Entry, record: SecretRecord): void {
    const idx = entry.secrets.indexOf(record);
    if (idx >= 0) entry.secrets.splice(idx, 1);
    record.bytes.fill(0);
  }

  private pruneSecrets(entry: Entry, now = Date.now()): void {
    const kept: SecretRecord[] = [];
    for (const record of entry.secrets) {
      if (record.expiresAt <= now) {
        record.bytes.fill(0);
      } else {
        kept.push(record);
      }
    }
    entry.secrets = kept;
  }

  private clearSecrets(entry: Entry): void {
    for (const record of entry.secrets) record.bytes.fill(0);
    entry.secrets.length = 0;
  }

  private async masked(entry: Entry): Promise<ScreenSnapshot> {
    const snapshot = await entry.session.snapshot();
    const now = Date.now();
    this.pruneSecrets(entry, now);
    if (entry.secrets.length === 0) return snapshot;
    const decoded: string[] = [];
    const anchors: SecretEchoAnchor[] = [];
    entry.secrets.forEach((record, index) => {
      decoded.push(textDecoder.decode(record.bytes));
      if (!snapshot.formatted && record.vtAnchor) {
        anchors.push({
          row: record.vtAnchor.row,
          col: record.vtAnchor.col,
          secretIndex: index,
        });
      }
    });
    const lines = maskSecrets(
      snapshot.lines,
      decoded,
      anchors,
      (index) => {
        // Refresh retention TTL while an echoed secret is still actively visible on screen.
        const record = entry.secrets[index];
        if (record) record.expiresAt = now + this.secretRetentionMs;
      },
      (index) => entry.secrets[index]?.wholeOnly === true,
    );
    return {
      ...snapshot,
      lines,
    };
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
    this.clearSecrets(entry);
    await closeQuietly(entry.session);
    this.options.onEvent?.({
      kind: "closed",
      protocol: entry.protocol,
      reason,
    });
  }
}

interface CheckedTarget {
  row: number;
  col: number;
  field?: ScreenField;
  at?: { row: number; col: number };
  room?: number;
}

function validateTargetOnSnapshot(
  snapshot: ScreenSnapshot,
  target: TerminalTarget,
  secret: boolean,
): CheckedTarget {
  const resolved = resolveTarget(snapshot, target);
  if (!snapshot.formatted) {
    if ("position" in target && target.position.row !== snapshot.cursor.row) {
      throw new TerminalDeskError(
        secret ? "TERMINAL_SECRET_FIELD_MISMATCH" : "TARGET_NOT_FOUND",
        "On a VT screen, text is typed at the cursor; the position is not on the cursor's row",
        { reason: "VT_CURSOR_ROW" },
      );
    }
    if (secret && "text" in target) {
      // On VT secret_fill, the prompt text MUST be on the active cursor row
      // before the cursor so a stale prompt scrolled above a shell prompt
      // cannot authorize typing the secret into the shell (H3).
      const cursorRow = snapshot.cursor.row;
      const cursorLine = snapshot.lines[cursorRow - 1] ?? "";
      const beforeCursor = cursorLine.slice(
        0,
        Math.max(0, snapshot.cursor.col - 1),
      );
      const matchCol = beforeCursor.indexOf(target.text.equals);
      const regionOk =
        target.text.region === undefined || resolved.row === cursorRow;
      if (matchCol < 0 || !regionOk) {
        throw new TerminalDeskError(
          "TERMINAL_SECRET_FIELD_MISMATCH",
          "The robot did not type the password: the prompt is not on the cursor's row",
          { reason: "VT_CURSOR_ROW" },
        );
      }
      return { row: cursorRow, col: matchCol + 1 };
    }
    return { row: resolved.row, col: resolved.col };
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
  return {
    row: resolved.row,
    col: resolved.col,
    field,
    at,
    room: roomInField(snapshot, field, at.row, at.col),
  };
}

/**
 * A step's text is stored with the workflow and logged, so it must not be a
 * secret. The screen says where secrets go: a non-display field, which the
 * text could also reach by running past the end of its own field, and on a
 * screen without fields a password prompt before the cursor (BOFF-20123).
 */
function refusePlainSecret(
  snapshot: ScreenSnapshot,
  checked: CheckedTarget,
  length: number,
): void {
  const secret = snapshot.formatted
    ? checked.field !== undefined &&
      checked.at !== undefined &&
      reachesHiddenField(snapshot, checked.field, checked.at, length)
    : atPasswordPrompt(snapshot);
  if (!secret) return;
  throw new TerminalDeskError(
    "UNSUPPORTED_ON_DESK",
    "Plain text cannot be typed where a password goes; use terminal.secret_fill",
    { reason: "SECRET_TARGET" },
  );
}

function validateTargetForSecret(
  snapshot: ScreenSnapshot,
  target: TerminalTarget,
): CheckedTarget {
  try {
    return validateTargetOnSnapshot(snapshot, target, true);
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
}

function fieldsEqual(a: ScreenField, b: ScreenField): boolean {
  return (
    a.row === b.row &&
    a.col === b.col &&
    a.length === b.length &&
    a.protected === b.protected &&
    a.hidden === b.hidden
  );
}

function screenChangedError(message?: string): TerminalDeskError {
  return new TerminalDeskError(
    "TERMINAL_SECRET_FIELD_MISMATCH",
    message ??
      "The robot did not type the password: the screen changed before typing",
    { reason: "SCREEN_CHANGED" },
  );
}

function verifyLiveScreenMatches(
  before: ScreenSnapshot,
  live: ScreenSnapshot,
  action: Extract<TerminalAction, { type: "terminal.secret_fill" }>,
  precheck: CheckedTarget,
  secretLength: number,
): void {
  if (before.revision !== undefined && live.revision !== before.revision) {
    throw screenChangedError();
  }
  if (
    live.formatted !== before.formatted ||
    live.rows !== before.rows ||
    live.cols !== before.cols ||
    !screenHasText(live, action.expectedScreen)
  ) {
    throw screenChangedError();
  }
  let rechecked: CheckedTarget;
  try {
    rechecked = validateTargetForSecret(live, action.target);
  } catch {
    throw screenChangedError();
  }
  if (!live.formatted) {
    if (
      live.cursor.row !== before.cursor.row ||
      live.cursor.col !== before.cursor.col ||
      rechecked.row !== precheck.row ||
      rechecked.col !== precheck.col
    ) {
      throw screenChangedError(
        "The robot did not type the password: the cursor or prompt moved before typing",
      );
    }
    return;
  }
  if (
    !precheck.field ||
    !rechecked.field ||
    !precheck.at ||
    !rechecked.at ||
    !fieldsEqual(precheck.field, rechecked.field) ||
    rechecked.at.row !== precheck.at.row ||
    rechecked.at.col !== precheck.at.col
  ) {
    throw screenChangedError(
      "The robot did not type the password: the target field changed before typing",
    );
  }
  if (rechecked.room !== undefined && secretLength > rechecked.room) {
    throw new TerminalDeskError(
      "TERMINAL_SECRET_FIELD_MISMATCH",
      "The robot did not type the password: it is longer than the field",
      { reason: "SECRET_LONGER_THAN_FIELD" },
    );
  }
}

function verifyPreWriteSnapshot(
  before: ScreenSnapshot,
  live: ScreenSnapshot,
  action: Extract<TerminalAction, { type: "terminal.secret_fill" }>,
  precheck: CheckedTarget,
  secretLength: number,
): void {
  if (before.revision !== undefined && live.revision !== before.revision) {
    throw screenChangedError();
  }
  if (
    live.formatted !== before.formatted ||
    live.rows !== before.rows ||
    live.cols !== before.cols ||
    !screenHasText(live, action.expectedScreen)
  ) {
    throw screenChangedError();
  }
  if (!live.formatted) {
    if (
      live.cursor.row !== before.cursor.row ||
      live.cursor.col !== before.cursor.col
    ) {
      throw screenChangedError(
        "The robot did not type the password: the cursor moved before typing",
      );
    }
    return;
  }
  if (!precheck.at || !precheck.field) throw screenChangedError();
  if (
    live.cursor.row !== precheck.at.row ||
    live.cursor.col !== precheck.at.col
  ) {
    throw screenChangedError(
      "The robot did not type the password: the cursor moved before typing",
    );
  }
  const field = fieldAt(live, precheck.at.row, precheck.at.col);
  if (
    !field ||
    field.protected ||
    !field.hidden ||
    !fieldsEqual(precheck.field, field)
  ) {
    throw screenChangedError(
      "The robot did not type the password: the target field changed before typing",
    );
  }
  if (
    secretLength > roomInField(live, field, precheck.at.row, precheck.at.col)
  ) {
    throw new TerminalDeskError(
      "TERMINAL_SECRET_FIELD_MISMATCH",
      "The robot did not type the password: it is longer than the field",
      { reason: "SECRET_LONGER_THAN_FIELD" },
    );
  }
}

function raceAttempt<T>(
  promise: Promise<T>,
  attempt: ConnectAttempt,
): Promise<T> {
  if (attempt.ended) return Promise.reject(connectEnded(attempt));
  const signal = attempt.controller.signal;
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      signal.removeEventListener("abort", onAbort);
      fn();
    };
    const onAbort = () => finish(() => reject(connectEnded(attempt)));
    if (signal.aborted) {
      onAbort();
      return;
    }
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => finish(() => resolve(value)),
      (err: unknown) => finish(() => reject(err)),
    );
  });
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
function connectEnded(attempt: ConnectAttempt): TerminalDeskError {
  if (attempt.timedOut) {
    return new TerminalDeskError(
      "TERMINAL_CONNECT_FAILED",
      "The host did not answer in time",
      { reason: "timeout" },
    );
  }
  switch (attempt.ended) {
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
