/**
 * @vibecontrols/vibe-plugin-desk-terminal
 *
 * The terminal desk provider for FluidGrids RPA (plan package P6-07,
 * BOFF-18810): TN3270 through `s3270`, an in-house TN5250 subset, and VT over
 * SSH or telnet with `@xterm/headless`, behind the desk contract's additive
 * `terminal` target kind and the seven `terminal.*` actions (fluidgrids-specs
 * `contracts/README.md` sections 54.7 and 61.2, and the P6-07 addendum to
 * `desk-contract-v3.md`).
 *
 * The plugin registers its backend under its own provider type,
 * `desk-terminal`, not under `desk`. The desk meta (`vibe-plugin-desk`)
 * lists and routes only `desk` providers and speaks desk contract version 2
 * until plan package P2-04a, so today no request reaches this provider: it is
 * installed, signed and catalogued, but dormant. P2-04a teaches the meta to
 * route `terminal.*` steps of a v3 run here, through the meta's guard (kill
 * switch, consent, fencing, timeouts).
 *
 * While it is loaded, the plugin watches the desk meta's kill switch and
 * closes every terminal session within a second of it being engaged.
 *
 * Configuration (`vibe config --set <key>=<value>`, owner only):
 *   desk-terminal.s3270          absolute path of `s3270`
 *                                (default: /usr/bin/s3270, /usr/local/bin/s3270)
 *   desk-terminal.s3270-sha256   extra SHA-256 pins for a local s3270 build,
 *                                comma-separated (the Ubuntu packages are
 *                                pinned already)
 *   desk-terminal.allowed-hosts  the machine's own host allow-list:
 *                                `host`, `host:port`, `*.domain[:port]`,
 *                                comma-separated (default: no local limit)
 */
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join as joinPath } from "node:path";
import { fileURLToPath } from "node:url";

import type {
  HostServices,
  PluginStopContext,
  ProfileContext,
  VibePlugin,
  VibePluginFactory,
} from "@vibecontrols/plugin-sdk/contract";
import { createLifecycleHooks } from "@vibecontrols/plugin-sdk/lifecycle";
import { BoundLogger } from "@vibecontrols/plugin-sdk/log";

import { type SessionOpeners, TerminalDeskBackend } from "./backend.js";
import { ownerHostCheck, type DnsLookup } from "./hosts.js";
import { findPinnedS3270, type S3270Pin } from "./s3270-binary.js";
import { S3270Session } from "./s3270.js";
import { openSsh } from "./ssh.js";
import { openTelnetVt } from "./telnet-vt.js";
import { Tn5250Session } from "./tn5250/session.js";
import { VtSession } from "./vt.js";

const PLUGIN_NAME = "desk-terminal";
const PLUGIN_PACKAGE_NAME = "@vibecontrols/vibe-plugin-desk-terminal";
const PLUGIN_VERSION = getPluginVersion();

/** The provider type this plugin registers under. The desk meta routes `desk` only, so this stays dormant until P2-04a. */
export const TERMINAL_PROVIDER_TYPE = "desk-terminal";

export const DESK_TERMINAL_CONFIG = {
  s3270: "desk-terminal.s3270",
  s3270Sha256: "desk-terminal.s3270-sha256",
  allowedHosts: "desk-terminal.allowed-hosts",
} as const;

/** How often the plugin looks at the desk meta's kill switch. */
export const KILL_SWITCH_POLL_MS = 1_000;

/** VT screen size and default TERM. */
const VT_COLS = 80;
const VT_ROWS = 24;
const DEFAULT_TERM = "xterm";

/** The desk meta's `desk`/`manager` service, as far as this plugin reads it. */
interface DeskManagerView {
  readonly killSwitchEngaged: boolean;
}

function getPluginVersion(): string {
  try {
    let dir = dirname(fileURLToPath(import.meta.url));
    for (let i = 0; i < 10 && dir && dir !== dirname(dir); i++) {
      const pkgPath = joinPath(dir, "package.json");
      if (existsSync(pkgPath)) {
        try {
          const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as {
            name?: string;
            version?: string;
          };
          if (
            pkg.name === PLUGIN_PACKAGE_NAME &&
            typeof pkg.version === "string"
          )
            return pkg.version;
        } catch {
          /* malformed package.json: keep walking up */
        }
      }
      dir = dirname(dir);
    }
  } catch {
    /* fall through */
  }
  return "0.0.0";
}

/** The session openers for real hosts. `s3270` is offered only when a pinned build was found. */
export function realOpeners(
  pin: S3270Pin | null,
  sessionDir: string,
): SessionOpeners {
  return {
    ...(pin
      ? {
          tn3270: (settings, timeoutMs, signal, destination) => {
            mkdirSync(sessionDir, { recursive: true, mode: 0o700 });
            return S3270Session.open(
              {
                binaryPath: pin.path,
                binarySha256: pin.sha256,
                tlsMinProtocol: pin.tlsMinProtocol,
                settings,
                workDir: sessionDir,
                ...(destination
                  ? {
                      resolvedAddress: destination.address,
                      allowPrivateAddresses: destination.allowPrivate,
                    }
                  : {}),
              },
              timeoutMs,
              signal,
            );
          },
        }
      : {}),
    tn5250: (settings, timeoutMs, signal, destination) =>
      Tn5250Session.open({
        settings,
        timeoutMs,
        signal,
        ...(destination
          ? {
              resolvedAddress: destination.address,
              allowPrivateAddresses: destination.allowPrivate,
            }
          : {}),
      }),
    ssh: async (settings, login, timeoutMs, signal, destination) => {
      const channel = await openSsh({
        host: settings.host,
        port: settings.port,
        // The schema requires a pinned fingerprint for SSH; the backend parsed it.
        hostKeyFingerprint: settings.hostKeyFingerprint ?? "",
        credential: login,
        term: settings.terminalModel ?? DEFAULT_TERM,
        cols: VT_COLS,
        rows: VT_ROWS,
        timeoutMs,
        signal,
        ...(destination
          ? {
              resolvedAddress: destination.address,
              allowPrivateAddresses: destination.allowPrivate,
            }
          : {}),
      });
      return new VtSession({
        protocol: "ssh",
        channel,
        cols: VT_COLS,
        rows: VT_ROWS,
      });
    },
    telnet: async (settings, timeoutMs, signal, destination) => {
      const channel = await openTelnetVt({
        settings,
        term: settings.terminalModel ?? DEFAULT_TERM,
        cols: VT_COLS,
        rows: VT_ROWS,
        timeoutMs,
        signal,
        ...(destination
          ? {
              resolvedAddress: destination.address,
              allowPrivateAddresses: destination.allowPrivate,
            }
          : {}),
      });
      return new VtSession({
        protocol: "telnet",
        channel,
        cols: VT_COLS,
        rows: VT_ROWS,
      });
    },
  };
}

export interface DeskTerminalPluginOptions {
  /** Replaces the session openers. Tests only. */
  openers?: SessionOpeners;
  /** Replaces the s3270 lookup. Tests only. */
  findS3270?: typeof findPinnedS3270;
  /** Replaces DNS lookup. Tests only. */
  lookup?: DnsLookup;
  /** Replaces the kill switch poll interval. Tests only. */
  killSwitchPollMs?: number;
}

export function createDeskTerminalPlugin(
  options: DeskTerminalPluginOptions = {},
): VibePluginFactory {
  return (ctx: ProfileContext): VibePlugin => {
    const log = new BoundLogger(ctx.logger, PLUGIN_NAME);
    let backend: TerminalDeskBackend | null = null;
    let watcher: ReturnType<typeof setInterval> | null = null;

    const lifecycle = createLifecycleHooks({
      name: PLUGIN_NAME,
      telemetryEventName: "desk-terminal.ready",
      onInit: async (host: HostServices) => {
        const read = async (key: string) =>
          (await host.getConfig?.(key))?.trim() || undefined;
        const found = (options.findS3270 ?? findPinnedS3270)({
          ...(await read(DESK_TERMINAL_CONFIG.s3270).then((v) =>
            v ? { configuredPath: v } : {},
          )),
          ...(await read(DESK_TERMINAL_CONFIG.s3270Sha256).then((v) =>
            v ? { ownerPins: v } : {},
          )),
          dataDir: ctx.dataDir,
        });
        if (found.ok) {
          log.info(
            `tn3270 through s3270 (${found.pin.source}, sha256 ${found.pin.sha256.slice(0, 12)})`,
          );
        } else {
          log.warn(`tn3270 is not offered: ${found.reason}`);
        }
        const hostCheck = ownerHostCheck(
          await read(DESK_TERMINAL_CONFIG.allowedHosts),
        );
        const manager = () =>
          host.serviceRegistry?.getService?.<DeskManagerView>(
            "desk",
            "manager",
          );
        const created = new TerminalDeskBackend({
          openers:
            options.openers ??
            realOpeners(
              found.ok ? found.pin : null,
              joinPath(ctx.dataDir, "sessions"),
            ),
          ...(hostCheck ? { hostCheck } : {}),
          ...(options.lookup ? { lookup: options.lookup } : {}),
          killSwitchEngaged: () => manager()?.killSwitchEngaged === true,
          onEvent: (event) =>
            event.kind === "opened"
              ? log.info(`terminal session opened (${event.protocol})`)
              : log.info(
                  `terminal session closed (${event.protocol}, ${event.reason})`,
                ),
        });
        backend = created;
        watcher = setInterval(() => {
          if (
            created.openSessions + created.openingSessions > 0 &&
            manager()?.killSwitchEngaged === true
          ) {
            log.warn("kill switch engaged: closing every terminal session");
            void created.closeAll("kill_switch");
          }
        }, options.killSwitchPollMs ?? KILL_SWITCH_POLL_MS);
        if (typeof watcher === "object" && "unref" in watcher) watcher.unref();
        host.serviceRegistry?.registerProvider?.(
          TERMINAL_PROVIDER_TYPE,
          created,
          PLUGIN_NAME,
        );
        log.info(
          `terminal desk registered (${created.protocols().join(", ")}); dormant until the desk meta speaks desk contract v3`,
        );
      },
      onShutdown: async (context?: PluginStopContext) => {
        if (watcher) clearInterval(watcher);
        watcher = null;
        const current = backend;
        backend = null;
        await current?.stop();
        log.info(`terminal desk stopped (${context?.reason ?? "shutdown"})`);
      },
    });

    return {
      name: PLUGIN_NAME,
      version: PLUGIN_VERSION,
      description:
        "RPA terminal desk provider: TN3270, TN5250 and VT sessions for terminal steps",
      tags: ["backend", "provider"],
      capabilities: {
        telemetry: true,
      },
      onServerStart: lifecycle.onServerStart,
      onServerStop: lifecycle.onServerStop,
    };
  };
}

export const createPlugin: VibePluginFactory = createDeskTerminalPlugin();

export default createPlugin;

export {
  DEFAULT_CONNECT_TIMEOUT_MS,
  DEFAULT_MAX_QUEUED_ACTIONS,
  DEFAULT_MAX_RETAINED_SECRET_BYTES,
  DEFAULT_MAX_RETAINED_SECRETS,
  DEFAULT_MAX_SESSIONS,
  DEFAULT_MAX_TOTAL_QUEUED_ACTIONS,
  DEFAULT_SECRET_RETENTION_MS,
  type SessionOpeners,
  type SshLogin,
  TERMINAL_DESK_CONTRACT_VERSION,
  type TerminalActContext,
  type TerminalActRequest,
  type TerminalActResult,
  type TerminalCloseReason,
  type TerminalConnection,
  TerminalDeskBackend,
  type TerminalDeskBackendOptions,
  type TerminalHost,
  type TerminalHostCheck,
  type TerminalProviderCapabilities,
  type TerminalScreenView,
  type TerminalSessionEvent,
} from "./backend.js";
export { type TerminalDeskCode, TerminalDeskError } from "./errors.js";
export {
  canonicalizeIp,
  defaultDnsLookup,
  type DnsLookup,
  hostAllowed,
  type HostEntry,
  isRestrictedIp,
  type LookupRecord,
  ownerHostCheck,
  parseAllowedHosts,
  type ResolvedDestination,
  resolveDestination,
} from "./hosts.js";
export { KNOWN_S3270_SHA256, type S3270Pin } from "./s3270-binary.js";
export type {
  ScreenField,
  ScreenSnapshot,
  SecretEchoAnchor,
} from "./screen.js";
export type { SecretWriteGuard, TerminalSession } from "./session.js";
