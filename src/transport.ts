/**
 * TCP and TLS connections for the stream protocols (TN5250 and telnet VT).
 *
 * TLS is 1.2 or later with certificate verification, always: there is no
 * option that turns verification off (document 30 TM2). A custom CA from the
 * connection replaces the system roots for that connection only, and
 * `serverName` overrides the name the certificate must carry.
 *
 * Before dialing, the target host is resolved and pinned to a verified numeric
 * IP address (H2), while TLS SNI and certificate hostname verification remain
 * bound to the original host name (or configured `tls.serverName`).
 */
import { connect as netConnect, isIP, type Socket } from "node:net";
import {
  checkServerIdentity,
  connect as tlsConnect,
  type TLSSocket,
} from "node:tls";

import type { RobotCredentialTerminal } from "@burdenoff/ui-engine/terminal";

import { TerminalDeskError, describeFailure } from "./errors.js";
import {
  canonicalizeIp,
  isRestrictedIp,
  resolveDestination,
  type DnsLookup,
} from "./hosts.js";

/** Whether a connection's settings make it plaintext (no TLS). */
export function isPlaintext(settings: RobotCredentialTerminal): boolean {
  return settings.protocol === "telnet" || settings.allowPlaintext === true;
}

/** Host as a socket wants it: an IPv6 literal in brackets is not accepted by `net.connect`. */
function socketHost(host: string): string {
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

export interface OpenStreamOptions {
  settings: RobotCredentialTerminal;
  timeoutMs: number;
  signal?: AbortSignal;
  /** Pre-resolved numeric IP address pinned by the caller. */
  resolvedAddress?: string;
  /** Allow loopback/private/link-local addresses when explicitly approved by policy. */
  allowPrivateAddresses?: boolean;
  /** Injectable DNS lookup for direct callers that do not pass `resolvedAddress`. */
  lookup?: DnsLookup;
  /** Replaces the socket factories. Tests only. */
  connectTcp?: typeof netConnect;
  connectTls?: typeof tlsConnect;
}

/**
 * Open the byte stream for a TN5250 or telnet connection: TLS unless the
 * connection is plaintext. Fails with `TERMINAL_TLS_FAILED` for a handshake or
 * certificate failure and `TERMINAL_CONNECT_FAILED` when the host does not
 * answer within the timeout.
 */
export async function openStream(
  options: OpenStreamOptions,
): Promise<Socket | TLSSocket> {
  const { settings, timeoutMs, signal } = options;
  const deadline = Date.now() + timeoutMs;
  const plaintext = isPlaintext(settings);
  const originalHost = socketHost(settings.host);

  let dialHost: string;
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
    dialHost = canonical;
  } else {
    const destination = await resolveDestination({
      host: settings.host,
      port: settings.port,
      timeoutMs: Math.max(0, deadline - Date.now()),
      ...(signal ? { signal } : {}),
      ...(options.lookup ? { lookup: options.lookup } : {}),
      ...(options.allowPrivateAddresses ? { allowPrivateAddresses: true } : {}),
    });
    dialHost = destination.address;
  }

  const remainingMs = deadline - Date.now();
  if (signal?.aborted) {
    throw new TerminalDeskError(
      "TERMINAL_CONNECT_FAILED",
      "The connection was cancelled",
      { reason: "cancelled" },
    );
  }
  if (remainingMs <= 0) {
    throw new TerminalDeskError(
      "TERMINAL_CONNECT_FAILED",
      "The host did not answer in time",
      { reason: "timeout" },
    );
  }

  // Preserve the original hostname (or configured tls.serverName) for TLS SNI and
  // certificate verification even though the TCP connection dials the pinned IP.
  const tlsIdentity = settings.tls?.serverName ?? originalHost;
  const servername = isIpLiteral(tlsIdentity) ? undefined : tlsIdentity;

  return new Promise((resolve, reject) => {
    let settled = false;
    const socket: Socket | TLSSocket = plaintext
      ? (options.connectTcp ?? netConnect)({
          host: dialHost,
          port: settings.port,
        })
      : (options.connectTls ?? tlsConnect)({
          host: dialHost,
          port: settings.port,
          ...(servername !== undefined ? { servername } : {}),
          checkServerIdentity: (_host, cert) =>
            checkServerIdentity(tlsIdentity, cert),
          rejectUnauthorized: true,
          minVersion: "TLSv1.2",
          ...(settings.tls?.caCertificatePem
            ? { ca: [settings.tls.caCertificatePem] }
            : {}),
        });
    const finish = (err: TerminalDeskError | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      socket.removeListener("error", onError);
      if (err) {
        socket.destroy();
        reject(err);
      } else {
        resolve(socket);
      }
    };
    const onError = (err: Error) => {
      const tlsFailure = !plaintext && isTlsError(err);
      finish(
        new TerminalDeskError(
          tlsFailure ? "TERMINAL_TLS_FAILED" : "TERMINAL_CONNECT_FAILED",
          tlsFailure
            ? "The robot could not open a secure connection to the host"
            : "The robot could not reach the host",
          { cause: describeFailure(err) },
        ),
      );
    };
    const onAbort = () =>
      finish(
        new TerminalDeskError(
          "TERMINAL_CONNECT_FAILED",
          "The connection was cancelled",
          { reason: "cancelled" },
        ),
      );
    const timer = setTimeout(
      () =>
        finish(
          new TerminalDeskError(
            "TERMINAL_CONNECT_FAILED",
            "The host did not answer in time",
            {
              reason: "timeout",
            },
          ),
        ),
      remainingMs,
    );
    socket.once("error", onError);
    socket.once(plaintext ? "connect" : "secureConnect", () => finish(null));
    if (signal?.aborted) onAbort();
    else signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function isIpLiteral(host: string): boolean {
  return isIP(host) !== 0 || canonicalizeIp(host) !== undefined;
}

/** Whether a socket error comes from the TLS layer (handshake, protocol or certificate). */
export function isTlsError(err: Error): boolean {
  const code: unknown = Reflect.get(err, "code");
  const text = `${typeof code === "string" ? code : ""} ${err.message}`;
  return /CERT|SSL|TLS|SELF_SIGNED|UNABLE_TO|HOSTNAME|ERR_TLS|handshake|certificate/i.test(
    text,
  );
}
