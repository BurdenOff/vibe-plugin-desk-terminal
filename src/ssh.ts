/**
 * SSH for VT sessions (document 30 TM3).
 *
 * - The host key must match the connection's pinned SHA-256 fingerprint;
 *   there is no trust on first use. A mismatch is `TERMINAL_HOST_KEY_MISMATCH`.
 * - No agent, no agent forwarding, no X11, no port forwarding: the client asks
 *   for none, and refuses any forwarded connection or X11 channel the server
 *   opens.
 * - Password and private key come from the one-time secret reference of the
 *   step's connection and are held only for the handshake.
 * - The destination host is resolved and pinned to a verified numeric IP
 *   before dialing so `ssh2` cannot re-resolve DNS to a restricted address (H2).
 */
import { createHash } from "node:crypto";
import type { Readable } from "node:stream";

import { Client, type ClientChannel } from "ssh2";

import { TerminalDeskError, describeFailure } from "./errors.js";
import {
  canonicalizeIp,
  isRestrictedIp,
  resolveDestination,
  type DnsLookup,
} from "./hosts.js";
import { InboundPump } from "./inbound.js";
import { writeBounded } from "./outbound.js";
import type { VtChannel } from "./vt.js";

/** The OpenSSH SHA-256 fingerprint of a raw public key: `SHA256:` and unpadded base64. */
export function sshFingerprint(key: Uint8Array): string {
  return `SHA256:${createHash("sha256").update(key).digest("base64").replace(/=+$/, "")}`;
}

export interface SshCredential {
  username: string;
  password?: string;
  privateKey?: string;
}

export interface OpenSshOptions {
  host: string;
  port: number;
  hostKeyFingerprint: string;
  credential: SshCredential;
  term: string;
  cols: number;
  rows: number;
  timeoutMs: number;
  signal?: AbortSignal;
  /** Pre-resolved numeric IP address pinned by the caller. */
  resolvedAddress?: string;
  /** Allow loopback/private/link-local addresses when explicitly approved by policy. */
  allowPrivateAddresses?: boolean;
  /** Injectable DNS lookup for direct callers that do not pass `resolvedAddress`. */
  lookup?: DnsLookup;
  /** Replaces the client constructor. Tests only. */
  createClient?: () => Client;
}

/** Connect, verify the host key, authenticate and open an interactive shell. */
export async function openSsh(options: OpenSshOptions): Promise<VtChannel> {
  const deadline = Date.now() + options.timeoutMs;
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
      host: options.host,
      port: options.port,
      timeoutMs: Math.max(0, deadline - Date.now()),
      ...(options.signal ? { signal: options.signal } : {}),
      ...(options.lookup ? { lookup: options.lookup } : {}),
      ...(options.allowPrivateAddresses ? { allowPrivateAddresses: true } : {}),
    });
    dialHost = destination.address;
  }

  const remainingMs = deadline - Date.now();
  if (options.signal?.aborted) {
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

  const client = (options.createClient ?? (() => new Client()))();
  let hostKeyMismatch = false;
  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (err: TerminalDeskError) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      options.signal?.removeEventListener("abort", onAbort);
      client.destroy();
      reject(err);
    };
    const onAbort = () =>
      fail(
        new TerminalDeskError(
          "TERMINAL_CONNECT_FAILED",
          "The connection was cancelled",
          { reason: "cancelled" },
        ),
      );
    const timer = setTimeout(
      () =>
        fail(
          new TerminalDeskError(
            "TERMINAL_CONNECT_FAILED",
            "The host did not answer in time",
            { reason: "timeout" },
          ),
        ),
      remainingMs,
    );
    // Forwarding the server asks for is always refused (TM3).
    client.on("tcp connection", (_details, _accept, refuse) => refuse());
    client.on("x11", (_details, _accept, refuse) => refuse());
    client.on("error", (err) => {
      if (hostKeyMismatch) {
        fail(
          new TerminalDeskError(
            "TERMINAL_HOST_KEY_MISMATCH",
            "The host's key changed. Check the connection before running again",
          ),
        );
        return;
      }
      const authentication =
        Reflect.get(err, "level") === "client-authentication";
      fail(
        new TerminalDeskError(
          "TERMINAL_CONNECT_FAILED",
          authentication
            ? "The host refused the sign-in"
            : "The robot could not reach the host",
          {
            reason: authentication ? "authentication" : "connect",
            cause: describeFailure(err),
          },
        ),
      );
    });
    client.on("ready", () => {
      client.shell(
        { term: options.term, cols: options.cols, rows: options.rows },
        (err, channel) => {
          if (err) {
            fail(
              new TerminalDeskError(
                "TERMINAL_CONNECT_FAILED",
                "The host refused an interactive shell",
                {
                  reason: "shell",
                  cause: describeFailure(err),
                },
              ),
            );
            return;
          }
          if (settled) {
            channel.close();
            return;
          }
          settled = true;
          clearTimeout(timer);
          options.signal?.removeEventListener("abort", onAbort);
          resolve(sshChannel(client, channel));
        },
      );
    });
    if (options.signal?.aborted) {
      onAbort();
      return;
    }
    options.signal?.addEventListener("abort", onAbort, { once: true });
    client.connect({
      host: dialHost,
      port: options.port,
      username: options.credential.username,
      ...(options.credential.password !== undefined
        ? { password: options.credential.password }
        : {}),
      ...(options.credential.privateKey !== undefined
        ? { privateKey: options.credential.privateKey }
        : {}),
      readyTimeout: remainingMs,
      tryKeyboard: false,
      agentForward: false,
      hostVerifier: (key: Buffer) => {
        const ok = sshFingerprint(key) === options.hostKeyFingerprint;
        if (!ok) hostKeyMismatch = true;
        return ok;
      },
    });
  });
}

function sshChannel(client: Client, channel: ClientChannel): VtChannel {
  const decoder = new TextDecoder("utf-8");
  const errDecoder = new TextDecoder("utf-8");
  let disposed = false;
  const closeListeners: Array<() => void> = [];
  const inbound: InboundPump[] = [];

  const disposeTransport = () => {
    if (disposed) return;
    disposed = true;
    for (const pump of inbound) pump.stop();
    try {
      channel.close();
    } catch {
      // Channel already closed.
    }
    try {
      client.end();
    } catch {
      // Client already ended.
    }
    const timer = setTimeout(() => {
      try {
        client.destroy();
      } catch {
        // Client already destroyed.
      }
    }, 2_000);
    if (typeof timer === "object" && "unref" in timer) timer.unref();
    client.once("close", () => clearTimeout(timer));
  };

  let notified = false;
  const onEnded = () => {
    disposeTransport();
    if (notified) return;
    notified = true;
    const listeners = closeListeners.splice(0);
    for (const listener of listeners) listener();
  };

  channel.on("close", onEnded);
  client.on("close", onEnded);

  const read = (
    stream: Pick<Readable, "on" | "pause" | "resume">,
    text: TextDecoder,
    listener: (text: string) => void,
  ) => {
    const pump = new InboundPump({
      source: stream,
      sliceBytes: 16 * 1024,
      overflow: onEnded,
      process: (bytes) => {
        listener(text.decode(bytes, { stream: true }));
        return bytes.length;
      },
    });
    inbound.push(pump);
    stream.on("data", (chunk: Buffer) => pump.push(chunk));
  };

  return {
    write: (data) => {
      if (!disposed) writeBounded(channel, data, onEnded);
    },
    onData: (listener) => {
      read(channel, decoder, listener);
      // stderr of an interactive shell is part of what the person would see.
      read(channel.stderr, errDecoder, listener);
    },
    onClose: (listener) => {
      if (notified) listener();
      else closeListeners.push(listener);
    },
    pause: () => {
      for (const pump of inbound) pump.pause();
    },
    resume: () => {
      for (const pump of inbound) pump.resume();
    },
    close: () => {
      disposeTransport();
    },
  };
}
