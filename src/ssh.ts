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
 */
import { createHash } from "node:crypto";

import { Client, type ClientChannel } from "ssh2";

import { TerminalDeskError, describeFailure } from "./errors.js";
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
  /** Replaces the client constructor. Tests only. */
  createClient?: () => Client;
}

/** Connect, verify the host key, authenticate and open an interactive shell. */
export function openSsh(options: OpenSshOptions): Promise<VtChannel> {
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
      options.timeoutMs,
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
      host: options.host,
      port: options.port,
      username: options.credential.username,
      ...(options.credential.password !== undefined
        ? { password: options.credential.password }
        : {}),
      ...(options.credential.privateKey !== undefined
        ? { privateKey: options.credential.privateKey }
        : {}),
      readyTimeout: options.timeoutMs,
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
  return {
    write: (data) => {
      channel.write(data);
    },
    onData: (listener) => {
      channel.on("data", (chunk: Buffer) =>
        listener(decoder.decode(chunk, { stream: true })),
      );
      // stderr of an interactive shell is part of what the person would see.
      channel.stderr.on("data", (chunk: Buffer) =>
        listener(errDecoder.decode(chunk, { stream: true })),
      );
    },
    onClose: (listener) => {
      channel.on("close", listener);
      client.on("close", listener);
    },
    close: () => {
      channel.close();
      client.end();
    },
  };
}
