/**
 * VT over plain telnet. Only a connection that allows plaintext reaches this
 * module (document 30 TM2): the backend refuses the rest with
 * `TERMINAL_PLAINTEXT_NOT_ALLOWED` first.
 */
import type { Socket } from "node:net";
import type { TLSSocket } from "node:tls";

import type { RobotCredentialTerminal } from "@burdenoff/ui-engine/terminal";

import { TerminalDeskError } from "./errors.js";
import { InboundPump } from "./inbound.js";
import { writeBounded } from "./outbound.js";
import {
  OPT_BINARY,
  OPT_ECHO,
  OPT_NAWS,
  OPT_SGA,
  OPT_TTYPE,
  TelnetParser,
  telnetEncode,
} from "./telnet.js";
import { openStream, type OpenStreamOptions } from "./transport.js";
import type { VtChannel } from "./vt.js";

export interface OpenTelnetVtOptions {
  settings: RobotCredentialTerminal;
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
  lookup?: OpenStreamOptions["lookup"];
  /** Replaces the TCP connect. Tests only. */
  connectTcp?: OpenStreamOptions["connectTcp"];
}

export async function openTelnetVt(
  options: OpenTelnetVtOptions,
): Promise<VtChannel> {
  // Telnet is never encrypted, so the connection itself must allow that, whoever opens it.
  if (options.settings.allowPlaintext !== true) {
    throw new TerminalDeskError(
      "TERMINAL_PLAINTEXT_NOT_ALLOWED",
      "The connection does not allow an unencrypted terminal",
    );
  }
  const socket = await openStream({
    settings: options.settings,
    timeoutMs: options.timeoutMs,
    ...(options.signal ? { signal: options.signal } : {}),
    ...(options.resolvedAddress !== undefined
      ? { resolvedAddress: options.resolvedAddress }
      : {}),
    ...(options.allowPrivateAddresses ? { allowPrivateAddresses: true } : {}),
    ...(options.lookup ? { lookup: options.lookup } : {}),
    ...(options.connectTcp ? { connectTcp: options.connectTcp } : {}),
  });
  return telnetChannel(socket, options);
}

function telnetChannel(
  socket: Socket | TLSSocket,
  options: OpenTelnetVtOptions,
): VtChannel {
  const decoder = new TextDecoder("utf-8");
  const listeners: Array<(text: string) => void> = [];
  const parser = new TelnetParser(
    {
      will: [OPT_TTYPE, OPT_NAWS, OPT_BINARY],
      do: [OPT_ECHO, OPT_SGA, OPT_BINARY],
      terminalType: options.term,
      windowSize: { cols: options.cols, rows: options.rows },
    },
    (bytes) => {
      const text = decoder.decode(bytes, { stream: true });
      for (const listener of listeners) listener(text);
    },
  );
  const send = (bytes: Uint8Array): void => {
    if (!socket.destroyed) writeBounded(socket, bytes, () => socket.destroy());
  };
  // A reset after the connection opened ends the session (the close listener fires).
  socket.on("error", () => socket.destroy());
  const inbound = new InboundPump({
    source: socket,
    sliceBytes: 16 * 1024,
    overflow: () => socket.destroy(),
    process: (bytes) => {
      const reply = parser.push(bytes);
      if (parser.overlong) {
        inbound.stop();
        socket.destroy();
      } else if (reply.length > 0) send(reply);
      return bytes.length;
    },
  });
  socket.on("data", (chunk: Buffer) => inbound.push(chunk));
  socket.on("close", () => inbound.stop());
  return {
    write: (data) => {
      send(telnetEncode(new TextEncoder().encode(data), false));
    },
    onData: (listener) => {
      listeners.push(listener);
    },
    onClose: (listener) => {
      socket.on("close", listener);
    },
    pause: () => {
      inbound.pause();
    },
    resume: () => {
      inbound.resume();
    },
    close: () => {
      inbound.stop();
      socket.destroy();
    },
  };
}
