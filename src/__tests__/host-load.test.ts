/**
 * What a connected host may make the provider hold or compute, and what a read may show of a secret
 * (BOFF-20123).
 */
import { describe, expect, test } from "bun:test";

import type { RobotCredentialTerminal } from "@burdenoff/ui-engine/terminal";

import { TerminalDeskBackend, type TerminalActContext } from "../backend.js";
import { MAX_OUTBOUND_BYTES, writeBounded } from "../outbound.js";
import { maskSecrets } from "../screen.js";
import { DO, IAC, OPT_TTYPE, telnetEncode } from "../telnet.js";
import { openTelnetVt } from "../telnet-vt.js";
import {
  Display5250,
  MAX_RECORD_WORK,
  StreamError,
} from "../tn5250/display.js";
import { OPCODE, recordHeader, Tn5250Session } from "../tn5250/session.js";
import {
  FakeSession,
  FakeSocket,
  screen,
  TEST_PUBLIC_IP,
  tick,
} from "./helpers.js";

const CLEAR = [0x04, 0x40];
const WTD = [0x04, 0x11, 0x00, 0x00];
const toTopLeft = [0x11, 1, 1];
const fillScreen = [0x02, 24, 80, 0x40];
const query = [0x04, 0xf3, 0x00, 0x05, 0xd9, 0x70, 0x00];

/** A socket whose peer does not read: everything written stays unsent. */
class StuckSocket extends FakeSocket {
  /** The unsent bytes, kept in the fake's own `writableLength`. */
  get unsent(): number {
    return this.writableLength;
  }
  set unsent(value: number) {
    this.writableLength = value;
  }
}

describe("writeBounded", () => {
  test("writes up to the cap and overflows past it", () => {
    const written: Array<string | Uint8Array> = [];
    let overflowed = 0;
    const stream = {
      writableLength: 0,
      write: (data: string | Uint8Array) => written.push(data),
    };
    const write = (data: string) =>
      writeBounded(stream, data, () => {
        overflowed++;
      });
    write("ok");
    stream.writableLength = MAX_OUTBOUND_BYTES - 2;
    write("ok");
    expect(overflowed).toBe(0);
    write("long");
    expect(overflowed).toBe(1);
    expect(written).toEqual(["ok", "ok"]);
  });
});

describe("a host that asks for more than it reads", () => {
  const send = (socket: FakeSocket, data: number[]) =>
    socket.receive(
      telnetEncode(
        Uint8Array.from([...recordHeader(data.length, OPCODE.putGet), ...data]),
        true,
      ),
    );

  test("ends a TN5250 session", async () => {
    const socket = new StuckSocket();
    setTimeout(() => send(socket, [...CLEAR, ...WTD, 0x41]), 5);
    const session = await Tn5250Session.open({
      settings: {
        protocol: "tn5250",
        host: "ibmi.example.com",
        port: 23,
        allowPlaintext: true,
      },
      timeoutMs: 2_000,
      resolvedAddress: TEST_PUBLIC_IP,
      connectTcp: () => socket.asSocket(),
    });
    send(socket, query);
    expect(socket.destroyed).toBe(false);
    socket.unsent = MAX_OUTBOUND_BYTES;
    send(socket, query);
    await tick(5);
    expect(socket.destroyed).toBe(true);
    expect(session.closed).toBe(true);
  });

  test("ends a telnet session, which needs the plaintext setting to open at all", async () => {
    const settings: RobotCredentialTerminal = {
      protocol: "telnet",
      host: "unix.example.com",
      port: 23,
      allowPlaintext: true,
    };
    const open = (from: RobotCredentialTerminal, socket: FakeSocket) =>
      openTelnetVt({
        settings: from,
        term: "vt100",
        cols: 80,
        rows: 24,
        timeoutMs: 2_000,
        resolvedAddress: TEST_PUBLIC_IP,
        connectTcp: () => socket.asSocket(),
      });
    await expect(
      open({ ...settings, allowPlaintext: false }, new FakeSocket()),
    ).rejects.toMatchObject({ code: "TERMINAL_PLAINTEXT_NOT_ALLOWED" });

    const socket = new StuckSocket();
    await open(settings, socket);
    socket.receive([IAC, DO, OPT_TTYPE]);
    expect(socket.destroyed).toBe(false);
    socket.unsent = MAX_OUTBOUND_BYTES;
    socket.receive([IAC, DO, 39]);
    expect(socket.destroyed).toBe(true);
  });
});

describe("a 5250 record that asks for a screen of work in a few bytes", () => {
  const repeat = (times: number, bytes: number[]): number[] =>
    Array.from({ length: times }, () => bytes).flat();

  test("is refused whole, and an ordinary one is not", () => {
    const display = new Display5250(24, 80);
    display.applyRecord(
      Uint8Array.from([...CLEAR, ...WTD, ...toTopLeft, ...fillScreen]),
    );
    const before = [...display.chars];
    const fills = Math.ceil(MAX_RECORD_WORK / display.size) + 1;
    for (const data of [
      [...WTD, ...repeat(fills, [...toTopLeft, 0x02, 24, 80, 0x41])],
      repeat(fills, CLEAR),
    ]) {
      expect(() => display.applyRecord(Uint8Array.from(data))).toThrow(
        StreamError,
      );
      expect([...display.chars]).toEqual(before);
    }
    // Each record has its own allowance.
    for (let i = 0; i < 3; i++) {
      display.applyRecord(
        Uint8Array.from([
          ...WTD,
          ...repeat(200, [...toTopLeft, ...fillScreen]),
        ]),
      );
    }
  });
});

describe("secrets in a read", () => {
  const PASSWORD = "Canary-ssh-4417";
  const settings: RobotCredentialTerminal = {
    protocol: "ssh",
    host: "unix.example.com",
    port: 22,
    hostKeyFingerprint: `SHA256:${"A".repeat(43)}`,
  };

  function desk(
    session: FakeSession,
    options: { maxRetainedSecretBytes?: number } = {},
  ) {
    return new TerminalDeskBackend({
      lookup: () => Promise.resolve([{ address: TEST_PUBLIC_IP, family: 4 }]),
      openers: {
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.resolve(session),
        telnet: () => Promise.reject(new Error("unused")),
      },
      ...options,
    });
  }
  const context = (secret: string): TerminalActContext => ({
    resolveConnection: () =>
      Promise.resolve({
        settings,
        username: "robot",
        credentialSecretRef: "sr_ABCDEFGHIJKLMNOP",
      }),
    resolveSecret: () => Promise.resolve(secret),
  });
  const connect = (backend: TerminalDeskBackend, secret: string) =>
    backend.act({
      sessionKey: "s",
      action: {
        type: "terminal.connect",
        connectionRef: "tc_ABCDEFGHIJKLMNOP",
      },
      context: context(secret),
    });

  test("an SSH password the host prints is masked from the first screen on, but no part of it is", async () => {
    const session = new FakeSession("ssh", [
      screen([`hello ${PASSWORD}`, "Canary-ssh is the motto"], []),
    ]);
    const res = await connect(desk(session), PASSWORD);
    expect(res.ok).toBe(true);
    expect(JSON.stringify(res)).not.toContain(PASSWORD);
    expect(JSON.stringify(res)).toContain("Canary-ssh is the motto");
  });

  test("an SSH private key is not kept for masking", async () => {
    const key = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END";
    const backend = desk(new FakeSession("ssh", [screen(["$ "], [])]));
    expect((await connect(backend, key)).ok).toBe(true);
    const sessions = Reflect.get(backend, "sessions") as Map<
      string,
      { secrets: unknown[] }
    >;
    expect(sessions.get("s")?.secrets).toEqual([]);
  });

  test("a secret too long to mask is not typed", async () => {
    const session = new FakeSession("ssh", [
      screen(["Password: "], [], { cursor: { row: 1, col: 11 } }),
    ]);
    const backend = desk(session, { maxRetainedSecretBytes: 20 });
    expect((await connect(backend, PASSWORD)).ok).toBe(true);
    const res = await backend.act({
      sessionKey: "s",
      action: {
        type: "terminal.secret_fill",
        target: { by: "terminal", text: { equals: "Password:" } },
        secretRef: "sr_ABCDEFGHIJKLMNOP",
        expectedScreen: { equals: "Password:" },
      },
      context: context("x".repeat(21)),
    });
    expect(!res.ok && res.error.detail).toMatchObject({
      reason: "SECRET_TOO_LONG",
    });
    expect(session.calls.join(" ")).not.toContain("xxx");
  });

  test("maskSecrets can mask a secret only where it is whole", () => {
    const lines = ["Canary-ssh-4417 Canary-ssh"];
    expect(maskSecrets(lines, [PASSWORD], [], undefined, () => true)).toEqual([
      `${"*".repeat(PASSWORD.length)} Canary-ssh`,
    ]);
  });
});
