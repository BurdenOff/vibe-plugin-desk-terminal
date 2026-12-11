import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import { readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import type { ChildProcessWithoutNullStreams } from "node:child_process";

import type { RobotCredentialTerminal } from "@burdenoff/ui-engine/terminal";
import type { Client } from "ssh2";

import {
  TerminalDeskBackend,
  type TerminalActContext,
  type TerminalHost,
} from "../backend.js";
import { describeFailure } from "../errors.js";
import {
  canonicalizeIp,
  hostAllowed,
  isRestrictedIp,
  isTlsServerName,
  ownerHostCheck,
  parseAllowedHosts,
  parseHostEntry,
  resolveDestination,
  type ResolvedDestination,
} from "../hosts.js";
import {
  MAX_S3270_ROWS,
  quoteS3270,
  S3270Session,
  screenFromCells,
  parseReadBuffer,
} from "../s3270.js";
import { maskSecrets } from "../screen.js";
import { openSsh } from "../ssh.js";
import { Display5250, StreamError } from "../tn5250/display.js";
import { codePageOf } from "../tn5250/codepages.js";
import { OPCODE, recordHeader, Tn5250Session } from "../tn5250/session.js";
import { telnetEncode } from "../telnet.js";
import { openStream } from "../transport.js";
import { VtSession, type VtChannel } from "../vt.js";
import {
  FakeSession,
  FakeSocket,
  screen,
  tempDir,
  TEST_PUBLIC_IP,
  testLookup,
  tick,
} from "./helpers.js";

const REF = "tc_ABCDEFGHIJKLMNOP";
const SECRET_REF = "sr_ABCDEFGHIJKLMNOP";
const CANARY = "Canary-pw-9271";
const FINGERPRINT = `SHA256:${"A".repeat(43)}`;

const TN3270: RobotCredentialTerminal = {
  protocol: "tn3270",
  host: "mainframe.example.com",
  port: 992,
};

function signOn() {
  return screen(
    ["SIGN ON TO TSO", "USERID   ===> ", "CANARY ===> ", ""],
    [
      { row: 1, col: 1, length: 14, protected: true, hidden: false },
      { row: 2, col: 1, length: 14, protected: true, hidden: false },
      { row: 2, col: 15, length: 8, protected: false, hidden: false },
      { row: 3, col: 1, length: 14, protected: true, hidden: false },
      { row: 3, col: 15, length: 20, protected: false, hidden: true },
    ],
  );
}

function menu() {
  return screen(
    ["ISPF PRIMARY OPTION MENU", "OPTION ===>", "", ""],
    [{ row: 1, col: 1, length: 30, protected: true, hidden: false }],
  );
}

function ctxFor(
  settings: RobotCredentialTerminal,
  overrides: Partial<TerminalActContext> = {},
): TerminalActContext {
  return {
    resolveConnection: () => Promise.resolve({ settings }),
    resolveSecret: (ref) => Promise.resolve(ref === SECRET_REF ? CANARY : null),
    ...overrides,
  };
}

describe("H2: host approval bound to resolved destination IP", () => {
  test("canonicalizeIp handles IPv4, IPv6, bracketed literals, and IPv4-mapped IPv6", () => {
    expect(canonicalizeIp("93.184.216.34")).toBe("93.184.216.34");
    expect(canonicalizeIp("[::1]")).toBe("::1");
    expect(canonicalizeIp("0:0:0:0:0:0:0:1")).toBe("::1");
    expect(canonicalizeIp("::ffff:127.0.0.1")).toBe("127.0.0.1");
    expect(canonicalizeIp("::ffff:7f00:1")).toBe("127.0.0.1");
    expect(canonicalizeIp("::ffff:a9fe:a9fe")).toBe("169.254.169.254");
    expect(canonicalizeIp("::ffff:93.184.216.34")).toBe("93.184.216.34");
    expect(canonicalizeIp("0177.0.0.1")).toBeUndefined();
    expect(canonicalizeIp("fe80::1%eth0")).toBeUndefined();
    expect(canonicalizeIp("example.com")).toBeUndefined();
  });

  test("isRestrictedIp rejects loopback, link-local/metadata, RFC1918, ULA, CGNAT, and tunnel ranges", () => {
    const blocked = [
      "0.0.0.0",
      "10.0.0.1",
      "10.255.255.254",
      "100.64.0.1",
      "100.127.255.254",
      "127.0.0.1",
      "127.255.255.254",
      "168.63.129.16",
      "169.254.169.254",
      "169.254.0.1",
      "172.16.0.1",
      "172.31.255.254",
      "192.168.0.1",
      "198.18.0.1",
      "224.0.0.1",
      "255.255.255.255",
      "::",
      "::1",
      "::ffff:127.0.0.1",
      "::ffff:7f00:1",
      "::ffff:169.254.169.254",
      "::ffff:a9fe:a9fe",
      "::ffff:10.0.0.5",
      "64:ff9b::169.254.169.254",
      "2001::1",
      "2002:7f00:1::1",
      "fc00::1",
      "fd12:3456::1",
      "fe80::1",
      "fec0::1",
      "ff02::1",
      "not-an-ip",
    ];
    for (const ip of blocked) {
      expect(isRestrictedIp(ip)).toBe(true);
    }

    const allowed = [
      "93.184.216.34",
      "1.1.1.1",
      "172.32.0.1",
      "100.128.0.1",
      "::ffff:93.184.216.34",
      "2606:2800:220:1:248:1893:25c8:1946",
    ];
    for (const ip of allowed) {
      expect(isRestrictedIp(ip)).toBe(false);
    }
  });

  test("CIDR entries parse and match resolved addresses and ports", () => {
    expect(parseHostEntry("10.0.0.0/8:992")).toEqual({
      host: "10.0.0.0",
      wildcard: false,
      cidrPrefix: 8,
      port: 992,
    });
    expect(parseHostEntry("[fd00::/8]:992")).toEqual({
      host: "fd00::",
      wildcard: false,
      cidrPrefix: 8,
      port: 992,
    });
    expect(parseHostEntry("10.0.0.0/33")).toBeUndefined();
    expect(parseHostEntry("example.com/24")).toBeUndefined();

    const entries = parseAllowedHosts("10.0.0.0/8:992, [fd00::/8]:992");
    expect(
      hostAllowed(entries, {
        protocol: "tn5250",
        host: "ibmi.internal",
        port: 992,
        resolvedAddresses: ["10.20.30.40"],
      }),
    ).toBe(true);
    expect(
      hostAllowed(entries, {
        protocol: "tn5250",
        host: "ibmi.internal",
        port: 23,
        resolvedAddresses: ["10.20.30.40"],
      }),
    ).toBe(false);
    expect(
      hostAllowed(entries, {
        protocol: "tn5250",
        host: "ibmi.internal",
        port: 992,
        resolvedAddresses: ["10.20.30.40", "192.168.1.1"],
      }),
    ).toBe(false);
  });

  test("backend blocks hostnames that resolve to restricted IPs even when checkHost allows the hostname", async () => {
    const restrictedIps = [
      "127.0.0.1",
      "169.254.169.254",
      "10.0.0.5",
      "100.64.1.2",
      "172.16.5.4",
      "192.168.1.10",
      "fd00::1",
      "fe80::1",
      "::ffff:169.254.169.254",
    ];
    for (const ip of restrictedIps) {
      let opened = false;
      const backend = new TerminalDeskBackend({
        lookup: () =>
          Promise.resolve([{ address: ip, family: ip.includes(":") ? 6 : 4 }]),
        hostCheck: ownerHostCheck("mainframe.example.com"),
        openers: {
          tn3270: () => {
            opened = true;
            return Promise.resolve(new FakeSession("tn3270", [signOn()]));
          },
          tn5250: () => Promise.reject(new Error("unused")),
          ssh: () => Promise.reject(new Error("unused")),
          telnet: () => Promise.reject(new Error("unused")),
        },
      });
      const res = await backend.act({
        sessionKey: "job-1",
        action: { type: "terminal.connect", connectionRef: REF },
        context: ctxFor(TN3270, { checkHost: () => true }),
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("URL_BLOCKED");
        expect(res.error.detail?.reason).toBe("RESTRICTED_IP");
      }
      expect(opened).toBe(false);
    }
  });

  test("backend rejects mixed DNS responses containing any restricted IP", async () => {
    const backend = new TerminalDeskBackend({
      lookup: () =>
        Promise.resolve([
          { address: TEST_PUBLIC_IP, family: 4 },
          { address: "169.254.169.254", family: 4 },
        ]),
      openers: {
        tn3270: () => Promise.resolve(new FakeSession("tn3270", [signOn()])),
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.reject(new Error("unused")),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    const res = await backend.act({
      sessionKey: "job-1",
      action: { type: "terminal.connect", connectionRef: REF },
      context: ctxFor(TN3270),
    });
    expect(!res.ok && res.error.code).toBe("URL_BLOCKED");
  });

  test("explicit IP/CIDR in owner allowlist permits private IP and pins destination to opener", async () => {
    let seenHost: TerminalHost | undefined;
    let seenDest: ResolvedDestination | undefined;
    const backend = new TerminalDeskBackend({
      lookup: () => Promise.resolve([{ address: "10.20.30.40", family: 4 }]),
      hostCheck: ownerHostCheck("10.20.0.0/16:992"),
      openers: {
        tn3270: (_settings, _timeoutMs, _signal, destination) => {
          seenDest = destination;
          return Promise.resolve(new FakeSession("tn3270", [signOn()]));
        },
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.reject(new Error("unused")),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    const res = await backend.act({
      sessionKey: "job-1",
      action: { type: "terminal.connect", connectionRef: REF },
      context: ctxFor(TN3270, {
        checkHost: (host) => {
          seenHost = host;
          return true;
        },
      }),
    });
    expect(res.ok).toBe(true);
    expect(seenHost?.resolvedAddress).toBe("10.20.30.40");
    expect(seenHost?.resolvedAddresses).toEqual(["10.20.30.40"]);
    expect(seenDest).toEqual({
      address: "10.20.30.40",
      addresses: ["10.20.30.40"],
      allowPrivate: true,
    });
  });

  test("openStream pins resolved IP while preserving TLS SNI and rejects restricted IPs by default", async () => {
    await expect(
      openStream({
        settings: { protocol: "tn5250", host: "169.254.169.254", port: 992 },
        timeoutMs: 1_000,
      }),
    ).rejects.toMatchObject({
      code: "URL_BLOCKED",
      detail: { reason: "RESTRICTED_IP" },
    });

    let dialed: { host?: string; servername?: string } | undefined;
    const fake = new FakeSocket({ secure: true });
    const socket = await openStream({
      settings: { protocol: "tn5250", host: "ibmi.example.com", port: 992 },
      timeoutMs: 2_000,
      lookup: testLookup,
      connectTls: ((opts: { host?: string; servername?: string }) => {
        dialed = opts;
        return fake.asSocket();
      }) as unknown as NonNullable<
        Parameters<typeof openStream>[0]["connectTls"]
      >,
    });
    expect(dialed?.host).toBe(TEST_PUBLIC_IP);
    expect(dialed?.servername).toBe("ibmi.example.com");
    socket.destroy();
  });

  test("openSsh pins resolved IP and rejects restricted IPs by default", async () => {
    await expect(
      openSsh({
        host: "127.0.0.1",
        port: 22,
        hostKeyFingerprint: FINGERPRINT,
        credential: { username: "robot", password: "pw" },
        term: "xterm",
        cols: 80,
        rows: 24,
        timeoutMs: 1_000,
      }),
    ).rejects.toMatchObject({
      code: "URL_BLOCKED",
      detail: { reason: "RESTRICTED_IP" },
    });

    const socket = new FakeSocket({ silent: true });
    let connectedHost: string | undefined;
    const fakeClient = new EventEmitter() as EventEmitter & {
      connect: (cfg: { host: string }) => void;
      destroy: () => void;
      end: () => void;
      shell: () => void;
    };
    fakeClient.connect = (cfg) => {
      connectedHost = cfg.host;
      setTimeout(() => fakeClient.emit("error", new Error("stop")), 0);
    };
    fakeClient.destroy = () => {};
    fakeClient.end = () => {};
    fakeClient.shell = () => {};

    await expect(
      openSsh({
        host: "ssh.example.com",
        port: 22,
        hostKeyFingerprint: FINGERPRINT,
        credential: { username: "robot", password: "pw" },
        term: "xterm",
        cols: 80,
        rows: 24,
        timeoutMs: 2_000,
        lookup: testLookup,
        createClient: () => fakeClient as unknown as Client,
        createSocket: () => socket.asSocket(),
      }),
    ).rejects.toMatchObject({ code: "TERMINAL_CONNECT_FAILED" });
    expect(connectedHost).toBe(TEST_PUBLIC_IP);
    // The socket handed to ssh2 dialed the pinned address too, and was closed with the failure.
    expect(socket.dialed).toEqual({ host: TEST_PUBLIC_IP, port: 22 });
    expect(socket.destroyed).toBe(true);
  });

  test("s3270 pins IP with -accepthostname and blocks DNS rebinding before probe", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "pinned");
    const sha = createHash("sha256").update("pinned").digest("hex");

    // 1. Default TLS without tls.serverName sets -accepthostname to original hostname and dials pinned IP.
    let seenArgs: readonly string[] = [];
    const commands: string[] = [];
    const session = await S3270Session.open(
      {
        binaryPath: binary,
        binarySha256: sha,
        settings: TN3270,
        workDir,
        lookup: testLookup,
        spawnProcess: makeFakeS3270(
          (line) => {
            commands.push(line);
            return ["U F U C(93.184.216.34) I 2 24 80 0 0 0x0 0.000", "ok"];
          },
          (args) => {
            seenArgs = args;
          },
        ),
      },
      2_000,
    );
    expect(seenArgs).toContain("-accepthostname");
    expect(seenArgs[seenArgs.indexOf("-accepthostname") + 1]).toBe(
      "mainframe.example.com",
    );
    expect(commands[0]).toBe(`Connect(L:${TEST_PUBLIC_IP}:992)`);
    await session.close();

    // 2. DNS rebinding between initial connect and fallback probe is blocked before probing.
    let lookups = 0;
    let probed = false;
    await expect(
      S3270Session.open(
        {
          binaryPath: binary,
          binarySha256: sha,
          settings: TN3270,
          workDir,
          lookup: () => {
            lookups++;
            // Initial resolve + pre-connect re-check return public IP; before probe it rebinds to metadata IP.
            return Promise.resolve([
              {
                address: lookups <= 2 ? TEST_PUBLIC_IP : "169.254.169.254",
                family: 4,
              },
            ]);
          },
          tcpReachable: () => {
            probed = true;
            return Promise.resolve(true);
          },
          spawnProcess: makeFakeS3270(() => [
            "data: Connection failed:",
            "L U U N N 2 24 80 0 0 0x0 0.000",
            "error",
          ]),
        },
        2_000,
      ),
    ).rejects.toMatchObject({
      code: "URL_BLOCKED",
      detail: { reason: "RESTRICTED_IP" },
    });
    expect(probed).toBe(false);
  });

  test("resolveDestination enforces invalid port and DNS lookup failure", async () => {
    await expect(
      resolveDestination({ host: "example.com", port: 0, timeoutMs: 1_000 }),
    ).rejects.toMatchObject({ code: "UNSUPPORTED_ON_DESK" });
    await expect(
      resolveDestination({
        host: "missing.example.com",
        port: 992,
        timeoutMs: 1_000,
        lookup: () => Promise.reject(new Error("ENOTFOUND")),
      }),
    ).rejects.toMatchObject({
      code: "TERMINAL_CONNECT_FAILED",
      detail: { reason: "dns_lookup_failed" },
    });
  });
});

describe("H3: secretFill TOCTOU protection across live screen changes", () => {
  const passwordStep = {
    type: "terminal.secret_fill",
    target: { by: "terminal", field: { afterLabel: "CANARY ===>" } },
    secretRef: SECRET_REF,
    expectedScreen: { equals: "SIGN ON TO TSO" },
  };

  test("fails closed when screen advances during resolveSecret (never calls typeText)", async () => {
    const session = new FakeSession("tn3270", [signOn(), menu()]);
    const backend = new TerminalDeskBackend({
      lookup: testLookup,
      openers: {
        tn3270: () => Promise.resolve(session),
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.reject(new Error("unused")),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    await backend.act({
      sessionKey: "job-1",
      action: { type: "terminal.connect", connectionRef: REF },
      context: ctxFor(TN3270),
    });

    const result = await backend.act({
      sessionKey: "job-1",
      action: passwordStep,
      context: ctxFor(TN3270, {
        resolveSecret: async () => {
          session.advance();
          return CANARY;
        },
      }),
    });
    expect(!result.ok && result.error.code).toBe(
      "TERMINAL_SECRET_FIELD_MISMATCH",
    );
    expect(!result.ok && result.error.detail?.reason).toBe("SCREEN_CHANGED");
    expect(session.calls.some((c) => c.startsWith("type"))).toBe(false);
    expect(session.calls.some((c) => c.startsWith("move"))).toBe(false);
    expect(session.calls).not.toContain("erase");
  });

  test("fails closed when target field becomes displayed or protected during resolveSecret", async () => {
    const session = new FakeSession("tn3270", [signOn()]);
    const backend = new TerminalDeskBackend({
      lookup: testLookup,
      openers: {
        tn3270: () => Promise.resolve(session),
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.reject(new Error("unused")),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    await backend.act({
      sessionKey: "job-1",
      action: { type: "terminal.connect", connectionRef: REF },
      context: ctxFor(TN3270),
    });

    const result = await backend.act({
      sessionKey: "job-1",
      action: passwordStep,
      context: ctxFor(TN3270, {
        resolveSecret: async () => {
          // Even without bumping revision, changing field visibility must fail closed.
          session.mutate((s) => {
            const pw = s.fields.find((f) => f.row === 3 && f.col === 15);
            if (pw) pw.hidden = false;
          }, false);
          return CANARY;
        },
      }),
    });
    expect(!result.ok && result.error.code).toBe(
      "TERMINAL_SECRET_FIELD_MISMATCH",
    );
    expect(!result.ok && result.error.detail?.reason).toBe("SCREEN_CHANGED");
    expect(session.calls.some((c) => c.startsWith("type"))).toBe(false);
  });

  test("fails closed when cursor moves on VT screen during resolveSecret", async () => {
    const vt = new FakeSession("ssh", [
      screen(["login: robot", "Password: "], [], {
        cursor: { row: 2, col: 11 },
      }),
    ]);
    const backend = new TerminalDeskBackend({
      lookup: testLookup,
      allowPrivateAddresses: true,
      openers: {
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.resolve(vt),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    const sshSettings: RobotCredentialTerminal = {
      protocol: "ssh",
      host: "127.0.0.1",
      port: 22,
      hostKeyFingerprint: FINGERPRINT,
    };
    const sshCtx = {
      resolveConnection: () =>
        Promise.resolve({
          settings: sshSettings,
          username: "robot",
          credentialSecretRef: SECRET_REF,
        }),
      resolveSecret: () => Promise.resolve(CANARY),
    };
    await backend.act({
      sessionKey: "vt-1",
      action: { type: "terminal.connect", connectionRef: REF },
      context: sshCtx,
    });
    const res = await backend.act({
      sessionKey: "vt-1",
      action: {
        type: "terminal.secret_fill",
        target: { by: "terminal", text: { equals: "Password:" } },
        secretRef: SECRET_REF,
        expectedScreen: { equals: "Password:" },
      },
      context: {
        ...sshCtx,
        resolveSecret: async () => {
          vt.mutate((s) => {
            s.cursor = { row: 1, col: 1 };
          }, false);
          return CANARY;
        },
      },
    });
    expect(!res.ok && res.error.code).toBe("TERMINAL_SECRET_FIELD_MISMATCH");
    expect(vt.calls.some((c) => c.startsWith("type"))).toBe(false);
  });

  test("fails closed when cursor moves between moveCursor/erase and typeText", async () => {
    const session = new FakeSession("tn3270", [signOn()]);
    const origErase = session.eraseToEndOfField.bind(session);
    session.eraseToEndOfField = async () => {
      await origErase();
      // Host repositions cursor to displayed USERID field right after erase.
      session.mutate((s) => {
        s.cursor = { row: 2, col: 15 };
      }, false);
    };
    const backend = new TerminalDeskBackend({
      lookup: testLookup,
      openers: {
        tn3270: () => Promise.resolve(session),
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.reject(new Error("unused")),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    await backend.act({
      sessionKey: "job-1",
      action: { type: "terminal.connect", connectionRef: REF },
      context: ctxFor(TN3270),
    });
    const res = await backend.act({
      sessionKey: "job-1",
      action: passwordStep,
      context: ctxFor(TN3270),
    });
    expect(!res.ok && res.error.code).toBe("TERMINAL_SECRET_FIELD_MISMATCH");
    expect(session.calls.some((c) => c.startsWith("type"))).toBe(false);
  });

  test("Tn5250Session.secretWrite fails atomically if a host record arrives before write", async () => {
    const cp037 = codePageOf("cp037")!;
    const ebcdic = (t: string) => [...t].map((c) => cp037.toByte(c)!);
    let socket: FakeSocket | undefined;
    const sendRec = (s: FakeSocket, data: number[]) =>
      s.receive(
        telnetEncode(
          Uint8Array.from([
            ...recordHeader(data.length, OPCODE.putGet),
            ...data,
          ]),
          true,
        ),
      );
    const signOn5250 = [
      0x04,
      0x40,
      0x04,
      0x11,
      0x00,
      0x00,
      0x11,
      1,
      1,
      ...ebcdic("Sign On"),
      0x11,
      6,
      1,
      ...ebcdic("Password"),
      0x11,
      6,
      9,
      0x1d,
      0x40,
      0x00,
      0x27,
      0x00,
      15,
      0x04,
      0x52,
      0x00,
      0x00,
    ];
    const session = await Tn5250Session.open({
      settings: {
        protocol: "tn5250",
        host: "ibmi.example.com",
        port: 23,
        allowPlaintext: true,
      },
      timeoutMs: 2_000,
      resolvedAddress: TEST_PUBLIC_IP,
      connectTcp: () => {
        socket = new FakeSocket();
        setTimeout(() => socket && sendRec(socket, signOn5250), 5);
        return socket.asSocket();
      },
    });

    const snap = await session.snapshot();
    const pwField = snap.fields.find((f) => f.hidden)!;
    // Happy path: atomic secretWrite succeeds when screen revision and hidden field are unchanged.
    await session.secretWrite(
      {
        expectedScreen: { equals: "Sign On" },
        target: { by: "terminal", field: { afterLabel: "Password" } },
        expectedRevision: snap.revision,
        cursor: { row: pwField.row, col: pwField.col },
        formatted: true,
        field: pwField,
        at: { row: pwField.row, col: pwField.col },
      },
      CANARY,
    );
    // Simulate a host screen update arriving before a second secretWrite executes.
    sendRec(socket!, [
      0x04,
      0x40,
      0x04,
      0x11,
      0x00,
      0x00,
      0x11,
      1,
      1,
      ...ebcdic("Sign On"),
      0x11,
      6,
      1,
      ...ebcdic("Password"),
      0x11,
      6,
      9,
      0x1d,
      0x40,
      0x00,
      0x24, // Now DISPLAYED (not hidden)!
      0x00,
      15,
      0x04,
      0x52,
      0x00,
      0x00,
    ]);
    await expect(
      session.secretWrite(
        {
          expectedScreen: { equals: "Sign On" },
          target: { by: "terminal", field: { afterLabel: "Password" } },
          expectedRevision: snap.revision,
          cursor: { row: pwField.row, col: pwField.col },
          formatted: true,
          field: pwField,
          at: { row: pwField.row, col: pwField.col },
        },
        CANARY,
      ),
    ).rejects.toMatchObject({
      code: "TERMINAL_SECRET_FIELD_MISMATCH",
      detail: { reason: "SCREEN_CHANGED" },
    });
    await session.close();
  });

  test("S3270Session.secretWrite refuses to send String() if live ReadBuffer shows cursor or field changed", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "pinned");
    const sha = createHash("sha256").update("pinned").digest("hex");
    const commands: string[] = [];
    let readCount = 0;
    const session = await S3270Session.open(
      {
        binaryPath: binary,
        binarySha256: sha,
        settings: TN3270,
        workDir,
        lookup: testLookup,
        spawnProcess: makeFakeS3270((line) => {
          commands.push(line);
          if (line.startsWith("ReadBuffer")) {
            readCount++;
            // First two ReadBuffers show hidden field; third (second secretWrite) flips to displayed (c0=40).
            const attr = readCount <= 2 ? "c0=4c" : "c0=40";
            return [
              `data: SF(c0=e0) 50 57 3a SF(${attr}) 20 20 20 20 20 20 20 20 SF(c0=e0)`,
              "U F U C(93.184.216.34) I 2 24 80 0 5 0x0 0.000",
              "ok",
            ];
          }
          return ["U F U C(93.184.216.34) I 2 24 80 0 5 0x0 0.000", "ok"];
        }),
      },
      2_000,
    );
    const snap = await session.snapshot();
    const pwField = snap.fields.find((f) => f.hidden)!;
    // Happy path: secretWrite verifies live ReadBuffer and sends String() when unchanged.
    await session.secretWrite(
      {
        expectedScreen: { equals: "PW:" },
        target: {
          by: "terminal",
          field: { at: { row: pwField.row, col: pwField.col } },
        },
        cursor: { row: pwField.row, col: pwField.col },
        formatted: true,
        field: pwField,
        at: { row: pwField.row, col: pwField.col },
      },
      "Secret1",
    );
    expect(commands).toContain(`String(${quoteS3270("Secret1")})`);
    commands.length = 0;

    // Now simulate the host flipping the field to displayed on the live ReadBuffer.
    await expect(
      session.secretWrite(
        {
          expectedScreen: { equals: "PW:" },
          target: {
            by: "terminal",
            field: { at: { row: pwField.row, col: pwField.col } },
          },
          cursor: { row: pwField.row, col: pwField.col },
          formatted: true,
          field: pwField,
          at: { row: pwField.row, col: pwField.col },
        },
        "Secret1",
      ),
    ).rejects.toMatchObject({
      code: "TERMINAL_SECRET_FIELD_MISMATCH",
      detail: { reason: "SCREEN_CHANGED" },
    });
    expect(commands.some((c) => c.startsWith("String("))).toBe(false);
    await session.close();
  });

  test("VtSession.secretWrite rejects when host updates screen before write", async () => {
    const written: string[] = [];
    let onData: (text: string) => void = () => {};
    let onClose: () => void = () => {};
    const channel: VtChannel = {
      write: (d) => void written.push(d),
      onData: (fn) => {
        onData = fn;
      },
      onClose: (fn) => {
        onClose = fn;
      },
      close: () => onClose(),
    };
    const vt = new VtSession({ protocol: "ssh", channel });
    onData("Password: ");
    await vt.waitForUpdate(200);
    const snap = await vt.snapshot();
    // Happy path: succeeds when revision, marker, and cursor match.
    await vt.secretWrite(
      {
        expectedScreen: { equals: "Password:" },
        target: { by: "terminal", text: { equals: "Password:" } },
        expectedRevision: snap.revision,
        cursor: snap.cursor,
        formatted: false,
      },
      CANARY,
    );
    expect(written).toEqual([CANARY]);
    written.length = 0;
    onData("\r\n$ ");
    await vt.waitForUpdate(200);
    await expect(
      vt.secretWrite(
        {
          expectedScreen: { equals: "Password:" },
          target: { by: "terminal", text: { equals: "Password:" } },
          expectedRevision: snap.revision,
          cursor: snap.cursor,
          formatted: false,
        },
        CANARY,
      ),
    ).rejects.toMatchObject({
      code: "TERMINAL_SECRET_FIELD_MISMATCH",
      detail: { reason: "SCREEN_CHANGED" },
    });
    expect(written).toEqual([]);
    await vt.close();
  });
});

describe("M1: partial/clipped secret masking, bounded retention, and buffer zeroing", () => {
  test("maskSecrets masks partial prefixes, clipped suffixes, middle fragments, and 1-char anchored echoes", () => {
    // Incomplete prefix echo (4+ chars)
    expect(maskSecrets(["Welcome", "Password: Canary-p  "], [CANARY])).toEqual([
      "Welcome",
      "Password: ********  ",
    ]);
    // Short 3-char incomplete prefix at end of line / before spaces
    expect(maskSecrets(["Welcome", "Password: Can       "], [CANARY])).toEqual([
      "Welcome",
      "Password: ***       ",
    ]);
    // Clipped suffix / overwritten beginning
    expect(maskSecrets(["Password: xxxx-pw-9271"], [CANARY])).toEqual([
      "Password: xxxx********",
    ]);
    // Middle fragment
    expect(maskSecrets(["...nary-pw..."], [CANARY])).toEqual(["...*******..."]);
    // 1-2 char anchored partial echo right at VT entry position
    expect(
      maskSecrets(
        ["Welcome             ", "Password: Ca        "],
        [CANARY],
        [{ row: 2, col: 11, secretIndex: 0 }],
      ),
    ).toEqual(["Welcome             ", "Password: **        "]);
  });

  test("backend caps retained secrets, expires them by TTL, and zeroes buffers on eviction/close", async () => {
    const session = new FakeSession("ssh", [
      screen(["login: robot", "Password: "], [], {
        cursor: { row: 2, col: 11 },
      }),
    ]);
    session.echo = true;
    const backend = new TerminalDeskBackend({
      lookup: testLookup,
      allowPrivateAddresses: true,
      maxRetainedSecrets: 2,
      secretRetentionMs: 50,
      openers: {
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.resolve(session),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    const sshSettings: RobotCredentialTerminal = {
      protocol: "ssh",
      host: "127.0.0.1",
      port: 22,
      hostKeyFingerprint: FINGERPRINT,
    };
    const secrets = [
      "FirstSecret-1111",
      "SecondSecret-2222",
      "ThirdSecret-3333",
    ];
    let idx = 0;
    const sshCtx: TerminalActContext = {
      resolveConnection: () =>
        Promise.resolve({
          settings: sshSettings,
          username: "robot",
          credentialSecretRef: SECRET_REF,
        }),
      resolveSecret: () => Promise.resolve(secrets[idx++] ?? CANARY),
    };
    await backend.act({
      sessionKey: "m1-1",
      action: { type: "terminal.connect", connectionRef: REF },
      context: { ...sshCtx, resolveSecret: () => Promise.resolve("login-pw") },
    });
    idx = 0;

    // Fill 3 secrets with cap = 2: first secret is evicted and its buffer zeroed.
    for (let i = 0; i < 3; i++) {
      session.mutate((s) => {
        s.lines[1] = "Password: ".padEnd(s.cols, " ");
        s.cursor = { row: 2, col: 11 };
      }, false);
      const res = await backend.act({
        sessionKey: "m1-1",
        action: {
          type: "terminal.secret_fill",
          target: { by: "terminal", text: { equals: "Password:" } },
          secretRef: SECRET_REF,
          expectedScreen: { equals: "Password:" },
        },
        context: sshCtx,
      });
      expect(res.ok).toBe(true);
    }

    // Put a partial echo of the 3rd secret on screen; it must be masked while within TTL.
    session.mutate((s) => {
      s.lines[1] = "Password: ThirdSec".padEnd(s.cols, " ");
    }, false);
    const maskedRead = await backend.act({
      sessionKey: "m1-1",
      action: { type: "terminal.read" },
      context: sshCtx,
    });
    expect(maskedRead.ok).toBe(true);
    expect(JSON.stringify(maskedRead)).not.toContain("ThirdSec");
    expect(maskedRead.ok && maskedRead.screen?.text).toContain("********");

    // Inspect internal retained buffers directly to verify cap and zeroing on TTL + close.
    const sessionsMap = Reflect.get(backend, "sessions") as Map<
      string,
      { secrets: Array<{ bytes: Uint8Array }> }
    >;
    const entry = sessionsMap.get("m1-1");
    expect(entry?.secrets.length).toBe(2);
    const retainedBuffers = entry?.secrets.map((r) => r.bytes) ?? [];

    // Wait for TTL expiry -> next read prunes & zeroes expired buffers.
    await tick(70);
    await backend.act({
      sessionKey: "m1-1",
      action: { type: "terminal.read" },
      context: sshCtx,
    });
    expect(entry?.secrets.length).toBe(0);
    for (const buf of retainedBuffers) {
      expect(buf.every((b) => b === 0)).toBe(true);
    }

    // Re-add one secret and disconnect -> buffer is zeroed on close.
    session.mutate((s) => {
      s.lines[1] = "Password: ".padEnd(s.cols, " ");
      s.cursor = { row: 2, col: 11 };
    }, false);
    await backend.act({
      sessionKey: "m1-1",
      action: {
        type: "terminal.secret_fill",
        target: { by: "terminal", text: { equals: "Password:" } },
        secretRef: SECRET_REF,
        expectedScreen: { equals: "Password:" },
      },
      context: {
        ...sshCtx,
        resolveSecret: () => Promise.resolve("CloseZero-9999"),
      },
    });
    const activeBuf = entry?.secrets[0]?.bytes;
    expect(activeBuf).toBeDefined();
    expect(activeBuf?.some((b) => b !== 0)).toBe(true);
    await backend.act({
      sessionKey: "m1-1",
      action: { type: "terminal.disconnect" },
      context: sshCtx,
    });
    expect(activeBuf?.every((b) => b === 0)).toBe(true);
  });
});

describe("M2: TN5250 atomic rollback and field bounds/overlap validation", () => {
  const cp037 = codePageOf("cp037")!;
  const ebcdic = (text: string) => [...text].map((c) => cp037.toByte(c)!);
  const wtd = (...orders: number[]) => [0x04, 0x11, 0x00, 0x00, ...orders];
  const sba = (row: number, col: number) => [0x11, row, col];
  const inputField = (attr: number, len: number) => [
    0x1d,
    0x40,
    0x00,
    attr,
    (len >> 8) & 0xff,
    len & 0xff,
  ];

  test("malformed record rolls back Clear Unit, text writes, and SF mutations atomically", () => {
    const display = new Display5250(24, 80);
    display.applyRecord(
      Uint8Array.from([
        0x04,
        0x40,
        ...wtd(
          ...sba(1, 1),
          ...ebcdic("GOOD SCREEN"),
          ...sba(5, 9),
          ...inputField(0x27, 10),
        ),
        0x04,
        0x52,
        0x00,
        0x00,
      ]),
    );
    const beforeLines = display.lines(cp037);
    const beforeFields = structuredClone(display.fields);
    const beforeCursor = display.cursor;
    const beforePending = display.pendingRead;

    // Record clears unit, paints new text, adds a field, then hits an invalid order 0x05.
    expect(() =>
      display.applyRecord(
        Uint8Array.from([
          0x04,
          0x40,
          ...wtd(
            ...sba(1, 1),
            ...ebcdic("CORRUPT"),
            ...sba(2, 5),
            ...inputField(0x24, 5),
            0x05,
          ),
        ]),
      ),
    ).toThrow(StreamError);

    expect(display.lines(cp037)).toEqual(beforeLines);
    expect(display.fields).toEqual(beforeFields);
    expect(display.cursor).toBe(beforeCursor);
    expect(display.pendingRead).toBe(beforePending);
  });

  test("rejects OOB/wrapping SF fields and overlapping SF fields with full rollback", () => {
    const display = new Display5250(24, 80);
    display.applyRecord(
      Uint8Array.from([
        0x04,
        0x40,
        ...wtd(...sba(5, 10), ...inputField(0x27, 10)),
      ]),
    );
    const beforeFields = structuredClone(display.fields);

    // 1. Wrapping past end of buffer (at row 24, col 80).
    expect(() =>
      display.applyRecord(
        Uint8Array.from(wtd(...sba(24, 80), ...inputField(0x24, 5))),
      ),
    ).toThrow(StreamError);
    // 2. Extending past end of buffer (row 24, col 75, length 10).
    expect(() =>
      display.applyRecord(
        Uint8Array.from(wtd(...sba(24, 75), ...inputField(0x24, 10))),
      ),
    ).toThrow(StreamError);
    // 3. Overlapping existing field data (existing field covers attr col 10, data cols 11..20).
    expect(() =>
      display.applyRecord(
        Uint8Array.from(wtd(...sba(5, 15), ...inputField(0x24, 5))),
      ),
    ).toThrow(StreamError);
    // 4. New field whose data overlaps existing field's attribute byte at col 10.
    expect(() =>
      display.applyRecord(
        Uint8Array.from(wtd(...sba(5, 5), ...inputField(0x24, 6))),
      ),
    ).toThrow(StreamError);

    expect(display.fields).toEqual(beforeFields);
  });

  test("Restore Screen rejects overlapping, OOB, start=0, or invalid-attribute fields with rollback", () => {
    const display = new Display5250(24, 80);
    display.applyRecord(
      Uint8Array.from([
        0x04,
        0x40,
        ...wtd(
          ...sba(1, 1),
          ...ebcdic("KEEP ME"),
          ...sba(5, 9),
          ...inputField(0x27, 10),
        ),
      ]),
    );
    const saved = display.saveBytes();
    // Corrupt saved field start to 0 (no room for attribute byte).
    const startZero = Uint8Array.from(saved);
    const fieldsHeaderOffset = 8 + 24 * 80;
    startZero[fieldsHeaderOffset + 1] = 0;
    startZero[fieldsHeaderOffset + 2] = 0;
    expect(() => display.applyRecord(startZero)).toThrow(StreamError);

    // Build a saved screen with two overlapping fields.
    const twoFields = [
      0x04,
      0x12,
      0x54,
      0x35,
      24,
      80,
      0x00,
      0x00,
      ...new Array<number>(24 * 80).fill(0),
      2,
      // Field 1: start=10, length=10 (attr=9, data=10..19)
      0,
      10,
      0,
      10,
      1,
      0x40,
      0x00,
      0x27,
      0,
      // Field 2: start=15, length=5 (overlaps Field 1!)
      0,
      15,
      0,
      5,
      1,
      0x40,
      0x00,
      0x24,
      0,
    ];
    expect(() => display.applyRecord(Uint8Array.from(twoFields))).toThrow(
      StreamError,
    );
    // Original screen state remained intact after both failed restores.
    expect(display.lines(cp037)[0]?.startsWith("KEEP ME")).toBe(true);
  });
});

describe("M4: session caps, queue caps, connect deadline, queued cancellation, and disconnect bypass", () => {
  test("enforces maxSessions globally while allowing replacement of an existing key", async () => {
    const backend = new TerminalDeskBackend({
      lookup: testLookup,
      maxSessions: 2,
      openers: {
        tn3270: () => Promise.resolve(new FakeSession("tn3270", [signOn()])),
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.reject(new Error("unused")),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    expect(
      (
        await backend.act({
          sessionKey: "s1",
          action: { type: "terminal.connect", connectionRef: REF },
          context: ctxFor(TN3270),
        })
      ).ok,
    ).toBe(true);
    expect(
      (
        await backend.act({
          sessionKey: "s2",
          action: { type: "terminal.connect", connectionRef: REF },
          context: ctxFor(TN3270),
        })
      ).ok,
    ).toBe(true);

    // 3rd distinct session key is rejected.
    const third = await backend.act({
      sessionKey: "s3",
      action: { type: "terminal.connect", connectionRef: REF },
      context: ctxFor(TN3270),
    });
    expect(!third.ok && third.error.code).toBe("DESK_UNAVAILABLE");
    expect(!third.ok && third.error.detail?.reason).toBe("max_sessions");

    // Replacing existing session key s1 is still allowed.
    expect(
      (
        await backend.act({
          sessionKey: "s1",
          action: { type: "terminal.connect", connectionRef: REF },
          context: ctxFor(TN3270),
        })
      ).ok,
    ).toBe(true);
    expect(backend.openSessions).toBe(2);
    await backend.stop();
  });

  test("enforces per-session and global action queue caps", async () => {
    const session = new FakeSession("tn3270", [signOn()]);
    const backend = new TerminalDeskBackend({
      lookup: testLookup,
      maxQueuedActions: 2,
      openers: {
        tn3270: () => Promise.resolve(session),
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.reject(new Error("unused")),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    await backend.act({
      sessionKey: "q1",
      action: { type: "terminal.connect", connectionRef: REF },
      context: ctxFor(TN3270),
    });

    const p1 = backend.act({
      sessionKey: "q1",
      action: {
        type: "terminal.wait",
        text: { equals: "NEVER" },
        timeoutMs: 5_000,
      },
      context: ctxFor(TN3270),
    });
    const p2 = backend.act({
      sessionKey: "q1",
      action: { type: "terminal.read" },
      context: ctxFor(TN3270),
    });
    const p3 = await backend.act({
      sessionKey: "q1",
      action: { type: "terminal.read" },
      context: ctxFor(TN3270),
    });
    expect(!p3.ok && p3.error.code).toBe("DESK_UNAVAILABLE");
    expect(!p3.ok && p3.error.detail?.reason).toBe("queue_full");

    await backend.stop();
    await Promise.all([p1, p2]);
  });

  test("connect deadline covers checkHost and resolveConnection hooks", async () => {
    const backend = new TerminalDeskBackend({
      lookup: testLookup,
      openers: {
        tn3270: () => Promise.resolve(new FakeSession("tn3270", [signOn()])),
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.reject(new Error("unused")),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    const started = Date.now();
    const res = await backend.act({
      sessionKey: "hook-timeout",
      action: {
        type: "terminal.connect",
        connectionRef: REF,
        timeoutMs: 1_000,
      },
      context: ctxFor(TN3270, {
        // Host approval hook hangs indefinitely; connect deadline must still fire.
        checkHost: () => new Promise<boolean>(() => {}),
      }),
    });
    expect(Date.now() - started).toBeLessThan(3_000);
    expect(!res.ok && res.error.code).toBe("TERMINAL_CONNECT_FAILED");
    expect(!res.ok && res.error.detail?.reason).toBe("timeout");
    expect(backend.openSessions).toBe(0);
    expect(backend.openingSessions).toBe(0);
  });

  test("queued action cancellation closes session immediately and disconnect bypasses action queue", async () => {
    const session1 = new FakeSession("tn3270", [signOn()]);
    const session2 = new FakeSession("tn3270", [signOn()]);
    let n = 0;
    const backend = new TerminalDeskBackend({
      lookup: testLookup,
      openers: {
        tn3270: () => Promise.resolve(n++ === 0 ? session1 : session2),
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.reject(new Error("unused")),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });

    // 1. Queued action abort immediately closes session even while an earlier wait is active.
    await backend.act({
      sessionKey: "cancel-q",
      action: { type: "terminal.connect", connectionRef: REF },
      context: ctxFor(TN3270),
    });
    const wait1 = backend.act({
      sessionKey: "cancel-q",
      action: {
        type: "terminal.wait",
        text: { equals: "NEVER" },
        timeoutMs: 10_000,
      },
      context: ctxFor(TN3270),
    });
    const ctrl = new AbortController();
    const queuedRead = backend.act({
      sessionKey: "cancel-q",
      action: { type: "terminal.read" },
      context: ctxFor(TN3270, { signal: ctrl.signal }),
    });
    await tick(10);
    ctrl.abort();
    const [w1, r1] = await Promise.all([wait1, queuedRead]);
    expect(w1.ok).toBe(false);
    expect(!r1.ok && r1.error.detail?.reason).toBe("cancelled");
    expect(session1.closed).toBe(true);

    // 2. Disconnect bypasses a 10-second queued wait and completes promptly.
    await backend.act({
      sessionKey: "disc-bypass",
      action: { type: "terminal.connect", connectionRef: REF },
      context: ctxFor(TN3270),
    });
    const wait2 = backend.act({
      sessionKey: "disc-bypass",
      action: {
        type: "terminal.wait",
        text: { equals: "NEVER" },
        timeoutMs: 10_000,
      },
      context: ctxFor(TN3270),
    });
    await tick(10);
    const start = Date.now();
    const disc = await backend.act({
      sessionKey: "disc-bypass",
      action: { type: "terminal.disconnect" },
      context: ctxFor(TN3270),
    });
    expect(disc.ok).toBe(true);
    expect(Date.now() - start).toBeLessThan(1_000);
    expect(session2.closed).toBe(true);
    expect((await wait2).ok).toBe(false);
  });
});

describe("M7: s3270 stdout buffer limits and stdin/stdout error handling", () => {
  test("terminates session when unterminated stdout line exceeds maxLineBytes", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "pinned");
    const sha = createHash("sha256").update("pinned").digest("hex");
    let stdoutStream: PassThrough | undefined;
    const session = await S3270Session.open(
      {
        binaryPath: binary,
        binarySha256: sha,
        settings: TN3270,
        workDir,
        lookup: testLookup,
        maxLineBytes: 128,
        spawnProcess: makeFakeS3270(
          (line) =>
            line.startsWith("ReadBuffer")
              ? null
              : ["U F U C(93.184.216.34) I 2 24 80 0 0 0x0 0.000", "ok"],
          undefined,
          (child) => {
            stdoutStream = child.stdout;
          },
        ),
      },
      2_000,
    );
    const snapPromise = session.snapshot();
    await tick(0);
    stdoutStream?.write("A".repeat(256));
    await expect(snapPromise).rejects.toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { reason: "s3270_output_limit" },
    });
    expect(session.closed).toBe(true);
  });

  test("terminates session when response bytes or line count exceed caps", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "pinned");
    const sha = createHash("sha256").update("pinned").digest("hex");
    const session = await S3270Session.open(
      {
        binaryPath: binary,
        binarySha256: sha,
        settings: TN3270,
        workDir,
        lookup: testLookup,
        maxResponseLines: 4,
        spawnProcess: makeFakeS3270((line) => {
          if (line.startsWith("ReadBuffer")) {
            return [
              "data: 41",
              "data: 41",
              "data: 41",
              "data: 41",
              "data: 41",
              "U F U C(93.184.216.34) I 2 24 80 0 0 0x0 0.000",
              "ok",
            ];
          }
          return ["U F U C(93.184.216.34) I 2 24 80 0 0 0x0 0.000", "ok"];
        }),
      },
      2_000,
    );
    await expect(session.snapshot()).rejects.toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { reason: "s3270_output_limit" },
    });
    expect(session.closed).toBe(true);
  });

  test("rejects oversized screen dimensions from ReadBuffer", () => {
    const tooManyRows = Array.from({ length: MAX_S3270_ROWS + 1 }, () => "41");
    expect(() =>
      screenFromCells(parseReadBuffer(tooManyRows), { row: 1, col: 1 }),
    ).toThrow("larger than allowed");
  });

  test("handles broken-pipe stdin errors without uncaught exceptions", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "pinned");
    const sha = createHash("sha256").update("pinned").digest("hex");
    let stdinStream: PassThrough | undefined;
    const session = await S3270Session.open(
      {
        binaryPath: binary,
        binarySha256: sha,
        settings: TN3270,
        workDir,
        lookup: testLookup,
        spawnProcess: makeFakeS3270(
          (line) =>
            line.startsWith("ReadBuffer")
              ? null
              : ["U F U C(93.184.216.34) I 2 24 80 0 0 0x0 0.000", "ok"],
          undefined,
          (child) => {
            stdinStream = child.stdin;
          },
        ),
      },
      2_000,
    );
    const pending = session.snapshot();
    await tick(0);
    stdinStream?.emit(
      "error",
      Object.assign(new Error("write EPIPE"), { code: "EPIPE" }),
    );
    await expect(pending).rejects.toMatchObject({
      code: "DESK_UNAVAILABLE",
      detail: { reason: "s3270_pipe_error" },
    });
    expect(session.closed).toBe(true);
    // Repeated close is idempotent.
    await session.close();
  });
});

describe("M3 & L2: VT backpressure cap and diagnostic control sanitization", () => {
  test("VtSession closes when pending inbound bytes exceed maxPendingBytes", async () => {
    let onData: (text: string) => void = () => {};
    let onClose: () => void = () => {};
    let closed = false;
    const channel: VtChannel = {
      write: () => {},
      onData: (fn) => {
        onData = fn;
      },
      onClose: (fn) => {
        onClose = fn;
      },
      close: () => {
        closed = true;
        onClose();
      },
    };
    const vt = new VtSession({
      protocol: "ssh",
      channel,
      maxPendingBytes: 128,
    });
    onData("x".repeat(256));
    expect(vt.closed).toBe(true);
    expect(closed).toBe(true);
    await vt.close();
  });

  test("describeFailure strips C0, C1, ESC, and bidi control characters", () => {
    expect(
      describeFailure(new Error("bad\u001b[31m\u0007\u202e\nmsg\t!")),
    ).toBe("bad [31m msg !");
  });
});

describe("Review blockers & Codex re-audit regression tests", () => {
  test("Blocker 1 (M7): s3270 spawn error (ENOENT) rejects without deadlock, cleans up home dir, and frees maxSessions slot", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "pinned");
    const sha = createHash("sha256").update("pinned").digest("hex");

    const backend = new TerminalDeskBackend({
      lookup: testLookup,
      maxSessions: 1,
      openers: {
        tn3270: (settings, timeoutMs, signal, destination) =>
          S3270Session.open(
            {
              binaryPath: binary,
              binarySha256: sha,
              settings,
              workDir,
              ...(destination
                ? {
                    resolvedAddress: destination.address,
                    allowPrivateAddresses: destination.allowPrivate,
                  }
                : {}),
              spawnProcess: () => {
                const child = new EventEmitter() as EventEmitter & {
                  stdin: PassThrough;
                  stdout: PassThrough;
                  stderr: PassThrough;
                  exitCode: number | null;
                  signalCode: string | null;
                  kill: () => boolean;
                };
                child.stdin = new PassThrough();
                child.stdout = new PassThrough();
                child.stderr = new PassThrough();
                child.exitCode = null;
                child.signalCode = null;
                // Simulate a child that never emits exit (only ENOENT error).
                child.kill = () => false;
                setTimeout(
                  () =>
                    child.emit(
                      "error",
                      Object.assign(new Error("spawn s3270 ENOENT"), {
                        code: "ENOENT",
                      }),
                    ),
                  5,
                );
                return child as unknown as ChildProcessWithoutNullStreams;
              },
            },
            timeoutMs,
            signal,
          ),
        tn5250: () => Promise.resolve(new FakeSession("tn5250", [signOn()])),
        ssh: () => Promise.reject(new Error("unused")),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });

    const started = Date.now();
    const failed = await backend.act({
      sessionKey: "s1",
      action: {
        type: "terminal.connect",
        connectionRef: REF,
        timeoutMs: 2_000,
      },
      context: ctxFor(TN3270),
    });
    expect(failed.ok).toBe(false);
    expect(Date.now() - started).toBeLessThan(1_500);
    // Home temp dir must be cleaned up (only the binary file remains in workDir).
    expect(readdirSync(workDir)).toEqual(["s3270"]);
    expect(backend.openingSessions).toBe(0);
    expect(backend.openSessions).toBe(0);

    // maxSessions=1 slot must now be free for a new session.
    const next = await backend.act({
      sessionKey: "s2",
      action: { type: "terminal.connect", connectionRef: REF },
      context: ctxFor({
        protocol: "tn5250",
        host: "ibmi.example.com",
        port: 992,
      }),
    });
    expect(next.ok).toBe(true);
    await backend.stop();

    // Synchronous throw in spawnProcess also cleans up temp home dir.
    await expect(
      S3270Session.open(
        {
          binaryPath: binary,
          binarySha256: sha,
          settings: TN3270,
          workDir,
          lookup: testLookup,
          spawnProcess: () => {
            throw new Error("boom");
          },
        },
        1_000,
      ),
    ).rejects.toThrow("boom");
    expect(readdirSync(workDir)).toEqual(["s3270"]);
  });

  test("Blocker 2 (H2): policy layers intersect for restricted IPs (neither layer can widen the other)", async () => {
    const partner: RobotCredentialTerminal = {
      protocol: "tn3270",
      host: "rebind.partner.example",
      port: 992,
    };
    const rebindLookup = () =>
      Promise.resolve([{ address: "127.0.0.1", family: 4 }]);

    // Case 1: owner allows *.partner.example (no private IP), context tries to allow 127.0.0.1.
    const backend1 = new TerminalDeskBackend({
      lookup: rebindLookup,
      hostCheck: ownerHostCheck("*.partner.example"),
      openers: {
        tn3270: () => Promise.resolve(new FakeSession("tn3270", [signOn()])),
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.reject(new Error("unused")),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    const r1 = await backend1.act({
      sessionKey: "p1",
      action: { type: "terminal.connect", connectionRef: REF },
      context: ctxFor(partner, {
        checkHost: ownerHostCheck("127.0.0.1, *.partner.example"),
      }),
    });
    expect(!r1.ok && r1.error.code).toBe("URL_BLOCKED");
    expect(!r1.ok && r1.error.detail?.reason).toBe("RESTRICTED_IP");

    // Case 2: vice versa — owner allows 127.0.0.1, context only allows *.partner.example.
    const backend2 = new TerminalDeskBackend({
      lookup: rebindLookup,
      hostCheck: ownerHostCheck("127.0.0.1, *.partner.example"),
      openers: {
        tn3270: () => Promise.resolve(new FakeSession("tn3270", [signOn()])),
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.reject(new Error("unused")),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    const r2 = await backend2.act({
      sessionKey: "p2",
      action: { type: "terminal.connect", connectionRef: REF },
      context: ctxFor(partner, {
        checkHost: ownerHostCheck("*.partner.example"),
      }),
    });
    expect(!r2.ok && r2.error.code).toBe("URL_BLOCKED");
    expect(!r2.ok && r2.error.detail?.reason).toBe("RESTRICTED_IP");

    // Case 3: BOTH layers explicitly allow 127.0.0.1 -> permitted.
    const backend3 = new TerminalDeskBackend({
      lookup: rebindLookup,
      hostCheck: ownerHostCheck("127.0.0.1"),
      openers: {
        tn3270: () => Promise.resolve(new FakeSession("tn3270", [signOn()])),
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.reject(new Error("unused")),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    const r3 = await backend3.act({
      sessionKey: "p3",
      action: { type: "terminal.connect", connectionRef: REF },
      context: ctxFor(partner, {
        checkHost: ownerHostCheck("127.0.0.0/8"),
      }),
    });
    expect(r3.ok).toBe(true);
    await backend3.stop();

    // Nit: trailing dot on "any." is refused by isTlsServerName.
    expect(isTlsServerName("any.")).toBe(false);
    expect(isTlsServerName("ANY.")).toBe(false);

    // Codex M1: Azure WireServer 168.63.129.16 is blocked by default.
    const backend4 = new TerminalDeskBackend({
      lookup: () => Promise.resolve([{ address: "168.63.129.16", family: 4 }]),
      openers: {
        tn3270: () => Promise.resolve(new FakeSession("tn3270", [signOn()])),
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.reject(new Error("unused")),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    const r4 = await backend4.act({
      sessionKey: "azure-ws",
      action: { type: "terminal.connect", connectionRef: REF },
      context: ctxFor(TN3270),
    });
    expect(!r4.ok && r4.error.code).toBe("URL_BLOCKED");
    expect(!r4.ok && r4.error.detail?.reason).toBe("RESTRICTED_IP");
  });

  test("Blocker 3 (M1): secret stays masked if secretWrite fails mid-write, and placeCursor/secretFill cannot oracle echoed VT secrets", async () => {
    const vt = new FakeSession("ssh", [
      screen(["login: robot", "Password: "], [], {
        cursor: { row: 2, col: 11 },
      }),
    ]);
    // Simulate a secretWrite that partially writes/echoes then fails with a transport error.
    vt.secretWrite = async (_guard, text: string) => {
      vt.mutate((s) => {
        s.lines[1] = `Password: ${text}`.padEnd(s.cols, " ");
      }, false);
      throw new Error("transport broke after partial echo");
    };

    const sshSettings: RobotCredentialTerminal = {
      protocol: "ssh",
      host: "127.0.0.1",
      port: 22,
      hostKeyFingerprint: FINGERPRINT,
    };
    const sshCtx: TerminalActContext = {
      resolveConnection: () =>
        Promise.resolve({
          settings: sshSettings,
          username: "robot",
          credentialSecretRef: SECRET_REF,
        }),
      resolveSecret: () => Promise.resolve(CANARY),
    };
    const backend = new TerminalDeskBackend({
      lookup: testLookup,
      allowPrivateAddresses: true,
      secretRetentionMs: 60,
      openers: {
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.resolve(vt),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    await backend.act({
      sessionKey: "m1-b3",
      action: { type: "terminal.connect", connectionRef: REF },
      context: sshCtx,
    });

    const failedFill = await backend.act({
      sessionKey: "m1-b3",
      action: {
        type: "terminal.secret_fill",
        target: { by: "terminal", text: { equals: "Password:" } },
        secretRef: SECRET_REF,
        expectedScreen: { equals: "Password:" },
      },
      context: sshCtx,
    });
    expect(failedFill.ok).toBe(false);

    // 1. Secret was NOT evicted on post-write transport failure, so read MUST mask it.
    const read = await backend.act({
      sessionKey: "m1-b3",
      action: { type: "terminal.read" },
      context: sshCtx,
    });
    expect(read.ok).toBe(true);
    expect(JSON.stringify(read)).not.toContain(CANARY);
    expect(read.ok && read.screen?.text).toContain("*".repeat(CANARY.length));

    // 2. placeCursor (terminal.type) MUST NOT act as an unmasked-screen boolean oracle for the echoed secret.
    const oracleType = await backend.act({
      sessionKey: "m1-b3",
      action: {
        type: "terminal.type",
        target: { by: "terminal", text: { equals: CANARY } },
        text: "x",
      },
      context: sshCtx,
    });
    expect(!oracleType.ok && oracleType.error.code).toBe("TARGET_NOT_FOUND");

    // 3. secretFill expectedScreen MUST NOT act as an unmasked-screen boolean oracle either.
    const oracleSecret = await backend.act({
      sessionKey: "m1-b3",
      action: {
        type: "terminal.secret_fill",
        target: { by: "terminal", text: { equals: "Password:" } },
        secretRef: SECRET_REF,
        expectedScreen: { equals: CANARY },
      },
      context: sshCtx,
    });
    expect(!oracleSecret.ok && oracleSecret.error.code).toBe(
      "TERMINAL_SECRET_FIELD_MISMATCH",
    );
    expect(!oracleSecret.ok && oracleSecret.error.detail?.reason).toBe(
      "EXPECTED_SCREEN_ABSENT",
    );

    // 4. Active TTL refresh: reading periodically while echo remains on screen keeps it masked past initial 60ms TTL.
    await tick(35);
    const stillMasked1 = await backend.act({
      sessionKey: "m1-b3",
      action: { type: "terminal.read" },
      context: sshCtx,
    });
    expect(JSON.stringify(stillMasked1)).not.toContain(CANARY);
    await tick(35);
    const stillMasked2 = await backend.act({
      sessionKey: "m1-b3",
      action: { type: "terminal.read" },
      context: sshCtx,
    });
    expect(JSON.stringify(stillMasked2)).not.toContain(CANARY);
    await backend.stop();
  });

  test("Codex H3: VT secretFill refuses a stale Password: prompt scrolled above the active shell cursor row", async () => {
    const vt = new FakeSession("ssh", [
      screen(["Password: ", "", "", "", "$ "], [], {
        cursor: { row: 5, col: 3 },
      }),
    ]);
    const sshSettings: RobotCredentialTerminal = {
      protocol: "ssh",
      host: "127.0.0.1",
      port: 22,
      hostKeyFingerprint: FINGERPRINT,
    };
    const sshCtx: TerminalActContext = {
      resolveConnection: () =>
        Promise.resolve({
          settings: sshSettings,
          username: "robot",
          credentialSecretRef: SECRET_REF,
        }),
      resolveSecret: () => Promise.resolve(CANARY),
    };
    const backend = new TerminalDeskBackend({
      lookup: testLookup,
      allowPrivateAddresses: true,
      openers: {
        tn5250: () => Promise.reject(new Error("unused")),
        ssh: () => Promise.resolve(vt),
        telnet: () => Promise.reject(new Error("unused")),
      },
    });
    await backend.act({
      sessionKey: "vt-stale",
      action: { type: "terminal.connect", connectionRef: REF },
      context: sshCtx,
    });

    const res = await backend.act({
      sessionKey: "vt-stale",
      action: {
        type: "terminal.secret_fill",
        target: { by: "terminal", text: { equals: "Password:" } },
        secretRef: SECRET_REF,
        expectedScreen: { equals: "Password:" },
      },
      context: sshCtx,
    });
    expect(!res.ok && res.error.code).toBe("TERMINAL_SECRET_FIELD_MISMATCH");
    expect(!res.ok && res.error.detail?.reason).toBe("VT_CURSOR_ROW");
    expect(vt.calls.some((c) => c.startsWith("type"))).toBe(false);

    // Direct VtSession.secretWrite also enforces cursor-row binding.
    const written: string[] = [];
    let onData: (text: string) => void = () => {};
    const vtDirect = new VtSession({
      protocol: "ssh",
      channel: {
        write: (d) => void written.push(d),
        onData: (fn) => {
          onData = fn;
        },
        onClose: () => {},
        close: () => {},
      },
    });
    onData("Password: \r\n$ ");
    await vtDirect.waitForUpdate(200);
    const snap = await vtDirect.snapshot();
    await expect(
      vtDirect.secretWrite(
        {
          expectedScreen: { equals: "Password:" },
          target: { by: "terminal", text: { equals: "Password:" } },
          expectedRevision: snap.revision,
          cursor: snap.cursor,
          formatted: false,
        },
        CANARY,
      ),
    ).rejects.toMatchObject({
      code: "TERMINAL_SECRET_FIELD_MISMATCH",
      detail: { reason: "VT_CURSOR_ROW" },
    });
    expect(written).toEqual([]);
    await vtDirect.close();
  });

  test("Codex M6: closing the SSH shell channel ends the underlying SSH client transport", async () => {
    let clientEnded = 0;
    const shell = new EventEmitter() as EventEmitter & {
      stderr: EventEmitter;
      write: () => boolean;
      pause: () => void;
      resume: () => void;
      close: () => void;
    };
    shell.stderr = new EventEmitter();
    shell.write = () => true;
    shell.pause = () => {};
    shell.resume = () => {};
    shell.close = () => {};

    const fakeClient = new EventEmitter() as EventEmitter & {
      connect: () => void;
      shell: (
        _opts: unknown,
        cb: (err: Error | undefined, ch: unknown) => void,
      ) => void;
      end: () => void;
      destroy: () => void;
    };
    fakeClient.connect = () => {
      setTimeout(() => fakeClient.emit("ready"), 0);
    };
    fakeClient.shell = (_opts, cb) => cb(undefined, shell);
    fakeClient.end = () => {
      clientEnded++;
    };
    fakeClient.destroy = () => {};

    const channel = await openSsh({
      host: "ssh.example.com",
      port: 22,
      hostKeyFingerprint: FINGERPRINT,
      credential: { username: "robot", password: "pw" },
      term: "xterm",
      cols: 80,
      rows: 24,
      timeoutMs: 2_000,
      lookup: testLookup,
      createClient: () => fakeClient as unknown as Client,
      createSocket: () => new FakeSocket({ silent: true }).asSocket(),
    });
    const vt = new VtSession({ protocol: "ssh", channel });
    // Remote server closes ONLY the shell channel, leaving TCP/SSH open.
    shell.emit("close");
    expect(vt.closed).toBe(true);
    expect(clientEnded).toBe(1);
    await vt.close();
    expect(clientEnded).toBe(1);
    fakeClient.emit("close");
  });

  test("Codex M7: TN5250 Clear Unit clears errorBytes as well as errorLine", () => {
    const cp037 = codePageOf("cp037")!;
    const ebcdic = (t: string) => [...t].map((c) => cp037.toByte(c)!);
    const display = new Display5250(24, 80);
    // Write Error Code puts "Sign On" onto the last row via errorBytes.
    display.applyRecord(
      Uint8Array.from([0x04, 0x21, 0x11, 24, 1, ...ebcdic("Sign On")]),
    );
    expect(display.lines(cp037)[23]?.startsWith("Sign On")).toBe(true);
    expect(display.errorBytes).not.toBeNull();
    // Clear Unit must wipe both errorLine and errorBytes so stale marker disappears.
    display.applyRecord(Uint8Array.from([0x04, 0x40]));
    expect(display.errorLine).toBeNull();
    expect(display.errorBytes).toBeNull();
    expect(display.lines(cp037)[23]?.trim()).toBe("");
  });
});

function makeFakeS3270(
  answer: (line: string) => string[] | null,
  onSpawn?: (args: readonly string[], env: Record<string, string>) => void,
  onChild?: (child: {
    stdin: PassThrough;
    stdout: PassThrough;
    stderr: PassThrough;
  }) => void,
) {
  return (
    _command: string,
    args: readonly string[],
    env: Record<string, string>,
  ): ChildProcessWithoutNullStreams => {
    onSpawn?.(args, env);
    const child = new EventEmitter() as EventEmitter & {
      stdin: PassThrough;
      stdout: PassThrough;
      stderr: PassThrough;
      exitCode: number | null;
      signalCode: string | null;
      kill: () => boolean;
    };
    child.stdin = new PassThrough();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.exitCode = null;
    child.signalCode = null;
    child.kill = () => {
      child.exitCode = 0;
      child.emit("exit", 0);
      return true;
    };
    onChild?.(child);
    let buffer = "";
    child.stdin.on("data", (chunk: Buffer) => {
      buffer += chunk.toString("utf8");
      let newline = buffer.indexOf("\n");
      while (newline >= 0) {
        const line = buffer.slice(0, newline);
        buffer = buffer.slice(newline + 1);
        if (line === "Quit") {
          child.exitCode = 0;
          setTimeout(() => child.emit("exit", 0), 0);
        } else {
          const out = answer(line);
          if (out) child.stdout.write(`${out.join("\n")}\n`);
        }
        newline = buffer.indexOf("\n");
      }
    });
    return child as unknown as ChildProcessWithoutNullStreams;
  };
}
