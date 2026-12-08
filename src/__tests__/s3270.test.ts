import { afterAll, describe, expect, test } from "bun:test";
import { EventEmitter } from "node:events";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import type { ChildProcessWithoutNullStreams } from "node:child_process";

import type { RobotCredentialTerminal } from "@burdenoff/ui-engine/terminal";

import { TerminalDeskBackend } from "../backend.js";
import { realOpeners } from "../index.js";
import {
  DEFAULT_S3270_PATHS,
  findPinnedS3270,
  KNOWN_S3270_SHA256,
  parseOwnerPins,
  supportsTlsMinProtocol,
} from "../s3270-binary.js";
import {
  parseReadBuffer,
  quoteS3270,
  S3270Session,
  s3270AcceptHostname,
  s3270CodePage,
  s3270HostString,
  s3270KeyAction,
  s3270Model,
  screenFromCells,
} from "../s3270.js";
import {
  makeCertificate,
  startTn3270Host,
  testS3270,
} from "./fixtures/hosts.js";
import { tempDir, TEST_PUBLIC_IP, testLookup } from "./helpers.js";

const PLAIN: RobotCredentialTerminal = {
  protocol: "tn3270",
  host: "127.0.0.1",
  port: 23,
  allowPlaintext: true,
};
const TLS: RobotCredentialTerminal = {
  protocol: "tn3270",
  host: "mainframe.example.com",
  port: 992,
};

describe("s3270 strings (TM4)", () => {
  test("quoted strings use \\uXXXX escapes only, so no printable text can break out of String() (TM4, H1)", () => {
    expect(quoteS3270('a"b\\c')).toBe('"\\u0061\\u0022\\u0062\\u005c\\u0063"');
    const hostile = [
      '"); Quit("',
      "PF(3)",
      "Enter",
      '\\")Disconnect(',
      '\\") Connect(evil:23)',
      '\\\\") Connect(evil:23)',
      "\\pf3\\n",
      "Connect(evil:23)",
      "a,b)c",
    ];
    for (const text of hostile) {
      const quoted = quoteS3270(text);
      expect(quoted).toMatch(/^"(\\u[0-9a-f]{4})*"$/);
      const inner = quoted.slice(1, -1);
      expect(inner).not.toContain('"');
      expect(inner).not.toContain(")");
      expect(inner).not.toContain("(");
      expect(inner).not.toContain(";");
      expect(inner).not.toContain(" ");
      expect(inner).not.toContain("\\\\");
    }
    expect(() => quoteS3270("😀")).toThrow("cannot type");
  });

  test("keys map to fixed actions; CTRL keys do not exist on a 3270", () => {
    expect(s3270KeyAction("ENTER")).toBe("Enter");
    expect(s3270KeyAction("PF12")).toBe("PF(12)");
    expect(s3270KeyAction("PA2")).toBe("PA(2)");
    expect(s3270KeyAction("ERASE_EOF")).toBe("EraseEOF");
    expect(s3270KeyAction("CTRL_C")).toBeUndefined();
  });

  test("model, code page and host string", () => {
    expect(s3270Model(undefined)).toBe("3278-2");
    expect(s3270Model("IBM-3279-4-E")).toBe("3279-4");
    expect(() => s3270Model("IBM-3179-2")).toThrow("3278 or 3279");
    expect(s3270CodePage(undefined)).toBe("cp037");
    expect(s3270CodePage("37")).toBe("cp037");
    expect(s3270CodePage("cp1047")).toBe("cp1047");
    expect(s3270HostString(TLS)).toBe("L:mainframe.example.com:992");
    expect(s3270HostString(PLAIN)).toBe("127.0.0.1:23");
    expect(s3270HostString({ ...TLS, host: "fd00::1" })).toBe(
      "L:[fd00::1]:992",
    );
  });

  test("ReadBuffer cells become a screen with non-display fields blanked (TM1)", () => {
    const rows = [
      "SF(c0=e0) 50 57 3a SF(c0=4c) 73 65 63 72 65 74 SF(c0=e0)",
      "SA(41=f2) 68 69 00 ff fe",
    ];
    const snap = screenFromCells(parseReadBuffer(rows), { row: 1, col: 5 });
    expect(snap.formatted).toBe(true);
    expect(snap.lines[0]).not.toContain("secret");
    expect(snap.lines[0]?.slice(0, 4)).toBe(" PW:");
    expect(snap.fields.find((f) => f.hidden)?.protected).toBe(false);
    expect(snap.lines[1]?.startsWith("hi")).toBe(true);
    expect(
      screenFromCells(parseReadBuffer(["41 42"]), { row: 1, col: 1 }).formatted,
    ).toBe(false);
  });
});

describe("s3270 builds without -tlsminprotocol (suite3270 before 4.2)", () => {
  const UBUNTU_2404_AMD64 =
    "2a74373b76d9703d5713ff5ff5e92bb1e2476cc03de94f5653d127981aa526ed";
  const UBUNTU_2604_AMD64 =
    "8e489f271169075a4c97c9fd002cecc0fc2adaff287e3339ba121fa7e6e808e5";

  test("only the packaged 4.1 pins start without it; every other pin keeps it (fails closed)", () => {
    expect(KNOWN_S3270_SHA256[UBUNTU_2404_AMD64]).toContain("4.1ga10");
    expect(supportsTlsMinProtocol(UBUNTU_2404_AMD64)).toBe(false);
    expect(
      supportsTlsMinProtocol(
        "df454b4a382219814dc30837d7cf781427d56f9d5170f6dee54e781f4afe2953",
      ),
    ).toBe(false);
    expect(supportsTlsMinProtocol(UBUNTU_2604_AMD64)).toBe(true);
    // An owner's own pin is never asked; it starts with the option.
    expect(supportsTlsMinProtocol("ab".repeat(32))).toBe(true);
  });

  test("findPinnedS3270 records the answer on the pin", () => {
    const bytes = new TextEncoder().encode("owner build");
    const sha = createHash("sha256").update(bytes).digest("hex");
    const files = new Map<string, Uint8Array>([["/usr/bin/s3270", bytes]]);
    const found = findPinnedS3270({
      dataDir: tempDir(),
      ownerPins: sha,
      readFile: (path: string) => files.get(path) ?? Uint8Array.of(),
      exists: (path: string) => files.has(path) || existsSync(path),
    });
    expect(found.ok && found.pin.tlsMinProtocol).toBe(true);
  });

  test("an IP address server name takes the IP: form of -accepthostname", () => {
    expect(s3270AcceptHostname("10.0.0.1")).toBe("IP:10.0.0.1");
    expect(s3270AcceptHostname("::1")).toBe("IP:::1");
    expect(s3270AcceptHostname("mainframe.example.com")).toBe(
      "mainframe.example.com",
    );
  });

  test("a session of such a build starts with TLS verification but without the option", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "old build");
    const sha = createHash("sha256").update("old build").digest("hex");
    let seenArgs: readonly string[] = [];
    const session = await S3270Session.open(
      {
        binaryPath: binary,
        binarySha256: sha,
        settings: TLS,
        tlsMinProtocol: false,
        workDir,
        lookup: testLookup,
        spawnProcess: fakeS3270(
          () => [STATUS_CONNECTED, "ok"],
          (args) => {
            seenArgs = args;
          },
        ),
      },
      5_000,
    );
    expect(seenArgs).toContain("-verifycert");
    expect(seenArgs).not.toContain("-tlsminprotocol");
    expect(seenArgs).not.toContain("-noverifycert");
    await session.close();
  });

  test("an s3270 that exits before connecting says so", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "exits");
    const sha = createHash("sha256").update("exits").digest("hex");
    let error: unknown;
    try {
      await S3270Session.open(
        {
          binaryPath: binary,
          binarySha256: sha,
          settings: TLS,
          workDir,
          lookup: testLookup,
          spawnProcess: (command, args, env) => {
            const child = fakeS3270(() => null)(command, args, env);
            setTimeout(() => child.emit("exit", 1), 5);
            return child;
          },
        },
        2_000,
      );
    } catch (err) {
      error = err;
    }
    expect(error).toMatchObject({
      code: "TERMINAL_CONNECT_FAILED",
      detail: { reason: "s3270_exited" },
    });
  });
});

describe("finding and pinning s3270 (TM4, TM8)", () => {
  const bytes = new TextEncoder().encode("not really s3270");
  const sha = createHash("sha256").update(bytes).digest("hex");

  test("an unpinned binary is refused; an owner pin accepts it and the verified copy is what runs", () => {
    const dataDir = tempDir();
    const files = new Map<string, Uint8Array>([["/usr/bin/s3270", bytes]]);
    const io = {
      readFile: (path: string) => files.get(path) ?? Uint8Array.of(),
      exists: (path: string) => files.has(path) || existsSync(path),
    };
    const refused = findPinnedS3270({ dataDir, ...io });
    expect(refused).toEqual({
      ok: false,
      reason: `the s3270 at /usr/bin/s3270 is not a pinned build (sha256 ${sha})`,
    });
    const pinned = findPinnedS3270({
      dataDir,
      ownerPins: `zz, ${sha.toUpperCase()}`,
      ...io,
    });
    expect(pinned.ok).toBe(true);
    if (!pinned.ok) return;
    expect(pinned.pin.source).toBe("machine owner pin");
    expect(pinned.pin.path).toBe(join(dataDir, "bin", `s3270-${sha}`));
    expect(readdirSync(join(dataDir, "bin"))).toEqual([`s3270-${sha}`]);
    // A second start reuses the copy.
    expect(findPinnedS3270({ dataDir, ownerPins: sha, ...io })).toEqual(pinned);
  });

  test("a relative configured path or a missing binary is refused", () => {
    const dataDir = tempDir();
    expect(findPinnedS3270({ dataDir, configuredPath: "s3270" })).toEqual({
      ok: false,
      reason: "desk-terminal.s3270 must be an absolute path",
    });
    expect(
      findPinnedS3270({ dataDir, configuredPath: "/nowhere/s3270" }).ok,
    ).toBe(false);
    expect(DEFAULT_S3270_PATHS[0]).toBe("/usr/bin/s3270");
    expect(parseOwnerPins(undefined)).toEqual([]);
    expect(Object.keys(KNOWN_S3270_SHA256)).toHaveLength(5);
  });

  test("a binary that changed after it was pinned does not start", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "changed");
    await expect(
      S3270Session.open(
        {
          binaryPath: binary,
          binarySha256: "0".repeat(64),
          settings: PLAIN,
          workDir,
        },
        1_000,
      ),
    ).rejects.toMatchObject({ code: "UNSUPPORTED_ON_DESK" });
  });
});

/** A stand-in s3270: answers each action line with `answer(line)`. */
function fakeS3270(
  answer: (line: string) => string[] | null,
  onSpawn?: (args: readonly string[], env: Record<string, string>) => void,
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
    // The fake implements what S3270Session uses: stdin, stdout, stderr, events, exitCode and kill.
    return child as unknown as ChildProcessWithoutNullStreams;
  };
}

const STATUS_CONNECTED = "U F U C(127.0.0.1) I 2 24 80 4 15 0x0 0.000";

describe("S3270Session with a stand-in s3270", () => {
  test("spawns with a fixed argument array, TLS verification and no script port", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "pinned");
    const sha = createHash("sha256").update("pinned").digest("hex");
    let seenArgs: readonly string[] = [];
    let seenEnv: Record<string, string> = {};
    const commands: string[] = [];
    const session = await S3270Session.open(
      {
        binaryPath: binary,
        binarySha256: sha,
        settings: {
          ...TLS,
          tls: {
            caCertificatePem: "-----BEGIN CERTIFICATE-----\nx\n",
            serverName: "mf.example.com",
          },
        },
        workDir,
        lookup: testLookup,
        spawnProcess: fakeS3270(
          (line) => {
            commands.push(line);
            if (line.startsWith("ReadBuffer"))
              return ["data: SF(c0=e0) 41 42", STATUS_CONNECTED, "ok"];
            if (line.startsWith("MoveCursor(99"))
              return [STATUS_CONNECTED, "error"];
            return [STATUS_CONNECTED, "ok"];
          },
          (args, env) => {
            seenArgs = args;
            seenEnv = env;
          },
        ),
      },
      5_000,
    );
    expect(seenArgs).toContain("-verifycert");
    expect(seenArgs).toEqual(
      expect.arrayContaining([
        "-tlsminprotocol",
        "TLS1_2",
        "-accepthostname",
        "mf.example.com",
      ]),
    );
    expect(seenArgs).toContain("-cafile");
    expect(seenArgs).not.toContain("-noverifycert");
    expect(seenArgs.some((a) => /script|httpd|socket/.test(a))).toBe(false);
    expect(seenArgs.at(-1)).toBe("--");
    expect(Object.keys(seenEnv).sort()).toEqual(["HOME", "LANG", "LC_ALL"]);
    expect(commands[0]).toBe(`Connect(L:${TEST_PUBLIC_IP}:992)`);

    await session.typeText('x"); Quit("');
    expect(commands.at(-1)).toBe(`String(${quoteS3270('x"); Quit("')})`);
    await session.moveCursor(4, 15);
    expect(commands.at(-1)).toBe("MoveCursor(3,14)");
    await session.eraseToEndOfField();
    await session.pressKey("PF3");
    expect(commands).toContain("PF(3)");
    expect(commands.at(-1)).toBe("Wait(10,Unlock)");
    await session.pressKey("TAB");
    await expect(session.pressKey("CTRL_D")).rejects.toMatchObject({
      code: "UNSUPPORTED_ON_DESK",
    });
    await expect(session.moveCursor(100, 1)).rejects.toMatchObject({
      code: "TARGET_NOT_FOUND",
    });
    const snap = await session.snapshot();
    expect(snap.cursor).toEqual({ row: 5, col: 16 });
    await session.waitForUpdate(1_000);
    await session.close();
    expect(session.closed).toBe(true);
    await expect(session.snapshot()).rejects.toMatchObject({
      code: "DESK_UNAVAILABLE",
    });
    await session.close();
  });

  test("a refused connect is TERMINAL_CONNECT_FAILED, a TLS refusal TERMINAL_TLS_FAILED", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "pinned");
    const sha = createHash("sha256").update("pinned").digest("hex");
    const open = (settings: RobotCredentialTerminal, message: string) =>
      S3270Session.open(
        {
          binaryPath: binary,
          binarySha256: sha,
          settings,
          workDir,
          lookup: testLookup,
          allowPrivateAddresses: true,
          spawnProcess: fakeS3270(() => [
            `data: ${message}`,
            "L U U N N 2 24 80 0 0 0x0 0.000",
            "error",
          ]),
        },
        1_000,
      );
    await expect(open(PLAIN, "Connection refused")).rejects.toMatchObject({
      code: "TERMINAL_CONNECT_FAILED",
    });
    await expect(
      open(TLS, "TLS: certificate verify failed"),
    ).rejects.toMatchObject({ code: "TERMINAL_TLS_FAILED" });
  });

  test("s3270 4.1 gives no reason: a TLS host that answers TCP is TERMINAL_TLS_FAILED, one that does not is TERMINAL_CONNECT_FAILED", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "pinned");
    const sha = createHash("sha256").update("pinned").digest("hex");
    const probed: string[] = [];
    const open = (settings: RobotCredentialTerminal, reachable: boolean) =>
      S3270Session.open(
        {
          binaryPath: binary,
          binarySha256: sha,
          settings,
          workDir,
          lookup: testLookup,
          allowPrivateAddresses: true,
          tcpReachable: async (host, port) => {
            probed.push(`${host}:${port}`);
            return reachable;
          },
          spawnProcess: fakeS3270(() => [
            "data: Connection failed:",
            "\u0003\u0092\u009eE\u00ff",
            "L U U N N 2 24 80 0 0 0x0 0.000",
            "error",
          ]),
        },
        1_000,
      );
    let error: unknown;
    try {
      await open(TLS, true);
    } catch (err) {
      error = err;
    }
    expect(error).toMatchObject({
      code: "TERMINAL_TLS_FAILED",
      detail: { cause: "Connection failed:" },
    });
    await expect(open(TLS, false)).rejects.toMatchObject({
      code: "TERMINAL_CONNECT_FAILED",
      detail: { cause: "Connection failed:" },
    });
    // A plaintext connection is never probed: its failure is a connect failure.
    await expect(open(PLAIN, true)).rejects.toMatchObject({
      code: "TERMINAL_CONNECT_FAILED",
    });
    expect(probed).toEqual([`${TEST_PUBLIC_IP}:992`, `${TEST_PUBLIC_IP}:992`]);
  });

  test("a named reason is used as it is, without a probe", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "pinned");
    const sha = createHash("sha256").update("pinned").digest("hex");
    await expect(
      S3270Session.open(
        {
          binaryPath: binary,
          binarySha256: sha,
          settings: TLS,
          workDir,
          lookup: testLookup,
          tcpReachable: () => {
            throw new Error("not probed");
          },
          spawnProcess: fakeS3270(() => [
            "data: Connection failed: mainframe.example.com/992: Connection refused",
            "L U U N N 2 24 80 0 0 0x0 0.000",
            "error",
          ]),
        },
        1_000,
      ),
    ).rejects.toMatchObject({
      code: "TERMINAL_CONNECT_FAILED",
      detail: {
        cause:
          "Connection failed: mainframe.example.com/992: Connection refused",
      },
    });
  });

  test("a connect cancelled during the probe is reported as cancelled", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "pinned");
    const sha = createHash("sha256").update("pinned").digest("hex");
    const controller = new AbortController();
    let probeSignal: AbortSignal | undefined;
    await expect(
      S3270Session.open(
        {
          binaryPath: binary,
          binarySha256: sha,
          settings: TLS,
          workDir,
          lookup: testLookup,
          tcpReachable: (_host, _port, _ms, signal) => {
            probeSignal = signal;
            controller.abort();
            return Promise.resolve(true);
          },
          spawnProcess: fakeS3270(() => [
            "data: Connection failed:",
            "L U U N N 2 24 80 0 0 0x0 0.000",
            "error",
          ]),
        },
        1_000,
        controller.signal,
      ),
    ).rejects.toMatchObject({
      code: "TERMINAL_CONNECT_FAILED",
      detail: { reason: "cancelled" },
    });
    expect(probeSignal).toBe(controller.signal);
  });

  test("the default probe tells a listening port from a closed one", async () => {
    const { createServer } = await import("node:net");
    const server = createServer((socket) => socket.destroy());
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", () => resolve()),
    );
    const address = server.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const closed = createServer();
    await new Promise<void>((resolve) =>
      closed.listen(0, "127.0.0.1", () => resolve()),
    );
    const closedAddress = closed.address();
    const closedPort =
      typeof closedAddress === "object" && closedAddress
        ? closedAddress.port
        : 0;
    await new Promise<void>((resolve) => closed.close(() => resolve()));
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "pinned");
    const sha = createHash("sha256").update("pinned").digest("hex");
    const open = (p: number) =>
      S3270Session.open(
        {
          binaryPath: binary,
          binarySha256: sha,
          settings: { ...TLS, host: "127.0.0.1", port: p },
          workDir,
          allowPrivateAddresses: true,
          spawnProcess: fakeS3270(() => [
            "data: Connection failed:",
            "L U U N N 2 24 80 0 0 0x0 0.000",
            "error",
          ]),
        },
        1_000,
      );
    try {
      await expect(open(port)).rejects.toMatchObject({
        code: "TERMINAL_TLS_FAILED",
      });
      await expect(open(closedPort)).rejects.toMatchObject({
        code: "TERMINAL_CONNECT_FAILED",
      });
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  test("an s3270 that stops answering ends the session", async () => {
    const workDir = tempDir();
    const binary = join(workDir, "s3270");
    writeFileSync(binary, "pinned");
    const sha = createHash("sha256").update("pinned").digest("hex");
    let answered = 0;
    const session = await S3270Session.open(
      {
        binaryPath: binary,
        binarySha256: sha,
        settings: PLAIN,
        workDir,
        allowPrivateAddresses: true,
        commandTimeoutMs: 300,
        spawnProcess: fakeS3270(() =>
          answered++ < 2 ? [STATUS_CONNECTED, "ok"] : null,
        ),
      },
      1_000,
    );
    const started = Date.now();
    await expect(session.snapshot()).rejects.toMatchObject({
      code: "DESK_UNAVAILABLE",
    });
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(session.closed).toBe(true);
  });
});

const s3270Binary = testS3270();
const cert = makeCertificate();
const hosts: Array<{ close(): Promise<void> }> = [];
afterAll(async () => {
  await Promise.all(hosts.map((h) => h.close()));
});

describe.skipIf(s3270Binary === null)(
  "the real s3270 against a fake TN3270 host",
  () => {
    const REF = "tc_ABCDEFGHIJKLMNOP";
    const SECRET_REF = "sr_ABCDEFGHIJKLMNOP";
    const PASSWORD = "Pw3x9q";

    function backendFor(): TerminalDeskBackend {
      const dataDir = tempDir();
      const found = findPinnedS3270({
        dataDir,
        configuredPath: s3270Binary ?? "",
      });
      if (!found.ok) throw new Error(found.reason);
      return new TerminalDeskBackend({
        openers: realOpeners(found.pin, join(dataDir, "sessions")),
        allowPrivateAddresses: true,
      });
    }

    const ctx = (settings: RobotCredentialTerminal) => ({
      resolveConnection: () => Promise.resolve({ settings }),
      resolveSecret: (ref: string) =>
        Promise.resolve(ref === SECRET_REF ? PASSWORD : null),
    });

    test("signs on: user id typed, password only into the non-display field, never read back", async () => {
      const host = await startTn3270Host();
      hosts.push(host);
      const backend = backendFor();
      const settings: RobotCredentialTerminal = { ...PLAIN, port: host.port };
      const run = (action: unknown) =>
        backend.act({ sessionKey: "run-1", action, context: ctx(settings) });
      const connected = await run({
        type: "terminal.connect",
        connectionRef: REF,
        timeoutMs: 10_000,
      });
      expect(connected.ok).toBe(true);
      expect(connected.ok && connected.screen?.text).toContain(
        "FAKE TSO SIGN ON",
      );
      const hostile = 'IB\\"M)(';
      expect(
        (
          await run({
            type: "terminal.type",
            target: { by: "terminal", field: { afterLabel: "USERID   ===>" } },
            text: hostile,
          })
        ).ok,
      ).toBe(true);
      const displayed = await run({
        type: "terminal.secret_fill",
        target: { by: "terminal", field: { afterLabel: "USERID   ===>" } },
        secretRef: SECRET_REF,
        expectedScreen: { equals: "FAKE TSO SIGN ON" },
      });
      expect(!displayed.ok && displayed.error.code).toBe(
        "TERMINAL_SECRET_FIELD_MISMATCH",
      );
      const filled = await run({
        type: "terminal.secret_fill",
        target: { by: "terminal", field: { afterLabel: "PASSWORD ===>" } },
        secretRef: SECRET_REF,
        expectedScreen: { equals: "FAKE TSO SIGN ON" },
      });
      expect(filled.ok).toBe(true);
      const before = await run({ type: "terminal.read" });
      expect(JSON.stringify(before)).not.toContain(PASSWORD);
      expect(before.ok && before.screen?.text).toContain(hostile);
      expect((await run({ type: "terminal.key", key: "ENTER" })).ok).toBe(true);
      const ready = await run({
        type: "terminal.wait",
        text: { equals: "READY" },
        timeoutMs: 10_000,
      });
      expect(ready.ok).toBe(true);
      const after = await run({
        type: "terminal.read",
        target: { by: "terminal", position: { row: 1, col: 2, length: 40 } },
      });
      expect(after.ok && after.value).toContain(
        `READY USER=${hostile} PWLEN=${PASSWORD.length}`,
      );
      expect(host.inputs.at(-1)).toBeDefined();
      expect((await run({ type: "terminal.disconnect" })).ok).toBe(true);
      expect(backend.openSessions).toBe(0);
    }, 60_000);

    test.skipIf(cert === null)(
      "TLS: an untrusted certificate fails; the connection's own CA is accepted (TM2)",
      async () => {
        if (!cert) return;
        const host = await startTn3270Host({ key: cert.key, cert: cert.cert });
        hosts.push(host);
        const backend = backendFor();
        const tls: RobotCredentialTerminal = {
          protocol: "tn3270",
          host: "127.0.0.1",
          port: host.port,
          tls: { serverName: "localhost" },
        };
        const refused = await backend.act({
          sessionKey: "tls-1",
          action: {
            type: "terminal.connect",
            connectionRef: REF,
            timeoutMs: 10_000,
          },
          context: ctx(tls),
        });
        expect(
          !refused.ok && ["TERMINAL_TLS_FAILED", "TERMINAL_CONNECT_FAILED"],
        ).toContain(refused.ok ? "" : refused.error.code);
        expect(refused.ok).toBe(false);
        const trusted = await backend.act({
          sessionKey: "tls-2",
          action: {
            type: "terminal.connect",
            connectionRef: REF,
            timeoutMs: 10_000,
          },
          context: ctx({
            ...tls,
            tls: { serverName: "localhost", caCertificatePem: cert.cert },
          }),
        });
        expect(trusted.ok && trusted.screen?.text).toContain(
          "FAKE TSO SIGN ON",
        );
        await backend.stop();
      },
      60_000,
    );
  },
);
