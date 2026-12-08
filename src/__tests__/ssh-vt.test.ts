import { afterAll, describe, expect, test } from "bun:test";

import type { RobotCredentialTerminal } from "@burdenoff/ui-engine/terminal";
import { Server, type ServerChannel, type ServerConnection, utils } from "ssh2";

import { TerminalDeskBackend } from "../backend.js";
import { TerminalDeskError } from "../errors.js";
import { realOpeners } from "../index.js";
import { openSsh, sshFingerprint } from "../ssh.js";
import { openTelnetVt } from "../telnet-vt.js";
import { DO, IAC, OPT_ECHO, OPT_TTYPE, SB, SE, WILL } from "../telnet.js";
import { type VtChannel, VtSession } from "../vt.js";
import { FakeSocket, TEST_PUBLIC_IP, tick } from "./helpers.js";

const PASSWORD = "Canary-ssh-4417";

interface SshHost {
  port: number;
  fingerprint: string;
  /** What the shell received. */
  received: string[];
  forwardResults: string[];
  close(): Promise<void>;
}

/**
 * An in-process SSH server: password auth for `robot`, a shell that prints
 * a prompt with hostile escape sequences and echoes input (password
 * included, as a careless host would), and, when asked, a forwarded
 * connection the client must refuse (TM3).
 */
async function startSshHost(
  options: { tryForward?: boolean } = {},
): Promise<SshHost> {
  const keys = utils.generateKeyPairSync("ed25519");
  const parsed = utils.parseKey(keys.private);
  if (parsed instanceof Error) throw parsed;
  const received: string[] = [];
  const forwardResults: string[] = [];
  const server = new Server(
    { hostKeys: [keys.private] },
    (client: ServerConnection) => {
      client.on("error", () => {});
      client.on("authentication", (ctx) => {
        if (
          ctx.method === "password" &&
          ctx.username === "robot" &&
          ctx.password === PASSWORD
        )
          ctx.accept();
        else ctx.reject(["password"]);
      });
      client.on("ready", () => {
        if (options.tryForward) {
          client.forwardOut("127.0.0.1", 9999, "127.0.0.1", 5555, (err) => {
            forwardResults.push(err ? "refused" : "accepted");
          });
        }
        client.on("session", (accept) => {
          const session = accept();
          session.on("pty", (ok) => ok?.());
          session.on("shell", (ok) => {
            const channel: ServerChannel = ok();
            channel.write(
              "\u001b]0;pwned\u0007\u001b]52;c;ZXZpbA==\u0007Welcome\r\nPassword: ",
            );
            channel.on("data", (data: Buffer) => {
              const text = data.toString("utf8");
              received.push(text);
              channel.write(text.replace(/\r/g, "\r\n"));
            });
          });
        });
      });
    },
  );
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return {
    port,
    fingerprint: sshFingerprint(parsed.getPublicSSH()),
    received,
    forwardResults,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

const servers: SshHost[] = [];
afterAll(async () => {
  await Promise.all(servers.map((s) => s.close()));
});

const REF = "tc_ABCDEFGHIJKLMNOP";
const KEY_REF = "sr_KEYKEYKEYKEYKEYK";
const SECRET_REF = "sr_ABCDEFGHIJKLMNOP";

function backendFor(): TerminalDeskBackend {
  return new TerminalDeskBackend({
    openers: realOpeners(null, "/nonexistent"),
    allowPrivateAddresses: true,
  });
}

function context(settings: RobotCredentialTerminal, password = PASSWORD) {
  return {
    resolveConnection: () =>
      Promise.resolve({
        settings,
        username: "robot",
        credentialSecretRef: KEY_REF,
      }),
    resolveSecret: (ref: string) =>
      Promise.resolve(ref === KEY_REF || ref === SECRET_REF ? password : null),
  };
}

describe("VT over SSH (TM3, TM5)", () => {
  test("connects with the pinned key, drops hostile sequences and masks an echoed secret", async () => {
    const host = await startSshHost();
    servers.push(host);
    const backend = backendFor();
    const settings: RobotCredentialTerminal = {
      protocol: "ssh",
      host: "127.0.0.1",
      port: host.port,
      hostKeyFingerprint: host.fingerprint,
    };
    const run = (action: unknown) =>
      backend.act({ sessionKey: "ssh-1", action, context: context(settings) });
    expect(
      (
        await run({
          type: "terminal.connect",
          connectionRef: REF,
          timeoutMs: 10_000,
        })
      ).ok,
    ).toBe(true);
    expect(
      (
        await run({
          type: "terminal.wait",
          text: { equals: "Password:" },
          timeoutMs: 10_000,
        })
      ).ok,
    ).toBe(true);
    const fill = await run({
      type: "terminal.secret_fill",
      target: { by: "terminal", text: { equals: "Password:" } },
      secretRef: SECRET_REF,
      expectedScreen: { equals: "Welcome" },
    });
    expect(fill.ok).toBe(true);
    expect((await run({ type: "terminal.key", key: "ENTER" })).ok).toBe(true);
    await run({
      type: "terminal.wait",
      text: { equals: "*".repeat(PASSWORD.length) },
      timeoutMs: 5_000,
    });
    const read = await run({ type: "terminal.read" });
    expect(read.ok).toBe(true);
    const text = JSON.stringify(read);
    expect(text).toContain("Welcome");
    expect(text).not.toContain(PASSWORD);
    expect(text).not.toContain("pwned");
    expect(text).not.toContain("ZXZpbA");
    expect(host.received.join("")).toContain(PASSWORD);
    expect((await run({ type: "terminal.disconnect" })).ok).toBe(true);
  }, 30_000);

  test("a changed host key is TERMINAL_HOST_KEY_MISMATCH and nothing is typed", async () => {
    const host = await startSshHost();
    servers.push(host);
    const backend = backendFor();
    const settings: RobotCredentialTerminal = {
      protocol: "ssh",
      host: "127.0.0.1",
      port: host.port,
      hostKeyFingerprint: `SHA256:${"B".repeat(43)}`,
    };
    const result = await backend.act({
      sessionKey: "ssh-2",
      action: {
        type: "terminal.connect",
        connectionRef: REF,
        timeoutMs: 10_000,
      },
      context: context(settings),
    });
    expect(!result.ok && result.error.code).toBe("TERMINAL_HOST_KEY_MISMATCH");
    expect(host.received).toEqual([]);
  }, 30_000);

  test("a refused sign-in is TERMINAL_CONNECT_FAILED without the password in the result", async () => {
    const host = await startSshHost();
    servers.push(host);
    const backend = backendFor();
    const settings: RobotCredentialTerminal = {
      protocol: "ssh",
      host: "127.0.0.1",
      port: host.port,
      hostKeyFingerprint: host.fingerprint,
    };
    const result = await backend.act({
      sessionKey: "ssh-3",
      action: {
        type: "terminal.connect",
        connectionRef: REF,
        timeoutMs: 10_000,
      },
      context: context(settings, "wrong-password-xyz"),
    });
    expect(!result.ok && result.error.code).toBe("TERMINAL_CONNECT_FAILED");
    expect(!result.ok && result.error.detail?.reason).toBe("authentication");
    expect(JSON.stringify(result)).not.toContain("wrong-password-xyz");
  }, 30_000);

  test("a forwarded connection the server opens is refused (TM3)", async () => {
    const host = await startSshHost({ tryForward: true });
    servers.push(host);
    const channel = await openSsh({
      host: "127.0.0.1",
      port: host.port,
      hostKeyFingerprint: host.fingerprint,
      credential: { username: "robot", password: PASSWORD },
      term: "xterm",
      cols: 80,
      rows: 24,
      timeoutMs: 10_000,
      allowPrivateAddresses: true,
    });
    for (let i = 0; i < 50 && host.forwardResults.length === 0; i++)
      await tick(20);
    expect(host.forwardResults).toEqual(["refused"]);
    channel.close();
  }, 30_000);

  test("an unreachable host, a timeout and a cancel are TERMINAL_CONNECT_FAILED", async () => {
    const base = {
      host: "127.0.0.1",
      hostKeyFingerprint: `SHA256:${"A".repeat(43)}`,
      credential: { username: "robot", password: "x" },
      term: "xterm",
      cols: 80,
      rows: 24,
      allowPrivateAddresses: true,
    };
    await expect(
      openSsh({ ...base, port: 1, timeoutMs: 5_000 }),
    ).rejects.toMatchObject({ code: "TERMINAL_CONNECT_FAILED" });
    const silent = await import("node:net").then(({ createServer }) =>
      createServer(() => {}),
    );
    await new Promise<void>((resolve) =>
      silent.listen(0, "127.0.0.1", resolve),
    );
    const address = silent.address();
    const port = typeof address === "object" && address ? address.port : 0;
    await expect(
      openSsh({ ...base, port, timeoutMs: 200 }),
    ).rejects.toMatchObject({ code: "TERMINAL_CONNECT_FAILED" });
    const controller = new AbortController();
    controller.abort();
    await expect(
      openSsh({ ...base, port, timeoutMs: 5_000, signal: controller.signal }),
    ).rejects.toMatchObject({
      detail: { reason: "cancelled" },
    });
    silent.close();
  }, 30_000);
});

/** A VT channel the test drives by hand. */
function fakeChannel() {
  const written: string[] = [];
  let onData: (text: string) => void = () => {};
  let onClose: () => void = () => {};
  const channel: VtChannel = {
    write: (data) => void written.push(data),
    onData: (listener) => {
      onData = listener;
    },
    onClose: (listener) => {
      onClose = listener;
    },
    close: () => onClose(),
  };
  return {
    channel,
    written,
    send: (text: string) => onData(text),
    hangUp: () => onClose(),
  };
}

describe("VtSession", () => {
  test("answers only a cursor position report; title, clipboard and colour queries go nowhere", async () => {
    const { channel, written, send } = fakeChannel();
    const session = new VtSession({ protocol: "telnet", channel });
    send("\u001b[6n\u001b]11;?\u0007\u001b[21t\u001b]52;c;?\u0007ready");
    await session.waitForUpdate(200);
    await tick(10);
    expect(written).toEqual(["\u001b[1;1R"]);
    expect((await session.snapshot()).lines[0]?.startsWith("ready")).toBe(true);
    await session.close();
  });

  test("keys follow the cursor key mode; fields and cursor moves do not exist on VT", async () => {
    const { channel, written, send } = fakeChannel();
    const session = new VtSession({
      protocol: "ssh",
      channel,
      cols: 40,
      rows: 5,
    });
    await session.pressKey("UP");
    send("\u001b[?1h");
    await session.waitForUpdate(200);
    await session.pressKey("UP");
    await session.pressKey("PF5");
    await session.pressKey("CTRL_C");
    await session.typeText("ls");
    expect(written).toEqual([
      "\u001b[A",
      "\u001bOA",
      "\u001b[15~",
      "\u0003",
      "ls",
    ]);
    await expect(session.pressKey("PA1")).rejects.toBeInstanceOf(
      TerminalDeskError,
    );
    await expect(session.moveCursor()).rejects.toMatchObject({
      code: "UNSUPPORTED_ON_DESK",
    });
    await expect(session.eraseToEndOfField()).rejects.toMatchObject({
      code: "UNSUPPORTED_ON_DESK",
    });
    const snap = await session.snapshot();
    expect(snap.cols).toBe(40);
    expect(snap.formatted).toBe(false);
    await session.close();
    await session.close();
  });

  test("a host hang-up ends the session", async () => {
    const { channel, hangUp } = fakeChannel();
    const session = new VtSession({ protocol: "ssh", channel });
    hangUp();
    expect(session.closed).toBe(true);
    await session.waitForUpdate(10);
    expect(() => session.typeText("x")).toThrow(TerminalDeskError);
    await session.close();
  });
});

describe("VT over telnet", () => {
  const settings: RobotCredentialTerminal = {
    protocol: "telnet",
    host: "unix.example.com",
    port: 23,
    allowPlaintext: true,
  };

  test("negotiates from the allow-list, decodes text and sends input", async () => {
    const socket = new FakeSocket();
    const channel = await openTelnetVt({
      settings,
      term: "vt100",
      cols: 80,
      rows: 24,
      timeoutMs: 2_000,
      resolvedAddress: TEST_PUBLIC_IP,
      connectTcp: () => socket.asSocket(),
    });
    const texts: string[] = [];
    channel.onData((text) => texts.push(text));
    socket.receive([
      IAC,
      DO,
      OPT_TTYPE,
      IAC,
      SB,
      OPT_TTYPE,
      1,
      IAC,
      SE,
      IAC,
      WILL,
      OPT_ECHO,
      IAC,
      DO,
      39,
      ...new TextEncoder().encode("login: "),
    ]);
    expect(texts.join("")).toBe("login: ");
    const sent = new TextDecoder().decode(socket.all());
    expect(sent).toContain("vt100");
    channel.write("robotÿ");
    expect(Array.from(socket.written.at(-1) ?? [])).toEqual(
      [...new TextEncoder().encode("robotÿ")].flatMap((b) =>
        b === 0xff ? [0xff, 0xff] : [b],
      ),
    );
    let closed = false;
    channel.onClose(() => {
      closed = true;
    });
    socket.emit("error", new Error("reset"));
    await tick(5);
    expect(closed).toBe(true);
    channel.close();
  });
});
