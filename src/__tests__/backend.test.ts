import { describe, expect, test } from "bun:test";

import type { RobotCredentialTerminal } from "@burdenoff/ui-engine/terminal";

import {
  type SessionOpeners,
  type SshLogin,
  type TerminalActContext,
  type TerminalActResult,
  type TerminalConnection,
  TerminalDeskBackend,
  type TerminalDeskBackendOptions,
  type TerminalSessionEvent,
} from "../backend.js";
import type { ScreenSnapshot } from "../screen.js";
import type { TerminalSession } from "../session.js";
import { FakeSession, screen, testLookup, tick } from "./helpers.js";

const REF = "tc_ABCDEFGHIJKLMNOP";
const SECRET_REF = "sr_ABCDEFGHIJKLMNOP";
const KEY_REF = "sr_KEYKEYKEYKEYKEYK";
const CANARY = "Canary-pw-9271";
const FINGERPRINT = `SHA256:${"A".repeat(43)}`;

const TN3270: RobotCredentialTerminal = {
  protocol: "tn3270",
  host: "mainframe.example.com",
  port: 992,
};
const TN5250: RobotCredentialTerminal = {
  protocol: "tn5250",
  host: "ibmi.example.com",
  port: 992,
};
const SSH: RobotCredentialTerminal = {
  protocol: "ssh",
  host: "127.0.0.1",
  port: 22,
  hostKeyFingerprint: FINGERPRINT,
};
const TELNET: RobotCredentialTerminal = {
  protocol: "telnet",
  host: "unix.example.com",
  port: 23,
  allowPlaintext: true,
};

/** A 3270 sign-on screen: a displayed user field and a non-display password field. */
function signOn(): ScreenSnapshot {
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

function menu(): ScreenSnapshot {
  return screen(
    ["ISPF PRIMARY OPTION MENU", "OPTION ===>", "", ""],
    [{ row: 1, col: 1, length: 30, protected: true, hidden: false }],
  );
}

interface Harness {
  backend: TerminalDeskBackend;
  sessions: FakeSession[];
  logins: SshLogin[];
  events: TerminalSessionEvent[];
  timers: Array<{ ms: number; fire: () => void; cancelled: boolean }>;
}

function harness(
  screens: ScreenSnapshot[] = [signOn(), menu()],
  options: Partial<TerminalDeskBackendOptions> & { noTn3270?: boolean } = {},
): Harness {
  const sessions: FakeSession[] = [];
  const logins: SshLogin[] = [];
  const events: TerminalSessionEvent[] = [];
  const timers: Harness["timers"] = [];
  const make = (protocol: FakeSession["protocol"]) => {
    const session = new FakeSession(protocol, screens);
    sessions.push(session);
    return Promise.resolve<TerminalSession>(session);
  };
  const openers: SessionOpeners = {
    ...(options.noTn3270 ? {} : { tn3270: () => make("tn3270") }),
    tn5250: () => make("tn5250"),
    ssh: (_settings, login) => {
      logins.push(login);
      return make("ssh");
    },
    telnet: () => make("telnet"),
  };
  const backend = new TerminalDeskBackend({
    openers,
    lookup: testLookup,
    allowPrivateAddresses: true,
    onEvent: (event) => events.push(event),
    setTimer: (fire, ms) => {
      const timer = { ms, fire, cancelled: false };
      timers.push(timer);
      return { cancel: () => void (timer.cancelled = true) };
    },
    ...options,
  });
  return { backend, sessions, logins, events, timers };
}

function context(
  settings: unknown,
  overrides: Partial<TerminalActContext> & {
    connection?: Partial<TerminalConnection> | null;
  } = {},
): TerminalActContext {
  const { connection, ...rest } = overrides;
  return {
    resolveConnection: (ref) =>
      Promise.resolve(
        connection === null || ref !== REF
          ? null
          : {
              settings,
              username: "robot",
              credentialSecretRef: KEY_REF,
              ...connection,
            },
      ),
    resolveSecret: (ref) =>
      Promise.resolve(ref === SECRET_REF || ref === KEY_REF ? CANARY : null),
    ...rest,
  };
}

async function act(
  h: Harness,
  action: unknown,
  ctx: TerminalActContext,
  key = "job-1",
): Promise<TerminalActResult> {
  return h.backend.act({ sessionKey: key, action, context: ctx });
}

function codeOf(result: TerminalActResult): string | undefined {
  return result.ok ? undefined : result.error.code;
}

function reasonOf(result: TerminalActResult): unknown {
  return result.ok ? undefined : result.error.detail?.reason;
}

const connect = { type: "terminal.connect", connectionRef: REF };
const passwordStep = {
  type: "terminal.secret_fill",
  target: { by: "terminal", field: { afterLabel: "CANARY ===>" } },
  secretRef: SECRET_REF,
  expectedScreen: { equals: "SIGN ON TO TSO" },
};

/** The contract's refusal of a connect cancelled while it opens (section 16.5). */
function expectCancelledConnect(result: TerminalActResult): void {
  expect([codeOf(result), reasonOf(result)]).toEqual([
    "TERMINAL_CONNECT_FAILED",
    "cancelled",
  ]);
}

describe("capabilities (desk contract v3, TM10)", () => {
  test("reports the terminal kind, the seven actions and the protocols it speaks", () => {
    const caps = harness().backend.capabilities();
    expect(caps.deskContractVersion).toBe(3);
    expect(caps.targetKinds).toEqual(["terminal"]);
    expect(caps.actions).toHaveLength(7);
    expect(caps.terminalProtocols).toEqual([
      "tn3270",
      "tn5250",
      "ssh",
      "telnet",
    ]);
  });

  test("offers no tn3270 without a pinned s3270", async () => {
    const h = harness(undefined, { noTn3270: true });
    expect(h.backend.capabilities().terminalProtocols).toEqual([
      "tn5250",
      "ssh",
      "telnet",
    ]);
    const result = await act(h, connect, context(TN3270));
    expect(codeOf(result)).toBe("UNSUPPORTED_ON_DESK");
    expect(reasonOf(result)).toBe("PROTOCOL_MISSING");
  });
});

describe("connect", () => {
  test("opens a session and returns the first screen as untrusted text", async () => {
    const h = harness();
    const result = await act(h, connect, context(TN3270));
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.protocol).toBe("tn3270");
    expect(result.untrusted).toBe(true);
    expect(result.screen?.text).toContain("SIGN ON TO TSO");
    expect(h.backend.openSessions).toBe(1);
    expect(h.events).toEqual([{ kind: "opened", protocol: "tn3270" }]);
    expect(h.timers[0]?.ms).toBe(900_000);
  });

  test("refuses an action that is not a valid terminal step, without echoing it", async () => {
    const h = harness();
    const result = await act(
      h,
      {
        type: "terminal.connect",
        host: "evil.example.com",
        password: CANARY,
      },
      context(TN3270),
    );
    expect(codeOf(result)).toBe("UNSUPPORTED_ON_DESK");
    expect(reasonOf(result)).toBe("INVALID_ACTION");
    expect(JSON.stringify(result)).not.toContain(CANARY);
    expect(JSON.stringify(result)).not.toContain("evil.example.com");
  });

  test("refuses a bad session key", async () => {
    const h = harness();
    expect(reasonOf(await act(h, connect, context(TN3270), "bad key"))).toBe(
      "SESSION_KEY",
    );
  });

  test("an unknown or expired connection reference does not connect", async () => {
    const h = harness();
    const result = await act(h, connect, context(TN3270, { connection: null }));
    expect(codeOf(result)).toBe("TERMINAL_CONNECT_FAILED");
    expect(h.sessions).toHaveLength(0);
  });

  test("TM2: telnet without allowPlaintext is refused before anything opens", async () => {
    const h = harness();
    const result = await act(
      h,
      connect,
      context({ protocol: "telnet", host: "unix.example.com", port: 23 }),
    );
    expect(codeOf(result)).toBe("TERMINAL_PLAINTEXT_NOT_ALLOWED");
    expect(h.sessions).toHaveLength(0);
  });

  test("TM2: settings that try to turn TLS verification off are refused", async () => {
    const h = harness();
    const result = await act(
      h,
      connect,
      context({ ...TN3270, tls: { rejectUnauthorized: false } }),
    );
    expect(codeOf(result)).toBe("UNSUPPORTED_ON_DESK");
    expect(reasonOf(result)).toBe("CONNECTION_SETTINGS");
    expect(h.sessions).toHaveLength(0);
  });

  test("TM2: a TLS server name that would turn the name check off is refused", async () => {
    for (const serverName of ["any", "ANY", "DNS:host", "IP:10.0.0.1", "a b"]) {
      const h = harness();
      const result = await act(
        h,
        connect,
        context({ ...TN3270, tls: { serverName } }),
      );
      expect(codeOf(result)).toBe("UNSUPPORTED_ON_DESK");
      expect(reasonOf(result)).toBe("CONNECTION_SETTINGS");
      expect(h.sessions).toHaveLength(0);
    }
    for (const serverName of ["mainframe.example.com", "10.0.0.1", "::1"]) {
      const h = harness();
      const result = await act(
        h,
        connect,
        context({ ...TN3270, tls: { serverName } }),
      );
      expect(result.ok).toBe(true);
    }
  });

  test("TM3: SSH without a pinned host key is refused", async () => {
    const h = harness();
    const result = await act(
      h,
      connect,
      context({ protocol: "ssh", host: "127.0.0.1", port: 22 }),
    );
    expect(codeOf(result)).toBe("UNSUPPORTED_ON_DESK");
    expect(h.sessions).toHaveLength(0);
  });

  test("TM7: the caller's policy hook refuses a host", async () => {
    const h = harness();
    const seen: string[] = [];
    const result = await act(
      h,
      connect,
      context(TN3270, {
        checkHost: (host) => {
          seen.push(`${host.protocol} ${host.host}:${host.port}`);
          return false;
        },
      }),
    );
    expect(codeOf(result)).toBe("URL_BLOCKED");
    expect(seen).toEqual(["tn3270 mainframe.example.com:992"]);
    expect(h.sessions).toHaveLength(0);
  });

  test("TM7: the machine's own hook refuses a host the policy allows", async () => {
    const h = harness(undefined, { hostCheck: () => Promise.resolve(false) });
    const result = await act(
      h,
      connect,
      context(TN3270, { checkHost: () => true }),
    );
    expect(codeOf(result)).toBe("URL_BLOCKED");
  });

  test("SSH takes the user name and resolves the one-time credential", async () => {
    const h = harness([screen(["$ "])]);
    const result = await act(h, connect, context(SSH));
    expect(result.ok).toBe(true);
    expect(h.logins).toEqual([{ username: "robot", password: CANARY }]);
  });

  test("SSH takes a private key when the secret is one", async () => {
    const h = harness([screen(["$ "])]);
    // Only the PEM armour matters here; it is built at run time so no key-shaped literal sits in the source.
    const armour = ["OPENSSH", "PRIVATE", "KEY"].join(" ");
    const key = `-----BEGIN ${armour}-----\nnot-a-key\n-----END ${armour}-----`;
    const ctx = context(SSH, { resolveSecret: () => Promise.resolve(key) });
    expect((await act(h, connect, ctx)).ok).toBe(true);
    expect(h.logins[0]).toEqual({ username: "robot", privateKey: key });
  });

  test("SSH without a user name, a credential reference or a credential does not connect", async () => {
    const h = harness([screen(["$ "])]);
    expect(
      reasonOf(
        await act(
          h,
          connect,
          context(SSH, { connection: { username: "a b" } }),
        ),
      ),
    ).toBe("ssh_username");
    expect(
      reasonOf(
        await act(
          h,
          connect,
          context(SSH, { connection: { credentialSecretRef: undefined } }),
        ),
      ),
    ).toBe("ssh_credential");
    expect(
      reasonOf(
        await act(
          h,
          connect,
          context(SSH, { resolveSecret: () => Promise.resolve(null) }),
        ),
      ),
    ).toBe("ssh_credential");
    expect(h.sessions).toHaveLength(0);
  });

  test("every protocol has its opener", async () => {
    for (const settings of [TN5250, TELNET]) {
      const h = harness([screen(["READY"])]);
      const result = await act(h, connect, context(settings));
      expect(result.ok ? result.protocol : undefined).toBe(settings.protocol);
    }
  });

  test("a second connect for the same key replaces the first session", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    await act(h, connect, context(TN3270));
    expect(h.sessions[0]?.closed).toBe(true);
    expect(h.backend.openSessions).toBe(1);
    expect(
      h.events.map((e) => (e.kind === "closed" ? e.reason : e.kind)),
    ).toEqual(["opened", "replaced", "opened"]);
  });

  test("a connect cancelled before it opens never opens a session", async () => {
    const controller = new AbortController();
    const h = harness();
    const ctx = context(TN3270, {
      signal: controller.signal,
      resolveConnection: () => {
        controller.abort();
        return Promise.resolve({ settings: TN3270 });
      },
    });
    const result = await act(h, connect, ctx);
    expectCancelledConnect(result);
    expect(h.sessions).toHaveLength(0);
    expect(h.backend.openSessions).toBe(0);
  });

  test("an opener that throws becomes a result, never an exception", async () => {
    const backend = new TerminalDeskBackend({
      lookup: testLookup,
      openers: {
        tn5250: () => Promise.reject(new Error("socket\nexploded")),
        ssh: () => Promise.reject(new Error("no")),
        telnet: () => Promise.reject(new Error("no")),
      },
    });
    const result = await backend.act({
      sessionKey: "k",
      action: connect,
      context: context(TN5250),
    });
    expect(codeOf(result)).toBe("DESK_UNAVAILABLE");
    expect(result.ok ? "" : String(result.error.detail?.cause)).toBe(
      "socket exploded",
    );
  });
});

describe("secret_fill (TM1)", () => {
  test("types the secret only into the non-display field on the expected screen", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    const result = await act(h, passwordStep, context(TN3270));
    expect(result.ok).toBe(true);
    expect(h.sessions[0]?.calls).toContain("move 3,15");
    expect(h.sessions[0]?.calls).toContain("erase");
    expect(h.sessions[0]?.calls).toContain(`type ${CANARY.length}`);
  });

  test("refuses a secret longer than the room left in the field (no overflow into the next field)", async () => {
    const h = harness([
      screen(
        ["SIGN ON TO TSO", "CANARY ===> ", "NEXT ===> ", ""],
        [
          { row: 1, col: 1, length: 14, protected: true, hidden: false },
          { row: 2, col: 1, length: 12, protected: true, hidden: false },
          { row: 2, col: 13, length: 8, protected: false, hidden: true },
          { row: 3, col: 1, length: 10, protected: true, hidden: false },
          { row: 3, col: 11, length: 8, protected: false, hidden: false },
        ],
      ),
    ]);
    await act(h, connect, context(TN3270));
    const result = await act(
      h,
      {
        ...passwordStep,
        target: { by: "terminal", position: { row: 2, col: 19 } },
      },
      context(TN3270),
    );
    expect(codeOf(result)).toBe("TERMINAL_SECRET_FIELD_MISMATCH");
    expect(reasonOf(result)).toBe("SECRET_LONGER_THAN_FIELD");
    expect(h.sessions[0]?.calls.some((c) => c.startsWith("type"))).toBe(false);
  });

  test("refuses when the expected screen is not showing", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    const result = await act(
      h,
      { ...passwordStep, expectedScreen: { equals: "SIGN ON TO CICS" } },
      context(TN3270),
    );
    expect(codeOf(result)).toBe("TERMINAL_SECRET_FIELD_MISMATCH");
    expect(reasonOf(result)).toBe("EXPECTED_SCREEN_ABSENT");
    expect(h.sessions[0]?.calls.some((c) => c.startsWith("type"))).toBe(false);
  });

  test("refuses a displayed field (the user id field)", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    const result = await act(
      h,
      {
        ...passwordStep,
        target: { by: "terminal", field: { afterLabel: "USERID   ===>" } },
      },
      context(TN3270),
    );
    expect(codeOf(result)).toBe("TERMINAL_SECRET_FIELD_MISMATCH");
    expect(reasonOf(result)).toBe("FIELD_IS_DISPLAYED");
  });

  test("refuses a protected position and a field that is not there", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    const protectedSpot = await act(
      h,
      {
        ...passwordStep,
        target: { by: "terminal", position: { row: 1, col: 1 } },
      },
      context(TN3270),
    );
    expect(codeOf(protectedSpot)).toBe("TERMINAL_SECRET_FIELD_MISMATCH");
    const missing = await act(
      h,
      {
        ...passwordStep,
        target: { by: "terminal", field: { afterLabel: "NO SUCH LABEL" } },
      },
      context(TN3270),
    );
    expect(reasonOf(missing)).toBe("FIELD_NOT_FOUND");
  });

  test("refuses when the one-time secret is unavailable or holds a control character", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    const gone = await act(
      h,
      passwordStep,
      context(TN3270, { resolveSecret: () => Promise.resolve(null) }),
    );
    expect(reasonOf(gone)).toBe("SECRET_UNAVAILABLE");
    const control = await act(
      h,
      passwordStep,
      context(TN3270, { resolveSecret: () => Promise.resolve("a\nb") }),
    );
    expect(reasonOf(control)).toBe("SECRET_CONTROL_CHARACTERS");
  });

  test("on a VT screen it types at the prompt and masks the echo in every read", async () => {
    const h = harness([
      screen(["login: robot", "Password: "], [], {
        cursor: { row: 2, col: 11 },
      }),
    ]);
    await act(h, connect, context(SSH));
    const session = h.sessions[0];
    if (!session) throw new Error("no session");
    session.echo = true;
    const fill = await act(
      h,
      {
        type: "terminal.secret_fill",
        target: { by: "terminal", text: { equals: "Password:" } },
        secretRef: SECRET_REF,
        expectedScreen: { equals: "Password:" },
      },
      context(SSH),
    );
    expect(fill.ok).toBe(true);
    const read = await act(h, { type: "terminal.read" }, context(SSH));
    expect(read.ok && read.screen?.text).toContain("*".repeat(CANARY.length));
    expect(JSON.stringify(read)).not.toContain(CANARY);
  });

  test("on a VT screen a position off the cursor's row is refused", async () => {
    const h = harness([
      screen(["login: robot", "Password: "], [], {
        cursor: { row: 2, col: 11 },
      }),
    ]);
    await act(h, connect, context(SSH));
    const result = await act(
      h,
      {
        ...passwordStep,
        target: { by: "terminal", position: { row: 1, col: 1 } },
        expectedScreen: { equals: "Password:" },
      },
      context(SSH),
    );
    expect(codeOf(result)).toBe("TERMINAL_SECRET_FIELD_MISMATCH");
    expect(reasonOf(result)).toBe("VT_CURSOR_ROW");
  });
});

describe("type, key, read and wait", () => {
  test("TM4: typed text with a control character is refused", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    for (const text of ["abc\nPF(3)", "x\u001b[2J", "\u0000"]) {
      const result = await act(
        h,
        {
          type: "terminal.type",
          target: { by: "terminal", field: { afterLabel: "USERID   ===>" } },
          text,
        },
        context(TN3270),
      );
      expect(reasonOf(result)).toBe("CONTROL_CHARACTERS");
    }
    expect(h.sessions[0]?.calls.some((c) => c.startsWith("type"))).toBe(false);
  });

  test("types into an input field from its start, and refuses protected text", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    const ok = await act(
      h,
      {
        type: "terminal.type",
        target: { by: "terminal", field: { at: { row: 2, col: 15 } } },
        text: "IBMUSER",
      },
      context(TN3270),
    );
    expect(ok.ok).toBe(true);
    expect(h.sessions[0]?.calls).toEqual(
      expect.arrayContaining(["move 2,15", "erase", "type 7"]),
    );
    const bad = await act(
      h,
      {
        type: "terminal.type",
        target: { by: "terminal", text: { equals: "SIGN ON" } },
        text: "x",
      },
      context(TN3270),
    );
    expect(codeOf(bad)).toBe("TARGET_NOT_FOUND");
    expect(reasonOf(bad)).toBe("NOT_AN_INPUT_FIELD");
  });

  test("TM1: plain text does not go into a hidden field, however the step names it", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    for (const target of [
      { field: { afterLabel: "CANARY ===>" } },
      { field: { at: { row: 3, col: 15 } } },
      { position: { row: 3, col: 15 } },
      { position: { row: 3, col: 20 } },
    ]) {
      const result = await act(
        h,
        {
          type: "terminal.type",
          target: { by: "terminal", ...target },
          text: "hunter2",
        },
        context(TN3270),
      );
      expect([codeOf(result), reasonOf(result)]).toEqual([
        "UNSUPPORTED_ON_DESK",
        "SECRET_TARGET",
      ]);
    }
    // Nor past the end of a displayed field into the hidden one after it.
    const user = (text: string) =>
      act(
        h,
        {
          type: "terminal.type",
          target: { by: "terminal", field: { at: { row: 2, col: 15 } } },
          text,
        },
        context(TN3270),
      );
    expect(reasonOf(await user("IBMUSER hunter2"))).toBe("SECRET_TARGET");
    const calls = h.sessions[0]?.calls.join(" ");
    expect(calls).not.toContain("move");
    expect(calls).not.toContain("type");
    expect((await user("IBMUSER8")).ok).toBe(true);
  });

  test("text longer than its field still runs on into fields that are displayed", async () => {
    const h = harness([
      screen(
        ["DATE __ / ____", "PASS"],
        [
          { row: 1, col: 1, length: 5, protected: true, hidden: false },
          { row: 1, col: 6, length: 2, protected: false, hidden: false },
          { row: 1, col: 11, length: 4, protected: false, hidden: false },
          { row: 2, col: 6, length: 8, protected: false, hidden: true },
        ],
      ),
    ]);
    await act(h, connect, context(TN3270));
    const type = (text: string) =>
      act(
        h,
        {
          type: "terminal.type",
          target: { by: "terminal", position: { row: 1, col: 6 } },
          text,
        },
        context(TN3270),
      );
    expect((await type("122026")).ok).toBe(true);
    expect(reasonOf(await type("1220261"))).toBe("SECRET_TARGET");
  });

  test("TM1: on a VT screen plain text is not typed at a password prompt", async () => {
    const at = async (line: string, text = "hunter2") => {
      const h = harness([
        screen(["$ ", line], [], {
          cursor: { row: 2, col: line.length + 1 },
          cols: 100,
        }),
      ]);
      await act(h, connect, context(SSH));
      // A position on the cursor's row: the step itself does not say what it types into.
      const result = await act(
        h,
        {
          type: "terminal.type",
          target: { by: "terminal", position: { row: 2, col: 1 } },
          text,
        },
        context(SSH),
      );
      return result.ok ? "typed" : reasonOf(result);
    };
    for (const prompt of [
      "Password: ",
      "[sudo] password for robot: ",
      "robot@unix.example.com's password: ",
      "Enter passphrase for key '/home/robot/.ssh/id_ed25519': ",
      "New password (again): ",
      "Password (8 to 12 characters):",
      "Enter PIN: ",
      "Verification code: ",
    ]) {
      expect([prompt, await at(prompt)]).toEqual([prompt, "SECRET_TARGET"]);
    }
    for (const prompt of [
      "login: ",
      "$ ",
      "robot@host:~/password-tools$ ",
      "Reset password (y/n): ",
      "1. Change password  2. Exit  Option: ",
      "Opinion: ",
    ]) {
      expect([prompt, await at(prompt)]).toEqual([prompt, "typed"]);
    }
    // An empty answer gives nothing away.
    expect(await at("Password: ", "")).toBe("typed");
  });

  test("a VT step types at the cursor when its text target is on screen", async () => {
    const h = harness([screen(["$ "], [], { cursor: { row: 1, col: 3 } })]);
    await act(h, connect, context(SSH));
    const ok = await act(
      h,
      {
        type: "terminal.type",
        target: { by: "terminal", text: { equals: "$" } },
        text: "ls",
      },
      context(SSH),
    );
    expect(ok.ok).toBe(true);
    const missing = await act(
      h,
      {
        type: "terminal.type",
        target: { by: "terminal", text: { equals: "#" } },
        text: "ls",
      },
      context(SSH),
    );
    expect(codeOf(missing)).toBe("TARGET_NOT_FOUND");
  });

  test("key presses go to the session; read returns the screen or the text at a target", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    expect(
      (await act(h, { type: "terminal.key", key: "ENTER" }, context(TN3270)))
        .ok,
    ).toBe(true);
    const whole = await act(h, { type: "terminal.read" }, context(TN3270));
    expect(
      whole.ok && whole.screen?.text.startsWith("ISPF PRIMARY OPTION MENU"),
    ).toBe(true);
    const part = await act(
      h,
      {
        type: "terminal.read",
        target: { by: "terminal", position: { row: 1, col: 1, length: 4 } },
      },
      context(TN3270),
    );
    expect(part.ok && part.value).toBe("ISPF");
  });

  test("a read at a non-display field returns nothing", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    const result = await act(
      h,
      {
        type: "terminal.read",
        target: { by: "terminal", field: { at: { row: 3, col: 15 } } },
      },
      context(TN3270),
    );
    expect(result.ok && result.value).toBe("");
  });

  test("wait returns once the text appears", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    setTimeout(() => h.sessions[0]?.advance(), 20);
    const result = await act(
      h,
      {
        type: "terminal.wait",
        text: { equals: "PRIMARY OPTION" },
        timeoutMs: 2_000,
      },
      context(TN3270),
    );
    expect(result.ok).toBe(true);
  });

  test("wait times out with TERMINAL_WAIT_TIMEOUT", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    const result = await act(
      h,
      { type: "terminal.wait", text: { equals: "NEVER" }, timeoutMs: 150 },
      context(TN3270),
    );
    expect(codeOf(result)).toBe("TERMINAL_WAIT_TIMEOUT");
  });

  test("wait stops when the host ends the session", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    setTimeout(() => void h.sessions[0]?.close(), 20);
    const result = await act(
      h,
      { type: "terminal.wait", text: { equals: "NEVER" }, timeoutMs: 5_000 },
      context(TN3270),
    );
    expect(codeOf(result)).toBe("DESK_UNAVAILABLE");
  });

  test("an action without an open session is refused; disconnect without one is fine", async () => {
    const h = harness();
    expect(
      reasonOf(await act(h, { type: "terminal.read" }, context(TN3270))),
    ).toBe("no_session");
    expect(
      (await act(h, { type: "terminal.disconnect" }, context(TN3270))).ok,
    ).toBe(true);
  });

  test("an action after the host closed the session reports it and forgets the session", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    await h.sessions[0]?.close();
    const result = await act(h, { type: "terminal.read" }, context(TN3270));
    expect(reasonOf(result)).toBe("session_closed");
    expect(h.backend.openSessions).toBe(0);
  });
});

describe("closing sessions (TM6)", () => {
  test("disconnect closes the session", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    expect(
      (await act(h, { type: "terminal.disconnect" }, context(TN3270))).ok,
    ).toBe(true);
    expect(h.sessions[0]?.closed).toBe(true);
    expect(h.events.at(-1)).toEqual({
      kind: "closed",
      protocol: "tn3270",
      reason: "disconnect",
    });
  });

  test("the idle timer closes the session; every action restarts it", async () => {
    const h = harness();
    await act(h, connect, context({ ...TN3270, idleTimeoutSeconds: 60 }));
    expect(h.timers[0]?.ms).toBe(60_000);
    await act(h, { type: "terminal.read" }, context(TN3270));
    expect(h.timers[0]?.cancelled).toBe(true);
    h.timers.at(-1)?.fire();
    await tick();
    expect(h.sessions[0]?.closed).toBe(true);
    expect(h.events.at(-1)).toEqual({
      kind: "closed",
      protocol: "tn3270",
      reason: "idle",
    });
  });

  test("a cancelled action closes its session", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    const controller = new AbortController();
    const pending = act(
      h,
      { type: "terminal.wait", text: { equals: "NEVER" }, timeoutMs: 10_000 },
      context(TN3270, { signal: controller.signal }),
    );
    setTimeout(() => controller.abort(), 20);
    const result = await pending;
    expect(result.ok).toBe(false);
    expect(h.sessions[0]?.closed).toBe(true);
    expect(h.backend.openSessions).toBe(0);
  });

  test("an action whose signal is already aborted closes the session first", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    const controller = new AbortController();
    controller.abort();
    const result = await act(
      h,
      { type: "terminal.read" },
      context(TN3270, { signal: controller.signal }),
    );
    expect(reasonOf(result)).toBe("cancelled");
    expect(h.sessions[0]?.closed).toBe(true);
  });

  test("the kill switch closes every session and refuses actions", async () => {
    let killed = false;
    const h = harness(undefined, { killSwitchEngaged: () => killed });
    await act(h, connect, context(TN3270), "a");
    await act(h, connect, context(TN3270), "b");
    killed = true;
    const result = await act(
      h,
      { type: "terminal.read" },
      context(TN3270),
      "a",
    );
    expect(codeOf(result)).toBe("KILL_SWITCH");
    expect(h.sessions.every((s) => s.closed)).toBe(true);
    expect(h.backend.openSessions).toBe(0);
  });

  test("stop closes every session and refuses new ones", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    await h.backend.stop();
    expect(h.sessions[0]?.closed).toBe(true);
    expect(reasonOf(await act(h, connect, context(TN3270)))).toBe("stopped");
  });

  test("a session that fails to close is still forgotten", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    const session = h.sessions[0];
    if (!session) throw new Error("no session");
    session.close = () => Promise.reject(new Error("already gone"));
    await h.backend.closeAll("shutdown");
    expect(h.backend.openSessions).toBe(0);
  });

  test("actions on one session run one after the other", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    const results = await Promise.all([
      act(h, { type: "terminal.key", key: "ENTER" }, context(TN3270)),
      act(h, { type: "terminal.read" }, context(TN3270)),
    ]);
    expect(results.every((r) => r.ok)).toBe(true);
    const calls = h.sessions[0]?.calls ?? [];
    expect(calls.indexOf("key ENTER")).toBeLessThan(
      calls.lastIndexOf("snapshot"),
    );
  });
});

/**
 * A harness whose openers wait until the test lets each one finish. They
 * ignore their signal, as the worst opener would, unless `obedient` is set.
 */
function gated(
  options: Partial<TerminalDeskBackendOptions> & { obedient?: boolean } = {},
) {
  const { obedient, ...rest } = options;
  const opened: FakeSession[] = [];
  const release: Array<() => void> = [];
  const open = (
    _settings: RobotCredentialTerminal,
    _timeoutMs: number,
    signal: AbortSignal,
  ) =>
    new Promise<TerminalSession>((resolve, reject) => {
      const session = new FakeSession("tn5250", [signOn(), menu()]);
      const index = release.push(() => resolve(session)) - 1;
      opened[index] = session;
      if (obedient)
        signal.addEventListener("abort", () => {
          session.closedFlag = true;
          reject(new Error("aborted by the opener"));
        });
    });
  const h = harness(undefined, {
    openers: {
      tn5250: open,
      ssh: () => Promise.reject(new Error("not used")),
      telnet: () => Promise.reject(new Error("not used")),
    },
    endedConnectWaitMs: 10,
    ...rest,
  });
  return { ...h, opened, release };
}

describe("a connect that is still opening (TM6)", () => {
  const disconnect = { type: "terminal.disconnect" };

  test("of two connects at once for one key, the newer wins and the older leaves nothing open", async () => {
    const h = gated();
    const first = act(h, connect, context(TN5250));
    await tick();
    const second = act(h, connect, context(TN5250));
    await tick(30);
    expect(h.release).toHaveLength(2);
    // The older opener finishes last: it must not take the key back.
    h.release[1]?.();
    expect((await second).ok).toBe(true);
    h.release[0]?.();
    const refused = await first;
    expect(codeOf(refused)).toBe("DESK_UNAVAILABLE");
    expect(reasonOf(refused)).toBe("replaced");
    expect(h.opened.map((s) => s.closed)).toEqual([true, false]);
    expect(h.backend.openSessions).toBe(1);
    expect(h.backend.openingSessions).toBe(0);
    await h.backend.stop();
    expect(h.opened.map((s) => s.closed)).toEqual([true, true]);
  });

  test("a replacing connect waits for the older one to let go before it opens", async () => {
    const h = gated({ obedient: true, endedConnectWaitMs: 5_000 });
    const first = act(h, connect, context(TN5250));
    await tick();
    const second = act(h, connect, context(TN5250));
    expect(reasonOf(await first)).toBe("replaced");
    await tick();
    h.release[1]?.();
    expect((await second).ok).toBe(true);
    expect(h.opened.map((s) => s.closed)).toEqual([true, false]);
  });

  test("connects for different keys do not disturb each other", async () => {
    const h = gated();
    const first = act(h, connect, context(TN5250), "a");
    const second = act(h, connect, context(TN5250), "b");
    await tick();
    for (const release of h.release) release();
    expect([(await first).ok, (await second).ok]).toEqual([true, true]);
    expect(h.backend.openSessions).toBe(2);
  });

  test("stop refuses it and its session is closed, however late the opener finishes", async () => {
    const h = gated();
    const pending = act(h, connect, context(TN5250));
    await tick();
    await h.backend.stop();
    h.release[0]?.();
    expect(reasonOf(await pending)).toBe("stopped");
    expect(h.opened[0]?.closed).toBe(true);
    expect(h.backend.openSessions).toBe(0);
    expect(h.events).toEqual([]);
  });

  test("the kill switch refuses it, with or without another action to notice", async () => {
    let killed = false;
    const h = gated({ killSwitchEngaged: () => killed });
    const pending = act(h, connect, context(TN5250), "a");
    const other = act(h, connect, context(TN5250), "b");
    await tick();
    killed = true;
    h.release[0]?.();
    expect(codeOf(await pending)).toBe("KILL_SWITCH");
    const noticed = await act(
      h,
      { type: "terminal.read" },
      context(TN5250),
      "c",
    );
    expect(codeOf(noticed)).toBe("KILL_SWITCH");
    h.release[1]?.();
    expect(codeOf(await other)).toBe("KILL_SWITCH");
    expect(h.opened.map((s) => s.closed)).toEqual([true, true]);
    expect(h.backend.openSessions).toBe(0);
  });

  test("a disconnect ends it, and a connect sent after the disconnect is kept", async () => {
    const h = gated();
    const first = act(h, connect, context(TN5250));
    await tick();
    const closing = act(h, disconnect, context(TN5250));
    const second = act(h, connect, context(TN5250));
    await tick(30);
    h.release[1]?.();
    h.release[0]?.();
    expect((await closing).ok).toBe(true);
    expectCancelledConnect(await first);
    expect((await second).ok).toBe(true);
    expect(h.opened.map((s) => s.closed)).toEqual([true, false]);
  });

  test("a cancel during the opener closes the new session, even when closing it fails", async () => {
    const controller = new AbortController();
    const h = gated();
    const pending = act(
      h,
      connect,
      context(TN5250, { signal: controller.signal }),
    );
    await tick();
    controller.abort();
    const session = h.opened[0];
    if (!session) throw new Error("no session");
    let closes = 0;
    session.close = () => {
      closes++;
      return Promise.reject(new Error("already gone"));
    };
    h.release[0]?.();
    expectCancelledConnect(await pending);
    expect(closes).toBe(1);
    expect(h.backend.openSessions).toBe(0);
  });

  test("a connect whose signal is already aborted opens nothing", async () => {
    const h = gated();
    const result = await act(
      h,
      connect,
      context(TN5250, { signal: AbortSignal.abort() }),
    );
    expectCancelledConnect(result);
    expect(h.release).toHaveLength(0);
  });

  test("a cancel while the first screen is read closes the session at once", async () => {
    const controller = new AbortController();
    const h = gated();
    const pending = act(
      h,
      connect,
      context(TN5250, { signal: controller.signal }),
    );
    await tick();
    const session = h.opened[0];
    if (!session) throw new Error("no session");
    let failRead = () => {};
    session.snapshot = () =>
      new Promise((_resolve, reject) => {
        failRead = () => reject(new Error("the session closed"));
      });
    h.release[0]?.();
    await tick();
    expect(h.backend.openSessions).toBe(1);
    controller.abort();
    // The read has not returned yet.
    expect(h.backend.openSessions).toBe(0);
    expect(session.closed).toBe(true);
    failRead();
    expectCancelledConnect(await pending);
    expect(
      h.events.map((e) => (e.kind === "closed" ? e.reason : e.kind)),
    ).toEqual(["opened", "cancelled"]);
  });

  test("a connect that cannot read its first screen leaves no session open", async () => {
    const h = gated();
    const pending = act(h, connect, context(TN5250));
    await tick();
    const session = h.opened[0];
    if (!session) throw new Error("no session");
    session.snapshot = () => Promise.reject(new Error("host went away"));
    h.release[0]?.();
    expect((await pending).ok).toBe(false);
    expect(session.closed).toBe(true);
    expect(h.backend.openSessions).toBe(0);
  });
});

describe("an old session of a key never closes the newer one (TM6)", () => {
  test("its idle timer and its queued actions leave the newer session open", async () => {
    const h = harness();
    await act(h, connect, context(TN3270));
    const oldTimer = h.timers[0];
    const controller = new AbortController();
    const waiting = act(
      h,
      { type: "terminal.wait", text: { equals: "NEVER" }, timeoutMs: 10_000 },
      context(TN3270, { signal: controller.signal }),
    );
    const read = act(h, { type: "terminal.read" }, context(TN3270));
    const disconnect = act(h, { type: "terminal.disconnect" }, context(TN3270));
    await tick();
    expect((await act(h, connect, context(TN3270))).ok).toBe(true);
    controller.abort();
    oldTimer?.fire();
    expect(reasonOf(await waiting)).toBe("session_closed");
    expect(reasonOf(await read)).toBe("session_closed");
    expect((await disconnect).ok).toBe(true);
    expect(h.sessions.map((s) => s.closed)).toEqual([true, false]);
    expect(h.backend.openSessions).toBe(1);
  });
});
