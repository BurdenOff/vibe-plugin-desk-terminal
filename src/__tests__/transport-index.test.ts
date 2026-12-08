import { afterAll, describe, expect, test } from "bun:test";
import { createServer, type Server } from "node:net";
import { createServer as createTlsServer } from "node:tls";

import type { RobotCredentialTerminal } from "@burdenoff/ui-engine/terminal";

import { TerminalDeskBackend } from "../backend.js";
import createPlugin, {
  createDeskTerminalPlugin,
  DESK_TERMINAL_CONFIG,
  realOpeners,
  TERMINAL_PROVIDER_TYPE,
} from "../index.js";
import { isPlaintext, isTlsError, openStream } from "../transport.js";
import { makeCertificate } from "./fixtures/hosts.js";
import {
  FakeSession,
  fakeHost,
  profile,
  recordingLogger,
  screen,
  startError,
  testLookup,
  tick,
} from "./helpers.js";

const servers: Server[] = [];
afterAll(() => {
  for (const server of servers) server.close();
});

async function listen(server: Server): Promise<number> {
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  return typeof address === "object" && address ? address.port : 0;
}

const cert = makeCertificate();

describe("openStream (TM2)", () => {
  test("plaintext is only telnet or allowPlaintext", () => {
    expect(
      isPlaintext({
        protocol: "telnet",
        host: "h",
        port: 23,
        allowPlaintext: true,
      }),
    ).toBe(true);
    expect(
      isPlaintext({
        protocol: "tn5250",
        host: "h",
        port: 23,
        allowPlaintext: true,
      }),
    ).toBe(true);
    expect(isPlaintext({ protocol: "tn5250", host: "h", port: 992 })).toBe(
      false,
    );
  });

  test.skipIf(cert === null)(
    "an untrusted certificate fails; the connection's CA and server name are accepted",
    async () => {
      if (!cert) return;
      const port = await listen(
        createTlsServer({ key: cert.key, cert: cert.cert }, (socket) =>
          socket.end(),
        ),
      );
      const settings: RobotCredentialTerminal = {
        protocol: "tn5250",
        host: "127.0.0.1",
        port,
        tls: { serverName: "localhost" },
      };
      await expect(
        openStream({ settings, timeoutMs: 5_000, allowPrivateAddresses: true }),
      ).rejects.toMatchObject({ code: "TERMINAL_TLS_FAILED" });
      const socket = await openStream({
        settings: {
          ...settings,
          tls: { serverName: "localhost", caCertificatePem: cert.cert },
        },
        timeoutMs: 5_000,
        allowPrivateAddresses: true,
      });
      expect(socket.destroyed).toBe(false);
      socket.destroy();
      // The certificate names localhost and 127.0.0.1, not another name.
      await expect(
        openStream({
          settings: {
            ...settings,
            tls: {
              serverName: "other.example.com",
              caCertificatePem: cert.cert,
            },
          },
          timeoutMs: 5_000,
          allowPrivateAddresses: true,
        }),
      ).rejects.toMatchObject({ code: "TERMINAL_TLS_FAILED" });
    },
  );

  test("a refused port, a silent host and a cancel are TERMINAL_CONNECT_FAILED", async () => {
    const plain: RobotCredentialTerminal = {
      protocol: "telnet",
      host: "127.0.0.1",
      port: 1,
      allowPlaintext: true,
    };
    await expect(
      openStream({
        settings: plain,
        timeoutMs: 5_000,
        allowPrivateAddresses: true,
      }),
    ).rejects.toMatchObject({ code: "TERMINAL_CONNECT_FAILED" });
    const silentPort = await listen(createServer(() => {}));
    await expect(
      openStream({
        settings: { protocol: "tn5250", host: "127.0.0.1", port: silentPort },
        timeoutMs: 150,
        allowPrivateAddresses: true,
      }),
    ).rejects.toMatchObject({
      code: "TERMINAL_CONNECT_FAILED",
      detail: { reason: "timeout" },
    });
    const controller = new AbortController();
    const pending = openStream({
      settings: { protocol: "tn5250", host: "127.0.0.1", port: silentPort },
      timeoutMs: 5_000,
      signal: controller.signal,
      allowPrivateAddresses: true,
    });
    controller.abort();
    await expect(pending).rejects.toMatchObject({
      detail: { reason: "cancelled" },
    });
    const already = new AbortController();
    already.abort();
    await expect(
      openStream({
        settings: { ...plain, port: silentPort },
        timeoutMs: 5_000,
        signal: already.signal,
        allowPrivateAddresses: true,
      }),
    ).rejects.toMatchObject({ detail: { reason: "cancelled" } });
    const ok = await openStream({
      settings: { ...plain, host: "[127.0.0.1]", port: silentPort },
      timeoutMs: 5_000,
      allowPrivateAddresses: true,
    });
    ok.destroy();
  });

  test("isTlsError tells TLS failures from others", () => {
    expect(
      isTlsError(
        Object.assign(new Error("x"), { code: "DEPTH_ZERO_SELF_SIGNED_CERT" }),
      ),
    ).toBe(true);
    expect(
      isTlsError(
        new Error(
          "Client network socket disconnected before secure TLS connection was established",
        ),
      ),
    ).toBe(true);
    expect(
      isTlsError(
        Object.assign(new Error("connect ECONNREFUSED"), {
          code: "ECONNREFUSED",
        }),
      ),
    ).toBe(false);
  });
});

describe("the plugin", () => {
  test("default export is the factory and describes the provider", () => {
    const plugin = createPlugin(profile());
    expect(plugin.name).toBe("desk-terminal");
    expect(plugin.tags).toContain("provider");
    expect(plugin.version).toMatch(/^\d+\.\d+\.\d+/);
  });

  test("registers under its own provider type, not the desk meta's, and stops cleanly", async () => {
    const { logger, lines } = recordingLogger();
    const session = new FakeSession("ssh", [screen(["$ "])]);
    const plugin = createDeskTerminalPlugin({
      findS3270: () => ({
        ok: false,
        reason: "s3270 is not installed (apt install s3270)",
      }),
      lookup: testLookup,
      openers: {
        tn5250: () => Promise.resolve(session),
        ssh: () => Promise.resolve(session),
        telnet: () => Promise.resolve(session),
      },
    })(profile(logger));
    const { host, providers } = fakeHost({
      [DESK_TERMINAL_CONFIG.allowedHosts]: "ibmi.example.com",
    });
    expect(await startError(plugin, host)).toBeUndefined();
    expect(providers).toHaveLength(1);
    expect(providers[0]?.type).toBe(TERMINAL_PROVIDER_TYPE);
    expect(providers[0]?.type).not.toBe("desk");
    const backend = providers[0]?.provider as TerminalDeskBackend;
    expect(backend).toBeInstanceOf(TerminalDeskBackend);
    expect(backend.capabilities().terminalProtocols).toEqual([
      "tn5250",
      "ssh",
      "telnet",
    ]);
    expect(lines.join("\n")).toContain("tn3270 is not offered");
    // The owner's allow-list is applied.
    const refused = await backend.act({
      sessionKey: "k",
      action: {
        type: "terminal.connect",
        connectionRef: "tc_ABCDEFGHIJKLMNOP",
      },
      context: {
        resolveConnection: () =>
          Promise.resolve({
            settings: {
              protocol: "tn5250",
              host: "other.example.com",
              port: 992,
            },
          }),
        resolveSecret: () => Promise.resolve(null),
      },
    });
    expect(!refused.ok && refused.error.code).toBe("URL_BLOCKED");
    await plugin.onServerStop?.({ reason: "shutdown" });
    expect(lines.join("\n")).toContain("terminal desk stopped (shutdown)");
    await plugin.onServerStop?.();
  });

  test("closes every session within the poll interval once the desk meta's kill switch is engaged", async () => {
    const { logger, lines } = recordingLogger();
    const session = new FakeSession("tn5250", [screen(["MAIN MENU"])]);
    const manager = { killSwitchEngaged: false };
    const plugin = createDeskTerminalPlugin({
      findS3270: () => ({
        ok: true,
        pin: {
          path: "/bin/true",
          sha256: "a".repeat(64),
          source: "test",
          tlsMinProtocol: true,
        },
      }),
      killSwitchPollMs: 20,
      lookup: testLookup,
      openers: {
        tn5250: () => Promise.resolve(session),
        ssh: () => Promise.resolve(session),
        telnet: () => Promise.resolve(session),
      },
    })(profile(logger));
    const { host, providers } = fakeHost({}, { "desk/manager": manager });
    await plugin.onServerStart?.({}, host);
    const backend = providers[0]?.provider as TerminalDeskBackend;
    const opened = await backend.act({
      sessionKey: "k",
      action: {
        type: "terminal.connect",
        connectionRef: "tc_ABCDEFGHIJKLMNOP",
      },
      context: {
        resolveConnection: () =>
          Promise.resolve({
            settings: {
              protocol: "tn5250",
              host: "ibmi.example.com",
              port: 992,
            },
          }),
        resolveSecret: () => Promise.resolve(null),
      },
    });
    expect(opened.ok).toBe(true);
    manager.killSwitchEngaged = true;
    await tick(80);
    expect(session.closed).toBe(true);
    expect(backend.openSessions).toBe(0);
    expect(lines.join("\n")).toContain("kill switch engaged");
    await plugin.onServerStop?.();
  });

  test("the kill switch poll also ends a connect that is still opening", async () => {
    const manager = { killSwitchEngaged: false };
    let aborted = false;
    const plugin = createDeskTerminalPlugin({
      findS3270: () => ({ ok: false, reason: "not needed" }),
      killSwitchPollMs: 20,
      lookup: testLookup,
      openers: {
        tn5250: (_settings, _timeoutMs, signal) =>
          new Promise((_resolve, reject) => {
            signal.addEventListener("abort", () => {
              aborted = true;
              reject(new Error("aborted"));
            });
          }),
        ssh: () => Promise.reject(new Error("not used")),
        telnet: () => Promise.reject(new Error("not used")),
      },
    })(profile());
    const { host, providers } = fakeHost({}, { "desk/manager": manager });
    await plugin.onServerStart?.({}, host);
    const backend = providers[0]?.provider as TerminalDeskBackend;
    const pending = backend.act({
      sessionKey: "k",
      action: {
        type: "terminal.connect",
        connectionRef: "tc_ABCDEFGHIJKLMNOP",
      },
      context: {
        resolveConnection: () =>
          Promise.resolve({
            settings: {
              protocol: "tn5250",
              host: "ibmi.example.com",
              port: 992,
            },
          }),
        resolveSecret: () => Promise.resolve(null),
      },
    });
    await tick();
    expect(backend.openingSessions).toBe(1);
    manager.killSwitchEngaged = true;
    const result = await pending;
    expect(!result.ok && result.error.code).toBe("KILL_SWITCH");
    expect(aborted).toBe(true);
    expect(backend.openingSessions).toBe(0);
    await plugin.onServerStop?.();
  });

  test("real openers offer tn3270 only with a pinned s3270", () => {
    expect(Object.keys(realOpeners(null, "/x")).sort()).toEqual([
      "ssh",
      "telnet",
      "tn5250",
    ]);
    expect(
      Object.keys(
        realOpeners(
          {
            path: "/x/s3270",
            sha256: "a".repeat(64),
            source: "t",
            tlsMinProtocol: false,
          },
          "/x",
        ),
      ).sort(),
    ).toEqual(["ssh", "telnet", "tn3270", "tn5250"]);
  });
});
