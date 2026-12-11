import { EventEmitter } from "node:events";
import { mkdtempSync, realpathSync } from "node:fs";
import type { Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

import type {
  TerminalKey,
  TerminalProtocol,
} from "@burdenoff/ui-engine/terminal";
import type {
  HostServices,
  ProfileContext,
  VibePlugin,
} from "@vibecontrols/plugin-sdk/contract";

import type { DnsLookup } from "../hosts.js";
import type { ScreenField, ScreenSnapshot } from "../screen.js";
import { ChangeSignal, type TerminalSession } from "../session.js";

/** Public IPv4 address used by mock DNS lookups in unit tests (example.com). */
export const TEST_PUBLIC_IP = "93.184.216.34";

/** Deterministic DNS lookup for unit tests that resolves any hostname to `TEST_PUBLIC_IP`. */
export const testLookup: DnsLookup = () =>
  Promise.resolve([{ address: TEST_PUBLIC_IP, family: 4 }]);

export function tempDir(prefix = "desk-terminal-"): string {
  return realpathSync(mkdtempSync(join(tmpdir(), prefix)));
}

export const quietLogger = { info() {}, warn() {}, error() {}, debug() {} };

/** A logger that keeps every line, to check that nothing secret is logged. */
export function recordingLogger(): {
  logger: typeof quietLogger;
  lines: string[];
} {
  const lines: string[] = [];
  const keep = (...args: unknown[]) =>
    void lines.push(args.map(String).join(" "));
  return {
    logger: { info: keep, warn: keep, error: keep, debug: keep },
    lines,
  };
}

export function profile(
  logger: typeof quietLogger = quietLogger,
): ProfileContext {
  return {
    name: "default",
    dataDir: tempDir("desk-terminal-profile-"),
    logger,
  };
}

/** An in-memory stand-in for the agent's provider registry, services and config. */
export function fakeHost(
  config: Record<string, string> = {},
  services: Record<string, unknown> = {},
) {
  const providers: Array<{ type: string; name: string; provider: unknown }> =
    [];
  const host: HostServices = {
    serviceRegistry: {
      registerProvider: (type, provider, name) =>
        void providers.push({ type, name, provider }),
      getService: <T>(plugin: string, name: string): T | undefined =>
        services[`${plugin}/${name}`] as T | undefined,
    },
    getConfig: async (key) => config[key],
  };
  return { host, providers };
}

export async function startError(
  plugin: VibePlugin,
  host: HostServices,
): Promise<unknown> {
  try {
    await plugin.onServerStart?.({}, host);
  } catch (err) {
    return err;
  }
  return undefined;
}

/** Build a screen from text rows (padded to `cols`) and fields. */
export function screen(
  rows: string[],
  fields: ScreenField[] = [],
  options: { cols?: number; cursor?: { row: number; col: number } } = {},
): ScreenSnapshot {
  const cols = options.cols ?? 40;
  return {
    rows: rows.length,
    cols,
    cursor: options.cursor ?? { row: 1, col: 1 },
    lines: rows.map((line) => line.padEnd(cols, " ").slice(0, cols)),
    fields,
    formatted: fields.length > 0,
  };
}

/**
 * A scripted terminal session for the backend tests: it shows `screens[0]`,
 * records every call, writes typed text into the screen at the cursor (so a
 * VT echo can be checked), and moves to the next screen when a key is pressed.
 */
export class FakeSession implements TerminalSession {
  readonly calls: string[] = [];
  readonly changes = new ChangeSignal();
  closedFlag = false;
  echo = false;
  revision = 0;
  secretWrite?: TerminalSession["secretWrite"];
  private index = 0;
  private current: ScreenSnapshot;

  constructor(
    readonly protocol: TerminalProtocol,
    private readonly screens: ScreenSnapshot[],
  ) {
    const first = screens[0];
    if (!first) throw new Error("a fake session needs a screen");
    this.current = structuredClone(first);
  }

  get closed(): boolean {
    return this.closedFlag;
  }

  /** Move to the next screen as the host would. */
  advance(): void {
    const next = this.screens[this.index + 1];
    if (next) {
      this.index++;
      this.current = structuredClone(next);
    }
    this.revision++;
    this.changes.notify();
  }

  /** Mutate the current screen directly in tests (e.g., TOCTOU simulation). */
  mutate(fn: (current: ScreenSnapshot) => void, bumpRevision = true): void {
    fn(this.current);
    if (bumpRevision) this.revision++;
    this.changes.notify();
  }

  snapshot(): Promise<ScreenSnapshot> {
    this.calls.push("snapshot");
    return Promise.resolve({
      ...structuredClone(this.current),
      revision: this.revision,
    });
  }

  waitForUpdate(ms: number, signal?: AbortSignal): Promise<void> {
    return this.changes.wait(ms, signal);
  }

  moveCursor(row: number, col: number): Promise<void> {
    this.calls.push(`move ${row},${col}`);
    this.current.cursor = { row, col };
    return Promise.resolve();
  }

  typeText(text: string): Promise<void> {
    this.calls.push(`type ${text.length}`);
    if (this.echo) {
      const { row, col } = this.current.cursor;
      const line = this.current.lines[row - 1] ?? "";
      const updated = (
        line.slice(0, col - 1) +
        text +
        line.slice(col - 1 + text.length)
      ).slice(0, this.current.cols);
      this.current.lines[row - 1] = updated.padEnd(this.current.cols, " ");
    }
    return Promise.resolve();
  }

  eraseToEndOfField(): Promise<void> {
    this.calls.push("erase");
    return Promise.resolve();
  }

  pressKey(key: TerminalKey): Promise<void> {
    this.calls.push(`key ${key}`);
    this.advance();
    return Promise.resolve();
  }

  close(): Promise<void> {
    this.calls.push("close");
    this.closedFlag = true;
    this.changes.notify();
    return Promise.resolve();
  }
}

/**
 * A socket stand-in: what the code writes lands in `written`, and the test
 * feeds host bytes with `receive`. It emits `connect` / `secureConnect` on
 * the next tick, or an error when `fail` is set.
 */
export class FakeSocket extends EventEmitter {
  readonly written: Uint8Array[] = [];
  destroyed = false;
  /** Unsent bytes, as a test sets them. */
  writableLength = 0;
  /** Where `connect` dialed, for a socket handed to `ssh2`. */
  dialed: { host: string; port: number } | undefined;
  /** Whether the code stopped reading, and how often it did. */
  paused = false;
  pauses = 0;

  constructor(
    options: { secure?: boolean; fail?: Error; silent?: boolean } = {},
  ) {
    super();
    setTimeout(() => {
      if (options.fail) this.emit("error", options.fail);
      else if (!options.silent)
        this.emit(options.secure ? "secureConnect" : "connect");
    }, 0);
  }

  connect(options: { host: string; port: number }): this {
    this.dialed = { host: options.host, port: options.port };
    return this;
  }

  write(data: Uint8Array | string): boolean {
    this.written.push(
      typeof data === "string"
        ? new TextEncoder().encode(data)
        : Uint8Array.from(data),
    );
    return true;
  }

  pause(): this {
    this.paused = true;
    this.pauses++;
    return this;
  }

  resume(): this {
    this.paused = false;
    return this;
  }

  receive(bytes: ArrayLike<number>): void {
    this.emit("data", Buffer.from(Uint8Array.from(bytes)));
  }

  destroy(): this {
    if (!this.destroyed) {
      this.destroyed = true;
      setTimeout(() => this.emit("close"), 0);
    }
    return this;
  }

  /** Everything written so far, as one byte array. */
  all(): Uint8Array {
    return Uint8Array.from(this.written.flatMap((chunk) => Array.from(chunk)));
  }

  /** Stand in for a `net.Socket` where a factory's type wants one. */
  asSocket(): Socket {
    // The fake implements the members the code under test uses (on, once,
    // removeListener, write, pause, resume, destroy); a full Socket is not needed in a unit test.
    return this as unknown as Socket;
  }
}

/** Resolve after the pending timers and I/O callbacks ran. */
export function tick(ms = 0): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
