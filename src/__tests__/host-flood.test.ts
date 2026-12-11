/** What a connected host may make the shared event loop do (BOFF-20123). */
import { describe, expect, test } from "bun:test";
import { EventEmitter } from "node:events";

import type { Client } from "ssh2";

import {
  INBOUND_TURN_UNITS,
  InboundPump,
  MAX_INBOUND_QUEUE_BYTES,
} from "../inbound.js";
import { MAX_OUTBOUND_BYTES, writeBounded } from "../outbound.js";
import {
  MAX_CONTROL_SEQUENCE,
  MAX_CONTROL_STRING,
  VtStreamFilter,
} from "../sanitize.js";
import { openSsh } from "../ssh.js";
import { IAC, SB, SE, TelnetParser, telnetEncode } from "../telnet.js";
import { openTelnetVt } from "../telnet-vt.js";
import { OPCODE, recordHeader, Tn5250Session } from "../tn5250/session.js";
import {
  type VtChannel,
  VT_WRITE_PIECE,
  VtSession,
  writePieces,
} from "../vt.js";
import { FakeSocket, TEST_PUBLIC_IP, testLookup, tick } from "./helpers.js";

/** Wait until something holds, counting how often another timer got to run meanwhile. */
async function until(done: () => boolean): Promise<number> {
  let turns = 0;
  const deadline = Date.now() + 5_000;
  while (!done() && Date.now() < deadline) {
    await tick(1);
    turns++;
  }
  expect(done()).toBe(true);
  return turns;
}

describe("InboundPump", () => {
  function pump(options: { cost?: number; sliceBytes?: number } = {}) {
    const seen: number[] = [];
    const source = new FakeSocket();
    let overflowed = 0;
    const made = new InboundPump({
      source,
      sliceBytes: options.sliceBytes ?? 4,
      overflow: () => {
        overflowed++;
      },
      process: (bytes) => {
        seen.push(...bytes);
        return options.cost ?? bytes.length;
      },
    });
    return { pump: made, seen, source, overflowed: () => overflowed };
  }

  test("works through ordinary traffic at once, without pausing its source", () => {
    const p = pump();
    p.pump.push(Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8, 9]));
    p.pump.push(new Uint8Array(0));
    p.pump.push(Uint8Array.from([10]));
    expect(p.seen).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    expect(p.source.pauses).toBe(0);
  });

  test("rests after a turn's allowance, lets other timers run, and goes on in order", async () => {
    // Each slice costs a whole turn.
    const p = pump({ cost: INBOUND_TURN_UNITS });
    const bytes = Array.from({ length: 12 }, (_, i) => i);
    p.pump.push(Uint8Array.from(bytes));
    expect(p.seen).toEqual([0, 1, 2, 3]);
    expect(p.source.paused).toBe(true);
    // What still arrives waits its turn.
    p.pump.push(Uint8Array.from([12]));
    expect(p.seen).toHaveLength(4);
    const turns = await until(() => p.seen.length === 13);
    expect(turns).toBeGreaterThan(2);
    expect(p.seen).toEqual([...bytes, 12]);
    await until(() => !p.source.paused);
    p.pump.stop();
  });

  test("stops while the session asks for less, and goes on when it wants more", () => {
    const p = pump();
    p.pump.pause();
    p.pump.pause();
    expect(p.source.pauses).toBe(1);
    p.pump.push(Uint8Array.from([1, 2]));
    expect(p.seen).toEqual([]);
    p.pump.resume();
    expect(p.seen).toEqual([1, 2]);
    expect(p.source.paused).toBe(false);
  });

  test("ends a session whose source does not stop when told to", () => {
    const p = pump();
    p.pump.pause();
    p.pump.push(new Uint8Array(MAX_INBOUND_QUEUE_BYTES));
    expect(p.overflowed()).toBe(0);
    p.pump.push(new Uint8Array(1));
    p.pump.push(new Uint8Array(1));
    expect(p.overflowed()).toBe(1);
    p.pump.resume();
    expect(p.seen).toEqual([]);
  });

  test("drops what is left when it is stopped, also from inside its own work", async () => {
    const p = pump({ cost: INBOUND_TURN_UNITS });
    p.pump.push(Uint8Array.from([1, 2, 3, 4, 5, 6]));
    p.pump.stop();
    p.pump.stop();
    await tick(20);
    expect(p.seen).toEqual([1, 2, 3, 4]);

    let calls = 0;
    const self = new InboundPump({
      source: new FakeSocket(),
      sliceBytes: 1,
      overflow: () => {},
      process: () => {
        calls++;
        self.stop();
        return 1;
      },
    });
    self.push(Uint8Array.from([1, 2, 3]));
    expect(calls).toBe(1);
  });
});

describe("a TN5250 host that floods", () => {
  const record = (data: number[]): number[] => [
    ...telnetEncode(
      Uint8Array.from([...recordHeader(data.length, OPCODE.putGet), ...data]),
      true,
    ),
  ];
  const paint = record([0x04, 0x40, 0x04, 0x11, 0x00, 0x00, 0xc1]);

  async function open(): Promise<{
    session: Tn5250Session;
    socket: FakeSocket;
  }> {
    const socket = new FakeSocket();
    setTimeout(() => socket.receive(paint), 5);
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
    return { session, socket };
  }
  const revision = async (session: Tn5250Session) =>
    (await session.snapshot()).revision ?? 0;

  test("with many small records is read a little at a time, and every record counts", async () => {
    const { session, socket } = await open();
    const before = await revision(session);
    const count = 2_000;
    socket.receive(
      Array.from({ length: count }, () => record([0x04, 0x50])).flat(),
    );
    expect((await revision(session)) - before).toBeLessThan(count / 4);
    expect(socket.paused).toBe(true);
    const turns = await until(() => !socket.paused);
    expect(turns).toBeGreaterThan(5);
    expect((await revision(session)) - before).toBe(count);
    await session.close();
  });

  test("with records that each ask for too much work is slowed down as well", async () => {
    const { session, socket } = await open();
    const bad = record(Array.from({ length: 600 }, () => [0x04, 0x40]).flat());
    socket.receive([...bad, ...bad, ...paint]);
    expect(socket.paused).toBe(true);
    const before = await revision(session);
    await until(() => !socket.paused);
    expect(await revision(session)).toBe(before + 1);
    await session.close();
  });

  test("closing the session ends the work", async () => {
    const { session, socket } = await open();
    const before = await revision(session);
    socket.receive(
      Array.from({ length: 2_000 }, () => record([0x04, 0x50])).flat(),
    );
    const reached = await revision(session);
    await session.close();
    await tick(30);
    expect(reached).toBeGreaterThan(before);
    expect(await revision(session)).toBe(reached);
  });

  test("with a sub-negotiation that never ends is cut off", async () => {
    const { session, socket } = await open();
    socket.receive([IAC, SB, ...new Array<number>(1_024).fill(1)]);
    expect(socket.destroyed).toBe(false);
    socket.receive([1, ...paint]);
    expect(socket.destroyed).toBe(true);
    await tick(5);
    expect(session.closed).toBe(true);
  });
});

describe("a telnet host that floods", () => {
  async function open(): Promise<{ channel: VtChannel; socket: FakeSocket }> {
    const socket = new FakeSocket();
    const channel = await openTelnetVt({
      settings: {
        protocol: "telnet",
        host: "unix.example.com",
        port: 23,
        allowPlaintext: true,
      },
      term: "vt100",
      cols: 80,
      rows: 24,
      timeoutMs: 2_000,
      resolvedAddress: TEST_PUBLIC_IP,
      connectTcp: () => socket.asSocket(),
    });
    return { channel, socket };
  }

  test("is read a little at a time, and no text is lost", async () => {
    const { channel, socket } = await open();
    let length = 0;
    channel.onData((text) => {
      length += text.length;
    });
    const total = INBOUND_TURN_UNITS * 3;
    socket.receive(new Uint8Array(total).fill(0x41));
    expect(length).toBeLessThan(total);
    await until(() => length === total);
    channel.close();
  });

  test("pauses and resumes for the session", async () => {
    const { channel, socket } = await open();
    const texts: string[] = [];
    channel.onData((text) => texts.push(text));
    channel.pause?.();
    expect(socket.paused).toBe(true);
    channel.resume?.();
    expect(socket.paused).toBe(false);
    socket.receive([0x41]);
    expect(texts).toEqual(["A"]);
    channel.close();
  });

  test("with a sub-negotiation that never ends is cut off", async () => {
    const { channel, socket } = await open();
    const texts: string[] = [];
    channel.onData((text) => texts.push(text));
    socket.receive([
      0x41,
      IAC,
      SB,
      ...new Array<number>(1_025).fill(1),
      IAC,
      SE,
      0x42,
    ]);
    expect(socket.destroyed).toBe(true);
    expect(texts.join("")).toBe("A");
    channel.close();
  });

  test("the parser reads nothing more after that", () => {
    const data: number[] = [];
    const parser = new TelnetParser(
      { will: [], do: [], terminalType: "x" },
      (bytes) => data.push(...bytes),
    );
    parser.push(
      Uint8Array.from([IAC, SB, ...new Array<number>(2_000).fill(1)]),
    );
    expect(parser.overlong).toBe(true);
    expect([...parser.push(Uint8Array.from([IAC, SE, 0x41]))]).toEqual([]);
    expect(data).toEqual([]);
  });
});

describe("a VT host that sends a string sequence without end", () => {
  const OSC = "\u001b]0;";

  test("the filter says so past the cap, and not before", () => {
    const filter = new VtStreamFilter();
    expect(filter.push(`a${OSC}${"x".repeat(100_000)}\u0007b`)).toBe("ab");
    expect(filter.push(`${OSC}${"x".repeat(MAX_CONTROL_STRING - 4)}`)).toBe("");
    expect(filter.overlong).toBe(false);
    expect(filter.push("xxxx\u0007text")).toBe("");
    expect(filter.overlong).toBe(true);
    expect(filter.push("\u0007text")).toBe("");
  });

  test("ends the session", () => {
    let receive: (text: string) => void = () => {};
    let closed = 0;
    const session = new VtSession({
      protocol: "ssh",
      channel: {
        write: () => {},
        onData: (listener) => {
          receive = listener;
        },
        onClose: () => {},
        close: () => {
          closed++;
        },
      },
    });
    receive(OSC);
    // The two characters after the opener count too.
    receive("x".repeat(MAX_CONTROL_STRING - 2));
    expect(session.closed).toBe(false);
    receive("x");
    expect(session.closed).toBe(true);
    expect(closed).toBe(1);
  });
});

describe("an SSH host that floods", () => {
  /** A stream that says whether it was paused. */
  class Stream extends EventEmitter {
    paused = false;
    /** What the stream holds unread, as a test sets it. */
    readableLength = 0;
    pause(): void {
      this.paused = true;
    }
    resume(): void {
      this.paused = false;
    }
  }
  class Shell extends Stream {
    readonly stderr = new Stream();
    writableLength = 0;
    closed = 0;
    written = 0;
    write(): boolean {
      this.written++;
      return true;
    }
    close(): void {
      this.closed++;
    }
  }

  async function open(): Promise<{
    channel: VtChannel;
    shell: Shell;
    socket: FakeSocket;
  }> {
    const shell = new Shell();
    const socket = new FakeSocket({ silent: true });
    const client = Object.assign(new EventEmitter(), {
      connect: () => void setTimeout(() => client.emit("ready"), 0),
      shell: (
        _options: unknown,
        done: (err: Error | undefined, channel: unknown) => void,
      ) => done(undefined, shell),
      end: () => {},
      destroy: () => {},
    });
    const channel = await openSsh({
      host: "ssh.example.com",
      port: 22,
      hostKeyFingerprint: `SHA256:${"A".repeat(43)}`,
      credential: { username: "robot", password: "pw" },
      term: "xterm",
      cols: 80,
      rows: 24,
      timeoutMs: 2_000,
      lookup: testLookup,
      // The fake implements the members openSsh uses; a full ssh2 client is not needed here.
      createClient: () => client as unknown as Client,
      createSocket: () => socket.asSocket(),
    });
    return { channel, shell, socket };
  }

  test("is read a little at a time, on both streams, and no text is lost", async () => {
    const { channel, shell } = await open();
    let length = 0;
    channel.onData((text) => {
      length += text.length;
    });
    const total = INBOUND_TURN_UNITS * 2;
    shell.emit("data", Buffer.alloc(total, 0x41));
    expect(length).toBeLessThan(total);
    expect(shell.paused).toBe(true);
    shell.stderr.emit("data", Buffer.alloc(10, 0x42));
    await until(() => length === total + 10 && !shell.paused);
    channel.pause?.();
    expect([shell.paused, shell.stderr.paused]).toEqual([true, true]);
    channel.resume?.();
    expect([shell.paused, shell.stderr.paused]).toEqual([false, false]);
    channel.close();
  });

  test("closing the channel ends the work", async () => {
    const { channel, shell } = await open();
    let length = 0;
    channel.onData((text) => {
      length += text.length;
    });
    shell.emit("data", Buffer.alloc(INBOUND_TURN_UNITS * 2, 0x41));
    const reached = length;
    channel.close();
    await tick(30);
    expect(length).toBe(reached);
    expect(shell.closed).toBe(1);
  });
  test("dials the pinned address on its own socket and hands that socket to ssh2", async () => {
    const { channel, socket } = await open();
    expect(socket.dialed).toEqual({ host: TEST_PUBLIC_IP, port: 22 });
    channel.close();
  });

  test("that never reads is cut off once the socket holds too much unsent (BOFF-20241)", async () => {
    const { channel, shell, socket } = await open();
    let ended = 0;
    channel.onClose(() => {
      ended++;
    });
    // ssh2 passes the reply to the socket at once, so the channel's own buffer stays empty.
    channel.write("\u001b[1;1R");
    expect(shell.written).toBe(1);
    socket.writableLength = MAX_OUTBOUND_BYTES;
    channel.write("\u001b[1;1R");
    expect(shell.written).toBe(1);
    expect(shell.closed).toBe(1);
    expect(ended).toBe(1);
    // Nothing more goes out once the session is closed.
    channel.write("x");
    expect(shell.written).toBe(1);
  });

  test("that keeps sending to a paused channel is cut off past the inbound cap (BOFF-20241)", async () => {
    const { channel, shell, socket } = await open();
    channel.onData(() => {});
    channel.pause?.();
    shell.readableLength = MAX_INBOUND_QUEUE_BYTES / 2;
    shell.stderr.readableLength = MAX_INBOUND_QUEUE_BYTES / 2;
    socket.receive([0x41]);
    expect(shell.closed).toBe(0);
    shell.stderr.readableLength += 1;
    socket.receive([0x41]);
    expect(shell.closed).toBe(1);
    // After the session ended the socket's data is not looked at again.
    socket.receive([0x41]);
    expect(shell.closed).toBe(1);
  });
});

describe("a VT host that asks for repeated work (BOFF-20241)", () => {
  const limits = { lines: 24, columns: 80 };

  test("counts of the repeating sequences are lowered to the screen's size", () => {
    const filter = new VtStreamFilter(limits);
    expect(filter.push("\u001b[2147483647S")).toBe("\u001b[24S");
    expect(filter.push("\u001b[99T\u001b[25L\u001b[1000M")).toBe(
      "\u001b[24T\u001b[24L\u001b[24M",
    );
    expect(filter.push("\u001b[100000I\u001b[81Z\u001b[1000000b")).toBe(
      "\u001b[80I\u001b[80Z\u001b[80b",
    );
    // Counts within the screen, defaults and sub-parameters stay as they are, padding goes.
    expect(filter.push("\u001b[S\u001b[3L\u001b[0b")).toBe(
      "\u001b[S\u001b[3L\u001b[0b",
    );
    expect(filter.push("\u001b[1:99999S")).toBe("\u001b[1:24S");
    expect(filter.push(`\u001b[${"0".repeat(60)}99S`)).toBe("\u001b[24S");
    // The 8-bit opener is handled the same way.
    expect(filter.push("\u009b99999S")).toBe("\u009b24S");
  });

  test("other sequences pass unchanged", () => {
    const filter = new VtStreamFilter(limits);
    const others =
      "\u001b[38;2;255;128;0m\u001b[100;200H\u001b[?1049h\u001b[?99999S\u001b[ 99999S\u001b[2J";
    expect(filter.push(others)).toBe(others);
    // Without limits nothing is lowered.
    expect(new VtStreamFilter().push("\u001b[99999S")).toBe("\u001b[99999S");
  });

  test("a sequence split across reads is still lowered", () => {
    const filter = new VtStreamFilter(limits);
    expect(filter.push("ab\u001b")).toBe("ab");
    expect(filter.push("[2147")).toBe("");
    expect(filter.push("483647S")).toBe("\u001b[24S");
    expect(filter.push("cd")).toBe("cd");
  });

  test("a sequence longer than the cap is dropped whole", () => {
    const filter = new VtStreamFilter(limits);
    const long = `\u001b[${"1;".repeat(MAX_CONTROL_SEQUENCE)}2147483647S`;
    expect(filter.push(`a${long}b`)).toBe("ab");
  });

  test("inside a sequence it reads characters as the emulator does", () => {
    const filter = new VtStreamFilter(limits);
    // C0 controls act at once, and the sequence goes on.
    expect(filter.push("\u001b[99\r999S")).toBe("\r\u001b[24S");
    // DEL is ignored.
    expect(filter.push("\u001b[9\u007f9S")).toBe("\u001b[24S");
    // ESC ends the sequence and starts a new one.
    expect(filter.push("\u001b[99\u001b[99999T")).toBe("\u001b[24T");
    // CAN and SUB end it and act.
    expect(filter.push("\u001b[99\u0018S")).toBe("\u0018S");
    expect(filter.push("\u001b[99\u001aS")).toBe("\u001aS");
    // A C1 control ends it and is read on its own: an 8-bit opener starts a new one.
    expect(filter.push("\u001b[99\u009b99999L")).toBe("\u009b24L");
    expect(filter.push("\u001b[99\u0085S")).toBe("\u0085S");
    // So do the string openers.
    expect(filter.push("\u001b[99\u009d0;title\u0007S")).toBe("S");
    // Anything else ends it and is dropped.
    expect(filter.push("\u001b[99\u00e9S")).toBe("S");
  });

  test("a dropped over-long sequence still lets controls through and ends like one", () => {
    const filter = new VtStreamFilter(limits);
    const padding = "1;".repeat(MAX_CONTROL_SEQUENCE);
    expect(filter.push(`\u001b[${padding}\r\u007f9S-`)).toBe("\r-");
    expect(filter.push(`\u001b[${padding}\u001b[5Sx`)).toBe("\u001b[5Sx");
  });

  /** A VT session over a channel the test feeds by hand. */
  function fed(maxPendingBytes?: number): {
    session: VtSession;
    receive: (text: string) => void;
  } {
    let receive: (text: string) => void = () => {};
    const session = new VtSession({
      protocol: "ssh",
      channel: {
        write: () => {},
        onData: (listener) => {
          receive = listener;
        },
        onClose: () => {},
        close: () => {},
      },
      ...(maxPendingBytes === undefined ? {} : { maxPendingBytes }),
    });
    return { session, receive: (text) => receive(text) };
  }

  test("the session finishes a huge count at once and shows what a terminal would", async () => {
    const { session, receive } = fed();
    const started = performance.now();
    const written = session.waitForUpdate(10_000);
    receive("first line\r\nsecond line\u001b[2147483647S\u001b[2147483647b");
    await written;
    expect(performance.now() - started).toBeLessThan(5_000);
    const screen = await session.snapshot();
    expect(screen.lines.every((line) => line.trim() === "")).toBe(true);
    await session.close();
  }, 15_000);

  test("a flood of repeating sequences lets other work run between pieces", async () => {
    const { session, receive } = fed(4 * 1024 * 1024);
    let turns = 0;
    const watch = setInterval(() => {
      turns++;
    }, 0);
    const written = session.waitForUpdate(20_000);
    receive(`${"\u001b[24S".repeat(4_000)}done`);
    await written;
    clearInterval(watch);
    const screen = await session.snapshot();
    expect(screen.lines[0]?.startsWith("done")).toBe(true);
    expect(turns).toBeGreaterThan(1);
    await session.close();
  }, 30_000);

  test("host text is cut into pieces without splitting a character", () => {
    expect(writePieces("", 4)).toEqual([]);
    expect(writePieces("abcdefghij", 4)).toEqual(["abcd", "efgh", "ij"]);
    // U+1F600 is two UTF-16 units; it stays whole.
    expect(writePieces("abc\u{1F600}de", 4)).toEqual(["abc", "\u{1F600}de"]);
    expect(
      writePieces("a".repeat(VT_WRITE_PIECE + 1), VT_WRITE_PIECE),
    ).toHaveLength(2);
  });
});

describe("the outbound cap", () => {
  test("counts text in the UTF-8 bytes it goes out as", () => {
    const sent: Array<string | Uint8Array> = [];
    let overflowed = 0;
    const stream = {
      writableLength: MAX_OUTBOUND_BYTES - 4,
      write: (data: string | Uint8Array) => sent.push(data),
    };
    // Two characters, six bytes.
    writeBounded(stream, "\u20ac\u20ac", () => {
      overflowed++;
    });
    expect([sent.length, overflowed]).toEqual([0, 1]);
    writeBounded(stream, "abcd", () => {
      overflowed++;
    });
    writeBounded(stream, Uint8Array.from([1, 2, 3, 4]), () => {
      overflowed++;
    });
    expect([sent.length, overflowed]).toEqual([2, 1]);
  });
});
