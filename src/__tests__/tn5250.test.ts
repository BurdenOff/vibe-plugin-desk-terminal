import { describe, expect, test } from "bun:test";

import type { RobotCredentialTerminal } from "@burdenoff/ui-engine/terminal";

import { TerminalDeskError } from "../errors.js";
import {
  DO,
  DONT,
  EOR,
  IAC,
  nawsBytes,
  OPT_BINARY,
  OPT_ECHO,
  OPT_EOR,
  OPT_NAWS,
  OPT_TTYPE,
  SB,
  SE,
  TelnetParser,
  telnetEncode,
  WILL,
  WONT,
} from "../telnet.js";
import { codePageOf, TN5250_CODE_PAGES } from "../tn5250/codepages.js";
import {
  Display5250,
  isNonDisplay,
  Reader,
  screenSizeOf,
  StreamError,
} from "../tn5250/display.js";
import {
  aidOf,
  MAX_RECORD_BYTES,
  OPCODE,
  parseRecord,
  queryReply,
  recordHeader,
  Tn5250Session,
} from "../tn5250/session.js";
import { FakeSocket, TEST_PUBLIC_IP, tick } from "./helpers.js";

const cp037 = codePageOf("cp037");
if (!cp037) throw new Error("cp037 missing");

function ebcdic(text: string): number[] {
  return [...text].map((c) => {
    const byte = cp037?.toByte(c);
    if (byte === undefined) throw new Error(`no EBCDIC for ${c}`);
    return byte;
  });
}

/** ESC WTD with CC1/CC2 0, then orders. */
const wtd = (...orders: number[]) => [0x04, 0x11, 0x00, 0x00, ...orders];
const sba = (row: number, col: number) => [0x11, row, col];
const ic = (row: number, col: number) => [0x13, row, col];
/** SF for an input field (FFW 0x40 0x00, attribute, length). */
const inputField = (attribute: number, length: number) => [
  0x1d,
  0x40,
  0x00,
  attribute,
  0x00,
  length,
];
/** SF for an output-only field (no FFW). */
const outputField = (attribute: number, length: number) => [
  0x1d,
  attribute,
  0x00,
  length,
];
const readMdt = [0x04, 0x52, 0x00, 0x00];

/** A sign-on screen: a label, a user field, a label and a non-display password field. */
function signOnRecord(): number[] {
  return [
    0x04,
    0x40,
    ...wtd(
      ...sba(1, 1),
      ...ebcdic("Sign On"),
      ...sba(3, 1),
      ...outputField(0x20, 10),
      ...ebcdic("System"),
      ...sba(5, 1),
      ...ebcdic("User"),
      ...sba(5, 9),
      ...inputField(0x24, 10),
      ...sba(6, 1),
      ...ebcdic("Password"),
      ...sba(6, 9),
      ...inputField(0x27, 10),
      ...ic(5, 10),
    ),
    ...readMdt,
  ];
}

describe("code pages", () => {
  test("cp037, cp500 and cp273 map both ways; others are refused", () => {
    expect(TN5250_CODE_PAGES).toEqual(["cp037", "cp500", "cp273"]);
    expect(cp037.toChar(0xc1)).toBe("A");
    expect(cp037.toChar(0x40)).toBe(" ");
    expect(cp037.toChar(0x20)).toBeUndefined();
    expect(cp037.toByte("a")).toBe(0x81);
    expect(cp037.toByte("€")).toBeUndefined();
    expect(codePageOf("37")?.name).toBe("cp037");
    expect(codePageOf(undefined)?.name).toBe("cp037");
    expect(codePageOf("cp500")?.toChar(0x4a)).toBe("[");
    expect(codePageOf("273")?.toChar(0x43)).toBe("{");
    expect(codePageOf("cp1047")).toBeUndefined();
  });
});

describe("Display5250", () => {
  test("paints text and fields; non-display fields are blank in every read", () => {
    const display = new Display5250(24, 80);
    const record = signOnRecord();
    // Put a value into the password field as a host could, to prove it never shows.
    record.splice(
      record.length - readMdt.length,
      0,
      ...wtd(...sba(6, 10), ...ebcdic("SECRET1")),
    );
    const requests = display.applyRecord(Uint8Array.from(record));
    expect(requests).toEqual([{ kind: "read", command: 0x52 }]);
    const lines = display.lines(cp037);
    expect(lines[0]?.startsWith("Sign On")).toBe(true);
    expect(lines[4]?.startsWith("User")).toBe(true);
    expect(lines.join("\n")).not.toContain("SECRET1");
    expect(display.cursor).toBe(4 * 80 + 9);
    const password = display.fields.find((f) => isNonDisplay(f.attribute));
    expect(password?.start).toBe(5 * 80 + 9);
    expect(Display5250.isInput(password ?? display.fields[0]!)).toBe(true);
  });

  test("typing fills the input field, and the AID response carries the modified fields", () => {
    const display = new Display5250(24, 80);
    display.applyRecord(Uint8Array.from(signOnRecord()));
    display.typeAtCursor(ebcdic("QSECOFR"));
    const response = Array.from(display.aidResponse(0xf1, true));
    expect(response.slice(0, 3)).toEqual([5, 17, 0xf1]);
    expect(response.slice(3, 6)).toEqual([0x11, 5, 10]);
    expect(response.slice(6)).toEqual(ebcdic("QSECOFR"));
    expect(() => display.typeAtCursor(ebcdic("TOO LONG FOR IT"))).toThrow(
      StreamError,
    );
    display.moveCursor(1, 1);
    expect(() => display.typeAtCursor(ebcdic("x"))).toThrow(
      "not in an input field",
    );
    expect(() => display.eraseToEndOfField()).toThrow("not in an input field");
  });

  test("Read Input Fields sends every input field; erase, tab and cursor steps work in fields", () => {
    const display = new Display5250(24, 80);
    const record = signOnRecord();
    record.splice(record.length - 4, 4, 0x04, 0x42, 0x00, 0x00);
    display.applyRecord(Uint8Array.from(record));
    display.typeAtCursor(ebcdic("AB"));
    display.moveCursor(5, 10);
    display.eraseToEndOfField();
    const response = Array.from(display.aidResponse(0xf1, true));
    expect(response.filter((b) => b === 0x11)).toHaveLength(2);
    display.tab(false);
    expect(display.cursor).toBe(5 * 80 + 9);
    display.tab(false);
    expect(display.cursor).toBe(4 * 80 + 9);
    display.tab(true);
    expect(display.cursor).toBe(5 * 80 + 9);
    display.cursor = 0;
    display.step(-1, -1);
    expect(display.cursor).toBe(24 * 80 - 1);
  });

  test("RA, EA, TD, WEA, SOH, MC and WDSF orders", () => {
    const display = new Display5250(24, 80);
    display.applyRecord(
      Uint8Array.from([
        0x04,
        0x40,
        ...wtd(
          0x01,
          0x03,
          0x00,
          0x00,
          ...sba(2, 1),
          0x02,
          2,
          5,
          ...ebcdic("*"),
          0x03,
          2,
          7,
          0x01,
          0x10,
          0x00,
          0x02,
          ...ebcdic("OK"),
          0x12,
          0x01,
          0x00,
          0x15,
          0x00,
          0x04,
          0xd9,
          0x51,
          0x14,
          3,
          3,
        ),
      ]),
    );
    expect(display.lines(cp037)[1]?.slice(0, 9)).toBe("*****  OK");
    expect(display.cursor).toBe(2 * 80 + 2);
  });

  test("Write Error Code shows on the last row; Roll, Read Immediate, Read Screen, Save and Query are requests", () => {
    const display = new Display5250(24, 80);
    const requests = display.applyRecord(
      Uint8Array.from([
        0x04,
        0x21,
        ...sba(24, 1),
        ...ebcdic("CPF1107 Password not correct"),
        0x04,
        0x23,
        0x00,
        0x01,
        0x18,
        0x04,
        0x72,
        0x04,
        0x62,
        0x04,
        0x02,
        0x04,
        0xf3,
        0x00,
        0x05,
        0xd9,
        0x70,
        0x00,
        0x04,
        0xf3,
        0x00,
        0x05,
        0xd9,
        0x50,
        0x00,
      ]),
    );
    expect(requests.map((r) => r.kind)).toEqual([
      "readImmediate",
      "readScreen",
      "saveScreen",
      "query",
    ]);
    expect(
      display.lines(cp037)[23]?.startsWith("CPF1107 Password not correct"),
    ).toBe(true);
    expect(display.screenBytes()).toHaveLength(24 * 80);
  });

  test("Save Screen and Restore Screen round-trip; a bad saved screen is refused", () => {
    const display = new Display5250(24, 80);
    display.applyRecord(Uint8Array.from(signOnRecord()));
    const saved = display.saveBytes();
    const other = new Display5250(24, 80);
    other.applyRecord(saved);
    expect(other.lines(cp037)).toEqual(display.lines(cp037));
    expect(other.fields).toEqual(display.fields);
    expect(other.cursor).toBe(display.cursor);
    const wrongSize = Uint8Array.from(saved);
    wrongSize[4] = 27;
    expect(() => new Display5250(24, 80).applyRecord(wrongSize)).toThrow(
      "saved screen size",
    );
  });

  test("Clear Format Table drops the fields", () => {
    const display = new Display5250(24, 80);
    display.applyRecord(Uint8Array.from([...signOnRecord(), 0x04, 0x50]));
    expect(display.fields).toEqual([]);
  });

  test("malformed records are refused with StreamError (TM5)", () => {
    const bad: number[][] = [
      [0x11],
      [0x04, 0x99],
      [0x04, 0x11, 0x00],
      [0x04, 0x11, 0x00, 0x00, 0x11, 25, 1],
      [0x04, 0x11, 0x00, 0x00, 0x11, 1, 81],
      [0x04, 0x11, 0x00, 0x00, 0x05],
      [0x04, 0x11, 0x00, 0x00, 0x10, 0xff, 0xff, 0x40],
      [0x04, 0x11, 0x00, 0x00, 0x01, 0x09],
      [0x04, 0x11, 0x00, 0x00, 0x11, 2, 1, 0x02, 1, 1, 0x40],
      [0x04, 0x11, 0x00, 0x00, 0x03, 1, 1, 0x09],
      [0x04, 0x11, 0x00, 0x00, 0x11, 2, 1, 0x03, 1, 1, 0x01],
      [0x04, 0x11, 0x00, 0x00, 0x15, 0x00, 0x01],
      [0x04, 0x11, 0x00, 0x00, 0x1d, 0x40, 0x00, 0x99, 0x00, 0x01],
      [0x04, 0x11, 0x00, 0x00, 0x1d, 0x24, 0x00, 0x00],
      [0x04, 0x11, 0x00, 0x00, 0x1d, 0x24, 0xff, 0xff],
      [
        0x04,
        0x11,
        0x00,
        0x00,
        0x1d,
        0x40,
        0x00,
        ...new Array<number>(40).fill(0x80),
      ],
      [0x04, 0xf3, 0x00, 0x02],
      [0x04, 0x12, 0x00, 0x00],
      [0x04, 0x12, 0x54, 0x35, 24, 80, 0xff, 0xff],
      [0x04, 0x11, 0x00, 0x00, ...sba(24, 80), 0x40, 0x40],
    ];
    for (const record of bad) {
      expect(() =>
        new Display5250(24, 80).applyRecord(Uint8Array.from(record)),
      ).toThrow(StreamError);
    }
    expect(() => new Reader(Uint8Array.from([1])).take(-1)).toThrow(
      StreamError,
    );
  });

  test("fuzz: random and mutated records only ever throw StreamError and keep the state in bounds", () => {
    let seed = 0x5250;
    const random = () => {
      seed = (seed * 1_103_515_245 + 12_345) & 0x7fffffff;
      return seed / 0x7fffffff;
    };
    const base = signOnRecord();
    for (let round = 0; round < 3_000; round++) {
      const display = new Display5250(24, 80);
      let bytes: number[];
      if (round % 2 === 0) {
        bytes = Array.from({ length: Math.floor(random() * 200) }, () =>
          Math.floor(random() * 256),
        );
        if (round % 4 === 0)
          bytes.unshift(
            0x04,
            [0x11, 0x40, 0x12, 0xf3, 0x21][round % 5] ?? 0x11,
          );
      } else {
        bytes = [...base];
        for (let m = 0; m < 1 + Math.floor(random() * 6); m++) {
          bytes[Math.floor(random() * bytes.length)] = Math.floor(
            random() * 256,
          );
        }
      }
      try {
        display.applyRecord(Uint8Array.from(bytes));
      } catch (err) {
        expect(err).toBeInstanceOf(StreamError);
      }
      expect(display.cursor).toBeGreaterThanOrEqual(0);
      expect(display.cursor).toBeLessThan(display.size);
      expect(display.address).toBeLessThanOrEqual(display.size);
      for (let i = 0; i < display.fields.length; i++) {
        const field = display.fields[i]!;
        expect(field.start).toBeGreaterThanOrEqual(1);
        expect(field.start).toBeLessThan(display.size);
        expect(field.start + field.length).toBeLessThanOrEqual(display.size);
        if (i > 0) {
          const prev = display.fields[i - 1]!;
          expect(prev.start + prev.length).toBeLessThanOrEqual(field.start - 1);
        }
      }
      expect(display.lines(cp037)).toHaveLength(24);
    }
  });

  test("only the 24 by 80 model is offered", () => {
    expect(screenSizeOf(undefined)).toEqual({
      rows: 24,
      cols: 80,
      device: "IBM-3179-2",
    });
    expect(screenSizeOf("ibm-3179-2").cols).toBe(80);
    expect(() => screenSizeOf("IBM-3477-FC")).toThrow(StreamError);
  });
});

describe("records", () => {
  test("headers round-trip and malformed headers are refused", () => {
    const record = Uint8Array.from([
      ...recordHeader(2, OPCODE.putGet, 0x40),
      0xaa,
      0xbb,
    ]);
    expect(parseRecord(record)).toEqual({
      opcode: 3,
      flags: 0x40,
      data: Uint8Array.from([0xaa, 0xbb]),
    });
    expect(() => parseRecord(Uint8Array.from([0, 1]))).toThrow("shorter");
    const wrongLength = Uint8Array.from(record);
    wrongLength[1] = 99;
    expect(() => parseRecord(wrongLength)).toThrow("length");
    const wrongType = Uint8Array.from(record);
    wrongType[2] = 0x13;
    expect(() => parseRecord(wrongType)).toThrow("not a 5250 record");
    const wrongVariable = Uint8Array.from(record);
    wrongVariable[6] = 0x02;
    expect(() => parseRecord(wrongVariable)).toThrow("variable header");
  });

  test("the query reply names a 3179 model 2 display", () => {
    const reply = Array.from(queryReply());
    expect(reply.slice(0, 3)).toEqual([0x00, 0x00, 0x88]);
    expect((reply[3]! << 8) | reply[4]!).toBe(reply.length - 3);
    expect(reply.slice(5, 7)).toEqual([0xd9, 0x70]);
    expect(reply.slice(30, 37)).toEqual([
      0xf3, 0xf1, 0xf7, 0xf9, 0xf0, 0xf0, 0xf2,
    ]);
  });

  test("AID bytes", () => {
    expect(aidOf("ENTER")).toBe(0xf1);
    expect(aidOf("PF3")).toBe(0x33);
    expect(aidOf("PF24")).toBe(0xbc);
    expect(aidOf("TAB")).toBeUndefined();
  });
});

describe("TelnetParser", () => {
  test("answers only the options on its allow-list, once each", () => {
    const data: number[] = [];
    const parser = new TelnetParser(
      {
        will: [OPT_TTYPE, OPT_NAWS],
        do: [OPT_ECHO],
        terminalType: "xterm",
        windowSize: { cols: 80, rows: 24 },
      },
      (bytes) => data.push(...bytes),
    );
    const reply = Array.from(
      parser.push(
        Uint8Array.from([
          IAC,
          DO,
          OPT_TTYPE,
          IAC,
          DO,
          39,
          IAC,
          WILL,
          OPT_ECHO,
          IAC,
          WILL,
          34,
          IAC,
          DONT,
          5,
          IAC,
          WONT,
          6,
        ]),
      ),
    );
    expect(reply).toEqual([
      IAC,
      WILL,
      OPT_TTYPE,
      IAC,
      WONT,
      39,
      IAC,
      DO,
      OPT_ECHO,
      IAC,
      DONT,
      34,
      IAC,
      WONT,
      5,
      IAC,
      DONT,
      6,
    ]);
    expect(
      Array.from(parser.push(Uint8Array.from([IAC, DO, OPT_TTYPE]))),
    ).toEqual([]);
    expect(
      Array.from(parser.push(Uint8Array.from([IAC, DO, OPT_NAWS]))),
    ).toEqual([IAC, WILL, OPT_NAWS, ...nawsBytes(80, 24)]);
    expect(data).toEqual([]);
  });

  test("sends the terminal type, unescapes IAC IAC and reports records", () => {
    const data: number[] = [];
    let records = 0;
    const parser = new TelnetParser(
      {
        will: [OPT_TTYPE, OPT_EOR, OPT_BINARY],
        do: [OPT_EOR],
        terminalType: "IBM-3179-2",
      },
      (bytes) => data.push(...bytes),
      () => records++,
    );
    const reply = Array.from(
      parser.push(Uint8Array.from([IAC, SB, OPT_TTYPE, 1, IAC, SE])),
    );
    expect(reply).toEqual([
      IAC,
      SB,
      OPT_TTYPE,
      0,
      ...[..."IBM-3179-2"].map((c) => c.charCodeAt(0)),
      IAC,
      SE,
    ]);
    parser.push(Uint8Array.from([1, IAC, IAC, 2, IAC, EOR, 3, IAC, 0xf1]));
    expect(data).toEqual([1, 0xff, 2, 3]);
    expect(records).toBe(1);
  });

  test("an over-long sub-negotiation is dropped; IAC IAC inside one is data", () => {
    const parser = new TelnetParser(
      { will: [OPT_TTYPE], do: [], terminalType: "x" },
      () => {},
    );
    expect(
      Array.from(
        parser.push(
          Uint8Array.from([
            IAC,
            SB,
            OPT_TTYPE,
            ...new Array<number>(2000).fill(1),
            IAC,
            SE,
          ]),
        ),
      ),
    ).toEqual([]);
    expect(
      Array.from(
        parser.push(Uint8Array.from([IAC, SB, 99, IAC, IAC, IAC, SE])),
      ),
    ).toEqual([]);
    const noTtype = new TelnetParser(
      { will: [], do: [], terminalType: "x" },
      () => {},
    );
    expect(
      Array.from(
        noTtype.push(Uint8Array.from([IAC, SB, OPT_TTYPE, 1, IAC, SE])),
      ),
    ).toEqual([]);
  });

  test("NAWS and telnetEncode double 0xFF", () => {
    expect(nawsBytes(255, 24)).toEqual([
      IAC,
      SB,
      OPT_NAWS,
      0,
      IAC,
      IAC,
      0,
      24,
      IAC,
      SE,
    ]);
    expect(Array.from(telnetEncode(Uint8Array.from([1, 0xff]), true))).toEqual([
      1,
      0xff,
      0xff,
      IAC,
      EOR,
    ]);
    expect(Array.from(telnetEncode(Uint8Array.from([1]), false))).toEqual([1]);
  });
});

describe("Tn5250Session over a fake host", () => {
  const settings: RobotCredentialTerminal = {
    protocol: "tn5250",
    host: "ibmi.example.com",
    port: 23,
    allowPlaintext: true,
  };

  async function openWith(
    host: (socket: FakeSocket) => void,
    extra: Partial<RobotCredentialTerminal> = {},
    timeoutMs = 2_000,
  ): Promise<{ session: Tn5250Session; socket: FakeSocket }> {
    let socket: FakeSocket | undefined;
    const pending = Tn5250Session.open({
      settings: { ...settings, ...extra },
      timeoutMs,
      keyboardWaitMs: 100,
      resolvedAddress: TEST_PUBLIC_IP,
      connectTcp: () => {
        socket = new FakeSocket();
        setTimeout(() => socket && host(socket), 5);
        return socket.asSocket();
      },
    });
    const session = await pending;
    if (!socket) throw new Error("no socket");
    return { session, socket };
  }

  const send = (socket: FakeSocket, opcode: number, data: number[]) =>
    socket.receive(
      telnetEncode(
        Uint8Array.from([...recordHeader(data.length, opcode), ...data]),
        true,
      ),
    );

  test("negotiates, paints the sign-on screen and hides the password field", async () => {
    const { session, socket } = await openWith((s) => {
      s.receive([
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
        DO,
        OPT_EOR,
        IAC,
        WILL,
        OPT_EOR,
        IAC,
        DO,
        39,
      ]);
      send(s, OPCODE.putGet, signOnRecord());
    });
    const written = Array.from(socket.all());
    expect(written).toEqual(expect.arrayContaining([IAC, WILL, OPT_TTYPE]));
    expect(written).toContain(IAC);
    const text = new TextDecoder().decode(socket.all());
    expect(text).toContain("IBM-3179-2");
    const snap = await session.snapshot();
    expect(snap.formatted).toBe(true);
    expect(snap.lines[0]?.startsWith("Sign On")).toBe(true);
    expect(snap.fields.find((f) => f.hidden)?.row).toBe(6);
    expect(snap.cursor).toEqual({ row: 5, col: 10 });
    await session.close();
    expect(session.closed).toBe(true);
  });

  test("types, presses Enter as an AID record and answers the Query", async () => {
    const { session, socket } = await openWith((s) =>
      send(s, OPCODE.putGet, signOnRecord()),
    );
    await session.typeText("QSECOFR");
    await session.moveCursor(6, 10);
    await session.eraseToEndOfField();
    await session.typeText("PW");
    socket.written.length = 0;
    await session.pressKey("ENTER");
    const sent = Array.from(socket.all());
    expect(sent.slice(9, 13)).toEqual([OPCODE.putGet, 6, 12, 0xf1]);
    expect(sent.slice(-2)).toEqual([IAC, EOR]);
    socket.written.length = 0;
    send(socket, OPCODE.noOp, [0x04, 0xf3, 0x00, 0x05, 0xd9, 0x70, 0x00]);
    await tick(5);
    expect(Array.from(socket.all()).slice(10, 13)).toEqual([0x00, 0x00, 0x88]);
    await session.close();
  });

  test("local keys move the cursor; SYSREQ and ATTN send flagged records; unknown keys are refused", async () => {
    const { session, socket } = await openWith((s) =>
      send(s, OPCODE.putGet, signOnRecord()),
    );
    await session.pressKey("TAB");
    expect((await session.snapshot()).cursor).toEqual({ row: 6, col: 10 });
    await session.pressKey("BACKTAB");
    await session.pressKey("HOME");
    expect((await session.snapshot()).cursor).toEqual({ row: 5, col: 10 });
    for (const key of [
      "UP",
      "DOWN",
      "LEFT",
      "RIGHT",
      "ERASE_EOF",
      "RESET",
    ] as const)
      await session.pressKey(key);
    socket.written.length = 0;
    await session.pressKey("SYSREQ");
    await session.pressKey("ATTN");
    const sent = Array.from(socket.all());
    expect(sent[7]).toBe(0x04);
    expect(sent.includes(0x40)).toBe(true);
    await expect(session.pressKey("CTRL_C")).rejects.toBeInstanceOf(
      TerminalDeskError,
    );
    await session.close();
  });

  test("an AID while the keyboard is locked times out; text the code page cannot send is refused", async () => {
    const { session } = await openWith((s) =>
      send(s, OPCODE.outputOnly, signOnRecord().slice(0, -4)),
    );
    await expect(session.pressKey("ENTER")).rejects.toMatchObject({
      code: "TERMINAL_WAIT_TIMEOUT",
    });
    await expect(session.typeText("€")).rejects.toMatchObject({
      code: "UNSUPPORTED_ON_DESK",
    });
    await session.moveCursor(1, 1);
    await expect(session.typeText("x")).rejects.toMatchObject({
      code: "TARGET_NOT_FOUND",
    });
    await session.close();
  });

  test("answers Read Immediate, Read Screen, Save Screen and Cancel Invite; drops a malformed record", async () => {
    const { session, socket } = await openWith((s) =>
      send(s, OPCODE.putGet, signOnRecord()),
    );
    socket.written.length = 0;
    send(socket, OPCODE.readImmediate, [0x04, 0x72]);
    send(socket, OPCODE.readScreen, [0x04, 0x62]);
    send(socket, OPCODE.saveScreen, [0x04, 0x02]);
    send(socket, OPCODE.cancelInvite, []);
    socket.receive([0x00, 0x03, 0x01, IAC, EOR]);
    send(socket, OPCODE.putGet, [0x04, 0x11, 0x00, 0x00, 0x11, 99, 99]);
    await tick(5);
    expect(socket.written.length).toBe(4);
    expect((await session.snapshot()).lines[0]?.startsWith("Sign On")).toBe(
      true,
    );
    await session.close();
  });

  test("a record longer than 64 KiB cuts the host off", async () => {
    const { session, socket } = await openWith((s) =>
      send(s, OPCODE.putGet, signOnRecord()),
    );
    socket.receive(new Array<number>(MAX_RECORD_BYTES + 10).fill(0x40));
    socket.receive([IAC, EOR]);
    await tick(5);
    expect(socket.destroyed).toBe(true);
    expect(session.closed).toBe(true);
    await expect(session.typeText("x")).rejects.toMatchObject({
      code: "DESK_UNAVAILABLE",
    });
    expect(await session.waitForUpdate(10)).toBeUndefined();
  });

  test("a host that never paints a screen fails the connect", async () => {
    await expect(openWith(() => {}, {}, 150)).rejects.toMatchObject({
      code: "TERMINAL_CONNECT_FAILED",
    });
  });

  test("an unsupported code page or model is refused before connecting", async () => {
    await expect(
      Tn5250Session.open({
        settings: { ...settings, codePage: "cp1047" },
        timeoutMs: 100,
      }),
    ).rejects.toMatchObject({
      code: "UNSUPPORTED_ON_DESK",
    });
    await expect(
      Tn5250Session.open({
        settings: { ...settings, terminalModel: "IBM-3477-FC" },
        timeoutMs: 100,
      }),
    ).rejects.toMatchObject({ code: "UNSUPPORTED_ON_DESK" });
  });
});
