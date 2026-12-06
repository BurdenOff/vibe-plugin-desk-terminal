import { describe, expect, test } from "bun:test";

import { TerminalDeskError } from "../errors.js";
import {
  hostAllowed,
  isTlsServerName,
  ownerHostCheck,
  parseAllowedHosts,
  parseHostEntry,
} from "../hosts.js";
import {
  hasControls,
  isAllowedEmulatorReply,
  stripControls,
  VtStreamFilter,
} from "../sanitize.js";
import {
  fieldAt,
  maskSecrets,
  resolveTarget,
  roomInField,
  screenHasText,
  screenText,
  textAt,
} from "../screen.js";
import { screen } from "./helpers.js";

/** Escape sequences a hostile host might send (document 30 TM5). Each must leave no trace. */
const HOSTILE = [
  "\u001b]52;c;ZXZpbA==\u0007", // OSC 52 clipboard write, BEL
  "\u001b]52;p;ZXZpbA==\u001b\\", // OSC 52, ST
  "\u001b]8;;https://evil.example.com\u0007click\u001b]8;;\u0007", // OSC 8 hyperlink (text "click" is inside? no: kept)
  "\u001b]0;pwned title\u0007", // window title
  "\u001b]2;pwned title\u001b\\",
  "\u001bP+q544e\u001b\\", // DCS XTGETTCAP
  "\u001bP$qm\u001b\\", // DCS DECRQSS
  "\u001bX sos \u001b\\", // SOS
  "\u001b^ pm \u001b\\", // PM
  "\u001b_ apc \u001b\\", // APC
  "\u009d0;c1 title\u009c", // C1 OSC with C1 ST
  "\u0090c1 dcs\u009c",
];

describe("VtStreamFilter (TM5)", () => {
  test("drops every string sequence and keeps the text around it", () => {
    for (const seq of HOSTILE) {
      const out = new VtStreamFilter().push(`before${seq}after`);
      expect(out.startsWith("before")).toBe(true);
      expect(out.endsWith("after")).toBe(true);
      expect(out).not.toContain("pwned");
      expect(out).not.toContain("ZXZpbA");
      expect(out).not.toContain("evil.example.com");
    }
  });

  test("drops a sequence split across chunks, even one byte at a time", () => {
    const filter = new VtStreamFilter();
    let out = "";
    for (const char of "ab\u001b]52;c;ZXZpbA==\u001b\\cd")
      out += filter.push(char);
    expect(out).toBe("abcd");
  });

  test("keeps ordinary CSI sequences for the emulator", () => {
    expect(new VtStreamFilter().push("\u001b[2J\u001b[1;1Hx")).toBe(
      "\u001b[2J\u001b[1;1Hx",
    );
  });

  test("an escape inside a string that is not ST does not end it", () => {
    expect(new VtStreamFilter().push("\u001b]0;a\u001b[b\u0007ok")).toBe("ok");
  });
});

describe("control characters", () => {
  test("stripControls replaces C0, C1, DEL and bidi controls with spaces, keeping positions", () => {
    const text = "a\u0000b\u001bc\u007fd\u009be‮f⁦g";
    expect(stripControls(text)).toBe("a b c d e f g");
    expect(stripControls("plain é ✓")).toBe("plain é ✓");
  });

  test("hasControls", () => {
    expect(hasControls("PF(3)")).toBe(false);
    expect(hasControls('a"b\\c')).toBe(false);
    expect(hasControls("a\tb")).toBe(true);
    expect(hasControls("‏")).toBe(true);
  });

  test("the emulator may answer only a cursor position report or device attributes", () => {
    expect(isAllowedEmulatorReply("\u001b[12;40R")).toBe(true);
    expect(isAllowedEmulatorReply("\u001b[?1;2c")).toBe(true);
    expect(isAllowedEmulatorReply("\u001b]11;rgb:0000/0000/0000\u001b\\")).toBe(
      false,
    );
    expect(isAllowedEmulatorReply("\u001b[8;24;80t")).toBe(false);
    expect(isAllowedEmulatorReply("typed")).toBe(false);
  });
});

describe("screen targets", () => {
  const fields = [
    { row: 1, col: 1, length: 10, protected: true, hidden: false },
    { row: 2, col: 1, length: 6, protected: true, hidden: false },
    { row: 2, col: 8, length: 8, protected: false, hidden: false },
    { row: 3, col: 1, length: 6, protected: true, hidden: false },
    { row: 3, col: 8, length: 8, protected: false, hidden: true },
    { row: 4, col: 8, length: 8, protected: false, hidden: false },
  ];
  const snap = screen(
    ["MAIN MENU", "USER: ", "PASS: ", "", "USER: copy"],
    fields,
    { cols: 20 },
  );

  test("a position resolves anywhere on the screen, with the field there", () => {
    const resolved = resolveTarget(snap, {
      by: "terminal",
      position: { row: 2, col: 9 },
    });
    expect(resolved.field?.col).toBe(8);
    expect(resolved.length).toBe(12);
    expect(() =>
      resolveTarget(snap, { by: "terminal", position: { row: 9, col: 1 } }),
    ).toThrow(TerminalDeskError);
  });

  test("a field locator finds the input field at a position or after a label", () => {
    expect(
      resolveTarget(snap, { by: "terminal", field: { at: { row: 3, col: 8 } } })
        .field?.hidden,
    ).toBe(true);
    expect(
      resolveTarget(snap, { by: "terminal", field: { afterLabel: "PASS:" } })
        .row,
    ).toBe(3);
    expect(
      resolveTarget(snap, {
        by: "terminal",
        field: { afterLabel: "USER:", occurrence: 2 },
      }).row,
    ).toBe(3);
    expect(() =>
      resolveTarget(snap, {
        by: "terminal",
        field: { at: { row: 1, col: 1 } },
      }),
    ).toThrow("No input field");
    expect(() =>
      resolveTarget(snap, {
        by: "terminal",
        field: { afterLabel: "PASS:", occurrence: 9 },
      }),
    ).toThrow("No such input field");
    expect(() =>
      resolveTarget(snap, { by: "terminal", field: { afterLabel: "NOPE" } }),
    ).toThrow("not on the screen");
  });

  test("a label inside an input field is not a label", () => {
    const typed = screen(
      ["", "      PASS:"],
      [{ row: 2, col: 1, length: 20, protected: false, hidden: false }],
      { cols: 20 },
    );
    expect(() =>
      resolveTarget(typed, { by: "terminal", field: { afterLabel: "PASS:" } }),
    ).toThrow("inside an input field");
  });

  test("a field locator on a VT screen is not supported", () => {
    const vt = screen(["$ "]);
    expect(() =>
      resolveTarget(vt, { by: "terminal", field: { afterLabel: "$" } }),
    ).toThrow("no fields");
  });

  test("a text target resolves where the text starts, inside a region when one is given", () => {
    expect(
      resolveTarget(snap, { by: "terminal", text: { equals: "MENU" } }).col,
    ).toBe(6);
    expect(
      screenHasText(snap, {
        equals: "USER:",
        region: { row: 5, col: 1, length: 20 },
      }),
    ).toBe(true);
    expect(
      screenHasText(snap, {
        equals: "MAIN",
        region: { row: 2, col: 1, length: 20 },
      }),
    ).toBe(false);
    expect(
      screenHasText(snap, { equals: "MAIN", region: { row: 99, col: 1 } }),
    ).toBe(false);
    expect(() =>
      resolveTarget(snap, { by: "terminal", text: { equals: "ABSENT" } }),
    ).toThrow("not on the screen");
  });

  test("textAt, screenText and fields that wrap past the last position", () => {
    expect(textAt(snap, { row: 1, col: 1, length: 4 })).toBe("MAIN");
    expect(textAt(snap, { row: 9, col: 1 })).toBe("");
    expect(screenText(snap).split("\n")[0]).toBe("MAIN MENU");
    const wrapped = screen(
      ["ab", "cd"],
      [{ row: 2, col: 2, length: 3, protected: false, hidden: false }],
      { cols: 2 },
    );
    expect(fieldAt(wrapped, 1, 1)?.col).toBe(2);
    expect(fieldAt(wrapped, 1, 2)?.col).toBe(2);
  });

  test("roomInField counts to the field's end, also for a field that wraps", () => {
    const snap = screen(["", ""], [], { cols: 10 });
    const field = { row: 1, col: 3, length: 5, protected: false, hidden: true };
    expect(roomInField(snap, field, 1, 3)).toBe(5);
    expect(roomInField(snap, field, 1, 7)).toBe(1);
    const wrapping = {
      row: 2,
      col: 8,
      length: 6,
      protected: false,
      hidden: true,
    };
    expect(roomInField(snap, wrapping, 1, 2)).toBe(2);
  });

  test("maskSecrets masks a secret that wraps onto the next row", () => {
    expect(maskSecrets(["login ok pw=hunt", "er2 done"], ["hunter2"])).toEqual([
      "login ok pw=****",
      "*** done",
    ]);
    expect(maskSecrets(["aa", "aa"], ["aaa"])).toEqual(["**", "**"]);
  });

  test("maskSecrets keeps line widths", () => {
    expect(maskSecrets(["pw=hunter2 ok"], ["hunter2"])).toEqual([
      "pw=******* ok",
    ]);
    expect(maskSecrets(["x"], [])).toEqual(["x"]);
    expect(maskSecrets(["x"], [""])).toEqual(["x"]);
  });
});

describe("the owner's host allow-list (TM7)", () => {
  test("parses names, ports, wildcards and IPv6, and ignores invalid entries", () => {
    expect(parseHostEntry("Mainframe.Example.com.")).toEqual({
      host: "mainframe.example.com",
      wildcard: false,
    });
    expect(parseHostEntry("*.corp.example:992")).toEqual({
      host: "corp.example",
      wildcard: true,
      port: 992,
    });
    expect(parseHostEntry("[fd00::1]:23")).toEqual({
      host: "fd00::1",
      wildcard: false,
      port: 23,
    });
    expect(parseHostEntry("host:0")).toBeUndefined();
    expect(parseHostEntry("bad host")).toBeUndefined();
    expect(parseHostEntry("")).toBeUndefined();
    expect(parseAllowedHosts(undefined)).toEqual([]);
  });

  test("isTlsServerName accepts host names and IP addresses only (TM2)", () => {
    for (const ok of [
      "mainframe.example.com",
      "p607-tk4.local",
      "host.",
      "10.1.2.3",
      "::1",
    ])
      expect(isTlsServerName(ok)).toBe(true);
    for (const bad of [
      "",
      "any",
      "Any",
      "DNS:x",
      "IP:1.2.3.4",
      "a b",
      "-x.com",
      `${"x".repeat(64)}.com`,
      "x".repeat(254),
    ])
      expect(isTlsServerName(bad)).toBe(false);
  });

  test("matches exact names, wildcard subdomains and ports", () => {
    const entries = parseAllowedHosts(
      "mainframe.example.com, *.corp.example:992, 10.0.0.5",
    );
    const at = (host: string, port = 992) =>
      hostAllowed(entries, { protocol: "tn3270", host, port });
    expect(at("MAINFRAME.example.com")).toBe(true);
    expect(at("a.corp.example")).toBe(true);
    expect(at("a.corp.example", 23)).toBe(false);
    expect(at("corp.example")).toBe(false);
    expect(at("evilcorp.example")).toBe(false);
    expect(at("10.0.0.5", 23)).toBe(true);
    expect(at("10.0.0.6")).toBe(false);
  });

  test("an empty setting adds no limit; a setting of only invalid entries refuses everything", () => {
    expect(ownerHostCheck(undefined)).toBeUndefined();
    expect(ownerHostCheck("  ")).toBeUndefined();
    const check = ownerHostCheck("not valid!");
    expect(check?.({ protocol: "ssh", host: "anything", port: 22 })).toBe(
      false,
    );
  });
});
