/**
 * EBCDIC code pages for the TN5250 subset (RPA plan package P6-07).
 *
 * Each table maps the display bytes 0x40 to 0xFF to Unicode, generated from
 * Python's codecs for the code page. Bytes below 0x40 are 5250 orders,
 * attributes and controls and never map to characters. A code page outside
 * this list is refused for TN5250 (s3270 has its own list for TN3270).
 */

const TABLES: Readonly<Record<string, string>> = {
  cp037:
    ' \u00a0\u00e2\u00e4\u00e0\u00e1\u00e3\u00e5\u00e7\u00f1\u00a2.<(+|&\u00e9\u00ea\u00eb\u00e8\u00ed\u00ee\u00ef\u00ec\u00df!$*);\u00ac-/\u00c2\u00c4\u00c0\u00c1\u00c3\u00c5\u00c7\u00d1\u00a6,%_>?\u00f8\u00c9\u00ca\u00cb\u00c8\u00cd\u00ce\u00cf\u00cc`:#@\u0027="\u00d8abcdefghi\u00ab\u00bb\u00f0\u00fd\u00fe\u00b1\u00b0jklmnopqr\u00aa\u00ba\u00e6\u00b8\u00c6\u00a4\u00b5~stuvwxyz\u00a1\u00bf\u00d0\u00dd\u00de\u00ae^\u00a3\u00a5\u00b7\u00a9\u00a7\u00b6\u00bc\u00bd\u00be[]\u00af\u00a8\u00b4\u00d7{ABCDEFGHI\u00ad\u00f4\u00f6\u00f2\u00f3\u00f5}JKLMNOPQR\u00b9\u00fb\u00fc\u00f9\u00fa\u00ff\u005c\u00f7STUVWXYZ\u00b2\u00d4\u00d6\u00d2\u00d3\u00d50123456789\u00b3\u00db\u00dc\u00d9\u00da\u009f',
  cp500:
    ' \u00a0\u00e2\u00e4\u00e0\u00e1\u00e3\u00e5\u00e7\u00f1[.<(+!&\u00e9\u00ea\u00eb\u00e8\u00ed\u00ee\u00ef\u00ec\u00df]$*);^-/\u00c2\u00c4\u00c0\u00c1\u00c3\u00c5\u00c7\u00d1\u00a6,%_>?\u00f8\u00c9\u00ca\u00cb\u00c8\u00cd\u00ce\u00cf\u00cc`:#@\u0027="\u00d8abcdefghi\u00ab\u00bb\u00f0\u00fd\u00fe\u00b1\u00b0jklmnopqr\u00aa\u00ba\u00e6\u00b8\u00c6\u00a4\u00b5~stuvwxyz\u00a1\u00bf\u00d0\u00dd\u00de\u00ae\u00a2\u00a3\u00a5\u00b7\u00a9\u00a7\u00b6\u00bc\u00bd\u00be\u00ac|\u00af\u00a8\u00b4\u00d7{ABCDEFGHI\u00ad\u00f4\u00f6\u00f2\u00f3\u00f5}JKLMNOPQR\u00b9\u00fb\u00fc\u00f9\u00fa\u00ff\u005c\u00f7STUVWXYZ\u00b2\u00d4\u00d6\u00d2\u00d3\u00d50123456789\u00b3\u00db\u00dc\u00d9\u00da\u009f',
  cp273:
    ' \u00a0\u00e2{\u00e0\u00e1\u00e3\u00e5\u00e7\u00f1\u00c4.<(+!&\u00e9\u00ea\u00eb\u00e8\u00ed\u00ee\u00ef\u00ec~\u00dc$*);^-/\u00c2[\u00c0\u00c1\u00c3\u00c5\u00c7\u00d1\u00f6,%_>?\u00f8\u00c9\u00ca\u00cb\u00c8\u00cd\u00ce\u00cf\u00cc`:#\u00a7\u0027="\u00d8abcdefghi\u00ab\u00bb\u00f0\u00fd\u00fe\u00b1\u00b0jklmnopqr\u00aa\u00ba\u00e6\u00b8\u00c6\u00a4\u00b5\u00dfstuvwxyz\u00a1\u00bf\u00d0\u00dd\u00de\u00ae\u00a2\u00a3\u00a5\u00b7\u00a9@\u00b6\u00bc\u00bd\u00be\u00ac|\u203e\u00a8\u00b4\u00d7\u00e4ABCDEFGHI\u00ad\u00f4\u00a6\u00f2\u00f3\u00f5\u00fcJKLMNOPQR\u00b9\u00fb}\u00f9\u00fa\u00ff\u00d6\u00f7STUVWXYZ\u00b2\u00d4\u005c\u00d2\u00d3\u00d50123456789\u00b3\u00db]\u00d9\u00da\u009f',
};

/** The code page names a connection may give, mapped to a table. */
const ALIASES: Readonly<Record<string, string>> = {
  "37": "cp037",
  "037": "cp037",
  cp37: "cp037",
  cp037: "cp037",
  "500": "cp500",
  cp500: "cp500",
  "273": "cp273",
  cp273: "cp273",
};

/** The supported TN5250 code pages. */
export const TN5250_CODE_PAGES = Object.keys(TABLES);

/** A code page's two-way mapping. */
export interface CodePage {
  name: string;
  /** EBCDIC byte to character; `undefined` below 0x40. */
  toChar(byte: number): string | undefined;
  /** Character to EBCDIC byte; `undefined` when the code page has no such character. */
  toByte(char: string): number | undefined;
}

/** The code page for a connection's `codePage` (default cp037), or `undefined` when it is not supported. */
export function codePageOf(name: string | undefined): CodePage | undefined {
  const key = ALIASES[(name ?? "cp037").toLowerCase()];
  const table = key === undefined ? undefined : TABLES[key];
  if (key === undefined || table === undefined) return undefined;
  const reverse = new Map<string, number>();
  for (let i = 0; i < table.length; i++) {
    const char = table.charAt(i);
    if (!reverse.has(char)) reverse.set(char, 0x40 + i);
  }
  return {
    name: key,
    toChar: (byte) =>
      byte >= 0x40 && byte <= 0xff ? table.charAt(byte - 0x40) : undefined,
    toByte: (char) => reverse.get(char),
  };
}
