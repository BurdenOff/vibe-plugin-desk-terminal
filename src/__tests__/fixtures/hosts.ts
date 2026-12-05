/**
 * Test hosts for the real-protocol tests: a minimal TN3270 host that `s3270`
 * connects to, and a throwaway TLS certificate. Nothing here reaches the
 * network beyond 127.0.0.1.
 */
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { join } from "node:path";
import { createServer as createTlsServer } from "node:tls";

import { KNOWN_S3270_SHA256 } from "../../s3270-binary.js";
import { tempDir } from "../helpers.js";

const IAC = 0xff;
const DO = 0xfd;
const WILL = 0xfb;
const SB = 0xfa;
const SE = 0xf0;
const EOR = 0xef;
const TTYPE = 24;
const OPT_EOR = 25;
const BINARY = 0;

/** The 3270 six-bit code of a buffer address part. */
const CODES = [
  0x40, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0x4a, 0x4b, 0x4c,
  0x4d, 0x4e, 0x4f, 0x50, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9,
  0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6,
  0xe7, 0xe8, 0xe9, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0xf0, 0xf1, 0xf2, 0xf3,
  0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
];

/** EBCDIC cp037 for the characters the fake host uses. */
const EBCDIC_TABLE =
  "  âäàáãåçñ¢.<(+|&éêëèíîïìß!$*);¬-/ÂÄÀÁÃÅÇÑ¦,%_>?øÉÊËÈÍÎÏÌ`:#@'=\"Øabcdefghi«»ðýþ±°jklmnopqrªºæ¸Æ¤µ~stuvwxyz¡¿ÐÝÞ®^£¥·©§¶¼½¾[]¯¨´×{ABCDEFGHI­ôöòóõ}JKLMNOPQR¹ûüùúÿ\\÷STUVWXYZ²ÔÖÒÓÕ0123456789³ÛÜÙÚ\u009f";

export function toEbcdic(text: string): number[] {
  return [...text].map((c) => {
    const index = EBCDIC_TABLE.indexOf(c);
    return index < 0 ? 0x40 : 0x40 + index;
  });
}

export function fromEbcdic(bytes: ArrayLike<number>): string {
  let out = "";
  for (const byte of Array.from(bytes))
    out += byte >= 0x40 ? EBCDIC_TABLE.charAt(byte - 0x40) : " ";
  return out;
}

/** SBA to a 1-based row and column on an 80-column screen. */
function sba(row: number, col: number): number[] {
  const address = (row - 1) * 80 + (col - 1);
  return [
    0x11,
    CODES[(address >> 6) & 0x3f] ?? 0x40,
    CODES[address & 0x3f] ?? 0x40,
  ];
}

const PROTECTED = 0x60;
const INPUT = 0x40;
const INPUT_HIDDEN = 0x4c;

/** Erase/Write with keyboard restore, the orders, then IAC EOR. */
function eraseWrite(...orders: number[]): number[] {
  return [0xf5, 0xc3, ...orders, IAC, EOR];
}

/** The sign-on screen: a label, a user field, and a non-display password field. */
export function signOnScreen(): number[] {
  return eraseWrite(
    ...sba(1, 1),
    0x1d,
    PROTECTED,
    ...toEbcdic("FAKE TSO SIGN ON"),
    ...sba(3, 1),
    0x1d,
    PROTECTED,
    ...toEbcdic("USERID   ===>"),
    0x1d,
    INPUT,
    0x13,
    ...new Array<number>(8).fill(0x00),
    0x1d,
    PROTECTED,
    ...sba(4, 1),
    0x1d,
    PROTECTED,
    ...toEbcdic("PASSWORD ===>"),
    0x1d,
    INPUT_HIDDEN,
    ...new Array<number>(8).fill(0x00),
    0x1d,
    PROTECTED,
  );
}

/** The screen after sign-on: what the host received, read back as text. */
export function readyScreen(user: string, passwordLength: number): number[] {
  return eraseWrite(
    ...sba(1, 1),
    0x1d,
    PROTECTED,
    ...toEbcdic(`READY USER=${user} PWLEN=${passwordLength}`),
  );
}

export interface Tn3270Host {
  port: number;
  /** Every Enter the host received: the fields by buffer address, decoded. */
  readonly inputs: Array<Record<number, string>>;
  close(): Promise<void>;
}

/** Parse an inbound 3270 read: AID, cursor, then SBA + field data runs. */
function parseInbound(bytes: number[]): Record<number, string> {
  const fields: Record<number, string> = {};
  let i = 3;
  while (i < bytes.length) {
    if (bytes[i] === 0x11) {
      const hi = CODES.indexOf(bytes[i + 1] ?? 0);
      const lo = CODES.indexOf(bytes[i + 2] ?? 0);
      const address = (hi << 6) | lo;
      i += 3;
      const data: number[] = [];
      while (i < bytes.length && bytes[i] !== 0x11) data.push(bytes[i++] ?? 0);
      fields[address] = fromEbcdic(data).trimEnd();
    } else {
      i++;
    }
  }
  return fields;
}

/** Serve one connection: negotiate, show the sign-on screen, answer Enter with the ready screen. */
function serve(socket: Socket, inputs: Array<Record<number, string>>): void {
  let buffer: number[] = [];
  let negotiated = false;
  socket.write(Uint8Array.from([IAC, DO, TTYPE]));
  socket.on("error", () => socket.destroy());
  socket.on("data", (chunk: Buffer) => {
    for (const byte of chunk) buffer.push(byte);
    if (!negotiated) {
      const text = buffer;
      if (text.includes(SB)) {
        negotiated = true;
        buffer = [];
        socket.write(
          Uint8Array.from([
            IAC,
            DO,
            OPT_EOR,
            IAC,
            WILL,
            OPT_EOR,
            IAC,
            DO,
            BINARY,
            IAC,
            WILL,
            BINARY,
            ...signOnScreen(),
          ]),
        );
      } else if (text.includes(WILL) && text.includes(TTYPE)) {
        socket.write(Uint8Array.from([IAC, SB, TTYPE, 1, IAC, SE]));
      }
      return;
    }
    // Records end at IAC EOR; negotiation answers (IAC WILL/DO x) are skipped.
    for (;;) {
      const end = buffer.findIndex(
        (b, k) => b === IAC && buffer[k + 1] === EOR,
      );
      if (end < 0) break;
      const record = buffer
        .slice(0, end)
        .filter((_b, k, all) => !(all[k - 1] === IAC && all[k] === IAC));
      buffer = buffer.slice(end + 2);
      const start = record.findIndex(
        (b) => b === 0x7d || b === 0xf1 || b === 0x6d,
      );
      if (start < 0) continue;
      const fields = parseInbound(record.slice(start));
      inputs.push(fields);
      const user =
        Object.entries(fields).find(
          ([address]) => Number(address) < 3 * 80,
        )?.[1] ?? "";
      const password =
        Object.entries(fields).find(
          ([address]) => Number(address) >= 3 * 80,
        )?.[1] ?? "";
      socket.write(Uint8Array.from(readyScreen(user, password.length)));
    }
  });
}

/** Start a fake TN3270 host on 127.0.0.1, in clear or with TLS. */
export async function startTn3270Host(tls?: {
  key: string;
  cert: string;
}): Promise<Tn3270Host> {
  const inputs: Array<Record<number, string>> = [];
  const server: Server = tls
    ? createTlsServer(
        { key: tls.key, cert: tls.cert, minVersion: "TLSv1.2" },
        (socket) => serve(socket, inputs),
      )
    : createServer((socket) => serve(socket, inputs));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return {
    port,
    inputs,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        setTimeout(resolve, 200);
      }),
  };
}

/** A throwaway self-signed certificate for 127.0.0.1 and `localhost`, made with openssl; `null` without openssl. */
export function makeCertificate(): {
  key: string;
  cert: string;
  dir: string;
} | null {
  const dir = tempDir("desk-terminal-cert-");
  const key = join(dir, "key.pem");
  const cert = join(dir, "cert.pem");
  const result = spawnSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-days",
      "1",
      "-subj",
      "/CN=localhost",
      "-addext",
      "subjectAltName=DNS:localhost,IP:127.0.0.1",
      "-keyout",
      key,
      "-out",
      cert,
    ],
    { stdio: "ignore" },
  );
  if (result.status !== 0 || !existsSync(cert)) return null;
  return {
    key: readFileSync(key, "utf8"),
    cert: readFileSync(cert, "utf8"),
    dir,
  };
}

/**
 * The `s3270` the real-protocol tests run: `S3270_TEST_BINARY` when set, else
 * `/usr/bin/s3270`, and only when it is one of the pinned builds; `null` skips
 * those tests (CI installs the Ubuntu package).
 */
export function testS3270(): string | null {
  const path = process.env.S3270_TEST_BINARY ?? "/usr/bin/s3270";
  const found = existsSync(path) ? path : null;
  const pinned =
    found !== null &&
    KNOWN_S3270_SHA256[
      new Bun.CryptoHasher("sha256").update(readFileSync(found)).digest("hex")
    ] !== undefined;
  // The PR check's s3270 job sets S3270_REQUIRED=1, so a missing or unpinned binary fails there instead of skipping.
  if (process.env.S3270_REQUIRED === "1" && !pinned) {
    throw new Error(
      `S3270_REQUIRED is set but ${path} is ${found === null ? "missing" : "not a pinned build"}`,
    );
  }
  return pinned ? path : null;
}
