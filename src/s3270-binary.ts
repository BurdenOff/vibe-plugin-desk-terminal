/**
 * Finding and pinning the `s3270` binary (document 30 TM4 and TM8).
 *
 * The plugin does not ship `s3270`: it uses the operating system's package
 * (`apt install s3270` on Ubuntu and Debian), and only a binary whose SHA-256
 * is pinned may run. The pins below are the `/usr/bin/s3270` of the Ubuntu
 * packages, taken from the `.deb` files the Ubuntu archive publishes (their
 * SHA-256 checked against the archive's `Packages` index). Ubuntu 26.04 also
 * publishes an `amd64v3` build of the same version for x86-64-v3 machines (the
 * GitHub-hosted runners install it), and its binary differs, so it has its
 * own pin. A machine owner may pin another build
 * locally with `vibe config --set desk-terminal.s3270-sha256=<hex>[,<hex>]`;
 * the agent config is owner-only, so a remote caller cannot add a pin.
 *
 * The verified bytes are copied into the plugin's own data folder
 * (`bin/s3270-<sha256>`, mode 0700) and that copy is what runs, so the binary
 * cannot change between the check and the start. Without a pinned binary the
 * plugin does not offer `tn3270`.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";

/** SHA-256 of `/usr/bin/s3270` in published Ubuntu packages. */
export const KNOWN_S3270_SHA256: Readonly<Record<string, string>> = {
  "2a74373b76d9703d5713ff5ff5e92bb1e2476cc03de94f5653d127981aa526ed":
    "Ubuntu 24.04 noble s3270 4.1ga10-1.1build2 amd64",
  df454b4a382219814dc30837d7cf781427d56f9d5170f6dee54e781f4afe2953:
    "Ubuntu 24.04 noble s3270 4.1ga10-1.1build2 arm64",
  "8e489f271169075a4c97c9fd002cecc0fc2adaff287e3339ba121fa7e6e808e5":
    "Ubuntu 26.04 resolute s3270 4.3ga10-5build1 amd64",
  "39852f853efa2ba1de0ebb1da42381c353379b998f1e38d23364f997db6d21e0":
    "Ubuntu 26.04 resolute s3270 4.3ga10-5build1 amd64v3",
  e5ce27883a7bf85db1fb598194c5f53e697cc12332b2854332c41b738e7d255a:
    "Ubuntu 26.04 resolute s3270 4.3ga10-5build1 arm64",
};

/**
 * Pinned builds whose `s3270` has no `-tlsminprotocol` option (it arrived in
 * suite3270 4.2). An unknown option makes `s3270` exit before it connects, so
 * these builds start without it. They are linked against OpenSSL 3, which
 * refuses SSL 3, TLS 1.0 and TLS 1.1 at its default security level, so a
 * connection still needs TLS 1.2 or later (document 30 TM2); the live check
 * against a TLS 1.1-only server on Ubuntu 24.04 is in the RPA runbook.
 */
const PINS_WITHOUT_TLS_MIN_PROTOCOL: ReadonlySet<string> = new Set([
  "2a74373b76d9703d5713ff5ff5e92bb1e2476cc03de94f5653d127981aa526ed",
  "df454b4a382219814dc30837d7cf781427d56f9d5170f6dee54e781f4afe2953",
]);

/** Where `s3270` is looked for when the machine owner sets no path. */
export const DEFAULT_S3270_PATHS = [
  "/usr/bin/s3270",
  "/usr/local/bin/s3270",
  "/opt/homebrew/bin/s3270",
];

export interface S3270Pin {
  /** The pinned copy that runs. */
  path: string;
  sha256: string;
  /** Which pin matched: a known package, or the machine owner's own pin. */
  source: string;
  /** Whether this build takes `-tlsminprotocol` (suite3270 4.2 and later). */
  tlsMinProtocol: boolean;
}

export interface FindS3270Options {
  /** The owner's `desk-terminal.s3270` setting: an absolute path. */
  configuredPath?: string;
  /** The owner's `desk-terminal.s3270-sha256` setting: comma-separated hex sums. */
  ownerPins?: string;
  /** The plugin's data folder; the verified copy goes under `bin/`. */
  dataDir: string;
  /** Replaces the file reads. Tests only. */
  readFile?: (path: string) => Uint8Array;
  exists?: (path: string) => boolean;
  /** Replaces running the pinned copy with `--help`. Tests only. */
  helpText?: (path: string) => string;
}

/** The pinned copy's `--help` text: no shell, an argument array, an empty environment, 5 seconds at most. */
function defaultHelpText(path: string): string {
  const result = spawnSync(path, ["--help"], {
    env: {},
    encoding: "utf8",
    timeout: 5_000,
    shell: false,
  });
  return `${result.stdout ?? ""}${result.stderr ?? ""}`;
}

/** Whether a pinned build takes `-tlsminprotocol`: known for the packaged pins, asked of the binary for an owner pin. */
export function supportsTlsMinProtocol(
  sha256: string,
  path: string,
  helpText: (path: string) => string,
): boolean {
  if (PINS_WITHOUT_TLS_MIN_PROTOCOL.has(sha256)) return false;
  if (KNOWN_S3270_SHA256[sha256] !== undefined) return true;
  try {
    return /(^|\s)-tlsminprotocol\b/m.test(helpText(path));
  } catch {
    return false;
  }
}

export type FindS3270Result =
  { ok: true; pin: S3270Pin } | { ok: false; reason: string };

/** Parse the owner's pins: 64 hex characters each, anything else ignored. */
export function parseOwnerPins(value: string | undefined): string[] {
  return (value ?? "")
    .split(",")
    .map((pin) => pin.trim().toLowerCase())
    .filter((pin) => /^[0-9a-f]{64}$/.test(pin));
}

/** Find `s3270`, check its SHA-256 against the pins, and copy it into the data folder. */
export function findPinnedS3270(options: FindS3270Options): FindS3270Result {
  const read = options.readFile ?? ((path: string) => readFileSync(path));
  const exists = options.exists ?? existsSync;
  if (
    options.configuredPath !== undefined &&
    !options.configuredPath.startsWith("/") &&
    !/^[A-Za-z]:\\/.test(options.configuredPath)
  ) {
    return {
      ok: false,
      reason: "desk-terminal.s3270 must be an absolute path",
    };
  }
  const candidates =
    options.configuredPath !== undefined
      ? [options.configuredPath]
      : DEFAULT_S3270_PATHS;
  const source = candidates.find((path) => exists(path));
  if (source === undefined)
    return { ok: false, reason: "s3270 is not installed (apt install s3270)" };
  const bytes = read(source);
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const owner = parseOwnerPins(options.ownerPins);
  const known = KNOWN_S3270_SHA256[sha256];
  const pinSource =
    known ?? (owner.includes(sha256) ? "machine owner pin" : undefined);
  if (pinSource === undefined) {
    return {
      ok: false,
      reason: `the s3270 at ${source} is not a pinned build (sha256 ${sha256})`,
    };
  }
  const binDir = join(options.dataDir, "bin");
  const target = join(binDir, `s3270-${sha256}`);
  if (
    !exists(target) ||
    createHash("sha256").update(read(target)).digest("hex") !== sha256
  ) {
    mkdirSync(binDir, { recursive: true, mode: 0o700 });
    const temp = `${target}.${process.pid}.tmp`;
    writeFileSync(temp, bytes, { mode: 0o700 });
    renameSync(temp, target);
  }
  chmodSync(target, 0o700);
  const tlsMinProtocol = supportsTlsMinProtocol(
    sha256,
    target,
    options.helpText ?? defaultHelpText,
  );
  return {
    ok: true,
    pin: { path: target, sha256, source: pinSource, tlsMinProtocol },
  };
}
