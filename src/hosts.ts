/**
 * Host allow-list, IP canonicalization, CIDR matching, restricted-range
 * blocking, and DNS resolution (document 30 TM7).
 *
 * The RPA policy's allowed hosts reach the backend with each request (the
 * caller's `checkHost`). The owner's list is a second, local check set with
 * `vibe config --set desk-terminal.allowed-hosts=<entries>`: a
 * comma-separated list of `host`, `host:port`, `*.domain`, `*.domain:port`,
 * `ip`, `ip:port`, `cidr`, or `cidr:port` (with `[ipv6]` brackets when paired
 * with a port). An empty or unset list adds no local restriction.
 *
 * Before any transport opens a socket, the host name is resolved via DNS and
 * every returned IP is canonicalized (including IPv4-mapped IPv6) and checked
 * against loopback, link-local, RFC1918, ULA, metadata, carrier-grade NAT,
 * and other non-global ranges. Restricted addresses are rejected unless
 * explicitly permitted by policy or an explicit IP/CIDR allow-list entry.
 */
import { lookup as dnsLookup } from "node:dns/promises";
import { isIP } from "node:net";

import type { TerminalHost, TerminalHostCheck } from "./backend.js";
import { TerminalDeskError } from "./errors.js";

export interface LookupRecord {
  address: string;
  family: number;
}

/** Injectable DNS resolver matching `dns.promises.lookup(host, { all: true })`. */
export type DnsLookup = (
  host: string,
  options: { all: true },
) => Promise<LookupRecord[]>;

/** Default DNS resolver backed by `node:dns/promises`. */
export const defaultDnsLookup: DnsLookup = async (host, options) => {
  const results = await dnsLookup(host, options);
  return results.map((entry) => ({
    address: entry.address,
    family: entry.family,
  }));
};

/** A resolved and validated numeric destination pinned for a transport. */
export interface ResolvedDestination {
  /** Canonical numeric IPv4 or IPv6 address (no brackets). */
  address: string;
  /** All canonical numeric addresses returned for the host. */
  addresses: readonly string[];
  /** True when policy or an explicit IP/CIDR allow-list approved a restricted IP. */
  allowPrivate: boolean;
}

export interface HostEntry {
  /** Exact host/IP, the suffix after `*.`, or the canonical network base of a CIDR. */
  host: string;
  wildcard: boolean;
  port?: number;
  /** Present only for CIDR entries (`10.0.0.0/8`, `fd00::/8`). */
  cidrPrefix?: number;
}

const OWNER_CHECK_ENTRIES = new WeakMap<
  TerminalHostCheck,
  readonly HostEntry[]
>();

function stripBrackets(host: string): string {
  const trimmed = host.trim();
  return trimmed.startsWith("[") && trimmed.endsWith("]")
    ? trimmed.slice(1, -1)
    : trimmed;
}

function normalise(host: string): string {
  return stripBrackets(host).toLowerCase().replace(/\.$/, "");
}

/** Parse a strict dotted-quad IPv4 string into an unsigned 32-bit integer, or `undefined`. */
export function parseIpv4(raw: string): number | undefined {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(raw)) return undefined;
  const parts = raw.split(".");
  if (parts.length !== 4) return undefined;
  let value = 0;
  for (const part of parts) {
    // Reject leading zeros (e.g. `0177.0.0.1`) to avoid octal ambiguity.
    if (part.length > 1 && part.startsWith("0")) return undefined;
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return undefined;
    value = (value * 256 + octet) >>> 0;
  }
  return value;
}

function formatIpv4(value: number): string {
  return [
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ].join(".");
}

/** Parse an IPv6 address (with optional `::` compression or embedded IPv4, no zone ID) into a 128-bit BigInt. */
export function parseIpv6(raw: string): bigint | undefined {
  if (raw.includes("%") || !raw.includes(":")) return undefined;
  const lower = raw.toLowerCase();
  const doubleColon = lower.indexOf("::");
  if (doubleColon !== -1 && lower.indexOf("::", doubleColon + 1) !== -1)
    return undefined;

  const parseGroups = (side: string): number[] | undefined => {
    if (side.length === 0) return [];
    const tokens = side.split(":");
    const groups: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i] ?? "";
      if (token.includes(".")) {
        // Embedded IPv4 is only valid as the final token.
        if (i !== tokens.length - 1) return undefined;
        const v4 = parseIpv4(token);
        if (v4 === undefined) return undefined;
        groups.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) return undefined;
        groups.push(parseInt(token, 16));
      }
    }
    return groups;
  };

  let groups: number[];
  if (doubleColon === -1) {
    const parsed = parseGroups(lower);
    if (!parsed || parsed.length !== 8) return undefined;
    groups = parsed;
  } else {
    const left = parseGroups(lower.slice(0, doubleColon));
    const right = parseGroups(lower.slice(doubleColon + 2));
    if (!left || !right) return undefined;
    const missing = 8 - left.length - right.length;
    if (missing < 1) return undefined;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  }

  let value = 0n;
  for (const group of groups) {
    value = (value << 16n) | BigInt(group);
  }
  return value;
}

/** Format a 128-bit IPv6 integer in RFC 5952 canonical compressed form. */
function formatIpv6(value: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(Number((value >> BigInt(i * 16)) & 0xffffn));
  }
  // Find longest run of >= 2 zero groups.
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) return groups.map((g) => g.toString(16)).join(":");
  const left = groups
    .slice(0, bestStart)
    .map((g) => g.toString(16))
    .join(":");
  const right = groups
    .slice(bestStart + bestLen)
    .map((g) => g.toString(16))
    .join(":");
  return `${left}::${right}`;
}

const IPV4_MAPPED_PREFIX = 0xffff00000000n;
const IPV4_MAPPED_MASK = 0xffffffffffffffffffffffff00000000n;

/**
 * Canonicalize an IPv4 or IPv6 literal (including bracketed forms and
 * IPv4-mapped IPv6 like `::ffff:127.0.0.1` or `::ffff:7f00:1`).
 * IPv4-mapped IPv6 addresses are unwrapped to their canonical IPv4 string.
 * Returns `undefined` if `raw` is not a valid IP literal.
 */
export function canonicalizeIp(raw: string): string | undefined {
  const bare = stripBrackets(raw);
  if (bare.length === 0 || bare.includes("%")) return undefined;
  const v4 = parseIpv4(bare);
  if (v4 !== undefined) return formatIpv4(v4);
  const v6 = parseIpv6(bare);
  if (v6 === undefined) return undefined;
  if ((v6 & IPV4_MAPPED_MASK) === IPV4_MAPPED_PREFIX) {
    return formatIpv4(Number(v6 & 0xffffffffn));
  }
  return formatIpv6(v6);
}

interface Ipv4Range {
  base: number;
  mask: number;
}

function v4Range(cidr: string): Ipv4Range {
  const [ip = "", prefixStr = "32"] = cidr.split("/");
  const base = parseIpv4(ip);
  const prefix = Number(prefixStr);
  if (
    base === undefined ||
    !Number.isInteger(prefix) ||
    prefix < 0 ||
    prefix > 32
  )
    throw new Error(`invalid IPv4 CIDR: ${cidr}`);
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return { base: (base & mask) >>> 0, mask };
}

interface Ipv6Range {
  base: bigint;
  mask: bigint;
}

const MASK_128 = (1n << 128n) - 1n;

function v6Range(cidr: string): Ipv6Range {
  const [ip = "", prefixStr = "128"] = cidr.split("/");
  const base = parseIpv6(ip);
  const prefix = Number(prefixStr);
  if (
    base === undefined ||
    !Number.isInteger(prefix) ||
    prefix < 0 ||
    prefix > 128
  )
    throw new Error(`invalid IPv6 CIDR: ${cidr}`);
  const mask =
    prefix === 0 ? 0n : (MASK_128 << BigInt(128 - prefix)) & MASK_128;
  return { base: base & mask, mask };
}

/** Non-global IPv4 ranges blocked by default (loopback, RFC1918, link-local/metadata, CGNAT, etc.). */
const RESTRICTED_V4: readonly Ipv4Range[] = [
  v4Range("0.0.0.0/8"), // Unspecified / current network
  v4Range("10.0.0.0/8"), // RFC1918 private
  v4Range("100.64.0.0/10"), // RFC6598 carrier-grade NAT
  v4Range("127.0.0.0/8"), // Loopback
  v4Range("168.63.129.16/32"), // Azure WireServer host-local platform endpoint
  v4Range("169.254.0.0/16"), // Link-local & cloud metadata (169.254.169.254)
  v4Range("172.16.0.0/12"), // RFC1918 private
  v4Range("192.0.0.0/24"), // IETF protocol assignments
  v4Range("192.168.0.0/16"), // RFC1918 private
  v4Range("198.18.0.0/15"), // Benchmarking
  v4Range("224.0.0.0/4"), // Multicast
  v4Range("240.0.0.0/4"), // Reserved & broadcast
];

/** Non-global IPv6 ranges blocked by default (loopback, ULA, link-local, NAT64, tunnels, multicast, etc.). */
const RESTRICTED_V6: readonly Ipv6Range[] = [
  v6Range("::/96"), // Unspecified, loopback (::1), deprecated IPv4-compatible
  v6Range("::ffff:0:0:0/96"), // IPv4-translated
  v6Range("64:ff9b::/96"), // NAT64 well-known prefix
  v6Range("64:ff9b:1::/48"), // NAT64 local-use prefix
  v6Range("100::/64"), // Discard-only
  v6Range("2001::/32"), // Teredo tunneling
  v6Range("2002::/16"), // 6to4 tunneling
  v6Range("fc00::/7"), // Unique local address (ULA)
  v6Range("fe80::/10"), // Link-local
  v6Range("fec0::/10"), // Deprecated site-local
  v6Range("ff00::/8"), // Multicast
];

/**
 * Whether an IP address falls into a restricted (non-global) range:
 * loopback, link-local, metadata, RFC1918, ULA, CGNAT, unspecified,
 * multicast, broadcast, or tunnel/NAT64 ranges. Unparseable inputs fail closed.
 */
export function isRestrictedIp(raw: string): boolean {
  const canonical = canonicalizeIp(raw);
  if (canonical === undefined) return true;
  const v4 = parseIpv4(canonical);
  if (v4 !== undefined) {
    return RESTRICTED_V4.some(
      (range) => (v4 & range.mask) >>> 0 === range.base,
    );
  }
  const v6 = parseIpv6(canonical);
  if (v6 === undefined) return true;
  return RESTRICTED_V6.some((range) => (v6 & range.mask) === range.base);
}

/** Whether a canonical IP matches a CIDR base and prefix length. */
export function ipMatchesCidr(
  ipRaw: string,
  baseRaw: string,
  prefix: number,
): boolean {
  const ip = canonicalizeIp(ipRaw);
  const base = canonicalizeIp(baseRaw);
  if (ip === undefined || base === undefined) return false;
  const ip4 = parseIpv4(ip);
  const base4 = parseIpv4(base);
  if (ip4 !== undefined && base4 !== undefined) {
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    return (ip4 & mask) >>> 0 === (base4 & mask) >>> 0;
  }
  const ip6 = parseIpv6(ip);
  const base6 = parseIpv6(base);
  if (ip6 !== undefined && base6 !== undefined) {
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false;
    const mask =
      prefix === 0 ? 0n : (MASK_128 << BigInt(128 - prefix)) & MASK_128;
    return (ip6 & mask) === (base6 & mask);
  }
  return false;
}

/** Parse one entry; `undefined` for an entry that is not valid (it is ignored, never widened). */
export function parseHostEntry(raw: string): HostEntry | undefined {
  const text = raw.trim();
  if (text.length === 0 || text.length > 260) return undefined;
  // `[v6]:port`, `[v6/prefix]:port`, `name:port`, `cidr:port`, or a bare name, IP, or CIDR.
  const bracketed = /^\[([0-9a-fA-F:./]+)\](?::(\d{1,5}))?$/.exec(text);
  let host: string;
  let portText: string | undefined;
  if (bracketed) {
    host = bracketed[1] ?? "";
    portText = bracketed[2];
  } else if ((text.match(/:/g) ?? []).length === 1) {
    [host = "", portText] = text.split(":");
  } else {
    host = text;
  }

  let port: number | undefined;
  if (portText !== undefined) {
    const parsedPort = Number(portText);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65_535)
      return undefined;
    port = parsedPort;
  }

  // CIDR entry: `<ip>/<prefix>`
  const slashIndex = host.indexOf("/");
  if (slashIndex !== -1) {
    if (host.indexOf("/", slashIndex + 1) !== -1) return undefined;
    const ipPart = host.slice(0, slashIndex);
    const prefixPart = host.slice(slashIndex + 1);
    if (!/^\d{1,3}$/.test(prefixPart)) return undefined;
    const canonical = canonicalizeIp(ipPart);
    if (canonical === undefined) return undefined;
    const prefix = Number(prefixPart);
    const maxPrefix = parseIpv4(canonical) !== undefined ? 32 : 128;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix)
      return undefined;
    return port !== undefined
      ? { host: canonical, wildcard: false, cidrPrefix: prefix, port }
      : { host: canonical, wildcard: false, cidrPrefix: prefix };
  }

  // IP literal entry (canonicalized so `[0:0::1]` and `::ffff:10.0.0.5` match consistently).
  const canonicalIp = canonicalizeIp(host);
  if (canonicalIp !== undefined) {
    return port !== undefined
      ? { host: canonicalIp, wildcard: false, port }
      : { host: canonicalIp, wildcard: false };
  }

  const wildcard = host.startsWith("*.");
  const name = normalise(wildcard ? host.slice(2) : host);
  if (!/^[a-z0-9]([a-z0-9.:-]{0,251}[a-z0-9])?$/.test(name)) return undefined;
  // Reject malformed IPv6-like strings that failed canonicalization.
  if (name.includes(":")) return undefined;
  return port !== undefined
    ? { host: name, wildcard, port }
    : { host: name, wildcard };
}

/** Parse the owner's list. */
export function parseAllowedHosts(value: string | undefined): HostEntry[] {
  return (value ?? "")
    .split(",")
    .map((raw) => parseHostEntry(raw))
    .filter((entry): entry is HostEntry => entry !== undefined);
}

function entryMatchesAddress(
  entry: HostEntry,
  address: string,
  port: number,
): boolean {
  if (entry.port !== undefined && entry.port !== port) return false;
  if (entry.wildcard) return false;
  if (entry.cidrPrefix !== undefined)
    return ipMatchesCidr(address, entry.host, entry.cidrPrefix);
  const entryIp = canonicalizeIp(entry.host);
  if (entryIp === undefined) return false;
  return entryIp === canonicalizeIp(address);
}

/**
 * Whether an explicit IP or CIDR entry in `entries` permits `address` on `port`.
 * Hostname and wildcard entries never exempt a restricted IP address.
 */
export function isExplicitlyAllowedAddress(
  entries: readonly HostEntry[],
  address: string,
  port: number,
): boolean {
  return entries.some((entry) => entryMatchesAddress(entry, address, port));
}

/** Retrieve the parsed owner entries attached to a check built by `ownerHostCheck`, if any. */
export function ownerEntriesOf(
  check: TerminalHostCheck | undefined,
): readonly HostEntry[] | undefined {
  return check ? OWNER_CHECK_ENTRIES.get(check) : undefined;
}

/** Whether a host (and any resolved destination addresses) is on the list. */
export function hostAllowed(
  entries: readonly HostEntry[],
  target: TerminalHost,
): boolean {
  const host = normalise(target.host);
  const canonicalTargetIp = canonicalizeIp(target.host);
  const resolved = target.resolvedAddresses;
  return entries.some((entry) => {
    if (entry.port !== undefined && entry.port !== target.port) return false;
    if (entry.cidrPrefix !== undefined) {
      if (resolved && resolved.length > 0) {
        return resolved.every((addr) =>
          ipMatchesCidr(addr, entry.host, entry.cidrPrefix!),
        );
      }
      return (
        canonicalTargetIp !== undefined &&
        ipMatchesCidr(canonicalTargetIp, entry.host, entry.cidrPrefix)
      );
    }
    const entryIp = canonicalizeIp(entry.host);
    if (entryIp !== undefined) {
      if (resolved && resolved.length > 0) {
        return resolved.every((addr) => canonicalizeIp(addr) === entryIp);
      }
      return canonicalTargetIp !== undefined && canonicalTargetIp === entryIp;
    }
    return entry.wildcard
      ? host.endsWith(`.${entry.host}`)
      : host === entry.host;
  });
}

/**
 * The local check for an owner's setting, or `undefined` when the setting is
 * empty. A setting that holds only invalid entries refuses every host rather
 * than allow every host.
 */
export function ownerHostCheck(
  value: string | undefined,
): TerminalHostCheck | undefined {
  if (value === undefined || value.trim().length === 0) return undefined;
  const entries = parseAllowedHosts(value);
  const check: TerminalHostCheck = (target) => hostAllowed(entries, target);
  OWNER_CHECK_ENTRIES.set(check, entries);
  return check;
}

export interface ResolveDestinationOptions {
  host: string;
  port: number;
  timeoutMs: number;
  signal?: AbortSignal;
  lookup?: DnsLookup;
  allowPrivateAddresses?: boolean;
  /**
   * Independent policy allow-list layers. When non-empty, EVERY layer must
   * contain an explicit IP/CIDR entry permitting a restricted address
   * (intersection across policy layers, never union).
   */
  explicitAllowLayers?: readonly (readonly HostEntry[])[];
}

function raceWithDeadline<T>(
  promise: Promise<T>,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<T> {
  if (signal?.aborted) {
    return Promise.reject(
      new TerminalDeskError(
        "TERMINAL_CONNECT_FAILED",
        "The connection was cancelled",
        { reason: "cancelled" },
      ),
    );
  }
  if (timeoutMs <= 0) {
    return Promise.reject(
      new TerminalDeskError(
        "TERMINAL_CONNECT_FAILED",
        "The host did not answer in time",
        { reason: "timeout" },
      ),
    );
  }
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      fn();
    };
    const onAbort = () =>
      finish(() =>
        reject(
          new TerminalDeskError(
            "TERMINAL_CONNECT_FAILED",
            "The connection was cancelled",
            { reason: "cancelled" },
          ),
        ),
      );
    const timer = setTimeout(
      () =>
        finish(() =>
          reject(
            new TerminalDeskError(
              "TERMINAL_CONNECT_FAILED",
              "The host did not answer in time",
              { reason: "timeout" },
            ),
          ),
        ),
      timeoutMs,
    );
    signal?.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => finish(() => resolve(value)),
      (err: unknown) => finish(() => reject(err)),
    );
  });
}

/**
 * Resolve `host` under `timeoutMs`/`signal`, canonicalize all returned IP
 * addresses, and reject restricted ranges (loopback, link-local/metadata,
 * RFC1918, ULA, CGNAT, etc.) unless `allowPrivateAddresses` is set or an
 * explicit IP/CIDR allow-list entry matches every restricted address.
 */
export async function resolveDestination(
  options: ResolveDestinationOptions,
): Promise<ResolvedDestination> {
  const { port, timeoutMs, signal } = options;
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new TerminalDeskError(
      "UNSUPPORTED_ON_DESK",
      "The connection port is not valid",
      { reason: "CONNECTION_SETTINGS", issues: "port" },
    );
  }
  const bare = stripBrackets(options.host);
  if (bare.length === 0 || /\s/.test(bare) || bare.includes("%")) {
    throw new TerminalDeskError(
      "URL_BLOCKED",
      "The robot is not allowed to reach this host",
      { reason: "INVALID_HOST" },
    );
  }

  let canonicalAddresses: string[];
  const directIp = canonicalizeIp(bare);
  if (directIp !== undefined) {
    canonicalAddresses = [directIp];
  } else if (isIP(bare) !== 0) {
    // Reject IP literals that Node considers IPs but failed strict canonicalization.
    throw new TerminalDeskError(
      "URL_BLOCKED",
      "The robot is not allowed to reach this host",
      { reason: "INVALID_HOST" },
    );
  } else {
    const lookupFn = options.lookup ?? defaultDnsLookup;
    let records: LookupRecord[];
    try {
      records = await raceWithDeadline(
        lookupFn(bare, { all: true }),
        timeoutMs,
        signal,
      );
    } catch (err) {
      if (err instanceof TerminalDeskError) throw err;
      throw new TerminalDeskError(
        "TERMINAL_CONNECT_FAILED",
        "The host name could not be resolved",
        { reason: "dns_lookup_failed" },
      );
    }
    const unique = new Set<string>();
    for (const record of records) {
      const canonical = canonicalizeIp(record.address);
      if (canonical === undefined) {
        throw new TerminalDeskError(
          "URL_BLOCKED",
          "The robot is not allowed to reach this host",
          { reason: "RESTRICTED_IP" },
        );
      }
      unique.add(canonical);
    }
    canonicalAddresses = [...unique];
    if (canonicalAddresses.length === 0) {
      throw new TerminalDeskError(
        "TERMINAL_CONNECT_FAILED",
        "The host name could not be resolved",
        { reason: "dns_lookup_failed" },
      );
    }
  }

  let approvedPrivate = options.allowPrivateAddresses === true;
  for (const addr of canonicalAddresses) {
    if (!isRestrictedIp(addr)) continue;
    const layers = options.explicitAllowLayers;
    const explicit =
      layers !== undefined &&
      layers.length > 0 &&
      layers.every((entries) =>
        isExplicitlyAllowedAddress(entries, addr, port),
      );
    if (!options.allowPrivateAddresses && !explicit) {
      throw new TerminalDeskError(
        "URL_BLOCKED",
        "The robot is not allowed to reach a private or local address",
        { reason: "RESTRICTED_IP" },
      );
    }
    if (explicit) approvedPrivate = true;
  }

  const first = canonicalAddresses[0];
  if (first === undefined) {
    throw new TerminalDeskError(
      "TERMINAL_CONNECT_FAILED",
      "The host name could not be resolved",
      { reason: "dns_lookup_failed" },
    );
  }
  return {
    address: first,
    addresses: canonicalAddresses,
    allowPrivate: approvedPrivate,
  };
}

const HOST_LABEL = "[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?";
const HOST_NAME = new RegExp(`^${HOST_LABEL}(?:\\.${HOST_LABEL})*\\.?$`);

/**
 * Whether a TLS server name is a plain host name or IP address (document 30
 * TM2). `s3270 -accepthostname` gives `any` and the `DNS:` and `IP:`
 * prefixes a meaning of their own (`any` skips the name check), so those, and
 * anything else that is not a host name or an IP address, are refused.
 */
export function isTlsServerName(value: string): boolean {
  if (value.length === 0 || value.length > 253) return false;
  if (value.toLowerCase().replace(/\.$/, "") === "any") return false;
  return isIP(value) !== 0 || HOST_NAME.test(value);
}
