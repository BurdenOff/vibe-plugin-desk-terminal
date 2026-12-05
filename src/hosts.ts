/**
 * The machine owner's own allow-list of terminal hosts (document 30 TM7).
 *
 * The RPA policy's allowed hosts reach the backend with each request (the
 * caller's `checkHost`). This list is a second, local check that the person
 * who owns the machine sets with
 * `vibe config --set desk-terminal.allowed-hosts=<entries>`: a
 * comma-separated list of `host`, `host:port`, `*.domain` or `*.domain:port`
 * entries. An empty or unset list adds no local restriction. Names are
 * compared without letter case and without a trailing dot; an IP address
 * must match exactly.
 */
import type { TerminalHost, TerminalHostCheck } from "./backend.js";

interface Entry {
  /** Exact host, or the suffix after `*.`. */
  host: string;
  wildcard: boolean;
  port?: number;
}

function normalise(host: string): string {
  return host
    .trim()
    .toLowerCase()
    .replace(/\.$/, "")
    .replace(/^\[(.*)\]$/, "$1");
}

/** Parse one entry; `undefined` for an entry that is not valid (it is ignored, never widened). */
export function parseHostEntry(raw: string): Entry | undefined {
  const text = raw.trim();
  if (text.length === 0 || text.length > 260) return undefined;
  // `[v6]:port`, `name:port`, or a bare name or address.
  const bracketed = /^\[([0-9a-fA-F:.]+)\](?::(\d{1,5}))?$/.exec(text);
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
  const wildcard = host.startsWith("*.");
  const name = normalise(wildcard ? host.slice(2) : host);
  if (!/^[a-z0-9]([a-z0-9.:-]{0,251}[a-z0-9])?$/.test(name)) return undefined;
  if (portText !== undefined) {
    const port = Number(portText);
    if (!Number.isInteger(port) || port < 1 || port > 65_535) return undefined;
    return { host: name, wildcard, port };
  }
  return { host: name, wildcard };
}

/** Parse the owner's list. */
export function parseAllowedHosts(value: string | undefined): Entry[] {
  return (value ?? "")
    .split(",")
    .map((raw) => parseHostEntry(raw))
    .filter((entry): entry is Entry => entry !== undefined);
}

/** Whether a host is on the list. */
export function hostAllowed(
  entries: readonly Entry[],
  target: TerminalHost,
): boolean {
  const host = normalise(target.host);
  return entries.some((entry) => {
    if (entry.port !== undefined && entry.port !== target.port) return false;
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
  return (target) => hostAllowed(entries, target);
}
