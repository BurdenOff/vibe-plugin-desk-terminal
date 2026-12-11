/**
 * Writing to a host that may not be reading (document 30 TM5).
 *
 * Much of what a session sends is a reply the host asked for: telnet options,
 * 5250 queries and saved screens, VT status reports. A host that keeps asking
 * and never reads would otherwise grow the write buffer without end, so a
 * session whose unsent bytes pass the cap is closed instead (BOFF-20123).
 */

/** The most unsent bytes one session may hold. A whole 5250 screen is a few KiB. */
export const MAX_OUTBOUND_BYTES = 1024 * 1024;

/** The part of a socket or an SSH channel this needs. */
export interface OutboundStream {
  readonly writableLength: number;
  write(data: string | Uint8Array): unknown;
}

/** Write unless the unsent bytes would pass the cap; then call `overflow`, which ends the session. */
export function writeBounded(
  stream: OutboundStream,
  data: string | Uint8Array,
  overflow: () => void,
): void {
  // Text is counted in the UTF-8 bytes it goes out as, not in UTF-16 units.
  const bytes =
    typeof data === "string" ? Buffer.byteLength(data, "utf8") : data.length;
  if (stream.writableLength + bytes > MAX_OUTBOUND_BYTES) overflow();
  else stream.write(data);
}
