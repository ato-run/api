/**
 * Hash helpers.
 */

import { blake3 } from "@noble/hashes/blake3.js";

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function blake3Hex(data: Uint8Array): string {
  return bytesToHex(blake3(data));
}

export function blake3DigestLabel(data: Uint8Array): string {
  return `blake3:${blake3Hex(data)}`;
}
