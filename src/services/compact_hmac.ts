/**
 * Dependency-free compact HMAC token primitive shared by control-plane
 * protocols. The wire format is stable:
 *
 *   base64url(JSON(payload)) "." lowercase-hex(HMAC-SHA256(payload))
 *
 * This module deliberately knows nothing about claims, expiry, audiences, or
 * keys. Protocol wrappers must validate their complete payload and scope after
 * signature verification. Raw tokens must never be logged or persisted.
 */

export type CompactHmacVerification =
  | { ok: true; payload: unknown }
  | {
      ok: false;
      reason: "invalid_format" | "invalid_signature" | "invalid_payload";
    };

function base64UrlEncode(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function base64UrlDecode(value: string): string {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64);
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

export async function hmacHex(secret: string, message: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(message),
  );
  return [...new Uint8Array(signature)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

/** Length-constant comparison for equal-length strings. Exported for reuse by
 *  other constant-time comparisons (e.g. the wizard CSRF double-submit check —
 *  src/middleware/csrf.ts); the early length-mismatch return only leaks length,
 *  which is not secret for fixed-size tokens/signatures. */
export function timingSafeEqual(left: string, right: string): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  }
  return difference === 0;
}

export async function signCompactHmac(
  secret: string,
  payload: unknown,
): Promise<string> {
  const encoded = base64UrlEncode(JSON.stringify(payload));
  const signature = await hmacHex(secret, encoded);
  return `${encoded}.${signature}`;
}

export async function verifyCompactHmac(
  secret: string,
  token: string,
): Promise<CompactHmacVerification> {
  const dot = token.indexOf(".");
  if (dot <= 0 || dot !== token.lastIndexOf(".")) {
    return { ok: false, reason: "invalid_format" };
  }

  const encoded = token.slice(0, dot);
  const signature = token.slice(dot + 1);
  const expected = await hmacHex(secret, encoded);
  if (!timingSafeEqual(signature, expected)) {
    return { ok: false, reason: "invalid_signature" };
  }

  try {
    return {
      ok: true,
      payload: JSON.parse(base64UrlDecode(encoded)) as unknown,
    };
  } catch {
    return { ok: false, reason: "invalid_payload" };
  }
}
