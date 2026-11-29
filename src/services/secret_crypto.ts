/**
 * Reusable AES-GCM secret crypto (#83).
 *
 * Organization AI provider keys are stored as `base64url(iv(12) || ciphertext)`
 * encrypted with `AES-GCM`, where the key is `SHA-256(masterSecret)`. This
 * mirrors the playground provider-key encryption in routes/tvm.ts (same packing
 * and derivation, so the format is portable) but is a SEPARATE module bound to
 * AI_KEYS_MASTER_SECRET — coupling org AI keys to the playground secret would
 * mean one rotation silently invalidates the other.
 *
 * The raw key only ever exists transiently (request body → encrypt at create,
 * decrypt → provider call at proxy time). It is never persisted in plaintext,
 * never returned in a response, never logged.
 */

function base64UrlEncode(bytes: Uint8Array): string {
  const binary = String.fromCharCode(...bytes);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function base64UrlDecode(value: string): Uint8Array {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

async function importEncryptionKey(masterSecret: string): Promise<CryptoKey> {
  const bytes = new TextEncoder().encode(masterSecret);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

/** Encrypt a plaintext secret → `base64url(iv || ciphertext)`. */
export async function encryptSecret(
  masterSecret: string,
  plaintext: string,
  associatedData?: string,
): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await importEncryptionKey(masterSecret);
  const encrypted = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      ...(associatedData === undefined
        ? {}
        : { additionalData: new TextEncoder().encode(associatedData) }),
    },
    key,
    new TextEncoder().encode(plaintext),
  );
  const cipher = new Uint8Array(encrypted);
  const packed = new Uint8Array(iv.length + cipher.length);
  packed.set(iv, 0);
  packed.set(cipher, iv.length);
  return base64UrlEncode(packed);
}

/**
 * Decrypt a `base64url(iv || ciphertext)` blob produced by {@link encryptSecret}.
 * Throws if the secret is wrong or the blob is malformed/tampered (AES-GCM auth
 * failure) — callers treat any throw as "key unavailable" and must NOT leak the
 * error to clients.
 */
export async function decryptSecret(
  masterSecret: string,
  packed: string,
  associatedData?: string,
): Promise<string> {
  const bytes = base64UrlDecode(packed);
  if (bytes.length <= 12) {
    throw new Error("ciphertext too short");
  }
  const iv = bytes.slice(0, 12);
  const cipher = bytes.slice(12);
  const key = await importEncryptionKey(masterSecret);
  const decrypted = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      ...(associatedData === undefined
        ? {}
        : { additionalData: new TextEncoder().encode(associatedData) }),
    },
    key,
    cipher,
  );
  return new TextDecoder().decode(decrypted);
}

/**
 * Non-reversible `SHA-256(rawKey)` hex, stored alongside the ciphertext for
 * de-dupe/display. Never derived from the ciphertext and never the key itself.
 */
export async function keyFingerprint(rawKey: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(rawKey),
  );
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
