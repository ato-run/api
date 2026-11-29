/**
 * Runner-scoped verification keys for hosted Run-control capabilities.
 *
 * The API alone holds the root secret. A Connected Runner receives only the
 * derived key for its own runner id, so compromising one Runner cannot mint a
 * credential accepted by another Runner. The derived key is an opaque HMAC
 * key, never a bearer token and never persisted in D1.
 */

const CONTEXT = "ato.run-control.runner-key@1\n";

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/** Derives the sole HMAC verification key installed on `runnerId`. */
export async function deriveRunnerControlVerificationKey(
  rootSecret: string,
  runnerId: string,
): Promise<string> {
  if (rootSecret.length < 32) {
    throw new Error("Run-control root secret is too short");
  }
  if (!runnerId || runnerId.length > 200) {
    throw new Error("Runner id is invalid for Run-control key derivation");
  }
  const encoder = new TextEncoder();
  const root = await crypto.subtle.importKey(
    "raw",
    encoder.encode(rootSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const derived = await crypto.subtle.sign(
    "HMAC",
    root,
    encoder.encode(`${CONTEXT}${runnerId}`),
  );
  return base64Url(new Uint8Array(derived));
}
