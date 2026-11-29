/**
 * Submission Wizard — builder lease token (wire §0/§1.1, ADR-003/ADR-008 v3.1).
 *
 * The lease token is an opaque bearer secret minted ONCE per claim generation,
 * alongside `worker_claim_id`. Discipline, all of it load-bearing:
 *
 *  - STORAGE IS HASH-ONLY. `capsule_submission_attempts.lease_token_hash` holds
 *    a SHA-256 hex digest; there is no plaintext column and drizzle/0116's
 *    header forbids ever adding one. The claim response (wire §3.1) is the ONLY
 *    message in which the token appears in a JSON payload.
 *  - TRANSPORT IS HEADER-ONLY. Every subsequent builder request carries it in
 *    `X-Ato-Lease-Token` (LEASE_TOKEN_HEADER). Request bodies are `.strict()`
 *    and a body-level `lease_token` key is a schema reject — bodies get logged
 *    and traced, headers do not.
 *  - COMPARISON IS CONSTANT-TIME over the digests, so a timing oracle cannot
 *    walk a token out of the server.
 *
 * The token is stable WITHIN a claim generation: renew (§3.2) extends expiry,
 * it never rotates the token. A new token ⇔ a new `worker_claim_id` — which for
 * an interactive attempt only ever arrives with a NEW attempt (ADR-008 v3.1:
 * an interactive attempt is never re-claimed).
 */

/** ≥ 32 bytes of entropy, base64url — the spec's mint rule (§0). */
const LEASE_TOKEN_ENTROPY_BYTES = 32;

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Mint a fresh opaque lease token. No format promise on the wire. */
export function mintLeaseToken(): string {
  const bytes = new Uint8Array(LEASE_TOKEN_ENTROPY_BYTES);
  crypto.getRandomValues(bytes);
  return base64Url(bytes);
}

/** SHA-256 hex — the same digest convention `runner_devices.token_hash` uses. */
export async function hashLeaseToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token),
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Length-independent constant-time string compare. Both inputs here are
 * fixed-length hex digests, so the length check leaks nothing; the byte loop
 * never short-circuits.
 */
export function constantTimeEquals(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * Whether a presented raw token matches a stored hash. A missing hash (an
 * attempt that was never claimed) or a missing token NEVER matches — fail
 * closed, and still constant-time against a real stored hash.
 */
export async function leaseTokenMatches(
  presentedToken: string | null | undefined,
  storedHash: string | null | undefined,
): Promise<boolean> {
  if (!presentedToken || !storedHash) return false;
  return constantTimeEquals(await hashLeaseToken(presentedToken), storedHash);
}
