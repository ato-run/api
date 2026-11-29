/**
 * Runner token primitives — shared between the Connected Runner registry
 * (routes/runners.ts) and managed-runner provisioning (services/managed_*).
 *
 * These are intentionally tiny, dependency-free, and side-effect-free so both a
 * route and a service can mint/hash tokens without one importing the other.
 * Plaintext tokens are returned to the caller exactly once; only the SHA-256
 * hash is ever persisted.
 */

/** Bearer-token prefix for a long-lived runner token (`ato_rnr_…`). */
export const RUNNER_TOKEN_PREFIX = "ato_rnr_";

/**
 * Prefix for a single-use hosted-runner enrollment token (`ato_enr_…`). A
 * managed VM exchanges this once for a real runner token; it is never a bearer
 * credential for the lease loop.
 */
export const ENROLLMENT_TOKEN_PREFIX = "ato_enr_";

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

/** Exported so other opaque-token/nonce needs (e.g. the closed-beta
 *  activation cookie nonce, ato-api#270) reuse the exact same
 *  cryptographically-random generation instead of a parallel copy. */
export function randomTokenBody(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

/** Mint a long-lived runner bearer token (`ato_rnr_…`). */
export function generateRunnerToken(): string {
  return `${RUNNER_TOKEN_PREFIX}${randomTokenBody()}`;
}

/** Mint a single-use hosted-runner enrollment token (`ato_enr_…`). */
export function generateEnrollmentToken(): string {
  return `${ENROLLMENT_TOKEN_PREFIX}${randomTokenBody()}`;
}

/**
 * Prefix for a closed-beta invitation activation token (`ato_inv_…`). Rides the
 * one-time activation link; only its SHA-256 hash is persisted (RFC #268).
 */
export const INVITATION_TOKEN_PREFIX = "ato_inv_";

/** Mint a closed-beta invitation activation token (`ato_inv_…`). */
export function generateInvitationToken(): string {
  return `${INVITATION_TOKEN_PREFIX}${randomTokenBody()}`;
}

/** SHA-256 (hex) of a token. The only form ever persisted. */
export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(input),
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** Extract a bearer token from an Authorization header. "" when absent. */
export function bearerToken(authorization: string | undefined): string {
  if (!authorization?.startsWith("Bearer ")) return "";
  return authorization.slice(7).trim();
}

/** An opaque bearer is bound to exactly one server-owned management audience. */
export function runnerTokenAudienceMatches(runner: { managementKind: string; tokenAudience: string }): boolean {
  return (runner.managementKind === "ato_managed" && runner.tokenAudience === "ato-managed-runner")
    || (runner.managementKind === "user_managed" && runner.tokenAudience === "ato-user-runner");
}
