/**
 * Device-session (CLI/Desktop bearer credential) primitives — the
 * exchange-time-minted counterpart to Better Auth's browser session
 * (ato-api#275, RFC ato-api#261 §6 revision 3).
 *
 * Only a SHA-256 hash of the raw device token is ever persisted (reusing
 * `services/runner_tokens.ts`'s `sha256Hex` — the same hash-only convention
 * already used for runner tokens and web-run control tokens, per this
 * codebase's "do not roll new crypto" precedent); the raw value is returned
 * to the CLI/Desktop exactly once, in the `/exchange` response body, and is
 * never logged, stored, or returned again.
 */

import { sha256Hex } from "./runner_tokens";

/** Bearer-token prefix for a minted device credential (`ato_dev_…`). */
export const DEVICE_TOKEN_PREFIX = "ato_dev_";

/**
 * How long a minted device credential is valid for. `ato login` is a
 * deliberate, infrequent action — unlike a browser session (30 days, see
 * `auth.ts`'s `session.expiresIn`) a developer should not need to repeat it
 * often, but the credential must still not be effectively permanent (unlike
 * runner tokens, which never expire). 90 days is the chosen, intentional TTL.
 * The `/exchange` response's `expires_in` is always derived from this SAME
 * constant at mint time, so the advertised value can never drift from the
 * persisted `expires_at` — fixing the prior hardcoded `expires_in: 3600`
 * that did not match any real expiry.
 */
export const DEVICE_TOKEN_TTL_SECONDS = 90 * 24 * 60 * 60;

/**
 * Minimum interval between `last_used_at` writes for the SAME device
 * session. A device credential can be presented on every single API
 * request; writing on every one would put an UPDATE on the hot path of every
 * CLI-authenticated request for no operational benefit. A 1-hour debounce
 * keeps "when was this last used" accurate to a coarse, still-useful grain
 * (staleness checks, a future revoke-if-idle policy) without that write
 * amplification.
 */
export const LAST_USED_DEBOUNCE_MS = 60 * 60 * 1000;

export type DeviceKind = "cli" | "desktop";

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/** Mint a random raw device token (`ato_dev_…`). The caller hashes it and
 *  persists ONLY the hash — this function never touches storage. */
export function generateDeviceToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return `${DEVICE_TOKEN_PREFIX}${bytesToBase64Url(bytes)}`;
}

/**
 * Derive the device kind from the client-supplied `device_info` string. The
 * real Rust clients send a single string — `"ato-cli/{version}"` or
 * `"ato-desktop/{version}"` (`apps/ato/crates/cli/src/application/auth/store.rs`)
 * — not a structured `{kind, name}` pair, so `kind` is parsed from that
 * prefix rather than requested as a new separate field (which would require
 * a Rust client change — out of scope for this lane). Defaults to "cli" for
 * anything else, including a missing `device_info`.
 */
export function parseDeviceKind(deviceInfo: string | null | undefined): DeviceKind {
  if (!deviceInfo) return "cli";
  return deviceInfo.trim().toLowerCase().startsWith("ato-desktop") ? "desktop" : "cli";
}

export type DeviceSessionRow = {
  id: string;
  user_id: string;
  kind: DeviceKind;
  device_name: string | null;
  token_hash: string;
  created_at: string;
  updated_at: string;
  expires_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
};

/**
 * Parse a `device_sessions` TEXT timestamp column (`created_at`/`updated_at`/
 * `revoked_at`/`expires_at`) to a real `Date`, treating a bare SQLite
 * `datetime('now')` value (`YYYY-MM-DD HH:MM:SS`, no zone) as UTC.
 *
 * `created_at`/`updated_at` default to SQLite's own `datetime('now')` (see
 * `db/schema.ts`'s `deviceSessions` table), and `revoked_at` is written the
 * same way by `revokeDeviceSession` below — all three are space-separated,
 * zone-less strings. JS's `Date` constructor parses a non-ISO string like
 * that as LOCAL time, not UTC, so a bare `new Date(row.createdAt)` silently
 * skews by the host/runtime's timezone offset on anything that isn't UTC —
 * the exact same TEXT-format hazard class `verifyDeviceToken`'s comment above
 * already documents for the SQL-side `expires_at` comparison. `expires_at`
 * itself is written by app code via `toISOString()` (see auth_bridge.ts's
 * `mintDeviceCredential`) and already carries a `Z` suffix, so it round-trips
 * through this same function unchanged — safe to use uniformly across all
 * four columns rather than special-casing which ones need it.
 */
export function parseDeviceSessionTimestamp(value: string): Date {
  const hasZone = /[zZ]$|[+-]\d\d:?\d\d$/.test(value);
  return new Date(hasZone ? value : `${value.replace(" ", "T")}Z`);
}

/**
 * Verify a raw device token against `device_sessions` and, on success,
 * debounce-update `last_used_at`. Returns `null` on any failure (unknown
 * hash, revoked, expired, malformed prefix) — fails closed.
 *
 * Wired into `getSessionFromRequest` (src/auth.ts's
 * `resolveDeviceCredentialSession`) — the single choke point behind
 * `requireAuth()`/`optionalAuth()`, `routes/publishers.ts`'s
 * `resolveAuthContext`, and the `/api/auth/session` compat route. Minting a
 * credential nothing could ever authenticate with would break every existing
 * CLI/Desktop call the moment `/exchange` stopped returning the browser's own
 * (real, Better-Auth-recognized) session token, so basic verification is
 * this lane's own (#275) responsibility, not a follow-up's. What IS deferred
 * to a follow-up lane (most likely alongside #265's AccountSession work) is
 * richer device-session semantics: a list/revoke UI, per-device scoping
 * distinct from a full account session, etc.
 */
export async function verifyDeviceToken(
  d1: D1Database,
  rawToken: string,
): Promise<DeviceSessionRow | null> {
  if (!rawToken.startsWith(DEVICE_TOKEN_PREFIX)) return null;
  const tokenHash = await sha256Hex(rawToken);

  // `expires_at` is persisted as a JS `toISOString()` value ('T'-separated,
  // millis + trailing 'Z' — see mintDeviceCredential's `expiresAtIso`), while
  // SQLite's own `datetime('now')` yields its native space-separated form.
  // A RAW TEXT '>' comparison between the two formats is byte-lexical: 'T'
  // (0x54) sorts after ' ' (0x20), so whenever both operands share the same
  // YYYY-MM-DD prefix the comparison degenerates to comparing the separator
  // character instead of time-of-day, and returns true (not-yet-expired)
  // regardless of the actual clock — a same-day-expired token would still
  // authenticate for up to ~24h past its real TTL. Wrapping `expires_at` in
  // `datetime(...)` re-parses SQLite's fully-supported ISO-8601 'T...Z' input
  // form and re-emits it in the same canonical space-separated shape as
  // `datetime('now')`, so the comparison is a true chronological one on both
  // sides. Verified directly: `datetime('2026-07-15T01:00:00.000Z') >
  // datetime('now')` correctly returns 0 for an already-past same-day
  // instant, where the unwrapped raw-TEXT comparison incorrectly returns 1.
  const row = await d1
    .prepare(
      `SELECT * FROM device_sessions
       WHERE token_hash = ?1
         AND revoked_at IS NULL
         AND datetime(expires_at) > datetime('now')
       LIMIT 1`,
    )
    .bind(tokenHash)
    .first<DeviceSessionRow>();

  if (!row) return null;

  const lastUsedMs = row.last_used_at ? Date.parse(row.last_used_at) : NaN;
  const isStale = !Number.isFinite(lastUsedMs) || Date.now() - lastUsedMs >= LAST_USED_DEBOUNCE_MS;
  if (isStale) {
    await d1
      .prepare(
        `UPDATE device_sessions
         SET last_used_at = datetime('now'), updated_at = datetime('now')
         WHERE id = ?1`,
      )
      .bind(row.id)
      .run();
  }

  return row;
}

export type RevokeDeviceSessionResult = "revoked" | "not_found";

/**
 * Revoke ONE device session belonging to `userId` (ato-api#265, unified
 * `AccountSession` view — see `src/services/account_sessions.ts`). Sets
 * `revoked_at`, never deletes the row (the row's `device_name`/timestamps
 * stay visible in the AccountSession list after revocation, same as any
 * other closed session; only `verifyDeviceToken`'s `revoked_at IS NULL`
 * check — already in place above — stops the credential from authenticating
 * again).
 *
 * The write is scoped by `id = ?1 AND user_id = ?2` in the SAME statement as
 * the `revoked_at IS NULL` guard, so it can never revoke a session belonging
 * to a different user, and a second revoke of an already-revoked row is a
 * genuine no-op (0 rows touched) rather than re-stamping `revoked_at`.
 *
 * Returns `"revoked"` both when this call actually flipped the row AND when
 * it was already revoked (idempotent success — the caller-visible end state,
 * "this session is revoked", is unchanged either way, and re-revoking one's
 * own already-closed session is not an error). Returns `"not_found"` only
 * when no device session with `(id, user_id)` exists at all — never existed,
 * or belongs to someone else (same response either way, so a caller can 404
 * without leaking ownership, matching `unlinkLoginMethod`'s convention in
 * `src/services/login_methods.ts`).
 */
export async function revokeDeviceSession(
  d1: D1Database,
  userId: string,
  id: string,
): Promise<RevokeDeviceSessionResult> {
  const res = await d1
    .prepare(
      `UPDATE device_sessions
       SET revoked_at = datetime('now'), updated_at = datetime('now')
       WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NULL`,
    )
    .bind(id, userId)
    .run();

  if ((res.meta?.changes ?? 0) > 0) return "revoked";

  const existing = await d1
    .prepare(`SELECT 1 FROM device_sessions WHERE id = ?1 AND user_id = ?2 LIMIT 1`)
    .bind(id, userId)
    .first();
  return existing ? "revoked" : "not_found";
}
