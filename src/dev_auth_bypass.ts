/**
 * Local-dev auth bypass for multi-device testing (LAN/Tailscale).
 *
 * Real sign-in is unreachable from a second device against a local dev API:
 * OAuth providers reject the network-IP `redirect_uri`, Email OTP fails
 * closed without Turnstile keys, and `ACCOUNT_SIGNUP_MODE` fails closed to
 * `invite_only`. This module lets a developer act as a scratch dev identity
 * instead — behind THREE independent gates, all fail-closed:
 *
 *   1. `APP_ENV` must be exactly `"dev"` (wrangler dev's `.dev.vars`; staging
 *      sets `"staging"`, production `"production"`, so a copied var can never
 *      enable this anywhere hosted).
 *   2. `DEV_AUTH_BYPASS` must be exactly `"true"` (explicit opt-in; default
 *      off even in dev — `scripts/dev.mjs --bypass-auth` passes it per-run).
 *   3. The request must present `X-Ato-Dev-Bypass` equal to
 *      `DEV_AUTH_BYPASS_TOKEN`, which must be at least 32 characters
 *      (`scripts/dev.mjs --bypass-auth` mints 256 bits fresh per run and
 *      prints it; it is never committed anywhere).
 *
 * The bypass resolves inside `getSessionFromRequest` (auth.ts) — the ONE
 * choke point every `requireAuth()`/`optionalAuth()` caller funnels through —
 * so it behaves like a genuine signed-in user on every user-facing surface.
 * It is deliberately NOT wired into `getBetterAuthSessionFromRequest`, so the
 * admin surface (`middleware/admin_auth.ts`, ato-api#275) never accepts it,
 * and it never touches better-auth's own `/api/auth/*` handlers (the PWA
 * short-circuits `getSession()` client-side instead — see
 * apps/ato-pwa `src/auth/devBypass.ts`).
 *
 * The identity is a scratch row (`dev-local-user`, upserted best-effort so
 * owner-scoped tables behave like a real account). It carries no grants,
 * no publisher row, and no payment state — anything gated on those still
 * fails exactly as it would for a fresh real account.
 */

import type { Bindings } from "./bindings";
import type { StoreSession } from "./auth";

/** Request header carrying the per-run dev token (also in CORS allowlist). */
export const DEV_BYPASS_HEADER = "X-Ato-Dev-Bypass";

/** Stable scratch identity shared with the PWA mock session. */
export const DEV_BYPASS_USER_ID = "dev-local-user";
export const DEV_BYPASS_USER_EMAIL = "dev@local.ato";
export const DEV_BYPASS_USER_NAME = "Local Dev";

/** Tokens shorter than this never enable the bypass (fail closed). */
export const DEV_BYPASS_TOKEN_MIN_LENGTH = 32;

/**
 * Whether the bypass CAN fire for this environment. Pure function of env —
 * every request-time check goes through here so the triple gate cannot drift
 * between call sites.
 */
export function isDevAuthBypassEnabled(
  env: Partial<Bindings> | undefined,
): boolean {
  if (!env) return false;
  if ((env.APP_ENV ?? "").trim().toLowerCase() !== "dev") return false;
  if ((env.DEV_AUTH_BYPASS ?? "").trim().toLowerCase() !== "true") return false;
  const token = (env.DEV_AUTH_BYPASS_TOKEN ?? "").trim();
  return token.length >= DEV_BYPASS_TOKEN_MIN_LENGTH;
}

/**
 * Resolve the dev identity for a request, or `undefined` when the bypass is
 * disabled OR the presented token does not match. Never throws, never falls
 * through to another identity source — a wrong token is simply "no session",
 * exactly like a wrong cookie.
 */
export function resolveDevBypassSession(
  env: Partial<Bindings> | undefined,
  headers: Headers,
): StoreSession {
  if (!isDevAuthBypassEnabled(env)) return null;
  const expected = (env?.DEV_AUTH_BYPASS_TOKEN ?? "").trim();
  const presented = (headers.get(DEV_BYPASS_HEADER) ?? "").trim();
  if (!presented || presented.length !== expected.length) return null;
  // Fixed-length compare (no early exit) so a wrong token reveals nothing
  // about prefix length beyond what the length check already states.
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= presented.charCodeAt(i) ^ expected.charCodeAt(i);
  }
  if (diff !== 0) return null;
  return {
    user: {
      id: DEV_BYPASS_USER_ID,
      email: DEV_BYPASS_USER_EMAIL,
      name: DEV_BYPASS_USER_NAME,
      image: null,
    },
    session: {
      id: "dev-local-session",
      userId: DEV_BYPASS_USER_ID,
      token: "dev-bypass",
      expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
    },
  };
}

/**
 * Best-effort upsert of the scratch user row so owner-scoped tables behave
 * like a real account. Raw `prepare` (the `auth_bridge.ts` precedent) keeps
 * this stub-friendly. NEVER throws: identity resolution must not depend on
 * it — without the row the session still resolves and reads work.
 */
export async function ensureDevBypassUser(
  env: Partial<Bindings> | undefined,
): Promise<void> {
  try {
    const db = (env as { DB?: D1Database } | undefined)?.DB;
    if (!db) return;
    await db
      .prepare(
        "INSERT OR IGNORE INTO user (id, name, email, emailVerified) VALUES (?1, ?2, ?3, 1)",
      )
      .bind(DEV_BYPASS_USER_ID, DEV_BYPASS_USER_NAME, DEV_BYPASS_USER_EMAIL)
      .run();
  } catch {
    // Dev convenience only — the session resolves with or without the row.
  }
}
