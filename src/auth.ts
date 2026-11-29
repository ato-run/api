/**
 * Request session resolution for the Coordinator.
 *
 * The hosted Better Auth instance itself (the platform's sign-up, passkey,
 * email-OTP and organization wiring) lives in src/platform/auth.ts; core
 * only resolves a request's session and applies the account gate, so the
 * self-hosted bundle never carries the hosted factory.
 */

import { eq } from "drizzle-orm";

import type { Bindings } from "./bindings";
import {
  DEVICE_TOKEN_PREFIX,
  verifyDeviceToken,
} from "./services/device_sessions";
import {
  ensureDevBypassUser,
  resolveDevBypassSession,
} from "./dev_auth_bypass";
import {
  allSessionCookieNames,
  cookieNames,
  withEnvSessionCookie,
} from "./auth_cookies";

export type StoreSession = {
  user?: {
    id: string;
    email?: string | null;
    name?: string | null;
    image?: string | null;
  };
  session?: {
    id: string;
    userId: string;
    token: string;
    expiresAt: string;
  };
} | null;

/**
 * Populated DIRECTLY by better-auth's own `databaseHooks.user.create.after`
 * / `databaseHooks.account.create.after` (see `createAuth()` in
 * `src/platform/auth.ts`) as
 * `auth.handler()` runs for a single request — never inferred from a
 * timestamp. `createAuth()` is called fresh per HTTP request everywhere in
 * this codebase (every call site in `src/index.ts` constructs a brand-new
 * `auth` instance), so a recorder object passed in by the caller has exactly
 * one request's lifetime — there is no risk of it leaking or racing across
 * concurrent requests sharing the same Worker isolate, even though the hook
 * closures in `src/platform/auth.ts` capture it directly (no per-request
 * identifier needed).
 *
 * Consumed by `preventImplicitCrossProviderLink()`
 * (`src/services/account_linking_guard.ts`, ato-api#263) to distinguish a
 * genuine brand-new signup / repeat sign-in from an implicit cross-provider
 * merge WITHOUT comparing wall-clock timestamps (round-2 review finding:
 * comparing a Worker-side `Date` against a DB write timestamp is fragile by
 * construction, even though — verified against
 * `node_modules/better-auth/dist/shared/better-auth.CxkjJKO6.mjs`'s
 * `createOAuthUser`/`createUser`/`createAccount`/`linkAccount` — better-auth
 * 1.3.14 actually stamps `createdAt` via an in-request `new Date()` call
 * itself, not the SQL column default, so both sides of that comparison were
 * already on the same Worker clock in practice).
 */
export type AccountLinkRecorder = {
  /** A NEW `user` row was created by the `auth.handler()` invocation this
   * recorder was passed into — i.e. a genuine first-time signup. */
  userCreated: boolean;
  /** The NEW `account` row created by that same invocation, if any — i.e.
   * `linkAccount`/`createAccount`/`createOAuthUser` all funnel through the
   * same `databaseHooks.account.create` hooks in 1.3.14; a repeat sign-in to
   * an already-linked provider instead calls `updateAccount`
   * (`databaseHooks.account.update`), which never sets this. */
  createdAccount: { id: string; providerId: string; userId: string } | null;
};

import { createDb, schema } from "./db";
import { platformPorts } from "./core/platform_ports";

function dynamicBaseUrlFromRequest(requestUrl: string): string {
  const url = new URL(requestUrl);
  return `${url.protocol}//${url.host}`;
}

/**
 * Pull a raw `ato_dev_…` device credential out of a request's headers, if
 * one is present. Checked in the SAME two shapes real CLI/Desktop callers
 * actually send it in (ato-run/ato):
 *   - `Authorization: Bearer <token>` (e.g. runner_agent.rs's `.bearer_auth`)
 *   - `Cookie: better-auth.session_token=<token>` (store_session_cookie_header
 *     — the CLI's Store-session convention, used by publisher/GitHub-app
 *     lookups and `ato status`'s session check)
 * Returns `null` when neither shape carries a device-prefixed value, so
 * callers can tell "no device credential offered" apart from "device
 * credential offered but invalid" (handled by the caller via
 * `verifyDeviceToken`'s own null return).
 *
 * Exported (not just used internally) so `middleware/same_origin.ts`'s
 * `requireTrustedOriginForCookieAuth` can reuse this SAME detection to decide
 * whether a request is riding on the ambient Better Auth cookie at all — a
 * device credential is an explicit secret a page can't forge or read cross-
 * origin, so it is never subject to the cross-site-cookie-riding threat that
 * guard defends against, and re-implementing this shape check separately
 * there would risk silently drifting out of sync with the real detection
 * used to authenticate the request.
 */
export function extractDeviceCredential(headers: Headers): string | null {
  const authHeader =
    headers.get("authorization") || headers.get("Authorization") || "";
  const bearer = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7).trim()
    : "";
  if (bearer.startsWith(DEVICE_TOKEN_PREFIX)) return bearer;

  const cookieHeader = headers.get("cookie") || headers.get("Cookie") || "";
  for (const part of cookieHeader.split(";")) {
    const separatorIndex = part.indexOf("=");
    if (separatorIndex === -1) continue;
    const name = part.slice(0, separatorIndex).trim();
    if (
      name !== "better-auth.session_token" &&
      name !== "__Secure-better-auth.session_token"
    ) {
      continue;
    }
    const value = part.slice(separatorIndex + 1).trim();
    if (value.startsWith(DEVICE_TOKEN_PREFIX)) return value;
  }

  return null;
}

/**
 * Device-credential fast path (ato-api#275, RFC #261 §6 revision 3).
 *
 * The credential minted by `POST /v1/auth/bridge/exchange` (`ato_dev_…`) is
 * NEVER a real Better Auth session — routing it into Better Auth's own
 * `get-session` handler would just silently resolve to "no session" (Better
 * Auth's session table has no matching row), breaking every CLI/Desktop call
 * that presents it. This resolves it directly against `device_sessions`
 * instead, BEFORE ever touching Better Auth, so this is the ONE place that
 * decides "is this a device credential" for every caller of
 * `getSessionFromRequest` (requireAuth/optionalAuth, `resolveAuthContext`,
 * the `/api/auth/session` compat route, etc.) — see device_sessions.ts's
 * `verifyDeviceToken` for the actual verification.
 *
 * Returns `undefined` when the request carries no device-shaped credential
 * at all (the normal Better Auth path should run). Returns `null` when a
 * device-shaped credential WAS present but failed verification (unknown
 * hash, revoked, expired, or its bound user row no longer exists) — fails
 * closed, exactly like an invalid Better Auth session does, and never falls
 * through to also try Better Auth with the same value (which could never
 * match a real session token).
 *
 * Also THE Layer 3 (ato-api#271) request-time re-check for device
 * credentials: this function runs on every single request that presents an
 * `ato_dev_…` credential (it's the fast path every `getSessionFromRequest`
 * call hits first), so re-verifying `beta_access_grants.status` here —
 * rather than only wrapping the call site in `getSessionFromRequest` — means
 * a device credential minted moments before a suspend, or a long-lived
 * 90-day CLI/Desktop credential from before a later suspend, is rejected on
 * its VERY NEXT use everywhere this function is called from (including
 * `src/index.ts`'s `/api/auth/session` compat route, which is NOT reached
 * via `getSessionFromRequest`'s own wrapping).
 */
export async function resolveDeviceCredentialSession(
  env: Bindings,
  headers: Headers,
): Promise<StoreSession | undefined> {
  const rawToken = extractDeviceCredential(headers);
  if (!rawToken) return undefined;

  const deviceSession = await verifyDeviceToken(env.DB, rawToken);
  if (!deviceSession) return null;

  const db = createDb(env.DB);
  const rows = await db
    .select({
      id: schema.user.id,
      email: schema.user.email,
      name: schema.user.name,
      image: schema.user.image,
    })
    .from(schema.user)
    .where(eq(schema.user.id, deviceSession.user_id))
    .limit(1);

  const account = rows[0];
  if (!account) return null; // fail closed if the bound user row is gone

  // ato-api#271 Layer 3 (device credential): ONE request-time decision. The
  // account gate is the session port: the hosted platform answers with the
  // request-time grant decision (a terminal REVOKE blocks in EVERY mode
  // including the default "off" — a device credential is long-lived (90d) and
  // outlives the session-kill window, so the terminal ban must land the
  // instant revoke is issued rather than whenever BETA_ACCESS_ENFORCEMENT is
  // someday flipped; a reversible SUSPEND stays mode-gated). A self-hosted
  // installation does not answer here; it refuses a suspended account at its
  // own entrances. A blocked account fails closed, same as any other
  // rejection above.
  if (await platformPorts().session.accessRevoked(env, db, account.id))
    return null;

  return {
    user: {
      id: account.id,
      email: account.email,
      name: account.name,
      image: account.image,
    },
    session: {
      id: deviceSession.id,
      userId: deviceSession.user_id,
      token: deviceSession.token_hash,
      expiresAt: deviceSession.expires_at,
    },
  };
}

/**
 * Resolve a REAL Better Auth session only — never a device credential. This
 * is the one exported entry point for surfaces that must not accept an
 * `ato_dev_…` device credential as proof of identity (ato-api#275 round-4
 * review finding): `ato-admin` (`wrangler.admin.toml`) is a SEPARATE, more
 * privileged Cloudflare Worker that binds the SAME D1 database and (per its
 * own deploy comment) must share `BETTER_AUTH_SECRET` with ato-api, purely
 * so its own interactive Ato-session fallback keeps working. Before this
 * split, `middleware/admin_auth.ts` called `getSessionFromRequest` below —
 * which, since this lane wired the device-credential fast path into it,
 * meant a device credential minted for narrow CLI/Desktop calls to ato-api
 * (e.g. `POST /v1/runners`) would ALSO resolve as that user's identity on
 * `admin.ato.run`, and — if that user's email happens to be on
 * `ADMIN_ALLOWED_EMAILS` — grant full admin-console access. Device
 * credentials were never scoped or intended for that surface; RFC #261 §6
 * and tracker #275 do not mention admin use at all. `admin_auth.ts` now
 * calls THIS function instead, so only a genuine browser/Better-Auth
 * session (cookie or session-token bearer) can authenticate to the admin
 * surface — a device credential is never even considered there.
 */
function hasAnySessionCookie(env: Bindings, headers: Headers): boolean {
  const names = allSessionCookieNames(env);
  return cookieNames(headers.get("cookie") ?? "").some((name) => names.includes(name));
}

export async function getBetterAuthSessionFromRequest(
  env: Bindings,
  requestUrl: string,
  headers: Headers,
): Promise<StoreSession> {
  // Better Auth reads the session from its cookie alone (a bearer has already
  // been turned into one). Without any name that can carry it there is nothing
  // to look up: skip building the auth instance for every signed-out read.
  if (!hasAnySessionCookie(env, headers)) return null;
  const dynamicBaseURL = dynamicBaseUrlFromRequest(requestUrl);
  const auth =
    env.SESSION_AUTHORITY ??
    (await platformPorts().session.authority(env, dynamicBaseURL));
  if (!auth) return null;
  const sessionRequest = new Request(`${dynamicBaseURL}/api/auth/get-session`, {
    method: "GET",
    headers: withEnvSessionCookie(env, headers),
  });
  const response = await auth.handler(sessionRequest);
  if (!response.ok) {
    return null;
  }

  const raw = await response.text();
  if (!raw.trim()) {
    return null;
  }

  try {
    return JSON.parse(raw) as StoreSession;
  } catch {
    return null;
  }
}

/**
 * Resolve either a device credential (`ato_dev_…`, checked FIRST) or a real
 * Better Auth session. The correct choice for ato-api's own user-facing
 * surfaces (`requireAuth`/`optionalAuth`, `resolveAuthContext`, the
 * `/api/auth/session` compat route, etc. — see
 * `resolveDeviceCredentialSession`'s doc comment for the full list). NOT
 * the correct choice for a surface that must never accept a device
 * credential as identity proof — see `getBetterAuthSessionFromRequest`
 * above for that case (currently: `middleware/admin_auth.ts`).
 *
 * Also THE Layer 3 (ato-api#271) request-time re-check for real Better Auth
 * (browser) sessions — added HERE, not inside
 * `getBetterAuthSessionFromRequest`, deliberately: every caller of THIS
 * function (`requireAuth`/`optionalAuth`, `resolveAuthContext`, the
 * `/api/auth/session` compat route, etc.) gets the re-check uniformly, with
 * no per-route scattering. `getBetterAuthSessionFromRequest` itself stays a
 * pure, un-rechecked resolver on purpose: its other two callers each need the
 * RAW resolved identity so THEY can decide what to do with a blocked grant,
 * and would break if it silently returned `null` for a blocked user instead —
 * (1) `src/index.ts`'s `/api/auth/*` catch-all must tell "blocked" apart from
 * "no session at all" so it can reject BEFORE delegating to better-auth's own
 * `auth.handler` (were the identity hidden, the catch-all would fall through
 * and `auth.handler` would serve the blocked cookie identity anyway); and
 * (2) `middleware/admin_auth.ts` applies its OWN Layer 3 recheck around this
 * resolver on the `ato_session` branch (round-5 review, finding 2). NOTE: the
 * admin surface's Cloudflare-Access break-glass path (RFC #268 §8) is
 * unaffected regardless of where the recheck lives — that path returns an
 * identity straight from the CF Access header WITHOUT ever calling this
 * resolver, so leaving the recheck out of `getBetterAuthSessionFromRequest`
 * never protected break-glass; it only ever left the ordinary `ato_session`
 * fallback unguarded (the bug finding 2 fixes). The device-credential branch
 * above already re-checks itself (see `resolveDeviceCredentialSession`'s doc
 * comment), so this only needs to cover the Better Auth branch.
 */
export async function getSessionFromRequest(
  env: Bindings,
  requestUrl: string,
  headers: Headers,
): Promise<StoreSession> {
  // Local-dev auth bypass (src/dev_auth_bypass.ts) — checked FIRST so every
  // requireAuth()/optionalAuth() caller sees the dev identity uniformly.
  // Triple-gated (APP_ENV=dev + DEV_AUTH_BYPASS=true + 256-bit token) and
  // never wired into getBetterAuthSessionFromRequest, so the admin surface
  // stays bypass-free (ato-api#275).
  const devSession = resolveDevBypassSession(env, headers);
  if (devSession) {
    await ensureDevBypassUser(env);
    return devSession;
  }

  const deviceSession = await resolveDeviceCredentialSession(env, headers);
  if (deviceSession !== undefined) {
    return deviceSession;
  }

  const session = await getBetterAuthSessionFromRequest(
    env,
    requestUrl,
    headers,
  );
  const userId = session?.user?.id;
  if (userId) {
    // ato-api#271 Layer 3 (browser session — audit finding M1): re-check the
    // account on EVERY request through the session port. The hosted answer is
    // the ONE request-time grant decision: a revoked grant is terminal and
    // blocks in every mode (including the default "off"), so — unlike the
    // former `enforcementMode !== "off"` fast-path that let a revoked browser
    // session through under off/observe — the gate is always consulted once
    // an identity is present. A reversible suspend stays mode-gated inside the
    // hosted helper; a self-hosted installation does not answer here.
    const db = createDb(env.DB);
    if (await platformPorts().session.accessRevoked(env, db, userId))
      return null; // fail closed, same as no session at all
  }
  return session;
}
