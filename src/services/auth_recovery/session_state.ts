/**
 * Why a browser has no usable session — the one question auth recovery needs
 * answered before it may offer a sign-in challenge.
 *
 * A session that ran out (expiry, a browser that dropped the cookie) is
 * recoverable: the person never meant to leave, so the App may ask them to
 * sign in again and resume. A session that was ENDED on purpose is not:
 *
 * - `signed_out` — this browser signed out. Better Auth clears the session
 *   cookie, so the only evidence is the marker cookie set alongside it.
 * - `revoked` — the session was ended from elsewhere (Settings → Devices), or
 *   the account's access grant was revoked. The browser still presents the
 *   old token; a tombstone keyed by its hash records that it was revoked.
 *
 * Nothing here authenticates anybody. It only chooses between "offer a
 * challenge" and "stay signed out", and every mistake it can make is towards
 * staying signed out.
 */
import type { Bindings } from "../../bindings";
import {
  allSessionCookieNames,
  sessionCookieNames,
  signedOutMarkerName,
} from "../../auth_cookies";

export type AuthRecoveryState =
  | "signed_in"
  | "expired"
  | "signed_out"
  | "revoked";

/** The marker never outlives the longest session it could be confused with. */
const MARKER_MAX_AGE_SECONDS = 60 * 60 * 24 * 30;

export function readCookie(headers: Headers, name: string): string | null {
  const header = headers.get("cookie");
  if (!header) return null;
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator === -1) continue;
    if (part.slice(0, separator).trim() !== name) continue;
    const value = part.slice(separator + 1).trim();
    return value.length > 0 ? value : null;
  }
  return null;
}

/**
 * The raw session token inside Better Auth's signed cookie (`token.signature`,
 * URL-encoded). The signature is not verified: the result is only ever used to
 * look up a tombstone, and a forged value can at worst make its own browser
 * look signed out.
 */
export function sessionTokenFromCookie(
  env: Bindings,
  headers: Headers,
): string | null {
  // Env + shared-default names: a pre-rollout cookie still holds this env's
  // token, and the hash lookup below is the only use, so a foreign env's
  // token can at worst miss its tombstone and classify as expired.
  for (const name of allSessionCookieNames(env)) {
    const raw = readCookie(headers, name);
    if (!raw) continue;
    let decoded: string;
    try {
      decoded = decodeURIComponent(raw);
    } catch {
      continue;
    }
    const dot = decoded.lastIndexOf(".");
    const token = dot > 0 ? decoded.slice(0, dot) : decoded;
    if (token.length > 0) return token;
  }
  return null;
}

export async function hashSessionToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token),
  );
  return Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}

function cookieDomain(env: Bindings, requestUrl: string): string | null {
  const domain = (env.AUTH_COOKIE_DOMAIN || "").trim();
  const enabled =
    (env.AUTH_CROSS_SUBDOMAIN_COOKIES || "false").trim().toLowerCase() ===
    "true";
  if (!enabled || !domain) return null;
  try {
    const host = new URL(requestUrl).hostname;
    if (host === "localhost" || host === "127.0.0.1") return null;
  } catch {
    return null;
  }
  return domain;
}

/**
 * The marker has to reach every host that serves an App, so it follows the
 * session cookie's own domain policy (`.ato.run` when cross-subdomain cookies
 * are on, host-only otherwise).
 */
export function signedOutMarkerCookie(
  env: Bindings,
  requestUrl: string,
  mode: "set" | "clear",
): string {
  const parts = [
    `${signedOutMarkerName(env)}=${mode === "set" ? "1" : ""}`,
    "Path=/",
    `Max-Age=${mode === "set" ? MARKER_MAX_AGE_SECONDS : 0}`,
    "HttpOnly",
    "SameSite=Lax",
  ];
  const secure = (() => {
    try {
      return new URL(requestUrl).protocol === "https:";
    } catch {
      return true;
    }
  })();
  if (secure) parts.push("Secure");
  const domain = cookieDomain(env, requestUrl);
  if (domain) parts.push(`Domain=${domain}`);
  return parts.join("; ");
}

/** Does this response start (or refresh) a session in the browser? */
export function responseSetsSession(env: Bindings, headers: Headers): boolean {
  const withList = headers as Headers & { getSetCookie?: () => string[] };
  const cookies: string[] =
    typeof withList.getSetCookie === "function"
      ? withList.getSetCookie()
      : (headers.get("set-cookie") ?? "").split(/,(?=\s*[^;,=\s]+=)/);
  return cookies.some((cookie) => {
    const [pair, ...attributes] = cookie.split(";");
    const separator = pair.indexOf("=");
    if (separator === -1) return false;
    const name = pair.slice(0, separator).trim();
    const value = pair.slice(separator + 1).trim();
    if (!sessionCookieNames(env).includes(name)) {
      return false;
    }
    if (!value) return false;
    return !attributes.some((attribute: string) =>
      /^\s*max-age\s*=\s*0\s*$/i.test(attribute),
    );
  });
}

/**
 * Delete one browser session and leave a tombstone behind, so the browser
 * still holding its token is told "revoked" rather than "expired".
 */
export async function revokeBrowserSession(
  d1: D1Database,
  userId: string,
  sessionId: string,
  nowMs = Date.now(),
): Promise<boolean> {
  const row = await d1
    .prepare(
      `SELECT token, "expiresAt" AS expires_at FROM session WHERE id = ?1 AND "userId" = ?2`,
    )
    .bind(sessionId, userId)
    .first<{ token: string; expires_at: number }>();
  if (!row) return false;
  const tokenHash = await hashSessionToken(row.token);
  const expiresAt = Number(row.expires_at);
  const results = await d1.batch([
    d1
      .prepare(
        `INSERT OR REPLACE INTO auth_session_revocations
           (token_hash, user_id, revoked_at, expires_at)
         VALUES (?1, ?2, ?3, ?4)`,
      )
      .bind(
        tokenHash,
        userId,
        nowMs,
        Number.isFinite(expiresAt) && expiresAt > nowMs ? expiresAt : nowMs,
      ),
    d1
      .prepare(`DELETE FROM session WHERE id = ?1 AND "userId" = ?2`)
      .bind(sessionId, userId),
    d1
      .prepare(`DELETE FROM auth_session_revocations WHERE expires_at < ?1`)
      .bind(nowMs),
  ]);
  return (results[1]?.meta?.changes ?? 0) > 0;
}

async function tokenWasRevoked(
  d1: D1Database,
  token: string,
  nowMs: number,
): Promise<boolean> {
  const row = await d1
    .prepare(
      `SELECT 1 AS revoked FROM auth_session_revocations
        WHERE token_hash = ?1 AND expires_at >= ?2`,
    )
    .bind(await hashSessionToken(token), nowMs)
    .first<{ revoked: number }>();
  return row !== null;
}

export interface ClassifySessionDeps {
  /** Better Auth's own view, before the access-grant recheck. */
  resolveRawSession: (
    env: Bindings,
    requestUrl: string,
    headers: Headers,
  ) => Promise<{ user?: { id?: string } | null } | null>;
  nowMs?: number;
}

/**
 * Called only after the request-time resolver found no usable session.
 * Terminal reasons are checked first; `expired` is what remains.
 */
export async function classifyMissingSession(
  env: Bindings,
  requestUrl: string,
  headers: Headers,
  deps: ClassifySessionDeps,
): Promise<Exclude<AuthRecoveryState, "signed_in">> {
  const nowMs = deps.nowMs ?? Date.now();
  // Better Auth still accepts the cookie, so the request-time resolver refused
  // it for the account's access grant: that is a revocation, not an expiry.
  const raw = await deps.resolveRawSession(env, requestUrl, headers);
  if (raw?.user?.id) return "revoked";
  const token = sessionTokenFromCookie(env, headers);
  if (token && (await tokenWasRevoked(env.DB, token, nowMs))) return "revoked";
  if (readCookie(headers, signedOutMarkerName(env))) return "signed_out";
  return "expired";
}
