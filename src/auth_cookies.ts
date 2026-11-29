/**
 * Per-environment auth cookie namespace.
 *
 * Production and staging share the `Domain=.ato.run` cookie jar, so identical
 * cookie names collide: one environment's sign-in/refresh/sign-out clobbers
 * the other's session. `AUTH_COOKIE_PREFIX` namespaces every Better Auth
 * cookie (`<prefix>.session_token`, `<prefix>.state`, …) and Ato's own
 * signed-out marker. Unset means Better Auth's `better-auth` default —
 * production stays on it, so none of its cookie names (or live sessions)
 * change.
 */
import type { Bindings } from "./bindings";

export const DEFAULT_AUTH_COOKIE_PREFIX = "better-auth";

const LEGACY_PLAIN = `${DEFAULT_AUTH_COOKIE_PREFIX}.session_token`;
const LEGACY_SECURE = `__Secure-${LEGACY_PLAIN}`;

export function authCookiePrefix(env: Bindings): string {
  return (env.AUTH_COOKIE_PREFIX || "").trim() || DEFAULT_AUTH_COOKIE_PREFIX;
}

/** Session-cookie names this environment's Better Auth sets and reads. */
export function sessionCookieNames(env: Bindings): string[] {
  const prefix = authCookiePrefix(env);
  return [`__Secure-${prefix}.session_token`, `${prefix}.session_token`];
}

/**
 * Every name that can carry an Ato session token on the wire: this
 * environment's own plus the shared-default names that pre-prefix clients
 * (the CLI's `store_session_cookie_header`) and pre-rollout cookies still
 * use. Readers that must not miss this env's token (tombstone lookup, admin
 * forwarding) use this list; readers deciding "is THIS env's session
 * present" use `sessionCookieNames`. Credential stripping must use
 * `credentialCookieNamesToStrip` instead — this list omits other envs.
 */
export function allSessionCookieNames(env: Bindings): string[] {
  const names = sessionCookieNames(env);
  for (const legacy of [LEGACY_SECURE, LEGACY_PLAIN]) {
    if (!names.includes(legacy)) names.push(legacy);
  }
  return names;
}

/**
 * Prefixes any Ato environment issues on the shared `.ato.run` jar. Keep in
 * sync with `AUTH_COOKIE_PREFIX` in wrangler.toml / wrangler.admin.toml.
 */
const KNOWN_AUTH_COOKIE_PREFIXES = [DEFAULT_AUTH_COOKIE_PREFIX, "ato-stg"];

/**
 * Better Auth session cookies of EVERY Ato environment. Used only to keep
 * credentials out of requests forwarded to third-party upstreams: a browser
 * signed in to both environments sends both sessions to either proxy, and
 * neither may reach the app. Not an authentication list.
 */
export function credentialCookieNamesToStrip(env: Bindings): string[] {
  const prefixes = new Set([...KNOWN_AUTH_COOKIE_PREFIXES, authCookiePrefix(env)]);
  const names: string[] = [];
  for (const prefix of prefixes) {
    names.push(`__Secure-${prefix}.session_token`, `${prefix}.session_token`);
  }
  return names;
}

/** Cookie names in a `Cookie` header, in order. */
export function cookieNames(cookieHeader: string): string[] {
  return cookieHeader
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const eq = part.indexOf("=");
      return (eq === -1 ? part : part.slice(0, eq)).trim();
    });
}

/** Ato's signed-out marker, namespaced with the same prefix. */
export function signedOutMarkerName(env: Bindings): string {
  const prefix = authCookiePrefix(env);
  return prefix === DEFAULT_AUTH_COOKIE_PREFIX
    ? "ato_signed_out"
    : `${prefix}_signed_out`;
}

/**
 * Does this request carry THIS environment's session cookie at all? Presence,
 * not validity — a foreign env's cookie on the shared `.ato.run` jar does not
 * count, and neither does a default-namespace cookie that
 * `withEnvSessionCookie` would only re-present under the env name: what
 * matters here is what the caller actually offered.
 */
export function requestHasSessionCookie(
  env: Bindings,
  headers: Headers,
): boolean {
  const header = headers.get("cookie");
  if (!header) return false;
  const names = sessionCookieNames(env);
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator === -1) continue;
    if (names.includes(part.slice(0, separator).trim())) return true;
  }
  return false;
}

export function setCookieList(headers: Headers): string[] {
  const withList = headers as Headers & { getSetCookie?: () => string[] };
  if (typeof withList.getSetCookie === "function") {
    return withList.getSetCookie();
  }
  const joined = headers.get("set-cookie");
  if (!joined) return [];
  return joined.split(/,(?=\s*[^;,=\s]+=)/).filter(Boolean);
}

/** Is this Set-Cookie an expiry (empty value or Max-Age=0) of an env session
 *  cookie? */
function isSessionCookieExpiry(env: Bindings, cookie: string): boolean {
  const [pair, ...attributes] = cookie.split(";");
  const separator = pair.indexOf("=");
  if (separator === -1) return false;
  if (!sessionCookieNames(env).includes(pair.slice(0, separator).trim())) {
    return false;
  }
  if (!pair.slice(separator + 1).trim()) return true;
  return attributes.some((attribute: string) =>
    /^\s*max-age\s*=\s*0\s*$/i.test(attribute),
  );
}

/**
 * Remove expirations of THIS environment's session cookie from a response.
 *
 * ato-api#682: `withEnvSessionCookie` re-presents a shared-default
 * (`better-auth.*`) session cookie under the env name so pre-prefix clients
 * keep resolving. When that re-presented credential is signed but dead,
 * Better Auth's get-session answers `Set-Cookie:
 * __Secure-<env>.session_token=; Max-Age=0` — a delete for the env name, not
 * for the legacy name that was actually offered. On the shared `.ato.run`
 * jar that delete also erases a LIVE env session cookie the request knew
 * nothing about — e.g. one set by a sign-in completing while the request was
 * in flight — permanently signing the browser out while the dead legacy
 * cookie keeps producing the same delete on every poll.
 *
 * A request that presented no env session cookie must therefore never be
 * allowed to expire one. Deletes triggered by a real env cookie the request
 * DID present still pass through — that cookie's session genuinely is dead.
 */
export function stripSessionCookieExpiry(
  env: Bindings,
  response: Response,
): Response {
  const cookies = setCookieList(response.headers);
  if (cookies.length === 0) return response;
  const kept = cookies.filter(
    (cookie) => !isSessionCookieExpiry(env, cookie),
  );
  if (kept.length === cookies.length) return response;
  const headers = new Headers(response.headers);
  headers.delete("set-cookie");
  for (const cookie of kept) headers.append("set-cookie", cookie);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/**
 * Re-present a default-namespace session cookie under this environment's
 * name, so pre-prefix clients and pre-rollout cookies keep resolving. No-op
 * when the request already carries this environment's cookie — an env-named
 * session always wins over a foreign-namespace one — and on the default
 * namespace itself. Never deletes or rewrites any other cookie, so another
 * environment's session passing through is left exactly as it arrived.
 */
export function withEnvSessionCookie(env: Bindings, source: Headers): Headers {
  const prefix = authCookiePrefix(env);
  if (prefix === DEFAULT_AUTH_COOKIE_PREFIX) return source;
  const cookie = source.get("cookie");
  if (!cookie) return source;
  const parts = cookie
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean);
  const envNames = sessionCookieNames(env);
  if (
    parts.some((part) =>
      envNames.includes(part.slice(0, part.indexOf("=")).trim()),
    )
  ) {
    return source;
  }
  let renamed = false;
  const out = parts.map((part) => {
    // Preserve the `__Secure-` marker so the result is exactly what a client
    // of this env would have sent — never two identically-named cookies.
    if (part.startsWith(`${LEGACY_SECURE}=`)) {
      renamed = true;
      return `__Secure-${prefix}.session_token=${part.slice(part.indexOf("=") + 1)}`;
    }
    if (part.startsWith(`${LEGACY_PLAIN}=`)) {
      renamed = true;
      return `${prefix}.session_token=${part.slice(part.indexOf("=") + 1)}`;
    }
    return part;
  });
  if (!renamed) return source;
  const headers = new Headers(source);
  headers.set("cookie", out.join("; "));
  return headers;
}
