/**
 * App-proxy host and credential helpers shared with core modules.
 *
 * `app_proxy.ts` is platform-heavy, so a core module that only needs to build
 * a proxy URL, match a session host or strip Ato credentials must not import
 * it. These helpers are the ones core code needs; `app_proxy.ts` re-exports
 * every name here unchanged.
 */
import type { AppEnv } from "../bindings";
import { credentialCookieNamesToStrip } from "../auth_cookies";
import { APP_VIEW_COOKIE } from "../services/guest_app_view";
import { APPLICATION_AUTH_HEADER } from "../services/process_application_auth";
import { RUN_HTTP_ASSERTION_HEADER } from "../services/run_control_session";
import { SURFACE_ASSERTION_HEADER } from "../services/session_surface";

/** Default base host under which app-proxy session subdomains live. */
export const APP_PROXY_DEFAULT_BASE_HOST = "app.ato.run";

/** Marker header present on every app-proxy response (routing smoke signal). */
export const APP_PROXY_HEADER = "x-ato-app-proxy";

export const SURFACE_ACCESS_COOKIE = "__Host-ato_surface_access";

/**
 * Ato session cookies that must NEVER be forwarded to an upstream app —
 * every environment's, since the shared `.ato.run` jar sends production and
 * staging sessions to either proxy.
 */
function atoSessionCookieNames(
  env: AppEnv["Bindings"],
  extraCookieNames: readonly string[],
): string[] {
  return [
    ...credentialCookieNamesToStrip(env),
    SURFACE_ACCESS_COOKIE,
    APP_VIEW_COOKIE,
    ...extraCookieNames,
  ];
}

/**
 * Control-plane headers that must NEVER reach an upstream app. The builder
 * lease token (wire §1.1) is a bearer secret for the api's own builder lane; an
 * upstream has no use for it and a compromised app replaying it would be able
 * to drive another builder's capture. Stripped for every access mode, not only
 * wizard_preview.
 */
const ATO_CONTROL_PLANE_HEADERS = [
  APPLICATION_AUTH_HEADER,
  "x-ato-lease-token",
  RUN_HTTP_ASSERTION_HEADER,
];

export function cookieValue(headers: Headers, name: string): string | null {
  const raw = headers.get("cookie");
  if (!raw) return null;
  for (const part of raw.split(";")) {
    const separator = part.indexOf("=");
    if (separator <= 0) continue;
    if (part.slice(0, separator).trim() === name) {
      return part.slice(separator + 1).trim() || null;
    }
  }
  return null;
}

export interface AppProxyHostMatch {
  /** The single subdomain label, e.g. `01kv2byt75`. */
  hostSlug: string;
  /** The full normalized host, e.g. `01kv2byt75.app.ato.run`. */
  host: string;
  /** The base host the slug sits under, e.g. `app.ato.run`. */
  baseHost: string;
}

/**
 * Parse `host` as an app-proxy session host. Returns the match when `host` is a
 * STRICT single-label subdomain of `baseHost` (e.g. `slug.app.ato.run`), and
 * null for the bare base host (`app.ato.run`) or anything unrelated.
 *
 * Multi-label hosts (`a.b.app.ato.run`) are rejected: a session host is exactly
 * one unguessable label. Any port suffix is stripped and matching is
 * case-insensitive.
 */
export function matchAppProxyHost(
  host: string | null | undefined,
  baseHost: string = APP_PROXY_DEFAULT_BASE_HOST,
): AppProxyHostMatch | null {
  if (!host) return null;
  // Strip any `:port` and normalize case.
  const normalized = host.trim().toLowerCase().split(":", 1)[0];
  const base = (baseHost || APP_PROXY_DEFAULT_BASE_HOST).trim().toLowerCase();
  if (!base || !normalized.endsWith(`.${base}`)) return null;
  const label = normalized.slice(0, normalized.length - base.length - 1);
  if (!label || label.includes(".")) return null;
  return { hostSlug: label, host: normalized, baseHost: base };
}

/** Strip Ato credentials (session cookies + bearer) so they never leak to the
 *  upstream app. Mutates `headers` in place. */
export function stripAtoCredentials(
  env: AppEnv["Bindings"],
  headers: Headers,
  /** Platform credential cookie names the caller resolved through a port. */
  extraCookieNames: readonly string[] = [],
): void {
  headers.delete("authorization");
  // A browser may not inject or replay the control-plane-to-runner assertion.
  // Only handleAppProxy adds a freshly scoped assertion after owner auth.
  headers.delete(SURFACE_ASSERTION_HEADER);
  for (const name of ATO_CONTROL_PLANE_HEADERS) headers.delete(name);
  const cookie = headers.get("cookie");
  if (!cookie) return;
  const kept = cookie
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean)
    .filter((part) => {
      const name = part.split("=", 1)[0].trim();
      // The whole Ato credential namespace is stripped, not only the names
      // enumerated today: the proxy must never forward a credential an app
      // has no use for, and a name added later must not need a second edit
      // here to stay out of the upstream jar.
      return (
        !name.startsWith("__Host-ato-") &&
        !atoSessionCookieNames(env, extraCookieNames).includes(name)
      );
    });
  if (kept.length) headers.set("cookie", kept.join("; "));
  else headers.delete("cookie");
}

/**
 * Authenticated app-proxy integration (per [[app-proxy-webruns-integration]]).
 *
 * When `APP_PROXY_BASE_HOST` is set (production), a ready web run is fronted by
 * an authenticated `<session>.app.ato.run` URL: the raw Fly `/__ato_app/` origin
 * is stored ONLY on the binding's `upstream_url` and never returned in the public
 * `/web-runs` payload. The proxy edge authorizes the run's account owner.
 *
 * Off (staging/dev, var unset) the proxy is inert and the run keeps its raw Fly
 * `app_url` — but only when the dev/staging compat flag below explicitly allows
 * it. Production never serves the raw Fly URL.
 */
export function appProxyBaseHost(env: AppEnv["Bindings"]): string | null {
  const h = (env.APP_PROXY_BASE_HOST || "").trim();
  return h ? h : null;
}
