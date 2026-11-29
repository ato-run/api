/**
 * Shared same-origin (CSRF) check for mutating routes. Extracted out of
 * `middleware/admin_auth.ts`'s `requireSameOriginForMutations` (ato#1006) so
 * the admin console and any end-user-facing surface that needs the identical
 * "reject a cross-origin state-changing request" guard — e.g. the closed-beta
 * activation POST, ato-api#270 — share one implementation instead of two
 * copies drifting apart.
 *
 * Two request shapes are legitimate here:
 *  - SAME-origin: a server-rendered form on THIS worker POSTing to itself (the
 *    closed-beta `/beta/activate/confirm` form). Verified via `Origin` matching
 *    the request's own origin, falling back to `Sec-Fetch-Site: same-origin`
 *    when `Origin` is absent OR the opaque string `"null"` (some browsers send
 *    `Origin: null` on a form POST rendered under a `Referrer-Policy:
 *    no-referrer` response — ato-api#264 review, NEW-2).
 *  - CROSS-origin from the first-party PWA: the PWA is served from a DIFFERENT
 *    origin than this API in every real deployment (`ato.run` /
 *    `stg-app.ato.run` vs `api.ato.run` / `staging.api.ato.run` — see
 *    `bindings.ts`), so its authenticated mutations (Email-OTP send/verify,
 *    step-up, unlink, org-AI keys) legitimately carry `Origin: ato.run`.
 *    Routes the PWA calls must pass `{ allowAppOrigin: true }`; those accept an
 *    EXACT match against `MANAGED_CLOUD_APP_ORIGIN` and nothing else. A pure
 *    same-origin check 403s every real PWA call (ato-api#264 review, NEW-1).
 *
 * Mutation authority is scoped to the exact PWA origin. Arbitrary App hosts
 * must not acquire it through same-site ambient cookies.
 */

import { withSessionCookieFromBearer } from "./auth";
import { createMiddleware } from "hono/factory";

import type { AppEnv, Bindings } from "../bindings";
import {
  getSessionFromRequest,
  extractDeviceCredential,
  resolveDeviceCredentialSession,
} from "../auth";
import {
  canonicalizeOrigin,
  resolveAllowedOrigins,
  resolveManagedCloudAppOrigin,
} from "../cors_headers";

/**
 * True if the request is same-origin, OR (when `trustedOrigins` is supplied)
 * its `Origin` is an EXACT match against one of them. An `Origin` that is absent
 * or the opaque string `"null"` falls back to `Sec-Fetch-Site: same-origin`
 * rather than being hard-rejected — a genuine same-origin browser request always
 * carries at least one of the two, while a cross-site sender of `Origin: null`
 * (e.g. a sandboxed cross-site iframe) never carries `Sec-Fetch-Site:
 * same-origin`.
 */
export function isSameOriginRequest(
  requestUrl: string,
  headers: Headers,
  trustedOrigins: readonly string[] = [],
): boolean {
  const expected = new URL(requestUrl).origin;
  const origin = headers.get("origin");
  if (origin && origin !== "null") {
    return origin === expected || trustedOrigins.includes(origin);
  }
  return headers.get("sec-fetch-site") === "same-origin";
}

/**
 * The single exact first-party app (PWA) origin allowed to make cross-origin
 * authenticated mutations, or `[]` when `MANAGED_CLOUD_APP_ORIGIN` is
 * unset/misconfigured (fail closed to strict same-origin). Reuses the same
 * validated bare-origin resolver the hosted platform already trusts for this
 * exact env var (it lives in core: `src/cors_headers.ts`).
 */
/**
 * Origins explicitly granted authority to make authenticated mutations.
 *
 * SEPARATE from `ALLOWED_ORIGINS` on purpose. That variable governs CORS
 * breadth — which origins may talk to this API at all — and it is expected to
 * grow. This one answers a much narrower question: which origin may act as the
 * first-party app on a user's behalf. Deriving one from the other would mean
 * every future CORS widening silently widened mutation trust too, which is
 * exactly the kind of coupling that is invisible until it is exploited.
 *
 * Unset on a hosted deployment, where `MANAGED_CLOUD_APP_ORIGIN` remains the
 * only source. The Local Coordinator is composed with the one origin its
 * Desktop shell actually serves from.
 */
function explicitlyTrustedAppOrigins(env: Bindings): string[] {
  const configured = (env.TRUSTED_APP_ORIGINS ?? "").trim();
  if (!configured) return [];
  return (
    configured
      .split(",")
      // Canonicalized through the shared helper, so a path, query, fragment,
      // userinfo, `*` or the literal "null" is dropped rather than trusted, and
      // `tauri://localhost.evil.example` stays a different origin entirely.
      .map(canonicalizeOrigin)
      .filter((origin): origin is string => Boolean(origin))
  );
}

/**
 * The exact first-party app origins allowed to make cross-origin
 * authenticated mutations.
 *
 * `MANAGED_CLOUD_APP_ORIGIN` is the hosted answer and is unchanged. It cannot
 * carry the Desktop shell's origin: that resolver requires http(s), and
 * `new URL("tauri://localhost").origin` is the literal string "null" for a
 * non-special scheme — so without an explicit grant the Desktop PWA's own Run
 * button is answered 403 by its own Coordinator.
 *
 * Note this is NOT gated on a Local Runtime being present. There is no
 * `isLocal` condition anywhere in the resolution: an origin is trusted because
 * the composition root explicitly granted it authority, full stop.
 */
export function trustedAppOrigins(env: Bindings): string[] {
  const granted = explicitlyTrustedAppOrigins(env);
  try {
    return [resolveManagedCloudAppOrigin(env), ...granted];
  } catch {
    return granted;
  }
}

export function trustedAdminOrigins(env: Bindings): string[] {
  try {
    const configured = env.ADMIN_CONSOLE_ORIGIN?.trim();
    if (!configured) return [];
    const origin = new URL(configured);
    if (origin.protocol !== "https:" && origin.hostname !== "localhost") {
      return [];
    }
    return [origin.origin];
  } catch {
    return [];
  }
}

/**
 * `AppEnv`-scoped twin of `middleware/admin_auth.ts`'s
 * `requireSameOriginForMutations`. GET/HEAD are unaffected.
 *
 * `opts.allowAppOrigin` — set ONLY on routes the first-party PWA calls
 * cross-origin (Email-OTP, step-up, unlink, org-AI keys). Server-rendered
 * same-origin forms (the beta activation confirm POST) must NOT set it, so they
 * stay strictly same-origin.
 */
export const requireSameOriginForAppMutations = (opts?: {
  allowAppOrigin?: boolean;
  allowAdminOrigin?: boolean;
  /** Only after requireAuth: native account clients must prove the bearer without ambient cookies. */
  allowVerifiedAccountBearer?: boolean;
}) =>
  createMiddleware<AppEnv>(async (c, next) => {
    if (c.req.method !== "GET" && c.req.method !== "HEAD") {
      if (
        opts?.allowVerifiedAccountBearer &&
        !c.req.header("origin") &&
        c.req.header("authorization")?.startsWith("Bearer ")
      ) {
        if (c.get("mcpDelegation")) {
          await next();
          return;
        }
        const headers = new Headers({
          authorization: c.req.header("authorization")!,
        });
        const verified = await getSessionFromRequest(
          c.env,
          c.req.url,
          withSessionCookieFromBearer(headers, c.env),
        );
        if (
          verified?.user?.id &&
          verified.session?.id &&
          verified.user.id === c.get("user")?.id
        ) {
          await next();
          return;
        }
      }
      const trusted = [
        ...(opts?.allowAppOrigin ? trustedAppOrigins(c.env) : []),
        ...(opts?.allowAdminOrigin ? trustedAdminOrigins(c.env) : []),
      ];
      if (!isSameOriginRequest(c.req.url, c.req.raw.headers, trusted)) {
        return c.json({ error: "cross_origin_rejected" }, 403);
      }
    }
    await next();
  });

/**
 * Cookie-auth surfaces (AccountSession list/revoke, user AI keys, account
 * routes — ato-api#265) must reject a request whose Origin isn't in the trusted
 * CORS allowlist, UNLESS it carries a device credential (CLI/Desktop, which has
 * no browser Origin and is already bearer-authenticated). A missing/invalid or
 * untrusted Origin fails closed (403 untrusted_origin).
 */
export const requireTrustedOriginForCookieAuth = () =>
  createMiddleware<AppEnv>(async (c, next) => {
    if (extractDeviceCredential(c.req.raw.headers)) {
      await next();
      return;
    }

    const origin = c.req.header("origin");
    if (!origin) {
      return c.json({ error: "untrusted_origin" }, 403);
    }

    // The SAME canonicalization the allowlist was built with. Normalizing the
    // incoming header differently from the configured entries is how an origin
    // ends up unmatchable (or, worse, matched by accident): `tauri://localhost`
    // serializes to the opaque string "null" through `URL.origin`, so this used
    // to compare "null" against a list that could never contain it.
    const normalized = canonicalizeOrigin(origin);
    if (normalized === null) {
      return c.json({ error: "untrusted_origin" }, 403);
    }

    if (!resolveAllowedOrigins(c.env).includes(normalized)) {
      return c.json({ error: "untrusted_origin" }, 403);
    }

    await next();
  });

function configuredRunMutationOrigin(raw: string | undefined): string | null {
  const configured = raw?.trim();
  if (!configured) return null;
  try {
    const url = new URL(configured);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    if (
      (url.pathname !== "" && url.pathname !== "/") ||
      url.search !== "" ||
      url.hash !== "" ||
      url.username !== "" ||
      url.password !== ""
    ) {
      return null;
    }
    return url.origin;
  } catch {
    return null;
  }
}

/** Exact cross-origin browser callers for Run mutations. This policy is
 * intentionally independent from CORS: admin/play/opposite-environment hosts
 * must not become mutation-authorized merely because CORS can expose them. */
export function trustedRunMutationOrigins(env: Bindings): string[] {
  return Array.from(
    new Set(
      [
        configuredRunMutationOrigin(env.PUBLIC_APP_ORIGIN),
        configuredRunMutationOrigin(env.MANAGED_CLOUD_APP_ORIGIN),
        // The same explicit grant used for other authenticated mutations: a
        // Run IS an authenticated mutation, and the Desktop shell is the
        // first-party app making it. It cannot arrive through the two settings
        // above — `configuredRunMutationOrigin` requires http(s), which
        // `tauri://localhost` is not — and it deliberately does NOT come from
        // CORS, so this stays independent of the allowlist exactly as the rest
        // of this policy is.
        ...explicitlyTrustedAppOrigins(env),
      ].filter((origin): origin is string => origin !== null),
    ),
  );
}

/**
 * Origin boundary for state-changing Run-family routes (ato-api#447).
 *
 * Browser requests may come only from the API's own origin, PUBLIC_APP_ORIGIN,
 * or MANAGED_CLOUD_APP_ORIGIN. The broader CORS policy is deliberately not
 * consulted. This keeps admin/play/opposite-environment hosts and arbitrary
 * capsule content on `<session>.app.ato.run` outside the authorization set.
 *
 * CLI/Desktop requests may omit Origin only when they carry a VERIFIED device
 * credential. Merely spelling an Authorization value `ato_dev_...` is not a
 * bypass: otherwise a hostile browser could add a fake bearer header while
 * still riding `__Host-ato_guest_id` or `ato_preview_sid`.
 *
 * Origin-less requests fail closed unless they carry that verified device
 * credential. Opaque `Origin: null` requests are accepted only with explicit
 * `Sec-Fetch-Site: same-origin`; absent/cross-site/same-site/none are rejected.
 */
export const requireTrustedOriginForRunMutations = () =>
  createMiddleware<AppEnv>(async (c, next) => {
    if (
      c.req.method === "GET" ||
      c.req.method === "HEAD" ||
      c.req.method === "OPTIONS"
    ) {
      await next();
      return;
    }

    const headers = c.req.raw.headers;
    const origin = headers.get("origin");
    if (origin === "null") {
      if (headers.get("sec-fetch-site") !== "same-origin") {
        return c.json({ error: "untrusted_origin" }, 403);
      }
      await next();
      return;
    }

    if (origin !== null) {
      if (
        !isSameOriginRequest(
          c.req.url,
          headers,
          trustedRunMutationOrigins(c.env),
        )
      ) {
        return c.json({ error: "untrusted_origin" }, 403);
      }
      await next();
      return;
    }

    // A delegated management-MCP bearer is not an ambient credential: it is
    // explicitly presented, never attached by the browser, and requireAuth
    // verifies it immediately after this CSRF gate. Allowing it here is how
    // MCP tools reach the same run-mutation routes the PWA reaches with an
    // Origin. A malformed/foreign token still fails in requireAuth.
    if (/^bearer ato_mcp_at_\S+$/i.test(headers.get("authorization") ?? "")) {
      await next();
      return;
    }

    if (extractDeviceCredential(headers)) {
      const deviceSession = await resolveDeviceCredentialSession(
        c.env,
        headers,
      );
      if (!deviceSession?.user?.id || !deviceSession.session?.id) {
        return c.json(
          {
            error: "invalid_device_credential",
            message: "Device credential is invalid or expired",
          },
          401,
        );
      }
      await next();
      return;
    }

    return c.json({ error: "untrusted_origin" }, 403);
  });
