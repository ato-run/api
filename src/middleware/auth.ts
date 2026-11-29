import { requireManagementAuth } from "./management_oauth";
import { ACCESS_PREFIX, type Scope } from "../services/management_oauth/core";
/**
 * Auth Middleware
 *
 * requireAuth()      — 認証済みユーザーを要求
 * requirePublisher() — Publisher ロールを要求
 *
 * Better Auth のセッションを検証し、c.var.user / c.var.session に注入する。
 *
 * @see docs/specs/STORE_SPEC.md §4.2
 */

import { createMiddleware } from "hono/factory";
import { eq } from "drizzle-orm";

import type { AppEnv, Bindings } from "../bindings";
import { cookieNames, sessionCookieNames } from "../auth_cookies";
import { getSessionFromRequest } from "../auth";
import { createDb } from "../db";
import { publishers } from "../db/schema";

/**
 * Present a Bearer session token as this environment's session cookie.
 *
 * Precedence: this env's session cookie → Bearer → shared-default cookie
 * (re-presented later by `withEnvSessionCookie`). Only this env's cookie
 * outranks the Bearer, so another environment's cookie on the shared
 * `.ato.run` jar cannot displace an explicitly presented token.
 */
export function withSessionCookieFromBearer(
  source: Headers,
  env: Bindings,
): Headers {
  const headers = new Headers(source);
  const authHeader =
    headers.get("authorization") || headers.get("Authorization") || "";
  const bearer = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7).trim()
    : "";
  if (!bearer) return headers;

  const existingCookie = headers.get("cookie") || headers.get("Cookie") || "";
  const envNames = sessionCookieNames(env);
  if (cookieNames(existingCookie).some((name) => envNames.includes(name))) {
    return headers;
  }

  const sessionCookie = envNames.map((name) => `${name}=${bearer}`).join("; ");
  headers.set("cookie", existingCookie ? `${existingCookie}; ${sessionCookie}` : sessionCookie);
  return headers;
}

/**
 * Require an authenticated user.
 * Sets c.var.user and c.var.session from Better Auth session.
 */
export const requireAuth = (delegatedScope?: Scope) =>
  createMiddleware<AppEnv>(async (c, next) => {
    if (c.req.header("authorization")?.toLowerCase().startsWith(`bearer ${ACCESS_PREFIX}`)) {
      if (!delegatedScope) return c.json({error:"delegated_credential_not_allowed"},403);
      return requireManagementAuth(delegatedScope)(c,next);
    }
    const session = await getSessionFromRequest(
      c.env,
      c.req.url,
      withSessionCookieFromBearer(c.req.raw.headers, c.env),
    );

    const sessionUser = session?.user;
    const sessionState = session?.session;

    if (!sessionUser?.id || !sessionState?.id) {
      return c.json(
        { error: "auth_required", message: "Authentication required" },
        401,
      );
    }

    c.set("user", {
      id: sessionUser.id,
      email: sessionUser.email ?? "",
      name: sessionUser.name ?? null,
      image: sessionUser.image ?? null,
    });
    c.set("session", {
      id: sessionState.id,
      userId: sessionState.userId,
      token: sessionState.token,
      expiresAt: new Date(sessionState.expiresAt),
    });

    await next();
  });

/**
 * Require a publisher role (GitHub OAuth + DID verified).
 * Must be used after requireAuth().
 */
export const requirePublisher = () =>
  createMiddleware<AppEnv>(async (c, next) => {
    const user = c.get("user");
    if (!user) {
      return c.json(
        { error: "auth_required", message: "Authentication required" },
        401,
      );
    }

    const db = createDb(c.env.DB);
    const rows = await db
      .select()
      .from(publishers)
      .where(eq(publishers.userId, user.id))
      .limit(1);

    if (rows.length === 0 || !rows[0].verified) {
      return c.json(
        {
          error: "publisher_required",
          message:
            "A verified publisher account is required. Register at POST /v1/publishers/register",
        },
        403,
      );
    }

    await next();
  });

/**
 * Require a registered publisher account, but do not require verification.
 * Used by publish flows that intentionally preserve unverified Dock parity.
 */
export const requireRegisteredPublisher = () =>
  createMiddleware<AppEnv>(async (c, next) => {
    const user = c.get("user");
    if (!user) {
      return c.json(
        { error: "auth_required", message: "Authentication required" },
        401,
      );
    }

    const db = createDb(c.env.DB);
    const rows = await db
      .select()
      .from(publishers)
      .where(eq(publishers.userId, user.id))
      .limit(1);

    if (rows.length === 0) {
      return c.json(
        {
          error: "publisher_required",
          message:
            "A publisher account is required. Register at POST /v1/publishers/register",
        },
        403,
      );
    }

    await next();
  });

/**
 * Optional auth: populate c.var.user if session exists, but don't block.
 * Used on endpoints that behave differently for authed/unauthed users.
 */
export const optionalAuth = (delegatedScope?: Scope) =>
  createMiddleware<AppEnv>(async (c, next) => {
    if (c.req.header("authorization")?.toLowerCase().startsWith(`bearer ${ACCESS_PREFIX}`)) {
      if (!delegatedScope) { c.set("user",null); c.set("session",null); await next(); return; }
      return requireManagementAuth(delegatedScope)(c,next);
    }
    try {
      const session = await getSessionFromRequest(
        c.env,
        c.req.url,
        withSessionCookieFromBearer(c.req.raw.headers, c.env),
      );

      const sessionUser = session?.user;
      const sessionState = session?.session;

      if (sessionUser?.id && sessionState?.id) {
        c.set("user", {
          id: sessionUser.id,
          email: sessionUser.email ?? "",
          name: sessionUser.name ?? null,
          image: sessionUser.image ?? null,
        });
        c.set("session", {
          id: sessionState.id,
          userId: sessionState.userId,
          token: sessionState.token,
          expiresAt: new Date(sessionState.expiresAt),
        });
      } else {
        c.set("user", null);
        c.set("session", null);
      }
    } catch {
      // Auth failure should not block optional endpoints
      c.set("user", null);
      c.set("session", null);
    }

    await next();
  });
