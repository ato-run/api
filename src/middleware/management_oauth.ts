import { createMiddleware } from "hono/factory";
import type { AppEnv } from "../bindings";
import {
  authenticate,
  challenge,
  type Scope,
} from "../services/management_oauth/core";
export const requireManagementAuth = (scope?: Scope) =>
  createMiddleware<AppEnv>(async (c, next) => {
    const match = /^Bearer (\S+)$/i.exec(c.req.header("authorization") ?? "");
    const delegation = match ? await authenticate(c.env, match[1]) : null;
    c.header("Cache-Control", "private, no-store");
    if (!delegation) {
      c.header(
        "WWW-Authenticate",
        challenge(c.env, undefined, match ? "invalid_token" : undefined),
      );
      return c.json({ error: "invalid_token" }, 401);
    }
    if (scope && !delegation.scopes.includes(scope)) {
      c.header(
        "WWW-Authenticate",
        challenge(c.env, scope, "insufficient_scope"),
      );
      return c.json({ error: "insufficient_scope", scope }, 403);
    }
    c.set("user", delegation.user);
    c.set("session", null);
    c.set("mcpDelegation", delegation);
    await next();
  });
