/**
 * The first-party entrances to DataResource management and to the Data
 * Explorer on a self-hosted Coordinator (`/v1/data-resources` and
 * `/v1/data-explorer`).
 *
 * The hosted routers (src/routes/data_resources.ts, src/routes/data_explorer.ts)
 * are composed here through the same factories the hosted Worker uses. This
 * module only supplies the differences of this installation:
 *
 *  - exactly the paths the Data Explorer calls, and nothing that connects a
 *    Resource to an App (choosing a connection belongs to the App);
 *  - the credential: this installation's own signed-in session (cookie or the
 *    same session token as `Authorization: Bearer`). The session is resolved
 *    once per request here — the request then carries a cheaper "already
 *    authenticated" check into the shared router, so a page that issues several
 *    Explorer calls does not multiply session lookups against Better Auth's
 *    rate limit;
 *  - a suspended account is refused like every other self-hosted route;
 *  - an App host request is refused even if the listener dispatch ever changed.
 *
 * An OAuth/MCP client credential issued to an external app is not this
 * installation's session. The delegated prefix is refused here with the same
 * answer the shared requireAuth() would give, and this installation has no
 * OAuth authorization server that could issue one for its own routes.
 */
import { createMiddleware } from "hono/factory";

import type { AppEnv, AuthUser } from "../src/bindings";
import { getSessionFromRequest } from "../src/auth";
import { withSessionCookieFromBearer } from "../src/middleware/auth";
import { createDataExplorerRoutes } from "../src/routes/data_explorer";
import { createDataResourceRoutes } from "../src/routes/data_resources";
import { isSuspended } from "./accounts";

const PREFIX = "/v1/data-resources";
const EXPLORER_PREFIX = "/v1/data-explorer";

/**
 * Exactly the management routes the Data Explorer uses.
 *
 * GET /                          list
 * GET /:resourceId               document (read)
 * GET /:resourceId/details       metadata, connections, grants, viewer_can
 * GET /:resourceId/export        archive
 * PATCH /:resourceId             rename
 * DELETE /:resourceId            delete
 * GET /:resourceId/description   read the schema description
 * PUT /:resourceId/description   write the schema description
 * DELETE /:resourceId/grants/:grantId  revoke one grant
 * DELETE /:resourceId/organization-grants/:grantId  revoke one organization grant
 */
function allowed(method: string, rest: string): boolean {
  if (rest === "" || rest === "/") return method === "GET";
  if (/^\/[^/]+$/u.test(rest))
    return method === "GET" || method === "PATCH" || method === "DELETE";
  if (/^\/[^/]+\/(?:details|export)$/u.test(rest)) return method === "GET";
  if (/^\/[^/]+\/description$/u.test(rest))
    return method === "GET" || method === "PUT";
  if (/^\/[^/]+\/(?:grants|organization-grants)\/[^/]+$/u.test(rest))
    return method === "DELETE";
  return false;
}

/**
 * Exactly the Data Explorer routes, and nothing else:
 *
 * GET    /roots
 * GET    /folders                     every folder of one scope
 * GET    /contents                    a folder's (or the root's) contents
 * GET    /search                      folders and Resources by name
 * POST   /folders                     create a folder
 * PATCH  /folders/:folderId           rename or move a folder
 * DELETE /folders/:folderId           delete a folder and its descendants
 * PUT    /placements/:resourceId      place a Resource (null = root)
 * GET    /resources/:resourceId/apps  candidate Apps and the default one
 * PUT    /resources/:resourceId/default-app  set or clear the default App
 */
function explorerAllowed(method: string, rest: string): boolean {
  if (rest === "/roots" || rest === "/contents" || rest === "/search")
    return method === "GET";
  if (rest === "/folders") return method === "GET" || method === "POST";
  if (/^\/folders\/[^/]+$/u.test(rest))
    return method === "PATCH" || method === "DELETE";
  if (/^\/placements\/[^/]+$/u.test(rest)) return method === "PUT";
  if (/^\/resources\/[^/]+\/apps$/u.test(rest)) return method === "GET";
  if (/^\/resources\/[^/]+\/default-app$/u.test(rest))
    return method === "PUT";
  return false;
}

/** The path below a prefix, or null when the path is not under it. */
function pathRest(path: string, prefix: string): string | null {
  if (path === prefix) return "";
  return path.startsWith(prefix + "/") ? path.slice(prefix.length) : null;
}

const delegated = (header: string | undefined) =>
  (header ?? "").toLowerCase().startsWith("bearer " + "ato_mcp_at_");

/** One session lookup per request, even when two path patterns match. */
const resolved = new WeakSet<Request>();

export function selfhostDataExplorerGuard() {
  return createMiddleware<AppEnv>(async (c, next) => {
    if (resolved.has(c.req.raw)) return next();
    resolved.add(c.req.raw);
    // Defence in depth: the listener already routes an App host to the App
    // surface, so the management origin is the only way in.
    const host = (c.req.header("host") ?? "")
      .toLowerCase()
      .replace(/:\d+$/u, "");
    const appsHost = (c.env.APP_PROXY_BASE_HOST ?? "").toLowerCase();
    if (appsHost && host.endsWith("." + appsHost))
      return c.json({ error: "not_found" }, 404);
    const path = c.req.path;
    const rest = pathRest(path, PREFIX);
    const explorerRest = pathRest(path, EXPLORER_PREFIX);
    const admitted =
      (rest !== null && allowed(c.req.method, rest)) ||
      (explorerRest !== null && explorerAllowed(c.req.method, explorerRest));
    if (!admitted) return c.json({ error: "not_found" }, 404);
    if (delegated(c.req.header("authorization")))
      return c.json({ error: "delegated_credential_not_allowed" }, 403);
    c.header("Cache-Control", "private, no-store");
    const session = await getSessionFromRequest(
      c.env,
      c.req.url,
      withSessionCookieFromBearer(c.req.raw.headers, c.env),
    );
    if (!session?.user?.id || !session.session?.id) {
      // The router's own auth middleware answers auth_required.
      await next();
      return;
    }
    // Suspension deletes the sessions, so this normally answers unauthenticated;
    // the check also covers a session row that outlived the suspension by a race.
    if (await isSuspended(c.env.DB, session.user.id))
      return c.json({ error: "account_suspended" }, 403);
    const user: AuthUser = {
      id: session.user.id,
      email: session.user.email ?? "",
      name: session.user.name ?? null,
      image: session.user.image ?? null,
    };
    c.set("user", user);
    c.set("session", {
      id: session.session.id,
      userId: session.session.userId,
      token: session.session.token,
      expiresAt: new Date(session.session.expiresAt),
    });
    await next();
  });
}

/** The credential the guard above already proved is present and live. */
const selfhostDataResourceAuth = createMiddleware<AppEnv>(async (c, next) => {
  if (delegated(c.req.header("authorization")))
    return c.json({ error: "delegated_credential_not_allowed" }, 403);
  if (!c.get("user")?.id || !c.get("session")?.id)
    return c.json(
      { error: "auth_required", message: "Authentication required" },
      401,
    );
  await next();
});

/** The shared router, authenticated by this installation's own session. */
export function selfhostDataResourceRoutes() {
  return createDataResourceRoutes({ auth: selfhostDataResourceAuth });
}

/** The shared Data Explorer router, authenticated the same way. */
export function selfhostDataExplorerRoutes() {
  return createDataExplorerRoutes({ auth: selfhostDataResourceAuth });
}
