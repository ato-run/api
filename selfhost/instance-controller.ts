/**
 * The Instance Controller of a self-hosted Coordinator
 * (`/v1/instance-controllers/...`, the same paths the hosted platform serves).
 *
 * The hosted controller (src/routes/instance_controller.ts) is written for the
 * management-MCP OAuth delegation and for the per-Instance consent a delegated
 * connection is asked for. This entry mounts that same route set — the same
 * service calls, never a second implementation of operation invocation or
 * Data Port mutation — with the credentials a self-hosted installation has:
 *
 *  - the account's own session (`Cookie` or `Authorization: Bearer`), read on
 *    every request, and refused while the account is suspended;
 *  - the same admission rule as the App gateway (selfhost/instance-access.ts):
 *    the Instance owner, a member whose role may use it, or a current member
 *    of the organization the Instance is shared with — re-read on every
 *    request, so a removal or an unshare takes effect on the next one. The
 *    services below re-check the Instance rule again with their own SQL;
 *    neither entrance is a second access rule of its own.
 *
 * Where the hosted platform needs a per-Instance consent/delegation, the
 * account's own session is the authority here: there is no second principal
 * and no second permission set across REST, MCP and the App gateway (design
 * decision 21). The session principal says so with `accountSession`, which is
 * the only thing that lets saved-data reads answer without an MCP connection.
 *
 * The hosted-only consent, Instance access-request and Asset routes are not
 * mounted: the first two are the hosted management-MCP authorization surface,
 * and Assets need the hosted signed-upload bindings this installation does not
 * have.
 */
import { Hono } from "hono";
import { createMiddleware } from "hono/factory";

import type { AppEnv, AuthUser, Bindings } from "../src/bindings";
import { getSessionFromRequest } from "../src/auth";
import { withSessionCookieFromBearer } from "../src/middleware/auth";
import { createInstanceControllerRoutes } from "../src/routes/instance_controller";
import { requireManagementAuth } from "../src/middleware/management_oauth";
import { instanceDataTarget } from "../src/services/instance_operations/service";
import { isSuspended } from "./accounts";
import { VIEWER_MAY_USE_SQL } from "./instance-access";
import { ensureOrganizationBindings } from "./organization-provision";
import { ensurePersonalBindings } from "./personal-provision";

/**
 * The account's own session, as the one credential this installation has.
 * A Bearer is the same session token the browser holds, re-presented as its
 * cookie for Better Auth, exactly as the rest of the self-hosted API accepts it.
 */
const selfhostControllerSession = createMiddleware<AppEnv>(async (c, next) => {
  const session = await getSessionFromRequest(
    c.env,
    c.req.url,
    withSessionCookieFromBearer(c.req.raw.headers, c.env),
  );
  const sessionUser = session?.user;
  const sessionState = session?.session;
  if (!sessionUser?.id || !sessionState?.id)
    return c.json(
      { error: "auth_required", message: "Authentication required" },
      401,
    );
  // Suspension deletes the account's sessions, so this normally answers
  // unauthenticated; the check also covers a session row that outlived the
  // suspension by any race.
  if (await isSuspended(c.env.DB, sessionUser.id))
    return c.json({ error: "account_suspended" }, 403);
  const user: AuthUser = {
    id: sessionUser.id,
    email: sessionUser.email ?? "",
    name: sessionUser.name ?? null,
    image: sessionUser.image ?? null,
  };
  c.set("user", user);
  c.set("session", {
    id: sessionState.id,
    userId: sessionState.userId,
    token: sessionState.token,
    expiresAt: new Date(sessionState.expiresAt),
  });
  c.header("Cache-Control", "private, no-store");
  await next();
});

/**
 * The App gateway's admission rule for one Instance, re-checked per request.
 *
 * `VIEWER_MAY_USE_SQL` is the one definition of "may use this Instance" — the
 * gateway's ticket, its app-cookie request, the OpenID Provider's code and token
 * exchange and this controller all ask it. The surrounding query adds only what
 * those other entrances also require: the session is still live, the Instance is
 * active and still in the Library. A refusal is the gateway's own answer (404,
 * as if the Instance did not exist), so an account cannot use this route to
 * learn about Instances it may not use.
 *
 * The in-process management-MCP call below never meets the middleware, so it
 * asks this same rule rather than writing a second one.
 */
async function selfhostInstanceAdmitted(
  env: Bindings,
  session: { id: string; userId: string },
  instanceId: string,
): Promise<boolean> {
  const live = await env.DB.prepare(
    `SELECT i.id AS id FROM compute_instances i
       JOIN session s ON s.id=? AND s.userId=? AND s.expiresAt>?
      WHERE i.id=? AND i.status='active' AND i.library_removed_at IS NULL
        AND ${VIEWER_MAY_USE_SQL}`,
  )
    .bind(session.id, session.userId, Date.now(), instanceId)
    .first<{ id: string }>();
  return live !== null;
}

const selfhostInstanceAdmission = createMiddleware<AppEnv>(async (c, next) => {
  const instanceId = /\/instance-controllers\/([^/]+)/.exec(c.req.path)?.[1];
  const session = c.get("session");
  const viewer = c.get("user");
  if (
    !instanceId ||
    !session ||
    !viewer ||
    !(await selfhostInstanceAdmitted(
      c.env,
      { id: session.id, userId: viewer.id },
      instanceId,
    ))
  )
    return c.json({ error: "instance_not_found" }, 404);
  await next();
});

/** The gateway's two passes, in the gateway's order. */
async function provisionDataPorts(
  env: Bindings,
  userId: string,
  instanceId: string,
): Promise<void> {
  await ensurePersonalBindings(env.DB, env, { userId }, { id: instanceId });
  await ensureOrganizationBindings(env.DB, env, { userId }, { id: instanceId });
}

/**
 * The controller lanes that need the declared Data Ports connected first.
 *
 * Deliberately narrower than the controller's own route set: only the lanes
 * that read or mutate Data or invoke / list operations. `/data-access`,
 * `/assets`, `/invocations/:id` and the Instance metadata routes keep their
 * own behaviour.
 */
const DATA_PORT_PROVISION_PATH =
  /(?:^|\/)instance-controllers\/[^/]+\/(?:data-ports|data|operations|invoke)(?:\/|$)/;

/**
 * Connect the Ports that declared a provisioner, on the controller path.
 *
 * The App gateway connects a declared Port on the first data request
 * (selfhost/surfaces.ts); the same account using REST or MCP must not first
 * have to open the App in a browser. This runs the gateway's own two passes —
 * idempotent, never throwing, and bound to the one principal and permission set
 * of the session — after admission and before the route handler.
 */
const selfhostInstanceDataProvision = createMiddleware<AppEnv>(
  async (c, next) => {
    const instanceId = /\/instance-controllers\/([^/]+)/.exec(c.req.path)?.[1];
    const viewer = c.get("user");
    if (instanceId && viewer && DATA_PORT_PROVISION_PATH.test(c.req.path))
      await provisionDataPorts(c.env, viewer.id, instanceId);
    await next();
  },
);

/**
 * The same two passes for an in-process or proxied management-MCP call.
 *
 * `invoke_instance_operation` is dispatched in process (management_mcp_core.ts)
 * and never meets the middleware above, so the self-hosted MCP entry calls this
 * before the service sees the request. A proxied controller call (`observe`,
 * saved data, Data Ports) does meet the controller routes, but its pipeline
 * authenticates the OAuth delegation and has no session row to admit against,
 * so the MCP entry connects the Ports before it for that same delegation.
 *
 * The admission rule is the service's own: instanceDataTarget() is what the
 * controller and the App gateway both ask, and it re-reads ownership and
 * membership. An account that may not use the Instance gets no Port connected
 * and no operation dispatched; the service below answers its own 404/403.
 */
export async function provisionMcpInstanceDataPorts(
  env: Bindings,
  userId: string,
  instanceId: string,
): Promise<void> {
  try {
    await instanceDataTarget(env, userId, instanceId);
  } catch {
    return;
  }
  await provisionDataPorts(env, userId, instanceId);
}

/**
 * The controller routes, authenticated by the self-hosted session.
 *
 * Mount under `/v1` for the REST surface the installation's own web calls. The
 * MCP tools reach their own composition below, because a management-MCP call is
 * a delegated OAuth connection, not the person's session.
 */
export function selfhostInstanceControllers(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();
  routes.use("/instance-controllers/*", selfhostControllerSession);
  routes.use("/instance-controllers/*", selfhostInstanceAdmission);
  routes.use("/instance-controllers/*", selfhostInstanceDataProvision);
  routes.route(
    "/",
    createInstanceControllerRoutes({
      // The hosted consent and Instance access-request routes are served: the
      // installation now has the OAuth authorization server they belong to, and
      // its web shows the same consent screen. Assets are not: their
      // signed-upload bindings do not exist on a self-hosted installation.
      hostedSurface: true,
      assetsSurface: false,
      // The session middleware above authenticated the account, and the
      // account's session is the authority: there is no delegation left to
      // authorize here.
      controllerAuth: async (_c, next) => {
        await next();
      },
      dataPortWriteAuth: async (_c, next) => {
        await next();
      },
      principal: (c) => ({
        userId: c.get("user")!.id,
        sessionId: c.get("session")!.id,
        accountSession: "selfhost",
      }),
    }),
  );
  return routes;
}

/**
 * The controller routes as the management MCP sees them.
 *
 * The REST app behind /v1/mcp is a delegated OAuth connection now, so this is
 * the hosted controller with the hosted defaults: the OAuth bearer is the
 * credential and the delegation is the principal. That is what makes
 * authorize() apply the account x Instance MCP permission to a tool call —
 * "no" asks for consent, "write" or "full" allows an operation — instead of the
 * session bypass the old session-authenticated MCP had.
 *
 * The Declared Data Ports are connected for the delegation's account after the
 * controller authenticates the token, because a proxied tools/call never meets
 * the session composition above. The consent/access-request surface is not
 * mounted here: a tools/call is not a browser request.
 */
export function selfhostMcpInstanceControllers(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();
  routes.use("/instance-controllers/*", requireManagementAuth());
  routes.use("/instance-controllers/*", async (c, next) => {
    const instanceId = /\/instance-controllers\/([^/]+)/.exec(c.req.path)?.[1];
    const viewer = c.get("user");
    if (instanceId && viewer && DATA_PORT_PROVISION_PATH.test(c.req.path))
      await provisionMcpInstanceDataPorts(c.env, viewer.id, instanceId);
    await next();
  });
  routes.route(
    "/",
    createInstanceControllerRoutes({
      hostedSurface: false,
      assetsSurface: false,
    }),
  );
  return routes;
}
