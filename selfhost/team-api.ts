/**
 * A team's own management API: /v1/selfhost/teams/:teamId.
 *
 * A team is an existing organization (the PWA calls it a Space). Its current
 * owners and admins manage that team and nothing outside it: the team's name,
 * its membership, the Apps a manager owns that are shared with it, and the app
 * accounts of its members on those Apps. A host administrator keeps every
 * power at this entrance too.
 *
 * Every operation is the same service function the host CLI and
 * /v1/selfhost/admin call; only the authority the caller brings is different.
 * That authority is established from the CURRENT member row on every request,
 * so a role change takes effect on the next one, and a suspended person is
 * refused like everywhere else.
 *
 * A plain HTTP client authenticates with `Authorization: Bearer` and sends no
 * Origin; a browser carries its cookie and its Origin. The Coordinator-wide
 * middleware already refuses a cross-site browser mutation; this module applies
 * the same rule to the requests that carry browser state, so the first client
 * keeps working.
 */
import { Hono } from "hono";
import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import { z } from "zod";

import type { AppEnv, Bindings } from "../src/bindings";
import { isSameOriginRequest } from "../src/middleware/same_origin";
import {
  AccountsError,
  addOrganizationMember,
  isActiveAdmin,
  isSuspended,
  linkAppAccount,
  listTeamAppAccounts,
  readTeamView,
  removeOrganizationMember,
  renameOrganization,
  requireTeamView,
  setOrganizationMemberRole,
  shareAppWithOrganization,
  teamRoleOf,
  unlinkAppAccount,
  unshareAppWithOrganization,
  type ManagementAuthority,
  type OrganizationRole,
} from "./accounts";
import {
  provisionAppAccountsForInstanceMembers,
  provisionAppAccountsForOrganizationShare,
  provisionAppAccountsForTeamJoin,
} from "./app-accounts";

const organizationRole = z.enum(["owner", "admin", "member"]);
const identifier = z.string().trim().min(1).max(200);
const email = z.string().email().max(254);

const renameBody = z.object({ name: z.string() }).strict();
const addMemberBody = z
  .object({
    email: email.optional(),
    user_id: identifier.optional(),
    role: organizationRole.optional(),
  })
  .strict()
  .refine(
    (body) => (body.email === undefined) !== (body.user_id === undefined),
    { message: "Name the person once, by email or by id" },
  );
const setMemberRoleBody = z.object({ role: organizationRole }).strict();
const appAccountBody = z.object({ account: z.string() }).strict();

export interface SelfhostTeamOptions {
  /** The signed-in person and session, or null; read on every request. */
  getSession: (
    headers: Headers,
  ) => Promise<{ userId: string; sessionId: string } | null>;
}

/** The team and the caller's authority, resolved once per request. */
interface TeamScope {
  userId: string;
  sessionId: string;
  organization: { id: string; name: string };
  /** The current member role; null for a host administrator who is not one. */
  role: OrganizationRole | null;
  isHostAdmin: boolean;
  authority: ManagementAuthority;
}

/**
 * A team's management REST surface. Mounted under /v1/selfhost/teams, so every
 * path here starts with the team the caller is acting in.
 */
export function selfhostTeamApi(
  env: Bindings,
  options: SelfhostTeamOptions,
): Hono<AppEnv> {
  const api = new Hono<AppEnv>();
  const sessions = new WeakMap<
    Request,
    { userId: string; sessionId: string }
  >();
  const scopes = new WeakMap<Request, TeamScope>();

  api.use("*", async (c, next) => {
    // The same Origin rule the other self-host cookie routes use: a mutating
    // request that carries browser state must come from this site. A Bearer
    // client sends no Origin, Cookie or Sec-Fetch-Site — exactly as elsewhere.
    if (!["GET", "HEAD"].includes(c.req.method)) {
      const headers = c.req.raw.headers;
      if (
        (headers.has("origin") ||
          headers.has("cookie") ||
          headers.has("sec-fetch-site")) &&
        !isSameOriginRequest(c.req.url, headers)
      )
        return c.json({ error: "origin_rejected" }, 403);
    }
    const session = await options.getSession(c.req.raw.headers);
    if (!session) return c.json({ error: "auth_required" }, 401);
    if (await isSuspended(env.DB, session.userId))
      return c.json({ error: "account_suspended" }, 403);
    sessions.set(c.req.raw, session);
    await next();
  });

  /**
   * The team this path names and the caller's CURRENT authority in it.
   *
   * A missing team and a team the caller is outside both answer 404: the team
   * entrance never tells a non-member that a team exists.
   */
  async function scopeOf(c: Context<AppEnv>): Promise<TeamScope> {
    const cached = scopes.get(c.req.raw);
    if (cached) return cached;
    const session = sessions.get(c.req.raw);
    if (!session) throw new AccountsError("auth_required", "Not signed in", 401);
    const teamId = c.req.param("teamId");
    if (!teamId)
      throw new AccountsError("invalid_request", "Missing teamId", 400);
    const organization = await requireTeamView(env.DB, teamId);
    const isHostAdmin = await isActiveAdmin(env.DB, session.userId);
    const role = await teamRoleOf(env.DB, organization.id, session.userId);
    if (!role && !isHostAdmin)
      throw new AccountsError("team_not_found", "No team " + teamId, 404);
    const scope: TeamScope = {
      userId: session.userId,
      sessionId: session.sessionId,
      organization: { id: organization.id, name: organization.name },
      role,
      isHostAdmin,
      authority: {
        kind: "team",
        organizationId: organization.id,
        userId: session.userId,
      },
    };
    scopes.set(c.req.raw, scope);
    return scope;
  }

  /** Run one handler, answering a service refusal with its own code. */
  function handled(work: (c: Context<AppEnv>) => Promise<Response>) {
    return async (c: Context<AppEnv>): Promise<Response> => {
      try {
        return await work(c);
      } catch (error) {
        if (error instanceof AccountsError)
          return c.json(
            { error: error.code },
            error.status as ContentfulStatusCode,
          );
        throw error;
      }
    };
  }

  /** A path parameter, refused as invalid when it is absent. */
  function param(c: Context<AppEnv>, name: string): string {
    const value = c.req.param(name);
    if (value === undefined || value === "")
      throw new AccountsError("invalid_request", "Missing " + name, 400);
    return value;
  }

  async function parsed<T extends z.ZodTypeAny>(
    c: Context<AppEnv>,
    schema: T,
  ): Promise<z.infer<T> | Response> {
    const body: unknown = await c.req.json().catch(() => null);
    const result = schema.safeParse(body);
    if (!result.success) return c.json({ error: "invalid_request" }, 400);
    return result.data as z.infer<T>;
  }

  async function teamView(scope: TeamScope) {
    return readTeamView(env.DB, scope.organization.id, {
      userId: scope.userId,
      isHostAdmin: scope.isHostAdmin,
    });
  }

  api.get(
    "/:teamId",
    handled(async (c) => {
      const scope = await scopeOf(c);
      return c.json({ team: await teamView(scope) });
    }),
  );

  api.patch(
    "/:teamId",
    handled(async (c) => {
      const body = await parsed(c, renameBody);
      if (body instanceof Response) return body;
      const scope = await scopeOf(c);
      await renameOrganization(env.DB, scope.organization.id, body.name, {
        actorUserId: scope.userId,
        actorSessionId: scope.sessionId,
        authority: scope.authority,
      });
      return c.json({ team: await teamView(scope) });
    }),
  );

  api.post(
    "/:teamId/members",
    handled(async (c) => {
      const body = await parsed(c, addMemberBody);
      if (body instanceof Response) return body;
      const scope = await scopeOf(c);
      const added = await addOrganizationMember(
        env.DB,
        scope.organization.id,
        { userId: body.user_id, email: body.email },
        body.role ?? "member",
        scope.userId,
        scope.sessionId,
        scope.authority,
      );
      // Joining a team can open the team's Apps to this person; an App that
      // provisions accounts is asked to create theirs, as the admin route does.
      const joined =
        body.user_id ??
        (
          await env.DB.prepare("SELECT id FROM user WHERE lower(email)=lower(?)")
            .bind(added.email)
            .first<{ id: string }>()
        )?.id;
      if (joined)
        await provisionAppAccountsForTeamJoin(env.DB, joined, scope.organization.id);
      return c.json({ team: await teamView(scope) }, 201);
    }),
  );

  api.patch(
    "/:teamId/members/:userId",
    handled(async (c) => {
      const body = await parsed(c, setMemberRoleBody);
      if (body instanceof Response) return body;
      const scope = await scopeOf(c);
      await setOrganizationMemberRole(
        env.DB,
        scope.organization.id,
        { userId: param(c, "userId") },
        body.role,
        scope.userId,
        scope.sessionId,
        scope.authority,
      );
      return c.json({ team: await teamView(scope) });
    }),
  );

  api.delete(
    "/:teamId/members/:userId",
    handled(async (c) => {
      const scope = await scopeOf(c);
      const removed = await removeOrganizationMember(
        env.DB,
        scope.organization.id,
        { userId: param(c, "userId") },
        scope.userId,
        scope.sessionId,
        scope.authority,
      );
      // The person's app passwords on the team's Apps may have ended with the
      // membership; only then does the response carry anything beyond 204.
      if (removed.app_passwords) return c.json(removed);
      return c.body(null, 204);
    }),
  );

  api.put(
    "/:teamId/apps/:instanceId",
    handled(async (c) => {
      const scope = await scopeOf(c);
      await shareAppWithOrganization(
        env.DB,
        param(c, "instanceId"),
        scope.organization.id,
        scope.userId,
        scope.sessionId,
        scope.authority,
      );
      await provisionAppAccountsForOrganizationShare(
        env.DB,
        param(c, "instanceId"),
        scope.organization.id,
      );
      return c.json({ team: await teamView(scope) });
    }),
  );

  api.delete(
    "/:teamId/apps/:instanceId",
    handled(async (c) => {
      const scope = await scopeOf(c);
      const unshared = await unshareAppWithOrganization(
        env.DB,
        param(c, "instanceId"),
        scope.organization.id,
        scope.userId,
        scope.sessionId,
        scope.authority,
      );
      if (unshared.app_passwords) return c.json(unshared);
      return c.body(null, 204);
    }),
  );

  api.get(
    "/:teamId/apps/:instanceId/accounts",
    handled(async (c) => {
      const scope = await scopeOf(c);
      const accounts = await listTeamAppAccounts(
        env.DB,
        scope.organization.id,
        param(c, "instanceId"),
        scope.authority,
      );
      return c.json({ accounts });
    }),
  );

  api.put(
    "/:teamId/apps/:instanceId/accounts/:userId",
    handled(async (c) => {
      const body = await parsed(c, appAccountBody);
      if (body instanceof Response) return body;
      const scope = await scopeOf(c);
      const userId = param(c, "userId");
      const linked = await linkAppAccount(
        env.DB,
        param(c, "instanceId"),
        { userId },
        body.account,
        {
          actorUserId: scope.userId,
          actorSessionId: scope.sessionId,
          authority: scope.authority,
        },
      );
      await provisionAppAccountsForInstanceMembers(
        env.DB,
        param(c, "instanceId"),
        [userId],
      );
      return c.json({
        account: {
          user_id: userId,
          email: linked.email,
          account: linked.account,
        },
      });
    }),
  );

  api.delete(
    "/:teamId/apps/:instanceId/accounts/:userId",
    handled(async (c) => {
      const scope = await scopeOf(c);
      await unlinkAppAccount(
        env.DB,
        param(c, "instanceId"),
        { userId: param(c, "userId") },
        {
          actorUserId: scope.userId,
          actorSessionId: scope.sessionId,
          authority: scope.authority,
        },
      );
      return c.body(null, 204);
    }),
  );

  return api;
}
