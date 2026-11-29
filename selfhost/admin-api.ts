/**
 * The host administrator's REST surface: /v1/selfhost/admin.
 *
 * Every route goes through the same account service the host CLI calls, so the
 * two entrances cannot disagree about a rule. The caller must be signed in, not
 * suspended and an active administrator (an active admin_users row); that
 * administrator may manage accounts, organizations and App access, and nothing
 * here grants read or write access to another person's data.
 *
 * Bodies are validated with zod .strict(): an unknown field is refused rather
 * than ignored. Errors are { "error": "<code>" }.
 */
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import { z } from "zod";

import type { AppEnv, Bindings } from "../src/bindings";
import { isSameOriginRequest } from "../src/middleware/same_origin";
import {
  provisionAppAccountsForInstanceMembers,
  provisionAppAccountsForOrganizationShare,
  provisionAppAccountsForPersonApps,
  provisionAppAccountsForPersonTeams,
  provisionAppAccountsForTeamJoin,
  readAppAccountRule,
} from "./app-accounts";
import {
  AccountsError,
  addAppMember,
  addOrganizationMember,
  createAccount,
  createOrganization,
  deleteAccount,
  grantAdmin,
  issueSetupCode,
  isActiveAdmin,
  isSuspended,
  listAccounts,
  listAdminEvents,
  listAppsView,
  listOrganizationsView,
  readAccount,
  readAppView,
  readOrganizationView,
  recordEvent,
  removeAppMember,
  requireUserById,
  setAccountInstructions,
  removeOrganizationMember,
  requireInstance,
  resumeAccount,
  revokeAdmin,
  setOrganizationMemberRole,
  shareAppWithOrganization,
  suspendAccount,
  unshareAppWithOrganization,
  updateAccountProfile,
} from "./accounts";

const organizationRole = z.enum(["owner", "admin", "member"]);
const identifier = z.string().trim().min(1).max(200);
const email = z.string().email().max(254);

const createUserBody = z
  .object({
    email,
    name: z.string().optional(),
    title: z.string().optional(),
    organizations: z
      .array(
        z
          .object({ id: identifier, role: organizationRole.optional() })
          .strict(),
      )
      .max(64)
      .optional(),
    apps: z.array(identifier).max(64).optional(),
  })
  .strict();

const patchUserBody = z
  .object({
    name: z.string().optional(),
    title: z.string().nullable().optional(),
  })
  .strict()
  .refine((body) => body.name !== undefined || body.title !== undefined);

const createOrganizationBody = z
  .object({ name: z.string(), owner_user_id: identifier.optional() })
  .strict();

const addMemberBody = z
  .object({ user_id: identifier, role: organizationRole.optional() })
  .strict();

const setMemberRoleBody = z.object({ role: organizationRole }).strict();
const addAppMemberBody = z.object({ user_id: identifier }).strict();
const setAppOrganizationBody = z.object({ organization_id: identifier }).strict();
const setInstructionsBody = z
  .object({ instructions: z.string().max(32768).nullable() })
  .strict();
const setupCodeBody = z
  .object({ ttl_hours: z.number().int().min(1).max(168).optional() })
  .strict();

export interface SelfhostAdminOptions {
  /** The signed-in person and session, or null; read on every request. */
  getSession: (
    headers: Headers,
  ) => Promise<{ userId: string; sessionId: string } | null>;
  /**
   * Delivers the one invitation message to an account's address, through the
   * same sender sign-in codes use. Absent when this host cannot deliver mail
   * (or does not offer e-mail sign-in at all); the account list then says so
   * and the invite route refuses.
   */
  sendInvitation?: (email: string) => Promise<void>;
}

/** One delivered invitation per account in this window. */
const INVITATION_WINDOW_MS = 10 * 60 * 1000;

/**
 * The failure class of one delivery attempt. The sender's own text is never
 * returned: an SMTP reply can repeat what was sent, and that includes the
 * address. The class is the sender's fixed, loggable name for the failure.
 */
function deliveryFailureClass(error: unknown): string {
  const kind = (error as { kind?: unknown } | null)?.kind;
  return typeof kind === "string" && /^[a-z_]{1,32}$/.test(kind)
    ? kind
    : "unknown";
}

/** The administrator behind the request, resolved once per request. */
export function selfhostAdminApi(
  env: Bindings,
  options: SelfhostAdminOptions,
): Hono<AppEnv> {
  const api = new Hono<AppEnv>();
  const actors = new WeakMap<Request, { userId: string; sessionId: string }>();
  const actorOf = (c: { req: { raw: Request } }) => {
    const actor = actors.get(c.req.raw);
    if (!actor) throw new AccountsError("auth_required", "Not signed in", 401);
    return actor.userId;
  };
  /** The administrator's own session, recorded on every event they cause. */
  const actorSessionOf = (c: { req: { raw: Request } }) =>
    actors.get(c.req.raw)?.sessionId ?? null;

  api.use("*", async (c, next) => {
    // The same Origin rule the other self-host cookie routes use: a mutating
    // request must come from this site, whatever else it carries.
    if (
      !["GET", "HEAD"].includes(c.req.method) &&
      !isSameOriginRequest(c.req.url, c.req.raw.headers)
    )
      return c.json({ error: "origin_rejected" }, 403);
    const session = await options.getSession(c.req.raw.headers);
    if (!session) return c.json({ error: "auth_required" }, 401);
    if (
      (await isSuspended(env.DB, session.userId)) ||
      !(await isActiveAdmin(env.DB, session.userId))
    )
      return c.json({ error: "admin_required" }, 403);
    actors.set(c.req.raw, session);
    await next();
  });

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

  api.get(
    "/users",
    handled(async (c) =>
      c.json({
        users: await listAccounts(env.DB),
        // Whether an invitation can arrive at all: the screens offer one only
        // when e-mail sign-in codes are enabled AND mail is configured. The
        // answer is decided once, by the object the process built, not read
        // from the environment here.
        invitations: { available: options.sendInvitation !== undefined },
      }),
    ),
  );

  api.post(
    "/users",
    handled(async (c) => {
      const body = await parsed(c, createUserBody);
      if (body instanceof Response) return body;
      const user = await createAccount(env.DB, {
        email: body.email,
        name: body.name,
        title: body.title,
        organizations: (body.organizations ?? []).map((organization) => ({
          reference: organization.id,
          role: organization.role,
        })),
        apps: body.apps,
        actorUserId: actorOf(c),
        actorSessionId: actorSessionOf(c),
      });
      // The memberships are committed; asking the Apps to create this person's
      // accounts is recorded and retried, never part of the creation's success.
      await provisionAppAccountsForPersonApps(env.DB, user.id, body.apps ?? []);
      await provisionAppAccountsForPersonTeams(env.DB, user.id);
      return c.json({ user }, 201);
    }),
  );

  api.patch(
    "/users/:id",
    handled(async (c) => {
      const body = await parsed(c, patchUserBody);
      if (body instanceof Response) return body;
      const user = await updateAccountProfile(env.DB, param(c, "id"), {
        name: body.name,
        title: body.title === null ? undefined : body.title,
        clearTitle: body.title === null,
        actorUserId: actorOf(c),
        actorSessionId: actorSessionOf(c),
      });
      return c.json({ user });
    }),
  );

  api.put(
    "/users/:id/instructions",
    bodyLimit({ maxSize: 64 * 1024 }),
    handled(async (c) => {
      const body = await parsed(c, setInstructionsBody);
      if (body instanceof Response) return body;
      const userId = param(c, "id");
      await setAccountInstructions(
        env.DB,
        userId,
        body.instructions,
        actorOf(c),
        actorSessionOf(c),
      );
      return c.json({ user: await readAccount(env.DB, userId) });
    }),
  );

  api.post(
    "/users/:id/setup-code",
    handled(async (c) => {
      // The lifetime is optional, so a request with no body at all is the
      // ordinary "use the default" one.
      const raw: unknown = await c.req.json().catch(() => null);
      const parsedBody = setupCodeBody.safeParse(raw ?? {});
      if (!parsedBody.success)
        return c.json({ error: "invalid_request" }, 400);
      const body = parsedBody.data;
      const issued = await issueSetupCode(env.DB, param(c, "id"), {
        origin: env.PUBLIC_API_ORIGIN!,
        ttlHours: body.ttl_hours,
        actorUserId: actorOf(c),
        actorSessionId: actorSessionOf(c),
      });
      return c.json(issued, 201);
    }),
  );

  /**
   * When this account was last invited, or null. The window is measured by
   * what was actually delivered, so a refused delivery can be retried at
   * once; an accepted one counts even if the person never opens it.
   */
  async function lastInvitationAt(userId: string): Promise<number | null> {
    const row = await env.DB.prepare(
      "SELECT created_at FROM selfhost_admin_events WHERE action='user.invite' AND target_id=? ORDER BY created_at DESC LIMIT 1",
    )
      .bind(userId)
      .first<{ created_at: string }>();
    const at = row ? Date.parse(row.created_at) : NaN;
    return Number.isFinite(at) ? at : null;
  }

  api.post(
    "/users/:id/invite",
    handled(async (c) => {
      // The default hand-over, once the address can receive a sign-in code:
      // one message telling the person where to sign in, with no code, no
      // token and no link carrying a parameter. The setup code stays for the
      // addresses that cannot receive mail yet.
      if (!options.sendInvitation)
        throw new AccountsError(
          "invite_unavailable",
          "This host cannot send invitations",
          409,
        );
      const userId = param(c, "id");
      const user = await requireUserById(env.DB, userId);
      if (await isSuspended(env.DB, userId))
        throw new AccountsError(
          "account_suspended",
          "A suspended account cannot be invited",
          409,
        );
      const now = Date.now();
      const last = await lastInvitationAt(userId);
      if (last !== null && now - last < INVITATION_WINDOW_MS) {
        c.header(
          "Retry-After",
          String(Math.max(1, Math.ceil((INVITATION_WINDOW_MS - (now - last)) / 1000))),
        );
        return c.json({ error: "invite_rate_limited" }, 429);
      }
      try {
        await options.sendInvitation(user.email);
      } catch (error) {
        // Only the class: the sender's text or an SMTP reply may repeat the
        // address, and the administrator needs nothing else to decide what
        // to do instead (hand over a link and code).
        return c.json(
          { error: "invite_delivery_failed", reason: deliveryFailureClass(error) },
          502,
        );
      }
      // What is recorded is the action, not the message: the same shape an
      // account event already carries (the target's address).
      await recordEvent(env.DB, {
        actorUserId: actorOf(c),
        actorSessionId: actorSessionOf(c),
        action: "user.invite",
        targetKind: "user",
        targetId: userId,
        detail: { email: user.email },
      });
      return c.json({ email: user.email });
    }),
  );

  api.post(
    "/users/:id/suspend",
    handled(async (c) =>
      c.json({
        user: await suspendAccount(
          env.DB,
          param(c, "id"),
          actorOf(c),
          actorSessionOf(c),
        ),
      }),
    ),
  );

  api.post(
    "/users/:id/resume",
    handled(async (c) =>
      c.json({
        user: await resumeAccount(
          env.DB,
          param(c, "id"),
          actorOf(c),
          actorSessionOf(c),
        ),
      }),
    ),
  );

  api.post(
    "/users/:id/admin",
    handled(async (c) =>
      c.json({
        user: await grantAdmin(
          env.DB,
          param(c, "id"),
          actorOf(c),
          actorSessionOf(c),
        ),
      }),
    ),
  );

  api.delete(
    "/users/:id/admin",
    handled(async (c) =>
      c.json({
        user: await revokeAdmin(
          env.DB,
          param(c, "id"),
          actorOf(c),
          actorSessionOf(c),
        ),
      }),
    ),
  );

  api.delete(
    "/users/:id",
    handled(async (c) => {
      await deleteAccount(
        env.DB,
        param(c, "id"),
        actorOf(c),
        actorSessionOf(c),
      );
      return c.body(null, 204);
    }),
  );

  api.get(
    "/organizations",
    handled(async (c) =>
      c.json({ organizations: await listOrganizationsView(env.DB) }),
    ),
  );

  api.post(
    "/organizations",
    handled(async (c) => {
      const body = await parsed(c, createOrganizationBody);
      if (body instanceof Response) return body;
      const created = await createOrganization(env.DB, body.name, {
        ownerUserId: body.owner_user_id,
        actorUserId: actorOf(c),
        actorSessionId: actorSessionOf(c),
      });
      return c.json(
        {
          organization: await readOrganizationView(
            env.DB,
            created.organization_id,
          ),
        },
        201,
      );
    }),
  );

  api.post(
    "/organizations/:id/members",
    handled(async (c) => {
      const body = await parsed(c, addMemberBody);
      if (body instanceof Response) return body;
      const organizationId = param(c, "id");
      await addOrganizationMember(
        env.DB,
        organizationId,
        { userId: body.user_id },
        body.role ?? "member",
        actorOf(c),
        actorSessionOf(c),
      );
      await provisionAppAccountsForTeamJoin(
        env.DB,
        body.user_id,
        organizationId,
      );
      return c.json(
        { organization: await readOrganizationView(env.DB, organizationId) },
        201,
      );
    }),
  );

  api.patch(
    "/organizations/:id/members/:userId",
    handled(async (c) => {
      const body = await parsed(c, setMemberRoleBody);
      if (body instanceof Response) return body;
      const organizationId = param(c, "id");
      await setOrganizationMemberRole(
        env.DB,
        organizationId,
        { userId: param(c, "userId") },
        body.role,
        actorOf(c),
        actorSessionOf(c),
      );
      return c.json({
        organization: await readOrganizationView(env.DB, organizationId),
      });
    }),
  );

  api.delete(
    "/organizations/:id/members/:userId",
    handled(async (c) => {
      const removed = await removeOrganizationMember(
        env.DB,
        param(c, "id"),
        { userId: param(c, "userId") },
        actorOf(c),
        actorSessionOf(c),
      );
      // 204 still means "the membership is gone and there is nothing else to
      // say"; an App that had to end (or defer) protocol credentials says so.
      if (removed.app_passwords) return c.json(removed);
      return c.body(null, 204);
    }),
  );

  api.get(
    "/apps",
    handled(async (c) => {
      const apps = await listAppsView(env.DB);
      return c.json({
        apps: await Promise.all(
          apps.map(async (app) => ({
            ...app,
            // How the App derives an account from a person's address, resolved
            // by the same code that provisions it. How delivery happens
            // (header names, the OIDC client) is not part of the answer.
            account_rule: await readAppAccountRule(env.DB, app.instance_id),
          })),
        ),
      });
    }),
  );

  api.post(
    "/apps/:id/members",
    handled(async (c) => {
      const body = await parsed(c, addAppMemberBody);
      if (body instanceof Response) return body;
      const instanceId = param(c, "id");
      await addAppMember(
        env.DB,
        instanceId,
        { userId: body.user_id },
        actorOf(c),
        actorSessionOf(c),
      );
      await provisionAppAccountsForInstanceMembers(env.DB, instanceId, [
        body.user_id,
      ]);
      return c.json({ app: await readAppView(env.DB, instanceId) }, 201);
    }),
  );

  api.delete(
    "/apps/:id/members/:userId",
    handled(async (c) => {
      const removed = await removeAppMember(
        env.DB,
        param(c, "id"),
        { userId: param(c, "userId") },
        actorOf(c),
        actorSessionOf(c),
      );
      if (removed.app_passwords) return c.json(removed);
      return c.body(null, 204);
    }),
  );

  api.put(
    "/apps/:id/organization",
    handled(async (c) => {
      const body = await parsed(c, setAppOrganizationBody);
      if (body instanceof Response) return body;
      const instanceId = param(c, "id");
      await shareAppWithOrganization(
        env.DB,
        instanceId,
        body.organization_id,
        actorOf(c),
        actorSessionOf(c),
      );
      await provisionAppAccountsForOrganizationShare(
        env.DB,
        instanceId,
        body.organization_id,
      );
      return c.json({ app: await readAppView(env.DB, instanceId) });
    }),
  );

  api.delete(
    "/apps/:id/organization",
    handled(async (c) => {
      const instanceId = param(c, "id");
      // The App is resolved before its share: an App the Library no longer
      // lists is refused as absent, never unshared as if it were still there.
      await requireInstance(env.DB, instanceId);
      const shared = await env.DB.prepare(
        "SELECT organization_id FROM compute_instance_organizations WHERE instance_id=?",
      )
        .bind(instanceId)
        .first<{ organization_id: string }>();
      if (!shared)
        throw new AccountsError(
          "not_shared",
          "That Instance is not shared with an organization",
        );
      const unshared = await unshareAppWithOrganization(
        env.DB,
        instanceId,
        shared.organization_id,
        actorOf(c),
        actorSessionOf(c),
      );
      if (unshared.app_passwords) return c.json(unshared);
      return c.body(null, 204);
    }),
  );

  api.get(
    "/events",
    handled(async (c) => {
      const requested = Number(c.req.query("limit") ?? "50");
      const limit = Number.isFinite(requested)
        ? Math.min(Math.max(Math.trunc(requested), 1), 200)
        : 50;
      return c.json({ events: await listAdminEvents(env.DB, limit) });
    }),
  );

  return api;
}