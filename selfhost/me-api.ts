/**
 * The signed-in person's own API: /v1/selfhost/me.
 *
 * What this person may read about themselves (their account, instructions,
 * teams, Apps and sessions) and the two things they may change about their own
 * sign-in: their password and their sessions' names. None of it is
 * administrative: there is no route here that acts on another person, and the
 * one that removes a session only ever sees the caller's own.
 *
 * The session itself is Better Auth's; this module never creates, validates or
 * stores one. It asks the caller for the current session, Better Auth's own
 * adapter for the person's sessions, and it lists Apps through the same
 * Library service the PWA's Library uses — one access rule, not a second.
 *
 * A plain HTTP client authenticates with `Authorization: Bearer` and sends no
 * Origin; a browser carries its cookie and its Origin. The Coordinator-wide
 * middleware already refuses a cross-site browser mutation, so nothing here
 * adds a second, stricter Origin rule that would lock out the first client.
 */
import { Hono } from "hono";
import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import { z } from "zod";

import type { AppEnv, Bindings } from "../src/bindings";
import { createDb } from "../src/db";
import { listComputeInstances } from "../src/services/compute_instances/instances";
import {
  AppAccountError,
  createAppPasswordForPerson,
  deleteAppPasswordForPerson,
  listAppPasswordsForPerson,
  readPersonAppAccess,
} from "./app-accounts";
import {
  AccountsError,
  isActiveAdmin,
  isSuspended,
  readAccountInstructions,
  readAccount,
} from "./accounts";

/** A session name is a short label the person reads; it grants nothing. */
export const MAX_SESSION_LABEL_LENGTH = 80;

/** A label as stored: trimmed, 1-80 characters. */
export function normalizeSessionLabel(value: unknown): string {
  if (typeof value !== "string")
    throw new AccountsError("invalid_label", "A label must be text", 400);
  const label = value.trim();
  if (!label)
    throw new AccountsError("invalid_label", "A label cannot be empty", 400);
  if ([...label].length > MAX_SESSION_LABEL_LENGTH)
    throw new AccountsError(
      "invalid_label",
      "A label is at most " + MAX_SESSION_LABEL_LENGTH + " characters",
      400,
    );
  return label;
}

/** Name a session, or clear its name with null. */
export async function setSessionLabel(
  db: D1Database,
  sessionId: string,
  label: string | null,
) {
  if (label === null)
    await db
      .prepare("DELETE FROM selfhost_session_labels WHERE session_id=?")
      .bind(sessionId)
      .run();
  else
    await db
      .prepare(
        "INSERT INTO selfhost_session_labels(session_id,label,updated_at) VALUES (?,?,?) ON CONFLICT(session_id) DO UPDATE SET label=excluded.label, updated_at=excluded.updated_at",
      )
      .bind(sessionId, label, Date.now())
      .run();
}

export async function readSessionLabel(db: D1Database, sessionId: string) {
  const row = await db
    .prepare("SELECT label FROM selfhost_session_labels WHERE session_id=?")
    .bind(sessionId)
    .first<{ label: string }>();
  return row?.label ?? null;
}

export interface PersonSessionInfo {
  userId: string;
  sessionId: string;
  createdAt: number;
  expiresAt: number;
}

/** One session as Better Auth's own adapter reports it. */
export interface PersonSessionRow {
  id: string;
  token: string;
  createdAt: number;
  expiresAt: number;
}

export type PasswordChangeResult =
  | "ok"
  | "invalid_password"
  | "password_already_set"
  | "failed";

export interface SelfhostPersonOptions {
  /** The URL base Apps are served from; the Library owns the rest. */
  appsHost: string;
  /** The signed-in person's session, read on every request. */
  getSession: (headers: Headers) => Promise<PersonSessionInfo | null>;
  /** Better Auth's server-side set-password endpoint (no credential yet). */
  setPassword: (
    headers: Headers,
    newPassword: string,
  ) => Promise<PasswordChangeResult>;
  /** Better Auth's change-password endpoint (a credential exists). */
  changePassword: (
    headers: Headers,
    input: { newPassword: string; currentPassword: string },
  ) => Promise<PasswordChangeResult>;
  /** Every active session of one person, from Better Auth's own adapter. */
  listSessions: (userId: string) => Promise<PersonSessionRow[]>;
  /** End one session, from Better Auth's own adapter. */
  revokeSession: (token: string) => Promise<void>;
}

const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_LENGTH = 128;

const passwordBody = z
  .object({
    new_password: z.string(),
    current_password: z.string().optional(),
  })
  .strict();
const labelBody = z.object({ label: z.string() }).strict();
/** The app-password description the contract accepts: 1-80 characters. */
const APP_PASSWORD_DESCRIPTION_MAX = 80;
const appPasswordBody = z
  .object({
    description: z.string().refine((value) => {
      const length = [...value].length;
      return length >= 1 && length <= APP_PASSWORD_DESCRIPTION_MAX;
    }),
    expires_at: z.string().min(1).max(64).nullable().optional(),
  })
  .strict();

function normalizeNewPassword(value: unknown): string {
  if (
    typeof value !== "string" ||
    value.length < MIN_PASSWORD_LENGTH ||
    value.length > MAX_PASSWORD_LENGTH
  )
    throw new AccountsError(
      "invalid_password",
      "A password is " +
        MIN_PASSWORD_LENGTH +
        "-" +
        MAX_PASSWORD_LENGTH +
        " characters",
      400,
    );
  return value;
}

export function selfhostPersonApi(
  env: Bindings,
  options: SelfhostPersonOptions,
): Hono<AppEnv> {
  const api = new Hono<AppEnv>();
  const current = new WeakMap<Request, PersonSessionInfo>();
  const sessionOf = (c: { req: { raw: Request } }) => {
    const session = current.get(c.req.raw);
    if (!session) throw new AccountsError("auth_required", "Not signed in", 401);
    return session;
  };

  api.use("*", async (c, next) => {
    const session = await options.getSession(c.req.raw.headers);
    if (!session) return c.json({ error: "auth_required" }, 401);
    if (await isSuspended(env.DB, session.userId))
      return c.json({ error: "account_suspended" }, 403);
    current.set(c.req.raw, session);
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
        if (error instanceof AppAccountError)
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

  function sessionView(
    session: { id: string; label: string | null; createdAt: number; expiresAt: number },
    currentId: string,
  ) {
    return {
      id: session.id,
      label: session.label,
      created_at: new Date(session.createdAt).toISOString(),
      expires_at: new Date(session.expiresAt).toISOString(),
      current: session.id === currentId,
    };
  }

  api.get("/", async (c) => {
    const session = sessionOf(c);
    const account = await readAccount(env.DB, session.userId);
    const instructions = await readAccountInstructions(env.DB, session.userId);
    const teams = (
      await env.DB.prepare(
        "SELECT o.id AS id,o.name AS name,m.role AS role FROM member m JOIN organization o ON o.id=m.organizationId WHERE m.userId=? ORDER BY o.name,o.id",
      )
        .bind(session.userId)
        .all<{ id: string; name: string; role: string }>()
    ).results;
    // The Library's own list is the one access rule for "Apps I may open"; its
    // rows are already admitted by the same membership the gateway re-reads.
    const library = (
      await listComputeInstances(createDb(env.DB), {
        ownerUserId: session.userId,
        baseHost: options.appsHost,
      })
    ).filter((app) => app.status === "active");
    // What the person can do with each App's own account: the account they
    // resolve to, whether it can issue app passwords, and its published fixed
    // TCP ports. Reading /me is also one of the provisioning retry paths.
    const access = await readPersonAppAccess(
      env.DB,
      session.userId,
      library.map((app) => app.instance_id),
    );
    const apps = library.map((app) => ({
      instance_id: app.instance_id,
      name: app.display_name,
      app_url: app.app_url,
      role: app.role,
      team: app.space
        ? { id: app.space.organization_id, name: app.space.name }
        : null,
      app_account: access.get(app.instance_id)?.app_account ?? null,
      app_passwords: access.get(app.instance_id)?.app_passwords ?? false,
      protocol_endpoints:
        access.get(app.instance_id)?.protocol_endpoints ?? [],
    }));
    return c.json({
      account: {
        id: account.id,
        email: account.email,
        name: account.name,
        title: account.title,
        instructions,
        is_admin: account.is_admin,
      },
      teams: teams.map((team) => ({
        id: team.id,
        name: team.name,
        role: team.role,
      })),
      apps,
      session: {
        id: session.sessionId,
        label: await readSessionLabel(env.DB, session.sessionId),
        created_at: new Date(session.createdAt).toISOString(),
        expires_at: new Date(session.expiresAt).toISOString(),
      },
      links: {
        open_app: "/v1/selfhost/surfaces/{instance_id}/open",
        sessions: "/v1/selfhost/me/sessions",
        info: "/v1/selfhost/info",
      },
    });
  });

  api.post(
    "/password",
    handled(async (c) => {
      const body = await parsed(c, passwordBody);
      if (body instanceof Response) return body;
      const session = sessionOf(c);
      const newPassword = normalizeNewPassword(body.new_password);
      const credential = await env.DB.prepare(
        "SELECT 1 FROM account WHERE userId=? AND providerId='credential' AND password IS NOT NULL",
      )
        .bind(session.userId)
        .first();
      if (!credential) {
        // No password yet: the person sets their first one. Better Auth's
        // server-side set-password endpoint does the hashing and the storage.
        const result = await options.setPassword(
          c.req.raw.headers,
          newPassword,
        );
        if (result === "ok") return c.json({ status: true });
        if (result === "password_already_set")
          return c.json({ error: "password_already_set" }, 409);
        return c.json({ error: "password_change_failed" }, 500);
      }
      if (typeof body.current_password !== "string" || !body.current_password)
        return c.json({ error: "current_password_required" }, 400);
      const result = await options.changePassword(c.req.raw.headers, {
        newPassword,
        currentPassword: body.current_password,
      });
      if (result === "ok") return c.json({ status: true });
      if (result === "invalid_password")
        return c.json({ error: "invalid_current_password" }, 400);
      return c.json({ error: "password_change_failed" }, 500);
    }),
  );

  api.get(
    "/sessions",
    handled(async (c) => {
      const session = sessionOf(c);
      const rows = await options.listSessions(session.userId);
      const ids = rows.map((row) => row.id);
      const labels = new Map<string, string>();
      if (ids.length) {
        const stored = await env.DB.prepare(
          "SELECT session_id,label FROM selfhost_session_labels WHERE session_id IN (" +
            ids.map(() => "?").join(",") +
            ")",
        )
          .bind(...ids)
          .all<{ session_id: string; label: string }>();
        for (const row of stored.results ?? [])
          labels.set(row.session_id, row.label);
      }
      return c.json({
        sessions: rows.map((row) =>
          sessionView(
            {
              id: row.id,
              label: labels.get(row.id) ?? null,
              createdAt: row.createdAt,
              expiresAt: row.expiresAt,
            },
            session.sessionId,
          ),
        ),
      });
    }),
  );

  api.patch(
    "/sessions/current",
    handled(async (c) => {
      const body = await parsed(c, labelBody);
      if (body instanceof Response) return body;
      const session = sessionOf(c);
      // An empty label clears the name, so a session can go back to unnamed.
      const label = body.label.trim() ? normalizeSessionLabel(body.label) : null;
      await setSessionLabel(env.DB, session.sessionId, label);
      return c.json({
        session: sessionView(
          {
            id: session.sessionId,
            label,
            createdAt: session.createdAt,
            expiresAt: session.expiresAt,
          },
          session.sessionId,
        ),
      });
    }),
  );

  api.delete(
    "/sessions/:id",
    handled(async (c) => {
      const session = sessionOf(c);
      const id = c.req.param("id");
      const rows = await options.listSessions(session.userId);
      const target = rows.find((row) => row.id === id);
      // Another person's session and a session that does not exist answer
      // alike: this route can never tell them apart, and never removes one.
      if (!target) throw new AccountsError("not_found", "No such session", 404);
      await options.revokeSession(target.token);
      await env.DB.prepare(
        "DELETE FROM selfhost_session_labels WHERE session_id=?",
      )
        .bind(target.id)
        .run();
      return c.body(null, 204);
    }),
  );

  // ── The person's app passwords ─────────────────────────────────────────
  //
  // The Coordinator calls the App's own contract with this Instance's account
  // header set to the account the person resolves to; a client-supplied header
  // is never forwarded and never chooses the account. POST is the only answer
  // that carries the secret: it is handed to this response and forgotten.
  api.get(
    "/apps/:instanceId/app-passwords",
    handled(async (c) => {
      const session = sessionOf(c);
      c.header("Cache-Control", "private, no-store");
      return c.json(
        await listAppPasswordsForPerson(
          env.DB,
          session.userId,
          param(c, "instanceId"),
        ),
      );
    }),
  );

  api.post(
    "/apps/:instanceId/app-passwords",
    handled(async (c) => {
      const body = await parsed(c, appPasswordBody);
      if (body instanceof Response) return body;
      const session = sessionOf(c);
      c.header("Cache-Control", "private, no-store");
      return c.json(
        await createAppPasswordForPerson(
          env.DB,
          session.userId,
          param(c, "instanceId"),
          {
            description: body.description,
            expires_at: body.expires_at ?? null,
          },
        ),
        201,
      );
    }),
  );

  api.delete(
    "/apps/:instanceId/app-passwords/:passwordId",
    handled(async (c) => {
      const session = sessionOf(c);
      await deleteAppPasswordForPerson(
        env.DB,
        session.userId,
        param(c, "instanceId"),
        param(c, "passwordId"),
      );
      return c.body(null, 204);
    }),
  );

  return api;
}
