/**
 * The host administrator's account service.
 *
 * One implementation for every entrance: the host CLI (server.mjs), the
 * administrator REST API (/v1/selfhost/admin) and, later, the PWA's management
 * screen. Everything here acts on the installation's own SQLite through the
 * same D1-shaped handle both entrances already hold, and the AsyncLocalStorage
 * style shared services are reached through createDb on that same handle.
 *
 * What an administrator may do is management only: create and change accounts,
 * organizations, memberships and App access. Nothing here grants read or write
 * access to another person's data.
 *
 * Suspension is read from selfhost_user_suspensions on every request and is
 * never cached. A suspended person keeps their data, memberships and grants;
 * only access is refused, and resuming restores exactly what was there.
 */
import { randomBytes, randomUUID } from "node:crypto";

import { validateAppAccount } from "../src/core/app_identity";
import { createDb } from "../src/db";
import { mintAttachedRunnerEnrollment } from "../src/services/runner_enrollment";
import { sha256Hex } from "../src/services/runner_tokens";
import {
  grantInstanceAccess,
  instanceRoleFor,
  listInstanceMembers,
} from "../src/services/compute_instances/members";
import { revokeOrganizationMemberResourceGrants } from "../src/services/data_resources/organization_membership";
import {
  revokeAppPasswordsForAccessChange,
  revokeAppPasswordsForSuspendedAccount,
  type AppPasswordRevocationSummary,
} from "./app-accounts";

/** One refusal the entrances translate to their own shape (message or code). */
export class AccountsError extends Error {
  code: string;
  status: number;
  constructor(code: string, message: string, status = 409) {
    super(message);
    this.name = "AccountsError";
    this.code = code;
    this.status = status;
  }
}

const ORGANIZATION_ROLES = ["owner", "admin", "member"] as const;
export type OrganizationRole = (typeof ORGANIZATION_ROLES)[number];

function isOrganizationRole(value: unknown): value is OrganizationRole {
  return (
    typeof value === "string" &&
    (ORGANIZATION_ROLES as readonly string[]).includes(value)
  );
}

/** A title is a short label for display and management; it grants nothing. */
export const MAX_TITLE_LENGTH = 120;
/**
 * The administrator's instructions to the person: a Markdown document that
 * describes the job and the way to do it. It is guidance the person reads, not
 * a permission — what an account may do is decided by Grants and Policy.
 */
export const MAX_INSTRUCTIONS_BYTES = 32 * 1024;
const MAX_NAME_LENGTH = 200;
const MAX_ORGANIZATION_NAME = 200;

function trimmed(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

/**
 * The service result plus what the access change did to the person's app
 * passwords, only when there was something to report: a change on an App that
 * provisions nobody keeps exactly the shape it always had.
 */
function withAppPasswords<T extends object>(
  result: T,
  summary: AppPasswordRevocationSummary,
): T & { app_passwords?: AppPasswordRevocationSummary } {
  if (!summary.revoked.length && !summary.pending.length) return result;
  return { ...result, app_passwords: summary };
}

/** A title as stored: trimmed, at most 120 characters, empty means none. */
export function normalizeTitle(value: unknown): string | null {
  const title = trimmed(value);
  if (!title) return null;
  if (title.length > MAX_TITLE_LENGTH)
    throw new AccountsError(
      "invalid_title",
      "A title is at most " + MAX_TITLE_LENGTH + " characters",
      400,
    );
  return title;
}

/**
 * Instructions as stored: Markdown, at most 32 KiB, and empty means none. The
 * size is the document's UTF-8 size, because that is what the person downloads.
 */
export function normalizeInstructions(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== "string")
    throw new AccountsError(
      "invalid_instructions",
      "Instructions must be text",
      400,
    );
  const text = value;
  if (!text.trim()) return null;
  if (new TextEncoder().encode(text).length > MAX_INSTRUCTIONS_BYTES)
    throw new AccountsError(
      "invalid_instructions",
      "Instructions are at most 32 KiB",
      400,
    );
  return text;
}

function normalizeName(value: unknown): string {
  const name = trimmed(value);
  if (!name)
    throw new AccountsError("invalid_name", "A display name cannot be empty", 400);
  if (name.length > MAX_NAME_LENGTH)
    throw new AccountsError(
      "invalid_name",
      "A display name is at most " + MAX_NAME_LENGTH + " characters",
      400,
    );
  return name;
}

async function all<T>(db: D1Database, sql: string, ...args: unknown[]) {
  const rows = await db
    .prepare(sql)
    .bind(...args)
    .all<T>();
  return rows.results ?? [];
}

async function one<T>(db: D1Database, sql: string, ...args: unknown[]) {
  return db
    .prepare(sql)
    .bind(...args)
    .first<T>();
}

async function changes(db: D1Database, sql: string, ...args: unknown[]) {
  const result = await db
    .prepare(sql)
    .bind(...args)
    .run();
  return Number(result.meta?.changes ?? 0);
}

export type EventActor = string | null;

/**
 * The authority an entrance brings to a management operation.
 *
 * The host CLI and /v1/selfhost/admin act for the whole installation. The team
 * entrance acts for one team: what it changes is only how the caller's
 * authority is established, because every service re-reads the caller's
 * CURRENT member row, so a role change takes effect on the next request. A
 * host administrator keeps every power at either entrance.
 */
export type ManagementAuthority =
  | { kind: "host" }
  | {
      /** The team the entrance is scoped to, as the path resolved it. */
      organizationId: string;
      kind: "team";
      /** The signed-in person whose current role is re-read on every call. */
      userId: string;
    };

/** The authority of the host's own entrances: the CLI and the admin REST. */
export const HOST_AUTHORITY: ManagementAuthority = { kind: "host" };

/**
 * One row per management action, from the CLI (no actor) or an administrator's
 * REST session. Secret values never enter detail_json.
 */
export async function recordEvent(
  db: D1Database,
  event: {
    actorUserId?: EventActor;
    /** The session a REST caller acted from; the CLI has no session. */
    actorSessionId?: string | null;
    action: string;
    targetKind: string;
    targetId: string;
    detail?: Record<string, unknown>;
  },
) {
  await db
    .prepare(
      "INSERT INTO selfhost_admin_events(id,actor_user_id,actor_session_id,action,target_kind,target_id,detail_json,created_at) VALUES (?,?,?,?,?,?,?,?)",
    )
    .bind(
      randomUUID(),
      event.actorUserId ?? null,
      event.actorSessionId ?? null,
      event.action,
      event.targetKind,
      event.targetId,
      event.detail === undefined ? null : JSON.stringify(event.detail),
      new Date().toISOString(),
    )
    .run();
}

/** The installation's first administrator, recorded by create-owner. */
export async function isHostOwner(db: D1Database, userId: string) {
  return (
    (await one<{ user_id: string }>(
      db,
      "SELECT user_id FROM selfhost_host_owner WHERE user_id=?",
      userId,
    )) !== null
  );
}

export async function isActiveAdmin(db: D1Database, userId: string) {
  return (
    (await one<{ user_id: string }>(
      db,
      "SELECT user_id FROM admin_users WHERE user_id=? AND is_active=1",
      userId,
    )) !== null
  );
}

export async function isSuspended(db: D1Database, userId: string) {
  return (
    (await one<{ user_id: string }>(
      db,
      "SELECT user_id FROM selfhost_user_suspensions WHERE user_id=?",
      userId,
    )) !== null
  );
}

/**
 * An existing installation made its first administrator before this table
 * existed. A single active admin_users row is that person; anything else is
 * ambiguous and is left for an explicit grant.
 */
export async function ensureHostOwner(db: D1Database) {
  if (await one(db, "SELECT user_id FROM selfhost_host_owner LIMIT 1")) return;
  const admins = await all<{ user_id: string }>(
    db,
    "SELECT user_id FROM admin_users WHERE user_id IS NOT NULL AND is_active=1",
  );
  if (admins.length !== 1) return;
  await changes(
    db,
    "INSERT OR IGNORE INTO selfhost_host_owner(user_id) VALUES (?)",
    admins[0].user_id,
  );
}

interface UserRow {
  id: string;
  email: string;
  name: string;
  emailVerified: number;
  createdAt: number;
}

export async function requireUserByEmail(db: D1Database, email: string) {
  const user = await one<UserRow>(
    db,
    "SELECT id,email,name,emailVerified,createdAt FROM user WHERE lower(email)=?",
    email.trim().toLowerCase(),
  );
  if (!user)
    throw new AccountsError(
      "user_not_found",
      "No user has that email address",
      404,
    );
  return user;
}

export async function requireUserById(db: D1Database, userId: string) {
  const user = await one<UserRow>(
    db,
    "SELECT id,email,name,emailVerified,createdAt FROM user WHERE id=?",
    userId,
  );
  if (!user) throw new AccountsError("user_not_found", "No user has that id", 404);
  return user;
}

/** The REST/CLI view of one person, including their organizations. */
export async function readAccount(db: D1Database, userId: string) {
  const user = await requireUserById(db, userId);
  const profile = await one<{ title: string | null }>(
    db,
    "SELECT title FROM selfhost_user_profiles WHERE user_id=?",
    userId,
  );
  const suspension = await one<{ suspended_at: string }>(
    db,
    "SELECT suspended_at FROM selfhost_user_suspensions WHERE user_id=?",
    userId,
  );
  const organizations = await all<{ id: string; name: string; role: string }>(
    db,
    "SELECT o.id AS id,o.name AS name,m.role AS role FROM member m JOIN organization o ON o.id=m.organizationId WHERE m.userId=? ORDER BY o.name,o.id",
    userId,
  );
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    title: profile?.title ?? null,
    is_admin: await isActiveAdmin(db, userId),
    is_owner: await isHostOwner(db, userId),
    suspended_at: suspension?.suspended_at ?? null,
    created_at: new Date(Number(user.createdAt)).toISOString(),
    organizations: organizations.map((row) => ({
      id: row.id,
      name: row.name,
      role: row.role,
    })),
  };
}

/** Every person, in creation order, with the same fields as readAccount. */
export async function listAccounts(db: D1Database) {
  const users = await all<UserRow>(
    db,
    "SELECT id,email,name,emailVerified,createdAt FROM user ORDER BY createdAt,id",
  );
  const profileRows = await all<{
    user_id: string;
    title: string | null;
    instructions: string | null;
  }>(db, "SELECT user_id,title,instructions FROM selfhost_user_profiles");
  const profiles = new Map(profileRows.map((row) => [row.user_id, row.title]));
  const withInstructions = new Set(
    profileRows
      .filter((row) => row.instructions !== null && row.instructions !== "")
      .map((row) => row.user_id),
  );
  const suspensions = new Map(
    (
      await all<{ user_id: string; suspended_at: string }>(
        db,
        "SELECT user_id,suspended_at FROM selfhost_user_suspensions",
      )
    ).map((row) => [row.user_id, row.suspended_at]),
  );
  const admins = new Set(
    (
      await all<{ user_id: string }>(
        db,
        "SELECT user_id FROM admin_users WHERE user_id IS NOT NULL AND is_active=1",
      )
    ).map((row) => row.user_id),
  );
  const owners = new Set(
    (await all<{ user_id: string }>(db, "SELECT user_id FROM selfhost_host_owner")).map(
      (row) => row.user_id,
    ),
  );
  const memberships = new Map<
    string,
    { id: string; name: string; role: string }[]
  >();
  for (const row of await all<{
    userId: string;
    id: string;
    name: string;
    role: string;
  }>(
    db,
    "SELECT m.userId AS userId,o.id AS id,o.name AS name,m.role AS role FROM member m JOIN organization o ON o.id=m.organizationId ORDER BY o.name,o.id",
  )) {
    const list = memberships.get(row.userId) ?? [];
    list.push({ id: row.id, name: row.name, role: row.role });
    memberships.set(row.userId, list);
  }
  return users.map((user) => ({
    id: user.id,
    email: user.email,
    name: user.name,
    email_verified: user.emailVerified === 1,
    title: profiles.get(user.id) ?? null,
    has_instructions: withInstructions.has(user.id),
    is_admin: admins.has(user.id),
    is_owner: owners.has(user.id),
    suspended_at: suspensions.get(user.id) ?? null,
    created_at: new Date(Number(user.createdAt)).toISOString(),
    organizations: memberships.get(user.id) ?? [],
  }));
}

export interface CreateAccountInput {
  email: string;
  name?: string | null;
  title?: string | null;
  /** Only the CLI supplies this; the REST API never accepts a password. */
  passwordHash?: string | null;
  organizations?: { reference: string; role?: string }[];
  apps?: string[];
  actorUserId?: EventActor;
  actorSessionId?: string | null;
}

interface ResolvedOrganization {
  id: string;
  name: string;
  slug: string;
  role: OrganizationRole;
}

/**
 * The one way an entrance names an organization: its id, its slug, or its
 * exact name, case-insensitively. An id or a slug matches exactly and wins.
 * Names are not unique in the schema, so a name that matches more than one
 * organization is refused with the matching ids instead of guessing.
 */
export async function requireOrganization(db: D1Database, reference: string) {
  const target = reference.trim();
  if (target) {
    const exact = await one<{ id: string; name: string; slug: string }>(
      db,
      "SELECT id,name,slug FROM organization WHERE id=? OR slug=?",
      target,
      target,
    );
    if (exact) return exact;
    const organizations = await all<{
      id: string;
      name: string;
      slug: string;
    }>(db, "SELECT id,name,slug FROM organization ORDER BY id");
    const named = organizations.filter(
      (organization) =>
        organization.name.trim().toLowerCase() === target.toLowerCase(),
    );
    if (named.length === 1) return named[0];
    if (named.length > 1)
      throw new AccountsError(
        "organization_ambiguous",
        "More than one organization is named " +
          JSON.stringify(target) +
          ". Use the id or slug to choose one: " +
          named.map((organization) => organization.id).join(", "),
        409,
      );
  }
  throw new AccountsError(
    "organization_not_found",
    "No organization " + reference,
    404,
  );
}

/**
 * Create one person with everything the administrator chose at the same time:
 * display name, title, organization memberships and App memberships. Steps
 * after the user row commit (the async members service) are compensated, so a
 * later refusal leaves nothing behind.
 */
export async function createAccount(
  db: D1Database,
  input: CreateAccountInput,
) {
  const email = input.email.trim().toLowerCase();
  if (await one(db, "SELECT 1 FROM user WHERE lower(email)=?", email))
    throw new AccountsError(
      "email_taken",
      "A user already has that email address",
    );
  const name = input.name === undefined || input.name === null ? email : normalizeName(input.name);
  const title = normalizeTitle(input.title);
  const organizations: ResolvedOrganization[] = [];
  for (const membership of input.organizations ?? []) {
    const role = membership.role ?? "member";
    if (!isOrganizationRole(role))
      throw new AccountsError(
        "invalid_role",
        "An organization role is owner, admin or member",
        400,
      );
    const organization = await requireOrganization(db, membership.reference);
    if (organizations.some((item) => item.id === organization.id))
      throw new AccountsError(
        "invalid_request",
        "The same organization is named twice",
        400,
      );
    organizations.push({ ...organization, role });
  }
  const apps: string[] = [];
  for (const instanceId of input.apps ?? []) {
    const instance = await one<{ id: string }>(
      db,
      "SELECT id FROM compute_instances WHERE id=?",
      instanceId,
    );
    if (!instance)
      throw new AccountsError(
        "instance_not_found",
        "No Instance " + instanceId,
        404,
      );
    if (!apps.includes(instanceId)) apps.push(instanceId);
  }

  const id = randomUUID();
  const now = Date.now();
  const statements = [
    db
      .prepare(
        "INSERT INTO user (id,name,email,emailVerified) VALUES (?,?,?,1)",
      )
      .bind(id, name, email),
  ];
  if (input.passwordHash)
    statements.push(
      db
        .prepare(
          "INSERT INTO account (id,userId,accountId,providerId,password) VALUES (?,?,?,'credential',?)",
        )
        .bind(randomUUID(), id, id, input.passwordHash),
    );
  if (title)
    statements.push(
      db
        .prepare(
          "INSERT INTO selfhost_user_profiles(user_id,title,updated_at) VALUES (?,?,?)",
        )
        .bind(id, title, new Date(now).toISOString()),
    );
  for (const organization of organizations)
    statements.push(
      db
        .prepare(
          "INSERT INTO member (id,organizationId,userId,role,createdAt) VALUES (?,?,?,?,?)",
        )
        .bind(randomUUID(), organization.id, id, organization.role, now),
    );
  await db.batch(statements);

  try {
    for (const instanceId of apps)
      await grantInstanceAccess(createDb(db), {
        instanceId,
        userId: id,
        role: "editor",
      });
  } catch (error) {
    // Release whatever this creation left behind: the App memberships first,
    // then every row that only identifies the person.
    if (apps.length)
      await changes(
        db,
        "DELETE FROM compute_instance_members WHERE user_id=? AND instance_id IN (" +
          apps.map(() => "?").join(",") +
          ")",
        id,
        ...apps,
      );
    await db.batch([
      db.prepare("DELETE FROM member WHERE userId=?").bind(id),
      db.prepare("DELETE FROM selfhost_user_profiles WHERE user_id=?").bind(id),
      db.prepare("DELETE FROM account WHERE userId=?").bind(id),
      db.prepare("DELETE FROM user WHERE id=?").bind(id),
    ]);
    throw error;
  }

  await recordEvent(db, {
    actorUserId: input.actorUserId ?? null,
    actorSessionId: input.actorSessionId ?? null,
    action: "user.create",
    targetKind: "user",
    targetId: id,
    detail: {
      email,
      name,
      title,
      organizations: organizations.map((organization) => ({
        id: organization.id,
        role: organization.role,
      })),
      apps,
    },
  });
  return readAccount(db, id);
}

/** Change a display name, a title, or clear the title. */
export async function updateAccountProfile(
  db: D1Database,
  userId: string,
  input: {
    name?: string;
    title?: string | null;
    clearTitle?: boolean;
    actorUserId?: EventActor;
    actorSessionId?: string | null;
  },
) {
  await requireUserById(db, userId);
  const changed: string[] = [];
  const statements = [];
  if (input.clearTitle && input.title !== undefined)
    throw new AccountsError(
      "invalid_request",
      "Use either a title or --clear-title, not both",
      400,
    );
  if (input.name !== undefined) {
    const name = normalizeName(input.name);
    statements.push(
      db
        .prepare("UPDATE user SET name=?, updatedAt=? WHERE id=?")
        .bind(name, Date.now(), userId),
    );
    changed.push("name");
  }
  if (input.clearTitle) {
    statements.push(
      db.prepare("DELETE FROM selfhost_user_profiles WHERE user_id=?").bind(userId),
    );
    changed.push("title");
  } else if (input.title !== undefined) {
    const title = normalizeTitle(input.title);
    if (title) {
      statements.push(
        db
          .prepare(
            "INSERT INTO selfhost_user_profiles(user_id,title,updated_at) VALUES (?,?,?) ON CONFLICT(user_id) DO UPDATE SET title=excluded.title, updated_at=excluded.updated_at",
          )
          .bind(userId, title, new Date().toISOString()),
      );
    } else {
      statements.push(
        db.prepare("DELETE FROM selfhost_user_profiles WHERE user_id=?").bind(userId),
      );
    }
    changed.push("title");
  }
  if (!statements.length)
    throw new AccountsError(
      "invalid_request",
      "Nothing to change; give a name or a title",
      400,
    );
  await db.batch(statements);
  await recordEvent(db, {
    actorUserId: input.actorUserId ?? null,
    actorSessionId: input.actorSessionId ?? null,
    action: "user.update_profile",
    targetKind: "user",
    targetId: userId,
    detail: { changed },
  });
  return readAccount(db, userId);
}

/** The person's instructions, or null when the administrator wrote none. */
export async function readAccountInstructions(
  db: D1Database,
  userId: string,
) {
  const row = await one<{ instructions: string | null }>(
    db,
    "SELECT instructions FROM selfhost_user_profiles WHERE user_id=?",
    userId,
  );
  const instructions = row?.instructions ?? null;
  return instructions && instructions !== "" ? instructions : null;
}

/**
 * Write or clear the person's instructions. The content is guidance the
 * person reads; it grants nothing, and the event records only its size.
 */
export async function setAccountInstructions(
  db: D1Database,
  userId: string,
  value: unknown,
  actorUserId: EventActor = null,
  actorSessionId: string | null = null,
) {
  await requireUserById(db, userId);
  const instructions = normalizeInstructions(value);
  if (instructions === null)
    await changes(
      db,
      "UPDATE selfhost_user_profiles SET instructions=NULL, updated_at=? WHERE user_id=?",
      new Date().toISOString(),
      userId,
    );
  else
    await changes(
      db,
      "INSERT INTO selfhost_user_profiles(user_id,title,instructions,updated_at) VALUES (?,NULL,?,?) ON CONFLICT(user_id) DO UPDATE SET instructions=excluded.instructions, updated_at=excluded.updated_at",
      userId,
      instructions,
      new Date().toISOString(),
    );
  await recordEvent(db, {
    actorUserId,
    actorSessionId,
    action: "user.set_instructions",
    targetKind: "user",
    targetId: userId,
    // The text itself never enters the event log; only its size does.
    detail: { length: instructions === null ? 0 : instructions.length },
  });
  return { instructions };
}

// ── Handing an account over ───────────────────────────────────────────────
//
// The administrator issues a single-use code and gives it to the person once;
// the person exchanges it for their own session and sets their own password.
// The administrator never learns that password. Only the code's hash is
// stored, issuing again invalidates the earlier code, and spending it removes
// the row — one code, one use.

export const DEFAULT_SETUP_TTL_HOURS = 24;
export const MAX_SETUP_TTL_HOURS = 168;

/** A setup code's lifetime in whole hours, 1-168; 24 when omitted. */
export function normalizeSetupTtlHours(value: unknown): number {
  if (value === undefined || value === null || value === "")
    return DEFAULT_SETUP_TTL_HOURS;
  const hours =
    typeof value === "string" && value.trim() !== "" ? Number(value) : value;
  if (
    typeof hours !== "number" ||
    !Number.isInteger(hours) ||
    hours < 1 ||
    hours > MAX_SETUP_TTL_HOURS
  )
    throw new AccountsError(
      "invalid_ttl",
      "The setup code lifetime is 1-" + MAX_SETUP_TTL_HOURS + " hours",
      400,
    );
  return hours;
}

export interface IssuedSetupCode {
  /** Shown to the administrator once; never stored and never logged. */
  code: string;
  /** The address a browser opens; the code travels in the fragment. */
  url: string;
  expires_at: string;
}

/**
 * Issue the one outstanding hand-over code for a person. A suspended account
 * is refused: it cannot be signed in, so a code for it would be a dead end.
 */
export async function issueSetupCode(
  db: D1Database,
  userId: string,
  options: {
    origin: string;
    ttlHours?: unknown;
    actorUserId?: EventActor;
    actorSessionId?: string | null;
    now?: number;
  },
): Promise<IssuedSetupCode> {
  const user = await requireUserById(db, userId);
  if (await isSuspended(db, userId))
    throw new AccountsError(
      "account_suspended",
      "A suspended account cannot be handed over",
      409,
    );
  const ttlHours = normalizeSetupTtlHours(options.ttlHours);
  const now = options.now ?? Date.now();
  const code = randomBytes(32).toString("base64url");
  const expiresAt = now + ttlHours * 60 * 60 * 1000;
  await db.batch([
    db
      .prepare(
        "DELETE FROM selfhost_setup_codes WHERE user_id=? OR expires_at<=?",
      )
      .bind(userId, now),
    db
      .prepare(
        "INSERT INTO selfhost_setup_codes(code_hash,user_id,expires_at) VALUES (?,?,?)",
      )
      .bind(await sha256Hex(code), userId, expiresAt),
  ]);
  await recordEvent(db, {
    actorUserId: options.actorUserId ?? null,
    actorSessionId: options.actorSessionId ?? null,
    action: "user.issue_setup_code",
    targetKind: "user",
    targetId: userId,
    detail: { email: user.email, ttl_hours: ttlHours },
  });
  // The code travels in the fragment: a browser never sends it in the request
  // for the page, so no server or proxy log records it.
  const url = new URL("/setup", options.origin);
  url.hash = "code=" + code;
  return { code, url: url.href, expires_at: new Date(expiresAt).toISOString() };
}

/**
 * Spend a setup code: the one statement that finds it also deletes it, so a
 * code works once. A used, expired and unknown code all answer the same, so
 * the exchange cannot be used to tell them apart.
 */
export async function spendSetupCode(
  db: D1Database,
  code: unknown,
  now: number = Date.now(),
) {
  const userId =
    typeof code === "string" && /^[A-Za-z0-9_-]{43}$/.test(code)
      ? await db
          .prepare(
            "DELETE FROM selfhost_setup_codes WHERE code_hash=? AND expires_at>? RETURNING user_id",
          )
          .bind(await sha256Hex(code), now)
          .first<string>("user_id")
      : null;
  await db
    .prepare("DELETE FROM selfhost_setup_codes WHERE expires_at<=?")
    .bind(now)
    .run();
  const invalid = () =>
    new AccountsError(
      "invalid_setup_code",
      "That setup code is not valid",
      400,
    );
  if (!userId) throw invalid();
  const user = await one<{ id: string; email: string }>(
    db,
    "SELECT id,email FROM user WHERE id=?",
    userId,
  );
  if (!user) throw invalid();
  return { userId: user.id, email: user.email };
}

// ── Handing a Runner its one-time enrollment ──────────────────────────────
//
// A Runner on this installation is registered by redeeming a single-use
// enrollment code. Until now only its owner's signed-in browser could issue
// one, which leaves the host administrator who enrolls the device from a
// terminal without a way in. The CLI issues the SAME code through the SAME
// service the /runners page uses (mintAttachedRunnerEnrollment) for the
// account it names; there is no second way to mint authority. The code is
// shown once, only as the value itself, and never enters the event log.

/** The displayed name of a Runner is bounded like the enroll request's. */
export const MAX_RUNNER_DISPLAY_NAME = 100;

export interface IssuedRunnerEnrollment {
  /** Shown to the operator once; never stored and never logged. */
  code: string;
  /** The runner_enrollments row this code is the secret of. */
  enrollment_id: string;
  expires_at: string;
  /** The account the attached Runner will belong to. */
  email: string;
}

/** A Runner name as stored in the event: trimmed, at most 100 characters. */
function normalizeRunnerDisplayName(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  const name = trimmed(value);
  if (!name)
    throw new AccountsError(
      "invalid_name",
      "A Runner name cannot be empty",
      400,
    );
  if (name.length > MAX_RUNNER_DISPLAY_NAME)
    throw new AccountsError(
      "invalid_name",
      "A Runner name is at most " + MAX_RUNNER_DISPLAY_NAME + " characters",
      400,
    );
  return name;
}

/**
 * Issue the one-time code that attaches one user-managed Runner to a person's
 * account, for the host administrator enrolling the device headlessly.
 *
 * A suspended account is refused: it cannot sign in, so a Runner attached to
 * it could never be managed by its owner. The `name` is the operator's label
 * for the device the code is for; it is recorded with the event only — the
 * Runner's own display name is still the one it reports when it enrolls.
 */
export async function issueRunnerEnrollment(
  db: D1Database,
  email: string,
  options: { name?: unknown } = {},
): Promise<IssuedRunnerEnrollment> {
  const user = await requireUserByEmail(db, email);
  if (await isSuspended(db, user.id))
    throw new AccountsError(
      "account_suspended",
      "A suspended account cannot enroll a Runner",
      409,
    );
  const name = normalizeRunnerDisplayName(options.name);
  const enrollment = await mintAttachedRunnerEnrollment(createDb(db), {
    userId: user.id,
  });
  await recordEvent(db, {
    actorUserId: null,
    action: "runner.enrollment_issued",
    targetKind: "runner_enrollment",
    targetId: enrollment.enrollmentId,
    // The owner the Runner will belong to and the row the code is the secret
    // of. Never the code: it is not stored, and a log is not a secret store.
    detail: {
      email: user.email,
      enrollment_id: enrollment.enrollmentId,
      ...(name === null ? {} : { display_name: name }),
    },
  });
  return {
    code: enrollment.token,
    enrollment_id: enrollment.enrollmentId,
    expires_at: enrollment.expiresAt,
    email: user.email,
  };
}

/** Stop a person: end every session and refuse every new one. */
export async function suspendAccount(
  db: D1Database,
  userId: string,
  actorUserId: EventActor = null,
  actorSessionId: string | null = null,
) {
  const user = await requireUserById(db, userId);
  if (await isHostOwner(db, userId))
    throw new AccountsError(
      "host_owner",
      "The host owner cannot be suspended",
    );
  if (actorUserId !== null && actorUserId === userId)
    throw new AccountsError("self", "An administrator cannot suspend themselves");
  const email = user.email.toLowerCase();
  const now = new Date().toISOString();
  await db.batch([
    db
      .prepare(
        "INSERT INTO selfhost_user_suspensions(user_id,suspended_at,suspended_by) VALUES (?,?,?) ON CONFLICT(user_id) DO UPDATE SET suspended_at=excluded.suspended_at, suspended_by=excluded.suspended_by",
      )
      .bind(userId, now, actorUserId),
    db.prepare("DELETE FROM session WHERE userId=?").bind(userId),
    db
      .prepare("DELETE FROM verification WHERE identifier IN (?,?)")
      .bind("sign-in-otp-" + email, email),
    db.prepare("DELETE FROM selfhost_pairing_codes WHERE user_id=?").bind(userId),
    db.prepare("DELETE FROM selfhost_setup_codes WHERE user_id=?").bind(userId),
  ]);
  await recordEvent(db, {
    actorUserId,
    actorSessionId,
    action: "user.suspend",
    targetKind: "user",
    targetId: userId,
    detail: { email: user.email },
  });
  // End the credentials this person issued to Apps' own protocols. Best-effort
  // by design: the suspension above is what refuses access, and an App that
  // cannot be reached records its revoke under "revoke:" for the CLI retry.
  await revokeAppPasswordsForSuspendedAccount(db, userId).catch(
    () => undefined,
  );
  return readAccount(db, userId);
}

/** Let a person back in, with their organizations, members and grants intact. */
export async function resumeAccount(
  db: D1Database,
  userId: string,
  actorUserId: EventActor = null,
  actorSessionId: string | null = null,
) {
  const user = await requireUserById(db, userId);
  await changes(
    db,
    "DELETE FROM selfhost_user_suspensions WHERE user_id=?",
    userId,
  );
  await recordEvent(db, {
    actorUserId,
    actorSessionId,
    action: "user.resume",
    targetKind: "user",
    targetId: userId,
    detail: { email: user.email },
  });
  return readAccount(db, userId);
}

export async function grantAdmin(
  db: D1Database,
  userId: string,
  actorUserId: EventActor = null,
  actorSessionId: string | null = null,
) {
  const user = await requireUserById(db, userId);
  const existing = await one<{ id: string; is_active: number }>(
    db,
    "SELECT id,is_active FROM admin_users WHERE user_id=? ORDER BY rowid LIMIT 1",
    userId,
  );
  if (existing)
    await changes(
      db,
      "UPDATE admin_users SET is_active=1, updated_at=datetime('now') WHERE id=?",
      existing.id,
    );
  else
    await changes(
      db,
      "INSERT INTO admin_users (id,user_id,is_active) VALUES (?,?,1)",
      randomUUID(),
      userId,
    );
  await recordEvent(db, {
    actorUserId,
    actorSessionId,
    action: "user.grant_admin",
    targetKind: "user",
    targetId: userId,
    detail: { email: user.email },
  });
  return readAccount(db, userId);
}

export async function revokeAdmin(
  db: D1Database,
  userId: string,
  actorUserId: EventActor = null,
  actorSessionId: string | null = null,
) {
  const user = await requireUserById(db, userId);
  if (await isHostOwner(db, userId))
    throw new AccountsError("host_owner", "The host owner cannot be revoked");
  const active = await one<{ id: string }>(
    db,
    "SELECT id FROM admin_users WHERE user_id=? AND is_active=1",
    userId,
  );
  if (!active)
    throw new AccountsError(
      "not_admin",
      "That person is not an active administrator",
    );
  const count = await one<{ n: number }>(
    db,
    "SELECT count(*) AS n FROM admin_users WHERE user_id IS NOT NULL AND is_active=1",
  );
  if (Number(count?.n ?? 0) <= 1)
    throw new AccountsError(
      "last_admin",
      "The last active administrator cannot be revoked",
    );
  await changes(
    db,
    "UPDATE admin_users SET is_active=0, updated_at=datetime('now') WHERE id=?",
    active.id,
  );
  await recordEvent(db, {
    actorUserId,
    actorSessionId,
    action: "user.revoke_admin",
    targetKind: "user",
    targetId: userId,
    detail: { email: user.email },
  });
  return readAccount(db, userId);
}

// ── Deletion ──────────────────────────────────────────────────────────────
//
// The rules (and the one-line reasons the CLI prints) are the ones delete-user
// always had. A person who still owns or belongs to something settles it first;
// the installation's administrator is never deleted.

const DELETION_BLOCKERS: [string, string, string][] = [
  [
    "SELECT 1 FROM compute_instances WHERE owner_user_id=?",
    "owns_instance",
    "still owns an Instance; delete it before deleting the person",
  ],
  [
    "SELECT 1 FROM computes WHERE owner_user_id=?",
    "owns_compute",
    "still owns a Compute; delete it before deleting the person",
  ],
  [
    "SELECT 1 FROM data_resources WHERE owner_kind='user' AND owner_id=?",
    "owns_data_resource",
    "still owns a data Resource; delete it before deleting the person",
  ],
  [
    "SELECT 1 FROM data_resources WHERE billing_user_id=?",
    "owns_data_resource",
    "still owns a data Resource; delete it before deleting the person",
  ],
  [
    "SELECT 1 FROM runner_devices WHERE user_id=?",
    "owns_runner",
    "still owns a Runner; remove the Runner before deleting the person",
  ],
  [
    "SELECT 1 FROM runner_enrollments WHERE user_id=?",
    "holds_runner_enrollment",
    "still holds a Runner enrollment; revoke it before deleting the person",
  ],
  [
    "SELECT 1 FROM portable_application_imports WHERE owner_user_id=?",
    "owns_portable_import",
    "still owns a portable import; remove it before deleting the person",
  ],
  [
    "SELECT 1 FROM portable_application_import_requests WHERE owner_user_id=?",
    "owns_portable_import_request",
    "still owns a portable import request; remove it before deleting the person",
  ],
  [
    "SELECT 1 FROM capsule_bundles WHERE owner_user_id=?",
    "owns_portable_bundle",
    "still owns a portable bundle; remove it before deleting the person",
  ],
  [
    "SELECT 1 FROM member WHERE userId=? AND role='owner'",
    "owns_organization",
    "still owns an organization; transfer it before deleting the person",
  ],
  [
    "SELECT 1 FROM compute_instance_members WHERE user_id=?",
    "member_of_instance",
    "is still a member of an Instance; remove the membership before deleting the person",
  ],
  [
    "SELECT 1 FROM member WHERE userId=?",
    "member_of_organization",
    "is still a member of an organization; remove the membership before deleting the person",
  ],
];

async function deletionRefusal(db: D1Database, userId: string) {
  if (
    await one(
      db,
      "SELECT 1 FROM admin_users WHERE user_id=?",
      userId,
    )
  )
    return {
      code: "admin",
      message: "The installation owner cannot be deleted",
    };
  for (const [statement, code, reason] of DELETION_BLOCKERS)
    if (await one(db, statement, userId))
      return { code, message: "That person " + reason };
  return null;
}

/** Delete a person who owns nothing and belongs to nothing. */
export async function deleteAccount(
  db: D1Database,
  userId: string,
  actorUserId: EventActor = null,
  actorSessionId: string | null = null,
) {
  const user = await requireUserById(db, userId);
  const refusal = await deletionRefusal(db, userId);
  if (refusal)
    throw new AccountsError(refusal.code, refusal.message);
  const sessions = await all<{ id: string }>(
    db,
    "SELECT id FROM session WHERE userId=?",
    userId,
  );
  const address = user.email.toLowerCase();
  const statements = [];
  for (const session of sessions) {
    statements.push(
      db
        .prepare("DELETE FROM selfhost_surface_grants WHERE session_id=?")
        .bind(session.id),
      db
        .prepare("DELETE FROM selfhost_session_methods WHERE session_id=?")
        .bind(session.id),
    );
  }
  statements.push(
    db
      .prepare(
        "DELETE FROM selfhost_session_labels WHERE session_id IN (SELECT id FROM session WHERE userId=?)",
      )
      .bind(userId),
    db.prepare("DELETE FROM session WHERE userId=?").bind(userId),
    db.prepare("DELETE FROM account WHERE userId=?").bind(userId),
    db.prepare("DELETE FROM passkey WHERE userId=?").bind(userId),
    db
      .prepare("DELETE FROM verification WHERE identifier IN (?,?)")
      .bind("sign-in-otp-" + address, address),
    db.prepare("DELETE FROM selfhost_pairing_codes WHERE user_id=?").bind(userId),
    db.prepare("DELETE FROM selfhost_setup_codes WHERE user_id=?").bind(userId),
    db.prepare("DELETE FROM selfhost_identity_links WHERE user_id=?").bind(userId),
    db.prepare("DELETE FROM selfhost_app_accounts WHERE user_id=?").bind(userId),
    db.prepare("DELETE FROM selfhost_oidc_codes WHERE user_id=?").bind(userId),
    db.prepare("DELETE FROM selfhost_oidc_tokens WHERE user_id=?").bind(userId),
    db.prepare("DELETE FROM member WHERE userId=?").bind(userId),
    db.prepare("DELETE FROM compute_instance_members WHERE user_id=?").bind(userId),
    db.prepare("DELETE FROM selfhost_user_profiles WHERE user_id=?").bind(userId),
    db.prepare("DELETE FROM selfhost_user_suspensions WHERE user_id=?").bind(userId),
    db.prepare("DELETE FROM selfhost_host_owner WHERE user_id=?").bind(userId),
    db.prepare("DELETE FROM user WHERE id=?").bind(userId),
  );
  await db.batch(statements);
  await recordEvent(db, {
    actorUserId,
    actorSessionId,
    action: "user.delete",
    targetKind: "user",
    targetId: userId,
    detail: { email: user.email },
  });
  return { deleted: true as const, email: user.email };
}

// ── Organizations ─────────────────────────────────────────────────────────

async function organizationMember(
  db: D1Database,
  organizationId: string,
  userId: string,
) {
  return one<{ id: string; role: string }>(
    db,
    "SELECT id,role FROM member WHERE organizationId=? AND userId=?",
    organizationId,
    userId,
  );
}

function organizationSlug(db: D1Database, name: string) {
  const base =
    name
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 48) || "org";
  return (async () => {
    let slug = base;
    for (
      let suffix = 2;
      await one(db, "SELECT 1 FROM organization WHERE slug=?", slug);
      suffix++
    )
      slug = base + "-" + suffix;
    return slug;
  })();
}

export async function createOrganization(
  db: D1Database,
  name: string,
  options: {
    ownerUserId?: string;
    ownerEmail?: string;
    actorUserId?: EventActor;
    actorSessionId?: string | null;
  } = {},
) {
  const trimmedName = trimmed(name);
  if (!trimmedName || trimmedName.length > MAX_ORGANIZATION_NAME)
    throw new AccountsError(
      "invalid_request",
      "Organization names are 1-" + MAX_ORGANIZATION_NAME + " characters",
      400,
    );
  let owner: UserRow | null = null;
  if (options.ownerUserId && options.ownerEmail)
    throw new AccountsError(
      "invalid_request",
      "Name the owner once, by id or by email",
      400,
    );
  if (options.ownerEmail)
    owner = await requireUserByEmail(db, options.ownerEmail);
  else if (options.ownerUserId)
    owner = await requireUserById(db, options.ownerUserId);
  const id = randomUUID();
  const slug = await organizationSlug(db, trimmedName);
  const statements = [
    db
      .prepare("INSERT INTO organization (id,name,slug,createdAt) VALUES (?,?,?,?)")
      .bind(id, trimmedName, slug, Date.now()),
  ];
  if (owner)
    statements.push(
      db
        .prepare(
          "INSERT INTO member (id,organizationId,userId,role,createdAt) VALUES (?,?,?,'owner',?)",
        )
        .bind(randomUUID(), id, owner.id, Date.now()),
    );
  await db.batch(statements);
  await recordEvent(db, {
    actorUserId: options.actorUserId ?? null,
    actorSessionId: options.actorSessionId ?? null,
    action: "organization.create",
    targetKind: "organization",
    targetId: id,
    detail: {
      name: trimmedName,
      slug,
      owner_user_id: owner?.id ?? null,
    },
  });
  return { organization_id: id, name: trimmedName, slug };
}

/** The CLI shape of an organization, including its member roster. */
export async function describeOrganization(db: D1Database, reference: string) {
  const organization = await requireOrganization(db, reference);
  return {
    organization_id: organization.id,
    name: organization.name,
    slug: organization.slug,
    members: await all<{ email: string; role: string }>(
      db,
      "SELECT u.email AS email,m.role AS role FROM member m LEFT JOIN user u ON u.id=m.userId WHERE m.organizationId=? ORDER BY u.email",
      organization.id,
    ),
  };
}

export async function listOrganizations(db: D1Database) {
  const organizations = await all<{
    id: string;
    name: string;
    slug: string;
    createdAt: number;
  }>(
    db,
    "SELECT id,name,slug,createdAt FROM organization ORDER BY createdAt,slug",
  );
  const views = [];
  for (const organization of organizations)
    views.push({
      organization_id: organization.id,
      name: organization.name,
      slug: organization.slug,
      members: await all<{ email: string; role: string }>(
        db,
        "SELECT u.email AS email,m.role AS role FROM member m LEFT JOIN user u ON u.id=m.userId WHERE m.organizationId=? ORDER BY u.email",
        organization.id,
      ),
    });
  return views;
}

export async function addOrganizationMember(
  db: D1Database,
  organizationId: string,
  user: { userId?: string; email?: string },
  role: string,
  actorUserId: EventActor = null,
  actorSessionId: string | null = null,
  authority: ManagementAuthority = HOST_AUTHORITY,
) {
  const organization = await requireOrganization(db, organizationId);
  if (!isOrganizationRole(role))
    throw new AccountsError(
      "invalid_role",
      "--role must be member, admin or owner",
      400,
    );
  // The authorization comes before the person is looked up: a member cannot
  // use this route to probe which accounts exist.
  if (role === "owner") await requireTeamOwner(db, organization.id, authority);
  else await requireTeamManager(db, organization.id, authority);
  const target = await targetUser(db, user, authority);
  if (await organizationMember(db, organization.id, target.id))
    throw new AccountsError(
      "already_member",
      "That user is already a member of that organization",
    );
  await changes(
    db,
    "INSERT INTO member (id,organizationId,userId,role,createdAt) VALUES (?,?,?,?,?)",
    randomUUID(),
    organization.id,
    target.id,
    role,
    Date.now(),
  );
  await recordEvent(db, {
    actorUserId,
    actorSessionId,
    action: "organization.add_member",
    targetKind: "organization",
    targetId: organization.id,
    detail: eventDetail(authority, {
      user_id: target.id,
      email: target.email,
      role,
    }),
  });
  return {
    organization_id: organization.id,
    email: target.email,
    role,
  };
}

async function ownerCount(db: D1Database, organizationId: string) {
  const count = await one<{ n: number }>(
    db,
    "SELECT count(*) AS n FROM member WHERE organizationId=? AND role='owner'",
    organizationId,
  );
  return Number(count?.n ?? 0);
}

/**
 * The role this authority holds in this team: "host" for a host administrator,
 * otherwise the CURRENT member row's role.
 *
 * A team-scoped authority cannot reach another team, and a signed-in
 * non-member sees the team as absent rather than as forbidden, so the team
 * entrance never reveals that a team exists to somebody outside it.
 */
async function authorityInTeam(
  db: D1Database,
  organizationId: string,
  authority: ManagementAuthority,
): Promise<OrganizationRole | "host"> {
  if (authority.kind === "host") return "host";
  if (authority.organizationId !== organizationId)
    throw new AccountsError("team_not_found", "No team " + organizationId, 404);
  if (await isActiveAdmin(db, authority.userId)) return "host";
  const member = await organizationMember(db, organizationId, authority.userId);
  if (!member)
    throw new AccountsError("team_not_found", "No team " + organizationId, 404);
  return isOrganizationRole(member.role) ? member.role : "member";
}

/** A team owner or admin; a plain member is refused. */
async function requireTeamManager(
  db: D1Database,
  organizationId: string,
  authority: ManagementAuthority,
): Promise<OrganizationRole | "host"> {
  const role = await authorityInTeam(db, organizationId, authority);
  if (role === "member")
    throw new AccountsError(
      "manager_required",
      "Only an owner or admin of the team can manage it",
      403,
    );
  return role;
}

/** A team owner; an admin may not give, take or remove an owner. */
async function requireTeamOwner(
  db: D1Database,
  organizationId: string,
  authority: ManagementAuthority,
) {
  const role = await requireTeamManager(db, organizationId, authority);
  if (role === "admin")
    throw new AccountsError(
      "owner_required",
      "Only an owner of the team can do that",
      403,
    );
}

/**
 * The person a member operation names, looked up by the entrance's own shape:
 * an account that must already exist on the host, so the team entrance answers
 * account_not_found rather than the CLI's user_not_found.
 */
async function targetUser(
  db: D1Database,
  user: { userId?: string; email?: string },
  authority: ManagementAuthority,
) {
  try {
    return user.userId
      ? await requireUserById(db, user.userId)
      : await requireUserByEmail(db, user.email ?? "");
  } catch (error) {
    if (
      authority.kind === "team" &&
      error instanceof AccountsError &&
      error.code === "user_not_found"
    )
      throw new AccountsError("account_not_found", error.message, 404);
    throw error;
  }
}

/** Event detail for this entrance, naming the team when the team entrance acted. */
function eventDetail(
  authority: ManagementAuthority,
  detail: Record<string, unknown>,
): Record<string, unknown> {
  return authority.kind === "team"
    ? { ...detail, team_id: authority.organizationId, via: "team" }
    : detail;
}

export async function setOrganizationMemberRole(
  db: D1Database,
  organizationId: string,
  user: { userId?: string; email?: string },
  role: string,
  actorUserId: EventActor = null,
  actorSessionId: string | null = null,
  authority: ManagementAuthority = HOST_AUTHORITY,
) {
  const organization = await requireOrganization(db, organizationId);
  if (!isOrganizationRole(role))
    throw new AccountsError(
      "invalid_role",
      "--role must be member, admin or owner",
      400,
    );
  const managerRole = await requireTeamManager(db, organization.id, authority);
  const target = await targetUser(db, user, authority);
  const member = await organizationMember(db, organization.id, target.id);
  if (!member)
    throw new AccountsError(
      "member_not_found",
      "That user is not a member of that organization",
      404,
    );
  // Giving or taking owner is an owner's decision, never an admin's.
  if ((member.role === "owner" || role === "owner") && managerRole === "admin")
    throw new AccountsError(
      "owner_required",
      "Only an owner of the team can give or take owner",
      403,
    );
  if (
    member.role === "owner" &&
    role !== "owner" &&
    (await ownerCount(db, organization.id)) <= 1
  )
    throw new AccountsError(
      "last_owner",
      "The last owner of an organization cannot be demoted",
    );
  await changes(
    db,
    "UPDATE member SET role=? WHERE id=?",
    role,
    member.id,
  );
  await recordEvent(db, {
    actorUserId,
    actorSessionId,
    action: "organization.set_member_role",
    targetKind: "organization",
    targetId: organization.id,
    detail: eventDetail(authority, {
      user_id: target.id,
      email: target.email,
      role,
    }),
  });
  return {
    organization_id: organization.id,
    email: target.email,
    role,
  };
}

export async function removeOrganizationMember(
  db: D1Database,
  organizationId: string,
  user: { userId?: string; email?: string },
  actorUserId: EventActor = null,
  actorSessionId: string | null = null,
  authority: ManagementAuthority = HOST_AUTHORITY,
) {
  const organization = await requireOrganization(db, organizationId);
  const managerRole = await requireTeamManager(db, organization.id, authority);
  const target = await targetUser(db, user, authority);
  const member = await organizationMember(db, organization.id, target.id);
  if (!member)
    throw new AccountsError(
      "member_not_found",
      "That user is not a member of that organization",
      404,
    );
  if (member.role === "owner" && managerRole === "admin")
    throw new AccountsError(
      "owner_required",
      "Only an owner of the team can remove an owner",
      403,
    );
  if (
    member.role === "owner" &&
    (await ownerCount(db, organization.id)) <= 1
  )
    throw new AccountsError(
      "last_owner",
      "The last owner of an organization cannot be removed",
    );
  await changes(
    db,
    "DELETE FROM member WHERE organizationId=? AND userId=?",
    organization.id,
    target.id,
  );
  // The member row going away is what the gateway re-reads; this retires the
  // grants and bindings derived from the organization, one implementation for
  // the CLI and the REST API.
  const revoked = await revokeOrganizationMemberResourceGrants(db, {
    organizationId: organization.id,
    userId: target.id,
  });
  await recordEvent(db, {
    actorUserId,
    actorSessionId,
    action: "organization.remove_member",
    targetKind: "organization",
    targetId: organization.id,
    detail: eventDetail(authority, { user_id: target.id, email: target.email }),
  });
  // Leaving the organization can take away the only route into every App it is
  // shared with: end the app passwords that route was keeping valid. The
  // membership change above is already committed; an unreachable App is
  // recorded under "revoke:" for the CLI retry instead of failing here.
  const appPasswords = await revokeAppPasswordsForAccessChange(db, {
    kind: "organization-member-removed",
    organizationId: organization.id,
    userId: target.id,
  });
  return withAppPasswords(
    {
      organization_id: organization.id,
      email: target.email,
      ...revoked,
    },
    appPasswords,
  );
}

/**
 * Rename one team. The slug stays as it was: it is how the team is referred to
 * elsewhere, and a rename must not break those references.
 */
export async function renameOrganization(
  db: D1Database,
  organizationId: string,
  name: string,
  options: {
    actorUserId?: EventActor;
    actorSessionId?: string | null;
    authority?: ManagementAuthority;
  } = {},
) {
  const authority = options.authority ?? HOST_AUTHORITY;
  const organization = await requireOrganization(db, organizationId);
  await requireTeamManager(db, organization.id, authority);
  const renamed = trimmed(name);
  if (!renamed || renamed.length > MAX_ORGANIZATION_NAME)
    throw new AccountsError(
      "invalid_name",
      "Team names are 1-" + MAX_ORGANIZATION_NAME + " characters",
      400,
    );
  await changes(
    db,
    "UPDATE organization SET name=? WHERE id=?",
    renamed,
    organization.id,
  );
  await recordEvent(db, {
    actorUserId: options.actorUserId ?? null,
    actorSessionId: options.actorSessionId ?? null,
    action: "organization.rename",
    targetKind: "organization",
    targetId: organization.id,
    detail: eventDetail(authority, { name: renamed }),
  });
  return { organization_id: organization.id, name: renamed };
}

/** The team a team-entrance path names, by id or slug, or 404. */
export async function requireTeamView(db: D1Database, reference: string) {
  const organization = await one<{ id: string; name: string }>(
    db,
    "SELECT id,name FROM organization WHERE id=? OR slug=?",
    reference,
    reference,
  );
  if (!organization)
    throw new AccountsError("team_not_found", "No team " + reference, 404);
  return organization;
}

/** The CURRENT role one person holds in one team, or null. */
export async function teamRoleOf(
  db: D1Database,
  organizationId: string,
  userId: string,
): Promise<OrganizationRole | null> {
  const member = await organizationMember(db, organizationId, userId);
  if (!member) return null;
  return isOrganizationRole(member.role) ? member.role : "member";
}

export interface TeamViewer {
  userId: string;
  isHostAdmin: boolean;
}

/** The team document a current member (or a host administrator) reads. */
export async function readTeamView(
  db: D1Database,
  organizationId: string,
  viewer: TeamViewer,
) {
  const organization = await requireTeamView(db, organizationId);
  const member = await organizationMember(db, organization.id, viewer.userId);
  if (!member && !viewer.isHostAdmin)
    throw new AccountsError(
      "team_not_found",
      "No team " + organizationId,
      404,
    );
  const members = await all<{
    user_id: string;
    email: string;
    name: string;
    /** The account picture the person set, or null. */
    image: string | null;
    role: string;
  }>(
    db,
    "SELECT m.userId AS user_id,u.email AS email,u.name AS name,u.image AS image,m.role AS role FROM member m LEFT JOIN user u ON u.id=m.userId WHERE m.organizationId=? ORDER BY u.email,m.createdAt",
    organization.id,
  );
  const apps = await all<{
    instance_id: string;
    name: string;
    owner_user_id: string;
  }>(
    db,
    "SELECT i.id AS instance_id,c.display_name AS name,i.owner_user_id AS owner_user_id FROM compute_instance_organizations cio JOIN compute_instances i ON i.id=cio.instance_id JOIN computes c ON c.id=i.compute_id WHERE cio.organization_id=? AND i.status<>'deleted' ORDER BY i.created_at,i.id",
    organization.id,
  );
  return {
    id: organization.id,
    name: organization.name,
    my_role: member
      ? isOrganizationRole(member.role)
        ? member.role
        : "member"
      : null,
    members,
    apps,
  };
}

/** The REST view of every organization: members and the Apps shared with it. */
export async function listOrganizationsView(db: D1Database) {
  const organizations = await all<{ id: string; name: string; slug: string }>(
    db,
    "SELECT id,name,slug FROM organization ORDER BY createdAt,slug",
  );
  return Promise.all(
    organizations.map(async (organization) => {
      const members = await all<{
        user_id: string;
        email: string;
        name: string;
        image: string | null;
        role: string;
      }>(
        db,
        "SELECT m.userId AS user_id,u.email AS email,u.name AS name,u.image AS image,m.role AS role FROM member m LEFT JOIN user u ON u.id=m.userId WHERE m.organizationId=? ORDER BY u.email,m.createdAt",
        organization.id,
      );
      const apps = await all<{ instance_id: string; name: string }>(
        db,
        "SELECT i.id AS instance_id,c.display_name AS name FROM compute_instance_organizations cio JOIN compute_instances i ON i.id=cio.instance_id JOIN computes c ON c.id=i.compute_id WHERE cio.organization_id=? AND i.status<>'deleted' ORDER BY i.created_at,i.id",
        organization.id,
      );
      return {
        id: organization.id,
        name: organization.name,
        members,
        apps,
      };
    }),
  );
}

/** The REST view of one organization. */
export async function readOrganizationView(db: D1Database, organizationId: string) {
  const organization = await requireOrganization(db, organizationId);
  const [view] = await listOrganizationsView(db).then((views) =>
    views.filter((item) => item.id === organization.id),
  );
  return view;
}

// ── Apps (Compute Instances) ──────────────────────────────────────────────

/**
 * The one Instance an operation names, whatever its state (for refusals that
 * only need the owner); a row that never existed is `instance_not_found`.
 */
async function requireInstanceRow(db: D1Database, instanceId: string) {
  const instance = await one<{
    id: string;
    owner_user_id: string;
    compute_id: string;
    status: string;
    library_removed_at: string | null;
  }>(
    db,
    "SELECT id,owner_user_id,compute_id,status,library_removed_at FROM compute_instances WHERE id=?",
    instanceId,
  );
  if (!instance)
    throw new AccountsError(
      "instance_not_found",
      "No Instance " + instanceId,
      404,
    );
  return instance;
}

/**
 * The one App an App operation names: an active Instance the Library lists,
 * i.e. one its owner has not taken out of the Library.
 *
 * The administrator's App list applies the same rule, and every mutation that
 * names an App goes through here, so the screen cannot show an App the Library
 * would not or act on one it no longer lists. An Instance outside the set —
 * taken out of the Library or no longer active — is refused as absent with
 * 404 `app_not_found`; an id that never existed keeps `instance_not_found`.
 */
export async function requireInstance(db: D1Database, instanceId: string) {
  const instance = await requireInstanceRow(db, instanceId);
  if (instance.status !== "active" || instance.library_removed_at !== null)
    throw new AccountsError(
      "app_not_found",
      "The Library does not list the App " + instanceId,
      404,
    );
  return instance;
}

/** The CLI shape of an Instance's members: owner first, then editors. */
export async function describeApp(db: D1Database, instanceId: string) {
  await requireInstance(db, instanceId);
  const members = await listInstanceMembers(createDb(db), instanceId);
  const emails = new Map(
    (await all<{ id: string; email: string }>(db, "SELECT id,email FROM user")).map(
      (user) => [user.id, user.email],
    ),
  );
  const describe = (member: { userId: string; role: string }) => ({
    email: emails.get(member.userId) ?? null,
    role: member.role,
  });
  const owner = members.find((member) => member.role === "owner");
  return {
    instance_id: instanceId,
    owner: owner ? describe(owner) : null,
    members: members.filter((member) => member.role !== "owner").map(describe),
  };
}

export async function addAppMember(
  db: D1Database,
  instanceId: string,
  user: { userId?: string; email?: string },
  actorUserId: EventActor = null,
  actorSessionId: string | null = null,
) {
  const instance = await requireInstance(db, instanceId);
  const target = user.userId
    ? await requireUserById(db, user.userId)
    : await requireUserByEmail(db, user.email ?? "");
  if (target.id === instance.owner_user_id)
    throw new AccountsError(
      "already_owner",
      "The owner already uses that Instance and cannot be added as a member",
    );
  if (await instanceRoleFor(createDb(db), { instanceId, userId: target.id }))
    throw new AccountsError(
      "already_member",
      "That user is already a member of that Instance",
    );
  const role = await grantInstanceAccess(createDb(db), {
    instanceId,
    userId: target.id,
    role: "editor",
  });
  await recordEvent(db, {
    actorUserId,
    actorSessionId,
    action: "app.add_member",
    targetKind: "instance",
    targetId: instanceId,
    detail: { user_id: target.id, email: target.email, role },
  });
  return { instance_id: instanceId, email: target.email, role };
}

export async function removeAppMember(
  db: D1Database,
  instanceId: string,
  user: { userId?: string; email?: string },
  actorUserId: EventActor = null,
  actorSessionId: string | null = null,
) {
  const instance = await requireInstance(db, instanceId);
  const target = user.userId
    ? await requireUserById(db, user.userId)
    : await requireUserByEmail(db, user.email ?? "");
  if (target.id === instance.owner_user_id)
    throw new AccountsError(
      "already_owner",
      "The owner cannot be removed from their own Instance",
    );
  const removed = await changes(
    db,
    "DELETE FROM compute_instance_members WHERE instance_id=? AND user_id=?",
    instanceId,
    target.id,
  );
  if (!removed)
    throw new AccountsError(
      "not_member",
      "That user is not a member of that Instance",
    );
  await recordEvent(db, {
    actorUserId,
    actorSessionId,
    action: "app.remove_member",
    targetKind: "instance",
    targetId: instanceId,
    detail: { user_id: target.id, email: target.email },
  });
  // A direct membership may have been the person's only route into the App.
  // The removal above is already committed; the admission rule decides whether
  // their app passwords end, and an unreachable App is recorded for the retry.
  const appPasswords = await revokeAppPasswordsForAccessChange(db, {
    kind: "instance-member-removed",
    instanceId,
    userId: target.id,
  });
  return withAppPasswords(
    { instance_id: instanceId, email: target.email },
    appPasswords,
  );
}

// ── App accounts (identity delivery links) ────────────────────────────────
//
// One link per (Instance, person): the account the app gateway presents to an
// app on that person's behalf. The host CLI set these before the REST
// entrance existed; both now call the same functions, so the validation, the
// uniqueness rules and the recorded event cannot drift apart.

/** The operations an app-account entrance may perform, and who is acting. */
export interface AppAccountLinkOptions {
  actorUserId?: EventActor;
  actorSessionId?: string | null;
  /** Defaults to the host administrator's own entrance (the CLI). */
  authority?: ManagementAuthority;
}

/**
 * The Instance this entrance may manage links on.
 *
 * A host administrator acts on any Instance. The team entrance acts only on an
 * Instance shared with that team: anything else is absent from its scope.
 */
async function sharedInstanceFor(
  db: D1Database,
  instanceId: string,
  authority: ManagementAuthority,
) {
  const instance = await requireInstance(db, instanceId);
  if (authority.kind === "team") {
    const shared = await one<{ organization_id: string }>(
      db,
      "SELECT organization_id FROM compute_instance_organizations WHERE instance_id=?",
      instanceId,
    );
    if (!shared || shared.organization_id !== authority.organizationId)
      throw new AccountsError(
        "not_shared",
        "That Instance is not shared with this team",
        404,
      );
  }
  return instance;
}

/** The person an app-account operation names, with the team entrance's own refusals. */
async function appAccountPerson(
  db: D1Database,
  user: { userId?: string; email?: string },
  authority: ManagementAuthority,
) {
  const target = await targetUser(db, user, authority);
  if (
    authority.kind === "team" &&
    !(await organizationMember(db, authority.organizationId, target.id))
  )
    throw new AccountsError(
      "member_not_found",
      "That account is not a member of the team",
      404,
    );
  return target;
}

/**
 * Link one person's app account on one Instance. A host administrator may link
 * anybody; the team entrance is limited to a manager of that team and to that
 * team's current members on an Instance shared with it.
 */
export async function linkAppAccount(
  db: D1Database,
  instanceId: string,
  user: { userId?: string; email?: string },
  account: string,
  options: AppAccountLinkOptions = {},
) {
  const authority = options.authority ?? HOST_AUTHORITY;
  // The authorization comes before the scope check, so a plain member is
  // refused as a member rather than being told which shares exist.
  if (authority.kind === "team")
    await requireTeamManager(db, authority.organizationId, authority);
  await sharedInstanceFor(db, instanceId, authority);
  const target = await appAccountPerson(db, user, authority);
  let wanted: string;
  try {
    wanted = validateAppAccount(account);
  } catch (error) {
    throw new AccountsError(
      "invalid_account",
      error instanceof Error ? error.message : "Invalid app account",
      400,
    );
  }
  const existing = await one<{ account: string }>(
    db,
    "SELECT account FROM selfhost_app_accounts WHERE instance_id=? AND user_id=?",
    instanceId,
    target.id,
  );
  if (existing)
    throw new AccountsError(
      "already_linked",
      "That user already has the account " +
        existing.account +
        " on this Instance; unlink it first",
    );
  const taken = await one<{ user_id: string }>(
    db,
    "SELECT user_id FROM selfhost_app_accounts WHERE instance_id=? AND account=?",
    instanceId,
    wanted,
  );
  if (taken)
    throw new AccountsError(
      "account_taken",
      "The account " +
        wanted +
        " is already linked to another user; unlink it first",
    );
  const createdAt = Date.now();
  await changes(
    db,
    "INSERT INTO selfhost_app_accounts(instance_id,user_id,account,source,created_at) VALUES(?,?,?,'admin',?)",
    instanceId,
    target.id,
    wanted,
    createdAt,
  );
  await recordEvent(db, {
    actorUserId: options.actorUserId ?? null,
    actorSessionId: options.actorSessionId ?? null,
    action: "app.link_account",
    targetKind: "instance",
    targetId: instanceId,
    detail: eventDetail(authority, {
      user_id: target.id,
      email: target.email,
      account: wanted,
    }),
  });
  return {
    instance_id: instanceId,
    email: target.email,
    account: wanted,
    source: "admin",
    created_at: createdAt,
  };
}

/** Remove one person's app account link on one Instance. */
export async function unlinkAppAccount(
  db: D1Database,
  instanceId: string,
  user: { userId?: string; email?: string },
  options: AppAccountLinkOptions = {},
) {
  const authority = options.authority ?? HOST_AUTHORITY;
  if (authority.kind === "team")
    await requireTeamManager(db, authority.organizationId, authority);
  await sharedInstanceFor(db, instanceId, authority);
  const target = await appAccountPerson(db, user, authority);
  const removed = await changes(
    db,
    "DELETE FROM selfhost_app_accounts WHERE instance_id=? AND user_id=?",
    instanceId,
    target.id,
  );
  if (!removed)
    throw new AccountsError(
      "not_linked",
      "That user has no account link on this Instance",
      404,
    );
  await recordEvent(db, {
    actorUserId: options.actorUserId ?? null,
    actorSessionId: options.actorSessionId ?? null,
    action: "app.unlink_account",
    targetKind: "instance",
    targetId: instanceId,
    detail: eventDetail(authority, {
      user_id: target.id,
      email: target.email,
    }),
  });
  return { instance_id: instanceId, email: target.email };
}

/** The app account of every current member of one team on one shared Instance. */
export async function listTeamAppAccounts(
  db: D1Database,
  organizationId: string,
  instanceId: string,
  authority: ManagementAuthority = HOST_AUTHORITY,
) {
  await requireTeamManager(db, organizationId, authority);
  await sharedInstanceFor(db, instanceId, authority);
  return all<{ user_id: string; email: string; account: string | null }>(
    db,
    `SELECT m.userId AS user_id,u.email AS email,a.account AS account
       FROM member m JOIN user u ON u.id=m.userId
       LEFT JOIN selfhost_app_accounts a ON a.instance_id=? AND a.user_id=m.userId
      WHERE m.organizationId=? ORDER BY u.email,m.userId`,
    instanceId,
    organizationId,
  );
}

/**
 * The REST view of the Apps the Library lists — an active Instance its owner
 * has not taken out of the Library — with its owner, members and organization.
 * The same rule `requireInstance` enforces before a mutation acts on one.
 */
export async function listAppsView(db: D1Database) {
  const instances = await all<{
    instance_id: string;
    name: string;
    owner_user_id: string;
  }>(
    db,
    "SELECT i.id AS instance_id,c.display_name AS name,i.owner_user_id AS owner_user_id FROM compute_instances i JOIN computes c ON c.id=i.compute_id WHERE i.status='active' AND i.library_removed_at IS NULL ORDER BY i.created_at,i.id",
  );
  const users = new Map(
    (await all<{ id: string; email: string }>(db, "SELECT id,email FROM user")).map(
      (user) => [user.id, user.email],
    ),
  );
  const memberRows = await all<{
    instance_id: string;
    user_id: string;
    role: string;
  }>(
    db,
    "SELECT instance_id,user_id,role FROM compute_instance_members ORDER BY created_at,user_id",
  );
  const sharedRows = await all<{
    instance_id: string;
    organization_id: string;
    name: string;
  }>(
    db,
    "SELECT cio.instance_id AS instance_id,cio.organization_id AS organization_id,o.name AS name FROM compute_instance_organizations cio JOIN organization o ON o.id=cio.organization_id",
  );
  const sharedByInstance = new Map(
    sharedRows.map((row) => [
      row.instance_id,
      { id: row.organization_id, name: row.name },
    ]),
  );
  return instances.map((instance) => ({
    instance_id: instance.instance_id,
    name: instance.name,
    owner: {
      id: instance.owner_user_id,
      email: users.get(instance.owner_user_id) ?? null,
    },
    members: memberRows
      .filter(
        (row) =>
          row.instance_id === instance.instance_id &&
          row.user_id !== instance.owner_user_id,
      )
      .map((row) => ({
        user_id: row.user_id,
        email: users.get(row.user_id) ?? null,
        role: row.role,
      })),
    organization: sharedByInstance.get(instance.instance_id) ?? null,
  }));
}

export async function readAppView(db: D1Database, instanceId: string) {
  const apps = await listAppsView(db);
  const app = apps.find((item) => item.instance_id === instanceId);
  if (!app) await requireInstance(db, instanceId);
  return app;
}

export async function shareAppWithOrganization(
  db: D1Database,
  instanceId: string,
  organizationReference: string,
  actorUserId: EventActor = null,
  actorSessionId: string | null = null,
  authority: ManagementAuthority = HOST_AUTHORITY,
) {
  const instance = await requireInstance(db, instanceId);
  const organization = await requireOrganization(db, organizationReference);
  const managerRole = await requireTeamManager(
    db,
    organization.id,
    authority,
  );
  // A team manager shares an App they own; a host administrator shares any.
  if (
    managerRole !== "host" &&
    instance.owner_user_id !==
      (authority.kind === "team" ? authority.userId : actorUserId)
  )
    throw new AccountsError(
      "instance_owner_required",
      "Only the owner of that App can share it with a team",
      403,
    );
  const shared = await one<{ organization_id: string }>(
    db,
    "SELECT organization_id FROM compute_instance_organizations WHERE instance_id=?",
    instanceId,
  );
  if (shared) {
    if (shared.organization_id === organization.id)
      throw new AccountsError(
        "already_shared",
        "That Instance is already shared with that organization",
      );
    throw new AccountsError(
      "shared_with_another_organization",
      "That Instance is already shared with another organization; unshare it first",
    );
  }
  let assignedBy = actorUserId;
  if (!assignedBy) {
    // The CLI has no session; it records the installation's administrator,
    // exactly as it always has, and the Instance's owner as the fallback.
    const administrator = await one<{ user_id: string }>(
      db,
      "SELECT user_id FROM admin_users ORDER BY rowid LIMIT 1",
    );
    assignedBy = administrator?.user_id ?? instance.owner_user_id;
  }
  await changes(
    db,
    "INSERT INTO compute_instance_organizations (instance_id,organization_id,assigned_by_user_id) VALUES (?,?,?)",
    instanceId,
    organization.id,
    assignedBy,
  );
  await recordEvent(db, {
    actorUserId,
    actorSessionId,
    action: "app.share_organization",
    targetKind: "instance",
    targetId: instanceId,
    detail: eventDetail(authority, {
      organization_id: organization.id,
      name: organization.name,
    }),
  });
  return {
    instance_id: instanceId,
    organization_id: organization.id,
    slug: organization.slug,
  };
}

export async function unshareAppWithOrganization(
  db: D1Database,
  instanceId: string,
  organizationReference: string,
  actorUserId: EventActor = null,
  actorSessionId: string | null = null,
  authority: ManagementAuthority = HOST_AUTHORITY,
) {
  await requireInstance(db, instanceId);
  const organization = await requireOrganization(db, organizationReference);
  await requireTeamManager(db, organization.id, authority);
  const shared = await one<{ organization_id: string }>(
    db,
    "SELECT organization_id FROM compute_instance_organizations WHERE instance_id=?",
    instanceId,
  );
  // The team entrance can only unshare what is shared with that team, so an
  // App in another team's scope is not found rather than reported as theirs.
  if (!shared)
    throw new AccountsError(
      "not_shared",
      "That Instance is not shared with an organization",
      authority.kind === "team" ? 404 : 409,
    );
  if (shared.organization_id !== organization.id) {
    if (authority.kind === "team")
      throw new AccountsError(
        "not_shared",
        "That Instance is not shared with this team",
        404,
      );
    throw new AccountsError(
      "shared_with_another_organization",
      "That Instance is shared with another organization",
    );
  }
  await changes(
    db,
    "DELETE FROM compute_instance_organizations WHERE instance_id=? AND organization_id=?",
    instanceId,
    organization.id,
  );
  await recordEvent(db, {
    actorUserId,
    actorSessionId,
    action: "app.unshare_organization",
    targetKind: "instance",
    targetId: instanceId,
    detail: eventDetail(authority, {
      organization_id: organization.id,
      name: organization.name,
    }),
  });
  // The organization's members may have had the App only through this share:
  // re-read the admission rule for each of them and end the app passwords of
  // the ones it no longer admits. The unshare above is already committed.
  const appPasswords = await revokeAppPasswordsForAccessChange(db, {
    kind: "organization-unshared",
    instanceId,
    organizationId: organization.id,
  });
  return withAppPasswords(
    {
      instance_id: instanceId,
      organization_id: organization.id,
      shared: false as const,
    },
    appPasswords,
  );
}

/** The list-admin-events read, newest first. */
export async function listAdminEvents(db: D1Database, limit = 50) {
  const bounded = Math.min(Math.max(Number(limit) || 50, 1), 200);
  const events = await all<{
    id: string;
    actor_user_id: string | null;
    action: string;
    target_kind: string;
    target_id: string;
    created_at: string;
  }>(
    db,
    "SELECT id,actor_user_id,action,target_kind,target_id,created_at FROM selfhost_admin_events ORDER BY created_at DESC,id DESC LIMIT ?",
    bounded,
  );
  const actors = new Map(
    (await all<{ id: string; email: string }>(db, "SELECT id,email FROM user")).map(
      (user) => [user.id, user.email],
    ),
  );
  return events.map((event) => ({
    id: event.id,
    actor:
      event.actor_user_id === null
        ? null
        : {
            id: event.actor_user_id,
            email: actors.get(event.actor_user_id) ?? null,
          },
    action: event.action,
    target_kind: event.target_kind,
    target_id: event.target_id,
    created_at: event.created_at,
  }));
}