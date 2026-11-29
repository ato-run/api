import { z } from "zod";
import type { Bindings } from "../../bindings";
import type { Database } from "../../db";
import { WORKSPACE_INVITE_PATH } from "../auth_recovery/bridge";
import { decryptSecret, encryptSecret } from "../secret_crypto";
import { authenticatedActorSql, instanceUseSql } from "./authorize";
import { connectDataPort, dataRequirements, privateBoardResourceSql } from "./bindings";
import {
  hasPrivateMigratedBoard,
  TODO_BOARD_PROTOCOL,
} from "./browser_state_migration";
import {
  boundedJson,
  type ResourceActor,
  DataResourceError,
  recordId,
} from "./contract";
import { sha256Digest } from "../static_web/contract";
import type { DataPortExecutor } from "./data_port";
import { invokeConsumerProtocolOperation } from "./protocol_registry";
import { revokeResourceGrant } from "./lifecycle";
import { renameDataResource } from "./management";
import { ensureWorkspacePersonal } from "./first_run";

const SHARED_PORT = "shared_tasks";
const PERSONAL_PORT = "tasks";
const INVITE_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000;
const idSchema = z
  .string()
  .regex(/^dres_[a-zA-Z0-9]+$/)
  .max(200);
const switchInput = z
  .object({
    expected_epoch: z.number().int().nonnegative(),
    previous_binding_id: z.string().min(1).max(200).nullable(),
  })
  .strict();
const personalStorageInput = switchInput.extend({ resource_id: idSchema });
const renameInput = z
  .object({
    name: z.string().trim().min(1).max(200),
    expected_epoch: z.number().int().nonnegative(),
  })
  .strict();
const removeMemberInput = z
  .object({ expected_epoch: z.number().int().nonnegative() })
  .strict();
const emailInName = /[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+/;
const inviteInput = z
  .object({ email: z.string().trim().email().max(320) })
  .strict();
const accountId = z.string().min(1).max(200);
const inviteClaims = z.object({
  instance: accountId,
  resource: idSchema,
  inviter: accountId,
  inviterGrant: accountId,
  recipient: accountId,
  grant: z.string().regex(/^dgrant_[a-zA-Z0-9]+$/).max(200),
  expires: z.number().int().positive(),
  revocations: z.number().int().nonnegative(),
}).strict();

const inviteKey = (env: Bindings) => `ato.task-board.workspace-invite.v1\0${env.BETTER_AUTH_SECRET}`;

type AppWorkspace = {
  resource_id: string;
  display_name: string | null;
  access_epoch: number;
  owned: number;
  can_write: number;
  instance_owner_id: string;
  owner_id: string;
  grant_id: string;
};

// A named workspace membership is a direct grant to read the shared board.
const memberGrantSql = (grant: string) => `${grant}.scope_kind='operations'
  AND ${grant}.parent_grant_id IS NULL
  AND EXISTS (SELECT 1 FROM data_resource_operation_grants og
    WHERE og.resource_id=${grant}.resource_id AND og.grant_id=${grant}.id
      AND og.operation='todo_shared_board')`;

const mayInviteSql = (workspace: string, recipient: string) => `(
  ${workspace}.owned=1 OR NOT EXISTS (
    SELECT 1 FROM data_resource_grants prior
    WHERE prior.resource_id=${workspace}.resource_id AND prior.subject_kind='user'
      AND prior.subject_id=${recipient} AND prior.status='revoked' AND (${memberGrantSql("prior")})
  ))`;

const revocationsSql = (workspace: string, recipient: string) => `(
  SELECT count(*) FROM data_resource_grants prior WHERE prior.resource_id=${workspace}.resource_id
    AND prior.subject_kind='user' AND prior.subject_id=${recipient} AND prior.status='revoked'
)`;

function workspaceAccess(actor: ResourceActor) {
  const auth = authenticatedActorSql(actor);
  return {
    params: auth.params,
    sql: `WITH inputs AS (SELECT ?3), visible AS (
      SELECT r.id AS resource_id, r.display_name, r.access_epoch, r.owner_id, g.id AS grant_id,
        r.owner_id=?1 AS owned, g.can_write, i.current_schema_id, i.owner_user_id AS instance_owner_id
      FROM data_resources r JOIN data_resource_grants g ON g.resource_id=r.id
      JOIN compute_instances i ON i.id=?5 AND i.status='active'
      WHERE ${auth.sql} AND ${instanceUseSql("i.id", "?1")}
        AND r.owner_kind='user' AND r.lifecycle='independent'
        AND r.status='active' AND r.listing_mode='listed'
        AND r.backend_kind='document' AND r.authority_kind='hosted' AND r.protocol_ref=?6
        AND g.subject_kind='user' AND g.subject_id=?1 AND g.status='active'
        AND g.can_read=1 AND g.can_connect=1
        AND ((r.owner_id=?1 AND i.owner_user_id=?1) OR (${memberGrantSql("g")}))
        AND (?7 IS NULL OR r.id=?7)
        AND NOT EXISTS (SELECT 1 FROM instance_data_migrations m WHERE m.resource_id=r.id)
        AND NOT EXISTS (SELECT 1 FROM instance_data_bindings b
          WHERE b.port_name='tasks' AND b.resource_id=r.id)
    )`,
  };
}

type WorkspaceMember = {
  name: string;
  image: string | null;
  verified_email: string | null;
  role: "owner" | "member";
  grant_id: string;
};

function workspaceMemberProfile(member: WorkspaceMember, canManage: boolean) {
  const name = member.name.trim();
  return {
    name: name && (canManage || !emailInName.test(name)) ? name : null,
    image: member.image,
    role: member.role,
    ...(canManage ? {
      email: member.verified_email,
      ...(member.role === "member" ? { grant_id: member.grant_id } : {}),
    } : {}),
  };
}

const workspaceRosterPredicate = `
  g.resource_id=w.resource_id AND g.subject_kind='user' AND g.status='active'
    AND g.can_read=1 AND g.can_connect=1
    AND NOT EXISTS (SELECT 1 FROM account_deletions d WHERE d.user_id=u.id)
    AND (u.id=w.owner_id OR (${memberGrantSql("g")}))
`;

async function workspaceRows(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  resourceId: string | null,
) {
  const access = workspaceAccess(actor);
  return (await db.prepare(`${access.sql}
    SELECT * FROM visible ORDER BY display_name COLLATE NOCASE, resource_id`)
    .bind(...access.params, instanceId, TODO_BOARD_PROTOCOL, resourceId)
    .all<AppWorkspace>()).results;
}

async function workspaceRequirements(db: D1Database, actor: ResourceActor, instanceId: string) {
  const requirements = await dataRequirements(db, actor, instanceId);
  const port = requirements.requirements.find(
    (p) => p.port_name === SHARED_PORT,
  );
  const personal = requirements.requirements.find(
    (p) => p.port_name === PERSONAL_PORT,
  );
  if (
    port?.protocol_ref !== TODO_BOARD_PROTOCOL ||
    port.scope !== "user" ||
    port.scope_mode !== "operations" ||
    !port.operations.includes("todo_shared_board") ||
    personal?.scope !== "user" ||
    personal.protocol_ref !== TODO_BOARD_PROTOCOL
  )
    throw new DataResourceError("not_found", 404);
  return { requirements, port, personal };
}

const assignmentPort = z.enum([PERSONAL_PORT, SHARED_PORT]);
const assigneeId = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const assignmentFields = z.object({
  port: assignmentPort,
  action: z.enum(["create", "update"]),
  arguments: z.record(z.string(), z.unknown()),
  expected_binding_id: z.string().min(1).max(200),
  idempotency_key: z.string().min(1).max(128),
});
const assignmentWrite = z.union([
  assignmentFields.extend({ assignee_id: assigneeId.nullable() }).strict(),
  assignmentFields.extend({
    assignee_ids: z.array(assigneeId).max(100)
      .refine(ids => new Set(ids).size === ids.length, "Duplicate assignee"),
  }).strict(),
]);

async function assignableMembers(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  port: z.infer<typeof assignmentPort>,
  resourceId: string,
) {
  type Profile = Pick<WorkspaceMember, "name" | "image" | "role"> & { user_id: string };
  let members: Profile[];
  if (port === PERSONAL_PORT) {
    members = (await db.prepare(`SELECT u.id AS user_id, u.name, u.image, 'owner' AS role
      FROM user u JOIN data_resources r ON r.id=? AND r.owner_kind='user' AND r.owner_id=u.id
      WHERE u.id=? AND r.status='active' AND r.protocol_ref=? AND r.authority_kind='hosted'
        AND NOT EXISTS (SELECT 1 FROM account_deletions d WHERE d.user_id=u.id)
        AND NOT EXISTS (SELECT 1 FROM data_resource_grants g
          WHERE g.resource_id=r.id AND g.status='active' AND (g.subject_kind<>'user' OR g.subject_id<>u.id))
        AND NOT EXISTS (SELECT 1 FROM data_resource_organization_grants g WHERE g.resource_id=r.id AND g.status='active')`)
      .bind(resourceId, actor.userId, TODO_BOARD_PROTOCOL).all<Profile>()).results;
  } else {
    const access = workspaceAccess(actor);
    members = (await db.prepare(`${access.sql}
      SELECT u.id AS user_id, u.name, u.image,
        CASE WHEN u.id=w.owner_id THEN 'owner' ELSE 'member' END AS role
      FROM visible w JOIN data_resource_grants g ON g.resource_id=w.resource_id
      JOIN user u ON u.id=g.subject_id
      WHERE ${workspaceRosterPredicate}
      ORDER BY role DESC, u.name COLLATE NOCASE, u.id`)
      .bind(...access.params, instanceId, TODO_BOARD_PROTOCOL, resourceId)
      .all<Profile>()).results;
  }
  return Promise.all(members.map(async (member) => {
    const name = member.name.trim();
    return {
      id: await sha256Digest(JSON.stringify(["todo.assignee.v1", resourceId, member.user_id])),
      name: name && !emailInName.test(name) ? name : null,
      image: member.image,
      self: member.user_id === actor.userId,
    };
  }));
}

function applyTaskAssignees(document: unknown, result: unknown, assigneeIds: string[]) {
  const task = (result as { task?: { id?: unknown } } | null)?.task;
  const tasks = (document as { tasks?: Record<string, Record<string, unknown>> } | null)?.tasks;
  const id = task?.id;
  if (typeof id !== "string" || !tasks || !Object.hasOwn(tasks, id) || !tasks[id])
    throw new DataResourceError("workspace_task_unavailable", 409);
  const target = tasks[id];
  // Keep the first assignee visible to older versions of Task Board.
  if (assigneeIds.length) target.assigneeId = assigneeIds[0];
  else delete target.assigneeId;
  if (assigneeIds.length > 1) target.assigneeIds = assigneeIds;
  else delete target.assigneeIds;
  return document;
}

export async function handleAppWorkspaceRequest(
  request: Request,
  env: Bindings,
  db: Database,
  context: { actor: ResourceActor; instanceId: string; owner: boolean; appUrl: string },
  execute?: DataPortExecutor,
) {
  const { actor, instanceId, owner, appUrl } = context;
  const { requirements, port, personal } = await workspaceRequirements(env.DB, actor, instanceId);

  const url = new URL(request.url);
  if (url.pathname === "/__ato/workspaces/assignees" && request.method === "GET") {
    const name = assignmentPort.parse(url.searchParams.get("port"));
    const binding = (name === PERSONAL_PORT ? personal : port).binding;
    if (!binding) throw new DataResourceError("data_port_not_connected", 409);
    return {
      binding_id: binding.id,
      members: await assignableMembers(env.DB, actor, instanceId, name, binding.resource_id),
    };
  }
  if (url.pathname === "/__ato/workspaces/assignment" && request.method === "POST") {
    const input = assignmentWrite.parse(await boundedJson(request));
    const binding = (input.port === PERSONAL_PORT ? personal : port).binding;
    if (!binding || binding.id !== input.expected_binding_id)
      throw new DataResourceError("data_binding_conflict", 409);
    const operation = (input.port === PERSONAL_PORT ? "todo_" : "todo_shared_") + input.action;
    const ids = "assignee_ids" in input
      ? input.assignee_ids.toSorted()
      : input.assignee_id === null ? [] : [input.assignee_id];
    return invokeConsumerProtocolOperation(env, actor, instanceId, {
      port: input.port,
      operation,
      arguments: input.arguments,
      expected_binding_id: binding.id,
      idempotency_key: input.idempotency_key,
    }, execute, {
      // Preserve the fingerprint for retries from clients using the singular field.
      fingerprintContext: "assignee_id" in input ? { assignee_id: input.assignee_id } : { assignee_ids: ids },
      async amend({ resourceId, document, result }) {
        if (ids.length) {
          const members = await assignableMembers(env.DB, actor, instanceId, input.port, resourceId);
          const allowed = new Set(members.map(member => member.id));
          if (ids.some(id => !allowed.has(id)))
            throw new DataResourceError("workspace_assignee_unavailable", 422);
        }
        return applyTaskAssignees(document, result, ids);
      },
    });
  }
  if (url.pathname === "/__ato/workspaces/personal/storage") {
    if (personal.max_access !== "read_write" || personal.scope_mode !== "operations")
      throw new DataResourceError("not_found", 404);
    if (request.method === "GET") {
      const after = z.string().max(200).parse(url.searchParams.get("after") ?? "");
      const auth = authenticatedActorSql(actor);
      const { results } = await env.DB.prepare(`WITH inputs AS (SELECT ?3)
        SELECT r.id AS resource_id,r.display_name,r.access_epoch
        FROM data_resources r
        WHERE ${auth.sql} AND ${instanceUseSql("?5", "?1")}
          AND r.status='active' AND r.protocol_ref=?6 AND r.id>?7
          AND ${privateBoardResourceSql("r", "?1", "?5", "?8")}
          AND EXISTS (SELECT 1 FROM data_resource_grants g
            WHERE g.resource_id=r.id AND g.subject_kind='user' AND g.subject_id=?1
              AND g.status='active' AND g.can_read=1 AND g.can_write=1 AND g.can_connect=1
              AND g.parent_grant_id IS NULL AND (g.scope_kind='document' OR NOT EXISTS (
                SELECT 1 FROM compute_schema_data_port_operations op
                WHERE op.schema_id=?8 AND op.port_name='tasks' AND NOT EXISTS (
                  SELECT 1 FROM data_resource_operation_grants allowed
                  WHERE allowed.resource_id=r.id AND allowed.grant_id=g.id AND allowed.operation=op.operation
                )
              )))
        ORDER BY r.id LIMIT 101`)
        .bind(...auth.params, instanceId, TODO_BOARD_PROTOCOL, after, requirements.schema_id)
        .all<{ resource_id: string; display_name: string | null; access_epoch: number }>();
      return {
        resources: results.slice(0, 100),
        next_cursor: results.length > 100 ? results[99].resource_id : null,
      };
    }
    if (request.method !== "POST") throw new DataResourceError("not_found", 404);
    const input = personalStorageInput.parse(await boundedJson(request));
    const previous = personal.binding;
    if ((previous?.id ?? null) !== input.previous_binding_id)
      throw new DataResourceError("data_binding_conflict", 409);
    if (previous?.resource_id === input.resource_id) return { binding: previous };
    const connected = await connectDataPort(env.DB, actor, instanceId, PERSONAL_PORT, {
      resource_id: input.resource_id,
      schema_id: requirements.schema_id,
      expected_epoch: input.expected_epoch,
      access: "read_write",
    }, { previousBindingId: input.previous_binding_id, privateBoard: true });
    return { binding: connected.requirements.find(p => p.port_name === PERSONAL_PORT)?.binding };
  }
  if (url.pathname === "/__ato/workspaces/personal" && request.method === "POST") {
    if (owner || !(await hasPrivateMigratedBoard(db, instanceId)) ||
        !(await workspaceRows(env.DB, actor, instanceId, null)).length)
      throw new DataResourceError("not_found", 404);
    await ensureWorkspacePersonal(env.DB, actor, instanceId);
    return { status: "ready" };
  }
  if (url.pathname === "/__ato/workspaces" && request.method === "GET") {
    const access = workspaceAccess(actor);
    const { results } = await env.DB.prepare(`${access.sql}
      SELECT w.resource_id, w.display_name, w.access_epoch, w.owned, w.can_write,
        (SELECT json_group_array(json_object('name', name, 'image', image, 'role', role))
          FROM (SELECT u.name, u.image,
            CASE WHEN u.id=w.owner_id THEN 'owner' ELSE 'member' END AS role
            FROM data_resource_grants g JOIN user u ON u.id=g.subject_id
            WHERE ${workspaceRosterPredicate}
            ORDER BY role DESC, u.name COLLATE NOCASE, u.id LIMIT 5)) AS roster
      FROM visible w ORDER BY w.display_name COLLATE NOCASE, w.resource_id`)
      .bind(...access.params, instanceId, TODO_BOARD_PROTOCOL, null)
      .all<AppWorkspace & { roster: string }>();
    return {
      workspaces: results.map((row) => ({
        resource_id: row.resource_id,
        display_name: row.display_name,
        access_epoch: row.access_epoch,
        can_manage: owner && Boolean(row.owned),
        can_write: Boolean(row.can_write),
        members: (JSON.parse(row.roster) as WorkspaceMember[]).map(member => workspaceMemberProfile(member, false)),
      })),
    };
  }
  const route =
    /^\/__ato\/workspaces\/([^/]+)(?:\/(connection|invites|members)(?:\/(dgrant_[a-zA-Z0-9]+))?)?$/.exec(
      url.pathname,
    );
  if (!route || (route[3] && route[2] !== "members")) throw new DataResourceError("not_found", 404);
  const id = idSchema.parse(route[1]);
  const [workspace] = await workspaceRows(env.DB, actor, instanceId, id);
  if (!workspace) throw new DataResourceError("not_found", 404);

  if (route[2] === "connection" && request.method === "POST") {
    const input = switchInput.parse(await boundedJson(request));
    const previous = port.binding;
    if ((previous?.id ?? null) !== input.previous_binding_id)
      throw new DataResourceError("data_binding_conflict", 409);
    if (previous?.resource_id === id) return { binding: previous };
    const connected = await connectDataPort(
      env.DB,
      actor,
      instanceId,
      SHARED_PORT,
      {
        resource_id: id,
        schema_id: requirements.schema_id,
        access: workspace.can_write ? "read_write" : "read",
        expected_epoch: input.expected_epoch,
      },
      { previousBindingId: input.previous_binding_id },
    );
    return {
      binding: connected.requirements.find((p) => p.port_name === SHARED_PORT)
        ?.binding,
    };
  }
  const canManage = owner && Boolean(workspace.owned);
  if (!route[2] && request.method === "GET") {
    const access = workspaceAccess(actor);
    const { results } = await env.DB.prepare(`${access.sql}
      SELECT u.name, u.image, g.id AS grant_id,
        CASE WHEN ?8=1 AND u.emailVerified=1 THEN u.email END AS verified_email,
        CASE WHEN u.id=w.owner_id THEN 'owner' ELSE 'member' END AS role
      FROM visible w JOIN data_resource_grants g ON g.resource_id=w.resource_id
      JOIN user u ON u.id=g.subject_id
      WHERE ${workspaceRosterPredicate}
      ORDER BY role DESC, u.name COLLATE NOCASE, u.id`)
      .bind(...access.params, instanceId, TODO_BOARD_PROTOCOL, id, Number(canManage))
      .all<WorkspaceMember>();
    return {
      display_name: workspace.display_name,
      access_epoch: workspace.access_epoch,
      can_manage: canManage,
      can_invite: workspace.owner_id === workspace.instance_owner_id && await hasPrivateMigratedBoard(db, instanceId),
      members: results.map(member => workspaceMemberProfile(member, canManage)),
    };
  }
  if (route[2] === "members" && route[3] && request.method === "DELETE") {
    if (!canManage) throw new DataResourceError("not_found", 404);
    const grant = await env.DB.prepare(`SELECT g.id FROM data_resource_grants g
      WHERE g.id=?1 AND g.resource_id=?2 AND g.subject_kind='user'
        AND g.subject_id<>?3 AND g.status='active' AND (${memberGrantSql("g")})`)
      .bind(route[3], id, actor.userId).first<{ id: string }>();
    if (!grant) throw new DataResourceError("not_found", 404);
    const { expected_epoch } = removeMemberInput.parse(await boundedJson(request));
    await revokeResourceGrant(env.DB, { ...actor, resourceId: id, kind: "resource" }, grant.id, expected_epoch);
    return { status: "revoked" };
  }
  if (!route[2] && request.method === "PATCH") {
    if (!canManage) throw new DataResourceError("not_found", 404);
    const input = renameInput.parse(await boundedJson(request));
    const updated = await renameDataResource(
      env.DB,
      { ...actor, resourceId: id, kind: "resource" },
      input.name,
      input.expected_epoch,
    );
    return {
      display_name: updated.display_name,
      access_epoch: updated.access_epoch,
    };
  }
  if (route[2] !== "invites" || request.method !== "POST")
    throw new DataResourceError("not_found", 404);
  if (workspace.owner_id !== workspace.instance_owner_id)
    throw new DataResourceError("not_found", 404);
  if (!(await hasPrivateMigratedBoard(db, instanceId)))
    throw new DataResourceError("workspace_privacy_required", 409);
  const { email } = inviteInput.parse(await boundedJson(request));
  const recipient = await env.DB.prepare(`
    SELECT u.id,
      (${mayInviteSql("w", "u.id")} AND NOT EXISTS (
        SELECT 1 FROM data_resource_grants g WHERE g.resource_id=w.resource_id
          AND g.subject_kind='user' AND g.subject_id=u.id AND g.status='active'
      )) AS eligible, ${revocationsSql("w", "u.id")} AS revocations
    FROM user u CROSS JOIN (SELECT ?2 AS resource_id, ?3 AS owned) w
    WHERE u.email=lower(?1) AND u.emailVerified=1
      AND NOT EXISTS (SELECT 1 FROM account_deletions d WHERE d.user_id=u.id)`)
    .bind(email, id, Number(canManage)).first<{ id: string; eligible: number; revocations: number }>();
  if (!recipient || recipient.id === actor.userId || recipient.id === workspace.owner_id)
    throw new DataResourceError("workspace_member_unavailable", 404);
  if (!recipient.eligible) throw new DataResourceError("workspace_member_conflict", 409);
  const token = await encryptSecret(inviteKey(env), JSON.stringify({
    instance: instanceId, resource: id, inviter: actor.userId, inviterGrant: workspace.grant_id,
    recipient: recipient.id, grant: recordId("dgrant"), expires: Date.now() + INVITE_LIFETIME_MS,
    revocations: recipient.revocations,
  } satisfies z.infer<typeof inviteClaims>));
  const link = new URL(WORKSPACE_INVITE_PATH, appUrl);
  link.searchParams.set("invite", token);
  return { invite_url: link.toString() };
}

export async function openWorkspaceInvite(
  env: Bindings,
  db: Database,
  actor: ResourceActor,
  instanceId: string,
  token: string,
  accept: boolean,
) {
  const unavailable = () => new DataResourceError("workspace_invite_unavailable", 404);
  if (!/^[A-Za-z0-9_-]{38,1600}$/.test(token)) throw unavailable();
  const payload: unknown = await decryptSecret(inviteKey(env), token)
    .then(decoded => JSON.parse(decoded))
    .catch(() => null);
  const parsed = inviteClaims.safeParse(payload);
  if (!parsed.success) throw unavailable();
  const { resource, grant, recipient, inviter, inviterGrant, instance, expires, revocations } = parsed.data;
  if (recipient !== actor.userId || instance !== instanceId || expires <= Date.now())
    throw unavailable();

  const accepted = () => env.DB.prepare(`SELECT 1 FROM data_resource_grants g
    WHERE g.id=?1 AND g.resource_id=?2 AND g.subject_id=?3 AND g.subject_kind='user'
      AND g.status='active' AND g.can_read=1 AND g.can_connect=1 AND (${memberGrantSql("g")})`)
    .bind(grant, resource, recipient).first();
  if (await accepted()) {
    const [workspace] = await workspaceRows(env.DB, actor, instanceId, resource);
    if (!workspace) throw unavailable();
    if (accept) await ensureWorkspacePersonal(env.DB, actor, instanceId);
    return { resource, name: workspace.display_name, joined: true };
  }

  const inviterActor = { userId: inviter };
  const [workspace] = await workspaceRows(env.DB, inviterActor, instanceId, resource);
  if (!workspace || workspace.owner_id !== workspace.instance_owner_id ||
      workspace.grant_id !== inviterGrant || !(await hasPrivateMigratedBoard(db, instanceId)))
    throw unavailable();
  const { requirements } = await workspaceRequirements(env.DB, inviterActor, instanceId);

  const access = workspaceAccess(inviterActor);
  const auth = authenticatedActorSql(actor);
  const recipientAuth = auth.sql.replace(/\?([1-4])\b/g, (_, n) => `?${Number(n) + 11}`);
  const eligibility = `
    FROM visible w JOIN user u ON u.id=?12 AND u.emailVerified=1
    WHERE w.current_schema_id=?9 AND w.grant_id=?10 AND w.owner_id=w.instance_owner_id
      AND ${revocationsSql("w", "u.id")}=?11
      AND u.id<>?1 AND u.id<>w.owner_id AND ${mayInviteSql("w", "u.id")}
      AND (${recipientAuth})
      AND EXISTS (SELECT 1 FROM instance_data_migrations m WHERE m.instance_id=?5)
      AND NOT EXISTS (SELECT 1 FROM data_resource_grants prior
        WHERE prior.id=?8 OR (prior.resource_id=w.resource_id AND prior.subject_kind='user'
          AND prior.subject_id=u.id AND prior.status='active'))`;
  const params = [
    ...access.params, instanceId, TODO_BOARD_PROTOCOL, resource,
    grant, requirements.schema_id, inviterGrant, revocations, ...auth.params, expires,
  ];
  const query = (sql: string) => env.DB.prepare(`${access.sql}, consent AS (
    SELECT ?14, ?16 WHERE ?16>unixepoch('now')*1000
  ) ${sql}`).bind(...params);
  if (!accept) {
    if (!(await query(`SELECT 1 ${eligibility} AND EXISTS (SELECT 1 FROM consent)`).first()))
      throw unavailable();
    return { resource, name: workspace.display_name, joined: false };
  }

  // No membership or grant exists until the recipient explicitly accepts.
  const statements = [
    query(`
      INSERT INTO data_resource_grants
        (id,resource_id,subject_kind,subject_id,can_read,can_write,can_connect,can_manage,scope_kind,granted_by_user_id)
      SELECT ?8,w.resource_id,'user',u.id,1,1,1,0,'operations',?1
      ${eligibility} AND EXISTS (SELECT 1 FROM consent)
      ON CONFLICT(resource_id,subject_kind,subject_id) WHERE status='active' DO NOTHING`),
    env.DB.prepare(
      `
      INSERT OR IGNORE INTO data_resource_operation_grants(resource_id,grant_id,operation)
      SELECT ?1,g.id,po.operation
      FROM data_resource_grants g
      JOIN compute_schema_data_port_operations po ON po.schema_id=?3 AND po.port_name=?4
      WHERE g.id=?2 AND g.resource_id=?1 AND g.status='active' AND changes()=1`,
    ).bind(resource, grant, requirements.schema_id, SHARED_PORT),
    env.DB.prepare(
      `
      INSERT INTO compute_instance_members(instance_id,user_id,role)
      SELECT ?1,g.subject_id,'editor' FROM data_resource_grants g
      WHERE g.id=?2 AND g.resource_id=?3 AND g.status='active' AND changes()>0
      ON CONFLICT(instance_id,user_id) DO UPDATE SET role='editor'
      WHERE compute_instance_members.role='viewer'`,
    ).bind(instanceId, grant, resource),
  ];
  await env.DB.batch(statements);
  if (!(await accepted())) throw unavailable();
  await ensureWorkspacePersonal(env.DB, actor, instanceId);
  return { resource, name: workspace.display_name, joined: true };
}
