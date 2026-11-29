import { fenceInstanceRoomController } from "../app_room/controller";
import {
  organizationInstanceAccessEnabled,
  organizationInstanceUseSql,
} from "../data_resources/instance_access";
import type { Bindings } from "../../bindings";

export const MCP_PERMISSION_LEVELS = ["no", "read", "write", "full"] as const;
export type McpPermissionLevel = (typeof MCP_PERMISSION_LEVELS)[number];

export function isMcpPermissionLevel(
  value: unknown,
): value is McpPermissionLevel {
  return (
    typeof value === "string" &&
    MCP_PERMISSION_LEVELS.includes(value as McpPermissionLevel)
  );
}

export function allowsSavedData(level: McpPermissionLevel): boolean {
  return level !== "no";
}

export function allowsOperations(level: McpPermissionLevel): boolean {
  return level === "write" || level === "full";
}

export type McpPermissionRow = {
  access_level: McpPermissionLevel;
};

export async function getMcpPermission(
  env: Bindings,
  userId: string,
  instanceId: string,
): Promise<McpPermissionLevel | null> {
  const row = await env.DB.prepare(
    `SELECT access_level FROM mcp_instance_permissions
     WHERE user_id=? AND instance_id=? AND revoked_at IS NULL`,
  )
    .bind(userId, instanceId)
    .first<McpPermissionRow>();
  return row?.access_level ?? null;
}

export async function setMcpPermission(
  env: Bindings,
  userId: string,
  instanceId: string,
  accessLevel: McpPermissionLevel,
): Promise<void> {
  await permissionWrite(env, userId, instanceId, accessLevel, {
    sql: "1",
    values: [],
  }).run();
  await fenceInstanceRoomController(
    env,
    instanceId,
    "permission_changed",
    userId,
  );
}

/** Build the same authoritative write for Settings, request consent and OAuth.
 * A batch's preceding decision is the gate; no losing request can write.
 */
export function permissionWrite(
  env: Bindings,
  userId: string,
  instanceId: string,
  level: McpPermissionLevel,
  gate: { sql: string; values: (string | number | null)[] },
) {
  const timestamp = Math.floor(Date.now() / 1000);
  return env.DB.prepare(
    `INSERT INTO mcp_instance_permissions
      (user_id,instance_id,access_level,created_at,updated_at,revoked_at)
     SELECT ?,?,?,?,?,NULL WHERE ${gate.sql}
     ON CONFLICT(user_id,instance_id) DO UPDATE SET
       access_level=excluded.access_level,updated_at=excluded.updated_at,revoked_at=NULL`,
  ).bind(userId, instanceId, level, timestamp, timestamp, ...gate.values);
}

export async function permissionSnapshot(
  env: Bindings,
  userId: string,
  instanceId: string,
) {
  const row = await env.DB.prepare(
    `SELECT access_level,version,revoked_at FROM mcp_instance_permissions WHERE user_id=? AND instance_id=?`,
  )
    .bind(userId, instanceId)
    .first<{
      access_level: McpPermissionLevel;
      version: number;
      revoked_at: number | null;
    }>();
  return {
    access_level:
      row && row.revoked_at === null
        ? row.access_level
        : ("no" as McpPermissionLevel),
    version: row?.version ?? 0,
  };
}

/**
 * The target and catalog are checked inside the transaction, not only during UI
 * load. Who may use the target is the SAME rule as the read side
 * (`instanceDataTarget`): an owner, a direct owner/editor member, and - where the
 * installation installs that deployment policy - a current member of the
 * organization the Instance is shared with. Only the caller's own row is ever
 * written, so sharing never lets one person set another person's permission.
 */
export function permissionFence(
  userId: string,
  instanceId: string,
  version: number,
  schemaId: string,
  catalogRef: string | null,
) {
  // Keep the `?` placeholder order identical to `values` below: the
  // authorization-request fence is evaluated through json_extract() in
  // management_oauth/grants.ts, which rewrites the placeholders in order.
  const organizationMember = organizationInstanceAccessEnabled();
  return {
    sql: `COALESCE((SELECT version FROM mcp_instance_permissions WHERE user_id=? AND instance_id=?),0)=?
      AND EXISTS (SELECT 1 FROM compute_instances i WHERE i.id=? AND i.status='active' AND i.current_schema_id=?
        AND EXISTS (SELECT 1 FROM compute_schemas s WHERE s.id=i.current_schema_id AND s.static_materialization_id IS NOT NULL AND s.state_protocol='ato.materialize.browser@1')
        AND NOT EXISTS (SELECT 1 FROM instance_endpoints e WHERE e.compute_instance_id=i.id)
        AND NOT EXISTS (SELECT 1 FROM compute_schema_process_realizations r WHERE r.compute_schema_id=i.current_schema_id)
        AND (i.owner_user_id=? OR EXISTS (SELECT 1 FROM compute_instance_members m WHERE m.instance_id=i.id AND m.user_id=? AND m.role IN ('owner','editor'))${
          organizationMember
            ? ` OR ${organizationInstanceUseSql("i.id", "?")}`
            : ""
        }))
      AND (SELECT catalog_ref FROM compute_operation_catalogs WHERE schema_id=?) IS ?`,
    values: [
      userId,
      instanceId,
      version,
      instanceId,
      schemaId,
      userId,
      userId,
      ...(organizationMember ? [userId] : []),
      schemaId,
      catalogRef,
    ],
  };
}
