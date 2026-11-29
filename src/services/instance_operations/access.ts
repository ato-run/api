import { fenceInstanceRoomController } from "../app_room/controller";
import { envFlagOn } from "../env_flags";
import { ulid } from "ulid";
import type { Bindings } from "../../bindings";
import { createDb } from "../../db";
import { now, random } from "../management_oauth/core";
import { listComputeInstances } from "../compute_instances/instances";
import {
  connectionContext,
  instanceCatalog,
  instanceDataTarget,
  requireOperations,
  type OperationPrincipal,
} from "./service";
import { OperationError } from "./declaration";
import {
  isMcpPermissionLevel,
  permissionSnapshot,
  permissionWrite,
  permissionFence,
  type McpPermissionLevel,
} from "./mcp_permissions";

import {
  instanceAssetTarget,
  assetPermissionFence,
} from "../instance_assets/access";
import { isInstanceAssetsEnabled } from "../instance_assets/service";

export const INSTANCE_CAPABILITIES = [
  "saved_data.read",
  "operations.observe",
  "operations.invoke",
] as const;
export type InstanceCapability = (typeof INSTANCE_CAPABILITIES)[number];

type AccessRequestRow = {
  id: string;
  user_id: string;
  client_id: string;
  connection_id: string | null;
  instance_id: string;
  capabilities_json: string;
  catalog_ref: string | null;
  created_at: number;
  expires_at: number;
  decision: "approved" | "denied" | null;
  client_name: string;
};

const invalidRequest = () =>
  new OperationError("instance_access_request_unavailable", 404);

function parseCapabilities(raw: string): InstanceCapability[] {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    throw invalidRequest();
  }
  if (
    !Array.isArray(value) ||
    !value.length ||
    value.some(
      (item) =>
        typeof item !== "string" ||
        !INSTANCE_CAPABILITIES.includes(item as InstanceCapability),
    )
  )
    throw invalidRequest();
  return [...new Set(value)] as InstanceCapability[];
}

export async function createInstanceAccessRequest(
  env: Bindings,
  principal: OperationPrincipal,
  instanceId: string,
  capabilities: InstanceCapability[],
  _destination: "consent" | "settings" = "consent",
) {
  if (!principal.connectionId || !principal.clientId)
    throw new OperationError("connection_not_found", 404);
  const unique = [...new Set(capabilities)];
  if (
    !unique.length ||
    unique.some((capability) => !INSTANCE_CAPABILITIES.includes(capability))
  )
    throw new OperationError("invalid_instance_capability");
  if (unique.some((capability) => capability.startsWith("operations.")))
    requireOperations(env);
  const connection = await connectionContext(
    env,
    principal.userId,
    principal.connectionId,
  );
  const instance = await instanceDataTarget(env, principal.userId, instanceId);
  let catalogRef: string | null = null;
  if (unique.some((capability) => capability.startsWith("operations.")))
    catalogRef = (await instanceCatalog(env, principal.userId, instanceId))
      .catalog_ref;
  const id = "iar_" + ulid();
  const expiresAt = Math.min(now() + 600, connection.expires_at);
  await env.DB.prepare(
    `INSERT INTO instance_access_requests
      (id,user_id,client_id,connection_id,instance_id,capabilities_json,catalog_ref,created_at,expires_at)
     VALUES (?,?,?,?,?,?,?,?,?)`,
  )
    .bind(
      id,
      principal.userId,
      principal.clientId,
      principal.connectionId,
      instanceId,
      JSON.stringify(unique),
      catalogRef,
      now(),
      expiresAt,
    )
    .run();
  return {
    request_id: id,
    instance_id: instance.id,
    title: instance.title,
    capabilities: unique,
    consent_url: new URL(
      `/instance-consent?request_id=${encodeURIComponent(id)}`,
      env.MANAGED_CLOUD_APP_ORIGIN ?? env.PUBLIC_API_ORIGIN,
    ).toString(),
    expires_at: expiresAt,
  };
}

export async function getMcpInstancePermission(
  env: Bindings,
  userId: string,
  instanceId: string,
) {
  let instance;
  let savedDataSupported = true;
  try {
    instance = await instanceDataTarget(env, userId, instanceId);
  } catch (error) {
    if (
      !(error instanceof OperationError) ||
      error.code !== "instance_not_found" ||
      !isInstanceAssetsEnabled(env)
    )
      throw error;
    instance = await instanceAssetTarget(env, userId, instanceId);
    savedDataSupported = false;
  }
  const snapshot = await permissionSnapshot(env, userId, instanceId);
  const row = await env.DB.prepare(
    "SELECT catalog_ref,catalog_json FROM compute_operation_catalogs WHERE schema_id=?",
  )
    .bind(instance.schema_id)
    .first<{ catalog_ref: string; catalog_json: string }>();
  const catalog = row
    ? (JSON.parse(row.catalog_json) as import("./catalog").Catalog)
    : null;
  const enabled = envFlagOn(env.INSTANCE_OPERATION_BRIDGE_ENABLED);
  return {
    instance_id: instance.id,
    title: instance.title,
    schema_id: instance.schema_id,
    presentation: instance.presentation,
    ...snapshot,
    catalog_ref: row?.catalog_ref ?? null,
    saved_data_supported: savedDataSupported,
    assets_supported: isInstanceAssetsEnabled(env),
    operations_supported: savedDataSupported && enabled && catalog !== null,
    operations: (savedDataSupported ? (catalog?.operations ?? []) : [])
      .filter((op) => op.expose.mcp)
      .map((op) => ({
        id: op.id,
        title: op.title,
        description: op.description,
        state_access: op.state.access,
      })),
  };
}

export function suggestedMcpLevel(
  capabilities: InstanceCapability[],
  current: McpPermissionLevel,
): McpPermissionLevel {
  if (current === "full" || capabilities.includes("operations.observe"))
    return "full";
  if (current === "write" || capabilities.includes("operations.invoke"))
    return "write";
  return "read";
}

async function readAccessRequest(
  env: Bindings,
  userId: string,
  requestId: string,
) {
  const request = await env.DB.prepare(
    `SELECT r.*,cl.name AS client_name FROM instance_access_requests r
     JOIN mcp_oauth_clients cl ON cl.id=r.client_id WHERE r.id=? AND r.user_id=?`,
  )
    .bind(requestId, userId)
    .first<AccessRequestRow>();
  if (!request) throw invalidRequest();
  return request;
}

export async function instanceAccessRequestStatus(
  env: Bindings,
  userId: string,
  requestId: string,
  connectionId?: string,
) {
  const request = await readAccessRequest(env, userId, requestId);
  if (connectionId && connectionId !== request.connection_id)
    throw invalidRequest();
  return {
    request_id: request.id,
    status:
      request.decision ?? (request.expires_at <= now() ? "expired" : "pending"),
    expires_at: request.expires_at,
  };
}

export async function instanceAccessRequestContext(
  env: Bindings,
  userId: string,
  requestId: string,
) {
  const request = await readAccessRequest(env, userId, requestId);
  const status =
    request.decision ?? (request.expires_at <= now() ? "expired" : "pending");
  if (status !== "pending")
    return { request_id: requestId, status, expires_at: request.expires_at };
  if (!request.connection_id) throw invalidRequest();
  await connectionContext(env, userId, request.connection_id);
  const permission = await getMcpInstancePermission(
    env,
    userId,
    request.instance_id,
  );
  const capabilities = parseCapabilities(request.capabilities_json);
  return {
    request_id: request.id,
    status,
    instance_id: request.instance_id,
    title: permission.title,
    client_name: request.client_name,
    capabilities,
    catalog_ref: request.catalog_ref,
    expires_at: request.expires_at,
    permission,
    suggested_access_level: suggestedMcpLevel(
      capabilities,
      permission.access_level,
    ),
  };
}

export async function decideInstanceAccessRequest(
  env: Bindings,
  userId: string,
  requestId: string,
  approve: boolean,
  selection?: {
    access_level: McpPermissionLevel;
    expected_version: number;
    expected_catalog_ref: string | null;
  },
) {
  const request = await readAccessRequest(env, userId, requestId);
  // A repeated decision reports status and never re-applies a permission.
  if (request.decision)
    return { request_id: requestId, status: request.decision };
  if (request.expires_at <= now() || !request.connection_id)
    throw invalidRequest();
  await connectionContext(env, userId, request.connection_id);
  const capabilities = parseCapabilities(request.capabilities_json);
  if (
    approve &&
    capabilities.some((capability) => capability.startsWith("operations."))
  )
    requireOperations(env);
  const permission = await getMcpInstancePermission(
    env,
    userId,
    request.instance_id,
  );
  const level =
    selection?.access_level ??
    suggestedMcpLevel(capabilities, permission.access_level);
  if (
    approve &&
    (!isMcpPermissionLevel(level) ||
      (capabilities.includes("saved_data.read") && level === "no") ||
      (capabilities.includes("operations.invoke") &&
        !["write", "full"].includes(level)) ||
      (capabilities.includes("operations.observe") && level !== "full"))
  )
    throw new OperationError("insufficient_mcp_permission", 400);
  if (
    approve &&
    capabilities.some((c) => c.startsWith("operations.")) &&
    (!permission.operations_supported ||
      request.catalog_ref !== permission.catalog_ref)
  )
    throw new OperationError("operation_catalog_changed", 409);
  const fence = permissionFence(
    userId,
    request.instance_id,
    selection?.expected_version ?? permission.version,
    permission.schema_id,
    selection ? selection.expected_catalog_ref : permission.catalog_ref,
  );
  const decisionId = random();
  const t = now();
  const statements = [
    env.DB.prepare(
      `UPDATE instance_access_requests SET decision=?,decided_at=?,decision_id=?
     WHERE id=? AND user_id=? AND decision IS NULL AND expires_at>?
     AND EXISTS (SELECT 1 FROM mcp_oauth_connections WHERE id=? AND user_id=? AND revoked_at IS NULL AND expires_at>?)
     ${approve ? `AND ${fence.sql}` : ""}`,
    ).bind(
      approve ? "approved" : "denied",
      t,
      decisionId,
      requestId,
      userId,
      t,
      request.connection_id,
      userId,
      t,
      ...(approve ? fence.values : []),
    ),
  ];
  if (approve)
    statements.push(
      permissionWrite(env, userId, request.instance_id, level, {
        sql: "EXISTS (SELECT 1 FROM instance_access_requests WHERE id=? AND decision_id=?)",
        values: [requestId, decisionId],
      }),
    );
  const result = await env.DB.batch(statements);
  if (!result[0].meta.changes)
    throw new OperationError("mcp_permission_conflict", 409);
  if (approve)
    await fenceInstanceRoomController(
      env,
      request.instance_id,
      "permission_changed",
      userId,
    );
  return { status: approve ? "approved" : "denied", request_id: requestId };
}

async function listEligibleMcpInstanceDataAccess(
  env: Bindings,
  userId: string,
) {
  const rows = await env.DB.prepare(
    `SELECT i.id AS instance_id,co.display_name AS title,
       COALESCE(p.access_level,'no') AS access_level,
       EXISTS (SELECT 1 FROM compute_operation_catalogs cat WHERE cat.schema_id=i.current_schema_id) AS has_catalog
     FROM compute_instances i
     JOIN computes co ON co.id=i.compute_id
     JOIN compute_schemas s ON s.id=i.current_schema_id
       AND s.static_materialization_id IS NOT NULL
       AND s.state_protocol='ato.materialize.browser@1'
     LEFT JOIN mcp_instance_permissions p
       ON p.user_id=? AND p.instance_id=i.id AND p.revoked_at IS NULL
     WHERE i.owner_user_id=? AND i.status='active'
       AND NOT EXISTS (SELECT 1 FROM instance_endpoints e WHERE e.compute_instance_id=i.id)
       AND NOT EXISTS (
         SELECT 1 FROM compute_schema_process_realizations p
         WHERE p.compute_schema_id=i.current_schema_id
       )
     ORDER BY co.display_name COLLATE NOCASE, i.id`,
  )
    .bind(userId, userId)
    .all<{
      instance_id: string;
      title: string;
      access_level: McpPermissionLevel;
      has_catalog: number;
    }>();
  const fallbackInstances = (rows.results ?? []).map((row) => ({
    ...row,
    saved_data_supported: true,
  }));
  if (isInstanceAssetsEnabled(env)) {
    const assetRows = await env.DB.prepare(
      `SELECT i.id AS instance_id, co.display_name AS title, COALESCE(p.access_level,'no') AS access_level
       FROM compute_instances i JOIN computes co ON co.id=i.compute_id
       JOIN compute_schemas s ON s.id=i.current_schema_id
       LEFT JOIN mcp_instance_permissions p ON p.user_id=? AND p.instance_id=i.id AND p.revoked_at IS NULL
       WHERE i.owner_user_id=? AND i.status='active'`,
    )
      .bind(userId, userId)
      .all<{
        instance_id: string;
        title: string;
        access_level: McpPermissionLevel;
      }>();
    const known = new Set(fallbackInstances.map((row) => row.instance_id));
    for (const row of assetRows.results ?? [])
      if (!known.has(row.instance_id))
        fallbackInstances.push({
          ...row,
          has_catalog: 0,
          saved_data_supported: false,
        });
  }
  const appViews = fallbackInstances.length
    ? await listComputeInstances(createDb(env.DB), {
        ownerUserId: userId,
        baseHost: env.APP_PROXY_BASE_HOST ?? "",
      })
    : [];
  const appTitles = new Map(
    appViews.map((instance) => [instance.instance_id, instance]),
  );
  const instances = fallbackInstances.map((row) => ({
    instance_id: row.instance_id,
    // Keep the same title resolution as App Detail: personalization, listing,
    // schema/app info, then the Compute's legacy default name.
    title: appTitles.get(row.instance_id)?.display_name ?? row.title,
    created_at: appTitles.get(row.instance_id)?.created_at ?? null,
    access_level: row.access_level,
    saved_data_supported: row.saved_data_supported,
    assets_supported: isInstanceAssetsEnabled(env),
    operations_supported:
      row.saved_data_supported &&
      envFlagOn(env.INSTANCE_OPERATION_BRIDGE_ENABLED) &&
      !!row.has_catalog,
    // Kept for older clients while the Settings API migrates to levels.
    saved_data_read: row.saved_data_supported && row.access_level !== "no",
  }));
  instances.sort(
    (a, b) =>
      a.title.localeCompare(b.title, undefined, { sensitivity: "base" }) ||
      a.instance_id.localeCompare(b.instance_id),
  );
  return instances;
}

/** Account-level MCP saved-data settings, independent of any connection. */
export async function listMcpInstanceDataAccess(env: Bindings, userId: string) {
  return { instances: await listEligibleMcpInstanceDataAccess(env, userId) };
}

/**
 * Compatibility response for the old connection-scoped Settings endpoint.
 * The connection is still validated, but the saved-data decision itself is
 * now account-level and therefore shared by every authenticated MCP client.
 */
export async function listInstanceDataAccess(
  env: Bindings,
  userId: string,
  connectionId: string,
) {
  const connection = await connectionContext(env, userId, connectionId);
  return {
    connection_id: connectionId,
    client_name: connection.client_name,
    instances: (await listMcpInstanceDataAccess(env, userId)).instances,
  };
}

export async function setMcpInstanceDataAccess(
  env: Bindings,
  userId: string,
  instanceId: string,
  enabled: boolean,
) {
  return setMcpInstancePermission(
    env,
    userId,
    instanceId,
    enabled ? "read" : "no",
  );
}

export async function setMcpInstancePermission(
  env: Bindings,
  userId: string,
  instanceId: string,
  accessLevel: McpPermissionLevel,
  expectedVersion?: number,
  expectedCatalogRef?: string | null,
) {
  if (!isMcpPermissionLevel(accessLevel))
    throw new OperationError("invalid_mcp_permission_level", 400);
  const permission = await getMcpInstancePermission(env, userId, instanceId);
  const result = await permissionWrite(
    env,
    userId,
    instanceId,
    accessLevel,
    (permission.saved_data_supported ? permissionFence : assetPermissionFence)(
      userId,
      instanceId,
      expectedVersion ?? permission.version,
      permission.schema_id,
      expectedCatalogRef === undefined
        ? permission.catalog_ref
        : expectedCatalogRef,
    ),
  ).run();
  if (!result.meta.changes)
    throw new OperationError("mcp_permission_conflict", 409);
  await fenceInstanceRoomController(
    env,
    instanceId,
    "permission_changed",
    userId,
  );
  return {
    instance_id: instanceId,
    access_level: accessLevel,
    saved_data_read: permission.saved_data_supported && accessLevel !== "no",
    version: (expectedVersion ?? permission.version) + 1,
  };
}

/** Compatibility wrapper for callers that still pass a connection ID. */
export async function setInstanceDataAccess(
  env: Bindings,
  userId: string,
  connectionId: string,
  instanceId: string,
  enabled: boolean,
) {
  await connectionContext(env, userId, connectionId);
  return setMcpInstanceDataAccess(env, userId, instanceId, enabled);
}
