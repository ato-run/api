import type { Bindings } from "../../bindings";
import { createDb } from "../../db";
import { instanceRoleFor, mayUse } from "../compute_instances/members";
import { getComputeInstance } from "../compute_instances/instances";
import {
  connectionContext,
  instanceDataTarget,
  type OperationPrincipal,
} from "../instance_operations/service";
import { OperationError } from "../instance_operations/declaration";
import {
  allowsOperations,
  allowsSavedData,
  getMcpPermission,
} from "../instance_operations/mcp_permissions";
import {
  instanceOwner,
  InstanceAssetError,
  requireInstanceAssets,
  type AssetActor,
} from "./service";

export type AssetAccess = "read" | "write";

/** Surface-independent ownership for Assets only, never saved-data/operations. */
export async function instanceAssetTarget(
  env: Bindings,
  userId: string,
  instanceId: string,
) {
  requireInstanceAssets(env);
  const ownerUserId = await instanceOwner(env, instanceId).catch((error) => {
    if (
      error instanceof InstanceAssetError &&
      error.code === "instance_not_found"
    )
      throw new OperationError("instance_not_found", 404);
    throw error;
  });
  const db = createDb(env.DB);
  if (!mayUse(await instanceRoleFor(db, { instanceId, userId })))
    throw new OperationError("instance_not_found", 404);
  const app = await getComputeInstance(db, {
    instanceId,
    viewerUserId: userId,
    baseHost: env.APP_PROXY_BASE_HOST ?? "",
  });
  if (!app) throw new OperationError("instance_not_found", 404);
  return {
    id: instanceId,
    ownerUserId,
    schema_id: app.schema_id,
    title: app.display_name,
    presentation: {
      compute_id: app.compute_id,
      icon_color: app.icon_color,
      icon_glyph: app.icon_glyph,
      icon_image_path: app.icon_image_path,
      listing_icon_url: app.listing_icon_url,
      created_at: app.created_at,
    },
  };
}

/** Permission CAS for this Asset target. No Operation/Saved Data authority. */
export function assetPermissionFence(
  userId: string,
  instanceId: string,
  version: number,
  schemaId: string,
  catalogRef: string | null,
) {
  return {
    sql: `COALESCE((SELECT version FROM mcp_instance_permissions WHERE user_id=? AND instance_id=?),0)=?
      AND EXISTS (SELECT 1 FROM compute_instances i WHERE i.id=? AND i.status='active' AND i.current_schema_id=?
        AND (i.owner_user_id=? OR EXISTS (SELECT 1 FROM compute_instance_members m WHERE m.instance_id=i.id AND m.user_id=? AND m.role IN ('owner','editor'))))
      AND (SELECT catalog_ref FROM compute_operation_catalogs WHERE schema_id=?) IS ?`,
    values: [
      userId,
      instanceId,
      version,
      instanceId,
      schemaId,
      userId,
      userId,
      schemaId,
      catalogRef,
    ],
  };
}

async function consentDetails(
  env: Bindings,
  userId: string,
  instanceId: string,
  access: AssetAccess,
) {
  let requestable = true;
  try {
    await instanceDataTarget(env, userId, instanceId);
  } catch (error) {
    if (
      !(error instanceof OperationError) ||
      error.code !== "instance_not_found"
    )
      throw error;
    requestable = false;
  }
  return {
    instance_id: instanceId,
    capability: access === "write" ? "operations.invoke" : "saved_data.read",
    asset_capability: access === "write" ? "assets.write" : "assets.read",
    requestable,
    ...(!requestable
      ? {
          settings_url: new URL(
            "/settings",
            env.MANAGED_CLOUD_APP_ORIGIN ?? env.PUBLIC_API_ORIGIN,
          ).toString(),
        }
      : {}),
  };
}

/**
 * Authority for an MCP client on one Instance's Assets.
 *
 * Assets follow the app-level MCP permission chosen in Settings, the same row
 * that governs saved data and operations: `assets.read` is granted by any
 * level that reads saved data, `assets.write` by the levels that may invoke
 * operations. The consent error names the existing capability to request so
 * browser Instances retain request consent; Native Assets use the same levels
 * in account Settings, without implying browser operation support.
 */
export async function assetActorForMcp(
  env: Bindings,
  principal: OperationPrincipal,
  instanceId: string,
  access: AssetAccess,
): Promise<AssetActor> {
  requireInstanceAssets(env);
  const target = await instanceAssetTarget(env, principal.userId, instanceId);
  if (!principal.connectionId)
    throw new OperationError(
      "instance_consent_required",
      403,
      await consentDetails(env, principal.userId, instanceId, access),
    );
  await connectionContext(env, principal.userId, principal.connectionId);
  const level = await getMcpPermission(env, principal.userId, instanceId);
  const allowed =
    level !== null &&
    (access === "write" ? allowsOperations(level) : allowsSavedData(level));
  if (!allowed)
    throw new OperationError(
      "instance_consent_required",
      403,
      await consentDetails(env, principal.userId, instanceId, access),
    );
  return {
    instanceId,
    ownerUserId: target.ownerUserId,
    actorId: `actor:mcp:${principal.userId}:${instanceId}`,
    canWrite: access === "write",
  };
}
