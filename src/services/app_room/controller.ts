import type { Bindings } from "../../bindings";
import { envFlagOn } from "../env_flags";
import { permissionSnapshot } from "../instance_operations/mcp_permissions";
import type { RoomControllerAuthority } from "./controller_state";

export function roomControllerEnabled(
  env: Bindings,
  instanceId: string,
): boolean {
  return (
    envFlagOn(env.APP_ROOM_CONTROLLER_ENABLED) &&
    envFlagOn(env.APP_ROOM_ENABLED) &&
    (env.APP_ROOM_CONTROLLER_INSTANCE_IDS ?? "")
      .split(/[\s,]+/)
      .includes(instanceId)
  );
}

/** Same Activity/Actor/Session tables and account × Instance AI permission ceiling. */
export async function roomControllerAuthorityIsLive(
  env: Bindings,
  a: RoomControllerAuthority,
  mutation = true,
): Promise<boolean> {
  if (!roomControllerEnabled(env, a.instanceId) || Date.now() >= a.expiresAt)
    return false;
  const permission = await permissionSnapshot(env, a.ownerId, a.instanceId);
  if (
    !["write", "full"].includes(permission.access_level) ||
    permission.version !== a.permissionVersion
  )
    return false;
  const live = await env.DB.prepare(
    `SELECT 1 AS ok
    FROM activity_controller_sessions s
    JOIN activity_controller_bindings cb ON cb.id=s.binding_id
    JOIN activity_actors a ON a.id=s.actor_id
    JOIN activities activity ON activity.id=s.activity_id
    JOIN instance_activity_bindings b ON b.activity_id=activity.id
    JOIN compute_instances i ON i.id=b.instance_id
    WHERE s.id=?1 AND s.actor_id=?2 AND s.epoch=?3 AND a.controller_epoch=?3
      AND s.activity_id=?11 AND a.activity_id=s.activity_id
      AND cb.activity_id=s.activity_id AND cb.actor_id=s.actor_id
      AND s.status='active' AND cb.revoked_at IS NULL AND cb.expires_at > ?4
      AND s.expires_at > ?4 AND a.status IN ('active','paused')
      AND (?5=0 OR a.status='active') AND a.parent_actor_id IS NOT NULL
      AND a.current_run_id=?6 AND s.actor_run_id=?6
      AND json_extract(a.grant_json,'$.observe')=1
      AND json_extract(a.grant_json,'$.interact')=1
      AND activity.status IN ('waiting','live') AND activity.owner_kind='user'
      AND activity.owner_principal_id=?7 AND cb.issued_by_owner_principal=?7
      AND i.id=?8 AND i.owner_user_id=?7 AND i.status='active'
      AND i.current_schema_id=?9 AND b.schema_id=?9 AND b.application_run_id=?10
      AND EXISTS (SELECT 1 FROM activity_composition_connections c
        JOIN activity_composition_members source ON source.node_id=c.from_node_id AND source.activity_id=c.activity_id
        JOIN activity_composition_members target ON target.node_id=c.to_node_id AND target.activity_id=c.activity_id
        WHERE c.activity_id=activity.id AND c.removed_at IS NULL
          AND source.actor_id=a.id AND source.status='active' AND target.status='active'
          AND target.run_id=b.application_run_id AND c.protocol_id='ato.app-room.operations@1')
      AND EXISTS (SELECT 1 FROM activity_composition_connections c
        JOIN activity_composition_members source ON source.node_id=c.from_node_id AND source.activity_id=c.activity_id
        JOIN activity_composition_members target ON target.node_id=c.to_node_id AND target.activity_id=c.activity_id
        WHERE c.activity_id=activity.id AND c.removed_at IS NULL
          AND target.actor_id=a.id AND source.status='active' AND target.status='active'
          AND source.run_id=b.application_run_id AND c.protocol_id='ato.app-room.observation@1')`,
  )
    .bind(
      a.sessionId,
      a.actorId,
      a.sessionEpoch,
      new Date().toISOString(),
      mutation ? 1 : 0,
      a.actorRunId,
      a.ownerId,
      a.instanceId,
      a.schemaId,
      a.applicationRunId,
      a.activityId,
    )
    .first();
  return live !== null;
}

/** Awaited by the existing lifecycle before its completion ACK. */
export async function fenceRoomController(
  env: Bindings,
  actorId: string,
  reason: string,
): Promise<void> {
  if (!env.APP_ROOM || !envFlagOn(env.APP_ROOM_CONTROLLER_ENABLED)) return;
  const row = await env.DB.prepare(
    `SELECT b.instance_id FROM instance_activity_bindings b
    JOIN activity_actors a ON a.activity_id=b.activity_id WHERE a.id=?`,
  )
    .bind(actorId)
    .first<{ instance_id: string }>();
  if (!row || !roomControllerEnabled(env, row.instance_id)) return;
  const response = await env.APP_ROOM.get(
    env.APP_ROOM.idFromName(row.instance_id),
  ).fetch("https://app-room/control/controller-fence", {
    method: "POST",
    headers: {
      "x-app-room-internal": "controller-fence",
      "content-type": "application/json",
    },
    body: JSON.stringify({ actor_id: actorId, reason }),
  });
  if (!response.ok) throw new Error("app_room_fence_unconfirmed");
}

export async function fenceInstanceRoomController(
  env: Bindings,
  instanceId: string,
  reason: string,
  principalId?: string,
): Promise<void> {
  if (!env.APP_ROOM || !roomControllerEnabled(env, instanceId)) return;
  const response = await env.APP_ROOM.get(
    env.APP_ROOM.idFromName(instanceId),
  ).fetch("https://app-room/control/controller-fence", {
    method: "POST",
    headers: {
      "x-app-room-internal": "controller-fence",
      "content-type": "application/json",
    },
    body: JSON.stringify({ reason, principal_id: principalId }),
  });
  if (!response.ok) throw new Error("app_room_fence_unconfirmed");
}
