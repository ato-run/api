import { z } from "zod";
import { authenticatedActorSql, instanceUseSql } from "./authorize";
import { connectDataPort, dataRequirements } from "./bindings";
import {
  DataResourceError,
  recordId,
  slotName,
  type ResourceActor,
} from "./contract";

export const connectRequestInput = z
  .object({ port: z.string().trim().min(1).max(64) })
  .strict();

export const approveConnectRequestInput = z
  .object({
    resource_id: z.string().min(1).max(200),
    access: z.enum(["read", "read_write"]),
    audience_confirmation: z.literal("SHARE_WITH_INSTANCE").optional(),
  })
  .strict();

async function instanceTarget(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
) {
  const auth = authenticatedActorSql(actor);
  const target = await db
    .prepare(
      `WITH inputs AS(SELECT ?3) SELECT i.current_schema_id AS schema_id
       FROM compute_instances i
       WHERE i.id=?5 AND ${auth.sql} AND ${instanceUseSql("i.id", "?1")}`,
    )
    .bind(...auth.params, instanceId)
    .first<{ schema_id: string }>();
  if (!target) throw new DataResourceError("data_instance_unavailable", 404);
  return target.schema_id;
}

async function activeBinding(
  db: D1Database,
  instanceId: string,
  userId: string,
  port: string,
) {
  return db
    .prepare(
      `SELECT id FROM instance_data_bindings
       WHERE instance_id=? AND port_name=? AND status='active'
         AND (scope='instance' OR user_id=?)
       LIMIT 1`,
    )
    .bind(instanceId, port, userId)
    .first<{ id: string }>();
}

/**
 * The App asks for a Port to be connected. The request carries no Resource
 * choice: a first-party surface owns candidate selection and consent.
 */
export async function createConnectRequest(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  input: z.infer<typeof connectRequestInput>,
) {
  const port = slotName.parse(input.port);
  const schemaId = await instanceTarget(db, actor, instanceId);
  const declared = await db
    .prepare(
      "SELECT 1 AS ok FROM compute_schema_data_ports WHERE schema_id=? AND port_name=?",
    )
    .bind(schemaId, port)
    .first<{ ok: number }>();
  if (!declared) throw new DataResourceError("data_port_not_declared", 404);
  if (await activeBinding(db, instanceId, actor.userId, port))
    throw new DataResourceError("data_binding_exists", 409);
  const pending = await db
    .prepare(
      `SELECT id FROM data_connection_requests
       WHERE instance_id=? AND user_id=? AND port_name=? AND status='pending'`,
    )
    .bind(instanceId, actor.userId, port)
    .first<{ id: string }>();
  if (pending)
    return {
      request_id: pending.id,
      status: "pending" as const,
      port_name: port,
    };
  const id = recordId("dcreq");
  const inserted = await db
    .prepare(
      `INSERT INTO data_connection_requests
       (id, instance_id, schema_id, user_id, port_name)
       VALUES (?,?,?,?,?)
       ON CONFLICT(instance_id, user_id, port_name) WHERE status='pending' DO NOTHING
       RETURNING id`,
    )
    .bind(id, instanceId, schemaId, actor.userId, port)
    .first<{ id: string }>();
  if (inserted)
    return {
      request_id: inserted.id,
      status: "pending" as const,
      port_name: port,
    };
  const existing = await db
    .prepare(
      `SELECT id FROM data_connection_requests
     WHERE instance_id=? AND user_id=? AND port_name=? AND status='pending'`,
    )
    .bind(instanceId, actor.userId, port)
    .first<{ id: string }>();
  if (!existing)
    throw new DataResourceError("data_connect_request_resolved", 409);
  return {
    request_id: existing.id,
    status: "pending" as const,
    port_name: port,
  };
}

export async function readConnectRequest(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  requestId: string,
) {
  const auth = authenticatedActorSql(actor);
  const row = await db
    .prepare(
      `WITH inputs AS(SELECT ?3)
       SELECT r.id AS request_id, r.port_name, r.status, r.resource_id, r.error
       FROM data_connection_requests r
       JOIN compute_instances i ON i.id=r.instance_id
       WHERE r.id=?6 AND r.instance_id=?5 AND r.user_id=?7 AND ${auth.sql}
         AND ${instanceUseSql("i.id", "?1")}`,
    )
    .bind(...auth.params, instanceId, requestId, actor.userId)
    .first<{
      request_id: string;
      port_name: string;
      status: string;
      resource_id: string | null;
      error: string | null;
    }>();
  if (!row) throw new DataResourceError("data_connect_request_not_found", 404);
  return row;
}

export async function listConnectRequests(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
) {
  await instanceTarget(db, actor, instanceId);
  const rows = await db
    .prepare(
      `SELECT id AS request_id, port_name, status, resource_id, created_at
       FROM data_connection_requests
       WHERE instance_id=? AND user_id=? AND status='pending'
       ORDER BY created_at`,
    )
    .bind(instanceId, actor.userId)
    .all<{
      request_id: string;
      port_name: string;
      status: string;
      resource_id: string | null;
      created_at: string;
    }>();
  return { requests: rows.results };
}

/** Every pending request for this user, for the first-party settings surface. */
export async function listAllConnectRequests(
  db: D1Database,
  actor: ResourceActor,
) {
  const auth = authenticatedActorSql(actor);
  const rows = await db
    .prepare(
      `WITH inputs AS(SELECT ?3)
       SELECT r.id AS request_id, r.instance_id, r.port_name, r.created_at,
              c.display_name AS app_name
       FROM data_connection_requests r
       JOIN compute_instances i ON i.id=r.instance_id
       LEFT JOIN computes c ON c.id=i.compute_id
       WHERE r.user_id=?5 AND r.status='pending' AND i.status='active'
         AND ${auth.sql} AND ${instanceUseSql("i.id", "?1")}
       ORDER BY r.created_at`,
    )
    .bind(...auth.params, actor.userId)
    .all<{
      request_id: string;
      instance_id: string;
      port_name: string;
      created_at: string;
      app_name: string | null;
    }>();
  return { requests: rows.results };
}

/** First-party approval: choose the Resource and create the Binding. */
export async function approveConnectRequest(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  requestId: string,
  input: z.infer<typeof approveConnectRequestInput>,
) {
  if (actor.connectionId)
    throw new DataResourceError("first_party_consent_required", 403);
  const request = await readConnectRequest(db, actor, instanceId, requestId);
  if (request.status !== "pending")
    throw new DataResourceError("data_connect_request_resolved", 409);
  const schemaId = await instanceTarget(db, actor, instanceId);
  const resource = await db
    .prepare(
      "SELECT id, access_epoch FROM data_resources WHERE id=? AND status='active'",
    )
    .bind(input.resource_id)
    .first<{ id: string; access_epoch: number }>();
  if (!resource) throw new DataResourceError("data_resource_unavailable", 404);
  try {
    await connectDataPort(
      db,
      actor,
      instanceId,
      request.port_name,
      {
        resource_id: resource.id,
        schema_id: schemaId,
        access: input.access,
        expected_epoch: resource.access_epoch,
        ...(input.audience_confirmation
          ? { audience_confirmation: input.audience_confirmation }
          : {}),
      },
      { connectRequestId: requestId },
    );
  } catch (error) {
    const code =
      error instanceof DataResourceError ? error.code : "data_connect_failed";
    await db
      .prepare(
        `UPDATE data_connection_requests
         SET status='pending', error=?
         WHERE id=? AND status='pending'`,
      )
      .bind(code, requestId)
      .run();
    throw error;
  }
  return {
    request_id: requestId,
    status: "approved" as const,
    requirements: await dataRequirements(db, actor, instanceId),
  };
}

export async function denyConnectRequest(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  requestId: string,
) {
  const request = await readConnectRequest(db, actor, instanceId, requestId);
  if (request.status !== "pending")
    throw new DataResourceError("data_connect_request_resolved", 409);
  const denied = await db
    .prepare(
      `UPDATE data_connection_requests
       SET status='denied', resolved_at=datetime('now')
       WHERE id=? AND status='pending' RETURNING id`,
    )
    .bind(requestId)
    .first<{ id: string }>();
  if (!denied)
    throw new DataResourceError("data_connect_request_resolved", 409);
  return { request_id: requestId, status: "denied" as const };
}
