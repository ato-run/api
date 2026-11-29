/**
 * First-run Resource creation.
 *
 * A TODO app that has never been used must get exactly one independent
 * Resource, and only an EMPTY board: seeding sample tasks would be the platform
 * inventing application data. The call is idempotent — an existing binding wins,
 * a pending migration wins over creating a second Resource, and a legacy board
 * that has not been migrated is reported instead of being silently copied.
 */
import { connectDataPort, dataRequirements } from "./bindings";
import {
  DataResourceError,
  type ResourceActor,
} from "./contract";
import { readResourceDocument } from "./documents";
import { createResource } from "./repository";
import {
  loadLegacyBoard,
  TODO_BOARD_PROTOCOL,
} from "./browser_state_migration";

export type FirstRunResult =
  | {
      status: "existing";
      resource_id: string;
      revision: number;
      binding_id: string;
    }
  | {
      status: "migration_pending";
      migration_id: string;
      resource_id: string;
      migration_status: "prepared" | "cutover";
    }
  | {
      status: "migration_required";
      state_revision: number;
      board_digest: string;
    }
  | {
      status: "created";
      resource_id: string;
      revision: number;
      binding_id: string;
    };

export async function ensureFirstRunResource(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  input: { port: string; display_name?: string },
): Promise<FirstRunResult> {
  const instance = await db
    .prepare(
      "SELECT id,current_schema_id FROM compute_instances WHERE id=? AND owner_user_id=? AND status='active'",
    )
    .bind(instanceId, actor.userId)
    .first<{ id: string; current_schema_id: string }>();
  if (!instance) throw new DataResourceError("instance_not_found", 404);

  const binding = await db
    .prepare(
      "SELECT id,resource_id FROM instance_data_bindings WHERE instance_id=? AND port_name=? AND status='active' AND (scope='instance' OR user_id=?)",
    )
    .bind(instanceId, input.port, actor.userId)
    .first<{ id: string; resource_id: string }>();
  if (binding) {
    const snapshot = await readResourceDocument(db, {
      ...actor,
      kind: "resource",
      resourceId: binding.resource_id,
    });
    return {
      status: "existing",
      resource_id: binding.resource_id,
      revision: snapshot.revision,
      binding_id: binding.id,
    };
  }

  const migration = await db
    .prepare(
      "SELECT id,resource_id,status FROM instance_data_migrations WHERE instance_id=? AND status IN ('prepared','cutover')",
    )
    .bind(instanceId)
    .first<{
      id: string;
      resource_id: string;
      status: "prepared" | "cutover";
    }>();
  if (migration)
    return {
      status: "migration_pending",
      migration_id: migration.id,
      resource_id: migration.resource_id,
      migration_status: migration.status,
    };

  let legacy: Awaited<ReturnType<typeof loadLegacyBoard>> | null = null;
  try {
    legacy = await loadLegacyBoard(db, instanceId);
  } catch (error) {
    if (
      !(error instanceof DataResourceError) ||
      error.code !== "browser_state_not_found"
    )
      throw error;
  }
  if (legacy?.board && legacy.digest)
    return {
      status: "migration_required",
      state_revision: legacy.row.revision,
      board_digest: legacy.digest,
    };

  // Empty document: the app's own handler decides what an empty board means.
  const created = await createResource(db, actor, {
    displayName: input.display_name ?? "TODO board",
    protocol: TODO_BOARD_PROTOCOL,
    document: {},
  });
  await connectDataPort(db, actor, instanceId, input.port, {
    resource_id: created.resource_id,
    schema_id: instance.current_schema_id,
    access: "read_write",
    expected_epoch: created.access.resource_epoch,
  });
  const bound = await db
    .prepare(
      "SELECT id FROM instance_data_bindings WHERE instance_id=? AND port_name=? AND resource_id=? AND status='active'",
    )
    .bind(instanceId, input.port, created.resource_id)
    .first<{ id: string }>();
  if (!bound) throw new DataResourceError("data_binding_conflict", 409);
  return {
    status: "created",
    resource_id: created.resource_id,
    revision: created.revision,
    binding_id: bound.id,
  };
}

/** Connect the member's own Personal board; never copy the owner's document. */
export async function ensureWorkspacePersonal(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
) {
  const slot = "tasks";
  const current = await dataRequirements(db, actor, instanceId);
  const tasks = current.requirements.find(p => p.port_name === slot);
  if (tasks?.scope !== "user" || tasks.protocol_ref !== TODO_BOARD_PROTOCOL ||
      tasks.max_access !== "read_write")
    throw new DataResourceError("not_found", 404);
  if (tasks.binding) return;
  let target = await db.prepare(`
    SELECT r.id AS resource_id,r.access_epoch
    FROM data_resources r
    WHERE r.owner_kind='user' AND r.owner_id=?1 AND r.status='active' AND r.protocol_ref=?4
      AND (EXISTS (SELECT 1 FROM data_personal_slots s WHERE s.instance_id=?2
        AND s.user_id=?1 AND s.slot=?3 AND s.resource_id=r.id)
        OR EXISTS (SELECT 1 FROM instance_data_bindings b WHERE b.instance_id=?2
          AND b.user_id=?1 AND b.port_name=?3 AND b.scope='user' AND b.resource_id=r.id))
    ORDER BY (SELECT MAX(b.rowid) FROM instance_data_bindings b WHERE b.instance_id=?2
      AND b.user_id=?1 AND b.port_name=?3 AND b.resource_id=r.id) DESC,
      EXISTS (SELECT 1 FROM data_personal_slots s WHERE s.instance_id=?2
        AND s.user_id=?1 AND s.slot=?3 AND s.resource_id=r.id) DESC, r.id
    LIMIT 1`)
    .bind(actor.userId, instanceId, slot, TODO_BOARD_PROTOCOL)
    .first<{ resource_id: string; access_epoch: number }>();
  if (!target) {
    const resource = await createResource(db, actor, {
      displayName: "Personal",
      protocol: TODO_BOARD_PROTOCOL,
      personal: { instanceId, schemaId: current.schema_id, slot },
    });
    target = { resource_id: resource.resource_id, access_epoch: resource.access.resource_epoch };
  }
  try {
    await connectDataPort(db, actor, instanceId, slot, {
      resource_id: target.resource_id,
      schema_id: current.schema_id,
      access: "read_write",
      expected_epoch: target.access_epoch,
    });
  } catch (error) {
    if (!(error instanceof DataResourceError) || error.status !== 409 ||
      !(await dataRequirements(db, actor, instanceId)).requirements
        .some(port => port.port_name === slot && port.binding))
      throw error;
  }
}
