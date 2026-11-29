import { and, eq } from "drizzle-orm";
import { ulid } from "ulid";

import type { Database } from "../../db";
import { instanceStateVolumeOperations } from "../../db/schema";
import { selectSpecificUserRunner } from "../connected_runner_select";
import {
  EXPLICIT_RUNNER_ASSIGNMENT_FEATURE,
  EXPLICIT_STATE_VOLUME_MAINTENANCE_FEATURE,
  ownedVolumeMaintenanceTarget,
  STATE_VOLUME_RELOCATION_FEATURE,
} from "../explicit_runner_assignment";
import { RUNNER_PERSISTENT_VOLUME_RUNTIME_FEATURE } from "./volume";
import {
  FIXED_TCP_RUNTIME_FEATURE,
  TCP_EGRESS_RUNTIME_FEATURE,
} from "../network_authorization";

export const VOLUME_RELOCATION_CAPABILITIES = [
  RUNNER_PERSISTENT_VOLUME_RUNTIME_FEATURE,
  EXPLICIT_RUNNER_ASSIGNMENT_FEATURE,
  EXPLICIT_STATE_VOLUME_MAINTENANCE_FEATURE,
  STATE_VOLUME_RELOCATION_FEATURE,
];

type Operation = typeof instanceStateVolumeOperations.$inferSelect;

// Used when reserving and when promoting. A Runner that can restore the bytes
// must still be able to start the application and use its existing network grants.
const runtimeAvailable = `
  target.management_kind = 'user_managed' AND target.token_audience = 'ato-user-runner'
  AND target.management_pool_id IS NULL AND target.status = 'active' AND target.drained_at IS NULL
  AND EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(target.supported_lease_kinds_json)
    THEN target.supported_lease_kinds_json ELSE '[]' END) WHERE value = 'runtime_launch')
  AND (NOT EXISTS (SELECT 1 FROM instance_tcp_allocations allocation
    WHERE allocation.compute_instance_id = instance.id AND allocation.status = 'allocated')
    OR EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(target.capabilities_json)
      THEN target.capabilities_json ELSE '[]' END) WHERE value = '${FIXED_TCP_RUNTIME_FEATURE}'))
  AND (NOT EXISTS (SELECT 1 FROM instance_tcp_egress_grants egress
    WHERE egress.compute_instance_id = instance.id AND egress.status = 'enabled')
    OR EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(target.capabilities_json)
      THEN target.capabilities_json ELSE '[]' END) WHERE value = '${TCP_EGRESS_RUNTIME_FEATURE}'))
`;

function casGuard(d1: D1Database) {
  return d1.prepare(
    "INSERT INTO adoption_cas_guard (ok) SELECT 0 WHERE changes() <> 1",
  );
}

function stateConflict(error: unknown) {
  return (
    error instanceof Error &&
    /CHECK constraint failed|UNIQUE constraint failed/.test(error.message)
  );
}

export async function readVolumeRelocation(db: Database, operation: Operation) {
  return db.$client
    .prepare(
      `
    SELECT candidate.capacity_bytes
    FROM instance_state_volume_relocations relocation
    LEFT JOIN instance_state_volume_candidates candidate ON candidate.candidate_volume_ref = ?2
      AND candidate.status = 'provisioning'
    WHERE relocation.operation_id = ?1
  `,
    )
    .bind(operation.id, operation.volumeRef)
    .first<{
      capacity_bytes: number | null;
    }>();
}

/** Reserve a candidate beside a stopped source and pin the exact checkpoint.
 * The current app placement and volume still point at the managed source. */
export async function reserveVolumeRelocation(
  db: Database,
  input: {
    instanceId: string;
    revisionId: string;
    targetRunnerId: string;
    ownerId: string;
  },
): Promise<
  | { ok: true; operationId: string }
  | { ok: false; code: "state_volume_relocation_conflict" }
> {
  const target = await selectSpecificUserRunner(db, {
    userId: input.ownerId,
    runnerId: input.targetRunnerId,
    leaseKind: "state_volume_maintenance",
    requiredCapabilities: VOLUME_RELOCATION_CAPABILITIES,
  });
  if (!target.ok)
    return { ok: false, code: "state_volume_relocation_conflict" };
  const d1 = db.$client;
  const operationId = `vop_${ulid()}`;
  const volumeRef = `svol_${ulid()}`;
  const snapshotId = `snap_${ulid()}`;
  const now = new Date().toISOString();
  try {
    await d1.batch([
      d1
        .prepare(
          `
        INSERT INTO instance_state_volume_operations
          (id, compute_instance_id, state_slot_id, volume_ref, runner_id, kind, status, writer_run_id,
           target_revision_id, requested_by, recovery_hold_generation, recovery_hold_status, created_at, updated_at)
        SELECT ?1, instance.id, slot.id, ?2, target.id, 'restore', 'waiting_for_stop', ?3,
          revision.id, instance.owner_user_id, (SELECT COALESCE(MAX(recovery_hold_generation), 0) + 1
            FROM instance_state_volume_operations WHERE compute_instance_id = instance.id), 'active', ?8, ?8
        FROM compute_instances instance
        JOIN portable_application_imports app ON app.instance_id = instance.id AND app.active = 1
        JOIN instance_state_slots slot ON slot.compute_instance_id = instance.id AND slot.storage_mode = 'runner_volume'
        JOIN instance_state_volumes volume ON volume.state_slot_id = slot.id
        JOIN runner_devices source ON source.id = volume.runner_id AND source.management_kind = 'ato_managed'
        JOIN runner_devices target ON target.id = ?7 AND target.user_id = instance.owner_user_id
        JOIN instance_state_revisions revision ON revision.state_slot_id = slot.id AND revision.id = ?6
        JOIN instance_state_volume_operations checkpoint ON checkpoint.writer_run_id = revision.committed_by_run_id
        JOIN runner_leases lease ON lease.id = checkpoint.lease_id AND lease.run_id = checkpoint.writer_run_id
        WHERE instance.id = ?4 AND instance.owner_user_id = ?5 AND instance.status = 'active'
          AND app.owner_user_id = instance.owner_user_id AND app.session_kind = 'durable'
          AND app.verification_status = 'verified'
          AND CASE WHEN json_valid(app.placement_json) THEN json_extract(app.placement_json, '$.kind') = 'managed' ELSE 0 END
          AND slot.active_writer_run_id IS NULL AND slot.quarantined_at IS NULL
          AND slot.head_revision_id = revision.id AND volume.status = 'ready'
          AND volume.checkpoint_revision_id = revision.id AND volume.checkpoint_writer_epoch = slot.writer_epoch
          AND (SELECT COUNT(*) FROM instance_state_slots WHERE compute_instance_id = instance.id AND storage_mode = 'runner_volume') = 1
          AND checkpoint.kind = 'checkpoint' AND checkpoint.status = 'succeeded'
          AND checkpoint.state_slot_id = slot.id AND checkpoint.volume_ref = volume.volume_ref
          AND checkpoint.runner_id = source.id AND checkpoint.writer_fence = slot.writer_epoch
          AND checkpoint.result_revision_id = revision.id
          AND lease.runner_id = source.id AND lease.status = 'stopped'
          AND lease.claimed_at IS NOT NULL AND lease.stopped_at IS NOT NULL
          AND target.id <> source.id AND ${runtimeAvailable}
          AND NOT EXISTS (SELECT 1 FROM json_each(?9) required WHERE NOT EXISTS (
            SELECT 1 FROM json_each(CASE WHEN json_valid(target.capabilities_json)
              THEN target.capabilities_json ELSE '[]' END) capability WHERE capability.value = required.value))
          AND NOT EXISTS (SELECT 1 FROM instance_derivation_adoptions adoption WHERE adoption.compute_instance_id = instance.id
            AND adoption.status NOT IN ('adopted', 'aborted'))
      `,
        )
        .bind(
          operationId,
          volumeRef,
          `run_${ulid()}`,
          input.instanceId,
          input.ownerId,
          input.revisionId,
          input.targetRunnerId,
          now,
          JSON.stringify(VOLUME_RELOCATION_CAPABILITIES),
        ),
      casGuard(d1),
      d1
        .prepare(
          `
        INSERT INTO instance_state_volume_relocations
          (operation_id, source_volume_ref, source_runner_id, source_import_id, source_placement_json, source_checkpoint_epoch)
        SELECT operation.id, volume.volume_ref, volume.runner_id, app.id, app.placement_json, volume.checkpoint_writer_epoch
        FROM instance_state_volume_operations operation
        JOIN instance_state_volumes volume ON volume.state_slot_id = operation.state_slot_id
        JOIN portable_application_imports app ON app.instance_id = operation.compute_instance_id AND app.active = 1
        WHERE operation.id = ?1
      `,
        )
        .bind(operationId),
      casGuard(d1),
      d1
        .prepare(
          `
        INSERT INTO instance_state_snapshots
          (id, compute_instance_id, state_slot_id, source_volume_ref, runner_id, state_generation,
           revision_id, object_ref, content_digest, byte_size, compute_schema_id, bundle_sha256, derivation_ref, created_by, created_at)
        SELECT ?2, operation.compute_instance_id, operation.state_slot_id, relocation.source_volume_ref,
          relocation.source_runner_id, relocation.source_checkpoint_epoch, revision.id, revision.artifact_ref, revision.content_digest,
          revision.byte_size, revision.compute_schema_id, app.bundle_sha256, app.selected_derivation_ref, operation.requested_by, ?3
        FROM instance_state_volume_operations operation
        JOIN instance_state_volume_relocations relocation ON relocation.operation_id = operation.id
        JOIN instance_state_revisions revision ON revision.id = operation.target_revision_id
        JOIN portable_application_imports app ON app.id = relocation.source_import_id
        WHERE operation.id = ?1
        ON CONFLICT(state_slot_id, revision_id) DO NOTHING
      `,
        )
        .bind(operationId, snapshotId, now),
      d1
        .prepare(
          `
        INSERT INTO instance_state_volume_candidates
          (candidate_volume_ref, compute_instance_id, state_slot_id, snapshot_id, runner_id, capacity_bytes, created_at, updated_at)
        SELECT operation.volume_ref, operation.compute_instance_id, operation.state_slot_id,
          snapshot.id, operation.runner_id, volume.capacity_bytes, ?2, ?2
        FROM instance_state_volume_operations operation
        JOIN instance_state_volume_relocations relocation ON relocation.operation_id = operation.id
        JOIN instance_state_volumes volume ON volume.volume_ref = relocation.source_volume_ref
        JOIN instance_state_snapshots snapshot ON snapshot.state_slot_id = operation.state_slot_id
          AND snapshot.revision_id = operation.target_revision_id AND snapshot.source_volume_ref = volume.volume_ref
          AND snapshot.runner_id = volume.runner_id AND snapshot.state_generation = relocation.source_checkpoint_epoch
        WHERE operation.id = ?1
      `,
        )
        .bind(operationId, now),
      casGuard(d1),
    ]);
    return { ok: true, operationId };
  } catch (error) {
    if (!stateConflict(error)) throw error;
    return { ok: false, code: "state_volume_relocation_conflict" };
  }
}

/** Publish placement, volume, and stop evidence together. The source disk
 * stays on the old host and its address is retained on the operation. */
export async function promoteRestoredVolume(
  db: Database,
  operation: Operation,
): Promise<boolean> {
  const d1 = db.$client;
  const now = new Date().toISOString();
  const record = await d1
    .prepare(
      `SELECT source_volume_ref, source_import_id
    FROM instance_state_volume_relocations WHERE operation_id = ?1`,
    )
    .bind(operation.id)
    .first<{ source_volume_ref: string; source_import_id: string }>();
  if (!record) return false;
  const proof = db
    .select({ id: instanceStateVolumeOperations.id })
    .from(instanceStateVolumeOperations)
    .where(
      and(
        eq(instanceStateVolumeOperations.id, operation.id),
        eq(instanceStateVolumeOperations.status, "running"),
        eq(instanceStateVolumeOperations.leaseId, operation.leaseId ?? ""),
        eq(
          instanceStateVolumeOperations.writerFence,
          operation.writerFence ?? -1,
        ),
        ownedVolumeMaintenanceTarget({
          runnerId: operation.runnerId,
          ownerUserId: operation.requestedBy,
          instanceId: operation.computeInstanceId,
          operationId: operation.id,
          volumeRef: operation.volumeRef,
        }),
      ),
    )
    .toSQL();
  try {
    await d1.batch([
      d1
        .prepare(
          `INSERT INTO adoption_cas_guard (ok) SELECT 0 WHERE NOT EXISTS (${proof.sql}) OR NOT EXISTS (
            SELECT 1 FROM compute_instances instance
            JOIN runner_devices target ON target.id = ? AND target.user_id = instance.owner_user_id
            WHERE instance.id = ? AND ${runtimeAvailable}
          )`,
        )
        .bind(...proof.params, operation.runnerId, operation.computeInstanceId),
      d1
        .prepare(
          `UPDATE runner_leases SET status = 'stopped', stopped_at = ?4, updated_at = ?4
        WHERE id = ?1 AND run_id = ?2 AND runner_id = ?3 AND claimed_at IS NOT NULL AND stopped_at IS NULL
          AND status IN ('claimed', 'preparing', 'running', 'ready')`,
        )
        .bind(
          operation.leaseId,
          operation.writerRunId,
          operation.runnerId,
          now,
        ),
      casGuard(d1),
      d1
        .prepare(
          `UPDATE instance_state_volumes
        SET volume_ref = ?2, runner_id = ?3, seed_revision_id = ?4, checkpoint_revision_id = ?4,
          checkpoint_writer_epoch = ?5, provisioned_at = ?6, updated_at = ?6, usage_bytes = NULL, usage_measured_at = NULL
        WHERE volume_ref = ?1 AND state_slot_id = ?7`,
        )
        .bind(
          record.source_volume_ref,
          operation.volumeRef,
          operation.runnerId,
          operation.targetRevisionId,
          operation.writerFence,
          now,
          operation.stateSlotId,
        ),
      casGuard(d1),
      d1
        .prepare(
          `UPDATE portable_application_imports SET placement_json = ?2, updated_at = ?3 WHERE id = ?1 AND active = 1`,
        )
        .bind(
          record.source_import_id,
          JSON.stringify({
            kind: "user_runner",
            runner_id: operation.runnerId,
          }),
          now,
        ),
      casGuard(d1),
      d1
        .prepare(
          `UPDATE instance_state_slots SET active_writer_run_id = NULL, updated_at = ?4
        WHERE id = ?1 AND active_writer_run_id = ?2 AND writer_epoch = ?3 AND quarantined_at IS NULL`,
        )
        .bind(
          operation.stateSlotId,
          operation.writerRunId,
          operation.writerFence,
          now,
        ),
      casGuard(d1),
      d1
        .prepare(
          `UPDATE compute_instance_run_states SET status = 'released', updated_at = ?4
        WHERE run_id = ?1 AND state_slot_id = ?2 AND writer_fence = ?3 AND status = 'granted'`,
        )
        .bind(
          operation.writerRunId,
          operation.stateSlotId,
          operation.writerFence,
          now,
        ),
      casGuard(d1),
      d1
        .prepare(
          "UPDATE runs SET status = 'stopped', updated_at = ?2 WHERE id = ?1",
        )
        .bind(operation.writerRunId, now),
      casGuard(d1),
      d1
        .prepare(
          "DELETE FROM instance_state_volume_candidates WHERE candidate_volume_ref = ?1 AND status = 'provisioning'",
        )
        .bind(operation.volumeRef),
      casGuard(d1),
      d1
        .prepare(
          `UPDATE instance_state_volume_operations SET status = 'succeeded', result_revision_id = target_revision_id,
        finished_at = ?2, updated_at = ?2 WHERE id = ?1 AND status = 'running'`,
        )
        .bind(operation.id, now),
      casGuard(d1),
    ]);
    return true;
  } catch (error) {
    if (!stateConflict(error)) throw error;
    return false;
  }
}
