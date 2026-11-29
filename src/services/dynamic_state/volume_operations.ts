/**
 * Checkpoint, restore and delete of a Runner-local persistent volume
 * (Mail Step ②c).
 *
 * Every operation follows the one writer-handover order, and stops wherever
 * a step cannot be confirmed:
 *
 *   stop input to the current Run (its route drains)
 *   -> the current Run's stop is confirmed and its writer released (②a:
 *      only a confirmed stop releases; expiry and fences never do)
 *   -> this operation takes the next writer generation by CAS
 *   -> the resident Runner performs it with no workload running
 *   -> the Runner reports, the writer goes back (fenced)
 *
 * While an operation is active no Run may start (`state_volume_maintenance`):
 * nothing outside can reach the volume while it is being read or replaced.
 *
 * `advanceVolumeOperation` is idempotent and is driven by whoever looks at the
 * operation (the owner's poll, the Runner's report, the cron).
 */

import { and, desc, eq, inArray, ne, sql } from "drizzle-orm";
import { ulid } from "ulid";

import type { Database } from "../../db";
import {
  computeInstanceRunStates,
  computeInstances,
  instanceStateRevisions,
  instanceStateSlots,
  instanceStateVolumeOperations,
  instanceStateVolumes,
  runnerDevices,
  runnerLeases,
  runs,
} from "../../db/schema";
import { selectOperatorManagedRunner, selectSpecificUserRunner } from "../connected_runner_select";
import {
  EXPLICIT_STATE_VOLUME_MAINTENANCE_FEATURE,
  ownedVolumeMaintenanceTarget,
  supportsExplicitStateVolumeMaintenance,
} from "../explicit_runner_assignment";
import { isManagedCpuAssignmentConflict } from "../d1_capacity_errors";
import { resolveReadyRoute } from "../runtime_routes/routes";
import { sleepRoute } from "../runtime_routes/sleep";
import { settleNeverClaimedRunState } from "./settlement";
import {
  markVolumeMissing,
  readSlotVolume,
  RUNNER_PERSISTENT_VOLUME_RUNTIME_FEATURE,
} from "./volume";
import { promoteRestoredVolume, readVolumeRelocation, VOLUME_RELOCATION_CAPABILITIES } from "./volume_relocations";
import { acquireWriter, releaseWriter } from "./writer";

export const STATE_VOLUME_MAINTENANCE_LEASE_KIND = "state_volume_maintenance";

export type VolumeOperationKind = "checkpoint" | "restore" | "delete";
export type VolumeOperation = typeof instanceStateVolumeOperations.$inferSelect;

export type VolumeOperationError =
  | "state_volume_not_found"
  | "state_volume_missing"
  | "state_volume_operation_in_progress"
  | "state_revision_not_found"
  | "state_volume_operation_not_found"
  | "restore_hold_generation_mismatch"
  | "restore_hold_operation_active"
  | "state_volume_relocation_conflict";

export type VolumeOperationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: VolumeOperationError };

const ACTIVE = ["waiting_for_stop", "running"] as const;

export interface RestoreHold {
  operationId: string;
  generation: number;
}

/** The independent post-restore launch fence for an Instance, if any. */
export async function readActiveRestoreHold(
  db: Database,
  instanceId: string,
): Promise<RestoreHold | null> {
  const [hold] = await db
    .select({
      operationId: instanceStateVolumeOperations.id,
      generation: instanceStateVolumeOperations.recoveryHoldGeneration,
    })
    .from(instanceStateVolumeOperations)
    .where(
      and(
        eq(instanceStateVolumeOperations.computeInstanceId, instanceId),
        eq(instanceStateVolumeOperations.kind, "restore"),
        eq(instanceStateVolumeOperations.recoveryHoldStatus, "active"),
      ),
    )
    .limit(1);
  return hold?.generation
    ? { operationId: hold.operationId, generation: hold.generation }
    : null;
}

/** Release only the exact restore generation the owner reviewed. */
export async function releaseRestoreHold(
  db: Database,
  input: {
    instanceId: string;
    operationId: string;
    generation: number;
    releasedBy: string;
  },
): Promise<
  | { ok: true; value: { operationId: string; generation: number } }
  | {
      ok: false;
      code:
        | "state_volume_operation_not_found"
        | "restore_hold_generation_mismatch"
        | "restore_hold_operation_active"
        | "restore_hold_network_cutover_pending";
    }
> {
  const [operation] = await db
    .select()
    .from(instanceStateVolumeOperations)
    .where(
      and(
        eq(instanceStateVolumeOperations.id, input.operationId),
        eq(instanceStateVolumeOperations.computeInstanceId, input.instanceId),
        eq(instanceStateVolumeOperations.kind, "restore"),
      ),
    )
    .limit(1);
  if (!operation) {
    return { ok: false, code: "state_volume_operation_not_found" };
  }
  if (operation.recoveryHoldGeneration !== input.generation) {
    return { ok: false, code: "restore_hold_generation_mismatch" };
  }
  if ((ACTIVE as readonly string[]).includes(operation.status)) {
    return { ok: false, code: "restore_hold_operation_active" };
  }
  if (operation.recoveryHoldStatus === "released") {
    return {
      ok: true,
      value: { operationId: operation.id, generation: input.generation },
    };
  }
  const now = new Date().toISOString();
  const released = await db
    .update(instanceStateVolumeOperations)
    .set({
      recoveryHoldStatus: "released",
      recoveryHoldReleasedAt: now,
      recoveryHoldReleasedBy: input.releasedBy,
      updatedAt: now,
    })
    .where(
      and(
        eq(instanceStateVolumeOperations.id, input.operationId),
        eq(instanceStateVolumeOperations.computeInstanceId, input.instanceId),
        eq(
          instanceStateVolumeOperations.recoveryHoldGeneration,
          input.generation,
        ),
        eq(instanceStateVolumeOperations.recoveryHoldStatus, "active"),
        sql`NOT EXISTS (SELECT 1 FROM instance_state_volume_relocations relocation
          JOIN instance_tcp_allocations allocation ON allocation.compute_instance_id = ${input.instanceId}
          WHERE relocation.operation_id = ${input.operationId} AND ${instanceStateVolumeOperations.status} = 'succeeded'
            AND allocation.status = 'allocated' AND allocation.runner_id <> ${instanceStateVolumeOperations.runnerId})`,
      ),
    )
    .returning({ id: instanceStateVolumeOperations.id });
  if (released.length === 0) {
    const stillHeld = await readActiveRestoreHold(db, input.instanceId);
    if (stillHeld?.operationId === input.operationId && stillHeld.generation === input.generation) {
      return { ok: false, code: "restore_hold_network_cutover_pending" };
    }
    return { ok: false, code: "restore_hold_generation_mismatch" };
  }
  return {
    ok: true,
    value: { operationId: input.operationId, generation: input.generation },
  };
}

function isUniqueConflict(error: unknown): boolean {
  const message = String(
    (error as { cause?: { message?: string }; message?: string })?.cause
      ?.message ??
      (error as { message?: string })?.message ??
      error,
  );
  return /UNIQUE constraint failed|SQLITE_CONSTRAINT_UNIQUE/i.test(message);
}

/** The volume-backed slot of an instance, if it has one. */
async function volumeSlot(db: Database, instanceId: string) {
  const [slot] = await db
    .select()
    .from(instanceStateSlots)
    .where(
      and(
        eq(instanceStateSlots.computeInstanceId, instanceId),
        eq(instanceStateSlots.storageMode, "runner_volume"),
      ),
    )
    .limit(1);
  return slot ?? null;
}

/** The operation currently holding (or waiting for) a slot, if any. */
export async function activeVolumeOperation(
  db: Database,
  stateSlotId: string,
): Promise<VolumeOperation | null> {
  const [op] = await db
    .select()
    .from(instanceStateVolumeOperations)
    .where(
      and(
        eq(instanceStateVolumeOperations.stateSlotId, stateSlotId),
        inArray(instanceStateVolumeOperations.status, [...ACTIVE]),
      ),
    )
    .limit(1);
  return op ?? null;
}

export async function readVolumeOperation(
  db: Database,
  input: { instanceId: string; operationId: string },
): Promise<VolumeOperation | null> {
  const [op] = await db
    .select()
    .from(instanceStateVolumeOperations)
    .where(
      and(
        eq(instanceStateVolumeOperations.id, input.operationId),
        eq(instanceStateVolumeOperations.computeInstanceId, input.instanceId),
      ),
    )
    .limit(1);
  return op ?? null;
}

async function finish(
  db: Database,
  op: VolumeOperation,
  status: "succeeded" | "failed" | "interrupted",
  fields: {
    error?: string | null;
    resultRevisionId?: string | null;
    onlyWaiting?: boolean;
  } = {},
): Promise<void> {
  const now = new Date().toISOString();
  const update = db
    .update(instanceStateVolumeOperations)
    .set({
      status,
      error: fields.error ?? null,
      ...(fields.resultRevisionId !== undefined
        ? { resultRevisionId: fields.resultRevisionId }
        : {}),
      updatedAt: now,
      finishedAt: now,
    })
    .where(
      and(
        eq(instanceStateVolumeOperations.id, op.id),
        fields.onlyWaiting
          ? eq(instanceStateVolumeOperations.status, "waiting_for_stop")
          : inArray(instanceStateVolumeOperations.status, [...ACTIVE]),
      ),
    );
  if (op.kind === "restore" && status !== "succeeded") {
    const statement = update.toSQL();
    await db.$client.batch([
      db.$client.prepare(statement.sql).bind(...statement.params),
      db.$client.prepare(`UPDATE instance_state_volume_candidates SET status = 'discarded', updated_at = ?3
        WHERE candidate_volume_ref = ?2 AND status = 'provisioning' AND EXISTS (
          SELECT 1 FROM instance_state_volume_relocations relocation
          JOIN instance_state_volume_operations operation ON operation.id = relocation.operation_id
          WHERE operation.id = ?1 AND operation.volume_ref = ?2 AND operation.status IN ('failed', 'interrupted'))`
      ).bind(op.id, op.volumeRef, now),
    ]);
  } else {
    await update;
  }
}

/**
 * Request an operation on an instance's volume.
 *
 * A volume already recorded missing cannot be read or restored; deleting it
 * needs no Runner (its data is already gone) and completes here, on the
 * record only.
 */
export async function startVolumeOperation(
  db: Database,
  input: {
    instanceId: string;
    kind: VolumeOperationKind;
    targetRevisionId?: string | null;
    requestedBy: string;
  },
): Promise<VolumeOperationResult<VolumeOperation>> {
  const slot = await volumeSlot(db, input.instanceId);
  if (!slot) return { ok: false, code: "state_volume_not_found" };
  const volume = await readSlotVolume(db, slot.id);
  if (!volume) return { ok: false, code: "state_volume_not_found" };
  if (volume.status === "missing" && input.kind !== "delete") {
    return { ok: false, code: "state_volume_missing" };
  }
  if (input.kind === "restore") {
    const [revision] = await db
      .select({ id: instanceStateRevisions.id })
      .from(instanceStateRevisions)
      .where(
        and(
          eq(instanceStateRevisions.id, input.targetRevisionId ?? ""),
          eq(instanceStateRevisions.stateSlotId, slot.id),
        ),
      )
      .limit(1);
    if (!revision) return { ok: false, code: "state_revision_not_found" };
  }

  const id = `vop_${ulid()}`;
  const recoveryHoldGeneration =
    input.kind === "restore"
      ? Number(
          (
            await db
              .select({
                value: sql<number>`COALESCE(MAX(${instanceStateVolumeOperations.recoveryHoldGeneration}), 0) + 1`,
              })
              .from(instanceStateVolumeOperations)
              .where(
                eq(
                  instanceStateVolumeOperations.computeInstanceId,
                  input.instanceId,
                ),
              )
          )[0]?.value ?? 1,
        )
      : null;
  try {
    await db.insert(instanceStateVolumeOperations).values({
      id,
      computeInstanceId: input.instanceId,
      stateSlotId: slot.id,
      volumeRef: volume.volumeRef,
      runnerId: volume.runnerId,
      kind: input.kind,
      status: "waiting_for_stop",
      writerRunId: `run_${ulid()}`,
      targetRevisionId:
        input.kind === "restore" ? (input.targetRevisionId ?? null) : null,
      requestedBy: input.requestedBy,
      recoveryHoldGeneration,
      recoveryHoldStatus: input.kind === "restore" ? "active" : null,
    });
  } catch (error) {
    if (isUniqueConflict(error)) {
      return { ok: false, code: "state_volume_operation_in_progress" };
    }
    throw error;
  }

  if (input.kind === "delete" && volume.status === "missing") {
    const [op] = await db
      .select()
      .from(instanceStateVolumeOperations)
      .where(eq(instanceStateVolumeOperations.id, id));
    await forgetVolume(db, op);
    await finish(db, op, "succeeded");
  }
  return { ok: true, value: await advanceVolumeOperation(db, id) };
}

/** A deleted volume: its row goes, and so does the head. Revisions become
 *  orphans for the existing collector; the operation row stays as record. */
async function forgetVolume(db: Database, op: VolumeOperation): Promise<void> {
  await db
    .delete(instanceStateVolumes)
    .where(eq(instanceStateVolumes.volumeRef, op.volumeRef));
  await db
    .update(instanceStateSlots)
    .set({ headRevisionId: null, updatedAt: new Date().toISOString() })
    .where(eq(instanceStateSlots.id, op.stateSlotId));
}

/**
 * Move an operation forward as far as it can safely go right now. Returns
 * the operation as it stands afterwards.
 */
export async function advanceVolumeOperation(
  db: Database,
  operationId: string,
): Promise<VolumeOperation> {
  const load = async () => {
    const [op] = await db
      .select()
      .from(instanceStateVolumeOperations)
      .where(eq(instanceStateVolumeOperations.id, operationId))
      .limit(1);
    if (!op) throw new Error("volume operation vanished");
    return op;
  };
  const op = await load();
  if (op.status === "waiting_for_stop") await advanceWaiting(db, op);
  else if (op.status === "running") await advanceRunning(db, op);
  return load();
}

async function advanceWaiting(db: Database, op: VolumeOperation) {
  const [slot] = await db
    .select()
    .from(instanceStateSlots)
    .where(eq(instanceStateSlots.id, op.stateSlotId))
    .limit(1);
  if (!slot) return finish(db, op, "failed", { error: "state_slot_not_found", onlyWaiting: true });
  if (slot.quarantinedAt) {
    // The previous Run's stop was never confirmed. Nothing proceeds.
    return finish(db, op, "failed", { error: "state_writer_quarantined", onlyWaiting: true });
  }

  const releaseInactiveWriter = async () => {
    const current = await readVolumeOperation(db, {
      instanceId: op.computeInstanceId,
      operationId: op.id,
    });
    if (current?.leaseId || ACTIVE.some((status) => status === current?.status)) return;
    // Another poll may have acquired our writer before it saw the operation
    // fail. Without a published lease, only this exact Run's fence can be freed.
    const [held] = await db.select({ fence: instanceStateSlots.writerEpoch })
      .from(instanceStateSlots).where(and(
        eq(instanceStateSlots.id, slot.id),
        eq(instanceStateSlots.activeWriterRunId, op.writerRunId),
        sql`NOT EXISTS (SELECT 1 FROM runner_leases WHERE run_id = ${op.writerRunId})`,
      )).limit(1);
    if (held) await releaseWriter(db, { slotId: slot.id, runId: op.writerRunId, writerFence: held.fence });
  };
  const failBeforeDispatch = async (error: string) => {
    await finish(db, op, "failed", { error, onlyWaiting: true });
    await releaseInactiveWriter();
  };

  const [residentRunner] = await db.select().from(runnerDevices)
    .where(eq(runnerDevices.id, op.runnerId)).limit(1);
  const [instance] = await db.select({
    ownerUserId: computeInstances.ownerUserId,
    schemaId: computeInstances.currentSchemaId,
  }).from(computeInstances).where(eq(computeInstances.id, op.computeInstanceId)).limit(1);
  if (!instance) return failBeforeDispatch("state_instance_unavailable");

  const relocation = op.kind === "restore" ? await readVolumeRelocation(db, op) : null;
  if (relocation && !relocation.capacity_bytes) return failBeforeDispatch("state_volume_relocation_conflict");

  const personalTarget = residentRunner?.managementKind === "user_managed"
    ? ownedVolumeMaintenanceTarget({
        runnerId: op.runnerId,
        ownerUserId: instance.ownerUserId,
        instanceId: op.computeInstanceId,
        operationId: op.id,
        volumeRef: op.volumeRef,
      })
    : null;
  // Reject an ops request naming a personal device before asking its app to stop.
  if (personalTarget && (
    residentRunner.userId !== instance.ownerUserId || residentRunner.managementPoolId !== null ||
    !supportsExplicitStateVolumeMaintenance(residentRunner.capabilitiesJson) ||
    !(await db.select({ id: instanceStateVolumeOperations.id }).from(instanceStateVolumeOperations)
      .where(and(eq(instanceStateVolumeOperations.id, op.id), personalTarget)).limit(1))[0]
  )) return failBeforeDispatch("state_volume_runner_unavailable");

  if (slot.activeWriterRunId && slot.activeWriterRunId !== op.writerRunId) {
    // Stop input first: drain the route and ask the Run to stop. The writer
    // is released only when the Runner confirms the stop.
    const route = await resolveReadyRoute(db, op.computeInstanceId);
    if (route) await sleepRoute(db, route);
    return;
  }

  const grant = await acquireWriter(db, {
    computeInstanceId: op.computeInstanceId,
    stateKey: slot.stateKey,
    runId: op.writerRunId,
    storageMode: "runner_volume",
  });
  if (!grant.ok) {
    if (grant.code === "state_writer_held") return;
    return finish(db, op, "failed", { error: grant.code, onlyWaiting: true });
  }
  const writerFence = grant.value.writerFence;

  // Placement cannot move the operation to a different machine than the volume.
  const poolId = residentRunner?.managementKind === "ato_managed" ? residentRunner.managementPoolId : null;
  const selected = personalTarget
    ? await selectSpecificUserRunner(db, {
        userId: instance.ownerUserId,
        runnerId: op.runnerId,
        leaseKind: STATE_VOLUME_MAINTENANCE_LEASE_KIND,
        requiredCapabilities: relocation ? VOLUME_RELOCATION_CAPABILITIES
          : [RUNNER_PERSISTENT_VOLUME_RUNTIME_FEATURE, EXPLICIT_STATE_VOLUME_MAINTENANCE_FEATURE],
      })
    : poolId ? await selectOperatorManagedRunner(db, {
        leaseKind: STATE_VOLUME_MAINTENANCE_LEASE_KIND,
        poolId,
        allowedRunnerIds: new Set([op.runnerId]),
        requiredCapabilities: [RUNNER_PERSISTENT_VOLUME_RUNTIME_FEATURE],
      })
    : null;
  if (!selected?.ok) return failBeforeDispatch("state_volume_runner_unavailable");

  // What the Runner may redeem: the checkpoint's parent (the head it
  // replaces), the restore's target, or nothing for a delete.
  const startRevisionId =
    op.kind === "checkpoint"
      ? slot.headRevisionId
      : op.kind === "restore"
        ? op.targetRevisionId
        : null;
  const leaseId = ulid();
  const now = new Date().toISOString();
  const command = JSON.stringify({
    kind: STATE_VOLUME_MAINTENANCE_LEASE_KIND,
    run_id: op.writerRunId,
    compute_instance_id: op.computeInstanceId,
    operation_id: op.id,
    operation: op.kind,
    state_key: slot.stateKey,
    volume_ref: op.volumeRef,
    writer_fence: writerFence,
    ...(personalTarget ? { explicit_runner_id: op.runnerId } : {}),
    ...(relocation ? { candidate_capacity_bytes: relocation.capacity_bytes } : {}),
  });
  // Reserve this exact operation before writing the Run and lease. A losing
  // poll's lease ID never appears on the operation, so its inserts do nothing.
  const d1 = db.$client;
  const reservationQuery = db.update(instanceStateVolumeOperations).set({
    status: "running", leaseId, writerFence, updatedAt: now,
  }).where(and(
    eq(instanceStateVolumeOperations.id, op.id),
    eq(instanceStateVolumeOperations.status, "waiting_for_stop"),
    sql`EXISTS (SELECT 1 FROM instance_state_slots s
      WHERE s.id = ${instanceStateVolumeOperations.stateSlotId}
        AND s.active_writer_run_id = ${instanceStateVolumeOperations.writerRunId}
        AND s.writer_epoch = ${writerFence} AND s.quarantined_at IS NULL)`,
    personalTarget ?? undefined,
    sql`EXISTS (SELECT 1 FROM runner_devices r
      WHERE r.id = ${instanceStateVolumeOperations.runnerId} AND r.status = 'active' AND r.drained_at IS NULL
        AND ${personalTarget
          ? sql`r.management_kind = 'user_managed' AND r.management_pool_id IS NULL
              AND r.user_id = ${instance.ownerUserId} AND r.capabilities_json = ${residentRunner?.capabilitiesJson}
              AND r.supported_lease_kinds_json = ${residentRunner?.supportedLeaseKindsJson}`
          : sql`r.management_kind = 'ato_managed' AND r.management_pool_id = ${poolId}`})`,
  )).toSQL();
  try {
    const [reservation] = await d1.batch([
      d1.prepare(reservationQuery.sql).bind(...reservationQuery.params),
      d1.prepare(`INSERT INTO runs (id, user_id, placement, status)
        SELECT writer_run_id, ?3, 'external-runner', 'queued'
        FROM instance_state_volume_operations WHERE id = ?1 AND lease_id = ?2`
      ).bind(op.id, leaseId, instance.ownerUserId),
      d1.prepare(`INSERT INTO compute_instance_runs
        (run_id, compute_instance_id, compute_schema_id, lease_id, launch_spec_digest)
        SELECT writer_run_id, compute_instance_id, ?3, lease_id, ?4
        FROM instance_state_volume_operations WHERE id = ?1 AND lease_id = ?2`
      ).bind(op.id, leaseId, instance.schemaId, `volume-operation:${op.id}`),
      d1.prepare(`INSERT INTO compute_instance_run_states
        (run_id, state_key, state_slot_id, writer_fence, start_revision_id, volume_ref, status)
        SELECT writer_run_id, ?3, state_slot_id, writer_fence, ?4, volume_ref, 'granted'
        FROM instance_state_volume_operations WHERE id = ?1 AND lease_id = ?2`
      ).bind(op.id, leaseId, slot.stateKey, startRevisionId),
      d1.prepare(`INSERT INTO runner_leases
        (id, run_id, runner_id, status, command_json, created_at, updated_at)
        SELECT lease_id, writer_run_id, runner_id, 'pending', ?3, ?4, ?4
        FROM instance_state_volume_operations WHERE id = ?1 AND lease_id = ?2`
      ).bind(op.id, leaseId, command, now),
    ]);
    if (!reservation.meta.changes) await releaseInactiveWriter();
  } catch (error) {
    // Capacity or drain can race the selection. The batch did not dispatch a
    // partial Run, so another poll can try again with the same writer fence.
    if (isManagedCpuAssignmentConflict(error)) return;
    throw error;
  }
}

/**
 * A running operation whose lease ended without a report: the Runner died or
 * gave up. Once ②a recovery has released the writer (a confirmed stop), the
 * operation is interrupted; restore and delete swap atomically on the Runner,
 * so the volume holds either the old contents or the new ones.
 */
async function advanceRunning(db: Database, op: VolumeOperation) {
  if (!op.leaseId) return;
  const [lease] = await db
    .select({
      status: runnerLeases.status,
      explicitlyAssigned: sql<number>`CASE WHEN json_valid(${runnerLeases.commandJson}) THEN
        json_extract(${runnerLeases.commandJson}, '$.explicit_runner_id') = ${op.runnerId} ELSE 0 END`,
    })
    .from(runnerLeases)
    .where(eq(runnerLeases.id, op.leaseId))
    .limit(1);
  if (lease?.explicitlyAssigned && (lease.status === "pending" || lease.status === "cancelled")) {
    const [currentTarget] = await db.select({ id: instanceStateVolumeOperations.id })
      .from(instanceStateVolumeOperations).where(and(
        eq(instanceStateVolumeOperations.id, op.id),
        ownedVolumeMaintenanceTarget({
          runnerId: op.runnerId,
          ownerUserId: op.requestedBy,
          instanceId: op.computeInstanceId,
          operationId: op.id,
          volumeRef: op.volumeRef,
        }),
      )).limit(1);
    if (!currentTarget || lease.status === "cancelled") {
      // Cancellation competes with claim. Only an unclaimed lease can release
      // its writer without a physical completion from the Runner.
      const result = await settleNeverClaimedRunState(db, { leaseId: op.leaseId, runId: op.writerRunId });
      if (result.neverClaimed && result.safeToRetry) {
        await db.update(runs).set({ status: "cancelled", updatedAt: new Date().toISOString() })
          .where(and(eq(runs.id, op.writerRunId), eq(runs.status, "queued")));
        await finish(db, op, "interrupted", { error: "explicit_runner_assignment_not_current" });
      }
      return;
    }
  }
  const ended =
    !lease ||
    ["failed", "expired", "revoked", "stopped", "cancelled"].includes(lease.status);
  if (!ended) return;
  const [slot] = await db
    .select({
      activeWriterRunId: instanceStateSlots.activeWriterRunId,
      quarantinedRunId: instanceStateSlots.quarantinedRunId,
    })
    .from(instanceStateSlots)
    .where(eq(instanceStateSlots.id, op.stateSlotId))
    .limit(1);
  if (slot?.activeWriterRunId === op.writerRunId && !slot.quarantinedRunId) {
    return; // Not yet recovered: the writer is still this operation's.
  }
  await finish(db, op, "interrupted", {
    error:
      slot?.quarantinedRunId === op.writerRunId
        ? "stop unconfirmed; the slot is quarantined"
        : "the Runner ended the operation without reporting",
  });
}

/**
 * The resident Runner reports the outcome of the operation its lease carries.
 * Everything is matched against what was recorded: the operation, its lease,
 * its Runner and its writer generation. A late report from an older lease or
 * generation matches nothing.
 */
export async function completeVolumeOperation(
  db: Database,
  input: {
    operationId: string;
    leaseId: string;
    runnerId: string;
    runId: string;
    outcome: "succeeded" | "failed";
    error?: string;
  },
): Promise<VolumeOperationResult<VolumeOperation>> {
  const [op] = await db
    .select()
    .from(instanceStateVolumeOperations)
    .where(
      and(
        eq(instanceStateVolumeOperations.id, input.operationId),
        eq(instanceStateVolumeOperations.status, "running"),
        eq(instanceStateVolumeOperations.leaseId, input.leaseId),
        eq(instanceStateVolumeOperations.runnerId, input.runnerId),
        eq(instanceStateVolumeOperations.writerRunId, input.runId),
      ),
    )
    .limit(1);
  if (!op || op.writerFence === null) {
    return { ok: false, code: "state_volume_operation_not_found" };
  }
  if (op.kind === "restore" && input.outcome === "succeeded" && await readVolumeRelocation(db, op)) {
    if (!(await promoteRestoredVolume(db, op))) return { ok: false, code: "state_volume_relocation_conflict" };
    const current = await readVolumeOperation(db, { instanceId: op.computeInstanceId, operationId: op.id });
    if (!current) throw new Error("promoted volume operation vanished");
    return { ok: true, value: current };
  }
  const fence = op.writerFence;
  const now = new Date().toISOString();

  let resultRevisionId: string | null = null;
  let failure: string | null =
    input.outcome === "failed" ? (input.error ?? "failed on the Runner") : null;
  if (!failure && op.kind === "checkpoint") {
    const [revision] = await db
      .select({ id: instanceStateRevisions.id })
      .from(instanceStateRevisions)
      .where(
        and(
          eq(instanceStateRevisions.stateSlotId, op.stateSlotId),
          eq(instanceStateRevisions.committedByRunId, op.writerRunId),
        ),
      )
      .orderBy(desc(instanceStateRevisions.createdAt))
      .limit(1);
    if (!revision) {
      failure = "the checkpoint was not committed";
    } else {
      resultRevisionId = revision.id;
      await db
        .update(instanceStateVolumes)
        .set({
          checkpointRevisionId: revision.id,
          checkpointWriterEpoch: fence,
          updatedAt: now,
        })
        .where(eq(instanceStateVolumes.volumeRef, op.volumeRef));
    }
  } else if (!failure && op.kind === "restore") {
    // The volume now holds exactly the target: it is both the head and the
    // latest checkpoint.
    await db
      .update(instanceStateSlots)
      .set({ headRevisionId: op.targetRevisionId, updatedAt: now })
      .where(
        and(
          eq(instanceStateSlots.id, op.stateSlotId),
          eq(instanceStateSlots.activeWriterRunId, op.writerRunId),
          eq(instanceStateSlots.writerEpoch, fence),
        ),
      );
    await db
      .update(instanceStateVolumes)
      .set({
        checkpointRevisionId: op.targetRevisionId,
        checkpointWriterEpoch: fence,
        updatedAt: now,
      })
      .where(eq(instanceStateVolumes.volumeRef, op.volumeRef));
    resultRevisionId = op.targetRevisionId;
  } else if (
    failure &&
    op.kind === "delete" &&
    failure.includes("state_volume_missing")
  ) {
    // The Runner no longer has the volume, so its data is already gone. A
    // delete is a record-only completion now: keeping the operation failed
    // would leave the Instance undeletable even though nothing is retained.
    await markVolumeMissing(db, {
      volumeRef: op.volumeRef,
      runnerId: input.runnerId,
      reason: failure,
    });
    await forgetVolume(db, op);
    failure = null;
  } else if (!failure && op.kind === "delete") {
    await forgetVolume(db, op);
  }

  // The Runner ran no workload and swaps atomically, so its report is a
  // confirmed stop either way: the writer goes back.
  await releaseWriter(db, {
    slotId: op.stateSlotId,
    runId: op.writerRunId,
    writerFence: fence,
  });
  await db
    .update(computeInstanceRunStates)
    .set({ status: failure ? "aborted" : "released", updatedAt: now })
    .where(
      and(
        eq(computeInstanceRunStates.runId, op.writerRunId),
        eq(computeInstanceRunStates.status, "granted"),
      ),
    );
  await db
    .update(runnerLeases)
    .set({ status: failure ? "failed" : "stopped", stoppedAt: now, updatedAt: now })
    .where(eq(runnerLeases.id, input.leaseId));
  await db
    .update(runs)
    .set({ status: failure ? "failed" : "stopped", updatedAt: now })
    .where(eq(runs.id, op.writerRunId));
  await finish(db, op, failure ? "failed" : "succeeded", {
    error: failure,
    resultRevisionId,
  });
  const [done] = await db
    .select()
    .from(instanceStateVolumeOperations)
    .where(eq(instanceStateVolumeOperations.id, op.id));
  return { ok: true, value: done };
}

/** Advance every active operation. For the cron. */
export async function advanceActiveVolumeOperations(
  db: Database,
): Promise<number> {
  const active = await db
    .select({ id: instanceStateVolumeOperations.id })
    .from(instanceStateVolumeOperations)
    .where(inArray(instanceStateVolumeOperations.status, [...ACTIVE]))
    .limit(50);
  for (const op of active) await advanceVolumeOperation(db, op.id);
  return active.length;
}

/** For owners and the PWA: operations of an instance, newest first. */
export async function listVolumeOperations(
  db: Database,
  instanceId: string,
  limit = 10,
): Promise<VolumeOperation[]> {
  return db
    .select()
    .from(instanceStateVolumeOperations)
    .where(eq(instanceStateVolumeOperations.computeInstanceId, instanceId))
    .orderBy(desc(instanceStateVolumeOperations.createdAt))
    .limit(limit);
}

/** Whether a slot's volume holds data the owner has not deleted. */
export async function instanceHasRetainedVolume(
  db: Database,
  instanceId: string,
): Promise<boolean> {
  const [row] = await db
    .select({ volumeRef: instanceStateVolumes.volumeRef })
    .from(instanceStateVolumes)
    .innerJoin(
      instanceStateSlots,
      eq(instanceStateSlots.id, instanceStateVolumes.stateSlotId),
    )
    .where(
      and(
        eq(instanceStateSlots.computeInstanceId, instanceId),
        // A volume recorded missing holds nothing to retain: the rows whose
        // data is already gone must not keep the App undeletable.
        ne(instanceStateVolumes.status, "missing"),
      ),
    )
    .limit(1);
  return Boolean(row);
}

/**
 * What an owner may see about an instance's volume: never where it lives,
 * only its state, size, checkpoints to restore from, and operations.
 * `null` for an instance whose state is not volume-backed.
 */
export async function readVolumeSummary(db: Database, instanceId: string) {
  const slot = await volumeSlot(db, instanceId);
  if (!slot) return null;
  const volume = await readSlotVolume(db, slot.id);
  const [row] = volume
    ? await db
        .select({
          usageBytes: instanceStateVolumes.usageBytes,
          usageMeasuredAt: instanceStateVolumes.usageMeasuredAt,
          checkpointRevisionId: instanceStateVolumes.checkpointRevisionId,
          checkpointWriterEpoch: instanceStateVolumes.checkpointWriterEpoch,
        })
        .from(instanceStateVolumes)
        .where(eq(instanceStateVolumes.volumeRef, volume.volumeRef))
        .limit(1)
    : [];
  const checkpoints = await db
    .select({
      id: instanceStateRevisions.id,
      createdAt: instanceStateRevisions.createdAt,
      byteSize: instanceStateRevisions.byteSize,
      committedByRunId: instanceStateRevisions.committedByRunId,
    })
    .from(instanceStateRevisions)
    .innerJoin(
      instanceStateVolumeOperations,
      and(
        eq(
          instanceStateVolumeOperations.writerRunId,
          instanceStateRevisions.committedByRunId,
        ),
        eq(instanceStateVolumeOperations.kind, "checkpoint"),
        eq(instanceStateVolumeOperations.status, "succeeded"),
      ),
    )
    .where(eq(instanceStateRevisions.stateSlotId, slot.id))
    .orderBy(desc(instanceStateRevisions.createdAt))
    .limit(20);
  const operations = await listVolumeOperations(db, instanceId, 5);
  const active = operations.find((op) =>
    (ACTIVE as readonly string[]).includes(op.status),
  );
  return {
    status: volume?.status ?? "none",
    capacity_bytes: volume?.capacityBytes ?? null,
    usage_bytes: row?.usageBytes ?? null,
    usage_measured_at: row?.usageMeasuredAt ?? null,
    latest_checkpoint_id: row?.checkpointRevisionId ?? null,
    // Exportable without a new checkpoint: nothing has written since.
    checkpoint_current:
      Boolean(row?.checkpointRevisionId) &&
      row?.checkpointRevisionId === slot.headRevisionId &&
      row?.checkpointWriterEpoch === slot.writerEpoch,
    checkpoints: checkpoints.map((checkpoint) => ({
      revision_id: checkpoint.id,
      created_at: checkpoint.createdAt,
      byte_size: checkpoint.byteSize,
    })),
    active_operation: active
      ? { id: active.id, kind: active.kind, status: active.status }
      : null,
    recent_operations: operations.map((op) => ({
      id: op.id,
      kind: op.kind,
      status: op.status,
      error: op.error,
      created_at: op.createdAt,
      finished_at: op.finishedAt,
      recovery_hold:
        op.recoveryHoldGeneration && op.recoveryHoldStatus
          ? {
              generation: op.recoveryHoldGeneration,
              status: op.recoveryHoldStatus,
            }
          : null,
    })),
  };
}
