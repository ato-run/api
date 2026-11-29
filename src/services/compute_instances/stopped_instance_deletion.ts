/**
 * Removing an Instance on a host where its data and fixed TCP sockets live on
 * the owner's own Runner.
 *
 * Nothing is taken on trust here: the Instance must be at rest (every Run's
 * stop confirmed, no writer, no quarantine, no volume operation, no bound
 * socket) and its Runner-local volume must already have been deleted through
 * the explicit volume `delete` operation. The check, the removal and the
 * release of the Instance's fixed TCP reservations and egress grants commit
 * together, so an address is never free while its previous holder can run.
 */

import type { Database } from "../../db";
import { runResourcesReleasedPredicate } from "../run_stop";
import { purgeInstanceData } from "./instances";

export type InstanceRestBlocker =
  | "runtime_policy_running"
  | "run_stop_unconfirmed"
  | "state_writer_active"
  | "state_writer_quarantined"
  | "state_volume_operation_in_progress"
  | "tcp_binding_live"
  | "state_volume_retained";

/**
 * Each condition as fixed SQL over `?1`, the Instance id. The release
 * evidence for a platform placement is resolved before the statement is
 * built; where no platform placement exists it is the ordinary Runner
 * evidence.
 */
async function restBlockers(): Promise<
  ReadonlyArray<readonly [InstanceRestBlocker, string]>
> {
  const released = await runResourcesReleasedPredicate(
    "prior.run_id",
    "prior.lease_id",
  );
  return [
    [
      "runtime_policy_running",
      `EXISTS (SELECT 1 FROM instance_runtime_policies policy
      WHERE policy.compute_instance_id = ?1 AND policy.desired_state = 'running')`,
    ],
    [
      // A volume operation's own Run starts no workload; once the operation has
      // ended, the writer, quarantine and operation checks below speak for it.
      "run_stop_unconfirmed",
      `EXISTS (SELECT 1 FROM compute_instance_runs prior
      WHERE prior.compute_instance_id = ?1
        AND NOT ${released}
        AND NOT EXISTS (SELECT 1 FROM instance_state_volume_operations maintenance
          WHERE maintenance.writer_run_id = prior.run_id
            AND maintenance.compute_instance_id = prior.compute_instance_id
            AND maintenance.status IN ('succeeded', 'failed', 'interrupted')))`,
    ],
    [
      "state_writer_active",
      `EXISTS (SELECT 1 FROM instance_state_slots slot
      WHERE slot.compute_instance_id = ?1 AND slot.active_writer_run_id IS NOT NULL)`,
    ],
    [
      "state_writer_quarantined",
      `EXISTS (SELECT 1 FROM instance_state_slots slot
      WHERE slot.compute_instance_id = ?1
        AND (slot.quarantined_run_id IS NOT NULL OR slot.quarantined_at IS NOT NULL))`,
    ],
    [
      "state_volume_operation_in_progress",
      `EXISTS (SELECT 1 FROM instance_state_volume_operations operation
      WHERE operation.compute_instance_id = ?1
        AND operation.status IN ('waiting_for_stop', 'running'))`,
    ],
    [
      "tcp_binding_live",
      `EXISTS (SELECT 1 FROM instance_tcp_allocations socket
      JOIN runtime_tcp_bindings live ON live.allocation_id = socket.id
      WHERE socket.compute_instance_id = ?1 AND live.status <> 'detached')`,
    ],
    [
      // Same meaning as `instanceHasRetainedVolume`: a volume recorded missing
      // holds nothing, any other volume still has bytes on its Runner.
      "state_volume_retained",
      `EXISTS (SELECT 1 FROM instance_state_volumes volume
      JOIN instance_state_slots slot ON slot.id = volume.state_slot_id
      WHERE slot.compute_instance_id = ?1 AND volume.status <> 'missing')`,
    ],
  ];
}

/** What currently keeps an Instance from being treated as at rest. */
export async function instanceRestBlockers(
  db: Database,
  instanceId: string,
): Promise<InstanceRestBlocker[]> {
  const blockers = await restBlockers();
  const row = await db.$client
    .prepare(
      `SELECT ${blockers.map(([code, sql]) => `${sql} AS ${code}`).join(", ")}`,
    )
    .bind(instanceId)
    .first<Record<InstanceRestBlocker, number>>();
  return blockers.map(([code]) => code).filter((code) => row?.[code]);
}

export type StoppedInstanceDeletion =
  | { ok: true }
  | { ok: false; code: "compute_instance_not_found" }
  | {
      ok: false;
      code: "state_volume_retained" | "instance_not_stopped";
      blockers: InstanceRestBlocker[];
    };

export async function deleteStoppedInstance(
  db: Database,
  input: { instanceId: string; ownerUserId: string },
): Promise<StoppedInstanceDeletion> {
  const d1 = db.$client;
  // The timestamp also marks the removal made by this very call: the
  // reservations are released only by the batch that passed the checks.
  const now = new Date().toISOString();
  const removedHere = `EXISTS (SELECT 1 FROM compute_instances removed
    WHERE removed.id = ?1 AND removed.owner_user_id = ?2
      AND removed.status = 'deleted' AND removed.updated_at = ?3)`;
  const blockers = await restBlockers();
  const [removal] = await d1.batch([
    d1
      .prepare(
        `UPDATE compute_instances SET status = 'deleted', updated_at = ?3
          WHERE id = ?1 AND owner_user_id = ?2 AND status = 'active'
            ${blockers.map(([, sql]) => `AND NOT ${sql}`).join("\n            ")}`,
      )
      .bind(input.instanceId, input.ownerUserId, now),
    d1
      .prepare(
        `UPDATE instance_tcp_allocations
          SET status = 'revoked', generation = generation + 1, updated_at = datetime('now')
          WHERE compute_instance_id = ?1 AND status = 'allocated' AND ${removedHere}`,
      )
      .bind(input.instanceId, input.ownerUserId, now),
    d1
      .prepare(
        `UPDATE instance_tcp_egress_grants
          SET status = 'revoked', generation = generation + 1, updated_at = datetime('now')
          WHERE compute_instance_id = ?1 AND status <> 'revoked' AND ${removedHere}`,
      )
      .bind(input.instanceId, input.ownerUserId, now),
  ]);
  if (!removal.meta.changes) {
    const current = await d1
      .prepare(
        "SELECT status FROM compute_instances WHERE id = ?1 AND owner_user_id = ?2",
      )
      .bind(input.instanceId, input.ownerUserId)
      .first<{ status: string }>();
    if (!current) return { ok: false, code: "compute_instance_not_found" };
    if (current.status !== "deleted") {
      const blockersNow = await instanceRestBlockers(db, input.instanceId);
      const onlyVolume =
        blockersNow.length === 1 && blockersNow[0] === "state_volume_retained";
      return {
        ok: false,
        code: onlyVolume ? "state_volume_retained" : "instance_not_stopped",
        blockers: blockersNow,
      };
    }
    // Already removed: finish whatever an interrupted removal left behind.
  }
  await purgeInstanceData(db, input.instanceId);
  return { ok: true };
}
