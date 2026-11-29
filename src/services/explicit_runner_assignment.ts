/** Operational placement restriction. Never part of a launch spec, K or D. */
import { and, eq, exists, sql } from "drizzle-orm";
import type { Database } from "../db";
import {
  computeInstances,
  computeInstanceRuns,
  instanceStateVolumeOperations,
  portableApplicationImports,
  runs,
} from "../db/schema";
import {
  portablePlacementSchema,
  type PortablePlacement,
} from "./capsule_bundle";

export const EXPLICIT_RUNNER_ASSIGNMENT_FEATURE =
  "runtime_feature=explicit_runner_assignment_v1";
export const EXPLICIT_STATE_VOLUME_MAINTENANCE_FEATURE =
  "runtime_feature=explicit_state_volume_maintenance_v1";
export const STATE_VOLUME_RELOCATION_FEATURE = "runtime_feature=state_volume_relocation_v1";

export function supportsExplicitStateVolumeMaintenance(raw: string | null | undefined, extra?: string): boolean {
  try {
    const values: unknown = JSON.parse(raw ?? "[]");
    return Array.isArray(values) && values.includes(EXPLICIT_RUNNER_ASSIGNMENT_FEATURE) &&
      values.includes(EXPLICIT_STATE_VOLUME_MAINTENANCE_FEATURE) && (!extra || values.includes(extra));
  } catch {
    return false;
  }
}

export function requiresExplicitRunnerAssignment(
  raw: string | null | undefined,
): boolean {
  try {
    const values: unknown = JSON.parse(raw ?? "[]");
    return (
      Array.isArray(values) &&
      values.includes(EXPLICIT_RUNNER_ASSIGNMENT_FEATURE)
    );
  } catch {
    return false;
  }
}

export function explicitRunnerAssignmentFields(
  placement: PortablePlacement,
  runnerId: string,
  capabilities: string | null | undefined,
): { explicit_runner_id?: string } | null {
  if (!requiresExplicitRunnerAssignment(capabilities)) return {};
  return placement.kind === "user_runner" && placement.runner_id === runnerId
    ? { explicit_runner_id: runnerId }
    : null;
}

interface AssignmentScope {
  runnerId: string;
  ownerUserId: string;
  runId: string;
  leaseId: string;
  instanceId: string;
  launchSpecDigest: string;
}
interface LaunchAssignmentProof extends AssignmentScope {
  kind: "runtime_launch";
  importId: string;
  placementJson: string;
}

interface VolumeAssignmentTarget {
  runnerId: string;
  ownerUserId: string;
  instanceId: string;
  operationId: string;
  volumeRef: string;
}

interface VolumeAssignmentProof extends VolumeAssignmentTarget {
  kind: "state_volume_maintenance";
  runId: string;
  leaseId: string;
  operation: "checkpoint" | "restore" | "delete";
  stateKey: string;
  writerFence: number;
  candidateCapacityBytes: number | null;
}

export type ExplicitAssignmentProof = LaunchAssignmentProof | VolumeAssignmentProof;

/** Shared by dispatch and claim. A personal Runner may maintain its resident
 * volume or a separately reserved restore candidate for that same owner. */
export function ownedVolumeMaintenanceTarget(scope: VolumeAssignmentTarget, candidateCapacityBytes?: number | null) {
  return sql`EXISTS (
    SELECT 1 FROM owned_state_volume_maintenance_targets target
    WHERE target.operation_id = ${scope.operationId} AND target.runner_id = ${scope.runnerId}
      AND target.owner_user_id = ${scope.ownerUserId} AND target.instance_id = ${scope.instanceId}
      AND target.volume_ref = ${scope.volumeRef}
      AND ${candidateCapacityBytes === undefined ? sql`1 = 1` : sql`target.candidate_capacity_bytes IS ${candidateCapacityBytes}`}
  )`;
}

function volumeAssignmentRows(db: Database, scope: VolumeAssignmentProof) {
  const operation = instanceStateVolumeOperations;
  return db.select({ id: operation.id }).from(operation).where(and(
    eq(operation.id, scope.operationId),
    eq(operation.status, "running"),
    eq(operation.kind, scope.operation),
    eq(operation.writerRunId, scope.runId),
    eq(operation.leaseId, scope.leaseId),
    eq(operation.writerFence, scope.writerFence),
    ownedVolumeMaintenanceTarget(scope, scope.candidateCapacityBytes),
    sql`EXISTS (
      SELECT 1 FROM instance_state_slots slot
      JOIN compute_instance_run_states grant ON grant.state_slot_id = slot.id
      JOIN compute_instance_runs launch ON launch.run_id = grant.run_id
      JOIN runs run ON run.id = launch.run_id
      WHERE slot.id = ${operation.stateSlotId} AND slot.state_key = ${scope.stateKey}
        AND slot.active_writer_run_id = ${scope.runId} AND slot.writer_epoch = ${scope.writerFence}
        AND grant.run_id = ${scope.runId} AND grant.state_key = ${scope.stateKey}
        AND grant.writer_fence = ${scope.writerFence} AND grant.volume_ref = ${scope.volumeRef}
        AND grant.start_revision_id IS CASE ${operation.kind}
          WHEN 'restore' THEN ${operation.targetRevisionId}
          WHEN 'checkpoint' THEN slot.head_revision_id ELSE NULL END
        AND grant.status = 'granted' AND launch.lease_id = ${scope.leaseId}
        AND launch.compute_instance_id = ${scope.instanceId}
        AND launch.launch_spec_digest = ${`volume-operation:${scope.operationId}`}
        AND run.user_id = ${scope.ownerUserId}
    )`,
  ));
}

function assignmentRows(
  db: Database,
  scope: AssignmentScope,
  proof?: LaunchAssignmentProof,
) {
  return db
    .select({
      importId: portableApplicationImports.id,
      placementJson: portableApplicationImports.placementJson,
    })
    .from(portableApplicationImports)
    .innerJoin(
      computeInstances,
      eq(computeInstances.id, portableApplicationImports.instanceId),
    )
    .innerJoin(
      computeInstanceRuns,
      eq(computeInstanceRuns.computeInstanceId, computeInstances.id),
    )
    .innerJoin(runs, eq(runs.id, computeInstanceRuns.runId))
    .where(
      and(
        eq(portableApplicationImports.ownerUserId, scope.ownerUserId),
        eq(computeInstances.ownerUserId, scope.ownerUserId),
        eq(computeInstances.status, "active"),
        eq(runs.userId, scope.ownerUserId),
        eq(portableApplicationImports.instanceId, scope.instanceId),
        eq(portableApplicationImports.runId, scope.runId),
        eq(portableApplicationImports.leaseId, scope.leaseId),
        eq(computeInstanceRuns.runId, scope.runId),
        eq(computeInstanceRuns.leaseId, scope.leaseId),
        eq(computeInstanceRuns.launchSpecDigest, scope.launchSpecDigest),
        ...(proof
          ? [
              eq(portableApplicationImports.id, proof.importId),
              eq(portableApplicationImports.placementJson, proof.placementJson),
            ]
          : []),
      ),
    );
}

/** null = legacy payload; an error withholds without claiming or mutating. */
export async function readExplicitAssignmentProof(
  db: Database,
  input: {
    runnerId: string;
    ownerUserId: string;
    runId: string;
    leaseId: string;
    capabilitiesJson: string;
    managementKind: string;
    command: unknown;
  },
): Promise<
  ExplicitAssignmentProof | null | { error: string; pending?: boolean }
> {
  const command = input.command as Record<string, unknown> | null;
  const supplied =
    command != null &&
    typeof command === "object" &&
    Object.hasOwn(command, "explicit_runner_id");
  if (!requiresExplicitRunnerAssignment(input.capabilitiesJson) && !supplied &&
      !(input.managementKind === "user_managed" && command?.kind === "state_volume_maintenance"))
    return null;
  if (command?.kind === "state_volume_maintenance") {
    const candidateCapacityBytes = command.candidate_capacity_bytes;
    if (
      input.managementKind !== "user_managed" ||
      !supportsExplicitStateVolumeMaintenance(input.capabilitiesJson) ||
      command.explicit_runner_id !== input.runnerId || command.run_id !== input.runId ||
      typeof command.compute_instance_id !== "string" || typeof command.operation_id !== "string" ||
      (command.operation !== "checkpoint" && command.operation !== "restore" && command.operation !== "delete") ||
      typeof command.state_key !== "string" ||
      typeof command.volume_ref !== "string" || typeof command.writer_fence !== "number" ||
      !Number.isSafeInteger(command.writer_fence) || command.writer_fence <= 0 ||
      (candidateCapacityBytes !== undefined && (typeof candidateCapacityBytes !== "number" ||
        !Number.isSafeInteger(candidateCapacityBytes) || candidateCapacityBytes <= 0 ||
        command.operation !== "restore" ||
        !supportsExplicitStateVolumeMaintenance(input.capabilitiesJson, STATE_VOLUME_RELOCATION_FEATURE)))
    ) return { error: "explicit_runner_assignment_mismatch" };
    const proof: VolumeAssignmentProof = {
      kind: "state_volume_maintenance",
      runnerId: input.runnerId,
      ownerUserId: input.ownerUserId,
      runId: input.runId,
      leaseId: input.leaseId,
      instanceId: command.compute_instance_id,
      operationId: command.operation_id,
      operation: command.operation,
      stateKey: command.state_key,
      volumeRef: command.volume_ref,
      writerFence: command.writer_fence,
      candidateCapacityBytes: typeof candidateCapacityBytes === "number" ? candidateCapacityBytes : null,
    };
    const [row] = await volumeAssignmentRows(db, proof).limit(1);
    return row ? proof : { error: "explicit_runner_assignment_not_current" };
  }
  if (
    !command ||
    command.kind !== "runtime_launch" ||
    command.explicit_runner_id !== input.runnerId ||
    command.run_id !== input.runId ||
    typeof command.compute_instance_id !== "string" ||
    typeof command.launch_spec_digest !== "string"
  )
    return { error: "explicit_runner_assignment_mismatch" };
  if (input.managementKind !== "user_managed")
    return { error: "explicit_runner_assignment_mismatch" };
  const scope = {
    runnerId: input.runnerId,
    ownerUserId: input.ownerUserId,
    runId: input.runId,
    leaseId: input.leaseId,
    instanceId: command.compute_instance_id,
    launchSpecDigest: command.launch_spec_digest,
  };
  const [row] = await assignmentRows(db, scope).limit(1);
  if (!row) {
    const [initial] = await db
      .select({
        runId: portableApplicationImports.runId,
        leaseId: portableApplicationImports.leaseId,
      })
      .from(portableApplicationImports)
      .innerJoin(
        computeInstances,
        eq(computeInstances.id, portableApplicationImports.instanceId),
      )
      .where(
        and(
          eq(portableApplicationImports.instanceId, scope.instanceId),
          eq(portableApplicationImports.ownerUserId, scope.ownerUserId),
          eq(computeInstances.ownerUserId, scope.ownerUserId),
          eq(computeInstances.status, "active"),
        ),
      )
      .limit(1);
    return initial?.runId === null && initial.leaseId === null
      ? { error: "explicit_runner_assignment_pending", pending: true }
      : { error: "explicit_runner_assignment_not_current" };
  }
  let placement;
  try {
    placement = portablePlacementSchema.safeParse(
      JSON.parse(row.placementJson),
    );
  } catch {
    return { error: "explicit_runner_assignment_mismatch" };
  }
  if (
    !placement.success ||
    placement.data.kind !== "user_runner" ||
    placement.data.runner_id !== input.runnerId
  )
    return { error: "explicit_runner_assignment_mismatch" };
  return { kind: "runtime_launch", ...scope, ...row };
}

/** Reuse the exact read predicate in the claim transaction, plus saved bytes. */
export function explicitAssignmentProofMatches(
  db: Database,
  proof: ExplicitAssignmentProof,
) {
  return exists(proof.kind === "state_volume_maintenance"
    ? volumeAssignmentRows(db, proof)
    : assignmentRows(db, proof, proof));
}
