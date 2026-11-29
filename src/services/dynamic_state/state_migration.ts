/**
 * #1572 Stateful Derivation Update — snapshot, copy-on-migrate and atomic
 * adoption (P1-A / P1-B / P1-D).
 *
 * The property this file exists for is not "a new Derivation can be started".
 * It is that an Instance can move to a new Derivation **without ever handing
 * its users' data to a program that has not proven it under the same frozen
 * Contract K**, and without a crash in the middle leaving the App on a program
 * nobody chose.
 *
 *   MigrationAccepted =
 *       SameK
 *     ∧ Verified(D_new, K, P)        // existing verification-job receipt
 *     ∧ SCE.valid                    // ato.state-continuity-evidence/1
 *     ∧ EffectPolicy.accepted
 *     ∧ AtomicAdoption               // one CAS batch, idempotent
 *
 * What is REUSED and must not be re-implemented here:
 *   - the writer fence / quarantine and "never release without a confirmed
 *     stop" (dynamic_state/writer.ts, settlement.ts, reclaim.ts),
 *   - the volume maintenance lease (checkpoint/restore) and its single-flight
 *     and launch-refusal (volume_operations.ts, portable_application_launch),
 *   - the content-addressed state artifact store (artifact_store.ts),
 *   - the Contract receipt schema and the verification-job claim/observe/ack
 *     path (capsule_bundles.ts). This module never decides Contract
 *     satisfaction itself; it only reads the receipt the existing path wrote.
 *
 * What is new, because nothing existing can express it:
 *   - a snapshot REGISTRY row (identity/provenance/drill of a checkpoint),
 *   - a candidate volume beside the slot's one active volume,
 *   - the adoption state machine + its crash-recovery cursor.
 */

import { and, desc, eq, inArray, isNull, sql } from "drizzle-orm";
import { ulid } from "ulid";

import type { AppEnv } from "../../bindings";
import type { Database } from "../../db";
import {
  capsuleBundles,
  computeInstanceRunStates,
  computeInstances,
  computeSchemas,
  instanceDerivationAdoptions,
  instanceStateRevisions,
  instanceStateSnapshots,
  instanceStateSlots,
  instanceStateVolumeCandidates,
  instanceStateVolumeLineage,
  instanceStateVolumes,
  patchAdoptionVerdicts,
  patchCandidates,
  portableApplicationImportRequests,
  portableApplicationImports,
  portableApplicationVerificationJobs,
  runnerLeases,
  runs,
} from "../../db/schema";
import { canonicalJson, sha256Digest } from "../static_web/contract";
import {
  portableBundleVerificationReportSchema,
  type PortableBundleVerificationReport,
} from "../capsule_bundle";
import {
  advanceVolumeOperation,
  readVolumeOperation,
  startVolumeOperation,
} from "./volume_operations";
import {
  evaluateMigrationEffectPolicy,
  type MigrationEffectPolicyDecision,
} from "./effect_policy";
import { validateMemosStateContinuityEvidence } from "./state_continuity";
import { launchPortableRoute } from "../portable_application_launch";
import { upsertCompute, upsertSchema } from "../compute_instances/instances";
import { readSlotVolume } from "./volume";
import { resolveReadyRoute } from "../runtime_routes/routes";
import { reconcilePortableImportAttempt } from "../portable_attempt_lifecycle";

export const STATE_SNAPSHOT_SCHEMA = "ato.state-snapshot/1";
export const STATE_MIGRATION_EVIDENCE_SCHEMA = "ato.state-migration-evidence/1";

/** The attempt deadline for the new D's launch+verify (mirrors the import
 *  path; the adoption reconciler reaps past it). */
export const ADOPTION_ATTEMPT_DEADLINE_MS = 10 * 60_000;

export type AdoptionRow = typeof instanceDerivationAdoptions.$inferSelect;

export type AdoptionError =
  | "instance_not_found"
  | "portable_import_not_found"
  | "target_bundle_not_found"
  | "target_bundle_not_ready"
  | "target_derivation_not_declared"
  | "candidate_contract_mismatch"
  | "state_shape_incompatible"
  | "state_volume_not_found"
  | "state_volume_missing"
  | "effect_policy_rejected"
  | "adoption_already_in_flight"
  | "adoption_not_found"
  | "adoption_not_ready"
  | "adoption_generation_changed"
  | "adoption_state_changed"
  | "snapshot_failed"
  | "drill_failed"
  | "verification_failed"
  | "sce_required"
  | "sce_invalid"
  | "effect_policy_missing"
  | "launch_failed"
  | "volume_operation_in_progress"
  // #1573 hand-off: an adoption may name the patch verdict that authorized it.
  | "patch_verdict_not_found"
  | "patch_verdict_rejected"
  /** A patch adoption reached /adopt without naming the authorizing verdict. */
  | "patch_verdict_required"
  | "patch_verdict_derivation_mismatch"
  | "patch_verdict_contract_mismatch";

export type AdoptionResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: AdoptionError; detail?: unknown };

function failure(code: AdoptionError, detail?: unknown): AdoptionResult<never> {
  return { ok: false, code, detail };
}

function newId(prefix: string): string {
  return `${prefix}_${ulid()}`;
}

async function activeImport(db: Database, instanceId: string) {
  const [row] = await db
    .select()
    .from(portableApplicationImports)
    .where(
      and(
        eq(portableApplicationImports.instanceId, instanceId),
        eq(portableApplicationImports.active, 1),
      ),
    )
    .limit(1);
  return row ?? null;
}

async function bundleReport(
  db: Database,
  bundleId: string,
): Promise<{ report: PortableBundleVerificationReport; sha256: string } | null> {
  const [bundle] = await db
    .select({
      id: capsuleBundles.id,
      validationStatus: capsuleBundles.validationStatus,
      validatorReportJson: capsuleBundles.validatorReportJson,
      transportDigest: capsuleBundles.transportDigest,
    })
    .from(capsuleBundles)
    .where(eq(capsuleBundles.id, bundleId))
    .limit(1);
  if (!bundle || bundle.validationStatus !== "ready" || !bundle.validatorReportJson) {
    return null;
  }
  const parsed = portableBundleVerificationReportSchema.safeParse(
    JSON.parse(bundle.validatorReportJson),
  );
  if (!parsed.success) return null;
  return { report: parsed.data, sha256: bundle.transportDigest };
}

type BundleRoute = PortableBundleVerificationReport["routes"][number];

function routeOf(
  report: PortableBundleVerificationReport,
  derivationRef: string,
): BundleRoute | null {
  return report.routes.find((route) => route.derivation_ref === derivationRef) ?? null;
}

/** SameK is the frozen canonical Contract body, i.e. its digest. Two bundles
 *  that disagree here are two different programs, whatever else matches. */
function sameK(
  oldReport: PortableBundleVerificationReport,
  newReport: PortableBundleVerificationReport,
): boolean {
  return oldReport.root_contract_ref === newReport.root_contract_ref;
}

/** The state a route declares must be read by both programs at the same key
 *  and mount; otherwise "migrating" would start the new D against a fresh
 *  directory and call the empty result continuity. */
function stateShapeCompatible(
  oldRoute: BundleRoute,
  newRoute: BundleRoute,
): boolean {
  const oldState = oldRoute.state;
  const newState = newRoute.state;
  if (!oldState || !newState) return false;
  return (
    oldState.state_key === newState.state_key &&
    oldState.mount_target === newState.mount_target &&
    oldState.protocol === newState.protocol &&
    oldState.access === newState.access &&
    newRoute.realization === "oci"
  );
}

function effectFacts(
  report: PortableBundleVerificationReport,
  route: BundleRoute,
  bundleSha256: string,
) {
  return {
    bundleSha256,
    derivationRef: route.derivation_ref,
    modelSetRefs: (route.model_sets ?? []).map(
      (set: { content_ref: string }) => set.content_ref,
    ),
    host: route.host,
    // Portable bundle reports carry no effects field; external network is the
    // only declared side-effect surface that exists today. Absent = none.
    network: { egress: [], fixed_tcp: [] },
    secretBindingIds: [] as string[],
  };
}

/**
 * P1-A/P1-D: start an adoption.
 *
 * Everything that can refuse the migration runs BEFORE any state is touched:
 * SameK, state shape, effect policy, single-flight. Nothing here stops a Run,
 * takes a writer or writes a volume.
 */
/**
 * #1573 hand-off: resolve and check the patch verdict that authorizes a switch.
 *
 * Shared by `begin` (a caller that already has a verdict gates early) and
 * `adopt` (the receipt only exists after the drill, so the verdict is normally
 * recorded between ready and adopt). The check is about Identity K and the
 * candidate D, never about state shape.
 */
async function resolvePatchVerdictLink(
  db: Database,
  input: { patchVerdictId: string; toDerivationRef: string; contractRef: string },
): Promise<
  | { ok: true; verdictId: string; candidateId: string }
  | { ok: false; code: AdoptionError; detail?: unknown }
> {
  const [linked] = await db
    .select({
      verdictId: patchAdoptionVerdicts.id,
      candidateId: patchAdoptionVerdicts.candidateId,
      allowed: patchAdoptionVerdicts.allowed,
      candidateDerivationRef: patchCandidates.candidateDerivationRef,
      frozenContractRef: patchCandidates.frozenContractRef,
    })
    .from(patchAdoptionVerdicts)
    .innerJoin(
      patchCandidates,
      eq(patchCandidates.id, patchAdoptionVerdicts.candidateId),
    )
    .where(eq(patchAdoptionVerdicts.id, input.patchVerdictId))
    .limit(1);
  if (!linked) return { ok: false, code: "patch_verdict_not_found" };
  if (linked.allowed !== 1) {
    return { ok: false, code: "patch_verdict_rejected", detail: { verdictId: linked.verdictId } };
  }
  if (linked.candidateDerivationRef !== input.toDerivationRef) {
    return {
      ok: false,
      code: "patch_verdict_derivation_mismatch",
      detail: {
        verdictId: linked.verdictId,
        verdictDerivation: linked.candidateDerivationRef,
        adoptionDerivation: input.toDerivationRef,
      },
    };
  }
  if (linked.frozenContractRef !== input.contractRef) {
    return {
      ok: false,
      code: "patch_verdict_contract_mismatch",
      detail: {
        verdictId: linked.verdictId,
        verdictContract: linked.frozenContractRef,
        adoptionContract: input.contractRef,
      },
    };
  }
  return { ok: true, verdictId: linked.verdictId, candidateId: linked.candidateId };
}

export async function beginDerivationAdoption(
  db: Database,
  input: {
    instanceId: string;
    ownerUserId: string;
    toBundleId: string;
    toDerivationRef?: string | null;
    requestedBy: string;
    /**
     * #1573: when the switch was authorized by a recorded patch verdict, name
     * it. The verdict must be allowed and must describe THIS candidate D under
     * the frozen K, otherwise the adoption is refused before any state moves.
     * Omitted by the non-patch flows.
     */
    patchVerdictId?: string | null;
    /**
     * #1573: start a PATCH adoption. It must name an allowed patch verdict when
     * it reaches /adopt; the non-patch flows leave this false/unset.
     */
    patch?: boolean;
    effectApproval?: {
      approvedBy: string;
      approvedAt: string;
      scope: string;
    } | null;
  },
): Promise<AdoptionResult<AdoptionRow>> {
  const [instance] = await db
    .select()
    .from(computeInstances)
    .where(
      and(
        eq(computeInstances.id, input.instanceId),
        eq(computeInstances.ownerUserId, input.ownerUserId),
        eq(computeInstances.status, "active"),
      ),
    )
    .limit(1);
  if (!instance) return failure("instance_not_found");

  const from = await activeImport(db, input.instanceId);
  if (!from) return failure("portable_import_not_found");
  const old = await bundleReport(db, from.bundleId);
  if (!old) return failure("portable_import_not_found");
  const next = await bundleReport(db, input.toBundleId);
  if (!next) return failure("target_bundle_not_ready");

  const toDerivationRef =
    input.toDerivationRef ??
    (next.report.derivation_refs.length === 1
      ? next.report.derivation_refs[0]
      : null);
  if (!toDerivationRef || !next.report.derivation_refs.includes(toDerivationRef)) {
    return failure("target_derivation_not_declared");
  }
  const oldRoute = routeOf(old.report, from.selectedDerivationRef);
  const newRoute = routeOf(next.report, toDerivationRef);
  if (!oldRoute || !newRoute) return failure("state_shape_incompatible");

  // ── SameK, before anything else ─────────────────────────────────────────
  if (!sameK(old.report, next.report)) {
    return failure("candidate_contract_mismatch", {
      from: old.report.root_contract_ref,
      to: next.report.root_contract_ref,
    });
  }
  if (!stateShapeCompatible(oldRoute, newRoute)) {
    return failure("state_shape_incompatible");
  }

  // ── #1573 hand-off: a named patch verdict must authorize THIS switch ────
  // This belongs with the identity checks: the verdict is evidence about K and
  // D, not about state shape. It runs before the volume work, so a refused
  // hand-off touches nothing.
  let patch: { verdictId: string; candidateId: string } | null = null;
  if (input.patchVerdictId) {
    const linked = await resolvePatchVerdictLink(db, {
      patchVerdictId: input.patchVerdictId,
      toDerivationRef,
      contractRef: old.report.root_contract_ref,
    });
    if (!linked.ok) return failure(linked.code, linked.detail);
    patch = { verdictId: linked.verdictId, candidateId: linked.candidateId };
  }

  // ── Effect policy, before any state is touched ──────────────────────────
  const effectPolicy = evaluateMigrationEffectPolicy({
    from: effectFacts(old.report, oldRoute, old.sha256),
    to: effectFacts(next.report, newRoute, next.sha256),
    approval: input.effectApproval ?? null,
  });
  if (effectPolicy.decision !== "accepted") {
    return failure("effect_policy_rejected", effectPolicy);
  }

  // ── The volume-backed slot this migration will copy ─────────────────────
  const [slot] = await db
    .select()
    .from(instanceStateSlots)
    .where(
      and(
        eq(instanceStateSlots.computeInstanceId, input.instanceId),
        eq(instanceStateSlots.storageMode, "runner_volume"),
      ),
    )
    .limit(1);
  if (!slot) return failure("state_volume_not_found");
  const volume = await readSlotVolume(db, slot.id);
  if (!volume) return failure("state_volume_not_found");
  if (volume.status === "missing") return failure("state_volume_missing");

  // ── Ensure the candidate bundle has a Compute/Schema to launch under ────
  // The existing import path creates these; an adoption creates them for the
  // candidate bundle without creating a second Instance. A retry of the same
  // adoption reuses the ids already recorded on its row.
  const compute = await upsertCompute(db, {
    ownerUserId: input.ownerUserId,
    displayName: next.report.title,
    originKind: "local_upload",
    originKey: null,
    capsuleRevisionId: `portable:${input.toBundleId}`,
    staticMaterializationId: `portable_runtime_${input.toBundleId}_${toDerivationRef.slice(-16)}`,
    baseHost: "app.ato.run",
    resolveSourcePresentation: false,
  });
  const schema = await upsertSchema(db, {
    computeId: compute.id,
    capsuleRevisionId: `portable:${input.toBundleId}`,
    staticMaterializationId: `portable_runtime_${input.toBundleId}_${toDerivationRef.slice(-16)}`,
  });

  const adoption = {
    id: newId("dadopt"),
    computeInstanceId: input.instanceId,
    status: "preparing" as const,
    fromImportId: from.id,
    fromBundleId: from.bundleId,
    fromBundleSha256: from.bundleSha256,
    fromDerivationRef: from.selectedDerivationRef,
    fromSchemaId: instance.currentSchemaId,
    toBundleId: input.toBundleId,
    toBundleSha256: next.sha256,
    toDerivationRef,
    toComputeId: compute.id,
    toSchemaId: schema.id,
    contractRef: old.report.root_contract_ref,
    patchVerdictId: patch?.verdictId ?? null,
    patchCandidateId: patch?.candidateId ?? null,
    patchAdoption: input.patch ? 1 : 0,
    effectPolicyJson: canonicalJson(effectPolicy),
    effectDecision: effectPolicy.decision,
    requestedBy: input.requestedBy,
  };
  try {
    await db.insert(instanceDerivationAdoptions).values(adoption);
  } catch {
    // The one-live-adoption-per-instance index is the single-flight.
    return failure("adoption_already_in_flight");
  }

  // ── P1-A: snapshot the active volume via the existing checkpoint lease ──
  const snapshot = await startVolumeOperation(db, {
    instanceId: input.instanceId,
    kind: "checkpoint",
    requestedBy: input.requestedBy,
  });
  if (!snapshot.ok) {
    await abortRow(db, adoption.id, "snapshot_failed", snapshot.code);
    return failure("snapshot_failed", snapshot.code);
  }
  await db
    .update(instanceDerivationAdoptions)
    .set({
      status: "snapshotting",
      snapshotOperationId: snapshot.value.id,
      updatedAt: sql`(datetime('now'))`,
    })
    .where(eq(instanceDerivationAdoptions.id, adoption.id));
  return { ok: true, value: await readAdoption(db, adoption.id) };
}

async function readAdoption(db: Database, id: string): Promise<AdoptionRow> {
  const [row] = await db
    .select()
    .from(instanceDerivationAdoptions)
    .where(eq(instanceDerivationAdoptions.id, id))
    .limit(1);
  if (!row) throw new Error("derivation adoption vanished");
  return row;
}

async function abortRow(
  db: Database,
  id: string,
  failureCode: string,
  error?: unknown,
): Promise<void> {
  const [row] = await db
    .select()
    .from(instanceDerivationAdoptions)
    .where(eq(instanceDerivationAdoptions.id, id))
    .limit(1);
  // An aborted adoption must not leave its candidate as the slot's live
  // candidate: the next attempt has a different snapshot revision and would
  // otherwise reuse a volume seeded from the wrong state.
  // An aborted adoption must not leave its drill/migration Run serving: that
  // Run holds the slot and would block the next attempt's launch.
  try {
    const ready = await resolveReadyRoute(db, row.computeInstanceId);
    if (
      ready &&
      (ready.runId === row.drillRunId || ready.runId === row.migrationRunId)
    ) {
      const { sleepRoute } = await import("../runtime_routes/sleep");
      await sleepRoute(db, ready);
    }
  } catch {
    // best effort; the wake/stop reconcilers own the rest
  }
  if (row?.snapshotOperationId) {
    // A cancelled adoption must not leave its checkpoint operation holding the
    // slot: advance it once (lease-ended -> interrupted) so the next attempt
    // can take the slot. A still-live operation is left to the Runner/cron.
    try {
      await advanceVolumeOperation(db, row.snapshotOperationId);
    } catch {
      // best effort; the cron/reconciler owns the rest
    }
  }
  if (row?.candidateVolumeRef) {
    await db
      .update(instanceStateVolumeCandidates)
      .set({ status: "discarded", updatedAt: sql`(datetime('now'))` })
      .where(
        eq(
          instanceStateVolumeCandidates.candidateVolumeRef,
          row.candidateVolumeRef,
        ),
      );
  }
  await db
    .update(instanceDerivationAdoptions)
    .set({
      status: "aborted",
      failureCode,
      error: error === undefined ? null : String(error).slice(0, 1000),
      updatedAt: sql`(datetime('now'))`,
      finishedAt: sql`(datetime('now'))`,
    })
    .where(eq(instanceDerivationAdoptions.id, id));
}

/** Read-only status, for the owner and the E2E driver. */
export async function readDerivationAdoption(
  db: Database,
  input: { instanceId: string; adoptionId: string },
): Promise<AdoptionRow | null> {
  const [row] = await db
    .select()
    .from(instanceDerivationAdoptions)
    .where(
      and(
        eq(instanceDerivationAdoptions.id, input.adoptionId),
        eq(instanceDerivationAdoptions.computeInstanceId, input.instanceId),
      ),
    )
    .limit(1);
  return row ?? null;
}

/** The live adoption of an instance, if any. */
export async function liveDerivationAdoption(
  db: Database,
  instanceId: string,
): Promise<AdoptionRow | null> {
  const [row] = await db
    .select()
    .from(instanceDerivationAdoptions)
    .where(
      and(
        eq(instanceDerivationAdoptions.computeInstanceId, instanceId),
        inArray(instanceDerivationAdoptions.status, [
          "preparing",
          "snapshotting",
          "drilling",
          "verifying",
          "ready",
          "adopting",
        ]),
      ),
    )
    .limit(1);
  return row ?? null;
}

/**
 * Move one adoption forward as far as it can safely go right now.
 *
 * Idempotent and resumable: every step reads the recorded cursor, and a crash
 * between a step and its cursor write is re-derived from the observed state
 * (the volume operation row, the drill/migration Run, the candidate import's
 * verification status), never assumed.
 */
export async function advanceDerivationAdoption(
  db: Database,
  env: AppEnv["Bindings"],
  analytics: Parameters<typeof launchPortableRoute>[2],
  adoptionId: string,
): Promise<AdoptionRow> {
  let row = await readAdoption(db, adoptionId);
  switch (row.status) {
    case "snapshotting":
      row = await advanceSnapshot(db, row);
      break;
    case "drilling":
      row = await advanceDrill(db, env, analytics, row);
      break;
    case "verifying":
      row = await advanceVerification(db, env, analytics, row);
      break;
    default:
      break;
  }
  return readAdoption(db, adoptionId);
}

/** P1-A: the checkpoint finished; record the snapshot and its provenance. */
async function advanceSnapshot(db: Database, row: AdoptionRow): Promise<AdoptionRow> {
  if (!row.snapshotOperationId) {
    await abortRow(db, row.id, "snapshot_failed", "snapshot operation missing");
    return readAdoption(db, row.id);
  }
  const op = await advanceVolumeOperation(db, row.snapshotOperationId);
  if (op.status === "waiting_for_stop" || op.status === "running") {
    return row;
  }
  if (op.status !== "succeeded" || !op.resultRevisionId) {
    await abortRow(db, row.id, "snapshot_failed", op.error ?? op.status);
    return readAdoption(db, row.id);
  }
  const [revision] = await db
    .select()
    .from(instanceStateRevisions)
    .where(eq(instanceStateRevisions.id, op.resultRevisionId))
    .limit(1);
  const [slot] = await db
    .select()
    .from(instanceStateSlots)
    .where(eq(instanceStateSlots.id, op.stateSlotId))
    .limit(1);
  if (!revision || !slot) {
    await abortRow(db, row.id, "snapshot_failed", "snapshot revision missing");
    return readAdoption(db, row.id);
  }

  // ── P0-A quiescence proof ─────────────────────────────────────────────
  //
  // A snapshot is only valid if the OLD writer is provably gone. Wake refusal
  // does not stop a Run that was already serving, so before recording the
  // snapshot we require: the old Run is terminal, its Lease is terminal, the
  // slot has no active writer, it is not quarantined, and the checkpoint took
  // a NEWER writer fence than the old Run held. The checkpoint itself only
  // runs after the Runner confirmed the stop (the maintenance lease waits for
  // the writer release), so this check is the control-plane half of the same
  // fact.
  const [fromImport] = await db
    .select()
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.fromImportId))
    .limit(1);
  const fromRunId = fromImport?.runId ?? null;
  const fromLeaseId = fromImport?.leaseId ?? null;
  const [fromRun] = fromRunId
    ? await db
        .select({ status: runs.status })
        .from(runs)
        .where(eq(runs.id, fromRunId))
        .limit(1)
    : [];
  const [fromLease] = fromLeaseId
    ? await db
        .select({ status: runnerLeases.status })
        .from(runnerLeases)
        .where(eq(runnerLeases.id, fromLeaseId))
        .limit(1)
    : [];
  const [fromState] = fromRunId
    ? await db
        .select({ writerFence: computeInstanceRunStates.writerFence })
        .from(computeInstanceRunStates)
        .where(eq(computeInstanceRunStates.runId, fromRunId))
        .limit(1)
    : [];
  const snapshotFence = op.writerFence ?? 0;
  const terminalRun =
    !fromRunId || ["stopped", "failed", "cancelled"].includes(fromRun?.status ?? "");
  const terminalLease =
    !fromLeaseId ||
    ["stopped", "failed", "expired", "revoked", "cancelled"].includes(
      fromLease?.status ?? "",
    );
  const noActiveWriter = slot.activeWriterRunId == null;
  const notQuarantined = slot.quarantinedAt == null;
  const fenceAdvanced =
    fromState?.writerFence == null || snapshotFence > fromState.writerFence;
  const quiescence = {
    checked_at: new Date().toISOString(),
    from_run_id: fromRunId,
    from_run_status: fromRun?.status ?? null,
    from_lease_id: fromLeaseId,
    from_lease_status: fromLease?.status ?? null,
    from_writer_fence: fromState?.writerFence ?? null,
    snapshot_writer_fence: snapshotFence,
    active_writer_run_id: slot.activeWriterRunId,
    quarantined_at: slot.quarantinedAt,
    terminal_run: terminalRun,
    terminal_lease: terminalLease,
    no_active_writer: noActiveWriter,
    not_quarantined: notQuarantined,
    fence_advanced: fenceAdvanced,
  };
  const quiescenceError = !terminalRun
    ? `old run is ${fromRun?.status ?? "missing"}`
    : !terminalLease
      ? `old lease is ${fromLease?.status ?? "missing"}`
      : !noActiveWriter
        ? "the slot still has an active writer"
        : !notQuarantined
          ? "the slot is quarantined"
          : !fenceAdvanced
            ? "the checkpoint fence did not advance past the old writer"
            : null;
  if (quiescenceError) {
    await abortRow(db, row.id, "snapshot_failed", `not quiesced: ${quiescenceError}`);
    return readAdoption(db, row.id);
  }
  const snapshotId = newId("snap");
  const snapshot = {
    id: snapshotId,
    computeInstanceId: row.computeInstanceId,
    stateSlotId: slot.id,
    sourceVolumeRef: op.volumeRef,
    runnerId: op.runnerId,
    stateGeneration: op.writerFence ?? 0,
    revisionId: revision.id,
    objectRef: revision.artifactRef,
    contentDigest: revision.contentDigest,
    byteSize: revision.byteSize,
    format: "ato.state.filesystem@1",
    formatVersion: 1,
    computeSchemaId: revision.computeSchemaId,
    bundleSha256: row.fromBundleSha256,
    derivationRef: row.fromDerivationRef,
    status: "captured" as const,
    quiescenceJson: JSON.stringify(quiescence),
    createdBy: row.requestedBy,
  };
  try {
    await db.insert(instanceStateSnapshots).values(snapshot);
  } catch {
    // A retried adoption re-derives the same (slot, revision) snapshot.
  }
  await db
    .update(instanceDerivationAdoptions)
    .set({
      snapshotId,
      status: "drilling",
      updatedAt: sql`(datetime('now'))`,
    })
    .where(eq(instanceDerivationAdoptions.id, row.id));
  return readAdoption(db, row.id);
}


// ─── P1-B: copy-on-migrate ─────────────────────────────────────────────────

async function candidateStateVolume(
  db: Database,
  row: AdoptionRow,
): Promise<{
  candidateVolumeRef: string;
  runnerId: string;
  capacityBytes: number;
  status: "provisioning" | "ready";
  snapshotId: string;
} | null> {
  if (!row.candidateVolumeRef) return null;
  const [candidate] = await db
    .select()
    .from(instanceStateVolumeCandidates)
    .where(
      eq(
        instanceStateVolumeCandidates.candidateVolumeRef,
        row.candidateVolumeRef,
      ),
    )
    .limit(1);
  if (!candidate) return null;
  return {
    candidateVolumeRef: candidate.candidateVolumeRef,
    runnerId: candidate.runnerId,
    capacityBytes: candidate.capacityBytes,
    status: candidate.status === "provisioning" ? "provisioning" : "ready",
    snapshotId: candidate.snapshotId,
  };
}

/** The active volume a snapshot was taken from (still the slot's volume until
 *  adoption flips it). */
async function activeSlotVolume(db: Database, stateSlotId: string) {
  const volume = await readSlotVolume(db, stateSlotId);
  return volume ?? null;
}

async function instanceRow(db: Database, instanceId: string) {
  const [instance] = await db
    .select()
    .from(computeInstances)
    .where(eq(computeInstances.id, instanceId))
    .limit(1);
  return instance ?? null;
}

async function bundleRow(db: Database, bundleId: string) {
  const [bundle] = await db
    .select({
      id: capsuleBundles.id,
      applicationRef: capsuleBundles.applicationRef,
      transportDigest: capsuleBundles.transportDigest,
    })
    .from(capsuleBundles)
    .where(eq(capsuleBundles.id, bundleId))
    .limit(1);
  return bundle ?? null;
}

/**
 * P1-A step 6 / P1-B: create the candidate volume from the snapshot and boot
 * the OLD Derivation on it.
 *
 * Booting the old program against the restored copy is the restore drill: a
 * snapshot is not "valid" because its bytes hash, but because the program that
 * wrote it can open it and serve. The drill Run writes nothing the Instance
 * will keep — it runs on the candidate, which is not user state.
 */
async function advanceDrill(
  db: Database,
  env: AppEnv["Bindings"],
  analytics: Parameters<typeof launchPortableRoute>[2],
  row: AdoptionRow,
): Promise<AdoptionRow> {
  if (!row.snapshotId) {
    await abortRow(db, row.id, "snapshot_failed", "snapshot missing");
    return readAdoption(db, row.id);
  }
  const [snapshot] = await db
    .select()
    .from(instanceStateSnapshots)
    .where(eq(instanceStateSnapshots.id, row.snapshotId))
    .limit(1);
  const instance = await instanceRow(db, row.computeInstanceId);
  if (!snapshot || !instance) {
    await abortRow(db, row.id, "snapshot_failed", "snapshot or instance missing");
    return readAdoption(db, row.id);
  }
  const [slot] = await db
    .select()
    .from(instanceStateSlots)
    .where(eq(instanceStateSlots.id, snapshot.stateSlotId))
    .limit(1);
  if (!slot) {
    await abortRow(db, row.id, "snapshot_failed", "state slot missing");
    return readAdoption(db, row.id);
  }

  // 1. Create the candidate volume row (once). The Runner materializes it from
  //    the snapshot revision on the first launch that names it. A candidate
  //    left live by an aborted adoption was seeded from another snapshot and
  //    is discarded, never reused.
  if (!row.candidateVolumeRef) {
    const source = await activeSlotVolume(db, slot.id);
    if (!source) {
      await abortRow(db, row.id, "snapshot_failed", "active volume missing");
      return readAdoption(db, row.id);
    }
    const candidateVolumeRef = `svol_${ulid()}`;
    const insertCandidate = () =>
      db.insert(instanceStateVolumeCandidates).values({
        candidateVolumeRef,
        computeInstanceId: row.computeInstanceId,
        stateSlotId: slot.id,
        snapshotId: snapshot.id,
        runnerId: source.runnerId,
        capacityBytes: source.capacityBytes,
        status: "provisioning",
      });
    try {
      await insertCandidate();
    } catch {
      const existing = await db
        .select()
        .from(instanceStateVolumeCandidates)
        .where(eq(instanceStateVolumeCandidates.stateSlotId, slot.id));
      if (existing.length === 0) {
        await abortRow(db, row.id, "drill_failed", "candidate volume missing");
        return readAdoption(db, row.id);
      }
      const sameSnapshot = existing.find(
        (candidate) => candidate.snapshotId === snapshot.id,
      );
      if (sameSnapshot) {
        // A retried drill of the SAME snapshot reuses its candidate.
        await db
          .update(instanceDerivationAdoptions)
          .set({
            candidateVolumeRef: sameSnapshot.candidateVolumeRef,
            updatedAt: sql`(datetime('now'))`,
          })
          .where(eq(instanceDerivationAdoptions.id, row.id));
        return readAdoption(db, row.id);
      }
      // Stale candidates left by earlier aborted attempts are all discarded;
      // the slot's one live candidate must be the one this adoption creates.
      await db
        .update(instanceStateVolumeCandidates)
        .set({ status: "discarded", updatedAt: sql`(datetime('now'))` })
        .where(
          and(
            eq(instanceStateVolumeCandidates.stateSlotId, slot.id),
            inArray(instanceStateVolumeCandidates.status, [
              "provisioning",
              "ready",
              "verified",
            ]),
          ),
        );
      try {
        await insertCandidate();
      } catch {
        await abortRow(db, row.id, "drill_failed", "candidate volume conflict");
        return readAdoption(db, row.id);
      }
    }
    await db
      .update(instanceDerivationAdoptions)
      .set({
        candidateVolumeRef,
        updatedAt: sql`(datetime('now'))`,
      })
      .where(eq(instanceDerivationAdoptions.id, row.id));
    return readAdoption(db, row.id);
  }

  const candidate = await candidateStateVolume(db, row);
  if (!candidate) {
    await abortRow(db, row.id, "drill_failed", "candidate volume missing");
    return readAdoption(db, row.id);
  }

  // 2. Launch the OLD Derivation on the restored candidate (the drill).
  if (!row.drillRunId) {
    const fromImport = await db
      .select()
      .from(portableApplicationImports)
      .where(eq(portableApplicationImports.id, row.fromImportId))
      .limit(1);
    const from = fromImport[0];
    const old = from ? await bundleReport(db, from.bundleId) : null;
    const oldRoute = old ? routeOf(old.report, row.fromDerivationRef) : null;
    if (!from || !old || !oldRoute || !oldRoute.state) {
      await abortRow(db, row.id, "drill_failed", "old bundle report missing");
      return readAdoption(db, row.id);
    }
    const launched = await launchPortableRoute(db, env, analytics, {
      route: oldRoute,
      report: old.report,
      instance: {
        instance_id: row.computeInstanceId,
        compute_id: instance.computeId,
        schema_id: instance.currentSchemaId,
      },
      ownerUserId: instance.ownerUserId,
      placement: JSON.parse(from.placementJson ?? '{"kind":"managed"}'),
      stateVolumeOverride: {
        volumeRef: candidate.candidateVolumeRef,
        stateSlotId: slot.id,
        runnerId: candidate.runnerId,
        status: candidate.status,
        seedRevisionId: snapshot.revisionId,
        capacityBytes: candidate.capacityBytes,
      },
      stateVolumeOverrideStateKey: oldRoute.state.state_key,
      migrationInternal: { adoptionId: row.id, instanceId: row.computeInstanceId },
      onRunCreated: async ({ runId, leaseId }) => {
        await db
          .update(instanceDerivationAdoptions)
          .set({
            drillRunId: runId,
            drillLeaseId: leaseId,
            updatedAt: sql`(datetime('now'))`,
          })
          .where(eq(instanceDerivationAdoptions.id, row.id));
      },
    });
    if (!launched.ok) {
      await abortRow(db, row.id, "drill_failed", launched.error);
    }
    return readAdoption(db, row.id);
  }

  // 3. The drill Run must become ready on the restored data ONCE. After that
  //    the service stops it itself, so a later poll must not read that stop as
  //    a failed drill (the drill_ready_at cursor is what makes this resumable).
  if (!row.drillReadyAt) {
    const ready = await resolveReadyRoute(db, row.computeInstanceId);
    const drillReady = ready?.runId === row.drillRunId;
    if (!drillReady) {
      const [run] = await db
        .select({ status: runs.status })
        .from(runs)
        .where(eq(runs.id, row.drillRunId))
        .limit(1);
      if (run && ["failed", "stopped", "cancelled"].includes(run.status)) {
        await abortRow(db, row.id, "drill_failed", `drill run ${run.status}`);
      }
      return readAdoption(db, row.id);
    }
    const drill = {
      schema: STATE_SNAPSHOT_SCHEMA,
      restored_volume_ref: candidate.candidateVolumeRef,
      run_id: row.drillRunId,
      ready: true,
      read_probe: "sce-harness",
      checked_at: new Date().toISOString(),
    };
    await db
      .update(instanceStateVolumeCandidates)
      .set({
        restoreDrillJson: canonicalJson(drill),
        updatedAt: sql`(datetime('now'))`,
      })
      .where(
        eq(
          instanceStateVolumeCandidates.candidateVolumeRef,
          candidate.candidateVolumeRef,
        ),
      );
    await db
      .update(instanceDerivationAdoptions)
      .set({
        drillReadyAt: sql`(datetime('now'))`,
        updatedAt: sql`(datetime('now'))`,
      })
      .where(eq(instanceDerivationAdoptions.id, row.id));
  }

  // 4. Stop the drill and wait for the confirmed writer release before the
  //    migration Run may take the slot.
  const readyNow = await resolveReadyRoute(db, row.computeInstanceId);
  if (readyNow?.runId === row.drillRunId) {
    const { sleepRoute } = await import("../runtime_routes/sleep");
    await sleepRoute(db, readyNow);
  }
  const [current] = await db
    .select({ activeWriterRunId: instanceStateSlots.activeWriterRunId })
    .from(instanceStateSlots)
    .where(eq(instanceStateSlots.id, slot.id))
    .limit(1);
  if (current?.activeWriterRunId === row.drillRunId) {
    return readAdoption(db, row.id);
  }
  await db
    .update(instanceDerivationAdoptions)
    .set({ status: "verifying", updatedAt: sql`(datetime('now'))` })
    .where(eq(instanceDerivationAdoptions.id, row.id));
  return readAdoption(db, row.id);
}

// ─── P1-C: K verification on the candidate ─────────────────────────────────

/**
 * Launch the NEW Derivation on the candidate volume under the SAME Instance
 * and capture the Contract receipt through the EXISTING verification-job path.
 *
 * The candidate import row is what makes that reuse possible: the job/ack
 * machinery is keyed on an import row, so the new D gets one (inactive, linked
 * to this adoption) instead of a second Instance. The receipt is written by
 * the existing ack route, never decided here.
 */
async function advanceVerification(
  db: Database,
  env: AppEnv["Bindings"],
  analytics: Parameters<typeof launchPortableRoute>[2],
  row: AdoptionRow,
): Promise<AdoptionRow> {
  const instance = await instanceRow(db, row.computeInstanceId);
  const candidate = await candidateStateVolume(db, row);
  if (!instance || !candidate) {
    await abortRow(db, row.id, "verification_failed", "instance or candidate missing");
    return readAdoption(db, row.id);
  }
  const [snapshot] = row.snapshotId
    ? await db
        .select()
        .from(instanceStateSnapshots)
        .where(eq(instanceStateSnapshots.id, row.snapshotId))
        .limit(1)
    : [];
  if (!snapshot) {
    await abortRow(db, row.id, "verification_failed", "snapshot missing");
    return readAdoption(db, row.id);
  }

  // 1. Launch once.
  if (!row.toImportId) {
    const fromImport = await db
      .select()
      .from(portableApplicationImports)
      .where(eq(portableApplicationImports.id, row.fromImportId))
      .limit(1);
    const from = fromImport[0];
    const next = await bundleReport(db, row.toBundleId);
    const nextRoute = next ? routeOf(next.report, row.toDerivationRef) : null;
    const bundle = await bundleRow(db, row.toBundleId);
    if (!from || !next || !nextRoute || !bundle) {
      await abortRow(db, row.id, "verification_failed", "candidate bundle missing");
      return readAdoption(db, row.id);
    }
    const importId = newId("pai");
    const materializationId = `portable_runtime_${row.toBundleId}_${row.toDerivationRef.slice(-16)}`;
    const now = new Date().toISOString();
    await db.insert(portableApplicationImports).values({
      id: importId,
      ownerUserId: instance.ownerUserId,
      bundleId: row.toBundleId,
      instanceId: row.computeInstanceId,
      materializationId,
      bundleSha256: row.toBundleSha256,
      rootContractRef: row.contractRef,
      applicationRef: bundle.applicationRef ?? row.toBundleSha256,
      selectedDerivationRef: row.toDerivationRef,
      placementJson: from.placementJson,
      verificationStatus: "pending",
      active: 0,
      adoptionId: row.id,
      adoptionGeneration: 0,
      createdAt: now,
      updatedAt: now,
    });
    // A deterministic wake key for the ADOPTED Instance. The ordinary
    // cold-request path (app proxy) is not the only wake trigger: replaying an
    // import request with start=true re-launches the same import. This key is
    // only usable AFTER adoption, when the candidate import is active; before
    // that it would launch the old D on the old volume.
    await db
      .insert(portableApplicationImportRequests)
      .values({
        id: `pir_${ulid()}`,
        ownerUserId: instance.ownerUserId,
        idempotencyKey: `adoption-${row.id}`,
        bundleId: row.toBundleId,
        selectedDerivationRef: row.toDerivationRef,
        placementJson: from.placementJson,
        status: "ready",
        importId,
        completedAt: now,
        createdAt: now,
        updatedAt: now,
      })
      .onConflictDoNothing();
    await db
      .update(instanceDerivationAdoptions)
      .set({ toImportId: importId, updatedAt: sql`(datetime('now'))` })
      .where(eq(instanceDerivationAdoptions.id, row.id));

    const launched = await launchPortableRoute(db, env, analytics, {
      route: nextRoute,
      report: next.report,
      instance: {
        instance_id: row.computeInstanceId,
        compute_id: row.toComputeId,
        schema_id: row.toSchemaId,
      },
      ownerUserId: instance.ownerUserId,
      placement: JSON.parse(from.placementJson ?? '{"kind":"managed"}'),
      stateVolumeOverride: {
        volumeRef: candidate.candidateVolumeRef,
        stateSlotId: snapshot.stateSlotId,
        runnerId: candidate.runnerId,
        status: candidate.status,
        seedRevisionId:
          candidate.status === "provisioning" ? snapshot.revisionId : null,
        capacityBytes: candidate.capacityBytes,
      },
      stateVolumeOverrideStateKey: nextRoute.state!.state_key,
      migrationInternal: { adoptionId: row.id, instanceId: row.computeInstanceId },
      onRunCreated: async ({ runId, leaseId }) => {
        await db
          .update(instanceDerivationAdoptions)
          .set({
            migrationRunId: runId,
            migrationLeaseId: leaseId,
            updatedAt: sql`(datetime('now'))`,
          })
          .where(eq(instanceDerivationAdoptions.id, row.id));
      },
    });
    if (!launched.ok) {
      // The import CHECK requires a receipt and verified_at for any
      // non-pending status; a launch failure is an interrupted attempt.
      await db
        .update(portableApplicationImports)
        .set({
          verificationStatus: "failed",
          verificationReceiptJson: canonicalJson({
            schema: "ato.contract-verification-receipt/1",
            bundle_sha256: row.toBundleSha256,
            contract_ref: row.contractRef,
            derivation_ref: row.toDerivationRef,
            target: { kind: "ato-run-hosted" },
            observations: [],
            fully_satisfied: false,
          }),
          verifiedAt: now,
          verificationFailureKind: "interrupted",
          updatedAt: now,
        })
        .where(eq(portableApplicationImports.id, importId));
      await abortRow(
        db,
        row.id,
        "launch_failed",
        launched.ok ? "no run" : `${launched.error} ${JSON.stringify(launched.detail ?? {})}`,
      );
      return readAdoption(db, row.id);
    }
    const jobId = `pav_${ulid()}`;
    const deadline = new Date(
      Date.now() + ADOPTION_ATTEMPT_DEADLINE_MS,
    ).toISOString();
    await db.batch([
      db
        .update(portableApplicationImports)
        .set({
          runId: launched.run_id,
          leaseId: launched.lease_id,
          attemptDeadlineAt: deadline,
          updatedAt: now,
        })
        .where(eq(portableApplicationImports.id, importId)),
      db.insert(portableApplicationVerificationJobs).values({
        id: jobId,
        importId,
        status: "queued",
        runId: launched.run_id,
        leaseId: launched.lease_id,
        deadlineAt: deadline,
        createdAt: now,
        updatedAt: now,
      }),
    ]);
    return readAdoption(db, row.id);
  }

  // 2. Wait for the existing ack path to write the receipt.
  const [importRow] = await db
    .select()
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.toImportId))
    .limit(1);
  if (!importRow) {
    await abortRow(db, row.id, "verification_failed", "candidate import missing");
    return readAdoption(db, row.id);
  }
  if (importRow.verificationStatus === "pending") {
    await reconcilePortableImportAttempt(env.DB, importRow.id);
    return readAdoption(db, row.id);
  }
  if (importRow.verificationStatus !== "verified" || !importRow.verificationReceiptJson) {
    await abortRow(
      db,
      row.id,
      "verification_failed",
      importRow.verificationFailureKind ?? importRow.verificationStatus,
    );
    return readAdoption(db, row.id);
  }
  // sha256Digest already returns the "sha256:<hex>" content address.
  const receiptRef = await sha256Digest(importRow.verificationReceiptJson);
  await db
    .update(instanceDerivationAdoptions)
    .set({
      receiptRef,
      receiptJson: importRow.verificationReceiptJson,
      status: "ready",
      updatedAt: sql`(datetime('now'))`,
    })
    .where(eq(instanceDerivationAdoptions.id, row.id));
  return readAdoption(db, row.id);
}

// ─── SCE ───────────────────────────────────────────────────────────────────

/** Record the independently-validated state-continuity evidence. */
export async function recordAdoptionSce(
  db: Database,
  input: { instanceId: string; adoptionId: string; evidence: unknown },
): Promise<AdoptionResult<AdoptionRow>> {
  const row = await readDerivationAdoption(db, input);
  if (!row) return failure("adoption_not_found");
  if (!["verifying", "ready"].includes(row.status)) {
    return failure("adoption_not_ready", row.status);
  }
  if (!row.snapshotId || !row.receiptRef) {
    return failure("adoption_not_ready", "snapshot or receipt missing");
  }
  const [snapshot] = await db
    .select()
    .from(instanceStateSnapshots)
    .where(eq(instanceStateSnapshots.id, row.snapshotId))
    .limit(1);
  if (!snapshot) return failure("adoption_not_ready", "snapshot missing");
  const validated = validateMemosStateContinuityEvidence(input.evidence, {
    instanceId: row.computeInstanceId,
    stateSlotId: snapshot.stateSlotId,
    stateGeneration: snapshot.stateGeneration,
    receiptRef: row.receiptRef,
  });
  if (!validated.valid || !validated.evidence) {
    return failure("sce_invalid", validated.failures);
  }
  await db
    .update(instanceDerivationAdoptions)
    .set({
      sceJson: canonicalJson(validated.evidence),
      updatedAt: sql`(datetime('now'))`,
    })
    .where(eq(instanceDerivationAdoptions.id, row.id));
  return { ok: true, value: await readAdoption(db, row.id) };
}

// ─── P1-D: atomic adoption ─────────────────────────────────────────────────

/**
 * Switch the Instance's program and volume in ONE batch.
 *
 * Every write is a CAS on what it replaces: the old import is active, the
 * candidate import is inactive, the Instance is still on the old schema, and
 * the slot still names the old volume. If any of them moved, nothing is
 * applied and the caller is told the adoption lost.
 *
 * The old volume is NOT deleted: it is recorded in lineage and retained.
 */
export async function adoptDerivation(
  db: Database,
  input: {
    instanceId: string;
    adoptionId: string;
    ownerUserId: string;
    /**
     * #1573: the patch verdict that authorizes the switch. The receipt only
     * exists after the drill, so an operator normally records the verdict via
     * the patch route between "ready" and "adopt" and names it here. When
     * supplied it must be allowed and describe this adoption's D and K; when
     * absent the non-patch flows are unchanged.
     */
    patchVerdictId?: string | null;
  },
): Promise<AdoptionResult<AdoptionRow>> {
  const row = await readDerivationAdoption(db, input);
  if (!row) return failure("adoption_not_found");
  // Idempotent replay after a crash between the batch and the cursor write.
  if (row.status === "adopted") return { ok: true, value: row };
  if (row.status !== "ready") return failure("adoption_not_ready", row.status);
  if (!row.sceJson) return failure("sce_required");
  if (row.effectDecision !== "accepted") return failure("effect_policy_missing");
  if (!row.receiptRef) return failure("verification_failed");
  if (!row.candidateVolumeRef || !row.toImportId) {
    return failure("adoption_not_ready", "candidate missing");
  }

  // ── #1573 hand-off: a named patch verdict must authorize THIS switch ────
  // Checked before the CAS batch touches anything, so a refused hand-off
  // leaves the D pointer and the state exactly where they were.
  if (row.patchAdoption === 1 && !input.patchVerdictId) {
    return failure("patch_verdict_required", {
      adoptionId: row.id,
      toDerivationRef: row.toDerivationRef,
    });
  }
  if (input.patchVerdictId) {
    const linked = await resolvePatchVerdictLink(db, {
      patchVerdictId: input.patchVerdictId,
      toDerivationRef: row.toDerivationRef,
      contractRef: row.contractRef,
    });
    if (!linked.ok) return failure(linked.code, linked.detail);
    await db
      .update(instanceDerivationAdoptions)
      .set({
        patchVerdictId: linked.verdictId,
        patchCandidateId: linked.candidateId,
        updatedAt: sql`(datetime('now'))`,
      })
      .where(eq(instanceDerivationAdoptions.id, row.id));
  }

  const [instance] = await db
    .select()
    .from(computeInstances)
    .where(
      and(
        eq(computeInstances.id, row.computeInstanceId),
        eq(computeInstances.ownerUserId, input.ownerUserId),
        eq(computeInstances.status, "active"),
      ),
    )
    .limit(1);
  if (!instance) return failure("instance_not_found");
  // The adoption is only valid if the Instance is STILL on the program the
  // adoption started from. Reading it here and CASing on the read would make
  // a concurrent move invisible; the frozen from-schema is the expectation.
  const [fromSchema] = await db
    .select({ computeId: computeSchemas.computeId })
    .from(computeSchemas)
    .where(eq(computeSchemas.id, row.fromSchemaId))
    .limit(1);
  if (
    !fromSchema ||
    instance.currentSchemaId !== row.fromSchemaId ||
    instance.computeId !== fromSchema.computeId
  ) {
    return failure("adoption_generation_changed");
  }
  const [fromImport] = await db
    .select()
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.fromImportId))
    .limit(1);
  const [candidate] = await db
    .select()
    .from(instanceStateVolumeCandidates)
    .where(
      eq(
        instanceStateVolumeCandidates.candidateVolumeRef,
        row.candidateVolumeRef,
      ),
    )
    .limit(1);
  const [slot] = await db
    .select()
    .from(instanceStateSlots)
    .where(eq(instanceStateSlots.computeInstanceId, row.computeInstanceId))
    .limit(1);
  if (!fromImport || !candidate || !slot) {
    return failure("adoption_state_changed", "precondition row missing");
  }
  if (fromImport.active !== 1) {
    return failure("adoption_generation_changed", "from import is not active");
  }
  const activeVolume = await readSlotVolume(db, slot.id);
  if (!activeVolume) return failure("state_volume_not_found");
  const nextGeneration = fromImport.adoptionGeneration + 1;
  const now = new Date().toISOString();
  const evidence = {
    schema: STATE_MIGRATION_EVIDENCE_SCHEMA,
    adoption_id: row.id,
    instance_id: row.computeInstanceId,
    from: {
      import_id: row.fromImportId,
      bundle_id: row.fromBundleId,
      bundle_sha256: row.fromBundleSha256,
      derivation_ref: row.fromDerivationRef,
      schema_id: row.fromSchemaId,
      volume_ref: activeVolume.volumeRef,
    },
    to: {
      import_id: row.toImportId,
      bundle_id: row.toBundleId,
      bundle_sha256: row.toBundleSha256,
      derivation_ref: row.toDerivationRef,
      schema_id: row.toSchemaId,
      volume_ref: candidate.candidateVolumeRef,
    },
    same_k: { contract_ref: row.contractRef },
    receipt_ref: row.receiptRef,
    snapshot_id: row.snapshotId,
    sce: JSON.parse(row.sceJson),
    effect_policy: row.effectPolicyJson ? JSON.parse(row.effectPolicyJson) : null,
    adoption: {
      from_volume_ref: activeVolume.volumeRef,
      to_volume_ref: candidate.candidateVolumeRef,
      state_generation: nextGeneration,
      status: "adopted",
    },
    adopted_at: now,
  };

  // ── The public switch is ONE transaction ─────────────────────────────
  //
  // D1 batch() runs every statement below in one implicit transaction. A CAS
  // that matches zero rows is NOT an error in SQLite, so each CAS is followed
  // by a guard INSERT that violates CHECK(ok = 1) when changes() = 0. A lost
  // CAS therefore aborts the whole batch: there is no window in which the
  // Instance points at D_new while the slot still names the old volume (or
  // the reverse), and no crash can leave a half-applied switch.
  //
  // The order inside the transaction is irrelevant to observers, but the
  // Instance pointer is written first so a crash after COMMIT (the batch is
  // the commit) is already the complete adopted state.
  const casGuard = () =>
    db.run(sql`INSERT INTO adoption_cas_guard (ok) SELECT 0 WHERE changes() = 0`);
  try {
    await db.batch([
      db
        .update(computeInstances)
        .set({
          computeId: row.toComputeId,
          currentSchemaId: row.toSchemaId,
          updatedAt: now,
        })
        .where(
          and(
            eq(computeInstances.id, row.computeInstanceId),
            eq(computeInstances.computeId, fromSchema.computeId),
            eq(computeInstances.currentSchemaId, row.fromSchemaId),
            eq(computeInstances.status, "active"),
          ),
        ),
      casGuard(),
      db
        .update(portableApplicationImports)
        .set({ active: 0, updatedAt: now })
        .where(
          and(
            eq(portableApplicationImports.id, row.fromImportId),
            eq(portableApplicationImports.active, 1),
          ),
        ),
      casGuard(),
      db
        .update(portableApplicationImports)
        .set({
          active: 1,
          adoptionGeneration: nextGeneration,
          adoptedAt: now,
          updatedAt: now,
        })
        .where(
          and(
            eq(portableApplicationImports.id, row.toImportId),
            eq(portableApplicationImports.active, 0),
          ),
        ),
      casGuard(),
      db
        .update(instanceStateVolumes)
        .set({
          volumeRef: candidate.candidateVolumeRef,
          runnerId: candidate.runnerId,
          status: "ready",
          updatedAt: now,
        })
        .where(
          and(
            eq(instanceStateVolumes.volumeRef, activeVolume.volumeRef),
            eq(instanceStateVolumes.stateSlotId, slot.id),
          ),
        ),
      casGuard(),
      db.insert(instanceStateVolumeLineage).values({
        id: newId("svolgen"),
        computeInstanceId: row.computeInstanceId,
        stateSlotId: slot.id,
        volumeRef: activeVolume.volumeRef,
        runnerId: activeVolume.runnerId,
        snapshotId: row.snapshotId,
        adoptionId: row.id,
        reason: "adoption",
      }),
      db
        .update(instanceStateVolumeCandidates)
        .set({ status: "verified", updatedAt: now })
        .where(
          eq(
            instanceStateVolumeCandidates.candidateVolumeRef,
            candidate.candidateVolumeRef,
          ),
        ),
      db
        .update(instanceStateSlots)
        .set({ headRevisionId: null, updatedAt: now })
        .where(eq(instanceStateSlots.id, slot.id)),
      db
        .update(instanceDerivationAdoptions)
        .set({
          status: "adopted",
          adoptionGeneration: nextGeneration,
          receiptRef: row.receiptRef,
          receiptJson: row.receiptJson,
          updatedAt: now,
          finishedAt: now,
          error: null,
          failureCode: null,
        })
        .where(eq(instanceDerivationAdoptions.id, row.id)),
    ]);
  } catch {
    // Any CAS loss rolled the WHOLE batch back (including the D pointer), so
    // the old program and the old volume are still the public state.
    return failure("adoption_generation_changed");
  }
  // The evidence is the adoption row plus the batch above; keep the canonical
  // artifact on the row so a later export/receipt can reference it.
  await db
    .update(instanceDerivationAdoptions)
    .set({ receiptJson: row.receiptJson, updatedAt: now })
    .where(eq(instanceDerivationAdoptions.id, row.id));
  // The migration Run is still holding the slot it verified. Stop it so the
  // ordinary cold-request path can wake the adopted program; a Run left
  // serving the old attempt would fence the first wake.
  try {
    const ready = await resolveReadyRoute(db, row.computeInstanceId);
    if (ready && ready.runId === row.migrationRunId) {
      const { sleepRoute } = await import("../runtime_routes/sleep");
      await sleepRoute(db, ready);
    }
  } catch {
    // The wake path reconciles a leftover attempt; adoption itself is done.
  }
  void evidence;
  return { ok: true, value: await readAdoption(db, row.id) };
}

/** Abort a live adoption without touching the active program or volume. */
export async function abortDerivationAdoption(
  db: Database,
  input: { instanceId: string; adoptionId: string; reason?: string },
): Promise<AdoptionResult<AdoptionRow>> {
  const row = await readDerivationAdoption(db, input);
  if (!row) return failure("adoption_not_found");
  if (row.status === "adopted") return failure("adoption_state_changed");
  await abortRow(db, row.id, "aborted_by_owner", input.reason);
  return { ok: true, value: await readAdoption(db, row.id) };
}

/**
 * Drive every live adoption one step, for the cron.
 *
 * A crash between the D-pointer CAS and the completion batch leaves the row at
 * "adopting" with the Instance already on the new program. That state is not
 * re-decided: the pointer is the truth, and the remaining writes are replayed
 * idempotently. Anything still before the pointer is simply advanced.
 */
export async function reconcileDerivationAdoptions(
  db: Database,
  env: AppEnv["Bindings"],
  analytics: Parameters<typeof launchPortableRoute>[2],
): Promise<number> {
  const live = await db
    .select()
    .from(instanceDerivationAdoptions)
    .where(
      inArray(instanceDerivationAdoptions.status, [
        "preparing",
        "snapshotting",
        "drilling",
        "verifying",
        "ready",
        "adopting",
      ]),
    )
    .limit(50);
  for (const row of live) {
    if (row.status === "adopting") {
      const [instance] = await db
        .select({ computeId: computeInstances.computeId, schemaId: computeInstances.currentSchemaId })
        .from(computeInstances)
        .where(eq(computeInstances.id, row.computeInstanceId))
        .limit(1);
      if (instance?.computeId === row.toComputeId && instance.schemaId === row.toSchemaId) {
        await db
          .update(instanceDerivationAdoptions)
          .set({
            status: "adopted",
            updatedAt: sql`(datetime('now'))`,
            finishedAt: sql`(datetime('now'))`,
          })
          .where(eq(instanceDerivationAdoptions.id, row.id));
      }
      continue;
    }
    await advanceDerivationAdoption(db, env, analytics, row.id).catch(() => undefined);
  }
  return live.length;
}

/** Snapshot list for the owner/PWA. */
export async function listStateSnapshots(
  db: Database,
  instanceId: string,
  limit = 10,
) {
  return db
    .select()
    .from(instanceStateSnapshots)
    .where(eq(instanceStateSnapshots.computeInstanceId, instanceId))
    .orderBy(desc(instanceStateSnapshots.createdAt))
    .limit(limit);
}

// ─── SCE probe runs ────────────────────────────────────────────────────────

/**
 * Launch the NEW Derivation on the candidate volume once more, without a
 * verification job.
 *
 * The SCE scenario must observe stop->wake and Runner-restart continuity
 * BEFORE adoption, so the harness needs to re-launch the candidate between
 * observations. These probe Runs are not verification attempts: the Contract
 * receipt is the one the first migration Run produced, and probes add no
 * evidence of their own. They only make the candidate servable again.
 */
export async function launchAdoptionProbe(
  db: Database,
  env: AppEnv["Bindings"],
  analytics: Parameters<typeof launchPortableRoute>[2],
  input: { instanceId: string; adoptionId: string },
): Promise<AdoptionResult<{ runId: string; leaseId: string }>> {
  const row = await readDerivationAdoption(db, input);
  if (!row) return failure("adoption_not_found");
  if (!["verifying", "ready"].includes(row.status)) {
    return failure("adoption_not_ready", row.status);
  }
  if (!row.snapshotId || !row.candidateVolumeRef) {
    return failure("adoption_not_ready", "snapshot or candidate missing");
  }
  const instance = await instanceRow(db, row.computeInstanceId);
  const candidate = await candidateStateVolume(db, row);
  const [snapshot] = await db
    .select()
    .from(instanceStateSnapshots)
    .where(eq(instanceStateSnapshots.id, row.snapshotId))
    .limit(1);
  const fromImport = await db
    .select()
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.fromImportId))
    .limit(1);
  const next = await bundleReport(db, row.toBundleId);
  const nextRoute = next ? routeOf(next.report, row.toDerivationRef) : null;
  if (
    !instance ||
    !candidate ||
    !snapshot ||
    !next ||
    !nextRoute ||
    !nextRoute.state ||
    !fromImport[0]
  ) {
    return failure("adoption_not_ready", "probe precondition missing");
  }
  let captured: { runId: string; leaseId: string } | null = null;
  const launched = await launchPortableRoute(db, env, analytics, {
    route: nextRoute,
    report: next.report,
    instance: {
      instance_id: row.computeInstanceId,
      compute_id: row.toComputeId,
      schema_id: row.toSchemaId,
    },
    ownerUserId: instance.ownerUserId,
    placement: JSON.parse(fromImport[0].placementJson ?? '{"kind":"managed"}'),
    stateVolumeOverride: {
      volumeRef: candidate.candidateVolumeRef,
      stateSlotId: snapshot.stateSlotId,
      runnerId: candidate.runnerId,
      status: candidate.status,
      seedRevisionId: null,
      capacityBytes: candidate.capacityBytes,
    },
    stateVolumeOverrideStateKey: nextRoute.state.state_key,
    migrationInternal: { adoptionId: row.id, instanceId: row.computeInstanceId },
    onRunCreated: async ({ runId, leaseId }) => {
      captured = { runId, leaseId };
    },
  });
  if (!launched.ok || !captured) {
    return failure("launch_failed", launched.ok ? "no run" : launched.error);
  }
  return { ok: true, value: captured };
}
