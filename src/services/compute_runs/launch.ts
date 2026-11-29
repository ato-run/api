import { isManagedCpuAssignmentConflict } from "../d1_capacity_errors";
import { settleUnpublishedRunState } from "../dynamic_state/settlement";
import { platformPorts } from "../../core/platform_ports";
/**
 * Launch a Run for a ComputeInstance.
 *
 * Extracted from the internal route so the app-proxy edge can call it too: a
 * cold request on a sleeping App has to be able to start one, and the edge
 * cannot reach it by making an authenticated HTTP call to itself.
 *
 * The caller has ALREADY established that this user owns the instance where it
 * matters (the edge authenticates the owner before routing at all); the owner
 * predicate below is kept anyway, because a launch that trusted its caller
 * would be a different security property depending on who called it.
 */

import { and, eq } from "drizzle-orm";
import { ulid } from "ulid";

import type { AppEnv } from "../../bindings";
import type { createDb } from "../../db";
import {
  computeInstances,
  computeRunContractVerifications,
  computeSchemas,
  formationResults,
  runnerDevices,
  runnerLeases,
} from "../../db/schema";
import {
  failRunBeforeAssignment,
  insertRunRow,
  type RunAnalytics,
} from "../run_rows";
import { dispatchRuntimeLaunch, dispatchStatelessRuntimeLaunch } from "../runtime_launch/dispatch";
import { bindRunToLease } from "../runtime_launch/dispatch";
import { reclaimAbandonedWriters } from "../dynamic_state/reclaim";
import { readActiveRestoreHold } from "../dynamic_state/volume_operations";
import { planComputeInstanceExecution } from "../compute_execution/offer";
import {
  argvRuntimeGate,
  derivationRuntimeGate,
  publicEnvRuntimeGate,
} from "../runtime_policy";
import { readExecutionPlacement } from "../compute_execution/placement";
import { resolveComputeExecutionProfile } from "../compute_execution/profile";
import {
  composeRunnerLeaseCommand,
  runtimeCpuLeaseColumns,
} from "../runner_lease_command";
import {
  ensureInstanceEndpoint,
  installRuntimeRoute,
} from "../runtime_routes/routes";
import {
  abandonExecutionAuthorization,
  reserveExecutionAuthorization,
} from "../execution_authorization";
import { processRunVerificationInput } from "./contract_verification";
import { isPrivateAdmissionRevoked } from "./private_admission";
import { resolveFormationLink } from "../compute_sources/resolve";


type Database = ReturnType<typeof createDb>;

export type LaunchFailure = {
  ok: false;
  error: string;
  /** A narrower, machine-readable cause when `error` alone is too coarse
   *  (e.g. which runner boundary had no capacity). */
  reason?: string;
  detail?: unknown;
  status: number;
  retryAt?: number;
};

export type LaunchSuccess = {
  ok: true;
  run_id: string;
  lease_id: string;
  runner_id: string | null;
  compute_sandbox?: true;
  runtime_route_id: string;
  runtime_route_generation: number;
  compute_instance_id: string;
  compute_schema_id: string;
  launch_spec_digest: string;
  state_slot_id: string | null;
  writer_fence: number | null;
  start_revision_ref: string | null;
};

export type LaunchResult = LaunchSuccess | LaunchFailure;

export async function launchComputeInstanceRun(
  db: Database,
  env: AppEnv["Bindings"],
  analytics: RunAnalytics,
  input: {
    instanceId: string;
    userId: string;
    /** Must equal the confirmed placement when given; it never chooses one. */
    provider?: "personal_runner" | "managed_cloud";
  },
): Promise<LaunchResult> {
  const { instanceId, userId } = input;

  const [instance] = await db
    .select({
      instance: computeInstances,
      schema: computeSchemas,
    })
    .from(computeInstances)
    .innerJoin(
      computeSchemas,
      eq(computeSchemas.id, computeInstances.currentSchemaId),
    )
    .where(
      and(
        eq(computeInstances.id, instanceId),
        // Owner only. The trigger is internal, not unauthenticated.
        eq(computeInstances.ownerUserId, userId),
        eq(computeInstances.status, "active"),
      ),
    )
    .limit(1);
  if (!instance) return { ok: false as const, error: "not_found", status: 404 };
  if (instance.schema.sourceResultRef) {
    return { ok: false, error: "source_result_functional_only", status: 409 };
  }

  const restoreHold = await readActiveRestoreHold(db, instanceId);
  if (restoreHold) {
    return {
      ok: false,
      error: "restore_reapproval_required",
      detail: {
        operation_id: restoreHold.operationId,
        generation: restoreHold.generation,
      },
      status: 409,
    };
  }

  // ato-api#632: the boundary is the owner's confirmed placement, never a
  // default and never a fallback. A caller may restate it, not change it.
  const placement = await readExecutionPlacement(db, instanceId);
  if (!placement) {
    // A schema with nothing to launch keeps saying so; only a real process
    // App is told that its boundary has not been confirmed.
    const profile = await resolveComputeExecutionProfile(
      db,
      instance.schema.id,
    );
    if (!profile.ok) return { ok: false, error: profile.error, status: 409 };
    if (profile.profile.kind !== "process") {
      return {
        ok: false,
        error: "compute_schema_has_no_process_realization",
        status: 409,
      };
    }
    return { ok: false, error: "execution_placement_required", status: 409 };
  }
  if (input.provider && input.provider !== placement.provider) {
    return { ok: false, error: "execution_placement_mismatch", status: 409 };
  }
  if (placement.payer_user_id !== userId) {
    return { ok: false, error: "execution_payer_mismatch", status: 409 };
  }
  const provider = placement.provider;

  if (
    provider === "managed_cloud" &&
    env.ACCOUNT_RUN_CONCURRENCY_ENABLED !== "true" &&
    !(await platformPorts().entitlements.activePlan(db, placement.payer_user_id))
  ) {
    return { ok: false, error: "cloud_entitlement_required", status: 402 };
  }

  // A launch may reclaim state left behind by a dead Runner; the public
  // execution-offer path deliberately does not. Reclaim before planning so
  // this execution sees capacity that is genuinely available again.
  await reclaimAbandonedWriters(db);

  // Quote and launch share this exact read-only decision. Launch consumes the
  // selected runner only after every schema/runtime/capability gate passed.
  const planned = await planComputeInstanceExecution(db, {
    poolEnv: env,
    instanceId,
    userId,
    provider,
  });
  if (!planned.ok) {
    return {
      ok: false as const,
      error: planned.error,
      detail: planned.detail,
      status: 409,
    };
  }
  const realization = planned.plan.profile.processRealization;
  if (
    provider === "managed_cloud" &&
    planned.plan.profile.requirement.accelerator === "gpu" &&
    !(await platformPorts().entitlements.activePlan(db, userId))
  ) {
    return { ok: false, error: "cloud_entitlement_required", status: 402 };
  }
  if (!realization) {
    // A Static schema has no process to launch, and a schema with no
    // registered realization has not been formed yet. Either way there is
    // nothing to run, and inventing a default would run something nobody
    // declared.
    return {
      ok: false as const,
      error: "compute_schema_has_no_process_realization",
      status: 409,
    };
  }

  // CVE-2026-111497 (services/runtime_policy.ts): a registered schema can keep
  // running a Node runtime that is no longer provisioned. Refuse the start
  // before any Run or lease row exists. Stored runtime requirements are the
  // primary declaration; the projected PATH is defense in depth for rows whose
  // requirements predate this field. Contract K is not re-evaluated here.
  for (const gate of [
    derivationRuntimeGate(realization.runtimeRequirements),
    publicEnvRuntimeGate(realization.publicEnv),
    // A stored argv can point straight at a toolchain binary even when the
    // runtime requirements and PATH say nothing about Node.
    argvRuntimeGate(realization.argv),
  ]) {
    if (!gate.ok) {
      return {
        ok: false as const,
        error: gate.error,
        detail: { message: gate.message },
        status: 409,
      };
    }
  }

  const argv = realization.argv;
  if (argv.length === 0) {
    return {
      ok: false as const,
      error: "compute_schema_argv_empty",
      status: 409,
    };
  }
  const materializationRef = realization.workspaceMaterializationRef;
  const httpPorts = realization.exportedPorts.filter((port) => port.protocol === "http");
  // Historical schemas exported the alias "http". New Formation results
  // retain the logical Port name; only infer it when the choice is unique.
  const httpPort = httpPorts.find((port) => port.name === "http") ??
    (httpPorts.length === 1 ? httpPorts[0] : undefined);
  if (!httpPort) {
    return {
      ok: false as const,
      error: "compute_schema_has_no_http_port",
      status: 409,
    };
  }
  const httpReadiness = realization.readiness.find(
    (contract) => contract.kind === "http" && contract.port_name === httpPort.name,
  );
  const stateSlot = realization.stateSlots[0];
  const publicEnv = Object.entries(realization.publicEnv).map(
    ([name, value]) => ({ name, value }),
  );

  const runId = `run_${ulid()}`;
  const leaseId = ulid();

  const dispatchInput = {
    runId,
    computeId: instance.instance.computeId,
    computeSchemaId: instance.schema.id,
    computeInstanceId: instance.instance.id,
    materializationRef,
    realization: { kind: "process" as const, argv },
    // Formation expresses the workspace root as "."; RuntimeLaunchSpecV1
    // expresses the same root as an empty relative path. Do not normalize any
    // other path: traversal and malformed paths must still fail validation.
    cwdRelative: realization.cwdRelative === "." ? "" : realization.cwdRelative,
    publicEnv,
    endpoints: [
      {
        name: httpPort.name,
        protocol: httpPort.protocol,
        guest_port: httpPort.guest_port,
        allocation: "automatic" as const,
      },
    ],
    readiness: {
      kind: "http" as const,
      endpoint_name: httpPort.name,
      path: httpReadiness?.path ?? "/",
      timeout_ms: 60_000,
    },
  };
  if (planned.plan.selectedComputeSandbox) {
    if (!stateSlot) return { ok: false, error: "compute_sandbox_state_required", status: 409 };
    const reserved = await platformPorts().platformPlacement.reserveComputeRun({
      db,
      env,
      analytics,
      input: { ...dispatchInput, userId, leaseId, stateKey: stateSlot.state_key },
    });
    if ((reserved as { ok: boolean }).ok)
      await platformPorts().platformPlacement
        .advanceRun(db, env, runId, leaseId)
        .catch(() => false);
    return reserved as LaunchResult;
  }

  // A runner was chosen BEFORE the Run row exists. Creating a Run nobody can
  // execute would leave a queued row and a held slot behind for a condition
  // that was knowable up front.
  const selectedRunnerId = planned.plan.selectedRunnerId;
  if (!selectedRunnerId || planned.plan.offer.availability !== "ready") {
    if (
      provider === "managed_cloud" &&
      planned.plan.profile.requirement.accelerator !== "gpu" &&
      planned.plan.offer.unavailable_reason === "managed_pool_no_capacity" &&
      (await platformPorts().placement.requestManagedCapacity(
        env,
        userId,
        instanceId,
        Date.now(),
        analytics.background,
      ))
    ) {
      return {
        ok: false,
        error: "runner_provisioning",
        detail: { retry_after_seconds: 5 },
        status: 409,
      };
    }
    return {
      ok: false as const,
      error: "no_runner_available",
      reason: planned.plan.offer.unavailable_reason ?? undefined,
      detail: planned.plan.offer,
      status: 409,
    };
  }

  await insertRunRow(db, env, analytics, {
    id: runId,
    userId,
    placement: "external-runner",
    status: "queued",
  });
  const executionAuthorization = await reserveExecutionAuthorization(db, {
    instanceId,
    runId,
    leaseId,
    runnerId: selectedRunnerId,
  });

  const dispatched = stateSlot
    ? await dispatchRuntimeLaunch(db, {
        ...dispatchInput,
        stateKey: stateSlot.state_key,
        mountTarget: stateSlot.mount_target,
      })
    : await dispatchStatelessRuntimeLaunch(db, dispatchInput);
  if (!dispatched.ok) {
    if (executionAuthorization) {
      await abandonExecutionAuthorization(db, runId);
    }
    await failRunBeforeAssignment(db, env, analytics, {
      runId,
      reasonCode: "dispatch_failed",
      detail: dispatched.error,
    });
    return {
      ok: false as const,
      error: "dispatch_failed",
      detail: dispatched.error,
      status: 409,
    };
  }

  const composed = composeRunnerLeaseCommand({
    baseCommand: dispatched.value.leaseCommand,
    performancePreference: null,
    runnerCapabilitiesJson: null,
  });
  const commandJson = JSON.stringify({
    ...(JSON.parse(composed.commandJson) as Record<string, unknown>),
    ...(executionAuthorization ? { execution_authorization: executionAuthorization } : {}),
    ...(planned.plan.privateAdmission ? {
      requires_private_isolation: true,
      private_admission_job_id: planned.plan.privateAdmission.jobId,
      max_duration_secs: 3600,
    } : {}),
  });
  const now = new Date().toISOString();
  // Only an operator-managed Runner can currently attest the Rust observation.
  // Old/stateful Schemas and user-managed Runners remain launchable, but have
  // no verification assignment and must never inherit a Formation receipt.
  let verification: {
    resultId: string;
    contractRef: string;
    derivationRef: string;
    frozenInputJson: string;
    sourceClosureRef: string;
  } | null = null;
  if (planned.plan.privateAdmission) {
    verification = { resultId: planned.plan.privateAdmission.resultId, ...planned.plan.privateAdmission.verification };
  } else if (!stateSlot && provider === "managed_cloud") {
    const [runner] = await db.select({ managementKind: runnerDevices.managementKind })
      .from(runnerDevices).where(eq(runnerDevices.id, selectedRunnerId)).limit(1);
    if (runner?.managementKind === "ato_managed") {
      // Reuse the source provenance resolver: forward and reverse links must
      // agree, and no arbitrary result can win an ambiguous association.
      const link = await resolveFormationLink(db, instance.schema.id);
      if (link.ok && link.formationResultId) {
        const [result] = await db.select({ id: formationResults.id, resultJson: formationResults.resultJson })
          .from(formationResults).where(eq(formationResults.id, link.formationResultId)).limit(1);
        if (result) {
          const input = processRunVerificationInput(result.resultJson, materializationRef);
          if (input) verification = { resultId: result.id, ...input };
        }
      }
    }
  }
  try {
    const lease = db.insert(runnerLeases).values({
      id: leaseId,
      runId,
      runnerId: selectedRunnerId,
      status: "pending",
      commandJson,
      ...runtimeCpuLeaseColumns(composed.runtimeCpu),
      createdAt: now,
      updatedAt: now,
    });
    if (verification) {
      // Publish the lease and immutable assignment atomically: a Runner must
      // never claim the lease in the gap before its verification input exists.
      await db.batch([
        lease,
        db.insert(computeRunContractVerifications).values({
          runId,
          leaseId,
          computeInstanceId: instanceId,
          computeSchemaId: instance.schema.id,
          formationResultId: verification.resultId,
          runnerId: selectedRunnerId,
          materializationRef,
          sourceClosureRef: verification.sourceClosureRef,
          contractRef: verification.contractRef,
          derivationRef: verification.derivationRef,
          frozenInputJson: verification.frozenInputJson,
          createdAt: now,
        }),
      ]);
    } else {
      await lease;
    }
  } catch (error) {
    if (isPrivateAdmissionRevoked(error)) {
      await abandonExecutionAuthorization(db, runId);
      await settleUnpublishedRunState(db, runId);
      await failRunBeforeAssignment(db, env, analytics, { runId, reasonCode: "private_process_not_admitted" });
      return { ok: false, error: "private_process_not_admitted", status: 409 };
    }
    if (!isManagedCpuAssignmentConflict(error)) throw error;
    await abandonExecutionAuthorization(db, runId);
    await settleUnpublishedRunState(db, runId);
    await failRunBeforeAssignment(db, env, analytics, {
      runId,
      reasonCode: "managed_pool_no_capacity",
    });
    return {
      ok: false,
      error: "no_runner_available",
      reason: "managed_pool_no_capacity",
      status: 409,
    };
  }

  // Until this succeeds the lease cannot touch state: the state endpoints
  // require `compute_instance_runs.lease_id` to equal the presented lease.
  const bound = await bindRunToLease(db, { runId, leaseId });
  if (!bound) {
    if (executionAuthorization) {
      await abandonExecutionAuthorization(db, runId);
    }
    return {
      ok: false as const,
      error: "run_already_bound_to_another_lease",
      status: 409,
    };
  }

  // P4-A: claim the instance's endpoint for this Run, at a fresh generation.
  //
  // Installed here rather than when the process reports ready, because the
  // generation is what makes concurrent wakes single-flight: whoever
  // allocates the newer generation owns the endpoint, and a slower Run that
  // was already starting loses without anyone having to kill it. The address
  // is not known yet and arrives with the ready report.
  const endpoint = await ensureInstanceEndpoint(db, instance.instance.id);
  const route = await installRuntimeRoute(db, {
    endpointId: endpoint.id,
    runId,
    runnerId: selectedRunnerId,
    leaseId,
  });

  return {
    ok: true as const,
    run_id: runId,
    lease_id: leaseId,
    runner_id: selectedRunnerId,
    runtime_route_id: route.id,
    runtime_route_generation: route.generation,
    compute_instance_id: instance.instance.id,
    compute_schema_id: instance.schema.id,
    launch_spec_digest: dispatched.value.specDigest,
    state_slot_id:
      "slotId" in dispatched.value && typeof dispatched.value.slotId === "string"
        ? dispatched.value.slotId
        : null,
    writer_fence:
      dispatched.value.spec.state_attachments[0]?.writer_fence ?? null,
    start_revision_ref:
      dispatched.value.spec.state_attachments[0]?.revision_ref ?? null,
  };
}
