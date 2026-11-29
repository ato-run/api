import { selectInD1Chunks } from "../db/batch";
import { and, eq, exists, gt, inArray, or, sql } from "drizzle-orm";

import type { Database } from "../db";
import {
  instanceRuntimePolicies,
  instanceStateVolumeOperations,
  runnerDevices,
  runnerLeases,
  runExecutionAuthorizations,
} from "../db/schema";

export const EXECUTION_AUTHORIZATION_TTL_MS = 15 * 60_000;
export const EXECUTION_AUTHORIZATION_RENEW_AFTER_SECS = 3 * 60;

export type RuntimeMode = "on_demand" | "always_on";
export type RuntimeDesiredState = "running" | "stopped";

export interface ExecutionAuthorizationWire {
  policy_generation: number;
  authorization_generation: number;
  server_time: string;
  expires_at: string;
  renew_after_secs: number;
}

export interface RuntimePolicyView {
  mode: RuntimeMode;
  desired_state: RuntimeDesiredState;
  generation: number;
  reconcile_status:
    | "idle"
    | "waiting"
    | "launching"
    | "starting"
    | "running"
    | "degraded";
  failure_count: number;
  next_restart_at: string | null;
  last_failure_code: string | null;
}

const DEFAULT_POLICY: RuntimePolicyView = {
  mode: "on_demand",
  desired_state: "stopped",
  generation: 0,
  reconcile_status: "idle",
  failure_count: 0,
  next_restart_at: null,
  last_failure_code: null,
};

export async function readRuntimePolicy(
  db: Database,
  instanceId: string,
): Promise<RuntimePolicyView> {
  return (await readRuntimePolicies(db, [instanceId])).get(instanceId)!;
}

export async function readRuntimePolicies(
  db: Database,
  instanceIds: string[],
): Promise<Map<string, RuntimePolicyView>> {
  const ids = [...new Set(instanceIds)];
  const result = new Map(ids.map((id) => [id, DEFAULT_POLICY]));
  const rows = await selectInD1Chunks(ids, (batch) =>
    db
      .select()
      .from(instanceRuntimePolicies)
      .where(inArray(instanceRuntimePolicies.computeInstanceId, batch)),
  );
  for (const row of rows)
    result.set(row.computeInstanceId, {
      mode: row.mode as RuntimeMode,
      desired_state: row.desiredState as RuntimeDesiredState,
      generation: row.generation,
      reconcile_status:
        row.reconcileStatus as RuntimePolicyView["reconcile_status"],
      failure_count: row.failureCount,
      next_restart_at: row.nextRestartAt,
      last_failure_code: row.lastFailureCode,
    });
  return result;
}

/**
 * Replace an Instance's runtime intent and revoke every older physical Run.
 * Repeating an already-healthy intent is a read-only operation; repeating it
 * while degraded is an explicit retry and advances the generation.
 */
export async function setRuntimePolicy(
  db: Database,
  input: {
    instanceId: string;
    mode: RuntimeMode;
    desiredState: RuntimeDesiredState;
    updatedBy: string;
    now?: Date;
  },
): Promise<RuntimePolicyView> {
  const now = input.now ?? new Date();
  const nowIso = now.toISOString();
  const current = await readRuntimePolicy(db, input.instanceId);
  if (
    current.generation > 0 &&
    current.mode === input.mode &&
    current.desired_state === input.desiredState &&
    current.reconcile_status !== "degraded"
  ) {
    return current;
  }
  const wantsRun =
    input.mode === "always_on" && input.desiredState === "running";
  await db
    .insert(instanceRuntimePolicies)
    .values({
      computeInstanceId: input.instanceId,
      mode: input.mode,
      desiredState: input.desiredState,
      generation: 1,
      reconcileStatus: wantsRun ? "waiting" : "idle",
      failureCount: 0,
      nextRestartAt: wantsRun ? nowIso : null,
      healthySince: null,
      lastRunId: null,
      lastFailureCode: null,
      updatedBy: input.updatedBy,
      createdAt: nowIso,
      updatedAt: nowIso,
    })
    .onConflictDoUpdate({
      target: instanceRuntimePolicies.computeInstanceId,
      set: {
        mode: input.mode,
        desiredState: input.desiredState,
        generation: sql`${instanceRuntimePolicies.generation} + 1`,
        reconcileStatus: wantsRun ? "waiting" : "idle",
        failureCount: 0,
        nextRestartAt: wantsRun ? nowIso : null,
        healthySince: null,
        lastRunId: null,
        lastFailureCode: null,
        updatedBy: input.updatedBy,
        updatedAt: nowIso,
      },
    });
  await db
    .update(runExecutionAuthorizations)
    .set({ status: "revoked", updatedAt: nowIso })
    .where(
      and(
        eq(runExecutionAuthorizations.computeInstanceId, input.instanceId),
        eq(runExecutionAuthorizations.status, "active"),
      ),
    );
  return readRuntimePolicy(db, input.instanceId);
}

/** Reserve renewable authority before a lease can become claimable. */
export async function reserveExecutionAuthorization(
  db: Database,
  input: {
    instanceId: string;
    runId: string;
    leaseId: string;
    runnerId: string;
    now?: Date;
  },
): Promise<ExecutionAuthorizationWire | null> {
  const policy = await readRuntimePolicy(db, input.instanceId);
  const [runner] = await db
    .select({
      managementKind: runnerDevices.managementKind,
      status: runnerDevices.status,
    })
    .from(runnerDevices)
    .where(eq(runnerDevices.id, input.runnerId))
    .limit(1);
  const delegatedByPolicy =
    policy.mode === "always_on" && policy.desired_state === "running";
  const managedCompute =
    runner?.managementKind === "ato_managed" && runner.status === "active";
  if (!delegatedByPolicy && !managedCompute) {
    return null;
  }
  const now = input.now ?? new Date();
  const nowIso = now.toISOString();
  const expiresAt = new Date(
    now.getTime() + EXECUTION_AUTHORIZATION_TTL_MS,
  ).toISOString();
  await db.insert(runExecutionAuthorizations).values({
    runId: input.runId,
    leaseId: input.leaseId,
    computeInstanceId: input.instanceId,
    // Managed on-demand Instances may have no runtime-policy row yet. The
    // generation remains positive for the wire monitor; managed authority is
    // renewed from Runner ownership, independently of always-on intent.
    policyGeneration: Math.max(policy.generation, 1),
    authorizationGeneration: 1,
    status: "active",
    expiresAt,
    renewedAt: nowIso,
    createdAt: nowIso,
    updatedAt: nowIso,
  });
  return {
    policy_generation: Math.max(policy.generation, 1),
    authorization_generation: 1,
    server_time: nowIso,
    expires_at: expiresAt,
    renew_after_secs: EXECUTION_AUTHORIZATION_RENEW_AFTER_SECS,
  };
}

/**
 * Ensure a Run the policy has adopted carries renewable authority.
 *
 * A launch reserves authority only when the policy already delegated at launch
 * time. A Run the always-on reconciler adopts is already live, so the grant is
 * recorded here for it - for example a Run woken on demand that is still
 * serving when a person turns always_on on. An in-place update no longer needs
 * this: it restores the recorded policy before it launches the candidate, so
 * the launch-time reservation runs and the lease claim carries the authority.
 *
 * Idempotent: while the Run's authority is active for the current policy
 * generation this does nothing. `run_execution_authorizations.run_id` is the
 * primary key (`lease_id` is unique too), so a row left by a superseded
 * generation is renewed in place under the current generation rather than
 * inserted again. renewExecutionAuthorization then extends the result exactly
 * like a launch-time grant.
 */
export async function ensureExecutionAuthorization(
  db: Database,
  input: {
    instanceId: string;
    runId: string;
    leaseId: string;
    runnerId: string;
    now?: Date;
  },
): Promise<ExecutionAuthorizationWire | null> {
  const policy = await readRuntimePolicy(db, input.instanceId);
  if (policy.mode !== "always_on" || policy.desired_state !== "running") {
    return null;
  }
  const now = input.now ?? new Date();
  const nowIso = now.toISOString();
  const policyGeneration = Math.max(policy.generation, 1);
  const [existing] = await db
    .select({
      status: runExecutionAuthorizations.status,
      policyGeneration: runExecutionAuthorizations.policyGeneration,
      expiresAt: runExecutionAuthorizations.expiresAt,
    })
    .from(runExecutionAuthorizations)
    .where(eq(runExecutionAuthorizations.runId, input.runId))
    .limit(1);
  if (
    existing?.status === "active" &&
    existing.policyGeneration === policyGeneration &&
    existing.expiresAt > nowIso
  ) {
    return null;
  }
  if (!existing) {
    return reserveExecutionAuthorization(db, input);
  }
  const expiresAt = new Date(
    now.getTime() + EXECUTION_AUTHORIZATION_TTL_MS,
  ).toISOString();
  const [renewed] = await db
    .update(runExecutionAuthorizations)
    .set({
      leaseId: input.leaseId,
      computeInstanceId: input.instanceId,
      policyGeneration,
      authorizationGeneration: sql`${runExecutionAuthorizations.authorizationGeneration} + 1`,
      status: "active",
      expiresAt,
      renewedAt: nowIso,
      updatedAt: nowIso,
    })
    .where(eq(runExecutionAuthorizations.runId, input.runId))
    .returning({
      authorizationGeneration:
        runExecutionAuthorizations.authorizationGeneration,
    });
  return {
    policy_generation: policyGeneration,
    authorization_generation: renewed?.authorizationGeneration ?? 1,
    server_time: nowIso,
    expires_at: expiresAt,
    renew_after_secs: EXECUTION_AUTHORIZATION_RENEW_AFTER_SECS,
  };
}

export async function abandonExecutionAuthorization(
  db: Database,
  runId: string,
): Promise<void> {
  await db
    .delete(runExecutionAuthorizations)
    .where(eq(runExecutionAuthorizations.runId, runId));
}

export type RenewalResult =
  | {
      ok: true;
      server_time: string;
      expires_at: string;
      policy_generation: number;
      authorization_generation: number;
      renew_after_secs: number;
    }
  | {
      ok: false;
      code: "execution_authorization_refused";
      reason: "owner_stop" | "revoked" | "expired" | "lease_inactive";
      stop_requested: boolean;
      server_time: string;
    };

async function renewalRefusal(
  db: Database,
  leaseId: string,
  nowIso: string,
): Promise<Extract<RenewalResult, { ok: false }>> {
  const [authorization] = await db
    .select()
    .from(runExecutionAuthorizations)
    .where(eq(runExecutionAuthorizations.leaseId, leaseId))
    .limit(1);
  const [lease] = await db
    .select({
      status: runnerLeases.status,
      stopRequestedAt: runnerLeases.stopRequestedAt,
    })
    .from(runnerLeases)
    .where(eq(runnerLeases.id, leaseId))
    .limit(1);
  const stopRequested = Boolean(lease?.stopRequestedAt);
  let reason: Extract<RenewalResult, { ok: false }>["reason"];
  if (stopRequested) {
    reason = "owner_stop";
  } else if (
    authorization?.status === "expired" ||
    (authorization && authorization.expiresAt <= nowIso)
  ) {
    reason = "expired";
  } else if (
    !lease ||
    !["claimed", "preparing", "running", "ready"].includes(lease.status)
  ) {
    reason = "lease_inactive";
  } else {
    // This covers a superseded policy generation, explicit policy revocation,
    // and a restore hold. None is permission to report a clean owner stop.
    reason = "revoked";
  }
  return {
    ok: false,
    code: "execution_authorization_refused",
    reason,
    stop_requested: stopRequested,
    server_time: nowIso,
  };
}

/** Extend authority from Coordinator time, never from the previous deadline. */
export async function renewExecutionAuthorization(
  db: Database,
  input: { leaseId: string; now?: Date },
): Promise<RenewalResult> {
  const now = input.now ?? new Date();
  const nowIso = now.toISOString();
  const expiresAt = new Date(
    now.getTime() + EXECUTION_AUTHORIZATION_TTL_MS,
  ).toISOString();
  const policyStillAuthorizes = exists(
    db
      .select({ one: sql`1` })
      .from(instanceRuntimePolicies)
      .where(
        and(
          eq(
            instanceRuntimePolicies.computeInstanceId,
            runExecutionAuthorizations.computeInstanceId,
          ),
          eq(instanceRuntimePolicies.mode, "always_on"),
          eq(instanceRuntimePolicies.desiredState, "running"),
          eq(
            instanceRuntimePolicies.generation,
            runExecutionAuthorizations.policyGeneration,
          ),
        ),
      ),
  );
  const managedComputeStillAuthorizes = exists(
    db
      .select({ one: sql`1` })
      .from(runnerLeases)
      .innerJoin(runnerDevices, eq(runnerDevices.id, runnerLeases.runnerId))
      .where(
        and(
          eq(runnerLeases.id, runExecutionAuthorizations.leaseId),
          eq(runnerDevices.managementKind, "ato_managed"),
          eq(runnerDevices.status, "active"),
        ),
      ),
  );
  const restoreDoesNotHold = sql`NOT EXISTS (
    SELECT 1 FROM ${instanceStateVolumeOperations}
    WHERE ${instanceStateVolumeOperations.computeInstanceId} = ${runExecutionAuthorizations.computeInstanceId}
      AND ${instanceStateVolumeOperations.recoveryHoldStatus} = 'active'
  )`;
  const leaseStillRuns = exists(
    db
      .select({ one: sql`1` })
      .from(runnerLeases)
      .where(
        and(
          eq(runnerLeases.id, runExecutionAuthorizations.leaseId),
          inArray(runnerLeases.status, [
            "claimed",
            "preparing",
            "running",
            "ready",
          ]),
          sql`${runnerLeases.stopRequestedAt} IS NULL`,
        ),
      ),
  );
  const [renewed] = await db
    .update(runExecutionAuthorizations)
    .set({
      authorizationGeneration: sql`${runExecutionAuthorizations.authorizationGeneration} + 1`,
      expiresAt,
      renewedAt: nowIso,
      updatedAt: nowIso,
    })
    .where(
      and(
        eq(runExecutionAuthorizations.leaseId, input.leaseId),
        eq(runExecutionAuthorizations.status, "active"),
        gt(runExecutionAuthorizations.expiresAt, nowIso),
        or(policyStillAuthorizes, managedComputeStillAuthorizes),
        restoreDoesNotHold,
        leaseStillRuns,
      ),
    )
    .returning({
      policyGeneration: runExecutionAuthorizations.policyGeneration,
      authorizationGeneration:
        runExecutionAuthorizations.authorizationGeneration,
    });
  if (!renewed) {
    await db
      .update(runExecutionAuthorizations)
      .set({ status: "expired", updatedAt: nowIso })
      .where(
        and(
          eq(runExecutionAuthorizations.leaseId, input.leaseId),
          eq(runExecutionAuthorizations.status, "active"),
          sql`${runExecutionAuthorizations.expiresAt} <= ${nowIso}`,
        ),
      );
    return renewalRefusal(db, input.leaseId, nowIso);
  }
  return {
    ok: true,
    server_time: nowIso,
    expires_at: expiresAt,
    policy_generation: renewed.policyGeneration,
    authorization_generation: renewed.authorizationGeneration,
    renew_after_secs: EXECUTION_AUTHORIZATION_RENEW_AFTER_SECS,
  };
}
