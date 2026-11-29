import { and, desc, eq, inArray, lte, or, sql } from "drizzle-orm";

import type { AppEnv } from "../bindings";
import type { Database } from "../db";
import {
  computeInstanceRuns,
  computeInstances,
  instanceEndpoints,
  instanceRuntimePolicies,
  instanceStateVolumeOperations,
  runnerLeases,
  runtimeRoutes,
} from "../db/schema";
import { ensureExecutionAuthorization } from "./execution_authorization";
import { launchInstanceRunForWake } from "./portable_application_launch";
import type { RunAnalytics } from "./run_rows";

const RESTART_DELAYS_MS = [5_000, 30_000, 120_000, 600_000, 1_800_000] as const;
const HEALTHY_RESET_MS = 15 * 60_000;
const MAX_FAILURES = RESTART_DELAYS_MS.length;

function failureState(
  failureCount: number,
  now: Date,
): {
  failureCount: number;
  reconcileStatus: "waiting" | "degraded";
  nextRestartAt: string | null;
} {
  const next = failureCount + 1;
  if (next > MAX_FAILURES) {
    return {
      failureCount: next,
      reconcileStatus: "degraded",
      nextRestartAt: null,
    };
  }
  return {
    failureCount: next,
    reconcileStatus: "waiting",
    nextRestartAt: new Date(
      now.getTime() + RESTART_DELAYS_MS[next - 1],
    ).toISOString(),
  };
}

async function scheduleInstanceRestart(
  db: Database,
  input: {
    instanceId: string;
    runId: string | null;
    failureCode: string;
    now: Date;
    countFailure: boolean;
  },
): Promise<boolean> {
  const [policy] = await db
    .select()
    .from(instanceRuntimePolicies)
    .where(eq(instanceRuntimePolicies.computeInstanceId, input.instanceId))
    .limit(1);
  if (
    !policy ||
    policy.mode !== "always_on" ||
    policy.desiredState !== "running" ||
    (input.runId && policy.lastRunId && policy.lastRunId !== input.runId)
  ) {
    return false;
  }
  if (
    input.runId &&
    policy.lastRunId === input.runId &&
    policy.healthySince === null &&
    ["waiting", "launching", "degraded"].includes(policy.reconcileStatus)
  ) {
    // This Run's end is already scheduled. "starting" is absent on purpose:
    // there lastRunId is the Run that is ending now, and nothing else would
    // ever move the policy out of "starting" again.
    return true;
  }
  const wasHealthy =
    policy.healthySince !== null &&
    input.now.getTime() - Date.parse(policy.healthySince) >= HEALTHY_RESET_MS;
  const next = input.countFailure
    ? failureState(wasHealthy ? 0 : policy.failureCount, input.now)
    : {
        failureCount: wasHealthy ? 0 : policy.failureCount,
        reconcileStatus: "waiting" as const,
        nextRestartAt: input.now.toISOString(),
      };
  await db
    .update(instanceRuntimePolicies)
    .set({
      failureCount: next.failureCount,
      reconcileStatus: next.reconcileStatus,
      nextRestartAt: next.nextRestartAt,
      healthySince: null,
      lastFailureCode: input.failureCode,
      updatedAt: input.now.toISOString(),
    })
    .where(
      and(
        eq(instanceRuntimePolicies.computeInstanceId, input.instanceId),
        eq(instanceRuntimePolicies.generation, policy.generation),
        eq(instanceRuntimePolicies.mode, "always_on"),
        eq(instanceRuntimePolicies.desiredState, "running"),
        ...(input.runId && policy.lastRunId
          ? [eq(instanceRuntimePolicies.lastRunId, input.runId)]
          : []),
      ),
    );
  return true;
}

/** Record a physical Run ending without changing the Instance's desired state. */
export async function scheduleAlwaysOnRestartForRun(
  db: Database,
  input: {
    runId: string;
    failureCode: string;
    countFailure?: boolean;
    now?: Date;
  },
): Promise<boolean> {
  const [linked] = await db
    .select({ instanceId: computeInstanceRuns.computeInstanceId })
    .from(computeInstanceRuns)
    .where(eq(computeInstanceRuns.runId, input.runId))
    .limit(1);
  if (!linked) return false;
  return scheduleInstanceRestart(db, {
    instanceId: linked.instanceId,
    runId: input.runId,
    failureCode: input.failureCode,
    now: input.now ?? new Date(),
    countFailure: input.countFailure ?? true,
  });
}

/** A ready report starts the healthy interval; it does not erase history yet. */
export async function markAlwaysOnRunReady(
  db: Database,
  runId: string,
  now: Date = new Date(),
): Promise<void> {
  const [linked] = await db
    .select({ instanceId: computeInstanceRuns.computeInstanceId })
    .from(computeInstanceRuns)
    .where(eq(computeInstanceRuns.runId, runId))
    .limit(1);
  if (!linked) return;
  await db
    .update(instanceRuntimePolicies)
    .set({
      reconcileStatus: "running",
      nextRestartAt: null,
      healthySince: now.toISOString(),
      lastFailureCode: null,
      updatedAt: now.toISOString(),
    })
    .where(
      and(
        eq(instanceRuntimePolicies.computeInstanceId, linked.instanceId),
        eq(instanceRuntimePolicies.mode, "always_on"),
        eq(instanceRuntimePolicies.desiredState, "running"),
        eq(instanceRuntimePolicies.lastRunId, runId),
      ),
    );
}

export interface AlwaysOnReconcileSummary {
  considered: number;
  launched: number;
  already_active: number;
  failed: number;
}

/**
 * The open lease carrying a Run the reconciler is about to adopt. The route
 * records both ids when it is installed; older rows may not, so fall back to
 * the Run's open lease.
 */
async function adoptedRunLease(
  db: Database,
  active: { runId: string; runnerId: string | null; leaseId: string | null },
): Promise<{ leaseId: string; runnerId: string } | null> {
  if (active.runnerId && active.leaseId) {
    return { leaseId: active.leaseId, runnerId: active.runnerId };
  }
  const [lease] = await db
    .select({ leaseId: runnerLeases.id, runnerId: runnerLeases.runnerId })
    .from(runnerLeases)
    .where(
      and(
        eq(runnerLeases.runId, active.runId),
        inArray(runnerLeases.status, [
          "pending",
          "claimed",
          "preparing",
          "needs_consent",
          "running",
          "ready",
        ]),
      ),
    )
    .orderBy(desc(runnerLeases.createdAt))
    .limit(1);
  return lease ?? null;
}

/**
 * Launch due desired Instances. A policy-row CAS is the single-flight claim;
 * runner polls and the cron may call this concurrently without duplicate Runs.
 */
export async function reconcileAlwaysOnInstances(
  db: Database,
  env: AppEnv["Bindings"],
  analytics: RunAnalytics,
  options: { now?: Date; limit?: number } = {},
): Promise<AlwaysOnReconcileSummary> {
  const now = options.now ?? new Date();
  const nowIso = now.toISOString();
  const due = await db
    .select({
      instanceId: instanceRuntimePolicies.computeInstanceId,
      generation: instanceRuntimePolicies.generation,
      ownerUserId: computeInstances.ownerUserId,
    })
    .from(instanceRuntimePolicies)
    .innerJoin(
      computeInstances,
      eq(computeInstances.id, instanceRuntimePolicies.computeInstanceId),
    )
    .where(
      and(
        eq(instanceRuntimePolicies.mode, "always_on"),
        eq(instanceRuntimePolicies.desiredState, "running"),
        eq(instanceRuntimePolicies.reconcileStatus, "waiting"),
        or(
          sql`${instanceRuntimePolicies.nextRestartAt} IS NULL`,
          lte(instanceRuntimePolicies.nextRestartAt, nowIso),
        ),
        eq(computeInstances.status, "active"),
        sql`NOT EXISTS (
          SELECT 1 FROM ${instanceStateVolumeOperations}
          WHERE ${instanceStateVolumeOperations.computeInstanceId} = ${instanceRuntimePolicies.computeInstanceId}
            AND ${instanceStateVolumeOperations.recoveryHoldStatus} = 'active'
        )`,
      ),
    )
    .limit(options.limit ?? 4);
  const summary: AlwaysOnReconcileSummary = {
    considered: due.length,
    launched: 0,
    already_active: 0,
    failed: 0,
  };
  for (const candidate of due) {
    const claimed = await db
      .update(instanceRuntimePolicies)
      .set({ reconcileStatus: "launching", updatedAt: nowIso })
      .where(
        and(
          eq(instanceRuntimePolicies.computeInstanceId, candidate.instanceId),
          eq(instanceRuntimePolicies.generation, candidate.generation),
          eq(instanceRuntimePolicies.reconcileStatus, "waiting"),
          eq(instanceRuntimePolicies.desiredState, "running"),
        ),
      )
      .returning({ id: instanceRuntimePolicies.computeInstanceId });
    if (claimed.length === 0) continue;

    const [active] = await db
      .select({
        runId: runtimeRoutes.runId,
        status: runtimeRoutes.status,
        runnerId: runtimeRoutes.runnerId,
        leaseId: runtimeRoutes.leaseId,
      })
      .from(runtimeRoutes)
      .innerJoin(
        instanceEndpoints,
        eq(instanceEndpoints.id, runtimeRoutes.instanceEndpointId),
      )
      .where(
        and(
          eq(instanceEndpoints.computeInstanceId, candidate.instanceId),
          inArray(runtimeRoutes.status, ["pending", "ready", "draining"]),
        ),
      )
      .limit(1);
    if (active?.status === "draining") {
      // The previous Run is still tearing down and holds its writer fence.
      // Binding the policy to it would leave reconcileStatus "starting" on a
      // Run whose stopped receipt then looks like a duplicate schedule.
      await db
        .update(instanceRuntimePolicies)
        .set({
          reconcileStatus: "waiting",
          nextRestartAt: new Date(
            now.getTime() + RESTART_DELAYS_MS[0],
          ).toISOString(),
          updatedAt: nowIso,
        })
        .where(
          and(
            eq(instanceRuntimePolicies.computeInstanceId, candidate.instanceId),
            eq(instanceRuntimePolicies.generation, candidate.generation),
            eq(instanceRuntimePolicies.reconcileStatus, "launching"),
          ),
        );
      continue;
    }
    if (active) {
      // An adopted Run was not necessarily launched under the policy that now
      // wants it resident: a Run woken on demand can still be serving when a
      // person turns always_on on, and it reserved no authority at launch.
      // Record the authority a launched Run would have before binding the
      // policy to it. An in-place update does not depend on this: it restores
      // the recorded policy BEFORE it launches the candidate, so the lease
      // claim itself carries the launch-time authorization.
      const lease = await adoptedRunLease(db, active);
      if (lease) {
        await ensureExecutionAuthorization(db, {
          instanceId: candidate.instanceId,
          runId: active.runId,
          leaseId: lease.leaseId,
          runnerId: lease.runnerId,
          now,
        });
      }
      await db
        .update(instanceRuntimePolicies)
        .set({
          reconcileStatus: active.status === "ready" ? "running" : "starting",
          lastRunId: active.runId,
          nextRestartAt: null,
          updatedAt: nowIso,
        })
        .where(
          and(
            eq(instanceRuntimePolicies.computeInstanceId, candidate.instanceId),
            eq(instanceRuntimePolicies.generation, candidate.generation),
            eq(instanceRuntimePolicies.reconcileStatus, "launching"),
          ),
        );
      summary.already_active += 1;
      continue;
    }

    const launched = await launchInstanceRunForWake(db, env, analytics, {
      instanceId: candidate.instanceId,
      userId: candidate.ownerUserId,
    });
    if (launched.ok) {
      await db
        .update(instanceRuntimePolicies)
        .set({
          reconcileStatus: "starting",
          lastRunId: launched.run_id,
          nextRestartAt: null,
          updatedAt: nowIso,
        })
        .where(
          and(
            eq(instanceRuntimePolicies.computeInstanceId, candidate.instanceId),
            eq(instanceRuntimePolicies.generation, candidate.generation),
            eq(instanceRuntimePolicies.reconcileStatus, "launching"),
          ),
        );
      summary.launched += 1;
      continue;
    }
    await scheduleInstanceRestart(db, {
      instanceId: candidate.instanceId,
      runId: null,
      failureCode: launched.error,
      now,
      countFailure: true,
    });
    summary.failed += 1;
  }
  return summary;
}
