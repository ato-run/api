/**
 * Release a lease that was claimed for a Runner which never reported it.
 *
 * `GET /v1/runners/:id/leases/next` commits the claim before the response is
 * written. If that response is lost (the Runner process exited during the
 * poll), the lease stays `claimed` with no report, and the capacity gate then
 * answers every later poll `lease: null`: the slot, the state writer and the
 * volume are held until someone intervenes.
 *
 * Precondition, and the reason this is NOT part of the hosted schedule: the
 * Connected Runner (`ato-connected-realization-worker`) reports `preparing`
 * before it creates a lease directory, a journal, a state writer or a
 * workload, and stops there if that report is refused. So a lease that is
 * still `claimed` with `last_status_at = claimed_at` has no physical resource
 * behind it. The caller must only run this for Runners with that ordering.
 *
 * The lease is FAILED, not returned to `pending`. A report names only the
 * lease id, so a redelivered claim of the same lease could not be told apart
 * from a late report of the first one. A failed lease is terminal: every late
 * `preparing`, `ready` or `failed` report gets `lease_terminal`, the Runner
 * creates nothing, and the next Run is a new lease with a new writer fence.
 */
import { and, eq, exists, isNotNull, lte, notInArray, sql } from "drizzle-orm";

import type { Database } from "../db";
import {
  computeInstanceRuns,
  runnerDevices,
  runnerLeases,
  runs,
} from "../db/schema";
import { scheduleAlwaysOnRestartForRun } from "./always_on";
import { settleConfirmedRunState } from "./dynamic_state/settlement";
import { detachRuntimeTcpBindings } from "./network_authorization";
import { reconcilePortableImportForLease } from "./portable_attempt_lifecycle";
import { repairTerminalRunResources } from "./run_stop";

/** How long a claim may stay unreported. The Runner reports `preparing` right
 * after it reads the claim; this only has to outlast its transient retries. A
 * Runner that is slower than this loses the lease and starts nothing. */
export const UNREPORTED_CLAIM_GRACE_MS = 30_000;

export const UNREPORTED_CLAIM_CODE = "runner_claim_unreported";
export const UNREPORTED_CLAIM_ERROR = JSON.stringify({
  code: UNREPORTED_CLAIM_CODE,
  message:
    "The Runner never reported the lease it claimed. The lease was released before any workload started.",
});

export async function reclaimUnreportedClaims(
  db: Database,
  options: { now?: Date; graceMs?: number } = {},
): Promise<string[]> {
  const now = options.now ?? new Date();
  const nowIso = now.toISOString();
  const cutoff = new Date(
    now.getTime() - (options.graceMs ?? UNREPORTED_CLAIM_GRACE_MS),
  ).toISOString();
  const stale = await db
    .select({
      id: runnerLeases.id,
      runId: runnerLeases.runId,
      runnerId: runnerLeases.runnerId,
      claimedAt: runnerLeases.claimedAt,
    })
    .from(runnerLeases)
    .innerJoin(runnerDevices, eq(runnerDevices.id, runnerLeases.runnerId))
    .where(
      and(
        eq(runnerLeases.status, "claimed"),
        isNotNull(runnerLeases.claimedAt),
        // Any accepted report moves status or last_status_at.
        sql`${runnerLeases.lastStatusAt} = ${runnerLeases.claimedAt}`,
        lte(runnerLeases.claimedAt, cutoff),
        eq(runnerDevices.managementKind, "user_managed"),
        // Only a Run bound to an Instance: the kinds whose release is
        // settled below (a workload launch or a volume operation).
        exists(
          db
            .select({ one: sql`1` })
            .from(computeInstanceRuns)
            .where(
              and(
                eq(computeInstanceRuns.runId, runnerLeases.runId),
                eq(computeInstanceRuns.leaseId, runnerLeases.id),
              ),
            ),
        ),
      ),
    )
    .limit(50);

  const reclaimed: string[] = [];
  for (const lease of stale) {
    if (!lease.claimedAt) continue;
    const leaseHasReclaimEvidence = exists(
      db
        .select({ one: sql`1` })
        .from(runnerLeases)
        .where(
          and(
            eq(runnerLeases.id, lease.id),
            eq(runnerLeases.status, "failed"),
            eq(runnerLeases.errorJson, UNREPORTED_CLAIM_ERROR),
          ),
        ),
    );
    // One transaction, conditioned on the exact claim that was read: a report
    // that lands first changes status or last_status_at and wins.
    const [failed] = await db.batch([
      db
        .update(runnerLeases)
        .set({
          status: "failed",
          errorJson: UNREPORTED_CLAIM_ERROR,
          lastStatusAt: nowIso,
          updatedAt: nowIso,
        })
        .where(
          and(
            eq(runnerLeases.id, lease.id),
            eq(runnerLeases.status, "claimed"),
            eq(runnerLeases.claimedAt, lease.claimedAt),
            eq(runnerLeases.lastStatusAt, lease.claimedAt),
          ),
        )
        .returning({ id: runnerLeases.id }),
      db
        .update(runs)
        .set({
          status: "failed",
          errorJson: UNREPORTED_CLAIM_ERROR,
          updatedAt: nowIso,
        })
        .where(
          and(
            eq(runs.id, lease.runId),
            notInArray(runs.status, ["failed", "stopped", "cancelled"]),
            leaseHasReclaimEvidence,
          ),
        ),
    ]);
    if (failed.length === 0) continue;

    // Nothing ran, so the writer fence, the fixed sockets and the route of
    // this Run are free for the next one.
    await settleConfirmedRunState(db, {
      leaseId: lease.id,
      runId: lease.runId,
      now,
    });
    await detachRuntimeTcpBindings(db, lease.runId);
    // Also detaches the Run's runtime routes.
    await repairTerminalRunResources(db, {
      runId: lease.runId,
      leaseId: lease.id,
      endedAt: nowIso,
    });
    // Not an application failure: relaunch without backing off. The grace
    // period bounds how often an unreachable Runner can be retried.
    await scheduleAlwaysOnRestartForRun(db, {
      runId: lease.runId,
      failureCode: UNREPORTED_CLAIM_CODE,
      countFailure: false,
      now,
    });
    try {
      await reconcilePortableImportForLease(db.$client, lease.id);
    } catch (error) {
      console.warn(
        `[portable-attempt] reconcile after claim reclaim failed lease_id=${lease.id}:`,
        error instanceof Error ? error.message : String(error),
      );
    }
    console.log(
      `RUNNER_CLAIM_RECLAIMED ${JSON.stringify({
        runner_id: lease.runnerId,
        lease_id: lease.id,
        run_id: lease.runId,
        claimed_at: lease.claimedAt,
      })}`,
    );
    reclaimed.push(lease.id);
  }
  return reclaimed;
}
