import { and, eq, isNull, sql } from "drizzle-orm";

import type { Database } from "../../db";
import {
  computeInstanceRunStates,
  computeInstanceRuns,
  instanceStateSlots,
  runnerLeases,
} from "../../db/schema";
import { releaseQuarantine, releaseWriter } from "./writer";

/** Only the dispatching control path may release a writer whose lease INSERT
 * was rejected. There is no published command and no assignment to claim.
 * A concurrently published or bound lease makes this fail closed. */
export async function settleUnpublishedRunState(
  db: Database,
  runId: string,
): Promise<void> {
  const [unpublished] = await db
    .select({ runId: computeInstanceRuns.runId })
    .from(computeInstanceRuns)
    .where(
      and(
        eq(computeInstanceRuns.runId, runId),
        isNull(computeInstanceRuns.leaseId),
        sql`NOT EXISTS (SELECT 1 FROM runner_leases WHERE run_id=${runId})`,
      ),
    )
    .limit(1);
  if (!unpublished) return;
  const grants = await db
    .select()
    .from(computeInstanceRunStates)
    .where(eq(computeInstanceRunStates.runId, runId));
  for (const grant of grants) {
    const released = await releaseWriter(db, {
      slotId: grant.stateSlotId,
      runId,
      writerFence: grant.writerFence,
    });
    if (released.ok)
      await db
        .update(computeInstanceRunStates)
        .set({
          status: "aborted",
          reclaimedAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        })
        .where(
          and(
            eq(computeInstanceRunStates.runId, runId),
            eq(computeInstanceRunStates.stateKey, grant.stateKey),
            eq(computeInstanceRunStates.status, "granted"),
          ),
        );
  }
}

/**
 * Settle state ownership after the owning Runner confirmed that one exact Run
 * stopped. Assignment expiry is deliberately not accepted as evidence here.
 * Every release remains fenced by the Run id and writer epoch recorded when
 * the grant was created.
 */
export async function settleConfirmedRunState(
  db: Database,
  input: { leaseId: string; runId: string; now?: Date },
): Promise<{ settled: number }> {
  // Most Runs have no dynamic state at all. Confirm the exact assignment
  // first, both to fence the operation by lease and to avoid entering the
  // state subsystem for unrelated Run kinds.
  const [assignment] = await db
    .select({ runId: computeInstanceRuns.runId })
    .from(computeInstanceRuns)
    .where(
      and(
        eq(computeInstanceRuns.runId, input.runId),
        eq(computeInstanceRuns.leaseId, input.leaseId),
      ),
    )
    .limit(1);
  if (!assignment) return { settled: 0 };

  const grants = await db
    .select({
      runId: computeInstanceRunStates.runId,
      stateKey: computeInstanceRunStates.stateKey,
      stateSlotId: computeInstanceRunStates.stateSlotId,
      writerFence: computeInstanceRunStates.writerFence,
    })
    .from(computeInstanceRunStates)
    .where(eq(computeInstanceRunStates.runId, assignment.runId));

  const nowIso = (input.now ?? new Date()).toISOString();
  let settled = 0;
  for (const grant of grants) {
    const lifted = await releaseQuarantine(db, {
      slotId: grant.stateSlotId,
      runId: grant.runId,
      writerFence: grant.writerFence,
    });
    if (lifted.ok && lifted.value.released) {
      settled += 1;
    } else {
      const released = await releaseWriter(db, {
        slotId: grant.stateSlotId,
        runId: grant.runId,
        writerFence: grant.writerFence,
      });
      if (released.ok) settled += 1;
    }
    await db
      .update(computeInstanceRunStates)
      .set({ status: "aborted", reclaimedAt: nowIso, updatedAt: nowIso })
      .where(
        and(
          eq(computeInstanceRunStates.runId, grant.runId),
          eq(computeInstanceRunStates.stateKey, grant.stateKey),
          eq(computeInstanceRunStates.status, "granted"),
        ),
      );
  }
  return { settled };
}

/**
 * Make an interrupted Run safe to retry when its lease was never claimed.
 *
 * Writer ownership is intentionally recorded before the lease is published.
 * If orchestration dies in that gap, the lease can remain `pending` while the
 * slot stays held forever. `claimed_at IS NULL` is stronger evidence than a
 * terminal status: no Runner ever received the command, so no workload could
 * have started. We first atomically cancel the lease (racing claims lose or
 * make this update match nothing), then use the ordinary fenced settlement.
 *
 * A claimed lease is never released here. `safeToRetry` remains false while
 * that Run still owns a slot, so callers can report recovery-pending instead
 * of creating another writer.
 */
export async function settleNeverClaimedRunState(
  db: Database,
  input: { leaseId: string; runId: string; now?: Date },
): Promise<{ settled: number; safeToRetry: boolean; neverClaimed: boolean }> {
  const nowIso = (input.now ?? new Date()).toISOString();
  const [cancelled] = await db
    .update(runnerLeases)
    .set({
      status: "cancelled",
      stopRequestedAt: nowIso,
      stoppedAt: nowIso,
      lastStatusAt: nowIso,
      updatedAt: nowIso,
    })
    .where(
      and(
        eq(runnerLeases.id, input.leaseId),
        eq(runnerLeases.runId, input.runId),
        eq(runnerLeases.status, "pending"),
        sql`${runnerLeases.claimedAt} IS NULL`,
      ),
    )
    .returning({ id: runnerLeases.id });

  const [lease] = await db
    .select({ status: runnerLeases.status, claimedAt: runnerLeases.claimedAt })
    .from(runnerLeases)
    .where(
      and(
        eq(runnerLeases.id, input.leaseId),
        eq(runnerLeases.runId, input.runId),
      ),
    )
    .limit(1);
  const neverClaimed = Boolean(lease && lease.claimedAt === null);
  const terminal =
    lease &&
    ["cancelled", "failed", "stopped", "expired", "revoked"].includes(
      lease.status,
    );
  let settled = 0;
  if (neverClaimed && (cancelled || terminal)) {
    ({ settled } = await settleConfirmedRunState(db, {
      leaseId: input.leaseId,
      runId: input.runId,
      now: input.now,
    }));
  }

  const [held] = await db
    .select({ id: instanceStateSlots.id })
    .from(computeInstanceRunStates)
    .innerJoin(
      instanceStateSlots,
      eq(instanceStateSlots.id, computeInstanceRunStates.stateSlotId),
    )
    .where(
      and(
        eq(computeInstanceRunStates.runId, input.runId),
        eq(instanceStateSlots.activeWriterRunId, input.runId),
      ),
    )
    .limit(1);
  return { settled, safeToRetry: !held, neverClaimed };
}
