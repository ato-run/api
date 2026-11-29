/**
 * What to do with a state slot when its Runner never gave it up.
 *
 * ## No release without a confirmed stop
 *
 * A lease that expired or went terminal without the Runner releasing its
 * writer means the Runner stopped reporting — not that its workload stopped
 * writing. A detached container keeps running after its Runner dies. So an
 * abandoned grant is QUARANTINED, never released: the slot stays held and no
 * new writer may take it until the owning Runner's recovery confirms the stop
 * (`/v1/runner-leases/:id/recovery`) or an operator releases it with an
 * audited reason. Availability waits on evidence, deliberately.
 *
 * (Historical context, still true of the fencing below:)
 *
 * Release is a request the Runner makes, so every path that ends without one —
 * a SIGKILLed worker, a host that lost power, a lease that expired unnoticed —
 * would otherwise leave `active_writer_run_id` set forever. One crash would
 * make the App permanently unstartable, which is a worse failure than the
 * crash.
 *
 * ## The safety property
 *
 * Reclamation must never release a slot that has since been taken by a NEW
 * writer. A blind `activeWriterRunId = NULL` would do exactly that: the fence
 * would already have advanced, the new Run would still believe it holds the
 * slot, and the next acquisition would hand a second writer the same
 * generation.
 *
 * So the release is FENCED. It matches on the run AND the epoch recorded in
 * the grant, and if either has moved the row is left alone — the slot is
 * already someone else's, which is the outcome reclamation wanted anyway.
 */
import { and, eq, inArray, isNull } from "drizzle-orm";

import type { Database } from "../../db";
import { detachRoutesForRun } from "../runtime_routes/routes";
import { quarantineWriter } from "./writer";
import {
  computeInstanceRunStates,
  computeInstanceRuns,
  instanceStateSlots,
  runnerLeases,
} from "../../db/schema";

/** Lease states that mean no Runner is coming back for this slot. */
const TERMINAL_LEASE_STATUSES = ["stopped", "failed", "expired", "revoked"];

export interface ReclaimedGrant {
  runId: string;
  stateKey: string;
  stateSlotId: string;
  writerFence: number;
  /** False when the slot had already moved on — nothing was quarantined. */
  quarantined: boolean;
}

/**
 * Quarantine every still-granted slot whose assignment is terminal.
 *
 * Idempotent: a grant already marked reclaimed is not revisited, and a fenced
 * release that matches nothing is not an error.
 */
export async function reclaimAbandonedWriters(
  db: Database,
  options: { now?: Date; limit?: number } = {},
): Promise<ReclaimedGrant[]> {
  const nowIso = (options.now ?? new Date()).toISOString();

  // `runner_leases.expires_at` is the claim/startup deadline. Once a Runner
  // owns a running assignment, that timestamp is neither an execution grant
  // nor proof that the workload stopped, so it must never move state ownership.
  // A separate terminal transition supplies the evidence needed to quarantine.
  const abandoned = await db
    .select({
      runId: computeInstanceRunStates.runId,
      stateKey: computeInstanceRunStates.stateKey,
      stateSlotId: computeInstanceRunStates.stateSlotId,
      writerFence: computeInstanceRunStates.writerFence,
    })
    .from(computeInstanceRunStates)
    .innerJoin(
      computeInstanceRuns,
      eq(computeInstanceRuns.runId, computeInstanceRunStates.runId),
    )
    .innerJoin(runnerLeases, eq(runnerLeases.id, computeInstanceRuns.leaseId))
    .where(
      and(
        eq(computeInstanceRunStates.status, "granted"),
        isNull(computeInstanceRunStates.reclaimedAt),
        inArray(runnerLeases.status, TERMINAL_LEASE_STATUSES),
      ),
    )
    .limit(options.limit ?? 100);

  const reclaimed: ReclaimedGrant[] = [];
  for (const grant of abandoned) {
    // FENCED. Matching the run and the epoch keeps this from touching a slot
    // a newer writer already holds. The slot stays held by the dead Run and
    // is marked quarantined: its workload was never confirmed stopped.
    const quarantined = await quarantineWriter(db, {
      slotId: grant.stateSlotId,
      runId: grant.runId,
      writerFence: grant.writerFence,
      reason: "lease ended without a confirmed stop",
    });

    // The grant is spent either way. Leaving it `granted` would let the dead
    // Run's Runner come back from the network and redeem it.
    await db
      .update(computeInstanceRunStates)
      // Spent, not released: the slot itself carries the quarantine.
      .set({ status: "aborted", reclaimedAt: nowIso, updatedAt: nowIso })
      .where(
        and(
          eq(computeInstanceRunStates.runId, grant.runId),
          eq(computeInstanceRunStates.stateKey, grant.stateKey),
          eq(computeInstanceRunStates.status, "granted"),
        ),
      );

    // P4-E: the endpoint must stop pointing at a dead process.
    //
    // Reclamation is where a Runner's death is actually NOTICED — a lease gone
    // terminal, or an expiry that passed with no report — so it is where the
    // routing consequence belongs. Left undone, a stable Instance URL keeps
    // resolving to a Run whose writer has already been taken away: every
    // request 502s, and the App reads as `ready` while being unreachable.
    //
    // Unconditional, unlike the fenced slot release above. A route is not a
    // claim on anything, so detaching one that a newer generation already
    // superseded costs nothing, and the check to avoid it would be another
    // read on the recovery path.
    await detachRoutesForRun(db, grant.runId);

    reclaimed.push({
      ...grant,
      quarantined: quarantined.ok && quarantined.value.quarantined,
    });
  }
  return reclaimed;
}
