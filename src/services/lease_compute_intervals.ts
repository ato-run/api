/**
 * Lease compute interval ledger — write side (#117).
 *
 * Core bookkeeping, not only a billing input: `runResourcesReleasedPredicate`
 * treats an open interval as a Run whose resources are not yet released, so
 * every installation opens and closes these rows. Deriving usage percentages
 * and charges from them is the platform's concern (`cloud_usage.ts`).
 *
 * One `cloud_usage_intervals` row per burst lease (kind='lease_compute'):
 *   open  — at the ready transition (BOTH /ready and /status ready), idempotent
 *           on lease_id via onConflictDoNothing → re-firing from either path is
 *           a no-op.
 *   close — at the clean stop, the partial-cleanup fail, and the crash-fail.
 *           Re-entrant: the `ended_at IS NULL` guard means a duplicate or late
 *           close hits 0 rows and never re-closes or double-adds; compute_seconds
 *           is computed once, at the first close.
 *
 * `period_start` is the first-of-month UTC of `started_at` so a month of usage
 * is one indexed scan in the read model. All calls share the caller's db/tx
 * context. instance_uptime accrual is deferred (#98-E) — this module writes only
 * kind='lease_compute'.
 */

import { and, eq, isNull, sql } from "drizzle-orm";
import { ulid } from "ulid";

import type { Database } from "../db";
import { cloudUsageIntervals, runnerLeases } from "../db/schema";

/**
 * Cap an OPEN interval's live contribution to the usage total. An orphaned
 * connected-runner lease (laptop closed, no close path ever fires) would
 * otherwise accrue unbounded and falsely report at_limit. 24h is well past any
 * legitimate burst session, so a real run is never under-counted, but a leaked
 * open row cannot inflate the percentage indefinitely.
 */
export const MAX_OPEN_INTERVAL_SECONDS = 24 * 60 * 60;

/** First of THIS month at 00:00:00 UTC — the monthly bucket key for the ledger. */
export function firstOfMonthUtc(now: Date): string {
  return new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1, 0, 0, 0, 0),
  ).toISOString();
}

/**
 * Open a lease_compute interval. Idempotent on lease_id (the partial-unique
 * index): a second open for the same lease — e.g. /ready then a redundant
 * /status ready — is a no-op. Guard the caller to the ready transition.
 */
export async function openLeaseComputeInterval(
  db: Database,
  input: { leaseId: string; runId: string; userId: string; startedAt: string },
): Promise<void> {
  await openLeaseComputeIntervalStatement(db, input);
}

/**
 * The open-interval INSERT as an un-awaited statement, so the ready-ack path
 * can fold it into a `db.batch` with the lease/run updates (Track R4 —
 * one D1 round-trip instead of three). Identical idempotency (lease_id unique
 * index + onConflictDoNothing) as the awaited form above.
 *
 * `opts.onlyIfLeaseReady` makes the INSERT conditional on the lease row being
 * `ready` with no stop request AT EXECUTION TIME (INSERT…SELECT over the lease
 * row) — the R4 race guard. This also covers a duplicate/late ready report
 * whose lease remains ready while its Run is already stopping.
 */
export function openLeaseComputeIntervalStatement(
  db: Database,
  input: { leaseId: string; runId: string; userId: string; startedAt: string },
  opts: { onlyIfLeaseReady?: boolean } = {},
) {
  const row = {
    id: ulid(),
    userId: input.userId,
    kind: "lease_compute",
    leaseId: input.leaseId,
    runId: input.runId,
    startedAt: input.startedAt,
    periodStart: firstOfMonthUtc(new Date(input.startedAt)),
  };
  if (!opts.onlyIfLeaseReady) {
    return db.insert(cloudUsageIntervals).values(row).onConflictDoNothing();
  }
  // INSERT … SELECT <constants> FROM runner_leases WHERE id=? AND status='ready'
  // — selects exactly 0 or 1 rows, so the insert happens iff the lease is
  // ready. drizzle's insert-select requires EVERY table column, in table
  // order; the nullable/defaulted ones are spelled out explicitly.
  const iso = new Date().toISOString();
  return db
    .insert(cloudUsageIntervals)
    .select(
      db
        .select({
          id: sql<string>`${row.id}`.as("id"),
          userId: sql<string>`${row.userId}`.as("user_id"),
          kind: sql<string>`${row.kind}`.as("kind"),
          leaseId: sql<string>`${row.leaseId}`.as("lease_id"),
          runId: sql<string>`${row.runId}`.as("run_id"),
          instanceId: sql<string | null>`NULL`.as("instance_id"),
          startedAt: sql<string>`${row.startedAt}`.as("started_at"),
          endedAt: sql<string | null>`NULL`.as("ended_at"),
          computeSeconds: sql<number | null>`NULL`.as("compute_seconds"),
          periodStart: sql<string>`${row.periodStart}`.as("period_start"),
          // Added with migration 0090 (P2 reporting). The insert-select spells
          // out EVERY schema column, so this must be present or drizzle emits a
          // column-count mismatch → the ready-ack 500s and the run never leaves
          // provisioning. NULL = not yet reported (reporting sweep sets it).
          reportedAt: sql<string | null>`NULL`.as("reported_at"),
          createdAt: sql<string>`${iso}`.as("created_at"),
          updatedAt: sql<string>`${iso}`.as("updated_at"),
        })
        .from(runnerLeases)
        .where(
          and(
            eq(runnerLeases.id, input.leaseId),
            eq(runnerLeases.status, "ready"),
            isNull(runnerLeases.stopRequestedAt),
          ),
        ),
    )
    .onConflictDoNothing();
}

/**
 * Close the open lease_compute interval for `leaseId`, stamping ended_at and a
 * floored compute_seconds. Re-entrant: the `ended_at IS NULL` guard means a
 * second close (clean stop AND crash, in any order) updates 0 rows, so the
 * seconds recorded by the FIRST close stand. A close with no matching open
 * interval (e.g. consent_timeout fails before ready, so no interval exists) is a
 * harmless no-op.
 */
export async function closeLeaseComputeInterval(
  db: Database,
  input: { leaseId: string; endedAt: string },
): Promise<void> {
  const rows = await db
    .select({
      id: cloudUsageIntervals.id,
      startedAt: cloudUsageIntervals.startedAt,
    })
    .from(cloudUsageIntervals)
    .where(
      and(
        eq(cloudUsageIntervals.leaseId, input.leaseId),
        isNull(cloudUsageIntervals.endedAt),
      ),
    )
    .limit(1);
  const open = rows[0];
  if (!open) return;

  const computeSeconds = computeSecondsBetween(open.startedAt, input.endedAt);
  const nowIso = new Date().toISOString();
  await db
    .update(cloudUsageIntervals)
    .set({
      endedAt: input.endedAt,
      computeSeconds,
      updatedAt: nowIso,
    })
    .where(
      and(
        eq(cloudUsageIntervals.leaseId, input.leaseId),
        isNull(cloudUsageIntervals.endedAt),
      ),
    );
}

/** Floored whole seconds between two ISO instants; never negative. */
export function computeSecondsBetween(startedAt: string, endedAt: string): number {
  const ms = new Date(endedAt).getTime() - new Date(startedAt).getTime();
  if (!Number.isFinite(ms) || ms <= 0) return 0;
  return Math.floor(ms / 1000);
}
