/**
 * Server-side, exactly-once run counting (review Blocker 1 on PR #318,
 * hardened after a second review pass).
 *
 * `capsules.run_count` is written ONLY by migration 0122's
 * `trg_capsule_run_events_increment` trigger, fired synchronously as part of
 * the SAME statement/transaction as the `capsule_run_events` insert (SQLite
 * trigger execution is inseparable from its triggering statement) — this
 * file never issues a manual `UPDATE capsules SET run_count = ...` at all,
 * so there is no second, separately-failable write that could leave the
 * counter permanently short of the ledger.
 *
 * Two forms:
 *   - `insertReadyEventIdempotently` — a standalone, awaited insert. Every
 *     REAL production hook (runner_leases.ts's /status and /ready,
 *     agent_rpc/mvp_jobs.ts's ackJob) uses the batch-folded forms below
 *     instead, specifically so the count can never land AFTER the ready
 *     transition has already committed on its own. Calling this one on its
 *     own, after a transition has already committed in a SEPARATE
 *     statement/batch, reopens exactly that gap (transition succeeds, this
 *     call never runs or fails, and nothing detects or repairs it) — it
 *     exists for tests and any future caller that is not itself gating a
 *     ready/succeeded transition (i.e. has no batch to fold into at all).
 *     Do not call it after an already-committed transition as a substitute
 *     for folding into that transition's own batch.
 *   - `runReadyEventInsertViaRunsLookup` / `runReadyEventInsertWithKnownCapsule`
 *     — build an UN-AWAITED insert statement for a caller to splice into its
 *     OWN `db.batch([...])`, alongside the ready/succeeded transition write
 *     it already performs, so the transition and the count either both
 *     commit or neither does (the review's second recommended fix, on top
 *     of the trigger). Prefer these for any new hook point.
 */

import { and, eq, isNotNull, sql, type SQL } from "drizzle-orm";
import { ulid } from "ulid";

import type { Database } from "../db";
import { capsuleRunEvents, runs } from "../db/schema";

const READY_EVENT_KIND = "ready";

/**
 * Insert the ready-event row (and, via the trigger, increment run_count)
 * exactly once for a given run — idempotent under redundant or concurrent
 * calls with the same run_id, since exactly one insert wins the unique-index
 * race and a re-report of an already-ready run never re-fires the caller's
 * ready transition in the first place.
 *
 * NOT atomic with any transition write of its own: this function only
 * guarantees the ledger insert itself is exactly-once, not that it happens
 * together with whatever "this run became ready" write the caller performed
 * earlier or elsewhere. A caller that IS gating a ready/succeeded transition
 * must fold `runReadyEventInsertViaRunsLookup`/`runReadyEventInsertWithKnownCapsule`
 * into that transition's own `db.batch([...])` instead — see the module
 * doc comment above.
 *
 * No-ops silently when the run has no capsule_id (un-imported source
 * runs) — there is nothing to count against.
 */
export async function insertReadyEventIdempotently(
  db: Database,
  params: { runId: string },
): Promise<void> {
  const runRows = await db
    .select({ capsuleId: runs.capsuleId })
    .from(runs)
    .where(eq(runs.id, params.runId))
    .limit(1);
  const capsuleId = runRows[0]?.capsuleId;
  if (!capsuleId) return;

  await db
    .insert(capsuleRunEvents)
    .values({
      id: ulid(),
      capsuleId,
      runId: params.runId,
      kind: READY_EVENT_KIND,
    })
    .onConflictDoNothing();
}

/**
 * Batch-friendly form for a caller that only knows `runId` (capsule_id is
 * resolved via a subquery on `runs`) — e.g. POST /v1/runner-leases/:id/status
 * and the agent-rpc ackJob path, both of which only carry a run_id, not a
 * capsule_id, at their own call site.
 *
 * `condition` must be the caller's OWN "did my write actually land" guard —
 * e.g. an EXISTS check that the lease is now `ready`, or that the job is now
 * `succeeded` — ANDed onto the `runs` lookup here. Gating on it means a
 * write that raced to terminal (the caller's own conditional statement in
 * the SAME batch was a no-op) does not insert an event either. Spread the
 * returned statement into the caller's `db.batch([...])` — do not await it
 * on its own.
 */
export function runReadyEventInsertViaRunsLookup(
  db: Database,
  params: { runId: string; condition: SQL },
) {
  const eventId = ulid();
  const nowIso = new Date().toISOString();
  return db
    .insert(capsuleRunEvents)
    .select(
      db
        .select({
          id: sql<string>`${eventId}`.as("id"),
          capsuleId: sql<string>`${runs.capsuleId}`.as("capsule_id"),
          runId: sql<string>`${params.runId}`.as("run_id"),
          kind: sql<string>`${READY_EVENT_KIND}`.as("kind"),
          createdAt: sql<string>`${nowIso}`.as("created_at"),
        })
        .from(runs)
        .where(
          and(
            eq(runs.id, params.runId),
            isNotNull(runs.capsuleId),
            params.condition,
          ),
        ),
    )
    .onConflictDoNothing();
}

/**
 * Batch-friendly form for a caller that already has `capsuleId` in scope
 * (e.g. POST /v1/runner-leases/:id/ready, which pre-fetches the full `runs`
 * row) — no subquery needed. `condition` is the caller's own "did my write
 * actually land" guard, same contract as the lookup form above.
 */
export function runReadyEventInsertWithKnownCapsule(
  db: Database,
  params: { runId: string; capsuleId: string; condition: SQL },
) {
  const eventId = ulid();
  const nowIso = new Date().toISOString();
  return db
    .insert(capsuleRunEvents)
    .select(
      db
        .select({
          id: sql<string>`${eventId}`.as("id"),
          capsuleId: sql<string>`${params.capsuleId}`.as("capsule_id"),
          runId: sql<string>`${params.runId}`.as("run_id"),
          kind: sql<string>`${READY_EVENT_KIND}`.as("kind"),
          createdAt: sql<string>`${nowIso}`.as("created_at"),
        })
        .from(runs)
        .where(and(eq(runs.id, params.runId), params.condition)),
    )
    .onConflictDoNothing();
}
