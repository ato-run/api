/**
 * Shared run-stop teardown, route-neutral (ato-api#434 review): the SAME
 * two-phase stop used by POST /v1/runs/:id/stop, the anonymous
 * POST /v1/preview-runs/:id/stop, and (via #434's canonical launch teardown)
 * the /v1/launches stop/cancel facades. Extracted verbatim from routes/runs.ts
 * so no route imports another route for it.
 */

import {
  and,
  asc,
  eq,
  exists,
  inArray,
  isNotNull,
  isNull,
  notInArray,
  or,
  sql,
} from "drizzle-orm";

import { createDb } from "../db";
import type { Bindings } from "../bindings";
import { platformPorts } from "../core/platform_ports";
import {
  appProxyBindings,
  cloudUsageIntervals,
  computeInstanceRuns,
  portableApplicationImports,
  runnerLeases,
  runs,
  runtimeRoutes,
} from "../db/schema";
import { revokeAiRunGrants } from "./ai_gateway";
import { closeLeaseComputeInterval } from "./lease_compute_intervals";
import { revokeAppProxyBindingForRun } from "../app_proxy";
import {
  isActivityCompositionMemberRun,
  isActivityControlPlaneRunPlacement,
} from "./run_placement";
import { detachRoutesForRun } from "./runtime_routes/routes";
import { settleConfirmedRunState } from "./dynamic_state/settlement";
import { accountStorageQuotaBytes } from "./storage_quota";

const FORCE_STOP_ERROR = JSON.stringify({
  code: "force_stopped_by_owner",
  message:
    "The owner force-stopped this run before the runner confirmed teardown.",
});

/** Recorded on BOTH the Run and its lease when a restarted Runner confirmed
 * that every workload of the lease is gone: byte-identical evidence on both
 * rows is what `runResourcesReleasedPredicate` accepts as a confirmed stop. */
export const RUNNER_RECOVERY_ERROR = JSON.stringify({
  code: "runner_recovery",
  message: "Runner restarted and confirmed the previous workload stopped.",
});

/** A recovery that could NOT confirm the stop. Its own code, excluded by
 * `runResourcesReleasedPredicate`: the workload may still be running. */
export const RUNNER_RECOVERY_UNCONFIRMED_ERROR = JSON.stringify({
  code: "runner_recovery_unconfirmed",
  message:
    "Runner restarted but could not confirm the previous workload stopped.",
});

/**
 * Make a Run/lease pair that Runner recovery ended carry the evidence its
 * CONFIRMED stop is owed. Two shapes only, both requiring `stopped_at`, which
 * is written solely from a Runner's confirmed teardown:
 * - an unconfirmed recovery that a later report confirmed;
 * - a pair written before the lease recorded the recovery error at all (the
 *   Run says `runner_recovery`, the lease has no error).
 * Any other pair is left untouched. Idempotent; returns whether rows changed.
 */
export async function recordConfirmedRecoveryEvidence(
  db: ReturnType<typeof createDb>,
  input: { leaseId: string; runId: string },
): Promise<boolean> {
  const runCode = sql`CASE WHEN json_valid(${runs.errorJson}) THEN json_extract(${runs.errorJson}, '$.code') END`;
  const leaseCode = sql`CASE WHEN json_valid(${runnerLeases.errorJson}) THEN json_extract(${runnerLeases.errorJson}, '$.code') END`;
  // The lease side of a pair this function may complete.
  const leaseOwed = and(
    eq(runnerLeases.id, input.leaseId),
    eq(runnerLeases.runId, input.runId),
    eq(runnerLeases.status, "failed"),
    isNotNull(runnerLeases.stoppedAt),
    or(
      isNull(runnerLeases.errorJson),
      sql`${leaseCode} = 'runner_recovery_unconfirmed'`,
    ),
  );
  const runEndedByRecovery = and(
    eq(runs.id, input.runId),
    eq(runs.status, "failed"),
    sql`${runCode} IN ('runner_recovery', 'runner_recovery_unconfirmed')`,
  );
  const [, changed] = await db.batch([
    // The Run first, while the lease still shows what it is owed.
    db
      .update(runs)
      .set({ errorJson: RUNNER_RECOVERY_ERROR })
      .where(
        and(
          runEndedByRecovery,
          exists(db.select({ one: sql`1` }).from(runnerLeases).where(leaseOwed)),
        ),
      ),
    db
      .update(runnerLeases)
      .set({
        errorJson: RUNNER_RECOVERY_ERROR,
        lastStatusAt: sql`COALESCE(${runnerLeases.lastStatusAt}, ${runnerLeases.stoppedAt})`,
      })
      .where(
        and(
          leaseOwed,
          exists(
            db
              .select({ one: sql`1` })
              .from(runs)
              .where(
                and(
                  eq(runs.id, input.runId),
                  eq(runs.status, "failed"),
                  eq(runs.errorJson, RUNNER_RECOVERY_ERROR),
                ),
              ),
          ),
        ),
      )
      .returning({ id: runnerLeases.id }),
  ]);
  return changed.length > 0;
}

/** Maximum time a graceful stop may wait for runner teardown evidence. */
export const STOP_ACK_TTL_MS = 30 * 60 * 1000;

/** Called only after the assigned Runner confirms physical teardown. Keep
 * terminal failure/cancellation evidence while recording the independent stop
 * acknowledgement used by managed capacity and safe resource reclamation. */
export async function recordConfirmedLeaseTeardown(
  db: ReturnType<typeof createDb>,
  input: { leaseId: string; runId: string; stoppedAt: string },
): Promise<void> {
  await db.update(runnerLeases).set({ stoppedAt: input.stoppedAt }).where(and(
    eq(runnerLeases.id, input.leaseId),
    eq(runnerLeases.runId, input.runId),
    isNull(runnerLeases.stoppedAt),
  ));
}

const NON_TERMINAL_LEASE_STATUSES = [
  "claimed",
  "preparing",
  "needs_consent",
  "running",
  "ready",
] as const;

const CANCELLABLE_LEASE_STATUSES = [
  "pending",
  ...NON_TERMINAL_LEASE_STATUSES,
] as const;

const ACTIVE_LEASE_STATUSES = [
  "claimed",
  "preparing",
  "running",
  "ready",
] as const;

export const TERMINAL_RUN_STATUSES = [
  "stopped",
  "cancelled",
  "failed",
] as const;

export const STOP_ACK_TIMEOUT_ERROR = JSON.stringify({
  code: "stop_ack_timeout",
  message:
    "Stop was requested but the runner never confirmed teardown. The run was closed without teardown evidence.",
});

export class TerminalResourceCleanupError extends Error {
  constructor(readonly runId: string) {
    super("terminal_resource_cleanup_pending");
    this.name = "TerminalResourceCleanupError";
  }
}

/** Repair the two resources that must not outlive a terminal Run. Both writes
 * are idempotent. A false result is deliberately observable by the caller:
 * terminal state without resource cleanup is not a completed stop workflow. */
export async function repairTerminalRunResources(
  db: ReturnType<typeof createDb>,
  input: { runId: string; leaseId: string | null; endedAt: string },
): Promise<boolean> {
  try {
    if (input.leaseId) {
      await closeLeaseComputeInterval(db, {
        leaseId: input.leaseId,
        endedAt: input.endedAt,
      });
    }
    await revokeAppProxyBindingForRun(db, input.runId, "stopped");
    return true;
  } catch {
    return false;
  }
}

function terminalErrorCode(errorJson: string | null): string | null {
  if (!errorJson) return null;
  try {
    const parsed = JSON.parse(errorJson) as { code?: unknown };
    return typeof parsed.code === "string" ? parsed.code : null;
  } catch {
    return null;
  }
}

/** Read-only confirmation of teardown, shared by instance/public Try clients.
 * Terminal DB words from force-stop or timeout are not Runner teardown ACKs.
 * All leases must have ended and metering/proxy cleanup must have committed.
 */
/** SQL form of the same teardown authority, for atomic admission reservations.
 * Expressions are fixed SQL from callers, never request-supplied identifiers.
 */
export async function runResourcesReleasedPredicate(
  runId: string,
  leaseId: string,
): Promise<string> {
  const releasedCase = await platformPorts().platformPlacement.releasedCase(
    runId,
    leaseId,
    runnerReleaseEvidence(leaseId),
  );
  return releasedPredicate(runId, releasedCase);
}

/** The same predicate for an installation that has no platform placement: the
 * Runner's own release evidence and nothing else. Synchronous, for the
 * self-hosted host commands that build one statement inside a transaction. */
export function runnerResourcesReleasedPredicate(
  runId: string,
  leaseId: string,
): string {
  return releasedPredicate(runId, runnerReleaseEvidence(leaseId));
}

function runnerReleaseEvidence(leaseId: string): string {
  const code =
    "CASE WHEN json_valid(released_run.error_json) THEN json_extract(released_run.error_json, '$.code') END";
  // The ordinary Runner-release evidence is core's own. A platform placement
  // adds its evidence through the port; where no platform placement exists
  // (a self-hosted installation) this is exactly the fallback branch.
  const runnerEvidence = `(${leaseId} IS NULL OR EXISTS (
        SELECT 1 FROM runner_leases expected_lease WHERE expected_lease.run_id = released_run.id AND expected_lease.id = ${leaseId}))
      AND ((NOT EXISTS (SELECT 1 FROM runner_leases any_lease WHERE any_lease.run_id = released_run.id)
        AND released_run.status = 'cancelled' AND released_run.error_json IS NULL)
        OR (EXISTS (SELECT 1 FROM runner_leases any_lease WHERE any_lease.run_id = released_run.id)
          AND NOT EXISTS (SELECT 1 FROM runner_leases released_lease
            WHERE released_lease.run_id = released_run.id AND NOT COALESCE((
              (released_run.status = 'stopped' AND released_lease.status = 'stopped' AND released_lease.stopped_at IS NOT NULL)
              OR (released_run.status = 'cancelled' AND released_lease.status = 'cancelled'
                AND released_run.error_json IS NULL AND released_lease.error_json IS NULL AND released_lease.claimed_at IS NULL)
              OR (released_run.status IN ('failed','cancelled') AND released_run.status = released_lease.status
                AND released_lease.last_status_at IS NOT NULL
                AND released_run.error_json = released_lease.error_json
                AND typeof(${code}) = 'text'
                AND ${code} NOT IN ('stop_ack_timeout','force_stopped_by_owner','stop_cleanup_incomplete','runner_recovery_unconfirmed'))
            ), 0))))`;
  return runnerEvidence;
}

function releasedPredicate(runId: string, releasedCase: string): string {
  return `EXISTS (
    SELECT 1 FROM runs released_run WHERE released_run.id = ${runId}
      AND ${releasedCase}
      AND NOT EXISTS (SELECT 1 FROM cloud_usage_intervals released_usage
        WHERE released_usage.run_id = released_run.id AND released_usage.ended_at IS NULL)
      AND NOT EXISTS (SELECT 1 FROM app_proxy_bindings released_binding
        WHERE released_binding.run_id = released_run.id AND released_binding.state IN ('pending','active'))
  )`;
}

export type RunStopOptions = { force: boolean; leaseId?: string; platformFetcher?: Fetcher; env?: Bindings };

export async function runResourcesReleased(
  db: ReturnType<typeof createDb>,
  runId: string,
  leaseId: string | null,
): Promise<boolean> {
  const result = await db.get<{ released: number }>(sql`
    WITH requested AS (SELECT ${runId} AS run_id, ${leaseId} AS lease_id)
    SELECT ${sql.raw(await runResourcesReleasedPredicate("requested.run_id", "requested.lease_id"))} AS released
    FROM requested
  `);
  return result?.released === 1;
}

/**
 * Re-enter resource cleanup from an internally consistent terminal Run/Lease
 * pair. The pair itself is the durable receipt:
 * - clean stopped/stopped uses stopped_at;
 * - partial-stop failed/failed uses last_status_at despite its intentionally
 *   different lease/run detail payloads;
 * - canonical runner failure requires byte-identical error_json on both rows;
 * - timeout and force-cancel retain their service-owned exact evidence.
 *
 * Returns false for a mismatched/unsupported terminal pair. Cleanup failure
 * throws so HTTP callers remain 5xx and cron work remains retryable.
 */
export async function repairExactTerminalStop(
  db: ReturnType<typeof createDb>,
  runId: string,
  leaseId: string | null,
): Promise<boolean> {
  const [runRow] = await db
    .select({
      runStatus: runs.status,
      runErrorJson: runs.errorJson,
      runUpdatedAt: runs.updatedAt,
    })
    .from(runs)
    .where(eq(runs.id, runId))
    .limit(1);
  if (!runRow) return false;
  // A run may carry more than one lease row. An unordered LIMIT 1 join would
  // make the repair target — and therefore which compute interval gets closed
  // — nondeterministic, so read the lease explicitly: the caller's lease when
  // it named one, otherwise the run's first lease by (monotonic ULID) id.
  const leaseRows = await db
    .select({
      leaseId: runnerLeases.id,
      leaseStatus: runnerLeases.status,
      leaseErrorJson: runnerLeases.errorJson,
      leaseLastStatusAt: runnerLeases.lastStatusAt,
      leaseStoppedAt: runnerLeases.stoppedAt,
      leaseUpdatedAt: runnerLeases.updatedAt,
    })
    .from(runnerLeases)
    .where(
      and(
        eq(runnerLeases.runId, runId),
        ...(leaseId ? [eq(runnerLeases.id, leaseId)] : []),
      ),
    )
    .orderBy(asc(runnerLeases.id));
  const leaseRow = leaseRows[0] ?? null;
  // A named lease that does not belong to this run is not evidence of anything.
  // Repairing on it would skip closeLeaseComputeInterval and still report
  // cleanup complete while the run's real lease keeps an open interval.
  if (leaseId !== null && leaseRow === null) return false;
  // `leaseId === null` alone does not mean "this run never had a lease": the
  // caller may simply not have read one. Only a run with no lease row at all
  // may take a leaseless repair shape, otherwise a force-cancel whose lease was
  // absent from the caller's page would report cleanup complete with the meter
  // still open.
  const runHasNoLease = leaseRow === null;
  const state = {
    ...runRow,
    leaseStatus: leaseRow?.leaseStatus ?? null,
    leaseErrorJson: leaseRow?.leaseErrorJson ?? null,
    leaseLastStatusAt: leaseRow?.leaseLastStatusAt ?? null,
    leaseStoppedAt: leaseRow?.leaseStoppedAt ?? null,
    leaseUpdatedAt: leaseRow?.leaseUpdatedAt ?? null,
  };
  const repairLeaseId = leaseRow?.leaseId ?? null;
  const cleanStopped =
    state.runStatus === "stopped" &&
    state.leaseStatus === "stopped" &&
    state.leaseStoppedAt != null;
  const partialStopFailure =
    state.runStatus === "failed" &&
    state.leaseStatus === "failed" &&
    state.leaseLastStatusAt != null &&
    terminalErrorCode(state.runErrorJson) === "stop_cleanup_incomplete" &&
    terminalErrorCode(state.leaseErrorJson) === "stop_cleanup_incomplete";
  // A run and its lease that landed the SAME terminal word carrying byte
  // identical evidence is a canonical receipt whichever word it is. Pinning
  // this to "failed" was arbitrary: a symmetric cancelled pair with matching
  // evidence is just as much a receipt, and leaving it unrecognized meant its
  // resources were never repaired.
  const canonicalRunnerTerminal =
    state.runStatus === state.leaseStatus &&
    (TERMINAL_RUN_STATUSES as readonly string[]).includes(state.runStatus) &&
    state.leaseLastStatusAt != null &&
    state.runErrorJson != null &&
    state.runErrorJson === state.leaseErrorJson;
  const exactTimeout =
    state.runStatus === "failed" &&
    state.runErrorJson === STOP_ACK_TIMEOUT_ERROR &&
    state.leaseStatus === "failed" &&
    state.leaseErrorJson === STOP_ACK_TIMEOUT_ERROR &&
    state.leaseLastStatusAt != null;
  const exactForceCancel =
    state.runStatus === "cancelled" &&
    state.runErrorJson === FORCE_STOP_ERROR &&
    (runHasNoLease ||
      (state.leaseStatus === "cancelled" &&
        state.leaseErrorJson === FORCE_STOP_ERROR &&
        state.leaseLastStatusAt != null));
  // Owner/lifecycle cancellation of a run whose lease was never active is also
  // a canonical receipt, even though it carries no error evidence: it is the
  // exact pair the two-phase stop writes for a pending/needs_consent lease. It
  // owes no meter close (intervals open at ready only) but it DOES owe the
  // guest app-proxy binding minted at dispatch, so it must reach the same
  // repair boundary rather than being read as "nothing to clean up".
  const ownerCancellation =
    state.runStatus === "cancelled" &&
    state.runErrorJson == null &&
    (runHasNoLease ||
      (state.leaseStatus === "cancelled" && state.leaseErrorJson == null));
  if (
    !cleanStopped &&
    !partialStopFailure &&
    !canonicalRunnerTerminal &&
    !exactTimeout &&
    !exactForceCancel &&
    !ownerCancellation
  ) {
    return false;
  }

  const cleanupComplete = await repairTerminalRunResources(db, {
    runId,
    leaseId: repairLeaseId,
    // Preserve the original terminal instant across response-loss retries.
    endedAt:
      (cleanStopped ? state.leaseStoppedAt : state.leaseLastStatusAt) ??
      state.leaseUpdatedAt ??
      state.runUpdatedAt ??
      new Date().toISOString(),
  });
  if (!cleanupComplete) throw new TerminalResourceCleanupError(runId);
  return true;
}

/**
 * Finalize a graceful stop that exceeded its acknowledgement deadline.
 *
 * Lease + Run transition in one D1 batch and the Run write is conditional on
 * this lease carrying the timeout evidence. Therefore a racing `/stopped` or
 * another terminal report wins without being overwritten. Meter/proxy cleanup
 * is idempotent and must complete before this workflow is acknowledged.
 */
export async function finalizeStaleStop(
  db: ReturnType<typeof createDb>,
  run: { id: string; status: string },
  lease: { id: string; status: string; stopRequestedAt: string | null } | null,
  now = new Date(),
): Promise<boolean> {
  if (
    (TERMINAL_RUN_STATUSES as readonly string[]).includes(run.status) &&
    (await repairExactTerminalStop(db, run.id, lease?.id ?? null))
  ) {
    return true;
  }
  if (run.status !== "stopping" || !lease?.stopRequestedAt) return false;
  if (
    !(NON_TERMINAL_LEASE_STATUSES as readonly string[]).includes(lease.status)
  ) {
    return false;
  }
  const requestedAt = Date.parse(lease.stopRequestedAt);
  if (
    !Number.isFinite(requestedAt) ||
    now.getTime() - requestedAt <= STOP_ACK_TTL_MS
  ) {
    return false;
  }

  const nowIso = now.toISOString();
  const runIsStillStopping = exists(
    db
      .select({ one: sql`1` })
      .from(runs)
      .where(and(eq(runs.id, run.id), eq(runs.status, "stopping"))),
  );
  const leaseHasTimeoutEvidence = exists(
    db
      .select({ one: sql`1` })
      .from(runnerLeases)
      .where(
        and(
          eq(runnerLeases.id, lease.id),
          eq(runnerLeases.runId, run.id),
          eq(runnerLeases.status, "failed"),
          eq(runnerLeases.errorJson, STOP_ACK_TIMEOUT_ERROR),
        ),
      ),
  );
  await db.batch([
    db
      .update(runnerLeases)
      .set({
        status: "failed",
        lastStatusAt: nowIso,
        errorJson: STOP_ACK_TIMEOUT_ERROR,
        updatedAt: nowIso,
      })
      .where(
        and(
          eq(runnerLeases.id, lease.id),
          eq(runnerLeases.runId, run.id),
          inArray(runnerLeases.status, [...NON_TERMINAL_LEASE_STATUSES]),
          runIsStillStopping,
        ),
      ),
    db
      .update(runs)
      .set({
        status: "failed",
        errorJson: STOP_ACK_TIMEOUT_ERROR,
        updatedAt: nowIso,
      })
      .where(
        and(
          eq(runs.id, run.id),
          eq(runs.status, "stopping"),
          leaseHasTimeoutEvidence,
        ),
      ),
  ]);

  // The runner may have committed a different terminal receipt after our
  // initial read but before this timeout CAS. The timeout writes correctly
  // lose in that case, but terminal state alone is not enough: the winner's
  // post-commit meter/proxy cleanup may also have failed. Always re-enter the
  // fresh exact receipt before deciding which transition won.
  const repairedTerminal = await repairExactTerminalStop(db, run.id, lease.id);

  const [state] = await db
    .select({
      runStatus: runs.status,
      runErrorJson: runs.errorJson,
      leaseStatus: runnerLeases.status,
      leaseErrorJson: runnerLeases.errorJson,
      leaseLastStatusAt: runnerLeases.lastStatusAt,
    })
    .from(runs)
    .innerJoin(
      runnerLeases,
      and(eq(runnerLeases.id, lease.id), eq(runnerLeases.runId, runs.id)),
    )
    .where(eq(runs.id, run.id))
    .limit(1);
  const finalized =
    state?.runStatus === "failed" &&
    state.runErrorJson === STOP_ACK_TIMEOUT_ERROR &&
    state.leaseStatus === "failed" &&
    state.leaseErrorJson === STOP_ACK_TIMEOUT_ERROR;
  if (!finalized) return false;
  return repairedTerminal;
}

/** Immediately cancel an active run + its lease at the owner's request, without
 *  waiting for the runner's teardown ack. Used by the `force` stop path to
 *  un-stick a run the runner is no longer acking (runner gone / no /stopped),
 *  instead of waiting out STOP_ACK_TTL_MS.
 *
 *  Mirrors `finalizeStaleStop`'s terminal writes but lands on `cancelled` (a
 *  deliberate owner action) rather than the TTL's `failed` (no teardown
 *  evidence). The lease CAS and its evidence-conditioned Run write share one
 *  D1 batch, so a racing runner terminal report cannot be overwritten. Durable
 *  force evidence is also the receipt used to retry idempotent meter/proxy
 *  cleanup after a post-commit interruption.
 */
export async function forceCancelRunAndLease(
  db: ReturnType<typeof createDb>,
  run: { id: string },
  lease: { id: string } | null,
): Promise<boolean> {
  const nowIso = new Date().toISOString();
  const runIsCancellable = exists(
    db
      .select({ one: sql`1` })
      .from(runs)
      .where(
        and(
          eq(runs.id, run.id),
          notInArray(runs.status, [...TERMINAL_RUN_STATUSES]),
        ),
      ),
  );
  if (lease) {
    const leaseHasForceCancelEvidence = exists(
      db
        .select({ one: sql`1` })
        .from(runnerLeases)
        .where(
          and(
            eq(runnerLeases.id, lease.id),
            eq(runnerLeases.runId, run.id),
            eq(runnerLeases.status, "cancelled"),
            eq(runnerLeases.errorJson, FORCE_STOP_ERROR),
          ),
        ),
    );
    await db.batch([
      db
        .update(runnerLeases)
        .set({
          status: "cancelled",
          stopRequestedAt: sql`COALESCE(${runnerLeases.stopRequestedAt}, ${nowIso})`,
          lastStatusAt: nowIso,
          errorJson: FORCE_STOP_ERROR,
          updatedAt: nowIso,
        })
        .where(
          and(
            eq(runnerLeases.id, lease.id),
            eq(runnerLeases.runId, run.id),
            inArray(runnerLeases.status, [...CANCELLABLE_LEASE_STATUSES]),
            runIsCancellable,
          ),
        ),
      db
        .update(runs)
        .set({
          status: "cancelled",
          errorJson: FORCE_STOP_ERROR,
          updatedAt: nowIso,
        })
        .where(
          and(
            eq(runs.id, run.id),
            notInArray(runs.status, [...TERMINAL_RUN_STATUSES]),
            leaseHasForceCancelEvidence,
          ),
        ),
    ]);
  } else {
    await db.batch([
      db
        .update(runs)
        .set({
          status: "cancelled",
          errorJson: FORCE_STOP_ERROR,
          updatedAt: nowIso,
        })
        .where(
          and(
            eq(runs.id, run.id),
            notInArray(runs.status, [...TERMINAL_RUN_STATUSES]),
          ),
        ),
    ]);
  }

  // A runner terminal transition can win between the caller's read and this
  // force CAS. Its status/evidence is preserved by the CAS guards; now also
  // honor that winning receipt as a mandatory cleanup retry signal.
  const repairedTerminal = await repairExactTerminalStop(
    db,
    run.id,
    lease?.id ?? null,
  );

  const [state] = await db
    .select({
      runStatus: runs.status,
      runErrorJson: runs.errorJson,
      leaseStatus: runnerLeases.status,
      leaseErrorJson: runnerLeases.errorJson,
    })
    .from(runs)
    .leftJoin(
      runnerLeases,
      and(
        eq(runnerLeases.runId, runs.id),
        ...(lease ? [eq(runnerLeases.id, lease.id)] : []),
      ),
    )
    .where(eq(runs.id, run.id))
    .limit(1);
  const cancelled =
    state?.runStatus === "cancelled" &&
    state.runErrorJson === FORCE_STOP_ERROR &&
    (!lease ||
      (state.leaseStatus === "cancelled" &&
        state.leaseErrorJson === FORCE_STOP_ERROR));
  if (!cancelled) return false;
  return repairedTerminal;
}

export async function currentRunStopResult(
  db: ReturnType<typeof createDb>,
  runId: string,
  fallbackStatus: string,
  forced = false,
): Promise<Record<string, unknown>> {
  const [current] = await db
    .select({ status: runs.status })
    .from(runs)
    .where(eq(runs.id, runId))
    .limit(1);
  const status = current?.status ?? fallbackStatus;
  return {
    ok: true,
    id: runId,
    status,
    stopping: status === "stopping",
    ...(forced && status === "cancelled" ? { forced: true } : {}),
  };
}

async function performRunStopCore(
  db: ReturnType<typeof createDb>,
  run: { id: string; status: string; placement?: string },
  opts: RunStopOptions,
): Promise<Record<string, unknown>> {
  const nowIso = new Date().toISOString();
  // P3b: revoke any AI-keyless grant for this run as soon as a stop is requested,
  // so the per-run gateway key stops authorizing immediately (idempotent + best
  // effort — a revoke failure must never mask the stop; the grant's 6h expiry is
  // the backstop). Covers the owner stop and the anon-preview stop (shared).
  await revokeAiRunGrants(db, run.id).catch(() => {});
  // The platform's own trial placement stops its own Run; a self-hosted
  // installation answers null and the ordinary Runner path below answers.
  const trialStop = await platformPorts().anonymousTrial.stopRun(db, run, {
    force: opts.force,
    leaseId: opts.leaseId,
    now: nowIso,
    env: opts.env,
    platformFetcher: opts.platformFetcher,
  });
  if (trialStop) return trialStop;
  // Compute the platform operates itself (its own Sandbox placement) is never
  // a placement a self-hosted installation produces, so its stop is a no-op
  // there and the ordinary Runner path below answers.
  const platformStop = await platformPorts().platformPlacement.stopRun(db, run, {
    force: opts.force,
    leaseId: opts.leaseId,
    now: nowIso,
    env: opts.env,
  });
  if (platformStop) return platformStop;
  const terminal =
    run.status === "stopped" ||
    run.status === "cancelled" ||
    run.status === "failed";
  // Find the dispatch lease (external-runner runs only).
  const leaseRows = await db
    .select()
    .from(runnerLeases)
    .where(
      and(
        eq(runnerLeases.runId, run.id),
        opts.leaseId ? eq(runnerLeases.id, opts.leaseId) : undefined,
      ),
    )
    .orderBy(asc(runnerLeases.id))
    .limit(1);
  const lease = leaseRows[0] ?? null;
  if (opts.leaseId && !lease) throw new Error("run_lease_not_found");

  if (terminal) {
    // A response may have been interrupted after durable timeout/force evidence
    // but before resource teardown. Exact evidence is the re-entry receipt.
    await repairExactTerminalStop(db, run.id, lease?.id ?? null);
    return { ok: true, id: run.id, status: run.status, stopping: false };
  }

  // Repeated graceful stop / Activity cleanup is also the durable stale-stop
  // reconciler. This keeps the 30-minute backstop effective even when no one
  // polls GET /runs after requesting teardown.
  if (!opts.force && (await finalizeStaleStop(db, run, lease))) {
    return { ok: true, id: run.id, status: "failed", stopping: false };
  }

  // Force-stop: cancel a still-active run NOW, without waiting for the runner's
  // teardown ack. Targets a run that is mid-stop (stopping) or serving
  // (ready/running) — the cases that can otherwise hang until the STOP_ACK_TTL
  // backstop. Anything else (queued/no live lease) falls through to the graceful
  // path, which already cancels it immediately anyway.
  if (opts.force && ["stopping", "ready", "running"].includes(run.status)) {
    await forceCancelRunAndLease(db, run, lease);
    return currentRunStopResult(db, run.id, run.status, true);
  }

  // Unclaimed / no lease -> cancel immediately; nothing is running remotely.
  // "ready" counts as active because the workload + proxy are serving.
  const leaseIsActive =
    lease !== null &&
    ["claimed", "preparing", "running", "ready"].includes(lease.status);

  if (!leaseIsActive) {
    if (
      lease &&
      (TERMINAL_RUN_STATUSES as readonly string[]).includes(lease.status)
    ) {
      // The lease already carries a terminal receipt while the Run does not —
      // e.g. a consent failure that wrote the two rows in separate statements
      // and was interrupted between them. Neither the pending-cancel batch
      // below nor the stale-stop backstop can move such a pair, so the Run
      // would stay "active" forever. Mirror the lease's own terminal word (and
      // its evidence) onto the Run, guarded on the lease still holding it, so
      // the result is a canonical pair the repair boundary recognizes.
      await db.batch([
        db
          .update(runs)
          .set({
            status: lease.status,
            errorJson: lease.errorJson,
            updatedAt: nowIso,
          })
          .where(
            and(
              eq(runs.id, run.id),
              notInArray(runs.status, [...TERMINAL_RUN_STATUSES]),
              exists(
                db
                  .select({ one: sql`1` })
                  .from(runnerLeases)
                  .where(
                    and(
                      eq(runnerLeases.id, lease.id),
                      eq(runnerLeases.runId, run.id),
                      eq(runnerLeases.status, lease.status),
                    ),
                  ),
              ),
            ),
          ),
      ]);
      await repairExactTerminalStop(db, run.id, lease.id);
      return currentRunStopResult(db, run.id, run.status);
    }
    if (lease) {
      // A needs_consent lease lands here (it is not "active"): cancelling it
      // clears any pending consent so /control and the owner DTO both stop
      // surfacing it. The API only drops its own pending-decision state — it
      // never touches the runner's host-local ledger.
      const stopRequestedAt = lease.stopRequestedAt ?? nowIso;
      const runIsCancellable = exists(
        db
          .select({ one: sql`1` })
          .from(runs)
          .where(
            and(
              eq(runs.id, run.id),
              notInArray(runs.status, [...TERMINAL_RUN_STATUSES]),
            ),
          ),
      );
      const leaseHasCancellationEvidence = exists(
        db
          .select({ one: sql`1` })
          .from(runnerLeases)
          .where(
            and(
              eq(runnerLeases.id, lease.id),
              eq(runnerLeases.runId, run.id),
              eq(runnerLeases.status, "cancelled"),
              eq(runnerLeases.stopRequestedAt, stopRequestedAt),
            ),
          ),
      );
      await db.batch([
        db
          .update(runnerLeases)
          .set({
            status: "cancelled",
            stopRequestedAt: sql`COALESCE(${runnerLeases.stopRequestedAt}, ${nowIso})`,
            updatedAt: nowIso,
            consentStatus: null,
          })
          .where(
            and(
              eq(runnerLeases.id, lease.id),
              eq(runnerLeases.runId, run.id),
              inArray(runnerLeases.status, ["pending", "needs_consent"]),
              runIsCancellable,
            ),
          ),
        db
          .update(runs)
          .set({ status: "cancelled", updatedAt: nowIso })
          .where(
            and(
              eq(runs.id, run.id),
              notInArray(runs.status, [...TERMINAL_RUN_STATUSES]),
              leaseHasCancellationEvidence,
            ),
          ),
      ]);
    } else {
      await db.batch([
        db
          .update(runs)
          .set({ status: "cancelled", updatedAt: nowIso })
          .where(
            and(
              eq(runs.id, run.id),
              notInArray(runs.status, [...TERMINAL_RUN_STATUSES]),
            ),
          ),
      ]);
    }

    // A pending lease may have been claimed after our read but before the
    // cancellation CAS. Its claim batch then wins atomically, so re-read the
    // pair and re-apply this same stop intent through the active two-phase path
    // instead of returning a still-running provisioning Run.
    const [fresh] = await db
      .select({
        runStatus: runs.status,
        runPlacement: runs.placement,
        leaseId: runnerLeases.id,
        leaseStatus: runnerLeases.status,
      })
      .from(runs)
      .leftJoin(
        runnerLeases,
        and(
          eq(runnerLeases.runId, runs.id),
          opts.leaseId ? eq(runnerLeases.id, opts.leaseId) : undefined,
        ),
      )
      .where(eq(runs.id, run.id))
      .orderBy(asc(runnerLeases.id))
      .limit(1);
    if (
      fresh &&
      TERMINAL_RUN_STATUSES.includes(
        fresh.runStatus as (typeof TERMINAL_RUN_STATUSES)[number],
      )
    ) {
      // A claim may have advanced the pending lease and then committed a
      // runner terminal receipt before our cancellation CAS. Re-enter that
      // receipt before acknowledging the stop; cleanup failure must propagate.
      await repairExactTerminalStop(db, run.id, fresh.leaseId ?? null);
    }
    if (
      fresh &&
      !TERMINAL_RUN_STATUSES.includes(
        fresh.runStatus as (typeof TERMINAL_RUN_STATUSES)[number],
      ) &&
      fresh.leaseStatus != null &&
      ACTIVE_LEASE_STATUSES.includes(
        fresh.leaseStatus as (typeof ACTIVE_LEASE_STATUSES)[number],
      )
    ) {
      return performRunStopCore(
        db,
        {
          id: run.id,
          status: fresh.runStatus,
          placement: fresh.runPlacement,
        },
        opts,
      );
    }
    return currentRunStopResult(db, run.id, run.status);
  }

  // Active: request stop and wait for the runner to ack.
  const stopRequestedAt = lease!.stopRequestedAt ?? nowIso;
  const runIsStoppable = exists(
    db
      .select({ one: sql`1` })
      .from(runs)
      .where(
        and(
          eq(runs.id, run.id),
          notInArray(runs.status, [...TERMINAL_RUN_STATUSES]),
        ),
      ),
  );
  const leaseHasStopRequestEvidence = exists(
    db
      .select({ one: sql`1` })
      .from(runnerLeases)
      .where(
        and(
          eq(runnerLeases.id, lease!.id),
          eq(runnerLeases.runId, run.id),
          inArray(runnerLeases.status, [...ACTIVE_LEASE_STATUSES]),
          eq(runnerLeases.stopRequestedAt, stopRequestedAt),
        ),
      ),
  );
  await db.batch([
    db
      .update(runnerLeases)
      .set({
        // The first request starts the stale-stop backstop. Repeated graceful
        // stops are idempotent and must not slide that deadline indefinitely.
        stopRequestedAt: sql`COALESCE(${runnerLeases.stopRequestedAt}, ${nowIso})`,
        updatedAt: nowIso,
      })
      .where(
        and(
          eq(runnerLeases.id, lease!.id),
          eq(runnerLeases.runId, run.id),
          inArray(runnerLeases.status, [...ACTIVE_LEASE_STATUSES]),
          runIsStoppable,
        ),
      ),
    db
      .update(runs)
      .set({ status: "stopping", updatedAt: nowIso })
      .where(
        and(
          eq(runs.id, run.id),
          notInArray(runs.status, [...TERMINAL_RUN_STATUSES]),
          leaseHasStopRequestEvidence,
        ),
      ),
  ]);
  // The stop-request batch is CAS-safe, but a runner terminal report may win
  // after the initial read. A fresh exact-receipt read makes resource cleanup
  // part of this stop acknowledgement even when our writes were both no-ops.
  await repairExactTerminalStop(db, run.id, lease!.id);
  return currentRunStopResult(db, run.id, run.status);
}

/** Generic owner/control-token teardown. Activity-owned Runs are fenced. */
export async function assertGenericRunStopAllowed(
  db: ReturnType<typeof createDb>,
  run: { id: string; placement?: string },
): Promise<string | undefined> {
  const placement =
    run.placement ??
    (
      await db
        .select({ placement: runs.placement })
        .from(runs)
        .where(eq(runs.id, run.id))
        .limit(1)
    )[0]?.placement;
  if (
    (placement && isActivityControlPlaneRunPlacement(placement)) ||
    (await isActivityCompositionMemberRun(db, run.id))
  ) {
    throw new Error("activity_run_generic_control_forbidden");
  }
  return placement;
}

export async function performRunStop(
  db: ReturnType<typeof createDb>,
  run: { id: string; status: string; placement?: string },
  opts: RunStopOptions,
): Promise<Record<string, unknown>> {
  const placement = await assertGenericRunStopAllowed(db, run);
  return performRunStopCore(db, { ...run, placement }, opts);
}

/**
 * Moderation takedown teardown. A takedown must be able to stop ANY run of a
 * removed Capsule — including Activity control-plane and composition-member
 * runs, which the generic surface deliberately fences — so it takes the same
 * evidence-guarded CAS + terminal repair boundary as every other stop rather
 * than writing unguarded terminal rows of its own. It is not a generic Run
 * control surface: callers reach it only from the moderation service.
 */
export async function performModerationRunStop(
  db: ReturnType<typeof createDb>,
  run: { id: string; status: string; placement?: string },
  opts: RunStopOptions,
): Promise<Record<string, unknown>> {
  return performRunStopCore(db, run, opts);
}

/**
 * Explicit Activity lifecycle bypass. It only accepts a composition member,
 * so callers cannot use it as a second generic Run-control surface.
 */
export async function performActivityLifecycleRunStop(
  db: ReturnType<typeof createDb>,
  run: { id: string; status: string; placement?: string },
  opts: { force: boolean; leaseId?: string },
): Promise<Record<string, unknown>> {
  if (!(await isActivityCompositionMemberRun(db, run.id))) {
    throw new Error("activity_member_run_required");
  }
  return performRunStopCore(db, run, opts);
}
