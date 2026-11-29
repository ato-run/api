/**
 * Lease-scoped state transport for a Dynamic Compute Run.
 *
 * Three endpoints, all answering to the same authorization rule: an
 * authenticated Runner, holding a lease that is assigned to it, for a Run the
 * control plane already recorded against a ComputeInstance. The scope is never
 * taken from the request — the Runner names a `state_key` inside its own
 * instance and nothing else, so a compromised Runner cannot reach another
 * tenant's state by asking differently.
 *
 * The Runner holds no R2 binding and learns no bucket name or object key. It
 * names content by digest; this resolves it.
 *
 * State artifacts share `ARTIFACT_BUCKET` with the existing content-addressed
 * artifacts, under the `state/v1/` key prefix that `stateArtifactR2Key`
 * enforces. Sharing a bucket rather than provisioning one keeps this slice
 * deployable without new infrastructure; the prefix is what keeps the two
 * apart, and a dedicated bucket with its own lifecycle policy is the right
 * eventual home.
 */
import { Hono, type Context } from "hono";
import { and, eq, notInArray, sql } from "drizzle-orm";

import type { AppEnv } from "../bindings";
import { createDb, type Database } from "../db";
import {
  computeInstanceRunStates,
  computeInstanceRuns,
  instanceStateRevisions,
  instanceStateSlots,
  instanceStateVolumeCandidates,
  instanceStateVolumes,
  runnerLeases,
  runs,
} from "../db/schema";
import {
  R2StateArtifactStore,
  isStateArtifactRef,
  stateArtifactR2Key,
  stateArtifactRef,
} from "../services/dynamic_state/artifact_store";
import {
  commitRevision,
  quarantineWriter,
  releaseWriter,
} from "../services/dynamic_state/writer";
import { settleConfirmedRunState } from "../services/dynamic_state/settlement";
import { scheduleAlwaysOnRestartForRun } from "../services/always_on";
import { detachRuntimeTcpBindings } from "../services/network_authorization";
import {
  RUNNER_RECOVERY_ERROR,
  RUNNER_RECOVERY_UNCONFIRMED_ERROR,
  recordConfirmedLeaseTeardown,
  recordConfirmedRecoveryEvidence,
  repairTerminalRunResources,
} from "../services/run_stop";
import {
  markVolumeMissing,
  markVolumeReady,
  recordVolumeUsage,
} from "../services/dynamic_state/volume";
import {
  activeVolumeOperation,
  completeVolumeOperation,
} from "../services/dynamic_state/volume_operations";
import { detachRoutesForRun } from "../services/runtime_routes/routes";
import { reconcilePortableImportForLease } from "../services/portable_attempt_lifecycle";
import { accountStorageQuotaBytes } from "../services/storage_quota";
import { registeredRetainedWorkspace } from "../services/runtime_network/retained_registration";
import { bearerToken, findRunnerByToken } from "./runners";

export const runnerLeaseStateRoutes = new Hono<AppEnv>();

/** A state artifact is a whole filesystem tree, but not an unbounded one. */
const MAX_STATE_ARTIFACT_BYTES = 64 * 1024 * 1024;

const STATE_KEY = /^[a-z][a-z0-9_]{0,63}$/;

/**
 * The grant dispatch recorded for this Run, with the starting revision's
 * content address resolved.
 *
 * Read-only by construction: there is no branch here that creates a slot or
 * moves a fence, which is what keeps a Runner from choosing its own scope.
 */
async function redeemGrant(db: Database, runId: string, stateKey: string) {
  const [row] = await db
    .select({
      stateSlotId: computeInstanceRunStates.stateSlotId,
      writerFence: computeInstanceRunStates.writerFence,
      startRevisionId: computeInstanceRunStates.startRevisionId,
      status: computeInstanceRunStates.status,
      startArtifactDigest: instanceStateRevisions.contentDigest,
      volumeRef: computeInstanceRunStates.volumeRef,
      // #1572: a migration run names a CANDIDATE volume. The grant resolves it
      // from the candidate table (one live candidate per slot) and projects the
      // Runner's three-value vocabulary; the active volume still comes from
      // instance_state_volumes.
      candidateVolumeRef: instanceStateVolumeCandidates.candidateVolumeRef,
      volumeStatus: sql<string | null>`CASE
        WHEN ${instanceStateVolumes.status} IS NOT NULL
          THEN ${instanceStateVolumes.status}
        WHEN ${instanceStateVolumeCandidates.status} = 'provisioning'
          THEN 'provisioning'
        WHEN ${instanceStateVolumeCandidates.status} IN ('ready', 'verified')
          THEN 'ready'
        WHEN ${instanceStateVolumeCandidates.status} = 'discarded'
          THEN 'missing'
        ELSE NULL END`,
    })
    .from(computeInstanceRunStates)
    .leftJoin(
      instanceStateRevisions,
      eq(instanceStateRevisions.id, computeInstanceRunStates.startRevisionId),
    )
    .leftJoin(
      instanceStateVolumes,
      eq(instanceStateVolumes.volumeRef, computeInstanceRunStates.volumeRef),
    )
    .leftJoin(
      instanceStateVolumeCandidates,
      eq(
        instanceStateVolumeCandidates.candidateVolumeRef,
        computeInstanceRunStates.volumeRef,
      ),
    )
    .where(
      and(
        eq(computeInstanceRunStates.runId, runId),
        eq(computeInstanceRunStates.stateKey, stateKey),
      ),
    )
    .limit(1);
  if (!row) return null;
  return {
    ...row,
    // Null together, never one without the other: a grant naming a revision
    // whose bytes cannot be addressed is one the Runner must not act on.
    startArtifactDigest: row.startRevisionId ? row.startArtifactDigest : null,
  };
}

async function markGrant(
  db: Database,
  runId: string,
  stateKey: string,
  status: "committed" | "released" | "aborted",
): Promise<void> {
  await db
    .update(computeInstanceRunStates)
    .set({ status, updatedAt: new Date().toISOString() })
    .where(
      and(
        eq(computeInstanceRunStates.runId, runId),
        eq(computeInstanceRunStates.stateKey, stateKey),
        // Only a grant still in force can be spent. A second commit attempt
        // must not reopen one that was already released.
        eq(computeInstanceRunStates.status, "granted"),
      ),
    );
}

/**
 * Resolve a lease into the Run scope it is allowed to act on.
 *
 * Every failure is deliberately coarse. Distinguishing "no such lease" from
 * "not your lease" would let an unauthenticated caller enumerate lease ids.
 */
async function leaseScope(c: Context<AppEnv>) {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) return { ok: false as const, status: 401 as const };
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner || runner.status === "revoked") {
    return { ok: false as const, status: 401 as const };
  }
  const leaseId = c.req.param("id") ?? "";
  const [row] = await db
    .select({ lease: runnerLeases, run: computeInstanceRuns })
    .from(runnerLeases)
    .innerJoin(
      computeInstanceRuns,
      eq(computeInstanceRuns.runId, runnerLeases.runId),
    )
    .where(
      and(
        eq(runnerLeases.id, leaseId),
        eq(runnerLeases.runnerId, runner.id),
        // The Run must be BOUND to this exact lease. Joining on run_id alone
        // would let any lease that happens to carry the Run — including one
        // issued to a different Runner, and including this one before
        // bindRunToLease succeeded — act on its state.
        eq(computeInstanceRuns.leaseId, leaseId),
      ),
    )
    .limit(1);
  if (!row) return { ok: false as const, status: 404 as const };
  // A lease that is no longer live must not still be able to write. A stopped
  // Run holding a stale connection is exactly the case writer fencing exists
  // for, and refusing here means the fence is never the only line of defence.
  if (row.lease.status === "stopped" || row.lease.status === "failed") {
    return { ok: false as const, status: 409 as const };
  }
  return { ok: true as const, db, row };
}

// ─── POST /v1/runner-leases/:id/state/writers — REDEEM the dispatch grant ───
//
// Redeem, not acquire. The slot, the fence and the starting revision were all
// decided by the control plane at dispatch; this hands them back. A `state_key`
// with no dispatched grant is refused rather than created, so a Runner cannot
// mint state namespaces inside an instance by naming them.
runnerLeaseStateRoutes.post("/:id/state/writers", async (c) => {
  const scope = await leaseScope(c);
  if (!scope.ok) return c.json({ error: "forbidden" }, scope.status);

  const body = await c.req
    .json<{ state_key?: unknown }>()
    .catch(() => ({}) as { state_key?: unknown });
  const stateKey = typeof body.state_key === "string" ? body.state_key : "";
  if (!STATE_KEY.test(stateKey)) {
    return c.json({ error: "state_key_invalid" }, 400);
  }

  const grant = await redeemGrant(scope.db, scope.row.run.runId, stateKey);
  if (!grant) return c.json({ error: "state_grant_not_found" }, 404);
  if (grant.status !== "granted") {
    // The Run already finished with this slot. Handing the grant back would
    // let a late writer resume against a fence that has since moved.
    return c.json({ error: "state_grant_spent" }, 409);
  }

  if (grant.volumeRef && !grant.volumeStatus) {
    // A grant naming a volume the control plane has no row for is not one a
    // Runner can act on safely.
    return c.json({ error: "state_volume_not_found" }, 409);
  }
  return c.json({
    writer_fence: grant.writerFence,
    // For a volume grant, the seed — present only while provisioning.
    revision_ref: grant.startRevisionId,
    artifact_digest: grant.startArtifactDigest,
    ...(grant.volumeRef
      ? {
          volume: {
            volume_ref: grant.volumeRef,
            status: grant.volumeStatus,
          },
        }
      : {}),
  });
});

// ─── POST /v1/runner-leases/:id/state/volumes/{ready,missing,usage} ─────────
//
// The resident Runner reports on the volume its OWN live grant names. The
// volume, the Runner and the fence all come from the recorded grant; the body
// only has to agree with them. A Runner cannot report on a volume it was not
// granted, and never on one resident elsewhere.
async function volumeReport(c: Context<AppEnv>) {
  const scope = await leaseScope(c);
  if (!scope.ok)
    return { ok: false as const, status: scope.status, error: "forbidden" };
  const body = await c.req
    .json<Record<string, unknown>>()
    .catch(() => ({}) as Record<string, unknown>);
  const stateKey = typeof body.state_key === "string" ? body.state_key : "";
  const fence = Number(body.writer_fence);
  const volumeRef = typeof body.volume_ref === "string" ? body.volume_ref : "";
  if (!STATE_KEY.test(stateKey)) {
    return {
      ok: false as const,
      status: 400 as const,
      error: "state_key_invalid",
    };
  }
  const grant = await redeemGrant(scope.db, scope.row.run.runId, stateKey);
  if (!grant || !grant.volumeRef) {
    return {
      ok: false as const,
      status: 404 as const,
      error: "state_grant_not_found",
    };
  }
  if (grant.volumeRef !== volumeRef) {
    return {
      ok: false as const,
      status: 409 as const,
      error: "state_volume_mismatch",
    };
  }
  if (grant.writerFence !== fence || grant.status !== "granted") {
    return {
      ok: false as const,
      status: 409 as const,
      error: "state_writer_fenced",
    };
  }
  return {
    ok: true as const,
    db: scope.db,
    runnerId: scope.row.lease.runnerId,
    volumeRef,
    candidate: Boolean(grant.candidateVolumeRef),
    body,
  };
}

// ─── POST /v1/runner-leases/:id/state/volume-operations/complete ────────────
//
// The resident Runner reports the checkpoint / restore / delete its lease
// carries. The operation, lease, Runner and Run must all match what was
// recorded; a report from an older lease or generation matches nothing.
runnerLeaseStateRoutes.post(
  "/:id/state/volume-operations/complete",
  async (c) => {
    const scope = await leaseScope(c);
    if (!scope.ok) return c.json({ error: "forbidden" }, scope.status);
    const body = await c.req
      .json<Record<string, unknown>>()
      .catch(() => ({}) as Record<string, unknown>);
    const operationId =
      typeof body.operation_id === "string" ? body.operation_id : "";
    const outcome = body.outcome;
    if (outcome !== "succeeded" && outcome !== "failed") {
      return c.json({ error: "outcome_invalid" }, 400);
    }
    const completed = await completeVolumeOperation(scope.db, {
      operationId,
      leaseId: scope.row.lease.id,
      runnerId: scope.row.lease.runnerId,
      runId: scope.row.run.runId,
      outcome,
      error:
        typeof body.error === "string" ? body.error.slice(0, 500) : undefined,
    });
    if (!completed.ok) return c.json({ error: completed.code }, 409);
    return c.json({
      operation_id: completed.value.id,
      status: completed.value.status,
    });
  },
);

runnerLeaseStateRoutes.post("/:id/state/volumes/ready", async (c) => {
  const report = await volumeReport(c);
  if (!report.ok) return c.json({ error: report.error }, report.status);
  if (report.candidate) {
    // #1572: the candidate volume the Runner just created from the snapshot
    // revision. It is not user state and is never the slot's active volume.
    await report.db
      .update(instanceStateVolumeCandidates)
      .set({ status: "ready", updatedAt: new Date().toISOString() })
      .where(
        eq(
          instanceStateVolumeCandidates.candidateVolumeRef,
          report.volumeRef,
        ),
      );
    return c.json({ status: "ready" });
  }
  const ready = await markVolumeReady(report.db, {
    volumeRef: report.volumeRef,
    runnerId: report.runnerId,
  });
  if (!ready) return c.json({ error: "state_volume_not_provisioning" }, 409);
  return c.json({ status: "ready" });
});

runnerLeaseStateRoutes.post("/:id/state/volumes/missing", async (c) => {
  const report = await volumeReport(c);
  if (!report.ok) return c.json({ error: report.error }, report.status);
  if (report.candidate) {
    await report.db
      .update(instanceStateVolumeCandidates)
      .set({ status: "discarded", updatedAt: new Date().toISOString() })
      .where(
        eq(
          instanceStateVolumeCandidates.candidateVolumeRef,
          report.volumeRef,
        ),
      );
    return c.json({ status: "missing" });
  }
  const reason =
    typeof report.body.reason === "string" && report.body.reason.trim()
      ? report.body.reason.trim()
      : "reported missing by its resident Runner";
  await markVolumeMissing(report.db, {
    volumeRef: report.volumeRef,
    runnerId: report.runnerId,
    reason,
  });
  return c.json({ status: "missing" });
});

runnerLeaseStateRoutes.post("/:id/state/volumes/usage", async (c) => {
  const report = await volumeReport(c);
  if (!report.ok) return c.json({ error: report.error }, report.status);
  if (report.candidate) {
    // Candidate volumes have no durable usage row of their own; the value is
    // bounded by capacity at creation and reported by the Run's own evidence.
    return c.json({ usage_bytes: Number(report.body.usage_bytes) || 0 });
  }
  const usage = Number(report.body.usage_bytes);
  if (!Number.isSafeInteger(usage) || usage < 0) {
    return c.json({ error: "usage_bytes_invalid" }, 400);
  }
  await recordVolumeUsage(report.db, {
    volumeRef: report.volumeRef,
    runnerId: report.runnerId,
    usageBytes: usage,
  });
  return c.json({ usage_bytes: usage });
});

// ─── POST /v1/runner-leases/:id/state/writers/release — give the slot back ──
//
// Every Runner failure path calls this. A slot left held by a Run that is gone
// is a slot no future Run can take, which turns one failure into an App that
// can never start again.
runnerLeaseStateRoutes.post("/:id/state/writers/release", async (c) => {
  const scope = await leaseScope(c);
  if (!scope.ok) return c.json({ error: "forbidden" }, scope.status);

  const body = await c.req
    .json<Record<string, unknown>>()
    .catch(() => ({}) as Record<string, unknown>);
  const stateKey = typeof body.state_key === "string" ? body.state_key : "";
  const fence = Number(body.writer_fence);
  const outcome = body.outcome === "aborted" ? "aborted" : "released";
  if (!STATE_KEY.test(stateKey)) {
    return c.json({ error: "state_key_invalid" }, 400);
  }
  if (!Number.isInteger(fence) || fence < 0) {
    return c.json({ error: "writer_fence_invalid" }, 400);
  }

  const grant = await redeemGrant(scope.db, scope.row.run.runId, stateKey);
  if (!grant) return c.json({ error: "state_grant_not_found" }, 404);
  // Releasing twice, or releasing a slot someone else has since taken, is a
  // no-op rather than an error: this runs on the Runner's failure path, and an
  // error there would replace a recoverable stuck slot with an abandoned one.
  if (grant.status === "granted" && grant.writerFence === fence) {
    await releaseWriter(scope.db, {
      slotId: grant.stateSlotId,
      runId: scope.row.run.runId,
      writerFence: fence,
    });
    await markGrant(scope.db, scope.row.run.runId, stateKey, outcome);
  }
  return c.json({ released: true, outcome });
});

// ─── POST /v1/runner-leases/:id/state/writers/quarantine ────────────────────
//
// The Runner could not confirm its workload stopped. The slot stays held by
// this Run and no new writer may take it; unlike release, this gives nothing
// back.
runnerLeaseStateRoutes.post("/:id/state/writers/quarantine", async (c) => {
  const scope = await leaseScope(c);
  if (!scope.ok) return c.json({ error: "forbidden" }, scope.status);

  const body = await c.req
    .json<Record<string, unknown>>()
    .catch(() => ({}) as Record<string, unknown>);
  const stateKey = typeof body.state_key === "string" ? body.state_key : "";
  const fence = Number(body.writer_fence);
  const reason =
    typeof body.reason === "string" && body.reason.trim()
      ? body.reason.trim().slice(0, 500)
      : "stop unconfirmed";
  if (!STATE_KEY.test(stateKey)) {
    return c.json({ error: "state_key_invalid" }, 400);
  }
  if (!Number.isInteger(fence) || fence < 0) {
    return c.json({ error: "writer_fence_invalid" }, 400);
  }
  const grant = await redeemGrant(scope.db, scope.row.run.runId, stateKey);
  if (!grant) return c.json({ error: "state_grant_not_found" }, 404);
  if (grant.writerFence !== fence) {
    return c.json({ error: "state_writer_fenced" }, 409);
  }
  const quarantined = await quarantineWriter(scope.db, {
    slotId: grant.stateSlotId,
    runId: scope.row.run.runId,
    writerFence: fence,
    reason,
  });
  if (!quarantined.ok) return c.json({ error: quarantined.code }, 409);
  await scope.db
    .update(computeInstanceRunStates)
    .set({
      // Spent: a Run whose stop is unconfirmed must never commit. The slot
      // carries the quarantine itself.
      status: "aborted",
      reclaimedAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    })
    .where(
      and(
        eq(computeInstanceRunStates.runId, scope.row.run.runId),
        eq(computeInstanceRunStates.stateKey, stateKey),
        eq(computeInstanceRunStates.status, "granted"),
      ),
    );
  return c.json({ quarantined: quarantined.value.quarantined });
});

// ─── POST /v1/runner-leases/:id/recovery — what a restarted Runner found ────
//
// Answered for a lease in ANY status: recovery happens after the Runner died,
// when its lease has long expired. The Runner must own the lease. `stopped`
// means every workload of the lease is confirmed stopped: the Run's slots are
// given back (fenced) and the lease ends. `unconfirmed` quarantines them.
// Nothing here starts or adopts a Run; a new Run comes from a new lease.
const LEASE_TERMINAL_STATUSES = ["stopped", "failed", "expired", "revoked"];

runnerLeaseStateRoutes.post("/:id/recovery", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) return c.json({ error: "forbidden" }, 401);
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner || runner.status === "revoked") {
    return c.json({ error: "forbidden" }, 401);
  }
  const leaseId = c.req.param("id") ?? "";
  const [lease] = await db
    .select()
    .from(runnerLeases)
    .where(
      and(eq(runnerLeases.id, leaseId), eq(runnerLeases.runnerId, runner.id)),
    )
    .limit(1);
  // Unknown, or another Runner's: indistinguishable on purpose.
  if (!lease) return c.json({ error: "not_found" }, 404);

  const body = await c.req
    .json<Record<string, unknown>>()
    .catch(() => ({}) as Record<string, unknown>);
  const outcome = body.outcome;
  if (outcome !== "stopped" && outcome !== "unconfirmed") {
    return c.json({ error: "recovery_outcome_invalid" }, 400);
  }
  const reportedRunId = typeof body.run_id === "string" ? body.run_id : null;
  if (reportedRunId !== null && lease.runId !== reportedRunId) {
    return c.json({ error: "recovery_run_mismatch" }, 409);
  }

  // Only grants of the Run BOUND to this lease. A Run merely carried by the
  // lease row, but bound elsewhere, is not this lease's to settle.
  const grants = await db
    .select({
      runId: computeInstanceRunStates.runId,
      stateKey: computeInstanceRunStates.stateKey,
      stateSlotId: computeInstanceRunStates.stateSlotId,
      writerFence: computeInstanceRunStates.writerFence,
      status: computeInstanceRunStates.status,
    })
    .from(computeInstanceRunStates)
    .innerJoin(
      computeInstanceRuns,
      eq(computeInstanceRuns.runId, computeInstanceRunStates.runId),
    )
    .where(
      and(
        eq(computeInstanceRuns.leaseId, leaseId),
        eq(computeInstanceRunStates.runId, lease.runId),
      ),
    );

  const now = new Date().toISOString();
  let settled = 0;
  const confirmed = outcome === "stopped";
  if (!confirmed) {
    for (const grant of grants) {
      // A committed or released grant already gave its slot back.
      if (grant.status !== "granted" && grant.status !== "aborted") continue;
      const quarantined = await quarantineWriter(db, {
        slotId: grant.stateSlotId,
        runId: grant.runId,
        writerFence: grant.writerFence,
        reason: "Runner recovery could not confirm the stop",
      });
      if (quarantined.ok && quarantined.value.quarantined) settled += 1;
      await db
        .update(computeInstanceRunStates)
        .set({ status: "aborted", reclaimedAt: now, updatedAt: now })
        .where(
          and(
            eq(computeInstanceRunStates.runId, grant.runId),
            eq(computeInstanceRunStates.stateKey, grant.stateKey),
            eq(computeInstanceRunStates.status, "granted"),
          ),
        );
    }
  } else {
    ({ settled } = await settleConfirmedRunState(db, {
      leaseId,
      runId: lease.runId,
      now: new Date(now),
    }));
    await recordConfirmedLeaseTeardown(db, {
      leaseId, runId: lease.runId, stoppedAt: now,
    });
    // The workload is confirmed gone, so its fixed sockets are free for the
    // next Run. An unconfirmed stop keeps them, like its quarantined writer.
    await detachRuntimeTcpBindings(db, lease.runId);
  }

  // Neither result permits the old route to remain advertised as ready. A
  // confirmed stop releases its writer; an unconfirmed stop keeps the writer
  // quarantined, but both end this lease so clients cannot be sent to a dead
  // endpoint forever. A later confirmed report is still accepted and can lift
  // the quarantine without reviving the terminal lease.
  //
  // The Run and the lease record the SAME error: a confirmed stop is only
  // recognised from byte-identical evidence on both rows. An unconfirmed
  // recovery has its own code, which never counts as a stop.
  const recoveryError = confirmed
    ? RUNNER_RECOVERY_ERROR
    : RUNNER_RECOVERY_UNCONFIRMED_ERROR;
  await db.batch([
    db
      .update(runs)
      .set({ status: "failed", errorJson: recoveryError, updatedAt: now })
      .where(
        and(
          eq(runs.id, lease.runId),
          notInArray(runs.status, ["failed", "stopped", "cancelled"]),
        ),
      ),
    // After the Run write, so a Run that had already failed for its own
    // reason keeps that reason and a confirmed stop repeats it on the lease.
    db
      .update(runnerLeases)
      .set({
        status: "failed",
        errorJson: confirmed
          ? sql`COALESCE((SELECT ended.error_json FROM runs ended
              WHERE ended.id = ${lease.runId} AND ended.status = 'failed'), ${recoveryError})`
          : recoveryError,
        lastStatusAt: now,
        updatedAt: now,
      })
      .where(
        and(
          eq(runnerLeases.id, leaseId),
          notInArray(runnerLeases.status, [...LEASE_TERMINAL_STATUSES]),
        ),
      ),
  ]);
  // A lease that was already terminal: an earlier unconfirmed recovery, or a
  // pair written before the lease recorded the recovery error.
  if (confirmed) {
    await recordConfirmedRecoveryEvidence(db, { leaseId, runId: lease.runId });
  }
  // The workload is gone, so its meter and guest proxy binding end with it.
  // Without this a Run recovered while ready keeps an open usage interval and
  // never counts as stopped.
  const cleanupComplete =
    !confirmed ||
    (await repairTerminalRunResources(db, {
      runId: lease.runId,
      leaseId,
      endedAt: now,
    }));
  await detachRoutesForRun(db, lease.runId);
  // A resident Instance must leave "running" once its Run is gone, or no sweep
  // ever relaunches it after a host restart. A confirmed stop is not an app
  // failure; an unconfirmed one backs off while its writer stays quarantined.
  await scheduleAlwaysOnRestartForRun(db, {
    runId: lease.runId,
    failureCode: confirmed ? "runner_recovery" : "runner_recovery_unconfirmed",
    countFailure: !confirmed,
    now: new Date(now),
  });
  console.log(
    `RUNNER_RECOVERY ${JSON.stringify({
      runner_id: runner.id,
      lease_id: leaseId,
      run_id: lease.runId,
      outcome,
      settled,
      incarnation:
        typeof body.incarnation === "string"
          ? body.incarnation.slice(0, 128)
          : null,
    })}`,
  );
  // If this lease carried a pending portable verification, that attempt can
  // never reach a verdict now — reconcile it before answering.
  try {
    await reconcilePortableImportForLease(c.env.DB, leaseId);
  } catch (error) {
    console.warn(
      `[portable-attempt] reconcile after recovery report failed lease_id=${leaseId}:`,
      error instanceof Error ? error.message : String(error),
    );
  }
  if (!cleanupComplete) {
    // Retryable: the same report is idempotent.
    return c.json(
      { error: "terminal_cleanup_pending", lease_id: leaseId, retryable: true },
      503,
    );
  }
  return c.json({ outcome, settled });
});

// ─── GET /v1/runner-leases/:id/state/artifacts/:digest — resolve content ────
//
// Authorized from the DATABASE, not from R2. Existing in the bucket is not
// permission to read: every artifact of every tenant lives there, so serving
// on existence alone would make a digest a bearer token for someone else's
// state.
runnerLeaseStateRoutes.get("/:id/state/artifacts/:digest", async (c) => {
  const scope = await leaseScope(c);
  if (!scope.ok) return c.json({ error: "forbidden" }, scope.status);

  const digest = c.req.param("digest") ?? "";
  if (!isStateArtifactRef(digest)) {
    return c.json({ error: "state_artifact_ref_invalid" }, 400);
  }

  if (scope.row.run.launchSpecDigest?.startsWith("volume-operation:")) {
    const relocation = await scope.db.$client.prepare(`SELECT revision.content_digest
      FROM instance_state_volume_relocations relocation
      JOIN instance_state_volume_operations operation ON operation.id = relocation.operation_id
      JOIN instance_state_revisions revision ON revision.id = operation.target_revision_id
      WHERE operation.lease_id = ?1 AND operation.writer_run_id = ?2 AND operation.runner_id = ?3`
    ).bind(scope.row.lease.id, scope.row.run.runId, scope.row.lease.runnerId).first<{ content_digest: string }>();
    if (relocation && (!scope.row.lease.claimedAt || relocation.content_digest !== digest)) {
      return c.json({ error: "not_found" }, 404);
    }
  }

  // The digest must name a revision of a slot belonging to THIS Run's
  // ComputeInstance. Knowing another instance's digest gets you nothing.
  const [reachable] = await scope.db
    .select({ id: instanceStateRevisions.id })
    .from(instanceStateRevisions)
    .innerJoin(
      instanceStateSlots,
      eq(instanceStateSlots.id, instanceStateRevisions.stateSlotId),
    )
    .where(
      and(
        eq(instanceStateRevisions.contentDigest, digest),
        eq(
          instanceStateSlots.computeInstanceId,
          scope.row.run.computeInstanceId,
        ),
      ),
    )
    .limit(1);
  // Same 404 as a digest that does not exist: telling the two apart would turn
  // this endpoint into an oracle for which artifacts other tenants hold.
  if (!reachable) return c.json({ error: "not_found" }, 404);

  const store = new R2StateArtifactStore(c.env.ARTIFACT_BUCKET);
  const bytes = await store.get(digest);
  if (!bytes) return c.json({ error: "not_found" }, 404);

  return new Response(bytes, {
    headers: {
      "content-type": "application/octet-stream",
      // Private user state. The content is immutable, but immutability is not
      // a reason to let a shared cache hold one tenant's database where
      // another tenant's request might reach it.
      "cache-control": "private, no-store",
    },
  });
});

// ─── GET /v1/runner-leases/:id/workspace/:ref — materialize the workspace ───
//
// Authorized by COMPARISON, not by existence: the Runner asks for a content
// address, and it is served only if it is the one this Run was dispatched
// with. Serving any artifact whose digest a caller could guess or observe
// would make the store readable by anyone holding any lease.
runnerLeaseStateRoutes.get("/:id/workspace/:ref", async (c) => {
  const scope = await leaseScope(c);
  if (!scope.ok) return c.json({ error: "forbidden" }, scope.status);

  const reference = c.req.param("ref") ?? "";
  if (!isStateArtifactRef(reference)) {
    return c.json({ error: "workspace_ref_invalid" }, 400);
  }
  if (scope.row.run.workspaceRef !== reference) {
    return c.json({ error: "not_found" }, 404);
  }

  // STREAMED, not buffered. A Worker has ~128 MB of memory and a process
  // workspace carrying an interpreter and a dependency tree is larger — reading
  // it into an array returned 500 against real staging, from a Run whose
  // dispatch was otherwise correct.
  const registered = await registeredRetainedWorkspace(
    createDb(c.env.DB),
    scope.row.run.computeSchemaId,
    reference,
  );
  const object = await c.env.ARTIFACT_BUCKET.get(
    registered ?? stateArtifactR2Key(reference),
  );
  if (!object) return c.json({ error: "not_found" }, 404);

  return new Response(object.body, {
    headers: {
      "content-type": "application/octet-stream",
      "content-length": String(object.size),
      // A workspace is not user state, but it is not public either: it is one
      // tenant's code. Same treatment.
      "cache-control": "private, no-store",
    },
  });
});

// ─── POST /v1/runner-leases/:id/state/revisions — commit ─────────────────────
runnerLeaseStateRoutes.post("/:id/state/revisions", async (c) => {
  const scope = await leaseScope(c);
  if (!scope.ok) return c.json({ error: "forbidden" }, scope.status);

  const stateKey = c.req.header("x-ato-state-key") ?? "";
  const fence = Number(c.req.header("x-ato-writer-fence"));
  const commitRequestId = c.req.header("x-ato-commit-request-id") ?? "";
  const claimedDigest = c.req.header("x-ato-artifact-digest") ?? "";
  const parentHeader = c.req.header("x-ato-parent-revision-ref") ?? "";
  const parentRevisionId = parentHeader === "" ? null : parentHeader;

  if (!STATE_KEY.test(stateKey)) {
    return c.json({ error: "state_key_invalid" }, 400);
  }
  if (!Number.isInteger(fence) || fence < 0) {
    return c.json({ error: "writer_fence_invalid" }, 400);
  }
  if (commitRequestId.length < 8 || commitRequestId.length > 128) {
    return c.json({ error: "commit_request_id_invalid" }, 400);
  }

  const grant = await redeemGrant(scope.db, scope.row.run.runId, stateKey);
  if (!grant) return c.json({ error: "state_grant_not_found" }, 404);
  if (grant.status !== "granted") {
    return c.json({ error: "state_grant_spent" }, 409);
  }
  // The fence is compared against what DISPATCH recorded, never re-acquired.
  // Re-acquiring here would let a Run that lost the slot silently take it back
  // at commit time, which is the exact data loss the fence exists to prevent.
  if (grant.writerFence !== fence) {
    return c.json({ error: "writer_fence_stale" }, 409);
  }
  if ((grant.startRevisionId ?? null) !== parentRevisionId) {
    // The Run is committing from a revision that is not the one it was given.
    return c.json({ error: "state_parent_revision_mismatch" }, 409);
  }

  const body = new Uint8Array(await c.req.arrayBuffer());
  if (body.byteLength > MAX_STATE_ARTIFACT_BYTES) {
    return c.json({ error: "state_artifact_too_large" }, 413);
  }

  // Recompute rather than trust. The header says what the Runner believes it
  // sent; the bytes say what actually arrived, and a revision addressed by a
  // digest that is not its content is a revision that can never be restored.
  const digest = await stateArtifactRef(body);
  if (claimedDigest !== "" && claimedDigest !== digest) {
    return c.json({ error: "state_artifact_digest_mismatch" }, 400);
  }

  // Upload BEFORE the head can move: a head must never point at bytes that do
  // not exist, and an orphan artifact is recoverable while a dangling head is
  // not.
  const store = new R2StateArtifactStore(c.env.ARTIFACT_BUCKET);
  const stored = await store.put(body);

  // A volume slot takes a revision only from its own running checkpoint.
  const checkpoint = await activeVolumeOperation(scope.db, grant.stateSlotId);
  const volumeCheckpoint =
    checkpoint?.kind === "checkpoint" &&
    checkpoint.status === "running" &&
    checkpoint.writerRunId === scope.row.run.runId;
  const committed = await commitRevision(scope.db, {
    volumeCheckpoint,
    slotId: grant.stateSlotId,
    runId: scope.row.run.runId,
    writerFence: fence,
    quotaBytes: accountStorageQuotaBytes(c.env),
    telemetryEnv: c.env,
    expectedHeadRevisionId: parentRevisionId,
    artifactRef: stored.ref,
    contentDigest: digest,
    byteSize: body.byteLength,
    computeSchemaId: scope.row.run.computeSchemaId,
    commitRequestId,
  });
  if (!committed.ok) return c.json({ error: committed.code }, 409);

  // The Run is done with the slot either way. Committing and then holding it
  // would make a successful Run indistinguishable from a crashed one.
  await releaseWriter(scope.db, {
    slotId: grant.stateSlotId,
    runId: scope.row.run.runId,
    writerFence: fence,
  });
  await markGrant(scope.db, scope.row.run.runId, stateKey, "committed");

  return c.json({
    revision_ref: committed.value.revisionId,
    head_revision_ref: committed.value.headRevisionId,
    artifact_digest: digest,
  });
});
