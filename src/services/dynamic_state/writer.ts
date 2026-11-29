/**
 * Writer fencing for Dynamic Compute state.
 *
 * The property this file exists for is not "state can be saved". It is that a
 * Run which has already lost the slot **cannot overwrite the state of the Run
 * that took it** — a sleeping App woken twice must not lose the newer writer's
 * data to the older one's late commit.
 *
 * Two things are deliberately separate:
 *
 *   authorization  the authenticated Runner holding the assigned Run
 *   fencing        a monotonic `writer_epoch`
 *
 * The epoch is NOT a credential. It travels in the launch spec, which is
 * canonicalized and digested onto a Run receipt, so a secret there would be a
 * published one. It only ever lets a commit be REFUSED.
 *
 * D1 has no interactive transaction, so every decision here is a single
 * `UPDATE … WHERE … RETURNING`. Read-then-check-then-write would be a race
 * with a wide window: two wakes of the same instance land on the same slot,
 * and both would read the same epoch before either wrote.
 */

import { and, eq, isNull, sql } from "drizzle-orm";
import { ulid } from "ulid";

import type { Database } from "../../db";
import {
  computeInstances,
  instanceStateRevisions,
  instanceStateSlots,
} from "../../db/schema";
import { isStateArtifactRef, type StateArtifactRef } from "./artifact_store";
import {
  measureAccountStorage,
  recordStorageWriteTelemetry,
  shadowQuotaDecision,
  storageQuotaPolicyForUser,
} from "../storage_quota";

export const FILESYSTEM_STATE_PROTOCOL = "ato.state.filesystem@1";

/**
 * Only a uniqueness conflict is a lost race. Absorbing every storage error as
 * one would turn an infrastructure failure into a silent success — the caller
 * would be told its slot exists, or its commit deduped, when neither happened.
 */
function isUniqueConflict(error: unknown): boolean {
  const message = String(
    (error as { cause?: { message?: string }; message?: string })?.cause
      ?.message ??
      (error as { message?: string })?.message ??
      error,
  );
  return /UNIQUE constraint failed|SQLITE_CONSTRAINT_UNIQUE|constraint failed: UNIQUE/i.test(
    message,
  );
}

export type WriterError =
  /** Another Run holds the slot. */
  | "state_writer_held"
  /** The slot's last writer could not be confirmed stopped. */
  | "state_writer_quarantined"
  /** The slot's epoch has moved on: this Run is stale. */
  | "state_writer_fenced"
  /** The head moved since this Run started; its bytes are computed from a
   *  parent that is no longer current. */
  | "state_head_moved"
  /** The account has no room for what this head would newly occupy. */
  | "state_quota_exceeded"
  /** The slot's storage mode is not the one this caller works with: a
   *  revision writer on a volume-backed slot, or the reverse. */
  | "state_storage_mode_mismatch"
  /** The instance is gone, or on its way out. */
  | "state_instance_unavailable"
  | "state_slot_not_found"
  | "state_artifact_ref_invalid"
  | "state_commit_request_conflict"
  /** A retry of a commit whose revision exists but was never published: the
   *  original CAS lost, so the bytes are an orphan and the caller must NOT be
   *  told its state was saved. */
  | "state_commit_orphaned";

export type WriterResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: WriterError };

export interface WriterGrant {
  slotId: string;
  stateKey: string;
  /** The head this Run must compute from; null for a never-written slot. */
  headRevisionId: string | null;
  /** Non-secret monotonic fence. Goes into the launch spec verbatim. */
  writerFence: number;
}

/**
 * Ensures the slot row exists. Split from acquisition so that creating a slot
 * is not itself a way to steal one: this only ever inserts, never resets an
 * existing slot's head or epoch.
 */
export async function ensureStateSlot(
  db: Database,
  input: {
    computeInstanceId: string;
    stateKey: string;
    protocol?: string;
    /** Lane protocol-of-record for a non-runner lane (e.g. the App Room). */
    laneProtocol?: string;
  },
): Promise<WriterResult<string>> {
  const [instance] = await db
    .select({ id: computeInstances.id, status: computeInstances.status })
    .from(computeInstances)
    .where(eq(computeInstances.id, input.computeInstanceId))
    .limit(1);
  if (!instance || instance.status !== "active") {
    return { ok: false, code: "state_instance_unavailable" };
  }

  const [existing] = await db
    .select({ id: instanceStateSlots.id })
    .from(instanceStateSlots)
    .where(
      and(
        eq(instanceStateSlots.computeInstanceId, input.computeInstanceId),
        eq(instanceStateSlots.stateKey, input.stateKey),
      ),
    )
    .limit(1);
  if (existing) return { ok: true, value: existing.id };

  const id = `isslot_${ulid()}`;
  try {
    await db.insert(instanceStateSlots).values({
      id,
      computeInstanceId: input.computeInstanceId,
      stateKey: input.stateKey,
      protocol: input.protocol ?? FILESYSTEM_STATE_PROTOCOL,
      laneProtocol: input.laneProtocol ?? null,
    });
    return { ok: true, value: id };
  } catch (error) {
    // Only a uniqueness conflict means somebody else created it first. Any
    // other failure is real and must not be reported as a slot the caller can
    // use.
    if (!isUniqueConflict(error)) throw error;
    const [winner] = await db
      .select({ id: instanceStateSlots.id })
      .from(instanceStateSlots)
      .where(
        and(
          eq(instanceStateSlots.computeInstanceId, input.computeInstanceId),
          eq(instanceStateSlots.stateKey, input.stateKey),
        ),
      )
      .limit(1);
    return winner
      ? { ok: true, value: winner.id }
      : { ok: false, code: "state_slot_not_found" };
  }
}

/**
 * Takes the slot for a Run, bumping the epoch.
 *
 * ONE statement. The `WHERE` admits only a free slot or the same Run asking
 * again, so two concurrent wakes of the same instance cannot both win: the
 * second finds `active_writer_run_id` already set and matches nothing.
 *
 * Re-acquisition by the SAME Run is idempotent and does NOT bump the epoch —
 * a retried wake must not invalidate the fence the first attempt already
 * handed out.
 */
export async function acquireWriter(
  db: Database,
  input: {
    computeInstanceId: string;
    stateKey: string;
    runId: string;
    /**
     * The storage mode this writer works with. Defaults to `revision`, so
     * every revision path (restore, checkpoint, working-copy launches) is
     * refused on a volume-backed slot rather than committing a revision the
     * volume would never see.
     */
    storageMode?: "revision" | "runner_volume";
  },
): Promise<WriterResult<WriterGrant>> {
  const storageMode = input.storageMode ?? "revision";
  const slot = await ensureStateSlot(db, input);
  if (!slot.ok) return slot;

  const [taken] = await writerAcquisitionStatement(db, { slotId: slot.value, runId: input.runId, storageMode });

  if (!taken) {
    // Say WHICH invariant refused it: a caller retrying a held slot is doing
    // something reasonable, a caller retrying a deleting instance is not.
    const [instance] = await db
      .select({ status: computeInstances.status })
      .from(computeInstances)
      .where(eq(computeInstances.id, input.computeInstanceId))
      .limit(1);
    if (!instance || instance.status !== "active") {
      return { ok: false, code: "state_instance_unavailable" };
    }
    const [slotRow] = await db
      .select({
        quarantinedAt: instanceStateSlots.quarantinedAt,
        storageMode: instanceStateSlots.storageMode,
      })
      .from(instanceStateSlots)
      .where(eq(instanceStateSlots.id, slot.value))
      .limit(1);
    if (slotRow?.quarantinedAt) {
      return { ok: false, code: "state_writer_quarantined" };
    }
    if (slotRow && slotRow.storageMode !== storageMode) {
      return { ok: false, code: "state_storage_mode_mismatch" };
    }
    return { ok: false, code: "state_writer_held" };
  }
  return {
    ok: true,
    value: {
      slotId: taken.slotId,
      stateKey: taken.stateKey,
      headRevisionId: taken.headRevisionId,
      writerFence: taken.writerEpoch,
    },
  };
}

/** The same writer CAS can be batched with a provider's durable reservation. */
export function writerAcquisitionStatement(
  db: Database,
  input: { slotId: string; runId: string; storageMode: "revision" | "runner_volume" },
) {
  return db
    .update(instanceStateSlots)
    .set({
      // Only a NEW writer advances the generation.
      writerEpoch: sql`CASE WHEN ${instanceStateSlots.activeWriterRunId} = ${input.runId}
                            THEN ${instanceStateSlots.writerEpoch}
                            ELSE ${instanceStateSlots.writerEpoch} + 1 END`,
      activeWriterRunId: input.runId,
      updatedAt: new Date().toISOString(),
    })
    .where(
      and(
        eq(instanceStateSlots.id, input.slotId),
        sql`(${instanceStateSlots.activeWriterRunId} IS NULL
             OR ${instanceStateSlots.activeWriterRunId} = ${input.runId})`,
        // A quarantined slot's previous writer may still be running; no one
        // takes it, including a retry of the same Run.
        isNull(instanceStateSlots.quarantinedAt),
        eq(instanceStateSlots.storageMode, input.storageMode),
        // A saved-data export reserves the capture before stopping the app.
        // Keep its filesystem head stable until capture finishes, without
        // invalidating an already-held writer's idempotent retry. An expired
        // capture claim must not permanently prevent an app from starting.
        sql`(${instanceStateSlots.activeWriterRunId} = ${input.runId}
          OR NOT EXISTS (
            SELECT 1 FROM portable_application_export_jobs e
            WHERE e.instance_id = ${instanceStateSlots.computeInstanceId}
              AND e.include_saved_data = 1 AND e.status = 'capturing'
              AND e.claim_id IS NOT NULL
              AND e.claim_expires_at > ${new Date().toISOString()}
          ))`,
        sql`NOT EXISTS (SELECT 1 FROM instance_state_volume_relocations relocation
          JOIN instance_state_volume_operations operation ON operation.id = relocation.operation_id
          WHERE operation.state_slot_id = ${instanceStateSlots.id}
            AND operation.status IN ('waiting_for_stop', 'running') AND operation.writer_run_id <> ${input.runId})`,
        // The instance must STILL be writable inside this same statement. The
        // check in `ensureStateSlot` happened earlier, and an instance can
        // move to `deleting` in between — a writer taken in that window would
        // hold a slot on an instance that is being torn down.
        sql`EXISTS (SELECT 1 FROM compute_instances
                    WHERE compute_instances.id = ${instanceStateSlots.computeInstanceId}
                      AND compute_instances.status = 'active')`,
      ),
    )
    .returning({
      slotId: instanceStateSlots.id,
      stateKey: instanceStateSlots.stateKey,
      headRevisionId: instanceStateSlots.headRevisionId,
      writerEpoch: instanceStateSlots.writerEpoch,
    });
}

export interface CommitInput {
  slotId: string;
  runId: string;
  /** The fence handed out at acquisition. */
  writerFence: number;
  /** The head the bytes were computed from. */
  expectedHeadRevisionId: string | null;
  artifactRef: StateArtifactRef;
  contentDigest: string;
  byteSize: number;
  computeSchemaId: string;
  /** Stable across retries of the same logical commit. */
  commitRequestId: string;
  /** The account's storage limit in bytes. Passed in rather than read here so
   *  the writer stays free of environment lookups. */
  quotaBytes: number;
  telemetryEnv?: import("../../bindings").Bindings;
  /**
   * The commit is a volume checkpoint taken by its own maintenance operation
   * (Step ②c). Only then may a volume-backed slot take a revision; a Run's
   * own commit onto a volume is still refused.
   */
  volumeCheckpoint?: boolean;
}

/**
 * Answers a retried commit by asking whether the ORIGINAL one was published.
 *
 * A revision row existing is not evidence that the commit succeeded: an insert
 * whose head CAS then lost leaves exactly such a row behind. Reporting that as
 * success is how a Runner comes to believe it saved state that was never
 * reachable — the failure mode this whole file exists to prevent, arriving
 * through the retry path instead of the write path.
 *
 * So the question asked is reachability: is the revision the current head, or
 * an ancestor of it? If yes the commit was applied, and a later child commit
 * does not change that. If no, it is an orphan and the caller is told so.
 *
 * Returns `null` when there is no prior revision for this request id.
 */
async function resolveCommitRetry(
  db: Database,
  input: CommitInput,
): Promise<WriterResult<{
  revisionId: string;
  headRevisionId: string;
}> | null> {
  const [existing] = await db
    .select({
      id: instanceStateRevisions.id,
      runId: instanceStateRevisions.committedByRunId,
      artifactRef: instanceStateRevisions.artifactRef,
      contentDigest: instanceStateRevisions.contentDigest,
      byteSize: instanceStateRevisions.byteSize,
      computeSchemaId: instanceStateRevisions.computeSchemaId,
    })
    .from(instanceStateRevisions)
    .where(
      and(
        eq(instanceStateRevisions.stateSlotId, input.slotId),
        eq(instanceStateRevisions.commitRequestId, input.commitRequestId),
      ),
    )
    .limit(1);
  if (!existing) return null;
  if (
    existing.runId !== input.runId ||
    existing.artifactRef !== input.artifactRef ||
    existing.contentDigest !== input.contentDigest ||
    existing.byteSize !== input.byteSize ||
    existing.computeSchemaId !== input.computeSchemaId
  ) {
    return { ok: false, code: "state_commit_request_conflict" };
  }

  const [slot] = await db
    .select({ headRevisionId: instanceStateSlots.headRevisionId })
    .from(instanceStateSlots)
    .where(eq(instanceStateSlots.id, input.slotId))
    .limit(1);
  if (!slot) return { ok: false, code: "state_slot_not_found" };

  if (
    slot.headRevisionId &&
    (await isAncestorOrHead(db, {
      slotId: input.slotId,
      candidateId: existing.id,
      headRevisionId: slot.headRevisionId,
    }))
  ) {
    return {
      ok: true,
      value: { revisionId: existing.id, headRevisionId: slot.headRevisionId },
    };
  }
  return { ok: false, code: "state_commit_orphaned" };
}

/** Whether `candidateId` is the head or reachable from it by parent links. */
async function isAncestorOrHead(
  db: Database,
  input: { slotId: string; candidateId: string; headRevisionId: string },
): Promise<boolean> {
  const rows = await db
    .select({
      id: instanceStateRevisions.id,
      parentRevisionId: instanceStateRevisions.parentRevisionId,
    })
    .from(instanceStateRevisions)
    .where(eq(instanceStateRevisions.stateSlotId, input.slotId));
  const parents = new Map(rows.map((row) => [row.id, row.parentRevisionId]));
  const seen = new Set<string>();
  let cursor: string | null = input.headRevisionId;
  while (cursor) {
    if (cursor === input.candidateId) return true;
    if (seen.has(cursor)) return false;
    seen.add(cursor);
    cursor = parents.get(cursor) ?? null;
  }
  return false;
}

/** Publish an uploaded artifact. Insert the immutable revision and advance
 * the head (releasing its writer) in one D1 batch. A lost CAS still leaves an
 * unreachable revision for garbage collection. */
export async function commitRevision(
  db: Database,
  input: CommitInput,
): Promise<WriterResult<{ revisionId: string; headRevisionId: string }>> {
  if (!isStateArtifactRef(input.artifactRef)) {
    return { ok: false, code: "state_artifact_ref_invalid" };
  }

  // A retry of the same logical commit must not create a second revision or
  // advance the head twice.
  const replayed = await resolveCommitRetry(db, input);
  if (replayed) return replayed;

  // A volume-backed slot's truth is its volume. A revision committed onto it
  // would move a head nothing reads, and look like a checkpoint it is not.
  const [mode] = await db
    .select({ storageMode: instanceStateSlots.storageMode })
    .from(instanceStateSlots)
    .where(eq(instanceStateSlots.id, input.slotId))
    .limit(1);
  const expectedMode = input.volumeCheckpoint ? "runner_volume" : "revision";
  if (mode && mode.storageMode !== expectedMode) {
    return { ok: false, code: "state_storage_mode_mismatch" };
  }

  const revisionId = `isrev_${ulid()}`;
  const telemetryOwner = input.telemetryEnv
    ? await ownerOfSlot(db, input.slotId)
    : null;
  const telemetryPolicy = telemetryOwner
    ? await storageQuotaPolicyForUser(db, telemetryOwner)
    : null;
  const telemetryBefore =
    telemetryOwner && telemetryPolicy
      ? await measureAccountStorage(db, {
          userId: telemetryOwner,
          policy: telemetryPolicy,
        })
      : null;
  const oldLogicalBytes = await currentHeadBytes(db, input.slotId);
  const insertRevision = db.insert(instanceStateRevisions).values({
    id: revisionId,
    stateSlotId: input.slotId,
    parentRevisionId: input.expectedHeadRevisionId,
    artifactRef: input.artifactRef,
    contentDigest: input.contentDigest,
    byteSize: input.byteSize,
    computeSchemaId: input.computeSchemaId,
    committedByRunId: input.runId,
    commitRequestId: input.commitRequestId,
  });
  const advanceHead = db
    .update(instanceStateSlots)
    .set({
      headRevisionId: revisionId,
      activeWriterRunId: null,
      updatedAt: new Date().toISOString(),
    })
    .where(
      and(
        eq(instanceStateSlots.id, input.slotId),
        eq(instanceStateSlots.writerEpoch, input.writerFence),
        eq(instanceStateSlots.activeWriterRunId, input.runId),
        eq(instanceStateSlots.storageMode, expectedMode),
        input.expectedHeadRevisionId === null
          ? isNull(instanceStateSlots.headRevisionId)
          : eq(instanceStateSlots.headRevisionId, input.expectedHeadRevisionId),
        // v0 observes quota but does not make it a CAS admission condition.
      ),
    )
    .returning({ headRevisionId: instanceStateSlots.headRevisionId });

  let advanced: { headRevisionId: string | null } | undefined;
  try {
    const [, updated] = await db.batch([insertRevision, advanceHead]);
    [advanced] = updated;
  } catch (error) {
    // Two callers raced the SAME request id: both passed the lookup above,
    // and the unique index refused the second. That is the ordinary
    // idempotency path, not a fault — re-read and answer from the winner.
    if (!isUniqueConflict(error)) throw error;
    const raced = await resolveCommitRetry(db, input);
    if (raced) return raced;
    return { ok: false, code: "state_commit_orphaned" };
  }

  if (!advanced) {
    // The revision row stays as an orphan rather than being deleted here:
    // deleting it would race a concurrent reader, and it is already
    // unreachable. Distinguish WHY so the caller can report honestly.
    const [current] = await db
      .select({
        writerEpoch: instanceStateSlots.writerEpoch,
        headRevisionId: instanceStateSlots.headRevisionId,
      })
      .from(instanceStateSlots)
      .where(eq(instanceStateSlots.id, input.slotId))
      .limit(1);
    if (!current) return { ok: false, code: "state_slot_not_found" };
    if (current.writerEpoch !== input.writerFence) {
      return { ok: false, code: "state_writer_fenced" };
    }
    return { ok: false, code: "state_head_moved" };
  }

  if (input.telemetryEnv && telemetryOwner && telemetryPolicy) {
    const before = telemetryBefore?.used_bytes ?? oldLogicalBytes;
    const projected = before - oldLogicalBytes + input.byteSize;
    await recordStorageWriteTelemetry({
      env: input.telemetryEnv,
      userId: telemetryOwner,
      plan: telemetryPolicy.plan,
      lane: "filesystem_state",
      oldLogicalBytes,
      newLogicalBytes: input.byteSize,
      accountUsedBeforeBytes: before,
      projectedAccountUsedBytes: projected,
      policy: telemetryPolicy,
      decision: shadowQuotaDecision(projected, telemetryPolicy),
      writeResult: "success",
    });
  }

  return {
    ok: true,
    value: {
      revisionId,
      headRevisionId: advanced.headRevisionId ?? revisionId,
    },
  };
}

/**
 * Releases the slot without committing. Fenced like a commit, so a stale Run
 * cannot release the writer a newer one now holds.
 */
export async function releaseWriter(
  db: Database,
  input: { slotId: string; runId: string; writerFence: number },
): Promise<WriterResult<null>> {
  const released = await db
    .update(instanceStateSlots)
    .set({ activeWriterRunId: null, updatedAt: new Date().toISOString() })
    .where(
      and(
        eq(instanceStateSlots.id, input.slotId),
        eq(instanceStateSlots.writerEpoch, input.writerFence),
        eq(instanceStateSlots.activeWriterRunId, input.runId),
        // An ordinary release cannot lift a quarantine: only a confirmed
        // stop (`releaseQuarantine`) or an operator can.
        isNull(instanceStateSlots.quarantinedAt),
      ),
    )
    .returning({ id: instanceStateSlots.id });

  // Idempotent: releasing twice is success, because the desired end state —
  // this Run does not hold the slot — already holds.
  if (released.length === 0) {
    const [slot] = await db
      .select({ activeWriterRunId: instanceStateSlots.activeWriterRunId })
      .from(instanceStateSlots)
      .where(eq(instanceStateSlots.id, input.slotId))
      .limit(1);
    if (!slot) return { ok: false, code: "state_slot_not_found" };
    if (slot.activeWriterRunId === input.runId) {
      return { ok: false, code: "state_writer_fenced" };
    }
  }
  return { ok: true, value: null };
}

/**
 * Keep a slot away from every future writer: `runId` at `writerFence` could
 * not be confirmed stopped. The slot stays held by that Run. Fenced, so a
 * stale Run cannot quarantine a slot a newer writer holds; idempotent.
 */
export async function quarantineWriter(
  db: Database,
  input: { slotId: string; runId: string; writerFence: number; reason: string },
): Promise<WriterResult<{ quarantined: boolean }>> {
  const now = new Date().toISOString();
  const [quarantined] = await db
    .update(instanceStateSlots)
    .set({
      quarantinedRunId: input.runId,
      quarantinedFence: input.writerFence,
      quarantinedAt: now,
      quarantineReason: input.reason.slice(0, 500),
      updatedAt: now,
    })
    .where(
      and(
        eq(instanceStateSlots.id, input.slotId),
        eq(instanceStateSlots.activeWriterRunId, input.runId),
        eq(instanceStateSlots.writerEpoch, input.writerFence),
        isNull(instanceStateSlots.quarantinedAt),
      ),
    )
    .returning({ id: instanceStateSlots.id });
  if (quarantined) return { ok: true, value: { quarantined: true } };
  const [slot] = await db
    .select({
      quarantinedRunId: instanceStateSlots.quarantinedRunId,
      quarantinedFence: instanceStateSlots.quarantinedFence,
    })
    .from(instanceStateSlots)
    .where(eq(instanceStateSlots.id, input.slotId))
    .limit(1);
  if (!slot) return { ok: false, code: "state_slot_not_found" };
  if (
    slot.quarantinedRunId === input.runId &&
    slot.quarantinedFence === input.writerFence
  ) {
    return { ok: true, value: { quarantined: true } };
  }
  // The slot moved on (another writer, or a different quarantine): this Run
  // no longer holds it, so there is nothing of its to keep away.
  return { ok: true, value: { quarantined: false } };
}

/**
 * Lift a quarantine once the stop of exactly that Run at exactly that fence
 * is confirmed, and give the slot back. Fenced on both, so a confirmation for
 * an older Run cannot free a slot quarantined for a newer one.
 */
export async function releaseQuarantine(
  db: Database,
  input: { slotId: string; runId: string; writerFence: number },
): Promise<WriterResult<{ released: boolean }>> {
  const [released] = await db
    .update(instanceStateSlots)
    .set({
      quarantinedRunId: null,
      quarantinedFence: null,
      quarantinedAt: null,
      quarantineReason: null,
      activeWriterRunId: sql`CASE WHEN ${instanceStateSlots.activeWriterRunId} = ${input.runId}
                                  THEN NULL ELSE ${instanceStateSlots.activeWriterRunId} END`,
      updatedAt: new Date().toISOString(),
    })
    .where(
      and(
        eq(instanceStateSlots.id, input.slotId),
        eq(instanceStateSlots.quarantinedRunId, input.runId),
        eq(instanceStateSlots.quarantinedFence, input.writerFence),
      ),
    )
    .returning({ id: instanceStateSlots.id });
  return { ok: true, value: { released: Boolean(released) } };
}

/** The head a Run should restore from, and its artifact. */
export async function readStateHead(
  db: Database,
  input: { computeInstanceId: string; stateKey: string },
): Promise<
  WriterResult<{
    slotId: string;
    headRevisionId: string | null;
    artifactRef: StateArtifactRef | null;
    writerEpoch: number;
  }>
> {
  const [slot] = await db
    .select()
    .from(instanceStateSlots)
    .where(
      and(
        eq(instanceStateSlots.computeInstanceId, input.computeInstanceId),
        eq(instanceStateSlots.stateKey, input.stateKey),
      ),
    )
    .limit(1);
  if (!slot) return { ok: false, code: "state_slot_not_found" };

  let artifactRef: string | null = null;
  if (slot.headRevisionId) {
    const [head] = await db
      .select({ artifactRef: instanceStateRevisions.artifactRef })
      .from(instanceStateRevisions)
      .where(eq(instanceStateRevisions.id, slot.headRevisionId))
      .limit(1);
    artifactRef = head?.artifactRef ?? null;
  }
  return {
    ok: true,
    value: {
      slotId: slot.id,
      headRevisionId: slot.headRevisionId,
      artifactRef,
      writerEpoch: slot.writerEpoch,
    },
  };
}

/**
 * Revisions no slot head points at and nothing descends from — the residue of
 * a commit whose CAS lost.
 *
 * Returned rather than deleted: an artifact may be shared by a committed
 * revision with identical bytes, so deciding what is safe to remove from the
 * store is the caller's, with the full set in front of it.
 */
export async function collectOrphanRevisions(
  db: Database,
  slotId: string,
): Promise<{ revisionId: string; artifactRef: string }[]> {
  const revisions = await db
    .select({
      id: instanceStateRevisions.id,
      artifactRef: instanceStateRevisions.artifactRef,
      parentRevisionId: instanceStateRevisions.parentRevisionId,
    })
    .from(instanceStateRevisions)
    .where(eq(instanceStateRevisions.stateSlotId, slotId));
  const [slot] = await db
    .select({ headRevisionId: instanceStateSlots.headRevisionId })
    .from(instanceStateSlots)
    .where(eq(instanceStateSlots.id, slotId))
    .limit(1);

  // Everything reachable from the head by following parents is history.
  const reachable = new Set<string>();
  const byId = new Map(revisions.map((revision) => [revision.id, revision]));
  let cursor = slot?.headRevisionId ?? null;
  while (cursor) {
    if (reachable.has(cursor)) break;
    reachable.add(cursor);
    cursor = byId.get(cursor)?.parentRevisionId ?? null;
  }
  return revisions
    .filter((revision) => !reachable.has(revision.id))
    .map((revision) => ({
      revisionId: revision.id,
      artifactRef: revision.artifactRef,
    }));
}

/** The account behind a slot. Empty when the slot is gone, which measures as
 *  zero rather than throwing on a race with deletion. */
async function ownerOfSlot(db: Database, slotId: string): Promise<string> {
  const rows = (await db.all(sql`
    SELECT ci.owner_user_id AS owner
      FROM instance_state_slots sl
      JOIN compute_instances ci ON ci.id = sl.compute_instance_id
     WHERE sl.id = ${slotId}
  `)) as unknown as Array<{ owner: string | null }>;
  return rows[0]?.owner ?? "";
}

/** What the slot's current head occupies, or zero when it has none yet. */
async function currentHeadBytes(db: Database, slotId: string): Promise<number> {
  const rows = (await db.all(sql`
    SELECT COALESCE((SELECT r.byte_size
                       FROM instance_state_revisions r
                      WHERE r.id = sl.head_revision_id), 0) AS bytes
      FROM instance_state_slots sl WHERE sl.id = ${slotId}
  `)) as unknown as Array<{ bytes: number | null }>;
  return Number(rows[0]?.bytes ?? 0);
}
