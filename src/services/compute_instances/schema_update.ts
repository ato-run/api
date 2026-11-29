/**
 * P4.5 — Schema Update.
 *
 * The golden invariant:
 *
 *     ComputeSchema S1 + InstanceState D1
 *       -> update ->
 *     ComputeSchema S2 + the SAME logical InstanceState
 *
 * What a person sees is "Update available / [Update]", then new UI at the same
 * URL with their data still there.
 *
 * ## Why this is not a pointer swap
 *
 *     UPDATE compute_instances SET current_schema_id = ...
 *
 * has no answer for the Run still writing state under the old schema, no
 * record of what the state was before, and no way back. It works until the
 * first update that fails halfway, and then the App is on a new schema with a
 * state that was captured mid-write.
 *
 * ## The sequence, and why it is this order
 *
 *   1. claim the update            single-flight; two updates racing on one
 *                                  pointer could not say what a checkpoint
 *                                  meant
 *   2. quiesce the current Run     draining first, so no NEW request is handed
 *                                  to a process about to be sealed
 *   3. the seal happens            P3's stop: subtree zero, THEN pack, THEN
 *                                  CAS the head, THEN release the fence
 *   4. checkpoint                  read the sealed head — this is the "same
 *                                  logical state", recorded rather than
 *                                  assumed
 *   5. advance the schema          compare-and-set from S1, never a blind write
 *   6. wake on the new schema      by the ordinary cold-request path; an update
 *                                  does not get a private way to start a Run
 *
 * A failure at any step rolls the pointer back to S1 and leaves the state at
 * its checkpoint. The App is exactly where it was.
 *
 * ## Failure domain
 *
 * Kept separate from wake/sleep on purpose. An update that also had to own
 * starting the new Run would make every wake bug an update bug; instead it
 * advances the pointer and lets the next request wake normally.
 */

import { and, eq, lt, sql } from "drizzle-orm";
import { ulid } from "ulid";

import { platformPorts } from "../../core/platform_ports";
import type { createDb } from "../../db";
import {
  computeInstances,
  computeSchemaKinds,
  computeSchemaProcessRealizations,
  computeSchemas,
  computes,
  instanceSchemaUpdates,
  instanceStateSlots,
} from "../../db/schema";
import {
  findInstanceEndpoint,
  resolveReadyRoute,
} from "../runtime_routes/routes";
import { sleepRoute } from "../runtime_routes/sleep";
import { checkProcessRunnable } from "../process_approvals/approvals";

type Database = ReturnType<typeof createDb>;

/** An update whose driver died must not leave the App un-updatable forever. */
export const UPDATE_DEADLINE_MS = 120_000;

export interface UpdateDeps {
  /** Injectable so a test does not wait in real time. */
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  quiesceWaitMs?: number;
}

export type UpdateFailure = {
  ok: false;
  error:
    | "published_version_changed"
    | "instance_not_found"
    | "instance_schema_changed"
    | "state_volume_backed_checkpoint_unavailable"
    | "target_schema_not_found"
    | "target_schema_belongs_to_another_compute"
    | "state_contract_incompatible"
    | "process_application_not_approved"
    | "already_on_target_schema"
    | "update_already_in_flight"
    | "quiesce_failed"
    | "quiesce_timeout"
    | "schema_advance_lost_race";
  detail?: unknown;
};

export type UpdateSuccess = {
  ok: true;
  update_id: string;
  from_schema_id: string;
  to_schema_id: string;
  checkpoint: {
    state_key: string | null;
    revision_id: string | null;
    writer_epoch: number | null;
  };
};

export type UpdateResult = UpdateSuccess | UpdateFailure;

/** Retire in-flight updates past their deadline, converging on the pointer.
 *
 * The update row is an audit record, not the truth: `compute_instances` is.
 * A crash between the CAS advance and `status=succeeded` leaves
 * `instance=to / row=in_flight`. The reconciler reads the pointer:
 *
 *   current == to   -> the advance happened: succeeded
 *   current == from -> the advance never happened: failed
 *   otherwise       -> a later update moved on: failed/superseded
 */
export async function reapExpiredUpdates(
  db: Database,
  instanceId: string,
): Promise<number> {
  const [instance] = await db
    .select({ currentSchemaId: computeInstances.currentSchemaId })
    .from(computeInstances)
    .where(eq(computeInstances.id, instanceId))
    .limit(1);
  const rows = await db
    .select()
    .from(instanceSchemaUpdates)
    .where(
      and(
        eq(instanceSchemaUpdates.computeInstanceId, instanceId),
        eq(instanceSchemaUpdates.status, "in_flight"),
        lt(instanceSchemaUpdates.deadlineAt, sql`(datetime('now'))`),
      ),
    );
  let reaped = 0;
  for (const row of rows) {
    let failureCode = "update_deadline_exceeded";
    let status: "succeeded" | "failed" = "failed";
    if (instance && row.toSchemaId === instance.currentSchemaId) {
      status = "succeeded";
    } else if (
      instance &&
      row.toSchemaId !== instance.currentSchemaId &&
      row.fromSchemaId !== instance.currentSchemaId
    ) {
      failureCode = "superseded";
    }
    if (status === "succeeded") {
      await db
        .update(instanceSchemaUpdates)
        .set({ status, updatedAt: sql`(datetime('now'))` })
        .where(
          and(
            eq(instanceSchemaUpdates.id, row.id),
            eq(instanceSchemaUpdates.status, "in_flight"),
          ),
        );
    } else {
      await db
        .update(instanceSchemaUpdates)
        .set({
          status,
          failureCode,
          updatedAt: sql`(datetime('now'))`,
        })
        .where(
          and(
            eq(instanceSchemaUpdates.id, row.id),
            eq(instanceSchemaUpdates.status, "in_flight"),
          ),
        );
    }
    reaped += 1;
  }
  return reaped;
}

export type SchemaKind = "static_web" | "process";

export async function schemaKindOf(
  db: Database,
  schemaId: string,
): Promise<SchemaKind> {
  const [row] = await db
    .select({ kind: computeSchemaKinds.kind })
    .from(computeSchemaKinds)
    .where(eq(computeSchemaKinds.computeSchemaId, schemaId))
    .limit(1);
  // Schemas minted before kinds existed (authoring/upsert path) are static.
  if (!row) return "static_web";
  return row.kind === "process" ? "process" : "static_web";
}

type SlotDecl = {
  state_key: string;
  mount_target: string;
  access: string;
  protocol: string;
};

function normalizeSlots(raw: string): SlotDecl[] | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return null;
    const slots = parsed as SlotDecl[];
    return [...slots]
      .map((s) => ({
        state_key: s.state_key,
        mount_target: s.mount_target,
        access: s.access,
        protocol: s.protocol,
      }))
      .sort((a, b) => (a.state_key < b.state_key ? -1 : 1));
  } catch {
    return null;
  }
}

async function stateSlotsOf(
  db: Database,
  schemaId: string,
): Promise<SlotDecl[] | null> {
  const [row] = await db
    .select({ stateSlotsJson: computeSchemaProcessRealizations.stateSlotsJson })
    .from(computeSchemaProcessRealizations)
    .where(eq(computeSchemaProcessRealizations.computeSchemaId, schemaId))
    .limit(1);
  if (!row) return [];
  return normalizeSlots(row.stateSlotsJson);
}

/**
 * v0 state-contract compatibility, deliberately conservative.
 *
 *   static:  static_web -> static_web only
 *   process: process -> process with byte-identical slot contract
 *
 * Rename / add / delete / protocol / mount / access changes are all rejected.
 * The helper is isolated so later rules can widen it additively without
 * touching the update sequence.
 */
export async function stateContractCompatible(
  db: Database,
  fromSchemaId: string,
  toSchemaId: string,
): Promise<{ compatible: boolean; reason?: string }> {
  const [fromKind, toKind] = await Promise.all([
    schemaKindOf(db, fromSchemaId),
    schemaKindOf(db, toSchemaId),
  ]);
  if (fromKind !== toKind) {
    return { compatible: false, reason: `kind ${fromKind} -> ${toKind}` };
  }
  if (fromKind === "static_web") return { compatible: true };
  const [fromSlots, toSlots] = await Promise.all([
    stateSlotsOf(db, fromSchemaId),
    stateSlotsOf(db, toSchemaId),
  ]);
  if (!fromSlots || !toSlots) {
    return { compatible: false, reason: "unreadable state slots" };
  }
  if (JSON.stringify(fromSlots) !== JSON.stringify(toSlots)) {
    return { compatible: false, reason: "state slots differ" };
  }
  return { compatible: true };
}

/**
 * Move an instance to a new schema, keeping its state.
 *
 * The owner check is here rather than assumed from the caller: an update is a
 * destructive-adjacent operation on somebody's data, and a function that
 * trusted its caller would be a different security property depending on who
 * called it.
 */
/**
 * Whether a schema could start if an instance adopted it: a Static schema
 * always; a process schema while its App is approved. Never per version.
 */
export async function targetRunnable(
  db: Database,
  schemaId: string,
): Promise<
  { ok: true } | { ok: false; error: "process_application_not_approved" }
> {
  const runnable = await checkProcessRunnable(db, schemaId);
  return runnable.ok || runnable.error !== "process_application_not_approved"
    ? { ok: true }
    : { ok: false, error: "process_application_not_approved" };
}

export async function updateInstanceSchema(
  db: Database,
  input: {
    instanceId: string;
    ownerUserId: string;
    toSchemaId: string;
    /**
     * The version the caller believes this instance is on.
     *
     * Optional so the existing callers are unchanged, but the PWA always
     * sends it. Without it, a person who checked compatibility for S1→S2 and
     * confirmed a moment later could apply S2 onto an instance another device
     * had already moved to S3 — silently taking the App backwards onto
     * software nobody chose.
     */
    expectedFromSchemaId?: string;
    publication?: { id: string; version: number };
  },
  deps: UpdateDeps = {},
): Promise<UpdateResult> {
  const [instance] = await db
    .select()
    .from(computeInstances)
    .where(
      and(
        eq(computeInstances.id, input.instanceId),
        eq(computeInstances.ownerUserId, input.ownerUserId),
        eq(computeInstances.status, "active"),
      ),
    )
    .limit(1);
  if (!instance) return { ok: false, error: "instance_not_found" };
  const publicationPredicate = input.publication
    ? await platformPorts().listing.instancePublicationPredicate({
        publicationId: input.publication.id,
        version: input.publication.version,
        computeId: instance.computeId,
        schemaId: input.toSchemaId,
      })
    : undefined;
  if (input.publication) {
    if (instance.discoverAppId !== input.publication.id)
      return {ok:false,error:"published_version_changed"};
    const current = await db.select({id:computeInstances.id}).from(computeInstances)
      .where(and(eq(computeInstances.id,input.instanceId),publicationPredicate));
    if (!current.length) return {ok:false,error:"published_version_changed"};
  }

  if (
    input.expectedFromSchemaId !== undefined &&
    instance.currentSchemaId !== input.expectedFromSchemaId
  ) {
    // Refused with nothing touched: not the pointer, not the state. The
    // caller re-reads and decides again against what is actually true.
    return { ok: false, error: "instance_schema_changed" };
  }

  const [target] = await db
    .select()
    .from(computeSchemas)
    .where(eq(computeSchemas.id, input.toSchemaId))
    .limit(1);
  if (!target) return { ok: false, error: "target_schema_not_found" };
  // A schema from another Compute is a different App. Moving an instance onto
  // one would keep the data and replace the program that owns it — which is
  // not an update, it is handing one App's data to another.
  if (target.computeId !== instance.computeId) {
    return { ok: false, error: "target_schema_belongs_to_another_compute" };
  }
  if (instance.currentSchemaId === input.toSchemaId) {
    // Idempotent retry after a crash between CAS advance and status write:
    // the pointer already names `to`, and our own in_flight row is still open.
    // Converge it to succeeded and report success instead of a false error.
    const [open] = await db
      .select()
      .from(instanceSchemaUpdates)
      .where(
        and(
          eq(instanceSchemaUpdates.computeInstanceId, input.instanceId),
          eq(instanceSchemaUpdates.toSchemaId, input.toSchemaId),
          eq(instanceSchemaUpdates.status, "in_flight"),
        ),
      )
      .limit(1);
    if (open) {
      await db
        .update(instanceSchemaUpdates)
        .set({ status: "succeeded", updatedAt: sql`(datetime('now'))` })
        .where(
          and(
            eq(instanceSchemaUpdates.id, open.id),
            eq(instanceSchemaUpdates.status, "in_flight"),
          ),
        );
      const [slot] = await db
        .select({
          stateKey: instanceStateSlots.stateKey,
          headRevisionId: instanceStateSlots.headRevisionId,
          writerEpoch: instanceStateSlots.writerEpoch,
        })
        .from(instanceStateSlots)
        .where(eq(instanceStateSlots.computeInstanceId, input.instanceId))
        .limit(1);
      return {
        ok: true,
        update_id: open.id,
        from_schema_id: open.fromSchemaId,
        to_schema_id: open.toSchemaId,
        checkpoint: {
          state_key: slot?.stateKey ?? open.checkpointStateKey ?? null,
          revision_id:
            slot?.headRevisionId ?? open.checkpointRevisionId ?? null,
          writer_epoch: slot?.writerEpoch ?? open.checkpointWriterEpoch ?? null,
        },
      };
    }
    return { ok: false, error: "already_on_target_schema" };
  }

  // A volume-backed slot's head revision is only its seed. A checkpoint
  // naming it would describe state the App has long since moved past, so a
  // schema update is refused until volume checkpoints exist.
  const [volumeBacked] = await db
    .select({ id: instanceStateSlots.id })
    .from(instanceStateSlots)
    .where(
      and(
        eq(instanceStateSlots.computeInstanceId, input.instanceId),
        eq(instanceStateSlots.storageMode, "runner_volume"),
      ),
    )
    .limit(1);
  if (volumeBacked) {
    return { ok: false, error: "state_volume_backed_checkpoint_unavailable" };
  }

  const contract = await stateContractCompatible(
    db,
    instance.currentSchemaId,
    input.toSchemaId,
  );
  if (!contract.compatible) {
    return {
      ok: false,
      error: "state_contract_incompatible",
      detail: contract.reason,
    };
  }

  // ato-api#631: an App that is not approved to run is refused here, before
  // the pointer, the Run or the state is touched — adopting a version of it
  // would replace software that runs with software that cannot start. An
  // approved App's new versions are adopted at once; approval is about the
  // App, not each version. Checked after compatibility: a version that cannot
  // keep the data is refused for that first.
  const runnable = await targetRunnable(db, input.toSchemaId);
  if (!runnable.ok) {
    return { ok: false, error: runnable.error };
  }

  await reapExpiredUpdates(db, input.instanceId);

  const update = {
    id: `iupd_${ulid()}`,
    computeInstanceId: input.instanceId,
    fromSchemaId: instance.currentSchemaId,
    toSchemaId: input.toSchemaId,
    status: "in_flight" as const,
    deadlineAt: new Date(Date.now() + UPDATE_DEADLINE_MS).toISOString(),
  };
  try {
    await db.insert(instanceSchemaUpdates).values(update);
  } catch {
    return { ok: false, error: "update_already_in_flight" };
  }

  // ── quiesce ───────────────────────────────────────────────────────────────
  //
  // Draining first, then the ordinary stop — which is what seals the state.
  // Nothing here packs anything: a state packed while the process still lives
  // is captured mid-write, and this module is not the place to relearn that.
  const endpoint = await findInstanceEndpoint(db, input.instanceId);
  if (endpoint) {
    const ready = await resolveReadyRoute(db, input.instanceId);
    if (ready) {
      const slept = await sleepRoute(db, ready);
      if (!slept.slept) {
        await failUpdate(db, update.id, "quiesce_failed");
        return { ok: false, error: "quiesce_failed", detail: slept.reason };
      }
      // `performRunStop` REQUESTS a graceful stop; it does not wait for one.
      // The Runner then drains, kills the process subtree, packs the state and
      // CASes the head — all after that call has returned.
      //
      // Measured, not assumed: an update that read the checkpoint straight
      // after the stop request recorded `isrev_01M1MJX33…` while the Run went
      // on to seal `isrev_01M1MK0E1…` two seconds later. The state was fine;
      // the CHECKPOINT was a revision behind, so a rollback would have
      // returned to a state missing the last thing the person typed — while
      // the code claimed it named "the state the old schema finished with".
      //
      // Quiesced means the writer fence is RELEASED, not that a stop was
      // asked for.
      const quiesced = await waitForWriterRelease(db, {
        instanceId: input.instanceId,
        runId: ready.runId,
        deps,
      });
      if (!quiesced) {
        await failUpdate(db, update.id, "quiesce_timeout");
        return { ok: false, error: "quiesce_timeout", detail: ready.runId };
      }
    }
  }

  // ── checkpoint ────────────────────────────────────────────────────────────
  //
  // Read AFTER the seal, so it names the state the old schema finished with —
  // not the state it had when the update was requested, which a still-running
  // process would have moved past.
  const [slot] = await db
    .select({
      stateKey: instanceStateSlots.stateKey,
      headRevisionId: instanceStateSlots.headRevisionId,
      writerEpoch: instanceStateSlots.writerEpoch,
    })
    .from(instanceStateSlots)
    .where(eq(instanceStateSlots.computeInstanceId, input.instanceId))
    .limit(1);

  await db
    .update(instanceSchemaUpdates)
    .set({
      checkpointStateKey: slot?.stateKey ?? null,
      checkpointRevisionId: slot?.headRevisionId ?? null,
      checkpointWriterEpoch: slot?.writerEpoch ?? null,
      updatedAt: sql`(datetime('now'))`,
    })
    .where(eq(instanceSchemaUpdates.id, update.id));

  // ── advance ───────────────────────────────────────────────────────────────
  //
  // Compare-and-set from the schema this update started on. If anything else
  // moved the pointer meanwhile, this update's checkpoint describes a state
  // that no longer belongs to the schema it thinks it does, and the safe
  // answer is to lose.
  const advanced = await db
    .update(computeInstances)
    .set({
      currentSchemaId: input.toSchemaId,
      updatedAt: new Date().toISOString(),
    })
    .where(
      and(
        eq(computeInstances.id, input.instanceId),
        eq(computeInstances.currentSchemaId, update.fromSchemaId),
        eq(computeInstances.ownerUserId, input.ownerUserId),
        publicationPredicate,
      ),
    )
    .returning({ id: computeInstances.id });
  if (advanced.length === 0) {
    await failUpdate(db, update.id, "schema_advance_lost_race");
    return { ok: false, error: "schema_advance_lost_race" };
  }

  await db
    .update(instanceSchemaUpdates)
    .set({ status: "succeeded", updatedAt: sql`(datetime('now'))` })
    .where(
      and(
        eq(instanceSchemaUpdates.id, update.id),
        eq(instanceSchemaUpdates.status, "in_flight"),
      ),
    );

  // The new Run is NOT started here. The next request wakes it by the ordinary
  // cold-request path, so an update does not get a private way to start a Run —
  // and every wake bug is not also an update bug.
  return {
    ok: true,
    update_id: update.id,
    from_schema_id: update.fromSchemaId,
    to_schema_id: update.toSchemaId,
    checkpoint: {
      state_key: slot?.stateKey ?? null,
      revision_id: slot?.headRevisionId ?? null,
      writer_epoch: slot?.writerEpoch ?? null,
    },
  };
}

/** How long an update waits for the old Run to let go of the writer. */
export const QUIESCE_WAIT_MS = 60_000;
const QUIESCE_POLL_MS = 500;

/**
 * Wait until the outgoing Run no longer holds the state slot's writer.
 *
 * The writer fence is the only honest signal that a seal FINISHED: the Runner
 * releases it as the last step, after the process is gone and the head has
 * been advanced. A Run row going terminal is not enough — it can be stamped
 * before the pack — and a head that has not changed is indistinguishable from
 * a Run that had nothing to write.
 */
async function waitForWriterRelease(
  db: Database,
  input: {
    instanceId: string;
    runId: string;
    deps: UpdateDeps;
  },
): Promise<boolean> {
  const sleep =
    input.deps.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
  const now = input.deps.now ?? (() => Date.now());
  const deadline = now() + (input.deps.quiesceWaitMs ?? QUIESCE_WAIT_MS);
  for (;;) {
    const [slot] = await db
      .select({ activeWriterRunId: instanceStateSlots.activeWriterRunId })
      .from(instanceStateSlots)
      .where(eq(instanceStateSlots.computeInstanceId, input.instanceId))
      .limit(1);
    // No slot, or the writer is somebody else (or nobody): this Run has let go.
    if (!slot || slot.activeWriterRunId !== input.runId) return true;
    if (now() >= deadline) return false;
    await sleep(QUIESCE_POLL_MS);
  }
}

async function failUpdate(
  db: Database,
  updateId: string,
  failureCode: string,
): Promise<void> {
  await db
    .update(instanceSchemaUpdates)
    .set({
      status: "failed",
      failureCode,
      updatedAt: sql`(datetime('now'))`,
    })
    .where(
      and(
        eq(instanceSchemaUpdates.id, updateId),
        eq(instanceSchemaUpdates.status, "in_flight"),
      ),
    );
}

/**
 * Put an instance back on the schema an update moved it off.
 *
 * Compare-and-set from the schema the update advanced TO: if the instance has
 * since moved somewhere else, this rollback is stale and undoing it would
 * discard a later decision. The state is not touched — it is already at the
 * checkpoint, because nothing on the new schema ever ran.
 */
export async function rollbackInstanceSchema(
  db: Database,
  updateId: string,
): Promise<boolean> {
  const [update] = await db
    .select()
    .from(instanceSchemaUpdates)
    .where(eq(instanceSchemaUpdates.id, updateId))
    .limit(1);
  if (!update || update.status !== "succeeded") return false;

  const endpoint = await findInstanceEndpoint(db, update.computeInstanceId);
  if (endpoint) {
    // Anything started on the new schema is quiesced first: rolling the
    // pointer back under a live Run would leave a process serving a schema the
    // instance no longer claims.
    const ready = await resolveReadyRoute(db, update.computeInstanceId);
    if (ready) await sleepRoute(db, ready);
  }

  const reverted = await db
    .update(computeInstances)
    .set({
      currentSchemaId: update.fromSchemaId,
      updatedAt: new Date().toISOString(),
    })
    .where(
      and(
        eq(computeInstances.id, update.computeInstanceId),
        eq(computeInstances.currentSchemaId, update.toSchemaId),
      ),
    )
    .returning({ id: computeInstances.id });
  if (reverted.length === 0) return false;

  await db
    .update(instanceSchemaUpdates)
    .set({ status: "rolled_back", updatedAt: sql`(datetime('now'))` })
    .where(eq(instanceSchemaUpdates.id, updateId));
  return true;
}

/**
 * May this person build new software for this Compute, from this version?
 *
 * Four questions, and all four have to answer yes:
 *
 *   - the Compute exists
 *   - `fromSchemaId` belongs to THAT Compute
 *   - the caller owns an ACTIVE instance of it, currently on `fromSchemaId`,
 *     OR it is a newly-created user-owned `fork` Compute with no Instance yet
 *
 * The last one is the interesting one. Somebody who opened Update, walked
 * away, and came back after another device already updated the App would
 * otherwise build a candidate from a version that is no longer running — and
 * the apply afterwards would silently take the App backwards.
 *
 * Ownership of an INSTANCE is the test rather than ownership of the Compute:
 * a public repository's Compute can be shared by several accounts, and each
 * of them updating their own App is normal. Being an editor of somebody
 * else's instance is not enough — an editor uses an App, they do not replace
 * its software, which is what `mayAdminister` already says.
 */
export async function mayFormUpdateForCompute(
  db: Database,
  input: { computeId: string; ownerUserId: string; fromSchemaId: string },
): Promise<
  | { ok: true; value: { kind: SchemaKind; instanceId: string | null } }
  | { ok: false; error: "compute_not_found" | "update_from_schema_stale" }
> {
  const [schema] = await db
    .select({
      id: computeSchemas.id,
      computeOwnerUserId: computes.ownerUserId,
      originKind: computes.originKind,
    })
    .from(computeSchemas)
    .innerJoin(computes, eq(computes.id, computeSchemas.computeId))
    .where(
      and(
        eq(computeSchemas.id, input.fromSchemaId),
        eq(computeSchemas.computeId, input.computeId),
      ),
    )
    .limit(1);
  // A schema that is not this Compute's, a Compute that does not exist, and a
  // Compute that is somebody else's all answer the same way on purpose.
  if (!schema) return { ok: false, error: "compute_not_found" };

  const ownedActiveInstances = and(
    eq(computeInstances.computeId, input.computeId),
    eq(computeInstances.ownerUserId, input.ownerUserId),
    eq(computeInstances.status, "active"),
  );
  const [owned] = await db
    .select({ id: computeInstances.id })
    .from(computeInstances)
    .where(
      and(ownedActiveInstances, eq(computeInstances.currentSchemaId, input.fromSchemaId)),
    )
    .orderBy(computeInstances.id)
    .limit(1);
  if (!owned) {
    const [otherVersion] = await db
      .select({ id: computeInstances.id })
      .from(computeInstances)
      .where(ownedActiveInstances)
      .limit(1);
    if (otherVersion) return { ok: false, error: "update_from_schema_stale" };
    // `fork_app` intentionally returns before Formation and Instance creation.
    // Permit only that detached, user-owned fork to enter the existing source
    // Formation path; public/shared Computes still require an active Instance.
    if (
      schema.computeOwnerUserId !== input.ownerUserId ||
      schema.originKind !== "fork"
    )
      return { ok: false, error: "compute_not_found" };
    return {
      ok: true,
      value: {
        kind: await schemaKindOf(db, input.fromSchemaId),
        instanceId: null,
      },
    };
  }
  return {
    ok: true,
    value: {
      kind: await schemaKindOf(db, input.fromSchemaId),
      instanceId: owned.id,
    },
  };
}
