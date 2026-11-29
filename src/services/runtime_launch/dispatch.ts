/**
 * Dispatching a Dynamic Compute Run: record its scope, then hand the Runner a
 * launch spec.
 *
 * Ordering is the whole point of this module. The Run's ComputeInstance scope
 * is written BEFORE the lease command is composed, so a Runner can never
 * present a lease for a Run whose authorization scope does not yet exist. The
 * alternative — deriving the scope from the spec the Runner is holding — would
 * let the caller name its own scope.
 */
import { and, eq, isNull, or } from "drizzle-orm";

import type { Database } from "../../db";
import { computeInstanceRunStates, computeInstanceRuns } from "../../db/schema";
import {
  acquireWritableStateAttachment,
  type StateProjectionResult,
} from "../dynamic_state/launch_projection";
import type { StateVolume } from "../dynamic_state/volume";
import { acquireWriter, releaseWriter } from "../dynamic_state/writer";
import {
  buildRuntimeLaunchSpecV1,
  type LaunchProjectionInput,
} from "./factory";
import {
  runtimeLaunchSpecDigestV1,
  type RuntimeLaunchSpecV1,
  type StateAttachmentV1,
} from "./spec_v1";
import type { RuntimeLaunchSpecV2 } from "./spec_v2";
import {
  runtimeLaunchSpecDigestV3,
  serviceGroupSpecV3,
  type RuntimeLaunchSpecV3,
} from "./spec_v3";

/** The lease command kind a Runner dispatches through the P3 executor. */
export const RUNTIME_LAUNCH_LEASE_KIND = "runtime_launch";

type BuildResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; detail?: string };

/** A launch spec of any version, ready to be composed into a lease command. */
export interface DispatchedSpec<Spec> {
  spec: Spec;
  specDigest: string;
  /** The writable state slot this Run holds, or null for a stateless Run. */
  slotId: string | null;
  /** Ready to be composed into `runner_leases.command_json`. */
  leaseCommand: {
    kind: typeof RUNTIME_LAUNCH_LEASE_KIND;
    run_id: string;
    compute_instance_id: string;
    launch_spec_digest: string;
    launch_spec: Spec;
  };
}

export type DispatchedLaunch = DispatchedSpec<RuntimeLaunchSpecV1> & {
  slotId: string;
};

export type StatelessDispatchedLaunch = Omit<
  DispatchedSpec<RuntimeLaunchSpecV1>,
  "slotId"
>;

interface DispatchScope {
  runId: string;
  computeInstanceId: string;
  computeSchemaId: string;
  materializationRef: string;
}

/**
 * Record a Run's scope and produce its lease command, for any spec version.
 *
 * Ordering is the whole contract: a writable slot (when there is one) is
 * acquired and projected into the spec, the spec is validated and digested,
 * and the Run's scope — and the state it may redeem — is written before any
 * lease can exist. A failure after acquisition gives the slot back.
 */
export async function dispatchLaunchSpec<Spec>(
  db: Database,
  scope: DispatchScope,
  state: { stateKey: string; mountTarget: string } | null,
  build: (stateAttachments: StateAttachmentV1[]) => BuildResult<Spec>,
  digestOf: (spec: Spec) => Promise<BuildResult<string>>,
): Promise<StateProjectionResult<DispatchedSpec<Spec>>> {
  let attached: { attachment: StateAttachmentV1; slotId: string } | null = null;
  if (state) {
    const acquired = await acquireWritableStateAttachment(db, {
      computeInstanceId: scope.computeInstanceId,
      stateKey: state.stateKey,
      runId: scope.runId,
      mountTarget: state.mountTarget,
    });
    if (!acquired.ok) return acquired;
    attached = acquired.value;
  }
  const releaseUnleasedWriter = async () => {
    if (!attached) return;
    await releaseWriter(db, {
      slotId: attached.slotId,
      runId: scope.runId,
      writerFence: attached.attachment.writer_fence ?? 0,
    });
  };

  const built = build(attached ? [attached.attachment] : []);
  if (!built.ok) {
    await releaseUnleasedWriter();
    return {
      ok: false,
      error: { kind: "spec", code: built.code, detail: built.detail },
    };
  }
  const digest = await digestOf(built.value);
  if (!digest.ok) {
    await releaseUnleasedWriter();
    return {
      ok: false,
      error: { kind: "spec", code: digest.code, detail: digest.detail },
    };
  }
  const specDigest = digest.value;

  // Written before the lease exists. A Runner that somehow obtained a lease id
  // early would still find no scope, and be refused.
  try {
    await db
      .insert(computeInstanceRuns)
      .values({
        runId: scope.runId,
        computeInstanceId: scope.computeInstanceId,
        computeSchemaId: scope.computeSchemaId,
        leaseId: null,
        launchSpecDigest: specDigest,
        // What the Runner may fetch. The workspace endpoint compares against
        // this rather than serving whatever digest it is handed.
        workspaceRef: scope.materializationRef,
      })
      .onConflictDoNothing();

    // What the Runner may redeem, decided HERE. The state endpoints only read
    // this row back; they never acquire a slot from a Runner's request, so a
    // Runner cannot mint a state namespace by naming one.
    if (state && attached) {
      await db
        .insert(computeInstanceRunStates)
        .values({
          runId: scope.runId,
          stateKey: state.stateKey,
          stateSlotId: attached.slotId,
          writerFence: attached.attachment.writer_fence ?? 0,
          startRevisionId: attached.attachment.revision_ref,
          status: "granted",
        })
        .onConflictDoNothing();
    }
  } catch (error) {
    await releaseUnleasedWriter();
    throw error;
  }

  return {
    ok: true,
    value: {
      spec: built.value,
      specDigest,
      slotId: attached?.slotId ?? null,
      leaseCommand: {
        kind: RUNTIME_LAUNCH_LEASE_KIND,
        run_id: scope.runId,
        compute_instance_id: scope.computeInstanceId,
        launch_spec_digest: specDigest,
        launch_spec: built.value,
      },
    },
  };
}

/**
 * Dispatch a **single-container OCI** Run whose state slot is backed by a
 * Runner-local volume (#1571): a v1 spec whose attachment names the volume.
 *
 * The volume is the source of truth for the bytes; the writer grant only
 * carries the generation, so a stale Run can be refused and two wakes cannot
 * write at once. `revision_ref` stays null: a volume is never restored from a
 * revision, and a revision is never written by a volume-backed Run.
 */
export async function dispatchSingleOciVolumeLaunch(
  db: Database,
  scope: DispatchScope,
  state: { stateKey: string; mountTarget: string; volume: StateVolume },
  build: (
    stateAttachments: StateAttachmentV1[],
  ) => BuildResult<RuntimeLaunchSpecV1>,
): Promise<StateProjectionResult<DispatchedLaunch>> {
  const acquired = await acquireWriter(db, {
    computeInstanceId: scope.computeInstanceId,
    stateKey: state.stateKey,
    runId: scope.runId,
    storageMode: "runner_volume",
  });
  if (!acquired.ok) {
    return { ok: false, error: { kind: "writer", code: acquired.code } };
  }
  const grant = acquired.value;
  if (grant.slotId !== state.volume.stateSlotId) {
    await releaseWriter(db, {
      slotId: grant.slotId,
      runId: scope.runId,
      writerFence: grant.writerFence,
    });
    return {
      ok: false,
      error: { kind: "spec", code: "state_volume_slot_mismatch" },
    };
  }
  const releaseUnleasedWriter = () =>
    releaseWriter(db, {
      slotId: grant.slotId,
      runId: scope.runId,
      writerFence: grant.writerFence,
    });
  // A seed is offered only while the volume is still being provisioned. An
  // existing volume is newer than any revision and must never be re-seeded.
  const seed =
    state.volume.status === "provisioning" ? state.volume.seedRevisionId : null;

  const built = build([
    {
      state_key: state.stateKey,
      revision_ref: null,
      mount_target: state.mountTarget,
      access: "read_write",
      writer_fence: grant.writerFence,
      backing: {
        kind: "runner_volume",
        volume_ref: state.volume.volumeRef,
        capacity_bytes: state.volume.capacityBytes,
        initialize_from_revision_ref: seed,
      },
    },
  ]);
  if (!built.ok) {
    await releaseUnleasedWriter();
    return {
      ok: false,
      error: { kind: "spec", code: built.code, detail: built.detail },
    };
  }
  const digest = await runtimeLaunchSpecDigestV1(built.value);
  if (!digest.ok) {
    await releaseUnleasedWriter();
    return {
      ok: false,
      error: { kind: "spec", code: digest.code, detail: digest.detail },
    };
  }

  try {
    await db
      .insert(computeInstanceRuns)
      .values({
        runId: scope.runId,
        computeInstanceId: scope.computeInstanceId,
        computeSchemaId: scope.computeSchemaId,
        leaseId: null,
        launchSpecDigest: digest.value,
        workspaceRef: scope.materializationRef,
      })
      .onConflictDoNothing();
    await db
      .insert(computeInstanceRunStates)
      .values({
        runId: scope.runId,
        stateKey: state.stateKey,
        stateSlotId: grant.slotId,
        writerFence: grant.writerFence,
        startRevisionId: seed,
        volumeRef: state.volume.volumeRef,
        status: "granted",
      })
      .onConflictDoNothing();
  } catch (error) {
    await releaseUnleasedWriter();
    throw error;
  }

  return {
    ok: true,
    value: {
      spec: built.value,
      specDigest: digest.value,
      slotId: grant.slotId,
      leaseCommand: {
        kind: RUNTIME_LAUNCH_LEASE_KIND,
        run_id: scope.runId,
        compute_instance_id: scope.computeInstanceId,
        launch_spec_digest: digest.value,
        launch_spec: built.value,
      },
    },
  };
}

/**
 * Dispatch an immutable, read-only workspace without inventing a writable
 * state slot. Portable OSS verification is intentionally stateless: its
 * bundled database is an input, and persistence/export is a separate feature.
 */
export async function dispatchStatelessRuntimeLaunch(
  db: Database,
  input: Omit<LaunchProjectionInput, "stateAttachments">,
): Promise<StateProjectionResult<StatelessDispatchedLaunch>> {
  const dispatched = await dispatchLaunchSpec(
    db,
    input,
    null,
    (stateAttachments) =>
      buildRuntimeLaunchSpecV1({ ...input, stateAttachments }),
    runtimeLaunchSpecDigestV1,
  );
  if (!dispatched.ok) return dispatched;
  const { slotId: _slotId, ...value } = dispatched.value;
  return { ok: true, value };
}

/**
 * Project a Run into a launch spec with its writable state attached, and
 * record the scope that authorizes the Runner's later state requests.
 */
export async function dispatchRuntimeLaunch(
  db: Database,
  input: Omit<LaunchProjectionInput, "stateAttachments"> & {
    stateKey: string;
    mountTarget: string;
  },
): Promise<StateProjectionResult<DispatchedLaunch>> {
  const dispatched = await dispatchLaunchSpec(
    db,
    input,
    { stateKey: input.stateKey, mountTarget: input.mountTarget },
    (stateAttachments) =>
      buildRuntimeLaunchSpecV1({ ...input, stateAttachments }),
    runtimeLaunchSpecDigestV1,
  );
  if (!dispatched.ok) return dispatched;
  const slotId = dispatched.value.slotId;
  if (slotId === null) {
    throw new Error("a stateful dispatch returned no state slot");
  }
  return { ok: true, value: { ...dispatched.value, slotId } };
}

/**
 * Dispatch an OCI service group whose state slot is backed by a Runner-local
 * volume: a v3 spec.
 *
 * Same ordering as `dispatchLaunchSpec` — writer, spec, digest, scope, all
 * before any lease — with three differences: the writer is taken in volume
 * mode (a revision writer can never hold this slot), the attachment names the
 * volume rather than a revision to restore, and the grant records the volume
 * plus the seed, which is offered only while the volume is still being
 * provisioned. An existing volume is newer than any revision.
 */
export async function dispatchVolumeLaunchSpec(
  db: Database,
  scope: DispatchScope,
  state: { stateKey: string; mountTarget: string; volume: StateVolume },
  build: (
    stateAttachments: StateAttachmentV1[],
  ) => BuildResult<RuntimeLaunchSpecV2>,
): Promise<StateProjectionResult<DispatchedSpec<RuntimeLaunchSpecV3>>> {
  const acquired = await acquireWriter(db, {
    computeInstanceId: scope.computeInstanceId,
    stateKey: state.stateKey,
    runId: scope.runId,
    storageMode: "runner_volume",
  });
  if (!acquired.ok) {
    return { ok: false, error: { kind: "writer", code: acquired.code } };
  }
  const grant = acquired.value;
  if (grant.slotId !== state.volume.stateSlotId) {
    // The volume was read for another slot than the one taken: never launch
    // one slot's writer against another slot's volume.
    await releaseWriter(db, {
      slotId: grant.slotId,
      runId: scope.runId,
      writerFence: grant.writerFence,
    });
    return {
      ok: false,
      error: { kind: "spec", code: "state_volume_slot_mismatch" },
    };
  }
  const releaseUnleasedWriter = () =>
    releaseWriter(db, {
      slotId: grant.slotId,
      runId: scope.runId,
      writerFence: grant.writerFence,
    });
  const seed =
    state.volume.status === "provisioning" ? state.volume.seedRevisionId : null;

  const group = build([
    {
      state_key: state.stateKey,
      revision_ref: null,
      mount_target: state.mountTarget,
      access: "read_write",
      writer_fence: grant.writerFence,
    },
  ]);
  if (!group.ok) {
    await releaseUnleasedWriter();
    return {
      ok: false,
      error: { kind: "spec", code: group.code, detail: group.detail },
    };
  }
  const built = serviceGroupSpecV3(
    group.value,
    new Map([
      [
        state.stateKey,
        {
          volumeRef: state.volume.volumeRef,
          capacityBytes: state.volume.capacityBytes,
          writerFence: grant.writerFence,
          initializeFromRevisionRef: seed,
        },
      ],
    ]),
  );
  if (!built.ok) {
    await releaseUnleasedWriter();
    return {
      ok: false,
      error: { kind: "spec", code: built.code, detail: built.detail },
    };
  }
  const digest = await runtimeLaunchSpecDigestV3(built.value);
  if (!digest.ok) {
    await releaseUnleasedWriter();
    return {
      ok: false,
      error: { kind: "spec", code: digest.code, detail: digest.detail },
    };
  }

  try {
    await db
      .insert(computeInstanceRuns)
      .values({
        runId: scope.runId,
        computeInstanceId: scope.computeInstanceId,
        computeSchemaId: scope.computeSchemaId,
        leaseId: null,
        launchSpecDigest: digest.value,
        workspaceRef: scope.materializationRef,
      })
      .onConflictDoNothing();
    await db
      .insert(computeInstanceRunStates)
      .values({
        runId: scope.runId,
        stateKey: state.stateKey,
        stateSlotId: grant.slotId,
        writerFence: grant.writerFence,
        startRevisionId: seed,
        volumeRef: state.volume.volumeRef,
        status: "granted",
      })
      .onConflictDoNothing();
  } catch (error) {
    await releaseUnleasedWriter();
    throw error;
  }

  return {
    ok: true,
    value: {
      spec: built.value,
      specDigest: digest.value,
      slotId: grant.slotId,
      leaseCommand: {
        kind: RUNTIME_LAUNCH_LEASE_KIND,
        run_id: scope.runId,
        compute_instance_id: scope.computeInstanceId,
        launch_spec_digest: digest.value,
        launch_spec: built.value,
      },
    },
  };
}

/**
 * Bind a Run's scope to the lease that will carry it.
 *
 * Separate from dispatch because a lease id only exists once a Runner claims
 * the work. The update is conditional on the Run still being unbound, so a
 * second Runner claiming the same Run cannot repoint the scope at its own
 * lease.
 */
export async function bindRunToLease(
  db: Database,
  input: { runId: string; leaseId: string },
): Promise<boolean> {
  const [bound] = await db
    .update(computeInstanceRuns)
    .set({ leaseId: input.leaseId })
    .where(
      and(
        eq(computeInstanceRuns.runId, input.runId),
        // Unbound, or already bound to THIS lease. A second Runner claiming
        // the same Run cannot repoint the scope at its own lease, and a retry
        // by the rightful Runner is not an error.
        or(
          isNull(computeInstanceRuns.leaseId),
          eq(computeInstanceRuns.leaseId, input.leaseId),
        ),
      ),
    )
    .returning({ runId: computeInstanceRuns.runId });
  return Boolean(bound);
}
