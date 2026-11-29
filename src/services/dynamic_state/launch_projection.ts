/**
 * Projects a state slot's current head and writer generation onto the state
 * attachment of a `RuntimeLaunchSpecV1`.
 *
 * This is the join between P2's durable model and P1's wire contract, and it
 * is the only place the two meet. What crosses is deliberately thin: a logical
 * key, the revision to restore from, where it should appear inside the guest,
 * and a non-secret fence.
 *
 * P2 does not dispatch. This produces the spec a Runner will later be handed.
 */

import type { Database } from "../../db";
import {
  buildRuntimeLaunchSpecV1,
  type LaunchProjectionInput,
} from "../runtime_launch/factory";
import type {
  RuntimeLaunchSpecV1,
  SpecResult,
  StateAttachmentV1,
} from "../runtime_launch/spec_v1";
import { acquireWriter, readStateHead, type WriterError } from "./writer";

export type StateProjectionError =
  | { kind: "writer"; code: WriterError }
  | { kind: "spec"; code: string; detail?: string };

export type StateProjectionResult<T> =
  | { ok: true; value: T }
  | { ok: false; error: StateProjectionError };

export interface WritableAttachmentInput {
  computeInstanceId: string;
  stateKey: string;
  runId: string;
  /** Absolute guest path, e.g. `/data`. */
  mountTarget: string;
}

/**
 * Takes the writer and returns the attachment describing it.
 *
 * Acquisition happens HERE rather than in the Runner: the control plane is the
 * only place that can decide, atomically, that this Run and no other holds the
 * slot. A Runner that acquired for itself could not be fenced by anything.
 */
export async function acquireWritableStateAttachment(
  db: Database,
  input: WritableAttachmentInput,
): Promise<
  StateProjectionResult<{ attachment: StateAttachmentV1; slotId: string }>
> {
  const grant = await acquireWriter(db, {
    computeInstanceId: input.computeInstanceId,
    stateKey: input.stateKey,
    runId: input.runId,
  });
  if (!grant.ok) {
    return { ok: false, error: { kind: "writer", code: grant.code } };
  }
  return {
    ok: true,
    value: {
      slotId: grant.value.slotId,
      attachment: {
        state_key: grant.value.stateKey,
        revision_ref: grant.value.headRevisionId,
        mount_target: input.mountTarget,
        access: "read_write",
        // Non-secret. It travels in a spec that gets digested onto a Run
        // receipt, and only ever lets a stale commit be refused.
        writer_fence: grant.value.writerFence,
      },
    },
  };
}

/** A read-only attachment. Takes no writer, so readers do not exclude one
 *  another and a reader can never fence a writer out. */
export async function readOnlyStateAttachment(
  db: Database,
  input: { computeInstanceId: string; stateKey: string; mountTarget: string },
): Promise<StateProjectionResult<StateAttachmentV1>> {
  const head = await readStateHead(db, {
    computeInstanceId: input.computeInstanceId,
    stateKey: input.stateKey,
  });
  if (!head.ok) {
    return { ok: false, error: { kind: "writer", code: head.code } };
  }
  return {
    ok: true,
    value: {
      state_key: input.stateKey,
      revision_ref: head.value.headRevisionId,
      mount_target: input.mountTarget,
      access: "read_only",
    },
  };
}

/**
 * Builds the launch spec for a Run, with its writable state attached.
 *
 * On a spec validation failure the writer is NOT released here: the caller
 * owns the Run's lifecycle and must release or abort it explicitly, so a
 * partial failure cannot silently hand the slot to someone else while this Run
 * still believes it holds it.
 */
export async function projectLaunchSpecWithState(
  db: Database,
  input: Omit<LaunchProjectionInput, "stateAttachments"> & {
    computeInstanceId: string;
    stateKey: string;
    mountTarget: string;
  },
): Promise<
  StateProjectionResult<{ spec: RuntimeLaunchSpecV1; slotId: string }>
> {
  const attached = await acquireWritableStateAttachment(db, {
    computeInstanceId: input.computeInstanceId,
    stateKey: input.stateKey,
    runId: input.runId,
    mountTarget: input.mountTarget,
  });
  if (!attached.ok) return attached;

  const built: SpecResult<RuntimeLaunchSpecV1> = buildRuntimeLaunchSpecV1({
    ...input,
    stateAttachments: [attached.value.attachment],
  });
  if (!built.ok) {
    return {
      ok: false,
      error: { kind: "spec", code: built.code, detail: built.detail },
    };
  }
  return {
    ok: true,
    value: { spec: built.value, slotId: attached.value.slotId },
  };
}
