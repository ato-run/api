/**
 * Runner-local persistent volumes for Instance state (Mail Step ②b).
 *
 * A state slot is revision-backed (its truth is the State Revision, restored
 * per Run) or runner-volume-backed (its truth is a directory on ONE Runner,
 * mounted in place). This module owns the second kind's control-plane half:
 *
 *   slot --storage_mode--> runner_volume
 *        --volume row----> volume_ref, residency { runner_id }, status
 *
 * The volume row says only where the live state resides. Writer fencing and
 * quarantine stay on the slot (`writer.ts`); nothing here grants a writer.
 *
 * Invariants:
 * - One volume per slot, created by an insert that conflicts on the slot, so
 *   concurrent launches that chose different Runners still make one volume.
 * - A slot with a volume is launched only on its resident Runner. There is no
 *   fallback and no second volume elsewhere.
 * - A volume recorded `missing` is never recreated here, from a seed or
 *   otherwise. Recovering one is an explicit, later operation.
 */

import { and, eq, inArray, isNull, sql } from "drizzle-orm";
import { ulid } from "ulid";

import type { Database } from "../../db";
import { instanceStateSlots, instanceStateVolumes } from "../../db/schema";
import { ensureStateSlot } from "./writer";

/** Advertised by a Runner that understands launch spec v3 and has a usable
 *  volume store. Matches the Runner's `RUNNER_PERSISTENT_VOLUME_FEATURE`. */
export const RUNNER_PERSISTENT_VOLUME_RUNTIME_FEATURE =
  "runtime_feature=runner_persistent_volume_v1";

/** Advertised by a Runner that can back a single-container OCI Run's state
 *  slot with a volume (a v1 spec carrying `backing`), not only a v3 service
 *  group. Required only for that shape so an older volume Runner never
 *  receives a field it would refuse. */
export const RUNNER_SINGLE_OCI_VOLUME_RUNTIME_FEATURE =
  "runtime_feature=runner_volume_single_oci_v1";

/** Capacity admitted for a new volume. Staging-only until a hard quota
 *  exists (a production gate). */
export const DEFAULT_STATE_VOLUME_CAPACITY_BYTES = 1024 * 1024 * 1024;

export type StateVolumeStatus = "provisioning" | "ready" | "missing";

export interface StateVolume {
  volumeRef: string;
  stateSlotId: string;
  runnerId: string;
  status: StateVolumeStatus;
  seedRevisionId: string | null;
  capacityBytes: number;
}

export type VolumeError =
  /** The slot's volume is recorded lost; nothing will recreate it. */
  | "state_volume_missing"
  /** Another launch placed this slot's volume on a different Runner. */
  | "state_volume_placement_conflict"
  /** The slot cannot switch to a volume while a writer holds it or it is
   *  quarantined. */
  | "state_volume_switch_blocked"
  | "state_slot_not_found"
  | "state_instance_unavailable";

export type VolumeResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: VolumeError };

const volumeColumns = {
  volumeRef: instanceStateVolumes.volumeRef,
  stateSlotId: instanceStateVolumes.stateSlotId,
  runnerId: instanceStateVolumes.runnerId,
  status: instanceStateVolumes.status,
  seedRevisionId: instanceStateVolumes.seedRevisionId,
  capacityBytes: instanceStateVolumes.capacityBytes,
};

export async function readSlotVolume(
  db: Database,
  stateSlotId: string,
): Promise<StateVolume | null> {
  const [row] = await db
    .select(volumeColumns)
    .from(instanceStateVolumes)
    .where(eq(instanceStateVolumes.stateSlotId, stateSlotId))
    .limit(1);
  return row ?? null;
}

/**
 * Put a slot into runner-volume mode (once, never back) and return it with
 * its volume, if it has one yet.
 *
 * The switch requires the slot to be free and not quarantined, in the same
 * statement: a revision writer that holds it could still commit a newer
 * revision than the one the volume will be seeded from. Every launch after
 * the switch is a volume launch, and volume launches never commit revisions.
 */
export async function ensureVolumeMode(
  db: Database,
  input: { computeInstanceId: string; stateKey: string },
): Promise<
  VolumeResult<{
    slotId: string;
    headRevisionId: string | null;
    volume: StateVolume | null;
  }>
> {
  const slot = await ensureStateSlot(db, input);
  if (!slot.ok) {
    return {
      ok: false,
      code:
        slot.code === "state_instance_unavailable"
          ? "state_instance_unavailable"
          : "state_slot_not_found",
    };
  }
  await db
    .update(instanceStateSlots)
    .set({ storageMode: "runner_volume", updatedAt: new Date().toISOString() })
    .where(
      and(
        eq(instanceStateSlots.id, slot.value),
        eq(instanceStateSlots.storageMode, "revision"),
        isNull(instanceStateSlots.activeWriterRunId),
        isNull(instanceStateSlots.quarantinedAt),
      ),
    );
  const [row] = await db
    .select({
      storageMode: instanceStateSlots.storageMode,
      headRevisionId: instanceStateSlots.headRevisionId,
    })
    .from(instanceStateSlots)
    .where(eq(instanceStateSlots.id, slot.value))
    .limit(1);
  if (!row) return { ok: false, code: "state_slot_not_found" };
  if (row.storageMode !== "runner_volume") {
    return { ok: false, code: "state_volume_switch_blocked" };
  }
  return {
    ok: true,
    value: {
      slotId: slot.value,
      headRevisionId: row.headRevisionId,
      volume: await readSlotVolume(db, slot.value),
    },
  };
}

/**
 * Place a slot's first volume on `runnerId`. Exactly one volume per slot: a
 * concurrent claim loses on the slot's uniqueness and this returns the
 * winner's. When the winner lives on another Runner the caller must not
 * launch — it would be a second writer target, not a second chance.
 */
export async function claimVolume(
  db: Database,
  input: {
    stateSlotId: string;
    runnerId: string;
    seedRevisionId: string | null;
    capacityBytes?: number;
  },
): Promise<VolumeResult<StateVolume>> {
  await db
    .insert(instanceStateVolumes)
    .values({
      volumeRef: `svol_${ulid()}`,
      stateSlotId: input.stateSlotId,
      runnerId: input.runnerId,
      status: "provisioning",
      seedRevisionId: input.seedRevisionId,
      capacityBytes: input.capacityBytes ?? DEFAULT_STATE_VOLUME_CAPACITY_BYTES,
    })
    .onConflictDoNothing({ target: instanceStateVolumes.stateSlotId });
  const volume = await readSlotVolume(db, input.stateSlotId);
  if (!volume) return { ok: false, code: "state_slot_not_found" };
  if (volume.runnerId !== input.runnerId) {
    return { ok: false, code: "state_volume_placement_conflict" };
  }
  if (volume.status === "missing") {
    return { ok: false, code: "state_volume_missing" };
  }
  return { ok: true, value: volume };
}

/**
 * The resident Runner confirms it created the volume. Fenced to that Runner
 * and to `provisioning`; repeating it on a ready volume is a no-op success.
 */
export async function markVolumeReady(
  db: Database,
  input: { volumeRef: string; runnerId: string },
): Promise<boolean> {
  const now = new Date().toISOString();
  const [updated] = await db
    .update(instanceStateVolumes)
    .set({ status: "ready", provisionedAt: now, updatedAt: now })
    .where(
      and(
        eq(instanceStateVolumes.volumeRef, input.volumeRef),
        eq(instanceStateVolumes.runnerId, input.runnerId),
        eq(instanceStateVolumes.status, "provisioning"),
      ),
    )
    .returning({ volumeRef: instanceStateVolumes.volumeRef });
  if (updated) return true;
  const [current] = await db
    .select({ status: instanceStateVolumes.status })
    .from(instanceStateVolumes)
    .where(
      and(
        eq(instanceStateVolumes.volumeRef, input.volumeRef),
        eq(instanceStateVolumes.runnerId, input.runnerId),
      ),
    )
    .limit(1);
  return current?.status === "ready";
}

/** The resident Runner reports the volume lost. Terminal until an explicit
 *  recovery operation exists. */
export async function markVolumeMissing(
  db: Database,
  input: { volumeRef: string; runnerId: string; reason: string },
): Promise<boolean> {
  const now = new Date().toISOString();
  const [updated] = await db
    .update(instanceStateVolumes)
    .set({
      status: "missing",
      missingAt: now,
      missingReason: input.reason.slice(0, 500),
      updatedAt: now,
    })
    .where(
      and(
        eq(instanceStateVolumes.volumeRef, input.volumeRef),
        eq(instanceStateVolumes.runnerId, input.runnerId),
        inArray(instanceStateVolumes.status, ["provisioning", "ready"]),
      ),
    )
    .returning({ volumeRef: instanceStateVolumes.volumeRef });
  return Boolean(updated);
}

export async function recordVolumeUsage(
  db: Database,
  input: { volumeRef: string; runnerId: string; usageBytes: number },
): Promise<boolean> {
  const now = new Date().toISOString();
  const [updated] = await db
    .update(instanceStateVolumes)
    .set({
      usageBytes: sql`${Math.max(0, Math.floor(input.usageBytes))}`,
      usageMeasuredAt: now,
      updatedAt: now,
    })
    .where(
      and(
        eq(instanceStateVolumes.volumeRef, input.volumeRef),
        eq(instanceStateVolumes.runnerId, input.runnerId),
      ),
    )
    .returning({ volumeRef: instanceStateVolumes.volumeRef });
  return Boolean(updated);
}
