/**
 * Where an Instance's process runs, as its owner confirmed it (ato-api#632).
 *
 * The execution boundary — a personal Runner or ato.run's managed pool — and
 * who pays for it are decided once, by the owner, against a fresh quote. Every
 * later start reads that decision: an explicit launch, a cold request on the
 * App's URL, a resume from sleep, the first request after an update. None of
 * them picks a default, and none of them moves the App to the other boundary
 * because the confirmed one is full or offline.
 *
 * The decision is not a standing permission. Each launch re-checks the payer,
 * the managed entitlement, the implementation approval and runner capacity.
 *
 * M1 state is a State Revision in object storage, so a placement does not
 * pin a host. A location-bound volume (M3) adds that constraint on top of this
 * record rather than replacing it.
 */

import { eq, inArray } from "drizzle-orm";

import { selectInD1Chunks } from "../../db/batch";
import type { Database } from "../../db";
import type { ManagedCpuPoolEnv } from "../../core/platform_ports";
import { computeInstanceExecutionPlacements } from "../../db/process_execution_schema";
import { platformPorts } from "../../core/platform_ports";
import { admitComputeInstanceExecution } from "./admission";

export type PlacementProvider = "personal_runner" | "managed_cloud";

export type ExecutionPlacementView = {
  provider: PlacementProvider;
  payer_user_id: string;
  approved_by_user_id: string;
  approved_at: string;
  updated_at: string;
};

function viewOf(
  row: typeof computeInstanceExecutionPlacements.$inferSelect,
): ExecutionPlacementView {
  return {
    provider: row.provider,
    payer_user_id: row.payerUserId,
    approved_by_user_id: row.approvedByUserId,
    approved_at: row.approvedAt,
    updated_at: row.updatedAt,
  };
}

export async function readExecutionPlacement(
  db: Database,
  instanceId: string,
): Promise<ExecutionPlacementView | null> {
  return (
    (await readExecutionPlacements(db, [instanceId])).get(instanceId) ?? null
  );
}

export async function readExecutionPlacements(
  db: Database,
  instanceIds: string[],
): Promise<Map<string, ExecutionPlacementView>> {
  const rows = await selectInD1Chunks([...new Set(instanceIds)], (ids) =>
    db
      .select()
      .from(computeInstanceExecutionPlacements)
      .where(
        inArray(computeInstanceExecutionPlacements.computeInstanceId, ids),
      ),
  );
  return new Map(rows.map((row) => [row.computeInstanceId, viewOf(row)]));
}

export type ConfirmPlacementResult =
  | { ok: true; placement: ExecutionPlacementView }
  | {
      ok: false;
      error:
        | "execution_quote_invalid"
        | "execution_quote_expired"
        | "execution_quote_stale"
        | "execution_placement_not_applicable"
        | "cloud_entitlement_required";
      status: 400 | 402 | 409;
    };

/**
 * Record the owner's choice, but only against the quote they were shown.
 *
 * The quote is recomputed server-side and must match exactly, so a stale
 * screen, a different provider or an Instance that is no longer the caller's
 * cannot confirm anything. A Browser App has no boundary to choose.
 */
export async function confirmExecutionPlacement(
  db: Database,
  input: {
    instanceId: string;
    userId: string;
    provider: PlacementProvider;
    quoteId: string;
    allowFreeManagedCpu?: boolean;
    poolEnv?: ManagedCpuPoolEnv;
  },
): Promise<ConfirmPlacementResult> {
  const admitted = await admitComputeInstanceExecution(db, {
    instanceId: input.instanceId,
    userId: input.userId,
    quoteId: input.quoteId,
    provider: input.provider,
    poolEnv: input.poolEnv,
  });
  if (!admitted.ok)
    return {
      ok: false,
      error: admitted.error,
      status: admitted.error === "execution_quote_invalid" ? 400 : 409,
    };
  if (admitted.plan.offer.provider.kind !== input.provider)
    return {
      ok: false,
      error: "execution_placement_not_applicable",
      status: 409,
    };
  if (
    input.provider === "managed_cloud" &&
    !(
      input.allowFreeManagedCpu &&
      admitted.plan.profile.requirement.accelerator !== "gpu"
    ) &&
    !(await platformPorts().entitlements.activePlan(db, input.userId))
  )
    return { ok: false, error: "cloud_entitlement_required", status: 402 };

  const now = new Date().toISOString();
  const [row] = await db
    .insert(computeInstanceExecutionPlacements)
    .values({
      computeInstanceId: input.instanceId,
      provider: input.provider,
      payerUserId: input.userId,
      approvedByUserId: input.userId,
      approvedAt: now,
      updatedAt: now,
    })
    .onConflictDoUpdate({
      target: computeInstanceExecutionPlacements.computeInstanceId,
      set: {
        provider: input.provider,
        payerUserId: input.userId,
        approvedByUserId: input.userId,
        approvedAt: now,
        updatedAt: now,
      },
    })
    .returning();
  return { ok: true, placement: viewOf(row) };
}
