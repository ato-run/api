/**
 * The grant a launching Run gets: its route's Model Sets, the Instance's
 * available input Assets (listed explicitly at grant time), and bounded
 * outputs. Bound to the machine's hand-off generation when the Runner is an
 * on-demand one (the generation placement just wrote).
 */
import {
  createDataGrant,
  DATA_GRANT_MAX_OUTPUT_BYTES,
  DATA_GRANT_MAX_OUTPUTS,
} from "./data_grants";

/** A single-container OCI evaluator with host-boundary delivery and save support. */
export const OCI_DATA_PLANE_CAPABILITIES = [
  "runtime_feature=oci_data_plane_v1",
  "isolation:runtime_launch=host-boundary-v1",
] as const;

export const RUN_DATA_GRANT_MAX_INPUT_ASSETS = 64;

/** Ceiling only: the lease's execution authorization is checked on every request. */
const GRANT_LIFETIME_MS = 6 * 60 * 60 * 1000;

/** Fixed input selection for one launch; later uploads belong to a later Run. */
export async function runInputAssetIds(
  db: D1Database,
  instanceId: string,
  ownerUserId: string,
  limit = RUN_DATA_GRANT_MAX_INPUT_ASSETS,
): Promise<string[]> {
  const assets = await db
    .prepare(
      `SELECT id FROM instance_assets
        WHERE instance_id = ? AND owner_user_id = ? AND status = 'available'
        ORDER BY id LIMIT ?`,
    )
    .bind(instanceId, ownerUserId, limit)
    .all<{ id: string }>();
  return assets.results.map((row) => row.id);
}

export async function createRunDataGrant(
  db: D1Database,
  input: {
    leaseId: string;
    runId: string;
    instanceId: string;
    ownerUserId: string;
    runnerId: string;
    modelSets: { input_id: string; content_ref: string }[];
    /** A launch-time snapshot; omitted by legacy model-only callers. */
    inputAssetIds?: string[];
  },
  now: Date = new Date(),
): Promise<string> {
  const provision = await db
    .prepare(
      `SELECT id, reuse_generation FROM runner_provisions
        WHERE runner_id = ? AND owner_user_id = ? AND state IN ('idle', 'active')
        LIMIT 1`,
    )
    .bind(input.runnerId, input.ownerUserId)
    .first<{ id: string; reuse_generation: number }>();
  const inputAssets =
    input.inputAssetIds ??
    (await runInputAssetIds(db, input.instanceId, input.ownerUserId));
  return createDataGrant(
    db,
    {
      leaseId: input.leaseId,
      runId: input.runId,
      instanceId: input.instanceId,
      ownerUserId: input.ownerUserId,
      runnerId: input.runnerId,
      provision: provision
        ? { id: provision.id, reuseGeneration: provision.reuse_generation }
        : null,
      permissions: {
        model_sets: input.modelSets.map((set) => ({
          input_id: set.input_id,
          digest: set.content_ref,
        })),
        input_assets: inputAssets,
        outputs: {
          max_count: DATA_GRANT_MAX_OUTPUTS,
          max_bytes_each: DATA_GRANT_MAX_OUTPUT_BYTES,
        },
      },
      expiresAt: new Date(now.getTime() + GRANT_LIFETIME_MS).toISOString(),
    },
    now,
  );
}
