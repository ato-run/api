import type { Context } from "hono";
import type { AppEnv } from "../bindings";
import { createDb } from "../db";
import { ownedNativePresentations } from "../services/compute_instances/native_presentation";
import {
  listComputeInstances,
  withRuntimeStates,
} from "../services/compute_instances/instances";
import { readRuntimePolicies } from "../services/execution_authorization";

export async function listLibraryInstances(
  c: Context<AppEnv>,
  ownerUserId: string,
  baseHost: string,
) {
  const db = createDb(c.env.DB);
  const started = performance.now();
  const instances = await listComputeInstances(db, {
    ownerUserId,
    baseHost,
  });
  const listed = performance.now();
  const [enriched, policies, nativePresentations] = await Promise.all([
    withRuntimeStates(db, instances),
    readRuntimePolicies(
      db,
      instances.map((instance) => instance.instance_id),
    ),
    ownedNativePresentations(c.env.DB, ownerUserId),
  ]);
  c.header("Cache-Control", "private, no-store");
  c.header(
    "Server-Timing",
    `library_list;dur=${(listed - started).toFixed(1)}, library_runtime;dur=${(performance.now() - listed).toFixed(1)}`,
  );
  return c.json({
    instances: enriched.map((instance) => ({
      ...instance,
      runtime_policy: policies.get(instance.instance_id)!,
      ...(instance.role === "owner"
        ? nativePresentations.get(instance.instance_id)
        : undefined),
    })),
  });
}
