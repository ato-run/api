/**
 * Host resources a Runner measured, and the admission rule that reads them.
 *
 * The one rule that matters: a quantity with no trustworthy source is
 * UNKNOWN, and unknown never satisfies a stated floor. `/proc/meminfo` is
 * accepted from the Runner as a diagnostic and is not an admission input —
 * inside a container it describes the host.
 */
import { eq } from "drizzle-orm";
import { z } from "zod";

import type { Database } from "../db";
import { runnerHostResources } from "../db/schema";
import type { RunnerRequirement } from "./runner_provisioning";
import { computeConnectionCapabilitiesSchema } from "./open_compute_protocol";

const quantity = z.number().int().min(0).max(100_000_000).nullable();

export const hostResourcesSchema = z.object({
  connection: computeConnectionCapabilitiesSchema.optional(),
  memory: z
    .object({
      cgroup_limit_mib: quantity.optional(),
      cgroup_source: z.enum(["cgroup_v2", "cgroup_v1"]).nullable().optional(),
      proc_meminfo_mib: quantity.optional(),
    })
    .optional(),
  cpu: z
    .object({
      cgroup_quota_millis: quantity.optional(),
      online: quantity.optional(),
    })
    .optional(),
  scratch_mib: quantity.optional(),
  accelerators: z
    .array(
      z.object({
        vendor: z.literal("nvidia"),
        vram_mib: z.number().int().min(1).max(10_000_000),
        driver: z.string().max(64),
      }),
    )
    .max(16)
    .optional(),
});

export type HostResources = z.infer<typeof hostResourcesSchema>;

export async function recordHostResources(
  db: Database,
  runnerId: string,
  resources: HostResources,
): Promise<void> {
  const resourcesJson = JSON.stringify(resources);
  const reportedAt = new Date().toISOString();
  await db
    .insert(runnerHostResources)
    .values({ runnerId, resourcesJson, reportedAt })
    .onConflictDoUpdate({
      target: runnerHostResources.runnerId,
      set: { resourcesJson, reportedAt },
    });
}

export async function readHostResources(
  db: Database,
  runnerId: string,
): Promise<HostResources | null> {
  const [row] = await db
    .select({
      resourcesJson: runnerHostResources.resourcesJson,
      reportedAt: runnerHostResources.reportedAt,
    })
    .from(runnerHostResources)
    .where(eq(runnerHostResources.runnerId, runnerId))
    .limit(1);
  if (!row) return null;
  const reported = Date.parse(row.reportedAt);
  // Heartbeat liveness does not make an old resource sample current. Never
  // admit from a previous host/GPU or from an ignored malformed report.
  if (
    !Number.isFinite(reported) ||
    reported > Date.now() + 30_000 ||
    Date.now() - reported > 120_000
  )
    return null;
  try {
    const parsed = hostResourcesSchema.safeParse(JSON.parse(row.resourcesJson));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

/**
 * Memory the workload can actually use: the smaller of the Runner's finite
 * cgroup limit and the provider's reported allocation, using whichever exist.
 * Null when neither exists. `/proc/meminfo` is deliberately not consulted.
 */
export function effectiveMemoryMib(input: {
  cgroupLimitMib: number | null | undefined;
  providerMemoryMib: number | null | undefined;
}): number | null {
  const known = [input.cgroupLimitMib, input.providerMemoryMib].filter(
    (value): value is number =>
      typeof value === "number" && Number.isFinite(value) && value > 0,
  );
  return known.length > 0 ? Math.min(...known) : null;
}

export type AdmissionResult =
  | { ok: true }
  | {
      ok: false;
      /** The first dimension that failed. */
      dimension: "memory" | "scratch" | "accelerator";
      /** `unknown`: no trustworthy measurement. `insufficient`: measured, too small. */
      reason: "unknown" | "insufficient";
    };

/**
 * Does this host satisfy the requirement? Every stated floor needs a
 * measurement at or above it; a missing measurement fails as `unknown`.
 */
export function admitHost(
  requirement: RunnerRequirement,
  host: { resources: HostResources | null; providerMemoryMib: number | null },
): AdmissionResult {
  if (requirement.minMemoryMib) {
    const memory = effectiveMemoryMib({
      cgroupLimitMib: host.resources?.memory?.cgroup_limit_mib,
      providerMemoryMib: host.providerMemoryMib,
    });
    if (memory === null)
      return { ok: false, dimension: "memory", reason: "unknown" };
    if (memory < requirement.minMemoryMib) {
      return { ok: false, dimension: "memory", reason: "insufficient" };
    }
  }
  if (requirement.minScratchMib) {
    const scratch = host.resources?.scratch_mib;
    if (typeof scratch !== "number") {
      return { ok: false, dimension: "scratch", reason: "unknown" };
    }
    if (scratch < requirement.minScratchMib) {
      return { ok: false, dimension: "scratch", reason: "insufficient" };
    }
  }
  const wanted = requirement.accelerators?.[0];
  if (wanted) {
    const devices = host.resources?.accelerators;
    if (!devices)
      return { ok: false, dimension: "accelerator", reason: "unknown" };
    const fitting = devices.filter(
      (device) =>
        device.vendor === wanted.vendor && device.vram_mib >= wanted.minVramMib,
    );
    if (fitting.length < wanted.count) {
      return { ok: false, dimension: "accelerator", reason: "insufficient" };
    }
  }
  return { ok: true };
}
