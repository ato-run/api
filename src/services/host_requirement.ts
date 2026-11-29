/**
 * A route's host condition, as Ato Rust bound it into `BoundDerivation
 * .requirements.host` and the bundle validator projected it into the route
 * report.
 *
 * This module only transports and renames. It never adds a quantity the route
 * did not state, never fills a default, and never derives one condition from
 * another (no "a GPU route needs N GiB"). The Rust authority owns the meaning
 * and the validation; the schema below only bounds the DTO and refuses shapes
 * the authority would not have produced.
 */
import { z } from "zod";

import type { RunnerRequirement } from "./runner_provisioning";

export const hostRequirementSchema = z
  .object({
    os: z.literal("linux"),
    arch: z.enum(["x86_64", "aarch64"]),
    accelerators: z
      .array(
        z
          .object({
            vendor: z.literal("nvidia"),
            count: z.number().int().min(1).max(16),
            min_vram_mib: z
              .number()
              .int()
              .min(1)
              .max(1 << 20),
          })
          .strict(),
      )
      .max(4)
      .optional(),
    min_memory_mib: z
      .number()
      .int()
      .min(1)
      .max(16 * (1 << 20))
      .optional(),
    min_scratch_mib: z
      .number()
      .int()
      .min(1)
      .max(2 ** 30)
      .optional(),
  })
  .strict();

export type HostRequirementWire = z.infer<typeof hostRequirementSchema>;

/** Field-for-field projection into the provider-facing requirement. */
export function projectHostRequirement(
  host: HostRequirementWire,
): RunnerRequirement {
  return {
    os: host.os,
    arch: host.arch,
    ...(host.accelerators?.length
      ? {
          accelerators: host.accelerators.map((accelerator) => ({
            vendor: accelerator.vendor,
            count: accelerator.count,
            minVramMib: accelerator.min_vram_mib,
          })),
        }
      : {}),
    ...(host.min_memory_mib !== undefined
      ? { minMemoryMib: host.min_memory_mib }
      : {}),
    ...(host.min_scratch_mib !== undefined
      ? { minScratchMib: host.min_scratch_mib }
      : {}),
  };
}
