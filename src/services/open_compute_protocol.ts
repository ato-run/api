import { z } from "zod";

/** Realization/control-plane contract. Never part of Capsule identity. */
export const OPEN_COMPUTE_VERSION = "ato.open-compute/1" as const;
export const protocolVersionsSchema = z
  .array(z.string().min(1).max(64))
  .min(1)
  .max(8);

export function negotiateComputeProtocol(versions?: readonly string[]) {
  if (versions === undefined) return { ok: true, selected: null } as const;
  return versions.includes(OPEN_COMPUTE_VERSION)
    ? ({ ok: true, selected: OPEN_COMPUTE_VERSION } as const)
    : ({ ok: false, error: "compute_protocol_unsupported" } as const);
}

/** Management authority comes from the enrollment receipt, never heartbeat
 * input. Legacy reports may omit the connection document altogether.
 */
export function connectionModeMatchesManagement(
  mode: "provider_managed" | "user_attached" | undefined,
  managementKind: string,
): boolean {
  return (
    mode === undefined ||
    (mode === "user_attached" && managementKind === "user_managed") ||
    (mode === "provider_managed" && managementKind === "ato_managed")
  );
}

/** Unknown is explicit. Optional resource lifecycle operations are never inferred. */
export const computeConnectionCapabilitiesSchema = z
  .object({
    version: z.literal(OPEN_COMPUTE_VERSION),
    mode: z.enum(["provider_managed", "user_attached"]),
    execution: z.array(z.enum(["process", "oci"])).max(2),
    isolation: z.array(z.enum(["untrusted-v1", "host-boundary-v1"])).max(2),
    control: z.literal("outbound_poll"),
    surface: z.enum(["direct_http", "none", "unknown"]),
    storage: z.enum(["persistent", "ephemeral", "unknown"]),
    lifetime_seconds: z.number().int().positive().max(31_536_000).nullable(),
    interruptible: z.boolean().nullable(),
    lifecycle: z
      .object({
        provision: z.boolean(),
        delete_host: z.boolean(),
        pricing: z.boolean(),
      })
      .strict(),
  })
  .strict()
  .superRefine((value, context) => {
    if (
      value.mode === "user_attached" &&
      (value.lifecycle.provision || value.lifecycle.delete_host)
    ) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["lifecycle"],
        message: "attached hosts are never provisioned or deleted by Ato",
      });
    }
  });

export const openComputeProtocol = {
  versions: [OPEN_COMPUTE_VERSION],
  enrollment: {
    mint: "/v1/runners/attach-enrollments",
    exchange: "/v1/runners/enroll",
    ttl_seconds: 600,
    single_use: true,
  },
  control: {
    heartbeat: "/v1/runners/{runner_id}/heartbeat",
    claim: "/v1/runners/{runner_id}/leases/next",
    transport: "outbound_poll",
  },
  operations: {
    status: "/v1/runner-leases/{lease_id}/status",
    cancel: "/v1/runs/{run_id}/stop",
    control: "/v1/runner-leases/{lease_id}/control",
    stopped: "/v1/runner-leases/{lease_id}/stopped",
  },
  identity: "placement_is_not_capsule_identity",
  unknown_capability: "does_not_satisfy_requirement",
  attached_host_deletion: false,
} as const;
