import { and, eq } from "drizzle-orm";

import type { Database } from "../../db";
import {
  platformPorts,
  type ManagedCpuPoolEnv,
  type PlatformPlacementPort,
} from "../../core/platform_ports";
import { computeInstances } from "../../db/schema";
import { canonicalJson } from "../execution_contract_v1";
import {
  selectRunnerForLeaseKind,
  selectOperatorManagedRunner,
} from "../connected_runner_select";
import { RUNTIME_LAUNCH_LEASE_KIND } from "../runtime_launch/dispatch";
import { checkProcessRunnable } from "../process_approvals/approvals";
import { privateAdmissionForSchema } from "../compute_runs/private_admission";
import { readRuntimePolicy } from "../execution_authorization";
import { instanceNetworkRequirements } from "../network_authorization";
import {
  resolveComputeExecutionProfile,
  type ComputeExecutionProfile,
} from "./profile";
import {
  resolveBillingOffer,
  type BillingOffer,
  type ExecutionProvider,
} from "./billing";

export type ExecutionBadge = "instant" | "local" | "cloud" | "gpu";
export type ExecutionAvailability = "ready" | "queue" | "unavailable";

export type ExecutionOffer = {
  requirement: ComputeExecutionProfile["requirement"];
  provider: ExecutionProvider;
  badge: ExecutionBadge;
  availability: ExecutionAvailability;
  /** Why `availability` is `unavailable`, in the selector's own words
   *  (`user_runner_unavailable`, `managed_pool_no_capacity`, …). */
  unavailable_reason: string | null;
  estimated_wait_seconds: number | null;
  billing: BillingOffer;
  requires_confirmation: boolean;
  quote_id: string;
  expires_at: string;
};

export type ComputeInstanceExecutionPlan = {
  instanceId: string;
  computeSchemaId: string;
  profile: ComputeExecutionProfile;
  selectedRunnerId: string | null;
  selectedComputeSandbox?: true;
  offer: ExecutionOffer;
  privateAdmission?: Extract<
    Awaited<ReturnType<typeof privateAdmissionForSchema>>,
    { kind: "admitted" }
  >;
};

export type PlanComputeInstanceExecutionResult =
  | { ok: true; plan: ComputeInstanceExecutionPlan }
  | {
      ok: false;
      error:
        | "compute_instance_not_found"
        | "source_result_functional_only"
        | "compute_schema_not_found"
        | "compute_schema_kind_missing"
        | "compute_schema_kind_unsupported"
        | "static_materialization_not_ready"
        | "compute_schema_has_no_process_realization"
        | "process_application_not_approved"
        | "private_process_not_admitted"
        | "private_process_managed_runner_required"
        | "compute_sandbox_unavailable"
        | "gpu_runner_unavailable";
      detail?: unknown;
    };

const OFFER_TTL_MS = 60_000;

function badgeFor(
  profile: ComputeExecutionProfile,
  provider: ExecutionProvider,
): ExecutionBadge {
  if (profile.requirement.accelerator === "gpu") return "gpu";
  if (provider.kind === "browser") return "instant";
  if (provider.kind === "managed_cloud") return "cloud";
  return "local";
}

async function sha256(value: string): Promise<string> {
  const bytes = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)),
  );
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

async function quoteIdFor(
  offer: Omit<ExecutionOffer, "quote_id">,
): Promise<string> {
  return `eq1.${Date.parse(offer.expires_at)}.${await sha256(canonicalJson(offer))}`;
}

async function completeOffer(
  input: Omit<ExecutionOffer, "quote_id">,
): Promise<ExecutionOffer> {
  return { ...input, quote_id: await quoteIdFor(input) };
}

/** Read-only preflight. This function must never allocate a Run or a lease. */
export async function planComputeInstanceExecution(
  db: Database,
  input: {
    instanceId: string;
    userId: string;
    provider?: "personal_runner" | "managed_cloud";
    poolEnv?: ManagedCpuPoolEnv;
    /** Admission reuses the quote's exact expiry when recomputing its hash. */
    expiresAt?: string;
  },
): Promise<PlanComputeInstanceExecutionResult> {
  const [instance] = await db
    .select({
      id: computeInstances.id,
      schemaId: computeInstances.currentSchemaId,
    })
    .from(computeInstances)
    .where(
      and(
        eq(computeInstances.id, input.instanceId),
        eq(computeInstances.ownerUserId, input.userId),
        eq(computeInstances.status, "active"),
      ),
    )
    .limit(1);
  if (!instance) {
    return { ok: false, error: "compute_instance_not_found" };
  }

  const resolved = await resolveComputeExecutionProfile(db, instance.schemaId);
  if (!resolved.ok) return resolved;
  const profile = resolved.profile;
  const expiresAt =
    input.expiresAt ?? new Date(Date.now() + OFFER_TTL_MS).toISOString();

  if (profile.requirement.evaluator === "browser") {
    const provider = { kind: "browser" } as const;
    const offer = await completeOffer({
      requirement: profile.requirement,
      provider,
      badge: badgeFor(profile, provider),
      availability: "ready",
      unavailable_reason: null,
      estimated_wait_seconds: 0,
      billing: resolveBillingOffer(provider),
      requires_confirmation: false,
      expires_at: expiresAt,
    });
    return {
      ok: true,
      plan: {
        instanceId: instance.id,
        computeSchemaId: instance.schemaId,
        profile,
        selectedRunnerId: null,
        offer,
      },
    };
  }

  // ato-api#631: a process App runs while it is approved. Checked in the
  // shared plan, so the quote a person confirms and the launch that consumes
  // it cannot disagree.
  const approval = await checkProcessRunnable(db, instance.schemaId);
  const privateAdmission = await privateAdmissionForSchema(
    db,
    instance.schemaId,
    input.userId,
  );
  if (privateAdmission.kind === "blocked")
    return { ok: false, error: "private_process_not_admitted" };
  if (privateAdmission.kind === "admitted") {
    const realization = profile.processRealization;
    if (
      input.poolEnv?.PRIVATE_UNTRUSTED_PROCESS_ENABLED !== "true" ||
      !realization ||
      profile.requirement.accelerator !== "none" ||
      realization.stateSlots.length !== 0 ||
      realization.exportedPorts.length !== 1 ||
      realization.exportedPorts[0].protocol !== "http"
    )
      return { ok: false, error: "private_process_not_admitted" };
    if (input.provider !== "managed_cloud")
      return { ok: false, error: "private_process_managed_runner_required" };
  } else if (!approval.ok) return { ok: false, error: approval.error };

  // The platform's own compute placement, decided by the port; a self-hosted
  // installation answers no and keeps the Runner offer path below.
  if (input.provider === "managed_cloud" &&
    await platformPorts().platformPlacement.computeSandboxSelected(
      input.poolEnv as unknown as Parameters<
        PlatformPlacementPort["computeSandboxSelected"]
      >[0],
      instance.id,
    )) {
    if (privateAdmission.kind === "admitted" || profile.requirement.accelerator !== "none" ||
      !(await platformPorts().platformPlacement.supportsComputeRealization(profile.processRealization)))
      return { ok: false, error: "compute_sandbox_unavailable" };
    const [policy, network] = await Promise.all([readRuntimePolicy(db, instance.id), instanceNetworkRequirements(db, instance.id)]);
    if (policy.mode !== "on_demand" || network.hasEgress || network.fixedRunnerId || network.fixedRunnerConflict) {
      return { ok: false, error: "compute_sandbox_unavailable" };
    }
    const provider = { kind: "managed_cloud" } as const;
    const offer = await completeOffer({ requirement: profile.requirement, provider, badge: badgeFor(profile, provider),
      availability: "ready", unavailable_reason: null, estimated_wait_seconds: null,
      billing: resolveBillingOffer(provider), requires_confirmation: true, expires_at: expiresAt });
    return { ok: true, plan: { instanceId: instance.id, computeSchemaId: instance.schemaId,
      profile, selectedRunnerId: null, selectedComputeSandbox: true, offer } };
  }

  const requiredCapabilities = [RUNTIME_LAUNCH_LEASE_KIND];
  if (privateAdmission.kind === "admitted")
    requiredCapabilities.push(
      "runtime_feature=private_isolated_bounded_process_v1",
      "isolation:runtime_launch=untrusted-v1",
    );
  if (profile.requirement.accelerator === "gpu") {
    requiredCapabilities.push("gpu");
  }
  // Resolve the requested execution boundary before inspecting capacity.
  // Omitted provider retains the existing owner-local default; never relocate
  // a workload merely because its personal runner is offline.
  const provider: ExecutionProvider = {
    kind: input.provider ?? "personal_runner",
  };
  const selection = {
    leaseKind: RUNTIME_LAUNCH_LEASE_KIND,
    requiredCapabilities,
  };
  const selected =
    provider.kind === "personal_runner"
      ? await selectRunnerForLeaseKind(db, {
          ...selection,
          userId: input.userId,
        })
      : privateAdmission.kind === "admitted"
        ? await selectOperatorManagedRunner(db, { ...selection, poolId: "private-isolated", slotAccounting: "until_stopped" })
        : await platformPorts().placement.selectManagedRunner(
          db,
          selection,
          input.poolEnv,
          input.userId,
        );
  if (!selected.ok && profile.requirement.accelerator === "gpu") {
    return { ok: false, error: "gpu_runner_unavailable", detail: selected };
  }

  const offer = await completeOffer({
    requirement: profile.requirement,
    provider,
    badge: badgeFor(profile, provider),
    availability: selected.ok ? "ready" : "unavailable",
    unavailable_reason: selected.ok ? null : selected.error,
    estimated_wait_seconds: null,
    billing: resolveBillingOffer(provider),
    requires_confirmation: provider.kind === "managed_cloud",
    expires_at: expiresAt,
  });
  return {
    ok: true,
    plan: {
      instanceId: instance.id,
      computeSchemaId: instance.schemaId,
      profile,
      selectedRunnerId: selected.ok ? selected.runnerId : null,
      offer,
      ...(privateAdmission.kind === "admitted" ? { privateAdmission } : {}),
    },
  };
}
