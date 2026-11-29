import { requiresExplicitRunnerAssignment } from "./explicit_runner_assignment";
/**
 * Connected Runner selection for owner-initiated launches (/v1/launches).
 *
 * The /open flow picks a provider for the user's intent ("open this capsule").
 * For NATIVE-INFERENCE (Dockerless local-LLM) capsules, Managed Cloud (Fly) has
 * no GPU, so when the connected-runner-open flag is on we route the launch to one
 * of the user's OWN enrolled Connected Runners instead. This helper chooses that
 * runner with the SAME honesty rules the lease scheduler already enforces:
 *
 *   - active (not revoked) AND owned by this user,
 *   - advertised `supported_lease_kinds_json` includes the requested lease kind
 *     (so we never hand a runner a command it would reject on-device),
 *   - online (heartbeat within the live window) — never dispatch to a dark runner,
 *   - has a non-loopback `public_base_url` — required to surface a cross-device
 *     ready URL (`<slug>.app.ato.run`); without it the run could never be opened,
 *   - has a FREE slot: its currently-open lease count (the authoritative in-use
 *     measure, mirroring GET /leases/next) is below its effective max slots.
 *
 * It returns the chosen runner id or a typed reason. It performs NO writes — the
 * caller dispatches the run + lease (see external_runner_dispatch). The capacity
 * check is best-effort (a racing claim could still fill the slot); the lease
 * scheduler's own per-claim capacity gate stays the hard backstop.
 */
import { and, eq, inArray, isNull, lte, sql } from "drizzle-orm";

import type { Database } from "../db";
import { runnerDevices, runnerLeases, runnerProvisions } from "../db/schema";
import type { RunnerRequirement } from "./runner_provisioning";
import { admitHost, readHostResources } from "./runner_host_resources";
import { supportsSharedIsolation } from "./runner_isolation";
import {
  OPEN_LEASE_STATUSES,
  effectiveMaxSlots,
  isOnline,
  leaseConsumesCapacityAt,
} from "../routes/runners";
import { RESTORE_SNAPSHOT_PREVIEW_LEASE_KIND } from "./external_runner_dispatch";
import {
  snapshotCodecCompatible,
  snapshotHardwareCompatible,
} from "./hardware_contract";
import {
  negotiateSessionSurface,
  parseRunnerSurfaceAdvertisement,
  type AcceptedSessionSurface,
  type SelectedSessionSurface,
  type SessionSurfaceKind,
  type SessionSurfaceRequirement,
} from "./session_surface";

type SlotAccounting = "claimed" | "assigned" | "until_stopped";

type RunnerDeviceRow = typeof runnerDevices.$inferSelect;
export type SessionSurfaceSelectionParams = {
  requirement?: SessionSurfaceRequirement | null;
  accepted: AcceptedSessionSurface[];
  preferredKind?: SessionSurfaceKind | null;
};
type SessionSurfaceCandidate = {
  runner: RunnerDeviceRow;
  selected?: SelectedSessionSurface;
};

/** A runner has a free slot when its currently-open lease count (the authoritative
 *  in-use measure, mirroring GET /leases/next) is below its effective max slots.
 *  Shared by the owner-scoped and owner-less (preview) selectors so both gate
 *  capacity identically. */
async function runnerHasFreeSlot(
  db: Database,
  runner: RunnerDeviceRow,
  accounting: SlotAccounting = "claimed",
): Promise<boolean> {
  const openLeases = await db
    .select({ id: runnerLeases.id })
    .from(runnerLeases)
    .where(
      and(
        eq(runnerLeases.runnerId, runner.id),
        accounting === "until_stopped"
          ? sql`(${runnerLeases.status} IN ('pending','claimed','preparing','needs_consent','running','ready') OR (${runnerLeases.claimedAt} IS NOT NULL AND ${runnerLeases.stoppedAt} IS NULL AND ${runnerLeases.status} NOT IN ('stopped','completed')))`
          : inArray(runnerLeases.status, accounting === "assigned" ? ["pending", ...OPEN_LEASE_STATUSES] : [...OPEN_LEASE_STATUSES]),
      ),
    );
  return openLeases.length < effectiveMaxSlots(runner.maxSlots);
}

function normalizedArchitecture(
  value: string | null | undefined,
): string | null {
  switch (value?.toLowerCase()) {
    case "amd64":
    case "x86_64":
      return "amd64";
    case "arm64":
    case "aarch64":
      return "arm64";
    default:
      return value?.toLowerCase() ?? null;
  }
}

export function runnerMatchesPlatform(
  runner: Pick<RunnerDeviceRow, "os" | "arch">,
  requiredOs?: string | null,
  requiredArch?: string | null,
): boolean {
  return (
    (requiredOs == null ||
      runner.os?.toLowerCase() === requiredOs.toLowerCase()) &&
    (requiredArch == null ||
      normalizedArchitecture(runner.arch) ===
        normalizedArchitecture(requiredArch))
  );
}

/** Parse the runner's advertised `supported_lease_kinds_json` defensively: a
 *  corrupt value must never crash selection, only fail the capability filter.
 *  (Same contract as runs.ts / runner_leases — exported so lease-dispatching
 *  routes share one parser instead of re-implementing it.) */
export function parseSupportedLeaseKinds(
  raw: string | null | undefined,
): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((v): v is string => typeof v === "string")
      : [];
  } catch {
    return [];
  }
}

export type SelectRunnerResult =
  | {
      ok: true;
      runnerId: string;
      /** Hardware Binding Layer (review Blocker 2 — RFC-required audit
       *  telemetry): which compatibility mode the winning runner satisfied.
       *  Undefined when hardwareContractId/snapshotCodecId wasn't passed (the
       *  corresponding gate never ran). Every runner surviving
       *  applyHardwareAndCodecGates' hardware stage shares the SAME mode (the
       *  2-stage filter picks one bucket exclusively), so this reflects the
       *  actual winning runner unambiguously. Callers should log this — it is
       *  the only record of "why did this restore go to a legacy runner
       *  instead of a contract-aware one" after the fact. */
      hardwareCompatMode?: "contract_match" | "legacy_passthrough";
      /** Same idea for the codec gate. Always "codec_match" when set — codec
       *  has no passthrough mode, so there is only one way to pass it. */
      codecCompatMode?: "codec_match";
      sessionSurface?: SelectedSessionSurface;
    }
  | {
      ok: false;
      error:
        | "user_runner_unavailable"
        | "managed_pool_unavailable"
        | "user_runner_no_capacity"
        | "managed_pool_no_capacity"
        | "no_host_compatible_runner"
        | "no_public_base"
        | "no_hardware_compatible_runner"
        | "no_codec_compatible_runner"
        | "invalid_runner_surface_advertisement"
        | "empty_runner_surface_advertisement"
        | "no_session_surface_compatible_runner";
    };

export type SelectSpecificUserRunnerResult =
  | Extract<SelectRunnerResult, { ok: true }>
  | {
      ok: false;
      error:
        | "runner_not_found"
        | "user_runner_unavailable"
        | "user_runner_no_capacity"
        | "runtime_not_supported"
        | "no_public_base"
        | "no_hardware_compatible_runner"
        | "no_codec_compatible_runner"
        | "invalid_runner_surface_advertisement"
        | "empty_runner_surface_advertisement"
        | "no_session_surface_compatible_runner";
    };

/**
 * Hardware Binding Layer (RFCs hardware-contract-registry / snapshot-codec-registry):
 * narrow `capableOnline` by codec compatibility (independent 3rd gate, no
 * passthrough — checked FIRST, since it is the more fundamental constraint: a
 * runner that never advertised a codec cannot decode it, whereas hardware
 * always has an exact-host legacy fallback) and then by hardware compatibility
 * (2-stage: prefer `contract_match` over `legacy_passthrough`, so a
 * contract-aware runner is never passed over for a legacy one that merely
 * happened to be checked first).
 *
 * Returns the narrowed candidate pool, or a typed error when either gate
 * empties the pool. Both `hardwareContractId`/`snapshotCodecId` are optional —
 * omitting either skips that gate entirely, preserving today's behavior for
 * callers that don't (yet) thread snapshot identity through.
 */
function applyHardwareAndCodecGates(
  candidates: RunnerDeviceRow[],
  params: {
    hardwareContractId?: string | null;
    snapshotCodecId?: string | null;
  },
):
  | {
      ok: true;
      pool: RunnerDeviceRow[];
      hardwareCompatMode?: "contract_match" | "legacy_passthrough";
      codecCompatMode?: "codec_match";
    }
  | {
      ok: false;
      error: "no_hardware_compatible_runner" | "no_codec_compatible_runner";
    } {
  let pool = candidates;
  let codecCompatMode: "codec_match" | undefined;
  let hardwareCompatMode: "contract_match" | "legacy_passthrough" | undefined;

  if (params.snapshotCodecId !== undefined) {
    const snapshot = { snapshotCodecId: params.snapshotCodecId };
    pool = pool.filter((r) => snapshotCodecCompatible(snapshot, r).compatible);
    if (pool.length === 0)
      return { ok: false, error: "no_codec_compatible_runner" };
    codecCompatMode = "codec_match";
  }

  if (params.hardwareContractId !== undefined) {
    const snapshot = { hardwareContractId: params.hardwareContractId };
    const withCompat = pool.map((r) => ({
      runner: r,
      compat: snapshotHardwareCompatible(snapshot, r),
    }));
    const contractMatch = withCompat.filter(
      (x) => x.compat.compatible && x.compat.mode === "contract_match",
    );
    if (contractMatch.length > 0) {
      pool = contractMatch.map((x) => x.runner);
      hardwareCompatMode = "contract_match";
    } else {
      const legacyPassthrough = withCompat.filter(
        (x) => x.compat.compatible && x.compat.mode === "legacy_passthrough",
      );
      if (legacyPassthrough.length === 0)
        return { ok: false, error: "no_hardware_compatible_runner" };
      pool = legacyPassthrough.map((x) => x.runner);
      hardwareCompatMode = "legacy_passthrough";
    }
  }

  return { ok: true, pool, hardwareCompatMode, codecCompatMode };
}

function applySessionSurfaceGate(
  candidates: RunnerDeviceRow[],
  params?: SessionSurfaceSelectionParams,
):
  | { ok: true; pool: SessionSurfaceCandidate[] }
  | {
      ok: false;
      error:
        | "invalid_runner_surface_advertisement"
        | "empty_runner_surface_advertisement"
        | "no_session_surface_compatible_runner";
    } {
  if (!params) {
    return {
      ok: true,
      pool: candidates.map((runner) => ({ runner })),
    };
  }

  const pool: SessionSurfaceCandidate[] = [];
  let invalidSurfaceAdvertisements = 0;
  let emptySurfaceAdvertisements = 0;
  for (const runner of candidates) {
    const negotiation = negotiateSessionSurface({
      requirement: params.requirement,
      accepted: params.accepted,
      runnerAdvertisement: parseRunnerSurfaceAdvertisement(
        runner.supportedSessionSurfacesJson,
      ),
      preferredKind: params.preferredKind,
    });
    if (negotiation.ok) {
      pool.push({ runner, selected: negotiation.selected });
    } else if (negotiation.error === "invalid_runner_surface_advertisement") {
      invalidSurfaceAdvertisements += 1;
    } else if (negotiation.error === "empty_runner_surface_advertisement") {
      emptySurfaceAdvertisements += 1;
    }
  }
  if (pool.length > 0) return { ok: true, pool };
  return {
    ok: false,
    error:
      invalidSurfaceAdvertisements === candidates.length
        ? "invalid_runner_surface_advertisement"
        : emptySurfaceAdvertisements === candidates.length
          ? "empty_runner_surface_advertisement"
          : "no_session_surface_compatible_runner",
  };
}

/**
 * Choose one of the user's Connected Runners that can host a lease of the given
 * kind right now. Returns the first eligible runner with a free slot.
 *
 * Error precedence (most actionable first):
 *   - `no_runner`                     — the user has no active+online runner
 *                                        advertising the kind.
 *   - `no_codec_compatible_runner`    — a capable+online runner exists, but
 *                                        none can decode the snapshot's codec
 *                                        (checked before hardware — see
 *                                        applyHardwareAndCodecGates).
 *   - `no_hardware_compatible_runner` — codec-compatible runners exist, but
 *                                        none advertises (or legacy-passes)
 *                                        the snapshot's named hardware contract.
 *   - `no_public_base`                — a capable+online+compatible runner
 *                                        exists, but none has a public base URL
 *                                        (so no run could ever be opened
 *                                        cross-device).
 *   - `no_capacity`                   — capable, online, compatible,
 *                                        public-base runners exist but all are
 *                                        at their slot ceiling.
 */
export async function selectRunnerForLeaseKind(
  db: Database,
  params: {
    userId: string;
    leaseKind: string;
    hardwareContractId?: string | null;
    snapshotCodecId?: string | null;
    requiredCapabilities?: readonly string[];
    requiredOs?: string | null;
    requiredArch?: string | null;
    sessionSurface?: SessionSurfaceSelectionParams;
  },
): Promise<SelectRunnerResult> {
  const now = new Date();

  // Active + owned. Capability / online / public-base / capacity are filtered in
  // code (the heartbeat window is time-relative and slot use needs a lease count).
  const owned = await db
    .select()
    .from(runnerDevices)
    .where(
      and(
        eq(runnerDevices.userId, params.userId),
        eq(runnerDevices.managementKind, "user_managed"),
        eq(runnerDevices.status, "active"),
      ),
    );

  // Capable + online first. This set decides whether the blocker is "no runner
  // at all" vs a more specific public-base / capacity problem on a runner that
  // could otherwise run it.
  // A drained runner (operator /drain) is NOT a candidate for new leases; its
  // existing in-flight leases keep running, but it takes on no new work.
  const capableOnline = owned.filter(
    (r) =>
      r.drainedAt == null &&
      !requiresExplicitRunnerAssignment(r.capabilitiesJson) &&
      parseSupportedLeaseKinds(r.supportedLeaseKindsJson).includes(
        params.leaseKind,
      ) &&
      (params.requiredCapabilities ?? []).every((capability) =>
        parseSupportedLeaseKinds(r.capabilitiesJson).includes(capability),
      ) &&
      runnerMatchesPlatform(r, params.requiredOs, params.requiredArch) &&
      isOnline(r, now),
  );
  if (capableOnline.length === 0)
    return { ok: false, error: "user_runner_unavailable" };

  const gated = applyHardwareAndCodecGates(capableOnline, params);
  if (!gated.ok) return gated;

  const surfaceGated = applySessionSurfaceGate(
    gated.pool,
    params.sessionSurface,
  );
  if (!surfaceGated.ok) return surfaceGated;

  const withPublicBase = surfaceGated.pool.filter(
    ({ runner }) =>
      runner.publicBaseUrl != null && runner.publicBaseUrl.trim() !== "",
  );
  if (withPublicBase.length === 0) {
    return { ok: false, error: "no_public_base" };
  }

  // Among capable+online+public-base runners, pick the first with a free slot.
  // "In use" = this API's own open-lease count for the runner (mirrors the
  // /leases/next capacity gate), so a runner is gated even on a stale heartbeat.
  for (const candidate of withPublicBase) {
    const runner = candidate.runner;
    if (await runnerHasFreeSlot(db, runner)) {
      return {
        ok: true,
        runnerId: runner.id,
        hardwareCompatMode: gated.hardwareCompatMode,
        codecCompatMode: gated.codecCompatMode,
        sessionSurface: candidate.selected,
      };
    }
  }

  // Capable + online + public-base, but every one is at capacity.
  return { ok: false, error: "user_runner_no_capacity" };
}

/**
 * Choose the Runner of an on-demand machine rented for THIS owner, whose
 * measured host satisfies THIS route's host condition.
 *
 * Only a provision in `idle` or `active` is considered: that state is reached
 * only after the Runner enrolled and what it measured satisfied the condition
 * the machine was rented for. A machine rented for one route is not assumed to
 * fit another, so the route's own condition is checked again here against the
 * same measurement, with the same rule (unknown never satisfies a floor). The
 * owner predicate is on the provision row: another owner's machine is never a
 * candidate, and the shared pool is never consulted.
 */
export async function selectOwnerProvisionedRunner(
  db: Database,
  params: {
    userId: string;
    provisionRequestKey?: string;
    computeConnectionId?: string | null;
    maxPricePerHourCents?: number;
    leaseKind: string;
    requirement: RunnerRequirement;
    requiredCapabilities?: readonly string[];
    sessionSurface?: SessionSurfaceSelectionParams;
  },
): Promise<
  SelectRunnerResult | { ok: false; error: "no_host_compatible_runner" }
> {
  const now = new Date();
  const rows = await db
    .select({
      runner: runnerDevices,
      providerMemoryMib: runnerProvisions.providerMemoryMib,
    })
    .from(runnerProvisions)
    .innerJoin(runnerDevices, eq(runnerDevices.id, runnerProvisions.runnerId))
    .where(
      and(
        eq(runnerProvisions.ownerUserId, params.userId),
        params.computeConnectionId
          ? eq(runnerProvisions.computeConnectionId, params.computeConnectionId)
          : isNull(runnerProvisions.computeConnectionId),
        params.maxPricePerHourCents === undefined
          ? sql`1=1`
          : lte(
              runnerProvisions.resolvedPricePerHourCents,
              params.maxPricePerHourCents,
            ),
        params.computeConnectionId
          ? sql`EXISTS (SELECT 1 FROM compute_connections c WHERE c.id=${params.computeConnectionId} AND c.owner_user_id=${params.userId} AND c.status='active' AND c.credential_health='valid'
            AND julianday(${runnerProvisions.hardTtlAt})>julianday('now')
            AND (julianday('now')-julianday(${runnerProvisions.lifetimeStartedAt}))*86400<c.max_pod_seconds
            AND (julianday('now')-julianday(${runnerProvisions.lifetimeStartedAt}))*86400*${runnerProvisions.maxPricePerHourCents}<COALESCE(c.max_gpu_cost_cents_per_pod,c.max_price_per_hour_cents)*3600)`
          : sql`julianday(${runnerProvisions.hardTtlAt})>julianday('now')`,
        inArray(runnerProvisions.state, ["idle", "active"]),
        sql`${runnerProvisions.requestedFormationJobId} IS NULL`,
        params.provisionRequestKey?.startsWith("import:")
          ? sql`${runnerProvisions.idempotencyKey}=${`launch:${params.provisionRequestKey}`}`
          : sql`${runnerProvisions.idempotencyKey} NOT LIKE 'launch:import:%'`,
        isNull(runnerProvisions.drainRequestedAt),
        eq(runnerDevices.userId, params.userId),
        eq(runnerDevices.status, "active"),
      ),
    );
  const capableOnline = rows.filter(
    ({ runner: r }) =>
      r.drainedAt == null &&
      !requiresExplicitRunnerAssignment(r.capabilitiesJson) &&
      parseSupportedLeaseKinds(r.supportedLeaseKindsJson).includes(
        params.leaseKind,
      ) &&
      (params.requiredCapabilities ?? []).every((capability) =>
        parseSupportedLeaseKinds(r.capabilitiesJson).includes(capability),
      ) &&
      runnerMatchesPlatform(
        r,
        params.requirement.os,
        params.requirement.arch,
      ) &&
      isOnline(r, now),
  );
  if (capableOnline.length === 0)
    return { ok: false, error: "managed_pool_unavailable" };
  const fitting = [];
  for (const row of capableOnline) {
    const admitted = admitHost(params.requirement, {
      resources: await readHostResources(db, row.runner.id),
      providerMemoryMib: row.providerMemoryMib,
    });
    if (admitted.ok) fitting.push(row.runner);
  }
  if (fitting.length === 0) {
    return { ok: false, error: "no_host_compatible_runner" };
  }
  const surfaceGated = applySessionSurfaceGate(fitting, params.sessionSurface);
  if (!surfaceGated.ok) return surfaceGated;
  const withPublicBase = surfaceGated.pool.filter(
    ({ runner }) =>
      runner.publicBaseUrl != null && runner.publicBaseUrl.trim() !== "",
  );
  if (withPublicBase.length === 0)
    return { ok: false, error: "no_public_base" };
  for (const candidate of withPublicBase) {
    if (await runnerHasFreeSlot(db, candidate.runner)) {
      return {
        ok: true,
        runnerId: candidate.runner.id,
        sessionSurface: candidate.selected,
      };
    }
  }
  return { ok: false, error: "managed_pool_no_capacity" };
}

/**
 * Validate one explicitly selected personal Runner without falling back to a
 * different personal device or to the operator-managed pool.
 *
 * Missing and foreign ids deliberately share `runner_not_found`; the caller
 * must not be able to enumerate another account's Runner registry. Runtime and
 * Surface mismatches remain distinct admission failures so the UI can explain
 * why the selected device cannot host this exact Derivation.
 */
export async function selectSpecificUserRunner(
  db: Database,
  params: {
    userId: string;
    runnerId: string;
    leaseKind: string;
    hardwareContractId?: string | null;
    snapshotCodecId?: string | null;
    requiredCapabilities?: readonly string[];
    requiredOs?: string | null;
    requiredArch?: string | null;
    sessionSurface?: SessionSurfaceSelectionParams;
  },
): Promise<SelectSpecificUserRunnerResult> {
  const [runner] = await db
    .select()
    .from(runnerDevices)
    .where(eq(runnerDevices.id, params.runnerId))
    .limit(1);
  if (
    !runner ||
    runner.userId !== params.userId ||
    runner.managementKind !== "user_managed"
  ) {
    return { ok: false, error: "runner_not_found" };
  }
  if (
    runner.status !== "active" ||
    runner.drainedAt != null ||
    !isOnline(runner, new Date())
  ) {
    return { ok: false, error: "user_runner_unavailable" };
  }
  if (
    !parseSupportedLeaseKinds(runner.supportedLeaseKindsJson).includes(
      params.leaseKind,
    ) ||
    !(params.requiredCapabilities ?? []).every((capability) =>
      parseSupportedLeaseKinds(runner.capabilitiesJson).includes(capability),
    ) ||
    !runnerMatchesPlatform(runner, params.requiredOs, params.requiredArch)
  ) {
    return { ok: false, error: "runtime_not_supported" };
  }

  const gated = applyHardwareAndCodecGates([runner], params);
  if (!gated.ok) return gated;
  const surfaceGated = applySessionSurfaceGate(
    gated.pool,
    params.sessionSurface,
  );
  if (!surfaceGated.ok) return surfaceGated;
  const candidate = surfaceGated.pool[0];
  if (!candidate?.runner.publicBaseUrl?.trim()) {
    return { ok: false, error: "no_public_base" };
  }
  if (!(await runnerHasFreeSlot(db, candidate.runner))) {
    return { ok: false, error: "user_runner_no_capacity" };
  }
  return {
    ok: true,
    runnerId: candidate.runner.id,
    hardwareCompatMode: gated.hardwareCompatMode,
    codecCompatMode: gated.codecCompatMode,
    sessionSurface: candidate.selected,
  };
}

/**
 * OWNER-LESS selection from an explicitly operator-managed Runner pool.
 *
 * This is the shared policy primitive for Public Preview and Capsule Network
 * hosted execution. It requires server-owned pool membership; optional allowlists only narrow it. Callers cannot turn
 * every active user-owned Connected Runner into shared infrastructure. The
 * remaining honesty rules match `selectRunnerForLeaseKind`.
 */
export async function selectOperatorManagedRunner(
  db: Database,
  params: {
    leaseKind?: string;
    hardwareContractId?: string | null;
    snapshotCodecId?: string | null;
    sessionSurface?: SessionSurfaceSelectionParams;
    allowedRunnerIds?: ReadonlySet<string>;
    poolId?: string;
    excludedRunnerIds?: ReadonlySet<string>;
    /** Capability tokens the runner must advertise (Surface Activation v2). */
    requiredCapabilities?: readonly string[];
    requiredOs?: string | null;
    requiredArch?: string | null;
    /** Managed fleets retain terminal reservations until stop acknowledgement. */
    slotAccounting?: SlotAccounting;
    /** Check measured host conditions before classifying a pool as full. */
    hostRequirement?: RunnerRequirement;
    /** Managed CPU canary only: restrict to these granted Runners, which may
     *  be drained (see managed_cpu_canary.ts). Never set for other owners. */
    canaryRunnerIds?: ReadonlySet<string>;
  },
): Promise<SelectRunnerResult> {
  const leaseKind = params.leaseKind ?? RESTORE_SNAPSHOT_PREVIEW_LEASE_KIND;
  // App approval/functional verification does not prove code is non-hostile.
  // Host-boundary runners belong to one owner and must never enter this pool.
  const now = new Date();

  // Fix the management boundary and pool before examining capacity.
  const active = await db
    .select()
    .from(runnerDevices)
    .where(
      and(
        eq(runnerDevices.status, "active"),
        eq(runnerDevices.managementKind, "ato_managed"),
        eq(runnerDevices.managementPoolId, params.poolId ?? "shared"),
      ),
    );

  // A drained runner (operator /drain) is excluded from the preview pool too.
  const capableOnline = active.filter(
    (r) =>
      (params.canaryRunnerIds == null
        ? r.drainedAt == null
        : params.canaryRunnerIds.has(r.id)) &&
      !requiresExplicitRunnerAssignment(r.capabilitiesJson) &&
      (params.allowedRunnerIds == null || params.allowedRunnerIds.has(r.id)) &&
      !params.excludedRunnerIds?.has(r.id) &&
      parseSupportedLeaseKinds(r.supportedLeaseKindsJson).includes(leaseKind) &&
      supportsSharedIsolation(
        parseSupportedLeaseKinds(r.capabilitiesJson),
        leaseKind,
      ) &&
      (params.requiredCapabilities ?? []).every((capability) =>
        parseSupportedLeaseKinds(r.capabilitiesJson).includes(capability),
      ) &&
      runnerMatchesPlatform(r, params.requiredOs, params.requiredArch) &&
      isOnline(r, now),
  );
  if (capableOnline.length === 0)
    return { ok: false, error: "managed_pool_unavailable" };

  const hostFitting = params.hostRequirement
    ? (
        await Promise.all(
          capableOnline.map(async (runner) => ({
            runner,
            admitted: admitHost(params.hostRequirement!, {
              resources: await readHostResources(db, runner.id),
              providerMemoryMib: null,
            }).ok,
          })),
        )
      )
        .filter((candidate) => candidate.admitted)
        .map((candidate) => candidate.runner)
    : capableOnline;
  if (!hostFitting.length)
    return { ok: false, error: "no_host_compatible_runner" };
  const gated = applyHardwareAndCodecGates(hostFitting, params);
  if (!gated.ok) return gated;

  const surfaceGated = applySessionSurfaceGate(
    gated.pool,
    params.sessionSurface,
  );
  if (!surfaceGated.ok) return surfaceGated;

  const withPublicBase = surfaceGated.pool.filter(
    ({ runner }) =>
      runner.publicBaseUrl != null && runner.publicBaseUrl.trim() !== "",
  );
  if (withPublicBase.length === 0) {
    return { ok: false, error: "no_public_base" };
  }

  for (const candidate of withPublicBase) {
    const runner = candidate.runner;
    if (await runnerHasFreeSlot(db, runner, params.slotAccounting)) {
      return {
        ok: true,
        runnerId: runner.id,
        hardwareCompatMode: gated.hardwareCompatMode,
        codecCompatMode: gated.codecCompatMode,
        sessionSurface: candidate.selected,
      };
    }
  }

  return { ok: false, error: "managed_pool_no_capacity" };
}

/**
 * OWNER-LESS runner selection for the Public Preview lane (ato#1006, C3).
 * `preview_capacity_available` is exactly "this returns `{ ok: true }`".
 */
export async function selectPreviewRunner(
  db: Database,
  params: {
    leaseKind?: string;
    hardwareContractId?: string | null;
    snapshotCodecId?: string | null;
    sessionSurface?: SessionSurfaceSelectionParams;
    allowedRunnerIds?: ReadonlySet<string>;
    poolId?: string;
    excludedRunnerIds?: ReadonlySet<string>;
    requiredCapabilities?: readonly string[];
  } = {},
): Promise<SelectRunnerResult> {
  return selectOperatorManagedRunner(db, params);
}
