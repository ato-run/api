/**
 * Runner enrollment: issuing the single-use enrollment code and claiming it.
 *
 * A hosted provision mints a code bound to its Run and bakes it into the
 * machine; the owner's /runners page and the host administrator's CLI mint an
 * attached code that binds the caller's device to the account. Claiming a code
 * registers the device, creates the run's pending lease and links the provision
 * intent. Nothing here needs a provider, an entitlement or the hosted
 * orchestration: the self-hosted Coordinator serves the attached path and the
 * hosted control plane reuses both.
 */
import { and, eq, isNull, sql } from "drizzle-orm";
import { ulid } from "ulid";

import type { createDb } from "../db";
import {
  cloudRunnerInstances,
  managedProvisions,
  runnerDevices,
  runnerEnrollments,
  runnerLeases,
  type RunnerDevice,
} from "../db/schema";
import { requiresExplicitRunnerAssignment } from "./explicit_runner_assignment";
import type { ProvisionCommand } from "./runner_provisioning";
import { normalizeResourceLane, type ResourceLane } from "./resource_lane";
import {
  composeRunnerLeaseCommand,
  runtimeCpuLeaseColumns,
} from "./runner_lease_command";
import {
  generateEnrollmentToken,
  generateRunnerToken,
  sha256Hex,
} from "./runner_tokens";

export type Db = ReturnType<typeof createDb>;

/** Single-use enrollment token TTL. Short: a VM that does not enroll promptly is
 *  a failed provision, not a long-lived credential. */
const ENROLLMENT_TTL_SECONDS = 15 * 60;

export function boolFlag(raw: string | undefined): boolean {
  return (raw ?? "").trim().toLowerCase() === "true";
}

/** Structural env subset that carries the managed-provisioning switch. */
export interface ProvisioningSwitchEnv {
  MANAGED_RUNNER_PROVISIONING_ENABLED?: string;
}

export function isProvisioningEnabled(env: ProvisioningSwitchEnv): boolean {
  return boolFlag(env.MANAGED_RUNNER_PROVISIONING_ENABLED);
}

export function nowIso(): string {
  return new Date().toISOString();
}

// ─────────────────────────────────────────────
// Mint enrollment
// ─────────────────────────────────────────────

export interface MintEnrollmentInput {
  userId: string;
  runId: string;
  lane: ResourceLane;
  region: string;
  isolationProfile: string;
  publicBaseUrl?: string | null;
  command?: ProvisionCommand | null;
  ttlSeconds?: number;
  /** Set ONLY for a per-user hosted-runner allocation (#98): the
   *  cloud_runner_instances.id this enrollment provisions. claimEnrollment then
   *  links the claimed device to that instance. Null → per-run/Fly path. */
  intendedInstanceId?: string | null;
  /** Server-owned purpose. Attached hosts have no provider resource or Run. */
  purpose?: "user_attached";
}

export interface MintedEnrollment {
  /** Raw single-use token — returned once, only its hash is stored. */
  token: string;
  enrollmentId: string;
  expiresAt: string;
}

/**
 * Mint a single-use hosted-runner enrollment token bound to a user + run. Only
 * the SHA-256 hash is persisted; the raw token is returned once for the
 * provisioner to bake into cloud-init.
 */
export async function mintHostedRunnerEnrollment(
  db: Db,
  input: MintEnrollmentInput,
): Promise<MintedEnrollment> {
  const token = generateEnrollmentToken();
  const tokenHash = await sha256Hex(token);
  const id = ulid();
  const ttl = input.ttlSeconds ?? ENROLLMENT_TTL_SECONDS;
  const expiresAt = new Date(Date.now() + ttl * 1000).toISOString();
  await db.insert(runnerEnrollments).values({
    id,
    tokenHash,
    userId: input.userId,
    intendedRunId: input.runId,
    intendedInstanceId: input.intendedInstanceId ?? null,
    runnerKind:
      input.purpose === "user_attached" ? "connected_runner" : "hosted_runner",
    lane: input.lane,
    region: input.region,
    isolationProfile: input.isolationProfile,
    publicBaseUrl: input.publicBaseUrl ?? null,
    commandJson: input.command ? JSON.stringify(input.command) : null,
    status: "issued",
    expiresAt,
  });
  return { token, enrollmentId: id, expiresAt };
}

/** Attached-runner enrollment TTL. The owner's browser route and the host CLI
 *  share it: a code left on a terminal stops working in ten minutes. */
export const ATTACHED_ENROLLMENT_TTL_SECONDS = 600;

export interface MintAttachedEnrollmentInput {
  /** The account the attached Runner will belong to. */
  userId: string;
  /** The origin the Runner reports ready URLs under; null for a local host. */
  publicBaseUrl?: string | null;
}

/**
 * Mint the one-time code that attaches ONE user-managed Runner to an account.
 *
 * The owner's `/runners` page and the host administrator's CLI both call this
 * function, so the code's shape, owner, purpose and expiry have exactly one
 * definition. Attached enrollment creates no Run and no lease: redeeming the
 * code only registers the calling device under this account.
 */
export async function mintAttachedRunnerEnrollment(
  db: Db,
  input: MintAttachedEnrollmentInput,
): Promise<MintedEnrollment> {
  return mintHostedRunnerEnrollment(db, {
    userId: input.userId,
    runId: `attach:${ulid()}`,
    purpose: "user_attached",
    lane: "dedicated-runner",
    region: "user",
    isolationProfile: "reported",
    publicBaseUrl: input.publicBaseUrl ?? null,
    ttlSeconds: ATTACHED_ENROLLMENT_TTL_SECONDS,
  });
}

// ─────────────────────────────────────────────
// Claim an enrollment (the VM self-enrolls)
// ─────────────────────────────────────────────

export interface ClaimEnrollmentInput {
  token: string;
  os?: string | null;
  arch?: string | null;
  capabilities?: string[];
  displayName?: string | null;
  /** Managed provisioning switches do not disable owner-attached hosts. */
  attachedOnly?: boolean;
}

export type ClaimEnrollmentResult =
  | {
      ok: true;
      runnerToken: string;
      runner: RunnerDevice;
      leaseId: string | null;
    }
  | {
      ok: false;
      status: 400 | 401 | 409 | 410;
      error: string;
      message: string;
    };

/**
 * Exchange a single-use enrollment token for a runner token, registering the
 * caller as a `hosted_runner` device and creating the run's lease so the runner
 * can claim it through the existing loop. Fails closed on missing / expired /
 * already-claimed tokens. CAS on `status='issued'` makes the claim single-use
 * even under a duplicate request.
 */
export async function claimEnrollment(
  db: Db,
  input: ClaimEnrollmentInput,
): Promise<ClaimEnrollmentResult> {
  const token = input.token.trim();
  if (!token) {
    return {
      ok: false,
      status: 400,
      error: "invalid_token",
      message: "Missing enrollment token.",
    };
  }
  const tokenHash = await sha256Hex(token);
  const rows = await db
    .select()
    .from(runnerEnrollments)
    .where(eq(runnerEnrollments.tokenHash, tokenHash))
    .limit(1);
  const enrollment = rows[0];
  if (!enrollment) {
    return {
      ok: false,
      status: 401,
      error: "invalid_token",
      message: "Enrollment token is not valid.",
    };
  }
  const attached = enrollment.runnerKind === "connected_runner";
  // Managed enrollment implicitly assigns its Run. It cannot mint evidence of
  // an explicit user_runner placement. Attached enrollment creates no lease.
  if (
    !attached &&
    requiresExplicitRunnerAssignment(JSON.stringify(input.capabilities ?? []))
  ) {
    return {
      ok: false,
      status: 409,
      error: "explicit_runner_assignment_required",
      message: "This enrollment assigns work automatically.",
    };
  }

  if (
    (input.attachedOnly && !attached) ||
    (attached &&
      (!enrollment.intendedRunId.startsWith("attach:") ||
        enrollment.commandJson ||
        enrollment.intendedInstanceId))
  ) {
    return {
      ok: false,
      status: 401,
      error: "invalid_token",
      message: "Enrollment token is not valid for this connection.",
    };
  }
  if (enrollment.status === "claimed" || enrollment.status === "active") {
    return {
      ok: false,
      status: 409,
      error: "already_claimed",
      message: "Enrollment token was already used.",
    };
  }
  if (enrollment.status === "revoked") {
    return {
      ok: false,
      status: 409,
      error: "revoked",
      message: "Enrollment token was revoked.",
    };
  }
  if (enrollment.status !== "issued") {
    return {
      ok: false,
      status: 409,
      error: "not_claimable",
      message: "Enrollment token is not claimable.",
    };
  }
  const expMs = Date.parse(enrollment.expiresAt);
  if (!Number.isFinite(expMs) || expMs <= Date.now()) {
    await db
      .update(runnerEnrollments)
      .set({ status: "expired", updatedAt: nowIso() })
      .where(
        and(
          eq(runnerEnrollments.id, enrollment.id),
          eq(runnerEnrollments.status, "issued"),
        ),
      );
    return {
      ok: false,
      status: 410,
      error: "expired",
      message: "Enrollment token has expired.",
    };
  }

  // #98-D2: when this enrollment targets a per-user hosted-runner instance, that
  // instance must be claimable BY THIS USER and not already linked — verified
  // BEFORE creating any device/lease or claiming the token, so a foreign /
  // missing / already-active instance id can never hijack another user's
  // instance (a billing / execution / data-boundary accident). Fails closed.
  if (enrollment.intendedInstanceId) {
    const claimable = await db
      .select({ id: cloudRunnerInstances.id })
      .from(cloudRunnerInstances)
      .where(
        and(
          eq(cloudRunnerInstances.id, enrollment.intendedInstanceId),
          eq(cloudRunnerInstances.userId, enrollment.userId),
          eq(cloudRunnerInstances.status, "provisioning"),
          isNull(cloudRunnerInstances.runnerDeviceId),
        ),
      )
      .limit(1);
    if (claimable.length === 0) {
      return {
        ok: false,
        status: 409,
        error: "instance_not_claimable",
        message:
          "The target cloud runner instance is not claimable (missing, not owned, or already linked).",
      };
    }
  }

  // Register the hosted runner device. publicBaseUrl is the Ato-assigned origin
  // from the enrollment — a managed runner can never choose its own origin.
  const ts = nowIso();
  const deviceId = ulid();
  const runnerToken = generateRunnerToken();
  const runnerTokenHash = await sha256Hex(runnerToken);
  // Normalize the lane read back from the DB: a legacy row (cpu-alwayson /
  // gpu-burst) must surface under its canonical name (#53), never the retired one.
  const displayLane = normalizeResourceLane(enrollment.lane);
  const displayName =
    input.displayName?.trim() ||
    (attached
      ? `Connected Runner (${enrollment.intendedRunId.slice(-6)})`
      : `Managed ${displayLane} (${enrollment.intendedRunId.slice(-6)})`);
  await db.insert(runnerDevices).values({
    id: deviceId,
    userId: enrollment.userId,
    displayName,
    kind: enrollment.runnerKind,
    managementKind: attached ? "user_managed" : "ato_managed",
    tokenAudience: attached ? "ato-user-runner" : "ato-managed-runner",
    os: input.os ?? null,
    arch: input.arch ?? null,
    capabilitiesJson: JSON.stringify(input.capabilities ?? []),
    publicBaseUrl: enrollment.publicBaseUrl ?? null,
    tokenHash: runnerTokenHash,
  });
  // ADR-016: the same capabilities snapshot the device row was written with,
  // reused below to gate runtime_cpu_request composition at claim time.
  const capabilitiesJson = JSON.stringify(input.capabilities ?? []);

  // CAS: claim the enrollment only if still `issued`. A duplicate claim loses
  // the race here and is cleaned up below.
  await db
    .update(runnerEnrollments)
    .set({
      status: "claimed",
      claimedAt: ts,
      runnerDeviceId: deviceId,
      updatedAt: ts,
    })
    .where(
      and(
        eq(runnerEnrollments.id, enrollment.id),
        eq(runnerEnrollments.status, "issued"),
        sql`${runnerEnrollments.expiresAt} > ${ts}`,
        enrollment.intendedRunId.startsWith("provision:")
          ? sql`EXISTS (
          SELECT 1 FROM runner_provisions p LEFT JOIN compute_connections c ON c.id=p.compute_connection_id
          WHERE p.enrollment_id=${enrollment.id} AND p.owner_user_id=${enrollment.userId}
          AND p.state IN ('provisioning','waiting_runner')
          AND (p.compute_connection_id IS NULL OR (c.status='active' AND c.credential_health='valid'
            AND EXISTS (SELECT 1 FROM platform_flags WHERE flag='compute_connections' AND enabled=1)
            AND EXISTS (SELECT 1 FROM platform_flags WHERE flag='runner_provisioning' AND enabled=1)
            AND EXISTS (SELECT 1 FROM platform_flags WHERE flag='runpod_provisioning' AND enabled=1)))
        )`
          : sql`1=1`,
      ),
    );
  const after = await db
    .select({ runnerDeviceId: runnerEnrollments.runnerDeviceId })
    .from(runnerEnrollments)
    .where(eq(runnerEnrollments.id, enrollment.id))
    .limit(1);
  if (after[0]?.runnerDeviceId !== deviceId) {
    // Lost the race: another request already claimed this token. Roll back the
    // device we speculatively created so no orphan hosted runner is left.
    await db.delete(runnerDevices).where(eq(runnerDevices.id, deviceId));
    return {
      ok: false,
      status: 409,
      error: "already_claimed",
      message: "Enrollment token was already used.",
    };
  }
  // Attached enrollment grants this device only. It must never create a Run,
  // a provision, a provider handle, or authority to destroy the host.
  if (attached) {
    const [runner] = await db
      .select()
      .from(runnerDevices)
      .where(eq(runnerDevices.id, deviceId))
      .limit(1);
    return { ok: true, runnerToken, runner, leaseId: null };
  }

  // Create the run's lease so the freshly-enrolled runner can claim it through
  // the existing GET /v1/runners/:id/leases/next loop. The command is the
  // reference-only one stored at mint time (same shape a connected-runner lease
  // carries). No command → no lease (the runner just heartbeats).
  let leaseId: string | null = null;
  if (enrollment.commandJson) {
    leaseId = ulid();
    // ADR-016: the enrollment stored a base command at mint time (the claiming
    // device did not exist yet); apply the canonical composer NOW, against the
    // just-enrolled device's capabilities. Managed devices don't advertise
    // runtime-cpu-entitlement-v1 today, so this stays byte-identical until they
    // do — but the gate reads the device row, never assumes.
    let baseCommand: Record<string, unknown>;
    try {
      baseCommand = JSON.parse(enrollment.commandJson) as Record<
        string,
        unknown
      >;
    } catch {
      baseCommand = {};
    }
    const composed = composeRunnerLeaseCommand({
      baseCommand,
      performancePreference: null,
      runnerCapabilitiesJson: capabilitiesJson,
    });
    await db.insert(runnerLeases).values({
      id: leaseId,
      runId: enrollment.intendedRunId,
      runnerId: deviceId,
      status: "pending",
      commandJson: composed.commandJson,
      ...runtimeCpuLeaseColumns(composed.runtimeCpu),
      createdAt: ts,
      updatedAt: ts,
    });
  }

  // Link the provision intent + record shadow lifecycle timestamps.
  await db
    .update(managedProvisions)
    .set({
      runnerDeviceId: deviceId,
      leaseId,
      status: "leased",
      runnerEnrolledAt: ts,
      leaseCreatedAt: leaseId ? ts : null,
      updatedAt: ts,
    })
    .where(eq(managedProvisions.runId, enrollment.intendedRunId));

  // #98-D2: link a per-user hosted-runner allocation to its freshly-enrolled
  // device. STRICTLY conditional on intendedInstanceId — the per-run/Fly path
  // leaves it null and is completely unaffected. The UPDATE repeats the
  // ownership/claimability predicate (defense-in-depth vs a race between the
  // pre-check above and here); if it lands on no row, roll back the
  // speculatively-created device/lease and fail closed rather than leaving an
  // orphan device or relinking a foreign instance.
  if (enrollment.intendedInstanceId) {
    await db
      .update(cloudRunnerInstances)
      .set({
        runnerDeviceId: deviceId,
        status: "active",
        lastHealthAt: ts,
        updatedAt: ts,
      })
      .where(
        and(
          eq(cloudRunnerInstances.id, enrollment.intendedInstanceId),
          eq(cloudRunnerInstances.userId, enrollment.userId),
          eq(cloudRunnerInstances.status, "provisioning"),
          isNull(cloudRunnerInstances.runnerDeviceId),
        ),
      );
    const linked = await db
      .select({ runnerDeviceId: cloudRunnerInstances.runnerDeviceId })
      .from(cloudRunnerInstances)
      .where(eq(cloudRunnerInstances.id, enrollment.intendedInstanceId))
      .limit(1);
    if (linked[0]?.runnerDeviceId !== deviceId) {
      if (leaseId) {
        await db.delete(runnerLeases).where(eq(runnerLeases.id, leaseId));
      }
      await db.delete(runnerDevices).where(eq(runnerDevices.id, deviceId));
      await db
        .update(runnerEnrollments)
        .set({ status: "revoked", revokedAt: ts, updatedAt: ts })
        .where(eq(runnerEnrollments.id, enrollment.id));
      return {
        ok: false,
        status: 409,
        error: "instance_not_claimable",
        message: "The target cloud runner instance was claimed concurrently.",
      };
    }
  }

  const deviceRows = await db
    .select()
    .from(runnerDevices)
    .where(eq(runnerDevices.id, deviceId))
    .limit(1);

  return { ok: true, runnerToken, runner: deviceRows[0], leaseId };
}
