/**
 * Runner data policy — ISSUE-08 (Storage Binding + data/log opt-in).
 *
 * Two roles are kept SEPARATE, on purpose:
 *   - RunnerOwner — the account that enrolled the device (runner_devices.user_id)
 *   - DataOwner   — the account whose run/data is being handled (runs.user_id)
 * Owning the Runner is NOT authority over a run's data: when the two differ,
 * central upload additionally needs the transfer consent. A runner owner's
 * opt-in never authorizes another account's data to leave the host.
 *
 * The decision itself is a PURE function (`dataPolicyDecision`) so every rule
 * can be tested without D1/R2. Invariants:
 *   - local execution is ALWAYS allowed (nothing leaves the machine);
 *   - every unknown/missing input fails CLOSED for central movement;
 *   - retention must be a positive integer of days before anything is kept
 *     centrally, and a backup additionally needs a recovery-key REFERENCE;
 *   - physical erasure is NEVER guaranteed (deletion is a request, not proof).
 *
 * Storage of secrets: `encryption_key_ref` is a reference ("kms://…",
 * "env:NAME") and the PUT validator refuses anything that is not shaped like
 * one. No key material is written by this module (Core Model rule 7).
 *
 * Reuses, rather than re-implements:
 *   - runner_devices / runner_leases / runs (the existing registry + lease rows);
 *   - notFoundJson's hidden-404 body and `requireAuth` (same gate order as
 *     routes/runner_owner_controls.ts). Its ownership loader is not imported
 *     here because this surface must ALSO be restricted to user_managed
 *     Runners, and importing that module would pull the whole run-stop body
 *     into the diagnostics ingest path.
 */
import { and, desc, eq } from "drizzle-orm";
import { ulid } from "ulid";

import type { Database } from "../db";
import {
  runnerDataDeletionRequests,
  runnerDataPolicies,
  runnerDevices,
  runnerLeases,
} from "../db/schema";

// ── Storage destinations ─────────────────────────────────────────────────────
/** Where a central copy may live. `local` means "no central copy at all", so
 *  it can never authorize an upload however the opt-in is set. */
export const RUNNER_DATA_STORAGE_BACKENDS = [
  "local",
  "d1",
  "r2",
  "d1_r2",
] as const;
export type RunnerDataStorageBackend =
  (typeof RUNNER_DATA_STORAGE_BACKENDS)[number];

const CENTRAL_BACKENDS: ReadonlySet<string> = new Set(["d1", "r2", "d1_r2"]);

/** Data classes a caller may ask about. Anything else fails closed. */
export const RUNNER_DATA_CLASSES = [
  "local_execution",
  "central_upload",
  "diagnostics",
  "logs",
  "backup",
] as const;
export type RunnerDataClass = (typeof RUNNER_DATA_CLASSES)[number];

/** Recovery-key REFERENCES only, never key material: a scheme prefix plus an
 *  opaque path ("kms://ato/stg/runner-backup", "env:RUNNER_BACKUP_KEY"). A raw
 *  base64 key has no scheme and is rejected. */
export const RUNNER_DATA_KEY_REFERENCE =
  /^[a-z][a-z0-9+.-]{0,31}:[A-Za-z0-9._:@/-]{1,180}$/;

/** The stores a deletion request can honestly name. */
export const RUNNER_DATA_DELETION_STORES = [
  "runner_local",
  "central_d1",
  "central_r2",
  "backup_archive",
] as const;
export type RunnerDataDeletionStoreName =
  (typeof RUNNER_DATA_DELETION_STORES)[number];

/** Stated verbatim in every deletion receipt — this is the honest limit of
 *  what the control plane can do, not a disclaimer to soften it. */
export const RUNNER_DATA_PHYSICAL_ERASURE_NOTE =
  "A deletion request is recorded for each store, but physical erasure is not guaranteed: encrypted backups, edge caches and copies already moved off the Runner may keep the data until their own retention ends.";

// ── Pure decision ────────────────────────────────────────────────────────────
export interface RunnerDataPolicyInput {
  /** Account that owns the data (a run's user). */
  dataOwner?: string | null;
  /** Account that owns the Runner device. */
  runnerOwner?: string | null;
  optIn?: boolean | null;
  logOptIn?: boolean | null;
  retentionDays?: number | null;
  storageBackend?: string | null;
  encryptionKeyRef?: string | null;
  /** Consent for a transfer ACROSS owners (only consulted when they differ). */
  migrationConsent?: boolean | null;
  /** The class the caller is about to move. */
  requestedDataClass?: string | null;
}

export type RunnerDataDenialReason =
  | "data_owner_unknown"
  | "runner_owner_unknown"
  | "migration_consent_required"
  | "opt_in_required"
  | "storage_backend_unknown"
  | "storage_backend_local"
  | "retention_days_required"
  | "log_opt_in_required"
  | "encryption_key_ref_required"
  | "requested_data_class_unknown";

export interface RunnerDataDeletionState {
  /** `available` = something may exist centrally and a request can be filed. */
  status: "not_required" | "available";
  /** Always false: this API never claims proof of physical erasure. */
  physical_erasure_guaranteed: false;
}

export interface RunnerDataPolicyDecision {
  /** Local execution never depends on an opt-in. */
  allow_local_execution: true;
  allow_central_upload: boolean;
  allow_diagnostics: boolean;
  allow_backup: boolean;
  deletion: RunnerDataDeletionState;
  /** Whether the requested class specifically is allowed (unknown ⇒ false). */
  requested_data_class_allowed: boolean;
  /** Why something is denied. Codes only; no values are echoed. */
  reasons: RunnerDataDenialReason[];
}

function textOrNull(value: string | null | undefined): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Decide what may happen with a Runner's data. Pure: the same inputs always
 * produce the same flags, and every missing/unknown input only ever REMOVES a
 * permission (never adds one).
 */
export function dataPolicyDecision(
  input: RunnerDataPolicyInput = {},
): RunnerDataPolicyDecision {
  const reasons: RunnerDataDenialReason[] = [];

  const dataOwner = textOrNull(input.dataOwner);
  const runnerOwner = textOrNull(input.runnerOwner);
  if (dataOwner === null) reasons.push("data_owner_unknown");
  if (runnerOwner === null) reasons.push("runner_owner_unknown");
  const ownersKnown = dataOwner !== null && runnerOwner !== null;

  // Separation of DataOwner and RunnerOwner: a transfer between DIFFERENT
  // accounts is not covered by the runner owner's opt-in.
  const crossOwner = ownersKnown && dataOwner !== runnerOwner;
  const consentSatisfied = !crossOwner || input.migrationConsent === true;
  if (!consentSatisfied) reasons.push("migration_consent_required");

  const optIn = input.optIn === true;
  if (!optIn) reasons.push("opt_in_required");

  const storageBackend = textOrNull(input.storageBackend);
  let centralBackend = false;
  if (storageBackend !== null && CENTRAL_BACKENDS.has(storageBackend)) {
    centralBackend = true;
  } else if (
    storageBackend !== null &&
    (RUNNER_DATA_STORAGE_BACKENDS as readonly string[]).includes(storageBackend)
  ) {
    // A recognised value that designates NO central copy.
    reasons.push("storage_backend_local");
  } else {
    reasons.push("storage_backend_unknown");
  }

  const retentionDays = input.retentionDays;
  const retentionSatisfied =
    typeof retentionDays === "number" &&
    Number.isInteger(retentionDays) &&
    retentionDays > 0;
  if (!retentionSatisfied) reasons.push("retention_days_required");

  const allowCentralUpload =
    ownersKnown && consentSatisfied && optIn && centralBackend && retentionSatisfied;

  const logOptIn = input.logOptIn === true;
  const allowDiagnostics = allowCentralUpload && logOptIn;
  if (allowCentralUpload && !logOptIn) reasons.push("log_opt_in_required");

  // A backup can only be RESTORED with a designated recovery key, so a
  // reference is required in addition to central storage being allowed.
  const hasKeyReference = textOrNull(input.encryptionKeyRef) !== null;
  const allowBackup = allowCentralUpload && hasKeyReference;
  if (allowCentralUpload && !hasKeyReference) {
    reasons.push("encryption_key_ref_required");
  }

  const requested = textOrNull(input.requestedDataClass);
  let requestedAllowed = false;
  switch (requested) {
    case "local_execution":
      requestedAllowed = true;
      break;
    case "central_upload":
      requestedAllowed = allowCentralUpload;
      break;
    case "diagnostics":
    case "logs":
      requestedAllowed = allowDiagnostics;
      break;
    case "backup":
      requestedAllowed = allowBackup;
      break;
    case null:
      // Omitted (e.g. the owner DTO read): fail closed, but that is not a
      // configuration problem worth reporting as a reason.
      break;
    default:
      reasons.push("requested_data_class_unknown");
  }

  // Conservative: once a central destination or an opt-in exists, the owner
  // may already have data there, so deletion is available rather than "not
  // required" even after the opt-in is switched back off.
  const centralPossible = optIn || centralBackend || retentionSatisfied;

  return {
    allow_local_execution: true,
    allow_central_upload: allowCentralUpload,
    allow_diagnostics: allowDiagnostics,
    allow_backup: allowBackup,
    deletion: {
      status: centralPossible ? "available" : "not_required",
      physical_erasure_guaranteed: false,
    },
    requested_data_class_allowed: requestedAllowed,
    reasons,
  };
}

/**
 * Per-store statuses for a deletion receipt.
 *   - `requested`   — this control plane recorded the request for a store it
 *                     drives; the erasure itself is asynchronous and unverified.
 *   - `unconfirmed` — the store is outside API control (the Runner host), so
 *                     only the request can be recorded, never the outcome.
 */
export function deletionStoresFor(
  decision: Pick<RunnerDataPolicyDecision, "allow_backup">,
): Array<{ store: RunnerDataDeletionStoreName; status: "requested" | "unconfirmed" }> {
  const stores: Array<{
    store: RunnerDataDeletionStoreName;
    status: "requested" | "unconfirmed";
  }> = [
    { store: "runner_local", status: "unconfirmed" },
    { store: "central_d1", status: "requested" },
    { store: "central_r2", status: "requested" },
  ];
  if (decision.allow_backup) {
    stores.push({ store: "backup_archive", status: "requested" });
  }
  return stores;
}

// ── Service (D1) ─────────────────────────────────────────────────────────────
type RunnerRow = typeof runnerDevices.$inferSelect;
type PolicyRow = typeof runnerDataPolicies.$inferSelect;

/** Feature flag: default OFF; only the literal "true" (trimmed, any case)
 *  enables the group. Anything else keeps the whole surface a hidden 404. */
export function runnerDataOptInEnabled(env: {
  RUNNER_DATA_OPTIN_ENABLED?: string;
}): boolean {
  return (env.RUNNER_DATA_OPTIN_ENABLED ?? "").trim().toLowerCase() === "true";
}

/** The caller's own USER-MANAGED Runner. Any other account — and any
 *  operator-managed Runner — is indistinguishable from a missing row. */
async function loadOwnedDataRunner(
  db: Database,
  runnerId: string,
  userId: string,
): Promise<RunnerRow | null> {
  const rows = await db
    .select()
    .from(runnerDevices)
    .where(
      and(
        eq(runnerDevices.id, runnerId),
        eq(runnerDevices.userId, userId),
        eq(runnerDevices.managementKind, "user_managed"),
      ),
    )
    .limit(1);
  return rows[0] ?? null;
}

async function loadPolicyRow(
  db: Database,
  runnerId: string,
): Promise<PolicyRow | null> {
  const rows = await db
    .select()
    .from(runnerDataPolicies)
    .where(eq(runnerDataPolicies.runnerId, runnerId))
    .limit(1);
  return rows[0] ?? null;
}

/** The owner-facing DTO. A missing policy row is the DEFAULT POLICY (all off),
 *  not an error: the endpoint is readable before anything is configured.
 *
 *  `requested_data_class_allowed` is deliberately NOT projected: it answers a
 *  per-attempt question ("may THIS class move now?") that a configuration read
 *  does not ask, and reporting it as `false` would read like a denial. */
export type RunnerDataPolicyEffective = Omit<
  RunnerDataPolicyDecision,
  "requested_data_class_allowed"
>;

export interface RunnerDataPolicyView {
  runner_id: string;
  opt_in: boolean;
  log_opt_in: boolean;
  retention_days: number | null;
  storage_backend: string;
  encryption_key_ref: string | null;
  updated_at: string | null;
  effective: RunnerDataPolicyEffective;
}

export function projectRunnerDataPolicy(
  runner: Pick<RunnerRow, "id" | "userId">,
  policy: PolicyRow | null,
): RunnerDataPolicyView {
  const { requested_data_class_allowed: _requestedClassAllowed, ...effective } =
    dataPolicyDecision({
      // Both roles are the same account on the owner's own policy read; the
      // run-scoped check below supplies the real DataOwner.
      dataOwner: runner.userId,
      runnerOwner: runner.userId,
      optIn: policy?.optIn ?? false,
      logOptIn: policy?.logOptIn ?? false,
      retentionDays: policy?.retentionDays ?? null,
      storageBackend: policy?.storageBackend ?? "local",
      encryptionKeyRef: policy?.encryptionKeyRef ?? null,
      migrationConsent: false,
      requestedDataClass: null,
    });
  void _requestedClassAllowed;
  return {
    runner_id: runner.id,
    opt_in: policy?.optIn ?? false,
    log_opt_in: policy?.logOptIn ?? false,
    retention_days: policy?.retentionDays ?? null,
    storage_backend: policy?.storageBackend ?? "local",
    encryption_key_ref: policy?.encryptionKeyRef ?? null,
    updated_at: policy?.updatedAt ?? null,
    effective,
  };
}

/** GET /v1/runners/:id/data-policy — null ⇒ 404 (unknown, foreign, managed). */
export async function readRunnerDataPolicy(
  db: Database,
  runnerId: string,
  userId: string,
): Promise<RunnerDataPolicyView | null> {
  const runner = await loadOwnedDataRunner(db, runnerId, userId);
  if (!runner) return null;
  return projectRunnerDataPolicy(runner, await loadPolicyRow(db, runner.id));
}

export interface RunnerDataPolicyWrite {
  opt_in: boolean;
  log_opt_in: boolean;
  retention_days: number | null;
  storage_backend: RunnerDataStorageBackend;
  encryption_key_ref: string | null;
}

/** PUT /v1/runners/:id/data-policy — full replacement; null ⇒ 404. */
export async function writeRunnerDataPolicy(
  db: Database,
  runnerId: string,
  userId: string,
  input: RunnerDataPolicyWrite,
): Promise<RunnerDataPolicyView | null> {
  const runner = await loadOwnedDataRunner(db, runnerId, userId);
  if (!runner) return null;
  const updatedAt = new Date().toISOString();
  await db
    .insert(runnerDataPolicies)
    .values({
      runnerId: runner.id,
      ownerUserId: userId,
      optIn: input.opt_in,
      logOptIn: input.log_opt_in,
      retentionDays: input.retention_days,
      storageBackend: input.storage_backend,
      encryptionKeyRef: input.encryption_key_ref,
      updatedAt,
    })
    .onConflictDoUpdate({
      target: runnerDataPolicies.runnerId,
      set: {
        // The device row is the ownership authority checked above; a transfer
        // of the device rewrites this column on the next write.
        ownerUserId: userId,
        optIn: input.opt_in,
        logOptIn: input.log_opt_in,
        retentionDays: input.retention_days,
        storageBackend: input.storage_backend,
        encryptionKeyRef: input.encryption_key_ref,
        updatedAt,
      },
    });
  return projectRunnerDataPolicy(runner, await loadPolicyRow(db, runner.id));
}

export interface RunnerDataDeletionReceipt {
  request_id: string;
  runner_id: string;
  requested_at: string;
  status: "requested";
  stores: Array<{
    store: RunnerDataDeletionStoreName;
    status: "requested" | "unconfirmed";
  }>;
  physical_erasure_guaranteed: false;
  note: string;
}

/** POST /v1/runners/:id/data-policy/deletion-request — records the request and
 *  reports per-store status honestly. Every call appends a new audit row. */
export async function requestRunnerDataDeletion(
  db: Database,
  runnerId: string,
  userId: string,
): Promise<RunnerDataDeletionReceipt | null> {
  const runner = await loadOwnedDataRunner(db, runnerId, userId);
  if (!runner) return null;
  const view = projectRunnerDataPolicy(runner, await loadPolicyRow(db, runner.id));
  const stores = deletionStoresFor(view.effective);
  const requestId = ulid();
  const requestedAt = new Date().toISOString();
  await db.insert(runnerDataDeletionRequests).values({
    id: requestId,
    runnerId: runner.id,
    requestedAt,
    storesJson: JSON.stringify(stores),
    status: "requested",
  });
  return {
    request_id: requestId,
    runner_id: runner.id,
    requested_at: requestedAt,
    status: "requested",
    stores,
    physical_erasure_guaranteed: false,
    note: RUNNER_DATA_PHYSICAL_ERASURE_NOTE,
  };
}

/** What a run's diagnostics upload must be refused for, or null when allowed. */
export interface RunDataOptOut {
  denied: boolean;
  reason: RunnerDataDenialReason | null;
}

/**
 * Run-scoped opt-out gate for diagnostics ingest.
 *
 * Attribution is the Run's lease: no attributable Runner, an unknown Runner or
 * an `ato_managed` Runner all leave the EXISTING behaviour untouched (the
 * operator-managed path is explicitly not changed). Only a `user_managed`
 * Runner is bounded by its owner's policy, and a missing row means "not opted
 * in" — fail closed.
 *
 * The gate is part of the SAME feature switch as the endpoints
 * (RUNNER_DATA_OPTIN_ENABLED). With the flag off no policy can exist and no
 * owner has a way to opt in, so enforcing it there would silently stop
 * accepting every user_managed report while offering no way to consent — and
 * it would make "disable the flag" an incomplete rollback. Flag on ⇒ enforced.
 */
export async function runDiagnosticsOptOut(
  db: Database,
  env: { RUNNER_DATA_OPTIN_ENABLED?: string },
  runId: string,
  dataOwner: string | null,
): Promise<RunDataOptOut> {
  if (!runnerDataOptInEnabled(env)) return { denied: false, reason: null };
  const leaseRows = await db
    .select({ runnerId: runnerLeases.runnerId })
    .from(runnerLeases)
    .where(eq(runnerLeases.runId, runId))
    .orderBy(desc(runnerLeases.createdAt))
    .limit(1);
  const lease = leaseRows[0];
  if (!lease) return { denied: false, reason: null };

  const runnerRows = await db
    .select({
      id: runnerDevices.id,
      userId: runnerDevices.userId,
      managementKind: runnerDevices.managementKind,
    })
    .from(runnerDevices)
    .where(eq(runnerDevices.id, lease.runnerId))
    .limit(1);
  const runner = runnerRows[0];
  if (!runner) return { denied: false, reason: null };
  if (runner.managementKind !== "user_managed") {
    return { denied: false, reason: null };
  }

  const policy = await loadPolicyRow(db, runner.id);
  const decision = dataPolicyDecision({
    dataOwner,
    runnerOwner: runner.userId,
    optIn: policy?.optIn ?? false,
    logOptIn: policy?.logOptIn ?? false,
    retentionDays: policy?.retentionDays ?? null,
    storageBackend: policy?.storageBackend ?? "local",
    encryptionKeyRef: policy?.encryptionKeyRef ?? null,
    migrationConsent: false,
    requestedDataClass: "diagnostics",
  });
  if (decision.allow_diagnostics) return { denied: false, reason: null };
  return { denied: true, reason: decision.reasons[0] ?? "opt_in_required" };
}
