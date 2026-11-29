/**
 * In-place application updates for a self-hosted installation.
 *
 * An installed Runner app lives in one Instance: its id, host slug, members,
 * identity settings, network grants and - for a stateful app - one
 * Runner-local volume. Updating the app to a new capsule version must keep
 * every one of those and change only the program that wakes.
 *
 * The update is a DB-recorded cursor (selfhost_app_updates), advanced by the
 * owner's request, the Coordinator's background sweep, and the host CLI -
 * several callers, and the CLI is a separate process. Each step is therefore
 * single-flight: an advancer first CLAIMS the row with one conditional UPDATE
 * (advancer token and lease), does exactly one step, and records its outcome
 * with a compare-and-set on the state it claimed. A caller that cannot claim
 * does nothing. Nothing runs as a long process: after a restart the next
 * sweep re-derives where it was from the recorded step and the observed state
 * (volume operation, candidate import, its verification job).
 *
 *   stopping -> checkpointing -> preparing -> verifying -> completed
 *                                    \            |
 *                                     \---> rolling_back -> failed
 *
 * The switch is all or nothing: one guarded batch flips the old import
 * inactive, the candidate active and the Instance's current schema, so a
 * switch that cannot fully apply leaves the old program serving. Every
 * failure after the checkpoint restores that revision and keeps the old
 * import active, so a wake still starts the program the owner chose - unless
 * the switch is already in effect, in which case nothing is restored and the
 * contradiction is recorded as switched_inconsistent.
 *
 * Ordinary wakes are blocked for the whole update by a live
 * instance_derivation_adoptions row, which the existing launch guard already
 * honours (state_migration_in_progress). The candidate launch names that row
 * through migrationInternal, the same internal capability the hosted
 * derivation-adoption path uses.
 *
 * The App's run mode is part of what an update must keep, not only its people
 * and its data. The full path stops the Run by writing on_demand/stopped with
 * updatedBy "selfhost-app-update", and the update row records the policy it
 * found before that first stop. The recorded policy is restored BEFORE the
 * candidate Run is launched, so that launch reserves the same execution
 * authorization an ordinary always_on launch does and the claim carries it to
 * the Runner. Every terminal outcome of the path also restores it as an
 * idempotent fallback - once before the wake fence drops, so a rollback
 * relaunches the previous import as an ordinary always_on launch. Neither
 * overwrites a policy a person set while the update was running.
 */

import { and, eq, inArray } from "drizzle-orm";
import { ulid } from "ulid";

import type { Bindings } from "../src/bindings";
import type { Database } from "../src/db";
import {
  capsuleBundles,
  computeInstances,
  computeInstanceRuns,
  instanceDerivationAdoptions,
  instanceStateSlots,
  instanceStateVolumeOperations,
  instanceTcpAllocations,
  instanceTcpEgressGrants,
  portableApplicationImports,
  portableApplicationVerificationJobs,
  runnerDevices,
  runnerLeases,
  runs,
} from "../src/db/schema";
import { canonicalJson } from "../src/services/execution_contract_v1";
import {
  openPortableBindingConfig,
  sealPortableBindingConfig,
} from "../src/services/capsule_binding_grant";
import {
  portableBundleVerificationReportSchema,
  type PortableBundleVerificationReport,
} from "../src/services/capsule_bundle";
import {
  checkImportedDataContractClaims,
  checkPortContinuity,
  planImportedDataContract,
  planPortProvisionStatements,
  stageStaticImportDataContract,
  type ImportedDataContract,
} from "../src/services/data_resources/portable_import";
import {
  portableImportDisplayName,
  rawSchemaDataContractStatements,
} from "../src/routes/capsule_bundles";
import { upsertSchema } from "../src/services/compute_instances/instances";
import { DETACHED_RUN_ANALYTICS, type RunAnalytics } from "../src/services/run_rows";
import {
  buildServiceReplacementLaunchSpec,
  launchPortableRoute,
} from "../src/services/portable_application_launch";
import {
  SERVICE_REPLACEMENT_RUNNER_CAPABILITY,
  insertServiceReplacement,
  mintServiceReplacementId,
  readServiceReplacement,
  readServiceReplacementForUpdate,
} from "../src/services/portable_service_replacement";
import {
  readActiveRestoreHold,
  readVolumeOperation,
  releaseRestoreHold,
  startVolumeOperation,
} from "../src/services/dynamic_state/volume_operations";
import { readSlotVolume } from "../src/services/dynamic_state/volume";
import { setRuntimePolicy } from "../src/services/execution_authorization";
import { runResourcesReleased } from "../src/services/run_stop";
import { stopInstanceRuntime } from "../src/services/runtime_routes/sleep";
import {
  OIDC_ISSUER_PROTOCOL,
  TCP_EGRESS_PROTOCOL,
} from "../src/services/network_authorization";

/** How long a candidate launch may take to be observed before rollback. */
export const APP_UPDATE_VERIFICATION_WINDOW_MS = 10 * 60_000;

/** `updated_by` of every runtime-policy write the update itself makes. */
const APP_UPDATE_POLICY_WRITER = "selfhost-app-update";

export type AppUpdateState =
  | "stopping"
  | "checkpointing"
  | "preparing"
  | "replacing"
  | "verifying"
  | "reverting"
  | "rolling_back"
  | "completed"
  | "failed";

/**
 * Which in-place path an update took: replacing only the changed stateless
 * services of a live Run, the full stop/checkpoint/relaunch Run path, or a
 * Static Web App the Coordinator serves itself (no Run and no state volume).
 */
export type AppUpdatePath = "services" | "run" | "static";

export type AppUpdateError =
  | "instance_not_found"
  | "target_bundle_not_found"
  | "target_bundle_not_ready"
  | "portable_import_not_found"
  | "target_derivation_not_declared"
  | "portable_derivation_not_hostable"
  | "owned_runner_placement_required"
  | "state_shape_incompatible"
  | "state_volume_not_found"
  | "state_volume_missing"
  | "state_volume_runner_mismatch"
  | "state_volume_operation_in_progress"
  | "state_migration_in_progress"
  | "restore_reapproval_required"
  | "app_update_in_progress"
  | "network_egress_binding_not_declared"
  | "network_fixed_tcp_port_not_declared"
  | "portable_binding_required"
  | "portable_binding_not_declared"
  | "tcp_egress_binding_is_operator_managed"
  | "oidc_issuer_binding_is_runner_managed"
  | "portable_binding_config_invalid"
  | "checkpoint_failed"
  | "checkpoint_not_current"
  | "candidate_prepare_failed"
  | "candidate_launch_failed"
  | "stateful_service_stop_not_allowed"
  | "replacement_build_failed"
  | "service_replacement_unavailable"
  | "service_replacement_failed"
  | "service_replacement_timeout"
  | "verification_failed"
  | "verification_timeout"
  | "switch_failed"
  | "switched_inconsistent"
  | "rollback_failed"
  /** A Static Web update would drop a Port people or the organization use. */
  | "data_port_removed"
  | "data_port_protocol_changed"
  | "data_port_declaration_changed"
  /** The new Bundle declares Ports while this installation has them switched off. */
  | "data_resources_disabled"
  /** The selected route of the new Bundle is not a Static Web route. */
  | "static_route_required"
  /** The new Bundle's workspace declarations could not be accepted. */
  | "data_contract_invalid";

export type AppUpdateResult =
  | { ok: true; value: AppUpdateView }
  | { ok: false; code: AppUpdateError; detail?: unknown };

export interface AppUpdateView {
  id: string;
  instance_id: string;
  state: AppUpdateState;
  from_import_id: string;
  to_bundle_id: string;
  to_derivation_ref: string;
  to_import_id: string | null;
  checkpoint_revision_id: string | null;
  failure_code: string | null;
  /** 'services' when only changed stateless services were replaced, else 'run'. */
  path: AppUpdatePath | null;
  replaced_services: string[];
  stopped_services: string[];
  created_at: string;
  updated_at: string;
}

export interface AppUpdateRow extends AppUpdateView {
  from_schema_id: string;
  to_schema_id: string | null;
  checkpoint_operation_id: string | null;
  restore_operation_id: string | null;
  adoption_id: string | null;
  verification_job_id: string | null;
  previous_policy_json: string | null;
  binding_config_encrypted: string | null;
  stop_requested: number;
  candidate_launched: number;
  path: AppUpdatePath | null;
  replaced_services_json: string | null;
  stopped_services_json: string | null;
  /** The pending forward service replacement, or null. */
  service_replacement_id: string | null;
  /** The pending reverse service replacement, or null. */
  reverse_replacement_id: string | null;
  /** The advancer currently allowed to take one step, or null. */
  advancer: string | null;
  /** When that exclusive claim lapses (ISO time), or null. */
  advancing_until: string | null;
}

type BundleReport = {
  bundle: typeof capsuleBundles.$inferSelect;
  report: PortableBundleVerificationReport;
  sha256: string;
};

type PortableRoute = PortableBundleVerificationReport["routes"][number];

type Placement = { kind: "user_runner"; runner_id: string };

const LIVE_ADOPTION_STATUSES = [
  "preparing",
  "snapshotting",
  "drilling",
  "verifying",
  "ready",
  "adopting",
] as const;

function failure(code: AppUpdateError, detail?: unknown): AppUpdateResult {
  return { ok: false, code, detail };
}

function viewOf(row: AppUpdateRow): AppUpdateView {
  return {
    id: row.id,
    instance_id: row.instance_id,
    state: row.state,
    from_import_id: row.from_import_id,
    to_bundle_id: row.to_bundle_id,
    to_derivation_ref: row.to_derivation_ref,
    to_import_id: row.to_import_id,
    checkpoint_revision_id: row.checkpoint_revision_id,
    failure_code: row.failure_code,
    path: row.path ?? null,
    replaced_services: parseJson<string[]>(row.replaced_services_json) ?? [],
    stopped_services: parseJson<string[]>(row.stopped_services_json) ?? [],
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function parseJson<T>(value: string | null): T | null {
  if (!value) return null;
  try {
    return JSON.parse(value) as T;
  } catch {
    return null;
  }
}

async function readReport(
  db: Database,
  bundleId: string,
): Promise<BundleReport | null> {
  const [bundle] = await db
    .select()
    .from(capsuleBundles)
    .where(eq(capsuleBundles.id, bundleId))
    .limit(1);
  if (!bundle || !bundle.validatorReportJson) return null;
  const parsed = portableBundleVerificationReportSchema.safeParse(
    parseJson(bundle.validatorReportJson),
  );
  if (!parsed.success) return null;
  return { bundle, report: parsed.data, sha256: bundle.transportDigest };
}

function routeOf(
  report: PortableBundleVerificationReport,
  derivationRef: string,
): PortableRoute | null {
  return (
    report.routes.find((route) => route.derivation_ref === derivationRef) ?? null
  );
}

/** The one volume-backed state slot of an Instance, if it has any. */
async function volumeSlot(db: Database, instanceId: string) {
  const [slot] = await db
    .select()
    .from(instanceStateSlots)
    .where(
      and(
        eq(instanceStateSlots.computeInstanceId, instanceId),
        eq(instanceStateSlots.storageMode, "runner_volume"),
      ),
    )
    .limit(1);
  return slot ?? null;
}

async function liveAdoption(db: Database, instanceId: string) {
  const [row] = await db
    .select({ id: instanceDerivationAdoptions.id })
    .from(instanceDerivationAdoptions)
    .where(
      and(
        eq(instanceDerivationAdoptions.computeInstanceId, instanceId),
        inArray(instanceDerivationAdoptions.status, [...LIVE_ADOPTION_STATUSES]),
      ),
    )
    .limit(1);
  return row ?? null;
}

function parsePlacement(value: string): Placement | null {
  const parsed = parseJson<Record<string, unknown>>(value);
  return parsed &&
    parsed.kind === "user_runner" &&
    typeof parsed.runner_id === "string" &&
    parsed.runner_id
    ? { kind: "user_runner", runner_id: parsed.runner_id }
    : null;
}

type StateShape = {
  single: NonNullable<PortableRoute["state"]> | null;
  services: Record<string, string[]>;
};

/**
 * The data shape both versions must read identically: the same state keys at
 * the same mount targets, through the same protocol with the same access.
 * A single OCI route names one state; an OCI service group names the state
 * keys each service mounts, so both forms are compared through the same
 * normal form. A version that would start the new program against a fresh
 * directory is never an update.
 */
function stateShape(route: PortableRoute): StateShape {
  return {
    single: route.state ?? null,
    services: Object.fromEntries(
      (route.services ?? []).map((service) => [
        service.name,
        [...service.state].sort(),
      ]),
    ),
  };
}

function stateShapeCompatible(
  oldRoute: PortableRoute,
  newRoute: PortableRoute,
): boolean {
  const oldShape = stateShape(oldRoute);
  const newShape = stateShape(newRoute);
  if (oldShape.single || newShape.single) {
    if (!oldShape.single || !newShape.single) return false;
    return (
      oldShape.single.state_key === newShape.single.state_key &&
      oldShape.single.mount_target === newShape.single.mount_target &&
      oldShape.single.protocol === newShape.single.protocol &&
      oldShape.single.access === newShape.single.access
    );
  }
  if (!oldRoute.services || !newRoute.services) return false;
  const names = new Set([
    ...Object.keys(oldShape.services),
    ...Object.keys(newShape.services),
  ]);
  return [...names].every(
    (name) =>
      (oldShape.services[name] ?? []).join("|") ===
      (newShape.services[name] ?? []).join("|"),
  );
}

/** Read one update row by id. */
async function readRow(db: Database, id: string): Promise<AppUpdateRow | null> {
  return db.$client
    .prepare("SELECT * FROM selfhost_app_updates WHERE id = ?1")
    .bind(id)
    .first<AppUpdateRow>();
}

/** The newest update row of an Instance (history included). */
export async function readAppUpdate(
  db: Database,
  instanceId: string,
): Promise<AppUpdateView | null> {
  const row = await db.$client
    .prepare(
      "SELECT * FROM selfhost_app_updates WHERE instance_id = ?1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(instanceId)
    .first<AppUpdateRow>();
  return row ? viewOf(row) : null;
}

async function readLiveRow(
  db: Database,
  instanceId: string,
): Promise<AppUpdateRow | null> {
  return db.$client
    .prepare(
      "SELECT * FROM selfhost_app_updates WHERE instance_id = ?1 AND state NOT IN ('completed','failed') ORDER BY created_at DESC LIMIT 1",
    )
    .bind(instanceId)
    .first<AppUpdateRow>();
}

/** How long one advancer may hold a row before another may take it over. */
export const APP_UPDATE_ADVANCE_LEASE_MS = 60_000;

/**
 * One advancer's exclusive right to take one step of one update row.
 *
 * `row` is the row as the claiming UPDATE returned it, so every later write
 * compares against exactly the state this advancer claimed.
 */
export interface AppUpdateClaim {
  row: AppUpdateRow;
  state: AppUpdateState;
  token: string;
}

/**
 * Take the right to advance one row, for exactly one step.
 *
 * The claim is one conditional UPDATE: it only succeeds for a row that is
 * still in `expectedState` and whose previous claim has lapsed. A second
 * advancer - the owner's request, the background sweep, or the host CLI in
 * its own process - therefore does nothing at all.
 */
export async function claimAppUpdate(
  db: Database,
  id: string,
  expectedState: AppUpdateState,
): Promise<AppUpdateClaim | null> {
  if (expectedState === "completed" || expectedState === "failed") return null;
  const now = new Date();
  const token = "apadv_" + ulid();
  const row = await db.$client
    .prepare(
      "UPDATE selfhost_app_updates SET advancer = ?2, advancing_until = ?3, updated_at = ?4 WHERE id = ?1 AND state = ?5 AND (advancing_until IS NULL OR advancing_until < ?4) RETURNING *",
    )
    .bind(
      id,
      token,
      new Date(now.getTime() + APP_UPDATE_ADVANCE_LEASE_MS).toISOString(),
      now.toISOString(),
      expectedState,
    )
    .first<AppUpdateRow>();
  return row ? { row, state: expectedState, token } : null;
}

/**
 * Finish the claimed step: record its outcome and release the lease in one
 * compare-and-set on the state this claim took. A stale advancer (its lease
 * lapsed and another took the row) writes nothing, so it can never move the
 * row backwards.
 */
async function releaseClaim(
  db: Database,
  claim: AppUpdateClaim,
  fields: Record<string, string | number | null> = {},
): Promise<boolean> {
  const keys = Object.keys(fields);
  const assignments = keys.map(
    (key, index) => key + " = ?" + String(index + 2),
  );
  assignments.push(
    "advancer = NULL",
    "advancing_until = NULL",
    "updated_at = ?" + String(keys.length + 2),
  );
  const result = await db.$client
    .prepare(
      "UPDATE selfhost_app_updates SET " +
        assignments.join(", ") +
        " WHERE id = ?1 AND state = ?" +
        String(keys.length + 3) +
        " AND advancer = ?" +
        String(keys.length + 4),
    )
    .bind(
      claim.row.id,
      ...keys.map((key) => fields[key]),
      new Date().toISOString(),
      claim.state,
      claim.token,
    )
    .run();
  return (result.meta?.changes ?? 0) === 1;
}

/** Whether the update's candidate import is the one currently serving. */
async function candidateImportActive(
  db: Database,
  row: AppUpdateRow,
): Promise<boolean> {
  if (!row.to_import_id) return false;
  const [candidate] = await db
    .select({ active: portableApplicationImports.active })
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.to_import_id))
    .limit(1);
  return candidate?.active === 1;
}

/** Mark the update's adoption row adopted, if a crash left it behind. */
async function finishAdoption(
  db: Database,
  adoptionId: string | null,
): Promise<void> {
  if (!adoptionId) return;
  const now = new Date().toISOString();
  await db.$client
    .prepare(
      "UPDATE instance_derivation_adoptions SET status = 'adopted', finished_at = COALESCE(finished_at, ?2), updated_at = ?2 WHERE id = ?1 AND status NOT IN ('adopted','aborted')",
    )
    .bind(adoptionId, now)
    .run();
}

interface StoredRuntimePolicy {
  mode: "on_demand" | "always_on";
  desired_state: "running" | "stopped";
  updated_by: string;
}

/** The Instance's stored policy row, or null when it has never had one. */
async function readStoredPolicy(
  db: Database,
  instanceId: string,
): Promise<StoredRuntimePolicy | null> {
  const row = await db.$client
    .prepare(
      "SELECT mode, desired_state, updated_by FROM instance_runtime_policies WHERE compute_instance_id = ?1",
    )
    .bind(instanceId)
    .first<StoredRuntimePolicy>();
  return row ?? null;
}

/**
 * Put back the runtime intent the update took away.
 *
 * Only the full Run path stops the Run, and its `stepStopping` writes
 * on_demand/stopped with updatedBy "selfhost-app-update" so the always-on
 * reconciler does not wake the App while it is being replaced. The preparing
 * step restores the recorded intent BEFORE it launches the candidate Run: a
 * launch reserves the execution authorization from the policy, and a lease
 * claimed under a stopped policy carries none, so the restored generation has
 * to exist first. The terminal outcomes - completed, failed before the switch,
 * rolled back, or switched-inconsistent - call this again as a fallback, and
 * by then it is a no-op.
 *
 * A person may set the policy while the update is in flight. Their intent is
 * newer than the update's, so only the update's own write is undone: the
 * current row's `updated_by` tells the two apart and anything else is kept.
 * An Instance that had no policy row before the update gets none back; the row
 * the update wrote is removed again, which is the state that
 * `readRuntimePolicy` already answers as on_demand/stopped. The services path
 * never stops the Run and a Static Web update has no Run at all, so neither
 * writes the policy and neither restores it.
 */
async function restorePreviousPolicy(
  db: Database,
  row: AppUpdateRow,
): Promise<void> {
  if (row.path === "services" || row.path === "static") return;
  const current = await readStoredPolicy(db, row.instance_id);
  if (!current || current.updated_by !== APP_UPDATE_POLICY_WRITER) return;
  if (row.previous_policy_json === null) {
    await db.$client
      .prepare(
        "DELETE FROM instance_runtime_policies WHERE compute_instance_id = ?1 AND updated_by = ?2",
      )
      .bind(row.instance_id, APP_UPDATE_POLICY_WRITER)
      .run();
    return;
  }
  const previous = parseJson<{
    mode?: "on_demand" | "always_on";
    desired_state?: "running" | "stopped";
  }>(row.previous_policy_json);
  if (!previous?.mode) return;
  if (
    current.mode === previous.mode &&
    current.desired_state === (previous.desired_state ?? "stopped")
  ) {
    // Already back. Writing it again would advance the generation, which
    // revokes the authorization a live Run was launched under, so a terminal
    // outcome that repeats the restore must be a no-op rather than a retry.
    return;
  }
  await setRuntimePolicy(db, {
    instanceId: row.instance_id,
    mode: previous.mode,
    desiredState: previous.desired_state ?? "stopped",
    updatedBy: APP_UPDATE_POLICY_WRITER,
  }).catch(() => undefined);
}

/**
 * Give the updated App its new version's name when nobody renamed it.
 *
 * An import names its Instance from the Bundle's title (the derivation the
 * import handler uses), and an in-place update keeps the Instance. A version
 * that renamed itself ("shared-json-calendar" -> "Calendar") must therefore
 * carry the new title over, or every Library that never personalized the App
 * keeps the old one. Only the exact title the previous import gave is
 * replaced: a name somebody chose is theirs, so an update never overwrites it.
 * The write is a compare-and-set on that old title, so a rename racing this
 * step wins as well.
 */
async function carryImportTitle(
  db: Database,
  row: AppUpdateRow,
): Promise<void> {
  const [from] = await db
    .select({ bundleId: portableApplicationImports.bundleId })
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.from_import_id))
    .limit(1);
  if (!from) return;
  const [previous, next] = await Promise.all([
    readReport(db, from.bundleId),
    readReport(db, row.to_bundle_id),
  ]);
  if (!previous || !next) return;
  const previousTitle = portableImportDisplayName(previous.report);
  const nextTitle = portableImportDisplayName(next.report);
  if (previousTitle === nextTitle) return;
  const client = db.$client;
  const current = await client
    .prepare(
      `SELECT c.id AS compute_id,c.display_name AS display_name,
          i.listing_title AS listing_title
         FROM compute_instances i JOIN computes c ON c.id=i.compute_id
        WHERE i.id=?1`,
    )
    .bind(row.instance_id)
    .first<{
      compute_id: string;
      display_name: string;
      listing_title: string | null;
    }>();
  if (!current) return;
  // A catalogue listing names the App in the Library instead of the Compute;
  // that snapshot is not the import's title and this step must not edit it.
  const instanceName =
    (current.listing_title ?? "").trim() || current.display_name;
  if (instanceName !== previousTitle) return;
  await client
    .prepare(
      "UPDATE computes SET display_name=?2 WHERE id=?1 AND display_name=?3",
    )
    .bind(current.compute_id, nextTitle, previousTitle)
    .run();
}

async function instanceRow(db: Database, instanceId: string) {
  const [instance] = await db
    .select({
      id: computeInstances.id,
      ownerUserId: computeInstances.ownerUserId,
      computeId: computeInstances.computeId,
      schemaId: computeInstances.currentSchemaId,
      status: computeInstances.status,
    })
    .from(computeInstances)
    .where(eq(computeInstances.id, instanceId))
    .limit(1);
  return instance ?? null;
}

async function activeImport(db: Database, instanceId: string) {
  const [row] = await db
    .select()
    .from(portableApplicationImports)
    .where(
      and(
        eq(portableApplicationImports.instanceId, instanceId),
        eq(portableApplicationImports.active, 1),
      ),
    )
    .limit(1);
  return row ?? null;
}

/** Whether the old program's writer and leases are provably done. */
async function instanceAtRest(
  db: Database,
  instanceId: string,
  fromImport: typeof portableApplicationImports.$inferSelect,
  slotId: string | null,
): Promise<boolean> {
  if (fromImport.runId) {
    const released = await runResourcesReleased(
      db,
      fromImport.runId,
      fromImport.leaseId,
    );
    if (!released) return false;
  }
  const [lease] = await db
    .select({ id: runnerLeases.id })
    .from(runnerLeases)
    .innerJoin(runs, eq(runs.id, runnerLeases.runId))
    .innerJoin(computeInstanceRuns, eq(computeInstanceRuns.runId, runs.id))
    .where(
      and(
        eq(computeInstanceRuns.computeInstanceId, instanceId),
        inArray(runnerLeases.status, [
          "pending",
          "claimed",
          "preparing",
          "ready",
          "starting",
          "running",
        ]),
      ),
    )
    .limit(1);
  if (lease) return false;
  if (!slotId) return true;
  const [slot] = await db
    .select({
      activeWriterRunId: instanceStateSlots.activeWriterRunId,
      quarantinedAt: instanceStateSlots.quarantinedAt,
    })
    .from(instanceStateSlots)
    .where(eq(instanceStateSlots.id, slotId))
    .limit(1);
  return Boolean(slot && !slot.activeWriterRunId && !slot.quarantinedAt);
}

/** Stop the candidate attempt without waiting for a Runner report. */
async function stopAttempt(
  db: Database,
  runId: string | null,
  leaseId: string | null,
): Promise<void> {
  const now = new Date().toISOString();
  if (leaseId) {
    await db.$client
      .prepare(
        "UPDATE runner_leases SET stop_requested_at = ?2, updated_at = ?2 WHERE id = ?1 AND status NOT IN ('failed','stopped')",
      )
      .bind(leaseId, now)
      .run();
  }
  if (runId) {
    await db.$client
      .prepare(
        "UPDATE runs SET status = 'stopping', updated_at = ?2 WHERE id = ?1 AND status IN ('queued','starting','ready')",
      )
      .bind(runId, now)
      .run();
  }
}

/** Drop the update's wake fence (the live adoption row). */
async function releaseFence(
  db: Database,
  adoptionId: string | null,
  status: "adopted" | "aborted",
): Promise<void> {
  if (!adoptionId) return;
  const now = new Date().toISOString();
  await db.$client
    .prepare(
      "UPDATE instance_derivation_adoptions SET status = ?2, finished_at = ?3, updated_at = ?3 WHERE id = ?1 AND status NOT IN ('adopted','aborted')",
    )
    .bind(adoptionId, status, now)
    .run();
}

async function finishFailed(
  db: Database,
  claim: AppUpdateClaim,
  code: string,
): Promise<void> {
  // Restore the recorded policy WHILE the wake fence is still up. Dropping the
  // fence lets the always-on reconciler relaunch the previous import, and that
  // ordinary launch only reserves its execution authorization if the policy is
  // already back. The write is a no-op when the preparing step restored it
  // before the candidate; this covers a path that failed earlier.
  if (claim.row.path !== "services") {
    await restorePreviousPolicy(db, claim.row);
  }
  await releaseFence(db, claim.row.adoption_id, "aborted");
  // The service path never stopped the Run nor changed the runtime policy, so
  // there is nothing to restore there: writing the old policy back would only
  // bump a generation the live Run's execution authorization keys off. Its Run
  // must go back to the old import, though, if verification had taken it.
  if (claim.row.path === "services") {
    // A candidate that is already the active import IS the switched state;
    // taking its Run away would contradict the switch.
    if (!(await candidateImportActive(db, claim.row))) {
      await restoreImportRunOwnership(db, claim.row);
    }
  }
  await releaseClaim(db, claim, { state: "failed", failure_code: code });
}

/**
 * Record that a rollback met a candidate import already serving.
 *
 * Restoring the checkpoint would overwrite whatever the new program wrote
 * since it, so the volume is not touched at all: the contradiction is
 * recorded under its own terminal code and left for the host administrator.
 */
async function finishSwitchedInconsistent(
  db: Database,
  claim: AppUpdateClaim,
): Promise<void> {
  console.error(
    "App update " +
      claim.row.id +
      " has its candidate import active; refusing to restore the checkpoint (switched_inconsistent)",
  );
  await finishFailed(db, claim, "switched_inconsistent");
}

/** Start the rollback: stop the candidate and restore the checkpoint. */
async function beginRollback(
  db: Database,
  env: Bindings,
  claim: AppUpdateClaim,
  code: AppUpdateError,
): Promise<void> {
  const row = claim.row;
  if (row.path === "services") {
    await beginServiceRollback(db, env, claim, code);
    return;
  }
  // Once the candidate import is active the switch happened, whatever the row
  // says. Its data must not be replaced by the pre-update checkpoint.
  if (await candidateImportActive(db, row)) {
    await finishSwitchedInconsistent(db, claim);
    return;
  }
  if (row.to_import_id) {
    const [candidate] = await db
      .select({
        runId: portableApplicationImports.runId,
        leaseId: portableApplicationImports.leaseId,
      })
      .from(portableApplicationImports)
      .where(eq(portableApplicationImports.id, row.to_import_id))
      .limit(1);
    await stopAttempt(db, candidate?.runId ?? null, candidate?.leaseId ?? null);
  }
  if (!row.checkpoint_revision_id) {
    await finishFailed(db, claim, code);
    return;
  }
  const instance = await instanceRow(db, row.instance_id);
  if (!instance) {
    await finishFailed(db, claim, "instance_not_found");
    return;
  }
  const started = await startVolumeOperation(db, {
    instanceId: row.instance_id,
    kind: "restore",
    targetRevisionId: row.checkpoint_revision_id,
    requestedBy: instance.ownerUserId,
  });
  if (!started.ok) {
    await finishFailed(db, claim, "rollback_failed");
    return;
  }
  await releaseClaim(db, claim, {
    state: "rolling_back",
    failure_code: code,
    restore_operation_id: started.value.id,
  });
}

/**
 * The candidate is verified: switch the Instance to it, all or nothing.
 *
 * A crash may leave the row behind the switch (the batch committed, the
 * completion write did not). That state is not re-decided: the candidate is
 * the active import, so the switch is already in effect and this only
 * finishes the bookkeeping - it never rolls back.
 *
 * Otherwise the four writes go in one guarded batch, following the shape of
 * src/services/dynamic_state/state_migration.ts: every compare-and-set is
 * followed by a guard INSERT that violates its CHECK when `changes() = 0`,
 * so a CAS that matches nothing aborts the whole transaction. A switch that
 * cannot fully apply therefore leaves the old program active and nothing
 * half-switched.
 *
 * @returns whether the switch is in effect afterwards.
 */
async function switchToCandidate(
  db: Database,
  claim: AppUpdateClaim,
): Promise<boolean> {
  const row = claim.row;
  if (!row.to_import_id || !row.to_schema_id) return false;
  const instance = await instanceRow(db, row.instance_id);
  if (!instance) return false;
  const [candidate] = await db
    .select({ active: portableApplicationImports.active })
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.to_import_id))
    .limit(1);
  const [from] = await db
    .select({ active: portableApplicationImports.active })
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.from_import_id))
    .limit(1);
  if (
    candidate?.active === 1 &&
    from?.active === 0 &&
    instance.schemaId === row.to_schema_id
  ) {
    // The switch is already in effect; only its bookkeeping is left.
    await finishAdoption(db, row.adoption_id);
    if (
      await releaseClaim(db, claim, {
        state: "completed",
        failure_code: null,
      })
    ) {
      await carryImportTitle(db, row);
      // Fallback only: the preparing step restored the policy before the
      // candidate was launched, so this is a no-op unless the update failed
      // before reaching it.
      if (row.path !== "services") await restorePreviousPolicy(db, row);
    }
    return true;
  }
  const now = new Date().toISOString();
  const guard = () =>
    db.$client.prepare(
      "INSERT INTO selfhost_app_update_cas_guard (ok) SELECT 0 WHERE changes() = 0",
    );
  const statements = [
    db.$client
      .prepare(
        "UPDATE portable_application_imports SET active = 0, updated_at = ?2 WHERE id = ?1 AND active = 1",
      )
      .bind(row.from_import_id, now),
    guard(),
    db.$client
      .prepare(
        "UPDATE portable_application_imports SET active = 1, adopted_at = ?2, updated_at = ?2 WHERE id = ?1 AND active = 0",
      )
      .bind(row.to_import_id, now),
    guard(),
    db.$client
      .prepare(
        "UPDATE compute_instances SET current_schema_id = ?2, updated_at = ?3 WHERE id = ?1 AND current_schema_id = ?4",
      )
      .bind(row.instance_id, row.to_schema_id, now, row.from_schema_id),
    guard(),
  ];
  if (row.adoption_id) {
    statements.push(
      db.$client
        .prepare(
          "UPDATE instance_derivation_adoptions SET status = 'adopted', finished_at = ?3, updated_at = ?3 WHERE id = ?1 AND status = ?2",
        )
        .bind(row.adoption_id, "verifying", now),
      guard(),
    );
  }
  try {
    await db.$client.batch(statements);
  } catch {
    // A guard aborted the batch, including the import flips: the old program
    // is still the public state and the caller rolls back from a clean point.
    return false;
  }
  if (
    await releaseClaim(db, claim, { state: "completed", failure_code: null })
  ) {
    await carryImportTitle(db, row);
    // Fallback only, and deliberately idempotent: the live candidate Run's
    // authorization keys off the restored generation, so restoring again must
    // not advance it. A service replacement never changes the runtime policy.
    if (row.path !== "services") await restorePreviousPolicy(db, row);
  }
  return true;
}

/** The validator-reported services of an OCI service group route, if it is one. */
function serviceRouteServices(
  route: PortableRoute,
): NonNullable<PortableRoute["services"]> | null {
  return route.realization === "oci_service_group" && route.services
    ? route.services
    : null;
}

function canonicalServicePorts(
  service: NonNullable<PortableRoute["services"]>[number],
): string {
  return canonicalJson(
    [...service.ports].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
  );
}

/** One service's definition, in a form two versions can be compared by. */
function serviceDefinition(
  service: NonNullable<PortableRoute["services"]>[number],
): string {
  return canonicalJson({
    runtimes: service.runtimes,
    argv: service.argv,
    cwd: service.cwd,
    env: service.env,
    ports: [...service.ports].sort((a, b) =>
      a.id < b.id ? -1 : a.id > b.id ? 1 : 0,
    ),
    state: [...service.state].sort(),
    bindings: [...service.bindings].sort(),
    ...(service.input_ids ? { input_ids: service.input_ids } : {}),
  });
}

/**
 * Which services a candidate changes, when the two routes have the same live
 * shape (same service names, ports/endpoints and state). Null means the route
 * pair is not a same-shape service group, so only the full path applies.
 */
function changedServiceNames(
  oldRoute: PortableRoute,
  newRoute: PortableRoute,
): string[] | null {
  const oldServices = serviceRouteServices(oldRoute);
  const newServices = serviceRouteServices(newRoute);
  if (!oldServices || !newServices) return null;
  if (oldServices.length !== newServices.length) return null;
  const newByName = new Map(newServices.map((service) => [service.name, service]));
  if (newByName.size !== newServices.length) return null;
  const changed: string[] = [];
  for (const oldService of oldServices) {
    const newService = newByName.get(oldService.name);
    if (!newService) return null;
    if (
      canonicalServicePorts(oldService) !== canonicalServicePorts(newService) ||
      canonicalJson([...oldService.state].sort()) !==
        canonicalJson([...newService.state].sort())
    )
      return null;
    if (serviceDefinition(oldService) !== serviceDefinition(newService))
      changed.push(oldService.name);
  }
  return changed;
}

/** Every secret name the live Run was launched with. */
function liveSecretNamesOf(
  launchSpec: Record<string, unknown>,
): Set<string> {
  const names = new Set<string>();
  const realization = launchSpec.realization as
    | { services?: unknown }
    | undefined;
  const services = Array.isArray(realization?.services)
    ? realization.services
    : [];
  for (const service of services as Array<{ secret_grants?: unknown }>) {
    if (!Array.isArray(service?.secret_grants)) continue;
    for (const grant of service.secret_grants as Array<{ name?: unknown }>) {
      if (typeof grant?.name === "string") names.add(grant.name);
    }
  }
  return names;
}

interface UpdatePathPlan {
  path: AppUpdatePath;
  /** Services whose containers are replaced (service path only). */
  changed: string[];
  /** Services the chosen path stops. */
  stopped: string[];
  /** Stopped services that hold state (a full-path confirmation is required). */
  stateful: string[];
}

/**
 * Choose how the update replaces the program (zero-downtime updates, section
 * 2). The service path is used only when EVERY one of these holds:
 *
 *   - both routes are OCI service groups with the same service names,
 *     ports/endpoints and state;
 *   - every changed service holds no state in either version;
 *   - no changed service needs a secret Binding the live Run does not hold;
 *   - the live import's workspace materialization ref is set and equals the
 *     candidate's workspace digest (the replacement keeps the live workspace);
 *   - the live Run is ready, on a Runner advertising
 *     `run=ato.service-replacement@1`.
 *
 * Anything else - including any doubt - uses today's full path unchanged.
 */
async function chooseUpdatePath(
  db: Database,
  input: {
    from: typeof portableApplicationImports.$inferSelect;
    oldRoute: PortableRoute;
    newRoute: PortableRoute;
    goalReport: PortableBundleVerificationReport;
  },
): Promise<UpdatePathPlan> {
  const oldServices = serviceRouteServices(input.oldRoute) ?? [];
  const newServices = serviceRouteServices(input.newRoute) ?? [];
  const stopped = [
    ...new Set([
      ...oldServices.map((service) => service.name),
      ...newServices.map((service) => service.name),
    ]),
  ].sort();
  const stateful = oldServices
    .filter((service) => service.state.length > 0)
    .map((service) => service.name)
    .sort();
  const full: UpdatePathPlan = { path: "run", changed: [], stopped, stateful };
  const changed = changedServiceNames(input.oldRoute, input.newRoute);
  if (!changed || changed.length === 0) return full;
  // A replacement launches the changed services against the live Run's already
  // resolved context, so the Runner keeps the live workspace mounted (/app is
  // shared by every service). Unless that workspace is the candidate's own,
  // the replacement would serve stale files under a "completed" update; only
  // the full path materializes the candidate's workspace.
  if (
    !input.from.workspaceMaterializationRef ||
    input.from.workspaceMaterializationRef !==
      input.goalReport.workspace?.artifact_digest
  )
    return full;
  const oldByName = new Map(oldServices.map((service) => [service.name, service]));
  const newByName = new Map(newServices.map((service) => [service.name, service]));
  for (const name of changed) {
    if (
      (oldByName.get(name)?.state.length ?? 0) > 0 ||
      (newByName.get(name)?.state.length ?? 0) > 0
    )
      return full;
  }
  const live = await liveRunContext(db, input.from);
  if (!live) return full;
  if (
    !runnerAdvertises(
      live.runnerCapabilitiesJson,
      SERVICE_REPLACEMENT_RUNNER_CAPABILITY,
    )
  )
    return full;
  const liveSecrets = liveSecretNamesOf(live.launchSpec);
  const declared = new Map(
    input.goalReport.required_bindings.map((binding) => [binding.id, binding]),
  );
  for (const name of changed) {
    const service = newByName.get(name);
    if (!service) return full;
    for (const bindingId of service.bindings) {
      const binding = declared.get(bindingId);
      if (!binding) return full;
      if (
        binding.protocol === TCP_EGRESS_PROTOCOL ||
        binding.protocol === OIDC_ISSUER_PROTOCOL
      )
        continue;
      // The replacement never adds a secret to the Run's context.
      if (!liveSecrets.has(binding.environment)) return full;
    }
  }
  const replaced = [...changed].sort();
  return { path: "services", changed: replaced, stopped: replaced, stateful };
}

/**
 * Preflight and record an in-place update. Nothing is stopped, checkpointed
 * or launched here: every refusal is decided before the first side effect.
 */
export async function requestAppUpdate(
  db: Database,
  env: Bindings,
  input: {
    instanceId: string;
    ownerUserId: string;
    requestedBy: string;
    bundleId: string;
    derivationRef?: string | null;
    bindings?: Record<string, string>;
    /**
     * Whether the host administrator accepted stopping a stateful service.
     * Only a full-path update may need it; the service path never stops one.
     */
    allowStatefulStop?: boolean;
  },
): Promise<AppUpdateResult> {
  const instance = await instanceRow(db, input.instanceId);
  if (
    !instance ||
    instance.ownerUserId !== input.ownerUserId ||
    instance.status !== "active"
  ) {
    return failure("instance_not_found");
  }
  if (await readLiveRow(db, input.instanceId)) {
    return failure("app_update_in_progress");
  }
  const from = await activeImport(db, input.instanceId);
  if (!from) return failure("portable_import_not_found");
  const old = await readReport(db, from.bundleId);
  if (!old || old.bundle.validationStatus !== "ready") {
    return failure("portable_import_not_found");
  }
  // A Static Web App is served by the Coordinator itself: an update keeps the
  // Instance, its people and its Bindings and only changes the Schema behind
  // it. A Run-backed App keeps the paths below unchanged.
  if (realizationOf(old.report, from.selectedDerivationRef) === "static_web") {
    return requestStaticAppUpdate(db, env, input, { instance, from });
  }
  if (await liveAdoption(db, input.instanceId)) {
    return failure("state_migration_in_progress");
  }
  if (await readActiveRestoreHold(db, input.instanceId)) {
    return failure("restore_reapproval_required");
  }
  const slot = await volumeSlot(db, input.instanceId);
  if (!slot) return failure("state_volume_not_found");
  const volume = await readSlotVolume(db, slot.id);
  if (!volume) return failure("state_volume_not_found");
  if (volume.status === "missing") return failure("state_volume_missing");
  const [operation] = await db
    .select({ id: instanceStateVolumeOperations.id })
    .from(instanceStateVolumeOperations)
    .where(
      and(
        eq(instanceStateVolumeOperations.stateSlotId, slot.id),
        inArray(instanceStateVolumeOperations.status, [
          "waiting_for_stop",
          "running",
        ]),
      ),
    )
    .limit(1);
  if (operation) return failure("state_volume_operation_in_progress");

  const goal = await readReport(db, input.bundleId);
  if (!goal || goal.bundle.ownerUserId !== input.ownerUserId) {
    return failure("target_bundle_not_found");
  }
  if (
    goal.bundle.validationStatus !== "ready" ||
    !(
      (goal.bundle.formatVersion === 3 &&
        goal.bundle.profile === "ato.portable-application/1") ||
      (goal.bundle.formatVersion === 4 &&
        goal.bundle.profile === "ato.portable-application/2")
    )
  ) {
    return failure("target_bundle_not_ready");
  }
  const derivations = goal.report.derivation_refs;
  const requestedDerivation =
    input.derivationRef ??
    (derivations.includes(from.selectedDerivationRef)
      ? from.selectedDerivationRef
      : derivations[0]);
  if (!requestedDerivation || !derivations.includes(requestedDerivation)) {
    return failure("target_derivation_not_declared");
  }
  const newRoute = routeOf(goal.report, requestedDerivation);
  if (
    !newRoute ||
    (newRoute.realization !== "oci" &&
      newRoute.realization !== "oci_service_group") ||
    !goal.report.workspace
  ) {
    return failure("portable_derivation_not_hostable");
  }
  const oldRoute = routeOf(old.report, from.selectedDerivationRef);
  if (
    !oldRoute ||
    (oldRoute.realization !== "oci" &&
      oldRoute.realization !== "oci_service_group")
  ) {
    return failure("portable_derivation_not_hostable");
  }
  if (!stateShapeCompatible(oldRoute, newRoute)) {
    return failure("state_shape_incompatible");
  }
  const placement = parsePlacement(from.placementJson);
  if (!placement) return failure("owned_runner_placement_required");
  if (placement.runner_id !== volume.runnerId) {
    return failure("state_volume_runner_mismatch");
  }
  const network = await networkStillDeclared(
    db,
    input.instanceId,
    newRoute,
    goal.report,
  );
  if (network) return failure(network);

  const bindings = await resolveBindings(env, {
    instanceId: input.instanceId,
    from,
    old: old.report,
    goal: goal.report,
    supplied: input.bindings ?? {},
  });
  if (!bindings.ok) return bindings;
  const bindingConfigEncrypted =
    Object.keys(bindings.value).length > 0
      ? await sealPortableBindingConfig(env, bindings.value, {
          instanceId: input.instanceId,
          parentRoot: goal.report.root_contract_ref,
        })
      : null;

  // Decide the path before the first side effect, so a refusal leaves the
  // Instance exactly as it was.
  const plan = await chooseUpdatePath(db, {
    from,
    oldRoute,
    newRoute,
    goalReport: goal.report,
  });
  if (plan.path === "run" && plan.stateful.length > 0 && !input.allowStatefulStop) {
    return failure("stateful_service_stop_not_allowed", {
      services: plan.stateful,
    });
  }

  const now = new Date().toISOString();
  const id = "apu_" + ulid();
  const adoptionId = "dadopt_" + ulid();
  // Record how the App runs before the first side effect. The update itself
  // writes on_demand/stopped when it stops the Run, so the values have to live
  // with the update row until its last step restores them. A JSON NULL means
  // the Instance had no policy row: finishing the update then takes the row it
  // wrote away rather than leaving a decision nobody made.
  const policyBeforeUpdate = await readStoredPolicy(db, input.instanceId);
  const previousPolicy = policyBeforeUpdate
    ? JSON.stringify({
        mode: policyBeforeUpdate.mode,
        desired_state: policyBeforeUpdate.desired_state,
      })
    : null;
  await db.$client
    .prepare(
      "INSERT INTO instance_derivation_adoptions (id, compute_instance_id, status, from_import_id, from_bundle_id, from_bundle_sha256, from_derivation_ref, from_schema_id, to_bundle_id, to_bundle_sha256, to_derivation_ref, to_compute_id, to_schema_id, contract_ref, requested_by) VALUES (?1, ?2, 'verifying', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )
    .bind(
      adoptionId,
      input.instanceId,
      from.id,
      from.bundleId,
      from.bundleSha256,
      from.selectedDerivationRef,
      instance.schemaId,
      goal.bundle.id,
      goal.sha256,
      requestedDerivation,
      instance.computeId,
      instance.schemaId,
      goal.report.root_contract_ref,
      input.requestedBy,
    )
    .run();
  try {
    await db.$client
      .prepare(
        "INSERT INTO selfhost_app_updates (id, instance_id, from_import_id, from_schema_id, to_bundle_id, to_derivation_ref, state, path, replaced_services_json, stopped_services_json, previous_policy_json, binding_config_encrypted, adoption_id, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)",
      )
      .bind(
        id,
        input.instanceId,
        from.id,
        instance.schemaId,
        goal.bundle.id,
        requestedDerivation,
        plan.path === "services" ? "preparing" : "stopping",
        plan.path,
        JSON.stringify(plan.changed),
        JSON.stringify(plan.stopped),
        previousPolicy,
        bindingConfigEncrypted,
        adoptionId,
        now,
      )
      .run();
  } catch (error) {
    await releaseFence(db, adoptionId, "aborted");
    throw error;
  }
  const row = await readRow(db, id);
  if (!row) throw new Error("app update row vanished");
  return { ok: true, value: viewOf(row) };
}

/**
 * Network grants survive an update only when the new version still declares
 * what they authorize: an egress grant's binding AND its owning service, and
 * every fixed allocation's port.
 */
async function networkStillDeclared(
  db: Database,
  instanceId: string,
  route: PortableRoute,
  report: PortableBundleVerificationReport,
): Promise<AppUpdateError | null> {
  const egress = await db
    .select({
      bindingId: instanceTcpEgressGrants.bindingId,
      serviceId: instanceTcpEgressGrants.serviceId,
    })
    .from(instanceTcpEgressGrants)
    .where(
      and(
        eq(instanceTcpEgressGrants.computeInstanceId, instanceId),
        eq(instanceTcpEgressGrants.status, "enabled"),
      ),
    );
  const declaredEgress = new Set(
    report.required_bindings
      .filter((binding) => binding.protocol === TCP_EGRESS_PROTOCOL)
      .map((binding) => binding.id),
  );
  for (const grant of egress) {
    if (!declaredEgress.has(grant.bindingId)) {
      return "network_egress_binding_not_declared";
    }
    const owner = (route.services ?? []).find((service) =>
      service.bindings.includes(grant.bindingId),
    );
    if (!owner || owner.name !== grant.serviceId) {
      return "network_egress_binding_not_declared";
    }
  }
  const allocations = await db
    .select({ portId: instanceTcpAllocations.portId })
    .from(instanceTcpAllocations)
    .where(
      and(
        eq(instanceTcpAllocations.computeInstanceId, instanceId),
        eq(instanceTcpAllocations.status, "allocated"),
      ),
    );
  const declaredPorts = new Set<string>(
    (route.services ?? []).flatMap((service) =>
      service.ports.map((port) => port.id),
    ),
  );
  for (const allocation of allocations) {
    if (!declaredPorts.has(allocation.portId)) {
      return "network_fixed_tcp_port_not_declared";
    }
  }
  return null;
}

async function resolveBindings(
  env: Bindings,
  input: {
    instanceId: string;
    from: typeof portableApplicationImports.$inferSelect;
    old: PortableBundleVerificationReport;
    goal: PortableBundleVerificationReport;
    supplied: Record<string, string>;
  },
): Promise<
  | { ok: true; value: Record<string, string> }
  | { ok: false; code: AppUpdateError; detail?: unknown }
> {
  let carried: Record<string, string> = {};
  if (input.from.bindingConfigEncrypted) {
    try {
      carried = await openPortableBindingConfig(
        env,
        input.from.bindingConfigEncrypted,
        {
          instanceId: input.instanceId,
          parentRoot: input.old.root_contract_ref,
        },
      );
    } catch {
      return { ok: false, code: "portable_binding_config_invalid" };
    }
  }
  const declared = new Map(
    input.goal.required_bindings.map((binding) => [binding.id, binding]),
  );
  const merged: Record<string, string> = {};
  for (const [id, value] of Object.entries(carried)) {
    const binding = declared.get(id);
    if (
      binding &&
      binding.protocol !== TCP_EGRESS_PROTOCOL &&
      binding.protocol !== OIDC_ISSUER_PROTOCOL &&
      value
    ) {
      merged[id] = value;
    }
  }
  for (const [id, value] of Object.entries(input.supplied)) {
    const binding = declared.get(id);
    if (!binding) {
      return {
        ok: false,
        code: "portable_binding_not_declared",
        detail: { binding_id: id },
      };
    }
    if (binding.protocol === TCP_EGRESS_PROTOCOL) {
      return {
        ok: false,
        code: "tcp_egress_binding_is_operator_managed",
        detail: { binding_id: id },
      };
    }
    if (binding.protocol === OIDC_ISSUER_PROTOCOL) {
      return {
        ok: false,
        code: "oidc_issuer_binding_is_runner_managed",
        detail: { binding_id: id },
      };
    }
    if (typeof value !== "string" || value.length === 0) {
      return {
        ok: false,
        code: "portable_binding_required",
        detail: { binding_id: id },
      };
    }
    merged[id] = value;
  }
  const missing = input.goal.required_bindings.find(
    (binding) =>
      binding.protocol !== TCP_EGRESS_PROTOCOL &&
      binding.protocol !== OIDC_ISSUER_PROTOCOL &&
      binding.required &&
      !merged[binding.id],
  );
  if (missing) {
    return {
      ok: false,
      code: "portable_binding_required",
      detail: { binding_id: missing.id },
    };
  }
  return { ok: true, value: merged };
}

/**
 * Advance one update as far as it can safely go right now.
 *
 * Every iteration claims the row for one step. If another advancer owns the
 * next step - including one in another process - this call changes nothing.
 */
export async function advanceAppUpdate(
  db: Database,
  env: Bindings,
  id: string,
  analytics: RunAnalytics = DETACHED_RUN_ANALYTICS,
): Promise<AppUpdateView | null> {
  for (let guard = 0; guard < 8; guard += 1) {
    const current = await readRow(db, id);
    if (!current) return null;
    if (current.state === "completed" || current.state === "failed") {
      return viewOf(current);
    }
    const claim = await claimAppUpdate(db, id, current.state);
    // Some other caller owns the next step: do nothing.
    if (!claim) break;
    const progressed = await stepAppUpdate(db, env, claim, analytics);
    if (!progressed) break;
  }
  const row = await readRow(db, id);
  return row ? viewOf(row) : null;
}

async function stepAppUpdate(
  db: Database,
  env: Bindings,
  claim: AppUpdateClaim,
  analytics: RunAnalytics,
): Promise<boolean> {
  // A Static Web update has no Run to stop and no state volume to checkpoint:
  // it records its candidate Schema and then switches in one guarded batch.
  if (claim.row.path === "static") return stepStaticUpdate(db, env, claim);
  switch (claim.state) {
    case "stopping":
      return stepStopping(db, env, claim);
    case "checkpointing":
      return stepCheckpointing(db, claim);
    case "preparing":
      return stepPreparing(db, env, claim, analytics);
    case "replacing":
      return stepReplacing(db, env, claim);
    case "verifying":
      return stepVerifying(db, env, claim);
    case "reverting":
      return stepReverting(db, claim);
    case "rolling_back":
      return stepRollingBack(db, claim);
    default:
      // A state this release does not advance: give the claim back rather
      // than leave the row owned until the lease lapses.
      await releaseClaim(db, claim);
      return false;
  }
}

async function stepStopping(
  db: Database,
  env: Bindings,
  claim: AppUpdateClaim,
): Promise<boolean> {
  const row = claim.row;
  const instance = await instanceRow(db, row.instance_id);
  if (!instance) {
    await finishFailed(db, claim, "instance_not_found");
    return true;
  }
  if (row.stop_requested !== 1) {
    await stopInstanceRuntime(db, row.instance_id, env).catch(() => null);
    await setRuntimePolicy(db, {
      instanceId: row.instance_id,
      mode: "on_demand",
      desiredState: "stopped",
      updatedBy: APP_UPDATE_POLICY_WRITER,
    });
    await releaseClaim(db, claim, { stop_requested: 1 });
    return true;
  }
  const [from] = await db
    .select()
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.from_import_id))
    .limit(1);
  if (!from) {
    await finishFailed(db, claim, "portable_import_not_found");
    return true;
  }
  const slot = await volumeSlot(db, row.instance_id);
  if (!(await instanceAtRest(db, row.instance_id, from, slot?.id ?? null))) {
    await releaseClaim(db, claim);
    return false;
  }
  await releaseClaim(db, claim, { state: "checkpointing" });
  return true;
}

async function stepCheckpointing(
  db: Database,
  claim: AppUpdateClaim,
): Promise<boolean> {
  const row = claim.row;
  const slot = await volumeSlot(db, row.instance_id);
  if (!slot) {
    await finishFailed(db, claim, "state_volume_not_found");
    return true;
  }
  if (!row.checkpoint_operation_id) {
    const instance = await instanceRow(db, row.instance_id);
    if (!instance) {
      await finishFailed(db, claim, "instance_not_found");
      return true;
    }
    const started = await startVolumeOperation(db, {
      instanceId: row.instance_id,
      kind: "checkpoint",
      requestedBy: instance.ownerUserId,
    });
    if (!started.ok) {
      await finishFailed(db, claim, started.code);
      return true;
    }
    await releaseClaim(db, claim, {
      checkpoint_operation_id: started.value.id,
    });
    return true;
  }
  const operation = await readVolumeOperation(db, {
    instanceId: row.instance_id,
    operationId: row.checkpoint_operation_id,
  });
  if (!operation) {
    await finishFailed(db, claim, "checkpoint_failed");
    return true;
  }
  if (operation.status === "waiting_for_stop" || operation.status === "running") {
    await releaseClaim(db, claim);
    return false;
  }
  if (operation.status !== "succeeded" || !operation.resultRevisionId) {
    await finishFailed(db, claim, "checkpoint_failed");
    return true;
  }
  const [current] = await db
    .select({
      headRevisionId: instanceStateSlots.headRevisionId,
      writerEpoch: instanceStateSlots.writerEpoch,
    })
    .from(instanceStateSlots)
    .where(eq(instanceStateSlots.id, slot.id))
    .limit(1);
  const [backing] = await db.$client
    .prepare(
      "SELECT checkpoint_revision_id AS revisionId, checkpoint_writer_epoch AS writerEpoch FROM instance_state_volumes WHERE state_slot_id = ?1",
    )
    .bind(slot.id)
    .all<{ revisionId: string | null; writerEpoch: number | null }>()
    .then((result) => result.results);
  if (
    !backing?.revisionId ||
    backing.revisionId !== operation.resultRevisionId ||
    backing.writerEpoch !== (current?.writerEpoch ?? -1) ||
    current?.headRevisionId !== operation.resultRevisionId
  ) {
    await finishFailed(db, claim, "checkpoint_not_current");
    return true;
  }
  await releaseClaim(db, claim, {
    state: "preparing",
    checkpoint_revision_id: operation.resultRevisionId,
  });
  return true;
}

/** A live Run whose services a service update may replace without stopping it. */
interface LiveRunContext {
  runId: string;
  leaseId: string;
  runnerId: string;
  runnerCapabilitiesJson: string | null;
  /** The launch spec the live Run is running. */
  launchSpec: Record<string, unknown>;
}

/**
 * The Run the active import is serving, with exactly the facts a service
 * replacement needs: it is ready, it was launched on a runtime_launch lease,
 * and that lease still carries its launch spec.
 */
async function liveRunContextForRun(
  db: Database,
  input: { runId: string; leaseId: string },
): Promise<LiveRunContext | null> {
  const [lease] = await db
    .select({
      id: runnerLeases.id,
      runId: runnerLeases.runId,
      runnerId: runnerLeases.runnerId,
      status: runnerLeases.status,
      commandJson: runnerLeases.commandJson,
      stopRequestedAt: runnerLeases.stopRequestedAt,
      stoppedAt: runnerLeases.stoppedAt,
    })
    .from(runnerLeases)
    .where(eq(runnerLeases.id, input.leaseId))
    .limit(1);
  if (
    !lease ||
    lease.runId !== input.runId ||
    lease.status !== "ready" ||
    lease.stopRequestedAt ||
    lease.stoppedAt
  )
    return null;
  const [run] = await db
    .select({ status: runs.status })
    .from(runs)
    .where(eq(runs.id, input.runId))
    .limit(1);
  if (!run || run.status !== "ready") return null;
  let launchSpec: unknown;
  try {
    launchSpec = (JSON.parse(lease.commandJson) as Record<string, unknown>)
      .launch_spec;
  } catch {
    return null;
  }
  if (!launchSpec || typeof launchSpec !== "object" || Array.isArray(launchSpec))
    return null;
  const [runner] = await db
    .select({ capabilitiesJson: runnerDevices.capabilitiesJson })
    .from(runnerDevices)
    .where(eq(runnerDevices.id, lease.runnerId))
    .limit(1);
  return {
    runId: lease.runId,
    leaseId: lease.id,
    runnerId: lease.runnerId,
    runnerCapabilitiesJson: runner?.capabilitiesJson ?? null,
    launchSpec: launchSpec as Record<string, unknown>,
  };
}

/** The Run an import is serving, if any. */
async function liveRunContext(
  db: Database,
  from: typeof portableApplicationImports.$inferSelect,
): Promise<LiveRunContext | null> {
  if (!from.runId || !from.leaseId) return null;
  return liveRunContextForRun(db, {
    runId: from.runId,
    leaseId: from.leaseId,
  });
}

/** Whether a Runner advertised one capability token. */
function runnerAdvertises(
  capabilitiesJson: string | null,
  capability: string,
): boolean {
  if (!capabilitiesJson) return false;
  try {
    const parsed: unknown = JSON.parse(capabilitiesJson);
    return Array.isArray(parsed) && parsed.includes(capability);
  } catch {
    return false;
  }
}

/** Create the candidate's schema and import rows if they do not exist yet. */
async function ensureCandidateImport(
  db: Database,
  input: {
    row: AppUpdateRow;
    instance: { ownerUserId: string; computeId: string };
    goal: BundleReport;
    from: typeof portableApplicationImports.$inferSelect;
  },
): Promise<{ schemaId: string; importId: string }> {
  const row = input.row;
  const materializationId =
    "portable_runtime_" +
    row.to_bundle_id +
    "_" +
    row.to_derivation_ref.slice(-16);
  let schemaId = row.to_schema_id;
  if (!schemaId) {
    const schema = await upsertSchema(db, {
      computeId: input.instance.computeId,
      capsuleRevisionId: "portable:" + row.to_bundle_id,
      staticMaterializationId: materializationId,
    });
    schemaId = schema.id;
  }
  let importId = row.to_import_id;
  if (!importId) {
    importId = "pai_" + ulid();
    const now = new Date().toISOString();
    await db.$client
      .prepare(
        "INSERT INTO portable_application_imports (id, owner_user_id, bundle_id, instance_id, materialization_id, bundle_sha256, root_contract_ref, application_ref, selected_derivation_ref, placement_json, binding_config_encrypted, session_kind, active, adoption_id, verification_status, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'durable', 0, ?12, 'pending', ?13, ?13)",
      )
      .bind(
        importId,
        input.instance.ownerUserId,
        row.to_bundle_id,
        row.instance_id,
        materializationId,
        input.goal.sha256,
        input.goal.report.root_contract_ref,
        input.goal.bundle.applicationRef,
        row.to_derivation_ref,
        input.from.placementJson,
        row.binding_config_encrypted,
        row.adoption_id,
        now,
      )
      .run();
  }
  return { schemaId, importId };
}

/**
 * Move the live Run's ownership from the old import to the candidate.
 *
 * `portable_application_imports` allows one import per Run, so a service
 * replacement - which keeps the SAME Run - hands the Run to the candidate for
 * the verification window and gives it back if the update fails. The transfer
 * is a compare-and-set: the old import must still hold exactly that Run and
 * the candidate must hold none, so a lost response can never move the Run to
 * a second import.
 */
async function transferRunToCandidate(
  db: Database,
  input: {
    fromImportId: string;
    candidateImportId: string;
    runId: string;
    leaseId: string;
  },
): Promise<boolean> {
  const [from] = await db
    .select({
      runId: portableApplicationImports.runId,
      leaseId: portableApplicationImports.leaseId,
    })
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, input.fromImportId))
    .limit(1);
  const [candidate] = await db
    .select({
      runId: portableApplicationImports.runId,
      leaseId: portableApplicationImports.leaseId,
    })
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, input.candidateImportId))
    .limit(1);
  if (
    candidate?.runId === input.runId &&
    candidate.leaseId === input.leaseId &&
    from?.runId === null &&
    from.leaseId === null
  )
    return true; // Already transferred: a retried step is not a new transfer.
  if (
    from?.runId !== input.runId ||
    from.leaseId !== input.leaseId ||
    candidate?.runId !== null ||
    candidate.leaseId !== null
  )
    return false;
  const now = new Date().toISOString();
  const guard = () =>
    db.$client.prepare(
      "INSERT INTO selfhost_app_update_cas_guard (ok) SELECT 0 WHERE changes() = 0",
    );
  try {
    await db.$client.batch([
      db.$client
        .prepare(
          "UPDATE portable_application_imports SET run_id = NULL, lease_id = NULL, updated_at = ?3 WHERE id = ?1 AND run_id = ?2 AND lease_id = ?4",
        )
        .bind(input.fromImportId, input.runId, now, input.leaseId),
      guard(),
      db.$client
        .prepare(
          "UPDATE portable_application_imports SET run_id = ?2, lease_id = ?3, updated_at = ?4 WHERE id = ?1 AND run_id IS NULL AND lease_id IS NULL",
        )
        .bind(input.candidateImportId, input.runId, input.leaseId, now),
      guard(),
    ]);
    return true;
  } catch {
    return false;
  }
}

/** Give the live Run back to the old import after a failed replacement. */
async function restoreImportRunOwnership(
  db: Database,
  row: AppUpdateRow,
): Promise<void> {
  if (!row.to_import_id) return;
  const [candidate] = await db
    .select({
      runId: portableApplicationImports.runId,
      leaseId: portableApplicationImports.leaseId,
    })
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.to_import_id))
    .limit(1);
  if (!candidate?.runId || !candidate.leaseId) return;
  const now = new Date().toISOString();
  try {
    await db.$client.batch([
      db.$client
        .prepare(
          "UPDATE portable_application_imports SET run_id = NULL, lease_id = NULL, updated_at = ?3 WHERE id = ?1 AND run_id = ?2",
        )
        .bind(row.to_import_id, candidate.runId, now),
      db.$client
        .prepare(
          "UPDATE portable_application_imports SET run_id = ?2, lease_id = ?3, updated_at = ?4 WHERE id = ?1 AND run_id IS NULL AND lease_id IS NULL",
        )
        .bind(row.from_import_id, candidate.runId, candidate.leaseId, now),
    ]);
  } catch (error) {
    console.error(
      "App update " +
        row.id +
        " could not return its Run to the old import: " +
        (error instanceof Error ? error.message : String(error)),
    );
  }
}

/** Queue the candidate Contract verification against one Run and its lease. */
async function queueCandidateVerification(
  db: Database,
  input: {
    importId: string;
    runId: string;
    leaseId: string;
    report: PortableBundleVerificationReport;
  },
): Promise<string> {
  // A retried step must reuse the attempt it already queued, not mint a second
  // one (one active job per import is the schema's rule).
  const [active] = await db
    .select({ id: portableApplicationVerificationJobs.id })
    .from(portableApplicationVerificationJobs)
    .where(
      and(
        eq(portableApplicationVerificationJobs.importId, input.importId),
        inArray(portableApplicationVerificationJobs.status, [
          "queued",
          "claimed",
        ]),
      ),
    )
    .limit(1);
  if (active) return active.id;
  const jobId = "pav_" + ulid();
  const now = new Date().toISOString();
  const deadline = new Date(
    Date.parse(now) + APP_UPDATE_VERIFICATION_WINDOW_MS,
  ).toISOString();
  await db.$client.batch([
    db.$client
      .prepare(
        "UPDATE portable_application_imports SET workspace_materialization_ref = ?2, attempt_deadline_at = ?3, updated_at = ?4 WHERE id = ?1",
      )
      .bind(
        input.importId,
        input.report.workspace?.artifact_digest ?? null,
        deadline,
        now,
      ),
    db.$client
      .prepare(
        "INSERT INTO portable_application_verification_jobs (id, import_id, status, run_id, lease_id, deadline_at, created_at, updated_at) VALUES (?1, ?2, 'queued', ?3, ?4, ?5, ?6, ?6)",
      )
      .bind(jobId, input.importId, input.runId, input.leaseId, deadline, now),
  ]);
  return jobId;
}

async function stepPreparing(
  db: Database,
  env: Bindings,
  claim: AppUpdateClaim,
  analytics: RunAnalytics,
): Promise<boolean> {
  const row = claim.row;
  // The service path never stops the Run or takes a checkpoint: it imports the
  // candidate and asks the Runner to swap only its changed stateless services.
  if (row.path === "services") {
    return stepPreparingServices(db, env, claim);
  }
  const instance = await instanceRow(db, row.instance_id);
  if (!instance) {
    await finishFailed(db, claim, "instance_not_found");
    return true;
  }
  const [from] = await db
    .select()
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.from_import_id))
    .limit(1);
  const goal = await readReport(db, row.to_bundle_id);
  if (!from || !goal) {
    await beginRollback(db, env, claim, "candidate_prepare_failed");
    return true;
  }
  const placement = parsePlacement(from.placementJson);
  const route = routeOf(goal.report, row.to_derivation_ref);
  if (!placement || !route) {
    await beginRollback(db, env, claim, "candidate_prepare_failed");
    return true;
  }
  if (!row.to_import_id || !row.to_schema_id) {
    const created = await ensureCandidateImport(db, {
      row,
      instance,
      goal,
      from,
    });
    await releaseClaim(db, claim, {
      to_import_id: created.importId,
      to_schema_id: created.schemaId,
    });
    return true;
  }
  if (!row.candidate_launched) {
    let bindingValues: Record<string, string> = {};
    if (row.binding_config_encrypted) {
      try {
        bindingValues = await openPortableBindingConfig(
          env,
          row.binding_config_encrypted,
          {
            instanceId: row.instance_id,
            parentRoot: goal.report.root_contract_ref,
          },
        );
      } catch {
        await beginRollback(db, env, claim, "candidate_launch_failed");
        return true;
      }
    }
    // The candidate is the App's next program, and the lease that will carry
    // it is claimed by the Runner. Its execution authorization is reserved by
    // the launch itself from the Instance's runtime policy, so the recorded
    // intent has to be back BEFORE this Run exists; a launch made under the
    // update's own on_demand/stopped write would carry no authority at all.
    // The update's adoption row is still live, so the launch guard refuses
    // every ordinary wake until the switch: the candidate stays the only Run.
    await restorePreviousPolicy(db, row);
    let launched: Awaited<ReturnType<typeof launchPortableRoute>>;
    try {
      launched = await launchPortableRoute(db, env, analytics, {
        route,
        report: goal.report,
        instance: {
          instance_id: row.instance_id,
          compute_id: instance.computeId,
          schema_id: row.to_schema_id,
        },
        ownerUserId: instance.ownerUserId,
        placement,
        bindingValues,
        provisionRequestKey: "app_update:" + row.id,
        migrationInternal: {
          adoptionId: row.adoption_id ?? "",
          instanceId: row.instance_id,
        },
        onRunCreated: async (attempt) => {
          await db.$client
            .prepare(
              "UPDATE portable_application_imports SET run_id = ?2, lease_id = ?3, updated_at = ?4 WHERE id = ?1",
            )
            .bind(
              row.to_import_id,
              attempt.runId,
              attempt.leaseId,
              new Date().toISOString(),
            )
            .run();
        },
      });
    } catch (error) {
      await beginRollback(db, env, claim, "candidate_launch_failed");
      void error;
      return true;
    }
    if (!launched.ok) {
      await beginRollback(db, env, claim, "candidate_launch_failed");
      return true;
    }
    try {
      const jobId = await queueCandidateVerification(db, {
        importId: row.to_import_id,
        runId: launched.run_id,
        leaseId: launched.lease_id,
        report: goal.report,
      });
      await releaseClaim(db, claim, {
        candidate_launched: 1,
        verification_job_id: jobId,
        state: "verifying",
      });
    } catch (error) {
      await stopAttempt(db, launched.run_id, launched.lease_id);
      await beginRollback(db, env, claim, "candidate_prepare_failed");
      void error;
    }
    return true;
  }
  await releaseClaim(db, claim, { state: "verifying" });
  return true;
}

/**
 * Prepare the candidate and store the forward service replacement.
 *
 * The candidate import is created exactly as the full path creates it (same
 * schema, same import row, same sealed Binding config), but nothing is
 * stopped or checkpointed: the replacement is the only side effect.
 */
async function stepPreparingServices(
  db: Database,
  env: Bindings,
  claim: AppUpdateClaim,
): Promise<boolean> {
  const row = claim.row;
  const instance = await instanceRow(db, row.instance_id);
  if (!instance) {
    await finishFailed(db, claim, "instance_not_found");
    return true;
  }
  const [from] = await db
    .select()
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.from_import_id))
    .limit(1);
  const goal = await readReport(db, row.to_bundle_id);
  if (!from || !goal) {
    await finishFailed(db, claim, "candidate_prepare_failed");
    return true;
  }
  const live = await liveRunContext(db, from);
  if (!live) {
    await finishFailed(db, claim, "service_replacement_unavailable");
    return true;
  }
  if (!row.to_import_id || !row.to_schema_id) {
    const created = await ensureCandidateImport(db, {
      row,
      instance,
      goal,
      from,
    });
    await releaseClaim(db, claim, {
      to_import_id: created.importId,
      to_schema_id: created.schemaId,
    });
    return true;
  }
  if (row.service_replacement_id) {
    await releaseClaim(db, claim, { state: "replacing" });
    return true;
  }
  // A crash after the insert but before the claim release must not mint a
  // second directive for the same step.
  const existing = await readServiceReplacementForUpdate(
    db,
    row.id,
    "forward",
  );
  if (existing) {
    await releaseClaim(db, claim, {
      state: "replacing",
      service_replacement_id: existing.id,
    });
    return true;
  }
  const route = routeOf(goal.report, row.to_derivation_ref);
  if (!route) {
    await finishFailed(db, claim, "candidate_prepare_failed");
    return true;
  }
  let bindingValues: Record<string, string> = {};
  if (row.binding_config_encrypted) {
    try {
      bindingValues = await openPortableBindingConfig(
        env,
        row.binding_config_encrypted,
        {
          instanceId: row.instance_id,
          parentRoot: goal.report.root_contract_ref,
        },
      );
    } catch {
      await finishFailed(db, claim, "portable_binding_config_invalid");
      return true;
    }
  }
  const built = await buildServiceReplacementLaunchSpec({
    route,
    report: goal.report,
    instance: {
      instance_id: row.instance_id,
      compute_id: instance.computeId,
      schema_id: row.to_schema_id,
    },
    runId: live.runId,
    bindingValues,
    liveLaunchSpec: live.launchSpec,
  });
  if (!built.ok) {
    console.error(
      "App update " +
        row.id +
        " could not build its service replacement: " +
        built.error,
    );
    await finishFailed(db, claim, "replacement_build_failed");
    return true;
  }
  const replacementId = mintServiceReplacementId();
  await insertServiceReplacement(db, {
    id: replacementId,
    updateId: row.id,
    direction: "forward",
    instanceId: row.instance_id,
    runId: live.runId,
    leaseId: live.leaseId,
    services: parseJson<string[]>(row.replaced_services_json) ?? [],
    launchSpec: built.launch_spec,
    deadlineAt: new Date(
      Date.now() + APP_UPDATE_VERIFICATION_WINDOW_MS,
    ).toISOString(),
  });
  await releaseClaim(db, claim, {
    service_replacement_id: replacementId,
    state: "replacing",
  });
  return true;
}

/**
 * Whether a `failed` replacement report names the Runner's own failed rollback.
 *
 * The Runner stops the new definitions and restarts the old ones itself before
 * it reports a forward replacement as `failed`, so the Coordinator must not
 * ask for a reverse replacement afterwards. Only its own failed rollback leaves
 * the new definitions running and needs one. The Runner's source is not part of
 * this repository, so the report's error code is read by name: a standalone
 * `rollback` token (`rollback_failed`, `replacement_rollback_failed`, ...)
 * says the rollback is what failed, while every other code - including a plain
 * `replacement_failed` - says the old definitions are already back.
 */
function replacementReportedFailedRollback(errorJson: string | null): boolean {
  const error = parseJson<{ code?: unknown }>(errorJson);
  if (typeof error?.code !== "string") return false;
  return error.code
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .includes("rollback");
}

/** Wait for the Runner's forward report, then verify the candidate Contract. */
async function stepReplacing(
  db: Database,
  env: Bindings,
  claim: AppUpdateClaim,
): Promise<boolean> {
  const row = claim.row;
  if (!row.service_replacement_id || !row.to_import_id) {
    await finishFailed(db, claim, "service_replacement_unavailable");
    return true;
  }
  const replacement = await readServiceReplacement(
    db,
    row.service_replacement_id,
  );
  if (!replacement) {
    await finishFailed(db, claim, "service_replacement_unavailable");
    return true;
  }
  if (replacement.status === "pending") {
    if (Date.parse(replacement.deadline_at) <= Date.now()) {
      await beginServiceRollback(db, env, claim, "service_replacement_timeout");
      return true;
    }
    await releaseClaim(db, claim);
    return false;
  }
  if (replacement.status === "failed") {
    // The Runner put the old definitions back before it reported, so a reverse
    // directive would replace the same services with the same old definitions
    // a second time. A reverse is still needed when the report says the
    // Runner's own rollback failed, and one already recorded - a crash between
    // the insert and its claim release - is continued rather than discarded.
    const existingReverse = await readServiceReplacementForUpdate(
      db,
      row.id,
      "reverse",
    );
    if (
      existingReverse ||
      replacementReportedFailedRollback(replacement.error_json)
    ) {
      await beginServiceRollback(db, env, claim, "service_replacement_failed");
    } else {
      await finishFailed(db, claim, "service_replacement_failed");
    }
    return true;
  }
  // The only thing left to decide is the candidate Contract, observed against
  // the same live Run the replacement left serving. The Run is handed to the
  // candidate for that window (one import per Run), and given back on failure.
  const transferred = await transferRunToCandidate(db, {
    fromImportId: row.from_import_id,
    candidateImportId: row.to_import_id,
    runId: replacement.run_id,
    leaseId: replacement.lease_id,
  });
  if (!transferred) {
    await beginServiceRollback(db, env, claim, "verification_failed");
    return true;
  }
  const goal = await readReport(db, row.to_bundle_id);
  if (!goal || !goal.report.workspace) {
    await beginServiceRollback(db, env, claim, "verification_failed");
    return true;
  }
  const jobId = await queueCandidateVerification(db, {
    importId: row.to_import_id,
    runId: replacement.run_id,
    leaseId: replacement.lease_id,
    report: goal.report,
  });
  await releaseClaim(db, claim, {
    candidate_launched: 1,
    verification_job_id: jobId,
    state: "verifying",
  });
  return true;
}

/**
 * Put the old definitions back on the same services, then finish the update as
 * failed. The Instance keeps its old import and its runtime policy; nothing
 * was stopped or checkpointed on the service path.
 */
async function beginServiceRollback(
  db: Database,
  env: Bindings,
  claim: AppUpdateClaim,
  code: AppUpdateError,
): Promise<void> {
  const row = claim.row;
  if (await candidateImportActive(db, row)) {
    await finishSwitchedInconsistent(db, claim);
    return;
  }
  if (row.reverse_replacement_id) {
    await releaseClaim(db, claim, { state: "reverting" });
    return;
  }
  const existing = await readServiceReplacementForUpdate(db, row.id, "reverse");
  if (existing) {
    await releaseClaim(db, claim, {
      state: "reverting",
      reverse_replacement_id: existing.id,
      failure_code: code,
    });
    return;
  }
  const [from] = await db
    .select()
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.from_import_id))
    .limit(1);
  const forward = row.service_replacement_id
    ? await readServiceReplacement(db, row.service_replacement_id)
    : null;
  const liveRunId = forward?.run_id ?? from?.runId ?? null;
  const liveLeaseId = forward?.lease_id ?? from?.leaseId ?? null;
  const old = from ? await readReport(db, from.bundleId) : null;
  const live =
    liveRunId && liveLeaseId
      ? await liveRunContextForRun(db, {
          runId: liveRunId,
          leaseId: liveLeaseId,
        })
      : null;
  const route = from && old
    ? routeOf(old.report, from.selectedDerivationRef)
    : null;
  const instance = await instanceRow(db, row.instance_id);
  if (!from || !old || !live || !route || !instance) {
    await finishFailed(db, claim, "rollback_failed");
    return;
  }
  let bindingValues: Record<string, string> = {};
  if (from.bindingConfigEncrypted) {
    try {
      bindingValues = await openPortableBindingConfig(
        env,
        from.bindingConfigEncrypted,
        {
          instanceId: row.instance_id,
          parentRoot: old.report.root_contract_ref,
        },
      );
    } catch {
      await finishFailed(db, claim, "rollback_failed");
      return;
    }
  }
  const built = await buildServiceReplacementLaunchSpec({
    route,
    report: old.report,
    instance: {
      instance_id: row.instance_id,
      compute_id: instance.computeId,
      schema_id: row.from_schema_id,
    },
    runId: live.runId,
    bindingValues,
    liveLaunchSpec: live.launchSpec,
  });
  if (!built.ok) {
    console.error(
      "App update " +
        row.id +
        " could not build its reverse service replacement: " +
        built.error,
    );
    await finishFailed(db, claim, "rollback_failed");
    return;
  }
  const replacementId = mintServiceReplacementId();
  await insertServiceReplacement(db, {
    id: replacementId,
    updateId: row.id,
    direction: "reverse",
    instanceId: row.instance_id,
    runId: live.runId,
    leaseId: live.leaseId,
    services: parseJson<string[]>(row.replaced_services_json) ?? [],
    launchSpec: built.launch_spec,
    deadlineAt: new Date(
      Date.now() + APP_UPDATE_VERIFICATION_WINDOW_MS,
    ).toISOString(),
  });
  await releaseClaim(db, claim, {
    state: "reverting",
    failure_code: code,
    reverse_replacement_id: replacementId,
  });
}

/** Wait for the Runner to put the old definitions back, then record failure. */
async function stepReverting(
  db: Database,
  claim: AppUpdateClaim,
): Promise<boolean> {
  const row = claim.row;
  if (!row.reverse_replacement_id) {
    await finishFailed(db, claim, "rollback_failed");
    return true;
  }
  const replacement = await readServiceReplacement(
    db,
    row.reverse_replacement_id,
  );
  if (!replacement) {
    await finishFailed(db, claim, "rollback_failed");
    return true;
  }
  if (replacement.status === "pending") {
    if (Date.parse(replacement.deadline_at) <= Date.now()) {
      await finishFailed(db, claim, "rollback_failed");
      return true;
    }
    await releaseClaim(db, claim);
    return false;
  }
  if (replacement.status !== "completed") {
    await finishFailed(db, claim, "rollback_failed");
    return true;
  }
  await finishFailed(
    db,
    claim,
    row.failure_code ?? "service_replacement_failed",
  );
  return true;
}

async function stepVerifying(
  db: Database,
  env: Bindings,
  claim: AppUpdateClaim,
): Promise<boolean> {
  const row = claim.row;
  if (!row.to_import_id) {
    await beginRollback(db, env, claim, "verification_failed");
    return true;
  }
  const [candidate] = await db
    .select({
      verificationStatus: portableApplicationImports.verificationStatus,
      runId: portableApplicationImports.runId,
      leaseId: portableApplicationImports.leaseId,
    })
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.to_import_id))
    .limit(1);
  if (!candidate) {
    await beginRollback(db, env, claim, "verification_failed");
    return true;
  }
  if (candidate.verificationStatus === "verified") {
    const switched = await switchToCandidate(db, claim);
    if (!switched) await beginRollback(db, env, claim, "switch_failed");
    return true;
  }
  if (candidate.verificationStatus === "failed") {
    await beginRollback(db, env, claim, "verification_failed");
    return true;
  }
  const [job] = row.verification_job_id
    ? await db
        .select({ deadlineAt: portableApplicationVerificationJobs.deadlineAt })
        .from(portableApplicationVerificationJobs)
        .where(
          eq(portableApplicationVerificationJobs.id, row.verification_job_id),
        )
        .limit(1)
    : [];
  if (job?.deadlineAt && Date.parse(job.deadlineAt) <= Date.now()) {
    // A service replacement never stops the live Run: the reverse directive
    // puts the old definitions back instead.
    if (row.path !== "services")
      await stopAttempt(db, candidate.runId, candidate.leaseId);
    await beginRollback(db, env, claim, "verification_timeout");
    return true;
  }
  await releaseClaim(db, claim);
  return false;
}

async function stepRollingBack(
  db: Database,
  claim: AppUpdateClaim,
): Promise<boolean> {
  const row = claim.row;
  if (!row.restore_operation_id) {
    if (!row.checkpoint_revision_id) {
      await finishFailed(db, claim, row.failure_code ?? "rollback_failed");
      return true;
    }
    // A rollback may only replace the volume while the old program is still
    // the active import; the checkpoint must never overwrite the candidate.
    if (await candidateImportActive(db, row)) {
      await finishSwitchedInconsistent(db, claim);
      return true;
    }
    const instance = await instanceRow(db, row.instance_id);
    if (!instance) {
      await finishFailed(db, claim, "instance_not_found");
      return true;
    }
    const started = await startVolumeOperation(db, {
      instanceId: row.instance_id,
      kind: "restore",
      targetRevisionId: row.checkpoint_revision_id,
      requestedBy: instance.ownerUserId,
    });
    if (!started.ok) {
      await finishFailed(db, claim, "rollback_failed");
      return true;
    }
    await releaseClaim(db, claim, { restore_operation_id: started.value.id });
    return true;
  }
  const operation = await readVolumeOperation(db, {
    instanceId: row.instance_id,
    operationId: row.restore_operation_id,
  });
  if (!operation) {
    await finishFailed(db, claim, "rollback_failed");
    return true;
  }
  if (operation.status === "waiting_for_stop" || operation.status === "running") {
    await releaseClaim(db, claim);
    return false;
  }
  if (operation.status !== "succeeded") {
    await finishFailed(db, claim, "rollback_failed");
    return true;
  }
  const released = await releaseRestoreHold(db, {
    instanceId: row.instance_id,
    operationId: operation.id,
    generation: operation.recoveryHoldGeneration ?? 0,
    releasedBy: "selfhost-app-update",
  });
  if (!released.ok) {
    await releaseClaim(db, claim);
    return false;
  }
  await finishFailed(db, claim, row.failure_code ?? "rollback_failed");
  return true;
}

/** Advance every update in flight. Called from the Coordinator's sweep. */
export async function advanceAppUpdates(
  db: Database,
  env: Bindings,
): Promise<number> {
  const rows = await db.$client
    .prepare(
      "SELECT id FROM selfhost_app_updates WHERE state NOT IN ('completed','failed') ORDER BY created_at LIMIT 20",
    )
    .all<{ id: string }>();
  for (const row of rows.results) {
    await advanceAppUpdate(db, env, row.id).catch((error: unknown) =>
      console.error(
        "App update step failed: " +
          (error instanceof Error ? error.message : String(error)),
      ),
    );
  }
  return rows.results.length;
}

/** A wake guard check: is an update in flight for this Instance? */
export async function appUpdateInFlight(
  db: Database,
  instanceId: string,
): Promise<boolean> {
  const row = await db.$client
    .prepare(
      "SELECT id FROM selfhost_app_updates WHERE instance_id = ?1 AND state NOT IN ('completed','failed') LIMIT 1",
    )
    .bind(instanceId)
    .first<{ id: string }>();
  return row !== null;
}

/** The Schema prefix the portable static import registers its artifact with. */
const STATIC_MATERIALIZATION_PREFIX = "portable_";
const STATIC_CAPSULE_REVISION_PREFIX = "portable:";

/**
 * The realization a Bundle's Derivation selects. An older report without route
 * descriptors still names its static Derivation, exactly as the import reads it.
 */
function realizationOf(
  report: PortableBundleVerificationReport,
  derivationRef: string,
): string | null {
  return (
    routeOf(report, derivationRef)?.realization ??
    (derivationRef === report.static_derivation_ref ? "static_web" : null)
  );
}

/** The Derivation a Static Web update installs: the Bundle's static route. */
function staticUpdateDerivation(
  report: PortableBundleVerificationReport,
  requested: string | null | undefined,
): string | AppUpdateError {
  const derivationRef = requested ?? report.static_derivation_ref ?? null;
  if (!derivationRef) return "static_route_required";
  if (!report.derivation_refs.includes(derivationRef))
    return "target_derivation_not_declared";
  return realizationOf(report, derivationRef) === "static_web"
    ? derivationRef
    : "static_route_required";
}

/** Whether the Schema registered any Data Port (the flag may have moved since). */
async function schemaHasDataPorts(
  db: Database,
  schemaId: string,
): Promise<boolean> {
  const row = await db.$client
    .prepare(
      "SELECT 1 AS present FROM compute_schema_data_ports WHERE schema_id = ?1 LIMIT 1",
    )
    .bind(schemaId)
    .first<{ present: number }>();
  return row !== null;
}

/**
 * Preflight and record an in-place update of a Static Web App.
 *
 * The Instance, its host slug, members, organization share and admission stay;
 * only the Schema the App is served from changes. The new workspace's Data
 * Ports are staged exactly as the import stages them, and the update is refused
 * before anything is recorded when it would remove a Port or change a Port's
 * protocol or declared capability: the Bindings already approved for this
 * Instance cover that identical declaration, and nothing else.
 */
async function requestStaticAppUpdate(
  db: Database,
  env: Bindings,
  input: {
    instanceId: string;
    ownerUserId: string;
    requestedBy: string;
    bundleId: string;
    derivationRef?: string | null;
    bindings?: Record<string, string>;
  },
  current: {
    instance: NonNullable<Awaited<ReturnType<typeof instanceRow>>>;
    from: typeof portableApplicationImports.$inferSelect;
  },
): Promise<AppUpdateResult> {
  const goal = await readReport(db, input.bundleId);
  if (!goal || goal.bundle.ownerUserId !== input.ownerUserId)
    return failure("target_bundle_not_found");
  if (
    goal.bundle.validationStatus !== "ready" ||
    !(
      (goal.bundle.formatVersion === 3 &&
        goal.bundle.profile === "ato.portable-application/1") ||
      (goal.bundle.formatVersion === 4 &&
        goal.bundle.profile === "ato.portable-application/2")
    )
  )
    return failure("target_bundle_not_ready");
  const derivation = staticUpdateDerivation(goal.report, input.derivationRef);
  if (typeof derivation !== "string") return failure(derivation);

  // Stage the workspace declarations exactly as the import stages them. A
  // declaration the import would refuse refuses the update in the same words,
  // and the Port rows this Schema actually registered decide continuity: a
  // Binding is approved against those rows, not against an older report.
  let contract: ImportedDataContract = { kind: "none" };
  if (env.APP_ENV === "selfhost" && env.DATA_RESOURCES_ENABLED === "true") {
    const staged = await stageStaticImportDataContract(env, goal.report);
    if (!staged.ok)
      return failure("data_contract_invalid", { code: staged.code });
    contract = staged.contract;
    const refused = await checkImportedDataContractClaims(db, {
      contract,
      publisherUserId: input.ownerUserId,
    });
    if (refused)
      return failure("data_contract_invalid", {
        code: refused.code,
        detail: refused.detail,
      });
    const continuity = await checkPortContinuity(db, {
      schemaId: current.instance.schemaId,
      contract,
    });
    if (continuity) return failure(continuity.code, continuity.detail);
  } else if (await schemaHasDataPorts(db, current.instance.schemaId)) {
    // Switching while the declarations are not compiled would leave the
    // registered Ports behind and take every Binding's access away silently.
    return failure("data_resources_disabled");
  }

  const supplied = input.bindings ?? {};
  const bindingConfigEncrypted = Object.keys(supplied).length
    ? await sealPortableBindingConfig(env, supplied, {
        instanceId: input.instanceId,
        parentRoot: goal.report.root_contract_ref,
      })
    : current.from.bindingConfigEncrypted;
  const now = new Date().toISOString();
  const id = "apu_" + ulid();
  await db.$client
    .prepare(
      "INSERT INTO selfhost_app_updates (id, instance_id, from_import_id, from_schema_id, to_bundle_id, to_derivation_ref, state, path, replaced_services_json, stopped_services_json, previous_policy_json, binding_config_encrypted, adoption_id, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'preparing', 'static', '[]', '[]', NULL, ?7, NULL, ?8, ?8)",
    )
    .bind(
      id,
      input.instanceId,
      current.from.id,
      current.instance.schemaId,
      goal.bundle.id,
      derivation,
      bindingConfigEncrypted,
      now,
    )
    .run();
  const row = await readRow(db, id);
  if (!row) throw new Error("app update row vanished");
  return { ok: true, value: viewOf(row) };
}

/** The candidate import row a Static Web update switches to. */
async function ensureStaticCandidateImport(
  db: Database,
  row: AppUpdateRow,
  goal: BundleReport,
  from: typeof portableApplicationImports.$inferSelect,
): Promise<string> {
  const existing = await db.$client
    .prepare(
      "SELECT id FROM portable_application_imports WHERE instance_id = ?1 AND bundle_id = ?2 AND selected_derivation_ref = ?3 AND active = 0 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(row.instance_id, row.to_bundle_id, row.to_derivation_ref)
    .first<{ id: string }>();
  if (existing) return existing.id;
  const importId = "pai_" + ulid();
  const now = new Date().toISOString();
  await db.$client
    .prepare(
      "INSERT INTO portable_application_imports (id, owner_user_id, bundle_id, instance_id, materialization_id, bundle_sha256, root_contract_ref, application_ref, selected_derivation_ref, placement_json, binding_config_encrypted, session_kind, active, verification_status, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'durable', 0, 'pending', ?12, ?12)",
    )
    .bind(
      importId,
      from.ownerUserId,
      row.to_bundle_id,
      row.instance_id,
      STATIC_MATERIALIZATION_PREFIX + row.to_bundle_id,
      goal.sha256,
      goal.report.root_contract_ref,
      goal.bundle.applicationRef,
      row.to_derivation_ref,
      from.placementJson,
      row.binding_config_encrypted,
      now,
    )
    .run();
  return importId;
}

/**
 * One step of a Static Web update.
 *
 * First the candidate Schema and its import row are recorded (so a crash is
 * re-derived from the row, never duplicated); then one guarded batch registers
 * the candidate's Data Ports, Protocol operations and provisioners exactly as
 * the import's commit batch does, switches the Instance's current Schema,
 * re-approves the Bindings and personal slots that were approved for the old
 * Schema against the identical Port declarations, and makes the candidate the
 * active import. Every compare-and-set is guarded, so a switch that cannot
 * fully apply leaves the old app serving and nothing half-switched.
 */
async function stepStaticUpdate(
  db: Database,
  env: Bindings,
  claim: AppUpdateClaim,
): Promise<boolean> {
  const row = claim.row;
  const instance = await instanceRow(db, row.instance_id);
  if (!instance) {
    await finishFailed(db, claim, "instance_not_found");
    return true;
  }
  const goal = await readReport(db, row.to_bundle_id);
  if (!goal) {
    await finishFailed(db, claim, "target_bundle_not_found");
    return true;
  }
  const [from] = await db
    .select()
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.from_import_id))
    .limit(1);
  if (!from) {
    await finishFailed(db, claim, "portable_import_not_found");
    return true;
  }
  let contract: ImportedDataContract = { kind: "none" };
  if (env.APP_ENV === "selfhost" && env.DATA_RESOURCES_ENABLED === "true") {
    const staged = await stageStaticImportDataContract(env, goal.report);
    // The request already staged this same workspace; a failure now is the
    // artifact having gone, which leaves the old app serving.
    if (!staged.ok) {
      await finishFailed(db, claim, "candidate_prepare_failed");
      return true;
    }
    contract = staged.contract;
  }
  if (!row.to_schema_id || !row.to_import_id) {
    const schema = await upsertSchema(db, {
      computeId: instance.computeId,
      capsuleRevisionId: STATIC_CAPSULE_REVISION_PREFIX + row.to_bundle_id,
      staticMaterializationId:
        STATIC_MATERIALIZATION_PREFIX + row.to_bundle_id,
      ...(contract.kind === "staged" && contract.catalog.state_write_policy
        ? { browserStateWritePolicy: contract.catalog.state_write_policy }
        : {}),
    });
    const importId = await ensureStaticCandidateImport(db, row, goal, from);
    await releaseClaim(db, claim, {
      to_schema_id: schema.id,
      to_import_id: importId,
    });
    return true;
  }

  const [candidate] = await db
    .select({ active: portableApplicationImports.active })
    .from(portableApplicationImports)
    .where(eq(portableApplicationImports.id, row.to_import_id))
    .limit(1);
  if (candidate?.active === 1 && instance.schemaId === row.to_schema_id) {
    // The batch committed; only this row's bookkeeping is left.
    if (
      await releaseClaim(db, claim, {
        state: "completed",
        failure_code: null,
        candidate_launched: 1,
      })
    )
      await carryImportTitle(db, row);
    return true;
  }

  const now = new Date().toISOString();
  const guard = () =>
    db.$client.prepare(
      "INSERT INTO selfhost_app_update_cas_guard (ok) SELECT 0 WHERE changes() = 0",
    );
  const statements: D1PreparedStatement[] = [];
  if (contract.kind === "staged") {
    const planned = await planImportedDataContract(db, {
      contract,
      schemaId: row.to_schema_id,
      computeId: instance.computeId,
      publisherUserId: instance.ownerUserId,
    });
    if (!planned.ok) {
      await finishFailed(db, claim, "data_contract_invalid");
      return true;
    }
    statements.push(...rawSchemaDataContractStatements(db.$client, planned.statements));
    statements.push(
      ...planPortProvisionStatements(db.$client, {
        schemaId: row.to_schema_id,
        ports: contract.ports,
      }),
    );
  }
  // The Bindings active right before the switch are the ones the update
  // carries; the switch's own trigger revokes them, and these are copied back
  // approved for the new Schema. The ids are named rather than "every revoked
  // row" so a Binding revoked earlier is never resurrected.
  const carried = await db.$client
    .prepare(
      "SELECT id FROM instance_data_bindings WHERE instance_id = ?1 AND status = 'active' AND approved_schema_id = ?2 ORDER BY id",
    )
    .bind(row.instance_id, row.from_schema_id)
    .all<{ id: string }>();
  statements.push(
    db.$client
      .prepare(
        "UPDATE compute_instances SET current_schema_id = ?2, updated_at = ?3 WHERE id = ?1 AND current_schema_id = ?4",
      )
      .bind(row.instance_id, row.to_schema_id, now, row.from_schema_id),
    guard(),
  );
  if (carried.results.length) {
    statements.push(
      db.$client
        .prepare(
          `INSERT INTO instance_data_bindings (id, instance_id, port_name, resource_id, approved_schema_id, scope, user_id, max_access, approved_by_user_id, parent_grant_id, status, created_at, updated_at)
           SELECT 'dbind_' || lower(hex(randomblob(16))), instance_id, port_name, resource_id, ?2, scope, user_id, max_access, approved_by_user_id, parent_grant_id, 'active', ?3, ?3
             FROM instance_data_bindings
            WHERE id IN (SELECT value FROM json_each(?1)) AND status = 'revoked'`,
        )
        .bind(
          JSON.stringify(carried.results.map((binding) => binding.id)),
          row.to_schema_id,
          now,
        ),
    );
  }
  statements.push(
    db.$client
      .prepare(
        "UPDATE data_personal_slots SET approved_schema_id = ?2 WHERE instance_id = ?1 AND approved_schema_id = ?3",
      )
      .bind(row.instance_id, row.to_schema_id, row.from_schema_id),
    db.$client
      .prepare(
        "UPDATE portable_application_imports SET active = 0, updated_at = ?2 WHERE id = ?1 AND active = 1",
      )
      .bind(row.from_import_id, now),
    guard(),
    db.$client
      .prepare(
        "UPDATE portable_application_imports SET active = 1, adopted_at = ?2, updated_at = ?2 WHERE id = ?1 AND active = 0",
      )
      .bind(row.to_import_id, now),
    guard(),
  );
  try {
    await db.$client.batch(statements);
  } catch (error) {
    // The guarded batch is one transaction: the old Schema and import are
    // still what the Instance serves.
    console.error(
      "Static app update " +
        row.id +
        " could not switch the Schema: " +
        (error instanceof Error ? error.message : String(error)),
    );
    await finishFailed(db, claim, "switch_failed");
    return true;
  }
  if (
    await releaseClaim(db, claim, {
      state: "completed",
      failure_code: null,
      candidate_launched: 1,
    })
  )
    await carryImportTitle(db, row);
  return true;
}

