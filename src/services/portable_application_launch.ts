import { explicitRunnerAssignmentFields } from "./explicit_runner_assignment";
import { privatePortableAdmissionForBundle } from "./compute_runs/private_portable_admission";
import type { AcceptedSessionSurface } from "./session_surface";
import {
  ociUserCapabilities,
  validRouteOciUsers,
} from "./runtime_launch/oci_user";
import { startupRunnerCapabilities } from "./process_startup";
import { platformPorts } from "../core/platform_ports";
import { isManagedCpuAssignmentConflict } from "./d1_capacity_errors";
import { and, eq, inArray, sql } from "drizzle-orm";
import { ulid } from "ulid";

import type { AppEnv } from "../bindings";
import type { Database } from "../db";
import {
  capsuleHostedBindingGrants,
  capsuleBundles,
  computeInstances,
  instanceDerivationAdoptions,
  instanceStateSlots,
  portableApplicationImports,
  portableBindingUpdateGrants,
  runnerDevices,
  runnerLeases,
  runs,
} from "../db/schema";
import {
  openPortableBindingConfig,
  sealCapsuleBindings,
} from "./capsule_binding_grant";
import {
  portableBundleVerificationReportSchema,
  portablePlacementSchema,
  type PortableBundleVerificationReport,
  type PortablePlacement,
} from "./capsule_bundle";
import {
  selectOperatorManagedRunner,
  parseSupportedLeaseKinds,
  selectSpecificUserRunner,
} from "./connected_runner_select";
import {
  PORTABLE_ATTEMPT_DEADLINE_MS,
  reconcilePortableImportAttempt,
} from "./portable_attempt_lifecycle";
import { launchComputeInstanceRun } from "./compute_runs/launch";

import { runResourcesReleased } from "./run_stop";

import { reclaimAbandonedWriters } from "./dynamic_state/reclaim";
import {
  settleNeverClaimedRunState,
  settleUnpublishedRunState,
} from "./dynamic_state/settlement";
import {
  activeVolumeOperation,
  readActiveRestoreHold,
} from "./dynamic_state/volume_operations";
import {
  claimVolume,
  ensureVolumeMode,
  RUNNER_PERSISTENT_VOLUME_RUNTIME_FEATURE,
  RUNNER_SINGLE_OCI_VOLUME_RUNTIME_FEATURE,
  type StateVolume,
} from "./dynamic_state/volume";
import {
  RUNTIME_LAUNCH_LEASE_KIND,
  bindRunToLease,
  dispatchLaunchSpec,
  dispatchVolumeLaunchSpec,
  dispatchRuntimeLaunch,
  dispatchSingleOciVolumeLaunch,
  dispatchStatelessRuntimeLaunch,
} from "./runtime_launch/dispatch";
import {
  buildRuntimeLaunchSpecV1,
  buildServiceGroupSpecV2,
  portableRouteRealization,
  portableRouteReadiness,
} from "./runtime_launch/factory";
import {
  singleStepOciGroupRoute,
  type PortableGroupRoute,
} from "./runtime_launch/single_step_group";
import {
  OCI_SERVICE_GROUP_RUNTIME_FEATURE,
  OCI_COMPONENT_DATA_PLANE_RUNTIME_FEATURE,
  componentInputPlacement,
} from "./runtime_launch/oci_service_group";
import { projectHostRequirement } from "./host_requirement";
import { portableRouteRuntimeGate } from "./runtime_policy";
import { getModelSet } from "./model_objects";
import {
  createRunDataGrant,
  runInputAssetIds,
  OCI_DATA_PLANE_CAPABILITIES,
  RUN_DATA_GRANT_MAX_INPUT_ASSETS,
} from "./run_data_grant";
import { admitHost, readHostResources } from "./runner_host_resources";
import type { StateAttachmentV1 } from "./runtime_launch/spec_v1";
import {
  RUNTIME_LAUNCH_SPEC_V2_PROTOCOL,
  runtimeLaunchSpecDigestV2,
  validateRuntimeLaunchSpecV2,
  type RuntimeLaunchSpecV2,
} from "./runtime_launch/spec_v2";
import {
  RUNTIME_LAUNCH_SPEC_V3_PROTOCOL,
  runtimeLaunchSpecDigestV3,
  serviceGroupSpecV3,
  validateRuntimeLaunchSpecV3,
  type RuntimeLaunchSpecV3,
} from "./runtime_launch/spec_v3";
import {
  composeRunnerLeaseCommand,
  composeServiceGroupLeaseCommand,
  runtimeCpuLeaseColumns,
} from "./runner_lease_command";
import {
  failRunBeforeAssignment,
  insertRunRow,
  type RunAnalytics,
} from "./run_rows";
import {
  ensureInstanceEndpoint,
  installRuntimeRoute,
} from "./runtime_routes/routes";
import { platformFlagOn } from "./platform_flags";
import {
  abandonExecutionAuthorization,
  readRuntimePolicy,
  reserveExecutionAuthorization,
  type ExecutionAuthorizationWire,
} from "./execution_authorization";
import {
  FIXED_TCP_RUNTIME_FEATURE,
  MANAGED_EMBEDDING_RUNTIME_FEATURE,
  OIDC_ISSUER_PROTOCOL,
  OIDC_ISSUER_RUNTIME_FEATURE,
  TCP_EGRESS_PROTOCOL,
  TCP_EGRESS_RUNTIME_FEATURE,
  detachRuntimeTcpBindings,
  instanceNetworkRequirements,
  missingTcpEgressGrant,
  oidcIssuerBindings,
  prepareNetworkAuthorization,
  selfhostOidcIssuer,
  type NetworkAuthorizationWire,
} from "./network_authorization";

const REFRESHABLE_SECRET_PROTOCOL = "ato.secret-refresh@1";
const BINDING_UPDATE_CAPABILITY_TTL_MS = 30 * 24 * 60 * 60_000;

type BindingUpdateGrant = {
  id: string;
  instanceId: string;
  runId: string;
  leaseId: string;
  bindingId: string;
  tokenSha256: string;
  configGeneration: number;
  expiresAt: string;
  createdAt: string;
};

type PortableRoute = PortableBundleVerificationReport["routes"][number];

export type WakeLaunchResult =
  | {
      ok: true;
      run_id: string;
      lease_id: string;
      runtime_route_id: string;
      runtime_route_generation: number;
      /** Fields the platform's own placement adds; core treats them as
       *  opaque. */
      [platformField: string]: unknown;
      compute_sandbox?: true;
    }
  | {
      ok: false;
      error: string;
      /** A narrower, machine-readable cause when `error` alone is too
       *  coarse (e.g. which runner boundary had no capacity). */
      reason?: string;
      detail?: unknown;
      status: number;
      retryAt?: number;
    };

export async function launchPortableRoute(
  db: Database,
  env: AppEnv["Bindings"],
  analytics: RunAnalytics,
  input: {
    route: PortableRoute;
    report: PortableBundleVerificationReport;
    instance: { instance_id: string; compute_id: string; schema_id: string };
    ownerUserId: string;
    placement?: PortablePlacement;
    acceptedSessionSurfaces?: AcceptedSessionSurface[];
    bindingValues?: Record<string, string>;
    /** Lease-owned runtime cap. Orchestration policy only; never part of K/D. */
    maxDurationSeconds?: number;
    provisionRequestKey?: string;
    /** Disposable trial setup only; never persisted as K/D or receipt. */
    trialEnvironment?: Record<string, string>;
    /** Persist an import's attempt before its lease becomes claimable. */
    onRunCreated?: (attempt: {
      runId: string;
      leaseId: string;
    }) => Promise<void>;
    /**
     * Only the ordinary wake path supplies the saved import CAS identity. The
     * platform placement's wake policy is resolved through the port; core
     * treats it as an opaque fact.
     */
    platformWake?: {
      importId: string;
      oldRunId: string | null;
      oldLeaseId: string | null;
      hostSlug?: string | null;
      initialAdmission: boolean;
      requireSandbox: boolean;
      requireCheckpoint: boolean;
    };
    /**
     * #1572 copy-on-migrate: launch against a CANDIDATE volume instead of the
     * slot's active one. The writer grant still belongs to the slot (the
     * candidate is not user state until adoption); only the backing volume the
     * Runner attaches is the candidate. Only the derivation-adoption path sets
     * this, never the ordinary wake path.
     */
    stateVolumeOverride?: StateVolume;
    /** The state key the override belongs to. Must equal route.state.state_key. */
    stateVolumeOverrideStateKey?: string;
    /**
     * #1572: this launch belongs to a Derivation adoption (drill / migration /
     * SCE probe). It is an INTERNAL capability, not a request flag: it names
     * the adoption and is verified against that adoption's Instance and phase,
     * so it cannot be set from an HTTP body and cannot be replayed for another
     * Instance. Every ordinary wake is refused while an adoption is live.
     */
    migrationInternal?: { adoptionId: string; instanceId: string };
  },
): Promise<WakeLaunchResult> {
  const instanceStartRequired =
    await platformPorts().platformPlacement.instanceStartRequired(
      env,
      db,
      input.instance.instance_id,
      Boolean(input.platformWake),
    );
  if (instanceStartRequired) {
    return { ok: false, error: instanceStartRequired, status: 409 };
  }
  // P0-A: an Instance with a live adoption must not be woken. The old program
  // writing to the old volume after the snapshot (or the new program being
  // served before the switch) is exactly the inconsistency adoption exists to
  // prevent; fail closed until the single atomic switch has committed.
  if (input.migrationInternal) {
    // Internal launches are bound to a live adoption of THIS Instance, in a
    // phase that is allowed to run a workload.
    const [internalAdoption] = await db
      .select({ id: instanceDerivationAdoptions.id })
      .from(instanceDerivationAdoptions)
      .where(
        and(
          eq(instanceDerivationAdoptions.id, input.migrationInternal.adoptionId),
          eq(
            instanceDerivationAdoptions.computeInstanceId,
            input.instance.instance_id,
          ),
          inArray(instanceDerivationAdoptions.status, [
            "drilling",
            "verifying",
            "ready",
          ]),
        ),
      )
      .limit(1);
    if (!internalAdoption) {
      return { ok: false, error: "migration_internal_invalid", status: 409 };
    }
  } else {
    const [liveAdoption] = await db
      .select({ id: instanceDerivationAdoptions.id })
      .from(instanceDerivationAdoptions)
      .where(
        and(
          eq(
            instanceDerivationAdoptions.computeInstanceId,
            input.instance.instance_id,
          ),
          inArray(instanceDerivationAdoptions.status, [
            "preparing",
            "snapshotting",
            "drilling",
            "verifying",
            "ready",
            "adopting",
          ]),
        ),
      )
      .limit(1);
    if (liveAdoption) {
      return { ok: false, error: "state_migration_in_progress", status: 409 };
    }
  }
  const isNative = input.route.realization === "native_oci_container";
  const nativeSurface = isNative ? input.route.session_surface : undefined;
  let privateNativeJobId: string | undefined;
  if (isNative) {
    const [ownedImport] = await db.select({
      bundleId: portableApplicationImports.bundleId,
      derivationRef: portableApplicationImports.selectedDerivationRef,
      bundleSha256: portableApplicationImports.bundleSha256,
      contractRef: portableApplicationImports.rootContractRef,
      sessionKind: portableApplicationImports.sessionKind,
      privateFormationJobId: portableApplicationImports.privateFormationJobId,
    }).from(portableApplicationImports).where(and(
      eq(portableApplicationImports.instanceId, input.instance.instance_id),
      eq(portableApplicationImports.ownerUserId, input.ownerUserId),
      eq(portableApplicationImports.active, 1),
    )).limit(1);
    if (ownedImport) {
      const admission = await privatePortableAdmissionForBundle(db, {
        ownerId: input.ownerUserId, bundleId: ownedImport.bundleId, derivationRef: ownedImport.derivationRef,
        jobId: ownedImport.privateFormationJobId ?? undefined,
      });
      if (admission.kind === "blocked")
        return { ok: false, error: "private_native_admission_blocked", status: 409 };
      if (admission.kind === "admitted") {
        if (ownedImport.derivationRef !== input.route.derivation_ref ||
            ownedImport.bundleSha256 !== input.report.bundle_sha256 ||
            ownedImport.contractRef !== input.report.root_contract_ref)
          return { ok: false, error: "portable_import_identity_mismatch", status: 409 };
        if (!["staging", "preview"].includes(env.APP_ENV ?? "") || env.PRIVATE_NATIVE_PIXEL_FORMATION_ENABLED !== "true" ||
            nativeSurface?.kind !== "pixel_stream" || ownedImport.sessionKind !== "durable" || input.placement?.kind === "user_runner" ||
            input.trialEnvironment || input.route.state || input.stateVolumeOverride ||
            input.migrationInternal || input.route.host || (input.route.model_sets?.length ?? 0) > 0 ||
            input.report.required_bindings.length > 0 || Object.keys(input.bindingValues ?? {}).length > 0 ||
            (input.maxDurationSeconds !== undefined && (!Number.isInteger(input.maxDurationSeconds) || input.maxDurationSeconds < 1 || input.maxDurationSeconds > 3600)))
          return { ok: false, error: "private_native_policy_unsupported", status: 409 };
        privateNativeJobId = admission.jobId;
      }
    }
  }
  // Native never inherits the legacy Web client default or a guest TCP Port.
  // Rust owns the catalog; these are the existing physical envelope facts.
  if (
    isNative &&
    (nativeSurface === undefined ||
      nativeSurface.kind === "web" ||
      (nativeSurface.kind === "terminal" &&
        (nativeSurface.capabilities.cols === undefined ||
          nativeSurface.capabilities.rows === undefined)) ||
      input.route.native_ports === undefined ||
      !input.acceptedSessionSurfaces?.some(
        (surface) =>
          surface.kind === nativeSurface.kind &&
          surface.profiles.includes(nativeSurface.profile),
      ))
  )
    return { ok: false, error: "native_surface_unavailable", status: 409 };
  let surfaceOrigin: string | undefined;
  if (isNative) {
    try {
      const url = new URL(env.PUBLIC_APP_ORIGIN ?? "");
      if (
        url.protocol !== "https:" ||
        url.username ||
        url.password ||
        url.pathname !== "/" ||
        url.search ||
        url.hash
      )
        throw new Error();
      surfaceOrigin = url.origin;
    } catch {
      return {
        ok: false,
        error: "native_surface_origin_unavailable",
        status: 503,
      };
    }
  }
  const restoreHold = await readActiveRestoreHold(
    db,
    input.instance.instance_id,
  );
  if (restoreHold) {
    return {
      ok: false,
      error: "restore_reapproval_required",
      detail: {
        operation_id: restoreHold.operationId,
        generation: restoreHold.generation,
      },
      status: 409,
    };
  }
  // CVE-2026-111497 (services/runtime_policy.ts): a sealed Derivation can pin a
  // Node runtime that is no longer provisioned. Refuse a NEW hosted start
  // before any Run or lease row is created. This is a start gate, not a
  // Contract judgement: the Rust policy and admission path stay the authority.
  // Beyond the declared runtimes, the argv and env values a sealed bundle
  // carries are launch inputs too: an absolute argv entry or a PATH value can
  // name an affected toolchain binary while the runtime map says nothing.
  // Literal matching only; the Rust admission path stays the authority.
  const runtimeGate = portableRouteRuntimeGate(input.route);
  if (!runtimeGate.ok) {
    return {
      ok: false,
      error: runtimeGate.error,
      detail: { message: runtimeGate.message },
      status: 409,
    };
  }
  const guestPort = input.route.guest_port;
  // A single-step OCI route has no service of its own, so a network Binding the
  // Runner realizes per service (the OIDC issuer relay, the TCP egress broker)
  // has nowhere to go: the v1 launch cannot carry network authorization and
  // the route would start without the environment it declared. Such a route is
  // launched as the ONE-service group the same step would be. A single-step
  // route that declares no such Binding keeps its v1 launch untouched.
  const singleStepGroupRoute = singleStepOciGroupRoute(
    input.route,
    input.report,
  );
  const isAuthoredServiceGroup =
    input.route.realization === "oci_service_group";
  const isServiceGroup =
    isAuthoredServiceGroup || singleStepGroupRoute !== null;
  // The route the group path reads: the input itself for an authored group,
  // the synthesized one-service projection for a single-step route.
  const groupRoute: PortableGroupRoute | typeof input.route =
    singleStepGroupRoute ?? input.route;
  if (!input.report.workspace || (!isServiceGroup && !isNative && !guestPort)) {
    return {
      ok: false,
      error: "portable_dynamic_route_invalid",
      status: 409,
    };
  }
  // Same as the compute launch path: a slot whose Runner vanished is moved to
  // quarantine here, never handed to this launch. Only the Runner's recovery
  // report (or an audited operator release) frees it.
  await reclaimAbandonedWriters(db);
  const runId = `run_${ulid()}`;
  const leaseId = ulid();
  const nativeSessionId = isNative ? `run:${runId}` : undefined;
  const bindingValues = input.bindingValues ?? {};
  const managedNetwork = await platformPorts().embeddings.network(
    env,
    input.route,
    input.report,
    bindingValues,
  );
  if (!managedNetwork.ok)
    return { ok: false, error: managedNetwork.code, status: 409 };
  // A declared oidc-issuer Binding is realized by the Runner, so this route
  // needs a Runner advertising the relay capability and the lease names this
  // installation's own issuer. Only the self-hosted entry supplies one.
  const oidcIssuerGrants = oidcIssuerBindings(groupRoute, input.report);
  const oidcIssuer =
    env.APP_ENV === "selfhost"
      ? selfhostOidcIssuer(env.PUBLIC_API_ORIGIN ?? "")
      : null;
  const declaredBindings = new Map(
    input.report.required_bindings.map((binding) => [binding.id, binding]),
  );
  const unknownBinding = Object.keys(bindingValues).find(
    (id) => !declaredBindings.has(id),
  );
  if (unknownBinding) {
    return {
      ok: false,
      error: "portable_binding_not_declared",
      detail: { binding_id: unknownBinding },
      status: 422,
    };
  }
  const suppliedEgressBinding = Object.keys(bindingValues).find(
    (id) => declaredBindings.get(id)?.protocol === TCP_EGRESS_PROTOCOL,
  );
  if (suppliedEgressBinding) {
    return {
      ok: false,
      error: "tcp_egress_binding_is_operator_managed",
      detail: { binding_id: suppliedEgressBinding },
      status: 422,
    };
  }
  const suppliedOidcIssuerBinding = Object.keys(bindingValues).find(
    (id) => declaredBindings.get(id)?.protocol === OIDC_ISSUER_PROTOCOL,
  );
  if (suppliedOidcIssuerBinding) {
    return {
      ok: false,
      error: "oidc_issuer_binding_is_runner_managed",
      detail: { binding_id: suppliedOidcIssuerBinding },
      status: 422,
    };
  }
  const missingBinding = input.report.required_bindings.find(
    (binding) =>
      binding.protocol !== TCP_EGRESS_PROTOCOL &&
      binding.protocol !== OIDC_ISSUER_PROTOCOL &&
      binding.required &&
      !bindingValues[binding.id],
  );
  if (missingBinding) {
    return {
      ok: false,
      error: "portable_binding_required",
      detail: { binding_id: missingBinding.id },
      status: 409,
    };
  }
  if (isServiceGroup) {
    const missingEgress = await missingTcpEgressGrant(
      db,
      input.instance.instance_id,
      input.report,
    );
    if (missingEgress) {
      return {
        ok: false,
        error: "tcp_egress_grant_required",
        detail: { binding_id: missingEgress },
        status: 409,
      };
    }
  }
  const refreshableBindings = input.report.required_bindings.filter(
    (binding) => binding.protocol === REFRESHABLE_SECRET_PROTOCOL,
  );
  const bindingUpdateGrants: BindingUpdateGrant[] = [];
  const refreshableRuntimeValues = new Map<string, string>();
  for (const binding of refreshableBindings) {
    const token = randomCapability();
    const grantId = `pbug_${ulid()}`;
    const now = new Date();
    const generation = await portableBindingConfigGeneration(
      db,
      input.instance.instance_id,
    );
    bindingUpdateGrants.push({
      id: grantId,
      instanceId: input.instance.instance_id,
      runId,
      leaseId,
      bindingId: binding.id,
      tokenSha256: await sha256Hex(token),
      configGeneration: generation,
      expiresAt: new Date(
        now.getTime() + BINDING_UPDATE_CAPABILITY_TTL_MS,
      ).toISOString(),
      createdAt: now.toISOString(),
    });
    refreshableRuntimeValues.set(
      binding.id,
      JSON.stringify({
        version: 1,
        value: bindingValues[binding.id] ?? null,
        update: {
          url: `${inputApiOrigin(env)}/v1/runtime/binding-updates/${grantId}`,
          token,
        },
      }),
    );
  }
  const resolvedBindings = input.report.required_bindings.flatMap((binding) => {
    if (binding.protocol === TCP_EGRESS_PROTOCOL) return [];
    const refreshable = refreshableRuntimeValues.get(binding.id);
    if (refreshable) return [{ ...binding, value: refreshable }];
    const value = bindingValues[binding.id];
    return value ? [{ ...binding, value }] : [];
  });
  let encryptedBindings: string | null = null;
  if (resolvedBindings.length > 0) {
    try {
      encryptedBindings = await sealCapsuleBindings(
        env,
        Object.fromEntries(
          resolvedBindings.map((binding) => [
            binding.environment,
            binding.value,
          ]),
        ),
        {
          runId,
          leaseId,
          parentRoot: input.report.root_contract_ref,
        },
      );
    } catch {
      return {
        ok: false,
        error: "portable_binding_relay_unavailable",
        status: 503,
      };
    }
  }
  const placement = input.placement ?? { kind: "managed" as const };
  if (
    placement.kind === "managed" &&
    placement.compute_account === "operator" &&
    !input.route.host?.accelerators?.length
  )
    return { ok: false, error: "operator_compute_requires_gpu", status: 409 };

  // The platform's own placement reserves and starts the Run itself. A
  // self-hosted installation never has one, so this answers null and the
  // ordinary Runner launch below proceeds.
  const platformLaunch = await platformPorts().platformPlacement.launchRun({
    env,
    db,
    runId,
    leaseId,
    analytics,
    input,
    guestPort,
    bindingValues,
    platformWake: input.platformWake ?? null,
  });
  if (platformLaunch) return platformLaunch as WakeLaunchResult;

  // A group whose state lives in a Runner-local volume: decided before any
  // Runner is chosen, because an existing volume pins the Run to its Runner.
  const volumeState =
    (isServiceGroup || input.route.realization === "oci") && input.route.state
      ? await portableVolumeState(
          db,
          input.instance.instance_id,
          input.route.state.state_key,
          input.stateVolumeOverride &&
            input.stateVolumeOverrideStateKey === input.route.state.state_key
            ? input.stateVolumeOverride
            : undefined,
        )
      : ({ kind: "revision" } as const);
  if (volumeState.kind === "refused") return volumeState.result;
  // FAIL CLOSED (#1571): a slot that already lives in a Runner-local volume
  // must never be dispatched down the revision path — not because a flag is
  // off, not because this build does not understand the realization. Doing so
  // would acquire a revision writer on a volume slot
  // (`state_storage_mode_mismatch`) and create a Run that can never start.
  // Refuse BY TYPE before any Run/lease/state row exists, changing no state.
  if (
    volumeState.kind === "volume" &&
    !isServiceGroup &&
    input.route.realization !== "oci"
  ) {
    return { ok: false, error: "unsupported_state_storage_mode", status: 409 };
  }
  const residentRunnerId =
    volumeState.kind === "volume" ? volumeState.volume?.runnerId : undefined;
  const networkRequirements = await instanceNetworkRequirements(
    db,
    input.instance.instance_id,
  );
  if (networkRequirements.fixedRunnerConflict) {
    return {
      ok: false,
      error: "fixed_tcp_allocations_span_runners",
      status: 409,
    };
  }
  const pinnedRunnerId =
    residentRunnerId ?? networkRequirements.fixedRunnerId ?? undefined;
  if (
    residentRunnerId &&
    networkRequirements.fixedRunnerId &&
    residentRunnerId !== networkRequirements.fixedRunnerId
  ) {
    return {
      ok: false,
      error: "fixed_tcp_volume_runner_mismatch",
      status: 409,
    };
  }
  if (
    pinnedRunnerId &&
    placement.kind === "user_runner" &&
    placement.runner_id !== pinnedRunnerId
  ) {
    return {
      ok: false,
      error: "state_volume_runner_unavailable",
      detail: { reason: "the volume resides on another Runner" },
      status: 409,
    };
  }
  const [requiredOs, requiredArch] =
    input.route.realization === "oci" || isNative || isServiceGroup
      ? (input.route.runtimes["oci.platform"] ?? "").split("/", 2)
      : [undefined, undefined];
  if (!validRouteOciUsers(input.route))
    return { ok: false, error: "portable_oci_user_invalid", status: 409 };
  // The input list is fixed before capability selection. Uploads completed
  // after this point are inputs to the next Run, not live file transfers.
  const launchInputAssets =
    isNative || isAuthoredServiceGroup
      ? await runInputAssetIds(
          env.DB,
          input.instance.instance_id,
          input.ownerUserId,
          RUN_DATA_GRANT_MAX_INPUT_ASSETS + 1,
        )
      : [];
  const nativeInputAssets = isNative ? launchInputAssets : [];
  const groupPlacement = isAuthoredServiceGroup
    ? componentInputPlacement(
        input.route.services ?? [],
        (input.route.model_sets ?? []).map((set) => set.input_id),
      )
    : null;
  if (groupPlacement && !groupPlacement.ok)
    return {
      ok: false,
      error: "oci_component_input_placement_invalid",
      detail: { reason: groupPlacement.reason },
      status: 409,
    };
  if (
    isAuthoredServiceGroup &&
    launchInputAssets.length > RUN_DATA_GRANT_MAX_INPUT_ASSETS
  )
    return {
      ok: false,
      error: "oci_component_input_assets_limit_exceeded",
      detail: { limit: RUN_DATA_GRANT_MAX_INPUT_ASSETS },
      status: 409,
    };
  if (
    groupPlacement?.ok &&
    launchInputAssets.length > 0 &&
    !groupPlacement.usesAssets
  )
    return {
      ok: false,
      error: "oci_component_input_placement_invalid",
      detail: { reason: "unassigned_assets" },
      status: 409,
    };
  const groupDataRequired =
    groupPlacement?.ok === true && groupPlacement.configured;
  if (nativeInputAssets.length > RUN_DATA_GRANT_MAX_INPUT_ASSETS) {
    return {
      ok: false,
      error: "native_input_assets_limit_exceeded",
      detail: { limit: RUN_DATA_GRANT_MAX_INPUT_ASSETS },
      status: 409,
    };
  }
  const nativeDataRequired =
    isNative &&
    (nativeInputAssets.length > 0 || (input.route.model_sets?.length ?? 0) > 0);
  const ociModelDataRequired =
    input.route.realization === "oci" &&
    (input.route.model_sets?.length ?? 0) > 0;
  const requiredOciData =
    nativeDataRequired || ociModelDataRequired || groupDataRequired;
  if (privateNativeJobId && (nativeDataRequired || networkRequirements.hasEgress || networkRequirements.fixedRunnerId))
    return { ok: false, error: "private_native_policy_unsupported", status: 409 };
  const dataPlaneError = isNative
    ? "native_data_plane_unsupported"
    : isAuthoredServiceGroup
      ? "oci_component_data_plane_unsupported"
      : "oci_data_plane_unsupported";
  const selection = {
    leaseKind: RUNTIME_LAUNCH_LEASE_KIND,
    // A group is a capability of the OCI evaluator, not its own ABI: only a
    // Runner that understands launch spec v2 advertises the feature.
    requiredCapabilities:
      !isServiceGroup &&
      (input.route.realization === "oci" || isNative)
        ? [
            "execution_abi=oci",
            ...(privateNativeJobId ? ["runtime_feature=private_isolated_bounded_pixel_v1"] : []),
            ...ociUserCapabilities(input.route),
            ...(requiredOciData ? OCI_DATA_PLANE_CAPABILITIES : []),
            ...(isNative
              ? [
                  "runtime_feature=native_surface_probe_v1",
                  "runtime_feature=component_contract_observation_v1",
                ]
              : // A single OCI route may now gate its own startup. A Runner
                // that cannot evaluate the condition must not be selected:
                // otherwise its first 2xx would be read as "started".
                startupRunnerCapabilities(input.route.startup)),
          ]
        : isServiceGroup
          ? [
              "execution_abi=oci",
              OCI_SERVICE_GROUP_RUNTIME_FEATURE,
              ...(managedNetwork.grants.length
                ? [MANAGED_EMBEDDING_RUNTIME_FEATURE]
                : []),
              // The relay that gives a service this installation's OpenID
              // Provider route is a Runner capability; a Runner without it
              // must not be placed at all.
              ...(oidcIssuerGrants.length ? [OIDC_ISSUER_RUNTIME_FEATURE] : []),
              ...(groupDataRequired
                ? [
                    ...OCI_DATA_PLANE_CAPABILITIES,
                    OCI_COMPONENT_DATA_PLANE_RUNTIME_FEATURE,
                  ]
                : []),
              ...(input.report.http_observations?.some(
                (observation) => observation.port !== input.report.surface.port,
              )
                ? ["runtime_feature=component_contract_observation_v1"]
                : []),
              ...ociUserCapabilities(input.route),
              // A volume Runner is its own feature; a group Runner alone
              // would run the slot from a working copy it no longer owns.
              ...(volumeState.kind === "volume"
                ? [
                    RUNNER_PERSISTENT_VOLUME_RUNTIME_FEATURE,
                    // A single-OCI volume rides a v1 spec; only a Runner that
                    // understands that shape may be handed one.
                    ...(isServiceGroup
                      ? []
                      : [RUNNER_SINGLE_OCI_VOLUME_RUNTIME_FEATURE]),
                  ]
                : []),
              ...(networkRequirements.hasEgress
                ? [TCP_EGRESS_RUNTIME_FEATURE]
                : []),
              ...(networkRequirements.fixedRunnerId
                ? [FIXED_TCP_RUNTIME_FEATURE]
                : []),
            ]
          : [
              "execution_abi=process",
              ...startupRunnerCapabilities(input.route.startup),
            ],
    requiredOs,
    requiredArch,
    sessionSurface: nativeSurface
      ? {
          requirement: {
            kind: nativeSurface.kind,
            profiles: [nativeSurface.profile],
          },
          accepted: input.acceptedSessionSurfaces!,
          preferredKind: nativeSurface.kind,
        }
      : {
          requirement: {
            kind: "web" as const,
            profiles: ["ato.web-surface.v1"],
          },
          accepted: [
            { kind: "web" as const, profiles: ["ato.web-surface.v1"] },
          ],
          preferredKind: "web" as const,
        },
  };
  // A route with a host condition runs only where a measured host satisfies
  // it. On managed compute that is a machine rented for this owner (never the
  // shared pool); on the owner's own Runner it is that Runner's measurement.
  // A Model Set the route consumes must be published here before anything
  // is rented or dispatched: a Run never fetches weights from upstream.
  const modelSets = input.route.model_sets ?? [];
  for (const set of modelSets) {
    if (!(await getModelSet(env.DB, set.content_ref))) {
      return {
        ok: false,
        error: "model_set_unavailable",
        detail: { input_id: set.input_id, model_set: set.content_ref },
        status: 409,
      };
    }
  }
  const hostRequirement = input.route.host
    ? {
        ...projectHostRequirement(input.route.host),
        ...(input.route.startup?.abi
          ? { processAbi: input.route.startup.abi }
          : {}),
      }
    : null;
  let selected:
    | Awaited<ReturnType<typeof selectSpecificUserRunner>>
    | Awaited<ReturnType<typeof selectOperatorManagedRunner>>;
  if (privateNativeJobId) {
    selected = await selectOperatorManagedRunner(db, {
      ...selection, poolId: "private-isolated", slotAccounting: "until_stopped",
    });
  } else if (
    hostRequirement &&
    placement.kind !== "user_runner" &&
    (!platformPorts().placement.managedCpuPoolEnabled(env) ||
      (hostRequirement.accelerators?.length ?? 0) > 0)
  ) {
    if (pinnedRunnerId) {
      // A disposable machine cannot keep a resident volume or a fixed TCP
      // allocation for the next Run.
      return {
        ok: false,
        error: "on_demand_runner_cannot_be_pinned",
        status: 409,
      };
    }
    const placed = await platformPorts().placement.placeOnDemand(db, env, {
      ownerUserId: input.ownerUserId,
      computeAccount:
        placement.kind === "managed" ? placement.compute_account : undefined,
      leaseKind: selection.leaseKind,
      requirement: hostRequirement,
      requiredCapabilities: selection.requiredCapabilities,
      sessionSurface: selection.sessionSurface,
      launchKey: `${input.instance.instance_id}:${input.route.derivation_ref}`,
      provisionRequestKey: input.provisionRequestKey,
    });
    if (!placed.ok) {
      return {
        ok: false,
        error: placed.error,
        detail: placed.detail,
        status: placed.status,
      };
    }
    selected = { ok: true, runnerId: placed.runnerId };
  } else {
    selected =
      placement.kind === "user_runner"
        ? await selectSpecificUserRunner(db, {
            ...selection,
            userId: input.ownerUserId,
            runnerId: placement.runner_id,
          })
        : await platformPorts().placement.selectManagedRunner(
            db,
            {
              ...selection,
              // A pending assignment already reserves a place. In the shared
              // pool a new app can still use another compatible Runner.
              slotAccounting: "assigned",
              hostRequirement: hostRequirement ?? undefined,
              // Only the resident Runner. No fallback: another Runner would start
              // an empty volume and the App would silently lose its data.
              ...(pinnedRunnerId
                ? { allowedRunnerIds: new Set([pinnedRunnerId]) }
                : {}),
            },
            env,
            input.ownerUserId,
          );
    if (selected.ok && hostRequirement) {
      // The owner's own Runner, named by the owner: it runs the route only if
      // what it measured satisfies the condition. Unknown does not.
      const admitted = admitHost(hostRequirement, {
        resources: await readHostResources(db, selected.runnerId),
        providerMemoryMib: null,
      });
      if (!admitted.ok) {
        return {
          ok: false,
          error: "runner_host_requirement_unsatisfied",
          detail: admitted,
          status: 409,
        };
      }
    }
  }
  if (!selected.ok) {
    if (
      requiredOciData &&
      [
        "runtime_not_supported",
        "managed_pool_unavailable",
        "no_session_surface_compatible_runner",
      ].includes(selected.error)
    ) {
      return {
        ok: false,
        error: dataPlaneError,
        detail: selected,
        status: 409,
      };
    }
    if (
      !privateNativeJobId && !pinnedRunnerId &&
      placement.kind === "managed" &&
      selected.error === "managed_pool_no_capacity" &&
      (await platformPorts().placement.requestManagedCapacity(
        env,
        input.ownerUserId,
        input.instance.instance_id,
        Date.now(),
        analytics.background,
      ))
    ) {
      return {
        ok: false,
        error: "runner_provisioning",
        detail: { retry_after_seconds: 5 },
        status: 409,
      };
    }
    return {
      ok: false,
      error: pinnedRunnerId
        ? residentRunnerId
          ? "state_volume_runner_unavailable"
          : "fixed_tcp_runner_unavailable"
        : placement.kind === "user_runner"
          ? selected.error
          : "portable_runner_unavailable",
      detail: selected,
      status: selected.error === "runner_not_found" ? 404 : 409,
    };
  }
  const [selectedRunner] = await db
    .select({ capabilitiesJson: runnerDevices.capabilitiesJson })
    .from(runnerDevices)
    .where(eq(runnerDevices.id, selected.runnerId))
    .limit(1);
  const assignmentFields = explicitRunnerAssignmentFields(
    placement,
    selected.runnerId,
    selectedRunner?.capabilitiesJson,
  );
  if (!assignmentFields)
    return {
      ok: false,
      error: "explicit_runner_assignment_required",
      status: 409,
    };
  const ociDataCapable =
    (isNative || isServiceGroup || input.route.realization === "oci") &&
    OCI_DATA_PLANE_CAPABILITIES.every((capability) =>
      parseSupportedLeaseKinds(selectedRunner?.capabilitiesJson).includes(
        capability,
      ),
    );
  // Selection and this hand-off read can straddle a Runner restart. A
  // required input must never fall through to the optional no-grant lane.
  // Refuse before claiming storage or creating Run/lease/authorization rows.
  if (
    requiredOciData &&
    (!ociDataCapable ||
      (groupDataRequired &&
        !parseSupportedLeaseKinds(selectedRunner?.capabilitiesJson).includes(
          OCI_COMPONENT_DATA_PLANE_RUNTIME_FEATURE,
        )))
  ) {
    return { ok: false, error: dataPlaneError, status: 409 };
  }
  let volume: StateVolume | null =
    volumeState.kind === "volume" ? volumeState.volume : null;
  if (volumeState.kind === "volume" && !volume) {
    // First volume for this slot, on the Runner just chosen. A concurrent
    // launch that chose another Runner loses here and does not launch.
    const claimed = await claimVolume(db, {
      stateSlotId: volumeState.slotId,
      runnerId: selected.runnerId,
      seedRevisionId: volumeState.headRevisionId,
    });
    if (!claimed.ok) {
      return { ok: false, error: claimed.code, status: 409 };
    }
    volume = claimed.value;
  }
  const network = isServiceGroup
    ? await prepareNetworkAuthorization(db, {
        instanceId: input.instance.instance_id,
        runId,
        leaseId,
        runnerId: selected.runnerId,
        route: groupRoute,
        report: input.report,
        oidcIssuer,
      })
    : ({ ok: true, authorization: null } as const);
  if (!network.ok) {
    return {
      ok: false,
      error: network.code,
      detail: network.detail,
      status: 409,
    };
  }
  let executionAuthorization: ExecutionAuthorizationWire | null = null;
  try {
    await insertRunRow(db, env, analytics, {
      id: runId,
      userId: input.ownerUserId,
      placement: "external-runner",
      status: "queued",
      ...(nativeSessionId ? { sessionId: nativeSessionId } : {}),
    });
    await input.onRunCreated?.({ runId, leaseId });
    executionAuthorization = await reserveExecutionAuthorization(db, {
      instanceId: input.instance.instance_id,
      runId,
      leaseId,
      runnerId: selected.runnerId,
    });
  } catch (error) {
    await detachRuntimeTcpBindings(db, runId);
    throw error;
  }
  if (requiredOciData && !executionAuthorization) {
    await detachRuntimeTcpBindings(db, runId);
    await failRunBeforeAssignment(db, env, analytics, {
      runId,
      reasonCode: "data_grant_execution_authorization_required",
    });
    return {
      ok: false,
      error: "data_grant_execution_authorization_required",
      status: 409,
    };
  }
  if (
    modelSets.length > 0 ||
    groupDataRequired ||
    (isNative && ociDataCapable && executionAuthorization)
  ) {
    // Part of the hand-off: the grant exists before the lease does, so a Run
    // whose grant could not be written is never claimable.
    try {
      await createRunDataGrant(env.DB, {
        leaseId,
        runId,
        instanceId: input.instance.instance_id,
        ownerUserId: input.ownerUserId,
        runnerId: selected.runnerId,
        modelSets,
        ...(isNative || isAuthoredServiceGroup
          ? { inputAssetIds: launchInputAssets }
          : {}),
      });
    } catch (error) {
      console.error("data grant creation failed", error);
      if (executionAuthorization) {
        await abandonExecutionAuthorization(db, runId);
      }
      await detachRuntimeTcpBindings(db, runId);
      await failRunBeforeAssignment(db, env, analytics, {
        runId,
        reasonCode: "data_grant_unavailable",
      });
      return { ok: false, error: "data_grant_unavailable", status: 503 };
    }
  }
  if (isServiceGroup) {
    // The group path reads the route's services: a single-step route only has
    // them after the projection above, so it is handed the projected input.
    const groupInput: LaunchPortableInput =
      singleStepGroupRoute === null
        ? input
        : { ...input, route: singleStepGroupRoute };
    const result = await dispatchPortableServiceGroup(db, {
      input: groupInput,
      runId,
      leaseId,
      runnerId: selected.runnerId,
      runnerCapabilitiesJson: selectedRunner?.capabilitiesJson ?? null,
      resolvedBindings,
      encryptedBindings,
      volume,
      executionAuthorization,
      networkAuthorization: managedNetwork.grants.length
        ? {
            egress: network.authorization?.egress ?? [],
            fixed_tcp: network.authorization?.fixed_tcp ?? [],
            managed_embeddings: managedNetwork.grants,
            // The two runtime-provided lanes may coexist on one route.
            ...(network.authorization?.oidc_issuers?.length
              ? { oidc_issuers: network.authorization.oidc_issuers }
              : {}),
          }
        : network.authorization,
      bindingUpdateGrants,
      assignmentFields,
    });
    if (!result.ok) {
      await detachRuntimeTcpBindings(db, runId);
      if (executionAuthorization) {
        await abandonExecutionAuthorization(db, runId);
      }
      await failRunBeforeAssignment(db, env, analytics, {
        runId,
        reasonCode: result.error,
        detail: result.detail,
      });
    }
    return result;
  }
  if (!isNative && !guestPort) {
    if (executionAuthorization) {
      await abandonExecutionAuthorization(db, runId);
    }
    await failRunBeforeAssignment(db, env, analytics, {
      runId,
      reasonCode: "portable_dynamic_route_invalid",
    });
    return { ok: false, error: "portable_dynamic_route_invalid", status: 409 };
  }
  const publicEnv = Object.entries({
    ...input.route.env,
    ...(input.trialEnvironment ?? {}),
  }).map(([name, value]) => ({
    name,
    value,
  }));
  const realization = portableRouteRealization(input.route);
  const dispatchInput = {
    runId,
    computeId: input.instance.compute_id,
    computeSchemaId: input.instance.schema_id,
    computeInstanceId: input.instance.instance_id,
    materializationRef: input.report.workspace.artifact_digest,
    cwdRelative: input.route.cwd === "." ? "" : input.route.cwd,
    realization,
    publicEnv,
    secretGrants: resolvedBindings.map((binding) => ({
      name: binding.environment,
      grant_ref: `portable-binding:${binding.id}`,
    })),
    endpoints: isNative
      ? []
      : [
          {
            name: input.route.port,
            protocol: "http",
            guest_port: guestPort!,
            allocation: "automatic" as const,
          },
        ],
    readiness: portableRouteReadiness(input.route, input.report.surface.path),
  };
  const dispatched = input.route.state
    ? volume && !isServiceGroup
      ? await dispatchSingleOciVolumeLaunch(
          db,
          {
            runId,
            computeInstanceId: input.instance.instance_id,
            computeSchemaId: input.instance.schema_id,
            materializationRef: input.report.workspace.artifact_digest,
          },
          {
            stateKey: input.route.state.state_key,
            mountTarget: input.route.state.mount_target,
            volume,
          },
          (stateAttachments) =>
            buildRuntimeLaunchSpecV1({ ...dispatchInput, stateAttachments }),
        )
      : await dispatchRuntimeLaunch(db, {
          ...dispatchInput,
          stateKey: input.route.state.state_key,
          mountTarget: input.route.state.mount_target,
        })
    : await dispatchStatelessRuntimeLaunch(db, dispatchInput);
  if (!dispatched.ok) {
    if (executionAuthorization) {
      await abandonExecutionAuthorization(db, runId);
    }
    const typedError =
      dispatched.error.code === "state_storage_mode_mismatch"
        ? "unsupported_state_storage_mode"
        : "portable_dispatch_failed";
    await failRunBeforeAssignment(db, env, analytics, {
      runId,
      reasonCode: typedError,
      detail: dispatched.error,
    });
    return {
      ok: false,
      error: typedError,
      detail: dispatched.error,
      status: 409,
    };
  }
  const composed = composeRunnerLeaseCommand({
    baseCommand: dispatched.value.leaseCommand,
    performancePreference: null,
    runnerCapabilitiesJson: selectedRunner?.capabilitiesJson ?? null,
  });
  // Diagnostic correlation only. The selected D remains the import's explicit
  // reference; this field is outside the digested launch spec and Contract.
  const commandJson = JSON.stringify({
    ...(JSON.parse(composed.commandJson) as Record<string, unknown>),
    ...assignmentFields,
    portable_derivation_ref: input.route.derivation_ref,
    ...(privateNativeJobId ? { requires_private_isolation: true, private_admission_job_id: privateNativeJobId } : {}),
    ...(nativeSurface
      ? {
          session_id: nativeSessionId,
          surface_origin: surfaceOrigin,
          surface_contract_version: "1",
          session_surface: nativeSurface,
        }
      : {}),
    ...(input.maxDurationSeconds || isNative
      ? { max_duration_secs: input.maxDurationSeconds ?? 3600 }
      : {}),
    ...(executionAuthorization
      ? { execution_authorization: executionAuthorization }
      : {}),
  });
  const inserted = await insertPortableLease(db, {
    runId,
    leaseId,
    runnerId: selected.runnerId,
    instanceId: input.instance.instance_id,
    commandJson,
    cpuColumns: runtimeCpuLeaseColumns(composed.runtimeCpu),
    encryptedBindings,
    bindingUpdateGrants,
  });
  if (!inserted.ok && executionAuthorization) {
    await abandonExecutionAuthorization(db, runId);
  }
  if (!inserted.ok) {
    await failRunBeforeAssignment(db, env, analytics, {
      runId,
      reasonCode: inserted.error,
    });
  }
  return inserted;
}

type LaunchPortableInput = Parameters<typeof launchPortableRoute>[3];

type PortableVolumeState =
  | { kind: "revision" }
  | {
      kind: "volume";
      slotId: string;
      headRevisionId: string | null;
      volume: StateVolume | null;
    }
  | { kind: "refused"; result: WakeLaunchResult };

/**
 * Whether this group's state slot is volume-backed, switching it when the
 * policy says so. A slot already switched stays a volume slot even with the
 * flag off: the switch is never reversed, and a revision launch on it is
 * refused anyway.
 */
async function portableVolumeState(
  db: Database,
  instanceId: string,
  stateKey: string,
  override?: StateVolume,
): Promise<PortableVolumeState> {
  const [slot] = await db
    .select({ storageMode: instanceStateSlots.storageMode })
    .from(instanceStateSlots)
    .where(
      and(
        eq(instanceStateSlots.computeInstanceId, instanceId),
        eq(instanceStateSlots.stateKey, stateKey),
      ),
    )
    .limit(1);
  const wanted =
    slot?.storageMode === "runner_volume" ||
    (await platformFlagOn(db, "persistent_state_volumes"));
  if (!wanted) return { kind: "revision" };
  const mode = await ensureVolumeMode(db, {
    computeInstanceId: instanceId,
    stateKey,
  });
  if (!mode.ok) {
    return {
      kind: "refused",
      result: { ok: false, error: mode.code, status: 409 },
    };
  }
  if (await activeVolumeOperation(db, mode.value.slotId)) {
    // A checkpoint, restore or delete is reading or replacing the volume.
    // No Run starts until it ends.
    return {
      kind: "refused",
      result: { ok: false, error: "state_volume_maintenance", status: 409 },
    };
  }
  if (override) {
    // #1572: the candidate volume belongs to this slot but is not its active
    // volume. It is created from the snapshot revision by the Runner on the
    // first launch that names it, so its status is provisioning/ready, never
    // the active volume's row.
    if (override.stateSlotId !== mode.value.slotId) {
      return {
        kind: "refused",
        result: { ok: false, error: "state_volume_slot_mismatch", status: 409 },
      };
    }
    return {
      kind: "volume",
      slotId: mode.value.slotId,
      headRevisionId: override.seedRevisionId ?? mode.value.headRevisionId,
      volume: override,
    };
  }
  if (mode.value.volume?.status === "missing") {
    // Lost on its Runner. Nothing recreates it, here or elsewhere.
    return {
      kind: "refused",
      result: { ok: false, error: "state_volume_missing", status: 409 },
    };
  }
  return { kind: "volume", ...mode.value };
}

/** The launch spec a live Run's replacement must apply, and its digest. */
export type ServiceReplacementLaunchSpecResult =
  | {
      ok: true;
      launch_spec: RuntimeLaunchSpecV2 | RuntimeLaunchSpecV3;
      protocol: string;
      spec_digest: string;
    }
  | { ok: false; error: string; detail?: string };

/**
 * Build the launch spec a Runner applies to replace only the changed services
 * of a LIVE Run (zero-downtime updates, section 2a).
 *
 * The only difference from a launch is its state context: the Run already
 * holds the writer and the volumes, so the new spec reuses the live spec's
 * state attachments and their writer fence exactly. The services themselves
 * are projected from the candidate Derivation by the same factory the launch
 * path uses, and the candidate Binding values keep their names.
 *
 * The protocol follows the live spec: a v3 (Runner-volume) Run stays v3, and a
 * v2 Run stays v2. A spec version this control plane cannot rewrite is refused
 * rather than approximated.
 */
export async function buildServiceReplacementLaunchSpec(input: {
  route: PortableRoute;
  report: PortableBundleVerificationReport;
  instance: { instance_id: string; compute_id: string; schema_id: string };
  runId: string;
  bindingValues: Record<string, string>;
  /** The live Run's current launch spec: its state context is reused as-is. */
  liveLaunchSpec: unknown;
}): Promise<ServiceReplacementLaunchSpecResult> {
  const services = input.route.services;
  const workspace = input.report.workspace;
  if (!workspace || !services) {
    return { ok: false, error: "portable_dynamic_route_invalid" };
  }
  const live = input.liveLaunchSpec as
    | (Record<string, unknown> & {
        protocol?: unknown;
        realization?: { kind?: unknown; services?: unknown };
        state_attachments?: unknown;
      })
    | null;
  if (
    !live ||
    typeof live !== "object" ||
    live.realization?.kind !== "oci_service_group"
  ) {
    return { ok: false, error: "service_replacement_unavailable" };
  }
  // The secret names the live Run already holds. A changed service may only
  // reuse one of them (the replacement path never introduces a new secret).
  const liveSecretNames = new Set<string>();
  const liveServices = Array.isArray(live.realization.services)
    ? (live.realization.services as Array<{
        secret_grants?: Array<{ name?: unknown }>;
      }>)
    : [];
  for (const service of liveServices) {
    for (const grant of service.secret_grants ?? []) {
      if (typeof grant.name === "string") liveSecretNames.add(grant.name);
    }
  }
  const bindingEnvironments = new Map<string, string>();
  for (const binding of input.report.required_bindings) {
    if (
      binding.protocol === TCP_EGRESS_PROTOCOL ||
      binding.protocol === OIDC_ISSUER_PROTOCOL
    )
      continue;
    if (
      input.bindingValues[binding.id] ||
      liveSecretNames.has(binding.environment)
    ) {
      bindingEnvironments.set(binding.id, binding.environment);
    }
  }
  const buildGroup = (stateAttachments: StateAttachmentV1[]) =>
    buildServiceGroupSpecV2({
      runId: input.runId,
      computeId: input.instance.compute_id,
      computeSchemaId: input.instance.schema_id,
      computeInstanceId: input.instance.instance_id,
      materializationRef: workspace.artifact_digest,
      platform: input.route.runtimes["oci.platform"] ?? "",
      surfacePath: input.report.surface.path,
      services,
      stateAttachments,
      bindingEnvironments,
    });
  if (live.protocol === RUNTIME_LAUNCH_SPEC_V3_PROTOCOL) {
    const parsed = validateRuntimeLaunchSpecV3(
      live as unknown as RuntimeLaunchSpecV3,
    );
    if (!parsed.ok) {
      return {
        ok: false,
        error: "service_replacement_unavailable",
        detail: parsed.code,
      };
    }
    const group = buildGroup(
      parsed.value.state_attachments.map((attachment) => ({
        state_key: attachment.state_key,
        revision_ref: null,
        mount_target: attachment.mount_target,
        access: attachment.access,
        writer_fence: attachment.writer_fence,
      })),
    );
    if (!group.ok) {
      return { ok: false, error: group.code, detail: group.detail };
    }
    const spec = serviceGroupSpecV3(
      group.value,
      new Map(
        parsed.value.state_attachments.map((attachment) => [
          attachment.state_key,
          {
            volumeRef: attachment.backing.volume_ref,
            capacityBytes: attachment.backing.capacity_bytes,
            writerFence: attachment.writer_fence,
            initializeFromRevisionRef: null,
          },
        ]),
      ),
    );
    if (!spec.ok) {
      return { ok: false, error: spec.code, detail: spec.detail };
    }
    const digest = await runtimeLaunchSpecDigestV3(spec.value);
    if (!digest.ok) {
      return { ok: false, error: digest.code, detail: digest.detail };
    }
    return {
      ok: true,
      launch_spec: spec.value,
      protocol: spec.value.protocol,
      spec_digest: digest.value,
    };
  }
  if (live.protocol !== RUNTIME_LAUNCH_SPEC_V2_PROTOCOL) {
    return { ok: false, error: "service_replacement_unavailable" };
  }
  const parsed = validateRuntimeLaunchSpecV2(
    live as unknown as RuntimeLaunchSpecV2,
  );
  if (!parsed.ok) {
    return {
      ok: false,
      error: "service_replacement_unavailable",
      detail: parsed.code,
    };
  }
  const group = buildGroup(parsed.value.state_attachments);
  if (!group.ok) {
    return { ok: false, error: group.code, detail: group.detail };
  }
  const digest = await runtimeLaunchSpecDigestV2(group.value);
  if (!digest.ok) {
    return { ok: false, error: digest.code, detail: digest.detail };
  }
  return {
    ok: true,
    launch_spec: group.value,
    protocol: group.value.protocol,
    spec_digest: digest.value,
  };
}

/**
 * Dispatch an OCI service group: a v2 launch spec on the same
 * `runtime_launch` lease kind, one lease holding the group's summed CPU, and
 * each Binding granted to the one service that declares it.
 */
async function dispatchPortableServiceGroup(
  db: Database,
  context: {
    input: LaunchPortableInput;
    runId: string;
    leaseId: string;
    runnerId: string;
    runnerCapabilitiesJson: string | null;
    assignmentFields: { explicit_runner_id?: string };
    resolvedBindings: { id: string; environment: string }[];
    encryptedBindings: string | null;
    /** The slot's Runner-local volume; null for a revision-backed slot. */
    volume: StateVolume | null;
    executionAuthorization: ExecutionAuthorizationWire | null;
    networkAuthorization: NetworkAuthorizationWire | null;
    bindingUpdateGrants: BindingUpdateGrant[];
  },
): Promise<WakeLaunchResult> {
  const { input, runId, leaseId } = context;
  const workspace = input.report.workspace;
  const services = input.route.services;
  if (!workspace || !services) {
    return { ok: false, error: "portable_dynamic_route_invalid", status: 409 };
  }
  // A trial's setup environment has no service to belong to in a group; it
  // is refused rather than broadcast to every service.
  if (Object.keys(input.trialEnvironment ?? {}).length > 0) {
    return {
      ok: false,
      error: await platformPorts().anonymousTrial.groupEnvironmentUnsupportedCode(),
      status: 409,
    };
  }
  const bindingEnvironments = new Map(
    context.resolvedBindings.map((binding) => [
      binding.id,
      binding.environment,
    ]),
  );
  const state = input.route.state
    ? {
        stateKey: input.route.state.state_key,
        mountTarget: input.route.state.mount_target,
      }
    : null;
  const scope = {
    runId,
    computeInstanceId: input.instance.instance_id,
    computeSchemaId: input.instance.schema_id,
    materializationRef: workspace.artifact_digest,
  };
  const buildGroup = (stateAttachments: StateAttachmentV1[]) =>
    buildServiceGroupSpecV2({
      runId,
      computeId: input.instance.compute_id,
      computeSchemaId: input.instance.schema_id,
      computeInstanceId: input.instance.instance_id,
      materializationRef: workspace.artifact_digest,
      platform: input.route.runtimes["oci.platform"] ?? "",
      surfacePath: input.report.surface.path,
      services,
      stateAttachments,
      bindingEnvironments,
    });
  const dispatched =
    state && context.volume
      ? await dispatchVolumeLaunchSpec(
          db,
          scope,
          { ...state, volume: context.volume },
          buildGroup,
        )
      : await dispatchLaunchSpec(
          db,
          scope,
          state,
          buildGroup,
          runtimeLaunchSpecDigestV2,
        );
  if (!dispatched.ok) {
    return {
      ok: false,
      error: "portable_dispatch_failed",
      detail: dispatched.error,
      status: 409,
    };
  }
  const composed = composeServiceGroupLeaseCommand({
    baseCommand: dispatched.value.leaseCommand,
    totalCpuMillis:
      dispatched.value.spec.realization.total_limits.cpu_limit_millis,
    runnerCapabilitiesJson: context.runnerCapabilitiesJson,
  });
  const commandJson = JSON.stringify({
    ...(JSON.parse(composed.commandJson) as Record<string, unknown>),
    ...context.assignmentFields,
    portable_derivation_ref: input.route.derivation_ref,
    ...(input.maxDurationSeconds
      ? { max_duration_secs: input.maxDurationSeconds }
      : {}),
    ...(context.executionAuthorization
      ? { execution_authorization: context.executionAuthorization }
      : {}),
    ...(context.networkAuthorization
      ? { network_authorization: context.networkAuthorization }
      : {}),
  });
  return insertPortableLease(db, {
    runId,
    leaseId,
    runnerId: context.runnerId,
    instanceId: input.instance.instance_id,
    commandJson,
    cpuColumns: runtimeCpuLeaseColumns(composed.runtimeCpu),
    encryptedBindings: context.encryptedBindings,
    bindingUpdateGrants: context.bindingUpdateGrants,
  });
}

/**
 * Persist the lease (and the sealed Binding grant, atomically), bind the Run
 * to it, and point the Instance's runtime route at it.
 */
async function insertPortableLease(
  db: Database,
  input: {
    runId: string;
    leaseId: string;
    runnerId: string;
    instanceId: string;
    commandJson: string;
    cpuColumns: ReturnType<typeof runtimeCpuLeaseColumns>;
    encryptedBindings: string | null;
    bindingUpdateGrants: BindingUpdateGrant[];
  },
): Promise<WakeLaunchResult> {
  const now = new Date().toISOString();
  const leaseInsert = db.insert(runnerLeases).values({
    id: input.leaseId,
    runId: input.runId,
    runnerId: input.runnerId,
    status: "pending",
    // A Runner can claim immediately after this batch, before the caller has
    // published the Run/lease pair that authorizes delivery of its Bindings.
    commandJson: input.encryptedBindings
      ? JSON.stringify({
          ...JSON.parse(input.commandJson),
          requires_portable_import_registration: true,
        })
      : input.commandJson,
    ...input.cpuColumns,
    createdAt: now,
    updatedAt: now,
  });
  const grantInserts = input.bindingUpdateGrants.map((grant) =>
    db.insert(portableBindingUpdateGrants).values(grant),
  );
  try {
    if (input.encryptedBindings) {
      await db.batch([
        leaseInsert,
        db.insert(capsuleHostedBindingGrants).values({
          runId: input.runId,
          encryptedPayload: input.encryptedBindings,
          expiresAt: new Date(Date.parse(now) + 10 * 60_000).toISOString(),
          createdAt: now,
        }),
        ...grantInserts,
      ]);
    } else {
      await db.batch([leaseInsert, ...grantInserts]);
    }
  } catch (error) {
    if (!isManagedCpuAssignmentConflict(error)) throw error;
    await settleUnpublishedRunState(db, input.runId);
    await detachRuntimeTcpBindings(db, input.runId);
    return { ok: false, error: "managed_pool_no_capacity", status: 409 };
  }
  if (
    !(await bindRunToLease(db, { runId: input.runId, leaseId: input.leaseId }))
  ) {
    return {
      ok: false,
      error: "portable_run_lease_conflict",
      status: 409,
    };
  }
  const endpoint = await ensureInstanceEndpoint(db, input.instanceId);
  const route = await installRuntimeRoute(db, {
    endpointId: endpoint.id,
    runId: input.runId,
    runnerId: input.runnerId,
    leaseId: input.leaseId,
  });
  return {
    ok: true,
    run_id: input.runId,
    lease_id: input.leaseId,
    runtime_route_id: route.id,
    runtime_route_generation: route.generation,
  };
}

async function portableBindingConfigGeneration(
  db: Database,
  instanceId: string,
): Promise<number> {
  // The active import is the App's current program: a candidate row kept
  // beside it (an in-flight adoption or in-place update) must never decide
  // the generation a new Run's refreshable Binding grant is issued against.
  const [row] = await db
    .select({ generation: portableApplicationImports.bindingConfigGeneration })
    .from(portableApplicationImports)
    .where(
      and(
        eq(portableApplicationImports.instanceId, instanceId),
        eq(portableApplicationImports.active, 1),
      ),
    )
    .limit(1);
  return row?.generation ?? 0;
}

function inputApiOrigin(env: AppEnv["Bindings"]): string {
  const configured = env.PUBLIC_API_ORIGIN?.trim().replace(/\/+$/, "");
  if (!configured || !configured.startsWith("https://")) {
    throw new Error(
      "PUBLIC_API_ORIGIN must be an HTTPS API origin for refreshable Bindings",
    );
  }
  return configured;
}

function randomCapability(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return bytesToBase64Url(bytes);
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value),
  );
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

type WakeLaunchDeps = {
  launchPortable?: typeof launchPortableRoute;
  launchCompute?: typeof launchComputeInstanceRun;
};

/**
 * Resume the exact Derivation selected by a verified portable import.
 *
 * A portable Application intentionally has no ordinary Compute realization:
 * its validator-authenticated route descriptor is the authority. Falling
 * through to the legacy Compute planner loses that descriptor and used to
 * reject every cold request with `compute_schema_kind_missing`.
 */
export async function launchInstanceRunForWake(
  db: Database,
  env: AppEnv["Bindings"],
  analytics: RunAnalytics,
  input: {
    instanceId: string;
    userId: string;
    acceptedSessionSurfaces?: AcceptedSessionSurface[];
  },
  deps: WakeLaunchDeps = {},
): Promise<WakeLaunchResult> {
  // Resolved before the row is read: the platform-placement facts are SQL.
  const preparedImportPredicate =
    await platformPorts().platformPlacement.preparedImportPredicate();
  const [portable] = await db
    .select({
      importId: portableApplicationImports.id,
      oldRunId: portableApplicationImports.runId,
      oldLeaseId: portableApplicationImports.leaseId,
      verificationStatus: portableApplicationImports.verificationStatus,
      verificationFailureKind:
        portableApplicationImports.verificationFailureKind,
      bundleSha256: portableApplicationImports.bundleSha256,
      rootContractRef: portableApplicationImports.rootContractRef,
      selectedDerivationRef: portableApplicationImports.selectedDerivationRef,
      placementJson: portableApplicationImports.placementJson,
      sessionKind: portableApplicationImports.sessionKind,
      expiresAt: portableApplicationImports.expiresAt,
      trialLimitSeconds: portableApplicationImports.trialLimitSeconds,
      stoppedAt: portableApplicationImports.stoppedAt,
      bindingConfigEncrypted: portableApplicationImports.bindingConfigEncrypted,
      bundleValidationStatus: capsuleBundles.validationStatus,
      validatorReportJson: capsuleBundles.validatorReportJson,
      preparedForFirstSandboxRun: sql<number>`CASE WHEN ${sql.raw(preparedImportPredicate)} THEN 1 ELSE 0 END`,
      instanceId: computeInstances.id,
      hostSlug: computeInstances.hostSlug,
      computeId: computeInstances.computeId,
      schemaId: computeInstances.currentSchemaId,
      instanceStatus: computeInstances.status,
    })
    .from(portableApplicationImports)
    .innerJoin(
      capsuleBundles,
      eq(capsuleBundles.id, portableApplicationImports.bundleId),
    )
    .innerJoin(
      computeInstances,
      eq(computeInstances.id, portableApplicationImports.instanceId),
    )
    .where(
      and(
        eq(portableApplicationImports.instanceId, input.instanceId),
        eq(portableApplicationImports.ownerUserId, input.userId),
        // #1572: an Instance may hold the old and a candidate Derivation row
        // while an adoption is in flight. Only the ACTIVE row is the App's
        // program; the candidate is verified separately and adopted by CAS.
        eq(portableApplicationImports.active, 1),
      ),
    )
    .limit(1);
  if (!portable) {
    const launchCompute = deps.launchCompute ?? launchComputeInstanceRun;
    return launchCompute(db, env, analytics, input);
  }
  if (portable.instanceStatus !== "active") {
    return {
      ok: false,
      error: "portable_instance_not_active",
      status: 409,
    };
  }
  const trialEnded = await platformPorts().anonymousTrial.launchEnded(portable);
  if (trialEnded) {
    return { ok: false, ...trialEnded };
  }
  if (portable.bundleValidationStatus !== "ready") {
    return {
      ok: false,
      error: "portable_bundle_not_ready",
      status: 409,
    };
  }
  const productionSandbox = portable.sessionKind === "durable" &&
    (await platformPorts().platformPlacement.productionSelected(env, portable.instanceId));
  const initialSandbox =
    await platformPorts().platformPlacement.initialSandbox(env, portable);
  let attemptStatus = portable.verificationStatus;
  let failureKind = portable.verificationFailureKind;
  if (attemptStatus === "pending" && !initialSandbox) {
    // A pending attempt may already be dead — lease terminal, deadline gone,
    // verification job lost. Reconcile it before deciding so a stuck attempt
    // can never wedge the import behind portable_verification_pending.
    const resolution = await reconcilePortableImportAttempt(
      env.DB,
      portable.importId,
    );
    if (resolution) {
      attemptStatus = resolution.verificationStatus;
      failureKind = resolution.verificationFailureKind;
    }
  }
  if (attemptStatus === "pending" && !initialSandbox) {
    // A live attempt is in flight; its verifier still has time.
    return {
      ok: false,
      error: "portable_verification_pending",
      status: 409,
    };
  }
  // 'unsatisfied' is a real verdict — observations ran and K failed — so a
  // wake must not silently retry it. 'interrupted' means no verdict was ever
  // reached: once the old writer is provably gone, a fresh attempt is
  // legitimate and is how a crashed Runner stops being an outage.
  const relaunchable =
    initialSandbox || attemptStatus === "verified" ||
    (attemptStatus === "failed" && failureKind === "interrupted");
  if (!relaunchable) {
    return {
      ok: false,
      error: "portable_verification_failed",
      status: 409,
    };
  }

  // Dispatch reserves the writer before publishing the lease. If an attempt
  // dies in that gap, its unclaimed lease proves no workload ever started;
  // cancel it and settle the fenced grant before creating the next attempt.
  // Claimed attempts need a Runner stop/recovery acknowledgement instead.
  let priorSandbox = false;
  if (portable.oldRunId && portable.oldLeaseId) {
    priorSandbox = await platformPorts().platformPlacement.hasAttempt(
      db,
      portable.oldRunId,
      portable.oldLeaseId,
    );
    const safeToRetry = priorSandbox
      ? await runResourcesReleased(db, portable.oldRunId, portable.oldLeaseId)
      : (await settleNeverClaimedRunState(db, { runId: portable.oldRunId, leaseId: portable.oldLeaseId })).safeToRetry &&
        (!productionSandbox || await runResourcesReleased(db, portable.oldRunId, portable.oldLeaseId));
    if (!safeToRetry) {
      return {
        ok: false,
        error: "portable_recovery_pending",
        status: 409,
      };
    }
  }

  let report: PortableBundleVerificationReport;
  try {
    const parsed = portableBundleVerificationReportSchema.safeParse(
      JSON.parse(portable.validatorReportJson ?? "null"),
    );
    if (!parsed.success) {
      return {
        ok: false,
        error: "portable_bundle_report_invalid",
        status: 409,
      };
    }
    report = parsed.data;
  } catch {
    return {
      ok: false,
      error: "portable_bundle_report_invalid",
      status: 409,
    };
  }
  const route = report.routes.find(
    (candidate) => candidate.derivation_ref === portable.selectedDerivationRef,
  );
  if (!route || route.realization === "static_web" || !report.workspace) {
    return {
      ok: false,
      error: "portable_derivation_not_hostable",
      status: 409,
    };
  }

  let bindingValues: Record<string, string> | undefined;
  if (portable.bindingConfigEncrypted) {
    try {
      bindingValues = await openPortableBindingConfig(
        env,
        portable.bindingConfigEncrypted,
        {
          instanceId: portable.instanceId,
          parentRoot: report.root_contract_ref,
        },
      );
    } catch {
      return {
        ok: false,
        error: "portable_binding_config_invalid",
        status: 409,
      };
    }
  }

  const launchPortable = deps.launchPortable ?? launchPortableRoute;
  let parsedPlacement: ReturnType<typeof portablePlacementSchema.safeParse>;
  try {
    parsedPlacement = portablePlacementSchema.safeParse(
      JSON.parse(portable.placementJson),
    );
  } catch {
    return {
      ok: false,
      error: "portable_placement_invalid",
      status: 409,
    };
  }
  if (!parsedPlacement.success) {
    return {
      ok: false,
      error: "portable_placement_invalid",
      status: 409,
    };
  }
  const trialPlacementRefusal = await platformPorts().anonymousTrial.launchPlacementRefusal(
    env,
    await platformPorts().anonymousTrial.isTrialRow(portable),
    parsedPlacement.data,
  );
  if (trialPlacementRefusal) {
    return { ok: false, error: trialPlacementRefusal, status: 409 };
  }
  const trialWake = await platformPorts().anonymousTrial.wakeFields(db, portable);
  const wakePolicy = await platformPorts().platformPlacement.wakePolicy(
    env,
    portable,
    priorSandbox,
  );
  const launched = await launchPortable(db, env, analytics, {
    route,
    report,
    instance: {
      instance_id: portable.instanceId,
      compute_id: portable.computeId,
      schema_id: portable.schemaId,
    },
    ownerUserId: input.userId,
    bindingValues,
    acceptedSessionSurfaces: input.acceptedSessionSurfaces,
    placement: parsedPlacement.data,
    ...(wakePolicy
      ? { platformWake: { importId: portable.importId, oldRunId: portable.oldRunId, oldLeaseId: portable.oldLeaseId,
          hostSlug: portable.hostSlug, ...wakePolicy } }
      : {}),
    ...trialWake,
    provisionRequestKey: `import:${portable.importId}:${portable.oldLeaseId ?? "initial"}`,
  });
  if (
    !launched.ok ||
    (await platformPorts().platformPlacement.ownsWakeResult(launched))
  )
    return launched;

  const verificationJobId = `pav_${ulid()}`;
  const now = new Date().toISOString();
  const attemptDeadline = new Date(
    Date.parse(now) + PORTABLE_ATTEMPT_DEADLINE_MS,
  ).toISOString();
  try {
    const [importWrite] = await env.DB.batch([
      env.DB.prepare(
        `UPDATE portable_application_imports
            SET run_id = ?2, lease_id = ?3,
                workspace_materialization_ref = ?4,
                verification_status = 'pending',
                verification_receipt_json = NULL, verified_at = NULL,
                verification_failure_kind = NULL,
                attempt_deadline_at = ?8,
                updated_at = ?5
          WHERE id = ?1
            AND (
              verification_status = 'verified'
              OR (verification_status = 'failed'
                  AND verification_failure_kind = 'interrupted')
            )
            AND COALESCE(run_id, '') = COALESCE(?6, '')
            AND COALESCE(lease_id, '') = COALESCE(?7, '')`,
      ).bind(
        portable.importId,
        launched.run_id,
        launched.lease_id,
        report.workspace.artifact_digest,
        now,
        portable.oldRunId,
        portable.oldLeaseId,
        attemptDeadline,
      ),
      // The new attempt supersedes any still-active job a previous attempt
      // left queued or claimed: it must never act on the new run.
      env.DB.prepare(
        `UPDATE portable_application_verification_jobs
            SET status = 'failed', completed_at = ?2, updated_at = ?2
          WHERE import_id = ?1 AND status IN ('queued', 'claimed')`,
      ).bind(portable.importId, now),
      env.DB.prepare(
        `INSERT INTO portable_application_verification_jobs
           (id, import_id, status, run_id, lease_id, deadline_at,
            created_at, updated_at)
         VALUES (?1, ?2, 'queued', ?4, ?5, ?6, ?3, ?3)`,
      ).bind(
        verificationJobId,
        portable.importId,
        now,
        launched.run_id,
        launched.lease_id,
        attemptDeadline,
      ),
    ]);
    if ((importWrite.meta?.changes ?? 0) === 0) {
      // A concurrent wake won the attempt CAS after this Run was dispatched:
      // stop this attempt's lease rather than leak a second workload.
      await env.DB.prepare(
        `UPDATE runner_leases
            SET stop_requested_at = ?2, updated_at = ?2
          WHERE id = ?1 AND status NOT IN ('failed', 'stopped')`,
      )
        .bind(launched.lease_id, now)
        .run();
      return {
        ok: false,
        error: "portable_wake_commit_failed",
        status: 409,
      };
    }
  } catch (error) {
    await env.DB.prepare(
      `UPDATE runner_leases
          SET stop_requested_at = ?2, updated_at = ?2
        WHERE id = ?1 AND status NOT IN ('failed', 'stopped')`,
    )
      .bind(launched.lease_id, now)
      .run();
    return {
      ok: false,
      error: "portable_wake_commit_failed",
      detail: error,
      status: 409,
    };
  }
  return launched;
}
