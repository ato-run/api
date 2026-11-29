import { consistentComponentInputProjection } from "./oci_service_group";
import { nativeLaunchDeclarationSchema } from "./native_surface";
import { declaredOciUser, validRouteOciUsers } from "./oci_user";
/**
 * Projects a ComputeSchema, ComputeInstance, its bindings and its state onto a
 * `RuntimeLaunchSpecV1`.
 *
 * A pure function on purpose: no database, no clock, no network. Everything it
 * needs is resolved by the caller, so the projection can be tested exhaustively
 * and a spec can be recomputed identically for the same inputs — which is what
 * makes its digest meaningful on a Run receipt.
 *
 * P1 stops here. Nothing dispatches this yet.
 */

import {
  RUNTIME_LAUNCH_SPEC_V1_PROTOCOL,
  validateRuntimeLaunchSpecV1,
  type EndpointV1,
  type LaunchRealizationV1,
  type PublicEnvV1,
  type ReadinessV1,
  type RuntimeLaunchSpecV1,
  type SecretGrantV1,
  type SpecResult,
  type StateAttachmentV1,
} from "./spec_v1";
import {
  RUNTIME_LAUNCH_SPEC_V2_PROTOCOL,
  validateRuntimeLaunchSpecV2,
  type OciServiceGroupV2,
  type OciServiceV2,
  type RuntimeLaunchSpecV2,
  type V2Result,
} from "./spec_v2";

/** The validator-reported fields of one single-process or single-container route. */
export interface PortableRouteProjection {
  realization: string;
  derivation_ref?: string;
  native_surface?: Record<string, unknown>;
  native_ports?: Record<string, unknown>[];
  runtimes: Record<string, string>;
  argv: string[];
  startup?: import("../process_startup").ProcessStartup;
}

/** Preparation probes the declared D signal; no Contract observation is retried here. */
export function portableRouteReadiness(
  route: {
    realization?: string;
    port: string;
    startup?: import("../process_startup").ProcessStartup;
  },
  surfacePath: string,
): ReadinessV1 {
  if (route.realization === "native_oci_container")
    return { kind: "process", timeout_ms: DEFAULT_READINESS_TIMEOUT_MS };
  return {
    kind: "http",
    endpoint_name: route.port,
    path: route.startup?.path ?? surfacePath,
    timeout_ms: route.startup?.timeout_ms ?? DEFAULT_READINESS_TIMEOUT_MS,
    // A startup that states a status or a body condition is projected exactly,
    // so the Runner waits for it instead of treating the first 2xx as ready.
    // Absent fields keep every existing spec's canonical bytes unchanged.
    ...(route.startup?.expect_status !== undefined
      ? { expect_status: route.startup.expect_status }
      : {}),
    ...(route.startup?.json !== undefined
      ? { json: route.startup.json }
      : {}),
    ...(route.startup?.max_body_bytes !== undefined
      ? { max_body_bytes: route.startup.max_body_bytes }
      : {}),
  };
}

/**
 * The v1 launch realization of one validated single-process or
 * single-container route. Optional OCI runtime facts are projected only when
 * the route declares them, so existing Derivations keep their `/app` workspace
 * target and working directory.
 */
export function portableRouteRealization(
  route: PortableRouteProjection,
): LaunchRealizationV1 {
  const isNative = route.realization === "native_oci_container";
  if (
    isNative !== (route.native_surface !== undefined) ||
    (!isNative && route.native_ports !== undefined)
  )
    throw new Error("portable native route/declaration mismatch");
  const native = isNative
    ? nativeLaunchDeclarationSchema.parse({
        derivation_ref: route.derivation_ref,
        adapter: route.native_surface,
        ...(route.native_ports === undefined
          ? {}
          : { ports: route.native_ports }),
      })
    : undefined;
  if (route.realization === "process") {
    return {
      kind: "process" as const,
      argv: route.argv,
      ...(route.startup?.abi ? { required_abi: route.startup.abi } : {}),
      ...(route.runtimes.python
        ? {
            executable: {
              name: "python",
              version: route.runtimes.python,
            },
          }
        : {}),
    };
  }
  const image = route.runtimes["oci.image"] ?? "";
  const imageDigestRef = image.split("@").at(-1) ?? "";
  return {
    kind: "oci" as const,
    ...(native ? { native_surface: native } : {}),
    image_digest_ref: imageDigestRef,
    image_reference: image,
    platform: route.runtimes["oci.platform"],
    resource_limits: {
      memory_bytes: Number(route.runtimes["oci.memory_bytes"]),
      cpu_limit_millis: Number(route.runtimes["oci.cpu_limit_millis"]),
      pids_limit: Number(route.runtimes["oci.pids_limit"]),
    },
    ...(route.runtimes["oci.user"] !== undefined
      ? { user: declaredOciUser(route.runtimes) }
      : {}),
    ...(route.runtimes["oci.entrypoint"]
      ? { entrypoint: route.runtimes["oci.entrypoint"] }
      : {}),
    ...(route.runtimes["oci.workspace_mount"]
      ? { workspace_mount_path: route.runtimes["oci.workspace_mount"] }
      : {}),
    argv: route.argv,
    working_dir: route.runtimes["oci.working_dir"] ?? "/app",
  };
}

/** Beyond this a workload is treated as failed to start, not slow. */
const DEFAULT_READINESS_TIMEOUT_MS = 60_000;
/** A workload that ignores its signal must not hold a Runner slot open. */
const DEFAULT_GRACEFUL_SHUTDOWN_MS = 10_000;
const DEFAULT_FORCE_KILL_AFTER_MS = 15_000;

export interface LaunchProjectionInput {
  runId: string;
  computeId: string;
  computeSchemaId: string;
  computeInstanceId: string;
  /** Content reference of the schema's materialization. */
  materializationRef: string;
  /** Workspace-relative; `""` is the workspace root. */
  cwdRelative?: string;
  realization: LaunchRealizationV1;
  publicEnv?: PublicEnvV1[];
  /** References only — a value here would be a wire-level regression. */
  secretGrants?: SecretGrantV1[];
  stateAttachments?: StateAttachmentV1[];
  endpoints?: EndpointV1[];
  readiness: ReadinessV1;
  gracefulShutdownMs?: number;
  forceKillAfterMs?: number;
}

/**
 * Builds and validates a spec. Validation runs here so an invalid projection
 * is a typed refusal at the control plane rather than a Runner-side rejection
 * after a lease has already been taken.
 */
export function buildRuntimeLaunchSpecV1(
  input: LaunchProjectionInput,
): SpecResult<RuntimeLaunchSpecV1> {
  const spec: RuntimeLaunchSpecV1 = {
    protocol: RUNTIME_LAUNCH_SPEC_V1_PROTOCOL,
    context: {
      run_id: input.runId,
      compute_id: input.computeId,
      compute_schema_id: input.computeSchemaId,
      compute_instance_id: input.computeInstanceId,
    },
    workspace: {
      materialization_ref: input.materializationRef,
      cwd_relative: input.cwdRelative ?? "",
    },
    realization: input.realization,
    public_env: input.publicEnv ?? [],
    secret_grants: input.secretGrants ?? [],
    state_attachments: input.stateAttachments ?? [],
    endpoints: input.endpoints ?? [],
    readiness: input.readiness,
    lifecycle: {
      graceful_shutdown_ms:
        input.gracefulShutdownMs ?? DEFAULT_GRACEFUL_SHUTDOWN_MS,
      force_kill_after_ms:
        input.forceKillAfterMs ?? DEFAULT_FORCE_KILL_AFTER_MS,
    },
  };
  return validateRuntimeLaunchSpecV1(spec);
}

/** One service of a validator-reported OCI service group. */
export interface ServiceGroupProjectionService {
  name: string;
  runtimes: Record<string, string>;
  argv: string[];
  cwd: string;
  env: Record<string, string>;
  ports: { id: string; guest_port: number; exposure: "surface" | "internal" }[];
  state: string[];
  bindings: string[];
  input_ids?: string[];
}

export interface ServiceGroupProjectionInput {
  runId: string;
  computeId: string;
  computeSchemaId: string;
  computeInstanceId: string;
  materializationRef: string;
  platform: string;
  /** Request path the Surface service is probed on for readiness. */
  surfacePath: string;
  services: ServiceGroupProjectionService[];
  stateAttachments: StateAttachmentV1[];
  /**
   * Binding id -> environment name, for the Bindings that have a value for
   * this Run. A service receives a grant only for its own Bindings.
   */
  bindingEnvironments: ReadonlyMap<string, string>;
}

/** The guest working directory of a service: its cwd under its workspace. */
function serviceWorkingDir(workspaceMount: string, cwd: string): string {
  const relative = cwd === "." ? "" : cwd.replace(/^\.\/+/, "");
  return relative ? `${workspaceMount}/${relative}` : workspaceMount;
}

/**
 * Project a validator-reported OCI service group onto a v2 launch spec and
 * validate it, so an invalid projection is refused here rather than by a
 * Runner that has already taken the lease.
 */
export function buildServiceGroupSpecV2(
  input: ServiceGroupProjectionInput,
): V2Result<RuntimeLaunchSpecV2> {
  if (
    !validRouteOciUsers({
      realization: "oci_service_group",
      runtimes: {},
      services: input.services,
    })
  )
    return {
      ok: false,
      code: "ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD",
      detail: "realization.services[].user",
    };
  if (
    input.services.some(
      (service) => !consistentComponentInputProjection(service),
    )
  )
    return {
      ok: false,
      code: "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_SERVICE_GROUP",
      detail: "realization.services[].input_ids_projection",
    };
  const services = input.services.map((service): OciServiceV2 => {
    const image = service.runtimes["oci.image"] ?? "";
    const workspaceMount = service.runtimes["oci.workspace_mount"] ?? "/app";
    const resourceLimits = {
      memory_bytes: Number(service.runtimes["oci.memory_bytes"]),
      cpu_limit_millis: Number(service.runtimes["oci.cpu_limit_millis"]),
      pids_limit: Number(service.runtimes["oci.pids_limit"]),
    };
    const endpoints = service.ports.map((port) => ({
      name: port.id,
      protocol:
        port.exposure === "surface" ? ("http" as const) : ("tcp" as const),
      guest_port: port.guest_port,
      exposure: port.exposure,
    }));
    const surface = endpoints.find(
      (endpoint) => endpoint.exposure === "surface",
    );
    const readinessEndpoint = surface ?? endpoints[0];
    return {
      name: service.name,
      image_digest_ref: image.split("@").at(-1) ?? "",
      image_reference: image,
      ...(service.runtimes["oci.user"] !== undefined
        ? { user: declaredOciUser(service.runtimes) }
        : {}),
      ...(service.runtimes["oci.entrypoint"]
        ? { entrypoint: service.runtimes["oci.entrypoint"] }
        : {}),
      argv: service.argv,
      working_dir:
        service.runtimes["oci.working_dir"] ??
        serviceWorkingDir(workspaceMount, service.cwd),
      workspace_mount_path: workspaceMount,
      resource_limits: resourceLimits,
      public_env: Object.entries(service.env).map(([name, value]) => ({
        name,
        value,
      })),
      secret_grants: service.bindings.flatMap((binding) => {
        const name = input.bindingEnvironments.get(binding);
        return name ? [{ name, grant_ref: `portable-binding:${binding}` }] : [];
      }),
      state_keys: service.state,
      ...(service.input_ids === undefined
        ? {}
        : { input_ids: service.input_ids }),
      endpoints,
      readiness: surface
        ? {
            kind: "http",
            endpoint_name: surface.name,
            path: input.surfacePath,
            timeout_ms: DEFAULT_READINESS_TIMEOUT_MS,
          }
        : {
            kind: "tcp",
            endpoint_name: readinessEndpoint?.name ?? "",
            timeout_ms: DEFAULT_READINESS_TIMEOUT_MS,
          },
    };
  });
  const totals = services.reduce(
    (sum, service) => ({
      memory_bytes: sum.memory_bytes + service.resource_limits.memory_bytes,
      cpu_limit_millis:
        sum.cpu_limit_millis + service.resource_limits.cpu_limit_millis,
      pids_limit: sum.pids_limit + service.resource_limits.pids_limit,
    }),
    { memory_bytes: 0, cpu_limit_millis: 0, pids_limit: 0 },
  );
  return validateRuntimeLaunchSpecV2({
    protocol: RUNTIME_LAUNCH_SPEC_V2_PROTOCOL,
    context: {
      run_id: input.runId,
      compute_id: input.computeId,
      compute_schema_id: input.computeSchemaId,
      compute_instance_id: input.computeInstanceId,
    },
    workspace: {
      materialization_ref: input.materializationRef,
      cwd_relative: "",
    },
    realization: {
      kind: "oci_service_group",
      platform: input.platform as OciServiceGroupV2["platform"],
      services,
      total_limits: totals,
    },
    state_attachments: input.stateAttachments,
    lifecycle: {
      graceful_shutdown_ms: DEFAULT_GRACEFUL_SHUTDOWN_MS,
      force_kill_after_ms: DEFAULT_FORCE_KILL_AFTER_MS,
    },
  });
}

/**
 * The P3/P5 acceptance shape: a FastAPI app on SQLite, with its database on
 * attached durable state rather than inside the workspace — the workspace is
 * rebuilt from the schema on every Run and would take the data with it.
 *
 * Both realizations are produced from ONE description, so Process and OCI
 * cannot drift into different ideas of the same App.
 */
export function fastapiSqliteProjection(input: {
  runId: string;
  computeId: string;
  computeSchemaId: string;
  computeInstanceId: string;
  materializationRef: string;
  cwdRelative?: string;
  stateRevisionRef: string | null;
  /** Non-secret monotonic writer generation from P2. */
  writerFence?: number;
  secretGrantRef?: string;
  realization: LaunchRealizationV1;
}): SpecResult<RuntimeLaunchSpecV1> {
  return buildRuntimeLaunchSpecV1({
    ...input,
    publicEnv: [
      { name: "APP_DB_PATH", value: "/data/app.sqlite" },
      ...(input.realization.kind === "process"
        ? [{ name: "PORT", value: "8000" }]
        : []),
    ],
    secretGrants: input.secretGrantRef
      ? [{ name: "APP_SECRET_KEY", grant_ref: input.secretGrantRef }]
      : [],
    stateAttachments: [
      {
        state_key: "app_data",
        revision_ref: input.stateRevisionRef,
        mount_target: "/data",
        access: "read_write",
        ...(input.writerFence === undefined
          ? {}
          : { writer_fence: input.writerFence }),
      },
    ],
    endpoints: [
      {
        name: "http",
        protocol: "http",
        guest_port: 8000,
        allocation: "automatic",
      },
    ],
    readiness: {
      kind: "http",
      endpoint_name: "http",
      path: "/health",
      timeout_ms: DEFAULT_READINESS_TIMEOUT_MS,
    },
  });
}
