import { ociUserSchema, type OciUser } from "./oci_user";
/**
 * `RuntimeLaunchSpecV2` — an OCI service group.
 *
 * The canonical definition is Rust (`ato` `lib/ipc/src/runtime_launch_v2.rs`);
 * this is the producing half, pinned to it by the same golden fixture
 * (`src/tests/fixtures/runtime-launch-spec-v2/`). v2 rides the existing
 * `runtime_launch` lease kind and is told apart only by `protocol`; the v1
 * type, bytes and digest are untouched.
 *
 * Everything a v1 spec states once that differs per service — image, argv,
 * environment, secrets, state, endpoints, readiness — lives in each service.
 */

import { canonicalJson } from "../execution_contract_v1";
import {
  OCI_SERVICE_GROUP_MAX_PORTS,
  OCI_SERVICE_GROUP_MAX_SERVICES,
  RUNTIME_LAUNCH_SPEC_MIN_SERVICES,
  groupTotals,
  isServiceName,
  validComponentInputIds,
} from "./oci_service_group";
import {
  isContentAddressedDigest,
  validMountTarget,
  type LaunchContextV1,
  type LaunchWorkspaceV1,
  type LifecycleV1,
  type PublicEnvV1,
  type RuntimeLaunchSpecErrorCode,
  type SecretGrantV1,
  type StateAttachmentV1,
} from "./spec_v1";

export const RUNTIME_LAUNCH_SPEC_V2_PROTOCOL = "ato.runtime-launch-spec.v2";

export type RuntimeLaunchSpecV2ErrorCode =
  | RuntimeLaunchSpecErrorCode
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_SERVICE_GROUP";

export type EndpointExposureV2 = "surface" | "internal";

export interface ServiceEndpointV2 {
  name: string;
  /** `http` for the Surface, `tcp` for an internal Endpoint. */
  protocol: "http" | "tcp";
  guest_port: number;
  exposure: EndpointExposureV2;
}

export type ServiceReadinessV2 =
  | { kind: "http"; endpoint_name: string; path: string; timeout_ms: number }
  | { kind: "tcp"; endpoint_name: string; timeout_ms: number };

export interface OciResourceLimitsV2 {
  memory_bytes: number;
  cpu_limit_millis: number;
  pids_limit: number;
}

export interface OciServiceV2 {
  name: string;
  image_digest_ref: string;
  image_reference: string;
  entrypoint?: string;
  user?: OciUser;
  argv: string[];
  working_dir: string;
  workspace_mount_path: string;
  resource_limits: OciResourceLimitsV2;
  public_env: PublicEnvV1[];
  /** Secrets for THIS service only. */
  secret_grants: SecretGrantV1[];
  /** Keys of `state_attachments` mounted into THIS service only. */
  state_keys: string[];
  input_ids?: string[];
  endpoints: ServiceEndpointV2[];
  readiness: ServiceReadinessV2;
}

export interface OciServiceGroupV2 {
  kind: "oci_service_group";
  platform: "linux/amd64" | "linux/arm64";
  services: OciServiceV2[];
  total_limits: OciResourceLimitsV2;
}

export interface RuntimeLaunchSpecV2 {
  protocol: typeof RUNTIME_LAUNCH_SPEC_V2_PROTOCOL;
  context: LaunchContextV1;
  /** `cwd_relative` is always empty: each service names its working dir. */
  workspace: LaunchWorkspaceV1;
  realization: OciServiceGroupV2;
  state_attachments: StateAttachmentV1[];
  lifecycle: LifecycleV1;
}

export type V2Result<T> =
  | { ok: true; value: T }
  | { ok: false; code: RuntimeLaunchSpecV2ErrorCode; detail?: string };

/** Absolute, normalized, non-root, and safe in Docker's `--mount` syntax. */
function isGuestPath(path: string): boolean {
  return (
    path.startsWith("/") &&
    path !== "/" &&
    !/[\0\\,]/.test(path) &&
    path
      .split("/")
      .slice(1)
      .every((segment) => segment && segment !== "." && segment !== "..")
  );
}

function overlapsComponentData(path: string): boolean {
  return (
    path === "/.ato-data" ||
    path.startsWith("/.ato-data/") ||
    "/.ato-data".startsWith(`${path}/`)
  );
}

/**
 * Every invariant the Runner re-checks on admission, in the same order and
 * with the same codes as the Rust `RuntimeLaunchSpecV2::validate`.
 */
export function validateRuntimeLaunchSpecV2(
  spec: RuntimeLaunchSpecV2,
): V2Result<RuntimeLaunchSpecV2> {
  const fail = (
    code: RuntimeLaunchSpecV2ErrorCode,
    detail?: string,
  ): V2Result<RuntimeLaunchSpecV2> => ({ ok: false, code, detail });
  const group = "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_SERVICE_GROUP" as const;

  if (spec.protocol !== RUNTIME_LAUNCH_SPEC_V2_PROTOCOL) {
    return fail(
      "ATO_ERR_RUNTIME_LAUNCH_SPEC_UNSUPPORTED_VERSION",
      spec.protocol,
    );
  }
  for (const [field, value] of [
    ["context.run_id", spec.context.run_id],
    ["context.compute_id", spec.context.compute_id],
    ["context.compute_schema_id", spec.context.compute_schema_id],
    ["context.compute_instance_id", spec.context.compute_instance_id],
    ["workspace.materialization_ref", spec.workspace.materialization_ref],
  ] as const) {
    if (!value)
      return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_EMPTY_IDENTITY", field);
  }
  if (spec.workspace.cwd_relative !== "") {
    return fail(
      "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_CWD",
      spec.workspace.cwd_relative,
    );
  }
  const realization = spec.realization;
  if (
    realization.kind !== "oci_service_group" ||
    !["linux/amd64", "linux/arm64"].includes(realization.platform)
  ) {
    return fail(
      "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_IMAGE_DIGEST",
      realization.platform,
    );
  }
  if (
    realization.services.length < RUNTIME_LAUNCH_SPEC_MIN_SERVICES ||
    realization.services.length > OCI_SERVICE_GROUP_MAX_SERVICES
  ) {
    return fail(group, "realization.services");
  }

  const stateByKey = new Map<string, StateAttachmentV1>();
  for (const attachment of spec.state_attachments) {
    if (!validMountTarget(attachment.mount_target)) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_MOUNT_TARGET",
        attachment.mount_target,
      );
    }
    if (!attachment.state_key || stateByKey.has(attachment.state_key)) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_STATE_KEY_CONFLICT",
        attachment.state_key,
      );
    }
    stateByKey.set(attachment.state_key, attachment);
  }

  const names = new Set<string>();
  const secretNames = new Set<string>();
  const endpointNames = new Set<string>();
  const stateReaders = new Map<string, number>();
  let surfaces = 0;
  let endpointCount = 0;
  for (const service of realization.services) {
    const field = (suffix: string) =>
      `realization.services[${service.name}].${suffix}`;
    if (!isServiceName(service.name) || names.has(service.name)) {
      return fail(group, field("name"));
    }
    names.add(service.name);
    if (!isContentAddressedDigest(service.image_digest_ref)) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_IMAGE_DIGEST",
        service.image_digest_ref,
      );
    }
    if (
      !service.image_reference.endsWith(`@${service.image_digest_ref}`) ||
      service.image_reference.startsWith("@")
    ) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_IMAGE_DIGEST",
        service.image_reference,
      );
    }
    if (
      !service.argv.length ||
      !service.argv[0] ||
      service.argv.some((value) => value.includes("\0"))
    ) {
      return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_EMPTY_ARGV");
    }
    if (
      service.user !== undefined &&
      !ociUserSchema.safeParse(service.user).success
    )
      return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD", field("user"));
    if (service.entrypoint !== undefined && !isGuestPath(service.entrypoint)) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD",
        field("entrypoint"),
      );
    }
    for (const [name, value] of [
      ["working_dir", service.working_dir],
      ["workspace_mount_path", service.workspace_mount_path],
    ] as const) {
      if (!isGuestPath(value)) {
        return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD", field(name));
      }
    }

    const envNames = new Set<string>();
    for (const env of service.public_env) {
      if (
        !env.name ||
        /[=\0]/.test(env.name) ||
        env.value.includes("\0") ||
        envNames.has(env.name)
      ) {
        return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_ENV_CONFLICT", env.name);
      }
      envNames.add(env.name);
    }
    for (const grant of service.secret_grants) {
      if (
        !grant.name ||
        /[=\0]/.test(grant.name) ||
        envNames.has(grant.name) ||
        secretNames.has(grant.name)
      ) {
        return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_ENV_CONFLICT", grant.name);
      }
      envNames.add(grant.name);
      secretNames.add(grant.name);
      if (!grant.grant_ref) {
        return fail(
          "ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD",
          field(`secret_grants[${grant.name}].grant_ref`),
        );
      }
    }

    if (service.input_ids !== undefined) {
      if (overlapsComponentData(service.workspace_mount_path))
        return fail(
          "ATO_ERR_RUNTIME_LAUNCH_SPEC_MOUNT_CONFLICT",
          field("workspace_mount_path"),
        );
      if (!validComponentInputIds(service.input_ids))
        return fail(group, field("input_ids"));
      const inputEnvironments = service.input_ids.map((id) =>
        id === "assets"
          ? "ATO_INPUT_ASSETS_DIR"
          : `ATO_INPUT_PATH_${id.replace(/[^a-z0-9]/g, "_").toUpperCase()}`,
      );
      if (
        inputEnvironments.some((name) => envNames.has(name)) ||
        envNames.has("ATO_OUTPUT_DIR")
      )
        return fail(
          "ATO_ERR_RUNTIME_LAUNCH_SPEC_ENV_CONFLICT",
          field("input_ids"),
        );
    }
    const targets = new Set([service.workspace_mount_path]);
    const seen = new Set<string>();
    for (const key of service.state_keys) {
      const attachment = stateByKey.get(key);
      if (!attachment || seen.has(key)) {
        return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_STATE_KEY_CONFLICT", key);
      }
      seen.add(key);
      if (
        service.input_ids !== undefined &&
        overlapsComponentData(attachment.mount_target)
      )
        return fail(
          "ATO_ERR_RUNTIME_LAUNCH_SPEC_MOUNT_CONFLICT",
          field("state_keys"),
        );
      if (targets.has(attachment.mount_target)) {
        return fail(
          "ATO_ERR_RUNTIME_LAUNCH_SPEC_MOUNT_CONFLICT",
          attachment.mount_target,
        );
      }
      targets.add(attachment.mount_target);
      stateReaders.set(key, (stateReaders.get(key) ?? 0) + 1);
    }

    if (!service.endpoints.length) return fail(group, field("endpoints"));
    const guestPorts = new Set<number>();
    for (const endpoint of service.endpoints) {
      endpointCount += 1;
      if (!endpoint.name || endpointNames.has(endpoint.name)) {
        return fail(
          "ATO_ERR_RUNTIME_LAUNCH_SPEC_ENDPOINT_CONFLICT",
          endpoint.name,
        );
      }
      endpointNames.add(endpoint.name);
      const expectedProtocol = endpoint.exposure === "surface" ? "http" : "tcp";
      if (endpoint.exposure === "surface") surfaces += 1;
      if (
        !Number.isInteger(endpoint.guest_port) ||
        endpoint.guest_port < 1 ||
        endpoint.guest_port > 65535 ||
        guestPorts.has(endpoint.guest_port) ||
        endpoint.protocol !== expectedProtocol
      ) {
        return fail(
          "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_ENDPOINT",
          endpoint.name,
        );
      }
      guestPorts.add(endpoint.guest_port);
    }
    const readinessEndpoint = service.endpoints.find(
      (endpoint) => endpoint.name === service.readiness.endpoint_name,
    );
    const readinessMatches =
      readinessEndpoint !== undefined &&
      (service.readiness.kind === "tcp" ||
        (readinessEndpoint.protocol === "http" &&
          service.readiness.path.startsWith("/")));
    if (!readinessMatches) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_READINESS",
        service.readiness.endpoint_name,
      );
    }
    if (!(service.readiness.timeout_ms > 0)) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_LIFECYCLE",
        field("readiness.timeout_ms"),
      );
    }
  }
  if (surfaces !== 1 || endpointCount > OCI_SERVICE_GROUP_MAX_PORTS) {
    return fail(group, "realization.services[].endpoints");
  }
  for (const key of stateByKey.keys()) {
    if (stateReaders.get(key) !== 1) {
      return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_STATE_KEY_CONFLICT", key);
    }
  }
  const totals = groupTotals(
    realization.services.map((service) => service.resource_limits),
  );
  if (!totals) return fail(group, "realization.services[].resource_limits");
  const stated = realization.total_limits;
  if (
    totals.memory_bytes !== stated.memory_bytes ||
    totals.cpu_limit_millis !== stated.cpu_limit_millis ||
    totals.pids_limit !== stated.pids_limit
  ) {
    return fail(group, "realization.total_limits");
  }
  if (!(spec.lifecycle.graceful_shutdown_ms > 0)) {
    return fail(
      "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_LIFECYCLE",
      "lifecycle.graceful_shutdown_ms",
    );
  }
  if (
    spec.lifecycle.force_kill_after_ms <= spec.lifecycle.graceful_shutdown_ms
  ) {
    return fail(
      "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_LIFECYCLE",
      "lifecycle.force_kill_after_ms",
    );
  }
  return { ok: true, value: spec };
}

export function canonicalRuntimeLaunchSpecV2(
  spec: RuntimeLaunchSpecV2,
): V2Result<string> {
  const validated = validateRuntimeLaunchSpecV2(spec);
  if (!validated.ok) return validated;
  return { ok: true, value: canonicalJson(spec) };
}

export async function runtimeLaunchSpecDigestV2(
  spec: RuntimeLaunchSpecV2,
): Promise<V2Result<string>> {
  const canonical = canonicalRuntimeLaunchSpecV2(spec);
  if (!canonical.ok) return canonical;
  const bytes = new TextEncoder().encode(canonical.value);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return {
    ok: true,
    value: `sha256:${Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join("")}`,
  };
}
