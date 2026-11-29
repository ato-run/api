import {
  nativeLaunchDeclarationSchema,
  type NativeLaunchDeclaration,
} from "./native_surface";
import { ociUserSchema, type OciUser } from "./oci_user";
import { processAbiSchema } from "../process_startup";
/**
 * `RuntimeLaunchSpecV1` — the launch contract between this control plane and a
 * Runner executor.
 *
 * The canonical definition is Rust (`ato` `lib/ipc/src/runtime_launch.rs`).
 * This module is the producing half; the two are pinned to each other by the
 * SAME golden fixtures, not by two hand-maintained descriptions of the same
 * shape. `src/tests/fixtures/runtime-launch-spec-v1/` is copied from the Rust
 * crate, and the cross-language test asserts this factory reproduces those
 * bytes exactly.
 *
 * What may cross the wire is references, never values: a `grant_ref` instead
 * of a secret, a `revision_ref` and a guest `mount_target` instead of a
 * working-copy path, a guest port and an allocation policy instead of a host
 * port. Those omissions are what make the spec safe to digest and persist on a
 * Run receipt.
 */

import { canonicalJson } from "../execution_contract_v1";

export const RUNTIME_LAUNCH_SPEC_V1_PROTOCOL = "ato.runtime-launch-spec.v1";

/**
 * `runner_leases.command_json` envelope kind. It rides in the EXISTING
 * dispatch envelope beside `run_capsule` and the activity executor kinds —
 * there is no second wire protocol.
 */
export const RUNTIME_LAUNCH_SPEC_LEASE_KIND = "runtime_launch_spec_v1";

export type RuntimeLaunchSpecErrorCode =
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_UNSUPPORTED_VERSION"
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_EMPTY_ARGV"
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_CWD"
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_ENV_CONFLICT"
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_MOUNT_CONFLICT"
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_STATE_KEY_CONFLICT"
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_MOUNT_TARGET"
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_READINESS"
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD"
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_ENDPOINT_CONFLICT"
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_EMPTY_IDENTITY"
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_IMAGE_DIGEST"
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_ENDPOINT"
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_LIFECYCLE";

export interface LaunchContextV1 {
  run_id: string;
  compute_id: string;
  compute_schema_id: string;
  compute_instance_id: string;
}

export interface LaunchWorkspaceV1 {
  materialization_ref: string;
  cwd_relative: string;
}

export type LaunchRealizationV1 =
  | {
      kind: "process";
      argv: string[];
      executable?: { name: string; version: string };
      required_abi?: import("../process_startup").ProcessAbi;
    }
  | {
      kind: "oci";
      native_surface?: NativeLaunchDeclaration;
      /**
       * A content-addressed digest, `sha256:<64 hex>`. A mutable tag
       * (`python:latest`) cannot establish identity: the same spec would
       * launch different code on different days while its digest claimed
       * reproducibility.
       */
      image_digest_ref: string;
      image_reference?: string;
      platform?: string;
      resource_limits?: {
        memory_bytes: number;
        cpu_limit_millis: number;
        pids_limit: number;
      };
      /** Absolute executable path inside the verified image. */
      entrypoint?: string;
      user?: OciUser;
      argv?: string[];
      working_dir?: string;
      /** Read-only target for the materialized Capsule workspace. */
      workspace_mount_path?: string;
    };

export interface PublicEnvV1 {
  name: string;
  value: string;
}

/** No `value` field, ever. See the module comment. */
export interface SecretGrantV1 {
  name: string;
  grant_ref: string;
}

export type StateAccessV1 = "read_only" | "read_write";

/**
 * A Runner-local persistent volume behind a state slot (#1571).
 *
 * Present only for a volume-backed attachment; absence keeps every existing
 * revision-backed spec's canonical bytes (and digest) exactly what they were.
 * Only a Runner advertising `runtime_feature=runner_volume_single_oci_v1` may
 * receive one.
 */
export interface RunnerVolumeBackingV1 {
  kind: "runner_volume";
  volume_ref: string;
  capacity_bytes: number;
  /** Seed for a volume that does not exist yet. Always present (null when it
   *  does) so Rust and TypeScript canonicalise the same bytes. */
  initialize_from_revision_ref: string | null;
}

export type StateBackingV1 = RunnerVolumeBackingV1;

export interface StateAttachmentV1 {
  state_key: string;
  revision_ref: string | null;
  mount_target: string;
  access: StateAccessV1;
  /**
   * A NON-SECRET monotonic fence identifying the current writer generation.
   *
   * Deliberately not a capability: this spec is persisted and digested onto a
   * Run receipt, so a bearer token here would publish an authorization
   * secret. Authorization is the authenticated Runner plus the assigned Run;
   * this value only lets a stale commit be refused.
   */
  writer_fence?: number;
  /** Omitted for every revision-backed attachment; present only for a
   *  Runner-local volume (#1571). */
  backing?: StateBackingV1;
}

export interface EndpointV1 {
  name: string;
  protocol: string;
  guest_port?: number;
  allocation: "automatic" | "preferred";
  preferred_port?: number;
}

/** A JSON scalar a readiness condition compares against. Mirrors the Rust
 *  `ReadinessJsonScalarV1`; floats are not representable there either. */
export type ReadinessJsonScalarV1 = boolean | number | string;

/**
 * A bounded condition over a JSON readiness response. The canonical definition
 * is Rust (`ReadinessJsonConditionV1`); the same rules are enforced here so the
 * control plane never emits a spec a Runner would refuse.
 */
export interface ReadinessJsonConditionV1 {
  pointer: string;
  gte?: ReadinessJsonScalarV1;
  equals?: ReadinessJsonScalarV1;
}

export type ReadinessV1 =
  | {
      kind: "http";
      endpoint_name: string;
      path: string;
      timeout_ms: number;
      /** The exact status that counts as ready; absent means any 2xx. */
      expect_status?: number;
      json?: ReadinessJsonConditionV1;
      /** Bound on the bytes read to evaluate `json`. */
      max_body_bytes?: number;
    }
  | { kind: "tcp"; endpoint_name: string; timeout_ms: number }
  | { kind: "process"; timeout_ms: number };

export const MAX_READINESS_BODY_BYTES = 1024 * 1024;

export interface LifecycleV1 {
  graceful_shutdown_ms: number;
  force_kill_after_ms: number;
}

export interface RuntimeLaunchSpecV1 {
  protocol: string;
  context: LaunchContextV1;
  workspace: LaunchWorkspaceV1;
  realization: LaunchRealizationV1;
  public_env: PublicEnvV1[];
  secret_grants: SecretGrantV1[];
  state_attachments: StateAttachmentV1[];
  endpoints: EndpointV1[];
  readiness: ReadinessV1;
  lifecycle: LifecycleV1;
}

export type SpecResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: RuntimeLaunchSpecErrorCode; detail?: string };

/** The same rules Rust applies to `ReadinessJsonConditionV1`. */
function validReadinessJsonCondition(
  condition: ReadinessJsonConditionV1,
): boolean {
  const pointerValid =
    condition.pointer.length <= 512 &&
    (condition.pointer === "" ||
      (condition.pointer.startsWith("/") &&
        !/[\x00-\x1f\x7f]/.test(condition.pointer)));
  // Exactly one comparison: two have no defined meaning for a scalar.
  const single = (condition.gte === undefined) !== (condition.equals === undefined);
  const gteValid =
    condition.gte === undefined ||
    (typeof condition.gte === "number" &&
      Number.isInteger(condition.gte) &&
      condition.gte >= 0);
  const equalsValid =
    condition.equals === undefined ||
    typeof condition.equals !== "number" ||
    Number.isInteger(condition.equals);
  return pointerValid && single && gteValid && equalsValid;
}

/** Absolute, or escaping the workspace, is refused — never normalized. A spec
 *  that needed normalizing is one whose author disagreed with the executor. */
function validWorkspaceRelative(cwd: string): boolean {
  if (cwd === "") return true;
  if (cwd.startsWith("/") || cwd.startsWith("\\") || cwd.includes("\0")) {
    return false;
  }
  if (cwd.length >= 2 && cwd[1] === ":") return false;
  return cwd
    .split(/[/\\]/)
    .every((segment) => segment && segment !== "." && segment !== "..");
}

/** A guest path: absolute and normal. Relative would depend on the executor's
 *  cwd, which differs between Process and OCI. */
/** `sha256:<64 lowercase hex>`. */
export function isContentAddressedDigest(reference: string): boolean {
  return /^sha256:[0-9a-f]{64}$/.test(reference);
}

export function validMountTarget(target: string): boolean {
  if (
    !target.startsWith("/") ||
    target.includes("\0") ||
    target.includes("\\")
  ) {
    return false;
  }
  const segments = target.split("/").slice(1);
  if (segments.length === 0) return false;
  return segments.every(
    (segment) => segment && segment !== "." && segment !== "..",
  );
}

/**
 * Every invariant an executor is entitled to assume, checked before the spec
 * leaves this process. The Rust side checks the same list on admission: the
 * control plane must not emit an invalid spec, and the Runner must not trust
 * that it didn't.
 */
export function validateRuntimeLaunchSpecV1(
  spec: RuntimeLaunchSpecV1,
): SpecResult<RuntimeLaunchSpecV1> {
  const fail = (
    code: RuntimeLaunchSpecErrorCode,
    detail?: string,
  ): SpecResult<RuntimeLaunchSpecV1> => ({ ok: false, code, detail });

  if (spec.protocol !== RUNTIME_LAUNCH_SPEC_V1_PROTOCOL) {
    return fail(
      "ATO_ERR_RUNTIME_LAUNCH_SPEC_UNSUPPORTED_VERSION",
      spec.protocol,
    );
  }

  // Everything downstream keys off these. An empty one is not a degraded
  // launch, it is an unattributable one.
  for (const [field, value] of [
    ["context.run_id", spec.context.run_id],
    ["context.compute_id", spec.context.compute_id],
    ["context.compute_schema_id", spec.context.compute_schema_id],
    ["context.compute_instance_id", spec.context.compute_instance_id],
    ["workspace.materialization_ref", spec.workspace.materialization_ref],
  ] as const) {
    if (!value) {
      return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_EMPTY_IDENTITY", field);
    }
  }

  const native = (spec.realization as { native_surface?: unknown })
    .native_surface;
  if (
    native !== undefined &&
    (spec.realization.kind !== "oci" ||
      !nativeLaunchDeclarationSchema.safeParse(native).success)
  )
    return fail(
      "ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD",
      "realization.native_surface",
    );
  if (spec.realization.kind === "process") {
    if (
      spec.realization.required_abi &&
      !processAbiSchema.safeParse(spec.realization.required_abi).success
    ) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD",
        "realization.required_abi",
      );
    }
    if (!spec.realization.argv.length || !spec.realization.argv[0]) {
      return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_EMPTY_ARGV");
    }
    if (
      spec.realization.executable &&
      (!spec.realization.executable.name ||
        !spec.realization.executable.version)
    ) {
      return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_EMPTY_ARGV");
    }
  } else if (spec.realization.kind === "oci") {
    if (!isContentAddressedDigest(spec.realization.image_digest_ref)) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_IMAGE_DIGEST",
        spec.realization.image_digest_ref,
      );
    }
    const argv = spec.realization.argv;
    if (argv && (!argv.length || !argv[0])) {
      return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_EMPTY_ARGV");
    }
    const entrypoint = spec.realization.entrypoint;
    if (
      entrypoint !== undefined &&
      (!entrypoint.startsWith("/") ||
        entrypoint.includes("\0") ||
        entrypoint.includes("\\") ||
        entrypoint.includes(",") ||
        entrypoint
          .split("/")
          .slice(1)
          .some((segment) => !segment || segment === "." || segment === ".."))
    ) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD",
        "realization.entrypoint",
      );
    }
    if (
      spec.realization.user !== undefined &&
      !ociUserSchema.safeParse(spec.realization.user).success
    )
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD",
        "realization.user",
      );
    const workspaceMountPath = spec.realization.workspace_mount_path;
    if (
      workspaceMountPath !== undefined &&
      (!validMountTarget(workspaceMountPath) ||
        workspaceMountPath.includes(","))
    ) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD",
        "realization.workspace_mount_path",
      );
    }
    if (
      spec.realization.image_reference &&
      (!spec.realization.image_reference.endsWith(
        `@${spec.realization.image_digest_ref}`,
      ) ||
        spec.realization.image_reference.startsWith("@"))
    ) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_IMAGE_DIGEST",
        spec.realization.image_reference,
      );
    }
    if (
      spec.realization.platform &&
      !["linux/amd64", "linux/arm64"].includes(spec.realization.platform)
    ) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_IMAGE_DIGEST",
        spec.realization.platform,
      );
    }
    const limits = spec.realization.resource_limits;
    if (
      limits &&
      (!Number.isSafeInteger(limits.memory_bytes) ||
        limits.memory_bytes <= 0 ||
        !Number.isSafeInteger(limits.cpu_limit_millis) ||
        limits.cpu_limit_millis <= 0 ||
        !Number.isSafeInteger(limits.pids_limit) ||
        limits.pids_limit <= 0)
    ) {
      return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_LIFECYCLE");
    }
  } else {
    return fail(
      "ATO_ERR_RUNTIME_LAUNCH_SPEC_UNSUPPORTED_VERSION",
      "realization",
    );
  }

  if (!validWorkspaceRelative(spec.workspace.cwd_relative)) {
    return fail(
      "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_CWD",
      spec.workspace.cwd_relative,
    );
  }

  // Public and secret share ONE namespace: a name in both resolves to
  // whichever the executor applied last, which is how a secret gets silently
  // replaced by a public value.
  const names = new Set<string>();
  for (const entry of spec.public_env) {
    if (!entry.name || names.has(entry.name)) {
      return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_ENV_CONFLICT", entry.name);
    }
    names.add(entry.name);
  }
  for (const grant of spec.secret_grants) {
    if (!grant.name || names.has(grant.name)) {
      return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_ENV_CONFLICT", grant.name);
    }
    names.add(grant.name);
    if (!grant.grant_ref) {
      return fail("ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD", grant.name);
    }
    if ("value" in (grant as unknown as Record<string, unknown>)) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD",
        `secret_grants[${grant.name}].value`,
      );
    }
  }

  const stateKeys = new Set<string>();
  const targets = new Set<string>();
  for (const attachment of spec.state_attachments) {
    if (!attachment.state_key || stateKeys.has(attachment.state_key)) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_STATE_KEY_CONFLICT",
        attachment.state_key,
      );
    }
    stateKeys.add(attachment.state_key);
    if (!validMountTarget(attachment.mount_target)) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_MOUNT_TARGET",
        attachment.mount_target,
      );
    }
    if (targets.has(attachment.mount_target)) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_MOUNT_CONFLICT",
        attachment.mount_target,
      );
    }
    targets.add(attachment.mount_target);
  }

  const endpoints = new Map<string, EndpointV1>();
  for (const endpoint of spec.endpoints) {
    if (!endpoint.name || endpoints.has(endpoint.name)) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_ENDPOINT_CONFLICT",
        endpoint.name,
      );
    }
    endpoints.set(endpoint.name, endpoint);
    // `preferred` with no port prefers nothing; `automatic` WITH one reads as
    // a request the Runner may ignore, and a caller that believed it was
    // honoured would build a URL against a port nobody bound.
    const consistent =
      endpoint.allocation === "preferred"
        ? typeof endpoint.preferred_port === "number" &&
          endpoint.preferred_port !== 0
        : endpoint.preferred_port === undefined;
    if (!consistent || endpoint.guest_port === 0) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_ENDPOINT",
        endpoint.name,
      );
    }
  }

  if (spec.readiness.kind === "http" || spec.readiness.kind === "tcp") {
    const endpoint = endpoints.get(spec.readiness.endpoint_name);
    // Without a guest port there is nowhere to connect, so readiness would
    // silently never fire.
    if (!endpoint || endpoint.guest_port === undefined) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_READINESS",
        spec.readiness.endpoint_name,
      );
    }
  }

  if (spec.readiness.timeout_ms <= 0) {
    return fail(
      "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_LIFECYCLE",
      "readiness.timeout_ms",
    );
  }
  if (spec.readiness.kind === "http") {
    const { expect_status, json, max_body_bytes } = spec.readiness;
    if (
      (expect_status !== undefined &&
        (!Number.isInteger(expect_status) ||
          expect_status < 100 ||
          expect_status > 599)) ||
      (max_body_bytes !== undefined &&
        (!Number.isInteger(max_body_bytes) ||
          max_body_bytes < 1 ||
          max_body_bytes > MAX_READINESS_BODY_BYTES)) ||
      // A bound nothing reads is a requirement nothing enforces.
      (max_body_bytes !== undefined && json === undefined)
    ) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD",
        "readiness",
      );
    }
    if (json !== undefined && !validReadinessJsonCondition(json)) {
      return fail(
        "ATO_ERR_RUNTIME_LAUNCH_SPEC_FORBIDDEN_FIELD",
        "readiness.json",
      );
    }
  }
  // Zero would mean "kill immediately", making the graceful bound a lie.
  if (spec.lifecycle.graceful_shutdown_ms <= 0) {
    return fail(
      "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_LIFECYCLE",
      "lifecycle.graceful_shutdown_ms",
    );
  }
  // The force bound must come strictly after the graceful one, or the workload
  // is killed before it has been asked to stop.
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

/**
 * RFC 8785 canonical bytes, using the same canonicalizer as every other Ato
 * contract. Validated first, so a digest can only exist for a spec an executor
 * would accept.
 */
export function canonicalRuntimeLaunchSpecV1(
  spec: RuntimeLaunchSpecV1,
): SpecResult<string> {
  const validated = validateRuntimeLaunchSpecV1(spec);
  if (!validated.ok) return validated;
  return { ok: true, value: canonicalJson(spec) };
}

export async function runtimeLaunchSpecDigestV1(
  spec: RuntimeLaunchSpecV1,
): Promise<SpecResult<string>> {
  const canonical = canonicalRuntimeLaunchSpecV1(spec);
  if (!canonical.ok) return canonical;
  const bytes = new TextEncoder().encode(canonical.value);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return {
    ok: true,
    value: `sha256:${Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join("")}`,
  };
}
