/**
 * `RuntimeLaunchSpecV3` — an OCI service group whose state lives in a
 * Runner-local persistent volume.
 *
 * The canonical definition is Rust (`ato` `lib/ipc/src/runtime_launch_v3.rs`);
 * this is the producing half, pinned to it by the same golden fixtures
 * (`src/tests/fixtures/runtime-launch-spec-v3/`).
 *
 * v3 changes one thing relative to v2: a state attachment names a volume on
 * one Runner, mounted in place, instead of a State Revision to restore. That
 * is a different meaning for the same field, so it is a new protocol, never an
 * optional v2 field. v1 and v2 bytes and digests are untouched, and a Runner
 * without v3 refuses it by protocol.
 */

import { canonicalJson } from "../execution_contract_v1";
import {
  RUNTIME_LAUNCH_SPEC_V2_PROTOCOL,
  validateRuntimeLaunchSpecV2,
  type OciServiceGroupV2,
  type RuntimeLaunchSpecV2,
  type RuntimeLaunchSpecV2ErrorCode,
} from "./spec_v2";
import type {
  LaunchContextV1,
  LaunchWorkspaceV1,
  LifecycleV1,
} from "./spec_v1";

export const RUNTIME_LAUNCH_SPEC_V3_PROTOCOL = "ato.runtime-launch-spec.v3";

export type RuntimeLaunchSpecV3ErrorCode =
  | RuntimeLaunchSpecV2ErrorCode
  | "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_STATE_VOLUME";

export interface RunnerVolumeBackingV3 {
  kind: "runner_volume";
  volume_ref: string;
  capacity_bytes: number;
  /**
   * Seed for a volume that does not exist yet; unpacked exactly once by the
   * Runner. Always present, null when there is none, so Rust and TypeScript
   * canonicalize the same spec into the same bytes.
   */
  initialize_from_revision_ref: string | null;
}

export interface StateAttachmentV3 {
  state_key: string;
  mount_target: string;
  /** Always `read_write`: a volume attachment is a writer. */
  access: "read_write";
  writer_fence: number;
  backing: RunnerVolumeBackingV3;
}

export interface RuntimeLaunchSpecV3 {
  protocol: typeof RUNTIME_LAUNCH_SPEC_V3_PROTOCOL;
  context: LaunchContextV1;
  workspace: LaunchWorkspaceV1;
  realization: OciServiceGroupV2;
  state_attachments: StateAttachmentV3[];
  lifecycle: LifecycleV1;
}

export type V3Result<T> =
  | { ok: true; value: T }
  | { ok: false; code: RuntimeLaunchSpecV3ErrorCode; detail?: string };

const VOLUME_REF = /^svol_[0-9A-HJKMNP-TV-Z]{26}$/;
const REVISION_REF = /^[A-Za-z0-9_:-]{1,128}$/;

/** `svol_<ULID>`: the only shape a Runner turns into a directory name. */
export function isVolumeRef(value: string): boolean {
  return VOLUME_REF.test(value);
}

/** The same Run seen through the v2 group rules, as the Runner does. */
function groupView(spec: RuntimeLaunchSpecV3): RuntimeLaunchSpecV2 {
  return {
    protocol: RUNTIME_LAUNCH_SPEC_V2_PROTOCOL,
    context: spec.context,
    workspace: spec.workspace,
    realization: spec.realization,
    state_attachments: spec.state_attachments.map((attachment) => ({
      state_key: attachment.state_key,
      revision_ref: null,
      mount_target: attachment.mount_target,
      access: attachment.access,
      writer_fence: attachment.writer_fence,
    })),
    lifecycle: spec.lifecycle,
  };
}

function invalidVolume(detail: string): V3Result<never> {
  return {
    ok: false,
    code: "ATO_ERR_RUNTIME_LAUNCH_SPEC_INVALID_STATE_VOLUME",
    detail,
  };
}

export function validateRuntimeLaunchSpecV3(
  spec: RuntimeLaunchSpecV3,
): V3Result<RuntimeLaunchSpecV3> {
  if (spec.protocol !== RUNTIME_LAUNCH_SPEC_V3_PROTOCOL) {
    return {
      ok: false,
      code: "ATO_ERR_RUNTIME_LAUNCH_SPEC_UNSUPPORTED_VERSION",
      detail: spec.protocol,
    };
  }
  const group = validateRuntimeLaunchSpecV2(groupView(spec));
  if (!group.ok) return group;
  if (spec.state_attachments.length === 0) {
    return invalidVolume("state_attachments");
  }
  const volumes = new Set<string>();
  for (const attachment of spec.state_attachments) {
    const field = (suffix: string) =>
      `state_attachments[${attachment.state_key}].${suffix}`;
    if (attachment.access !== "read_write") {
      return invalidVolume(field("access"));
    }
    if (
      !Number.isSafeInteger(attachment.writer_fence) ||
      attachment.writer_fence < 0
    ) {
      return invalidVolume(field("writer_fence"));
    }
    const backing = attachment.backing;
    if (
      backing.kind !== "runner_volume" ||
      !isVolumeRef(backing.volume_ref) ||
      volumes.has(backing.volume_ref)
    ) {
      return invalidVolume(field("backing.volume_ref"));
    }
    volumes.add(backing.volume_ref);
    if (
      !Number.isSafeInteger(backing.capacity_bytes) ||
      backing.capacity_bytes <= 0
    ) {
      return invalidVolume(field("backing.capacity_bytes"));
    }
    if (
      backing.initialize_from_revision_ref !== null &&
      !REVISION_REF.test(backing.initialize_from_revision_ref)
    ) {
      return invalidVolume(field("backing.initialize_from_revision_ref"));
    }
  }
  return { ok: true, value: spec };
}

/**
 * The v3 form of a validated v2 group: the same group with its revision
 * attachments replaced by volume attachments. Every state key of the group
 * must have a volume.
 */
export function serviceGroupSpecV3(
  group: RuntimeLaunchSpecV2,
  volumes: ReadonlyMap<
    string,
    {
      volumeRef: string;
      capacityBytes: number;
      writerFence: number;
      initializeFromRevisionRef: string | null;
    }
  >,
): V3Result<RuntimeLaunchSpecV3> {
  const attachments: StateAttachmentV3[] = [];
  for (const attachment of group.state_attachments) {
    const volume = volumes.get(attachment.state_key);
    if (!volume) {
      return invalidVolume(`state_attachments[${attachment.state_key}]`);
    }
    attachments.push({
      state_key: attachment.state_key,
      mount_target: attachment.mount_target,
      access: "read_write",
      writer_fence: volume.writerFence,
      backing: {
        kind: "runner_volume",
        volume_ref: volume.volumeRef,
        capacity_bytes: volume.capacityBytes,
        initialize_from_revision_ref: volume.initializeFromRevisionRef,
      },
    });
  }
  return validateRuntimeLaunchSpecV3({
    protocol: RUNTIME_LAUNCH_SPEC_V3_PROTOCOL,
    context: group.context,
    workspace: group.workspace,
    realization: group.realization,
    state_attachments: attachments,
    lifecycle: group.lifecycle,
  });
}

export function canonicalRuntimeLaunchSpecV3(
  spec: RuntimeLaunchSpecV3,
): V3Result<string> {
  const validated = validateRuntimeLaunchSpecV3(spec);
  if (!validated.ok) return validated;
  return { ok: true, value: canonicalJson(spec) };
}

export async function runtimeLaunchSpecDigestV3(
  spec: RuntimeLaunchSpecV3,
): Promise<V3Result<string>> {
  const canonical = canonicalRuntimeLaunchSpecV3(spec);
  if (!canonical.ok) return canonical;
  const bytes = new TextEncoder().encode(canonical.value);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return {
    ok: true,
    value: `sha256:${Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join("")}`,
  };
}
