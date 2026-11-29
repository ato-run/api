/**
 * Bounds of an OCI service group: several `ato.oci@1` serving steps of ONE
 * Derivation, realized together on one Runner.
 *
 * Mirrors `ato_ipc::oci_service_group` (the Rust authority). The report
 * schema reads the authored bounds; the v2 launch spec reads the same ceilings
 * plus its own floor, because the control plane may synthesize a one-service
 * group from a single-step OCI route (see `single_step_group.ts`).
 */

/**
 * Fewest services an AUTHORED group may name. The portable profile and the
 * validation report both enforce it: several serving steps of one Derivation
 * are what makes a group.
 */
export const OCI_SERVICE_GROUP_MIN_SERVICES = 2;
/**
 * Fewest services a LAUNCH spec may name.
 *
 * The control plane also synthesizes a one-service group for a single-step
 * OCI route whose network Bindings the Runner realizes per service (one relay
 * per granted service). That is a launch-time shape, never an authored group,
 * so the launch wire admits one service while the report stays at two.
 */
export const RUNTIME_LAUNCH_SPEC_MIN_SERVICES = 1;
export const OCI_SERVICE_GROUP_MAX_SERVICES = 4;
/** Ports across every service, the Surface included. */
export const OCI_SERVICE_GROUP_MAX_PORTS = 8;
export const OCI_SERVICE_GROUP_MAX_MEMORY_BYTES = 4 * 1024 * 1024 * 1024;
export const OCI_SERVICE_GROUP_MAX_CPU_MILLIS = 4_000;
export const OCI_SERVICE_GROUP_MAX_PIDS = 1_024;

/**
 * Runner heartbeat capability. A group is a capability of the OCI evaluator,
 * required beside `execution_abi=oci`, not a separate execution ABI.
 */
export const OCI_SERVICE_GROUP_RUNTIME_FEATURE =
  "runtime_feature=oci_service_group_v1";

/** One RFC 1123 label: the service's network alias for its siblings. */
export function isServiceName(value: string): boolean {
  return /^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(value);
}

export interface GroupTotals {
  memory_bytes: number;
  cpu_limit_millis: number;
  pids_limit: number;
}

/**
 * Summed limits, or null when a limit is not a positive integer, one service
 * exceeds a ceiling, or the sum does.
 */
export function groupTotals(
  limits: readonly GroupTotals[],
): GroupTotals | null {
  const total = { memory_bytes: 0, cpu_limit_millis: 0, pids_limit: 0 };
  for (const limit of limits) {
    const values: [number, number][] = [
      [limit.memory_bytes, OCI_SERVICE_GROUP_MAX_MEMORY_BYTES],
      [limit.cpu_limit_millis, OCI_SERVICE_GROUP_MAX_CPU_MILLIS],
      [limit.pids_limit, OCI_SERVICE_GROUP_MAX_PIDS],
    ];
    if (
      values.some(
        ([value, ceiling]) =>
          !Number.isSafeInteger(value) || value <= 0 || value > ceiling,
      )
    ) {
      return null;
    }
    total.memory_bytes += limit.memory_bytes;
    total.cpu_limit_millis += limit.cpu_limit_millis;
    total.pids_limit += limit.pids_limit;
  }
  return total.memory_bytes <= OCI_SERVICE_GROUP_MAX_MEMORY_BYTES &&
    total.cpu_limit_millis <= OCI_SERVICE_GROUP_MAX_CPU_MILLIS &&
    total.pids_limit <= OCI_SERVICE_GROUP_MAX_PIDS
    ? total
    : null;
}

/** Component input/output delivery is independent of the existing group ABI. */
export const OCI_COMPONENT_DATA_PLANE_RUNTIME_FEATURE =
  "runtime_feature=oci_component_data_plane_v1";

/** Wire bounds only; Rust owns the Derivation and canonical runtime fact. */
export function validComponentInputIds(ids: readonly string[]): boolean {
  return (
    Array.isArray(ids) &&
    ids.length <= 3 &&
    ids.every(
      (id, index) =>
        typeof id === "string" &&
        /^[a-z][a-z0-9._-]{0,127}$/.test(id) &&
        id !== "workspace" &&
        (index === 0 || ids[index - 1] < id),
    ) &&
    new Set(ids.map((id) => id.replace(/[^a-z0-9]/g, "_").toUpperCase()))
      .size === ids.length
  );
}

/** Compare physical report projections; never derive or hash a D here. */
export function consistentComponentInputProjection(service: {
  input_ids?: readonly string[];
  runtimes?: Readonly<Record<string, string>>;
}): boolean {
  const encoded = service.runtimes?.["oci.input_ids"];
  if (service.input_ids === undefined) return encoded === undefined;
  if (encoded === undefined || !validComponentInputIds(service.input_ids))
    return false;
  try {
    const ids: unknown = JSON.parse(encoded);
    return (
      Array.isArray(ids) &&
      ids.length === service.input_ids.length &&
      ids.every((id, index) => id === service.input_ids![index])
    );
  } catch {
    return false;
  }
}

/** Validate explicit selectors against the already-verified report inputs. */
export function componentInputPlacement(
  services: readonly {
    input_ids?: readonly string[];
    runtimes?: Readonly<Record<string, string>>;
  }[],
  modelIds: readonly string[],
):
  | { ok: true; configured: boolean; usesAssets: boolean }
  | { ok: false; reason: string } {
  if (
    modelIds.length > 2 ||
    modelIds.some(
      (id) =>
        !/^[a-z][a-z0-9._-]{0,127}$/.test(id) ||
        id === "assets" ||
        id === "workspace",
    ) ||
    new Set(modelIds.map((id) => id.replace(/[^a-z0-9]/g, "_").toUpperCase()))
      .size !== modelIds.length
  )
    return { ok: false, reason: "ambiguous_model_input_ids" };
  const allowed = new Set([...modelIds, "assets"]);
  const assigned = new Set<string>();
  let configured = false;
  for (const service of services) {
    if (!consistentComponentInputProjection(service))
      return { ok: false, reason: "input_projection_mismatch" };
    if (service.input_ids === undefined) continue;
    configured = true;
    if (
      !validComponentInputIds(service.input_ids) ||
      service.input_ids.some((id) => !allowed.has(id))
    )
      return { ok: false, reason: "invalid_component_input_ids" };
    for (const id of service.input_ids) assigned.add(id);
  }
  if (modelIds.some((id) => !assigned.has(id)))
    return { ok: false, reason: "unassigned_model_input" };
  return { ok: true, configured, usesAssets: assigned.has("assets") };
}
