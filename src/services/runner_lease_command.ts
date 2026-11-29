// Canonical runner-lease command composer (ADR-016 PR3).
//
// Every lane that mints a runner lease (recipe/run, snapshot-restore,
// managed-cloud claim) passes its lane-specific command object through
// `composeRunnerLeaseCommand` before persisting, so cross-cutting fields —
// today only `runtime_cpu_request` — are attached in exactly one place with
// one gate. Invariants owned here:
//
//   * the field is attached ONLY when the target runner advertises
//     `runtime-cpu-entitlement-v1`; otherwise the command is BYTE-IDENTICAL to
//     the legacy shape (field omitted — never null, so `JSON.stringify` drops
//     nothing and capability-less runners never see an unknown field);
//   * the class/min/max always come from `resolveRuntimeCpuPolicy` — callers
//     hand over only the coarse preference, never numbers;
//   * the returned `runtimeCpu` mirrors what was embedded (or null when the
//     field was omitted) so the caller can persist the SAME values to the
//     `runner_leases.runtime_cpu_*` columns — DB row and command_json cannot
//     drift.

import {
  type PerformancePreference,
  type RuntimeCpuPolicy,
  resolveRuntimeCpuPolicy,
  runnerSupportsRuntimeCpuEntitlement,
  runtimeCpuRequestWire,
  serviceGroupCpuPolicy,
} from "./runtime_cpu_policy";

export interface ComposeRunnerLeaseCommandInput {
  /** Lane-specific command object (kind, refs, session fields, ...). */
  baseCommand: Record<string, unknown>;
  /** Client preference; undefined resolves to standard. */
  performancePreference?: PerformancePreference | null;
  /** The TARGET runner's heartbeat capabilities_json (null = no runner row / unknown). */
  runnerCapabilitiesJson: string | null | undefined;
}

export interface ComposedRunnerLeaseCommand {
  /** Serialized command to persist as runner_leases.command_json. */
  commandJson: string;
  /**
   * The embedded entitlement, or null when the runner lacks the capability —
   * persist these SAME values to the runtime_cpu_* lease columns (all three
   * NULL when null).
   */
  runtimeCpu: RuntimeCpuPolicy | null;
}

export function composeRunnerLeaseCommand(
  input: ComposeRunnerLeaseCommandInput,
): ComposedRunnerLeaseCommand {
  if (!runnerSupportsRuntimeCpuEntitlement(input.runnerCapabilitiesJson)) {
    return {
      commandJson: JSON.stringify(input.baseCommand),
      runtimeCpu: null,
    };
  }
  const policy = resolveRuntimeCpuPolicy(input.performancePreference);
  return {
    commandJson: JSON.stringify({
      ...input.baseCommand,
      runtime_cpu_request: runtimeCpuRequestWire(policy),
    }),
    runtimeCpu: policy,
  };
}

/**
 * A lease for an OCI service group. The group's summed CPU is the lease's
 * reservation and is ALWAYS recorded on it, so one Run holds one reservation
 * for all its services. The wire request is embedded only for a Runner that
 * advertises CPU entitlement, exactly like `composeRunnerLeaseCommand`.
 */
export function composeServiceGroupLeaseCommand(input: {
  baseCommand: Record<string, unknown>;
  totalCpuMillis: number;
  runnerCapabilitiesJson: string | null | undefined;
}): { commandJson: string; runtimeCpu: RuntimeCpuPolicy } {
  const policy = serviceGroupCpuPolicy(input.totalCpuMillis);
  return {
    commandJson: JSON.stringify(
      runnerSupportsRuntimeCpuEntitlement(input.runnerCapabilitiesJson)
        ? {
            ...input.baseCommand,
            runtime_cpu_request: runtimeCpuRequestWire(policy),
          }
        : input.baseCommand,
    ),
    runtimeCpu: policy,
  };
}

/** The three nullable lease columns, derived from a composed command. */
export function runtimeCpuLeaseColumns(runtimeCpu: RuntimeCpuPolicy | null): {
  runtimeCpuClass: string | null;
  runtimeCpuMinMillis: number | null;
  runtimeCpuMaxMillis: number | null;
} {
  return {
    runtimeCpuClass: runtimeCpu?.class ?? null,
    runtimeCpuMinMillis: runtimeCpu?.minMillis ?? null,
    runtimeCpuMaxMillis: runtimeCpu?.maxMillis ?? null,
  };
}
