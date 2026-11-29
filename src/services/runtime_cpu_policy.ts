// Runtime CPU entitlement policy (ADR-016 PR3).
//
// This module is the ONLY place the economy/standard classes resolve into
// concrete millicore bounds — routes, dispatch services and tests must import
// from here, never restate the numbers. Clients send ONLY the coarse
// `performance_preference` ("economy" | "standard", default "standard");
// raw CPU numbers are rejected at the schema layer. The resolved request is
// attached to a runner lease command ONLY when the target runner advertises
// `runtime-cpu-entitlement-v1` in its heartbeat capabilities — runners without
// the capability receive a byte-identical legacy command (the field is OMITTED,
// never null), so unknown-field behavior is never exercised on old runners.

import { z } from "zod";

/** Runner heartbeat capability that opts a runner into CPU entitlement. */
export const RUNTIME_CPU_ENTITLEMENT_CAPABILITY = "runtime-cpu-entitlement-v1";

/** Schema tag carried inside the lease command's runtime_cpu_request. */
export const RUNTIME_CPU_REQUEST_SCHEMA = "ato.runtime-cpu-request/v1";

export type PerformancePreference = "economy" | "standard";

/**
 * Body-schema fragment for the preference. Optional; absence resolves to
 * standard. Unknown class strings are a 400 (zod enum).
 */
export const performancePreferenceSchema = z.enum(["economy", "standard"]);

/**
 * Body-schema fragment REJECTING raw CPU numbers. Spread into request schemas
 * so a client that tries to send concrete CPU sizing gets a 400 instead of a
 * silent strip (zod default) — the server is the only party that resolves
 * class → millicores.
 */
export const rejectedRawCpuFields = {
  vcpu: z.undefined(),
  cpu: z.undefined(),
  cpu_millis: z.undefined(),
  min_millis: z.undefined(),
  max_millis: z.undefined(),
  quota: z.undefined(),
  weight: z.undefined(),
} as const;

export interface RuntimeCpuPolicy {
  class: PerformancePreference;
  minMillis: number;
  maxMillis: number;
}

/** Resolve the coarse preference into concrete bounds. Default: standard. */
export function resolveRuntimeCpuPolicy(
  preference: PerformancePreference | undefined | null,
): RuntimeCpuPolicy {
  switch (preference ?? "standard") {
    case "economy":
      return { class: "economy", minMillis: 1000, maxMillis: 1000 };
    case "standard":
      return { class: "standard", minMillis: 1000, maxMillis: 2000 };
  }
}

/**
 * The entitlement of an OCI service group: its services' summed CPU limits,
 * reserved as one Run on one lease. The Derivation fixes the bounds, so they
 * are exact (min = max); the class records the default preference.
 */
export function serviceGroupCpuPolicy(totalMillis: number): RuntimeCpuPolicy {
  if (!Number.isSafeInteger(totalMillis) || totalMillis <= 0) {
    throw new Error("service group CPU total must be a positive integer");
  }
  return { class: "standard", minMillis: totalMillis, maxMillis: totalMillis };
}

/**
 * Does this runner advertise CPU entitlement? Fail-closed: unparsable or
 * non-array capabilities mean NO (the legacy command shape is always safe).
 * Mirrors runnerSupportsSessionHorizonExtension in session_continuation.ts.
 */
export function runnerSupportsRuntimeCpuEntitlement(
  capabilitiesJson: string | null | undefined,
): boolean {
  if (!capabilitiesJson) return false;
  try {
    const parsed: unknown = JSON.parse(capabilitiesJson);
    return (
      Array.isArray(parsed) &&
      parsed.includes(RUNTIME_CPU_ENTITLEMENT_CAPABILITY)
    );
  } catch {
    return false;
  }
}

/** The wire object embedded in a lease command (snake_case, versioned). */
export interface RuntimeCpuRequestWire {
  schema: typeof RUNTIME_CPU_REQUEST_SCHEMA;
  class: PerformancePreference;
  min_millis: number;
  max_millis: number;
}

export function runtimeCpuRequestWire(
  policy: RuntimeCpuPolicy,
): RuntimeCpuRequestWire {
  return {
    schema: RUNTIME_CPU_REQUEST_SCHEMA,
    class: policy.class,
    min_millis: policy.minMillis,
    max_millis: policy.maxMillis,
  };
}
