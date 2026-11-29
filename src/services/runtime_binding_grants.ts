export type RuntimeSecretGrant = { name: string; grant_ref: string };

export type RuntimeSecretGrantsResult =
  | { ok: true; value: RuntimeSecretGrant[] }
  | {
      ok: false;
      code: "not_runtime_launch_lease" | "runtime_binding_grants_invalid";
    };

/**
 * Extract the one-time secret grants from a control-plane-authored launch.
 * v1 describes one process at the spec root; v2/v3 describe a service group
 * and keep each grant on its owning service. Unknown or hybrid shapes fail
 * closed instead of silently delivering an incomplete binding set.
 */
export function parseRuntimeSecretGrants(
  commandJson: string,
): RuntimeSecretGrantsResult {
  let command: {
    kind?: unknown;
    launch_spec?: {
      protocol?: unknown;
      secret_grants?: unknown;
      realization?: { services?: unknown };
    };
  };
  try {
    command = JSON.parse(commandJson) as typeof command;
  } catch {
    return { ok: false, code: "not_runtime_launch_lease" };
  }
  const spec = command.launch_spec;
  if (command.kind !== "runtime_launch" || !spec) {
    return { ok: false, code: "not_runtime_launch_lease" };
  }

  let raw: unknown[];
  if (spec.protocol === "ato.runtime-launch-spec.v1") {
    if (!Array.isArray(spec.secret_grants)) {
      return { ok: false, code: "runtime_binding_grants_invalid" };
    }
    raw = spec.secret_grants;
  } else if (
    spec.protocol === "ato.runtime-launch-spec.v2" ||
    spec.protocol === "ato.runtime-launch-spec.v3"
  ) {
    if (
      spec.secret_grants !== undefined ||
      !Array.isArray(spec.realization?.services) ||
      spec.realization.services.some(
        (service) =>
          typeof service !== "object" ||
          service === null ||
          !Array.isArray(
            (service as { secret_grants?: unknown }).secret_grants,
          ),
      )
    ) {
      return { ok: false, code: "runtime_binding_grants_invalid" };
    }
    raw = spec.realization.services.flatMap(
      (service) => (service as { secret_grants: unknown[] }).secret_grants,
    );
  } else {
    return { ok: false, code: "not_runtime_launch_lease" };
  }

  const grants = raw.filter(
    (value): value is RuntimeSecretGrant =>
      typeof value === "object" &&
      value !== null &&
      typeof (value as { name?: unknown }).name === "string" &&
      typeof (value as { grant_ref?: unknown }).grant_ref === "string",
  );
  return grants.length === raw.length
    ? { ok: true, value: grants }
    : { ok: false, code: "runtime_binding_grants_invalid" };
}
