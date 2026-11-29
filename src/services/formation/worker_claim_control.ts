import type { RunnerDevice } from "../../db/schema";
import type { FormationPrincipal } from "./principal";
import type { Bindings } from "../../bindings";

/** A self-report alone is insufficient: the operator pins both the managed
 * principal and the binary that implements the private isolation boundary. */
export function privateFormationWorkerSnapshot(
  env: Bindings,
  principal: FormationPrincipal,
): { runnerId: string; identityJson: string } | null {
  return pinnedWorkerSnapshot(principal, env.PRIVATE_FORMATION_RUNNER_ID, env.PRIVATE_FORMATION_WORKER_SHA256);
}

/** A separately pinned hosted worker prevents independent queue processes
 * from overwriting one principal's reported binary identity. The legacy pin
 * remains authoritative until both dedicated settings are explicitly set. */
export function hostedExplorationWorkerSnapshot(
  env: Bindings,
  principal: FormationPrincipal,
): { runnerId: string; identityJson: string } | null {
  if (principal.kind !== "managed") return null;
  const id = env.HOSTED_EXPLORATION_RUNNER_ID;
  const digest = env.HOSTED_EXPLORATION_WORKER_SHA256;
  if (id === undefined && digest === undefined)
    return privateFormationWorkerSnapshot(env, principal);
  if (!id || !digest || id === env.PRIVATE_FORMATION_RUNNER_ID ||
      id === env.PRIVATE_NATIVE_FORMATION_RUNNER_ID) return null;
  return pinnedWorkerSnapshot(principal, id, digest);
}

export function privateNativeFormationWorkerSnapshot(
  env: Bindings,
  principal: FormationPrincipal,
): { runnerId: string; identityJson: string } | null {
  if (!env.PRIVATE_NATIVE_FORMATION_RUNNER_ID || env.PRIVATE_NATIVE_FORMATION_RUNNER_ID === env.PRIVATE_FORMATION_RUNNER_ID) return null;
  return pinnedWorkerSnapshot(principal, env.PRIVATE_NATIVE_FORMATION_RUNNER_ID, env.PRIVATE_NATIVE_FORMATION_WORKER_SHA256);
}

function pinnedWorkerSnapshot(principal: FormationPrincipal, runnerId?: string, digest?: string): { runnerId: string; identityJson: string } | null {
  const runner = principal.runner;
  if (
    principal.kind !== "managed" ||
    !runner ||
    !digest ||
    !/^[0-9a-f]{64}$/.test(digest) ||
    !runnerId ||
    runner.id !== runnerId ||
    runner.status !== "active" ||
    runner.drainedAt ||
    runner.updateRequestedVersion ||
    runner.formationWorkerState !== "active" ||
    reportedBinarySha256(runner) !== digest ||
    !runner.formationWorkerIdentityJson
  )
    return null;
  return {
    runnerId: runner.id,
    identityJson: runner.formationWorkerIdentityJson,
  };
}

/** Server-owned pool, not a capability advertised by an untrusted worker. */
export const SOURCE_ONLY_FORMATION_POOL = "formation-source";

export function isSourceOnlyRunner(
  runner: Pick<RunnerDevice, "managementKind" | "managementPoolId">,
): boolean {
  return runner.managementKind === "ato_managed" &&
    runner.managementPoolId === SOURCE_ONLY_FORMATION_POOL;
}

export function isSourceOnlyFormationWorker(
  principal: FormationPrincipal,
): boolean {
  return principal.kind === "managed" && principal.runner !== null &&
    isSourceOnlyRunner(principal.runner);
}

/** A missing or malformed identity must never satisfy a pinned update. */
function reportedBinarySha256(runner: RunnerDevice): string | null {
  if (!runner.formationWorkerIdentityJson) return null;
  try {
    const parsed = JSON.parse(runner.formationWorkerIdentityJson) as {
      binary_sha256?: unknown;
    };
    return typeof parsed?.binary_sha256 === "string"
      ? parsed.binary_sha256
      : null;
  } catch {
    return null;
  }
}

/** An operator-requested managed-worker update stays pending until reached. */
export function formationWorkerUpdateRequired(runner: RunnerDevice): boolean {
  if (!runner.updateRequestedVersion) return false;
  if (runner.agentVersion !== runner.updateRequestedVersion) return true;
  if (runner.updateTargetDigest)
    return reportedBinarySha256(runner) !== runner.updateTargetDigest;
  return false;
}

/** Apply the same operator stop gate to every Formation claim endpoint. */
export function formationClaimRefusal(principal: FormationPrincipal): {
  error: string;
  target_version?: string | null;
  target_digest?: string | null;
} | null {
  const runner = principal.runner;
  if (!runner) return null;
  if (runner.drainedAt) return { error: "runner_drained" };
  if (
    runner.managementKind === "ato_managed" &&
    formationWorkerUpdateRequired(runner)
  ) {
    return {
      error: "runner_update_required",
      target_version: runner.updateRequestedVersion,
      target_digest: runner.updateTargetDigest ?? null,
    };
  }
  return null;
}
