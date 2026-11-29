import type { Bindings } from "../bindings";

function boundedInt(
  raw: string | undefined,
  fallback: number,
  minimum: number,
  maximum: number,
): number {
  if (!raw?.trim()) return fallback;
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed >= minimum && parsed <= maximum
    ? parsed
    : fallback;
}

function truthy(raw: string | undefined): boolean {
  return ["1", "true", "yes", "on"].includes(raw?.trim().toLowerCase() ?? "");
}

export interface GuestPolicy {
  disabled: boolean;
  runnerPoolId: string;
  globalConcurrency: number;
  ipStartsPerHour: number;
  browserConcurrency: number;
  maxDurationSecs: number;
  claimExtensionSecs: number;
}

export function guestPolicy(env: Partial<Bindings>): GuestPolicy {
  return {
    disabled: truthy(env.GUEST_RUNS_DISABLED),
    runnerPoolId: env.GUEST_RUNNER_POOL_ID?.trim() || "shared",
    globalConcurrency: boundedInt(env.GUEST_GLOBAL_CONCURRENCY, 10, 1, 1_000),
    ipStartsPerHour: boundedInt(env.GUEST_IP_STARTS_PER_HOUR, 3, 1, 10_000),
    browserConcurrency: boundedInt(env.GUEST_BROWSER_CONCURRENCY, 1, 1, 100),
    maxDurationSecs: boundedInt(env.GUEST_MAX_DURATION_SECS, 600, 60, 86_400),
    claimExtensionSecs: boundedInt(
      env.GUEST_CLAIM_EXTENSION_SECS,
      3_000,
      60,
      86_400,
    ),
  };
}
