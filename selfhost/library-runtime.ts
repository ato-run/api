/**
 * The host administrator sets how an App runs: `always_on` (kept running) or
 * `on_demand` (started when it is opened).
 *
 * The owner's own route, `POST /v1/compute-instances/:id/runtime-policy`, does
 * the same three things in the same order: stop the current Run, record the
 * policy, and let always-on reconciliation start the App again. The order is
 * what matters on this installation: a Run is told about its execution
 * authorization only when its lease is claimed, and a Runner stops a Run that
 * has none after its maximum lifetime (an hour). An App that was started
 * on demand and then marked always_on in place would therefore still be
 * stopped within the hour; stopping it first makes the next launch an
 * ordinary always-on launch that carries and renews its authorization.
 *
 * This process is the host CLI, not the Coordinator: the Coordinator's
 * periodic reconciliation (every minute) launches the App after the policy is
 * written. A stop that cannot be requested still records the policy and is
 * reported as `stop_failed`.
 */
import type { Bindings } from "../src/bindings";
import type { Database } from "../src/db";
import {
  readRuntimePolicy,
  setRuntimePolicy,
} from "../src/services/execution_authorization";
import { stopInstanceRuntime } from "../src/services/runtime_routes/sleep";

export type AppRuntimeMode = "always_on" | "on_demand";

export interface AppRuntimeResult {
  runtime_policy: Awaited<ReturnType<typeof readRuntimePolicy>>;
  /** What happened to the Run that was going when the policy changed. */
  previous_run: "stop_requested" | "not_running" | "stop_failed";
  reason?: string;
}

export async function setAppRuntime(
  db: Database,
  env: Bindings,
  instanceId: string,
  mode: AppRuntimeMode,
): Promise<AppRuntimeResult> {
  let previousRun: AppRuntimeResult["previous_run"] = "not_running";
  let reason: string | undefined;
  try {
    const stopped = await stopInstanceRuntime(db, instanceId, env);
    if (stopped?.slept || stopped?.reason === "route_not_ready")
      previousRun = "stop_requested";
    else if (stopped) {
      previousRun = "stop_failed";
      reason = stopped.reason ?? "stop_failed";
    }
  } catch (error) {
    previousRun = "stop_failed";
    reason = error instanceof Error ? error.message : "stop_failed";
  }
  await setRuntimePolicy(db, {
    instanceId,
    mode,
    desiredState: mode === "always_on" ? "running" : "stopped",
    updatedBy: "selfhost-host-cli",
  });
  return {
    runtime_policy: await readRuntimePolicy(db, instanceId),
    previous_run: previousRun,
    ...(reason ? { reason } : {}),
  };
}
