/**
 * Taking an App out of a self-hosted Library also puts its Run down.
 *
 * On the hosted platform the same removal is two entrances to the same
 * service: `POST /v1/compute-instances/:id/uninstall` (and the per-Compute
 * form) stop the Instance before the uninstall detaches the route the stop
 * finds it through, and an idle sweeper is the backstop for anything the
 * request could not reach. A self-hosted installation has no idle sweeper -
 * `reconcileInstances` never looks for quiet routes - so the intent has to be
 * recorded where the removal itself happens. Until this module the host CLI's
 * `uninstall-app` only detached the routes and marked the Library row, and
 * the removed App kept its Runner slot forever.
 *
 * The two writes are ordered the way the rest of the control plane orders
 * them (`POST /v1/compute-instances/:id/runtime-policy` and app-update's
 * `stepStopping`): ask the Run to stop, then record the intent.
 *
 *     stop request -> policy `on_demand`/`stopped` -> uninstall
 *
 * The stop comes before the policy write because the lease must carry
 * `stop_requested_at` before execution authority is revoked: a Runner whose
 * control read races the revocation then classifies the refusal as an
 * intentional clean stop and seals its state. It comes before the uninstall
 * because `stopInstanceRuntime` finds the Run through the live route the
 * uninstall is about to detach. The policy write then keeps always-on
 * reconciliation from launching the App again, and is the state a reinstall
 * starts from.
 *
 * A stop that cannot be requested never undoes the removal: the Instance
 * still leaves the Library with its data kept, exactly as the hosted route
 * does, and the caller reports `stop_failed` rather than pretending the Run
 * was asked to stop.
 */
import type { Bindings } from "../src/bindings";
import type { Database } from "../src/db";
import { setRuntimePolicy } from "../src/services/execution_authorization";
import { stopInstanceRuntime } from "../src/services/runtime_routes/sleep";

/** What happened to the Instance's Run when it left the Library. */
export type UninstallRuntimeOutcome =
  | "stop_requested"
  | "already_stopped"
  | "stop_failed";

export interface UninstallRuntimeResult {
  runtime: UninstallRuntimeOutcome;
  /** Why a stop could not be requested; absent when one was. */
  reason?: string;
}

export async function stopInstanceForUninstall(
  db: Database,
  env: Bindings,
  instanceId: string,
): Promise<UninstallRuntimeResult> {
  let stopped: Awaited<ReturnType<typeof stopInstanceRuntime>> | undefined;
  let failure: string | undefined;
  try {
    stopped = await stopInstanceRuntime(db, instanceId, env);
  } catch (error) {
    // Reaching the Runner is best effort: the Library row is the authority,
    // so the removal still happens and the caller reports the failure.
    failure = error instanceof Error ? error.message : "stop_failed";
  }
  // Reinstalling does not restore the old policy: an App out of the Library
  // is started on demand if it is put back and opened, which is what the
  // caller's usage text says. Written even after a failed stop: the intent is
  // what keeps the always-on reconciler from launching the App again.
  await setRuntimePolicy(db, {
    instanceId,
    mode: "on_demand",
    desiredState: "stopped",
    updatedBy: "selfhost-uninstall",
  });
  if (failure) return { runtime: "stop_failed", reason: failure };
  // No live route (and no Run mid-stop): there was nothing running to ask,
  // or the Instance never ran on this installation.
  if (!stopped) return { runtime: "already_stopped" };
  if (stopped.slept) return { runtime: "stop_requested" };
  // Another stop already had the route. This removal did not have to ask for
  // it, and the Instance still ends.
  if (stopped.reason === "route_not_ready") return { runtime: "stop_requested" };
  return { runtime: "stop_failed", reason: stopped.reason ?? "stop_failed" };
}
