import { createDb } from "../src/db";
import { instanceRestBlockers } from "../src/services/compute_instances/stopped_instance_deletion";
import {
  recordConfirmedRecoveryEvidence,
  repairTerminalRunResources,
  runnerResourcesReleasedPredicate,
} from "../src/services/run_stop";

type Pair = {
  run_id: string;
  lease_id: string | null;
  run_status: string;
  run_error_code: string | null;
  lease_status: string | null;
  lease_error_code: string | null;
  lease_has_error: number;
  lease_stopped_at: string | null;
  open_usage_intervals: number;
  live_proxy_bindings: number;
  released: number;
};

const code = (column: string) =>
  `CASE WHEN json_valid(${column}) THEN json_extract(${column}, '$.code') END`;

/**
 * Host operator repair for Runs that Runner recovery ended before the lease
 * recorded the recovery error. It only completes a pair whose lease carries
 * `stopped_at`, the Runner's own confirmation of teardown, through the same
 * functions the recovery report uses; every other Run is listed and left
 * alone. Without `apply` nothing is written.
 */
export async function repairRecoveredRuns(
  d1: D1Database,
  instanceId: string,
  apply: boolean,
) {
  const db = createDb(d1);
  const read = async () =>
    (
      await d1
        .prepare(
          `SELECT run.id AS run_id, lease.id AS lease_id, run.status AS run_status,
            ${code("run.error_json")} AS run_error_code, lease.status AS lease_status,
            ${code("lease.error_json")} AS lease_error_code,
            lease.error_json IS NOT NULL AS lease_has_error, lease.stopped_at AS lease_stopped_at,
            (SELECT COUNT(*) FROM cloud_usage_intervals usage
              WHERE usage.run_id = run.id AND usage.ended_at IS NULL) AS open_usage_intervals,
            (SELECT COUNT(*) FROM app_proxy_bindings binding
              WHERE binding.run_id = run.id AND binding.state IN ('pending','active')) AS live_proxy_bindings,
            ${runnerResourcesReleasedPredicate("run.id", "lease.id")} AS released
          FROM compute_instance_runs assignment
          JOIN runs run ON run.id = assignment.run_id
          LEFT JOIN runner_leases lease ON lease.run_id = run.id
          WHERE assignment.compute_instance_id = ?1
          ORDER BY run.id, lease.id`,
        )
        .bind(instanceId)
        .all<Pair>()
    ).results;
  const plan = (pair: Pair) => {
    // Only the Runner's confirmed teardown permits either change.
    const confirmed =
      pair.lease_id !== null &&
      pair.lease_stopped_at !== null &&
      pair.run_status === "failed" &&
      pair.lease_status === "failed";
    const actions: string[] = [];
    if (
      confirmed &&
      (!pair.lease_has_error ||
        pair.lease_error_code === "runner_recovery_unconfirmed") &&
      (pair.run_error_code === "runner_recovery" ||
        pair.run_error_code === "runner_recovery_unconfirmed")
    )
      actions.push("record_recovery_error_on_lease");
    if (confirmed && pair.open_usage_intervals > 0)
      actions.push("close_usage_interval");
    if (confirmed && pair.live_proxy_bindings > 0)
      actions.push("revoke_proxy_binding");
    return actions;
  };
  const describe = (pairs: Pair[]) =>
    pairs.map(({ lease_has_error, released, ...pair }) => ({
      ...pair,
      counts_as_stopped: released === 1,
      actions: plan({ ...pair, lease_has_error, released }),
    }));

  const before = await read();
  if (!before.length) throw new Error("Expected an Instance that has had a Run");
  const result: Record<string, unknown> = {
    instance_id: instanceId,
    applied: apply,
    blockers: await instanceRestBlockers(db, instanceId),
    runs: describe(before),
  };
  if (!apply) return result;
  for (const pair of before) {
    const actions = plan(pair);
    if (!actions.length || !pair.lease_id || !pair.lease_stopped_at) continue;
    if (actions.includes("record_recovery_error_on_lease"))
      await recordConfirmedRecoveryEvidence(db, {
        leaseId: pair.lease_id,
        runId: pair.run_id,
      });
    if (actions.length > 1 || actions[0] !== "record_recovery_error_on_lease") {
      const closed = await repairTerminalRunResources(db, {
        runId: pair.run_id,
        leaseId: pair.lease_id,
        endedAt: pair.lease_stopped_at,
      });
      if (!closed) throw new Error("Resource cleanup failed for " + pair.run_id);
    }
  }
  result.after = {
    blockers: await instanceRestBlockers(db, instanceId),
    runs: describe(await read()),
  };
  return result;
}
