import { sql, type SQL } from "drizzle-orm";
import { HTTPException } from "hono/http-exception";
import type { Database } from "../db";
import { platformPorts } from "../core/platform_ports";

export const ACCOUNT_RUN_LIMITS = { free: 1, paid: 3 } as const;

/** An expired/failed Run with an unacknowledged lease still consumes a slot. */
export async function accountRunCount(userId: string): Promise<SQL> {
  // The platform answers which of its own placements occupy an account slot;
  // an installation without one counts the ordinary Runner placements only.
  const placement =
    await platformPorts().platformPlacement.accountPlacementPredicate(userId);
  return sql`(SELECT count(*) FROM runs ar
    WHERE ar.user_id = ${userId} AND ${sql.raw(placement)}
      AND ((ar.status NOT IN ('failed', 'stopped', 'cancelled', 'canceled', 'completed', 'finished', 'destroyed')
          AND NOT EXISTS (SELECT 1 FROM runner_leases assigned WHERE assigned.run_id=ar.id))
        OR EXISTS (SELECT 1 FROM runner_leases al WHERE al.run_id = ar.id
          AND (al.status IN ('pending', 'claimed', 'preparing', 'needs_consent', 'running', 'ready')
            OR (al.claimed_at IS NOT NULL AND al.stopped_at IS NULL AND al.status NOT IN ('stopped','completed')
              AND EXISTS (SELECT 1 FROM runner_devices d WHERE d.id=al.runner_id
                AND d.management_pool_id IN ('hetzner-cpu','hetzner-cpu-overflow')))))))`;
}

export async function resolveAccountRunLimit(db: Database, userId: string) {
  const paid = Boolean(await platformPorts().entitlements.activePlan(db, userId));
  return {
    plan: paid ? ("paid" as const) : ("free" as const),
    limit: paid ? ACCOUNT_RUN_LIMITS.paid : ACCOUNT_RUN_LIMITS.free,
  };
}

export class AccountRunLimitError extends HTTPException {
  constructor(
    readonly limit: number,
    readonly plan: "free" | "paid",
  ) {
    super(429, {
      res: Response.json(
        {
          error: "account_concurrency_limit",
          plan,
          limit,
          message: "Stop a running app before starting another one.",
        },
        { status: 429, headers: { "Retry-After": "5" } },
      ),
    });
  }
}
