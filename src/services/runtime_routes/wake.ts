/**
 * P4-B — single-flight wake, and P4-C — the cold request.
 *
 * ## The problem
 *
 * Ten requests arrive at a sleeping App. Each one checks for a ready route,
 * finds none, and starts a Run. Now there are ten Runs, nine of which will be
 * superseded before they finish starting — after paying for a workspace
 * materialization each.
 *
 * "Check, then start" cannot fix this: all ten checks read the same empty
 * answer before any of them writes.
 *
 * ## The mechanism
 *
 * The wake itself is a row, and the database decides who owns it. A partial
 * UNIQUE index over in-flight wakes lets exactly one INSERT succeed per
 * endpoint. The losers read the winner's row and wait — on the ROUTE, not on
 * the wake, because the route is what actually decides whether the App is
 * reachable.
 *
 * This is the shape P3 already uses for leases and P2 for writer fencing: an
 * exclusive claim expressed as a uniqueness constraint plus a deadline. No new
 * concurrency model, and no lock that can be leaked by a process that dies.
 *
 * ## Why a deadline is not optional
 *
 * A Runner that dies mid-wake leaves `in_flight` behind. Without a deadline
 * that row holds the endpoint's only wake slot forever and the App becomes
 * permanently unstartable — which is the failure an in-flight marker exists to
 * prevent, inverted. Reaping is CAS'd on the deadline so two reapers cannot
 * both conclude they cleared it.
 */

import { and, desc, eq, sql } from "drizzle-orm";
import { ulid } from "ulid";

import type { AppEnv } from "../../bindings";
import type { createDb } from "../../db";
import { wakeOperations } from "../../db/schema";
import type { RunAnalytics } from "../run_rows";
import { AccountRunLimitError } from "../account_run_concurrency";
import { platformPorts } from "../../core/platform_ports";
import {
  launchInstanceRunForWake,
  type WakeLaunchResult,
} from "../portable_application_launch";
import {
  ensureInstanceEndpoint,
  resolveLiveRoute,
  resolveReadyRoute,
  type RuntimeRouteRow,
} from "./routes";

type Database = ReturnType<typeof createDb>;

/**
 * How long a wake may take before it is considered dead.
 *
 * Covers workspace materialization, process start and readiness. Generous
 * because the cost of being wrong in one direction is a wasted retry and in
 * the other is an App that reports failure while it was about to work.
 */
export const WAKE_DEADLINE_MS = 90_000;

/**
 * How long a cold request will wait for a wake before giving up.
 *
 * Shorter than the deadline on purpose: the request gives up while the wake
 * keeps going, so the retry that follows lands on a wake already in progress
 * rather than starting a second one.
 */
export const COLD_REQUEST_WAIT_MS = 45_000;

/** How often a waiter re-reads the route. */
const POLL_INTERVAL_MS = 400;

export interface WakeRow {
  id: string;
  instanceEndpointId: string;
  status: string;
  failureCode: string | null;
  deadlineAt: string;
}

/**
 * Retire in-flight wakes on this endpoint whose deadline has passed.
 *
 * CAS'd on both the status and the deadline, so a reaper that raced another
 * reaper simply updates nothing. Called before every wake attempt rather than
 * from a cron: recovery must not depend on a scheduler having fired.
 */
export async function reapExpiredWakes(
  db: Database,
  endpointId: string,
): Promise<number> {
  const reaped = await db
    .update(wakeOperations)
    .set({
      status: "timed_out",
      failureCode: "wake_deadline_exceeded",
      updatedAt: sql`(datetime('now'))`,
    })
    .where(
      and(
        eq(wakeOperations.instanceEndpointId, endpointId),
        eq(wakeOperations.status, "in_flight"),
        sql`datetime(${wakeOperations.deadlineAt}) < datetime('now')`,
      ),
    )
    .returning({ id: wakeOperations.id });
  return reaped.length;
}

export type BeginWakeResult =
  | { role: "leader"; wake: WakeRow }
  | { role: "joiner"; wake: WakeRow };

/**
 * Claim the wake for this endpoint, or join the one already running.
 *
 * The INSERT is the claim. A caller that loses it is not an error case — it is
 * the common case under load, and it gets the winner's row so it can wait on
 * the same outcome instead of starting a second Run.
 */
export async function beginWake(
  db: Database,
  endpointId: string,
  now: Date = new Date(),
): Promise<BeginWakeResult> {
  await reapExpiredWakes(db, endpointId);

  const row = {
    id: `wake_${ulid()}`,
    instanceEndpointId: endpointId,
    status: "in_flight" as const,
    deadlineAt: new Date(now.getTime() + WAKE_DEADLINE_MS).toISOString(),
  };
  try {
    await db.insert(wakeOperations).values(row);
    return {
      role: "leader",
      wake: { ...row, failureCode: null },
    };
  } catch {
    // Lost the single-flight index. Somebody else is waking this endpoint.
    const existing = await currentWake(db, endpointId);
    if (existing) return { role: "joiner", wake: existing };
    // The winner finished between the failed insert and this read, so there is
    // no wake to join and none in flight. Try once more to lead; if that
    // fails too, a third party is now leading and this caller joins them.
    try {
      await db.insert(wakeOperations).values(row);
      return { role: "leader", wake: { ...row, failureCode: null } };
    } catch {
      const raced = await currentWake(db, endpointId);
      if (raced) return { role: "joiner", wake: raced };
      throw new Error("wake_claim_unresolvable");
    }
  }
}

/** The in-flight wake for this endpoint, if there is one. */
export async function currentWake(
  db: Database,
  endpointId: string,
): Promise<WakeRow | null> {
  const [row] = await db
    .select({
      id: wakeOperations.id,
      instanceEndpointId: wakeOperations.instanceEndpointId,
      status: wakeOperations.status,
      failureCode: wakeOperations.failureCode,
      deadlineAt: wakeOperations.deadlineAt,
    })
    .from(wakeOperations)
    .where(
      and(
        eq(wakeOperations.instanceEndpointId, endpointId),
        eq(wakeOperations.status, "in_flight"),
      ),
    )
    .orderBy(desc(wakeOperations.startedAt))
    .limit(1);
  return row ?? null;
}

/**
 * Finish a wake.
 *
 * Conditional on it still being in flight: a wake reaped for exceeding its
 * deadline must not be resurrected into `succeeded` by a leader that was slow
 * rather than dead. If the CAS fails the Run still exists and its route still
 * competes on generation — losing this write does not strand anything.
 */
export async function finishWake(
  db: Database,
  wakeId: string,
  outcome:
    | {
        status: "succeeded";
        runId: string;
        routeId: string;
        generation: number;
      }
    | { status: "failed"; failureCode: string },
): Promise<boolean> {
  const updated = await db
    .update(wakeOperations)
    .set(
      outcome.status === "succeeded"
        ? {
            status: "succeeded",
            runId: outcome.runId,
            runtimeRouteId: outcome.routeId,
            generation: outcome.generation,
            updatedAt: sql`(datetime('now'))`,
          }
        : {
            status: "failed",
            failureCode: outcome.failureCode,
            updatedAt: sql`(datetime('now'))`,
          },
    )
    .where(
      and(
        eq(wakeOperations.id, wakeId),
        eq(wakeOperations.status, "in_flight"),
      ),
    )
    .returning({ id: wakeOperations.id });
  return updated.length > 0;
}

export type WakeOutcome =
  | { ok: true; route: RuntimeRouteRow }
  | {
      ok: false;
      reason: "wake_failed" | "wake_timeout" | "launch_refused";
      detail?: unknown;
      /** For `launch_refused`: the launch's error code, narrowed by its
       *  reason when it has one (e.g. `managed_pool_no_capacity`). */
      failureCode?: string;
      retryAt?: number;
    };

export interface WakeDeps {
  launch?: (
    db: Database,
    env: AppEnv["Bindings"],
    analytics: RunAnalytics,
    input: { instanceId: string; userId: string },
  ) => Promise<WakeLaunchResult>;
  /** Injectable so a test does not sleep for real. */
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

/**
 * Bring an instance to a ready route, or say why not.
 *
 * P4-C's cold request in one call: resolve, and if there is nothing, wake and
 * wait. The answer is always the same SHAPE — this URL either serves or gives
 * a retryable reason — because a cold request must never turn into a different
 * URL. Redirecting to a Run-specific host would hand the person a link that
 * dies with the process, which is the whole thing P4-A exists to prevent.
 */
export async function ensureReadyRoute(
  db: Database,
  env: AppEnv["Bindings"],
  analytics: RunAnalytics,
  input: {
    instanceId: string;
    ownerUserId: string;
    waitMs?: number;
  },
  deps: WakeDeps = {},
): Promise<WakeOutcome> {
  const launch = deps.launch ?? launchInstanceRunForWake;
  const sleep =
    deps.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
  const now = deps.now ?? (() => Date.now());
  const waitMs = input.waitMs ?? COLD_REQUEST_WAIT_MS;

  const ready = await resolveReadyRoute(db, input.instanceId);
  if (ready) return { ok: true, route: ready };

  if (
    await platformPorts().platformPlacement.computeSandboxSelected(
      env,
      input.instanceId,
    )
  ) {
    const pending = await resolveLiveRoute(db, input.instanceId);
    if (
      pending?.status === "pending" &&
      pending.leaseId &&
      (await platformPorts().platformPlacement.ownsEndpoint(
        pending.localEndpoint,
      ))
    ) {
      const { runId, leaseId } = pending;
      return waitForRoute(db, input.instanceId, { waitMs, sleep, now,
        advance: () => platformPorts().platformPlacement
          .advanceRun(db, env, runId, leaseId).catch(() => false) });
    }
  }

  const endpoint = await ensureInstanceEndpoint(db, input.instanceId);
  const claim = await beginWake(db, endpoint.id);

  if (claim.role === "leader") {
    let launched: WakeLaunchResult;
    try {
      launched = await launch(db, env, analytics, {
        instanceId: input.instanceId,
        userId: input.ownerUserId,
      });
    } catch (error) {
      if (error instanceof AccountRunLimitError)
        await finishWake(db, claim.wake.id, {
          status: "failed",
          failureCode: "account_concurrency_limit",
        });
      throw error;
    }
    if (!launched.ok) {
      await finishWake(db, claim.wake.id, {
        status: "failed",
        failureCode: launched.retryAt === undefined
          ? launched.error
          : await platformPorts().platformPlacement.startFailureCode(
              launched.retryAt,
            ),
      });
      return {
        ok: false,
        reason: "launch_refused",
        detail: launched.error,
        failureCode: launched.reason ?? launched.error,
        retryAt: launched.retryAt,
      };
    }
    // The leader does NOT mark the wake succeeded here. A dispatched Run is
    // not a ready one; the Runner's ready report is what promotes the route,
    // and claiming success before that would tell a joiner to stop waiting for
    // something that has not happened.
    const outcome = await waitForRoute(db, input.instanceId, {
      waitMs,
      sleep,
      now,
      ...(launched.compute_sandbox
        ? { advance: () => platformPorts().platformPlacement
            .advanceRun(db, env, launched.run_id, launched.lease_id)
            .catch(() => false) } : {}),
    });
    if (outcome.ok) {
      await finishWake(db, claim.wake.id, {
        status: "succeeded",
        runId: launched.run_id,
        routeId: launched.runtime_route_id,
        generation: launched.runtime_route_generation,
      });
    } else {
      // Left in flight deliberately when the wait ran out: the Run may still
      // be starting, and its deadline — not this request's patience — decides
      // when the endpoint may be woken again.
      if (outcome.reason === "wake_failed") {
        await finishWake(db, claim.wake.id, {
          status: "failed",
          failureCode: "route_never_became_ready",
        });
      }
    }
    return outcome;
  }

  // The route decides reachability even if a different wake produced it.
  // A Sandbox quota refusal also terminates the wait for this wake.
  return waitForRoute(db, input.instanceId, {
    waitMs,
    sleep,
    now,
    sandboxWakeId: await platformPorts().platformPlacement.wakeTrackingEnabled(env)
      ? claim.wake.id
      : undefined,
  });
}

async function waitForRoute(
  db: Database,
  instanceId: string,
  options: {
    waitMs: number;
    sleep: (ms: number) => Promise<void>;
    now: () => number;
    sandboxWakeId?: string;
    advance?: () => Promise<boolean>;
  },
): Promise<WakeOutcome> {
  const deadline = options.now() + options.waitMs;
  for (;;) {
    const route = await resolveReadyRoute(db, instanceId);
    if (route) return { ok: true, route };
    if (options.sandboxWakeId) {
      const [wake] = await db.select({ failureCode: wakeOperations.failureCode })
        .from(wakeOperations).where(eq(wakeOperations.id, options.sandboxWakeId)).limit(1);
      const startFailure =
        await platformPorts().platformPlacement.startFailure(
          wake?.failureCode,
        );
      if (startFailure) {
        return {
          ok: false,
          reason: "launch_refused",
          failureCode: startFailure.code,
          retryAt: startFailure.resetAt,
        };
      }
    }
    if (options.now() >= deadline) {
      return { ok: false, reason: "wake_timeout" };
    }
    if (!await options.advance?.()) await options.sleep(POLL_INTERVAL_MS);
  }
}
