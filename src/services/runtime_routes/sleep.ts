/**
 * P4-D — idle sleep.
 *
 * An App nobody is using should not hold a Runner. But the ORDER of a sleep is
 * the whole correctness argument, and it is easy to get exactly backwards:
 *
 *     stop choosing this route for new requests
 *       -> ask the Run to stop
 *       -> the Runner drains, kills the process subtree, and only THEN packs
 *          state, CASes the InstanceState head and releases the writer fence
 *       -> the route detaches with the Run's teardown
 *
 * The first step is why `draining` exists as a status distinct from
 * `detached`. A request arriving mid-sleep must not be handed to the process
 * being drained; it wakes a NEW Run on the same URL, and the person never
 * learns that anything was being shut down.
 *
 * The packing order — process subtree zero BEFORE state is packed — is P3's,
 * not a new invention here. A state packed while the process still lives is a
 * state captured mid-write, and the corruption surfaces on the NEXT wake, far
 * from its cause. This module therefore does not pack anything itself: it asks
 * the existing stop to run, and that path is the one that already sequences
 * the seal correctly.
 */

import { and, desc, eq } from "drizzle-orm";

import type { Bindings } from "../../bindings";
import type { createDb } from "../../db";
import { computeInstanceRuns, runs, runtimeRoutes } from "../../db/schema";
import { platformPorts } from "../../core/platform_ports";
import { performRunStop } from "../run_stop";
import {
  detachRoutesForRun,
  findIdleRoutes,
  markRouteDraining,
  resolveLiveRoute,
} from "./routes";

type Database = ReturnType<typeof createDb>;

/**
 * How long an App may sit unused before it is put to sleep.
 *
 * Long enough that a person reading a page, thinking, and coming back does not
 * pay a wake; short enough that an abandoned tab does not hold a Runner all
 * day.
 */
export const DEFAULT_IDLE_MS = 15 * 60_000;

export interface SleepOutcome {
  routeId: string;
  runId: string;
  slept: boolean;
  reason?: string;
}

/**
 * Put one route's Run to sleep.
 *
 * Draining first. If the drain CAS fails, something else already moved this
 * route — a newer wake superseded it, or a stop is already running — and there
 * is nothing here to do.
 */
export async function sleepRoute(
  db: Database,
  route: { id: string; runId: string },
  env?: Bindings,
): Promise<SleepOutcome> {
  const drained = await markRouteDraining(db, route.id);
  if (!drained) {
    return {
      routeId: route.id,
      runId: route.runId,
      slept: false,
      reason: "route_not_ready",
    };
  }

  const [run] = await db
    .select({ id: runs.id, status: runs.status, placement: runs.placement })
    .from(runs)
    .where(eq(runs.id, route.runId))
    .limit(1);
  if (!run) {
    // The route outlived its Run row. Draining already took it out of
    // resolution, and the next wake installs a newer generation over it.
    return {
      routeId: route.id,
      runId: route.runId,
      slept: false,
      reason: "run_not_found",
    };
  }

  try {
    // Graceful, never forced. A forced stop skips the drain and the seal, and
    // the state a person just typed is exactly what would be lost.
    await performRunStop(db, run, { force: false, env });
    return { routeId: route.id, runId: route.runId, slept: true };
  } catch (error) {
    // The route stays `draining`: it is out of resolution, so nothing is
    // served from a Run that was asked to stop, and the next sweep or the
    // existing stale-stop finalizer closes it out. Resurrecting it to `ready`
    // here would send traffic back into a teardown.
    return {
      routeId: route.id,
      runId: route.runId,
      slept: false,
      reason: error instanceof Error ? error.message : "stop_failed",
    };
  }
}

/**
 * Stop the newest live Run even when policy changes while it is still
 * starting. A pending route is detached before the stop request, so a late
 * ready report cannot publish authority from the superseded policy.
 */
export async function stopInstanceRuntime(
  db: Database,
  instanceId: string,
  env?: Bindings,
): Promise<SleepOutcome | null> {
  const route = await resolveLiveRoute(db, instanceId);
  if (!route) {
    // Compute the platform operates itself may still be starting without a
    // ready route; a self-hosted installation never has one.
    const pending =
      await platformPorts().platformPlacement.stopPendingInstanceRun(
        db,
        env,
        instanceId,
      );
    if (!pending) return null;
    return { ...pending, slept: true };
  }
  if (route.status === "ready") return sleepRoute(db, route, env);
  const [run] = await db
    .select({ id: runs.id, status: runs.status, placement: runs.placement })
    .from(runs)
    .where(eq(runs.id, route.runId))
    .limit(1);
  if (!run || !(await platformPorts().platformPlacement.ownsPlacement(run.placement)))
    await detachRoutesForRun(db, route.runId);
  if (!run) {
    return {
      routeId: route.id,
      runId: route.runId,
      slept: false,
      reason: "run_not_found",
    };
  }
  await performRunStop(db, run, { force: false, env });
  return { routeId: route.id, runId: route.runId, slept: true };
}

/**
 * Sleep every App that has gone quiet.
 *
 * Bounded per invocation: a sweep that tried to stop everything at once would
 * make one slow Runner delay every other App's teardown.
 */
export async function sleepIdleInstances(
  db: Database,
  options: { idleMs?: number; limit?: number; now?: Date; env?: Bindings } = {},
): Promise<SleepOutcome[]> {
  const idle = await findIdleRoutes(
    db,
    options.idleMs ?? DEFAULT_IDLE_MS,
    options.limit ?? 20,
    options.now ?? new Date(),
  );
  const outcomes: SleepOutcome[] = [];
  for (const route of idle) {
    outcomes.push(await sleepRoute(db, route, options.env));
  }
  return outcomes;
}
