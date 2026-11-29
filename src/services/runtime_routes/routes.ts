/**
 * P4-A — the Stable Instance Endpoint, and the ephemeral route to a Run.
 *
 * The identity this module exists to keep apart:
 *
 *     InstanceEndpoint   permanent. What a URL means.
 *     RuntimeRoute       ephemeral. Where it currently points.
 *
 * Runs die, get replaced, and race each other. An Instance must not.
 *
 * ## Why there is no `active_run_id`
 *
 * The obvious design is one authoritative pointer on the instance. It fails on
 * who writes it: whoever wins a wake sets it, whoever notices a death clears
 * it, and both of those are Runners that may themselves be gone mid-write. The
 * pointer then reads "running" forever, or gets cleared by a straggler after a
 * newer Run already claimed it.
 *
 * `generation` removes the pen. Installing a route allocates the next
 * generation under a UNIQUE constraint, so two installers cannot both win. The
 * current route is the HIGHEST generation that reached `ready`. A late report
 * from an older generation is refused because its generation is no longer the
 * newest — not because it was slow, and not because someone remembered to
 * clean up after it.
 */

import { and, desc, eq, inArray, sql } from "drizzle-orm";
import { ulid } from "ulid";

import { selectInD1Chunks } from "../../db/batch";
import type { createDb } from "../../db";
import {
  instanceEndpoints,
  instanceRuntimePolicies,
  runtimeRoutes,
} from "../../db/schema";

type Database = ReturnType<typeof createDb>;

/** The export every single-port workload publishes. */
export const DEFAULT_EXPORT_NAME = "http";

/** Statuses a route can be in while it still matters to routing. */
export const LIVE_ROUTE_STATUSES = ["pending", "ready", "draining"] as const;

export type RouteStatus = "pending" | "ready" | "draining" | "detached";

export interface InstanceEndpointRow {
  id: string;
  computeInstanceId: string;
  exportName: string;
}

export interface RuntimeRouteRow {
  id: string;
  instanceEndpointId: string;
  runId: string;
  runnerId: string | null;
  leaseId: string | null;
  localEndpoint: string;
  generation: number;
  status: string;
}

/**
 * The endpoint for (instance, export), creating it if this is the first time.
 *
 * Idempotent, and safe to race: the UNIQUE index decides, and a loser re-reads
 * the winner's row rather than failing. An endpoint is created once in an
 * instance's life and read on every request after that.
 */
export async function ensureInstanceEndpoint(
  db: Database,
  computeInstanceId: string,
  exportName: string = DEFAULT_EXPORT_NAME,
): Promise<InstanceEndpointRow> {
  const existing = await findInstanceEndpoint(db, computeInstanceId, exportName);
  if (existing) return existing;

  const row = {
    id: `iep_${ulid()}`,
    computeInstanceId,
    exportName,
  };
  try {
    await db.insert(instanceEndpoints).values(row);
    return row;
  } catch (error) {
    // Lost the race. The winner's row is the answer — an endpoint has no
    // content of its own to disagree about.
    const winner = await findInstanceEndpoint(db, computeInstanceId, exportName);
    if (winner) return winner;
    throw error;
  }
}

export async function findInstanceEndpoint(
  db: Database,
  computeInstanceId: string,
  exportName: string = DEFAULT_EXPORT_NAME,
): Promise<InstanceEndpointRow | null> {
  const [row] = await db
    .select({
      id: instanceEndpoints.id,
      computeInstanceId: instanceEndpoints.computeInstanceId,
      exportName: instanceEndpoints.exportName,
    })
    .from(instanceEndpoints)
    .where(
      and(
        eq(instanceEndpoints.computeInstanceId, computeInstanceId),
        eq(instanceEndpoints.exportName, exportName),
      ),
    )
    .limit(1);
  return row ?? null;
}

/**
 * Whether this instance is served by a process at all.
 *
 * An instance with no endpoint is a Static App: the artifact IS the answer and
 * there is nothing to route to. Deciding lane membership by the presence of an
 * endpoint keeps the two paths disjoint without adding a `kind` column that
 * could disagree with the rows themselves.
 */
export async function instanceHasEndpoint(
  db: Database,
  computeInstanceId: string,
): Promise<boolean> {
  const [row] = await db
    .select({ id: instanceEndpoints.id })
    .from(instanceEndpoints)
    .where(eq(instanceEndpoints.computeInstanceId, computeInstanceId))
    .limit(1);
  return Boolean(row);
}

export interface InstallRouteInput {
  endpointId: string;
  runId: string;
  runnerId?: string | null;
  leaseId?: string | null;
  /**
   * Optional at install time: a wake allocates its generation before the
   * process is listening, so the address is filled in by `markRouteReady`.
   */
  localEndpoint?: string;
}

/**
 * Install a route for a Run, at a fresh generation.
 *
 * The generation is `max + 1` under a UNIQUE constraint, so if two wakes
 * install concurrently exactly one of them gets each number and neither can
 * silently overwrite the other. The caller learns its generation and must
 * present it again to make the route ready — a wake that was superseded while
 * it was starting cannot install itself over the winner.
 *
 * The route starts `pending`: installed is not serving.
 */
export async function installRuntimeRoute(
  db: Database,
  input: InstallRouteInput,
): Promise<RuntimeRouteRow> {
  const [highest] = await db
    .select({ generation: runtimeRoutes.generation })
    .from(runtimeRoutes)
    .where(eq(runtimeRoutes.instanceEndpointId, input.endpointId))
    .orderBy(desc(runtimeRoutes.generation))
    .limit(1);

  const row = {
    id: `rrt_${ulid()}`,
    instanceEndpointId: input.endpointId,
    runId: input.runId,
    runnerId: input.runnerId ?? null,
    leaseId: input.leaseId ?? null,
    localEndpoint: input.localEndpoint ?? "",
    generation: (highest?.generation ?? 0) + 1,
    status: "pending" as const,
  };
  await db.insert(runtimeRoutes).values(row);
  return row;
}

export type RouteReadyResult =
  | { ok: true; route: RuntimeRouteRow }
  | { ok: false; reason: "not_found" | "superseded" | "not_pending" };

/**
 * Promote a pending route to `ready`, and retire every older one.
 *
 * Two conditions, both necessary:
 *
 *   - the route is still `pending`. A route that was detached while its Run was
 *     starting must not resurrect itself by reporting ready.
 *   - it is still the highest generation. This is the stale-wake refusal: a
 *     slow Run whose endpoint has since been claimed by a newer wake loses,
 *     without anyone having had to kill it first.
 *
 * The promotion and the retirement of older routes are two statements, and D1
 * has no interactive transaction to wrap them in. The order is chosen so the
 * failure between them is harmless: promote FIRST, then retire. A crash in
 * between leaves an older route still `ready` alongside the new one, and
 * resolution takes the highest generation, so the newest still wins. The
 * reverse order would leave a window with NO ready route at all.
 */
export async function markRouteReady(
  db: Database,
  routeId: string,
  /**
   * Where the Runner actually bound, learned only now.
   *
   * A route is installed when a wake STARTS, because that is when its
   * generation has to be allocated — the generation is what makes concurrent
   * wakes single-flight. The port is not known until the process is listening,
   * so it arrives here.
   */
  localEndpoint?: string,
): Promise<RouteReadyResult> {
  const [route] = await db
    .select()
    .from(runtimeRoutes)
    .where(eq(runtimeRoutes.id, routeId))
    .limit(1);
  if (!route) return { ok: false, reason: "not_found" };
  if (route.status !== "pending") return { ok: false, reason: "not_pending" };

  const [highest] = await db
    .select({ generation: runtimeRoutes.generation })
    .from(runtimeRoutes)
    .where(eq(runtimeRoutes.instanceEndpointId, route.instanceEndpointId))
    .orderBy(desc(runtimeRoutes.generation))
    .limit(1);
  if ((highest?.generation ?? 0) > route.generation) {
    return { ok: false, reason: "superseded" };
  }

  // CAS: still pending, still the newest generation. A concurrent install that
  // landed between the read and here bumps the max, and this UPDATE's own
  // generation guard rejects the promotion.
  const promoted = await db
    .update(runtimeRoutes)
    .set({
      status: "ready",
      ...(localEndpoint ? { localEndpoint } : {}),
      updatedAt: sql`(datetime('now'))`,
    })
    .where(
      and(
        eq(runtimeRoutes.id, routeId),
        eq(runtimeRoutes.status, "pending"),
        sql`${runtimeRoutes.generation} = (
          SELECT MAX(generation) FROM runtime_routes
          WHERE instance_endpoint_id = ${route.instanceEndpointId}
        )`,
      ),
    )
    .returning({ id: runtimeRoutes.id });
  if (promoted.length === 0) return { ok: false, reason: "superseded" };

  // Older routes stop being chosen. Detached rather than draining: their Runs
  // are gone or going, and a route to a Run nobody is stopping is a route to
  // nothing.
  await db
    .update(runtimeRoutes)
    .set({ status: "detached", updatedAt: sql`(datetime('now'))` })
    .where(
      and(
        eq(runtimeRoutes.instanceEndpointId, route.instanceEndpointId),
        inArray(runtimeRoutes.status, ["pending", "ready", "draining"]),
        sql`${runtimeRoutes.generation} < ${route.generation}`,
      ),
    );

  return {
    ok: true,
    route: {
      ...route,
      status: "ready",
      localEndpoint: localEndpoint ?? route.localEndpoint,
    },
  };
}

/**
 * The route that serves this endpoint right now, or null.
 *
 * The highest READY generation. Nothing else is consulted — not the instance,
 * not a Run's own opinion of itself, not a lease. Those can all be stale in
 * ways this cannot: a row that says `ready` at the newest generation was put
 * there by the winner of the only race that decides this.
 */
export async function resolveReadyRoute(
  db: Database,
  computeInstanceId: string,
  exportName: string = DEFAULT_EXPORT_NAME,
): Promise<RuntimeRouteRow | null> {
  const [row] = await db
    .select({
      id: runtimeRoutes.id,
      instanceEndpointId: runtimeRoutes.instanceEndpointId,
      runId: runtimeRoutes.runId,
      runnerId: runtimeRoutes.runnerId,
      leaseId: runtimeRoutes.leaseId,
      localEndpoint: runtimeRoutes.localEndpoint,
      generation: runtimeRoutes.generation,
      status: runtimeRoutes.status,
    })
    .from(runtimeRoutes)
    .innerJoin(
      instanceEndpoints,
      eq(instanceEndpoints.id, runtimeRoutes.instanceEndpointId),
    )
    .where(
      and(
        eq(instanceEndpoints.computeInstanceId, computeInstanceId),
        eq(instanceEndpoints.exportName, exportName),
        eq(runtimeRoutes.status, "ready"),
      ),
    )
    .orderBy(desc(runtimeRoutes.generation))
    .limit(1);
  return row ?? null;
}

/** Newest route whose Run still needs an explicit stop, including startup. */
export async function resolveLiveRoute(
  db: Database,
  computeInstanceId: string,
  exportName: string = DEFAULT_EXPORT_NAME,
): Promise<RuntimeRouteRow | null> {
  const [row] = await db
    .select({
      id: runtimeRoutes.id,
      instanceEndpointId: runtimeRoutes.instanceEndpointId,
      runId: runtimeRoutes.runId,
      runnerId: runtimeRoutes.runnerId,
      leaseId: runtimeRoutes.leaseId,
      localEndpoint: runtimeRoutes.localEndpoint,
      generation: runtimeRoutes.generation,
      status: runtimeRoutes.status,
    })
    .from(runtimeRoutes)
    .innerJoin(
      instanceEndpoints,
      eq(instanceEndpoints.id, runtimeRoutes.instanceEndpointId),
    )
    .where(
      and(
        eq(instanceEndpoints.computeInstanceId, computeInstanceId),
        eq(instanceEndpoints.exportName, exportName),
        inArray(runtimeRoutes.status, [...LIVE_ROUTE_STATUSES]),
      ),
    )
    .orderBy(desc(runtimeRoutes.generation))
    .limit(1);
  return row ?? null;
}

/**
 * The route this Run installed and has not yet made ready, if any.
 *
 * A Run publishes one endpoint, so there is at most one. Returns nothing for a
 * Run whose route was superseded or detached while it was starting — which is
 * the point: a straggler must not find a route to promote.
 */
export async function findPendingRouteForRun(
  db: Database,
  runId: string,
): Promise<RuntimeRouteRow | null> {
  const [row] = await db
    .select({
      id: runtimeRoutes.id,
      instanceEndpointId: runtimeRoutes.instanceEndpointId,
      runId: runtimeRoutes.runId,
      runnerId: runtimeRoutes.runnerId,
      leaseId: runtimeRoutes.leaseId,
      localEndpoint: runtimeRoutes.localEndpoint,
      generation: runtimeRoutes.generation,
      status: runtimeRoutes.status,
    })
    .from(runtimeRoutes)
    .where(
      and(eq(runtimeRoutes.runId, runId), eq(runtimeRoutes.status, "pending")),
    )
    .limit(1);
  return row ?? null;
}

/**
 * How stale `last_request_at` may get before the request path writes it again.
 *
 * The idle threshold is minutes and this is seconds, so the recorded time is
 * accurate to far better than the decision that reads it — while a busy App
 * writes once per interval instead of once per request.
 */
export const ACTIVITY_WRITE_INTERVAL_MS = 30_000;

/**
 * Record that this route just carried a request.
 *
 * Throttled, and meant to be called WITHOUT being awaited by the response
 * path: an idle timer that cost a synchronous write per request would make
 * every request slower in order to make sleeping cheaper, which is the wrong
 * trade for the only thing a person actually experiences.
 */
export async function touchRoute(
  db: Database,
  route: { id: string; lastRequestAt?: string | null },
  now: Date = new Date(),
): Promise<boolean> {
  if (route.lastRequestAt) {
    const age = now.getTime() - new Date(route.lastRequestAt).getTime();
    if (Number.isFinite(age) && age < ACTIVITY_WRITE_INTERVAL_MS) return false;
  }
  await db
    .update(runtimeRoutes)
    .set({ lastRequestAt: now.toISOString() })
    .where(eq(runtimeRoutes.id, route.id));
  return true;
}

/**
 * Stop choosing this route for new requests, without tearing it down.
 *
 * The FIRST step of a sleep, and the reason `draining` exists as a distinct
 * status. A request arriving during a sleep must not be handed to the process
 * that is being drained — it wakes a new Run instead, on the same URL, and the
 * person never learns that anything was being shut down.
 *
 * CAS'd on `ready`: a route already detached, or one that never got there, is
 * not drained again.
 */
export async function markRouteDraining(
  db: Database,
  routeId: string,
): Promise<boolean> {
  const updated = await db
    .update(runtimeRoutes)
    .set({ status: "draining", updatedAt: sql`(datetime('now'))` })
    .where(and(eq(runtimeRoutes.id, routeId), eq(runtimeRoutes.status, "ready")))
    .returning({ id: runtimeRoutes.id });
  return updated.length > 0;
}

/**
 * Ready routes that have gone quiet, oldest first.
 *
 * A route that has never carried a request is judged by when it was created:
 * a Run that came up and was never used is exactly as idle as one that was.
 */
export async function findIdleRoutes(
  db: Database,
  idleMs: number,
  limit = 20,
  now: Date = new Date(),
): Promise<RuntimeRouteRow[]> {
  const cutoff = new Date(now.getTime() - idleMs).toISOString();
  return db
    .select({
      id: runtimeRoutes.id,
      instanceEndpointId: runtimeRoutes.instanceEndpointId,
      runId: runtimeRoutes.runId,
      runnerId: runtimeRoutes.runnerId,
      leaseId: runtimeRoutes.leaseId,
      localEndpoint: runtimeRoutes.localEndpoint,
      generation: runtimeRoutes.generation,
      status: runtimeRoutes.status,
    })
    .from(runtimeRoutes)
    .where(
      and(
        eq(runtimeRoutes.status, "ready"),
        sql`COALESCE(${runtimeRoutes.lastRequestAt}, ${runtimeRoutes.createdAt}) < ${cutoff}`,
        sql`NOT EXISTS (
          SELECT 1
          FROM ${instanceRuntimePolicies}
          INNER JOIN ${instanceEndpoints}
            ON ${instanceEndpoints.computeInstanceId} = ${instanceRuntimePolicies.computeInstanceId}
          WHERE ${instanceEndpoints.id} = ${runtimeRoutes.instanceEndpointId}
            AND ${instanceRuntimePolicies.mode} = 'always_on'
            AND ${instanceRuntimePolicies.desiredState} = 'running'
        )`,
      ),
    )
    .orderBy(runtimeRoutes.lastRequestAt)
    .limit(limit);
}

/**
 * Retire every live route a Run holds.
 *
 * Called when a Run stops, is reclaimed, or its Runner is declared dead. Safe
 * to call more than once and safe to call for a Run that never had a route —
 * teardown paths run in circumstances where nobody can promise it happens
 * exactly once.
 */
export async function detachRoutesForRun(
  db: Database,
  runId: string,
): Promise<number> {
  const detached = await db
    .update(runtimeRoutes)
    .set({ status: "detached", updatedAt: sql`(datetime('now'))` })
    .where(
      and(
        eq(runtimeRoutes.runId, runId),
        inArray(runtimeRoutes.status, [...LIVE_ROUTE_STATUSES]),
      ),
    )
    .returning({ id: runtimeRoutes.id });
  return detached.length;
}

/** Retire every live route on a Runner. For Runner death and reclamation. */
export async function detachRoutesForRunner(
  db: Database,
  runnerId: string,
): Promise<number> {
  const detached = await db
    .update(runtimeRoutes)
    .set({ status: "detached", updatedAt: sql`(datetime('now'))` })
    .where(
      and(
        eq(runtimeRoutes.runnerId, runnerId),
        inArray(runtimeRoutes.status, [...LIVE_ROUTE_STATUSES]),
      ),
    )
    .returning({ id: runtimeRoutes.id });
  return detached.length;
}

/**
 * The runtime state a UI should show, DERIVED and never stored.
 *
 * `compute_instances.status` persists what an owner decided — available,
 * suspended, deleting. Whether a process happens to be up right now is not a
 * decision anyone made; it is a reading. Persisting it would create a second
 * truth that goes stale exactly when it matters, which is when a Runner died
 * without telling anyone.
 */
export type RuntimeState = "sleeping" | "starting" | "ready" | "degraded";

export async function deriveRuntimeState(
  db: Database,
  computeInstanceId: string,
  exportName: string = DEFAULT_EXPORT_NAME,
): Promise<RuntimeState> {
  return (
    (await readInstanceRuntimeStates(db, [computeInstanceId], exportName)).get(
      computeInstanceId,
    ) ?? "ready"
  );
}

/** Missing entries have no process endpoint. Only the selected export's newest
 * live generation determines its state; a newer detached route does not win. */
export async function readInstanceRuntimeStates(
  db: Database,
  instanceIds: string[],
  exportName: string = DEFAULT_EXPORT_NAME,
): Promise<Map<string, RuntimeState>> {
  const latestLive = db
    .select({ id: runtimeRoutes.id })
    .from(runtimeRoutes)
    .where(
      and(
        eq(runtimeRoutes.instanceEndpointId, instanceEndpoints.id),
        inArray(runtimeRoutes.status, [...LIVE_ROUTE_STATUSES]),
      ),
    )
    .orderBy(desc(runtimeRoutes.generation))
    .limit(1);
  const rows = await selectInD1Chunks(
    [...new Set(instanceIds)],
    (ids) =>
      db
        .select({
          instanceId: instanceEndpoints.computeInstanceId,
          exportName: instanceEndpoints.exportName,
          status: runtimeRoutes.status,
        })
        .from(instanceEndpoints)
        .leftJoin(runtimeRoutes, eq(runtimeRoutes.id, latestLive))
        .where(inArray(instanceEndpoints.computeInstanceId, ids)),
    { reservedParams: 4 },
  );
  const result = new Map<string, RuntimeState>();
  for (const row of rows) {
    if (!result.has(row.instanceId)) result.set(row.instanceId, "ready");
    if (row.exportName === exportName)
      result.set(
        row.instanceId,
        row.status === null
          ? "sleeping"
          : row.status === "ready"
            ? "ready"
            : row.status === "pending"
              ? "starting"
              : "degraded",
      );
  }
  return result;
}
