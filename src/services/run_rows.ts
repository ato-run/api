/**
 * The ONLY place a `runs` row is created.
 *
 * Why this module exists
 * ──────────────────────
 * The run funnel used to be instrumented lane by lane: whoever added a launch
 * path also remembered — or did not — to record it. Five different modules
 * inserted a run row, two of them recorded anything, and which of the five a
 * request reached depended on FEATURE GATES THAT DIFFER BY ENVIRONMENT
 * (`snapshotRegistryEnabled`, `launchesEnabled`, guest policy). Staging and
 * production therefore ran different lanes, a funnel verified end-to-end on
 * staging recorded nothing in production, and no diff showed it: every line of
 * the instrumentation was present and correct, just not on the lane production
 * actually took.
 *
 * So the recording is attached to the one fact every lane shares — the run row
 * itself. A launch that inserts a row is a launch that started, and there is no
 * way to insert one without going through here. `src/tests/node/
 * run-insert-chokepoint.test.ts` fails the build if a direct `db.insert(runs)`
 * reappears anywhere else.
 *
 * What is NOT here, and why
 * ─────────────────────────
 * `run_click` stays at each user-facing entry point. It has to count attempts
 * that never become a run (paywalled, rate-limited, no eligible runner) — and
 * those, by definition, never reach an insert. The funnel's top must not depend
 * on the outcome of its own next step.
 *
 * `launch_ready` for a runner-backed run is recorded where the runner reports
 * it (`recordRunOutcome` below, called from every lease ack). A row born
 * `ready` — a local placement, which never polls and never acks — is recorded
 * here, because for that lane insertion IS the ready transition.
 */

import { and, eq, getTableColumns, sql } from "drizzle-orm";

import type { Bindings } from "../bindings";
import type { Database } from "../db";
import { runs } from "../db/schema";
import {
  AccountRunLimitError,
  accountRunCount,
  resolveAccountRunLimit,
} from "./account_run_concurrency";
import {
  DETACHED_BACKGROUND,
  runInBackground,
  type BackgroundWork,
} from "../core/background";
import { platformPorts } from "../core/platform_ports";

/** The insert shape of the `runs` table, straight from the schema. */
export type NewRunRow = typeof runs.$inferInsert;

/**
 * How a run write reaches the telemetry writer.
 *
 * `request` is only ever the LAST-RESORT bucket seed (a run that carries a user
 * id buckets identically without it), so a caller with no request in hand —
 * a builder ack, a reaper — passes null rather than inventing one.
 */
export interface RunAnalytics {
  request: Request | null;
  background: BackgroundWork | { executionCtx: ExecutionContext };
  /** RunOrigin (analytics only) — where this run was initiated from, stored on
   *  the `launch_started.payload.origin` so traffic sources can attribute the
   *  compute lane. Never feeds authz or billing. */
  origin?: string | null;
}

/** From a Hono context: both halves come from the same request. */
export function runAnalytics(c: {
  executionCtx: ExecutionContext;
  req: { raw: Request };
}): RunAnalytics {
  return { request: c.req.raw, background: c } satisfies RunAnalytics;
}

/** Same as `runAnalytics`, but carrying the initiating RunOrigin. */
export function runAnalyticsWithOrigin(
  c: {
    executionCtx: ExecutionContext;
    req: { raw: Request };
  },
  origin: string | null | undefined,
): RunAnalytics {
  return {
    request: c.req.raw,
    background: c,
    origin: origin ?? null,
  } satisfies RunAnalytics;
}

/**
 * No request lifecycle at all — a reaper, a queue consumer, a test driving a
 * service directly. The write is AWAITED rather than dropped: the point of the
 * chokepoint is that there is no configuration under which a run row is created
 * and nothing is recorded.
 */
export const DETACHED_RUN_ANALYTICS: RunAnalytics = {
  request: null,
  background: DETACHED_BACKGROUND,
};

/**
 * Insert a run row and record that a launch started.
 *
 * The recording happens AFTER the insert resolves: a launch that failed to
 * persist did not start. It cannot fail the caller — `recordServerEvent`
 * swallows its own errors — and it does not delay the response when the
 * runtime can carry it past one.
 */
export async function insertRunRow(
  db: Database,
  env: Bindings,
  analytics: RunAnalytics,
  values: NewRunRow,
): Promise<void> {
  if (
    env.ACCOUNT_RUN_CONCURRENCY_ENABLED === "true" &&
    values.userId &&
    ["cloud", "external-runner"].includes(values.placement) &&
    ![
      "failed",
      "stopped",
      "cancelled",
      "canceled",
      "completed",
      "finished",
      "destroyed",
    ].includes(values.status ?? "queued")
  ) {
    const policy = await resolveAccountRunLimit(db, values.userId);
    const columns = getTableColumns(runs);
    const entries = Object.entries(values).filter(
      ([, value]) => value !== undefined,
    );
    // The capacity check and reservation are one serialized D1 statement.
    const inserted = await db.all<{ id: string }>(sql`INSERT INTO ${runs}
      (${sql.join(
        entries.map(([key]) =>
          sql.identifier(columns[key as keyof typeof columns].name),
        ),
        sql`, `,
      )})
      SELECT ${sql.join(
        entries.map(([, value]) => sql`${value}`),
        sql`, `,
      )}
      WHERE ${await accountRunCount(values.userId)} < ${policy.limit}
      RETURNING id`);
    if (inserted.length !== 1)
      throw new AccountRunLimitError(policy.limit, policy.plan);
  } else {
    await db.insert(runs).values(values);
  }

  const capsuleId = values.capsuleId ?? null;
  const userId = values.userId ?? null;
  await runInBackground(analytics.background, async () => {
    await platformPorts().events.record(env, analytics.request, {
      kind: "launch_started",
      capsuleId,
      launchId: values.id,
      userId,
      ...(analytics.origin
        ? { payload: { origin: analytics.origin, execution_kind: "compute" } }
        : { payload: { execution_kind: "compute" } }),
    });
    // A run row born `ready` is ready: the local placement hands off to the
    // desktop companion and never reports back, so a ready recorded only from
    // a later transition would miss that lane entirely.
    if (values.status === "ready") {
      for (const kind of ["launch_ready", "live_session_started"] as const) {
        await platformPorts().events.record(env, analytics.request, {
          kind,
          capsuleId,
          launchId: values.id,
          userId,
        });
      }
    }
  });
}

/**
 * Close a Run whose row was allocated but which never acquired a runtime
 * assignment. Keeping it `queued` would claim work still exists and lets
 * repeated wake failures accumulate immortal pseudo-Runs.
 */
export async function failRunBeforeAssignment(
  db: Database,
  env: Bindings,
  analytics: RunAnalytics,
  input: { runId: string; reasonCode: string; detail?: unknown },
): Promise<boolean> {
  const now = new Date().toISOString();
  const [failed] = await db
    .update(runs)
    .set({
      status: "failed",
      errorJson: JSON.stringify({
        code: input.reasonCode,
        message: "The Run could not acquire a runtime assignment.",
        // The narrower dispatch-time cause (writer/spec kind + code). The
        // coarse reasonCode alone cannot tell a held state writer from a bad
        // spec — which is the difference between "runner gone" and "broken
        // bundle" without a log line to read.
        ...(input.detail === undefined ? {} : { detail: input.detail }),
      }),
      updatedAt: now,
    })
    .where(and(eq(runs.id, input.runId), eq(runs.status, "queued")))
    .returning({ id: runs.id });
  if (!failed) return false;
  await recordRunOutcome(db, env, analytics, {
    runId: input.runId,
    outcome: "failed",
    reasonCode: input.reasonCode,
  });
  return true;
}

/** Terminal outcomes a runner can report for a run it was handed. */
export type RunOutcome = "ready" | "failed";

const OUTCOME_EVENTS = {
  ready: ["launch_ready", "live_session_started"],
  failed: ["launch_failed"],
} as const;

/**
 * Record the outcome a runner reported for a run.
 *
 * Every lease ack path funnels through here — `/v1/runner-leases/:id/status`,
 * `/v1/runner-leases/:id/ready` (the restore-snapshot fast path, which is what
 * the free-preview lane uses and which recorded nothing at all) and the agent
 * job ack. Callers that already hold the run row pass `capsuleId`/`userId` to
 * skip the lookup; the ready ack is on the runner's critical path and was
 * deliberately reduced to two D1 round-trips, so this must not add one.
 *
 * Call it ONLY for a transition this request actually won. A raced duplicate
 * ack whose conditional write was a no-op did not make the run ready — the
 * report that won owns the event.
 */
export async function recordRunOutcome(
  db: Database,
  env: Bindings,
  analytics: RunAnalytics,
  params: {
    runId: string;
    outcome: RunOutcome;
    capsuleId?: string | null;
    userId?: string | null;
    /** Typed failure reason; never free text, never an exception body. */
    reasonCode?: string;
  },
): Promise<void> {
  let capsuleId = params.capsuleId ?? null;
  let userId = params.userId ?? null;
  if (params.capsuleId === undefined) {
    const row = (
      await db
        .select({ capsuleId: runs.capsuleId, userId: runs.userId })
        .from(runs)
        .where(eq(runs.id, params.runId))
        .limit(1)
    )[0];
    capsuleId = row?.capsuleId ?? null;
    userId = row?.userId ?? null;
  }

  await runInBackground(analytics.background, async () => {
    for (const kind of OUTCOME_EVENTS[params.outcome]) {
      await platformPorts().events.record(env, analytics.request, {
        kind,
        capsuleId,
        launchId: params.runId,
        userId,
        payload:
          params.outcome === "failed"
            ? { reason_code: params.reasonCode ?? "unknown" }
            : {},
      });
    }
  });
}
