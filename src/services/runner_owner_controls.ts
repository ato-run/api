/**
 * Owner-scoped Runner usage controls (ISSUE-07 / PR-07).
 *
 * P1 self-host owners need a WEB path to stop offering capacity and to stop
 * what they are running, without an operator (ato-admin) and without any
 * host-OS command surface:
 *
 *   usage  → read the caller's OWN runner usage (drained state, how many of the
 *            caller's leases are active on it, which Surface it serves, and the
 *            server-owned management classification)
 *   drain  → drained_at = now: the runner takes NO new leases; its existing
 *            in-flight leases keep running. Same meaning the operator
 *            (ato-admin) drain already has — this path only changes WHO may set
 *            it, not what it means.
 *   undrain→ drained_at = null
 *   stop   → request a stop for the caller's active leases on this runner
 *            through the SAME two-phase stop implementation the owner stop
 *            (POST /v1/runs/:id/stop) uses. The API records the request; the
 *            runner tears the workload down and acks. Nothing here reaches the
 *            host OS.
 *
 * Boundary rules (fail closed):
 *   - Ownership is the ONLY authority: a runner that is not owned by the caller
 *     is answered as "not found", so another account cannot learn that a given
 *     runner id exists. There is no management_kind filter on purpose — a runner
 *     that belongs to this account is the account's to drain, whichever kind it
 *     is; the operator's ato-admin path is untouched and still handles
 *     ato_managed inventory on its own.
 *   - Every count/authority below is CALLER-SCOPED. A runner can serve other
 *     tenants (shared Activities later on), so exposing a total open-lease count
 *     or stopping a lease we do not own would both leak and overreach.
 *   - A revoked runner keeps its usage readable (view-only) but refuses every
 *     mutation: a revoked credential must not be given control requests.
 *   - No token, token hash, public_base_url, host or address is returned. The
 *     Surface is reported as a coarse local / remote / unknown classification.
 */
import { and, desc, eq, inArray, sql } from "drizzle-orm";

import type { Database } from "../db";
import {
  computeInstanceRuns,
  runnerDevices,
  runnerLeases,
  runs,
} from "../db/schema";
import { OPEN_LEASE_STATUSES } from "../routes/runners";
import { PERSON_MAY_USE_INSTANCE_SQL } from "./compute_instances/instance_use";
import { instanceDisplayNameForViewer } from "./compute_instances/instances";
import { instanceRoleFor, mayUse } from "./compute_instances/members";
import { organizationInstanceAccessEnabled } from "./data_resources/instance_access";
import { readRuntimePolicies } from "./execution_authorization";
import { performRunStop } from "./run_stop";

/** Coarse Surface classification derived from `public_base_url`.
 *
 *  - `local`   — no public base URL (the runner is only reachable on its own
 *                host) or a base URL that IS the loopback host.
 *  - `remote`  — an absolute http(s) URL that is not loopback.
 *  - `unknown` — a base URL we cannot classify (unparseable / non-http scheme).
 *                Never guessed into "remote": reachability is not authority. */
export type RunnerSurface = "local" | "remote" | "unknown";

export function runnerSurface(
  publicBaseUrl: string | null | undefined,
): RunnerSurface {
  const raw = (publicBaseUrl ?? "").trim();
  if (!raw) return "local";
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return "unknown";
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return "unknown";
  const host = url.hostname.toLowerCase();
  const loopback =
    host === "localhost" ||
    host === "::1" ||
    host === "[::1]" ||
    host === "0.0.0.0" ||
    host.startsWith("127.");
  return loopback ? "local" : "remote";
}

/** The owner-facing usage projection. Exactly these four fields: no token,
 *  no public_base_url, no address, no liveness history. */
export interface OwnerRunnerUsage {
  drained_at: string | null;
  /** How many of the CALLER's leases are active (runner-responsible) on this
   *  runner right now. Other tenants' leases are never counted. */
  active_leases: number;
  surface: RunnerSurface;
  management_kind: string;
}

export type OwnerRunnerControlOutcome =
  | { kind: "ok"; usage: OwnerRunnerUsage }
  | { kind: "not_found" }
  | { kind: "revoked" };

type RunnerRow = typeof runnerDevices.$inferSelect;

/** The runner row, but ONLY when `userId` owns it. Any other account is
 *  indistinguishable from a missing row at the HTTP boundary. */
async function loadOwnedRunner(
  db: Database,
  runnerId: string,
  userId: string,
): Promise<RunnerRow | null> {
  const rows = await db
    .select()
    .from(runnerDevices)
    .where(
      and(eq(runnerDevices.id, runnerId), eq(runnerDevices.userId, userId)),
    )
    .limit(1);
  return rows[0] ?? null;
}

function isRevoked(runner: RunnerRow): boolean {
  return runner.status === "revoked" || runner.revokedAt != null;
}

/** Count the caller's active leases on this runner. A lease counts only while a
 *  runner process could still be responsible for it (OPEN_LEASE_STATUSES), and
 *  only when the run it serves belongs to the caller. */
async function countActiveLeases(
  db: Database,
  runnerId: string,
  userId: string,
): Promise<number> {
  const rows = await db
    .select({ id: runnerLeases.id })
    .from(runnerLeases)
    .innerJoin(runs, eq(runnerLeases.runId, runs.id))
    .where(
      and(
        eq(runnerLeases.runnerId, runnerId),
        inArray(runnerLeases.status, [...OPEN_LEASE_STATUSES]),
        eq(runs.userId, userId),
      ),
    );
  return rows.length;
}

function projectUsage(
  runner: RunnerRow,
  activeLeases: number,
): OwnerRunnerUsage {
  return {
    drained_at: runner.drainedAt,
    active_leases: activeLeases,
    surface: runnerSurface(runner.publicBaseUrl),
    management_kind: runner.managementKind,
  };
}

/** GET /v1/runners/:id/usage — the caller's own runner only (null ⇒ 404). */
export async function ownerRunnerUsage(
  db: Database,
  runnerId: string,
  userId: string,
): Promise<OwnerRunnerUsage | null> {
  const runner = await loadOwnedRunner(db, runnerId, userId);
  if (!runner) return null;
  return projectUsage(
    runner,
    await countActiveLeases(db, runnerId, userId),
  );
}

/** How a Run looks in the owner-facing "running apps" list. Three states, not
 *  the internal run/lease vocabulary: the person is looking at their own
 *  hardware, and `claimed`/`preparing`/`needs_consent` all mean "coming up". */
export type OwnerRunnerRunState = "starting" | "running" | "stopping";

/** One ACTIVE Run on the caller's own Runner.
 *
 *  `own` is "this Run belongs to the caller". It is ALSO false whenever the
 *  caller may not use the Run's Instance: the Runner owner may see that their
 *  hardware is busy, but another tenant's App is not theirs to identify —
 *  `instance_id`, `display_name` and `runtime_policy` are then redacted
 *  together. A Run with no Instance (a raw source Run) has nothing to redact
 *  and carries nulls in those three fields. */
export interface OwnerRunnerRun {
  run_id: string;
  instance_id: string | null;
  display_name: string | null;
  state: OwnerRunnerRunState;
  started_at: string | null;
  runtime_policy: "always_on" | "on_demand" | null;
  own: boolean;
}

/** The wire shape of GET /v1/runners/:id/runs. */
export interface OwnerRunnerRunList {
  runs: OwnerRunnerRun[];
}

/** Newest first: ISO-8601 with milliseconds, the shape the web client parses.
 *  `runs.created_at` is the SQLite `datetime('now')` text form. */
function startedAtIso(value: string | null | undefined): string | null {
  if (!value) return null;
  const date = new Date(
    /[zZ]|[+-]\d\d:?\d\d$/.test(value) ? value : `${value.replace(" ", "T")}Z`,
  );
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

/** Collapse a Run + its active lease into the three states the list shows.
 *  A requested stop wins over anything the workload still reports, because the
 *  person asked for it and the Runner has not acked the teardown yet. */
function ownerRunnerRunState(input: {
  runStatus: string;
  leaseStatus: string;
  stopRequestedAt: string | null;
}): OwnerRunnerRunState {
  if (input.stopRequestedAt || input.runStatus === "stopping") return "stopping";
  if (
    input.leaseStatus === "running" ||
    input.leaseStatus === "ready" ||
    input.runStatus === "ready"
  ) {
    return "running";
  }
  return "starting";
}

/**
 * Which of these Instances may this person use?
 *
 * The self-hosted Coordinator installs the organization-sharing policy at
 * startup and answers with the same SQL the App gateway uses
 * (PERSON_MAY_USE_INSTANCE_SQL): owner, a member whose role `mayUse` allows, or
 * a CURRENT member of an organization the Instance is shared with. A hosted
 * deployment never installs that policy, and answers with the hosted role rule
 * (instanceRoleFor + mayUse).
 */
async function usableInstances(
  db: Database,
  instanceIds: string[],
  userId: string,
): Promise<Set<string>> {
  if (instanceIds.length === 0) return new Set();
  if (organizationInstanceAccessEnabled()) {
    const placeholders = instanceIds.map(() => "?").join(",");
    const result = await db.$client
      .prepare(
        `SELECT i.id AS id FROM compute_instances i
          WHERE i.id IN (${placeholders}) AND ${PERSON_MAY_USE_INSTANCE_SQL}`,
      )
      .bind(...instanceIds, userId, userId, userId)
      .all<{ id: string }>();
    return new Set(result.results.map((row) => row.id));
  }
  const usable = new Set<string>();
  await Promise.all(
    instanceIds.map(async (instanceId) => {
      const role = await instanceRoleFor(db, { instanceId, userId });
      if (mayUse(role)) usable.add(instanceId);
    }),
  );
  return usable;
}

/**
 * GET /v1/runners/:id/runs — the ACTIVE Runs on the caller's own Runner,
 * newest first. `null` ⇒ the runner is unknown or not the caller's (404).
 *
 * One entry per lease the Runner is (or may still be) responsible for — the
 * same OPEN_LEASE_STATUSES the usage count uses. Entries whose Instance the
 * caller may not use are anonymized rather than omitted: the owner is allowed
 * to know their hardware is busy, not who is using it or for what.
 */
export async function ownerRunnerRuns(
  db: Database,
  runnerId: string,
  userId: string,
): Promise<OwnerRunnerRunList | null> {
  const runner = await loadOwnedRunner(db, runnerId, userId);
  if (!runner) return null;

  const rows = await db
    .select({
      runId: runs.id,
      runUserId: runs.userId,
      runStatus: runs.status,
      runCreatedAt: runs.createdAt,
      leaseId: runnerLeases.id,
      leaseStatus: runnerLeases.status,
      stopRequestedAt: runnerLeases.stopRequestedAt,
      instanceId: computeInstanceRuns.computeInstanceId,
    })
    .from(runnerLeases)
    .innerJoin(runs, eq(runnerLeases.runId, runs.id))
    .leftJoin(computeInstanceRuns, eq(computeInstanceRuns.runId, runs.id))
    .where(
      and(
        eq(runnerLeases.runnerId, runnerId),
        inArray(runnerLeases.status, [...OPEN_LEASE_STATUSES]),
      ),
    )
    .orderBy(desc(runs.createdAt), desc(runnerLeases.id));

  const instanceIds = [
    ...new Set(
      rows
        .map((row) => row.instanceId)
        .filter((id): id is string => id !== null),
    ),
  ];
  const usable = await usableInstances(db, instanceIds, userId);
  const visibleInstanceIds = [...usable];
  const [policies, displayNames] = await Promise.all([
    readRuntimePolicies(db, visibleInstanceIds),
    Promise.all(
      visibleInstanceIds.map(async (instanceId) => [
        instanceId,
        await instanceDisplayNameForViewer(db, {
          instanceId,
          viewerUserId: userId,
        }),
      ] as const),
    ),
  ]);
  const names = new Map(displayNames);

  return {
    runs: rows.map((row) => {
      // A Run with no Instance has nothing to hide; a Run whose Instance the
      // caller may not use is anonymized as a whole.
      const identified =
        row.instanceId === null || usable.has(row.instanceId);
      const own = identified && row.runUserId === userId;
      return {
        run_id: row.runId,
        instance_id: identified ? row.instanceId : null,
        display_name:
          identified && row.instanceId !== null
            ? (names.get(row.instanceId) ?? null)
            : null,
        state: ownerRunnerRunState(row),
        started_at: startedAtIso(row.runCreatedAt),
        runtime_policy:
          identified && row.instanceId !== null
            ? (policies.get(row.instanceId)?.mode ?? null)
            : null,
        own,
      };
    }),
  };
}

/** Drain / undrain the caller's own runner.
 *
 *  `drained_at` is set once and preserved by a repeated drain
 *  (COALESCE) — the first request is the one that stopped new assignment, and
 *  moving the timestamp would misreport when that happened. Undrain clears it.
 *  The update is conditioned on ownership in the same statement, so a racing
 *  ownership change cannot be written past. */
export async function setOwnerRunnerDrained(
  db: Database,
  runnerId: string,
  userId: string,
  drained: boolean,
): Promise<OwnerRunnerControlOutcome> {
  const runner = await loadOwnedRunner(db, runnerId, userId);
  if (!runner) return { kind: "not_found" };
  if (isRevoked(runner)) return { kind: "revoked" };

  const nowIso = new Date().toISOString();
  await db
    .update(runnerDevices)
    .set({
      drainedAt: drained
        ? sql`COALESCE(${runnerDevices.drainedAt}, ${nowIso})`
        : null,
      updatedAt: nowIso,
    })
    .where(
      and(eq(runnerDevices.id, runnerId), eq(runnerDevices.userId, userId)),
    );

  const fresh = (await loadOwnedRunner(db, runnerId, userId)) ?? runner;
  return {
    kind: "ok",
    usage: projectUsage(
      fresh,
      await countActiveLeases(db, runnerId, userId),
    ),
  };
}

export type OwnerRunnerStopOutcome =
  | {
      kind: "ok";
      usage: OwnerRunnerUsage;
      /** Lease ids the shared stop path accepted a request for (the caller's). */
      lease_ids: string[];
      /** Leases that refused the generic stop (Activity-fenced runs). They are
       *  reported, never silently treated as stopped. */
      not_stoppable: number;
    }
  | { kind: "not_found" }
  | { kind: "revoked" };

/** Request a stop for the caller's active leases on the caller's own runner.
 *
 *  Reuses `performRunStop` — the single teardown body behind the owner Run stop
 *  — so the lease/run state machine, its evidence guards and the 30-minute
 *  stale-stop backstop stay the same authority here. This function only decides
 *  WHICH leases are in scope (the caller's, active, on this runner); it never
 *  invents a teardown of its own and never touches the host. */
export async function stopOwnerRunnerUsage(
  db: Database,
  runnerId: string,
  userId: string,
): Promise<OwnerRunnerStopOutcome> {
  const runner = await loadOwnedRunner(db, runnerId, userId);
  if (!runner) return { kind: "not_found" };
  if (isRevoked(runner)) return { kind: "revoked" };

  const scoped = await db
    .select({
      leaseId: runnerLeases.id,
      runId: runs.id,
      runStatus: runs.status,
      runPlacement: runs.placement,
    })
    .from(runnerLeases)
    .innerJoin(runs, eq(runnerLeases.runId, runs.id))
    .where(
      and(
        eq(runnerLeases.runnerId, runnerId),
        inArray(runnerLeases.status, [...OPEN_LEASE_STATUSES]),
        eq(runs.userId, userId),
      ),
    );

  const leaseIds: string[] = [];
  let notStoppable = 0;
  for (const row of scoped) {
    try {
      await performRunStop(
        db,
        { id: row.runId, status: row.runStatus, placement: row.runPlacement },
        { force: false, leaseId: row.leaseId },
      );
      leaseIds.push(row.leaseId);
    } catch (error) {
      // Activity control-plane / composition runs are fenced off from the
      // generic stop. That refusal is a real answer: report it as not stoppable
      // instead of pretending the workload is stopping. Any other failure is a
      // genuine error and propagates.
      const message = error instanceof Error ? error.message : String(error);
      if (
        message === "activity_run_generic_control_forbidden" ||
        message === "activity_member_run_required"
      ) {
        notStoppable += 1;
        continue;
      }
      throw error;
    }
  }

  return {
    kind: "ok",
    usage: projectUsage(runner, await countActiveLeases(db, runnerId, userId)),
    lease_ids: leaseIds,
    not_stoppable: notStoppable,
  };
}

/** Feature flag: default OFF in every environment. Only the literal "true"
 *  (trimmed, case-insensitive) enables the group; anything else keeps the whole
 *  surface a hidden 404. */
export function ownerRunnerControlsEnabled(env: {
  RUNNER_OWNER_CONTROLS_ENABLED?: string;
}): boolean {
  return (env.RUNNER_OWNER_CONTROLS_ENABLED ?? "").trim().toLowerCase() === "true";
}
