import { eq } from "drizzle-orm";

import type { Database } from "../db";
import { activityCompositionMembers } from "../db/schema";

export const ACTIVITY_CONTROL_PLANE_RUN_PLACEMENTS = [
  "activity_composite",
  "actor_controller",
] as const;

export type ActivityControlPlaneRunPlacement =
  (typeof ACTIVITY_CONTROL_PLANE_RUN_PLACEMENTS)[number];

/**
 * Activity control-plane Runs are runtime cursors, not user-launchable Runs.
 * They must never enter the generic Run read/mutation/dispatch surfaces.
 */
export function isActivityControlPlaneRunPlacement(
  placement: string,
): placement is ActivityControlPlaneRunPlacement {
  return (ACTIVITY_CONTROL_PLANE_RUN_PLACEMENTS as readonly string[]).includes(
    placement,
  );
}

function missingActivityCompositionTable(error: unknown): boolean {
  let current: unknown = error;
  for (let depth = 0; depth < 4 && current; depth += 1) {
    const message =
      current instanceof Error ? current.message : String(current);
    if (/no such table:\s*activity_composition_members/iu.test(message)) {
      return true;
    }
    current = current instanceof Error ? current.cause : null;
  }
  return false;
}

/**
 * Resolve Runs owned by an Activity composition. Minimal legacy test schemas
 * predate 0189, so only an absent table degrades to an empty set; every other
 * database failure remains fail-closed.
 */
export async function activityCompositionRunIds(
  d1: D1Database,
  runIds: string[],
): Promise<Set<string>> {
  if (runIds.length === 0) return new Set();
  const placeholders = runIds.map((_, index) => `?${index + 1}`).join(", ");
  try {
    const rows = await d1
      .prepare(
        `SELECT DISTINCT run_id FROM activity_composition_members
          WHERE run_id IN (${placeholders})`,
      )
      .bind(...runIds)
      .all<{ run_id: string }>();
    return new Set(rows.results.map(({ run_id }) => run_id));
  } catch (error) {
    if (missingActivityCompositionTable(error)) return new Set();
    throw error;
  }
}

export async function isActivityCompositionRun(
  d1: D1Database,
  runId: string,
): Promise<boolean> {
  return (await activityCompositionRunIds(d1, [runId])).has(runId);
}

/** Drizzle equivalent used by mutation cores that do not own a raw D1 handle. */
export async function isActivityCompositionMemberRun(
  db: Database,
  runId: string,
): Promise<boolean> {
  try {
    const rows = await db
      .select({ runId: activityCompositionMembers.runId })
      .from(activityCompositionMembers)
      .where(eq(activityCompositionMembers.runId, runId))
      .limit(1);
    return rows.length === 1;
  } catch (error) {
    if (missingActivityCompositionTable(error)) return false;
    throw error;
  }
}
