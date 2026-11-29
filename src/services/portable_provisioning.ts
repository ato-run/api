import { sql, type SQL } from "drizzle-orm";
import type { Database } from "../db";
import { runnerProvisions } from "../db/schema";

/**
 * How long a portable import may wait for the machine rented for it, counted
 * from the import's own creation. The window is per import and is never
 * restarted by polling, so a waiting import cannot hold an allocation forever;
 * it is longer than the browser's 12 minute wait so the client times out
 * cleanly before the server ends the attempt.
 */
export const PORTABLE_PROVISION_WINDOW_MS = 15 * 60_000;

/** The import a provision intent was recorded for, if it is one of ours. */
export function portableImportFromProvisionKey(key: string): string | null {
  return /^launch:import:([^:]+):[^:]+$/.exec(key)?.[1] ?? null;
}

type RequirementLike = { accelerators?: readonly unknown[] };

/**
 * Only a GPU allocation is bound to a portable import here. A CPU pool slot is
 * already bounded by its own capacity request and keeps the older, simpler
 * lifecycle; binding it to the import would refuse ordinary retries.
 */
function isPortableGpuRequirement(
  requirement?: RequirementLike | null,
): boolean {
  return (requirement?.accelerators?.length ?? 0) > 0;
}

/**
 * Authority for one portable-import provision intent (no new authority).
 *
 * The intent may rent a machine only while the import that named it is live:
 * same owner, active Instance, not stopped, not expired, and either the import
 * has not started a Run yet (inside its bounded preparation window) or it has a
 * Run that the owner is explicitly retrying.
 */
export function portableProvisionAdmission(
  row: { idempotencyKey: string; ownerUserId: string },
  requirement?: RequirementLike | null,
): SQL {
  const id = portableImportFromProvisionKey(row.idempotencyKey);
  if (!id || !isPortableGpuRequirement(requirement)) return sql`1=1`;
  return sql`EXISTS (SELECT 1 FROM portable_application_imports i
    JOIN compute_instances c ON c.id=i.instance_id AND c.owner_user_id=i.owner_user_id
    WHERE i.id=${id} AND i.owner_user_id=${row.ownerUserId} AND c.status='active'
      AND i.stopped_at IS NULL
      AND (i.expires_at IS NULL OR julianday(i.expires_at)>julianday('now'))
      AND (i.run_id IS NOT NULL
        OR (i.verification_status='pending' AND i.lease_id IS NULL
          AND julianday(COALESCE(i.attempt_deadline_at,datetime(i.created_at,'+15 minutes')))>julianday('now'))))`;
}

/**
 * True while the import still owns a machine: any serving state, or a create
 * whose answer was lost and whose Pod has not been confirmed deleted. A
 * released state is the only evidence that no provider resource is left.
 */
export async function portableProvisionPending(
  db: Database,
  importId: string,
): Promise<boolean> {
  const prefix = `launch:import:${importId}:`;
  const live = await db.get<{
    id: string;
  }>(sql`SELECT id FROM ${runnerProvisions}
    WHERE substr(idempotency_key,1,length(${prefix}))=${prefix}
      AND (state IN ('requested','provisioning','waiting_runner','idle','active','terminating')
        OR (last_create_attempt_at IS NOT NULL AND terminated_at IS NULL))
    LIMIT 1`);
  return !!live;
}

/** Includes lost create responses until the provider confirms deletion. */
export async function portableProvisionsReleased(
  db: Database,
  importId: string,
): Promise<boolean> {
  return !(await portableProvisionPending(db, importId));
}
