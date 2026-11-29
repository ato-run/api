/**
 * Control-plane flags kept in D1 (`platform_flags`, migration 0280).
 *
 * For switches that must differ per environment but cannot be Worker vars
 * (staging is at the text-binding limit). No row, or `enabled = 0`, is OFF:
 * a flag is inert until someone deliberately turns it on in that
 * environment's database.
 */
import { and, eq } from "drizzle-orm";

import type { Database } from "../db";
import { platformFlags } from "../db/schema";

export type PlatformFlag =
  /** OCI service group state switches to a Runner-local persistent volume
   *  at its next launch. Staging only until volumes have a hard quota. */
  | "persistent_state_volumes"
  /** On-demand Runner provisioning as a whole. OFF: no provision is
   *  accepted, reconciled or sent to any provider. */
  | "runner_provisioning"
  /** The RunPod backend. Both this and `runner_provisioning` must be on
   *  before a single request reaches RunPod. */
  | "runpod_provisioning"
  | "vast_provisioning"
  /** New BYOC connections and paid admissions. Cleanup is independent. */
  | "compute_connections";

export async function platformFlagOn(
  db: Database,
  flag: PlatformFlag,
): Promise<boolean> {
  const [row] = await db
    .select({ flag: platformFlags.flag })
    .from(platformFlags)
    .where(and(eq(platformFlags.flag, flag), eq(platformFlags.enabled, 1)))
    .limit(1);
  return Boolean(row);
}
