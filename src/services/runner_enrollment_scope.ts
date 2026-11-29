import { eq, or } from "drizzle-orm";
import type { Database } from "../db";
import { runnerProvisions, runnerEnrollments } from "../db/schema";

/** Enrollment already binds the machine, before the provisioner observes its first heartbeat. */
export async function runnerProvisionScope(db: Database, runnerId: string) {
  const [scope] = await db
    .select({
      provisionId: runnerProvisions.id,
      formationJobId: runnerProvisions.requestedFormationJobId,
    })
    .from(runnerProvisions)
    .leftJoin(
      runnerEnrollments,
      eq(runnerProvisions.enrollmentId, runnerEnrollments.id),
    )
    .where(
      or(
        eq(runnerProvisions.runnerId, runnerId),
        eq(runnerEnrollments.runnerDeviceId, runnerId),
      ),
    )
    .limit(1);
  return scope ?? null;
}
