import { sql } from "drizzle-orm";
import type { Database } from "../../db";
import { processRunVerificationInput } from "./contract_verification";

export function isPrivateAdmissionRevoked(error: unknown): boolean {
  let current = error;
  for (
    let depth = 0;
    depth < 4 && current instanceof Error;
    depth++, current = current.cause
  )
    if (current.message.includes("private_process_admission_revoked"))
      return true;
  return false;
}

/** The private grant is not an App approval. Follow the exact Schema ->
 * realization -> Formation result -> owned, immutable source job, and fail
 * closed if any piece of that chain has been revoked or is inconsistent. */
export async function privateAdmissionForSchema(
  db: Database,
  schemaId: string,
  ownerId: string,
): Promise<
  | { kind: "not_private" }
  | { kind: "blocked" }
  | {
      kind: "admitted";
      jobId: string;
      resultId: string;
      verification: NonNullable<ReturnType<typeof processRunVerificationInput>>;
    }
> {
  const rows = await db.all<{
    job_id: string;
    result_id: string;
    result_json: string;
    job_json: string;
    workspace_ref: string;
    owner_user_id: string;
    compute_owner: string;
    compute_id: string;
    grant_owner: string | null;
    grant_compute: string | null;
    grant_job: string | null;
    source_job: string | null;
    archive_digest: string | null;
    revoked_at: string | null;
    job_status: string;
  }>(sql`
    SELECT j.id AS job_id, j.job_json, j.status AS job_status,
      j.requested_by_user_id AS owner_user_id, r.id AS result_id, r.result_json,
      pr.workspace_materialization_ref AS workspace_ref, s.compute_id,
      c.owner_user_id AS compute_owner, p.job_id AS grant_job,
      p.owner_user_id AS grant_owner, p.compute_id AS grant_compute,
      p.source_archive_job_id AS source_job, p.archive_digest, p.revoked_at
    FROM compute_schemas s
    JOIN computes c ON c.id=s.compute_id
    JOIN compute_schema_process_realizations pr ON pr.compute_schema_id=s.id
    JOIN formation_results r ON r.id=pr.formation_result_id AND r.compute_schema_id=s.id
    JOIN formation_jobs j ON j.id=r.job_id AND j.compute_id=s.compute_id
    LEFT JOIN private_process_admissions p ON p.job_id=j.id
    WHERE s.id=${schemaId} LIMIT 2
  `);
  if (rows.length !== 1)
    return rows.length ? { kind: "blocked" } : { kind: "not_private" };
  const row = rows[0];
  let job: {
    policy?: {
      private_isolated?: unknown;
      network?: unknown;
      publish_enabled?: unknown;
    };
    source?: {
      kind?: unknown;
      archive_ref?: unknown;
      expected_archive_digest?: unknown;
    };
  };
  try {
    job = JSON.parse(row.job_json);
  } catch {
    return { kind: "blocked" };
  }
  if (job?.policy?.private_isolated !== true) return { kind: "not_private" };
  const verification = processRunVerificationInput(
    row.result_json,
    row.workspace_ref,
  );
  if (
    row.owner_user_id !== ownerId ||
    row.compute_owner !== ownerId ||
    row.grant_owner !== ownerId ||
    row.grant_compute !== row.compute_id ||
    row.grant_job !== row.job_id ||
    row.revoked_at ||
    row.job_status !== "succeeded" ||
    job.policy.network !== "denied" ||
    job.policy.publish_enabled !== false ||
    job.source?.kind !== "uploaded_archive" ||
    job.source.archive_ref !== `formation-source-archive:${row.source_job}` ||
    job.source.expected_archive_digest !== row.archive_digest ||
    !verification
  )
    return { kind: "blocked" };
  return {
    kind: "admitted",
    jobId: row.job_id,
    resultId: row.result_id,
    verification,
  };
}
