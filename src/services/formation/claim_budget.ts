import { and, eq, lt, sql } from "drizzle-orm";
import { ulid } from "ulid";
import type { Database } from "../../db";
import {
  formationAttempts,
  formationJobs,
  formationJobUnknowns,
} from "../../db/schema";
import { SEARCH_BUDGET_CEILINGS } from "../runtime_network/protocol";
import type { RegistryResult } from "./registry";

// Physical claim-admission policy. The existing monotonic fence spends claims;
// the original creation time fixes the window. Neither is reset on reclaim,
// resubmission or restart. This is not a Runtime Network Search budget.
export const FORMATION_MAX_CLAIMS = Math.min(
  3,
  SEARCH_BUDGET_CEILINGS.max_attempts,
);
export const FORMATION_CLAIM_WINDOW_MS =
  Math.min(60 * 60, SEARCH_BUDGET_CEILINGS.deadline_seconds) * 1000;

type Job = typeof formationJobs.$inferSelect;
type Refusal =
  | "formation_claim_budget_exhausted"
  | "formation_claim_deadline_exceeded"
  | "formation_claim_budget_unavailable";
const messages: Record<Refusal, string> = {
  formation_claim_budget_exhausted:
    "The Formation job has exhausted its claim limit.",
  formation_claim_deadline_exceeded:
    "The Formation job's claim deadline has passed.",
  formation_claim_budget_unavailable:
    "The Formation job's claim history cannot be safely established.",
};

function refusal(job: Job, now: Date): Refusal | null {
  if (
    !Number.isSafeInteger(job.currentAttemptFence) ||
    job.currentAttemptFence < 0
  )
    return "formation_claim_budget_unavailable";
  // Old D1 rows use UTC datetime('now'); new rows may use ISO UTC. Do not
  // interpret an offset-less arbitrary date in the machine's local timezone.
  const timestamp = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(job.createdAt)
    ? job.createdAt.replace(" ", "T") + "Z"
    : /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(job.createdAt)
      ? job.createdAt
      : "";
  const created = Date.parse(timestamp);
  if (
    !Number.isFinite(created) ||
    new Date(created).toISOString().replace(".000Z", "Z") !==
      timestamp.replace(".000Z", "Z") ||
    !Number.isFinite(now.getTime()) ||
    created > now.getTime()
  )
    return "formation_claim_budget_unavailable";
  if (now.getTime() - created >= FORMATION_CLAIM_WINDOW_MS)
    return "formation_claim_deadline_exceeded";
  if (job.currentAttemptFence >= FORMATION_MAX_CLAIMS)
    return "formation_claim_budget_exhausted";
  return null;
}

function snapshot(
  job: Job,
  privateWorker?: { runnerId: string; identityJson: string },
) {
  return and(
    eq(formationJobs.id, job.id),
    eq(formationJobs.status, job.status),
    eq(formationJobs.currentAttemptFence, job.currentAttemptFence),
    eq(formationJobs.createdAt, job.createdAt),
    eq(formationJobs.jobJson, job.jobJson),
    privateWorker
      ? sql`EXISTS (SELECT 1 FROM runner_devices r WHERE r.id=${privateWorker.runnerId} AND r.management_kind='ato_managed' AND r.status='active' AND r.drained_at IS NULL AND r.update_requested_version IS NULL AND r.formation_worker_state='active' AND r.formation_worker_identity_json=${privateWorker.identityJson})`
      : undefined,
    privateWorker
      ? sql`EXISTS (SELECT 1 FROM private_process_admissions p WHERE p.job_id=formation_jobs.id AND p.owner_user_id=formation_jobs.requested_by_user_id AND p.compute_id=formation_jobs.compute_id AND p.revoked_at IS NULL AND p.archive_digest=json_extract(formation_jobs.job_json,'$.source.expected_archive_digest') AND json_extract(formation_jobs.job_json,'$.source.archive_ref')=('formation-source-archive:' || p.source_archive_job_id) AND json_extract(formation_jobs.job_json,'$.policy.network')='denied')`
      : undefined,
    sql`NOT EXISTS (SELECT 1 FROM formation_job_unknowns WHERE job_id=${job.id})`,
    sql`NOT EXISTS (SELECT 1 FROM formation_results WHERE job_id=${job.id})`,
  );
}

async function hasUnknown(db: Database, jobId: string) {
  return (
    (
      await db
        .select({ id: formationJobUnknowns.jobId })
        .from(formationJobUnknowns)
        .where(eq(formationJobUnknowns.jobId, jobId))
        .limit(1)
    ).length > 0
  );
}

async function raced(
  db: Database,
  jobId: string,
): Promise<RegistryResult<never>> {
  return {
    ok: false,
    code: (await hasUnknown(db, jobId))
      ? "formation_effect_unknown"
      : "formation_attempt_superseded",
  };
}

/** Record a refused admission with the existing current-attempt diagnostics.
 * No execution claim/fence is allocated. A never-claimed job gets a failed
 * admission row at fence zero; existing terminal evidence is never rewritten.
 */
async function settleRefusal(
  db: Database,
  job: Job,
  code: Refusal,
  now: string,
) {
  const condition = snapshot(job);
  const stillCurrent = sql`EXISTS (SELECT 1 FROM formation_jobs WHERE ${condition})`;
  const [_, __, settled] = await db.batch([
    db
      .update(formationAttempts)
      .set({
        status: "failed",
        finishedAt: now,
        errorCode: code,
        errorStage: "admission",
        errorMessage: messages[code],
      })
      .where(
        and(
          eq(formationAttempts.jobId, job.id),
          eq(formationAttempts.attemptFence, job.currentAttemptFence),
          eq(formationAttempts.status, "running"),
          stillCurrent,
        ),
      ),
    db
      .insert(formationAttempts)
      .select(
        db
          .select({
            id: sql<string>`${`fatt_${ulid()}`}`.as("id"),
            jobId: formationJobs.id,
            attemptFence: formationJobs.currentAttemptFence,
            workerId: sql<string | null>`NULL`.as("worker_id"),
            status: sql<string>`'failed'`.as("status"),
            claimedByRunnerId: sql<string | null>`NULL`.as(
              "claimed_by_runner_id",
            ),
            outputJson: sql<string | null>`NULL`.as("output_json"),
            errorCode: sql<string>`${code}`.as("error_code"),
            errorMessage: sql<string>`${messages[code]}`.as("error_message"),
            errorStage: sql<string>`'admission'`.as("error_stage"),
            startedAt: sql<string>`${now}`.as("started_at"),
            finishedAt: sql<string>`${now}`.as("finished_at"),
          })
          .from(formationJobs)
          .where(condition),
      )
      .onConflictDoNothing(),
    db
      .update(formationJobs)
      .set({ status: "failed", updatedAt: now })
      .where(condition)
      .returning({ id: formationJobs.id }),
  ]);
  return settled.length > 0;
}

/** One snapshot-CAS and one transactional batch reserve the finite claim,
 * supersede only older attempts, and create its matching attempt atomically.
 * Concurrent retries of the same generation have one winner and spend once.
 */
export async function claimAttempt(
  db: Database,
  input: {
    jobId: string;
    workerId: string;
    /** Authenticated server principal; worker_id is only a display label. */
    claimedByRunnerId?: string | null;
    /** Queue polling may only claim the queued snapshot it actually selected. */
    queuedFence?: number;
    /** Snapshot of the server-pinned private worker; checked atomically at claim. */
    privateWorker?: { runnerId: string; identityJson: string };
    /** Trusted service/test clock; never accepted from an HTTP request. */
    now?: Date;
  },
): Promise<RegistryResult<{ attemptId: string; attemptFence: number }>> {
  const now = input.now ?? new Date();
  const [job] = await db
    .select()
    .from(formationJobs)
    .where(eq(formationJobs.id, input.jobId))
    .limit(1);
  if (!job) return { ok: false, code: "formation_job_not_found" };
  const privateJob = JSON.parse(job.jobJson)?.policy?.private_isolated === true;
  if (
    privateJob &&
    (!input.privateWorker ||
      input.privateWorker.runnerId !== input.claimedByRunnerId)
  )
    return { ok: false, code: "formation_attempt_superseded" };
  if (await hasUnknown(db, job.id))
    return { ok: false, code: "formation_effect_unknown" };
  if (job.status !== "queued" && job.status !== "running")
    return { ok: false, code: "formation_job_not_found" };
  if (
    input.queuedFence !== undefined &&
    (job.status !== "queued" || job.currentAttemptFence !== input.queuedFence)
  )
    return { ok: false, code: "formation_attempt_superseded" };

  const [history] = await db
    .select({
      highest: sql<number | null>`max(${formationAttempts.attemptFence})`,
    })
    .from(formationAttempts)
    .where(eq(formationAttempts.jobId, job.id));
  const code =
    history.highest !== null && history.highest > job.currentAttemptFence
      ? "formation_claim_budget_unavailable"
      : refusal(job, now);
  if (code) {
    // Corrupt non-integer fences cannot safely name a diagnostic attempt.
    if (
      Number.isSafeInteger(job.currentAttemptFence) &&
      job.currentAttemptFence >= 0 &&
      Number.isFinite(now.getTime())
    ) {
      try {
        if (!(await settleRefusal(db, job, code, now.toISOString())))
          return raced(db, job.id);
      } catch (error) {
        if (await hasUnknown(db, job.id)) return raced(db, job.id);
        throw error;
      }
    }
    return { ok: false, code };
  }

  const attemptId = `fatt_${ulid()}`;
  const fence = job.currentAttemptFence + 1;
  const at = now.toISOString();
  const inserted = sql`EXISTS (SELECT 1 FROM formation_attempts WHERE id=${attemptId})`;
  try {
    const [_, __, changed] = await db.batch([
      db.insert(formationAttempts).select(
        db
          .select({
            id: sql<string>`${attemptId}`.as("id"),
            jobId: formationJobs.id,
            attemptFence: sql<number>`${fence}`.as("attempt_fence"),
            workerId: sql<string>`${input.workerId}`.as("worker_id"),
            status: sql<string>`'running'`.as("status"),
            claimedByRunnerId: sql<
              string | null
            >`${input.claimedByRunnerId ?? null}`.as("claimed_by_runner_id"),
            outputJson: sql<string | null>`NULL`.as("output_json"),
            errorCode: sql<string | null>`NULL`.as("error_code"),
            errorMessage: sql<string | null>`NULL`.as("error_message"),
            errorStage: sql<string | null>`NULL`.as("error_stage"),
            startedAt: sql<string>`${at}`.as("started_at"),
            finishedAt: sql<string | null>`NULL`.as("finished_at"),
          })
          .from(formationJobs)
          .where(snapshot(job, input.privateWorker)),
      ),
      db
        .update(formationAttempts)
        .set({ status: "superseded", finishedAt: at })
        .where(
          and(
            eq(formationAttempts.jobId, job.id),
            eq(formationAttempts.status, "running"),
            lt(formationAttempts.attemptFence, fence),
            inserted,
          ),
        ),
      db
        .update(formationJobs)
        .set({
          currentAttemptFence: fence,
          status: "running",
          updatedAt: at,
        })
        .where(and(snapshot(job, input.privateWorker), inserted))
        .returning({ fence: formationJobs.currentAttemptFence }),
    ]);
    return changed.length
      ? { ok: true, value: { attemptId, attemptFence: fence } }
      : raced(db, job.id);
  } catch (error) {
    if (await hasUnknown(db, job.id)) return raced(db, job.id);
    throw error;
  }
}
