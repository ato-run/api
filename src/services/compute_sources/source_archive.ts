/** Public source-only intake. Approval is separate from both materialization and K. */
import { and, eq } from "drizzle-orm";
import type { z } from "zod";
import type { Bindings } from "../../bindings";
import { createDb } from "../../db";
import { formationJobs } from "../../db/schema";
import { sha256Hex } from "../runner_tokens";
import { submitFormationJob, unknownForJob } from "../formation/registry";
import {
  isSourceArchiveJob,
  ownedSourceArchive,
} from "../formation/source_archive";
import type { FormationJobV1 } from "../formation/contract_v1";
import { archiveTransportFromEnv } from "../submission_wizard/archive_transport";
import { expectedObjectKey } from "../submission_wizard/materialization_intake";
import { isApproved } from "../process_approvals/approvals";
import { githubUrlSchema } from "../github_repository_input";
import { SourceServiceError } from "./errors";
import { resolvePublicGithubSource } from "./github_source";
import type { sourceArchiveCreationSchema } from "./input";

type GithubSource = Extract<FormationJobV1["source"], { kind: "git_hub" }>;
function selection(jobJson: string): GithubSource {
  const job = JSON.parse(jobJson) as FormationJobV1;
  if (!isSourceArchiveJob(job) || job.source.kind !== "git_hub")
    throw new SourceServiceError("source_archive_not_found", 404);
  return job.source;
}
export async function createPublicSourceArchive(
  env: Bindings,
  userId: string,
  key: string,
  input: z.infer<typeof sourceArchiveCreationSchema>,
) {
  if (!key || key.length > 128 || /[^\x21-\x7e]/.test(key))
    throw new SourceServiceError("idempotency_key_required");
  const db = createDb(env.DB);
  const requestKey = `public-source-archive-v1:${await sha256Hex(JSON.stringify([userId, key]))}`;
  const sourceKey = [
    githubUrlSchema.parse(input.source.url).canonicalRepository.toLowerCase(),
    input.source.ref ?? null,
    input.source.subdirectory,
  ];
  const jobId = `fjob_sa_${await sha256Hex(JSON.stringify([userId, "public-source-archive-v1", key, sourceKey]))}`;
  const existing = async () =>
    (
      await db
        .select()
        .from(formationJobs)
        .where(
          and(
            eq(formationJobs.requestedByUserId, userId),
            eq(formationJobs.requestIdempotencyKey, requestKey),
          ),
        )
    )[0];
  const response = (
    row: typeof formationJobs.$inferSelect,
    deduplicated: boolean,
  ) => {
    if (row.id !== jobId)
      throw new SourceServiceError("source_archive_idempotency_conflict", 409);
    return {
      formation_job_id: row.id,
      job_digest: row.jobDigest,
      source_selection: selection(row.jobJson),
      stage: "source_materialization" as const,
      formation_started: false as const,
      deduplicated,
    };
  };
  const prior = await existing();
  if (prior) return response(prior, true);
  if (!env.SOURCE_ARCHIVES_BUCKET || !archiveTransportFromEnv(env))
    throw new SourceServiceError("source_archive_transport_unconfigured", 503);
  const source = await resolvePublicGithubSource(env, userId, input.source);
  const submitted = await submitFormationJob(db, {
    userId,
    computeId: null,
    capsuleRevisionId: null,
    job: {
      protocol: "ato.formation-job.v1",
      job_id: jobId,
      request_idempotency_key: requestKey,
      source,
      requested_outputs: ["source_archive"],
      target: { triple: "x86_64-linux-gnu", workspace_guest_root: "/app" },
      policy: {
        policy_version: "formation-source-archive-v1",
        network: "denied",
        publish_enabled: false,
      },
    },
  });
  if (!submitted.ok) {
    // A racing moving ref must return the first pin, never resolve a new job.
    const winner = await existing();
    if (winner) return response(winner, true);
    throw new SourceServiceError(submitted.code, submitted.status);
  }
  return response((await existing())!, submitted.value.deduplicated);
}
export async function publicSourceArchiveAdmission(
  env: Bindings,
  owner: string,
  jobId: string,
) {
  const db = createDb(env.DB);
  const [job] = await db
    .select()
    .from(formationJobs)
    .where(
      and(
        eq(formationJobs.id, jobId),
        eq(formationJobs.requestedByUserId, owner),
      ),
    );
  if (!job) throw new SourceServiceError("source_archive_not_found", 404);
  const source = selection(job.jobJson);
  const base = {
    environment: env.APP_ENV,
    formation_job_id: job.id,
    source_selection: source,
    formation_started: false as const,
  };
  if (await unknownForJob(db, job.id))
    return {
      ...base,
      status: "unknown" as const,
      archive_reference_eligible: false,
      blocked_reasons: ["formation_effect_unknown"],
      source_evidence: null,
      formation_source: null,
      private_formation_source: null,
    };
  if (job.status !== "succeeded")
    return {
      ...base,
      status:
        job.status === "failed"
          ? ("failed" as const)
          : job.status === "cancelled"
            ? ("cancelled" as const)
            : ("pending" as const),
      archive_reference_eligible: false,
      blocked_reasons: ["source_archive_not_materialized"],
      source_evidence: null,
      formation_source: null,
      private_formation_source: null,
    };
  const evidence = await ownedSourceArchive(db, owner, jobId);
  const approved = await isApproved(
    db,
    "source_archive",
    evidence.archive_descriptor.source_archive_digest,
  );
  const stored = env.SOURCE_ARCHIVES_BUCKET
    ? await env.SOURCE_ARCHIVES_BUCKET.head(
        expectedObjectKey(evidence.archive_descriptor.source_archive_digest),
      )
    : null;
  const blocked = [
    ...(!approved ? ["source_archive_not_approved"] : []),
    ...(!env.SOURCE_ARCHIVES_BUCKET
      ? ["source_archive_transport_unconfigured"]
      : !stored || stored.size !== evidence.archive_descriptor.size_bytes
        ? ["source_archive_storage_unavailable"]
        : []),
  ];
  const privateEligible =
    env.PRIVATE_UNTRUSTED_PROCESS_ENABLED === "true" &&
    blocked.every((reason) => reason === "source_archive_not_approved");
  const pinnedSource = {
    kind: "github" as const,
    url: `https://github.com/${source.owner}/${source.repository}`,
    ref: source.resolved_commit_sha,
    subdirectory: source.subdirectory,
    source_archive_job_id: job.id,
  };
  return {
    ...base,
    status: approved ? ("approved" as const) : ("approval_required" as const),
    source_evidence: evidence,
    archive_reference_eligible: blocked.length === 0,
    blocked_reasons: blocked,
    private_formation_source: privateEligible ? pinnedSource : null,
    // This is a convenience projection, not an admission token. The caller
    // must explicitly choose requested_outputs, and creation rechecks owner,
    // evidence, storage and current approval before queuing Formation.
    formation_source:
      blocked.length === 0
        ? pinnedSource
        : null,
  };
}
