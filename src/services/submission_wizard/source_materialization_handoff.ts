/** Source evidence handoff, never a Contract/Run verification receipt. */
import { and, eq } from "drizzle-orm";
import { z } from "zod";
import type { Bindings } from "../../bindings";
import { createDb } from "../../db";
import {
  capsuleSnapshotJobs,
  capsuleSubmissionAttempts,
  capsuleSubmissions,
  sourceRevisions,
  sourceMaterializations,
} from "../../db/schema";
import { githubUrlSchema } from "../github_repository_input";
import { normalizeSourcePath } from "../compute_sources/input";
import { isContainedSubdirectory } from "../formation/contract_v1";
import { SOURCE_ARCHIVE_FORMAT_V1 } from "../snapshot_builder/jobs";
import { blake3DigestLabel } from "../hash";
import {
  canonicalJson,
  computeReceiptDigest,
  parseSourceReceipt,
  SourceRevisionError,
  type SourceReceiptV1,
} from "./source_revision";
import {
  parseMaterializationReceipt,
  expectedObjectKey,
} from "./materialization_intake";
import {
  SOURCE_MATERIALIZE_JOB_KIND,
  parseSourceMaterializeJobParams,
  type SourceMaterializeJobParams,
} from "./source_materialization_job";
import {
  archiveTransportFromEnv,
  headStoredArchive,
  SOURCE_ARCHIVE_MAX_BYTES,
} from "./archive_transport";

export const sourceMaterializationHandoffSchema = z
  .object({
    schema: z.literal("ato.source-materialization-handoff/v1"),
    job_id: z.string().min(1).max(128),
    agent_id: z.string().min(1).max(128),
    attempt_id: z.string().min(1).max(128),
    source_selection_version: z.number().int().nonnegative(),
    source_receipt_digest: z.string().min(3).max(200),
    materialization_receipt_digest: z.string().min(3).max(200),
    source_params_digest: z.string().min(3).max(200),
  })
  .strict();

export function materializationParamsDigest(
  params: SourceMaterializeJobParams,
) {
  return blake3DigestLabel(new TextEncoder().encode(canonicalJson(params)));
}

/** Compare an authenticated producer's receipt against its server-pinned job
 * before intake can insert or attach any source revision. */
export function verifyMaterializationSourceSelection(
  params: SourceMaterializeJobParams,
  receipt: SourceReceiptV1,
): void {
  if (params.provider === "github" && params.source.subdirectory !== null) {
    try {
      if (
        !isContainedSubdirectory(params.source.subdirectory) ||
        normalizeSourcePath(params.source.subdirectory) !==
          params.source.subdirectory
      )
        throw new Error("invalid source path");
    } catch {
      throw new SourceRevisionError(
        "SOURCE_RECEIPT_INVALID",
        "Source subdirectory is not allowed.",
      );
    }
  }
  const repository =
    params.provider === "github"
      ? `https://github.com/${params.source.github_owner}/${params.source.github_repo}`.toLowerCase()
      : params.canonical_repository;
  if (
    params.canonical_repository !== repository ||
    receipt.provider !== params.provider ||
    receipt.canonical_repository !== repository ||
    receipt.commit_algorithm !== params.commit_algorithm ||
    receipt.resolved_commit_sha !== params.resolved_commit_sha ||
    receipt.resolver_contract_version !== params.resolver_contract_version
  )
    throw new SourceRevisionError(
      "SOURCE_RECEIPT_INVALID",
      "Source receipt does not match the job's pinned selection.",
    );
}

export class SourceMaterializationHandoffError extends Error {
  constructor(
    readonly code: string,
    readonly status: 404 | 409 | 503 = 409,
  ) {
    super(code);
  }
}

/** Only an accepted producer job owned through its real submission/attempt
 * grants access. A digest or global materialization row is not an owner grant.
 * Historical sealed jobs without the handoff require a fresh producer job;
 * this reader never fills missing proof itself. */
export async function loadOwnedGithubMaterializationEvidence(
  env: Bindings,
  input: { jobId: string; ownerUserId: string },
) {
  const db = createDb(env.DB);
  const [job] = await db
    .select()
    .from(capsuleSnapshotJobs)
    .where(
      and(
        eq(capsuleSnapshotJobs.id, input.jobId),
        eq(capsuleSnapshotJobs.requestedBy, input.ownerUserId),
      ),
    )
    .limit(1);
  if (!job)
    throw new SourceMaterializationHandoffError(
      "source_materialization_not_found",
      404,
    );
  const [attempt] = job.submissionAttemptId
    ? await db
        .select()
        .from(capsuleSubmissionAttempts)
        .where(eq(capsuleSubmissionAttempts.id, job.submissionAttemptId))
        .limit(1)
    : [];
  const [submission] = attempt
    ? await db
        .select()
        .from(capsuleSubmissions)
        .where(
          and(
            eq(capsuleSubmissions.id, attempt.submissionId),
            eq(capsuleSubmissions.userId, input.ownerUserId),
          ),
        )
        .limit(1)
    : [];
  if (!submission || submission.wizardCapsuleId !== job.capsuleId)
    throw new SourceMaterializationHandoffError(
      "source_materialization_not_found",
      404,
    );
  const unavailable = (): never => {
    throw new SourceMaterializationHandoffError(
      "source_materialization_evidence_unavailable",
    );
  };
  const params = parseSourceMaterializeJobParams(job.paramsJson);
  if (
    job.kind !== SOURCE_MATERIALIZE_JOB_KIND ||
    job.status !== "sealed" ||
    job.ackStatus !== "sealed" ||
    !job.agentId ||
    !job.ackedAt ||
    !job.finishedAt ||
    !params ||
    params.provider !== "github" ||
    !job.sourceRevisionId ||
    !job.sourceMaterializationId ||
    !job.receiptJson ||
    attempt!.sourceRevisionId !== job.sourceRevisionId ||
    attempt!.sourceCommit !== params.resolved_commit_sha ||
    attempt!.sourceSelectionVersion !== submission.sourceSelectionVersion
  )
    return unavailable();
  const [revision] = await db
    .select()
    .from(sourceRevisions)
    .where(eq(sourceRevisions.id, job.sourceRevisionId))
    .limit(1);
  const [materialization] = await db
    .select()
    .from(sourceMaterializations)
    .where(eq(sourceMaterializations.id, job.sourceMaterializationId))
    .limit(1);
  if (!revision || !materialization) return unavailable();
  try {
    const current = JSON.parse(submission.sourceJson) as Record<
      string,
      unknown
    >;
    const currentRepository = githubUrlSchema.parse(
      current.canonical_repository,
    );
    const handoff = sourceMaterializationHandoffSchema.parse(
      JSON.parse(job.receiptJson),
    );
    const identity = parseSourceReceipt(JSON.parse(revision.sourceReceiptJson));
    const archive = parseMaterializationReceipt(
      JSON.parse(materialization.materializationReceiptJson),
    );
    verifyMaterializationSourceSelection(params, identity);
    if (
      currentRepository.canonicalRepository.toLowerCase() !==
        params.canonical_repository ||
      current.resolved_commit_sha !== params.resolved_commit_sha ||
      !isContainedSubdirectory(params.source.subdirectory ?? "") ||
      handoff.job_id !== job.id ||
      handoff.agent_id !== job.agentId ||
      handoff.attempt_id !== attempt!.id ||
      handoff.source_selection_version !== attempt!.sourceSelectionVersion ||
      handoff.source_params_digest !== materializationParamsDigest(params) ||
      handoff.source_receipt_digest !== revision.sourceReceiptDigest ||
      handoff.materialization_receipt_digest !==
        materialization.materializationReceiptDigest ||
      computeReceiptDigest(identity).digest !== revision.sourceReceiptDigest ||
      blake3DigestLabel(new TextEncoder().encode(canonicalJson(archive))) !==
        materialization.materializationReceiptDigest ||
      revision.provider !== identity.provider ||
      revision.canonicalRepository !== identity.canonical_repository ||
      revision.commitAlgorithm !== identity.commit_algorithm ||
      revision.resolvedCommitSha !== identity.resolved_commit_sha ||
      revision.resolverContractVersion !== identity.resolver_contract_version ||
      revision.sourceTreeDigest !== identity.source_tree_digest ||
      materialization.sourceRevisionId !== revision.id ||
      materialization.sourceTreeDigest !== identity.source_tree_digest ||
      archive.source_tree_digest !== identity.source_tree_digest ||
      archive.source_archive_digest !== materialization.sourceArchiveDigest ||
      !/^sha256:[0-9a-f]{64}$/.test(archive.source_archive_digest) ||
      archive.object_key !== expectedObjectKey(archive.source_archive_digest) ||
      archive.object_key !== materialization.sourceArchiveObjectKey ||
      archive.archive_format_version !== SOURCE_ARCHIVE_FORMAT_V1 ||
      materialization.archiveFormatVersion !== archive.archive_format_version ||
      archive.size_bytes !== materialization.sizeBytes ||
      archive.size_bytes > SOURCE_ARCHIVE_MAX_BYTES
    )
      return unavailable();
  } catch {
    return unavailable();
  }
  let head;
  try {
    head = await headStoredArchive(archiveTransportFromEnv(env), {
      sourceArchiveDigest: materialization.sourceArchiveDigest,
      now: new Date(),
    });
  } catch {
    throw new SourceMaterializationHandoffError(
      "source_archive_transport_unavailable",
      503,
    );
  }
  if (!head || head.size !== materialization.sizeBytes)
    throw new SourceMaterializationHandoffError(
      "source_materialization_archive_unavailable",
    );
  return {
    job_id: job.id,
    attempt_id: attempt!.id,
    source_revision_id: revision.id,
    source_materialization_id: materialization.id,
    source: {
      kind: "git_hub" as const,
      owner: params.source.github_owner.toLowerCase(),
      repository: params.source.github_repo.toLowerCase(),
      requested_ref: params.resolved_commit_sha,
      resolved_commit_sha: params.resolved_commit_sha,
      subdirectory: params.source.subdirectory ?? "",
    },
    source_archive_digest: materialization.sourceArchiveDigest,
    source_tree_digest: materialization.sourceTreeDigest,
    compressed_bytes: materialization.sizeBytes,
  };
}
