/**
 * Server-only producer for the Source Materialization lane.
 *
 * A wizard attempt must never enqueue its eventual build directly. It first
 * records the exact source selection here; the builder materializes that exact
 * commit, and only an accepted materialization report may enqueue the pinned
 * build. The public/operator snapshot enqueue route cannot call this producer.
 */
import { and, eq } from "drizzle-orm";
import { ulid } from "ulid";
import { z } from "zod";

import type { Database } from "../../db";
import {
  capsuleSnapshotJobExecutionContracts,
  capsuleSnapshotJobs,
  capsuleAuthoringLocalUploads,
  capsuleSubmissionAttempts,
  capsuleSubmissions,
} from "../../db/schema";
import { canonicalJson } from "../execution_contract_v1";
import { blake3DigestLabel } from "../hash";
import type { EnqueueExecutionIdentity } from "../snapshot_jobs/enqueue";

export const SOURCE_MATERIALIZE_JOB_KIND = "source_materialize";
export const SOURCE_MATERIALIZE_JOB_SCHEMA = "ato.source-materialize-job/v1";
export const SOURCE_RESOLVER_CONTRACT_VERSION =
  "ato.capsule-program-source-projection/v1";

const relativeSubdirectory = z
  .string()
  .min(1)
  .max(512)
  .refine((value) => !value.startsWith("/"), "subdirectory must be relative")
  .refine(
    (value) => !value.split("/").some((segment) => segment === ".."),
    "subdirectory must not contain '..'",
  );

const githubSourceMaterializeJobParamsSchema = z
  .object({
    schema: z.literal(SOURCE_MATERIALIZE_JOB_SCHEMA),
    provider: z.literal("github"),
    canonical_repository: z
      .string()
      .url()
      .regex(/^https:\/\/github\.com\/[a-z0-9_.-]+\/[a-z0-9_.-]+$/),
    commit_algorithm: z.literal("sha1"),
    resolved_commit_sha: z.string().regex(/^[0-9a-f]{40}$/),
    resolver_contract_version: z.literal(SOURCE_RESOLVER_CONTRACT_VERSION),
    source: z
      .object({
        source_kind: z.literal("github"),
        github_owner: z.string().min(1).max(100),
        github_repo: z.string().min(1).max(100),
        commit_sha: z.string().regex(/^[0-9a-f]{40}$/),
        subdirectory: relativeSubdirectory.nullable(),
      })
      .strict(),
    /** Params for the eventual build. They are inert on this job. */
    downstream_params: z.record(z.unknown()).nullable(),
  })
  .strict()
  .superRefine((value, ctx) => {
    if (value.resolved_commit_sha !== value.source.commit_sha) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["source", "commit_sha"],
        message: "source.commit_sha must equal resolved_commit_sha",
      });
    }
  });

const localSourceMaterializeJobParamsSchema = z
  .object({
    schema: z.literal(SOURCE_MATERIALIZE_JOB_SCHEMA),
    provider: z.literal("local_archive"),
    canonical_repository: z
      .string()
      .regex(/^ato-local:\/\/sha256\/[0-9a-f]{64}$/),
    commit_algorithm: z.literal("sha256"),
    resolved_commit_sha: z.string().regex(/^[0-9a-f]{64}$/),
    resolver_contract_version: z.literal(SOURCE_RESOLVER_CONTRACT_VERSION),
    source: z
      .object({
        source_kind: z.literal("local_archive"),
        upload_id: z.string().regex(/^upl_[A-Z0-9]+$/),
        archive_digest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
        commit_sha: z.string().regex(/^[0-9a-f]{64}$/),
        manifest_digest: z
          .string()
          .regex(/^sha256:[0-9a-f]{64}$/)
          .nullable(),
        source_root: relativeSubdirectory.or(z.literal(".")),
        measured_file_count_hint: z.number().int().min(0).max(50_000),
        measured_uncompressed_bytes_hint: z
          .number()
          .int()
          .min(0)
          .max(250 * 1024 * 1024),
      })
      .strict(),
    downstream_params: z.record(z.unknown()).nullable(),
  })
  .strict()
  .superRefine((value, ctx) => {
    if (
      value.resolved_commit_sha !==
        value.source.archive_digest.slice("sha256:".length) ||
      value.resolved_commit_sha !== value.source.commit_sha
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["source", "archive_digest"],
        message: "source archive digest must equal resolved source identity",
      });
    }
    if (
      value.canonical_repository !== `ato-local://sha256/${value.resolved_commit_sha}`
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["canonical_repository"],
        message:
          "local canonical repository must name the resolved archive digest",
      });
    }
  });

export const sourceMaterializeJobParamsSchema = z.union([
  githubSourceMaterializeJobParamsSchema,
  localSourceMaterializeJobParamsSchema,
]);

export type SourceMaterializeJobParams = z.infer<
  typeof sourceMaterializeJobParamsSchema
>;

export function parseSourceMaterializeJobParams(
  paramsJson: string | null,
): SourceMaterializeJobParams | null {
  if (!paramsJson) return null;
  try {
    const parsed: unknown = JSON.parse(paramsJson);
    const result = sourceMaterializeJobParamsSchema.safeParse(parsed);
    return result.success ? result.data : null;
  } catch {
    return null;
  }
}

export type EnqueueSourceMaterializationResult =
  | { ok: true; jobId: string; created: boolean }
  | { ok: false; code: string; message: string };

export async function enqueueSourceMaterialization(
  db: Database,
  input: {
    capsuleId: string;
    attemptId: string;
    requestedBy: string;
    selectionVersion: number;
    downstreamParams?: Record<string, unknown> | null;
    executionIdentity?: EnqueueExecutionIdentity | null;
    idempotencyKey?: string | null;
  } & (
    | {
        kind?: "github";
        owner: string;
        repo: string;
        resolvedCommitSha: string;
        subdirectory: string | null;
      }
    | {
        kind: "local_archive";
        uploadId: string;
        archiveDigest: string;
      }
  ),
): Promise<EnqueueSourceMaterializationResult> {
  const [localUpload] =
    input.kind === "local_archive"
      ? await db
          .select()
          .from(capsuleAuthoringLocalUploads)
          .where(eq(capsuleAuthoringLocalUploads.id, input.uploadId))
          .limit(1)
      : [undefined];
  if (
    input.kind === "local_archive" &&
    (!localUpload ||
      localUpload.status !== "complete" ||
      localUpload.archiveDigest !== input.archiveDigest ||
      localUpload.fileCount === null ||
      localUpload.uncompressedBytes === null)
  ) {
    return {
      ok: false,
      code: "local_source_unverified",
      message: "The local source upload is not complete.",
    };
  }
  const paramsResult = sourceMaterializeJobParamsSchema.safeParse(
    input.kind === "local_archive"
      ? {
          schema: SOURCE_MATERIALIZE_JOB_SCHEMA,
          provider: "local_archive",
          canonical_repository: `ato-local://sha256/${input.archiveDigest.slice("sha256:".length)}`,
          commit_algorithm: "sha256",
          resolved_commit_sha: input.archiveDigest.slice("sha256:".length),
          resolver_contract_version: SOURCE_RESOLVER_CONTRACT_VERSION,
          source: {
            source_kind: "local_archive",
            upload_id: input.uploadId,
            archive_digest: input.archiveDigest,
            commit_sha: input.archiveDigest.slice("sha256:".length),
            manifest_digest: localUpload!.manifestDigest,
            source_root: localUpload!.sourceRoot,
            measured_file_count_hint: localUpload!.fileCount!,
            measured_uncompressed_bytes_hint: localUpload!.uncompressedBytes!,
          },
          downstream_params: input.downstreamParams ?? null,
        }
      : {
          schema: SOURCE_MATERIALIZE_JOB_SCHEMA,
          provider: "github",
          canonical_repository:
            `https://github.com/${input.owner}/${input.repo}`.toLowerCase(),
          commit_algorithm: "sha1",
          resolved_commit_sha: input.resolvedCommitSha.toLowerCase(),
          resolver_contract_version: SOURCE_RESOLVER_CONTRACT_VERSION,
          source: {
            source_kind: "github",
            github_owner: input.owner,
            github_repo: input.repo,
            commit_sha: input.resolvedCommitSha.toLowerCase(),
            subdirectory: input.subdirectory,
          },
          downstream_params: input.downstreamParams ?? null,
        },
  );
  if (!paramsResult.success) {
    return {
      ok: false,
      code: "source_materialization_invalid",
      message: paramsResult.error.issues
        .map((issue) => issue.message)
        .join("; "),
    };
  }
  const params = paramsResult.data;
  const paramsJson = canonicalJson(params);

  const [attempt] = await db
    .select({
      submissionId: capsuleSubmissionAttempts.submissionId,
      sourceSelectionVersion: capsuleSubmissionAttempts.sourceSelectionVersion,
      sourceCommit: capsuleSubmissionAttempts.sourceCommit,
    })
    .from(capsuleSubmissionAttempts)
    .where(eq(capsuleSubmissionAttempts.id, input.attemptId))
    .limit(1);
  if (
    !attempt ||
    attempt.sourceSelectionVersion !== input.selectionVersion ||
    attempt.sourceCommit !== params.resolved_commit_sha
  ) {
    return {
      ok: false,
      code: "SOURCE_SELECTION_CHANGED",
      message: "The attempt no longer names this source selection.",
    };
  }

  const [submission] = await db
    .select({ wizardCapsuleId: capsuleSubmissions.wizardCapsuleId })
    .from(capsuleSubmissions)
    .where(
      and(
        eq(capsuleSubmissions.id, attempt.submissionId),
        eq(capsuleSubmissions.userId, input.requestedBy),
      ),
    )
    .limit(1);
  if (submission?.wizardCapsuleId !== input.capsuleId) {
    return {
      ok: false,
      code: "submission_not_pinned",
      message: "The attempt is not attached to this pinned capsule.",
    };
  }

  const [existing] = await db
    .select({
      id: capsuleSnapshotJobs.id,
      paramsJson: capsuleSnapshotJobs.paramsJson,
    })
    .from(capsuleSnapshotJobs)
    .where(
      and(
        eq(capsuleSnapshotJobs.submissionAttemptId, input.attemptId),
        eq(capsuleSnapshotJobs.kind, SOURCE_MATERIALIZE_JOB_KIND),
      ),
    )
    .limit(1);
  if (existing) {
    return existing.paramsJson === paramsJson
      ? { ok: true, jobId: existing.id, created: false }
      : {
          ok: false,
          code: "SOURCE_SELECTION_CHANGED",
          message:
            "This attempt already has a materialization for another source selection.",
        };
  }

  const jobId = `job_${ulid()}`;
  const idempotencyKey =
    input.idempotencyKey ??
    `wizard-source:${input.attemptId}:v${input.selectionVersion}`;
  const requestFingerprint = blake3DigestLabel(
    new TextEncoder().encode(
      canonicalJson({
        kind: SOURCE_MATERIALIZE_JOB_KIND,
        attempt_id: input.attemptId,
        source_selection_version: input.selectionVersion,
        params,
        execution_id: input.executionIdentity?.executionId ?? null,
      }),
    ),
  );

  let inserted = false;
  try {
    await db.insert(capsuleSnapshotJobs).values({
      id: jobId,
      capsuleId: input.capsuleId,
      sourceRef: null,
      targetLabel: "web",
      profile: "default",
      status: "queued",
      requestedBy: input.requestedBy,
      idempotencyKey,
      requestFingerprint,
      kind: SOURCE_MATERIALIZE_JOB_KIND,
      paramsJson,
      submissionAttemptId: input.attemptId,
      sourceRevisionId: null,
      sourceMaterializationId: null,
    });
    inserted = true;
    if (input.executionIdentity) {
      await db.insert(capsuleSnapshotJobExecutionContracts).values({
        jobId,
        executionIdentitySchema:
          input.executionIdentity.executionIdentitySchema,
        executionId: input.executionIdentity.executionId,
        executionContractJson: input.executionIdentity.executionContractJson,
      });
    }
  } catch (error) {
    if (inserted && input.executionIdentity) {
      await db
        .delete(capsuleSnapshotJobs)
        .where(eq(capsuleSnapshotJobs.id, jobId));
    }
    const [winner] = await db
      .select({
        id: capsuleSnapshotJobs.id,
        paramsJson: capsuleSnapshotJobs.paramsJson,
        requestFingerprint: capsuleSnapshotJobs.requestFingerprint,
      })
      .from(capsuleSnapshotJobs)
      .where(
        and(
          eq(capsuleSnapshotJobs.capsuleId, input.capsuleId),
          eq(capsuleSnapshotJobs.idempotencyKey, idempotencyKey),
        ),
      )
      .limit(1);
    if (
      winner?.paramsJson === paramsJson &&
      winner.requestFingerprint === requestFingerprint
    ) {
      return { ok: true, jobId: winner.id, created: false };
    }
    if (winner) {
      return {
        ok: false,
        code: "idempotency_conflict",
        message:
          "This idempotency key is already bound to a different source materialization request.",
      };
    }
    throw error;
  }

  return { ok: true, jobId, created: true };
}
