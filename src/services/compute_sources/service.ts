import { githubUrlSchema } from "../github_repository_input";
import type { FormationSourceV1 } from "../formation/contract_v1";
import { githubMaterializationAdmission } from "./github_materialization";
import {
  stageDataPorts,
  canonicalDataPorts,
  materializePresetPorts,
} from "../data_resources/ports";
import { effectiveArchiveSource } from "./effective_root";
import { stageCatalog } from "../instance_operations/registration";
import { schemaPresentation } from "./presentation";
export { schemaPresentation } from "./presentation";
import { saveWidgetSourceForJob } from "../home_widgets/presentation";
import { and, eq, lt, like, inArray, isNull } from "drizzle-orm";
import { ulid } from "ulid";
import type { z } from "zod";
import type { Bindings } from "../../bindings";
import { createDb } from "../../db";
import {
  capsuleAuthoringLocalUploads as uploads,
  computes,
  computeSchemas,
  computeDisplayDefaults,
  computeSourceRequests as requests,
  formationJobs,
  formationResults,
  privateProcessAdmissions,
} from "../../db/schema";
import { inspectSourceIcon } from "./icon";
import { acquireSourceIcon } from "./icon_acquisition";
import { submitFormationJob } from "../formation/registry";
import { mayFormUpdateForCompute } from "../compute_instances/schema_update";
import {
  isApplicationApproved,
  isApproved,
  recordSourceApprovalRequest,
} from "../process_approvals/approvals";
import { decodeZip, encodeSourceArchive } from "./archive";
import {
  normalizeSourcePath,
  normalizeSourceFiles,
  normalizeTextSource,
  sourceCreationSchema,
  sourceVersionSchema,
  SOURCE_LOCAL_EDIT_LIMITS,
  SOURCE_LIMITS,
  type SourceFile,
} from "./input";
import { loadAppSchemaFiles, sourceTreeDigest } from "./source_tree";
import type { SourcePatchChange } from "./input";
import { evaluateSourcePatch } from "./patch";
import { SourceServiceError } from "./errors";
export { SourceServiceError } from "./errors";
import { resolvePublicGithubSource } from "./github_source";
import { publicSourceArchiveAdmission } from "./source_archive";
import { sourceArchiveReference } from "../formation/source_archive";

/** Apply a bounded change set to a verified base, then enter the exact same
 * full-tree Formation path as createSourceSchema. The full tree exists only
 * inside the worker request; it is never returned through the management API. */
export async function createAppSchemaVersionPatch(
  env: Bindings,
  userId: string,
  key: string,
  input: {
    compute_id: string;
    from_schema_id: string;
    expected_source_digest: string;
    changes: SourcePatchChange[];
    metadata?: z.infer<typeof sourceVersionSchema>["metadata"];
    idempotency_key?: string;
  },
) {
  if (!key || key.length > 128 || /[^\x21-\x7e]/.test(key))
    throw new SourceServiceError("idempotency_key_required");
  const base = await loadAppSchemaFiles(env, userId, input.from_schema_id);
  if (base.compute_id !== input.compute_id)
    throw new SourceServiceError("compute_schema_not_found", 404);
  const evaluated = await evaluateSourcePatch(
    base.files,
    input.expected_source_digest,
    input.changes,
  );
  const hasReplaceText = input.changes.some(
    (change) => change.op === "replace_text",
  );
  const patchFingerprint = await textDigest(
    JSON.stringify([
      hasReplaceText ? "source-patch-replace-text-v1" : "source-patch-v1",
      input.compute_id,
      input.from_schema_id,
      input.expected_source_digest,
      input.changes.map((change) => {
        switch (change.op) {
          case "delete":
            return [change.path, "delete"];
          case "upsert":
            return [change.path, "upsert", change.content];
          case "replace_text":
            return [
              change.path,
              "replace_text",
              change.expected_file_digest,
              change.edits.map((edit) => [edit.old_text, edit.new_text]),
            ];
          default: {
            const exhaustive: never = change;
            throw new Error(`Unhandled source patch operation: ${exhaustive}`);
          }
        }
      }),
      input.metadata ?? null,
    ]),
  );
  return createSourceSchema(
    env,
    userId,
    key,
    {
      source: {
        kind: "files",
        files: [{ path: "index.html", content: "" }],
      },
      ...(input.metadata === undefined ? {} : { metadata: input.metadata }),
    } as SourceRequest,
    { computeId: input.compute_id, fromSchemaId: input.from_schema_id },
    patchFingerprint,
    evaluated.files,
  );
}

export async function previewAppSchemaSourcePatch(
  env: Bindings,
  userId: string,
  input: {
    compute_id: string;
    from_schema_id: string;
    expected_source_digest: string;
    changes: SourcePatchChange[];
  },
) {
  const base = await loadAppSchemaFiles(env, userId, input.from_schema_id);
  if (base.compute_id !== input.compute_id)
    throw new SourceServiceError("compute_schema_not_found", 404);
  const evaluated = await evaluateSourcePatch(
    base.files,
    input.expected_source_digest,
    input.changes,
    { includeDiff: true },
  );
  const result = {
    status: "valid" as const,
    base_source_digest: evaluated.baseSourceDigest,
    result_source_digest: evaluated.resultSourceDigest,
    changed_files: evaluated.changedFiles,
    diff: evaluated.diff,
    diff_truncated: evaluated.diffTruncated,
    formation_started: false as const,
  };
  if (
    new TextEncoder().encode(JSON.stringify(result)).length >
    SOURCE_LOCAL_EDIT_LIMITS.previewJsonBytes
  )
    throw new SourceServiceError("source_patch_limit_exceeded", 413, {
      limit: "preview_response_bytes",
      next_action: "reduce_the_number_of_changed_files",
      retryable_without_change: false,
    });
  return result;
}
export async function digest(bytes: Uint8Array): Promise<string> {
  return Array.from(
    new Uint8Array(await crypto.subtle.digest("SHA-256", bytes.slice().buffer)),
    (b) => b.toString(16).padStart(2, "0"),
  ).join("");
}
const textDigest = (s: string) => digest(new TextEncoder().encode(s));
/** Deterministic source request identity shared by guarded callers and the source service. */
export async function sourceRequestId(userId: string, operation: string, key: string) {
  return `sreq_${await textDigest(JSON.stringify([userId, operation, key]))}`;
}
const expiry = () => new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
/** Bounded streaming intake, shared by REST upload and MCP forwarding. */
export async function readBounded(
  body: ReadableStream<Uint8Array> | null,
  max: number,
): Promise<Uint8Array> {
  if (!body) throw new SourceServiceError("source_empty");
  const reader = body.getReader(),
    chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) break;
      size += next.value.length;
      if (size > max) {
        await reader.cancel();
        throw new SourceServiceError("source_size_limit", 413);
      }
      chunks.push(next.value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, at);
    at += chunk.length;
  }
  return bytes;
}
/** Reuse authoring upload rows and ASSETS_BUCKET, with an explicit format scope. */
export async function acceptSourceUpload(
  env: Bindings,
  userId: string,
  kind: "zip" | "icon",
  bytes: Uint8Array,
  requestKey?: string,
) {
  if (requestKey !== undefined && !/^[\x21-\x7e]{1,128}$/.test(requestKey))
    throw new SourceServiceError("idempotency_key_invalid", 400);
  const icon = kind === "icon" ? await inspectSourceIcon(bytes) : null;
  if (kind === "zip") decodeZip(bytes);
  const hash = await digest(bytes);
  const id = requestKey
    ? `upl_${await textDigest(JSON.stringify([userId, kind, requestKey]))}`
    : `upl_${ulid()}`;
  const db = createDb(env.DB);
  const response = (row: typeof uploads.$inferSelect) => ({
    upload_id: row.id,
    expires_at: row.expiresAt,
    media_type: icon?.mediaType ?? "application/zip",
    size: row.compressedBytes,
    digest: row.archiveDigest,
  });
  const replay = async () => {
    const [row] = await db.select().from(uploads).where(eq(uploads.id, id));
    if (!row) return null;
    if (row.userId !== userId || row.archiveDigest !== `sha256:${hash}`)
      throw new SourceServiceError("idempotency_conflict", 409);
    if (Date.parse(row.expiresAt) <= Date.now())
      throw new SourceServiceError("upload_expired", 410);
    return row;
  };
  const previous = await replay();
  if (previous) return response(previous);
  // Content in the object key prevents a racing different-body retry from
  // overwriting the winning bytes before the DB uniqueness fence decides.
  const objectKey = `compute-source-inputs/${kind}/${id}/${hash}`;
  await env.ASSETS_BUCKET.put(objectKey, bytes, {
    httpMetadata: { contentType: icon?.mediaType ?? "application/zip" },
  });
  try {
    const [created] = await db
      .insert(uploads)
      .values({
        id,
        userId,
        status: "complete",
        objectKey,
        displayName: kind,
        observedFileCount: 0,
        observedUncompressedBytes: 0,
        archiveDigest: `sha256:${hash}`,
        compressedBytes: bytes.length,
        expiresAt: expiry(),
        completedAt: new Date().toISOString(),
      })
      .onConflictDoNothing()
      .returning();
    if (created) return response(created);
    const winner = await replay();
    if (!winner) throw new SourceServiceError("upload_not_complete", 409);
    return response(winner);
  } catch (error) {
    const [winner] = await db
      .select({ key: uploads.objectKey })
      .from(uploads)
      .where(eq(uploads.id, id));
    if (winner?.key !== objectKey) await env.ASSETS_BUCKET.delete(objectKey);
    throw error;
  }
}

async function ownedCompletedUpload(
  env: Bindings,
  userId: string,
  id: string,
  kind: "zip" | "icon" | "legacy",
  allowExpiredInspection = false,
) {
  const [row] = await createDb(env.DB)
    .select()
    .from(uploads)
    .where(and(eq(uploads.id, id), eq(uploads.userId, userId)))
    .limit(1);
  if (!row) throw new SourceServiceError("upload_not_found", 404);
  if (row.status !== "complete" || !row.archiveDigest)
    throw new SourceServiceError("upload_not_complete", 409);
  if (!allowExpiredInspection && Date.parse(row.expiresAt) <= Date.now())
    throw new SourceServiceError("upload_expired", 410);
  if (
    kind === "legacy"
      ? row.objectKey.startsWith("compute-source-inputs/")
      : !row.objectKey.startsWith(`compute-source-inputs/${kind}/`)
  )
    throw new SourceServiceError("upload_kind_mismatch");
  return row;
}

/** Inspect the existing approval boundary for one owned immutable upload.
 * This never grants approval, creates a Compute, or allocates a Formation job. */
export async function sourceArchiveAdmission(
  env: Bindings,
  userId: string,
  uploadId: string,
  expectedDigest: string,
  { inspectExpired = false }: { inspectExpired?: boolean } = {},
) {
  if (!/^sha256:[a-f0-9]{64}$/.test(expectedDigest))
    throw new SourceServiceError("source_digest_invalid");
  const upload = await ownedCompletedUpload(env, userId, uploadId, "legacy", inspectExpired);
  if (upload.archiveDigest !== expectedDigest)
    throw new SourceServiceError("upload_digest_mismatch", 409);
  const present = Boolean(await env.ASSETS_BUCKET.head(upload.objectKey));
  if (!present && !inspectExpired)
    throw new SourceServiceError("upload_not_found", 404);
  const approved = await isApproved(createDb(env.DB), "source_archive", expectedDigest);
  const expired = Date.parse(upload.expiresAt) <= Date.now();
  return {
    environment: env.APP_ENV,
    upload_id: upload.id,
    source_archive_digest: expectedDigest,
    status: approved ? "approved" as const : "approval_required" as const,
    upload_status: expired ? "expired" as const : "complete" as const,
    source_archive_present: present,
    archive_reference_eligible: approved && !expired && present,
    blocked_reasons: [
      ...(!approved ? ["source_archive_not_approved"] : []),
      ...(expired ? ["upload_expired"] : []),
      ...(!present ? ["upload_object_missing"] : []),
    ],
    observed_file_count: upload.observedFileCount,
    observed_uncompressed_bytes: upload.observedUncompressedBytes,
    compressed_bytes: upload.compressedBytes,
    expires_at: upload.expiresAt,
  };
}
export async function ownedUpload(
  env: Bindings,
  userId: string,
  id: string,
  kind: "zip" | "icon",
) {
  const row = await ownedCompletedUpload(env, userId, id, kind);
  const object = await env.ASSETS_BUCKET.get(row.objectKey);
  if (!object) throw new SourceServiceError("upload_not_found", 404);
  const bytes = await readBounded(
    object.body,
    kind === "icon" ? 256 * 1024 : SOURCE_LIMITS.zipBytes,
  );
  if (`sha256:${await digest(bytes)}` !== row.archiveDigest)
    throw new SourceServiceError("upload_digest_mismatch", 409);
  return { row, bytes };
}
type SourceRequest =
  | z.infer<typeof sourceCreationSchema>
  | Omit<z.infer<typeof sourceVersionSchema>, "from_schema_id">;
/**
 * #1570: does this authored manifest ask for the capsule/2 portable-application
 * frontend? Only the exact authored schema string is recognised; a future
 * `ato.capsule/3` stays a Rust `unsupported_capsule_schema` refusal rather than
 * being silently routed here.
 */
export function isPortableApplicationManifest(
  manifestToml: string | null | undefined,
): boolean {
  if (typeof manifestToml !== "string") return false;
  return /^\s*schema\s*=\s*["']ato\.capsule\/2["']\s*$/m.test(manifestToml);
}

export async function createSourceSchema(
  env: Bindings,
  userId: string,
  key: string,
  input: SourceRequest | { legacy_upload_id: string; display_name?: string },
  target?: { computeId: string; fromSchemaId: string },
  idempotencyFingerprint?: string,
  normalizedSourceFiles?: SourceFile[],
) {
  if (!key || key.length > 128 || /[^\x21-\x7e]/.test(key))
    throw new SourceServiceError("idempotency_key_required");
  const privateIsolated =
    !("legacy_upload_id" in input) &&
    input.admission_mode === "private_isolated";
  const privateNative =
    !("legacy_upload_id" in input) &&
    privateIsolated &&
    input.source.kind === "github" &&
    input.source.requested_outputs.length === 1 &&
    input.source.requested_outputs[0] === "portable_application";
  if (
    !("legacy_upload_id" in input) &&
    input.proposed_manifest_toml !== undefined &&
    (!privateIsolated ||
      new TextEncoder().encode(input.proposed_manifest_toml).byteLength > 65536)
  )
    throw new SourceServiceError("private_proposal_unsupported", 409);
  if (
    !("legacy_upload_id" in input) &&
    privateIsolated &&
    (env.PRIVATE_UNTRUSTED_PROCESS_ENABLED !== "true" ||
      target ||
      input.source.kind !== "github" ||
      !input.source.source_archive_job_id ||
      input.source.materialization_job_id ||
      input.source.requested_outputs.length !== 1 ||
      (input.source.requested_outputs[0] !== "process_workspace" &&
        !privateNative) ||
      (privateNative &&
        (!["staging", "preview"].includes(env.APP_ENV ?? "") ||
          env.PRIVATE_NATIVE_PIXEL_FORMATION_ENABLED !== "true" ||
          !input.proposed_manifest_toml)) ||
      input.data_ports !== undefined ||
      input.derivation_ref !== undefined)
  )
    throw new SourceServiceError("private_source_policy_unsupported", 409);
  const db = createDb(env.DB);
  const operation = target ? `update:${target.computeId}` : "create";
  let targetKind: "static_web" | "process" | null = null;
  const id = await sourceRequestId(userId, operation, key);
  const [prior] = await db.select().from(requests).where(eq(requests.id, id));
  // Authorization is repeated on replay, but a successful replay does not require
  // an upload to remain within its original intake lifetime.
  if (target) {
    const [compute] = await db
      .select()
      .from(computes)
      .where(
        and(
          eq(computes.id, target.computeId),
          eq(computes.ownerUserId, userId),
        ),
      );
    if (!compute) throw new SourceServiceError("compute_not_found", 404);
    if (!prior) {
      const allowed = await mayFormUpdateForCompute(db, {
        computeId: target.computeId,
        ownerUserId: userId,
        fromSchemaId: target.fromSchemaId,
      });
      if (!allowed.ok)
        throw new SourceServiceError(
          allowed.error,
          allowed.error === "update_from_schema_stale" ? 409 : 404,
        );
      targetKind = allowed.value.kind;
    }
  }
  const canonical =
    "legacy_upload_id" in input
      ? [input.legacy_upload_id, input.display_name ?? null]
      : [
          normalizedSourceFiles
            ? [
                "normalized-files",
                await sourceTreeDigest(normalizedSourceFiles),
              ]
            : input.source.kind === "files"
              ? [
                  "files",
                  normalizeTextSource(input.source.files).map((f) => [
                    f.path,
                    new TextDecoder("utf-8", {
                      fatal: true,
                      ignoreBOM: true,
                    }).decode(f.bytes),
                  ]),
                ]
              : input.source.kind === "github"
                ? [
                    "github",
                    githubUrlSchema.parse(input.source.url).canonicalRepository.toLowerCase(),
                    input.source.ref ?? null,
                    input.source.subdirectory,
                    [...input.source.requested_outputs].sort(),
                    ...(input.source.materialization_job_id ? [input.source.materialization_job_id] : []),
                    ...(input.source.source_archive_job_id ? ["source-archive-v1", input.source.source_archive_job_id] : []),
                  ]
                : input.source.kind === "archive"
                  ? ["archive", input.source.upload_id, input.source.expected_archive_digest]
                  : ["zip", input.source.upload_id],
          input.metadata?.title ?? null,
          ...(privateIsolated ? ["private-isolated-v1"] : []),
          ...(!("legacy_upload_id" in input) && input.proposed_manifest_toml !== undefined
            ? [["proposed-manifest-v1", await textDigest(input.proposed_manifest_toml)]] : []),
          input.metadata?.icon === undefined
            ? target
              ? ["inherit"]
              : null
            : input.metadata.icon
              ? "path" in input.metadata?.icon
                ? ["path", normalizeSourcePath(input.metadata.icon.path)]
                : ["upload", input.metadata.icon.upload_id]
              : null,
        ];
  if ("data_ports" in input && input.data_ports !== undefined)
    canonical.push([
      "data_ports",
      JSON.stringify(canonicalDataPorts(input.data_ports)),
    ]);
  const fingerprint =
    idempotencyFingerprint ??
    (await textDigest(
      JSON.stringify([canonical, target?.fromSchemaId ?? null]),
    ));
  if (prior && prior.fingerprint !== fingerprint)
    throw new SourceServiceError("idempotency_conflict", 409);
  if (prior?.status === "failed")
    throw new SourceServiceError(prior.error ?? "source_request_failed", 409);
  if (prior?.status === "queued") {
    if (privateIsolated) {
      const [grant] = await db.select().from(privateProcessAdmissions)
        .where(eq(privateProcessAdmissions.jobId, prior.jobId));
      if (!grant || grant.revokedAt || grant.ownerUserId !== userId || grant.computeId !== prior.computeId)
        throw new SourceServiceError("private_source_admission_revoked_or_mismatched", 409);
    }
    return { compute_id: prior.computeId, formation_job_id: prior.jobId };
  }
  const github =
    !("legacy_upload_id" in input) && input.source.kind === "github"
      ? input.source
      : null;
  if (
    github &&
    (normalizedSourceFiles ||
      ("data_ports" in input && input.data_ports !== undefined))
  )
    throw new SourceServiceError("github_source_mutation_forbidden");
  if (
    github &&
    !("legacy_upload_id" in input) &&
    input.metadata?.icon &&
    "path" in input.metadata.icon
  )
    throw new SourceServiceError("github_icon_requires_separate_upload");
  // An interrupted request that already queued its job keeps the first pinned
  // commit. A resumed reservation must never resolve the moving ref again.
  if (github && prior) {
    const [existingJob] = await db
      .select()
      .from(formationJobs)
      .where(eq(formationJobs.id, prior.jobId));
    if (
      existingJob?.requestedByUserId === userId &&
      existingJob.computeId === prior.computeId &&
      existingJob.requestIdempotencyKey === id
    ) {
      if (privateIsolated) {
        const [grant] = await db.select().from(privateProcessAdmissions)
          .where(eq(privateProcessAdmissions.jobId, existingJob.id));
        if (!grant || grant.revokedAt || grant.ownerUserId !== userId || grant.computeId !== prior.computeId)
          throw new SourceServiceError("private_source_admission_revoked_or_mismatched", 409);
      }
      await db
        .update(requests)
        .set({ status: "queued" })
        .where(eq(requests.id, id));
      return { compute_id: prior.computeId, formation_job_id: existingJob.id };
    }
  }
  let githubSource: Extract<FormationSourceV1, { kind: "git_hub" }> | null =
    null;
  if (github?.materialization_job_id && github.source_archive_job_id)
    throw new SourceServiceError("github_source_pointer_conflict");
  if (github?.materialization_job_id) {
    const evidence = await githubMaterializationAdmission(
      env,
      userId,
      github.materialization_job_id,
    );
    const repository = githubUrlSchema
      .parse(github.url)
      .canonicalRepository.toLowerCase();
    if (
      repository !==
        `https://github.com/${evidence.source.owner}/${evidence.source.repository}` ||
      github.ref !== evidence.source.resolved_commit_sha ||
      github.subdirectory !== evidence.source.subdirectory
    )
      throw new SourceServiceError(
        "github_materialization_selection_mismatch",
        409,
      );
    // The source receipt v1 has no expanded-size/file-count authority. Even an
    // explicitly approved archive cannot become a fabricated complete upload.
    throw new SourceServiceError(
      evidence.status === "approved"
        ? "github_materialization_not_formation_ready"
        : "source_archive_not_approved",
      409,
      evidence,
    );
  }

  let archiveInput: Extract<
    FormationSourceV1,
    { kind: "uploaded_archive" }
  > | null = null;
  let pinnedArchiveDigest: string | null = null;
  if (github?.source_archive_job_id) {
    const admission = await publicSourceArchiveAdmission(
      env,
      userId,
      github.source_archive_job_id,
    );
    const source = admission.source_selection;
    if (
      githubUrlSchema.parse(github.url).canonicalRepository.toLowerCase() !==
        `https://github.com/${source.owner}/${source.repository}` ||
      github.ref !== source.resolved_commit_sha ||
      github.subdirectory !== source.subdirectory
    )
      throw new SourceServiceError(
        "github_materialization_selection_mismatch",
        409,
      );
    if (!(privateIsolated ? admission.private_formation_source : admission.archive_reference_eligible) || !admission.source_evidence)
      throw new SourceServiceError(
        "source_archive_not_formation_ready",
        409,
        admission,
      );
    const descriptor = admission.source_evidence.archive_descriptor;
    pinnedArchiveDigest = descriptor.source_archive_digest;
    githubSource = source;
    archiveInput = {
      kind: "uploaded_archive",
      archive_ref: sourceArchiveReference(github.source_archive_job_id),
      expected_archive_digest: descriptor.source_archive_digest,
      expected_source_tree_digest: descriptor.source_tree_digest,
      subdirectory: descriptor.subdirectory,
    };
  } else if (github) {
    githubSource = await resolvePublicGithubSource(env, userId, github);
  }
  // Resolve only immutable formation presentation, never mutable Compute overrides.
  const inherited =
    target && !("legacy_upload_id" in input)
      ? await schemaPresentation(db, target.fromSchemaId, false)
      : null;
  let files: SourceFile[] = [],
    title: string;
  let legacy: Awaited<ReturnType<typeof ownedCompletedUpload>> | undefined;
  const referencedArchive = !("legacy_upload_id" in input) && input.source.kind === "archive" ? input.source : null;
  if ("legacy_upload_id" in input || referencedArchive) {
    legacy = await ownedCompletedUpload(
      env,
      userId,
      "legacy_upload_id" in input ? input.legacy_upload_id : referencedArchive!.upload_id,
      "legacy",
    );
    // Preserve the existing large-archive Formation lane. The control-plane
    // Worker must not download, unpack or re-encode this tar+zstd upload.
    if (!(await env.ASSETS_BUCKET.head(legacy.objectKey)))
      throw new SourceServiceError("upload_not_found", 404);
    if (!("legacy_upload_id" in input)) {
      if (legacy.archiveDigest !== referencedArchive!.expected_archive_digest)
        throw new SourceServiceError("upload_digest_mismatch", 409);
      if (!(await isApproved(db, "source_archive", legacy.archiveDigest!)))
        throw new SourceServiceError("source_archive_not_approved", 409, {
          reason: "approval_required",
          upload_id: legacy.id,
          source_archive_digest: legacy.archiveDigest,
        });
      if (input.metadata?.icon)
        throw new SourceServiceError("archive_icon_requires_separate_upload", 400);
      if (normalizedSourceFiles || input.data_ports !== undefined)
        throw new SourceServiceError("archive_source_mutation_forbidden", 400);
    }
    title = "legacy_upload_id" in input
      ? input.display_name ?? legacy.displayName
      : input.metadata?.title ?? inherited?.title ?? legacy.displayName;
  } else if (github) {
    title = input.metadata?.title ?? inherited?.title ?? "";
    if (!title) throw new SourceServiceError("source_title_required");
  } else {
    files =
      normalizedSourceFiles ??
      (input.source.kind === "files"
        ? normalizeTextSource(input.source.files)
        : input.source.kind === "github" ? [] : decodeZip(
            (await ownedUpload(env, userId, input.source.upload_id, "zip"))
              .bytes,
          ));
    title = input.metadata?.title ?? inherited?.title ?? "";
    if (!title) throw new SourceServiceError("source_title_required");
  }
  if ("data_ports" in input && input.data_ports !== undefined)
    files = materializePresetPorts(files, input.data_ports);
  // Keep the existing inline/ZIP TypeScript boundary; approved archive
  // references carry their authored build to the Rust authority.
  if (
    !legacy &&
    files.some((f) => /\.tsx?$/i.test(f.path))
  )
    throw new SourceServiceError("source_typescript_unsupported");
  let icon: Awaited<ReturnType<typeof inspectSourceIcon>> | null = null,
    iconBytes: Uint8Array | null = null;
  if (!("legacy_upload_id" in input) && input.metadata?.icon) {
    const ref = input.metadata.icon;
    iconBytes =
      "upload_id" in ref
        ? (await ownedUpload(env, userId, ref.upload_id, "icon")).bytes
        : (files.find((f) => f.path === normalizeSourcePath(ref.path))?.bytes ??
          null);
    if (!iconBytes) throw new SourceServiceError("source_icon_not_found", 404);
    icon = await inspectSourceIcon(iconBytes);
  } else if (!github && !("legacy_upload_id" in input) && input.metadata?.icon === undefined && !inherited?.iconKey) {
    const acquired = await acquireSourceIcon(files, env);
    if (acquired) { icon = acquired.icon; iconBytes = acquired.bytes; }
  }
  const manifest = files.find((f) => f.path === "capsule.toml");
  let manifestToml: string | undefined;
  try {
    manifestToml = manifest
      ? new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
          manifest.bytes,
        )
      : (legacy?.manifestToml ?? undefined);
  } catch {
    throw new SourceServiceError("source_invalid_utf8");
  }
  if (!("legacy_upload_id" in input) && input.proposed_manifest_toml !== undefined)
    manifestToml = input.proposed_manifest_toml;
  const portableV2 = isPortableApplicationManifest(manifestToml);
  if (privateIsolated && portableV2)
    throw new SourceServiceError("private_proposal_unsupported", 409);
  const suffix = id.slice(5),
    computeId = target?.computeId ?? `cmp_${suffix}`,
    jobId = `fjob_${suffix}`,
    // GitHub has no synthetic upload: accepted Worker evidence owns its tree.
    uploadId = github ? "" : legacy?.id ?? `upl_src_${suffix}`;
  const archive = legacy || github ? null : encodeSourceArchive(files),
    archiveDigest = github ? pinnedArchiveDigest : legacy?.archiveDigest ?? `sha256:${await digest(archive!)}`,
    objectKey = `authoring-source-uploads/${uploadId}.tar.zst`;
  // ato-api#631: a process workspace is admitted for an approved App's own
  // Compute — every update, at once, with no per-version approval — or for the
  // exact archive an operator approved as a new App's first process build.
  // Legacy files/archive inputs retain their static-only fallback. GitHub
  // outputs are explicit and unapproved nonstatic requests are refused below.
  // An existing process App is never quietly rebuilt as static.
  const processAdmitted =
    (target !== undefined &&
      (await isApplicationApproved(db, target.computeId))) ||
    (archiveDigest !== null &&
      (await isApproved(db, "source_archive", archiveDigest)));
  // #1570: capsule/2 needs the same operator approval the v1 process lane
  // requires. A v2 OCI build pulls an image, so only an approved source/app may
  // be given `dependency_resolution`; an unapproved source fails closed here
  // instead of being given the network.
  if (portableV2 && !processAdmitted)
    throw new SourceServiceError("portable_source_not_approved", 409, {
      reason: "application_approval_required",
      compute_id: target?.computeId ?? null,
      required_approval: "application",
      source_selection: githubSource,
      next_action: target
        ? "ask_an_operator_to_approve_the_existing_application"
        : "use_an_approved_immutable_archive_for_initial_portable_admission",
    });
  if (portableV2 && github) {
    const requested = [...github.requested_outputs].sort();
    if (requested.length !== 1 || requested[0] !== "portable_application")
      throw new SourceServiceError("portable_application_output_required", 409, {
        requested_outputs: requested,
        required_outputs: ["portable_application"],
      });
  }
  if (
    !portableV2 &&
    github &&
    (targetKind === "process" ||
      github.requested_outputs.some((output) => output !== "static_web")) &&
    !processAdmitted && !privateIsolated
  )
    throw new SourceServiceError("process_source_not_approved", 409, {
      reason: "application_approval_required",
      compute_id: target?.computeId ?? null,
      required_approval: "application",
      source_selection: githubSource,
      next_action: target
        ? "ask_an_operator_to_approve_the_existing_application"
        : "use_an_approved_immutable_archive_for_initial_nonstatic_admission",
    });
  if (targetKind === "process" && !processAdmitted) {
    // No Formation job exists for a refused update, so the refusal itself is
    // what an operator approves from: the exact archive, recorded with enough
    // to recognise it. Re-sending the same files after approval admits it.
    const request = await recordSourceApprovalRequest(db, {
      digest: archiveDigest!,
      computeId: target!.computeId,
      userId,
      title: title || null,
      sourceTreeDigest: legacy ? null : await sourceTreeDigest(files),
      fileCount: legacy ? legacy.observedFileCount : files.length,
      totalBytes: legacy
        ? legacy.observedUncompressedBytes
        : files.reduce((n, f) => n + f.bytes.length, 0),
    });
    throw new SourceServiceError("process_source_not_approved", 409, {
      approval_request_id: request.id,
    });
  }
  const inheritIcon =
    !("legacy_upload_id" in input) && input.metadata?.icon === undefined;
  const iconKey = icon
    ? `compute-default-icons/${computeId}/${suffix}/${icon.digest}`
    : inheritIcon
      ? (inherited?.iconKey ?? null)
      : null;
  await db
    .insert(requests)
    .values({
      id,
      userId,
      fingerprint,
      computeId,
      jobId,
      uploadId,
      status: "reserved",
      title,
      iconKey,
      iconType: icon?.mediaType ?? (inheritIcon ? inherited?.iconType : null),
      iconDigest: icon?.digest ?? (inheritIcon ? inherited?.iconDigest : null),
      isNew: !target,
      expiresAt: expiry(),
    })
    .onConflictDoNothing();
  const [reserved] = await db
    .select()
    .from(requests)
    .where(eq(requests.id, id));
  if (reserved.fingerprint !== fingerprint)
    throw new SourceServiceError("idempotency_conflict", 409);
  const dataPortError = legacy || github
    ? null
    : await stageDataPorts(
        env,
        id,
        effectiveArchiveSource(files),
        "data_ports" in input ? input.data_ports : undefined,
      );
  const catalogError =
    dataPortError ??
    (legacy || github
      ? null
      : await stageCatalog(env, id, effectiveArchiveSource(files)));
  // Home Widgets: project the non-semantic `ato.presentation.json` descriptor
  // (if any) for this Formation job. Best-effort by design — a missing or
  // invalid descriptor stores `[]` and never fails the request, and the file
  // is never an input to Contract/Derivation canonicalization.
  if (!github) await saveWidgetSourceForJob(db, { jobId, computeId, files });
  if (archive)
    await env.ASSETS_BUCKET.put(objectKey, archive, {
      httpMetadata: { contentType: "application/zstd" },
    });
  if (iconKey && iconBytes)
    await env.ASSETS_BUCKET.put(iconKey, iconBytes, {
      httpMetadata: { contentType: icon!.mediaType },
    });
  // Deterministic IDs + conflict guards make a crashed reservation resumable.
  if (!target)
    await db
      .insert(computes)
      .values({
        id: computeId,
        ownerUserId: userId,
        originKind: github ? "github_public" : "local_upload",
        // This is owner-scoped source creation, not global public-App adoption.
        originKey: null,
        displayName: title,
      })
      .onConflictDoNothing();
  if (privateIsolated && github?.source_archive_job_id && archiveDigest) {
    const [ownedCompute] = await db.select({ id: computes.id }).from(computes)
      .where(and(eq(computes.id, computeId), eq(computes.ownerUserId, userId)));
    if (!ownedCompute) throw new SourceServiceError("compute_not_found", 404);
    await db.insert(privateProcessAdmissions).values({
      jobId, ownerUserId: userId, computeId,
      sourceArchiveJobId: github.source_archive_job_id,
      archiveDigest, createdAt: new Date().toISOString(),
    }).onConflictDoNothing();
    const [grant] = await db.select().from(privateProcessAdmissions).where(eq(privateProcessAdmissions.jobId, jobId));
    if (!grant || grant.revokedAt || grant.ownerUserId !== userId || grant.computeId !== computeId ||
        grant.sourceArchiveJobId !== github.source_archive_job_id || grant.archiveDigest !== archiveDigest)
      throw new SourceServiceError("private_source_admission_revoked_or_mismatched", 409);
  }
  if (archive)
    await db
      .insert(uploads)
      .values({
        id: uploadId,
        userId,
        status: "complete",
        objectKey,
        displayName: title,
        observedFileCount: files.length,
        observedUncompressedBytes: files.reduce(
          (n, f) => n + f.bytes.length,
          0,
        ),
        archiveDigest,
        compressedBytes: archive.length,
        expiresAt: expiry(),
        manifestToml,
      })
      .onConflictDoNothing();
  const queued = await submitFormationJob(db, {
    userId,
    computeId,
    capsuleRevisionId: null,
    job: {
      protocol: "ato.formation-job.v1",
      job_id: jobId,
      request_idempotency_key: id,
      source: archiveInput ?? githubSource ?? {
        kind: "uploaded_archive",
        archive_ref: uploadId,
        expected_archive_digest: archiveDigest!,
        subdirectory: "",
      },
      requested_outputs: portableV2
        ? ["portable_application"]
        : github
          ? [...github.requested_outputs].sort()
          : processAdmitted
            ? ["static_web", "process_workspace"]
            : ["static_web"],
      target: { triple: "x86_64-linux-gnu", workspace_guest_root: "/app" },
      policy: {
        policy_version: "formation-policy-v1",
        // Never opened for what a source looks like (Python files, a
        // capsule.toml). Only a job admitted for a process workspace by an
        // operator's judgement — an approved archive or an approved App — may
        // resolve: a Python process build always provisions its toolchain
        // over the network. The worker still grants network only to steps
        // that declare `needs_network`, and `publish_enabled` stays false.
        // #1570: a portable v2 build needs image pull, and only an approved
        // source/app is allowed that (see the refusal above).
        network: privateIsolated ? "denied" : portableV2
          ? "dependency_resolution"
          : processAdmitted
            ? "dependency_resolution"
            : "denied",
        publish_enabled: false,
        ...(privateIsolated ? { private_isolated: true } : {}),
      },
      authoring:
        portableV2 && "derivation_ref" in input && input.derivation_ref
          ? {
              manifest_toml: manifestToml,
              overrides: {},
              derivation_ref: input.derivation_ref,
            }
          : { manifest_toml: manifestToml, overrides: {} },
    },
  });
  if (!queued.ok && github && queued.code === "formation_job_idempotency_conflict") {
    const [winner] = await db.select().from(formationJobs)
      .where(eq(formationJobs.id, jobId));
    if (
      winner?.requestedByUserId === userId && winner.computeId === computeId &&
      winner.requestIdempotencyKey === id
    ) {
      await db.update(requests).set({ status: "queued" }).where(eq(requests.id, id));
      return { compute_id: computeId, formation_job_id: winner.id };
    }
  }
  if (!queued.ok) {
    await db
      .update(requests)
      .set({ status: "failed", error: queued.code })
      .where(eq(requests.id, id));
    throw new SourceServiceError(queued.code, queued.status);
  }
  if (catalogError)
    await db
      .update(formationJobs)
      .set({ status: "failed", updatedAt: new Date().toISOString() })
      .where(eq(formationJobs.id, jobId));
  await db
    .update(requests)
    .set({ status: "queued", error: catalogError })
    .where(eq(requests.id, id));
  return { compute_id: computeId, formation_job_id: queued.value.jobId };
}
export async function getAppSchema(
  env: Bindings,
  userId: string,
  schemaId: string,
) {
  const db = createDb(env.DB);
  const [row] = await db
    .select({ schema: computeSchemas, compute: computes })
    .from(computeSchemas)
    .innerJoin(computes, eq(computes.id, computeSchemas.computeId))
    .where(
      and(eq(computeSchemas.id, schemaId), eq(computes.ownerUserId, userId)),
    );
  if (!row) throw new SourceServiceError("compute_schema_not_found", 404);
  const display = await schemaPresentation(db, schemaId);
  const operationCatalog = await env.DB.prepare(
    "SELECT catalog_ref,catalog_json FROM compute_operation_catalogs WHERE schema_id=?",
  )
    .bind(schemaId)
    .first<{ catalog_ref: string; catalog_json: string }>();
  return {
    compute_id: row.compute.id,
    compute_schema_id: row.schema.id,
    operation_catalog: operationCatalog
      ? {
          catalog_ref: operationCatalog.catalog_ref,
          ...JSON.parse(operationCatalog.catalog_json),
        }
      : null,
    title: display?.title ?? row.compute.displayName,
    // The digest is what makes the icon URL immutable: replacing the picture
    // changes the URL, so a long-lived browser cache can never serve the old
    // one. Without it the URL is not safe to cache and the endpoint says so.
    icon_image_path:
      display?.iconKey && display.iconDigest
        ? `/v1/compute-schemas/${schemaId}/icon?v=${display.iconDigest}`
        : null,
    created_at: row.schema.createdAt,
    capsule_revision_id: row.schema.capsuleRevisionId,
    static_materialization_id: row.schema.staticMaterializationId,
    state_protocol: row.schema.stateProtocol,
  };
}
/** Expired intake bytes and abandoned pre-submit reservations have bounded GC. */
export async function sweepSourceResources(env: Bindings) {
  const db = createDb(env.DB),
    now = new Date().toISOString();
  const expired = await db
    .select()
    .from(uploads)
    .where(
      and(
        lt(uploads.expiresAt, now),
        like(uploads.objectKey, "compute-source-inputs/%"),
      ),
    )
    .limit(100);
  for (const row of expired) {
    await env.ASSETS_BUCKET.delete(row.objectKey);
    await db.delete(uploads).where(eq(uploads.id, row.id));
  }
  const stale = await db
    .select()
    .from(requests)
    .where(and(lt(requests.expiresAt, now), isNull(requests.collectedAt)))
    .limit(100);
  for (const row of stale) {
    const [job] = await db
      .select()
      .from(formationJobs)
      .where(eq(formationJobs.id, row.jobId));
    if (job?.status === "succeeded") {
      // Successful source closures remain available. Stop reconsidering them.
      await db
        .update(requests)
        .set({ status: "queued", collectedAt: now })
        .where(eq(requests.id, row.id));
      continue;
    }
    // Fencing trigger makes a late worker result fail after this transition.
    await db
      .update(formationJobs)
      .set({ status: "failed", updatedAt: now })
      .where(
        and(
          eq(formationJobs.id, row.jobId),
          inArray(formationJobs.status, ["queued", "running"]),
        ),
      );
    const [current] = await db
      .select()
      .from(formationJobs)
      .where(eq(formationJobs.id, row.jobId));
    if (current?.status === "succeeded") continue;
    await db
      .update(requests)
      .set({
        status: current ? "queued" : "failed",
        error: "source_request_expired",
      })
      .where(eq(requests.id, row.id));
    // Only collect resources allocated by this request. Legacy uploads keep
    // their existing lifecycle and may be referenced by another Formation job.
    const ownsUpload = row.uploadId === `upl_src_${row.id.slice(5)}`;
    if (ownsUpload)
      await env.ASSETS_BUCKET.delete(
        `authoring-source-uploads/${row.uploadId}.tar.zst`,
      );
    if (row.iconKey) {
      const [used] = await db
        .select({ id: formationResults.id })
        .from(formationResults)
        .innerJoin(requests, eq(requests.jobId, formationResults.jobId))
        .where(eq(requests.iconKey, row.iconKey));
      const [override] = await db
        .select()
        .from(computeDisplayDefaults)
        .where(eq(computeDisplayDefaults.iconKey, row.iconKey));
      if (!used && !override) await env.ASSETS_BUCKET.delete(row.iconKey);
    }
    if (ownsUpload)
      await db.delete(uploads).where(eq(uploads.id, row.uploadId));
    await db
      .update(requests)
      .set({ collectedAt: now })
      .where(eq(requests.id, row.id));
  }
}
