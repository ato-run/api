/** Physical source-only output. Runner evidence is not Contract K acceptance. */
import { and, eq, isNull, sql } from "drizzle-orm";
import { z } from "zod";
import { ulid } from "ulid";
import type { Database } from "../../db";
import {
  formationAttempts,
  formationJobs,
  sourceMaterializations,
  sourceRevisions,
} from "../../db/schema";
import { canonicalJson } from "../execution_contract_v1";
import { bytesToHex } from "../hash";
import { SOURCE_MEASUREMENT_LIMITS } from "../source_measurements";
import {
  FORMATION_SOURCE_ARCHIVE_POLICY_V1,
  formationJobDigestV1,
  validateFormationJobV1,
  type FormationJobV1,
} from "./contract_v1";
import { unknownForJob } from "./registry";
import { principalHoldsAttempt, type FormationPrincipal } from "./principal";
import { presignS3Url } from "../s3_presign";
import type { ArchiveTransportConfig } from "../submission_wizard/archive_transport";
import { verifyContentStream } from "../runtime_network/content_stream";
import {
  expectedObjectKey,
  SOURCE_MATERIALIZATION_RECEIPT_SCHEMA_V1,
} from "../submission_wizard/materialization_intake";
import {
  SOURCE_RECEIPT_SCHEMA_V1,
  computeReceiptDigest,
  findOrCreateSourceRevision,
} from "../submission_wizard/source_revision";
import { findOrCreateSourceMaterialization } from "../submission_wizard/source_materialization";

export const SOURCE_ARCHIVE_PROFILE = FORMATION_SOURCE_ARCHIVE_POLICY_V1;
export const SOURCE_ARCHIVE_MAX_BYTES = 256 * 1024 * 1024;
export const SOURCE_ARCHIVE_FORMATS = [
  "ato.source-archive.raw-tar-gzip/1",
  "ato.source-archive.raw-tar-zstd/1",
  "ato.source-archive.raw-tar/1",
] as const;
const digest = z.string().regex(/^sha256:[a-f0-9]{64}$/);
const contentRef = z.string().regex(/^(sha256|blake3):[a-f0-9]{64}$/);
const natural = (max: number) =>
  z
    .number()
    .int()
    .min(0)
    .max(max)
    .refine((n) => !Object.is(n, -0));
export const archiveDescriptor = z
  .object({
    archive_format_version: z.enum(SOURCE_ARCHIVE_FORMATS),
    source_archive_digest: digest,
    size_bytes: natural(SOURCE_ARCHIVE_MAX_BYTES).refine((n) => n > 0),
    source_tree_digest: contentRef,
    resolver_contract_version: z.enum([
      "ato.source-resolver.v1",
      "ato.source-resolver.v2",
    ]),
    subdirectory: z.string().max(512),
    source_closure_ref: contentRef,
    observed_file_count: natural(SOURCE_MEASUREMENT_LIMITS.files),
    observed_uncompressed_bytes: natural(
      SOURCE_MEASUREMENT_LIMITS.uncompressedBytes,
    ),
  })
  .strict();
export const sourceArchiveBinding = z
  .object({
    job_id: z.string().regex(/^fjob_[A-Za-z0-9_-]{1,120}$/),
    attempt_id: z.string().regex(/^fatt_[A-Za-z0-9_-]{1,120}$/),
    attempt_fence: natural(Number.MAX_SAFE_INTEGER).refine((n) => n > 0),
    job_digest: digest,
    archive_descriptor: archiveDescriptor,
  })
  .strict();
export const sourceArchiveCompletion = sourceArchiveBinding
  .extend({
    upload_id: z.string().regex(/^fsau_[A-Z0-9]{26}$/),
    binding_digest: digest,
  })
  .strict();
export const sourceArchiveResultSchema = sourceArchiveBinding
  .extend({
    kind: z.literal("source_archive"),
    status: z.literal("source_materialized"),
    binding_digest: digest,
    source_revision_id: z.string().regex(/^srev_[A-Za-z0-9_-]{1,120}$/),
    source_materialization_id: z.string().regex(/^smat_[A-Za-z0-9_-]{1,120}$/),
  })
  .strict();
export type SourceArchiveBinding = z.infer<typeof sourceArchiveBinding>;
type Completion = z.infer<typeof sourceArchiveCompletion>;
export type SourceArchiveResult = SourceArchiveBinding & {
  kind: "source_archive";
  status: "source_materialized";
  binding_digest: string;
  source_revision_id: string;
  source_materialization_id: string;
};
type Transfer = {
  kind: "source_archive";
  state: "reserved" | "accepted" | "aborted";
  upload_id: string;
  expires_at_ms: number;
  binding: SourceArchiveBinding;
  binding_digest: string;
  result?: SourceArchiveResult;
};
export class SourceArchiveError extends Error {
  constructor(
    readonly code: string,
    readonly status: 400 | 401 | 404 | 409 | 413 | 503 = 409,
  ) {
    super(code);
  }
}
const fail = (
  code: string,
  status: 400 | 401 | 404 | 409 | 413 | 503 = 409,
): never => {
  throw new SourceArchiveError(code, status);
};
export function isSourceArchiveJob(job: FormationJobV1): boolean {
  return (
    job.requested_outputs?.length === 1 &&
    job.requested_outputs[0] === "source_archive"
  );
}
export async function sourceArchiveBindingDigest(
  binding: SourceArchiveBinding,
): Promise<string> {
  return `sha256:${bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalJson(binding)))))}`;
}
export function stagingObjectKey(uploadId: string): string {
  if (!/^fsau_[A-Z0-9]{26}$/.test(uploadId))
    return fail("source_archive_ticket_invalid", 400);
  return `formation/source-archives/staging/v1/${uploadId}`;
}
function transfer(json: string | null): Transfer | null {
  return json ? (JSON.parse(json) as Transfer) : null;
}
export async function sourceArchiveContext(
  db: Database,
  principal: FormationPrincipal,
  raw: unknown,
  accepted = false,
  cleanup = false,
) {
  const parsed = sourceArchiveBinding.safeParse(raw);
  if (!parsed.success) return fail("source_archive_binding_invalid", 400);
  const binding = parsed.data;
  const [job] = await db
    .select()
    .from(formationJobs)
    .where(eq(formationJobs.id, binding.job_id));
  const [attempt] = await db
    .select()
    .from(formationAttempts)
    .where(
      and(
        eq(formationAttempts.id, binding.attempt_id),
        eq(formationAttempts.jobId, binding.job_id),
      ),
    );
  if (
    !job ||
    !attempt ||
    !principalHoldsAttempt(principal, job, attempt) ||
    (principal.kind === "user" &&
      principal.runnerId !== undefined &&
      principal.runnerId !== attempt.claimedByRunnerId)
  )
    return fail("source_archive_not_found", 404);
  const declared = JSON.parse(job.jobJson) as FormationJobV1;
  if (
    !isSourceArchiveJob(declared) ||
    !validateFormationJobV1(declared).ok ||
    declared.source.kind !== "git_hub"
  )
    return fail("source_archive_job_invalid");
  if (
    job.computeId !== null ||
    job.capsuleRevisionId !== null ||
    job.jobDigest !== binding.job_digest ||
    (!cleanup && job.currentAttemptFence !== binding.attempt_fence) ||
    attempt.attemptFence !== binding.attempt_fence
  )
    return fail("source_archive_context_mismatch");
  if (!cleanup && (await unknownForJob(db, job.id)))
    return fail("formation_effect_unknown");
  const checkedDigest = await formationJobDigestV1(declared);
  if (
    declared.job_id !== job.id ||
    !checkedDigest.ok ||
    checkedDigest.value !== job.jobDigest
  )
    return fail("source_archive_job_digest_mismatch");
  const state = transfer(attempt.outputJson);
  if (
    !cleanup &&
    !(
      accepted &&
      state?.state === "accepted" &&
      job.status === "succeeded" &&
      attempt.status === "succeeded"
    ) &&
    (job.status !== "running" || attempt.status !== "running")
  )
    return fail("source_archive_attempt_not_running");
  if (declared.source.subdirectory !== binding.archive_descriptor.subdirectory)
    return fail("source_archive_selection_mismatch");
  return { job, attempt, declared, binding, state };
}
function activePredicate(binding: SourceArchiveBinding) {
  return sql`EXISTS (SELECT 1 FROM formation_jobs j WHERE j.id=${binding.job_id} AND j.status='running' AND j.current_attempt_fence=${binding.attempt_fence} AND j.job_digest=${binding.job_digest} AND NOT EXISTS (SELECT 1 FROM formation_job_unknowns u WHERE u.job_id=j.id))`;
}
export async function authorizeSourceArchive(
  db: Database,
  principal: FormationPrincipal,
  raw: unknown,
  config: ArchiveTransportConfig | null,
  now = new Date(),
) {
  if (!config) return fail("source_archive_transport_unconfigured", 503);
  const context = await sourceArchiveContext(db, principal, raw);
  const bindingDigest = await sourceArchiveBindingDigest(context.binding);
  let state = context.state;
  if (!state) {
    state = {
      kind: "source_archive",
      state: "reserved",
      upload_id: `fsau_${ulid()}`,
      expires_at_ms: now.getTime() + 300_000,
      binding: context.binding,
      binding_digest: bindingDigest,
    };
    const inserted = await db
      .update(formationAttempts)
      .set({ outputJson: canonicalJson(state) })
      .where(
        and(
          eq(formationAttempts.id, context.attempt.id),
          eq(formationAttempts.status, "running"),
          isNull(formationAttempts.outputJson),
          activePredicate(context.binding),
        ),
      )
      .returning();
    if (!inserted.length)
      return authorizeSourceArchive(db, principal, raw, config, now);
  }
  if (
    state.state !== "reserved" ||
    state.binding_digest !== bindingDigest ||
    state.expires_at_ms <= now.getTime()
  )
    return fail("source_archive_ticket_unavailable");
  const { endpoint, bucket, region, accessKeyId, secretAccessKey } = config;
  const shared = {
    endpoint,
    bucket,
    region,
    accessKeyId,
    secretAccessKey,
    key: stagingObjectKey(state.upload_id),
    now,
    expiresInSeconds: Math.max(
      1,
      Math.floor((state.expires_at_ms - now.getTime()) / 1000),
    ),
  };
  return {
    upload_id: state.upload_id,
    binding_digest: bindingDigest,
    expires_at_ms: state.expires_at_ms,
    upload_url: await presignS3Url({
      ...shared,
      method: "PUT",
      requiredHeaders: {
        "content-length": String(context.binding.archive_descriptor.size_bytes),
      },
    }),
    download_url: await presignS3Url({ ...shared, method: "GET" }),
  };
}
function completion(raw: unknown): {
  body: Completion;
  binding: SourceArchiveBinding;
} {
  const parsed = sourceArchiveCompletion.safeParse(raw);
  if (!parsed.success) return fail("source_archive_binding_invalid", 400);
  const { upload_id: _, binding_digest: __, ...binding } = parsed.data;
  return { body: parsed.data, binding };
}
function matchingTicket(
  context: Awaited<ReturnType<typeof sourceArchiveContext>>,
  body: Completion,
  hash: string,
): Transfer {
  const state = context.state;
  if (
    !state ||
    state.upload_id !== body.upload_id ||
    state.binding_digest !== body.binding_digest ||
    state.binding_digest !== hash
  )
    return fail("source_archive_ticket_mismatch");
  return state;
}
/** Delete only the server-minted staging key, including after a response retry.
 * A presigned PUT may outlive deletion until its fixed expiry; never delete a
 * final digest key. Late staging bytes can only consume this one reserved key. */
export async function abortSourceArchive(
  db: Database,
  bucket: R2Bucket,
  principal: FormationPrincipal,
  raw: unknown,
) {
  const { body, binding } = completion(raw);
  const context = await sourceArchiveContext(
    db,
    principal,
    binding,
    true,
    true,
  );
  const state = matchingTicket(
    context,
    body,
    await sourceArchiveBindingDigest(binding),
  );
  if (
    state.state === "reserved" &&
    context.job.status === "running" &&
    context.job.currentAttemptFence === body.attempt_fence &&
    !(await unknownForJob(db, body.job_id))
  ) {
    await db
      .update(formationAttempts)
      .set({ outputJson: canonicalJson({ ...state, state: "aborted" }) })
      .where(
        and(
          eq(formationAttempts.id, body.attempt_id),
          eq(formationAttempts.status, "running"),
          eq(formationAttempts.outputJson, context.attempt.outputJson!),
          activePredicate(binding),
        ),
      );
  }
  await bucket.delete(stagingObjectKey(body.upload_id));
  return { cleanup_confirmed: true };
}
function tarHeader(header: Uint8Array): boolean {
  if (header.every((value) => value === 0)) return true; // tar end marker / empty archive
  const encoded = new TextDecoder()
    .decode(header.subarray(148, 156))
    .replace(/[\0 ]/g, "");
  if (!/^[0-7]{1,7}$/.test(encoded)) return false;
  const checksum = header.reduce(
    (sum, value, index) => sum + (index >= 148 && index < 156 ? 32 : value),
    0,
  );
  const signedChecksum = header.reduce(
    (sum, value, index) =>
      sum +
      (index >= 148 && index < 156 ? 32 : value > 127 ? value - 256 : value),
    0,
  );
  const declared = Number.parseInt(encoded, 8);
  return checksum === declared || signedChecksum === declared;
}
/** Hash the stored object, not metadata; sniff the truthful transport profile.
 * The API does not expand the archive or reimplement Rust's tree authority. */
async function verifiedObject(
  bucket: R2Bucket,
  key: string,
  descriptor: SourceArchiveBinding["archive_descriptor"],
) {
  const object = await bucket.get(key);
  if (!object || object.size !== descriptor.size_bytes) {
    await object?.body.cancel();
    return fail("source_archive_size_mismatch");
  }
  const reader = object.body.getReader();
  const prefix = new Uint8Array(Math.min(512, descriptor.size_bytes));
  let collected = 0;
  try {
    while (collected < prefix.length) {
      const next = await reader.read();
      if (next.done) break;
      const part = next.value.subarray(0, prefix.length - collected);
      prefix.set(part, collected);
      collected += part.length;
    }
  } finally {
    await reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
  const format = descriptor.archive_format_version;
  const valid =
    format === SOURCE_ARCHIVE_FORMATS[0]
      ? prefix[0] === 0x1f && prefix[1] === 0x8b && prefix[2] === 8
      : format === SOURCE_ARCHIVE_FORMATS[1]
        ? prefix[0] === 0x28 &&
          prefix[1] === 0xb5 &&
          prefix[2] === 0x2f &&
          prefix[3] === 0xfd
        : collected === 512 && tarHeader(prefix);
  if (!valid) return fail("source_archive_format_mismatch");
  const bytes = await bucket.get(key);
  if (
    !bytes ||
    !(await verifyContentStream(
      bytes.body,
      descriptor.source_archive_digest,
      descriptor.size_bytes,
    ))
  )
    return fail("source_archive_digest_mismatch");
}
export async function completeSourceArchive(
  db: Database,
  bucket: R2Bucket,
  principal: FormationPrincipal,
  raw: unknown,
  now = new Date(),
): Promise<SourceArchiveResult> {
  const { body, binding } = completion(raw);
  const context = await sourceArchiveContext(db, principal, binding, true);
  const state = matchingTicket(
    context,
    body,
    await sourceArchiveBindingDigest(binding),
  );
  if (state.state === "accepted" && state.result) {
    await bucket.delete(stagingObjectKey(state.upload_id));
    return state.result;
  }
  if (state.state !== "reserved" || state.expires_at_ms <= now.getTime())
    return fail("source_archive_ticket_unavailable");
  const descriptor = binding.archive_descriptor;
  const stagingKey = stagingObjectKey(state.upload_id);
  await verifiedObject(bucket, stagingKey, descriptor);
  const finalKey = expectedObjectKey(descriptor.source_archive_digest);
  // Conditional write + R2 checksum closes staging replacement between reads.
  const bytes = await bucket.get(stagingKey);
  if (!bytes || bytes.size !== descriptor.size_bytes) {
    await bytes?.body.cancel();
    return fail("source_archive_size_mismatch");
  }
  const final = await bucket.put(finalKey, bytes.body, {
    sha256: descriptor.source_archive_digest.slice(7),
    onlyIf: { etagDoesNotMatch: "*" },
  });
  if (!final) await bytes.body.cancel().catch(() => undefined);
  await verifiedObject(bucket, finalKey, descriptor);
  // Recheck after storage IO; no stale attempt may acquire an owned pointer.
  const refreshed = await sourceArchiveContext(db, principal, binding, true);
  if (refreshed.state?.state === "accepted" && refreshed.state.result)
    return refreshed.state.result;
  const source = context.declared.source;
  if (source.kind !== "git_hub") return fail("source_archive_job_invalid");
  const sha = source.resolved_commit_sha.toLowerCase();
  const receipt = {
    schema: SOURCE_RECEIPT_SCHEMA_V1,
    provider: "github" as const,
    canonical_repository:
      `https://github.com/${source.owner}/${source.repository}`.toLowerCase(),
    commit_algorithm:
      sha.length === 40 ? ("sha1" as const) : ("sha256" as const),
    resolved_commit_sha: sha,
    source_tree_digest: descriptor.source_tree_digest,
    resolver_contract_version: descriptor.resolver_contract_version,
  };
  const { revision } = await findOrCreateSourceRevision(db, {
    receipt,
    reportedReceiptDigest: computeReceiptDigest(receipt).digest,
    newId: () => `srev_${ulid()}`,
  });
  // Existing identity index refuses alternate raw encodings for this profile.
  // Do not silently overwrite a materialization or relabel raw as canonical.
  const { materialization } = await findOrCreateSourceMaterialization(db, {
    sourceRevisionId: revision.id,
    newId: () => `smat_${ulid()}`,
    receipt: {
      schema: SOURCE_MATERIALIZATION_RECEIPT_SCHEMA_V1,
      archive_format_version: descriptor.archive_format_version,
      object_key: finalKey,
      size_bytes: descriptor.size_bytes,
      source_archive_digest: descriptor.source_archive_digest,
      source_tree_digest: descriptor.source_tree_digest,
      observed_file_count: descriptor.observed_file_count,
      observed_uncompressed_bytes: descriptor.observed_uncompressed_bytes,
    },
  });
  const result: SourceArchiveResult = {
    ...binding,
    kind: "source_archive",
    status: "source_materialized",
    binding_digest: state.binding_digest,
    source_revision_id: revision.id,
    source_materialization_id: materialization.id,
  };
  const outputJson = canonicalJson({ ...state, state: "accepted", result });
  const [changed] = await db.batch([
    db
      .update(formationAttempts)
      .set({
        outputJson,
        status: "succeeded",
        finishedAt: now.toISOString(),
      })
      .where(
        and(
          eq(formationAttempts.id, body.attempt_id),
          eq(formationAttempts.status, "running"),
          eq(formationAttempts.outputJson, context.attempt.outputJson!),
          activePredicate(binding),
        ),
      )
      .returning({ id: formationAttempts.id }),
    db
      .update(formationJobs)
      .set({ status: "succeeded", updatedAt: now.toISOString() })
      .where(
        and(
          eq(formationJobs.id, body.job_id),
          eq(formationJobs.status, "running"),
          eq(formationJobs.currentAttemptFence, body.attempt_fence),
          sql`EXISTS (SELECT 1 FROM formation_attempts a WHERE a.id=${body.attempt_id} AND a.output_json=${outputJson} AND a.status='succeeded')`,
        ),
      ),
  ]);
  if (!changed.length) {
    const raced = await sourceArchiveContext(db, principal, binding, true);
    if (
      raced.state?.state === "accepted" &&
      raced.state.binding_digest === state.binding_digest &&
      raced.state.result
    )
      return raced.state.result;
    return fail("source_archive_acceptance_conflict");
  }
  await bucket.delete(stagingKey);
  return result;
}
/** Owner pointer only: a globally known digest never grants another owner's bytes. */
export async function ownedSourceArchive(
  db: Database,
  owner: string,
  jobId: string,
): Promise<SourceArchiveResult> {
  const [job] = await db
    .select()
    .from(formationJobs)
    .where(
      and(
        eq(formationJobs.id, jobId),
        eq(formationJobs.requestedByUserId, owner),
      ),
    );
  if (!job) return fail("source_archive_not_found", 404);
  if (await unknownForJob(db, jobId)) return fail("formation_effect_unknown");
  const [attempt] = await db
    .select()
    .from(formationAttempts)
    .where(
      and(
        eq(formationAttempts.jobId, jobId),
        eq(formationAttempts.attemptFence, job.currentAttemptFence),
      ),
    );
  const state = transfer(attempt?.outputJson ?? null);
  if (
    !state?.result ||
    state.state !== "accepted" ||
    job.status !== "succeeded" ||
    attempt.status !== "succeeded"
  )
    return fail("source_archive_not_materialized");
  await sourceArchiveContext(
    db,
    { kind: "user", userId: owner, runner: null },
    state.binding,
    true,
  );
  const checkedResult = sourceArchiveResultSchema.safeParse(state.result);
  if (!checkedResult.success) return fail("source_archive_output_invalid");
  const result = checkedResult.data;
  const {
    kind: _kind,
    status: _status,
    binding_digest: _digest,
    source_revision_id: _revision,
    source_materialization_id: _materialization,
    ...reportedBinding
  } = result;
  if (
    canonicalJson(reportedBinding) !== canonicalJson(state.binding) ||
    result.binding_digest !== state.binding_digest ||
    result.binding_digest !==
      (await sourceArchiveBindingDigest(reportedBinding))
  )
    return fail("source_archive_output_binding_mismatch");
  const [materialization] = await db
    .select()
    .from(sourceMaterializations)
    .where(
      and(
        eq(sourceMaterializations.id, result.source_materialization_id),
        eq(sourceMaterializations.sourceRevisionId, result.source_revision_id),
      ),
    );
  const [revision] = await db
    .select()
    .from(sourceRevisions)
    .where(eq(sourceRevisions.id, result.source_revision_id));
  if (
    !materialization ||
    !revision ||
    materialization.sourceArchiveDigest !==
      result.archive_descriptor.source_archive_digest ||
    materialization.sourceTreeDigest !==
      result.archive_descriptor.source_tree_digest ||
    materialization.sizeBytes !== result.archive_descriptor.size_bytes ||
    materialization.archiveFormatVersion !==
      result.archive_descriptor.archive_format_version ||
    revision.resolverContractVersion !==
      result.archive_descriptor.resolver_contract_version
  )
    return fail("source_archive_pointer_mismatch");
  return result;
}

/** Operational owner pointer. Never a global content-digest read grant. */
export const SOURCE_ARCHIVE_REF_PREFIX = "formation-source-archive:";
export function sourceArchiveReference(jobId: string): string {
  if (!/^fjob_[A-Za-z0-9_-]{1,120}$/.test(jobId))
    return fail("source_archive_job_invalid", 400);
  return `${SOURCE_ARCHIVE_REF_PREFIX}${jobId}`;
}
export async function resolveOwnedSourceArchiveInput(
  db: Database,
  owner: string,
  source: FormationJobV1["source"] | undefined,
) {
  if (
    source?.kind !== "uploaded_archive" ||
    !source.archive_ref.startsWith(SOURCE_ARCHIVE_REF_PREFIX)
  )
    return null;
  const jobId = source.archive_ref.slice(SOURCE_ARCHIVE_REF_PREFIX.length);
  sourceArchiveReference(jobId);
  const result = await ownedSourceArchive(db, owner, jobId);
  const descriptor = result.archive_descriptor;
  if (
    source.expected_archive_digest !== descriptor.source_archive_digest ||
    source.expected_source_tree_digest !== descriptor.source_tree_digest ||
    source.subdirectory !== descriptor.subdirectory
  )
    return fail("source_archive_selection_mismatch");
  const [job] = await db
    .select()
    .from(formationJobs)
    .where(eq(formationJobs.id, jobId));
  const original = (JSON.parse(job.jobJson) as FormationJobV1).source;
  if (original.kind !== "git_hub") return fail("source_archive_job_invalid");
  return {
    result,
    source: original,
    objectKey: expectedObjectKey(descriptor.source_archive_digest),
  };
}
