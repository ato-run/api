/** Owner/assignment-authorized retained storage. No public digest endpoint. */
import { and, eq, gt } from "drizzle-orm";
import { ulid } from "ulid";
import { z } from "zod";
import type { Database } from "../../db";
import {
  runtimeNetworkRetained as retained,
  satisfyAttempts,
  satisfyRequests,
} from "../../db/schema";
import { RuntimeNetworkError, activeRetainedAssignment } from "./coordinator";
import {
  acceptRouteReceipt,
  validateRetainedDescriptor,
} from "./receipt_authority";
import { AttemptResultSchema, SatisfyRequestSchema } from "./protocol";
import { writeContentStream, verifyContentStream } from "./content_stream";
import { readyBuildRecord } from "./build_records";
const ref = z.string().regex(/^sha256:[a-f0-9]{64}$/);
export const RetainedPublicationSchema = z.strictObject({
  fence: z.number().int().positive(),
  retained_ref: ref,
  descriptor_json: z
    .string()
    .min(1)
    .max(512 * 1024),
  verification: AttemptResultSchema,
  build_record_ref: ref.optional(),
});
// Transport fields only. Rust validates canonical bytes and the complete schema.
const TransportDescriptor = z.object({
  schema: z.literal("ato.retained-candidate/1"),
  creation_attempt_id: z.string(),
  derivation_ref: ref,
  contract_ref: ref,
  artifact: z.strictObject({
    content_ref: ref,
    bytes: z
      .number()
      .int()
      .positive()
      .max(256 * 1024 * 1024),
    expanded_bytes: z
      .number()
      .int()
      .min(0)
      .max(512 * 1024 * 1024),
  }),
});
const fail = (
  code: string,
  status: 400 | 404 | 409 | 413,
  message: string,
): never => {
  throw new RuntimeNetworkError(code, status, message);
};
export const retainedView = (row: typeof retained.$inferSelect) => ({
  upload_id: row.id,
  retained_ref: row.retainedRef,
  artifact_ref: row.contentRef,
  bytes: row.declaredBytes,
  expanded_bytes: row.expandedBytes,
  status: row.status,
  expires_at: row.expiresAt,
  ...(row.buildRecordRef ? { build_record_ref: row.buildRecordRef } : {}),
});
export async function reserveRetained(
  db: Database,
  runtimeId: string,
  attemptId: string,
  input: z.infer<typeof RetainedPublicationSchema>,
  now: Date,
) {
  const assignment = await activeRetainedAssignment(
    db,
    runtimeId,
    attemptId,
    input.fence,
    now,
  );
  if (
    input.verification.fence !== input.fence ||
    input.verification.outcome !== "pass" ||
    input.verification.attestation.attempt_record !== "finished" ||
    input.verification.attestation.candidate_stop === "unconfirmed"
  )
    return fail(
      "retained_verification_required",
      400,
      "retention requires the current PASS verification",
    );
  const receipt = acceptRouteReceipt(
    assignment.request,
    assignment.ticket,
    input.verification,
  );
  if (receipt.status !== "accepted")
    return fail(receipt.code, 400, receipt.detail);
  const authority = validateRetainedDescriptor(
    assignment.request,
    assignment.ticket.derivation_ref,
    input.retained_ref,
    input.descriptor_json,
  );
  if (authority.status !== "accepted")
    return fail(authority.code, 400, authority.detail);
  const d = TransportDescriptor.parse(JSON.parse(input.descriptor_json));
  if (input.build_record_ref) {
    const record = await readyBuildRecord(
      db,
      assignment.owner,
      input.build_record_ref,
    );
    if (
      record.creationAttemptId !== attemptId ||
      record.creationFence !== input.fence ||
      record.derivationRef !== d.derivation_ref ||
      record.contractRef !== d.contract_ref
    )
      return fail(
        "build_record_assignment_mismatch",
        409,
        "build evidence belongs to another assignment",
      );
    if (
      record.declaredBytes + d.artifact.bytes >
      assignment.attempt.reservedStoredBytes
    )
      return fail(
        "search_stored_budget_exceeded",
        413,
        "build evidence and workspace exceed stored reservation",
      );
  }
  if (d.creation_attempt_id !== attemptId)
    return fail(
      "retained_creation_mismatch",
      400,
      "descriptor belongs to another attempt",
    );
  if (d.artifact.bytes > assignment.attempt.reservedStoredBytes)
    return fail(
      "search_stored_budget_exceeded",
      413,
      "retained object exceeds stored reservation",
    );
  const existing = await db
    .select()
    .from(retained)
    .where(
      and(
        eq(retained.ownerUserId, assignment.owner),
        eq(retained.retainedRef, input.retained_ref),
      ),
    )
    .get();
  if (existing) {
    if (existing.buildRecordRef !== (input.build_record_ref ?? null))
      return fail(
        "build_record_conflict",
        409,
        "retained evidence association is immutable",
      );
    return existing;
  }
  const id = ulid();
  try {
    await db
      .insert(retained)
      .values({
        id,
        ownerUserId: assignment.owner,
        retainedRef: input.retained_ref,
        descriptorJson: input.descriptor_json,
        contentRef: d.artifact.content_ref,
        declaredBytes: d.artifact.bytes,
        expandedBytes: d.artifact.expanded_bytes,
        creationAttemptId: attemptId,
        creationFence: input.fence,
        derivationRef: d.derivation_ref,
        contractRef: d.contract_ref,
        objectKey: `runtime-network/retained/v1/${id}/${d.artifact.content_ref.slice(7)}`,
        status: "pending",
        expiresAt: new Date(now.getTime() + 30 * 60_000).toISOString(),
        createdAt: now.toISOString(),
        buildRecordRef: input.build_record_ref ?? null,
      })
      .onConflictDoNothing();
  } catch (error) {
    if (
      (String(error) + String((error as Error)?.cause)).includes(
        "build_record_stored_budget",
      )
    )
      return fail(
        "build_record_stored_budget",
        413,
        "evidence and retained workspace exceed the original stored reservation",
      );
    if (
      (String(error) + String((error as Error)?.cause)).includes(
        "retained_owner_quota",
      )
    )
      return fail(
        "retained_owner_quota",
        413,
        "retained object quota exhausted",
      );
    throw error;
  }
  const row = await db
    .select()
    .from(retained)
    .where(
      and(
        eq(retained.ownerUserId, assignment.owner),
        eq(retained.retainedRef, input.retained_ref),
      ),
    )
    .get();
  return (
    row ??
    fail("retained_reservation_failed", 409, "retained reservation unavailable")
  );
}
async function publishing(
  db: Database,
  runtimeId: string,
  attemptId: string,
  fence: number,
  id: string,
  now: Date,
) {
  const assignment = await activeRetainedAssignment(
    db,
    runtimeId,
    attemptId,
    fence,
    now,
  );
  const row = await db
    .select()
    .from(retained)
    .where(
      and(
        eq(retained.id, id),
        eq(retained.ownerUserId, assignment.owner),
        eq(retained.creationAttemptId, attemptId),
        eq(retained.creationFence, fence),
      ),
    )
    .get();
  return (
    row ??
    fail("retained_not_owned", 404, "no retained upload for this assignment")
  );
}
export async function uploadRetained(
  db: Database,
  bucket: R2Bucket,
  runtimeId: string,
  attemptId: string,
  fence: number,
  id: string,
  body: ReadableStream<Uint8Array> | null,
  now: Date,
) {
  const row = await publishing(db, runtimeId, attemptId, fence, id, now);
  if (row.status === "ready" || row.status === "uploaded") {
    await body?.cancel();
    return row;
  }
  if (!body)
    return fail("retained_body_missing", 400, "artifact body required");
  const changed = await db
    .update(retained)
    .set({ status: "uploading" })
    .where(
      and(
        eq(retained.id, id),
        eq(retained.status, "pending"),
        gt(retained.expiresAt, now.toISOString()),
      ),
    )
    .returning();
  if (!changed.length) {
    await body.cancel();
    return fail("retained_upload_unavailable", 409, "upload busy or expired");
  }
  try {
    await writeContentStream(
      bucket,
      row.objectKey,
      row.contentRef,
      row.declaredBytes,
      body,
      row.expiresAt,
    );
    await db
      .update(retained)
      .set({ status: "uploaded" })
      .where(and(eq(retained.id, id), eq(retained.status, "uploading")));
  } catch {
    await db
      .update(retained)
      .set({ status: "pending" })
      .where(and(eq(retained.id, id), eq(retained.status, "uploading")));
    return fail(
      "retained_upload_failed",
      400,
      "artifact upload size/checksum failure",
    );
  }
  return publishing(db, runtimeId, attemptId, fence, id, now);
}
export async function finalizeRetained(
  db: Database,
  bucket: R2Bucket,
  runtimeId: string,
  attemptId: string,
  fence: number,
  id: string,
  now: Date,
) {
  const row = await publishing(db, runtimeId, attemptId, fence, id, now);
  if (row.status === "ready") return row;
  if (row.status !== "uploaded" || row.expiresAt <= now.toISOString())
    return fail(
      "retained_not_uploaded",
      409,
      "artifact not uploaded or expired",
    );
  const object = await bucket.get(row.objectKey);
  if (!object)
    return fail("retained_object_missing", 404, "retained object is missing");
  if (
    !(await verifyContentStream(object.body, row.contentRef, row.declaredBytes))
  )
    return fail(
      "retained_digest_mismatch",
      400,
      "artifact bytes do not match descriptor",
    );
  // The database trigger rechecks the assignment atomically with readiness.
  await db
    .update(retained)
    .set({ status: "ready", verifiedBytes: row.declaredBytes })
    .where(
      and(
        eq(retained.id, id),
        eq(retained.status, "uploaded"),
        gt(retained.expiresAt, new Date().toISOString()),
      ),
    );
  const ready = await publishing(db, runtimeId, attemptId, fence, id, now);
  if (ready.status !== "ready")
    return fail(
      "retained_finalize_expired",
      409,
      "retained finalization expired",
    );
  return ready;
}
export async function readyRetained(
  db: Database,
  owner: string,
  reference: string,
) {
  const row = await db
    .select()
    .from(retained)
    .where(
      and(
        eq(retained.ownerUserId, owner),
        eq(retained.retainedRef, reference),
        eq(retained.status, "ready"),
      ),
    )
    .get();
  return (
    row ??
    fail(
      "retained_not_ready",
      404,
      "no ready retained candidate for this owner",
    )
  );
}

/** Read-only owner preflight. Digest possession never grants access, and the
 * blob cannot be served until its immutable Source and Rust descriptor agree.
 * Hash the first stream, then open the same R2 version without buffering it. */
export async function retainedContentForOwner(
  db: Database,
  bucket: R2Bucket,
  owner: string,
  reference: string,
) {
  const row = await readyRetained(db, owner, reference);
  const creation = await db
    .select({ attempt: satisfyAttempts, request: satisfyRequests })
    .from(satisfyAttempts)
    .innerJoin(
      satisfyRequests,
      eq(satisfyRequests.id, satisfyAttempts.satisfyId),
    )
    .where(
      and(
        eq(satisfyAttempts.id, row.creationAttemptId),
        eq(satisfyRequests.requestedByUserId, owner),
      ),
    )
    .get();
  if (!creation)
    return fail("retained_source_not_owned", 404, "no owned retained Source");
  let request, descriptor;
  try {
    const stored = JSON.parse(creation.request.requestJson);
    const { search_frozen, ...wire } = stored;
    const { fence_required, ...source } = wire.source ?? {};
    if (
      typeof search_frozen !== "string" ||
      typeof fence_required !== "boolean"
    )
      throw new Error("invalid persisted Source metadata");
    request = SatisfyRequestSchema.parse({ ...wire, source });
    descriptor = TransportDescriptor.extend({ source_closure_ref: ref }).parse(
      JSON.parse(row.descriptorJson),
    );
  } catch {
    return fail(
      "retained_scope_invalid",
      409,
      "retained Source metadata is invalid",
    );
  }
  if (
    !("source" in request) ||
    creation.attempt.fence !== row.creationFence ||
    creation.attempt.derivationRef !== row.derivationRef ||
    creation.request.contractRef !== row.contractRef ||
    descriptor.creation_attempt_id !== row.creationAttemptId ||
    descriptor.derivation_ref !== row.derivationRef ||
    descriptor.contract_ref !== row.contractRef ||
    descriptor.source_closure_ref !== request.source.closure_ref ||
    descriptor.artifact.content_ref !== row.contentRef ||
    descriptor.artifact.bytes !== row.declaredBytes ||
    descriptor.artifact.expanded_bytes !== row.expandedBytes ||
    row.verifiedBytes !== row.declaredBytes
  )
    return fail(
      "retained_scope_mismatch",
      409,
      "retained Source metadata differs",
    );
  const authority = validateRetainedDescriptor(
    request,
    row.derivationRef,
    row.retainedRef,
    row.descriptorJson,
  );
  if (authority.status !== "accepted")
    return fail(
      "retained_descriptor_invalid",
      409,
      "retained descriptor was not accepted",
    );
  const checked = await bucket.get(row.objectKey);
  if (!checked)
    return fail("retained_object_missing", 404, "retained object is missing");
  if (
    !(await verifyContentStream(
      checked.body,
      row.contentRef,
      row.declaredBytes,
    ))
  )
    return fail(
      "retained_digest_mismatch",
      409,
      "retained bytes differ from descriptor",
    );
  const object = await bucket.get(row.objectKey, {
    onlyIf: { etagMatches: checked.etag },
  });
  if (!object || !("body" in object) || object.size !== row.declaredBytes)
    return fail(
      "retained_content_changed",
      409,
      "retained object changed during verification",
    );
  return object;
}

export async function retainedForAttempt(
  db: Database,
  bucket: R2Bucket,
  runtimeId: string,
  attemptId: string,
  fence: number,
  now: Date,
) {
  const assignment = await activeRetainedAssignment(
    db,
    runtimeId,
    attemptId,
    fence,
    now,
  );
  if (assignment.ticket.input.kind !== "retained")
    return fail(
      "input_kind_mismatch",
      409,
      "source tickets cannot download retained candidates",
    );
  const row = await readyRetained(
    db,
    assignment.owner,
    assignment.ticket.input.retained_ref,
  );
  if (
    row.derivationRef !== assignment.ticket.derivation_ref ||
    row.contractRef !== assignment.ticket.contract_ref ||
    row.descriptorJson !== assignment.ticket.input.descriptor_json
  )
    return fail(
      "retained_assignment_mismatch",
      409,
      "retained object differs from selected K/D",
    );
  const object = await bucket.get(row.objectKey);
  return (
    object ??
    fail(
      "retained_object_missing",
      404,
      "retained object is missing; no source fallback",
    )
  );
}
