/** Private immutable Record evidence, not Capsule identity or a Run grant. */
import { and, eq, gt } from "drizzle-orm";
import { sha256 } from "@noble/hashes/sha2.js";
import { ulid } from "ulid";
import { z } from "zod";
import type { Database } from "../../db";
import {
  runtimeNetworkBuildRecords as records,
  runtimeNetworkBuildRecordChunks as chunks,
} from "../../db/schema";
import { RuntimeNetworkError, activeRetainedAssignment } from "./coordinator";
import { validateBuildRecord } from "./receipt_authority";
import { writeContentStream, verifyContentStream } from "./content_stream";

const ref = z.string().regex(/^sha256:[a-f0-9]{64}$/);
export const BuildRecordReservationSchema = z.strictObject({
  fence: z.number().int().positive(),
  record_ref: ref,
  manifest_json: z
    .string()
    .min(1)
    .max(512 * 1024),
});
// Transport only: the common Rust authority validates complete canonical semantics.
const TransportManifest = z.object({
  creation_attempt_id: z.string(),
  contract_ref: ref,
  derivation_ref: ref,
  files: z
    .array(
      z.object({
        content_ref: ref,
        bytes: z.number().int().positive().safe(),
        chunks: z
          .array(
            z.strictObject({
              content_ref: ref,
              bytes: z
                .number()
                .int()
                .positive()
                .max(16 * 1024 * 1024),
            }),
          )
          .min(1)
          .max(32),
      }),
    )
    .min(1)
    .max(1024),
});
type RecordRow = typeof records.$inferSelect;
const fail = (
  code: string,
  status: 400 | 404 | 409 | 413,
  message: string,
): never => {
  throw new RuntimeNetworkError(code, status, message);
};
export const buildRecordView = (row: RecordRow) => ({
  record_ref: row.recordRef,
  bytes: row.declaredBytes,
  status: row.status,
  expires_at: row.expiresAt,
});
function chunkMap(manifest: z.infer<typeof TransportManifest>) {
  const map = new Map<string, number>();
  for (const chunk of manifest.files.flatMap((f) => f.chunks)) {
    const before = map.get(chunk.content_ref);
    if (before !== undefined && before !== chunk.bytes)
      fail("build_record_chunk_conflict", 400, "chunk declarations conflict");
    map.set(chunk.content_ref, chunk.bytes);
  }
  return map;
}
function same(
  row: RecordRow,
  attemptId: string,
  fence: number,
  input: z.infer<typeof BuildRecordReservationSchema>,
) {
  return (
    row.creationAttemptId === attemptId &&
    row.creationFence === fence &&
    row.recordRef === input.record_ref &&
    row.manifestJson === input.manifest_json
  );
}
export async function reserveBuildRecord(
  db: Database,
  runtimeId: string,
  attemptId: string,
  input: z.infer<typeof BuildRecordReservationSchema>,
  now: Date,
) {
  const assignment = await activeRetainedAssignment(
    db,
    runtimeId,
    attemptId,
    input.fence,
    now,
  );
  const authority = validateBuildRecord(
    assignment.request,
    assignment.ticket,
    input.record_ref,
    input.manifest_json,
  );
  if (authority.status !== "accepted")
    return fail(authority.code, 400, authority.detail);
  const manifest = TransportManifest.parse(JSON.parse(input.manifest_json));
  const map = chunkMap(manifest);
  const bytes = [...map.values()].reduce((a, b) => a + b, 0);
  if (bytes > assignment.attempt.reservedStoredBytes)
    return fail(
      "build_record_stored_budget",
      413,
      "build evidence exceeds the original stored reservation",
    );
  const find = () =>
    db
      .select()
      .from(records)
      .where(eq(records.creationAttemptId, attemptId))
      .get();
  let row = await find();
  if (row && !same(row, attemptId, input.fence, input))
    return fail(
      "build_record_conflict",
      409,
      "different evidence is already reserved for this attempt",
    );
  if (!row) {
    try {
      await db
        .insert(records)
        .values({
          id: ulid(),
          ownerUserId: assignment.owner,
          recordRef: input.record_ref,
          manifestJson: input.manifest_json,
          creationAttemptId: attemptId,
          creationFence: input.fence,
          contractRef: manifest.contract_ref,
          derivationRef: manifest.derivation_ref,
          declaredBytes: bytes,
          status: "pending",
          expiresAt: new Date(now.getTime() + 30 * 60_000).toISOString(),
          createdAt: now.toISOString(),
        })
        .onConflictDoNothing();
    } catch (error) {
      row = await find();
      if (!row || !same(row, attemptId, input.fence, input)) {
        const detail = String(error) + String((error as Error)?.cause);
        if (detail.includes("quota") || detail.includes("budget"))
          return fail(
            "build_record_stored_budget",
            413,
            "build evidence storage quota exhausted",
          );
        throw error;
      }
    }
    row = await find();
  }
  if (!row || !same(row, attemptId, input.fence, input))
    return fail(
      "build_record_conflict",
      409,
      "build evidence reservation differs",
    );
  if (row.status !== "ready") {
    for (const [reference, size] of map) {
      await db
        .insert(chunks)
        .values({
          recordId: row.id,
          contentRef: reference,
          declaredBytes: size,
          objectKey: `runtime-network/build-records/v1/${row.id}/${reference.slice(7)}`,
          status: "pending",
        })
        .onConflictDoNothing();
    }
  }
  return row;
}
async function publishing(
  db: Database,
  runtimeId: string,
  attemptId: string,
  fence: number,
  reference: string,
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
    .from(records)
    .where(
      and(
        eq(records.ownerUserId, assignment.owner),
        eq(records.recordRef, reference),
        eq(records.creationAttemptId, attemptId),
        eq(records.creationFence, fence),
      ),
    )
    .get();
  return (
    row ??
    fail(
      "build_record_not_owned",
      404,
      "no evidence reservation for this assignment",
    )
  );
}
export async function uploadBuildRecordChunk(
  db: Database,
  bucket: R2Bucket,
  runtimeId: string,
  attemptId: string,
  fence: number,
  reference: string,
  chunkRef: string,
  body: ReadableStream<Uint8Array> | null,
  now: Date,
) {
  const row = await publishing(db, runtimeId, attemptId, fence, reference, now);
  const where = and(
    eq(chunks.recordId, row.id),
    eq(chunks.contentRef, chunkRef),
  );
  const chunk = await db.select().from(chunks).where(where).get();
  if (!chunk) {
    await body?.cancel();
    return fail(
      "build_record_chunk_not_owned",
      404,
      "chunk is not declared by this Record",
    );
  }
  if (chunk.status === "uploaded") {
    await body?.cancel();
    return row;
  }
  // A Worker restart can lose the status update after immutable R2 commit.
  if (chunk.status === "uploading") {
    const saved = await bucket.get(chunk.objectKey);
    if (
      saved &&
      (await verifyContentStream(
        saved.body,
        chunk.contentRef,
        chunk.declaredBytes,
      ))
    ) {
      await body?.cancel();
      await db
        .update(chunks)
        .set({ status: "uploaded" })
        .where(and(where, eq(chunks.status, "uploading")));
      return row;
    }
  }
  if (!body || row.status !== "pending" || row.expiresAt <= now.toISOString())
    return fail(
      "build_record_upload_unavailable",
      409,
      "build evidence upload closed",
    );
  const claimed = await db
    .update(chunks)
    .set({ status: "uploading" })
    .where(and(where, eq(chunks.status, "pending")))
    .returning();
  if (!claimed.length) {
    await body.cancel();
    return fail("build_record_upload_busy", 409, "chunk upload already active");
  }
  try {
    await writeContentStream(
      bucket,
      chunk.objectKey,
      chunk.contentRef,
      chunk.declaredBytes,
      body,
      row.expiresAt,
      "application/octet-stream",
    );
    await db
      .update(chunks)
      .set({ status: "uploaded" })
      .where(and(where, eq(chunks.status, "uploading")));
  } catch {
    await db
      .update(chunks)
      .set({ status: "pending" })
      .where(and(where, eq(chunks.status, "uploading")));
    return fail(
      "build_record_upload_failed",
      400,
      "build evidence size/checksum failure",
    );
  }
  return row;
}
function digest(hash: ReturnType<typeof sha256.create>) {
  return `sha256:${Array.from(hash.digest(), (b) => b.toString(16).padStart(2, "0")).join("")}`;
}
export async function finalizeBuildRecord(
  db: Database,
  bucket: R2Bucket,
  runtimeId: string,
  attemptId: string,
  fence: number,
  reference: string,
  now: Date,
) {
  const row = await publishing(db, runtimeId, attemptId, fence, reference, now);
  if (row.status === "ready") return row;
  if (row.expiresAt <= now.toISOString())
    return fail("build_record_expired", 409, "build evidence upload expired");
  const manifest = TransportManifest.parse(JSON.parse(row.manifestJson));
  const objects = await db
    .select()
    .from(chunks)
    .where(eq(chunks.recordId, row.id));
  const byRef = new Map(objects.map((c) => [c.contentRef, c]));
  for (const file of manifest.files) {
    const hash = sha256.create();
    let size = 0;
    for (const expected of file.chunks) {
      const chunk = byRef.get(expected.content_ref);
      if (
        !chunk ||
        chunk.status !== "uploaded" ||
        chunk.declaredBytes !== expected.bytes
      )
        return fail(
          "build_record_chunks_incomplete",
          409,
          "build evidence chunks are not complete",
        );
      const object = await bucket.get(chunk.objectKey);
      if (!object)
        return fail(
          "build_record_object_missing",
          404,
          "build evidence object is missing",
        );
      const reader = object.body.getReader();
      let chunkSize = 0;
      const chunkHash = sha256.create();
      try {
        for (;;) {
          const value = await reader.read();
          if (value.done) break;
          chunkSize += value.value.byteLength;
          size += value.value.byteLength;
          if (chunkSize > expected.bytes || size > file.bytes)
            return fail(
              "build_record_digest_mismatch",
              400,
              "build evidence bytes differ",
            );
          hash.update(value.value);
          chunkHash.update(value.value);
        }
      } finally {
        await reader.cancel().catch(() => undefined);
        reader.releaseLock();
      }
      if (
        chunkSize !== expected.bytes ||
        digest(chunkHash) !== expected.content_ref
      )
        return fail(
          "build_record_digest_mismatch",
          400,
          "build evidence chunk identity differs",
        );
    }
    if (size !== file.bytes || digest(hash) !== file.content_ref)
      return fail(
        "build_record_digest_mismatch",
        400,
        "build evidence file identity differs",
      );
  }
  await db
    .update(records)
    .set({ status: "ready", verifiedBytes: row.declaredBytes })
    .where(
      and(
        eq(records.id, row.id),
        eq(records.status, "pending"),
        gt(records.expiresAt, new Date().toISOString()),
      ),
    );
  const ready = await publishing(
    db,
    runtimeId,
    attemptId,
    fence,
    reference,
    now,
  );
  return ready.status === "ready"
    ? ready
    : fail("build_record_expired", 409, "build evidence finalization expired");
}
export async function readyBuildRecord(
  db: Database,
  owner: string,
  reference: string,
) {
  const row = await db
    .select()
    .from(records)
    .where(
      and(
        eq(records.ownerUserId, owner),
        eq(records.recordRef, reference),
        eq(records.status, "ready"),
      ),
    )
    .get();
  return (
    row ??
    fail(
      "build_record_not_ready",
      404,
      "no ready build evidence for this owner",
    )
  );
}
export async function buildRecordChunkForOwner(
  db: Database,
  bucket: R2Bucket,
  owner: string,
  reference: string,
  chunkRef: string,
) {
  const row = await readyBuildRecord(db, owner, reference);
  const chunk = await db
    .select()
    .from(chunks)
    .where(
      and(
        eq(chunks.recordId, row.id),
        eq(chunks.contentRef, chunkRef),
        eq(chunks.status, "uploaded"),
      ),
    )
    .get();
  if (!chunk)
    return fail(
      "build_record_chunk_not_owned",
      404,
      "no such owned evidence chunk",
    );
  return (
    (await bucket.get(chunk.objectKey)) ??
    fail("build_record_object_missing", 404, "build evidence object is missing")
  );
}
