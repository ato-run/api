/** Runtime Network-only immutable source transport. No public digest downloads. */
import { and, eq, gt } from "drizzle-orm";
import { ulid } from "ulid";
import { verifyContentStream } from "./content_stream";
import type { Database } from "../../db";
import { runtimeNetworkSources as sources } from "../../db/schema";
import { RuntimeNetworkError } from "./coordinator";

export const MAX_SOURCE_OBJECT_BYTES = 256 * 1024 * 1024;
const UPLOAD_TTL_MS = 30 * 60_000;
const fail = (
  code: string,
  status: 400 | 404 | 409 | 413,
  message: string,
): never => {
  throw new RuntimeNetworkError(code, status, message);
};


export async function reserveSource(
  db: Database,
  owner: string,
  digest: string,
  size: number,
  now: Date,
) {
  if (
    !/^sha256:[a-f0-9]{64}$/.test(digest) ||
    !Number.isSafeInteger(size) ||
    size <= 0 ||
    size > MAX_SOURCE_OBJECT_BYTES
  )
    return fail("invalid_source_object", 400, "invalid source digest or size");
  const existing = await db
    .select()
    .from(sources)
    .where(and(eq(sources.ownerUserId, owner), eq(sources.contentRef, digest)))
    .get();
  if (existing) {
    if (existing.declaredBytes !== size)
      return fail(
        "source_size_mismatch",
        409,
        "digest already reserved with another size",
      );
    return existing;
  }
  const id = ulid();
  try {
    await db
      .insert(sources)
      .values({
        id,
        ownerUserId: owner,
        contentRef: digest,
        declaredBytes: size,
        objectKey: `runtime-network/sources/v1/${id}/${digest.slice(7)}`,
        status: "pending",
        expiresAt: new Date(now.getTime() + UPLOAD_TTL_MS).toISOString(),
        createdAt: now.toISOString(),
      })
      .onConflictDoNothing();
  } catch (error) {
    const message = String(error) + String((error as Error)?.cause);
    if (/source_.*quota/.test(message)) {
      // A racing reservation can consume the last quota slot with the same
      // digest. Return that immutable reservation rather than invent a retry.
      const raced = await db
        .select()
        .from(sources)
        .where(
          and(eq(sources.ownerUserId, owner), eq(sources.contentRef, digest)),
        )
        .get();
      if (raced && raced.declaredBytes === size) return raced;
      return fail(
        "source_upload_quota",
        413,
        "source upload quota exhausted (expired uploads retain quota)",
      );
    }
    throw error;
  }
  return reserveSource(db, owner, digest, size, now);
}

async function owned(db: Database, owner: string, id: string) {
  const row = await db
    .select()
    .from(sources)
    .where(and(eq(sources.id, id), eq(sources.ownerUserId, owner)))
    .get();
  return (
    row ?? fail("source_not_owned", 404, "no source upload for this owner")
  );
}

/** Bounded in-flight stream; FixedLengthStream enforces actual bytes even
 * with a missing/false Content-Length. R2 also verifies its SHA-256 checksum. */
export async function uploadSource(
  db: Database,
  bucket: R2Bucket,
  owner: string,
  id: string,
  body: ReadableStream<Uint8Array> | null,
  now: Date,
  contentType = "application/x-tar",
) {
  const row = await owned(db, owner, id);
  if (row.status === "ready" || row.status === "uploaded") {
    await body?.cancel();
    return row;
  }
  if (!body) return fail("source_body_missing", 400, "source body required");
  const changed = await db
    .update(sources)
    .set({ status: "uploading" })
    .where(
      and(
        eq(sources.id, id),
        eq(sources.status, "pending"),
        gt(sources.expiresAt, now.toISOString()),
      ),
    )
    .returning();
  if (!changed.length) {
    await body.cancel();
    return fail("source_upload_unavailable", 409, "upload is busy or expired");
  }
  const fixed = new FixedLengthStream(row.declaredBytes);
  const controller = new AbortController();
  const timeout = setTimeout(
    () => controller.abort("source upload expired"),
    Math.max(0, Math.min(15 * 60_000, Date.parse(row.expiresAt) - Date.now())),
  );
  const pump = body.pipeTo(fixed.writable, { signal: controller.signal });
  // Catch immediately: a rejected pump must not become an unhandled rejection
  // while the storage request is awaiting the rest of the stream.
  const pumping = pump.then(
    () => null,
    (error) => error,
  );
  try {
    const object = await bucket.put(row.objectKey, fixed.readable, {
      sha256: row.contentRef.slice(7),
      onlyIf: { etagDoesNotMatch: "*" },
      httpMetadata: { contentType },
    });
    if (!object) await fixed.readable.cancel().catch(() => undefined);
    const pipeError = await pumping;
    if (object && pipeError) throw pipeError;
    if (object && object.size !== row.declaredBytes)
      throw new Error("source size mismatch");
    // A conditional write may find a complete object from an interrupted
    // response. Finalization always re-reads its bytes before granting access.
    await db
      .update(sources)
      .set({ status: "uploaded" })
      .where(and(eq(sources.id, id), eq(sources.status, "uploading")));
  } catch (error) {
    await fixed.readable.cancel().catch(() => undefined);
    await db
      .update(sources)
      .set({ status: "pending" })
      .where(and(eq(sources.id, id), eq(sources.status, "uploading")));
    return fail(
      "source_upload_failed",
      400,
      "source upload incomplete or checksum/size mismatch",
    );
  } finally {
    clearTimeout(timeout);
  }
  return owned(db, owner, id);
}

export async function finalizeSource(
  db: Database,
  bucket: R2Bucket,
  owner: string,
  id: string,
  now: Date,
) {
  const row = await owned(db, owner, id);
  if (row.status === "ready") return row;
  if (row.status !== "uploaded" || row.expiresAt <= now.toISOString())
    return fail(
      "source_not_uploaded",
      409,
      "source is not uploaded or expired",
    );
  const object = await bucket.get(row.objectKey);
  if (!object) return fail("source_missing", 404, "source upload is missing");
  if (!await verifyContentStream(object.body, row.contentRef, row.declaredBytes))
    return fail("source_digest_mismatch", 400, "source bytes do not match digest and size");
  const size = row.declaredBytes;
  // Competing finalizers can only promote the same immutable object. One
  // wins; a loser re-reads ready. No request can overwrite that object's bytes.
  await db
    .update(sources)
    .set({ status: "ready", verifiedBytes: size })
    .where(
      and(
        eq(sources.id, id),
        eq(sources.status, "uploaded"),
        gt(sources.expiresAt, new Date().toISOString()),
      ),
    );
  const ready = await owned(db, owner, id);
  if (ready.status !== "ready")
    return fail(
      "source_finalize_expired",
      409,
      "source expired during verification",
    );
  return ready;
}

export async function readySource(
  db: Database,
  owner: string,
  digest: string,
  size?: number,
) {
  const row = await db
    .select()
    .from(sources)
    .where(
      and(
        eq(sources.ownerUserId, owner),
        eq(sources.contentRef, digest),
        eq(sources.status, "ready"),
      ),
    )
    .get();
  if (!row || row.verifiedBytes === null)
    return fail("source_not_ready", 404, "no ready source for this owner");
  if (size !== undefined && size !== row.verifiedBytes)
    return fail("source_size_mismatch", 400, "source reference size mismatch");
  return row;
}
