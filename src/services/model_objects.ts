/**
 * Model Objects and Model Sets (Data Plane v0, ato-api #724
 * `managed-data-plane.md` §4).
 *
 * A Model Object is immutable bytes stored under `model-objects/sha256/<hex>`
 * in the Model Objects bucket — never the Runner artifact bucket, never an
 * Asset. Publishing never overwrites: the key is the digest, and an existing
 * object is checked instead of replaced. A row becomes `available` only after
 * its object is complete and its size checked.
 *
 * Two ways in:
 * - single PUT (≤ 64 MiB): the Worker hashes every byte and refuses a
 *   mismatch (`digest_verification = worker_sha256`);
 * - multipart (large weights): the publisher hashes the stream it uploads and
 *   declares the digest; the Worker completes the upload and checks the final
 *   size (`operator_attested`). It does not re-read tens of GiB. Every Runner
 *   hashes every byte before first use, so a wrong attestation cannot reach a
 *   workload.
 *
 * A Model Set is a canonical manifest produced by Ato Rust
 * (`ato_formation::model_set`). Its identity is sha256 of its bytes; this
 * service does not canonicalize, it checks the bytes' digest and shape and
 * publishes the set only when every object it lists is available — in one
 * guarded statement.
 */
import { z } from "zod";

export const MODEL_SET_SCHEMA = "ato.model-set/1";
export const MAX_SINGLE_PUT_BYTES = 64 * 1024 * 1024;
export const MAX_MODEL_SET_OBJECTS = 256;

const SHA256_REF = /^sha256:[0-9a-f]{64}$/;

export class ModelObjectError extends Error {
  constructor(
    readonly code: string,
    readonly status: 400 | 404 | 409 | 413 | 422 | 503 = 400,
  ) {
    super(code);
  }
}

export function modelObjectKey(digest: string): string {
  if (!SHA256_REF.test(digest))
    throw new ModelObjectError("model_object_digest_invalid");
  return `model-objects/sha256/${digest.slice("sha256:".length)}`;
}

export function requireModelObjectsBucket(
  bucket: R2Bucket | undefined,
): R2Bucket {
  if (!bucket) throw new ModelObjectError("model_objects_unavailable", 503);
  return bucket;
}

async function sha256Ref(bytes: ArrayBuffer | Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return `sha256:${Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

type ObjectRow = {
  digest: string;
  byte_size: number;
  status: string;
  upload_id: string | null;
};

async function objectRow(
  db: D1Database,
  digest: string,
): Promise<ObjectRow | null> {
  return (
    (await db
      .prepare(
        "SELECT digest, byte_size, status, upload_id FROM model_objects WHERE digest = ?",
      )
      .bind(digest)
      .first<ObjectRow>()) ?? null
  );
}

/** Operator metadata; an available row is usable only while its stored size matches. */
export async function getModelObject(
  db: D1Database,
  bucket: R2Bucket,
  digest: string,
): Promise<ObjectRow | null> {
  const key = modelObjectKey(digest);
  const row = await objectRow(db, digest);
  if (row?.status === "available") {
    const head = await bucket.head(key);
    if (!head || head.size !== row.byte_size) {
      throw new ModelObjectError("model_object_storage_mismatch", 409);
    }
  }
  return row;
}

function checkSize(byteSize: number): void {
  if (!Number.isSafeInteger(byteSize) || byteSize <= 0) {
    throw new ModelObjectError("model_object_size_invalid");
  }
}

export type PublishOutcome = "created" | "existing";

/** Single PUT, ≤ 64 MiB: the Worker hashes every byte. */
export async function putModelObject(
  db: D1Database,
  bucket: R2Bucket,
  input: {
    digest: string;
    byteSize: number;
    bytes: ArrayBuffer;
    publishedBy: string;
  },
): Promise<PublishOutcome> {
  const key = modelObjectKey(input.digest);
  checkSize(input.byteSize);
  if (input.byteSize > MAX_SINGLE_PUT_BYTES) {
    throw new ModelObjectError("model_object_requires_multipart", 413);
  }
  const existing = await getModelObject(db, bucket, input.digest);
  if (existing?.status === "available") {
    if (existing.byte_size !== input.byteSize) {
      throw new ModelObjectError("model_object_size_conflict", 409);
    }
    return "existing";
  }
  if (existing)
    throw new ModelObjectError("model_object_upload_in_progress", 409);
  if (input.bytes.byteLength !== input.byteSize) {
    throw new ModelObjectError("model_object_size_mismatch", 422);
  }
  if ((await sha256Ref(input.bytes)) !== input.digest) {
    throw new ModelObjectError("model_object_digest_mismatch", 422);
  }
  // Never overwrite: an object already under this key is the same digest by
  // construction, so it is kept and only its size is checked.
  const head = await bucket.head(key);
  if (head && head.size !== input.byteSize) {
    throw new ModelObjectError("model_object_size_conflict", 409);
  }
  if (!head) await bucket.put(key, input.bytes);
  const now = new Date().toISOString();
  await db
    .prepare(
      `INSERT INTO model_objects (digest, byte_size, storage_key, status, digest_verification, published_by, available_at)
       VALUES (?, ?, ?, 'available', 'worker_sha256', ?, ?)
       ON CONFLICT (digest) DO NOTHING`,
    )
    .bind(input.digest, input.byteSize, key, input.publishedBy, now)
    .run();
  return "created";
}

/** Start (or resume) a multipart publish of a large object. */
export async function beginModelObjectUpload(
  db: D1Database,
  bucket: R2Bucket,
  input: { digest: string; byteSize: number; publishedBy: string },
): Promise<
  { outcome: "existing" } | { outcome: "uploading"; uploadId: string }
> {
  const key = modelObjectKey(input.digest);
  checkSize(input.byteSize);
  const existing = await getModelObject(db, bucket, input.digest);
  if (existing?.status === "available") {
    if (existing.byte_size !== input.byteSize) {
      throw new ModelObjectError("model_object_size_conflict", 409);
    }
    return { outcome: "existing" };
  }
  if (existing?.upload_id) {
    if (existing.byte_size !== input.byteSize) {
      throw new ModelObjectError("model_object_size_conflict", 409);
    }
    return { outcome: "uploading", uploadId: existing.upload_id };
  }
  if (await bucket.head(key)) {
    // Bytes present without a row (e.g. a crash between complete and the row
    // update). Not overwritten: completion re-checks them.
    throw new ModelObjectError("model_object_unrecorded_object", 409);
  }
  const upload = await bucket.createMultipartUpload(key, {
    httpMetadata: { contentType: "application/octet-stream" },
  });
  await db
    .prepare(
      `INSERT INTO model_objects (digest, byte_size, storage_key, status, upload_id, digest_verification, published_by)
       VALUES (?, ?, ?, 'uploading', ?, 'operator_attested', ?)
       ON CONFLICT (digest) DO NOTHING`,
    )
    .bind(input.digest, input.byteSize, key, upload.uploadId, input.publishedBy)
    .run();
  const row = await objectRow(db, input.digest);
  if (!row?.upload_id)
    throw new ModelObjectError("model_object_upload_conflict", 409);
  if (row.upload_id !== upload.uploadId) await upload.abort();
  return { outcome: "uploading", uploadId: row.upload_id };
}

async function uploadingRow(
  db: D1Database,
  digest: string,
  uploadId: string,
): Promise<ObjectRow> {
  const row = await objectRow(db, digest);
  if (!row || row.status !== "uploading" || row.upload_id !== uploadId) {
    throw new ModelObjectError("model_object_upload_not_found", 404);
  }
  return row;
}

export async function uploadModelObjectPart(
  db: D1Database,
  bucket: R2Bucket,
  input: {
    digest: string;
    uploadId: string;
    partNumber: number;
    body: ReadableStream | ArrayBuffer;
  },
): Promise<R2UploadedPart> {
  await uploadingRow(db, input.digest, input.uploadId);
  if (
    !Number.isInteger(input.partNumber) ||
    input.partNumber < 1 ||
    input.partNumber > 10_000
  ) {
    throw new ModelObjectError("model_object_part_invalid");
  }
  const upload = bucket.resumeMultipartUpload(
    modelObjectKey(input.digest),
    input.uploadId,
  );
  return upload.uploadPart(input.partNumber, input.body);
}

/** Complete, check the final size, and only then publish the row. */
export async function completeModelObjectUpload(
  db: D1Database,
  bucket: R2Bucket,
  input: { digest: string; uploadId: string; parts: R2UploadedPart[] },
): Promise<PublishOutcome> {
  const key = modelObjectKey(input.digest);
  const row = await getModelObject(db, bucket, input.digest);
  // The completion response may have been lost after publication. Retrying
  // must check the existing bytes and never complete or overwrite them again.
  if (row?.status === "available") return "existing";
  if (!row || row.status !== "uploading" || row.upload_id !== input.uploadId) {
    throw new ModelObjectError("model_object_upload_not_found", 404);
  }
  if (input.parts.length === 0 || input.parts.length > 10_000) {
    throw new ModelObjectError("model_object_parts_invalid");
  }
  const parts = [...input.parts].sort((a, b) => a.partNumber - b.partNumber);
  if (
    parts.some((part, index) => part.partNumber !== index + 1 || !part.etag)
  ) {
    throw new ModelObjectError("model_object_parts_invalid");
  }
  // R2 completion may succeed before D1 publication fails. The original
  // uploading row still fences this recovery; re-check the completed object.
  if (!(await bucket.head(key))) {
    await bucket.resumeMultipartUpload(key, input.uploadId).complete(parts);
  }
  const head = await bucket.head(key);
  if (!head || head.size !== row.byte_size) {
    // Not the declared object: nothing is published and the bytes are removed
    // so the digest key does not hold something else.
    await bucket.delete(key);
    await db
      .prepare(
        "DELETE FROM model_objects WHERE digest = ? AND status = 'uploading'",
      )
      .bind(input.digest)
      .run();
    throw new ModelObjectError("model_object_size_mismatch", 422);
  }
  const now = new Date().toISOString();
  const result = await db
    .prepare(
      `UPDATE model_objects SET status = 'available', upload_id = NULL, available_at = ?
       WHERE digest = ? AND status = 'uploading' AND upload_id = ?`,
    )
    .bind(now, input.digest, input.uploadId)
    .run();
  return result.meta.changes === 1 ? "created" : "existing";
}

export async function abortModelObjectUpload(
  db: D1Database,
  bucket: R2Bucket,
  input: { digest: string; uploadId: string },
): Promise<void> {
  const key = modelObjectKey(input.digest);
  const row = await objectRow(db, input.digest);
  // An ambiguous completion may already have published. Never remove it.
  if (row?.status === "available" || !row) return;
  await uploadingRow(db, input.digest, input.uploadId);
  if (await bucket.head(key)) {
    await bucket.delete(key);
  } else {
    await bucket.resumeMultipartUpload(key, input.uploadId).abort();
  }
  await db
    .prepare(
      "DELETE FROM model_objects WHERE digest = ? AND status = 'uploading' AND upload_id = ?",
    )
    .bind(input.digest, input.uploadId)
    .run();
}

// ─────────────────────────────────────────────
// Model Sets
// ─────────────────────────────────────────────

const manifestSchema = z
  .object({
    schema: z.literal(MODEL_SET_SCHEMA),
    objects: z
      .array(
        z
          .object({
            path: z
              .string()
              .min(1)
              .max(512)
              .refine(
                (path) =>
                  !path.startsWith("/") &&
                  !path.includes("\\") &&
                  !path.includes("\0") &&
                  path
                    .split("/")
                    .every((s) => s !== "" && s !== "." && s !== ".."),
              ),
            digest: z.string().regex(SHA256_REF),
            bytes: z.number().int().positive(),
          })
          .strict(),
      )
      .min(1)
      .max(MAX_MODEL_SET_OBJECTS),
  })
  .strict();

export type ModelSetManifest = z.infer<typeof manifestSchema>;

/** Shape and order only. Canonical bytes are Ato Rust's; this does not redo them. */
export function parseModelSetManifest(bytes: string): ModelSetManifest {
  let raw: unknown;
  try {
    raw = JSON.parse(bytes);
  } catch {
    throw new ModelObjectError("model_set_malformed", 422);
  }
  const parsed = manifestSchema.safeParse(raw);
  if (!parsed.success) throw new ModelObjectError("model_set_malformed", 422);
  const paths = parsed.data.objects.map((o) => o.path);
  for (let i = 1; i < paths.length; i += 1) {
    if (!(paths[i - 1] < paths[i]))
      throw new ModelObjectError("model_set_not_canonical", 422);
  }
  if (paths.some((p) => paths.some((q) => q.startsWith(`${p}/`)))) {
    throw new ModelObjectError("model_set_path_conflict", 422);
  }
  return parsed.data;
}

/**
 * Publish a Model Set once every object it lists is available with the same
 * size. One batch: the set row is inserted only if all objects qualify, and
 * its object rows only if the set row exists.
 */
export async function publishModelSet(
  db: D1Database,
  input: {
    manifestBytes: string;
    label: string;
    source?: Record<string, unknown>;
    publishedBy: string;
  },
): Promise<{ digest: string; outcome: PublishOutcome }> {
  const manifest = parseModelSetManifest(input.manifestBytes);
  const digest = await sha256Ref(new TextEncoder().encode(input.manifestBytes));
  const label = input.label.trim();
  if (!label || label.length > 200)
    throw new ModelObjectError("model_set_label_invalid");
  const existing = await db
    .prepare("SELECT digest FROM model_sets WHERE digest = ?")
    .bind(digest)
    .first();
  if (existing) return { digest, outcome: "existing" };

  const totalBytes = manifest.objects.reduce((sum, o) => sum + o.bytes, 0);
  const statements = [
    db
      .prepare(
        `INSERT INTO model_sets (digest, manifest_json, object_count, total_bytes, label, source_json, published_by)
         SELECT ?, ?, ?, ?, ?, ?, ?
         WHERE NOT EXISTS (
           SELECT 1 FROM json_each(?, '$.objects') AS entry
           LEFT JOIN model_objects AS object
             ON object.digest = json_extract(entry.value, '$.digest')
           WHERE object.digest IS NULL OR object.status != 'available'
             OR object.byte_size != json_extract(entry.value, '$.bytes')
         )`,
      )
      .bind(
        digest,
        input.manifestBytes,
        manifest.objects.length,
        totalBytes,
        label,
        JSON.stringify(input.source ?? {}),
        input.publishedBy,
        input.manifestBytes,
      ),
    ...manifest.objects.map((o) =>
      db
        .prepare(
          `INSERT INTO model_set_objects (model_set_digest, path, object_digest, byte_size)
           SELECT ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM model_sets WHERE digest = ?)`,
        )
        .bind(digest, o.path, o.digest, o.bytes, digest),
    ),
  ];
  const [setResult] = await db.batch(statements);
  if (setResult.meta.changes !== 1) {
    throw new ModelObjectError("model_set_objects_unavailable", 409);
  }
  return { digest, outcome: "created" };
}

export type ModelSetView = {
  digest: string;
  label: string;
  objectCount: number;
  totalBytes: number;
  manifest: ModelSetManifest;
};

export async function getModelSet(
  db: D1Database,
  digest: string,
): Promise<ModelSetView | null> {
  if (!SHA256_REF.test(digest)) return null;
  const row = await db
    .prepare(
      "SELECT digest, label, object_count, total_bytes, manifest_json FROM model_sets WHERE digest = ?",
    )
    .bind(digest)
    .first<{
      digest: string;
      label: string;
      object_count: number;
      total_bytes: number;
      manifest_json: string;
    }>();
  if (!row) return null;
  return {
    digest: row.digest,
    label: row.label,
    objectCount: row.object_count,
    totalBytes: row.total_bytes,
    manifest: JSON.parse(row.manifest_json) as ModelSetManifest,
  };
}

/** Authorization belongs to the Run lease or Formation attempt caller. */
export async function streamModelObject(
  db: D1Database,
  bucket: R2Bucket | undefined,
  digest: string,
  rangeHeader?: string,
): Promise<Response> {
  const RANGE = /^bytes=(\d+)-(\d*)$/;
  if (!bucket)
    return Response.json(
      { error: "model_objects_unavailable" },
      { status: 503 },
    );
  const row = await db
    .prepare(
      "SELECT byte_size FROM model_objects WHERE digest = ? AND status = 'available'",
    )
    .bind(digest)
    .first<{ byte_size: number }>();
  if (!row)
    return Response.json(
      { error: "model_object_unavailable" },
      { status: 409 },
    );

  const header = rangeHeader;
  let range: { offset: number; length: number } | undefined;
  if (header) {
    const match = RANGE.exec(header);
    const start = match ? Number(match[1]) : NaN;
    const end = match?.[2] ? Number(match[2]) : row.byte_size - 1;
    if (!match || start > end || end >= row.byte_size) {
      return new Response(null, {
        status: 416,
        headers: { "content-range": `bytes */${row.byte_size}` },
      });
    }
    range = { offset: start, length: end - start + 1 };
  }
  const object = await bucket.get(
    modelObjectKey(digest),
    range ? { range } : undefined,
  );
  if (!object)
    return Response.json(
      { error: "model_object_unavailable" },
      { status: 409 },
    );
  const headers: Record<string, string> = {
    "content-type": "application/octet-stream",
    "cache-control": "private, no-store",
    "accept-ranges": "bytes",
    "x-ato-object-sha256": digest,
  };
  if (range) {
    headers["content-length"] = String(range.length);
    headers["content-range"] =
      `bytes ${range.offset}-${range.offset + range.length - 1}/${row.byte_size}`;
    return new Response(object.body, { status: 206, headers });
  }
  headers["content-length"] = String(row.byte_size);
  return new Response(object.body, { status: 200, headers });
}
