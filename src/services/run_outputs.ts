/**
 * Runner outputs: generated → uploading → saved | save_failed
 * (`managed-data-plane.md` §5.2–5.3).
 *
 * Every step is authorized by the Run's Data Grant (caller's job) and bound to
 * the output row's own lease: an output reserved by Run A can never be
 * uploaded to or completed by Run B, whatever a Runner presents.
 *
 * Checksum contract: the Runner declares the full-file SHA-256 and size at
 * reserve time. Every part arrives through the Worker with its own SHA-256,
 * which the Worker checks before storing it. Completion checks the part list,
 * completes the multipart upload and HEADs the final size. The full-object
 * SHA-256 is recorded as Runner-attested; the Worker does not re-read the
 * object and does not claim to have verified it.
 *
 * "Saved" is one batch: the Asset becomes available and the output row
 * references it, or neither happens.
 */
import { ulid } from "ulid";

import { INSTANCE_ASSET_OBJECT_PREFIX } from "./instance_assets/service";
import type { DataGrantPermissions } from "./data_grants";

export const RUN_OUTPUT_PART_BYTES = 64 * 1024 * 1024;
const MIN_PART_BYTES = 5 * 1024 * 1024;
const SHA256_REF = /^sha256:[0-9a-f]{64}$/;

export class RunOutputError extends Error {
  constructor(
    readonly code: string,
    readonly status: 400 | 403 | 404 | 409 | 413 | 422 | 503 = 400,
  ) {
    super(code);
  }
}

export type GrantScope = {
  leaseId: string;
  runId: string;
  instanceId: string;
  ownerUserId: string;
  permissions: DataGrantPermissions;
};

type OutputRow = {
  id: string;
  lease_id: string;
  run_id: string;
  asset_id: string | null;
  upload_id: string | null;
  byte_size: number;
  checksum_sha256: string;
  save_status: string;
};

async function sha256Ref(bytes: ArrayBuffer): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return `sha256:${Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

async function outputOfLease(
  db: D1Database,
  scope: GrantScope,
  outputId: string,
): Promise<OutputRow> {
  const row = await db
    .prepare(
      `SELECT id, lease_id, run_id, asset_id, upload_id, byte_size, checksum_sha256, save_status
         FROM run_outputs WHERE id = ? AND lease_id = ? AND run_id = ?`,
    )
    .bind(outputId, scope.leaseId, scope.runId)
    .first<OutputRow>();
  if (!row) throw new RunOutputError("run_output_not_found", 404);
  return row;
}

export function partCount(byteSize: number): number {
  return Math.max(1, Math.ceil(byteSize / RUN_OUTPUT_PART_BYTES));
}

/** Record the generated file and reserve its Asset and multipart upload. */
export async function reserveRunOutput(
  db: D1Database,
  bucket: R2Bucket,
  scope: GrantScope,
  input: {
    outputKey: string;
    filename: string;
    contentType: string;
    byteSize: number;
    checksumSha256: string;
    generatedAt: string;
  },
): Promise<{
  outputId: string;
  assetId: string;
  partBytes: number;
  parts: number;
}> {
  const { max_count, max_bytes_each } = scope.permissions.outputs;
  if (
    !input.outputKey ||
    input.outputKey.length > 255 ||
    !input.filename ||
    input.filename.length > 255 ||
    input.contentType.length < 3 ||
    input.contentType.length > 255 ||
    !SHA256_REF.test(input.checksumSha256) ||
    !Number.isSafeInteger(input.byteSize) ||
    input.byteSize < 1 ||
    Number.isNaN(Date.parse(input.generatedAt))
  ) {
    throw new RunOutputError("run_output_invalid");
  }
  if (input.byteSize > max_bytes_each)
    throw new RunOutputError("run_output_too_large", 413);
  const existing = await db
    .prepare(
      "SELECT id, asset_id FROM run_outputs WHERE lease_id = ? AND output_key = ?",
    )
    .bind(scope.leaseId, input.outputKey)
    .first<{ id: string; asset_id: string | null }>();
  if (existing) throw new RunOutputError("run_output_exists", 409);
  const count = await db
    .prepare("SELECT COUNT(*) AS n FROM run_outputs WHERE lease_id = ?")
    .bind(scope.leaseId)
    .first<{ n: number }>();
  if ((count?.n ?? 0) >= max_count)
    throw new RunOutputError("run_output_limit", 413);

  const outputId = `rout_${ulid()}`;
  const assetId = `ast_${ulid()}`;
  const objectKey = `${INSTANCE_ASSET_OBJECT_PREFIX}${scope.instanceId}/${assetId}`;
  // instance_assets times are Unix seconds, like every other Asset.
  const now = Math.floor(Date.now() / 1000);
  // The generation event is recorded first and survives anything after it.
  await db
    .prepare(
      `INSERT INTO run_outputs
         (id, lease_id, run_id, instance_id, owner_user_id, output_key, generated_at,
          byte_size, checksum_sha256, content_type, save_status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'generated')`,
    )
    .bind(
      outputId,
      scope.leaseId,
      scope.runId,
      scope.instanceId,
      scope.ownerUserId,
      input.outputKey,
      input.generatedAt,
      input.byteSize,
      input.checksumSha256,
      input.contentType,
    )
    .run();
  const upload = await bucket.createMultipartUpload(objectKey, {
    httpMetadata: { contentType: input.contentType },
  });
  await db.batch([
    db
      .prepare(
        `INSERT INTO instance_assets
           (id, owner_user_id, created_by, instance_id, object_key, filename, content_type, byte_size,
            checksum_sha256, purpose, status, upload_expires_at, created_at, lease_id, run_id,
            checksum_attestation)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'run_output', 'pending', ?, ?, ?, ?, 'runner_attested')`,
      )
      .bind(
        assetId,
        scope.ownerUserId,
        `run:${scope.runId}`,
        scope.instanceId,
        objectKey,
        input.filename,
        input.contentType,
        input.byteSize,
        input.checksumSha256,
        now + 6 * 60 * 60,
        now,
        scope.leaseId,
        scope.runId,
      ),
    db
      .prepare(
        `UPDATE run_outputs SET asset_id = ?, upload_id = ?, save_status = 'uploading', updated_at = datetime('now')
          WHERE id = ? AND save_status = 'generated'`,
      )
      .bind(assetId, upload.uploadId, outputId),
  ]);
  return {
    outputId,
    assetId,
    partBytes: RUN_OUTPUT_PART_BYTES,
    parts: partCount(input.byteSize),
  };
}

async function assetKey(db: D1Database, assetId: string): Promise<string> {
  const row = await db
    .prepare("SELECT object_key FROM instance_assets WHERE id = ?")
    .bind(assetId)
    .first<{ object_key: string }>();
  if (!row) throw new RunOutputError("run_output_asset_missing", 409);
  return row.object_key;
}

/** One part, checked against the SHA-256 the Runner sent for it. */
export async function uploadRunOutputPart(
  db: D1Database,
  bucket: R2Bucket,
  scope: GrantScope,
  input: {
    outputId: string;
    partNumber: number;
    partSha256: string;
    body: ArrayBuffer;
  },
): Promise<R2UploadedPart> {
  const row = await outputOfLease(db, scope, input.outputId);
  if (row.save_status !== "uploading" || !row.upload_id || !row.asset_id) {
    throw new RunOutputError("run_output_not_uploading", 409);
  }
  const parts = partCount(row.byte_size);
  if (
    !Number.isInteger(input.partNumber) ||
    input.partNumber < 1 ||
    input.partNumber > parts
  ) {
    throw new RunOutputError("run_output_part_invalid");
  }
  const expected =
    input.partNumber < parts
      ? RUN_OUTPUT_PART_BYTES
      : row.byte_size - (parts - 1) * RUN_OUTPUT_PART_BYTES;
  if (input.body.byteLength !== expected)
    throw new RunOutputError("run_output_part_size", 422);
  if (input.partNumber < parts && expected < MIN_PART_BYTES) {
    throw new RunOutputError("run_output_part_size", 422);
  }
  if ((await sha256Ref(input.body)) !== input.partSha256) {
    throw new RunOutputError("run_output_part_checksum", 422);
  }
  const upload = bucket.resumeMultipartUpload(
    await assetKey(db, row.asset_id),
    row.upload_id,
  );
  return upload.uploadPart(input.partNumber, input.body);
}

/** Complete, check the final size, then save in one batch. */
export async function completeRunOutput(
  db: D1Database,
  bucket: R2Bucket,
  scope: GrantScope,
  input: { outputId: string; parts: R2UploadedPart[] },
): Promise<{ assetId: string; outcome: "saved" | "already_saved" }> {
  const row = await outputOfLease(db, scope, input.outputId);
  if (row.save_status === "saved" && row.asset_id) {
    return { assetId: row.asset_id, outcome: "already_saved" };
  }
  if (row.save_status !== "uploading" || !row.upload_id || !row.asset_id) {
    throw new RunOutputError("run_output_not_uploading", 409);
  }
  const expected = partCount(row.byte_size);
  const parts = [...input.parts].sort((a, b) => a.partNumber - b.partNumber);
  if (
    parts.length !== expected ||
    parts.some((p, i) => p.partNumber !== i + 1 || !p.etag)
  ) {
    throw new RunOutputError("run_output_parts_invalid");
  }
  const key = await assetKey(db, row.asset_id);
  const completed = await bucket
    .resumeMultipartUpload(key, row.upload_id)
    .complete(parts);
  const head = await bucket.head(key);
  if (!head || head.size !== row.byte_size) {
    await bucket.delete(key);
    await failRunOutput(db, bucket, scope, {
      outputId: row.id,
      error: `stored size ${head?.size ?? "none"} != declared ${row.byte_size}`,
      abort: false,
    });
    throw new RunOutputError("run_output_size_mismatch", 422);
  }
  const now = Math.floor(Date.now() / 1000);
  const receipt = JSON.stringify({
    upload_id: row.upload_id,
    parts: parts.map((p) => ({ part_number: p.partNumber, etag: p.etag })),
    etag: completed.etag,
    size: head.size,
    checksum: "runner_attested_sha256",
  });
  const [assetResult, outputResult] = await db.batch([
    db
      .prepare(
        `UPDATE instance_assets SET status = 'available', completed_at = ?, storage_receipt_json = ?
          WHERE id = ? AND status = 'pending' AND lease_id = ?`,
      )
      .bind(now, receipt, row.asset_id, scope.leaseId),
    db
      .prepare(
        `UPDATE run_outputs SET save_status = 'saved', saved_at = datetime('now'), updated_at = datetime('now')
          WHERE id = ? AND save_status = 'uploading'
            AND EXISTS (SELECT 1 FROM instance_assets WHERE id = run_outputs.asset_id AND status = 'available')`,
      )
      .bind(row.id),
  ]);
  if (assetResult.meta.changes !== 1 || outputResult.meta.changes !== 1) {
    throw new RunOutputError("run_output_save_conflict", 409);
  }
  return { assetId: row.asset_id, outcome: "saved" };
}

/** Generation succeeded, saving did not. Both facts stay. */
export async function failRunOutput(
  db: D1Database,
  bucket: R2Bucket,
  scope: GrantScope,
  input: { outputId: string; error: string; abort?: boolean },
): Promise<void> {
  const row = await outputOfLease(db, scope, input.outputId);
  if (row.save_status === "saved")
    throw new RunOutputError("run_output_already_saved", 409);
  if (input.abort !== false && row.upload_id && row.asset_id) {
    await bucket
      .resumeMultipartUpload(await assetKey(db, row.asset_id), row.upload_id)
      .abort()
      .catch(() => {});
  }
  await db.batch([
    db
      .prepare(
        `UPDATE run_outputs SET save_status = 'save_failed', save_error = ?, updated_at = datetime('now')
          WHERE id = ? AND save_status != 'saved'`,
      )
      .bind(input.error.slice(0, 1000), row.id),
    db
      .prepare(
        "UPDATE instance_assets SET status = 'expired' WHERE id = ? AND status = 'pending'",
      )
      .bind(row.asset_id ?? ""),
  ]);
}
