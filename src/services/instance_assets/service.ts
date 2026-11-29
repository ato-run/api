/**
 * Instance Assets — first-class file bodies owned by one account × Instance.
 *
 * R2 holds the body and is authoritative for it; D1 holds metadata only. A
 * body never travels through MCP JSON or Base64: a client asks for a
 * short-lived signed PUT URL, uploads directly to R2, then completes the
 * upload, at which point the API measures the object it actually stored and
 * makes the Asset available.
 *
 * Every read and write is scoped by BOTH the Instance id and the Instance's
 * owning account. An Asset id from another Instance resolves as not found,
 * never as forbidden, so ids cannot be probed across Instances.
 *
 * State refers to an Asset as `ato-asset://<asset_id>`. Signed URLs are
 * minted per request and never persisted.
 */

import { ulid } from "ulid";
import type { Bindings } from "../../bindings";
import { presignS3Url } from "../s3_presign";
import {
  INSTANCE_ASSET_LIMITS,
  PREVIEW_ASSET_PURPOSES,
  sizeLimitDetails,
  utf8Bytes,
} from "../instance_limits";

export const INSTANCE_ASSET_REF_SCHEME = "ato-asset://";
export const INSTANCE_ASSET_ID_PATTERN = /^ast_[0-9A-HJKMNP-TV-Z]{26}$/;
const ASSET_REF_PATTERN = /ato-asset:\/\/(ast_[0-9A-HJKMNP-TV-Z]{26})/g;
export const INSTANCE_ASSET_OBJECT_PREFIX = "instance-assets/v0/";
/** Bound on distinct Asset references validated for one operation. */
export const MAX_ASSET_REFERENCES_PER_OPERATION = 2048;

export type InstanceAssetStatus =
  | "pending"
  | "available"
  | "deleted"
  | "expired";

export class InstanceAssetError extends Error {
  constructor(
    readonly code: string,
    readonly status: 400 | 403 | 404 | 409 | 413 | 422 | 503 = 400,
    readonly details?: Record<string, unknown>,
  ) {
    super(code);
  }
}

export type AssetActor = {
  instanceId: string;
  /** The Instance's owning account; quota and ownership are charged here. */
  ownerUserId: string;
  /** Who performs the action (audit). */
  actorId: string;
  canWrite: boolean;
};

type AssetRow = {
  id: string;
  owner_user_id: string;
  created_by: string;
  instance_id: string;
  object_key: string;
  filename: string;
  content_type: string;
  byte_size: number;
  checksum_sha256: string | null;
  purpose: string | null;
  status: InstanceAssetStatus;
  upload_expires_at: number;
  created_at: number;
  completed_at: number | null;
  deleted_at: number | null;
};

export type InstanceAssetView = {
  asset_id: string;
  asset_ref: string;
  instance_id: string;
  filename: string;
  content_type: string;
  byte_size: number;
  checksum_sha256: string | null;
  purpose: string | null;
  status: InstanceAssetStatus;
  created_at: string;
  completed_at: string | null;
  deleted_at: string | null;
  /** Same-origin authenticated read path on the Instance's app host. */
  read_path: string;
};

const nowSeconds = () => Math.floor(Date.now() / 1000);
const iso = (seconds: number | null) =>
  seconds === null ? null : new Date(seconds * 1000).toISOString();

export function assetRef(assetId: string): string {
  return INSTANCE_ASSET_REF_SCHEME + assetId;
}

export function assetReadPath(assetId: string): string {
  return `/__ato/assets/${assetId}`;
}

function view(row: AssetRow): InstanceAssetView {
  return {
    asset_id: row.id,
    asset_ref: assetRef(row.id),
    instance_id: row.instance_id,
    filename: row.filename,
    content_type: row.content_type,
    byte_size: row.byte_size,
    checksum_sha256: row.checksum_sha256,
    purpose: row.purpose,
    status: row.status,
    created_at: iso(row.created_at)!,
    completed_at: iso(row.completed_at),
    deleted_at: iso(row.deleted_at),
    read_path: assetReadPath(row.id),
  };
}

/**
 * The lane is rolled out by binding INSTANCE_ASSETS_BUCKET in an environment
 * (no text binding: staging is at Cloudflare's 128 text-binding limit).
 * `INSTANCE_ASSETS_ENABLED="false"` is an optional kill switch.
 */
export function isInstanceAssetsEnabled(
  env: Pick<Bindings, "INSTANCE_ASSETS_BUCKET" | "INSTANCE_ASSETS_ENABLED">,
): boolean {
  return (
    Boolean(env.INSTANCE_ASSETS_BUCKET) &&
    env.INSTANCE_ASSETS_ENABLED?.trim().toLowerCase() !== "false"
  );
}

export function requireInstanceAssets(env: Bindings): R2Bucket {
  if (!isInstanceAssetsEnabled(env) || !env.INSTANCE_ASSETS_BUCKET)
    throw new InstanceAssetError("instance_assets_disabled", 404);
  return env.INSTANCE_ASSETS_BUCKET;
}

/** Bucket name behind INSTANCE_ASSETS_BUCKET, for signed S3 URLs. */
export function instanceAssetBucketName(env: Partial<Bindings>): string {
  if (env.INSTANCE_ASSETS_S3_BUCKET) return env.INSTANCE_ASSETS_S3_BUCKET;
  return env.APP_ENV === "production"
    ? "ato-instance-assets-prod"
    : env.APP_ENV === "staging"
      ? "ato-instance-assets-stg"
      : "ato-instance-assets-dev";
}

// ── Signed upload transport ────────────────────────────────────────────────

export type InstanceAssetTransport = {
  endpoint: string;
  bucket: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
};

/**
 * Production signs with a credential scoped to the Instance Asset bucket or
 * fails closed; dev and staging may fall back to the account-wide R2
 * credential, matching the other presigned lanes.
 */
export function instanceAssetTransportFromEnv(
  env: Partial<Bindings>,
): InstanceAssetTransport | null {
  const bucket = instanceAssetBucketName(env);
  const endpoint =
    env.INSTANCE_ASSETS_S3_ENDPOINT ??
    (env.R2_ACCOUNT_ID
      ? `https://${env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`
      : undefined);
  const scoped =
    env.INSTANCE_ASSETS_S3_ACCESS_KEY_ID &&
    env.INSTANCE_ASSETS_S3_SECRET_ACCESS_KEY
      ? {
          accessKeyId: env.INSTANCE_ASSETS_S3_ACCESS_KEY_ID,
          secretAccessKey: env.INSTANCE_ASSETS_S3_SECRET_ACCESS_KEY,
        }
      : null;
  const credential =
    scoped ??
    (env.APP_ENV !== "production" &&
    env.R2_ACCESS_KEY_ID &&
    env.R2_SECRET_ACCESS_KEY
      ? {
          accessKeyId: env.R2_ACCESS_KEY_ID,
          secretAccessKey: env.R2_SECRET_ACCESS_KEY,
        }
      : null);
  if (!bucket || !endpoint || !credential) return null;
  return { endpoint, bucket, region: "auto", ...credential };
}

// ── Input validation ───────────────────────────────────────────────────────

export type UploadRequestInput = {
  filename: string;
  content_type: string;
  byte_size: number;
  checksum_sha256?: string;
  purpose?: string;
};

/** Display filenames keep their original spelling; only unsafe names fail. */
export function validateFilename(filename: unknown): string {
  if (typeof filename !== "string" || filename.length === 0)
    throw new InstanceAssetError("instance_asset_filename_invalid");
  const bytes = utf8Bytes(filename);
  if (bytes > INSTANCE_ASSET_LIMITS.filenameBytes)
    throw new InstanceAssetError(
      "instance_asset_filename_too_long",
      400,
      sizeLimitDetails(INSTANCE_ASSET_LIMITS.filenameBytes, bytes),
    );
  if (
    filename === "." ||
    filename === ".." ||
    /[\\/]/.test(filename) ||
    // C0/C1 controls, DEL, and bidi/format characters that disguise names.
    /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(
      filename,
    ) ||
    filename.trim() !== filename
  )
    throw new InstanceAssetError("instance_asset_filename_invalid");
  return filename.normalize("NFC");
}

/** MIME metadata is kept verbatim (lower-cased type/subtype); bodies are opaque. */
export function validateContentType(value: unknown): string {
  if (typeof value !== "string")
    throw new InstanceAssetError("instance_asset_content_type_invalid");
  const trimmed = value.trim();
  if (
    utf8Bytes(trimmed) > INSTANCE_ASSET_LIMITS.contentTypeBytes ||
    !/^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*(?:\s*;\s*[a-z0-9!#$&^_.+-]+=(?:[a-z0-9!#$&^_.+-]+|"[^"\r\n]*"))*$/i.test(
      trimmed,
    )
  )
    throw new InstanceAssetError("instance_asset_content_type_invalid");
  const [type, ...params] = trimmed.split(";");
  return [type.toLowerCase(), ...params.map((p) => p.trim())].join("; ");
}

function validatePurpose(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (
    typeof value !== "string" ||
    !/^[a-z][a-z0-9_.-]*$/.test(value) ||
    utf8Bytes(value) > INSTANCE_ASSET_LIMITS.purposeBytes
  )
    throw new InstanceAssetError("instance_asset_purpose_invalid");
  return value;
}

function maxBytesFor(purpose: string | null): number {
  return purpose && PREVIEW_ASSET_PURPOSES.has(purpose)
    ? INSTANCE_ASSET_LIMITS.previewBytes
    : INSTANCE_ASSET_LIMITS.assetBytes;
}

function validateSize(value: unknown, purpose: string | null): number {
  if (!Number.isSafeInteger(value) || (value as number) < 0)
    throw new InstanceAssetError("instance_asset_size_invalid");
  const limit = maxBytesFor(purpose);
  if ((value as number) > limit)
    throw new InstanceAssetError(
      purpose && PREVIEW_ASSET_PURPOSES.has(purpose)
        ? "instance_asset_preview_too_large"
        : "instance_asset_too_large",
      413,
      sizeLimitDetails(limit, value as number),
    );
  return value as number;
}

function validateChecksum(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string" || !/^sha256:[0-9a-f]{64}$/.test(value))
    throw new InstanceAssetError("instance_asset_checksum_invalid");
  return value;
}

export function validateAssetId(value: string): string {
  if (!INSTANCE_ASSET_ID_PATTERN.test(value))
    throw new InstanceAssetError("instance_asset_not_found", 404);
  return value;
}

// ── Authorization helpers ─────────────────────────────────────────────────

/** The owning account of an active Instance, or not found. */
export async function instanceOwner(
  env: Bindings,
  instanceId: string,
): Promise<string> {
  const row = await env.DB.prepare(
    "SELECT owner_user_id FROM compute_instances WHERE id=? AND status='active'",
  )
    .bind(instanceId)
    .first<{ owner_user_id: string }>();
  if (!row) throw new InstanceAssetError("instance_not_found", 404);
  return row.owner_user_id;
}

function requireWrite(actor: AssetActor) {
  if (!actor.canWrite)
    throw new InstanceAssetError("instance_asset_write_forbidden", 403);
}

async function loadRow(
  env: Bindings,
  actor: AssetActor,
  assetId: string,
): Promise<AssetRow> {
  const row = await env.DB.prepare(
    "SELECT * FROM instance_assets WHERE id=? AND instance_id=? AND owner_user_id=?",
  )
    .bind(validateAssetId(assetId), actor.instanceId, actor.ownerUserId)
    .first<AssetRow>();
  if (!row) throw new InstanceAssetError("instance_asset_not_found", 404);
  return row;
}

// ── Quota ─────────────────────────────────────────────────────────────────

// Runner outputs are bounded by their Run's grant, not the browser lane's quota.
const RESERVED_SQL = `(status='available' OR (status='pending' AND upload_expires_at>?)) AND (purpose IS NULL OR purpose != 'run_output')`;

export async function assetUsage(
  env: Bindings,
  actor: Pick<AssetActor, "instanceId" | "ownerUserId">,
) {
  const at = nowSeconds();
  const row = await env.DB.prepare(
    `SELECT
       (SELECT COALESCE(SUM(byte_size),0) FROM instance_assets WHERE instance_id=? AND ${RESERVED_SQL}) AS instance_bytes,
       (SELECT COALESCE(SUM(byte_size),0) FROM instance_assets WHERE owner_user_id=? AND ${RESERVED_SQL}) AS account_bytes,
       (SELECT COUNT(*) FROM instance_assets WHERE instance_id=?) AS instance_asset_count,
       (SELECT COUNT(*) FROM instance_assets WHERE owner_user_id=?) AS account_asset_count`,
  )
    .bind(
      actor.instanceId,
      at,
      actor.ownerUserId,
      at,
      actor.instanceId,
      actor.ownerUserId,
    )
    .first<{
      instance_bytes: number;
      account_bytes: number;
      instance_asset_count: number;
      account_asset_count: number;
    }>();
  return {
    instance_bytes: row?.instance_bytes ?? 0,
    instance_quota_bytes: INSTANCE_ASSET_LIMITS.instanceQuotaBytes,
    account_bytes: row?.account_bytes ?? 0,
    account_quota_bytes: INSTANCE_ASSET_LIMITS.accountQuotaBytes,
    instance_asset_count: row?.instance_asset_count ?? 0,
    instance_asset_count_quota: INSTANCE_ASSET_LIMITS.instanceAssetCount,
    account_asset_count: row?.account_asset_count ?? 0,
    account_asset_count_quota: INSTANCE_ASSET_LIMITS.accountAssetCount,
  };
}

// ── Operations ────────────────────────────────────────────────────────────

async function reserveInstanceAsset(
  env: Bindings,
  actor: AssetActor,
  input: UploadRequestInput,
) {
  const filename = validateFilename(input.filename);
  const contentType = validateContentType(input.content_type);
  const purpose = validatePurpose(input.purpose);
  const byteSize = validateSize(input.byte_size, purpose);
  const checksum = validateChecksum(input.checksum_sha256);
  const id = "ast_" + ulid();
  const objectKey = `${INSTANCE_ASSET_OBJECT_PREFIX}${actor.instanceId}/${id}`;
  const createdAt = nowSeconds();
  const expiresAt = createdAt + INSTANCE_ASSET_LIMITS.uploadUrlTtlSeconds;
  // Admission and both quotas are one statement: two racing requests cannot
  // both observe room that only one of them fits in.
  const inserted = await env.DB.prepare(
    `INSERT INTO instance_assets
       (id,owner_user_id,created_by,instance_id,object_key,filename,content_type,byte_size,checksum_sha256,purpose,status,upload_expires_at,created_at)
     SELECT ?,?,?,?,?,?,?,?,?,?,'pending',?,?
     WHERE EXISTS (SELECT 1 FROM compute_instances WHERE id=? AND owner_user_id=? AND status='active')
       AND (SELECT COALESCE(SUM(byte_size),0) FROM instance_assets WHERE instance_id=? AND ${RESERVED_SQL}) + ? <= ?
       AND (SELECT COALESCE(SUM(byte_size),0) FROM instance_assets WHERE owner_user_id=? AND ${RESERVED_SQL}) + ? <= ?
       AND (SELECT COUNT(*) FROM instance_assets WHERE instance_id=?) < ?
       AND (SELECT COUNT(*) FROM instance_assets WHERE owner_user_id=?) < ?`,
  )
    .bind(
      id,
      actor.ownerUserId,
      actor.actorId,
      actor.instanceId,
      objectKey,
      filename,
      contentType,
      byteSize,
      checksum,
      purpose,
      expiresAt,
      createdAt,
      actor.instanceId,
      actor.ownerUserId,
      actor.instanceId,
      createdAt,
      byteSize,
      INSTANCE_ASSET_LIMITS.instanceQuotaBytes,
      actor.ownerUserId,
      createdAt,
      byteSize,
      INSTANCE_ASSET_LIMITS.accountQuotaBytes,
      actor.instanceId,
      INSTANCE_ASSET_LIMITS.instanceAssetCount,
      actor.ownerUserId,
      INSTANCE_ASSET_LIMITS.accountAssetCount,
    )
    .run();
  if (!inserted.meta.changes) {
    const usage = await assetUsage(env, actor);
    if (usage.instance_bytes + byteSize > usage.instance_quota_bytes)
      throw new InstanceAssetError(
        "instance_asset_instance_quota_exceeded",
        413,
        {
          limit_bytes: usage.instance_quota_bytes,
          used_bytes: usage.instance_bytes,
          requested_bytes: byteSize,
        },
      );
    if (usage.account_bytes + byteSize > usage.account_quota_bytes)
      throw new InstanceAssetError(
        "instance_asset_account_quota_exceeded",
        413,
        {
          limit_bytes: usage.account_quota_bytes,
          used_bytes: usage.account_bytes,
          requested_bytes: byteSize,
        },
      );
    if (usage.instance_asset_count >= usage.instance_asset_count_quota)
      throw new InstanceAssetError(
        "instance_asset_instance_count_exceeded",
        413,
        {
          limit_count: usage.instance_asset_count_quota,
          used_count: usage.instance_asset_count,
        },
      );
    if (usage.account_asset_count >= usage.account_asset_count_quota)
      throw new InstanceAssetError(
        "instance_asset_account_count_exceeded",
        413,
        {
          limit_count: usage.account_asset_count_quota,
          used_count: usage.account_asset_count,
        },
      );
    throw new InstanceAssetError("instance_not_found", 404);
  }
  return {
    id,
    objectKey,
    filename,
    contentType,
    byteSize,
    checksum,
    createdAt,
    expiresAt,
  };
}

export async function requestInstanceAssetUpload(
  env: Bindings,
  actor: AssetActor,
  input: UploadRequestInput,
) {
  requireInstanceAssets(env);
  requireWrite(actor);
  const transport = instanceAssetTransportFromEnv(env);
  if (!transport)
    throw new InstanceAssetError("instance_assets_unavailable", 503);
  const reserved = await reserveInstanceAsset(env, actor, input);
  const headers: Record<string, string> = {
    "content-type": reserved.contentType,
    // Create-only: a still-live URL can never replace a completed body.
    "if-none-match": "*",
  };
  // `content-length` is browser-controlled, so clients do not set it through
  // `upload.headers`. Signing its exact value makes R2 reject a shorter,
  // longer, or chunked PUT before any unbounded body can be stored.
  const signedHeaders = {
    ...headers,
    "content-length": String(reserved.byteSize),
  };
  const url = await presignS3Url({
    method: "PUT",
    endpoint: transport.endpoint,
    bucket: transport.bucket,
    key: reserved.objectKey,
    region: transport.region,
    expiresInSeconds: INSTANCE_ASSET_LIMITS.uploadUrlTtlSeconds,
    accessKeyId: transport.accessKeyId,
    secretAccessKey: transport.secretAccessKey,
    now: new Date(reserved.createdAt * 1000),
    requiredHeaders: signedHeaders,
  });
  return {
    asset: view(await loadRow(env, actor, reserved.id)),
    upload: {
      method: "PUT" as const,
      url,
      headers,
      content_length: reserved.byteSize,
      expires_at: iso(reserved.expiresAt)!,
      max_bytes: reserved.byteSize,
    },
  };
}

async function sha256OfObject(object: R2ObjectBody): Promise<string> {
  const digestStream = new crypto.DigestStream("SHA-256");
  await object.body.pipeTo(digestStream);
  const digest = new Uint8Array(await digestStream.digest);
  return (
    "sha256:" +
    Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("")
  );
}

/**
 * Installs a validator-authenticated portable body as a NEW Instance Asset.
 * The destination body is measured again before the row becomes available;
 * neither the portable alias nor an origin Asset id is reused.
 */
export async function restorePortableInstanceAsset(
  env: Bindings,
  actor: AssetActor,
  input: UploadRequestInput & { checksum_sha256: string },
  body: ReadableStream<Uint8Array>,
) {
  const bucket = requireInstanceAssets(env);
  requireWrite(actor);
  const reserved = await reserveInstanceAsset(env, actor, input);
  try {
    await bucket.put(reserved.objectKey, body, {
      httpMetadata: { contentType: reserved.contentType },
      customMetadata: {
        schema: "ato.portable-restored-asset/v1",
        sha256: input.checksum_sha256,
      },
    });
    const object = await bucket.get(reserved.objectKey);
    if (!object)
      throw new InstanceAssetError("instance_asset_upload_missing", 409);
    if (object.size !== reserved.byteSize) {
      await object.body.cancel();
      throw new InstanceAssetError("instance_asset_size_mismatch", 422, {
        declared_bytes: reserved.byteSize,
        uploaded_bytes: object.size,
      });
    }
    const checksum = await sha256OfObject(object);
    if (checksum !== input.checksum_sha256)
      throw new InstanceAssetError("instance_asset_checksum_mismatch", 422, {
        declared: input.checksum_sha256,
        uploaded: checksum,
      });
    const completedAt = nowSeconds();
    const completed = await env.DB.prepare(
      `UPDATE instance_assets SET status='available',checksum_sha256=?,completed_at=?
       WHERE id=? AND status='pending'
         AND EXISTS (SELECT 1 FROM compute_instances WHERE id=instance_assets.instance_id AND status='active')`,
    )
      .bind(checksum, completedAt, reserved.id)
      .run();
    if (!completed.meta.changes)
      throw new InstanceAssetError("instance_asset_not_pending", 409);
    return { asset: view(await loadRow(env, actor, reserved.id)) };
  } catch (error) {
    await bucket.delete(reserved.objectKey);
    await env.DB.prepare(
      "UPDATE instance_assets SET status='expired' WHERE id=? AND status='pending'",
    )
      .bind(reserved.id)
      .run();
    throw error;
  }
}

export async function completeInstanceAssetUpload(
  env: Bindings,
  actor: AssetActor,
  assetId: string,
) {
  const bucket = requireInstanceAssets(env);
  requireWrite(actor);
  const row = await loadRow(env, actor, assetId);
  if (row.status === "available") return { asset: view(row) };
  // A Runner output is completed only through its Run's data grant.
  if (row.purpose === "run_output")
    throw new InstanceAssetError("instance_asset_not_pending", 409, { status: row.status });
  if (row.status !== "pending")
    throw new InstanceAssetError("instance_asset_not_pending", 409, {
      status: row.status,
    });
  const object = await bucket.get(row.object_key);
  if (!object)
    throw new InstanceAssetError("instance_asset_upload_missing", 409);
  if (object.size !== row.byte_size) {
    await object.body.cancel();
    await bucket.delete(row.object_key);
    await env.DB.prepare(
      "UPDATE instance_assets SET status='expired' WHERE id=? AND status='pending'",
    )
      .bind(row.id)
      .run();
    throw new InstanceAssetError("instance_asset_size_mismatch", 422, {
      declared_bytes: row.byte_size,
      uploaded_bytes: object.size,
    });
  }
  // The stored object is measured, not the client's claim.
  const checksum = await sha256OfObject(object);
  if (row.checksum_sha256 && row.checksum_sha256 !== checksum) {
    await bucket.delete(row.object_key);
    await env.DB.prepare(
      "UPDATE instance_assets SET status='expired' WHERE id=? AND status='pending'",
    )
      .bind(row.id)
      .run();
    throw new InstanceAssetError("instance_asset_checksum_mismatch", 422, {
      declared: row.checksum_sha256,
      uploaded: checksum,
    });
  }
  const completedAt = nowSeconds();
  await env.DB.prepare(
    `UPDATE instance_assets SET status='available',checksum_sha256=?,completed_at=?
     WHERE id=? AND status='pending'
       AND EXISTS (SELECT 1 FROM compute_instances WHERE id=instance_assets.instance_id AND status='active')`,
  )
    .bind(checksum, completedAt, row.id)
    .run();
  const completed = await loadRow(env, actor, row.id);
  if (completed.status !== "available")
    throw new InstanceAssetError("instance_asset_not_pending", 409, {
      status: completed.status,
    });
  return { asset: view(completed) };
}

export async function getInstanceAsset(
  env: Bindings,
  actor: AssetActor,
  assetId: string,
  options: { downloadUrl?: boolean } = {},
) {
  requireInstanceAssets(env);
  const row = await loadRow(env, actor, assetId);
  if (row.status === "deleted" || row.status === "expired")
    throw new InstanceAssetError("instance_asset_not_found", 404);
  let download: { url: string; expires_at: string } | null = null;
  if (options.downloadUrl && row.status === "available") {
    const transport = instanceAssetTransportFromEnv(env);
    if (transport) {
      const now = new Date();
      download = {
        url: await presignS3Url({
          method: "GET",
          endpoint: transport.endpoint,
          bucket: transport.bucket,
          key: row.object_key,
          region: transport.region,
          expiresInSeconds: INSTANCE_ASSET_LIMITS.downloadUrlTtlSeconds,
          accessKeyId: transport.accessKeyId,
          secretAccessKey: transport.secretAccessKey,
          now,
        }),
        expires_at: new Date(
          now.getTime() + INSTANCE_ASSET_LIMITS.downloadUrlTtlSeconds * 1000,
        ).toISOString(),
      };
    }
  }
  return { asset: view(row), ...(download ? { download } : {}) };
}

export async function listInstanceAssets(
  env: Bindings,
  actor: AssetActor,
  options: {
    cursor?: string;
    limit?: number;
    status?: InstanceAssetStatus;
  } = {},
) {
  requireInstanceAssets(env);
  const limit = Math.min(
    INSTANCE_ASSET_LIMITS.listPageSize,
    Math.max(1, options.limit ?? 50),
  );
  const status = options.status ?? "available";
  if (!["pending", "available"].includes(status))
    throw new InstanceAssetError("instance_asset_status_invalid");
  if (
    options.cursor !== undefined &&
    !INSTANCE_ASSET_ID_PATTERN.test(options.cursor)
  )
    throw new InstanceAssetError("invalid_asset_cursor");
  const rows = await env.DB.prepare(
    `SELECT * FROM instance_assets
     WHERE instance_id=? AND owner_user_id=? AND status=? AND (? IS NULL OR id>?)
     ORDER BY id LIMIT ?`,
  )
    .bind(
      actor.instanceId,
      actor.ownerUserId,
      status,
      options.cursor ?? null,
      options.cursor ?? null,
      limit + 1,
    )
    .all<AssetRow>();
  const page = rows.results.slice(0, limit);
  return {
    assets: page.map(view),
    next_cursor: rows.results.length > limit ? page[page.length - 1].id : null,
    usage: await assetUsage(env, actor),
  };
}

export async function deleteInstanceAsset(
  env: Bindings,
  actor: AssetActor,
  assetId: string,
) {
  const bucket = requireInstanceAssets(env);
  requireWrite(actor);
  const row = await loadRow(env, actor, assetId);
  if (row.status === "deleted") return { asset: view(row) };
  const deletedAt = nowSeconds();
  await env.DB.prepare(
    "UPDATE instance_assets SET status='deleted',deleted_at=? WHERE id=? AND status!='deleted'",
  )
    .bind(deletedAt, row.id)
    .run();
  try {
    await bucket.delete(row.object_key);
    await env.DB.prepare(
      "UPDATE instance_assets SET purged_at=? WHERE id=? AND purged_at IS NULL",
    )
      .bind(deletedAt, row.id)
      .run();
  } catch {
    // The sweep retries purging a deleted row's object.
  }
  return { asset: view(await loadRow(env, actor, row.id)) };
}

/** Body read for the same-origin route; only available Assets are served. */
export async function readInstanceAssetBody(
  env: Bindings,
  actor: AssetActor,
  assetId: string,
  init: { head?: boolean } = {},
) {
  const bucket = requireInstanceAssets(env);
  const row = await loadRow(env, actor, assetId);
  if (row.status !== "available")
    throw new InstanceAssetError("instance_asset_not_found", 404);
  const object = init.head
    ? await bucket.head(row.object_key)
    : await bucket.get(row.object_key);
  if (!object) throw new InstanceAssetError("instance_asset_not_found", 404);
  return { row: view(row), object };
}

// ── Operation references ──────────────────────────────────────────────────

export function assetReferencesIn(text: string): Set<string> {
  const found = new Set<string>();
  for (const match of text.matchAll(ASSET_REF_PATTERN)) found.add(match[1]);
  return found;
}

/**
 * Every Asset an operation newly references must belong to the SAME Instance
 * and account and be available. References already present in the current
 * state are not re-checked, so deleting an Asset never blocks later
 * operations that carry historical state forward.
 */
export async function validateOperationAssetReferences(
  env: Bindings,
  input: {
    instanceId: string;
    ownerUserId: string;
    introduced: Iterable<string>;
    alreadyPresent: Set<string>;
  },
) {
  const ids = [...new Set(input.introduced)].filter(
    (id) => !input.alreadyPresent.has(id),
  );
  if (!ids.length) return;
  if (ids.length > MAX_ASSET_REFERENCES_PER_OPERATION)
    throw new InstanceAssetError("operation_asset_reference_limit", 413, {
      limit: MAX_ASSET_REFERENCES_PER_OPERATION,
    });
  const available = new Set<string>();
  for (let at = 0; at < ids.length; at += 90) {
    const chunk = ids.slice(at, at + 90);
    const rows = await env.DB.prepare(
      `SELECT id FROM instance_assets WHERE instance_id=? AND owner_user_id=? AND status='available' AND id IN (${chunk.map(() => "?").join(",")})`,
    )
      .bind(input.instanceId, input.ownerUserId, ...chunk)
      .all<{ id: string }>();
    for (const row of rows.results) available.add(row.id);
  }
  const invalid = ids.filter((id) => !available.has(id));
  if (invalid.length)
    throw new InstanceAssetError("operation_asset_reference_invalid", 422, {
      asset_ids: invalid.slice(0, 20),
    });
}

// ── Collection ────────────────────────────────────────────────────────────

/**
 * Cron: expire abandoned uploads, purge deleted bodies, and reclaim Assets of
 * deleted Instances. Each pass is bounded; the next tick continues.
 */
export async function sweepInstanceAssets(env: Bindings, batch = 200) {
  if (!env.INSTANCE_ASSETS_BUCKET)
    return { expired: 0, purged: 0, metadata_deleted: 0 };
  const bucket = env.INSTANCE_ASSETS_BUCKET;
  const at = nowSeconds();
  const expiredRows = await env.DB.prepare(
    `SELECT id,object_key FROM instance_assets
     WHERE status='pending' AND upload_expires_at<? LIMIT ?`,
  )
    .bind(at - INSTANCE_ASSET_LIMITS.pendingGcGraceSeconds, batch)
    .all<{ id: string; object_key: string }>();
  for (const row of expiredRows.results) {
    await bucket.delete(row.object_key);
    await env.DB.prepare(
      "UPDATE instance_assets SET status='expired',purged_at=? WHERE id=? AND status='pending'",
    )
      .bind(at, row.id)
      .run();
  }
  await env.DB.prepare(
    `UPDATE instance_assets SET status='deleted',deleted_at=?
     WHERE status IN ('pending','available')
       AND NOT EXISTS (
         SELECT 1 FROM compute_instances i
         WHERE i.id=instance_assets.instance_id AND i.status!='deleted'
       )`,
  )
    .bind(at)
    .run();
  const purgeRows = await env.DB.prepare(
    `SELECT id,object_key FROM instance_assets
     WHERE status IN ('deleted','expired') AND purged_at IS NULL LIMIT ?`,
  )
    .bind(batch)
    .all<{ id: string; object_key: string }>();
  for (const row of purgeRows.results) {
    await bucket.delete(row.object_key);
    await env.DB.prepare("UPDATE instance_assets SET purged_at=? WHERE id=?")
      .bind(at, row.id)
      .run();
  }
  const deleted = await env.DB.prepare(
    `DELETE FROM instance_assets WHERE id IN (
       SELECT id FROM instance_assets
       WHERE purged_at IS NOT NULL AND purged_at<?
       ORDER BY purged_at LIMIT ?
     )`,
  )
    .bind(at - INSTANCE_ASSET_LIMITS.purgedMetadataRetentionSeconds, batch)
    .run();
  return {
    expired: expiredRows.results.length,
    purged: purgeRows.results.length,
    metadata_deleted: deleted.meta.changes,
  };
}
