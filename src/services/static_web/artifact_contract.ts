/**
 * The ONE stored-artifact contract for public static delivery.
 *
 * Three kinds of immutable objects exist (blob, manifest, receipt), and they
 * are written by two transports: the presigned S3 PUT used by the builder and
 * the server-side R2 PUT used by Formation. Those transports may differ; the
 * bytes, content address, size and R2 custom metadata may not. Every writer
 * and every reader goes through this module so a new transport cannot silently
 * invent a fourth shape.
 *
 * The edge compares exactly `customMetadata.schema` and `customMetadata.sha256`
 * against the manifest, so those two fields are the data-plane contract.
 */

import {
  blobR2Key,
  manifestR2Key,
  receiptR2Key,
  sha256Digest,
  STATIC_WEB_BLOB_V1_SCHEMA,
  STATIC_WEB_BUNDLE_RECEIPT_V1_SCHEMA,
  STATIC_WEB_MANIFEST_V1_SCHEMA,
  validDigest,
} from "./contract";

export type ArtifactKind = "blob" | "manifest" | "receipt";

export type ArtifactDescriptor = {
  kind: ArtifactKind;
  digest: string;
  schema: string;
  key: string;
  sizeBytes?: number;
  mediaType: string;
};

const KIND_SPEC: Record<
  ArtifactKind,
  { schema: string; key: (digest: string) => string; mediaType: string }
> = {
  blob: {
    schema: STATIC_WEB_BLOB_V1_SCHEMA,
    key: blobR2Key,
    mediaType: "application/octet-stream",
  },
  manifest: {
    schema: STATIC_WEB_MANIFEST_V1_SCHEMA,
    key: manifestR2Key,
    mediaType: "application/json",
  },
  receipt: {
    schema: STATIC_WEB_BUNDLE_RECEIPT_V1_SCHEMA,
    key: receiptR2Key,
    mediaType: "application/json",
  },
};

export function artifactDescriptor(input: {
  kind: ArtifactKind;
  digest: string;
  sizeBytes?: number;
  mediaType?: string;
}): ArtifactDescriptor {
  if (!validDigest(input.digest))
    throw new Error("static_web_artifact_digest_invalid");
  const spec = KIND_SPEC[input.kind];
  return {
    kind: input.kind,
    digest: input.digest,
    schema: spec.schema,
    key: spec.key(input.digest),
    ...(input.sizeBytes !== undefined ? { sizeBytes: input.sizeBytes } : {}),
    mediaType: input.mediaType ?? spec.mediaType,
  };
}

/** The only custom metadata a stored artifact may carry. */
export function artifactMetadata(
  artifact: Pick<ArtifactDescriptor, "schema" | "digest">,
): Record<string, string> {
  return { schema: artifact.schema, sha256: artifact.digest };
}

export type ArtifactCheck =
  | { ok: true; size: number }
  | { ok: false; reason: "missing" | "size" | "schema" | "digest" };

export async function checkStoredArtifact(
  bucket: R2Bucket,
  artifact: ArtifactDescriptor,
): Promise<ArtifactCheck> {
  const head = await bucket.head(artifact.key);
  if (!head) return { ok: false, reason: "missing" };
  if (artifact.sizeBytes !== undefined && head.size !== artifact.sizeBytes)
    return { ok: false, reason: "size" };
  const metadata = head.customMetadata ?? {};
  if (metadata.schema !== artifact.schema)
    return { ok: false, reason: "schema" };
  if (metadata.sha256 !== artifact.digest)
    return { ok: false, reason: "digest" };
  return { ok: true, size: head.size };
}

function digestBytes(digest: string): Uint8Array {
  const hex = digest.slice("sha256:".length);
  return Uint8Array.from(hex.match(/../g)?.map((pair) => parseInt(pair, 16)) ?? []);
}

export type ArtifactWrite =
  | { ok: true; written: boolean; repaired?: boolean }
  | {
      ok: false;
      reason: "digest_mismatch" | "object_conflict" | "verify_failed";
    };

function asBytes(value: string | ArrayBuffer | Uint8Array): string | ArrayBuffer {
  if (typeof value === "string" || value instanceof ArrayBuffer) return value;
  return value.buffer.slice(
    value.byteOffset,
    value.byteOffset + value.byteLength,
  ) as ArrayBuffer;
}

/**
 * Write one immutable object, then prove the stored object satisfies the
 * contract. A digest key is never overwritten: different bytes at the same key
 * are a conflict.
 *
 * A content address may already exist with correct bytes but without the
 * data-plane metadata (the pre-contract writers stored bytes only). Repairing
 * that object leaves its bytes untouched, so a caller that has just proven the
 * bytes still hash to the content address (the validator upload path) may opt
 * in to the same repair the explicit operator path performs. Every repair is
 * reported through `repaired` so it can be logged and audited.
 */
export async function writeStoredArtifact(
  bucket: R2Bucket,
  artifact: ArtifactDescriptor,
  bytes: string | ArrayBuffer | Uint8Array,
  options?: { repairLegacyMetadata?: boolean },
): Promise<ArtifactWrite> {
  const payload = asBytes(bytes);
  if ((await sha256Digest(payload)) !== artifact.digest)
    return { ok: false, reason: "digest_mismatch" };

  const existing = await bucket.get(artifact.key);
  if (existing) {
    const existingBytes = await existing.arrayBuffer();
    if ((await sha256Digest(existingBytes)) !== artifact.digest)
      return { ok: false, reason: "object_conflict" };
    const check = await checkStoredArtifact(bucket, {
      ...artifact,
      sizeBytes: existingBytes.byteLength,
    });
    if (check.ok) return { ok: true, written: false };
    if (!options?.repairLegacyMetadata)
      return { ok: false, reason: "object_conflict" };
    const repair = await repairStoredArtifact(bucket, {
      ...artifact,
      sizeBytes: existingBytes.byteLength,
    });
    return repair.ok
      ? { ok: true, written: false, repaired: repair.repaired }
      : { ok: false, reason: "object_conflict" };
  }

  // Atomic create-once, with R2 verifying the SHA-256 of what it stores.
  // A concurrent writer that wins the race leaves us with null; we then
  // re-read and accept only the same bytes.
  let written: R2Object | null = null;
  try {
    written = await bucket.put(artifact.key, payload, {
      onlyIf: { etagDoesNotMatch: "*" },
      sha256: digestBytes(artifact.digest),
      httpMetadata: {
        contentType: artifact.mediaType,
        cacheControl: "public, max-age=31536000, immutable",
      },
      customMetadata: artifactMetadata(artifact),
    });
  } catch {
    written = null;
  }
  if (!written) {
    const raced = await bucket.get(artifact.key);
    if (!raced) return { ok: false, reason: "verify_failed" };
    const racedBytes = await raced.arrayBuffer();
    if ((await sha256Digest(racedBytes)) !== artifact.digest)
      return { ok: false, reason: "object_conflict" };
    const check = await checkStoredArtifact(bucket, {
      ...artifact,
      sizeBytes: racedBytes.byteLength,
    });
    if (check.ok) return { ok: true, written: false };
    if (!options?.repairLegacyMetadata)
      return { ok: false, reason: "object_conflict" };
    const repair = await repairStoredArtifact(bucket, {
      ...artifact,
      sizeBytes: racedBytes.byteLength,
    });
    return repair.ok
      ? { ok: true, written: false, repaired: repair.repaired }
      : { ok: false, reason: "object_conflict" };
  }
  const check = await checkStoredArtifact(bucket, artifact);
  return check.ok
    ? { ok: true, written: true }
    : { ok: false, reason: "verify_failed" };
}

export type ArtifactRepair =
  | { ok: true; repaired: boolean }
  | { ok: false; reason: "missing" | "digest_mismatch" };

/**
 * EXPLICIT legacy repair — never part of normal activation.
 *
 * Formation used to store bytes without the data-plane metadata. Repair is
 * allowed only when the stored bytes still hash to the content address; the
 * result is always reported so an operator can record it.
 */
export async function repairStoredArtifact(
  bucket: R2Bucket,
  artifact: ArtifactDescriptor,
): Promise<ArtifactRepair> {
  const object = await bucket.get(artifact.key);
  if (!object) return { ok: false, reason: "missing" };
  const bytes = await object.arrayBuffer();
  if ((await sha256Digest(bytes)) !== artifact.digest)
    return { ok: false, reason: "digest_mismatch" };
  const check = await checkStoredArtifact(bucket, artifact);
  if (check.ok) return { ok: true, repaired: false };
  await bucket.put(artifact.key, bytes, {
    httpMetadata: object.httpMetadata,
    customMetadata: artifactMetadata(artifact),
  });
  const after = await checkStoredArtifact(bucket, artifact);
  if (!after.ok) throw new Error("static_web_artifact_repair_failed");
  return { ok: true, repaired: true };
}
