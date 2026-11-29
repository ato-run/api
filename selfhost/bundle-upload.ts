/**
 * The host administrator's two Capsule Bundle operations.
 *
 * `upload-bundle` stores a `.capsule` for one person through the same service
 * functions the owner's HTTP prepare/upload routes call: the same
 * `capsule_bundles` row, the same quarantine storage key, the same transport
 * digest, and the same validation queue. The Rust validator is still the only
 * authority that can make the bundle ready; this module never does.
 *
 * A bundle whose bytes were already stored for the same person is one bundle,
 * so re-uploading identical bytes answers the existing row instead of
 * quarantining a second copy.
 */
import { and, eq } from "drizzle-orm";

import type { Bindings } from "../src/bindings";
import { createDb } from "../src/db";
import { capsuleBundles } from "../src/db/schema";
import {
  MAX_WORKER_CAPSULE_UPLOAD_BYTES,
  sha256Ref,
} from "../src/services/capsule_bundle";
import {
  CAPSULE_BUNDLE_ENVELOPE_PREFIX_BYTES,
  readCapsuleBundleEnvelope,
  type CapsuleBundleEnvelopeFailure,
} from "../src/services/capsule_bundle_envelope";
import {
  createCapsuleBundleUpload,
  storeCapsuleBundleContent,
  type CapsuleBundleRow,
} from "../src/routes/capsule_bundles";

/** The best description of each malformed-header refusal, without any bytes. */
const HEADER_REFUSALS: Record<CapsuleBundleEnvelopeFailure, string> = {
  bundle_index_missing:
    "Bundle header is missing: the input does not start with a capsule bundle index.",
  bundle_index_too_large:
    "Bundle header is too large for a capsule bundle index.",
  bundle_index_invalid:
    "Bundle header is not a JSON capsule bundle index.",
  unsupported_profile:
    "Bundle header names an unsupported format version or profile.",
};

/** What `upload-bundle` prints: identity, validator state, transport digest. */
export type UploadedBundle = {
  bundle_id: string;
  validation_status: string;
  transport_digest: string;
};

/** What `show-bundle` prints for the operator waiting on validation. */
export type OperatorBundle = {
  bundle_id: string;
  owner_email: string | null;
  validation_status: string;
  rejection_code: string | null;
  derivation_refs: string[] | null;
};

function summarize(row: CapsuleBundleRow): UploadedBundle {
  return {
    bundle_id: row.id,
    validation_status: row.validationStatus,
    transport_digest: row.transportDigest,
  };
}

function derivationRefs(raw: string | null): string[] | null {
  if (!raw) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((entry): entry is string => typeof entry === "string")
      : null;
  } catch {
    return null;
  }
}

/**
 * Store one `.capsule` for the given person exactly as their prepare + content
 * upload would, and return the row the validator queue will advance.
 */
export async function uploadCapsuleBundleForOwner(
  env: Bindings,
  input: { ownerUserId: string; bytes: Uint8Array },
): Promise<UploadedBundle> {
  const bytes = input.bytes;
  if (bytes.byteLength === 0) throw new Error("Bundle input is empty.");
  if (bytes.byteLength > MAX_WORKER_CAPSULE_UPLOAD_BYTES)
    throw new Error(
      "Bundle input must be " +
        MAX_WORKER_CAPSULE_UPLOAD_BYTES / (1024 * 1024) +
        " MiB or smaller.",
    );
  const envelope = readCapsuleBundleEnvelope(
    bytes.subarray(0, CAPSULE_BUNDLE_ENVELOPE_PREFIX_BYTES),
  );
  if (!envelope.ok) throw new Error(HEADER_REFUSALS[envelope.code]);
  const buffer = bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength,
  ) as ArrayBuffer;
  const transportDigest = await sha256Ref(buffer);
  const db = createDb(env.DB);
  // A content address stored for one person is one bundle: re-uploading the
  // same bytes answers the existing row. Only an upload that never completed
  // has anything left to do.
  const [existing] = await db
    .select()
    .from(capsuleBundles)
    .where(
      and(
        eq(capsuleBundles.ownerUserId, input.ownerUserId),
        eq(capsuleBundles.transportDigest, transportDigest),
      ),
    )
    .limit(1);
  if (existing) {
    if (existing.validationStatus === "uploading") {
      await storeCapsuleBundleContent(env, existing, buffer);
      const [queued] = await db
        .select()
        .from(capsuleBundles)
        .where(eq(capsuleBundles.id, existing.id))
        .limit(1);
      return summarize(queued ?? existing);
    }
    return summarize(existing);
  }
  const created = await createCapsuleBundleUpload(env, {
    ownerUserId: input.ownerUserId,
    transportDigest,
    sizeBytes: bytes.byteLength,
    formatVersion: envelope.envelope.format_version,
    profile: envelope.envelope.profile,
  });
  await storeCapsuleBundleContent(env, created, buffer);
  const [stored] = await db
    .select()
    .from(capsuleBundles)
    .where(eq(capsuleBundles.id, created.id))
    .limit(1);
  return summarize(stored ?? created);
}

/** The row `show-bundle BUNDLE_ID` reports, including the owner's address. */
export async function readCapsuleBundleForOperator(
  env: Bindings,
  bundleId: string,
): Promise<OperatorBundle> {
  const row = await env.DB.prepare(
    `SELECT b.id, b.validation_status, b.rejection_code,
            b.derivation_refs_json, u.email
       FROM capsule_bundles b
       LEFT JOIN user u ON u.id = b.owner_user_id
      WHERE b.id = ?1`,
  )
    .bind(bundleId)
    .first<{
      id: string;
      validation_status: string;
      rejection_code: string | null;
      derivation_refs_json: string | null;
      email: string | null;
    }>();
  if (!row) throw new Error("No bundle " + bundleId);
  return {
    bundle_id: row.id,
    owner_email: row.email,
    validation_status: row.validation_status,
    rejection_code: row.rejection_code,
    derivation_refs: derivationRefs(row.derivation_refs_json),
  };
}
