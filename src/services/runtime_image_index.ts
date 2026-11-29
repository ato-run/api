/**
 * Runtime image index (PR5) — ONE pure builder, used by the two places that
 * already hold a validated verification receipt.
 *
 * What this module is: a projection. A receipt that some other authority
 * (Formation `acceptResult`, or the hosted-Run runtime-verification ack) already
 * validated is read for the execution images it names, and turned into rows.
 *
 * What this module is NOT:
 *   - a K evaluator. It never compares observations to a Contract D, and it
 *     never changes `fully_satisfied`: that boolean is handed in from the
 *     decision the caller already made.
 *   - an image scanner. SBOM / scan / provenance are always written as
 *     `unknown` / `not_run` / `unknown` in this PR. Absence is not green.
 *   - an authority on image syntax. Digest extraction follows the existing
 *     immutable-image rule (`repo@sha256:<64 hex>` → `sha256:<64 hex>`), and a
 *     reference that is not immutable is skipped rather than guessed at.
 */
import { ulid } from "ulid";

import { createDb } from "../db";
import { runtimeImageIndex } from "../db/schema";
import { canonicalJson } from "./execution_contract_v1";
import { sha256Ref } from "./capsule_bundle";
import { isContentAddressedDigest } from "./runtime_launch/spec_v1";

/** The only receipt schema either call site can hold. */
export const RUNTIME_IMAGE_RECEIPT_SCHEMA =
  "ato.contract-verification-receipt/1";

export type RuntimeImageOriginKind =
  | "formation_acceptance"
  | "hosted_run_verification";

/**
 * Everything the index records about WHERE the observation came from.
 *
 * These values are taken from the storing row (or the existing verified
 * decision), never re-derived from the receipt. Missing optional identities are
 * written as NULL rather than inferred.
 */
export type RuntimeImageOrigin = {
  originKind: RuntimeImageOriginKind;
  /** `formation_results.id` | `portable_application_imports.id`. */
  originId: string;
  attemptId: string;
  contractRef: string;
  derivationRef: string;
  /** The caller's existing "this receipt is satisfied" decision. */
  fullySatisfied: boolean;
  observedAt: string;
  jobId?: string | null;
  runId?: string | null;
  leaseId?: string | null;
  computeId?: string | null;
  computeSchemaId?: string | null;
  capsuleRevisionId?: string | null;
};

export type RuntimeImageIndexInsert = typeof runtimeImageIndex.$inferInsert;

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function utf8Buffer(text: string): ArrayBuffer {
  const bytes = new TextEncoder().encode(text);
  return bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength,
  ) as ArrayBuffer;
}

/**
 * `repo@sha256:<64 hex>` → `{ imageDigest: "sha256:<64 hex>", imageReference }`.
 *
 * Same rule as the immutable-OCI validation: the digest is the part after the
 * LAST `@`; anything that is not a content address is refused (returns null)
 * instead of being stored as if it were one.
 */
export function normalizeObservedImageReference(
  reference: string,
): { imageDigest: string; imageReference: string | null } | null {
  const at = reference.lastIndexOf("@");
  const digest = at > 0 ? reference.slice(at + 1) : reference;
  if (!isContentAddressedDigest(digest)) return null;
  return { imageDigest: digest, imageReference: at > 0 ? reference : null };
}

/**
 * Build the index rows a validated receipt implies (0..n).
 *
 * Returns `[]` when there is nothing honest to write: no execution block, no
 * execution image, no service images, or no immutable digest on any of them.
 * That is the normal outcome for every Formation result today.
 */
export async function runtimeImageRowsFromReceipt(input: {
  /** The receipt exactly as stored by the caller. Not re-validated here. */
  receipt: unknown;
  origin: RuntimeImageOrigin;
}): Promise<RuntimeImageIndexInsert[]> {
  const receipt = asRecord(input.receipt);
  const origin = input.origin;
  if (!receipt || receipt.schema !== RUNTIME_IMAGE_RECEIPT_SCHEMA) return [];
  // Required origin identity. Refuse to write a row that cannot say where it
  // came from rather than filling the gap with a guess.
  if (
    !origin.originId ||
    !origin.attemptId ||
    !origin.contractRef ||
    !origin.derivationRef ||
    !origin.observedAt
  ) {
    return [];
  }
  const execution = asRecord(receipt.execution);
  if (!execution) return [];
  const realization =
    typeof execution.realization === "string" ? execution.realization : "";
  if (!realization) return [];
  const platform =
    typeof execution.platform === "string" ? execution.platform : null;

  // The single image (oci) and the service images (oci_service_group) are the
  // only image evidence a receipt carries. Anything else is not an image.
  const observed: { image: string; serviceName: string }[] = [];
  if (typeof execution.image === "string" && execution.image) {
    observed.push({ image: execution.image, serviceName: "" });
  }
  if (Array.isArray(execution.services)) {
    for (const entry of execution.services) {
      const service = asRecord(entry);
      if (!service || typeof service.image !== "string" || !service.image)
        continue;
      observed.push({
        image: service.image,
        serviceName: typeof service.name === "string" ? service.name : "",
      });
    }
  }
  if (observed.length === 0) return [];

  // The receipt is stored verbatim and digested over its canonical form, so the
  // same validated receipt always maps to the same digest.
  const receiptJson = canonicalJson(receipt);
  const receiptDigest = await sha256Ref(utf8Buffer(receiptJson));

  const rows: RuntimeImageIndexInsert[] = [];
  const seen = new Set<string>();
  for (const entry of observed) {
    const normalized = normalizeObservedImageReference(entry.image);
    if (!normalized) continue;
    // Within one receipt, the same (image, service) is one observation.
    const identity = `${normalized.imageDigest}\u0000${entry.serviceName}`;
    if (seen.has(identity)) continue;
    seen.add(identity);
    rows.push({
      id: `rimg_${ulid()}`,
      imageDigest: normalized.imageDigest,
      imageReference: normalized.imageReference,
      serviceName: entry.serviceName,
      derivationRef: origin.derivationRef,
      contractRef: origin.contractRef,
      realization,
      platform,
      fullySatisfied: origin.fullySatisfied,
      receiptSchema: RUNTIME_IMAGE_RECEIPT_SCHEMA,
      receiptDigest,
      receiptJson,
      originKind: origin.originKind,
      originId: origin.originId,
      attemptId: origin.attemptId,
      jobId: origin.jobId ?? null,
      runId: origin.runId ?? null,
      leaseId: origin.leaseId ?? null,
      computeId: origin.computeId ?? null,
      computeSchemaId: origin.computeSchemaId ?? null,
      capsuleRevisionId: origin.capsuleRevisionId ?? null,
      // Explicitly NOT green: this PR does not produce SBOM/scan/provenance.
      sbomStatus: "unknown",
      scanStatus: "not_run",
      provenanceStatus: "unknown",
      observedAt: origin.observedAt,
    });
  }
  return rows;
}

/**
 * The same insert, as a D1 statement, for callers whose ack runs in a raw
 * `DB.batch` rather than a Drizzle batch. `ON CONFLICT DO NOTHING` keeps a
 * retried write idempotent on the table's unique identity.
 */
export function runtimeImageInsertStatement(
  d1: D1Database,
  rows: RuntimeImageIndexInsert[],
): D1PreparedStatement | null {
  if (rows.length === 0) return null;
  const query = createDb(d1)
    .insert(runtimeImageIndex)
    .values(rows)
    .onConflictDoNothing()
    .toSQL();
  return d1.prepare(query.sql).bind(...query.params);
}
