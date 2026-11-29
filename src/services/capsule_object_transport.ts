import { ulid } from "ulid";
import { z } from "zod";

import { canonicalJson } from "./execution_contract_v1";
import { blake3DigestLabel } from "./hash";
import { sha256Ref } from "./capsule_bundle";

export const MAX_CAPSULE_OBJECTS = 10_000;
export const MAX_CAPSULE_OBJECT_BYTES = 64 * 1024 * 1024;
export const MAX_CAPSULE_GRAPH_BYTES = 16 * 1024 * 1024 * 1024;
export const CAPSULE_OBJECT_UPLOAD_TTL_MS = 60 * 60 * 1000;
export const CAPSULE_OBJECT_CLAIM_TTL_MS = 15 * 60 * 1000;

export const contentRefSchema = z.string().regex(/^blake3:[0-9a-f]{64}$/);

const objectKindSchema = z.enum([
  "computation",
  "materialization",
  "record_frontier",
  "segment",
  "artifact",
  "payload",
  "metadata",
]);

export const capsuleObjectDescriptorSchema = z
  .object({
    content_ref: contentRefSchema,
    size_bytes: z.number().int().min(1).max(MAX_CAPSULE_OBJECT_BYTES),
    kind: objectKindSchema,
    references: z.array(contentRefSchema).max(4096),
  })
  .strict();

const materializationSchema = z
  .object({
    id: z.string().min(1).max(160),
    descriptor_ref: contentRefSchema,
    restore_capability: z.enum(["supported", "verify_only"]),
  })
  .strict();

const exportedPortSchema = z
  .object({
    port_id: z.string().min(1).max(160),
    protocol: z.string().min(1).max(160),
    role: z.string().min(1).max(80),
  })
  .strict();

const requiredBindingSchema = z
  .object({
    id: z.string().min(1).max(160),
    schema: z.string().min(1).max(320),
  })
  .strict();

export const capsuleObjectGraphIndexSchema = z
  .object({
    version: z.literal(1),
    root_computation_ref: contentRefSchema,
    objects: z
      .array(capsuleObjectDescriptorSchema)
      .min(1)
      .max(MAX_CAPSULE_OBJECTS),
    materializations: z.array(materializationSchema).max(32),
    exported_ports: z.array(exportedPortSchema).max(128),
    required_bindings: z.array(requiredBindingSchema).max(64),
    visibility_policy: z.enum(["private", "public"]),
  })
  .strict();

export const prepareCapsuleObjectGraphSchema = z
  .object({
    idempotency_key: z.string().min(16).max(160),
    index_digest: contentRefSchema,
    index: capsuleObjectGraphIndexSchema,
  })
  .strict();

export const capsuleObjectValidationClaimSchema = z
  .object({ agent_id: z.string().min(1).max(120) })
  .strict();

export const capsuleObjectValidationReportSchema = z
  .object({
    format_version: z.literal(2),
    bundle_index_digest: contentRefSchema,
    root_computation_ref: contentRefSchema,
    materializations: z.array(materializationSchema).max(32),
    exported_ports: z.array(exportedPortSchema).max(128),
    required_bindings: z.array(requiredBindingSchema).max(64),
    workspace_file_count: z.number().int().min(0).max(1_000_000),
    object_count: z.number().int().min(1).max(MAX_CAPSULE_OBJECTS),
    decoded_size: z.number().int().min(1).max(MAX_CAPSULE_GRAPH_BYTES),
    validation: z.object({ status: z.literal("valid") }).strict(),
  })
  .strict();

export const capsuleObjectValidationAckSchema = z.discriminatedUnion("status", [
  z
    .object({
      status: z.literal("verified"),
      report: capsuleObjectValidationReportSchema,
    })
    .strict(),
  z
    .object({
      status: z.literal("rejected"),
      rejection_code: z.enum([
        "malformed_bundle",
        "hash_mismatch",
        "unreachable_objects",
        "excessive_object_count",
        "excessive_decoded_size",
        "invalid_materialization",
        "root_mismatch",
        "unsupported_version",
        "path_injection",
        "signature_failure",
        "validator_failed",
      ]),
    })
    .strict(),
]);

export type CapsuleObjectGraphIndex = z.infer<
  typeof capsuleObjectGraphIndexSchema
>;
export type CapsuleObjectValidationReport = z.infer<
  typeof capsuleObjectValidationReportSchema
>;

export type ValidatedGraph = {
  canonicalIndex: string;
  indexBytes: Uint8Array;
  indexDigest: string;
  indexSha256: string;
  logicalBytes: number;
};

export async function validateObjectGraph(
  index: CapsuleObjectGraphIndex,
  claimedIndexDigest: string,
): Promise<ValidatedGraph> {
  const byRef = new Map<string, (typeof index.objects)[number]>();
  let logicalBytes = 0;
  for (const descriptor of index.objects) {
    if (byRef.has(descriptor.content_ref)) {
      throw new ObjectGraphError("duplicate_descriptor");
    }
    const references = new Set(descriptor.references);
    if (references.size !== descriptor.references.length) {
      throw new ObjectGraphError("duplicate_reference");
    }
    byRef.set(descriptor.content_ref, descriptor);
    logicalBytes += descriptor.size_bytes;
    if (
      !Number.isSafeInteger(logicalBytes) ||
      logicalBytes > MAX_CAPSULE_GRAPH_BYTES
    ) {
      throw new ObjectGraphError("decoded_closure_too_large");
    }
  }

  const root = byRef.get(index.root_computation_ref);
  if (!root || root.kind !== "computation") {
    throw new ObjectGraphError("invalid_root");
  }
  for (const materialization of index.materializations) {
    const descriptor = byRef.get(materialization.descriptor_ref);
    if (!descriptor || descriptor.kind !== "materialization") {
      throw new ObjectGraphError("invalid_materialization");
    }
  }
  for (const descriptor of index.objects) {
    for (const reference of descriptor.references) {
      if (!byRef.has(reference)) throw new ObjectGraphError("missing_object");
    }
  }

  const reachable = new Set<string>();
  const pending = [index.root_computation_ref];
  while (pending.length > 0) {
    const current = pending.pop()!;
    if (reachable.has(current)) continue;
    reachable.add(current);
    for (const reference of byRef.get(current)?.references ?? []) {
      pending.push(reference);
    }
  }
  if (reachable.size !== byRef.size) {
    throw new ObjectGraphError("unreachable_object");
  }

  const canonicalIndex = canonicalJson(index);
  const indexBytes = new TextEncoder().encode(canonicalIndex);
  const indexDigest = blake3DigestLabel(indexBytes);
  if (indexDigest !== claimedIndexDigest) {
    throw new ObjectGraphError("index_digest_mismatch");
  }
  return {
    canonicalIndex,
    indexBytes,
    indexDigest,
    indexSha256: await sha256Ref(indexBytes.buffer as ArrayBuffer),
    logicalBytes,
  };
}

export class ObjectGraphError extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

export async function tenantScope(userId: string): Promise<string> {
  const bytes = new TextEncoder().encode(
    `ato.capsule-object-tenant/v1\0${userId}`,
  );
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}

export function objectStorageKey(scope: string, contentRef: string): string {
  const digest = contentRef.slice("blake3:".length);
  return `capsule-objects/tenant/${scope}/blake3/${digest}`;
}

export function objectUploadStorageKey(
  graphId: string,
  contentRef: string,
): string {
  const digest = contentRef.slice("blake3:".length);
  return `capsule-objects/quarantine/${graphId}/blake3/${digest}`;
}

export function indexStorageKey(graphId: string, digest: string): string {
  return `capsule-indexes/${graphId}/${digest.slice("blake3:".length)}.json`;
}

export function mintCapsuleObjectGraphId(): string {
  return `cog_${ulid()}`;
}

export function mintCapsuleObjectValidationJobId(): string {
  return `cov_${ulid()}`;
}

export function summariesMatch(
  index: CapsuleObjectGraphIndex,
  report: CapsuleObjectValidationReport,
  indexDigest: string,
  logicalBytes: number,
): boolean {
  return (
    report.bundle_index_digest === indexDigest &&
    report.root_computation_ref === index.root_computation_ref &&
    report.object_count === index.objects.length &&
    report.decoded_size === logicalBytes &&
    canonicalJson(report.materializations) ===
      canonicalJson(index.materializations) &&
    canonicalJson(report.exported_ports) ===
      canonicalJson(index.exported_ports) &&
    canonicalJson(report.required_bindings) ===
      canonicalJson(index.required_bindings)
  );
}
