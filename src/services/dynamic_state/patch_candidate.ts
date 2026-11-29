/**
 * Candidate generation policy for continuous patching (#1573).
 *
 * A candidate is a realization path D for the SAME Identity K. Generation may
 * come from the existing build pipeline, a dependency bump, a base-image digest
 * update or an AI-assisted patch, but the generator NEVER writes K: the only K
 * in a candidate is the frozen one it must preserve. If a patch needs a new
 * mandatory contract condition, it is a new K and leaves this pipeline.
 *
 * Candidates are immutable artifacts: a failed candidate is retained as
 * evidence and never edited in place. This module therefore only creates
 * candidates; there is deliberately no update/repair entry point.
 */
import { z } from "zod";

export const PATCH_CANDIDATE_SCHEMA = "ato.patch-candidate/1" as const;

/** Where a candidate D came from. Closed set: unknown sources fail closed. */
export const PATCH_CANDIDATE_SOURCES = [
  "build",
  "dependency-bump",
  "base-image-digest",
  "ai-assisted-patch",
] as const;

export type PatchCandidateSource = (typeof PATCH_CANDIDATE_SOURCES)[number];

const sha256Ref = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const boundedToken = z
  .string()
  .min(1)
  .max(128)
  .refine((value) => !/[\s\x00-\x1f\x7f]/.test(value), "must be a single token");

/**
 * Strict: a field the schema does not name (notably a rewritten `contract_ref`)
 * is a rejected candidate, not an extra.
 */
export const patchCandidateSchema = z.strictObject({
  schema: z.literal(PATCH_CANDIDATE_SCHEMA),
  application_id: boundedToken,
  release_id: boundedToken,
  /** Identity K. The candidate cannot change it; this is the frozen value. */
  frozen_contract_ref: sha256Ref,
  current_derivation_ref: sha256Ref,
  candidate_derivation_ref: sha256Ref,
  source: z.enum(PATCH_CANDIDATE_SOURCES),
  /** Free-form, bounded provenance (advisory id, base image digest, ...). */
  source_detail: z.string().min(1).max(512).optional(),
  attempt: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
  proposed_at: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/)
    .refine((value) => Number.isFinite(Date.parse(value)), "invalid RFC3339 timestamp"),
  /** Candidates are evidence; this is always true and never toggled back. */
  immutable: z.literal(true),
});

export type PatchCandidate = z.infer<typeof patchCandidateSchema>;

export interface CreatePatchCandidateInput {
  applicationId: string;
  releaseId: string;
  frozenContractRef: string;
  currentDerivationRef: string;
  candidateDerivationRef: string;
  source: PatchCandidateSource;
  sourceDetail?: string;
  attempt: number;
  now?: Date;
}

export type PatchCandidateRejectionCode =
  | "schema_invalid"
  | "unknown_source"
  | "candidate_equals_current"
  | "frozen_k_missing";

export interface PatchCandidateCreation {
  ok: boolean;
  candidate?: PatchCandidate;
  code: PatchCandidateRejectionCode | null;
  detail?: string;
}

/**
 * Create (never mutate) one candidate. Fail-closed: an unknown source, a
 * candidate D identical to the current D, or a missing frozen K produces no
 * candidate at all.
 */
export function createPatchCandidate(
  input: CreatePatchCandidateInput,
): PatchCandidateCreation {
  if (!PATCH_CANDIDATE_SOURCES.includes(input.source)) {
    return { ok: false, code: "unknown_source", detail: String(input.source) };
  }
  if (input.frozenContractRef.length === 0) {
    return { ok: false, code: "frozen_k_missing" };
  }
  if (input.candidateDerivationRef === input.currentDerivationRef) {
    return { ok: false, code: "candidate_equals_current" };
  }
  const parsed = patchCandidateSchema.safeParse({
    schema: PATCH_CANDIDATE_SCHEMA,
    application_id: input.applicationId,
    release_id: input.releaseId,
    frozen_contract_ref: input.frozenContractRef,
    current_derivation_ref: input.currentDerivationRef,
    candidate_derivation_ref: input.candidateDerivationRef,
    source: input.source,
    source_detail: input.sourceDetail,
    attempt: input.attempt,
    proposed_at: (input.now ?? new Date()).toISOString(),
    immutable: true,
  });
  if (!parsed.success) {
    return {
      ok: false,
      code: "schema_invalid",
      detail: parsed.error.issues
        .slice(0, 5)
        .map((issue) => `${issue.path.join(".") || "<root>"}: ${issue.message}`)
        .join("; "),
    };
  }
  return { ok: true, candidate: parsed.data, code: null };
}
