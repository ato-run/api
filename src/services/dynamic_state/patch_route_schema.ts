/**
 * Wire schema for the #1573 patch-verification request.
 *
 * The route that records a candidate and its acceptance verdict needs one
 * strict, bounded shape: unknown fields are rejected (a caller cannot smuggle a
 * rewritten K), references are lowercase sha256, and the verdict inputs are
 * exactly the ones the gate consumes. This module is pure and lives next to the
 * gate so the route cannot invent a second shape.
 */
import { z } from "zod";
import { PATCH_CANDIDATE_SOURCES } from "./patch_candidate";

const sha256Ref = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const boundedToken = z
  .string()
  .min(1)
  .max(128)
  .refine((value) => !/[\s\x00-\x1f\x7f]/.test(value), "must be a single token");

const observationSchema = z.strictObject({
  id: boundedToken,
  outcome: z.enum(["satisfied", "deferred", "failed"]),
  evidence: z.record(z.string(), z.unknown()).optional(),
});

const receiptSchema = z.strictObject({
  contract_ref: sha256Ref,
  derivation_ref: sha256Ref,
  attempt_id: boundedToken,
  fully_satisfied: z.boolean(),
  observations: z.array(observationSchema).min(1).max(64),
});

const sceSchema = z.strictObject({
  evidence: z.unknown(),
  expectation: z.strictObject({
    instanceId: boundedToken,
    stateSlotId: boundedToken,
    stateGeneration: z.number().int().min(0),
    receiptRef: sha256Ref,
  }),
});

export const patchVerificationRequestSchema = z.strictObject({
  candidate: z.strictObject({
    application_id: boundedToken,
    release_id: boundedToken,
    current_derivation_ref: sha256Ref,
    candidate_derivation_ref: sha256Ref,
    frozen_contract_ref: sha256Ref,
    source: z.enum(PATCH_CANDIDATE_SOURCES),
    source_detail: z.string().min(1).max(512).optional(),
    attempt: z.number().int().min(1),
  }),
  receipt: receiptSchema,
  effect_policy_decision: z.enum(["accepted", "rejected"]).nullable(),
  state_bound: z.boolean(),
  sce: sceSchema.optional(),
});

export type PatchVerificationRequest = z.infer<
  typeof patchVerificationRequestSchema
>;

export interface PatchVerificationRequestParse {
  ok: boolean;
  value?: PatchVerificationRequest;
  detail?: string;
}

/** Strict parse: unknown fields, malformed refs and out-of-range values fail closed. */
export function parsePatchVerificationRequest(
  input: unknown,
): PatchVerificationRequestParse {
  const parsed = patchVerificationRequestSchema.safeParse(input);
  if (!parsed.success) {
    return {
      ok: false,
      detail: parsed.error.issues
        .slice(0, 5)
        .map((issue) => `${issue.path.join(".") || "<root>"}: ${issue.message}`)
        .join("; "),
    };
  }
  return { ok: true, value: parsed.data };
}
