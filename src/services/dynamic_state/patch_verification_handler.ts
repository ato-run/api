/**
 * Request handling for the #1573 patch-verification route (pure part).
 *
 * The route handler owns auth, id generation and the D1 execution. Everything
 * that decides *what* is stored lives here so it can be tested without D1:
 *
 *   parse (strict wire schema) -> gate (ordered, fail-closed) -> record
 *   statements (idempotent) -> response
 *
 * A rejected verdict is still recorded: the failed candidate is evidence that
 * must be retained, and the old D/State is untouched because the route never
 * calls #1572's adoption for a non-allowed verdict.
 *
 * Record ids are DERIVED from the candidate identity (application + candidate
 * D + attempt), so "the same request twice" is the same candidate row and the
 * same verdict row. Minting fresh ids would make the second insert collide with
 * `patch_candidates_identity` instead of being a no-op.
 */
import { evaluatePatchAdoption, type PatchRejectionCode } from "./patch_adoption";
import type { PatchCandidate } from "./patch_candidate";
import { parsePatchVerificationRequest } from "./patch_route_schema";
import {
  buildPatchRecordStatements,
  patchRecordIds,
  type PatchRecordStatements,
} from "./patch_records";

export const PATCH_VERIFICATION_RESPONSE_SCHEMA =
  "ato.patch-verification-response/1" as const;

export interface PatchVerificationResponseBody {
  schema: typeof PATCH_VERIFICATION_RESPONSE_SCHEMA;
  ok: boolean;
  allowed: boolean;
  code: PatchRejectionCode | "invalid_request" | null;
  reasons: string[];
  detail?: string;
  /** Present exactly when the request parsed; the ids the record was built for. */
  candidate_id: string | null;
  verdict_id: string | null;
  /**
   * Set by the route when a verdict for this candidate was already stored: the
   * returned verdict is that stored evidence, not this request's opinion.
   */
  existing?: boolean;
}

export interface PatchVerificationHandling {
  status: 200 | 400;
  body: PatchVerificationResponseBody;
  /** Present exactly when the request parsed; the route executes these. */
  record?: PatchRecordStatements;
}

export async function handlePatchVerificationRequest(
  input: unknown,
): Promise<PatchVerificationHandling> {
  const parsed = parsePatchVerificationRequest(input);
  if (!parsed.ok || !parsed.value) {
    return {
      status: 400,
      body: {
        schema: PATCH_VERIFICATION_RESPONSE_SCHEMA,
        ok: false,
        allowed: false,
        code: "invalid_request",
        reasons: [],
        detail: parsed.detail,
        candidate_id: null,
        verdict_id: null,
      },
    };
  }
  const request = parsed.value;
  const decision = evaluatePatchAdoption({
    candidate: {
      applicationId: request.candidate.application_id,
      releaseId: request.candidate.release_id,
      currentDerivationRef: request.candidate.current_derivation_ref,
      candidateDerivationRef: request.candidate.candidate_derivation_ref,
      frozenContractRef: request.candidate.frozen_contract_ref,
    },
    receipt: request.receipt,
    effectPolicyDecision: request.effect_policy_decision,
    stateBound: request.state_bound,
    sce: request.sce,
  });

  const candidate: PatchCandidate = {
    schema: "ato.patch-candidate/1",
    application_id: request.candidate.application_id,
    release_id: request.candidate.release_id,
    frozen_contract_ref: request.candidate.frozen_contract_ref,
    current_derivation_ref: request.candidate.current_derivation_ref,
    candidate_derivation_ref: request.candidate.candidate_derivation_ref,
    source: request.candidate.source,
    source_detail: request.candidate.source_detail,
    attempt: request.candidate.attempt,
    proposed_at: new Date().toISOString(),
    immutable: true,
  };
  const ids = await patchRecordIds(candidate);

  return {
    status: 200,
    body: {
      schema: PATCH_VERIFICATION_RESPONSE_SCHEMA,
      ok: true,
      allowed: decision.allowed,
      code: decision.code,
      reasons: decision.reasons,
      candidate_id: ids.candidateId,
      verdict_id: ids.verdictId,
    },
    record: buildPatchRecordStatements({
      candidateId: ids.candidateId,
      candidate,
      verdictId: ids.verdictId,
      decision,
    }),
  };
}
