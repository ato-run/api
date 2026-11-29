/**
 * Continuous patching acceptance gate (#1573).
 *
 * A patch keeps Identity K fixed and proposes a new realization path D for the
 * SAME K. This module is the *acceptance* gate that runs BEFORE any state is
 * touched: it never rewrites K, never re-captures the Contract, and never
 * performs the switch. The switch itself is #1572's atomic adoption
 * (`adoptDerivation` + CAS guard + quiescence proof), which this gate only
 * authorizes.
 *
 * The gate is ordered and fail-closed:
 *
 *   1. SameK        the candidate receipt's `contract_ref` equals the frozen K
 *   2. Selection    the receipt names the explicitly selected candidate D
 *   3. Receipt      the shared observation rule accepts the observations and
 *                   `fully_satisfied` agrees with what was observed
 *   4. EffectPolicy the patch's side effects were accepted (never inferred)
 *   5. SCE          state-bound applications must prove state continuity
 *
 * Every failing rule is reported, not just the first: a candidate that both
 * breaks SameK and omits an SCE says both, so a reviewer does not have to run
 * the gate again to learn the second fact.
 */
import {
  receiptObservationProblem,
  type ContractVerificationObservationLike,
} from "../contract_verification_receipt";
import {
  validateMemosStateContinuityEvidence,
  type StateContinuityExpectation,
} from "./state_continuity";

export const PATCH_ADOPTION_SCHEMA = "ato.patch-adoption/1" as const;

export type PatchRejectionCode =
  | "same_k_mismatch"
  | "candidate_not_selected"
  | "receipt_rejected"
  | "receipt_inconsistent"
  | "effect_policy_rejected"
  | "effect_policy_missing"
  | "sce_missing"
  | "sce_invalid";

/** The frozen identity and the two realization paths of one patch. */
export interface PatchCandidate {
  applicationId: string;
  releaseId: string;
  /** The D the Instance runs today. Kept on rejection. */
  currentDerivationRef: string;
  /** The D this patch proposes. Explicitly selected, never inferred. */
  candidateDerivationRef: string;
  /** Identity K that the candidate must preserve. */
  frozenContractRef: string;
}

/** The Rust verifier's receipt, as routed by TypeScript (never re-derived). */
export interface PatchVerificationReceipt {
  contract_ref: string;
  derivation_ref: string;
  attempt_id: string;
  fully_satisfied: boolean;
  observations: ContractVerificationObservationLike[];
}

export interface PatchAdoptionInput {
  candidate: PatchCandidate;
  receipt: PatchVerificationReceipt;
  /** `null` means the policy was never evaluated; it is not an acceptance. */
  effectPolicyDecision: "accepted" | "rejected" | null;
  /** True when the Application persists state across Runs. */
  stateBound: boolean;
  /**
   * Required exactly when `stateBound` is true. An artifact without evidence
   * is still submitted to the validator so it fails as `sce_invalid` rather
   * than being silently dropped.
   */
  sce?: { evidence?: unknown; expectation: StateContinuityExpectation };
}

export interface PatchAdoptionDecision {
  schema: typeof PATCH_ADOPTION_SCHEMA;
  allowed: boolean;
  /** The first failing rule in evaluation order, or null when allowed. */
  code: PatchRejectionCode | null;
  /** Every failing rule, in evaluation order. Empty exactly when allowed. */
  reasons: PatchRejectionCode[];
}

export function evaluatePatchAdoption(
  input: PatchAdoptionInput,
): PatchAdoptionDecision {
  const reasons: PatchRejectionCode[] = [];
  const { candidate, receipt } = input;

  // 1. SameK. A patch that changes K is not a patch; it leaves this pipeline.
  if (
    candidate.frozenContractRef.length === 0 ||
    receipt.contract_ref !== candidate.frozenContractRef
  ) {
    reasons.push("same_k_mismatch");
  }

  // 2. The candidate D is explicitly selected and recorded in the receipt.
  if (
    candidate.candidateDerivationRef.length === 0 ||
    receipt.derivation_ref !== candidate.candidateDerivationRef ||
    receipt.attempt_id.length === 0
  ) {
    reasons.push("candidate_not_selected");
  }

  // 3. Receipt acceptance uses the ONE shared observation rule.
  if (receiptObservationProblem(receipt.observations) !== null) {
    reasons.push("receipt_rejected");
  } else if (receipt.fully_satisfied !== true) {
    reasons.push("receipt_inconsistent");
  }

  // 4. Side effects are accepted explicitly; absence is not acceptance.
  if (input.effectPolicyDecision === null) {
    reasons.push("effect_policy_missing");
  } else if (input.effectPolicyDecision !== "accepted") {
    reasons.push("effect_policy_rejected");
  }

  // 5. State continuity is required for state-bound applications only.
  if (input.stateBound) {
    if (!input.sce) {
      reasons.push("sce_missing");
    } else if (
      !validateMemosStateContinuityEvidence(input.sce.evidence, input.sce.expectation)
        .valid
    ) {
      reasons.push("sce_invalid");
    }
  }

  return {
    schema: PATCH_ADOPTION_SCHEMA,
    allowed: reasons.length === 0,
    code: reasons[0] ?? null,
    reasons,
  };
}
