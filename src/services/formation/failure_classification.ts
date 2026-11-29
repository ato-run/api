/** Classification of persisted, typed failures. Never parse raw logs/messages:
 * they may contain credentials and are not a stable machine interface.
 * Retryability is advisory; it never resets attempts, budgets or a search.
 */
export type FormationFailureCategory =
  | "build_failure"
  | "missing_dependency"
  | "unsupported_runtime"
  | "resource_insufficient"
  | "missing_secret"
  | "gpu_unavailable"
  | "surface_failure"
  | "contract_mismatch"
  | "unclassified";

export interface FormationFailureClassification {
  category: FormationFailureCategory;
  retryable: boolean;
  retry_reason: string;
  budget: FormationFailureBudget | null;
}

/** A view of the existing Coordinator budget, never a new allowance. */
export interface FormationFailureBudget {
  deadline_at: string;
  attempts: { max: number; used: number; reserved: number; remaining: number };
}
export interface FormationFailureContext {
  budget?: FormationFailureBudget | null;
  /** Computed by the existing ticket admission/UNKNOWN/settlement authority. */
  retry_block?:
    | "budget_unavailable"
    | "budget_exhausted"
    | "deadline_exceeded"
    | "effect_unknown"
    | "search_settled"
    | null;
}

const CODES: Readonly<Record<string, FormationFailureCategory>> = {
  build_failed: "build_failure",
  build_step_failed: "build_failure",
  dependency_missing: "missing_dependency",
  dependency_unavailable: "missing_dependency",
  model_set_unavailable: "missing_dependency",
  requirement_missing: "missing_dependency",
  runtime_unavailable: "unsupported_runtime",
  unsupported_runtime: "unsupported_runtime",
  platform_mismatch: "unsupported_runtime",
  platform_unsupported: "unsupported_runtime",
  compatible_runtime_unavailable: "unsupported_runtime",
  unsupported_capability: "unsupported_runtime",
  intent_unsupported_python: "unsupported_runtime",
  intent_unsupported_node: "unsupported_runtime",
  resource_insufficient: "resource_insufficient",
  capacity_exhausted: "resource_insufficient",
  formation_claim_budget_exhausted: "resource_insufficient",
  formation_claim_deadline_exceeded: "resource_insufficient",
  workspace_capacity_exceeded: "resource_insufficient",
  network_transfer_budget_exceeded: "resource_insufficient",
  round_deadline_exceeded: "resource_insufficient",
  missing_secret: "missing_secret",
  service_credential_missing: "missing_secret",
  variable_missing: "missing_secret",
  variable_selection_required: "missing_secret",
  gpu_unavailable: "gpu_unavailable",
  runpod_no_capacity: "gpu_unavailable",
  runpod_no_offer_under_price_ceiling: "gpu_unavailable",
  vast_no_offer_under_price_ceiling: "gpu_unavailable",
  vast_offers_unavailable: "gpu_unavailable",
  surface_failed: "surface_failure",
  surface_unavailable: "surface_failure",
  startup_timeout: "surface_failure",
  startup_failed: "surface_failure",
  startup_process_exited: "surface_failure",
  verification_failed: "contract_mismatch",
  verifier_unavailable: "unsupported_runtime",
  verifier_containment_unavailable: "unsupported_runtime",
  contract_unsatisfied: "contract_mismatch",
  http_status_mismatch: "contract_mismatch",
  http_body_mismatch: "contract_mismatch",
  browser_contract_failed: "contract_mismatch",
  browser_contract_inconclusive: "contract_mismatch",
  observation_undecided: "contract_mismatch",
  source_runtime_http_status_rejected: "contract_mismatch",
  source_runtime_http_operation_failed: "contract_mismatch",
};

/** Unknown codes/stages stay unknown, non-retryable. A future code must never
 * accidentally grant retries by matching a substring such as "timeout".
 */
export function classifyFormationFailure(
  code: string | null,
  stage: string | null,
  context: FormationFailureContext = {},
): FormationFailureClassification {
  const known =
    code !== null && Object.hasOwn(CODES, code) ? CODES[code] : null;
  const category =
    known ?? (stage === "build" ? "build_failure" : "unclassified");
  const budget = context.budget ?? null;
  // A capacity hint without a recorded, still usable search budget grants no
  // retry. A legacy claim fence is not a Search retry allowance.
  const retry_reason =
    code === "formation_claim_budget_exhausted"
      ? "budget_exhausted"
      : code === "formation_claim_deadline_exceeded"
        ? "deadline_exceeded"
        : code === "formation_claim_budget_unavailable"
          ? "budget_unavailable"
          : category !== "gpu_unavailable"
            ? category === "unclassified"
              ? "unclassified"
              : "configuration_change_required"
            : !budget
              ? "budget_unavailable"
              : context.retry_block === null
                ? "transient_capacity_with_budget"
                : (context.retry_block ?? "budget_unavailable");
  return {
    category,
    retryable: retry_reason === "transient_capacity_with_budget",
    retry_reason,
    budget,
  };
}

/** Preserve the original failure/receipt bytes; classification is adjacent
 * response metadata, never persisted back into the reported evidence. */
export function projectFormationFailure(
  failure: unknown,
  context: FormationFailureContext = {},
): FormationFailureClassification | null {
  if (!failure || typeof failure !== "object" || Array.isArray(failure))
    return null;
  const item = failure as Record<string, unknown>;
  return classifyFormationFailure(
    typeof item.code === "string" ? item.code : null,
    typeof item.stage === "string" ? item.stage : null,
    context,
  );
}

export function projectFormationAttemptFailure(
  attempt: unknown,
  context: FormationFailureContext,
): unknown {
  if (!attempt || typeof attempt !== "object" || Array.isArray(attempt))
    return attempt;
  const value = attempt as Record<string, unknown>;
  const classification = projectFormationFailure(value.failure, context);
  // Opaque Runtime evidence may not impersonate server-owned metadata.
  return classification || Object.hasOwn(value, "failure_classification")
    ? { ...value, failure_classification: classification }
    : attempt;
}
