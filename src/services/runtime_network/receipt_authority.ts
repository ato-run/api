/** Rust owns Contract and receipt semantics. This adapter only bounds the ABI.
 * Each call owns an instance, so a trap cannot poison a subsequent request and
 * buffers cannot cross callers. Never translate an unavailable checker to PASS.
 */
import authorityModule from "./wasm/receipt_authority.wasm";
import type { AttemptResult, AttemptTicket, SatisfyRequest } from "./protocol";

export type ReceiptExpectation = Pick<
  SatisfyRequest,
  | "base_contract"
  | "base_contract_ref"
  | "contract_ref"
  | "browser_contract"
  | "authorized_derivations"
>;

export type AuthorityDecision =
  | { status: "accepted" }
  | { status: "rejected"; code: string; detail: string };
const MAX_INPUT_BYTES = 1024 * 1024;

function invoke(
  input: unknown,
  entry: "authority_evaluate" | "authority_search",
  module: WebAssembly.Module,
): unknown {
  const bytes = new TextEncoder().encode(JSON.stringify(input));
  if (bytes.length > MAX_INPUT_BYTES)
    throw new Error("authority_input_too_large");
  const exports = new WebAssembly.Instance(module, {}).exports as unknown as {
    authority_abi_version: () => number;
    authority_prepare: (length: number) => number;
    authority_evaluate: () => bigint;
    authority_search: () => bigint;
    memory: WebAssembly.Memory;
  };
  if (exports.authority_abi_version() !== 1) throw new Error("ABI mismatch");
  const pointer = exports.authority_prepare(bytes.length);
  if (!pointer) throw new Error("allocation refused");
  new Uint8Array(exports.memory.buffer, pointer, bytes.length).set(bytes);
  const packed = exports[entry]();
  const offset = Number(packed & 0xffffffffn);
  const length = Number(packed >> 32n);
  if (!offset || !length || length > MAX_INPUT_BYTES)
    throw new Error("invalid output");
  return JSON.parse(
    new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
      new Uint8Array(exports.memory.buffer, offset, length),
    ),
  );
}
const rejection = (detail: string): AuthorityDecision => ({
  status: "rejected",
  code:
    detail === "authority_input_too_large"
      ? detail
      : "receipt_authority_unavailable",
  detail,
});
export function runAuthority(
  input: unknown,
  module: WebAssembly.Module = authorityModule,
): AuthorityDecision {
  try {
    const value = invoke(
      input,
      "authority_evaluate",
      module,
    ) as AuthorityDecision;
    if (value?.status === "accepted" && Object.keys(value).length === 1)
      return value;
    if (
      value?.status === "rejected" &&
      typeof value.code === "string" &&
      typeof value.detail === "string"
    )
      return value;
    throw new Error("invalid decision");
  } catch (error) {
    return rejection(
      error instanceof Error ? error.message : "authority unavailable",
    );
  }
}
/** Exact Rust result DTO, not a TypeScript implementation of proposal semantics. */
export type ProposalCandidate = {
  derivation_ref: string;
  effects: string;
  requirements: { fact: string; one_of?: string[] }[];
  provisions: string[];
  materialization: {
    kind: "source";
    closure_ref: string;
    archive_digest: string;
  };
};
export type ProposalOutcome =
  | {
      status: "admitted";
      proposal_id: string;
      derivation_ref: string;
      capsule_toml: string;
      derivation: unknown;
      candidate: ProposalCandidate;
    }
  | {
      status: "rejected";
      code: string;
      inspection_refs?: { file_id: string; digest: string }[];
    }
  | { status: "unsupported" };
export type SearchAuthorityDecision =
  | { status: "provider_request_validated" }
  | { status: "provider_budgets_validated" }
  | { status: "provider_journal_validated"; snapshot: unknown }
  | { status: "provider_event_canonical"; canonical_event: string }
  | {
      status: "source_result_ready";
      source_result_ref: string;
      source_result_json: string;
    }
  | { status: "functional_observations_accepted" }
  | {
      status: "proposals_validated";
      outcomes: ProposalOutcome[];
      decline_reasons?: string[];
    }
  | {
      status: "generation_compiled";
      derivation_ref: string;
      capsule_toml: string;
      derivation: unknown;
    }
  | { status: "retained_registration_ready"; projection: unknown }
  | {
      status: "retained_verification_ready";
      projection: unknown;
      verification: unknown;
    }
  | { status: "exploration_submission_ready"; submission_json: string }
  | { status: "exploration_submission_selected"; submission: unknown | null }
  | { status: "frozen"; canonical_json: string }
  | {
      status: "search_decision";
      state_json: string;
      action: unknown;
      events: unknown[];
    }
  | {
      status: "decision_verdict";
      verdict: {
        seq: number;
        outcome: DecisionOutcome;
        chosen_id: string | null;
      };
    }
  | { status: "decision_refused"; code: string }
  | { status: "rejected"; code: string; detail: string };
export type DecisionOutcome =
  | "chosen"
  | "timeout"
  | "invalid"
  | "out_of_set"
  | "provider_error";
export function runSearchAuthority(input: unknown): SearchAuthorityDecision {
  try {
    const value = invoke(
      input,
      "authority_search",
      authorityModule,
    ) as SearchAuthorityDecision;
    if (
      value?.status === "source_result_ready" &&
      typeof value.source_result_ref === "string" &&
      typeof value.source_result_json === "string" &&
      value.source_result_json.length <= 16384
    )
      return value;
    if (
      (value?.status === "provider_budgets_validated" || value?.status === "provider_request_validated") &&
      Object.keys(value).length === 1
    ) return value;
    if (value?.status === "provider_journal_validated" && value.snapshot && typeof value.snapshot === "object" && Object.keys(value).length === 2)
      return value;
    if (value?.status === "provider_event_canonical" && typeof value.canonical_event === "string" && new TextEncoder().encode(value.canonical_event).length <= 16 * 1024 && Object.keys(value).length === 2)
      return value;
    if (
      value?.status === "functional_observations_accepted" &&
      Object.keys(value).length === 1
    )
      return value;
    if (
      value?.status === "proposals_validated" &&
      Array.isArray(value.outcomes) &&
      value.outcomes.length <= 4
    )
      return value;
    if (
      (value?.status === "retained_registration_ready" ||
        value?.status === "retained_verification_ready") &&
      value.projection &&
      typeof value.projection === "object"
    )
      return value;
    if (
      value?.status === "exploration_submission_ready" &&
      typeof value.submission_json === "string"
    )
      return value;
    if (
      value?.status === "exploration_submission_selected" &&
      (value.submission === null || typeof value.submission === "object")
    )
      return value;
    if (value?.status === "frozen" && typeof value.canonical_json === "string")
      return value;
    if (
      value?.status === "generation_compiled" &&
      typeof value.derivation_ref === "string" &&
      typeof value.capsule_toml === "string" &&
      value.derivation &&
      typeof value.derivation === "object"
    )
      return value;
    if (
      value?.status === "search_decision" &&
      typeof value.state_json === "string" &&
      value.action &&
      Array.isArray(value.events)
    )
      return value;
    if (
      value?.status === "decision_verdict" &&
      typeof value.verdict?.seq === "number" &&
      typeof value.verdict?.outcome === "string"
    )
      return value;
    if (value?.status === "decision_refused" && typeof value.code === "string")
      return value;
    if (
      value?.status === "rejected" &&
      typeof value.code === "string" &&
      typeof value.detail === "string"
    )
      return value;
    throw new Error("invalid search decision");
  } catch {
    return {
      status: "rejected",
      code: "search_authority_unavailable",
      detail: "bounded Rust search authority unavailable",
    };
  }
}

function frozen(request: ReceiptExpectation) {
  return {
    base_contract: request.base_contract,
    base_contract_ref: request.base_contract_ref,
    effective_contract_ref: request.contract_ref,
    browser_contract: request.browser_contract ?? null,
  };
}
export function validateFrozenContract(
  request: ReceiptExpectation,
): AuthorityDecision {
  return runAuthority({
    operation: "validate_contract",
    frozen: frozen(request),
  });
}

export function validateBuildRecord(
  request: ReceiptExpectation & { source?: { closure_ref: string } },
  ticket: AttemptTicket,
  recordRef: string,
  manifestJson: string,
): AuthorityDecision {
  if (!request.source || ticket.input.kind !== "source")
    return {
      status: "rejected",
      code: "build_record_source_required",
      detail: "only the current source attempt can publish build evidence",
    };
  return runAuthority({
    operation: "validate_build_record",
    frozen: frozen(request),
    capsule_toml: ticket.input.capsule_toml,
    source_closure_ref: request.source.closure_ref,
    derivation_ref: ticket.derivation_ref,
    attempt_id: ticket.attempt_id,
    record_ref: recordRef,
    manifest_json: manifestJson,
  });
}

export function acceptRouteReceipt(
  request: ReceiptExpectation,
  ticket: AttemptTicket,
  result: AttemptResult,
): AuthorityDecision {
  return runAuthority({
    operation: "accept_route",
    frozen: frozen(request),
    request_id: ticket.satisfy_id,
    authorized_derivations: request.authorized_derivations.map(
      (d) => d.derivation_ref,
    ),
    route: {
      effective_contract_ref: ticket.contract_ref,
      derivation_ref: ticket.derivation_ref,
      runtime_id: ticket.runtime_id,
      environment_id: ticket.environment_id,
      attempt_id: ticket.attempt_id,
      verifier_receipts: result.verifier_receipts,
    },
    attempt: {
      status: "pass",
      derivation_ref: ticket.derivation_ref,
      runtime_id: ticket.runtime_id,
      environment_id: ticket.environment_id,
      attempt_id: ticket.attempt_id,
    },
  });
}

export function validateRetainedDescriptor(
  request: ReceiptExpectation,
  derivationRef: string,
  retainedRef: string,
  descriptorJson: string,
): AuthorityDecision {
  return runAuthority({
    operation: "validate_retained",
    frozen: frozen(request),
    derivation_ref: derivationRef,
    retained_ref: retainedRef,
    descriptor_json: descriptorJson,
  });
}
