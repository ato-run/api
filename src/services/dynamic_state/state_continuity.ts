/**
 * `ato.state-continuity-evidence/1` — the memos app scenario's observation of
 * one state slot across a Derivation update (#1572).
 *
 * This artifact is evidence, not authority. It records what the app scenario
 * observed under one exact writer epoch (`state_generation`), against the
 * launch that the new Derivation's Contract verification receipt covers
 * (`receipt_ref`). A validator therefore has to bind it to the writer epoch,
 * the slot, the instance and that receipt; evidence observed before the slot
 * changed hands can never be accepted for a newer writer.
 *
 * Checks carry digests, counts and ids — never memo bodies or credentials.
 * Every `expected`/`observed` value is a bounded single token (see
 * `STATE_CONTINUITY_EVIDENCE_VALUE_PATTERN`), so prose, JSON payloads and
 * anything containing whitespace cannot be stored in this artifact at all.
 * The 512-character ceiling is a protocol bound, not a license: a value that
 * is not a digest, a count or an identifier is refused by the validator.
 */
import { z } from "zod";

/** Wire schema id of the artifact. */
export const STATE_CONTINUITY_EVIDENCE_SCHEMA =
  "ato.state-continuity-evidence/1" as const;

/** The only scenario this artifact describes today. */
export const STATE_CONTINUITY_EVIDENCE_SCENARIO = "memos" as const;

/**
 * The closed set of checks the memos scenario must observe for a state
 * migration to count as continuity. Each must be present exactly once and
 * must have `passed: true`.
 */
export const MEMOS_STATE_CONTINUITY_CHECK_IDS = [
  "memos.body_equal",
  "memos.count_not_reduced",
  "memos.id_mapping",
  "memos.created_at_preserved",
  "memos.new_memo_created",
  "memos.survives_stop_wake",
  "memos.survives_runner_restart",
] as const;

export type MemosStateContinuityCheckId =
  (typeof MEMOS_STATE_CONTINUITY_CHECK_IDS)[number];

/**
 * Protocol bound for a check value. Bounding the length is necessary but not
 * sufficient: memo bodies are refused by the token grammar below.
 */
export const STATE_CONTINUITY_EVIDENCE_VALUE_MAX_CHARS = 512;

/** Check ids are short dotted names. */
const MAX_CHECK_ID_CHARS = 96;

/** A digest, an unsigned count, or an identifier token. */
export const STATE_CONTINUITY_EVIDENCE_VALUE_PATTERN =
  /^(?:sha256:[0-9a-f]{64}|[0-9]{1,20}|[A-Za-z0-9][A-Za-z0-9_.:@+/=,-]{0,511})$/;

const SHA256_REF = /^sha256:[0-9a-f]{64}$/;

/** RFC 3339 date-time with an explicit offset (`Z` included). */
const RFC3339 =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

const sha256Ref = z.string().regex(SHA256_REF);

/** A single bounded token: no whitespace, no control characters. */
const boundedToken = (max: number) =>
  z
    .string()
    .min(1)
    .max(max)
    .refine(
      (value) => !/[\s\x00-\x1f\x7f]/.test(value),
      "must be a single token",
    );

const evidenceValueText = z
  .string()
  .min(1)
  .max(STATE_CONTINUITY_EVIDENCE_VALUE_MAX_CHARS);

/** Strict: an artifact field the schema does not name is a rejected artifact. */
export const stateContinuityCheckSchema = z.strictObject({
  id: boundedToken(MAX_CHECK_ID_CHARS),
  /** A digest, a count or an id — never a memo body. */
  expected: evidenceValueText,
  /** The same, as observed after the migration. */
  observed: evidenceValueText,
  source: z.literal("app-scenario"),
  passed: z.boolean(),
});

export type StateContinuityCheck = z.infer<typeof stateContinuityCheckSchema>;

export const memosStateContinuityEvidenceSchema = z.strictObject({
  schema: z.literal(STATE_CONTINUITY_EVIDENCE_SCHEMA),
  instance_id: boundedToken(128),
  state_slot_id: boundedToken(128),
  /** The writer epoch the evidence was produced under. */
  state_generation: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
  /** Which attempt of this scenario produced the evidence. */
  attempt: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
  /** The new Derivation's Contract verification receipt. */
  receipt_ref: sha256Ref,
  scenario: z.literal(STATE_CONTINUITY_EVIDENCE_SCENARIO),
  checks: z.array(stateContinuityCheckSchema).min(1).max(32),
  valid: z.boolean(),
  created_at: z
    .string()
    .regex(RFC3339)
    .refine(
      (value) => Number.isFinite(Date.parse(value)),
      "invalid RFC3339 timestamp",
    ),
});

export type MemosStateContinuityEvidence = z.infer<
  typeof memosStateContinuityEvidenceSchema
>;

/** The identity the evidence must be bound to. */
export interface StateContinuityExpectation {
  instanceId: string;
  stateSlotId: string;
  /** The writer epoch the evidence must have been produced under. */
  stateGeneration: number;
  /** The receipt of the launch the evidence must cover. */
  receiptRef: string;
}

export type StateContinuityFailureCode =
  | "schema_invalid"
  | "instance_id_mismatch"
  | "state_slot_id_mismatch"
  | "state_generation_mismatch"
  | "receipt_ref_mismatch"
  | "evidence_not_valid"
  | "required_check_missing"
  | "required_check_duplicate"
  | "required_check_failed"
  | "check_failed"
  | "check_value_not_bounded_evidence";

export interface StateContinuityFailure {
  code: StateContinuityFailureCode;
  detail?: string;
}

export interface StateContinuityValidation {
  valid: boolean;
  /** Present exactly when `valid` is true. */
  evidence?: MemosStateContinuityEvidence;
  /** Empty exactly when `valid` is true; every rule that failed is reported. */
  failures: StateContinuityFailure[];
}

const MAX_DETAIL_CHARS = 240;

function detail(text: string): string {
  return text.length <= MAX_DETAIL_CHARS
    ? text
    : `${text.slice(0, MAX_DETAIL_CHARS - 3)}...`;
}

function isBoundedEvidenceValue(value: string): boolean {
  return STATE_CONTINUITY_EVIDENCE_VALUE_PATTERN.test(value);
}

/**
 * Fail-closed validation of one memos state-continuity artifact against the
 * migration it is supposed to prove.
 *
 * Every rule is reported, not just the first: an artifact that names a stale
 * writer epoch *and* omits a check says both, and a reviewer should not have
 * to run the validator again to learn the second fact.
 */
export function validateMemosStateContinuityEvidence(
  input: unknown,
  expected: StateContinuityExpectation,
): StateContinuityValidation {
  const parsed = memosStateContinuityEvidenceSchema.safeParse(input);
  if (!parsed.success) {
    // One aggregated failure: the artifact is not this schema, so no field of
    // it is trustworthy enough to compare against the expectation.
    const issues = parsed.error.issues
      .slice(0, 8)
      .map((issue) => `${issue.path.join(".") || "<root>"}: ${issue.message}`);
    return {
      valid: false,
      failures: [{ code: "schema_invalid", detail: detail(issues.join("; ")) }],
    };
  }

  const evidence = parsed.data;
  const failures: StateContinuityFailure[] = [];

  if (evidence.instance_id !== expected.instanceId) {
    failures.push({
      code: "instance_id_mismatch",
      detail: detail(
        `evidence=${evidence.instance_id} expected=${expected.instanceId}`,
      ),
    });
  }
  if (evidence.state_slot_id !== expected.stateSlotId) {
    failures.push({
      code: "state_slot_id_mismatch",
      detail: detail(
        `evidence=${evidence.state_slot_id} expected=${expected.stateSlotId}`,
      ),
    });
  }
  if (evidence.state_generation !== expected.stateGeneration) {
    failures.push({
      code: "state_generation_mismatch",
      detail: `evidence=${evidence.state_generation} expected=${expected.stateGeneration}`,
    });
  }
  if (evidence.receipt_ref !== expected.receiptRef) {
    failures.push({
      code: "receipt_ref_mismatch",
      detail: detail(
        `evidence=${evidence.receipt_ref} expected=${expected.receiptRef}`,
      ),
    });
  }
  if (evidence.valid !== true) {
    failures.push({
      code: "evidence_not_valid",
      detail: "the artifact itself declares valid=false",
    });
  }

  // The artifact must not carry anything but bounded evidence tokens. Checked
  // here rather than in the schema so a memo body is reported as what it is,
  // not as an opaque schema failure.
  for (const check of evidence.checks) {
    for (const field of ["expected", "observed"] as const) {
      if (!isBoundedEvidenceValue(check[field])) {
        failures.push({
          code: "check_value_not_bounded_evidence",
          detail: detail(
            `${check.id}.${field} is not a digest, count or identifier`,
          ),
        });
      }
    }
  }

  const counts = new Map<string, number>();
  for (const check of evidence.checks) {
    counts.set(check.id, (counts.get(check.id) ?? 0) + 1);
  }
  const required = new Set<string>(MEMOS_STATE_CONTINUITY_CHECK_IDS);
  for (const id of MEMOS_STATE_CONTINUITY_CHECK_IDS) {
    const count = counts.get(id) ?? 0;
    if (count === 0) {
      failures.push({ code: "required_check_missing", detail: id });
      continue;
    }
    if (count > 1) {
      failures.push({
        code: "required_check_duplicate",
        detail: `${id} appears ${count} times`,
      });
      continue;
    }
    const check = evidence.checks.find((candidate) => candidate.id === id)!;
    if (!check.passed) {
      failures.push({
        code: "required_check_failed",
        detail: `${id} expected=${check.expected} observed=${check.observed}`,
      });
    }
  }
  // A non-required check that failed contradicts the evidence's own verdict.
  for (const check of evidence.checks) {
    if (required.has(check.id) || check.passed) continue;
    failures.push({
      code: "check_failed",
      detail: `${check.id} expected=${check.expected} observed=${check.observed}`,
    });
  }

  if (failures.length > 0) return { valid: false, failures };
  return { valid: true, evidence, failures: [] };
}
