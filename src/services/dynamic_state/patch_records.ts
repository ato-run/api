/**
 * Persistence statements for #1573 patch candidates and acceptance verdicts.
 *
 * The gate (`evaluatePatchAdoption`) is pure; this module is the only place that
 * turns a candidate and a verdict into D1 statements, so the invariants the
 * schema enforces (`0375_patch_candidates.sql`) are mirrored here as fail-closed
 * TypeScript before anything is written:
 *
 *   - an allowed verdict must have no rejection reason, and a rejected verdict
 *     must have one;
 *   - writing the same candidate/verdict twice is a no-op (idempotent), so a
 *     retried request cannot create a second adoption path;
 *   - the candidate keeps the frozen K it was generated for.
 */
import type { PatchAdoptionDecision } from "./patch_adoption";
import type { PatchCandidate } from "./patch_candidate";

/**
 * The two record ids are DERIVED from the candidate identity, not minted.
 *
 * 'patch_candidates_identity' is unique on (application_id,
 * candidate_derivation_ref, attempt), so a retried request describes the same
 * candidate. If each request minted a fresh id, the second insert would violate
 * that index (and a fresh verdict id would point at a candidate row that was
 * never written; a rejected retry could never be re-recorded). Deriving both
 * ids makes a retry the same two INSERTs, which the ON CONFLICT DO NOTHING
 * statements turn into a no-op, and keeps one candidate per identity.
 *
 * This is identity, not evidence: proposed_at and the gate inputs are never
 * part of the id, so the first accepted evidence stays authoritative.
 */
export async function patchRecordIds(candidate: {
  application_id: string;
  candidate_derivation_ref: string;
  attempt: number;
}): Promise<{ candidateId: string; verdictId: string }> {
  const candidateId =
    "pcn_" +
    (await sha256Token(
      [
        candidate.application_id,
        candidate.candidate_derivation_ref,
        String(candidate.attempt),
      ].join("\u0000"),
    ));
  const verdictId = "pvr_" + (await sha256Token(candidateId));
  return { candidateId, verdictId };
}

/** base64url(SHA-256(value)) - the same encoding the repo's token hashes use. */
async function sha256Token(value: string): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)),
  );
  return btoa(String.fromCharCode(...digest))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

export interface PatchStatement {
  sql: string;
  values: (string | number | null)[];
}

export interface PatchRecordStatements {
  candidate: PatchStatement;
  verdict: PatchStatement;
}

export type PatchRecordError =
  | "allowed_verdict_with_reasons"
  | "rejected_verdict_without_reason";

export class PatchRecordRefused extends Error {
  readonly code: PatchRecordError;
  constructor(code: PatchRecordError) {
    super(code);
    this.name = "PatchRecordRefused";
    this.code = code;
  }
}

/**
 * Build the two idempotent INSERTs. Refuses to build statements for a verdict
 * that contradicts itself, so an "allowed but rejected" row can never be sent
 * to D1 in the first place.
 */
export function buildPatchRecordStatements(input: {
  candidateId: string;
  candidate: PatchCandidate;
  verdictId: string;
  decision: PatchAdoptionDecision;
}): PatchRecordStatements {
  const { candidate, decision } = input;
  if (decision.allowed && decision.reasons.length > 0) {
    throw new PatchRecordRefused("allowed_verdict_with_reasons");
  }
  if (!decision.allowed && decision.reasons.length === 0) {
    throw new PatchRecordRefused("rejected_verdict_without_reason");
  }
  return {
    candidate: {
      sql: `INSERT INTO patch_candidates (
        id, application_id, release_id, frozen_contract_ref,
        current_derivation_ref, candidate_derivation_ref,
        source, source_detail, attempt, proposed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT (id) DO NOTHING`,
      values: [
        input.candidateId,
        candidate.application_id,
        candidate.release_id,
        candidate.frozen_contract_ref,
        candidate.current_derivation_ref,
        candidate.candidate_derivation_ref,
        candidate.source,
        candidate.source_detail ?? null,
        candidate.attempt,
        candidate.proposed_at,
      ],
    },
    verdict: {
      sql: `INSERT INTO patch_adoption_verdicts (
        id, candidate_id, schema, allowed, code, reasons_json
      ) VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT (candidate_id) DO NOTHING`,
      values: [
        input.verdictId,
        input.candidateId,
        decision.schema,
        decision.allowed ? 1 : 0,
        decision.code,
        JSON.stringify(decision.reasons),
      ],
    },
  };
}
