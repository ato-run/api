/**
 * Submission Wizard — ID formats (PR-0, types only / 機能未配線).
 *
 * Normative wire spec (SSOT): `docs/contracts/SUBMISSION_WIZARD_WIRE_V1.md`
 * in the ato repo (`apps/ato`), §0 (ID formats). Design doc:
 * `apps/ato-pwa/claudedocs/submission-wizard-architecture.md` (v3.1) — §0.3,
 * ADR-006/007/008/009, §1.2/§1.3, §7.
 *
 * Every wizard ID is `prefix + ULID`, matching the existing `job_${ulid()}`
 * convention (`src/routes/snapshot_registry.ts`, enqueue). On the wire all of
 * them are OPAQUE strings — the prefix is a debugging/log affordance, never
 * something a receiver may parse for meaning. The schemas below validate the
 * minted format because the api is the sole minter and every echo is compared
 * against the authoritative row by exact string equality (FENCING-4).
 *
 * Minted-when semantics (the four ID boundaries fixed by the design doc):
 *  - `submission_attempt_id` (`subatt_`): minted at ENQUEUE of the wizard job;
 *    1:1 with the enqueue, stable for the attempt's lifetime (retries WITHIN
 *    the claim included). An interactive attempt is NEVER re-claimed (ADR-008
 *    v3.1): lease expiry marks the attempt expired/failed, and a subsequent
 *    claim serves a NEW attempt with a new `subatt_`.
 *  - `worker_claim_id` (`claim_`): minted PER CLAIM GENERATION — a generation
 *    that fences duplicate/stale workers WITHIN an attempt. It is NOT a
 *    workspace-migration id, and an attempt is never re-claimed: lease expiry
 *    fails the attempt (ADR-008 v3.1), and the next claim carries a NEW
 *    `subatt_` + NEW `claim_`/token pair.
 *  - `candidate_id` (`cand_`): minted when a capture directive is issued —
 *    exactly ONE candidate per `capture_epoch` (epoch → candidate is 1:1).
 *  - `verify_session_id` (`vsess_`): minted when a verify session is created —
 *    an independent resource, 1:N per candidate.
 *
 * `lease_token` is NOT an id and has NO format promise: an opaque secret the
 * server mints (≥ 32 bytes of entropy, base64url) per claim generation,
 * alongside `worker_claim_id`. See `leaseTokenSchema` in `wire.ts`.
 *
 * NOTHING here is called by any live code path in PR-0 — the mint helpers
 * exist so PR-1 route wiring uses the exact formats the contract tests pin.
 */

import { ulid } from "ulid";
import { z } from "zod";

export const JOB_ID_PREFIX = "job_" as const;
export const SUBMISSION_ATTEMPT_ID_PREFIX = "subatt_" as const;
export const WORKER_CLAIM_ID_PREFIX = "claim_" as const;
export const CANDIDATE_ID_PREFIX = "cand_" as const;
export const VERIFY_SESSION_ID_PREFIX = "vsess_" as const;

/** Crockford base32 as emitted by `ulid()` (26 chars, no I/L/O/U). */
const ULID_BODY = "[0-9A-HJKMNP-TV-Z]{26}";

function prefixedUlidSchema(prefix: string) {
  return z.string().regex(new RegExp(`^${prefix}${ULID_BODY}$`), {
    message: `must be "${prefix}" + ULID`,
  });
}

/** Existing job id format (`job_<ULID>`, unchanged — enqueue owns minting). */
export const jobIdSchema = prefixedUlidSchema(JOB_ID_PREFIX);
export const submissionAttemptIdSchema = prefixedUlidSchema(
  SUBMISSION_ATTEMPT_ID_PREFIX,
);
export const workerClaimIdSchema = prefixedUlidSchema(WORKER_CLAIM_ID_PREFIX);
export const candidateIdSchema = prefixedUlidSchema(CANDIDATE_ID_PREFIX);
export const verifySessionIdSchema = prefixedUlidSchema(
  VERIFY_SESSION_ID_PREFIX,
);

export type JobId = z.infer<typeof jobIdSchema>;
export type SubmissionAttemptId = z.infer<typeof submissionAttemptIdSchema>;
export type WorkerClaimId = z.infer<typeof workerClaimIdSchema>;
export type CandidateId = z.infer<typeof candidateIdSchema>;
export type VerifySessionId = z.infer<typeof verifySessionIdSchema>;

export function mintSubmissionAttemptId(): string {
  return `${SUBMISSION_ATTEMPT_ID_PREFIX}${ulid()}`;
}

export function mintWorkerClaimId(): string {
  return `${WORKER_CLAIM_ID_PREFIX}${ulid()}`;
}

export function mintCandidateId(): string {
  return `${CANDIDATE_ID_PREFIX}${ulid()}`;
}

export function mintVerifySessionId(): string {
  return `${VERIFY_SESSION_ID_PREFIX}${ulid()}`;
}
