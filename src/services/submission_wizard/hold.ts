/**
 * Submission Wizard Step 4 — the interactive-capture BUILDER lane (slice A).
 *
 * Wire SSOT: `docs/contracts/SUBMISSION_WIZARD_WIRE_V1.md` (ato repo) §3.1–§3.8,
 * mirrored api-side by ./wire.ts (PR-0 types). Design doc: ADR-004 (SSRF /
 * derived upstream), ADR-007 (quiesce causality), ADR-008 v3.1 (fencing, no
 * re-claim), ADR-012 (source-lost branch).
 *
 * The routes in `src/routes/capsule_snapshots.ts` stay thin: they do builder
 * auth, parse the PR-0 schema, and call one function here. All state machine
 * work lives in this module (the `session_surface.ts → capsule_snapshots.ts`
 * precedent the wire spec names).
 *
 * ── The five invariants this module exists to hold ─────────────────────────
 *
 * 1. FENCING-4 on EVERY builder request: `{job_id, submission_attempt_id,
 *    worker_claim_id, lease_token}`, compared with EXACT equality against the
 *    authoritative row. The token travels ONLY in `X-Ato-Lease-Token` and is
 *    stored HASH-ONLY (./lease.ts). Any mismatch, or a dead lease, is
 *    `409 {error:"fenced"}` with NO SIDE EFFECTS — `assertFencing4` is
 *    therefore a pure read, and every caller runs it before its first write.
 *
 * 2. `capture_epoch` is a COMMAND CURSOR, not a fencing member (wire B1). The
 *    control poll ACCEPTS `observed <= server` (a stale observer is served the
 *    current state so it can catch up) and REJECTS only `observed > server`.
 *    The authoritative epoch is derived — MAX(candidate.capture_epoch), 0 when
 *    none — so the 0116 unique index `(attempt_id, capture_epoch)` is the ONE
 *    thing keeping it monotonic and 1:1 with candidates.
 *
 * 3. `worker_claim_id` is a per-claim fencing generation and NEVER a workspace
 *    migration marker. An interactive attempt whose lease expires is FAILED
 *    (`expired`) by the sweep and a NEW attempt is required — it is never
 *    re-claimed by another builder (ADR-008 v3.1). `claimSnapshotJobs` enforces
 *    the other half: an `interactive_capture` job is claimable ONLY from
 *    `queued`, never through the expired-claim reclaim path.
 *
 * 4. QUIESCE CAUSALITY (ADR-007): `pause_permitted` goes true for an epoch ONLY
 *    after the proxy has acked `quiesced{epoch, inflight: 0}`. See
 *    `evaluateQuiesceDrain` for how that ack is established in a Worker (no
 *    Durable Object exists here — the honest model is documented there) and why
 *    the drain deadline is FAIL-CLOSED: it aborts the capture and returns the
 *    attempt to `holding`, and never force-captures under live traffic.
 *
 * 5. WIZARD_PREVIEW BINDING (ADR-004): the upstream is derived from the
 *    OPERATOR-REGISTERED `(builder_id, slot_id)` row, never from anything the
 *    builder reports, and the binding's life is subordinate to the lease.
 *
 * NOTHING here projects a secret, an owner id, `artifact_location`, or a raw
 * upstream URL into a response body.
 */

import { and, desc, eq, inArray, isNotNull, lt, sql } from "drizzle-orm";

import type { Database } from "../../db";
import {
  capsuleSnapshotJobExecutionContracts,
  capsuleSnapshotJobs,
  capsuleSubmissionAttempts,
  capsuleSubmissionCandidates,
  capsuleSubmissions,
} from "../../db/schema";
import {
  ensureWizardPreviewAppProxyBinding,
  refreshWizardPreviewBindingExpiry,
  revokeWizardPreviewBindingsForAttempt,
  WIZARD_PREVIEW_UPSTREAM_DEADLINE_MS,
} from "../../app_proxy";
import { resolveBuilderIngressUpstream } from "./builder_ingress";
import { mintCandidateId } from "./ids";
import { hashLeaseToken, leaseTokenMatches, mintLeaseToken } from "./lease";
import {
  FENCED_ERROR_CODE,
  HOLDING_JOB_STATUS,
  INTERACTIVE_CAPTURE_JOB_KIND,
  type CandidateAcceptanceRequest,
  type CandidateReportRequest,
  type ControlResponse,
  type HoldReadyRequest,
  type TerminalAckReason,
  type WizardStage,
} from "./wire";

type JobRow = typeof capsuleSnapshotJobs.$inferSelect;
type AttemptRow = typeof capsuleSubmissionAttempts.$inferSelect;
type CandidateRow = typeof capsuleSubmissionCandidates.$inferSelect;

// ── Timings (all injectable through `now`, so every branch is testable) ──────

/** Default lease TTL handed out at claim and extended by §3.2 renew. */
export const LEASE_TTL_SEC = 300;
/** Default hold deadline set when the builder reports hold-ready (§3.5). */
export const HOLD_TTL_SEC = 1800;
/**
 * The drain grace: the longest an in-flight upstream request may still be
 * running after the proxy stopped admitting new ones. Only after this has
 * elapsed can `quiesced{inflight: 0}` be asserted.
 *
 * DERIVED from the edge's own bound, never guessed: a wizard_preview exchange
 * cannot outlive `WIZARD_PREVIEW_UPSTREAM_DEADLINE_MS`, which bounds the WHOLE
 * exchange and not one phase of it — the proxy refuses WebSocket upgrades for
 * this access mode outright, dials the upstream under an abort armed at that
 * deadline (so a slow first byte or a long poll counts against it), and cuts
 * any response body still running when what is left of the same budget expires
 * (that cut is armed at stream construction, so a client that stops reading
 * cannot park the connection in the guest). An exchange admitted an instant
 * before the quiesce began is therefore over once that much time has passed.
 * The extra second is clock slack between the edge's timer and this wall-clock
 * read.
 */
export const QUIESCE_DRAIN_WINDOW_MS = WIZARD_PREVIEW_UPSTREAM_DEADLINE_MS + 1_000;
/**
 * The FAIL-CLOSED drain deadline (ADR-007). If the drain has not been confirmed
 * by now + this, the capture for that epoch is ABORTED (candidate discarded,
 * attempt back to `holding`, unquiesce) and `pause_permitted` is never set.
 * The system never force-captures.
 */
export const QUIESCE_DRAIN_DEADLINE_MS = 30_000;

/** DB-internal attempt statuses that end the attempt (0116 vocabulary). */
const TERMINAL_ATTEMPT_STATUSES = new Set(["failed", "expired", "ended"]);

/**
 * Wire §2's `"holding"` / `"ended"` job statuses, carried in the additive
 * `capsule_snapshot_jobs.hold_status` column rather than a widened status CHECK
 * (see drizzle/0126's header for why a rebuild is refused). NULL on every
 * non-wizard job.
 */
export const JOB_HOLD_STATUS_HOLDING = HOLDING_JOB_STATUS;
export const JOB_HOLD_STATUS_ENDED = "ended" as const;

/**
 * The wire-visible status of a job. For an `interactive_capture` job the
 * additive `hold_status` column wins, so a held job reports `"holding"` and an
 * orderly-ended attempt reports `"ended"` exactly as wire §2 specifies, while
 * the stored `status` stays inside the untouched DB CHECK.
 */
export function wizardJobWireStatus(job: {
  status: string;
  kind: string;
  holdStatus: string | null;
}): string {
  if (job.kind !== INTERACTIVE_CAPTURE_JOB_KIND) return job.status;
  return job.holdStatus ?? job.status;
}

// ── Result envelope ─────────────────────────────────────────────────────────

export type HoldFailure = {
  ok: false;
  httpStatus: 400 | 403 | 404 | 409 | 503;
  code: string;
  message: string;
};
export type HoldResult<T> = ({ ok: true } & T) | HoldFailure;
/** A transition with no payload beyond success. */
export type HoldVoid = { ok: true } | HoldFailure;

/**
 * The ONE fencing rejection. Uniform for every cause — unknown job, wrong kind,
 * wrong attempt, stale claim id, bad/absent token, dead lease, terminal attempt
 * — so a prober learns nothing from the shape of the refusal, and no caller can
 * accidentally emit a different code for a fencing violation.
 */
export function fenced(message = "Fencing tuple does not match the active claim."): HoldFailure {
  return { ok: false, httpStatus: 409, code: FENCED_ERROR_CODE, message };
}

function parseTsMs(s: string | null | undefined): number {
  if (!s) return NaN;
  const hasZone = /[zZ]$|[+-]\d\d:?\d\d$/.test(s);
  const t = /[tT]/.test(s) ? s : s.replace(" ", "T");
  return Date.parse(hasZone ? t : `${t}Z`);
}

/** True when `iso` names an instant at or before `now` (absent ⇒ never past). */
function isPast(iso: string | null | undefined, now: Date): boolean {
  const ms = parseTsMs(iso);
  return Number.isFinite(ms) && ms <= now.getTime();
}

// ── FENCING-4 ───────────────────────────────────────────────────────────────

export interface FencingInput {
  jobId: string;
  submissionAttemptId: string;
  workerClaimId: string;
  /** Raw token from `X-Ato-Lease-Token`. Absent ⇒ fenced. */
  leaseToken: string | null | undefined;
  now: Date;
}

export interface FencedContext {
  job: JobRow;
  attempt: AttemptRow;
  now: Date;
  nowIso: string;
}

/**
 * Verify the FENCING-4 tuple. PURE READ — it never writes, so a fenced request
 * provably has no side effects (the wire's hard requirement). Callers must run
 * it before their first write and propagate the failure verbatim.
 */
export async function assertFencing4(
  db: Database,
  input: FencingInput,
): Promise<HoldResult<{ context: FencedContext }>> {
  const [job] = await db
    .select()
    .from(capsuleSnapshotJobs)
    .where(eq(capsuleSnapshotJobs.id, input.jobId))
    .limit(1);
  // A missing job, or a job of any other kind, is fenced rather than 404: these
  // routes exist only for the interactive lane and must not be usable as an
  // existence oracle over the ordinary job table.
  if (!job || job.kind !== INTERACTIVE_CAPTURE_JOB_KIND) return fenced();
  if (job.submissionAttemptId !== input.submissionAttemptId) return fenced();

  const [attempt] = await db
    .select()
    .from(capsuleSubmissionAttempts)
    .where(eq(capsuleSubmissionAttempts.id, input.submissionAttemptId))
    .limit(1);
  if (!attempt) return fenced();
  // Exact equality on the claim generation. A builder holding a stale
  // worker_claim_id is an impostor for this attempt, full stop — there is no
  // re-claim of an interactive attempt (ADR-008 v3.1).
  if (!attempt.workerClaimId || attempt.workerClaimId !== input.workerClaimId) {
    return fenced();
  }
  // Constant-time comparison of hashes; a missing stored hash never matches.
  if (!(await leaseTokenMatches(input.leaseToken, attempt.leaseTokenHash))) {
    return fenced();
  }
  // "or an expired lease" — an expired lease cannot even be renewed (§3.2).
  if (!attempt.leaseExpiresAt || isPast(attempt.leaseExpiresAt, input.now)) {
    return fenced("Lease expired.");
  }
  if (TERMINAL_ATTEMPT_STATUSES.has(attempt.status)) return fenced();

  return {
    ok: true,
    context: {
      job,
      attempt,
      now: input.now,
      nowIso: input.now.toISOString(),
    },
  };
}

// ── Claim-time lease minting (§3.1) ─────────────────────────────────────────

export interface MintedClaimLease {
  submission_attempt_id: string;
  worker_claim_id: string;
  /** Returned ONCE, here only. The server keeps the hash. */
  lease_token: string;
  lease_expires_at: string;
}

/**
 * Bind a fresh claim generation to an interactive attempt: mint
 * `worker_claim_id` + a lease token, persist the token's HASH and the deadline,
 * and move the attempt to `building`.
 *
 * CAS-guarded on `worker_claim_id IS NULL`: an attempt gets exactly ONE claim
 * generation for life. A second claimant (or a retry that lost a race) writes
 * nothing and gets `null`, so the job is not handed out twice — the
 * belt-and-braces to `claimSnapshotJobs` only ever claiming these from `queued`.
 */
export async function mintInteractiveClaimLease(
  db: Database,
  input: { submissionAttemptId: string; workerClaimId: string; now: Date; leaseTtlSec?: number },
): Promise<MintedClaimLease | null> {
  const token = mintLeaseToken();
  const tokenHash = await hashLeaseToken(token);
  const expiresAt = new Date(
    input.now.getTime() + (input.leaseTtlSec ?? LEASE_TTL_SEC) * 1000,
  ).toISOString();
  const updated = await db
    .update(capsuleSubmissionAttempts)
    .set({
      status: "building",
      workerClaimId: input.workerClaimId,
      leaseTokenHash: tokenHash,
      leaseExpiresAt: expiresAt,
      updatedAt: input.now.toISOString(),
    })
    .where(
      and(
        eq(capsuleSubmissionAttempts.id, input.submissionAttemptId),
        eq(capsuleSubmissionAttempts.status, "pending"),
        sql`${capsuleSubmissionAttempts.workerClaimId} IS NULL`,
      ),
    )
    .returning({ id: capsuleSubmissionAttempts.id });
  if (updated.length === 0) return null;
  return {
    submission_attempt_id: input.submissionAttemptId,
    worker_claim_id: input.workerClaimId,
    lease_token: token,
    lease_expires_at: expiresAt,
  };
}

// ── §3.2 Lease renew ────────────────────────────────────────────────────────

/**
 * Extend the lease deadline. The token is NOT rotated — it is stable within a
 * claim generation (wire §3.2).
 *
 * It ALSO pushes `capsule_snapshot_jobs.claim_expires_at` forward. Without that
 * the generic builder-lane claim TTL (900s) would silently outlive an
 * interactive hold and `ackSnapshotJob` would answer `410 claim_expired` to a
 * perfectly healthy terminal ack after 15 minutes.
 *
 * And it pushes the wizard_preview BINDING's deadline forward with the lease.
 * The binding is minted at min(lease, hold) = the lease (LEASE_TTL_SEC 300 <
 * HOLD_TTL_SEC 1800), so without this the admin's preview host would answer
 * `410 app_proxy_binding_expired` five minutes into a thirty-minute hold. The
 * deadline stays SUBORDINATE to both: never past the renewed lease, never past
 * the hold.
 */
export async function renewLease(
  db: Database,
  ctx: FencedContext,
  leaseTtlSec = LEASE_TTL_SEC,
): Promise<HoldResult<{ leaseExpiresAt: string }>> {
  const leaseExpiresAt = new Date(
    ctx.now.getTime() + leaseTtlSec * 1000,
  ).toISOString();
  const updated = await db
    .update(capsuleSubmissionAttempts)
    .set({ leaseExpiresAt, updatedAt: ctx.nowIso })
    .where(
      and(
        eq(capsuleSubmissionAttempts.id, ctx.attempt.id),
        // Re-assert the generation inside the write: a sweep that expired this
        // attempt between the fencing read and here must win.
        eq(capsuleSubmissionAttempts.workerClaimId, ctx.attempt.workerClaimId as string),
        inArray(capsuleSubmissionAttempts.status, [
          "building",
          "holding",
          "quiescing",
          "capturing",
          "accepting_source_available",
          "accepting_source_lost",
          "awaiting_confirm",
        ]),
      ),
    )
    .returning({ id: capsuleSubmissionAttempts.id });
  if (updated.length === 0) return fenced();
  await db
    .update(capsuleSnapshotJobs)
    .set({ claimExpiresAt: leaseExpiresAt, updatedAt: ctx.nowIso })
    .where(eq(capsuleSnapshotJobs.id, ctx.job.id));
  // Scoped to this attempt's own active wizard_preview row — a no-op before
  // hold-ready has minted one, and it can never touch a real run's binding.
  await refreshWizardPreviewBindingExpiry(
    db,
    ctx.attempt.id,
    bindingDeadline(leaseExpiresAt, ctx.attempt.holdExpiresAt),
  );
  return { ok: true, leaseExpiresAt };
}

/**
 * The wizard_preview binding deadline: the EARLIER of the lease and the hold
 * deadline, so the binding can never outlive either even if a sweep tick is
 * missed. `holdExpiresAt` is absent until the §3.5 report lands.
 */
function bindingDeadline(
  leaseExpiresAt: string,
  holdExpiresAt: string | null | undefined,
): string {
  const hold = parseTsMs(holdExpiresAt);
  const lease = parseTsMs(leaseExpiresAt);
  if (!Number.isFinite(hold)) return leaseExpiresAt;
  if (!Number.isFinite(lease)) return holdExpiresAt as string;
  return hold < lease ? (holdExpiresAt as string) : leaseExpiresAt;
}

// ── Epoch cursor + candidates ───────────────────────────────────────────────

/**
 * The authoritative capture epoch: MAX over the attempt's candidates, 0 when
 * there are none. DERIVED, not stored — the 0116 unique index
 * `(attempt_id, capture_epoch)` is what makes it monotonic and 1:1, so there is
 * no second copy to drift.
 */
export async function serverCaptureEpoch(
  db: Database,
  attemptId: string,
): Promise<number> {
  const [row] = await db
    .select({ epoch: capsuleSubmissionCandidates.captureEpoch })
    .from(capsuleSubmissionCandidates)
    .where(eq(capsuleSubmissionCandidates.attemptId, attemptId))
    .orderBy(desc(capsuleSubmissionCandidates.captureEpoch))
    .limit(1);
  return row?.epoch ?? 0;
}

/**
 * The candidate reserved for one epoch, or null. The 0116 unique index
 * `(attempt_id, capture_epoch)` is what makes this at most one row — so
 * `serverCaptureEpoch` + this pair IS "the candidate at the current epoch", and
 * no surface needs to re-derive it from an ordering of its own.
 */
export async function candidateAtEpoch(
  db: Database,
  attemptId: string,
  epoch: number,
): Promise<CandidateRow | null> {
  const [row] = await db
    .select()
    .from(capsuleSubmissionCandidates)
    .where(
      and(
        eq(capsuleSubmissionCandidates.attemptId, attemptId),
        eq(capsuleSubmissionCandidates.captureEpoch, epoch),
      ),
    )
    .limit(1);
  return row ?? null;
}

// ── ADR-007 quiesce ─────────────────────────────────────────────────────────

/**
 * The ONE "no such attempt" refusal, shared with every caller that scopes an
 * attempt id of its own (the Step-4 CTA answers a foreign or non-interactive id
 * with this exact object) so the two paths are indistinguishable byte for byte.
 */
export const ATTEMPT_NOT_FOUND: HoldFailure = {
  ok: false,
  httpStatus: 404,
  code: "attempt_not_found",
  message: "Attempt not found.",
};

/**
 * The ONE "the attempt is not holding" refusal. Emitted TWICE by
 * `requestCapture` — once on the read, once by the compare-and-set inside the
 * write — so a request that loses the race is refused with the same bytes as
 * one that arrived plainly too late, and the CTA needs no second vocabulary for
 * a distinction the author cannot act on.
 */
const ATTEMPT_NOT_HOLDING: HoldFailure = {
  ok: false,
  httpStatus: 409,
  code: "attempt_not_holding",
  message: "A capture can only be requested while the attempt is holding.",
};

/**
 * Undo a reservation the attempt never came to point at.
 *
 * A `reserved` candidate is inert ONLY while no attempt references it; left
 * behind it becomes the current epoch (`serverCaptureEpoch` is MAX over this
 * table) with no matching `quiesce_epoch`, so `evaluateQuiesceDrain` reports
 * `not_requested`, `pollControl` hands the builder `directive: "capture"` with
 * `pause_permitted: false` for the rest of the hold, and the FAIL-CLOSED abort
 * — which lives inside that same drain evaluation — can never fire. Scoped to
 * `reserved` so it can only ever remove the row in the state it was created in.
 */
async function releaseReservedCandidate(
  db: Database,
  candidateId: string,
): Promise<void> {
  await db
    .delete(capsuleSubmissionCandidates)
    .where(
      and(
        eq(capsuleSubmissionCandidates.id, candidateId),
        eq(capsuleSubmissionCandidates.status, "reserved"),
      ),
    );
}

/**
 * Advance the capture cursor and START the quiesce for the new epoch.
 *
 * Mounted from ONE place: the Step-4 CTA
 * (./interactive.ts's `requestCaptureForSubmission`, which adds the submission
 * scoping a URL-supplied attempt id needs). Every precondition a capture has is
 * enforced HERE, so no entry point can acquire one by forgetting a check.
 */
export async function requestCapture(
  db: Database,
  input: { attemptId: string; now: Date },
): Promise<HoldResult<{ candidateId: string; captureEpoch: number }>> {
  const [attempt] = await db
    .select()
    .from(capsuleSubmissionAttempts)
    .where(eq(capsuleSubmissionAttempts.id, input.attemptId))
    .limit(1);
  if (!attempt) return ATTEMPT_NOT_FOUND;
  if (attempt.status !== "holding") return ATTEMPT_NOT_HOLDING;
  // THE SERVER-OWNED DEADLINES. `status === "holding"` does NOT carry them, and
  // nothing walks a hold row the moment either lapses: `renewLease` has no
  // deadline precondition and happily renews a past-deadline hold, and
  // `sweepExpiredInteractiveAttempts` fires on the LEASE only, on a 15-minute
  // cron. So a `holding` row that is out of time is an ordinary, long-lived
  // state that this must refuse for itself — the same two rules the rest of the
  // lane already enforces on its own reads:
  //
  //  - the HOLD deadline, exactly as `pollControl` applies it: past it the
  //    builder is told to tear the session down (`directive: "discard"`), never
  //    to capture;
  //  - the LEASE, exactly as `assertFencing4` applies it: a capture is executed
  //    by the builder holding this attempt's claim, and one whose lease has
  //    lapsed has none — every call it makes is already `409 fenced`.
  //
  // Accepting either is unrecoverable rather than merely late. The INSERT below
  // reserves a candidate and flips the attempt to `quiescing`, which makes the
  // edge 503 the author's own preview, and the ONLY thing that can ack or
  // FAIL-CLOSED abort that quiesce is `pollControl`'s pending-candidate branch —
  // which the hold-deadline branch above it returns before ever reaching, and
  // which a fenced builder cannot reach at all. What is left is a permanently
  // orphaned `reserved` candidate on a 503'd session that the author was told
  // was capturing.
  if (
    isPast(attempt.holdExpiresAt, input.now) ||
    !attempt.leaseExpiresAt ||
    isPast(attempt.leaseExpiresAt, input.now)
  ) {
    return {
      ok: false,
      httpStatus: 409,
      code: "hold_expired",
      message: "The interactive hold is no longer live; nothing can be captured from it.",
    };
  }
  const captureEpoch = (await serverCaptureEpoch(db, attempt.id)) + 1;
  const candidateId = mintCandidateId();
  const nowIso = input.now.toISOString();
  // The unique (attempt_id, capture_epoch) index is the concurrency guard for
  // the interleave where both requests read the epoch before either INSERTs:
  // they compute the same epoch and the loser THROWS (translated to a clean 409
  // by ./interactive.ts). It cannot see the OTHER interleave — one request's
  // INSERT landing between the other's attempt read and its epoch read — where
  // the two epochs differ and both rows are legal. Only the compare-and-set on
  // the UPDATE below closes that one.
  //
  // ORDER MATTERS: reserve first, claim the attempt second. A candidate no
  // attempt points at is inert and removable (`releaseReservedCandidate`),
  // whereas an attempt flipped to `quiescing` around a candidate that failed to
  // materialise would 503 the author's own preview with nothing left that could
  // ack or abort it.
  await db.insert(capsuleSubmissionCandidates).values({
    id: candidateId,
    attemptId: attempt.id,
    captureEpoch,
    status: "reserved",
    // COPIED, not referenced. The attempt's current revision can move; this
    // candidate is evidence about one build, and a pointer that followed the
    // attempt would silently re-attribute it to source it was never captured
    // from. NULL here means a pre-v1 attempt, which is the legacy lane.
    sourceRevisionId: attempt.sourceRevisionId,
    createdAt: nowIso,
  });
  let claimed: { id: string }[];
  try {
    claimed = await db
      .update(capsuleSubmissionAttempts)
      .set({
        status: "quiescing",
        activeCandidateId: candidateId,
        quiesceEpoch: captureEpoch,
        quiesceRequestedAt: nowIso,
        quiesceAckedAt: null,
        updatedAt: nowIso,
      })
      .where(
        and(
          eq(capsuleSubmissionAttempts.id, attempt.id),
          // The precondition again, INSIDE the write (the `holdReady` pattern),
          // because D1 gives this lane no transaction to read it under. Without
          // it a request whose read saw `holding` overwrites the quiesce a
          // concurrent capture already started: the attempt would end up
          // pointing at THIS candidate and epoch while `serverCaptureEpoch` —
          // MAX over the candidate rows — names the other one, so
          // `evaluateQuiesceDrain` answers `not_requested` for the epoch
          // `pollControl` is asking about, the ack never comes, the fail-closed
          // abort never runs, and the attempt sits `quiescing` (503ing the
          // author's preview) until the hold deadline 30 minutes later.
          eq(capsuleSubmissionAttempts.status, "holding"),
        ),
      )
      .returning({ id: capsuleSubmissionAttempts.id });
  } catch (err) {
    // A transient D1 fault here would otherwise strand the reservation in
    // exactly the shape `releaseReservedCandidate` documents. The cleanup is
    // best-effort: if it fails too, the ORIGINAL fault is the one worth
    // reporting, so it must not be replaced by the cleanup's.
    await releaseReservedCandidate(db, candidateId).catch(() => undefined);
    throw err;
  }
  if (claimed.length === 0) {
    // Someone else took the attempt out of `holding` between the read and here.
    // The reservation is unreferenced, so discarding it is a refusal and not a
    // partial capture — the loser leaves the epoch cursor exactly where the
    // winner put it.
    await releaseReservedCandidate(db, candidateId);
    return ATTEMPT_NOT_HOLDING;
  }
  return { ok: true, candidateId, captureEpoch };
}

type QuiesceOutcome =
  | { state: "not_requested" }
  | { state: "draining" }
  | { state: "quiesced" }
  | { state: "aborted" };

/**
 * Establish (or refuse) the proxy's `quiesced{epoch, inflight: 0}` ack.
 *
 * HONEST DEVIATION, stated plainly: ato-api and the app proxy are ONE Worker
 * (src/index.ts dispatches on host match inside the same fetch handler) with no
 * Durable Object and no service binding, so there is no shared counter and a
 * LITERALLY counted `inflight` is not obtainable today. What IS obtainable, and
 * what this implements, is the property the count exists to prove:
 *
 *   - while an attempt is `quiescing`, the edge REFUSES new requests for its
 *     wizard_preview binding (503) — see handleAppProxy's quiesce gate — so no
 *     new work can enter after the quiesce;
 *   - every exchange that WAS admitted is bounded by the edge, not assumed to
 *     be short: a wizard_preview binding refuses WebSocket upgrades outright
 *     (nothing long-lived is ever established), and both remaining phases — the
 *     wait for headers and the body relay — share one
 *     `WIZARD_PREVIEW_UPSTREAM_DEADLINE_MS` budget, after which the upstream
 *     request is aborted or its body cut. That bound is what
 *     `QUIESCE_DRAIN_WINDOW_MS` is derived from — without it the window would
 *     bound nothing, since a socket, an SSE stream or a long poll opened a
 *     second before the capture would happily outlive it;
 *   - only after BOTH does this write `quiesce_acked_at`, which is the ack, and
 *     only then may `pause_permitted` be true.
 *
 * FAIL-CLOSED (ADR-007): if the ack has not been established by
 * `QUIESCE_DRAIN_DEADLINE_MS`, the capture for that epoch is ABORTED — the
 * reserved candidate is discarded, the attempt returns to `holding`, the quiesce
 * is cleared (the `unquiesce` message's effect) — and `pause_permitted` is never
 * set. A capture is never forced under live traffic.
 *
 * Upgrading to a counted zero means a Durable Object per binding; that is a
 * transport change under this same function, not a semantic change.
 */
export async function evaluateQuiesceDrain(
  db: Database,
  attempt: AttemptRow,
  epoch: number,
  now: Date,
): Promise<QuiesceOutcome> {
  if (attempt.quiesceEpoch !== epoch || !attempt.quiesceRequestedAt) {
    return { state: "not_requested" };
  }
  if (attempt.quiesceAckedAt) return { state: "quiesced" };
  const elapsed = now.getTime() - parseTsMs(attempt.quiesceRequestedAt);
  if (!Number.isFinite(elapsed)) return { state: "not_requested" };
  if (elapsed >= QUIESCE_DRAIN_DEADLINE_MS) {
    await abortCapture(db, attempt, epoch, now);
    return { state: "aborted" };
  }
  if (elapsed < QUIESCE_DRAIN_WINDOW_MS) return { state: "draining" };
  const nowIso = now.toISOString();
  await db
    .update(capsuleSubmissionAttempts)
    .set({ quiesceAckedAt: nowIso, status: "capturing", updatedAt: nowIso })
    .where(
      and(
        eq(capsuleSubmissionAttempts.id, attempt.id),
        eq(capsuleSubmissionAttempts.quiesceEpoch, epoch),
        sql`${capsuleSubmissionAttempts.quiesceAckedAt} IS NULL`,
      ),
    );
  return { state: "quiesced" };
}

/** The fail-closed abort: discard the epoch, unquiesce, return to `holding`. */
async function abortCapture(
  db: Database,
  attempt: AttemptRow,
  epoch: number,
  now: Date,
): Promise<void> {
  const nowIso = now.toISOString();
  await db
    .update(capsuleSubmissionCandidates)
    .set({ status: "discarded" })
    .where(
      and(
        eq(capsuleSubmissionCandidates.attemptId, attempt.id),
        eq(capsuleSubmissionCandidates.captureEpoch, epoch),
        eq(capsuleSubmissionCandidates.status, "reserved"),
      ),
    );
  await db
    .update(capsuleSubmissionAttempts)
    .set({
      status: "holding",
      activeCandidateId: null,
      quiesceEpoch: null,
      quiesceRequestedAt: null,
      quiesceAckedAt: null,
      updatedAt: nowIso,
    })
    .where(eq(capsuleSubmissionAttempts.id, attempt.id));
}

// ── §3.3 Control poll ───────────────────────────────────────────────────────

/**
 * Serve the authoritative control state.
 *
 * Epoch rule (wire §1.2, B1): ACCEPT `observed <= server` — a stale observer is
 * served the current state, which is the only way it can catch up — and REJECT
 * only `observed > server` (`409 fenced`): a builder cannot have observed the
 * future, so that is corrupt or forged state.
 */
export async function pollControl(
  db: Database,
  ctx: FencedContext,
  observedCaptureEpoch: number,
): Promise<HoldResult<{ response: ControlResponse }>> {
  const serverEpoch = await serverCaptureEpoch(db, ctx.attempt.id);
  if (observedCaptureEpoch > serverEpoch) {
    return fenced("Observed capture epoch is ahead of the server.");
  }

  // The hold deadline is server-owned: past it the builder is told to tear the
  // session down, never to capture.
  if (isPast(ctx.attempt.holdExpiresAt, ctx.now)) {
    return {
      ok: true,
      response: {
        directive: "discard",
        server_capture_epoch: serverEpoch,
        pause_permitted: false,
      },
    };
  }

  const pending =
    serverEpoch > 0 ? await candidateAtEpoch(db, ctx.attempt.id, serverEpoch) : null;
  if (pending && pending.status === "reserved") {
    const drain = await evaluateQuiesceDrain(
      db,
      ctx.attempt,
      serverEpoch,
      ctx.now,
    );
    if (drain.state === "aborted") {
      // The capture was abandoned fail-closed; the attempt is holding again and
      // the epoch stays consumed (never re-used). Nothing to capture now.
      return {
        ok: true,
        response: {
          directive: "hold",
          server_capture_epoch: serverEpoch,
          hold_expires_at: holdDeadline(ctx),
          pause_permitted: false,
        },
      };
    }
    return {
      ok: true,
      response: {
        directive: "capture",
        server_capture_epoch: serverEpoch,
        candidate_id: pending.id,
        ...(ctx.attempt.holdExpiresAt
          ? { hold_expires_at: ctx.attempt.holdExpiresAt }
          : {}),
        // THE causality carrier: true only after the quiesced ack for THIS epoch.
        pause_permitted: drain.state === "quiesced",
      },
    };
  }

  return {
    ok: true,
    response: {
      directive: "hold",
      server_capture_epoch: serverEpoch,
      hold_expires_at: holdDeadline(ctx),
      pause_permitted: false,
    },
  };
}

/** `hold_expires_at` is REQUIRED on a `hold` directive; fall back to the lease
 *  deadline (always set under FENCING-4) before the hold-ready report lands. */
function holdDeadline(ctx: FencedContext): string {
  return ctx.attempt.holdExpiresAt ?? (ctx.attempt.leaseExpiresAt as string);
}

// ── §3.4 Progress ───────────────────────────────────────────────────────────

/** Record the coarse stage. Best-effort and non-authoritative: monotonic
 *  advance is deliberately NOT enforced (retries within a claim may repeat). */
export async function recordProgress(
  db: Database,
  ctx: FencedContext,
  stage: WizardStage,
): Promise<HoldVoid> {
  await db
    .update(capsuleSubmissionAttempts)
    .set({ progressStage: stage, progressAt: ctx.nowIso, updatedAt: ctx.nowIso })
    .where(eq(capsuleSubmissionAttempts.id, ctx.attempt.id));
  return { ok: true };
}

// ── §3.5 Hold-ready ─────────────────────────────────────────────────────────

export interface HoldReadyEnv {
  APP_PROXY_BASE_HOST?: string;
}

/**
 * The app is up: record the locator, DERIVE the proxy upstream from the
 * registry, mint the wizard_preview binding, and enter `holding`.
 *
 * ADR-004: `builder_id`/`slot_id` are lookup KEYS into
 * `snapshot_builder_ingress_slots`; `session_id`/`guest_port` never take part in
 * host construction and are stored for audit only. An unregistered or revoked
 * pair fails closed with NO binding minted — the builder cannot conjure an
 * upstream, and the body schema (`.strict()`) already rejects a self-reported
 * one before this function is reached.
 *
 * ONE-WAY, and ONLY out of `building`. FENCING-4 proves WHO is calling; it says
 * nothing about WHEN, so this transition needs its own attempt-state
 * precondition. Without it a legitimate builder could re-send hold-ready in the
 * middle of a quiesce and force the attempt back to `holding` while the quiesce
 * bookkeeping survived — re-opening the edge to live traffic inside the drain
 * window and handing itself `pause_permitted: true` a moment later, which is
 * precisely the force-capture ADR-007 exists to make impossible. Two lesser
 * escapes ride on the same guard: an unbounded extension of the SERVER-OWNED
 * `hold_expires_at`, and a re-mint of a preview binding that a `source_lost`
 * report had already revoked (ADR-012's terminal branch), re-pointed at any
 * other registered slot.
 *
 * So: `building` is the only accepted state; a repeat from `holding` carrying
 * the SAME locator is an idempotent no-op (retries are expected — the builder
 * may not have seen the 200); a repeat carrying a DIFFERENT locator is `409`,
 * because the locator is pinned by the first report; and every other state
 * (`quiescing`, `capturing`, `accepting_*`, `awaiting_confirm`) is `409`.
 *
 * The precondition is enforced TWICE — once on the read above and once inside
 * the WHERE of the write — so two copies of the same report that both read
 * `building` still produce exactly one transition. The loser of that CAS is
 * resolved by re-reading the attempt, NOT by assuming a foreign writer: a
 * retry of our own report is idempotent-success, and only a real foreign
 * transition revokes and fences. See the lost-race branch below.
 */
export async function holdReady(
  db: Database,
  ctx: FencedContext,
  body: HoldReadyRequest,
  env: HoldReadyEnv,
  holdTtlSec = HOLD_TTL_SEC,
): Promise<HoldVoid> {
  if (ctx.attempt.status === "holding") {
    // Idempotent retry, or an impostor-in-time re-pointing the hold. The
    // locator was pinned by the first report; a differing one is refused with
    // NO write — the binding, the upstream and `hold_expires_at` all stay as
    // the first report left them.
    if (!holdLocatorMatches(ctx.attempt, body)) {
      return {
        ok: false,
        httpStatus: 409,
        code: "hold_locator_conflict",
        message:
          "This attempt is already holding a different builder session; the locator is pinned by the first hold-ready report.",
      };
    }
    return { ok: true };
  }
  if (ctx.attempt.status !== "building") {
    return {
      ok: false,
      httpStatus: 409,
      code: "hold_not_permitted",
      message: "Hold-ready is only accepted while the attempt is building.",
    };
  }
  const baseHost = (env.APP_PROXY_BASE_HOST ?? "").trim();
  if (!baseHost) {
    return {
      ok: false,
      httpStatus: 503,
      code: "app_proxy_unavailable",
      message: "The app proxy is not configured in this environment.",
    };
  }
  const upstream = await resolveBuilderIngressUpstream(db, {
    builderId: body.builder_id,
    slotId: body.slot_id,
  });
  if (!upstream.ok) {
    return {
      ok: false,
      httpStatus: 409,
      code: "builder_slot_not_registered",
      message:
        "No live ingress registration for this builder slot; the hold cannot be exposed.",
    };
  }

  // The viewer is the submitting admin who started the attempt — a real user id,
  // so the edge authenticates AND authorizes. An unreviewed build is never
  // anonymously reachable.
  const ownerUserId = await submissionOwnerForAttempt(db, ctx.attempt);
  if (!ownerUserId) {
    return {
      ok: false,
      httpStatus: 409,
      code: "attempt_owner_unresolved",
      message: "The submission owning this attempt could not be resolved.",
    };
  }

  // The hold deadline is set exactly ONCE, here, on the one report that leaves
  // `building` — it is server-owned and not something a builder can push out by
  // re-reporting. The binding's expiry is SUBORDINATE to it and to the lease.
  const holdExpiresAt = new Date(
    ctx.now.getTime() + holdTtlSec * 1000,
  ).toISOString();
  const bindingExpiresAt = bindingDeadline(
    ctx.attempt.leaseExpiresAt as string,
    holdExpiresAt,
  );

  await ensureWizardPreviewAppProxyBinding(db, {
    submissionAttemptId: ctx.attempt.id,
    ownerUserId,
    upstreamUrl: upstream.upstreamUrl,
    baseHost,
    expiresAt: bindingExpiresAt,
  });

  const held = await db
    .update(capsuleSubmissionAttempts)
    .set({
      status: "holding",
      liveSessionId: body.session_id,
      builderId: body.builder_id,
      slotId: body.slot_id,
      guestPort: body.guest_port,
      holdExpiresAt,
      progressStage: "holding",
      progressAt: ctx.nowIso,
      updatedAt: ctx.nowIso,
    })
    .where(
      and(
        eq(capsuleSubmissionAttempts.id, ctx.attempt.id),
        // The precondition again, INSIDE the write: a sweep (or any other
        // transition) that moved the attempt between the read above and here
        // must win, and this must not resurrect it.
        eq(capsuleSubmissionAttempts.status, "building"),
      ),
    )
    .returning({ id: capsuleSubmissionAttempts.id });
  if (held.length === 0) {
    // Lost the race — but NOT necessarily to a foreign transition. The ordinary
    // builder timeout-retry sends hold-ready twice with the SAME locator; both
    // copies can read the attempt while it is still `building`, both mint the
    // (idempotent) binding, and exactly one loses this CAS. That loser is a
    // DUPLICATE OF OUR OWN REPORT, and treating it like an impostor is doubly
    // wrong: the revoke would 410 the submitting admin's preview host for the
    // rest of the hold with no way back (the `holding` branch above is a pure
    // no-op and never re-mints, and the §3.2 renew refresh only touches
    // `active` rows), and per the wire contract a `409 fenced` tells the
    // builder its claim is dead — so a mere retry would tear down a live
    // session the server still believes is holding.
    //
    // So re-read the attempt and split the two cases.
    const [fresh] = await db
      .select()
      .from(capsuleSubmissionAttempts)
      .where(eq(capsuleSubmissionAttempts.id, ctx.attempt.id))
      .limit(1);
    if (fresh && fresh.status === "holding" && holdLocatorMatches(fresh, body)) {
      // Our own duplicate won: succeed idempotently, exactly as the `holding`
      // branch above would have, and leave the binding alone. Its deadline is
      // re-pinned to the WINNER's server-owned `hold_expires_at`, so the
      // loser's own (later by the milliseconds between the two reads) can never
      // push the edge out past what the winning report fixed.
      await refreshWizardPreviewBindingExpiry(
        db,
        ctx.attempt.id,
        bindingDeadline(fresh.leaseExpiresAt as string, fresh.holdExpiresAt),
      );
      return { ok: true };
    }
    // Anything else — a sweep, a terminal transition, a different locator — and
    // the binding just minted belongs to an attempt that is no longer building,
    // so it must not stay reachable.
    await revokeWizardPreviewBindingsForAttempt(db, ctx.attempt.id, "stopped");
    return fenced();
  }
  await db
    .update(capsuleSnapshotJobs)
    .set({ holdStatus: JOB_HOLD_STATUS_HOLDING, updatedAt: ctx.nowIso })
    .where(eq(capsuleSnapshotJobs.id, ctx.job.id));
  return { ok: true };
}

/**
 * Does this report name the SAME live session the attempt is already holding?
 *
 * The locator is `(builder_id, slot_id, session_id)` — the 3-tuple pinned by
 * the first hold-ready report. `guest_port` is audit-only and deliberately not
 * compared. Used twice: for the idempotent repeat from `holding`, and to tell
 * our own concurrent duplicate apart from a genuinely foreign transition when
 * the hold CAS loses.
 */
function holdLocatorMatches(attempt: AttemptRow, body: HoldReadyRequest): boolean {
  return (
    attempt.builderId === body.builder_id &&
    attempt.slotId === body.slot_id &&
    attempt.liveSessionId === body.session_id
  );
}

async function submissionOwnerForAttempt(
  db: Database,
  attempt: AttemptRow,
): Promise<string | null> {
  const [row] = await db
    .select({ userId: capsuleSubmissions.userId })
    .from(capsuleSubmissions)
    .where(eq(capsuleSubmissions.id, attempt.submissionId))
    .limit(1);
  return row?.userId ?? null;
}

// ── §3.6 Candidate report ───────────────────────────────────────────────────

/**
 * A SEALED candidate for a capture epoch.
 *
 * Epoch rule: the body `capture_epoch` must EXACTLY equal the epoch of the
 * candidate named by `candidate_id` (wire §1.3 tests (c)/(d)); a report for a
 * superseded epoch is `409 fenced`.
 *
 * CAPTURE IS IMPOSSIBLE BEFORE THE QUIESCED ACK: a report for an epoch whose
 * quiesce was never acked is refused (`capture_not_permitted`) and nothing is
 * written. That is the server-side half of ADR-007 — `pause_permitted` alone
 * would be an honour system.
 *
 * The write is the 0116 GC-root transaction: the candidate takes
 * captured + execution_id + snapshot_id + artifact_location + captured_at, AND
 * the parent attempt flips to `accepting_source_available` /
 * `accepting_source_lost` per ADR-012. `artifact_location` is builder-internal
 * and is NEVER projected.
 */
export async function reportCandidate(
  db: Database,
  ctx: FencedContext,
  body: CandidateReportRequest,
): Promise<HoldResult<{ candidateId: string }>> {
  const candidate = await loadOwnedCandidate(db, ctx, body.candidate_id, body.capture_epoch);
  if (!candidate.ok) return candidate;
  const row = candidate.candidate;
  if (row.status !== "reserved") return fenced("Candidate is not awaiting a report.");
  // Only the CURRENT epoch may be reported — an older reserved candidate is a
  // superseded command.
  const serverEpoch = await serverCaptureEpoch(db, ctx.attempt.id);
  if (row.captureEpoch !== serverEpoch) return fenced("Superseded capture epoch.");

  if (
    ctx.attempt.quiesceEpoch !== row.captureEpoch ||
    !ctx.attempt.quiesceAckedAt
  ) {
    return {
      ok: false,
      httpStatus: 409,
      code: "capture_not_permitted",
      message:
        "The proxy has not acknowledged the quiesce for this epoch; a capture cannot have happened.",
    };
  }

  const [identity] = await db
    .select({ executionId: capsuleSnapshotJobExecutionContracts.executionId })
    .from(capsuleSnapshotJobExecutionContracts)
    .where(eq(capsuleSnapshotJobExecutionContracts.jobId, ctx.job.id))
    .limit(1);
  if (!identity || identity.executionId !== body.execution_id) {
    return {
      ok: false,
      httpStatus: 409,
      code: "candidate_execution_mismatch",
      message:
        "The candidate execution identity does not match this job's exact execution contract.",
    };
  }

  const nextAttemptStatus = body.source_lost
    ? "accepting_source_lost"
    : "accepting_source_available";
  const updated = await db
    .update(capsuleSubmissionCandidates)
    .set({
      status: "captured",
      executionId: body.execution_id,
      snapshotId: body.snapshot_id,
      artifactLocation: body.artifact_location,
      capturedAt: ctx.nowIso,
    })
    .where(
      and(
        eq(capsuleSubmissionCandidates.id, row.id),
        eq(capsuleSubmissionCandidates.status, "reserved"),
      ),
    )
    .returning({ id: capsuleSubmissionCandidates.id });
  if (updated.length === 0) return fenced("Candidate is not awaiting a report.");
  await db
    .update(capsuleSubmissionAttempts)
    .set({
      status: nextAttemptStatus,
      executionId: body.execution_id,
      // `unquiesce`: the epoch's quiesce is over once the capture is sealed.
      quiesceEpoch: null,
      quiesceRequestedAt: null,
      quiesceAckedAt: null,
      updatedAt: ctx.nowIso,
    })
    .where(eq(capsuleSubmissionAttempts.id, ctx.attempt.id));
  if (body.source_lost) {
    // The live session is gone: nothing may keep proxying to it.
    await revokeWizardPreviewBindingsForAttempt(db, ctx.attempt.id, "stopped");
  }
  return { ok: true, candidateId: row.id };
}

// ── §3.7 Candidate acceptance (NOT job-terminal) ────────────────────────────

/**
 * Record one candidate's acceptance-run outcome. THIS DOES NOT TERMINATE THE
 * JOB (wire B2): with the source alive the attempt returns to `holding` — after
 * an accept (the publisher may retake) and after a reject (re-capture is
 * possible) alike. Only the `accepting_source_lost` + rejected branch ends the
 * attempt, and that ending goes through the terminal ack (§3.8,
 * `acceptance_failed_source_lost`), never through here.
 *
 * The D3 receipt envelope is stored VERBATIM — the payload schema arrives with
 * ato#1088 and no pre-Gate-0 field list is pinned.
 */
export async function recordAcceptance(
  db: Database,
  ctx: FencedContext,
  candidateId: string,
  body: CandidateAcceptanceRequest,
): Promise<HoldResult<{ candidateId: string; status: "accepted" | "rejected" }>> {
  const candidate = await loadOwnedCandidate(db, ctx, candidateId, body.capture_epoch);
  if (!candidate.ok) return candidate;
  const row = candidate.candidate;
  if (row.status !== "captured") {
    return {
      ok: false,
      httpStatus: 409,
      code: "candidate_not_reported",
      message: "Only a reported (captured) candidate can carry an acceptance outcome.",
    };
  }

  // A candidate captured from one Source Revision must not be accepted onto an
  // attempt that has since moved to another. Accepting it would attribute the
  // artifact to source it does not contain — the one thing the whole revision
  // chain exists to prevent, arriving at the last step where it is still
  // deniable.
  //
  // Only checked when BOTH sides carry a revision. A pre-v1 candidate under a
  // pre-v1 attempt is the legacy lane and is left exactly as it was; a v1
  // candidate under an attempt whose revision is NULL means the attach never
  // landed, which is a different failure and is not silently absorbed here.
  if (
    row.sourceRevisionId !== null &&
    ctx.attempt.sourceRevisionId !== null &&
    row.sourceRevisionId !== ctx.attempt.sourceRevisionId
  ) {
    return {
      ok: false,
      httpStatus: 409,
      code: "SOURCE_REVISION_STALE",
      message:
        "This candidate was captured from a Source Revision the attempt has " +
        "since moved off. Accepting it would attribute the artifact to source " +
        "it does not contain.",
    };
  }

  // CAS on `captured`, the state the fencing read observed. Two concurrent
  // acceptances for the same candidate must not both "succeed" with the last
  // writer winning — a `rejected` overwriting an `accepted` would also discard
  // its stored receipt.
  const settled =
    body.status === "accepted"
      ? await db
          .update(capsuleSubmissionCandidates)
          .set({
            status: "accepted",
            acceptanceReceiptJson: JSON.stringify(body.acceptance_receipt),
            acceptedAt: ctx.nowIso,
          })
          .where(
            and(
              eq(capsuleSubmissionCandidates.id, row.id),
              eq(capsuleSubmissionCandidates.status, "captured"),
            ),
          )
          .returning({ id: capsuleSubmissionCandidates.id })
      : await db
          .update(capsuleSubmissionCandidates)
          .set({ status: "rejected" })
          .where(
            and(
              eq(capsuleSubmissionCandidates.id, row.id),
              eq(capsuleSubmissionCandidates.status, "captured"),
            ),
          )
          .returning({ id: capsuleSubmissionCandidates.id });
  if (settled.length === 0) {
    // Someone already settled this candidate. Refuse rather than re-settle:
    // the first outcome is the one the receipt belongs to.
    return {
      ok: false,
      httpStatus: 409,
      code: "candidate_not_reported",
      message: "Only a reported (captured) candidate can carry an acceptance outcome.",
    };
  }

  // Attempt projection (design doc §5 + ADR-012). The job is untouched.
  const sourceLost = ctx.attempt.status === "accepting_source_lost";
  const nextStatus = sourceLost
    ? body.status === "accepted"
      ? "awaiting_confirm"
      : // Source lost AND acceptance failed: the terminal branch. The attempt
        // stays here until the builder's terminal ack projects it to `failed`.
        "accepting_source_lost"
    : "holding";
  const projected = await db
    .update(capsuleSubmissionAttempts)
    .set({
      status: nextStatus,
      activeCandidateId: body.status === "accepted" ? row.id : null,
      updatedAt: ctx.nowIso,
    })
    .where(
      and(
        eq(capsuleSubmissionAttempts.id, ctx.attempt.id),
        // The precondition again, INSIDE the write (the `holdReady` pattern).
        // Without it a duplicate/retried acceptance whose fencing read saw
        // `accepting_source_available` can land AFTER a later capture moved the
        // attempt to `quiescing` and reset it to `holding` — which re-opens the
        // app-proxy quiesce gate MID-DRAIN while the quiesce_* columns survive,
        // so the next control poll would grant `pause_permitted` over traffic
        // the edge was still admitting. That is exactly the ADR-007 property
        // this gate exists to hold. It would also clobber `active_candidate_id`
        // with a candidate from an older epoch.
        inArray(capsuleSubmissionAttempts.status, [
          "accepting_source_available",
          "accepting_source_lost",
        ]),
        // ...and only the attempt's OWN active candidate may project it.
        eq(capsuleSubmissionAttempts.activeCandidateId, row.id),
      ),
    )
    .returning({ id: capsuleSubmissionAttempts.id });
  if (projected.length === 0) {
    // The attempt moved on (a capture, a sweep, a terminal ack). The candidate
    // outcome above is recorded; the attempt projection belongs to whoever owns
    // the current state, so refuse rather than resurrect a stale one.
    return fenced(
      "The attempt is no longer awaiting this candidate's acceptance outcome.",
    );
  }
  return { ok: true, candidateId: row.id, status: body.status };
}

async function loadOwnedCandidate(
  db: Database,
  ctx: FencedContext,
  candidateId: string,
  captureEpoch: number,
): Promise<{ ok: true; candidate: CandidateRow } | HoldFailure> {
  const [row] = await db
    .select()
    .from(capsuleSubmissionCandidates)
    .where(eq(capsuleSubmissionCandidates.id, candidateId))
    .limit(1);
  // Wrong attempt, unknown candidate, or an epoch that does not EXACTLY match
  // the candidate's own epoch — all `409 fenced` per wire §1.2.
  if (!row || row.attemptId !== ctx.attempt.id) return fenced("Unknown candidate.");
  if (row.captureEpoch !== captureEpoch) {
    return fenced("capture_epoch does not match the candidate.");
  }
  return { ok: true, candidate: row };
}

// ── §3.8 Wizard terminal ack (restricted) ───────────────────────────────────

/**
 * Terminate an interactive job through the restricted reason enum.
 *
 * Projection (wire §3.8): `discarded`/`attempt_ended` → attempt `ended`;
 * `build_failed`/`acceptance_failed_source_lost` → attempt `failed`. Lease
 * expiry is NOT a reason here — it is SERVER-OWNED (see
 * `sweepExpiredInteractiveAttempts`); an expired-lease ack is unsendable
 * because FENCING-4 already `409`s it.
 *
 * The job's stored `status` becomes `failed` in every case (the untouched DB
 * CHECK has no `ended` member); the wire-visible status comes from `hold_status`
 * via `wizardJobWireStatus`, which reports `"ended"` for an orderly end. The
 * legacy `sealed` terminal status is never used by this kind — the route parses
 * a wizard ack with the wizard schema, which has no `status` member at all.
 *
 * The preview binding is revoked on EVERY terminal path.
 */
export async function wizardTerminalAck(
  db: Database,
  ctx: FencedContext,
  body: { agent_id: string; reason: TerminalAckReason; failure_stage?: string; failure_reason?: string },
): Promise<HoldResult<{ reason: TerminalAckReason }>> {
  // Ownership: only the CLAIMING agent may ack (the builder token alone is not
  // enough) — the same rule the legacy ack enforces.
  if (ctx.job.agentId !== body.agent_id) return fenced("Job belongs to another agent.");

  const ended = body.reason === "discarded" || body.reason === "attempt_ended";
  const attemptStatus = ended ? "ended" : "failed";
  const failureReason = body.failure_reason ?? body.reason;
  const failureStage = body.failure_stage ?? null;

  const updated = await db
    .update(capsuleSnapshotJobs)
    .set({
      status: "failed",
      ackStatus: ended ? JOB_HOLD_STATUS_ENDED : "failed",
      holdStatus: ended ? JOB_HOLD_STATUS_ENDED : null,
      ackedAt: ctx.nowIso,
      finishedAt: ctx.nowIso,
      failureStage,
      failureReason,
      errorSummary: failureReason,
      receiptJson: JSON.stringify({ decision: attemptStatus, reason: body.reason }),
      updatedAt: ctx.nowIso,
    })
    .where(
      and(
        eq(capsuleSnapshotJobs.id, ctx.job.id),
        eq(capsuleSnapshotJobs.agentId, body.agent_id),
        eq(capsuleSnapshotJobs.status, "building"),
      ),
    )
    .returning({ id: capsuleSnapshotJobs.id });
  if (updated.length === 0) {
    return {
      ok: false,
      httpStatus: 409,
      code: "not_claimed",
      message: "Job state changed during ack (already terminal or swept).",
    };
  }
  await db
    .update(capsuleSubmissionAttempts)
    .set({ status: attemptStatus, updatedAt: ctx.nowIso })
    .where(eq(capsuleSubmissionAttempts.id, ctx.attempt.id));
  await revokeWizardPreviewBindingsForAttempt(db, ctx.attempt.id, "stopped");
  return { ok: true, reason: body.reason };
}

// ── Lease / hold sweep (SERVER-OWNED expiry, wire §3.8) ─────────────────────

export interface SweepSummary {
  expired: number;
}

/**
 * Expire interactive attempts whose lease is dead.
 *
 * The attempt goes to `expired`, its job is terminally failed, and its preview
 * binding is revoked — the builder simply observes `409 fenced` on its next
 * renew/control call and tears down locally, sending NO terminal ack (an
 * expired-lease ack is unsendable, which is exactly why `"lease_expired"` is
 * absent from the reason enum).
 *
 * NEVER RE-CLAIMABLE: the job ends `failed`, and `claimSnapshotJobs` refuses to
 * hand an `interactive_capture` job out from anything but `queued` anyway. A new
 * interactive build is a NEW attempt with a NEW `subatt_` (ADR-008 v3.1).
 *
 * Driven from two places, by design: the 15-minute cron (a backstop, too coarse
 * on its own) and lazily from every fenced request, which already treats a dead
 * lease as fenced. Idempotent, so both may run.
 */
export async function sweepExpiredInteractiveAttempts(
  db: Database,
  input: { now?: Date; limit?: number } = {},
): Promise<SweepSummary> {
  const now = input.now ?? new Date();
  const nowIso = now.toISOString();
  const rows = await db
    .select({
      id: capsuleSubmissionAttempts.id,
      leaseExpiresAt: capsuleSubmissionAttempts.leaseExpiresAt,
    })
    .from(capsuleSubmissionAttempts)
    .where(
      and(
        inArray(capsuleSubmissionAttempts.status, [
          "building",
          "holding",
          "quiescing",
          "capturing",
          "accepting_source_available",
          "accepting_source_lost",
          "awaiting_confirm",
        ]),
        isNotNull(capsuleSubmissionAttempts.leaseExpiresAt),
        lt(capsuleSubmissionAttempts.leaseExpiresAt, nowIso),
      ),
    )
    .limit(input.limit ?? 200);

  let expired = 0;
  for (const row of rows) {
    const updated = await db
      .update(capsuleSubmissionAttempts)
      .set({ status: "expired", updatedAt: nowIso })
      .where(
        and(
          eq(capsuleSubmissionAttempts.id, row.id),
          lt(capsuleSubmissionAttempts.leaseExpiresAt, nowIso),
        ),
      )
      .returning({ id: capsuleSubmissionAttempts.id });
    if (updated.length === 0) continue;
    expired += 1;
    await db
      .update(capsuleSnapshotJobs)
      .set({
        status: "failed",
        ackStatus: "failed",
        holdStatus: null,
        finishedAt: nowIso,
        failureStage: "holding",
        failureReason: "interactive lease expired (server-owned sweep)",
        errorSummary: "interactive lease expired (server-owned sweep)",
        updatedAt: nowIso,
      })
      .where(
        and(
          eq(capsuleSnapshotJobs.submissionAttemptId, row.id),
          eq(capsuleSnapshotJobs.kind, INTERACTIVE_CAPTURE_JOB_KIND),
          inArray(capsuleSnapshotJobs.status, ["queued", "building"]),
        ),
      );
    await revokeWizardPreviewBindingsForAttempt(db, row.id, "expired");
  }
  return { expired };
}

// The attempt statuses during which the app proxy MUST refuse new requests to a
// wizard_preview upstream ('quiescing' | 'capturing') live in src/app_proxy.ts
// as QUIESCED_ATTEMPT_STATUSES, beside the gate that reads them — this module
// already imports app_proxy.ts for the binding helpers, and keeping the constant
// there is what stops that import from becoming a cycle.
