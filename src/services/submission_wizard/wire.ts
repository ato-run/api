/**
 * Submission Wizard — PR-0 wire contract (types + validation ONLY, 機能未配線).
 *
 * NORMATIVE SPEC (SSOT): `docs/contracts/SUBMISSION_WIZARD_WIRE_V1.md` in the
 * ato repo (`apps/ato`), versioned with the Rust mirror. Any scratchpad or
 * session copy is non-normative; on divergence the repo file wins.
 * Design doc (non-normative for the wire):
 * `apps/ato-pwa/claudedocs/submission-wizard-architecture.md` (v3.1) — §0.3,
 * ADR-004/006/007/008/009/012, §1.2/§1.3, §5, §7.
 * Rust mirror: `apps/ato` `crates/snapshot-builder/src/wizard_wire.rs`.
 *
 * PR-0 boundaries (explicit NON-goals — see spec §8):
 *  - NO route is mounted; `src/index.ts` is untouched. Endpoint names are fixed
 *    here in doc comments only so PR-1 mounts exactly them (including the NEW
 *    candidate-acceptance endpoint, §3.7).
 *  - NO migration: the `capsule_snapshot_jobs_status_ck` DB CHECK is unchanged,
 *    so `HOLDING_JOB_STATUS` is a code constant that cannot yet be persisted.
 *  - NO allowlist change: `JOB_KINDS` in `src/routes/snapshot_registry.ts`
 *    does NOT gain `"interactive_capture"`; enqueue, claim matching, and the
 *    builder's advertised `supported_kinds` are all unchanged.
 *  - NO lease-token storage: `lease_token` is carried as an opaque string type
 *    only. Persistence is HASH-ONLY (the server stores a hash, never the
 *    token) — a PR-1 concern, doc-commented on `leaseTokenSchema`.
 *  - NO acceptance-receipt payload schema: only the D3 envelope is validated;
 *    the `receipt` payload type arrives as a shared type with ato#1088.
 *
 * Wire JSON is snake_case (existing ato-api convention). Errors are the
 * standard `{ "error": "snake_code", "message": "..." }` envelope; every
 * FENCING-4 or epoch-rule violation is `409 { "error": "fenced", ... }` with
 * NO side effects.
 *
 * Builder auth is the existing static Bearer `SNAPSHOT_BUILDER_AGENT_TOKEN`
 * via `requireBuilder()` (`src/routes/capsule_snapshots.ts`) — unchanged;
 * fencing is IN ADDITION TO auth, never a replacement.
 *
 * Publish-semantics naming rule (spec §6, ADR-009 — reviewers enforce):
 *  - `publisher_verified_snapshot_id` — attestation: the snapshot the
 *    publisher personally verified.
 *  - `preferred_snapshot_id` — optional routing hint.
 *  - `execution_id` is THE canonical identity. No field in any wizard message
 *    may be named to imply a snapshot is the canonical launch key (banned
 *    shapes: `launch_snapshot_id`, `canonical_snapshot_id`,
 *    `snapshot_launch_key`). Any new `*snapshot_id` field needs one of the two
 *    names above or a rename. Neither name is referenced by a PR-0 message, so
 *    no type is defined for them here (types only if referenced).
 */

import { z } from "zod";

import {
  candidateIdSchema,
  jobIdSchema,
  submissionAttemptIdSchema,
  verifySessionIdSchema,
  workerClaimIdSchema,
} from "./ids";

// ── Wire contract version (fail-closed version gate) ────────────────────────

/**
 * Pinned on BOTH sides of the seam (the Rust mirror defines the same
 * constant). The claim extension (§3.1) carries it as a REQUIRED LITERAL
 * field — any other value is a schema rejection, so a version mismatch fails
 * closed at parse time, before any semantics run.
 */
export const WIRE_CONTRACT_VERSION = "ato.submission-wizard-wire/v1" as const;

// ── Constants: job kind / job status (defined here, NOT wired) ──────────────

/**
 * NEW job kind for wizard builds. Deliberately NOT added to the live
 * `JOB_KINDS` allowlist (`src/routes/snapshot_registry.ts`): no enqueue
 * accepts it and no builder advertises it in `supported_kinds` in PR-0. An
 * unknown kind on the builder continues to fail closed (`claim_kind`), never
 * guessed.
 */
export const INTERACTIVE_CAPTURE_JOB_KIND = "interactive_capture" as const;

/**
 * NEW job status for a wizard job whose app is up and held for the submitter.
 * Cannot be persisted in PR-0: the `capsule_snapshot_jobs_status_ck` DB CHECK
 * still allows only queued/building/verifying/sealed/failed — relaxing it is a
 * migration (PR-1+).
 */
export const HOLDING_JOB_STATUS = "holding" as const;

/**
 * The ENQUEUE kind vocabulary (existing + the new wizard kind) — NOT the live
 * allowlist and NOT the union of the kinds a builder advertises in
 * `supported_kinds`. The live enqueue/claim allowlist is `JOB_KINDS` in
 * `src/routes/snapshot_registry.ts` and is unchanged in PR-0.
 *
 * Do NOT read this as "every kind a builder may advertise": live builders also
 * advertise `"source_materialize"`, which is not an enqueue kind and must never
 * be rejected when PR-1 validates a claimed kind. `source_materialize` is
 * deliberately absent here — do not add it to this array.
 */
export const WIZARD_WIRE_JOB_KINDS = [
  "recipe",
  "dockerfile_import",
  "oci_image_import",
  "compose_import",
  INTERACTIVE_CAPTURE_JOB_KIND,
] as const;
export type WizardWireJobKind = (typeof WIZARD_WIRE_JOB_KINDS)[number];

/**
 * Full wire vocabulary (existing + new) — NOT what the DB CHECK admits today
 * (`"holding"` is not persistable until the PR-1+ migration).
 *
 * NOTE (spec §2): the legacy `"sealed"` job-terminal status is NOT used by
 * `interactive_capture` jobs. Candidate acceptance (§3.7) is per-candidate and
 * does not end the job; wizard job termination goes through the terminal ack
 * (§3.8) with a `TERMINAL_ACK_REASONS` reason. The wizard terminal-ack schema
 * has no `status` member at all (strict → a `status: "sealed"` key is a
 * schema reject), and PR-1's `/ack` route wiring MUST parse
 * `interactive_capture` acks with `wizardTerminalAckRequestSchema`, never the
 * legacy sealed-ack shape.
 */
export const WIZARD_WIRE_JOB_STATUSES = [
  "queued",
  "building",
  "verifying",
  "sealed",
  "failed",
  HOLDING_JOB_STATUS,
] as const;
export type WizardWireJobStatus = (typeof WIZARD_WIRE_JOB_STATUSES)[number];

// ── Enums (exact wire strings, spec §2) ─────────────────────────────────────

/** Coarse progress stages (the ONLY values legal in a progress report). */
export const WIZARD_STAGES = [
  "fetch",
  "runtime",
  "deps",
  "build",
  "launch",
  "holding",
  "quiescing",
  "capturing",
  "accepting",
] as const;
export const wizardStageSchema = z.enum(WIZARD_STAGES);
export type WizardStage = z.infer<typeof wizardStageSchema>;

/**
 * Failure-stage discrimination on the terminal ack: any coarse stage, plus
 * `"capture_seal"` (failure while sealing the captured filesystem/snapshot)
 * vs `"acceptance"` (acceptance-time failure). These two exist ONLY as failure
 * discriminators — never as progress stages. On the wizard terminal ack the
 * field is an OPTIONAL diagnostic refinement of `reason`, never a substitute
 * for it.
 */
export const WIZARD_FAILURE_STAGES = [
  ...WIZARD_STAGES,
  "capture_seal",
  "acceptance",
] as const;
export const wizardFailureStageSchema = z.enum(WIZARD_FAILURE_STAGES);
export type WizardFailureStage = z.infer<typeof wizardFailureStageSchema>;

export const CONTROL_DIRECTIVES = ["hold", "capture", "discard"] as const;
export const controlDirectiveSchema = z.enum(CONTROL_DIRECTIVES);
export type ControlDirective = z.infer<typeof controlDirectiveSchema>;

export const CANDIDATE_STATUSES = [
  "reported",
  "verifying",
  "accepted",
  "rejected",
  "expired",
] as const;
export const candidateStatusSchema = z.enum(CANDIDATE_STATUSES);
export type CandidateStatus = z.infer<typeof candidateStatusSchema>;

/** Outcome of one candidate's acceptance run (§3.7 body/response). */
export const ACCEPTANCE_STATUSES = ["accepted", "rejected"] as const;
export const acceptanceStatusSchema = z.enum(ACCEPTANCE_STATUSES);
export type AcceptanceStatus = z.infer<typeof acceptanceStatusSchema>;

/**
 * The ONLY legal job-terminal reasons for a wizard job (§3.8):
 *  - `discarded` — server directed discard;
 *  - `build_failed` — build/boot never reached holding;
 *  - `acceptance_failed_source_lost` — ADR-012 terminal branch (source lost
 *    AND acceptance failed);
 *  - `attempt_ended` — orderly end of the interactive attempt (publisher
 *    done / session ended).
 *
 * `"lease_expired"` is deliberately NOT a member: lease expiry is
 * SERVER-OWNED. The API's lease sweep transitions the attempt to `expired` and
 * revokes its bindings; the builder observes `409 fenced` on its next
 * renew/control call and tears down LOCALLY, without sending a terminal ack.
 * An expired-lease terminal ack is therefore unsendable — FENCING-4 would
 * `409` it because the lease is already dead — and the sweep alone moves the
 * attempt to `expired` (no builder ack required). Reason → job-terminal
 * projection: `discarded`/`attempt_ended` → `ended`;
 * `build_failed`/`acceptance_failed_source_lost` → `failed`; lease expiry →
 * server-owned `expired` (sweep, no builder ack). Server enforcement lands in
 * PR-1; PR-0 pins the schema + spec.
 */
export const TERMINAL_ACK_REASONS = [
  "discarded",
  "build_failed",
  "acceptance_failed_source_lost",
  "attempt_ended",
] as const;
export const terminalAckReasonSchema = z.enum(TERMINAL_ACK_REASONS);
export type TerminalAckReason = z.infer<typeof terminalAckReasonSchema>;

export const VERIFY_SESSION_STATUSES = [
  "pending",
  "active",
  "ended",
  "failed",
  "expired",
] as const;
export const verifySessionStatusSchema = z.enum(VERIFY_SESSION_STATUSES);
export type VerifySessionStatus = z.infer<typeof verifySessionStatusSchema>;

export const QUIESCE_MESSAGE_TYPES = [
  "quiesce",
  "quiesced",
  "unquiesce",
] as const;
export type QuiesceMessageType = (typeof QUIESCE_MESSAGE_TYPES)[number];

// ── Fencing (spec §1: FENCING-4 + the epoch cursor) ─────────────────────────

/** Error code every fencing violation returns: `409 { "error": "fenced" }`. */
export const FENCED_ERROR_CODE = "fenced" as const;

/**
 * Header carrying `lease_token` on ALL endpoints, GET and POST alike
 * (D2). Case-insensitive per HTTP; this is the canonical spelling, pinned
 * identically on the Rust side. Never a query param and never a body field —
 * the secret stays out of URLs, access logs, and body-logging/tracing
 * pipelines. Strict request bodies REJECT a `lease_token` key (tested).
 */
export const LEASE_TOKEN_HEADER = "X-Ato-Lease-Token" as const;

/**
 * Opaque lease secret, minted per claim generation alongside
 * `worker_claim_id` (≥ 32 bytes of entropy, base64url — but NO format promise
 * on the wire, so this schema is bounds-only). STORAGE IS HASH-ONLY: the
 * server persists a hash of the token, never the token itself (PR-1 wires
 * that; PR-0 only carries the type). Builders treat it as a secret: never log
 * it, never put it in URLs or request bodies — it travels ONLY in
 * `LEASE_TOKEN_HEADER`; the claim response (§3.1) is the ONLY message in
 * which the token appears in a JSON payload. Stable within a claim
 * generation — renew extends expiry, it does not rotate the token; a new
 * token ⇔ a new `worker_claim_id` — which for an interactive job only ever
 * arrives with a NEW attempt (new `subatt_`, ADR-008 v3.1), never as a
 * re-claim of this one.
 */
export const leaseTokenSchema = z.string().min(1).max(500);

/**
 * Monotonically increasing capture COMMAND CURSOR — an integer, NOT an id,
 * NOT a boolean, and NOT a claim-fencing field (B1). `0` = no capture has
 * ever been requested on this claim's job. Its role is message-specific
 * (spec §1.2): the control poll carries `observed_capture_epoch` (≥ 0,
 * accepted when observed ≤ server); candidate report and acceptance carry
 * `capture_epoch` (≥ 1, exact-match vs the candidate's epoch); renew /
 * progress / hold-ready / terminal ack carry NO epoch field.
 */
export const captureEpochSchema = z.number().int().min(0);

/** A capture-naming epoch (a capture command exists ⇒ epoch ≥ 1). */
export const captureEpochAtLeastOneSchema = z.number().int().min(1);

/**
 * FENCING-4 — the fencing 4-tuple EVERY builder-originated request after
 * claim MUST carry (control poll, lease renew, progress, hold-ready,
 * candidate report, candidate acceptance, terminal ack). The server compares
 * all four against its authoritative row with EXACT EQUALITY; any mismatch,
 * or an expired lease, rejects with `409 { "error": "fenced" }` and the
 * request has NO side effects.
 *
 * `capture_epoch` is NOT a member (B1): a builder that has not yet observed
 * the newest epoch is BEHIND, not impostored — a stale observation must not
 * fence an otherwise-valid claim, or the builder could never learn the new
 * epoch. This schema is `.strict()` so an epoch key smuggled into the tuple
 * is a type error (tested).
 *
 * Transport (uniform, GET and POST): `job_id` in the URL path only;
 * `lease_token` in `LEASE_TOKEN_HEADER` only; `submission_attempt_id` +
 * `worker_claim_id` as top-level body fields on POSTs / query params on the
 * control-poll GET. This object therefore NEVER appears as a wire body — it
 * is the server-side ASSEMBLED view (path + header + body/query) that PR-1
 * fences against; `fencedBodyBaseSchema` is what bodies actually carry.
 */
export const fencingTupleSchema = z
  .object({
    job_id: jobIdSchema,
    submission_attempt_id: submissionAttemptIdSchema,
    worker_claim_id: workerClaimIdSchema,
    lease_token: leaseTokenSchema,
  })
  .strict();
export type FencingTuple = z.infer<typeof fencingTupleSchema>;

/**
 * The FENCING-4 fields a POST body actually carries — `job_id` stays in the
 * path and `lease_token` in the header (D2), so bodies carry EXACTLY these
 * two, plus message fields. Every request-body schema below extends this and
 * is `.strict()`: a `lease_token` (or `job_id`) key appearing in any body is
 * a schema reject (mandatory test on both sides).
 */
export const fencedBodyBaseSchema = z.object({
  submission_attempt_id: submissionAttemptIdSchema,
  worker_claim_id: workerClaimIdSchema,
});
export type FencedBodyBase = z.infer<typeof fencedBodyBaseSchema>;

// ── ISO-8601 UTC timestamps on the wire ─────────────────────────────────────

/** ISO-8601 UTC (`...Z`) — e.g. `2026-07-22T09:15:00.000Z`. */
const isoUtcSchema = z.string().datetime();

// ── §3.1 Claim response extension ───────────────────────────────────────────

/**
 * `POST /v1/capsule-snapshots/jobs/claim` (existing; request body unchanged):
 * the per-job object in the response `jobs: [...]` gains these five fields,
 * present IFF the job kind is `"interactive_capture"` (optional otherwise, so
 * existing builders that never advertise the kind are untouched). PR-1 merges
 * this into the claim job payload built by
 * `src/services/snapshot_builder/jobs.ts`.
 *
 * `wire_contract_version` is a REQUIRED LITERAL (B3): any value other than
 * `WIRE_CONTRACT_VERSION` is a schema reject on both sides — version
 * mismatch fails closed at parse time.
 *
 * This is the ONLY message in which `lease_token` appears in JSON; every
 * subsequent request echoes it in `LEASE_TOKEN_HEADER` instead.
 */
export const wizardClaimJobExtensionSchema = z
  .object({
    wire_contract_version: z.literal(WIRE_CONTRACT_VERSION),
    submission_attempt_id: submissionAttemptIdSchema,
    worker_claim_id: workerClaimIdSchema,
    lease_token: leaseTokenSchema,
    /** Lease deadline; the builder must renew before this. */
    lease_expires_at: isoUtcSchema,
  })
  .strict();
export type WizardClaimJobExtension = z.infer<
  typeof wizardClaimJobExtensionSchema
>;

// ── §3.2 Lease renew ────────────────────────────────────────────────────────

/**
 * `POST /v1/capsule-snapshots/jobs/:job_id/lease/renew` — header
 * `LEASE_TOKEN_HEADER`; fencing FENCING-4; epoch: NONE (§1.2 — epoch plays no
 * role in renewal). Request body is EXACTLY the two body-carried fencing
 * fields, nothing else (strict). Failure: `409 fenced` (includes "lease
 * already expired" — an expired lease cannot be renewed). Per ADR-008 v3.1 an
 * interactive attempt is NEVER re-claimed: lease expiry marks the attempt
 * expired/failed, and a subsequent claim starts a NEW attempt from build,
 * minting a NEW `subatt_` + NEW `claim_`/token pair.
 */
export const leaseRenewRequestSchema = fencedBodyBaseSchema.strict();
export type LeaseRenewRequest = z.infer<typeof leaseRenewRequestSchema>;

/**
 * Renew response: the new deadline. The `lease_token` is stable within a
 * claim generation — renew extends expiry, never rotates the token.
 */
export const leaseRenewResponseSchema = z
  .object({ lease_expires_at: isoUtcSchema })
  .strict();
export type LeaseRenewResponse = z.infer<typeof leaseRenewResponseSchema>;

// ── §3.3 Control poll ───────────────────────────────────────────────────────

/**
 * `GET /v1/capsule-snapshots/jobs/:job_id/control` query params — the
 * FENCING-4 minus `job_id` (path) and `lease_token` (`LEASE_TOKEN_HEADER`;
 * never a query param — strict here so a `lease_token` query key is
 * rejected), plus the epoch cursor. Query values arrive as strings —
 * `observed_capture_epoch` is coerced then int-validated.
 *
 * Epoch rule (§1.2, B1): `observed_capture_epoch` is the highest epoch the
 * builder has observed (`0` if none). The server ACCEPTS
 * `observed <= server_epoch` — a stale observer is served the current
 * authoritative state; that is how it catches up (§1.3 test (a)) — and
 * REJECTS only `observed > server_epoch` with `409 fenced` (a builder cannot
 * have observed the future; treat as corrupt/forged state — §1.3 test (b)).
 */
export const controlPollQuerySchema = z
  .object({
    submission_attempt_id: submissionAttemptIdSchema,
    worker_claim_id: workerClaimIdSchema,
    observed_capture_epoch: z.coerce.number().int().min(0),
  })
  .strict();
export type ControlPollQuery = z.infer<typeof controlPollQuerySchema>;

/**
 * `pause_permitted` is the CAUSALITY CARRIER for the quiesce contract (§5):
 * the API sets it `true` for a given epoch only after it has received the
 * proxy's `quiesced { epoch, inflight: 0 }` ack. The builder MUST NOT
 * pause/freeze the guest for capture until it observes `pause_permitted:
 * true` at the capture epoch.
 *
 * `server_capture_epoch` is the current AUTHORITATIVE epoch and MAY exceed
 * the request's `observed_capture_epoch` (§1.3 test (a) — the schemas are
 * independent, so nothing ties the response epoch to the observed one).
 */
const controlHoldSchema = z
  .object({
    /** Keep the session alive and keep polling. */
    directive: z.literal("hold"),
    server_capture_epoch: captureEpochSchema,
    /** Server-side hold deadline; after it, expect `discard`. */
    hold_expires_at: isoUtcSchema,
    pause_permitted: z.boolean(),
  })
  .strict();

const controlCaptureSchema = z
  .object({
    /** Perform capture for `server_capture_epoch`. */
    directive: z.literal("capture"),
    /** ≥ 1 — names the capture command; the builder adopts it as observed. */
    server_capture_epoch: captureEpochAtLeastOneSchema,
    /**
     * The pre-minted candidate for this epoch (epoch ↔ candidate is 1:1);
     * the builder echoes it in the candidate report and in the acceptance
     * path (§3.7). Present ONLY with `directive: "capture"` (strict objects
     * reject it elsewhere).
     */
    candidate_id: candidateIdSchema,
    hold_expires_at: isoUtcSchema.optional(),
    pause_permitted: z.boolean(),
  })
  .strict();

const controlDiscardSchema = z
  .object({
    /**
     * Tear down without capturing; the attempt is over for this claim
     * (terminal ack `reason: "discarded"`, §3.8).
     */
    directive: z.literal("discard"),
    server_capture_epoch: captureEpochSchema,
    hold_expires_at: isoUtcSchema.optional(),
    pause_permitted: z.boolean(),
  })
  .strict();

export const controlResponseSchema = z.discriminatedUnion("directive", [
  controlHoldSchema,
  controlCaptureSchema,
  controlDiscardSchema,
]);
export type ControlResponse = z.infer<typeof controlResponseSchema>;

// ── §3.4 Progress ───────────────────────────────────────────────────────────

/**
 * `POST /v1/capsule-snapshots/jobs/:job_id/progress` — header
 * `LEASE_TOKEN_HEADER`; fencing FENCING-4; epoch: NONE (§1.2). Body is the
 * two fencing fields + `stage` (coarse enum ONLY — never
 * `capture_seal`/`acceptance`). Monotonic advance is not enforced on the wire
 * (retries/restarts within a claim may repeat a stage). Response `200 {}`.
 */
export const progressRequestSchema = fencedBodyBaseSchema
  .extend({ stage: wizardStageSchema })
  .strict();
export type ProgressRequest = z.infer<typeof progressRequestSchema>;

// ── §3.5 Hold-ready report ──────────────────────────────────────────────────

/**
 * Same charset/limits as the existing `agent_id` (string 1..120). Length is
 * measured in **UTF-16 code units** — zod's `.min()/.max()` count
 * `String.length` (UTF-16), so an astral scalar counts as 2. The Rust mirror
 * (`HoldReadyRequest::validate`) uses `encode_utf16().count()` to match, so a
 * string gets one verdict on both sides of the seam.
 */
const builderLocalIdSchema = z.string().min(1).max(120);

/**
 * `POST /v1/capsule-snapshots/jobs/:job_id/hold-ready` — sent once when the
 * app is up and the builder enters `holding`. Header `LEASE_TOKEN_HEADER`;
 * fencing FENCING-4; epoch: NONE (§1.2). Body is the two fencing fields + the
 * four locator fields. Response `200 {}`.
 *
 * DELIBERATELY ABSENT (ADR-004, SSRF): there is NO self-reported upstream
 * URL/host/address field, and the api MUST reject unknown fields here
 * (`.strict()`). The api derives the proxy upstream itself from
 * `(builder_id, slot_id, session_id, guest_port)` against its own registry of
 * builder ingress addresses — a builder can never point the proxy at an
 * arbitrary URL.
 */
export const holdReadyRequestSchema = fencedBodyBaseSchema
  .extend({
    /** Stable builder identity. */
    builder_id: builderLocalIdSchema,
    /** Slot on that builder hosting the held session. */
    slot_id: builderLocalIdSchema,
    /** Builder-local session identity for the held app. */
    session_id: builderLocalIdSchema,
    /** Port inside the guest the app listens on. */
    guest_port: z.number().int().min(1).max(65535),
  })
  .strict();
export type HoldReadyRequest = z.infer<typeof holdReadyRequestSchema>;

// ── §3.6 Candidate report ───────────────────────────────────────────────────

/**
 * `POST /v1/capsule-snapshots/jobs/:job_id/candidates` — reports a SEALED
 * candidate after a `capture` directive completes at seal. A capture that
 * fails BEFORE seal produces no candidate report: with the source VM alive
 * the attempt simply returns to `holding` and resumes polling; only a
 * terminal condition goes through the ack (§3.8).
 *
 * Header `LEASE_TOKEN_HEADER`; fencing FENCING-4. Epoch rule (§1.2, B1):
 * body `capture_epoch` (≥ 1) must EXACTLY equal the epoch of the candidate
 * named by `candidate_id` — the epoch here is a command echo, not a fencing
 * member; a report for a superseded epoch is `409 fenced` (§1.3 tests
 * (c)/(d)).
 */
export const candidateReportRequestSchema = fencedBodyBaseSchema
  .extend({
    capture_epoch: captureEpochAtLeastOneSchema,
    /**
     * Must equal the id the control channel delivered for this epoch (the
     * server cross-checks the epoch ↔ candidate 1:1 mapping).
     */
    candidate_id: candidateIdSchema,
    /** THE canonical identity of the captured execution (spec §6 rule). */
    execution_id: z.string().min(1).max(200),
    /** Sealed snapshot produced for this candidate. */
    snapshot_id: z.string().min(1).max(200),
    /** Same semantics as the existing sealed-ack `artifact_location`. */
    artifact_location: z.string().min(1).max(500),
    /**
     * `true` ⇒ the live session died/was destroyed during or after capture
     * (ADR-012 `accepting_source_lost`); the candidate is still reportable
     * but no further captures can come from this claim without a fresh
     * launch.
     */
    source_lost: z.boolean(),
  })
  .strict();
export type CandidateReportRequest = z.infer<
  typeof candidateReportRequestSchema
>;

export const candidateReportResponseSchema = z
  .object({
    candidate_id: candidateIdSchema,
    status: candidateStatusSchema,
  })
  .strict();
export type CandidateReportResponse = z.infer<
  typeof candidateReportResponseSchema
>;

// ── §3.7 Candidate acceptance (NEW endpoint — NOT a job-terminal ack) ───────

/**
 * D3 acceptance-receipt ENVELOPE — a versioned envelope, NOT a pinned field
 * list. `receipt` is a REQUIRED OPAQUE JSON OBJECT: its payload schema is
 * defined as a shared type in ato#1088 (post-Gate-0); until then BOTH sides
 * validate ONLY the envelope (literal + "is an object"), never individual
 * payload keys. The earlier 9-key required core from the seam round is
 * SUPERSEDED and its pinning tests are removed.
 */
export const ACCEPTANCE_RECEIPT_SCHEMA_ID = "ato.snapshot-acceptance/v1" as const;

export const acceptanceReceiptEnvelopeSchema = z
  .object({
    receipt_schema: z.literal(ACCEPTANCE_RECEIPT_SCHEMA_ID),
    /** Opaque payload — validated only as "is a JSON object" until ato#1088. */
    receipt: z.record(z.unknown()),
  })
  .strict();
export type AcceptanceReceiptEnvelope = z.infer<
  typeof acceptanceReceiptEnvelopeSchema
>;

/**
 * `POST /v1/capsule-snapshots/jobs/:job_id/candidates/:candidate_id/acceptance`
 * (NEW endpoint, B2) — reports the outcome of the acceptance run
 * (disposable-restore validation, ato#1088) for ONE candidate.
 *
 * THIS DOES NOT TERMINATE THE JOB. With the source VM available, the attempt
 * returns to `holding` after acceptance — whether accepted (publisher may
 * retake) or rejected (candidate discarded, re-capture possible) — per the
 * design doc §5 state machine and ADR-012. Only the `accepting_source_lost` +
 * acceptance-failure branch ends the attempt, and that goes through the
 * terminal ack (§3.8, `acceptance_failed_source_lost`).
 *
 * Header `LEASE_TOKEN_HEADER`; fencing FENCING-4. `candidate_id` is in the
 * PATH, never the body (strict → a body `candidate_id` key is rejected).
 * Epoch rule (§1.2): body `capture_epoch` (≥ 1) must EXACTLY equal the epoch
 * of the path `candidate_id`.
 *
 * Discriminated on `status` (acceptance status enum §2):
 *  - `"accepted"` REQUIRES `acceptance_receipt` (envelope above) and admits
 *    no `failure_reason`;
 *  - `"rejected"` admits an OPTIONAL `failure_reason` and no receipt.
 * Both branches are `.strict()`, so the cross-branch field is a schema
 * reject, encoding "required iff accepted / absent when rejected" at the type
 * level.
 */
const candidateAcceptanceAcceptedSchema = fencedBodyBaseSchema
  .extend({
    capture_epoch: captureEpochAtLeastOneSchema,
    status: z.literal("accepted"),
    /** Evidence of the acceptance run — required when accepted. */
    acceptance_receipt: acceptanceReceiptEnvelopeSchema,
  })
  .strict();

const candidateAcceptanceRejectedSchema = fencedBodyBaseSchema
  .extend({
    capture_epoch: captureEpochAtLeastOneSchema,
    status: z.literal("rejected"),
    /**
     * Human-readable reason (builder truncates at 1800). `.max(2000)` counts
     * **UTF-16 code units** (`String.length`); the Rust mirror uses
     * `encode_utf16().count()` — one verdict on the seam.
     */
    failure_reason: z.string().max(2000).optional(),
  })
  .strict();

export const candidateAcceptanceRequestSchema = z.discriminatedUnion("status", [
  candidateAcceptanceAcceptedSchema,
  candidateAcceptanceRejectedSchema,
]);
export type CandidateAcceptanceRequest = z.infer<
  typeof candidateAcceptanceRequestSchema
>;

/**
 * Acceptance response — echoes the candidate and the acceptance outcome (the
 * candidate's own status moves to `accepted`/`rejected` per §2's candidate
 * status enum).
 */
export const candidateAcceptanceResponseSchema = z
  .object({
    candidate_id: candidateIdSchema,
    status: acceptanceStatusSchema,
  })
  .strict();
export type CandidateAcceptanceResponse = z.infer<
  typeof candidateAcceptanceResponseSchema
>;

// ── §3.8 Wizard terminal ack (restricted) ───────────────────────────────────

/**
 * `POST /v1/capsule-snapshots/jobs/:job_id/ack` — the EXISTING endpoint. For
 * `interactive_capture` jobs the body is THIS wizard terminal-ack payload
 * (discriminated by job kind at the route in PR-1; existing non-wizard acks
 * are untouched). Header `LEASE_TOKEN_HEADER`; fencing FENCING-4; epoch:
 * NONE (§1.2).
 *
 * The legacy `status: "sealed"` terminal ack is NOT used by
 * `interactive_capture` jobs (B2). There is no `accepted_candidate_id` and
 * no receipt on the terminal ack — candidate acceptance is §3.7's endpoint
 * and is not job-terminal. The types enforce this: this payload has NO
 * `status` / `accepted_candidate_id` / `acceptance_receipt` / `capture_epoch`
 * members, and `.strict()` makes each of those keys a schema reject
 * (tested). PR-1's `/ack` route wiring MUST refine the shared ack schema so
 * `status: "sealed"` is invalid when the job kind is `interactive_capture` —
 * i.e. parse wizard acks with THIS schema, never the legacy sealed shape.
 */
export const wizardTerminalAckRequestSchema = fencedBodyBaseSchema
  .extend({
    /** An ack must prove it is the CLAIMING agent (token is not enough). */
    agent_id: builderLocalIdSchema,
    /** The ONLY legal job-terminal reasons for a wizard job (§2). */
    reason: terminalAckReasonSchema,
    /** Optional diagnostic refinement of a failure reason (§2 note). */
    failure_stage: wizardFailureStageSchema.optional(),
    /**
     * As existing (builder truncates at 1800). `.max(2000)` counts **UTF-16
     * code units** (`String.length`); the Rust mirror uses
     * `encode_utf16().count()` so an astral scalar counts as 2 on both
     * sides — one verdict on the seam.
     */
    failure_reason: z.string().max(2000).optional(),
  })
  .strict();
export type WizardTerminalAckRequest = z.infer<
  typeof wizardTerminalAckRequestSchema
>;

// ── §4 Verify session (wire object, types only) ─────────────────────────────

/**
 * A verify session is an INDEPENDENT resource, 1:N per candidate (a candidate
 * may be verified zero or many times). Returned by future wizard-facing
 * routes (not builder routes). Deleting/expiring it never mutates the
 * candidate.
 */
export const verifySessionSchema = z
  .object({
    verify_session_id: verifySessionIdSchema,
    /** Parent candidate. */
    candidate_id: candidateIdSchema,
    /** `pending → active → ended`, or `failed`/`expired`. */
    status: verifySessionStatusSchema,
    /** Hard deadline. */
    expires_at: isoUtcSchema,
  })
  .strict();
export type VerifySession = z.infer<typeof verifySessionSchema>;

// ── §5 api ⇄ proxy quiesce contract (internal, types only) ──────────────────

/**
 * api → proxy: stop admitting new requests to the held session's upstream for
 * this capture epoch; drain in-flight. Transport (service binding / DO) is
 * PR-2; PR-0 fixes the shapes.
 */
export const quiesceMessageSchema = z
  .object({
    type: z.literal("quiesce"),
    epoch: captureEpochAtLeastOneSchema,
  })
  .strict();
export type QuiesceMessage = z.infer<typeof quiesceMessageSchema>;

/**
 * proxy → api: drain complete. `inflight` is the LITERAL 0 — an ack with
 * traffic still in flight is not a valid message. Only after receiving this
 * ack for epoch N may the api set `pause_permitted: true` in control
 * responses at epoch N (§3.3) — the causality is encoded in that ordering.
 *
 * Drain timeout is FAIL-CLOSED: if the proxy cannot reach `inflight: 0`
 * within the drain window, the api never sets `pause_permitted`, aborts the
 * capture for that epoch (the attempt returns to `holding` per ADR-007; a
 * later epoch may retry), and sends `unquiesce`. The system NEVER
 * force-captures under live traffic.
 */
export const quiescedMessageSchema = z
  .object({
    type: z.literal("quiesced"),
    epoch: captureEpochAtLeastOneSchema,
    inflight: z.literal(0),
  })
  .strict();
export type QuiescedMessage = z.infer<typeof quiescedMessageSchema>;

/** api → proxy: resume proxying (after capture completes or is aborted). */
export const unquiesceMessageSchema = z
  .object({
    type: z.literal("unquiesce"),
    epoch: captureEpochAtLeastOneSchema,
  })
  .strict();
export type UnquiesceMessage = z.infer<typeof unquiesceMessageSchema>;

export const quiesceProtocolMessageSchema = z.discriminatedUnion("type", [
  quiesceMessageSchema,
  quiescedMessageSchema,
  unquiesceMessageSchema,
]);
export type QuiesceProtocolMessage = z.infer<
  typeof quiesceProtocolMessageSchema
>;

// ── §7 capsule.toml declaration schema — JSON projection ────────────────────
//
// The TOML itself (`[cache.<name>]` / `[state.<name>]`) is parsed Rust-side
// (`wizard_wire.rs`, spec §7). The api serves/consumes this JSON PROJECTION of
// the declaration set: `{ cache: { <name>: {...} }, state: { <name>: {...} } }`
// with the SAME keys/values/rules as the TOML. Validation only — NOT consulted
// by any build path in PR-0.

/** Declaration name: `[a-z0-9_-]{1,40}`, unique across cache ∪ state. */
export const declarationNameSchema = z
  .string()
  .regex(/^[a-z0-9_-]{1,40}$/, {
    message: "name must match [a-z0-9_-]{1,40}",
  });

/**
 * Declared path — GUEST-ABSOLUTE (D1; design doc §1.2: declared surfaces are
 * absolute guest filesystem paths like `/var/cache/example-model` and
 * `/data`; there is no defined base to resolve a relative path against).
 * Identical validator on BOTH sides (`validate_declared_path` in
 * `wizard_wire.rs`):
 *  - MUST start with a SINGLE `/` (a leading `//` is rejected);
 *  - no scheme prefix (a non-absolute input like `file:///models` fails the
 *    leading-`/` rule; additionally any `:` before the first `/` is rejected
 *    as a scheme);
 *  - no backslashes anywhere;
 *  - no `//` anywhere and no empty segments;
 *  - no `.` or `..` segments;
 *  - no trailing `/` (an empty last segment);
 *  - non-empty beyond the leading `/` (bare `"/"` is rejected);
 *  - length ≤ 200 **UTF-16 code units** (`.max(200)` = `String.length`; the
 *    Rust mirror uses `encode_utf16().count()`, so a path holding astral
 *    scalars — 2 code units each — gets one verdict on both sides).
 *
 * Because every input that would need normalizing (`//`, `.`/`..`, trailing
 * `/`) is rejected here, the collision/nesting checks below run on the
 * absolute paths EXACTLY as declared — no normalization pass exists, so the
 * verdict cannot diverge from the Rust side (spec §7: one verdict on both
 * sides).
 */
export const declaredGuestAbsolutePathSchema = z
  .string()
  .min(1)
  .max(200)
  .superRefine((p, ctx) => {
    const firstSlash = p.indexOf("/");
    const firstColon = p.indexOf(":");
    if (firstColon !== -1 && (firstSlash === -1 || firstColon < firstSlash)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "path must not carry a scheme (':' before the first '/')",
      });
    }
    if (!p.startsWith("/")) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "path must be guest-absolute (start with a single '/')",
      });
      return; // segment rules below assume an absolute path
    }
    if (p.includes("\\")) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "path must not contain backslashes",
      });
    }
    const segments = p.slice(1).split("/");
    if (segments.some((seg) => seg === "")) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message:
          "path must not contain an empty segment (no leading '//', no '//', no trailing '/', no bare '/')",
      });
    }
    if (segments.some((seg) => seg === "." || seg === "..")) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "path must not contain '.' or '..' segments",
      });
    }
  });

/** `[cache.<name>]` — baked into the captured snapshot (declared cache surface). */
export const cacheDeclarationSchema = z
  .object({
    path: declaredGuestAbsolutePathSchema,
    capture: z.enum(["include", "exclude"]),
  })
  .strict();
export type CacheDeclaration = z.infer<typeof cacheDeclarationSchema>;

/**
 * `[state.<name>]` — never baked; runtime durable state (restore-time
 * binding, per the v1.6 durable-state rule). ONLY `snapshot = "exclude"` is
 * legal for state.
 */
export const stateDeclarationSchema = z
  .object({
    path: declaredGuestAbsolutePathSchema,
    snapshot: z.literal("exclude"),
    /** Free-form schema id, 1..60 chars, `[a-z0-9_.-]` — e.g. "sqlite". */
    schema: z
      .string()
      .regex(/^[a-z0-9_.-]{1,60}$/, {
        message: "schema must match [a-z0-9_.-]{1,60}",
      }),
  })
  .strict();
export type StateDeclaration = z.infer<typeof stateDeclarationSchema>;

/**
 * `a` strictly inside `b` (segment-wise), e.g. `/data/app.db` inside `/data`.
 * Inputs are pre-validated by `declaredGuestAbsolutePathSchema`, which
 * rejects trailing slashes / empty segments / dot segments — so this helper
 * is the exact logical twin of the Rust `path_is_nested_inside`
 * (`wizard_wire.rs`): no normalization on either side (spec §7: one verdict
 * on both sides).
 */
function pathNestedInside(a: string, b: string): boolean {
  return a.length > b.length && a.startsWith(`${b}/`);
}

/**
 * The full declaration set (JSON projection of spec §7). Cross-declaration
 * rules — computed on the GUEST-ABSOLUTE paths exactly as declared (no
 * normalization; normalizable inputs are all rejected by the path schema):
 *  - `<name>` unique across cache ∪ state (JSON records enforce per-section
 *    uniqueness; the cross-section collision is checked here).
 *  - no two declarations with identical paths;
 *  - no declaration's path nested inside another's, across ALL pairs
 *    (cache↔cache, cache↔state, state↔state) — any ancestor/descendant
 *    relation is a validation error. Nested surfaces (longest-prefix
 *    precedence etc.) are deferred to a future contract version.
 *
 * CAPTURE-REFUSAL DOMAIN: any filesystem write at capture time outside every
 * declared `[cache.*]`/`[state.*]` path is grounds for the capture to be
 * refused (enforced later; PR-0 only fixes the declared-path set — the
 * refusal domain is its complement).
 *
 * §7 ENVELOPE ASYMMETRY (intentional division of labor): this schema is
 * `.strict()` and rejects unknown TOP-LEVEL keys, whereas the Rust parser
 * (`parse_capture_declarations`) tolerates unknown top-level manifest tables.
 * That is not a divergence: the JSON projection validated here contains ONLY
 * the `cache`/`state` keys, produced by extracting those two tables from the
 * manifest — never by serializing the whole manifest. Both sides therefore
 * agree on the declaration set; only the envelope differs (a full manifest
 * Rust-side vs. the two-table projection api-side).
 */
export const captureDeclarationsSchema = z
  .object({
    cache: z.record(declarationNameSchema, cacheDeclarationSchema).optional(),
    state: z.record(declarationNameSchema, stateDeclarationSchema).optional(),
  })
  .strict()
  .superRefine((decls, ctx) => {
    const cache = Object.entries(decls.cache ?? {});
    const state = Object.entries(decls.state ?? {});
    // Name uniqueness across cache ∪ state.
    const stateNames = new Set(state.map(([name]) => name));
    for (const [name] of cache) {
      if (stateNames.has(name)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["state", name],
          message: `name "${name}" is declared in both [cache.*] and [state.*]`,
        });
      }
    }
    // Identical paths (any two declarations).
    const all = [
      ...cache.map(([name, d]) => ({ section: "cache" as const, name, path: d.path })),
      ...state.map(([name, d]) => ({ section: "state" as const, name, path: d.path })),
    ];
    const seenPaths = new Map<string, string>();
    for (const d of all) {
      const prior = seenPaths.get(d.path);
      if (prior !== undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: [d.section, d.name, "path"],
          message: `path "${d.path}" duplicates ${prior}`,
        });
      } else {
        seenPaths.set(d.path, `[${d.section}.${d.name}]`);
      }
    }
    // Nesting between ANY two declarations — cache↔cache, cache↔state,
    // state↔state alike (spec §7 rule). Identical paths are handled above; a
    // nesting is a strict ancestor/descendant relation (`pathNestedInside`
    // requires the longer path to extend the shorter at a segment boundary).
    for (let i = 0; i < all.length; i++) {
      for (let j = i + 1; j < all.length; j++) {
        const a = all[i];
        const b = all[j];
        if (pathNestedInside(a.path, b.path) || pathNestedInside(b.path, a.path)) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: [a.section, a.name, "path"],
            message: `path "${a.path}" ([${a.section}.${a.name}]) and "${b.path}" ([${b.section}.${b.name}]) nest`,
          });
        }
      }
    }
  });
export type CaptureDeclarations = z.infer<typeof captureDeclarationsSchema>;
