/**
 * Diagnostics service (#38 v0) — derive a failure report from the runner's
 * existing failure callback.
 *
 * When a Connected Runner reports a run `failed` (POST /v1/runner-leases/:id/
 * status with `{ error: { code, message, log_tail? } }`), the API turns that
 * single payload into a DiagnosticReport: it classifies the runner's raw error
 * code into the AtoErrorClass vocabulary + a likely owner, stores the (already
 * runner-redacted) log tail as a content-addressed R2 chunk, and indexes the
 * report in D1. No new runner upload protocol is required for v0 — the runner
 * already captures + scrubs the log and already sends the failure callback; it
 * need only start attaching `log_tail`.
 *
 * The PWA's summary/manifest are derived from the indexed columns at read time.
 */

import { eq, inArray } from "drizzle-orm";
import { ulid } from "ulid";

import type { Bindings } from "../bindings";
import type { createDb } from "../db";
import { capsules, diagnosticReports, publishers, runs } from "../db/schema";
import { runDiagnosticsOptOut } from "./runner_data_policy";
import { redactSecretText } from "./source_import";

type Db = ReturnType<typeof createDb>;

/** The server-side redaction pass applied to ingested envelopes before any text
 *  is persisted. Bump when the redaction rules change so a stored report records
 *  honestly which pass scrubbed it. */
export const SERVER_REDACTION_VERSION = "server-v1" as const;

/** The ErrorReportEnvelope contract version this server understands. */
export const ENVELOPE_VERSION = "v1" as const;

/** Stream label for the runner's combined child log. The BoundedLog interleaves
 *  the capsule's stdout+stderr, so v0 surfaces it under one stream. */
export const RUNNER_LOG_STREAM = "stdout" as const;

const RETENTION_MS = 14 * 24 * 60 * 60 * 1000;

export interface FailureClassification {
  errorClass: string;
  likelyOwner: "toml" | "repo" | "ato" | "provider" | "user_env";
  severity: "warning" | "error" | "fatal";
  suggestedNextAction: string;
}

/**
 * Map a runner failure `code` (free-form strings emitted by the runner agent)
 * to the AtoErrorClass vocabulary + likely owner. Unknown codes pass through as
 * their own class with an `ato` default — honest over a forced bucket.
 */
export function classifyFailure(code: string): FailureClassification {
  switch (code) {
    case "spawn_failed":
      return {
        errorClass: "runtime_install_error",
        likelyOwner: "ato",
        severity: "error",
        suggestedNextAction:
          "The runner could not start the app process. Check the capsule's runtime requirements.",
      };
    case "exit_before_ready":
      return {
        errorClass: "process_crash",
        likelyOwner: "repo",
        severity: "fatal",
        suggestedNextAction:
          "The app exited before signaling readiness. Check the app's startup logs below.",
      };
    case "readiness_timeout":
      return {
        errorClass: "healthcheck_failed",
        likelyOwner: "repo",
        severity: "error",
        suggestedNextAction:
          "The app started but never signaled readiness in time. Confirm it binds its port and prints the readiness line.",
      };
    case "execution_id_unavailable":
      return {
        errorClass: "ato_internal_error",
        likelyOwner: "ato",
        severity: "error",
        suggestedNextAction:
          "The run produced no execution receipt. This is an Ato-side issue; please retry.",
      };
    case "unsupported_command":
    case "invalid_command":
      return {
        errorClass: "capsule_manifest_error",
        likelyOwner: "toml",
        severity: "error",
        suggestedNextAction:
          "The run request was malformed. Check the capsule manifest / source reference.",
      };
    case "consent_retry_exhausted":
    case "consent_report_failed":
    case "consent_verification_failed":
    case "consent_local_record_failed":
      return {
        errorClass: "permission_denied",
        likelyOwner: "user_env",
        severity: "error",
        suggestedNextAction:
          "The execution policy consent could not be completed. Re-run and approve the policy when prompted.",
      };
    case "stop_ack_timeout":
      return {
        errorClass: "ato_internal_error",
        likelyOwner: "ato",
        severity: "error",
        suggestedNextAction:
          "The runner did not acknowledge teardown in time. The run was closed out by the API.",
      };
    default:
      return {
        errorClass: code || "ato_internal_error",
        likelyOwner: "ato",
        severity: "error",
        suggestedNextAction: "Review the logs below to see what the run did before it failed.",
      };
  }
}

/** Hex SHA-256 of a string (content address for the log chunk). */
export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** R2 key for a report's single log chunk. Content-addressed + user-scoped. */
function chunkKeyFor(userId: string, reportId: string, sha: string): string {
  return `diagnostics/${userId}/${reportId}/chunks/${sha}.log`;
}

/** Best-effort "publisher/slug" for a capsule id (null if unresolved). */
async function resolveCapsuleRef(db: Db, capsuleId: string | null): Promise<string | null> {
  if (!capsuleId) return null;
  const rows = await db
    .select({ slug: capsules.slug, handle: publishers.handle })
    .from(capsules)
    .innerJoin(publishers, eq(capsules.publisherId, publishers.id))
    .where(inArray(capsules.id, [capsuleId]))
    .limit(1);
  const row = rows[0];
  return row ? `${row.handle}/${row.slug}` : null;
}

export interface CreateFailureReportInput {
  runId: string;
  leaseId: string | null;
  error: { code: string; message: string; log_tail?: string };
  /** Receipt id, when the run emitted one before failing. */
  executionId?: string | null;
}

/**
 * Create (seal) a diagnostic report for a failed run. Idempotent at the caller:
 * the runner-lease status handler only reaches `failed` once per lease (terminal
 * states reject further reports). Returns the new report id, or null when the
 * run can't be found / has no owner to scope reads to (anonymous runs get no
 * report). Never throws into the caller — diagnostics must not break the status
 * callback.
 */
export async function createFailureReport(
  db: Db,
  env: Bindings,
  input: CreateFailureReportInput,
): Promise<string | null> {
  try {
    const runRows = await db
      .select({
        userId: runs.userId,
        capsuleId: runs.capsuleId,
        executionId: runs.executionId,
      })
      .from(runs)
      .where(eq(runs.id, input.runId))
      .limit(1);
    const run = runRows[0];
    // Anonymous / local runs have no owner to scope reads to → no report.
    if (!run?.userId) return null;

    // Same ISSUE-08 gate as the explicit ingest path: a user_managed Runner
    // that has not opted in gets no report (and no R2 chunk) from its own
    // failure callback either. ato_managed Runners are never gated.
    if ((await runDiagnosticsOptOut(db, env, input.runId, run.userId)).denied) {
      return null;
    }

    const reportId = ulid();
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresIso = new Date(nowMs + RETENTION_MS).toISOString();
    const cls = classifyFailure(input.error.code);
    const capsuleRef = await resolveCapsuleRef(db, run.capsuleId ?? null);

    // Store the (already runner-redacted) log tail as a content-addressed chunk.
    let chunkSha: string | null = null;
    let chunkKey: string | null = null;
    let chunkBytes: number | null = null;
    const logTail = input.error.log_tail;
    if (logTail && logTail.length > 0) {
      chunkSha = await sha256Hex(logTail);
      chunkKey = chunkKeyFor(run.userId, reportId, chunkSha);
      chunkBytes = new TextEncoder().encode(logTail).length;
      await env.ARTIFACT_BUCKET.put(chunkKey, logTail, {
        httpMetadata: { contentType: "text/plain; charset=utf-8" },
      });
    }

    await db.insert(diagnosticReports).values({
      id: reportId,
      userId: run.userId,
      runId: input.runId,
      leaseId: input.leaseId ?? null,
      executionId: input.executionId ?? run.executionId ?? null,
      capsuleId: run.capsuleId ?? null,
      capsuleRef,
      status: "ready",
      severity: cls.severity,
      errorClass: cls.errorClass,
      likelyOwner: cls.likelyOwner,
      errorCode: input.error.code,
      errorMessage: input.error.message,
      firstFailure: input.error.message,
      suggestedNextAction: cls.suggestedNextAction,
      chunkSha256: chunkSha,
      chunkKey,
      chunkBytes,
      createdAt: nowIso,
      sealedAt: nowIso,
      expiresAt: expiresIso,
    });
    return reportId;
  } catch (err) {
    // Diagnostics are best-effort; a failure to record one must never fail the
    // runner's status callback.
    console.error("createFailureReport failed", err);
    return null;
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// ErrorReportEnvelope v1 ingest (write side, #38)
//
// The lease failure callback above derives a report from a minimal { code,
// message, log_tail }. A runner (Desktop/CLI/QA/Managed Cloud) that captured
// more context can instead POST a full ErrorReportEnvelope to
// POST /v1/diagnostics/reports. The server re-classifies, RE-redacts (the
// runner's redaction is defense-in-depth, never trusted), and seals the report
// synchronously: write the R2 chunk body, then insert the D1 index row directly
// as `ready` (no separate open/sealing transitions; an async seal is a future
// Queues slice).
// ─────────────────────────────────────────────────────────────────────────────

/** ErrorReportEnvelope v1 — the wire shape a runner submits for a failed run.
 *  All free text is server-redacted before it is persisted; the runner SHOULD
 *  pre-redact too, but the server never relies on that. */
export interface ErrorReportEnvelope {
  envelope_version?: string;
  /** info | warning | error | fatal. Falls back to the classifier's severity. */
  severity?: string;
  app?: {
    /** Resolved "publisher/slug" hint; the server prefers the run's own ref. */
    capsule_ref?: string | null;
    capsule_id?: string | null;
  } | null;
  runtime?: {
    /** e.g. "python3.12", "node20". */
    name?: string | null;
    version?: string | null;
    platform?: string | null;
  } | null;
  execution?: {
    /** Execution-receipt id (blake3) when the run emitted one. */
    execution_id?: string | null;
    lease_id?: string | null;
    exit_code?: number | null;
  } | null;
  error: {
    /** Runner failure code → classified into the AtoErrorClass vocabulary. */
    code: string;
    message: string;
    /** First observed failure line (redacted server-side before persisting). */
    first_failure?: string | null;
    /** Combined stdout/stderr tail (redacted + size-capped, stored in R2). */
    log_tail?: string | null;
  };
  context?: Record<string, unknown> | null;
  /** Runner's self-reported privacy posture (provenance only; the server still
   *  redacts). `redaction_version` here is the RUNNER's pass, not the server's. */
  privacy?: {
    redaction_version?: string | null;
    contains_user_data?: boolean | null;
  } | null;
}

/** Hard ceiling on a stored log chunk (after redaction). Mirrors the runner's
 *  bounded log intent — a runaway tail must not balloon R2 / the read body. */
const MAX_LOG_TAIL_BYTES = 256 * 1024;

const SEVERITIES: ReadonlySet<string> = new Set(["info", "warning", "error", "fatal"]);

/** Redact + size-cap a log tail server-side. Returns null for empty input. */
export function redactLogTail(input: string | null | undefined): string | null {
  if (!input) return null;
  const redacted = redactSecretText(input);
  const bytes = new TextEncoder().encode(redacted);
  if (bytes.length <= MAX_LOG_TAIL_BYTES) return redacted;
  // Keep the TAIL — the most recent output is what explains a failure.
  const tail = bytes.slice(bytes.length - MAX_LOG_TAIL_BYTES);
  return new TextDecoder().decode(tail);
}

export interface NormalizedEnvelope {
  severity: "info" | "warning" | "error" | "fatal";
  errorClass: string;
  likelyOwner: FailureClassification["likelyOwner"];
  errorCode: string;
  /** Redacted. */
  errorMessage: string;
  /** Redacted. */
  firstFailure: string | null;
  suggestedNextAction: string;
  /** Redacted + size-capped log body, or null when the envelope carried none. */
  logTail: string | null;
  executionId: string | null;
  leaseId: string | null;
  capsuleRefHint: string | null;
}

/**
 * Normalize an ErrorReportEnvelope into the persisted report fields: classify
 * the error code (reusing classifyFailure), redact every free-text field
 * server-side, and resolve severity (envelope override → classifier default).
 * Pure + synchronous so it is unit-testable without D1/R2.
 */
export function normalizeEnvelope(envelope: ErrorReportEnvelope): NormalizedEnvelope {
  const cls = classifyFailure(envelope.error.code);
  const severity =
    envelope.severity && SEVERITIES.has(envelope.severity)
      ? (envelope.severity as NormalizedEnvelope["severity"])
      : cls.severity;
  return {
    severity,
    errorClass: cls.errorClass,
    likelyOwner: cls.likelyOwner,
    errorCode: envelope.error.code,
    errorMessage: redactSecretText(envelope.error.message),
    firstFailure: envelope.error.first_failure
      ? redactSecretText(envelope.error.first_failure)
      : redactSecretText(envelope.error.message),
    suggestedNextAction: cls.suggestedNextAction,
    logTail: redactLogTail(envelope.error.log_tail),
    executionId: envelope.execution?.execution_id ?? null,
    leaseId: envelope.execution?.lease_id ?? null,
    capsuleRefHint: envelope.app?.capsule_ref ?? null,
  };
}

export type IngestOutcome =
  | { ok: true; reportId: string; status: "ready" }
  | {
      ok: false;
      error: "run_not_found" | "forbidden" | "seal_failed";
    }
  /** The run executes on a user_managed Runner whose owner has not opted in to
   *  central data/log diagnostics (ISSUE-08). Refused BEFORE anything is
   *  stored, so R2/D1 never receive the body. */
  | { ok: false; error: "data_opt_out" };

/**
 * Ingest + SEAL an ErrorReportEnvelope for a failed run. Synchronous seal-on-
 * upload (the Queues async path is deferred): redact → write the R2 chunk →
 * insert the D1 index row, walking status open→sealing→ready so a partial seal
 * is observable. The caller (route) has already authenticated the account and
 * MUST own `runId`; this re-checks ownership against runs.userId as the read
 * routes do, failing closed.
 */
export async function ingestFailureReport(
  db: Db,
  env: Bindings,
  userId: string,
  runId: string,
  envelope: ErrorReportEnvelope,
): Promise<IngestOutcome> {
  const runRows = await db
    .select({ userId: runs.userId, capsuleId: runs.capsuleId, executionId: runs.executionId })
    .from(runs)
    .where(eq(runs.id, runId))
    .limit(1);
  const run = runRows[0];
  if (!run) return { ok: false, error: "run_not_found" };
  // Ownership: a report is only ever scoped to the run's owner (read ACL parity).
  if (!run.userId || run.userId !== userId) return { ok: false, error: "forbidden" };

  // ISSUE-08 data/log opt-in: the run's own Runner decides. Only AFTER the
  // ownership check, so an unrelated caller cannot probe another account's
  // Runner policy through this response.
  const optOut = await runDiagnosticsOptOut(db, env, runId, run.userId);
  if (optOut.denied) return { ok: false, error: "data_opt_out" };

  const norm = normalizeEnvelope(envelope);
  const reportId = ulid();
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresIso = new Date(nowMs + RETENTION_MS).toISOString();
  const capsuleRef =
    (await resolveCapsuleRef(db, run.capsuleId ?? null)) ?? norm.capsuleRefHint;

  try {
    // open → sealing: write the redacted body to R2 first.
    let chunkSha: string | null = null;
    let chunkKey: string | null = null;
    let chunkBytes: number | null = null;
    if (norm.logTail && norm.logTail.length > 0) {
      chunkSha = await sha256Hex(norm.logTail);
      chunkKey = chunkKeyFor(userId, reportId, chunkSha);
      chunkBytes = new TextEncoder().encode(norm.logTail).length;
      await env.ARTIFACT_BUCKET.put(chunkKey, norm.logTail, {
        httpMetadata: { contentType: "text/plain; charset=utf-8" },
      });
    }

    // sealing → ready: index the now-immutable report.
    await db.insert(diagnosticReports).values({
      id: reportId,
      userId,
      runId,
      leaseId: norm.leaseId,
      executionId: norm.executionId ?? run.executionId ?? null,
      capsuleId: envelope.app?.capsule_id ?? run.capsuleId ?? null,
      capsuleRef,
      status: "ready",
      severity: norm.severity,
      errorClass: norm.errorClass,
      likelyOwner: norm.likelyOwner,
      errorCode: norm.errorCode,
      errorMessage: norm.errorMessage,
      firstFailure: norm.firstFailure,
      suggestedNextAction: norm.suggestedNextAction,
      envelopeVersion: ENVELOPE_VERSION,
      redactionVersion: SERVER_REDACTION_VERSION,
      chunkSha256: chunkSha,
      chunkKey,
      chunkBytes,
      createdAt: nowIso,
      sealedAt: nowIso,
      expiresAt: expiresIso,
    });
    return { ok: true, reportId, status: "ready" };
  } catch (err) {
    console.error("ingestFailureReport seal failed", err);
    return { ok: false, error: "seal_failed" };
  }
}
