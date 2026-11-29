/**
 * Portable launch-attempt lifecycle.
 *
 * An import row holds three different things that must not be conflated:
 *
 *   - the INSTANCE (selected K/D, saved-data head, bindings policy),
 *   - the CURRENT ATTEMPT (run_id / lease_id / verification_status /
 *     attempt_deadline_at), which is per-try and disposable, and
 *   - EVIDENCE (verification_receipt_json, plus last_verified_*), which is
 *     immutable once produced.
 *
 * A 'pending' attempt that can never finish — lease terminal, deadline gone,
 * job lost — used to block every later wake forever. This module owns the
 * single reconciliation path that turns such an attempt into an honest
 * 'interrupted' failure, from which a wake may start a FRESH attempt. A real
 * contract failure ('unsatisfied') stays terminal: retrying it from a wake
 * would manufacture evidence nobody observed.
 */

import { createDb } from "../db";
import type { Database } from "../db";
import { canonicalJson } from "./static_web/contract";
import { platformPorts } from "../core/platform_ports";
import { resolveReadyRoute } from "./runtime_routes/routes";
import {
  portableBundleVerificationReportSchema,
  splitRuntimeReadyEvidence,
} from "./capsule_bundle";

/** How long a launch+verify attempt may stay pending before it is declared
 * interrupted. Generous on purpose: lease claim, cold start, readiness and
 * observation all fit well inside it, and a shorter bound only trades a
 * permanent wedge for premature interruption during a slow-but-alive start. */
export const PORTABLE_ATTEMPT_DEADLINE_MS = 10 * 60_000;

/** Grace granted to a legacy pending row that predates attempt deadlines:
 * the deadline is stamped on first sight, never assumed already expired. */
const LEGACY_ATTEMPT_GRACE_MS = PORTABLE_ATTEMPT_DEADLINE_MS;

const TERMINAL_LEASE_STATUSES = new Set([
  "failed",
  "stopped",
  "expired",
  "revoked",
  "cancelled",
]);

interface PortableAttemptIdentity {
  id: string;
  bundle_id: string;
  bundle_sha256: string;
  root_contract_ref: string;
  selected_derivation_ref: string;
  run_id: string | null;
  lease_id: string | null;
}

interface PortableAttemptRow extends PortableAttemptIdentity {
  instance_id: string;
  session_kind: string;
  expires_at: string | null;
  stopped_at: string | null;
  sandbox_lease_id: string | null;
  sandbox_stopped_at: string | null;
  durable_lease_id: string | null;
  durable_stopped_at: string | null;
  run_status: string | null;
  verification_status: string;
  attempt_deadline_at: string | null;
  verification_failure_kind: string | null;
}

export interface PortableAttemptResolution {
  importId: string;
  verificationStatus: string;
  verificationFailureKind: string | null;
  /** True when this call moved a pending attempt to a terminal verdict. */
  interrupted: boolean;
}

async function loadAttemptRow(
  db: D1Database,
  importId: string,
): Promise<PortableAttemptRow | null> {
  // Both attempt tables belong to the platform's own placements; the joins
  // are resolved before the statement is built, and an installation without
  // those placements selects nulls and joins nothing.
  const trialJoin = await platformPorts().anonymousTrial.attemptJoin(
    "s",
    "i.run_id",
    "i.lease_id",
  );
  const durableJoin = await platformPorts().platformPlacement.attemptJoin(
    "d",
    "i.run_id",
    "i.lease_id",
  );
  return db
    .prepare(
      `SELECT i.id, i.bundle_id, i.bundle_sha256, i.root_contract_ref,
              i.selected_derivation_ref, i.run_id, i.lease_id,
              i.instance_id, i.session_kind, i.expires_at, i.stopped_at,
              i.verification_status, i.attempt_deadline_at, i.verification_failure_kind,
              ${trialJoin.columns},
              ${durableJoin.columns},
              r.status AS run_status
         FROM portable_application_imports i
         ${trialJoin.join}
         ${durableJoin.join}
         LEFT JOIN runs r ON r.id = i.run_id
        WHERE i.id = ?1`,
    )
    .bind(importId)
    .first<PortableAttemptRow>();
}

function interruptedReceipt(
  row: PortableAttemptIdentity,
  failure: string,
  extras: {
    requirementIds: string[];
    realization: string;
    executionEvidence: Record<string, unknown>;
  },
): string {
  return canonicalJson({
    schema: "ato.contract-verification-receipt/1",
    bundle_sha256: row.bundle_sha256,
    contract_ref: row.root_contract_ref,
    derivation_ref: row.selected_derivation_ref,
    target: { kind: "ato-run-hosted" },
    observations: extras.requirementIds.map((id) => ({
      id,
      outcome: "failed",
      failure,
    })),
    fully_satisfied: false,
    execution: {
      ...extras.executionEvidence,
      realization: extras.realization,
      run_id: row.run_id,
      lease_id: row.lease_id,
      attempt_interrupted: true,
    },
  });
}

/** Terminalize the import's pending attempt AND its still-active verification
 * job atomically, conditioned on the attempt identity so a verdict that raced
 * ahead of us is never overwritten. */
async function interruptAttempt(
  db: D1Database,
  row: PortableAttemptIdentity,
  failure: string,
): Promise<boolean> {
  const bundle = await db
    .prepare(
      `SELECT validator_report_json FROM capsule_bundles WHERE id = ?1`,
    )
    .bind(row.bundle_id)
    .first<{ validator_report_json: string | null }>();
  let requirementIds = ["runtime-execution"];
  let realization = "dynamic";
  try {
    const parsed = portableBundleVerificationReportSchema.safeParse(
      JSON.parse(bundle?.validator_report_json ?? "null"),
    );
    if (parsed.success) {
      if (parsed.data.requirement_ids.length > 0) {
        requirementIds = parsed.data.requirement_ids;
      }
      realization =
        parsed.data.routes.find(
          (route) => route.derivation_ref === row.selected_derivation_ref,
        )?.realization ?? realization;
    }
  } catch {
    // The bundle report was already validator-authenticated. A malformed row
    // here must still terminate the attempt honestly instead of polling
    // forever.
  }
  let executionEvidence: Record<string, unknown> = {};
  if (row.lease_id) {
    const lease = await db
      .prepare(
        `SELECT error_json, execution_evidence_json
           FROM runner_leases WHERE id = ?1`,
      )
      .bind(row.lease_id)
      .first<{
        error_json: string | null;
        execution_evidence_json: string | null;
      }>();
    if (lease?.error_json) {
      failure = `${failure}:${lease.error_json.slice(0, 1000)}`;
    }
    try {
      executionEvidence = lease?.execution_evidence_json
        ? (splitRuntimeReadyEvidence(JSON.parse(lease.execution_evidence_json))
            ?.execution ?? {})
        : {};
    } catch {
      executionEvidence = {};
    }
  }
  const receipt = interruptedReceipt(row, failure, {
    requirementIds,
    realization,
    executionEvidence,
  });
  const now = new Date().toISOString();
  // The platform placement marks its own interrupted attempt; a self-hosted
  // installation has none and contributes no statement.
  const interruptStatement =
    await platformPorts().platformPlacement.interruptStatement(db, {
      row,
      receipt,
      now,
    });
  const [importWrite] = await db.batch([
    db.prepare(
      `UPDATE portable_application_imports
          SET verification_status = 'failed',
              verification_receipt_json = ?2,
              verified_at = ?3,
              verification_failure_kind = 'interrupted',
              attempt_deadline_at = NULL,
              updated_at = ?3
        WHERE id = ?1 AND verification_status = 'pending'
          AND run_id IS ?4 AND lease_id IS ?5`,
    ).bind(row.id, receipt, now, row.run_id, row.lease_id),
    // Close only this attempt's job. A newer wake may have committed its
    // replacement between loading the old attempt and reaching this batch.
    db.prepare(
      `UPDATE portable_application_verification_jobs
          SET status = 'failed', verification_receipt_json = ?2,
              completed_at = ?3, updated_at = ?3
        WHERE import_id = ?1 AND run_id IS ?4 AND lease_id IS ?5 AND status IN ('queued', 'claimed')`,
    ).bind(row.id, receipt, now, row.run_id, row.lease_id),
    ...(interruptStatement ? [interruptStatement] : []),
  ]);
  return (importWrite.meta?.changes ?? 0) > 0;
}

/**
 * Bring a single import's pending attempt to a verdict if it can no longer
 * reach one. Safe to call on every read path; a no-op for non-pending rows
 * and for attempts still inside their deadline with a live lease and an
 * active job.
 */
export async function reconcilePortableImportAttempt(
  db: D1Database,
  importId: string,
): Promise<PortableAttemptResolution | null> {
  const row = await loadAttemptRow(db, importId);
  if (!row) return null;
  if (row.verification_status !== "pending") {
    return {
      importId: row.id,
      verificationStatus: row.verification_status,
      verificationFailureKind: row.verification_failure_kind,
      interrupted: false,
    };
  }
  const now = new Date();
  const nowIso = now.toISOString();

  // The attempt's lease died before verification: the control-plane terminal
  // status is the evidence; whether the writer was released is a separate
  // question the launch path answers through writer fencing.
  if (row.lease_id) {
    const lease = await db
      .prepare(`SELECT status FROM runner_leases WHERE id = ?1`)
      .bind(row.lease_id)
      .first<{ status: string }>();
    // A Sandbox reservation can be starting before the provider is ready.
    // Once ready, the same attempt must still own the current private route.
    // The platform answers whether that placement is one of its own.
    const sandboxLive = await platformPorts().anonymousTrial.liveAttempt({
      db,
      now: now.getTime(),
      leaseMissing: !lease,
      row: {
        instanceId: row.instance_id,
        sessionKind: row.session_kind,
        expiresAt: row.expires_at,
        stoppedAt: row.stopped_at,
        runId: row.run_id,
        leaseId: row.lease_id,
        sandboxLeaseId: row.sandbox_lease_id,
        sandboxStoppedAt: row.sandbox_stopped_at,
        runStatus: row.run_status,
      },
    });
    const durableLive = !lease && row.session_kind === "durable" && !row.stopped_at && row.durable_lease_id !== null &&
      !row.durable_stopped_at && (row.run_status === "starting" || (row.run_status === "ready" &&
        await platformPorts().platformPlacement.verificationRoute(db as unknown as Database, { instanceId: row.instance_id, runId: row.run_id, leaseId: row.lease_id }) !== null));
    if (!lease && !sandboxLive && !durableLive) {
      const interrupted = await interruptAttempt(db, row, "lease_missing");
      return {
        importId: row.id,
        verificationStatus: interrupted ? "failed" : row.verification_status,
        verificationFailureKind: interrupted
          ? "interrupted"
          : row.verification_failure_kind,
        interrupted,
      };
    }
    if (lease && TERMINAL_LEASE_STATUSES.has(lease.status)) {
      const interrupted = await interruptAttempt(
        db,
        row,
        `lease_${lease.status}`,
      );
      return {
        importId: row.id,
        verificationStatus: interrupted ? "failed" : row.verification_status,
        verificationFailureKind: interrupted
          ? "interrupted"
          : row.verification_failure_kind,
        interrupted,
      };
    }
  }

  // Every waiting state needs a deadline. A legacy pending row without one
  // gets stamped on first sight rather than being judged expired.
  if (!row.attempt_deadline_at) {
    await db
      .prepare(
        `UPDATE portable_application_imports
            SET attempt_deadline_at = ?2, updated_at = ?3
          WHERE id = ?1 AND verification_status = 'pending'
            AND attempt_deadline_at IS NULL`,
      )
      .bind(
        row.id,
        new Date(now.getTime() + LEGACY_ATTEMPT_GRACE_MS).toISOString(),
        nowIso,
      )
      .run();
    return {
      importId: row.id,
      verificationStatus: "pending",
      verificationFailureKind: null,
      interrupted: false,
    };
  }

  if (Date.parse(row.attempt_deadline_at) <= now.getTime()) {
    // The attempt outlived its deadline. If the lease is somehow still live,
    // ask for its stop so a wedged workload does not linger past its welcome.
    if (row.lease_id) {
      await db
        .prepare(
          `UPDATE runner_leases
              SET stop_requested_at = ?2, updated_at = ?2
            WHERE id = ?1
              AND status NOT IN ('failed', 'stopped', 'expired', 'revoked', 'cancelled')`,
        )
        .bind(row.lease_id, nowIso)
        .run();
    }
    const interrupted = await interruptAttempt(
      db,
      row,
      "attempt_deadline_exceeded",
    );
    return {
      importId: row.id,
      verificationStatus: interrupted ? "failed" : row.verification_status,
      verificationFailureKind: interrupted
        ? "interrupted"
        : row.verification_failure_kind,
      interrupted,
    };
  }

  // An attempt that produced a Run must own an active verification job.
  // Pending WITH a lease but no queued/claimed job can never be judged. A
  // pending row with no run/lease at all is the launch-blocked or pre-launch
  // state, which legitimately waits for the user — the deadline above still
  // bounds it.
  if (!row.run_id && !row.lease_id) {
    return {
      importId: row.id,
      verificationStatus: "pending",
      verificationFailureKind: null,
      interrupted: false,
    };
  }
  const activeJob = await db
    .prepare(
      `SELECT id FROM portable_application_verification_jobs
        WHERE import_id = ?1 AND status IN ('queued', 'claimed')
          AND run_id IS ?2 AND lease_id IS ?3
        LIMIT 1`,
    )
    .bind(row.id, row.run_id, row.lease_id)
    .first<{ id: string }>();
  if (!activeJob) {
    const interrupted = await interruptAttempt(
      db,
      row,
      "verification_job_missing",
    );
    return {
      importId: row.id,
      verificationStatus: interrupted ? "failed" : row.verification_status,
      verificationFailureKind: interrupted
        ? "interrupted"
        : row.verification_failure_kind,
      interrupted,
    };
  }

  return {
    importId: row.id,
    verificationStatus: "pending",
    verificationFailureKind: null,
    interrupted: false,
  };
}

/**
 * Terminalize an attempt because the VERIFIER could not complete it: an
 * observation relay kept failing, the provider timed out, or the agent gave up
 * before its deadline. The verifier states a typed reason; the receipt and the
 * `interrupted` failure kind are the same ones reconciliation would write, so
 * a wake may start a FRESH attempt and the user is never told that the app's
 * Contract failed when it was never observed.
 *
 * Identity-conditioned exactly like reconciliation: a verdict that raced ahead
 * of the agent is never overwritten, and an already-terminal attempt answers
 * `false` instead of being rewritten.
 */
export async function failPortableAttemptFromAgent(
  db: D1Database,
  input: {
    importId: string;
    bundleId: string;
    bundleSha256: string;
    rootContractRef: string;
    selectedDerivationRef: string;
    runId: string | null;
    leaseId: string | null;
    code: string;
    message?: string;
  },
): Promise<boolean> {
  const row: PortableAttemptIdentity = {
    id: input.importId,
    bundle_id: input.bundleId,
    bundle_sha256: input.bundleSha256,
    root_contract_ref: input.rootContractRef,
    selected_derivation_ref: input.selectedDerivationRef,
    run_id: input.runId,
    lease_id: input.leaseId,
  };
  const detail = input.message?.trim();
  const failure = detail
    ? `agent_${input.code}:${detail.slice(0, 200)}`
    : `agent_${input.code}`;
  return interruptAttempt(db, row, failure);
}

/** Reconcile by lease: called where a lease reaches a terminal status so a
 * pending attempt bound to it learns about the death immediately. */
export async function reconcilePortableImportForLease(
  db: D1Database,
  leaseId: string,
): Promise<PortableAttemptResolution | null> {
  const row = await db
    .prepare(
      `SELECT id FROM portable_application_imports
        WHERE lease_id = ?1 AND verification_status = 'pending'`,
    )
    .bind(leaseId)
    .first<{ id: string }>();
  if (!row) return null;
  return reconcilePortableImportAttempt(db, row.id);
}

/**
 * Periodic sweep: every pending attempt whose wait can no longer succeed is
 * terminalized, and orphaned jobs whose import already left pending are
 * closed so they neither re-claim nor hold the active-job slot. Bounded to a
 * small batch per call; the next tick continues where this one stopped.
 */
export async function sweepPortableImportAttempts(
  db: D1Database,
): Promise<{ reconciled: number }> {
  const now = new Date().toISOString();
  // Orphaned active jobs first: their deadline passed or their import left
  // pending without them. Closing them before reconciling imports avoids the
  // jobs themselves keeping an attempt artificially alive.
  await db
    .prepare(
      `UPDATE portable_application_verification_jobs
          SET status = 'failed', completed_at = ?1, updated_at = ?1
        WHERE status IN ('queued', 'claimed')
          AND (
            (deadline_at IS NOT NULL AND deadline_at <= ?1)
            OR import_id IN (
              SELECT id FROM portable_application_imports
               WHERE verification_status != 'pending'
            )
          )`,
    )
    .bind(now)
    .run();
  const pending = await db
    .prepare(
      `SELECT i.id
         FROM portable_application_imports i
         LEFT JOIN runner_leases l ON l.id = i.lease_id
        WHERE i.verification_status = 'pending'
          AND (
            (i.attempt_deadline_at IS NOT NULL AND i.attempt_deadline_at <= ?1)
            OR i.attempt_deadline_at IS NULL
            OR (i.lease_id IS NOT NULL AND l.id IS NULL)
            OR l.status IN ('failed', 'stopped', 'expired', 'revoked', 'cancelled')
          )
        ORDER BY i.updated_at ASC
        LIMIT 50`,
    )
    .bind(now)
    .all<{ id: string }>();
  let reconciled = 0;
  for (const row of pending.results ?? []) {
    const resolution = await reconcilePortableImportAttempt(db, row.id);
    if (resolution?.interrupted) reconciled += 1;
  }
  return { reconciled };
}
