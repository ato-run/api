import { z } from "zod";
import {
  enforceHostedReceiptSchemaVersion,
  hostedContractVerificationReceiptObjectSchema,
  rustVerificationExecutionEvidenceSchema,
  sha256Ref,
} from "../capsule_bundle";
import { receiptObservationProblem } from "../contract_verification_receipt";
import { validateFormationResultV2, type FormationResultV2 } from "../formation/contract_v1";
import { canonicalJson } from "../execution_contract_v1";

/** A source-formed process has no portable bundle. The Runner still emits the
 * same Rust receipt schema and binds it to the exact Run and lease. */
export const processRunReceiptSchema =
  hostedContractVerificationReceiptObjectSchema
    .extend({
      bundle_sha256: z.never().optional(),
      execution: rustVerificationExecutionEvidenceSchema
        .extend({ request_id: z.string().min(1).max(200).optional() })
        .strict(),
    })
    .strict()
    .superRefine(enforceHostedReceiptSchemaVersion);

export type ProcessRunReceipt = z.infer<typeof processRunReceiptSchema>;
export type ProcessRunVerificationAssignment = {
  runId: string;
  leaseId: string;
  contractRef: string;
  derivationRef: string;
  /** The frozen K from the exact accepted Formation result, not the receipt. */
  contract: Record<string, unknown>;
};

/** Validate identity and complete evidence only. Rust evaluates K; this does
 * not repeat its semantic comparison in TypeScript. */
export function validateProcessRunReceipt(
  assignment: ProcessRunVerificationAssignment,
  value: unknown,
): { ok: true; receipt: ProcessRunReceipt; status: "verified" | "unverified" } | { ok: false; error: string } {
  let encoded: string | undefined;
  try {
    encoded = JSON.stringify(value);
  } catch {
    return { ok: false, error: "receipt_invalid" };
  }
  if (!encoded || new TextEncoder().encode(encoded).byteLength > 256 * 1024)
    return { ok: false, error: "receipt_size_invalid" };
  const parsed = processRunReceiptSchema.safeParse(value);
  if (!parsed.success) return { ok: false, error: "receipt_invalid" };
  const receipt = parsed.data;
  if (
    receipt.contract_ref !== assignment.contractRef ||
    receipt.derivation_ref !== assignment.derivationRef ||
    receipt.execution.run_id !== assignment.runId ||
    receipt.execution.lease_id !== assignment.leaseId ||
    receipt.execution.attempt_id !== assignment.leaseId ||
    receipt.execution.realization !== "process"
  ) return { ok: false, error: "receipt_assignment_mismatch" };

  const requirements = assignment.contract.requirements;
  if (!Array.isArray(requirements) || requirements.length === 0 || requirements.length > 64)
    return { ok: false, error: "contract_requirements_invalid" };
  const expected = requirements.map((entry: unknown) =>
    entry && typeof entry === "object" && !Array.isArray(entry)
      ? (entry as Record<string, unknown>).id : null,
  );
  if (expected.some((id) => typeof id !== "string" || !id) || new Set(expected).size !== expected.length)
    return { ok: false, error: "contract_requirements_invalid" };
  const actual = receipt.observations.map((observation) => observation.id);
  if (new Set(actual).size !== actual.length || actual.length !== expected.length ||
      actual.some((id) => !expected.includes(id)))
    return { ok: false, error: "receipt_observations_mismatch" };

  const allSatisfied = receipt.observations.every((observation) => observation.outcome === "satisfied");
  if (receipt.fully_satisfied !== allSatisfied)
    return { ok: false, error: "receipt_verdict_inconsistent" };
  if (allSatisfied && receiptObservationProblem(receipt.observations))
    return { ok: false, error: "receipt_evidence_missing" };
  return { ok: true, receipt, status: allSatisfied ? "verified" : "unverified" };
}

/** Extract only an exact process workspace from its immutable Formation result.
 * Null means no assignment is made: older and unsupported Schemas still start,
 * but cannot claim a verification receipt. Rust rechecks canonical K/D. */
export function processRunVerificationInput(
  resultJson: string,
  workspaceRef: string,
): {
  contractRef: string;
  derivationRef: string;
  frozenInputJson: string;
  sourceClosureRef: string;
} | null {
  let result: unknown;
  try {
    result = JSON.parse(resultJson);
  } catch {
    return null;
  }
  if (!result || typeof result !== "object" || Array.isArray(result)) return null;
  const value = result as Record<string, unknown>;
  if (value.protocol !== "ato.formation-result.v2") return null;
  try {
    if (!validateFormationResultV2(value as unknown as FormationResultV2).ok) return null;
  } catch {
    return null;
  }
  const frozen = value.frozen_verification_input;
  if (!frozen || typeof frozen !== "object" || Array.isArray(frozen)) return null;
  const input = frozen as Record<string, unknown>;
  if (
    input.schema !== "ato.frozen-verification-input/1" ||
    input.contract_ref !== value.contract_ref ||
    input.derivation_ref !== value.derivation_ref ||
    typeof value.contract_ref !== "string" ||
    typeof value.derivation_ref !== "string" ||
    typeof value.source_closure_ref !== "string" ||
    !/^sha256:[0-9a-f]{64}$/.test(value.source_closure_ref) ||
    !Array.isArray(value.state_slot_declarations) ||
    value.state_slot_declarations.length !== 0 ||
    !Array.isArray(value.realization_candidates) ||
    !value.realization_candidates.some((candidate: unknown) =>
      candidate && typeof candidate === "object" && !Array.isArray(candidate) &&
      (candidate as Record<string, unknown>).kind === "process" &&
      (candidate as Record<string, unknown>).workspace_materialization_ref === workspaceRef,
    )
  ) return null;
  const frozenInputJson = JSON.stringify(input);
  if (new TextEncoder().encode(frozenInputJson).byteLength > 256 * 1024) return null;
  return { contractRef: value.contract_ref, derivationRef: value.derivation_ref, sourceClosureRef: value.source_closure_ref, frozenInputJson };
}

type AssignmentRow = {
  run_id: string;
  lease_id: string;
  runner_id: string;
  compute_instance_id: string;
  compute_schema_id: string;
  materialization_ref: string;
  source_closure_ref: string;
  contract_ref: string;
  derivation_ref: string;
  frozen_input_json: string;
  status: "pending" | "verified" | "unverified" | "unknown";
  receipt_json: string | null;
  receipt_digest: string | null;
  lease_status: string;
  stop_requested_at: string | null;
  stopped_at: string | null;
  expires_at: string | null;
};

/** Runner-only lookup. The authenticated Runner must still own this exact lease
 * and the Run-to-lease binding must have completed. */
export async function readRunnerVerificationAssignment(
  db: D1Database,
  leaseId: string,
  runnerId: string,
): Promise<AssignmentRow | null> {
  return db.prepare(`SELECT v.*, l.status AS lease_status, l.stop_requested_at, l.stopped_at, l.expires_at
    FROM compute_run_contract_verifications v
    JOIN runner_leases l ON l.id=v.lease_id AND l.run_id=v.run_id AND l.runner_id=v.runner_id
    JOIN compute_instance_runs r ON r.run_id=v.run_id AND r.lease_id=v.lease_id
      AND r.compute_instance_id=v.compute_instance_id AND r.compute_schema_id=v.compute_schema_id
      AND r.workspace_ref=v.materialization_ref
    JOIN runner_devices d ON d.id=v.runner_id AND d.status='active' AND d.management_kind='ato_managed'
    WHERE v.lease_id=?1 AND v.runner_id=?2`).bind(leaseId, runnerId).first<AssignmentRow>();
}

/** Commit an exact Rust report once. Conflicting reports, a different Runner,
 * and reports that race a stop, route replacement or a terminal lease fail
 * closed. A byte-identical retry is idempotent even after later shutdown. */
export async function recordProcessRunReceipt(
  db: D1Database,
  input: { leaseId: string; runnerId: string; receipt: unknown },
): Promise<{ ok: true; status: "verified" | "unverified"; replayed: boolean } | { ok: false; error: string }> {
  const row = await readRunnerVerificationAssignment(db, input.leaseId, input.runnerId);
  if (!row) return { ok: false, error: "assignment_not_found" };
  let frozen: { contract?: unknown };
  try { frozen = JSON.parse(row.frozen_input_json) as { contract?: unknown }; }
  catch { return { ok: false, error: "assignment_invalid" }; }
  if (!frozen.contract || typeof frozen.contract !== "object" || Array.isArray(frozen.contract))
    return { ok: false, error: "assignment_invalid" };
  const verdict = validateProcessRunReceipt({
    runId: row.run_id, leaseId: row.lease_id, contractRef: row.contract_ref,
    derivationRef: row.derivation_ref, contract: frozen.contract as Record<string, unknown>,
  }, input.receipt);
  if (!verdict.ok) return verdict;
  const canonical = canonicalJson(verdict.receipt);
  const digest = await sha256Ref(new TextEncoder().encode(canonical).buffer as ArrayBuffer);
  if (row.status !== "pending") {
    if ((row.status === "verified" || row.status === "unverified") &&
        row.receipt_json === canonical && row.receipt_digest === digest)
      return { ok: true, status: row.status, replayed: true };
    return { ok: false, error: "receipt_conflict" };
  }
  const now = new Date().toISOString();
  const written = await db.prepare(`UPDATE compute_run_contract_verifications
    SET status=?1, receipt_json=?2, receipt_digest=?3, completed_at=?4
    WHERE run_id=?5 AND lease_id=?6 AND runner_id=?7 AND status='pending'
      AND EXISTS (SELECT 1 FROM runner_leases l JOIN runner_devices d ON d.id=l.runner_id
        JOIN compute_instance_runs r ON r.run_id=l.run_id AND r.lease_id=l.id
        JOIN runtime_routes route ON route.run_id=l.run_id AND route.lease_id=l.id AND route.runner_id=l.runner_id
        WHERE l.id=?6 AND l.runner_id=?7 AND l.status='ready' AND l.stop_requested_at IS NULL
          AND l.stopped_at IS NULL AND (l.expires_at IS NULL OR l.expires_at > ?4)
          AND d.status='active' AND d.management_kind='ato_managed' AND route.status='ready'
          AND NOT EXISTS (SELECT 1 FROM runtime_routes newer WHERE newer.instance_endpoint_id=route.instance_endpoint_id
            AND newer.generation>route.generation AND newer.status='ready'))`)
    .bind(verdict.status, canonical, digest, now, row.run_id, row.lease_id, row.runner_id).run();
  if (written.meta.changes === 1) return { ok: true, status: verdict.status, replayed: false };
  // Re-read after CAS: a concurrent identical retry converges, but a different
  // result, unknown state or lease that stopped first cannot become success.
  const after = await readRunnerVerificationAssignment(db, input.leaseId, input.runnerId);
  if (after && (after.status === "verified" || after.status === "unverified") &&
      after.receipt_json === canonical && after.receipt_digest === digest)
    return { ok: true, status: after.status, replayed: true };
  return { ok: false, error: after?.status === "pending" ? "assignment_no_longer_current" : "receipt_conflict" };
}

/** Owner-scoped exact-Run read. Missing legacy assignments and interrupted
 * pending work are reported explicitly; neither is a successful receipt. */
export async function readOwnedProcessRunReceipt(
  db: D1Database,
  input: { instanceId: string; runId: string; ownerId: string },
): Promise<{ run_id: string; status: string; receipt: unknown | null; receipt_digest: string | null } | null> {
  const row = await db.prepare(`SELECT r.run_id, v.status, v.receipt_json, v.receipt_digest,
    l.status AS lease_status, l.stop_requested_at, l.stopped_at, l.expires_at
    FROM compute_instance_runs r
    JOIN compute_instances i ON i.id=r.compute_instance_id AND i.owner_user_id=?3
    LEFT JOIN compute_run_contract_verifications v ON v.run_id=r.run_id AND v.lease_id=r.lease_id
    LEFT JOIN runner_leases l ON l.id=r.lease_id AND l.run_id=r.run_id
    WHERE r.compute_instance_id=?1 AND r.run_id=?2`)
    .bind(input.instanceId, input.runId, input.ownerId)
    .first<{ run_id: string; status: string | null; receipt_json: string | null; receipt_digest: string | null;
      lease_status: string | null; stop_requested_at: string | null; stopped_at: string | null; expires_at: string | null }>();
  if (!row) return null;
  let receipt: unknown = null;
  if (row.receipt_json !== null) {
    try { receipt = JSON.parse(row.receipt_json); }
    catch { return { run_id: row.run_id, status: "unknown", receipt: null, receipt_digest: null }; }
  }
  const terminal = row.stop_requested_at !== null || row.stopped_at !== null ||
    (row.expires_at !== null && Date.parse(row.expires_at) <= Date.now()) ||
    ["failed", "stopped", "cancelled", "expired"].includes(row.lease_status ?? "");
  const status = row.status === null ? "not_available" :
    row.status === "pending" && terminal ? "unknown" : row.status;
  return { run_id: row.run_id, status, receipt, receipt_digest: row.receipt_digest };
}
