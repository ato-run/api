import { sql } from "drizzle-orm";
import type { Database } from "../../db";
import { portableBundleVerificationReportSchema } from "../capsule_bundle";
import {
  validateFormationSourceEvidenceForSource,
  validateFormationResultV2,
  type FormationSourceV1,
  type FormationResultV2,
} from "../formation/contract_v1";

/** Evidence from the immutable Formation attempt, not from an import request. */
export type PrivatePortableCandidate = {
  jobId: string;
  attemptId: string;
  derivationRef: string;
  bundleId: string;
  bundleOwner: string;
  bundleDigest: string;
  bundleContractRef: string | null;
  bundleStatus: string;
  bundleProfile: string | null;
  bundleReportJson: string | null;
  jobOwner: string | null;
  computeId: string | null;
  jobStatus: string | null;
  jobJson: string | null;
  currentFence: number | null;
  attemptFence: number | null;
  attemptStatus: string | null;
  resultId: string | null;
  resultJson: string | null;
  resultFence: number | null;
  resultCompute: string | null;
  grantOwner: string | null;
  grantCompute: string | null;
  sourceJob: string | null;
  archiveDigest: string | null;
  revokedAt: string | null;
};

export type PrivatePortableAdmission =
  | { kind: "not_private" }
  | { kind: "blocked" }
  | {
      kind: "admitted";
      jobId: string;
      resultId: string;
      derivationRef: string;
    };

type PrivateJob = {
  policy?: {
    private_isolated?: unknown;
    network?: unknown;
    publish_enabled?: unknown;
  };
  source?: {
    kind?: unknown;
    archive_ref?: unknown;
    expected_archive_digest?: unknown;
    expected_source_tree_digest?: unknown;
    subdirectory?: unknown;
  };
  requested_outputs?: unknown;
};

/**
 * Preserve the exact source grant through a portable bundle. A candidate is
 * recorded before validation completes, so the accepted result and its
 * current attempt are mandatory. Never treat a missing or corrupt grant as an
 * ordinary public bundle. A caller must choose a job when several grants name
 * the same bundle; guessing would make later revocation ambiguous.
 */
export function evaluatePrivatePortableAdmission(
  rows: PrivatePortableCandidate[],
  input: {
    ownerId: string;
    bundleId: string;
    derivationRef: string;
    jobId?: string;
  },
): PrivatePortableAdmission {
  if (rows.length > 16) return { kind: "blocked" };
  const privateRows: Array<{ row: PrivatePortableCandidate; job: PrivateJob }> =
    [];
  for (const row of rows) {
    let job: PrivateJob;
    try {
      job = JSON.parse(row.jobJson ?? "");
      if (
        !job ||
        typeof job !== "object" ||
        Array.isArray(job) ||
        !job.policy ||
        typeof job.policy !== "object" ||
        Array.isArray(job.policy)
      )
        return { kind: "blocked" };
    } catch {
      return { kind: "blocked" };
    }
    if (
      job.policy.private_isolated !== undefined &&
      job.policy.private_isolated !== true
    )
      return { kind: "blocked" };
    if (job.policy.private_isolated === true) privateRows.push({ row, job });
  }
  if (!privateRows.length) return { kind: input.jobId ? "blocked" : "not_private" };
  // A failed Formation may have uploaded the exact same bundle before its
  // result was rejected. It grants no execution authority and must not make
  // a later accepted attempt ambiguous. Pending, inconsistent, or accepted
  // candidates still participate in the ambiguity check and fail closed.
  const selected = privateRows.filter(({ row }) =>
    (input.jobId === undefined || row.jobId === input.jobId) &&
    !(row.jobStatus === "failed" && row.attemptStatus === "failed" && row.resultId === null),
  );
  if (new Set(selected.map(({ row }) => row.jobId)).size !== 1)
    return { kind: "blocked" };
  const accepted = selected.filter(({ row }) => row.resultId !== null);
  if (accepted.length !== 1) return { kind: "blocked" };
  const { row, job } = accepted[0];
  let result: FormationResultV2;
  let report: ReturnType<typeof portableBundleVerificationReportSchema.parse>;
  try {
    result = JSON.parse(row.resultJson ?? "") as FormationResultV2;
    if (
      !result ||
      typeof result !== "object" ||
      Array.isArray(result) ||
      !validateFormationResultV2(result).ok
    )
      return { kind: "blocked" };
    report = portableBundleVerificationReportSchema.parse(
      JSON.parse(row.bundleReportJson ?? ""),
    );
  } catch {
    return { kind: "blocked" };
  }
  if (
    row.bundleId !== input.bundleId ||
    row.bundleOwner !== input.ownerId ||
    row.bundleStatus !== "ready" ||
    row.bundleProfile !== "ato.portable-application/1" ||
    report.bundle_sha256 !== row.bundleDigest ||
    report.root_contract_ref !== row.bundleContractRef ||
    !report.workspace ||
    report.required_bindings.length !== 0 ||
    row.jobOwner !== input.ownerId ||
    row.grantOwner !== input.ownerId ||
    !row.computeId ||
    row.grantCompute !== row.computeId ||
    row.revokedAt !== null ||
    row.jobStatus !== "succeeded" ||
    row.attemptStatus !== "succeeded" ||
    row.currentFence === null ||
    row.attemptFence !== row.currentFence ||
    row.resultFence !== row.currentFence ||
    row.resultCompute !== row.computeId ||
    result.attempt_fence !== row.currentFence ||
    !row.resultId ||
    !row.sourceJob ||
    !row.archiveDigest ||
    job.policy?.network !== "denied" ||
    job.policy.publish_enabled !== false ||
    !Array.isArray(job.requested_outputs) ||
    job.requested_outputs.length !== 1 ||
    job.requested_outputs[0] !== "portable_application" ||
    job.source?.kind !== "uploaded_archive" ||
    job.source.archive_ref !== `formation-source-archive:${row.sourceJob}` ||
    job.source.expected_archive_digest !== row.archiveDigest ||
    !result.source_evidence ||
    !validateFormationSourceEvidenceForSource(
      job.source as FormationSourceV1,
      result.source_evidence,
    ).ok ||
    row.derivationRef !== input.derivationRef ||
    result.job_id !== row.jobId ||
    result.attempt_id !== row.attemptId ||
    result.contract_ref !== row.bundleContractRef ||
    result.derivation_ref !== row.derivationRef ||
    result.portable_bundle_sha256 !== row.bundleDigest ||
    result.portable_bundle_artifact_ref !== row.bundleId ||
    result.formation_kind !== "portable_v2" ||
    result.status !== "succeeded" ||
    result.verification_receipt?.bundle_sha256 !== row.bundleDigest ||
    result.outcomes.cleanup.state !== "succeeded" ||
    result.provenance.network_policy !== "denied" ||
    result.provenance.isolation !== "oci-network-none;native-pixel"
  )
    return { kind: "blocked" };
  const route = report.routes.find(
    (candidate) => candidate.derivation_ref === row.derivationRef,
  );
  if (
    !route ||
    route.realization !== "native_oci_container" ||
    route.session_surface?.kind !== "pixel_stream" ||
    route.state ||
    route.model_sets?.length
  )
    return { kind: "blocked" };
  return {
    kind: "admitted",
    jobId: row.jobId,
    resultId: row.resultId,
    derivationRef: row.derivationRef,
  };
}

export async function privatePortableAdmissionForBundle(
  db: Database,
  input: {
    ownerId: string;
    bundleId: string;
    derivationRef: string;
    jobId?: string;
  },
): Promise<PrivatePortableAdmission> {
  const bundle = await db.get<{ storageKey: string }>(sql`
    SELECT storage_key AS storageKey
    FROM capsule_bundles WHERE id=${input.bundleId}
  `);
  if (!bundle) return { kind: "blocked" };
  const rows = await db.all<PrivatePortableCandidate>(sql`
    SELECT c.job_id AS jobId, c.attempt_id AS attemptId, c.derivation_ref AS derivationRef,
      c.bundle_id AS bundleId, b.owner_user_id AS bundleOwner, b.transport_digest AS bundleDigest,
      b.root_contract_ref AS bundleContractRef, b.validation_status AS bundleStatus,
      b.profile AS bundleProfile, b.validator_report_json AS bundleReportJson,
      j.requested_by_user_id AS jobOwner,
      j.compute_id AS computeId, j.status AS jobStatus, j.job_json AS jobJson,
      j.current_attempt_fence AS currentFence, a.attempt_fence AS attemptFence, a.status AS attemptStatus,
      r.id AS resultId, r.result_json AS resultJson, r.attempt_fence AS resultFence,
      s.compute_id AS resultCompute, p.owner_user_id AS grantOwner,
      p.compute_id AS grantCompute, p.source_archive_job_id AS sourceJob,
      p.archive_digest AS archiveDigest, p.revoked_at AS revokedAt
    FROM formation_portable_candidates c
    JOIN capsule_bundles b ON b.id=c.bundle_id
    LEFT JOIN formation_jobs j ON j.id=c.job_id
    LEFT JOIN formation_attempts a ON a.id=c.attempt_id AND a.job_id=c.job_id
    LEFT JOIN formation_results r ON r.job_id=c.job_id AND r.attempt_id=c.attempt_id
    LEFT JOIN compute_schemas s ON s.id=r.compute_schema_id
    LEFT JOIN private_process_admissions p ON p.job_id=c.job_id
    WHERE c.bundle_id=${input.bundleId}
      AND (${input.jobId ?? null} IS NULL OR c.job_id=${input.jobId ?? null})
    LIMIT 17
  `);
  // Formation writes the immutable object before it records the candidate.
  // A newly visible artifact in that interval is not a public import grant.
  if (
    rows.length === 0 &&
    bundle.storageKey.startsWith("capsule-bundles/formation/")
  )
    return { kind: "blocked" };
  return evaluatePrivatePortableAdmission(rows, input);
}
