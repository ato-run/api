import type { Bindings } from "../../bindings";
import { createDb } from "../../db";
import { isApproved } from "../process_approvals/approvals";
import { loadOwnedGithubMaterializationEvidence } from "../submission_wizard/source_materialization_handoff";

/** An owner can inspect the exact evidence that an operator may approve.
 * Compressed length is not expanded length or file count: never synthesize
 * completed-upload measurements or grant Formation from these v1 receipts. */
export async function githubMaterializationAdmission(
  env: Bindings,
  ownerUserId: string,
  jobId: string,
) {
  const evidence = await loadOwnedGithubMaterializationEvidence(env, {
    ownerUserId,
    jobId,
  });
  const approved = await isApproved(
    createDb(env.DB),
    "source_archive",
    evidence.source_archive_digest,
  );
  return {
    environment: env.APP_ENV,
    ...evidence,
    status: approved ? ("approved" as const) : ("approval_required" as const),
    archive_reference_eligible: false as const,
    blocked_reasons: [
      ...(!approved ? ["source_archive_not_approved"] : []),
      "source_archive_measurements_unavailable",
    ],
    observed_file_count: null,
    observed_uncompressed_bytes: null,
    formation_started: false as const,
  };
}
