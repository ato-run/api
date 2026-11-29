/**
 * Persisting the source a Formation actually built from.
 *
 * The worker fetches the archive, verifies the archive digest and the tree
 * digest, derives the Source Closure, and builds. That verified tree is the
 * right export origin — the bytes are already known-good at that moment, and
 * every later attempt to recover them (re-fetch a branch, re-resolve a tag,
 * re-read the serving artifact) would be recovering something else and calling
 * it the same thing.
 *
 * So this module records what the build consumed, into the tables that already
 * exist for exactly this: `source_revisions` for identity and
 * `source_materializations` for bytes. It introduces no third model. It also
 * does not vouch for anything — `findOrCreate*` record, and the verification
 * they assume was already done by the builder and is re-checked here for the
 * archive's presence and length.
 *
 * Three identities stay distinct throughout:
 *
 *   archive digest   one encoding of the tree, the `.tar.zst` bytes
 *   tree digest      the materialized tree
 *   source closure   tree digest + resolver contract + subdirectory
 *
 * Collapsing any pair would make two different things compare equal, which is
 * how the wrong source comes to be handed to somebody as "your code".
 */
import {
  SOURCE_RECEIPT_SCHEMA_V1,
  SourceRevisionError,
  findOrCreateSourceRevision,
  type SourceReceiptV1,
  computeReceiptDigest,
} from "../submission_wizard/source_revision";
import {
  SOURCE_MATERIALIZATION_RECEIPT_SCHEMA_V1,
  expectedObjectKey,
  type SourceMaterializationReceiptV1,
  type StoredArchive,
} from "../submission_wizard/materialization_intake";
import { findOrCreateSourceMaterialization } from "../submission_wizard/source_materialization";
import { SOURCE_ARCHIVE_FORMAT_V1 } from "../snapshot_builder/jobs";
import type {
  FormationSourceV1,
  FormationSourceEvidenceV1,
} from "./contract_v1";
import {
  validateFormationSourceEvidenceForSource,
  FORMATION_SOURCE_RESOLVERS,
} from "./contract_v1";
import { parseSourceMeasurements } from "../source_measurements";
import type { createDb } from "../../db";

type Db = ReturnType<typeof createDb>;

/** Why no source was recorded. Never a reason to record a guess instead. */
export type SourceEvidenceSkip =
  /** Pre-`source_evidence` result. Nothing to record, and nothing recoverable. */
  | "evidence_absent"
  /**
   * The job reused a closure someone else's build already produced. The bytes
   * belong to that build's evidence, not to this one — recording them here
   * would duplicate an identity under a second owner.
   */
  | "source_reused_existing_closure";

export type SourceEvidenceOutcome =
  | {
      recorded: true;
      sourceRevisionId: string;
      /** Absent when storage or the actual archive encoding is unconfirmed. */
      sourceMaterializationId: string | null;
    }
  | { recorded: false; skipped: SourceEvidenceSkip };

/**
 * Build the identity receipt for what this job's source WAS.
 *
 * Derived from the job's own source declaration — which named a commit or an
 * archive digest before the build started — combined with what the builder
 * measured. Deliberately not derived from the result alone: the result knows
 * the closure, and the closure does not know which repository it came from.
 */
function identityReceipt(
  source: FormationSourceV1,
  evidence: FormationSourceEvidenceV1,
): SourceReceiptV1 | null {
  if (source.kind === "git_hub") {
    const sha = source.resolved_commit_sha.toLowerCase();
    return {
      schema: SOURCE_RECEIPT_SCHEMA_V1,
      provider: "github",
      canonical_repository:
        `https://github.com/${source.owner}/${source.repository}`.toLowerCase(),
      // A branch moves and a tag can be re-pointed; the resolved commit is
      // what was actually read, and is what identity is keyed on.
      commit_algorithm: sha.length === 64 ? "sha256" : "sha1",
      resolved_commit_sha: sha,
      source_tree_digest: evidence.tree_digest,
      resolver_contract_version: evidence.resolver_contract_version,
    };
  }
  if (source.kind === "uploaded_archive") {
    // Uploaded code has no commit, so the archive digest stands in as the
    // resolved identity — matching the convention the authoring path already
    // uses (`ato-local://sha256/<hex>`). The transport-level upload id is
    // deliberately not used: two uploads of identical bytes are one source.
    const [algorithm, hex] = evidence.archive_digest.split(":");
    if (algorithm !== "sha256" || !hex) return null;
    return {
      schema: SOURCE_RECEIPT_SCHEMA_V1,
      provider: "local_archive",
      canonical_repository: `ato-local://sha256/${hex}`,
      commit_algorithm: "sha256",
      resolved_commit_sha: hex,
      source_tree_digest: evidence.tree_digest,
      resolver_contract_version: evidence.resolver_contract_version,
    };
  }
  return null;
}

/**
 * Record the source a completed Formation consumed.
 *
 * Returns rather than throws for the skip cases: a result without evidence is
 * not a failed build, and refusing to accept it would break every historical
 * and in-flight job for a feature that is purely additive. A malformed
 * evidence block is a different matter and reaches the caller as an error,
 * because the result already passed validation and should not have one.
 */
export async function recordFormationSourceEvidence(
  db: Db,
  input: {
    source: FormationSourceV1;
    evidence: FormationSourceEvidenceV1 | undefined;
    /** How the store answers "are these bytes really here, and how big?". */
    headArchive: (objectKey: string) => Promise<StoredArchive>;
    newRevisionId: () => string;
    newMaterializationId: () => string;
  },
): Promise<SourceEvidenceOutcome> {
  const { evidence } = input;
  if (!evidence) return { recorded: false, skipped: "evidence_absent" };
  if (input.source.kind === "existing_source_closure") {
    return { recorded: false, skipped: "source_reused_existing_closure" };
  }

  const checked = validateFormationSourceEvidenceForSource(
    input.source,
    evidence,
  );
  if (!checked.ok)
    throw new SourceRevisionError("SOURCE_RECEIPT_INVALID", checked.detail);

  const receipt = identityReceipt(input.source, evidence);
  if (!receipt) {
    throw new SourceRevisionError(
      "SOURCE_RECEIPT_INVALID",
      `cannot derive a source identity from a ${input.source.kind} job source`,
    );
  }

  const { revision } = await findOrCreateSourceRevision(db, {
    receipt,
    // Recomputed here rather than carried: this receipt is constructed in this
    // process, so a "reported" digest would only be this function agreeing
    // with itself.
    reportedReceiptDigest: computeReceiptDigest(receipt).digest,
    newId: input.newRevisionId,
  });

  // Identity is recorded even if the bytes cannot be confirmed. The two are
  // separate facts, and knowing WHICH source a build used is still true and
  // still useful when the archive has aged out of the store.
  const objectKey = expectedObjectKey(evidence.archive_digest);
  const stored = await input.headArchive(objectKey);
  const currentResolver = (
    FORMATION_SOURCE_RESOLVERS as readonly string[]
  ).includes(evidence.resolver_contract_version);
  // Current evidence digests the RAW transport (for GitHub, codeload tar.gz).
  // It does not upload a canonical source archive. Preserve identity and the
  // accepted result's measurements without inventing a tar.zst locator/format.
  if (
    stored === null ||
    (currentResolver &&
      stored.archiveFormatVersion !== SOURCE_ARCHIVE_FORMAT_V1)
  ) {
    return {
      recorded: true,
      sourceRevisionId: revision.id,
      sourceMaterializationId: null,
    };
  }
  if (!Number.isSafeInteger(stored.size) || stored.size < 0)
    throw new SourceRevisionError(
      "SOURCE_RECEIPT_INVALID",
      "stored archive length is invalid",
    );

  const materializationReceipt: SourceMaterializationReceiptV1 = {
    schema: SOURCE_MATERIALIZATION_RECEIPT_SCHEMA_V1,
    archive_format_version: SOURCE_ARCHIVE_FORMAT_V1,
    object_key: objectKey,
    size_bytes: stored.size,
    source_archive_digest: evidence.archive_digest,
    // Restated from the revision, and it must be the revision's: a
    // materialization claiming a different tree would let a reader verify
    // fetched bytes against the wrong expectation.
    source_tree_digest: revision.sourceTreeDigest,
    ...(parseSourceMeasurements(evidence) ?? {}),
  };

  const { materialization } = await findOrCreateSourceMaterialization(db, {
    sourceRevisionId: revision.id,
    receipt: materializationReceipt,
    newId: input.newMaterializationId,
  });

  return {
    recorded: true,
    sourceRevisionId: revision.id,
    sourceMaterializationId: materialization.id,
  };
}
