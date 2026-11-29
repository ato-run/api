/**
 * Which source produced the code an App is running RIGHT NOW.
 *
 * This is the one question Export code, Update code, Publish's source
 * attachment and any future "hand the current app code to an AI" all have to
 * agree on. They agree by all asking here.
 *
 * The hard part is not the joins — it is refusing to answer. Every plausible
 * shortcut to "the source" is wrong in a way that only shows up once an App
 * has been updated at least once:
 *
 *   `computes.origin_kind`   the lineage's ORIGIN. A Compute born from a
 *   `computes.origin_key`    GitHub repo and then updated from a local folder
 *                            still says `github_public` forever. Exporting
 *                            the repo would hand back code the App stopped
 *                            running.
 *   newest FormationResult   a built candidate is not an adopted one. A
 *   newest ComputeSchema     schema that was formed but never confirmed is
 *                            exactly the code the person did NOT choose.
 *   GitHub default HEAD      moves under us; the App is pinned to a commit.
 *   the served artifact      the build OUTPUT, not the source that made it.
 *
 * So resolution starts at `ComputeInstance.current_schema_id` — the schema the
 * instance actually adopted — and walks only links that were RECORDED at the
 * time. Where the chain breaks, the answer is `unavailable` with a reason, and
 * never a guess. Fail-closed here is cheap; a wrong answer hands somebody the
 * wrong code and calls it theirs.
 */
import { and, eq } from "drizzle-orm";

import type { Database } from "../../db";
import {
  capsuleRevisions,
  computeForks,
  computeSchemaProcessRealizations,
  computeSchemas,
  computeInstances,
  computes,
  formationJobs,
  formationResults,
  sourceMaterializations,
  sourceRevisions,
} from "../../db/schema";
import { SOURCE_ARCHIVE_FORMAT_V1 } from "../snapshot_builder/jobs";

/** The single error code the product surface reports for every break. */
export const SOURCE_EXPORT_UNAVAILABLE = "source_export_unavailable" as const;

/**
 * Why a source could not be resolved.
 *
 * Machine-readable and deliberately fine-grained: the API collapses all of
 * these to `source_export_unavailable`, but PR B (Formation source evidence)
 * and PR C (the export endpoint) need to tell "nobody ever recorded this" from
 * "the bytes are gone" from "the links contradict each other". Collapsing them
 * at this layer would erase the difference between a gap to fill and a bug.
 */
export type SourceUnavailableReason =
  | "instance_not_found"
  | "schema_not_found"
  /** Two or more FormationResults claim to have minted this one schema. */
  | "formation_link_ambiguous"
  /** The forward and reverse links name different FormationResults. */
  | "formation_link_conflict"
  | "formation_result_missing"
  | "formation_job_missing"
  | "formation_job_unreadable"
  /** The revision this schema realizes never recorded its source. */
  | "source_revision_unrecorded"
  | "source_revision_missing"
  /** The source is named but its bytes were never materialized (PR B). */
  | "materialization_missing";

/** Why a resolved source may still not be handed to this viewer. */
export type SourceNotPermittedReason =
  /** Sharing grants the right to RUN an App, never to take its code. */
  | "viewer_not_owner"
  /** A fork of somebody else's private or uploaded code. */
  | "fork_origin_not_public";

/** How the schema's source was established. */
export type SourceLineageKind = "formation" | "capsule_revision";

/**
 * What the source IS, as recorded — never as inferred.
 *
 * `provider` comes from `source_revisions`, whose CHECK constraint admits
 * `github`, `codeberg` and `local_archive`; a local upload canonicalizes to
 * `ato-local://sha256/<hex>`, so uploads and repos share one identity shape
 * rather than needing two code paths.
 */
export interface ResolvedSourceIdentity {
  sourceRevisionId: string;
  provider: string;
  canonicalRepository: string;
  commitAlgorithm: string;
  resolvedCommitSha: string;
  sourceTreeDigest: string;
  resolverContractVersion: string;
}

/** Where the frozen bytes are. Present only when they were materialized. */
export interface ResolvedSourceMaterialization {
  materializationId: string;
  archiveFormatVersion: string;
  sourceArchiveDigest: string;
  sourceArchiveObjectKey: string;
  sizeBytes: number;
}

/**
 * The Formation facts, when the schema was formed rather than imported.
 *
 * `sourceClosureRef` is the exact build identity — tree digest plus resolver
 * contract plus subdirectory — which is what makes an export reproducible
 * rather than merely plausible.
 */
export interface ResolvedFormationEvidence {
  formationResultId: string;
  formationJobId: string;
  sourceClosureRef: string;
  /** The verbatim `FormationSourceV1` from the job that was actually run. */
  jobSource: unknown;
}

export type ResolveCurrentSchemaSourceResult =
  | {
      outcome: "resolved";
      instanceId: string;
      computeId: string;
      schemaId: string;
      lineage: SourceLineageKind;
      identity: ResolvedSourceIdentity;
      materialization: ResolvedSourceMaterialization;
      formation: ResolvedFormationEvidence | null;
    }
  /**
   * Lineage resolved; this viewer may not have it.
   *
   * A distinct outcome from `unavailable` on purpose. Collapsing them would
   * make "you are not allowed this" indistinguishable from "this does not
   * exist", and PR C would have to re-derive the lineage it was just handed
   * in order to tell them apart.
   */
  | {
      outcome: "not_permitted";
      instanceId: string;
      schemaId: string;
      reason: SourceNotPermittedReason;
    }
  | { outcome: "unavailable"; reason: SourceUnavailableReason };

export interface ResolveCurrentSchemaSourceInput {
  instanceId: string;
  viewerUserId: string;
}

const unavailable = (
  reason: SourceUnavailableReason,
): ResolveCurrentSchemaSourceResult => ({ outcome: "unavailable", reason });

/**
 * Which FormationResult minted this schema, from the two links that can say so.
 *
 * Both are single-valued, for different reasons:
 *   forward  `formation_results.compute_schema_id`, under the UNIQUE partial
 *            index `idx_formation_results_compute_schema` (drizzle/0213).
 *            Note the index is NOT declared in `db/schema.ts`, so the drizzle
 *            model alone does not show it — the migration is the authority.
 *   reverse  `compute_schema_process_realizations`, keyed BY
 *            `compute_schema_id`. Exists only for process schemas.
 *
 * Neither is authoritative alone, and a static schema has only the forward
 * one. When both speak they must agree: a disagreement is a contradiction in
 * recorded provenance, and picking a winner would be inventing provenance
 * rather than reporting it.
 *
 * The ambiguity branch below is unreachable while that unique index stands.
 * It is kept because the index is the only thing making it so, it is invisible
 * to the ORM model, and the failure it guards — silently exporting one of two
 * candidate sources — is not one worth discovering in production.
 */
export async function resolveFormationLink(
  db: Database,
  schemaId: string,
): Promise<
  | { ok: true; formationResultId: string | null }
  | { ok: false; reason: SourceUnavailableReason }
> {
  const forward = await db
    .select({ id: formationResults.id })
    .from(formationResults)
    .where(eq(formationResults.computeSchemaId, schemaId));

  const distinctForward = [...new Set(forward.map((row) => row.id))];
  if (distinctForward.length > 1) {
    return { ok: false, reason: "formation_link_ambiguous" };
  }

  const [realization] = await db
    .select({ formationResultId: computeSchemaProcessRealizations.formationResultId })
    .from(computeSchemaProcessRealizations)
    .where(eq(computeSchemaProcessRealizations.computeSchemaId, schemaId))
    .limit(1);

  const forwardId = distinctForward[0] ?? null;
  const reverseId = realization?.formationResultId ?? null;

  if (forwardId && reverseId && forwardId !== reverseId) {
    return { ok: false, reason: "formation_link_conflict" };
  }
  return { ok: true, formationResultId: forwardId ?? reverseId };
}

/**
 * May this viewer be handed the bytes?
 *
 * Running and taking are different rights. An editor can use a shared App
 * without acquiring its owner's code, and forking somebody's App gives you a
 * running copy — not a download of source that was never yours to take. Only
 * a fork whose ORIGIN was public (`github_public`) is exempt, because that
 * code was already public before the fork existed.
 */
async function evaluateAccess(
  db: Database,
  input: {
    ownerUserId: string;
    viewerUserId: string;
    computeId: string;
    originKind: string;
  },
): Promise<SourceNotPermittedReason | null> {
  if (input.ownerUserId !== input.viewerUserId) return "viewer_not_owner";
  if (input.originKind !== "fork") return null;

  const [fork] = await db
    .select({ sourceComputeId: computeForks.sourceComputeId })
    .from(computeForks)
    .where(eq(computeForks.forkedComputeId, input.computeId))
    .limit(1);

  // A fork with no recorded origin cannot be shown to be public, so it is not.
  if (!fork?.sourceComputeId) return "fork_origin_not_public";

  const [origin] = await db
    .select({ originKind: computes.originKind })
    .from(computes)
    .where(eq(computes.id, fork.sourceComputeId))
    .limit(1);

  return origin?.originKind === "github_public" ? null : "fork_origin_not_public";
}

/**
 * Resolve the exact source behind an App's CURRENT schema.
 *
 * Returns a discriminated result rather than throwing: "there is no recorded
 * source" is an ordinary answer about the data, not an exceptional condition,
 * and callers must handle it explicitly rather than catch it by accident.
 */
export async function resolveCurrentSchemaSource(
  db: Database,
  input: ResolveCurrentSchemaSourceInput,
): Promise<ResolveCurrentSchemaSourceResult> {
  const [instance] = await db
    .select({
      id: computeInstances.id,
      ownerUserId: computeInstances.ownerUserId,
      computeId: computeInstances.computeId,
      currentSchemaId: computeInstances.currentSchemaId,
    })
    .from(computeInstances)
    .where(eq(computeInstances.id, input.instanceId))
    .limit(1);
  if (!instance) return unavailable("instance_not_found");

  // The schema is read by the instance's CURRENT pointer and nothing else.
  // Every forbidden inference is prevented by this single fact: no query in
  // this function orders by `created_at`, and none reads `origin_kind` or
  // `origin_key` for anything but the fork-origin permission check below.
  const [schema] = await db
    .select({
      id: computeSchemas.id,
      computeId: computeSchemas.computeId,
      capsuleRevisionId: computeSchemas.capsuleRevisionId,
    })
    .from(computeSchemas)
    .where(eq(computeSchemas.id, instance.currentSchemaId))
    .limit(1);
  if (!schema) return unavailable("schema_not_found");

  const [compute] = await db
    .select({ originKind: computes.originKind })
    .from(computes)
    .where(eq(computes.id, instance.computeId))
    .limit(1);
  if (!compute) return unavailable("schema_not_found");

  const denied = await evaluateAccess(db, {
    ownerUserId: instance.ownerUserId,
    viewerUserId: input.viewerUserId,
    computeId: instance.computeId,
    originKind: compute.originKind,
  });
  if (denied) {
    return {
      outcome: "not_permitted",
      instanceId: instance.id,
      schemaId: schema.id,
      reason: denied,
    };
  }

  const link = await resolveFormationLink(db, schema.id);
  if (!link.ok) return unavailable(link.reason);

  let formation: ResolvedFormationEvidence | null = null;
  if (link.formationResultId) {
    const [result] = await db
      .select({
        id: formationResults.id,
        jobId: formationResults.jobId,
        sourceClosureRef: formationResults.sourceClosureRef,
      })
      .from(formationResults)
      .where(eq(formationResults.id, link.formationResultId))
      .limit(1);
    if (!result) return unavailable("formation_result_missing");

    const [job] = await db
      .select({ id: formationJobs.id, jobJson: formationJobs.jobJson })
      .from(formationJobs)
      .where(eq(formationJobs.id, result.jobId))
      .limit(1);
    if (!job) return unavailable("formation_job_missing");

    let jobSource: unknown;
    try {
      jobSource = (JSON.parse(job.jobJson) as { source?: unknown }).source;
    } catch {
      return unavailable("formation_job_unreadable");
    }
    if (jobSource === undefined) return unavailable("formation_job_unreadable");

    formation = {
      formationResultId: result.id,
      formationJobId: job.id,
      sourceClosureRef: result.sourceClosureRef,
      jobSource,
    };
  }

  // Both lineages land on the same place for the BYTES: the revision this
  // schema realizes records the immutable source materialized for it.
  // Formation only adds the closure ref on top, which is why a formation-backed
  // schema with no recorded revision source is still unavailable rather than
  // "close enough".
  if (!schema.capsuleRevisionId) return unavailable("source_revision_unrecorded");
  const [revision] = await db
    .select({ sourceRevisionId: capsuleRevisions.sourceRevisionId })
    .from(capsuleRevisions)
    .where(eq(capsuleRevisions.id, schema.capsuleRevisionId))
    .limit(1);
  if (!revision) return unavailable("source_revision_unrecorded");
  if (!revision.sourceRevisionId) return unavailable("source_revision_unrecorded");

  const [sourceRevision] = await db
    .select({
      id: sourceRevisions.id,
      provider: sourceRevisions.provider,
      canonicalRepository: sourceRevisions.canonicalRepository,
      commitAlgorithm: sourceRevisions.commitAlgorithm,
      resolvedCommitSha: sourceRevisions.resolvedCommitSha,
      sourceTreeDigest: sourceRevisions.sourceTreeDigest,
      resolverContractVersion: sourceRevisions.resolverContractVersion,
    })
    .from(sourceRevisions)
    .where(eq(sourceRevisions.id, revision.sourceRevisionId))
    .limit(1);
  if (!sourceRevision) return unavailable("source_revision_missing");

  // Pinned to the canonical archive format rather than "whatever is newest":
  // a second encoding is a legitimate additional row, and choosing among them
  // by recency would make the exported bytes depend on when you asked.
  const [materialization] = await db
    .select({
      id: sourceMaterializations.id,
      archiveFormatVersion: sourceMaterializations.archiveFormatVersion,
      sourceArchiveDigest: sourceMaterializations.sourceArchiveDigest,
      sourceArchiveObjectKey: sourceMaterializations.sourceArchiveObjectKey,
      sizeBytes: sourceMaterializations.sizeBytes,
    })
    .from(sourceMaterializations)
    .where(
      and(
        eq(sourceMaterializations.sourceRevisionId, sourceRevision.id),
        eq(sourceMaterializations.archiveFormatVersion, SOURCE_ARCHIVE_FORMAT_V1),
      ),
    )
    .limit(1);
  if (!materialization) return unavailable("materialization_missing");

  return {
    outcome: "resolved",
    instanceId: instance.id,
    computeId: instance.computeId,
    schemaId: schema.id,
    lineage: formation ? "formation" : "capsule_revision",
    identity: {
      sourceRevisionId: sourceRevision.id,
      provider: sourceRevision.provider,
      canonicalRepository: sourceRevision.canonicalRepository,
      commitAlgorithm: sourceRevision.commitAlgorithm,
      resolvedCommitSha: sourceRevision.resolvedCommitSha,
      sourceTreeDigest: sourceRevision.sourceTreeDigest,
      resolverContractVersion: sourceRevision.resolverContractVersion,
    },
    materialization: {
      materializationId: materialization.id,
      archiveFormatVersion: materialization.archiveFormatVersion,
      sourceArchiveDigest: materialization.sourceArchiveDigest,
      sourceArchiveObjectKey: materialization.sourceArchiveObjectKey,
      sizeBytes: materialization.sizeBytes,
    },
    formation,
  };
}
