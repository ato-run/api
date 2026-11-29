/**
 * Track C — capsule snapshot builder job loop (#912), PR 1.
 *
 * The builder side of the snapshot job lifecycle. Enqueue is owned by Track B
 * (`POST /v1/capsules/:id/snapshot-jobs`, which stores `source_ref = null`); Track C's
 * builder CLAIMS those queued jobs and resolves the authoritative source itself:
 *
 *   - claimSnapshotJobs: hand the builder its queued jobs (and reclaim its expired
 *     claims). For each claimed job the SERVER resolves the source from the approved
 *     `capsule_source_recipes` record (owner/repo/commit) — a client-provided source_ref
 *     is NEVER authoritative (Track B never stored one) — and evaluates eligibility.
 *     Ineligible / unresolvable jobs are FAILED with a structured blocker (never hidden)
 *     and NOT handed out. Eligible jobs stay `building` with the resolved source + a
 *     non-secret receipt.
 *   - ackSnapshotJob: the builder reports a terminal failure (PR 3 adds `sealed` + the
 *     capsule_snapshots row). PR 1 writes NO capsule_snapshots row.
 *
 * Extends the EXISTING Track A/B `capsule_snapshot_jobs` table (unique(capsule_id,
 * idempotency_key) preserved). Records are non-secret: decision, resolved source
 * (owner/repo/commit), eligibility, blocker — never a secret, token, or artifact secret.
 */

import type { Bindings } from "../../bindings";
import { platformPorts } from "../../core/platform_ports";
import { and, desc, eq, inArray, isNull } from "drizzle-orm";

import type { createDb } from "../../db";
import {
  capsuleSnapshotJobExecutionContracts,
  capsuleSnapshotJobs,
  capsuleSnapshotMetadata,
  capsuleSnapshots,
  capsuleSnapshotV1Metadata,
  capsuleSourceRecipes,
  capsules,
  sourceMaterializations,
  sourceRevisions,
} from "../../db/schema";
import {
  isCapsulePubliclyRunnable,
  isCapsuleSnapshotBuildEligible,
} from "../capsule_visibility";
import {
  ARTIFACT_ENVELOPE_V1_SCHEMA,
  EXECUTION_CONTRACT_V1_SCHEMA,
  SNAPSHOT_MANIFEST_V1_SCHEMA,
} from "../execution_contract_v1";
import type { SessionSurfaceRequirement } from "../session_surface";
import { mintWorkerClaimId } from "../submission_wizard/ids";
import { mintInteractiveClaimLease } from "../submission_wizard/hold";
import {
  INTERACTIVE_CAPTURE_JOB_KIND,
  WIRE_CONTRACT_VERSION,
  wizardClaimJobExtensionSchema,
  type WizardClaimJobExtension,
} from "../submission_wizard/wire";
import {
  parseSourceMaterializeJobParams,
  SOURCE_MATERIALIZE_JOB_KIND,
} from "../submission_wizard/source_materialization_job";

type Db = ReturnType<typeof createDb>;

const DEFAULT_CLAIM_TTL_SEC = 900; // a build is long-running vs an mvp exec
const MAX_CLAIM_BATCH = 5;
const TERMINAL = new Set(["failed", "sealed", "cancelled"]);

function parseTsMs(s: string | null): number {
  if (!s) return NaN;
  const hasZone = /[zZ]$|[+-]\d\d:?\d\d$/.test(s);
  const t = /[tT]/.test(s) ? s : s.replace(" ", "T");
  return Date.parse(hasZone ? t : `${t}Z`);
}

// ── source resolution (server-side, never client) ──

export interface ResolvedSource {
  source_kind: string;
  github_owner: string;
  github_repo: string;
  commit_sha: string;
  subdirectory: string | null;
}

export interface ResolvedLocalArchiveSource {
  source_kind: "local_archive";
  upload_id: string;
  archive_digest: string;
  commit_sha: string;
}

/**
 * "Newest approved recipe wins."
 *
 * Factored out because it has exactly one correct use and several tempting
 * wrong ones. It answers *what is selected right now*, which is the right
 * question at enqueue and the wrong one at claim: a job enqueued against one
 * recipe and claimed after another was approved would silently build the second.
 */
async function newestApprovedRecipe(
  db: Db,
  capsuleId: string,
): Promise<{ recipeToml: string | null; source: ResolvedSource } | null> {
  const row = (
    await db
      .select({
        sourceKind: capsuleSourceRecipes.sourceKind,
        githubOwner: capsuleSourceRecipes.githubOwner,
        githubRepo: capsuleSourceRecipes.githubRepo,
        commitSha: capsuleSourceRecipes.commitSha,
        subdirectory: capsuleSourceRecipes.subdirectory,
        recipeToml: capsuleSourceRecipes.recipeToml,
      })
      .from(capsuleSourceRecipes)
      .where(eq(capsuleSourceRecipes.capsuleId, capsuleId))
      .orderBy(desc(capsuleSourceRecipes.createdAt))
      .limit(1)
  )[0];
  if (!row) return null;
  return {
    recipeToml: row.recipeToml ?? null,
    source: {
      source_kind: row.sourceKind,
      github_owner: row.githubOwner,
      github_repo: row.githubRepo,
      commit_sha: row.commitSha,
      subdirectory: row.subdirectory ?? null,
    },
  };
}

/**
 * What the submitter has selected, for the materialization that will pin it.
 *
 * Latest-wins is CORRECT here and is the whole point: this runs before any
 * Source Revision exists, to find what should be resolved and frozen. If the
 * submitter changed their selection a moment ago, that newer selection is
 * exactly what should be materialized.
 *
 * Everything downstream of the materialization must stop asking this question
 * and read the pinned revision instead — see
 * {@link resolvePinnedSubmissionSource}.
 */
export async function resolveSelectedSourceForInitialMaterialization(
  db: Db,
  capsuleId: string,
): Promise<{ recipeToml: string | null; source: ResolvedSource } | null> {
  return newestApprovedRecipe(db, capsuleId);
}

/**
 * The source a pre-v1 job builds, resolved at claim time from the approved recipe.
 *
 * Latest-wins here is a known hazard, not a design: a job enqueued against one
 * recipe and claimed after another was approved builds the second, and nothing
 * records that the substitution happened. It is preserved EXACTLY as it was
 * because the 247 existing listings depend on this behaviour and changing it
 * would alter what they build.
 *
 * v1 jobs do not come through here. They carry a Source Revision and read
 * {@link resolvePinnedSubmissionSource}, which is what closes the hazard —
 * closing it for the legacy lane would mean changing existing capsules'
 * behaviour, which is out of scope by design.
 */
export async function resolveLegacyApprovedSource(
  db: Db,
  capsuleId: string,
): Promise<{ recipeToml: string | null; source: ResolvedSource } | null> {
  return newestApprovedRecipe(db, capsuleId);
}

/**
 * Which resolver a job is entitled to — decided ONCE, from what the job records.
 *
 * A discriminated value rather than a nullable check at each use site, because
 * the failure mode this prevents is not "forgot to check" but "checked, found
 * nothing, and carried on with the other lane". Once a job is `pinned`, every
 * missing piece is a failure; there is no arm that reaches
 * {@link resolveLegacyApprovedSource}.
 *
 * The two lanes are not a preference order. A wizard submission build MUST use
 * the source its attempt pinned, and a pre-v1 build has no pinned source to use.
 * Neither can substitute for the other, so neither falls back to the other.
 */
export type ClaimSourceLane =
  | {
      lane: "pinned";
      sourceRevisionId: string;
      sourceMaterializationId: string;
    }
  | { lane: "legacy" };

/**
 * Read the lane off the job.
 *
 * Both ids or neither. A job carrying a revision without its materialization
 * names source that cannot be fetched, and treating that as "legacy" would
 * quietly build a DIFFERENT source than the one the submission pinned — the
 * substitution this whole split exists to remove. It is a defect in whatever
 * enqueued the job, so it is surfaced as one.
 */
export function claimSourceLane(job: {
  sourceRevisionId: string | null;
  sourceMaterializationId: string | null;
}): ClaimSourceLane | { lane: "invalid"; reason: string } {
  const hasRevision = job.sourceRevisionId !== null;
  const hasMaterialization = job.sourceMaterializationId !== null;
  if (hasRevision && hasMaterialization) {
    return {
      lane: "pinned",
      sourceRevisionId: job.sourceRevisionId as string,
      sourceMaterializationId: job.sourceMaterializationId as string,
    };
  }
  if (!hasRevision && !hasMaterialization) return { lane: "legacy" };
  return {
    lane: "invalid",
    reason: hasRevision
      ? "job carries a source revision with no materialization: its archive cannot be located"
      : "job carries a source materialization with no revision: its identity is unknown",
  };
}

/** The archive format a v1 build reads. Mirrors `SOURCE_ARCHIVE_FORMAT_V1` in Rust. */
export const SOURCE_ARCHIVE_FORMAT_V1 = "ato.source-archive/v1";

/** A build's source, pinned: an immutable revision and one frozen archive of it. */
export interface PinnedSubmissionSource {
  source_revision_id: string;
  source_materialization_id: string;
  provider: string;
  canonical_repository: string;
  commit_algorithm: string;
  resolved_commit_sha: string;
  /** What the identity receipt commits to. The build must reproduce this. */
  source_tree_digest: string;
  source_archive_digest: string;
  source_archive_object_key: string;
  archive_format_version: string;
}

/**
 * The pinned source a v1 build must use — and nothing else.
 *
 * Takes the revision and the archive format, NOT a capsule id. That is the
 * point: there is no capsule to look "the latest" up against, no ordering, and
 * no `createdAt` to sort by, so the substitution that
 * {@link resolveLegacyApprovedSource} is subject to has no way to occur here.
 * A caller that has only a capsule id cannot call this function, which is the
 * intended obstacle.
 *
 * Returns null when the revision has no archive in the requested format. That
 * is a refusal, not an invitation to fall back: a build with no verified archive
 * has no source, and reaching for the recipe instead would rebuild the exact
 * hazard this exists to remove.
 */
export async function resolvePinnedSubmissionSource(
  db: Db,
  input: {
    sourceRevisionId: string;
    sourceMaterializationId: string;
    archiveFormatVersion: string;
  },
): Promise<PinnedSubmissionSource | null> {
  const row = (
    await db
      .select({
        revisionId: sourceRevisions.id,
        provider: sourceRevisions.provider,
        canonicalRepository: sourceRevisions.canonicalRepository,
        commitAlgorithm: sourceRevisions.commitAlgorithm,
        resolvedCommitSha: sourceRevisions.resolvedCommitSha,
        revisionTreeDigest: sourceRevisions.sourceTreeDigest,
        materializationId: sourceMaterializations.id,
        archiveDigest: sourceMaterializations.sourceArchiveDigest,
        objectKey: sourceMaterializations.sourceArchiveObjectKey,
        archiveFormatVersion: sourceMaterializations.archiveFormatVersion,
        materializationTreeDigest: sourceMaterializations.sourceTreeDigest,
      })
      .from(sourceRevisions)
      .innerJoin(
        sourceMaterializations,
        and(
          eq(sourceMaterializations.sourceRevisionId, sourceRevisions.id),
          eq(
            sourceMaterializations.archiveFormatVersion,
            input.archiveFormatVersion,
          ),
        ),
      )
      .where(
        and(
          eq(sourceRevisions.id, input.sourceRevisionId),
          eq(sourceMaterializations.id, input.sourceMaterializationId),
        ),
      )
      .limit(1)
  )[0];
  if (!row) return null;

  // The two rows each carry the tree digest, and they are written by two
  // different code paths. Equal is the only acceptable state; unequal means one
  // of the writes was wrong, and handing either value to a build would make the
  // artifact's provenance a guess.
  if (row.revisionTreeDigest !== row.materializationTreeDigest) {
    throw new Error(
      `source revision ${row.revisionId} and its materialization disagree about the source tree digest`,
    );
  }

  return {
    source_revision_id: row.revisionId,
    source_materialization_id: row.materializationId,
    provider: row.provider,
    canonical_repository: row.canonicalRepository,
    commit_algorithm: row.commitAlgorithm,
    resolved_commit_sha: row.resolvedCommitSha,
    source_tree_digest: row.revisionTreeDigest,
    source_archive_digest: row.archiveDigest,
    source_archive_object_key: row.objectKey,
    archive_format_version: row.archiveFormatVersion,
  };
}

// ── eligibility (public + no-binding, fail-closed) ──

export interface Eligibility {
  eligible: boolean;
  public_run_eligible: boolean;
  no_binding_required: boolean;
  blocker: string | null;
}

/**
 * The first disqualifying declaration in a capsule.toml, or null when it declares none.
 * No TOML parser is available here, so this is a conservative line scan over section
 * headers + flags — it REJECTS anything that looks like a binding / secret / external
 * service / user-file / OAuth requirement (fail-closed), not a full parse.
 */
export function firstDisqualifier(toml: string): string | null {
  for (const raw of toml.split(/\r?\n/)) {
    const l = raw.trim().toLowerCase();
    if (/^\[+\s*bindings(\.|\]|\s|$)/.test(l))
      return "declares [bindings] (binding-required)";
    if (/^\[+\s*external(\.|\]|\s|$)/.test(l))
      return "declares [external] (external service required)";
    if (/^\[+\s*files(\.|\]|\s|$)/.test(l))
      return "declares [files] (user files)";
    if (/^\[+\s*oauth(\.|\]|\s|$)/.test(l)) return "declares [oauth]";
    // v1.2 PR 3e-2b: [secrets.<name>] tables are NO LONGER disqualifiers — they
    // select the SUPERVISOR build path (see declaresSecretTables /
    // evaluateEligibility). A BARE [secrets] parent table stays rejected (no
    // named table = no binding derivable), as do the bare boolean flags.
    if (/^\[+\s*secrets\s*\]/.test(l))
      return "declares a bare [secrets] table (declare named [secrets.<name>] tables instead)";
    if (/^secrets_required\s*=\s*true\b/.test(l))
      return "sets secrets_required = true";
    if (/^requires_secrets\s*=\s*true\b/.test(l))
      return "sets requires_secrets = true";
  }
  return null;
}

/** v1.2 PR 3e-2b: whether the manifest declares any NAMED `[secrets.<name>]`
 *  table — the supervisor (binding-required) build signal. Deliberately strict:
 *  a bare `[secrets]` parent table does NOT count (no name = no binding
 *  derivable; firstDisqualifier rejects it). Name validity is enforced
 *  downstream (builder derive + the sealed-ack schema), not here. */
export function declaresSecretTables(toml: string): boolean {
  return toml
    .split(/\r?\n/)
    .some((raw) => /^\[+\s*secrets\s*\.\s*\S/.test(raw.trim().toLowerCase()));
}

/** Evaluate whether a capsule is a public, no-binding snapshot candidate. Fail-closed:
 *  a missing recipe.toml can't be verified ⇒ ineligible. */
export function evaluateEligibility(
  capsuleVisibility: string,
  moderationStatus: string,
  recipeToml: string | null,
  capsuleSecretsRequired = false,
  /** Submission Wizard (contract §2.5 D2): when the job carries a
   *  server-minted `subatt_` attempt id, an UNLISTED capsule is build-eligible.
   *  Everything else is unchanged — the recipe disqualifiers still reject
   *  [bindings]/[external]/[files]/[oauth]/bare [secrets]. */
  submissionAttemptId: string | null = null,
): Eligibility {
  const result = evaluateRecipeEligibility(
    capsuleVisibility,
    moderationStatus,
    recipeToml,
    capsuleSecretsRequired,
    submissionAttemptId,
  );
  // Contract §2.5 D2 firewall: the widening buys BUILD access for an unlisted
  // wizard capsule and NOTHING else. Without this clamp a clean recipe on an
  // unlisted wizard capsule would fall through to the no-binding public branch
  // below and report public_run_eligible=true — a value that is unreachable for
  // an unlisted capsule outside the wizard lane, and that would mark an
  // UNREVIEWED artifact as publicly dispatchable. The seal path enforces the
  // same rule again (publishSnapshotRow): two layers, both fail-closed.
  return submissionAttemptId
    ? { ...result, public_run_eligible: false }
    : result;
}

function evaluateRecipeEligibility(
  capsuleVisibility: string,
  moderationStatus: string,
  recipeToml: string | null,
  capsuleSecretsRequired: boolean,
  submissionAttemptId: string | null,
): Eligibility {
  if (
    !isCapsuleSnapshotBuildEligible({
      visibility: capsuleVisibility,
      moderationStatus,
      submissionAttemptId,
    })
  ) {
    return {
      eligible: false,
      public_run_eligible: false,
      no_binding_required: false,
      blocker: `capsule visibility is '${capsuleVisibility}' (need public)`,
    };
  }
  if (!recipeToml) {
    return {
      eligible: false,
      public_run_eligible: true,
      no_binding_required: false,
      blocker:
        "no capsule.toml on the approved source recipe to verify eligibility",
    };
  }
  const disq = firstDisqualifier(recipeToml);
  if (disq) {
    return {
      eligible: false,
      public_run_eligible: true,
      no_binding_required: false,
      blocker: `capsule ${disq}`,
    };
  }
  // v1.2 PR 3e-2b: a capsule with NAMED [secrets.<name>] tables is ELIGIBLE as
  // a SUPERVISOR build — no_binding_required=false AND public_run_eligible=false
  // from the start. Every downstream layer stays fail-closed: a builder without
  // ATO_BUILDER_SUPERVISOR fails the job at its own eligibility with an
  // actionable reason; registration keeps the row permanently non-public
  // (firewall CHECK); dispatch needs the with-bindings lease kind + an opted-in
  // runner.
  const declares = declaresSecretTables(recipeToml);
  // DB↔manifest consistency, fail-closed: a capsule whose DB row says
  // secrets-required but whose recipe declares NO named secret table must never
  // fall through to the no-binding public path (the boolean would silently lose
  // its meaning). Inconsistent ⇒ ineligible, with the reason spelled out.
  if (capsuleSecretsRequired && !declares) {
    return {
      eligible: false,
      public_run_eligible: false,
      no_binding_required: false,
      blocker:
        "capsule is secrets-required but its recipe declares no [secrets.<name>] table (inconsistent; fail-closed)",
    };
  }
  if (declares) {
    return {
      eligible: true,
      public_run_eligible: false,
      no_binding_required: false,
      blocker: null,
    };
  }
  return {
    eligible: true,
    public_run_eligible: true,
    no_binding_required: true,
    blocker: null,
  };
}

// ── claim (+ server-side resolve + eligibility) ──

export interface ClaimedSnapshotJob {
  id: string;
  capsule_id: string;
  target_label: string;
  profile: string;
  /**
   * The server-resolved approved source. `null` for the self-contained
   * compose_import kind, whose whole build input is `params.compose_yaml` (there
   * is no checkout, so no source to resolve — the builder packs from params).
   * Present for every source-backed kind (recipe / dockerfile_import / oci).
   */
  source: ResolvedSource | ResolvedLocalArchiveSource | null;
  /**
   * The pinned source, for a v1 wizard submission build, and `null` for every
   * legacy job.
   *
   * Present means the builder must fetch THIS archive and build from it — not
   * clone, not re-resolve, not read a recipe. Absent means this is a legacy job
   * and `source` + `recipe_toml` are what it builds from. The two are not a
   * preference order and the builder must not treat one as a fallback for the
   * other.
   */
  pinned_source: PinnedSubmissionSource | null;
  /**
   * #932: the APPROVED store recipe manifest (`capsule_source_recipes.recipe_toml`),
   * server-resolved together with `source`. For Store-recipe jobs this is the
   * AUTHORITATIVE capsule manifest — upstream repos deliberately carry no
   * capsule.toml — and the builder materializes it as the manifest. `null` when the
   * approved recipe stores no toml (the builder then requires a repo capsule.toml,
   * fail-closed as before). ALWAYS `null` for `dockerfile_import` jobs (their
   * manifest is the repo's Dockerfile, not a recipe).
   */
  recipe_toml: string | null;
  /** ato#1002: job kind — 'recipe' | 'dockerfile_import'. */
  kind: string;
  /** ato#1002: the enqueue-validated import params (JSON object), or null.
   *  Always null for recipe jobs (params are only legal at enqueue for
   *  kind='dockerfile_import'). */
  params: Record<string, unknown> | null;
  claim_expires_at: string;
  /** Monotonic generic builder-claim fence (`attempt_count` after CAS win). */
  claim_generation: number;
  execution_identity_schema?: string;
  execution_id?: string;
  execution_contract?: Record<string, unknown>;
  // ── Submission Wizard §3.1 claim extension ──
  // Present IFF `kind === "interactive_capture"`; absent (never null) on every
  // other kind, so an existing builder that does not advertise the kind sees a
  // byte-identical job object. `wire_contract_version` is a REQUIRED LITERAL
  // for that kind — a version mismatch fails closed at the builder's parse,
  // before any semantics run. `lease_token` appears in THIS message and nowhere
  // else; every later request echoes it in the `X-Ato-Lease-Token` header, and
  // the server keeps only a hash.
  wire_contract_version?: string;
  submission_attempt_id?: string;
  worker_claim_id?: string;
  lease_token?: string;
  lease_expires_at?: string;
}

/** Parse a job's stored `params_json` (strict-validated at enqueue) back into
 *  the wire object; defensive — anything non-object reads as null. */
function parseJobParams(
  paramsJson: string | null,
): Record<string, unknown> | null {
  if (!paramsJson) return null;
  try {
    const parsed: unknown = JSON.parse(paramsJson);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed))
      return parsed as Record<string, unknown>;
  } catch {
    // fall through
  }
  return null;
}

/** Capsule-v1 (#1099-#1103): load the resolver-produced execution contract attached to
 *  this job at enqueue time (migration 0123), for the builder to consume alongside the
 *  claimed job. The contract JSON was already fail-closed validated (duplicate-key scan +
 *  schema + execution_id match) by the enqueue route BEFORE being stored — this function
 *  re-parses the stored text generically (never re-runs parseExecutionContractV1) because
 *  the trust boundary for this data is the enqueue write path, not this read path. Corrupt
 *  stored JSON (which should never happen) fails the claim closed rather than handing the
 *  builder a job it cannot safely build. */
async function loadJobExecutionIdentity(
  db: Db,
  jobId: string,
): Promise<
  | {
      ok: true;
      identity: Pick<
        ClaimedSnapshotJob,
        "execution_identity_schema" | "execution_id" | "execution_contract"
      >;
    }
  | { ok: false; reason: string }
> {
  try {
    const row = (
      await db
        .select()
        .from(capsuleSnapshotJobExecutionContracts)
        .where(eq(capsuleSnapshotJobExecutionContracts.jobId, jobId))
        .limit(1)
    )[0];
    if (!row) return { ok: true, identity: {} };
    const parsed: unknown = JSON.parse(row.executionContractJson);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        ok: false,
        reason: "stored execution_contract is not a JSON object",
      };
    }
    return {
      ok: true,
      identity: {
        execution_identity_schema: row.executionIdentitySchema,
        execution_id: row.executionId,
        execution_contract: parsed as Record<string, unknown>,
      },
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    // Rolling deploy compatibility: an installation that has not yet applied 0123 has only
    // legacy jobs. Any other failure (including corrupt JSON) must fail the claimed job closed.
    if (/no such table|does not exist/i.test(message)) {
      return { ok: true, identity: {} };
    }
    return { ok: false, reason: `cannot load execution contract: ${message}` };
  }
}

/**
 * True only when THIS agent won the claim. After the CAS update we re-read the row and
 * must confirm all three: it is `building`, it is held by `agentId`, and its
 * `claim_expires_at` is the one we wrote. Checking `agentId` is essential — two
 * concurrent agents can compute the SAME millisecond `expiresAt`, so status +
 * expiresAt alone would let a LOSER mistake itself for the winner and then mutate the
 * winner's job.
 */
export function isClaimWinner(
  row:
    | { status: string; agentId: string | null; claimExpiresAt: string | null }
    | undefined,
  agentId: string,
  expiresAt: string,
): boolean {
  return (
    !!row &&
    row.status === "building" &&
    row.agentId === agentId &&
    row.claimExpiresAt === expiresAt
  );
}

/** Mark a claimed job FAILED with a structured, non-secret blocker (never hidden). The
 *  reason is mirrored to error_summary so the Track B owner status view surfaces it. The
 *  update is scoped to the claiming `agentId` AND `status = building` (a terminal-state
 *  CAS: a concurrent ack that already sealed/failed the job cannot be overwritten — a
 *  sealed job with a served registry row must never flip to failed). Returns whether the
 *  transition actually happened. */
/** Builder failure stages mapped onto the reporting reason vocabulary — the
 *  stage name is an internal pipeline label, not a KPI category. */
const SNAPSHOT_STAGE_REASONS: Record<string, string> = {
  resolve: "unsupported_surface",
  build: "build_failed",
  seal: "build_failed",
  restore: "restore_failed",
  timeout: "readiness_timeout",
};

async function failJob(
  db: Db,
  id: string,
  agentId: string | null,
  stage: string,
  reason: string,
  receipt: unknown,
  ts: string,
  env?: Bindings,
): Promise<boolean> {
  const own = agentId
    ? and(
        eq(capsuleSnapshotJobs.id, id),
        eq(capsuleSnapshotJobs.agentId, agentId),
        eq(capsuleSnapshotJobs.status, "building"),
      )
    : and(
        eq(capsuleSnapshotJobs.id, id),
        eq(capsuleSnapshotJobs.status, "building"),
      );
  const updated = await db
    .update(capsuleSnapshotJobs)
    .set({
      status: "failed",
      ackStatus: "failed",
      ackedAt: ts,
      finishedAt: ts,
      failureStage: stage,
      failureReason: reason,
      errorSummary: reason,
      receiptJson: JSON.stringify(receipt),
      updatedAt: ts,
    })
    .where(own)
    .returning({
      id: capsuleSnapshotJobs.id,
      capsuleId: capsuleSnapshotJobs.capsuleId,
    });
  // snapshot_failed — the builder's ack IS the failure. The browser only ever
  // learned of it if a page happened to be polling, so a build that failed
  // after the user navigated away went unrecorded. `env` is optional so the
  // pure-storage callers keep working; the STAGE is reported, never the
  // failure text, which is builder output.
  if (updated.length > 0 && env) {
    await platformPorts().events.record(env, null, {
      kind: "snapshot_failed",
      capsuleId: updated[0].capsuleId,
      payload: { reason_code: SNAPSHOT_STAGE_REASONS[stage] ?? "build_failed" },
    });
    // Same pairing as the seal above, same caveat: every failed build counts.
    await platformPorts().events.record(env, null, {
      kind: "repo_import_failed",
      payload: { reason_code: SNAPSHOT_STAGE_REASONS[stage] ?? "build_failed" },
    });
  }
  return updated.length > 0;
}

/**
 * Submission Wizard §3.1 — bind a fresh claim generation to an
 * `interactive_capture` job and produce the five extra fields its claimed-job
 * object carries. Returns `null` for every other kind (the object is then
 * byte-identical to today's), or `"fail"` when the job cannot be safely handed
 * out — in which case the caller FAILS the job rather than serving a wizard job
 * with no lease.
 *
 * The lease mint is CAS-guarded on `worker_claim_id IS NULL` (see
 * `mintInteractiveClaimLease`): an attempt gets exactly one claim generation for
 * life, so even a bug that let a held job back into the claimable set could not
 * produce a second live worker.
 */
async function interactiveClaimExtension(
  db: Db,
  job: { kind: string; submissionAttemptId: string | null },
  now: Date,
): Promise<WizardClaimJobExtension | null | "fail"> {
  if (job.kind !== INTERACTIVE_CAPTURE_JOB_KIND) return null;
  if (!job.submissionAttemptId) return "fail";
  const minted = await mintInteractiveClaimLease(db, {
    submissionAttemptId: job.submissionAttemptId,
    workerClaimId: mintWorkerClaimId(),
    now,
  });
  if (!minted) return "fail";
  // Validate what we are about to hand out against the contract schema: a bug
  // here would ship a builder an unusable (or version-skewed) claim, and the
  // fail-closed answer is to fail the job, never to serve a malformed one.
  const parsed = wizardClaimJobExtensionSchema.safeParse({
    wire_contract_version: WIRE_CONTRACT_VERSION,
    ...minted,
  });
  return parsed.success ? parsed.data : "fail";
}

export async function claimSnapshotJobs(
  db: Db,
  input: {
    agentId: string;
    capacity?: number;
    claimTtlSec?: number;
    now?: Date;
    supportedKinds?: string[];
  },
): Promise<ClaimedSnapshotJob[]> {
  const now = input.now ?? new Date();
  const nowMs = now.getTime();
  const ttl = input.claimTtlSec ?? DEFAULT_CLAIM_TTL_SEC;
  const capacity = Math.min(Math.max(input.capacity ?? 1, 1), MAX_CLAIM_BATCH);
  const ts = now.toISOString();
  const expiresAt = new Date(nowMs + ttl * 1000).toISOString();
  // ato#1002: kind negotiation — a job is handed out ONLY when its kind is in
  // the claimant's supported set. ABSENT ⇒ ['recipe'], so a legacy daemon that
  // never sends supported_kinds can never receive (or fail) an import job; the
  // job just stays queued for a capable claimant.
  const supportedKinds = input.supportedKinds ?? ["recipe"];

  const candidates = await db
    .select()
    .from(capsuleSnapshotJobs)
    .where(inArray(capsuleSnapshotJobs.status, ["queued", "building"]))
    .orderBy(capsuleSnapshotJobs.createdAt);

  const claimable = candidates
    .filter((j) => {
      if (!supportedKinds.includes(j.kind)) return false; // never claim a kind we can't build
      if (j.status === "queued") return true;
      // ADR-008 v3.1 — NO RE-CLAIM OF AN INTERACTIVE ATTEMPT. `worker_claim_id`
      // fences duplicate workers within an attempt; it is NOT a workspace
      // migration marker. An interactive attempt whose lease expires is FAILED
      // by the server-owned sweep and a NEW attempt (new `subatt_`) is required.
      // Without this guard the generic expired-claim reclaim below would hand a
      // held session to a second builder — a direct violation.
      if (j.kind === INTERACTIVE_CAPTURE_JOB_KIND) return false;
      const exp = parseTsMs(j.claimExpiresAt);
      return j.status === "building" && Number.isFinite(exp) && exp < nowMs; // expired claim
    })
    .slice(0, capacity);

  const out: ClaimedSnapshotJob[] = [];
  for (const j of claimable) {
    // CAS on the observed state so two concurrent claims can't both win.
    const cond =
      j.status === "queued"
        ? and(
            eq(capsuleSnapshotJobs.id, j.id),
            eq(capsuleSnapshotJobs.status, "queued"),
          )
        : and(
            eq(capsuleSnapshotJobs.id, j.id),
            eq(capsuleSnapshotJobs.status, "building"),
            eq(capsuleSnapshotJobs.claimExpiresAt, j.claimExpiresAt as string),
          );
    await db
      .update(capsuleSnapshotJobs)
      .set({
        status: "building",
        agentId: input.agentId,
        claimedAt: ts,
        claimExpiresAt: expiresAt,
        startedAt: j.startedAt ?? ts,
        attemptCount: (j.attemptCount ?? 0) + 1,
        updatedAt: ts,
      })
      .where(cond);
    const after = (
      await db
        .select()
        .from(capsuleSnapshotJobs)
        .where(eq(capsuleSnapshotJobs.id, j.id))
        .limit(1)
    )[0];
    // Only THIS agent may proceed — status + expiresAt + agentId (a concurrent loser
    // can share the same millisecond expiresAt; agentId is what disambiguates).
    if (!isClaimWinner(after, input.agentId, expiresAt)) continue;
    const won = after!;
    const executionIdentityResult = await loadJobExecutionIdentity(db, won.id);
    if (!executionIdentityResult.ok) {
      await failJob(
        db,
        won.id,
        input.agentId,
        "artifact_metadata",
        executionIdentityResult.reason,
        { decision: "failed", stage: "artifact_metadata" },
        ts,
      );
      continue;
    }
    const executionIdentity = executionIdentityResult.identity;

    // Resolve source SERVER-SIDE from the approved recipe (never client-provided).
    const capsule = (
      await db
        .select({
          id: capsules.id,
          visibility: capsules.visibility,
          moderationStatus: capsules.moderationStatus,
          secretsRequired: capsules.secretsRequired,
        })
        .from(capsules)
        .where(eq(capsules.id, won.capsuleId))
        .limit(1)
    )[0];
    if (!capsule) {
      await failJob(
        db,
        won.id,
        input.agentId,
        "source",
        "capsule not found",
        { decision: "failed", stage: "source", reason: "capsule not found" },
        ts,
      );
      continue;
    }

    // ── Wizard source materialization: exact source carried by this job ──
    if (won.kind === SOURCE_MATERIALIZE_JOB_KIND) {
      const materialize = parseSourceMaterializeJobParams(won.paramsJson);
      let blocker: string | null = null;
      if (!won.submissionAttemptId) {
        blocker = "source materialization job has no submission attempt";
      } else if (
        !isCapsuleSnapshotBuildEligible({
          visibility: capsule.visibility,
          moderationStatus: capsule.moderationStatus,
          submissionAttemptId: won.submissionAttemptId,
        })
      ) {
        blocker = `capsule visibility is '${capsule.visibility}' (need public or wizard attempt)`;
      } else if (!materialize) {
        blocker = "source materialization job has no valid exact-source plan";
      }
      if (blocker || !materialize) {
        await failJob(
          db,
          won.id,
          input.agentId,
          "source",
          blocker ?? "source materialization plan missing",
          {
            decision: "failed",
            stage: "source",
            reason: blocker ?? "source materialization plan missing",
          },
          ts,
        );
        continue;
      }
      const source = materialize.source;
      await db
        .update(capsuleSnapshotJobs)
        .set({
          resolvedSourceJson: JSON.stringify(source),
          receiptJson: JSON.stringify({
            decision: "materializing",
            kind: won.kind,
            source,
            source_selection_schema: materialize.schema,
          }),
          updatedAt: ts,
        })
        .where(
          and(
            eq(capsuleSnapshotJobs.id, won.id),
            eq(capsuleSnapshotJobs.agentId, input.agentId),
          ),
        );
      out.push({
        id: won.id,
        capsule_id: won.capsuleId,
        target_label: won.targetLabel,
        profile: won.profile,
        source,
        pinned_source: null,
        recipe_toml: null,
        kind: won.kind,
        params: materialize,
        claim_expires_at: expiresAt,
        claim_generation: won.attemptCount,
        ...executionIdentity,
      });
      continue;
    }

    // ── ato#1049 compose_import: SELF-CONTAINED, resolved BEFORE the source gate ──
    // The artifact is packed entirely from the compose file in
    // params.compose_yaml (the builder parses it into the service graph, pulls +
    // pins each image); there is NO checkout, so unlike every other kind it needs
    // no server-resolved approved source. Handled here so the legacy-source
    // fail-closed below stays untouched for the source-backed kinds. The compose
    // file is trusted-at-enqueue via the operator-gated enqueue route, the same
    // trust model as oci_image_import's params.image. Gate: public + compose_yaml.
    if (
      won.kind === "compose_import" &&
      won.sourceRevisionId === null &&
      won.sourceMaterializationId === null
    ) {
      const params = parseJobParams(won.paramsJson);
      let blocker: string | null = null;
      if (
        !isCapsuleSnapshotBuildEligible({
          visibility: capsule.visibility,
          moderationStatus: capsule.moderationStatus,
          submissionAttemptId: won.submissionAttemptId,
        })
      ) {
        blocker = `capsule visibility is '${capsule.visibility}' (need public)`;
      } else if (
        !params ||
        typeof params.compose_yaml !== "string" ||
        params.compose_yaml.length === 0
      ) {
        blocker = "compose_import job has no params.compose_yaml";
      }
      if (blocker) {
        await failJob(
          db,
          won.id,
          input.agentId,
          "eligibility",
          blocker,
          { decision: "failed", stage: "eligibility", kind: won.kind, blocker },
          ts,
        );
        continue;
      }
      const receipt = { decision: "building", kind: won.kind };
      await db
        .update(capsuleSnapshotJobs)
        .set({
          resolvedSourceJson: null,
          receiptJson: JSON.stringify(receipt),
          updatedAt: ts,
        })
        .where(
          and(
            eq(capsuleSnapshotJobs.id, won.id),
            eq(capsuleSnapshotJobs.agentId, input.agentId),
          ),
        );
      out.push({
        id: won.id,
        capsule_id: won.capsuleId,
        target_label: won.targetLabel,
        profile: won.profile,
        source: null,
        pinned_source: null,
        recipe_toml: null,
        kind: won.kind,
        params,
        claim_expires_at: expiresAt,
        claim_generation: won.attemptCount,
        ...executionIdentity,
      });
      continue;
    }

    // ── The lane is chosen HERE, explicitly, and never re-decided below ──
    //
    // Before this split every job resolved through the legacy "newest approved
    // recipe" path, including wizard submission builds — so a recipe approved
    // between enqueue and claim silently became what got built. The pinned lane
    // has no such query to reach: it reads the revision the attempt pinned, and
    // every missing piece is a failure rather than a reason to try the other one.
    const lane = claimSourceLane(won);
    if (lane.lane === "invalid") {
      await failJob(
        db,
        won.id,
        input.agentId,
        "source",
        lane.reason,
        { decision: "failed", stage: "source", reason: lane.reason },
        ts,
      );
      continue;
    }

    let resolved: { recipeToml: string | null; source: ResolvedSource } | null;
    let pinnedSource: PinnedSubmissionSource | null = null;
    if (lane.lane === "pinned") {
      pinnedSource = await resolvePinnedSubmissionSource(db, {
        sourceRevisionId: lane.sourceRevisionId,
        sourceMaterializationId: lane.sourceMaterializationId,
        archiveFormatVersion: SOURCE_ARCHIVE_FORMAT_V1,
      });
      if (!pinnedSource) {
        // No archive for this revision in this format. NOT a reason to resolve a
        // recipe: a pinned build with no verified archive has no source, and
        // building from the recipe would build something else under this
        // submission's name.
        const reason = "pinned source revision has no verified archive";
        await failJob(
          db,
          won.id,
          input.agentId,
          "source",
          reason,
          { decision: "failed", stage: "source", reason },
          ts,
        );
        continue;
      }
      // The pinned lane carries no recipe: a v1 build derives its spec from the
      // projected source tree, and reading "the latest recipe" here would put
      // the substitution back in through a different door.
      resolved = {
        recipeToml: null,
        source: {
          source_kind: "source_revision",
          github_owner: "",
          github_repo: "",
          commit_sha: pinnedSource.resolved_commit_sha,
          subdirectory: null,
        },
      };
    } else {
      resolved = await resolveLegacyApprovedSource(db, won.capsuleId);
      if (!resolved) {
        await failJob(
          db,
          won.id,
          input.agentId,
          "source",
          "no approved source recipe for capsule",
          {
            decision: "failed",
            stage: "source",
            reason: "no approved source recipe",
          },
          ts,
        );
        continue;
      }
    }

    // ── ato#1002 dockerfile_import: its OWN eligibility gate ──
    // The recipe checks (firstDisqualifier/evaluateEligibility) are deliberately
    // NOT applied — an import job's manifest is the repo's Dockerfile, not a
    // recipe toml. Instead: capsule must be PUBLIC and the inventory must have
    // classified this (capsule, target) as a dockerfile_import_candidate
    // (capsule_snapshot_metadata, ato-api#185/#187). Source identity above is
    // still the approved store record (fail-closed when absent, same as recipe).
    if (won.kind === "dockerfile_import") {
      let blocker: string | null = null;
      if (
        !isCapsulePubliclyRunnable({
          visibility: capsule.visibility,
          moderationStatus: capsule.moderationStatus,
        })
      ) {
        blocker = `capsule visibility is '${capsule.visibility}' (need public)`;
      } else {
        const metaRow = (
          await db
            .select({ id: capsuleSnapshotMetadata.id })
            .from(capsuleSnapshotMetadata)
            .where(
              and(
                eq(capsuleSnapshotMetadata.capsuleId, won.capsuleId),
                eq(capsuleSnapshotMetadata.targetLabel, won.targetLabel),
                eq(
                  capsuleSnapshotMetadata.inventoryEligibility,
                  "dockerfile_import_candidate",
                ),
              ),
            )
            .limit(1)
        )[0];
        if (!metaRow)
          blocker =
            "no dockerfile_import_candidate inventory classification for this capsule/target";
      }
      if (blocker) {
        await failJob(
          db,
          won.id,
          input.agentId,
          "eligibility",
          blocker,
          {
            decision: "failed",
            stage: "eligibility",
            kind: won.kind,
            blocker,
            source: resolved.source,
          },
          ts,
        );
        continue;
      }
      // Eligible import: keep `building`; recipe_toml is null BY DESIGN.
      const receipt = {
        decision: "building",
        kind: won.kind,
        source: resolved.source,
      };
      await db
        .update(capsuleSnapshotJobs)
        .set({
          resolvedSourceJson: JSON.stringify(resolved.source),
          receiptJson: JSON.stringify(receipt),
          updatedAt: ts,
        })
        .where(
          and(
            eq(capsuleSnapshotJobs.id, won.id),
            eq(capsuleSnapshotJobs.agentId, input.agentId),
          ),
        );
      out.push({
        id: won.id,
        capsule_id: won.capsuleId,
        target_label: won.targetLabel,
        profile: won.profile,
        source: resolved.source,
        pinned_source: pinnedSource,
        recipe_toml: null,
        kind: won.kind,
        params: parseJobParams(won.paramsJson),
        claim_expires_at: expiresAt,
        claim_generation: won.attemptCount,
        ...executionIdentity,
      });
      continue;
    }

    // ── ato#1028 oci_image_import: its OWN eligibility gate ──
    // Neither the recipe checks NOR the dockerfile inventory classification
    // apply: the artifact comes from the registry image named in params.image,
    // not from a checkout (the resolved source above is provenance only — the
    // builder never clones it). The job kind is chosen EXPLICITLY at enqueue
    // (operator / runtime="oci" producer), so the gate is: public capsule +
    // well-formed params.image (the enqueue schema already strict-validated it;
    // this re-check fails closed on a skewed row). No fallback to
    // dockerfile_import — a malformed oci job fails, never reinterprets.
    if (won.kind === "oci_image_import") {
      const params = parseJobParams(won.paramsJson);
      let blocker: string | null = null;
      if (
        !isCapsuleSnapshotBuildEligible({
          visibility: capsule.visibility,
          moderationStatus: capsule.moderationStatus,
          submissionAttemptId: won.submissionAttemptId,
        })
      ) {
        blocker = `capsule visibility is '${capsule.visibility}' (need public)`;
      } else if (
        !params ||
        typeof params.image !== "string" ||
        params.image.length === 0
      ) {
        blocker = "oci_image_import job has no params.image";
      }
      if (blocker) {
        await failJob(
          db,
          won.id,
          input.agentId,
          "eligibility",
          blocker,
          {
            decision: "failed",
            stage: "eligibility",
            kind: won.kind,
            blocker,
            source: resolved.source,
          },
          ts,
        );
        continue;
      }
      const receipt = {
        decision: "building",
        kind: won.kind,
        source: resolved.source,
      };
      await db
        .update(capsuleSnapshotJobs)
        .set({
          resolvedSourceJson: JSON.stringify(resolved.source),
          receiptJson: JSON.stringify(receipt),
          updatedAt: ts,
        })
        .where(
          and(
            eq(capsuleSnapshotJobs.id, won.id),
            eq(capsuleSnapshotJobs.agentId, input.agentId),
          ),
        );
      out.push({
        id: won.id,
        capsule_id: won.capsuleId,
        target_label: won.targetLabel,
        profile: won.profile,
        source: resolved.source,
        pinned_source: pinnedSource,
        recipe_toml: null,
        kind: won.kind,
        params,
        claim_expires_at: expiresAt,
        claim_generation: won.attemptCount,
        ...executionIdentity,
      });
      continue;
    }

    // ── The pinned lane's eligibility gate ──
    //
    // `evaluateEligibility` scans the recipe toml for binding / external /
    // files / oauth declarations, and is fail-closed when there is no toml to
    // scan. A pinned v1 build deliberately carries none — its spec is derived
    // from the projected source tree — so running it here would fail every
    // pinned job for the absence of a thing that is absent by design.
    //
    // What that scan protects is NOT dropped, it moves: the equivalent gate for
    // a v1 build is the execution contract's vertical-subset refusal
    // (`refuse_facets_outside_the_v1_subset`), which runs builder-side against
    // the contract itself rather than against a hand-scanned manifest — and
    // refuses by NAME, so an unknown facet is a refusal rather than an omission.
    //
    // The VISIBILITY half is the security boundary and is kept, using the same
    // predicate `compose_import` above uses — that lane has the same shape, a
    // build with no recipe to scan.
    let elig: Eligibility;
    if (lane.lane === "pinned") {
      if (
        !isCapsuleSnapshotBuildEligible({
          visibility: capsule.visibility,
          moderationStatus: capsule.moderationStatus,
          submissionAttemptId: won.submissionAttemptId,
        })
      ) {
        const blocker = `capsule visibility is '${capsule.visibility}' (need public, or a wizard submission attempt)`;
        await failJob(
          db,
          won.id,
          input.agentId,
          "eligibility",
          blocker,
          { decision: "failed", stage: "eligibility", blocker, lane: "pinned" },
          ts,
        );
        continue;
      }
      // A pinned build is public-or-wizard by the check above, and carries no
      // bindings by the contract's own subset refusal builder-side.
      elig = {
        eligible: true,
        public_run_eligible: true,
        no_binding_required: true,
        blocker: null,
      };
    } else {
      elig = evaluateEligibility(
        capsule.visibility,
        capsule.moderationStatus,
        resolved.recipeToml,
        Boolean(capsule.secretsRequired),
        won.submissionAttemptId,
      );
      if (!elig.eligible) {
        await failJob(
          db,
          won.id,
          input.agentId,
          "eligibility",
          elig.blocker ?? "ineligible",
          {
            decision: "failed",
            stage: "eligibility",
            blocker: elig.blocker,
            public_run_eligible: elig.public_run_eligible,
            no_binding_required: elig.no_binding_required,
            source: resolved.source,
          },
          ts,
        );
        continue;
      }
    }
    // The wizard §3.1 extension is minted BEFORE the job is recorded as
    // building-with-a-source, so a job that cannot get a lease never reaches a
    // builder. `null` for every non-interactive kind.
    const wizardExtension = await interactiveClaimExtension(db, won, now);
    if (wizardExtension === "fail") {
      await failJob(
        db,
        won.id,
        input.agentId,
        "eligibility",
        "interactive_capture job could not bind a claim lease",
        { decision: "failed", stage: "eligibility", kind: won.kind },
        ts,
      );
      continue;
    }
    // Eligible: keep `building`, record the resolved source + non-secret receipt.
    const receipt = {
      decision: "building",
      public_run_eligible: elig.public_run_eligible,
      no_binding_required: elig.no_binding_required,
      source: resolved.source,
    };
    await db
      .update(capsuleSnapshotJobs)
      .set({
        resolvedSourceJson: JSON.stringify(resolved.source),
        receiptJson: JSON.stringify(receipt),
        updatedAt: ts,
      })
      .where(
        and(
          eq(capsuleSnapshotJobs.id, won.id),
          eq(capsuleSnapshotJobs.agentId, input.agentId),
        ),
      );
    out.push({
      id: won.id,
      capsule_id: won.capsuleId,
      target_label: won.targetLabel,
      profile: won.profile,
      source: resolved.source,
      pinned_source: pinnedSource,
      recipe_toml: resolved.recipeToml ?? null,
      kind: won.kind,
      params: parseJobParams(won.paramsJson),
      claim_expires_at: expiresAt,
      claim_generation: won.attemptCount,
      ...executionIdentity,
      ...(wizardExtension ?? {}),
    });
  }
  return out;
}

// ── ack (builder reports terminal outcome; PR 1: failed only, no capsule_snapshots) ──

export type AckResult =
  | { ok: true; status: string; capsuleId?: string }
  | {
      ok: false;
      httpStatus: 400 | 404 | 409 | 410;
      code: string;
      message: string;
    };

/**
 * Non-secret metadata a builder reports on a SEALED ack — the sealed Ready-State artifact's
 * identity + sizes. NEVER a secret. `no_secret_scan_clean` MUST be true to seal.
 */
export interface SealedArtifactMeta {
  capsule_manifest_hash: string;
  execution_id: string;
  artifact_manifest_hash: string;
  // ── Capsule v1 execution identity (#1099-#1103) — additive, ato.execution-contract/v1 ──
  /** Present together as a set (all-or-nothing, enforced in sealedArtifactUsable) only
   *  once the builder ships a v1-identity artifact; a legacy (pre-v1) artifact omits all
   *  five and is unaffected. */
  execution_identity_schema?: string;
  snapshot_manifest_schema?: string;
  snapshot_manifest_id?: string;
  artifact_envelope_schema?: string;
  artifact_envelope_id?: string;
  runner_class_id: string;
  snapshot_backend: string;
  artifact_location: string;
  healthcheck_url_path?: string;
  no_secret_scan_clean: boolean;
  rootfs_bytes?: number;
  mem_bytes?: number;
  vmstate_bytes?: number;
  // ── Hardware Binding Layer (RFCs: hardware-contract-registry /
  //    snapshot-artifact-format / snapshot-codec-registry) ──
  /** Named `hwc.*` restore-compatibility class. Omit entirely for a
   *  host_bound_snapshot artifact (no named contract) — unlike
   *  snapshot_format_id/snapshot_codec_id below, this stays optional
   *  indefinitely; hardware compat never flag-days. */
  hardware_contract_id?: string;
  /** Always required in practice (derived when omitted — see
   *  stagedSnapshotRow) once hardware_contract_id or its absence is known;
   *  one of "portable_snapshot" | "class_snapshot" | "host_bound_snapshot" |
   *  "hardware_bridge_snapshot". */
  portability_tier?:
    | "portable_snapshot"
    | "class_snapshot"
    | "host_bound_snapshot"
    | "hardware_bridge_snapshot";
  /** Non-secret host/build facts backing hardware_contract_id, for audit —
   *  rides into receipt_json, never a registry identity column. */
  hardware_receipt?: Record<string, unknown>;
  /** Named `asf.*` artifact-composition format. REQUIRED (flag-day) — see
   *  snapshot-artifact-format.md. Recorded for audit; not gated on in
   *  runner selection this rollout (only one format exists). */
  snapshot_format_id: string;
  /** Named `asc.*` codec this artifact's bytes are encoded with. REQUIRED
   *  (flag-day, no default/optional value) — see snapshot-codec-registry.md.
   *  A missing value here is rejected the same way a missing
   *  capsule_manifest_hash is: fail-closed at seal time, not defaulted. */
  snapshot_codec_id: string;
  /** Trusted build output derived from the canonical capsule declaration.
   * Launch clients cannot provide or override this requirement. */
  surface_requirement?: SessionSurfaceRequirement;
  // ── #932 non-secret build provenance (diagnostics; NOT registry identity) ──
  /** Which manifest the builder used: the approved store recipe, the repo file,
   *  the exact pinned-v1 archive, or an import-kind build definition. */
  manifest_source?:
    | "recipe_toml"
    | "repo_capsule_toml"
    | "dockerfile_import"
    | "oci_image_import"
    | "compose_import"
    | "pinned_v1_capsule_toml";
  /** True when the readiness probe was synthesized from a declared port (no explicit http_get). */
  synthesized_probe?: boolean;
  /** ato#1002: import-build provenance — arbitrary NON-SECRET JSON object from
   *  the dockerfile-import builder. Rides into receipt_json via the sealed
   *  receipt (never a registry identity column); optional so old acks are
   *  unaffected. */
  docker_import_receipt?: Record<string, unknown>;
  /** ato#1028: registry-image import provenance (original ref, resolved digest,
   *  inspected image config…) — the OCI-lane analogue of docker_import_receipt.
   *  Same discipline: non-secret, optional, rides into receipt_json only. */
  oci_import_receipt?: Record<string, unknown>;
  /** ato#1049: compose-import provenance (per-service pinned digests + kinds,
   *  public entrypoint, self-contained-env note). Same discipline: non-secret,
   *  optional, rides into receipt_json only. */
  compose_import_receipt?: Record<string, unknown>;
  /** The manifest-declared run command, verbatim. */
  declared_command?: string;
  /** The command actually embedded into the guest init (post normalization). */
  normalized_guest_command?: string;
  // ── v1.2 PR 3e-2: supervisor (binding-required) artifact facts ──
  /** Binding NAMES the artifact requires at launch — never a value. A NON-EMPTY list
   *  derives `no_binding_required = false`; the CHECK constraint then bars the row from
   *  ever becoming public_run_eligible. ato#1002 (review D4): an EMPTY list is legal —
   *  a zero-binding dockerfile_import artifact is still a supervisor artifact (the
   *  rootfs runs guest-agent+supervisor) and always acks supervisor_build with
   *  binding_names:[]; empty derives no_binding_required=true and binding_names_json
   *  NULL (never '[]'), identical to an ack without supervisor_build, so the publish
   *  firewall passes unchanged. Route-level zod enforces lowercase names. */
  supervisor_build?: { binding_names: string[] };
  /** Build-time store thumbnail: a base64-encoded PNG the builder captured of
   *  the booted guest during the warmup window (best-effort — never blocks a
   *  seal if capture fails). Persisted to capsules.store_screenshots_json as
   *  a best-effort side-write in the ack ROUTE (routes/capsule_snapshots.ts),
   *  never a registry identity field here. Optional; old acks unaffected. */
  screenshot_png_base64?: string;
}

/** The identity/location fields a capsule_snapshots row (Track A #154) requires. A sealed
 *  ack that is missing any of them — or carries a semantic placeholder — cannot become a
 *  registry row in PR 3, so it fails closed here.
 *
 *  Hardware Binding Layer (flag-day, snapshot-codec-registry.md): snapshot_format_id
 *  and snapshot_codec_id are REQUIRED here too, unlike hardware_contract_id (which
 *  stays optional — host_bound_snapshot artifacts never declare one). Missing either
 *  is fail-closed the same way a missing capsule_manifest_hash is — no default
 *  substitution. */
function sealedArtifactUsable(
  a: SealedArtifactMeta | undefined,
): a is SealedArtifactMeta {
  if (!a || a.no_secret_scan_clean !== true) return false;
  const required = [
    a.capsule_manifest_hash,
    a.execution_id,
    a.runner_class_id,
    a.snapshot_backend,
    a.artifact_manifest_hash,
    a.artifact_location,
    a.snapshot_format_id,
    a.snapshot_codec_id,
  ];
  if (required.some((v) => typeof v !== "string" || v.trim() === ""))
    return false;
  // Capsule v1 execution identity: all-or-nothing (a legacy artifact carries none of
  // these). When present, every one of the five fields must be a non-empty string, the
  // three schema fields must be the EXACT current schema strings (never a stale/future
  // version silently accepted), and the artifact_location's final path segment must name
  // the SAME artifact_envelope_id — the location a runner fetches from must be addressed
  // by the same opaque envelope id this metadata claims, or the two could describe
  // different bytes.
  const v1Fields = [
    a.execution_identity_schema,
    a.snapshot_manifest_schema,
    a.snapshot_manifest_id,
    a.artifact_envelope_schema,
    a.artifact_envelope_id,
  ];
  const hasV1 = v1Fields.some((value) => value !== undefined);
  if (
    hasV1 &&
    (v1Fields.some(
      (value) => typeof value !== "string" || value.length === 0,
    ) ||
      a.execution_identity_schema !== EXECUTION_CONTRACT_V1_SCHEMA ||
      a.snapshot_manifest_schema !== SNAPSHOT_MANIFEST_V1_SCHEMA ||
      a.artifact_envelope_schema !== ARTIFACT_ENVELOPE_V1_SCHEMA ||
      a.artifact_location.split("/").at(-1) !== a.artifact_envelope_id)
  ) {
    return false;
  }
  // Reject semantic placeholders that would poison the registry.
  const placeholder = new Set(["unknown", "none", "null", "n/a"]);
  if (
    [
      a.execution_id,
      a.runner_class_id,
      a.artifact_location,
      a.snapshot_format_id,
      a.snapshot_codec_id,
    ].some((v) => placeholder.has(v.trim().toLowerCase()))
  ) {
    return false;
  }
  // Hardware Binding Layer (Design Decision A): hardware_contract_id and
  // portability_tier must agree in BOTH directions — checked one-way only
  // previously (review fix, Blocker 1). A named contract without an explicit
  // tier is a builder bug (the tier must be explicit for a real contract);
  // an ABSENT contract claiming any tier other than host_bound_snapshot is
  // equally a builder bug (a snapshot cannot be "portable"/"class" without
  // actually naming the contract it satisfies) — and a PRESENT contract
  // explicitly tagged host_bound_snapshot contradicts itself (host_bound_snapshot
  // is defined as "no named contract"). None of these get silently defaulted.
  if (!a.hardware_contract_id) {
    if (a.portability_tier && a.portability_tier !== "host_bound_snapshot")
      return false;
  } else {
    if (!a.portability_tier) return false;
    if (a.portability_tier === "host_bound_snapshot") return false;
  }
  return true;
}

type JobRow = typeof capsuleSnapshotJobs.$inferSelect;
type SnapshotRow = typeof capsuleSnapshots.$inferSelect;

/** The STAGED registry row a sealed ack (this job + this verified artifact) inserts:
 *  `public_run_eligible = false` until the job seals. It is flipped to true only after
 *  the sealed CAS succeeds (publishSnapshotRow) — so a crash between the row insert and
 *  the job-sealed update can never expose or dispatch a snapshot whose job is still
 *  building or later failed. */
function stagedSnapshotRow(job: JobRow, a: SealedArtifactMeta) {
  // v1.2 PR 3e-2: a supervisor artifact with binding NAMES is REGISTERED but
  // never no-binding: the row carries the names for dispatch/observability, and
  // `no_binding_required=false` keeps it permanently outside the public-run
  // firewall (DB CHECK: public_run_eligible=0 OR no_binding_required=1).
  // ato#1002 (review D4): an EMPTY supervisor_build.binding_names (zero-binding
  // dockerfile_import supervisor artifact) derives no_binding_required=true and
  // binding_names_json NULL — never '[]' — byte-identical to an ack without
  // supervisor_build, so the publish firewall passes unchanged.
  const bindingNames = a.supervisor_build?.binding_names ?? [];
  // Hardware Binding Layer: portability_tier is always given an explicit value —
  // never left ambiguous the way hardware_contract_id legitimately can be (Design
  // Decision A). sealedArtifactUsable already rejects an ack that names a
  // hardware_contract_id but omits the tier, so by the time this runs, an absent
  // portability_tier unambiguously means "no named contract" ⇒ host_bound_snapshot.
  const portabilityTier = a.portability_tier ?? "host_bound_snapshot";
  return {
    id: `snap_${job.id}`,
    capsuleId: job.capsuleId,
    sourceRef: job.sourceRef,
    targetLabel: job.targetLabel,
    profile: job.profile,
    capsuleManifestHash: a.capsule_manifest_hash,
    executionId: a.execution_id,
    runnerClassId: a.runner_class_id,
    snapshotBackend: a.snapshot_backend,
    artifactManifestHash: a.artifact_manifest_hash,
    artifactLocation: a.artifact_location,
    healthcheckUrlPath: a.healthcheck_url_path ?? null,
    noBindingRequired: bindingNames.length === 0,
    bindingNamesJson:
      bindingNames.length > 0 ? JSON.stringify(bindingNames) : null,
    publicRunEligible: false,
    receiptJson: JSON.stringify({ decision: "sealed", artifact: a }),
    hardwareContractId: a.hardware_contract_id ?? null,
    portabilityTier,
    snapshotFormatId: a.snapshot_format_id,
    snapshotCodecId: a.snapshot_codec_id,
    surfaceRequirementJson: a.surface_requirement
      ? JSON.stringify(a.surface_requirement)
      : null,
  };
}

/** Field-by-field registry comparison; returns the mismatched field names (empty = exact match). */
function snapshotRowMismatches(
  row: SnapshotRow,
  job: JobRow,
  a: SealedArtifactMeta,
): string[] {
  const want = stagedSnapshotRow(job, a);
  const checks: Array<[string, unknown, unknown]> = [
    ["capsule_id", row.capsuleId, want.capsuleId],
    ["source_ref", row.sourceRef, want.sourceRef],
    ["target_label", row.targetLabel, want.targetLabel],
    ["profile", row.profile, want.profile],
    [
      "capsule_manifest_hash",
      row.capsuleManifestHash,
      want.capsuleManifestHash,
    ],
    ["execution_id", row.executionId, want.executionId],
    ["runner_class_id", row.runnerClassId, want.runnerClassId],
    ["snapshot_backend", row.snapshotBackend, want.snapshotBackend],
    [
      "artifact_manifest_hash",
      row.artifactManifestHash,
      want.artifactManifestHash,
    ],
    ["artifact_location", row.artifactLocation, want.artifactLocation],
    ["healthcheck_url_path", row.healthcheckUrlPath, want.healthcheckUrlPath],
    ["no_binding_required", row.noBindingRequired, want.noBindingRequired],
    ["binding_names_json", row.bindingNamesJson, want.bindingNamesJson],
    // Hardware Binding Layer: all four new identity fields must be compared —
    // adding only some would let e.g. portability_tier silently diverge on a
    // crash-retry ack while hardware_contract_id matches (see Design Decision A
    // review note: this exact asymmetry was flagged and must not recur).
    ["hardware_contract_id", row.hardwareContractId, want.hardwareContractId],
    ["portability_tier", row.portabilityTier, want.portabilityTier],
    ["snapshot_format_id", row.snapshotFormatId, want.snapshotFormatId],
    ["snapshot_codec_id", row.snapshotCodecId, want.snapshotCodecId],
    [
      "surface_requirement_json",
      row.surfaceRequirementJson,
      want.surfaceRequirementJson,
    ],
    // public_run_eligible is NOT an identity field — it is the publish flag that
    // transitions false→true only after the job seals, so it is deliberately excluded.
  ];
  return checks
    .filter(([, got, expected]) => got !== expected)
    .map(([name]) => name);
}

type RegistryConflict = {
  ok: false;
  httpStatus: 409;
  code: "registry_conflict";
  message: string;
};

function registryConflict(mismatches: string[]): RegistryConflict {
  return {
    ok: false,
    httpStatus: 409,
    code: "registry_conflict",
    message: `existing snapshot row for this job does not match the acked artifact (${mismatches.join(", ")}).`,
  };
}

/** Capsule v1: the job's enqueue-time resolved execution contract (capsule_snapshot_job_
 *  execution_contracts, migration 0123) is the AUTHORITATIVE identity for this job — the
 *  builder's sealed-ack artifact must report the SAME schema + execution_id the job was
 *  claimed with, never a different one it computed itself. A legacy (pre-v1) job has no
 *  such row: an artifact reporting v1 identity fields for it is rejected (a v1-capable
 *  builder must have been HANDED v1 identity via the claim, never invent it); an artifact
 *  omitting v1 fields for a v1 job is legal (a pre-v1 builder still stamps in). */
async function verifyArtifactMatchesJobExecutionIdentity(
  db: Db,
  jobId: string,
  artifact: SealedArtifactMeta,
): Promise<{ ok: true } | RegistryConflict> {
  let row: typeof capsuleSnapshotJobExecutionContracts.$inferSelect | undefined;
  try {
    row = (
      await db
        .select()
        .from(capsuleSnapshotJobExecutionContracts)
        .where(eq(capsuleSnapshotJobExecutionContracts.jobId, jobId))
        .limit(1)
    )[0];
  } catch (error) {
    if (!/no such table|does not exist/i.test(String(error))) throw error;
  }
  if (!row) {
    return artifact.execution_identity_schema
      ? registryConflict(["unexpected_v1_identity_for_legacy_job"])
      : { ok: true };
  }
  const mismatches: string[] = [];
  // Rolling builder compatibility: a pre-v1 ack omits the additive metadata
  // set, but must still report the exact execution_id the job was claimed
  // with. When the schema is present it remains an exact-match requirement.
  if (
    artifact.execution_identity_schema !== undefined &&
    artifact.execution_identity_schema !== row.executionIdentitySchema
  ) {
    mismatches.push("job.execution_identity_schema");
  }
  if (artifact.execution_id !== row.executionId) {
    mismatches.push("job.execution_id");
  }
  return mismatches.length === 0 ? { ok: true } : registryConflict(mismatches);
}

/**
 * PR 3 **insert-or-verify**: register the sealed artifact's registry row, or — when a
 * row for this job already exists (crash-retry after the row was written but before the
 * job flipped to sealed, or a duplicate ack) — verify it matches the incoming artifact
 * **and** the job scope EXACTLY. A mismatch means a retry is trying to seal a DIFFERENT
 * artifact than the one already registered; `onConflictDoNothing` alone would silently
 * keep row A while the job receipt records artifact B, splitting the registry from the
 * job — so the ack fails with `registry_conflict` and the job is NOT sealed.
 */
async function registerSnapshotRow(
  db: Db,
  job: JobRow,
  a: SealedArtifactMeta,
): Promise<{ ok: true; inserted: boolean } | RegistryConflict> {
  const inserted = await db
    .insert(capsuleSnapshots)
    .values(stagedSnapshotRow(job, a))
    .onConflictDoNothing()
    .returning({ id: capsuleSnapshots.id });
  const row = (
    await db
      .select()
      .from(capsuleSnapshots)
      .where(eq(capsuleSnapshots.id, `snap_${job.id}`))
      .limit(1)
  )[0];
  if (!row) return registryConflict(["row_not_persisted"]);
  const mismatches = snapshotRowMismatches(row, job, a);
  if (mismatches.length > 0) return registryConflict(mismatches);
  const v1 = await registerOrVerifyV1Metadata(db, row.id, a);
  if (!v1.ok) return v1;
  return { ok: true, inserted: inserted.length > 0 };
}

/** Capsule v1: insert-or-verify the additive `capsule_snapshot_v1_metadata` row
 *  (migration 0123), same insert-or-verify discipline as registerSnapshotRow itself — a
 *  crash-retry that lands here again must see the SAME v1 metadata it already wrote, never
 *  silently keep a stale row while the job receipt claims different values. A legacy
 *  (non-v1) artifact writes nothing (there is no v1 metadata to register). */
async function registerOrVerifyV1Metadata(
  db: Db,
  snapshotId: string,
  artifact: SealedArtifactMeta,
): Promise<{ ok: true } | RegistryConflict> {
  if (!artifact.execution_identity_schema) return { ok: true };
  const expected = {
    snapshotId,
    executionIdentitySchema: artifact.execution_identity_schema,
    snapshotManifestSchema: artifact.snapshot_manifest_schema!,
    snapshotManifestId: artifact.snapshot_manifest_id!,
    artifactEnvelopeSchema: artifact.artifact_envelope_schema!,
    artifactEnvelopeId: artifact.artifact_envelope_id!,
  };
  await db
    .insert(capsuleSnapshotV1Metadata)
    .values(expected)
    .onConflictDoNothing();
  const existing = (
    await db
      .select()
      .from(capsuleSnapshotV1Metadata)
      .where(eq(capsuleSnapshotV1Metadata.snapshotId, snapshotId))
      .limit(1)
  )[0];
  if (!existing) return registryConflict(["v1_metadata_missing"]);
  const mismatches = Object.entries(expected)
    .filter(([key, value]) => existing[key as keyof typeof existing] !== value)
    .map(([key]) => key);
  return mismatches.length === 0
    ? { ok: true }
    : registryConflict(mismatches.map((name) => `v1.${name}`));
}

/** Whether a sealed job's registry row may EVER be published (flipped to
 *  `public_run_eligible = true`).
 *
 *  Submission Wizard (contract §2.5 D2): a job carrying a server-minted
 *  `submission_attempt_id` built an UNREVIEWED capsule that is deliberately kept
 *  `visibility='unlisted'` — the build gate was widened for it, the PUBLISH gate
 *  was not. Such a row stays `public_run_eligible = 0` for life: the wizard reads
 *  its build state from the JOB (attempt → snapshot_job_id), never from the
 *  public-run firewall, so nothing in the wizard needs the flip. Review /
 *  promotion (Step 5, out of this slice) is what makes an artifact publicly
 *  runnable — never the act of building it. */
function snapshotRowIsPublishable(job: JobRow): boolean {
  return !job.submissionAttemptId;
}

/** Publish the staged registry row (flip `public_run_eligible → true`), idempotently.
 *  Called ONLY after the job's sealed CAS succeeds, so no eligible row is ever visible
 *  to the read endpoint / run control before the job is terminally sealed. Idempotent so
 *  a crash between sealing the job and publishing the row can be resumed on re-ack. */
async function publishSnapshotRow(db: Db, job: JobRow): Promise<void> {
  // Wizard-built rows are never published (see snapshotRowIsPublishable).
  if (!snapshotRowIsPublishable(job)) return;
  // v1.2 PR 3e-2: publish flips public_run_eligible, which the firewall CHECK
  // (public_run_eligible=0 OR no_binding_required=1) FORBIDS for binding-required
  // rows — an unconditional UPDATE would fail the whole sealed ack. A supervisor
  // row stays public_run_eligible=false for life BY DESIGN: its "sealed" signal is
  // the job status, and owner-directed dispatch reads it through a separate
  // binding-aware query, never the public read firewall.
  // v1.3 eligibility hardening: also refuse the flip when the row NAMES
  // bindings — such a row is inconsistent with no_binding_required=1 (it can
  // only arise from a bug or manual edit; the 0076 CHECK does not catch it)
  // and must never become publicly dispatchable.
  await db
    .update(capsuleSnapshots)
    .set({ publicRunEligible: true })
    .where(
      and(
        eq(capsuleSnapshots.id, `snap_${job.id}`),
        eq(capsuleSnapshots.noBindingRequired, true),
        isNull(capsuleSnapshots.bindingNamesJson),
      ),
    );
}

/**
 * Strict terminal idempotency for sealed re-acks: a repeat `sealed` ack is OK **only**
 * when it re-presents the SAME artifact the registry already holds — never a bare
 * `{ status: "sealed" }` and never a different artifact. Also RESUMES the publish, so a
 * crash between sealing the job and publishing its row heals on re-ack.
 */
async function verifySealedReAck(
  db: Db,
  job: JobRow,
  a: SealedArtifactMeta,
): Promise<{ ok: true } | RegistryConflict> {
  const jobIdentity = await verifyArtifactMatchesJobExecutionIdentity(
    db,
    job.id,
    a,
  );
  if (!jobIdentity.ok) return jobIdentity;
  const row = (
    await db
      .select()
      .from(capsuleSnapshots)
      .where(eq(capsuleSnapshots.id, `snap_${job.id}`))
      .limit(1)
  )[0];
  if (!row) return registryConflict(["row_missing_for_sealed_job"]);
  const mismatches = snapshotRowMismatches(row, job, a);
  if (mismatches.length > 0) return registryConflict(mismatches);
  const v1 = await registerOrVerifyV1Metadata(db, row.id, a);
  if (!v1.ok) return v1;
  // Resume the publish only where publishing is legal (no-binding rows) — a
  // binding row is complete as-is once its job seals.
  if (!row.publicRunEligible && row.noBindingRequired)
    await publishSnapshotRow(db, job);
  return { ok: true };
}

export async function ackSnapshotJob(
  db: Db,
  input: {
    jobId: string;
    agentId: string;
    status: "failed" | "sealed";
    failureStage?: string;
    failureReason?: string;
    artifact?: SealedArtifactMeta;
    now?: Date;
    /** Present when the route can supply it; absent for pure-storage callers,
     *  which then record nothing rather than half a fact. */
    env?: Bindings;
  },
): Promise<AckResult> {
  const now = input.now ?? new Date();
  const job = (
    await db
      .select()
      .from(capsuleSnapshotJobs)
      .where(eq(capsuleSnapshotJobs.id, input.jobId))
      .limit(1)
  )[0];
  if (!job)
    return {
      ok: false,
      httpStatus: 404,
      code: "job_not_found",
      message: "Job not found.",
    };
  // Ownership is mandatory: only the CLAIMING agent may ack a job (a builder token
  // alone is not enough). agent_id is required by the route schema.
  if (job.agentId !== input.agentId)
    return {
      ok: false,
      httpStatus: 409,
      code: "wrong_agent",
      message: "Job belongs to another agent.",
    };
  if (TERMINAL.has(job.status)) {
    if (job.ackStatus === input.status) {
      if (input.status === "sealed") {
        // Strict sealed idempotency: a repeat sealed ack must re-present a valid
        // artifact that matches the registered row exactly — a bare
        // `{ status: "sealed" }` or a different artifact is never a 200.
        const a = input.artifact;
        if (!sealedArtifactUsable(a)) {
          return {
            ok: false,
            httpStatus: 400,
            code: "not_sealable",
            message:
              "sealed re-ack requires the same artifact metadata that sealed the job.",
          };
        }
        const verified = await verifySealedReAck(db, job, a);
        if (!verified.ok) return verified;
      }
      return { ok: true, status: input.status, capsuleId: job.capsuleId };
    }
    return {
      ok: false,
      httpStatus: 409,
      code: "already_terminal",
      message: `Job already ${job.status}.`,
    };
  }
  if (job.status !== "building")
    return {
      ok: false,
      httpStatus: 409,
      code: "not_claimed",
      message: "Job is not in a building state.",
    };
  const exp = parseTsMs(job.claimExpiresAt);
  if (Number.isFinite(exp) && exp < now.getTime())
    return {
      ok: false,
      httpStatus: 410,
      code: "claim_expired",
      message: "Claim expired.",
    };
  const ts = now.toISOString();

  if (input.status === "sealed") {
    // Fail closed: a job may only seal with clean no-secret metadata. A builder that did
    // NOT get a clean scan must ack `failed`, never `sealed`.
    const a = input.artifact;
    if (!sealedArtifactUsable(a)) {
      return {
        ok: false,
        httpStatus: 400,
        code: "not_sealable",
        message:
          "sealed ack requires a clean no-secret scan + all registry identity/location fields (capsule_manifest_hash, execution_id, runner_class_id, snapshot_backend, artifact_manifest_hash, artifact_location) with no placeholders.",
      };
    }
    const jobIdentity = await verifyArtifactMatchesJobExecutionIdentity(
      db,
      job.id,
      a,
    );
    if (!jobIdentity.ok) return jobIdentity;
    // PR 3: register the sealed artifact in the snapshot registry so the #154 read
    // endpoint (GET /v1/capsules/:id/snapshots/latest) + run control can serve it.
    // INSERT-OR-VERIFY as a STAGED row (public_run_eligible=FALSE): a crash between the
    // two writes is retryable, but a retry presenting a DIFFERENT artifact than the
    // already-registered row fails with registry_conflict and the job stays building —
    // the registry row and the job receipt can never point at different artifacts, AND
    // no eligible row is ever visible before the job is terminally sealed.
    // no_binding_required is true BY CONSTRUCTION (claim-time eligibility gate + builder
    // no-binding enforcement); public_run_eligible is published only after the CAS below.
    // artifact_location is a HINT only — the runner MUST verify artifact_manifest_hash /
    // runner_class_id / execution_id before restore.
    const registered = await registerSnapshotRow(db, job, a);
    if (!registered.ok) return registered;
    // Terminal-state CAS: seal only if the job is STILL building under this agent (the
    // claim can be reclaimed by another agent between our ownership read and this write).
    const sealedRows = await db
      .update(capsuleSnapshotJobs)
      .set({
        status: "sealed",
        ackStatus: "sealed",
        ackedAt: ts,
        finishedAt: ts,
        receiptJson: JSON.stringify({ decision: "sealed", artifact: a }),
        updatedAt: ts,
      })
      .where(
        and(
          eq(capsuleSnapshotJobs.id, job.id),
          eq(capsuleSnapshotJobs.agentId, input.agentId),
          eq(capsuleSnapshotJobs.status, "building"),
        ),
      )
      .returning({
        id: capsuleSnapshotJobs.id,
        capsuleId: capsuleSnapshotJobs.capsuleId,
      });
    if (sealedRows.length === 0) {
      // Lost the race (claim reclaimed / state changed) — never a false 200. If WE
      // inserted the registry row in this call, remove the staged row so an unsealed job
      // leaves nothing behind; a pre-existing staged row (crash-retry) is left untouched
      // and stays non-public.
      if (registered.inserted) {
        await db
          .delete(capsuleSnapshotV1Metadata)
          .where(eq(capsuleSnapshotV1Metadata.snapshotId, `snap_${job.id}`));
        await db
          .delete(capsuleSnapshots)
          .where(eq(capsuleSnapshots.id, `snap_${job.id}`));
      }
      return {
        ok: false,
        httpStatus: 409,
        code: "not_claimed",
        message:
          "Job state changed during ack (claim expired or was reclaimed).",
      };
    }
    // Job is terminally sealed → publish the staged row (public_run_eligible=true). Only
    // now can the read endpoint / run control see it — and never at all for a wizard
    // build (§2.5 D2), whose row stays staged for life.
    await publishSnapshotRow(db, job);
    // snapshot_created — the seal IS the snapshot existing. Recorded here for
    // the same reason as the failure below: the browser only saw it if a page
    // was still polling.
    if (input.env) {
      await platformPorts().events.record(input.env, null, {
        kind: "snapshot_created",
        capsuleId: job.capsuleId,
      });
      // repo_import_completed rides the same ack, deliberately WITHOUT
      // distinguishing a wizard build from an ordinary snapshot build: they
      // share the same job kinds, and the two are the same underlying work —
      // a source turned into something runnable. Read it as "builds that
      // completed", not "repository imports only".
      await platformPorts().events.record(input.env, null, {
        kind: "repo_import_completed",
      });
    }
    return { ok: true, status: "sealed", capsuleId: job.capsuleId };
  }

  const reason = input.failureReason ?? "unspecified";
  const stage = input.failureStage ?? "build";
  const failed = await failJob(
    db,
    job.id,
    job.agentId,
    stage,
    reason,
    { decision: "failed", stage, reason },
    ts,
    input.env,
  );
  if (!failed) {
    // Terminal-state CAS lost: a concurrent ack already sealed/failed the job (or the
    // claim was reclaimed). Never overwrite a sealed job that has a served registry row.
    return {
      ok: false,
      httpStatus: 409,
      code: "not_claimed",
      message: "Job state changed during ack (already terminal or reclaimed).",
    };
  }
  return { ok: true, status: "failed" };
}
