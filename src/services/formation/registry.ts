import { dataPortsForSchema } from "../data_resources/ports";
import { DataResourceError } from "../data_resources/contract";
import { planSchemaDataContract } from "../data_resources/schema_contract";
import { OperationError } from "../instance_operations/declaration";
import { catalogForSchema } from "../instance_operations/registration";
/**
 * Accepting a FormationResult and minting the ComputeSchema it describes.
 *
 * ## Ordering is the whole design
 *
 *   1. the artifact is already uploaded — the worker's job; a schema must never
 *      point at bytes that do not exist
 *   2. the result is validated against the contract
 *   3. the attempt fence is re-checked, immediately before acceptance
 *   4. the result row is inserted, at most one per job
 *   5. the ComputeSchema is registered from it
 *
 * Step 3 is late on purpose. An attempt that was current when it started may
 * not be when it finishes, and the window between is exactly where a stale
 * publish happens. A stale attempt's bytes may well exist in object storage —
 * an upload that finished is an upload that finished — but nothing points at
 * them, so nothing downstream can reach them.
 *
 * ## What is never re-derived here
 *
 * The argv, the ports, the readiness contract, the state slots. Formation minted
 * them; ato-api validates and registers. Re-inferring any of them from the same
 * source would make this a second detector, and two detectors are two answers.
 */
import { and, eq, sql, inArray } from "drizzle-orm";
import { ulid } from "ulid";

import type { Database } from "../../db";
import { selectInD1Chunks } from "../../db/batch";
import {
  formationRetainedRegistrations,
  computeSchemaKinds,
  computeSchemaProcessRealizations,
  computeSchemas,
  computes,
  formationAttempts,
  formationJobs,
  formationJobUnknowns,
  formationResults,
  runtimeImageIndex,
} from "../../db/schema";
import {
  formationJobDigestV1,
  validateFormationJobV1,
  validateFormationResult,
  validateFormationSourceEvidenceForSource,
  type FormationJobV1,
  type FormationResultV2,
  type FormationResultWire,
} from "./contract_v1";
import { recordFormationSourceEvidence } from "./source_evidence";
import { recordReformationAccepted } from "./reformations";
import { runtimeImageRowsFromReceipt } from "../runtime_image_index";
import type { StoredArchive } from "../submission_wizard/materialization_intake";

export async function unknownForJob(db: Database, jobId: string) {
  return (
    await db
      .select()
      .from(formationJobUnknowns)
      .where(eq(formationJobUnknowns.jobId, jobId))
      .limit(1)
  )[0];
}

export type RegistryError =
  | "formation_effect_unknown"
  | "formation_job_not_found"
  | "formation_attempt_not_found"
  | "formation_attempt_superseded"
  | "formation_attempt_not_running"
  | "formation_claim_budget_exhausted"
  | "formation_claim_deadline_exceeded"
  | "formation_claim_budget_unavailable"
  | "formation_result_invalid"
  | "formation_result_already_accepted"
  | "formation_result_job_mismatch"
  | "formation_no_process_candidate"
  /** The result carries an output kind this job never admitted. */
  | "formation_output_not_admitted"
  /** An app-owned Protocol operation already exists with another implementation. */
  | "formation_protocol_operation_collision"
  | "compute_not_found";

export type RegistryResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: RegistryError; detail?: string };

export { claimAttempt } from "./claim_budget";

/**
 * Queue a job, or return the one an identical request already queued.
 *
 * Shared by the internal submit route and the Personal Apps upload path so
 * there is one place that decides what a submitted job is: validated, digested,
 * owned by a Compute the caller holds, and idempotent on the caller's own key.
 * A second copy of this would be a second answer to "may this build happen".
 */
export async function submitFormationJob(
  db: Database,
  input: {
    userId: string;
    job: FormationJobV1;
    computeId: string | null;
    capsuleRevisionId: string | null;
  },
): Promise<
  | {
      ok: true;
      value: { jobId: string; jobDigest: string; deduplicated: boolean };
    }
  | { ok: false; code: string; detail?: string; status: 400 | 404 | 409 }
> {
  const validated = validateFormationJobV1(input.job);
  if (!validated.ok) {
    return {
      ok: false,
      code: validated.code,
      detail: validated.detail,
      status: 400,
    };
  }
  const digest = await formationJobDigestV1(input.job);
  if (!digest.ok) {
    return { ok: false, code: digest.code, detail: digest.detail, status: 400 };
  }

  // App results require an existing owned Compute. A physical source-only
  // output has no Compute at all; inventing one would fabricate provenance.
  const sourceOnly =
    input.job.requested_outputs.length === 1 &&
    input.job.requested_outputs[0] === "source_archive";
  if (
    sourceOnly &&
    (input.computeId !== null || input.capsuleRevisionId !== null)
  )
    return { ok: false, code: "source_archive_compute_forbidden", status: 400 };
  const [compute] = sourceOnly
    ? [null]
    : await db
        .select()
        .from(computes)
        .where(
          and(
            eq(computes.id, input.computeId ?? ""),
            eq(computes.ownerUserId, input.userId),
          ),
        )
        .limit(1);
  if (!sourceOnly && !compute)
    return { ok: false, code: "compute_not_found", status: 404 };

  const [existing] = await db
    .select()
    .from(formationJobs)
    .where(
      and(
        eq(formationJobs.requestedByUserId, input.userId),
        eq(
          formationJobs.requestIdempotencyKey,
          input.job.request_idempotency_key,
        ),
      ),
    )
    .limit(1);
  if (existing) {
    // Same key — but "same key" is a claim, not a fact, and the comment here
    // used to take it on trust. An idempotency key that names a DIFFERENT job
    // is a caller bug, and answering it with the old job's id would tell them
    // their new build had started when nothing of the sort happened.
    //
    // Both halves matter. The digest catches a changed job under a reused
    // key; the compute catches a key that was minted for somebody else's
    // Compute, which is the shape an Update key takes if it is ever built
    // from the upload alone.
    if (
      existing.jobDigest !== digest.value ||
      (existing.computeId ?? null) !== (input.computeId ?? null)
    ) {
      return {
        ok: false,
        code: "formation_job_idempotency_conflict",
        detail:
          "this idempotency key already names a different job; use a key that includes everything the job depends on",
        status: 409,
      };
    }
    // Same key, same job. Starting a second build of the same request would
    // race two workers onto one slot for no reason.
    return {
      ok: true,
      value: {
        jobId: existing.id,
        jobDigest: existing.jobDigest,
        deduplicated: true,
      },
    };
  }

  const inserted = await db
    .insert(formationJobs)
    .values({
      id: input.job.job_id,
      requestIdempotencyKey: input.job.request_idempotency_key,
      requestedByUserId: input.userId,
      jobJson: JSON.stringify(input.job),
      jobDigest: digest.value,
      currentAttemptFence: 0,
      status: "queued",
      // Recorded so a service-mode worker can learn from the job alone what its
      // result attaches to.
      computeId: input.computeId,
      capsuleRevisionId: input.capsuleRevisionId,
    })
    .onConflictDoNothing()
    .returning({ id: formationJobs.id });
  if (!inserted.length) return submitFormationJob(db, input);
  return {
    ok: true,
    value: {
      jobId: input.job.job_id,
      jobDigest: digest.value,
      deduplicated: false,
    },
  };
}

/**
 * A code or stage a worker may report, or null.
 *
 * Bounded and shaped, because these cross into an API response and a UI: a
 * worker is trusted to describe its own failure, not to choose what renders in
 * someone's browser. Anything that is not a plain lower-case identifier is
 * dropped rather than sanitized — a half-cleaned identifier is worse than none.
 */
function safeIdentifier(value: string | null | undefined): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return /^[a-z][a-z0-9_]{0,63}$/.test(trimmed) ? trimmed : null;
}

/**
 * Record that an attempt did not produce a result.
 *
 * Without this a build that fails leaves its job at `running` forever, and the
 * only honest thing a caller could tell a person is "still working" — which is
 * false, and which they would eventually stop believing about the builds that
 * ARE still working. A failure is information, and a queue that cannot express
 * one is a queue that lies.
 *
 * Fenced: an attempt that has already been superseded says nothing about the
 * job, and must not fail the newer attempt out from under it.
 *
 * `code` and `stage` are the typed halves of the answer: a client branches on
 * the code, and the stage says WHERE it stopped, so "your manifest is in the
 * wrong grammar" is distinguishable from "your build script exited 1" without
 * reading the prose. Both are optional — an older worker that sends only a
 * reason still fails its attempt exactly as before, and lands on
 * `build_failed`, which is what every failure used to be called.
 */
export async function failAttempt(
  db: Database,
  input: {
    attemptId: string;
    reason: string;
    code?: string | null;
    stage?: string | null;
  },
): Promise<RegistryResult<{ jobId: string }>> {
  const [attempt] = await db
    .select()
    .from(formationAttempts)
    .where(eq(formationAttempts.id, input.attemptId))
    .limit(1);
  if (!attempt) return { ok: false, code: "formation_attempt_not_found" };
  if (await unknownForJob(db, attempt.jobId))
    return { ok: false, code: "formation_effect_unknown" };

  const [declaredJob] = await db
    .select()
    .from(formationJobs)
    .where(eq(formationJobs.id, attempt.jobId));
  const sourceOnly =
    declaredJob &&
    JSON.parse(declaredJob.jobJson).requested_outputs?.includes(
      "source_archive",
    );
  const finishedAt = new Date().toISOString();
  // `status = 'running'` belongs in the WHERE, not in an `if` above it. Between
  // reading the row and writing it another worker can claim the job, which
  // supersedes this attempt, or a result can be accepted, which succeeds it —
  // and an unconditional UPDATE would rewrite either of those back to `failed`.
  // A late failure report is the COMMON case, not the exotic one: a worker that
  // uploaded a result and lost the response reports the upload as a failure.
  const [failed] = await db
    .update(formationAttempts)
    .set({
      status: "failed",
      finishedAt,
      // `build_failed` remains the classification when a worker names nothing
      // more specific — but it no longer flattens the ones that do.
      errorCode: safeIdentifier(input.code) ?? "build_failed",
      errorMessage: input.reason,
      errorStage: safeIdentifier(input.stage),
    })
    .where(
      and(
        eq(formationAttempts.id, input.attemptId),
        eq(formationAttempts.status, "running"),
        sourceOnly
          ? sql`EXISTS (SELECT 1 FROM formation_jobs j WHERE j.id=${attempt.jobId} AND j.status='running' AND j.current_attempt_fence=${attempt.attemptFence} AND NOT EXISTS (SELECT 1 FROM formation_job_unknowns u WHERE u.job_id=j.id))`
          : undefined,
      ),
    )
    .returning({ id: formationAttempts.id });
  if (!failed) return { ok: false, code: "formation_attempt_not_running" };

  // Only if this attempt is still the job's current one, AND the job has not
  // already reached a terminal state. The fence alone is not enough: a result
  // accepted by THIS attempt leaves the fence exactly where it is, so a fence
  // check on its own happily demotes a succeeded job to failed.
  await db
    .update(formationJobs)
    .set({ status: "failed", updatedAt: finishedAt })
    .where(
      and(
        eq(formationJobs.id, attempt.jobId),
        eq(formationJobs.currentAttemptFence, attempt.attemptFence),
        inArray(formationJobs.status, ["queued", "running"]),
      ),
    );
  return { ok: true, value: { jobId: attempt.jobId } };
}

/**
 * Accept a result, or refuse it.
 *
 * Refusing is the common case worth getting right: a job may only ever have one
 * accepted result, and a duplicate completion must not mint a second schema.
 */
export async function acceptResult(
  db: Database,
  input: {
    result: FormationResultWire;
    resultDigest: string;
    computeId: string;
    capsuleRevisionId: string;
    /**
     * How to confirm an archive is really in the store.
     *
     * Injected rather than reached for, so the source recording is testable
     * and so this function keeps having exactly one way to learn that bytes
     * exist. Omitted, the source is recorded as identity only: knowing WHICH
     * source a build used is still true when the archive is unreachable.
     */
    headArchive?: (objectKey: string) => Promise<StoredArchive>;
  },
): Promise<RegistryResult<{ resultId: string; computeSchemaId: string }>> {
  const validated = validateFormationResult(input.result);
  if (!validated.ok) {
    return {
      ok: false,
      code: "formation_result_invalid",
      detail: `${validated.code}: ${validated.detail}`,
    };
  }
  const result = validated.value;
  if (await unknownForJob(db, result.job_id))
    return { ok: false, code: "formation_effect_unknown" };
  if (result.status !== "succeeded") {
    return {
      ok: false,
      code: "formation_result_invalid",
      detail: "an unsuccessful result is evidence, not a registerable schema",
    };
  }

  const [acceptedAlready] = await db
    .select({ id: formationResults.id })
    .from(formationResults)
    .where(eq(formationResults.jobId, result.job_id));
  if (acceptedAlready)
    return { ok: false, code: "formation_result_already_accepted" };

  const [job] = await db
    .select()
    .from(formationJobs)
    .where(eq(formationJobs.id, result.job_id))
    .limit(1);
  if (!job) return { ok: false, code: "formation_job_not_found" };
  if (JSON.parse(job.jobJson).requested_outputs?.includes("source_archive"))
    return { ok: false, code: "formation_output_not_admitted" };

  const [attempt] = await db
    .select()
    .from(formationAttempts)
    .where(
      and(
        eq(formationAttempts.id, result.attempt_id),
        eq(formationAttempts.jobId, result.job_id),
      ),
    )
    .limit(1);
  if (!attempt) return { ok: false, code: "formation_attempt_not_found" };

  // Re-checked HERE, not when the attempt started.
  if (
    result.attempt_fence !== attempt.attemptFence ||
    attempt.attemptFence !== job.currentAttemptFence
  ) {
    await db
      .update(formationAttempts)
      .set({ status: "superseded", finishedAt: new Date().toISOString() })
      .where(
        and(
          eq(formationAttempts.id, attempt.id),
          eq(formationAttempts.status, "running"),
        ),
      );
    return { ok: false, code: "formation_attempt_superseded" };
  }

  if (attempt.status !== "running")
    return { ok: false, code: "formation_attempt_not_running" };
  const jobSpec = JSON.parse(job.jobJson) as Partial<FormationJobV1>;
  // This input is a real accepted owner artifact. Its original GitHub identity
  // and measured selection must survive using the existing upload transport.
  const { resolveOwnedSourceArchiveInput, SourceArchiveError } =
    await import("./source_archive");
  let ownedArchive: Awaited<ReturnType<typeof resolveOwnedSourceArchiveInput>> =
    null;
  try {
    ownedArchive = await resolveOwnedSourceArchiveInput(
      db,
      job.requestedByUserId,
      jobSpec.source,
    );
    if (ownedArchive) {
      const descriptor = ownedArchive.result.archive_descriptor;
      const evidence = result.source_evidence;
      if (
        !evidence ||
        evidence.archive_digest !== descriptor.source_archive_digest ||
        evidence.tree_digest !== descriptor.source_tree_digest ||
        evidence.resolver_contract_version !==
          descriptor.resolver_contract_version ||
        evidence.subdirectory !== descriptor.subdirectory ||
        evidence.observed_file_count !== descriptor.observed_file_count ||
        evidence.observed_uncompressed_bytes !==
          descriptor.observed_uncompressed_bytes ||
        result.source_closure_ref !== descriptor.source_closure_ref
      )
        return {
          ok: false,
          code: "formation_result_invalid",
          detail: "owned source archive evidence mismatch",
        };
    }
  } catch (error) {
    if (error instanceof SourceArchiveError)
      return {
        ok: false,
        code: "formation_result_invalid",
        detail: error.code,
      };
    throw error;
  }
  if (result.source_evidence !== undefined) {
    if (
      (job.computeId !== null && job.computeId !== input.computeId) ||
      (job.capsuleRevisionId !== null &&
        job.capsuleRevisionId !== input.capsuleRevisionId)
    )
      return { ok: false, code: "formation_result_job_mismatch" };
    const [owner] = await db
      .select({ id: computes.id })
      .from(computes)
      .where(
        and(
          eq(computes.id, input.computeId),
          eq(computes.ownerUserId, job.requestedByUserId),
        ),
      )
      .limit(1);
    if (!owner) return { ok: false, code: "compute_not_found" };
    const bound = validateFormationSourceEvidenceForSource(
      jobSpec.source,
      result.source_evidence,
    );
    if (!bound.ok)
      return {
        ok: false,
        code: "formation_result_invalid",
        detail: bound.detail,
      };
  }

  // The admission contract, re-checked against what was actually produced.
  //
  // `requested_outputs` is what this job ALLOWED Formation to return, never a
  // decision the control plane made about what the source is. That makes this
  // check load-bearing rather than decorative: it is the only thing standing
  // between a worker and registering a kind of artifact the job never admitted.
  // Fails closed — an unadmitted output is refused, not trimmed.
  const admitted = new Set<string>(
    (jobSpec.requested_outputs ?? []) as string[],
  );
  const ADMISSION: Record<string, string> = {
    static_web: "static_web",
    process_workspace: "process_workspace",
    oci: "oci_image",
    // #1570: the portable-application bundle is admitted only by a job that
    // requested it; the two vocabularies are the same word on purpose.
    portable_application: "portable_application",
  };

  const processCandidate = result.realization_candidates.find(
    (candidate) => candidate.kind === "process",
  );
  const staticCandidate = result.realization_candidates.find(
    (candidate) => candidate.kind === "static_browser",
  );
  const portableCandidate = result.realization_candidates.find(
    (candidate) => candidate.kind === "portable_application",
  );
  if (!processCandidate && !staticCandidate && !portableCandidate) {
    return { ok: false, code: "formation_no_process_candidate" };
  }
  // #1570: the candidate must belong to the SAME result shape the validator
  // enforced; a portable candidate alongside a v1 result is not registrable.
  const v2FormationKind =
    result.protocol === "ato.formation-result.v2"
      ? (result as FormationResultV2).formation_kind
      : undefined;
  if (Boolean(portableCandidate) !== (v2FormationKind === "portable_v2")) {
    return {
      ok: false,
      code: "formation_result_invalid",
      detail:
        "portable_application candidate and formation_kind portable_v2 must appear together",
    };
  }

  // `requested_outputs` is what this job MAY return. A result carrying a kind
  // the job never admitted is refused whole, never trimmed: this is the only
  // place a worker could otherwise register a process workspace for a source
  // nobody approved to run (ato-api#631). The produced kinds include the
  // realization candidates, not only the materializations — an unapproved
  // source must not register a process realization by omitting the artifact.
  const producedKinds = [
    ...result.materializations.map((materialization) => materialization.kind),
    ...(processCandidate ? ["process_workspace"] : []),
    ...(staticCandidate ? ["static_web"] : []),
    ...(portableCandidate ? ["portable_application"] : []),
  ];
  for (const kind of producedKinds) {
    const required = ADMISSION[kind];
    if (!required || !admitted.has(required)) {
      return {
        ok: false,
        code: "formation_output_not_admitted",
        detail: `this job admitted [${[...admitted].sort().join(", ")}] and the result carries ${kind}`,
      };
    }
  }

  const computeSchemaId = `csch_${ulid()}`;
  const resultId = `fres_${ulid()}`;
  let ports: Awaited<ReturnType<typeof dataPortsForSchema>>;
  let operations: Awaited<ReturnType<typeof catalogForSchema>>;
  try {
    ports = await dataPortsForSchema(db, job.requestIdempotencyKey, job.id);
    operations = await catalogForSchema(
      db,
      job.requestIdempotencyKey,
      computeSchemaId,
      job.id,
      result.attempt_id,
    );
  } catch (error) {
    if (
      !(error instanceof OperationError) &&
      !(error instanceof DataResourceError)
    )
      throw error;
    await failAttempt(db, { attemptId: result.attempt_id, reason: error.code });
    return { ok: false, code: "formation_result_invalid", detail: error.code };
  }
  // The Schema's Data Ports, the Operation Catalog and the app-owned Protocol
  // operations are planned together: a collision in the origin-wide register
  // (another account, another implementation, or another app claiming the same
  // protocol) refuses the acceptance before a single row is written. The same
  // function plans the import's copy, so both paths register identical records.
  const dataContract = await planSchemaDataContract(db, {
    schemaId: computeSchemaId,
    computeId: input.computeId,
    publisherUserId: job.requestedByUserId,
    ports,
    catalog: operations.catalog,
    catalogRef: operations.catalogRef,
    // Formation acceptance is the claim: the publisher identity is the account
    // AND the Compute, and the DB trigger catches a concurrent claim.
    existing: "reclaim",
  });
  if (!dataContract.ok)
    return {
      ok: false,
      code: "formation_protocol_operation_collision",
      detail: dataContract.detail,
    };
  const now = new Date().toISOString();

  const writes: [
    Parameters<Database["batch"]>[0][number],
    ...Parameters<Database["batch"]>[0][number][],
  ] = [
    db.insert(formationResults).values({
      id: resultId,
      jobId: result.job_id,
      attemptId: result.attempt_id,
      attemptFence: result.attempt_fence,
      resultJson: JSON.stringify(result),
      resultDigest: input.resultDigest,
      formationKey: result.formation_key,
      sourceClosureRef: result.source_closure_ref,
      computeSchemaRef: result.compute_schema_ref,
      // The schema THIS job produced, written down rather than inferred
      // later. Without it the only way back is "the newest schema on the
      // Compute", which is right exactly until a Compute has two — i.e. from
      // the first update onwards, when it starts handing back another job's
      // build.
      computeSchemaId,
    }),
  ];

  // A Static schema keeps exactly the shape it has today. A process schema has
  // no browser artifact, and records a sentinel rather than borrowing one —
  // pointing at somebody else's Static materialization would be worse than an
  // obviously absent value.
  //
  // #1570: a portable schema also has no Static Web artifact. Its immutable
  // artifact identity is the bundle transport sha256, which is content
  // addressed, but it is NOT a static materialization; the sentinel keeps that
  // distinction while the bundle identity lives in formation_results (and in
  // the ready capsule_bundles row Gate B imports).
  const staticMaterializationId = staticCandidate
    ? staticCandidate.materialization_ref
    : `none:${computeSchemaId}`;

  writes.push(
    db.insert(computeSchemas).values({
      id: computeSchemaId,
      computeId: input.computeId,
      capsuleRevisionId: input.capsuleRevisionId,
      staticMaterializationId,
      stateProtocol: "ato.materialize.browser@1",
      browserStateWritePolicy: operations.catalog.state_write_policy ?? null,
    }),
  );
  // PR5: project the execution image the already-validated receipt names into
  // the runtime image index. This never decides acceptance — no image evidence
  // means no statement is pushed, which is every Formation result on current
  // main — and it rides in the same batch as the result so an accepted result
  // and its observation cannot be observed half-written.
  // `FormationResultV1.protocol` is widened to `string`, so the discriminated
  // check needs the explicit cast; the validator above already established the
  // v2 shape.
  const v2Result =
    result.protocol === "ato.formation-result.v2"
      ? (result as FormationResultV2)
      : null;
  if (v2Result) {
    const imageRows = await runtimeImageRowsFromReceipt({
      receipt: v2Result.verification_receipt,
      origin: {
        originKind: "formation_acceptance",
        originId: resultId,
        attemptId: v2Result.attempt_id,
        contractRef: v2Result.contract_ref,
        derivationRef: v2Result.derivation_ref,
        fullySatisfied: v2Result.verification_receipt?.fully_satisfied === true,
        observedAt: now,
        jobId: v2Result.job_id,
        computeId: input.computeId,
        computeSchemaId,
        capsuleRevisionId: input.capsuleRevisionId,
      },
    });
    if (imageRows.length)
      writes.push(
        db.insert(runtimeImageIndex).values(imageRows).onConflictDoNothing(),
      );
  }
  // PR6: if this job is an operator-requested re-formation, record the new
  // refs and whether K (a ref comparison, never a re-evaluation) is unchanged
  // in the same batch as the acceptance. No pending reformation → no statement,
  // so ordinary acceptance is byte-identical to before.
  const reformationWrite = await recordReformationAccepted(db, {
    jobId: result.job_id,
    result,
    resultDigest: input.resultDigest,
    formationResultId: resultId,
    computeSchemaId,
  });
  if (reformationWrite) writes.push(reformationWrite.statement);
  // The data contract rides in the same batch as the acceptance: the Port
  // rows, the catalog and the origin-wide Protocol register are planned above
  // (a collision was already refused) and are appended here in commit order.
  writes.push(...dataContract.statements);
  writes.push(
    db.insert(computeSchemaKinds).values({
      computeSchemaId,
      kind: portableCandidate
        ? "portable_application"
        : processCandidate
          ? "process"
          : "static_web",
    }),
  );

  if (processCandidate && processCandidate.kind === "process") {
    const workspace = result.materializations.find(
      (materialization) =>
        materialization.content_ref ===
        processCandidate.workspace_materialization_ref,
    );
    // The contract already guarantees this; re-checking costs nothing and the
    // alternative is a schema whose artifact this result never produced.
    if (!workspace) {
      return {
        ok: false,
        code: "formation_result_invalid",
        detail:
          "the process candidate names an artifact this result did not produce",
      };
    }
    writes.push(
      db.insert(computeSchemaProcessRealizations).values({
        computeSchemaId,
        workspaceMaterializationRef:
          processCandidate.workspace_materialization_ref,
        targetTriple: workspace.target.triple,
        workspaceGuestRoot: workspace.target.workspace_guest_root,
        argvJson: JSON.stringify(processCandidate.argv),
        cwdRelative: processCandidate.cwd_relative,
        publicEnvJson: JSON.stringify(processCandidate.public_env),
        runtimeRequirementsJson: JSON.stringify(result.runtime_requirements),
        exportedPortsJson: JSON.stringify(result.exported_ports),
        readinessJson: JSON.stringify(result.readiness_contracts),
        stateSlotsJson: JSON.stringify(result.state_slot_declarations),
        bindingRequirementsJson: JSON.stringify(result.binding_requirements),
        formationResultId: resultId,
      }),
    );
  }

  writes.push(
    db
      .update(formationAttempts)
      .set({ status: "succeeded", finishedAt: now })
      .where(eq(formationAttempts.id, attempt.id)),
  );
  writes.push(
    db
      .update(formationJobs)
      .set({
        status: "succeeded",
        formationKey: result.formation_key,
        updatedAt: now,
      })
      .where(eq(formationJobs.id, job.id)),
  );

  try {
    await db.batch(writes);
  } catch (error) {
    if (await unknownForJob(db, result.job_id))
      return { ok: false, code: "formation_effect_unknown" };
    if (String(error).includes("formation_attempt_not_running")) {
      const [accepted] = await db
        .select({ id: formationResults.id })
        .from(formationResults)
        .where(eq(formationResults.jobId, result.job_id));
      return {
        ok: false,
        code: accepted
          ? "formation_result_already_accepted"
          : "formation_attempt_not_running",
      };
    }
    if (isUniqueConflict(error))
      return { ok: false, code: "formation_result_already_accepted" };
    if (String(error).includes("protocol_operation_publisher_conflict"))
      return {
        ok: false,
        code: "formation_protocol_operation_collision",
        detail: "concurrent protocol publisher claim",
      };
    throw error;
  }

  // Only an accepted result may create source evidence rows. Filing after the
  // fenced acceptance batch prevents a failed/losing accept leaving trusted
  // source rows. Nullable links make a storage/filing failure explicitly
  // unavailable; the accepted result still retains its exact measured block.
  try {
    if (jobSpec.source) {
      const outcome = await recordFormationSourceEvidence(db, {
        source: ownedArchive?.source ?? jobSpec.source,
        evidence: result.source_evidence,
        headArchive: input.headArchive ?? (async () => null),
        newRevisionId: () => `srev_${ulid()}`,
        newMaterializationId: () => `smat_${ulid()}`,
      });
      if (outcome.recorded) {
        await db
          .update(formationResults)
          .set({
            sourceRevisionId: outcome.sourceRevisionId,
            sourceMaterializationId:
              ownedArchive?.result.source_materialization_id ??
              outcome.sourceMaterializationId,
          })
          .where(
            and(
              eq(formationResults.id, resultId),
              eq(formationResults.jobId, result.job_id),
              eq(formationResults.attemptId, result.attempt_id),
              eq(formationResults.attemptFence, result.attempt_fence),
            ),
          );
      }
    }
  } catch {
    // Left unrecorded on purpose. The alternative — failing the result — would
    // turn a filing problem into a lost build.
  }

  return { ok: true, value: { resultId, computeSchemaId } };
}

/** Everything a launch needs, read back from the registered schema. */
export type ProcessRealization = {
  workspaceMaterializationRef: string;
  targetTriple: string;
  workspaceGuestRoot: string;
  argv: string[];
  cwdRelative: string;
  publicEnv: Record<string, string>;
  runtimeRequirements: {
    name: string;
    version: string;
    resolution: string;
  }[];
  exportedPorts: { name: string; protocol: string; guest_port: number }[];
  readiness: { kind: string; port_name?: string; path?: string }[];
  stateSlots: {
    state_key: string;
    mount_target: string;
    access: string;
    protocol: string;
  }[];
};

export async function readProcessRealization(
  db: Database,
  computeSchemaId: string,
): Promise<ProcessRealization | null> {
  return (
    (await readProcessRealizations(db, [computeSchemaId])).get(
      computeSchemaId,
    ) ?? null
  );
}

export async function readProcessRealizations(
  db: Database,
  computeSchemaIds: string[],
): Promise<Map<string, ProcessRealization>> {
  const rows = await selectInD1Chunks([...new Set(computeSchemaIds)], (ids) =>
    db
      .select({
        realization: computeSchemaProcessRealizations,
        adapterKind: formationRetainedRegistrations.adapterKind,
      })
      .from(computeSchemaProcessRealizations)
      .leftJoin(
        formationRetainedRegistrations,
        eq(
          formationRetainedRegistrations.computeSchemaId,
          computeSchemaProcessRealizations.computeSchemaId,
        ),
      )
      .where(inArray(computeSchemaProcessRealizations.computeSchemaId, ids)),
  );
  return new Map(
    rows
      .filter((row) => row.adapterKind !== "retained_verification")
      .map(({ realization: row }) => [
        row.computeSchemaId,
        processRealizationOf(row),
      ]),
  );
}

function processRealizationOf(
  row: typeof computeSchemaProcessRealizations.$inferSelect,
): ProcessRealization {
  return {
    workspaceMaterializationRef: row.workspaceMaterializationRef,
    targetTriple: row.targetTriple,
    workspaceGuestRoot: row.workspaceGuestRoot,
    argv: JSON.parse(row.argvJson),
    cwdRelative: row.cwdRelative,
    publicEnv: JSON.parse(row.publicEnvJson),
    runtimeRequirements: JSON.parse(row.runtimeRequirementsJson),
    exportedPorts: JSON.parse(row.exportedPortsJson),
    readiness: JSON.parse(row.readinessJson),
    stateSlots: JSON.parse(row.stateSlotsJson),
  };
}

/**
 * Whether a write lost to the unique index rather than failing for another
 * reason.
 *
 * The cause chain is walked because drizzle wraps D1's error in a "Failed
 * query" of its own, and the constraint name only appears further down.
 * Matching the wrapper alone would treat a real failure as a duplicate.
 */
function isUniqueConflict(error: unknown): boolean {
  let current: unknown = error;
  for (let depth = 0; depth < 5 && current; depth += 1) {
    const message =
      current instanceof Error ? current.message : String(current);
    if (/UNIQUE constraint failed/i.test(message)) return true;
    current = current instanceof Error ? (current.cause ?? null) : null;
  }
  return false;
}
