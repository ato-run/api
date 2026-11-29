/**
 * Derivation re-formation orchestration (PR6).
 *
 * Goal: rebuild an existing ComputeSchema from the SAME source with the current
 * (patched) runtime catalog, and record the old/new Derivation (D) and Contract
 * (K) refs side by side.
 *
 * What this module is NOT:
 *   - a new Formation pipeline. It calls the existing `createSourceSchema`, which
 *     calls the existing `submitFormationJob`; acceptance stays in `acceptResult`.
 *   - a K evaluator. The Contract body never reaches ato-api — only refs do — so
 *     `kEqual` is a ref comparison, nothing more.
 *   - a way around the existing guards. The 24h upload expiry, archive approval,
 *     stale-schema and process-approval checks all still run; an original source
 *     that cannot pass them is recorded as `source_unavailable` and no Formation
 *     job is created.
 *
 * The candidate row is written BEFORE the job so a refusal and a crash are both
 * visible, and the operator's `idempotency_key` (unique per `from_schema_id`)
 * makes a replay return the same row instead of starting a second build. A row
 * left `pending` without a job id is resumed on replay.
 */
import { and, eq, sql } from "drizzle-orm";
import { ulid } from "ulid";
import type { BatchItem } from "drizzle-orm/batch";

import type { Bindings } from "../../bindings";
import { createDb, type Database } from "../../db";
import {
  computes,
  derivationReformations,
  formationJobs,
  formationResults,
} from "../../db/schema";
import { mayFormUpdateForCompute } from "../compute_instances/schema_update";
import {
  createSourceSchema,
  sourceArchiveAdmission,
  SourceServiceError,
} from "../compute_sources/service";
import { getAppSchemaSourceReference } from "../compute_sources/source_tree";
import { canonicalJson } from "../execution_contract_v1";
import { sha256Ref } from "../capsule_bundle";
import {
  compareResults,
  type Difference,
  type VersionedDifference,
} from "./gateway";
import type { FormationResultV2, FormationResultWire } from "./contract_v1";

export type DerivationReformationRow =
  typeof derivationReformations.$inferSelect;
export type DerivationReformationStatus = DerivationReformationRow["status"];

export type ReformationStartInput = {
  computeId: string;
  fromSchemaId: string;
  idempotencyKey: string;
  /** Audit identity of the operator who asked (the Compute owner is resolved
   *  separately; an operator acts on behalf of the owner's existing App). */
  requestedBy: string;
  ledgerRef?: string | null;
  note?: string | null;
};

export type ReformationStartResult =
  | {
      ok: true;
      reformation: DerivationReformationRow;
      formationJobId: string | null;
    }
  | {
      ok: false;
      code: string;
      httpStatus: 404 | 409;
      detail?: string;
      reformation?: DerivationReformationRow;
    };

function utf8Buffer(text: string): ArrayBuffer {
  const bytes = new TextEncoder().encode(text);
  return bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength,
  ) as ArrayBuffer;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

/**
 * The canonical input subset whose equality means "the same authoring inputs".
 *
 * K is only a hash: when `contract_ref` changes, this fingerprint is what lets
 * the record name a candidate cause (`authoring_changed`) instead of forcing an
 * operator to re-derive it from a job row. `target` / `requested_outputs` /
 * `policy` are included because they are the other job inputs a re-formation
 * must hold constant; none of them is inside K.
 */
export async function jobAuthoringFingerprint(
  jobJson: string,
): Promise<string | null> {
  let job: Record<string, unknown> | null = null;
  try {
    job = asRecord(JSON.parse(jobJson));
  } catch {
    return null;
  }
  if (!job) return null;
  return sha256Ref(
    utf8Buffer(
      canonicalJson({
        authoring: job.authoring ?? null,
        target: job.target ?? null,
        requested_outputs: Array.isArray(job.requested_outputs)
          ? job.requested_outputs
          : [],
        policy: job.policy ?? null,
      }),
    ),
  );
}

/**
 * What a runtime-catalog re-formation is ALLOWED to change in a result.
 *
 * Everything else `compareResults` reports is `unexpected_semantic_drift`.
 * `derivation_ref` is not one of compareResults' fields (it compares execution
 * shape, not refs), so it is classified in the summary alongside these.
 */
export const REFORMATION_EXPECTED_DIFFERENCES: VersionedDifference[] = [
  { field: "runtime_requirements", why: "runtime catalog update" },
  { field: "materializations", why: "artifact rebuilt with the new catalog" },
  {
    field: "provenance.policy_version",
    why: "runtime catalog policy version",
  },
  { field: "provenance.network_policy", why: "runtime catalog policy" },
];

/**
 * The already-registered ComputeSchemas whose Formation result declared this
 * runtime version.
 *
 * Read from `formation_results.result_json` rather than a column: a static Node
 * build never gets a `compute_schema_process_realizations` row, so the process
 * table would silently miss exactly the apps this sweep is for. D1's JSON1 is
 * used the same way elsewhere in the schema.
 *
 * Read-only. Selecting candidates starts nothing.
 */
export async function affectedSchemas(
  db: Database,
  input: { name: string; version: string },
): Promise<
  Array<{
    computeSchemaId: string;
    computeId: string;
    formationResultId: string;
    resultDigest: string;
    jobId: string;
    contractRef: string | null;
    derivationRef: string | null;
    runtimeJson: string | null;
  }>
> {
  const rows = await db.all<{
    compute_schema_id: string;
    compute_id: string;
    formation_result_id: string;
    result_digest: string;
    job_id: string;
    contract_ref: string | null;
    derivation_ref: string | null;
    runtime_json: string | null;
  }>(sql`
    SELECT fr.compute_schema_id,
           cs.compute_id,
           fr.id AS formation_result_id,
           fr.result_digest,
           json_extract(fr.result_json, '$.job_id') AS job_id,
           json_extract(fr.result_json, '$.contract_ref') AS contract_ref,
           json_extract(fr.result_json, '$.derivation_ref') AS derivation_ref,
           json_extract(fr.result_json, '$.runtime_requirements') AS runtime_json
      FROM formation_results fr
      JOIN compute_schemas cs ON cs.id = fr.compute_schema_id
     WHERE json_extract(fr.result_json, '$.protocol') = 'ato.formation-result.v2'
       AND EXISTS (
         SELECT 1 FROM json_each(fr.result_json, '$.runtime_requirements') runtime
          WHERE json_extract(runtime.value, '$.name') = ${input.name}
            AND json_extract(runtime.value, '$.version') = ${input.version}
       )
     ORDER BY fr.created_at DESC
  `);
  return rows.map((row) => ({
    computeSchemaId: row.compute_schema_id,
    computeId: row.compute_id,
    formationResultId: row.formation_result_id,
    resultDigest: row.result_digest,
    jobId: row.job_id,
    contractRef: row.contract_ref,
    derivationRef: row.derivation_ref,
    runtimeJson: row.runtime_json,
  }));
}

/** The one pending candidate for a new Formation job, if any. */
async function pendingReformationForJob(
  db: Database,
  jobId: string,
): Promise<DerivationReformationRow | undefined> {
  const [row] = await db
    .select()
    .from(derivationReformations)
    .where(
      and(
        eq(derivationReformations.newJobId, jobId),
        eq(derivationReformations.status, "pending"),
      ),
    )
    .limit(1);
  return row;
}

/**
 * Mark a candidate `source_unavailable` (or `failed`) with the reason and
 * return the projected refusal. No job is created in either case.
 */
async function refuseStart(
  db: Database,
  reformationId: string,
  input: ReformationStartInput,
  status: "source_unavailable" | "failed",
  detail: string,
): Promise<ReformationStartResult> {
  await db
    .update(derivationReformations)
    .set({ status, detail, updatedAt: new Date().toISOString() })
    .where(eq(derivationReformations.id, reformationId));
  const [reformation] = await db
    .select()
    .from(derivationReformations)
    .where(eq(derivationReformations.id, reformationId));
  return {
    ok: false,
    code:
      status === "source_unavailable"
        ? "source_unavailable"
        : "reformation_failed",
    httpStatus: 409,
    detail: `${detail} (compute ${input.computeId}, schema ${input.fromSchemaId})`,
    reformation,
  };
}

function projectExisting(
  reformation: DerivationReformationRow,
): ReformationStartResult {
  if (reformation.status === "source_unavailable") {
    return {
      ok: false,
      code: "source_unavailable",
      httpStatus: 409,
      detail: reformation.detail ?? "source_unavailable",
      reformation,
    };
  }
  if (reformation.status === "failed") {
    return {
      ok: false,
      code: "reformation_failed",
      httpStatus: 409,
      detail: reformation.detail ?? "failed",
      reformation,
    };
  }
  return {
    ok: true,
    reformation,
    formationJobId: reformation.newJobId,
  };
}

/**
 * Start (or resume / replay) a re-formation of `fromSchemaId` from its original
 * source archive.
 *
 * Existing guards are preserved on purpose. In particular an expired upload is
 * NOT re-opened for inspection-and-build: it becomes `source_unavailable` with
 * the guard's reason, and the author has to submit the source again. The same
 * applies to an unapproved archive and a missing object.
 */
export async function startReformation(
  env: Bindings,
  input: ReformationStartInput,
): Promise<ReformationStartResult> {
  const db = createDb(env.DB);

  // Replay: the same operator key returns the same candidate. A pending row
  // left without a job (crash between candidate and job creation) resumes.
  const [existing] = await db
    .select()
    .from(derivationReformations)
    .where(
      and(
        eq(derivationReformations.fromSchemaId, input.fromSchemaId),
        eq(derivationReformations.idempotencyKey, input.idempotencyKey),
      ),
    )
    .limit(1);
  if (existing) {
    if (existing.status === "pending" && existing.newJobId === null) {
      return continuePending(env, db, existing, input);
    }
    return projectExisting(existing);
  }

  const [compute] = await db
    .select({ ownerUserId: computes.ownerUserId })
    .from(computes)
    .where(eq(computes.id, input.computeId))
    .limit(1);
  if (!compute?.ownerUserId) {
    return { ok: false, code: "compute_not_found", httpStatus: 404 };
  }
  const ownerUserId = compute.ownerUserId;
  const allowed = await mayFormUpdateForCompute(db, {
    computeId: input.computeId,
    ownerUserId,
    fromSchemaId: input.fromSchemaId,
  });
  if (!allowed.ok) {
    return {
      ok: false,
      code: allowed.error,
      httpStatus: allowed.error === "update_from_schema_stale" ? 409 : 404,
    };
  }

  const [oldResult] = await db
    .select()
    .from(formationResults)
    .where(eq(formationResults.computeSchemaId, input.fromSchemaId))
    .limit(1);
  if (!oldResult) {
    return {
      ok: false,
      code: "reformation_old_result_not_found",
      httpStatus: 409,
      detail: "the from_schema_id has no accepted Formation result",
    };
  }
  let oldResultJson: Record<string, unknown> | null = null;
  try {
    oldResultJson = asRecord(JSON.parse(oldResult.resultJson));
  } catch {
    oldResultJson = null;
  }
  const oldContractRef =
    typeof oldResultJson?.contract_ref === "string"
      ? oldResultJson.contract_ref
      : null;
  const oldDerivationRef =
    typeof oldResultJson?.derivation_ref === "string"
      ? oldResultJson.derivation_ref
      : null;
  if (
    oldResultJson?.protocol !== "ato.formation-result.v2" ||
    !oldContractRef ||
    !oldDerivationRef
  ) {
    // Without refs there is nothing to compare the new result against, and
    // claiming `k_equal` would be an invention.
    return {
      ok: false,
      code: "reformation_old_result_not_comparable",
      httpStatus: 409,
      detail:
        "the existing schema's result carries no v2 Contract/Derivation refs",
    };
  }

  // The old job is the input-side evidence a K comparison alone cannot give:
  // its digest pins the whole job input, and the authoring fingerprint turns a
  // K change into a diagnosis.
  const [oldJob] = await db
    .select()
    .from(formationJobs)
    .where(eq(formationJobs.id, oldResult.jobId))
    .limit(1);
  const oldAuthoringFingerprint = oldJob
    ? await jobAuthoringFingerprint(oldJob.jobJson)
    : null;

  const reformationId = `refm_${ulid()}`;
  const nowIso = new Date().toISOString();
  const runtimeRequirements = oldResultJson.runtime_requirements;
  try {
    await db.insert(derivationReformations).values({
      id: reformationId,
      status: "pending",
      computeId: input.computeId,
      fromSchemaId: input.fromSchemaId,
      idempotencyKey: input.idempotencyKey,
      oldFormationResultId: oldResult.id,
      oldResultDigest: oldResult.resultDigest,
      oldContractRef,
      oldDerivationRef,
      oldSourceClosureRef: oldResult.sourceClosureRef,
      oldJobDigest: oldJob?.jobDigest ?? null,
      oldAuthoringFingerprint,
      oldRuntimeJson:
        runtimeRequirements === undefined
          ? null
          : JSON.stringify(runtimeRequirements),
      ledgerRef: input.ledgerRef ?? null,
      note: input.note ?? null,
      requestedBy: input.requestedBy,
      createdAt: nowIso,
      updatedAt: nowIso,
    });
  } catch (error) {
    // A concurrent replay won the unique insert; return that row instead.
    const [winner] = await db
      .select()
      .from(derivationReformations)
      .where(
        and(
          eq(derivationReformations.fromSchemaId, input.fromSchemaId),
          eq(derivationReformations.idempotencyKey, input.idempotencyKey),
        ),
      )
      .limit(1);
    if (winner) return projectExisting(winner);
    throw error;
  }
  const [candidate] = await db
    .select()
    .from(derivationReformations)
    .where(eq(derivationReformations.id, reformationId));
  return continuePending(env, db, candidate, input);
}

/**
 * Resolve the original source and create the new Formation job.
 *
 * Split out so a replay of a `pending`/jobless candidate resumes rather than
 * returning a row that will never progress.
 */
async function continuePending(
  env: Bindings,
  db: Database,
  candidate: DerivationReformationRow,
  input: ReformationStartInput,
): Promise<ReformationStartResult> {
  const [compute] = await db
    .select({ ownerUserId: computes.ownerUserId })
    .from(computes)
    .where(eq(computes.id, candidate.computeId))
    .limit(1);
  if (!compute?.ownerUserId) {
    return refuseStart(
      db,
      candidate.id,
      input,
      "source_unavailable",
      "compute_not_found",
    );
  }
  const ownerUserId = compute.ownerUserId;
  const source = await getAppSchemaSourceReference(
    env,
    ownerUserId,
    candidate.fromSchemaId,
  ).catch(() => null);
  if (
    !source ||
    source.status !== "source_reference_retained" ||
    !source.upload_id ||
    !source.source_archive_digest
  ) {
    return refuseStart(
      db,
      candidate.id,
      input,
      "source_unavailable",
      `source_reference_${source?.status ?? "unavailable"}`,
    );
  }

  const uploadId = source.upload_id;
  const archiveDigest = source.source_archive_digest;
  let admission: Awaited<ReturnType<typeof sourceArchiveAdmission>>;
  try {
    admission = await sourceArchiveAdmission(
      env,
      ownerUserId,
      uploadId,
      archiveDigest,
      { inspectExpired: true },
    );
  } catch (error) {
    const reason =
      error instanceof SourceServiceError
        ? error.code
        : "source_inspect_failed";
    return refuseStart(db, candidate.id, input, "source_unavailable", reason);
  }
  // Deliberately NOT bypassed: an expired upload stays expired, and an
  // unapproved archive stays unapproved. Re-submitting the source is the way
  // forward, so no new job is created here.
  if (!admission.archive_reference_eligible) {
    return refuseStart(
      db,
      candidate.id,
      input,
      "source_unavailable",
      admission.blocked_reasons.join(",") || "source_archive_not_eligible",
    );
  }

  let queued: Awaited<ReturnType<typeof createSourceSchema>>;
  try {
    queued = await createSourceSchema(
      env,
      ownerUserId,
      `reform:${candidate.id}`,
      {
        source: {
          kind: "archive",
          upload_id: uploadId,
          expected_archive_digest: archiveDigest,
        },
        metadata: {},
      },
      { computeId: candidate.computeId, fromSchemaId: candidate.fromSchemaId },
    );
  } catch (error) {
    const code =
      error instanceof SourceServiceError ? error.code : "reformation_failed";
    const status = code === "upload_expired" ? "source_unavailable" : "failed";
    return refuseStart(db, candidate.id, input, status, code);
  }

  const updatedAt = new Date().toISOString();
  await db
    .update(derivationReformations)
    .set({ newJobId: queued.formation_job_id, updatedAt })
    .where(eq(derivationReformations.id, candidate.id));
  const [updated] = await db
    .select()
    .from(derivationReformations)
    .where(eq(derivationReformations.id, candidate.id));
  return {
    ok: true,
    reformation: updated,
    formationJobId: queued.formation_job_id,
  };
}

/**
 * The acceptance-time half: one conditional UPDATE when a `pending` candidate
 * points at this job, or `null` so the acceptance batch is byte-identical to
 * what it was before PR6.
 *
 * K identity is `contract_ref` equality, and that is ALL it is. A weak authored
 * Contract can hold the same K for different source bytes, so this also compares
 * the captured source closure:
 *
 *   kEqual && same source closure && same authoring  -> accepted
 *   kEqual && same source closure && authoring moved -> accepted (K is still the
 *                                                     same object; recorded as
 *                                                     authoring_input_changed)
 *   kEqual && DIFFERENT source closure               -> source_changed_same_k,
 *                                                     never "accepted"
 *   !kEqual                                          -> contract_changed, with a
 *                                                     candidate cause in detail
 *
 * `fullySatisfied` is the worker's validated receipt value; nothing here
 * evaluates K or re-derives the receipt.
 */
export async function recordReformationAccepted(
  db: Database,
  input: {
    jobId: string;
    result: FormationResultWire;
    resultDigest: string;
    formationResultId: string;
    computeSchemaId: string;
  },
): Promise<{ statement: BatchItem<"sqlite"> } | null> {
  const candidate = await pendingReformationForJob(db, input.jobId);
  if (!candidate) return null;

  const v2 =
    input.result.protocol === "ato.formation-result.v2"
      ? (input.result as FormationResultV2)
      : null;
  const newContractRef = v2?.contract_ref ?? null;
  const newDerivationRef = v2?.derivation_ref ?? null;
  const receipt = v2?.verification_receipt ?? null;
  const fullySatisfied = receipt?.fully_satisfied === true;
  const receiptDigest = receipt
    ? await sha256Ref(utf8Buffer(canonicalJson(receipt)))
    : null;

  // Input-side evidence for the new side: the job row is authoritative for the
  // digest/fingerprint, not anything the result claims.
  const newSourceClosureRef = input.result.source_closure_ref ?? null;
  const [newJob] = await db
    .select()
    .from(formationJobs)
    .where(eq(formationJobs.id, input.jobId))
    .limit(1);
  const newJobDigest = newJob?.jobDigest ?? null;
  const newAuthoringFingerprint = newJob
    ? await jobAuthoringFingerprint(newJob.jobJson)
    : null;

  const [oldResultRow] = candidate.oldFormationResultId
    ? await db
        .select()
        .from(formationResults)
        .where(eq(formationResults.id, candidate.oldFormationResultId))
        .limit(1)
    : [];
  let oldResultWire: FormationResultWire | null = null;
  if (oldResultRow) {
    try {
      oldResultWire = JSON.parse(
        oldResultRow.resultJson,
      ) as FormationResultWire;
    } catch {
      oldResultWire = null;
    }
  }
  // compareResults only classifies what it is told to expect; a catalog
  // re-formation may legitimately change the runtime and the rebuilt artifact
  // shape, and nothing else.
  const differences: Difference[] = oldResultWire
    ? compareResults(
        oldResultWire,
        input.result,
        REFORMATION_EXPECTED_DIFFERENCES,
      )
    : [];

  const comparable = Boolean(
    newContractRef &&
    newDerivationRef &&
    candidate.oldContractRef &&
    candidate.oldDerivationRef,
  );
  const kEqual = comparable
    ? candidate.oldContractRef === newContractRef
    : null;
  const sourceClosureEqual =
    candidate.oldSourceClosureRef === newSourceClosureRef;
  const authoringComparable =
    candidate.oldAuthoringFingerprint !== null &&
    newAuthoringFingerprint !== null;
  const authoringChanged =
    authoringComparable &&
    candidate.oldAuthoringFingerprint !== newAuthoringFingerprint;
  const derivationChanged =
    newDerivationRef !== null &&
    candidate.oldDerivationRef !== newDerivationRef;

  let status: DerivationReformationStatus;
  let detail: string | null = null;
  if (!comparable) {
    status = "failed";
    detail = "new_result_has_no_comparable_contract_ref";
  } else if (kEqual === false) {
    // Name the candidate cause instead of leaving an operator to re-derive it.
    const causes: string[] = [];
    if (!sourceClosureEqual) causes.push("source_changed");
    if (authoringChanged) causes.push("authoring_changed");
    status = "contract_changed";
    detail = `contract_changed:${
      causes.length > 0 ? causes.join(",") : "k_recipe_changed"
    }`;
  } else if (!sourceClosureEqual) {
    // K is the same OBJECT, but not the same inputs: a weak authored Contract
    // does not capture the source, so this must not be recorded as accepted.
    status = "source_changed_same_k";
    detail = "same_contract_different_source_closure";
  } else if (authoringChanged) {
    // Same K object, same source closure; the authoring inputs moved. K is
    // unchanged, so this is not a contract change — but it is recorded.
    status = "accepted";
    detail = "authoring_input_changed";
  } else if (fullySatisfied) {
    status = "accepted";
    detail = null;
  } else {
    status = "failed";
    detail = "runtime_verification_not_satisfied";
  }

  const classification = {
    schema: "ato.reformation-difference-classification/1",
    k_equal: kEqual,
    derivation_changed: derivationChanged,
    derivation_classification: derivationChanged
      ? "expected_versioned_difference"
      : "no_change",
    contract_changed: kEqual === false,
    source_closure_changed: !sourceClosureEqual,
    authoring_input_changed: authoringChanged,
    authoring_fingerprint_comparable: authoringComparable,
    job_input_changed:
      candidate.oldJobDigest !== null && newJobDigest !== null
        ? candidate.oldJobDigest !== newJobDigest
        : null,
    expected_fields: differences
      .filter(
        (entry) => entry.classification === "expected_versioned_difference",
      )
      .map((entry) => entry.field)
      .sort(),
    unexpected_fields: differences
      .filter((entry) => entry.classification === "unexpected_semantic_drift")
      .map((entry) => entry.field)
      .sort(),
    differences,
  };

  // NOTE: returned wrapped, not directly — an async function returning a Drizzle
  // query builder would AWAIT it (the builder is thenable), executing the UPDATE
  // before the acceptance batch and handing back a D1Result instead of a query.
  const statement: BatchItem<"sqlite"> = db
    .update(derivationReformations)
    .set({
      status,
      newSchemaId: input.computeSchemaId,
      newFormationResultId: input.formationResultId,
      newResultDigest: input.resultDigest,
      newContractRef,
      newDerivationRef,
      newSourceClosureRef,
      newJobDigest,
      newAuthoringFingerprint,
      newRuntimeJson: JSON.stringify(input.result.runtime_requirements),
      differenceClassificationJson: JSON.stringify(classification),
      kEqual,
      fullySatisfied,
      receiptDigest,
      detail,
      updatedAt: new Date().toISOString(),
    })
    .where(
      and(
        eq(derivationReformations.id, candidate.id),
        eq(derivationReformations.status, "pending"),
        eq(derivationReformations.newJobId, input.jobId),
      ),
    );
  return { statement };
}
