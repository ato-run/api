import { ensureSourceResult } from "./source_result";
/** Register a proven retained process through the ordinary Source registry.
 * No launch, placement, private grant, assessment or Capsule recapture here. */
import { and, eq } from "drizzle-orm";
import { ulid } from "ulid";
import type { z } from "zod";
import type { Database } from "../../db";
import {
  computeInstances,
  computeSchemas,
  computes,
  computeSchemaKinds,
  computeSchemaProcessRealizations,
  formationResults,
  formationExplorationSubmissions,
  satisfyAttempts,
  runtimeCapabilityProfiles,
  formationRetainedRegistrations as registrations,
  runtimeNetworkRetained,
} from "../../db/schema";
import { sha256Digest } from "../static_web/contract";
import { instanceOfSchema } from "../compute_instances/instances";
import { RuntimeNetworkError } from "./coordinator";
import { readyRetained } from "./retained_objects";
import { searchSnapshot } from "./search_state";
import { runSearchAuthority } from "./receipt_authority";
import {
  RetainedRegistrationSchema,
  ProjectionSchema,
} from "./retained_contract";
export {
  RetainedRegistrationSchema,
  ProjectionSchema,
} from "./retained_contract";
const fail = (code: string, status: 400 | 404 | 409 = 409): never => {
  throw new RuntimeNetworkError(
    code,
    status,
    "retained candidate cannot be registered under this authorization",
  );
};

export async function registerRetainedProcess(
  db: Database,
  owner: string,
  searchId: string,
  input: z.infer<typeof RetainedRegistrationSchema>,
  baseHost: string,
  verification?: { ceiling: unknown; acceptance?: unknown },
) {
  if (input.source_instance_id && input.source_result_ref)
    return fail("source_anchor_selector_conflict", 400);
  const requestDigest = await sha256Digest(
    JSON.stringify([owner, "retained_registration", input.request_id]),
  );
  const fingerprint = await sha256Digest(
    JSON.stringify([
      searchId,
      input.retained_ref,
      input.source_instance_id ?? null,
      input.source_result_ref ?? null,
      input.target_triple,
      input.permission,
      ...(verification ? ["retained_verification"] : []),
    ]),
  );
  const find = () =>
    db
      .select()
      .from(registrations)
      .where(
        and(
          eq(registrations.ownerUserId, owner),
          eq(registrations.requestDigest, requestDigest),
        ),
      )
      .get();
  let registration = await find();
  if (registration && registration.fingerprint !== fingerprint)
    return fail("retained_registration_conflict");
  // The legacy branch still requires an existing active owner Source Instance.
  // The normal Source branch never invents one or borrows its sealed point.
  const legacy = input.source_instance_id
    ? await db
        .select({
          instance: computeInstances,
          schema: computeSchemas,
          compute: computes,
        })
        .from(computeInstances)
        .innerJoin(
          computeSchemas,
          eq(computeSchemas.id, computeInstances.currentSchemaId),
        )
        .innerJoin(computes, eq(computes.id, computeInstances.computeId))
        .where(
          and(
            eq(computeInstances.id, input.source_instance_id),
            eq(computeInstances.ownerUserId, owner),
            eq(computeInstances.status, "active"),
          ),
        )
        .get()
    : null;
  if (input.source_instance_id && !legacy)
    return fail("source_instance_not_found", 404);
  const sourceResult = legacy
    ? null
    : await ensureSourceResult(db, owner, searchId, input.retained_ref);
  if (
    input.source_result_ref &&
    sourceResult?.resultRef !== input.source_result_ref
  )
    return fail("source_result_scope_mismatch");
  if (!registration) {
    const object = await readyRetained(db, owner, input.retained_ref);
    const submitted = await db
      .select()
      .from(formationExplorationSubmissions)
      .where(
        and(
          eq(formationExplorationSubmissions.ownerUserId, owner),
          eq(formationExplorationSubmissions.searchId, searchId),
          eq(
            formationExplorationSubmissions.attemptId,
            object.creationAttemptId,
          ),
        ),
      )
      .get();
    if (!submitted) return fail("retained_submission_required");
    const attempt = await db
      .select()
      .from(satisfyAttempts)
      .where(eq(satisfyAttempts.id, submitted.attemptId))
      .get();
    if (!attempt || attempt.status !== "pass" || !attempt.resultJson)
      return fail("retained_attempt_not_pass");
    const result = JSON.parse(attempt.resultJson);
    if (
      result.attestation?.candidate_stop !== "confirmed" ||
      !["succeeded", "not_applicable"].includes(
        result.formation_attempt?.outcomes?.cleanup?.state,
      )
    )
      return fail("retained_stop_unconfirmed");
    const state = await searchSnapshot(db, owner, searchId);
    const decision = runSearchAuthority({
      operation: verification
        ? "project_retained_verification"
        : "project_retained_registration",
      ...(verification ?? {}),
      state,
      submission: JSON.parse(submitted.submissionJson),
      retained_ref: input.retained_ref,
      descriptor_json: object.descriptorJson,
    });
    if (
      decision.status !==
      (verification
        ? "retained_verification_ready"
        : "retained_registration_ready")
    )
      return fail("retained_registration_refused");
    const parsed = ProjectionSchema.safeParse(decision.projection);
    if (!parsed.success) return fail("retained_projection_invalid");
    const p = parsed.data;
    if (legacy) {
      const original = await db
        .select()
        .from(formationResults)
        .where(
          and(
            eq(formationResults.computeSchemaId, legacy.schema.id),
            eq(
              formationResults.sourceClosureRef,
              state.frozen.initial_source?.closure_ref ?? "",
            ),
          ),
        )
        .get();
      if (!original || !legacy.schema.capsuleRevisionId)
        return fail("source_closure_anchor_required");
    }
    const profile = await db
      .select()
      .from(runtimeCapabilityProfiles)
      .where(
        eq(runtimeCapabilityProfiles.factsRef, attempt.capabilityProfileRef),
      )
      .get();
    const facts = profile ? JSON.parse(profile.factsJson) : {};
    const expected =
      sourceResult?.targetTriple ??
      (facts["platform.os"] === "linux"
        ? (
            {
              x86_64: "x86_64-unknown-linux-gnu",
              aarch64: "aarch64-unknown-linux-gnu",
            } as Record<string, string>
          )[facts["platform.arch"]]
        : undefined);
    if (expected !== input.target_triple)
      return fail("retained_target_mismatch");
    const schemaId = `csch_${ulid()}`,
      id = `frreg_${ulid()}`,
      createdAt = new Date().toISOString();
    const computeId = legacy?.compute.id ?? `cmp_${ulid()}`;
    try {
      const writes = [
        db.insert(computeSchemas).values({
          id: schemaId,
          computeId,
          capsuleRevisionId: legacy?.schema.capsuleRevisionId ?? null,
          sourceResultRef: sourceResult?.resultRef ?? null,
          staticMaterializationId: `none:${schemaId}`,
        }),
        db
          .insert(computeSchemaKinds)
          .values({ computeSchemaId: schemaId, kind: "process" }),
        db.insert(computeSchemaProcessRealizations).values({
          computeSchemaId: schemaId,
          workspaceMaterializationRef: p.workspace_materialization_ref,
          targetTriple: input.target_triple,
          workspaceGuestRoot: p.workspace_guest_root,
          argvJson: JSON.stringify(p.argv),
          cwdRelative: p.cwd_relative,
          publicEnvJson: JSON.stringify(p.public_env),
          runtimeRequirementsJson: JSON.stringify(p.runtime_requirements),
          exportedPortsJson: JSON.stringify(p.exported_ports),
          readinessJson: JSON.stringify(p.readiness),
          stateSlotsJson: JSON.stringify(p.state_slots),
          bindingRequirementsJson: "[]",
          formationResultId: null,
        }),
        db.insert(registrations).values({
          id,
          ownerUserId: owner,
          requestDigest,
          fingerprint,
          searchId,
          attemptId: submitted.attemptId,
          retainedId: object.id,
          sourceInstanceId: input.source_instance_id ?? null,
          sourceResultRef: sourceResult?.resultRef ?? null,
          computeSchemaId: schemaId,
          permission: input.permission,
          adapterKind: verification ? "retained_verification" : "process",
          createdAt,
        }),
      ] as const;
      await db.batch(
        legacy
          ? writes
          : [
              db.insert(computes).values({
                id: computeId,
                ownerUserId: owner,
                originKind: "local_upload",
                originKey: null,
                displayName: "Formation functional verification",
              }),
              ...writes,
            ],
      );
    } catch (error) {
      const raced = await find();
      if (!raced) throw error;
      if (raced.fingerprint !== fingerprint)
        return fail("retained_registration_conflict");
    }
    registration = await find();
    if (!registration) return fail("retained_registration_missing");
  }
  const destination = await db
    .select({ compute: computes, schema: computeSchemas })
    .from(computeSchemas)
    .innerJoin(computes, eq(computes.id, computeSchemas.computeId))
    .where(eq(computeSchemas.id, registration.computeSchemaId))
    .get();
  if (!destination || destination.compute.ownerUserId !== owner)
    return fail("retained_registration_missing");
  const instance = await instanceOfSchema(db, {
    ownerUserId: owner,
    compute: destination.compute,
    schemaId: registration.computeSchemaId,
    baseHost,
    idempotencyKey: `retained:${requestDigest}`,
    resolveSourcePresentation: false,
  });
  const current = await db
    .select()
    .from(computeInstances)
    .where(
      and(
        eq(computeInstances.id, instance.instance_id),
        eq(computeInstances.ownerUserId, owner),
        eq(computeInstances.status, "active"),
      ),
    )
    .get();
  if (!current || current.currentSchemaId !== registration.computeSchemaId)
    return fail("retained_instance_unavailable");
  return {
    registration_id: registration.id,
    search_id: searchId,
    attempt_id: registration.attemptId,
    retained_ref: input.retained_ref,
    source_result_ref: registration.sourceResultRef,
    compute_schema_id: registration.computeSchemaId,
    compute_instance_id: instance.instance_id,
    permission: registration.permission,
    run_status: "not_started",
    placement_status: "requires_confirmation",
  };
}

/** Lease scope has already matched the exact Run's workspace digest. Resolve
 * its registered retained bytes without exposing their private R2 key. */
export async function registeredRetainedWorkspace(
  db: Database,
  schemaId: string,
  reference: string,
) {
  const row = await db
    .select({
      key: runtimeNetworkRetained.objectKey,
      ref: runtimeNetworkRetained.contentRef,
    })
    .from(registrations)
    .innerJoin(
      runtimeNetworkRetained,
      eq(runtimeNetworkRetained.id, registrations.retainedId),
    )
    .where(eq(registrations.computeSchemaId, schemaId))
    .get();
  return row?.ref === reference ? row.key : null;
}
