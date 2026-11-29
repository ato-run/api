/** Owner-authorized functional Run, using the existing writer/lease and retained
 * Runtime Network execution. A fresh Search owns every private assignment. */
import { and, eq } from "drizzle-orm";
import { ulid } from "ulid";
import { z } from "zod";
import type { Database } from "../../db";
import {
  formationFunctionalRuns as functional,
  formationRetainedRegistrations as registrations,
  computeInstances,
  computeSchemaProcessRealizations,
  runnerDevices,
  runtimeEnvironments,
  runtimeCapabilityProfiles,
  runnerLeases,
  runs,
  satisfyRequests,
  formationExplorationSubmissions,
  runtimeNetworkRetained,
  computeInstanceRunStates,
} from "../../db/schema";
import { releaseWriter } from "../dynamic_state/writer";
import { reclaimAbandonedWriters } from "../dynamic_state/reclaim";
import { sha256Digest } from "../static_web/contract";
import {
  dispatchRuntimeLaunch,
  bindRunToLease,
} from "../runtime_launch/dispatch";
import { createSatisfy, RuntimeNetworkError } from "./coordinator";
import { registerRetainedProcess } from "./retained_registration";
import {
  RetainedRegistrationSchema,
  ProjectionSchema,
} from "./retained_contract";
import { runSearchAuthority } from "./receipt_authority";
import { rehydrateProposalHistory } from "./proposal_storage";
import { searchSnapshot } from "./search_state";
import {
  ExecutionRequirementsSchema,
  SearchBudgetSchema,
  SearchIdSchema,
  RetainedSatisfyRequestSchema,
} from "./protocol";
import { VariableRequirementSchema } from "./variables";
// Bounded transport mirror only: the common Rust authority validates bindings,
// selectors, typed scalars and explicit authority against the exact retained D.
const scalar = z.enum(["string", "boolean", "integer"]);
const binding = z.string().min(1).max(128);
const responseBinding = z
  .strictObject({
    binding,
    json_pointer: z.string().max(256).optional(),
    html_text_id: z.string().min(1).max(128).optional(),
    json_object_key: z
      .strictObject({
        pointer: z.string().max(256),
        where_pointer: z.string().min(1).max(256),
        binding,
      })
      .optional(),
    scalar,
    max_bytes: z.number().int().min(1).max(4096),
  })
  .refine(
    (v) =>
      Number(Boolean(v.json_pointer)) +
        Number(v.html_text_id !== undefined) +
        Number(v.json_object_key !== undefined) ===
      1,
    "exactly one response capture selector",
  );
const responseCheck = z
  .strictObject({
    binding,
    json_pointer: z.string().max(256).optional(),
    header_name: z.string().min(1).max(64).optional(),
    scalar: scalar.optional(),
  })
  .refine(
    (v) =>
      Number(Boolean(v.json_pointer)) + Number(v.header_name !== undefined) ===
      1,
    "exactly one response check selector",
  );
const operation = z.strictObject({
  port: z.string().max(64),
  request: z.strictObject({
    method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
    path: z.string().max(2048),
    json_bindings: z.record(z.string().max(128), binding),
    header_bindings: z
      .record(
        z.string().max(64),
        z.strictObject({ binding, encoding: z.enum(["direct", "bearer"]) }),
      )
      .optional(),
    path_bindings: z.record(z.string().max(128), binding).optional(),
    cookie_bindings: z.record(z.string().max(128), binding).optional(),
    json_types: z.record(z.string().max(128), scalar).optional(),
    cookies: z.boolean().optional(),
  }),
  accepted_statuses: z.array(z.number().int().min(200).max(599)).min(1).max(16),
  when: z
    .strictObject({
      path: z.string().max(2048),
      statuses: z.array(z.number().int().min(200).max(599)).min(1).max(16),
    })
    .optional(),
  response_bindings: z.array(responseBinding).max(8).optional(),
  response_checks: z.array(responseCheck).max(8).optional(),
});
export const FunctionalRunSchema = RetainedRegistrationSchema.extend({
  registration_request_id: z.string().regex(/^[\x21-\x7e]{1,128}$/),
  search_id: SearchIdSchema,
  runtime_id: z.string().min(1).max(128),
  environment_id: z.string().min(1).max(64),
  budget: SearchBudgetSchema.refine(
    (b) => b.max_attempts === 1 && b.mode === "first_pass",
    "one explicitly approved functional attempt",
  ),
  ceiling: ExecutionRequirementsSchema,
  acceptance: z
    .strictObject({
      schema: z.literal("ato.functional-http-acceptance/1"),
      variables: z.array(VariableRequirementSchema).max(16),
      operations: z.array(operation).max(4),
    })
    .optional(),
});
const fail = (code: string, status: 404 | 409 = 409): never => {
  throw new RuntimeNetworkError(
    code,
    status,
    "functional verification could not proceed under the saved authorization",
  );
};
export async function startFunctionalRun(
  db: Database,
  bucket: R2Bucket,
  owner: string,
  originSearch: string,
  input: z.infer<typeof FunctionalRunSchema>,
  baseHost: string,
  now = new Date(),
) {
  if (input.search_id === originSearch)
    return fail("functional_search_must_be_fresh");
  const digest = await sha256Digest(
    JSON.stringify([owner, "functional_run", input.request_id]),
  );
  const fingerprint = await sha256Digest(JSON.stringify([originSearch, input]));
  const existing = await db
    .select()
    .from(functional)
    .where(
      and(
        eq(functional.ownerUserId, owner),
        eq(functional.requestDigest, digest),
      ),
    )
    .get();
  if (existing) {
    if (existing.fingerprint !== fingerprint)
      return fail("functional_run_conflict");
    const active = await db
      .select({
        instanceId: computeInstances.id,
        schemaId: computeInstances.currentSchemaId,
      })
      .from(computeInstances)
      .innerJoin(
        registrations,
        eq(registrations.computeSchemaId, computeInstances.currentSchemaId),
      )
      .where(
        and(
          eq(registrations.id, existing.registrationId),
          eq(computeInstances.ownerUserId, owner),
          eq(computeInstances.status, "active"),
        ),
      )
      .get();
    if (!active) return fail("functional_instance_unavailable");
    const request = await db
      .select()
      .from(satisfyRequests)
      .where(
        and(
          eq(satisfyRequests.requestedByUserId, owner),
          eq(satisfyRequests.searchId, existing.searchId),
        ),
      )
      .get();
    return {
      registration_id: existing.registrationId,
      compute_instance_id: active.instanceId,
      compute_schema_id: active.schemaId,
      search_id: existing.searchId,
      run_id: existing.runId,
      lease_id: existing.leaseId,
      satisfy_id: request?.id ?? null,
      status: request?.status ?? "preparation_incomplete",
      ack: "unknown",
    };
  }
  const reused = await db
    .select()
    .from(satisfyRequests)
    .where(
      and(
        eq(satisfyRequests.requestedByUserId, owner),
        eq(satisfyRequests.searchId, input.search_id),
      ),
    )
    .get();
  if (reused) return fail("functional_search_not_fresh");
  const runtime = await db
    .select()
    .from(runnerDevices)
    .where(
      and(
        eq(runnerDevices.id, input.runtime_id),
        eq(runnerDevices.userId, owner),
        eq(runnerDevices.status, "active"),
        eq(runnerDevices.tokenAudience, "ato-user-runner"),
      ),
    )
    .get();
  if (!runtime) return fail("functional_runtime_not_found", 404);
  const environment = await db
    .select({ facts: runtimeCapabilityProfiles.factsJson })
    .from(runtimeEnvironments)
    .innerJoin(
      runtimeCapabilityProfiles,
      eq(
        runtimeCapabilityProfiles.factsRef,
        runtimeEnvironments.currentFactsRef,
      ),
    )
    .where(
      and(
        eq(runtimeEnvironments.runtimeId, input.runtime_id),
        eq(runtimeEnvironments.environmentId, input.environment_id),
      ),
    )
    .get();
  if (
    !environment ||
    JSON.parse(environment.facts)["formation.functional_verification.v1"] !==
      "true"
  )
    return fail("functional_runtime_unsupported");
  const registered = await registerRetainedProcess(
    db,
    owner,
    originSearch,
    { ...input, request_id: input.registration_request_id },
    baseHost,
    {
      ceiling: input.ceiling,
      ...(input.acceptance ? { acceptance: input.acceptance } : {}),
    },
  );
  const registration = await db
    .select()
    .from(registrations)
    .where(eq(registrations.id, registered.registration_id))
    .get();
  const object = await db
    .select()
    .from(runtimeNetworkRetained)
    .where(eq(runtimeNetworkRetained.id, registration!.retainedId))
    .get();
  const submission = await db
    .select()
    .from(formationExplorationSubmissions)
    .where(
      and(
        eq(formationExplorationSubmissions.ownerUserId, owner),
        eq(formationExplorationSubmissions.searchId, originSearch),
        eq(formationExplorationSubmissions.attemptId, registration!.attemptId),
      ),
    )
    .get();
  const state = await searchSnapshot(db, owner, originSearch);
  const decision = runSearchAuthority({
    operation: "project_retained_verification",
    state,
    submission: JSON.parse(submission!.submissionJson),
    retained_ref: object!.retainedRef,
    descriptor_json: object!.descriptorJson,
    ceiling: input.ceiling,
    ...(input.acceptance ? { acceptance: input.acceptance } : {}),
  });
  if (decision.status !== "retained_verification_ready")
    return fail("functional_projection_refused");
  const p = ProjectionSchema.parse(decision.projection);
  const meta = z
    .strictObject({
      source_closure_ref: z.string().regex(/^sha256:[a-f0-9]{64}$/),
      variable_requirements: z.array(VariableRequirementSchema).max(32),
    })
    .parse(decision.verification);

  const instance = await db
    .select()
    .from(computeInstances)
    .where(eq(computeInstances.id, registered.compute_instance_id))
    .get();
  const runId = `frun_${ulid()}`,
    leaseId = `flease_${ulid()}`,
    deadline = now.getTime() + input.budget.deadline_seconds * 1000;
  const dispatch = await dispatchRuntimeLaunch(db, {
    runId,
    computeId: instance!.computeId,
    computeSchemaId: registered.compute_schema_id,
    computeInstanceId: registered.compute_instance_id,
    materializationRef: p.workspace_materialization_ref,
    realization: { kind: "process", argv: p.argv },
    publicEnv: Object.entries(p.public_env).map(([name, value]) => ({
      name,
      value,
    })),
    secretGrants: [],
    endpoints: [
      {
        name: "http",
        protocol: "http",
        guest_port: p.exported_ports[0].guest_port,
        allocation: "automatic",
      },
    ],
    readiness: {
      kind: "http",
      endpoint_name: "http",
      path: p.readiness[0].path,
      timeout_ms: Math.min(60000, input.budget.deadline_seconds * 1000),
    },
    stateKey: p.state_slots[0].state_key,
    mountTarget: p.state_slots[0].mount_target,
  });
  if (!dispatch.ok) return fail("functional_state_unavailable");
  try {
    const grant = {
      schema: "ato.functional-verification-state/1",
      search_id: input.search_id,
      lease_id: leaseId,
      deadline_ms: deadline,
      ceiling: input.ceiling,
      launch_spec_digest: dispatch.value.specDigest,
      launch_spec: dispatch.value.spec,
      ...(input.acceptance ? { acceptance: input.acceptance } : {}),
    };
    await db.batch([
      db.insert(runs).values({
        id: runId,
        userId: owner,
        placement: "external-runner",
        status: "queued",
      }),
      db.insert(runnerLeases).values({
        id: leaseId,
        runId,
        runnerId: input.runtime_id,
        status: "claimed",
        claimedAt: now.toISOString(),
        expiresAt: new Date(deadline).toISOString(),
        commandJson: JSON.stringify({
          kind: "formation_verification_state",
          run_id: runId,
          launch_spec_digest: dispatch.value.specDigest,
        }),
      }),
    ]);
    if (!(await bindRunToLease(db, { runId, leaseId })))
      return fail("functional_lease_scope_missing");
    await db.insert(functional).values({
      ownerUserId: owner,
      searchId: input.search_id,
      requestDigest: digest,
      fingerprint,
      registrationId: registration!.id,
      runtimeId: input.runtime_id,
      runId,
      leaseId,
      grantJson: JSON.stringify(grant),
      variableRequirementsJson: JSON.stringify(meta.variable_requirements),
      applicationRef: meta.source_closure_ref,
      createdAt: now.toISOString(),
    });
    // Descriptor and recipe came through the same Rust authority above. Only
    // existing declared metadata enters the common Satisfy path, no fresh D/K.
    const descriptor = JSON.parse(object!.descriptorJson);
    const history = await rehydrateProposalHistory(db, owner, originSearch);
    const admitted = history
      .flatMap((h) => h.outcomes)
      .find(
        (o) =>
          o.status === "admitted" &&
          o.derivation_ref === descriptor.derivation_ref,
      );
    const old =
      admitted?.status === "admitted"
        ? admitted.candidate
        : state.frozen.candidates.find(
            (d: any) => d.derivation_ref === descriptor.derivation_ref,
          );
    if (!old) return fail("functional_recipe_metadata_missing");
    const request = RetainedSatisfyRequestSchema.parse({
      protocol: "ato.runtime-network/0",
      search_id: input.search_id,
      contract_ref: descriptor.contract_ref,
      base_contract_ref: descriptor.base_contract_ref,
      base_contract: descriptor.base_contract,
      ...(descriptor.browser_contract
        ? { browser_contract: descriptor.browser_contract }
        : {}),
      input: { kind: "retained", retained_ref: object!.retainedRef },
      authorized_derivations: [
        {
          derivation_ref: descriptor.derivation_ref,
          effects: old.effects,
          requirements: old.requirements,
          provisions: old.provisions,
        },
      ],
      runtime_constraint: {
        kind: "exact",
        runtime_id: input.runtime_id,
        environment_id: input.environment_id,
      },
      bindings: {},
      policy: {
        network: "denied",
        allow_managed: false,
      },
      budget: input.budget,
    });
    const created = await createSatisfy(db, bucket, owner, request, now);
    return {
      registration_id: registered.registration_id,
      compute_instance_id: registered.compute_instance_id,
      compute_schema_id: registered.compute_schema_id,
      search_id: input.search_id,
      run_id: runId,
      lease_id: leaseId,
      satisfy_id: created.satisfy_id,
      status: "running",
      ack: "unknown",
    };
  } catch (error) {
    // A published mapping may already have yielded an assignment: preserve its
    // recovery identity and quarantine. Never recreate a Search on replay.
    const saved = await db
      .select()
      .from(functional)
      .where(
        and(
          eq(functional.ownerUserId, owner),
          eq(functional.searchId, input.search_id),
        ),
      )
      .get();
    if (saved) {
      await db
        .update(runnerLeases)
        .set({ status: "failed", stopRequestedAt: now.toISOString() })
        .where(eq(runnerLeases.id, leaseId));
      await reclaimAbandonedWriters(db, { now });
    } else {
      // No functional ticket can exist before its immutable mapping. The writer
      // was acquired solely by this local preparation and is safe to release.
      await releaseWriter(db, {
        slotId: dispatch.value.slotId,
        runId,
        writerFence: dispatch.value.spec.state_attachments[0].writer_fence!,
      });
      await db
        .update(computeInstanceRunStates)
        .set({ status: "aborted" })
        .where(eq(computeInstanceRunStates.runId, runId));
      await db
        .update(runnerLeases)
        .set({ status: "failed", stopRequestedAt: now.toISOString() })
        .where(eq(runnerLeases.id, leaseId));
    }
    throw error;
  }
}

export async function functionalTicket(
  db: Database,
  owner: string,
  search: string,
) {
  const row = await db
    .select()
    .from(functional)
    .where(
      and(eq(functional.ownerUserId, owner), eq(functional.searchId, search)),
    )
    .get();
  return row ? JSON.parse(row.grantJson) : null;
}
