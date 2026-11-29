/** Durable successful Source evidence, not a Capsule/Instance/Run permission. */
import { and, eq } from "drizzle-orm";
import { z } from "zod";
import type { Database } from "../../db";
import {
  formationSourceResults,
  formationExplorationSubmissions,
  satisfyAttempts,
  runtimeCapabilityProfiles,
  runtimeNetworkSearches,
} from "../../db/schema";
import { RuntimeNetworkError } from "./coordinator";
import { readyRetained } from "./retained_objects";
import { searchSnapshot } from "./search_state";
import { runSearchAuthority } from "./receipt_authority";

const ref = z.string().regex(/^sha256:[a-f0-9]{64}$/);
const recordSchema = z.strictObject({
  schema: z.literal("ato.formation-source-result/1"),
  owner_scope: z.string().min(1),
  search_id: z.string().min(1),
  attempt_id: z.string().min(1),
  source_closure_ref: ref,
  contract_ref: ref,
  derivation_ref: ref,
  retained_ref: ref,
  runtime_id: z.string().min(1),
  environment_id: z.string().min(1),
  capability_profile_ref: ref,
  target_triple: z.string().min(1),
});
const fail = (code: string): never => {
  throw new RuntimeNetworkError(
    code,
    409,
    "successful Source evidence is unavailable",
  );
};

export async function ensureSourceResult(
  db: Database,
  owner: string,
  searchId: string,
  retainedRef: string,
) {
  const object = await readyRetained(db, owner, retainedRef);
  const submitted = await db
    .select()
    .from(formationExplorationSubmissions)
    .where(
      and(
        eq(formationExplorationSubmissions.ownerUserId, owner),
        eq(formationExplorationSubmissions.searchId, searchId),
        eq(formationExplorationSubmissions.attemptId, object.creationAttemptId),
      ),
    )
    .get();
  if (!submitted) return fail("source_result_submission_required");
  const attempt = await db
    .select()
    .from(satisfyAttempts)
    .where(eq(satisfyAttempts.id, submitted.attemptId))
    .get();
  if (!attempt || attempt.status !== "pass" || !attempt.resultJson)
    return fail("source_result_attempt_not_pass");
  const result = JSON.parse(attempt.resultJson);
  if (
    result.attestation?.candidate_stop !== "confirmed" ||
    !["succeeded", "not_applicable"].includes(
      result.formation_attempt?.outcomes?.cleanup?.state,
    )
  )
    return fail("source_result_stop_unconfirmed");
  const profile = await db
    .select()
    .from(runtimeCapabilityProfiles)
    .where(eq(runtimeCapabilityProfiles.factsRef, attempt.capabilityProfileRef))
    .get();
  if (!profile) return fail("source_result_profile_required");
  const state = await searchSnapshot(db, owner, searchId);
  const decision = runSearchAuthority({
    operation: "project_source_result",
    state,
    submission: JSON.parse(submitted.submissionJson),
    retained_ref: retainedRef,
    descriptor_json: object.descriptorJson,
    capability_profile_ref: profile.factsRef,
    capability_facts: JSON.parse(profile.factsJson),
  });
  if (decision.status !== "source_result_ready")
    return fail("source_result_projection_refused");
  const envelope = z
    .strictObject({
      status: z.literal("source_result_ready"),
      source_result_ref: ref,
      source_result_json: z.string().max(16384),
    })
    .safeParse(decision);
  if (!envelope.success) return fail("source_result_projection_invalid");
  const parsed = recordSchema.safeParse(
    JSON.parse(envelope.data.source_result_json),
  );
  if (!parsed.success) return fail("source_result_projection_invalid");
  const p = parsed.data;
  if (
    p.owner_scope !== owner ||
    p.search_id !== searchId ||
    p.attempt_id !== submitted.attemptId ||
    p.retained_ref !== retainedRef
  )
    return fail("source_result_owner_mismatch");
  await db
    .insert(formationSourceResults)
    .values({
      resultRef: envelope.data.source_result_ref,
      ownerUserId: owner,
      searchId,
      attemptId: p.attempt_id,
      sourceClosureRef: p.source_closure_ref,
      contractRef: p.contract_ref,
      derivationRef: p.derivation_ref,
      retainedId: object.id,
      retainedRef,
      runtimeId: p.runtime_id,
      environmentId: p.environment_id,
      capabilityProfileRef: p.capability_profile_ref,
      targetTriple: p.target_triple,
      resultJson: envelope.data.source_result_json,
      createdAt: attempt.finishedAt!,
    })
    .onConflictDoNothing();
  const saved = await db
    .select()
    .from(formationSourceResults)
    .where(
      and(
        eq(formationSourceResults.ownerUserId, owner),
        eq(formationSourceResults.searchId, searchId),
        eq(formationSourceResults.attemptId, submitted.attemptId),
      ),
    )
    .get();
  if (
    !saved ||
    saved.resultRef !== envelope.data.source_result_ref ||
    saved.resultJson !== envelope.data.source_result_json
  )
    return fail("source_result_conflict");
  return saved;
}

/** Read the Rust-selected submission, never the latest retained object. This
 * owner view exposes evidence metadata, not capability or execution grants. */
export async function sourceResultView(
  db: Database,
  owner: string,
  searchId: string,
) {
  const owned = await db
    .select({ id: runtimeNetworkSearches.searchId })
    .from(runtimeNetworkSearches)
    .where(
      and(
        eq(runtimeNetworkSearches.ownerUserId, owner),
        eq(runtimeNetworkSearches.searchId, searchId),
      ),
    )
    .get();
  if (!owned)
    throw new RuntimeNetworkError(
      "search_not_found",
      404,
      "Source Search not found",
    );
  const state = await searchSnapshot(db, owner, searchId);
  const selected = z
    .object({ attempt_id: z.string().min(1) })
    .safeParse(state.exploration_submission);
  if (!selected.success) return fail("source_result_submission_required");
  const acceptedAttempt = state.attempts.find(
    (a) => a.attempt_id === selected.data.attempt_id,
  );
  const retained = ref.safeParse(acceptedAttempt?.retained_ref);
  if (!retained.success) return fail("source_result_retention_required");
  const saved = await ensureSourceResult(db, owner, searchId, retained.data);
  if (saved.attemptId !== selected.data.attempt_id)
    return fail("source_result_selection_mismatch");
  return {
    schema: "ato.formation-source-result-view/1",
    source_result_ref: saved.resultRef,
    search_id: saved.searchId,
    attempt_id: saved.attemptId,
    source_closure_ref: saved.sourceClosureRef,
    contract_ref: saved.contractRef,
    derivation_ref: saved.derivationRef,
    retained_ref: saved.retainedRef,
    runtime_id: saved.runtimeId,
    environment_id: saved.environmentId,
    capability_profile_ref: saved.capabilityProfileRef,
    target_triple: saved.targetTriple,
    permission: "functional_verification_required",
  };
}
