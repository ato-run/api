import {
  assertSatisfySourceOrigin,
  sourceOriginPredicate,
  type SourceArchiveOrigin,
} from "./source_archive_intake";
import { formationJobs } from "../../db/schema";
import { ensureSourceResult } from "./source_result";
import { reclaimAbandonedWriters } from "../dynamic_state/reclaim";
import { functionalTicket } from "./functional_run";
import {
  formationFunctionalRuns,
  computeInstanceRunStates,
  instanceStateRevisions,
  runnerLeases,
  runs,
} from "../../db/schema";
import { z } from "zod";
import {
  VariableRequirementSchema,
  resolveVariables,
  listVariables,
  registerVariable,
  registrationId,
  matchesVariable,
  VariableResolutionError,
} from "./variables";
import {
  loadProposalRound,
  rehydrateProposalHistory,
  openProposalRound,
  claimProposalRound,
  completeProposalRound,
  claimHostedProposalRound,
  completeHostedProposalRound,
  expireProposalRound,
  ProposalStorageError,
} from "./proposal_storage";
import { hostedBoundDriverFence, hostedTerminalObservationFence, type BoundHostedDriverFence } from "./hosted_driver_lease";
import { hostedReviewPending } from "./hosted_exploration_consent";
import {
  frozenSearchJson,
  ensureSearchFrozen,
  searchDecision,
  searchSnapshot,
  normalizeChoice,
  type Placement,
} from "./search_state";
import { readyRetained } from "./retained_objects";
/**
 * Runtime Network Phase 1 coordinator.
 *
 * Owns the lifecycle of a SatisfyRequest:
 *
 *   accept → candidates (with filter evidence) → rank
 *     → ticket #1 → Runtime claims → result
 *       pass              → VerifiedRoute; first_pass stops here
 *       fail/inconclusive → next candidate, only if the effects are
 *                           disposable and no single Runtime was pinned
 *       UNKNOWN           → nothing more for the whole search until its
 *                           owner resolves the attempt
 *     → settled: satisfied | unsatisfied | exhausted | stopped
 *
 * UNKNOWN is an attempt that was handed to a Runtime and whose result cannot
 * be known: claimed and never reported, or reported with a start record the
 * Runtime could not finish (`attempt_record: started_unfinished`). It is not
 * a failure, not inconclusive and not expired, and no effect class turns it
 * into one — `effects` decides whether a KNOWN non-pass may be followed by
 * another try, and nothing about an attempt whose result is not known.
 *
 * A request belongs to a search (`search_id`, opaque). One request of a
 * search is active at a time, and while an attempt of the search is
 * unresolved-UNKNOWN no ticket is issued and no request is accepted for it.
 * Only the request's owner resolves it, with a typed finding and a note.
 *
 * A ticket fixes D, I, the Runtime and the environment. Nothing after issue
 * rewrites it, and a result that names a different D or K is not accepted as
 * a pass. A verified route records that K was met — it is never K's identity.
 *
 * The budget belongs to the search (ADR-031): its first request freezes it,
 * and every request of the search spends from it. A ticket reserves its
 * attempt-local caps when it is issued; its claim, expiry and result settle
 * that reservation in the same statement as the attempt's transition (see
 * migration 0297). Nothing is refunded once an attempt is claimed.
 */
import {
  reserveSource,
  uploadSource,
  finalizeSource,
  readySource,
} from "./source_objects";
import { and, asc, desc, eq, isNull, lt, sql, type SQL } from "drizzle-orm";
import { ulid } from "ulid";

import type { createDb } from "../../db";
import { isUniqueConstraintError } from "../../db/errors";
import {
  runnerDevices,
  runtimeAvailability,
  runtimeCapabilityProfiles,
  runtimeEnvironments,
  runtimeNetworkSearches,
  runtimeNetworkBuildRecords,
  satisfyAttempts,
  satisfyCandidates,
  satisfyDecisions,
  satisfyEvidence,
  satisfyGenerations,
  satisfyRequests,
  verifiedRoutes,
  formationExplorationSubmissions,
} from "../../db/schema";
import {
  MAX_ATTEMPT_EXPANDED_BYTES,
  MAX_ATTEMPT_STORED_BYTES,
  MAX_SOURCE_BYTES,
  SEARCH_BUDGET_VERSION,
  AttemptResultSchema,
  ExplorationPhaseTimingReceiptSchema,
  UnknownResolutionSchema,
  GenerationSubmissionSchema,
  ProposalClaimSchema,
  AuthorizedDerivationSchema,
  type AttemptResult,
  type AttemptTicket,
  type AvailabilityReport,
  type Descriptor,
  type Requirement,
  type RuntimeAttestation,
  type SatisfyRequest,
  type SourceSatisfyRequest,
  type RetainedSatisfyRequest,
  type SearchBudget,
  type TicketResourceBudget,
  type UnknownResolution,
} from "./protocol";
import {
  candidates as buildCandidates,
  hardFilter,
  isOnline,
  rank,
  routeKey,
  SAFE_EFFECTS,
  type EnvironmentView,
  type SelectionContext,
} from "./select";

import {
  acceptRouteReceipt,
  runSearchAuthority,
  validateRetainedDescriptor,
  validateFrozenContract,
  type ReceiptExpectation,
} from "./receipt_authority";

import {
  projectFormationFailure,
  projectFormationAttemptFailure,
  type FormationFailureContext,
} from "../formation/failure_classification";

type Db = ReturnType<typeof createDb>;

/** Preserve existing evidence; timing metadata has no free text/value fields. */
export function projectExplorationEvidence(receipts: unknown[]): unknown[] {
  return receipts.flatMap((value) => {
    if (!value || typeof value !== "object" || Array.isArray(value)) return [];
    const kind = (value as { kind?: unknown }).kind;
    if (kind === "exploration_phase_timings") {
      const parsed = ExplorationPhaseTimingReceiptSchema.safeParse(value);
      return parsed.success ? [parsed.data] : [];
    }
    return typeof kind === "string" &&
      [
        "exploration_network_evidence",
        "exploration_authority_evidence",
        "exploration_execution_facts",
        "exploration_source_oci_evidence",
      ].includes(kind)
      ? [value]
      : [];
  });
}

/**
 * A pending attempt nobody claimed for this long expires; a claimed attempt
 * with no result for this long is UNKNOWN.
 */
export const ATTEMPT_TIMEOUT_MS = 30 * 60_000;

/** Why an attempt is UNKNOWN. */
export type UnknownReason =
  /** Claimed, and no result arrived in time. */
  | "result_not_received"
  /** The Runtime reported that its start record was never finished. */
  | "attempt_record_unfinished"
  | "attempt_history_unavailable"
  | "blocking_attempt_unknown"
  /** Execution was recorded, but its workload is not confirmed terminated. */
  | "candidate_stop_unconfirmed";

export class RuntimeNetworkError extends Error {
  constructor(
    readonly code: string,
    readonly status: 400 | 403 | 404 | 409 | 413 | 503,
    message: string,
  ) {
    super(message);
  }
}

const nowIso = (now: Date) => now.toISOString();

async function sha256(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return `sha256:${[...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** JCS of a flat string map: sorted keys, compact. */
function canonicalFacts(facts: Record<string, string>): string {
  return JSON.stringify(
    Object.fromEntries(
      Object.entries(facts).sort(([a], [b]) => (a < b ? -1 : 1)),
    ),
  );
}

/** Digest of a fact set: the capability profile's identity. */
export async function factsRef(facts: Record<string, string>): Promise<string> {
  return sha256(new TextEncoder().encode(canonicalFacts(facts)));
}

// ─────────────────────────────────────────────────────── Runtime side

/**
 * A Runtime advertises its execution environments; the set replaces the last.
 *
 * Facts are stored once per content (`runtime_capability_profiles`, never
 * updated); an environment only points at its current profile. A route
 * verified under an earlier profile keeps resolving to those exact facts.
 */
export async function advertise(
  db: Db,
  runtimeId: string,
  descriptor: Descriptor,
  now: Date,
) {
  const advertised = [];
  for (const environment of descriptor.environments) {
    const ref = await factsRef(environment.facts);
    await db
      .insert(runtimeCapabilityProfiles)
      .values({
        factsRef: ref,
        factsJson: canonicalFacts(environment.facts),
        firstSeenAt: nowIso(now),
      })
      .onConflictDoNothing();
    advertised.push({ environmentId: environment.environment_id, ref });
  }
  await db
    .delete(runtimeEnvironments)
    .where(eq(runtimeEnvironments.runtimeId, runtimeId));
  for (const { environmentId, ref } of advertised) {
    await db.insert(runtimeEnvironments).values({
      runtimeId,
      environmentId,
      currentFactsRef: ref,
      agentVersion: descriptor.agent_version,
      advertisedAt: nowIso(now),
    });
  }
}

export async function reportAvailability(
  db: Db,
  runtimeId: string,
  report: AvailabilityReport,
  now: Date,
) {
  await db
    .insert(runtimeAvailability)
    .values({
      runtimeId,
      observedAt: nowIso(now),
      capacity: report.capacity,
      currentSlots: report.current_slots,
      health: report.health,
    })
    .onConflictDoUpdate({
      target: runtimeAvailability.runtimeId,
      set: {
        observedAt: nowIso(now),
        capacity: report.capacity,
        currentSlots: report.current_slots,
        health: report.health,
      },
    });
}

type LoadedEnvironment = EnvironmentView & { agentVersion: string };

/** Every advertised environment, with its Runtime's identity and availability. */
async function loadEnvironments(db: Db): Promise<LoadedEnvironment[]> {
  const rows = await db
    .select({
      env: runtimeEnvironments,
      profile: runtimeCapabilityProfiles,
      runner: runnerDevices,
      availability: runtimeAvailability,
    })
    .from(runtimeEnvironments)
    .innerJoin(
      runtimeCapabilityProfiles,
      eq(
        runtimeCapabilityProfiles.factsRef,
        runtimeEnvironments.currentFactsRef,
      ),
    )
    .innerJoin(
      runnerDevices,
      eq(runnerDevices.id, runtimeEnvironments.runtimeId),
    )
    .leftJoin(
      runtimeAvailability,
      eq(runtimeAvailability.runtimeId, runtimeEnvironments.runtimeId),
    );
  return rows.map(({ env, profile, runner, availability }) => ({
    runtimeId: env.runtimeId,
    environmentId: env.environmentId,
    ownerUserId: runner.userId,
    managementKind: runner.managementKind,
    status: runner.status,
    drainedAt: runner.drainedAt,
    facts: JSON.parse(profile.factsJson) as Record<string, string>,
    factsRef: profile.factsRef,
    agentVersion: env.agentVersion,
    availability: availability
      ? {
          observedAt: availability.observedAt,
          capacity: availability.capacity,
          currentSlots: availability.currentSlots,
          health: availability.health,
        }
      : null,
  }));
}

// ─────────────────────────────────────────────────────── requester side

function base64ToBytes(text: string): Uint8Array {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function selectionContext(
  userId: string,
  request: Pick<
    SatisfyRequest,
    "runtime_constraint" | "policy" | "browser_contract" | "bindings"
  >,
  now: Date,
): SelectionContext {
  return {
    requesterUserId: userId,
    constraint: request.runtime_constraint,
    network: request.policy.network,
    allowManaged: request.policy.allow_managed,
    browserContract: request.browser_contract !== undefined,
    bindings: request.bindings,
    now,
  };
}

/**
 * An unresolved UNKNOWN attempt anywhere in this requester's search, if
 * there is one. Another account's search with the same id is not read.
 */
async function unresolvedUnknown(db: Db, userId: string, searchId: string) {
  const [found] = await db
    .select({
      attemptId: satisfyAttempts.id,
      satisfyId: satisfyAttempts.satisfyId,
    })
    .from(satisfyAttempts)
    .innerJoin(
      satisfyRequests,
      eq(satisfyRequests.id, satisfyAttempts.satisfyId),
    )
    .where(
      and(
        eq(satisfyRequests.requestedByUserId, userId),
        eq(satisfyRequests.searchId, searchId),
        eq(satisfyAttempts.status, "unknown"),
        isNull(satisfyAttempts.unknownResolvedAt),
      ),
    )
    .orderBy(asc(satisfyAttempts.createdAt))
    .limit(1);
  return found ?? null;
}

/** Why a new request may not join this search, if it may not. */
async function searchRefusal(
  db: Db,
  userId: string,
  searchId: string,
): Promise<RuntimeNetworkError | null> {
  const requests = await db
    .select({ id: satisfyRequests.id, status: satisfyRequests.status })
    .from(satisfyRequests)
    .where(
      and(
        eq(satisfyRequests.requestedByUserId, userId),
        eq(satisfyRequests.searchId, searchId),
      ),
    );
  if (requests.some((r) => r.status === "stopped")) {
    return new RuntimeNetworkError(
      "search_stopped",
      409,
      "this search was stopped by its owner; a new search needs a new search_id",
    );
  }
  const unknown = await unresolvedUnknown(db, userId, searchId);
  if (unknown) {
    return new RuntimeNetworkError(
      "search_effect_unknown",
      409,
      `attempt ${unknown.attemptId} of this search may have run and its result is not known; ` +
        "nothing more runs for the search until its owner resolves it",
    );
  }
  const active = requests.find(
    (r) => r.status === "running" || r.status === "unknown",
  );
  if (active) {
    return new RuntimeNetworkError(
      "search_request_active",
      409,
      `request ${active.id} of this search is still active`,
    );
  }
  return null;
}

// ─────────────────────────────────────────────────────── search budget

type SearchRow = typeof runtimeNetworkSearches.$inferSelect;

async function loadSearch(
  db: Db,
  userId: string,
  searchId: string,
): Promise<SearchRow | null> {
  const [search] = await db
    .select()
    .from(runtimeNetworkSearches)
    .where(
      and(
        eq(runtimeNetworkSearches.ownerUserId, userId),
        eq(runtimeNetworkSearches.searchId, searchId),
      ),
    )
    .limit(1);
  return search ?? null;
}

/** The row a search's first request creates: its frozen budget, nothing spent. */
function frozenSearch(
  userId: string,
  searchId: string,
  budget: SearchBudget,
  now: Date,
): SearchRow {
  return {
    frozenJson: null,
    revision: 0,
    ownerUserId: userId,
    searchId,
    budgetVersion: SEARCH_BUDGET_VERSION,
    mode: budget.mode,
    createdAt: nowIso(now),
    deadlineSeconds: budget.deadline_seconds,
    deadlineAt: nowIso(
      new Date(now.getTime() + budget.deadline_seconds * 1000),
    ),
    maxAttempts: budget.max_attempts,
    attemptsUsed: 0,
    attemptsReserved: 0,
    maxTransferBytes: budget.max_transfer_bytes,
    transferUsed: 0,
    transferReserved: 0,
    maxExpandedBytes: budget.max_expanded_bytes,
    expandedUsed: 0,
    expandedReserved: 0,
    maxStoredBytes: budget.max_stored_bytes,
    storedUsed: 0,
    storedReserved: 0,
    decisionsUsed: 0,
  };
}

/** Exactly the budget the search was frozen with: no field raised or lowered. */
function sameBudget(search: SearchRow, budget: SearchBudget): boolean {
  return (
    search.budgetVersion === SEARCH_BUDGET_VERSION &&
    search.mode === budget.mode &&
    search.maxAttempts === budget.max_attempts &&
    search.deadlineSeconds === budget.deadline_seconds &&
    search.maxTransferBytes === budget.max_transfer_bytes &&
    search.maxExpandedBytes === budget.max_expanded_bytes &&
    search.maxStoredBytes === budget.max_stored_bytes
  );
}

/** What the search has neither spent nor reserved. */
function remainingBudget(search: SearchRow) {
  return {
    attempts:
      search.maxAttempts - search.attemptsUsed - search.attemptsReserved,
    transfer:
      search.maxTransferBytes - search.transferUsed - search.transferReserved,
    expanded:
      search.maxExpandedBytes - search.expandedUsed - search.expandedReserved,
    stored: search.maxStoredBytes - search.storedUsed - search.storedReserved,
  };
}

/**
 * Why the search cannot afford a ticket for a source of `sourceBytes` now,
 * if it cannot: past its deadline, out of attempts, short of the transfer the
 * source needs, or with nothing left to expand. A search from before budgets
 * (or a request that never recorded its source size) issues nothing.
 */
function issueBlock(
  search: SearchRow | null,
  sourceBytes: number | undefined,
  now: Date,
): "legacy" | "deadline" | "attempts" | "transfer" | "expanded" | null {
  if (
    !search ||
    search.budgetVersion !== SEARCH_BUDGET_VERSION ||
    sourceBytes === undefined
  )
    return "legacy";
  if (nowIso(now) >= search.deadlineAt) return "deadline";
  const left = remainingBudget(search);
  if (left.attempts < 1) return "attempts";
  if (left.transfer < sourceBytes) return "transfer";
  if (left.expanded < 1) return "expanded";
  return null;
}

/**
 * Why this request may not join its search's budget, if it may not: another
 * budget than the one the search was frozen with, a deadline that has passed,
 * or a budget that can no longer pay for any ticket of this source.
 */
function budgetRefusal(
  existing: SearchRow | null,
  frozen: SearchRow,
  budget: SearchBudget,
  sourceBytes: number,
  now: Date,
): RuntimeNetworkError | null {
  if (existing && !sameBudget(existing, budget)) {
    return new RuntimeNetworkError(
      "search_budget_mismatch",
      409,
      "a search keeps the budget its first request stated; a different budget needs a new search_id",
    );
  }
  const search = existing ?? frozen;
  const block = issueBlock(search, sourceBytes, now);
  if (block === "deadline") {
    return new RuntimeNetworkError(
      "search_deadline_exceeded",
      409,
      `the search's deadline passed at ${search.deadlineAt}`,
    );
  }
  if (block) {
    return new RuntimeNetworkError(
      "search_budget_exhausted",
      409,
      `the search's budget cannot pay for another attempt of this source (${block})`,
    );
  }
  return null;
}

/** A refusal the database raised at the write boundary, by its code. */
function triggerRefusal(error: unknown): RuntimeNetworkError | null {
  const message = error instanceof Error ? error.message : String(error);
  for (const code of [
    "search_stopped",
    "search_effect_unknown",
    "search_budget_mismatch",
    "search_deadline_exceeded",
  ]) {
    if (message.includes(code)) {
      return new RuntimeNetworkError(
        code,
        409,
        `the search refused this request (${code})`,
      );
    }
  }
  return null;
}

/** An attempt's caps, as reserved when its ticket was issued. */
function reservation(
  attempt: typeof satisfyAttempts.$inferSelect,
): TicketResourceBudget {
  return {
    transfer_bytes: attempt.reservedTransferBytes,
    expanded_bytes: attempt.reservedExpandedBytes,
    stored_bytes: attempt.reservedStoredBytes,
  };
}

/**
 * The ticket as it was issued. The stored ticket carries D, K, I and the
 * placement; its `resource_budget` is the attempt's reservation columns,
 * which the database settles from and which nothing rewrites.
 */
function issuedTicket(
  attempt: typeof satisfyAttempts.$inferSelect,
): AttemptTicket {
  const stored = JSON.parse(attempt.ticketJson);
  // Historical source tickets stay immutable in D1; adapt only the read view.
  const { capsule_toml, archive_digest, ...fields } = stored;
  return {
    ...fields,
    input: stored.input ?? { kind: "source", capsule_toml, archive_digest },
    fence: attempt.fence,
    resource_budget: reservation(attempt),
  };
}

export async function createSatisfy(
  db: Db,
  bucket: R2Bucket,
  userId: string,
  request: SatisfyRequest,
  now: Date,
  sourceOrigin?: SourceArchiveOrigin,
  admissionGuard?: SQL,
) {
  if (admissionGuard && !sourceOrigin) throw new RuntimeNetworkError("admission_invalid",400,"source origin required");
  await assertSatisfySourceOrigin(db, userId, request.search_id, sourceOrigin);
  const refusal = await searchRefusal(db, userId, request.search_id);
  if (refusal) throw refusal;
  const contract = validateFrozenContract(request);
  if (contract.status === "rejected") {
    throw new RuntimeNetworkError(contract.code, 400, contract.detail);
  }
  const priorBudget = await loadSearch(db, userId, request.search_id);
  if (priorBudget && !sameBudget(priorBudget, request.budget))
    throw new RuntimeNetworkError(
      "search_budget_mismatch",
      409,
      "search budget is frozen",
    );
  const searchFrozen = frozenSearchJson(request);
  const previousFrozen = await ensureSearchFrozen(
    db,
    userId,
    request.search_id,
  );
  if (previousFrozen !== null && previousFrozen !== searchFrozen)
    throw new RuntimeNetworkError(
      "search_identity_frozen",
      409,
      "K, Browser Contract, policy, budget and authorized D order are frozen for this search",
    );
  // A byte-identical resend of a search that already settled satisfied is the
  // same search, not a new one: answer with the settled request, whose routes
  // were issued for its id. No source is uploaded and no budget is touched.
  if (previousFrozen !== null) {
    const settled = await db
      .select({ id: satisfyRequests.id })
      .from(satisfyRequests)
      .where(
        and(
          eq(satisfyRequests.requestedByUserId, userId),
          eq(satisfyRequests.searchId, request.search_id),
          eq(satisfyRequests.status, "satisfied"),
        ),
      )
      .orderBy(asc(satisfyRequests.createdAt), asc(satisfyRequests.id))
      .get();
    if (settled) {
      const rows = await db
        .select({ admissible: satisfyCandidates.admissible })
        .from(satisfyCandidates)
        .where(eq(satisfyCandidates.satisfyId, settled.id));
      return {
        satisfy_id: settled.id,
        search_id: request.search_id,
        admissible: rows.filter((r) => r.admissible).length,
        candidates: rows.length,
        existing: true,
      };
    }
  }
  let sourceBytes: number, key: string, archiveDigest: string;
  let storedInput: Record<string, unknown>;
  if ("input" in request) {
    const object = await readyRetained(db, userId, request.input.retained_ref);
    const decision = validateRetainedDescriptor(
      request,
      request.authorized_derivations[0].derivation_ref,
      object.retainedRef,
      object.descriptorJson,
    );
    if (decision.status !== "accepted")
      throw new RuntimeNetworkError(decision.code, 400, decision.detail);
    sourceBytes = object.declaredBytes;
    key = object.objectKey;
    archiveDigest = object.contentRef;
    storedInput = {
      ...request,
      input: { ...request.input, bytes: object.declaredBytes },
    };
  } else {
    let source;
    if ("archive_base64" in request.source) {
      const bytes = base64ToBytes(request.source.archive_base64);
      if (bytes.byteLength > MAX_SOURCE_BYTES)
        throw new RuntimeNetworkError(
          "source_too_large",
          413,
          "the inline source archive is too large",
        );
      if ((await sha256(bytes)) !== request.source.archive_digest)
        throw new RuntimeNetworkError(
          "source_digest_mismatch",
          400,
          "the archive does not match its digest",
        );
      const pending = await reserveSource(
        db,
        userId,
        request.source.archive_digest,
        bytes.byteLength,
        now,
      );
      await uploadSource(
        db,
        bucket,
        userId,
        pending.id,
        new Response(bytes).body,
        now,
      );
      source = await finalizeSource(db, bucket, userId, pending.id, now);
    } else {
      source = await readySource(
        db,
        userId,
        request.source.content_ref,
        request.source.archive_bytes,
      );
    }

    sourceBytes = source.verifiedBytes!;
    key = source.objectKey;
    archiveDigest = source.contentRef;
    const { source: _inline, ...stored } = request;
    storedInput = {
      ...stored,
      source: {
        archive_digest: request.source.archive_digest,
        closure_ref: request.source.closure_ref,
        archive_bytes: sourceBytes,
        content_ref: source.contentRef,
        fence_required: "content_ref" in request.source,
      },
    };
  }
  // The first request freezes the search's budget; every later one must
  // state it exactly and finds it partly spent.
  const frozen = frozenSearch(userId, request.search_id, request.budget, now);
  const budgetRefused = budgetRefusal(
    await loadSearch(db, userId, request.search_id),
    frozen,
    request.budget,
    sourceBytes,
    now,
  );
  if (budgetRefused) throw budgetRefused;

  if (sourceOrigin) storedInput.source_archive_origin = sourceOrigin;
  storedInput.search_frozen = searchFrozen;
  const satisfyId = ulid();
  // The search row and the request are one batch: a request the database
  // refuses leaves no budget frozen behind it. One active request per search,
  // the frozen budget and the deadline are the database's invariants too, so
  // a concurrent request loses here, whichever passed the checks above.
  try {
    const originGuard = and(sourceOriginPredicate(userId,request.search_id,sourceOrigin),admissionGuard);
    const frozenValues = { ...frozen, frozenJson: searchFrozen };
    const searchInsert = sourceOrigin
      ? db
          .insert(runtimeNetworkSearches)
          .select(
            db
              .select({
                ownerUserId: sql<string>`${frozen.ownerUserId}`.as(
                  "owner_user_id",
                ),
                searchId: sql<string>`${frozen.searchId}`.as("search_id"),
                frozenJson: sql<string | null>`${searchFrozen}`.as(
                  "frozen_json",
                ),
                revision: sql<number>`0`.as("revision"),
                budgetVersion: sql<string>`${frozen.budgetVersion}`.as(
                  "budget_version",
                ),
                mode: sql<string>`${frozen.mode}`.as("mode"),
                createdAt: sql<string>`${frozen.createdAt}`.as("created_at"),
                deadlineSeconds: sql<number>`${frozen.deadlineSeconds}`.as(
                  "deadline_seconds",
                ),
                deadlineAt: sql<string>`${frozen.deadlineAt}`.as("deadline_at"),
                maxAttempts: sql<number>`${frozen.maxAttempts}`.as(
                  "max_attempts",
                ),
                attemptsUsed: sql<number>`0`.as("attempts_used"),
                attemptsReserved: sql<number>`0`.as("attempts_reserved"),
                maxTransferBytes: sql<number>`${frozen.maxTransferBytes}`.as(
                  "max_transfer_bytes",
                ),
                transferUsed: sql<number>`0`.as("transfer_used"),
                transferReserved: sql<number>`0`.as("transfer_reserved"),
                maxExpandedBytes: sql<number>`${frozen.maxExpandedBytes}`.as(
                  "max_expanded_bytes",
                ),
                expandedUsed: sql<number>`0`.as("expanded_used"),
                expandedReserved: sql<number>`0`.as("expanded_reserved"),
                maxStoredBytes: sql<number>`${frozen.maxStoredBytes}`.as(
                  "max_stored_bytes",
                ),
                storedUsed: sql<number>`0`.as("stored_used"),
                storedReserved: sql<number>`0`.as("stored_reserved"),
                decisionsUsed: sql<number>`0`.as("decisions_used"),
              })
              .from(formationJobs)
              .where(
                and(
                  eq(formationJobs.id, sourceOrigin.result.job_id),
                  originGuard,
                ),
              ),
          )
          .onConflictDoNothing()
      : db
          .insert(runtimeNetworkSearches)
          .values(frozenValues)
          .onConflictDoNothing();
    const [, changed] = await db.batch([
      searchInsert,
      db
        .insert(satisfyRequests)
        .select(
          db
            .select({
              id: sql<string>`${satisfyId}`.as("id"),
              requestedByUserId: sql<string>`${userId}`.as(
                "requested_by_user_id",
              ),
              searchId: sql<string>`${request.search_id}`.as("search_id"),
              contractRef: sql<string>`${request.contract_ref}`.as(
                "contract_ref",
              ),
              baseContractRef: sql<string>`${request.base_contract_ref}`.as(
                "base_contract_ref",
              ),
              requestJson: sql<string>`${JSON.stringify(storedInput)}`.as(
                "request_json",
              ),
              sourceObjectKey: sql<string>`${key}`.as("source_object_key"),
              archiveDigest: sql<string>`${archiveDigest}`.as("archive_digest"),
              status: sql<string>`'running'`.as("status"),
              terminationReason: sql<string | null>`NULL`.as(
                "termination_reason",
              ),
              explorationStopJson: sql<string | null>`NULL`.as(
                "exploration_stop_json",
              ),
              stopJson: sql<string | null>`NULL`.as("stop_json"),
              createdAt: sql<string>`${nowIso(now)}`.as("created_at"),
              updatedAt: sql<string>`${nowIso(now)}`.as("updated_at"),
            })
            .from(runtimeNetworkSearches)
            .where(
              and(
                eq(runtimeNetworkSearches.ownerUserId, userId),
                eq(runtimeNetworkSearches.searchId, request.search_id),
                originGuard,
              ),
            ),
        )
        .returning({ id: satisfyRequests.id }),
    ]);
    if (!changed.length) {
      await assertSatisfySourceOrigin(
        db,
        userId,
        request.search_id,
        sourceOrigin,
      );
      throw new RuntimeNetworkError(
        "source_archive_intake_conflict",
        409,
        "source provenance changed during admission",
      );
    }
  } catch (error) {
    if (
      error instanceof RuntimeNetworkError &&
      error.code.startsWith("source_archive_")
    )
      throw error;
    if (
      (String(error) + String((error as Error)?.cause)).includes(
        "search_identity_frozen",
      )
    )
      throw new RuntimeNetworkError(
        "search_identity_frozen",
        409,
        "search policy is immutable",
      );
    const raced = await searchRefusal(db, userId, request.search_id);
    if (raced) throw raced;
    const budgetRaced = budgetRefusal(
      await loadSearch(db, userId, request.search_id),
      frozen,
      request.budget,
      sourceBytes,
      now,
    );
    if (budgetRaced) throw budgetRaced;
    const refusedByDatabase = triggerRefusal(error);
    if (refusedByDatabase) throw refusedByDatabase;
    if (!isUniqueConstraintError(error)) throw error;
    throw (
      (await searchRefusal(db, userId, request.search_id)) ??
      new RuntimeNetworkError(
        "search_request_active",
        409,
        "another request of this search is active",
      )
    );
  }

  const context = selectionContext(userId, request, now);
  const environments = await loadEnvironments(db);
  const all = buildCandidates(
    request.authorized_derivations,
    environments,
    context,
  );
  const previously = await db
    .select({
      derivationRef: verifiedRoutes.derivationRef,
      runtimeId: verifiedRoutes.runtimeId,
      environmentId: verifiedRoutes.environmentId,
    })
    .from(verifiedRoutes)
    .where(eq(verifiedRoutes.effectiveContractRef, request.contract_ref));
  const verified = new Set(
    previously.map((r) =>
      routeKey(r.derivationRef, r.runtimeId, r.environmentId),
    ),
  );
  const ranked = rank(
    all.filter((c) => c.reasons.length === 0),
    context,
    verified,
  );
  for (const candidate of all) {
    const position = ranked.indexOf(candidate);
    await db.insert(satisfyCandidates).values({
      id: ulid(),
      satisfyId,
      derivationRef: candidate.derivation.derivation_ref,
      runtimeId: candidate.environment.runtimeId,
      environmentId: candidate.environment.environmentId,
      admissible: candidate.reasons.length === 0,
      rank: position >= 0 ? position + 1 : null,
      filterReasonsJson: JSON.stringify(candidate.reasons),
      createdAt: nowIso(now),
    });
  }
  await advance(db, satisfyId, now);
  return {
    satisfy_id: satisfyId,
    search_id: request.search_id,
    admissible: ranked.length,
    candidates: all.length,
  };
}

type StoredSatisfyRequest =
  | (Omit<SourceSatisfyRequest, "source"> & {
      source: {
        archive_digest: string;
        closure_ref: string;
        archive_bytes?: number;
        content_ref?: string;
        fence_required?: boolean;
      };
    })
  | (Omit<RetainedSatisfyRequest, "input"> & {
      input: { kind: "retained"; retained_ref: string; bytes: number };
    });

async function loadSatisfy(db: Db, satisfyId: string) {
  const [row] = await db
    .select()
    .from(satisfyRequests)
    .where(eq(satisfyRequests.id, satisfyId))
    .limit(1);
  if (!row)
    throw new RuntimeNetworkError("satisfy_not_found", 404, "no such request");
  const request = JSON.parse(row.requestJson) as StoredSatisfyRequest;
  const generation = await loadGeneration(
    db,
    row.requestedByUserId,
    row.searchId,
  );
  if (generation?.outcome === "admitted" && "source" in request) {
    const candidate = JSON.parse(generation.candidateJson!);
    request.authorized_derivations.push({
      derivation_ref: generation.derivationRef!,
      capsule_toml: generation.capsuleToml!,
      effects: candidate.effects,
      requirements: candidate.requirements,
      provisions: candidate.provisions,
    });
  }
  if (
    "proposal" in request.policy &&
    request.policy.proposal &&
    "source" in request
  ) {
    const history = await rehydrateProposalHistory(
      db,
      row.requestedByUserId,
      row.searchId,
    );
    for (const durable of history)
      for (const outcome of durable.outcomes) {
        if (
          outcome.status !== "admitted" ||
          request.authorized_derivations.some(
            (d) => d.derivation_ref === outcome.derivation_ref,
          )
        )
          continue;
        request.authorized_derivations.push(
          AuthorizedDerivationSchema.parse({
            derivation_ref: outcome.derivation_ref,
            capsule_toml: outcome.capsule_toml,
            effects: outcome.candidate.effects,
            requirements: outcome.candidate.requirements,
            provisions: outcome.candidate.provisions,
          }),
        );
      }
  }
  return { row, request };
}

/**
 * Mark a claimed attempt UNKNOWN, and its request with it. Only from
 * `claimed` under the fence it was claimed with: a result that already
 * landed wins, and so does an UNKNOWN that another caller recorded first.
 */
async function markUnknown(
  db: Db,
  attempt: { id: string; satisfyId: string; fence: number },
  reason: UnknownReason,
  resultJson: string | null,
  now: Date,
): Promise<boolean> {
  const marked = await db
    .update(satisfyAttempts)
    .set({
      status: "unknown",
      unknownAt: nowIso(now),
      unknownReason: reason,
      ...(resultJson !== null ? { resultJson } : {}),
    })
    .where(
      and(
        eq(satisfyAttempts.id, attempt.id),
        eq(satisfyAttempts.status, "claimed"),
        eq(satisfyAttempts.fence, attempt.fence),
      ),
    )
    .returning({ id: satisfyAttempts.id });
  // The trigger holds the request in the same statement, so a later
  // owner resolution cannot be overwritten by a delayed hold operation.
  if (marked.length > 0) {
    const current = await db
      .select()
      .from(satisfyAttempts)
      .where(eq(satisfyAttempts.id, attempt.id))
      .get();
    if (current?.ticketJson)
      await settleFunctionalAssignment(
        db,
        issuedTicket(current),
        nowIso(now),
        false,
      );
  }
  return marked.length > 0;
}

/** A running request with an unresolved UNKNOWN attempt in its search is `unknown`. */
async function holdRequest(db: Db, satisfyId: string, now: Date) {
  await db
    .update(satisfyRequests)
    .set({ status: "unknown", updatedAt: nowIso(now) })
    .where(
      and(
        eq(satisfyRequests.id, satisfyId),
        eq(satisfyRequests.status, "running"),
        sql`EXISTS (
          SELECT 1 FROM satisfy_attempts a JOIN satisfy_requests r ON r.id = a.satisfy_id
          WHERE r.requested_by_user_id = satisfy_requests.requested_by_user_id
            AND r.search_id = satisfy_requests.search_id
            AND a.status = 'unknown' AND a.unknown_resolved_at IS NULL
        )`,
      ),
    );
}

/**
 * Settle attempts that can no longer finish, as of `now`.
 *
 *   pending, and not claimed within ATTEMPT_TIMEOUT_MS  → expired; the
 *   pending, and its Runtime went offline                 request moves on
 *   pending, and its search's deadline passed             (no Runtime ever
 *                                                         had the ticket, so
 *                                                         its reservation
 *                                                         returns)
 *   claimed, no result within ATTEMPT_TIMEOUT_MS        → UNKNOWN; nothing
 *                                                         more is issued
 *
 * A claimed attempt is never expired, not even by its search's deadline: the
 * Runtime had the ticket, and no silence proves it did not run it.
 */
export async function expireStale(db: Db, now: Date) {
  const horizon = new Date(now.getTime() - ATTEMPT_TIMEOUT_MS).toISOString();
  const claimed = await db
    .select({
      id: satisfyAttempts.id,
      satisfyId: satisfyAttempts.satisfyId,
      fence: satisfyAttempts.fence,
    })
    .from(satisfyAttempts)
    .where(
      and(
        eq(satisfyAttempts.status, "claimed"),
        lt(satisfyAttempts.claimedAt, horizon),
      ),
    );
  for (const attempt of claimed) {
    await markUnknown(db, attempt, "result_not_received", null, now);
  }

  const pending = await db
    .select({
      id: satisfyAttempts.id,
      satisfyId: satisfyAttempts.satisfyId,
      createdAt: satisfyAttempts.createdAt,
      availability: runtimeAvailability,
      deadlineAt: runtimeNetworkSearches.deadlineAt,
    })
    .from(satisfyAttempts)
    .leftJoin(
      runtimeAvailability,
      eq(runtimeAvailability.runtimeId, satisfyAttempts.runtimeId),
    )
    .innerJoin(
      satisfyRequests,
      eq(satisfyRequests.id, satisfyAttempts.satisfyId),
    )
    .leftJoin(
      runtimeNetworkSearches,
      and(
        eq(
          runtimeNetworkSearches.ownerUserId,
          satisfyRequests.requestedByUserId,
        ),
        eq(runtimeNetworkSearches.searchId, satisfyRequests.searchId),
      ),
    )
    .where(eq(satisfyAttempts.status, "pending"));
  const unclaimable = pending.filter(
    (attempt) =>
      attempt.createdAt < horizon ||
      (attempt.deadlineAt !== null && nowIso(now) >= attempt.deadlineAt) ||
      !isOnline(
        attempt.availability
          ? {
              observedAt: attempt.availability.observedAt,
              capacity: attempt.availability.capacity,
              currentSlots: attempt.availability.currentSlots,
              health: attempt.availability.health,
            }
          : null,
        now,
      ),
  );
  for (const attempt of unclaimable) {
    const expired = await db
      .update(satisfyAttempts)
      .set({ status: "expired", finishedAt: nowIso(now) })
      .where(
        and(
          eq(satisfyAttempts.id, attempt.id),
          eq(satisfyAttempts.status, "pending"),
        ),
      )
      .returning({ id: satisfyAttempts.id });
    if (expired.length > 0) await advance(db, attempt.satisfyId, now);
  }
}

/** Pure Rust decisions, version-CAS effects. Existing rows are the sole truth. */
export async function advance(
  db: Db,
  satisfyId: string,
  now: Date,
): Promise<void> {
  const { row, request } = await loadSatisfy(db, satisfyId);
  // Expiry only closes a spent round; even a stopped/UNKNOWN search must not
  // leave a claim appearing callable forever. It creates no attempt/evidence.
  if ("proposal" in request.policy && request.policy.proposal) {
    const round = await loadProposalRound(
      db,
      row.requestedByUserId,
      row.searchId,
    );
    if (
      round &&
      ["open", "claimed"].includes(round.status) &&
      nowIso(now) >= round.expiresAt
    ) {
      const current = await loadSearch(db, row.requestedByUserId, row.searchId);
      if (current)
        await expireProposalRound(
          db,
          row.requestedByUserId,
          row.searchId,
          current.revision,
          now,
        );
    }
  }
  if (row.status !== "running") return;
  if (await unresolvedUnknown(db, row.requestedByUserId, row.searchId))
    return holdRequest(db, satisfyId, now);
  const generation = await loadGeneration(
    db,
    row.requestedByUserId,
    row.searchId,
  );
  if (
    generation &&
    generation.outcome === null &&
    nowIso(now) >= generation.expiresAt
  ) {
    const current = await loadSearch(db, row.requestedByUserId, row.searchId);
    if (current)
      await expireGeneration(
        db,
        row.requestedByUserId,
        row.searchId,
        current.revision,
        now,
      );
  }
  // Reconstruct missing creation-time candidate rows after a crash, and refresh
  // availability without treating unavailable Runtime facts as a D failure.
  const environments = await loadEnvironments(db);
  const context = selectionContext(row.requestedByUserId, request, now);
  const all = buildCandidates(
    request.authorized_derivations,
    environments,
    context,
  );
  const ranked = rank(
    all.filter((c) => c.reasons.length === 0),
    context,
    new Set(),
  );
  for (const c of all) {
    await db
      .insert(satisfyCandidates)
      .values({
        id: ulid(),
        satisfyId,
        derivationRef: c.derivation.derivation_ref,
        runtimeId: c.environment.runtimeId,
        environmentId: c.environment.environmentId,
        admissible: c.reasons.length === 0,
        rank: ranked.indexOf(c) >= 0 ? ranked.indexOf(c) + 1 : null,
        filterReasonsJson: JSON.stringify(c.reasons),
        createdAt: nowIso(now),
      })
      .onConflictDoNothing();
    await db
      .update(satisfyCandidates)
      .set({
        admissible: c.reasons.length === 0,
        filterReasonsJson: JSON.stringify(c.reasons),
      })
      .where(
        and(
          eq(satisfyCandidates.satisfyId, satisfyId),
          eq(satisfyCandidates.derivationRef, c.derivation.derivation_ref),
          eq(satisfyCandidates.runtimeId, c.environment.runtimeId),
          eq(satisfyCandidates.environmentId, c.environment.environmentId),
        ),
      );
  }
  const candidates = await db
    .select()
    .from(satisfyCandidates)
    .where(eq(satisfyCandidates.satisfyId, satisfyId));
  const sourceBytes =
    "source" in request ? request.source.archive_bytes : request.input.bytes;
  if (sourceBytes === undefined) return; // legacy requests without measured bytes never execute
  const placements: Placement[] = ranked.map((c) => {
    const saved = candidates.find(
      (p) =>
        p.derivationRef === c.derivation.derivation_ref &&
        p.runtimeId === c.environment.runtimeId &&
        p.environmentId === c.environment.environmentId,
    )!;
    return {
      candidate_id: saved.id,
      derivation_ref: saved.derivationRef,
      runtime_id: saved.runtimeId,
      environment_id: saved.environmentId,
      admissible: true,
      transfer_bytes: sourceBytes,
    };
  });
  const decision = await searchDecision(
    db,
    row.requestedByUserId,
    row.searchId,
    placements,
    now,
  );
  const action = decision.action;
  if (action.kind === "open_proposal_round") {
    // Hosted preparation creates the Search before showing the owner's
    // review. A round started here would expire while they read it.
    if (await hostedReviewPending(db, row.requestedByUserId, row.searchId))
      return;
    // No hypothesis reservation while every Runtime is temporarily unavailable.
    if (
      decision.state.frozen.policy.exploration &&
      !(await loadEnvironments(db)).some(
        (e) =>
          e.status !== "revoked" &&
          !e.drainedAt &&
          isOnline(e.availability, now) &&
          e.availability!.health === "ok" &&
          (request.runtime_constraint.kind === "any" ||
            (e.runtimeId === request.runtime_constraint.runtime_id &&
              (!request.runtime_constraint.environment_id ||
                e.environmentId ===
                  request.runtime_constraint.environment_id))) &&
          e.availability!.currentSlots < e.availability!.capacity &&
          (e.ownerUserId === row.requestedByUserId ||
            (e.managementKind === "ato_managed" &&
              request.policy.allow_managed)),
      )
    )
      return;
    await openProposalRound(
      db,
      row.requestedByUserId,
      row.searchId,
      satisfyId,
      decision.state.revision,
      new Date(action.opened_at_ms).toISOString(),
      new Date(action.expires_at_ms).toISOString(),
    );
    return;
  }
  if (action.kind === "wait_for_proposal_round") return;
  if (action.kind === "expire_proposal_round") {
    await expireProposalRound(
      db,
      row.requestedByUserId,
      row.searchId,
      decision.state.revision,
      now,
    );
    return advance(db, satisfyId, now);
  }
  if (action.kind === "open_generation") {
    const policy = decision.state.frozen.policy.generation;
    if (!policy || !("source" in request)) return;
    const snapshot = generationInput(decision.state);
    const opened = await db
      .insert(satisfyGenerations)
      .values({
        ownerUserId: row.requestedByUserId,
        searchId: row.searchId,
        satisfyId,
        searchRevision: decision.state.revision,
        openedAt: nowIso(now),
        expiresAt: new Date(
          Math.min(
            now.getTime() + policy.timeout_ms,
            decision.state.deadline_ms,
          ),
        ).toISOString(),
        inputJson: JSON.stringify(snapshot),
      })
      .onConflictDoNothing()
      .returning({ searchId: satisfyGenerations.searchId });
    if (opened.length === 0) {
      const [current, recorded] = await Promise.all([
        loadSearch(db, row.requestedByUserId, row.searchId),
        loadGeneration(db, row.requestedByUserId, row.searchId),
      ]);
      // A competing advance or state transition won. Never open another point.
      if (recorded || current?.revision !== decision.state.revision) return;
      // Rust and the durable admission fence disagreed at the same revision.
      // Surface that mismatch rather than leaving a silently stalled search.
      throw new Error("generation_open_refused");
    }
    return;
  }
  if (action.kind === "wait_for_generation") return;
  if (action.kind === "expire_generation") {
    await expireGeneration(
      db,
      row.requestedByUserId,
      row.searchId,
      decision.state.revision,
      now,
    );
    return advance(db, satisfyId, now);
  }
  // Stage 5a: a decision point is durable. Opening it, and recording the
  // fallback when its deadline passes, are row effects like any other; the
  // database refuses an open that is stale, and a second answer.
  if (action.kind === "open_decision") {
    await db
      .insert(satisfyDecisions)
      .values({
        ownerUserId: row.requestedByUserId,
        searchId: row.searchId,
        seq: action.seq,
        attemptSeq: decision.state.attempts.length,
        proposalSeq:
          (decision.state.proposal_history?.length ?? 0) +
          (decision.state.proposal_round ? 1 : 0),
        satisfyId,
        openedAt: nowIso(now),
        expiresAt: new Date(
          now.getTime() + (request.policy.decision?.decision_timeout_ms ?? 0),
        ).toISOString(),
        defaultChoice: action.default_id,
        choicesJson: JSON.stringify(action.choices),
      })
      .onConflictDoNothing();
    return;
  }
  if (action.kind === "wait_for_decision") return;
  if (action.kind === "record_fallback") {
    await db
      .update(satisfyDecisions)
      .set({ outcome: action.reason, decidedAt: nowIso(now) })
      .where(
        and(
          eq(satisfyDecisions.ownerUserId, row.requestedByUserId),
          eq(satisfyDecisions.searchId, row.searchId),
          eq(satisfyDecisions.seq, action.seq),
          isNull(satisfyDecisions.outcome),
        ),
      );
    return advance(db, satisfyId, now);
  }
  // Stage 5a-b: a chosen Inspect runs here, over durable rows only — never a
  // shell, a network call or a provider-supplied argument. Its typed result
  // lands as write-once evidence, then the search decides again.
  if (action.kind === "run_inspection") {
    await runInspection(db, row, decision, now);
    return advance(db, satisfyId, now);
  }
  if (action.kind === "accept_pending_route") {
    const attempt = await db
      .select()
      .from(satisfyAttempts)
      .where(eq(satisfyAttempts.id, action.attempt_id))
      .get();
    if (attempt) await restorePassedRoute(db, attempt);
    return advance(db, satisfyId, now);
  }
  if (action.kind === "finish") {
    const exploration =
      "exploration" in request.policy && request.policy.exploration;
    const status =
      action.reason === "verified" || action.reason === "submitted"
        ? "satisfied"
        : action.reason === "budget_exhausted"
          ? "exhausted"
          : action.reason === "owner_stopped" ||
              action.reason === "decision_stopped"
            ? "stopped"
            : "unsatisfied";
    await db
      .update(satisfyRequests)
      .set({
        status,
        // decision_stopped is not one of the durable termination_reason
        // values; the stop row itself records it and the view reports it.
        terminationReason:
          exploration || action.reason === "decision_stopped"
            ? null
            : action.reason,
        ...(exploration
          ? {
              explorationStopJson: JSON.stringify({
                reason: action.reason,
                status: decision.state.exploration_submission
                  ? "k_reached_awaiting_assessment"
                  : "not_reached",
                stopped_at: nowIso(now),
              }),
            }
          : {}),
        ...(action.reason === "decision_stopped"
          ? {
              stopJson: JSON.stringify({
                kind: "decision_stopped",
                reason_class: "no_promising_action",
                stopped_at: nowIso(now),
              }),
            }
          : {}),
        updatedAt: nowIso(now),
      })
      .where(
        and(
          eq(satisfyRequests.id, satisfyId),
          eq(satisfyRequests.status, "running"),
          sql`EXISTS (SELECT 1 FROM runtime_network_searches s WHERE s.owner_user_id=${row.requestedByUserId} AND s.search_id=${row.searchId} AND s.revision=${decision.state.revision})`,
        ),
      );
    return;
  }
  if (action.kind !== "issue_attempt" && action.kind !== "replay_retained")
    return;
  const search = await loadSearch(db, row.requestedByUserId, row.searchId);
  if (!search || search.revision !== decision.state.revision) return;
  const left = remainingBudget(search);
  const exploration =
    "exploration" in request.policy ? request.policy.exploration : undefined;
  const spentNetwork =
    (decision.state.budget.network_transfer_used ?? 0) +
    (decision.state.budget.network_transfer_reserved ?? 0);
  const networkCap = exploration
    ? Math.min(
        exploration.max_network_transfer_bytes_per_attempt ?? 0,
        Math.max(
          0,
          (exploration.max_network_transfer_bytes ?? 0) - spentNetwork,
        ),
      )
    : 0;
  const caps: TicketResourceBudget = {
    transfer_bytes: sourceBytes,
    expanded_bytes: Math.min(left.expanded, MAX_ATTEMPT_EXPANDED_BYTES),
    stored_bytes: Math.min(left.stored, MAX_ATTEMPT_STORED_BYTES),
  };
  const candidate = candidates.find((c) => c.id === action.candidate_id)!;
  const derivation = request.authorized_derivations.find(
    (d) => d.derivation_ref === action.derivation_ref,
  )!;
  // The decision's placements are a snapshot. Re-run the hard filter on the
  // environment as it is now; the database re-checks the durable part of it
  // in the insert itself (trg_search_action_placement). A changed Runtime gets
  // no ticket and no reservation, and the next advance() decides again.
  const environment = (await loadEnvironments(db)).find(
    (e) =>
      e.runtimeId === action.runtime_id &&
      e.environmentId === action.environment_id,
  );
  const stillAdmissible = environment
    ? hardFilter(derivation, environment, context)
    : [{ code: "environment_withdrawn" as const }];
  if (stillAdmissible.length > 0) {
    await db
      .update(satisfyCandidates)
      .set({
        admissible: false,
        filterReasonsJson: JSON.stringify(stillAdmissible),
      })
      .where(eq(satisfyCandidates.id, candidate.id));
    return;
  }
  {
    const attemptId = ulid();
    // The caps are stored as the reservation columns, not in the ticket JSON:
    // one record, the one the database settles from.
    const ticket: Omit<AttemptTicket, "resource_budget"> = {
      attempt_id: attemptId,
      fence: 0,
      satisfy_id: satisfyId,
      runtime_id: candidate.runtimeId,
      environment_id: candidate.environmentId,
      contract_ref: request.contract_ref,
      base_contract_ref: request.base_contract_ref,
      derivation_ref: derivation.derivation_ref,
      input:
        "input" in request
          ? {
              kind: "retained",
              retained_ref: request.input.retained_ref,
              descriptor_json: (
                await readyRetained(
                  db,
                  row.requestedByUserId,
                  request.input.retained_ref,
                )
              ).descriptorJson,
            }
          : {
              kind: "source",
              capsule_toml:
                "capsule_toml" in derivation &&
                typeof derivation.capsule_toml === "string"
                  ? derivation.capsule_toml
                  : "",
              archive_digest: request.source.archive_digest,
            },
      ...((await functionalTicket(db, row.requestedByUserId, row.searchId))
        ? {
            verification_state: await functionalTicket(
              db,
              row.requestedByUserId,
              row.searchId,
            ),
          }
        : {}),
      ...("input" in request
        ? {}
        : { build_record_retention: "ato.build-record/1" as const }),
      browser_contract: request.browser_contract ?? null,
      bindings: request.bindings,
      network: request.policy.network,
      ...(exploration
        ? {
            exploration: {
              search_id: row.searchId,
              max_retries:
                decision.state.frozen.policy.exploration.formation
                  .max_retries ?? 3,
              deadline_ms: Math.min(
                Date.parse(search.deadlineAt),
                ...[
                  decision.state.proposal_round,
                  ...(decision.state.proposal_history ?? []),
                ]
                  .filter((r: any) =>
                    r?.candidates?.some(
                      (c: any) =>
                        c.derivation_ref === derivation.derivation_ref,
                    ),
                  )
                  .map((r: any) => r.expires_at_ms),
              ),
              ceiling: decision.state.frozen.policy.exploration.ceiling,
              network_transfer_bytes: networkCap,
            },
          }
        : {}),
    };
    // A concurrent advance() that got here first wins; this one is a no-op.
    await db
      .insert(satisfyAttempts)
      .values({
        id: attemptId,
        satisfyId,
        candidateId: candidate.id,
        runtimeId: candidate.runtimeId,
        environmentId: candidate.environmentId,
        derivationRef: derivation.derivation_ref,
        searchRevision: decision.state.revision,
        capabilityProfileRef: environment!.factsRef,
        agentVersion: environment!.agentVersion,
        ticketJson: JSON.stringify(ticket),
        reservedTransferBytes: caps.transfer_bytes,
        reservedExpandedBytes: caps.expanded_bytes,
        reservedStoredBytes: caps.stored_bytes,
        reservedNetworkBytes: networkCap,
        createdAt: nowIso(now),
      })
      .onConflictDoNothing();
    return;
  }
}

/**
 * Stage 5a-b: run the inspection the search's latest decision point chose.
 * Read-only over durable rows, bounded, deterministic input, typed output —
 * never a shell, a network call or a provider-supplied argument. The result
 * lands as write-once evidence (migration 0302 admits only the row that is
 * the released action of that point), then the search decides again.
 */
async function runInspection(
  db: Db,
  row: typeof satisfyRequests.$inferSelect,
  decision: Awaited<ReturnType<typeof searchDecision>>,
  now: Date,
) {
  const action = decision.action;
  if (action.kind !== "run_inspection") return;
  const point = decision.state.decisions?.at(-1);
  if (!point) return;
  let result: unknown;
  if (action.inspection === "candidate_refusals") {
    // Why this D may not be tried on each placement: the typed hard-filter
    // reasons the Coordinator already records per candidate row.
    const refused = await db
      .select()
      .from(satisfyCandidates)
      .where(
        and(
          eq(satisfyCandidates.satisfyId, row.id),
          eq(satisfyCandidates.derivationRef, action.target_ref),
          eq(satisfyCandidates.admissible, false),
        ),
      );
    result = {
      kind: "candidate_refusals",
      refusals: refused.slice(0, 32).map((c) => ({
        runtime_id: c.runtimeId,
        environment_id: c.environmentId,
        reasons: (JSON.parse(c.filterReasonsJson) as unknown[]).slice(0, 16),
      })),
    };
  } else {
    // attempt_failures: the finished non-pass attempts of this D, as typed
    // summaries — bounded, and never raw logs.
    const history = await db
      .select({ a: satisfyAttempts })
      .from(satisfyAttempts)
      .innerJoin(
        satisfyRequests,
        eq(satisfyRequests.id, satisfyAttempts.satisfyId),
      )
      .where(
        and(
          eq(satisfyRequests.requestedByUserId, row.requestedByUserId),
          eq(satisfyRequests.searchId, row.searchId),
          eq(satisfyAttempts.derivationRef, action.target_ref),
        ),
      )
      .orderBy(asc(satisfyAttempts.createdAt), asc(satisfyAttempts.id));
    result = {
      kind: "attempt_failures",
      failures: history
        .map(({ a }) => a)
        .filter((a) =>
          ["fail", "inconclusive", "expired", "unknown"].includes(a.status),
        )
        .slice(0, 16)
        .map((a) => {
          const failure = a.resultJson
            ? (JSON.parse(a.resultJson) as AttemptResult).failure
            : null;
          return {
            attempt_id: a.id,
            runtime_id: a.runtimeId,
            environment_id: a.environmentId,
            status: a.status,
            ...(failure?.code ? { failure_code: failure.code } : {}),
            ...(failure?.stage ? { failure_stage: failure.stage } : {}),
            ...(failure?.message
              ? { message: failure.message.slice(0, 512) }
              : {}),
          };
        }),
    };
  }
  await db
    .insert(satisfyEvidence)
    .values({
      ownerUserId: row.requestedByUserId,
      searchId: row.searchId,
      kind: action.inspection,
      targetRef: action.target_ref,
      decisionSeq: point.seq,
      searchRevision: decision.state.revision,
      resultJson: JSON.stringify(result),
      recordedAt: nowIso(now),
    })
    .onConflictDoNothing();
}

// ─────────────────────────────────────────────────────── attempts

/**
 * The next ticket addressed to this Runtime, claimed under a new fence. The
 * claim spends the attempt and authorizes its source (charged once, in the
 * same statement); after the search's deadline the database refuses it.
 */
export async function claim(
  db: Db,
  runtimeId: string,
  now: Date,
  operationId?: string,
): Promise<AttemptTicket | null> {
  if (operationId) {
    const existing = await db
      .select()
      .from(satisfyAttempts)
      .where(
        and(
          eq(satisfyAttempts.runtimeId, runtimeId),
          eq(satisfyAttempts.claimOperationId, operationId),
        ),
      )
      .get();
    if (existing) return issuedTicket(existing);
  }
  await expireStale(db, now);
  const [pending] = await db
    .select()
    .from(satisfyAttempts)
    .where(
      and(
        eq(satisfyAttempts.runtimeId, runtimeId),
        eq(satisfyAttempts.status, "pending"),
      ),
    )
    .orderBy(asc(satisfyAttempts.createdAt), asc(satisfyAttempts.id))
    .limit(1);
  if (!pending) return null;
  const fence = pending.fence + 1;
  const updated = await db
    .update(satisfyAttempts)
    .set({
      status: "claimed",
      fence,
      claimedAt: nowIso(now),
      ...(operationId ? { claimOperationId: operationId } : {}),
    })
    .where(
      and(
        eq(satisfyAttempts.id, pending.id),
        eq(satisfyAttempts.status, "pending"),
      ),
    )
    .returning({ id: satisfyAttempts.id });
  if (updated.length === 0) return null;
  return issuedTicket({ ...pending, fence });
}

async function heldAttempt(db: Db, runtimeId: string, attemptId: string) {
  const [attempt] = await db
    .select()
    .from(satisfyAttempts)
    .where(eq(satisfyAttempts.id, attemptId))
    .limit(1);
  if (!attempt || attempt.runtimeId !== runtimeId) {
    throw new RuntimeNetworkError(
      "attempt_not_held",
      404,
      "no such attempt for this Runtime",
    );
  }
  return attempt;
}

export async function sourceFor(
  db: Db,
  bucket: R2Bucket,
  runtimeId: string,
  attemptId: string,
  fence?: number,
  now = new Date(),
) {
  await expireStale(db, now);
  const attempt = await heldAttempt(db, runtimeId, attemptId);
  if (attempt.status !== "claimed")
    throw new RuntimeNetworkError(
      "attempt_not_claimed",
      409,
      "the attempt is not claimed",
    );
  const { row, request } = await loadSatisfy(db, attempt.satisfyId);
  if (!("source" in request))
    throw new RuntimeNetworkError(
      "input_kind_mismatch",
      409,
      "retained tickets cannot fetch source",
    );
  if (
    row.status !== "running" ||
    (request.source.fence_required && fence !== attempt.fence) ||
    (fence !== undefined && fence !== attempt.fence)
  )
    throw new RuntimeNetworkError(
      "source_authority_expired",
      409,
      "source authority is stopped or fenced",
    );
  if (request.source.content_ref)
    await readySource(
      db,
      row.requestedByUserId,
      request.source.content_ref,
      request.source.archive_bytes,
    );
  const object = await bucket.get(row.sourceObjectKey);
  if (!object)
    throw new RuntimeNetworkError(
      "source_missing",
      404,
      "the source archive is gone",
    );
  return object;
}

type AuthorizedDerivation = SatisfyRequest["authorized_derivations"][number];

function canonicalRequirements(requirements: Requirement[]): string {
  return JSON.stringify(
    requirements
      .map((r) => ({
        fact: r.fact,
        one_of: r.one_of ? [...r.one_of].sort() : null,
      }))
      .sort((a, b) => (a.fact < b.fact ? -1 : a.fact > b.fact ? 1 : 0)),
  );
}

/**
 * Where the requester's metadata for a route disagrees with what the Runtime
 * computed from the route itself. Evidence only: nothing was decided from
 * the metadata that the attestation contradicts.
 */
function metadataMismatch(
  claimed: AuthorizedDerivation | undefined,
  attested: RuntimeAttestation,
) {
  if (!claimed || attested.derivation_ref === null) return [];
  const mismatch: { field: string; claimed: unknown; attested: unknown }[] = [];
  if (attested.effects !== null && attested.effects !== claimed.effects) {
    mismatch.push({
      field: "effects",
      claimed: claimed.effects,
      attested: attested.effects,
    });
  }
  if (
    canonicalRequirements(attested.requirements) !==
    canonicalRequirements(claimed.requirements)
  ) {
    mismatch.push({
      field: "requirements",
      claimed: claimed.requirements,
      attested: attested.requirements,
    });
  }
  const sorted = (items: string[]) => JSON.stringify([...items].sort());
  if (sorted(attested.provisions) !== sorted(claimed.provisions)) {
    mismatch.push({
      field: "provisions",
      claimed: claimed.provisions,
      attested: attested.provisions,
    });
  }
  return mismatch;
}

/**
 * Why a reported pass is not accepted as one, if it is not. A pass counts
 * only for exactly the D, K and environment the ticket named, executed by a
 * Runtime that attests it ran a disposable route.
 */
function passRefusal(
  ticket: AttemptTicket,
  result: AttemptResult,
  request: ReceiptExpectation,
): string | null {
  const attested = result.attestation;
  if (
    result.derivation_ref !== ticket.derivation_ref ||
    result.contract_ref !== ticket.contract_ref ||
    attested.derivation_ref !== ticket.derivation_ref ||
    attested.contract_ref !== ticket.contract_ref
  ) {
    return "the result names a different Derivation or Contract than the ticket";
  }
  if (attested.environment_id !== ticket.environment_id) {
    return "the Runtime executed a different environment than the ticket";
  }
  if (attested.attempt_record !== "finished") {
    return "the Runtime reports a pass without a finished attempt record";
  }
  if (attested.candidate_stop === "unconfirmed") {
    return "the Runtime has not confirmed candidate termination";
  }
  if (attested.effects === null || !SAFE_EFFECTS.has(attested.effects)) {
    return "the Runtime attests an effect class that is never run unattended";
  }
  // A Runtime holds a ticket's caps as hard limits; one that reports using
  // more did not, and its pass is not taken.
  if (
    result.resource_usage.expanded_bytes >
      ticket.resource_budget.expanded_bytes ||
    result.resource_usage.stored_bytes > ticket.resource_budget.stored_bytes
  ) {
    return "the Runtime reports resource usage above its ticket's budget";
  }
  const decision = acceptRouteReceipt(request, ticket, result);
  return decision.status === "accepted"
    ? null
    : `${decision.code}: ${decision.detail}`;
}

/** The original validated report, without Coordinator-only annotations. */
function storedReport(
  attempt: typeof satisfyAttempts.$inferSelect,
): AttemptResult {
  const {
    coordinator_note: _note,
    metadata_mismatch: _mismatch,
    ...report
  } = JSON.parse(attempt.resultJson!);
  return AttemptResultSchema.parse(report);
}

/** Physical StateService proof, separate from the Rust same-K receipt. */
async function functionalStateConfirmed(
  db: Db,
  ticket: AttemptTicket,
  report: AttemptResult,
): Promise<boolean> {
  const grant = ticket.verification_state;
  if (!grant) return true;
  const actionReceipts = report.verifier_receipts.filter(
    (r: any) => r?.kind === "functional_http_observations",
  ) as any[];
  if (grant.acceptance) {
    const plan = grant.acceptance as any;
    const evidence =
      actionReceipts.length === 0 && plan.operations?.length === 0
        ? []
        : actionReceipts.length === 1 &&
            Object.keys(actionReceipts[0]).length === 2
          ? actionReceipts[0].observations
          : null;
    if (
      evidence === null ||
      runSearchAuthority({
        operation: "validate_functional_observations",
        acceptance: plan,
        observations: evidence,
      }).status !== "functional_observations_accepted"
    )
      return false;
  } else if (actionReceipts.length !== 0) return false;
  const runId = (grant.launch_spec as any).context?.run_id;
  if (
    typeof runId !== "string" ||
    report.attestation.candidate_stop !== "confirmed"
  )
    return false;
  const receipt = report.verifier_receipts.find(
    (r: any) => r.kind === "functional_state_outcome" && r.run_id === runId,
  ) as any;
  if (
    !receipt ||
    receipt.status !== "committed" ||
    receipt.states?.length !== 1
  )
    return false;
  const saved = await db
    .select()
    .from(computeInstanceRunStates)
    .where(eq(computeInstanceRunStates.runId, runId));
  if (
    saved.length !== 1 ||
    !["committed", "released"].includes(saved[0].status)
  )
    return false;
  const item = receipt.states[0],
    state = saved[0];
  if (
    item.state_key !== state.stateKey ||
    item.writer_fence !== state.writerFence ||
    item.parent_revision_ref !== state.startRevisionId
  )
    return false;
  if (item.revision_ref === null) return state.status === "released";
  if (state.status !== "committed" || typeof item.revision_ref !== "string")
    return false;
  const revision = await db
    .select()
    .from(instanceStateRevisions)
    .where(
      and(
        eq(instanceStateRevisions.id, item.revision_ref),
        eq(instanceStateRevisions.stateSlotId, state.stateSlotId),
      ),
    )
    .get();
  return Boolean(revision && revision.committedByRunId === runId);
}
async function settleFunctionalAssignment(
  db: Db,
  ticket: AttemptTicket,
  at: string,
  stopped: boolean,
) {
  const grant = ticket.verification_state;
  if (!grant) return;
  const runId = (grant.launch_spec as any).context.run_id;
  await db.batch([
    db
      .update(runnerLeases)
      .set({
        status: stopped ? "stopped" : "failed",
        ...(stopped ? { stoppedAt: at } : {}),
        lastStatusAt: at,
      })
      .where(
        and(
          eq(runnerLeases.id, grant.lease_id),
          eq(runnerLeases.runnerId, ticket.runtime_id),
        ),
      ),
    db
      .update(runs)
      .set({ status: stopped ? "stopped" : "failed", updatedAt: at })
      .where(eq(runs.id, runId)),
  ]);
  if (!stopped) await reclaimAbandonedWriters(db, { now: new Date(at) });
}

/** Recover from a crash after the pass CAS and before route insertion.
 * Pass is immutable: only claimed attempts can turn UNKNOWN. The unique
 * attempt_id constraint makes concurrent polling/reports idempotent.
 */
async function restorePassedRoute(
  db: Db,
  attempt: typeof satisfyAttempts.$inferSelect,
) {
  if (attempt.status !== "pass") return;
  const report = storedReport(attempt);
  const ticket = issuedTicket(attempt);
  const { request } = await loadSatisfy(db, attempt.satisfyId);
  if (report.outcome !== "pass" || passRefusal(ticket, report, request)) {
    throw new RuntimeNetworkError(
      "stored_result_invalid",
      409,
      "saved pass does not prove its assigned attempt",
    );
  }
  if (ticket.verification_state) {
    if (!(await functionalStateConfirmed(db, ticket, report)))
      throw new RuntimeNetworkError(
        "functional_state_unconfirmed",
        409,
        "functional state settlement is not confirmed",
      );
    await settleFunctionalAssignment(db, ticket, attempt.finishedAt!, true);
    return;
  }
  if ("exploration" in request.policy && request.policy.exploration) {
    const { row } = await loadSatisfy(db, attempt.satisfyId);
    const existing = await db
      .select()
      .from(formationExplorationSubmissions)
      .where(
        and(
          eq(
            formationExplorationSubmissions.ownerUserId,
            row.requestedByUserId,
          ),
          eq(formationExplorationSubmissions.searchId, row.searchId),
          eq(formationExplorationSubmissions.attemptId, attempt.id),
        ),
      )
      .get();
    if (existing) {
      if (report.retained_ref && "initial_source" in request && request.initial_source)
        await ensureSourceResult(
          db,
          row.requestedByUserId,
          row.searchId,
          report.retained_ref,
        );
      return;
    }
    const recipe = request.authorized_derivations.find(
      (d) => d.derivation_ref === ticket.derivation_ref,
    );
    if (!recipe || !("capsule_toml" in recipe))
      throw new Error("exploration_recipe_unavailable");
    const receipts = report.verifier_receipts as {
      kind?: string;
      receipt?: unknown;
    }[];
    const receipt = receipts.find(
      (r) => r.kind === "contract_verification",
    )?.receipt;
    const assembled = runSearchAuthority({
      operation: "assemble_exploration_submission",
      state: await searchSnapshot(db, row.requestedByUserId, row.searchId),
      capsule_toml: recipe.capsule_toml,
      attempt_id: attempt.id,
      receipt,
    });
    if (assembled.status !== "exploration_submission_ready")
      throw new Error("exploration_submission_invalid");
    await db
      .insert(formationExplorationSubmissions)
      .values({
        ownerUserId: row.requestedByUserId,
        searchId: row.searchId,
        satisfyId: row.id,
        attemptId: attempt.id,
        derivationRef: ticket.derivation_ref,
        submissionJson: assembled.submission_json,
        createdAt: attempt.finishedAt!,
      })
      .onConflictDoNothing();
    if (report.retained_ref && "initial_source" in request && request.initial_source)
      await ensureSourceResult(
        db,
        row.requestedByUserId,
        row.searchId,
        report.retained_ref,
      );
    return;
  }
  await db
    .insert(verifiedRoutes)
    .values({
      id: ulid(),
      effectiveContractRef: ticket.contract_ref,
      derivationRef: ticket.derivation_ref,
      runtimeId: attempt.runtimeId,
      environmentId: attempt.environmentId,
      capabilityProfileRef: attempt.capabilityProfileRef,
      agentVersion: report.attestation.agent_version,
      verifierReceiptsJson: JSON.stringify(report.verifier_receipts),
      retainedRef: report.retained_ref ?? null,
      satisfyId: attempt.satisfyId,
      attemptId: attempt.id,
      verifiedAt: attempt.finishedAt!,
    })
    .onConflictDoNothing({ target: verifiedRoutes.attemptId });
}

export async function recordResult(
  db: Db,
  runtimeId: string,
  attemptId: string,
  result: AttemptResult,
  now: Date,
) {
  const attempt = await heldAttempt(db, runtimeId, attemptId);
  if (attempt.fence !== result.fence) {
    throw new RuntimeNetworkError(
      "stale_attempt",
      409,
      "the attempt is not held under this fence",
    );
  }
  if (attempt.status === "unknown") {
    return recordLateResult(db, attempt, result, now);
  }
  if (
    ["pass", "fail", "inconclusive"].includes(attempt.status) &&
    attempt.resultJson
  ) {
    if (JSON.stringify(storedReport(attempt)) !== JSON.stringify(result)) {
      throw new RuntimeNetworkError(
        "attempt_result_conflict",
        409,
        "a different result is already recorded",
      );
    }
    await advance(db, attempt.satisfyId, now);
    return { outcome: attempt.status };
  }
  if (attempt.status !== "claimed") {
    throw new RuntimeNetworkError(
      "stale_attempt",
      409,
      "the attempt is not held under this fence",
    );
  }
  const ticket = issuedTicket(attempt);
  const { request } = await loadSatisfy(db, attempt.satisfyId);
  const claimed = request.authorized_derivations.find(
    (d) => d.derivation_ref === ticket.derivation_ref,
  );

  // The Runtime's own record says the attempt started and never finished:
  // whatever the outcome says, what it did is not known. Kept as evidence,
  // never as a verdict, and nothing further runs for the search.
  const record = result.attestation.attempt_record;
  const stopUnconfirmed = result.attestation.candidate_stop === "unconfirmed";
  if (
    stopUnconfirmed ||
    record === "started_unfinished" ||
    record === "history_unavailable" ||
    typeof record === "object"
  ) {
    const unknown = await markUnknown(
      db,
      attempt,
      stopUnconfirmed
        ? "candidate_stop_unconfirmed"
        : typeof record === "object"
          ? "blocking_attempt_unknown"
          : record === "history_unavailable"
            ? "attempt_history_unavailable"
            : "attempt_record_unfinished",
      JSON.stringify({
        ...result,
        coordinator_note: stopUnconfirmed
          ? "candidate termination is unconfirmed; observations are retained as evidence and the search remains held"
          : "the Runtime cannot establish completed execution history; this result is evidence, not a verdict",
      }),
      now,
    );
    if (!unknown) {
      const current = await heldAttempt(db, runtimeId, attemptId);
      if (current.status === "unknown" && current.fence === result.fence) {
        return recordLateResult(db, current, result, now);
      }
      throw new RuntimeNetworkError(
        "stale_attempt",
        409,
        "the attempt changed under this result",
      );
    }
    return { outcome: "unknown" as const };
  }

  if (
    result.outcome === "pass" &&
    (result.retained_ref || ticket.input.kind === "retained")
  ) {
    if (!result.retained_ref)
      throw new RuntimeNetworkError(
        "retained_publication_missing",
        409,
        "replay result must name the retained candidate",
      );
    const requestRow = (await loadSatisfy(db, attempt.satisfyId)).row;
    const retained = await readyRetained(
      db,
      requestRow.requestedByUserId,
      result.retained_ref,
    );
    if (
      retained.derivationRef !== ticket.derivation_ref ||
      retained.contractRef !== ticket.contract_ref ||
      (ticket.input.kind === "source" &&
        retained.creationAttemptId !== attempt.id) ||
      (ticket.input.kind === "retained" &&
        ticket.input.retained_ref !== result.retained_ref)
    )
      throw new RuntimeNetworkError(
        "retained_assignment_mismatch",
        409,
        "retained object does not match this attempt",
      );
    if (
      ticket.input.kind === "retained" &&
      result.resource_usage.stored_bytes !== 0
    )
      throw new RuntimeNetworkError(
        "retained_storage_charge",
        400,
        "replay of an existing object does not publish another object",
      );
  }

  const buildRecord = await db
    .select()
    .from(runtimeNetworkBuildRecords)
    .where(eq(runtimeNetworkBuildRecords.creationAttemptId, attempt.id))
    .get();
  if (buildRecord) {
    if (result.resource_usage.stored_bytes < buildRecord.declaredBytes)
      throw new RuntimeNetworkError(
        "build_record_storage_charge",
        400,
        "stored usage cannot omit reserved build evidence",
      );
    if (
      buildRecord.creationFence !== result.fence ||
      (result.build_record_ref &&
        result.build_record_ref !== buildRecord.recordRef)
    )
      throw new RuntimeNetworkError(
        "build_record_assignment_mismatch",
        409,
        "build evidence belongs to another assignment",
      );
    if (
      result.outcome === "pass" &&
      (buildRecord.status !== "ready" ||
        result.build_record_ref !== buildRecord.recordRef ||
        !result.retained_ref)
    )
      throw new RuntimeNetworkError(
        "build_record_not_ready",
        409,
        "PASS retention requires complete build evidence",
      );
    if (result.outcome === "pass" && result.retained_ref) {
      const requestRow = (await loadSatisfy(db, attempt.satisfyId)).row;
      const retained = await readyRetained(
        db,
        requestRow.requestedByUserId,
        result.retained_ref,
      );
      if (retained.buildRecordRef !== buildRecord.recordRef)
        throw new RuntimeNetworkError(
          "build_record_assignment_mismatch",
          409,
          "retained workspace omits its evidence association",
        );
    }
  } else if (result.build_record_ref && ticket.input.kind === "source") {
    throw new RuntimeNetworkError(
      "build_record_not_ready",
      409,
      "build evidence was not reserved for this attempt",
    );
  }

  let outcome: AttemptResult["outcome"] = result.outcome;
  const refusal =
    outcome === "pass" ? passRefusal(ticket, result, request) : null;
  if (refusal) outcome = "inconclusive";
  if (
    outcome === "pass" &&
    !(await functionalStateConfirmed(db, ticket, result))
  )
    outcome = "inconclusive";
  const mismatch = metadataMismatch(claimed, result.attestation);
  const stored = {
    ...result,
    ...(refusal ? { coordinator_note: refusal } : {}),
    ...(mismatch.length > 0 ? { metadata_mismatch: mismatch } : {}),
  };
  // A known result is charged what the Runtime measured, never above the
  // caps it reserved; the rest of the reservation returns with this update.
  const updated = await db
    .update(satisfyAttempts)
    .set({
      status: outcome,
      resultJson: JSON.stringify(stored),
      finishedAt: nowIso(now),
      chargedExpandedBytes: Math.min(
        result.resource_usage.expanded_bytes,
        attempt.reservedExpandedBytes,
      ),
      chargedStoredBytes: Math.min(
        result.resource_usage.stored_bytes,
        attempt.reservedStoredBytes,
      ),
    })
    .where(
      and(
        eq(satisfyAttempts.id, attemptId),
        eq(satisfyAttempts.status, "claimed"),
        eq(satisfyAttempts.fence, result.fence),
      ),
    )
    .returning({ id: satisfyAttempts.id });
  if (updated.length === 0) {
    const current = await heldAttempt(db, runtimeId, attemptId);
    if (current.status === "unknown" && current.fence === result.fence) {
      return recordLateResult(db, current, result, now);
    }
    if (
      ["pass", "fail", "inconclusive"].includes(current.status) &&
      current.fence === result.fence
    ) {
      return recordResult(db, runtimeId, attemptId, result, now);
    }
    throw new RuntimeNetworkError(
      "stale_attempt",
      409,
      "the attempt changed under this result",
    );
  }
  if (ticket.verification_state)
    await settleFunctionalAssignment(
      db,
      ticket,
      nowIso(now),
      await functionalStateConfirmed(db, ticket, result),
    );
  await advance(db, attempt.satisfyId, now);
  return { outcome };
}

/**
 * A result for an attempt that is already UNKNOWN, from the Runtime and
 * fence that held it. Kept for the owner as evidence — one late result per
 * attempt — and never taken as the verdict: no route, no fallback, no
 * resolution follows from it.
 */
async function recordLateResult(
  db: Db,
  attempt: typeof satisfyAttempts.$inferSelect,
  result: AttemptResult,
  now: Date,
) {
  const stored = await db
    .update(satisfyAttempts)
    .set({
      lateResultJson: JSON.stringify({
        ...result,
        coordinator_note:
          "received after the attempt became UNKNOWN; evidence for its owner, never a verdict",
      }),
      lateResultAt: nowIso(now),
    })
    .where(
      and(
        eq(satisfyAttempts.id, attempt.id),
        eq(satisfyAttempts.status, "unknown"),
        isNull(satisfyAttempts.lateResultJson),
      ),
    )
    .returning({ id: satisfyAttempts.id });
  if (stored.length === 0) {
    throw new RuntimeNetworkError(
      "attempt_result_recorded",
      409,
      "a result for this attempt is already on record",
    );
  }
  return { outcome: "unknown" as const, late_result: "recorded" as const };
}

/**
 * The owner's decision about an UNKNOWN attempt of their request.
 *
 *   resolve            the owner's finding (`no_effect_confirmed` or
 *                      `effect_reconciled`) and note are written once; the
 *                      attempt stays `unknown` in the history, and the search
 *                      continues with the next candidate.
 *   terminate_search   the request, and so the search, is `stopped`. The
 *                      attempt stays unresolved: stopping is not a finding
 *                      that nothing ran.
 *
 * Runtime credentials cannot attest an owner's explicit resolution; use the owner session.
 */
export async function resolveUnknown(
  db: Db,
  satisfyId: string,
  attemptId: string,
  actor: { userId: string; runtimeId: string | null },
  decision: UnknownResolution,
  now: Date,
) {
  const parsed = UnknownResolutionSchema.safeParse(decision);
  if (!parsed.success)
    throw new RuntimeNetworkError(
      "invalid_resolution",
      400,
      "effect finding and evidence that the old execution cannot continue are required",
    );
  decision = parsed.data;
  const { row } = await loadSatisfy(db, satisfyId);
  if (row.requestedByUserId !== actor.userId) {
    throw new RuntimeNetworkError("satisfy_not_found", 404, "no such request");
  }
  const [attempt] = await db
    .select()
    .from(satisfyAttempts)
    .where(
      and(
        eq(satisfyAttempts.id, attemptId),
        eq(satisfyAttempts.satisfyId, satisfyId),
      ),
    )
    .limit(1);
  if (!attempt) {
    throw new RuntimeNetworkError(
      "attempt_not_found",
      404,
      "no such attempt in this request",
    );
  }
  if (attempt.status !== "unknown") {
    throw new RuntimeNetworkError(
      "attempt_not_unknown",
      409,
      "only an UNKNOWN attempt is resolved",
    );
  }
  if (attempt.unknownResolvedAt !== null) {
    throw new RuntimeNetworkError(
      "unknown_already_resolved",
      409,
      "this attempt was already resolved",
    );
  }
  if (actor.runtimeId !== null) {
    throw new RuntimeNetworkError(
      "owner_session_required",
      403,
      "resolution requires the owner session, not a Runtime credential",
    );
  }
  if (row.status === "stopped") {
    throw new RuntimeNetworkError(
      "search_stopped",
      409,
      "this search was stopped by its owner",
    );
  }

  if (decision.action === "terminate_search") {
    const stopped = await db
      .update(satisfyRequests)
      .set({
        status: "stopped",
        stopJson: JSON.stringify({
          actor_user_id: actor.userId,
          stopped_at: nowIso(now),
          note: decision.note,
          unknown_attempt_id: attempt.id,
        }),
        updatedAt: nowIso(now),
      })
      .where(
        and(
          eq(satisfyRequests.id, satisfyId),
          eq(satisfyRequests.status, "unknown"),
          sql`EXISTS (SELECT 1 FROM satisfy_attempts a WHERE a.id = ${attempt.id}
            AND a.status = 'unknown' AND a.unknown_resolved_at IS NULL)`,
        ),
      )
      .returning({ id: satisfyRequests.id });
    if (stopped.length === 0) {
      throw new RuntimeNetworkError(
        "satisfy_changed",
        409,
        "the request changed; read it again",
      );
    }
    return satisfyView(db, satisfyId, actor.userId, now);
  }

  const resolved = await db
    .update(satisfyAttempts)
    .set({
      unknownResolutionJson: JSON.stringify({
        kind: decision.resolution,
        note: decision.note,
        execution_stop: decision.execution_stop,
        actor_user_id: actor.userId,
        resolved_at: nowIso(now),
      }),
      unknownResolvedAt: nowIso(now),
    })
    .where(
      and(
        eq(satisfyAttempts.id, attempt.id),
        eq(satisfyAttempts.status, "unknown"),
        isNull(satisfyAttempts.unknownResolvedAt),
        sql`EXISTS (SELECT 1 FROM satisfy_requests r WHERE r.id = ${satisfyId} AND r.status = 'unknown')`,
      ),
    )
    .returning({ id: satisfyAttempts.id });
  if (resolved.length === 0) {
    throw new RuntimeNetworkError(
      "unknown_already_resolved",
      409,
      "this attempt was already resolved",
    );
  }
  // The DB reopened the request atomically with the resolution. advance()
  // re-checks the search barrier before it can issue the next ticket.
  await advance(db, satisfyId, now);
  return satisfyView(db, satisfyId, actor.userId, now);
}

// ─────────────────────────────────────────────────────── reading

/**
 * Stage 5a: a requester's answer to the open decision point of its request.
 * The Rust authority judges it against the choices offered when the point
 * opened; the database records it once. A choice that was not offered is
 * recorded as `out_of_set` and the default is taken.
 */
export async function submitDecision(
  db: Db,
  satisfyId: string,
  userId: string,
  submission: unknown,
  now: Date,
) {
  let { row } = await loadSatisfy(db, satisfyId);
  if (row.requestedByUserId !== userId)
    throw new RuntimeNetworkError("satisfy_not_found", 404, "no such request");
  // The deadline is the Coordinator's: advance first at trusted time, so an
  // expired point is durably settled as timeout (and its default issued)
  // before this submission is judged.
  await advance(db, satisfyId, now);
  ({ row } = await loadSatisfy(db, satisfyId));
  if (row.status !== "running")
    throw new RuntimeNetworkError(
      "decision_closed",
      409,
      "the request is no longer running",
    );
  const state = await searchSnapshot(db, userId, row.searchId);
  const judged = runSearchAuthority({
    operation: "validate_decision",
    state,
    submission,
    now_ms: now.getTime(),
  });
  if (judged.status === "decision_refused") {
    const closed =
      judged.code === "decision_closed" ||
      judged.code === "decision_not_open" ||
      judged.code === "decision_expired";
    throw new RuntimeNetworkError(
      judged.code,
      closed ? 409 : 400,
      `the decision was refused (${judged.code})`,
    );
  }
  if (judged.status !== "decision_verdict")
    throw new Error(
      `search_state_invalid: ${judged.status === "rejected" ? judged.detail : judged.status}`,
    );
  const { verdict } = judged;
  const evidence = (submission as { evidence?: unknown }).evidence;
  let settled: { seq: number }[];
  try {
    settled = await db
      .update(satisfyDecisions)
      .set({
        outcome: verdict.outcome,
        chosenChoice: verdict.chosen_id,
        evidenceJson: evidence === undefined ? null : JSON.stringify(evidence),
        decidedAt: nowIso(now),
      })
      .where(
        and(
          eq(satisfyDecisions.ownerUserId, userId),
          eq(satisfyDecisions.searchId, row.searchId),
          eq(satisfyDecisions.seq, verdict.seq),
          isNull(satisfyDecisions.outcome),
        ),
      )
      .returning({ seq: satisfyDecisions.seq });
  } catch (error) {
    if (
      /decision_(closed|choice_refused|expired)/.test(
        String(error) + String((error as Error)?.cause),
      )
    )
      settled = [];
    else throw error;
  }
  if (settled.length === 0)
    throw new RuntimeNetworkError(
      "decision_closed",
      409,
      "this decision point already has its answer",
    );
  // out_of_set is a recorded fallback, not a refused request: the search has
  // durably taken its default, so it is answered like any other outcome.
  await advance(db, satisfyId, now);
  return {
    seq: verdict.seq,
    outcome: verdict.outcome,
    chosen_id: verdict.chosen_id,
  };
}

/**
 * Runtime facts an external decision provider may see: only those the
 * choice's own D requires. Runtime facts are open-ended, so no naming
 * convention decides what leaves the Coordinator.
 */
function decisionFacts(
  facts: Record<string, string>,
  requirements: { fact: string }[],
) {
  const required = new Set(requirements.map((r) => r.fact));
  return Object.fromEntries(
    Object.entries(facts).filter(([key]) => required.has(key)),
  );
}

async function loadGeneration(db: Db, owner: string, searchId: string) {
  return db
    .select()
    .from(satisfyGenerations)
    .where(
      and(
        eq(satisfyGenerations.ownerUserId, owner),
        eq(satisfyGenerations.searchId, searchId),
      ),
    )
    .get();
}

async function expireGeneration(
  db: Db,
  owner: string,
  searchId: string,
  revision: number,
  now: Date,
) {
  try {
    await db
      .update(satisfyGenerations)
      .set({
        outcome: "timeout",
        completedAt: nowIso(now),
        completionRevision: revision,
      })
      .where(
        and(
          eq(satisfyGenerations.ownerUserId, owner),
          eq(satisfyGenerations.searchId, searchId),
          isNull(satisfyGenerations.outcome),
          sql`${satisfyGenerations.expiresAt} <= ${nowIso(now)}`,
          sql`EXISTS (SELECT 1 FROM runtime_network_searches s WHERE s.owner_user_id=${owner} AND s.search_id=${searchId} AND s.revision=${revision})`,
        ),
      );
  } catch (error) {
    // A stop/UNKNOWN or another completion may have won after the read.
    if (!/generation_(closed|stale)/.test(generationErrorDetail(error)))
      throw error;
  }
}

function generationFailureCode(value: unknown): value is string {
  return typeof value === "string" && /^[a-z][a-z0-9_]{0,127}$/.test(value);
}

/** The model sees logical choices and typed failure codes, never source or placement. */
function generationInput(state: Awaited<ReturnType<typeof searchSnapshot>>) {
  return {
    entrypoint_ids: Object.keys(
      state.frozen.policy.generation.entrypoints,
    ).sort(),
    failures: state.attempts
      .filter((a) => ["fail", "inconclusive", "expired"].includes(a.status))
      .slice(-16)
      .map((a) => ({
        status: a.status,
        ...(generationFailureCode(a.failure_code)
          ? { failure_code: a.failure_code }
          : {}),
      })),
    evidence: (state.evidence ?? []).slice(-4).map((e) => ({
      kind: e.kind,
      ...(e.kind === "candidate_refusals"
        ? {
            refusals: (e.result.refusals ?? [])
              .slice(0, 4)
              .map((r: { reasons: { code?: string }[] }) => ({
                reasons: r.reasons
                  .slice(0, 4)
                  .flatMap((reason) =>
                    generationFailureCode(reason.code)
                      ? [{ code: reason.code }]
                      : [],
                  ),
              })),
          }
        : {
            failures: (e.result.failures ?? [])
              .slice(0, 4)
              .map((f: { status: string; failure_code?: string }) => ({
                status: f.status,
                ...(generationFailureCode(f.failure_code)
                  ? { failure_code: f.failure_code }
                  : {}),
              })),
          }),
    })),
  };
}

function generationErrorDetail(error: unknown): string {
  return String(error) + String((error as Error)?.cause);
}

function generationConflict(error: unknown): never {
  if (
    /generation_(closed|stale|candidate_refused)/.test(
      generationErrorDetail(error),
    )
  )
    throw new RuntimeNetworkError(
      "generation_stale",
      409,
      "generation is no longer writable at this revision",
    );
  throw error;
}

export async function claimGeneration(
  db: Db,
  satisfyId: string,
  owner: string,
  revision: number,
  now: Date,
) {
  const { row } = await loadSatisfy(db, satisfyId);
  if (row.requestedByUserId !== owner)
    throw new RuntimeNetworkError("satisfy_not_found", 404, "no such request");
  await advance(db, satisfyId, now);
  let claimed;
  try {
    claimed = await db
      .update(satisfyGenerations)
      .set({ claimedAt: nowIso(now), claimRevision: revision })
      .where(
        and(
          eq(satisfyGenerations.ownerUserId, owner),
          eq(satisfyGenerations.searchId, row.searchId),
          eq(satisfyGenerations.satisfyId, satisfyId),
          isNull(satisfyGenerations.claimedAt),
          isNull(satisfyGenerations.outcome),
        ),
      )
      .returning({ searchId: satisfyGenerations.searchId });
  } catch (error) {
    generationConflict(error);
  }
  if (!claimed.length)
    throw new RuntimeNetworkError(
      "generation_closed",
      409,
      "generation is already claimed or closed",
    );
  return { revision: revision + 1 };
}

export async function submitGeneration(
  db: Db,
  satisfyId: string,
  owner: string,
  submission: unknown,
  now: Date,
) {
  const { row } = await loadSatisfy(db, satisfyId);
  if (row.requestedByUserId !== owner)
    throw new RuntimeNetworkError("satisfy_not_found", 404, "no such request");
  const parsed = GenerationSubmissionSchema.safeParse(submission);
  if (!parsed.success)
    throw new RuntimeNetworkError(
      "invalid_generation",
      400,
      "invalid generation submission",
    );
  await advance(db, satisfyId, now);
  const input = parsed.data;
  const generation = await loadGeneration(db, owner, row.searchId);
  const state = await searchSnapshot(db, owner, row.searchId);
  if (
    !generation ||
    generation.satisfyId !== satisfyId ||
    generation.outcome !== null ||
    generation.claimedAt === null ||
    input.revision !== state.revision ||
    input.revision !== generation.claimRevision! + 1 ||
    now.getTime() >= Date.parse(generation.expiresAt)
  )
    throw new RuntimeNetworkError(
      "generation_stale",
      409,
      "generation is not open under this claim",
    );
  if (
    (await loadSatisfy(db, satisfyId)).row.status !== "running" ||
    state.owner_stopped ||
    (await unresolvedUnknown(db, owner, row.searchId))
  )
    throw new RuntimeNetworkError(
      "generation_stale",
      409,
      "search is no longer available for generation",
    );

  // Use the original stored request, never the caller's template or augmented D set.
  const original = JSON.parse(row.requestJson) as StoredSatisfyRequest;
  const policy = state.frozen.policy.generation;
  if (!policy || !("source" in original))
    throw new RuntimeNetworkError(
      "generation_stale",
      409,
      "generation is not enabled",
    );
  const base = original.authorized_derivations.find(
    (d) => d.derivation_ref === policy.base_derivation_ref,
  )!;
  const values: Partial<typeof satisfyGenerations.$inferInsert> = {
    completionRevision: input.revision,
    completedAt: nowIso(now),
    outcome: "fallback" in input ? input.fallback : "invalid",
  };
  if ("fallback" in input && input.provenance)
    values.provenanceJson = JSON.stringify(input.provenance);
  if ("draft" in input) {
    values.draftJson = JSON.stringify(input.draft);
    values.provenanceJson = JSON.stringify(input.provenance);
    const compiled = runSearchAuthority({
      operation: "compile_generation",
      policy,
      base_capsule_toml: base.capsule_toml,
      closure_ref: original.source.closure_ref,
      base_contract_ref: original.base_contract_ref,
      draft: input.draft,
    });
    if (
      compiled.status === "rejected" &&
      compiled.code === "search_authority_unavailable"
    )
      throw new Error("search_authority_unavailable");
    if (
      compiled.status === "rejected" &&
      (compiled.code === "generation_duplicate" ||
        compiled.detail === "generation_duplicate")
    )
      values.outcome = "duplicate";
    if (compiled.status === "generation_compiled") {
      if (
        original.authorized_derivations.some(
          (d) => d.derivation_ref === compiled.derivation_ref,
        )
      ) {
        values.outcome = "duplicate";
      } else {
        const frozenBase = state.frozen.candidates.find(
          (c: { derivation_ref: string }) =>
            c.derivation_ref === policy.base_derivation_ref,
        );
        const candidate = {
          ...frozenBase,
          derivation_ref: compiled.derivation_ref,
        };
        // The Rust state validator also checks the admitted candidate's scope.
        const admitted = runSearchAuthority({
          operation: "decide_search",
          state: {
            ...state,
            generation: { ...state.generation, outcome: "admitted", candidate },
          },
          placements: [],
          now_ms: now.getTime(),
        });
        if (admitted.status !== "search_decision")
          throw new Error("generated_search_state_invalid");
        Object.assign(values, {
          outcome: "admitted",
          derivationRef: compiled.derivation_ref,
          capsuleToml: compiled.capsule_toml,
          derivationJson: JSON.stringify(compiled.derivation),
          candidateJson: JSON.stringify(candidate),
        });
      }
    }
  }
  let completed;
  try {
    completed = await db
      .update(satisfyGenerations)
      .set(values)
      .where(
        and(
          eq(satisfyGenerations.ownerUserId, owner),
          eq(satisfyGenerations.searchId, row.searchId),
          isNull(satisfyGenerations.outcome),
        ),
      )
      .returning({ outcome: satisfyGenerations.outcome });
  } catch (error) {
    generationConflict(error);
  }
  if (!completed.length)
    throw new RuntimeNetworkError(
      "generation_closed",
      409,
      "generation already completed",
    );
  await advance(db, satisfyId, now);
  return {
    outcome: completed[0].outcome,
    revision: (await loadSearch(db, owner, row.searchId))!.revision,
  };
}

async function generationView(
  db: Db,
  row: typeof satisfyRequests.$inferSelect,
  revision: number,
) {
  const generation = await loadGeneration(
    db,
    row.requestedByUserId,
    row.searchId,
  );
  if (!generation) return { generation_point: null, generation: null };
  return {
    generation_point:
      generation.outcome === null && row.status === "running"
        ? {
            ...JSON.parse(generation.inputJson),
            revision,
            expires_at: generation.expiresAt,
            claimed: generation.claimedAt !== null,
          }
        : null,
    generation: {
      outcome: generation.outcome,
      ...(generation.derivationRef
        ? {
            derivation_ref: generation.derivationRef,
            capsule_toml: generation.capsuleToml,
          }
        : {}),
      ...(generation.draftJson
        ? { draft: JSON.parse(generation.draftJson) }
        : {}),
      ...(generation.provenanceJson
        ? { provenance: JSON.parse(generation.provenanceJson) }
        : {}),
    },
  };
}

async function decisionView(
  db: Db,
  row: typeof satisfyRequests.$inferSelect,
  request: StoredSatisfyRequest,
  searchAttempts: {
    derivation_ref: string;
    runtime_id: string;
    status: string;
    failure_code: string | null;
  }[],
) {
  const rows = await db
    .select()
    .from(satisfyDecisions)
    .where(
      and(
        eq(satisfyDecisions.ownerUserId, row.requestedByUserId),
        eq(satisfyDecisions.searchId, row.searchId),
      ),
    )
    .orderBy(asc(satisfyDecisions.seq));
  const history = rows.map((d) => {
    const offered = (JSON.parse(d.choicesJson) as unknown[]).map(
      normalizeChoice,
    );
    return {
      seq: d.seq,
      attempt_seq: d.attemptSeq,
      ...(d.proposalSeq ? { proposal_seq: d.proposalSeq } : {}),
      opened_at: d.openedAt,
      expires_at: d.expiresAt,
      default_choice_id: d.defaultChoice,
      outcome: d.outcome,
      chosen_choice_id: d.chosenChoice,
      // What the answer released: the typed action, not just a label.
      chosen_action:
        offered.find((c) => c.choice_id === d.chosenChoice)?.action ?? null,
      decided_at: d.decidedAt,
      evidence: d.evidenceJson ? JSON.parse(d.evidenceJson) : null,
    };
  });
  const open =
    row.status === "running" ? rows.find((d) => !d.outcome) : undefined;
  if (!open) return { decision_point: null, decisions: history };
  const environments = await loadEnvironments(db);
  const recorded = await db
    .select()
    .from(satisfyEvidence)
    .where(
      and(
        eq(satisfyEvidence.ownerUserId, row.requestedByUserId),
        eq(satisfyEvidence.searchId, row.searchId),
      ),
    );
  const choices = (JSON.parse(open.choicesJson) as unknown[])
    .map(normalizeChoice)
    .map((c) => {
      if (c.action.kind !== "attempt")
        return { choice_id: c.choice_id, action: c.action };
      const action = c.action;
      const derivation = request.authorized_derivations.find(
        (d) => d.derivation_ref === action.derivation_ref,
      );
      const environment = environments.find(
        (e) =>
          e.runtimeId === action.runtime_id &&
          e.environmentId === action.environment_id,
      );
      return {
        choice_id: c.choice_id,
        action: c.action,
        derivation: derivation
          ? {
              effects: derivation.effects,
              requirements: derivation.requirements,
              provisions: derivation.provisions,
            }
          : null,
        runtime_facts:
          environment && derivation
            ? decisionFacts(environment.facts, derivation.requirements)
            : {},
        prior_attempts: searchAttempts
          .filter((a) => a.derivation_ref === action.derivation_ref)
          .map((a) => ({
            runtime_id: a.runtime_id,
            status: a.status,
            failure_code: a.failure_code,
          })),
      };
    });
  // What earlier inspections recorded, as bounded projections: typed codes
  // and summaries only — never attempt ids, messages or raw rows.
  const evidence = recorded.map((e) => {
    const result = JSON.parse(e.resultJson) as {
      refusals?: {
        runtime_id: string;
        environment_id: string;
        reasons: unknown[];
      }[];
      failures?: {
        runtime_id: string;
        environment_id: string;
        status: string;
        failure_code?: string;
        failure_stage?: string;
      }[];
    };
    if (e.kind === "candidate_refusals")
      return {
        kind: e.kind,
        target_ref: e.targetRef,
        refusals: result.refusals ?? [],
      };
    return {
      kind: e.kind,
      target_ref: e.targetRef,
      failures: (result.failures ?? []).map((f) => ({
        runtime_id: f.runtime_id,
        environment_id: f.environment_id,
        status: f.status,
        ...(f.failure_code ? { failure_code: f.failure_code } : {}),
        ...(f.failure_stage ? { failure_stage: f.failure_stage } : {}),
      })),
    };
  });
  return {
    decision_point: {
      seq: open.seq,
      default_choice_id: open.defaultChoice,
      expires_at: open.expiresAt,
      choices,
      evidence,
    },
    decisions: history,
  };
}

/** Owner-only restart locator. No new request, round, reservation or attempt. */
export async function explorationResume(
  db: Db,
  userId: string,
  searchId: string,
) {
  const row = await db
    .select()
    .from(satisfyRequests)
    .where(
      and(
        eq(satisfyRequests.requestedByUserId, userId),
        eq(satisfyRequests.searchId, searchId),
      ),
    )
    .orderBy(desc(satisfyRequests.createdAt), desc(satisfyRequests.id))
    .get();
  if (!row)
    throw new RuntimeNetworkError(
      "search_not_found",
      404,
      "no such exploration",
    );
  const state = await searchSnapshot(db, userId, searchId);
  if (!state.frozen.policy.exploration)
    throw new RuntimeNetworkError(
      "exploration_not_enabled",
      409,
      "search has no exploration policy",
    );
  return { search_id: searchId, satisfy_id: row.id, frozen: state.frozen };
}

/** Owner input changes bindings only. It never renews the Search or a round. */
export async function formationInputView(
  db: Db,
  valuesDb: D1Database,
  owner: string,
  searchId: string,
  now = new Date(),
) {
  const functional = await db
    .select()
    .from(formationFunctionalRuns)
    .where(
      and(
        eq(formationFunctionalRuns.ownerUserId, owner),
        eq(formationFunctionalRuns.searchId, searchId),
      ),
    )
    .get();
  const locator = functional
    ? await db
        .select({ satisfy_id: satisfyRequests.id })
        .from(satisfyRequests)
        .where(
          and(
            eq(satisfyRequests.requestedByUserId, owner),
            eq(satisfyRequests.searchId, searchId),
          ),
        )
        .get()
    : await explorationResume(db, owner, searchId);
  if (!locator)
    throw new RuntimeNetworkError(
      "search_not_found",
      404,
      "no such Formation input scope",
    );
  const active = await db
    .select({ status: satisfyRequests.status })
    .from(satisfyRequests)
    .where(
      and(
        eq(satisfyRequests.id, locator.satisfy_id),
        eq(satisfyRequests.requestedByUserId, owner),
      ),
    )
    .get();
  const search = await loadSearch(db, owner, searchId);
  const application =
    functional?.applicationRef ??
    ("frozen" in locator
      ? (locator as Awaited<ReturnType<typeof explorationResume>>).frozen
          .initial_source?.closure_ref
      : undefined);
  if (!search || !application)
    throw new VariableResolutionError("exploration_binding_required");
  const requests = await valuesDb
    .prepare(
      "SELECT derivation_ref,required_json FROM formation_variable_requests WHERE owner_user_id=? AND search_id=? ORDER BY derivation_ref",
    )
    .bind(owner, searchId)
    .all<{ derivation_ref: string; required_json: string }>();
  const metadata = await listVariables(valuesDb, owner);
  const required = requests.results.flatMap((row) =>
    (
      JSON.parse(row.required_json) as {
        requirement: unknown;
        reason: string;
        obtain?: string;
        deadline_at?: string;
      }[]
    ).map((item) => {
      const requirement = VariableRequirementSchema.parse(item.requirement);
      return {
        ...item,
        requirement,
        derivation_ref: row.derivation_ref,
        candidates: metadata
          .filter(
            (v) =>
              v.revoked_at_ms === null &&
              matchesVariable(
                v.metadata,
                requirement,
                application,
                searchId,
                now.getTime(),
              ),
          )
          .map((v) => ({ id: v.id, metadata: v.metadata })),
      };
    }),
  );
  const deadline = Math.min(
    Date.parse(search.deadlineAt),
    ...required.map((r) =>
      r.deadline_at ? Date.parse(r.deadline_at) : Infinity,
    ),
  );
  return {
    search_id: searchId,
    satisfy_id: locator.satisfy_id,
    source_closure_ref: application,
    deadline_at: new Date(deadline).toISOString(),
    deadline_at_ms: deadline,
    expired: now.getTime() >= deadline || active?.status !== "running",
    search_budget: searchBudgetView(search),
    required,
  };
}

export const FormationInputSchema = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("register"),
    request_id: z.string().regex(/^[A-Za-z0-9_-]{16,128}$/),
    requirement: VariableRequirementSchema,
    value: z.string().min(1).max(16384),
    reuse: z.enum(["this_formation", "reusable"]),
    allow_artifact_embedding: z.boolean().default(false),
    expires_at_ms: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  }),
  z.strictObject({
    kind: z.literal("select"),
    requirement: VariableRequirementSchema,
    credential_id: z.string().min(1).max(256),
  }),
]);

export async function provideFormationInput(
  db: Db,
  valuesDb: D1Database,
  master: string,
  owner: string,
  searchId: string,
  input: z.infer<typeof FormationInputSchema>,
  now = new Date(),
) {
  const started = performance.now();
  const current = () => now.getTime() + Math.floor(performance.now() - started);
  const view = await formationInputView(db, valuesDb, owner, searchId, now);
  if (view.expired) throw new VariableResolutionError("search_input_closed");
  const checkDeadline = () => {
    if (current() >= Date.parse(view.deadline_at))
      throw new VariableResolutionError("search_deadline_exceeded");
  };
  checkDeadline();
  const pending = view.required.filter(
    (r) => JSON.stringify(r.requirement) === JSON.stringify(input.requirement),
  );
  if (!pending.length)
    throw new VariableResolutionError("variable_requirement_not_pending");
  let id: string;
  if (input.kind === "register") {
    if (input.requirement.secret && input.allow_artifact_embedding)
      throw new VariableResolutionError(
        "secret_artifact_embedding_unsupported",
      );
    if (input.requirement.artifact_embedding && !input.allow_artifact_embedding)
      throw new VariableResolutionError(
        "artifact_embedding_permission_required",
      );
    if (
      input.reuse === "this_formation" &&
      input.expires_at_ms > Date.parse(view.deadline_at)
    )
      throw new VariableResolutionError(
        "variable_scope_exceeds_search_deadline",
      );
    if (input.expires_at_ms > current() + 365 * 24 * 60 * 60 * 1000)
      throw new VariableResolutionError("variable_expiry_too_long");
    id = await registrationId(owner, input.request_id);
    checkDeadline();
    await registerVariable(
      valuesDb,
      master,
      owner,
      {
        requirement: {
          ...input.requirement,
          artifact_embedding: input.allow_artifact_embedding,
        },
        applications: [view.source_closure_ref],
        reuse: input.reuse,
        ...(input.reuse === "this_formation" ? { formation_id: searchId } : {}),
        expires_at_ms: input.expires_at_ms,
      },
      input.value,
      current(),
      id,
    );
  } else id = input.credential_id;
  const credential = (await listVariables(valuesDb, owner)).find(
    (v) => v.id === id,
  );
  checkDeadline();
  if (
    !credential ||
    credential.revoked_at_ms !== null ||
    !matchesVariable(
      credential.metadata,
      input.requirement,
      view.source_closure_ref,
      searchId,
      current(),
    )
  )
    throw new VariableResolutionError("variable_selection_scope_mismatch");
  await valuesDb.batch(
    pending.map((r) =>
      valuesDb
        .prepare(
          "INSERT INTO formation_variable_assignments VALUES (?,?,?,?,?,?) ON CONFLICT(owner_user_id,search_id,derivation_ref,name,phase) DO UPDATE SET credential_id=excluded.credential_id",
        )
        .bind(
          owner,
          searchId,
          r.derivation_ref,
          input.requirement.name,
          input.requirement.phase,
          id,
        ),
    ),
  );
  checkDeadline();
  return {
    id,
    search_id: searchId,
    deadline_at: view.deadline_at,
    status: "selected" as const,
  };
}

export async function satisfyView(
  db: Db,
  satisfyId: string,
  userId: string,
  now: Date,
  options?: { readOnly?: boolean },
) {
  if (!options?.readOnly) await expireStale(db, now);
  let { row } = await loadSatisfy(db, satisfyId);
  if (row.requestedByUserId !== userId) {
    throw new RuntimeNetworkError("satisfy_not_found", 404, "no such request");
  }
  // Recover a request if its owner resolution committed but the caller
  // disappeared before issuing the next ticket.
  if (!options?.readOnly) await advance(db, satisfyId, now);
  ({ row } = await loadSatisfy(db, satisfyId));
  const [candidates, attempts, routes, search] = await Promise.all([
    db
      .select()
      .from(satisfyCandidates)
      .where(eq(satisfyCandidates.satisfyId, satisfyId)),
    db
      .select()
      .from(satisfyAttempts)
      .where(eq(satisfyAttempts.satisfyId, satisfyId))
      .orderBy(asc(satisfyAttempts.createdAt), asc(satisfyAttempts.id)),
    db
      .select()
      .from(verifiedRoutes)
      .where(eq(verifiedRoutes.satisfyId, satisfyId)),
    loadSearch(db, row.requestedByUserId, row.searchId),
  ]);
  const parsed = attempts.map((a) => ({
    row: a,
    result: a.resultJson ? JSON.parse(a.resultJson) : null,
    late: a.lateResultJson ? JSON.parse(a.lateResultJson) : null,
    resolution: a.unknownResolutionJson
      ? JSON.parse(a.unknownResolutionJson)
      : null,
  }));
  const searchState = await searchDecision(db, userId, row.searchId, [], now);
  const { request } = await loadSatisfy(db, satisfyId);
  const sourceBytes =
    "source" in request ? request.source.archive_bytes : request.input.bytes;
  const block = issueBlock(search, sourceBytes, now);
  const failureContext: FormationFailureContext = {
    budget: search ? searchBudgetView(search) : null,
    retry_block: parsed.some(
      ({ row: attempt }) => attempt.status === "unknown" && !attempt.unknownResolvedAt,
    )
      ? "effect_unknown"
      : row.status !== "running" ? "search_settled"
      : block === "legacy" ? "budget_unavailable"
      : block === "deadline" ? "deadline_exceeded"
      : block ? "budget_exhausted" : null,
  };
  const decisions = await decisionView(
    db,
    row,
    request,
    searchState.state.attempts,
  );
  return {
    search_state: JSON.parse(searchState.canonical),
    ...(searchState.state.frozen.policy.exploration
      ? {
          exploration_submission:
            searchState.state.exploration_submission ?? null,
          exploration_stop: row.explorationStopJson
            ? JSON.parse(row.explorationStopJson)
            : null,
        }
      : {}),
    ...(await proposalView(db, row, searchState.state.revision)),
    ...(await generationView(db, row, searchState.state.revision)),
    search_events: searchState.events,
    decision_point: decisions.decision_point,
    decisions: decisions.decisions,
    // A request held on an unresolved UNKNOWN has not terminated: its owner
    // may still resolve it and the search continue. Only a settled request
    // names why it ended.
    termination_reason:
      (row.explorationStopJson
        ? JSON.parse(row.explorationStopJson).reason
        : null) ??
      row.terminationReason ??
      (row.status === "stopped"
        ? // The provider's chosen stop is its own reason, recorded on the
          // stop row; it is not an owner stop and not a K failure.
          JSON.parse(row.stopJson ?? "null")?.kind === "decision_stopped"
          ? "decision_stopped"
          : "owner_stopped"
        : null),
    satisfy_id: row.id,
    search_id: row.searchId,
    status: row.status,
    stop: row.stopJson ? JSON.parse(row.stopJson) : null,
    search_budget: search ? searchBudgetView(search) : null,
    contract_ref: row.contractRef,
    base_contract_ref: row.baseContractRef,
    candidates: candidates
      .sort(
        (a, b) =>
          (a.rank ?? 1e9) - (b.rank ?? 1e9) ||
          a.runtimeId.localeCompare(b.runtimeId),
      )
      .map((c) => ({
        derivation_ref: c.derivationRef,
        runtime_id: c.runtimeId,
        environment_id: c.environmentId,
        admissible: c.admissible,
        rank: c.rank,
        filter_reasons: JSON.parse(c.filterReasonsJson),
      })),
    attempts: parsed.map(({ row: a, result }) => ({
      attempt_id: a.id,
      runtime_id: a.runtimeId,
      environment_id: a.environmentId,
      derivation_ref: a.derivationRef,
      status: a.status,
      capability_profile_ref: a.capabilityProfileRef,
      advertised_agent_version: a.agentVersion,
      failure: result?.failure ?? null,
      failure_classification: projectFormationFailure(
        result?.failure, failureContext,
      ),
      attestation: result?.attestation ?? null,
      metadata_mismatch: result?.metadata_mismatch ?? [],
      coordinator_note: result?.coordinator_note ?? null,
      formation_attempt: projectFormationAttemptFailure(
        result?.formation_attempt ?? null, failureContext,
      ),
      ...(searchState.state.frozen.policy.exploration
        ? {
            exploration_evidence: projectExplorationEvidence(
              result?.verifier_receipts ?? [],
            ),
          }
        : {}),
      resource_budget: reservation(a),
      resource_charged: chargedView(a),
      claimed_at: a.claimedAt,
      finished_at: a.finishedAt,
      unknown_at: a.unknownAt,
    })),
    // Every attempt that was ever UNKNOWN, resolved or not: the history
    // stays, and the resolution sits beside it.
    unknown_attempts: parsed
      .filter(({ row: a }) => a.status === "unknown")
      .map(({ row: a, result, late, resolution }) => ({
        attempt_id: a.id,
        runtime_id: a.runtimeId,
        environment_id: a.environmentId,
        derivation_ref: a.derivationRef,
        unknown_reason: a.unknownReason,
        blocking_attempt_id:
          result?.attestation?.attempt_record?.blocked_by_unknown?.attempt_id ??
          null,
        unknown_at: a.unknownAt,
        resolution,
        late_result_present: late !== null,
        late_result: late
          ? {
              received_at: a.lateResultAt,
              outcome: late.outcome,
              attempt_record: late.attestation?.attempt_record ?? null,
              contract_ref: late.contract_ref,
              derivation_ref: late.derivation_ref,
              failure_code: late.failure?.code ?? null,
              // Arbitrary worker evidence is retained in D1, not echoed into
              // this status view (it may contain captured secret values).
              verifier_receipt_count: late.verifier_receipts?.length ?? 0,
            }
          : null,
      })),
    verified_routes: routes.map(routeView),
  };
}

/** The search's frozen budget and what it has spent and reserved. */
function searchBudgetView(search: SearchRow) {
  const left = remainingBudget(search);
  return {
    budget_version: search.budgetVersion,
    mode: search.mode,
    created_at: search.createdAt,
    deadline_at: search.deadlineAt,
    attempts: {
      max: search.maxAttempts,
      used: search.attemptsUsed,
      reserved: search.attemptsReserved,
      remaining: left.attempts,
    },
    transfer_bytes: {
      max: search.maxTransferBytes,
      used: search.transferUsed,
      reserved: search.transferReserved,
      remaining: left.transfer,
    },
    expanded_bytes: {
      max: search.maxExpandedBytes,
      used: search.expandedUsed,
      reserved: search.expandedReserved,
      remaining: left.expanded,
    },
    stored_bytes: {
      max: search.maxStoredBytes,
      used: search.storedUsed,
      reserved: search.storedReserved,
      remaining: left.stored,
    },
  };
}

/**
 * What an attempt has been charged so far: nothing while pending or expired;
 * its transfer from the claim; expanded and stored once a known result
 * settles it, or its full caps when it became UNKNOWN.
 */
function chargedView(attempt: typeof satisfyAttempts.$inferSelect) {
  if (attempt.claimedAt === null || attempt.status === "expired") return null;
  const settled = (charged: number | null, reserved: number) =>
    attempt.status === "claimed"
      ? null
      : attempt.status === "unknown"
        ? reserved
        : Math.min(charged ?? reserved, reserved);
  return {
    transfer_bytes: attempt.reservedTransferBytes,
    expanded_bytes: settled(
      attempt.chargedExpandedBytes,
      attempt.reservedExpandedBytes,
    ),
    stored_bytes: settled(
      attempt.chargedStoredBytes,
      attempt.reservedStoredBytes,
    ),
  };
}

function routeView(route: typeof verifiedRoutes.$inferSelect) {
  return {
    // The attempt whose receipts this route was recorded from, so a
    // requester checks exactly that attempt's evidence and never another
    // one on the same Runtime.
    attempt_id: route.attemptId,
    effective_contract_ref: route.effectiveContractRef,
    derivation_ref: route.derivationRef,
    runtime_id: route.runtimeId,
    environment_id: route.environmentId,
    capability_profile_ref: route.capabilityProfileRef,
    agent_version: route.agentVersion,
    verifier_receipts: JSON.parse(route.verifierReceiptsJson),
    ...(route.retainedRef ? { retained_ref: route.retainedRef } : {}),
    verified_at: route.verifiedAt,
  };
}

/** Verified routes for a K, limited to Runtimes the caller owns. */
export async function routesFor(db: Db, contractRef: string, userId: string) {
  const rows = await db
    .select({
      route: verifiedRoutes,
      owner: runnerDevices.userId,
      kind: runnerDevices.managementKind,
    })
    .from(verifiedRoutes)
    .innerJoin(runnerDevices, eq(runnerDevices.id, verifiedRoutes.runtimeId))
    .where(eq(verifiedRoutes.effectiveContractRef, contractRef));
  return rows
    .filter((r) => r.owner === userId || r.kind === "ato_managed")
    .map((r) => routeView(r.route));
}

/** Runtimes the caller can see, with identity and current availability kept apart. */
export async function runtimesFor(db: Db, userId: string, now: Date) {
  const environments = await loadEnvironments(db);
  const visible = environments.filter(
    (e) => e.ownerUserId === userId || e.managementKind === "ato_managed",
  );
  const byRuntime = new Map<string, EnvironmentView[]>();
  for (const env of visible)
    byRuntime.set(env.runtimeId, [
      ...(byRuntime.get(env.runtimeId) ?? []),
      env,
    ]);
  return [...byRuntime.entries()].map(([runtimeId, envs]) => ({
    descriptor: {
      runtime_id: runtimeId,
      management_kind: envs[0]!.managementKind,
      owner_user_id: envs[0]!.ownerUserId,
      execution_environments: envs.map((e) => ({
        environment_id: e.environmentId,
        facts: e.facts,
        facts_ref: e.factsRef,
      })),
    },
    availability: {
      online: isOnline(envs[0]!.availability, now),
      observed_at: envs[0]!.availability?.observedAt ?? null,
      capacity: envs[0]!.availability?.capacity ?? null,
      current_slots: envs[0]!.availability?.currentSlots ?? null,
      health: envs[0]!.availability?.health ?? null,
    },
  }));
}

/**
 * A capability profile by ref: the exact facts a Runtime advertised, as they
 * were — for any profile a route, an attempt or a current environment the
 * caller can see refers to.
 */
export async function capabilityProfile(db: Db, ref: string, userId: string) {
  const [profile] = await db
    .select()
    .from(runtimeCapabilityProfiles)
    .where(eq(runtimeCapabilityProfiles.factsRef, ref))
    .limit(1);
  const visible = (owner: string, kind: string) =>
    owner === userId || kind === "ato_managed";
  const referrers = await Promise.all([
    db
      .select({
        owner: runnerDevices.userId,
        kind: runnerDevices.managementKind,
      })
      .from(verifiedRoutes)
      .innerJoin(runnerDevices, eq(runnerDevices.id, verifiedRoutes.runtimeId))
      .where(eq(verifiedRoutes.capabilityProfileRef, ref)),
    db
      .select({
        owner: runnerDevices.userId,
        kind: runnerDevices.managementKind,
      })
      .from(satisfyAttempts)
      .innerJoin(runnerDevices, eq(runnerDevices.id, satisfyAttempts.runtimeId))
      .where(eq(satisfyAttempts.capabilityProfileRef, ref)),
    db
      .select({
        owner: runnerDevices.userId,
        kind: runnerDevices.managementKind,
      })
      .from(runtimeEnvironments)
      .innerJoin(
        runnerDevices,
        eq(runnerDevices.id, runtimeEnvironments.runtimeId),
      )
      .where(eq(runtimeEnvironments.currentFactsRef, ref)),
  ]);
  if (!profile || !referrers.flat().some((r) => visible(r.owner, r.kind))) {
    throw new RuntimeNetworkError(
      "profile_not_found",
      404,
      "no such capability profile",
    );
  }
  return {
    facts_ref: profile.factsRef,
    facts: JSON.parse(profile.factsJson) as Record<string, string>,
    first_seen_at: profile.firstSeenAt,
  };
}

/** Current assignment only; retained upload/replay never uses an old credential. */
export async function activeRetainedAssignment(
  db: Db,
  runtimeId: string,
  attemptId: string,
  fence: number,
  now: Date,
) {
  await expireStale(db, now);
  const attempt = await heldAttempt(db, runtimeId, attemptId);
  const { row, request } = await loadSatisfy(db, attempt.satisfyId);
  if (
    attempt.status !== "claimed" ||
    attempt.fence !== fence ||
    row.status !== "running"
  )
    throw new RuntimeNetworkError(
      "retained_assignment_expired",
      409,
      "retained operation requires the current claimed assignment",
    );
  return {
    attempt,
    ticket: issuedTicket(attempt),
    request,
    owner: row.requestedByUserId,
  };
}

async function availableProposal(
  db: Db,
  satisfyId: string,
  owner: string,
  now: Date,
) {
  const { row } = await loadSatisfy(db, satisfyId);
  if (row.requestedByUserId !== owner)
    throw new RuntimeNetworkError("satisfy_not_found", 404, "no such request");
  await advance(db, satisfyId, now);
  const decision = await searchDecision(db, owner, row.searchId, [], now);
  if (decision.action.kind !== "wait_for_proposal_round")
    throw new RuntimeNetworkError(
      "proposal_stale",
      409,
      "proposal no longer available",
    );
  return row;
}
function proposalConflict(error: unknown): never {
  if (error instanceof ProposalStorageError)
    throw new RuntimeNetworkError(error.code, error.status, error.code);
  throw error;
}

/** Managed callers never authenticate as the owner. Scope every observation
 * and operation to the same owner-confirmed Search and live worker lease. */
export async function assertHostedRequestAuthority(db: Db, owner: string, search: string, satisfyId: string, hosted: BoundHostedDriverFence, now: Date) {
  if (!hosted.worker || hosted.databaseClock !== true)
    throw new RuntimeNetworkError("hosted_driver_scope_invalid", 409, "hosted worker binding required");
  const rows = await db.all(sql`SELECT 1 FROM hosted_exploration_consents g
    WHERE g.owner_user_id=${owner} AND g.search_id=${search} AND g.satisfy_id=${satisfyId} AND g.status='active'
      AND ${hostedBoundDriverFence({...hosted,owner,search,now:now.toISOString()})}`);
  if (!rows.length) throw new RuntimeNetworkError("hosted_driver_scope_invalid", 409, "hosted worker scope expired");
}

export async function hostedProposalStatus(db: Db, satisfyId: string, owner: string, search: string, hosted: BoundHostedDriverFence, now: Date) {
  const terminal=async()=>db.all(sql`SELECT 1 WHERE ${hostedTerminalObservationFence({...hosted,owner,search,satisfyId,now:new Date().toISOString()})}`);
  if ((await terminal()).length) {
    const view=await satisfyView(db,satisfyId,owner,now,{readOnly:true});
    if (!(await terminal()).length) throw new RuntimeNetworkError("hosted_driver_scope_invalid",409,"hosted worker scope expired");
    return view;
  }
  await assertHostedRequestAuthority(db,owner,search,satisfyId,hosted,now);
  const view=await satisfyView(db,satisfyId,owner,now);
  if (view.status === "running") await assertHostedRequestAuthority(db,owner,search,satisfyId,hosted,new Date());
  else if (!(await terminal()).length) throw new RuntimeNetworkError("hosted_driver_scope_invalid",409,"hosted worker scope expired");
  return view;
}

export async function claimHostedProposal(db: Db, satisfyId: string, owner: string, search: string, input: unknown, hosted: BoundHostedDriverFence, now: Date) {
  const parsed=ProposalClaimSchema.safeParse(input);
  if (!parsed.success || parsed.data.claimant_id!==hosted.claimant)
    throw new RuntimeNetworkError("proposal_claim_invalid",400,"invalid hosted proposal claim");
  await assertHostedRequestAuthority(db,owner,search,satisfyId,hosted,now);
  const row=await availableProposal(db,satisfyId,owner,now);
  if (row.searchId!==search) throw new RuntimeNetworkError("satisfy_not_found",404,"no such request");
  try {
    return await claimHostedProposalRound(db,owner,search,satisfyId,parsed.data.revision,hosted.claimant,now,hosted);
  } catch(error) { proposalConflict(error); }
}

export async function submitHostedProposal(db: Db, satisfyId: string, owner: string, search: string, input: unknown, hosted: BoundHostedDriverFence, now: Date) {
  await assertHostedRequestAuthority(db,owner,search,satisfyId,hosted,now);
  const {row}=await loadSatisfy(db,satisfyId);
  if (row.requestedByUserId!==owner || row.searchId!==search)
    throw new RuntimeNetworkError("satisfy_not_found",404,"no such request");
  try {
    const result=await completeHostedProposalRound(db,owner,search,satisfyId,input,now,hosted);
    await advance(db,satisfyId,new Date());
    return result;
  } catch(error) { proposalConflict(error); }
}
export async function claimProposal(
  db: Db,
  satisfyId: string,
  owner: string,
  input: unknown,
  now: Date,
) {
  const parsed = ProposalClaimSchema.safeParse(input);
  if (!parsed.success)
    throw new RuntimeNetworkError(
      "proposal_claim_invalid",
      400,
      "invalid proposal claim",
    );
  const row = await availableProposal(db, satisfyId, owner, now);
  try {
    return await claimProposalRound(
      db,
      owner,
      row.searchId,
      satisfyId,
      parsed.data.revision,
      parsed.data.claimant_id,
      now,
    );
  } catch (error) {
    proposalConflict(error);
  }
}
export async function submitProposal(
  db: Db,
  satisfyId: string,
  owner: string,
  input: unknown,
  now: Date,
) {
  const { row } = await loadSatisfy(db, satisfyId);
  if (row.requestedByUserId !== owner)
    throw new RuntimeNetworkError("satisfy_not_found", 404, "no such request");
  try {
    const result = await completeProposalRound(
      db,
      owner,
      row.searchId,
      satisfyId,
      input,
      now,
    );
    await advance(db, satisfyId, now);
    return result;
  } catch (error) {
    proposalConflict(error);
  }
}
async function proposalView(
  db: Db,
  row: typeof satisfyRequests.$inferSelect,
  revision: number,
) {
  const original = JSON.parse(row.requestJson) as StoredSatisfyRequest;
  // Legacy searches do not query the new tables or grow their response bytes.
  if (!("proposal" in original.policy) || !original.policy.proposal) return {};
  const history = await rehydrateProposalHistory(
    db,
    row.requestedByUserId,
    row.searchId,
  );
  const durable = history.at(-1);
  if (!durable) return { proposal_point: null, proposal_round: null };
  const encode = (item: typeof durable) => ({
    round_seq: item.round.roundSeq,
    status: item.round.status,
    raw_output_base64: item.round.rawOutputBase64,
    raw_output_digest: item.round.rawOutputDigest,
    provenance: item.round.provenanceJson
      ? JSON.parse(item.round.provenanceJson)
      : null,
    outcomes: item.outcomes,
    error_class: item.round.errorClass,
    ...(item.round.preDispatchError
      ? { pre_dispatch_error: item.round.preDispatchError }
      : {}),
    ...(item.providerCall ? { provider_call: item.providerCall } : {}),
  });
  const { round } = durable;
  return {
    proposal_point:
      row.status === "running" && ["open", "claimed"].includes(round.status)
        ? {
            round_seq: round.roundSeq,
            revision,
            expires_at: round.expiresAt,
            claimed: round.status === "claimed",
          }
        : null,
    proposal_round: encode(durable),
    ...(history.length > 1
      ? { proposal_history: history.slice(0, -1).map(encode) }
      : {}),
  };
}

/** Resolve only Rust-revalidated requirements for this currently fenced assignment. */
export async function variablesForAttempt(
  db: Db,
  valuesDb: D1Database,
  master: string,
  runtimeId: string,
  attemptId: string,
  fence: number,
  requested: unknown,
  now = new Date(),
) {
  const context = await activeRetainedAssignment(
    db,
    runtimeId,
    attemptId,
    fence,
    now,
  );
  const { owner, request, attempt } = context;
  const functional = await db
    .select()
    .from(formationFunctionalRuns)
    .where(
      and(
        eq(formationFunctionalRuns.ownerUserId, owner),
        eq(formationFunctionalRuns.searchId, request.search_id),
      ),
    )
    .get();
  let application: string,
    authoritative: z.infer<typeof VariableRequirementSchema>[];
  if (functional && "input" in request) {
    application = functional.applicationRef;
    authoritative = z
      .array(VariableRequirementSchema)
      .max(32)
      .parse(JSON.parse(functional.variableRequirementsJson));
  } else {
    if (
      !("initial_source" in request) ||
      !request.initial_source ||
      !("exploration" in request.policy) ||
      !request.policy.exploration
    )
      throw new RuntimeNetworkError(
        "exploration_binding_required",
        409,
        "only a scoped Formation may redeem variables",
      );
    application = request.initial_source.closure_ref;
    const history = await rehydrateProposalHistory(
      db,
      owner,
      request.search_id,
    );
    const outcome = history
      .flatMap((h) => h.outcomes)
      .find(
        (o) =>
          o.status === "admitted" && o.derivation_ref === attempt.derivationRef,
      );
    if (!outcome || outcome.status !== "admitted")
      throw new RuntimeNetworkError(
        "binding_derivation_unavailable",
        409,
        "canonical D is unavailable",
      );
    authoritative = z
      .array(VariableRequirementSchema)
      .max(32)
      .parse(
        (outcome.derivation as { variable_bindings?: unknown })
          .variable_bindings ?? [],
      );
  }
  const requirements = z
    .array(VariableRequirementSchema)
    .max(32)
    .parse(requested);
  if (JSON.stringify(authoritative) !== JSON.stringify(requirements))
    throw new RuntimeNetworkError(
      "binding_requirement_mismatch",
      409,
      "requirements differ from Rust-validated D",
    );
  const search = await loadSearch(db, owner, request.search_id);
  if (!search)
    throw new RuntimeNetworkError("search_missing", 404, "search not found");
  const ticket = JSON.parse(attempt.ticketJson);
  const deadline = Math.min(
    Date.parse(search.deadlineAt),
    ticket.exploration?.deadline_ms ??
      ticket.verification_state?.deadline_ms ??
      Infinity,
  );
  try {
    const resolved = await resolveVariables(
      valuesDb,
      master,
      owner,
      request.search_id,
      application,
      attempt.derivationRef,
      requirements,
      deadline,
      now.getTime(),
      Date.parse(search.deadlineAt),
    );
    await valuesDb
      .prepare(
        "DELETE FROM formation_variable_requests WHERE owner_user_id=? AND search_id=? AND derivation_ref=?",
      )
      .bind(owner, request.search_id, attempt.derivationRef)
      .run();
    return { status: "resolved", variables: resolved };
  } catch (error) {
    if (
      error instanceof VariableResolutionError &&
      error.code === "needs_input"
    ) {
      await valuesDb
        .prepare(
          "INSERT INTO formation_variable_requests VALUES (?,?,?,?,?) ON CONFLICT(owner_user_id,search_id,derivation_ref) DO UPDATE SET required_json=excluded.required_json,updated_at_ms=excluded.updated_at_ms",
        )
        .bind(
          owner,
          request.search_id,
          attempt.derivationRef,
          JSON.stringify(
            error.required.map((r) => ({
              ...(r as object),
              deadline_at: new Date(deadline).toISOString(),
            })),
          ),
          now.getTime(),
        )
        .run();
      return {
        status: "needs_input",
        required: error.required,
        deadline_at: search.deadlineAt,
      };
    }
    throw error;
  }
}
