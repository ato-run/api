/** Read-model assembly only. Rust owns deterministic candidate/termination decisions.
 * Existing D1 rows, UNKNOWN resolutions and budget triggers remain authoritative.
 */
import { and, asc, eq, isNull } from "drizzle-orm";
import type { Database } from "../../db";
import {
  formationFunctionalRuns,
  runnerLeases,
  runtimeNetworkSearches as searches,
  satisfyRequests as requests,
  satisfyAttempts as attempts,
  satisfyDecisions as decisions,
  satisfyEvidence as evidence,
  satisfyGenerations as generations,
  verifiedRoutes as routes,
  formationExplorationSubmissions as submissions,
} from "../../db/schema";
import { runSearchAuthority } from "./receipt_authority";
import { rehydrateProposalHistory } from "./proposal_storage";
import type { SatisfyRequest } from "./protocol";

export type Termination =
  | "submitted"
  | "rounds_exhausted"
  | "infrastructure_failure"
  | "unsupported_capability"
  | "needs_input"
  | "source_broken"
  | "deadline_exceeded"
  | "no_progress"
  | "exploration_authority_exceeded"
  | "verified"
  | "candidates_exhausted"
  | "budget_exhausted"
  | "effect_unknown"
  | "effect_policy_refused"
  | "decision_stopped"
  | "owner_stopped";
export type SearchAction =
  | { kind: "open_proposal_round"; opened_at_ms: number; expires_at_ms: number }
  | { kind: "wait_for_proposal_round"; expires_at_ms: number }
  | { kind: "expire_proposal_round" }
  | { kind: "open_generation" | "expire_generation" }
  | { kind: "wait_for_generation"; expires_at_ms?: number }
  | {
      kind: "issue_attempt" | "replay_retained";
      candidate_id: string;
      derivation_ref: string;
      runtime_id: string;
      environment_id: string;
      retained_ref?: string;
    }
  | { kind: "wait_for_runtime"; derivation_ref: string }
  | {
      kind:
        | "wait_for_attempt"
        | "wait_for_unknown_resolution"
        | "accept_pending_route";
      attempt_id: string;
    }
  | {
      kind: "open_decision";
      seq: number;
      default_id: string;
      choices: DecisionChoice[];
    }
  | { kind: "wait_for_decision"; seq: number; expires_at_ms: number }
  | { kind: "record_fallback"; seq: number; reason: "timeout" }
  | {
      kind: "run_inspection";
      inspection: InspectionKind;
      target_ref: string;
    }
  | { kind: "finish"; reason: Termination };
export type InspectionKind = "candidate_refusals" | "attempt_failures";
/** Stage 5a-b: the typed action one offered choice takes, fixed by the core. */
export type ChoiceAction =
  | { kind: "escalate_to_candidate_producer" }
  | {
      kind: "attempt";
      candidate_id: string;
      derivation_ref: string;
      runtime_id: string;
      environment_id: string;
    }
  | { kind: "inspect"; inspection: InspectionKind; target_ref: string }
  | { kind: "stop"; reason_class: "no_promising_action" };
export type DecisionChoice = {
  choice_id: string;
  action: ChoiceAction;
};
/** Pre-5a-b rows stored the attempt payload flat next to the choice_id. */
export function normalizeChoice(raw: unknown): DecisionChoice {
  const c = raw as DecisionChoice & Partial<ChoiceAction & { kind: string }>;
  if (c.action && typeof c.action === "object") return c as DecisionChoice;
  const legacy = raw as {
    choice_id: string;
    candidate_id: string;
    derivation_ref: string;
    runtime_id: string;
    environment_id: string;
  };
  return {
    choice_id: legacy.choice_id,
    action: {
      kind: "attempt",
      candidate_id: legacy.candidate_id,
      derivation_ref: legacy.derivation_ref,
      runtime_id: legacy.runtime_id,
      environment_id: legacy.environment_id,
    },
  };
}
export type Placement = {
  candidate_id: string;
  derivation_ref: string;
  runtime_id: string;
  environment_id: string;
  admissible: boolean;
  transfer_bytes: number;
};
export function frozenSearchJson(request: SatisfyRequest): string {
  const { mode, ...budget } = request.budget;
  const frozen = {
    contract_ref: request.contract_ref,
    base_contract_ref: request.base_contract_ref,
    base_contract: request.base_contract,
    browser_contract: request.browser_contract ?? null,
    policy: {
      mode,
      runtime_constraint: request.runtime_constraint,
      network: request.policy.network,
      allow_managed: request.policy.allow_managed,
      bindings: request.bindings,
      budget,
      ...("proposal" in request.policy && request.policy.proposal
        ? { proposal: request.policy.proposal }
        : {}),
      ...("exploration" in request.policy && request.policy.exploration
        ? { exploration: request.policy.exploration }
        : {}),
      // Stage 5a: only present when the requester froze a provider policy, so
      // a search without one keeps its frozen bytes.
      ...(request.policy.decision ? { decision: request.policy.decision } : {}),
      ...("generation" in request.policy && request.policy.generation
        ? { generation: request.policy.generation }
        : {}),
    },
    ...("initial_source" in request && request.initial_source
      ? { initial_source: request.initial_source }
      : {}),
    candidates: request.authorized_derivations.map((d) => ({
      derivation_ref: d.derivation_ref,
      effects: d.effects,
      requirements: d.requirements,
      provisions: d.provisions,
      materialization:
        "input" in request
          ? { kind: "retained", retained_ref: request.input.retained_ref }
          : {
              kind: "source",
              archive_digest: request.source.archive_digest,
              closure_ref: request.source.closure_ref,
            },
    })),
  };
  const decision = runSearchAuthority({ operation: "freeze_search", frozen });
  if (decision.status !== "frozen")
    throw new Error(
      `search_identity_invalid: ${decision.status === "rejected" ? decision.detail : decision.status}`,
    );
  return decision.canonical_json;
}
/** Backfill a legacy search from its FIRST durable request, never a new caller. */
export async function ensureSearchFrozen(
  db: Database,
  owner: string,
  id: string,
): Promise<string | null> {
  const where = and(eq(searches.ownerUserId, owner), eq(searches.searchId, id));
  const row = await db.select().from(searches).where(where).get();
  if (!row) return null;
  if (row.frozenJson) return row.frozenJson;
  const first = await db
    .select()
    .from(requests)
    .where(
      and(eq(requests.requestedByUserId, owner), eq(requests.searchId, id)),
    )
    .orderBy(asc(requests.createdAt), asc(requests.id))
    .get();
  if (!first) return null;
  const frozen = frozenSearchJson(JSON.parse(first.requestJson));
  await db
    .update(searches)
    .set({ frozenJson: frozen })
    .where(and(where, isNull(searches.frozenJson)));
  return (await db.select().from(searches).where(where).get())!.frozenJson;
}
export async function searchSnapshot(db: Database, owner: string, id: string) {
  const frozen = await ensureSearchFrozen(db, owner, id);
  if (!frozen) throw new Error("search_identity_unavailable");
  const frozenState = JSON.parse(frozen);
  // Read the immutable first request, not provider input or an augmented D list.
  // Absent/zero source bytes deliberately fail closed in the Rust authority.
  let sourceArchiveBytes: number | undefined;
  if (frozenState.policy.generation || frozenState.policy.proposal) {
    const original = await db
      .select({ requestJson: requests.requestJson })
      .from(requests)
      .where(
        and(eq(requests.requestedByUserId, owner), eq(requests.searchId, id)),
      )
      .orderBy(asc(requests.createdAt), asc(requests.id))
      .get();
    sourceArchiveBytes = original
      ? JSON.parse(original.requestJson).source?.archive_bytes
      : undefined;
  }
  for (let retry = 0; retry < 4; retry++) {
    const where = and(
      eq(searches.ownerUserId, owner),
      eq(searches.searchId, id),
    );
    const row = (await db.select().from(searches).where(where).get())!;
    const history = await db
      .select({ a: attempts })
      .from(attempts)
      .innerJoin(requests, eq(requests.id, attempts.satisfyId))
      .where(
        and(eq(requests.requestedByUserId, owner), eq(requests.searchId, id)),
      )
      .orderBy(asc(attempts.createdAt), asc(attempts.id));
    const accepted = await db
      .select({ attemptId: routes.attemptId })
      .from(routes)
      .innerJoin(requests, eq(requests.id, routes.satisfyId))
      .where(
        and(eq(requests.requestedByUserId, owner), eq(requests.searchId, id)),
      );
    const functionalAccepted = await db
      .select({ attemptId: attempts.id })
      .from(formationFunctionalRuns)
      .innerJoin(
        requests,
        and(
          eq(requests.searchId, formationFunctionalRuns.searchId),
          eq(requests.requestedByUserId, formationFunctionalRuns.ownerUserId),
        ),
      )
      .innerJoin(
        attempts,
        and(eq(attempts.satisfyId, requests.id), eq(attempts.status, "pass")),
      )
      .innerJoin(
        runnerLeases,
        and(
          eq(runnerLeases.id, formationFunctionalRuns.leaseId),
          eq(runnerLeases.status, "stopped"),
        ),
      )
      .where(
        and(
          eq(formationFunctionalRuns.ownerUserId, owner),
          eq(formationFunctionalRuns.searchId, id),
        ),
      );
    accepted.push(...functionalAccepted);
    const submitted = frozenState.policy.exploration
      ? await db
          .select()
          .from(submissions)
          .where(
            and(
              eq(submissions.ownerUserId, owner),
              eq(submissions.searchId, id),
            ),
          )
          .orderBy(asc(submissions.createdAt), asc(submissions.attemptId))
      : [];
    const points = await db
      .select()
      .from(decisions)
      .where(and(eq(decisions.ownerUserId, owner), eq(decisions.searchId, id)))
      .orderBy(asc(decisions.seq));
    const evidenceRows = await db
      .select()
      .from(evidence)
      .where(and(eq(evidence.ownerUserId, owner), eq(evidence.searchId, id)));
    const stopped = await db
      .select({ id: requests.id })
      .from(requests)
      .where(
        and(
          eq(requests.requestedByUserId, owner),
          eq(requests.searchId, id),
          eq(requests.status, "stopped"),
        ),
      )
      .get();
    const generation = await db
      .select()
      .from(generations)
      .where(
        and(eq(generations.ownerUserId, owner), eq(generations.searchId, id)),
      )
      .get();
    const proposal = frozenState.policy.proposal
      ? await rehydrateProposalHistory(db, owner, id)
      : [];
    const latestProposal = proposal.at(-1);
    if (
      (await db
        .select({ revision: searches.revision })
        .from(searches)
        .where(where)
        .get())!.revision !== row.revision
    )
      continue;
    const state = {
      exploration_submission: undefined as unknown | undefined,
      schema: "ato.formation-search-state/1",
      search_id: id,
      owner_scope: owner,
      revision: row.revision,
      frozen: frozenState,
      ...(sourceArchiveBytes !== undefined
        ? { source_archive_bytes: sourceArchiveBytes }
        : {}),
      ...(generation
        ? {
            generation: {
              opened_at_ms: Date.parse(generation.openedAt),
              expires_at_ms: Date.parse(generation.expiresAt),
              outcome: generation.outcome,
              candidate: generation.candidateJson
                ? JSON.parse(generation.candidateJson)
                : null,
            },
          }
        : {}),
      ...(latestProposal
        ? {
            proposal_round: proposalRecord(
              latestProposal,
              !!frozenState.policy.exploration,
            ),
            ...(proposal.length > 1
              ? {
                  proposal_history: proposal
                    .slice(0, -1)
                    .map((r) =>
                      proposalRecord(r, !!frozenState.policy.exploration),
                    ),
                }
              : {}),
          }
        : {}),
      deadline_ms: Date.parse(row.deadlineAt),
      budget: {
        ...(frozenState.policy.exploration
          ? {
              network_transfer_used: history
                .filter(({ a }) => a.claimedAt !== null)
                .reduce((n, { a }) => n + a.reservedNetworkBytes, 0),
              network_transfer_reserved: history
                .filter(({ a }) => a.status === "pending")
                .reduce((n, { a }) => n + a.reservedNetworkBytes, 0),
            }
          : {}),
        attempts_used: row.attemptsUsed,
        attempts_reserved: row.attemptsReserved,
        transfer_used: row.transferUsed,
        transfer_reserved: row.transferReserved,
        expanded_used: row.expandedUsed,
        expanded_reserved: row.expandedReserved,
        stored_used: row.storedUsed,
        stored_reserved: row.storedReserved,
        ...(row.decisionsUsed ? { decisions_used: row.decisionsUsed } : {}),
      },
      ...(points.length
        ? {
            decisions: points.map((d) => ({
              seq: d.seq,
              attempt_seq: d.attemptSeq,
              ...(d.proposalSeq ? { proposal_seq: d.proposalSeq } : {}),
              opened_at_ms: Date.parse(d.openedAt),
              default_id: d.defaultChoice,
              choices: (JSON.parse(d.choicesJson) as unknown[]).map(
                normalizeChoice,
              ),
              outcome: d.outcome,
              chosen_id: d.chosenChoice,
            })),
          }
        : {}),
      ...(evidenceRows.length
        ? {
            evidence: evidenceRows.map((e) => ({
              schema: "ato.formation-inspection/1",
              kind: e.kind,
              target_ref: e.targetRef,
              decision_seq: e.decisionSeq,
              result: JSON.parse(e.resultJson),
              recorded_at_ms: Date.parse(e.recordedAt),
            })),
          }
        : {}),
      owner_stopped: !!stopped,
      attempts: history.map(({ a }) => {
        const r = a.resultJson ? JSON.parse(a.resultJson) : null;
        const record = r?.attestation?.attempt_record;
        return {
          attempt_id: a.id,
          derivation_ref: a.derivationRef,
          runtime_id: a.runtimeId,
          environment_id: a.environmentId,
          status: a.status,
          claimed: a.claimedAt !== null,
          record:
            typeof record === "object" && record !== null
              ? "blocked_by_unknown"
              : (record ?? null),
          effects: r?.attestation?.effects ?? null,
          failure_code: r?.failure?.code ?? null,
          unknown_resolved: a.unknownResolvedAt !== null,
          retained_ref: r?.retained_ref ?? null,
          materialization_ref: r?.materialization_ref ?? null,
          route_accepted:
            accepted.some((v) => v.attemptId === a.id) ||
            submitted.some((s) => s.attemptId === a.id),
        };
      }),
    };
    if (submitted.length) {
      const selected = runSearchAuthority({
        operation: "select_exploration_submission",
        state,
        submissions: submitted.map((s) => JSON.parse(s.submissionJson)),
      });
      if (selected.status !== "exploration_submission_selected")
        throw new Error("exploration_submission_invalid");
      return { ...state, exploration_submission: selected.submission };
    }
    return state;
  }
  throw new Error("search_snapshot_busy");
}
export async function searchDecision(
  db: Database,
  owner: string,
  id: string,
  placements: Placement[],
  now: Date,
) {
  const state = await searchSnapshot(db, owner, id);
  const decision = runSearchAuthority({
    operation: "decide_search",
    state,
    placements,
    now_ms: now.getTime(),
  });
  if (decision.status !== "search_decision")
    throw new Error(
      `search_state_invalid: ${decision.status === "rejected" ? decision.detail : decision.status}`,
    );
  return {
    state,
    action: decision.action as SearchAction,
    canonical: decision.state_json,
    events: decision.events,
  };
}

function proposalRecord(
  proposal: Awaited<ReturnType<typeof rehydrateProposalHistory>>[number],
  exploration: boolean,
) {
  return {
    opened_at_ms: Date.parse(proposal.round.openedAt),
    expires_at_ms: Date.parse(proposal.round.expiresAt),
    outcome: ["open", "claimed"].includes(proposal.round.status)
      ? null
      : proposal.round.status,
    candidates: proposal.outcomes.flatMap((o) =>
      o.status === "admitted" ? [o.candidate] : [],
    ),
    ...(exploration
      ? {
          derivations: proposal.outcomes.flatMap((o) =>
            o.status === "admitted" ? [o.derivation] : [],
          ),
          diagnostics: [
            ...(proposal.round.preDispatchError === "call_budget_exhausted"
              ? ["reasoning_call_budget_exhausted"]
              : []),
            ...proposal.outcomes.flatMap((o) =>
              o.status === "rejected" ? [o.code] : [],
            ),
            ...proposal.declineReasons.map((reason) => `decline_${reason}`),
          ],
          inspection_requests: proposal.outcomes.flatMap((o) =>
            o.status === "rejected" ? (o.inspection_refs ?? []) : [],
          ),
        }
      : {}),
  };
}
