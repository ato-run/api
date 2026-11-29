/** Durable transport/transactions only. Rust compiles every provider response,
 * including on restart. A persisted candidate/ref is never self-authenticating.
 * No provider transport or credentials belong in this module.
 */
import { and, asc, desc, eq, lt, sql } from "drizzle-orm";
import type { Database } from "../../db";
import {
  runtimeNetworkSearches,
  satisfyRequests,
  satisfyProposalRounds as rounds,
  satisfyProposalCandidates as candidates,
  satisfyProposalProviderCalls as providerCalls,
} from "../../db/schema";
import { runSearchAuthority, type ProposalOutcome } from "./receipt_authority";
import { hostedDriverFence, hostedEffectTime, type HostedDriverFence } from "./hosted_driver_lease";
import {
  ProposalSubmissionSchema,
  ProposalProviderCallSchema,
  type SourceSatisfyRequest,
} from "./protocol";

const MAX_RAW_BYTES = 16 * 1024;
function hostedConsentRequest(hosted: HostedDriverFence | undefined, owner: string, search: string, satisfyId: string) {
  return hosted?.worker ? sql`EXISTS (SELECT 1 FROM hosted_exploration_consents g
    WHERE g.owner_user_id=${owner} AND g.search_id=${search} AND g.satisfy_id=${satisfyId} AND g.status='active')` : sql`1`;
}
export class ProposalStorageError extends Error {
  constructor(
    readonly code: string,
    readonly status: 400 | 409 = 409,
  ) {
    super(code);
  }
}
const whereRound = (owner: string, search: string, seq: number) =>
  and(
    eq(rounds.ownerUserId, owner),
    eq(rounds.searchId, search),
    eq(rounds.roundSeq, seq),
  );
export async function loadProposalRound(
  db: Database,
  owner: string,
  search: string,
  seq?: number,
) {
  return db
    .select()
    .from(rounds)
    .where(
      and(
        eq(rounds.ownerUserId, owner),
        eq(rounds.searchId, search),
        ...(seq === undefined ? [] : [eq(rounds.roundSeq, seq)]),
      ),
    )
    .orderBy(desc(rounds.roundSeq))
    .get();
}
async function digest(bytes: Uint8Array) {
  return `sha256:${[...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}
function decodeRaw(base64: string) {
  let raw: string;
  try {
    raw = atob(base64);
  } catch {
    throw new ProposalStorageError("proposal_raw_invalid", 400);
  }
  if (raw.length > MAX_RAW_BYTES || btoa(raw) !== base64)
    throw new ProposalStorageError("proposal_raw_bounds", 400);
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}
async function compilationContext(
  db: Database,
  owner: string,
  search: string,
  seq: number,
) {
  const frozen = await db
    .select()
    .from(runtimeNetworkSearches)
    .where(
      and(
        eq(runtimeNetworkSearches.ownerUserId, owner),
        eq(runtimeNetworkSearches.searchId, search),
      ),
    )
    .get();
  const original = await db
    .select()
    .from(satisfyRequests)
    .where(
      and(
        eq(satisfyRequests.requestedByUserId, owner),
        eq(satisfyRequests.searchId, search),
      ),
    )
    .orderBy(asc(satisfyRequests.createdAt), asc(satisfyRequests.id))
    .get();
  if (!frozen?.frozenJson || !original)
    throw new Error("proposal_context_unavailable");
  const request = JSON.parse(original.requestJson) as SourceSatisfyRequest;
  const canonical = JSON.parse(frozen.frozenJson);
  let inspectionRemaining: number | undefined;
  if (canonical.policy.exploration) {
    const previous = await db
      .select({ outcome: candidates.outcomeJson })
      .from(candidates)
      .where(
        and(
          eq(candidates.ownerUserId, owner),
          eq(candidates.searchId, search),
          lt(candidates.roundSeq, seq),
        ),
      );
    // Rows are append-only Rust verdict caches. Rehydration separately checks
    // every raw batch. Exclude the current/future round so restart recompiles
    // with exactly its original budget, independent of later inspections.
    const used = previous.reduce((sum, row) => {
      const outcome = JSON.parse(row.outcome) as ProposalOutcome;
      return (
        sum +
        (outcome.status === "rejected"
          ? (outcome.inspection_refs?.length ?? 0)
          : 0)
      );
    }, 0);
    inspectionRemaining = canonical.policy.exploration.max_inspections - used;
    if (!Number.isSafeInteger(inspectionRemaining) || inspectionRemaining < 0)
      throw new Error("inspection_budget_persisted_mismatch");
  }
  // Never substitute augmented generated candidates or requester-supplied bases.
  return {
    frozen: canonical,
    ...(inspectionRemaining === undefined
      ? {}
      : { inspection_remaining: inspectionRemaining }),
    base_recipes: Object.fromEntries(
      request.authorized_derivations.map((d) => [
        d.derivation_ref,
        d.capsule_toml,
      ]),
    ),
  };
}
function compile(
  context: Awaited<ReturnType<typeof compilationContext>>,
  raw: Uint8Array,
): { outcomes: ProposalOutcome[]; declineReasons: string[] } | null {
  let batch: string;
  try {
    batch = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      raw,
    );
  } catch {
    return null;
  }
  const result = runSearchAuthority({
    operation: "compile_proposals",
    ...context,
    batch_json: batch,
  });
  if (result.status === "proposals_validated") return {
    outcomes: result.outcomes,
    declineReasons: result.decline_reasons ?? [],
  };
  if (
    result.status === "rejected" &&
    result.code !== "search_authority_unavailable"
  )
    return null;
  throw new Error("proposal_authority_unavailable");
}

/** A completion can land between the two SELECTs. Retry that read instead of
 * mistaking an honest concurrent completion for corrupted persisted data. */
async function stableProposalRows(
  db: Database,
  owner: string,
  search: string,
  seq?: number,
) {
  for (let retry = 0; retry < 4; retry++) {
    const round = await loadProposalRound(db, owner, search, seq);
    if (!round) return null;
    const rows = await db
      .select()
      .from(candidates)
      .where(
        and(
          eq(candidates.ownerUserId, owner),
          eq(candidates.searchId, search),
          eq(candidates.roundSeq, round.roundSeq),
        ),
      )
      .orderBy(asc(candidates.ordinal));
    const call = await db
      .select()
      .from(providerCalls)
      .where(
        and(
          eq(providerCalls.ownerUserId, owner),
          eq(providerCalls.searchId, search),
          eq(providerCalls.roundSeq, round.roundSeq),
        ),
      )
      .get();
    const after = await loadProposalRound(db, owner, search, round.roundSeq);
    if (JSON.stringify(round) === JSON.stringify(after))
      return { round, rows, call };
  }
  throw new ProposalStorageError("proposal_snapshot_busy");
}

/** Recompile the EXACT durable raw batch; ordinal is its exact representation
 * for each rejected/unsupported member too. Compare every cached result column.
 */
export async function rehydrateProposal(
  db: Database,
  owner: string,
  search: string,
  seq?: number,
) {
  const stable = await stableProposalRows(db, owner, search, seq);
  if (!stable) return null;
  const { round, rows, call } = stable;
  if (round.preDispatchError !== null && (
    round.preDispatchError !== "call_budget_exhausted"
    || round.status !== "provider_error"
    || round.errorClass !== "provider_error"
    || round.rawOutputBase64 !== null || round.providerCallJson !== null
    || round.provenanceJson !== null || rows.length !== 0 || !!call
  )) throw new Error("proposal_persisted_mismatch");
  let providerCall = null;
  if (round.providerCallJson !== null) {
    const parsed = ProposalProviderCallSchema.safeParse(
      JSON.parse(round.providerCallJson),
    );
    if (
      !parsed.success ||
      !call ||
      call.callJson !== round.providerCallJson ||
      call.completedAt !== round.completedAt ||
      round.claimedAt === null
    )
      throw new Error("proposal_persisted_mismatch");
    providerCall = parsed.data;
    if (
      providerCall.status === "success"
        ? round.rawOutputBase64 === null ||
          JSON.stringify(providerCall.provenance) !== round.provenanceJson
        : round.rawOutputBase64 !== null ||
          round.provenanceJson !== null ||
          round.status !== providerCall.status ||
          round.errorClass !== providerCall.status
    )
      throw new Error("proposal_persisted_mismatch");
  } else if (
    call ||
    (round.provenanceJson && JSON.parse(round.provenanceJson).kind === "llm")
  ) {
    throw new Error("proposal_persisted_mismatch");
  }
  let outcomes: ProposalOutcome[] = [];
  let declineReasons: string[] = [];
  if (round.rawOutputBase64 !== null) {
    const raw = decodeRaw(round.rawOutputBase64);
    if (
      raw.length !== round.rawOutputBytes ||
      (await digest(raw)) !== round.rawOutputDigest
    )
      throw new Error("proposal_persisted_mismatch");
    const provenance = JSON.parse(round.provenanceJson!);
    // This also rejects unknown stored header/credential fields.
    if (
      !ProposalSubmissionSchema.safeParse({
        revision: 0,
        fence: round.fence,
        raw_output_base64: round.rawOutputBase64,
        provenance,
      }).success
    )
      throw new Error("proposal_persisted_mismatch");
    const compiled = compile(
      await compilationContext(db, owner, search, round.roundSeq),
      raw,
    );
    if (round.status === "completed") {
      if (!compiled || JSON.stringify(compiled.outcomes) !== round.validatorJson)
        throw new Error("proposal_persisted_mismatch");
      outcomes = compiled.outcomes;
      declineReasons = compiled.declineReasons;
    } else if (
      round.status !== "provider_error" ||
      round.errorClass !== "invalid_output" ||
      compiled !== null
    )
      throw new Error("proposal_persisted_mismatch");
  } else if (round.status === "completed")
    throw new Error("proposal_persisted_mismatch");
  if (rows.length !== outcomes.length)
    throw new Error("proposal_persisted_mismatch");
  for (const [ordinal, outcome] of outcomes.entries()) {
    const row = rows[ordinal];
    if (
      row.ordinal !== ordinal ||
      JSON.stringify(JSON.parse(row.outcomeJson)) !== JSON.stringify(outcome) ||
      row.outcome !== outcome.status ||
      row.createdAt !== round.completedAt ||
      row.proposalId !==
        (outcome.status === "admitted" ? outcome.proposal_id : null) ||
      row.derivationRef !==
        (outcome.status === "admitted" ? outcome.derivation_ref : null) ||
      row.capsuleToml !==
        (outcome.status === "admitted" ? outcome.capsule_toml : null) ||
      row.rejectionCode !==
        (outcome.status === "rejected" ? outcome.code : null)
    )
      throw new Error("proposal_persisted_mismatch");
  }
  return { round, outcomes, providerCall, declineReasons };
}
/** Revalidate every durable round, not just the latest cached candidate. */
export async function rehydrateProposalHistory(
  db: Database,
  owner: string,
  search: string,
) {
  const list = await db
    .select({ seq: rounds.roundSeq })
    .from(rounds)
    .where(and(eq(rounds.ownerUserId, owner), eq(rounds.searchId, search)))
    .orderBy(asc(rounds.roundSeq));
  const result: NonNullable<Awaited<ReturnType<typeof rehydrateProposal>>>[] =
    [];
  for (const [index, item] of list.entries()) {
    if (item.seq !== index + 1) throw new Error("proposal_round_order");
    const round = await rehydrateProposal(db, owner, search, item.seq);
    if (!round) throw new ProposalStorageError("proposal_snapshot_busy");
    result.push(round);
  }
  return result;
}
function conflict(error: unknown): never {
  if (
    /proposal_(stale|candidate_refused|write_once)/.test(
      String(error) + String((error as Error)?.cause),
    )
  )
    throw new ProposalStorageError("proposal_stale");
  throw error;
}
export async function openProposalRound(
  db: Database,
  owner: string,
  search: string,
  satisfyId: string,
  revision: number,
  openedAt: string,
  expiresAt: string,
) {
  const previous = await loadProposalRound(db, owner, search);
  const seq = (previous?.roundSeq ?? 0) + 1;
  const inserted = await db
    .insert(rounds)
    .values({
      ownerUserId: owner,
      searchId: search,
      roundSeq: seq,
      satisfyId,
      searchRevision: revision,
      status: "open",
      openedAt,
      expiresAt,
    })
    .onConflictDoNothing()
    .returning();
  if (!inserted.length && !(await loadProposalRound(db, owner, search, seq))) {
    const current = await db
      .select()
      .from(runtimeNetworkSearches)
      .where(
        and(
          eq(runtimeNetworkSearches.ownerUserId, owner),
          eq(runtimeNetworkSearches.searchId, search),
        ),
      )
      .get();
    if (current?.revision === revision)
      throw new Error("proposal_open_refused");
  }
}
async function claimProposalRoundInternal(
  db: Database,
  owner: string,
  search: string,
  satisfyId: string,
  revision: number,
  claimantId: string,
  now: Date,
  hosted?: HostedDriverFence,
) {
  if (hosted && hosted.claimant !== claimantId) throw new ProposalStorageError("proposal_closed");
  const round = await loadProposalRound(db, owner, search);
  if (!round) throw new ProposalStorageError("proposal_closed");
  // A stable claimant is the claim operation identity. Recover a lost response
  // only for that owner/round/claimant; never issue another fence or revision.
  if (round.status === "claimed" && round.satisfyId === satisfyId
      && round.claimantId === claimantId && now.toISOString() < round.expiresAt
      && (revision === round.claimRevision || revision === round.claimRevision! + 1)) {
    // Recovery is a read, but a stale hosted holder must not receive a fence
    // that it might mistake for permission to start a new provider call.
    if (hosted && !(await db.all(sql`SELECT 1 FROM satisfy_proposal_rounds p WHERE p.owner_user_id=${owner} AND p.search_id=${search}
      AND p.satisfy_id=${satisfyId} AND p.round_seq=${round.roundSeq} AND p.status='claimed' AND p.fence=${round.fence}
      AND p.expires_at>${hostedEffectTime(hosted,now.toISOString())}
      AND ${hostedConsentRequest(hosted,owner,search,satisfyId)}
      AND ${hostedDriverFence({ ...hosted, owner, search, now: now.toISOString() })}`)).length)
      throw new ProposalStorageError("proposal_closed");
    return { revision: round.claimRevision! + 1, round_seq: round.roundSeq, fence: round.fence };
  }
  const fence = crypto.randomUUID();
  try {
    const result = await db
      .update(rounds)
      .set({
        status: "claimed",
        claimedAt: now.toISOString(),
        claimRevision: revision,
        claimantId,
        fence,
      })
      .where(
        and(
          whereRound(owner, search, round.roundSeq),
          eq(rounds.satisfyId, satisfyId),
          eq(rounds.status, "open"),
          hosted ? hostedDriverFence({ ...hosted, owner, search, now: now.toISOString() }) : undefined,
          hosted ? hostedConsentRequest(hosted,owner,search,satisfyId) : undefined,
          hosted ? sql`${rounds.expiresAt}>${hostedEffectTime(hosted,now.toISOString())}` : undefined,
        ),
      )
      .returning();
    if (!result.length) throw new ProposalStorageError("proposal_closed");
  } catch (error) {
    conflict(error);
  }
  // Owner-authenticated idempotent claim recovery is separate from public GET.
  return { revision: revision + 1, round_seq: round.roundSeq, fence };
}

/** Existing owner/CLI contract; no hosted identity is inferred. */
export function claimProposalRound(db: Database, owner: string, search: string, satisfyId: string, revision: number, claimantId: string, now: Date) {
  return claimProposalRoundInternal(db, owner, search, satisfyId, revision, claimantId, now);
}

/** Internal hosted call: the driver fence is mandatory at the write. */
export function claimHostedProposalRound(db: Database, owner: string, search: string, satisfyId: string, revision: number, claimantId: string, now: Date, hosted: HostedDriverFence) {
  return claimProposalRoundInternal(db, owner, search, satisfyId, revision, claimantId, now, hosted);
}

async function completeProposalRoundInternal(
  db: Database,
  owner: string,
  search: string,
  satisfyId: string,
  submission: unknown,
  now: Date,
  hosted?: HostedDriverFence,
) {
  const parsed = ProposalSubmissionSchema.safeParse(submission);
  if (!parsed.success)
    throw new ProposalStorageError("proposal_submission_invalid", 400);
  const input = parsed.data;
  const completed = await db.select().from(rounds).where(and(
    eq(rounds.ownerUserId, owner), eq(rounds.searchId, search),
    eq(rounds.satisfyId, satisfyId), eq(rounds.fence, input.fence),
  )).get();
  if (completed?.completedAt) {
    const same = completed.completionRevision === input.revision
      && completed.preDispatchError === ("pre_dispatch_error" in input ? input.pre_dispatch_error : null)
      && ("raw_output_base64" in input
        ? completed.rawOutputBase64 === input.raw_output_base64
          && completed.provenanceJson === JSON.stringify(input.provenance)
        : completed.status === input.outcome && completed.rawOutputBase64 === null)
      && (!("error_class" in input) || (completed.providerCallJson !== null
        && JSON.parse(completed.providerCallJson).error_class === input.error_class));
    if (!same) throw new ProposalStorageError("proposal_stale");
    return { outcome: completed.status, revision: input.revision + 1 };
  }
  const round = await loadProposalRound(db, owner, search);
  if (
    !round ||
    round.status !== "claimed" ||
    round.satisfyId !== satisfyId ||
    round.fence !== input.fence ||
    round.claimRevision! + 1 !== input.revision ||
    now.toISOString() >= round.expiresAt
  )
    throw new ProposalStorageError("proposal_stale");
  const values: Partial<typeof rounds.$inferInsert> = {
    status: "outcome" in input ? input.outcome : "completed",
    completedAt: now.toISOString(),
    completionRevision: input.revision,
    errorClass: "outcome" in input ? input.outcome : null,
    preDispatchError: "pre_dispatch_error" in input ? input.pre_dispatch_error : null,
  };
  if ("raw_output_base64" in input) {
    const raw = decodeRaw(input.raw_output_base64);
    const outcomes = compile(
      await compilationContext(db, owner, search, round.roundSeq),
      raw,
    );
    Object.assign(values, {
      rawOutputBase64: input.raw_output_base64,
      rawOutputBytes: raw.length,
      rawOutputDigest: await digest(raw),
      provenanceJson: JSON.stringify(input.provenance),
      validatorJson: outcomes === null ? null : JSON.stringify(outcomes.outcomes),
    });
    if (outcomes === null) {
      values.status = "provider_error";
      values.errorClass = "invalid_output";
    }
  }
  if ("provenance" in input && "kind" in input.provenance) {
    values.providerCallJson = JSON.stringify(
      ProposalProviderCallSchema.parse({
        provenance: input.provenance,
        // Transport success and validator acceptance are separate facts.
        status: "outcome" in input ? input.outcome : "success",
        error_class: "error_class" in input ? input.error_class : null,
      }),
    );
  }
  try {
    const result = await db
      .update(rounds)
      .set(values)
      .where(
        and(
          whereRound(owner, search, round.roundSeq),
          eq(rounds.status, "claimed"),
          eq(rounds.fence, input.fence),
          hosted ? hostedDriverFence({ ...hosted, owner, search, now: now.toISOString() }) : undefined,
          hosted ? hostedConsentRequest(hosted,owner,search,satisfyId) : undefined,
          hosted ? sql`${rounds.expiresAt}>${hostedEffectTime(hosted,now.toISOString())}` : undefined,
        ),
      )
      .returning();
    if (!result.length) throw new ProposalStorageError("proposal_closed");
  } catch (error) {
    conflict(error);
  }
  return { outcome: values.status, revision: input.revision + 1 };
}

export function completeProposalRound(db: Database, owner: string, search: string, satisfyId: string, submission: unknown, now: Date) {
  return completeProposalRoundInternal(db, owner, search, satisfyId, submission, now);
}

/** An exact already-committed completion can still be read after lease loss. */
export function completeHostedProposalRound(db: Database, owner: string, search: string, satisfyId: string, submission: unknown, now: Date, hosted: HostedDriverFence) {
  return completeProposalRoundInternal(db, owner, search, satisfyId, submission, now, hosted);
}
export async function expireProposalRound(
  db: Database,
  owner: string,
  search: string,
  revision: number,
  now: Date,
) {
  const round = await loadProposalRound(db, owner, search);
  if (
    !round ||
    !["open", "claimed"].includes(round.status) ||
    now.toISOString() < round.expiresAt
  )
    return;
  try {
    await db
      .update(rounds)
      .set({
        status: "timeout",
        errorClass: "timeout",
        completedAt: now.toISOString(),
        completionRevision: revision,
      })
      .where(
        and(
          whereRound(owner, search, round.roundSeq),
          eq(rounds.status, round.status),
        ),
      )
      .run();
  } catch (error) {
    conflict(error);
  }
}
