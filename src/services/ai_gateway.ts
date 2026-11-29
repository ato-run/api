/**
 * AI keyless gateway — per-run scoped-token metering + budget cap (P3).
 *
 * A launched app that opted into "run with Ato AI" is injected a per-run token as
 * its OpenAI bearer key + an OPENAI_BASE_URL pointing at /v1/ai-gateway. The app
 * NEVER sees a real provider key: this module issues the scoped token (storing
 * only its SHA-256 hash), authorizes each call against a per-run budget, and
 * records Ato's provider cost — flipping the grant to 'exhausted' when the cap is
 * hit so a runaway app cannot spend unbounded model cost. Exfiltrating the token
 * is worthless: it is per-run, budget-capped, and valid only against the gateway.
 *
 * Cost here is ATO'S provider cost (used for the safety cap + margin tracking),
 * NOT the user price — the user is billed per RUN-HOUR (see billing_usage.ts).
 */

import { and, eq, sql } from "drizzle-orm";

import type { Database } from "../db";
import { aiRunGrants } from "../db/schema";
import { bearerToken, sha256Hex } from "./runner_tokens";

export type AiGrantStatus = "active" | "exhausted" | "revoked";

/** Default per-run cost cap (USD millionths) when the caller supplies none: $0.50. */
export const DEFAULT_AI_RUN_BUDGET_MICROS = 500_000;

/**
 * Server price ceilings (USD millionths per 1M tokens), also enforced by
 * OpenRouter provider.max_price. They are not a market-price lookup.
 */
const DEFAULT_INPUT_MICROS_PER_MTOK = 500_000; // $0.50 / 1M input
const DEFAULT_OUTPUT_MICROS_PER_MTOK = 1_500_000; // $1.50 / 1M output

/** Exact model overrides; unknown models use the default price ceilings. */
const MODEL_RATES: Array<{
  model: string;
  inMtok: number;
  outMtok: number;
}> = [
  // Small/cheap tier (e.g. gpt-4o-mini, haiku-class) — lower Ato cost.
  { model: "openai/gpt-4o-mini", inMtok: 150_000, outMtok: 600_000 },
  { model: "anthropic/claude-3-5-haiku", inMtok: 800_000, outMtok: 4_000_000 },
];

/**
 * Ato's estimated provider cost (USD millionths) for a call. Ceil so the running
 * total never UNDER-counts against the budget cap (fail-safe). `model` is the
 * requested model id; unknown models use the conservative defaults.
 */
export function estimateCostMicros(
  model: string | undefined,
  promptTokens: number,
  completionTokens: number,
): number {
  const m = (model ?? "").toLowerCase();
  const rate = MODEL_RATES.find((r) => m === r.model);
  const inRate = rate?.inMtok ?? DEFAULT_INPUT_MICROS_PER_MTOK;
  const outRate = rate?.outMtok ?? DEFAULT_OUTPUT_MICROS_PER_MTOK;
  const p = Math.max(0, Math.floor(promptTokens || 0));
  const c = Math.max(0, Math.floor(completionTokens || 0));
  return Math.ceil((p * inRate + c * outRate) / 1_000_000);
}

function base64url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export interface AiRunGrant {
  id: string;
  runId: string;
  userId: string;
  budgetCostMicros: number;
  spentCostMicros: number;
  status: AiGrantStatus;
  expiresAt: string | null;
}

/**
 * Issue a per-run AI grant: mints a random token, stores ONLY its SHA-256 hash,
 * returns the raw token exactly once (the caller injects it into the run and
 * never persists it). Fail-closed budget: a non-positive budget is clamped to 0
 * (every call then refused).
 */
export async function issueAiRunGrant(
  db: Database,
  input: {
    runId: string;
    userId: string;
    budgetCostMicros?: number;
    expiresAt?: string | null;
    authority?: { leaseId: string; runnerId: string };
  },
): Promise<{ token: string; grantId: string }> {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const token = base64url(bytes);
  const grantId = await aiRunGrantId(input.runId);
  const budget = Math.max(
    0,
    Math.floor(input.budgetCostMicros ?? DEFAULT_AI_RUN_BUDGET_MICROS),
  );
  // Recheck the live authority IN the write so a stop that raced the route's
  // earlier reads cannot mint a fresh grant after revocation ran.
  const authority = input.authority
    ? sql`EXISTS (
    SELECT 1 FROM runs r JOIN runner_leases l ON l.run_id = r.id
    WHERE r.id = ${input.runId} AND r.user_id = ${input.userId}
      AND r.status IN ('queued','resolving','building','provisioning','starting','ready','running')
      AND NOT EXISTS (SELECT 1 FROM ai_run_grants mg WHERE mg.run_id=r.id AND substr(mg.id,1,4)='mbg_')
      AND l.id = ${input.authority.leaseId} AND l.runner_id = ${input.authority.runnerId}
      AND l.status IN ('claimed','preparing','running','ready') AND l.stop_requested_at IS NULL
      AND (l.expires_at IS NULL OR julianday(l.expires_at) > julianday('now'))
  )`
    : sql`1`;
  await db
    .insert(aiRunGrants)
    .values({
      id: grantId,
      runId: input.runId,
      userId: input.userId,
      tokenHash: await sha256Hex(token),
      budgetCostMicros: budget,
      // Legacy grants were independent budgets. Consume their full potential
      // exposure on cutover; do not resurrect that Run with a fresh budget.
      spentCostMicros: sql`(SELECT coalesce(sum(max(spent_cost_micros, budget_cost_micros)), 0) FROM ai_run_grants WHERE run_id = ${input.runId})`,
      status: sql`CASE WHEN ${authority} THEN 'active' ELSE 'revoked' END`,
      expiresAt: input.expiresAt ?? null,
    })
    .onConflictDoUpdate({
      target: aiRunGrants.id,
      set: { tokenHash: await sha256Hex(token) },
      setWhere: and(
        authority,
        eq(aiRunGrants.userId, input.userId),
        eq(aiRunGrants.status, "active"),
        sql`${aiRunGrants.spentCostMicros} < ${aiRunGrants.budgetCostMicros}`,
        sql`(${aiRunGrants.expiresAt} IS NULL OR julianday(${aiRunGrants.expiresAt}) > julianday('now'))`,
      ),
    })
    .returning({ id: aiRunGrants.id, status: aiRunGrants.status })
    .then((rows) => {
      if (!rows.length || rows[0].status === "revoked")
        throw new Error("ai_run_grant_unavailable");
    });
  return { token, grantId };
}

/**
 * Resolve + authorize a presented gateway token. Returns the grant ONLY when it
 * is active, unexpired, and has budget left; otherwise null (fail-closed). The
 * lookup is by token hash (unique index) — a constant-time compare is unnecessary
 * since we never branch on a partial match, only on an exact indexed hit.
 */
export async function authorizeAiCall(
  db: Database,
  token: string | null,
  now: Date,
): Promise<AiRunGrant | null> {
  if (!token) return null;
  const hash = await sha256Hex(token);
  const rows = await db
    .select({
      id: aiRunGrants.id,
      runId: aiRunGrants.runId,
      userId: aiRunGrants.userId,
      budgetCostMicros: aiRunGrants.budgetCostMicros,
      spentCostMicros: aiRunGrants.spentCostMicros,
      status: aiRunGrants.status,
      expiresAt: aiRunGrants.expiresAt,
    })
    .from(aiRunGrants)
    .where(eq(aiRunGrants.tokenHash, hash))
    .limit(1);
  const g = rows[0];
  if (!g || g.id !== (await aiRunGrantId(g.runId))) return null;
  if (g.status !== "active") return null;
  if (g.expiresAt && !(new Date(g.expiresAt).getTime() > now.getTime()))
    return null;
  if (g.spentCostMicros >= g.budgetCostMicros) return null;
  return {
    id: g.id,
    runId: g.runId,
    userId: g.userId,
    budgetCostMicros: g.budgetCostMicros,
    spentCostMicros: g.spentCostMicros,
    status: g.status as AiGrantStatus,
    expiresAt: g.expiresAt,
  };
}

/**
 * Record a call's spend against the grant (atomic increment) and flip the grant
 * to 'exhausted' when cumulative spend reaches the budget — so the NEXT call is
 * refused. Re-entrant-safe on the counters (SQL increments, not read-modify-write
 * in JS). Returns whether the grant is now exhausted.
 */
export async function recordAiSpend(
  db: Database,
  input: {
    grantId: string;
    promptTokens: number;
    completionTokens: number;
    costMicros: number;
    reservedCostMicros?: number;
  },
): Promise<{ exhausted: boolean }> {
  const cost = Math.max(0, Math.floor(input.costMicros));
  const delta = cost - (input.reservedCostMicros ?? 0);
  const p = Math.max(0, Math.floor(input.promptTokens || 0));
  const c = Math.max(0, Math.floor(input.completionTokens || 0));
  await db
    .update(aiRunGrants)
    .set({
      spentCostMicros: sql`${aiRunGrants.spentCostMicros} + ${delta}`,
      spentPromptTokens: sql`${aiRunGrants.spentPromptTokens} + ${p}`,
      spentCompletionTokens: sql`${aiRunGrants.spentCompletionTokens} + ${c}`,
      callCount: sql`${aiRunGrants.callCount} + ${input.reservedCostMicros === undefined ? 1 : 0}`,
      // Flip to 'exhausted' in the SAME statement when the new total reaches the
      // cap, so the next authorizeAiCall fails closed without a second round-trip.
      status: sql`CASE WHEN ${aiRunGrants.status} = 'revoked' THEN 'revoked' WHEN ${aiRunGrants.spentCostMicros} + ${delta} >= ${aiRunGrants.budgetCostMicros} THEN 'exhausted' ELSE 'active' END`,
      updatedAt: sql`(datetime('now'))`,
    })
    .where(eq(aiRunGrants.id, input.grantId));
  const rows = await db
    .select({
      spent: aiRunGrants.spentCostMicros,
      budget: aiRunGrants.budgetCostMicros,
    })
    .from(aiRunGrants)
    .where(eq(aiRunGrants.id, input.grantId))
    .limit(1);
  const g = rows[0];
  return { exhausted: !!g && g.spent >= g.budget };
}

/** Revoke a run's grant (e.g. when the run stops) — idempotent. */
export async function revokeAiRunGrants(
  db: Database,
  runId: string,
): Promise<void> {
  await db
    .update(aiRunGrants)
    .set({ status: "revoked", updatedAt: sql`(datetime('now'))` })
    .where(eq(aiRunGrants.runId, runId));
}

/** The gateway bearer token from an Authorization header (OpenAI clients). */
export function extractGatewayToken(
  authHeader: string | undefined,
): string | null {
  return bearerToken(authHeader) || null;
}

/** The primary key enforces one lifetime ledger per Run without a migration. */
async function aiRunGrantId(runId: string): Promise<string> {
  return `airun_${await sha256Hex(runId)}`;
}

/** Atomically debit the worst-case cost BEFORE any external work. A crash,
 * timeout, malformed usage or uncertain upstream result retains the debit. */
export async function reserveAiCall(
  db: Database,
  token: string,
  maximumCostMicros: number,
) {
  if (!Number.isSafeInteger(maximumCostMicros) || maximumCostMicros <= 0)
    return null;
  const grant = await authorizeAiCall(db, token, new Date());
  if (!grant) return null;
  const rows = await db
    .update(aiRunGrants)
    .set({
      spentCostMicros: sql`${aiRunGrants.spentCostMicros} + ${maximumCostMicros}`,
      callCount: sql`${aiRunGrants.callCount} + 1`,
      updatedAt: sql`(datetime('now'))`,
    })
    .where(
      and(
        eq(aiRunGrants.id, grant.id),
        eq(aiRunGrants.tokenHash, await sha256Hex(token)),
        eq(aiRunGrants.status, "active"),
        sql`${aiRunGrants.spentCostMicros} + ${maximumCostMicros} <= ${aiRunGrants.budgetCostMicros}`,
        sql`(${aiRunGrants.expiresAt} IS NULL OR julianday(${aiRunGrants.expiresAt}) > julianday('now'))`,
      ),
    )
    .returning({ id: aiRunGrants.id });
  if (!rows.length) return null;
  let settled = false;
  return {
    maximumCostMicros,
    async settle(
      promptTokens: number,
      completionTokens: number,
      costMicros: number,
    ) {
      if (settled) return;
      settled = true;
      if (
        ![promptTokens, completionTokens, costMicros].every(
          Number.isSafeInteger,
        ) ||
        promptTokens < 0 ||
        completionTokens < 0 ||
        costMicros < 0 ||
        costMicros > maximumCostMicros
      )
        return;
      await recordAiSpend(db, {
        grantId: grant.id,
        promptTokens,
        completionTokens,
        costMicros,
        reservedCostMicros: maximumCostMicros,
      });
    },
  };
}

/** Price ceilings are sent to OpenRouter as well as used for reservations. */
export function aiProviderPriceCeiling(model: string) {
  const rate = MODEL_RATES.find((r) => r.model === model.toLowerCase());
  return {
    prompt: (rate?.inMtok ?? DEFAULT_INPUT_MICROS_PER_MTOK) / 1_000_000,
    completion: (rate?.outMtok ?? DEFAULT_OUTPUT_MICROS_PER_MTOK) / 1_000_000,
    request: 0,
    image: 0,
  };
}
