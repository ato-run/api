/**
 * Live continuation for an anonymous Snapshot preview (ADR-3).
 *
 * A continuation changes the deadline of the SAME live workload. It never
 * creates a replacement run, changes `runs.user_id`, or treats sign-in as a
 * principal migration. The browser-visible deadline advances only after the
 * assigned runner acknowledges the target generation.
 */

import { and, eq, exists, isNull, sql } from "drizzle-orm";

import type { createDb } from "../db";
import {
  appProxyBindings,
  runnerDevices,
  runnerLeases,
  runs,
  runSessionHorizons,
} from "../db/schema";

type Db = ReturnType<typeof createDb>;

export const SESSION_HORIZON_EXTENSION_CAPABILITY =
  "session-horizon-extension-v1";
export const SESSION_HORIZON_MAX_IDLE_GRACE_SECS = 300;
export const SESSION_HORIZON_MAX_DURATION_SECS = 86_400;

export type SessionContinuationOption = "sign_in" | "cloud_subscription";
export type SessionContinuationState =
  | "unavailable"
  | "armed"
  | "offered"
  | "external"
  | "applying"
  | "extended"
  | "expired";

export interface SessionContinuationEnvelope {
  available: boolean;
  resume_mode: "live_extend" | null;
  state: SessionContinuationState;
  options: SessionContinuationOption[];
  generation: number;
  applied_generation: number;
  expires_at: string | null;
  offer_at: string | null;
  grace_expires_at: string | null;
}

export interface SessionContinuationEnv {
  SESSION_CONTINUATION_OFFER_WARNING_SECS?: string;
  SESSION_CONTINUATION_GRACE_SECS?: string;
  GUEST_CLAIM_EXTENSION_SECS?: string;
  SESSION_CONTINUATION_SIGN_IN_EXTENSION_SECS?: string;
  SESSION_CONTINUATION_SUBSCRIPTION_EXTENSION_SECS?: string;
  SESSION_CONTINUATION_MAX_SUBSCRIPTION_GRANTS?: string;
  SESSION_CONTINUATION_MAX_DURATION_SECS?: string;
}

interface SessionContinuationConfig {
  offerWarningSecs: number;
  graceSecs: number;
  signInExtensionSecs: number;
  subscriptionExtensionSecs: number;
  maxSubscriptionGrants: number;
  maxDurationSecs: number;
}

interface ContinuationContext {
  runId: string;
  runStatus: string;
  leaseId: string;
  leaseStatus: string;
  runnerId: string;
  runnerCapabilitiesJson: string;
  stopRequestedAt: string | null;
  stoppedAt: string | null;
  generation: number;
  appliedGeneration: number;
  maxDurationSecs: number;
  appliedMaxDurationSecs: number;
  idleGraceSecs: number;
  servingStartedAt: string | null;
  claimedUserId: string | null;
  signInGrantedAt: string | null;
  subscriptionGrantCount: number;
  signInGraceBegunAt: string | null;
  signInGraceGeneration: number | null;
  signInGrantGeneration: number | null;
  subscriptionGraceBegunAt: string | null;
  subscriptionGraceGeneration: number | null;
  subscriptionGrantGeneration: number | null;
}

export class SessionContinuationError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly status: number,
  ) {
    super(message);
    this.name = "SessionContinuationError";
  }
}

function boundedInt(
  raw: string | undefined,
  fallback: number,
  minimum: number,
  maximum: number,
): number {
  if (raw == null || raw.trim() === "") return fallback;
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < minimum || parsed > maximum) {
    return fallback;
  }
  return parsed;
}

export function sessionContinuationConfig(
  env: SessionContinuationEnv,
): SessionContinuationConfig {
  return {
    offerWarningSecs: boundedInt(
      env.SESSION_CONTINUATION_OFFER_WARNING_SECS,
      60,
      10,
      900,
    ),
    graceSecs: boundedInt(
      env.SESSION_CONTINUATION_GRACE_SECS,
      300,
      30,
      SESSION_HORIZON_MAX_IDLE_GRACE_SECS,
    ),
    signInExtensionSecs: boundedInt(
      env.GUEST_CLAIM_EXTENSION_SECS ??
        env.SESSION_CONTINUATION_SIGN_IN_EXTENSION_SECS,
      3_000,
      60,
      SESSION_HORIZON_MAX_DURATION_SECS,
    ),
    subscriptionExtensionSecs: boundedInt(
      env.SESSION_CONTINUATION_SUBSCRIPTION_EXTENSION_SECS,
      3_600,
      60,
      SESSION_HORIZON_MAX_DURATION_SECS,
    ),
    maxSubscriptionGrants: boundedInt(
      env.SESSION_CONTINUATION_MAX_SUBSCRIPTION_GRANTS,
      1,
      0,
      24,
    ),
    maxDurationSecs: boundedInt(
      env.SESSION_CONTINUATION_MAX_DURATION_SECS,
      7_200,
      60,
      SESSION_HORIZON_MAX_DURATION_SECS,
    ),
  };
}

export function runnerSupportsSessionHorizonExtension(
  capabilitiesJson: string | null | undefined,
): boolean {
  if (!capabilitiesJson) return false;
  try {
    const capabilities: unknown = JSON.parse(capabilitiesJson);
    return (
      Array.isArray(capabilities) &&
      capabilities.includes(SESSION_HORIZON_EXTENSION_CAPABILITY)
    );
  } catch {
    return false;
  }
}

/**
 * Reserve the decision window after the advertised preview limit.
 *
 * The browser still displays `activeDurationSecs` (three minutes for the free
 * preview), while a capable runner receives a hard horizon one offer window
 * later. `buildEnvelope` subtracts the same window from that hard horizon, so
 * the offer appears exactly at the advertised limit and the same workload can
 * stay alive while the decision UI is visible. Unsupported runners retain the
 * original duration and never expose continuation.
 */
export function initialSessionHorizonDurationSecs(
  env: SessionContinuationEnv,
  capabilitiesJson: string | null | undefined,
  activeDurationSecs: number,
): number {
  if (
    !Number.isSafeInteger(activeDurationSecs) ||
    activeDurationSecs <= 0 ||
    activeDurationSecs > SESSION_HORIZON_MAX_DURATION_SECS ||
    !runnerSupportsSessionHorizonExtension(capabilitiesJson)
  ) {
    return activeDurationSecs;
  }

  const config = sessionContinuationConfig(env);
  const requiredDurationSecs = activeDurationSecs + config.offerWarningSecs;
  if (
    !Number.isSafeInteger(requiredDurationSecs) ||
    requiredDurationSecs > config.maxDurationSecs ||
    requiredDurationSecs > SESSION_HORIZON_MAX_DURATION_SECS
  ) {
    // Never reserve a partial decision window. The route treats an unchanged
    // duration as continuation-unavailable, preserving the ordinary preview
    // contract instead of moving the prompt earlier or shortening its hold.
    return activeDurationSecs;
  }
  return requiredDurationSecs;
}

function instant(start: string | null, durationSecs: number): string | null {
  if (!start) return null;
  const startMs = Date.parse(start);
  if (!Number.isFinite(startMs)) return null;
  return new Date(startMs + durationSecs * 1_000).toISOString();
}

function isTerminalOrStopped(context: ContinuationContext): boolean {
  return (
    context.runStatus !== "ready" ||
    context.leaseStatus !== "ready" ||
    context.stopRequestedAt != null ||
    context.stoppedAt != null
  );
}

function graceIsUnconsumed(
  graceGeneration: number | null,
  grantGeneration: number | null,
): boolean {
  return (
    graceGeneration != null &&
    (grantGeneration == null || grantGeneration < graceGeneration)
  );
}

function continuationOptions(
  context: ContinuationContext,
  config: SessionContinuationConfig,
): SessionContinuationOption[] {
  const options: SessionContinuationOption[] = [];
  // Do not send the user into OAuth/Checkout when the one-shot begin grace
  // would consume every remaining second and leave no horizon for apply.
  const remainingDurationSecs =
    absoluteCap(context, config) - context.maxDurationSecs;
  if (remainingDurationSecs <= config.graceSecs) return options;
  if (context.signInGrantedAt == null) options.push("sign_in");
  if (context.subscriptionGrantCount < config.maxSubscriptionGrants) {
    options.push("cloud_subscription");
  }
  return options;
}

function buildEnvelope(
  context: ContinuationContext,
  config: SessionContinuationConfig,
  now: Date,
): SessionContinuationEnvelope {
  const appliedExpiresAt = instant(
    context.servingStartedAt,
    context.appliedMaxDurationSecs,
  );
  const targetExpiresAt = instant(
    context.servingStartedAt,
    context.maxDurationSecs,
  );
  const targetPending = context.generation > context.appliedGeneration;
  // The applied deadline remains browser-visible until ACK, but a pending
  // target is the liveness bound shared with the runner ACK endpoint. This
  // keeps the browser polling the same run across the old applied deadline
  // without presenting the unacknowledged target as `extended`.
  const liveExpiresAt = targetPending ? targetExpiresAt : appliedExpiresAt;
  const offerAt = context.servingStartedAt
    ? instant(
        context.servingStartedAt,
        Math.max(0, context.appliedMaxDurationSecs - config.offerWarningSecs),
      )
    : null;
  const supported = runnerSupportsSessionHorizonExtension(
    context.runnerCapabilitiesJson,
  );
  const active = !isTerminalOrStopped(context);
  const expired =
    liveExpiresAt != null && now.getTime() >= Date.parse(liveExpiresAt);
  const available =
    supported && active && context.servingStartedAt != null && !expired;
  const options = available ? continuationOptions(context, config) : [];

  const signInGracePending = graceIsUnconsumed(
    context.signInGraceGeneration,
    context.signInGrantGeneration,
  );
  const subscriptionGracePending = graceIsUnconsumed(
    context.subscriptionGraceGeneration,
    context.subscriptionGrantGeneration,
  );
  const pendingGraceGeneration = signInGracePending
    ? context.signInGraceGeneration
    : subscriptionGracePending
      ? context.subscriptionGraceGeneration
      : null;
  const graceExpiresAt = targetPending
    ? targetExpiresAt
    : pendingGraceGeneration != null &&
        context.appliedGeneration >= pendingGraceGeneration
      ? appliedExpiresAt
      : null;

  let state: SessionContinuationState;
  if (expired) {
    state = "expired";
  } else if (!available) {
    state = "unavailable";
  } else if (context.generation > context.appliedGeneration) {
    state = "applying";
  } else if (pendingGraceGeneration != null) {
    state = "external";
  } else if (
    options.length > 0 &&
    offerAt != null &&
    now.getTime() >= Date.parse(offerAt)
  ) {
    state = "offered";
  } else if (context.appliedGeneration > 0) {
    state = "extended";
  } else {
    state = "armed";
  }

  return {
    available,
    resume_mode: available ? "live_extend" : null,
    state,
    options,
    generation: context.generation,
    applied_generation: context.appliedGeneration,
    expires_at: appliedExpiresAt,
    offer_at: offerAt,
    grace_expires_at: graceExpiresAt,
  };
}

async function loadByRunId(
  db: Db,
  runId: string,
): Promise<ContinuationContext | null> {
  try {
    const rows = await db
      .select({
        runId: runSessionHorizons.runId,
        runStatus: runs.status,
        leaseId: runSessionHorizons.leaseId,
        leaseStatus: runnerLeases.status,
        runnerId: runnerLeases.runnerId,
        runnerCapabilitiesJson: runnerDevices.capabilitiesJson,
        stopRequestedAt: runnerLeases.stopRequestedAt,
        stoppedAt: runnerLeases.stoppedAt,
        generation: runSessionHorizons.generation,
        appliedGeneration: runSessionHorizons.appliedGeneration,
        maxDurationSecs: runSessionHorizons.maxDurationSecs,
        appliedMaxDurationSecs: runSessionHorizons.appliedMaxDurationSecs,
        idleGraceSecs: runSessionHorizons.idleGraceSecs,
        servingStartedAt: runSessionHorizons.servingStartedAt,
        claimedUserId: runSessionHorizons.claimedUserId,
        signInGrantedAt: runSessionHorizons.signInGrantedAt,
        subscriptionGrantCount: runSessionHorizons.subscriptionGrantCount,
        signInGraceBegunAt: runSessionHorizons.signInGraceBegunAt,
        signInGraceGeneration: runSessionHorizons.signInGraceGeneration,
        signInGrantGeneration: runSessionHorizons.signInGrantGeneration,
        subscriptionGraceBegunAt: runSessionHorizons.subscriptionGraceBegunAt,
        subscriptionGraceGeneration:
          runSessionHorizons.subscriptionGraceGeneration,
        subscriptionGrantGeneration:
          runSessionHorizons.subscriptionGrantGeneration,
      })
      .from(runSessionHorizons)
      .innerJoin(runs, eq(runs.id, runSessionHorizons.runId))
      .innerJoin(runnerLeases, eq(runnerLeases.id, runSessionHorizons.leaseId))
      .innerJoin(runnerDevices, eq(runnerDevices.id, runnerLeases.runnerId))
      .where(eq(runSessionHorizons.runId, runId))
      .limit(1);
    return rows[0] ?? null;
  } catch (error) {
    if (tableMissing(error)) return null;
    throw error;
  }
}

async function loadByLeaseId(
  db: Db,
  leaseId: string,
): Promise<ContinuationContext | null> {
  try {
    const rows = await db
      .select({ runId: runSessionHorizons.runId })
      .from(runSessionHorizons)
      .where(eq(runSessionHorizons.leaseId, leaseId))
      .limit(1);
    return rows[0] ? loadByRunId(db, rows[0].runId) : null;
  } catch (error) {
    if (tableMissing(error)) return null;
    throw error;
  }
}

function requireContext(
  context: ContinuationContext | null,
): ContinuationContext {
  if (!context) {
    throw new SessionContinuationError(
      "continuation_not_found",
      "No live continuation exists for this preview run.",
      404,
    );
  }
  return context;
}

function requireLiveAssignment(context: ContinuationContext): void {
  if (!runnerSupportsSessionHorizonExtension(context.runnerCapabilitiesJson)) {
    throw new SessionContinuationError(
      "continuation_unsupported",
      "The assigned runner cannot extend a live session horizon.",
      409,
    );
  }
  if (isTerminalOrStopped(context)) {
    throw new SessionContinuationError(
      "continuation_stopped",
      "The preview is no longer live and cannot be resumed.",
      410,
    );
  }
  if (context.servingStartedAt == null) {
    throw new SessionContinuationError(
      "continuation_not_ready",
      "The preview is not serving yet.",
      409,
    );
  }
  if (instant(context.servingStartedAt, 0) == null) {
    throw new SessionContinuationError(
      "continuation_invalid_origin",
      "The preview serving origin is invalid.",
      409,
    );
  }
}

function requireMutable(
  context: ContinuationContext,
  config: SessionContinuationConfig,
  now: Date,
): SessionContinuationEnvelope {
  requireLiveAssignment(context);
  const envelope = buildEnvelope(context, config, now);
  if (envelope.state === "expired") {
    throw new SessionContinuationError(
      "continuation_expired",
      "The live preview has expired and cannot be resumed.",
      410,
    );
  }
  return envelope;
}

function absoluteCap(
  context: ContinuationContext,
  config: SessionContinuationConfig,
): number {
  // Configuration never shortens a preview that was validly created with a
  // larger initial duration (for example an already-issued paid preview).
  return Math.min(
    SESSION_HORIZON_MAX_DURATION_SECS,
    Math.max(config.maxDurationSecs, context.appliedMaxDurationSecs),
  );
}

/** Re-check stop/terminal state in the same SQL statement as the horizon CAS. */
function liveContextStillReady(db: Db, context: ContinuationContext) {
  const leaseIsLive = exists(
    db
      .select({ one: sql`1` })
      .from(runnerLeases)
      .where(
        and(
          eq(runnerLeases.id, context.leaseId),
          eq(runnerLeases.runnerId, context.runnerId),
          eq(runnerLeases.status, "ready"),
          isNull(runnerLeases.stopRequestedAt),
          isNull(runnerLeases.stoppedAt),
        ),
      ),
  );
  const runIsLive = exists(
    db
      .select({ one: sql`1` })
      .from(runs)
      .where(and(eq(runs.id, context.runId), eq(runs.status, "ready"))),
  );
  return and(leaseIsLive, runIsLive);
}

export async function createRunSessionHorizon(
  db: Db,
  params: {
    runId: string;
    leaseId: string;
    maxDurationSecs: number;
    now?: string;
  },
): Promise<void> {
  if (
    !Number.isSafeInteger(params.maxDurationSecs) ||
    params.maxDurationSecs <= 0 ||
    params.maxDurationSecs > SESSION_HORIZON_MAX_DURATION_SECS
  ) {
    // The ordinary preview launch remains valid, but it is not eligible for a
    // horizon the runner would have to reject.
    return;
  }
  const now = params.now ?? new Date().toISOString();
  try {
    await db
      .insert(runSessionHorizons)
      .values({
        runId: params.runId,
        leaseId: params.leaseId,
        generation: 0,
        appliedGeneration: 0,
        maxDurationSecs: params.maxDurationSecs,
        appliedMaxDurationSecs: params.maxDurationSecs,
        idleGraceSecs: 0,
        // Close the lease-ready/horizon-create race in this INSERT statement.
        // D1 serializes it with the ready transition: if ready committed first,
        // recover its persisted timestamp here; if this INSERT commits first,
        // the ready handler's markRunSessionServing update fills the row.
        servingStartedAt: sql<string | null>`(
          SELECT ${runnerLeases.lastStatusAt}
          FROM ${runnerLeases}
          WHERE ${runnerLeases.id} = ${params.leaseId}
            AND ${runnerLeases.runId} = ${params.runId}
            AND ${runnerLeases.status} = 'ready'
          LIMIT 1
        )`,
        createdAt: now,
        updatedAt: now,
      })
      .onConflictDoNothing({ target: runSessionHorizons.runId });
  } catch (error) {
    // A Worker-first rolling deploy must not break ordinary preview launches
    // before migration 0095 lands. Such launches simply remain continuation-
    // unavailable; after the table exists, every other error is surfaced.
    if (!tableMissing(error)) throw error;
  }
}

function tableMissing(error: unknown): boolean {
  let current: unknown = error;
  for (let depth = 0; depth < 4 && current != null; depth += 1) {
    if (
      current instanceof Error &&
      /no such table:\s*(?:main\.)?run_session_horizons/i.test(current.message)
    ) {
      return true;
    }
    current =
      typeof current === "object" && "cause" in current
        ? (current as { cause?: unknown }).cause
        : null;
  }
  return false;
}

export async function projectAppliedSessionExpiry(
  db: Db,
  context: Pick<
    ContinuationContext,
    "runId" | "servingStartedAt" | "appliedMaxDurationSecs"
  >,
  now = new Date().toISOString(),
): Promise<string | null> {
  const expiresAt = instant(
    context.servingStartedAt,
    context.appliedMaxDurationSecs,
  );
  if (!expiresAt) return null;
  await db
    .update(appProxyBindings)
    .set({ expiresAt, updatedAt: now })
    .where(
      and(
        eq(appProxyBindings.runId, context.runId),
        eq(appProxyBindings.state, "active"),
      ),
    );
  return expiresAt;
}

/**
 * Set the immutable serving origin once. Safe during a rolling migration.
 *
 * IDEMPOTENT, and it has to be: the ready ack's idempotent replay path calls
 * this too (a batch that committed while the Worker died before this line left
 * `serving_started_at` NULL forever, and only a retry can repair it). So the
 * projection below is gated on THIS call's own UPDATE having actually changed a
 * row — `.returning()` is how the rest of this module reads affected rows.
 *
 * Without that gate every ordinary replay would re-run
 * `projectAppliedSessionExpiry`, rewriting the live binding's `updated_at` on a
 * row whose `expires_at` is by construction unchanged (the expiry is derived
 * from the PERSISTED `serving_started_at`, not from this call's `startedAt`) —
 * write churn on the app-proxy hot row for no state change at all.
 *
 * A no-op UPDATE means either the horizon is already serving — the call that
 * won it did the projection — or there is no horizon row at all, in which case
 * `loadByRunId` returns nothing and the projection was already a no-op.
 */
export async function markRunSessionServing(
  db: Db,
  params: { runId: string; leaseId: string; startedAt?: string },
): Promise<void> {
  const startedAt = params.startedAt ?? new Date().toISOString();
  try {
    const [updated] = await db
      .update(runSessionHorizons)
      .set({ servingStartedAt: startedAt, updatedAt: startedAt })
      .where(
        and(
          eq(runSessionHorizons.runId, params.runId),
          eq(runSessionHorizons.leaseId, params.leaseId),
          isNull(runSessionHorizons.servingStartedAt),
        ),
      )
      .returning({ runId: runSessionHorizons.runId });
    if (!updated) return;
    const context = await loadByRunId(db, params.runId);
    if (context) await projectAppliedSessionExpiry(db, context, startedAt);
  } catch (error) {
    // Existing preview launches and runners stay healthy while migration 0095
    // rolls out. Once the table exists, every other error remains fatal.
    if (!tableMissing(error)) throw error;
  }
}

export async function getSessionContinuation(
  db: Db,
  env: SessionContinuationEnv,
  runId: string,
  now = new Date(),
): Promise<SessionContinuationEnvelope> {
  const context = requireContext(await loadByRunId(db, runId));
  return buildEnvelope(context, sessionContinuationConfig(env), now);
}

function optionGracePending(
  context: ContinuationContext,
  option: SessionContinuationOption,
): boolean {
  return option === "sign_in"
    ? graceIsUnconsumed(
        context.signInGraceGeneration,
        context.signInGrantGeneration,
      )
    : graceIsUnconsumed(
        context.subscriptionGraceGeneration,
        context.subscriptionGrantGeneration,
      );
}

export async function beginSessionContinuation(
  db: Db,
  env: SessionContinuationEnv,
  params: {
    runId: string;
    option: SessionContinuationOption;
    now?: Date;
  },
): Promise<SessionContinuationEnvelope> {
  const now = params.now ?? new Date();
  const nowIso = now.toISOString();
  const config = sessionContinuationConfig(env);
  const context = requireContext(await loadByRunId(db, params.runId));
  const envelope = requireMutable(context, config, now);

  // Same action retry: return the current authoritative state without adding
  // another grace period, whether its target is pending or already applied.
  if (optionGracePending(context, params.option)) return envelope;

  if (
    absoluteCap(context, config) - context.maxDurationSecs <=
    config.graceSecs
  ) {
    throw new SessionContinuationError(
      "continuation_cap_reached",
      "This live run has insufficient lifetime remaining for another continuation.",
      409,
    );
  }
  if (!continuationOptions(context, config).includes(params.option)) {
    throw new SessionContinuationError(
      "continuation_option_exhausted",
      "That continuation option has already been used for this live run.",
      409,
    );
  }
  if (context.generation !== context.appliedGeneration) {
    throw new SessionContinuationError(
      "continuation_applying",
      "A session horizon update is already being applied.",
      409,
    );
  }
  if (envelope.state !== "offered") {
    throw new SessionContinuationError(
      "continuation_too_early",
      "Continuation is not offered until the warning window begins.",
      409,
    );
  }

  const cap = absoluteCap(context, config);
  const nextDuration = Math.min(
    cap,
    context.maxDurationSecs + config.graceSecs,
  );
  if (nextDuration <= context.maxDurationSecs) {
    throw new SessionContinuationError(
      "continuation_cap_reached",
      "This live run has reached its configured lifetime cap.",
      409,
    );
  }
  const nextGeneration = context.generation + 1;
  const optionPatch =
    params.option === "sign_in"
      ? {
          signInGraceBegunAt: nowIso,
          signInGraceGeneration: nextGeneration,
        }
      : {
          subscriptionGraceBegunAt: nowIso,
          subscriptionGraceGeneration: nextGeneration,
        };
  const updated = await db
    .update(runSessionHorizons)
    .set({
      generation: nextGeneration,
      maxDurationSecs: nextDuration,
      // Keep the workload alive while the browser completes auth/checkout.
      // The runner independently caps this value at 300 seconds.
      idleGraceSecs: Math.min(
        config.graceSecs,
        nextDuration - context.maxDurationSecs,
        SESSION_HORIZON_MAX_IDLE_GRACE_SECS,
      ),
      updatedAt: nowIso,
      ...optionPatch,
    })
    .where(
      and(
        eq(runSessionHorizons.runId, context.runId),
        eq(runSessionHorizons.generation, context.generation),
        eq(runSessionHorizons.appliedGeneration, context.appliedGeneration),
        liveContextStillReady(db, context),
      ),
    )
    .returning({ runId: runSessionHorizons.runId });
  if (updated.length !== 1) {
    throw new SessionContinuationError(
      "continuation_conflict",
      "The session horizon changed; retry with the latest state.",
      409,
    );
  }
  return getSessionContinuation(db, env, context.runId, now);
}

export async function applySessionContinuation(
  db: Db,
  env: SessionContinuationEnv,
  params: {
    runId: string;
    option: SessionContinuationOption;
    userId: string;
    cloudEntitled?: boolean;
    now?: Date;
  },
): Promise<SessionContinuationEnvelope> {
  const now = params.now ?? new Date();
  const nowIso = now.toISOString();
  const config = sessionContinuationConfig(env);
  const context = requireContext(await loadByRunId(db, params.runId));
  const envelope = requireMutable(context, config, now);

  if (context.claimedUserId && context.claimedUserId !== params.userId) {
    throw new SessionContinuationError(
      "continuation_user_mismatch",
      "This live run was already claimed by a different account.",
      403,
    );
  }
  if (params.option === "sign_in" && context.signInGrantedAt) {
    return envelope;
  }
  if (
    params.option === "cloud_subscription" &&
    context.subscriptionGraceGeneration != null &&
    context.subscriptionGrantGeneration != null &&
    context.subscriptionGrantGeneration > context.subscriptionGraceGeneration
  ) {
    return envelope;
  }
  if (params.option === "cloud_subscription" && !params.cloudEntitled) {
    throw new SessionContinuationError(
      "cloud_subscription_required",
      "An active Cloud subscription is required for this continuation.",
      402,
    );
  }
  if (context.generation !== context.appliedGeneration) {
    throw new SessionContinuationError(
      "continuation_applying",
      "Wait for the runner to apply the grace horizon before continuing.",
      409,
    );
  }
  if (!optionGracePending(context, params.option)) {
    throw new SessionContinuationError(
      "continuation_not_begun",
      "Begin this continuation option before applying it.",
      409,
    );
  }
  const graceGeneration =
    params.option === "sign_in"
      ? context.signInGraceGeneration
      : context.subscriptionGraceGeneration;
  if (graceGeneration == null || context.appliedGeneration < graceGeneration) {
    throw new SessionContinuationError(
      "continuation_applying",
      "Wait for the runner to apply the grace horizon before continuing.",
      409,
    );
  }

  const extensionSecs =
    params.option === "sign_in"
      ? config.signInExtensionSecs
      : config.subscriptionExtensionSecs;
  const cap = absoluteCap(context, config);
  const nextDuration = Math.min(cap, context.maxDurationSecs + extensionSecs);
  if (nextDuration <= context.maxDurationSecs) {
    throw new SessionContinuationError(
      "continuation_cap_reached",
      "This live run has reached its configured lifetime cap.",
      409,
    );
  }
  const nextGeneration = context.generation + 1;
  const optionPatch =
    params.option === "sign_in"
      ? {
          signInGrantedAt: nowIso,
          signInGrantGeneration: nextGeneration,
        }
      : {
          subscriptionGrantCount: context.subscriptionGrantCount + 1,
          subscriptionGrantGeneration: nextGeneration,
        };
  const updated = await db
    .update(runSessionHorizons)
    .set({
      generation: nextGeneration,
      maxDurationSecs: nextDuration,
      // Applying an option is an explicit interaction. Reset runner idle
      // accounting at application time, then resume ordinary idle policy.
      idleGraceSecs: 0,
      claimedUserId: context.claimedUserId ?? params.userId,
      updatedAt: nowIso,
      ...optionPatch,
    })
    .where(
      and(
        eq(runSessionHorizons.runId, context.runId),
        eq(runSessionHorizons.generation, context.generation),
        eq(runSessionHorizons.appliedGeneration, context.appliedGeneration),
        liveContextStillReady(db, context),
      ),
    )
    .returning({ runId: runSessionHorizons.runId });
  if (updated.length !== 1) {
    throw new SessionContinuationError(
      "continuation_conflict",
      "The session horizon changed; retry with the latest state.",
      409,
    );
  }
  return getSessionContinuation(db, env, context.runId, now);
}

/** Rolling-deploy-safe read for the runner control poll. */
export async function getRunnerSessionHorizon(
  db: Db,
  leaseId: string,
): Promise<{
  generation: number;
  max_duration_secs: number;
  idle_grace_secs: number;
} | null> {
  try {
    const rows = await db
      .select({
        generation: runSessionHorizons.generation,
        maxDurationSecs: runSessionHorizons.maxDurationSecs,
        idleGraceSecs: runSessionHorizons.idleGraceSecs,
      })
      .from(runSessionHorizons)
      .where(eq(runSessionHorizons.leaseId, leaseId))
      .limit(1);
    const horizon = rows[0];
    if (
      !horizon ||
      !Number.isSafeInteger(horizon.generation) ||
      horizon.generation < 0 ||
      !Number.isSafeInteger(horizon.maxDurationSecs) ||
      horizon.maxDurationSecs <= 0 ||
      horizon.maxDurationSecs > SESSION_HORIZON_MAX_DURATION_SECS ||
      !Number.isSafeInteger(horizon.idleGraceSecs) ||
      horizon.idleGraceSecs < 0 ||
      horizon.idleGraceSecs > SESSION_HORIZON_MAX_IDLE_GRACE_SECS
    ) {
      return null;
    }
    return {
      generation: horizon.generation,
      max_duration_secs: horizon.maxDurationSecs,
      idle_grace_secs: horizon.idleGraceSecs,
    };
  } catch (error) {
    if (tableMissing(error)) return null;
    throw error;
  }
}

export type SessionHorizonAckResult =
  | {
      status: "applied";
      generation: number;
      max_duration_secs: number;
      idle_grace_secs: number;
    }
  | {
      status: "duplicate";
      generation: number;
      max_duration_secs: number;
      idle_grace_secs: number;
    }
  | {
      status: "stale";
      generation: number;
      max_duration_secs: number;
      idle_grace_secs: number;
    };

export async function acknowledgeSessionHorizon(
  db: Db,
  params: {
    leaseId: string;
    runnerId: string;
    generation: number;
    maxDurationSecs: number;
    idleGraceSecs?: number;
    now?: Date;
  },
): Promise<SessionHorizonAckResult> {
  const now = params.now ?? new Date();
  const nowIso = now.toISOString();
  const context = requireContext(await loadByLeaseId(db, params.leaseId));
  if (context.runnerId !== params.runnerId) {
    throw new SessionContinuationError(
      "runner_mismatch",
      "This session horizon is assigned to a different runner.",
      403,
    );
  }
  requireLiveAssignment(context);
  const targetExpiresAt = instant(
    context.servingStartedAt,
    context.maxDurationSecs,
  );
  if (
    context.maxDurationSecs > SESSION_HORIZON_MAX_DURATION_SECS ||
    context.idleGraceSecs < 0 ||
    context.idleGraceSecs > SESSION_HORIZON_MAX_IDLE_GRACE_SECS
  ) {
    throw new SessionContinuationError(
      "horizon_target_over_cap",
      "The target session horizon exceeds the runner contract.",
      409,
    );
  }
  if (targetExpiresAt == null || now.getTime() >= Date.parse(targetExpiresAt)) {
    throw new SessionContinuationError(
      "continuation_expired",
      "The live preview has expired and cannot be resumed.",
      410,
    );
  }
  if (params.generation < context.generation) {
    return {
      status: "stale",
      generation: context.generation,
      max_duration_secs: context.maxDurationSecs,
      idle_grace_secs: context.idleGraceSecs,
    };
  }
  if (
    params.generation === context.appliedGeneration &&
    params.maxDurationSecs === context.appliedMaxDurationSecs &&
    (params.idleGraceSecs == null ||
      params.idleGraceSecs === context.idleGraceSecs)
  ) {
    // If the first ACK committed the horizon but proxy projection failed, an
    // idempotent retry repairs the derived expiry before returning success.
    await projectAppliedSessionExpiry(db, context, nowIso);
    return {
      status: "duplicate",
      generation: context.appliedGeneration,
      max_duration_secs: context.appliedMaxDurationSecs,
      idle_grace_secs: context.idleGraceSecs,
    };
  }
  if (
    params.generation !== context.generation ||
    params.maxDurationSecs !== context.maxDurationSecs ||
    (params.idleGraceSecs != null &&
      params.idleGraceSecs !== context.idleGraceSecs)
  ) {
    throw new SessionContinuationError(
      "horizon_ack_mismatch",
      "The acknowledged horizon does not match the current target.",
      409,
    );
  }
  const updated = await db
    .update(runSessionHorizons)
    .set({
      appliedGeneration: context.generation,
      appliedMaxDurationSecs: context.maxDurationSecs,
      updatedAt: nowIso,
    })
    .where(
      and(
        eq(runSessionHorizons.runId, context.runId),
        eq(runSessionHorizons.generation, context.generation),
        eq(runSessionHorizons.appliedGeneration, context.appliedGeneration),
        liveContextStillReady(db, context),
      ),
    )
    .returning({ runId: runSessionHorizons.runId });
  if (updated.length !== 1) {
    throw new SessionContinuationError(
      "horizon_ack_conflict",
      "The session horizon changed; poll control and retry.",
      409,
    );
  }
  const applied = requireContext(await loadByRunId(db, context.runId));
  await projectAppliedSessionExpiry(db, applied, nowIso);
  return {
    status: "applied",
    generation: applied.appliedGeneration,
    max_duration_secs: applied.appliedMaxDurationSecs,
    idle_grace_secs: applied.idleGraceSecs,
  };
}
