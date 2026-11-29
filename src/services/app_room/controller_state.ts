import { z } from "zod";
import { getMeta, setMeta, type RoomSql } from "./room_storage";

export const CONTROLLER_LEASE_MS = 5_000;
export const CONTROLLER_SESSION_MS = 10 * 60_000;
export const CONTROLLER_MAX_CALLS = 30;
const KEY = "controller_v1";

export const controllerFenceSchema = z
  .object({
    session_id: z.string().min(1).max(128),
    session_epoch: z.number().int().nonnegative(),
    execution_epoch: z.number().int().nonnegative(),
    goal_revision: z.number().int().nonnegative(),
    room_epoch: z.number().int().nonnegative(),
    executor_id: z.string().uuid(),
  })
  .strict();
export type ControllerFence = z.infer<typeof controllerFenceSchema>;

/** Verified by Controller auth and the current Instance association. Never wire identity. */
export interface RoomControllerAuthority {
  instanceId: string;
  schemaId: string;
  activityId: string;
  applicationRunId: string;
  actorId: string;
  actorRunId: string;
  sessionId: string;
  sessionEpoch: number;
  expiresAt: number;
  ownerId: string;
  displayName: string;
  permissionVersion: number;
}

export interface RoomControllerState extends RoomControllerAuthority {
  adapterId: string;
  scope: string;
  status: "ready" | "running" | "paused" | "ended" | "degraded";
  executionEpoch: number;
  goalRevision: number;
  executorId: string;
  leaseExpiresAt: number;
  deadline: number;
  calls: number;
  lastCallAt: number;
  goal: { instruction: string; principalId: string; receivedAt: number } | null;
  /** Operational disclosure choices; never inferred from posting or visibility. */
  consents: Record<string, { observe: boolean; disclose: boolean }>;
  reason: string | null;
}

export class RoomControllerError extends Error {
  constructor(
    readonly code: string,
    readonly status: 400 | 403 | 409 | 410 | 429 = 409,
  ) {
    super(code);
  }
}

export class RoomControllerStore {
  constructor(private readonly sql: RoomSql) {}

  read(): RoomControllerState | null {
    const raw = getMeta(this.sql, KEY);
    return raw === null ? null : (JSON.parse(raw) as RoomControllerState);
  }

  save(state: RoomControllerState): RoomControllerState {
    setMeta(this.sql, KEY, JSON.stringify(state));
    return state;
  }

  register(
    authority: RoomControllerAuthority,
    adapterId: string,
    scope: string,
    executorId: string,
    now: number,
  ): RoomControllerState {
    const old = this.read();
    if (
      old &&
      old.leaseExpiresAt > now &&
      old.expiresAt > now &&
      (old.actorId !== authority.actorId ||
        old.sessionEpoch >= authority.sessionEpoch) &&
      (old.executorId !== executorId || old.sessionId !== authority.sessionId)
    ) {
      throw new RoomControllerError("controller_lease_conflict");
    }
    if (old && old.actorId !== authority.actorId && old.status !== "ended") {
      throw new RoomControllerError("controller_actor_conflict");
    }
    if (
      old &&
      old.sessionId === authority.sessionId &&
      old.executorId === executorId &&
      old.leaseExpiresAt > now &&
      old.permissionVersion === authority.permissionVersion
    ) {
      if (old.adapterId !== adapterId || old.scope !== scope)
        throw new RoomControllerError("controller_binding_conflict");
      return this.save({
        ...old,
        leaseExpiresAt: Math.min(
          now + CONTROLLER_LEASE_MS,
          authority.expiresAt,
        ),
      });
    }
    return this.save({
      ...authority,
      adapterId,
      scope,
      executorId,
      status: "ready",
      executionEpoch: (old?.executionEpoch ?? 0) + 1,
      goalRevision: (old?.goalRevision ?? 0) + 1,
      leaseExpiresAt: Math.min(now + CONTROLLER_LEASE_MS, authority.expiresAt),
      deadline: 0,
      calls: 0,
      lastCallAt: 0,
      goal: null,
      consents: {},
      reason: null,
    });
  }

  /** No await between this check and the actual room append/relay. */
  assertFence(
    fence: ControllerFence,
    roomEpoch: number,
    now: number,
    allowPaused = false,
  ): RoomControllerState {
    const s = this.read();
    if (
      !s ||
      s.sessionId !== fence.session_id ||
      s.sessionEpoch !== fence.session_epoch ||
      s.executionEpoch !== fence.execution_epoch ||
      s.goalRevision !== fence.goal_revision ||
      s.executorId !== fence.executor_id ||
      roomEpoch !== fence.room_epoch
    ) {
      throw new RoomControllerError("controller_fenced");
    }
    if (now >= s.leaseExpiresAt || now >= s.expiresAt || now >= s.deadline) {
      throw new RoomControllerError("controller_expired", 410);
    }
    if (s.status !== "running" && !(allowPaused && s.status === "paused")) {
      throw new RoomControllerError("controller_not_running");
    }
    return s;
  }

  control(
    principalId: string,
    command: "start" | "pause" | "resume" | "end",
    now: number,
  ): RoomControllerState {
    const s = this.read();
    if (!s) throw new RoomControllerError("controller_unavailable");
    if (s.ownerId !== principalId)
      throw new RoomControllerError("controller_owner_required", 403);
    if (command === "pause" || command === "end") {
      return this.fence(command === "end" ? "ended" : "paused", command)!;
    }
    if (now >= s.leaseExpiresAt || now >= s.expiresAt) {
      throw new RoomControllerError("controller_unavailable");
    }
    const consent = s.consents[principalId];
    if (!consent?.observe || !consent.disclose)
      throw new RoomControllerError("controller_consent_required", 403);
    if (command === "resume" && !["paused", "degraded"].includes(s.status))
      throw new RoomControllerError("controller_not_paused");
    if (
      command === "resume" &&
      (now >= s.deadline || s.calls >= CONTROLLER_MAX_CALLS)
    ) {
      throw new RoomControllerError("controller_budget_exhausted", 429);
    }
    if (command === "start" && s.status !== "ready" && s.status !== "ended") {
      throw new RoomControllerError("controller_already_started");
    }
    return this.save({
      ...s,
      status: "running",
      executionEpoch: s.executionEpoch + 1,
      goalRevision: s.goalRevision + 1,
      goal: null,
      reason: null,
      deadline:
        command === "start"
          ? Math.min(now + CONTROLLER_SESSION_MS, s.expiresAt)
          : s.deadline,
      calls: command === "start" ? 0 : s.calls,
    });
  }

  consent(
    principalId: string,
    observe: boolean,
    disclose: boolean,
  ): RoomControllerState {
    const s = this.read();
    if (!s) throw new RoomControllerError("controller_unavailable");
    if (Object.keys(s.consents).length >= 16 && !s.consents[principalId]) {
      throw new RoomControllerError("controller_consent_capacity");
    }
    s.consents[principalId] = { observe, disclose: observe && disclose };
    if (!observe || !disclose) {
      s.executionEpoch += 1;
      s.goalRevision += 1;
      s.goal = null;
      s.reason = "consent_withdrawn";
    }
    return this.save(s);
  }

  goal(
    principalId: string,
    instruction: string,
    now: number,
  ): RoomControllerState {
    const s = this.read();
    if (!s || s.ownerId !== principalId)
      throw new RoomControllerError("controller_owner_required", 403);
    if (
      s.status !== "running" ||
      now >= s.deadline ||
      now >= s.leaseExpiresAt
    ) {
      throw new RoomControllerError("controller_not_running");
    }
    if (!s.consents[principalId]?.disclose)
      throw new RoomControllerError("controller_consent_required", 403);
    return this.save({
      ...s,
      executionEpoch: s.executionEpoch + 1,
      goalRevision: s.goalRevision + 1,
      goal: { instruction, principalId, receivedAt: now },
      reason: null,
    });
  }

  reserveDecision(
    fence: ControllerFence,
    roomEpoch: number,
    now: number,
  ): RoomControllerState {
    const s = this.assertFence(fence, roomEpoch, now);
    if (!s.goal || !s.consents[s.goal.principalId]?.disclose) {
      throw new RoomControllerError("controller_consent_required", 403);
    }
    if (s.calls >= CONTROLLER_MAX_CALLS)
      throw new RoomControllerError("controller_budget_exhausted", 429);
    if (now - s.lastCallAt < 1000)
      throw new RoomControllerError("controller_decision_rate", 429);
    return this.save({ ...s, calls: s.calls + 1, lastCallAt: now });
  }

  fence(
    status: RoomControllerState["status"],
    reason: string,
  ): RoomControllerState | null {
    const s = this.read();
    return s
      ? this.save({
          ...s,
          status,
          executionEpoch: s.executionEpoch + 1,
          goalRevision: s.goalRevision + 1,
          goal: null,
          reason,
        })
      : null;
  }
}
