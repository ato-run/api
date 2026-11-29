/**
 * App Room v0 — room-local storage engine (DO SQLite).
 *
 * This is the ops suffix + catch-up history + dedupe + room meta. It is NOT
 * the app state: the sealed checkpoint lives in D1 instance_state_revisions
 * (via the shared writer) and its bytes in the artifact store. This module
 * holds only what the room needs to sequence and replay:
 *
 *   ops ≤ checkpoint.base_cursor are GC-able once D1 confirms the revision;
 *   dedupe (operation_id → accepted seq) outlives the ops log by design.
 *
 * The SqlStorage API is synchronous: a sequence of exec() calls with no await
 * between them cannot interleave with other room work, so adjacent statements
 * are atomic with respect to the room without explicit transactions.
 */

import type { AppRoomCheckpointEvent, AppRoomOpEvent } from "./protocol";

export interface RoomSql {
  exec<R = Record<string, unknown>>(
    query: string,
    ...params: unknown[]
  ): { toArray(): R[] };
}

export interface RoomOpRow {
  seq: number;
  kind: "op" | "checkpoint";
  operation_id: string;
  actor_id: string;
  actor_kind: "account" | "guest" | "agent";
  state_schema_id: string;
  room_epoch: number;
  op: string;
  payload_digest: string;
  created_at: number;
}

const SCHEMA_SQL = [
  `CREATE TABLE IF NOT EXISTS room_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS room_ops (
     seq INTEGER PRIMARY KEY AUTOINCREMENT,
     kind TEXT NOT NULL,
     operation_id TEXT NOT NULL UNIQUE,
     actor_id TEXT NOT NULL,
     actor_kind TEXT NOT NULL,
     state_schema_id TEXT NOT NULL,
     room_epoch INTEGER NOT NULL,
     op TEXT NOT NULL,
     payload_digest TEXT NOT NULL,
     created_at INTEGER NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS room_dedupe (
     operation_id TEXT PRIMARY KEY,
     seq INTEGER NOT NULL,
     payload_digest TEXT NOT NULL,
     room_epoch INTEGER NOT NULL,
     expires_at INTEGER NOT NULL
   )`,
];

export function ensureRoomSchema(sql: RoomSql): void {
  for (const statement of SCHEMA_SQL) sql.exec(statement);
}

// ── Meta ──────────────────────────────────────────────────────────────────

export function getMeta(sql: RoomSql, key: string): string | null {
  const rows = sql
    .exec<{ value: string }>("SELECT value FROM room_meta WHERE key = ?", key)
    .toArray();
  return rows[0]?.value ?? null;
}

export function setMeta(sql: RoomSql, key: string, value: string): void {
  sql.exec(
    `INSERT INTO room_meta (key, value) VALUES (?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
    key,
    value,
  );
}

export function getRoomEpoch(sql: RoomSql): number {
  const raw = getMeta(sql, "room_epoch");
  const parsed = raw === null ? 0 : Number(raw);
  return Number.isInteger(parsed) && parsed >= 0 ? parsed : 0;
}

export function setRoomEpoch(sql: RoomSql, epoch: number): void {
  setMeta(sql, "room_epoch", String(epoch));
}

/** The newest sealed checkpoint, as the room records it. */
export interface RoomCheckpointMeta {
  baseCursor: number;
  revisionId: string | null;
  stateSchemaId: string;
  contentDigest: string;
  byteSize: number;
  roomEpoch: number;
  /** The seq the checkpoint record itself occupies in the ops log. */
  seq: number;
}

const CHECKPOINT_META_KEY = "checkpoint";

export function getCheckpointMeta(sql: RoomSql): RoomCheckpointMeta | null {
  const raw = getMeta(sql, CHECKPOINT_META_KEY);
  if (raw === null) return null;
  try {
    const parsed = JSON.parse(raw) as RoomCheckpointMeta;
    if (
      typeof parsed?.baseCursor !== "number" ||
      typeof parsed?.contentDigest !== "string" ||
      typeof parsed?.seq !== "number"
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function setCheckpointMeta(
  sql: RoomSql,
  meta: RoomCheckpointMeta,
): void {
  setMeta(sql, CHECKPOINT_META_KEY, JSON.stringify(meta));
}

export function clearCheckpointMeta(sql: RoomSql): void {
  sql.exec("DELETE FROM room_meta WHERE key = ?", CHECKPOINT_META_KEY);
}

// ── Ops log ───────────────────────────────────────────────────────────────

export function headSeq(sql: RoomSql): number {
  const rows = sql
    .exec<{ head: number | null }>("SELECT MAX(seq) AS head FROM room_ops")
    .toArray();
  return rows[0]?.head ?? 0;
}

/**
 * The last STATE-BEARING op's seq. Checkpoint records occupy seqs too (they
 * are events clients apply), so the raw head is always ahead of a fresh
 * checkpoint's base_cursor. "Are there unsealed ops?" compares against THIS,
 * never the raw head.
 */
export function opHeadSeq(sql: RoomSql): number {
  const rows = sql
    .exec<{
      head: number | null;
    }>("SELECT MAX(seq) AS head FROM room_ops WHERE kind = 'op'")
    .toArray();
  return rows[0]?.head ?? 0;
}

/**
 * Lowest seq a catch-up client can still continue from. After GC the suffix
 * starts at (checkpoint.base_cursor + 1), so a client whose cursor is below
 * the checkpoint cannot be filled from the log and must resync explicitly.
 */
export function minAvailableCursor(sql: RoomSql): number {
  return getCheckpointMeta(sql)?.baseCursor ?? 0;
}

export type AppendResult =
  | { ok: true; seq: number; replay: boolean }
  /** Same operation_id, DIFFERENT bytes → refused. */
  | { ok: false; code: "id_conflict" };

/**
 * Appends one durable op. The UNIQUE index on operation_id is the first
 * dedupe layer; room_dedupe is the second, outliving GC of the ops row.
 */
export function appendOp(
  sql: RoomSql,
  input: {
    kind: "op";
    operationId: string;
    actorId: string;
    actorKind: "account" | "guest" | "agent";
    stateSchemaId: string;
    roomEpoch: number;
    op: string;
    payloadDigest: string;
    now: number;
  },
): AppendResult {
  const dedupeDigest = stableDedupeScope(input);
  const replay = checkCommittedOp(sql, input);
  if (replay) return replay;
  try {
    const rows = sql
      .exec<{ seq: number }>(
        `INSERT INTO room_ops
         (kind, operation_id, actor_id, actor_kind, state_schema_id, room_epoch, op, payload_digest, created_at)
       VALUES ('op', ?, ?, ?, ?, ?, ?, ?, ?)
       RETURNING seq`,
        input.operationId,
        input.actorId,
        input.actorKind,
        input.stateSchemaId,
        input.roomEpoch,
        input.op,
        input.payloadDigest,
        input.now,
      )
      .toArray();
    const seq = rows[0]!.seq;
    recordDedupe(sql, {
      operationId: input.operationId,
      seq,
      payloadDigest: dedupeDigest,
      roomEpoch: input.roomEpoch,
      expiresAt: input.now + 24 * 60 * 60 * 1000,
    });
    return { ok: true, seq, replay: false };
  } catch (error) {
    if (isUniqueViolation(error)) {
      // Raced past the dedupe read inside the same synchronous block —
      // impossible today (no await), kept as a correctness backstop.
      const raced = lookupDedupe(sql, input.operationId);
      if (raced && raced.payloadDigest === dedupeDigest) {
        return { ok: true, seq: raced.seq, replay: true };
      }
      return { ok: false, code: "id_conflict" };
    }
    throw error;
  }
}

/** Inserts the checkpoint RECORD (meta only — bytes live in the artifact store). */
export function appendCheckpointRecord(
  sql: RoomSql,
  input: {
    operationId: string;
    actorId: string;
    baseCursor: number;
    roomEpoch: number;
    stateSchemaId: string;
    payloadDigest: string;
    byteSize: number;
    now: number;
  },
): { seq: number } {
  const rows = sql
    .exec<{ seq: number }>(
      `INSERT INTO room_ops
       (kind, operation_id, actor_id, actor_kind, state_schema_id, room_epoch, op, payload_digest, created_at)
     VALUES ('checkpoint', ?, ?, 'account', ?, ?, ?, ?, ?)
     RETURNING seq`,
      input.operationId,
      input.actorId,
      input.stateSchemaId,
      input.roomEpoch,
      // A checkpoint row carries its own meta: the payload bytes do NOT live
      // here, only the base cursor and size needed to project the event.
      JSON.stringify({
        base_cursor: input.baseCursor,
        byte_size: input.byteSize,
      }),
      input.payloadDigest,
      input.now,
    )
    .toArray();
  return { seq: rows[0]!.seq };
}

export function opsAfter(
  sql: RoomSql,
  after: number,
  limit: number,
): RoomOpRow[] {
  return sql
    .exec<RoomOpRow>(
      `SELECT seq, kind, operation_id, actor_id, actor_kind, state_schema_id,
            room_epoch, op, payload_digest, created_at
       FROM room_ops WHERE seq > ? ORDER BY seq ASC LIMIT ?`,
      after,
      limit,
    )
    .toArray();
}

/**
 * Projects an ops row into its wire event.
 *
 * A checkpoint row is self-contained (its meta rides in `op`); the one thing
 * it cannot know at insert time is the D1 revision id, which the outbox
 * confirms later — the NEWEST checkpoint's projection is enriched from room
 * meta so clients see the sealed ref as soon as it exists.
 */
export function rowToEvent(
  row: RoomOpRow,
  newestCheckpointMeta: RoomCheckpointMeta | null,
): AppRoomOpEvent | AppRoomCheckpointEvent {
  if (row.kind === "checkpoint") {
    let meta: { base_cursor?: number; byte_size?: number } = {};
    try {
      meta = JSON.parse(row.op) as typeof meta;
    } catch {
      meta = {};
    }
    return {
      kind: "checkpoint",
      seq: row.seq,
      operation_id: row.operation_id,
      actor_id: row.actor_id,
      base_cursor: meta.base_cursor ?? 0,
      room_epoch: row.room_epoch,
      state_schema_id: row.state_schema_id,
      content_digest: row.payload_digest,
      byte_size: meta.byte_size ?? 0,
      revision_id:
        newestCheckpointMeta && newestCheckpointMeta.seq === row.seq
          ? newestCheckpointMeta.revisionId
          : null,
    };
  }
  let op: unknown = null;
  try {
    op = JSON.parse(row.op);
  } catch {
    op = null;
  }
  return {
    kind: "op",
    seq: row.seq,
    operation_id: row.operation_id,
    actor_id: row.actor_id,
    actor_kind: row.actor_kind as "account" | "guest" | "agent",
    committed_at: row.created_at,
    state_schema_id: row.state_schema_id,
    room_epoch: row.room_epoch,
    op,
  };
}

/** Drops the ops a confirmed checkpoint makes redundant, plus expired dedupe. */
export function garbageCollect(
  sql: RoomSql,
  input: { throughSeq: number; now: number },
): void {
  sql.exec(
    "DELETE FROM room_ops WHERE seq <= ? AND kind = 'op'",
    input.throughSeq,
  );
  sql.exec("DELETE FROM room_dedupe WHERE expires_at < ?", input.now);
}

/** Removes one op row (checkpoint-superseded rollback). */
export function deleteRoomOp(sql: RoomSql, seq: number): void {
  sql.exec("DELETE FROM room_ops WHERE seq = ?", seq);
}

export function pendingOpsCount(sql: RoomSql): number {
  const rows = sql
    .exec<{
      count: number;
    }>("SELECT COUNT(*) AS count FROM room_ops WHERE kind = 'op'")
    .toArray();
  return rows[0]?.count ?? 0;
}

/** Read-only replay check; a committed action is not revalidated against a later pose. */
export function checkCommittedOp(
  sql: RoomSql,
  input: Pick<
    Parameters<typeof appendOp>[1],
    | "operationId"
    | "actorId"
    | "actorKind"
    | "stateSchemaId"
    | "roomEpoch"
    | "payloadDigest"
  >,
): AppendResult | null {
  const dedupeDigest = stableDedupeScope(input);
  const existing = lookupDedupe(sql, input.operationId);
  if (existing) {
    // Upgrade pre-extension dedupe while its authoritative op still exists.
    // Once GC removed it, fail closed: the legacy row cannot prove the actor.
    const legacy =
      existing.payloadDigest === input.payloadDigest &&
      existing.roomEpoch === input.roomEpoch
        ? sql
            .exec<{
              actor_id: string;
              actor_kind: string;
              state_schema_id: string;
            }>(
              "SELECT actor_id,actor_kind,state_schema_id FROM room_ops WHERE seq=? AND operation_id=?",
              existing.seq,
              input.operationId,
            )
            .toArray()[0]
        : undefined;
    if (
      existing.payloadDigest === dedupeDigest ||
      (legacy?.actor_id === input.actorId &&
        legacy.actor_kind === input.actorKind &&
        legacy.state_schema_id === input.stateSchemaId)
    ) {
      return { ok: true, seq: existing.seq, replay: true };
    }
    return { ok: false, code: "id_conflict" };
  }
  return null;
}

// ── Dedupe ────────────────────────────────────────────────────────────────

interface DedupeRow {
  seq: number;
  payloadDigest: string;
  roomEpoch: number;
}

function lookupDedupe(sql: RoomSql, operationId: string): DedupeRow | null {
  const rows = sql
    .exec<DedupeRow>(
      "SELECT seq, payload_digest AS payloadDigest, room_epoch AS roomEpoch FROM room_dedupe WHERE operation_id = ?",
      operationId,
    )
    .toArray();
  return rows[0] ?? null;
}

function recordDedupe(
  sql: RoomSql,
  input: {
    operationId: string;
    seq: number;
    payloadDigest: string;
    roomEpoch: number;
    expiresAt: number;
  },
): void {
  sql.exec(
    `INSERT INTO room_dedupe (operation_id, seq, payload_digest, room_epoch, expires_at)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(operation_id) DO NOTHING`,
    input.operationId,
    input.seq,
    input.payloadDigest,
    input.roomEpoch,
    input.expiresAt,
  );
}

function isUniqueViolation(error: unknown): boolean {
  const message = String(
    (error as { cause?: { message?: string }; message?: string })?.cause
      ?.message ??
      (error as { message?: string })?.message ??
      error,
  );
  return /UNIQUE constraint failed|SQLITE_CONSTRAINT_UNIQUE/i.test(message);
}

function stableDedupeScope(input: {
  actorId: string;
  actorKind: string;
  roomEpoch: number;
  stateSchemaId: string;
  payloadDigest: string;
}) {
  return JSON.stringify([
    input.actorId,
    input.actorKind,
    input.roomEpoch,
    input.stateSchemaId,
    input.payloadDigest,
  ]);
}
