/**
 * App Room v0 — shared wire contract (`ato.app-room@1`).
 *
 * Pure module: no Workers, no D1, no R2. Both the AppRoom Durable Object and
 * the injected browser SDK derive their constants and validation from here so
 * the two cannot drift on field names or bounds.
 *
 * The room is PAYLOAD-OPAQUE: an op's meaning belongs entirely to the app.
 * What this module validates is the envelope — identity never comes from the
 * wire (the socket attachment and the REST authorization own it), and the
 * bounds below are what keep one app's realtime lane from becoming an abuse
 * channel.
 *
 * See docs/rfcs/draft/app-room-realtime-v0.md for the design contract.
 */

export const APP_ROOM_PROTOCOL_V1 = "ato.app-room@1";
/**
 * Subprotocol token offered by the browser. May not contain `@` (RFC 6455),
 * hence the distinct spelling from the envelope's `protocol` field. The
 * server MUST echo an offered supported token in the 101 or the handshake
 * dies with a bare 1006 — the staging lesson playground_room records.
 */
export const APP_ROOM_SUBPROTOCOL_V1 = "ato.app-room.v1";

/** The InstanceState slot key + protocol the room lane owns. */
export const APP_ROOM_STATE_KEY = "app_room";
export const APP_ROOM_STATE_PROTOCOL = "ato.state.app-room@1";

/**
 * The synthetic writer id the room commits checkpoint revisions under.
 * `committedByRunId` is a recording column; the room is a Runner-role
 * sequencer, not a Run, and this names that honestly.
 */
export const APP_ROOM_WRITER_RUN_ID = "app-room-writer";

// ── Bounds ────────────────────────────────────────────────────────────────

/** One durable op's opaque payload ceiling. Durable bytes are never free. */
export const MAX_OP_PAYLOAD_BYTES = 16 * 1024;
/** One checkpoint's payload ceiling. */
export const MAX_CHECKPOINT_PAYLOAD_BYTES = 256 * 1024;
export const MAX_STATE_SCHEMA_ID_BYTES = 256;
/**
 * How many ops the room retains between checkpoints (the suffix). Hitting the
 * bound refuses NEW mutations rather than evicting an op a future client
 * needs to reconstruct the head (see the retention invariant in the RFC).
 */
export const MAX_OPS_RETAINED = 5000;
/** Dedupe (operation_id → accepted seq) outlives the resend window. */
export const DEDUPE_RETENTION_MS = 24 * 60 * 60 * 1000;
/** Catch-up pages never return unbounded rows. */
export const MAX_CATCHUP_EVENTS = 200;

/** Principal-counted capacity (two tabs are one person). */
export const MAX_ROOM_PARTICIPANTS = 16;
/** Socket-count backstop behind the participant cap. */
export const MAX_ROOM_SOCKETS = 32;

/**
 * Ephemeral app-state lane — the generic transient channel.
 *
 * Presence (`move`/`click_ping`/`focus`/`typing`) is a FIXED vocabulary the
 * room understands. Ephemeral is the opposite: the room validates the
 * ENVELOPE (kind shape, scope shape, byte budget, rate, TTL) and relays the
 * payload without interpreting it. Meaning belongs to the app — e.g. Plaza
 * sends `plaza.transform` with a World id as scope — while abuse resistance
 * stays in the common base: one budget, one size rule, one expiry rule for
 * every app.
 *
 * Delivery: broadcast only, newest-wins, gaps ignored, never persisted. The
 * last message per principal is ALSO kept on the socket attachment until its
 * TTL lapses so a snapshot can show it; expiry is evaluated on read, so no
 * timer exists to forget to run.
 *
 * Scope: a message WITH a scope reaches only sockets whose current scope
 * matches (a socket's scope is the scope of the last scoped ephemeral it
 * sent, else null). A message WITHOUT a scope reaches everyone. Roster and
 * join/leave stay global — scope narrows delivery, never membership.
 */
export const MAX_EPHEMERAL_PAYLOAD_BYTES = 1024;
/** `kind` is lowercase dotted (`plaza.transform`), bounded like a slug. */
export const EPHEMERAL_KIND_PATTERN = /^[a-z][a-z0-9_.:-]{0,63}$/;
/** `scope` is opaque to the room (a World id, a board id, …), bounded. */
export const EPHEMERAL_SCOPE_PATTERN = /^[A-Za-z0-9_:.=-]{1,64}$/;
/** Server-kept last-message TTL ceiling. Client-side expiry still applies. */
export const MAX_EPHEMERAL_TTL_MS = 60_000;
export const DEFAULT_EPHEMERAL_TTL_MS = 5_000;

/** How long one socket may live before it must re-authenticate. */
export const MAX_SOCKET_LIFETIME_MS = 30 * 60 * 1000;
/** Close code: reconnect and re-run the full session/guest resolution. */
export const APP_ROOM_REAUTH_CLOSE_CODE = 4001;
/** Close code: this actor lost authority; do not auto-reconnect expecting it back. */
export const APP_ROOM_REVOKED_CLOSE_CODE = 4003;

// ── Rates (room-scoped lanes live in the DO) ─────────────────────────────

/**
 * Durable ops are NEVER coalesced (coalescing a durable write is losing
 * someone's confirmed action), so over-budget ops are REFUSED, not thinned.
 * The budget is generous for collab typing (20/s sustained is far beyond
 * human authoring) while bounding the DO's fanout work.
 */
export const MAX_OPS_PER_SOCKET_PER_SECOND = 20;
/** Ephemeral presence signals reuse the coop-presence budget + coalescing. */
export const MAX_PRESENCE_PER_SOCKET_PER_SECOND = 15;

/** Account-crossing abuse budget for the shared D1 limiter (per actor). */
export const MAX_OPS_PER_ACTOR_PER_MINUTE = 600;
/** Checkpoints are seal operations; a few per minute is already generous. */
export const MAX_CHECKPOINTS_PER_ACTOR_PER_MINUTE = 6;

// ── Wire types ────────────────────────────────────────────────────────────

/** The four ephemeral presence signals, identical to coop-presence v1. */
export type AppRoomPresencePayload =
  | { type: "move"; x: number; y: number }
  | { type: "click_ping"; x: number; y: number }
  | { type: "focus"; focused: boolean; kind: "input" | "text" | "other" }
  | { type: "typing"; typing: boolean };

/** What one committed op record carries (payload stays opaque). */
export interface AppRoomOpEvent {
  /** Sequencer commit time; supplied by the room, never by the caller. */
  committed_at?: number;
  kind: "op";
  seq: number;
  operation_id: string;
  actor_id: string;
  actor_kind: "account" | "guest" | "agent";
  actor?: AppRoomActorMetadata;
  state_schema_id: string;
  room_epoch: number;
  op: unknown;
}

/** A checkpoint record: META only. Payload bytes live in the artifact store. */
export interface AppRoomCheckpointEvent {
  kind: "checkpoint";
  seq: number;
  operation_id: string;
  actor_id: string;
  base_cursor: number;
  room_epoch: number;
  state_schema_id: string;
  content_digest: string;
  byte_size: number;
  /** Present only after the D1 revision commit confirms (outbox complete). */
  revision_id: string | null;
}

export type AppRoomEvent = AppRoomOpEvent | AppRoomCheckpointEvent;

export interface AppRoomMutationInput {
  operationId: string;
  roomEpoch: number;
  stateSchemaId: string;
  op: unknown;
}

export interface AppRoomCheckpointInput {
  operationId: string;
  roomEpoch: number;
  stateSchemaId: string;
  baseCursor: number;
  payload: unknown;
}

// ── Validation ────────────────────────────────────────────────────────────

const OPERATION_ID_PATTERN =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

/** UUID operation ids: the SDK generates them; retries reuse the same one. */
export function isValidOperationId(value: unknown): value is string {
  return typeof value === "string" && OPERATION_ID_PATTERN.test(value);
}

export function isValidStateSchemaId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    new TextEncoder().encode(value).byteLength <= MAX_STATE_SCHEMA_ID_BYTES
  );
}

export function isValidRoomEpoch(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

/**
 * Key-sorted JSON so the same logical payload always digests the same, no
 * matter the key order the client happened to serialize with. JSON.stringify
 * insertion order is not a contract across engines; digest-based dedupe
 * should not inherit that accident.
 */
export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map(stableStringify).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`)
    .join(",")}}`;
}

export async function payloadDigest(value: unknown): Promise<string> {
  const bytes = new TextEncoder().encode(stableStringify(value));
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

export function payloadByteLength(value: unknown): number {
  return new TextEncoder().encode(stableStringify(value)).byteLength;
}

export type MutateParse =
  | { ok: true; value: AppRoomMutationInput }
  | { ok: false; error: string };

/**
 * Validates the mutation ENVELOPE only. `op` passes through uninterpreted —
 * validation of meaning is the app's reducer contract, not the room's.
 */
export function parseMutateBody(body: unknown): MutateParse {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "app_room_invalid_body" };
  }
  const record = body as Record<string, unknown>;
  if (record.protocol !== APP_ROOM_PROTOCOL_V1) {
    return { ok: false, error: "app_room_unknown_protocol" };
  }
  if (!isValidOperationId(record.operation_id)) {
    return { ok: false, error: "app_room_invalid_operation_id" };
  }
  if (!isValidRoomEpoch(record.room_epoch)) {
    return { ok: false, error: "app_room_invalid_room_epoch" };
  }
  if (!isValidStateSchemaId(record.state_schema_id)) {
    return { ok: false, error: "app_room_invalid_state_schema_id" };
  }
  if (record.op === undefined || record.op === null) {
    return { ok: false, error: "app_room_empty_op" };
  }
  if (payloadByteLength(record.op) > MAX_OP_PAYLOAD_BYTES) {
    return { ok: false, error: "app_room_op_too_large" };
  }
  return {
    ok: true,
    value: {
      operationId: record.operation_id,
      roomEpoch: record.room_epoch,
      stateSchemaId: record.state_schema_id,
      op: record.op,
    },
  };
}

export type CheckpointParse =
  | { ok: true; value: AppRoomCheckpointInput }
  | { ok: false; error: string };

/** Same envelope discipline for checkpoints, plus the base cursor. */
export function parseCheckpointBody(body: unknown): CheckpointParse {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "app_room_invalid_body" };
  }
  const record = body as Record<string, unknown>;
  if (record.protocol !== APP_ROOM_PROTOCOL_V1) {
    return { ok: false, error: "app_room_unknown_protocol" };
  }
  if (!isValidOperationId(record.operation_id)) {
    return { ok: false, error: "app_room_invalid_operation_id" };
  }
  if (!isValidRoomEpoch(record.room_epoch)) {
    return { ok: false, error: "app_room_invalid_room_epoch" };
  }
  if (!isValidStateSchemaId(record.state_schema_id)) {
    return { ok: false, error: "app_room_invalid_state_schema_id" };
  }
  if (!isValidRoomEpoch(record.base_cursor)) {
    return { ok: false, error: "app_room_invalid_base_cursor" };
  }
  if (record.payload === undefined || record.payload === null) {
    return { ok: false, error: "app_room_empty_payload" };
  }
  if (payloadByteLength(record.payload) > MAX_CHECKPOINT_PAYLOAD_BYTES) {
    return { ok: false, error: "app_room_payload_too_large" };
  }
  return {
    ok: true,
    value: {
      operationId: record.operation_id,
      roomEpoch: record.room_epoch,
      stateSchemaId: record.state_schema_id,
      baseCursor: record.base_cursor,
      payload: record.payload,
    },
  };
}

export interface AppRoomActorMetadata {
  kind: "ai";
  display_name: string;
  started_by: { display_name: string; animal_emoji: string };
}

/** A roster participant, as `snapshot`/`join` carry it. */
export interface AppRoomParticipant {
  actor?: AppRoomActorMetadata;
  principal_id: string;
  display_name: string;
  animal_emoji: string;
  color: string;
  role: "owner" | "editor" | "viewer";
  /** Last ephemeral presence signal, or null until one arrives. */
  presence: AppRoomPresencePayload | null;
  typing: boolean;
  /**
   * Last ephemeral app-state message, or null when none arrived or its TTL
   * lapsed. Additive: older clients ignore it.
   */
  ephemeral?: AppRoomEphemeral | null;
}

/** One relayed ephemeral app-state message, as `ephemeral` carries it. */
export interface AppRoomEphemeral {
  kind: string;
  scope: string | null;
  payload: unknown;
  /** Unix ms. The sender's clock is irrelevant — the room stamps arrival. */
  expires_at: number;
}

export interface ValidEphemeralMessage {
  kind: string;
  scope: string | null;
  payload: unknown;
  ttlMs: number;
}

/**
 * Validate an ephemeral envelope. Returns the normalized form or null —
 * never throws, never interprets the payload.
 */
export function validateEphemeralMessage(
  value: unknown,
): ValidEphemeralMessage | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const msg = value as Record<string, unknown>;
  if (typeof msg.kind !== "string" || !EPHEMERAL_KIND_PATTERN.test(msg.kind)) {
    return null;
  }
  let scope: string | null = null;
  if (msg.scope !== undefined && msg.scope !== null) {
    if (
      typeof msg.scope !== "string" ||
      !EPHEMERAL_SCOPE_PATTERN.test(msg.scope)
    ) {
      return null;
    }
    scope = msg.scope;
  }
  if (msg.payload === undefined) return null;
  if (payloadByteLength(msg.payload) > MAX_EPHEMERAL_PAYLOAD_BYTES) return null;
  let ttlMs = DEFAULT_EPHEMERAL_TTL_MS;
  if (msg.ttl_ms !== undefined && msg.ttl_ms !== null) {
    if (
      typeof msg.ttl_ms !== "number" ||
      !Number.isFinite(msg.ttl_ms) ||
      msg.ttl_ms < 0 ||
      msg.ttl_ms > MAX_EPHEMERAL_TTL_MS
    ) {
      return null;
    }
    ttlMs = Math.floor(msg.ttl_ms);
  }
  return { kind: msg.kind, scope, payload: msg.payload, ttlMs };
}

/**
 * Pick the subprotocol to echo: the supported one if offered, else none.
 * Offering something unsupported fails the client's own handshake rather
 * than being papered over.
 */
export function negotiateAppRoomSubprotocol(
  header: string | null,
): string | null {
  if (!header) return null;
  const offered = header.split(",").map((token) => token.trim());
  return offered.includes(APP_ROOM_SUBPROTOCOL_V1)
    ? APP_ROOM_SUBPROTOCOL_V1
    : null;
}
