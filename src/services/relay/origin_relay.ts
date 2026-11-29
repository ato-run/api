/**
 * Outbound relay (G4): the hosted side.
 *
 * The relay never executes a DataResource request. It stores the opaque
 * envelopes an origin (a selfhost Coordinator) has not fetched yet and the
 * replies it produced in D1 (0416): the submit, the origin's /next poll and its
 * /replies post can land on different isolates, so in-memory state would lose
 * the reply. D1 also keeps the origin registration (owner, token hash, fencing
 * epoch) and, since 0415, the relay-only data capability the origin verifies.
 *
 * Opaque means: the relay does not parse, validate, log or store the payload
 * anywhere durable. Its only decisions are ownership, token validity, the
 * origin epoch and queue/reply bookkeeping.
 */

import { z } from "zod";
import { sha256Digest } from "../static_web/contract";
import { DataResourceError } from "../data_resources/contract";

/** A relayed envelope is small; a bigger one is refused rather than buffered. */
export const MAX_ENVELOPE_BYTES = 256 * 1024;
/** Replies are result-sized, not payload-sized. */
export const MAX_REPLY_BYTES = 256 * 1024;
/** Bounded per origin so an origin that stops polling cannot grow memory. */
export const MAX_PENDING_PER_ORIGIN = 32;

type PendingEnvelope = {
  request_id: string;
  origin_epoch: number;
  envelope: string;
};

/** A claim older than this is retaken; the origin may have died mid-answer. */
const CLAIM_RETRY_SECONDS = 120;
/** Answered rows stay readable for a bounded time, then are swept. */
const ANSWER_TTL_SECONDS = 3600;

const envelopeId = () => "re_" + crypto.randomUUID().replaceAll("-", "");
const ageClause = (seconds: number) => "-" + seconds + " seconds";
const OPEN_CLAUSE =
  "(status='pending' OR (status='claimed' AND claimed_at < datetime('now',?)))";

type OriginRow = {
  id: string;
  user_id: string;
  token_hash: string;
  origin_epoch: number;
  revoked_at: string | null;
  data_capability: string | null;
  data_capability_updated_at: string | null;
};

/**
 * A relay-only data capability is presented as a bearer inside an envelope, so
 * it must be header-safe and bounded. It is never echoed back to a client.
 */
const dataCapability = z
  .string()
  .min(16)
  .max(512)
  .regex(/^[\x21-\x7e]+$/);

function originId() {
  return `relay_${crypto.randomUUID().replaceAll("-", "")}`;
}

export async function createRelayOrigin(
  db: D1Database,
  userId: string,
  originEpoch: number,
) {
  if (!Number.isInteger(originEpoch) || originEpoch < 0)
    throw new DataResourceError("invalid_origin_epoch", 400);
  const id = originId();
  const token = `ato_relay_${crypto.randomUUID().replaceAll("-", "")}${crypto.randomUUID().replaceAll("-", "")}`;
  const tokenHash = await sha256Digest(token);
  await db
    .prepare(
      "INSERT INTO data_relay_origins(id,user_id,token_hash,origin_epoch) VALUES (?,?,?,?)",
    )
    .bind(id, userId, tokenHash, originEpoch)
    .run();
  return { origin_id: id, token, origin_epoch: originEpoch };
}

async function originById(db: D1Database, id: string) {
  return db
    .prepare(
      "SELECT id,user_id,token_hash,origin_epoch,revoked_at,data_capability,data_capability_updated_at FROM data_relay_origins WHERE id=?",
    )
    .bind(id)
    .first<OriginRow>();
}

async function requireOwner(db: D1Database, userId: string, id: string) {
  const origin = await originById(db, id);
  if (!origin || origin.revoked_at) throw new DataResourceError("relay_origin_not_found", 404);
  if (origin.user_id !== userId) throw new DataResourceError("relay_origin_not_found", 404);
  return origin;
}

/** Origin-side authentication: the token hash, the revocation and the epoch. */
export async function authenticateRelayOrigin(
  db: D1Database,
  id: string,
  token: string,
) {
  const origin = await originById(db, id);
  if (!origin || origin.revoked_at) throw new DataResourceError("relay_origin_not_found", 404);
  const hash = await sha256Digest(token);
  if (hash !== origin.token_hash)
    throw new DataResourceError("relay_origin_unauthorized", 401);
  return origin;
}

export async function submitRelayEnvelope(
  db: D1Database,
  userId: string,
  id: string,
  input: { request_id: string; origin_epoch: number; envelope: string },
) {
  const origin = await requireOwner(db, userId, id);
  if (!input.request_id || input.request_id.length > 128)
    throw new DataResourceError("invalid_request_id", 400);
  if (input.origin_epoch !== origin.origin_epoch)
    throw new DataResourceError("origin_epoch_mismatch", 409);
  if (
    typeof input.envelope !== "string" ||
    new TextEncoder().encode(input.envelope).byteLength > MAX_ENVELOPE_BYTES
  )
    throw new DataResourceError("relay_envelope_too_large", 413);
  const open = await db
    .prepare(
      "SELECT count(*) AS open FROM data_relay_envelopes WHERE origin_id=? AND status IN ('pending','claimed')",
    )
    .bind(id)
    .first<{ open: number }>();
  if ((open?.open ?? 0) >= MAX_PENDING_PER_ORIGIN)
    throw new DataResourceError("relay_queue_full", 429);
  // Sweep a bounded number of answered rows on the write path; no cron needed.
  await db
    .prepare(
      "DELETE FROM data_relay_envelopes WHERE origin_id=? AND status='answered' AND answered_at < datetime('now',?)",
    )
    .bind(id, ageClause(ANSWER_TTL_SECONDS))
    .run();
  await db
    .prepare(
      "INSERT INTO data_relay_envelopes(id,origin_id,user_id,request_id,origin_epoch,envelope) VALUES (?,?,?,?,?,?) ON CONFLICT(origin_id,request_id) DO NOTHING",
    )
    .bind(
      envelopeId(),
      id,
      userId,
      input.request_id,
      input.origin_epoch,
      input.envelope,
    )
    .run();
  return { status: "queued" };
}

/** Origin poll. Returns the next opaque envelope, or null when nothing waits. */
export async function nextRelayEnvelope(
  db: D1Database,
  id: string,
  token: string,
) {
  await authenticateRelayOrigin(db, id, token);
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const row = await db
      .prepare(
        "SELECT id,request_id,origin_epoch,envelope FROM data_relay_envelopes WHERE origin_id=? AND " +
          OPEN_CLAUSE +
          " ORDER BY created_at,id LIMIT 1",
      )
      .bind(id, ageClause(CLAIM_RETRY_SECONDS))
      .first<{
        id: string;
        request_id: string;
        origin_epoch: number;
        envelope: string;
      }>();
    if (!row) return null;
    const claimed = await db
      .prepare(
        "UPDATE data_relay_envelopes SET status='claimed',claimed_at=datetime('now') WHERE id=? AND " +
          OPEN_CLAUSE,
      )
      .bind(row.id, ageClause(CLAIM_RETRY_SECONDS))
      .run();
    if ((claimed.meta.changes ?? 0) > 0)
      return {
        request_id: row.request_id,
        origin_epoch: row.origin_epoch,
        envelope: row.envelope,
      };
  }
  return null;
}

export async function submitRelayReply(
  db: D1Database,
  id: string,
  token: string,
  input: { request_id: string; reply: string },
) {
  await authenticateRelayOrigin(db, id, token);
  if (!input.request_id || input.request_id.length > 128)
    throw new DataResourceError("invalid_request_id", 400);
  if (
    typeof input.reply !== "string" ||
    new TextEncoder().encode(input.reply).byteLength > MAX_REPLY_BYTES
  )
    throw new DataResourceError("relay_reply_too_large", 413);
  const updated = await db
    .prepare(
      "UPDATE data_relay_envelopes SET status='answered',reply=?,answered_at=datetime('now') WHERE origin_id=? AND request_id=?",
    )
    .bind(input.reply, id, input.request_id)
    .run();
  if ((updated.meta.changes ?? 0) === 0)
    throw new DataResourceError("relay_request_not_found", 404);
  return { status: "recorded" };
}

/** Client poll for the origin's reply. */
export async function getRelayReply(
  db: D1Database,
  userId: string,
  id: string,
  requestId: string,
) {
  await requireOwner(db, userId, id);
  const row = await db
    .prepare(
      "SELECT reply FROM data_relay_envelopes WHERE origin_id=? AND request_id=? AND status='answered'",
    )
    .bind(id, requestId)
    .first<{ reply: string | null }>();
  if (!row || row.reply === null)
    throw new DataResourceError("relay_reply_pending", 404);
  return { request_id: requestId, reply: row.reply };
}

/**
 * Store the capability an origin verifies for relayed data requests (D-2). The
 * hosted side only holds it so it can present it inside an envelope; it is
 * write-only through the API, and deleting the origin clears it.
 */
export async function setRelayOriginCapability(
  db: D1Database,
  userId: string,
  id: string,
  input: { capability: string },
) {
  const origin = await requireOwner(db, userId, id);
  const parsed = dataCapability.safeParse(input.capability);
  if (!parsed.success)
    throw new DataResourceError("invalid_data_capability", 400);
  const row = await db
    .prepare(
      "UPDATE data_relay_origins SET data_capability=?,data_capability_updated_at=datetime('now') WHERE id=? RETURNING data_capability_updated_at",
    )
    .bind(parsed.data, origin.id)
    .first<{ data_capability_updated_at: string }>();
  if (!row) throw new DataResourceError("relay_origin_not_found", 404);
  return {
    origin_id: origin.id,
    has_capability: true,
    data_capability_updated_at: row.data_capability_updated_at,
  };
}

/**
 * The caller's live origins, for the consent surface. Deliberately no token,
 * no capability and no capability fingerprint: the browser needs presence, not
 * material it could present.
 */
export async function listRelayOrigins(db: D1Database, userId: string) {
  const rows = await db
    .prepare(
      `SELECT id,origin_epoch,created_at,
        CASE WHEN data_capability IS NULL THEN 0 ELSE 1 END AS has_capability
      FROM data_relay_origins WHERE user_id=? AND revoked_at IS NULL
      ORDER BY created_at,id`,
    )
    .bind(userId)
    .all<{
      id: string;
      origin_epoch: number;
      created_at: string;
      has_capability: number;
    }>();
  return {
    origins: rows.results.map((row) => ({
      origin_id: row.id,
      origin_epoch: row.origin_epoch,
      created_at: row.created_at,
      has_capability: row.has_capability === 1,
    })),
  };
}

export async function revokeRelayOrigin(
  db: D1Database,
  userId: string,
  id: string,
) {
  const origin = await requireOwner(db, userId, id);
  // The capability goes with the origin: a revoke must not leave a credential
  // that still authenticates at the Coordinator.
  await db
    .prepare(
      "UPDATE data_relay_origins SET revoked_at=datetime('now'),data_capability=NULL,data_capability_updated_at=datetime('now') WHERE id=?",
    )
    .bind(origin.id)
    .run();
  await db
    .prepare("DELETE FROM data_relay_envelopes WHERE origin_id=?")
    .bind(origin.id)
    .run();
  return { status: "revoked" };
}

/**
 * Test-only no-op kept for the existing suites. The queue is D1 rows and each
 * test gets isolated storage, so there is no in-memory state to forget.
 */
export function resetRelayStateForTests() {}
