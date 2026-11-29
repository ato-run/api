import { platformPorts } from "../../core/platform_ports";
/**
 * ComputeInstance-scoped shared key/value state compatible with Claude
 * Artifacts' `window.storage(..., true)` surface.
 *
 * This is NOT a localStorage alias. BrowserStateV1 keeps its existing
 * `instance_states` row and protocol; this service owns a separate table and
 * namespace. The instance id is supplied only by the already-authorized app
 * host and is never accepted from application JavaScript.
 *
 * ## Why there is a fence
 *
 * The API this imitates writes a WHOLE DOCUMENT under one key. The app the
 * compatibility exists for reads `haikukai:v1`, merges into it in its own
 * code, and writes the merged document back. Two people saving from the same
 * read is the ORDINARY case, and "the later statement wins" means the second
 * save erases the first person's edit while both browsers report success.
 *
 * So every write carries the revision the writer's value was BUILT FROM, and a
 * write whose base is no longer current is refused. `window.storage.set` has
 * no revision argument and never grows one — the base comes from the bridge,
 * which remembers what it last handed THIS page for THIS key. See
 * `claude_storage_bridge.ts` for why "what the page was handed" and "the
 * newest revision the client has seen" must not be the same number.
 *
 * ## What the fence deliberately does not do
 *
 * It does not merge. A refused write is an error the application sees; the
 * platform never re-runs an app's `mergeData` on its behalf, because the
 * platform does not know what that function means.
 */

export const CLAUDE_STORAGE_PROTOCOL =
  "ato.browser.instance-state/claude-storage@1";

/** Claude permits keys under 200 characters. */
export const MAX_CLAUDE_STORAGE_KEY_CHARS = 199;
/**
 * D1 rows are capped at 2,000,000 bytes, so keep a conservative 1 MiB ceiling
 * instead of advertising Claude's larger native value limit and then failing
 * below it at the storage backend.
 */
export const MAX_CLAUDE_STORAGE_VALUE_BYTES = 1024 * 1024;
/**
 * Rows per instance, tombstones included. A deleted key keeps its slot because
 * its revision line has to survive the delete; 4096 distinct keys is generous
 * for an app that addresses one document.
 */
export const MAX_CLAUDE_STORAGE_ITEMS = 4096;
/** Bounded so a client cannot use it as a second value channel. */
export const MAX_CLAUDE_STORAGE_WRITE_ID_CHARS = 64;

const encoder = new TextEncoder();

/** `0` means "this key has never existed", which is a base a write may hold. */
export const NO_REVISION = 0;

export type ClaudeStorageOperation =
  | { operation: "get"; key: string; shared: true }
  | {
      operation: "set";
      key: string;
      value: string;
      shared: true;
      expectedRevision: number | null;
      writeId: string | null;
    }
  | {
      operation: "delete";
      key: string;
      shared: true;
      expectedRevision: number | null;
      writeId: string | null;
    }
  | { operation: "list"; prefix: string; shared: true };

export type ClaudeStorageParseResult =
  | { ok: true; value: ClaudeStorageOperation }
  | { ok: false; code: string };

function validKey(key: string): boolean {
  return (
    key.length > 0 &&
    key.length <= MAX_CLAUDE_STORAGE_KEY_CHARS &&
    !/[\s\\/'"]/.test(key)
  );
}

/** Absent and `null` both mean "unfenced"; anything else must be a revision. */
function parseFence(
  record: Record<string, unknown>,
): { ok: true; expectedRevision: number | null } | { ok: false } {
  const raw = record.expected_revision;
  if (raw === undefined || raw === null)
    return { ok: true, expectedRevision: null };
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0)
    return { ok: false };
  return { ok: true, expectedRevision: raw };
}

function parseWriteId(
  record: Record<string, unknown>,
): { ok: true; writeId: string | null } | { ok: false } {
  const raw = record.write_id;
  if (raw === undefined || raw === null) return { ok: true, writeId: null };
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    raw.length > MAX_CLAUDE_STORAGE_WRITE_ID_CHARS ||
    !/^[A-Za-z0-9_-]+$/.test(raw)
  )
    return { ok: false };
  return { ok: true, writeId: raw };
}

export function parseClaudeStorageRequest(
  body: unknown,
): ClaudeStorageParseResult {
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    return { ok: false, code: "claude_storage_request_shape" };
  }
  const record = body as Record<string, unknown>;
  if (record.protocol !== CLAUDE_STORAGE_PROTOCOL) {
    return { ok: false, code: "claude_storage_protocol" };
  }
  // Only ComputeInstance-shared state exists. Personal scope must not silently
  // fall through to shared state.
  if (record.shared !== true) {
    return { ok: false, code: "claude_storage_scope_unsupported" };
  }
  if (
    record.operation !== "get" &&
    record.operation !== "set" &&
    record.operation !== "delete" &&
    record.operation !== "list"
  ) {
    return { ok: false, code: "claude_storage_operation" };
  }
  if (record.operation === "list") {
    const prefix = record.prefix === undefined ? "" : record.prefix;
    if (typeof prefix !== "string") {
      return { ok: false, code: "claude_storage_prefix" };
    }
    if (prefix && !validKey(prefix)) {
      return { ok: false, code: "claude_storage_key" };
    }
    return { ok: true, value: { operation: "list", prefix, shared: true } };
  }
  if (typeof record.key !== "string" || !validKey(record.key)) {
    return { ok: false, code: "claude_storage_key" };
  }
  if (record.operation === "get") {
    return {
      ok: true,
      value: { operation: "get", key: record.key, shared: true },
    };
  }

  const fence = parseFence(record);
  if (!fence.ok) return { ok: false, code: "claude_storage_expected_revision" };
  const write = parseWriteId(record);
  if (!write.ok) return { ok: false, code: "claude_storage_write_id" };

  if (record.operation === "delete") {
    return {
      ok: true,
      value: {
        operation: "delete",
        key: record.key,
        shared: true,
        expectedRevision: fence.expectedRevision,
        writeId: write.writeId,
      },
    };
  }
  if (typeof record.value !== "string") {
    return { ok: false, code: "claude_storage_value" };
  }
  if (encoder.encode(record.value).length > MAX_CLAUDE_STORAGE_VALUE_BYTES) {
    return { ok: false, code: "claude_storage_value_too_large" };
  }
  return {
    ok: true,
    value: {
      operation: "set",
      key: record.key,
      value: record.value,
      shared: true,
      expectedRevision: fence.expectedRevision,
      writeId: write.writeId,
    },
  };
}

export interface ClaudeStorageValue {
  key: string;
  /** `null` is an absent key — either never written, or a tombstone. */
  value: string | null;
  shared: true;
  /** `0` when the key has never existed. */
  revision: number;
}

interface StorageRow {
  value: string | null;
  revision: number;
  last_write_id: string | null;
}

async function readRow(
  d1: D1Database,
  instanceId: string,
  key: string,
): Promise<StorageRow | null> {
  return await d1
    .prepare(
      `SELECT value, revision, last_write_id
         FROM instance_shared_storage
        WHERE compute_instance_id = ? AND storage_key = ?
        LIMIT 1`,
    )
    .bind(instanceId, key)
    .first<StorageRow>();
}

/**
 * Read one key.
 *
 * A tombstone and a key that never existed both read as absent — the
 * difference is only the revision, which is what a later write is fenced on.
 */
export async function getSharedStorageValue(
  d1: D1Database,
  instanceId: string,
  key: string,
): Promise<ClaudeStorageValue> {
  const row = await readRow(d1, instanceId, key);
  return {
    key,
    value: row?.value ?? null,
    shared: true,
    revision: row?.revision ?? NO_REVISION,
  };
}

export type ClaudeStorageWriteResult =
  | { ok: true; value: ClaudeStorageValue; idempotentReplay: boolean }
  | { ok: false; code: "claude_storage_quota_exceeded" }
  | {
      ok: false;
      code: "claude_storage_conflict";
      currentRevision: number;
    };

const ACCOUNT_USED_BYTES = `
  (SELECT COALESCE(SUM(s.byte_size), 0)
     FROM instance_states s
     JOIN compute_instances ci ON ci.id = s.instance_id
    WHERE ci.owner_user_id = (
      SELECT owner_user_id FROM compute_instances WHERE id = ?
    ) AND ci.status <> 'deleted')
  + (SELECT COALESCE(SUM(r.byte_size), 0)
       FROM instance_state_slots sl
       JOIN instance_state_revisions r ON r.id = sl.head_revision_id
       JOIN compute_instances ci2 ON ci2.id = sl.compute_instance_id
      WHERE ci2.owner_user_id = (
        SELECT owner_user_id FROM compute_instances WHERE id = ?
      ) AND ci2.status <> 'deleted')
  + (SELECT COALESCE(SUM(cs.byte_size), 0)
       FROM instance_shared_storage cs
       JOIN compute_instances ci3 ON ci3.id = cs.compute_instance_id
      WHERE ci3.owner_user_id = (
        SELECT owner_user_id FROM compute_instances WHERE id = ?
      ) AND ci3.status <> 'deleted')`;

// Optional Public capability fence. The first parameter is NULL for account
// members; otherwise the exact Invite+principal+Instance relation and live
// lifetime are evaluated inside the same statement that advances revision.
// The catalogue predicate is resolved per call, before the statement is built:
// a distribution without a catalogue answers a fail-closed predicate, so a
// catalogue-reserved Invite is never valid there.
async function publicAuthorityFence(): Promise<string> {
  const invitePredicate =
    await platformPorts().listing.publicInvitePredicate("invite");
  return `
  (? IS NULL OR EXISTS (
    SELECT 1 FROM app_invites invite
    WHERE invite.id = ?
      AND (invite.access_model IN ('public', 'public_link') OR (
           invite.access_model IS NULL AND invite.mode = 'shared_instance'))
      AND (
        (invite.mode = 'shared_instance' AND invite.source_instance_id = ?)
        OR
        (invite.access_model IN ('public', 'public_link')
         AND invite.mode = 'separate_copy'
         AND EXISTS (
           SELECT 1 FROM public_invite_instances public_instance
           WHERE public_instance.invite_id = invite.id
             AND public_instance.principal_id = ?
             AND public_instance.instance_id = ?
         ))
      )
      AND ${invitePredicate}
      AND invite.revoked_at IS NULL
      AND (invite.expires_at IS NULL OR (
        julianday(invite.expires_at) IS NOT NULL
        AND julianday('now') < julianday(invite.expires_at)
      ))
  ))`;
}

/**
 * Write one key, or refuse.
 *
 * `expectedRevision` is the revision the value was built from: `0` for "this
 * key did not exist", `null` for "the caller has no base", which is an
 * unconditional last-writer-wins write. `null` is not a loophole the app
 * chooses — the bridge sends it only when the page never read the key, and a
 * page that never read cannot be losing an update it merged.
 *
 * `writeId` closes the other hole: a write that COMMITTED but whose response
 * was lost must be retryable. Replaying the id that produced the current
 * revision is answered as the success it already was, rather than as a
 * conflict against the writer's own write.
 */
export async function setSharedStorageValue(
  d1: D1Database,
  input: {
    instanceId: string;
    key: string;
    value: string | null;
    expectedRevision: number | null;
    writeId: string | null;
    quotaBytes: number;
    publicInviteAuthority?: { inviteId: string; guestId: string };
  },
): Promise<ClaudeStorageWriteResult> {
  const byteSize =
    input.value === null ? 0 : encoder.encode(input.value).length;
  const now = new Date().toISOString();

  const existing = await readRow(d1, input.instanceId, input.key);
  if (input.writeId && existing && existing.last_write_id === input.writeId) {
    // This exact write is already in the table. Retrying it is not a second
    // write, and it is certainly not a conflict with itself.
    return {
      ok: true,
      idempotentReplay: true,
      value: {
        key: input.key,
        value: existing.value,
        shared: true,
        revision: existing.revision,
      },
    };
  }

  const publicAuthority = await publicAuthorityFence();
  // Update first, with the fence and the quota in the SAME statement: two
  // requests cannot both pass a read-only check and then both write, and a
  // replacement is charged only its byte delta.
  const updated = await d1
    .prepare(
      `UPDATE instance_shared_storage
          SET value = ?, byte_size = ?, revision = revision + 1,
              last_write_id = ?, updated_at = ?
        WHERE compute_instance_id = ? AND storage_key = ?
          AND (? IS NULL OR revision = ?)
          AND ${publicAuthority}
          AND (${ACCOUNT_USED_BYTES}) - byte_size + ? <= ?
      RETURNING revision`,
    )
    .bind(
      input.value,
      byteSize,
      input.writeId,
      now,
      input.instanceId,
      input.key,
      input.expectedRevision,
      input.expectedRevision,
      input.publicInviteAuthority?.inviteId ?? null,
      input.publicInviteAuthority?.inviteId ?? "",
      input.instanceId,
      input.publicInviteAuthority?.guestId ?? "",
      input.instanceId,
      input.instanceId,
      input.instanceId,
      input.instanceId,
      byteSize,
      input.quotaBytes,
    )
    .first<{ revision: number }>();
  if (updated) {
    return {
      ok: true,
      idempotentReplay: false,
      value: {
        key: input.key,
        value: input.value,
        shared: true,
        revision: updated.revision,
      },
    };
  }

  // No row to update. A caller holding a base above "never existed" is
  // fenced out here rather than creating the key it thought it was replacing.
  if (
    input.expectedRevision !== null &&
    input.expectedRevision !== NO_REVISION
  ) {
    return await refusal(d1, input);
  }

  const inserted = await d1
    .prepare(
      `INSERT INTO instance_shared_storage
        (compute_instance_id, storage_key, value, byte_size, revision,
         last_write_id, updated_at)
       SELECT ?, ?, ?, ?, 1, ?, ?
        WHERE ${publicAuthority}
          AND (${ACCOUNT_USED_BYTES}) + ? <= ?
          AND (SELECT COUNT(*) FROM instance_shared_storage
                WHERE compute_instance_id = ?) < ?
       ON CONFLICT (compute_instance_id, storage_key) DO NOTHING
       RETURNING revision`,
    )
    .bind(
      input.instanceId,
      input.key,
      input.value,
      byteSize,
      input.writeId,
      now,
      input.publicInviteAuthority?.inviteId ?? null,
      input.publicInviteAuthority?.inviteId ?? "",
      input.instanceId,
      input.publicInviteAuthority?.guestId ?? "",
      input.instanceId,
      input.instanceId,
      input.instanceId,
      input.instanceId,
      byteSize,
      input.quotaBytes,
      input.instanceId,
      MAX_CLAUDE_STORAGE_ITEMS,
    )
    .first<{ revision: number }>();
  if (inserted) {
    return {
      ok: true,
      idempotentReplay: false,
      value: {
        key: input.key,
        value: input.value,
        shared: true,
        revision: inserted.revision,
      },
    };
  }

  // Either the quota refused it, or somebody inserted the row first. A fenced
  // caller must hear about the latter as a conflict; an unfenced one retries
  // as an update, because last-writer-wins is exactly what it asked for.
  const raced = await readRow(d1, input.instanceId, input.key);
  if (raced && input.expectedRevision === null) {
    return await setSharedStorageValue(d1, {
      ...input,
      expectedRevision: raced.revision,
    });
  }
  return await refusal(d1, input);
}

/**
 * Why a guarded write matched nothing.
 *
 * Two predicates guard every write — the fence and the quota — and a statement
 * that matches nothing does not say which refused it. Asking that question
 * matters: a conflict means "re-read and decide", while a quota means "no
 * amount of re-reading will help". So the revision is re-read and compared
 * against the base the writer held; if the base was still current, the fence
 * was not what stopped it.
 *
 * It re-reads rather than reusing the row read before the write: that row is
 * from before the statement that failed, and the question here is what is true
 * NOW.
 */
async function refusal(
  d1: D1Database,
  input: { instanceId: string; key: string; expectedRevision: number | null },
): Promise<ClaudeStorageWriteResult> {
  const row = await readRow(d1, input.instanceId, input.key);
  const current = row?.revision ?? NO_REVISION;
  if (input.expectedRevision === null || input.expectedRevision === current)
    return { ok: false, code: "claude_storage_quota_exceeded" };
  return {
    ok: false,
    code: "claude_storage_conflict",
    currentRevision: current,
  };
}

/**
 * Delete one key, leaving a tombstone.
 *
 * The row stays so `revision` keeps climbing. Dropping it would restart the
 * next create at 1, and a client still holding revision 1 from before the
 * delete would pass a fence that ought to refuse it.
 */
export async function deleteSharedStorageValue(
  d1: D1Database,
  input: {
    instanceId: string;
    key: string;
    expectedRevision: number | null;
    writeId: string | null;
    quotaBytes: number;
    publicInviteAuthority?: { inviteId: string; guestId: string };
  },
): Promise<
  | { ok: true; key: string; deleted: boolean; shared: true; revision: number }
  | { ok: false; code: "claude_storage_conflict"; currentRevision: number }
  | { ok: false; code: "claude_storage_quota_exceeded" }
> {
  const before = await readRow(d1, input.instanceId, input.key);
  // Deleting a key that is already absent is not an error, and must not mint a
  // tombstone for a key nobody ever wrote.
  if (!before) {
    if (
      input.expectedRevision !== null &&
      input.expectedRevision !== NO_REVISION
    )
      return {
        ok: false,
        code: "claude_storage_conflict",
        currentRevision: NO_REVISION,
      };
    return {
      ok: true,
      key: input.key,
      deleted: false,
      shared: true,
      revision: NO_REVISION,
    };
  }
  const result = await setSharedStorageValue(d1, {
    instanceId: input.instanceId,
    key: input.key,
    value: null,
    expectedRevision: input.expectedRevision,
    writeId: input.writeId,
    quotaBytes: input.quotaBytes,
    publicInviteAuthority: input.publicInviteAuthority,
  });
  if (!result.ok) return result;
  return {
    ok: true,
    key: input.key,
    // Whether this call is what removed the value, rather than whether the key
    // is absent now — a replayed delete reports the same answer it first gave.
    deleted: before.value !== null && !result.idempotentReplay,
    shared: true,
    revision: result.value.revision,
  };
}

/** Live keys only: a tombstone is an absent key, and must not be listed. */
export async function listSharedStorageKeys(
  d1: D1Database,
  instanceId: string,
  prefix: string,
): Promise<{ keys: string[]; prefix: string; shared: true }> {
  const rows = await d1
    .prepare(
      `SELECT storage_key
         FROM instance_shared_storage
        WHERE compute_instance_id = ? AND value IS NOT NULL
        ORDER BY storage_key
        LIMIT ?`,
    )
    .bind(instanceId, MAX_CLAUDE_STORAGE_ITEMS + 1)
    .all<{ storage_key: string }>();
  return {
    keys: rows.results
      .map((row) => row.storage_key)
      .filter((key) => key.startsWith(prefix)),
    prefix,
    shared: true,
  };
}
