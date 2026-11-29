/**
 * Legacy browser-state -> DataResource migration (first slice).
 *
 * A static app's saved state lives in `instance_states` as canonical
 * `BrowserStateV1` JSON. Moving the TODO board to a DataResource must not
 * silently fork it: the person sees what will move (counts and a digest, never
 * raw values), the Resource is created from exactly that board, and cutover is
 * a separate fenced step that refuses if the legacy state moved in between.
 *
 * Cutover is the authority switch. It is ONE D1 batch: the migration row
 * becomes 'cutover' under a compare-and-set, and the fenced epochs
 * (`compute_instances.data_access_epoch` and `data_resources.access_epoch`)
 * advance only if that exact compare-and-set committed. Those epochs are
 * enforced for FENCED callers only (authorize.ts checks them when a prepared
 * operation supplies a fence); a plain unfenced read is governed by the
 * authorization predicate, not by the epoch. Nothing in `instance_states` is
 * rewritten: the legacy payload stays byte-identical as the rollback source,
 * and the migration row (unique per instance while active) is what makes the
 * Resource authoritative for reads. Rollback records 'aborted' with the
 * retained `cutover_revision` and clears that authority again.
 */
import { sql } from "drizzle-orm";
import type { Database } from "../../db";
import { canonicalJson } from "../execution_contract_v1";
import { sha256OfText, utf8Bytes } from "../instance_limits";
import {
  digestBrowserState,
  encodeBrowserState,
  type BrowserStateV1,
} from "../compute_instances/browser_state";
import {
  hasBrowserStateMigrationTable,
  readInstanceState,
} from "../compute_instances/instances";
import type { BodyStore } from "../compute_instances/state_body";
import {
  DataResourceError,
  actorFence,
  recordId,
  type ResourceActor,
} from "./contract";
import { readResourceDocument } from "./documents";
import { mutateResource } from "./operations";
import { createResource } from "./repository";

/** The localStorage key the TODO app has always used for its board. */
export const TODO_BOARD_STATE_KEY = "ato.task-board.state.v1";
/** The only legacy state protocol this migration reads. */
export const LEGACY_BROWSER_STATE_PROTOCOL = "ato.materialize.browser@1";
/** The protocol the migrated Resource carries. */
export const TODO_BOARD_PROTOCOL = "todo.board@1";

/** The legacy browser snapshot of a migrated board belongs to its owner.
 * Other members use their own user-scoped Port bindings. */
export async function hasPrivateMigratedBoard(db: Database, instanceId: string) {
  if (!(await hasBrowserStateMigrationTable(db))) return false;
  const row = await db.get<{ id: string }>(sql`
    SELECT id FROM instance_data_migrations
    WHERE instance_id = ${instanceId} AND status = 'cutover'
    UNION ALL
    SELECT m.id FROM instance_data_migrations m
    JOIN compute_instances i ON i.id=m.instance_id
    JOIN compute_schema_data_ports p ON p.schema_id=i.current_schema_id
    WHERE m.instance_id = ${instanceId} AND p.protocol_ref = ${TODO_BOARD_PROTOCOL}
    LIMIT 1`);
  return Boolean(row);
}

type LegacyStateRow = {
  protocol: string;
  revision: number;
  state_json: string;
  state_digest: string;
  byte_size: number;
};

export type BrowserStateBoardSummary = {
  tasks: number;
  subtasks: number;
  archived: number;
  due_dates: number;
  columns: number;
  board_revision: number | null;
};

export type BrowserStatePreflight = {
  instance_id: string;
  state_revision: number;
  state_digest: string;
  state_byte_size: number;
  found: boolean;
  board: BrowserStateBoardSummary | null;
  board_digest: string | null;
  warnings: string[];
};

export type BrowserStatePrepare = {
  migration_id: string;
  resource_id: string;
  status: "prepared" | "cutover";
  board_digest: string;
  state_revision: number;
  revision: number;
  generation: number;
};

export type BrowserStateCutover = {
  migration_id: string;
  resource_id: string;
  status: "cutover";
  board_digest: string;
  state_revision: number;
  revision: number;
  cutover_at: number;
  /** Instance data fence after the switch. Additive. FENCED callers (prepared
   *  bindings/operations carrying `instance_epoch`) that minted their fence
   *  before the switch no longer match and are refused; unfenced reads are
   *  governed by the authoritative pointer, not by this number. */
  data_access_epoch: number;
  /** Which payload Instance reads serve from now on. Additive. */
  authoritative_source: "resource";
};

export type BrowserStateAbort = {
  migration_id: string;
  resource_id: string;
  status: "aborted";
  board_digest: string;
  state_revision: number;
  aborted_at: number;
  cutover_revision: number | null;
  aborted_before_cutover: boolean;
};

type MigrationRow = {
  id: string;
  resource_id: string;
  status: "prepared" | "cutover" | "aborted";
  board_digest: string;
  source_state_revision: number;
  cutover_revision: number | null;
  created_at: number;
  updated_at: number;
};

const MIGRATION_COLUMNS =
  "id,resource_id,status,board_digest,source_state_revision,cutover_revision,created_at,updated_at";

/** The fence that every prepared Instance operation carries (authorize.ts). */
async function readInstanceDataAccessEpoch(
  db: D1Database,
  instanceId: string,
): Promise<number> {
  const row = await db
    .prepare("SELECT data_access_epoch FROM compute_instances WHERE id=?")
    .bind(instanceId)
    .first<{ data_access_epoch: number }>();
  return row?.data_access_epoch ?? 0;
}

async function assertInstanceOwner(
  db: D1Database,
  userId: string,
  instanceId: string,
) {
  const row = await db
    .prepare(
      "SELECT id FROM compute_instances WHERE id=? AND owner_user_id=? AND status='active'",
    )
    .bind(instanceId, userId)
    .first<{ id: string }>();
  if (!row) throw new DataResourceError("instance_not_found", 404);
}

function parseBoard(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new DataResourceError("browser_state_board_invalid", 409);
  const board = value as Record<string, unknown>;
  if (
    !board.tasks ||
    typeof board.tasks !== "object" ||
    Array.isArray(board.tasks)
  )
    throw new DataResourceError("browser_state_board_invalid", 409);
  if (!Array.isArray(board.columns))
    throw new DataResourceError("browser_state_board_invalid", 409);
  return board;
}

function summarize(board: Record<string, unknown>): BrowserStateBoardSummary {
  const tasks = Object.values(
    board.tasks as Record<string, unknown>,
  ).filter(
    (task): task is Record<string, unknown> =>
      Boolean(task) && typeof task === "object" && !Array.isArray(task),
  );
  let subtasks = 0;
  let archived = 0;
  let dueDates = 0;
  for (const task of tasks) {
    if (Array.isArray(task.subtasks)) subtasks += task.subtasks.length;
    if (task.archived === true) archived += 1;
    if (typeof task.dueAt === "string" && task.dueAt) dueDates += 1;
  }
  return {
    tasks: tasks.length,
    subtasks,
    archived,
    due_dates: dueDates,
    columns: (board.columns as unknown[]).length,
    board_revision: Number.isFinite(board.revision)
      ? Number(board.revision)
      : null,
  };
}

/** Read the legacy state row and the TODO board inside it. */
export async function loadLegacyBoard(db: D1Database, instanceId: string) {
  const row = await db
    .prepare(
      "SELECT protocol,revision,state_json,state_digest,byte_size FROM instance_states WHERE instance_id=?",
    )
    .bind(instanceId)
    .first<LegacyStateRow>();
  if (!row) throw new DataResourceError("browser_state_not_found", 404);
  if (row.protocol !== LEGACY_BROWSER_STATE_PROTOCOL)
    throw new DataResourceError("browser_state_protocol_unsupported", 409);
  let state: unknown;
  try {
    state = JSON.parse(row.state_json);
  } catch {
    throw new DataResourceError("browser_state_invalid", 409);
  }
  const entries =
    state &&
    typeof state === "object" &&
    Array.isArray((state as { local_storage?: unknown }).local_storage)
      ? ((state as { local_storage: unknown[] }).local_storage as unknown[])
      : [];
  const entry = entries.find(
    (candidate): candidate is { key: string; value: string } =>
      Boolean(candidate) &&
      typeof candidate === "object" &&
      (candidate as { key?: unknown }).key === TODO_BOARD_STATE_KEY &&
      typeof (candidate as { value?: unknown }).value === "string",
  );
  if (!entry) return { row, board: null, digest: null };
  let parsed: unknown;
  try {
    parsed = JSON.parse(entry.value);
  } catch {
    throw new DataResourceError("browser_state_board_invalid", 409);
  }
  const board = parseBoard(parsed);
  return {
    row,
    board,
    digest: await sha256OfText(canonicalJson(board)),
  };
}

export async function preflightBrowserStateMigration(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
): Promise<BrowserStatePreflight> {
  await assertInstanceOwner(db, actor.userId, instanceId);
  const { row, board, digest } = await loadLegacyBoard(db, instanceId);
  const base = {
    instance_id: instanceId,
    state_revision: row.revision,
    state_digest: row.state_digest,
    state_byte_size: row.byte_size,
  };
  if (!board || !digest)
    return { ...base, found: false, board: null, board_digest: null, warnings: [] };
  const warnings: string[] = [];
  if (Number.isFinite(board.revision))
    warnings.push("legacy_board_revision_is_not_resource_revision");
  return {
    ...base,
    found: true,
    board: summarize(board),
    board_digest: digest,
    warnings,
  };
}

export async function prepareBrowserStateMigration(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  input: { display_name?: string; resource_id?: string },
): Promise<BrowserStatePrepare> {
  const preflight = await preflightBrowserStateMigration(
    db,
    actor,
    instanceId,
  );
  if (!preflight.found || !preflight.board_digest)
    throw new DataResourceError("browser_state_board_missing", 409);

  const existing = await db
    .prepare(
      "SELECT id,resource_id,status,board_digest,source_state_revision FROM instance_data_migrations WHERE instance_id=? AND status IN ('prepared','cutover')",
    )
    .bind(instanceId)
    .first<{
      id: string;
      resource_id: string;
      status: "prepared" | "cutover";
      board_digest: string;
      source_state_revision: number;
    }>();
  if (existing) {
    if (existing.board_digest !== preflight.board_digest)
      throw new DataResourceError("browser_state_changed_since_prepare", 409);
    const snapshot = await readResourceDocument(db, {
      ...actor,
      kind: "resource",
      resourceId: existing.resource_id,
    });
    return {
      migration_id: existing.id,
      resource_id: existing.resource_id,
      status: existing.status,
      board_digest: existing.board_digest,
      state_revision: existing.source_state_revision,
      revision: snapshot.revision,
      generation: snapshot.generation,
    };
  }

  const { board } = await loadLegacyBoard(db, instanceId);
  if (!board) throw new DataResourceError("browser_state_board_missing", 409);

  let resourceId = input.resource_id;
  if (resourceId) {
    // Adopting an existing Resource is only safe when it already holds exactly
    // this board; an empty or different Resource is refused rather than
    // overwritten.
    const snapshot = await readResourceDocument(db, {
      ...actor,
      kind: "resource",
      resourceId,
    });
    if (snapshot.protocol !== TODO_BOARD_PROTOCOL)
      throw new DataResourceError("migration_resource_protocol_mismatch", 409);
    if (snapshot.content_digest !== preflight.board_digest)
      throw new DataResourceError("migration_resource_mismatch", 409);
  } else {
    const created = await createResource(db, actor, {
      displayName: input.display_name ?? "TODO board",
      protocol: TODO_BOARD_PROTOCOL,
      document: board,
    });
    resourceId = created.resource_id;
  }

  const id = recordId("dmig");
  const now = Math.floor(Date.now() / 1000);
  try {
    await db
      .prepare(
        "INSERT INTO instance_data_migrations(id,instance_id,user_id,resource_id,source_protocol,source_state_revision,source_state_digest,board_digest,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?, 'prepared',?,?)",
      )
      .bind(
        id,
        instanceId,
        actor.userId,
        resourceId,
        LEGACY_BROWSER_STATE_PROTOCOL,
        preflight.state_revision,
        preflight.state_digest,
        preflight.board_digest,
        now,
        now,
      )
      .run();
  } catch (error) {
    // A concurrent prepare won the unique active-migration index; return the
    // winner instead of creating a second staged copy.
    const winner = await db
      .prepare(
        "SELECT id,resource_id,status,board_digest,source_state_revision FROM instance_data_migrations WHERE instance_id=? AND status IN ('prepared','cutover')",
      )
      .bind(instanceId)
      .first<{
        id: string;
        resource_id: string;
        status: "prepared" | "cutover";
        board_digest: string;
        source_state_revision: number;
      }>();
    if (!winner) throw error;
    const snapshot = await readResourceDocument(db, {
      ...actor,
      kind: "resource",
      resourceId: winner.resource_id,
    });
    return {
      migration_id: winner.id,
      resource_id: winner.resource_id,
      status: winner.status,
      board_digest: winner.board_digest,
      state_revision: winner.source_state_revision,
      revision: snapshot.revision,
      generation: snapshot.generation,
    };
  }

  const snapshot = await readResourceDocument(db, {
    ...actor,
    kind: "resource",
    resourceId,
  });
  return {
    migration_id: id,
    resource_id: resourceId,
    status: "prepared",
    board_digest: preflight.board_digest,
    state_revision: preflight.state_revision,
    revision: snapshot.revision,
    generation: snapshot.generation,
  };
}

/**
 * Switch authority to the prepared Resource.
 *
 * Preconditions are re-read, then committed as ONE D1 batch (a single SQLite
 * transaction). The FIRST statement is the cutover compare-and-set; the fence
 * statements after it only fire when that exact row landed, because they test
 * the marker the first statement wrote (`cutover_revision` + `updated_at`) and
 * their own current epoch. If the compare-and-set matches zero rows — a racing
 * cutover, a racing abort, or a caller that lost the row — the batch commits
 * nothing of ours: the migration row keeps whatever the winner wrote, the
 * legacy payload is untouched, and neither epoch advances.
 *
 * The legacy row is the rollback source and is never rewritten here.
 */
export async function cutoverBrowserStateMigration(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  input: {
    migration_id: string;
    expected_state_revision: number;
    expected_resource_revision: number;
  },
): Promise<BrowserStateCutover> {
  await assertInstanceOwner(db, actor.userId, instanceId);
  const migration = await db
    .prepare(
      `SELECT ${MIGRATION_COLUMNS} FROM instance_data_migrations WHERE id=? AND instance_id=?`,
    )
    .bind(input.migration_id, instanceId)
    .first<MigrationRow>();
  if (!migration) throw new DataResourceError("migration_not_found", 404);

  const snapshot = await readResourceDocument(db, {
    ...actor,
    kind: "resource",
    resourceId: migration.resource_id,
  });
  if (migration.status === "cutover") {
    // Idempotent replay: the caller must still be looking at the same state.
    if (
      snapshot.revision !== input.expected_resource_revision ||
      snapshot.content_digest !== migration.board_digest
    )
      throw new DataResourceError("migration_resource_changed", 409);
    return {
      migration_id: migration.id,
      resource_id: migration.resource_id,
      status: "cutover",
      board_digest: migration.board_digest,
      state_revision: migration.source_state_revision,
      revision: snapshot.revision,
      cutover_at: migration.updated_at,
      data_access_epoch: await readInstanceDataAccessEpoch(db, instanceId),
      authoritative_source: "resource",
    };
  }
  if (migration.status !== "prepared")
    throw new DataResourceError("migration_not_prepared", 409);

  const { row, digest } = await loadLegacyBoard(db, instanceId);
  if (
    row.revision !== input.expected_state_revision ||
    row.revision !== migration.source_state_revision ||
    !digest ||
    digest !== migration.board_digest
  )
    throw new DataResourceError("browser_state_changed_since_prepare", 409);
  if (
    snapshot.revision !== input.expected_resource_revision ||
    snapshot.content_digest !== migration.board_digest
  )
    throw new DataResourceError("migration_resource_changed", 409);

  const dataAccessEpoch = await readInstanceDataAccessEpoch(db, instanceId);
  const now = Math.floor(Date.now() / 1000);
  // Fires only when the compare-and-set above wrote THIS cutover: the marker is
  // the revision and timestamp the first statement just published, so a replay,
  // a racing winner, or a zero-row CAS leaves both epochs exactly where they
  // were.
  const cutoverMarker =
    "EXISTS (SELECT 1 FROM instance_data_migrations WHERE id=? AND status='cutover' AND cutover_revision=? AND updated_at=?)";
  const [rebind, instanceFence] = await db.batch([
    db
      .prepare(
        "UPDATE instance_data_migrations SET status='cutover', cutover_revision=?, updated_at=? WHERE id=? AND instance_id=? AND status='prepared' AND source_state_revision=? AND board_digest=?",
      )
      .bind(
        snapshot.revision,
        now,
        migration.id,
        instanceId,
        migration.source_state_revision,
        migration.board_digest,
      ),
    db
      .prepare(
        `UPDATE compute_instances SET data_access_epoch=data_access_epoch+1
          WHERE id=? AND data_access_epoch=? AND ${cutoverMarker}`,
      )
      .bind(
        instanceId,
        dataAccessEpoch,
        migration.id,
        snapshot.revision,
        now,
      ),
    db
      .prepare(
        `UPDATE data_resources SET access_epoch=access_epoch+1, updated_at=datetime('now')
          WHERE id=? AND access_epoch=? AND ${cutoverMarker}`,
      )
      .bind(
        migration.resource_id,
        snapshot.access.resource_epoch,
        migration.id,
        snapshot.revision,
        now,
      ),
  ]);
  if (!rebind.meta.changes)
    throw new DataResourceError("migration_cutover_conflict", 409);
  return {
    migration_id: migration.id,
    resource_id: migration.resource_id,
    status: "cutover",
    board_digest: migration.board_digest,
    state_revision: migration.source_state_revision,
    revision: snapshot.revision,
    cutover_at: now,
    // If another authority change advanced the Instance fence between our read
    // and the batch, that change already invalidated stale fences; report the
    // current value rather than claiming an increment we did not make.
    data_access_epoch: instanceFence.meta.changes
      ? dataAccessEpoch + 1
      : await readInstanceDataAccessEpoch(db, instanceId),
    authoritative_source: "resource",
  };
}

export type BrowserStateRollback = {
  migration_id: string;
  resource_id: string;
  status: "rolled_back";
  board_digest: string;
  state_revision: number;
  revision: number;
  generation: number;
  /** Terminal state of the migration row. Additive. */
  migration_status: "aborted";
  /** Instance data fence after the switch back. Additive. */
  data_access_epoch: number;
  /** Retained so "rolled back after cutover" is distinguishable from "aborted
   *  before cutover" (both are status='aborted'). Additive. */
  cutover_revision: number | null;
};

/**
 * Roll the Resource back to the legacy board.
 *
 * The legacy row is kept after cutover precisely so this is possible, but the
 * Resource is authoritative once it has moved past the cutover revision: those
 * writes are real, so discarding them needs an explicit re-approval. The
 * rollback itself is an ordinary new revision (history is never deleted).
 */
export async function rollbackBrowserStateMigration(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  input: { migration_id: string; confirm_divergence?: boolean },
): Promise<BrowserStateRollback> {
  await assertInstanceOwner(db, actor.userId, instanceId);
  const migration = await db
    .prepare(
      "SELECT id,resource_id,status,board_digest,source_state_revision,cutover_revision,updated_at FROM instance_data_migrations WHERE id=? AND instance_id=?",
    )
    .bind(input.migration_id, instanceId)
    .first<MigrationRow>();
  if (!migration) throw new DataResourceError("migration_not_found", 404);
  if (migration.status !== "cutover")
    throw new DataResourceError("migration_not_cutover", 409);

  const context = {
    ...actor,
    kind: "resource" as const,
    resourceId: migration.resource_id,
  };
  const snapshot = await readResourceDocument(db, context);
  const cutoverRevision = migration.cutover_revision ?? snapshot.revision;
  if (snapshot.revision > cutoverRevision && input.confirm_divergence !== true)
    throw new DataResourceError("rollback_requires_reapproval", 409);

  const { board, digest } = await loadLegacyBoard(db, instanceId);
  if (!board || !digest)
    throw new DataResourceError("browser_state_board_missing", 409);
  if (digest !== migration.board_digest)
    throw new DataResourceError("browser_state_changed_since_cutover", 409);

  const receipt = await mutateResource(db, context, {
    operation_id: `rollback:${migration.id}:${snapshot.revision}`,
    actor_fence: await actorFence(actor),
    expected_revision: snapshot.revision,
    expected_generation: snapshot.generation,
    access: snapshot.access,
    changes: { kind: "replace", value: board },
  });

  // Clearing the authority is the same one-batch shape as cutover: the row's
  // status compare-and-set comes first, the epoch advances only when it landed.
  // The row keeps `cutover_revision`, so a status read can tell a rollback
  // apart from an abort that happened before any cutover.
  const dataAccessEpoch = await readInstanceDataAccessEpoch(db, instanceId);
  const now = Math.floor(Date.now() / 1000);
  const rollbackMarker =
    "EXISTS (SELECT 1 FROM instance_data_migrations WHERE id=? AND status='aborted' AND cutover_revision IS ? AND updated_at=?)";
  const [cleared, instanceFence] = await db.batch([
    db
      .prepare(
        "UPDATE instance_data_migrations SET status='aborted', updated_at=? WHERE id=? AND instance_id=? AND status='cutover' AND cutover_revision IS ?",
      )
      .bind(now, migration.id, instanceId, migration.cutover_revision),
    db
      .prepare(
        `UPDATE compute_instances SET data_access_epoch=data_access_epoch+1
          WHERE id=? AND data_access_epoch=? AND ${rollbackMarker}`,
      )
      .bind(
        instanceId,
        dataAccessEpoch,
        migration.id,
        migration.cutover_revision,
        now,
      ),
    db
      .prepare(
        `UPDATE data_resources SET access_epoch=access_epoch+1, updated_at=datetime('now')
          WHERE id=? AND access_epoch=? AND ${rollbackMarker}`,
      )
      .bind(
        migration.resource_id,
        snapshot.access.resource_epoch,
        migration.id,
        migration.cutover_revision,
        now,
      ),
  ]);
  if (!cleared.meta.changes)
    throw new DataResourceError("migration_rollback_conflict", 409);
  return {
    migration_id: migration.id,
    resource_id: migration.resource_id,
    status: "rolled_back",
    board_digest: digest,
    state_revision: migration.source_state_revision,
    revision: receipt.revision,
    generation: receipt.generation,
    migration_status: "aborted",
    data_access_epoch: instanceFence.meta.changes
      ? dataAccessEpoch + 1
      : await readInstanceDataAccessEpoch(db, instanceId),
    cutover_revision: migration.cutover_revision,
  };
}

/**
 * Abort a staged migration so a wedged instance can prepare again.
 *
 * 'aborted' is not a cutover: the Resource was never authoritative, so nothing
 * outside the migration row changes and no epoch advances. The unique active
 * index frees, which is what makes re-prepare possible. A migration that has
 * cut over (or was rolled back after cutover, which keeps `cutover_revision`)
 * is refused: it must go through rollback, which restores the Resource content
 * and clears the authority as one governed step.
 */
export async function abortBrowserStateMigration(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  input: { migration_id?: string },
): Promise<BrowserStateAbort> {
  await assertInstanceOwner(db, actor.userId, instanceId);
  const select = `SELECT ${MIGRATION_COLUMNS} FROM instance_data_migrations WHERE instance_id=?`;
  let row: MigrationRow | null;
  if (input.migration_id !== undefined) {
    // An explicit id is authoritative: a caller that names a migration must
    // never abort a different, newer one.
    row = await db
      .prepare(`${select} AND id=?`)
      .bind(instanceId, input.migration_id)
      .first<MigrationRow>();
  } else {
    row =
      (await db
        .prepare(`${select} AND status IN ('prepared','cutover') ORDER BY rowid DESC LIMIT 1`)
        .bind(instanceId)
        .first<MigrationRow>()) ??
      (await db
        .prepare(`${select} ORDER BY rowid DESC LIMIT 1`)
        .bind(instanceId)
        .first<MigrationRow>());
  }
  if (!row) throw new DataResourceError("migration_not_found", 404);

  const aborted = (updatedAt: number): BrowserStateAbort => ({
    migration_id: row!.id,
    resource_id: row!.resource_id,
    status: "aborted",
    board_digest: row!.board_digest,
    state_revision: row!.source_state_revision,
    aborted_at: updatedAt,
    cutover_revision: null,
    aborted_before_cutover: true,
  });
  const requiresRollback = (candidate: MigrationRow) =>
    candidate.status === "cutover" || candidate.cutover_revision !== null;

  if (requiresRollback(row))
    throw new DataResourceError("migration_cutover_requires_rollback", 409);
  if (row.status === "aborted") return aborted(row.updated_at);

  const now = Math.floor(Date.now() / 1000);
  const changed = await db
    .prepare(
      "UPDATE instance_data_migrations SET status='aborted', updated_at=? WHERE id=? AND instance_id=? AND status='prepared'",
    )
    .bind(now, row.id, instanceId)
    .run();
  if (changed.meta.changes) return aborted(now);

  // Lost the compare-and-set: re-read rather than guess whether cutover or a
  // concurrent abort won it.
  const current = await db
    .prepare(`${select} AND id=?`)
    .bind(instanceId, row.id)
    .first<MigrationRow>();
  if (!current) throw new DataResourceError("migration_not_found", 404);
  if (requiresRollback(current))
    throw new DataResourceError("migration_cutover_requires_rollback", 409);
  return aborted(current.updated_at);
}

/** The latest migration for an instance, for the consent/diff UI. */
export async function browserStateMigrationStatus(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
) {
  await assertInstanceOwner(db, actor.userId, instanceId);
  const row = await db
    .prepare(
      `SELECT ${MIGRATION_COLUMNS} FROM instance_data_migrations WHERE instance_id=? ORDER BY rowid DESC LIMIT 1`,
    )
    .bind(instanceId)
    .first<MigrationRow>();
  return row
    ? {
        migration_id: row.id,
        resource_id: row.resource_id,
        status: row.status,
        board_digest: row.board_digest,
        state_revision: row.source_state_revision,
        created_at: row.created_at,
        updated_at: row.updated_at,
        /** Additive: retained after a rollback, absent before any cutover. */
        cutover_revision: row.cutover_revision,
        /** Additive: distinguishes "rolled back after cutover" from "aborted". */
        rolled_back_after_cutover:
          row.status === "aborted" && row.cutover_revision !== null,
        /** Additive: which payload reads actually serve. */
        authoritative_source: row.status === "cutover" ? "resource" : "legacy",
      }
    : { migration: null };
}

export type ActiveBrowserStateCutover = {
  migration_id: string;
  resource_id: string;
  resource_protocol: string;
  resource_revision: number;
  resource_generation: number;
  resource_digest: string;
  document_json: string;
};

/**
 * Resolve the active cutover for THIS instance only.
 *
 * There is deliberately no resource-id parameter: the authority is a row keyed
 * by instance_id, so an App cannot ask for somebody else's Resource through
 * this path. A Resource that is no longer active (or is not a document) makes
 * this return null, which keeps the read on the legacy payload instead of
 * serving from a retired backend. A D1 where the migration was never applied
 * has never cut anything over, so that case also serves legacy exactly as
 * before instead of failing.
 */
export async function readActiveBrowserStateCutover(
  db: Database,
  instanceId: string,
): Promise<ActiveBrowserStateCutover | null> {
  if (!(await hasBrowserStateMigrationTable(db))) return null;
  const row = await db.get<ActiveBrowserStateCutover>(sql`
    SELECT m.id AS migration_id, m.resource_id AS resource_id,
      r.protocol_ref AS resource_protocol,
      d.revision AS resource_revision, d.generation AS resource_generation,
      d.content_digest AS resource_digest, d.document_json AS document_json
    FROM instance_data_migrations m
    JOIN data_resources r ON r.id = m.resource_id AND r.status = 'active'
      AND r.backend_kind = 'document'
    JOIN data_document_heads h ON h.resource_id = m.resource_id
    JOIN data_document_revisions d
      ON d.id = h.head_revision_id AND d.resource_id = m.resource_id
    WHERE m.instance_id = ${instanceId} AND m.status = 'cutover'
    ORDER BY m.rowid DESC LIMIT 1`);
  return row ?? null;
}

export type AuthoritativeInstanceState = {
  source: "legacy" | "resource";
  state: BrowserStateV1;
  canonical: string;
  revision: number;
  generation: number;
  digest: string;
  byteSize: number;
  bodyKey: string | null;
  migration_id: string | null;
  resource_id: string | null;
  resource_protocol: string | null;
  resource_revision: number | null;
};

/**
 * The Instance's browser-state read, with the authority applied.
 *
 * Before a cutover (or for any instance without one) this is exactly
 * `readInstanceState`. After a cutover the migrated key's value comes from the
 * DataResource document; the legacy payload still supplies every other key and
 * is never rewritten, so it stays the rollback source. The returned
 * revision/generation stay on the legacy line because the bridge's delta
 * protocol CASes on `instance_states` — this slice switches reads only, and
 * refuses legacy writes after cutover rather than forking the authority.
 */
export async function readAuthoritativeInstanceState(
  db: Database,
  instanceId: string,
  bodyStore?: BodyStore,
): Promise<AuthoritativeInstanceState> {
  const legacy = await readInstanceState(db, instanceId, bodyStore);
  const cutover = await readActiveBrowserStateCutover(db, instanceId);
  if (!cutover || cutover.resource_protocol !== TODO_BOARD_PROTOCOL)
    return {
      source: "legacy",
      ...legacy,
      migration_id: null,
      resource_id: null,
      resource_protocol: null,
      resource_revision: null,
    };
  const entries = legacy.state.local_storage.filter(
    (entry) => entry.key !== TODO_BOARD_STATE_KEY,
  );
  entries.push({ key: TODO_BOARD_STATE_KEY, value: cutover.document_json });
  const state: BrowserStateV1 = { version: 1, local_storage: entries };
  const canonical = encodeBrowserState(state);
  return {
    source: "resource",
    state,
    canonical,
    revision: legacy.revision,
    generation: legacy.generation,
    digest: await digestBrowserState(canonical),
    byteSize: utf8Bytes(canonical),
    bodyKey: null,
    migration_id: cutover.migration_id,
    resource_id: cutover.resource_id,
    resource_protocol: cutover.resource_protocol,
    resource_revision: cutover.resource_revision,
  };
}
