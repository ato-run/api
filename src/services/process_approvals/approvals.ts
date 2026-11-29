/**
 * Which process Apps may be formed and run (ato-api#631).
 *
 * Satisfying a Capsule Contract says a computation is the same resumable
 * point; it does not say that an App may run on shared compute. That judgement
 * is made about the App — its Compute — by operators, from review, community
 * reports and crawling, and it is independent of updates:
 *
 *   source_archive  First admission. The exact archive of a new App's first
 *                   process build. Only an approved archive may request
 *                   `process_workspace` for a Compute that is not approved.
 *   application     The App (Compute). While approved, every version its owner
 *                   builds is admitted and may run and be adopted at once; no
 *                   version waits for a second approval. Revoking it stops the
 *                   next start, listing and Add of that App.
 *
 * Neither is a repository, branch or App name. Approvals are written by
 * operators only; no user-facing route reaches the write functions below.
 */

import { and, eq, isNull, sql } from "drizzle-orm";
import { ulid } from "ulid";

import type { Database } from "../../db";
import { computeSchemaKinds, computeSchemas } from "../../db/schema";
import {
  processApplicationApprovals,
  processApprovalRequests,
  processImplementationApprovals,
} from "../../db/process_execution_schema";

export type ApprovalKind = "source_archive";

const DIGEST = /^sha256:[0-9a-f]{64}$/;

export function isApprovalDigest(value: string): boolean {
  return DIGEST.test(value);
}

export async function isApproved(
  db: Database,
  kind: ApprovalKind,
  digest: string,
): Promise<boolean> {
  if (!isApprovalDigest(digest)) return false;
  const [row] = await db
    .select({ id: processImplementationApprovals.id })
    .from(processImplementationApprovals)
    .where(
      and(
        eq(processImplementationApprovals.kind, kind),
        eq(processImplementationApprovals.digest, digest),
        isNull(processImplementationApprovals.revokedAt),
      ),
    )
    .limit(1);
  return Boolean(row);
}

export async function isApplicationApproved(
  db: Database,
  computeId: string,
): Promise<boolean> {
  const [row] = await db
    .select({ id: processApplicationApprovals.id })
    .from(processApplicationApprovals)
    .where(
      and(
        eq(processApplicationApprovals.computeId, computeId),
        isNull(processApplicationApprovals.revokedAt),
      ),
    )
    .limit(1);
  return Boolean(row);
}

export type ProcessRunnable =
  | { ok: true }
  | {
      ok: false;
      error: "compute_schema_not_found" | "process_application_not_approved";
    };

/** The same live approval fence for point reads and SQL-filtered catalogues. */
export function processRunnableSqlPredicate() {
  return sql<boolean>`(
    NOT EXISTS (SELECT 1 FROM ${computeSchemaKinds}
      WHERE ${computeSchemaKinds.computeSchemaId} = ${computeSchemas.id}
        AND ${computeSchemaKinds.kind} = 'process')
    OR EXISTS (SELECT 1 FROM ${processApplicationApprovals}
      WHERE ${processApplicationApprovals.computeId} = ${computeSchemas.computeId}
        AND ${processApplicationApprovals.revokedAt} IS NULL)
  )`.mapWith(Boolean);
}

/**
 * May this schema start if an Instance is on it? A Static schema has nothing
 * to judge; a process schema runs while its App is approved.
 */
export async function checkProcessRunnable(
  db: Database,
  computeSchemaId: string,
): Promise<ProcessRunnable> {
  const [schema] = await db
    .select({
      runnable: processRunnableSqlPredicate(),
    })
    .from(computeSchemas)
    .where(eq(computeSchemas.id, computeSchemaId))
    .limit(1);
  if (!schema) return { ok: false, error: "compute_schema_not_found" };
  return schema.runnable
    ? { ok: true }
    : { ok: false, error: "process_application_not_approved" };
}

export type ApplicationApprovalView = {
  id: string;
  compute_id: string;
  note: string | null;
  approved_by: string;
  created_at: string;
  revoked_at: string | null;
  revoked_by: string | null;
};

function applicationViewOf(
  row: typeof processApplicationApprovals.$inferSelect,
): ApplicationApprovalView {
  return {
    id: row.id,
    compute_id: row.computeId,
    note: row.note,
    approved_by: row.approvedBy,
    created_at: row.createdAt,
    revoked_at: row.revokedAt,
    revoked_by: row.revokedBy,
  };
}

/** Approve an App, or return the live approval that already covers it. */
export async function approveApplication(
  db: Database,
  input: { computeId: string; note?: string | null; actor: string },
): Promise<ApplicationApprovalView> {
  await db
    .insert(processApplicationApprovals)
    .values({
      id: `papp_${ulid()}`,
      computeId: input.computeId,
      note: input.note ?? null,
      approvedBy: input.actor,
      createdAt: new Date().toISOString(),
    })
    .onConflictDoNothing();
  const [live] = await db
    .select()
    .from(processApplicationApprovals)
    .where(
      and(
        eq(processApplicationApprovals.computeId, input.computeId),
        isNull(processApplicationApprovals.revokedAt),
      ),
    )
    .limit(1);
  return applicationViewOf(live);
}

/** Revoke an App's live approval. Returns null when there was none. */
export async function revokeApplication(
  db: Database,
  input: { computeId: string; actor: string },
): Promise<ApplicationApprovalView | null> {
  const [row] = await db
    .update(processApplicationApprovals)
    .set({ revokedAt: new Date().toISOString(), revokedBy: input.actor })
    .where(
      and(
        eq(processApplicationApprovals.computeId, input.computeId),
        isNull(processApplicationApprovals.revokedAt),
      ),
    )
    .returning();
  return row ? applicationViewOf(row) : null;
}

export async function listApplicationApprovals(
  db: Database,
): Promise<ApplicationApprovalView[]> {
  const rows = await db.select().from(processApplicationApprovals);
  return rows
    .map(applicationViewOf)
    .sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
}

export type ApprovalView = {
  id: string;
  kind: "source_archive" | "realization";
  digest: string;
  note: string | null;
  approved_by: string;
  created_at: string;
  revoked_at: string | null;
  revoked_by: string | null;
};

function viewOf(
  row: typeof processImplementationApprovals.$inferSelect,
): ApprovalView {
  return {
    id: row.id,
    kind: row.kind,
    digest: row.digest,
    note: row.note,
    approved_by: row.approvedBy,
    created_at: row.createdAt,
    revoked_at: row.revokedAt,
    revoked_by: row.revokedBy,
  };
}

/** Approve a reference, or return the live approval that already covers it. */
export async function approveImplementation(
  db: Database,
  input: { kind: ApprovalKind; digest: string; note?: string | null; actor: string },
): Promise<ApprovalView> {
  if (!isApprovalDigest(input.digest)) throw new Error("approval_digest_invalid");
  const now = new Date().toISOString();
  await db
    .insert(processImplementationApprovals)
    .values({
      id: `papr_${ulid()}`,
      kind: input.kind,
      digest: input.digest,
      note: input.note ?? null,
      approvedBy: input.actor,
      createdAt: now,
    })
    .onConflictDoNothing();
  const [live] = await db
    .select()
    .from(processImplementationApprovals)
    .where(
      and(
        eq(processImplementationApprovals.kind, input.kind),
        eq(processImplementationApprovals.digest, input.digest),
        isNull(processImplementationApprovals.revokedAt),
      ),
    )
    .limit(1);
  return viewOf(live);
}

export async function revokeImplementation(
  db: Database,
  input: { id: string; actor: string },
): Promise<ApprovalView | null> {
  const [row] = await db
    .update(processImplementationApprovals)
    .set({ revokedAt: new Date().toISOString(), revokedBy: input.actor })
    .where(
      and(
        eq(processImplementationApprovals.id, input.id),
        isNull(processImplementationApprovals.revokedAt),
      ),
    )
    .returning();
  if (row) return viewOf(row);
  const [existing] = await db
    .select()
    .from(processImplementationApprovals)
    .where(eq(processImplementationApprovals.id, input.id))
    .limit(1);
  return existing ? viewOf(existing) : null;
}

export async function listApprovals(db: Database): Promise<ApprovalView[]> {
  const rows = await db.select().from(processImplementationApprovals);
  return rows
    .map(viewOf)
    .sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
}

export type ApprovalRequestView = {
  id: string;
  kind: "source_archive";
  digest: string;
  compute_id: string;
  requested_by_user_id: string;
  title: string | null;
  source_tree_digest: string | null;
  file_count: number | null;
  total_bytes: number | null;
  created_at: string;
  last_requested_at: string;
  approved: boolean;
};

/**
 * Remember a source that was refused for an existing process App, so an
 * operator can approve exactly that archive. Idempotent per (digest, Compute):
 * trying the same source again returns the same request.
 */
export async function recordSourceApprovalRequest(
  db: Database,
  input: {
    digest: string;
    computeId: string;
    userId: string;
    title: string | null;
    sourceTreeDigest: string | null;
    fileCount: number | null;
    totalBytes: number | null;
  },
): Promise<{ id: string }> {
  const now = new Date().toISOString();
  const [row] = await db
    .insert(processApprovalRequests)
    .values({
      id: `papreq_${ulid()}`,
      kind: "source_archive",
      digest: input.digest,
      computeId: input.computeId,
      requestedByUserId: input.userId,
      title: input.title,
      sourceTreeDigest: input.sourceTreeDigest,
      fileCount: input.fileCount,
      totalBytes: input.totalBytes,
      createdAt: now,
      lastRequestedAt: now,
    })
    .onConflictDoUpdate({
      target: [
        processApprovalRequests.kind,
        processApprovalRequests.digest,
        processApprovalRequests.computeId,
      ],
      set: { lastRequestedAt: now, requestedByUserId: input.userId },
    })
    .returning({ id: processApprovalRequests.id });
  return row;
}

export async function listApprovalRequests(
  db: Database,
): Promise<ApprovalRequestView[]> {
  const rows = await db.select().from(processApprovalRequests);
  const views = await Promise.all(
    rows.map(async (row) => ({
      id: row.id,
      kind: row.kind,
      digest: row.digest,
      compute_id: row.computeId,
      requested_by_user_id: row.requestedByUserId,
      title: row.title,
      source_tree_digest: row.sourceTreeDigest,
      file_count: row.fileCount,
      total_bytes: row.totalBytes,
      created_at: row.createdAt,
      last_requested_at: row.lastRequestedAt,
      approved: await isApproved(db, "source_archive", row.digest),
    })),
  );
  return views.sort((a, b) =>
    a.last_requested_at < b.last_requested_at ? 1 : -1,
  );
}

/**
 * Approve what a recorded request names: the App it was refused for, and the
 * archive that was tried. A request is only recorded for a process App that is
 * not approved, so approving it is judging that App; afterwards its updates
 * need no further approval.
 */
export async function approveRequest(
  db: Database,
  input: { id: string; note?: string | null; actor: string },
): Promise<{
  source: ApprovalView;
  application: ApplicationApprovalView;
} | null> {
  const [row] = await db
    .select()
    .from(processApprovalRequests)
    .where(eq(processApprovalRequests.id, input.id))
    .limit(1);
  if (!row) return null;
  return {
    source: await approveImplementation(db, {
      kind: row.kind,
      digest: row.digest,
      note: input.note,
      actor: input.actor,
    }),
    application: await approveApplication(db, {
      computeId: row.computeId,
      note: input.note,
      actor: input.actor,
    }),
  };
}
