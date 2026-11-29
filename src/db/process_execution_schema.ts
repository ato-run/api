import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

/** drizzle/0291 — operator approvals keyed by immutable references. */
export const processImplementationApprovals = sqliteTable(
  "process_implementation_approvals",
  {
    id: text("id").primaryKey(),
    /** `realization` rows are allowed by 0291 but no longer written. */
    kind: text("kind").$type<"source_archive" | "realization">().notNull(),
    digest: text("digest").notNull(),
    note: text("note"),
    approvedBy: text("approved_by").notNull(),
    createdAt: text("created_at").notNull(),
    revokedAt: text("revoked_at"),
    revokedBy: text("revoked_by"),
  },
);

/** drizzle/0291 — the execution boundary an owner confirmed for an Instance. */
export const computeInstanceExecutionPlacements = sqliteTable(
  "compute_instance_execution_placements",
  {
    computeInstanceId: text("compute_instance_id").primaryKey(),
    provider: text("provider")
      .$type<"personal_runner" | "managed_cloud">()
      .notNull(),
    payerUserId: text("payer_user_id").notNull(),
    approvedByUserId: text("approved_by_user_id").notNull(),
    approvedAt: text("approved_at").notNull(),
    updatedAt: text("updated_at").notNull(),
  },
);

/** drizzle/0291 — a source tried for a process App before it was approved. */
export const processApprovalRequests = sqliteTable(
  "process_approval_requests",
  {
    id: text("id").primaryKey(),
    kind: text("kind").$type<"source_archive">().notNull(),
    digest: text("digest").notNull(),
    computeId: text("compute_id").notNull(),
    requestedByUserId: text("requested_by_user_id").notNull(),
    title: text("title"),
    sourceTreeDigest: text("source_tree_digest"),
    fileCount: integer("file_count"),
    totalBytes: integer("total_bytes"),
    createdAt: text("created_at").notNull(),
    lastRequestedAt: text("last_requested_at").notNull(),
  },
);

/** drizzle/0292 — an operator's judgement that a process App may run. */
export const processApplicationApprovals = sqliteTable(
  "process_application_approvals",
  {
    id: text("id").primaryKey(),
    computeId: text("compute_id").notNull(),
    note: text("note"),
    approvedBy: text("approved_by").notNull(),
    createdAt: text("created_at").notNull(),
    revokedAt: text("revoked_at"),
    revokedBy: text("revoked_by"),
  },
);
