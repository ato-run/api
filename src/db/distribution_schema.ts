import { index, integer, sqliteTable, text, uniqueIndex } from "drizzle-orm/sqlite-core";
import { sql } from "drizzle-orm";

/**
 * drizzle/0422 — managed app distribution, organization hierarchy, usage
 * accounting and restore points.
 *
 * Every table here is operational information about a distribution. None of it
 * is part of Capsule identity, a Run, a Contract or a DataResource owner: the
 * approved version is a reference to an immutable artifact.
 */

/** A child organization's single parent. Cycle prevention lives in the service. */
export const organizationParents = sqliteTable(
  "organization_parents",
  {
    childOrganizationId: text("child_organization_id").primaryKey(),
    parentOrganizationId: text("parent_organization_id").notNull(),
    updatedByUserId: text("updated_by_user_id").notNull(),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_organization_parents_parent").on(table.parentOrganizationId),
  ],
);

export type DistributionStatus =
  | "draft"
  | "pending_approval"
  | "approved"
  | "active"
  | "returned"
  | "rejected"
  | "ended";

export type DistributionShareMode = "shared_instance" | "separate_copy";
export type DistributionOwnerKind = "user" | "organization";

export const appDistributions = sqliteTable(
  "app_distributions",
  {
    id: text("id").primaryKey(),
    /** Catalogue Capsule when the App has one; NULL for a local/Discover App. */
    capsuleId: text("capsule_id"),
    computeId: text("compute_id").notNull(),
    schemaId: text("schema_id").notNull(),
    ownerKind: text("owner_kind").$type<DistributionOwnerKind>().notNull(),
    ownerId: text("owner_id").notNull(),
    targetOrganizationId: text("target_organization_id").notNull(),
    shareMode: text("share_mode").$type<DistributionShareMode>().notNull(),
    instanceId: text("instance_id"),
    requestedOperations: text("requested_operations").notNull().default("[]"),
    connectionTargets: text("connection_targets").notNull().default("[]"),
    executionPlacement: text("execution_placement").notNull().default("{}"),
    usagePeriodDays: integer("usage_period_days"),
    status: text("status").$type<DistributionStatus>().notNull().default("draft"),
    requestFingerprint: text("request_fingerprint"),
    revision: integer("revision").notNull().default(1),
    createdByUserId: text("created_by_user_id").notNull(),
    operatorUserId: text("operator_user_id"),
    approvedByUserId: text("approved_by_user_id"),
    approvedAt: text("approved_at"),
    activatedAt: text("activated_at"),
    endedAt: text("ended_at"),
    endedByUserId: text("ended_by_user_id"),
    createdAt: text("created_at").notNull().default(sql`(datetime('now'))`),
    updatedAt: text("updated_at").notNull().default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_app_distributions_fingerprint")
      .on(table.createdByUserId, table.requestFingerprint)
      .where(sql`${table.requestFingerprint} IS NOT NULL`),
    index("idx_app_distributions_target").on(
      table.targetOrganizationId,
      table.status,
    ),
    index("idx_app_distributions_capsule").on(table.capsuleId, table.status),
    index("idx_app_distributions_owner").on(table.ownerKind, table.ownerId),
  ],
);
export type AppDistribution = typeof appDistributions.$inferSelect;

export type DistributionAction =
  | "create"
  | "submit"
  | "approve"
  | "return"
  | "reject"
  | "activate"
  | "reassign"
  | "end"
  | "update"
  | "restore";

export const appDistributionEvents = sqliteTable(
  "app_distribution_events",
  {
    id: text("id").primaryKey(),
    distributionId: text("distribution_id").notNull(),
    action: text("action").$type<DistributionAction>().notNull(),
    actorUserId: text("actor_user_id").notNull(),
    actorRole: text("actor_role"),
    requestFingerprint: text("request_fingerprint"),
    snapshotJson: text("snapshot_json"),
    note: text("note"),
    result: text("result").$type<"ok" | "failed">().notNull().default("ok"),
    createdAt: text("created_at").notNull().default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_app_distribution_events_distribution").on(
      table.distributionId,
      table.createdAt,
    ),
  ],
);
export type AppDistributionEvent = typeof appDistributionEvents.$inferSelect;

export const appDistributionGrants = sqliteTable(
  "app_distribution_grants",
  {
    id: text("id").primaryKey(),
    distributionId: text("distribution_id").notNull(),
    /** Mirrors the distribution's own optional Capsule reference. */
    capsuleId: text("capsule_id"),
    schemaId: text("schema_id").notNull(),
    subjectKind: text("subject_kind")
      .$type<"user" | "organization">()
      .notNull(),
    subjectId: text("subject_id").notNull(),
    status: text("status").$type<"active" | "revoked">().notNull().default("active"),
    revokedAt: text("revoked_at"),
    createdAt: text("created_at").notNull().default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_app_distribution_grants_subject").on(
      table.distributionId,
      table.subjectKind,
      table.subjectId,
    ),
    index("idx_app_distribution_grants_lookup").on(
      table.subjectKind,
      table.subjectId,
      table.status,
    ),
    index("idx_app_distribution_grants_capsule").on(
      table.capsuleId,
      table.status,
    ),
  ],
);
export type AppDistributionGrant = typeof appDistributionGrants.$inferSelect;

export const appDistributionConnections = sqliteTable(
  "app_distribution_connections",
  {
    id: text("id").primaryKey(),
    distributionId: text("distribution_id").notNull(),
    targetKind: text("target_kind")
      .$type<"data_resource" | "external">()
      .notNull(),
    targetId: text("target_id").notNull(),
    portName: text("port_name"),
    operationsJson: text("operations_json").notNull().default("[]"),
    status: text("status").$type<"active" | "revoked">().notNull().default("active"),
    revokedAt: text("revoked_at"),
    createdAt: text("created_at").notNull().default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_app_distribution_connections_target").on(
      table.distributionId,
      table.targetKind,
      table.targetId,
      table.portName,
    ),
    index("idx_app_distribution_connections_target_lookup").on(
      table.targetKind,
      table.targetId,
      table.status,
    ),
  ],
);
export type AppDistributionConnection =
  typeof appDistributionConnections.$inferSelect;

export type UsageEventKind =
  | "launch_success"
  | "launch_failure"
  | "business_complete";

export const appDistributionUsageEvents = sqliteTable(
  "app_distribution_usage_events",
  {
    id: text("id").primaryKey(),
    distributionId: text("distribution_id").notNull(),
    runId: text("run_id").notNull(),
    userId: text("user_id").notNull(),
    kind: text("kind").$type<UsageEventKind>().notNull(),
    sourceSpaceId: text("source_space_id"),
    attribution: text("attribution")
      .$type<"distribution" | "unknown_route">()
      .notNull()
      .default("distribution"),
    periodIndex: integer("period_index"),
    occurredAt: text("occurred_at").notNull().default(sql`(datetime('now'))`),
    dedupeKey: text("dedupe_key").notNull(),
  },
  (table) => [
    uniqueIndex("idx_app_distribution_usage_dedupe").on(table.dedupeKey),
    index("idx_app_distribution_usage_distribution").on(
      table.distributionId,
      table.periodIndex,
      table.kind,
    ),
    index("idx_app_distribution_usage_user").on(
      table.distributionId,
      table.userId,
      table.kind,
    ),
  ],
);
export type AppDistributionUsageEvent =
  typeof appDistributionUsageEvents.$inferSelect;

export const appDistributionUsagePeriods = sqliteTable(
  "app_distribution_usage_periods",
  {
    id: text("id").primaryKey(),
    distributionId: text("distribution_id").notNull(),
    periodIndex: integer("period_index").notNull(),
    startsAt: text("starts_at").notNull(),
    endsAt: text("ends_at").notNull(),
    audienceJson: text("audience_json").notNull().default("[]"),
    audienceCount: integer("audience_count").notNull().default(0),
    firstSuccessCount: integer("first_success_count").notNull().default(0),
    reuseCount: integer("reuse_count").notNull().default(0),
    /** NULL = not measured (the App reports no business completion). */
    businessCompleteCount: integer("business_complete_count"),
    computedAt: text("computed_at"),
  },
  (table) => [
    uniqueIndex("idx_app_distribution_usage_period").on(
      table.distributionId,
      table.periodIndex,
    ),
  ],
);
export type AppDistributionUsagePeriod =
  typeof appDistributionUsagePeriods.$inferSelect;

export const appDistributionRestorePoints = sqliteTable(
  "app_distribution_restore_points",
  {
    id: text("id").primaryKey(),
    instanceId: text("instance_id").notNull(),
    distributionId: text("distribution_id"),
    schemaId: text("schema_id").notNull(),
    stateKey: text("state_key"),
    stateRevisionId: text("state_revision_id"),
    storageMode: text("storage_mode")
      .$type<"revision" | "runner_volume">()
      .notNull(),
    kind: text("kind").$type<"schema_rollback" | "data_restore">().notNull(),
    createdByUserId: text("created_by_user_id").notNull(),
    detailJson: text("detail_json"),
    createdAt: text("created_at").notNull().default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_app_distribution_restore_points_instance").on(
      table.instanceId,
      table.createdAt,
    ),
  ],
);
export type AppDistributionRestorePoint =
  typeof appDistributionRestorePoints.$inferSelect;

export const computeInstanceOrganizations = sqliteTable(
  "compute_instance_organizations",
  {
    instanceId: text("instance_id").primaryKey(),
    organizationId: text("organization_id").notNull(),
    operatorUserId: text("operator_user_id"),
    assignedByUserId: text("assigned_by_user_id").notNull(),
    assignedAt: text("assigned_at").notNull().default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_compute_instance_organizations_org").on(table.organizationId),
  ],
);
export type ComputeInstanceOrganization =
  typeof computeInstanceOrganizations.$inferSelect;
