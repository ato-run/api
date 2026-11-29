/** Data Resource persistence model. Runtime access is not granted by these rows alone. */
import { sql } from "drizzle-orm";
import {
  check,
  foreignKey,
  index,
  integer,
  primaryKey,
  sqliteTable,
  text,
  uniqueIndex,
} from "drizzle-orm/sqlite-core";
import { computeInstances, computeSchemas, computeSourceRequests } from "./schema";

export const dataResources = sqliteTable(
  "data_resources",
  {
    id: text("id").primaryKey().notNull(),
    ownerKind: text("owner_kind", { enum: ["user", "instance"] }).notNull(),
    ownerId: text("owner_id").notNull(),
    billingUserId: text("billing_user_id").notNull(),
    lifecycle: text("lifecycle", {
      enum: ["instance_bound", "independent"],
    }).notNull(),
    lifecycleInstanceId: text("lifecycle_instance_id"),
    protocolRef: text("protocol_ref").notNull(),
    backendKind: text("backend_kind", {
      enum: ["legacy_browser", "state_slot", "document"],
    }).notNull(),
    displayName: text("display_name"),
    listingMode: text("listing_mode", { enum: ["internal", "listed"] })
      .notNull()
      .default("internal"),
    status: text("status", { enum: ["active", "deleted"] })
      .notNull()
      .default("active"),
    accessEpoch: integer("access_epoch").notNull().default(0),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    /** Canonical {operation: implementation_digest} pinned when the Resource was created. */
    protocolOperationsJson: text("protocol_operations_json"),
    /** Added by 0410 with ALTER TABLE: organization capacity attribution. */
    billingOrganizationId: text("billing_organization_id"),
    /**
     * Added by 0415 with ALTER TABLE: whose authority decides the document.
     * A 'relay' row is a hosted pointer to a Coordinator Resource and never
     * holds a local document (see drizzle/0415). backend_kind stays untouched.
     */
    authorityKind: text("authority_kind", { enum: ["hosted", "relay"] })
      .notNull()
      .default("hosted"),
    /** Relay origin that owns the authoritative document ('relay' rows only). */
    relayOriginId: text("relay_origin_id"),
    /** Origin-local Resource id ('relay' rows only). */
    remoteResourceId: text("remote_resource_id"),
  },
  (table) => [
    check("data_resources_1_ck", sql`owner_kind IN ('user', 'instance')`),
    check(
      "data_resources_2_ck",
      sql`lifecycle IN ('instance_bound', 'independent')`,
    ),
    check(
      "data_resources_3_ck",
      sql`backend_kind IN ('legacy_browser', 'state_slot', 'document')`,
    ),
    check("data_resources_4_ck", sql`listing_mode IN ('internal', 'listed')`),
    check("data_resources_5_ck", sql`status IN ('active', 'deleted')`),
    check("data_resources_6_ck", sql`access_epoch >= 0`),
    check(
      "data_resources_7_ck",
      sql`(lifecycle = 'instance_bound' AND lifecycle_instance_id IS NOT NULL) OR
         (lifecycle = 'independent' AND lifecycle_instance_id IS NULL)`,
    ),
    check(
      "data_resources_8_ck",
      sql`owner_kind <> 'instance' OR
         (lifecycle = 'instance_bound' AND owner_id = lifecycle_instance_id)`,
    ),
    check(
      "data_resources_9_ck",
      sql`owner_kind <> 'user' OR billing_user_id = owner_id`,
    ),
    check(
      "data_resources_10_ck",
      sql`backend_kind = 'document' OR (owner_kind = 'instance' AND lifecycle = 'instance_bound')`,
    ),
    index("idx_data_resources_owner").on(
      table.ownerKind,
      table.ownerId,
      table.status,
    ),
    index("idx_data_resources_billing").on(table.billingUserId, table.status),
    index("idx_data_resources_lifecycle").on(
      table.lifecycleInstanceId,
      table.status,
    ),
    // Added by 0415 with the relay-authority columns (see drizzle/0415).
    index("idx_data_resources_authority").on(table.authorityKind),
    uniqueIndex("idx_data_resources_remote_pointer")
      .on(table.relayOriginId, table.remoteResourceId)
      .where(sql`authority_kind = 'relay' AND status = 'active'`),
  ],
);

export type DataResource = typeof dataResources.$inferSelect;

/**
 * Organization ownership recorded next to data_resources, because SQLite cannot
 * relax the owner_kind CHECK. Authorization, listing and billing read this row;
 * the storage row keeps the creating user as the audit actor.
 */
export const dataResourceOrganizationOwners = sqliteTable(
  "data_resource_organization_owners",
  {
    resourceId: text("resource_id")
      .primaryKey()
      .notNull()
      .references(() => dataResources.id, { onDelete: "cascade" }),
    organizationId: text("organization_id").notNull(),
    createdByUserId: text("created_by_user_id").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_data_resource_organization_owners_org").on(table.organizationId),
  ],
);

export type DataResourceOrganizationOwner =
  typeof dataResourceOrganizationOwners.$inferSelect;

export const dataResourceGrants = sqliteTable(
  "data_resource_grants",
  {
    id: text("id").primaryKey().notNull(),
    resourceId: text("resource_id")
      .notNull()
      .references(() => dataResources.id, { onDelete: "cascade" }),
    subjectKind: text("subject_kind", { enum: ["user", "instance"] }).notNull(),
    subjectId: text("subject_id").notNull(),
    canRead: integer("can_read", { mode: "boolean" }).notNull().default(false),
    canWrite: integer("can_write", { mode: "boolean" })
      .notNull()
      .default(false),
    canConnect: integer("can_connect", { mode: "boolean" })
      .notNull()
      .default(false),
    canManage: integer("can_manage", { mode: "boolean" })
      .notNull()
      .default(false),
    parentGrantId: text("parent_grant_id"),
    grantedByUserId: text("granted_by_user_id").notNull(),
    status: text("status", { enum: ["active", "revoked"] })
      .notNull()
      .default("active"),
    grantEpoch: integer("grant_epoch").notNull().default(0),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    /** 'document' grants capability bits; 'operations' grants only its operations. */
    scopeKind: text("scope_kind", { enum: ["document", "operations"] })
      .notNull()
      .default("document"),
    /** Set when this user grant is a materialized mirror of an organization grant. */
    mirrorsOrganizationGrantId: text("mirrors_organization_grant_id"),
  },
  (table) => [
    check(
      "data_resource_grants_1_ck",
      sql`subject_kind IN ('user', 'instance')`,
    ),
    check("data_resource_grants_2_ck", sql`can_read IN (0, 1)`),
    check("data_resource_grants_3_ck", sql`can_write IN (0, 1)`),
    check("data_resource_grants_4_ck", sql`can_connect IN (0, 1)`),
    check("data_resource_grants_5_ck", sql`can_manage IN (0, 1)`),
    check("data_resource_grants_6_ck", sql`status IN ('active', 'revoked')`),
    check("data_resource_grants_7_ck", sql`grant_epoch >= 0`),
    check("data_resource_grants_8_ck", sql`can_write = 0 OR can_read = 1`),
    check(
      "data_resource_grants_9_ck",
      sql`parent_grant_id IS NULL OR parent_grant_id <> id`,
    ),
    check(
      "data_resource_grants_10_ck",
      sql`scope_kind IN ('document', 'operations')`,
    ),
    uniqueIndex("idx_data_resource_grants_resource_id").on(
      table.resourceId,
      table.id,
    ),
    uniqueIndex("idx_data_resource_grants_active_subject")
      .on(table.resourceId, table.subjectKind, table.subjectId)
      .where(sql`status = 'active'`),
    index("idx_data_resource_grants_subject").on(
      table.subjectKind,
      table.subjectId,
      table.status,
    ),
    foreignKey({
      columns: [table.resourceId, table.parentGrantId],
      foreignColumns: [table.resourceId, table.id],
    }),
  ],
);

export type DataResourceGrant = typeof dataResourceGrants.$inferSelect;

/**
 * A grant addressed to an organization rather than one instance. Membership is
 * checked fresh from `member` on every request, so a person who leaves the
 * organization loses access on the next call without touching the grant.
 */
export const dataResourceOrganizationGrants = sqliteTable(
  "data_resource_organization_grants",
  {
    id: text("id").primaryKey().notNull(),
    resourceId: text("resource_id")
      .notNull()
      .references(() => dataResources.id, { onDelete: "cascade" }),
    organizationId: text("organization_id").notNull(),
    canRead: integer("can_read", { mode: "boolean" }).notNull().default(false),
    canWrite: integer("can_write", { mode: "boolean" })
      .notNull()
      .default(false),
    canConnect: integer("can_connect", { mode: "boolean" })
      .notNull()
      .default(false),
    canManage: integer("can_manage", { mode: "boolean" })
      .notNull()
      .default(false),
    grantedByUserId: text("granted_by_user_id").notNull(),
    status: text("status", { enum: ["active", "revoked"] })
      .notNull()
      .default("active"),
    grantEpoch: integer("grant_epoch").notNull().default(0),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    check("drog_1_ck", sql`can_read IN (0, 1)`),
    check("drog_2_ck", sql`can_write IN (0, 1)`),
    check("drog_3_ck", sql`can_connect IN (0, 1)`),
    check("drog_4_ck", sql`can_manage IN (0, 1)`),
    check("drog_5_ck", sql`status IN ('active', 'revoked')`),
    check("drog_6_ck", sql`grant_epoch >= 0`),
    check("drog_7_ck", sql`can_write = 0 OR can_read = 1`),
    uniqueIndex("idx_drog_active_subject")
      .on(table.resourceId, table.organizationId)
      .where(sql`status = 'active'`),
    index("idx_drog_subject").on(table.organizationId, table.status),
  ],
);

export type DataResourceOrganizationGrant =
  typeof dataResourceOrganizationGrants.$inferSelect;

export const computeSchemaDataPorts = sqliteTable(
  "compute_schema_data_ports",
  {
    schemaId: text("schema_id")
      .notNull()
      .references(() => computeSchemas.id, { onDelete: "cascade" }),
    portName: text("port_name").notNull(),
    protocolRef: text("protocol_ref").notNull(),
    maxAccess: text("max_access", { enum: ["read", "read_write"] }).notNull(),
    scope: text("scope", { enum: ["instance", "user"] }).notNull(),
    required: integer("required", { mode: "boolean" }).notNull().default(false),
  },
  (table) => [
    check(
      "compute_schema_data_ports_1_ck",
      sql`max_access IN ('read', 'read_write')`,
    ),

    check("compute_schema_data_ports_2_ck", sql`scope IN ('instance', 'user')`),
    check("compute_schema_data_ports_3_ck", sql`required IN (0, 1)`),
    check(
      "compute_schema_data_ports_4_ck",
      sql`length(port_name) BETWEEN 1 AND 128`,
    ),
    check("compute_schema_data_ports_5_ck", sql`length(protocol_ref) > 0`),
    primaryKey({ columns: [table.schemaId, table.portName] }),
  ],
);

export type ComputeSchemaDataPort = typeof computeSchemaDataPorts.$inferSelect;

/**
 * Port scope. Absent row = document Port (ato.data-ports/1 semantics);
 * 'operations' = the Port may only use its declared operations.
 */
export const computeSchemaDataPortScopes = sqliteTable(
  "compute_schema_data_port_scopes",
  {
    schemaId: text("schema_id").notNull(),
    portName: text("port_name").notNull(),
    scopeMode: text("scope_mode", { enum: ["document", "operations"] }).notNull(),
  },
  (table) => [
    check(
      "compute_schema_data_port_scopes_1_ck",
      sql`scope_mode IN ('document', 'operations')`,
    ),
    primaryKey({ columns: [table.schemaId, table.portName] }),
    foreignKey({
      columns: [table.schemaId, table.portName],
      foreignColumns: [
        computeSchemaDataPorts.schemaId,
        computeSchemaDataPorts.portName,
      ],
    }).onDelete("cascade"),
  ],
);

export type ComputeSchemaDataPortScope =
  typeof computeSchemaDataPortScopes.$inferSelect;

/** Operations an operation-only Port may use. Empty for document Ports. */
export const computeSchemaDataPortOperations = sqliteTable(
  "compute_schema_data_port_operations",
  {
    schemaId: text("schema_id").notNull(),
    portName: text("port_name").notNull(),
    operation: text("operation").notNull(),
  },
  (table) => [
    check(
      "compute_schema_data_port_operations_1_ck",
      sql`length(operation) BETWEEN 1 AND 64`,
    ),
    primaryKey({ columns: [table.schemaId, table.portName, table.operation] }),
    foreignKey({
      columns: [table.schemaId, table.portName],
      foreignColumns: [
        computeSchemaDataPorts.schemaId,
        computeSchemaDataPorts.portName,
      ],
    }).onDelete("cascade"),
  ],
);

export type ComputeSchemaDataPortOperation =
  typeof computeSchemaDataPortOperations.$inferSelect;

/** Per-grant operation allowlist; absent rows keep the grant's document meaning. */
export const dataResourceOperationGrants = sqliteTable(
  "data_resource_operation_grants",
  {
    resourceId: text("resource_id").notNull(),
    grantId: text("grant_id").notNull(),
    operation: text("operation").notNull(),
  },
  (table) => [
    check(
      "data_resource_operation_grants_1_ck",
      sql`length(operation) BETWEEN 1 AND 64`,
    ),
    primaryKey({ columns: [table.grantId, table.operation] }),
    index("idx_data_resource_operation_grants_resource").on(
      table.resourceId,
      table.operation,
    ),
    foreignKey({
      columns: [table.resourceId, table.grantId],
      foreignColumns: [dataResourceGrants.resourceId, dataResourceGrants.id],
    }).onDelete("cascade"),
  ],
);

export type DataResourceOperationGrant =
  typeof dataResourceOperationGrants.$inferSelect;

/**
 * The Protocol operation's result for one committed operation_id. The commit
 * receipt proves the commit; this row lets a retried request return the same
 * result without re-running the handler.
 */
export const dataResourceOperationResults = sqliteTable(
  "data_resource_operation_results",
  {
    resourceId: text("resource_id").notNull(),
    actorUserId: text("actor_user_id").notNull(),
    requestId: text("request_id").notNull(),
    fingerprint: text("fingerprint").notNull(),
    resultJson: text("result_json").notNull(),
    revision: integer("revision").notNull(),
    createdAt: text("created_at").notNull(),
    expiresAt: text("expires_at").notNull(),
  },
  (table) => [
    check("data_resource_operation_results_1_ck", sql`revision > 0`),
    primaryKey({
      columns: [table.resourceId, table.actorUserId, table.requestId],
    }),
    index("idx_data_resource_operation_results_expiry").on(table.expiresAt),
  ],
);

export type DataResourceOperationResult =
  typeof dataResourceOperationResults.$inferSelect;

/**
 * Origin-level registry of app-owned Protocol operations. The publisher (the
 * protocol_ref prefix) registers its definition and immutable handler digest
 * once; consumers invoke it without shipping a handler of their own.
 */
export const dataProtocolOperations = sqliteTable(
  "data_protocol_operations",
  {
    protocolRef: text("protocol_ref").notNull(),
    operation: text("operation").notNull(),
    semantics: text("semantics", {
      enum: ["evolution", "observation"],
    }).notNull(),
    access: text("access", { enum: ["read", "read_write"] }).notNull(),
    definitionJson: text("definition_json").notNull(),
    implementationDigest: text("implementation_digest").notNull(),
    publisher: text("publisher").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    /** The account and app that own this Protocol identity (verified at acceptance). */
    publisherUserId: text("publisher_user_id"),
    publisherComputeId: text("publisher_compute_id"),
  },
  (table) => [
    check(
      "data_protocol_operations_1_ck",
      sql`length(protocol_ref) BETWEEN 3 AND 200`,
    ),
    check(
      "data_protocol_operations_2_ck",
      sql`length(operation) BETWEEN 1 AND 64`,
    ),
    check(
      "data_protocol_operations_3_ck",
      sql`semantics IN ('evolution', 'observation')`,
    ),
    check(
      "data_protocol_operations_4_ck",
      sql`access IN ('read', 'read_write')`,
    ),
    check(
      "data_protocol_operations_5_ck",
      sql`length(implementation_digest) > 0`,
    ),
    check("data_protocol_operations_6_ck", sql`length(publisher) BETWEEN 1 AND 64`),
    primaryKey({ columns: [table.protocolRef, table.operation] }),
  ],
);

export type DataProtocolOperation =
  typeof dataProtocolOperations.$inferSelect;

export const instanceDataBindings = sqliteTable(
  "instance_data_bindings",
  {
    id: text("id").primaryKey().notNull(),
    instanceId: text("instance_id")
      .notNull()
      .references(() => computeInstances.id, { onDelete: "cascade" }),
    portName: text("port_name").notNull(),
    resourceId: text("resource_id")
      .notNull()
      .references(() => dataResources.id, { onDelete: "restrict" }),
    approvedSchemaId: text("approved_schema_id").notNull(),
    scope: text("scope", { enum: ["instance", "user"] }).notNull(),
    userId: text("user_id"),
    maxAccess: text("max_access", { enum: ["read", "read_write"] }).notNull(),
    approvedByUserId: text("approved_by_user_id").notNull(),
    parentGrantId: text("parent_grant_id").notNull(),
    bindingEpoch: integer("binding_epoch").notNull().default(0),
    status: text("status", { enum: ["active", "revoked"] })
      .notNull()
      .default("active"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    lastUsedAt: text("last_used_at"),
  },
  (table) => [
    check("instance_data_bindings_1_ck", sql`scope IN ('instance', 'user')`),
    check(
      "instance_data_bindings_2_ck",
      sql`max_access IN ('read', 'read_write')`,
    ),
    check("instance_data_bindings_3_ck", sql`binding_epoch >= 0`),
    check("instance_data_bindings_4_ck", sql`status IN ('active', 'revoked')`),
    check(
      "instance_data_bindings_5_ck",
      sql`(scope = 'instance' AND user_id IS NULL) OR (scope = 'user' AND user_id IS NOT NULL)`,
    ),
    uniqueIndex("idx_instance_data_bindings_instance")
      .on(table.instanceId, table.portName)
      .where(sql`scope = 'instance' AND status = 'active'`),
    uniqueIndex("idx_instance_data_bindings_user")
      .on(table.instanceId, table.portName, table.userId)
      .where(sql`scope = 'user' AND status = 'active'`),
    index("idx_instance_data_bindings_resource").on(
      table.resourceId,
      table.status,
    ),
    foreignKey({
      columns: [table.approvedSchemaId, table.portName],
      foreignColumns: [
        computeSchemaDataPorts.schemaId,
        computeSchemaDataPorts.portName,
      ],
    }),
    foreignKey({
      columns: [table.resourceId, table.parentGrantId],
      foreignColumns: [dataResourceGrants.resourceId, dataResourceGrants.id],
    }),
  ],
);

export type InstanceDataBinding = typeof instanceDataBindings.$inferSelect;

export const dataDocumentRevisions = sqliteTable(
  "data_document_revisions",
  {
    id: text("id").primaryKey().notNull(),
    resourceId: text("resource_id")
      .notNull()
      .references(() => dataResources.id, { onDelete: "cascade" }),
    revision: integer("revision").notNull(),
    generation: integer("generation").notNull().default(0),
    parentRevisionId: text("parent_revision_id"),
    documentJson: text("document_json").notNull(),
    contentDigest: text("content_digest").notNull(),
    byteSize: integer("byte_size").notNull(),
    createdByUserId: text("created_by_user_id").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    check("data_document_revisions_1_ck", sql`revision > 0`),
    check("data_document_revisions_2_ck", sql`generation >= 0`),
    check("data_document_revisions_3_ck", sql`json_valid(document_json)`),
    check("data_document_revisions_4_ck", sql`byte_size BETWEEN 0 AND 1048576`),
    check(
      "data_document_revisions_5_ck",
      sql`byte_size = length(CAST(document_json AS BLOB))`,
    ),
    check(
      "data_document_revisions_6_ck",
      sql`parent_revision_id IS NULL OR parent_revision_id <> id`,
    ),
    uniqueIndex("idx_data_document_revisions_resource_id").on(
      table.resourceId,
      table.id,
    ),
    index("idx_data_document_revisions_number").on(
      table.resourceId,
      table.revision,
    ),
    foreignKey({
      columns: [table.resourceId, table.parentRevisionId],
      foreignColumns: [table.resourceId, table.id],
    }),
  ],
);

export type DataDocumentRevision = typeof dataDocumentRevisions.$inferSelect;

export const dataDocumentHeads = sqliteTable(
  "data_document_heads",
  {
    resourceId: text("resource_id")
      .primaryKey()
      .notNull()
      .references(() => dataResources.id, { onDelete: "cascade" }),
    headRevisionId: text("head_revision_id"),
    generation: integer("generation").notNull().default(0),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    check("data_document_heads_1_ck", sql`generation >= 0`),
    foreignKey({
      columns: [table.resourceId, table.headRevisionId],
      foreignColumns: [
        dataDocumentRevisions.resourceId,
        dataDocumentRevisions.id,
      ],
    }).onDelete("restrict"),
  ],
);

export type DataDocumentHead = typeof dataDocumentHeads.$inferSelect;

export const dataResourceOperations = sqliteTable(
  "data_resource_operations",
  {
    resourceId: text("resource_id")
      .notNull()
      .references(() => dataResources.id, { onDelete: "cascade" }),
    actorUserId: text("actor_user_id").notNull(),
    requestId: text("request_id").notNull(),
    requestFingerprint: text("request_fingerprint").notNull(),
    resultRevisionId: text("result_revision_id").notNull(),
    resultJson: text("result_json").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    expiresAt: text("expires_at").notNull(),
  },
  (table) => [
    check("data_resource_operations_1_ck", sql`json_valid(result_json)`),
    index("idx_data_resource_operations_expiry").on(table.expiresAt),
    primaryKey({
      columns: [table.resourceId, table.actorUserId, table.requestId],
    }),
    foreignKey({
      columns: [table.resourceId, table.resultRevisionId],
      foreignColumns: [
        dataDocumentRevisions.resourceId,
        dataDocumentRevisions.id,
      ],
    }).onDelete("restrict"),
  ],
);

export type DataResourceOperation = typeof dataResourceOperations.$inferSelect;

export const dataResourceOutbox = sqliteTable(
  "data_resource_outbox",
  {
    resourceId: text("resource_id")
      .primaryKey()
      .notNull()
      .references(() => dataResources.id, { onDelete: "cascade" }),
    revisionId: text("revision_id").notNull(),
    generation: integer("generation").notNull(),
    accessEpoch: integer("access_epoch").notNull(),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    check("data_resource_outbox_1_ck", sql`generation >= 0`),
    check("data_resource_outbox_2_ck", sql`access_epoch >= 0`),
    foreignKey({
      columns: [table.resourceId, table.revisionId],
      foreignColumns: [
        dataDocumentRevisions.resourceId,
        dataDocumentRevisions.id,
      ],
    }).onDelete("restrict"),
  ],
);

export type DataResourceOutbox = typeof dataResourceOutbox.$inferSelect;

export const dataPersonalSlots = sqliteTable("data_personal_slots", {
  instanceId: text("instance_id").notNull().references(() => computeInstances.id, { onDelete: "cascade" }),
  userId: text("user_id").notNull(),
  slot: text("slot").notNull(),
  resourceId: text("resource_id").notNull().unique().references(() => dataResources.id, { onDelete: "restrict" }),
  approvedSchemaId: text("approved_schema_id").notNull().references(() => computeSchemas.id, { onDelete: "restrict" }),
  createdAt: text("created_at").notNull().default(sql`(datetime('now'))`),
}, table => [primaryKey({ columns: [table.instanceId,table.userId,table.slot] }),index("idx_data_personal_slots_user").on(table.userId)]);
export type DataPersonalSlot = typeof dataPersonalSlots.$inferSelect;

export const dataSourcePorts = sqliteTable("data_source_ports", {
  requestId:text("request_id").primaryKey().notNull().references(()=>computeSourceRequests.id,{onDelete:"cascade"}),
  portsJson:text("ports_json").notNull(),
  error:text("error"),
  createdAt:text("created_at").notNull().default(sql`(datetime('now'))`),
});

export const dataResourceInvalidations=sqliteTable('data_resource_invalidations',{
 resourceId:text('resource_id').primaryKey().notNull().references(()=>dataResources.id,{onDelete:'cascade'}),
 version:integer('version').notNull().default(1),
 updatedAt:text('updated_at').notNull().default(sql`(datetime('now'))`),
});
export const dataResourcePolicy=sqliteTable('data_resource_policy',{
 id:integer('id').primaryKey(),quotaEnabled:integer('quota_enabled',{mode:'boolean'}).notNull().default(false),
});

/** Legacy browser-state -> DataResource migration records (0404). */
export const instanceDataMigrations = sqliteTable(
  "instance_data_migrations",
  {
    id: text("id").primaryKey().notNull(),
    instanceId: text("instance_id")
      .notNull()
      .references(() => computeInstances.id, { onDelete: "cascade" }),
    userId: text("user_id").notNull(),
    resourceId: text("resource_id")
      .notNull()
      .references(() => dataResources.id, { onDelete: "cascade" }),
    sourceProtocol: text("source_protocol").notNull(),
    sourceStateRevision: integer("source_state_revision").notNull(),
    sourceStateDigest: text("source_state_digest").notNull(),
    boardDigest: text("board_digest").notNull(),
    status: text("status", {
      enum: ["prepared", "cutover", "aborted"],
    }).notNull(),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
    /** Added by 0407 with ALTER TABLE, so it is appended after `updated_at`. */
    cutoverRevision: integer("cutover_revision"),
  },
  (table) => [
    check(
      "instance_data_migrations_1_ck",
      sql`status IN ('prepared', 'cutover', 'aborted')`,
    ),
    check(
      "instance_data_migrations_2_ck",
      sql`source_state_revision >= 0`,
    ),
    uniqueIndex("instance_data_migration_active")
      .on(table.instanceId)
      .where(sql`status IN ('prepared', 'cutover')`),
    index("instance_data_migration_resource").on(table.resourceId),
  ],
);
export type InstanceDataMigration = typeof instanceDataMigrations.$inferSelect;

/** Outbound relay origins (G4): ownership, token hash and fencing epoch only. */
export const dataRelayOrigins = sqliteTable(
  "data_relay_origins",
  {
    id: text("id").primaryKey().notNull(),
    userId: text("user_id").notNull(),
    tokenHash: text("token_hash").notNull(),
    originEpoch: integer("origin_epoch").notNull(),
    createdAt: text("created_at").notNull().default(sql`(datetime('now'))`),
    revokedAt: text("revoked_at"),
    /**
     * Added by 0415 with ALTER TABLE: the relay-only data capability the origin
     * verifies (D-2). Presented on every envelope, so it is stored verbatim and
     * cleared when the origin is revoked. Never returned to a browser client.
     */
    dataCapability: text("data_capability"),
    dataCapabilityUpdatedAt: text("data_capability_updated_at"),
  },
  (table) => [
    uniqueIndex("data_relay_origins_token")
      .on(table.tokenHash)
      .where(sql`revoked_at IS NULL`),
    index("data_relay_origins_user").on(table.userId),
    check("data_relay_origins_epoch_ck", sql`origin_epoch >= 0`),
  ],
);

/**
 * Durable relay queue (0416). Envelopes and replies are rows so the submit, the
 * origin /next poll and its /replies post can be served by different isolates.
 */
export const dataRelayEnvelopes = sqliteTable(
  "data_relay_envelopes",
  {
    id: text("id").primaryKey().notNull(),
    originId: text("origin_id").notNull(),
    userId: text("user_id").notNull(),
    requestId: text("request_id").notNull(),
    originEpoch: integer("origin_epoch").notNull(),
    envelope: text("envelope").notNull(),
    status: text("status", { enum: ["pending", "claimed", "answered"] })
      .notNull()
      .default("pending"),
    claimedAt: text("claimed_at"),
    reply: text("reply"),
    answeredAt: text("answered_at"),
    createdAt: text("created_at").notNull().default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("data_relay_envelopes_request").on(
      table.originId,
      table.requestId,
    ),
    index("data_relay_envelopes_pending").on(
      table.originId,
      table.status,
      table.createdAt,
    ),
    index("data_relay_envelopes_answered").on(
      table.originId,
      table.answeredAt,
    ),
    check("data_relay_envelopes_status_ck", sql`status IN ('pending', 'claimed', 'answered')`),
  ],
);

/**
 * The Data Explorer's own arrangement (0428): the folder tree of one owner
 * scope. A folder is organization metadata only — it grants nothing, and the
 * listing that reads it still authorizes every Resource it shows. Siblings of
 * one parent keep distinct lowercase names through the expression index, which
 * the migration creates and which has no Drizzle index builder of its own.
 */
export const dataExplorerFolders = sqliteTable(
  "data_explorer_folders",
  {
    id: text("id").primaryKey().notNull(),
    scopeKind: text("scope_kind", { enum: ["user", "organization"] }).notNull(),
    scopeId: text("scope_id").notNull(),
    parentId: text("parent_id"),
    name: text("name").notNull(),
    nameKey: text("name_key").notNull(),
    createdBy: text("created_by").notNull(),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull(),
  },
  (table) => [
    check(
      "data_explorer_folders_scope_kind_ck",
      sql`scope_kind IN ('user', 'organization')`,
    ),
    // Siblings of one parent keep distinct lowercase names. The expression is
    // the migration's own index: a root folder's NULL parent maps to ''.
    uniqueIndex("data_explorer_folders_sibling_name").on(
      table.scopeKind,
      table.scopeId,
      sql`COALESCE(${table.parentId}, '')`,
      table.nameKey,
    ),
  ],
);

/**
 * Where one Resource sits in the Explorer (0428). One row per Resource: a
 * Resource at its scope's root has none. The row is the Explorer's placement
 * only; it changes no ownership, Binding or Grant.
 */
export const dataExplorerPlacements = sqliteTable(
  "data_explorer_placements",
  {
    resourceId: text("resource_id")
      .primaryKey()
      .notNull()
      .references(() => dataResources.id, { onDelete: "cascade" }),
    folderId: text("folder_id")
      .notNull()
      .references(() => dataExplorerFolders.id, { onDelete: "cascade" }),
    placedBy: text("placed_by").notNull(),
    updatedAt: text("updated_at").notNull(),
  },
);

/**
 * The App one person opens a Resource with by default (0428). A candidate that
 * stops being usable simply stops matching; the row then reports nothing.
 */
export const dataExplorerDefaultApps = sqliteTable(
  "data_explorer_default_apps",
  {
    userId: text("user_id").notNull(),
    resourceId: text("resource_id")
      .notNull()
      .references(() => dataResources.id, { onDelete: "cascade" }),
    instanceId: text("instance_id")
      .notNull()
      .references(() => computeInstances.id, { onDelete: "cascade" }),
    updatedAt: text("updated_at").notNull(),
  },
  (table) => [primaryKey({ columns: [table.userId, table.resourceId] })],
);

