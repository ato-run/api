/**
 * Drizzle ORM Schema for Ato Store
 *
 * STORE_SPEC §6 に基づくテーブル定義。
 * Better Auth の Drizzle Adapter を使用するため、標準テーブルも定義する。
 *
 * @see docs/specs/STORE_SPEC.md §6
 */

import { sql } from "drizzle-orm";
import { dataResources } from "./data_resource_schema";
export * from "./data_resource_schema";
// drizzle/0422 — managed app distribution, organization hierarchy, usage,
// restore points. Operational records about a distribution; never part of
// Capsule identity.
export * from "./distribution_schema";
import {
  blob,
  check,
  foreignKey,
  index,
  integer,
  primaryKey,
  sqliteTable,
  text,
  unique,
  uniqueIndex,
} from "drizzle-orm/sqlite-core";

// ─────────────────────────────────────────────
// Better Auth — 標準テーブル
// ─────────────────────────────────────────────

export const user = sqliteTable("user", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  email: text("email").notNull().unique(),
  stripeCustomerId: text("stripe_customer_id").unique(),
  emailVerified: integer("emailVerified", { mode: "boolean" })
    .notNull()
    .default(false),
  image: text("image"),
  createdAt: integer("createdAt", { mode: "timestamp_ms" })
    .notNull()
    .default(sql`(strftime('%s','now') * 1000)`),
  updatedAt: integer("updatedAt", { mode: "timestamp_ms" })
    .notNull()
    .default(sql`(strftime('%s','now') * 1000)`),
});

export const session = sqliteTable("session", {
  id: text("id").primaryKey(),
  expiresAt: integer("expiresAt", { mode: "timestamp_ms" }).notNull(),
  token: text("token").notNull().unique(),
  createdAt: integer("createdAt", { mode: "timestamp_ms" })
    .notNull()
    .default(sql`(strftime('%s','now') * 1000)`),
  updatedAt: integer("updatedAt", { mode: "timestamp_ms" })
    .notNull()
    .default(sql`(strftime('%s','now') * 1000)`),
  ipAddress: text("ipAddress"),
  userAgent: text("userAgent"),
  userId: text("userId").notNull(),
  // Better Auth organization plugin storage; Ato still resolves membership
  // per request and never treats this selection as authorization.
  activeOrganizationId: text("activeOrganizationId"),
});

export const account = sqliteTable("account", {
  id: text("id").primaryKey(),
  accountId: text("accountId").notNull(),
  providerId: text("providerId").notNull(),
  userId: text("userId").notNull(),
  accessToken: text("accessToken"),
  refreshToken: text("refreshToken"),
  idToken: text("idToken"),
  accessTokenExpiresAt: integer("accessTokenExpiresAt", {
    mode: "timestamp_ms",
  }),
  refreshTokenExpiresAt: integer("refreshTokenExpiresAt", {
    mode: "timestamp_ms",
  }),
  scope: text("scope"),
  password: text("password"),
  createdAt: integer("createdAt", { mode: "timestamp_ms" })
    .notNull()
    .default(sql`(strftime('%s','now') * 1000)`),
  updatedAt: integer("updatedAt", { mode: "timestamp_ms" })
    .notNull()
    .default(sql`(strftime('%s','now') * 1000)`),
});

export const verification = sqliteTable("verification", {
  id: text("id").primaryKey(),
  identifier: text("identifier").notNull(),
  value: text("value").notNull(),
  expiresAt: integer("expiresAt", { mode: "timestamp_ms" }).notNull(),
  createdAt: integer("createdAt", { mode: "timestamp_ms" })
    .notNull()
    .default(sql`(strftime('%s','now') * 1000)`),
  updatedAt: integer("updatedAt", { mode: "timestamp_ms" })
    .notNull()
    .default(sql`(strftime('%s','now') * 1000)`),
});

export const passkey = sqliteTable("passkey", {
  id: text("id").primaryKey(),
  name: text("name"),
  publicKey: text("publicKey").notNull(),
  userId: text("userId").notNull(),
  credentialID: text("credentialID").notNull().unique(),
  counter: integer("counter").notNull().default(0),
  deviceType: text("deviceType").notNull(),
  backedUp: integer("backedUp", { mode: "boolean" }).notNull().default(false),
  transports: text("transports"),
  createdAt: integer("createdAt", { mode: "timestamp_ms" }),
  aaguid: text("aaguid"),
});

/**
 * The device-specific credential minted for a CLI/Desktop client at
 * POST /v1/auth/bridge/exchange (ato-api#275, RFC #261 §6 revision 3) — a
 * distinct credential from the browser's own better-auth session, never the
 * same value. Only `tokenHash` is ever persisted; the raw token is returned
 * to the client exactly once, in the /exchange response body.
 */
export const deviceSessions = sqliteTable(
  "device_sessions",
  {
    id: text("id").primaryKey(),
    userId: text("user_id").notNull(),
    /** 'cli' | 'desktop' — see services/device_sessions.ts's DeviceKind. */
    kind: text("kind").notNull(),
    deviceName: text("device_name"),
    /** SHA-256 hex digest of the raw device token. Never the plaintext token. */
    tokenHash: text("token_hash").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    expiresAt: text("expires_at").notNull(),
    /** Debounce-updated on verified use — see services/device_sessions.ts's
     *  LAST_USED_DEBOUNCE_MS for the write-frequency rationale. */
    lastUsedAt: text("last_used_at"),
    revokedAt: text("revoked_at"),
  },
  (table) => [
    uniqueIndex("idx_device_sessions_token_hash").on(table.tokenHash),
    index("idx_device_sessions_user_active").on(table.userId, table.revokedAt),
  ],
);

export const adminUsers = sqliteTable(
  "admin_users",
  {
    id: text("id").primaryKey(),
    userId: text("user_id"),
    githubAccountId: text("github_account_id"),
    githubLogin: text("github_login"),
    publisherId: text("publisher_id"),
    isActive: integer("is_active", { mode: "boolean" }).notNull().default(true),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_admin_users_user_id").on(table.userId),
    index("idx_admin_users_github_account_id").on(table.githubAccountId),
    index("idx_admin_users_github_login").on(table.githubLogin),
    index("idx_admin_users_publisher_id").on(table.publisherId),
    index("idx_admin_users_is_active").on(table.isActive),
  ],
);

// ─────────────────────────────────────────────
// Publishers — パッケージ公開者
// ─────────────────────────────────────────────

export const publishers = sqliteTable(
  "publishers",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** Unique handle, kebab-case, max 63 chars. e.g. "ato-core" */
    handle: text("handle").unique().notNull(),
    /** FK → Better Auth user.id */
    userId: text("user_id").notNull(),
    /** GitHub OAuth numeric ID — identity binding */
    githubId: integer("github_id").unique().notNull(),
    /** Crypto identity — did:key:z6Mk... */
    authorDid: text("author_did").unique().notNull(),
    /** DID ownership verified */
    verified: integer("verified", { mode: "boolean" }).notNull().default(false),
    /**
     * NOTE — the capacity columns `official` / `max_capsule_bytes` (migration
     * 0419_official_publisher_policy.sql) are intentionally NOT modelled here.
     * Every route suite in this repo hand-mirrors the pre-0419 publishers DDL,
     * so listing them on the ORM table would make every unrelated suite's
     * INSERT name columns its mirror does not have. They are read through raw
     * D1 in services/hub_uploads.ts (loadHubPublisherCapacity), which is the
     * single place the Hub's capacity decision touches them.
     */
    /** Display name shown in launchpad/profile */
    displayName: text("display_name"),
    /** Short bio text */
    description: text("description"),
    /** Publisher website URL */
    websiteUrl: text("website_url"),
    /** Uploaded avatar/profile image URL (overrides the GitHub avatar). */
    avatarUrl: text("avatar_url"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [index("idx_publishers_user_id").on(table.userId)],
);

// ─────────────────────────────────────────────
// Capsules — パッケージメタデータ
// ─────────────────────────────────────────────

export const capsules = sqliteTable(
  "capsules",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** Studio owner. NULL for non-Studio/ambiguous legacy Capsules. */
    ownerUserId: text("owner_user_id"),
    /** Monotonic optimistic-concurrency version for Studio mutations. */
    studioVersion: integer("studio_version").notNull().default(1),
    /** FK → publishers.id */
    publisherId: text("publisher_id").notNull(),
    /** Publisher-scoped slug, kebab-case, max 63 chars */
    slug: text("slug").notNull(),

    // ── Metadata (capsule.toml 由来) ──
    /** 表示名 */
    name: text("name").notNull(),
    /** 説明文 (max 500) */
    description: text("description").notNull().default(""),
    /** 詳細表示向け Markdown 説明 */
    descriptionMarkdown: text("description_markdown"),
    /** Markdown の取得元 (README.md / metadata.store_description:...) */
    descriptionMarkdownSource: text("description_markdown_source"),
    /** Markdown を同期した時刻 */
    descriptionMarkdownUpdatedAt: text("description_markdown_updated_at"),
    /** カテゴリ (legacy free text — superseded by primaryCategory) */
    category: text("category").notNull().default("other"),

    // ── Store taxonomy (controlled vocabulary — src/store_taxonomy.ts) ──
    /** Top-level taxonomy category id (e.g. "ai_agents"). NULL = not classified. */
    primaryCategory: text("primary_category"),
    /** Subcategory id under primaryCategory (e.g. "chatbots"). */
    primarySubcategory: text("primary_subcategory"),
    /** JSON array of surface ids (e.g. '["web_ui","cli"]'). */
    surfaces: text("surfaces").notNull().default("[]"),
    /** JSON array of additional category ids beyond primaryCategory. */
    secondaryCategories: text("secondary_categories").notNull().default("[]"),
    /**
     * JSON array of freeform publisher tags (max 8, each 1-32 chars —
     * see store_apply.ts's `tags` field). Distinct from the fixed
     * primaryCategory/secondaryCategories taxonomy: these are
     * publisher-chosen keywords, not validated against a controlled
     * vocabulary.
     */
    tags: text("tags").notNull().default("[]"),
    /** app | cli | library */
    type: text("type").notNull().default("app"),
    /** Homepage URL */
    homepage: text("homepage"),
    /** Repository URL */
    repository: text("repository"),
    /** Issue / feedback tracker URL */
    bugTracker: text("bug_tracker"),
    /** SPDX License identifier (e.g. "MIT") */
    licenseSpdx: text("license_spdx"),

    // ── Store presentation images (override; else resolved from toml/github) ──
    /** Public URL of the store icon (e.g. assets.ato.run/...). */
    storeIcon: text("store_icon"),
    /** Public URL of the store cover/banner image. */
    storeCoverImage: text("store_cover_image"),
    /**
     * JSON-encoded array of screenshot URLs collected at store-apply submit
     * time (`listing.screenshot_urls`, capped at 8 — see store_apply.ts) and
     * persisted on publish. NULL = none captured/published yet.
     * (PR-O1 "YouTube-like Run UX" — feed media persistence, migration 0080.)
     */
    storeScreenshotsJson: text("store_screenshots_json"),
    /**
     * Public URL of a preview/demo video for the showcase feed. No submitter
     * upload flow produces this yet (the apply form has no video field); the
     * column exists so a future publisher UI / operator script can populate
     * it without another migration. NULL = none.
     */
    storePreviewVideoUrl: text("store_preview_video_url"),

    // ── Showcase content quality gate (PR-O1 / PR-U) ──
    // These are operator-curated, NOT self-reported by the publisher: an
    // operator sets them via scripts/internal/seed-showcase-quality.mjs
    // after external evidence (store-apply GREEN checks, cross-runner-verify
    // results). NULL everywhere until that follow-up operator pass runs — the
    // showcase feed (GET /v1/showcase/feed) reports "unverified" and omits
    // last_verified_at when null rather than fabricating a value.
    /** unreviewed | eligible | excluded (free text; see docs/ops/showcase-feed-inclusion-checklist.md). NULL = not yet reviewed. */
    contentQualityState: text("content_quality_state"),
    /** unverified | verified | failed (free text). NULL = not yet reviewed (reported as "unverified"). */
    verificationState: text("verification_state"),
    /** Timestamp of the last operator verification pass. NULL = never verified. */
    lastVerifiedAt: text("last_verified_at"),

    // ── Commerce ──
    /** Price in cents. 0 = free */
    price: integer("price").notNull().default(0),
    /** ISO 4217 currency code */
    currency: text("currency").notNull().default("usd"),
    /** Stripe Product ID */
    stripeProductId: text("stripe_product_id"),

    // ── Stats ──
    downloads: integer("downloads").notNull().default(0),
    /**
     * Distinct successful runs (server-derived, never client-incrementable —
     * see capsuleRunEvents below). Counts a launch or preview run's FIRST
     * transition to ready, exactly once per run_id.
     */
    runCount: integer("run_count").notNull().default(0),
    vouchesCount: integer("vouches_count").notNull().default(0),

    // ── Distribution origin / trust state ──
    /** manual | github */
    origin: text("origin").notNull().default("manual"),
    /** unlisted | limited | public | blocked */
    visibility: text("visibility").notNull().default("unlisted"),
    /**
     * Existence / takedown gate (ADR-012), orthogonal to `visibility`.
     * active | archived | blocked. NULL = not yet classified (staged migration
     * 0094; nothing enforces it until the dual-read diff gate is clean).
     */
    lifecycle: text("lifecycle"),
    /** FK → capsule_revisions.id — the capsule's live revision (NULL until published). */
    currentRevisionId: text("current_revision_id"),
    moderationStatus: text("moderation_status").notNull().default("active"),
    moderationVersion: integer("moderation_version").notNull().default(1),
    delistedAt: text("delisted_at"),
    delistedBy: text("delisted_by"),
    delistReason: text("delist_reason"),
    restoredAt: text("restored_at"),
    restoredBy: text("restored_by"),
    moderationUpdatedAt: text("moderation_updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    /** none | verified | verified_plus_domain */
    trustBadge: text("trust_badge").notNull().default("none"),

    // ── Capability descriptors (NL2Filter Phase 2) ──
    // Vocabulary and schema mirror `capsule-core::schema::capabilities`.
    // All nullable: "not declared" must be distinguishable from any level.
    /** none | egress | ingress | bidirectional */
    network: text("network"),
    /** none | scratch | user-data | system */
    fsWrites: text("fs_writes"),
    /** readonly | idempotent | mutating | destructive */
    sideEffects: text("side_effects"),
    /** whether the capsule needs API keys / tokens at runtime (0|1) */
    secretsRequired: integer("secrets_required", { mode: "boolean" }),

    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_capsules_publisher_slug").on(
      table.publisherId,
      table.slug,
    ),
    index("idx_capsules_publisher").on(table.publisherId),
    index("idx_capsules_studio_owner_updated").on(
      table.ownerUserId,
      table.updatedAt,
      table.id,
    ),
    index("idx_capsules_category").on(table.category),
    index("idx_capsules_primary_category").on(table.primaryCategory),
    index("idx_capsules_public_moderation").on(
      table.visibility,
      table.moderationStatus,
    ),
    check(
      "capsules_moderation_status_ck",
      sql`${table.moderationStatus} IN ('active', 'delisted')`,
    ),
    check(
      "capsules_moderation_version_ck",
      sql`${table.moderationVersion} >= 1`,
    ),
    index("idx_capsules_primary_subcategory").on(table.primarySubcategory),
    index("idx_capsules_downloads").on(table.downloads),
    // Public Hub listing order "popular": run_count DESC first, id ASC as the
    // total-order tie-break. "latest" needs no index of its own — the
    // per-capsule MIN(created_at) uses
    // idx_capsule_hub_versions_capsule_created.
    index("idx_capsules_run_count").on(table.runCount, table.id),
    index("idx_capsules_vouches").on(table.vouchesCount),
    index("idx_capsules_visibility").on(table.visibility),
    index("idx_capsules_origin").on(table.origin),
    index("idx_capsules_network").on(table.network),
    index("idx_capsules_fs_writes").on(table.fsWrites),
    index("idx_capsules_side_effects").on(table.sideEffects),
    index("idx_capsules_secrets_required").on(table.secretsRequired),
  ],
);

export const capsuleAccessGrants = sqliteTable(
  "capsule_access_grants",
  {
    id: text("id").primaryKey(),
    capsuleId: text("capsule_id").notNull(),
    userId: text("user_id").notNull(),
    grantedByUserId: text("granted_by_user_id").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_capsule_access_grants_capsule_user").on(
      table.capsuleId,
      table.userId,
    ),
    index("idx_capsule_access_grants_capsule").on(table.capsuleId),
    index("idx_capsule_access_grants_user").on(table.userId),
  ],
);

// Capsule Network v0. Immutable portable `.capsule` transports live in R2;
// D1 stores only lifecycle state and safe metadata produced by the canonical
// Rust verifier. `rootComputationRef` is Capsule identity; `id` is transport
// identity and `storageKey` is never exposed as a public identifier.
export const capsuleBundles = sqliteTable(
  "capsule_bundles",
  {
    id: text("id").primaryKey(),
    ownerUserId: text("owner_user_id").notNull(),
    transportDigest: text("transport_digest").notNull(),
    sizeBytes: integer("size_bytes").notNull(),
    storageKey: text("storage_key").notNull(),
    validationStatus: text("validation_status").notNull().default("uploading"),
    rootComputationRef: text("root_computation_ref"),
    /** v3 portable-application identity. Never projected into ComputationRef. */
    profile: text("profile"),
    rootContractRef: text("root_contract_ref"),
    applicationRef: text("application_ref"),
    derivationRefsJson: text("derivation_refs_json"),
    validatorReportJson: text("validator_report_json"),
    formatVersion: integer("format_version"),
    materializationsJson: text("materializations_json"),
    exportedPortsJson: text("exported_ports_json"),
    requiredBindingsJson: text("required_bindings_json"),
    workspaceFileCount: integer("workspace_file_count"),
    structureJson: text("structure_json"),
    objectCount: integer("object_count"),
    decodedSize: integer("decoded_size"),
    claimedParentPostId: text("claimed_parent_post_id"),
    claimedParentRoot: text("claimed_parent_root"),
    parentReachable: integer("parent_reachable", { mode: "boolean" }),
    idempotencyKey: text("idempotency_key"),
    rejectionCode: text("rejection_code"),
    /** Optional transport identity for a content-addressed object graph. */
    objectGraphId: text("object_graph_id"),
    uploadExpiresAt: text("upload_expires_at").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    validatedAt: text("validated_at"),
  },
  (table) => [
    index("idx_capsule_bundles_owner_created").on(
      table.ownerUserId,
      table.createdAt,
    ),
    index("idx_capsule_bundles_status_created").on(
      table.validationStatus,
      table.createdAt,
    ),
    index("idx_capsule_bundles_root").on(table.rootComputationRef),
    uniqueIndex("idx_capsule_bundles_object_graph")
      .on(table.objectGraphId)
      .where(sql`${table.objectGraphId} IS NOT NULL`),
    uniqueIndex("idx_capsule_bundles_owner_idempotency")
      .on(table.ownerUserId, table.idempotencyKey)
      .where(sql`${table.idempotencyKey} IS NOT NULL`),
  ],
);

/** Direct .capsule -> Personal App import provenance and hosted K receipt. */
export const portableApplicationImports = sqliteTable(
  "portable_application_imports",
  {
    id: text("id").primaryKey(),
    ownerUserId: text("owner_user_id").notNull(),
    bundleId: text("bundle_id").notNull(),
    instanceId: text("instance_id").notNull(),
    materializationId: text("materialization_id").notNull(),
    bundleSha256: text("bundle_sha256").notNull(),
    rootContractRef: text("root_contract_ref").notNull(),
    applicationRef: text("application_ref").notNull(),
    selectedDerivationRef: text("selected_derivation_ref").notNull(),
    privateFormationJobId: text("private_formation_job_id"),
    /** Explicit per-Instance placement; outside Contract/Derivation identity. */
    placementJson: text("placement_json")
      .notNull()
      .default('{"kind":"managed"}'),
    /** Trial snapshot: 0 = unlimited; NULL preserves the legacy five-minute cap. */
    trialLimitSeconds: integer("public_trial_limit_seconds"),
    /** Ephemeral execution identity. Null for browser/static realizations. */
    runId: text("run_id"),
    leaseId: text("lease_id"),
    /** Content-addressed workspace delivered through the existing lease path. */
    workspaceMaterializationRef: text("workspace_materialization_ref"),
    /** Mutable setup gate outside K/D; null once a Run has been admitted. */
    launchBlockedReason: text("launch_blocked_reason"),
    launchBlockedPolicyReason: text("launch_blocked_policy_reason"),
    /** Instance/Contract-bound encrypted runtime inputs. A fresh one-time
     * delivery grant is derived for each Run; plaintext is never persisted. */
    bindingConfigEncrypted: text("binding_config_encrypted"),
    bindingConfigGeneration: integer("binding_config_generation")
      .notNull()
      .default(0),
    /** Snapshot installed into this independent Instance before launch. */
    instanceSnapshotRef: text("instance_snapshot_ref"),
    snapshotBindingsJson: text("snapshot_bindings_json"),
    snapshotRestoredAt: text("snapshot_restored_at"),
    verificationStatus: text("verification_status")
      .notNull()
      .default("pending"),
    verificationReceiptJson: text("verification_receipt_json"),
    /** Evidence of the latest attempt that PASSED. A new attempt clears
     * verification_receipt_json but never touches these — past success is a
     * route-reuse hint, not proof the current Run satisfies K. */
    lastVerifiedReceiptJson: text("last_verified_receipt_json"),
    lastVerifiedRunId: text("last_verified_run_id"),
    lastVerifiedLeaseId: text("last_verified_lease_id"),
    lastVerifiedAt: text("last_verified_at"),
    /** Hard bound on the in-flight attempt; past this the attempt is
     * reconciled to interrupted instead of waiting forever. */
    attemptDeadlineAt: text("attempt_deadline_at"),
    /** 'interrupted' (never reached a verdict; retryable) vs 'unsatisfied'
     * (observations ran and K failed; not retryable by a wake). */
    verificationFailureKind: text("verification_failure_kind"),
    /** Durable imports are normal Personal Apps; public_try is a bounded
     * Discover preview. This lifecycle metadata is outside K and D. */
    sessionKind: text("session_kind").notNull().default("durable"),
    /** First moment the app surface became usable. The user-facing trial
     * clock starts here, not at allocation, and is set at most once. */
    publicTryStartedAt: text("public_try_started_at"),
    expiresAt: text("expires_at"),
    stoppedAt: text("stopped_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    verifiedAt: text("verified_at"),
    /** #1572: exactly one ACTIVE import row per Instance. A candidate row
     *  (active = 0) exists beside it only while a Derivation adoption is in
     *  flight, so the existing verification-job path can produce the new D's
     *  Contract receipt without a second Instance. */
    active: integer("active").notNull().default(1),
    /** The adoption generation this row was made active under. CAS version. */
    adoptionGeneration: integer("adoption_generation").notNull().default(0),
    adoptedAt: text("adopted_at"),
    adoptionId: text("adoption_id"),
  },
  (table) => [
    index("idx_portable_app_import_owner_bundle_derivation").on(
      table.ownerUserId,
      table.bundleId,
      table.selectedDerivationRef,
      table.createdAt,
    ),
    uniqueIndex("idx_portable_app_import_active_instance")
      .on(table.instanceId)
      .where(sql`${table.active} = 1`),
    index("idx_portable_app_import_instance_history").on(
      table.instanceId,
      table.createdAt,
    ),
    uniqueIndex("idx_portable_app_import_run")
      .on(table.runId)
      .where(sql`${table.runId} IS NOT NULL`),
    uniqueIndex("idx_portable_app_import_lease")
      .on(table.leaseId)
      .where(sql`${table.leaseId} IS NOT NULL`),
    index("idx_portable_app_import_public_try_expiry")
      .on(table.sessionKind, table.expiresAt)
      .where(
        sql`${table.sessionKind} = 'public_try' AND ${table.stoppedAt} IS NULL`,
      ),
  ],
);

/** A hashed, Run/lease-bound capability for rotating one refreshable Binding. */
export const portableBindingUpdateGrants = sqliteTable(
  "portable_binding_update_grants",
  {
    id: text("id").primaryKey(),
    instanceId: text("instance_id").notNull(),
    runId: text("run_id").notNull(),
    leaseId: text("lease_id").notNull(),
    bindingId: text("binding_id").notNull(),
    tokenSha256: text("token_sha256").notNull().unique(),
    configGeneration: integer("config_generation").notNull(),
    expiresAt: text("expires_at").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    rotatedAt: text("rotated_at"),
  },
  (table) => [
    uniqueIndex("idx_portable_binding_update_grants_run_binding").on(
      table.runId,
      table.bindingId,
    ),
    index("idx_portable_binding_update_grants_instance").on(
      table.instanceId,
      table.expiresAt,
    ),
  ],
);

/** Idempotent reservation for one independent portable import operation. */
export const portableApplicationImportRequests = sqliteTable(
  "portable_application_import_requests",
  {
    /** Original session request participates in operation idempotency. NULL = legacy. */
    sessionRequestJson: text("session_request_json"),
    privateFormationJobId: text("private_formation_job_id"),
    id: text("id").primaryKey(),
    ownerUserId: text("owner_user_id").notNull(),
    idempotencyKey: text("idempotency_key").notNull(),
    bundleId: text("bundle_id").notNull(),
    selectedDerivationRef: text("selected_derivation_ref").notNull(),
    placementJson: text("placement_json")
      .notNull()
      .default('{"kind":"managed"}'),
    status: text("status").notNull().default("preparing"),
    importId: text("import_id"),
    failureCode: text("failure_code"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    completedAt: text("completed_at"),
  },
  (table) => [
    uniqueIndex("idx_portable_app_import_request_owner_key").on(
      table.ownerUserId,
      table.idempotencyKey,
    ),
    uniqueIndex("idx_portable_app_import_request_import")
      .on(table.importId)
      .where(sql`${table.importId} IS NOT NULL`),
    index("idx_portable_app_import_request_preparing")
      .on(table.status, table.createdAt)
      .where(sql`${table.status} = 'preparing'`),
  ],
);

export const portableApplicationVerificationJobs = sqliteTable(
  "portable_application_verification_jobs",
  {
    id: text("id").primaryKey(),
    importId: text("import_id").notNull(),
    status: text("status").notNull().default("queued"),
    agentId: text("agent_id"),
    claimId: text("claim_id"),
    claimExpiresAt: text("claim_expires_at"),
    /** Canonical receipt for this attempt; retained when a later attempt runs. */
    verificationReceiptJson: text("verification_receipt_json"),
    /** Attempt fencing: fixed at mint time so a stale job can never act on —
     * or be claimed into — a newer attempt of the same import. */
    runId: text("run_id"),
    leaseId: text("lease_id"),
    deadlineAt: text("deadline_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    completedAt: text("completed_at"),
  },
  (table) => [
    index("idx_portable_app_verification_jobs_import").on(table.importId),
    index("idx_portable_app_verification_jobs_claim").on(
      table.status,
      table.createdAt,
    ),
    uniqueIndex("idx_portable_app_verification_jobs_active_import")
      .on(table.importId)
      .where(sql`${table.status} IN ('queued', 'claimed')`),
    index("idx_portable_app_verification_jobs_deadline")
      .on(table.deadlineAt)
      .where(sql`${table.status} IN ('queued', 'claimed')`),
  ],
);

/**
 * Publication evidence (ingress protection + real operation) for one
 * verification attempt. Additive: nothing here is read by the launch or
 * verification-ack path; only the publication gate reads it.
 */
export const portableApplicationVerificationEvidence = sqliteTable(
  "portable_application_verification_evidence",
  {
    id: text("id").primaryKey(),
    jobId: text("job_id").notNull(),
    kind: text("kind").notNull(),
    status: text("status").notNull(),
    bundleSha256: text("bundle_sha256").notNull(),
    runId: text("run_id"),
    leaseId: text("lease_id"),
    runnerId: text("runner_id"),
    runnerBuild: text("runner_build"),
    evidenceJson: text("evidence_json").notNull(),
    sha256: text("sha256").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
  (table) => [
    index("idx_portable_verification_evidence_job").on(
      table.jobId,
      table.kind,
      table.createdAt,
    ),
    index("idx_portable_verification_evidence_run").on(table.runId),
  ],
);

/** One authenticated Hosted Instance -> portable `.capsule` export. */
export const portableApplicationExportJobs = sqliteTable(
  "portable_application_export_jobs",
  {
    id: text("id").primaryKey(),
    ownerUserId: text("owner_user_id").notNull(),
    idempotencyKey: text("idempotency_key").notNull(),
    instanceId: text("instance_id").notNull(),
    importId: text("import_id").notNull(),
    sourceBundleId: text("source_bundle_id").notNull(),
    includeSavedData: integer("include_saved_data", { mode: "boolean" })
      .notNull()
      .default(false),
    portabilityProfile: text("portability_profile").notNull(),
    expectedStateRevision: integer("expected_state_revision"),
    expectedStateGeneration: integer("expected_state_generation"),
    captureManifestJson: text("capture_manifest_json"),
    status: text("status").notNull().default("capturing"),
    agentId: text("agent_id"),
    claimId: text("claim_id"),
    claimExpiresAt: text("claim_expires_at"),
    outputBundleId: text("output_bundle_id"),
    failureCode: text("failure_code"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    completedAt: text("completed_at"),
  },
  (table) => [
    uniqueIndex("idx_portable_application_export_owner_key").on(
      table.ownerUserId,
      table.idempotencyKey,
    ),
    index("idx_portable_application_export_claim").on(
      table.status,
      table.createdAt,
    ),
    uniqueIndex("idx_portable_application_export_output")
      .on(table.outputBundleId)
      .where(sql`${table.outputBundleId} IS NOT NULL`),
    index("idx_portable_application_export_instance").on(
      table.ownerUserId,
      table.instanceId,
      table.createdAt,
    ),
  ],
);

export const capsuleBundleValidationJobs = sqliteTable(
  "capsule_bundle_validation_jobs",
  {
    id: text("id").primaryKey(),
    bundleId: text("bundle_id").notNull().unique(),
    status: text("status").notNull().default("queued"),
    agentId: text("agent_id"),
    claimId: text("claim_id"),
    claimExpiresAt: text("claim_expires_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    completedAt: text("completed_at"),
  },
  (table) => [
    index("idx_capsule_bundle_validation_jobs_claim").on(
      table.status,
      table.createdAt,
    ),
  ],
);

// Large Capsule transport lane. The index remains small; physical objects are
// quarantined under tenant-scoped digest keys and never become a global
// private-object existence oracle.
export const capsuleObjectGraphs = sqliteTable(
  "capsule_object_graphs",
  {
    id: text("id").primaryKey(),
    ownerUserId: text("owner_user_id").notNull(),
    tenantScope: text("tenant_scope").notNull(),
    idempotencyKey: text("idempotency_key").notNull(),
    rootComputationRef: text("root_computation_ref").notNull(),
    indexDigest: text("index_digest").notNull(),
    indexSha256: text("index_sha256").notNull(),
    indexSize: integer("index_size").notNull(),
    indexStorageKey: text("index_storage_key").notNull().unique(),
    visibilityPolicy: text("visibility_policy").notNull(),
    status: text("status").notNull().default("uploading"),
    objectCount: integer("object_count").notNull(),
    logicalBytes: integer("logical_bytes").notNull(),
    objectsUploaded: integer("objects_uploaded").notNull().default(0),
    objectsStoredNew: integer("objects_stored_new").notNull().default(0),
    uniqueStoredBytes: integer("unique_stored_bytes").notNull().default(0),
    materializationsJson: text("materializations_json").notNull(),
    exportedPortsJson: text("exported_ports_json").notNull(),
    requiredBindingsJson: text("required_bindings_json").notNull(),
    bundleId: text("bundle_id"),
    rejectionCode: text("rejection_code"),
    uploadExpiresAt: text("upload_expires_at").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    validatedAt: text("validated_at"),
  },
  (table) => [
    uniqueIndex("idx_capsule_object_graphs_owner_idempotency").on(
      table.ownerUserId,
      table.idempotencyKey,
    ),
    index("idx_capsule_object_graphs_status_expiry").on(
      table.status,
      table.uploadExpiresAt,
    ),
    index("idx_capsule_object_graphs_owner_created").on(
      table.ownerUserId,
      table.createdAt,
    ),
  ],
);

export const capsuleObjectGraphObjects = sqliteTable(
  "capsule_object_graph_objects",
  {
    graphId: text("graph_id").notNull(),
    ordinal: integer("ordinal").notNull(),
    contentRef: text("content_ref").notNull(),
    sizeBytes: integer("size_bytes").notNull(),
    kind: text("kind").notNull(),
    referencesJson: text("references_json").notNull(),
    storageKey: text("storage_key").notNull(),
    uploadedBySession: integer("uploaded_by_session", { mode: "boolean" })
      .notNull()
      .default(false),
    storedNewBySession: integer("stored_new_by_session", { mode: "boolean" })
      .notNull()
      .default(false),
  },
  (table) => [
    primaryKey({ columns: [table.graphId, table.contentRef] }),
    uniqueIndex("idx_capsule_object_graph_objects_ordinal").on(
      table.graphId,
      table.ordinal,
    ),
    index("idx_capsule_object_graph_objects_storage").on(table.storageKey),
  ],
);

export const capsuleTenantCasObjects = sqliteTable(
  "capsule_tenant_cas_objects",
  {
    tenantScope: text("tenant_scope").notNull(),
    contentRef: text("content_ref").notNull(),
    sizeBytes: integer("size_bytes").notNull(),
    storageKey: text("storage_key").notNull().unique(),
    verifiedAt: text("verified_at").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
  (table) => [primaryKey({ columns: [table.tenantScope, table.contentRef] })],
);

export const capsuleObjectValidationJobs = sqliteTable(
  "capsule_object_validation_jobs",
  {
    id: text("id").primaryKey(),
    graphId: text("graph_id").notNull().unique(),
    status: text("status").notNull().default("queued"),
    agentId: text("agent_id"),
    claimId: text("claim_id"),
    claimExpiresAt: text("claim_expires_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    completedAt: text("completed_at"),
  },
  (table) => [
    index("idx_capsule_object_validation_jobs_claim").on(
      table.status,
      table.createdAt,
    ),
  ],
);

export const capsulePresentationAssets = sqliteTable(
  "capsule_presentation_assets",
  {
    id: text("id").primaryKey(),
    ownerUserId: text("owner_user_id").notNull(),
    bundleId: text("bundle_id").notNull(),
    rootComputationRef: text("root_computation_ref"),
    kind: text("kind").notNull(),
    contentType: text("content_type").notNull(),
    transportDigest: text("transport_digest").notNull(),
    // Content-digest dedup intentionally lets multiple frontier rows refer to
    // the same private R2 object. The bundle/kind/sequence tuple is unique.
    storageKey: text("storage_key").notNull(),
    width: integer("width"),
    height: integer("height"),
    sizeBytes: integer("size_bytes").notNull(),
    sequence: integer("sequence").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
  (table) => [
    uniqueIndex("idx_capsule_presentation_bundle_kind_sequence").on(
      table.bundleId,
      table.kind,
      table.sequence,
    ),
    index("idx_capsule_presentation_bundle_created").on(
      table.bundleId,
      table.createdAt,
    ),
    index("idx_capsule_presentation_root_sequence").on(
      table.rootComputationRef,
      table.sequence,
    ),
  ],
);

export const capsuleComposeJobs = sqliteTable(
  "capsule_compose_jobs",
  {
    id: text("id").primaryKey(),
    ownerUserId: text("owner_user_id").notNull(),
    leaseId: text("lease_id").notNull().unique(),
    runId: text("run_id").notNull().unique(),
    inputPostIdsJson: text("input_post_ids_json").notNull(),
    title: text("title").notNull(),
    status: text("status").notNull().default("queued"),
    outputBundleId: text("output_bundle_id"),
    outputPostId: text("output_post_id"),
    errorCode: text("error_code"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
  (table) => [
    index("idx_capsule_compose_owner_created").on(
      table.ownerUserId,
      table.createdAt,
    ),
    index("idx_capsule_compose_output_bundle").on(table.outputBundleId),
  ],
);

export const capsuleHostedSessions = sqliteTable(
  "capsule_hosted_sessions",
  {
    runId: text("run_id").primaryKey(),
    leaseId: text("lease_id").notNull().unique(),
    ownerUserId: text("owner_user_id").notNull(),
    /** Explicit execution principal. Anonymous Participation ids are not Ato users. */
    principalKind: text("principal_kind").notNull().default("user"),
    principalId: text("principal_id").notNull().default(""),
    parentPostId: text("parent_post_id").notNull(),
    parentRoot: text("parent_root").notNull(),
    /** Immutable Capsule root from which this Run was started. */
    currentComputationRef: text("current_computation_ref").notNull(),
    /** Runner-authoritative accepted operation order, never wall-clock order. */
    currentRunSeq: integer("current_run_seq").notNull().default(0),
    currentHeadUpdatedAt: text("current_head_updated_at").notNull(),
    /** The most recent CAS operation makes an immediate lost-response retry safe. */
    currentHeadOperationId: text("current_head_operation_id"),
    currentHeadBefore: text("current_head_before"),
    /** Runner-reported control endpoint; never inferred from a client request. */
    controlProtocolId: text("control_protocol_id"),
    controlPortId: text("control_port_id"),
    ownershipState: text("ownership_state").notNull().default("temporary"),
    continuationVisibility: text("continuation_visibility")
      .notNull()
      .default("private"),
    forkedAt: text("forked_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
  (table) => [
    index("idx_capsule_hosted_sessions_owner").on(
      table.ownerUserId,
      table.createdAt,
    ),
    index("idx_capsule_hosted_sessions_principal").on(
      table.principalKind,
      table.principalId,
      table.createdAt,
    ),
    check(
      "capsule_hosted_sessions_principal_kind_ck",
      sql`${table.principalKind} IN ('user', 'guest')`,
    ),
  ],
);

export const capsuleHostedCaptureAttempts = sqliteTable(
  "capsule_hosted_capture_attempts",
  {
    id: text("id").primaryKey(),
    runId: text("run_id").notNull(),
    status: text("status").notNull(),
    capturedBundleId: text("captured_bundle_id").unique(),
    objectGraphId: text("object_graph_id").unique(),
    childPostId: text("child_post_id"),
    errorCode: text("error_code"),
    claimedAt: text("claimed_at"),
    pointCapturedAt: text("point_captured_at"),
    uploadStartedAt: text("upload_started_at"),
    validationStartedAt: text("validation_started_at"),
    completedAt: text("completed_at"),
    queueMs: integer("queue_ms"),
    captureMs: integer("capture_ms"),
    uploadMs: integer("upload_ms"),
    validationMs: integer("validation_ms"),
    totalMs: integer("total_ms"),
    captureBarrierCount: integer("capture_barrier_count"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
  (table) => [
    index("idx_capsule_hosted_capture_attempts_run").on(
      table.runId,
      table.createdAt,
    ),
    index("idx_capsule_hosted_capture_attempts_status").on(
      table.status,
      table.createdAt,
    ),
    uniqueIndex("idx_capsule_capture_one_inflight")
      .on(table.runId)
      .where(
        sql`status IN ('requested', 'capturing', 'uploading', 'validating')`,
      ),
  ],
);

// Short-lived, one-time delivery envelope for recipient-supplied Bindings.
// Values are AES-GCM encrypted before D1 and are never placed in lease commands.
export const capsuleHostedBindingGrants = sqliteTable(
  "capsule_hosted_binding_grants",
  {
    runId: text("run_id").primaryKey(),
    encryptedPayload: text("encrypted_payload").notNull(),
    expiresAt: text("expires_at").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
);

// ─────────────────────────────────────────────
// Releases — バージョン付きリリース (Immutable)
// ─────────────────────────────────────────────

export const releases = sqliteTable(
  "releases",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → capsules.id */
    capsuleId: text("capsule_id").notNull(),
    /** SemVer string, e.g. "1.0.0" */
    version: text("version").notNull(),

    // ── Artifact ──
    /** R2 object key, e.g. "capsules/<id>/1.0.0.sync" */
    artifactKey: text("artifact_key").notNull(),
    /** "blake3:a1b2c3..." */
    contentHash: text("content_hash").notNull(),
    /** File size in bytes */
    sizeBytes: integer("size_bytes").notNull(),
    /** Markdown release notes for this version */
    releaseNotes: text("release_notes").notNull().default(""),
    /** Source commit hash for this release */
    sourceCommit: text("source_commit"),
    /** Build system / identity for this release */
    builderIdentity: text("builder_identity"),

    // ── Manifest snapshot ──
    /** capsule.toml as JSON string */
    manifest: text("manifest").notNull(),
    /** JSON array of capability strings */
    capabilities: text("capabilities").notNull().default("[]"),

    // ── Signature ──
    /** Ed25519 signature JSON */
    signature: text("signature").notNull(),
    /** verified | unverified */
    signatureStatus: text("signature_status").notNull().default("verified"),

    // ── Status ──
    /** published | yanked */
    status: text("status").notNull().default("published"),

    /**
     * FK (logical) → capsule_revisions.id (drizzle/0157). Set only by the v3
     * distribution export job (B2a, idempotency key
     * `capsule-export-v3:<revision_id>`) for a .capsule-derived release row.
     * resolveDistributionCandidate has no revision_id parameter, so a Store
     * Install session asking for an exact revision joins through this column
     * before ever calling it — see CAPSULE_BUNDLE_IMPORT_API.md. NULL for
     * every other release.
     */
    capsuleRevisionId: text("capsule_revision_id"),

    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    // Immutability constraint: same capsule + version cannot be re-published
    uniqueIndex("idx_releases_capsule_version").on(
      table.capsuleId,
      table.version,
    ),
    /**
     * One v3 distribution release per REVISION — unique on
     * capsuleRevisionId ALONE. capsule_revisions.id is already a globally
     * unique primary key, so scoping by capsuleId too would let a
     * mismatched-capsule row slip through instead of making that
     * impossible. See column doc.
     */
    uniqueIndex("idx_releases_capsule_revision")
      .on(table.capsuleRevisionId)
      .where(sql`${table.capsuleRevisionId} IS NOT NULL`),
    /** Non-unique, for B2b's (capsule_id, revision_id) lookup — see column doc. */
    index("idx_releases_capsule_revision_scope").on(
      table.capsuleId,
      table.capsuleRevisionId,
    ),
  ],
);

export const sourceSnapshots = sqliteTable(
  "source_snapshots",
  {
    id: text("id").primaryKey(),
    repoNamespace: text("repo_namespace").notNull(),
    repoName: text("repo_name").notNull(),
    sourceUrlNormalized: text("source_url_normalized").notNull(),
    revisionId: text("revision_id").notNull(),
    sourceTreeHash: text("source_tree_hash").notNull(),
    subdir: text("subdir").notNull().default("."),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_source_snapshots_identity").on(
      table.sourceUrlNormalized,
      table.revisionId,
      table.sourceTreeHash,
      table.subdir,
    ),
    index("idx_source_snapshots_url_revision").on(
      table.sourceUrlNormalized,
      table.revisionId,
    ),
    index("idx_source_snapshots_repo").on(table.repoNamespace, table.repoName),
  ],
);

export const recipes = sqliteTable(
  "recipes",
  {
    id: text("id").primaryKey(),
    authorPublisherId: text("author_publisher_id"),
    createdByUserId: text("created_by_user_id"),
    origin: text("origin").notNull(),
    trustLevel: text("trust_level").notNull(),
    recipeToml: text("recipe_toml").notNull(),
    recipeHash: text("recipe_hash").notNull(),
    targetLabel: text("target_label"),
    platformOs: text("platform_os").notNull().default("any"),
    platformArch: text("platform_arch").notNull().default("any"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_recipes_hash").on(table.recipeHash),
    index("idx_recipes_author_publisher").on(table.authorPublisherId),
    index("idx_recipes_created_by_user").on(table.createdByUserId),
    index("idx_recipes_origin_trust").on(table.origin, table.trustLevel),
    index("idx_recipes_platform").on(table.platformOs, table.platformArch),
  ],
);

export const sourceRecipeBindings = sqliteTable(
  "source_recipe_bindings",
  {
    id: text("id").primaryKey(),
    sourceUrlNormalized: text("source_url_normalized").notNull(),
    sourceSnapshotId: text("source_snapshot_id"),
    recipeId: text("recipe_id").notNull(),
    selectorJson: text("selector_json").notNull().default("{}"),
    bindingStatus: text("binding_status").notNull().default("proposed"),
    smokeStatus: text("smoke_status").notNull().default("unknown"),
    verificationJson: text("verification_json").notNull().default("{}"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_source_recipe_bindings_unique").on(
      table.sourceUrlNormalized,
      table.recipeId,
      table.selectorJson,
    ),
    index("idx_source_recipe_bindings_source").on(table.sourceUrlNormalized),
    index("idx_source_recipe_bindings_snapshot").on(table.sourceSnapshotId),
    index("idx_source_recipe_bindings_recipe").on(table.recipeId),
    index("idx_source_recipe_bindings_status").on(
      table.bindingStatus,
      table.smokeStatus,
    ),
  ],
);

export const sourceImports = sqliteTable(
  "source_imports",
  {
    id: text("id").primaryKey(),
    sourceSnapshotId: text("source_snapshot_id").notNull(),
    recipeId: text("recipe_id"),
    bindingId: text("binding_id"),
    importSource: text("import_source").notNull(),
    importStatus: text("import_status").notNull().default("pending"),
    errorClass: text("error_class"),
    errorExcerpt: text("error_excerpt"),
    runReceiptJson: text("run_receipt_json").notNull().default("{}"),
    verificationJson: text("verification_json").notNull().default("{}"),
    createdByUserId: text("created_by_user_id"),
    idempotencyKey: text("idempotency_key").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_source_imports_idempotency").on(table.idempotencyKey),
    index("idx_source_imports_snapshot").on(table.sourceSnapshotId),
    index("idx_source_imports_recipe").on(table.recipeId),
    index("idx_source_imports_binding").on(table.bindingId),
    index("idx_source_imports_status").on(table.importStatus),
    index("idx_source_imports_created_by_user").on(table.createdByUserId),
  ],
);

export const capabilitySnapshots = sqliteTable(
  "capability_snapshots",
  {
    id: text("id").primaryKey(),
    recipeId: text("recipe_id").notNull(),
    sourceImportId: text("source_import_id"),
    network: text("network"),
    fsWrites: text("fs_writes"),
    sideEffects: text("side_effects"),
    secretsRequired: integer("secrets_required", { mode: "boolean" }),
    requiredEnvJson: text("required_env_json").notNull().default("[]"),
    servicesJson: text("services_json").notNull().default("[]"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_capability_snapshots_recipe").on(table.recipeId),
    index("idx_capability_snapshots_import").on(table.sourceImportId),
    index("idx_capability_snapshots_network").on(table.network),
    index("idx_capability_snapshots_fs_writes").on(table.fsWrites),
    index("idx_capability_snapshots_side_effects").on(table.sideEffects),
    index("idx_capability_snapshots_secrets_required").on(
      table.secretsRequired,
    ),
  ],
);

// ─────────────────────────────────────────────
// GitHub Sources — repo URL registration
// ─────────────────────────────────────────────

export const githubSources = sqliteTable(
  "github_sources",
  {
    id: text("id").primaryKey(),
    publisherId: text("publisher_id").notNull(),
    repoOwner: text("repo_owner").notNull(),
    repoName: text("repo_name").notNull(),
    repoUrlNormalized: text("repo_url_normalized").notNull().unique(),
    defaultBranch: text("default_branch").notNull().default("main"),
    channel: text("channel").notNull().default("stable"),
    visibility: text("visibility").notNull().default("unlisted"),
    verificationLevel: text("verification_level").notNull().default("none"),
    status: text("status").notNull().default("active"),
    lastSyncedAt: text("last_synced_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_github_sources_publisher").on(table.publisherId),
    index("idx_github_sources_owner_repo").on(table.repoOwner, table.repoName),
    index("idx_github_sources_status").on(table.status),
  ],
);

// ─────────────────────────────────────────────
// GitHub Sync Runs — audit trail for sync jobs
// ─────────────────────────────────────────────

export const githubSyncRuns = sqliteTable(
  "github_sync_runs",
  {
    id: text("id").primaryKey(),
    sourceId: text("source_id").notNull(),
    trigger: text("trigger").notNull().default("manual"),
    status: text("status").notNull().default("running"),
    startedAt: text("started_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    completedAt: text("completed_at"),
    targetCommitSha: text("target_commit_sha"),
    errorMessage: text("error_message"),
    failureReason: text("failure_reason"),
    signatureFailureReason: text("signature_failure_reason"),
    attemptCount: integer("attempt_count").notNull().default(0),
    lastAttemptAt: text("last_attempt_at"),
    etagCursor: text("etag_cursor"),
  },
  (table) => [
    index("idx_github_sync_runs_source").on(table.sourceId),
    index("idx_github_sync_runs_status").on(table.status),
    index("idx_github_sync_runs_started").on(table.startedAt),
  ],
);

// ─────────────────────────────────────────────
// GitHub App Installations — publisher bindings
// ─────────────────────────────────────────────

export const githubAppInstallations = sqliteTable(
  "github_app_installations",
  {
    id: text("id").primaryKey(),
    publisherId: text("publisher_id").notNull(),
    /**
     * The ACCOUNT this Connection belongs to (FK → Better Auth `user.id`).
     *
     * Nullable only because the publisher-scoped rows predate it. A publisher
     * requires a `github_id`, so keying a Connection off it alone would mean
     * only accounts that signed up through GitHub could ever have one — the
     * exact coupling this separates.
     */
    userId: text("user_id"),
    installationId: integer("installation_id").notNull(),
    accountId: integer("account_id").notNull(),
    accountLogin: text("account_login").notNull(),
    accountType: text("account_type").notNull().default("User"),
    repositorySelection: text("repository_selection")
      .notNull()
      .default("selected"),
    status: text("status").notNull().default("active"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_github_app_installations_installation").on(
      table.installationId,
    ),
    uniqueIndex("idx_github_app_installations_publisher_account").on(
      table.publisherId,
      table.accountLogin,
    ),
    index("idx_github_app_installations_publisher").on(table.publisherId),
    index("idx_github_app_installations_account").on(table.accountLogin),
    index("idx_github_app_installations_user").on(table.userId, table.status),
  ],
);

// ─────────────────────────────────────────────
// Release Artifacts — distribution candidates per release
// ─────────────────────────────────────────────

export const releaseArtifacts = sqliteTable(
  "release_artifacts",
  {
    id: text("id").primaryKey(),
    releaseId: text("release_id").notNull(),
    sourceType: text("source_type").notNull().default("manual"),
    platformOs: text("platform_os").notNull().default("any"),
    platformArch: text("platform_arch").notNull().default("any"),
    fileName: text("file_name").notNull(),
    fileExt: text("file_ext").notNull().default("capsule"),
    upstreamAssetId: text("upstream_asset_id"),
    upstreamUrl: text("upstream_url"),
    mirrorMode: text("mirror_mode").notNull().default("direct"),
    mirrorKey: text("mirror_key"),
    sha256: text("sha256"),
    blake3: text("blake3"),
    sizeBytes: integer("size_bytes").notNull(),
    ownerStatus: text("owner_status").notNull().default("unverified"),
    signatureStatus: text("signature_status").notNull().default("unverified"),
    attestationStatus: text("attestation_status").notNull().default("unknown"),
    provenanceStatus: text("provenance_status").notNull().default("none"),
    sourceCommit: text("source_commit"),
    builderIdentity: text("builder_identity"),
    publishEventId: text("publish_event_id"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_release_artifacts_unique").on(
      table.releaseId,
      table.fileName,
    ),
    index("idx_release_artifacts_release").on(table.releaseId),
    index("idx_release_artifacts_platform").on(
      table.platformOs,
      table.platformArch,
    ),
    index("idx_release_artifacts_mirror").on(table.mirrorMode),
    index("idx_release_artifacts_owner").on(table.ownerStatus),
    index("idx_release_artifacts_attestation").on(table.attestationStatus),
  ],
);

// ─────────────────────────────────────────────
// Publish Events — audit log across manual/github/ci publish paths
// ─────────────────────────────────────────────

export const publishEvents = sqliteTable(
  "publish_events",
  {
    id: text("id").primaryKey(),
    capsuleId: text("capsule_id").notNull(),
    releaseId: text("release_id"),
    trigger: text("trigger").notNull().default("manual"),
    sourceRepo: text("source_repo"),
    sourceCommit: text("source_commit"),
    workflowRunId: text("workflow_run_id"),
    status: text("status").notNull().default("received"),
    rejectionReason: text("rejection_reason"),
    idempotencyKey: text("idempotency_key"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_publish_events_idempotency").on(table.idempotencyKey),
    index("idx_publish_events_capsule").on(table.capsuleId),
    index("idx_publish_events_release").on(table.releaseId),
    index("idx_publish_events_status").on(table.status),
  ],
);

/**
 * The append-only ledger backing `capsules.run_count` (review Blocker 1):
 * an exactly-once event per `(kind, run_id)`, inserted ONLY from a
 * server-observed state transition (a run's/lease's first arrival at
 * `ready`), never from a client-callable "increment" endpoint. Callers
 * insert with `onConflictDoNothing()`; migration 0122's
 * trg_capsule_run_events_increment trigger increments the counter as
 * part of the SAME statement/transaction as this insert — see
 * services/run_count.ts. `kind` is currently always "ready"; kept as a
 * column (rather than a bare run_id unique index) so a future distinct
 * countable event can share this table without a new one.
 */
export const capsuleRunEvents = sqliteTable(
  "capsule_run_events",
  {
    id: text("id").primaryKey(),
    capsuleId: text("capsule_id").notNull(),
    runId: text("run_id").notNull(),
    kind: text("kind").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_capsule_run_events_unique").on(table.kind, table.runId),
    index("idx_capsule_run_events_capsule").on(table.capsuleId),
  ],
);

// ─────────────────────────────────────────────
// Runs — launched app instances (local or cloud)
//
// The row records *intent + lifecycle*; actual compute is performed by
// the desktop companion (local) or a Connected/Managed Cloud runner. The
// API never executes user code — it tracks status and hands back the
// URL / deep link the runner needs.
// ─────────────────────────────────────────────

export const runs = sqliteTable(
  "runs",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → capsules.id (null for un-imported source runs) */
    capsuleId: text("capsule_id"),
    /** FK → run_previews.id */
    previewId: text("preview_id"),
    /** FK → user.id (null for anonymous local runs) */
    userId: text("user_id"),
    /** local | cloud | external-runner | cloudflare-sandbox */
    placement: text("placement").notNull(),
    /** queued | resolving | building | provisioning | starting | ready | failed */
    status: text("status").notNull().default("queued"),
    /** Opaque runner session id */
    sessionId: text("session_id"),
    /** Opaque app instance id */
    appInstanceId: text("app_instance_id"),
    /** Execution identity / receipt id */
    executionId: text("execution_id"),
    /** pure | host-bound | state-bound | time-bound | network-bound | best-effort */
    reproducibilityClass: text("reproducibility_class"),
    /** JSON array of { kind, url } */
    urlsJson: text("urls_json").notNull().default("[]"),
    /**
     * JSON: the #581 launch-preparation bridge plan for a managed-runner cloud
     * run (LaunchPreparationBridgePlan — flat identity refs + the reference-only
     * PrepareSession command). Null for local / legacy-cloud / external runs.
     * Never contains raw secrets or observed runtime facts. See
     * src/services/launch_preparation.ts and ato docs/specs/launch-preparation-plan.md.
     */
    launchPlanJson: text("launch_plan_json"),
    /** JSON: resolved source descriptor */
    sourceJson: text("source_json"),
    /** JSON: { code, message } on failure */
    errorJson: text("error_json"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_runs_capsule").on(table.capsuleId),
    index("idx_runs_user").on(table.userId),
    index("idx_runs_status").on(table.status),
  ],
);

// ─────────────────────────────────────────────
// Diagnostic Reports — failure reports for a capsule RUN on a runner (#38).
//
// Scope: a *capsule run's* failure, classified by owner (toml/repo/ato/
// provider/user_env). NOT ato's own front-end errors. v0 is DERIVED from the
// runner's existing failure callback (POST /v1/runner-leases/:id/status with
// { error: { code, message, log_tail? } }) — no separate upload subsystem.
//
// This table is the D1 index (small, queryable). The (already runner-redacted)
// log tail body lives in R2 (ARTIFACT_BUCKET, `diagnostics/` prefix), referenced
// by a content-addressed key; `chunkSha256` === sha256(log_tail). The summary
// and manifest the PWA reads are derived from these columns. Read surface:
// GET /v1/diagnostics/reports?run_id=… and /:id[/manifest|/chunks/:cid].
// ─────────────────────────────────────────────
export const diagnosticReports = sqliteTable(
  "diagnostic_reports",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → user.id — the run owner; ALL reads are scoped to this. */
    userId: text("user_id").notNull(),
    /** FK → runs.id. The PWA queries by this (it passes the run id as
     *  `execution_id`); the canonical join key for "why did this run fail". */
    runId: text("run_id").notNull(),
    /** Originating runner lease (provenance). */
    leaseId: text("lease_id"),
    /** Execution-receipt id (blake3) when the run got far enough to emit one. */
    executionId: text("execution_id"),
    /** FK → capsules.id (null for un-imported source runs). */
    capsuleId: text("capsule_id"),
    /** Resolved "publisher/slug" at creation, best-effort (null if unresolved). */
    capsuleRef: text("capsule_ref"),
    /** open | sealing | ready | failed | expired. v0 reports are born `ready`. */
    status: text("status").notNull().default("ready"),
    /** info | warning | error | fatal */
    severity: text("severity").notNull().default("error"),
    /** AtoErrorClass vocabulary (open). */
    errorClass: text("error_class"),
    /** toml | repo | ato | provider | user_env */
    likelyOwner: text("likely_owner"),
    /** Raw runner failure code (provenance for the classification). */
    errorCode: text("error_code"),
    /** Redacted human message from the runner. */
    errorMessage: text("error_message"),
    /** First observed failure line (redacted). */
    firstFailure: text("first_failure"),
    /** Actionable next step from the classifier. */
    suggestedNextAction: text("suggested_next_action"),
    /** ErrorReportEnvelope contract version the runner submitted ("v1"). Null
     *  for reports DERIVED from the lease failure callback (no envelope). */
    envelopeVersion: text("envelope_version"),
    /** Server-side redaction pass applied before persisting (e.g. "server-v1").
     *  Provenance for what scrubbing the stored bodies/message went through. */
    redactionVersion: text("redaction_version"),
    /** sha256(log_tail) — content address + chunk id. Null when no log. */
    chunkSha256: text("chunk_sha256"),
    /** R2 object key for the log chunk. Null when no log. */
    chunkKey: text("chunk_key"),
    /** Uncompressed byte length of the stored log chunk. */
    chunkBytes: integer("chunk_bytes"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    sealedAt: text("sealed_at"),
    /** Retention horizon (v0: 14 days from creation). */
    expiresAt: text("expires_at"),
  },
  (table) => [
    index("idx_diag_reports_user_run").on(table.userId, table.runId),
    index("idx_diag_reports_user_created").on(table.userId, table.createdAt),
  ],
);

// ─────────────────────────────────────────────
// Capsule Submissions — public capsule "apply to list" flow
//
// Backs POST /v1/store/apply. A submission is a GitHub-public-repo listing
// application: source provenance (resolved commit SHA), Store listing
// metadata, policy declaration, a resolved runtime preview, and the
// server-side automated check results. Review state machine:
//   draft → source_validated → preview_generated → submitted
//         → needs_changes → approved → published | rejected
// ─────────────────────────────────────────────

export const capsuleSubmissions = sqliteTable(
  "capsule_submissions",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → user.id (applicant) */
    userId: text("user_id").notNull(),
    /** review state */
    status: text("status").notNull().default("submitted"),
    /** JSON: { github_url, owner, repo, subdirectory?, ref_input?, resolved_commit_sha, capsule_toml_path? } */
    sourceJson: text("source_json").notNull(),
    /** JSON: Store listing metadata (name, slug, tagline, descriptions, media, …) */
    listingJson: text("listing_json").notNull(),
    /**
     * Typed pre-setup Manifest draft. This is the authoring SSOT until a full
     * Effective Manifest exists; listing_json is its compatibility projection.
     */
    manifestDraftJson: text("manifest_draft_json"),
    /** JSON: policy declaration booleans */
    policyJson: text("policy_json").notNull(),
    /** JSON: resolved runtime preview (runtime/driver/env/network/state/…) */
    runtimePreviewJson: text("runtime_preview_json").notNull().default("{}"),
    /** JSON: server-side automated check results [{ key, status, message }] */
    checksJson: text("checks_json").notNull().default("[]"),
    /** uploaded asset uuids (icon/banner/screenshots) */
    assetRefsJson: text("asset_refs_json").notNull().default("[]"),
    /** raw capsule.toml the submitter wants listed (from repo or uploaded) */
    capsuleTomlContent: text("capsule_toml_content"),
    /** "repo" | "uploaded" — provenance of capsule_toml_content */
    capsuleTomlOrigin: text("capsule_toml_origin"),
    /** when listing a variant: what differs from the already-listed capsule */
    recipeNotes: text("recipe_notes"),
    /** 1 when this is a separate version/variant of an already-listed repo */
    isVariant: integer("is_variant").notNull().default(0),
    /** reviewer feedback (needs_changes / rejected) */
    reviewNotes: text("review_notes"),
    /**
     * FK → capsule_submission_candidates.id (wizard lane, drizzle/0116): the
     * candidate whose snapshot the publish promoted. NULL for the classic
     * store-apply lane and for wizard submissions not yet published.
     */
    publishedCandidateId: text("published_candidate_id"),
    /** Public launch path assigned at publish (wizard lane). NULL until then. */
    launchPath: text("launch_path"),
    /**
     * FK → capsules.id (wizard lane, drizzle/0125): the UNLISTED capsule row
     * pinned for this submission at the first Step-3 build start. Its presence
     * makes `pinCapsuleForSubmission` idempotent. NULL for the classic
     * store-apply lane and for wizard drafts that never started a build.
     */
    wizardCapsuleId: text("wizard_capsule_id"),
    /**
     * Monotonic Source SELECTION version (drizzle/0130).
     *
     * Incremented whenever repository, requested ref or resolved commit
     * changes. A build carries the version it started under; the attach at
     * completion is conditional on it, so a build that finishes after the
     * author changed the source cannot overwrite the newer selection.
     */
    sourceSelectionVersion: integer("source_selection_version")
      .notNull()
      .default(1),
    /**
     * 0 = shipped repository-definition wizard.
     * 1 = source-first authoring session (drizzle/0137).
     *
     * The explicit version keeps the stricter clean-replay publish gate from
     * becoming an accidental compatibility fallback.
     */
    authoringModelVersion: integer("authoring_model_version")
      .notNull()
      .default(0),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_capsule_submissions_user").on(table.userId),
    index("idx_capsule_submissions_status").on(table.status),
    // Capsule Studio list keyset pagination (drizzle/0141).
    index("idx_capsule_submissions_user_updated").on(
      table.userId,
      table.updatedAt,
      table.id,
    ),
  ],
);

// ─────────────────────────────────────────────
// Source-first Capsule authoring — drizzle/0137.
// ─────────────────────────────────────────────

export const capsuleAuthoringSessions = sqliteTable(
  "capsule_authoring_sessions",
  {
    id: text("id").primaryKey(),
    submissionId: text("submission_id").notNull().unique(),
    sourceKind: text("source_kind").notNull(),
    state: text("state").notNull().default("created"),
    setupMode: text("setup_mode"),
    sourceRevisionId: text("source_revision_id"),
    sourceClosureId: text("source_closure_id"),
    currentCapsuleRevisionId: text("current_capsule_revision_id"),
    resolutionLockDigest: text("resolution_lock_digest"),
    currentStateDiffDigest: text("current_state_diff_digest"),
    selectedScreenshotAssetId: text("selected_screenshot_asset_id"),
    currentProgramIntentId: text("current_program_intent_id"),
    currentSourceOverlayId: text("current_source_overlay_id"),
    currentCleanReplayReceiptId: text("current_clean_replay_receipt_id"),
    currentReadyStateSealId: text("current_ready_state_seal_id"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [index("idx_capsule_authoring_sessions_state").on(table.state)],
);

export const capsuleAuthoringLocalUploads = sqliteTable(
  "capsule_authoring_local_uploads",
  {
    id: text("id").primaryKey(),
    userId: text("user_id").notNull(),
    status: text("status").notNull().default("pending"),
    objectKey: text("object_key").notNull(),
    manifestToml: text("manifest_toml"),
    manifestDigest: text("manifest_digest"),
    sourceRoot: text("source_root").notNull().default("."),
    displayName: text("display_name").notNull(),
    observedFileCount: integer("observed_file_count").notNull(),
    observedUncompressedBytes: integer("observed_uncompressed_bytes").notNull(),
    archiveDigest: text("archive_digest"),
    compressedBytes: integer("compressed_bytes"),
    uncompressedBytes: integer("uncompressed_bytes"),
    fileCount: integer("file_count"),
    expiresAt: text("expires_at").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    completedAt: text("completed_at"),
  },
  (table) => [
    index("idx_capsule_authoring_local_uploads_owner").on(
      table.userId,
      table.createdAt,
    ),
  ],
);

// ─────────────────────────────────────────────
// Submission Wizard (interactive capture intake) — drizzle/0116.
//
// Three tables backing the wizard lane of capsule_submissions. Status
// vocabularies are DB-INTERNAL (design doc §5 state machines; CHECK-enforced
// in the migration) and are NEVER serialized to clients — the wizard read
// projection maps them to a coarse public phase vocabulary.
//
// SECURITY (ADR-003): the builder lease token is persisted HASH-ONLY
// (lease_token_hash). There is NO plaintext token column here, and none may
// ever be added.
// ─────────────────────────────────────────────

/**
 * The immutable Source Revision — which source was ACTUALLY resolved.
 *
 * Distinct from Source SELECTION (what the submitter asked for: a repository
 * and a possibly-moving `main`), and distinct from a Capsule Revision (Source
 * Closure + Normalized Program Intent, which `capsule_revisions` is shaped for
 * and this is not).
 *
 * A commit SHA alone is NOT the identity: the same commit resolves to different
 * source depending on submodule pins, Git LFS objects and source dependencies,
 * so the uniqueness index carries the closure digest and the resolver contract
 * version alongside it.
 *
 * Insert-only, enforced by triggers in drizzle/0130 rather than by convention —
 * an identity that can be edited afterwards is a mutable pointer with extra
 * steps. Deletes are refused outright: the house convention since drizzle/0064
 * is LOGICAL foreign keys with no REFERENCES clause, so SQLite cannot see who
 * still points at a revision and a "while referenced" rule would be
 * unenforceable.
 */
export const sourceRevisions = sqliteTable(
  "source_revisions",
  {
    /** srev_<ULID>. A plain row id: identity is the unique index below. */
    id: text("id").primaryKey(),
    /** `git_hosts.GitProvider` vocabulary, so Codeberg needs no new value. */
    provider: text("provider").notNull(),
    /**
     * Server-canonicalized, never the submitter's string, and never
     * credential-bearing. The DB CHECK on `@` is a backstop; the service layer
     * is what rejects userinfo, query, fragment and non-HTTPS.
     */
    canonicalRepository: text("canonical_repository").notNull(),
    /** Carried explicitly so a sha256 repo is not mis-keyed against sha1. */
    commitAlgorithm: text("commit_algorithm").notNull(),
    /** Full provider form only — 40 hex for sha1, 64 for sha256. */
    resolvedCommitSha: text("resolved_commit_sha").notNull(),
    /** `<algo>:<hex>` over the fully materialized tree, produced by the builder. */
    sourceTreeDigest: text("source_tree_digest").notNull(),
    /** WHICH projection rules produced that digest. Two digests under
     *  different rules are not comparable, so this is part of identity. */
    resolverContractVersion: text("resolver_contract_version").notNull(),
    /**
     * The builder's own receipt, recomputed and verified API-side.
     *
     * Deliberately NOT a pointer at `capsule_source_recipes`: that row is
     * written by the API at pin time, before any build, so it records what was
     * REQUESTED and cannot correspond to a closure digest. The body is stored
     * rather than referenced because a pointer into a mutable table would
     * reintroduce exactly that problem.
     */
    sourceReceiptDigest: text("source_receipt_digest").notNull(),
    sourceReceiptJson: text("source_receipt_json").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
  (table) => [
    /**
     * THE identity. Six elements: the same commit under a different closure is
     * a DIFFERENT revision, which is the entire point of the table.
     *
     * The receipt digest is deliberately NOT here. Same closure implies same
     * receipt; a differing receipt is producer non-determinism or tampering,
     * and including it would split one identity across two rows instead of
     * surfacing the contradiction. The service layer rejects that case with
     * SOURCE_REVISION_EVIDENCE_CONFLICT.
     */
    uniqueIndex("idx_source_revisions_identity").on(
      table.provider,
      table.canonicalRepository,
      table.commitAlgorithm,
      table.resolvedCommitSha,
      table.sourceTreeDigest,
      table.resolverContractVersion,
    ),
    check(
      // 'local_archive' added by drizzle/0156 for the .capsule bundle
      // importer (Slice 1, B1) and the pre-existing local-folder authoring
      // path, both of which canonicalize to
      // `ato-local://sha256/<64 lowercase hex>` (a digest, not the
      // transport-level upload id) in
      // services/submission_wizard/source_revision.ts.
      "source_revisions_provider_ck",
      sql`${table.provider} IN ('github','codeberg','local_archive')`,
    ),
    check(
      "source_revisions_commit_algorithm_ck",
      sql`${table.commitAlgorithm} IN ('sha1','sha256')`,
    ),
    check(
      "source_revisions_commit_len_ck",
      sql`(${table.commitAlgorithm} = 'sha1' AND length(${table.resolvedCommitSha}) = 40) OR (${table.commitAlgorithm} = 'sha256' AND length(${table.resolvedCommitSha}) = 64)`,
    ),
    check(
      "source_revisions_commit_lower_ck",
      sql`${table.resolvedCommitSha} = lower(${table.resolvedCommitSha})`,
    ),
    check(
      "source_revisions_tree_digest_ck",
      sql`instr(${table.sourceTreeDigest}, ':') > 1`,
    ),
    check(
      "source_revisions_receipt_digest_ck",
      sql`instr(${table.sourceReceiptDigest}, ':') > 1`,
    ),
    check(
      "source_revisions_receipt_json_ck",
      sql`json_valid(${table.sourceReceiptJson}) AND json_type(${table.sourceReceiptJson}) = 'object'`,
    ),
    check(
      "source_revisions_no_credentials_ck",
      sql`instr(${table.canonicalRepository}, '@') = 0`,
    ),
    check(
      "source_revisions_repo_lower_ck",
      sql`${table.canonicalRepository} = lower(${table.canonicalRepository})`,
    ),
  ],
);

export type SourceRevisionRow = typeof sourceRevisions.$inferSelect;

/**
 * Where a Source Revision's frozen bytes actually are.
 *
 * Separate from `sourceRevisions` because identity and materialization are
 * different facts with different lifetimes: a revision is what the source IS and
 * never changes, while an archive is one encoding of it and there can
 * legitimately be more than one. Putting the archive digest on the immutable row
 * would forbid a second encoding or require updating an immutable record.
 *
 * The same split the receipts make — `ato.source-receipt/v1` names the source,
 * `ato.source-materialization-receipt/v1` names the bytes.
 */
export const sourceMaterializations = sqliteTable(
  "source_materializations",
  {
    /** smat_<ULID>. A plain row id: identity is the unique index below. */
    id: text("id").primaryKey(),
    /** Logical FK → source_revisions.id (no REFERENCES, per convention since 0064). */
    sourceRevisionId: text("source_revision_id").notNull(),
    /** `ato.source-archive/v1`. Part of identity: a new format is a new
     *  legitimate encoding, not a contradiction of the old one. */
    archiveFormatVersion: text("archive_format_version").notNull(),
    /** `<algorithm>:<hex>` over the exact `.tar.zst` bytes. */
    sourceArchiveDigest: text("source_archive_digest").notNull(),
    /** Content-addressed, derived from the digest. Stored for readers, CHECKed
     *  so it cannot drift from the digest it encodes. */
    sourceArchiveObjectKey: text("source_archive_object_key").notNull(),
    /** Verified against the store on intake, so a truncated upload cannot be
     *  recorded as complete. */
    sizeBytes: integer("size_bytes").notNull(),
    /** Restated from the revision so a reader of this row alone can verify a
     *  fetched archive without a join. Must equal the revision's. */
    sourceTreeDigest: text("source_tree_digest").notNull(),
    /** The receipt and the digest the API recomputed for it, stored so a later
     *  reader can re-verify without trusting this table's own columns. */
    materializationReceiptDigest: text(
      "materialization_receipt_digest",
    ).notNull(),
    materializationReceiptJson: text("materialization_receipt_json").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
  (table) => [
    /**
     * Archiving is deterministic, so two materializations of one revision under
     * one format MUST agree. A disagreeing second insert loses here, and the
     * service compares what landed and refuses — the same shape as
     * SOURCE_REVISION_EVIDENCE_CONFLICT, for the same reason.
     */
    uniqueIndex("idx_source_materializations_identity").on(
      table.sourceRevisionId,
      table.archiveFormatVersion,
    ),
    index("idx_source_materializations_revision").on(table.sourceRevisionId),
    check(
      "source_materializations_archive_digest_ck",
      sql`instr(${table.sourceArchiveDigest}, ':') > 1`,
    ),
    check(
      "source_materializations_tree_digest_ck",
      sql`instr(${table.sourceTreeDigest}, ':') > 1`,
    ),
    check(
      "source_materializations_receipt_digest_ck",
      sql`instr(${table.materializationReceiptDigest}, ':') > 1`,
    ),
    check(
      "source_materializations_receipt_json_ck",
      sql`json_valid(${table.materializationReceiptJson}) AND json_type(${table.materializationReceiptJson}) = 'object'`,
    ),
    check("source_materializations_size_ck", sql`${table.sizeBytes} >= 0`),
    /**
     * The locator must BE the content address of the digest. A CHECK rather
     * than a service-layer rule because a locator that does not match its
     * content address is how unverified bytes come to be treated as verified,
     * and that must not be reachable by any writer.
     */
    check(
      "source_materializations_object_key_ck",
      sql`${table.sourceArchiveObjectKey} = 'source-archives/' || substr(${table.sourceArchiveDigest}, 1, instr(${table.sourceArchiveDigest}, ':') - 1) || '/' || substr(${table.sourceArchiveDigest}, instr(${table.sourceArchiveDigest}, ':') + 1)`,
    ),
  ],
);

export type SourceMaterializationRow =
  typeof sourceMaterializations.$inferSelect;

export const capsuleSubmissionAttempts = sqliteTable(
  "capsule_submission_attempts",
  {
    /** subatt_<ULID> (services/submission_wizard/ids.ts) */
    id: text("id").primaryKey(),
    /** FK → capsule_submissions.id */
    submissionId: text("submission_id").notNull(),
    /** 1-based ordinal within the submission (unique with submissionId). */
    attemptNumber: integer("attempt_number").notNull(),
    /**
     * pending | building | holding | quiescing | capturing |
     * accepting_source_available | accepting_source_lost | awaiting_confirm |
     * failed | expired | ended — DB-internal, never sent to clients.
     */
    status: text("status").notNull().default("pending"),
    /** 40-hex commit SHA the attempt builds from. */
    sourceCommit: text("source_commit").notNull(),
    /**
     * Digest of the capsule.toml recipe ("<algo>:<hex>"). This is AUTHORITATIVE:
     * attempt.recipe_digest is recomputed server-side from the resolved recipe
     * bytes (PR-2). Do NOT conflate it with source_json.capsule_toml_digest on
     * capsule_submissions, which is the submitter's DECLARED value and is only
     * verified at draft-create when inline content is supplied.
     */
    recipeDigest: text("recipe_digest").notNull(),
    /** Canonical execution identity (wire §6 / ADR-009); null until built. */
    executionId: text("execution_id"),
    /** HASH of the current claim generation's lease token — never plaintext. */
    leaseTokenHash: text("lease_token_hash"),
    /**
     * worker_claim_id (claim_<ULID>) of the CURRENT claim generation — the
     * opaque claim id, NOT a counter; the id IS the generation marker (a new
     * generation ⇔ a new claim_<ULID> + new token/hash pair). FENCING-4
     * compares it by exact equality. Null until first claimed.
     */
    workerClaimId: text("worker_claim_id"),
    /** Lease deadline (ISO); the lease sweep expires the attempt past it. */
    leaseExpiresAt: text("lease_expires_at"),
    /** Hold deadline (ISO) while the app is held for the submitter. */
    holdExpiresAt: text("hold_expires_at"),
    /** Builder-local held-session locator (§3.5) — never sent to clients. */
    liveSessionId: text("live_session_id"),
    /** FK → capsule_submission_candidates.id currently in flight, if any. */
    activeCandidateId: text("active_candidate_id"),
    /**
     * FK → capsule_snapshot_jobs.id (drizzle/0125): the ordinary snapshot job
     * this Step-3 VERIFICATION attempt enqueued. NULL for an interactive
     * (Step-4) attempt, which never goes through the snapshot job queue.
     */
    snapshotJobId: text("snapshot_job_id"),
    /** The builder job kind chosen from the repo's detected execution
     *  definition ('recipe' | 'compose_import' | 'interactive_capture').
     *  NULL until Step 3 starts. */
    jobKind: text("job_kind"),
    // ── Step 4 interactive lane (drizzle/0126, additive) ──
    /**
     * ADR-007 quiesce causality. The capture epoch a quiesce was requested for,
     * when it was requested, and when the proxy acked `quiesced{epoch,
     * inflight:0}`. `pause_permitted` in the control response (wire §3.3) is
     * TRUE only when quiesceEpoch === the pending capture epoch AND
     * quiesceAckedAt is set — never on a timer, never by builder assertion.
     * The drain timeout is fail-closed: no ack by the deadline aborts the
     * capture and returns the attempt to `holding`.
     */
    quiesceEpoch: integer("quiesce_epoch"),
    quiesceRequestedAt: text("quiesce_requested_at"),
    quiesceAckedAt: text("quiesce_acked_at"),
    /**
     * Hold locator from the §3.5 hold-ready report. These are LOOKUP KEYS into
     * snapshot_builder_ingress_slots — never URL fragments (ADR-004 SSRF).
     * `guestPort` is recorded for audit only. Never projected to a client.
     */
    builderId: text("builder_id"),
    slotId: text("slot_id"),
    guestPort: integer("guest_port"),
    /** Coarse builder progress (wire §3.4, the 9 stage values). */
    progressStage: text("progress_stage"),
    progressAt: text("progress_at"),
    /**
     * The immutable Source Revision this attempt is pinned to (drizzle/0130).
     *
     * NULL for every legacy row and for any attempt whose build has not yet
     * reported a source closure. The new publish path fails CLOSED on NULL
     * rather than guessing — a revision cannot be inferred after the fact,
     * because the closure it names was never measured.
     */
    sourceRevisionId: text("source_revision_id"),
    /**
     * The submission's `source_selection_version` when this attempt's build
     * STARTED. The attach at build completion is conditional on it, so a build
     * that finishes after the author changed the source is rejected by the
     * database rather than by a read-then-write race.
     */
    sourceSelectionVersion: integer("source_selection_version"),
    confirmedCandidateId: text("confirmed_candidate_id"),
    confirmedSourceRevisionId: text("confirmed_source_revision_id"),
    confirmedExecutionId: text("confirmed_execution_id"),
    confirmedAcceptanceId: text("confirmed_acceptance_id"),
    confirmedVerifySessionId: text("confirmed_verify_session_id"),
    confirmedListingDigest: text("confirmed_listing_digest"),
    /**
     * The pinned Capsule's `studio_version` AT CONFIRM TIME (drizzle/0155).
     *
     * Publish CASes on it. A confirmation is a statement about the Capsule as it
     * was when the submitter looked at it; if the Capsule moved afterwards —
     * another candidate publishing, a Studio edit — that confirmation is stale
     * and must be re-taken, not appended as the next revision.
     *
     * NULL for every attempt confirmed before 0155; publish then falls back to
     * the Capsule's current version, which is exactly the pre-0155 behaviour.
     */
    confirmedCapsuleStudioVersion: integer("confirmed_capsule_studio_version"),
    submitterConfirmedAt: text("submitter_confirmed_at"),
    /** Typed terminal failure mirrored from the current builder attempt. */
    failureStage: text("failure_stage"),
    failureCode: text("failure_code"),
    failureMessage: text("failure_message"),
    completedAt: text("completed_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
  (table) => [
    uniqueIndex("idx_capsule_submission_attempts_submission_number").on(
      table.submissionId,
      table.attemptNumber,
    ),
    index("idx_capsule_submission_attempts_status").on(table.status),
    uniqueIndex("idx_capsule_submission_attempt_confirmed_verify")
      .on(table.confirmedVerifySessionId)
      .where(sql`confirmed_verify_session_id IS NOT NULL`),
  ],
);

// TEMPORARY GC ROOT (PR-2): on a candidate report, ONE transaction stores
// status='captured' + executionId + snapshotId + artifactLocation + capturedAt
// here AND flips the parent attempt to accepting_source_available |
// accepting_source_lost (ADR-012). From report until canonical promotion
// (publish), this candidate row is the SOLE temporary GC root keeping the
// sealed artifact at artifactLocation alive — the artifact sweeper treats a
// live candidate as a retention hold. Status→evidence CHECK constraints
// (drizzle/0116) forbid a row from claiming a phase without the evidence that
// phase proves; artifactLocation is builder-internal and is NEVER projected.
export const capsuleSubmissionCandidates = sqliteTable(
  "capsule_submission_candidates",
  {
    /** cand_<ULID> */
    id: text("id").primaryKey(),
    /** FK → capsule_submission_attempts.id */
    attemptId: text("attempt_id").notNull(),
    /** Capture command cursor this candidate was minted for (≥ 1; 1:1). */
    captureEpoch: integer("capture_epoch").notNull(),
    /** Canonical execution identity; null until the candidate is reported. */
    executionId: text("execution_id"),
    /** Sealed snapshot for this candidate (plain snapshot_id — not a launch key). */
    snapshotId: text("snapshot_id"),
    /**
     * Sealed-artifact location (wire §3.6). The GC root's reclaimable pointer;
     * builder-internal, NEVER serialized to clients. Null until reported.
     */
    artifactLocation: text("artifact_location"),
    /** When the candidate was reported/captured (ISO). Null until reported. */
    capturedAt: text("captured_at"),
    /**
     * reserved | captured | accepted | confirmed | published | rejected |
     * discarded | superseded — DB-internal, never sent to clients.
     */
    status: text("status").notNull().default("reserved"),
    /**
     * The Source Revision this candidate was captured from (drizzle/0130).
     *
     * Copied from the attempt at reservation rather than read through it later,
     * because the attempt's current revision can move: a candidate is evidence
     * about ONE build, and a pointer that follows the attempt would silently
     * re-attribute it to source it was never captured from.
     *
     * NULL for every pre-v1 candidate.
     */
    sourceRevisionId: text("source_revision_id"),
    /** D3 acceptance-receipt envelope json (wire §3.7), stored verbatim. */
    acceptanceReceiptJson: text("acceptance_receipt_json"),
    /** When the acceptance run accepted this candidate (ISO). */
    acceptedAt: text("accepted_at"),
    /** When the submitter confirmed from a verify session (ISO). */
    submitterConfirmedAt: text("submitter_confirmed_at"),
    /** FK → capsule_submission_verify_sessions.id the confirm came from. */
    confirmedVerifySessionId: text("confirmed_verify_session_id"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
  (table) => [
    uniqueIndex("idx_capsule_submission_candidates_attempt_epoch").on(
      table.attemptId,
      table.captureEpoch,
    ),
    // A verify session is single-use for confirmation (partial: unconfirmed
    // candidates carry NULL and must not collide).
    uniqueIndex("idx_capsule_submission_candidates_confirmed_verify_session")
      .on(table.confirmedVerifySessionId)
      .where(sql`confirmed_verify_session_id IS NOT NULL`),
  ],
);

/**
 * OPERATOR-registered ingress addresses for snapshot builders (drizzle/0126).
 *
 * ADR-004 (SSRF): the wire §3.5 hold-ready message deliberately carries NO
 * upstream URL/host/address. The api derives the app-proxy upstream from the
 * builder's `(builder_id, slot_id)` against THIS table — rows are seeded out of
 * band by an operator, never by a builder request — so a builder can never
 * point the proxy at an address of its choosing. Unknown or revoked pair ⇒
 * hold-ready fails closed and NO binding is minted.
 *
 * `status` is a CODE allowlist ('active' | 'revoked'), no DB CHECK, following
 * the app_proxy_bindings.access_mode precedent (drizzle/0084).
 */
export const snapshotBuilderIngressSlots = sqliteTable(
  "snapshot_builder_ingress_slots",
  {
    id: text("id").primaryKey(),
    /** Matches the §3.5 `builder_id` exactly (string equality, no parsing). */
    builderId: text("builder_id").notNull(),
    /** Matches the §3.5 `slot_id` exactly. */
    slotId: text("slot_id").notNull(),
    /** The operator-registered absolute https origin this slot is fronted on. */
    publicUrl: text("public_url").notNull(),
    /** active | revoked (code allowlist). */
    status: text("status").notNull().default("active"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ','now'))`),
    revokedAt: text("revoked_at"),
  },
  (table) => [
    // One LIVE slot per (builder, slot); revoked rows stay for audit.
    uniqueIndex("idx_snapshot_builder_ingress_slots_live")
      .on(table.builderId, table.slotId)
      .where(sql`status = 'active'`),
  ],
);

// ─────────────────────────────────────────────
// Capsule source recipe — the canonical publish body for a store-apply capsule.
// The installable unit is NOT a built artifact: it is the source identity
// (github.com/owner/repo@commit_sha) + the recipe (capsule.toml). See
// docs/store-apply-decisions.md §2.
// ─────────────────────────────────────────────

export const capsuleSourceRecipes = sqliteTable(
  "capsule_source_recipes",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → capsules.id */
    capsuleId: text("capsule_id").notNull(),
    /** "github" (only kind today) */
    sourceKind: text("source_kind").notNull().default("github"),
    githubOwner: text("github_owner").notNull(),
    githubRepo: text("github_repo").notNull(),
    /** Point-in-time source identity — a full 40-char commit SHA. */
    commitSha: text("commit_sha").notNull(),
    /** Optional subdir within the repo. */
    subdirectory: text("subdirectory"),
    /** The capsule.toml the submitter listed. */
    recipeToml: text("recipe_toml"),
    /** blake3 of recipeToml (recipe integrity). */
    recipeHash: text("recipe_hash"),
    /** "repo" | "uploaded" */
    recipeOrigin: text("recipe_origin"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_capsule_source_recipes_capsule").on(table.capsuleId),
    index("idx_capsule_source_recipes_commit").on(table.commitSha),
  ],
);

// ─────────────────────────────────────────────
// Runner Devices — Connected Runner registry (control plane v0)
//
// A runner device is an execution endpoint a user has enrolled under their
// account: the desktop companion, a manually-installed connected runner
// (e.g. an OCI VM running `ato runner serve`), or a future hosted runner.
// This is the device list that `PlacementKind "external-runner"` placements
// target. Enrollment reuses the existing device-code-style login flow
// (routes/auth_bridge.ts): the runner CLI signs in, then registers itself
// here and receives a long-lived runner token (stored hashed, shown once).
//
// `online` is intentionally NOT a column: it is derived from last_seen_at
// at read time so the API never reports stale liveness as fact.
// ─────────────────────────────────────────────

export const runnerDevices = sqliteTable(
  "runner_devices",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → user.id (account owner) */
    userId: text("user_id").notNull(),
    displayName: text("display_name").notNull(),
    /** desktop_companion | connected_runner | hosted_runner */
    kind: text("kind").notNull().default("connected_runner"),
    /** Server-owned classification; never inferred from client kind or capabilities. */
    managementKind: text("management_kind", {
      enum: ["ato_managed", "user_managed"],
    })
      .notNull()
      .default("user_managed"),
    /** Explicit service pool membership; never written by owner registration/heartbeat. */
    managementPoolId: text("management_pool_id"),
    os: text("os"),
    arch: text("arch"),
    /** Policy capabilities used for admissibility, independent of implementation. */
    capabilitiesJson: text("capabilities_json").notNull().default("[]"),
    /** Diagnostic implementation metadata; never used as a selection key. */
    evaluatorMetadataJson: text("evaluator_metadata_json"),
    /**
     * JSON array of lease command kinds the runner can EXECUTE, advertised via
     * heartbeat (#106). The control plane gates dispatch on this so it never
     * sends a kind the runner would reject on-device (e.g. `run_capsule` to a
     * pre-#734 runner). Default = source-only.
     */
    supportedLeaseKindsJson: text("supported_lease_kinds_json")
      .notNull()
      .default('["run_source_sandbox"]'),
    /**
     * Session Surface Contract: structured presentation capabilities reported
     * by the runner. NULL means legacy/unreported; '[]' is a distinguishable
     * invalid-empty historical value. Malformed/empty values fail closed.
     */
    supportedSessionSurfacesJson: text("supported_session_surfaces_json"),
    /**
     * Absolute, non-loopback base URL where this runner exposes ready apps
     * (reverse proxy / tunnel). Null until the operator configures one;
     * required before this runner can report cross-device ready URLs.
     */
    publicBaseUrl: text("public_base_url"),
    /** SHA-256 (hex) of the runner bearer token. Plaintext is never stored. */
    tokenHash: text("token_hash").notNull(),
    /** Opaque bearer audience is bound server-side, not selected by the client. */
    tokenAudience: text("token_audience", {
      enum: ["ato-user-runner", "ato-managed-runner"],
    })
      .notNull()
      .default("ato-user-runner"),
    /** active | revoked */
    status: text("status").notNull().default("active"),
    /** `ato` agent version this runner last reported (register/heartbeat). */
    agentVersion: text("agent_version"),
    /** Max concurrent run slots this runner serves, advertised on its heartbeat
     *  (#632 N-slot executor). NULL = legacy runner that does not report
     *  capacity → treated as 1 (single-slot). The control plane gates lease
     *  dispatch on this vs the runner's currently-active lease count, so a full
     *  runner stops being handed leases instead of relying on it to decline. */
    maxSlots: integer("max_slots"),
    /** Per-runner self-update request (POST /:id/update): the operator's minimum
     *  ato version (floor) at request time. The runner self-updates to LATEST,
     *  not to this exact value. The heartbeat returns a directive while the runner
     *  is behind the LIVE configured floor (RUNNER_MIN_AGENT_VERSION); unsetting
     *  that env is a kill switch. Cleared once the runner satisfies the floor. */
    updateRequestedVersion: text("update_requested_version"),
    updateRequestedAt: text("update_requested_at"),
    /** ISO timestamp of the last accepted heartbeat (written by the API). */
    lastSeenAt: text("last_seen_at"),
    revokedAt: text("revoked_at"),
    /** UI-only "archived" (hidden) state, distinct from the `revoked` security
     *  state. Set via /archive; never affects token/heartbeat validity. */
    archivedAt: text("archived_at"),
    /** Operator "drain" (ato#1006 ato-admin): when set, the lease scheduler
     *  assigns NO new leases to this runner and it claims no new pending work,
     *  while existing in-flight leases keep running and its token stays valid.
     *  Cleared by /undrain. Distinct from `revoked` (which invalidates the token)
     *  and `archived_at` (UI-hide only). */
    drainedAt: text("drained_at"),
    /** Formation Worker control (PR2a): sha256 (64 lowercase hex) of the worker
     *  binary the operator's update request expects. NULL until configured.
     *  Only consulted while `update_requested_version` is set. */
    updateTargetDigest: text("update_target_digest"),
    /** Formation Worker control (PR2a): the lifecycle state a managed Formation
     *  worker last reported through /v1/internal/formation/workers/self
     *  (active | draining | quiescent | updating | verifying | rolled_back |
     *  quarantined). Operator-facing evidence only; never a claim gate. */
    formationWorkerState: text("formation_worker_state"),
    /** Formation Worker control (PR2a): bounded JSON of the last reported build
     *  identity (`commit` / `dirty` / `build_id` / `rustc` / `binary_sha256`).
     *  `binary_sha256` is what `update_required` compares against
     *  `update_target_digest`; a worker can never clear a request this way. */
    formationWorkerIdentityJson: text("formation_worker_identity_json"),
    /** Hardware Binding Layer (RFC hardware-contract-registry): JSON array of
     *  `hwc.*` contract IDs this runner has self-verified it can restore, sent
     *  via `supported_hardware_contracts` on register/heartbeat. Nullable with
     *  NO default (unlike `supportedLeaseKindsJson` above, which has a
     *  universally-safe non-empty default) — NULL means "this agent has never
     *  reported" (legacy_unreported, hardware compat falls back to the
     *  unmodified runner_class_id equality check); `'[]'` means "explicitly
     *  supports zero named contracts." These are different states with
     *  different routing implications and must not collapse to one value —
     *  see `parseHardwareContractsAdvertised` in `services/hardware_contract.ts`. */
    hardwareContractsAdvertisedJson: text("hardware_contracts_advertised_json"),
    /** Hardware Binding Layer (RFC snapshot-codec-registry): JSON array of
     *  `asc.*` codec IDs this runner can decode, sent via
     *  `supported_snapshot_codecs` on register/heartbeat. Same NULL-vs-'[]'
     *  semantics as `hardwareContractsAdvertisedJson` above, but the codec
     *  compatibility check treats BOTH states as fail-closed (no passthrough
     *  — see `snapshotCodecCompatible` in `services/hardware_contract.ts`),
     *  unlike the hardware check which treats NULL as legacy passthrough. */
    snapshotCodecsAdvertisedJson: text("snapshot_codecs_advertised_json"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_runner_devices_token_hash").on(table.tokenHash),
    index("idx_runner_devices_user").on(table.userId),
  ],
);

// ─────────────────────────────────────────────
// Runner Ingress — official runner reachability (ato#1006 ingress PR A)
//
// Describes HOW a runner's apps are publicly reached. An ATO-MANAGED ingress
// (managed_by='ato') means Ato provisioned the hostname family — hierarchical
// per-slot hostnames (`s0.<slug>.runner.ato.run` under base
// `<slug>.runner.ato.run`) — and the runner terminates TLS behind Caddy on the
// box, proxying each slot hostname to its loopback slot port.
//
// runner_ingress_slots is the per-slot public-origin ALLOWLIST: a ready_url
// from a runner with an ACTIVE ato-managed ingress must exactly match one of
// its active slot public origins (https, including a declared port). Runners WITHOUT managed ingress
// keep the legacy public_base_url + port-range validation unchanged
// (readyUrlUnderBase) — the two paths coexist (dual-path).
//
// "Official runner" (model-level definition) = runner with an ACTIVE
// ato-managed runner_ingress. The legacy preview-lease-kind signal remains a
// compatibility alias until existing staging runners migrate.
// ─────────────────────────────────────────────

export const runnerIngress = sqliteTable(
  "runner_ingress",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → runner_devices.id */
    runnerId: text("runner_id").notNull(),
    /** Transport: direct_public_ip today; wg_gateway | tailnet_gateway |
     *  cloudflare_tunnel | relay reserved for later slices. */
    kind: text("kind").notNull().default("direct_public_ip"),
    /** ato | operator — only 'ato' ingress makes a runner "official". */
    managedBy: text("managed_by").notNull().default("ato"),
    /** The box's public IP (metadata for DNS provisioning; never an upstream). */
    publicIp: text("public_ip"),
    /** e.g. runner-abc.runner.ato.run — the per-runner hostname family root,
     *  kept hierarchical so `*.<base>` wildcard DNS/certs stay possible. */
    baseHostname: text("base_hostname").notNull(),
    /** e.g. https://runner-abc.runner.ato.run */
    publicBaseUrl: text("public_base_url").notNull(),
    maxSlots: integer("max_slots").notNull().default(1),
    /** pending | active | drained | revoked | error */
    status: text("status").notNull().default("pending"),
    /** Free-text placement hint (e.g. "hel1"); operator metadata only. */
    region: text("region"),
    /** Operator notes shown in the admin console; metadata only. */
    notes: text("notes"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    revokedAt: text("revoked_at"),
  },
  (table) => [
    index("idx_runner_ingress_runner").on(table.runnerId),
    // Uniqueness scoped to NON-REVOKED rows: a revoked ingress keeps its row as
    // history and frees its base_hostname / the runner for re-registration
    // (PR B revoke teardown deletes the DNS records — not tombstones).
    uniqueIndex("idx_runner_ingress_base_hostname_live")
      .on(table.baseHostname)
      .where(sql`status != 'revoked'`),
    uniqueIndex("idx_runner_ingress_runner_live")
      .on(table.runnerId)
      .where(sql`status != 'revoked'`),
  ],
);

export const runnerIngressSlots = sqliteTable(
  "runner_ingress_slots",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → runner_ingress.id */
    runnerIngressId: text("runner_ingress_id").notNull(),
    /** FK → runner_devices.id (denormalized for the allowlist lookup). */
    runnerId: text("runner_id").notNull(),
    slotIndex: integer("slot_index").notNull(),
    /** e.g. s0.runner-abc.runner.ato.run — display/routing hostname. */
    hostname: text("hostname").notNull(),
    /** e.g. https://s0.runner-abc.runner.ato.run */
    publicUrl: text("public_url").notNull(),
    /** Caddy upstream on the box, e.g. http://127.0.0.1:8420 (metadata for
     *  Caddyfile generation; never used by the API as a fetch target). */
    localUrl: text("local_url").notNull(),
    /** active | revoked */
    status: text("status").notNull().default("active"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    revokedAt: text("revoked_at"),
  },
  (table) => [
    index("idx_runner_ingress_slots_ingress").on(table.runnerIngressId),
    index("idx_runner_ingress_slots_runner").on(table.runnerId),
    // Same non-revoked scoping as runner_ingress: revoked slots stay as
    // history without blocking public-origin / slot-index reuse. A tunnel may
    // intentionally multiplex slots by HTTPS port on one hostname.
    uniqueIndex("idx_runner_ingress_slots_public_url_live")
      .on(table.publicUrl)
      .where(sql`status != 'revoked'`),
    uniqueIndex("idx_runner_ingress_slots_ingress_slot_live")
      .on(table.runnerIngressId, table.slotIndex)
      .where(sql`status != 'revoked'`),
  ],
);

// ─────────────────────────────────────────────
// Runner Leases — Connected Runner run dispatch (control plane v0, PR C)
//
// A lease hands ONE queued external-runner run to ONE enrolled runner
// device. The runner polls GET /v1/runners/:id/leases/next (runner-token
// auth), claims the oldest pending lease, executes the command payload
// (`ato run <source> --sandbox`), and reports status transitions on
// POST /v1/runner-leases/:id/status, which mirror onto runs.status.
//
// Honesty invariants:
//   - the API never fabricates progress: every status change originates
//     from a runner report, and `ready` is only what the runner's local
//     honest-readiness chain (ato#608–#611) actually observed.
//   - command_json is reference-only (source URL + flags): no secrets,
//     no observed runtime facts.
// ─────────────────────────────────────────────

export const runnerLeases = sqliteTable(
  "runner_leases",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → runs.id */
    runId: text("run_id").notNull(),
    /** FK → runner_devices.id */
    runnerId: text("runner_id").notNull(),
    /** pending | claimed | preparing | running | ready | failed */
    status: text("status").notNull().default("pending"),
    /** JSON: { kind: "run_source_sandbox", source_url, capsule_slug } */
    commandJson: text("command_json").notNull(),
    claimedAt: text("claimed_at"),
    /** Claim validity horizon; a lease not terminal by then may be swept. */
    expiresAt: text("expires_at"),
    lastStatusAt: text("last_status_at"),
    /** Set by the owner's stop request; the runner observes it via the
     *  control poll and tears the workload + proxy down before acking. */
    stopRequestedAt: text("stop_requested_at"),
    /** The port the Runner actually bound, from its ready report. The only
     *  record of where a process realization is listening — it has no public
     *  ready_url until P4. */
    readyLocalPort: integer("ready_local_port"),
    /** Runtime-observed PID/container/image facts. Evidence only, never identity. */
    executionEvidenceJson: text("execution_evidence_json"),
    stoppedAt: text("stopped_at"),
    // ── Pending consent (P4-A) ──
    // The runner reports needs_consent when a dispatched `ato run` hits the
    // ExecutionPlan consent gate (E302). The owner approves the exact
    // consent_ref; the runner then appends to its OWN host-local ledger and
    // retries. The API only holds the owner decision — it never touches the
    // host ledger. The full 5-tuple (the decision contract) lives in
    // consentPayloadJson; consentRef is its binding/display hash.
    /** "pending" | "approved" | "rejected" | "expired" | null. */
    consentStatus: text("consent_status"),
    /** blake3(JCS(schema + 5-tuple)) — the exact-approval binding handle. */
    consentRef: text("consent_ref"),
    /** JSON: { scoped_id, version, target_label, policy_segment_hash,
     *  provisioning_policy_hash, summary } — the full decision contract. */
    consentPayloadJson: text("consent_payload_json"),
    consentRequestedAt: text("consent_requested_at"),
    /** Pending consent TTL (10 min); past it the run fails consent_timeout. */
    consentExpiresAt: text("consent_expires_at"),
    consentDecidedAt: text("consent_decided_at"),
    /** user.id of the owner who approved/rejected. */
    consentDecidedBy: text("consent_decided_by"),
    /** JSON: { code, message } from the runner on failure */
    errorJson: text("error_json"),
    /**
     * ADR-016 runtime CPU entitlement mirror of command_json's
     * runtime_cpu_request. All three NULL = legacy lease (field omitted — the
     * target runner lacked runtime-cpu-entitlement-v1 or predates the
     * feature); all three set = embedded, with class in
     * ('economy','standard'), min > 0, min <= max. Never backfilled.
     */
    runtimeCpuClass: text("runtime_cpu_class"),
    runtimeCpuMinMillis: integer("runtime_cpu_min_millis"),
    runtimeCpuMaxMillis: integer("runtime_cpu_max_millis"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_runner_leases_runner_status").on(table.runnerId, table.status),
    index("idx_runner_leases_run").on(table.runId),
  ],
);

// ─────────────────────────────────────────────
// Run Session Horizons — live continuation for anonymous Snapshot previews
//
// Target and applied generations remain separate until the assigned runner
// acknowledges the target. Durations are totals from servingStartedAt, so an
// API retry can never slide the deadline forward by accident.
// ─────────────────────────────────────────────

export const runSessionHorizons = sqliteTable(
  "run_session_horizons",
  {
    runId: text("run_id").primaryKey(),
    leaseId: text("lease_id").notNull().unique(),
    generation: integer("generation").notNull().default(0),
    appliedGeneration: integer("applied_generation").notNull().default(0),
    maxDurationSecs: integer("max_duration_secs").notNull(),
    appliedMaxDurationSecs: integer("applied_max_duration_secs").notNull(),
    /** Runner-side idle suppression for the target generation. `begin` uses
     * the bounded grace; `apply` resets idle accounting and returns this to 0. */
    idleGraceSecs: integer("idle_grace_secs").notNull().default(0),
    servingStartedAt: text("serving_started_at"),
    claimedUserId: text("claimed_user_id"),
    signInGrantedAt: text("sign_in_granted_at"),
    subscriptionGrantCount: integer("subscription_grant_count")
      .notNull()
      .default(0),
    signInGraceBegunAt: text("sign_in_grace_begun_at"),
    signInGraceGeneration: integer("sign_in_grace_generation"),
    signInGrantGeneration: integer("sign_in_grant_generation"),
    subscriptionGraceBegunAt: text("subscription_grace_begun_at"),
    subscriptionGraceGeneration: integer("subscription_grace_generation"),
    subscriptionGrantGeneration: integer("subscription_grant_generation"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_run_session_horizons_claimed_user").on(table.claimedUserId),
    check("chk_run_session_horizons_generation", sql`${table.generation} >= 0`),
    check(
      "chk_run_session_horizons_applied_generation",
      sql`${table.appliedGeneration} >= 0 AND ${table.appliedGeneration} <= ${table.generation}`,
    ),
    check(
      "chk_run_session_horizons_target_duration",
      sql`${table.maxDurationSecs} BETWEEN 1 AND 86400`,
    ),
    check(
      "chk_run_session_horizons_applied_duration",
      sql`${table.appliedMaxDurationSecs} BETWEEN 1 AND 86400 AND ${table.appliedMaxDurationSecs} <= ${table.maxDurationSecs}`,
    ),
    check(
      "chk_run_session_horizons_idle_grace",
      sql`${table.idleGraceSecs} BETWEEN 0 AND 300`,
    ),
    check(
      "chk_run_session_horizons_subscription_grants",
      sql`${table.subscriptionGrantCount} >= 0`,
    ),
  ],
);

// ─────────────────────────────────────────────
// App Proxy Bindings — authenticated app URLs (`<host_slug>.app.ato.run`)
//
// One ready WEB session = one unguessable host. The ato-api Worker authenticates
// the browser at the edge, authorizes (owns the run OR belongs to the owning
// workspace), then proxies to the session's upstream. Two sessions of the same
// capsule get two distinct hosts.
//
//   - upstream_kind 'direct': `upstream_url` is a publicly reachable origin — a
//     Connected Runner's validated `ready_url` (under its `public_base_url`) or
//     a managed/Fly app URL. The Worker fetches it directly.
//   - upstream_kind 'tunnel': the runner is NAT-bound with no public origin;
//     the upstream is reached via a reverse relay keyed by `runner_id` +
//     `host_slug` (`upstream_url` is null). Reserved for the tunnel slice.
//
// Honesty invariant: the raw upstream is NEVER exposed in PWA/public payloads —
// only the minted `host`/app URL is. A `stopped`/`expired` binding is a 410; a
// missing one is a 404.
// ─────────────────────────────────────────────

export const appProxyBindings = sqliteTable(
  "app_proxy_bindings",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → runs.id — the run this app session belongs to. */
    runId: text("run_id").notNull(),
    /** FK → runner_leases.id — the lease that produced this ready session. */
    leaseId: text("lease_id"),
    /** FK → runner_devices.id — the runner hosting the workload. */
    runnerId: text("runner_id"),
    /** FK → managed_workspaces.id — owning workspace, when workspace-bound. */
    workspaceId: text("workspace_id"),
    /** user.id of the run owner — the primary authorization subject. */
    ownerUserId: text("owner_user_id").notNull(),
    /** Typed interpretation of owner_user_id: user (default) | guest. */
    principalType: text("principal_type").notNull().default("user"),
    /** Unguessable single DNS label; `host = ${hostSlug}.${baseHost}`. */
    hostSlug: text("host_slug").notNull(),
    /** Full user-facing host, e.g. `01kv2byt75.app.ato.run`. */
    host: text("host").notNull(),
    /** 'direct' (publicly reachable upstream_url) | 'tunnel' (reverse relay). */
    upstreamKind: text("upstream_kind").notNull().default("direct"),
    /** Internal upstream origin for 'direct' bindings (runner ready_url / Fly
     *  app URL). NEVER returned in public payloads. Null for 'tunnel'. */
    upstreamUrl: text("upstream_url"),
    /** pending | active | stopped | expired. `pending` is Surface Activation
     *  v2 only: the host is minted and stable but NOT servable until the
     *  control-plane readiness probe activates it. `pending` and `active` are
     *  the LIVE states; `stopped`/`expired` are terminal. */
    state: text("state").notNull().default("active"),
    /** How the proxy edge authorizes this binding (ato#1006):
     *  'owner' (default) — the run owner (owner_user_id) is the sole authorized
     *  subject; 'public_preview' — an anonymous, time-limited Public Preview
     *  binding served WITHOUT a session while active + unexpired (owner_user_id
     *  holds the reserved `preview:<run_id>` sentinel, never used to authorize).
     *  Allowed values are a CODE allowlist only (no DB CHECK). */
    accessMode: text("access_mode").notNull().default("owner"),
    /** Embed policy for the PWA console (ato-api#92): 'trusted_unsandboxed'
     *  (verified Ato capsule, frame w/o sandbox) | 'sandboxed' (frame WITH
     *  sandbox, default). Computed once at mint; 'external_only' is derived at
     *  payload time for non-app.ato.run URLs, never persisted here. */
    embedPolicy: text("embed_policy").notNull().default("sandboxed"),
    /** Immutable SessionSurfaceDescriptor for reserved surface routes. */
    surfaceContractVersion: text("surface_contract_version"),
    surfaceJson: text("surface_json"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    /** Hard expiry; past it the binding is treated as expired (410). */
    expiresAt: text("expires_at"),
  },
  (table) => [
    // host_slug is the routing key (one host = one binding) → must be unique.
    uniqueIndex("idx_app_proxy_bindings_host_slug").on(table.hostSlug),
    index("idx_app_proxy_bindings_run").on(table.runId),
    index("idx_app_proxy_bindings_owner_state").on(
      table.ownerUserId,
      table.state,
    ),
    index("idx_app_proxy_bindings_runner_state").on(
      table.runnerId,
      table.state,
    ),
    index("idx_app_proxy_bindings_access_mode").on(
      table.accessMode,
      table.state,
    ),
    // Surface Activation v2 (drizzle/0162): AT MOST ONE live guest binding per
    // run. The `ready` activation path reads the run's guest binding with
    // LIMIT 1 and assumes it is THE binding; without this index a racing
    // read-then-insert in ensureGuestPreviewAppProxyBinding could create a
    // second live row and make that pick non-deterministic. Terminal rows
    // (stopped/expired) stay outside the index so revoke → re-mint still works
    // and audit history is preserved.
    uniqueIndex("idx_app_proxy_bindings_live_guest_per_run")
      .on(table.runId)
      .where(sql`access_mode = 'guest' AND state IN ('pending', 'active')`),
  ],
);

// ─────────────────────────────────────────────
// Runner Enrollments — headless hosted-runner enrollment (#40, managed cloud)
//
// A managed run is an auto-provisioned Connected Runner. The provisioner mints a
// SINGLE-USE enrollment token here (only its SHA-256 hash is stored — the raw
// token is returned once and baked into the VM's cloud-init), bound to the user
// + the run it provisions for. The VM exchanges the token at
// POST /v1/runners/enroll for a normal `ato_rnr_` runner token, becoming a
// `hosted_runner` device that claims the run's lease through the existing loop.
//
// Honesty invariants: the plaintext token is never stored; an expired or
// already-claimed token fails closed; command_json is reference-only (the same
// { source_url, capsule_slug } a connected-runner lease carries — no secrets).
// ─────────────────────────────────────────────

export const runnerEnrollments = sqliteTable(
  "runner_enrollments",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** SHA-256 (hex) of the single-use enrollment token. Plaintext never stored. */
    tokenHash: text("token_hash").notNull(),
    /** FK → user.id — the account the provisioned runner will belong to. */
    userId: text("user_id").notNull(),
    /** FK → runs.id — the managed run this enrollment provisions for. */
    intendedRunId: text("intended_run_id").notNull(),
    /** FK → cloud_runner_instances.id, set ONLY for a per-user hosted-runner
     *  allocation (#98). When non-null, claimEnrollment links the claimed device
     *  to the instance + flips it active. Null for the per-run/Fly path (#40),
     *  which is unaffected. */
    intendedInstanceId: text("intended_instance_id"),
    /** Kind the claimed device registers as (managed cloud → hosted_runner). */
    runnerKind: text("runner_kind").notNull().default("hosted_runner"),
    /** ResourceLane the provisioner targeted: canonical
     *  microvm-burst | workspace-worker | dedicated-runner (#53). Free-text;
     *  legacy values (cpu-alwayson/gpu-burst) are read via normalizeResourceLane,
     *  never rewritten. */
    lane: text("lane").notNull().default("microvm-burst"),
    region: text("region").notNull().default("auto"),
    isolationProfile: text("isolation_profile").notNull().default("standard"),
    /** Ato-assigned public origin the runner reports ready URLs under (nullable). */
    publicBaseUrl: text("public_base_url"),
    /** JSON: reference-only { kind, source_url, capsule_slug } copied into the
     *  lease at claim time. No secrets, no observed runtime facts. */
    commandJson: text("command_json"),
    /** issued | claimed | active | revoked | expired */
    status: text("status").notNull().default("issued"),
    /** Single-use TTL horizon; past it the token fails closed (`expired`). */
    expiresAt: text("expires_at").notNull(),
    claimedAt: text("claimed_at"),
    /** FK → runner_devices.id once the token is exchanged. */
    runnerDeviceId: text("runner_device_id"),
    revokedAt: text("revoked_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_runner_enrollments_token_hash").on(table.tokenHash),
    index("idx_runner_enrollments_run").on(table.intendedRunId),
    index("idx_runner_enrollments_user_status").on(table.userId, table.status),
  ],
);

// ─────────────────────────────────────────────
// Runner device keys — ISSUE-02 / RFC SELF_HOST_RUNNER_NETWORK_V1 §11.
//
// Additive identity material for an owner-managed Runner. A key proves
// possession, NOT host identity: a full credential copy (bearer + private key)
// is still a clone. The bearer remains the credential; when a Runner has an
// active key, the signed control endpoints additionally require a valid
// signature (§11.4) and the four device-key endpoints exist only while
// RUNNER_DEVICE_KEYS_ENABLED === "true".
//
// At most one row per (runner_id, key_epoch); at most one `active` row per
// Runner, maintained by the API (rotate retires the old row in the same batch).
// ─────────────────────────────────────────────

export const runnerDeviceKeys = sqliteTable(
  "runner_device_keys",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → runner_devices.id */
    runnerId: text("runner_id").notNull(),
    /** Strictly increasing integer epoch, starts at 1. */
    keyEpoch: integer("key_epoch").notNull(),
    /** Raw 32-byte Ed25519 public key, base64url without padding. */
    publicKey: text("public_key").notNull(),
    /** Only ed25519 is defined by the contract. */
    algorithm: text("algorithm").notNull().default("ed25519"),
    /** active | rotated | revoked */
    status: text("status").notNull().default("active"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    rotatedAt: text("rotated_at"),
    revokedAt: text("revoked_at"),
  },
  (table) => [
    uniqueIndex("runner_device_keys_runner_epoch").on(
      table.runnerId,
      table.keyEpoch,
    ),
    index("runner_device_keys_runner").on(table.runnerId),
  ],
);

export const runnerKeyChallenges = sqliteTable(
  "runner_key_challenges",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** Either a Runner (register/rotate) or an enrollment (attach). */
    runnerId: text("runner_id"),
    enrollmentId: text("enrollment_id"),
    /** register | rotate */
    purpose: text("purpose").notNull(),
    /** base64url 16 random bytes. Unique: a nonce is never reused. */
    nonce: text("nonce").notNull(),
    /** ISO expiry (300 s). */
    expiresAt: text("expires_at").notNull(),
    consumedAt: text("consumed_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("runner_key_challenges_nonce").on(table.nonce),
    index("runner_key_challenges_runner").on(table.runnerId, table.purpose),
    index("runner_key_challenges_enrollment").on(table.enrollmentId),
  ],
);

export const runnerRequestNonces = sqliteTable(
  "runner_request_nonces",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → runner_devices.id */
    runnerId: text("runner_id").notNull(),
    /** base64url 16 random bytes, unique per Runner. */
    nonce: text("nonce").notNull(),
    seenAt: text("seen_at").notNull(),
    /** Replay window end (seen_at + 300 s). */
    expiresAt: text("expires_at").notNull(),
  },
  (table) => [
    uniqueIndex("runner_request_nonces_runner_nonce").on(
      table.runnerId,
      table.nonce,
    ),
    index("runner_request_nonces_expires").on(table.expiresAt),
  ],
);

// ─────────────────────────────────────────────
// Runner data policy — ISSUE-08 (Storage Binding + data/log opt-in).
//
// DataOwner and RunnerOwner are SEPARATE roles: owning the Runner never
// authorizes uploading the data of whoever runs on it. The owner's explicit
// opt-in, a retention horizon and a central storage destination are recorded
// PER RUNNER; the decision that turns them into allow/deny flags is the pure
// function in services/runner_data_policy.ts (unknown/missing ⇒ fail closed:
// local execution stays allowed, central upload does not).
//
// encryption_key_ref is a REFERENCE only (e.g. "kms://…", "env:NAME"). Key
// material is never stored here — see Core Model rule 7.
// ─────────────────────────────────────────────

export const runnerDataPolicies = sqliteTable(
  "runner_data_policies",
  {
    /** PK + FK → runner_devices.id (at most one policy per Runner). */
    runnerId: text("runner_id").primaryKey(),
    /** FK → user.id: the account recorded as the Runner's owner at write time. */
    ownerUserId: text("owner_user_id").notNull(),
    /** The owner's explicit opt-in for central data upload. Default OFF. */
    optIn: integer("opt_in", { mode: "boolean" }).notNull().default(false),
    /** Separate opt-in for LOG content (diagnostics carry logs). Default OFF. */
    logOptIn: integer("log_opt_in", { mode: "boolean" })
      .notNull()
      .default(false),
    /** Central retention horizon in days; NULL = none designated. */
    retentionDays: integer("retention_days"),
    /** local | d1 | r2 | d1_r2 — where a central copy would live. */
    storageBackend: text("storage_backend").notNull().default("local"),
    /** Recovery key REFERENCE only; never the key itself. */
    encryptionKeyRef: text("encryption_key_ref"),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [index("runner_data_policies_owner").on(table.ownerUserId)],
);

// ─────────────────────────────────────────────
// Runner data deletion requests — append-only audit rows.
//
// Every request records the per-store status the API can honestly report:
// "requested" for a store this control plane drives, "unconfirmed" for one it
// cannot reach (the Runner host). Physical erasure is never guaranteed and no
// column here claims it happened.
// ─────────────────────────────────────────────

export const runnerDataDeletionRequests = sqliteTable(
  "runner_data_deletion_requests",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → runner_devices.id */
    runnerId: text("runner_id").notNull(),
    requestedAt: text("requested_at").notNull(),
    /** JSON: Array<{ store, status: "requested" | "unconfirmed" }> */
    storesJson: text("stores_json").notNull(),
    /** requested | unconfirmed */
    status: text("status").notNull().default("requested"),
  },
  (table) => [
    index("runner_data_deletion_requests_runner").on(
      table.runnerId,
      table.requestedAt,
    ),
  ],
);

// ─────────────────────────────────────────────
// Managed Provisions — the provisioning intent + lifecycle for a managed run
// (#40). One row per managed-cloud run: which provider/lane/region was chosen,
// the provider handle (machine ref), and the linkage to the enrollment, the
// hosted runner device, and the lease. Lifecycle timestamps double as the
// SHADOW metering record (no billing enforcement in Phase 1). This is the
// backbone the future Workers-native reconciler drives.
//
// status: pending → provisioning → leased → (stopped|destroyed) | failed
// ─────────────────────────────────────────────

export const managedProvisions = sqliteTable(
  "managed_provisions",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → runs.id (one provision per managed run). */
    runId: text("run_id").notNull(),
    /** FK → user.id (attribution; abuse + metering are user-scoped). */
    userId: text("user_id").notNull(),
    /** FK → capsules.id (null for un-imported source runs). */
    capsuleId: text("capsule_id"),
    /** Provider id ("fake" in Phase 1; "fly" next). */
    provider: text("provider").notNull(),
    lane: text("lane").notNull().default("microvm-burst"),
    region: text("region").notNull().default("auto"),
    isolationProfile: text("isolation_profile").notNull().default("standard"),
    /** pending | provisioning | leased | stopped | destroyed | failed */
    status: text("status").notNull().default("pending"),
    /** JSON: provider-specific handle { provider, externalRef, region }. */
    providerHandleJson: text("provider_handle_json"),
    /** FK → runner_enrollments.id */
    enrollmentId: text("enrollment_id"),
    /** FK → runner_devices.id (set when the VM self-enrolls). */
    runnerDeviceId: text("runner_device_id"),
    /** FK → runner_leases.id (set when the lease is created at enroll). */
    leaseId: text("lease_id"),
    /** "shadow" | "disabled" — Phase 1 only records, never charges. */
    meteringMode: text("metering_mode").notNull().default("disabled"),
    // ── Shadow metering lifecycle timestamps ──
    provisionStartedAt: text("provision_started_at"),
    runnerEnrolledAt: text("runner_enrolled_at"),
    leaseCreatedAt: text("lease_created_at"),
    readyAt: text("ready_at"),
    stoppedAt: text("stopped_at"),
    destroyedAt: text("destroyed_at"),
    computeSecondsEstimated: integer("compute_seconds_estimated"),
    /** JSON: { code, message } on provisioning failure. */
    errorJson: text("error_json"),
    // ── Lane A2 (#56): durable workspace state + resolved placement identity ──
    /** FK → managed_workspaces.id — the durable workspace state attached. Null for
     *  stateless runs (the existing path). */
    workspaceId: text("workspace_id"),
    /** JSON: the placement request (required compute capability + lane). */
    placementRequestJson: text("placement_request_json"),
    /** JSON: the resolved placement (provider / region / mounts / state binding). */
    placementResolutionJson: text("placement_resolution_json"),
    /** Hash of the resolved placement (receipt / audit / drift). */
    placementResolutionHash: text("placement_resolution_hash"),
    /** Execution identity from the resolved launch envelope (#54 §8) —
     *  guest-visible / enforcement-relevant fields only, never ephemeral ids. */
    executionId: text("execution_id"),
    /** "state-bound" | "stateless" (set when workspace-bound). */
    reproducibilityClass: text("reproducibility_class"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    // One provision per run is a hard DB invariant (#50): startManagedProvision
    // is idempotent on run_id (SELECT-then-INSERT), and Phase 1 is one capsule =
    // one session = one provision. Unique so a concurrent retry can never insert
    // a duplicate.
    uniqueIndex("idx_managed_provisions_run").on(table.runId),
    index("idx_managed_provisions_user_status").on(table.userId, table.status),
    index("idx_managed_provisions_workspace").on(table.workspaceId),
  ],
);

export type Run = typeof runs.$inferSelect;
export type NewRun = typeof runs.$inferInsert;

export type CapsuleSubmission = typeof capsuleSubmissions.$inferSelect;
export type NewCapsuleSubmission = typeof capsuleSubmissions.$inferInsert;

export type Publisher = typeof publishers.$inferSelect;
export type NewPublisher = typeof publishers.$inferInsert;

export type Capsule = typeof capsules.$inferSelect;
export type NewCapsule = typeof capsules.$inferInsert;

export type CapsuleAccessGrant = typeof capsuleAccessGrants.$inferSelect;
export type NewCapsuleAccessGrant = typeof capsuleAccessGrants.$inferInsert;

export type Release = typeof releases.$inferSelect;
export type NewRelease = typeof releases.$inferInsert;

export type AppProxyBinding = typeof appProxyBindings.$inferSelect;
export type NewAppProxyBinding = typeof appProxyBindings.$inferInsert;

export const guestPrincipals = sqliteTable("guest_principals", {
  id: text("id").primaryKey(),
  ipHash: text("ip_hash"),
  userAgentHash: text("user_agent_hash"),
  createdAt: text("created_at")
    .notNull()
    .default(sql`(datetime('now'))`),
  lastSeenAt: text("last_seen_at")
    .notNull()
    .default(sql`(datetime('now'))`),
  revokedAt: text("revoked_at"),
});

export const guestAppViewTokens = sqliteTable(
  "guest_app_view_tokens",
  {
    id: text("id").primaryKey(),
    bindingId: text("binding_id").notNull(),
    guestId: text("guest_id").notNull(),
    tokenHash: text("token_hash").notNull(),
    cookieHash: text("cookie_hash"),
    instanceId: text("instance_id"),
    /** Discover trial snapshot: 0 = unlimited; NULL uses the legacy policy. */
    trialLimitSeconds: integer("public_trial_limit_seconds"),
    expiresAt: text("expires_at").notNull(),
    consumedAt: text("consumed_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_guest_app_view_tokens_token_hash").on(table.tokenHash),
    uniqueIndex("idx_guest_app_view_tokens_cookie_hash").on(table.cookieHash),
    index("idx_guest_app_view_tokens_binding").on(
      table.bindingId,
      table.guestId,
    ),
  ],
);

export type DeviceSession = typeof deviceSessions.$inferSelect;
export type NewDeviceSession = typeof deviceSessions.$inferInsert;

export type SourceSnapshot = typeof sourceSnapshots.$inferSelect;
export type NewSourceSnapshot = typeof sourceSnapshots.$inferInsert;

export type Recipe = typeof recipes.$inferSelect;
export type NewRecipe = typeof recipes.$inferInsert;

export type SourceRecipeBinding = typeof sourceRecipeBindings.$inferSelect;
export type NewSourceRecipeBinding = typeof sourceRecipeBindings.$inferInsert;

export type SourceImport = typeof sourceImports.$inferSelect;
export type NewSourceImport = typeof sourceImports.$inferInsert;

export type CapabilitySnapshot = typeof capabilitySnapshots.$inferSelect;
export type NewCapabilitySnapshot = typeof capabilitySnapshots.$inferInsert;

export type GitHubSource = typeof githubSources.$inferSelect;
export type NewGitHubSource = typeof githubSources.$inferInsert;

export type GitHubSyncRun = typeof githubSyncRuns.$inferSelect;
export type NewGitHubSyncRun = typeof githubSyncRuns.$inferInsert;

export type GitHubAppInstallation = typeof githubAppInstallations.$inferSelect;
export type NewGitHubAppInstallation =
  typeof githubAppInstallations.$inferInsert;

export type ReleaseArtifact = typeof releaseArtifacts.$inferSelect;
export type NewReleaseArtifact = typeof releaseArtifacts.$inferInsert;

export type PublishEvent = typeof publishEvents.$inferSelect;
export type NewPublishEvent = typeof publishEvents.$inferInsert;

export type RunnerDevice = typeof runnerDevices.$inferSelect;
export type NewRunnerDevice = typeof runnerDevices.$inferInsert;
export type RunnerIngress = typeof runnerIngress.$inferSelect;
export type NewRunnerIngress = typeof runnerIngress.$inferInsert;
export type RunnerIngressSlot = typeof runnerIngressSlots.$inferSelect;
export type NewRunnerIngressSlot = typeof runnerIngressSlots.$inferInsert;

export type RunnerLease = typeof runnerLeases.$inferSelect;
export type NewRunnerLease = typeof runnerLeases.$inferInsert;

export type RunnerEnrollment = typeof runnerEnrollments.$inferSelect;
export type NewRunnerEnrollment = typeof runnerEnrollments.$inferInsert;

export type ManagedProvision = typeof managedProvisions.$inferSelect;
export type NewManagedProvision = typeof managedProvisions.$inferInsert;

// Managed Cloud MVP v7 — minimal fixed-window rate limit for the browser START route.
export const managedCloudMvpRateLimits = sqliteTable(
  "managed_cloud_mvp_rate_limits",
  {
    key: text("key").primaryKey(),
    count: integer("count").notNull(),
    resetAt: text("reset_at").notNull(),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
);

// ─────────────────────────────────────────────
// Better Auth — organization plugin tables (#83)
//
// Materialized for the `organization` plugin enabled in src/auth.ts. The plugin
// is configured with `usePlural:false, camelCase:true` (see src/auth.ts), so the
// adapter resolves these by the EXPORTED schema name (singular) and maps its
// logical fields (organizationId, userId, createdAt, …) to the camelCase columns
// declared here — mirroring the existing better-auth tables (user/session/…).
// Date fields use `integer timestamp_ms` to match those tables. Teams and
// dynamic DB roles are intentionally NOT enabled, so only these three tables
// (organization/member/invitation) are needed.
// ─────────────────────────────────────────────

export const organization = sqliteTable("organization", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  slug: text("slug").notNull().unique(),
  logo: text("logo"),
  metadata: text("metadata"),
  createdAt: integer("createdAt", { mode: "timestamp_ms" })
    .notNull()
    .default(sql`(strftime('%s','now') * 1000)`),
});

export const member = sqliteTable(
  "member",
  {
    id: text("id").primaryKey(),
    organizationId: text("organizationId").notNull(),
    userId: text("userId").notNull(),
    role: text("role").notNull(),
    createdAt: integer("createdAt", { mode: "timestamp_ms" })
      .notNull()
      .default(sql`(strftime('%s','now') * 1000)`),
  },
  (table) => [
    index("idx_member_org_user").on(table.organizationId, table.userId),
    index("idx_member_user").on(table.userId),
  ],
);

export const invitation = sqliteTable(
  "invitation",
  {
    id: text("id").primaryKey(),
    organizationId: text("organizationId").notNull(),
    email: text("email").notNull(),
    role: text("role"),
    status: text("status").notNull().default("pending"),
    teamId: text("teamId"),
    inviterId: text("inviterId").notNull(),
    expiresAt: integer("expiresAt", { mode: "timestamp_ms" }).notNull(),
    // Epoch marks unknown creation time for pre-upgrade invitations. New
    // plugin writes supply their real timestamp; old API inserts remain valid.
    createdAt: integer("createdAt", { mode: "timestamp_ms" })
      .notNull()
      .default(sql`0`),
  },
  (table) => [index("idx_invitation_org").on(table.organizationId)],
);

export type Organization = typeof organization.$inferSelect;
export type Member = typeof member.$inferSelect;
export type Invitation = typeof invitation.$inferSelect;

// ─────────────────────────────────────────────
// Cloud Subscriptions — Managed Cloud entitlement (#97)
//
// Access to Managed Cloud (Cloud Starter, $39/mo) is gated on an ACTIVE cloud
// subscription/entitlement — deliberately SEPARATE from capsule-purchase
// `licenses` (user+capsule, one-time `mode=payment`). A cloud right is per-user,
// recurring, and may also come from manual / Founder grants without Stripe.
//
//   cloud_plans         catalogue (starter/founder/pro) + machine defaults
//                       (provider/preset/limits) consumed by the hosted-runner
//                       allocation in #98.
//   cloud_subscriptions faithful mirror of the user's Stripe subscription.
//   cloud_entitlements  derived/granted right; lets manual + Founder grants
//                       exist independent of a Stripe subscription.
//
// Stripe checkout/webhook (#97-B) and the guardManagedProvision() gate (#97-C)
// land in later PRs. Date columns use the runner-table convention (TEXT ISO,
// datetime('now')); logical FKs only (no REFERENCES).
// ─────────────────────────────────────────────

export const cloudPlans = sqliteTable(
  "cloud_plans",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** starter | founder | pro */
    slug: text("slug").notNull().unique(),
    /** Stripe Price the Cloud checkout (#97-B) creates a subscription against. */
    stripePriceId: text("stripe_price_id"),
    /** Default hosted-runner placement for this plan (#98). */
    providerDefault: text("provider_default").notNull().default("hetzner"),
    machinePreset: text("machine_preset").notNull().default("cx33"),
    maxRunnerInstances: integer("max_runner_instances").notNull().default(1),
    maxActiveSessions: integer("max_active_sessions").notNull().default(1),
    maxSlots: integer("max_slots").notNull().default(1),
    storageGb: integer("storage_gb").notNull().default(50),
    /**
     * Monthly burst-lease compute-seconds allowance (#117). NULL = uncapped:
     * every plan seeds this NULL today, so usage reports an honest 0% without
     * reading the ledger. A metered plan setting a real number lights up the
     * same read model with no code change. always-on instance uptime is NOT
     * counted against this (out of the percentage by design).
     */
    monthlyComputeSecondsLimit: integer("monthly_compute_seconds_limit"),
    /**
     * Display price surfaced in the 402 paywall body (#136) so a client can
     * render "Subscribe — $39/mo" without a Stripe round-trip. This is a DISPLAY
     * CACHE of the Stripe Price, not the source of truth: the actual charge is
     * always whatever `stripe_price_id` resolves to at checkout. Ops must keep it
     * in sync when the Stripe price changes. NULL = price unknown → the paywall
     * shows a generic Subscribe label and fails soft.
     */
    priceCents: integer("price_cents"),
    /** ISO 4217, lowercase (Stripe convention, e.g. "usd"). Pairs with priceCents. */
    currency: text("currency"),
    /** active | archived */
    status: text("status").notNull().default("active"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_cloud_plans_price").on(table.stripePriceId),
    // A Stripe price maps to at most ONE active plan → unambiguous price→plan
    // resolution in the webhook (#97-B). Archived plans may reuse an old price.
    uniqueIndex("idx_cloud_plans_active_price_unique")
      .on(table.stripePriceId)
      .where(sql`status = 'active' AND stripe_price_id IS NOT NULL`),
  ],
);

export type CloudPlan = typeof cloudPlans.$inferSelect;

// ─────────────────────────────────────────────
// Cloud runner instances — per-user hosted runner allocation (#98)
//
// One always-on Connected Runner per entitled user (CX33 default). Managed Cloud
// runs dispatch to it through the existing lease loop — distinct from the per-run
// `managed_provisions` lane (#40). `runner_device_id` is linked once the runner
// self-enrolls (kind=hosted_runner). provider/machine_preset/region come from the
// plan (CX33 is only the default). Runner-table convention; logical FKs only.
// ─────────────────────────────────────────────

export const cloudRunnerInstances = sqliteTable(
  "cloud_runner_instances",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → user.id */
    userId: text("user_id").notNull(),
    /** FK → cloud_subscriptions.id (null until linked). */
    subscriptionId: text("subscription_id"),
    /** hetzner | fly | fake */
    provider: text("provider").notNull(),
    /** e.g. cx33 */
    machinePreset: text("machine_preset").notNull(),
    /** e.g. nbg1 | fsn1 | hel1 */
    region: text("region").notNull(),
    /** provisioning | active | suspended | failed | destroying | destroyed */
    status: text("status").notNull().default("provisioning"),
    /** FK → runner_devices.id, set after the runner self-enrolls. */
    runnerDeviceId: text("runner_device_id"),
    /** Provider-specific server id, ip, region, image, firewall ids (JSON). */
    providerHandleJson: text("provider_handle_json"),
    /** Ato app-proxy origin; raw provider IP/URL is never surfaced to the PWA. */
    publicBaseUrl: text("public_base_url"),
    maxSlots: integer("max_slots").notNull().default(1),
    lastHealthAt: text("last_health_at"),
    errorJson: text("error_json"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_cloud_runner_instances_user").on(table.userId),
    index("idx_cloud_runner_instances_user_status").on(
      table.userId,
      table.status,
    ),
    index("idx_cloud_runner_instances_device").on(table.runnerDeviceId),
  ],
);

export type CloudRunnerInstance = typeof cloudRunnerInstances.$inferSelect;

// ─────────────────────────────────────────────
// Cloud usage intervals — Managed Cloud metering ledger (#117)
//
// One row per metered usage interval. Generic by `kind` so the same table can
// later express always-on instance uptime, but the MVP only WRITES
// kind='lease_compute' (one row per burst lease: open at ready, close at
// stop/crash). instance_uptime accrual is deferred to #98-E (no close site for
// cloud_runner_instances exists yet — an open-only row would leak forever).
//
// Exactly one of lease_id / run_id / instance_id is set per `kind`
// (lease_compute → lease_id + run_id). `compute_seconds` is floored and set ONCE
// at close. `period_start` is the first-of-month UTC of `started_at` so a month
// of usage is a single indexed scan. The partial-unique index on lease_id makes
// opening from BOTH ready paths (/ready and /status ready) idempotent.
// Runner-table convention (TEXT ISO dates, datetime('now')); logical FKs only.
// ─────────────────────────────────────────────

export const cloudUsageIntervals = sqliteTable(
  "cloud_usage_intervals",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → user.id */
    userId: text("user_id").notNull(),
    /** 'lease_compute' (MVP) | 'instance_uptime' (future, not written yet). */
    kind: text("kind").notNull(),
    /** Source — exactly one is set per kind. lease_compute → lease_id + run_id. */
    leaseId: text("lease_id"),
    runId: text("run_id"),
    instanceId: text("instance_id"),
    /** ISO-Z when the interval opened. */
    startedAt: text("started_at").notNull(),
    /** ISO-Z when the interval closed; NULL = still open. */
    endedAt: text("ended_at"),
    /** floor((ended_at - started_at)/1000); set ONCE at close. */
    computeSeconds: integer("compute_seconds"),
    /** First-of-month UTC ISO of started_at — the monthly bucket key. */
    periodStart: text("period_start").notNull(),
    /** P2 billing: ISO-Z when this closed interval's seconds were reported to
     *  the user's Stripe meter (or skipped as a non-customer). NULL = pending /
     *  reporting disabled. Set once → never double-billed. */
    reportedAt: text("reported_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    // One interval per lease → opening from both ready paths is idempotent.
    uniqueIndex("idx_cloud_usage_intervals_lease")
      .on(table.leaseId)
      .where(sql`lease_id IS NOT NULL`),
    index("idx_cloud_usage_intervals_user_period").on(
      table.userId,
      table.periodStart,
      table.kind,
    ),
  ],
);

export const aiRunGrants = sqliteTable(
  "ai_run_grants",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** The run this grant is scoped to (single run, single app). */
    runId: text("run_id").notNull(),
    /** FK → user.id — who is billed for the AI usage. */
    userId: text("user_id").notNull(),
    /** SHA-256 hex of the per-run bearer token. */
    tokenHash: text("token_hash").notNull(),
    /** Per-run hard cap on Ato's provider cost (USD millionths). */
    budgetCostMicros: integer("budget_cost_micros").notNull(),
    /** Ato's provider cost spent so far (USD millionths). */
    spentCostMicros: integer("spent_cost_micros").notNull().default(0),
    spentPromptTokens: integer("spent_prompt_tokens").notNull().default(0),
    spentCompletionTokens: integer("spent_completion_tokens")
      .notNull()
      .default(0),
    callCount: integer("call_count").notNull().default(0),
    /** 'active' | 'exhausted' (budget hit) | 'revoked' (run stopped). */
    status: text("status").notNull().default("active"),
    /** ISO-Z hard expiry; a call past this is refused regardless of budget. */
    expiresAt: text("expires_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_ai_run_grants_token").on(table.tokenHash),
    index("idx_ai_run_grants_run").on(table.runId),
    index("idx_ai_run_grants_user").on(table.userId),
  ],
);

export type CloudUsageInterval = typeof cloudUsageIntervals.$inferSelect;

// ─────────────────────────────────────────────
// Snapshot Registry — Ready-State sealed snapshots for Store capsules
// (#896 / docs/api/snapshot-run-control.md). Distinct from `source_snapshots`
// (source materialization): these are sealed Ready-State ARTIFACTS a runner
// restores. no-binding only (Phase 8 firewall).
// ─────────────────────────────────────────────

/** A queued/running snapshot build job for a Store capsule. */
export const capsuleSnapshotJobs = sqliteTable(
  "capsule_snapshot_jobs",
  {
    id: text("id").primaryKey(),
    capsuleId: text("capsule_id").notNull(),
    sourceRef: text("source_ref"),
    targetLabel: text("target_label").notNull().default("web"),
    profile: text("profile").notNull().default("default"),
    /** queued | building | verifying | sealed | failed */
    status: text("status").notNull().default("queued"),
    /** user.id that enqueued (admin/staging). */
    requestedBy: text("requested_by"),
    /** Idempotency-Key / client_request_id → dedup enqueue per capsule. */
    idempotencyKey: text("idempotency_key"),
    /** Canonical hash of the complete enqueue intent. Same key with a
     *  different fingerprint is a conflict, never an implicit replay.
     *  Historical rows are NULL (migration 0124) — backfilled lazily on the
     *  first retry once the request can be reconstructed and matched. */
    requestFingerprint: text("request_fingerprint"),
    /**
     * The immutable Source Revision this job builds (drizzle/0130).
     *
     * NULL for every pre-v1 job, which resolves its source from the approved
     * recipe at claim time. A v1 job carries the revision so the builder is told
     * WHAT to build rather than asked to work it out again.
     */
    sourceRevisionId: text("source_revision_id"),
    /**
     * The archive encoding this job builds from (drizzle/0131).
     *
     * A revision may have more than one materialization, so the job pins the one
     * it was enqueued against. Without this the builder would take whichever is
     * newest at claim time, which is the "latest wins" substitution the pinned
     * lane exists to prevent.
     */
    sourceMaterializationId: text("source_materialization_id"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    startedAt: text("started_at"),
    finishedAt: text("finished_at"),
    /** Non-secret failure summary when status=failed. */
    errorSummary: text("error_summary"),
    receiptJson: text("receipt_json"),
    // ── Track C (#912) builder-agent fields (migration 0077, additive) ──
    /** Claimant builder agent id (set on claim). */
    agentId: text("agent_id"),
    attemptCount: integer("attempt_count").notNull().default(0),
    /** SERVER-resolved source (owner/repo/commit/subdir) — never client-provided.
     *  JSON: { source_kind, github_owner, github_repo, commit_sha, subdirectory }. */
    resolvedSourceJson: text("resolved_source_json"),
    claimedAt: text("claimed_at"),
    claimExpiresAt: text("claim_expires_at"),
    ackedAt: text("acked_at"),
    /** Terminal builder outcome mirrored here (failed; sealed lands in PR 3). */
    ackStatus: text("ack_status"),
    /** Structured failure (never hidden): eligibility | source | build | … */
    failureStage: text("failure_stage"),
    /** Stable typed failure code; human detail remains in failure_reason. */
    failureCode: text("failure_code"),
    failureReason: text("failure_reason"),
    updatedAt: text("updated_at"),
    // ── Snapshot Serving v1 (ato#1002) import-kind fields (migration 0083, additive) ──
    /** Job kind: 'recipe' (default) | 'dockerfile_import'. Allowed values live
     *  in a CODE allowlist only (agent_rpc_jobs precedent — no DB CHECK), so a
     *  future kind is an additive code change, never a table rebuild. */
    kind: text("kind").notNull().default("recipe"),
    /** Strict-validated enqueue params (JSON object). Only legal when
     *  kind='dockerfile_import' (dockerfile_path / port_override /
     *  readiness_http_path); NULL for recipe jobs. */
    paramsJson: text("params_json"),
    /**
     * Submission Wizard (drizzle/0125): the `subatt_` attempt this build serves.
     * NULL for every ordinary enqueue. Its presence is what widens the build
     * visibility gate to an `unlisted` capsule
     * (`isCapsuleSnapshotBuildEligible`) — it is server-minted under the wizard
     * admin gate, never client-supplied.
     */
    submissionAttemptId: text("submission_attempt_id"),
    /**
     * Submission Wizard Step 4 (drizzle/0126): the wire-§2 `"holding"` job
     * status, carried as an ADDITIVE column instead of a widened status CHECK.
     * NULL for every non-wizard job. `status='building' + hold_status='holding'`
     * projects to the wire status `"holding"` (wizardJobWireStatus in
     * services/submission_wizard/hold.ts). Widening the inline CHECK would need
     * a full table rebuild, and capsule_snapshot_job_execution_contracts
     * references this table ON DELETE CASCADE — see the migration header.
     */
    holdStatus: text("hold_status"),
  },
  (table) => [
    // Same key + capsule ⇒ return the existing job (idempotency), never a dup.
    uniqueIndex("idx_capsule_snapshot_jobs_idem").on(
      table.capsuleId,
      table.idempotencyKey,
    ),
    index("idx_capsule_snapshot_jobs_claim_exp").on(table.claimExpiresAt),
    index("idx_capsule_snapshot_jobs_capsule").on(table.capsuleId),
    index("idx_capsule_snapshot_jobs_status").on(table.status),
    index("capsule_snapshot_jobs_submission_attempt_idx").on(
      table.submissionAttemptId,
    ),
    check(
      "capsule_snapshot_jobs_status_ck",
      sql`${table.status} IN ('queued', 'building', 'verifying', 'sealed', 'failed')`,
    ),
  ],
);

/** A sealed Ready-State snapshot artifact a runner can restore. */
export const capsuleSnapshots = sqliteTable(
  "capsule_snapshots",
  {
    id: text("id").primaryKey(),
    capsuleId: text("capsule_id").notNull(),
    sourceRef: text("source_ref"),
    targetLabel: text("target_label").notNull().default("web"),
    profile: text("profile").notNull().default("default"),
    capsuleManifestHash: text("capsule_manifest_hash").notNull(),
    executionId: text("execution_id"),
    runnerClassId: text("runner_class_id").notNull(),
    snapshotBackend: text("snapshot_backend").notNull(),
    artifactManifestHash: text("artifact_manifest_hash").notNull(),
    /** Where a runner pulls the artifact (cas://… | https://…). A HINT — the
     * runner MUST verify hashes/class before restore (contract §5.1). */
    artifactLocation: text("artifact_location").notNull(),
    healthcheckUrlPath: text("healthcheck_url_path"),
    /** MUST be true for any run in this initiative (no-binding). */
    noBindingRequired: integer("no_binding_required", { mode: "boolean" })
      .notNull()
      .default(true),
    /** v1.2 PR 3e-2: binding NAMES a supervisor artifact requires at launch
     * (JSON string array; NULL for no-binding artifacts). Names only — never a
     * value. Used for dispatch selection/observability; the runner reads its own
     * authoritative copy from the sealed manifest (`supervisor_build`). */
    bindingNamesJson: text("binding_names_json"),
    publicRunEligible: integer("public_run_eligible", { mode: "boolean" })
      .notNull()
      .default(false),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    receiptJson: text("receipt_json"),
    /** Hardware Binding Layer (RFC hardware-contract-registry): the named
     *  `hwc.*` restore-compatibility class this artifact declares, or NULL for
     *  "no named contract — host_bound_snapshot, use the unmodified
     *  runner_class_id equality check" (unchanged legacy behavior, kept
     *  indefinitely — hardware compat never flag-days). See
     *  `snapshotHardwareCompatible` in `services/hardware_contract.ts`. */
    hardwareContractId: text("hardware_contract_id"),
    /** Always an explicit enum value once set by application code — never
     *  left ambiguous the way `hardwareContractId` legitimately can be. SQL
     *  layer is nullable only because SQLite ALTER TABLE ADD COLUMN cannot
     *  retroactively enforce NOT NULL against pre-existing rows; do not treat
     *  NULL here the same way as `hardwareContractId`'s NULL. One of
     *  "host_bound_snapshot" | "class_snapshot" | "portable_snapshot" |
     *  "hardware_bridge_snapshot". */
    portabilityTier: text("portability_tier"),
    /** Hardware Binding Layer (RFC snapshot-artifact-format): the named
     *  `asf.*` format this artifact's components follow. Required at the
     *  application layer (ack zod schema) for every newly sealed artifact —
     *  recorded for audit/future use; NOT gated on in runner selection this
     *  rollout (only one format exists — see snapshot-artifact-format.md). */
    snapshotFormatId: text("snapshot_format_id"),
    /** Hardware Binding Layer (RFC snapshot-codec-registry): the named
     *  `asc.*` codec this artifact's bytes are encoded with. Required at the
     *  application layer for every newly sealed artifact (flag-day — see
     *  snapshot-codec-registry.md). Unlike `hardwareContractId`, a NULL here
     *  is fail-closed in `snapshotCodecCompatible` (no passthrough — a runner
     *  cannot decode an artifact whose codec it never advertised support
     *  for, and there is no legacy fallback the way there is for hardware). */
    snapshotCodecId: text("snapshot_codec_id"),
    /** Trusted builder-derived SessionSurface requirement. Descriptor/access
     * data never belongs here. NULL preserves legacy Web-only semantics. */
    surfaceRequirementJson: text("surface_requirement_json"),
  },
  (table) => [
    index("idx_capsule_snapshots_capsule").on(table.capsuleId),
    // Latest-per-capsule/target lookups.
    index("idx_capsule_snapshots_capsule_target_created").on(
      table.capsuleId,
      table.targetLabel,
      table.createdAt,
    ),
    // Phase 8 firewall: public-run-eligible ⇒ no runtime bindings.
    check(
      "capsule_snapshots_public_run_firewall_ck",
      sql`${table.publicRunEligible} = 0 OR ${table.noBindingRequired} = 1`,
    ),
  ],
);

/** Capsule-v1 resolver output carried from enqueue to the trusted builder
 *  (migration 0123). `execution_contract_json` is the identity-bearing
 *  contract (see src/services/execution_contract_v1.ts); `execution_id` is
 *  its canonical hash, re-verified against the contract on every read. */
export const capsuleSnapshotJobExecutionContracts = sqliteTable(
  "capsule_snapshot_job_execution_contracts",
  {
    jobId: text("job_id")
      .primaryKey()
      .references(() => capsuleSnapshotJobs.id, { onDelete: "cascade" }),
    executionIdentitySchema: text("execution_identity_schema").notNull(),
    executionId: text("execution_id").notNull(),
    executionContractJson: text("execution_contract_json").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
);

/** Capsule-v1 Snapshot identity, additive alongside the legacy
 *  `capsule_snapshots.execution_id` column (migration 0123) — never a
 *  replacement for it. */
export const capsuleSnapshotV1Metadata = sqliteTable(
  "capsule_snapshot_v1_metadata",
  {
    snapshotId: text("snapshot_id")
      .primaryKey()
      .references(() => capsuleSnapshots.id, { onDelete: "cascade" }),
    executionIdentitySchema: text("execution_identity_schema").notNull(),
    snapshotManifestSchema: text("snapshot_manifest_schema").notNull(),
    snapshotManifestId: text("snapshot_manifest_id").notNull(),
    artifactEnvelopeSchema: text("artifact_envelope_schema").notNull(),
    artifactEnvelopeId: text("artifact_envelope_id").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
);

export type CapsuleSnapshotJob = typeof capsuleSnapshotJobs.$inferSelect;
export type CapsuleSnapshot = typeof capsuleSnapshots.$inferSelect;
export type CapsuleSnapshotJobExecutionContract =
  typeof capsuleSnapshotJobExecutionContracts.$inferSelect;
export type CapsuleSnapshotV1Metadata =
  typeof capsuleSnapshotV1Metadata.$inferSelect;

/**
 * Store Snapshotization v0, PR 2 — the CURRENT derived snapshot state per
 * (capsule, target, source_revision): "is this app safe to show as Snapshot
 * Ready", combining ato-api#185's inventory classification with the latest
 * actual build/restore-smoke outcome. Distinct from `capsuleSnapshots` (the
 * full registry of individual sealed artifacts) and `capsuleSnapshotJobs`
 * (the build-attempt queue) — this is a summary row the Store/PWA reads,
 * not a build history.
 *
 * Hard invariant (enforced by a DB CHECK, not just convention):
 * `snapshotStatus` may only be 'ready' / 'binding_required' /
 * 'stateful_ready' when `lastRestoreSmokeStatus` is 'passed' — manifest-
 * level eligibility (ato-api#185's A/B/C) is never sufficient by itself.
 */
export const capsuleSnapshotMetadata = sqliteTable(
  "capsule_snapshot_metadata",
  {
    id: text("id").primaryKey(),
    capsuleId: text("capsule_id").notNull(),
    targetLabel: text("target_label").notNull(),
    /** NOT NULL DEFAULT '' — not nullable, so the unique index below has
     *  plain NULL-free semantics (SQLite treats every NULL as distinct in a
     *  UNIQUE index, which would silently allow duplicate "no revision yet"
     *  rows per capsule+target otherwise). '' = not yet resolved to a
     *  specific revision; the API layer maps it back to `null`. */
    sourceRevision: text("source_revision").notNull().default(""),

    /** unknown | candidate | build_pending | build_failed |
     *  restore_smoke_failed | ready | binding_required | stateful_ready |
     *  unsupported */
    snapshotStatus: text("snapshot_status").notNull().default("unknown"),

    snapshotArtifactId: text("snapshot_artifact_id"),
    snapshotArtifactManifestHash: text("snapshot_artifact_manifest_hash"),
    snapshotBuiltAt: text("snapshot_built_at"),
    snapshotBuilderVersion: text("snapshot_builder_version"),

    requiresBindings: integer("requires_bindings", { mode: "boolean" })
      .notNull()
      .default(false),
    /** JSON array of binding NAMES (never values). */
    requiredBindingNames: text("required_binding_names")
      .notNull()
      .default("[]"),
    requiresState: integer("requires_state", { mode: "boolean" })
      .notNull()
      .default(false),
    /** JSON array of durable-state volume names. */
    stateVolumeNames: text("state_volume_names").notNull().default("[]"),

    /** none | passed | failed */
    lastRestoreSmokeStatus: text("last_restore_smoke_status")
      .notNull()
      .default("none"),
    lastRestoreSmokeAt: text("last_restore_smoke_at"),
    lastFailureReason: text("last_failure_reason"),

    /** ato-api#185/#187's A-I classification (snake_case ids). NULL = not
     *  yet inventoried. */
    inventoryEligibility: text("inventory_eligibility"),

    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_capsule_snapshot_metadata_unique").on(
      table.capsuleId,
      table.targetLabel,
      table.sourceRevision,
    ),
    index("idx_capsule_snapshot_metadata_capsule").on(table.capsuleId),
    index("idx_capsule_snapshot_metadata_status").on(table.snapshotStatus),
    check(
      "capsule_snapshot_metadata_status_ck",
      sql`${table.snapshotStatus} IN (
        'unknown', 'candidate', 'build_pending', 'build_failed',
        'restore_smoke_failed', 'ready', 'binding_required',
        'stateful_ready', 'unsupported'
      )`,
    ),
    check(
      "capsule_snapshot_metadata_smoke_status_ck",
      sql`${table.lastRestoreSmokeStatus} IN ('none', 'passed', 'failed')`,
    ),
    check(
      "capsule_snapshot_metadata_eligibility_ck",
      sql`${table.inventoryEligibility} IS NULL OR ${table.inventoryEligibility} IN (
        'snapshot_candidate', 'binding_snapshot_candidate',
        'stateful_snapshot_candidate', 'needs_recipe_fix',
        'unsupported_host_bound', 'dockerfile_import_candidate',
        'compose_import_candidate', 'oci_image_import_candidate',
        'oci_runtime_fallback'
      )`,
    ),
    // Hard invariant: never a verified-sounding status without an actual
    // passed restore smoke behind it (ato-api#185's explicit ask).
    check(
      "capsule_snapshot_metadata_ready_requires_smoke_ck",
      sql`${table.snapshotStatus} NOT IN ('ready', 'binding_required', 'stateful_ready')
          OR ${table.lastRestoreSmokeStatus} = 'passed'`,
    ),
  ],
);

export type CapsuleSnapshotMetadata =
  typeof capsuleSnapshotMetadata.$inferSelect;

// ─────────────────────────────────────────────────────────────────────────────
// GitHub Capsule Request pipeline (ato#1059) — two-tier request model + revisions
// Migrations 0094 (lifecycle two-record) + 0095 (request/candidate tables).
// SCHEMA ONLY: no endpoint wiring or pipeline driver yet.
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Per-revision progression record (ADR-012). A capsule accumulates one revision
 * per successfully-published source; the capsule serves only the revision named
 * by `capsules.current_revision_id`. Verification runs on a NEW revision so an
 * update never un-publishes the current one.
 */
export const capsuleRevisions = sqliteTable(
  "capsule_revisions",
  {
    /** ULID */
    id: text("id").primaryKey(),
    /** FK → capsules.id */
    capsuleId: text("capsule_id").notNull(),
    /** draft | verifying | rejected | publish_ready | awaiting_admin_approval | published */
    lifecycle: text("lifecycle").notNull().default("draft"),
    /** FK → source_candidates.id (nullable; set when produced by the pipeline) */
    sourceCandidateId: text("source_candidate_id"),
    /** Monotonic per-capsule revision counter (1-based). */
    revisionNo: integer("revision_no").notNull().default(1),
    /** blake3 of the sealed capsule manifest (filled at seal time). */
    capsuleManifestHash: text("capsule_manifest_hash"),
    executionId: text("execution_id"),
    /** Immutable source materialized for this revision (authoring model v1). */
    sourceRevisionId: text("source_revision_id"),
    /** Normalized Program Intent used by the clean replay. */
    programIntentId: text("program_intent_id"),
    /** Replaceable fast-start materialization; not part of revision identity. */
    readyStateSealId: text("ready_state_seal_id"),
    /**
     * `blake3:<hex>` canonical Capsule Program identity (drizzle/0157),
     * re-derived by the Rust program-source-projection over (outer
     * capsule.toml, control-file-excluded source) — see CAPSULE_FORMAT_V3.md
     * in the ato repo. Distinct from `capsuleManifestHash` above, which
     * covers the manifest alone. NULL until a v3 import/export derivation
     * has run; set exactly once and never overwritten (service-enforced,
     * see idx_capsule_revisions_program_identity below).
     */
    capsuleProgramId: text("capsule_program_id"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    publishedAt: text("published_at"),
  },
  (table) => [
    uniqueIndex("idx_capsule_revisions_ordinal").on(
      table.capsuleId,
      table.revisionNo,
    ),
    index("idx_capsule_revisions_capsule").on(table.capsuleId),
    index("idx_capsule_revisions_lifecycle").on(table.lifecycle),
    index("idx_capsule_revisions_candidate").on(table.sourceCandidateId),
    check(
      "capsule_revisions_lifecycle_ck",
      sql`${table.lifecycle} IN (
        'draft', 'verifying', 'rejected',
        'publish_ready', 'awaiting_admin_approval', 'published'
      )`,
    ),
    /**
     * Scoped to capsule_id, not globally unique: the same Program can
     * legitimately back revisions of more than one Capsule (e.g. a fork).
     * A re-import of the same Program into the same Capsule finds this row
     * instead of growing a duplicate.
     */
    uniqueIndex("idx_capsule_revisions_program_identity")
      .on(table.capsuleId, table.capsuleProgramId)
      .where(sql`${table.capsuleProgramId} IS NOT NULL`),
  ],
);

// ─────────────────────────────────────────────────────────────────────────────
// Canonical identity foundation — drizzle/0150.
//
// The legacy Source/Program Intent tables remain write-compatible during the
// staged cutover. Migration triggers mirror their immutable documents into
// these canonical tables; programIntentLegacyMap preserves converged IDs.
// ─────────────────────────────────────────────────────────────────────────────

export const artifacts = sqliteTable(
  "artifacts",
  {
    id: text("id").primaryKey(),
    kind: text("kind").notNull(),
    contentDigest: text("content_digest").notNull(),
    objectKey: text("object_key").notNull().unique(),
    mediaType: text("media_type"),
    byteSize: integer("byte_size").notNull(),
    width: integer("width"),
    height: integer("height"),
    metadataJson: text("metadata_json").notNull().default("{}"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ','now'))`),
  },
  (table) => [
    uniqueIndex("idx_artifacts_kind_digest").on(
      table.kind,
      table.contentDigest,
    ),
    check("artifacts_kind_ck", sql`length(${table.kind}) > 0`),
    check("artifacts_digest_ck", sql`instr(${table.contentDigest}, ':') > 1`),
    check("artifacts_byte_size_ck", sql`${table.byteSize} >= 0`),
    check(
      "artifacts_dimensions_ck",
      sql`(${table.width} IS NULL AND ${table.height} IS NULL) OR (${table.width} > 0 AND ${table.height} > 0)`,
    ),
    check(
      "artifacts_metadata_json_ck",
      sql`json_valid(${table.metadataJson}) AND json_type(${table.metadataJson}) = 'object'`,
    ),
  ],
);

export type ArtifactRow = typeof artifacts.$inferSelect;
export type NewArtifactRow = typeof artifacts.$inferInsert;

export const receipts = sqliteTable(
  "receipts",
  {
    id: text("id").primaryKey(),
    kind: text("kind").notNull(),
    payloadDigest: text("payload_digest").notNull(),
    payloadJson: text("payload_json"),
    payloadJcsBase64: text("payload_jcs_base64"),
    subjectType: text("subject_type").notNull(),
    subjectId: text("subject_id").notNull(),
    executionId: text("execution_id"),
    issuerId: text("issuer_id"),
    issuerKeyId: text("issuer_key_id"),
    signature: text("signature"),
    issuedAt: text("issued_at"),
    verifiedAt: text("verified_at"),
    expiresAt: text("expires_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ','now'))`),
  },
  (table) => [
    uniqueIndex("idx_receipts_subject_payload").on(
      table.kind,
      table.subjectType,
      table.subjectId,
      table.payloadDigest,
    ),
    index("idx_receipts_subject_issued").on(
      table.subjectType,
      table.subjectId,
      table.issuedAt,
    ),
    index("idx_receipts_execution").on(table.executionId),
    check("receipts_kind_ck", sql`length(${table.kind}) > 0`),
    check(
      "receipts_payload_digest_ck",
      sql`instr(${table.payloadDigest}, ':') > 1`,
    ),
    check(
      "receipts_payload_encoding_ck",
      sql`(${table.payloadJson} IS NOT NULL) + (${table.payloadJcsBase64} IS NOT NULL) = 1`,
    ),
    check(
      "receipts_payload_json_ck",
      sql`${table.payloadJson} IS NULL OR json_valid(${table.payloadJson})`,
    ),
    check(
      "receipts_payload_jcs_ck",
      sql`${table.payloadJcsBase64} IS NULL OR length(${table.payloadJcsBase64}) > 0`,
    ),
    check(
      "receipts_subject_ck",
      sql`length(${table.subjectType}) > 0 AND length(${table.subjectId}) > 0`,
    ),
  ],
);

export type ReceiptRow = typeof receipts.$inferSelect;
export type NewReceiptRow = typeof receipts.$inferInsert;

export const sourceRevisionArtifacts = sqliteTable(
  "source_revision_artifacts",
  {
    sourceRevisionId: text("source_revision_id")
      .notNull()
      .references(() => sourceRevisions.id, { onDelete: "restrict" }),
    artifactId: text("artifact_id")
      .notNull()
      .references(() => artifacts.id, { onDelete: "restrict" }),
    role: text("role").notNull(),
    formatVersion: text("format_version").notNull(),
    receiptId: text("receipt_id").references(() => receipts.id, {
      onDelete: "restrict",
    }),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ','now'))`),
  },
  (table) => [
    primaryKey({
      columns: [table.sourceRevisionId, table.role, table.formatVersion],
    }),
    index("idx_source_revision_artifacts_artifact").on(table.artifactId),
    check(
      "source_revision_artifacts_role_ck",
      sql`${table.role} IN ('source_archive')`,
    ),
  ],
);

export type CapsuleRevision = typeof capsuleRevisions.$inferSelect;

// ─────────────────────────────────────────────
// Static Web Materialization (vertical slice)
// ─────────────────────────────────────────────

export const capsuleStaticWebMaterializations = sqliteTable(
  "capsule_static_web_materializations",
  {
    id: text("id").primaryKey(),
    capsuleId: text("capsule_id").notNull(),
    capsuleRevisionId: text("capsule_revision_id").notNull(),
    sourceRevisionId: text("source_revision_id"),
    programIntentId: text("program_intent_id"),
    buildConfigRevisionId: text("build_config_revision_id").notNull(),
    buildAttemptId: text("build_attempt_id").notNull(),
    producerJobId: text("producer_job_id"),
    producerGeneration: integer("producer_generation").notNull().default(1),
    /** sha256(JCS(sorted receipt blobs)) — the closure's atomic identity. */
    closureDigest: text("closure_digest").notNull().default(""),
    targetLabel: text("target_label").notNull(),
    profile: text("profile").notNull(),
    planDigest: text("plan_digest").notNull(),
    builderImageDigest: text("builder_image_digest"),
    producerContractVersion: text("producer_contract_version").notNull(),
    manifestDigest: text("manifest_digest"),
    manifestR2Key: text("manifest_r2_key"),
    receiptDigest: text("receipt_digest"),
    receiptR2Key: text("receipt_r2_key"),
    stagingHostLabel: text("staging_host_label"),
    productionHostLabel: text("production_host_label"),
    entryPath: text("entry_path"),
    fileCount: integer("file_count"),
    totalSizeBytes: integer("total_size_bytes"),
    status: text("status").notNull().default("preparing"),
    errorCode: text("error_code"),
    errorMessage: text("error_message"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    readyAt: text("ready_at"),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_static_web_mat_revision").on(
      table.capsuleRevisionId,
      table.buildConfigRevisionId,
      table.buildAttemptId,
    ),
    index("idx_static_web_mat_capsule").on(table.capsuleId, table.status),
    check(
      "capsule_static_web_materializations_status_ck",
      sql`${table.status} IN ('preparing', 'uploading', 'ready', 'failed', 'retired')`,
    ),
  ],
);

export const staticWebBlobs = sqliteTable(
  "static_web_blobs",
  {
    digest: text("digest").primaryKey(),
    r2Key: text("r2_key").notNull().unique(),
    sizeBytes: integer("size_bytes").notNull(),
    schema: text("schema").notNull().default("ato.static-blob/v1"),
    status: text("status").notNull().default("reserved"),
    uploadOwnerJobId: text("upload_owner_job_id"),
    uploadGeneration: integer("upload_generation").notNull().default(0),
    verifiedAt: text("verified_at"),
    lastError: text("last_error"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_static_web_blobs_status").on(table.status),
    check(
      "static_web_blobs_status_ck",
      sql`${table.status} IN ('reserved', 'uploading', 'verified', 'failed')`,
    ),
    check(
      "static_web_blobs_schema_ck",
      sql`${table.schema} = 'ato.static-blob/v1'`,
    ),
  ],
);

export const staticWebMaterializationBlobs = sqliteTable(
  "static_web_materialization_blobs",
  {
    materializationId: text("materialization_id").notNull(),
    digest: text("digest").notNull(),
    sizeBytes: integer("size_bytes").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.materializationId, table.digest] }),
    index("idx_static_web_mat_blobs_digest").on(table.digest),
  ],
);

export type CapsuleStaticWebMaterialization =
  typeof capsuleStaticWebMaterializations.$inferSelect;
export type StaticWebBlob = typeof staticWebBlobs.$inferSelect;
export type StaticWebMaterializationBlob =
  typeof staticWebMaterializationBlobs.$inferSelect;

// ─────────────────────────────────────────────
// Activity v0 — ato.run Product / Control Plane
// ─────────────────────────────────────────────

export const activities = sqliteTable(
  "activities",
  {
    id: text("id").primaryKey(),
    hostUserId: text("host_user_id"),
    templateId: text("template_id"),
    templateVersion: integer("template_version"),
    sourceKind: text("source_kind"),
    sourcePostId: text("source_post_id"),
    sourceShareId: text("source_share_id"),
    sourceComputationRef: text("source_computation_ref"),
    originatingRunId: text("originating_run_id"),
    participationMode: text("participation_mode").notNull(),
    layout: text("layout").notNull(),
    status: text("status").notNull().default("waiting"),
    startsAt: text("starts_at"),
    endedAt: text("ended_at"),
    expiresAt: text("expires_at").notNull(),
    endReason: text("end_reason"),
    experienceUrl: text("experience_url").notNull().default(""),
    experienceOrigin: text("experience_origin").notNull().default(""),
    experienceManifestDigest: text("experience_manifest_digest")
      .notNull()
      .default(""),
    bridgeProtocol: text("bridge_protocol").notNull().default(""),
    eventSeq: integer("event_seq").notNull().default(0),
    rootRunId: text("root_run_id").notNull().unique(),
    rootActorId: text("root_actor_id").notNull().unique(),
    compositionVersion: integer("composition_version").notNull().default(1),
    ownerKind: text("owner_kind").notNull(),
    ownerPrincipalId: text("owner_principal_id").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
  (table) => [
    index("idx_activities_host_created").on(table.hostUserId, table.createdAt),
    index("idx_activities_owner_created").on(
      table.ownerKind,
      table.ownerPrincipalId,
      table.createdAt,
    ),
    index("idx_activities_waiting_source_mode")
      .on(
        table.originatingRunId,
        table.participationMode,
        table.sourceComputationRef,
      )
      .where(
        sql`${table.sourceKind} = 'capsule_continuation' AND ${table.status} = 'waiting'`,
      ),
    check(
      "activities_source_union_ck",
      sql`(${table.sourceKind} = 'capsule_continuation' AND ${table.sourcePostId} IS NOT NULL AND ${table.sourceShareId} IS NOT NULL AND ${table.sourceComputationRef} IS NOT NULL AND ${table.templateId} IS NULL AND ${table.templateVersion} IS NULL) OR (${table.sourceKind} IS NULL AND ${table.sourcePostId} IS NULL AND ${table.sourceShareId} IS NULL AND ${table.sourceComputationRef} IS NULL AND ${table.originatingRunId} IS NULL AND ${table.templateId} IN ('tobu-tobu-girl-dx', 'browser-runner-static-v0', 'browser-runner-external-v0') AND ${table.templateVersion} = 1)`,
    ),
    check(
      "activities_participation_mode_ck",
      sql`${table.participationMode} IN ('parallel_runs', 'parallel_local_runs', 'shared_hosted_run')`,
    ),
    check("activities_layout_ck", sql`${table.layout} = 'split_horizontal'`),
    check(
      "activities_status_ck",
      sql`${table.status} IN ('waiting', 'live', 'ended')`,
    ),
    check(
      "activities_end_reason_ck",
      sql`${table.endReason} IS NULL OR ${table.endReason} IN ('user', 'timeout', 'host_reload', 'host_disconnect')`,
    ),
    check("activities_event_seq_ck", sql`${table.eventSeq} >= 0`),
    check(
      "activities_owner_ck",
      sql`(${table.ownerKind} = 'user' AND ${table.hostUserId} IS NOT NULL AND ${table.ownerPrincipalId} = ${table.hostUserId}) OR (${table.ownerKind} = 'participation' AND ${table.hostUserId} IS NULL)`,
    ),
    check(
      "activities_composition_version_ck",
      sql`${table.compositionVersion} >= 1`,
    ),
  ],
);

export const activityParticipants = sqliteTable(
  "activity_participants",
  {
    id: text("id").primaryKey(),
    activityId: text("activity_id").notNull(),
    principalKind: text("principal_kind").notNull(),
    userId: text("user_id"),
    displayName: text("display_name").notNull(),
    seatIndex: integer("seat_index").notNull(),
    status: text("status").notNull().default("joined"),
    actorId: text("actor_id"),
    joinedAt: text("joined_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    readyAt: text("ready_at"),
    leftAt: text("left_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
  (table) => [
    uniqueIndex("idx_activity_participants_activity_seat").on(
      table.activityId,
      table.seatIndex,
    ),
    index("idx_activity_participants_activity").on(
      table.activityId,
      table.createdAt,
    ),
    check(
      "activity_participants_principal_kind_ck",
      sql`${table.principalKind} IN ('user', 'guest')`,
    ),
    check(
      "activity_participants_principal_user_ck",
      sql`(${table.principalKind} = 'user' AND ${table.userId} IS NOT NULL) OR (${table.principalKind} = 'guest' AND ${table.userId} IS NULL)`,
    ),
    check(
      "activity_participants_display_name_ck",
      sql`length(${table.displayName}) BETWEEN 1 AND 80`,
    ),
    check("activity_participants_seat_ck", sql`${table.seatIndex} IN (0, 1)`),
    check(
      "activity_participants_status_ck",
      sql`${table.status} IN ('joined', 'ready', 'left')`,
    ),
  ],
);

export type Activity = typeof activities.$inferSelect;
export type ActivityParticipant = typeof activityParticipants.$inferSelect;

export const activityActors = sqliteTable(
  "activity_actors",
  {
    id: text("id").primaryKey(),
    activityId: text("activity_id").notNull(),
    parentActorId: text("parent_actor_id"),
    currentRunId: text("current_run_id").notNull().unique(),
    displayName: text("display_name").notNull(),
    status: text("status").notNull().default("active"),
    controllerEpoch: integer("controller_epoch").notNull().default(0),
    grantJson: text("grant_json").notNull(),
    grantVersion: integer("grant_version").notNull().default(1),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    pausedAt: text("paused_at"),
    revokedAt: text("revoked_at"),
  },
  (table) => [
    uniqueIndex("idx_activity_actors_root")
      .on(table.activityId)
      .where(sql`${table.parentActorId} IS NULL`),
    index("idx_activity_actors_activity_parent").on(
      table.activityId,
      table.parentActorId,
      table.createdAt,
    ),
    check(
      "activity_actors_status_ck",
      sql`${table.status} IN ('active', 'paused', 'revoked')`,
    ),
    check("activity_actors_epoch_ck", sql`${table.controllerEpoch} >= 0`),
    check("activity_actors_grant_version_ck", sql`${table.grantVersion} >= 1`),
    check("activity_actors_grant_json_ck", sql`json_valid(${table.grantJson})`),
    check(
      "activity_actors_display_name_ck",
      sql`length(${table.displayName}) BETWEEN 1 AND 80`,
    ),
  ],
);

export const activityCompositionMembers = sqliteTable(
  "activity_composition_members",
  {
    activityId: text("activity_id").notNull(),
    nodeId: text("node_id").notNull(),
    runId: text("run_id").notNull(),
    actorId: text("actor_id"),
    role: text("role").notNull(),
    status: text("status").notNull().default("active"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    endedAt: text("ended_at"),
  },
  (table) => [
    primaryKey({ columns: [table.activityId, table.nodeId] }),
    uniqueIndex("idx_activity_composition_members_run").on(
      table.activityId,
      table.runId,
    ),
    index("idx_activity_composition_members_actor").on(
      table.actorId,
      table.status,
    ),
    check(
      "activity_composition_members_role_ck",
      sql`${table.role} IN ('actor', 'application', 'shared', 'support')`,
    ),
    check(
      "activity_composition_members_status_ck",
      sql`${table.status} IN ('active', 'ended', 'failed', 'revoked')`,
    ),
  ],
);

export const activityCompositionConnections = sqliteTable(
  "activity_composition_connections",
  {
    id: text("id").primaryKey(),
    activityId: text("activity_id").notNull(),
    fromNodeId: text("from_node_id").notNull(),
    fromPortId: text("from_port_id").notNull(),
    toNodeId: text("to_node_id").notNull(),
    toPortId: text("to_port_id").notNull(),
    protocolId: text("protocol_id").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    removedAt: text("removed_at"),
  },
  (table) => [
    uniqueIndex("idx_activity_composition_connections_active")
      .on(
        table.activityId,
        table.fromNodeId,
        table.fromPortId,
        table.toNodeId,
        table.toPortId,
        table.protocolId,
      )
      .where(sql`${table.removedAt} IS NULL`),
    index("idx_activity_composition_connections_activity").on(
      table.activityId,
      table.createdAt,
    ),
  ],
);

export const activityControllerBindings = sqliteTable(
  "activity_controller_bindings",
  {
    id: text("id").primaryKey(),
    activityId: text("activity_id").notNull(),
    actorId: text("actor_id").notNull(),
    tokenHash: text("token_hash").notNull().unique(),
    issuedByOwnerPrincipal: text("issued_by_owner_principal").notNull(),
    expiresAt: text("expires_at").notNull(),
    revokedAt: text("revoked_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    lastUsedAt: text("last_used_at"),
  },
  (table) => [
    index("idx_activity_controller_bindings_actor").on(
      table.actorId,
      table.createdAt,
    ),
    check(
      "activity_controller_bindings_token_hash_ck",
      sql`length(${table.tokenHash}) = 64`,
    ),
  ],
);

export const activityControllerSessions = sqliteTable(
  "activity_controller_sessions",
  {
    id: text("id").primaryKey(),
    bindingId: text("binding_id").notNull(),
    activityId: text("activity_id").notNull(),
    actorId: text("actor_id").notNull(),
    actorRunId: text("actor_run_id").notNull(),
    epoch: integer("epoch").notNull(),
    controllerKind: text("controller_kind").notNull(),
    mcpClientKind: text("mcp_client_kind"),
    tokenHash: text("token_hash").notNull().unique(),
    status: text("status").notNull().default("active"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    lastSeenAt: text("last_seen_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    releasedAt: text("released_at"),
    fencedAt: text("fenced_at"),
    expiresAt: text("expires_at").notNull(),
  },
  (table) => [
    uniqueIndex("idx_activity_controller_sessions_actor_epoch").on(
      table.actorId,
      table.epoch,
    ),
    uniqueIndex("idx_activity_controller_sessions_one_active")
      .on(table.actorId)
      .where(sql`${table.status} = 'active'`),
    index("idx_activity_controller_sessions_actor_created").on(
      table.actorId,
      table.createdAt,
    ),
    check("activity_controller_sessions_epoch_ck", sql`${table.epoch} >= 1`),
    check(
      "activity_controller_sessions_kind_ck",
      sql`${table.controllerKind} IN ('human_web', 'codex_mcp', 'claude_mcp', 'external_mcp')`,
    ),
    check(
      "activity_controller_sessions_status_ck",
      sql`${table.status} IN ('active', 'released', 'fenced', 'expired', 'revoked')`,
    ),
    check(
      "activity_controller_sessions_token_hash_ck",
      sql`length(${table.tokenHash}) = 64`,
    ),
  ],
);

export type ActivityActor = typeof activityActors.$inferSelect;
export type ActivityCompositionMember =
  typeof activityCompositionMembers.$inferSelect;
export type ActivityCompositionConnection =
  typeof activityCompositionConnections.$inferSelect;
export type ActivityControllerBinding =
  typeof activityControllerBindings.$inferSelect;
export type ActivityControllerSession =
  typeof activityControllerSessions.$inferSelect;

export const activityRuns = sqliteTable(
  "activity_runs",
  {
    id: text("id").primaryKey(),
    activityId: text("activity_id").notNull(),
    slotIndex: integer("slot_index").notNull(),
    placement: text("placement").notNull(),
    executorParticipantId: text("executor_participant_id"),
    runnerInstanceId: text("runner_instance_id"),
    runnerLeaseId: text("runner_lease_id"),
    executionRunId: text("execution_run_id"),
    nodeId: text("node_id").notNull().default(""),
    actorId: text("actor_id"),
    role: text("role").notNull().default("application"),
    adapterId: text("adapter_id").notNull(),
    status: text("status").notNull().default("waiting"),
    experienceUrl: text("experience_url").notNull(),
    experienceOrigin: text("experience_origin").notNull(),
    experienceManifestDigest: text("experience_manifest_digest").notNull(),
    bridgeProtocol: text("bridge_protocol").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
  (table) => [
    uniqueIndex("idx_activity_runs_activity_slot").on(
      table.activityId,
      table.slotIndex,
    ),
    index("idx_activity_runs_executor").on(
      table.executorParticipantId,
      table.status,
    ),
    uniqueIndex("idx_activity_runs_runner_instance")
      .on(table.runnerInstanceId)
      .where(sql`${table.runnerInstanceId} IS NOT NULL`),
    index("idx_activity_runs_runner_lease").on(table.runnerLeaseId),
    uniqueIndex("idx_activity_runs_execution_run")
      .on(table.executionRunId)
      .where(sql`${table.executionRunId} IS NOT NULL`),
    check("activity_runs_slot_ck", sql`${table.slotIndex} IN (0, 1)`),
    check(
      "activity_runs_placement_ck",
      sql`${table.placement} IN ('participant_local', 'runner_hosted')`,
    ),
    check(
      "activity_runs_adapter_ck",
      sql`${table.adapterId} = 'ato.browser@1'`,
    ),
    check(
      "activity_runs_status_ck",
      sql`${table.status} IN ('waiting', 'preparing', 'ready', 'live', 'ended', 'failed')`,
    ),
    check(
      "activity_runs_role_ck",
      sql`${table.role} IN ('application', 'shared', 'support')`,
    ),
  ],
);

export const activityRunOperationReceipts = sqliteTable(
  "activity_run_operation_receipts",
  {
    id: text("id").primaryKey(),
    activityRunId: text("activity_run_id").notNull(),
    runSeq: integer("run_seq").notNull(),
    operationId: text("operation_id").notNull(),
    actorParticipantId: text("actor_participant_id"),
    actorId: text("actor_id"),
    actorRunId: text("actor_run_id"),
    controllerSessionId: text("controller_session_id"),
    controllerEpoch: integer("controller_epoch"),
    surfaceId: text("surface_id"),
    surfaceEpoch: integer("surface_epoch"),
    clientSeq: integer("client_seq").notNull(),
    result: text("result").notNull(),
    recordRef: text("record_ref"),
    errorCode: text("error_code"),
    appliedAt: text("applied_at").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
  },
  (table) => [
    uniqueIndex("idx_activity_run_operation_receipts_run_seq").on(
      table.activityRunId,
      table.runSeq,
    ),
    uniqueIndex("idx_activity_run_operation_receipts_operation").on(
      table.activityRunId,
      table.operationId,
    ),
    index("idx_activity_run_operation_receipts_actor").on(
      table.actorParticipantId,
      table.appliedAt,
    ),
    index("idx_activity_run_operation_receipts_actor_identity").on(
      table.actorId,
      table.appliedAt,
    ),
    check(
      "activity_run_operation_receipts_actor_ck",
      sql`${table.actorParticipantId} IS NOT NULL OR ${table.actorId} IS NOT NULL`,
    ),
    check(
      "activity_run_operation_receipts_run_seq_ck",
      sql`${table.runSeq} >= 1`,
    ),
    check(
      "activity_run_operation_receipts_client_seq_ck",
      sql`${table.clientSeq} >= 0`,
    ),
    check(
      "activity_run_operation_receipts_result_ck",
      sql`${table.result} IN ('applied', 'rejected', 'duplicate', 'applied_after_abort_requested', 'failed', 'aborted')`,
    ),
  ],
);

export type ActivityRun = typeof activityRuns.$inferSelect;
export type ActivityRunOperationReceipt =
  typeof activityRunOperationReceipts.$inferSelect;

/* ------------------------------------------------------------------------- *
 * Personal Apps v0 — Compute / ComputeSchema / ComputeInstance
 *
 * The URL a person keeps points at an INSTANCE, not a Run. A static personal
 * App has no cloud Runner behind it — the browser is the evaluator — so
 * opening one creates no `runs` row and consumes no slot.
 * ------------------------------------------------------------------------- */

export const computes = sqliteTable(
  "computes",
  {
    id: text("id").primaryKey(),
    /** NULL for a Compute that outlives the account that first added it. */
    ownerUserId: text("owner_user_id"),
    originKind: text("origin_kind").notNull(),
    /**
     * Reuse key for an origin that is the same App for everyone, e.g.
     * `github:owner/repository`. NULL for a local upload — one person's bytes,
     * never deduplicated across accounts.
     */
    originKey: text("origin_key"),
    displayName: text("display_name").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_computes_origin_key")
      .on(table.originKey)
      .where(sql`${table.originKey} IS NOT NULL`),
    check(
      "computes_origin_kind_ck",
      sql`${table.originKind} IN ('github_public', 'local_upload', 'fork')`,
    ),
    check(
      "computes_local_upload_has_no_origin_key_ck",
      sql`${table.originKind} <> 'local_upload' OR ${table.originKey} IS NULL`,
    ),
    check(
      "computes_fork_has_no_origin_key_ck",
      sql`${table.originKind} <> 'fork' OR ${table.originKey} IS NULL`,
    ),
  ],
);

/**
 * Who may use a ComputeInstance.
 *
 * The owner is recorded here too, so the edge asks ONE question — what is this
 * person's role? — instead of "are they the owner, and if not, are they a
 * member?". Two questions are two places for the answer to differ.
 */
export const computeInstanceMembers = sqliteTable(
  "compute_instance_members",
  {
    instanceId: text("instance_id").notNull(),
    userId: text("user_id").notNull(),
    /** 'owner' | 'editor' | 'viewer'. CODE allowlist, no DB CHECK. */
    role: text("role").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    primaryKey({ columns: [table.instanceId, table.userId] }),
    index("idx_compute_instance_members_user").on(
      table.userId,
      table.createdAt,
    ),
  ],
);

/** An offer to share an App, and until when. */
export const appInvites = sqliteTable(
  "app_invites",
  {
    id: text("id").primaryKey(),
    /** The token is never stored — a link is a bearer credential. */
    tokenHash: text("token_hash").notNull(),
    /** 'public' | 'install'; provisional aliases remain readable; NULL is legacy. */
    accessModel: text("access_model"),
    /** 'separate_copy' | 'shared_instance'. */
    mode: text("mode").notNull(),
    sourceInstanceId: text("source_instance_id").notNull(),
    sourceComputeId: text("source_compute_id").notNull(),
    createdByUserId: text("created_by_user_id").notNull(),
    sharedWithPolicy: text("shared_with_policy")
      .notNull()
      .default("anyone_with_link"),
    /** 'can_use' | 'can_edit'. */
    permission: text("permission").notNull(),
    /** NULL is an explicitly non-expiring link. */
    expiresAt: text("expires_at"),
    /** Public only: hide the Ato App info chip. Requires a paid plan. */
    hideAtoBranding: integer("hide_ato_branding", { mode: "boolean" })
      .notNull()
      .default(false),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    revokedAt: text("revoked_at"),
  },
  (table) => [
    uniqueIndex("idx_app_invites_token").on(table.tokenHash),
    index("idx_app_invites_source").on(table.sourceInstanceId, table.createdAt),
  ],
);

/**
 * Isolated, Invite-scoped Instances for Public + separate_copy.
 *
 * These are capabilities, not installations: no account acceptance or
 * membership is created, and the synthetic Instance owner is never a user.
 * The row remains after expiry/revoke so state can follow a separate GC
 * retention policy rather than being destroyed at the authorization edge.
 */
export const publicInviteInstances = sqliteTable(
  "public_invite_instances",
  {
    id: text("id").primaryKey(),
    inviteId: text("invite_id").notNull(),
    principalId: text("principal_id").notNull(),
    sessionId: text("session_id").notNull().default(""),
    instanceId: text("instance_id").notNull(),
    /** Real account used only to select/attribute a process Runner. */
    executionOwnerUserId: text("execution_owner_user_id").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_public_invite_instances_principal").on(
      table.inviteId,
      table.principalId,
      table.sessionId,
    ),
    uniqueIndex("idx_public_invite_instances_instance").on(table.instanceId),
  ],
);

/**
 * Provenance for a separate_copy fork: Compute C1 -> Compute C2.
 *
 * Identity lives in C2/S2/I2; this row is provenance only, so source columns
 * are nullable with ON DELETE SET NULL semantics enforced in application code
 * (D1 FKs are not relied on). `acceptanceId` UNIQUE is the second guard that
 * makes concurrent accepts converge on one fork instead of orphaning a second.
 */
export const computeForks = sqliteTable(
  "compute_forks",
  {
    forkedComputeId: text("forked_compute_id").primaryKey(),
    sourceComputeId: text("source_compute_id"),
    sourceSchemaId: text("source_schema_id"),
    sourceInstanceId: text("source_instance_id"),
    destSchemaId: text("dest_schema_id"),
    destInstanceId: text("dest_instance_id"),
    acceptanceId: text("acceptance_id").notNull(),
    inviteId: text("invite_id"),
    forkedByUserId: text("forked_by_user_id").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_compute_forks_acceptance").on(table.acceptanceId),
    index("idx_compute_forks_source").on(table.sourceComputeId),
  ],
);

/**
 * A person's own name and icon for a Compute.
 *
 * Separate from `computes.display_name` because a `github_public` Compute is
 * SHARED between accounts — see the migration for why writing to it would be a
 * cross-account write. NULL means "the default", so a row that overrides only
 * the colour keeps following the Compute's name.
 */
export const computePersonalizations = sqliteTable(
  "compute_personalizations",
  {
    userId: text("user_id").notNull(),
    computeId: text("compute_id").notNull(),
    /** NULL: use the Compute's own `display_name`. */
    displayName: text("display_name"),
    /** A palette KEY, never a hex value: the client owns what "rose" looks
     *  like, and an index would silently repaint every App if the palette
     *  were ever reordered. NULL: derived from the compute id. */
    iconColor: text("icon_color"),
    /** One or two characters, or an emoji. NULL: initials of the name. */
    iconGlyph: text("icon_glyph"),
    /** An uploaded picture, in ASSETS_BUCKET. All three or none: serving needs
     *  the key, the SNIFFED type, and the digest that makes the URL change
     *  when the picture does. */
    iconImageKey: text("icon_image_key"),
    iconImageType: text("icon_image_type"),
    iconImageDigest: text("icon_image_digest"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [primaryKey({ columns: [table.userId, table.computeId] })],
);

export const computeSchemas = sqliteTable(
  "compute_schemas",
  {
    id: text("id").primaryKey(),
    computeId: text("compute_id").notNull(),
    /** Sealed Capsule point; NULL for explicitly functional Source evidence. */
    capsuleRevisionId: text("capsule_revision_id"),
    sourceResultRef: text("source_result_ref"),
    /** The immutable Static Web artifact. No new artifact format is added. */
    staticMaterializationId: text("static_materialization_id").notNull(),
    /** Immutable opt-in browser-state contract; NULL retains legacy saves. */
    browserStateWritePolicy: text("browser_state_write_policy"),
    stateProtocol: text("state_protocol")
      .notNull()
      .default("ato.materialize.browser@1"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_compute_schemas_compute").on(table.computeId, table.createdAt),
    uniqueIndex("idx_compute_schemas_materialization").on(
      table.computeId,
      table.staticMaterializationId,
    ),
    check(
      "compute_schemas_state_protocol_ck",
      sql`${table.stateProtocol} IN ('ato.materialize.browser@1')`,
    ),
  ],
);

export const computeInstances = sqliteTable(
  "compute_instances",
  {
    id: text("id").primaryKey(),
    ownerUserId: text("owner_user_id").notNull(),
    dataAccessEpoch: integer("data_access_epoch").notNull().default(0),
    computeId: text("compute_id").notNull(),
    currentSchemaId: text("current_schema_id").notNull(),
    /** Catalogue provenance only. It does not participate in Compute identity. */
    discoverAppId: text("discover_app_id"),
    /**
     * What the catalogue listing was called and what it looked like WHEN THIS
     * WAS ADDED. Snapshotted rather than joined so My Apps keeps showing the
     * listing's name and icon after the listing is unpublished or its Compute
     * renamed. Null for an App that did not come from the catalogue.
     */
    listingTitle: text("listing_title"),
    listingIconUrl: text("listing_icon_url"),
    /**
     * Stable host label of `<host_slug>.app.ato.run`. UNIQUE over ALL rows
     * including deleted ones: a slug is never reissued, so a link that
     * outlives its instance can only ever resolve to 410 — never to somebody
     * else's App.
     */
    hostSlug: text("host_slug").notNull().unique(),
    status: text("status").notNull().default("active"),
    /**
     * When the owner took this Instance out of their Library. Uninstall is
     * not deletion: the data stays, serving stops, and adding the App again
     * clears this. Null = in the Library.
     */
    libraryRemovedAt: text("library_removed_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_compute_instances_owner").on(
      table.ownerUserId,
      table.status,
      table.createdAt,
    ),
    index("idx_compute_instances_compute").on(table.computeId, table.status),
    uniqueIndex("idx_compute_instances_discover_owner_active")
      .on(table.ownerUserId, table.discoverAppId)
      .where(
        sql`${table.discoverAppId} IS NOT NULL AND ${table.status} IN ('active', 'deleting')`,
      ),
    check(
      "compute_instances_status_ck",
      sql`${table.status} IN ('active', 'deleting', 'deleted')`,
    ),
  ],
);

/** Mutable runtime intent for one Instance. It is orchestration policy, never K/D. */
export const instanceRuntimePolicies = sqliteTable(
  "instance_runtime_policies",
  {
    computeInstanceId: text("compute_instance_id").primaryKey(),
    mode: text("mode").notNull().default("on_demand"),
    desiredState: text("desired_state").notNull().default("stopped"),
    generation: integer("generation").notNull().default(1),
    reconcileStatus: text("reconcile_status").notNull().default("idle"),
    failureCount: integer("failure_count").notNull().default(0),
    nextRestartAt: text("next_restart_at"),
    healthySince: text("healthy_since"),
    lastRunId: text("last_run_id"),
    lastFailureCode: text("last_failure_code"),
    updatedBy: text("updated_by").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_instance_runtime_policies_due").on(
      table.mode,
      table.desiredState,
      table.reconcileStatus,
      table.nextRestartAt,
    ),
  ],
);

/** Renewable, lease-scoped authority for delegated or managed execution. */
export const runExecutionAuthorizations = sqliteTable(
  "run_execution_authorizations",
  {
    runId: text("run_id").primaryKey(),
    leaseId: text("lease_id").notNull().unique(),
    computeInstanceId: text("compute_instance_id").notNull(),
    policyGeneration: integer("policy_generation").notNull(),
    authorizationGeneration: integer("authorization_generation")
      .notNull()
      .default(1),
    status: text("status").notNull().default("active"),
    expiresAt: text("expires_at").notNull(),
    renewedAt: text("renewed_at").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_run_execution_authorizations_instance").on(
      table.computeInstanceId,
      table.status,
    ),
  ],
);

/** Operator-approved exact TCP egress for one declared Application Binding. */
export const instanceTcpEgressGrants = sqliteTable(
  "instance_tcp_egress_grants",
  {
    id: text("id").primaryKey(),
    computeInstanceId: text("compute_instance_id").notNull(),
    bindingId: text("binding_id").notNull(),
    serviceId: text("service_id").notNull(),
    destinationCidr: text("destination_cidr").notNull(),
    portsJson: text("ports_json").notNull(),
    generation: integer("generation").notNull().default(1),
    status: text("status").notNull().default("disabled"),
    createdBy: text("created_by").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_instance_tcp_egress_grants_binding").on(
      table.computeInstanceId,
      table.bindingId,
    ),
  ],
);

/** Stable operator-owned public TCP address for one logical Port. */
export const instanceTcpAllocations = sqliteTable(
  "instance_tcp_allocations",
  {
    id: text("id").primaryKey(),
    computeInstanceId: text("compute_instance_id").notNull(),
    portId: text("port_id").notNull(),
    runnerId: text("runner_id").notNull(),
    bindIp: text("bind_ip").notNull(),
    protocol: text("protocol").notNull().default("tcp"),
    port: integer("port").notNull(),
    generation: integer("generation").notNull().default(1),
    status: text("status").notNull().default("allocated"),
    createdBy: text("created_by").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_instance_tcp_allocations_address")
      .on(table.runnerId, table.bindIp, table.protocol, table.port)
      .where(sql`${table.status} = 'allocated'`),
    uniqueIndex("idx_instance_tcp_allocations_port").on(
      table.computeInstanceId,
      table.portId,
    ),
  ],
);

/** Generation-fenced physical target of a stable TCP allocation. */
export const runtimeTcpBindings = sqliteTable(
  "runtime_tcp_bindings",
  {
    allocationId: text("allocation_id").notNull(),
    runId: text("run_id").notNull(),
    leaseId: text("lease_id").notNull(),
    generation: integer("generation").notNull(),
    status: text("status").notNull().default("pending"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    primaryKey({ columns: [table.allocationId, table.generation] }),
    uniqueIndex("idx_runtime_tcp_bindings_run").on(
      table.allocationId,
      table.runId,
    ),
    uniqueIndex("idx_runtime_tcp_bindings_one_live")
      .on(table.allocationId)
      .where(sql`${table.status} IN ('pending', 'active', 'draining')`),
  ],
);

/**
 * Home Widgets (Phase 1-2) — presentation projection, NOT semantic identity.
 *
 * One row per Formation request, keyed by the request's Formation job id.
 * Readers reach it through `formation_results` (job -> schema), so every App
 * version carries its own widget declarations and a Home placement keyed by
 * `widget_id` survives an App update exactly when the new version still
 * declares that id. `widgets_json` is a JSON array of WidgetDefinition
 * (`ato.presentation@1`, see `services/home_widgets/presentation.ts`).
 *
 * Written best-effort at source-intake time from the in-memory source tree;
 * a missing or invalid `ato.presentation.json` stores `[]` and never fails
 * Formation. Never an input to Contract/Derivation canonicalization.
 */
export const computeSchemaWidgetSources = sqliteTable(
  "compute_schema_widget_sources",
  {
    jobId: text("job_id").primaryKey(),
    computeId: text("compute_id").notNull(),
    widgetsJson: text("widgets_json").notNull().default("[]"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_schema_widget_sources_compute").on(
      table.computeId,
      table.createdAt,
    ),
  ],
);

/**
 * One person's Home arrangement.
 *
 * A placement binds ONE Application Instance to ONE widget the Application
 * declares (`widget_id` is stable within the Application's presentation).
 * Owned by the user: deleting a placement removes Home content only — never
 * the App, never the data. Removing an Instance deletes its placements
 * (application-level cascade in `deleteComputeInstance`); removing a
 * placement never touches the Instance.
 */
export const homeWidgetPlacements = sqliteTable(
  "home_widget_placements",
  {
    id: text("id").primaryKey(),
    userId: text("user_id").notNull(),
    instanceId: text("instance_id").notNull(),
    widgetId: text("widget_id").notNull(),
    size: text("size").notNull().default("small"),
    position: integer("position").notNull().default(0),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_home_widget_placements_unique").on(
      table.userId,
      table.instanceId,
      table.widgetId,
    ),
    index("idx_home_widget_placements_user").on(
      table.userId,
      table.position,
      table.id,
    ),
    index("idx_home_widget_placements_instance").on(table.instanceId),
    check(
      "home_widget_placements_size_ck",
      sql`${table.size} IN ('small', 'medium')`,
    ),
    check("home_widget_placements_position_ck", sql`${table.position} >= 0`),
  ],
);

export const instanceStates = sqliteTable(
  "instance_states",
  {
    instanceId: text("instance_id").primaryKey(),
    /** Assigned atomically by the registry trigger; legacy payload stays here. */
    resourceId: text("resource_id").references(() => dataResources.id, {
      onDelete: "restrict",
    }),
    protocol: text("protocol").notNull().default("ato.materialize.browser@1"),
    /**
     * Monotonic compare-and-set key. Two devices editing DIFFERENT keys must
     * both survive, which is why the write path applies a delta under this
     * revision instead of overwriting with a whole snapshot.
     */
    revision: integer("revision").notNull().default(0),
    generation: integer("generation").notNull().default(0),
    operationId: text("operation_id"),
    /** Server-only prepared-operation commit marker; not a browser sync field. */
    operationCommitId: text("operation_commit_id"),
    operationDigest: text("operation_digest"),
    sourceClientId: text("source_client_id"),
    /** Canonical `BrowserStateV1`: key-sorted, JCS-encoded. */
    stateJson: text("state_json")
      .notNull()
      .default('{"local_storage":[],"version":1}'),
    /**
     * R2 key (ARTIFACT_BUCKET) of the canonical state when it exceeds the D1
     * inline bound; `state_json` is empty while this is set.
     */
    stateBodyKey: text("state_body_key"),
    stateDigest: text("state_digest").notNull().default(""),
    byteSize: integer("byte_size").notNull().default(0),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_instance_states_resource").on(table.resourceId),
    check(
      "instance_states_protocol_ck",
      sql`${table.protocol} IN ('ato.materialize.browser@1')`,
    ),
    check("instance_states_revision_ck", sql`${table.revision} >= 0`),
    check("instance_states_byte_size_ck", sql`${table.byteSize} >= 0`),
  ],
);

export type Compute = typeof computes.$inferSelect;
export type ComputeSchema = typeof computeSchemas.$inferSelect;
export type ComputeInstance = typeof computeInstances.$inferSelect;
export type InstanceState = typeof instanceStates.$inferSelect;

/**
 * Claude Artifact-compatible shared KV state.
 *
 * Separate from `instanceStates`: this namespace is asynchronous,
 * network-backed and scoped by ComputeInstance. It must never appear in the
 * BrowserStateV1/localStorage document.
 *
 * `value` is nullable because a delete leaves a TOMBSTONE. The row survives so
 * `revision` stays monotonic per key: if a delete dropped the row, a recreate
 * would restart at 1 and a stale holder of revision 1 would pass a fence it
 * should fail.
 */
export const instanceSharedStorage = sqliteTable(
  "instance_shared_storage",
  {
    computeInstanceId: text("compute_instance_id").notNull(),
    storageKey: text("storage_key").notNull(),
    /** NULL is a tombstone: the key is absent, its revision line is not. */
    value: text("value"),
    byteSize: integer("byte_size").notNull(),
    /** The compare-and-set fence. Monotonic per key, across deletes. */
    revision: integer("revision").notNull().default(1),
    /** The write that produced this revision, so a retry of it is recognizable. */
    lastWriteId: text("last_write_id"),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    primaryKey({ columns: [table.computeInstanceId, table.storageKey] }),
    index("idx_instance_shared_storage_instance_updated").on(
      table.computeInstanceId,
      table.updatedAt,
    ),
    check("instance_shared_storage_byte_size_ck", sql`${table.byteSize} >= 0`),
    check("instance_shared_storage_revision_ck", sql`${table.revision} >= 1`),
  ],
);

export type InstanceSharedStorage = typeof instanceSharedStorage.$inferSelect;

/* ------------------------------------------------------------------------- *
 * Dynamic Compute instance state — slots, immutable revisions, writer fencing
 *
 * Additive beside `instanceStates`, which keeps serving the Static Browser
 * State lane: that table holds one inline JSON document per instance, which is
 * right for `localStorage` and wrong for a filesystem.
 *
 * What these tables guarantee is not "state can be saved" but that a Run which
 * has already lost the slot CANNOT overwrite the state of the Run that took
 * it.
 * ------------------------------------------------------------------------- */

export const instanceStateSlots = sqliteTable(
  "instance_state_slots",
  {
    id: text("id").primaryKey(),
    /** One Resource per slot, including non-filesystem lanes. */
    resourceId: text("resource_id").references(() => dataResources.id, {
      onDelete: "restrict",
    }),
    computeInstanceId: text("compute_instance_id").notNull(),
    /** Logical name inside the instance, e.g. `app_data`. */
    stateKey: text("state_key").notNull(),
    protocol: text("protocol").notNull().default("ato.state.filesystem@1"),
    /**
     * Lane protocol-of-record when a slot belongs to a non-runner lane.
     * NULL = the checked `protocol` column as before (filesystem). Set for
     * the App Room lane (`ato.state.app-room@1`) — the CHECK on `protocol`
     * could not be extended because SQLite cannot ALTER a CHECK and the
     * table cannot be rebuilt under FK enforcement (see migration 0221).
     */
    laneProtocol: text("lane_protocol"),
    /**
     * NULL until the first successful commit. An instance that has never been
     * written has no revision, which is not the same as having an empty one.
     */
    headRevisionId: text("head_revision_id"),
    /**
     * Monotonic writer generation. NOT a credential — it is published in the
     * launch spec, which is digested onto a Run receipt. Authorization is the
     * authenticated Runner plus the assigned Run; this only lets a stale
     * commit be refused.
     */
    writerEpoch: integer("writer_epoch").notNull().default(0),
    activeWriterRunId: text("active_writer_run_id"),
    /**
     * Set while the slot's last writer could not be confirmed stopped. No
     * writer may take a quarantined slot; only a confirmed stop (Runner
     * recovery) or an audited operator release clears it.
     */
    quarantinedRunId: text("quarantined_run_id"),
    quarantinedFence: integer("quarantined_fence"),
    quarantinedAt: text("quarantined_at"),
    quarantineReason: text("quarantine_reason"),
    /**
     * `revision`: the truth is the State Revision, restored per Run.
     * `runner_volume`: the truth is a Runner-local volume
     * (`instance_state_volumes`), mounted in place; the head revision is at
     * most its seed. Recorded once, never reversed.
     */
    storageMode: text("storage_mode")
      .$type<"revision" | "runner_volume">()
      .notNull()
      .default("revision"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_instance_state_slots_resource").on(table.resourceId),
    uniqueIndex("idx_instance_state_slots_key").on(
      table.computeInstanceId,
      table.stateKey,
    ),
    index("idx_instance_state_slots_writer")
      .on(table.activeWriterRunId)
      .where(sql`${table.activeWriterRunId} IS NOT NULL`),
    check("instance_state_slots_epoch_ck", sql`${table.writerEpoch} >= 0`),
    check(
      "instance_state_slots_protocol_ck",
      sql`${table.protocol} IN ('ato.state.filesystem@1', 'ato.state.app-room@1')`,
    ),
  ],
);

/**
 * On-demand Runner provisions (0316). One row per machine asked of a provider,
 * written before the provider is called. See services/runner_provisions.ts.
 */
export const runnerProvisions = sqliteTable(
  "runner_provisions",
  {
    /** ULID; also the provision key carried in the provider's metadata. */
    id: text("id").primaryKey(),
    /** Immutable (DB trigger): a machine serves one owner for its whole life. */
    ownerUserId: text("owner_user_id").notNull(),
    provider: text("provider").notNull(),
    /** requested | provisioning | waiting_runner | active | idle | terminating
     *  | terminated | failed */
    state: text("state").notNull().default("requested"),
    computeConnectionId: text("compute_connection_id"),
    connectionRevision: integer("connection_revision"),
    connectionPolicyJson: text("connection_policy_json"),
    idempotencyKey: text("idempotency_key").notNull(),
    requirementJson: text("requirement_json").notNull(),
    maxPricePerHourCents: integer("max_price_per_hour_cents").notNull(),
    terminationTokenHash: text("termination_token_hash"),
    requestedRunId: text("requested_run_id"),
    requestedFormationJobId: text("requested_formation_job_id"),
    gpuBudgetReservedCents: integer("gpu_budget_reserved_cents")
      .notNull()
      .default(0),
    gpuBudgetReservedAt: text("gpu_budget_reserved_at"),
    gpuBudgetPolicyJson: text("gpu_budget_policy_json"),
    gpuBudgetSettledCents: integer("gpu_budget_settled_cents"),
    gpuCostEstimatedCents: integer("gpu_cost_estimated_cents"),
    storageCostEstimatedCents: integer("storage_cost_estimated_cents"),
    networkCostReportedCents: integer("network_cost_reported_cents"),
    enrollmentId: text("enrollment_id"),
    providerResourceId: text("provider_resource_id"),
    providerCreatedAt: text("provider_created_at"),
    providerRegion: text("provider_region"),
    resolvedSku: text("resolved_sku"),
    resolvedPricePerHourCents: integer("resolved_price_per_hour_cents"),
    providerMemoryMib: integer("provider_memory_mib"),
    runnerId: text("runner_id"),
    runnerRegisteredAt: text("runner_registered_at"),
    idleSince: text("idle_since"),
    hardTtlAt: text("hard_ttl_at"),
    lifetimeStartedAt: text("lifetime_started_at"),
    drainRequestedAt: text("drain_requested_at"),
    saveDeadlineAt: text("save_deadline_at"),
    drainLeaseIdsJson: text("drain_lease_ids_json"),
    saveGraceExpiredAt: text("save_grace_expired_at"),
    reuseGeneration: integer("reuse_generation").notNull().default(0),
    /** When a create last ended without an answer; null once resolved. */
    lastCreateAttemptAt: text("last_create_attempt_at"),
    createListingsSinceAttempt: integer("create_listings_since_attempt")
      .notNull()
      .default(0),
    terminateRequestedAt: text("terminate_requested_at"),
    terminationReason: text("termination_reason"),
    terminatedAt: text("terminated_at"),
    lastReconciledAt: text("last_reconciled_at"),
    lastError: text("last_error"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("runner_provisions_owner_idempotency").on(
      table.ownerUserId,
      table.idempotencyKey,
    ),
    uniqueIndex("runner_provisions_live_run").on(table.requestedRunId).where(sql`${table.requestedRunId} IS NOT NULL AND ${table.state} IN ('requested','provisioning','waiting_runner','active','idle','terminating')`),
    index("runner_provisions_state").on(table.state),
  ],
);

/** What a Runner measured about its host (0316). */
export const runnerHostResources = sqliteTable("runner_host_resources", {
  runnerId: text("runner_id").primaryKey(),
  resourcesJson: text("resources_json").notNull(),
  reportedAt: text("reported_at")
    .notNull()
    .default(sql`(datetime('now'))`),
});

/** Immutable, content-addressed model weights (0319). */
export const modelObjects = sqliteTable("model_objects", {
  digest: text("digest").primaryKey(),
  byteSize: integer("byte_size").notNull(),
  storageKey: text("storage_key").notNull(),
  status: text("status").notNull(),
  uploadId: text("upload_id"),
  digestVerification: text("digest_verification").notNull(),
  publishedBy: text("published_by").notNull(),
  createdAt: text("created_at")
    .notNull()
    .default(sql`(datetime('now'))`),
  availableAt: text("available_at"),
});

/** Canonical Model Set manifests (0319). */
export const modelSets = sqliteTable("model_sets", {
  digest: text("digest").primaryKey(),
  manifestJson: text("manifest_json").notNull(),
  objectCount: integer("object_count").notNull(),
  totalBytes: integer("total_bytes").notNull(),
  label: text("label").notNull(),
  sourceJson: text("source_json").notNull().default("{}"),
  publishedBy: text("published_by").notNull(),
  createdAt: text("created_at")
    .notNull()
    .default(sql`(datetime('now'))`),
});

/** Objects listed by a Model Set (0319). */
export const modelSetObjects = sqliteTable(
  "model_set_objects",
  {
    modelSetDigest: text("model_set_digest").notNull(),
    path: text("path").notNull(),
    objectDigest: text("object_digest").notNull(),
    byteSize: integer("byte_size").notNull(),
  },
  (table) => [primaryKey({ columns: [table.modelSetDigest, table.path] })],
);

/** Run-scoped Data Grants (0320). Not a credential; see data_grants service. */
export const dataGrants = sqliteTable("data_grants", {
  id: text("id").primaryKey(),
  leaseId: text("lease_id").notNull(),
  runId: text("run_id").notNull(),
  instanceId: text("instance_id").notNull(),
  ownerUserId: text("owner_user_id").notNull(),
  runnerId: text("runner_id").notNull(),
  provisionId: text("provision_id"),
  reuseGeneration: integer("reuse_generation"),
  permissionsJson: text("permissions_json").notNull(),
  expiresAt: text("expires_at").notNull(),
  status: text("status").notNull().default("active"),
  revokeReason: text("revoke_reason"),
  deliveryReportJson: text("delivery_report_json"),
  createdAt: text("created_at")
    .notNull()
    .default(sql`(datetime('now'))`),
  revokedAt: text("revoked_at"),
});

/** Control-plane flags per environment (0280). No row is OFF. */
export const platformFlags = sqliteTable("platform_flags", {
  flag: text("flag").primaryKey(),
  enabled: integer("enabled").notNull(),
  reason: text("reason").notNull(),
  updatedBy: text("updated_by").notNull(),
  updatedAt: text("updated_at")
    .notNull()
    .default(sql`(datetime('now'))`),
});

/**
 * Where a runner-volume-backed slot's live state resides. One per slot.
 * Writer fencing and quarantine stay on the slot.
 */
export const instanceStateVolumes = sqliteTable(
  "instance_state_volumes",
  {
    volumeRef: text("volume_ref").primaryKey(),
    stateSlotId: text("state_slot_id").notNull().unique(),
    runnerId: text("runner_id").notNull(),
    status: text("status")
      .$type<"provisioning" | "ready" | "missing">()
      .notNull(),
    seedRevisionId: text("seed_revision_id"),
    capacityBytes: integer("capacity_bytes").notNull(),
    usageBytes: integer("usage_bytes"),
    usageMeasuredAt: text("usage_measured_at"),
    provisionedAt: text("provisioned_at"),
    missingAt: text("missing_at"),
    missingReason: text("missing_reason"),
    /** The latest checkpoint of this volume, and the writer generation it
     *  was taken under. */
    checkpointRevisionId: text("checkpoint_revision_id"),
    checkpointWriterEpoch: integer("checkpoint_writer_epoch"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_instance_state_volumes_runner").on(table.runnerId),
    check(
      "instance_state_volumes_status_ck",
      sql`${table.status} IN ('provisioning', 'ready', 'missing')`,
    ),
  ],
);

/** Checkpoint / restore / delete of a Runner-local volume (0281). */
export const instanceStateVolumeOperations = sqliteTable(
  "instance_state_volume_operations",
  {
    id: text("id").primaryKey(),
    computeInstanceId: text("compute_instance_id").notNull(),
    stateSlotId: text("state_slot_id").notNull(),
    volumeRef: text("volume_ref").notNull(),
    runnerId: text("runner_id").notNull(),
    kind: text("kind").$type<"checkpoint" | "restore" | "delete">().notNull(),
    status: text("status")
      .$type<
        "waiting_for_stop" | "running" | "succeeded" | "failed" | "interrupted"
      >()
      .notNull(),
    writerRunId: text("writer_run_id").notNull().unique(),
    writerFence: integer("writer_fence"),
    leaseId: text("lease_id"),
    targetRevisionId: text("target_revision_id"),
    resultRevisionId: text("result_revision_id"),
    error: text("error"),
    requestedBy: text("requested_by").notNull(),
    /** Restore-scoped external-effect fence. Runtime policy is deliberately
     *  unchanged; launch admission checks this independent constraint. */
    recoveryHoldGeneration: integer("recovery_hold_generation"),
    recoveryHoldStatus: text("recovery_hold_status").$type<
      "active" | "released"
    >(),
    recoveryHoldReleasedAt: text("recovery_hold_released_at"),
    recoveryHoldReleasedBy: text("recovery_hold_released_by"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    finishedAt: text("finished_at"),
  },
  (table) => [
    uniqueIndex("idx_instance_restore_hold_generation")
      .on(table.computeInstanceId, table.recoveryHoldGeneration)
      .where(sql`${table.recoveryHoldGeneration} IS NOT NULL`),
    uniqueIndex("idx_instance_restore_hold_active")
      .on(table.computeInstanceId)
      .where(sql`${table.recoveryHoldStatus} = 'active'`),
  ],
);

export const instanceStateRevisions = sqliteTable(
  "instance_state_revisions",
  {
    id: text("id").primaryKey(),
    stateSlotId: text("state_slot_id").notNull(),
    /** The head this commit was computed FROM — half of the CAS key. */
    parentRevisionId: text("parent_revision_id"),
    /** Content-addressed reference into the artifact store, never a path. */
    artifactRef: text("artifact_ref").notNull(),
    contentDigest: text("content_digest").notNull(),
    byteSize: integer("byte_size").notNull(),
    /** Which schema wrote it, so a restore can tell whether the state was
     *  produced by the code it is about to be handed to. */
    computeSchemaId: text("compute_schema_id").notNull(),
    committedByRunId: text("committed_by_run_id").notNull(),
    /** Deduplicates a retried commit, enforced by a unique index rather than
     *  by application timing. */
    commitRequestId: text("commit_request_id").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_instance_state_revisions_slot").on(
      table.stateSlotId,
      table.createdAt,
    ),
    uniqueIndex("idx_instance_state_revisions_request").on(
      table.stateSlotId,
      table.commitRequestId,
    ),
    check("instance_state_revisions_size_ck", sql`${table.byteSize} >= 0`),
  ],
);

/**
 * Which ComputeInstance a Run belongs to.
 *
 * The one authorization question a lease-scoped state request has to answer:
 * a Runner presents a lease token — whose state may it touch? Recorded by the
 * control plane at dispatch time, so the answer never comes from the spec the
 * Runner itself is holding.
 */
/**
 * The permanent half of an instance's address.
 *
 * A URL means an App, not a process. One row per (instance, export), created
 * once and never rewritten when a Run comes or goes — which is the whole
 * point: the person keeping the link never learns that Runs exist.
 */
export const instanceEndpoints = sqliteTable(
  "instance_endpoints",
  {
    id: text("id").primaryKey(),
    computeInstanceId: text("compute_instance_id").notNull(),
    /** The export this endpoint publishes, e.g. `http`. */
    exportName: text("export_name").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_instance_endpoints_instance_export").on(
      table.computeInstanceId,
      table.exportName,
    ),
    index("idx_instance_endpoints_instance").on(table.computeInstanceId),
  ],
);

/**
 * One schema update of one instance.
 *
 * The alternative — `UPDATE compute_instances SET current_schema_id = ...` —
 * has no answer for the Run still writing state under the old schema, no
 * record of what the state looked like before, and no way back. It works until
 * the first update that fails halfway, and then the App is on a new schema
 * with a state captured mid-write.
 */
export const instanceSchemaUpdates = sqliteTable(
  "instance_schema_updates",
  {
    id: text("id").primaryKey(),
    computeInstanceId: text("compute_instance_id").notNull(),
    /** What makes the advance a compare-and-set, and what a rollback returns to. */
    fromSchemaId: text("from_schema_id").notNull(),
    toSchemaId: text("to_schema_id").notNull(),
    /**
     * The state as it stood when the old Run was sealed, before anything on
     * the new schema could touch it — the "same logical InstanceState" the
     * invariant is about, named rather than assumed.
     */
    checkpointStateKey: text("checkpoint_state_key"),
    checkpointRevisionId: text("checkpoint_revision_id"),
    checkpointWriterEpoch: integer("checkpoint_writer_epoch"),
    /** in_flight | succeeded | failed | rolled_back */
    status: text("status").notNull().default("in_flight"),
    failureCode: text("failure_code"),
    startedAt: text("started_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    deadlineAt: text("deadline_at").notNull(),
  },
  (table) => [
    index("idx_instance_schema_updates_instance_started").on(
      table.computeInstanceId,
      table.startedAt,
    ),
    // Mirrors drizzle/0205 partial UNIQUE: one in_flight update per instance.
    // Without the WHERE clause a regenerate would silently drop single-flight.
    uniqueIndex("idx_instance_schema_updates_single_flight")
      .on(table.computeInstanceId)
      .where(sql`${table.status} = 'in_flight'`),
    check(
      "instance_schema_updates_status_ck",
      sql`${table.status} IN ('in_flight', 'succeeded', 'failed', 'rolled_back')`,
    ),
  ],
);

/**
 * One logical wake of one endpoint.
 *
 * The coalescing point for concurrent requests to a sleeping App. Ten requests
 * cannot each "check for a Run, then start one" — all ten read the same empty
 * answer before any writes. So the wake is a row, and the partial UNIQUE index
 * over `status = 'in_flight'` lets exactly one INSERT win; the losers read the
 * winner and wait on the ROUTE, which is what actually decides reachability.
 */
export const wakeOperations = sqliteTable(
  "wake_operations",
  {
    id: text("id").primaryKey(),
    instanceEndpointId: text("instance_endpoint_id").notNull(),
    runId: text("run_id"),
    runtimeRouteId: text("runtime_route_id"),
    generation: integer("generation"),
    /** in_flight | succeeded | failed | timed_out */
    status: text("status").notNull().default("in_flight"),
    /** A code, never a raw upstream error: those carry host paths. */
    failureCode: text("failure_code"),
    startedAt: text("started_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    /**
     * Past this, the wake is reaped so the App can be woken again. Without it
     * a Runner that died mid-wake would hold the endpoint's only wake slot
     * forever and the App would be permanently unstartable — the failure an
     * in-flight marker exists to prevent, inverted.
     */
    deadlineAt: text("deadline_at").notNull(),
  },
  (table) => [
    index("idx_wake_operations_endpoint_started").on(
      table.instanceEndpointId,
      table.startedAt,
    ),
    check(
      "wake_operations_status_ck",
      sql`${table.status} IN ('in_flight', 'succeeded', 'failed', 'timed_out')`,
    ),
  ],
);

/**
 * The ephemeral half: where an endpoint currently points.
 *
 * Deliberately NOT `compute_instances.active_run_id`. A single authoritative
 * pointer has to be written by whoever wins a race and cleared by whoever
 * notices a death, and every one of those writers is a Runner that may itself
 * be gone. `generation` answers the same question without anyone holding a
 * pen: the current route is the highest generation that reached `ready`, and a
 * late writer from an older generation loses by construction rather than by
 * being slow.
 */
export const runtimeRoutes = sqliteTable(
  "runtime_routes",
  {
    id: text("id").primaryKey(),
    instanceEndpointId: text("instance_endpoint_id").notNull(),
    runId: text("run_id").notNull(),
    runnerId: text("runner_id"),
    leaseId: text("lease_id"),
    /** Where the Runner is listening. NEVER returned to a client. */
    localEndpoint: text("local_endpoint").notNull(),
    /** Monotonic per endpoint. Allocated on install, never reused. */
    generation: integer("generation").notNull(),
    /** pending | ready | draining | detached */
    status: text("status").notNull().default("pending"),
    /**
     * When this route last carried a request.
     *
     * On the ROUTE, not on the instance (permanent, and must not carry a field
     * that only means something while a process is up) and not on the Run
     * (asking the condemned to time its own execution). Written throttled and
     * without blocking the response.
     */
    lastRequestAt: text("last_request_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_runtime_routes_endpoint_generation").on(
      table.instanceEndpointId,
      table.generation,
    ),
    uniqueIndex("idx_runtime_routes_run_endpoint").on(
      table.runId,
      table.instanceEndpointId,
    ),
    index("idx_runtime_routes_endpoint_status_generation").on(
      table.instanceEndpointId,
      table.status,
      table.generation,
    ),
    index("idx_runtime_routes_run").on(table.runId),
    index("idx_runtime_routes_runner").on(table.runnerId, table.status),
    index("idx_runtime_routes_status_last_request").on(
      table.status,
      table.lastRequestAt,
    ),
    check(
      "runtime_routes_status_ck",
      sql`${table.status} IN ('pending', 'ready', 'draining', 'detached')`,
    ),
    check("runtime_routes_generation_ck", sql`${table.generation} > 0`),
  ],
);

export const computeInstanceRuns = sqliteTable(
  "compute_instance_runs",
  {
    runId: text("run_id").primaryKey(),
    computeInstanceId: text("compute_instance_id").notNull(),
    /** The schema this Run launched from. */
    computeSchemaId: text("compute_schema_id").notNull(),
    /** Null until a Runner claims the Run. */
    leaseId: text("lease_id"),
    /** Canonical digest of the dispatched spec — identity, not content. */
    launchSpecDigest: text("launch_spec_digest").notNull(),
    /** The workspace artifact this Run may fetch, as a content address. The
     *  workspace endpoint authorizes by comparing against it. */
    workspaceRef: text("workspace_ref"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_compute_instance_runs_instance").on(
      table.computeInstanceId,
      table.createdAt,
    ),
    uniqueIndex("idx_compute_instance_runs_lease").on(table.leaseId),
  ],
);

/** A frozen verification assignment and its single Run-bound Rust report. */
export const computeRunContractVerifications = sqliteTable(
  "compute_run_contract_verifications",
  {
    runId: text("run_id").primaryKey().notNull().references(() => computeInstanceRuns.runId),
    leaseId: text("lease_id").notNull().unique().references(() => runnerLeases.id),
    computeInstanceId: text("compute_instance_id").notNull(),
    computeSchemaId: text("compute_schema_id").notNull(),
    formationResultId: text("formation_result_id").notNull().references(() => formationResults.id),
    runnerId: text("runner_id").notNull().references(() => runnerDevices.id),
    materializationRef: text("materialization_ref").notNull(),
    sourceClosureRef: text("source_closure_ref").notNull(),
    contractRef: text("contract_ref").notNull(),
    derivationRef: text("derivation_ref").notNull(),
    frozenInputJson: text("frozen_input_json").notNull(),
    status: text("status", { enum: ["pending", "verified", "unverified", "unknown"] }).notNull().default("pending"),
    receiptJson: text("receipt_json"),
    receiptDigest: text("receipt_digest"),
    unknownReason: text("unknown_reason"),
    createdAt: text("created_at").notNull(),
    completedAt: text("completed_at"),
  },
  (table) => [
    index("idx_run_contract_verifications_instance").on(table.computeInstanceId, table.createdAt),
  ],
);

/**
 * What a Run may redeem, decided by the control plane at dispatch.
 *
 * The Runner's state endpoints only ever read a row that already exists — same
 * slot, same fence, same starting revision. Without this, a Runner naming a
 * new `state_key` would have one created for it, which is the caller choosing
 * its own authorization scope.
 */
export const computeInstanceRunStates = sqliteTable(
  "compute_instance_run_states",
  {
    runId: text("run_id").notNull(),
    stateKey: text("state_key").notNull(),
    stateSlotId: text("state_slot_id").notNull(),
    /** Handed out at dispatch; presented back, never re-derived. */
    writerFence: integer("writer_fence").notNull(),
    /** Null for a slot that has never been written. For a volume grant,
     *  the one-time seed while the volume is provisioning, else null. */
    startRevisionId: text("start_revision_id"),
    /** The Runner-local volume this grant writes. Null for a revision grant. */
    volumeRef: text("volume_ref"),
    status: text("status").notNull().default("granted"),
    /** Set when the control plane took the slot back because the Runner never
     *  gave it up — a crash, or a lease that expired. Distinguishable from a
     *  normal release, because the two have very different stories. */
    reclaimedAt: text("reclaimed_at"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    primaryKey({ columns: [table.runId, table.stateKey] }),
    index("idx_compute_instance_run_states_slot").on(
      table.stateSlotId,
      table.status,
    ),
    check(
      "compute_instance_run_states_fence_ck",
      sql`${table.writerFence} >= 0`,
    ),
    check(
      "compute_instance_run_states_status_ck",
      sql`${table.status} IN ('granted', 'committed', 'released', 'aborted')`,
    ),
  ],
);

export type InstanceStateSlot = typeof instanceStateSlots.$inferSelect;
export type InstanceStateRevision = typeof instanceStateRevisions.$inferSelect;
/**
 * One Formation request, stable across retries.
 */
export const formationJobs = sqliteTable(
  "formation_jobs",
  {
    id: text("id").primaryKey(),
    /** Same key, same job — deduplicates a resubmission before work starts.
     *  Different from `formationKey`, which coalesces distinct requests that
     *  describe the same build. */
    requestIdempotencyKey: text("request_idempotency_key").notNull(),
    requestedByUserId: text("requested_by_user_id").notNull(),
    /** The canonical FormationJobV1, verbatim, so a result can be re-checked
     *  against what was asked rather than what we remember asking. */
    jobJson: text("job_json").notNull(),
    jobDigest: text("job_digest").notNull(),
    formationKey: text("formation_key"),
    /** The generation allowed to publish. Less is refused. */
    currentAttemptFence: integer("current_attempt_fence").notNull().default(0),
    /**
     * What the result attaches to.
     *
     * Recorded on the JOB because a worker that polls a queue is handed a job,
     * not a command line. Nullable: jobs submitted before this column existed
     * did not record it, and inventing a value for them would be fabricated
     * provenance.
     */
    computeId: text("compute_id"),
    capsuleRevisionId: text("capsule_revision_id"),
    status: text("status").notNull().default("queued"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_formation_jobs_idempotency").on(
      table.requestedByUserId,
      table.requestIdempotencyKey,
    ),
    index("idx_formation_jobs_key").on(table.formationKey, table.status),
  ],
);

/** One execution of a job. */
export const formationAttempts = sqliteTable(
  "formation_attempts",
  {
    id: text("id").primaryKey(),
    jobId: text("job_id").notNull(),
    attemptFence: integer("attempt_fence").notNull(),
    workerId: text("worker_id"),
    status: text("status").notNull().default("running"),
    /**
     * The runner device whose token claimed this attempt, or NULL when a
     * signed-in account claimed it directly.
     *
     * Distinct from `workerId`, which is a display string the worker chooses.
     * Authorization is decided on this one, because the caller does not write
     * it.
     */
    claimedByRunnerId: text("claimed_by_runner_id"),
    /** Physical source-only transfer state and immutable accepted output. No URLs or secrets. */
    outputJson: text("output_json"),
    /** Typed and stable; a client may branch on it. */
    errorCode: text("error_code"),
    /** Bounded and redacted before it gets here. */
    errorMessage: text("error_message"),
    /** Which stage refused it, so "wrong manifest grammar" is distinguishable
     *  from "the build script exited 1" without parsing prose. */
    errorStage: text("error_stage"),
    startedAt: text("started_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    finishedAt: text("finished_at"),
  },
  (table) => [
    uniqueIndex("idx_formation_attempts_fence").on(
      table.jobId,
      table.attemptFence,
    ),
  ],
);

/**
 * An accepted result. Immutable, at most one per job.
 *
 * A stale attempt's bytes may exist in object storage — an upload that finished
 * is an upload that finished — but nothing here points at them.
 */
export const formationPortableCandidates = sqliteTable("formation_portable_candidates", {
  attemptId: text("attempt_id").primaryKey().notNull(),
  jobId: text("job_id").notNull(),
  bundleId: text("bundle_id").notNull(),
  derivationRef: text("derivation_ref").notNull(),
  createdAt: text("created_at").notNull().default(sql`(datetime('now'))`),
}, (table) => [index("formation_portable_candidates_job").on(table.jobId)]);

export const formationResults = sqliteTable(
  "formation_results",
  {
    id: text("id").primaryKey(),
    jobId: text("job_id").notNull(),
    attemptId: text("attempt_id").notNull(),
    attemptFence: integer("attempt_fence").notNull(),
    resultJson: text("result_json").notNull(),
    resultDigest: text("result_digest").notNull(),
    formationKey: text("formation_key").notNull(),
    sourceClosureRef: text("source_closure_ref").notNull(),
    computeSchemaRef: text("compute_schema_ref").notNull(),
    /**
     * The ComputeSchema this result actually minted.
     *
     * Nullable only for rows that predate it. The alternative — "the newest
     * schema on the Compute" — is correct until a Compute has two, which is
     * every Compute from its first update onwards.
     */
    computeSchemaId: text("compute_schema_id"),
    /**
     * The recorded route back to the source this build consumed.
     *
     * Logical FK → `source_revisions.id`. Nullable because it can only be
     * written when the result carried `source_evidence`: a closure ref cannot
     * be inverted to a tree digest, so a result without evidence has no
     * recoverable source and must say so rather than have one guessed for it.
     */
    sourceRevisionId: text("source_revision_id"),
    /**
     * Logical FK → `source_materializations.id`. Separately nullable from the
     * revision: identity can be recorded when the bytes are not (or not yet)
     * confirmed present in the store, and those are different facts with
     * different lifetimes.
     */
    sourceMaterializationId: text("source_materialization_id"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_formation_results_job").on(table.jobId),
    index("idx_formation_results_key").on(table.formationKey, table.createdAt),
    index("idx_formation_results_source_revision").on(table.sourceRevisionId),
    index("idx_discover_attribution_result_schema").on(table.computeSchemaId),
  ],
);

/** Owner-scoped, revocable authorization for one immutable private source job. */
export const privateProcessAdmissions = sqliteTable("private_process_admissions", {
  jobId: text("job_id").primaryKey(),
  ownerUserId: text("owner_user_id").notNull(),
  computeId: text("compute_id").notNull(),
  sourceArchiveJobId: text("source_archive_job_id").notNull(),
  archiveDigest: text("archive_digest").notNull(),
  revokedAt: text("revoked_at"),
  createdAt: text("created_at").notNull(),
});

/**
 * One observed execution image, read out of an already-validated verification
 * receipt (PR5).
 *
 * This is a read model, not an authority: K is evaluated in Rust and the receipt
 * is validated by the existing acceptance / ack paths. Nothing here re-evaluates
 * observations, and nothing here scans an image. The row stores the receipt
 * verbatim plus the image identities it names so that "which verified execution
 * used this digest?" is one indexed query instead of JSON archaeology.
 *
 * Zero rows are written when the receipt names no execution image — which is
 * every Formation result on current main (its realizer reports no image and
 * `oci_image` is refused at job validation). Hosted `.capsule` Runs populate it
 * today via the runtime-verification ack.
 */
export const runtimeImageIndex = sqliteTable(
  "runtime_image_index",
  {
    id: text("id").primaryKey(),
    /** Normalized `sha256:<64 lowercase hex>` (the repository part is stripped). */
    imageDigest: text("image_digest").notNull(),
    /** The observed `repo@sha256:...` reference; null when only a digest was seen. */
    imageReference: text("image_reference"),
    /** `oci_service_group` service name; `''` for a single-image realization. */
    serviceName: text("service_name").notNull().default(""),
    derivationRef: text("derivation_ref").notNull(),
    contractRef: text("contract_ref").notNull(),
    /** `oci` | `oci_service_group` (as the receipt reported it). */
    realization: text("realization").notNull(),
    platform: text("platform"),
    /** The stored receipt value. Never a TypeScript re-evaluation of K. */
    fullySatisfied: integer("fully_satisfied", { mode: "boolean" }).notNull(),
    receiptSchema: text("receipt_schema").notNull(),
    /** Digests of the canonical receipt bytes (`sha256:...`). */
    receiptDigest: text("receipt_digest").notNull(),
    /** The already-validated canonical receipt, verbatim. */
    receiptJson: text("receipt_json").notNull(),
    originKind: text("origin_kind", {
      enum: ["formation_acceptance", "hosted_run_verification"],
    }).notNull(),
    /** `formation_results.id` | `portable_application_imports.id`. */
    originId: text("origin_id").notNull(),
    attemptId: text("attempt_id").notNull(),
    jobId: text("job_id"),
    runId: text("run_id"),
    leaseId: text("lease_id"),
    computeId: text("compute_id"),
    computeSchemaId: text("compute_schema_id"),
    capsuleRevisionId: text("capsule_revision_id"),
    /** Three-state evidence. This PR always writes unknown / not_run / unknown. */
    sbomStatus: text("sbom_status", {
      enum: ["unknown", "not_run", "present"],
    })
      .notNull()
      .default("unknown"),
    scanStatus: text("scan_status", {
      enum: ["unknown", "not_run", "present"],
    })
      .notNull()
      .default("not_run"),
    provenanceStatus: text("provenance_status", {
      enum: ["unknown", "not_run", "present"],
    })
      .notNull()
      .default("unknown"),
    observedAt: text("observed_at").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("ux_runtime_image_index_identity").on(
      table.imageDigest,
      table.serviceName,
      table.derivationRef,
      table.originKind,
      table.originId,
      table.attemptId,
    ),
    index("idx_runtime_image_index_digest").on(
      table.imageDigest,
      table.observedAt,
    ),
    index("idx_runtime_image_index_contract").on(
      table.contractRef,
      table.imageDigest,
    ),
    index("idx_runtime_image_index_derivation").on(
      table.derivationRef,
      table.observedAt,
    ),
  ],
);

/**
 * One operator-requested re-formation of an existing ComputeSchema from the
 * SAME source, plus the old/new Derivation/Contract ref comparison (PR6).
 *
 * This is orchestration evidence, not a K evaluation. ato-api never sees a
 * Contract body — only refs — so `kEqual` is exactly `old.contract_ref ===
 * new.contract_ref`, and it is never inferred from "the runtime only changed".
 * A row only becomes `accepted` when the refs are equal AND the worker's
 * already-validated receipt says `fully_satisfied`.
 *
 * `sourceUnavailable` is a recorded refusal (expired upload, unapproved
 * archive, missing object): no Formation job is created and the author must
 * re-submit. The guards that produced it are NOT bypassed by this table.
 */
export const derivationReformations = sqliteTable(
  "derivation_reformations",
  {
    id: text("id").primaryKey(),
    status: text("status", {
      enum: [
        "pending",
        "accepted",
        "contract_changed",
        "source_changed_same_k",
        "failed",
        "source_unavailable",
      ],
    })
      .notNull()
      .default("pending"),
    computeId: text("compute_id").notNull(),
    fromSchemaId: text("from_schema_id").notNull(),
    /** Operator-supplied replay key; unique per `from_schema_id`. */
    idempotencyKey: text("idempotency_key").notNull(),
    oldFormationResultId: text("old_formation_result_id"),
    oldResultDigest: text("old_result_digest"),
    oldContractRef: text("old_contract_ref"),
    oldDerivationRef: text("old_derivation_ref"),
    /**
     * The captured source closure the old result actually consumed.
     *
     * A weak authored contract can have the same K for different source bytes
     * (presets capture the closure, authored contracts need not), so this is
     * compared separately from `kEqual`.
     */
    oldSourceClosureRef: text("old_source_closure_ref"),
    /** The old Formation job's digest (its canonical input identity). */
    oldJobDigest: text("old_job_digest"),
    /**
     * `sha256(canonicalJson({authoring, target, requested_outputs, policy}))`
     * of the old job. Distinguishes "authoring input changed" from a change in
     * the K recipe itself.
     */
    oldAuthoringFingerprint: text("old_authoring_fingerprint"),
    /** The old result's `runtime_requirements` array, verbatim JSON. */
    oldRuntimeJson: text("old_runtime_json"),
    newJobId: text("new_job_id"),
    newSchemaId: text("new_schema_id"),
    newFormationResultId: text("new_formation_result_id"),
    newResultDigest: text("new_result_digest"),
    newContractRef: text("new_contract_ref"),
    newDerivationRef: text("new_derivation_ref"),
    newSourceClosureRef: text("new_source_closure_ref"),
    newJobDigest: text("new_job_digest"),
    newAuthoringFingerprint: text("new_authoring_fingerprint"),
    newRuntimeJson: text("new_runtime_json"),
    /**
     * `compareResults()` output plus a bounded summary: which differences were
     * expected for a runtime-catalog re-formation, which were unexplained, and
     * whether D / source closure / authoring actually changed.
     */
    differenceClassificationJson: text("difference_classification_json"),
    /** `old.contract_ref === new.contract_ref`; null until a result lands. */
    kEqual: integer("k_equal", { mode: "boolean" }),
    fullySatisfied: integer("fully_satisfied", { mode: "boolean" }),
    receiptDigest: text("receipt_digest"),
    /** Optional ledger content address. The ledger itself is not copied here. */
    ledgerRef: text("ledger_ref"),
    /** Operator note from the request (audit context, not a verdict). */
    note: text("note"),
    /** Human-readable reason for a non-accepted status. */
    detail: text("detail"),
    requestedBy: text("requested_by").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("ux_derivation_reformations_replay").on(
      table.fromSchemaId,
      table.idempotencyKey,
    ),
    index("idx_derivation_reformations_job").on(table.newJobId),
    index("idx_derivation_reformations_compute").on(
      table.computeId,
      table.createdAt,
    ),
  ],
);


/**
 * The process facts a Dynamic ComputeSchema needs.
 *
 * Registered from a FormationResult and never re-derived: ato-api inferring an
 * argv or a port from the same source would be a second detector, and two
 * detectors are two answers.
 */
export const computeSchemaProcessRealizations = sqliteTable(
  "compute_schema_process_realizations",
  {
    computeSchemaId: text("compute_schema_id").primaryKey(),
    workspaceMaterializationRef: text(
      "workspace_materialization_ref",
    ).notNull(),
    /** A workspace holds an installed dependency tree, which is
     *  target-specific. */
    targetTriple: text("target_triple").notNull(),
    /** Built at, and restored to. One string, because a venv records absolute
     *  paths. */
    workspaceGuestRoot: text("workspace_guest_root").notNull(),
    argvJson: text("argv_json").notNull(),
    cwdRelative: text("cwd_relative").notNull().default(""),
    publicEnvJson: text("public_env_json").notNull().default("{}"),
    runtimeRequirementsJson: text("runtime_requirements_json")
      .notNull()
      .default("[]"),
    exportedPortsJson: text("exported_ports_json").notNull().default("[]"),
    readinessJson: text("readiness_json").notNull().default("[]"),
    stateSlotsJson: text("state_slots_json").notNull().default("[]"),
    bindingRequirementsJson: text("binding_requirements_json")
      .notNull()
      .default("[]"),
    formationResultId: text("formation_result_id"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_compute_schema_process_result").on(table.formationResultId),
  ],
);

/** Which realization a schema describes. */
export const computeSchemaKinds = sqliteTable("compute_schema_kinds", {
  computeSchemaId: text("compute_schema_id").primaryKey(),
  kind: text("kind").notNull(),
});

export type FormationJobRow = typeof formationJobs.$inferSelect;
export type FormationAttemptRow = typeof formationAttempts.$inferSelect;
export type FormationResultRow = typeof formationResults.$inferSelect;
export type ComputeSchemaProcessRealization =
  typeof computeSchemaProcessRealizations.$inferSelect;

export type ComputeInstanceRun = typeof computeInstanceRuns.$inferSelect;
export type ComputeInstanceRunState =
  typeof computeInstanceRunStates.$inferSelect;

export const computeSourceRequests = sqliteTable("compute_source_requests", {
  id: text("id").primaryKey(),
  userId: text("user_id").notNull(),
  fingerprint: text("fingerprint").notNull(),
  computeId: text("compute_id").notNull(),
  jobId: text("job_id").notNull(),
  uploadId: text("upload_id").notNull(),
  status: text("status").notNull(),
  error: text("error"),
  title: text("title").notNull(),
  iconKey: text("icon_key"),
  iconType: text("icon_type"),
  iconDigest: text("icon_digest"),
  isNew: integer("is_new", { mode: "boolean" }).notNull(),
  expiresAt: text("expires_at").notNull(),
  collectedAt: text("collected_at"),
}, table => [
  index("idx_discover_attribution_request_compute").on(table.computeId,table.isNew),
  index("idx_discover_attribution_request_job").on(table.jobId,table.computeId,table.isNew),
]);
export const computeDisplayDefaults = sqliteTable("compute_display_defaults", {
  computeId: text("compute_id").primaryKey(),
  title: text("title"),
  hasIcon: integer("has_icon", { mode: "boolean" }).notNull().default(false),
  iconKey: text("icon_key"),
  iconType: text("icon_type"),
  iconDigest: text("icon_digest"),
});

/** Durable creation receipts, committed atomically with Instance + empty state. */
export const instanceCreationRequests = sqliteTable(
  "instance_creation_requests",
  {
    id: text("id").primaryKey(),
    fingerprint: text("fingerprint").notNull(),
    responseJson: text("response_json").notNull(),
  },
);

/** Anonymous account tombstone and durable private-image cleanup outbox. */
export const accountDeletions = sqliteTable("account_deletions", {
  userId: text("user_id").primaryKey(),
  requestedAt: text("requested_at").notNull(),
  completedAt: text("completed_at"),
  imageKeysJson: text("image_keys_json").notNull(),
});

// ─────────────────────────────────────────────
// Runtime Network Phase 1 (drizzle/0288)
//
// Identity stays in runner_devices. What a Runtime can run is advertised per
// execution environment; how it is doing now is separate and mutable. A
// verified route is the record that a K was satisfied — never K's identity.
// ─────────────────────────────────────────────
export const runtimeCapabilityProfiles = sqliteTable(
  "runtime_capability_profiles",
  {
    factsRef: text("facts_ref").primaryKey(),
    factsJson: text("facts_json").notNull(),
    firstSeenAt: text("first_seen_at").notNull(),
  },
);

export const runtimeEnvironments = sqliteTable(
  "runtime_environments",
  {
    runtimeId: text("runtime_id").notNull(),
    environmentId: text("environment_id").notNull(),
    currentFactsRef: text("current_facts_ref").notNull(),
    agentVersion: text("agent_version").notNull(),
    advertisedAt: text("advertised_at").notNull(),
  },
  (table) => [primaryKey({ columns: [table.runtimeId, table.environmentId] })],
);

export const runtimeAvailability = sqliteTable("runtime_availability", {
  runtimeId: text("runtime_id").primaryKey(),
  observedAt: text("observed_at").notNull(),
  capacity: integer("capacity").notNull(),
  currentSlots: integer("current_slots").notNull(),
  health: text("health").notNull(),
});

export const satisfyRequests = sqliteTable(
  "satisfy_requests",
  {
    id: text("id").primaryKey(),
    requestedByUserId: text("requested_by_user_id").notNull(),
    /** The opaque Formation search this request belongs to. */
    searchId: text("search_id").notNull(),
    contractRef: text("contract_ref").notNull(),
    baseContractRef: text("base_contract_ref").notNull(),
    requestJson: text("request_json").notNull(),
    sourceObjectKey: text("source_object_key").notNull(),
    archiveDigest: text("archive_digest").notNull(),
    status: text("status").notNull().default("running"),
    /** Who stopped the search, when and why (status 'stopped' only). */
    terminationReason: text("termination_reason"),
    explorationStopJson: text("exploration_stop_json"),
    stopJson: text("stop_json"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_satisfy_requests_user").on(
      table.requestedByUserId,
      table.createdAt,
    ),
    index("idx_satisfy_requests_search").on(
      table.requestedByUserId,
      table.searchId,
    ),
    uniqueIndex("idx_satisfy_requests_active_search")
      .on(table.requestedByUserId, table.searchId)
      .where(sql`status IN ('running', 'unknown')`),
  ],
);

/**
 * A Formation search's budget (ADR-031): frozen by its first request, spent
 * across all of its requests. Only the counters move, and only in the same
 * statement as the attempt transition that moves them.
 */
export const runtimeNetworkSearches = sqliteTable(
  "runtime_network_searches",
  {
    ownerUserId: text("owner_user_id").notNull(),
    searchId: text("search_id").notNull(),
    frozenJson: text("frozen_json"),
    revision: integer("revision").notNull().default(0),
    budgetVersion: text("budget_version").notNull(),
    mode: text("mode").notNull(),
    createdAt: text("created_at").notNull(),
    deadlineSeconds: integer("deadline_seconds").notNull(),
    deadlineAt: text("deadline_at").notNull(),
    maxAttempts: integer("max_attempts").notNull(),
    attemptsUsed: integer("attempts_used").notNull().default(0),
    attemptsReserved: integer("attempts_reserved").notNull().default(0),
    maxTransferBytes: integer("max_transfer_bytes").notNull(),
    transferUsed: integer("transfer_used").notNull().default(0),
    transferReserved: integer("transfer_reserved").notNull().default(0),
    maxExpandedBytes: integer("max_expanded_bytes").notNull(),
    expandedUsed: integer("expanded_used").notNull().default(0),
    expandedReserved: integer("expanded_reserved").notNull().default(0),
    maxStoredBytes: integer("max_stored_bytes").notNull(),
    storedUsed: integer("stored_used").notNull().default(0),
    storedReserved: integer("stored_reserved").notNull().default(0),
    decisionsUsed: integer("decisions_used").notNull().default(0),
  },
  (table) => [primaryKey({ columns: [table.ownerUserId, table.searchId] })],
);

/** Stage 5a: durable decision points of a search (migration 0301). */
export const satisfyDecisions = sqliteTable(
  "satisfy_decisions",
  {
    ownerUserId: text("owner_user_id").notNull(),
    searchId: text("search_id").notNull(),
    seq: integer("seq").notNull(),
    // Stage 5a-b: the attempt count at open, kept apart from the point's own
    // sequence so an inspection can open a new point without issuing anything.
    attemptSeq: integer("attempt_seq").notNull().default(0),
    proposalSeq: integer("proposal_seq").notNull().default(0),
    satisfyId: text("satisfy_id").notNull(),
    openedAt: text("opened_at").notNull(),
    expiresAt: text("expires_at").notNull(),
    defaultChoice: text("default_choice").notNull(),
    choicesJson: text("choices_json").notNull(),
    outcome: text("outcome"),
    chosenChoice: text("chosen_choice"),
    evidenceJson: text("evidence_json"),
    decidedAt: text("decided_at"),
  },
  (table) => [
    primaryKey({ columns: [table.ownerUserId, table.searchId, table.seq] }),
  ],
);

/**
 * Stage 5a-b: durable typed evidence of a chosen Inspect action (migration
 * 0302). Append-only, write-once per (kind, target); the guards admit a row
 * only while it is the released action of the search's latest decision point.
 */
export const satisfyEvidence = sqliteTable(
  "satisfy_evidence",
  {
    ownerUserId: text("owner_user_id").notNull(),
    searchId: text("search_id").notNull(),
    kind: text("kind").notNull(),
    targetRef: text("target_ref").notNull(),
    decisionSeq: integer("decision_seq").notNull(),
    searchRevision: integer("search_revision").notNull(),
    resultJson: text("result_json").notNull(),
    recordedAt: text("recorded_at").notNull(),
  },
  (table) => [
    primaryKey({
      columns: [
        table.ownerUserId,
        table.searchId,
        table.kind,
        table.targetRef,
      ],
    }),
  ],
);

/** One generation opportunity per search; its input and completed result are immutable. */
export const satisfyGenerations = sqliteTable(
  "satisfy_generations",
  {
    ownerUserId: text("owner_user_id").notNull(),
    searchId: text("search_id").notNull(),
    satisfyId: text("satisfy_id").notNull(),
    searchRevision: integer("search_revision").notNull(),
    openedAt: text("opened_at").notNull(),
    expiresAt: text("expires_at").notNull(),
    inputJson: text("input_json").notNull(),
    claimedAt: text("claimed_at"),
    claimRevision: integer("claim_revision"),
    outcome: text("outcome"),
    completionRevision: integer("completion_revision"),
    completedAt: text("completed_at"),
    derivationRef: text("derivation_ref"),
    capsuleToml: text("capsule_toml"),
    derivationJson: text("derivation_json"),
    candidateJson: text("candidate_json"),
    draftJson: text("draft_json"),
    provenanceJson: text("provenance_json"),
  },
  (table) => [primaryKey({ columns: [table.ownerUserId, table.searchId] })],
);

export const satisfyCandidates = sqliteTable(
  "satisfy_candidates",
  {
    id: text("id").primaryKey(),
    satisfyId: text("satisfy_id").notNull(),
    derivationRef: text("derivation_ref").notNull(),
    runtimeId: text("runtime_id").notNull(),
    environmentId: text("environment_id").notNull(),
    admissible: integer("admissible", { mode: "boolean" }).notNull(),
    rank: integer("rank"),
    filterReasonsJson: text("filter_reasons_json").notNull().default("[]"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_satisfy_candidates_satisfy").on(table.satisfyId, table.rank),
    unique().on(
      table.satisfyId,
      table.derivationRef,
      table.runtimeId,
      table.environmentId,
    ),
  ],
);

export const satisfyAttempts = sqliteTable(
  "satisfy_attempts",
  {
    id: text("id").primaryKey(),
    satisfyId: text("satisfy_id").notNull(),
    candidateId: text("candidate_id").notNull(),
    runtimeId: text("runtime_id").notNull(),
    environmentId: text("environment_id").notNull(),
    derivationRef: text("derivation_ref").notNull(),
    searchRevision: integer("search_revision"),
    fence: integer("fence").notNull().default(0),
    status: text("status").notNull().default("pending"),
    capabilityProfileRef: text("capability_profile_ref").notNull(),
    agentVersion: text("agent_version").notNull(),
    ticketJson: text("ticket_json").notNull(),
    resultJson: text("result_json"),
    claimedAt: text("claimed_at"),
    claimOperationId: text("claim_operation_id"),
    finishedAt: text("finished_at"),
    unknownAt: text("unknown_at"),
    unknownReason: text("unknown_reason"),
    unknownResolutionJson: text("unknown_resolution_json"),
    unknownResolvedAt: text("unknown_resolved_at"),
    lateResultJson: text("late_result_json"),
    lateResultAt: text("late_result_at"),
    /** The attempt-local caps reserved at issue (ADR-031); never rewritten. */
    reservedTransferBytes: integer("reserved_transfer_bytes")
      .notNull()
      .default(0),
    reservedExpandedBytes: integer("reserved_expanded_bytes")
      .notNull()
      .default(0),
    reservedStoredBytes: integer("reserved_stored_bytes").notNull().default(0),
    reservedNetworkBytes: integer("reserved_network_bytes").notNull().default(0),
    /** What a known result was charged; UNKNOWN is charged its reservation. */
    chargedExpandedBytes: integer("charged_expanded_bytes"),
    chargedStoredBytes: integer("charged_stored_bytes"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    unique().on(table.satisfyId, table.candidateId),
    uniqueIndex("idx_satisfy_attempts_active")
      .on(table.satisfyId)
      .where(
        sql`status IN ('pending', 'claimed') OR (status = 'unknown' AND unknown_resolved_at IS NULL)`,
      ),
    index("idx_satisfy_attempts_runtime").on(
      table.runtimeId,
      table.status,
      table.createdAt,
    ),
    index("idx_satisfy_attempts_satisfy").on(table.satisfyId, table.createdAt),
  ],
);

export const verifiedRoutes = sqliteTable(
  "verified_routes",
  {
    id: text("id").primaryKey(),
    effectiveContractRef: text("effective_contract_ref").notNull(),
    derivationRef: text("derivation_ref").notNull(),
    runtimeId: text("runtime_id").notNull(),
    environmentId: text("environment_id").notNull(),
    capabilityProfileRef: text("capability_profile_ref").notNull(),
    agentVersion: text("agent_version").notNull(),
    retainedRef: text("retained_ref"),
    verifierReceiptsJson: text("verifier_receipts_json").notNull(),
    satisfyId: text("satisfy_id").notNull(),
    attemptId: text("attempt_id").notNull().unique(),
    verifiedAt: text("verified_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_verified_routes_contract").on(
      table.effectiveContractRef,
      table.verifiedAt,
    ),
  ],
);
export const formationJobUnknowns = sqliteTable("formation_job_unknowns", {
  jobId: text("job_id").primaryKey(), attemptId: text("attempt_id").notNull(), reportId: text("report_id").notNull(),
  createdAt: text("created_at").notNull().default(sql`(datetime('now'))`),
});

/** Owner grants and verified sizes; archive identity is independent of tree closure. */
export const runtimeNetworkSources = sqliteTable("runtime_network_sources", {
  id: text("id").primaryKey(), ownerUserId: text("owner_user_id").notNull(),
  contentRef: text("content_ref").notNull(), declaredBytes: integer("declared_bytes").notNull(),
  verifiedBytes: integer("verified_bytes"), objectKey: text("object_key").notNull(),
  status: text("status").notNull(), expiresAt: text("expires_at").notNull(), createdAt: text("created_at").notNull(),
}, table => [uniqueIndex("idx_rn_source_owner_content").on(table.ownerUserId, table.contentRef)]);

/** Immutable ready retained candidates, distinct from source upload grants. */
export const runtimeNetworkRetained = sqliteTable("runtime_network_retained", {
  id: text("id").primaryKey(), ownerUserId: text("owner_user_id").notNull(),
  retainedRef: text("retained_ref").notNull(), descriptorJson: text("descriptor_json").notNull(),
  contentRef: text("content_ref").notNull(), declaredBytes: integer("declared_bytes").notNull(),
  verifiedBytes: integer("verified_bytes"), expandedBytes: integer("expanded_bytes").notNull(),
  creationAttemptId: text("creation_attempt_id").notNull(), creationFence: integer("creation_fence").notNull(),
  derivationRef: text("derivation_ref").notNull(), contractRef: text("contract_ref").notNull(),
  objectKey: text("object_key").notNull(), status: text("status").notNull(),
  expiresAt: text("expires_at").notNull(), createdAt: text("created_at").notNull(),
  buildRecordRef: text("build_record_ref"),
}, table => [uniqueIndex("idx_rn_retained_owner_ref").on(table.ownerUserId, table.retainedRef)]);

export const runtimeNetworkBuildRecords = sqliteTable("runtime_network_build_records", {
  id: text("id").primaryKey(), ownerUserId: text("owner_user_id").notNull(),
  recordRef: text("record_ref").notNull(), manifestJson: text("manifest_json").notNull(),
  creationAttemptId: text("creation_attempt_id").notNull(), creationFence: integer("creation_fence").notNull(),
  derivationRef: text("derivation_ref").notNull(), contractRef: text("contract_ref").notNull(),
  declaredBytes: integer("declared_bytes").notNull(), verifiedBytes: integer("verified_bytes"),
  status: text("status").notNull(), expiresAt: text("expires_at").notNull(), createdAt: text("created_at").notNull(),
}, table => [uniqueIndex("idx_rn_build_record_owner_ref").on(table.ownerUserId, table.recordRef)]);
export const runtimeNetworkBuildRecordChunks = sqliteTable("runtime_network_build_record_chunks", {
  recordId: text("record_id").notNull(), contentRef: text("content_ref").notNull(),
  declaredBytes: integer("declared_bytes").notNull(), objectKey: text("object_key").notNull(), status: text("status").notNull(),
}, table => [primaryKey({ columns: [table.recordId, table.contentRef] })]);

/** Monotonic rounds, append-only outcome rows; SQL owns CAS/write-once fences. */
export const satisfyProposalRounds = sqliteTable(
  "satisfy_proposal_rounds",
  {
    ownerUserId: text("owner_user_id").notNull(),
    searchId: text("search_id").notNull(),
    roundSeq: integer("round_seq").notNull(),
    satisfyId: text("satisfy_id").notNull(),
    searchRevision: integer("search_revision").notNull(),
    status: text("status").notNull(),
    openedAt: text("opened_at").notNull(),
    expiresAt: text("expires_at").notNull(),
    claimedAt: text("claimed_at"),
    claimRevision: integer("claim_revision"),
    claimantId: text("claimant_id"),
    fence: text("fence"),
    completedAt: text("completed_at"),
    completionRevision: integer("completion_revision"),
    rawOutputBase64: text("raw_output_base64"),
    rawOutputDigest: text("raw_output_digest"),
    rawOutputBytes: integer("raw_output_bytes"),
    providerCallJson: text("provider_call_json"),
    preDispatchError: text("pre_dispatch_error"),
    provenanceJson: text("provenance_json"),
    validatorJson: text("validator_json"),
    errorClass: text("error_class"),
  },
  (t) => [primaryKey({ columns: [t.ownerUserId, t.searchId, t.roundSeq] })],
);
export const satisfyProposalCandidates = sqliteTable(
  "satisfy_proposal_candidates",
  {
    ownerUserId: text("owner_user_id").notNull(),
    searchId: text("search_id").notNull(),
    roundSeq: integer("round_seq").notNull(),
    ordinal: integer("ordinal").notNull(),
    proposalId: text("proposal_id"),
    outcome: text("outcome").notNull(),
    derivationRef: text("derivation_ref"),
    capsuleToml: text("capsule_toml"),
    rejectionCode: text("rejection_code"),
    outcomeJson: text("outcome_json").notNull(),
    createdAt: text("created_at").notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.ownerUserId, t.searchId, t.roundSeq, t.ordinal] }),
  ],
);

/** Operational provider evidence, inserted atomically by the completion trigger. */
export const satisfyProposalProviderCalls = sqliteTable(
  "satisfy_proposal_provider_calls",
  {
    ownerUserId: text("owner_user_id").notNull(),
    searchId: text("search_id").notNull(),
    roundSeq: integer("round_seq").notNull(),
    callJson: text("call_json").notNull(),
    completedAt: text("completed_at").notNull(),
  },
  (t) => [primaryKey({ columns: [t.ownerUserId, t.searchId, t.roundSeq] })],
);

/** Fresh K evidence pending risk assessment. No normal-run grant or route. */
export const formationExplorationSubmissions = sqliteTable("formation_exploration_submissions", {
  ownerUserId: text("owner_user_id").notNull(), searchId: text("search_id").notNull(),
  attemptId: text("attempt_id").notNull(), satisfyId: text("satisfy_id").notNull(),
  derivationRef: text("derivation_ref").notNull(), submissionJson: text("submission_json").notNull(),
  createdAt: text("created_at").notNull(),
}, t => [primaryKey({ columns: [t.ownerUserId, t.searchId, t.attemptId] })]);

/** Explicit owner functional registration, separate from exploration assessment. */
export const formationRetainedRegistrations = sqliteTable(
  "formation_retained_registrations",
  {
    id: text("id").primaryKey(),
    ownerUserId: text("owner_user_id").notNull(),
    requestDigest: text("request_digest").notNull(),
    fingerprint: text("fingerprint").notNull(),
    searchId: text("search_id").notNull(),
    attemptId: text("attempt_id").notNull(),
    retainedId: text("retained_id").notNull(),
    sourceInstanceId: text("source_instance_id"),
    sourceResultRef: text("source_result_ref"),
    computeSchemaId: text("compute_schema_id").notNull(),
    permission: text("permission").notNull(),
    adapterKind: text("adapter_kind").notNull().default("process"),
    createdAt: text("created_at").notNull(),
  },
  (t) => [
    uniqueIndex("idx_retained_registration_request").on(
      t.ownerUserId,
      t.requestDigest,
    ),
    uniqueIndex("idx_retained_registration_schema").on(t.computeSchemaId),
  ],
);


export const formationFunctionalRuns = sqliteTable(
  "formation_functional_runs",
  {
    ownerUserId: text("owner_user_id").notNull(),
    searchId: text("search_id").notNull(),
    requestDigest: text("request_digest").notNull(),
    fingerprint: text("fingerprint").notNull(),
    registrationId: text("registration_id").notNull(),
    runtimeId: text("runtime_id").notNull(),
    runId: text("run_id").notNull(),
    leaseId: text("lease_id").notNull(),
    grantJson: text("grant_json").notNull(),
    variableRequirementsJson: text("variable_requirements_json").notNull(),
    applicationRef: text("application_ref").notNull(),
    createdAt: text("created_at").notNull(),
  },
  (t) => [primaryKey({ columns: [t.ownerUserId, t.searchId] })],
);

/** Rust-projected immutable evidence of a fresh Source PASS. No execution grant. */
export const formationSourceResults = sqliteTable(
  "formation_source_results",
  {
    resultRef: text("result_ref").primaryKey(),
    ownerUserId: text("owner_user_id").notNull(),
    searchId: text("search_id").notNull(),
    attemptId: text("attempt_id").notNull(),
    sourceClosureRef: text("source_closure_ref").notNull(),
    contractRef: text("contract_ref").notNull(),
    derivationRef: text("derivation_ref").notNull(),
    retainedId: text("retained_id").notNull(),
    retainedRef: text("retained_ref").notNull(),
    runtimeId: text("runtime_id").notNull(),
    environmentId: text("environment_id").notNull(),
    capabilityProfileRef: text("capability_profile_ref").notNull(),
    targetTriple: text("target_triple").notNull(),
    resultJson: text("result_json").notNull(),
    createdAt: text("created_at").notNull(),
  },
  (t) => [
    uniqueIndex("idx_source_result_attempt").on(
      t.ownerUserId,
      t.searchId,
      t.attemptId,
    ),
  ],
);
/** User-owned provider accounts. Credentials never appear in public views. */
export const computeConnections = sqliteTable("compute_connections", {
  id: text("id").primaryKey(),
  ownerUserId: text("owner_user_id").notNull(),
  provider: text("provider").notNull(),
  providerAccountId: text("provider_account_id").notNull(),
  credentialRef: text("credential_ref"),
  status: text("status").notNull(),
  credentialHealth: text("credential_health").notNull(),
  maxPricePerHourCents: integer("max_price_per_hour_cents").notNull(),
  maxConcurrency: integer("max_concurrency").notNull().default(1),
  maxRunSeconds: integer("max_run_seconds").notNull().default(1800),
  maxPodSeconds: integer("max_pod_seconds").notNull().default(3600),
  maxGpuCostCentsPerPod: integer("max_gpu_cost_cents_per_pod"),
  cloudPreference: text("cloud_preference").notNull(),
  revision: integer("revision").notNull().default(1),
  idempotencyKey: text("idempotency_key").notNull(),
  requestHash: text("request_hash").notNull(),
  lastVerifiedAt: text("last_verified_at"),
  lastErrorCode: text("last_error_code"),
  lastReconciledAt: text("last_reconciled_at"),
  createdAt: text("created_at").notNull().default(sql`(datetime('now'))`),
  updatedAt: text("updated_at").notNull().default(sql`(datetime('now'))`),
}, (t) => [
  uniqueIndex("compute_connections_owner_provider_live").on(t.ownerUserId,t.provider).where(sql`${t.status} != 'disconnected'`),
  uniqueIndex("compute_connections_owner_idempotency").on(t.ownerUserId,t.idempotencyKey),
  index("compute_connections_reconcile").on(t.status,t.lastReconciledAt),
]);


/** #1572 P1-A: ato.state-snapshot/1 registry. Bytes live in the existing
 *  state/v1 artifact store; this row is identity, provenance and drill. */
export const instanceStateSnapshots = sqliteTable(
  "instance_state_snapshots",
  {
    id: text("id").primaryKey(),
    computeInstanceId: text("compute_instance_id").notNull(),
    stateSlotId: text("state_slot_id").notNull(),
    sourceVolumeRef: text("source_volume_ref").notNull(),
    runnerId: text("runner_id").notNull(),
    stateGeneration: integer("state_generation").notNull(),
    revisionId: text("revision_id").notNull(),
    objectRef: text("object_ref").notNull(),
    contentDigest: text("content_digest").notNull(),
    byteSize: integer("byte_size").notNull(),
    format: text("format").notNull().default("ato.state.filesystem@1"),
    formatVersion: integer("format_version").notNull().default(1),
    computeSchemaId: text("compute_schema_id").notNull(),
    bundleSha256: text("bundle_sha256"),
    derivationRef: text("derivation_ref"),
    status: text("status")
      .$type<"captured" | "drilled" | "failed">()
      .notNull()
      .default("captured"),
    restoreDrillJson: text("restore_drill_json"),
    /** How the snapshot was quiesced (old run/lease terminal, fence advanced). */
    quiescenceJson: text("quiescence_json"),
    createdBy: text("created_by").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("idx_state_snapshots_slot_revision").on(
      table.stateSlotId,
      table.revisionId,
    ),
    index("idx_state_snapshots_instance").on(
      table.computeInstanceId,
      table.createdAt,
    ),
  ],
);

/** #1572 P1-B: a candidate volume beside the slot's active one. */
export const instanceStateVolumeCandidates = sqliteTable(
  "instance_state_volume_candidates",
  {
    candidateVolumeRef: text("candidate_volume_ref").primaryKey(),
    computeInstanceId: text("compute_instance_id").notNull(),
    stateSlotId: text("state_slot_id").notNull(),
    snapshotId: text("snapshot_id").notNull(),
    runnerId: text("runner_id").notNull(),
    capacityBytes: integer("capacity_bytes").notNull(),
    status: text("status")
      .$type<"provisioning" | "ready" | "verified" | "discarded">()
      .notNull()
      .default("provisioning"),
    restoreDrillJson: text("restore_drill_json"),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_volume_candidates_instance").on(
      table.computeInstanceId,
      table.createdAt,
    ),
    uniqueIndex("idx_volume_candidates_one_live_slot")
      .on(table.stateSlotId)
      .where(sql`status IN ('provisioning', 'ready', 'verified')`),
  ],
);

/** #1572 P1-D: the adoption state machine, audit and recovery cursor. */
export const instanceDerivationAdoptions = sqliteTable(
  "instance_derivation_adoptions",
  {
    id: text("id").primaryKey(),
    computeInstanceId: text("compute_instance_id").notNull(),
    status: text("status")
      .$type<
        | "preparing"
        | "snapshotting"
        | "drilling"
        | "verifying"
        | "ready"
        | "adopting"
        | "adopted"
        | "aborted"
      >()
      .notNull(),
    fromImportId: text("from_import_id").notNull(),
    fromBundleId: text("from_bundle_id").notNull(),
    fromBundleSha256: text("from_bundle_sha256").notNull(),
    fromDerivationRef: text("from_derivation_ref").notNull(),
    fromSchemaId: text("from_schema_id").notNull(),
    toImportId: text("to_import_id"),
    toBundleId: text("to_bundle_id").notNull(),
    toBundleSha256: text("to_bundle_sha256").notNull(),
    toDerivationRef: text("to_derivation_ref").notNull(),
    toComputeId: text("to_compute_id").notNull(),
    toSchemaId: text("to_schema_id").notNull(),
    contractRef: text("contract_ref").notNull(),
    /**
     * #1573 hand-off: the patch verdict that authorized this switch, when the
     * caller supplied one. NULL for the non-patch flows (there is no verdict to
     * point at), so this is evidence of authorization, not a new requirement.
     */
    patchVerdictId: text("patch_verdict_id"),
    patchCandidateId: text("patch_candidate_id"),
    /**
     * #1573: this adoption was started as a patch adoption, so /adopt REQUIRES
     * an allowed patch verdict for its candidate D and frozen K. Non-patch
     * adoption flows keep 0 and are unchanged.
     */
    patchAdoption: integer("patch_adoption").notNull().default(0),
    snapshotId: text("snapshot_id"),
    snapshotOperationId: text("snapshot_operation_id"),
    candidateVolumeRef: text("candidate_volume_ref"),
    drillRunId: text("drill_run_id"),
    drillLeaseId: text("drill_lease_id"),
    /** When the restore drill first became ready (before it was stopped). */
    drillReadyAt: text("drill_ready_at"),
    migrationRunId: text("migration_run_id"),
    migrationLeaseId: text("migration_lease_id"),
    receiptRef: text("receipt_ref"),
    receiptJson: text("receipt_json"),
    sceJson: text("sce_json"),
    effectPolicyJson: text("effect_policy_json"),
    effectDecision: text("effect_decision"),
    adoptionGeneration: integer("adoption_generation").notNull().default(0),
    attempt: integer("attempt").notNull().default(1),
    failureCode: text("failure_code"),
    error: text("error"),
    requestedBy: text("requested_by").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    updatedAt: text("updated_at")
      .notNull()
      .default(sql`(datetime('now'))`),
    finishedAt: text("finished_at"),
  },
  (table) => [
    uniqueIndex("idx_derivation_adoptions_one_live")
      .on(table.computeInstanceId)
      .where(
        sql`status IN ('preparing', 'snapshotting', 'drilling', 'verifying', 'ready', 'adopting')`,
      ),
    index("idx_derivation_adoptions_instance").on(
      table.computeInstanceId,
      table.createdAt,
    ),
  ],
);

/**
 * #1573: an immutable patch candidate — a new realization path D for a frozen
 * Identity K. Mirrors `drizzle/0375_patch_candidates.sql`. The acceptance
 * verdict is written separately; a candidate is never edited in place.
 */
export const patchCandidates = sqliteTable(
  "patch_candidates",
  {
    id: text("id").primaryKey(),
    applicationId: text("application_id").notNull(),
    releaseId: text("release_id").notNull(),
    frozenContractRef: text("frozen_contract_ref").notNull(),
    currentDerivationRef: text("current_derivation_ref").notNull(),
    candidateDerivationRef: text("candidate_derivation_ref").notNull(),
    source: text("source").notNull(),
    sourceDetail: text("source_detail"),
    attempt: integer("attempt").notNull(),
    proposedAt: text("proposed_at").notNull(),
    immutable: integer("immutable").notNull().default(1),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("patch_candidates_identity").on(
      table.applicationId,
      table.candidateDerivationRef,
      table.attempt,
    ),
  ],
);

/** #1573: the ordered acceptance verdict for one patch candidate. */
export const patchAdoptionVerdicts = sqliteTable(
  "patch_adoption_verdicts",
  {
    id: text("id").primaryKey(),
    candidateId: text("candidate_id")
      .notNull()
      .references(() => patchCandidates.id),
    schema: text("schema").notNull(),
    allowed: integer("allowed").notNull(),
    code: text("code"),
    reasonsJson: text("reasons_json").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    uniqueIndex("patch_adoption_verdicts_candidate").on(table.candidateId),
  ],
);

/** #1572: retained volumes (the old volume is never deleted by adoption). */
export const instanceStateVolumeLineage = sqliteTable(
  "instance_state_volume_lineage",
  {
    id: text("id").primaryKey(),
    computeInstanceId: text("compute_instance_id").notNull(),
    stateSlotId: text("state_slot_id").notNull(),
    volumeRef: text("volume_ref").notNull(),
    runnerId: text("runner_id").notNull(),
    snapshotId: text("snapshot_id"),
    adoptionId: text("adoption_id"),
    reason: text("reason").$type<"adoption">().notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`(datetime('now'))`),
  },
  (table) => [
    index("idx_volume_lineage_slot").on(table.stateSlotId, table.createdAt),
  ],
);
