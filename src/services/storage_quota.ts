/**
 * Account storage quota — how much of an account's saved data Ato keeps.
 *
 * ## What counts, and where the boundary is
 *
 * Three lanes hold a person's data today, and all count:
 *
 *   browser_state    a Static App's `instance_states` row — one per instance,
 *                    the whole state, rewritten on every save
 *   filesystem_state a Process App's CURRENT HEAD revision, one per state
 *                    slot — not the history behind it
 *   instance_shared_storage
 *                    ComputeInstance-scoped `window.storage(..., true)` KV.
 *                    A tombstone is 0 bytes, so a delete stops charging even
 *                    though its row survives to keep the revision monotonic
 *
 * ## Why history does not count
 *
 * A revision is immutable and the history behind the head is what makes
 * rollback possible — but it is Ato's cost, not the person's data. They never
 * asked for the intermediate revisions, cannot see them, and cannot delete
 * them; charging for them would make an account fill up from saving the same
 * file repeatedly and give the person no way to act on it.
 *
 *   head revision            → counts
 *   old intermediate         → does not
 *   orphan (a commit whose   → does not
 *     head CAS lost)
 *   awaiting collection      → does not
 *
 * How many bytes Ato actually holds in R2 is a real number too, and a
 * different one: an internal storage-cost metric, deliberately not the number
 * a person is shown. A future "pinned revision" — one the person deliberately
 * keeps to roll back to — is theirs and would count.
 *
 * The boundary is deliberately a function over source rows rather than a
 * number kept somewhere. Adding a third lane means adding a term here, and
 * every reader — the write guard, the API, Settings — moves together because
 * they all call this.
 *
 * ## Why not a `used_bytes` counter
 *
 * A single mutable counter is wrong in the way that is hardest to notice: it
 * drifts. Every write, delete, reset, fork and expiry has to remember to move
 * it, one missed path silently overcharges or undercharges an account
 * forever, and nothing in the system can tell you it happened. Summing the
 * rows that actually exist cannot drift, because there is nothing to keep in
 * step — it IS the reconciliation, run on demand.
 *
 * The cost is a SUM on the write path. It is bounded (an account's instances,
 * both sums index-covered) and it buys an exact limit rather than an
 * approximate one. If it ever stops being cheap, the fix is a cached counter
 * CHECKED against this — never a counter that replaces it.
 *
 * ## Deleted instances stop counting immediately
 *
 * Both sums join through `compute_instances` and skip `status = 'deleted'`.
 * So Remove App and Delete data free space at the moment the person asks,
 * even where rows are left behind for history (a deleted instance keeps its
 * row, and its revisions are reclaimed later). Usage must answer to what the
 * person believes they deleted, not to what the reclaimer has got around to.
 */

import { eq, sql } from "drizzle-orm";

import type { Bindings } from "../bindings";
import type { Database } from "../db";
import { cloudPlans } from "../db/schema";
import {
  platformPorts,
  type StorageSnapshotTelemetryEvent,
  type StorageWriteTelemetryEvent,
} from "../core/platform_ports";
import { manifestR2Key, parseStaticWebManifest } from "./static_web/contract";
import { measureDataResourceStorageShadow, resourceQuotaReadySql, resourceUsedBytesSql } from "./data_resources/quota";

/** 100 MB. Generous for browser state (1 MB a write), meaningful for a
 *  filesystem App keeping revisions. Overridable per environment. */
export const GIB = 1024 ** 3;
export const DEFAULT_ACCOUNT_STORAGE_QUOTA_BYTES = 5 * GIB;
export type StorageEnforcementMode = "observe_only" | "enforce";
export type StorageShadowDecision = "within_limit" | "would_warn" | "would_strong_warn" | "would_exceed";

export interface StorageQuotaPolicy {
  includedBytes: number;
  warningBytes: number;
  strongWarningBytes: number;
  enforcementMode: StorageEnforcementMode;
  plan: string;
}

const PLAN_BYTES: Record<string, number> = {
  free: 5 * GIB, starter: 25 * GIB, founder: 25 * GIB, plus: 25 * GIB,
  personal: 25 * GIB, pro: 100 * GIB,
};

export function storageQuotaPolicyForPlan(plan: string | null | undefined): StorageQuotaPolicy {
  const normalized = (plan ?? "free").trim().toLowerCase();
  const includedBytes = PLAN_BYTES[normalized] ?? PLAN_BYTES.free;
  return { includedBytes, warningBytes: Math.floor(includedBytes * 0.8), strongWarningBytes: Math.floor(includedBytes * 0.95), enforcementMode: "observe_only", plan: PLAN_BYTES[normalized] ? normalized : "free" };
}

export async function storageQuotaPolicyForUser(db: Database, userId: string): Promise<StorageQuotaPolicy> {
  try {
    const entitlement = await platformPorts().entitlements.activePlan(db, userId);
    if (!entitlement?.planId) return storageQuotaPolicyForPlan("free");
    const [plan] = await db.select({ slug: cloudPlans.slug }).from(cloudPlans).where(eq(cloudPlans.id, entitlement.planId)).limit(1);
    return storageQuotaPolicyForPlan(plan?.slug);
  } catch {
    return storageQuotaPolicyForPlan("free");
  }
}

export interface AccountStorage {
  used_bytes: number;
  metric?: "legacy" | "resource";
  included_bytes: number;
  usage_percent: number;
  overage_bytes: number;
  warning_threshold: number;
  strong_warning_threshold: number;
  enforcement_mode: StorageEnforcementMode;
  plan: string;
  quota_bytes: number;
  lanes: {
    browser_state: number;
    filesystem_state: number;
    document?: number;
    /** `window.storage(..., true)`. Absent while nothing has been written. */
    instance_shared_storage?: number;
  };
  apps: Array<{
    compute_id: string;
    display_name: string | null;
    logical_bytes: number;
    instances: Array<{ instance_id: string; logical_bytes: number; lanes: { browser_state: number; filesystem_state: number } }>;
  }>;
  app_artifacts: {
    logical_bytes: number;
    source_logical_bytes: number;
    static_closure_logical_bytes: number;
    capsule_bundle_logical_bytes: number;
  };
}

export function accountStorageQuotaBytes(env: Bindings): number {
  const raw = env.ACCOUNT_STORAGE_QUOTA_BYTES;
  if (!raw) return DEFAULT_ACCOUNT_STORAGE_QUOTA_BYTES;
  const parsed = Number(raw);
  // A malformed override must not silently mean "no limit" or "no space".
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return DEFAULT_ACCOUNT_STORAGE_QUOTA_BYTES;
  }
  return Math.floor(parsed);
}

/**
 * The account's usage as a SQL expression, so the write guard and the number
 * shown in Settings are literally the same arithmetic and cannot drift apart.
 *
 * `owner` is the SQL expression naming the account — a bound parameter when
 * the caller knows the id, or a correlated sub-select when it only knows an
 * instance (the write guards below).
 */
export function legacyAccountUsedBytesSql(owner: ReturnType<typeof sql>) {
  return sql`(
    (SELECT COALESCE(SUM(s.byte_size), 0)
       FROM instance_states s
       JOIN compute_instances ci ON ci.id = s.instance_id
      WHERE ci.owner_user_id = ${owner} AND ci.status <> 'deleted')
  + (SELECT COALESCE(SUM(r.byte_size), 0)
       FROM instance_state_slots sl
       JOIN instance_state_revisions r ON r.id = sl.head_revision_id
       JOIN compute_instances ci2 ON ci2.id = sl.compute_instance_id
      WHERE ci2.owner_user_id = ${owner} AND ci2.status <> 'deleted')
  + (SELECT COALESCE(SUM(cs.byte_size), 0)
       FROM instance_shared_storage cs
       JOIN compute_instances ci3 ON ci3.id = cs.compute_instance_id
      WHERE ci3.owner_user_id = ${owner} AND ci3.status <> 'deleted')
  )`;
}

/** Shared by Settings and all legacy write guards. Resource cutover is explicit
 * and falls back to the legacy measure if registry coverage/equality regresses. */
export function accountUsedBytesSql(owner: ReturnType<typeof sql>) {
  return sql`(CASE WHEN ${resourceQuotaReadySql(owner)}=1 THEN ${resourceUsedBytesSql(owner)} ELSE ${legacyAccountUsedBytesSql(owner)} END)`;
}

/** The owner of one instance, as an expression usable inside a guard. */
export function ownerOfInstanceSql(instanceId: string) {
  return sql`(SELECT ci.owner_user_id FROM compute_instances ci WHERE ci.id = ${instanceId})`;
}

/** The owner behind one state slot — the Process lane's way to the account. */
export function ownerOfSlotSql(slotId: string) {
  return sql`(SELECT ci.owner_user_id
                FROM instance_state_slots sl
                JOIN compute_instances ci ON ci.id = sl.compute_instance_id
               WHERE sl.id = ${slotId})`;
}

/** The bytes a slot's CURRENT head occupies — what a new head replaces. */
export function slotHeadBytesSql(slotId: string) {
  return sql`(SELECT COALESCE((SELECT r.byte_size
                                 FROM instance_state_revisions r
                                WHERE r.id = sl.head_revision_id), 0)
                FROM instance_state_slots sl WHERE sl.id = ${slotId})`;
}

/**
 * Measure an account's storage from the rows that exist.
 *
 * This is both the number a person is shown and the reconciliation: there is
 * no second source to compare it against, because there is no second source.
 */
export async function measureAccountStorage(
  db: Database,
  input: { userId: string; quotaBytes?: number; policy?: StorageQuotaPolicy; env?: Bindings },
): Promise<AccountStorage> {
  if (input.env?.DATA_RESOURCE_REGISTRY_SHADOW_ENABLED === "true") {
    try {
      const shadow = await measureDataResourceStorageShadow(db, input.userId);
      if (shadow.legacyBackendDeltaBytes !== 0 || shadow.unregisteredBackends !== 0) {
        console.warn("data_resource_registry_shadow_mismatch", {
          delta_bytes: shadow.legacyBackendDeltaBytes,
          unregistered_backends: shadow.unregisteredBackends,
        });
      }
    } catch {
      // Diagnostics cannot block a legacy save or change observe_only policy.
      console.warn("data_resource_registry_shadow_unavailable");
    }
  }
  const rows = (await db.all(sql`
    SELECT
      (SELECT COALESCE(SUM(s.byte_size), 0)
         FROM instance_states s
         JOIN compute_instances ci ON ci.id = s.instance_id
        WHERE ci.owner_user_id = ${input.userId} AND ci.status <> 'deleted')
        AS browser_state,
      (SELECT COALESCE(SUM(r.byte_size), 0)
         FROM instance_state_slots sl
         JOIN instance_state_revisions r ON r.id = sl.head_revision_id
         JOIN compute_instances ci2 ON ci2.id = sl.compute_instance_id
        WHERE ci2.owner_user_id = ${input.userId} AND ci2.status <> 'deleted')
        AS filesystem_state,
      (SELECT COALESCE(SUM(cs.byte_size), 0)
         FROM instance_shared_storage cs
         JOIN compute_instances ci3 ON ci3.id = cs.compute_instance_id
        WHERE ci3.owner_user_id = ${input.userId} AND ci3.status <> 'deleted')
        AS instance_shared_storage,
      ${accountUsedBytesSql(sql`${input.userId}`)} AS authoritative,
      ${resourceQuotaReadySql(sql`${input.userId}`)} AS resource_based
  `)) as unknown as Array<{
    browser_state: number | null;
    filesystem_state: number | null;
    instance_shared_storage: number | null;
    authoritative: number;
    resource_based: number;
  }>;
  const browser = Number(rows[0]?.browser_state ?? 0);
  const filesystem = Number(rows[0]?.filesystem_state ?? 0);
  const instanceShared = Number(rows[0]?.instance_shared_storage ?? 0);
  const policy = input.policy ?? storageQuotaPolicyForPlan("free");
  const appRows = (await db.all(sql`
    SELECT ci.compute_id AS compute_id, c.display_name AS display_name,
           ci.id AS instance_id, COALESCE(s.byte_size, 0) AS browser_state,
           (SELECT COALESCE(SUM(fr2.byte_size), 0)
              FROM instance_state_slots sl2
              JOIN instance_state_revisions fr2 ON fr2.id = sl2.head_revision_id
             WHERE sl2.compute_instance_id = ci.id) AS filesystem_state
      FROM compute_instances ci
      JOIN computes c ON c.id = ci.compute_id
      LEFT JOIN instance_states s ON s.instance_id = ci.id
     WHERE ci.owner_user_id = ${input.userId} AND ci.status <> 'deleted'
  `)) as unknown as Array<{ compute_id: string; display_name: string | null; instance_id: string; browser_state: number; filesystem_state: number }>;
  const appMap = new Map<string, AccountStorage["apps"][number]>();
  for (const row of appRows) {
    let app = appMap.get(row.compute_id);
    if (!app) {
      app = { compute_id: row.compute_id, display_name: row.display_name, logical_bytes: 0, instances: [] };
      appMap.set(row.compute_id, app);
    }
    let instance = app.instances.find((item) => item.instance_id === row.instance_id);
    if (!instance) {
      instance = { instance_id: row.instance_id, logical_bytes: 0, lanes: { browser_state: 0, filesystem_state: 0 } };
      app.instances.push(instance);
    }
    const browserState = Number(row.browser_state ?? 0);
    const filesystemState = Number(row.filesystem_state ?? 0);
    instance.lanes.browser_state += browserState;
    instance.lanes.filesystem_state += filesystemState;
    instance.logical_bytes += browserState + filesystemState;
    app.logical_bytes += browserState + filesystemState;
  }
  const used = Number(rows[0]?.authoritative ?? (browser + filesystem));
  const appArtifacts = await measureAccountArtifacts(db, {
    userId: input.userId,
    env: input.env,
  });
  return {
    used_bytes: used,
    metric: rows[0]?.resource_based ? "resource" : "legacy",
    included_bytes: policy.includedBytes,
    usage_percent: policy.includedBytes > 0 ? used / policy.includedBytes : 0,
    overage_bytes: Math.max(0, used - policy.includedBytes),
    warning_threshold: 0.8,
    strong_warning_threshold: 0.95,
    enforcement_mode: policy.enforcementMode,
    plan: policy.plan,
    quota_bytes: input.quotaBytes ?? policy.includedBytes,
    lanes: {
      browser_state: browser,
      filesystem_state: filesystem,
      ...(instanceShared ? { instance_shared_storage: instanceShared } : {}),
      ...(rows[0]?.resource_based
        ? { document: Math.max(0, used - browser - filesystem - instanceShared) }
        : {}),
    },
    apps: [...appMap.values()].sort((a, b) => b.logical_bytes - a.logical_bytes),
    app_artifacts: appArtifacts,
  };
}

/**
 * Measure durable, user-owned App artifacts independently from App Data.
 *
 * The account total is digest based: three Apps referring to the same
 * content-addressed object contribute it once. Historical schemas, derived
 * materializations without an active reference, and physical/orphan objects
 * are intentionally outside this metric.
 */
async function measureAccountArtifacts(
  db: Database,
  input: { userId: string; env?: Bindings },
): Promise<AccountStorage["app_artifacts"]> {
  try {
    const rows = (await db.all(sql`
      SELECT DISTINCT
        cs.static_materialization_id AS static_materialization_id,
        (SELECT sm.source_archive_digest
           FROM source_materializations sm
          WHERE sm.source_revision_id = cr.source_revision_id
          ORDER BY sm.created_at DESC LIMIT 1) AS source_digest,
        (SELECT sm.size_bytes
           FROM source_materializations sm
          WHERE sm.source_revision_id = cr.source_revision_id
          ORDER BY sm.created_at DESC LIMIT 1) AS source_size,
        (SELECT swm.total_size_bytes
           FROM capsule_static_web_materializations swm
          WHERE (swm.id = cs.static_materialization_id
             OR (swm.capsule_revision_id = cs.capsule_revision_id
                 AND swm.status = 'ready'))
          ORDER BY swm.ready_at DESC, swm.created_at DESC LIMIT 1) AS static_size,
        (SELECT swm.manifest_r2_key
           FROM capsule_static_web_materializations swm
          WHERE (swm.id = cs.static_materialization_id
             OR (swm.capsule_revision_id = cs.capsule_revision_id
                 AND swm.status = 'ready'))
          ORDER BY swm.ready_at DESC, swm.created_at DESC LIMIT 1) AS manifest_r2_key
        FROM compute_instances ci
        JOIN compute_schemas cs ON cs.id = ci.current_schema_id
        LEFT JOIN capsule_revisions cr ON cr.id = cs.capsule_revision_id
       WHERE ci.owner_user_id = ${input.userId}
         AND ci.status <> 'deleted'
    `)) as unknown as Array<{
      static_materialization_id: string;
      source_digest: string | null;
      source_size: number | null;
      static_size: number | null;
      manifest_r2_key: string | null;
    }>;

    const sourceDigests = new Set<string>();
    const staticDigests = new Set<string>();
    let sourceBytes = 0;
    let staticBytes = 0;

    for (const row of rows) {
      if (row.source_digest && !sourceDigests.has(row.source_digest)) {
        sourceDigests.add(row.source_digest);
        sourceBytes += Number(row.source_size ?? 0);
      }

      if (row.static_size != null) {
        // Prefer the registered content-addressed closure so shared blobs are
        // counted once even when several Apps point at the same materialization.
        const closure = (await db.all(sql`
          SELECT digest, size_bytes
            FROM static_web_materialization_blobs
           WHERE materialization_id = ${row.static_materialization_id}
        `)) as unknown as Array<{ digest: string; size_bytes: number }>;
        if (closure.length > 0) {
          for (const blob of closure) {
            if (staticDigests.has(blob.digest)) continue;
            staticDigests.add(blob.digest);
            staticBytes += Number(blob.size_bytes);
          }
        } else {
          // Legacy/Formation rows may only expose the validated aggregate.
          const key = `materialization:${row.static_materialization_id}`;
          if (!staticDigests.has(key)) {
            staticDigests.add(key);
            staticBytes += Number(row.static_size);
          }
        }
        continue;
      }

      // Formation schemas store the manifest digest directly. Read the
      // manifest to obtain its content-addressed closure and deduplicate it.
      if (!input.env?.STATIC_ARTIFACTS || !/^sha256:[0-9a-f]{64}$/.test(row.static_materialization_id)) continue;
      const object = await input.env.STATIC_ARTIFACTS.get(
        row.manifest_r2_key ?? manifestR2Key(row.static_materialization_id),
      );
      if (!object) continue;
      const parsed = await parseStaticWebManifest(
        await object.text(),
        row.static_materialization_id,
      );
      if (!parsed.ok) continue;
      for (const file of Object.values(parsed.manifest.files)) {
        if (staticDigests.has(file.blob)) continue;
        staticDigests.add(file.blob);
        staticBytes += file.size;
      }
    }

    return {
      logical_bytes: sourceBytes + staticBytes,
      source_logical_bytes: sourceBytes,
      static_closure_logical_bytes: staticBytes,
      capsule_bundle_logical_bytes: 0,
    };
  } catch (error) {
    console.error("[storage] artifact measurement failed", error);
    return {
      logical_bytes: 0,
      source_logical_bytes: 0,
      static_closure_logical_bytes: 0,
      capsule_bundle_logical_bytes: 0,
    };
  }
}

export function shadowQuotaDecision(projectedUsage: number, policy: StorageQuotaPolicy): StorageShadowDecision {
  if (projectedUsage > policy.includedBytes) return "would_exceed";
  if (projectedUsage > policy.strongWarningBytes) return "would_strong_warn";
  if (projectedUsage > policy.warningBytes) return "would_warn";
  return "within_limit";
}

/** Storage accounting telemetry. The hosted platform records the row
 *  (the SideEventsPort implementation); a self-hosted installation records
 *  nothing. The port never throws, so analytics cannot fail the write path. */
export async function recordStorageWriteTelemetry(
  input: StorageWriteTelemetryEvent,
): Promise<void> {
  await platformPorts().events.recordStorageWrite(input);
}

/** A storage snapshot observation; same port and same never-throws rule. */
export async function recordStorageSnapshotTelemetry(
  input: StorageSnapshotTelemetryEvent,
): Promise<void> {
  await platformPorts().events.recordStorageSnapshot(input);
}
