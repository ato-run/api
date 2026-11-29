import { sql } from "drizzle-orm";
import type { Database } from "../../db";
import { legacyAccountUsedBytesSql } from "../storage_quota";

/** Current logical bytes, one row per Resource; bindings never enter the sum.
 * NULL legacy mappings are the only fallback. A registered row is never
 * charged a second time through its instance, including during backfill.
 */
export function resourceUsageRowsSql(billingUser: ReturnType<typeof sql>) {
  return sql`
    SELECT r.id AS resource_id, r.backend_kind,
      CASE r.backend_kind
        WHEN 'legacy_browser' THEN COALESCE(s.byte_size, 0)
        WHEN 'state_slot' THEN COALESCE(sr.byte_size, 0)
        WHEN 'document' THEN COALESCE(dr.byte_size, 0)
      END AS logical_bytes,
      0 AS unregistered
    FROM data_resources r
    LEFT JOIN instance_states s ON s.resource_id = r.id AND r.backend_kind = 'legacy_browser'
    LEFT JOIN instance_state_slots sl ON sl.resource_id = r.id AND r.backend_kind = 'state_slot'
    LEFT JOIN instance_state_revisions sr ON sr.id = sl.head_revision_id
    LEFT JOIN data_document_heads dh ON dh.resource_id = r.id AND r.backend_kind = 'document'
    LEFT JOIN data_document_revisions dr ON dr.resource_id = r.id AND dr.id = dh.head_revision_id
    WHERE r.billing_user_id = ${billingUser} AND r.status = 'active'
      -- Organization-owned capacity is charged to the organization.
      AND r.billing_organization_id IS NULL
      AND (r.lifecycle = 'independent' OR EXISTS (
        SELECT 1 FROM compute_instances ci
        WHERE ci.id = r.lifecycle_instance_id AND ci.status <> 'deleted'
      ))
    UNION ALL
    SELECT NULL, 'legacy_browser', s.byte_size, 1
    FROM instance_states s JOIN compute_instances ci ON ci.id = s.instance_id
    WHERE s.resource_id IS NULL AND ci.owner_user_id = ${billingUser} AND ci.status <> 'deleted'
    UNION ALL
    SELECT NULL, 'state_slot', COALESCE(sr.byte_size, 0), 1
    FROM instance_state_slots sl
    LEFT JOIN instance_state_revisions sr ON sr.id = sl.head_revision_id
    JOIN compute_instances ci ON ci.id = sl.compute_instance_id
    WHERE sl.resource_id IS NULL AND ci.owner_user_id = ${billingUser} AND ci.status <> 'deleted'
  `;
}

export interface DataResourceStorageShadow {
  legacyUsedBytes: number;
  resourceUsedBytes: number;
  legacyBackendDeltaBytes: number;
  unregisteredBackends: number;
  lanes: { browser: number; stateSlot: number; document: number };
}

/** Both calculations observe the same D1 statement/snapshot. An ordinary
 * concurrent state save cannot manufacture a false shadow mismatch.
 * This is an internal measurement; it does not grant access to any payload.
 */
export async function measureDataResourceStorageShadow(
  db: Database,
  billingUserId: string,
): Promise<DataResourceStorageShadow> {
  const owner = sql`${billingUserId}`;
  const row = await db.get<{
    legacy: number;
    browser: number;
    slot: number;
    document: number;
    unregistered: number;
  }>(sql`
    WITH usage AS (${resourceUsageRowsSql(owner)})
    SELECT ${legacyAccountUsedBytesSql(owner)} AS legacy,
      COALESCE(SUM(CASE WHEN backend_kind = 'legacy_browser' THEN logical_bytes ELSE 0 END), 0) AS browser,
      COALESCE(SUM(CASE WHEN backend_kind = 'state_slot' THEN logical_bytes ELSE 0 END), 0) AS slot,
      COALESCE(SUM(CASE WHEN backend_kind = 'document' THEN logical_bytes ELSE 0 END), 0) AS document,
      COALESCE(SUM(unregistered), 0) AS unregistered
    FROM usage
  `);
  if (!row) throw new Error("data_resource_storage_measurement_missing");
  const legacy = Number(row.legacy);
  const browser = Number(row.browser);
  const slot = Number(row.slot);
  const document = Number(row.document);
  return {
    legacyUsedBytes: legacy,
    resourceUsedBytes: browser + slot + document,
    legacyBackendDeltaBytes: browser + slot - legacy,
    unregisteredBackends: Number(row.unregistered),
    lanes: { browser, stateSlot: slot, document },
  };
}

/** The rollout latch alone cannot conceal a broken/partial legacy mapping. */
export function resourceQuotaReadySql(owner: ReturnType<typeof sql>) {
  return sql`(SELECT CASE WHEN EXISTS(SELECT 1 FROM data_resource_policy WHERE id=1 AND quota_enabled=1)
 AND COALESCE(SUM(unregistered),0)=0
 AND COALESCE(SUM(CASE WHEN backend_kind<>'document' THEN logical_bytes ELSE 0 END),0)=${legacyAccountUsedBytesSql(owner)}
 THEN 1 ELSE 0 END FROM (${resourceUsageRowsSql(owner)}))`;
}
export function resourceUsedBytesSql(owner: ReturnType<typeof sql>) {
  return sql`(SELECT COALESCE(SUM(logical_bytes),0) FROM (${resourceUsageRowsSql(owner)}))`;
}
