/**
 * Removal of an organization member from the DataResource authorization model.
 *
 * An organization-owned Resource records its organization in
 * `data_resource_organization_owners`, while the storage owner stays the
 * creating user and keeps the personal grant written at creation. Membership
 * itself is re-read from `member` on every request (see authorize.ts), so a
 * removed member can no longer reach the Resource even with that grant left
 * behind. This module is the second half: on removal, retire the grants that
 * are only meaningful while the member belonged to the organization and
 * advance the Resource access epoch.
 *
 * The epoch is enforced only for FENCED callers: authorize.ts:212 checks
 * `?11=0 OR (t.access_epoch=?12 AND grant_id/grant_epoch ...)` when an
 * operation supplies an `actor_fence`, and bindings.ts carries the epoch as
 * `expected_epoch` through the connection SQL. Advancing it therefore
 * invalidates fenced bindings/operations (a stale fence fails closed); plain
 * unfenced reads are not gated by the epoch and are instead denied by the
 * authorize-time membership conjunct.
 *
 * The 0409 migration already revokes the member's `mirrors_organization_grant_id`
 * rows from the `member` AFTER DELETE trigger. Grants that are not mirrors —
 * the creator grant and any personal grant an owner/admin issued on an
 * organization Resource — are not covered by that trigger, which is why the
 * remove-member path calls this function explicitly.
 *
 * The function is idempotent: every statement only touches `status='active'`
 * rows, and the epoch bump is gated on the revocation in the same batch, so a
 * second invocation changes nothing.
 */
export type OrganizationMemberResourceRevocation = {
  /** Personal grants revoked by this call (0 on a repeat call). */
  revoked_grants: number;
  /** User-scope bindings retired because their parent grant was revoked. */
  revoked_bindings: number;
};

/** The Resources owned by one organization, bound to the given SQL parameter. */
const organizationResources = (param: string) => `SELECT resource_id
  FROM data_resource_organization_owners WHERE organization_id=${param}`;

export async function revokeOrganizationMemberResourceGrants(
  db: D1Database,
  input: { organizationId: string; userId: string },
): Promise<OrganizationMemberResourceRevocation> {
  const results = await db.batch([
    // Only personal (user-subject) grants on this organization's Resources.
    // Grants for any other Resource, organization or subject are not touched.
    db
      .prepare(
        `UPDATE data_resource_grants
            SET status='revoked', updated_at=datetime('now')
          WHERE subject_kind='user' AND subject_id=?1 AND status='active'
            AND resource_id IN (${organizationResources("?2")})
          RETURNING id, resource_id`,
      )
      .bind(input.userId, input.organizationId),
    // The grant triggers bump access_epoch once per revoked row; this explicit
    // bump also covers authority that came from the organization grant, whose
    // fenced operations hold the same Resource epoch. It invalidates fences
    // issued before the removal (fenced callers fail closed); it is not what
    // stops unfenced reads — the membership conjunct in authorize.ts is.
    db
      .prepare(
        `UPDATE data_resources
            SET access_epoch=access_epoch+1, updated_at=datetime('now')
          WHERE changes()>0 AND id IN (${organizationResources("?1")})`,
      )
      .bind(input.organizationId),
    // A user-scope binding is only usable through its parent grant. Leaving it
    // active would keep the Port looking connected while every read is denied,
    // and the active uniqueness slot would refuse a re-connect after the
    // member is invited back.
    db
      .prepare(
        `UPDATE instance_data_bindings
            SET status='revoked', updated_at=datetime('now')
          WHERE status='active' AND scope='user' AND user_id=?1
            AND parent_grant_id IN (
              SELECT id FROM data_resource_grants
               WHERE subject_kind='user' AND subject_id=?1 AND status='revoked'
                 AND resource_id IN (${organizationResources("?2")}))
          RETURNING id`,
      )
      .bind(input.userId, input.organizationId),
  ]);
  // Count through RETURNING rather than meta.changes: D1's batch meta counts
  // are shared across the statements (they include the epoch trigger writes).
  return {
    revoked_grants: results[0]?.results.length ?? 0,
    revoked_bindings: results[2]?.results.length ?? 0,
  };
}
