/**
 * Organization authorization primitives (Team Library #1072-B, RFC ato#1071).
 *
 * The single place role-based access to org-scoped resources is decided. It
 * resolves the caller's role from the REAL better-auth `organization` plugin
 * `member` table (db/schema.ts `member`: columns organizationId / userId / role
 * — the SAME table src/middleware/org.ts's requireOrgAdmin() reads), so there
 * is one membership source of truth, not a parallel model.
 *
 * FRESH read every call — there is NO membership cache (SCHEMA_CONTRACT.md
 * invariant: "no stale membership cache that outlives revoke"). A membership
 * revoke (DELETE of the `member` row) therefore denies the very next request;
 * a TTL of anything but 0 would let a revoked member keep acting, so we read
 * the row per request instead.
 *
 * DISCLOSURE POLICY (RFC ato#1071 close condition 3 — no existence leak):
 *   - a NON-member gets a uniform, non-disclosing 404 on EVERY org resource
 *     (read or mutate) — never a 403, which would confirm the org / entry
 *     exists to someone who should not even learn that;
 *   - a member who merely lacks the required ROLE for a mutation gets a 403
 *     (they already know the org exists — a role message discloses nothing new).
 * Because the non-member 404 is returned BEFORE any per-entry lookup, and its
 * body never varies with whether the org/entry actually exists, an outsider
 * cannot use these endpoints as an existence oracle.
 */

import { and, eq } from "drizzle-orm";

import type { Database } from "../db";
import { member } from "../db/schema";

/**
 * The org roles allowed to MUTATE org-scoped resources (share/add, remove,
 * pin/unpin). Mirrors the owner/admin set src/middleware/org.ts gates on; any
 * other role (e.g. "member") is read-only.
 */
export const ORG_ADMIN_ROLES: ReadonlySet<string> = new Set(["owner", "admin"]);

/** The subset of a `member` row the authorization layer reads. */
export interface OrgMembership {
  memberId: string;
  role: string;
}

export type OrgAuthzResult =
  | { ok: true; membership: OrgMembership }
  | { ok: false; status: 403 | 404; error: string };

/** The uniform non-disclosing denial an outsider gets for any org resource. */
const NON_MEMBER_DENIAL: Extract<OrgAuthzResult, { ok: false }> = {
  ok: false,
  status: 404,
  error: "not_found",
};

/**
 * Fresh, uncached read of the caller's membership row in `organizationId`, or
 * null when they are not a member. This is the ONE query every helper below
 * (and any future org-authz helper) funnels through, so "read membership fresh
 * per request" is enforced in exactly one place.
 */
export async function resolveOrgMembership(
  db: Database,
  organizationId: string,
  userId: string,
): Promise<OrgMembership | null> {
  const rows = await db
    .select({ id: member.id, role: member.role })
    .from(member)
    .where(
      and(eq(member.organizationId, organizationId), eq(member.userId, userId)),
    )
    .limit(1);
  const row = rows[0];
  return row ? { memberId: row.id, role: row.role } : null;
}

/**
 * Allow any ACTIVE member (any role) — the read/list/run boundary. A
 * non-member is denied with the non-disclosing 404.
 */
export async function requireActiveOrgMember(
  db: Database,
  organizationId: string,
  userId: string,
): Promise<OrgAuthzResult> {
  const membership = await resolveOrgMembership(db, organizationId, userId);
  if (!membership) return NON_MEMBER_DENIAL;
  return { ok: true, membership };
}

/**
 * Allow only an owner/admin — the mutation boundary (share/add, remove,
 * pin/unpin, grant/revoke). A non-member is denied with the non-disclosing 404
 * (never revealing the org exists); a member who lacks the role gets a 403.
 */
export async function requireOrgOwnerOrAdmin(
  db: Database,
  organizationId: string,
  userId: string,
): Promise<OrgAuthzResult> {
  const membership = await resolveOrgMembership(db, organizationId, userId);
  if (!membership) return NON_MEMBER_DENIAL;
  if (!ORG_ADMIN_ROLES.has(membership.role)) {
    return { ok: false, status: 403, error: "org_admin_required" };
  }
  return { ok: true, membership };
}
