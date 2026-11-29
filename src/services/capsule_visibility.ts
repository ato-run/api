/**
 * Capsule visibility — the single source of truth for who may see / resolve /
 * run a capsule.
 *
 * This module owns EVERY shape of the check:
 *   - point lookups on an already-loaded row (`isCapsulePubliclyRunnable`,
 *     `isCapsuleVisibilityNotBlocked`, `decideCapsuleViewerAccess`, and the
 *     `access.ts` wrappers),
 *   - drizzle SQL predicate builders for list/catalogue queries
 *     (`publicCapsuleSqlPredicate`, `viewerVisibleCapsuleSqlPredicate`), and
 *   - a raw-SQL literal fragment (`publicVisibilitySqlLiteral`) for the one
 *     hand-built SQL string that cannot take a drizzle predicate.
 *
 * THE LIFECYCLE GATE LANDS HERE AND NOWHERE ELSE. When the future capsule
 * `lifecycle` column is introduced (values TBD — the ADR is being redesigned in
 * parallel; capsule-level values will likely be active|archived|blocked), the
 * "publicly runnable" gate gains the retired/archived exclusion inside
 * `isCapsulePubliclyRunnable` and the SQL predicate builders — so every surface
 * inherits it at once. Do NOT re-hardcode a `visibility = 'public'` /
 * `visibility !== "public"` check at a call site; route it through these
 * helpers instead (a regression test enforces this — see
 * tests/no-raw-capsule-visibility.test.ts).
 */

import { and, eq, sql, type SQL } from "drizzle-orm";

import type { Database } from "../db";
import { capsuleAccessGrants, capsules, publishers } from "../db/schema";

export type CapsuleVisibility = "unlisted" | "limited" | "public" | "blocked";

/**
 * The stored `visibility` literal the public firewall matches. The
 * public-run / preview / featured / catalogue surfaces gate on EXACTLY this
 * value — a raw `visibility = 'public'` in SQL and `=== "public"` in TS —
 * rather than the normalized {@link CapsuleVisibility}. Keeping it a single
 * constant means {@link isCapsulePubliclyRunnable} and the SQL predicate
 * builders can never drift from each other.
 */
export const PUBLIC_VISIBILITY = "public";
export const ACTIVE_MODERATION_STATUS = "active";

/**
 * Point-lookup firewall: may an already-loaded capsule row be run / read on a
 * PUBLIC surface (snapshot-restore run, preview run, featured,
 * public catalogue reads, build eligibility, embed-verification)?
 *
 * Today this evaluates ONLY visibility, matching the stored value literally
 * (identical to the SQL `visibility = 'public'` predicate): a null / missing /
 * non-`public` value is not public. It does NOT widen to owner / limited access.
 *
 * The `lifecycle` field is accepted now — even though no `lifecycle` column
 * exists yet — so call sites and this signature are already shaped for the
 * future gate. THE LIFECYCLE GATE LANDS HERE AND NOWHERE ELSE: when the column
 * ships, add the retired/archived exclusion inside this function (and mirror it
 * in the SQL builders). A null / undefined `lifecycle` during the migration
 * window means "no lifecycle restriction" (it is always absent today). Do NOT
 * branch on specific lifecycle values until the ADR lands.
 */
export function isCapsulePubliclyRunnable(input: {
  visibility: string | null | undefined;
  moderationStatus: string | null | undefined;
  lifecycle?: string | null;
}): boolean {
  return (
    input.visibility === PUBLIC_VISIBILITY &&
    input.moderationStatus === ACTIVE_MODERATION_STATUS
  );
}

/**
 * Point-lookup firewall for SNAPSHOT BUILD eligibility — deliberately WIDER
 * than {@link isCapsulePubliclyRunnable}, and only for a Submission Wizard
 * build (contract §2.5 D2).
 *
 * The build gate is `visibility === 'public'` at enqueue AND again at claim.
 * A wizard submission is by definition UNREVIEWED, so publishing its capsule
 * as `public` merely to build it would immediately expose it on the public
 * catalogue / search / showcase surfaces. Instead the wizard keeps the capsule
 * `unlisted` and the build path is widened exactly here, once, gated on the
 * job carrying a `submission_attempt_id` (a server-minted `subatt_` id — never
 * client-supplied; the wizard route mints it under requireAdmin + CSRF).
 *
 * What this does NOT widen, and must not:
 *  - `evaluateEligibility`'s recipe disqualifiers ([bindings]/[external]/
 *    [files]/[oauth]/bare [secrets]/secrets_required) still reject;
 *  - the sealed-row `public_run_eligible` firewall is untouched — an unlisted
 *    wizard capsule cannot become publicly runnable by building;
 *  - the `dockerfile_import` lane is NOT widened (out of scope, still public-only);
 *  - every non-build surface keeps using {@link isCapsulePubliclyRunnable}.
 */
export function isCapsuleSnapshotBuildEligible(input: {
  visibility: string | null | undefined;
  moderationStatus: string | null | undefined;
  lifecycle?: string | null;
  submissionAttemptId?: string | null;
}): boolean {
  if (input.moderationStatus !== ACTIVE_MODERATION_STATUS) return false;
  if (input.submissionAttemptId) {
    return (
      input.visibility === "unlisted" || input.visibility === PUBLIC_VISIBILITY
    );
  }
  return isCapsulePubliclyRunnable(input);
}

/**
 * Point-lookup helper: is the visibility one of the three NON-blocked values
 * (`public` | `limited` | `unlisted`)? This is deliberately the explicit
 * enumeration, bit-identical to the inline `=== "public" || === "limited" ||
 * === "unlisted"` it replaces — NOT `!== "blocked"` (which would also accept an
 * out-of-enum value). A value outside the enum is treated as not-allowed.
 *
 * Distinct from {@link isCapsulePubliclyRunnable}: this is the "may show
 * unverified content" gate, orthogonal to the public-runnable / lifecycle gate,
 * so it does NOT carry the lifecycle exclusion.
 */
export function isCapsuleVisibilityNotBlocked(
  visibility: string | null | undefined,
): boolean {
  return (
    visibility === PUBLIC_VISIBILITY ||
    visibility === "limited" ||
    visibility === "unlisted"
  );
}

/**
 * Point-lookup firewall for a Capsule Network Post whose share link itself may
 * authorize viewing. `private` deliberately remains excluded: its share ID is
 * only an identifier and never a bearer capability.
 */
export function isCapsulePostLinkVisible(
  visibility: string | null | undefined,
): boolean {
  return visibility === PUBLIC_VISIBILITY || visibility === "unlisted";
}

/**
 * SQL predicate: capsule is publicly visible. Equivalent to the raw
 * `visibility = 'public'` firewall used by the anonymous catalogue surfaces.
 * Targets the base `capsules` table (all current call sites query it without a
 * SQL alias).
 */
export function publicCapsuleSqlPredicate(): SQL {
  return and(
    eq(capsules.visibility, PUBLIC_VISIBILITY),
    eq(capsules.moderationStatus, ACTIVE_MODERATION_STATUS),
  )!;
}

/**
 * Raw-SQL fragment `"<alias>.visibility = 'public'"`, built from
 * {@link PUBLIC_VISIBILITY}. For the ONE hand-built SQL string (the search
 * service's popular raw fallback) that cannot accept a drizzle predicate. The
 * `alias` is the table name/alias as it appears in that query (e.g.
 * `"capsules"`); it is a caller-supplied constant, never user input. When the
 * lifecycle gate lands, extend this fragment to mirror the drizzle builders.
 */
export function publicVisibilitySqlLiteral(alias: string): string {
  return (
    `${alias}.visibility = '${PUBLIC_VISIBILITY}'` +
    ` AND ${alias}.moderation_status = '${ACTIVE_MODERATION_STATUS}'`
  );
}

/**
 * SQL predicate: capsule is visible to `viewerUserId` in a list/catalogue
 * query. Anonymous viewers (null / empty) see only public capsules; an
 * authenticated viewer additionally sees capsules they own and `limited`
 * capsules they hold an access grant for.
 *
 * The generated SQL is identical to the predicate previously inlined in the
 * search service; it references the base `capsules` / `publishers` tables and
 * an `EXISTS` over `capsule_access_grants`, so the query must join
 * `publishers` (as the search catalogue queries already do).
 */
export function viewerVisibleCapsuleSqlPredicate(
  viewerUserId: string | null | undefined,
): SQL {
  const viewer = viewerUserId?.trim() || null;
  if (!viewer) {
    return publicCapsuleSqlPredicate();
  }
  return sql`(
        ${capsules.moderationStatus} = 'active'
        AND (
          ${capsules.visibility} = 'public'
          OR ${publishers.userId} = ${viewer}
          OR (
            ${capsules.visibility} = 'limited'
            AND EXISTS (
              SELECT 1
              FROM ${capsuleAccessGrants}
              WHERE ${capsuleAccessGrants.capsuleId} = ${capsules.id}
                AND ${capsuleAccessGrants.userId} = ${viewer}
            )
          )
        )
      )`;
}

/**
 * SQL predicate: capsule is NOT moderation-blocked — the enumerated non-blocked
 * set (`public` | `limited` | `unlisted`), the SQL twin of the point-lookup
 * {@link isCapsuleVisibilityNotBlocked}. Deliberately the explicit enumeration,
 * NOT `visibility != 'blocked'` (which would also admit an out-of-enum value) —
 * bit-identical to the point-lookup it mirrors.
 *
 * For the ONE surface where the org grant — not per-viewer visibility —
 * authorizes the read (the Team Library, services/org_library.ts): an
 * owner/admin shares a capsule to the org and members may then see/run it even
 * when it is `limited`/`unlisted` to them personally, so
 * {@link viewerVisibleCapsuleSqlPredicate} would wrongly hide it. A moderation
 * takedown (ADR-012 `blocked`) must STILL never render anywhere, which is
 * exactly (and only) what this predicate excludes. Targets the base `capsules`
 * table (no SQL alias), like the other builders here.
 */
export function notBlockedCapsuleSqlPredicate(): SQL {
  return sql`${capsules.visibility} IN ('public', 'limited', 'unlisted')
    AND ${capsules.moderationStatus} = 'active'`;
}

export type CapsuleAccessRecord = {
  capsuleId: string;
  publisherId: string;
  ownerUserId: string;
  visibility: CapsuleVisibility;
  moderationStatus: string;
};

export type CapsuleViewerDecision =
  | { allowed: true; owner: boolean }
  | { allowed: false; status: 401 | 403 | 404; error: string };

export function normalizeCapsuleVisibility(
  value: string | null | undefined,
): CapsuleVisibility {
  const normalized = (value || "").trim().toLowerCase();
  if (normalized === "public") return "public";
  if (normalized === "limited") return "limited";
  if (normalized === "blocked") return "blocked";
  return "unlisted";
}

export async function getCapsuleAccessRecord(
  db: Database,
  capsuleId: string,
): Promise<CapsuleAccessRecord | null> {
  const rows = await db
    .select({
      capsuleId: capsules.id,
      publisherId: capsules.publisherId,
      ownerUserId: publishers.userId,
      visibility: capsules.visibility,
      moderationStatus: capsules.moderationStatus,
    })
    .from(capsules)
    .innerJoin(publishers, eq(capsules.publisherId, publishers.id))
    .where(eq(capsules.id, capsuleId))
    .limit(1);

  const row = rows[0];
  if (!row) return null;
  return {
    capsuleId: row.capsuleId,
    publisherId: row.publisherId,
    ownerUserId: row.ownerUserId,
    visibility: normalizeCapsuleVisibility(row.visibility),
    moderationStatus: row.moderationStatus,
  };
}

export async function decideCapsuleViewerAccess(params: {
  db: Database;
  capsule: CapsuleAccessRecord;
  viewerUserId?: string | null;
}): Promise<CapsuleViewerDecision> {
  const viewerUserId = params.viewerUserId?.trim() || null;
  const owner =
    viewerUserId !== null && viewerUserId === params.capsule.ownerUserId;

  if (params.capsule.moderationStatus !== ACTIVE_MODERATION_STATUS) {
    return { allowed: false, status: 404, error: "not_found" };
  }

  if (owner) {
    return { allowed: true, owner: true };
  }

  switch (params.capsule.visibility) {
    case "public":
      return { allowed: true, owner: false };
    case "blocked":
      return { allowed: false, status: 403, error: "blocked" };
    case "unlisted":
      return { allowed: false, status: 404, error: "not_found" };
    case "limited":
      if (!viewerUserId) {
        return { allowed: false, status: 404, error: "not_found" };
      }
      const grants = await params.db
        .select({ id: capsuleAccessGrants.id })
        .from(capsuleAccessGrants)
        .where(
          and(
            eq(capsuleAccessGrants.capsuleId, params.capsule.capsuleId),
            eq(capsuleAccessGrants.userId, viewerUserId),
          ),
        )
        .limit(1);
      if (grants.length > 0) {
        return { allowed: true, owner: false };
      }
      return { allowed: false, status: 404, error: "not_found" };
  }
}
