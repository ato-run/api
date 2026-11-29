/**
 * The ONE definition of "this ComputeSchema carries a Static Web build the App
 * URL can serve right now".
 *
 * Two lanes register Static Web schemas, and they name their artifact in two
 * different shapes on the same column:
 *
 *   Formation (an uploaded App, and every update of one) registers the
 *   manifest's content address — `sha256:…`. There is no
 *   `capsule_static_web_materializations` row behind it: the manifest in R2 IS
 *   the artifact, and the digest is its identity.
 *
 *   The authoring wizard registers a `swm_…` materialization id, which is a
 *   row to be looked up; the artifact is usable while that lane's readiness
 *   holds.
 *
 * Serving (app_proxy), Discover publish and the Discover feed all read this
 * resolver, so no surface can grow its own readiness definition again. The
 * refusal carries what an operator needs to tell "not a Static App" from
 * "Static, but not servable" apart without opening the database.
 */
import { and, desc, eq, inArray, sql, type SQL } from "drizzle-orm";

import type { Database } from "../../db";
import { selectInD1Chunks } from "../../db/batch";
import {
  capsuleStaticWebMaterializations,
  computeSchemas,
} from "../../db/schema";

/** What app_proxy has always served by: the manifest's own content address. */
const MANIFEST_DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;

export type StaticWebDefinition =
  | {
      ok: true;
      /** The digest the manifest is content-addressed under in R2. */
      manifestDigest: string;
      via: "manifest_digest" | "materialization_row";
    }
  | {
      ok: false;
      reason: "materialization_not_ready";
      staticMaterializationId: string;
      /** The named row's status when it exists; null when there is no row. */
      materializationStatus: string | null;
    };

export async function resolveStaticWebDefinition(
  db: Database,
  schema: typeof computeSchemas.$inferSelect,
): Promise<StaticWebDefinition> {
  return (await resolveStaticWebDefinitions(db, [schema])).get(schema.id)!;
}

/** Resolve only the selected definitions, sharing revision reads within a request. */
export async function resolveStaticWebDefinitions(
  db: Database,
  schemas: (typeof computeSchemas.$inferSelect)[],
): Promise<Map<string, StaticWebDefinition>> {
  const result = new Map<string, StaticWebDefinition>();
  // A content address is the answer. No lookup can be more authoritative than
  // the identity the schema was registered with — reading a row (or demanding
  // one exist) would put a second naming system above the digest.
  const unresolved = schemas.filter((schema) => {
    if (!MANIFEST_DIGEST_PATTERN.test(schema.staticMaterializationId))
      return true;
    result.set(schema.id, {
      ok: true,
      manifestDigest: schema.staticMaterializationId,
      via: "manifest_digest",
    });
    return false;
  });
  const revisions = [
    ...new Set(
      unresolved.flatMap((schema) =>
        schema.capsuleRevisionId ? [schema.capsuleRevisionId] : [],
      ),
    ),
  ];
  const ready = await selectInD1Chunks(
    revisions,
    (ids) =>
      db
        .select({
          revisionId: capsuleStaticWebMaterializations.capsuleRevisionId,
          manifestDigest: capsuleStaticWebMaterializations.manifestDigest,
        })
        .from(capsuleStaticWebMaterializations)
        .where(
          and(
            inArray(capsuleStaticWebMaterializations.capsuleRevisionId, ids),
            eq(capsuleStaticWebMaterializations.status, "ready"),
          ),
        )
        .orderBy(desc(capsuleStaticWebMaterializations.createdAt)),
    { reservedParams: 1 },
  );
  const byRevision = new Map<string, string | null>();
  for (const row of ready) {
    if (!byRevision.has(row.revisionId))
      byRevision.set(row.revisionId, row.manifestDigest);
  }
  const unavailable = unresolved.filter((schema) => {
    const digest = schema.capsuleRevisionId
      ? byRevision.get(schema.capsuleRevisionId)
      : null;
    if (!digest) return true;
    result.set(schema.id, {
      ok: true,
      manifestDigest: digest,
      via: "materialization_row",
    });
    return false;
  });
  const named = await selectInD1Chunks(
    [...new Set(unavailable.map((schema) => schema.staticMaterializationId))],
    (ids) =>
      db
        .select({
          id: capsuleStaticWebMaterializations.id,
          status: capsuleStaticWebMaterializations.status,
        })
        .from(capsuleStaticWebMaterializations)
        .where(inArray(capsuleStaticWebMaterializations.id, ids)),
  );
  const statuses = new Map(named.map((row) => [row.id, row.status]));
  for (const schema of unavailable) {
    result.set(schema.id, {
      ok: false,
      reason: "materialization_not_ready",
      staticMaterializationId: schema.staticMaterializationId,
      materializationStatus:
        statuses.get(schema.staticMaterializationId) ?? null,
    });
  }
  return result;
}

/**
 * The same readiness as `resolveStaticWebDefinition`, as a SQL fragment for
 * the feed queries — a listing whose pinned schema cannot serve must not be
 * listed. Formation digests pass on their face; the wizard lane needs a ready
 * materialization for the schema's revision, exactly what serving resolves.
 */
export function staticWebDefinitionSqlPredicate(): SQL {
  return sql`(
    ${computeSchemas.staticMaterializationId} GLOB 'sha256:*'
    OR EXISTS (
      SELECT 1
      FROM capsule_static_web_materializations AS static_web_ready_now
      WHERE static_web_ready_now.capsule_revision_id = ${computeSchemas.capsuleRevisionId}
        AND static_web_ready_now.status = 'ready'
    )
  )`;
}
