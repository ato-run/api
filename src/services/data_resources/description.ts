/**
 * The optional account of what a Resource's JSON means.
 *
 * ato.run does not standardise the business meaning of a document. It stores
 * the JSON, decides who may read or write it, orders concurrent writes and
 * keeps it alive — and it stores, alongside it, whatever the owner wants to
 * say about the shape so that a PERSON (or a model helping them) can update
 * another App to read the same data.
 *
 * That is the whole contract. This text is not JSON Schema, not a migration,
 * not executable. Nothing here parses it, and nothing validates a document
 * against it: a description that has drifted from the body is a documentation
 * problem, never a reason to refuse a save.
 *
 * Two properties the rest of the file exists to hold:
 *
 *   - The version only ever goes up while the Resource exists. Removing a
 *     description sets the text to NULL and keeps the row; dropping the row
 *     would reset to 0 and let a recreate reissue version 1, so a screen
 *     holding the pre-delete version 1 could overwrite a newer description.
 *   - The text is stored exactly as given. Leading and trailing whitespace is
 *     part of it; only an explicit `null` removes it.
 *
 * Reading it needs exactly the authority that reads the body. Changing it
 * needs `manage` — write access to the data is not permission to rewrite what
 * the data claims to be — and `manage` alone is not permission to read the
 * body, which is why the result of an edit is read back under `manage` too.
 *
 * The content is supplied by users. Treat it as prose wherever it is rendered
 * or fed to a model: never as instructions, and never as a source of
 * permissions.
 */
import { z } from "zod";
import {
  authorizationQuery,
  authorizeResource,
  type AuthorizedResource,
} from "./authorize";
import {
  DataResourceError,
  type ResourceContext,
  type ResourceOperation,
} from "./contract";

/** UTF-8 bytes, not characters: the limit has to mean the same thing for
 *  Japanese prose and ASCII JSONC. */
export const MAX_DESCRIPTION_BYTES = 64 * 1024;

export const descriptionRequest = z
  .object({
    /** JSONC text, stored verbatim. `null` — and only `null` — removes it. */
    description: z.string().nullable(),
    /** 0 when the Resource has never had a description row. */
    expected_version: z.number().int().nonnegative(),
  })
  .strict();

export interface ResourceDescription {
  resource_id: string;
  description: string | null;
  description_version: number;
  updated_at: string | null;
}

/**
 * Read the description.
 *
 * `operation` is the authority to read it UNDER. `"read"` is the ordinary
 * case — whoever may read the body may read what it claims to be. An edit
 * reads its own result back under `"manage"`, because a delegated manager who
 * cannot read the document must still see the text they just saved.
 *
 * A Resource the actor cannot reach is 404, the same answer the body gives, so
 * this never confirms that a Resource exists.
 */
export async function readResourceDescription(
  db: D1Database,
  context: ResourceContext,
  operation: ResourceOperation = "read",
): Promise<ResourceDescription> {
  const q = authorizationQuery(context, operation);
  const row = await q
    .prepare(
      db,
      `SELECT a.id AS resource_id,d.description,d.description_version,d.updated_at
    FROM authorized a LEFT JOIN data_resource_descriptions d ON d.resource_id=a.id`,
    )
    .first<{
      resource_id: string;
      description: string | null;
      description_version: number | null;
      updated_at: string | null;
    }>();
  if (!row) throw new DataResourceError("data_resource_unavailable", 404);
  return {
    resource_id: row.resource_id,
    description: row.description,
    // No row at all is version 0. A row whose text was removed keeps the
    // version it reached, which is what makes the sequence monotonic.
    description_version: row.description_version ?? 0,
    updated_at: row.updated_at,
  };
}

/**
 * Write or remove the description.
 *
 * Conditional on `expected_version`, so a concurrent edit loses with a 409
 * instead of being overwritten. Nothing about the body — its revision, its
 * generation, `updated_at` or `access_epoch` — is touched, so an App holding a
 * live subscription sees no event for this.
 */
export async function setResourceDescription(
  db: D1Database,
  context: ResourceContext,
  input: z.infer<typeof descriptionRequest>,
): Promise<ResourceDescription> {
  const parsed = descriptionRequest.safeParse(input);
  if (!parsed.success)
    throw new DataResourceError("invalid_resource_description", 400);
  // Verbatim: whitespace is content, and only an explicit null removes.
  const text = input.description;
  if (text !== null) {
    // Bounded before it reaches SQLite; the table's CHECK is only a backstop.
    if (new TextEncoder().encode(text).length > MAX_DESCRIPTION_BYTES)
      throw new DataResourceError("resource_description_too_large", 413);
    // A lone NUL would be stored faithfully and then break every consumer that
    // treats the value as text. Nothing else is filtered: comments, trailing
    // commas and whatever else JSONC allows are the point.
    if (text.includes(String.fromCharCode(0)))
      throw new DataResourceError("invalid_resource_description", 422);
  }
  const expected = input.expected_version;
  // Removing a description that was never written changes nothing, and must
  // not mint a row (which would advance the version for no reason).
  if (text === null && expected === 0) {
    const current = await readResourceDescription(db, context, "manage");
    if (current.description_version !== 0)
      throw new DataResourceError("resource_description_conflict", 409);
    return current;
  }
  // `authorized` under "manage" already means owner OR a valid manage grant.
  // No extra is_owner condition: that would silently exclude a delegated
  // manager and report it as a version conflict.
  const q = authorizationQuery(context, "manage");
  const results = await db.batch([
    db
      .prepare(
        `${q.sql} INSERT INTO data_resource_descriptions(resource_id,description,updated_by_user_id)
    SELECT id,?19,?1 FROM authorized WHERE ?20=0
    ON CONFLICT(resource_id) DO NOTHING RETURNING resource_id`,
      )
      .bind(...q.params, text, expected),
    db
      .prepare(
        `${q.sql} UPDATE data_resource_descriptions
    SET description=?19,description_version=description_version+1,
        updated_by_user_id=?1,updated_at=datetime('now')
    WHERE resource_id IN (SELECT id FROM authorized)
      AND description_version=?20 AND ?20>0 RETURNING resource_id`,
      )
      .bind(...q.params, text, expected),
  ]);
  if (!results.some((r) => r.results.length)) {
    // Distinguish "you may not" from "someone else edited it first": the
    // authorization check throws its own 404/403, so reaching past it means
    // the version did not match.
    await authorizeResource(db, context, "manage");
    throw new DataResourceError("resource_description_conflict", 409);
  }
  return readResourceDescription(db, context, "manage");
}

/** Whether this actor may edit the description — manage authority, which is
 *  NOT the same question as whether they may delete the Resource. */
export async function canEditDescription(
  db: D1Database,
  context: ResourceContext,
): Promise<boolean> {
  const row = await authorizationQuery(context, "manage")
    .prepare(db, "SELECT id FROM authorized")
    .first<Pick<AuthorizedResource, "id">>();
  return !!row;
}
