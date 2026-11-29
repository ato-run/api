import {
  authorizationQuery,
  fenceOf,
  type AuthorizedResource,
} from "./authorize";
import {
  actorFence,
  DataResourceError,
  type RemoteResourceSnapshot,
  type ResourceContext,
  type ResourceSnapshot,
} from "./contract";
import { readRemoteResourceDocument } from "./remote_authority";

/**
 * Read one Resource.
 *
 * The hosted authorization in `authorizationQuery` always runs FIRST, for both
 * authorities: a caller with only an operations-scoped grant is refused here,
 * before any relay envelope exists. Only then does a 'relay' pointer hand the
 * read to the origin, which re-authorizes the capability itself. Both branches
 * report the same snapshot shape; a relay snapshot carries the origin's head and
 * its `authority` marker.
 */
export async function readResourceDocument(
  db: D1Database,
  context: ResourceContext,
): Promise<ResourceSnapshot | RemoteResourceSnapshot> {
  const query = authorizationQuery(context, "read");
  const row = await query
    .prepare(
      db,
      `SELECT a.*,h.generation,d.id AS revision_id,d.revision,
    d.document_json,d.content_digest,d.byte_size FROM authorized a
    LEFT JOIN data_document_heads h ON h.resource_id=a.id
    LEFT JOIN data_document_revisions d ON d.id=h.head_revision_id AND d.resource_id=a.id`,
    )
    .first<
      AuthorizedResource & {
        generation: number;
        revision_id: string;
        revision: number;
        document_json: string;
        content_digest: string;
        byte_size: number;
      }
    >();
  if (!row) throw new DataResourceError("data_resource_unavailable", 404);
  // The hosted row decides authority; the origin decides the document.
  if (row.authority_kind === "relay")
    return readRemoteResourceDocument(db, context, row);
  // Backend-gated, not protocol-gated: a document row always holds JSON
  // bytes (the table CHECK guarantees it), whatever protocol label they
  // carry. The label travels in `protocol` so callers match Ports by it.
  if (row.backend_kind !== "document")
    throw new DataResourceError("unsupported_data_protocol", 422);
  if (!row.revision_id)
    throw new DataResourceError("document_head_unavailable", 503);
  return {
    resource_id: row.id,
    protocol: row.protocol_ref,
    display_name: row.display_name,
    revision_id: row.revision_id,
    revision: row.revision,
    generation: row.generation,
    content_digest: row.content_digest,
    byte_size: row.byte_size,
    document: JSON.parse(row.document_json),
    actor_fence: await actorFence(context),
    access: fenceOf(row),
  };
}
