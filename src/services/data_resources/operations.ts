import { canonicalJson, sha256Digest } from "../static_web/contract";
import { authorizationQuery, authorizeResource } from "./authorize";
import {
  actorFence,
  DataResourceError,
  encodeDocument,
  mutationRequest,
  recordId,
  RESOURCE_RECEIPT_DAYS,
  type RemoteResourceReceipt,
  type ResourceContext,
  type ResourceMutation,
  type ResourceReceipt,
} from "./contract";
import { mutateRemoteResource } from "./remote_authority";

/** Preparation can run independently; every permission and CAS condition is
 * re-evaluated by the SQL transaction returned here, not trusted from this call. */
export async function prepareResourceMutation(
  db: D1Database,
  context: ResourceContext,
  input: ResourceMutation,
  /** Present for an operation-only Port: authorization, the fingerprint and
   * the replay all key on the Protocol operation, not the document capability. */
  scope?: { operation?: string },
  /** The Protocol operation's result, written in the SAME batch as the commit so
   * a retry after a crash still returns the committed result. */
  outcome?: { fingerprint: string; resultJson: string },
) {
  const parsed = mutationRequest.safeParse(input);
  if (!parsed.success)
    throw new DataResourceError("invalid_data_mutation", 400);
  if (input.actor_fence !== (await actorFence(context)))
    throw new DataResourceError("data_actor_changed", 409);
  const encoded = await encodeDocument(input.changes.value);
  const id = recordId("drev");
  // The receipt and the commit predicate carry the Resource's own protocol,
  // not a constant: a mutation on any document protocol must CAS against
  // that same protocol. Identity is immutable, so a pre-read cannot race the
  // commit; when it finds nothing the commit below fails exactly as before.
  // The pre-read is a convenience only: the commit predicate below re-checks
  // the same authority (document or operation scope) atomically, including the
  // fence. A stale fence therefore surfaces as a commit conflict, not as 404.
  const authorize = authorizationQuery(context, "write", undefined, scope);
  const pre = await authorize.prepare(db, "SELECT * FROM authorized").first<{
    protocol_ref: string;
  }>();
  if (!pre) throw new DataResourceError("data_resource_unavailable", 404);
  const protocol = pre.protocol_ref;
  const query = authorizationQuery(context, "write", input.access, scope);
  const fingerprint = await sha256Digest(
    canonicalJson({
      resource: context.resourceId,
      kind: context.kind,
      instance: context.instanceId ?? null,
      slot: context.personalSlot ?? null,
      binding: context.bindingId ?? null,
      schema: context.schemaId ?? null,
      protocol,
      operation: scope?.operation ?? null,
      request: input,
    }),
  );
  const receipt: ResourceReceipt = {
    resource_id: context.resourceId,
    protocol,
    revision_id: id,
    revision: input.expected_revision + 1,
    generation: input.expected_generation,
    content_digest: encoded.digest,
    byte_size: encoded.bytes,
    actor_fence: input.actor_fence,
    access: input.access,
  };
  const now = new Date().toISOString();
  const expiry = new Date(
    Date.now() + RESOURCE_RECEIPT_DAYS * 86400_000,
  ).toISOString();
  const values = [
    ...query.params,
    id,
    input.expected_revision,
    input.expected_generation,
    encoded.canonical,
    encoded.digest,
    encoded.bytes,
    input.operation_id,
    fingerprint,
    canonicalJson(receipt),
    now,
    expiry,
    protocol,
  ];
  const base = query.params.length;
  const [
    rev,
    expected,
    generation,
    body,
    digest,
    size,
    request,
    hash,
    result,
    time,
    expires,
    protocolParam,
  ] = values.slice(base).map((_, i) => `?${base + i + 1}`);
  const prefix = `${query.sql}, mutation_values AS (SELECT ${values
    .slice(base)
    .map((_, i) => `?${base + i + 1}`)
    .join(",")})`;
  const statements: string[] = [
    `${prefix} INSERT INTO data_document_revisions(id,resource_id,revision,generation,parent_revision_id,document_json,content_digest,byte_size,created_by_user_id)
      SELECT ${rev},a.id,${expected}+1,${generation},h.head_revision_id,${body},${digest},${size},?1
      FROM authorized a JOIN data_document_heads h ON h.resource_id=a.id JOIN data_document_revisions old ON old.id=h.head_revision_id
      WHERE a.backend_kind='document' AND a.protocol_ref=${protocolParam} AND h.generation=${generation} AND old.revision=${expected}
      AND NOT EXISTS (SELECT 1 FROM data_resource_operations WHERE resource_id=a.id AND actor_user_id=?1 AND request_id=${request})`,
    `${prefix} UPDATE data_document_heads SET head_revision_id=${rev},updated_at=${time}
      WHERE resource_id=?5 AND EXISTS (SELECT 1 FROM data_document_revisions WHERE id=${rev} AND resource_id=?5)`,
    `${prefix} UPDATE data_resources SET updated_at=${time}
      WHERE id=?5 AND EXISTS (SELECT 1 FROM data_document_heads WHERE resource_id=?5 AND head_revision_id=${rev})`,
    `${prefix} INSERT INTO data_resource_operations(resource_id,actor_user_id,request_id,request_fingerprint,result_revision_id,result_json,created_at,expires_at)
      SELECT ?5,?1,${request},${hash},${rev},${result},${time},${expires}
      WHERE EXISTS (SELECT 1 FROM data_document_heads WHERE resource_id=?5 AND head_revision_id=${rev})`,
    `${prefix} INSERT INTO data_resource_outbox(resource_id,revision_id,generation,access_epoch,updated_at)
      SELECT ?5,${rev},${generation},?12,${time}
      WHERE EXISTS (SELECT 1 FROM data_document_heads WHERE resource_id=?5 AND head_revision_id=${rev})
      ON CONFLICT(resource_id) DO UPDATE SET revision_id=excluded.revision_id,generation=excluded.generation,
        access_epoch=excluded.access_epoch,updated_at=excluded.updated_at`,
  ];
  if (outcome) {
    // Same transaction, same guard: the commit and the Protocol result either
    // both exist or neither does, so the same key can always recover the result.
    const fingerprintParam = values.length + 1;
    const resultParam = values.length + 2;
    statements.push(
      `${prefix} INSERT INTO data_resource_operation_results(resource_id,actor_user_id,request_id,fingerprint,result_json,revision,created_at,expires_at)
        SELECT ?5,?1,${request},?${fingerprintParam},?${resultParam},${expected}+1,${time},${expires}
        WHERE EXISTS (SELECT 1 FROM data_document_heads WHERE resource_id=?5 AND head_revision_id=${rev})`,
    );
  }
  // Receipt access uses CURRENT authority (not a cached preflight result). Its
  // result contains no document body. An expired key is never treated as new.
  const replay = authorizationQuery(context, "write", undefined, scope);
  // With an operation scope the predicate already binds ?19 for the operation,
  // so the caller's request id is ?20; without one it stays ?19.
  const requestParam = scope?.operation === undefined ? "?19" : "?20";
  const final = `${replay.sql} SELECT a.backend_kind,a.protocol_ref,o.request_fingerprint,o.result_json,o.expires_at
    FROM authorized a LEFT JOIN data_resource_operations o ON o.resource_id=a.id AND o.actor_user_id=?1 AND o.request_id=${requestParam}`;
  return async (): Promise<ResourceReceipt> => {
    const results = await db.batch([
      ...statements.map((sql) =>
        db
          .prepare(sql)
          .bind(
            ...(sql.includes("data_resource_operation_results") && outcome
              ? [...values, outcome.fingerprint, outcome.resultJson]
              : values),
          ),
      ),
      // A binding that invoked an operation records the time, in the same
      // transaction. Debounced to a minute so read-heavy apps do not rewrite
      // the row per call; failures here never fail the operation.
      ...(context.kind === "binding" && context.bindingId
        ? [
            db
              .prepare(
                "UPDATE instance_data_bindings SET last_used_at=datetime('now') WHERE id=? AND status='active' AND (last_used_at IS NULL OR last_used_at < datetime('now','-1 minute'))",
              )
              .bind(context.bindingId),
          ]
        : []),
      db.prepare(final).bind(...replay.params, input.operation_id),
    ]);
    const row = results.at(-1)?.results[0] as
      | {
          backend_kind: string;
          protocol_ref: string;
          request_fingerprint: string | null;
          result_json: string | null;
          expires_at: string | null;
        }
      | undefined;
    if (!row) throw new DataResourceError("data_resource_unavailable", 404);
    // Backend-gated, like the read path: the commit predicate above already
    // CAS-matched this Resource's own protocol, so only a non-document row
    // reaching the receipt is a type error.
    if (row.backend_kind !== "document")
      throw new DataResourceError("unsupported_data_protocol", 422);
    if (!row.result_json)
      throw new DataResourceError("data_revision_or_authority_conflict", 409);
    if (row.request_fingerprint !== fingerprint)
      throw new DataResourceError("operation_id_conflict", 409);
    if (!row.expires_at || row.expires_at <= new Date().toISOString())
      throw new DataResourceError("operation_expired", 409);
    return JSON.parse(row.result_json) as ResourceReceipt;
  };
}
/**
 * Mutate one Resource.
 *
 * A 'relay' pointer keeps the whole hosted path as the first gate — the same
 * `authorizeResource` write predicate (grants, binding, epochs) that a hosted
 * Resource uses — and only then relays the mutation, which the origin decides
 * again with the data capability. Hosted Resources take exactly the previous
 * path: the cheap authority lookup cannot authorize anything by itself.
 *
 * Operation-scoped Ports (an ato.operations handler committing through
 * prepareResourceMutation) are not relayed in this slice: the handler would need
 * the origin's document and result semantics, so they fail closed instead of
 * quietly operating on a local document that does not exist.
 */
export async function mutateResource(
  db: D1Database,
  context: ResourceContext,
  input: ResourceMutation,
  scope?: { operation?: string },
): Promise<ResourceReceipt | RemoteResourceReceipt> {
  if (!scope) {
    // Read-only lookup: authority selection must not be an authorization.
    const authority = await db
      .prepare(
        "SELECT authority_kind FROM data_resources WHERE id=? AND status='active'",
      )
      .bind(context.resourceId)
      .first<{ authority_kind: "hosted" | "relay" }>();
    if (authority?.authority_kind === "relay") {
      // Same write authorization the hosted commit runs, including the fence
      // check that makes a stale client fail before anything leaves the Worker.
      const row = await authorizeResource(db, context, "write");
      const parsed = mutationRequest.safeParse(input);
      if (!parsed.success)
        throw new DataResourceError("invalid_data_mutation", 400);
      if (input.actor_fence !== (await actorFence(context)))
        throw new DataResourceError("data_actor_changed", 409);
      return mutateRemoteResource(db, context, input, row);
    }
  }
  return (await prepareResourceMutation(db, context, input, scope))();
}
