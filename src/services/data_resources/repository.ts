import { authenticatedActorSql, instanceUseSql } from "./authorize";
import {
  actorFence,
  DataResourceError,
  encodeDocument,
  JSON_DOCUMENT_PROTOCOL,
  protocolRef,
  recordId,
  resourceId,
  slotName,
  type RemoteResourceSnapshot,
  type ResourceActor,
  type ResourceContext,
} from "./contract";
import { readResourceDocument } from "./documents";
import {
  originRevisionId,
  remoteOriginHead,
} from "./remote_authority";
import { canonicalJson } from "../static_web/contract";

export interface CreateResourceInput {
  displayName: string;
  document?: unknown;
  protocol?: string;
  instanceId?: string;
  /** Organization-owned Resource: capacity is charged to this organization. */
  organizationId?: string;
  personal?: { instanceId: string; schemaId: string; slot: string };
}

/** Resource, initial revision, head, grants and personal slot publish together. */
export async function createResource(
  db: D1Database,
  actor: ResourceActor,
  input: CreateResourceInput,
) {
  // The document store holds JSON bytes under any well-formed `ato.*@N`
  // protocol label; Ports match Resources by equality on it. Only a
  // malformed label is refused here.
  const protocol = input.protocol ?? JSON_DOCUMENT_PROTOCOL;
  if (!protocolRef.safeParse(protocol).success)
    throw new DataResourceError("unsupported_data_protocol", 422);
  if (
    (input.personal && (input.instanceId || input.organizationId)) ||
    (input.instanceId && input.organizationId)
  )
    throw new DataResourceError("invalid_resource_ownership");
  // Organization ownership is created by an organization owner/admin. The
  // membership is read fresh here and again inside the INSERT.
  if (input.organizationId) {
    const membership = await db
      .prepare("SELECT role FROM member WHERE organizationId=? AND userId=?")
      .bind(input.organizationId, actor.userId)
      .first<{ role: string }>();
    if (!membership)
      throw new DataResourceError("organization_not_found", 404);
    if (!["owner", "admin"].includes(membership.role))
      throw new DataResourceError("organization_admin_required", 403);
  }
  if (!input.displayName.trim() || input.displayName.length > 200)
    throw new DataResourceError("invalid_display_name");
  if (input.personal) slotName.parse(input.personal.slot);
  // A protocol registered origin-wide is a trusted definition set: pin the
  // (operation -> implementation digest) map onto the Resource so a later
  // definition change fails closed instead of silently running another handler.
  const pinned = await db
    .prepare(
      "SELECT operation,implementation_digest FROM data_protocol_operations WHERE protocol_ref=? ORDER BY operation",
    )
    .bind(protocol)
    .all<{ operation: string; implementation_digest: string }>();
  const protocolOperationsJson = pinned.results.length
    ? canonicalJson(
        Object.fromEntries(
          pinned.results.map((row) => [row.operation, row.implementation_digest]),
        ),
      )
    : null;
  const encoded = await encodeDocument(
    input.document === undefined ? {} : input.document,
  );
  const id = resourceId(),
    revisionId = recordId("drev"),
    grantId = recordId("dgrant");
  const auth = authenticatedActorSql(actor);
  const personal = input.personal;
  const contextId = personal?.instanceId ?? input.instanceId ?? null;
  const params = [
    ...auth.params,
    id,
    revisionId,
    grantId,
    input.displayName.trim(),
    encoded.canonical,
    encoded.digest,
    encoded.bytes,
    contextId,
    personal?.schemaId ?? null,
    personal?.slot ?? null,
    protocol,
    protocolOperationsJson,
    input.organizationId ?? null,
    input.organizationId ? recordId("dogrant") : null,
  ];
  const permitted = `${auth.sql} AND (?12 IS NULL OR ${
    personal
      ? `${instanceUseSql("?12", "?1")} AND EXISTS (SELECT 1 FROM compute_instances WHERE id=?12 AND current_schema_id=?13)
      AND NOT EXISTS (SELECT 1 FROM data_personal_slots WHERE instance_id=?12 AND user_id=?1 AND slot=?14)`
      : "EXISTS (SELECT 1 FROM compute_instances WHERE id=?12 AND owner_user_id=?1 AND status='active')"
  }) AND (?17 IS NULL OR EXISTS (SELECT 1 FROM member WHERE organizationId=?17 AND userId=?1 AND role IN ('owner','admin')))`;
  const ownedByInstance = !!input.instanceId;
  const ownedByOrganization = !!input.organizationId;
  const sqls = [
    `INSERT INTO data_resources(id,owner_kind,owner_id,billing_user_id,billing_organization_id,lifecycle,lifecycle_instance_id,protocol_ref,backend_kind,display_name,listing_mode,protocol_operations_json)
      SELECT ?5,'${ownedByInstance ? "instance" : "user"}',${ownedByInstance ? "?12" : "?1"},?1,?17,
      '${ownedByInstance ? "instance_bound" : "independent"}',${ownedByInstance ? "?12" : "NULL"},?15,'document',?8,'${personal || ownedByOrganization ? "internal" : "listed"}',?16 WHERE ${permitted}`,
    `INSERT INTO data_document_revisions(id,resource_id,revision,generation,document_json,content_digest,byte_size,created_by_user_id)
      SELECT ?6,?5,1,0,?9,?10,?11,?1 WHERE EXISTS (SELECT 1 FROM data_resources WHERE id=?5)`,
    `INSERT INTO data_document_heads(resource_id,head_revision_id) SELECT ?5,?6 WHERE EXISTS (SELECT 1 FROM data_resources WHERE id=?5)`,
    `INSERT INTO data_resource_grants(id,resource_id,subject_kind,subject_id,can_read,can_write,can_connect,can_manage,granted_by_user_id)
      SELECT ?7,?5,'user',?1,1,1,1,1,?1 WHERE EXISTS (SELECT 1 FROM data_resources WHERE id=?5)`,
  ];
  if (ownedByOrganization)
    sqls.push(
      `INSERT INTO data_resource_organization_owners(resource_id,organization_id,created_by_user_id)
    SELECT ?5,?17,?1 WHERE EXISTS (SELECT 1 FROM data_resources WHERE id=?5)`,
      // Ownership alone is not an Instance capability. The creating admin also
      // issues the organization grant that member bindings are authorized by;
      // it can be narrowed or revoked without changing ownership.
      `INSERT INTO data_resource_organization_grants(id,resource_id,organization_id,can_read,can_write,can_connect,granted_by_user_id)
    SELECT ?18,?5,?17,1,1,1,?1 WHERE EXISTS (SELECT 1 FROM data_resources WHERE id=?5)
      AND EXISTS (SELECT 1 FROM data_resource_organization_owners WHERE resource_id=?5)`,
    );
  if (ownedByInstance)
    sqls.push(`INSERT INTO data_resource_grants(id,resource_id,subject_kind,subject_id,can_read,can_write,can_connect,granted_by_user_id)
    SELECT ?7||'_audience',?5,'instance',?12,1,1,1,?1 WHERE EXISTS (SELECT 1 FROM data_resources WHERE id=?5)`);
  if (personal)
    sqls.push(`INSERT INTO data_personal_slots(instance_id,user_id,slot,resource_id,approved_schema_id)
    SELECT ?12,?1,?14,?5,?13 WHERE EXISTS (SELECT 1 FROM data_resources WHERE id=?5)`);
  // Numbered parameters are shared; SQLite accepts unused lower numbered slots
  // but not extra trailing bindings, so pad every statement with a params CTE.
  await db.batch(
    sqls.map((sql) =>
      db
        .prepare(
          `WITH inputs AS (SELECT ${params.map((_, i) => `?${i + 1}`).join(",")}) ${sql}`,
        )
        .bind(...params),
    ),
  );
  if (personal) return resolvePersonalResource(db, actor, personal);
  return readResourceDocument(db, {
    ...actor,
    kind: "resource",
    resourceId: id,
  });
}

export interface CreateRemoteResourceInput {
  relayOriginId: string;
  remoteResourceId: string;
  /** The origin's protocol label; Ports match Resources by equality on it. */
  protocol: string;
  displayName?: string;
}

/** A Resource id from the origin is opaque here: bound it, do not parse it. */
const remoteResourceIdShape = /^[A-Za-z0-9._:-]{1,200}$/;

/**
 * Adopt a Coordinator Resource as a hosted pointer (D-3).
 *
 * Only the pointer is hosted: `data_resources` plus the owner's self-grant, and
 * nothing in the document/revision/head/receipt/personal-slot tables (the 0415
 * triggers refuse those even from raw SQL). The origin's head is read once, so
 * the returned shape is the same snapshot a hosted create returns but with the
 * ORIGIN's revision/generation/digest; if the origin cannot answer, nothing is
 * created and the caller gets 502 data_authority_unavailable.
 */
export async function createRemoteResource(
  db: D1Database,
  actor: ResourceActor,
  input: CreateRemoteResourceInput,
): Promise<RemoteResourceSnapshot> {
  if (!protocolRef.safeParse(input.protocol).success)
    throw new DataResourceError("unsupported_data_protocol", 422);
  const remoteResourceId = input.remoteResourceId.trim();
  if (!remoteResourceIdShape.test(remoteResourceId))
    throw new DataResourceError("invalid_remote_resource_id", 400);
  if (input.displayName !== undefined && input.displayName.length > 200)
    throw new DataResourceError("invalid_display_name", 400);
  const { target, snapshot } = await remoteOriginHead(db, actor.userId, {
    relay_origin_id: input.relayOriginId,
    remote_resource_id: remoteResourceId,
    protocol: input.protocol,
  });
  const displayName = input.displayName?.trim() || snapshot.display_name;
  const id = resourceId();
  const grantId = recordId("dgrant");
  const auth = authenticatedActorSql(actor);
  const params = [
    ...auth.params,
    id,
    input.protocol,
    displayName,
    target.origin_id,
    remoteResourceId,
    grantId,
  ];
  const insert = (sql: string) =>
    db
      .prepare(
        `WITH inputs AS (SELECT ${params.map((_, i) => `?${i + 1}`).join(",")}) ${sql}`,
      )
      .bind(...params);
  const results = await db.batch([
    // One hosted pointer per origin Resource: the unique index backs this guard.
    insert(`INSERT INTO data_resources(id,owner_kind,owner_id,billing_user_id,lifecycle,protocol_ref,backend_kind,display_name,listing_mode,authority_kind,relay_origin_id,remote_resource_id)
      SELECT ?5,'user',?1,?1,'independent',?6,'document',?7,'listed','relay',?8,?9
      WHERE ${auth.sql} AND NOT EXISTS (SELECT 1 FROM data_resources WHERE authority_kind='relay'
        AND relay_origin_id=?8 AND remote_resource_id=?9 AND status='active')`),
    insert(`INSERT INTO data_resource_grants(id,resource_id,subject_kind,subject_id,can_read,can_write,can_connect,can_manage,granted_by_user_id)
      SELECT ?10,?5,'user',?1,1,1,1,1,?1 WHERE EXISTS (SELECT 1 FROM data_resources WHERE id=?5)`),
  ]);
  if ((results[0]?.meta.changes ?? 0) === 0) {
    // Either the actor failed the authentication predicate or this origin
    // Resource already has a live pointer; they are different answers.
    const existing = await db
      .prepare(
        "SELECT id FROM data_resources WHERE authority_kind='relay' AND relay_origin_id=? AND remote_resource_id=? AND status='active'",
      )
      .bind(target.origin_id, remoteResourceId)
      .first<{ id: string }>();
    if (existing)
      throw new DataResourceError("remote_resource_already_linked", 409);
    throw new DataResourceError("data_resource_unavailable", 404);
  }
  return {
    resource_id: id,
    authority: "relay",
    relay_origin_id: target.origin_id,
    remote_resource_id: remoteResourceId,
    head_source: "origin",
    protocol: input.protocol,
    display_name: displayName,
    revision_id: originRevisionId(remoteResourceId, snapshot.revision),
    revision: snapshot.revision,
    generation: snapshot.generation,
    content_digest: snapshot.content_digest,
    byte_size: snapshot.byte_size,
    document: snapshot.document,
    actor_fence: await actorFence(actor),
    access: {
      resource_epoch: 0,
      grant_id: grantId,
      grant_epoch: 0,
      binding_id: null,
      binding_epoch: 0,
      instance_epoch: 0,
      schema_id: null,
    },
  };
}

export async function personalResourceContext(
  db: D1Database,
  actor: ResourceActor,
  input: { instanceId: string; schemaId: string; slot: string },
): Promise<ResourceContext> {
  slotName.parse(input.slot);
  const row = await db
    .prepare(
      "SELECT resource_id FROM data_personal_slots WHERE instance_id=? AND user_id=? AND slot=?",
    )
    .bind(input.instanceId, actor.userId, input.slot)
    .first<{ resource_id: string }>();
  if (!row) throw new DataResourceError("personal_data_not_opened", 404);
  return {
    ...actor,
    kind: "personal",
    resourceId: row.resource_id,
    instanceId: input.instanceId,
    schemaId: input.schemaId,
    personalSlot: input.slot,
  };
}
export async function resolvePersonalResource(
  db: D1Database,
  actor: ResourceActor,
  input: { instanceId: string; schemaId: string; slot: string },
) {
  return readResourceDocument(
    db,
    await personalResourceContext(db, actor, input),
  );
}
export async function openPersonalResource(
  db: D1Database,
  actor: ResourceActor,
  input: { instanceId: string; schemaId: string; slot: string },
) {
  try {
    return await resolvePersonalResource(db, actor, input);
  } catch (e) {
    if (
      !(e instanceof DataResourceError) ||
      e.code !== "personal_data_not_opened"
    )
      throw e;
    return createResource(db, actor, {
      displayName: input.slot,
      // `personalData` is the JSON document adapter defined by the v0 host
      // contract. It is not an authored Data Port, so there is no Port
      // protocol to infer from the slot name.
      protocol: JSON_DOCUMENT_PROTOCOL,
      personal: input,
    });
  }
}
