import {
  DataResourceError,
  type ResourceActor,
  type ResourceContext,
  type ResourceFence,
  type ResourceOperation,
} from "./contract";
import {
  organizationInstanceAccessEnabled,
  organizationInstanceUseSql,
} from "./instance_access";

/** Matches existing mayUse, including its owner fallback only when no member row exists. */
const instanceMembershipSql = (instance: string, user: string) => `EXISTS (
  SELECT 1 FROM compute_instances mi LEFT JOIN compute_instance_members mm
    ON mm.instance_id=mi.id AND mm.user_id=${user}
  WHERE mi.id=${instance} AND mi.status='active'
    AND (mm.role IN ('owner','editor') OR (mm.role IS NULL AND mi.owner_user_id=${user}))
)`;

/**
 * May this person use this Instance's data?
 *
 * The base rule is per-Instance membership (the owner, or an editor member).
 * A self-hosted installation also admits a current member of the organization
 * the Instance is shared with; that policy is installed by
 * `selfhost/server.mjs` and stays off everywhere else, so a hosted
 * deployment's SQL does not change.
 */
export const instanceUseSql = (instance: string, user: string) =>
  `(${instanceMembershipSql(instance, user)}${
    organizationInstanceAccessEnabled()
      ? ` OR ${organizationInstanceUseSql(instance, user)}`
      : ""
  })`;

export interface AuthorizedResource {
  id: string;
  owner_kind: "user" | "instance";
  owner_id: string;
  billing_user_id: string;
  lifecycle: "independent" | "instance_bound";
  lifecycle_instance_id: string | null;
  protocol_ref: string;
  backend_kind: string;
  display_name: string | null;
  listing_mode: string;
  status: string;
  access_epoch: number;
  created_at: string;
  updated_at: string;
  grant_id: string | null;
  grant_epoch: number;
  binding_id: string | null;
  binding_epoch: number;
  instance_epoch: number;
  approved_schema_id: string | null;
  /** Added by 0415: 'hosted' keeps the local document; 'relay' is a pointer. */
  authority_kind: "hosted" | "relay";
  relay_origin_id: string | null;
  remote_resource_id: string | null;
}

export function authenticatedActorSql(
  actor: ResourceActor,
  nowMs = Date.now(),
) {
  // The verified session ID may come from Better Auth or the device resolver.
  // Recheck its store on every operation, including delayed commits and sockets.
  // This fragment uses ?1=user, ?2=session, ?3=nowMs, ?4=connection.
  return {
    params: [
      actor.userId,
      actor.sessionId ?? null,
      nowMs,
      actor.connectionId ?? null,
    ],
    sql: `
    EXISTS (SELECT 1 FROM user WHERE id=?1)
    AND NOT EXISTS (SELECT 1 FROM account_deletions WHERE user_id=?1)
    AND (?2 IS NULL
      OR EXISTS (SELECT 1 FROM session WHERE id=?2 AND userId=?1 AND expiresAt>unixepoch('now')*1000)
      OR EXISTS (SELECT 1 FROM device_sessions WHERE id=?2 AND user_id=?1
        AND revoked_at IS NULL AND datetime(expires_at)>datetime('now')))
    AND (?4 IS NULL OR EXISTS (SELECT 1 FROM mcp_oauth_connections WHERE id=?4 AND user_id=?1
      AND revoked_at IS NULL AND expires_at>unixepoch('now')))`,
  };
}

/** One shared predicate for read, commit, receipt replay and subscription.
 * Repeated SQL names are CTE columns, so every statement stays below D1's
 * 100-bind limit. The server resolves context; no resource switch is accepted
 * from a port/personal request body.
 */
export function authorizationQuery(
  context: ResourceContext,
  operation: ResourceOperation,
  fence?: ResourceFence,
  scope?: { operation?: string; forPortConnection?: true },
) {
  const actor = authenticatedActorSql(context);
  const params = [
    ...actor.params,
    context.resourceId,
    context.kind,
    context.instanceId ?? null,
    context.schemaId ?? null,
    context.bindingId ?? null,
    context.personalSlot ?? null,
    fence ? 1 : 0,
    fence?.resource_epoch ?? 0,
    fence?.grant_id ?? null,
    fence?.grant_epoch ?? 0,
    fence?.binding_id ?? null,
    fence?.binding_epoch ?? 0,
    fence?.instance_epoch ?? 0,
    fence?.schema_id ?? null,
  ];
  // SQLite rejects extra trailing bindings, so only add ?19 when the SQL uses it.
  if (scope?.operation !== undefined) params.push(scope.operation);
  // A document Port may read/replace the whole JSON document. An operation
  // Port may only invoke operations the Port lists; in both cases the effective
  // grant must list the operation (?19), so a consumer such as Calendar can
  // never fall back to a full-document read. A producer keeps using its own
  // document Port for its declared operations (it already owns the document).
  const portScope =
    scope?.operation === undefined
      ? "AND t.port_scope_mode='document'"
      : [
          "AND (t.port_scope_mode='document' OR (t.port_scope_mode='operations'",
          " AND EXISTS (SELECT 1 FROM compute_schema_data_port_operations o",
          "  WHERE o.schema_id=t.approved_schema_id AND o.port_name=t.binding_port AND o.operation=?19)))",
          "AND EXISTS (SELECT 1 FROM data_resource_operation_grants og",
          " WHERE og.resource_id=t.id AND og.grant_id=t.grant_id AND og.operation=?19)",
        ].join("\n");
  // A document grant and an operations grant are different capabilities. A
  // document access (read/write/export) requires the whole active grant chain to
  // be document-scoped; an operation requires every ancestor to be
  // operations-scoped AND to list the same operation, so a child grant can never
  // be broader than its parent.
  // The connection query checks the grant against the target Port.
  const grantScope = scope?.forPortConnection
    ? ""
    : scope?.operation === undefined
      ? "AND NOT EXISTS (SELECT 1 FROM grant_chain WHERE scope_kind<>'document')"
      : [
          "AND NOT EXISTS (",
          "  SELECT 1 FROM grant_chain gc WHERE gc.scope_kind<>'operations'",
          "  OR NOT EXISTS (SELECT 1 FROM data_resource_operation_grants og2",
          "    WHERE og2.resource_id=?5 AND og2.grant_id=gc.id AND og2.operation=?19)",
          ")",
        ].join("\n");
  const bit = `can_${operation}`;
  const readOrWrite = operation === "read" || operation === "write";
  // An organization-owned Resource is authorized only for a CURRENT member of
  // the owning organization. This is a separate conjunct (not folded into the
  // organization grant or the binding checks) because the storage owner also
  // keeps a personal grant — repository.ts writes one for the creator — and
  // `is_owner` falls back to that same storage owner: either would otherwise
  // keep authorizing a member who was removed. A Resource with no
  // data_resource_organization_owners row is untouched, so user-owned
  // Resources keep their existing owner/personal-grant semantics.
  const organizationMembership = `AND (
    NOT EXISTS (SELECT 1 FROM data_resource_organization_owners oo WHERE oo.resource_id=t.id)
    OR EXISTS (SELECT 1 FROM data_resource_organization_owners oo
      JOIN member om ON om.organizationId=oo.organization_id AND om.userId=ctx.actor
      WHERE oo.resource_id=t.id))`;
  const sql = `WITH RECURSIVE
    ctx AS (SELECT ?1 AS actor, ?5 AS resource_id, ?6 AS kind, ?7 AS instance_id,
      ?8 AS schema_id, ?9 AS binding_id, ?10 AS personal_slot),
    target AS (
      SELECT r.*, g.id AS grant_id, COALESCE(g.grant_epoch,0) AS grant_epoch,
        b.id AS binding_id, COALESCE(b.binding_epoch,0) AS binding_epoch,
        COALESCE(i.data_access_epoch,0) AS instance_epoch,
        CASE WHEN ctx.kind='personal' THEN ps.approved_schema_id ELSE b.approved_schema_id END AS approved_schema_id,
        b.status AS binding_status, b.scope AS binding_scope, b.user_id AS binding_user_id, b.max_access AS binding_access,
        p.scope AS port_scope, p.protocol_ref AS port_protocol, p.max_access AS port_access,
        og.id AS org_grant_id, og.can_read AS org_can_read, og.can_write AS org_can_write,
        og.can_connect AS org_can_connect, og.can_manage AS org_can_manage,
        b.port_name AS binding_port, COALESCE(pscope.scope_mode,'document') AS port_scope_mode,
        i.current_schema_id, i.status AS instance_status,
        ps.resource_id AS personal_resource_id,
        g.subject_kind AS grant_subject_kind, g.subject_id AS grant_subject_id,
        ((r.owner_kind='user' AND r.owner_id=ctx.actor) OR (r.owner_kind='instance' AND EXISTS
          (SELECT 1 FROM compute_instances oi WHERE oi.id=r.owner_id AND oi.owner_user_id=ctx.actor AND oi.status='active'))
          OR EXISTS (SELECT 1 FROM data_resource_organization_owners oo
            JOIN member om ON om.organizationId=oo.organization_id AND om.userId=ctx.actor
            WHERE oo.resource_id=r.id)) AS is_owner
      FROM data_resources r CROSS JOIN ctx
      LEFT JOIN compute_instances i ON i.id=ctx.instance_id
      LEFT JOIN instance_data_bindings b ON b.id=ctx.binding_id AND b.resource_id=r.id AND b.instance_id=i.id
      LEFT JOIN compute_schema_data_ports p ON p.schema_id=b.approved_schema_id AND p.port_name=b.port_name
      LEFT JOIN compute_schema_data_port_scopes pscope ON pscope.schema_id=p.schema_id AND pscope.port_name=p.port_name
      LEFT JOIN data_personal_slots ps ON ps.instance_id=i.id AND ps.user_id=ctx.actor AND ps.slot=ctx.personal_slot
      LEFT JOIN data_resource_organization_grants og ON og.resource_id=r.id AND og.status='active'
        AND EXISTS (SELECT 1 FROM member om WHERE om.organizationId=og.organization_id AND om.userId=ctx.actor)
      LEFT JOIN data_resource_grants g ON g.id=CASE WHEN ctx.kind='binding' THEN b.parent_grant_id ELSE
        (SELECT dg.id FROM data_resource_grants dg WHERE dg.resource_id=r.id AND dg.subject_kind='user'
          AND dg.subject_id=ctx.actor AND dg.status='active' LIMIT 1) END
      WHERE r.id=ctx.resource_id
    ),
    grant_chain(id,parent_id,status,permission,connect,scope_kind,depth,path) AS (
      SELECT g.id,g.parent_grant_id,g.status,g.${bit},g.can_connect,g.scope_kind,0,','||g.id||','
        FROM data_resource_grants g JOIN target t ON g.id=t.grant_id
      UNION ALL
      SELECT g.id,g.parent_grant_id,g.status,g.${bit},g.can_connect,g.scope_kind,c.depth+1,c.path||g.id||','
        FROM grant_chain c JOIN data_resource_grants g ON g.id=c.parent_id AND g.resource_id=?5
        WHERE c.depth<31 AND instr(c.path,','||g.id||',')=0
    ),
    valid_grant AS (SELECT 1 WHERE EXISTS (SELECT 1 FROM grant_chain WHERE parent_id IS NULL)
      AND NOT EXISTS (SELECT 1 FROM grant_chain WHERE status<>'active' OR permission<>1
        OR (?6='binding' AND connect<>1))
      ${grantScope}),
    authorized AS (
      SELECT t.* FROM target t CROSS JOIN ctx WHERE ${actor.sql}
      AND t.status='active'
      ${organizationMembership}
      ${operation === "manage" ? `AND (NOT EXISTS (SELECT 1 FROM data_resource_organization_owners oo WHERE oo.resource_id=t.id) OR EXISTS (SELECT 1 FROM data_resource_organization_owners oo JOIN member ma ON ma.organizationId=oo.organization_id AND ma.userId=ctx.actor AND ma.role IN ('owner','admin') WHERE oo.resource_id=t.id))` : ""}
      AND (t.lifecycle='independent' OR EXISTS (SELECT 1 FROM compute_instances li
        WHERE li.id=t.lifecycle_instance_id AND li.status='active'))
      AND (
        (ctx.kind='resource' AND ctx.instance_id IS NULL AND ctx.binding_id IS NULL
          AND (t.is_owner OR EXISTS (SELECT 1 FROM valid_grant)
            ${readOrWrite ? `OR (t.owner_kind='instance' AND ${instanceUseSql("t.owner_id", "ctx.actor")})` : ""}
            OR (t.org_grant_id IS NOT NULL AND t.org_can_${operation}=1)))
        OR (ctx.kind='personal' AND t.owner_kind='user' AND t.owner_id=ctx.actor
          AND t.personal_resource_id=t.id AND t.approved_schema_id=t.current_schema_id
          AND ctx.schema_id=t.current_schema_id AND ${instanceUseSql("ctx.instance_id", "ctx.actor")})
        OR (ctx.kind='binding' AND t.binding_status='active'
          AND t.approved_schema_id=t.current_schema_id AND ctx.schema_id=t.current_schema_id
          AND t.port_protocol=t.protocol_ref AND t.port_scope=t.binding_scope
          AND ${instanceUseSql("ctx.instance_id", "ctx.actor")}
          AND ((t.binding_scope='user' AND t.binding_user_id=ctx.actor AND t.grant_subject_kind='user' AND t.grant_subject_id=ctx.actor)
            OR (t.binding_scope='instance' AND t.binding_user_id IS NULL AND t.grant_subject_kind='instance' AND t.grant_subject_id=ctx.instance_id))
          -- An organization-owned Resource stays reachable through a binding only
          -- while the acting person is still a member and the organization grant
          -- is still active. The instance grant alone must not outlive either.
          AND (NOT EXISTS (SELECT 1 FROM data_resource_organization_owners oo WHERE oo.resource_id=t.id)
            OR EXISTS (SELECT 1 FROM data_resource_organization_owners oo
              JOIN member mo ON mo.organizationId=oo.organization_id AND mo.userId=ctx.actor
              JOIN data_resource_organization_grants ogr ON ogr.resource_id=t.id
                AND ogr.organization_id=oo.organization_id AND ogr.status='active'
              WHERE oo.resource_id=t.id))
          AND EXISTS (SELECT 1 FROM valid_grant)
          ${operation === "write" ? "AND t.port_access='read_write' AND t.binding_access='read_write'" : ""}
          ${operation === "manage" || operation === "connect" ? "AND 0" : ""}
          ${portScope})
      )
      AND (?4 IS NULL OR (ctx.kind='binding' AND EXISTS (SELECT 1 FROM mcp_oauth_connections mc WHERE mc.id=?4 AND instr(' '||mc.scopes||' ',' apps:read ')>0 ${operation === "write" ? "AND instr(' '||mc.scopes||' ',' apps:write ')>0" : ""}) AND EXISTS (SELECT 1 FROM mcp_instance_permissions mp
        WHERE mp.user_id=ctx.actor AND mp.instance_id=ctx.instance_id AND mp.revoked_at IS NULL
        AND mp.access_level IN (${operation === "write" ? "'write','full'" : "'read','write','full'"}))))
      AND (?11=0 OR (t.access_epoch=?12 AND t.grant_id IS ?13 AND t.grant_epoch=?14
        AND t.binding_id IS ?15 AND t.binding_epoch=?16 AND t.instance_epoch=?17
        AND t.approved_schema_id IS ?18))
    )`;
  return {
    params,
    sql,
    prepare: (db: D1Database, tail: string) =>
      db.prepare(`${sql} ${tail}`).bind(...params),
  };
}

/**
 * Authorize a Protocol operation through an operation-only Port. The base
 * capability still comes from the same predicate (read or write access), and
 * the operation must be listed by both the Port and the effective grant.
 */
export async function authorizeResourceOperation(
  db: D1Database,
  context: ResourceContext,
  operation: string,
  access: "read" | "write" = "write",
) {
  const query = authorizationQuery(context, access, undefined, { operation });
  const resource = await query
    .prepare(db, "SELECT * FROM authorized")
    .first<AuthorizedResource>();
  if (!resource) throw new DataResourceError("data_resource_unavailable", 404);
  return resource;
}

export async function authorizeResource(
  db: D1Database,
  context: ResourceContext,
  operation: ResourceOperation,
) {
  const query = authorizationQuery(context, operation);
  const resource = await query
    .prepare(db, "SELECT * FROM authorized")
    .first<AuthorizedResource>();
  if (!resource) throw new DataResourceError("data_resource_unavailable", 404);
  return resource;
}
export const fenceOf = (r: AuthorizedResource): ResourceFence => ({
  resource_epoch: r.access_epoch,
  grant_id: r.grant_id,
  grant_epoch: r.grant_epoch,
  binding_id: r.binding_id,
  binding_epoch: r.binding_epoch,
  instance_epoch: r.instance_epoch,
  schema_id: r.approved_schema_id,
});
