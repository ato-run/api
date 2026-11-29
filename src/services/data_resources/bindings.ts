import { z } from "zod";
import {
  authenticatedActorSql,
  authorizationQuery,
  instanceUseSql,
} from "./authorize";
import {
  DataResourceError,
  recordId,
  slotName,
  type ResourceActor,
  type ResourceContext,
} from "./contract";
import { readResourceDocument } from "./documents";
import { mutateResource } from "./operations";
import { selfhostOrganizationOwners } from "./organization_ownership";
export const bindingRequest = z
  .object({
    resource_id: z.string().min(1).max(200),
    schema_id: z.string().min(1).max(200),
    access: z.enum(["read", "read_write"]),
    expected_epoch: z.number().int().nonnegative(),
    audience_confirmation: z.literal("SHARE_WITH_INSTANCE").optional(),
  })
  .strict();
type Requirement = {
  port_name: string;
  protocol_ref: string;
  scope: "user" | "instance";
  max_access: "read" | "read_write";
  required: number;
  scope_mode: "document" | "operations";
};
/** One Resource row a Port could bind, in the shape the chooser renders. */
type CandidateResource = {
  resource_id: string;
  display_name: string | null;
  protocol_ref: string;
  owner_kind: string;
  /** Present when the listing could tell the organization from the storage
   *  owner: a self-hosted installation records the organization's shared
   *  Resource in its own relation. */
  owner_id?: string;
  access_epoch: number;
  byte_size: number;
  revision: number;
  authority_kind: "hosted" | "relay";
};

// Personal storage must remain private even if the owner also has access to
// shared boards. Apply the same restriction when listing and when committing.
export function privateBoardResourceSql(resource: string, user: string, instance: string, schema: string) {
  return `${resource}.owner_kind='user' AND ${resource}.owner_id=${user}
    AND ${resource}.lifecycle='independent'
    AND ${resource}.authority_kind='hosted' AND ${resource}.backend_kind='document'
    AND (${resource}.listing_mode='listed' OR EXISTS (
      SELECT 1 FROM data_personal_slots s WHERE s.resource_id=${resource}.id
        AND s.instance_id=${instance} AND s.user_id=${user} AND s.slot='tasks'
    ))
    AND NOT EXISTS (SELECT 1 FROM data_resource_grants g
      WHERE g.resource_id=${resource}.id AND g.status='active'
        AND (g.subject_kind<>'user' OR g.subject_id<>${user}))
    AND NOT EXISTS (SELECT 1 FROM data_resource_organization_grants g
      WHERE g.resource_id=${resource}.id AND g.status='active')
    AND NOT EXISTS (SELECT 1 FROM data_resource_organization_owners o WHERE o.resource_id=${resource}.id)
    AND EXISTS (SELECT 1 FROM data_document_heads h WHERE h.resource_id=${resource}.id)
    AND EXISTS (SELECT 1 FROM data_resource_grants g WHERE g.resource_id=${resource}.id
      AND g.subject_kind='user' AND g.subject_id=${user} AND g.status='active'
      AND g.parent_grant_id IS NULL AND g.can_read=1 AND g.can_write=1 AND g.can_connect=1)
    AND NOT EXISTS (SELECT 1 FROM instance_data_bindings b
      WHERE b.resource_id=${resource}.id AND b.port_name='shared_tasks')
    AND NOT EXISTS (SELECT 1 FROM instance_data_migrations m
      WHERE m.resource_id=${resource}.id AND (m.instance_id<>${instance} OR m.user_id<>${user}))
    AND (${resource}.protocol_operations_json IS NULL OR NOT EXISTS (
      SELECT 1 FROM compute_schema_data_port_operations op
      LEFT JOIN data_protocol_operations def
        ON def.protocol_ref=${resource}.protocol_ref AND def.operation=op.operation
      WHERE op.schema_id=${schema} AND op.port_name='tasks'
        AND (def.implementation_digest IS NULL OR def.implementation_digest IS NOT
          json_extract(${resource}.protocol_operations_json, '$."' || op.operation || '"'))
    ))`;
}
/**
 * SQL: this per-user Grant is a MIRROR of an active organization Grant, the
 * viewer is a current member of the organization that OWNS the Resource, and
 * that organization Grant allows the requested access.
 *
 * A mirror is materialized once per (Resource, person), and the active-subject
 * index does not allow a second one: every Binding for that person attaches to
 * the SAME grant row, and its operation allowlist is therefore shared by every
 * App that ever connected the Resource. A later App's Port can legitimately
 * declare operations the first App's Port did not. The organization Grant is a
 * document-level grant of the whole Resource, so it already permits them, and
 * what each APP may invoke is still bounded by its own Binding's Port operation
 * list at authorization time — the grant is the shared ceiling, not the
 * per-App decision. This predicate only says the organization Grant the mirror
 * materializes allows the candidate Port; the Port and Binding checks stay
 * where they are. (The owning organization of an organization-owned Resource is
 * already required by authorization's own membership conjunct, so it is not
 * repeated here.)
 *
 * `grant` is the SQL row holding the per-user Grant (its `id` is read here;
 * it may be a table alias or the grant_chain CTE, which does not carry the
 * mirror pointer itself), `resource` is the SQL expression of the Resource the
 * grant is for, and `viewer` / `access` are the SQL parameters holding the
 * user id and 'read' | 'read_write'.
 */
function organizationMirrorAllowsSql(
  grant: string,
  resource: string,
  viewer: string,
  access: string,
): string {
  return `EXISTS (
  SELECT 1 FROM data_resource_grants mg
    JOIN data_resource_organization_grants mog ON mog.id=mg.mirrors_organization_grant_id
    JOIN member mm ON mm.organizationId=mog.organization_id AND mm.userId=${viewer}
  WHERE mg.id=${grant}.id AND mg.resource_id=${resource} AND mg.status='active'
    AND mog.resource_id=mg.resource_id AND mog.status='active'
    AND mog.can_read=1 AND mog.can_connect=1
    AND (${access}='read' OR mog.can_write=1)
)`;
}
export async function dataRequirements(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
) {
  const auth = authenticatedActorSql(actor);
  const target = await db
    .prepare(
      `WITH inputs AS(SELECT ?3) SELECT i.current_schema_id AS schema_id,i.data_access_epoch AS instance_epoch
 FROM compute_instances i WHERE i.id=?5 AND ${auth.sql} AND ${instanceUseSql("i.id", "?1")}`,
    )
    .bind(...auth.params, instanceId)
    .first<{ schema_id: string; instance_epoch: number }>();
  if (!target) throw new DataResourceError("data_instance_unavailable", 404);
  const ports = (
    await db
      .prepare(
        "SELECT p.port_name,p.protocol_ref,p.scope,p.max_access,p.required,COALESCE(s.scope_mode,'document') AS scope_mode FROM compute_schema_data_ports p LEFT JOIN compute_schema_data_port_scopes s ON s.schema_id=p.schema_id AND s.port_name=p.port_name WHERE p.schema_id=? ORDER BY p.port_name",
      )
      .bind(target.schema_id)
      .all<Requirement>()
  ).results;
  // Declared operations are shown and enforced for operation-only Ports.
  const portOperations = new Map<string, string[]>();
  for (const row of (
    await db
      .prepare(
        "SELECT port_name, operation FROM compute_schema_data_port_operations WHERE schema_id=? ORDER BY port_name, operation",
      )
      .bind(target.schema_id)
      .all<{ port_name: string; operation: string }>()
  ).results)
    portOperations.set(row.port_name, [
      ...(portOperations.get(row.port_name) ?? []),
      row.operation,
    ]);
  const requirements = await Promise.all(
    ports.map(async (p) => {
      // `binding_epoch` is selected below and the first-party client requires
      // it to disconnect, so it belongs in the shape too.
      let binding: null | {
        id: string;
        resource_id: string;
        display_name: string | null;
        max_access: string;
        binding_epoch: number;
      } = null;
      try {
        const ctx = await portContext(
          db,
          actor,
          instanceId,
          target.schema_id,
          p.port_name,
        );
        // An operation-only Port has no document read capability, so the
        // document predicate resolves nothing by design. Display resolution
        // checks the binding row and the grant instead; every operation still
        // re-authorizes through its own predicate.
        binding =
          p.scope_mode === "operations"
            ? await db
                .prepare(
                  `SELECT b.id AS id,b.resource_id,r.display_name,b.max_access AS max_access,b.binding_epoch
                    FROM instance_data_bindings b JOIN data_resources r ON r.id=b.resource_id
                    JOIN data_resource_grants g ON g.id=b.parent_grant_id
                    WHERE b.instance_id=? AND b.port_name=? AND b.approved_schema_id=? AND b.status='active'
                      AND ((b.scope='user' AND b.user_id=?) OR b.scope='instance')
                      AND r.status='active' AND g.status='active' AND g.can_read=1 LIMIT 1`,
                )
                .bind(instanceId, p.port_name, target.schema_id, actor.userId)
                .first()
            : await authorizationQuery(ctx, "read")
                .prepare(
                  db,
                  "SELECT binding_id AS id,id AS resource_id,display_name,binding_access AS max_access,binding_epoch FROM authorized",
                )
                .first();
      } catch (e) {
        if (!(e instanceof DataResourceError)) throw e;
      }
      return {
        ...p,
        required: !!p.required,
        operations: portOperations.get(p.port_name) ?? [],
        binding,
      };
    }),
  );
  const personalSlots = (
    await db
      .prepare(
        `WITH inputs AS(SELECT ?3) SELECT ps.slot,ps.resource_id,r.display_name,r.access_epoch,ps.approved_schema_id FROM data_personal_slots ps JOIN data_resources r ON r.id=ps.resource_id WHERE ps.instance_id=?5 AND ps.user_id=?1 AND r.status='active' AND ${auth.sql} AND ${instanceUseSql("?5", "?1")} ORDER BY ps.slot`,
      )
      .bind(...auth.params, instanceId)
      .all()
  ).results;
  return {
    ...target,
    personal_slots: personalSlots.map((p) => ({
      ...p,
      needs_approval: p.approved_schema_id !== target.schema_id,
    })),
    requirements,
    ready: requirements.every((p) => !p.required || p.binding !== null),
  };
}
/** Resolution is not an authorization grant: the read/commit rechecks this context. */
export async function portContext(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  schemaId: string,
  portName: string,
): Promise<ResourceContext> {
  slotName.parse(portName);
  const row = await db
    .prepare(
      `SELECT b.id,b.resource_id FROM instance_data_bindings b JOIN compute_schema_data_ports p ON p.schema_id=b.approved_schema_id AND p.port_name=b.port_name
 WHERE b.instance_id=? AND b.port_name=? AND b.approved_schema_id=? AND b.status='active'
 AND ((b.scope='user' AND b.user_id=?) OR b.scope='instance') LIMIT 1`,
    )
    .bind(instanceId, portName, schemaId, actor.userId)
    .first<{ id: string; resource_id: string }>();
  if (!row) throw new DataResourceError("data_port_not_connected", 409);
  return {
    ...actor,
    kind: "binding",
    instanceId,
    schemaId,
    bindingId: row.id,
    resourceId: row.resource_id,
  };
}
export async function readDataPort(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  schemaId: string,
  port: string,
) {
  return readResourceDocument(
    db,
    await portContext(db, actor, instanceId, schemaId, port),
  );
}
export async function mutateDataPort(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  schemaId: string,
  port: string,
  input: Parameters<typeof mutateResource>[2],
) {
  return mutateResource(
    db,
    await portContext(db, actor, instanceId, schemaId, port),
    input,
  );
}
function candidateQuery(
  actor: ResourceActor,
  instanceId: string,
  portName: string,
  input: z.infer<typeof bindingRequest>,
  privateBoard = false,
) {
  const q = authorizationQuery(
    { ...actor, kind: "resource", resourceId: input.resource_id },
    input.access === "read_write" ? "write" : "read",
    undefined,
    { forPortConnection: true },
  );
  const sql = `${q.sql}, candidate AS (SELECT a.*,p.scope,p.max_access FROM authorized a JOIN compute_instances ci ON ci.id=?19
 JOIN compute_schema_data_ports p ON p.schema_id=ci.current_schema_id AND p.port_name=?20
 LEFT JOIN compute_schema_data_port_scopes s ON s.schema_id=p.schema_id AND s.port_name=p.port_name
 WHERE ci.current_schema_id=?21 AND ${instanceUseSql("ci.id", "?1")} AND a.protocol_ref=p.protocol_ref AND a.backend_kind='document'
 AND (?22='read' OR p.max_access='read_write') AND a.access_epoch=?23
 ${privateBoard ? `AND ${privateBoardResourceSql("a", "?1", "?19", "?21")}` : ""}
 AND ((p.scope='user' AND EXISTS(SELECT 1 FROM data_resource_grants g WHERE g.id=a.grant_id AND g.subject_kind='user' AND g.subject_id=?1 AND g.status='active' AND g.can_read=1 AND g.can_connect=1 AND (?22='read' OR g.can_write=1)
   AND (g.mirrors_organization_grant_id IS NULL OR ${organizationMirrorAllowsSql("g", "a.id", "?1", "?22")}))
 AND NOT EXISTS(SELECT 1 FROM grant_chain WHERE connect<>1)
 AND (
   NOT EXISTS(SELECT 1 FROM grant_chain WHERE scope_kind<>'document')
   OR (s.scope_mode='operations' AND EXISTS(SELECT 1 FROM valid_grant)
     AND NOT EXISTS(SELECT 1 FROM grant_chain WHERE scope_kind<>'operations')
     AND EXISTS (
       SELECT 1 FROM compute_schema_data_port_operations po
       WHERE po.schema_id=p.schema_id AND po.port_name=p.port_name
       AND NOT EXISTS (
         SELECT 1 FROM grant_chain gc WHERE NOT EXISTS (
           SELECT 1 FROM data_resource_operation_grants og
           WHERE og.resource_id=a.id AND og.grant_id=gc.id AND og.operation=po.operation
         ) AND NOT (${organizationMirrorAllowsSql("gc", "a.id", "?1", "?22")})
       )
     ))
 )) OR (p.scope='instance' AND a.is_owner=1)))`;
  return {
    sql,
    params: [
      ...q.params,
      instanceId,
      portName,
      input.schema_id,
      input.access,
      input.expected_epoch,
    ],
  };
}
/**
 * A hosted Resource an ORGANIZATION owns that this person could bind right now.
 *
 * The candidate predicate above authorizes through a per-user Grant. An
 * organization-owned Resource has none until the first connect materializes a
 * mirror of the organization Grant, so it needs its own check: a current
 * membership (the same `member` rule authorization re-reads), an active
 * organization Grant that can read and connect (and write for a read_write
 * request — the mirror copies those bits), and no active per-user Grant that
 * would take precedence over the mirror. The document head must exist for the
 * Resource to be readable at all.
 */
async function organizationCandidate(
  db: D1Database,
  userId: string,
  protocolRef: string,
  access: "read" | "read_write",
  candidate: { id: string; access_epoch: number },
): Promise<CandidateResource | null> {
  return db
    .prepare(
      `SELECT r.id AS resource_id,r.display_name,r.protocol_ref,r.owner_kind,r.access_epoch,
         COALESCE(v.byte_size,0) AS byte_size,COALESCE(v.revision,0) AS revision,r.authority_kind
       FROM data_resources r
       JOIN data_document_heads h ON h.resource_id=r.id
       LEFT JOIN data_document_revisions v ON v.id=h.head_revision_id
       WHERE r.id=?1 AND r.status='active' AND r.protocol_ref=?2 AND r.access_epoch=?3
         AND r.authority_kind='hosted' AND r.backend_kind='document'
         AND EXISTS (SELECT 1 FROM data_resource_organization_owners oo
           JOIN member m ON m.organizationId=oo.organization_id AND m.userId=?4
           JOIN data_resource_organization_grants og ON og.resource_id=oo.resource_id
             AND og.organization_id=oo.organization_id AND og.status='active'
           WHERE oo.resource_id=r.id AND og.can_read=1 AND og.can_connect=1
             AND (?5=1 OR og.can_write=1))
         AND NOT EXISTS (SELECT 1 FROM data_resource_grants g
           WHERE g.resource_id=r.id AND g.subject_kind='user' AND g.subject_id=?4 AND g.status='active')`,
    )
    .bind(
      candidate.id,
      protocolRef,
      candidate.access_epoch,
      userId,
      access === "read_write" ? 1 : 0,
    )
    .first<CandidateResource>();
}
export async function compatibleResources(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  portName: string,
  access: "read" | "read_write",
  after = "",
) {
  const requirements = await dataRequirements(db, actor, instanceId);
  const port = requirements.requirements.find((p) => p.port_name === portName);
  if (!port || (access === "read_write" && port.max_access !== "read_write"))
    throw new DataResourceError("data_port_unavailable", 404);
  // Enumerate only the actor's directory; never expose other participants'
  // private bindings. The listed set is exactly the one this Port has always
  // offered. A user-scope Port additionally offers Resources that are
  // deliberately NOT listed: the viewer's OWN hosted Resources (a personal
  // board is internal) and hosted Resources an organization owns whose
  // organization Grant the viewer currently holds through membership. Both are
  // still checked per Resource below, so the Port only offers what it could
  // actually bind. Instance-scope Ports keep the listed-only set.
  //
  // The new rows join the SAME `r.id` ordering as the listed ones: the cursor
  // is the id of the last enumerated row of the page, so the boundary does not
  // move and the next page continues after that same id. Every Resource is
  // therefore still returned exactly once across pages.
  const userScoped = port.scope === "user";
  const ids = (
    await db
      .prepare(
        `SELECT r.id,r.access_epoch FROM data_resources r WHERE r.status='active' AND r.protocol_ref=?1 AND r.id>?2
 AND (
   (r.listing_mode='listed' AND ((r.owner_kind='user' AND r.owner_id=?3) OR (r.owner_kind='instance' AND EXISTS(SELECT 1 FROM compute_instances i WHERE i.id=r.owner_id AND i.owner_user_id=?3))
     OR EXISTS(SELECT 1 FROM data_resource_grants g WHERE g.resource_id=r.id AND g.subject_kind='user' AND g.subject_id=?3 AND g.status='active')))
   OR (?4=1 AND r.authority_kind='hosted' AND r.backend_kind='document'
     AND r.owner_kind='user' AND r.owner_id=?3)
   OR (?4=1 AND r.authority_kind='hosted' AND r.backend_kind='document' AND EXISTS(
     SELECT 1 FROM data_resource_organization_owners oo
       JOIN member m ON m.organizationId=oo.organization_id AND m.userId=?3
     WHERE oo.resource_id=r.id))
 ) ORDER BY r.id LIMIT 101`,
      )
      .bind(port.protocol_ref, after, actor.userId, userScoped ? 1 : 0)
      .all<{ id: string; access_epoch: number }>()
  ).results;
  // A candidate is a Resource the surfaced Port could bind right now. The
  // listing carries the facts the App-facing chooser shows (owner, size, head
  // revision) and whether THIS Port is already bound to it; the access epoch
  // stays because connect's fence is read from the listing on screen.
  const currentResourceId =
    port.binding && port.binding.resource_id ? port.binding.resource_id : null;
  const candidates: Array<CandidateResource & { is_current: boolean }> = [];
  for (const id of ids.slice(0, 100)) {
    const q = candidateQuery(actor, instanceId, portName, {
      resource_id: id.id,
      schema_id: requirements.schema_id,
      access,
      expected_epoch: id.access_epoch,
    });
    const candidate = await db
      .prepare(
        `${q.sql} SELECT c.id AS resource_id,c.display_name,c.protocol_ref,c.owner_kind,c.access_epoch,COALESCE(v.byte_size,0) AS byte_size,COALESCE(v.revision,0) AS revision,c.authority_kind FROM candidate c JOIN data_document_heads h ON h.resource_id=c.id LEFT JOIN data_document_revisions v ON v.id=h.head_revision_id WHERE c.authority_kind='relay' OR h.head_revision_id IS NOT NULL`,
      )
      .bind(...q.params)
      .first<CandidateResource>();
    if (candidate) {
      candidates.push({
        ...candidate,
        is_current: candidate.resource_id === currentResourceId,
      });
      continue;
    }
    if (!userScoped) continue;
    // An organization-owned Resource has no per-user Grant until the first
    // connect materializes the mirror, which is why the predicate above cannot
    // see it. Offer it only when that materialization would succeed.
    const organization = await organizationCandidate(
      db,
      actor.userId,
      port.protocol_ref,
      access,
      id,
    );
    if (organization)
      candidates.push({
        ...organization,
        is_current: organization.resource_id === currentResourceId,
      });
  }
  // Relay pointers are authorized here, not through the document-head CTE: the
  // hosted side owns the permission decision and the origin only ever sees the
  // resulting read/write. Owner or an active read+connect grant, and write needs
  // a write+connect grant; the Port ceiling still applies.
  const relayRows = (
    await db
      .prepare(
        "SELECT r.id AS resource_id,r.display_name,r.protocol_ref,r.owner_kind,r.access_epoch FROM data_resources r WHERE r.status='active' AND r.authority_kind='relay' AND r.listing_mode='listed' AND r.protocol_ref=? AND r.owner_kind='user' AND r.owner_id=? AND EXISTS(SELECT 1 FROM data_resource_grants g WHERE g.resource_id=r.id AND g.subject_kind='user' AND g.subject_id=? AND g.status='active' AND g.can_read=1 AND g.can_connect=1" +
          (access === "read_write" ? " AND g.can_write=1" : "") +
          ") AND r.id>? ORDER BY r.id LIMIT 101",
      )
      .bind(port.protocol_ref, actor.userId, actor.userId, after)
      .all<{
        resource_id: string;
        display_name: string | null;
        protocol_ref: string;
        owner_kind: string;
        access_epoch: number;
      }>()
  ).results;
  for (const row of relayRows) {
    if (candidates.some((c) => c.resource_id === row.resource_id)) continue;
    candidates.push({
      ...row,
      byte_size: 0,
      revision: 0,
      authority_kind: "relay",
      is_current: row.resource_id === currentResourceId,
    });
  }
  // A self-hosted installation records the organization's shared Resource for
  // a Port in its own relation, while the Resource row stays owned by a user.
  // Report the organization as the owner so an App files the board under the
  // team's boards. A hosted deployment installs no relation, so its candidate
  // list and every access rule behind it are unchanged.
  const owners = await selfhostOrganizationOwners(
    db,
    candidates.map((candidate) => candidate.resource_id),
  );
  for (const candidate of candidates) {
    const organizationId = owners.get(candidate.resource_id);
    if (organizationId !== undefined) {
      candidate.owner_kind = "organization";
      candidate.owner_id = organizationId;
    }
  }
  return {
    schema_id: requirements.schema_id,
    port,
    resources: candidates,
    next_cursor: ids.length > 100 ? ids[99].id : null,
  };
}
export async function connectDataPort(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  portName: string,
  input: z.infer<typeof bindingRequest>,
  options?: { connectRequestId: string } | { previousBindingId: string | null; privateBoard?: true },
) {
  bindingRequest.parse(input);
  slotName.parse(portName);
  if (actor.connectionId)
    throw new DataResourceError("first_party_consent_required", 403);
  const requestId = options && "connectRequestId" in options ? options.connectRequestId : undefined;
  const replace = options && "previousBindingId" in options ? options : undefined;
  // A Resource shared with the caller's organization has no per-user grant yet.
  // Materialize one that mirrors the organization grant, so the existing user
  // binding path (and its validation trigger) stays exactly as it is. The
  // mirror is revoked when the organization grant or the membership goes away.
  const materialize = authenticatedActorSql(actor);
  await db
    .prepare(
      `INSERT INTO data_resource_grants(id,resource_id,subject_kind,subject_id,can_read,can_write,can_connect,granted_by_user_id,mirrors_organization_grant_id)
       SELECT ?5,og.resource_id,'user',?1,og.can_read,og.can_write,og.can_connect,?1,og.id
       FROM data_resource_organization_grants og
       JOIN member m ON m.organizationId=og.organization_id AND m.userId=?1
       WHERE og.resource_id=?6 AND og.status='active' AND og.can_read=1
         AND NOT EXISTS (SELECT 1 FROM data_resource_grants g
           WHERE g.resource_id=og.resource_id AND g.subject_kind='user'
             AND g.subject_id=?1 AND g.status='active')
         AND ${materialize.sql}${
           requestId
             ? `
         AND EXISTS(SELECT 1 FROM data_connection_requests r
           WHERE r.id=?7 AND r.instance_id=?8 AND r.user_id=?1 AND r.port_name=?9
             AND r.schema_id=?10 AND r.status='pending')`
             : ""
         }`,
    )
    .bind(
      ...materialize.params,
      recordId("dgrant"),
      input.resource_id,
      ...(requestId
        ? [requestId, instanceId, portName, input.schema_id]
        : []),
    )
    .run()
    .catch(() => {
      // A concurrent connect may have inserted the mirror first; the binding
      // insert below then finds it. Any other failure surfaces there.
    });
  // An operation-only Port may only be used through operations, so its Grant
  // chain must be operations-scoped and list the same operations. The binding
  // insert below picks the active grant for the subject; these statements make
  // that grant operation-scoped before the binding is created.
  const portConfig = await db
    .prepare(
      `SELECT p.scope AS port_scope, COALESCE(s.scope_mode,'document') AS scope_mode
       FROM compute_schema_data_ports p
       LEFT JOIN compute_schema_data_port_scopes s ON s.schema_id=p.schema_id AND s.port_name=p.port_name
       WHERE p.schema_id=? AND p.port_name=?`,
    )
    .bind(input.schema_id, portName)
    .first<{
      port_scope: "user" | "instance";
      scope_mode: "document" | "operations";
    }>();
  const portOperations =
    portConfig?.scope_mode === "operations"
      ? (
          await db
            .prepare(
              "SELECT operation FROM compute_schema_data_port_operations WHERE schema_id=? AND port_name=? ORDER BY operation",
            )
            .bind(input.schema_id, portName)
            .all<{ operation: string }>()
        ).results.map((row) => row.operation)
      : [];
  if (replace && portConfig?.port_scope !== "user")
    throw new DataResourceError("data_port_unavailable", 404);
  const q = candidateQuery(actor, instanceId, portName, input, replace?.privateBoard);
  const id = recordId("dbind");
  const grantId = recordId("dgrant");
  const values = [
    ...q.params,
    id,
    grantId,
    input.audience_confirmation ?? null,
  ];
  // A request-backed approval must still be pending in the same D1 batch as
  // its binding. This prevents a concurrent denial from granting access.
  const requestGuard = requestId
    ? ` AND EXISTS(SELECT 1 FROM data_connection_requests r
        WHERE r.id=?27 AND r.instance_id=?19 AND r.user_id=?1
          AND r.port_name=?20 AND r.schema_id=?21 AND r.status='pending')`
    : "";
  if (requestId) values.push(requestId);
  if (replace) values.push(replace.previousBindingId);
  const extra = requestId || replace ? 1 : 0;
  const param = (index: number) => `?${index + extra}`;
  const prefix = `${q.sql}, consent AS(SELECT ?24,?25,?26${replace ? ",?27" : ""})${requestGuard ? `, request_guard AS (SELECT 1 WHERE 1=1${requestGuard})` : ""}`;
  const guard = requestId ? " AND EXISTS(SELECT 1 FROM request_guard)" : "";
  const subjectKind = portConfig?.port_scope ?? "user";
  const subjectIdExpression = `CASE WHEN ${param(28)}='user' THEN ?1 ELSE ?19 END`;
  const operationStatements =
    portOperations.length === 0
      ? []
      : [
          // Keep any owner-defined operation allowlist. Narrow only document grants.
          db
            .prepare(
              `${prefix} DELETE FROM data_resource_operation_grants
    WHERE resource_id IN (SELECT id FROM candidate) AND grant_id IN (
      SELECT id FROM data_resource_grants WHERE resource_id IN (SELECT id FROM candidate)
        AND subject_kind=${param(27)} AND subject_id=CASE WHEN ${param(27)}='user' THEN ?1 ELSE ?19 END AND status='active' AND scope_kind='document')${guard}`,
            )
            .bind(...values, subjectKind),
          ...portOperations.map((operation) =>
            db
              .prepare(
                // A document-scope Grant is narrowed to this Port's operations
                // below. An operations-scope MIRROR of an organization Grant is
                // shared by every Binding the person has on the Resource, so it
                // keeps the operations earlier Bindings added and gains this
                // Port's: each Binding may still invoke only the operations its
                // own Port declares (authorization checks the Port, then the
                // Grant), so the union widens no App beyond its declaration.
                // An owner-defined operations Grant is left alone: its list is
                // the owner's ceiling, not the App's.
                `${prefix} INSERT OR IGNORE INTO data_resource_operation_grants(resource_id,grant_id,operation)
    SELECT c.id,g.id,${param(27)} FROM candidate c
    JOIN data_resource_grants g ON g.resource_id=c.id AND g.subject_kind=${param(28)}
      AND g.subject_id=${subjectIdExpression} AND g.status='active'
      AND (g.scope_kind='document' OR g.mirrors_organization_grant_id IS NOT NULL) WHERE 1=1${guard}`,
              )
              .bind(...values, operation, subjectKind),
          ),
          db
            .prepare(
              // A MIRROR of an organization Grant keeps the organization's
              // read/write/connect bits: it is the one per-person ceiling every
              // App of that person attaches to, and each Binding's own
              // max_access and Port operations bound what that App may do.
              // Narrowing it to this Port's access would take writing away
              // from another App (a read-only Calendar connected first would
              // leave the person's Task Board unable to write), and changing a
              // bit advances the Resource epoch inside this batch, which made
              // the Binding insert below miss its own fence.
              `${prefix} UPDATE data_resource_grants
    SET scope_kind='operations', can_read=1,
      can_write=CASE WHEN mirrors_organization_grant_id IS NOT NULL THEN can_write
        WHEN ?22='read_write' THEN 1 ELSE 0 END,
      can_connect=CASE WHEN mirrors_organization_grant_id IS NOT NULL THEN can_connect ELSE 1 END,
      grant_epoch=grant_epoch+1, updated_at=datetime('now')
    WHERE resource_id IN (SELECT id FROM candidate) AND subject_kind=${param(27)}
      AND subject_id=CASE WHEN ${param(27)}='user' THEN ?1 ELSE ?19 END AND status='active' AND scope_kind='document'${guard}`,
            )
            .bind(...values, subjectKind),
        ];
  await db.batch([
    db
      .prepare(
        `${prefix} INSERT INTO data_resource_grants(id,resource_id,subject_kind,subject_id,can_read,can_write,can_connect,granted_by_user_id)
  SELECT ?25,id,'instance',?19,1,CASE WHEN ?22='read_write' THEN 1 ELSE 0 END,1,?1 FROM candidate
  WHERE scope='instance' AND ?26='SHARE_WITH_INSTANCE'${guard}
  ON CONFLICT(resource_id,subject_kind,subject_id) WHERE status='active' DO NOTHING`,
      )
      .bind(...values),
    ...operationStatements,
    ...(replace?.previousBindingId
      ? [db.prepare(`${prefix}
        UPDATE instance_data_bindings SET status='revoked'
        WHERE id=?27 AND instance_id=?19 AND port_name=?20 AND user_id=?1
          AND approved_schema_id=?21 AND status='active'
          AND EXISTS (SELECT 1 FROM candidate)`).bind(...values)]
      : []),
    db
      .prepare(
        `${prefix} INSERT INTO instance_data_bindings(id,instance_id,port_name,resource_id,approved_schema_id,scope,user_id,max_access,approved_by_user_id,parent_grant_id)
  SELECT ?24,?19,?20,c.id,?21,c.scope,CASE WHEN c.scope='user' THEN ?1 ELSE NULL END,?22,?1,g.id
  FROM candidate c JOIN data_resource_grants g ON g.resource_id=c.id AND g.subject_kind=c.scope
   AND g.subject_id=CASE WHEN c.scope='user' THEN ?1 ELSE ?19 END AND g.status='active' AND g.can_read=1 AND g.can_connect=1 AND (?22='read' OR g.can_write=1)
  WHERE (c.scope='user' OR ?26='SHARE_WITH_INSTANCE') AND NOT EXISTS (SELECT 1 FROM instance_data_bindings b WHERE b.instance_id=?19 AND b.port_name=?20 AND b.status='active' AND (b.scope='instance' OR b.user_id=?1))${guard}${replace?.previousBindingId ? " AND changes()=1" : ""}`,
      )
      .bind(...values),
    ...(requestId
      ? [
          db
            .prepare(
              `UPDATE data_connection_requests SET status='approved', resource_id=?, access=?, error=NULL,
       resolved_at=datetime('now') WHERE id=? AND status='pending'
       AND EXISTS(SELECT 1 FROM instance_data_bindings WHERE id=? AND status='active')`,
            )
            .bind(
              input.resource_id,
              input.access,
              requestId,
              id,
            ),
        ]
      : []),
  ]);
  const inserted = await db
    .prepare("SELECT id FROM instance_data_bindings WHERE id=?")
    .bind(id)
    .first();
  if (!inserted) throw new DataResourceError("data_binding_conflict", 409);
  return dataRequirements(db, actor, instanceId);
}
export async function revokeDataBinding(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  bindingId: string,
  epoch: number,
) {
  const auth = authenticatedActorSql(actor);
  const result = await db
    .prepare(
      `WITH inputs AS(SELECT ?3) UPDATE instance_data_bindings SET status='revoked' WHERE id=?5 AND instance_id=?6 AND binding_epoch=?7 AND status='active'
 AND ${auth.sql} AND ${instanceUseSql("?6", "?1")} AND ((scope='user' AND user_id=?1) OR (scope='instance' AND (approved_by_user_id=?1 OR EXISTS(SELECT 1 FROM compute_instances WHERE id=?6 AND owner_user_id=?1)))) RETURNING id`,
    )
    .bind(...auth.params, bindingId, instanceId, epoch)
    .first();
  if (!result) throw new DataResourceError("data_binding_conflict", 409);
  return { status: "revoked" };
}

export async function approvePersonalSlot(
  db: D1Database,
  actor: ResourceActor,
  instanceId: string,
  slot: string,
  input: { schema_id: string; resource_id: string; expected_epoch: number },
) {
  slotName.parse(slot);
  const auth = authenticatedActorSql(actor);
  if (actor.connectionId)
    throw new DataResourceError("first_party_consent_required", 403);
  const row = await db
    .prepare(
      `WITH inputs AS(SELECT ?3) UPDATE data_personal_slots SET approved_schema_id=?7
 WHERE instance_id=?5 AND user_id=?1 AND slot=?6 AND resource_id=?8 AND ${auth.sql}
 AND ${instanceUseSql("?5", "?1")} AND EXISTS(SELECT 1 FROM compute_instances WHERE id=?5 AND current_schema_id=?7)
 AND EXISTS(SELECT 1 FROM data_resources WHERE id=?8 AND owner_kind='user' AND owner_id=?1 AND status='active' AND access_epoch=?9) RETURNING resource_id`,
    )
    .bind(
      ...auth.params,
      instanceId,
      slot,
      input.schema_id,
      input.resource_id,
      input.expected_epoch,
    )
    .first();
  if (!row) throw new DataResourceError("personal_data_approval_conflict", 409);
  return dataRequirements(db, actor, instanceId);
}
