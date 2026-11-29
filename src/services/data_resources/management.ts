import { zipSync, strToU8 } from "fflate";
import {
  authenticatedActorSql,
  authorizationQuery,
  instanceUseSql,
} from "./authorize";
import { canonicalJson } from "../static_web/contract";
import {
  DataResourceError,
  type ResourceActor,
  type ResourceContext,
} from "./contract";
import { readResourceDescription } from "./description";
import {
  selfhostOrganizationOwners,
  selfhostOrganizationOwnershipEnabled,
} from "./organization_ownership";
/** Metadata access never reveals another participant's user-scoped Binding. */
function dependencyQuery(
  context: ResourceContext,
  operation: "read" | "manage" = "manage",
) {
  const q = authorizationQuery(context, operation);
  const tail = `SELECT b.id,b.max_access,b.binding_epoch,b.created_at,b.last_used_at,b.port_name,b.scope,
  COALESCE(g.scope_kind,'document') AS scope_kind,
  COALESCE((SELECT json_group_array(og.operation) FROM data_resource_operation_grants og WHERE og.grant_id=b.parent_grant_id),'[]') AS operations_json,
  CASE WHEN ${instanceUseSql("b.instance_id", "?1")} AND (b.scope='instance' OR b.user_id=?1) THEN b.instance_id ELSE NULL END AS instance_id,
  CASE WHEN ${instanceUseSql("b.instance_id", "?1")} AND (b.scope='instance' OR b.user_id=?1) THEN c.display_name ELSE NULL END AS display_name
  FROM authorized a JOIN instance_data_bindings b ON b.resource_id=a.id AND b.status='active'
  LEFT JOIN data_resource_grants g ON g.id=b.parent_grant_id
  JOIN compute_instances i ON i.id=b.instance_id JOIN computes c ON c.id=i.compute_id ORDER BY b.id`;
  return { q, tail };
}
type ResourceMetadata = {
  resource_id: string;
  display_name: string | null;
  protocol_ref: string;
  owner_kind: string;
  owner_id: string;
  lifecycle: string;
  listing_mode: string;
  access_epoch: number;
  billing_user_id: string;
  instance_id: string | null;
  backend_kind: string;
  /** Added by 0415: a 'relay' pointer has no local document to export. */
  authority_kind: "hosted" | "relay";
  byte_size: number;
  updated_at: string;
  is_owner: number;
  revision: number | null;
  generation: number | null;
};
type Dependency = {
  id: string;
  max_access: string;
  binding_epoch: number;
  created_at: string;
  port_name: string;
  scope: "instance" | "user";
  /** Last successful invoke through this binding, refreshed once a minute. */
  last_used_at: string | null;
  scope_kind: "document" | "operations";
  operations_json: string;
  instance_id: string | null;
  display_name: string | null;
};
function visibleDependencies(rows: Dependency[]) {
  return {
    count: rows.length,
    bindings: rows
      .filter((b) => b.instance_id !== null)
      .map(({ operations_json, ...binding }) => ({
        ...binding,
        // An operations-scoped binding lists exactly what it may invoke; a
        // document binding has no operation list at all.
        operations:
          binding.scope_kind === "operations"
            ? (JSON.parse(operations_json) as string[])
            : [],
      })),
    hidden_count: rows.filter((b) => b.instance_id === null).length,
  };
}
export async function resourceDependencies(
  db: D1Database,
  context: ResourceContext,
) {
  const { q, tail } = dependencyQuery(context);
  return visibleDependencies(
    (await q.prepare(db, tail).all<Dependency>()).results,
  );
}
const DETAIL_METADATA_SQL = `SELECT a.id AS resource_id,COALESCE(a.display_name,c.display_name) AS display_name,a.protocol_ref,CASE WHEN oo.resource_id IS NOT NULL THEN 'organization' ELSE a.owner_kind END AS owner_kind,CASE WHEN oo.resource_id IS NOT NULL THEN oo.organization_id ELSE a.owner_id END AS owner_id,a.lifecycle,a.listing_mode,a.access_epoch,a.billing_user_id,a.lifecycle_instance_id AS instance_id,a.backend_kind,a.authority_kind,
 COALESCE(v.byte_size,s.byte_size,sr.byte_size,0) AS byte_size,COALESCE(h.updated_at,a.updated_at) AS updated_at,a.is_owner,
 v.revision AS revision,h.generation AS generation
 FROM authorized a LEFT JOIN compute_instances ci ON ci.id=a.lifecycle_instance_id LEFT JOIN computes c ON c.id=ci.compute_id LEFT JOIN data_document_heads h ON h.resource_id=a.id LEFT JOIN data_document_revisions v ON v.id=h.head_revision_id
 LEFT JOIN instance_states s ON s.resource_id=a.id LEFT JOIN instance_state_slots sl ON sl.resource_id=a.id LEFT JOIN instance_state_revisions sr ON sr.id=sl.head_revision_id
 LEFT JOIN data_resource_organization_owners oo ON oo.resource_id=a.id`;

/** One grant as a viewer is allowed to see it. */
type ResourceGrantItem = {
  grant_id: string;
  subject_kind: "user" | "instance" | "organization";
  subject_id: string;
  permissions: {
    read: boolean;
    write: boolean;
    connect: boolean;
    manage: boolean;
  };
  scope: "document" | "operations";
  operations: string[];
  grant_epoch: number;
  status: string;
};

/**
 * The grants the viewer may see.
 *
 * A manager sees every active grant on the Resource, because managing it
 * includes deciding who else may use it. Everyone else sees only the grants
 * addressed to them (their own user grant, and an organization grant to an
 * organization they still belong to); another person's or another Instance's
 * grant is counted, never named.
 */
async function visibleResourceGrants(
  db: D1Database,
  resourceId: string,
  viewerId: string,
  canManage: boolean,
) {
  const userRows = (
    await db
      .prepare(
        `SELECT g.id,g.subject_kind,g.subject_id,g.can_read,g.can_write,g.can_connect,g.can_manage,g.scope_kind,g.grant_epoch,g.status,
   COALESCE((SELECT json_group_array(og.operation) FROM data_resource_operation_grants og WHERE og.grant_id=g.id),'[]') AS operations_json
 FROM data_resource_grants g WHERE g.resource_id=? AND g.status='active' ORDER BY g.id`,
      )
      .bind(resourceId)
      .all<{
        id: string;
        subject_kind: "user" | "instance";
        subject_id: string;
        can_read: number;
        can_write: number;
        can_connect: number;
        can_manage: number;
        scope_kind: "document" | "operations";
        grant_epoch: number;
        status: string;
        operations_json: string;
      }>()
  ).results;
  const organizationRows = (
    await db
      .prepare(
        `SELECT id,organization_id,can_read,can_write,can_connect,can_manage,grant_epoch
 FROM data_resource_organization_grants WHERE resource_id=? AND status='active' ORDER BY id`,
      )
      .bind(resourceId)
      .all<{
        id: string;
        organization_id: string;
        can_read: number;
        can_write: number;
        can_connect: number;
        can_manage: number;
        grant_epoch: number;
      }>()
  ).results;
  const memberships = new Set(
    (
      await db
        .prepare("SELECT organizationId FROM member WHERE userId=?")
        .bind(viewerId)
        .all<{ organizationId: string }>()
    ).results.map((row) => row.organizationId),
  );
  const items: ResourceGrantItem[] = [];
  let hidden = 0;
  for (const row of userRows) {
    const visible =
      canManage || (row.subject_kind === "user" && row.subject_id === viewerId);
    if (!visible) {
      hidden += 1;
      continue;
    }
    items.push({
      grant_id: row.id,
      subject_kind: row.subject_kind,
      subject_id: row.subject_id,
      permissions: {
        read: row.can_read === 1,
        write: row.can_write === 1,
        connect: row.can_connect === 1,
        manage: row.can_manage === 1,
      },
      scope: row.scope_kind,
      operations: JSON.parse(row.operations_json) as string[],
      grant_epoch: row.grant_epoch,
      status: row.status,
    });
  }
  for (const row of organizationRows) {
    if (!canManage && !memberships.has(row.organization_id)) {
      hidden += 1;
      continue;
    }
    items.push({
      grant_id: row.id,
      subject_kind: "organization",
      subject_id: row.organization_id,
      permissions: {
        read: row.can_read === 1,
        write: row.can_write === 1,
        connect: row.can_connect === 1,
        manage: row.can_manage === 1,
      },
      scope: "document",
      operations: [],
      grant_epoch: row.grant_epoch,
      status: "active",
    });
  }
  return { items, hidden_count: hidden };
}

export async function resourceDetail(db: D1Database, context: ResourceContext) {
  const readQuery = authorizationQuery(context, "read");
  const manageQuery = authorizationQuery(context, "manage");
  // Reading the metadata and managing it are different questions: a viewer who
  // may read inspects what they may read, and a delegated manager who may not
  // read still inspects what they manage. `viewer_can` reports both answers, so
  // the web never guesses which one applies.
  const [readMetadata, readIds, manageIds] = await db.batch([
    readQuery.prepare(db, DETAIL_METADATA_SQL),
    readQuery.prepare(db, "SELECT id FROM authorized"),
    manageQuery.prepare(db, "SELECT id FROM authorized"),
  ]);
  const canRead = readIds.results.length > 0;
  const canManage = manageIds.results.length > 0;
  let detail = readMetadata.results[0] as ResourceMetadata | undefined;
  if (!detail && canManage)
    detail = (await manageQuery
      .prepare(db, DETAIL_METADATA_SQL)
      .first()) as ResourceMetadata | undefined;
  if (!detail) throw new DataResourceError("data_resource_unavailable", 404);
  // A self-hosted installation records the organization's shared Resource in
  // its own relation as well; report that ownership, not the storage owner.
  // A hosted deployment installs no relation and this read changes nothing.
  const owners = await selfhostOrganizationOwners(db, [detail.resource_id]);
  const organizationId = owners.get(detail.resource_id);
  if (organizationId !== undefined) {
    detail.owner_kind = "organization";
    detail.owner_id = organizationId;
  }
  const { backend_kind, ...metadata } = detail;
  // Only whether one exists and at which version — the text itself is fetched
  // on demand, so a 64 KiB document does not ride along with every listing.
  const described = await readResourceDescription(
    db,
    context,
    canRead ? "read" : "manage",
  );
  // A reader sees the connections their own Instance access admits; a manager
  // alone sees them under the manage authorization. Either way another
  // participant's user-scoped Binding stays hidden.
  const { q: dependencies, tail } = dependencyQuery(
    context,
    canRead ? "read" : "manage",
  );
  const dependencyRows = (
    await dependencies.prepare(db, tail).all<Dependency>()
  ).results;
  const connections = visibleDependencies(dependencyRows);
  const canExport =
    canRead && backend_kind === "document" && detail.authority_kind === "hosted";
  const canDelete = canManage && !!detail.is_owner && backend_kind === "document";
  return {
    ...metadata,
    binding_count: dependencyRows.length,
    can_delete: canDelete,
    can_export: canExport,
    can_edit_description: canManage,
    has_schema_description: described.description !== null,
    schema_description_version: described.description_version,
    dependencies: connections,
    connected_apps: connections.bindings.map((binding) => ({
      binding_id: binding.id,
      instance_id: binding.instance_id,
      app_display_name: binding.display_name,
      port_name: binding.port_name,
      scope: binding.scope,
      max_access: binding.max_access,
      scope_kind: binding.scope_kind,
      operations: binding.operations,
    })),
    hidden_connected_apps: connections.hidden_count,
    grants: await visibleResourceGrants(
      db,
      detail.resource_id,
      context.userId,
      canManage,
    ),
    viewer_can: {
      read: canRead,
      manage: canManage,
      delete: canDelete,
      export: canExport,
    },
  };
}

/** A page is bounded; the client never receives the whole directory. */
export const DATA_RESOURCE_LIST_DEFAULT_LIMIT = 50;
export const DATA_RESOURCE_LIST_MAX_LIMIT = 100;
export type DataResourceListOwner =
  | "personal"
  | "organization"
  | "shared"
  | "remote";
export type DataResourceListSort = "updated_desc" | "name_asc";
/**
 * One owner scope of the Data Explorer. A scope never widens access: it only
 * narrows the ordinary listing's existing access rule to the Resources whose
 * REPORTED owner is that scope.
 */
export type DataResourceExplorerScope =
  /** The actor's own data: everything the listing reports as 'personal'. */
  | { kind: "user" }
  /** One organization's data, by the organization that reported ownership. */
  | { kind: "organization"; organizationId: string }
  /** 共有データ: readable Resources that are in no scope of the actor. */
  | { kind: "shared" };
export interface DataResourceListOptions {
  /** Opaque cursor: `next_cursor` of the previous page. */
  after?: string;
  limit?: number;
  /** Case-insensitive substring of the display name. */
  q?: string;
  owner?: DataResourceListOwner;
  protocol?: string;
  sort?: DataResourceListSort;
  /** The Explorer's owner scope (see DataResourceExplorerScope). */
  explorerScope?: DataResourceExplorerScope;
  /**
   * The Explorer's placement filter. Absent keeps the ordinary listing (no
   * placement is read); `null` is the scope's root; a folder id is that
   * folder. Only meaningful together with `explorerScope`.
   */
  explorerFolder?: string | null;
}
type ListedResourceRow = {
  resource_id: string;
  display_name: string | null;
  protocol_ref: string;
  authority_kind: "hosted" | "relay";
  lifecycle: string;
  owner_kind: string;
  owner_id: string;
  access_epoch: number;
  byte_size: number;
  updated_at: string;
  instance_id: string | null;
  owner_type: "personal" | "organization" | "remote" | "user";
  owner_display_name: string | null;
  connected_app_count: number;
  binding_count: number;
  connected_apps_json: string;
  /** Only selected for an Explorer scope: the placement in the current scope. */
  folder_id?: string | null;
};
/** `v1:<sort>:<hex(key)>:<id>` keeps a cursor URL-safe and opaque. */
function listCursor(sort: DataResourceListSort, key: string, id: string) {
  const hex = Array.from(new TextEncoder().encode(key), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  return "v1:" + sort + ":" + hex + ":" + id;
}
function readListCursor(value: string, sort: DataResourceListSort) {
  const match = /^v1:(updated_desc|name_asc):([0-9a-f]*):(.+)$/u.exec(value);
  if (!match || match[1] !== sort)
    throw new DataResourceError("invalid_list_cursor", 400);
  const pairs = match[2].match(/../gu);
  const key = new TextDecoder().decode(
    Uint8Array.from(pairs ?? [], (pair) => Number.parseInt(pair, 16)),
  );
  return { key, id: match[3] };
}

export async function listDataResources(
  db: D1Database,
  actor: ResourceActor,
  options: string | DataResourceListOptions = {},
  includeInternal = false,
) {
  const input: DataResourceListOptions =
    typeof options === "string" ? { after: options } : options;
  const sort = input.sort;
  const requested =
    input.limit === undefined
      ? DATA_RESOURCE_LIST_DEFAULT_LIMIT
      : Math.trunc(input.limit);
  const limit = Math.min(DATA_RESOURCE_LIST_MAX_LIMIT, Math.max(1, requested));
  const auth = authenticatedActorSql(actor);
  const params: unknown[] = [...auth.params];
  const bind = (value: unknown) => {
    params.push(value);
    return "?" + params.length;
  };
  // `?1` is the actor. The default listing (no owner filter) is unchanged: it
  // lists what the per-Resource routes admit as an access rule - the person's
  // own Resource, an Instance they own, or an organization they are a CURRENT
  // member of. The owner filters only narrow that, except `shared`, which is the
  // Explorer's 共有データ: a Resource the person does NOT own but may READ the
  // document of.
  const personalOwned = `((r.owner_kind='user' AND r.owner_id=?1 AND oo.resource_id IS NULL) OR (r.owner_kind='instance' AND r.billing_user_id=?1))`;
  const organizationAccess = `(oo.resource_id IS NOT NULL AND EXISTS (
     SELECT 1 FROM member m WHERE m.organizationId=oo.organization_id AND m.userId=?1
       AND (m.role IN ('owner','admin')
         OR EXISTS (SELECT 1 FROM data_resource_organization_grants og
           WHERE og.resource_id=r.id AND og.organization_id=oo.organization_id
             AND og.status='active' AND og.can_read=1))))`;
  const defaultAccess = `((r.owner_kind='user' AND r.owner_id=?1)
   OR (r.owner_kind='instance' AND r.billing_user_id=?1)
   OR ${organizationAccess})`;
  // An operations-only grant gives no document read, so it must not put the
  // Resource in the shared view; a revoked grant stops qualifying at once.
  // Organization grants are document-scoped by construction.
  const documentGrant = `EXISTS (SELECT 1 FROM data_resource_grants g
     WHERE g.resource_id=r.id AND g.subject_kind='user' AND g.subject_id=?1
       AND g.status='active' AND g.can_read=1 AND g.scope_kind='document')`;
  const organizationDocumentGrant = `EXISTS (SELECT 1 FROM data_resource_organization_grants og
     JOIN member gm ON gm.organizationId=og.organization_id AND gm.userId=?1
     WHERE og.resource_id=r.id AND og.status='active' AND og.can_read=1)`;
  // 共有データ: the organization-owned part is exactly what `owner=organization`
  // lists (a current member with read); the rest is a document-scope grant to
  // the person, or to an organization they currently belong to. A remote
  // pointer shared by grant is in here too; `owner=remote` stays the narrower
  // authority-kind view.
  const sharedAccess = `((${defaultAccess} AND oo.resource_id IS NOT NULL)
   OR (NOT ${personalOwned} AND (${documentGrant} OR ${organizationDocumentGrant})))`;
  const access = input.owner === "shared" ? sharedAccess : defaultAccess;
  const ownerType =
    "CASE WHEN r.authority_kind='relay' THEN 'remote' WHEN oo.resource_id IS NOT NULL THEN 'organization' WHEN " +
    personalOwned +
    " THEN 'personal' ELSE 'user' END";
  // A person's display name, never their full e-mail address: an installation
  // may record the address itself as the name (createAccount does), so a name
  // that IS the address falls back to the local part.
  const namedOwner = (alias: string) =>
    `CASE WHEN TRIM(COALESCE(${alias}.name,''))<>'' AND LOWER(TRIM(${alias}.name))<>LOWER(${alias}.email)
       THEN ${alias}.name
       WHEN instr(${alias}.email,'@')>0 THEN substr(${alias}.email,1,instr(${alias}.email,'@')-1)
       ELSE '' END`;
  const ownerDisplayName = `CASE WHEN r.authority_kind='relay' THEN COALESCE(ru.name,u.name)
   WHEN oo.resource_id IS NOT NULL THEN o.name
   WHEN r.owner_kind='instance' AND r.billing_user_id=?1 THEN c.display_name
   WHEN ${personalOwned} THEN u.name
   WHEN r.owner_kind='instance' THEN ${namedOwner("bu")}
   ELSE ${namedOwner("u")} END`;
  const updatedAt = "COALESCE(h.updated_at,r.updated_at)";
  const lowerName = "LOWER(COALESCE(r.display_name,c.display_name,''))";
  const internal = bind(Number(includeInternal));
  // ── The Data Explorer's scope and placement ─────────────────────────────────
  // The Explorer's scope is the REPORTED owner of a Resource: the hosted
  // ownership relation, and on a self-hosted installation also the relation its
  // own provisioning records (that policy is installed there; the table does
  // not exist on a hosted deployment, so it is only referenced when it does).
  // These expressions only NARROW the access rule above - a folder never grants
  // access.
  const explorer = input.explorerScope;
  const reportedOrganization = selfhostOrganizationOwnershipEnabled()
    ? "(oo.resource_id IS NOT NULL OR EXISTS (SELECT 1 FROM selfhost_org_port_resources so WHERE so.resource_id=r.id))"
    : "(oo.resource_id IS NOT NULL)";
  // 共有データ keeps a Resource owned by an organization the actor does NOT
  // belong to (it has no root of the actor's own); an organization the actor
  // does belong to has that Resource in its own root instead.
  const organizationOfTheActor = selfhostOrganizationOwnershipEnabled()
    ? "((oo.resource_id IS NOT NULL AND EXISTS (SELECT 1 FROM member sm WHERE sm.organizationId=oo.organization_id AND sm.userId=?1)) OR EXISTS (SELECT 1 FROM selfhost_org_port_resources so2 JOIN member sm2 ON sm2.organizationId=so2.organization_id AND sm2.userId=?1 WHERE so2.resource_id=r.id))"
    : "(oo.resource_id IS NOT NULL AND EXISTS (SELECT 1 FROM member sm WHERE sm.organizationId=oo.organization_id AND sm.userId=?1))";
  // The placement join and column are only added for an Explorer scope, so the
  // ordinary listing keeps its exact shape. A Resource is in a folder only
  // while that folder is in the Resource's current scope; a placement that
  // points into another scope reads as the current scope's root.
  let placementJoin = "";
  let placementSelect = "";
  let placementKind: string | null = null;
  let placementScope: string | null = null;
  if (explorer) {
    if (explorer.kind === "shared") placementSelect = "NULL";
    else {
      placementKind = bind(explorer.kind);
      placementScope = bind(
        explorer.kind === "user" ? actor.userId : explorer.organizationId,
      );
      placementJoin =
        " LEFT JOIN data_explorer_placements pl ON pl.resource_id=r.id LEFT JOIN data_explorer_folders pf ON pf.id=pl.folder_id";
      placementSelect = `CASE WHEN pf.scope_kind=${placementKind} AND pf.scope_id=${placementScope} THEN pl.folder_id ELSE NULL END`;
    }
  }
  const folderColumn = explorer ? `,${placementSelect} AS folder_id` : "";
  const filters: string[] = [];
  if (input.q) {
    const escaped = input.q.toLowerCase().replace(/[\\%_]/gu, (character) =>
      "\\" + character,
    );
    filters.push(
      lowerName + " LIKE " + bind("%" + escaped + "%") + " ESCAPE '\\'",
    );
  }
  if (input.protocol) filters.push("r.protocol_ref=" + bind(input.protocol));
  // The Data Explorer's views (any `owner` filter) show the person's data, not
  // the state an App keeps for itself: an internal Resource owned by and bound
  // to an Instance (its filesystem or materialization) only appears when the
  // caller asks for internal Resources. Team data provisioned as internal is
  // organization-owned and stays. The list without `owner` keeps its contract.
  if (input.owner || explorer)
    filters.push(
      "NOT (r.listing_mode='internal' AND r.lifecycle='instance_bound' AND r.owner_kind='instance' AND oo.resource_id IS NULL AND " +
        internal +
        "=0)",
    );
  if (input.owner === "personal")
    filters.push("r.authority_kind<>'relay' AND oo.resource_id IS NULL");
  if (input.owner === "organization")
    filters.push("r.authority_kind<>'relay' AND oo.resource_id IS NOT NULL");
  if (input.owner === "remote") filters.push("r.authority_kind='relay'");
  if (explorer) {
    if (explorer.kind === "user")
      filters.push(
        "(" +
          personalOwned +
          ") AND r.authority_kind<>'relay' AND NOT " +
          reportedOrganization,
      );
    else if (explorer.kind === "shared")
      filters.push("(" + sharedAccess + ") AND NOT " + organizationOfTheActor);
    else {
      const organization = bind(explorer.organizationId);
      filters.push(
        "r.authority_kind<>'relay' AND " +
          (selfhostOrganizationOwnershipEnabled()
            ? "((oo.resource_id IS NOT NULL AND oo.organization_id=" +
              organization +
              ") OR EXISTS (SELECT 1 FROM selfhost_org_port_resources so WHERE so.resource_id=r.id AND so.organization_id=" +
              organization +
              "))"
            : "(oo.resource_id IS NOT NULL AND oo.organization_id=" +
              organization +
              ")") +
          " AND (" +
          defaultAccess +
          ")",
      );
    }
    if (placementJoin) {
      if (input.explorerFolder === undefined || input.explorerFolder === null)
        filters.push(
          "(pl.folder_id IS NULL OR NOT (pf.scope_kind=" +
            placementKind +
            " AND pf.scope_id=" +
            placementScope +
            "))",
        );
      else
        filters.push(
          "(pl.folder_id=" +
            bind(input.explorerFolder) +
            " AND pf.scope_kind=" +
            placementKind +
            " AND pf.scope_id=" +
            placementScope +
            ")",
        );
    }
  }
  let order = "r.id ASC";
  if (sort === "updated_desc") {
    order = updatedAt + " DESC, r.id DESC";
    if (input.after) {
      const cursor = readListCursor(input.after, sort);
      const afterKey = bind(cursor.key);
      const afterId = bind(cursor.id);
      filters.push(
        "(" +
          updatedAt +
          " < " +
          afterKey +
          " OR (" +
          updatedAt +
          " = " +
          afterKey +
          " AND r.id < " +
          afterId +
          "))",
      );
    }
  } else if (sort === "name_asc") {
    order = lowerName + " ASC, r.id ASC";
    if (input.after) {
      const cursor = readListCursor(input.after, sort);
      const afterName = bind(cursor.key);
      const afterId = bind(cursor.id);
      filters.push(
        "(" +
          lowerName +
          " > " +
          afterName +
          " OR (" +
          lowerName +
          " = " +
          afterName +
          " AND r.id > " +
          afterId +
          "))",
      );
    }
  } else if (input.after) {
    filters.push("r.id > " + bind(input.after));
  }
  const result = await db
    .prepare(
      `WITH inputs AS (SELECT ${params.map((_, index) => "?" + (index + 1)).join(",")})
SELECT r.id AS resource_id,COALESCE(r.display_name,c.display_name) AS display_name,r.protocol_ref,r.authority_kind,r.lifecycle,
 CASE WHEN oo.resource_id IS NOT NULL THEN 'organization' ELSE r.owner_kind END AS owner_kind,
 CASE WHEN oo.resource_id IS NOT NULL THEN oo.organization_id ELSE r.owner_id END AS owner_id,
 r.access_epoch,COALESCE(v.byte_size,s.byte_size,sr.byte_size,0) AS byte_size,${updatedAt} AS updated_at,r.lifecycle_instance_id AS instance_id${folderColumn},
 ${ownerType} AS owner_type,
 ${ownerDisplayName} AS owner_display_name,
 (SELECT count(DISTINCT b.instance_id) FROM instance_data_bindings b WHERE b.resource_id=r.id AND b.status='active') AS connected_app_count,
 (SELECT count(*) FROM instance_data_bindings b WHERE b.resource_id=r.id AND b.status='active') AS binding_count,
 (SELECT json_group_array(json_object('instance_id',x.instance_id,'display_name',x.display_name)) FROM
   (SELECT b.instance_id,c2.display_name,
       MAX(CASE WHEN b.max_access='read_write' THEN 1 ELSE 0 END) AS writes,
       MAX((SELECT count(*) FROM data_resource_operation_grants og WHERE og.grant_id=b.parent_grant_id)) AS operations
     FROM instance_data_bindings b JOIN compute_instances i2 ON i2.id=b.instance_id JOIN computes c2 ON c2.id=i2.compute_id
     WHERE b.resource_id=r.id AND b.status='active' AND ${instanceUseSql("b.instance_id", "?1")} AND (b.scope='instance' OR b.user_id=?1)
     GROUP BY b.instance_id,c2.display_name
     -- The App that does the most with the data comes first (the one that
     -- keeps it, not one that only reads a part): the Explorer names the row
     -- after it and opens it.
     ORDER BY writes DESC,operations DESC,c2.display_name,b.instance_id LIMIT 5) x) AS connected_apps_json
FROM data_resources r LEFT JOIN compute_instances ci ON ci.id=r.lifecycle_instance_id LEFT JOIN computes c ON c.id=ci.compute_id LEFT JOIN data_document_heads h ON h.resource_id=r.id LEFT JOIN data_document_revisions v ON v.id=h.head_revision_id
 LEFT JOIN instance_states s ON s.resource_id=r.id LEFT JOIN instance_state_slots sl ON sl.resource_id=r.id LEFT JOIN instance_state_revisions sr ON sr.id=sl.head_revision_id
 LEFT JOIN data_resource_organization_owners oo ON oo.resource_id=r.id${placementJoin}
 LEFT JOIN organization o ON o.id=oo.organization_id
 LEFT JOIN user u ON u.id=r.owner_id AND r.owner_kind='user'
 LEFT JOIN user bu ON bu.id=r.billing_user_id
 LEFT JOIN data_relay_origins ro ON ro.id=r.relay_origin_id
 LEFT JOIN user ru ON ru.id=ro.user_id
 WHERE ${auth.sql} AND r.status='active'
 AND (r.lifecycle='independent' OR EXISTS (SELECT 1 FROM compute_instances li WHERE li.id=r.lifecycle_instance_id AND li.status='active'))
 AND ${access}
 AND (NOT EXISTS (SELECT 1 FROM data_resource_organization_owners mo WHERE mo.resource_id=r.id)
   OR EXISTS (SELECT 1 FROM data_resource_organization_owners mo
     JOIN member mm ON mm.organizationId=mo.organization_id AND mm.userId=?1
     WHERE mo.resource_id=r.id))
 AND (r.listing_mode='listed' OR ${internal}=1 OR r.lifecycle='instance_bound' OR oo.resource_id IS NOT NULL${
   // The Data Explorer's views list the person's own data even when an App
   // provisioned it as internal (a personal Task Board): it is theirs to see,
   // rename, export or delete. The list without `owner` keeps its contract.
   input.owner || explorer ? " OR (r.owner_kind='user' AND r.owner_id=?1 AND oo.resource_id IS NULL)" : ""
 })
${filters.length ? " AND " + filters.join("\n AND ") : ""}
 ORDER BY ${order}
 LIMIT ${bind(limit + 1)}`,
    )
    .bind(...params)
    .all<ListedResourceRow>();
  const page = result.results.slice(0, limit);
  // The hosted relation decides a hosted deployment's answer; the self-hosted
  // relation adds the organization's shared Resources its own table records.
  const owners = await selfhostOrganizationOwners(
    db,
    page.map((row) => row.resource_id),
  );
  if (owners.size) {
    const organizationIds = [...new Set(owners.values())].slice(0, 90);
    const names = new Map(
      (
        await db
          .prepare(
            `SELECT id,name FROM organization WHERE id IN (${organizationIds
              .map(() => "?")
              .join(",")})`,
          )
          .bind(...organizationIds)
          .all<{ id: string; name: string }>()
      ).results.map((row) => [row.id, row.name] as const),
    );
    for (const row of page) {
      const organizationId = owners.get(row.resource_id);
      if (organizationId === undefined) continue;
      row.owner_kind = "organization";
      row.owner_id = organizationId;
      row.owner_type = "organization";
      row.owner_display_name = names.get(organizationId) ?? null;
    }
  }
  let next_cursor: string | null = null;
  if (result.results.length > limit) {
    const last = page[page.length - 1];
    next_cursor =
      sort === "updated_desc"
        ? listCursor("updated_desc", last.updated_at, last.resource_id)
        : sort === "name_asc"
          ? listCursor(
              "name_asc",
              (last.display_name ?? "").toLowerCase(),
              last.resource_id,
            )
          : last.resource_id;
  }
  const resources = page.map(
    ({ owner_type, owner_display_name, connected_apps_json, folder_id, ...row }) => ({
      ...row,
      owner: { kind: owner_type, display_name: owner_display_name },
      // The Explorer's placement: the folder in the Resource's current scope,
      // or null at that scope's root. Only an Explorer read selects it.
      ...(explorer ? { folder_id: folder_id ?? null } : {}),
      // The Apps this person can open that use the Resource (at most five);
      // an App they cannot use is counted in connected_app_count, never named.
      connected_apps: JSON.parse(connected_apps_json ?? "[]") as {
        instance_id: string;
        display_name: string | null;
      }[],
    }),
  );
  return { resources, next_cursor, limit };
}

export async function renameDataResource(
  db: D1Database,
  context: ResourceContext,
  displayName: string,
  epoch: number,
) {
  const q = authorizationQuery(context, "manage");
  const row = await db
    .prepare(
      `${q.sql} UPDATE data_resources SET display_name=?19,updated_at=datetime('now') WHERE id IN(SELECT id FROM authorized WHERE is_owner=1 AND access_epoch=?20) RETURNING id`,
    )
    .bind(...q.params, displayName, epoch)
    .first();
  if (!row) throw new DataResourceError("data_resource_conflict", 409);
  return resourceDetail(db, context);
}
export async function exportDataResource(
  db: D1Database,
  context: ResourceContext,
) {
  const q = authorizationQuery(context, "read");
  const row = await q
    .prepare(
      db,
      `SELECT a.id AS resource_id,a.display_name,a.protocol_ref AS protocol,v.revision,h.generation,v.content_digest,v.document_json FROM authorized a
 JOIN data_document_heads h ON h.resource_id=a.id JOIN data_document_revisions v ON v.id=h.head_revision_id`,
    )
    .first<{
      resource_id: string;
      display_name: string | null;
      protocol: string;
      revision: number;
      generation: number;
      content_digest: string;
      document_json: string;
    }>();
  if (!row) throw new DataResourceError("data_resource_unavailable", 404);
  const { document_json, ...metadata } = row;
  // The export carries the description too, so the data leaves with whatever
  // explains it. It is optional, and its absence is simply a missing entry.
  const described = await readResourceDescription(db, context);
  return zipSync(
    {
      "metadata.json": strToU8(
        canonicalJson({
          ...metadata,
          schema_description_version: described.description_version,
        }),
      ),
      "data.json": strToU8(document_json),
      ...(described.description === null
        ? {}
        : { "schema.jsonc": strToU8(described.description) }),
    },
    { level: 0 },
  );
}
/** Delete all document payload/receipt rows only after retirement. Registry
 * tombstones retain the known owner and prevent identity reuse/resurrection. */
export function retiredDocumentCleanupSql(resourceFilter: string, gate = "1") {
  const owned = `SELECT id FROM data_resources WHERE status='deleted' AND backend_kind='document' AND (${resourceFilter})`;
  return [
    ...[
      "data_resource_outbox",
      "data_resource_operations",
      "data_document_heads",
      "data_document_revisions",
    ].map(
      (table) =>
        `DELETE FROM ${table} WHERE resource_id IN (${owned}) AND (${gate})`,
    ),
    // The description is content too, so a retired Resource must not leave its
    // prose behind. Not restricted to document backends: a legacy-backed
    // Resource can carry a description just as well, and the registry row is
    // only a tombstone by this point.
    `DELETE FROM data_resource_descriptions WHERE resource_id IN (
      SELECT id FROM data_resources WHERE status='deleted' AND (${resourceFilter})
    ) AND (${gate})`,
  ];
}
export async function collectDeletedDocuments(db: D1Database) {
  const ids = (
    await db
      .prepare(
        `SELECT r.id FROM data_resources r WHERE r.status='deleted'
    AND ((r.backend_kind='document' AND (EXISTS(SELECT 1 FROM data_document_heads h WHERE h.resource_id=r.id) OR EXISTS(SELECT 1 FROM data_document_revisions v WHERE v.resource_id=r.id)))
      -- A Resource whose body was already collected can still be holding a
      -- description; without this it would never be picked up again.
      OR EXISTS(SELECT 1 FROM data_resource_descriptions d WHERE d.resource_id=r.id)) ORDER BY r.id LIMIT 20`,
      )
      .all<{ id: string }>()
  ).results.map((r) => r.id);
  if (ids.length)
    await db.batch(
      retiredDocumentCleanupSql(`id IN (${ids.map(() => "?").join(",")})`).map(
        (q) => db.prepare(q).bind(...ids),
      ),
    );
  // Only unreferenced candidate leaves, never an accepted head or its history.
  await db
    .prepare(
      `DELETE FROM data_document_revisions WHERE id IN (
    SELECT v.id FROM data_document_revisions v WHERE v.created_at<datetime('now','-1 day')
    AND NOT EXISTS(SELECT 1 FROM data_document_heads h WHERE h.head_revision_id=v.id)
    AND NOT EXISTS(SELECT 1 FROM data_document_revisions child WHERE child.parent_revision_id=v.id)
    AND NOT EXISTS(SELECT 1 FROM data_resource_operations o WHERE o.result_revision_id=v.id)
    AND NOT EXISTS(SELECT 1 FROM data_resource_outbox o WHERE o.revision_id=v.id) LIMIT 100)`,
    )
    .run();
}
