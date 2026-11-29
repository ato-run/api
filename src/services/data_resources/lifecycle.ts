import { z } from "zod";
import { authorizationQuery, authorizeResource } from "./authorize";
import { createDb } from "../../db";
import { requireActiveOrgMember } from "../org_authz";
import {
  DataResourceError,
  operationName,
  recordId,
  type ResourceContext,
} from "./contract";

export const grantRequest = z
  .object({
    subject_kind: z.enum(["user", "instance"]),
    subject_id: z.string().min(1).max(200),
    can_read: z.boolean(),
    can_write: z.boolean(),
    can_connect: z.boolean(),
    can_manage: z.boolean(),
    expected_epoch: z.number().int().nonnegative(),
    audience_confirmation: z.literal("SHARE_WITH_INSTANCE").optional(),
    /**
     * Present = operation-scoped grant: the subject may only invoke these
     * operations, and document read/replace/export is refused. An empty array
     * is an operation-scoped grant with no operations (deny all). Omitted =
     * document grant (capability bits), and any previous operation list is
     * removed so the grant's meaning is never implicit.
     */
    operations: z
      .array(operationName)
      .max(32)
      .superRefine((operations, ctx) => {
        if (new Set(operations).size !== operations.length)
          ctx.addIssue({ code: "custom", message: "duplicate_grant_operation" });
      })
      .optional(),
  })
  .strict()
  .refine((g) => !g.can_write || g.can_read, { message: "write requires read" })
  .refine(
    (g) => !g.operations?.length || g.can_read || g.can_write,
    { message: "operation scope requires a read or write capability" },
  )
  .refine(
    (g) =>
      g.subject_kind !== "instance" ||
      g.audience_confirmation === "SHARE_WITH_INSTANCE",
    { message: "instance audience requires explicit approval" },
  );
export async function setResourceGrant(
  db: D1Database,
  context: ResourceContext,
  input: z.infer<typeof grantRequest>,
) {
  const parsed = grantRequest.safeParse(input);
  if (!parsed.success)
    throw new DataResourceError("invalid_resource_grant", 400);
  if (context.kind !== "resource")
    throw new DataResourceError("first_party_consent_required", 403);
  const query = authorizationQuery(context, "manage");
  const operations = parsed.data.operations;
  const scopeKind = operations === undefined ? "document" : "operations";
  const scope = operations ?? [];
  // The capability bits, the scope kind, the operation set and the grant epoch
  // change in one D1 batch: a partial failure can never leave a grant whose
  // bits and operation list disagree.
  const expired = "status='active'";
  const grantSelector =
    "SELECT id FROM data_resource_grants WHERE resource_id=? AND subject_kind=? AND subject_id=? AND " +
    expired;
  const statements = [
    db
      .prepare(
        `${query.sql} INSERT INTO data_resource_grants
    (id,resource_id,subject_kind,subject_id,can_read,can_write,can_connect,can_manage,scope_kind,granted_by_user_id)
    SELECT ?19,id,?20,?21,?22,?23,?24,?25,?27,?1 FROM authorized WHERE is_owner=1 AND access_epoch=?26
    AND ((?20='user' AND EXISTS (SELECT 1 FROM user WHERE id=?21))
      OR (?20='instance' AND EXISTS (SELECT 1 FROM compute_instances WHERE id=?21 AND status='active')))
    ON CONFLICT(resource_id,subject_kind,subject_id) WHERE status='active' DO UPDATE SET
      can_read=excluded.can_read,can_write=excluded.can_write,can_connect=excluded.can_connect,can_manage=excluded.can_manage,
      scope_kind=excluded.scope_kind,grant_epoch=grant_epoch+1,updated_at=datetime('now')
    RETURNING id`,
      )
      .bind(
        ...query.params,
        recordId("dgrant"),
        input.subject_kind,
        input.subject_id,
        Number(input.can_read),
        Number(input.can_write),
        Number(input.can_connect),
        Number(input.can_manage),
        input.expected_epoch,
        scopeKind,
      ),
    db
      .prepare(
        `DELETE FROM data_resource_operation_grants WHERE resource_id=? AND grant_id IN (${grantSelector})`,
      )
      .bind(context.resourceId, context.resourceId, input.subject_kind, input.subject_id),
    ...scope.map((operation) =>
      db
        .prepare(
          `INSERT INTO data_resource_operation_grants(resource_id,grant_id,operation)
           SELECT ?1,id,?5 FROM data_resource_grants WHERE resource_id=?1 AND subject_kind=?3 AND subject_id=?4 AND ${expired}`,
        )
        .bind(context.resourceId, null, input.subject_kind, input.subject_id, operation),
    ),
  ];
  const results = await db.batch(statements);
  const row = (results[0]?.results?.[0] ?? null) as { id: string } | null;
  if (!row) {
    await authorizeResource(db, context, "manage");
    throw new DataResourceError("resource_grant_conflict", 409);
  }
  const grant = (
    await db
      .prepare(
        "SELECT id,subject_kind,subject_id,can_read,can_write,can_connect,can_manage,scope_kind,grant_epoch,status FROM data_resource_grants WHERE id=?",
      )
      .bind(row.id)
      .all()
  ).results[0];
  const granted = (
    await db
      .prepare(
        "SELECT operation FROM data_resource_operation_grants WHERE resource_id=? AND grant_id=? ORDER BY operation",
      )
      .bind(context.resourceId, row.id)
      .all<{ operation: string }>()
  ).results.map((entry) => entry.operation);
  return { ...(grant as Record<string, unknown>), operations: granted };
}
export async function revokeResourceGrant(
  db: D1Database,
  context: ResourceContext,
  grantId: string,
  expectedEpoch: number,
) {
  const q = authorizationQuery(context, "manage");
  const result = await db.batch([
    db.prepare(
      `${q.sql} UPDATE data_resource_grants SET status='revoked'
       WHERE id=?19 AND resource_id IN (SELECT id FROM authorized WHERE is_owner=1 AND access_epoch=?20)
         AND status='active' RETURNING id`,
    ).bind(...q.params, grantId, expectedEpoch),
    // Retire dependent bindings in the same transaction. Otherwise the port
    // appears disconnected but its active uniqueness slot prevents reconsent.
    // changes() is the preceding top-level grant UPDATE, not its epoch triggers.
    db.prepare(
      `WITH RECURSIVE descendants(id) AS (
         SELECT id FROM data_resource_grants WHERE id=?1 AND status='revoked'
         UNION SELECT g.id FROM data_resource_grants g JOIN descendants d ON g.parent_grant_id=d.id
       ) UPDATE instance_data_bindings SET status='revoked'
       WHERE changes()=1 AND status='active' AND parent_grant_id IN (SELECT id FROM descendants)`,
    ).bind(grantId),
  ]);
  const row = result[0].results[0];
  if (!row) {
    await authorizeResource(db, context, "manage");
    throw new DataResourceError("resource_grant_conflict", 409);
  }
}

/**
 * Organization grants.
 *
 * A resource owner may share a document with every current member of an
 * organization. The table is separate from data_resource_grants (no CHECK
 * rebuild), and membership is re-read from \`member\` on every request, so
 * leaving the organization revokes access immediately.
 */
export const organizationGrantRequest = z
  .object({
    organization_id: z.string().min(1).max(200),
    can_read: z.boolean(),
    can_write: z.boolean(),
    can_connect: z.boolean().default(false),
    can_manage: z.boolean().default(false),
    expected_epoch: z.number().int().nonnegative(),
  })
  .strict()
  .refine((g) => !g.can_write || g.can_read, { message: "write requires read" });

export type OrganizationGrant = {
  grant_id: string;
  organization_id: string;
  can_read: number;
  can_write: number;
  can_connect: number;
  can_manage: number;
  grant_epoch: number;
};

export async function setResourceOrganizationGrant(
  db: D1Database,
  context: ResourceContext,
  input: z.input<typeof organizationGrantRequest>,
): Promise<OrganizationGrant> {
  const parsed = organizationGrantRequest.safeParse(input);
  if (!parsed.success)
    throw new DataResourceError("invalid_resource_grant", 400);
  if (context.kind !== "resource")
    throw new DataResourceError("first_party_consent_required", 403);
  // Owner authority over the Resource first, then membership of the
  // organization the owner is sharing with.
  await authorizeResource(db, context, "manage");
  const membership = await requireActiveOrgMember(
    createDb(db),
    parsed.data.organization_id,
    context.userId,
  );
  if (!membership.ok)
    throw new DataResourceError("organization_not_found", 404);
  const query = authorizationQuery(context, "manage");
  const row = await db
    .prepare(
      `${query.sql} INSERT INTO data_resource_organization_grants
    (id,resource_id,organization_id,can_read,can_write,can_connect,can_manage,granted_by_user_id)
    SELECT ?19,id,?20,?21,?22,?23,?24,?1 FROM authorized
    WHERE is_owner=1 AND access_epoch=?25 AND EXISTS (SELECT 1 FROM organization WHERE id=?20)
    ON CONFLICT(resource_id,organization_id) WHERE status='active' DO UPDATE SET
      can_read=excluded.can_read,can_write=excluded.can_write,can_connect=excluded.can_connect,
      can_manage=excluded.can_manage,grant_epoch=grant_epoch+1,updated_at=datetime('now')
    RETURNING id,organization_id,can_read,can_write,can_connect,can_manage,grant_epoch`,
    )
    .bind(
      ...query.params,
      recordId("dogrant"),
      parsed.data.organization_id,
      Number(parsed.data.can_read),
      Number(parsed.data.can_write),
      Number(parsed.data.can_connect),
      Number(parsed.data.can_manage),
      parsed.data.expected_epoch,
    )
    .first<{
      id: string;
      organization_id: string;
      can_read: number;
      can_write: number;
      can_connect: number;
      can_manage: number;
      grant_epoch: number;
    }>();
  if (!row) {
    await authorizeResource(db, context, "manage");
    throw new DataResourceError("resource_grant_conflict", 409);
  }
  return {
    grant_id: row.id,
    organization_id: row.organization_id,
    can_read: row.can_read,
    can_write: row.can_write,
    can_connect: row.can_connect,
    can_manage: row.can_manage,
    grant_epoch: row.grant_epoch,
  };
}

export async function revokeResourceOrganizationGrant(
  db: D1Database,
  context: ResourceContext,
  input: { grant_id: string; expected_epoch: number },
) {
  if (context.kind !== "resource")
    throw new DataResourceError("first_party_consent_required", 403);
  const query = authorizationQuery(context, "manage");
  const row = await db
    .prepare(
      `${query.sql} UPDATE data_resource_organization_grants
    SET status='revoked',grant_epoch=grant_epoch+1,updated_at=datetime('now')
    WHERE id=?19 AND resource_id IN (SELECT id FROM authorized WHERE is_owner=1 AND access_epoch=?20)
    RETURNING id`,
    )
    .bind(...query.params, input.grant_id, input.expected_epoch)
    .first<{ id: string }>();
  if (!row) {
    await authorizeResource(db, context, "manage");
    throw new DataResourceError("resource_grant_conflict", 409);
  }
  return { grant_id: row.id };
}

export async function deleteResource(
  db: D1Database,
  context: ResourceContext,
  input: { expected_epoch: number; confirmed_bindings: number },
) {
  const q = authorizationQuery(context, "manage");
  const row = await db
    .prepare(
      `${q.sql} UPDATE data_resources SET status='deleted',access_epoch=access_epoch+1,updated_at=datetime('now')
    WHERE id IN (SELECT id FROM authorized WHERE is_owner=1 AND access_epoch=?19 AND backend_kind='document')
    AND (SELECT count(*) FROM instance_data_bindings b WHERE b.resource_id=data_resources.id AND b.status='active')=?20
    RETURNING id`,
    )
    .bind(...q.params, input.expected_epoch, input.confirmed_bindings)
    .first();
  if (!row) {
    await authorizeResource(db, context, "manage");
    throw new DataResourceError("resource_deletion_conflict", 409);
  }
}
