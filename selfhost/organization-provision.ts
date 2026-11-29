/**
 * Organization-owned Data Ports for a self-hosted Static Web App.
 *
 * A user-scope Port may declare that its Resource belongs to the organization
 * the App is shared with (`provision = "organization"` in ato.data-ports/2).
 * Every CURRENT member of that organization is connected to the SAME Resource:
 * it is created once per (organization, Instance, Port), recorded in
 * `selfhost_org_port_resources`, and found again on every later request. The
 * connection itself goes through the existing organization-grant path: the
 * member's user-scope Binding is attached to a mirror grant derived from the
 * organization grant, and an operation-only Port narrows that grant to exactly
 * the operations it declares.
 *
 * The pass runs next to `ensurePersonalBindings` in the App gateway, before a
 * data request is forwarded, so the App always sees the Port connected. It is
 * idempotent under concurrent first requests: the `(organization, Instance,
 * Port)` primary key is the creation claim, the request that inserts it creates
 * the Resource and records it, and a second request waits for that row instead
 * of creating a second Resource.
 *
 * Only self-hosted organization sharing is served here: a hosted deployment
 * materializes its own Instance membership and never meets this path, and an
 * App that is not shared with an organization (or a viewer who is not a member)
 * gets no Binding for this Port at all.
 */
import type { Bindings } from "../src/bindings";
import { connectDataPort } from "../src/services/data_resources/bindings";
import { DataResourceError } from "../src/services/data_resources/contract";
import { createResource } from "../src/services/data_resources/repository";

type OrganizationPort = {
  schema_id: string;
  port_name: string;
  protocol_ref: string;
  max_access: "read" | "read_write";
  scope_mode: "document" | "operations";
};

type SharedOrganization = { organization_id: string; name: string };

/**
 * The current Schema's user-scope Ports that declared the organization
 * provisioner, with whether each is an operations Port.
 *
 * The join is the whole gate: a Port without a provisioner, one that asks for
 * something other than "organization", or one that is not user-scope is never
 * returned. The scope condition repeats the declaration rule in SQL: no valid
 * import can carry an organization provisioner on an instance-scope Port, and
 * an older database cannot either.
 */
const ORGANIZATION_PORTS_SQL = `SELECT i.current_schema_id AS schema_id,p.port_name,p.protocol_ref,p.max_access,
    COALESCE(s.scope_mode,'document') AS scope_mode
  FROM compute_instances i
  JOIN selfhost_port_provisions pp
    ON pp.schema_id=i.current_schema_id AND pp.provision='organization'
  JOIN compute_schema_data_ports p
    ON p.schema_id=pp.schema_id AND p.port_name=pp.port_name AND p.scope='user'
  LEFT JOIN compute_schema_data_port_scopes s
    ON s.schema_id=p.schema_id AND s.port_name=p.port_name
  WHERE i.id=? AND i.status='active'
  ORDER BY p.port_name`;

/** The one organization this Instance is shared with, if any. */
async function sharedOrganization(
  db: D1Database,
  instanceId: string,
): Promise<SharedOrganization | null> {
  return db
    .prepare(
      `SELECT cio.organization_id,o.name FROM compute_instance_organizations cio
        JOIN organization o ON o.id=cio.organization_id
       WHERE cio.instance_id=?`,
    )
    .bind(instanceId)
    .first<SharedOrganization>();
}

/** Is this person a CURRENT member of the organization? */
async function activeMembership(
  db: D1Database,
  organizationId: string,
  userId: string,
) {
  return db
    .prepare(
      "SELECT role FROM member WHERE organizationId=? AND userId=?",
    )
    .bind(organizationId, userId)
    .first<{ role: string }>();
}

async function activeBinding(
  db: D1Database,
  instanceId: string,
  portName: string,
  userId: string,
) {
  return db
    .prepare(
      "SELECT id,resource_id FROM instance_data_bindings WHERE instance_id=? AND port_name=? AND status='active' AND scope='user' AND user_id=?",
    )
    .bind(instanceId, portName, userId)
    .first<{ id: string; resource_id: string }>();
}

/** The Resource this (organization, Instance, Port) already owns. */
async function mappedResource(
  db: D1Database,
  organizationId: string,
  instanceId: string,
  portName: string,
) {
  const row = await db
    .prepare(
      "SELECT resource_id FROM selfhost_org_port_resources WHERE organization_id=? AND instance_id=? AND port_name=?",
    )
    .bind(organizationId, instanceId, portName)
    .first<{ resource_id: string | null }>();
  return row?.resource_id ?? null;
}

/**
 * Who may create a Resource for the organization.
 *
 * An organization-owned Resource is created by an organization owner or admin
 * (the same rule `createResource` enforces), so provisioning acts as one of
 * them: the Instance's owner when they administer the organization, otherwise
 * the longest-standing administrator. An organization with no administrator
 * cannot own a Resource yet — the issue is logged and the Port stays unbound,
 * exactly as an App with no membership does today.
 */
async function organizationAdministrator(
  db: D1Database,
  organizationId: string,
  preferredUserId: string,
) {
  const row = await db
    .prepare(
      `SELECT m.userId AS user_id FROM member m JOIN user u ON u.id=m.userId
        WHERE m.organizationId=? AND m.role IN ('owner','admin')
        ORDER BY CASE WHEN m.userId=? THEN 0 ELSE 1 END, m.createdAt, m.id
        LIMIT 1`,
    )
    .bind(organizationId, preferredUserId)
    .first<{ user_id: string }>();
  return row?.user_id ?? null;
}

/** Insert the creation claim for this (organization, Instance, Port). */
async function claimPort(
  db: D1Database,
  organizationId: string,
  instanceId: string,
  portName: string,
) {
  const claimed = await db
    .prepare(
      `INSERT INTO selfhost_org_port_resources(organization_id,instance_id,port_name,resource_id)
       VALUES (?,?,?,NULL) ON CONFLICT(organization_id,instance_id,port_name) DO NOTHING`,
    )
    .bind(organizationId, instanceId, portName)
    .run();
  return (claimed.meta?.changes ?? 0) > 0;
}

/** Release a claim that created nothing, so a later request can try again. */
async function releaseClaim(
  db: D1Database,
  organizationId: string,
  instanceId: string,
  portName: string,
) {
  await db
    .prepare(
      "DELETE FROM selfhost_org_port_resources WHERE organization_id=? AND instance_id=? AND port_name=? AND resource_id IS NULL",
    )
    .bind(organizationId, instanceId, portName)
    .run();
}

/**
 * Create the organization's Resource for one Port and record it under the claim.
 *
 * The organization grant that `createResource` writes allows the Port's
 * protocol for every current member; the per-member mirror grant and, for an
 * operations Port, the Port's own operation list narrow what each Binding may
 * actually do.
 */
async function createClaimedResource(
  db: D1Database,
  viewer: { userId: string },
  instanceId: string,
  port: OrganizationPort,
  sharing: SharedOrganization,
): Promise<string | null> {
  try {
    const instance = await db
      .prepare("SELECT owner_user_id FROM compute_instances WHERE id=?")
      .bind(instanceId)
      .first<{ owner_user_id: string }>();
    const creatorId = await organizationAdministrator(
      db,
      sharing.organization_id,
      instance?.owner_user_id ?? viewer.userId,
    );
    if (!creatorId) {
      console.error(
        "Organization Data Port provisioning has no organization administrator for Instance " +
          instanceId +
          " Port " +
          port.port_name,
      );
      await releaseClaim(db, sharing.organization_id, instanceId, port.port_name);
      return null;
    }
    const created = await createResource(
      db,
      { userId: creatorId },
      {
        // The organization is the owner; its name is what a member sees.
        displayName: sharing.name,
        protocol: port.protocol_ref,
        organizationId: sharing.organization_id,
      },
    );
    // `createResource` also gives the creating administrator a personal
    // grant, as a hosted admin who creates a Resource by hand gets. Here the
    // administrator only stands in for the organization, so that grant is
    // revoked before anyone can connect through it: every member, the creator
    // included, reaches the Resource only through the organization grant and
    // their current membership, and every App sees the same board for each of
    // them.
    await db
      .prepare(
        "UPDATE data_resource_grants SET status='revoked', updated_at=datetime('now') WHERE resource_id=? AND subject_kind='user' AND subject_id=? AND mirrors_organization_grant_id IS NULL AND status='active'",
      )
      .bind(created.resource_id, creatorId)
      .run();
    const recorded = await db
      .prepare(
        "UPDATE selfhost_org_port_resources SET resource_id=? WHERE organization_id=? AND instance_id=? AND port_name=? AND resource_id IS NULL",
      )
      .bind(
        created.resource_id,
        sharing.organization_id,
        instanceId,
        port.port_name,
      )
      .run();
    if ((recorded.meta?.changes ?? 0) > 0) return created.resource_id;
    // The claim belongs to this request, so a missing row means it was taken
    // away while the Resource was being created; use whatever is recorded.
    await releaseClaim(db, sharing.organization_id, instanceId, port.port_name);
    return mappedResource(db, sharing.organization_id, instanceId, port.port_name);
  } catch (error) {
    await releaseClaim(db, sharing.organization_id, instanceId, port.port_name);
    throw error;
  }
}

/** How long a wait for a concurrent creator may take before the claim is stale. */
const CLAIM_WAIT_MS = 25;
const CLAIM_WAIT_ATTEMPTS = 80;

/**
 * The organization's Resource for one Port, created once.
 *
 * The primary key makes the insert-or-nothing claim atomic. A request that
 * loses the claim waits for the winner to record the Resource; only a claim
 * that stays empty (a request that died mid-create) is taken over, and it is
 * taken over by deleting exactly the NULL claim, never a recorded Resource.
 */
async function organizationResourceId(
  db: D1Database,
  viewer: { userId: string },
  instanceId: string,
  port: OrganizationPort,
  sharing: SharedOrganization,
): Promise<string | null> {
  for (let attempt = 0; attempt < 2; attempt++) {
    const mapped = await mappedResource(
      db,
      sharing.organization_id,
      instanceId,
      port.port_name,
    );
    if (mapped) return mapped;
    if (await claimPort(db, sharing.organization_id, instanceId, port.port_name))
      return createClaimedResource(db, viewer, instanceId, port, sharing);
    for (let waited = 0; waited < CLAIM_WAIT_ATTEMPTS; waited++) {
      await new Promise((done) => setTimeout(done, CLAIM_WAIT_MS));
      const ready = await mappedResource(
        db,
        sharing.organization_id,
        instanceId,
        port.port_name,
      );
      if (ready) return ready;
    }
    await releaseClaim(db, sharing.organization_id, instanceId, port.port_name);
  }
  return null;
}

/** Create or connect ONE organization Port for ONE member. */
async function ensureOrganizationBinding(
  db: D1Database,
  viewer: { userId: string },
  instanceId: string,
  port: OrganizationPort,
  sharing: SharedOrganization,
) {
  if (await activeBinding(db, instanceId, port.port_name, viewer.userId))
    return;
  const resourceId = await organizationResourceId(
    db,
    viewer,
    instanceId,
    port,
    sharing,
  );
  if (!resourceId) return;
  // A parallel request can advance the epoch between the create and this read,
  // so the fence is always read fresh rather than taken from the create.
  const current = await db
    .prepare("SELECT access_epoch FROM data_resources WHERE id=? AND status='active'")
    .bind(resourceId)
    .first<{ access_epoch: number }>();
  if (!current) return;
  const actor = { userId: viewer.userId };
  const target = {
    resource_id: resourceId,
    schema_id: port.schema_id,
    // The Port's stored maximum capability; an operations Port stores
    // read_write and is narrowed by its declared operation rows.
    access: port.max_access,
    expected_epoch: current.access_epoch,
  };
  try {
    await connectDataPort(db, actor, instanceId, port.port_name, target);
  } catch (error) {
    // A concurrent request may have connected the same member first; that is
    // the outcome both asked for.
    if (
      !(error instanceof DataResourceError) ||
      error.status !== 409 ||
      !(await activeBinding(db, instanceId, port.port_name, viewer.userId))
    )
      throw error;
  }
}

/**
 * Connect every organization Port of the Instance's current Schema to the
 * Resource the organization owns, creating that Resource once if needed.
 *
 * Called on the data request path, so it never throws: a failure is logged
 * without naming the person and the request continues, leaving the App in the
 * state it would have been in before this pass, and the next request retries.
 *
 * A viewer who is not a current member gets no Binding for any organization
 * Port; their personal Ports are provisioned by `ensurePersonalBindings`.
 */
export async function ensureOrganizationBindings(
  db: D1Database,
  env: Bindings,
  viewer: { userId: string },
  instance: { id: string },
): Promise<void> {
  if (env.DATA_RESOURCES_ENABLED !== "true") return;
  let ports: OrganizationPort[];
  try {
    ports = (
      await db
        .prepare(ORGANIZATION_PORTS_SQL)
        .bind(instance.id)
        .all<OrganizationPort>()
    ).results;
  } catch {
    console.error(
      "Organization Data Port lookup failed for Instance " + instance.id,
    );
    return;
  }
  if (!ports.length) return;
  let sharing: SharedOrganization | null;
  try {
    sharing = await sharedOrganization(db, instance.id);
  } catch {
    console.error(
      "Organization Data Port sharing lookup failed for Instance " + instance.id,
    );
    return;
  }
  if (!sharing) return;
  try {
    if (!(await activeMembership(db, sharing.organization_id, viewer.userId)))
      return;
  } catch {
    console.error(
      "Organization Data Port membership lookup failed for Instance " +
        instance.id,
    );
    return;
  }
  for (const port of ports) {
    try {
      await ensureOrganizationBinding(db, viewer, instance.id, port, sharing);
    } catch {
      // The details stay out of the log: a person's id or a Resource id is not
      // an operator's business, while the Instance and Port are.
      console.error(
        "Organization Data Port provisioning failed for Instance " +
          instance.id +
          " Port " +
          port.port_name,
      );
    }
  }
}

/**
 * The App gateway's role answer for a member of the organization the Instance
 * is shared with: an editor, because they may open and use the App.
 *
 * Used only as the self-hosted gateway's override of the per-Instance
 * membership lookup; a non-member keeps whatever role the membership tables
 * give them (usually none).
 */
export async function organizationInstanceRole(
  db: D1Database,
  input: { instanceId: string; userId: string },
): Promise<"editor" | null> {
  const row = await db
    .prepare(
      `SELECT 1 AS allowed FROM compute_instance_organizations cio
        JOIN compute_instances i ON i.id=cio.instance_id AND i.status='active'
        JOIN member m ON m.organizationId=cio.organization_id AND m.userId=?
       WHERE cio.instance_id=? LIMIT 1`,
    )
    .bind(input.userId, input.instanceId)
    .first();
  return row ? "editor" : null;
}
