/**
 * Per-person Data Port provisioning for a self-hosted Static Web App.
 *
 * A user-scope Port may declare that every person gets their own Resource
 * (`provision = "personal"` in ato.data-ports/2). The declaration is recorded at
 * import, and this module turns it into Bindings the first time a person uses
 * the App: no picker, no consent screen, one Resource per person and Port.
 *
 * The pass runs in the App gateway before it forwards a data request, so the App
 * always sees the Port already bound for whoever is looking at it. It is
 * idempotent under concurrent first requests: the Resource insert and the
 * Binding insert both carry the database's own existence guards, and a losing
 * 409 is answered by re-reading the Binding the winner created.
 *
 * It only ever binds a Resource the viewer owns, only for a Port that declared
 * this provisioner, and only on this installation: the hosted platform carries
 * the parsed declaration but has its own provisioning rules.
 */
import type { Bindings } from "../src/bindings";
import { connectDataPort } from "../src/services/data_resources/bindings";
import { DataResourceError } from "../src/services/data_resources/contract";
import { createResource } from "../src/services/data_resources/repository";

type PersonalPort = {
  schema_id: string;
  port_name: string;
  protocol_ref: string;
  max_access: "read" | "read_write";
  scope_mode: "document" | "operations";
};

/**
 * The current Schema's user-scope Ports that declared a personal provisioner.
 *
 * The join is the whole gate: a Port without a provisioner, one that asks for
 * something other than "personal", or one that is not user-scope is never
 * returned, so this pass cannot bind a Port that did not ask for it. The scope
 * condition repeats the declaration rule in SQL: no valid import can carry an
 * instance-scope provisioner here, and an older database cannot either.
 */
const PERSONAL_PORTS_SQL = `SELECT i.current_schema_id AS schema_id,p.port_name,p.protocol_ref,p.max_access,
    COALESCE(s.scope_mode,'document') AS scope_mode
  FROM compute_instances i
  JOIN selfhost_port_provisions pp
    ON pp.schema_id=i.current_schema_id AND pp.provision='personal'
  JOIN compute_schema_data_ports p
    ON p.schema_id=pp.schema_id AND p.port_name=pp.port_name AND p.scope='user'
  LEFT JOIN compute_schema_data_port_scopes s
    ON s.schema_id=p.schema_id AND s.port_name=p.port_name
  WHERE i.id=? AND i.status='active'
  ORDER BY p.port_name`;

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

/**
 * The viewer's own Resource this Port may already be tied to.
 *
 * A Binding that was revoked, or a Schema change that revoked every Binding,
 * must not create a second Resource for the same person and Port: a personal
 * slot row or an earlier binding is the durable link back to the one Resource
 * that person already owns. The newest binding wins, then the slot row, then
 * the id, mirroring the first-run helper's ordering.
 */
async function existingPersonalResource(
  db: D1Database,
  instanceId: string,
  userId: string,
  portName: string,
  protocol: string,
) {
  return db
    .prepare(
      `SELECT r.id AS resource_id
        FROM data_resources r
        WHERE r.owner_kind='user' AND r.owner_id=?1 AND r.status='active' AND r.protocol_ref=?4
          AND (EXISTS (SELECT 1 FROM data_personal_slots s
                WHERE s.instance_id=?2 AND s.user_id=?1 AND s.slot=?3 AND s.resource_id=r.id)
            OR EXISTS (SELECT 1 FROM instance_data_bindings b
                WHERE b.instance_id=?2 AND b.user_id=?1 AND b.port_name=?3
                  AND b.scope='user' AND b.resource_id=r.id))
        ORDER BY (SELECT MAX(b.rowid) FROM instance_data_bindings b
            WHERE b.instance_id=?2 AND b.user_id=?1 AND b.port_name=?3 AND b.resource_id=r.id) DESC,
          EXISTS (SELECT 1 FROM data_personal_slots s
            WHERE s.instance_id=?2 AND s.user_id=?1 AND s.slot=?3 AND s.resource_id=r.id) DESC,
          r.id
        LIMIT 1`,
    )
    .bind(userId, instanceId, portName, protocol)
    .first<{ resource_id: string }>();
}

/** Create or rebind ONE Port for ONE person. */
async function ensurePersonalBinding(
  db: D1Database,
  viewer: { userId: string },
  instanceId: string,
  port: PersonalPort,
) {
  if (await activeBinding(db, instanceId, port.port_name, viewer.userId))
    return;
  const actor = { userId: viewer.userId };
  let target = await existingPersonalResource(
    db,
    instanceId,
    viewer.userId,
    port.port_name,
    port.protocol_ref,
  );
  if (!target) {
    // Creation is charged to the person, not the App: the App can be removed
    // without taking their data with it, and nobody else is granted access.
    const created = await createResource(db, actor, {
      displayName: "Personal",
      protocol: port.protocol_ref,
      personal: {
        instanceId,
        schemaId: port.schema_id,
        slot: port.port_name,
      },
    });
    target = { resource_id: created.resource_id };
  }
  // A parallel first request can bind the same Resource (or advance its epoch
  // through another grant) between creation and connect, so the fence is read
  // fresh rather than taken from the snapshot that created it.
  const current = await db
    .prepare(
      "SELECT access_epoch FROM data_resources WHERE id=? AND status='active'",
    )
    .bind(target.resource_id)
    .first<{ access_epoch: number }>();
  if (!current) return;
  try {
    await connectDataPort(db, actor, instanceId, port.port_name, {
      resource_id: target.resource_id,
      schema_id: port.schema_id,
      // An operation-only Port stores the widest capability its declared
      // operations need; the Port's own operation rows still narrow the Grant,
      // and connectDataPort grants exactly that declared set.
      access: port.max_access,
      expected_epoch: current.access_epoch,
    });
  } catch (error) {
    // The binding this request wanted may already exist because a concurrent
    // first request connected first. That is the success both asked for.
    if (
      !(error instanceof DataResourceError) ||
      error.status !== 409 ||
      !(await activeBinding(db, instanceId, port.port_name, viewer.userId))
    )
      throw error;
  }
}

/**
 * Connect every personal Port of the Instance's current Schema to the viewer's
 * own Resource, creating the Resource once if it does not exist yet.
 *
 * Called on the data request path, so it never throws: a failure is logged
 * without naming the person and the request continues, which leaves the App in
 * the same state it would have been in before this pass (Port unbound), and the
 * next request tries again.
 */
export async function ensurePersonalBindings(
  db: D1Database,
  env: Bindings,
  viewer: { userId: string },
  instance: { id: string },
): Promise<void> {
  if (env.DATA_RESOURCES_ENABLED !== "true") return;
  let ports: PersonalPort[];
  try {
    ports = (
      await db
        .prepare(PERSONAL_PORTS_SQL)
        .bind(instance.id)
        .all<PersonalPort>()
    ).results;
  } catch {
    console.error(
      "Personal Data Port lookup failed for Instance " + instance.id,
    );
    return;
  }
  for (const port of ports) {
    try {
      await ensurePersonalBinding(db, viewer, instance.id, port);
    } catch {
      // The details stay out of the log: a person's id or a Resource id is not
      // an operator's business, while the Instance and Port are.
      console.error(
        "Personal Data Port provisioning failed for Instance " +
          instance.id +
          " Port " +
          port.port_name,
      );
    }
  }
}
