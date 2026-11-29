/**
 * Run-scoped Data Grants (`managed-data-plane.md` §6).
 *
 * A grant is never a credential. A data request is authorized only when, at
 * the moment of the request:
 *
 *   runner token valid                       (caller)
 *   AND lease assigned to this runner, active, not stopping
 *   AND grant active and not expired, for this lease, run and runner
 *   AND the lease's execution authorization is active and unexpired, for the
 *       grant's Instance
 *   AND (on-demand machine) the provision still has this runner, this owner,
 *       is serving, and its reuse_generation equals the grant's
 *
 * The generation comparison is the fence: handing the machine to the next Run
 * increments it, so the previous Run's grant stops authorizing at that instant
 * even if its row still says `active`. Revocation also marks the row, but
 * authorization never depends on that write having happened.
 *
 * Creation is part of the hand-off: the grant is written for a lease id fixed
 * before the lease row exists, and the lease is inserted only after the grant
 * is, so a Run whose grant could not be written is never claimable.
 */
import { ulid } from "ulid";

export const DATA_GRANT_MAX_OUTPUTS = 8;
export const DATA_GRANT_MAX_OUTPUT_BYTES = 2 * 1024 * 1024 * 1024;

export type DataGrantPermissions = {
  model_sets: { input_id: string; digest: string }[];
  input_assets: string[];
  outputs: { max_count: number; max_bytes_each: number };
};

export type DataGrantRow = {
  id: string;
  lease_id: string;
  run_id: string;
  instance_id: string;
  owner_user_id: string;
  runner_id: string;
  provision_id: string | null;
  reuse_generation: number | null;
  permissions_json: string;
  expires_at: string;
  status: string;
};

export type AuthorizedGrant = {
  grant: DataGrantRow;
  permissions: DataGrantPermissions;
};

/**
 * Write the grant for a Run about to be dispatched. On an on-demand machine
 * every earlier grant of that Runner is revoked in the same batch, so the
 * order old grant fenced → new grant holds even before generation fencing.
 */
export async function createDataGrant(
  db: D1Database,
  input: {
    leaseId: string;
    runId: string;
    instanceId: string;
    ownerUserId: string;
    runnerId: string;
    provision: { id: string; reuseGeneration: number } | null;
    permissions: DataGrantPermissions;
    expiresAt: string;
  },
  now: Date = new Date(),
): Promise<string> {
  const id = `dgr_${ulid()}`;
  const ts = now.toISOString();
  const statements: D1PreparedStatement[] = [
    db
      .prepare(
        `UPDATE data_grants SET status = 'revoked', revoked_at = ?, revoke_reason = 'superseded'
          WHERE runner_id = ? AND status = 'active'`,
      )
      .bind(ts, input.runnerId),
    db
      .prepare(
        `INSERT INTO data_grants
           (id, lease_id, run_id, instance_id, owner_user_id, runner_id, provision_id,
            reuse_generation, permissions_json, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.leaseId,
        input.runId,
        input.instanceId,
        input.ownerUserId,
        input.runnerId,
        input.provision?.id ?? null,
        input.provision?.reuseGeneration ?? null,
        JSON.stringify(input.permissions),
        input.expiresAt,
        ts,
      ),
  ];
  await db.batch(statements);
  return id;
}

export type DataAuthorization =
  | { ok: true; value: AuthorizedGrant }
  | { ok: false; status: 403 | 404; error: string };

/** Every check of the header, in one read. */
export async function authorizeDataRequest(
  db: D1Database,
  input: {
    runnerId: string;
    leaseId: string;
    /**
     * Saving outputs happens while the Run stops: the workload has exited and
     * its files are final. Only output endpoints pass this; reads never do.
     * A lease that has stopped is refused either way.
     */
    allowStopping?: boolean;
  },
  now: Date = new Date(),
): Promise<DataAuthorization> {
  const ts = now.toISOString();
  const row = await db
    .prepare(
      `SELECT g.*
         FROM data_grants g
         JOIN runner_leases l ON l.id = g.lease_id AND l.run_id = g.run_id AND l.runner_id = g.runner_id
         JOIN run_execution_authorizations a ON a.lease_id = l.id AND a.run_id = g.run_id
        WHERE g.lease_id = ?1
          AND g.runner_id = ?2
          AND l.status IN ('claimed', 'preparing', 'running', 'ready')
          AND (l.stop_requested_at IS NULL OR ?4 = 1) AND l.stopped_at IS NULL
          AND g.status = 'active' AND g.expires_at > ?3
          AND ((a.status = 'active' AND a.expires_at > ?3) OR
            (?4=1 AND l.stop_requested_at IS NOT NULL AND a.status IN ('active','expired') AND EXISTS (
              SELECT 1 FROM runner_provisions p WHERE p.id=g.provision_id AND p.runner_id=g.runner_id
                AND p.owner_user_id=g.owner_user_id AND p.reuse_generation=g.reuse_generation
                AND p.state IN ('active','idle') AND p.drain_requested_at IS NOT NULL
                AND p.save_deadline_at>?3 AND p.hard_ttl_at>?3
                AND EXISTS (SELECT 1 FROM json_each(p.drain_lease_ids_json) j WHERE j.value=l.id)
            )))
          AND a.compute_instance_id = g.instance_id
          AND (g.provision_id IS NULL OR EXISTS (
                SELECT 1 FROM runner_provisions p
                 WHERE p.id = g.provision_id
                   AND p.runner_id = g.runner_id
                   AND p.owner_user_id = g.owner_user_id
                   AND p.state IN ('active', 'idle')
                   AND (p.drain_requested_at IS NULL OR (?4=1 AND l.stop_requested_at IS NOT NULL AND p.save_deadline_at>?3 AND p.hard_ttl_at>?3
                     AND EXISTS (SELECT 1 FROM json_each(p.drain_lease_ids_json) j WHERE j.value=l.id)))
                   AND p.reuse_generation = g.reuse_generation))
        LIMIT 1`,
    )
    .bind(input.leaseId, input.runnerId, ts, input.allowStopping ? 1 : 0)
    .first<DataGrantRow>();
  if (!row) {
    // Distinguish "nothing granted for this lease" from "not any more", for
    // the Runner's error message only; both refuse.
    const any = await db
      .prepare("SELECT 1 FROM data_grants WHERE lease_id = ? AND runner_id = ?")
      .bind(input.leaseId, input.runnerId)
      .first();
    return any
      ? { ok: false, status: 403, error: "data_grant_not_authorized" }
      : { ok: false, status: 404, error: "data_grant_not_found" };
  }
  return {
    ok: true,
    value: {
      grant: row,
      permissions: JSON.parse(row.permissions_json) as DataGrantPermissions,
    },
  };
}

/** Is this object listed by a Model Set the grant covers? */
export async function grantCoversModelObject(
  db: D1Database,
  permissions: DataGrantPermissions,
  objectDigest: string,
): Promise<boolean> {
  const sets = permissions.model_sets.map((set) => set.digest);
  if (sets.length === 0) return false;
  const row = await db
    .prepare(
      `SELECT 1 FROM model_set_objects
        WHERE object_digest = ? AND model_set_digest IN (${sets.map(() => "?").join(",")})
        LIMIT 1`,
    )
    .bind(objectDigest, ...sets)
    .first();
  return Boolean(row);
}

/**
 * Bring `active` rows in line with what authorization already decides
 * (§6.5): the Run ended, the machine was handed on or is going away, or the
 * grant expired. Authorization never waits for this; it keeps the rows honest
 * for audit. A stopping lease keeps its grant: outputs are saved after stop.
 */
export async function sweepDataGrants(
  db: D1Database,
  now: Date = new Date(),
): Promise<{ revoked: number; expired: number }> {
  const ts = now.toISOString();
  const [expired, ended, fenced] = await db.batch([
    db
      .prepare(
        "UPDATE data_grants SET status = 'expired' WHERE status = 'active' AND expires_at <= ?",
      )
      .bind(ts),
    db
      .prepare(
        `UPDATE data_grants SET status = 'revoked', revoked_at = ?, revoke_reason = 'run_ended'
          WHERE status = 'active'
            AND NOT EXISTS (SELECT 1 FROM runner_leases l
                             WHERE l.id = data_grants.lease_id AND l.status NOT IN ('failed', 'stopped'))`,
      )
      .bind(ts),
    db
      .prepare(
        `UPDATE data_grants SET status = 'revoked', revoked_at = ?, revoke_reason = 'fenced'
          WHERE status = 'active' AND provision_id IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM runner_provisions p
                             WHERE p.id = data_grants.provision_id
                               AND p.state IN ('active', 'idle')
                               AND p.reuse_generation = data_grants.reuse_generation)`,
      )
      .bind(ts),
  ]);
  return {
    expired: expired.meta.changes ?? 0,
    revoked: (ended.meta.changes ?? 0) + (fenced.meta.changes ?? 0),
  };
}

export async function revokeDataGrant(
  db: D1Database,
  leaseId: string,
  reason: string,
  now: Date = new Date(),
): Promise<void> {
  await db
    .prepare(
      `UPDATE data_grants SET status = 'revoked', revoked_at = ?, revoke_reason = ?
        WHERE lease_id = ? AND status = 'active'`,
    )
    .bind(now.toISOString(), reason, leaseId)
    .run();
}
