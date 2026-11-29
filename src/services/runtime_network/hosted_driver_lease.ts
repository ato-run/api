/**
 * Short-lived hosted-driver coordination. This lease is not an execution or
 * provider-call grant: every effect still needs the Coordinator's original
 * round, budget, cancellation and UNKNOWN checks in the committing statement.
 */
import { sql } from "drizzle-orm";
import { createDb } from "../../db";

export type HostedDriverLease = {
  claimant_id: string;
  lease_holder: string;
  lease_generation: number;
  lease_expires_at: string;
};
export type HostedWorkerBinding = { runnerId: string; identityJson: string };
export type HostedDriverFence = { holder: string; claimant: string; generation: number; worker?: HostedWorkerBinding; databaseClock?: boolean };
export type BoundHostedDriverFence = HostedDriverFence & { worker: HostedWorkerBinding };

/** Production routes use D1's clock in the committing SQL, not the time when
 * the HTTP request began. Fixed clocks exist solely for deterministic tests. */
export function hostedEffectTime(fence: Pick<HostedDriverFence,"databaseClock">, now: string) {
  return fence.databaseClock ? sql`strftime('%Y-%m-%dT%H:%M:%fZ','now')` : sql`${now}`;
}

/** `s` is the Search row in both acquisition and effect statements. */
function activeConsentFence() {
  return sql`EXISTS (SELECT 1 FROM hosted_exploration_consents g JOIN satisfy_requests c ON c.id=g.satisfy_id
    AND c.requested_by_user_id=g.owner_user_id AND c.search_id=g.search_id
    WHERE g.owner_user_id=s.owner_user_id AND g.search_id=s.search_id AND g.status='active'
      AND g.frozen_json=s.frozen_json AND c.status='running'
      AND NOT EXISTS (SELECT 1 FROM account_deletions deleted WHERE deleted.user_id=g.owner_user_id)
      AND json_extract(c.request_json,'$.source_archive_origin.source_selection.kind')='git_hub'
      AND json_extract(c.request_json,'$.source.archive_digest')=json_extract(s.frozen_json,'$.initial_source.archive_digest')
      AND json_extract(c.request_json,'$.source.closure_ref')=json_extract(s.frozen_json,'$.initial_source.closure_ref'))`;
}

/** Embed in the SAME SQL statement that commits a driver effect. A prior read
 * of the lease cannot authorize a later write after cancellation or takeover. */
export function hostedDriverFence(input: {
  owner: string; search: string; holder: string; claimant: string; generation: number; now: string; worker?: HostedWorkerBinding; databaseClock?: boolean;
}) {
  const worker = input.worker;
  const clock = hostedEffectTime(input,input.now);
  return sql`EXISTS (SELECT 1 FROM hosted_exploration_drivers d
    JOIN runtime_network_searches s ON s.owner_user_id=d.owner_user_id AND s.search_id=d.search_id
    WHERE d.owner_user_id=${input.owner} AND d.search_id=${input.search}
      AND d.lease_holder=${input.holder} AND d.claimant_id=${input.claimant} AND d.lease_generation=${input.generation}
      AND d.lease_expires_at>${clock} AND s.deadline_at>${clock}
      ${worker ? sql`AND d.runner_id=${worker.runnerId} AND d.runner_identity_json=${worker.identityJson}
        AND ${activeConsentFence()}
        AND EXISTS (SELECT 1 FROM runner_devices w WHERE w.id=d.runner_id
          AND w.status='active' AND w.management_kind='ato_managed' AND w.token_audience='ato-managed-runner'
          AND w.drained_at IS NULL AND w.update_requested_version IS NULL
          AND w.formation_worker_state='active' AND w.formation_worker_identity_json=d.runner_identity_json)` : sql``}
      AND EXISTS (SELECT 1 FROM satisfy_requests r WHERE r.requested_by_user_id=d.owner_user_id
        AND r.search_id=d.search_id AND r.status='running'))`;
}

/** Bound callers must derive `worker` from an authenticated managed principal
 * and the operator-pinned binary snapshot, never from request JSON. */
export function hostedBoundDriverFence(input: {
  owner: string; search: string; now: string;
} & BoundHostedDriverFence) {
  if (!input.worker?.runnerId || !input.worker.identityJson)
    throw new Error("hosted_driver_worker_binding_required");
  return hostedDriverFence(input);
}

/** Observation only: a live, pinned holder may read a terminal result after
 * the active-effect fence has closed. This never authorizes an effect. */
export function hostedTerminalObservationFence(input:{owner:string;search:string;satisfyId:string;now:string}&BoundHostedDriverFence) {
  if (!input.worker?.runnerId || !input.worker.identityJson) throw new Error("hosted_driver_worker_binding_required");
  const clock=hostedEffectTime(input,input.now);
  return sql`EXISTS (SELECT 1 FROM hosted_exploration_drivers d
    JOIN runtime_network_searches s ON s.owner_user_id=d.owner_user_id AND s.search_id=d.search_id
    JOIN hosted_exploration_consents g ON g.owner_user_id=s.owner_user_id AND g.search_id=s.search_id
    JOIN satisfy_requests r ON r.id=g.satisfy_id AND r.requested_by_user_id=g.owner_user_id AND r.search_id=g.search_id
    JOIN runner_devices w ON w.id=d.runner_id
    WHERE d.owner_user_id=${input.owner} AND d.search_id=${input.search} AND r.id=${input.satisfyId} AND r.status!='running'
      AND d.lease_holder=${input.holder} AND d.claimant_id=${input.claimant} AND d.lease_generation=${input.generation}
      AND d.lease_expires_at>${clock} AND d.runner_id=${input.worker.runnerId} AND d.runner_identity_json=${input.worker.identityJson}
      AND g.status='active' AND g.frozen_json=s.frozen_json
      AND NOT EXISTS (SELECT 1 FROM account_deletions deleted WHERE deleted.user_id=g.owner_user_id)
      AND json_extract(r.request_json,'$.source_archive_origin.source_selection.kind')='git_hub'
      AND json_extract(r.request_json,'$.source.archive_digest')=json_extract(s.frozen_json,'$.initial_source.archive_digest')
      AND json_extract(r.request_json,'$.source.closure_ref')=json_extract(s.frozen_json,'$.initial_source.closure_ref')
      AND w.status='active' AND w.management_kind='ato_managed' AND w.token_audience='ato-managed-runner'
      AND w.drained_at IS NULL AND w.update_requested_version IS NULL AND w.formation_worker_state='active'
      AND w.formation_worker_identity_json=d.runner_identity_json)`;
}

const holderPattern = /^[a-f0-9-]{36}$/;

/** Domain-separated operational budget identity; never a Contract or D ref.
 * ASCII-only identifiers make this exact JSON array match Rust's JCS bytes. */
export async function hostedBudgetBinding(owner: string, search: string): Promise<string> {
  if (!/^[A-Za-z0-9_-]{1,256}$/.test(owner) || !/^[A-Za-z0-9_-]{8,128}$/.test(search))
    throw new Error("hosted_driver_lease_input_invalid");
  const bytes = new TextEncoder().encode(JSON.stringify(["ato.hosted-provider-budget-binding/1", owner, search]));
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return `sha256:${[...hash].map((byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

/** Atomically acquire, renew or reclaim one owner's existing frozen search. */
export function acquireHostedDriverLease(
  db: D1Database,
  input: { owner: string; search: string; holder: string; now: Date; ttlMs: number },
): Promise<HostedDriverLease | null> {
  return acquireDriverLease(db, input);
}

/** Acquire for an authenticated and operator-pinned managed worker. The
 * worker snapshot is server-derived, never accepted from the request body. */
export function acquireBoundHostedDriverLease(
  db: D1Database,
  input: { owner: string; search: string; holder: string; now: Date | (() => Date); ttlMs: number; worker: HostedWorkerBinding; databaseClock?: boolean },
): Promise<HostedDriverLease | null> {
  if (!input.worker?.runnerId || !input.worker.identityJson)
    throw new Error("hosted_driver_worker_binding_required");
  return acquireDriverLease(db, input);
}

async function acquireDriverLease(
  db: D1Database,
  input: { owner: string; search: string; holder: string; now: Date | (() => Date); ttlMs: number; worker?: HostedWorkerBinding; databaseClock?: boolean },
): Promise<HostedDriverLease | null> {
  const worker = input.worker;
  if (!holderPattern.test(input.holder) || !Number.isInteger(input.ttlMs) || input.ttlMs < 1000 || input.ttlMs > 60000 ||
      (worker && (!/^[A-Za-z0-9_-]{1,128}$/.test(worker.runnerId) ||
      new TextEncoder().encode(worker.identityJson).length > 4096)))
    throw new Error("hosted_driver_lease_input_invalid");
  const binding = await hostedBudgetBinding(input.owner, input.search);
  const current = typeof input.now === "function" ? input.now() : input.now;
  if (!Number.isFinite(current.getTime())) throw new Error("hosted_driver_lease_input_invalid");
  const now = current.toISOString();
  const until = new Date(current.getTime() + input.ttlMs).toISOString();
  const clock = hostedEffectTime(input,now);
  // Omit all worker columns from the legacy statement; it must continue to
  // work before migration 0386 has been applied.
  const workerColumns = worker ? sql`,runner_id,runner_identity_json` : sql``;
  const workerValues = worker ? sql`,${worker.runnerId},${worker.identityJson}` : sql``;
  const workerEligible = worker ? sql`AND EXISTS (SELECT 1 FROM runner_devices w
    WHERE w.id=${worker.runnerId} AND w.formation_worker_identity_json=${worker.identityJson}
      AND w.status='active' AND w.management_kind='ato_managed' AND w.token_audience='ato-managed-runner'
      AND w.drained_at IS NULL AND w.update_requested_version IS NULL AND w.formation_worker_state='active')
    AND ${activeConsentFence()}` : sql``;
  const sameWorker = worker ? sql`AND hosted_exploration_drivers.runner_id=excluded.runner_id
    AND hosted_exploration_drivers.runner_identity_json=excluded.runner_identity_json` : sql``;
  const setWorker = worker ? sql`,runner_id=excluded.runner_id,runner_identity_json=excluded.runner_identity_json` : sql``;
  const rows = await createDb(db).all<HostedDriverLease>(sql`
    INSERT INTO hosted_exploration_drivers
      (owner_user_id,search_id,claimant_id,lease_holder,lease_generation,lease_expires_at,created_at,updated_at${workerColumns})
    SELECT s.owner_user_id,s.search_id,${crypto.randomUUID()},${input.holder},1,MIN(${until},s.deadline_at),${now},${now}${workerValues}
      FROM runtime_network_searches s
      WHERE s.owner_user_id=${input.owner} AND s.search_id=${input.search} AND s.deadline_at>${clock}
        AND json_type(s.frozen_json,'$.policy.exploration')='object'
        AND json_extract(s.frozen_json,'$.policy.exploration.provider_budget_binding_ref')=${binding}
        AND EXISTS (SELECT 1 FROM satisfy_requests r WHERE r.requested_by_user_id=s.owner_user_id
          AND r.search_id=s.search_id AND r.status='running') ${workerEligible}
    ON CONFLICT(owner_user_id,search_id) DO UPDATE SET
      lease_generation=CASE WHEN hosted_exploration_drivers.lease_holder=excluded.lease_holder ${sameWorker}
        AND hosted_exploration_drivers.lease_expires_at>${clock} THEN hosted_exploration_drivers.lease_generation
        ELSE hosted_exploration_drivers.lease_generation+1 END,
      lease_holder=excluded.lease_holder${setWorker},
      lease_expires_at=CASE WHEN hosted_exploration_drivers.lease_holder=excluded.lease_holder ${sameWorker}
        AND hosted_exploration_drivers.lease_expires_at>${clock} THEN MAX(hosted_exploration_drivers.lease_expires_at,excluded.lease_expires_at)
        ELSE excluded.lease_expires_at END,
      updated_at=excluded.updated_at
      WHERE hosted_exploration_drivers.lease_expires_at<=${clock} OR
        (hosted_exploration_drivers.lease_holder=excluded.lease_holder ${sameWorker})
    RETURNING claimant_id,lease_holder,lease_generation,lease_expires_at
  `);
  return rows[0] ?? null;
}
