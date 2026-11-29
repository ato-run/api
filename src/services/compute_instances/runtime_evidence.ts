import {sha256OfText} from '../instance_limits';

/** Owner-only Record of the current runtime handover. Never a launch authority. */
export interface RuntimeEvidence {
  version: 1;
  instance_id: string;
  schema_id: string;
  route: null | {
    generation: number;
    status: string;
    run_id: string;
    run_status: string | null;
    schema_id: string | null;
    launch_spec_digest: string | null;
    attempt_binding_sha256: string | null;
    lease_status: string | null;
    stop_acknowledged_at: string | null;
    runner_stop_confirmed: boolean;
  };
  slots: Array<{
    id: string;
    key: string;
    storage_mode: string;
    head_revision_id: string | null;
    writer_epoch: number;
    active_writer_run_id: string | null;
    quarantined: boolean;
    volume_ref: string | null;
    volume_status: string | null;
    grant_status: string | null;
    grant_writer_fence: number | null;
    grant_start_revision_id: string | null;
    grant_volume_ref: string | null;
    volume_binding_sha256: string | null;
  }>;
}

export async function readRuntimeEvidence(
  db: D1Database,
  instanceId: string,
  ownerUserId: string,
): Promise<RuntimeEvidence | null> {
  // One statement gives one SQLite snapshot across route, run and writer.
  // No local endpoint, lease capability, path, application data or secret.
  const row = await db.prepare(`
    SELECT i.id AS instance_id, i.current_schema_id AS schema_id,
      CASE WHEN r.id IS NULL THEN NULL ELSE json_object(
        'generation', r.generation, 'status', r.status, 'run_id', r.run_id,
        'run_status', run.status, 'schema_id', ir.compute_schema_id,
        'launch_spec_digest', ir.launch_spec_digest,
        'lease_status', l.status, 'stop_acknowledged_at', l.stopped_at,
        'runner_stop_confirmed', CASE WHEN l.status = 'stopped' AND l.stopped_at IS NOT NULL
          AND run.status = 'stopped' AND r.status = 'detached' THEN 1 ELSE 0 END,
        'attempt_binding_input', CASE WHEN l.id IS NULL THEN NULL ELSE
          json_array('ato.runtime-attempt-evidence/1', i.id, r.run_id, l.id) END) END AS route_json,
      (SELECT json_group_array(json_object(
        'id', s.id, 'key', s.state_key, 'storage_mode', s.storage_mode,
        'head_revision_id', s.head_revision_id, 'writer_epoch', s.writer_epoch,
        'active_writer_run_id', s.active_writer_run_id,
        'quarantined', CASE WHEN s.quarantined_run_id IS NULL THEN 0 ELSE 1 END,
        'volume_ref', v.volume_ref, 'volume_status', v.status,
        'grant_status', g.status, 'grant_writer_fence', g.writer_fence,
        'grant_start_revision_id', g.start_revision_id, 'grant_volume_ref', g.volume_ref,
        'volume_binding_input', CASE WHEN v.runner_id IS NULL THEN NULL ELSE
          json_array('ato.runtime-volume-evidence/1', i.id, s.id, v.volume_ref, v.runner_id) END))
       FROM instance_state_slots s
       LEFT JOIN instance_state_volumes v ON v.state_slot_id = s.id
       LEFT JOIN compute_instance_run_states g ON g.state_slot_id = s.id AND g.run_id = r.run_id
       WHERE s.compute_instance_id = i.id) AS slots_json
    FROM compute_instances i
    LEFT JOIN instance_endpoints e ON e.compute_instance_id = i.id AND e.export_name = 'http'
    LEFT JOIN runtime_routes r ON r.id = (
      SELECT rr.id FROM runtime_routes rr WHERE rr.instance_endpoint_id = e.id
      ORDER BY rr.generation DESC LIMIT 1)
    LEFT JOIN runs run ON run.id = r.run_id
    LEFT JOIN runner_leases l ON l.id = r.lease_id AND l.run_id = r.run_id
    LEFT JOIN compute_instance_runs ir ON ir.run_id = r.run_id AND ir.compute_instance_id = i.id
    WHERE i.id = ?1 AND i.owner_user_id = ?2 AND i.status = 'active'
  `).bind(instanceId, ownerUserId).first<{
    instance_id: string; schema_id: string; route_json: string | null; slots_json: string;
  }>();
  if (!row) return null;
  type RawSlot = Omit<RuntimeEvidence['slots'][number], 'quarantined' | 'volume_binding_sha256'> & {
    quarantined: number; volume_binding_input: string[] | null;
  };
  type RawRoute = Omit<NonNullable<RuntimeEvidence['route']>, 'runner_stop_confirmed' | 'attempt_binding_sha256'> & {
    runner_stop_confirmed: number; attempt_binding_input: string[] | null;
  };
  const rawRoute: RawRoute | null = row.route_json ? JSON.parse(row.route_json) : null;
  let route: RuntimeEvidence['route'] = null;
  if (rawRoute) {
    const {attempt_binding_input, runner_stop_confirmed, ...fields} = rawRoute;
    route = {...fields, runner_stop_confirmed: runner_stop_confirmed === 1,
      attempt_binding_sha256: attempt_binding_input ? await sha256OfText(JSON.stringify(attempt_binding_input)) : null};
  }
  const slots = await Promise.all((JSON.parse(row.slots_json) as RawSlot[]).map(async raw => {
    const {volume_binding_input, quarantined, ...fields} = raw;
    return {...fields, quarantined: quarantined !== 0,
      volume_binding_sha256: volume_binding_input ? await sha256OfText(JSON.stringify(volume_binding_input)) : null};
  }));
  return {
    version: 1, instance_id: row.instance_id, schema_id: row.schema_id,
    route,
    slots: slots.sort((a,b) => a.key.localeCompare(b.key)),
  };
}
