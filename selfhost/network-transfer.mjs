import { isDeepStrictEqual } from "node:util";
import { runnerResourcesReleasedPredicate } from "../src/services/run_stop.ts";
import { configureNetwork } from "./network.mjs";
import { transaction } from "./sqlite.mjs";

// The host operator reviews this fence before relocating existing sockets.
// The destination receives only the source's validated sockets and /32 grants.
export function networkTransferPlan(db, source, target, runner) {
  if (source === target) throw new Error("Choose two different Instances");
  const scope = db
    .prepare(
      `
    SELECT i.owner_user_id AS owner, s.id AS source_import, t.id AS target_import,
           p.generation AS policy_generation, s.run_id, s.lease_id,
           s.root_contract_ref AS source_contract, t.root_contract_ref AS target_contract,
           s.selected_derivation_ref AS source_derivation, t.selected_derivation_ref AS target_derivation,
           s.bundle_id AS source_bundle, t.bundle_id AS target_bundle
    FROM compute_instances i
    JOIN compute_instances dest ON dest.id=?2 AND dest.owner_user_id=i.owner_user_id
    JOIN portable_application_imports s ON s.instance_id=i.id AND s.active=1
    JOIN portable_application_imports t ON t.instance_id=dest.id AND t.active=1
    JOIN capsule_bundles bundle ON bundle.id=t.bundle_id AND bundle.validation_status='ready'
      AND bundle.root_contract_ref=t.root_contract_ref
    JOIN runner_devices r ON r.id=?3 AND r.user_id=i.owner_user_id
    JOIN instance_runtime_policies p ON p.compute_instance_id=i.id
    JOIN compute_instance_runs a ON a.run_id=s.run_id AND a.lease_id=s.lease_id AND a.compute_instance_id=i.id
    JOIN runner_leases l ON l.id=a.lease_id AND l.run_id=a.run_id AND l.runner_id=r.id
    JOIN runs run ON run.id=a.run_id
    WHERE i.id=?1 AND i.status='active' AND dest.status='active'
      AND i.library_removed_at IS NULL AND dest.library_removed_at IS NULL
      AND s.owner_user_id=i.owner_user_id AND t.owner_user_id=i.owner_user_id
      AND s.session_kind='durable' AND t.session_kind='durable'
      AND t.run_id IS NULL AND t.lease_id IS NULL
      AND json_extract(s.placement_json,'$.kind')='user_runner' AND json_extract(s.placement_json,'$.runner_id')=r.id
      AND json_extract(t.placement_json,'$.kind')='user_runner' AND json_extract(t.placement_json,'$.runner_id')=r.id
      AND r.management_kind='user_managed' AND r.token_audience='ato-user-runner' AND r.management_pool_id IS NULL
      AND r.status='active' AND r.drained_at IS NULL
      AND p.desired_state='stopped' AND run.status='stopped'
      AND l.status='stopped' AND l.claimed_at IS NOT NULL AND l.stopped_at IS NOT NULL
      AND EXISTS (SELECT 1 FROM runtime_routes rr JOIN instance_endpoints ep ON ep.id=rr.instance_endpoint_id
          WHERE ep.compute_instance_id=i.id AND ep.export_name='http' AND rr.run_id=a.run_id
            AND rr.lease_id=l.id AND rr.runner_id=r.id AND rr.status='detached'
            AND NOT EXISTS (SELECT 1 FROM runtime_routes later WHERE later.instance_endpoint_id=ep.id
              AND later.generation>rr.generation))
      AND NOT EXISTS (SELECT 1 FROM compute_instance_runs prior WHERE prior.compute_instance_id=i.id
          AND NOT ${runnerResourcesReleasedPredicate("prior.run_id", "prior.lease_id")})
      AND NOT EXISTS (SELECT 1 FROM compute_instance_runs WHERE compute_instance_id=dest.id)
      AND NOT EXISTS (SELECT 1 FROM instance_runtime_policies WHERE compute_instance_id=dest.id AND desired_state='running')
      AND NOT EXISTS (SELECT 1 FROM instance_tcp_allocations WHERE compute_instance_id=dest.id)
      AND NOT EXISTS (SELECT 1 FROM instance_tcp_egress_grants WHERE compute_instance_id=dest.id)
      AND NOT EXISTS (SELECT 1 FROM instance_state_slots slot
          LEFT JOIN instance_state_volumes vol ON vol.state_slot_id=slot.id
          WHERE slot.compute_instance_id IN (i.id,dest.id) AND
            (slot.active_writer_run_id IS NOT NULL OR slot.quarantined_run_id IS NOT NULL OR
            (slot.compute_instance_id=i.id AND slot.storage_mode='runner_volume' AND
              (vol.runner_id IS NOT r.id OR vol.status IS NOT 'ready'))))
      AND NOT EXISTS (SELECT 1 FROM instance_state_volume_operations WHERE compute_instance_id IN (i.id,dest.id)
          AND status IN ('waiting_for_stop','running'))
      AND NOT EXISTS (SELECT 1 FROM instance_tcp_allocations sock
          JOIN runtime_tcp_bindings live ON live.allocation_id=sock.id
          WHERE sock.compute_instance_id=i.id AND (live.status<>'detached'
            OR NOT EXISTS (SELECT 1 FROM compute_instance_runs a WHERE a.compute_instance_id=i.id
              AND a.run_id=live.run_id AND a.lease_id=live.lease_id)))`,
    )
    .get(source, target, runner);
  if (!scope)
    throw new Error(
      "Require an acknowledged stopped source and an unstarted destination on the same owned Runner",
    );
  const sockets = db
    .prepare(
      "SELECT id, port_id, bind_ip, port, generation, runner_id, created_by FROM instance_tcp_allocations WHERE compute_instance_id=? AND status='allocated' ORDER BY port_id",
    )
    .all(source);
  if (
    !sockets.length ||
    sockets.some(
      (s) =>
        s.runner_id !== runner || s.created_by !== "selfhost-host-operator",
    )
  )
    throw new Error(
      "Expected existing fixed TCP reservations provisioned by this host operator",
    );
  const egress = db
    .prepare(
      "SELECT id, binding_id, service_id, destination_cidr, ports_json, generation, created_by FROM instance_tcp_egress_grants WHERE compute_instance_id=? AND status='enabled' ORDER BY binding_id",
    )
    .all(source);
  if (
    egress.some(
      (e) =>
        e.created_by !== "selfhost-host-operator" ||
        !e.destination_cidr.endsWith("/32"),
    )
  )
    throw new Error("Could not verify the scope of the source egress grants");
  const slots = db
    .prepare(
      `SELECT slot.id, slot.compute_instance_id, slot.writer_epoch, slot.head_revision_id, vol.volume_ref
      FROM instance_state_slots slot LEFT JOIN instance_state_volumes vol ON vol.state_slot_id=slot.id
      WHERE slot.compute_instance_id IN (?,?) ORDER BY slot.id`,
    )
    .all(source, target);
  return {
    source,
    target,
    runner,
    ...scope,
    slots: slots.map((slot) => ({ ...slot })),
    sockets: sockets.map((s) => ({ ...s })),
    egress: egress.map((e) => ({ ...e })),
  };
}

export function transferNetwork(db, source, target, runner, expected) {
  return transaction(db, () => {
    const current = networkTransferPlan(db, source, target, runner);
    if (!isDeepStrictEqual(current, expected))
      throw new Error("Transfer plan changed; review a fresh plan");
    const release = db.prepare(
      "UPDATE instance_tcp_allocations SET status='revoked', generation=generation+1, updated_at=datetime('now') WHERE id=? AND generation=? AND status='allocated'",
    );
    for (const socket of current.sockets) {
      if (release.run(socket.id, socket.generation).changes !== 1)
        throw new Error("Fixed TCP reservation changed");
    }
    configureNetwork(db, target, runner, {
      fixed_tcp: current.sockets.map(({ port_id, bind_ip, port }) => ({
        port_id,
        bind_ip,
        port,
      })),
      egress: current.egress.map(
        ({ binding_id, destination_cidr, ports_json }) => ({
          binding_id,
          destination_ipv4: destination_cidr.slice(0, -3),
          ports: JSON.parse(ports_json),
        }),
      ),
    });
    const service = db.prepare(
      "SELECT service_id FROM instance_tcp_egress_grants WHERE compute_instance_id=? AND binding_id=?",
    );
    if (
      current.egress.some(
        (e) => service.get(target, e.binding_id)?.service_id !== e.service_id,
      )
    )
      throw new Error("Destination would grant egress to another service");
  });
}
