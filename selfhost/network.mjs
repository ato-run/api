import { randomUUID } from "node:crypto";
import { isIPv4 } from "node:net";
import { z } from "zod";
import { portableBundleVerificationReportSchema } from "../src/services/capsule_bundle.ts";
import {
  FIXED_TCP_RUNTIME_FEATURE,
  TCP_EGRESS_PROTOCOL,
  TCP_EGRESS_RUNTIME_FEATURE,
  validTcpPorts,
} from "../src/services/network_authorization.ts";
import { EXPLICIT_RUNNER_ASSIGNMENT_FEATURE } from "../src/services/explicit_runner_assignment.ts";
import { transaction } from "./sqlite.mjs";
import { requireReachableBindAddresses } from "./bind-reachability.mjs";

const id = z.string().min(1).max(128);
const address = z.string().refine(isIPv4);
const port = z.number().int().min(1).max(65535);
const policySchema = z
  .object({
    fixed_tcp: z
      .array(
        z
          .object({
            port_id: id,
            bind_ip: address.refine((ip) => ip !== "0.0.0.0"),
            port,
          })
          .strict(),
      )
      .max(32),
    egress: z
      .array(
        z
          .object({
            binding_id: id,
            destination_ipv4: address,
            ports: z.array(port).refine(validTcpPorts),
          })
          .strict(),
      )
      .max(32),
  })
  .strict();

// Install a host operator's initial, explicit policy. Neither an imported
// manifest nor an HTTP request can create a listener or choose an egress host.
export function configureNetwork(
  db,
  instanceId,
  runnerId,
  policy,
  reachability,
) {
  const { fixed_tcp, egress } = policySchema.parse(policy);
  if (!fixed_tcp.length && !egress.length)
    throw new Error("Empty network policy");
  // Before anything is reserved: a listener the validator cannot reach makes
  // every later TLS observation of this Instance fail.
  requireReachableBindAddresses(fixed_tcp, reachability);
  // A transfer checks both Instances and installs the target policy in one transaction.
  const install = () => {
    const selected = db
      .prepare(
        `SELECT p.selected_derivation_ref, p.run_id, p.lease_id,
        b.validator_report_json, r.capabilities_json
      FROM compute_instances i
      JOIN portable_application_imports p ON p.instance_id=i.id AND p.owner_user_id=i.owner_user_id
      JOIN capsule_bundles b ON b.id=p.bundle_id AND b.validation_status='ready'
      JOIN runner_devices r ON r.id=?2 AND r.user_id=i.owner_user_id
      WHERE i.id=?1 AND i.status='active' AND i.library_removed_at IS NULL
        AND p.active=1 AND p.session_kind='durable' AND b.root_contract_ref=p.root_contract_ref
        AND json_extract(p.placement_json, '$.kind')='user_runner'
        AND json_extract(p.placement_json, '$.runner_id')=r.id
        AND r.management_kind='user_managed' AND r.token_audience='ato-user-runner'
        AND r.management_pool_id IS NULL AND r.status='active' AND r.drained_at IS NULL`,
      )
      .get(instanceId, runnerId);
    if (!selected)
      throw new Error(
        "Expected an active owned Runner and a validated durable import placed on it",
      );
    const caps = JSON.parse(selected.capabilities_json ?? "[]");
    const required = [EXPLICIT_RUNNER_ASSIGNMENT_FEATURE];
    if (fixed_tcp.length) required.push(FIXED_TCP_RUNTIME_FEATURE);
    if (egress.length) required.push(TCP_EGRESS_RUNTIME_FEATURE);
    if (
      !Array.isArray(caps) ||
      !required.every((value) => caps.includes(value))
    )
      throw new Error(
        "Runner did not advertise required network and explicit placement capabilities",
      );
    const report = portableBundleVerificationReportSchema.parse(
      JSON.parse(selected.validator_report_json),
    );
    const route = report.routes.find(
      (item) => item.derivation_ref === selected.selected_derivation_ref,
    );
    if (route?.realization !== "oci_service_group" || !route.services)
      throw new Error("Selected Derivation has no verified service group");
    const listeners = fixed_tcp.map(({ port_id, bind_ip, port }) => {
      const matching = route.services
        .flatMap((service) => service.ports)
        .filter(
          (declared) =>
            declared.exposure === "internal" && declared.id === port_id,
        );
      if (matching.length !== 1)
        throw new Error(
          "Expected one declared internal Port for each fixed listener",
        );
      return { port_id, bind_ip, port };
    });
    const outbound = egress.map(({ binding_id, destination_ipv4, ports }) => {
      const binding = report.required_bindings.find(
        (d) => d.id === binding_id && d.protocol === TCP_EGRESS_PROTOCOL,
      );
      const owners = route.services.filter((service) =>
        service.bindings.includes(binding_id),
      );
      if (!binding || owners.length !== 1)
        throw new Error(
          "Expected a declared egress Binding owned by one service",
        );
      return {
        binding_id,
        service_id: owners[0].name,
        destination_cidr: destination_ipv4 + "/32",
        ports_json: JSON.stringify([...ports].sort((a, b) => a - b)),
      };
    });
    if (
      new Set(listeners.map((v) => v.port_id)).size !== listeners.length ||
      new Set(outbound.map((v) => v.binding_id)).size !== outbound.length
    )
      throw new Error("Duplicated Port or Binding");
    const existingFixed = db
      .prepare(
        "SELECT port_id, bind_ip, port, runner_id, status FROM instance_tcp_allocations WHERE compute_instance_id=?",
      )
      .all(instanceId);
    const existingEgress = db
      .prepare(
        "SELECT binding_id, service_id, destination_cidr, ports_json, status FROM instance_tcp_egress_grants WHERE compute_instance_id=?",
      )
      .all(instanceId);
    if (existingFixed.length || existingEgress.length) {
      const unchanged =
        existingFixed.length === listeners.length &&
        existingEgress.length === outbound.length &&
        listeners.every((l) =>
          existingFixed.some(
            (e) =>
              e.status === "allocated" &&
              e.runner_id === runnerId &&
              e.port_id === l.port_id &&
              e.bind_ip === l.bind_ip &&
              e.port === l.port,
          ),
        ) &&
        outbound.every((o) =>
          existingEgress.some(
            (e) =>
              e.status === "enabled" &&
              e.binding_id === o.binding_id &&
              e.service_id === o.service_id &&
              e.destination_cidr === o.destination_cidr &&
              e.ports_json === o.ports_json,
          ),
        );
      if (unchanged) return;
      throw new Error(
        "Network policy already exists; refusing to replace live or previously allocated endpoints",
      );
    }
    if (
      selected.run_id ||
      selected.lease_id ||
      db
        .prepare(
          "SELECT 1 FROM compute_instance_runs WHERE compute_instance_id=? LIMIT 1",
        )
        .get(instanceId)
    ) {
      throw new Error("Instance must be prepared before its first Run");
    }
    for (const l of listeners)
      db.prepare(
        `INSERT INTO instance_tcp_allocations
      (id, compute_instance_id, port_id, runner_id, bind_ip, port, created_by)
      VALUES (?,?,?,?,?,?,'selfhost-host-operator')`,
      ).run(
        "tcp_" + randomUUID(),
        instanceId,
        l.port_id,
        runnerId,
        l.bind_ip,
        l.port,
      );
    for (const o of outbound)
      db.prepare(
        `INSERT INTO instance_tcp_egress_grants
      (id, compute_instance_id, binding_id, service_id, destination_cidr, ports_json, status, created_by)
      VALUES (?,?,?,?,?,?,'enabled','selfhost-host-operator')`,
      ).run(
        "egr_" + randomUUID(),
        instanceId,
        o.binding_id,
        o.service_id,
        o.destination_cidr,
        o.ports_json,
      );
  };
  return db.isTransaction ? install() : transaction(db, install);
}
