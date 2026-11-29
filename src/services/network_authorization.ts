import { and, eq, inArray } from "drizzle-orm";

import type { Database } from "../db";
import {
  instanceTcpAllocations,
  instanceTcpEgressGrants,
  runtimeTcpBindings,
} from "../db/schema";

export const TCP_EGRESS_PROTOCOL = "ato.tcp-egress@1";
export const TCP_EGRESS_RUNTIME_FEATURE = "network=ato.tcp-egress@1";
export const FIXED_TCP_RUNTIME_FEATURE = "network=ato.fixed-tcp@1";
/** The Runner capability a route with a managed-embedding relay needs. */
export const MANAGED_EMBEDDING_RUNTIME_FEATURE =
  "network=ato.managed-embedding@1";

/** One service the platform-managed embedding relay serves. Physical relay
 * authority, derived only from explicit sealed Bindings and trusted API
 * configuration. No origin, provider key, or grant ID comes from an
 * application request. */
export interface ManagedEmbeddingNetworkGrant {
  service_id: string;
  api_key_binding_id: string;
  base_url_binding_id: string;
  broker_origin: string;
}

/**
 * A Binding whose value is the Runner's route to the Coordinator's OpenID
 * Provider. Like an egress grant it is never entered by the importer: the
 * Runner realizes it from the lease, so the environment names a local relay,
 * not the issuer URL itself.
 */
export const OIDC_ISSUER_PROTOCOL = "ato.oidc-issuer@1";
/** The Runner capability a route with that Binding needs. */
export const OIDC_ISSUER_RUNTIME_FEATURE = "network=ato.oidc-issuer@1";
/** Every OpenID endpoint, the issuer included, lives below this path. */
export const OIDC_ISSUER_PATH = "/v1/selfhost/oidc";

/**
 * The installation's public issuer: a path on the management origin of the
 * trusted configuration, never anything a bundle names. Null when that origin
 * is absent or unusable, so a caller can refuse instead of emitting a route
 * that cannot work.
 */
export function selfhostOidcIssuer(publicOrigin: string): string | null {
  try {
    return new URL(publicOrigin).origin + OIDC_ISSUER_PATH;
  } catch {
    return null;
  }
}

/** One service's environment variable for the installation's OpenID Provider. */
export interface OidcIssuerGrant {
  service_id: string;
  binding_id: string;
  environment: string;
  issuer: string;
}

/// What a fixed TCP listener prepends to a connection before the payload.
export type ClientAddressTransport = "none" | "proxy_protocol_v2";

export interface NetworkAuthorizationWire {
  managed_embeddings?: ManagedEmbeddingNetworkGrant[];
  /**
   * The Runner starts one relay per entry and gives that service
   * `<environment>=http://<bridge gateway>:<port>/v1/selfhost/oidc`.
   * Self-host only: a hosted lease never carries any.
   */
  oidc_issuers?: OidcIssuerGrant[];
  egress: Array<{
    grant_id: string;
    binding_id: string;
    environment: string;
    service_id: string;
    destination_cidr: string;
    ports: number[];
    generation: number;
  }>;
  fixed_tcp: Array<{
    allocation_id: string;
    port_id: string;
    service_id: string;
    guest_port: number;
    bind_ip: string;
    port: number;
    generation: number;
    client_address_transport: ClientAddressTransport;
  }>;
}

interface NetworkRoute {
  services?: Array<{
    name: string;
    bindings: string[];
    ports: Array<{
      id: string;
      guest_port: number;
      exposure: "surface" | "internal";
      client_address_transport?: ClientAddressTransport;
    }>;
  }>;
}

interface NetworkReport {
  required_bindings: Array<{
    id: string;
    protocol: string;
    environment: string;
  }>;
}

export type NetworkPreparationResult =
  | { ok: true; authorization: NetworkAuthorizationWire | null }
  | { ok: false; code: string; detail?: unknown };

export function parsePublicIpv4Cidr(value: string): {
  address: number;
  prefix: number;
} | null {
  if (value.split("/").length > 2) return null;
  const [addressText, prefixText] = value.split("/", 2);
  const octets = addressText?.split(".").map(Number) ?? [];
  const prefix = prefixText === undefined ? 32 : Number(prefixText);
  if (
    octets.length !== 4 ||
    octets.some(
      (octet) => !Number.isInteger(octet) || octet < 0 || octet > 255,
    ) ||
    !Number.isInteger(prefix) ||
    prefix < 1 ||
    prefix > 32
  ) {
    return null;
  }
  const address =
    (((octets[0] << 24) >>> 0) |
      (octets[1] << 16) |
      (octets[2] << 8) |
      octets[3]) >>>
    0;
  return { address, prefix };
}

export function validTcpPorts(value: unknown): value is number[] {
  return (
    Array.isArray(value) &&
    value.length > 0 &&
    value.length <= 32 &&
    value.every(
      (port, index) =>
        Number.isInteger(port) &&
        port >= 1 &&
        port <= 65535 &&
        value.indexOf(port) === index,
    )
  );
}

/** Refuse before allocating a Run when declared operator input is absent. */
export async function missingTcpEgressGrant(
  db: Database,
  instanceId: string,
  report: NetworkReport,
): Promise<string | null> {
  const declared = report.required_bindings.filter(
    (binding) => binding.protocol === TCP_EGRESS_PROTOCOL,
  );
  if (declared.length === 0) return null;
  const enabled = await db
    .select({ bindingId: instanceTcpEgressGrants.bindingId })
    .from(instanceTcpEgressGrants)
    .where(
      and(
        eq(instanceTcpEgressGrants.computeInstanceId, instanceId),
        eq(instanceTcpEgressGrants.status, "enabled"),
      ),
    );
  const enabledIds = new Set(enabled.map((grant) => grant.bindingId));
  return declared.find((binding) => !enabledIds.has(binding.id))?.id ?? null;
}

/**
 * The (service, Binding) pairs of ONE Run's current route that the Runner
 * realizes as the installation's OpenID Provider route.
 *
 * The report's required Bindings are the bundle's declaration; only the
 * selected Derivation's route decides which service receives the variable, and
 * only the service that lists the Binding receives it. A Binding another
 * Derivation declares is not this Run's.
 */
export function oidcIssuerBindings(
  route: NetworkRoute,
  report: NetworkReport,
): Array<{ serviceId: string; bindingId: string; environment: string }> {
  const declared = new Map(
    report.required_bindings
      .filter((binding) => binding.protocol === OIDC_ISSUER_PROTOCOL)
      .map((binding) => [binding.id, binding]),
  );
  const bindings: Array<{
    serviceId: string;
    bindingId: string;
    environment: string;
  }> = [];
  for (const service of route.services ?? []) {
    for (const bindingId of service.bindings) {
      const binding = declared.get(bindingId);
      if (binding) {
        bindings.push({
          serviceId: service.name,
          bindingId,
          environment: binding.environment,
        });
      }
    }
  }
  return bindings;
}

export async function instanceNetworkRequirements(
  db: Database,
  instanceId: string,
): Promise<{
  hasEgress: boolean;
  fixedRunnerId: string | null;
  fixedRunnerConflict: boolean;
}> {
  const [egress, allocations] = await Promise.all([
    db
      .select({ id: instanceTcpEgressGrants.id })
      .from(instanceTcpEgressGrants)
      .where(
        and(
          eq(instanceTcpEgressGrants.computeInstanceId, instanceId),
          eq(instanceTcpEgressGrants.status, "enabled"),
        ),
      )
      .limit(1),
    db
      .select({ runnerId: instanceTcpAllocations.runnerId })
      .from(instanceTcpAllocations)
      .where(
        and(
          eq(instanceTcpAllocations.computeInstanceId, instanceId),
          eq(instanceTcpAllocations.status, "allocated"),
        ),
      ),
  ]);
  const runners = new Set(allocations.map((row) => row.runnerId));
  return {
    hasEgress: egress.length > 0,
    fixedRunnerId: runners.size === 1 ? [...runners][0] : null,
    fixedRunnerConflict: runners.size > 1,
  };
}

export async function readInstanceNetworkView(
  db: Database,
  instanceId: string,
): Promise<{
  egress_grants: Array<{
    binding_id: string;
    service_id: string;
    destination_cidr: string;
    ports: number[];
    generation: number;
    status: string;
  }>;
  fixed_tcp_allocations: Array<{
    port_id: string;
    runner_id: string;
    address: string;
    generation: number;
    status: string;
  }>;
}> {
  const [grants, allocations] = await Promise.all([
    db
      .select()
      .from(instanceTcpEgressGrants)
      .where(eq(instanceTcpEgressGrants.computeInstanceId, instanceId)),
    db
      .select()
      .from(instanceTcpAllocations)
      .where(eq(instanceTcpAllocations.computeInstanceId, instanceId)),
  ]);
  return {
    egress_grants: grants.map((grant) => ({
      binding_id: grant.bindingId,
      service_id: grant.serviceId,
      destination_cidr: grant.destinationCidr,
      ports: (() => {
        try {
          const parsed = JSON.parse(grant.portsJson) as unknown;
          return validTcpPorts(parsed) ? parsed : [];
        } catch {
          return [];
        }
      })(),
      generation: grant.generation,
      status: grant.status,
    })),
    fixed_tcp_allocations: allocations.map((allocation) => ({
      port_id: allocation.portId,
      runner_id: allocation.runnerId,
      address: `${allocation.bindIp}:${allocation.port}`,
      generation: allocation.generation,
      status: allocation.status,
    })),
  };
}

/**
 * The public fixed-TCP endpoints a hosted Run currently owns, named by their
 * logical Port. `runtime_tcp_bindings` is the Run tie: an address is only
 * reported while a pending/active binding fences it to this exact Run, so a
 * stopped or superseded Run never names a listener it no longer owns.
 *
 * The address is what `prepareNetworkAuthorization` handed the Runner for this
 * generation, so the hosted validator connects to the same `<bind ip>:<port>`.
 */
export async function readRunFixedTcpEndpoints(
  db: Database,
  runId: string,
  leaseId: string,
): Promise<Array<{ port: string; address: string }>> {
  const rows = await db
    .select({
      portId: instanceTcpAllocations.portId,
      bindIp: instanceTcpAllocations.bindIp,
      tcpPort: instanceTcpAllocations.port,
    })
    .from(runtimeTcpBindings)
    .innerJoin(
      instanceTcpAllocations,
      eq(instanceTcpAllocations.id, runtimeTcpBindings.allocationId),
    )
    .where(
      and(
        eq(runtimeTcpBindings.runId, runId),
        // The binding is fenced to ONE lease as well as one Run: a wake or a
        // replacement lease must never inherit the previous lease's listeners.
        eq(runtimeTcpBindings.leaseId, leaseId),
        inArray(runtimeTcpBindings.status, ["pending", "active"]),
        // The binding generation is the allocation generation it fenced: a
        // row left behind by an older allocation generation is not a listener
        // this Run owns.
        eq(runtimeTcpBindings.generation, instanceTcpAllocations.generation),
        eq(instanceTcpAllocations.status, "allocated"),
      ),
    )
    .orderBy(instanceTcpAllocations.portId);
  return rows.map((row) => ({
    port: row.portId,
    address: `${row.bindIp}:${row.tcpPort}`,
  }));
}

/**
 * Resolve mutable Instance network authority after placement. The returned
 * object is deliberately outside the launch-spec digest.
 */
export async function prepareNetworkAuthorization(
  db: Database,
  input: {
    instanceId: string;
    runId: string;
    leaseId: string;
    runnerId: string;
    route: NetworkRoute;
    report: NetworkReport;
    /**
     * The installation's public issuer, supplied only by the self-hosted
     * entry. Null/absent means no oidc-issuer route may be emitted.
     */
    oidcIssuer?: string | null;
  },
): Promise<NetworkPreparationResult> {
  const services = input.route.services ?? [];
  const declaredEgress = input.report.required_bindings.filter(
    (binding) => binding.protocol === TCP_EGRESS_PROTOCOL,
  );
  const oidcIssuerGrants: OidcIssuerGrant[] = [];
  for (const binding of oidcIssuerBindings(input.route, input.report)) {
    if (!input.oidcIssuer) {
      return { ok: false, code: "oidc_issuer_unconfigured" };
    }
    oidcIssuerGrants.push({
      service_id: binding.serviceId,
      binding_id: binding.bindingId,
      environment: binding.environment,
      issuer: input.oidcIssuer,
    });
  }
  const [grants, allocations] = await Promise.all([
    db
      .select()
      .from(instanceTcpEgressGrants)
      .where(
        and(
          eq(instanceTcpEgressGrants.computeInstanceId, input.instanceId),
          eq(instanceTcpEgressGrants.status, "enabled"),
        ),
      ),
    db
      .select()
      .from(instanceTcpAllocations)
      .where(
        and(
          eq(instanceTcpAllocations.computeInstanceId, input.instanceId),
          eq(instanceTcpAllocations.status, "allocated"),
        ),
      ),
  ]);

  if (
    grants.some(
      (grant) => !declaredEgress.some((item) => item.id === grant.bindingId),
    )
  ) {
    return { ok: false, code: "tcp_egress_grant_not_declared" };
  }
  const egress: NetworkAuthorizationWire["egress"] = [];
  for (const binding of declaredEgress) {
    const grant = grants.find(
      (candidate) => candidate.bindingId === binding.id,
    );
    if (!grant) {
      return {
        ok: false,
        code: "tcp_egress_grant_required",
        detail: { binding_id: binding.id },
      };
    }
    const owners = services.filter((service) =>
      service.bindings.includes(binding.id),
    );
    if (owners.length !== 1 || owners[0].name !== grant.serviceId) {
      return {
        ok: false,
        code: "tcp_egress_service_mismatch",
        detail: { binding_id: binding.id },
      };
    }
    const ports = JSON.parse(grant.portsJson) as unknown;
    if (!parsePublicIpv4Cidr(grant.destinationCidr) || !validTcpPorts(ports)) {
      return { ok: false, code: "tcp_egress_grant_invalid" };
    }
    egress.push({
      grant_id: grant.id,
      binding_id: grant.bindingId,
      environment: binding.environment,
      service_id: grant.serviceId,
      destination_cidr: grant.destinationCidr,
      ports,
      generation: grant.generation,
    });
  }

  const fixedTcp: NetworkAuthorizationWire["fixed_tcp"] = [];
  const reserved: Array<{ allocationId: string; generation: number }> = [];
  for (const allocation of allocations) {
    if (allocation.runnerId !== input.runnerId) {
      await detachReserved(db, input.runId, reserved);
      return {
        ok: false,
        code: "fixed_tcp_runner_mismatch",
        detail: { allocation_id: allocation.id },
      };
    }
    const matches = services.flatMap((service) =>
      service.ports
        .filter(
          (port) =>
            port.id === allocation.portId && port.exposure === "internal",
        )
        .map((port) => ({ service, port })),
    );
    if (matches.length !== 1) {
      await detachReserved(db, input.runId, reserved);
      return {
        ok: false,
        code: "fixed_tcp_port_not_declared",
        detail: { allocation_id: allocation.id, port_id: allocation.portId },
      };
    }
    const [live] = await db
      .select({ runId: runtimeTcpBindings.runId })
      .from(runtimeTcpBindings)
      .where(
        and(
          eq(runtimeTcpBindings.allocationId, allocation.id),
          inArray(runtimeTcpBindings.status, ["pending", "active", "draining"]),
        ),
      )
      .limit(1);
    if (live) {
      await detachReserved(db, input.runId, reserved);
      return {
        ok: false,
        code: "fixed_tcp_allocation_busy",
        detail: { allocation_id: allocation.id, run_id: live.runId },
      };
    }
    const generation = allocation.generation + 1;
    try {
      // The allocation generation and its pending physical binding publish
      // together. A cutover must never observe a new generation with no lease.
      const [changed] = await db.$client.batch([
        db.$client
          .prepare(
            `UPDATE instance_tcp_allocations
          SET generation = ?1, updated_at = ?2
          WHERE id = ?3 AND runner_id = ?4 AND generation = ?5 AND status = 'allocated'`,
          )
          .bind(
            generation,
            new Date().toISOString(),
            allocation.id,
            input.runnerId,
            allocation.generation,
          ),
        db.$client
          .prepare(
            `INSERT INTO runtime_tcp_bindings (allocation_id, run_id, lease_id, generation, status)
          SELECT ?1, ?2, ?3, ?4, 'pending' WHERE changes() = 1`,
          )
          .bind(allocation.id, input.runId, input.leaseId, generation),
      ]);
      if (changed.meta.changes !== 1) {
        await detachReserved(db, input.runId, reserved);
        return { ok: false, code: "fixed_tcp_allocation_raced" };
      }
    } catch {
      await detachReserved(db, input.runId, reserved);
      return { ok: false, code: "fixed_tcp_allocation_busy" };
    }
    reserved.push({ allocationId: allocation.id, generation });
    fixedTcp.push({
      allocation_id: allocation.id,
      port_id: allocation.portId,
      service_id: matches[0].service.name,
      guest_port: matches[0].port.guest_port,
      bind_ip: allocation.bindIp,
      port: allocation.port,
      generation,
      client_address_transport:
        matches[0].port.client_address_transport ?? "none",
    });
  }

  const authorization =
    egress.length > 0 || fixedTcp.length > 0 || oidcIssuerGrants.length > 0
      ? {
          egress,
          fixed_tcp: fixedTcp,
          ...(oidcIssuerGrants.length > 0
            ? { oidc_issuers: oidcIssuerGrants }
            : {}),
        }
      : null;
  return { ok: true, authorization };
}

async function detachReserved(
  db: Database,
  runId: string,
  reserved: Array<{ allocationId: string; generation: number }>,
): Promise<void> {
  for (const item of reserved) {
    await db
      .update(runtimeTcpBindings)
      .set({ status: "detached", updatedAt: new Date().toISOString() })
      .where(
        and(
          eq(runtimeTcpBindings.allocationId, item.allocationId),
          eq(runtimeTcpBindings.generation, item.generation),
          eq(runtimeTcpBindings.runId, runId),
        ),
      );
  }
}

export async function detachRuntimeTcpBindings(
  db: Database,
  runId: string,
): Promise<void> {
  await db
    .update(runtimeTcpBindings)
    .set({ status: "detached", updatedAt: new Date().toISOString() })
    .where(
      and(
        eq(runtimeTcpBindings.runId, runId),
        inArray(runtimeTcpBindings.status, ["pending", "active", "draining"]),
      ),
    );
}

export async function activateRuntimeTcpBindings(
  db: Database,
  input: { runId: string; leaseId: string },
): Promise<void> {
  await db
    .update(runtimeTcpBindings)
    .set({ status: "active", updatedAt: new Date().toISOString() })
    .where(
      and(
        eq(runtimeTcpBindings.runId, input.runId),
        eq(runtimeTcpBindings.leaseId, input.leaseId),
        eq(runtimeTcpBindings.status, "pending"),
      ),
    );
}
