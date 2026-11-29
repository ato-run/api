/**
 * A single-step OCI route that needs per-service network authority.
 *
 * A portable route whose OCI realization is one container has no
 * `route.services`: the step's image, argv, environment, state and the Surface
 * Port live on the route itself. Network Bindings are not route-wide on the
 * Runner, though: the OIDC issuer relay and the TCP egress broker are started
 * per granted service, and the environment variable is injected into that
 * service only. A route without services therefore has no service the Runner
 * could grant them to.
 *
 * This module projects exactly that route into the ONE service the equivalent
 * service group would have — nothing more. The projection is used only when a
 * network Binding the control plane grants is declared, so a single-step route
 * without one keeps its v1 launch byte for byte. The route shape a validator
 * reports is not changed: an authored `oci_service_group` still has at least
 * two services.
 */
import type {
  PortableBundleVerificationReport,
  PortableServiceReport,
} from "../capsule_bundle";
import {
  OIDC_ISSUER_PROTOCOL,
  TCP_EGRESS_PROTOCOL,
} from "../network_authorization";

/** A single validator-reported route. */
export type PortableRoute = PortableBundleVerificationReport["routes"][number];

/** A route that is launched as a service group. */
export type PortableGroupRoute = PortableRoute & {
  services: NonNullable<PortableRoute["services"]>;
};

/**
 * The service name a single-step route takes inside its synthesized group.
 *
 * It becomes a network alias and the `service_id` every grant names, so it
 * must never be derived from instance or Run identity: it is the same for
 * every Run of the route, which is what lets an operator grant a TCP egress
 * destination before the next launch.
 */
export const SINGLE_STEP_SERVICE_NAME = "app";

/** Bindings the Runner realizes by starting one relay for one service. */
const SERVICE_NETWORK_PROTOCOLS = new Set([
  OIDC_ISSUER_PROTOCOL,
  TCP_EGRESS_PROTOCOL,
]);

function declaresServiceNetworkBinding(
  report: Pick<PortableBundleVerificationReport, "required_bindings">,
): boolean {
  return report.required_bindings.some((binding) =>
    SERVICE_NETWORK_PROTOCOLS.has(binding.protocol),
  );
}

/** The one service a single-step OCI route projects into. */
export function singleStepOciService(
  route: PortableRoute,
  bindingIds: readonly string[],
): PortableServiceReport | null {
  const guestPort = route.guest_port;
  if (guestPort === null || guestPort === undefined || !route.port)
    return null;
  return {
    name: SINGLE_STEP_SERVICE_NAME,
    runtimes: route.runtimes,
    argv: route.argv,
    cwd: route.cwd,
    env: route.env,
    ports: [{ id: route.port, guest_port: guestPort, exposure: "surface" }],
    state: route.state ? [route.state.state_key] : [],
    // Every Binding the bundle declares belongs to this route's one step, so
    // the per-service authority the group path computes is exactly the route's.
    bindings: [...bindingIds],
  };
}

/**
 * The route as a one-service group, or null when it must keep its v1 launch.
 *
 * Null for every route that is not a single-step OCI route, for a route that
 * declares no network Binding, and for a route that already names its services
 * (an authored group is launched through its own path).
 */
export function singleStepOciGroupRoute(
  route: PortableRoute,
  report: PortableBundleVerificationReport,
): PortableGroupRoute | null {
  if (route.realization !== "oci" || route.services !== undefined) return null;
  if (!declaresServiceNetworkBinding(report)) return null;
  const service = singleStepOciService(
    route,
    report.required_bindings.map((binding) => binding.id),
  );
  if (!service) return null;
  return { ...route, services: [service] };
}
