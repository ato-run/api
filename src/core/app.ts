/**
 * The open-source Coordinator's router set.
 *
 * Both entries compose their API from these routers. The self-hosted entry
 * mounts exactly this set (`mountCoreRoutes`). The hosted Worker mounts the
 * same router objects — directly for the Runner protocol
 * (`mountRunnerProtocolRoutes`), and inside its wider routers for Instances,
 * bundles and exports — and then registers the platform's additional routes.
 * Authentication is wired by each entry before these routes are mounted.
 */
import { Hono } from "hono";

import type { AppEnv } from "../bindings";
import { requireAuth } from "../middleware/auth";
import {
  bundleValidatorRoutes,
  ownedBundleRoutes,
} from "../routes/capsule_bundles";
import { ownedInstanceLifecycleRoutes } from "../routes/compute_instances";
import { listLibraryInstances } from "../routes/library_instances";
import { ownedInstanceDeletionRoutes } from "../routes/owned_instance_deletion";
import {
  exportValidatorRoutes,
  ownedExportRoutes,
} from "../routes/portable_application_exports";
import { runnerArtifactsRoutes } from "../routes/runner_artifacts";
import { runnerLeaseDataRoutes } from "../routes/runner_lease_data";
import { runnerLeaseStateRoutes } from "../routes/runner_lease_state";
import { runnerLeasesRoutes } from "../routes/runner_leases";
import { runnerOwnerControlsRoutes } from "../routes/runner_owner_controls";
import { ownedRunnerRoutes } from "../routes/runners";

/**
 * Owner Runner controls and the Runner-facing lease protocol. Mounted
 * unchanged by both entries, after the entry's `/v1/runners` enrolment routes.
 */
export function mountRunnerProtocolRoutes(app: Hono<AppEnv>): void {
  app.route("/v1/runners", runnerOwnerControlsRoutes);
  app.route("/v1/runner-artifacts", runnerArtifactsRoutes);
  app.route("/v1/runner-leases", runnerLeaseDataRoutes);
  app.route("/v1/runner-leases", runnerLeaseStateRoutes);
  app.route("/v1/runner-leases", runnerLeasesRoutes);
}

// The owner uploads immutable bytes to quarantine. Only the Rust validator
// may attach evidence; the import requires explicit owned Runner placement.
const workloadRoutes = new Hono<AppEnv>();
workloadRoutes.route("/capsule-bundles", ownedBundleRoutes);
workloadRoutes.route("/portable-application-exports", ownedExportRoutes);
workloadRoutes.route("/", ownedInstanceLifecycleRoutes);
workloadRoutes.route("/", ownedInstanceDeletionRoutes);

/**
 * Mount the complete core API: the owner's Instances, user-managed Runners
 * and their lease protocol, bundle import, export and Instance lifecycle.
 * `appsHost` is the base host under which each Instance gets its own origin.
 */
export function mountCoreRoutes(app: Hono<AppEnv>, appsHost: string): void {
  app.get("/v1/compute-instances", requireAuth("apps:read"), (c) =>
    listLibraryInstances(c, c.get("user")!.id, appsHost),
  );
  app.route("/v1/runners", ownedRunnerRoutes);
  mountRunnerProtocolRoutes(app);
  app.route("/v1", workloadRoutes);
}

/**
 * The validator's routes. An entry mounts these on a loopback control
 * listener with its own validator token, never on the public listener.
 */
export function createValidatorApp(): Hono<AppEnv> {
  const validatorRoutes = new Hono<AppEnv>();
  validatorRoutes.route("/capsule-bundles", bundleValidatorRoutes);
  validatorRoutes.route("/portable-application-exports", exportValidatorRoutes);
  return new Hono<AppEnv>().route("/v1", validatorRoutes);
}
