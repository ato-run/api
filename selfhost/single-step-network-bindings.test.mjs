/**
 * A single-container App that declares a network Binding.
 *
 * A portable route whose OCI realization is one step has no \`route.services\`.
 * Its Binding is realized per granted service by the Runner (one OIDC issuer
 * relay / one TCP egress broker), so the Coordinator projects the step into the
 * one-service group the Runner can grant it to. A single-step route with no
 * network Binding keeps its v1 launch exactly as before.
 *
 * These tests drive the real Coordinator and assert the leased launch spec:
 * the projection only exists in the lease, never in the validated report.
 */
import assert from "node:assert/strict";
import test from "node:test";

import { installation } from "./auth-harness.mjs";

const OIDC_ISSUER_PATH = "/v1/selfhost/oidc";
const OIDC_ISSUER_RUNTIME_FEATURE = "network=ato.oidc-issuer@1";
const TCP_EGRESS_RUNTIME_FEATURE = "network=ato.tcp-egress@1";
const SERVICE_GROUP_RUNTIME_FEATURE = "runtime_feature=oci_service_group_v1";
const VOLUME_RUNTIME_FEATURE = "runtime_feature=runner_persistent_volume_v1";
const IMAGE = "example.invalid/bookstack@sha256:" + "d".repeat(64);
const SERVICE = "app";
const hash = (letter) => "sha256:" + letter.repeat(64);
const ID = (prefix, suffix) => prefix + "01K" + "0".repeat(22) + suffix;

const OIDC_ISSUER_BINDING = {
  id: "oidc_issuer",
  protocol: "ato.oidc-issuer@1",
  required: true,
  environment: "ATO_BINDING_OIDC_ISSUER",
};
const TCP_EGRESS_BINDING = {
  id: "smtp_egress",
  protocol: "ato.tcp-egress@1",
  required: true,
  environment: "ATO_BINDING_SMTP_EGRESS",
};

/** A validated portable/2 report for ONE single-step OCI route. */
function reportFor({
  derivation,
  contract,
  bundle,
  application,
  bindings = [],
  withState = false,
}) {
  return {
    format_version: 4,
    profile: "ato.portable-application/2",
    bundle_sha256: bundle,
    root_contract_ref: contract,
    application_ref: application,
    derivation_refs: [derivation],
    requirement_ids: ["app"],
    required_bindings: bindings,
    title: "BookStack",
    surface: { id: "app", port: "app.http", path: "/" },
    routes: [
      {
        derivation_ref: derivation,
        realization: "oci",
        port: "app.http",
        guest_port: 8080,
        argv: ["/app/run", "--serve"],
        cwd: ".",
        env: { APP_MODE: "prod" },
        runtimes: {
          "oci.image": IMAGE,
          "oci.platform": "linux/amd64",
          "oci.entrypoint": "/entry",
          "oci.memory_bytes": "134217728",
          "oci.cpu_limit_millis": "250",
          "oci.pids_limit": "32",
        },
        ...(withState
          ? {
              state: {
                state_key: "data",
                protocol: "ato.state.filesystem@1",
                mount_target: "/data",
                access: "read_write",
              },
            }
          : {}),
      },
    ],
    workspace: {
      tree_ref: hash("f"),
      artifact_digest: hash("b"),
      file_count: 1,
      total_size: 10,
    },
    object_count: 2,
    decoded_size: 20,
    validation: { status: "valid" },
  };
}

function seedBundle(site, ownerId, id, report) {
  site.sql(
    `INSERT INTO capsule_bundles(
       id, owner_user_id, transport_digest, size_bytes, storage_key,
       validation_status, format_version, profile, root_contract_ref,
       application_ref, derivation_refs_json, validator_report_json,
       validated_at, object_count, decoded_size, upload_expires_at)
     VALUES (?, ?, ?, 1, ?1 || '/content', 'ready', 4,
             'ato.portable-application/2', ?, ?, ?, ?, datetime('now'), 2, 20,
             datetime('now', '+1 hour'))`,
    id,
    ownerId,
    report.bundle_sha256,
    report.root_contract_ref,
    report.application_ref,
    JSON.stringify(report.derivation_refs),
    JSON.stringify(report),
  );
}

/** Sign the installation owner in; the returned cookie is the session. */
async function signIn(site) {
  const response = await site.call("POST", "/api/auth/sign-in/email", {
    email: site.email,
    password: site.password,
  });
  assert.equal(response.status, 200, response.text);
  const cookie = site.sessionCookie(response);
  assert.ok(cookie, "expected a session cookie");
  return cookie;
}

/** Enrol one Connected Runner the way the real attach flow does. */
async function enrollRunner(site, cookie) {
  const attached = await site.call(
    "POST",
    "/v1/runners/attach-enrollments",
    {},
    { cookie },
  );
  assert.equal(attached.status, 201, attached.text);
  const enrolled = await site.call(
    "POST",
    "/v1/runners/enroll",
    {
      enrollment_token: attached.json.enrollment_token,
      display_name: "Single Step Runner",
      capabilities: [],
    },
    {},
  );
  assert.equal(enrolled.status, 201, enrolled.text);
  return enrolled.json.runner.id;
}

function setRunnerCapabilities(site, runnerId, capabilities) {
  site.sql(
    `UPDATE runner_devices
        SET public_base_url = 'https://runner.example.invalid', max_slots = 4,
            status = 'active', os = 'linux', arch = 'amd64',
            last_seen_at = ?, supported_lease_kinds_json = '["runtime_launch"]',
            capabilities_json = ?
      WHERE id = ?`,
    new Date().toISOString(),
    JSON.stringify(capabilities),
    runnerId,
  );
}

function importApp(site, cookie, bundleId, body) {
  return site.call(
    "POST",
    "/v1/capsule-bundles/" + bundleId + "/import-app",
    body,
    { cookie },
  );
}

function leaseOf(site, leaseId) {
  return JSON.parse(
    site.sql("SELECT command_json FROM runner_leases WHERE id=?", leaseId).at(0)
      .command_json,
  );
}

test(
  "a single-step OCI App with a network Binding launches as its one-service group",
  { timeout: 300000 },
  async (t) => {
    const site = await installation(t, { ATO_AUTH_METHODS: "password" });
    await site.start();
    const cookie = await signIn(site);
    const ownerId = site.sql("SELECT id FROM user").at(0).id;
    const runnerId = await enrollRunner(site, cookie);
    setRunnerCapabilities(site, runnerId, [
      "execution_abi=oci",
      SERVICE_GROUP_RUNTIME_FEATURE,
      "runtime_feature=explicit_runner_assignment_v1",
      VOLUME_RUNTIME_FEATURE,
      OIDC_ISSUER_RUNTIME_FEATURE,
      TCP_EGRESS_RUNTIME_FEATURE,
    ]);

    // ── One step + OIDC issuer Binding: a one-service group ────────────────
    const oidc = {
      derivation: hash("1"),
      contract: hash("2"),
      bundle: hash("3"),
      application: hash("4"),
    };
    const oidcBundle = ID("bnd_", "A");
    seedBundle(
      site,
      ownerId,
      oidcBundle,
      reportFor({ ...oidc, bindings: [OIDC_ISSUER_BINDING], withState: true }),
    );
    const launched = await importApp(site, cookie, oidcBundle, {
      derivation_ref: oidc.derivation,
      start: true,
      placement: { kind: "user_runner", runner_id: runnerId },
    });
    assert.equal(launched.status, 200, launched.text);
    const leaseId = launched.json.import.lease_id;
    assert.ok(leaseId, "the import launched a Run");
    const lease = leaseOf(site, leaseId);
    const spec = lease.launch_spec;
    assert.equal(spec.protocol, "ato.runtime-launch-spec.v3", JSON.stringify(spec));
    assert.equal(spec.realization.kind, "oci_service_group");
    assert.equal(spec.realization.services.length, 1);
    const [service] = spec.realization.services;
    assert.equal(service.name, SERVICE);
    assert.equal(service.image_reference, IMAGE);
    assert.equal(
      service.image_digest_ref,
      "sha256:" + "d".repeat(64),
    );
    assert.equal(service.entrypoint, "/entry");
    assert.deepEqual(service.argv, ["/app/run", "--serve"]);
    assert.deepEqual(service.public_env, [{ name: "APP_MODE", value: "prod" }]);
    assert.deepEqual(service.resource_limits, {
      memory_bytes: 134217728,
      cpu_limit_millis: 250,
      pids_limit: 32,
    });
    assert.deepEqual(service.state_keys, ["data"]);
    assert.deepEqual(service.endpoints, [
      {
        name: "app.http",
        protocol: "http",
        guest_port: 8080,
        exposure: "surface",
      },
    ]);
    assert.equal(service.working_dir, "/app");
    // The route's one state is the group's one attachment, mounted as declared.
    assert.equal(spec.state_attachments.length, 1);
    assert.equal(spec.state_attachments[0].state_key, "data");
    assert.equal(spec.state_attachments[0].mount_target, "/data");
    assert.equal(spec.state_attachments[0].backing.kind, "runner_volume");
    // The network authority names the synthesized service, not the route.
    assert.deepEqual(lease.network_authorization.oidc_issuers, [
      {
        service_id: SERVICE,
        binding_id: "oidc_issuer",
        environment: "ATO_BINDING_OIDC_ISSUER",
        issuer: site.origin + OIDC_ISSUER_PATH,
      },
    ]);
    assert.deepEqual(lease.network_authorization.egress, []);

    // ── One step, no network Binding: the v1 launch is unchanged ───────────
    const plain = {
      derivation: hash("5"),
      contract: hash("6"),
      bundle: hash("7"),
      application: hash("8"),
    };
    const plainBundle = ID("bnd_", "B");
    seedBundle(site, ownerId, plainBundle, reportFor(plain));
    const plainLaunched = await importApp(site, cookie, plainBundle, {
      derivation_ref: plain.derivation,
      start: true,
      placement: { kind: "user_runner", runner_id: runnerId },
    });
    assert.equal(plainLaunched.status, 200, plainLaunched.text);
    const plainLease = leaseOf(site, plainLaunched.json.import.lease_id);
    assert.equal(
      plainLease.launch_spec.protocol,
      "ato.runtime-launch-spec.v1",
    );
    assert.equal(plainLease.launch_spec.realization.kind, "oci");
    assert.deepEqual(plainLease.launch_spec.realization.argv, [
      "/app/run",
      "--serve",
    ]);
    assert.deepEqual(plainLease.launch_spec.endpoints, [
      {
        name: "app.http",
        protocol: "http",
        guest_port: 8080,
        allocation: "automatic",
      },
    ]);
    assert.equal(
      Object.hasOwn(plainLease, "network_authorization"),
      false,
      "a single-step route without a network Binding stays a v1 launch",
    );

    // ── One step + tcp-egress Binding: the grant names the one service ─────
    const egress = {
      derivation: hash("9"),
      contract: hash("a"),
      bundle: hash("a"),
      application: hash("c"),
    };
    const egressBundle = ID("bnd_", "C");
    seedBundle(
      site,
      ownerId,
      egressBundle,
      reportFor({ ...egress, bindings: [TCP_EGRESS_BINDING] }),
    );
    // Prepare the import without a launch: the operator grant must exist first.
    const prepared = await importApp(site, cookie, egressBundle, {
      derivation_ref: egress.derivation,
      start: false,
      placement: { kind: "user_runner", runner_id: runnerId },
    });
    assert.equal(prepared.status, 200, prepared.text);
    const instanceId = prepared.json.import.instance.instance_id;
    assert.ok(instanceId);
    site.sql(
      `INSERT INTO instance_tcp_egress_grants(
         id, compute_instance_id, binding_id, service_id, destination_cidr,
         ports_json, generation, status, created_by, created_at, updated_at)
       VALUES (?, ?, 'smtp_egress', ?, '203.0.113.8/32', '[587]', 1,
               'enabled', 'test-operator', datetime('now'), datetime('now'))`,
      ID("egr_", "E"),
      instanceId,
      SERVICE,
    );
    const egressLaunched = await importApp(site, cookie, egressBundle, {
      derivation_ref: egress.derivation,
      start: true,
      placement: { kind: "user_runner", runner_id: runnerId },
    });
    assert.equal(egressLaunched.status, 200, egressLaunched.text);
    const egressLease = leaseOf(site, egressLaunched.json.import.lease_id);
    assert.equal(
      egressLease.launch_spec.protocol,
      "ato.runtime-launch-spec.v2",
    );
    assert.equal(egressLease.launch_spec.realization.services.length, 1);
    assert.equal(egressLease.launch_spec.realization.services[0].name, SERVICE);
    const [grant] = egressLease.network_authorization.egress;
    assert.equal(grant.service_id, SERVICE);
    assert.equal(grant.binding_id, "smtp_egress");
    assert.equal(grant.environment, "ATO_BINDING_SMTP_EGRESS");
    assert.equal(grant.destination_cidr, "203.0.113.8/32");
    assert.deepEqual(grant.ports, [587]);
  },
);
